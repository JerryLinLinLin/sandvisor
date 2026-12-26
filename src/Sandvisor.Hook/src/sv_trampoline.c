#include "sv_trampoline.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>

#include "../third_party/zydis/Zydis.h"
#include "sv_atomics.h"
#include "sv_ntapi.h"
#include "sv_reentrancy.h"
#include "sv_seh.h"
#include "sv_syscall_ic.h"

enum {
  kSvInitialSlabSizeBytes = 16384u,  // 16 KiB W^X trampoline slab for initial startup batch
  kSvLazySlabSizeBytes = 4096u,      // 4 KiB W^X trampoline slab for post-init lazy DLL batches
  kSvMaxSlabs = 128u,
  kSvMaxLazySlabs = 64u,  // 256 KiB lazy-slab ceiling per process
  kSvMaxPendingBatch = 128u,
  kSvCfgBatchMaxEntries = 64u,
  kSvTrampolineSlotMaxBytes = 128u,
  kSvMaxStolenBytes = 32u,
  kSvCfgAlignBytes = 16u,
  kSvPatchNearJmpBytes = 5u,
  kSvPatchFarJmpX64Bytes = 14u,
};

typedef enum SvPatchMode {
  kSvPatchModeNormal = 0u,
  kSvPatchModeHotpatchNew = 1u,
  kSvPatchModeHotpatchChain = 2u,
} SvPatchMode;

typedef struct SvTrampolineSlab {
  uint8_t* base;
  size_t size;
  size_t used;
  bool frozen_rx;  // Once true, NEVER flipped back to RW and NEVER freed mid-process!
} SvTrampolineSlab;

typedef struct SvPendingPatch {
  uint32_t hook_index;
  uint32_t slab_index;
  void* target_addr;
  void* patch_addr;
  void* trampoline_addr;
  uint16_t patch_len;
  uint8_t patch_mode;
  uint8_t cross_page;
  uint8_t cave_fill_byte;
  uint8_t reserved_pad[3];
  uint32_t expected_old;
  uint8_t patch_bytes[16];
#if defined(_M_AMD64)
  uint8_t* unwind_in_slab;
  size_t tramp_len;
#endif
} SvPendingPatch;

#if defined(_M_AMD64)
typedef struct SvMinimalUnwindInfo {
  uint8_t version_and_flags;
  uint8_t size_of_prolog;
  uint8_t count_of_codes;
  uint8_t frame_register_and_offset;
} SvMinimalUnwindInfo;

typedef struct SvDynamicRuntimeFunc {
  RUNTIME_FUNCTION func;
  uint32_t reserved;
} SvDynamicRuntimeFunc;

static SvDynamicRuntimeFunc g_unwind_entries[kSvMaxInstalledHooks];
static uint32_t g_unwind_count = 0u;
#endif

static SvTrampolineSlab g_slabs[kSvMaxSlabs];
static volatile uint32_t g_slab_count = 0u;
static uint32_t g_lazy_slab_count = 0u;
static bool g_initial_phase_complete = false;

static SvHookEntry g_hooks[kSvMaxInstalledHooks];
static volatile uint32_t g_hook_high_water = 0u;
static SvPendingPatch g_pending[kSvMaxPendingBatch];
static uint32_t g_pending_count = 0u;
static bool g_in_batch = false;
static volatile uint32_t g_engine_lock = 0u;
static volatile uint32_t g_late_attach_mode = 0u;
static ZydisDecoder g_decoder;
static bool g_decoder_ready = false;

_Use_decl_annotations_ void SvTrampolineSetLateAttachMode(bool late_attach) {
  SvAtomicStoreU32(&g_late_attach_mode, late_attach ? 1u : 0u);
}

bool SvTrampolineGetLateAttachMode(void) {
  return SvAtomicLoadU32(&g_late_attach_mode) != 0u;
}

static LONG PatchMemoryExceptionFilter(_In_ DWORD exception_code) {
  return (exception_code == EXCEPTION_ACCESS_VIOLATION ||
          exception_code == EXCEPTION_IN_PAGE_ERROR)
             ? EXCEPTION_EXECUTE_HANDLER
             : EXCEPTION_CONTINUE_SEARCH;
}

static void LockEngine(void) {
  while (SvAtomicCompareExchangeU32(&g_engine_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }
}

static void UnlockEngine(void) {
  SvAtomicStoreU32(&g_engine_lock, 0u);
}

static uint32_t HookEntryWriteBeginLocked(_Inout_ SvHookEntry* entry) {
  const uint32_t odd_seq = SvAtomicLoadU32(&entry->seq) + 1u;
  SvAtomicStoreU32(&entry->seq, odd_seq);
  SvAtomicMemoryBarrier();
  return odd_seq;
}

static void HookEntryWriteEndLocked(_Inout_ SvHookEntry* entry, _In_ uint32_t odd_seq) {
  SvAtomicStoreU32(&entry->seq, odd_seq + 1u);
}

static size_t AlignUp16(_In_ size_t value) {
  return (value + (kSvCfgAlignBytes - 1u)) & ~(size_t)(kSvCfgAlignBytes - 1u);
}

static bool FitsRel32(_In_ uint64_t from_next_ip, _In_ uint64_t target, _Out_ int32_t* out_rel32) {
#if defined(_M_AMD64)
  const int64_t delta = (int64_t)(target - from_next_ip);
  if (delta < -0x7FFFFFF0LL || delta > 0x7FFFFFF0LL) {
    *out_rel32 = 0;
    return false;
  }
  *out_rel32 = (int32_t)delta;
  return true;
#else
  *out_rel32 = (int32_t)((uint32_t)target - (uint32_t)from_next_ip);
  return true;
#endif
}

#if defined(_M_AMD64)
static void EmitAbsJmpX64(_Out_writes_bytes_(14) uint8_t* dst, _In_ uint64_t target) {
  // CET-safe indirect absolute jump: jmp qword ptr [rip + 0]; dq target
  dst[0] = 0xFFu;
  dst[1] = 0x25u;
  dst[2] = 0x00u;
  dst[3] = 0x00u;
  dst[4] = 0x00u;
  dst[5] = 0x00u;
  memcpy(dst + 6, &target, sizeof(target));
}
#endif

static void EmitRelJmp32(_Out_writes_bytes_(5) uint8_t* dst, _In_ int32_t rel32) {
  dst[0] = 0xE9u;
  memcpy(dst + 1, &rel32, sizeof(rel32));
}

static bool IsHotpatchCave(_In_reads_bytes_(5) const uint8_t cave[5]) {
  const uint8_t first = cave[0];
  if (first != 0x90u && first != 0xCCu) {
    return false;
  }
  return cave[1] == first && cave[2] == first && cave[3] == first && cave[4] == first;
}

// One-way W^X transition: PAGE_READWRITE -> PAGE_EXECUTE_READ (permanent).
static NTSTATUS FreezeSlabExecutable(_Inout_ SvTrampolineSlab* slab) {
  if (slab->frozen_rx) {
    return STATUS_SUCCESS;
  }
  PVOID addr = slab->base;
  SIZE_T region_size = slab->size;
  ULONG old_prot = 0u;
  NTSTATUS status = NtProtectVirtualMemory(SV_NT_CURRENT_PROCESS, &addr, &region_size,
                                           PAGE_EXECUTE_READ, &old_prot);
  if (NT_SUCCESS(status)) {
    slab->frozen_rx = true;
    (void)NtFlushInstructionCache(SV_NT_CURRENT_PROCESS, slab->base, slab->size);
  }
  return status;
}

static void FlushCfgTargetsForSlab(_In_ const SvTrampolineSlab* slab,
                                   _In_reads_(count) CFG_CALL_TARGET_INFO* targets,
                                   _In_ ULONG count) {
  if (slab == NULL || slab->base == NULL || count == 0u) {
    return;
  }
  ULONG processed = 0u;
  SvMemoryRangeEntry range = {0};
  range.virtual_address = slab->base;
  range.number_of_bytes = slab->size;

  SvVmInformationCfgCallTarget vm_info = {0};
  vm_info.number_of_entries = count;
  vm_info.flags = 0u;
  vm_info.output_number_of_entries_processed = &processed;
  vm_info.offset_information = targets;

  (void)NtSetInformationVirtualMemory(SV_NT_CURRENT_PROCESS, kSvVmCfgCallTargetInformation, 1u,
                                      &range, &vm_info, (ULONG)sizeof(vm_info));
}

static void RegisterPendingCfgTargetsLocked(void) {
  CFG_CALL_TARGET_INFO batch[kSvCfgBatchMaxEntries];
  uint64_t visited_slabs[2] = {0u, 0u};

  for (uint32_t i = 0u; i < g_pending_count; ++i) {
    const uint32_t s = g_pending[i].slab_index;
    if (s >= kSvMaxSlabs) {
      continue;
    }
    const uint64_t bit = 1ULL << (s & 63u);
    if ((visited_slabs[s >> 6] & bit) != 0u) {
      continue;
    }
    visited_slabs[s >> 6] |= bit;

    const SvTrampolineSlab* slab = &g_slabs[s];
    if (slab->base == NULL) {
      continue;
    }
    const uintptr_t base_va = (uintptr_t)slab->base;
    ULONG count = 0u;

    for (uint32_t j = i; j < g_pending_count; ++j) {
      if (g_pending[j].slab_index != s || g_pending[j].trampoline_addr == NULL) {
        continue;
      }
      const uintptr_t entry_va = (uintptr_t)g_pending[j].trampoline_addr;
      if (entry_va < base_va || (entry_va - base_va) >= slab->size) {
        continue;
      }
      batch[count].Offset = (ULONG_PTR)(entry_va - base_va);
      batch[count].Flags = CFG_CALL_TARGET_VALID;
      ++count;
      if (count == kSvCfgBatchMaxEntries) {
        FlushCfgTargetsForSlab(slab, batch, count);
        count = 0u;
      }
    }

    if (count > 0u) {
      FlushCfgTargetsForSlab(slab, batch, count);
    }
  }
}

#if defined(_M_AMD64)
static uint32_t TryAllocateNearSlabX64(_In_ uintptr_t target_va, _In_ size_t slab_size,
                                       _In_ bool is_lazy) {
  const uint32_t idx = SvAtomicLoadU32(&g_slab_count);
  if (idx >= kSvMaxSlabs || (is_lazy && g_lazy_slab_count >= kSvMaxLazySlabs)) {
    return kSvMaxSlabs;
  }

  const uintptr_t kMinUserAddr = 0x0000000000010000ULL;
  const uintptr_t kMaxUserEnd = 0x00007FFFFFFEFFFFULL;
  const uintptr_t kNearRadius = 0x7E000000ULL;  // ~2016 MiB (strictly within rel32 reach)

  // Underflow-clamped lower bound rounded UP to 64 KiB allocation granularity.
  uintptr_t low_va = kMinUserAddr;
  if (target_va > kMinUserAddr + kNearRadius) {
    const uintptr_t raw_low = target_va - kNearRadius;
    if (raw_low <= kMaxUserEnd - 0xFFFFULL) {
      low_va = (raw_low + 0xFFFFULL) & ~(uintptr_t)0xFFFFULL;
    } else {
      low_va = kMaxUserEnd & ~(uintptr_t)0xFFFFULL;
    }
    if (low_va < kMinUserAddr) {
      low_va = kMinUserAddr;
    }
  }

  // Overflow-clamped upper bound rounded DOWN to (64 KiB boundary - 1), required by Windows kernel.
  uintptr_t high_va = kMaxUserEnd;
  if (target_va < kMaxUserEnd - kNearRadius) {
    const uintptr_t raw_high = target_va + kNearRadius;
    const uintptr_t aligned_top = raw_high & ~(uintptr_t)0xFFFFULL;
    if (aligned_top > 0x10000ULL) {
      high_va = aligned_top - 1ULL;
    }
    if (high_va > kMaxUserEnd) {
      high_va = kMaxUserEnd;
    }
  }

  if (high_va <= low_va || (high_va - low_va) < slab_size) {
    return kSvMaxSlabs;
  }

  MEM_ADDRESS_REQUIREMENTS addr_req = {0};
  addr_req.LowestStartingAddress = (PVOID)low_va;
  addr_req.HighestEndingAddress = (PVOID)high_va;
  addr_req.Alignment = 0u;

  MEM_EXTENDED_PARAMETER ext_param = {0};
  ext_param.Type = MemExtendedParameterAddressRequirements;
  ext_param.Pointer = &addr_req;

  uint32_t reent_slot = 0u;
  const bool entered_reent = SvReentrancyEnter(&reent_slot);

  PVOID alloc_base = NULL;
  SIZE_T alloc_size = slab_size;
  const NTSTATUS st =
      NtAllocateVirtualMemoryEx(SV_NT_CURRENT_PROCESS, &alloc_base, &alloc_size,
                                MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, &ext_param, 1u);

  if (entered_reent) {
    SvReentrancyLeave(reent_slot);
  }

  if (!NT_SUCCESS(st) || alloc_base == NULL || alloc_size < slab_size) {
    return kSvMaxSlabs;
  }

  int32_t dummy_rel = 0;
  if (!FitsRel32((uint64_t)target_va + kSvPatchNearJmpBytes, (uint64_t)(uintptr_t)alloc_base,
                 &dummy_rel) ||
      !FitsRel32((uint64_t)target_va + kSvPatchNearJmpBytes,
                 (uint64_t)(uintptr_t)alloc_base + (uint64_t)alloc_size, &dummy_rel)) {
    SIZE_T free_size = 0u;
    (void)NtFreeVirtualMemory(SV_NT_CURRENT_PROCESS, &alloc_base, &free_size, MEM_RELEASE);
    return kSvMaxSlabs;
  }

  g_slabs[idx].base = (uint8_t*)alloc_base;
  g_slabs[idx].size = alloc_size;
  g_slabs[idx].used = 0u;
  g_slabs[idx].frozen_rx = false;
  if (is_lazy) {
    ++g_lazy_slab_count;
  }
  SvAtomicMemoryBarrier();
  SvAtomicStoreU32(&g_slab_count, idx + 1u);
  return idx;
}
#endif

static uint32_t AllocateAnySlab(_In_ size_t slab_size, _In_ bool is_lazy) {
  const uint32_t idx = SvAtomicLoadU32(&g_slab_count);
  if (idx >= kSvMaxSlabs || (is_lazy && g_lazy_slab_count >= kSvMaxLazySlabs)) {
    return kSvMaxSlabs;
  }
  uint32_t reent_slot = 0u;
  const bool entered_reent = SvReentrancyEnter(&reent_slot);
  PVOID alloc_base = NULL;
  SIZE_T alloc_size = slab_size;
  NTSTATUS st = NtAllocateVirtualMemory(SV_NT_CURRENT_PROCESS, &alloc_base, 0u, &alloc_size,
                                        MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
  if (entered_reent) {
    SvReentrancyLeave(reent_slot);
  }
  if (!NT_SUCCESS(st) || alloc_base == NULL || alloc_size < slab_size) {
    return kSvMaxSlabs;
  }

  g_slabs[idx].base = (uint8_t*)alloc_base;
  g_slabs[idx].size = alloc_size;
  g_slabs[idx].used = 0u;
  g_slabs[idx].frozen_rx = false;
  if (is_lazy) {
    ++g_lazy_slab_count;
  }
  SvAtomicMemoryBarrier();
  SvAtomicStoreU32(&g_slab_count, idx + 1u);
  return idx;
}

// Finds an unfrozen RW slab (never reuses a frozen RX slab!) or allocates a new RW slab.
static uint32_t FindOrCreateWritableSlabForTarget(_In_ uintptr_t target_va,
                                                  _In_ size_t needed_bytes,
                                                  _In_ bool allow_far_fallback,
                                                  _Out_ bool* out_is_near) {
  *out_is_near = false;
#if defined(_M_IX86)
  (void)target_va;
  (void)allow_far_fallback;
#endif

  // Only reuse slabs that have NOT been frozen RX yet (strict one-way W^X).
  const uint32_t slab_count = SvAtomicLoadU32(&g_slab_count);
  for (uint32_t i = 0u; i < slab_count; ++i) {
    SvTrampolineSlab* slab = &g_slabs[i];
    if (slab->frozen_rx) {
      continue;
    }
    const size_t aligned_used = AlignUp16(slab->used);
    if (aligned_used + needed_bytes > slab->size) {
      continue;
    }
#if defined(_M_AMD64)
    int32_t dummy_rel = 0;
    if (FitsRel32((uint64_t)target_va + kSvPatchNearJmpBytes,
                  (uint64_t)(uintptr_t)(slab->base + aligned_used), &dummy_rel)) {
      *out_is_near = true;
      return i;
    }
#else
    *out_is_near = true;
    return i;
#endif
  }

  const bool is_lazy = g_initial_phase_complete;
  const size_t slab_size = is_lazy ? kSvLazySlabSizeBytes : kSvInitialSlabSizeBytes;

#if defined(_M_AMD64)
  const uint32_t near_idx = TryAllocateNearSlabX64(target_va, slab_size, is_lazy);
  if (near_idx < kSvMaxSlabs) {
    *out_is_near = true;
    return near_idx;
  }
  if (!allow_far_fallback) {
    return kSvMaxSlabs;
  }
#endif

  const uint32_t any_idx = AllocateAnySlab(slab_size, is_lazy);
  if (any_idx < kSvMaxSlabs) {
#if defined(_M_IX86)
    *out_is_near = true;
#endif
  }
  return any_idx;
}

static uint32_t DetectSyscallSsnPrefix(_In_reads_bytes_(16) const uint8_t* code) {
#if defined(_M_AMD64)
  if (code[0] == 0x4Cu && code[1] == 0x8Bu && code[2] == 0xD1u && code[3] == 0xB8u &&
      code[6] == 0x00u && code[7] == 0x00u) {
    return 8u;
  }
#else
  if (code[0] == 0xB8u && code[5] == 0xBAu && code[10] == 0xFFu && code[11] == 0xD2u) {
    return 5u;
  }
#endif
  return 0u;
}

static size_t RelocateInstruction(_In_ const ZydisDecodedInstruction* ins,
                                  _In_reads_opt_(ZYDIS_MAX_OPERAND_COUNT)
                                      const ZydisDecodedOperand* ops,
                                  _In_reads_bytes_(ins->length) const uint8_t* src_bytes,
                                  _In_ uint64_t src_va,
                                  _Out_writes_bytes_(dst_cap) uint8_t* dst_buf, _In_ size_t dst_cap,
                                  _In_ uint64_t dst_va, _Inout_ bool* has_relocated_call) {
  if ((ins->attributes & ZYDIS_ATTRIB_IS_RELATIVE) == 0u) {
    if (ins->length > dst_cap) {
      return 0u;
    }
    memcpy(dst_buf, src_bytes, ins->length);
    return ins->length;
  }

  if (ops == NULL) {
    return 0u;
  }

  // Case 1: Unconditional relative JMP (E9 / EB).
  if (ins->mnemonic == ZYDIS_MNEMONIC_JMP && ins->operand_count >= 1u &&
      ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
    ZyanU64 abs_target = 0u;
    if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(ins, &ops[0], src_va, &abs_target))) {
      return 0u;
    }
    int32_t rel32 = 0;
    if (FitsRel32(dst_va + 5u, abs_target, &rel32)) {
      if (dst_cap < 5u) {
        return 0u;
      }
      EmitRelJmp32(dst_buf, rel32);
      return 5u;
    }
#if defined(_M_AMD64)
    if (dst_cap < 14u) {
      return 0u;
    }
    EmitAbsJmpX64(dst_buf, abs_target);
    return 14u;
#else
    return 0u;
#endif
  }

  // Case 2: Relative CALL (E8).
  if (ins->mnemonic == ZYDIS_MNEMONIC_CALL && ins->operand_count >= 1u &&
      ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
    ZyanU64 abs_target = 0u;
    if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(ins, &ops[0], src_va, &abs_target))) {
      return 0u;
    }
    *has_relocated_call = true;
    int32_t rel32 = 0;
    if (FitsRel32(dst_va + 5u, abs_target, &rel32)) {
      if (dst_cap < 5u) {
        return 0u;
      }
      dst_buf[0] = 0xE8u;
      memcpy(dst_buf + 1, &rel32, sizeof(rel32));
      return 5u;
    }
#if defined(_M_AMD64)
    if (dst_cap < 16u) {
      return 0u;
    }
    dst_buf[0] = 0xFFu;
    dst_buf[1] = 0x15u;
    dst_buf[2] = 0x02u;
    dst_buf[3] = 0x00u;
    dst_buf[4] = 0x00u;
    dst_buf[5] = 0x00u;
    dst_buf[6] = 0xEBu;
    dst_buf[7] = 0x08u;
    memcpy(dst_buf + 8, &abs_target, sizeof(abs_target));
    return 16u;
#else
    return 0u;
#endif
  }

  // Case 3: Conditional branch (short 70..7F or near 0F 80..8F).
  if (ins->meta.category == ZYDIS_CATEGORY_COND_BR && ins->operand_count >= 1u &&
      ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
    uint8_t cc = 0xFFu;
    if (ins->opcode >= 0x70u && ins->opcode <= 0x7Fu &&
        ins->opcode_map == ZYDIS_OPCODE_MAP_DEFAULT) {
      cc = (uint8_t)(ins->opcode & 0x0Fu);
    } else if (ins->opcode >= 0x80u && ins->opcode <= 0x8Fu &&
               ins->opcode_map == ZYDIS_OPCODE_MAP_0F) {
      cc = (uint8_t)(ins->opcode & 0x0Fu);
    }
    if (cc == 0xFFu) {
      return 0u;
    }

    ZyanU64 abs_target = 0u;
    if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(ins, &ops[0], src_va, &abs_target))) {
      return 0u;
    }

    int32_t rel32 = 0;
    if (FitsRel32(dst_va + 6u, abs_target, &rel32)) {
      if (dst_cap < 6u) {
        return 0u;
      }
      dst_buf[0] = 0x0Fu;
      dst_buf[1] = (uint8_t)(0x80u | cc);
      memcpy(dst_buf + 2, &rel32, sizeof(rel32));
      return 6u;
    }
#if defined(_M_AMD64)
    if (dst_cap < 16u) {
      return 0u;
    }
    dst_buf[0] = (uint8_t)(0x70u | (cc ^ 1u));
    dst_buf[1] = 14u;
    EmitAbsJmpX64(dst_buf + 2, abs_target);
    return 16u;
#else
    return 0u;
#endif
  }

#if defined(_M_AMD64)
  // Case 4: x64 RIP-relative memory operand.
  for (uint8_t i = 0u; i < ins->operand_count; ++i) {
    if (ops[i].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[i].mem.base == ZYDIS_REGISTER_RIP &&
        ins->raw.disp.size == 32u) {
      ZyanU64 abs_target = 0u;
      if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(ins, &ops[i], src_va, &abs_target))) {
        return 0u;
      }
      int32_t new_disp = 0;
      if (!FitsRel32(dst_va + ins->length, abs_target, &new_disp)) {
        return 0u;
      }
      if (ins->length > dst_cap || (size_t)ins->raw.disp.offset + 4u > ins->length) {
        return 0u;
      }
      memcpy(dst_buf, src_bytes, ins->length);
      memcpy(dst_buf + ins->raw.disp.offset, &new_disp, sizeof(new_disp));
      if (ins->mnemonic == ZYDIS_MNEMONIC_CALL) {
        *has_relocated_call = true;
      }
      return ins->length;
    }
  }
#endif

  return 0u;
}

// Applies a single pending code patch while the target page(s) are already writable.
// Every patch path commits strictly via hardware atomic CAS (never non-atomic memcpy).
static NTSTATUS ApplyPatchInWritablePage(_In_ const SvPendingPatch* p) {
  if (p->patch_mode == (uint8_t)kSvPatchModeHotpatchNew) {
    // 2-step hotpatch commit with cave ownership verification and rollback:
    // Step 1: Verify target_addr prologue and cave fill bytes are still untouched, then
    //         atomically claim [target_addr - 5 .. target_addr - 1] with E9 rel32 and
    //         flush instruction cache BEFORE publishing EB F9.
    const uint16_t expected16 = (uint16_t)p->expected_old;
    const uint8_t fill_byte = p->cave_fill_byte;
    if (fill_byte != 0x90u && fill_byte != 0xCCu) {
      return STATUS_UNSUCCESSFUL;
    }
    const uint32_t fill32 = (fill_byte == 0x90u) ? 0x90909090u : 0xCCCCCCCCu;
    volatile uint8_t* cave = (volatile uint8_t*)p->patch_addr;

    if (*(volatile uint16_t*)p->target_addr != expected16 || cave[0] != fill_byte) {
      return STATUS_UNSUCCESSFUL;
    }

    uint32_t rel32_val = 0u;
    memcpy(&rel32_val, p->patch_bytes + 1, sizeof(rel32_val));
    if (SvAtomicCompareExchangeU32((volatile uint32_t*)(cave + 1), rel32_val, fill32) != fill32) {
      return STATUS_UNSUCCESSFUL;
    }
    if (SvAtomicCompareExchangeU8(&cave[0], p->patch_bytes[0], fill_byte) != fill_byte) {
      (void)SvAtomicCompareExchangeU32((volatile uint32_t*)(cave + 1), fill32, rel32_val);
      SvAtomicMemoryBarrier();
      (void)NtFlushInstructionCache(SV_NT_CURRENT_PROCESS, p->patch_addr, kSvPatchNearJmpBytes);
      return STATUS_UNSUCCESSFUL;
    }
    SvAtomicMemoryBarrier();
    (void)NtFlushInstructionCache(SV_NT_CURRENT_PROCESS, p->patch_addr, kSvPatchNearJmpBytes);

    // Step 2: Atomic 2-byte CAS writing EB F9 at target_addr + icache flush.
    // On CAS failure, roll back the cave bytes cleanly to the original fill pattern.
    const uint16_t jmp_back_short = 0xF9EBu;  // EB F9 (jmp short -5)
    if (SvAtomicCompareExchangeU16((volatile uint16_t*)p->target_addr, jmp_back_short,
                                   expected16) != expected16) {
      (void)SvAtomicCompareExchangeU8(&cave[0], fill_byte, p->patch_bytes[0]);
      (void)SvAtomicCompareExchangeU32((volatile uint32_t*)(cave + 1), fill32, rel32_val);
      SvAtomicMemoryBarrier();
      (void)NtFlushInstructionCache(SV_NT_CURRENT_PROCESS, p->patch_addr, kSvPatchNearJmpBytes);
      return STATUS_UNSUCCESSFUL;
    }
    (void)NtFlushInstructionCache(SV_NT_CURRENT_PROCESS, p->target_addr, 2u);
    return STATUS_SUCCESS;
  }

  if (p->patch_mode == (uint8_t)kSvPatchModeHotpatchChain) {
    // Lock-free hotpatch chaining: atomically CAS the 4-byte rel32 at target_addr - 4.
    uint32_t new_rel32 = 0u;
    memcpy(&new_rel32, p->patch_bytes, sizeof(new_rel32));
    if (SvAtomicCompareExchangeU32((volatile uint32_t*)p->patch_addr, new_rel32, p->expected_old) !=
        p->expected_old) {
      return STATUS_UNSUCCESSFUL;
    }
    return STATUS_SUCCESS;
  }

  if (p->patch_len == kSvPatchNearJmpBytes) {
    const uintptr_t addr = (uintptr_t)p->patch_addr;
    const uintptr_t page_off = addr & 0xFFFu;
    uintptr_t cas_addr = addr;
    uintptr_t lead = 0u;

    if (p->cross_page == 0u) {
      if ((addr & 7u) + p->patch_len <= 8u) {
        cas_addr = addr & ~(uintptr_t)7u;
        lead = addr - cas_addr;
      } else if (page_off + 8u <= 0x1000u) {
        cas_addr = addr;
        lead = 0u;
      } else {
        // page_off in [0xFF9..0xFFB] with patch_len == 5: shift CAS window left so all 8 bytes
        // stay strictly inside the single RWX page while covering all 5 patch bytes atomically.
        cas_addr = (addr + p->patch_len) - 8u;
        lead = addr - cas_addr;
      }
    }

    uint64_t orig_val = 0u;
    memcpy(&orig_val, (const void*)cas_addr, sizeof(orig_val));
    uint64_t new_val = orig_val;
    memcpy(((uint8_t*)&new_val) + lead, p->patch_bytes, p->patch_len);
    if (SvAtomicCompareExchangeU64((volatile uint64_t*)cas_addr, new_val, orig_val) != orig_val) {
      return STATUS_UNSUCCESSFUL;
    }
    return STATUS_SUCCESS;
  }

#if defined(_M_AMD64)
  if (p->patch_len == kSvPatchFarJmpX64Bytes) {
    if (((uintptr_t)p->patch_addr & 15u) != 0u) {
      return STATUS_NOT_SUPPORTED;
    }
    int64_t expected[2] = {0, 0};
    memcpy(expected, p->patch_addr, sizeof(expected));
    int64_t desired[2] = {expected[0], expected[1]};
    memcpy(desired, p->patch_bytes, kSvPatchFarJmpX64Bytes);
    if (!SvAtomicCompareExchange128((volatile int64_t*)p->patch_addr, desired[1], desired[0],
                                    expected)) {
      return STATUS_UNSUCCESSFUL;
    }
    return STATUS_SUCCESS;
  }
#endif

  return STATUS_NOT_SUPPORTED;
}

static NTSTATUS ApplyPatchInWritablePageSafe(_In_ const SvPendingPatch* p) {
  __try {
    return ApplyPatchInWritablePage(p);
  } __except (PatchMemoryExceptionFilter(GetExceptionCode())) {
    return STATUS_ACCESS_VIOLATION;
  }
}

static NTSTATUS ApplyCrossPagePatch(_In_ const SvPendingPatch* p) {
  const uintptr_t page1_va = (uintptr_t)p->patch_addr & ~(uintptr_t)0xFFFu;
  const uintptr_t page2_va = page1_va + 0x1000u;
  if (page2_va < page1_va) {
    return STATUS_INVALID_PARAMETER;
  }

  PVOID prot_base1 = (PVOID)page1_va;
  SIZE_T prot_size1 = 0x1000u;
  ULONG old_prot1 = 0u;
  NTSTATUS st = NtProtectVirtualMemory(SV_NT_CURRENT_PROCESS, &prot_base1, &prot_size1,
                                       PAGE_EXECUTE_READWRITE, &old_prot1);
  if (!NT_SUCCESS(st)) {
    return st;
  }

  PVOID prot_base2 = (PVOID)page2_va;
  SIZE_T prot_size2 = 0x1000u;
  ULONG old_prot2 = 0u;
  st = NtProtectVirtualMemory(SV_NT_CURRENT_PROCESS, &prot_base2, &prot_size2,
                              PAGE_EXECUTE_READWRITE, &old_prot2);
  if (!NT_SUCCESS(st)) {
    ULONG ignored_prot = 0u;
    prot_base1 = (PVOID)page1_va;
    prot_size1 = 0x1000u;
    (void)NtProtectVirtualMemory(SV_NT_CURRENT_PROCESS, &prot_base1, &prot_size1, old_prot1,
                                 &ignored_prot);
    return st;
  }

  st = ApplyPatchInWritablePageSafe(p);

  ULONG ignored_prot = 0u;
  prot_base2 = (PVOID)page2_va;
  prot_size2 = 0x1000u;
  (void)NtProtectVirtualMemory(SV_NT_CURRENT_PROCESS, &prot_base2, &prot_size2, old_prot2,
                               &ignored_prot);

  prot_base1 = (PVOID)page1_va;
  prot_size1 = 0x1000u;
  (void)NtProtectVirtualMemory(SV_NT_CURRENT_PROCESS, &prot_base1, &prot_size1, old_prot1,
                               &ignored_prot);

  (void)NtFlushInstructionCache(SV_NT_CURRENT_PROCESS, p->patch_addr, p->patch_len);
  return st;
}

static void RollbackFailedHookEntryLocked(_Inout_ SvHookEntry* entry) {
  const uint32_t seq = HookEntryWriteBeginLocked(entry);
  if (entry->orig_slot != NULL) {
    (void)SvAtomicCompareExchangePtr((void* volatile*)entry->orig_slot, NULL,
                                     entry->trampoline_addr);
    entry->orig_slot = NULL;
  }
  entry->module_base = NULL;
  entry->target_addr = NULL;
  entry->patch_addr = NULL;
  entry->verify_len = 0u;
  SvAtomicStoreU32(&entry->state, (uint32_t)kSvHookStateUnloaded);
  HookEntryWriteEndLocked(entry, seq);
}

static void FinalizeCommittedHookEntryLocked(_In_ const SvPendingPatch* p, _In_ NTSTATUS st) {
  SvHookEntry* entry = &g_hooks[p->hook_index];
  if (NT_SUCCESS(st)) {
    const void* snap_addr = (entry->is_hotpatch != 0u)
                                ? (const void*)(((const uint8_t*)p->target_addr) - 5)
                                : p->target_addr;
    const uint8_t vlen =
        (entry->verify_len > 0u && entry->verify_len <= sizeof(entry->expected_bytes))
            ? entry->verify_len
            : (uint8_t)sizeof(entry->expected_bytes);
    uint8_t snap_bytes[16] = {0};
    (void)SvSafeCopyBytes(snap_bytes, snap_addr, vlen);

    const uint32_t seq = HookEntryWriteBeginLocked(entry);
    memset(entry->expected_bytes, 0, sizeof(entry->expected_bytes));
    memcpy(entry->expected_bytes, snap_bytes, vlen);
    SvAtomicStoreU32(&entry->state, (uint32_t)kSvHookStateActive);
    HookEntryWriteEndLocked(entry, seq);

    if (entry->is_critical != 0u && entry->ssn_prefix_len > 0u) {
      SvSyscallIcRegisterHookedNtdllStub(p->target_addr);
    }
  } else {
    RollbackFailedHookEntryLocked(entry);
  }
}

static NTSTATUS CommitPendingPatchesLocked(void) {
  if (g_pending_count == 0u) {
    return STATUS_SUCCESS;
  }

  // Hold the thread's re-entrancy slot while freezing slabs and patching prologues so
  // our own NtProtectVirtualMemory calls never re-enter HookNtProtectVirtualMemory or
  // emit false-positive UnhookProtectText signals.
  uint32_t reent_slot = 0u;
  const bool entered_reent = SvReentrancyEnter(&reent_slot);
  NTSTATUS overall_status = STATUS_SUCCESS;

  // Step 1: Freeze every used RW slab one-way RW -> RX (permanently immutable!).
  const uint32_t slab_count = SvAtomicLoadU32(&g_slab_count);
  for (uint32_t s = 0u; s < slab_count; ++s) {
    if (!g_slabs[s].frozen_rx && g_slabs[s].used > 0u) {
      NTSTATUS st = FreezeSlabExecutable(&g_slabs[s]);
      if (!NT_SUCCESS(st)) {
        for (uint32_t i = 0u; i < g_pending_count; ++i) {
          RollbackFailedHookEntryLocked(&g_hooks[g_pending[i].hook_index]);
        }
        g_pending_count = 0u;
        if (entered_reent) {
          SvReentrancyLeave(reent_slot);
        }
        return st;
      }
    }
  }

  // Step 2: Register CFG call targets in batches (up to 64/slab/call) and x64 unwind tables
  // BEFORE activating any patch.
  RegisterPendingCfgTargetsLocked();

#if defined(_M_AMD64)
  for (uint32_t i = 0u; i < g_pending_count; ++i) {
    const SvPendingPatch* p = &g_pending[i];
    const SvTrampolineSlab* slab = &g_slabs[p->slab_index];
    if (p->unwind_in_slab != NULL && g_unwind_count < kSvMaxInstalledHooks) {
      SvDynamicRuntimeFunc* dyn = &g_unwind_entries[g_unwind_count++];
      dyn->func.BeginAddress = (DWORD)((uintptr_t)p->trampoline_addr - (uintptr_t)slab->base);
      dyn->func.EndAddress =
          (DWORD)((uintptr_t)((const uint8_t*)p->trampoline_addr + p->tramp_len) -
                  (uintptr_t)slab->base);
      dyn->func.UnwindData = (DWORD)((uintptr_t)p->unwind_in_slab - (uintptr_t)slab->base);
      (void)RtlAddFunctionTable(&dyn->func, 1u, (DWORD64)(uintptr_t)slab->base);
    }
  }
#endif

  SvAtomicMemoryBarrier();

  // Step 3: Sort pending patches by 4 KiB page (patch_addr >> 12) so same-page patches coalesce
  // into a single NtProtectVirtualMemory RWX -> patch -> restore + NtFlushInstructionCache pass.
  uint8_t order[kSvMaxPendingBatch];
  for (uint32_t i = 0u; i < g_pending_count; ++i) {
    order[i] = (uint8_t)i;
  }
  for (uint32_t i = 1u; i < g_pending_count; ++i) {
    const uint8_t key_idx = order[i];
    const uintptr_t key_page = (uintptr_t)g_pending[key_idx].patch_addr >> 12;
    uint32_t j = i;
    while (j > 0u && ((uintptr_t)g_pending[order[j - 1u]].patch_addr >> 12) > key_page) {
      order[j] = order[j - 1u];
      --j;
    }
    order[j] = key_idx;
  }

  uint32_t cursor = 0u;
  while (cursor < g_pending_count) {
    const SvPendingPatch* first = &g_pending[order[cursor]];
    if (first->cross_page != 0u) {
      const NTSTATUS st = ApplyCrossPagePatch(first);
      FinalizeCommittedHookEntryLocked(first, st);
      if (!NT_SUCCESS(st)) {
        overall_status = st;
      }
      ++cursor;
      continue;
    }

    const uintptr_t page_key = (uintptr_t)first->patch_addr >> 12;
    uint32_t run_end = cursor + 1u;
    while (run_end < g_pending_count) {
      const SvPendingPatch* next = &g_pending[order[run_end]];
      if (next->cross_page != 0u || ((uintptr_t)next->patch_addr >> 12) != page_key) {
        break;
      }
      ++run_end;
    }

    PVOID const page_base = (PVOID)(page_key << 12);
    PVOID prot_base = page_base;
    SIZE_T prot_size = 4096u;
    ULONG old_prot = 0u;
    const NTSTATUS prot_st = NtProtectVirtualMemory(SV_NT_CURRENT_PROCESS, &prot_base, &prot_size,
                                                    PAGE_EXECUTE_READWRITE, &old_prot);
    if (!NT_SUCCESS(prot_st)) {
      for (uint32_t k = cursor; k < run_end; ++k) {
        FinalizeCommittedHookEntryLocked(&g_pending[order[k]], prot_st);
      }
      overall_status = prot_st;
      cursor = run_end;
      continue;
    }

    NTSTATUS run_results[kSvMaxPendingBatch];
    const uint32_t run_len = run_end - cursor;
    for (uint32_t r = 0u; r < run_len; ++r) {
      run_results[r] = ApplyPatchInWritablePageSafe(&g_pending[order[cursor + r]]);
    }

    ULONG ignored_prot = 0u;
    prot_base = page_base;
    prot_size = 4096u;
    (void)NtProtectVirtualMemory(SV_NT_CURRENT_PROCESS, &prot_base, &prot_size, old_prot,
                                 &ignored_prot);
    (void)NtFlushInstructionCache(SV_NT_CURRENT_PROCESS, page_base, 4096u);

    for (uint32_t r = 0u; r < run_len; ++r) {
      const NTSTATUS st = run_results[r];
      FinalizeCommittedHookEntryLocked(&g_pending[order[cursor + r]], st);
      if (!NT_SUCCESS(st)) {
        overall_status = st;
      }
    }

    cursor = run_end;
  }

  g_pending_count = 0u;
  if (entered_reent) {
    SvReentrancyLeave(reent_slot);
  }
  return overall_status;
}

// Decodes and relocates full instructions from `prologue + ssn_prefix_len` until
// `stolen_len >= required_stolen_len`, using two-stage Zydis decode (operands decoded
// ONLY for relative instructions) and enforcing early-terminator & interior-branch guards
// unconditionally on both x64 and x86.
static NTSTATUS DecodeAndRelocatePrologue(_In_reads_bytes_(48) const uint8_t* prologue,
                                          _In_ uint32_t ssn_prefix_len, _In_ uint64_t code_start_va,
                                          _In_ uint32_t required_stolen_len,
                                          _Out_writes_bytes_(tramp_cap) uint8_t* tramp_ptr,
                                          _In_ size_t tramp_cap, _Inout_ size_t* io_tramp_len,
                                          _Out_ uint32_t* out_stolen_len,
                                          _Out_ bool* out_has_relocated_call) {
  *out_stolen_len = 0u;
  *out_has_relocated_call = false;

  uint64_t rel_targets[16] = {0};
  uint32_t rel_target_count = 0u;
  uint32_t stolen_len = 0u;
  size_t tramp_len = *io_tramp_len;

  while (stolen_len < required_stolen_len) {
    const uint32_t src_off = ssn_prefix_len + stolen_len;
    if (src_off >= 48u) {
      return STATUS_NOT_SUPPORTED;
    }

    ZydisDecoderContext ctx;
    ZydisDecodedInstruction ins;
    const ZyanStatus zs =
        ZydisDecoderDecodeInstruction(&g_decoder, &ctx, prologue + src_off, 48u - src_off, &ins);
    if (!ZYAN_SUCCESS(zs) || ins.length == 0u || stolen_len + ins.length > kSvMaxStolenBytes) {
      return STATUS_NOT_SUPPORTED;
    }

    // Early-terminator guard on ALL patch paths (x64 near/far, x86, and hotpatch):
    // never overwrite INT3 padding or past an early RET / unconditional branch.
    if (ins.mnemonic == ZYDIS_MNEMONIC_INT3 || ((ins.meta.category == ZYDIS_CATEGORY_RET ||
                                                 ins.meta.category == ZYDIS_CATEGORY_UNCOND_BR) &&
                                                (stolen_len + ins.length < required_stolen_len))) {
      return STATUS_NOT_SUPPORTED;
    }

    const uint64_t src_va = code_start_va + (uint64_t)stolen_len;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    const ZydisDecodedOperand* ops_ptr = NULL;

    if ((ins.attributes & ZYDIS_ATTRIB_IS_RELATIVE) != 0u) {
      if (ins.operand_count > ZYDIS_MAX_OPERAND_COUNT ||
          !ZYAN_SUCCESS(
              ZydisDecoderDecodeOperands(&g_decoder, &ctx, &ins, ops, ins.operand_count))) {
        return STATUS_NOT_SUPPORTED;
      }
      ops_ptr = ops;

      // Reject relative branches whose target lands inside [code_start_va, code_start_va +
      // required_stolen_len) (and re-check against final stolen_len after the loop).
      if ((ins.meta.category == ZYDIS_CATEGORY_COND_BR ||
           ins.meta.category == ZYDIS_CATEGORY_UNCOND_BR ||
           ins.meta.category == ZYDIS_CATEGORY_CALL) &&
          ins.operand_count >= 1u && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        ZyanU64 branch_target = 0u;
        if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins, &ops[0], src_va, &branch_target))) {
          return STATUS_NOT_SUPPORTED;
        }
        if (branch_target >= code_start_va &&
            branch_target < code_start_va + (uint64_t)required_stolen_len) {
          return STATUS_NOT_SUPPORTED;
        }
        if (rel_target_count < (sizeof(rel_targets) / sizeof(rel_targets[0]))) {
          rel_targets[rel_target_count++] = (uint64_t)branch_target;
        } else {
          return STATUS_NOT_SUPPORTED;
        }
      }
    }

    if (tramp_len + 16u >= tramp_cap) {
      return STATUS_NO_MEMORY;
    }
    const uint64_t dst_va = (uint64_t)(uintptr_t)(tramp_ptr + tramp_len);
    const size_t written =
        RelocateInstruction(&ins, ops_ptr, prologue + src_off, src_va, tramp_ptr + tramp_len,
                            tramp_cap - tramp_len - 16u, dst_va, out_has_relocated_call);
    if (written == 0u) {
      return STATUS_NOT_SUPPORTED;
    }

    tramp_len += written;
    stolen_len += ins.length;
  }

  for (uint32_t i = 0u; i < rel_target_count; ++i) {
    if (rel_targets[i] >= code_start_va && rel_targets[i] < code_start_va + (uint64_t)stolen_len) {
      return STATUS_NOT_SUPPORTED;
    }
  }

  *io_tramp_len = tramp_len;
  *out_stolen_len = stolen_len;
  return STATUS_SUCCESS;
}

static uint32_t AllocateHookSlotLocked(void) {
  const uint32_t high_water = SvAtomicLoadU32(&g_hook_high_water);
  for (uint32_t i = 0u; i < high_water; ++i) {
    if (SvAtomicLoadU32(&g_hooks[i].state) == (uint32_t)kSvHookStateUnloaded) {
      const uint32_t seq = HookEntryWriteBeginLocked(&g_hooks[i]);
      SvAtomicStoreU32(&g_hooks[i].state, (uint32_t)kSvHookStateFree);
      HookEntryWriteEndLocked(&g_hooks[i], seq);
      return i;
    }
  }
  if (high_water < kSvMaxInstalledHooks) {
    SvAtomicStoreU32(&g_hooks[high_water].state, (uint32_t)kSvHookStateFree);
    SvAtomicStoreU32(&g_hook_high_water, high_water + 1u);
    return high_water;
  }
  return kSvMaxInstalledHooks;
}

NTSTATUS SvTrampolineEngineInit(void) {
  LockEngine();
  if (!g_decoder_ready) {
#if defined(_M_AMD64)
    const ZyanStatus zs =
        ZydisDecoderInit(&g_decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
#else
    const ZyanStatus zs =
        ZydisDecoderInit(&g_decoder, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
#endif
    if (!ZYAN_SUCCESS(zs)) {
      UnlockEngine();
      return STATUS_UNSUCCESSFUL;
    }
    g_decoder_ready = true;
  }
  UnlockEngine();
  return STATUS_SUCCESS;
}

void SvTrampolineMarkInitialPhaseComplete(void) {
  LockEngine();
  g_initial_phase_complete = true;
  UnlockEngine();
}

void SvTrampolineBeginBatch(void) {
  LockEngine();
  g_in_batch = true;
  UnlockEngine();
}

NTSTATUS SvTrampolineCommitBatch(void) {
  LockEngine();
  NTSTATUS st = CommitPendingPatchesLocked();
  g_in_batch = false;
  UnlockEngine();
  return st;
}

_Use_decl_annotations_ NTSTATUS SvTrampolineInstall(const char* name, void* module_base,
                                                    bool is_critical, void* target_addr,
                                                    void* detour_addr, void** out_trampoline) {
  if (out_trampoline == NULL) {
    return STATUS_INVALID_PARAMETER;
  }
  *out_trampoline = NULL;
  if (name == NULL || target_addr == NULL || detour_addr == NULL) {
    return STATUS_INVALID_PARAMETER;
  }

  LockEngine();

  if (!g_decoder_ready) {
    UnlockEngine();
    return STATUS_UNSUCCESSFUL;
  }

  // Check if target_addr is already active or already staged in the current batch.
  const uint32_t high_water = SvAtomicLoadU32(&g_hook_high_water);
  for (uint32_t i = 0u; i < high_water; ++i) {
    const uint32_t st = SvAtomicLoadU32(&g_hooks[i].state);
    if (g_hooks[i].target_addr == target_addr &&
        (st == (uint32_t)kSvHookStateActive ||
         (st == (uint32_t)kSvHookStateFree && g_hooks[i].trampoline_addr != NULL))) {
      SvAtomicStorePtr((void* volatile*)out_trampoline, g_hooks[i].trampoline_addr);
      UnlockEngine();
      return STATUS_ALREADY_INITIALIZED;
    }
  }

  // Auto-flush when the pending batch reaches kSvMaxPendingBatch so batches > 128 never overflow.
  if (g_pending_count >= kSvMaxPendingBatch) {
    (void)CommitPendingPatchesLocked();
  }

  // Verify at least one hook slot (free or recyclable unloaded) is available before allocating.
  bool has_slot = (SvAtomicLoadU32(&g_hook_high_water) < kSvMaxInstalledHooks);
  if (!has_slot) {
    for (uint32_t i = 0u; i < kSvMaxInstalledHooks; ++i) {
      if (SvAtomicLoadU32(&g_hooks[i].state) == (uint32_t)kSvHookStateUnloaded) {
        has_slot = true;
        break;
      }
    }
  }
  if (!has_slot) {
    UnlockEngine();
    return STATUS_NO_MEMORY;
  }

  uint8_t prologue[48] = {0};
  if (!SvSafeCopyBytes(prologue, target_addr, sizeof(prologue))) {
    UnlockEngine();
    return STATUS_ACCESS_DENIED;
  }

  const uint32_t ssn_prefix_len = DetectSyscallSsnPrefix(prologue);
  uint8_t* const patch_addr = ((uint8_t*)target_addr) + ssn_prefix_len;

  const size_t reserve_bytes = 16u + kSvTrampolineSlotMaxBytes + 16u;
  const bool allow_far_fallback = (ssn_prefix_len == 0u && ((uintptr_t)patch_addr & 15u) == 0u);
  bool is_near = false;
  const uint32_t slab_idx = FindOrCreateWritableSlabForTarget((uintptr_t)patch_addr, reserve_bytes,
                                                              allow_far_fallback, &is_near);
  if (slab_idx >= kSvMaxSlabs) {
    UnlockEngine();
    return allow_far_fallback ? STATUS_NO_MEMORY : STATUS_NOT_SUPPORTED;
  }

  SvTrampolineSlab* slab = &g_slabs[slab_idx];
  size_t cursor = AlignUp16(slab->used);
  uint8_t* relay_ptr = NULL;
  uint32_t patch_len = kSvPatchNearJmpBytes;

#if defined(_M_AMD64)
  if (is_near) {
    relay_ptr = slab->base + cursor;
    EmitAbsJmpX64(relay_ptr, (uint64_t)(uintptr_t)detour_addr);
    cursor = AlignUp16(cursor + kSvPatchFarJmpX64Bytes);
    patch_len = kSvPatchNearJmpBytes;
  } else {
    // Zero #GP(0) safety rule on x64 !is_near:
    // - Ban 14-byte fallback on ntdll!Nt* syscall stubs (ssn_prefix_len > 0).
    // - Allow 14-byte far jump ONLY when patch_addr is strictly 16-byte aligned for CMPXCHG16B.
    if (ssn_prefix_len > 0u || ((uintptr_t)patch_addr & 15u) != 0u) {
      UnlockEngine();
      return STATUS_NOT_SUPPORTED;
    }
    patch_len = kSvPatchFarJmpX64Bytes;
  }
#else
  (void)relay_ptr;
  patch_len = kSvPatchNearJmpBytes;
#endif

  uint8_t* const tramp_ptr = slab->base + cursor;
  size_t tramp_len = 0u;
  const size_t tramp_cap = kSvTrampolineSlotMaxBytes;

  uint8_t patch_mode = (uint8_t)kSvPatchModeNormal;
  void* actual_patch_addr = patch_addr;
  uint32_t actual_patch_len = patch_len;
  uint32_t expected_old = 0u;
  uint8_t patch_bytes[16] = {0};
  uint32_t stolen_len = 0u;
  bool has_relocated_call = false;
  bool is_hotpatch = false;
  uint8_t cross_page = 0u;
  uint8_t cave_fill_byte = 0u;

  const uintptr_t target_page_off = (uintptr_t)target_addr & 0xFFFu;
#if defined(_M_AMD64)
  const uint64_t near_dest_va = (uint64_t)(uintptr_t)relay_ptr;
#else
  const uint64_t near_dest_va = (uint64_t)(uintptr_t)detour_addr;
#endif

  // Path 1: Lock-free chaining when target already starts with EB F9 (hotpatch short jump back -5).
  if (ssn_prefix_len == 0u && patch_len == kSvPatchNearJmpBytes && target_page_off >= 5u &&
      prologue[0] == 0xEBu && prologue[1] == 0xF9u) {
    uint8_t cave[5] = {0};
    if (!SvSafeCopyBytes(cave, ((const uint8_t*)target_addr) - 5, sizeof(cave)) ||
        cave[0] != 0xE9u) {
      UnlockEngine();
      return STATUS_NOT_SUPPORTED;
    }

    int32_t old_rel32 = 0;
    memcpy(&old_rel32, cave + 1, sizeof(old_rel32));
#if defined(_M_AMD64)
    const uint64_t existing_target =
        (uint64_t)((int64_t)(uintptr_t)target_addr + (int64_t)old_rel32);
#else
    const uint64_t existing_target =
        (uint64_t)(uint32_t)((uint32_t)(uintptr_t)target_addr + (uint32_t)old_rel32);
#endif

    int32_t new_rel32 = 0;
    if (!FitsRel32((uint64_t)(uintptr_t)target_addr, near_dest_va, &new_rel32)) {
      UnlockEngine();
      return STATUS_NOT_SUPPORTED;
    }

#if defined(_M_AMD64)
    EmitAbsJmpX64(tramp_ptr, existing_target);
    tramp_len = kSvPatchFarJmpX64Bytes;
#else
    int32_t chain_rel = 0;
    if (!FitsRel32((uint64_t)(uintptr_t)(tramp_ptr + 5u), existing_target, &chain_rel)) {
      UnlockEngine();
      return STATUS_NOT_SUPPORTED;
    }
    EmitRelJmp32(tramp_ptr, chain_rel);
    tramp_len = kSvPatchNearJmpBytes;
#endif

    patch_mode = (uint8_t)kSvPatchModeHotpatchChain;
    actual_patch_addr = ((uint8_t*)target_addr) - 4;
    actual_patch_len = 4u;
    memcpy(patch_bytes, &new_rel32, sizeof(new_rel32));
    expected_old = (uint32_t)old_rel32;
    is_hotpatch = true;
  } else {
    // Path 2: Check for same-page -5 hotpatch cave (5x 0x90 or 5x 0xCC) when non-syscall & near.
    bool use_hotpatch_new = false;
    int32_t hotpatch_rel32 = 0;
    if (ssn_prefix_len == 0u && patch_len == kSvPatchNearJmpBytes && target_page_off >= 5u &&
        target_page_off <= 0xFFEu) {
      uint8_t cave[5] = {0};
      if (SvSafeCopyBytes(cave, ((const uint8_t*)target_addr) - 5, sizeof(cave)) &&
          IsHotpatchCave(cave) &&
          FitsRel32((uint64_t)(uintptr_t)target_addr, near_dest_va, &hotpatch_rel32)) {
        use_hotpatch_new = true;
        cave_fill_byte = cave[0];
      }
    }

    if (ssn_prefix_len > 0u) {
      memcpy(tramp_ptr, prologue, ssn_prefix_len);
      tramp_len += ssn_prefix_len;
    }

    const uint32_t required_stolen_len = use_hotpatch_new ? 2u : patch_len;

    // Under Late-Attach (NtCreateThreadEx without thread suspension), require the entire
    // overwritten patch window to fit within a single instruction so peer threads concurrently
    // executing in already-loaded modules can never resume mid-instruction.
    if (SvAtomicLoadU32(&g_late_attach_mode) != 0u) {
      ZydisDecodedInstruction first_insn;
      const size_t avail = sizeof(prologue) - (size_t)ssn_prefix_len;
      if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(
              &g_decoder, NULL, prologue + ssn_prefix_len, avail, &first_insn)) ||
          first_insn.length < required_stolen_len) {
        UnlockEngine();
        return STATUS_NOT_SUPPORTED;
      }
    }

    const NTSTATUS dec_st = DecodeAndRelocatePrologue(
        prologue, ssn_prefix_len, (uint64_t)(uintptr_t)patch_addr, required_stolen_len, tramp_ptr,
        tramp_cap, &tramp_len, &stolen_len, &has_relocated_call);
    if (!NT_SUCCESS(dec_st)) {
      UnlockEngine();
      return dec_st;
    }

    const uint64_t resume_va = (uint64_t)(uintptr_t)(patch_addr + stolen_len);
#if defined(_M_AMD64)
    if (tramp_len + kSvPatchFarJmpX64Bytes > tramp_cap) {
      UnlockEngine();
      return STATUS_NO_MEMORY;
    }
    EmitAbsJmpX64(tramp_ptr + tramp_len, resume_va);
    tramp_len += kSvPatchFarJmpX64Bytes;
#else
    int32_t back_rel = 0;
    if (!FitsRel32((uint64_t)(uintptr_t)(tramp_ptr + tramp_len + 5u), resume_va, &back_rel) ||
        tramp_len + 5u > tramp_cap) {
      UnlockEngine();
      return STATUS_NO_MEMORY;
    }
    EmitRelJmp32(tramp_ptr + tramp_len, back_rel);
    tramp_len += 5u;
#endif

    if (use_hotpatch_new) {
      patch_mode = (uint8_t)kSvPatchModeHotpatchNew;
      actual_patch_addr = ((uint8_t*)target_addr) - 5;
      actual_patch_len = kSvPatchNearJmpBytes;
      EmitRelJmp32(patch_bytes, hotpatch_rel32);
      expected_old = (uint32_t)((uint16_t)prologue[0] | ((uint16_t)prologue[1] << 8));
      is_hotpatch = true;
    } else {
      patch_mode = (uint8_t)kSvPatchModeNormal;
      actual_patch_addr = patch_addr;
      actual_patch_len = patch_len;
      cross_page = (((uintptr_t)patch_addr & 0xFFFu) + (uintptr_t)patch_len > 0x1000u) ? 1u : 0u;
#if defined(_M_AMD64)
      if (patch_len == kSvPatchNearJmpBytes && relay_ptr != NULL) {
        int32_t relay_rel = 0;
        if (!FitsRel32((uint64_t)(uintptr_t)(patch_addr + 5u), (uint64_t)(uintptr_t)relay_ptr,
                       &relay_rel)) {
          UnlockEngine();
          return STATUS_UNSUCCESSFUL;
        }
        EmitRelJmp32(patch_bytes, relay_rel);
      } else {
        EmitAbsJmpX64(patch_bytes, (uint64_t)(uintptr_t)detour_addr);
      }
#else
      int32_t detour_rel = 0;
      if (!FitsRel32((uint64_t)(uintptr_t)(patch_addr + 5u), (uint64_t)(uintptr_t)detour_addr,
                     &detour_rel)) {
        UnlockEngine();
        return STATUS_UNSUCCESSFUL;
      }
      EmitRelJmp32(patch_bytes, detour_rel);
#endif
    }
  }

#if defined(_M_AMD64)
  uint8_t* unwind_in_slab = NULL;
  if (has_relocated_call) {
    const size_t unwind_off = (cursor + tramp_len + 3u) & ~(size_t)3u;
    if (unwind_off + sizeof(SvMinimalUnwindInfo) <= slab->size) {
      unwind_in_slab = slab->base + unwind_off;
      SvMinimalUnwindInfo uw = {1u, 0u, 0u, 0u};
      memcpy(unwind_in_slab, &uw, sizeof(uw));
      slab->used = AlignUp16(unwind_off + sizeof(SvMinimalUnwindInfo));
    } else {
      slab->used = AlignUp16(cursor + tramp_len);
    }
  } else {
    slab->used = AlignUp16(cursor + tramp_len);
  }
#else
  slab->used = AlignUp16(cursor + tramp_len);
#endif

  const uint32_t hook_idx = AllocateHookSlotLocked();
  if (hook_idx >= kSvMaxInstalledHooks) {
    UnlockEngine();
    return STATUS_NO_MEMORY;
  }

  SvHookEntry* entry = &g_hooks[hook_idx];
  uint32_t raw_verify_len = is_hotpatch ? 7u : (ssn_prefix_len + actual_patch_len);
  if (raw_verify_len > sizeof(entry->expected_bytes)) {
    raw_verify_len = (uint32_t)sizeof(entry->expected_bytes);
  }
  const uint32_t seq = HookEntryWriteBeginLocked(entry);
  entry->target_addr = target_addr;
  entry->patch_addr = actual_patch_addr;
  entry->detour_addr = detour_addr;
  entry->trampoline_addr = tramp_ptr;
  entry->module_base = module_base;
  entry->orig_slot = out_trampoline;
  entry->name = name;
  entry->patch_len = (uint16_t)actual_patch_len;
  entry->stolen_len = (uint16_t)stolen_len;
  entry->ssn_prefix_len = (uint8_t)ssn_prefix_len;
  entry->is_critical = is_critical ? 1u : 0u;
  entry->is_hotpatch = is_hotpatch ? 1u : 0u;
  entry->verify_len = (uint8_t)raw_verify_len;
  memcpy(entry->original_bytes, prologue, sizeof(entry->original_bytes));
  memset(entry->expected_bytes, 0, sizeof(entry->expected_bytes));
  HookEntryWriteEndLocked(entry, seq);

  SvPendingPatch* pending = &g_pending[g_pending_count++];
  pending->hook_index = hook_idx;
  pending->slab_index = slab_idx;
  pending->target_addr = target_addr;
  pending->patch_addr = actual_patch_addr;
  pending->trampoline_addr = tramp_ptr;
  pending->patch_len = (uint16_t)actual_patch_len;
  pending->patch_mode = patch_mode;
  pending->cross_page = cross_page;
  pending->cave_fill_byte = cave_fill_byte;
  pending->reserved_pad[0] = 0u;
  pending->reserved_pad[1] = 0u;
  pending->reserved_pad[2] = 0u;
  pending->expected_old = expected_old;
  memcpy(pending->patch_bytes, patch_bytes, sizeof(patch_bytes));
#if defined(_M_AMD64)
  pending->unwind_in_slab = unwind_in_slab;
  pending->tramp_len = tramp_len;
#endif

  // Publish trampoline pointer with release semantics BEFORE committing patches.
  SvAtomicStorePtr((void* volatile*)out_trampoline, tramp_ptr);

  NTSTATUS st = STATUS_SUCCESS;
  if (!g_in_batch) {
    st = CommitPendingPatchesLocked();
    if (!NT_SUCCESS(st)) {
      SvAtomicStorePtr((void* volatile*)out_trampoline, NULL);
    }
  }

  UnlockEngine();
  return st;
}

_Use_decl_annotations_ void SvTrampolineMarkModuleUnloaded(void* module_base) {
  if (module_base == NULL) {
    return;
  }
  LockEngine();
  const uint32_t high_water = SvAtomicLoadU32(&g_hook_high_water);
  for (uint32_t i = 0u; i < high_water; ++i) {
    if (g_hooks[i].module_base == module_base &&
        SvAtomicLoadU32(&g_hooks[i].state) != (uint32_t)kSvHookStateUnloaded) {
      SvHookEntry* entry = &g_hooks[i];
      const uint32_t seq = HookEntryWriteBeginLocked(entry);
      SvAtomicStoreU32(&entry->state, (uint32_t)kSvHookStateUnloaded);
      if (entry->orig_slot != NULL) {
        (void)SvAtomicCompareExchangePtr((void* volatile*)entry->orig_slot, NULL,
                                         entry->trampoline_addr);
        entry->orig_slot = NULL;
      }
      entry->module_base = NULL;
      entry->target_addr = NULL;
      entry->patch_addr = NULL;
      entry->verify_len = 0u;
      HookEntryWriteEndLocked(entry, seq);
    }
  }
  UnlockEngine();
}

_Use_decl_annotations_ uint32_t SvTrampolineVerifyIntegrity(bool critical_only,
                                                            const char** out_first_name) {
  if (out_first_name != NULL) {
    *out_first_name = NULL;
  }
  const uint32_t high_water = SvAtomicLoadU32(&g_hook_high_water);
  uint32_t tampered = 0u;
  for (uint32_t i = 0u; i < high_water; ++i) {
    const SvHookEntry* entry = &g_hooks[i];
    const uint32_t seq1 = SvAtomicLoadU32(&entry->seq);
    if ((seq1 & 1u) != 0u) {
      continue;
    }

    const uint32_t state = SvAtomicLoadU32(&entry->state);
    const uint8_t is_critical = entry->is_critical;
    const uint8_t is_hotpatch = entry->is_hotpatch;
    const void* target_addr = entry->target_addr;
    const char* name = entry->name;
    const uint8_t verify_len = entry->verify_len;
    uint8_t expected_bytes[16] = {0};
    const uint8_t copy_len =
        (verify_len <= sizeof(expected_bytes)) ? verify_len : (uint8_t)sizeof(expected_bytes);
    if (copy_len > 0u) {
      memcpy(expected_bytes, entry->expected_bytes, copy_len);
    }

    SvAtomicMemoryBarrier();
    const uint32_t seq2 = SvAtomicLoadU32(&entry->seq);
    if (seq1 != seq2) {
      continue;
    }

    if (state != (uint32_t)kSvHookStateActive || target_addr == NULL || verify_len == 0u ||
        verify_len > sizeof(expected_bytes)) {
      continue;
    }
    if (critical_only && is_critical == 0u) {
      continue;
    }

    const void* verify_addr =
        (is_hotpatch != 0u) ? (const void*)(((const uint8_t*)target_addr) - 5) : target_addr;
    uint8_t live_bytes[16] = {0};
    const bool read_ok = SvSafeCopyBytes(live_bytes, verify_addr, verify_len);
    const bool mismatch = read_ok && (memcmp(live_bytes, expected_bytes, verify_len) != 0);

    if (!read_ok || mismatch) {
      // Re-verify per-slot seqlock after probing so concurrent unload/recycle never
      // causes a false-positive tamper detection.
      SvAtomicMemoryBarrier();
      if (SvAtomicLoadU32(&entry->seq) != seq1) {
        continue;
      }
      if (tampered == 0u && out_first_name != NULL) {
        *out_first_name = name;
      }
      ++tampered;
    }
  }
  return tampered;
}

uint32_t SvTrampolineGetInstalledCount(void) {
  const uint32_t high_water = SvAtomicLoadU32(&g_hook_high_water);
  uint32_t active = 0u;
  for (uint32_t i = 0u; i < high_water; ++i) {
    if (SvAtomicLoadU32(&g_hooks[i].state) == (uint32_t)kSvHookStateActive) {
      ++active;
    }
  }
  return active;
}

static bool SlabRangeOverlapsPageRounded(_In_ uintptr_t req_start, _In_ size_t req_size,
                                         _In_ uintptr_t slab_start, _In_ uintptr_t slab_end) {
  if (req_start == 0u || slab_start == 0u || slab_end <= slab_start) {
    return false;
  }
  if (req_size == 0u) {
    return req_start >= slab_start && req_start < slab_end;
  }
  const uintptr_t page_mask = ~(uintptr_t)0xFFFu;
  const uintptr_t req_first = req_start & page_mask;
  const uintptr_t max_addr = ~(uintptr_t)0u;
  uintptr_t req_last_page = max_addr & page_mask;
  if ((req_size - 1u) <= (max_addr - req_start)) {
    req_last_page = (req_start + (req_size - 1u)) & page_mask;
  }
  const uintptr_t req_last = req_last_page | (uintptr_t)0xFFFu;
  const uintptr_t slab_first = slab_start & page_mask;
  const uintptr_t slab_last = ((slab_end - 1u) & page_mask) | (uintptr_t)0xFFFu;
  return req_first <= slab_last && slab_first <= req_last;
}

_Use_decl_annotations_ bool SvTrampolineOverlapsAnySlab(uintptr_t req_start, size_t req_size) {
  if (req_start == 0u) {
    return false;
  }
  const uint32_t count = SvAtomicLoadU32(&g_slab_count);
  const uint32_t limit = (count <= kSvMaxSlabs) ? count : (uint32_t)kSvMaxSlabs;
  for (uint32_t i = 0u; i < limit; ++i) {
    const uintptr_t slab_base = (uintptr_t)g_slabs[i].base;
    const size_t slab_size = g_slabs[i].size;
    if (slab_base == 0u || slab_size == 0u) {
      continue;
    }
    const uintptr_t slab_end = slab_base + (uintptr_t)slab_size;
    if (slab_end <= slab_base) {
      continue;
    }
    if (SlabRangeOverlapsPageRounded(req_start, req_size, slab_base, slab_end)) {
      return true;
    }
  }
  return false;
}
