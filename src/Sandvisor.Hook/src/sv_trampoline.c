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

enum {
  kSvSlabSizeBytes = 16384u,  // 16 KiB W^X trampoline slab (~100 hooks/slab)
  kSvMaxSlabs = 64u,
  kSvTrampolineSlotMaxBytes = 128u,
  kSvMaxStolenBytes = 32u,
  kSvCfgAlignBytes = 16u,
  kSvPatchNearJmpBytes = 5u,
  kSvPatchFarJmpX64Bytes = 14u,
};

typedef struct SvTrampolineSlab {
  uint8_t* base;
  size_t size;
  size_t used;
  bool frozen_rx;  // Once true, NEVER flipped back to RW (strict one-way W^X!).
} SvTrampolineSlab;

typedef struct SvPendingPatch {
  uint32_t hook_index;
  uint32_t slab_index;
  void* target_addr;
  void* patch_addr;
  void* trampoline_addr;
  uint32_t patch_len;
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
static uint32_t g_slab_count = 0u;
static SvHookEntry g_hooks[kSvMaxInstalledHooks];
static volatile uint32_t g_hook_count = 0u;
static SvPendingPatch g_pending[kSvMaxInstalledHooks];
static uint32_t g_pending_count = 0u;
static bool g_in_batch = false;
static volatile uint32_t g_engine_lock = 0u;
static ZydisDecoder g_decoder;
static bool g_decoder_ready = false;

static void LockEngine(void) {
  while (SvAtomicCompareExchangeU32(&g_engine_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }
}

static void UnlockEngine(void) {
  SvAtomicStoreU32(&g_engine_lock, 0u);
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

static void RegisterCfgCallTarget(_In_ const SvTrampolineSlab* slab, _In_ const void* entry_addr) {
  if (slab == NULL || slab->base == NULL || entry_addr == NULL) {
    return;
  }
  const uintptr_t base_va = (uintptr_t)slab->base;
  const uintptr_t entry_va = (uintptr_t)entry_addr;
  if (entry_va < base_va || (entry_va - base_va) >= slab->size) {
    return;
  }

  CFG_CALL_TARGET_INFO target_info = {0};
  target_info.Offset = (ULONG_PTR)(entry_va - base_va);
  target_info.Flags = CFG_CALL_TARGET_VALID;

  ULONG processed = 0u;
  SvMemoryRangeEntry range = {0};
  range.virtual_address = slab->base;
  range.number_of_bytes = slab->size;

  SvVmInformationCfgCallTarget vm_info = {0};
  vm_info.number_of_entries = 1u;
  vm_info.flags = 0u;
  vm_info.output_number_of_entries_processed = &processed;
  vm_info.offset_information = &target_info;

  (void)NtSetInformationVirtualMemory(SV_NT_CURRENT_PROCESS, kSvVmCfgCallTargetInformation, 1u,
                                      &range, &vm_info, (ULONG)sizeof(vm_info));
}

#if defined(_M_AMD64)
static uint32_t TryAllocateNearSlabX64(_In_ uintptr_t target_va) {
  if (g_slab_count >= kSvMaxSlabs) {
    return kSvMaxSlabs;
  }

  uint32_t reent_slot = 0u;
  const bool entered_reent = SvReentrancyEnter(&reent_slot);
  uint32_t result = kSvMaxSlabs;

  const uintptr_t max_dist = 0x60000000ULL;
  const uintptr_t min_addr =
      (target_va > max_dist + 0x10000ULL) ? (target_va - max_dist) : 0x10000ULL;
  const uintptr_t max_addr = (target_va < (0x00007FFFFFFE0000ULL - max_dist))
                                 ? (target_va + max_dist)
                                 : 0x00007FFFFFFE0000ULL;

  for (int dir = 0; dir < 2 && result == kSvMaxSlabs; ++dir) {
    uintptr_t probe =
        (dir == 0) ? ((target_va + 0xFFFFULL) & ~0xFFFFULL) : (target_va & ~0xFFFFULL);
    for (uint32_t steps = 0u; steps < 4096u; ++steps) {
      if (dir == 0 && probe >= max_addr) {
        break;
      }
      if (dir == 1 && probe <= min_addr) {
        break;
      }

      MEMORY_BASIC_INFORMATION mbi = {0};
      SIZE_T ret_len = 0u;
      NTSTATUS st = NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, (PVOID)probe,
                                         kSvMemoryBasicInformation, &mbi, sizeof(mbi), &ret_len);
      if (!NT_SUCCESS(st)) {
        break;
      }

      if (mbi.State == MEM_FREE && mbi.RegionSize >= kSvSlabSizeBytes) {
        uintptr_t candidate = ((uintptr_t)mbi.BaseAddress + 0xFFFFULL) & ~(uintptr_t)0xFFFFULL;
        const uintptr_t region_end = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (candidate >= min_addr && candidate + kSvSlabSizeBytes <= region_end &&
            candidate + kSvSlabSizeBytes <= max_addr) {
          PVOID alloc_base = (PVOID)candidate;
          SIZE_T alloc_size = kSvSlabSizeBytes;
          NTSTATUS alloc_st =
              NtAllocateVirtualMemory(SV_NT_CURRENT_PROCESS, &alloc_base, 0u, &alloc_size,
                                      MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
          if (NT_SUCCESS(alloc_st) && alloc_base != NULL) {
            const uint32_t idx = g_slab_count++;
            g_slabs[idx].base = (uint8_t*)alloc_base;
            g_slabs[idx].size = alloc_size;
            g_slabs[idx].used = 0u;
            g_slabs[idx].frozen_rx = false;
            result = idx;
            break;
          }
        }
      }

      if (dir == 0) {
        const uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (next <= probe) {
          break;
        }
        probe = (next + 0xFFFFULL) & ~(uintptr_t)0xFFFFULL;
      } else {
        if ((uintptr_t)mbi.BaseAddress <= 0x10000ULL) {
          break;
        }
        probe = ((uintptr_t)mbi.BaseAddress - 0x10000ULL) & ~(uintptr_t)0xFFFFULL;
      }
    }
  }

  if (entered_reent) {
    SvReentrancyLeave(reent_slot);
  }
  return result;
}
#endif

static uint32_t AllocateAnySlab(void) {
  if (g_slab_count >= kSvMaxSlabs) {
    return kSvMaxSlabs;
  }
  uint32_t reent_slot = 0u;
  const bool entered_reent = SvReentrancyEnter(&reent_slot);
  PVOID alloc_base = NULL;
  SIZE_T alloc_size = kSvSlabSizeBytes;
  NTSTATUS st = NtAllocateVirtualMemory(SV_NT_CURRENT_PROCESS, &alloc_base, 0u, &alloc_size,
                                        MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
  if (entered_reent) {
    SvReentrancyLeave(reent_slot);
  }
  if (!NT_SUCCESS(st) || alloc_base == NULL) {
    return kSvMaxSlabs;
  }

  const uint32_t idx = g_slab_count++;
  g_slabs[idx].base = (uint8_t*)alloc_base;
  g_slabs[idx].size = alloc_size;
  g_slabs[idx].used = 0u;
  g_slabs[idx].frozen_rx = false;
  return idx;
}

// Finds an unfrozen RW slab (never reuses a frozen RX slab!) or allocates a new RW slab.
static uint32_t FindOrCreateWritableSlabForTarget(_In_ uintptr_t target_va,
                                                  _In_ size_t needed_bytes,
                                                  _Out_ bool* out_is_near) {
  *out_is_near = false;
#if defined(_M_IX86)
  (void)target_va;
#endif

  // Only reuse slabs that have NOT been frozen RX yet (strict one-way W^X).
  for (uint32_t i = 0u; i < g_slab_count; ++i) {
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

#if defined(_M_AMD64)
  const uint32_t near_idx = TryAllocateNearSlabX64(target_va);
  if (near_idx < kSvMaxSlabs) {
    *out_is_near = true;
    return near_idx;
  }
#endif

  const uint32_t any_idx = AllocateAnySlab();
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
                                  _In_reads_(ZYDIS_MAX_OPERAND_COUNT)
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

static NTSTATUS WriteCodePatchAtomic(_In_ void* patch_addr,
                                     _In_reads_bytes_(patch_len) const uint8_t* patch_bytes,
                                     _In_ uint32_t patch_len) {
  PVOID prot_base = patch_addr;
  SIZE_T prot_size = patch_len;
  ULONG old_prot = 0u;
  NTSTATUS st = NtProtectVirtualMemory(SV_NT_CURRENT_PROCESS, &prot_base, &prot_size,
                                       PAGE_EXECUTE_READWRITE, &old_prot);
  if (!NT_SUCCESS(st)) {
    return st;
  }

  const uintptr_t addr = (uintptr_t)patch_addr;
  const uintptr_t aligned_addr = addr & ~(uintptr_t)7u;
  const uintptr_t lead = addr - aligned_addr;

  if (patch_len <= 8u && lead + patch_len <= 8u) {
    volatile uint64_t* target_qword = (volatile uint64_t*)aligned_addr;
    const uint64_t orig_val = SvAtomicLoadU64(target_qword);
    uint64_t new_val = orig_val;
    memcpy(((uint8_t*)&new_val) + lead, patch_bytes, patch_len);
    (void)SvAtomicCompareExchangeU64(target_qword, new_val, orig_val);
  } else if (patch_len <= 8u) {
    volatile uint64_t* target_qword = (volatile uint64_t*)patch_addr;
    uint64_t orig_val = 0u;
    memcpy(&orig_val, patch_addr, sizeof(orig_val));
    uint64_t new_val = orig_val;
    memcpy(&new_val, patch_bytes, patch_len);
    (void)SvAtomicCompareExchangeU64(target_qword, new_val, orig_val);
  } else {
    memcpy(patch_addr, patch_bytes, patch_len);
    SvAtomicMemoryBarrier();
  }

  ULONG ignored_prot = 0u;
  prot_base = patch_addr;
  prot_size = patch_len;
  (void)NtProtectVirtualMemory(SV_NT_CURRENT_PROCESS, &prot_base, &prot_size, old_prot,
                               &ignored_prot);
  (void)NtFlushInstructionCache(SV_NT_CURRENT_PROCESS, patch_addr, patch_len);
  return STATUS_SUCCESS;
}

static NTSTATUS CommitPendingPatchesLocked(void) {
  // Hold the thread's re-entrancy slot while freezing slabs and patching prologues so
  // our own NtProtectVirtualMemory calls never re-enter HookNtProtectVirtualMemory or
  // emit false-positive UnhookProtectText signals.
  uint32_t reent_slot = 0u;
  const bool entered_reent = SvReentrancyEnter(&reent_slot);
  NTSTATUS overall_status = STATUS_SUCCESS;

  // Step 1: Freeze every used RW slab one-way RW -> RX (permanently immutable!).
  for (uint32_t s = 0u; s < g_slab_count; ++s) {
    if (!g_slabs[s].frozen_rx) {
      NTSTATUS st = FreezeSlabExecutable(&g_slabs[s]);
      if (!NT_SUCCESS(st)) {
        for (uint32_t i = 0u; i < g_pending_count; ++i) {
          SvHookEntry* failed_entry = &g_hooks[g_pending[i].hook_index];
          if (failed_entry->orig_slot != NULL) {
            (void)SvAtomicCompareExchangePtr((void* volatile*)failed_entry->orig_slot, NULL,
                                             failed_entry->trampoline_addr);
            failed_entry->orig_slot = NULL;
          }
        }
        g_pending_count = 0u;
        if (entered_reent) {
          SvReentrancyLeave(reent_slot);
        }
        return st;
      }
    }
  }

  // Step 2: Register CFG call targets and x64 unwind tables BEFORE activating any patch.
  for (uint32_t i = 0u; i < g_pending_count; ++i) {
    const SvPendingPatch* p = &g_pending[i];
    const SvTrampolineSlab* slab = &g_slabs[p->slab_index];
    RegisterCfgCallTarget(slab, p->trampoline_addr);

#if defined(_M_AMD64)
    if (p->unwind_in_slab != NULL && g_unwind_count < kSvMaxInstalledHooks) {
      SvDynamicRuntimeFunc* dyn = &g_unwind_entries[g_unwind_count++];
      dyn->func.BeginAddress = (DWORD)((uintptr_t)p->trampoline_addr - (uintptr_t)slab->base);
      dyn->func.EndAddress =
          (DWORD)((uintptr_t)((const uint8_t*)p->trampoline_addr + p->tramp_len) -
                  (uintptr_t)slab->base);
      dyn->func.UnwindData = (DWORD)((uintptr_t)p->unwind_in_slab - (uintptr_t)slab->base);
      (void)RtlAddFunctionTable(&dyn->func, 1u, (DWORD64)(uintptr_t)slab->base);
    }
#endif
  }

  SvAtomicMemoryBarrier();

  // Step 3: Atomically patch every target prologue and record expected integrity snapshots.
  for (uint32_t i = 0u; i < g_pending_count; ++i) {
    const SvPendingPatch* p = &g_pending[i];
    SvHookEntry* entry = &g_hooks[p->hook_index];
    NTSTATUS st = WriteCodePatchAtomic(p->patch_addr, p->patch_bytes, p->patch_len);
    if (NT_SUCCESS(st)) {
      (void)SvSafeCopyBytes(entry->expected_bytes, p->target_addr, sizeof(entry->expected_bytes));
      SvAtomicStoreU32(&entry->active, 1u);
    } else {
      if (entry->orig_slot != NULL) {
        (void)SvAtomicCompareExchangePtr((void* volatile*)entry->orig_slot, NULL,
                                         entry->trampoline_addr);
        entry->orig_slot = NULL;
      }
      overall_status = st;
    }
  }

  g_pending_count = 0u;
  if (entered_reent) {
    SvReentrancyLeave(reent_slot);
  }
  return overall_status;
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

  const uint32_t current_count = SvAtomicLoadU32(&g_hook_count);
  if (current_count >= kSvMaxInstalledHooks || g_pending_count >= kSvMaxInstalledHooks) {
    UnlockEngine();
    return STATUS_NO_MEMORY;
  }

  for (uint32_t i = 0u; i < current_count; ++i) {
    if (g_hooks[i].target_addr == target_addr && SvAtomicLoadU32(&g_hooks[i].active) != 0u) {
      SvAtomicStorePtr((void* volatile*)out_trampoline, g_hooks[i].trampoline_addr);
      UnlockEngine();
      return STATUS_ALREADY_INITIALIZED;
    }
  }

  uint8_t prologue[48] = {0};
  if (!SvSafeCopyBytes(prologue, target_addr, sizeof(prologue))) {
    UnlockEngine();
    return STATUS_ACCESS_DENIED;
  }

  const uint32_t ssn_prefix_len = DetectSyscallSsnPrefix(prologue);
  uint8_t* const patch_addr = ((uint8_t*)target_addr) + ssn_prefix_len;

  const size_t reserve_bytes = 16u + kSvTrampolineSlotMaxBytes + 16u;
  bool is_near = false;
  const uint32_t slab_idx =
      FindOrCreateWritableSlabForTarget((uintptr_t)patch_addr, reserve_bytes, &is_near);
  if (slab_idx >= kSvMaxSlabs) {
    UnlockEngine();
    return STATUS_NO_MEMORY;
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
    patch_len = kSvPatchFarJmpX64Bytes;
  }
#else
  (void)relay_ptr;
  patch_len = kSvPatchNearJmpBytes;
#endif

  uint8_t* const tramp_ptr = slab->base + cursor;
  size_t tramp_len = 0u;
  const size_t tramp_cap = kSvTrampolineSlotMaxBytes;

  if (ssn_prefix_len > 0u) {
    memcpy(tramp_ptr, prologue, ssn_prefix_len);
    tramp_len += ssn_prefix_len;
  }

  const uint64_t patch_start_va = (uint64_t)(uintptr_t)patch_addr;
  uint64_t rel_targets[16] = {0};
  uint32_t rel_target_count = 0u;

  uint32_t stolen_len = 0u;
  bool has_relocated_call = false;
  while (stolen_len < patch_len) {
    const uint32_t src_off = ssn_prefix_len + stolen_len;
    if (src_off >= sizeof(prologue)) {
      UnlockEngine();
      return STATUS_NOT_SUPPORTED;
    }

    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    const ZyanStatus zs = ZydisDecoderDecodeFull(&g_decoder, prologue + src_off,
                                                 sizeof(prologue) - src_off, &ins, ops);
    if (!ZYAN_SUCCESS(zs) || ins.length == 0u || stolen_len + ins.length > kSvMaxStolenBytes) {
      UnlockEngine();
      return STATUS_NOT_SUPPORTED;
    }

#if defined(_M_AMD64)
    // In the x64 !is_near 14-byte far-jump fallback, reject prologues that end early
    // (RET / INT3 / unconditional JMP) before reaching patch_len so adjacent functions
    // or padding bytes are never overwritten.
    if (!is_near) {
      if (ins.mnemonic == ZYDIS_MNEMONIC_INT3 || ((ins.meta.category == ZYDIS_CATEGORY_RET ||
                                                   ins.meta.category == ZYDIS_CATEGORY_UNCOND_BR) &&
                                                  (stolen_len + ins.length < patch_len))) {
        UnlockEngine();
        return STATUS_NOT_SUPPORTED;
      }
    }
#endif

    const uint64_t src_va = patch_start_va + (uint64_t)stolen_len;

    // Reject relative branches whose target falls inside [patch_addr, patch_addr + patch_len)
    // (and re-check against [patch_addr, patch_addr + stolen_len) once final stolen_len is known).
    if ((ins.attributes & ZYDIS_ATTRIB_IS_RELATIVE) != 0u &&
        (ins.meta.category == ZYDIS_CATEGORY_COND_BR ||
         ins.meta.category == ZYDIS_CATEGORY_UNCOND_BR ||
         ins.meta.category == ZYDIS_CATEGORY_CALL) &&
        ins.operand_count >= 1u && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
      ZyanU64 branch_target = 0u;
      if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins, &ops[0], src_va, &branch_target))) {
        UnlockEngine();
        return STATUS_NOT_SUPPORTED;
      }
      if (branch_target >= patch_start_va && branch_target < patch_start_va + (uint64_t)patch_len) {
        UnlockEngine();
        return STATUS_NOT_SUPPORTED;
      }
      if (rel_target_count < (sizeof(rel_targets) / sizeof(rel_targets[0]))) {
        rel_targets[rel_target_count++] = (uint64_t)branch_target;
      } else {
        UnlockEngine();
        return STATUS_NOT_SUPPORTED;
      }
    }

    const uint64_t dst_va = (uint64_t)(uintptr_t)(tramp_ptr + tramp_len);
    const size_t written =
        RelocateInstruction(&ins, ops, prologue + src_off, src_va, tramp_ptr + tramp_len,
                            tramp_cap - tramp_len - 16u, dst_va, &has_relocated_call);
    if (written == 0u) {
      UnlockEngine();
      return STATUS_NOT_SUPPORTED;
    }

    tramp_len += written;
    stolen_len += ins.length;
  }

  for (uint32_t i = 0u; i < rel_target_count; ++i) {
    if (rel_targets[i] >= patch_start_va &&
        rel_targets[i] < patch_start_va + (uint64_t)stolen_len) {
      UnlockEngine();
      return STATUS_NOT_SUPPORTED;
    }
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

  uint8_t patch_bytes[16] = {0};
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

  SvHookEntry* entry = &g_hooks[current_count];
  entry->target_addr = target_addr;
  entry->patch_addr = patch_addr;
  entry->detour_addr = detour_addr;
  entry->trampoline_addr = tramp_ptr;
  entry->module_base = module_base;
  entry->orig_slot = out_trampoline;
  entry->patch_len = patch_len;
  entry->stolen_len = stolen_len;
  entry->ssn_prefix_len = ssn_prefix_len;
  entry->is_critical = is_critical ? 1u : 0u;
  entry->active = 0u;
  memcpy(entry->original_bytes, prologue, sizeof(entry->original_bytes));
  entry->name = name;
  SvAtomicStoreU32(&g_hook_count, current_count + 1u);

  SvPendingPatch* pending = &g_pending[g_pending_count++];
  pending->hook_index = current_count;
  pending->slab_index = slab_idx;
  pending->target_addr = target_addr;
  pending->patch_addr = patch_addr;
  pending->trampoline_addr = tramp_ptr;
  pending->patch_len = patch_len;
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
  const uint32_t count = SvAtomicLoadU32(&g_hook_count);
  for (uint32_t i = 0u; i < count; ++i) {
    if (g_hooks[i].module_base == module_base) {
      SvAtomicStoreU32(&g_hooks[i].active, 0u);
      if (g_hooks[i].orig_slot != NULL) {
        (void)SvAtomicCompareExchangePtr((void* volatile*)g_hooks[i].orig_slot, NULL,
                                         g_hooks[i].trampoline_addr);
        g_hooks[i].orig_slot = NULL;
      }
      g_hooks[i].module_base = NULL;
      g_hooks[i].target_addr = NULL;
    }
  }
  UnlockEngine();
}

_Use_decl_annotations_ uint32_t SvTrampolineVerifyIntegrity(bool critical_only,
                                                            const char** out_first_name) {
  if (out_first_name != NULL) {
    *out_first_name = NULL;
  }
  const uint32_t count = SvAtomicLoadU32(&g_hook_count);
  uint32_t tampered = 0u;
  for (uint32_t i = 0u; i < count; ++i) {
    if (SvAtomicLoadU32(&g_hooks[i].active) == 0u || g_hooks[i].target_addr == NULL) {
      continue;
    }
    if (critical_only && g_hooks[i].is_critical == 0u) {
      continue;
    }
    uint8_t live_bytes[16] = {0};
    if (!SvSafeCopyBytes(live_bytes, g_hooks[i].target_addr, sizeof(live_bytes))) {
      if (tampered == 0u && out_first_name != NULL) {
        *out_first_name = g_hooks[i].name;
      }
      ++tampered;
      continue;
    }
    if (memcmp(live_bytes, g_hooks[i].expected_bytes, sizeof(live_bytes)) != 0) {
      if (tampered == 0u && out_first_name != NULL) {
        *out_first_name = g_hooks[i].name;
      }
      ++tampered;
    }
  }
  return tampered;
}

uint32_t SvTrampolineGetInstalledCount(void) {
  const uint32_t count = SvAtomicLoadU32(&g_hook_count);
  uint32_t active = 0u;
  for (uint32_t i = 0u; i < count; ++i) {
    if (SvAtomicLoadU32(&g_hooks[i].active) != 0u) {
      ++active;
    }
  }
  return active;
}
