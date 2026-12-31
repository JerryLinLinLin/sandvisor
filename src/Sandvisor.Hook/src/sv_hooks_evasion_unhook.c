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
#include "sv_module_hooks.h"
#include "sv_ntapi.h"
#include "sv_rate_limit.h"
#include "sv_reentrancy.h"
#include "sv_ring.h"
#include "sv_seh.h"
#include "sv_syscall_ic.h"
#include "sv_tlv_encoder.h"
#include "sv_trampoline.h"

// ---------------------------------------------------------------------------
// Unhook, ETW (All 5 Exports) & AMSI Integrity Verifier (Zero Dedicated Thread)
// ---------------------------------------------------------------------------

enum {
  kSvObjectTypeInformationClass = 2u,
  kSvObjectTypesInformationClass = 3u,
  kSvSetupDiEnumRateLimitSlot = 12u,
  kSvGdiObjDc = 3u,
  kSvGdiObjMemDc = 10u,
  kSvRopSrcCopy = 0x00CC0020u,
  kSvRopMask24 = 0x00FFFFFFu,
};

// Minimal Windows EVENT_TRACE_PROPERTIES header layout for safe cross-arch LoggerNameOffset reads.
typedef struct SvEventTraceProperties {
  uint32_t wnode_buffer_size;
  uint32_t wnode_provider_id;
  uint64_t wnode_historical_context;
  int64_t wnode_timestamp;
  GUID wnode_guid;
  uint32_t wnode_client_context;
  uint32_t wnode_flags;
  uint32_t buffer_size;
  uint32_t minimum_buffers;
  uint32_t maximum_buffers;
  uint32_t maximum_file_size;
  uint32_t log_file_mode;
  uint32_t flush_timer;
  uint32_t enable_flags;
  int32_t age_limit;
  uint32_t number_of_buffers;
  uint32_t free_buffers;
  uint32_t events_lost;
  uint32_t buffers_written;
  uint32_t log_buffers_lost;
  uint32_t real_time_buffers_lost;
  uintptr_t logger_thread_id;
  uint32_t log_file_name_offset;
  uint32_t logger_name_offset;
} SvEventTraceProperties;

#if defined(_M_AMD64)
_Static_assert(offsetof(SvEventTraceProperties, logger_name_offset) == 0x74u,
               "x64 EVENT_TRACE_PROPERTIES.LoggerNameOffset must be +0x74");
#else
_Static_assert(offsetof(SvEventTraceProperties, logger_name_offset) == 0x70u,
               "x86 EVENT_TRACE_PROPERTIES.LoggerNameOffset must be +0x70");
#endif
_Static_assert(sizeof(SvEventTraceProperties) == 0x78u,
               "EVENT_TRACE_PROPERTIES size must be 0x78 on both x64 and x86");

typedef DWORD(WINAPI* SvGetObjectTypeFn)(_In_ HGDIOBJ h);
typedef HWND(WINAPI* SvWindowFromDcFn)(_In_ HDC hdc);
typedef HWND(WINAPI* SvGetDesktopWindowFn)(void);

static void* volatile g_fn_gdi32_get_object_type = NULL;
static void* volatile g_fn_user32_window_from_dc = NULL;
static void* volatile g_fn_user32_get_desktop_window = NULL;

__declspec(noinline) static PVOID ResolveLoadedDllExport(_In_z_ PCWSTR dll_name,
                                                         _In_z_ const char* export_name) {
  UNICODE_STRING mod_us = {0};
  RtlInitUnicodeString(&mod_us, dll_name);
  PVOID mod_base = NULL;
  if (!NT_SUCCESS(LdrGetDllHandle(NULL, NULL, &mod_us, &mod_base)) || mod_base == NULL) {
    return NULL;
  }
  SvPeExportInfo exp = {0};
  if (!SvPeGetExportInfo(mod_base, &exp)) {
    return NULL;
  }
  return SvPeResolveExport(mod_base, &exp, export_name);
}

__declspec(noinline) static bool IsDesktopScreenCaptureBitBlt(_In_opt_ HDC hdc_dst,
                                                              _In_opt_ HDC hdc_src) {
  if (hdc_dst == NULL || hdc_src == NULL) {
    return false;
  }

  SvGetObjectTypeFn fn_get_obj_type =
      (SvGetObjectTypeFn)SvAtomicLoadPtr(&g_fn_gdi32_get_object_type);
  if (fn_get_obj_type == NULL) {
    PVOID resolved = ResolveLoadedDllExport(L"gdi32.dll", "GetObjectType");
    if (resolved != NULL) {
      SvAtomicStorePtr(&g_fn_gdi32_get_object_type, resolved);
      fn_get_obj_type = (SvGetObjectTypeFn)resolved;
    }
  }

  SvWindowFromDcFn fn_window_from_dc =
      (SvWindowFromDcFn)SvAtomicLoadPtr(&g_fn_user32_window_from_dc);
  if (fn_window_from_dc == NULL) {
    PVOID resolved = ResolveLoadedDllExport(L"user32.dll", "WindowFromDC");
    if (resolved != NULL) {
      SvAtomicStorePtr(&g_fn_user32_window_from_dc, resolved);
      fn_window_from_dc = (SvWindowFromDcFn)resolved;
    }
  }

  SvGetDesktopWindowFn fn_get_desktop =
      (SvGetDesktopWindowFn)SvAtomicLoadPtr(&g_fn_user32_get_desktop_window);
  if (fn_get_desktop == NULL) {
    PVOID resolved = ResolveLoadedDllExport(L"user32.dll", "GetDesktopWindow");
    if (resolved != NULL) {
      SvAtomicStorePtr(&g_fn_user32_get_desktop_window, resolved);
      fn_get_desktop = (SvGetDesktopWindowFn)resolved;
    }
  }

  // Fail closed to no signal if any helper export is unresolved.
  if (fn_get_obj_type == NULL || fn_window_from_dc == NULL || fn_get_desktop == NULL) {
    return false;
  }

  if (fn_get_obj_type((HGDIOBJ)hdc_src) != kSvGdiObjDc ||
      fn_get_obj_type((HGDIOBJ)hdc_dst) != kSvGdiObjMemDc) {
    return false;
  }

  HWND src_hwnd = fn_window_from_dc(hdc_src);
  return (src_hwnd == NULL) || (src_hwnd == fn_get_desktop());
}

__declspec(noinline) static uint16_t ReadTracePropertiesLoggerName(
    _In_opt_ const void* properties, _Out_writes_bytes_to_(out_cap, return) char* out_buf,
    _In_ size_t out_cap) {
  if (properties == NULL || out_buf == NULL || out_cap == 0u) {
    return 0u;
  }

  SvEventTraceProperties props = {0};
  if (!SvSafeCopyBytes(&props, properties, sizeof(props))) {
    return 0u;
  }

  const uint32_t min_header_bytes =
      (uint32_t)(offsetof(SvEventTraceProperties, logger_name_offset) + sizeof(uint32_t));
  const uint32_t buf_size = props.wnode_buffer_size;
  const uint32_t name_off = props.logger_name_offset;
  if (buf_size < min_header_bytes || buf_size > 65536u || name_off < min_header_bytes ||
      name_off >= buf_size) {
    return 0u;
  }

  const uint32_t avail_bytes = buf_size - name_off;
  if (avail_bytes < (uint32_t)sizeof(uint16_t)) {
    return 0u;
  }

  const uintptr_t base_va = (uintptr_t)properties;
  if (base_va + (uintptr_t)name_off <= base_va) {
    return 0u;
  }

  size_t max_chars = (size_t)(avail_bytes / (uint32_t)sizeof(uint16_t));
  if (max_chars > 128u) {
    max_chars = 128u;
  }

  uint16_t wide_tmp[128] = {0};
  size_t wide_chars = 0u;
  const uint16_t* name_ptr = (const uint16_t*)(base_va + (uintptr_t)name_off);
  if (!SvSafeReadWideString(name_ptr, wide_tmp, max_chars, &wide_chars, NULL) ||
      wide_chars == 0u) {
    return 0u;
  }

  return (uint16_t)SvUtf16ToUtf8(wide_tmp, wide_chars, out_buf, out_cap, NULL);
}

static bool IsGuidZero(_In_ const GUID* g) {
  const uint8_t* p = (const uint8_t*)g;
  uint8_t acc = 0u;
  for (size_t i = 0u; i < sizeof(GUID); ++i) {
    acc |= p[i];
  }
  return acc == 0u;
}

static bool IsSystemTraceControlGuid(_In_ const GUID* g) {
  // {9E814AAD-3204-11D2-9A82-006008A86939} (NT Kernel Logger)
  static const GUID kSystemTraceGuid = {
      0x9E814AADu, 0x3204u, 0x11D2u, {0x9Au, 0x82u, 0x00u, 0x60u, 0x08u, 0xA8u, 0x69u, 0x39u}};
  return memcmp(g, &kSystemTraceGuid, sizeof(GUID)) == 0;
}

__declspec(noinline) static uint16_t ResolveEtwStopTargetNamePreCall(
    _In_ ULONG64 trace_handle, _In_opt_ const void* properties,
    _In_opt_ void* control_trace_fn_raw,
    _Out_writes_bytes_to_(out_cap, return) char* out_buf, _In_ size_t out_cap) {
  typedef ULONG(WINAPI * LocalControlTraceWFn)(_In_ ULONG64, _In_opt_ LPCWSTR, _Inout_ PVOID,
                                               _In_ ULONG);
  if (properties == NULL || out_buf == NULL || out_cap <= 1u) {
    return 0u;
  }

  SvEventTraceProperties props = {0};
  if (!SvSafeCopyBytes(&props, properties, sizeof(props))) {
    return 0u;
  }

  if (IsSystemTraceControlGuid(&props.wnode_guid)) {
    static const char kKernelLogger[] = "NT Kernel Logger";
    size_t written = 0u;
    while (written + 1u < out_cap && kKernelLogger[written] != '\0') {
      out_buf[written] = kKernelLogger[written];
      written++;
    }
    out_buf[written] = '\0';
    return (uint16_t)written;
  }

  if (control_trace_fn_raw == NULL || (trace_handle == 0u && IsGuidZero(&props.wnode_guid))) {
    return 0u;
  }

  // Read-only EVENT_TRACE_CONTROL_QUERY (0) into a small stack buffer (~632 B) resolves
  // the session name even when the caller passes a bare 0x78-byte buffer or gets ACCESS_DENIED.
  struct {
    SvEventTraceProperties hdr;
    uint16_t name_buf[256];
  } query = {0};
  query.hdr.wnode_buffer_size = (uint32_t)sizeof(query);
  query.hdr.wnode_guid = props.wnode_guid;
  query.hdr.wnode_flags = 0x00020000u;  // WNODE_FLAG_TRACED_GUID
  query.hdr.logger_name_offset = (uint32_t)sizeof(SvEventTraceProperties);

  LocalControlTraceWFn control_trace_fn = (LocalControlTraceWFn)control_trace_fn_raw;
  const ULONG qres = control_trace_fn(trace_handle, NULL, &query, 0u);
  if (qres != 0u && qres != 234u /* ERROR_MORE_DATA */) {
    return 0u;
  }
  if (query.hdr.wnode_buffer_size > (uint32_t)sizeof(query)) {
    query.hdr.wnode_buffer_size = (uint32_t)sizeof(query);
  }

  return ReadTracePropertiesLoggerName(&query, out_buf, out_cap);
}

static volatile uint32_t g_last_reported_tampered_hooks = 0u;
static volatile uint32_t g_etw_tamper_mask = 0u;
static volatile uint32_t g_amsi_tamper_mask = 0u;
static volatile uint32_t g_hwbp_reported_mask = 0u;

static bool MarkBitOnce(_Inout_ volatile uint32_t* mask_ptr, _In_ uint32_t bit) {
  for (;;) {
    const uint32_t cur = SvAtomicLoadU32(mask_ptr);
    if ((cur & bit) != 0u) {
      return false;
    }
    if (SvAtomicCompareExchangeU32(mask_ptr, cur | bit, cur) == cur) {
      return true;
    }
  }
}

__declspec(noinline) static bool IsEvasionCallbackUnbackedExec(_In_opt_ const void* addr) {
  if (addr == NULL) {
    return false;
  }
  SvCallerInfo info = {0};
  SvClassifyCallerAddressNoWalk(addr, &info);
  return info.trust_tier == kSvCallerTrustUnbackedExec;
}

static bool LooksLikePatchedEtwPrologue(_In_reads_bytes_(8) const uint8_t live[8],
                                        _In_reads_bytes_(8) const uint8_t orig[8]) {
  if (memcmp(live, orig, 8u) == 0) {
    return false;
  }
  // Classic ETW bypass patches: `ret` (0xC3), `ret imm16` (0xC2),
  // `xor eax, eax; ret` (33 C0 C3 / 31 C0 C3), `xor rax, rax; ret` (48 33 C0 C3).
  if (live[0] == 0xC3u || live[0] == 0xC2u) {
    return true;
  }
  if ((live[0] == 0x33u || live[0] == 0x31u) && live[1] == 0xC0u && live[2] == 0xC3u) {
    return true;
  }
  if (live[0] == 0x48u && (live[1] == 0x33u || live[1] == 0x31u) && live[2] == 0xC0u &&
      live[3] == 0xC3u) {
    return true;
  }
  return true;  // Any live modification to ntdll ETW entry is suspicious.
}

__declspec(noinline) static void EmitEtwTamperReport(_In_ const SvCallerInfo* caller,
                                                     _In_z_ const char* symbol_name,
                                                     _In_reads_bytes_(8)
                                                         const uint8_t live_bytes[8]) {
  SvRingIncrementUnhookDetected();
  const uint16_t name_len = (uint16_t)SvAsciiLen(symbol_name, 64u);
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddUtf8(&tlv, 0u, symbol_name, name_len);
  (void)SvTlvAddBytesPreview(&tlv, 1u, live_bytes, 8u, 8u);
  const void* eff_detail = (caller->module_len > 0u) ? caller->caller_module : NULL;
  const uint16_t eff_detail_len = (caller->module_len > 0u) ? caller->module_len : 0u;
  (void)SvRingPublishApiEventTlv(kSvApiEtwEventWritePatched, kSvApiCatUnhook,
                                 (uint16_t)(kSvEventFlagUnhookSuspicious | tlv.flags), 1,
                                 caller->trust_tier, caller->caller_rva, (uint64_t)live_bytes[0],
                                 tlv.buf, tlv.len, eff_detail, eff_detail_len);
  (void)SvRingPublishSecuritySignal(kSvSignalEtwEventWritePatched, kSvSeverityCritical, 95u,
                                    caller->trust_tier, caller->caller_rva, (uint64_t)live_bytes[0],
                                    symbol_name, name_len);
}

_Use_decl_annotations_ void SvVerifyHookIntegrity(const SvCallerInfo* caller, bool force) {
  if (!SvRingIsActive()) {
    return;
  }

  // 1. Verify critical ntdll hook prologues.
  const char* tampered_name = NULL;
  const uint32_t tampered = SvTrampolineVerifyIntegrity(true, &tampered_name);
  if (tampered > 0u) {
    const uint32_t prev = SvAtomicLoadU32(&g_last_reported_tampered_hooks);
    if (force || tampered != prev) {
      SvAtomicStoreU32(&g_last_reported_tampered_hooks, tampered);
      SvRingIncrementUnhookDetected();
      const char* detail = tampered_name;
      const uint16_t dlen = (detail != NULL) ? (uint16_t)SvAsciiLen(detail, 64u) : 0u;
      (void)SvRingPublishEvent(kSvApiUnhookIntegrityViolation, kSvApiCatUnhook,
                               (uint16_t)kSvEventFlagUnhookSuspicious, (int32_t)tampered,
                               caller->trust_tier, caller->caller_rva, (uint64_t)tampered, detail,
                               dlen, NULL, 0u, NULL, 0u);
      (void)SvRingPublishSecuritySignal(kSvSignalHookTamperedOrUnhooked, kSvSeverityCritical, 95u,
                                        caller->trust_tier, caller->caller_rva, (uint64_t)tampered,
                                        detail, dlen);
    }
  }

  // 2. Verify all 5 ntdll ETW entry prologues against startup snapshots.
  const SvIntegrityGuardSlot* etw_slots = NULL;
  uint32_t etw_count = 0u;
  SvModuleGetEtwGuardSlots(&etw_slots, &etw_count);
  if (etw_slots != NULL) {
    const uint32_t limit = (etw_count <= kSvMaxEtwGuardSlots) ? etw_count : kSvMaxEtwGuardSlots;
    for (uint32_t i = 0u; i < limit; ++i) {
      const SvIntegrityGuardSlot* slot = &etw_slots[i];
      if (!slot->valid || slot->addr == NULL || slot->name == NULL) {
        continue;
      }
      uint8_t live_etw[8] = {0};
      if (SvSafeCopyBytes(live_etw, slot->addr, sizeof(live_etw)) &&
          LooksLikePatchedEtwPrologue(live_etw, slot->orig_bytes)) {
        const uint32_t bit = 1u << i;
        if (force || MarkBitOnce(&g_etw_tamper_mask, bit)) {
          EmitEtwTamperReport(caller, slot->name, live_etw);
        }
      }
    }
  }

  // 3. Verify all 4 amsi.dll export 32-byte snapshots when amsi.dll is loaded.
  SvAmsiGuardSnapshot amsi_snap;
  if (SvModuleGetAmsiGuardSnapshot(&amsi_snap) && amsi_snap.slot_count > 0u) {
    const uint32_t limit = (amsi_snap.slot_count <= kSvMaxAmsiGuardSlots) ? amsi_snap.slot_count
                                                                          : kSvMaxAmsiGuardSlots;
    for (uint32_t i = 0u; i < limit; ++i) {
      const SvIntegrityGuardSlot* aslot = &amsi_snap.slots[i];
      if (!aslot->valid || aslot->addr == NULL || aslot->snap_len < 8u ||
          aslot->snap_len > kSvMaxGuardSnapBytes) {
        continue;
      }
      uint8_t live_amsi[kSvMaxGuardSnapBytes] = {0};
      const bool read_ok = SvSafeCopyBytes(live_amsi, aslot->addr, aslot->snap_len);
      const bool tampered_amsi =
          !read_ok || (memcmp(live_amsi, aslot->orig_bytes, aslot->snap_len) != 0);
      if (tampered_amsi) {
        SvAmsiGuardSnapshot recheck;
        if (SvModuleGetAmsiGuardSnapshot(&recheck) && recheck.generation == amsi_snap.generation) {
          const uint32_t bit = 1u << i;
          if (force || MarkBitOnce(&g_amsi_tamper_mask, bit)) {
            SvRingIncrementUnhookDetected();
            const char* name = (aslot->name != NULL) ? aslot->name : "amsi!AmsiScanBuffer";
            const uint16_t nlen = (uint16_t)SvAsciiLen(name, 48u);
            (void)SvRingPublishSecuritySignal(kSvSignalAmsiTampered, kSvSeverityCritical, 96u,
                                              caller->trust_tier, caller->caller_rva,
                                              read_ok ? (uint64_t)live_amsi[0] : 0u, name, nlen);
          }
        }
      }
    }
  }

  // 4. Verify x64 ProcessInstrumentationCallback watchdog (0F 05 probe).
  SvSyscallIcVerifyWatchdog(caller);
}

bool SvMarkAmsiProtectTamperOnce(void) {
  return MarkBitOnce(&g_amsi_tamper_mask, 0x10u);
}

// Inspects CONTEXT debug registers (Dr0..Dr3 + Dr7) for patchless HWBP/VEH bypasses targeting
// ntdll ETW exports, amsi.dll, or our own hook image / trampoline slabs.
// Uses strict `== CONTEXT_DEBUG_REGISTERS` (NOT `& != 0`!) because CONTEXT_DEBUG_REGISTERS
// includes the architecture bitmask (CONTEXT_AMD64 / CONTEXT_i386).
__declspec(noinline) static void ReportContextHwbpHit(_In_ const void* ret_addr,
                                                      _In_ uint32_t dedup_bit,
                                                      _In_ SvSignalCode signal_code,
                                                      _In_ uint16_t score, _In_ uint64_t dr_va,
                                                      _In_z_ const char* tag) {
  if (!MarkBitOnce(&g_hwbp_reported_mask, dedup_bit)) {
    return;
  }
  SvRingIncrementUnhookDetected();
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  const uint16_t tag_len = (uint16_t)SvAsciiLen(tag, 48u);
  (void)SvRingPublishSecuritySignal(signal_code, kSvSeverityCritical, score, caller.trust_tier,
                                    caller.caller_rva, dr_va, tag, tag_len);
}

_Use_decl_annotations_ void SvCheckContextHwbpTamper(const CONTEXT* context, bool is_self_proc,
                                                     const void* ret_addr) {
  if (context == NULL || !SvRingIsActive()) {
    return;
  }

  uint32_t ctx_flags = 0u;
  if (!SvSafeReadU32(&context->ContextFlags, &ctx_flags) ||
      ((ctx_flags & (uint32_t)CONTEXT_DEBUG_REGISTERS) != (uint32_t)CONTEXT_DEBUG_REGISTERS)) {
    return;
  }

  uint64_t dr7 = 0u;
#if defined(_M_AMD64)
  if (!SvSafeReadU64(&context->Dr7, &dr7)) {
    return;
  }
#else
  uint32_t dr7_32 = 0u;
  if (!SvSafeReadU32(&context->Dr7, &dr7_32)) {
    return;
  }
  dr7 = (uint64_t)dr7_32;
#endif
  if ((dr7 & 0xFFULL) == 0ULL) {
    return;
  }

  uint64_t dr_vals[4] = {0u, 0u, 0u, 0u};
#if defined(_M_AMD64)
  const void* const dr_ptrs[4] = {&context->Dr0, &context->Dr1, &context->Dr2, &context->Dr3};
  for (uint32_t i = 0u; i < 4u; ++i) {
    if ((dr7 & (0x3ULL << (i * 2u))) != 0ULL) {
      (void)SvSafeReadU64(dr_ptrs[i], &dr_vals[i]);
    }
  }
#else
  const void* const dr_ptrs[4] = {&context->Dr0, &context->Dr1, &context->Dr2, &context->Dr3};
  for (uint32_t i = 0u; i < 4u; ++i) {
    if ((dr7 & (0x3ULL << (i * 2u))) != 0ULL) {
      uint32_t v32 = 0u;
      if (SvSafeReadU32(dr_ptrs[i], &v32)) {
        dr_vals[i] = (uint64_t)v32;
      }
    }
  }
#endif

  const SvIntegrityGuardSlot* etw_slots = NULL;
  uint32_t etw_count = 0u;
  SvModuleGetEtwGuardSlots(&etw_slots, &etw_count);
  if (etw_count > kSvMaxEtwGuardSlots) {
    etw_count = kSvMaxEtwGuardSlots;
  }

  SvAmsiGuardSnapshot amsi_snap;
  const bool have_amsi = SvModuleGetAmsiGuardSnapshot(&amsi_snap);

  uintptr_t self_start = 0u;
  uintptr_t self_end = 0u;
  if (is_self_proc) {
    SvModuleHooksGetSelfRange(&self_start, &self_end);
  }

  for (uint32_t i = 0u; i < 4u; ++i) {
    const uint64_t dr_va = dr_vals[i];
    if (dr_va < 0x10000ULL) {
      continue;
    }

    // 1. Check ntdll ETW export spans (NtTraceEvent=32B, EtwEventWrite*=128B).
    bool matched = false;
    if (etw_slots != NULL) {
      for (uint32_t e = 0u; e < etw_count; ++e) {
        if (!etw_slots[e].valid || etw_slots[e].addr == NULL) {
          continue;
        }
        const uint64_t fn_start = (uint64_t)(uintptr_t)etw_slots[e].addr;
        const uint64_t span = (etw_slots[e].span_bytes > 0u) ? (uint64_t)etw_slots[e].span_bytes
                                                             : 32ULL;
        if (dr_va >= fn_start && (dr_va - fn_start) < span) {
          const char* nm = (etw_slots[e].name != NULL) ? etw_slots[e].name : "ntdll!EtwEventWrite";
          ReportContextHwbpHit(ret_addr, 1u << e, kSvSignalEtwEventWritePatched, 95u, dr_va, nm);
          matched = true;
          break;
        }
      }
    }
    if (matched) {
      continue;
    }

    // 2. Check amsi.dll specific guard slots first, then full loaded amsi.dll image range.
    if (have_amsi) {
      for (uint32_t a = 0u; a < amsi_snap.slot_count && a < kSvMaxAmsiGuardSlots; ++a) {
        const SvIntegrityGuardSlot* aslot = &amsi_snap.slots[a];
        if (!aslot->valid || aslot->addr == NULL) {
          continue;
        }
        const uint64_t fn_start = (uint64_t)(uintptr_t)aslot->addr;
        const uint64_t span = (aslot->span_bytes > 0u) ? (uint64_t)aslot->span_bytes : 64ULL;
        if (dr_va >= fn_start && (dr_va - fn_start) < span) {
          const char* nm = (aslot->name != NULL) ? aslot->name : "amsi!AmsiScanBuffer";
          ReportContextHwbpHit(ret_addr, 1u << (8u + a), kSvSignalAmsiTampered, 96u, dr_va, nm);
          matched = true;
          break;
        }
      }
      if (!matched && amsi_snap.amsi_base != 0u && amsi_snap.amsi_end > amsi_snap.amsi_base &&
          dr_va >= (uint64_t)amsi_snap.amsi_base && dr_va < (uint64_t)amsi_snap.amsi_end) {
        ReportContextHwbpHit(ret_addr, 1u << 12u, kSvSignalAmsiTampered, 96u, dr_va, "amsi.dll");
        matched = true;
      }
    }
    if (matched) {
      continue;
    }

    // 3. Check self module image & trampoline slabs strictly when targeting the current process.
    if (is_self_proc) {
      const bool in_self =
          (self_start != 0u && self_end > self_start && dr_va >= (uint64_t)self_start &&
           dr_va < (uint64_t)self_end);
      if (in_self || SvTrampolineOverlapsAnySlab((uintptr_t)dr_va, 0u)) {
        ReportContextHwbpHit(ret_addr, 1u << 16u, kSvSignalHookTamperedOrUnhooked, 96u, dr_va,
                             "hwbp:guard");
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Function Pointer Typedefs & Slots (40 Anti-Evasion, Input, Service, ETW APIs)
// ---------------------------------------------------------------------------

typedef NTSTATUS(NTAPI* SvLdrLoadDllFn)(_In_opt_ PWSTR path, _In_opt_ PULONG flags,
                                        _In_ PUNICODE_STRING module_name, _Out_ PVOID* handle);

typedef NTSTATUS(NTAPI* SvLdrGetProcAddrFn)(_In_ PVOID module, _In_opt_ PANSI_STRING name,
                                            _In_ ULONG ordinal, _Out_ PVOID* proc_addr);

typedef NTSTATUS(NTAPI* SvNtQuerySysInfoFn)(_In_ ULONG info_class, _Out_ PVOID info,
                                            _In_ ULONG length, _Out_opt_ PULONG ret_len);

typedef NTSTATUS(NTAPI* SvNtQueryInfoProcFn)(_In_ HANDLE proc, _In_ ULONG info_class,
                                             _Out_ PVOID info, _In_ ULONG length,
                                             _Out_opt_ PULONG ret_len);

typedef NTSTATUS(NTAPI* SvNtSetInfoThreadFn)(_In_ HANDLE thread, _In_ ULONG info_class,
                                             _In_ PVOID info, _In_ ULONG length);

typedef NTSTATUS(NTAPI* SvNtDelayExecFn)(_In_ BOOLEAN alertable,
                                         _In_ PLARGE_INTEGER delay_interval);

typedef UINT(WINAPI* SvGetSysFirmwareTableFn)(_In_ DWORD provider, _In_ DWORD table_id,
                                              _Out_opt_ PVOID buffer, _In_ DWORD buffer_size);

typedef BOOL(WINAPI* SvIsDebuggerPresentFn)(void);

typedef BOOL(WINAPI* SvCheckRemoteDebuggerFn)(_In_ HANDLE process, _Out_ PBOOL present);

typedef VOID(WINAPI* SvOutputDebugStringWFn)(_In_opt_ LPCWSTR output_str);

typedef DWORD(WINAPI* SvGetEnvVarWFn)(_In_opt_ LPCWSTR name, _Out_opt_ LPWSTR buffer,
                                      _In_ DWORD size);

typedef BOOL(WINAPI* SvGetVolumeInfoWFn)(_In_opt_ LPCWSTR root_path, _Out_opt_ LPWSTR vol_name,
                                         _In_ DWORD vol_size, _Out_opt_ LPDWORD serial_num,
                                         _Out_opt_ LPDWORD max_comp_len, _Out_opt_ LPDWORD fs_flags,
                                         _Out_opt_ LPWSTR fs_name, _In_ DWORD fs_size);

typedef BOOL(WINAPI* SvGetDiskFreeSpaceExWFn)(_In_opt_ LPCWSTR dir_name,
                                              _Out_opt_ PULARGE_INTEGER free_avail,
                                              _Out_opt_ PULARGE_INTEGER total_bytes,
                                              _Out_opt_ PULARGE_INTEGER total_free);

typedef VOID(WINAPI* SvGetSystemInfoFn)(_Out_ LPSYSTEM_INFO sys_info);

typedef BOOL(WINAPI* SvGlobalMemStatusExFn)(_Inout_ LPMEMORYSTATUSEX buffer);

typedef int(WINAPI* SvGetSystemMetricsFn)(_In_ int index);

typedef BOOL(WINAPI* SvEnumDisplayDevicesWFn)(_In_opt_ LPCWSTR device, _In_ DWORD dev_num,
                                              _Inout_ PVOID display_device, _In_ DWORD flags);

typedef BOOL(WINAPI* SvGetLastInputInfoFn)(_Inout_ PVOID plii);

typedef BOOL(WINAPI* SvGetCursorPosFn)(_Out_ LPPOINT pt);

typedef HWND(WINAPI* SvFindWindowWFn)(_In_opt_ LPCWSTR class_name, _In_opt_ LPCWSTR window_name);

typedef HWND(WINAPI* SvGetForegroundWindowFn)(void);

typedef HHOOK(WINAPI* SvSetWindowsHookExWFn)(_In_ int id_hook, _In_ HOOKPROC fn,
                                             _In_opt_ HINSTANCE mod, _In_ DWORD thread_id);

typedef HHOOK(WINAPI* SvSetWindowsHookExAFn)(_In_ int id_hook, _In_ HOOKPROC fn,
                                             _In_opt_ HINSTANCE mod, _In_ DWORD thread_id);

typedef SHORT(WINAPI* SvGetAsyncKeyStateFn)(_In_ int vkey);

typedef HANDLE(WINAPI* SvGetClipboardDataFn)(_In_ UINT format);

typedef HANDLE(WINAPI* SvSetClipboardDataFn)(_In_ UINT format, _In_opt_ HANDLE mem);

typedef BOOL(WINAPI* SvBitBltFn)(_In_ HDC hdc, _In_ int x, _In_ int y, _In_ int cx, _In_ int cy,
                                 _In_opt_ HDC hdc_src, _In_ int x1, _In_ int y1, _In_ DWORD rop);

typedef BOOL(WINAPI* SvWtsQuerySessionInfoWFn)(_In_ HANDLE server, _In_ DWORD session_id,
                                               _In_ ULONG info_class, _Out_ LPWSTR* buffer,
                                               _Out_ DWORD* bytes_returned);

typedef ULONG(WINAPI* SvGetAdaptersAddressesFn)(_In_ ULONG family, _In_ ULONG flags,
                                                _In_opt_ PVOID reserved,
                                                _Out_opt_ PVOID adapter_addrs,
                                                _Inout_ PULONG size_ptr);

typedef PVOID(WINAPI* SvOpenSCManagerWFn)(_In_opt_ LPCWSTR machine, _In_opt_ LPCWSTR database,
                                          _In_ DWORD desired_access);

typedef PVOID(WINAPI* SvOpenServiceWFn)(_In_ PVOID sc_manager, _In_ LPCWSTR service_name,
                                        _In_ DWORD desired_access);

typedef PVOID(WINAPI* SvCreateServiceWFn)(_In_ PVOID sc_manager, _In_ LPCWSTR service_name,
                                          _In_opt_ LPCWSTR display_name, _In_ DWORD desired_access,
                                          _In_ DWORD service_type, _In_ DWORD start_type,
                                          _In_ DWORD error_control, _In_opt_ LPCWSTR binary_path,
                                          _In_opt_ LPCWSTR load_order_group,
                                          _Out_opt_ LPDWORD tag_id, _In_opt_ LPCWSTR dependencies,
                                          _In_opt_ LPCWSTR start_name, _In_opt_ LPCWSTR password);

typedef PVOID(WINAPI* SvCreateServiceAFn)(_In_ PVOID sc_manager, _In_ LPCSTR service_name,
                                          _In_opt_ LPCSTR display_name, _In_ DWORD desired_access,
                                          _In_ DWORD service_type, _In_ DWORD start_type,
                                          _In_ DWORD error_control, _In_opt_ LPCSTR binary_path,
                                          _In_opt_ LPCSTR load_order_group,
                                          _Out_opt_ LPDWORD tag_id, _In_opt_ LPCSTR dependencies,
                                          _In_opt_ LPCSTR start_name, _In_opt_ LPCSTR password);

typedef BOOL(WINAPI* SvChangeServiceConfigWFn)(
    _In_ PVOID service, _In_ DWORD service_type, _In_ DWORD start_type, _In_ DWORD error_control,
    _In_opt_ LPCWSTR binary_path, _In_opt_ LPCWSTR load_order_group, _Out_opt_ LPDWORD tag_id,
    _In_opt_ LPCWSTR dependencies, _In_opt_ LPCWSTR start_name, _In_opt_ LPCWSTR password,
    _In_opt_ LPCWSTR display_name);

typedef BOOL(WINAPI* SvStartServiceWFn)(_In_ PVOID service, _In_ DWORD num_args,
                                        _In_opt_ LPCWSTR* args);

typedef BOOL(WINAPI* SvDeleteServiceFn)(_In_ PVOID service);

typedef ULONG(WINAPI* SvControlTraceWFn)(_In_ ULONG64 trace_handle, _In_opt_ LPCWSTR instance_name,
                                         _Inout_ PVOID properties, _In_ ULONG control_code);

typedef ULONG(WINAPI* SvStopTraceWFn)(_In_ ULONG64 trace_handle, _In_opt_ LPCWSTR instance_name,
                                      _Inout_ PVOID properties);

typedef BOOL(WINAPI* SvCredEnumerateWFn)(_In_opt_ LPCWSTR filter, _In_ DWORD flags,
                                         _Out_ DWORD* count, _Out_ PVOID* credentials);

typedef BOOL(WINAPI* SvImpersonateLoggedOnUserFn)(_In_ HANDLE token);

typedef BOOL(WINAPI* SvCreateProcessWithLogonWFn)(
    _In_ LPCWSTR username, _In_opt_ LPCWSTR domain, _In_ LPCWSTR password, _In_ DWORD logon_flags,
    _In_opt_ LPCWSTR app_name, _Inout_opt_ LPWSTR cmd_line, _In_ DWORD creation_flags,
    _In_opt_ LPVOID env, _In_opt_ LPCWSTR current_dir, _In_ LPSTARTUPINFOW si,
    _Out_ LPPROCESS_INFORMATION pi);

typedef BOOL(WINAPI* SvCreateProcessWithTokenWFn)(
    _In_ HANDLE token, _In_ DWORD logon_flags, _In_opt_ LPCWSTR app_name,
    _Inout_opt_ LPWSTR cmd_line, _In_ DWORD creation_flags, _In_opt_ LPVOID env,
    _In_opt_ LPCWSTR current_dir, _In_ LPSTARTUPINFOW si, _Out_ LPPROCESS_INFORMATION pi);

typedef BOOL(WINAPI* SvCreateProcessAsUserWFn)(
    _In_opt_ HANDLE token, _In_opt_ LPCWSTR app_name, _Inout_opt_ LPWSTR cmd_line,
    _In_opt_ LPSECURITY_ATTRIBUTES proc_attrs, _In_opt_ LPSECURITY_ATTRIBUTES thread_attrs,
    _In_ BOOL inherit_handles, _In_ DWORD creation_flags, _In_opt_ LPVOID env,
    _In_opt_ LPCWSTR current_dir, _In_ LPSTARTUPINFOW si, _Out_ LPPROCESS_INFORMATION pi);

typedef NTSTATUS(NTAPI* SvNtQueryLicenseValueFn)(_In_ PUNICODE_STRING value_name,
                                                 _Out_opt_ PULONG type, _Out_opt_ PVOID data,
                                                 _In_ ULONG data_size,
                                                 _Out_ PULONG result_data_size);

typedef NTSTATUS(NTAPI* SvNtQueryObjectFn)(_In_opt_ HANDLE handle, _In_ ULONG info_class,
                                           _Out_opt_ PVOID object_info, _In_ ULONG object_info_len,
                                           _Out_opt_ PULONG ret_len);

typedef NTSTATUS(NTAPI* SvRtlGetVersionFn)(_Inout_ PRTL_OSVERSIONINFOW version_info);

typedef NTSTATUS(NTAPI* SvRtlSetEnvironmentVarFn)(_Inout_opt_ PWSTR* environment,
                                                  _In_reads_(name_length) PCWSTR name,
                                                  _In_ SIZE_T name_length,
                                                  _In_reads_opt_(value_length) PCWSTR value,
                                                  _In_ SIZE_T value_length);

typedef PVOID(WINAPI* SvSetupDiGetClassDevsWFn)(_In_opt_ const GUID* class_guid,
                                                _In_opt_ PCWSTR enumerator,
                                                _In_opt_ HWND hwnd_parent, _In_ DWORD flags);

typedef BOOL(WINAPI* SvSetupDiEnumDeviceInfoFn)(_In_ PVOID dev_info_set, _In_ DWORD member_index,
                                                _Out_ PVOID dev_info_data);

typedef BOOL(WINAPI* SvSetupDiGetDeviceRegistryPropertyWFn)(
    _In_ PVOID dev_info_set, _In_ PVOID dev_info_data, _In_ DWORD property,
    _Out_opt_ PDWORD reg_data_type, _Out_opt_ PBYTE prop_buffer, _In_ DWORD prop_buffer_size,
    _Out_opt_ PDWORD required_size);

typedef BOOL(WINAPI* SvSetupDiGetDeviceInstanceIdWFn)(_In_ PVOID dev_info_set,
                                                      _In_ PVOID dev_info_data,
                                                      _Out_opt_ PWSTR dev_inst_id,
                                                      _In_ DWORD dev_inst_id_size,
                                                      _Out_opt_ PDWORD required_size);

typedef NTSTATUS(WINAPI* SvCallNtPowerInformationFn)(_In_ ULONG info_level, _In_opt_ PVOID in_buf,
                                                     _In_ ULONG in_len, _Out_opt_ PVOID out_buf,
                                                     _In_ ULONG out_len);

typedef BOOLEAN(WINAPI* SvGetPwrCapabilitiesFn)(_Out_ PSYSTEM_POWER_CAPABILITIES lpspc);

typedef HRESULT(WINAPI* SvCreateDxgiFactoryFn)(_In_ const GUID* riid, _Out_ PVOID* pp_factory);

typedef HRESULT(WINAPI* SvCreateDxgiFactory2Fn)(_In_ UINT flags, _In_ const GUID* riid,
                                                _Out_ PVOID* pp_factory);

typedef BOOL(WINAPI* SvEnumWindowsFn)(_In_ PVOID enum_func, _In_ LPARAM l_param);

typedef BOOL(WINAPI* SvGetPhysicallyInstalledSystemMemoryFn)(_Out_ PULONGLONG total_mem_kb);

static void* g_orig_ldr_load_dll = NULL;
static void* g_orig_ldr_get_proc_addr = NULL;
static void* g_orig_nt_query_sys_info = NULL;
static void* g_orig_nt_query_info_proc = NULL;
static void* g_orig_nt_set_info_thread = NULL;
static void* g_orig_nt_delay_exec = NULL;
static void* g_orig_nt_query_license_value = NULL;
static void* g_orig_nt_query_object = NULL;
static void* g_orig_rtl_get_version = NULL;
static void* g_orig_rtl_set_env_var = NULL;
static void* g_orig_get_sys_firmware_table = NULL;
static void* g_orig_is_debugger_present = NULL;
static void* g_orig_check_remote_debugger = NULL;
static void* g_orig_output_debug_string_w = NULL;
static void* g_orig_get_env_var_w = NULL;
static void* g_orig_get_volume_info_w = NULL;
static void* g_orig_get_disk_free_space_ex_w = NULL;
static void* g_orig_get_system_info = NULL;
static void* g_orig_global_mem_status_ex = NULL;
static void* g_orig_get_phys_sys_memory = NULL;
static void* g_orig_get_system_metrics = NULL;
static void* g_orig_enum_display_devices_w = NULL;
static void* g_orig_get_last_input_info = NULL;
static void* g_orig_get_cursor_pos = NULL;
static void* g_orig_find_window_w = NULL;
static void* g_orig_get_foreground_window = NULL;
static void* g_orig_enum_windows = NULL;
static void* g_orig_set_windows_hook_ex_w = NULL;
static void* g_orig_set_windows_hook_ex_a = NULL;
static void* g_orig_get_async_key_state = NULL;
static void* g_orig_get_clipboard_data = NULL;
static void* g_orig_set_clipboard_data = NULL;
static void* g_orig_bitblt = NULL;
static void* g_orig_wts_query_session_info_w = NULL;
static void* g_orig_get_adapters_addresses = NULL;
static void* g_orig_setupdi_get_class_devs_w = NULL;
static void* g_orig_setupdi_enum_device_info = NULL;
static void* g_orig_setupdi_get_dev_reg_prop_w = NULL;
static void* g_orig_setupdi_get_dev_inst_id_w = NULL;
static void* g_orig_call_nt_power_info = NULL;
static void* g_orig_get_pwr_capabilities = NULL;
static void* g_orig_create_dxgi_factory = NULL;
static void* g_orig_create_dxgi_factory1 = NULL;
static void* g_orig_create_dxgi_factory2 = NULL;
static void* g_orig_open_sc_manager_w = NULL;
static void* g_orig_open_service_w = NULL;
static void* g_orig_create_service_w = NULL;
static void* g_orig_create_service_a = NULL;
static void* g_orig_change_service_config_w = NULL;
static void* g_orig_start_service_w = NULL;
static void* g_orig_delete_service = NULL;
static void* g_orig_control_trace_w = NULL;
static void* g_orig_stop_trace_w = NULL;
static void* g_orig_cred_enumerate_w = NULL;
static void* g_orig_impersonate_logged_on_user = NULL;
static void* g_orig_create_process_with_logon_w = NULL;
static void* g_orig_create_process_with_token_w = NULL;
static void* g_orig_create_process_as_user_w = NULL;

// ---------------------------------------------------------------------------
// ntdll Loader & Anti-Evasion Hooks
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookLdrLoadDll(_In_opt_ PWSTR path, _In_opt_ PULONG flags,
                                     _In_ PUNICODE_STRING module_name, _Out_ PVOID* handle) {
  SvLdrLoadDllFn orig = (SvLdrLoadDllFn)g_orig_ldr_load_dll;
  const void* ret_addr = _ReturnAddress();

  char mod_utf8[224] = {0};
  uint16_t mod_len = 0u;
  uint16_t ev_flags = 0u;
  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    mod_len = SvHookReadUsToUtf8(module_name, mod_utf8, sizeof(mod_utf8), &ev_flags);
    SvReentrancyLeave(slot);
  }

  // Call original WITHOUT holding reentrancy so LdrRegisterDllNotification hooks the DLL cleanly.
  const NTSTATUS status = orig(path, flags, module_name, handle);

  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (ev_flags != 0u || caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiLdrLoadDll, kSvApiCatMemory, ev_flags, (int32_t)status, &caller,
                              0u, mod_utf8, mod_len, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

static NTSTATUS NTAPI HookLdrGetProcedureAddress(_In_ PVOID module, _In_opt_ PANSI_STRING name,
                                                 _In_ ULONG ordinal, _Out_ PVOID* proc_addr) {
  SvLdrGetProcAddrFn orig = (SvLdrGetProcAddrFn)g_orig_ldr_get_proc_addr;
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(module, name, ordinal, proc_addr);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      char proc_name[128] = {0};
      uint16_t plen = 0u;
      if (name != NULL) {
        ANSI_STRING local_as = {0};
        if (SvSafeCopyBytes(&local_as, name, sizeof(local_as)) && local_as.Buffer != NULL &&
            local_as.Length > 0u) {
          const size_t n =
              (local_as.Length < sizeof(proc_name)) ? local_as.Length : sizeof(proc_name);
          if (SvSafeCopyBytes(proc_name, local_as.Buffer, n)) {
            plen = (uint16_t)n;
          }
        }
      }
      SvHookPublishWithCaller(kSvApiLdrGetProcedureAddress, kSvApiCatMemory, 0u, (int32_t)status,
                              &caller, (uint64_t)ordinal, proc_name, plen, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

static NTSTATUS NTAPI HookNtQuerySystemInformation(_In_ ULONG info_class, _Out_ PVOID info,
                                                   _In_ ULONG length, _Out_opt_ PULONG ret_len) {
  SvNtQuerySysInfoFn orig = (SvNtQuerySysInfoFn)g_orig_nt_query_sys_info;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(info_class, info, length, ret_len);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(info_class, info, length, ret_len);

  // 5=ProcessInfo, 11=ModuleInfo, 35=KernelDebuggerInfo, 76=FirmwareTableInfo, 103=CodeIntegrity
  if (info_class == 5u || info_class == 11u || info_class == 35u || info_class == 76u ||
      info_class == 103u) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, (uint32_t)info_class);
      (void)SvTlvAddU32(&tlv, 1u, (uint32_t)length);
      SvHookPublishTlvWithCaller(kSvApiNtQuerySystemInformation, kSvApiCatAntiEvasion, 0u,
                                 (int32_t)status, &caller, (uint64_t)info_class, &tlv);
      if (info_class == 35u) {
        (void)SvRingPublishSecuritySignal(kSvSignalAntiDebugQuery, kSvSeverityHigh, 80u,
                                          caller.trust_tier, caller.caller_rva,
                                          (uint64_t)info_class, NULL, 0u);
      } else if (info_class == 76u && info != NULL && length >= 16u) {
        uint32_t provider_sig = 0u;
        if (SvSafeReadU32(info, &provider_sig) &&
            (provider_sig == 0x52534D42u || provider_sig == 0x41435049u)) {
          char sig_ascii[4];
          sig_ascii[0] = (char)((provider_sig >> 24) & 0xFFu);
          sig_ascii[1] = (char)((provider_sig >> 16) & 0xFFu);
          sig_ascii[2] = (char)((provider_sig >> 8) & 0xFFu);
          sig_ascii[3] = (char)(provider_sig & 0xFFu);
          (void)SvRingPublishSecuritySignal(
              kSvSignalAntiVmFirmware, kSvSeverityHigh, 85u, caller.trust_tier, caller.caller_rva,
              ((uint64_t)provider_sig << 32) | (uint64_t)info_class, sig_ascii, 4u);
        }
      }
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtQueryInformationProcess(_In_ HANDLE proc, _In_ ULONG info_class,
                                                    _Out_ PVOID info, _In_ ULONG length,
                                                    _Out_opt_ PULONG ret_len) {
  SvNtQueryInfoProcFn orig = (SvNtQueryInfoProcFn)g_orig_nt_query_info_proc;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(proc, info_class, info, length, ret_len);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(proc, info_class, info, length, ret_len);

  // 7=ProcessDebugPort, 30=ProcessDebugObjectHandle, 31=ProcessDebugFlags
  if (info_class == 7u || info_class == 30u || info_class == 31u) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint32_t target_pid = SvHookQueryPidFromProcessHandle(proc);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, proc, target_pid);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)info_class);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)length);
    SvHookPublishTlvWithCaller(kSvApiNtQueryInformationProcess, kSvApiCatAntiEvasion, 0u,
                               (int32_t)status, &caller, (uint64_t)info_class, &tlv);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalAntiDebugQuery, kSvSeverityHigh, 85u,
                                        caller.trust_tier, caller.caller_rva, (uint64_t)info_class,
                                        NULL, 0u);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtSetInformationThread(_In_ HANDLE thread, _In_ ULONG info_class,
                                                 _In_ PVOID info, _In_ ULONG length) {
  SvNtSetInfoThreadFn orig = (SvNtSetInfoThreadFn)g_orig_nt_set_info_thread;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(thread, info_class, info, length);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(thread, info_class, info, length);

  // 17 = ThreadHideFromDebugger, 5 = ThreadImpersonationToken
  if (info_class == 17u || info_class == 5u) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    uint32_t pid = 0u;
    uint32_t tid = 0u;
    SvHookQueryPidTidFromThreadHandle(thread, &pid, &tid);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddHandlePid(&tlv, 0u, thread, pid);
    (void)SvTlvAddU32(&tlv, 1u, tid);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)info_class);
    (void)SvTlvAddU32(&tlv, 3u, (uint32_t)length);
    SvHookPublishTlvWithCaller(kSvApiNtSetInformationThread, kSvApiCatAntiEvasion, 0u,
                               (int32_t)status, &caller, (uint64_t)info_class, &tlv);
    if (info_class == 17u && NT_SUCCESS(status) && caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalAntiDebugHideThread, kSvSeverityCritical, 95u,
                                        caller.trust_tier, caller.caller_rva, (uint64_t)info_class,
                                        NULL, 0u);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtDelayExecution(_In_ BOOLEAN alertable,
                                           _In_ PLARGE_INTEGER delay_interval) {
  SvNtDelayExecFn orig = (SvNtDelayExecFn)g_orig_nt_delay_exec;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status = orig(alertable, delay_interval);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  LARGE_INTEGER li = {0};
  const bool have_delay =
      (delay_interval != NULL) && SvSafeCopyBytes(&li, delay_interval, sizeof(li));

  // Only log relative sleeps >= 5 seconds (-50,000,000 * 100ns); signal >= 30 seconds.
  if (have_delay && li.QuadPart <= -50000000LL) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t abs_100ns = (uint64_t)(-li.QuadPart);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU32(&tlv, 0u, alertable ? 1u : 0u);
    (void)SvTlvAddI64(&tlv, 1u, (int64_t)li.QuadPart);
    SvHookPublishTlvWithCaller(kSvApiNtDelayExecution, kSvApiCatAntiEvasion, 0u, 0, &caller,
                               abs_100ns, &tlv);
    if (li.QuadPart <= -300000000LL && caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalEvasiveLongSleep, kSvSeverityMedium, 75u,
                                        caller.trust_tier, caller.caller_rva, abs_100ns, NULL, 0u);
    }
  }
  SvReentrancyLeave(slot);
  volatile NTSTATUS status = orig(alertable, delay_interval);
  return status;
}

// ---------------------------------------------------------------------------
// kernelbase / kernel32 Anti-VM, Anti-Debug & Anti-RDP Hooks
// ---------------------------------------------------------------------------

static UINT WINAPI HookGetSystemFirmwareTable(_In_ DWORD provider, _In_ DWORD table_id,
                                              _Out_opt_ PVOID buffer, _In_ DWORD buffer_size) {
  SvGetSysFirmwareTableFn orig = (SvGetSysFirmwareTableFn)g_orig_get_sys_firmware_table;
  const void* ret_addr = _ReturnAddress();
  const UINT res = orig(provider, table_id, buffer, buffer_size);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    char sig_ascii[4];
    sig_ascii[0] = (char)((provider >> 24) & 0xFFu);
    sig_ascii[1] = (char)((provider >> 16) & 0xFFu);
    sig_ascii[2] = (char)((provider >> 8) & 0xFFu);
    sig_ascii[3] = (char)(provider & 0xFFu);

    const uint64_t aux = ((uint64_t)provider << 32) | (uint64_t)table_id;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU32(&tlv, 0u, (uint32_t)provider);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)table_id);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)buffer_size);
    SvHookPublishTlvWithCaller(kSvApiGetSystemFirmwareTable, kSvApiCatAntiEvasion, 0u, (int32_t)res,
                               &caller, aux, &tlv);

    if (caller.trust_tier >= kSvCallerTrustApp &&
        (provider == 0x52534D42u || provider == 0x41435049u)) {  // 'RSMB' or 'ACPI'
      (void)SvRingPublishSecuritySignal(kSvSignalAntiVmFirmware, kSvSeverityHigh, 85u,
                                        caller.trust_tier, caller.caller_rva, aux, sig_ascii, 4u);
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

static BOOL WINAPI HookIsDebuggerPresent(void) {
  SvIsDebuggerPresentFn orig = (SvIsDebuggerPresentFn)g_orig_is_debugger_present;
  const void* ret_addr = _ReturnAddress();
  const BOOL present = orig();

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, present ? 1u : 0u);
      SvHookPublishTlvWithCaller(kSvApiIsDebuggerPresent, kSvApiCatAntiEvasion, 0u, present ? 1 : 0,
                                 &caller, 0u, &tlv);
      (void)SvRingPublishSecuritySignal(kSvSignalAntiDebugQuery, kSvSeverityMedium, 70u,
                                        caller.trust_tier, caller.caller_rva, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return present;
}

static BOOL WINAPI HookCheckRemoteDebuggerPresent(_In_ HANDLE process, _Out_ PBOOL present) {
  SvCheckRemoteDebuggerFn orig = (SvCheckRemoteDebuggerFn)g_orig_check_remote_debugger;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(process, present);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      const uint32_t target_pid = SvHookQueryPidFromProcessHandle(process);
      uint32_t is_dbg = 0u;
      if (ok && present != NULL) {
        (void)SvSafeReadU32(present, &is_dbg);
      }
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddHandlePid(&tlv, 0u, process, target_pid);
      (void)SvTlvAddU32(&tlv, 1u, is_dbg != 0u ? 1u : 0u);
      SvHookPublishTlvWithCaller(kSvApiCheckRemoteDebuggerPresent, kSvApiCatAntiEvasion, 0u,
                                 ok ? 1 : 0, &caller, 0u, &tlv);
      (void)SvRingPublishSecuritySignal(kSvSignalAntiDebugQuery, kSvSeverityHigh, 80u,
                                        caller.trust_tier, caller.caller_rva, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static VOID WINAPI HookOutputDebugStringW(_In_opt_ LPCWSTR output_str) {
  SvOutputDebugStringWFn orig = (SvOutputDebugStringWFn)g_orig_output_debug_string_w;
  const void* ret_addr = _ReturnAddress();
  orig(output_str);

  uint32_t slot = 0u;
  if (output_str != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      char msg[192] = {0};
      const uint16_t mlen =
          SvHookReadWideToUtf8((const uint16_t*)output_str, msg, sizeof(msg), NULL);
      SvHookPublishWithCaller(kSvApiOutputDebugStringW, kSvApiCatAntiEvasion, 0u, 0, &caller, 0u,
                              msg, mlen, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
}

static DWORD WINAPI HookGetEnvironmentVariableW(_In_opt_ LPCWSTR name, _Out_opt_ LPWSTR buffer,
                                                _In_ DWORD size) {
  SvGetEnvVarWFn orig = (SvGetEnvVarWFn)g_orig_get_env_var_w;
  const void* ret_addr = _ReturnAddress();
  const DWORD res = orig(name, buffer, size);

  uint32_t slot = 0u;
  if (name != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char var_utf8[64] = {0};
    const uint16_t vlen =
        SvHookReadWideToUtf8((const uint16_t*)name, var_utf8, sizeof(var_utf8), NULL);
    const bool is_rdp_env = SvAsciiEqualsIgnoreCase(var_utf8, vlen, "SESSIONNAME", 11u) ||
                            SvAsciiEqualsIgnoreCase(var_utf8, vlen, "CLIENTNAME", 10u);
    if (is_rdp_env) {
      SvCallerInfo caller = {0};
      SvClassifyCallerAddress(ret_addr, &caller);
      SvHookPublishWithCaller(kSvApiGetEnvironmentVariableW, kSvApiCatAntiEvasion,
                              (uint16_t)kSvEventFlagAntiRdpProbe, (int32_t)res, &caller, 0u,
                              var_utf8, vlen, NULL, 0u, NULL, 0u);
      if (caller.trust_tier >= kSvCallerTrustApp) {
        (void)SvRingPublishSecuritySignal(kSvSignalAntiRdpProbe, kSvSeverityHigh, 80u,
                                          caller.trust_tier, caller.caller_rva, 0u, var_utf8, vlen);
      }
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

static BOOL WINAPI HookGetVolumeInformationW(_In_opt_ LPCWSTR root_path, _Out_opt_ LPWSTR vol_name,
                                             _In_ DWORD vol_size, _Out_opt_ LPDWORD serial_num,
                                             _Out_opt_ LPDWORD max_comp_len,
                                             _Out_opt_ LPDWORD fs_flags, _Out_opt_ LPWSTR fs_name,
                                             _In_ DWORD fs_size) {
  SvGetVolumeInfoWFn orig = (SvGetVolumeInfoWFn)g_orig_get_volume_info_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok =
      orig(root_path, vol_name, vol_size, serial_num, max_comp_len, fs_flags, fs_name, fs_size);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      char root[64] = {0};
      const uint16_t rlen =
          SvHookReadWideToUtf8((const uint16_t*)root_path, root, sizeof(root), NULL);
      SvHookPublishWithCaller(kSvApiGetVolumeInformationW, kSvApiCatAntiEvasion, 0u, ok ? 1 : 0,
                              &caller, 0u, root, rlen, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookGetDiskFreeSpaceExW(_In_opt_ LPCWSTR dir_name,
                                           _Out_opt_ PULARGE_INTEGER free_avail,
                                           _Out_opt_ PULARGE_INTEGER total_bytes,
                                           _Out_opt_ PULARGE_INTEGER total_free) {
  SvGetDiskFreeSpaceExWFn orig = (SvGetDiskFreeSpaceExWFn)g_orig_get_disk_free_space_ex_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(dir_name, free_avail, total_bytes, total_free);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      char dir[128] = {0};
      const uint16_t dlen = SvHookReadWideToUtf8((const uint16_t*)dir_name, dir, sizeof(dir), NULL);
      SvHookPublishWithCaller(kSvApiGetDiskFreeSpaceExW, kSvApiCatAntiEvasion, 0u, ok ? 1 : 0,
                              &caller, 0u, dir, dlen, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static VOID WINAPI HookGetSystemInfo(_Out_ LPSYSTEM_INFO sys_info) {
  SvGetSystemInfoFn orig = (SvGetSystemInfoFn)g_orig_get_system_info;
  const void* ret_addr = _ReturnAddress();
  orig(sys_info);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SYSTEM_INFO si = {0};
      uint32_t procs = 0u;
      uint32_t page_sz = 0u;
      if (sys_info != NULL && SvSafeCopyBytes(&si, sys_info, sizeof(si))) {
        procs = (uint32_t)si.dwNumberOfProcessors;
        page_sz = (uint32_t)si.dwPageSize;
      }
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, procs);
      (void)SvTlvAddU32(&tlv, 1u, page_sz);
      SvHookPublishTlvWithCaller(kSvApiGetSystemInfo, kSvApiCatAntiEvasion, 0u, 1, &caller,
                                 (uint64_t)procs, &tlv);
    }
    SvReentrancyLeave(slot);
  }
}

static BOOL WINAPI HookGlobalMemoryStatusEx(_Inout_ LPMEMORYSTATUSEX buffer) {
  SvGlobalMemStatusExFn orig = (SvGlobalMemStatusExFn)g_orig_global_mem_status_ex;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(buffer);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      MEMORYSTATUSEX ms = {0};
      uint64_t total_phys = 0u;
      uint32_t mem_load = 0u;
      if (ok && buffer != NULL && SvSafeCopyBytes(&ms, buffer, sizeof(ms))) {
        total_phys = (uint64_t)ms.ullTotalPhys;
        mem_load = (uint32_t)ms.dwMemoryLoad;
      }
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU64(&tlv, 0u, total_phys);
      (void)SvTlvAddU32(&tlv, 1u, mem_load);
      SvHookPublishTlvWithCaller(kSvApiGlobalMemoryStatusEx, kSvApiCatAntiEvasion, 0u, ok ? 1 : 0,
                                 &caller, total_phys, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

// ---------------------------------------------------------------------------
// user32 / gdi32 / wtsapi32 / iphlpapi Hooks
// ---------------------------------------------------------------------------

static int WINAPI HookGetSystemMetrics(_In_ int index) {
  SvGetSystemMetricsFn orig = (SvGetSystemMetricsFn)g_orig_get_system_metrics;
  const void* ret_addr = _ReturnAddress();
  const int result = orig(index);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);

    const bool is_rdp = (index == SM_REMOTESESSION || index == SM_REMOTECONTROL);
    const uint16_t event_flags = is_rdp ? (uint16_t)kSvEventFlagAntiRdpProbe : 0u;

    if (is_rdp || caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddI32(&tlv, 0u, (int32_t)index);
      (void)SvTlvAddI32(&tlv, 1u, (int32_t)result);
      SvHookPublishTlvWithCaller(kSvApiGetSystemMetrics, kSvApiCatAntiEvasion, event_flags, result,
                                 &caller, (uint64_t)(uint32_t)index, &tlv);
    }

    if (is_rdp && caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalAntiRdpProbe, kSvSeverityHigh, 85u,
                                        caller.trust_tier, caller.caller_rva,
                                        (uint64_t)(uint32_t)index, NULL, 0u);
      SvVerifyHookIntegrity(&caller, true);
    }
    SvReentrancyLeave(slot);
  }
  return result;
}

static BOOL WINAPI HookEnumDisplayDevicesW(_In_opt_ LPCWSTR device, _In_ DWORD dev_num,
                                           _Inout_ PVOID display_device, _In_ DWORD flags) {
  SvEnumDisplayDevicesWFn orig = (SvEnumDisplayDevicesWFn)g_orig_enum_display_devices_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(device, dev_num, display_device, flags);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)device, 128u);
      (void)SvTlvAddU32(&tlv, 1u, (uint32_t)dev_num);
      (void)SvTlvAddU32(&tlv, 2u, (uint32_t)flags);
      SvHookPublishTlvWithCaller(kSvApiEnumDisplayDevicesW, kSvApiCatAntiEvasion, 0u, ok ? 1 : 0,
                                 &caller, (uint64_t)dev_num, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookGetLastInputInfo(_Inout_ PVOID plii) {
  SvGetLastInputInfoFn orig = (SvGetLastInputInfoFn)g_orig_get_last_input_info;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(plii);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      uint32_t last_tick = 0u;
      if (ok && plii != NULL) {
        (void)SvSafeReadU32((const uint8_t*)plii + 4u, &last_tick);
      }
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, last_tick);
      SvHookPublishTlvWithCaller(kSvApiGetLastInputInfo, kSvApiCatAntiEvasion, 0u, ok ? 1 : 0,
                                 &caller, (uint64_t)last_tick, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookGetCursorPos(_Out_ LPPOINT pt) {
  SvGetCursorPosFn orig = (SvGetCursorPosFn)g_orig_get_cursor_pos;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(pt);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      POINT pos = {0};
      if (ok && pt != NULL) {
        (void)SvSafeCopyBytes(&pos, pt, sizeof(pos));
      }
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddI32(&tlv, 0u, (int32_t)pos.x);
      (void)SvTlvAddI32(&tlv, 1u, (int32_t)pos.y);
      SvHookPublishTlvWithCaller(kSvApiGetCursorPos, kSvApiCatAntiEvasion, 0u, ok ? 1 : 0, &caller,
                                 0u, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static HWND WINAPI HookFindWindowW(_In_opt_ LPCWSTR class_name, _In_opt_ LPCWSTR window_name) {
  SvFindWindowWFn orig = (SvFindWindowWFn)g_orig_find_window_w;
  const void* ret_addr = _ReturnAddress();
  HWND hwnd = orig(class_name, window_name);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      char cls[96] = {0};
      char wnd[128] = {0};
      const uint16_t clen =
          ((uintptr_t)class_name > 0xFFFFu)
              ? SvHookReadWideToUtf8((const uint16_t*)class_name, cls, sizeof(cls), NULL)
              : 0u;
      const uint16_t wlen =
          SvHookReadWideToUtf8((const uint16_t*)window_name, wnd, sizeof(wnd), NULL);
      SvHookPublishWithCaller(kSvApiFindWindowW, kSvApiCatAntiEvasion, 0u, (hwnd != NULL) ? 1 : 0,
                              &caller, 0u, cls, clen, wnd, wlen, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return hwnd;
}

static HWND WINAPI HookGetForegroundWindow(void) {
  SvGetForegroundWindowFn orig = (SvGetForegroundWindowFn)g_orig_get_foreground_window;
  const void* ret_addr = _ReturnAddress();
  HWND hwnd = orig();

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, hwnd);
      SvHookPublishTlvWithCaller(kSvApiGetForegroundWindow, kSvApiCatAntiEvasion, 0u,
                                 (hwnd != NULL) ? 1 : 0, &caller, (uint64_t)(uintptr_t)hwnd, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return hwnd;
}

static HHOOK WINAPI HookSetWindowsHookExW(_In_ int id_hook, _In_ HOOKPROC fn,
                                          _In_opt_ HINSTANCE mod, _In_ DWORD thread_id) {
  SvSetWindowsHookExWFn orig = (SvSetWindowsHookExWFn)g_orig_set_windows_hook_ex_w;
  const void* ret_addr = _ReturnAddress();
  HHOOK h = orig(id_hook, fn, mod, thread_id);

  uint32_t slot = 0u;
  if (SvRingIsActive() &&
      ((SvRingGetControlFlags() & kSvControlFlagEnableUser32Hook) != 0u) &&
      SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)(uint32_t)id_hook << 32) | (uint64_t)thread_id;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddI32(&tlv, 0u, (int32_t)id_hook);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)thread_id);
    (void)SvTlvAddPtr(&tlv, 2u, (const void*)fn);
    SvHookPublishTlvWithCaller(kSvApiSetWindowsHookExW, kSvApiCatInput, 0u, (h != NULL) ? 1 : 0,
                               &caller, aux, &tlv);
    if (h != NULL && thread_id == 0u && (id_hook == 13 || id_hook == 2) &&
        caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalKeyloggerOrHook, kSvSeverityHigh, 85u,
                                        caller.trust_tier, caller.caller_rva, aux, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return h;
}

static HHOOK WINAPI HookSetWindowsHookExA(_In_ int id_hook, _In_ HOOKPROC fn,
                                          _In_opt_ HINSTANCE mod, _In_ DWORD thread_id) {
  SvSetWindowsHookExAFn orig = (SvSetWindowsHookExAFn)g_orig_set_windows_hook_ex_a;
  const void* ret_addr = _ReturnAddress();
  HHOOK h = orig(id_hook, fn, mod, thread_id);

  uint32_t slot = 0u;
  if (SvRingIsActive() &&
      ((SvRingGetControlFlags() & kSvControlFlagEnableUser32Hook) != 0u) &&
      SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)(uint32_t)id_hook << 32) | (uint64_t)thread_id;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddI32(&tlv, 0u, (int32_t)id_hook);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)thread_id);
    (void)SvTlvAddPtr(&tlv, 2u, (const void*)fn);
    SvHookPublishTlvWithCaller(kSvApiSetWindowsHookExA, kSvApiCatInput, 0u, (h != NULL) ? 1 : 0,
                               &caller, aux, &tlv);
    if (h != NULL && thread_id == 0u && (id_hook == 13 || id_hook == 2) &&
        caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalKeyloggerOrHook, kSvSeverityHigh, 85u,
                                        caller.trust_tier, caller.caller_rva, aux, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return h;
}

static bool IsBenignUiMouseOrModifierVkey(_In_ int vkey) {
  // Mouse buttons (VK_LBUTTON..VK_XBUTTON2), Shift/Ctrl/Alt/Pause/CapsLock,
  // Windows keys, NumLock/ScrollLock, and left/right Shift/Ctrl/Menu modifiers.
  if (vkey >= 0x01 && vkey <= 0x06) {
    return true;
  }
  if (vkey >= 0x10 && vkey <= 0x14) {
    return true;
  }
  if (vkey == 0x5B || vkey == 0x5C || vkey == 0x90 || vkey == 0x91) {
    return true;
  }
  if (vkey >= 0xA0 && vkey <= 0xA5) {
    return true;
  }
  return false;
}

static SHORT WINAPI HookGetAsyncKeyState(_In_ int vkey) {
  SvGetAsyncKeyStateFn orig = (SvGetAsyncKeyStateFn)g_orig_get_async_key_state;
  const void* ret_addr = _ReturnAddress();
  const SHORT res = orig(vkey);

  if (IsBenignUiMouseOrModifierVkey(vkey)) {
    return res;
  }

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, (uint32_t)vkey);
      SvHookPublishTlvWithCaller(kSvApiGetAsyncKeyState, kSvApiCatInput, 0u, (int32_t)res, &caller,
                                 (uint64_t)(uint32_t)vkey, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

static HANDLE WINAPI HookGetClipboardData(_In_ UINT format) {
  SvGetClipboardDataFn orig = (SvGetClipboardDataFn)g_orig_get_clipboard_data;
  const void* ret_addr = _ReturnAddress();
  HANDLE h = orig(format);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, (uint32_t)format);
      SvHookPublishTlvWithCaller(kSvApiGetClipboardData, kSvApiCatInput, 0u, (h != NULL) ? 1 : 0,
                                 &caller, (uint64_t)format, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return h;
}

static HANDLE WINAPI HookSetClipboardData(_In_ UINT format, _In_opt_ HANDLE mem) {
  SvSetClipboardDataFn orig = (SvSetClipboardDataFn)g_orig_set_clipboard_data;
  const void* ret_addr = _ReturnAddress();
  HANDLE h = orig(format, mem);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, (uint32_t)format);
      (void)SvTlvAddPtr(&tlv, 1u, mem);
      SvHookPublishTlvWithCaller(kSvApiSetClipboardData, kSvApiCatInput, 0u, (h != NULL) ? 1 : 0,
                                 &caller, (uint64_t)format, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return h;
}

static BOOL WINAPI HookBitBlt(_In_ HDC hdc, _In_ int x, _In_ int y, _In_ int cx, _In_ int cy,
                              _In_opt_ HDC hdc_src, _In_ int x1, _In_ int y1, _In_ DWORD rop) {
  SvBitBltFn orig = (SvBitBltFn)g_orig_bitblt;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(hdc, x, y, cx, cy, hdc_src, x1, y1, rop);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      const uint64_t aux = ((uint64_t)(uint32_t)cx << 32) | (uint64_t)(uint32_t)cy;
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddI32(&tlv, 0u, (int32_t)x);
      (void)SvTlvAddI32(&tlv, 1u, (int32_t)y);
      (void)SvTlvAddI32(&tlv, 2u, (int32_t)cx);
      (void)SvTlvAddI32(&tlv, 3u, (int32_t)cy);
      (void)SvTlvAddU32(&tlv, 4u, (uint32_t)rop);
      SvHookPublishTlvWithCaller(kSvApiBitBlt, kSvApiCatInput, 0u, ok ? 1 : 0, &caller, aux, &tlv);
      if (ok && cx >= 320 && cy >= 200 && ((rop & kSvRopMask24) == kSvRopSrcCopy) &&
          IsDesktopScreenCaptureBitBlt(hdc, hdc_src)) {
        (void)SvRingPublishSecuritySignal(kSvSignalScreenCapture, kSvSeverityMedium, 70u,
                                          caller.trust_tier, caller.caller_rva, aux, NULL, 0u);
      }
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookWtsQuerySessionInformationW(_In_ HANDLE server, _In_ DWORD session_id,
                                                   _In_ ULONG info_class, _Out_ LPWSTR* buffer,
                                                   _Out_ DWORD* bytes_returned) {
  SvWtsQuerySessionInfoWFn orig = (SvWtsQuerySessionInfoWFn)g_orig_wts_query_session_info_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(server, session_id, info_class, buffer, bytes_returned);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU32(&tlv, 0u, (uint32_t)session_id);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)info_class);
    SvHookPublishTlvWithCaller(kSvApiWtsQuerySessionInformationW, kSvApiCatAntiEvasion,
                               (uint16_t)kSvEventFlagAntiRdpProbe, ok ? 1 : 0, &caller,
                               (uint64_t)info_class, &tlv);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalAntiRdpProbe, kSvSeverityHigh, 80u,
                                        caller.trust_tier, caller.caller_rva, (uint64_t)info_class,
                                        NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static ULONG WINAPI HookGetAdaptersAddresses(_In_ ULONG family, _In_ ULONG flags,
                                             _In_opt_ PVOID reserved, _Out_opt_ PVOID adapter_addrs,
                                             _Inout_ PULONG size_ptr) {
  SvGetAdaptersAddressesFn orig = (SvGetAdaptersAddressesFn)g_orig_get_adapters_addresses;
  const void* ret_addr = _ReturnAddress();
  const ULONG res = orig(family, flags, reserved, adapter_addrs, size_ptr);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, (uint32_t)family);
      (void)SvTlvAddU32(&tlv, 1u, (uint32_t)flags);
      SvHookPublishTlvWithCaller(kSvApiGetAdaptersAddresses, kSvApiCatAntiEvasion, 0u, (int32_t)res,
                                 &caller, ((uint64_t)family << 32) | (uint64_t)flags, &tlv);
      (void)SvRingPublishSecuritySignal(kSvSignalAntiVmAdapterProbe, kSvSeverityLow, 55u,
                                        caller.trust_tier, caller.caller_rva, (uint64_t)family,
                                        NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

// ---------------------------------------------------------------------------
// advapi32 / sechost Service, ETW Control, Credential & Logon Hooks
// ---------------------------------------------------------------------------

static PVOID WINAPI HookOpenSCManagerW(_In_opt_ LPCWSTR machine, _In_opt_ LPCWSTR database,
                                       _In_ DWORD desired_access) {
  SvOpenSCManagerWFn orig = (SvOpenSCManagerWFn)g_orig_open_sc_manager_w;
  const void* ret_addr = _ReturnAddress();
  PVOID res = orig(machine, database, desired_access);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char mach[96] = {0};
    const uint16_t mlen = SvHookReadWideToUtf8((const uint16_t*)machine, mach, sizeof(mach), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiOpenSCManagerW, kSvApiCatService, 0u, (res != NULL) ? 1 : 0,
                            &caller, (uint64_t)desired_access, mach, mlen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static PVOID WINAPI HookOpenServiceW(_In_ PVOID sc_manager, _In_ LPCWSTR service_name,
                                     _In_ DWORD desired_access) {
  SvOpenServiceWFn orig = (SvOpenServiceWFn)g_orig_open_service_w;
  const void* ret_addr = _ReturnAddress();
  PVOID res = orig(sc_manager, service_name, desired_access);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char svc[128] = {0};
    const uint16_t slen =
        SvHookReadWideToUtf8((const uint16_t*)service_name, svc, sizeof(svc), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiOpenServiceW, kSvApiCatService, 0u, (res != NULL) ? 1 : 0,
                            &caller, (uint64_t)desired_access, svc, slen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static PVOID WINAPI HookCreateServiceW(_In_ PVOID sc_manager, _In_ LPCWSTR service_name,
                                       _In_opt_ LPCWSTR display_name, _In_ DWORD desired_access,
                                       _In_ DWORD service_type, _In_ DWORD start_type,
                                       _In_ DWORD error_control, _In_opt_ LPCWSTR binary_path,
                                       _In_opt_ LPCWSTR load_order_group, _Out_opt_ LPDWORD tag_id,
                                       _In_opt_ LPCWSTR dependencies, _In_opt_ LPCWSTR start_name,
                                       _In_opt_ LPCWSTR password) {
  SvCreateServiceWFn orig = (SvCreateServiceWFn)g_orig_create_service_w;
  const void* ret_addr = _ReturnAddress();
  PVOID res = orig(sc_manager, service_name, display_name, desired_access, service_type, start_type,
                   error_control, binary_path, load_order_group, tag_id, dependencies, start_name,
                   password);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char svc[128] = {0};
    char bin[224] = {0};
    const uint16_t slen =
        SvHookReadWideToUtf8((const uint16_t*)service_name, svc, sizeof(svc), NULL);
    const uint16_t blen =
        SvHookReadWideToUtf8((const uint16_t*)binary_path, bin, sizeof(bin), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiCreateServiceW, kSvApiCatService, 0u, (res != NULL) ? 1 : 0,
                            &caller, ((uint64_t)service_type << 32) | (uint64_t)start_type, svc,
                            slen, bin, blen, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static PVOID WINAPI HookCreateServiceA(_In_ PVOID sc_manager, _In_ LPCSTR service_name,
                                       _In_opt_ LPCSTR display_name, _In_ DWORD desired_access,
                                       _In_ DWORD service_type, _In_ DWORD start_type,
                                       _In_ DWORD error_control, _In_opt_ LPCSTR binary_path,
                                       _In_opt_ LPCSTR load_order_group, _Out_opt_ LPDWORD tag_id,
                                       _In_opt_ LPCSTR dependencies, _In_opt_ LPCSTR start_name,
                                       _In_opt_ LPCSTR password) {
  SvCreateServiceAFn orig = (SvCreateServiceAFn)g_orig_create_service_a;
  const void* ret_addr = _ReturnAddress();
  PVOID res = orig(sc_manager, service_name, display_name, desired_access, service_type, start_type,
                   error_control, binary_path, load_order_group, tag_id, dependencies, start_name,
                   password);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddAnsiString(&tlv, 0u, service_name, 128u);
    (void)SvTlvAddAnsiString(&tlv, 1u, binary_path, 224u);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)start_type);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishTlvWithCaller(kSvApiCreateServiceA, kSvApiCatService, 0u, (res != NULL) ? 1 : 0,
                               &caller, ((uint64_t)service_type << 32) | (uint64_t)start_type,
                               &tlv);
    SvReentrancyLeave(slot);
  }
  return res;
}

static BOOL WINAPI HookChangeServiceConfigW(_In_ PVOID service, _In_ DWORD service_type,
                                            _In_ DWORD start_type, _In_ DWORD error_control,
                                            _In_opt_ LPCWSTR binary_path,
                                            _In_opt_ LPCWSTR load_order_group,
                                            _Out_opt_ LPDWORD tag_id, _In_opt_ LPCWSTR dependencies,
                                            _In_opt_ LPCWSTR start_name, _In_opt_ LPCWSTR password,
                                            _In_opt_ LPCWSTR display_name) {
  SvChangeServiceConfigWFn orig = (SvChangeServiceConfigWFn)g_orig_change_service_config_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(service, service_type, start_type, error_control, binary_path,
                       load_order_group, tag_id, dependencies, start_name, password, display_name);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char bin[224] = {0};
    const uint16_t blen =
        SvHookReadWideToUtf8((const uint16_t*)binary_path, bin, sizeof(bin), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiChangeServiceConfigW, kSvApiCatService, 0u, ok ? 1 : 0, &caller,
                            ((uint64_t)service_type << 32) | (uint64_t)start_type, bin, blen, NULL,
                            0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookStartServiceW(_In_ PVOID service, _In_ DWORD num_args,
                                     _In_opt_ LPCWSTR* args) {
  SvStartServiceWFn orig = (SvStartServiceWFn)g_orig_start_service_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(service, num_args, args);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, service);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)num_args);
    SvHookPublishTlvWithCaller(kSvApiStartServiceW, kSvApiCatService, 0u, ok ? 1 : 0, &caller,
                               (uint64_t)num_args, &tlv);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookDeleteService(_In_ PVOID service) {
  SvDeleteServiceFn orig = (SvDeleteServiceFn)g_orig_delete_service;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(service);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, service);
    SvHookPublishTlvWithCaller(kSvApiDeleteService, kSvApiCatService, 0u, ok ? 1 : 0, &caller, 0u,
                               &tlv);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static ULONG WINAPI HookControlTraceW(_In_ ULONG64 trace_handle, _In_opt_ LPCWSTR instance_name,
                                      _Inout_ PVOID properties, _In_ ULONG control_code) {
  SvControlTraceWFn orig = (SvControlTraceWFn)g_orig_control_trace_w;
  const void* ret_addr = _ReturnAddress();
  char pre_inst[128] = {0};
  uint16_t pre_ilen = 0u;
  if (control_code == 1u && instance_name == NULL && properties != NULL && SvRingIsActive()) {
    uint32_t pre_slot = 0u;
    if (SvReentrancyEnter(&pre_slot)) {
      pre_ilen = ResolveEtwStopTargetNamePreCall(trace_handle, properties, g_orig_control_trace_w,
                                                 pre_inst, sizeof(pre_inst));
      SvReentrancyLeave(pre_slot);
    }
  }

  const ULONG res = orig(trace_handle, instance_name, properties, control_code);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char inst[128] = {0};
    uint16_t ilen = SvHookReadWideToUtf8((const uint16_t*)instance_name, inst, sizeof(inst), NULL);
    if (ilen == 0u && properties != NULL) {
      ilen = ReadTracePropertiesLoggerName(properties, inst, sizeof(inst));
    }
    if (ilen == 0u && pre_ilen > 0u) {
      memcpy(inst, pre_inst, pre_ilen);
      ilen = pre_ilen;
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddUtf8(&tlv, 0u, inst, ilen);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)control_code);
    SvHookPublishTlvWithCaller(kSvApiControlTraceW, kSvApiCatService, 0u, (int32_t)res, &caller,
                               (uint64_t)control_code, &tlv);
    if (control_code == 1u) {  // EVENT_TRACE_CONTROL_STOP
      (void)SvRingPublishSecuritySignal(kSvSignalEtwSessionTamper, kSvSeverityCritical, 95u,
                                        caller.trust_tier, caller.caller_rva,
                                        (uint64_t)control_code, inst, ilen);
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

static ULONG WINAPI HookStopTraceW(_In_ ULONG64 trace_handle, _In_opt_ LPCWSTR instance_name,
                                   _Inout_ PVOID properties) {
  SvStopTraceWFn orig = (SvStopTraceWFn)g_orig_stop_trace_w;
  const void* ret_addr = _ReturnAddress();
  char pre_inst[128] = {0};
  uint16_t pre_ilen = 0u;
  if (instance_name == NULL && properties != NULL && SvRingIsActive()) {
    uint32_t pre_slot = 0u;
    if (SvReentrancyEnter(&pre_slot)) {
      pre_ilen = ResolveEtwStopTargetNamePreCall(trace_handle, properties, g_orig_control_trace_w,
                                                 pre_inst, sizeof(pre_inst));
      SvReentrancyLeave(pre_slot);
    }
  }

  const ULONG res = orig(trace_handle, instance_name, properties);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char inst[128] = {0};
    uint16_t ilen = SvHookReadWideToUtf8((const uint16_t*)instance_name, inst, sizeof(inst), NULL);
    if (ilen == 0u && properties != NULL) {
      ilen = ReadTracePropertiesLoggerName(properties, inst, sizeof(inst));
    }
    if (ilen == 0u && pre_ilen > 0u) {
      memcpy(inst, pre_inst, pre_ilen);
      ilen = pre_ilen;
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiStopTraceW, kSvApiCatService, 0u, (int32_t)res, &caller,
                            trace_handle, inst, ilen, NULL, 0u, NULL, 0u);
    (void)SvRingPublishSecuritySignal(kSvSignalEtwSessionTamper, kSvSeverityCritical, 95u,
                                      caller.trust_tier, caller.caller_rva, trace_handle, inst,
                                      ilen);
    SvReentrancyLeave(slot);
  }
  return res;
}

static BOOL WINAPI HookCredEnumerateW(_In_opt_ LPCWSTR filter, _In_ DWORD flags, _Out_ DWORD* count,
                                      _Out_ PVOID* credentials) {
  SvCredEnumerateWFn orig = (SvCredEnumerateWFn)g_orig_cred_enumerate_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(filter, flags, count, credentials);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char flt[128] = {0};
    const uint16_t flen = SvHookReadWideToUtf8((const uint16_t*)filter, flt, sizeof(flt), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiCredEnumerateW, kSvApiCatService, 0u, ok ? 1 : 0, &caller,
                            (uint64_t)flags, flt, flen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookImpersonateLoggedOnUser(_In_ HANDLE token) {
  SvImpersonateLoggedOnUserFn orig = (SvImpersonateLoggedOnUserFn)g_orig_impersonate_logged_on_user;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(token);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, token);
      if (ok && SvHookIsOwnLogonToken(token)) {
        (void)SvTlvAddU32(&tlv, 1u, 1u);
      }
      SvHookPublishTlvWithCaller(kSvApiImpersonateLoggedOnUser, kSvApiCatService, 0u, ok ? 1 : 0,
                                 &caller, 0u, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookCreateProcessWithLogonW(_In_ LPCWSTR username, _In_opt_ LPCWSTR domain,
                                               _In_ LPCWSTR password, _In_ DWORD logon_flags,
                                               _In_opt_ LPCWSTR app_name,
                                               _Inout_opt_ LPWSTR cmd_line,
                                               _In_ DWORD creation_flags, _In_opt_ LPVOID env,
                                               _In_opt_ LPCWSTR current_dir, _In_ LPSTARTUPINFOW si,
                                               _Out_ LPPROCESS_INFORMATION pi) {
  SvCreateProcessWithLogonWFn orig =
      (SvCreateProcessWithLogonWFn)g_orig_create_process_with_logon_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(username, domain, password, logon_flags, app_name, cmd_line, creation_flags,
                       env, current_dir, si, pi);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char user[96] = {0};
    char cmd[224] = {0};
    const uint16_t ulen = SvHookReadWideToUtf8((const uint16_t*)username, user, sizeof(user), NULL);
    const uint16_t clen = SvHookReadWideToUtf8((const uint16_t*)cmd_line, cmd, sizeof(cmd), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiCreateProcessWithLogonW, kSvApiCatService, 0u, ok ? 1 : 0,
                            &caller, (uint64_t)logon_flags, user, ulen, cmd, clen, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookCreateProcessWithTokenW(_In_ HANDLE token, _In_ DWORD logon_flags,
                                               _In_opt_ LPCWSTR app_name,
                                               _Inout_opt_ LPWSTR cmd_line,
                                               _In_ DWORD creation_flags, _In_opt_ LPVOID env,
                                               _In_opt_ LPCWSTR current_dir, _In_ LPSTARTUPINFOW si,
                                               _Out_ LPPROCESS_INFORMATION pi) {
  SvCreateProcessWithTokenWFn orig =
      (SvCreateProcessWithTokenWFn)g_orig_create_process_with_token_w;
  const void* ret_addr = _ReturnAddress();

  // Capture mutable LPWSTR command line & app name before orig() via leaf SEH helpers.
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  bool pre_captured = false;
  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)app_name, 160u);
    (void)SvTlvAddWideString(&tlv, 1u, (const uint16_t*)cmd_line, 224u);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)logon_flags);
    (void)SvTlvAddU32(&tlv, 3u, (uint32_t)creation_flags);
    (void)SvTlvAddPtr(&tlv, 4u, token);
    pre_captured = true;
    SvReentrancyLeave(slot);
  }

  const BOOL ok =
      orig(token, logon_flags, app_name, cmd_line, creation_flags, env, current_dir, si, pi);

  if (pre_captured && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t child_pid = 0u;
    if (ok && pi != NULL) {
      PROCESS_INFORMATION pi_copy = {0};
      if (SvSafeCopyBytes(&pi_copy, pi, sizeof(pi_copy))) {
        child_pid = pi_copy.dwProcessId;
      }
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const uint64_t aux = ((uint64_t)child_pid << 32) | (uint64_t)logon_flags;
    SvHookPublishTlvWithCaller(kSvApiCreateProcessWithTokenW, kSvApiCatService, 0u, ok ? 1 : 0,
                               &caller, aux, &tlv);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookCreateProcessAsUserW(
    _In_opt_ HANDLE token, _In_opt_ LPCWSTR app_name, _Inout_opt_ LPWSTR cmd_line,
    _In_opt_ LPSECURITY_ATTRIBUTES proc_attrs, _In_opt_ LPSECURITY_ATTRIBUTES thread_attrs,
    _In_ BOOL inherit_handles, _In_ DWORD creation_flags, _In_opt_ LPVOID env,
    _In_opt_ LPCWSTR current_dir, _In_ LPSTARTUPINFOW si, _Out_ LPPROCESS_INFORMATION pi) {
  SvCreateProcessAsUserWFn orig = (SvCreateProcessAsUserWFn)g_orig_create_process_as_user_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(token, app_name, cmd_line, proc_attrs, thread_attrs, inherit_handles,
                       creation_flags, env, current_dir, si, pi);

  uint32_t slot = 0u;
  if (token != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    if (!SvHookIsSandboxDowngradeToken(token)) {
      char app[160] = {0};
      char cmd[224] = {0};
      const uint16_t alen =
          SvHookReadWideToUtf8((const uint16_t*)app_name, app, sizeof(app), NULL);
      const uint16_t clen =
          SvHookReadWideToUtf8((const uint16_t*)cmd_line, cmd, sizeof(cmd), NULL);
      SvCallerInfo caller = {0};
      SvClassifyCallerAddress(ret_addr, &caller);
      SvHookPublishWithCaller(kSvApiCreateProcessAsUserW, kSvApiCatService, 0u, ok ? 1 : 0, &caller,
                              (uint64_t)creation_flags, app, alen, cmd, clen, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

// ---------------------------------------------------------------------------
// Extended Anti-VM, Anti-Debug, Hardware Fingerprinting & Callback Hooks (14 APIs)
// ---------------------------------------------------------------------------

static NTSTATUS NTAPI HookNtQueryLicenseValue(_In_ PUNICODE_STRING value_name,
                                              _Out_opt_ PULONG type, _Out_opt_ PVOID data,
                                              _In_ ULONG data_size, _Out_ PULONG result_data_size) {
  SvNtQueryLicenseValueFn orig = (SvNtQueryLicenseValueFn)g_orig_nt_query_license_value;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(value_name, type, data, data_size, result_data_size);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  const bool have_name = SvTlvAddUnicodeString(&tlv, 0u, value_name, 160u);
  const char* name_ascii = NULL;
  uint16_t name_ascii_len = 0u;
  if (have_name && tlv.len >= 4u && tlv.buf[0] == 0u && tlv.buf[1] == (uint8_t)kSvTlvUtf8) {
    name_ascii_len = (uint16_t)((uint16_t)tlv.buf[2] | ((uint16_t)tlv.buf[3] << 8));
    if ((size_t)4u + (size_t)name_ascii_len <= (size_t)tlv.len) {
      name_ascii = (const char*)(tlv.buf + 4);
    } else {
      name_ascii_len = 0u;
    }
  }

  const bool is_vm_detect =
      (name_ascii != NULL && name_ascii_len > 0u) &&
      (SvAsciiContainsIgnoreCase(name_ascii, name_ascii_len, "Kernel-VMDetection-Private", 26u) ||
       SvAsciiContainsIgnoreCase(name_ascii, name_ascii_len, "VMDetection", 11u));

  volatile NTSTATUS status = orig(value_name, type, data, data_size, result_data_size);

  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);
  if (is_vm_detect || caller.trust_tier >= kSvCallerTrustApp) {
    uint32_t val_type = 0u;
    if (NT_SUCCESS(status) && type != NULL) {
      (void)SvSafeReadU32(type, &val_type);
    }
    (void)SvTlvAddU32(&tlv, 1u, val_type);
    const uint16_t ev_flags = is_vm_detect ? (uint16_t)kSvEventFlagRootDeviceProbe : 0u;
    SvHookPublishTlvWithCaller(kSvApiNtQueryLicenseValue, kSvApiCatAntiEvasion, ev_flags,
                               (int32_t)status, &caller, (uint64_t)val_type, &tlv);
    if (is_vm_detect) {
      (void)SvRingPublishSecuritySignal(kSvSignalAntiVmRootDevice, kSvSeverityHigh, 88u,
                                        caller.trust_tier, caller.caller_rva, (uint64_t)val_type,
                                        name_ascii, name_ascii_len);
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookNtQueryObject(_In_opt_ HANDLE handle, _In_ ULONG info_class,
                                        _Out_opt_ PVOID object_info, _In_ ULONG object_info_len,
                                        _Out_opt_ PULONG ret_len) {
  SvNtQueryObjectFn orig = (SvNtQueryObjectFn)g_orig_nt_query_object;
  uint32_t slot = 0u;
  if (!SvRingIsActive() || !SvReentrancyEnter(&slot)) {
    volatile NTSTATUS passthrough_status =
        orig(handle, info_class, object_info, object_info_len, ret_len);
    return passthrough_status;
  }
  const void* ret_addr = _ReturnAddress();
  volatile NTSTATUS status = orig(handle, info_class, object_info, object_info_len, ret_len);

  if (info_class == kSvObjectTypeInformationClass || info_class == kSvObjectTypesInformationClass) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      bool is_debug_type = (info_class == kSvObjectTypesInformationClass);
      if (!is_debug_type && NT_SUCCESS(status) && object_info != NULL &&
          object_info_len >= (ULONG)sizeof(UNICODE_STRING)) {
        uint16_t type_wide[32] = {0};
        size_t type_chars = 0u;
        if (SvSafeReadUnicodeString((const UNICODE_STRING*)object_info, type_wide, 32u, &type_chars,
                                    NULL) &&
            type_chars >= 11u &&
            SvWideStartsWithAsciiIgnoreCase(type_wide, type_chars, "DebugObject", 11u)) {
          is_debug_type = true;
        }
      }
      // A tool that lists handles asks for the type of every one of them, and a flood of such
      // records would push out others. They tell something only when debug objects are involved, or
      // when the caller is code without a module, whose calls the host counts whatever they are.
      if (is_debug_type || caller.trust_tier >= kSvCallerTrustUnbackedExec) {
        SvTlvBuilder tlv;
        SvTlvInit(&tlv);
        (void)SvTlvAddPtr(&tlv, 0u, handle);
        (void)SvTlvAddU32(&tlv, 1u, (uint32_t)info_class);
        (void)SvTlvAddU32(&tlv, 2u, (uint32_t)object_info_len);
        SvHookPublishTlvWithCaller(kSvApiNtQueryObject, kSvApiCatAntiEvasion, 0u, (int32_t)status,
                                   &caller, (uint64_t)info_class, &tlv);
      }
      if (is_debug_type) {
        (void)SvRingPublishSecuritySignal(kSvSignalAntiDebugQuery, kSvSeverityHigh, 82u,
                                          caller.trust_tier, caller.caller_rva,
                                          (uint64_t)info_class, NULL, 0u);
      }
    }
  }
  SvReentrancyLeave(slot);
  return status;
}

static NTSTATUS NTAPI HookRtlGetVersion(_Inout_ PRTL_OSVERSIONINFOW version_info) {
  SvRtlGetVersionFn orig = (SvRtlGetVersionFn)g_orig_rtl_get_version;
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(version_info);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      RTL_OSVERSIONINFOW ver = {0};
      uint32_t major = 0u;
      uint32_t minor = 0u;
      uint32_t build = 0u;
      if (NT_SUCCESS(status) && version_info != NULL &&
          SvSafeCopyBytes(&ver, version_info, sizeof(ver))) {
        major = (uint32_t)ver.dwMajorVersion;
        minor = (uint32_t)ver.dwMinorVersion;
        build = (uint32_t)ver.dwBuildNumber;
      }
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, major);
      (void)SvTlvAddU32(&tlv, 1u, minor);
      (void)SvTlvAddU32(&tlv, 2u, build);
      SvHookPublishTlvWithCaller(kSvApiRtlGetVersion, kSvApiCatAntiEvasion, 0u, (int32_t)status,
                                 &caller, ((uint64_t)major << 32) | (uint64_t)build, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

static bool IsDotNetEtwTamperEnvName(_In_reads_(len) const char* name, _In_ size_t len) {
  return SvAsciiEqualsIgnoreCase(name, len, "COMPlus_ETWEnabled", 18u) ||
         SvAsciiEqualsIgnoreCase(name, len, "DOTNET_ETWEnabled", 17u) ||
         SvAsciiEqualsIgnoreCase(name, len, "DOTNET_EnableDiagnostics", 24u) ||
         SvAsciiEqualsIgnoreCase(name, len, "COMPlus_EnableDiagnostics", 25u);
}

// Streams an arbitrarily long counted UTF-16 value (up to Windows' 32,767-WCHAR environment
// variable limit in 64-WCHAR stack chunks) to match whitespace/quote-trimmed "0" / "00..." /
// "0x0..." / "false" without failing open on values padded past 64 or 4096 characters.
_Success_(return) __declspec(noinline) static bool IsWideDotNetEtwDisableValue(
    _In_reads_(value_length) PCWSTR value, _In_ SIZE_T value_length,
    _Out_writes_to_(preview_cap, *out_preview_len) char* preview_utf8, _In_ size_t preview_cap,
    _Out_ size_t* out_preview_len) {
  *out_preview_len = 0u;
  if (preview_cap > 0u) {
    preview_utf8[0] = '\0';
  }
  if (value == NULL || value_length == 0u || value_length > 32768u || preview_cap < 2u) {
    return false;
  }

  enum {
    kValStateLeading = 0u,
    kValStateAfterLeadingZero = 1u,
    kValStateHexNeedZero = 2u,
    kValStateZeros = 3u,
    kValStateFalse = 4u,
    kValStateTrailing = 5u,
    kValStateTrailingNul = 6u,
  };
  static const char kFalseWord[5] = {'f', 'a', 'l', 's', 'e'};

  uint32_t state = kValStateLeading;
  size_t false_idx = 0u;
  bool matched = false;
  size_t plen = 0u;
  const size_t total = (size_t)value_length;

  for (size_t offset = 0u; offset < total; offset += 64u) {
    const size_t chunk_chars = ((total - offset) < 64u) ? (total - offset) : 64u;
    uint16_t wide_chunk[64] = {0};
    if (!SvSafeCopyBytes(wide_chunk, value + offset, chunk_chars * sizeof(uint16_t))) {
      return false;
    }

    for (size_t i = 0u; i < chunk_chars; ++i) {
      const uint16_t wc = wide_chunk[i];
      if (wc == 0u) {
        state = kValStateTrailingNul;
        continue;
      }
      if (wc > 0x7Fu) {
        return false;
      }
      const char ch = (char)wc;
      const bool is_trim = (ch == ' ' || ch == '\t' || ch == '"' || ch == '\'');

      if (state == kValStateTrailingNul) {
        return false;
      }
      if (!is_trim && plen + 1u < preview_cap) {
        preview_utf8[plen++] = ch;
      }

      if (state == kValStateLeading) {
        if (is_trim) {
          continue;
        }
        if (ch == '0') {
          state = kValStateAfterLeadingZero;
          matched = true;
        } else if (ch == 'f' || ch == 'F') {
          state = kValStateFalse;
          false_idx = 1u;
          matched = false;
        } else {
          return false;
        }
      } else if (state == kValStateAfterLeadingZero) {
        if (ch == 'x' || ch == 'X') {
          state = kValStateHexNeedZero;
          matched = false;
        } else if (ch == '0') {
          state = kValStateZeros;
          matched = true;
        } else if (is_trim) {
          state = kValStateTrailing;
        } else {
          return false;
        }
      } else if (state == kValStateHexNeedZero) {
        if (ch == '0') {
          state = kValStateZeros;
          matched = true;
        } else {
          return false;
        }
      } else if (state == kValStateZeros) {
        if (ch == '0') {
          continue;
        }
        if (is_trim) {
          state = kValStateTrailing;
        } else {
          return false;
        }
      } else if (state == kValStateFalse) {
        if (false_idx < 5u) {
          const char lower = (ch >= 'A' && ch <= 'Z') ? (char)(ch + ('a' - 'A')) : ch;
          if (lower != kFalseWord[false_idx]) {
            return false;
          }
          ++false_idx;
          if (false_idx == 5u) {
            matched = true;
          }
        } else if (is_trim) {
          state = kValStateTrailing;
        } else {
          return false;
        }
      } else {
        // kValStateTrailing
        if (!is_trim) {
          return false;
        }
      }
    }
  }

  if (!matched || plen == 0u) {
    return false;
  }
  preview_utf8[plen] = '\0';
  *out_preview_len = plen;
  return true;
}

__declspec(noinline) static void PublishDotNetEnvTamper(
    _In_ const void* ret_addr, _In_ NTSTATUS status, _In_reads_(name_len) const char* name_utf8,
    _In_ size_t name_len, _In_reads_(val_len) const char* val_utf8, _In_ size_t val_len) {
  SvCallerInfo caller = {0};
  SvClassifyCallerAddress(ret_addr, &caller);

  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddUtf8(&tlv, 0u, name_utf8, name_len);
  (void)SvTlvAddUtf8(&tlv, 1u, val_utf8, val_len);
  SvHookPublishTlvWithCaller(kSvApiRtlSetEnvironmentVar, kSvApiCatAntiEvasion, 0u, (int32_t)status,
                             &caller, 0u, &tlv);

  char detail[80] = {0};
  size_t dlen = (name_len <= 40u) ? name_len : 40u;
  if (dlen > 0u) {
    memcpy(detail, name_utf8, dlen);
  }
  if (dlen < sizeof(detail) - 1u) {
    detail[dlen++] = '=';
  }
  const size_t vcap = sizeof(detail) - dlen;
  const size_t vcopy = (val_len <= vcap) ? val_len : vcap;
  if (vcopy > 0u) {
    memcpy(detail + dlen, val_utf8, vcopy);
    dlen += vcopy;
  }
  (void)SvRingPublishSecuritySignal(kSvSignalDotNetEtwTampered, kSvSeverityCritical, 92u,
                                    caller.trust_tier, caller.caller_rva, 0u, detail,
                                    (uint16_t)dlen);
}

// Single Pass-1 choke point for SetEnvironmentVariableW/A, _wputenv/_putenv, .NET
// Environment.SetEnvironmentVariable, and direct ntdll!RtlSetEnvironmentVar calls.
// Note: name_length and value_length are WCHAR character counts (not guaranteed NUL-terminated),
// and SetEnvironmentVariableA enters from ntdll!RtlSetEnvironmentVariable (trust_tier == 0), so
// .NET ETW tamper signaling is intentionally NOT gated on caller.trust_tier >= kSvCallerTrustApp.
static NTSTATUS NTAPI HookRtlSetEnvironmentVar(_Inout_opt_ PWSTR* environment,
                                               _In_reads_(name_length) PCWSTR name,
                                               _In_ SIZE_T name_length,
                                               _In_reads_opt_(value_length) PCWSTR value,
                                               _In_ SIZE_T value_length) {
  SvRtlSetEnvironmentVarFn orig = (SvRtlSetEnvironmentVarFn)g_orig_rtl_set_env_var;
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(environment, name, name_length, value, value_length);

  uint32_t slot = 0u;
  if (name != NULL && name_length > 0u && name_length <= 64u && value != NULL &&
      value_length > 0u && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint16_t name_wide[64] = {0};
    if (SvSafeCopyBytes(name_wide, name, name_length * sizeof(uint16_t))) {
      size_t nchars = (size_t)name_length;
      while (nchars > 0u && name_wide[nchars - 1u] == 0u) {
        --nchars;
      }
      if (nchars > 0u) {
        char name_utf8[64] = {0};
        const size_t nlen =
            SvUtf16ToUtf8(name_wide, nchars, name_utf8, sizeof(name_utf8), NULL);
        if (nlen > 0u && IsDotNetEtwTamperEnvName(name_utf8, nlen)) {
          char val_utf8[64] = {0};
          size_t vlen = 0u;
          if (IsWideDotNetEtwDisableValue(value, value_length, val_utf8, sizeof(val_utf8),
                                          &vlen)) {
            PublishDotNetEnvTamper(ret_addr, status, name_utf8, nlen, val_utf8, vlen);
          }
        }
      }
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

static PVOID WINAPI HookSetupDiGetClassDevsW(_In_opt_ const GUID* class_guid,
                                             _In_opt_ PCWSTR enumerator, _In_opt_ HWND hwnd_parent,
                                             _In_ DWORD flags) {
  SvSetupDiGetClassDevsWFn orig = (SvSetupDiGetClassDevsWFn)g_orig_setupdi_get_class_devs_w;
  const void* ret_addr = _ReturnAddress();
  PVOID res = orig(class_guid, enumerator, hwnd_parent, flags);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      if (class_guid != NULL) {
        GUID g = {0};
        if (SvSafeCopyBytes(&g, class_guid, sizeof(g))) {
          (void)SvTlvAddGuid(&tlv, 0u, &g);
        }
      }
      if (enumerator != NULL) {
        (void)SvTlvAddWideString(&tlv, 1u, (const uint16_t*)enumerator, 128u);
      }
      (void)SvTlvAddU32(&tlv, 2u, (uint32_t)flags);
      SvHookPublishTlvWithCaller(kSvApiSetupDiGetClassDevsW, kSvApiCatAntiEvasion, 0u,
                                 (res != INVALID_HANDLE_VALUE) ? 1 : 0, &caller, (uint64_t)flags,
                                 &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

static BOOL WINAPI HookSetupDiEnumDeviceInfo(_In_ PVOID dev_info_set, _In_ DWORD member_index,
                                             _Out_ PVOID dev_info_data) {
  SvSetupDiEnumDeviceInfoFn orig = (SvSetupDiEnumDeviceInfoFn)g_orig_setupdi_enum_device_info;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(dev_info_set, member_index, dev_info_data);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      const uint32_t cap = SvRingGetRateCapPerSec();
      const uint32_t eff_cap = (cap > 0u) ? cap : 16u;
      if (SvRateLimitAllow(kSvSetupDiEnumRateLimitSlot, eff_cap, NULL)) {
        SvTlvBuilder tlv;
        SvTlvInit(&tlv);
        (void)SvTlvAddPtr(&tlv, 0u, dev_info_set);
        (void)SvTlvAddU32(&tlv, 1u, (uint32_t)member_index);
        SvHookPublishTlvWithCaller(kSvApiSetupDiEnumDeviceInfo, kSvApiCatAntiEvasion, 0u,
                                   ok ? 1 : 0, &caller, (uint64_t)member_index, &tlv);
      }
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookSetupDiGetDeviceRegistryPropertyW(
    _In_ PVOID dev_info_set, _In_ PVOID dev_info_data, _In_ DWORD property,
    _Out_opt_ PDWORD reg_data_type, _Out_opt_ PBYTE prop_buffer, _In_ DWORD prop_buffer_size,
    _Out_opt_ PDWORD required_size) {
  SvSetupDiGetDeviceRegistryPropertyWFn orig =
      (SvSetupDiGetDeviceRegistryPropertyWFn)g_orig_setupdi_get_dev_reg_prop_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(dev_info_set, dev_info_data, property, reg_data_type, prop_buffer,
                       prop_buffer_size, required_size);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      uint32_t rtype = 0u;
      if (ok && reg_data_type != NULL) {
        (void)SvSafeReadU32(reg_data_type, &rtype);
      }
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, (uint32_t)property);
      if (ok && prop_buffer != NULL && prop_buffer_size >= 2u &&
          (rtype == REG_SZ || rtype == REG_EXPAND_SZ || rtype == REG_MULTI_SZ || rtype == 0u)) {
        const size_t max_chars = (prop_buffer_size / 2u < 128u) ? (prop_buffer_size / 2u) : 128u;
        (void)SvTlvAddWideString(&tlv, 1u, (const uint16_t*)prop_buffer, max_chars);
      }
      SvHookPublishTlvWithCaller(kSvApiSetupDiGetDeviceRegistryPropertyW, kSvApiCatAntiEvasion, 0u,
                                 ok ? 1 : 0, &caller, (uint64_t)property, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookSetupDiGetDeviceInstanceIdW(_In_ PVOID dev_info_set,
                                                   _In_ PVOID dev_info_data,
                                                   _Out_opt_ PWSTR dev_inst_id,
                                                   _In_ DWORD dev_inst_id_size,
                                                   _Out_opt_ PDWORD required_size) {
  SvSetupDiGetDeviceInstanceIdWFn orig =
      (SvSetupDiGetDeviceInstanceIdWFn)g_orig_setupdi_get_dev_inst_id_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(dev_info_set, dev_info_data, dev_inst_id, dev_inst_id_size, required_size);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      if (ok && dev_inst_id != NULL && dev_inst_id_size > 0u) {
        const size_t max_chars = (dev_inst_id_size < 160u) ? (size_t)dev_inst_id_size : 160u;
        (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)dev_inst_id, max_chars);
      }
      SvHookPublishTlvWithCaller(kSvApiSetupDiGetDeviceInstanceIdW, kSvApiCatAntiEvasion, 0u,
                                 ok ? 1 : 0, &caller, 0u, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static NTSTATUS WINAPI HookCallNtPowerInformation(_In_ ULONG info_level, _In_opt_ PVOID in_buf,
                                                  _In_ ULONG in_len, _Out_opt_ PVOID out_buf,
                                                  _In_ ULONG out_len) {
  SvCallNtPowerInformationFn orig = (SvCallNtPowerInformationFn)g_orig_call_nt_power_info;
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(info_level, in_buf, in_len, out_buf, out_len);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, (uint32_t)info_level);
      (void)SvTlvAddU32(&tlv, 1u, (uint32_t)out_len);
      SvHookPublishTlvWithCaller(kSvApiCallNtPowerInformation, kSvApiCatAntiEvasion, 0u,
                                 (int32_t)status, &caller, (uint64_t)info_level, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

static BOOLEAN WINAPI HookGetPwrCapabilities(_Out_ PSYSTEM_POWER_CAPABILITIES lpspc) {
  SvGetPwrCapabilitiesFn orig = (SvGetPwrCapabilitiesFn)g_orig_get_pwr_capabilities;
  const void* ret_addr = _ReturnAddress();
  const BOOLEAN ok = orig(lpspc);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      uint32_t thermal = 0u;
      if (ok && lpspc != NULL) {
        SYSTEM_POWER_CAPABILITIES spc = {0};
        if (SvSafeCopyBytes(&spc, lpspc, sizeof(spc))) {
          thermal = spc.ThermalControl ? 1u : 0u;
        }
      }
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, thermal);
      SvHookPublishTlvWithCaller(kSvApiGetPwrCapabilities, kSvApiCatAntiEvasion, 0u, ok ? 1 : 0,
                                 &caller, (uint64_t)thermal, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static HRESULT WINAPI HookCreateDxgiFactory(_In_ const GUID* riid, _Out_ PVOID* pp_factory) {
  SvCreateDxgiFactoryFn orig = (SvCreateDxgiFactoryFn)g_orig_create_dxgi_factory;
  const void* ret_addr = _ReturnAddress();
  const HRESULT hr = orig(riid, pp_factory);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      if (riid != NULL) {
        GUID g = {0};
        if (SvSafeCopyBytes(&g, riid, sizeof(g))) {
          (void)SvTlvAddGuid(&tlv, 0u, &g);
        }
      }
      SvHookPublishTlvWithCaller(kSvApiCreateDXGIFactory, kSvApiCatAntiEvasion, 0u, (int32_t)hr,
                                 &caller, 0u, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return hr;
}

static HRESULT WINAPI HookCreateDxgiFactory1(_In_ const GUID* riid, _Out_ PVOID* pp_factory) {
  SvCreateDxgiFactoryFn orig = (SvCreateDxgiFactoryFn)g_orig_create_dxgi_factory1;
  const void* ret_addr = _ReturnAddress();
  const HRESULT hr = orig(riid, pp_factory);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      if (riid != NULL) {
        GUID g = {0};
        if (SvSafeCopyBytes(&g, riid, sizeof(g))) {
          (void)SvTlvAddGuid(&tlv, 0u, &g);
        }
      }
      SvHookPublishTlvWithCaller(kSvApiCreateDXGIFactory1, kSvApiCatAntiEvasion, 0u, (int32_t)hr,
                                 &caller, 0u, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return hr;
}

static HRESULT WINAPI HookCreateDxgiFactory2(_In_ UINT flags, _In_ const GUID* riid,
                                             _Out_ PVOID* pp_factory) {
  SvCreateDxgiFactory2Fn orig = (SvCreateDxgiFactory2Fn)g_orig_create_dxgi_factory2;
  const void* ret_addr = _ReturnAddress();
  const HRESULT hr = orig(flags, riid, pp_factory);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, (uint32_t)flags);
      if (riid != NULL) {
        GUID g = {0};
        if (SvSafeCopyBytes(&g, riid, sizeof(g))) {
          (void)SvTlvAddGuid(&tlv, 1u, &g);
        }
      }
      SvHookPublishTlvWithCaller(kSvApiCreateDXGIFactory2, kSvApiCatAntiEvasion, 0u, (int32_t)hr,
                                 &caller, (uint64_t)flags, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return hr;
}

static BOOL WINAPI HookEnumWindows(_In_ PVOID enum_func, _In_ LPARAM l_param) {
  SvEnumWindowsFn orig = (SvEnumWindowsFn)g_orig_enum_windows;
  const void* ret_addr = _ReturnAddress();

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const bool unbacked_cb = IsEvasionCallbackUnbackedExec(enum_func);
    if (unbacked_cb || caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, enum_func);
      (void)SvTlvAddI64(&tlv, 1u, (int64_t)l_param);
      SvHookPublishTlvWithCaller(kSvApiEnumWindows, kSvApiCatAntiEvasion, 0u, 1, &caller,
                                 (uint64_t)(uintptr_t)enum_func, &tlv);
      if (unbacked_cb) {
        (void)SvRingPublishSecuritySignal(kSvSignalRwToRxUnpack, kSvSeverityHigh, 90u,
                                          caller.trust_tier, caller.caller_rva,
                                          (uint64_t)(uintptr_t)enum_func, NULL, 0u);
      }
    }
    SvReentrancyLeave(slot);
  }
  return orig(enum_func, l_param);
}

static BOOL WINAPI HookGetPhysicallyInstalledSystemMemory(_Out_ PULONGLONG total_mem_kb) {
  SvGetPhysicallyInstalledSystemMemoryFn orig =
      (SvGetPhysicallyInstalledSystemMemoryFn)g_orig_get_phys_sys_memory;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(total_mem_kb);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      uint64_t mem_kb = 0u;
      if (ok && total_mem_kb != NULL) {
        (void)SvSafeReadU64(total_mem_kb, &mem_kb);
      }
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU64(&tlv, 0u, mem_kb);
      SvHookPublishTlvWithCaller(kSvApiGetPhysicallyInstalledSystemMemory, kSvApiCatAntiEvasion, 0u,
                                 ok ? 1 : 0, &caller, mem_kb, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

// ---------------------------------------------------------------------------
// Catalog Registration Tables
// ---------------------------------------------------------------------------

static const SvHookSpec kSvEvasionNtdllSpecs[] = {
    {"LdrLoadDll", "ntdll!LdrLoadDll", (void*)HookLdrLoadDll, &g_orig_ldr_load_dll, false},
    {"LdrGetProcedureAddress", "ntdll!LdrGetProcedureAddress", (void*)HookLdrGetProcedureAddress,
     &g_orig_ldr_get_proc_addr, false},
    {"NtQuerySystemInformation", "ntdll!NtQuerySystemInformation",
     (void*)HookNtQuerySystemInformation, &g_orig_nt_query_sys_info, false},
    {"NtQueryInformationProcess", "ntdll!NtQueryInformationProcess",
     (void*)HookNtQueryInformationProcess, &g_orig_nt_query_info_proc, false},
    {"NtSetInformationThread", "ntdll!NtSetInformationThread", (void*)HookNtSetInformationThread,
     &g_orig_nt_set_info_thread, false},
    {"NtDelayExecution", "ntdll!NtDelayExecution", (void*)HookNtDelayExecution,
     &g_orig_nt_delay_exec, false},
    {"NtQueryLicenseValue", "ntdll!NtQueryLicenseValue", (void*)HookNtQueryLicenseValue,
     &g_orig_nt_query_license_value, false},
    {"NtQueryObject", "ntdll!NtQueryObject", (void*)HookNtQueryObject, &g_orig_nt_query_object,
     false},
    {"RtlGetVersion", "ntdll!RtlGetVersion", (void*)HookRtlGetVersion, &g_orig_rtl_get_version,
     false},
    {"RtlSetEnvironmentVar", "ntdll!RtlSetEnvironmentVar", (void*)HookRtlSetEnvironmentVar,
     &g_orig_rtl_set_env_var, false},
};

static const SvHookSpec kSvEvasionKernelSpecs[] = {
    {"GetSystemFirmwareTable", "kernel32!GetSystemFirmwareTable", (void*)HookGetSystemFirmwareTable,
     &g_orig_get_sys_firmware_table, false},
    {"IsDebuggerPresent", "kernelbase!IsDebuggerPresent", (void*)HookIsDebuggerPresent,
     &g_orig_is_debugger_present, false},
    {"CheckRemoteDebuggerPresent", "kernelbase!CheckRemoteDebuggerPresent",
     (void*)HookCheckRemoteDebuggerPresent, &g_orig_check_remote_debugger, false},
    {"OutputDebugStringW", "kernelbase!OutputDebugStringW", (void*)HookOutputDebugStringW,
     &g_orig_output_debug_string_w, false},
    {"GetEnvironmentVariableW", "kernelbase!GetEnvironmentVariableW",
     (void*)HookGetEnvironmentVariableW, &g_orig_get_env_var_w, false},
    {"GetVolumeInformationW", "kernelbase!GetVolumeInformationW", (void*)HookGetVolumeInformationW,
     &g_orig_get_volume_info_w, false},
    {"GetDiskFreeSpaceExW", "kernelbase!GetDiskFreeSpaceExW", (void*)HookGetDiskFreeSpaceExW,
     &g_orig_get_disk_free_space_ex_w, false},
    {"GetSystemInfo", "kernelbase!GetSystemInfo", (void*)HookGetSystemInfo, &g_orig_get_system_info,
     false},
    {"GlobalMemoryStatusEx", "kernelbase!GlobalMemoryStatusEx", (void*)HookGlobalMemoryStatusEx,
     &g_orig_global_mem_status_ex, false},
    {"GetPhysicallyInstalledSystemMemory", "kernelbase!GetPhysicallyInstalledSystemMemory",
     (void*)HookGetPhysicallyInstalledSystemMemory, &g_orig_get_phys_sys_memory, false},
    {"ImpersonateLoggedOnUser", "kernelbase!ImpersonateLoggedOnUser",
     (void*)HookImpersonateLoggedOnUser, &g_orig_impersonate_logged_on_user, false},
    {"CreateProcessAsUserW", "kernelbase!CreateProcessAsUserW", (void*)HookCreateProcessAsUserW,
     &g_orig_create_process_as_user_w, false},
};

static const SvHookSpec kSvEvasionUser32Specs[] = {
    {"GetSystemMetrics", "user32!GetSystemMetrics", (void*)HookGetSystemMetrics,
     &g_orig_get_system_metrics, false},
    {"EnumDisplayDevicesW", "user32!EnumDisplayDevicesW", (void*)HookEnumDisplayDevicesW,
     &g_orig_enum_display_devices_w, false},
    {"GetLastInputInfo", "user32!GetLastInputInfo", (void*)HookGetLastInputInfo,
     &g_orig_get_last_input_info, false},
    {"GetCursorPos", "user32!GetCursorPos", (void*)HookGetCursorPos, &g_orig_get_cursor_pos, false},
    {"FindWindowW", "user32!FindWindowW", (void*)HookFindWindowW, &g_orig_find_window_w, false},
    {"GetForegroundWindow", "user32!GetForegroundWindow", (void*)HookGetForegroundWindow,
     &g_orig_get_foreground_window, false},
    {"EnumWindows", "user32!EnumWindows", (void*)HookEnumWindows, &g_orig_enum_windows, false},
    {"SetWindowsHookExW", "user32!SetWindowsHookExW", (void*)HookSetWindowsHookExW,
     &g_orig_set_windows_hook_ex_w, false},
    {"SetWindowsHookExA", "user32!SetWindowsHookExA", (void*)HookSetWindowsHookExA,
     &g_orig_set_windows_hook_ex_a, false},
    {"GetAsyncKeyState", "user32!GetAsyncKeyState", (void*)HookGetAsyncKeyState,
     &g_orig_get_async_key_state, false},
    {"GetClipboardData", "user32!GetClipboardData", (void*)HookGetClipboardData,
     &g_orig_get_clipboard_data, false},
    {"SetClipboardData", "user32!SetClipboardData", (void*)HookSetClipboardData,
     &g_orig_set_clipboard_data, false},
};

static const SvHookSpec kSvEvasionGdi32Specs[] = {
    {"BitBlt", "gdi32!BitBlt", (void*)HookBitBlt, &g_orig_bitblt, false},
};

static const SvHookSpec kSvEvasionWtsSpecs[] = {
    {"WTSQuerySessionInformationW", "wtsapi32!WTSQuerySessionInformationW",
     (void*)HookWtsQuerySessionInformationW, &g_orig_wts_query_session_info_w, false},
};

static const SvHookSpec kSvEvasionIphlpSpecs[] = {
    {"GetAdaptersAddresses", "iphlpapi!GetAdaptersAddresses", (void*)HookGetAdaptersAddresses,
     &g_orig_get_adapters_addresses, false},
};

static const SvHookSpec kSvEvasionSetupApiSpecs[] = {
    {"SetupDiGetClassDevsW", "setupapi!SetupDiGetClassDevsW", (void*)HookSetupDiGetClassDevsW,
     &g_orig_setupdi_get_class_devs_w, false},
    {"SetupDiEnumDeviceInfo", "setupapi!SetupDiEnumDeviceInfo", (void*)HookSetupDiEnumDeviceInfo,
     &g_orig_setupdi_enum_device_info, false},
    {"SetupDiGetDeviceRegistryPropertyW", "setupapi!SetupDiGetDeviceRegistryPropertyW",
     (void*)HookSetupDiGetDeviceRegistryPropertyW, &g_orig_setupdi_get_dev_reg_prop_w, false},
    {"SetupDiGetDeviceInstanceIdW", "setupapi!SetupDiGetDeviceInstanceIdW",
     (void*)HookSetupDiGetDeviceInstanceIdW, &g_orig_setupdi_get_dev_inst_id_w, false},
};

static const SvHookSpec kSvEvasionPowrProfSpecs[] = {
    {"CallNtPowerInformation", "powrprof!CallNtPowerInformation", (void*)HookCallNtPowerInformation,
     &g_orig_call_nt_power_info, false},
    {"GetPwrCapabilities", "powrprof!GetPwrCapabilities", (void*)HookGetPwrCapabilities,
     &g_orig_get_pwr_capabilities, false},
};

static const SvHookSpec kSvEvasionDxgiSpecs[] = {
    {"CreateDXGIFactory", "dxgi!CreateDXGIFactory", (void*)HookCreateDxgiFactory,
     &g_orig_create_dxgi_factory, false},
    {"CreateDXGIFactory1", "dxgi!CreateDXGIFactory1", (void*)HookCreateDxgiFactory1,
     &g_orig_create_dxgi_factory1, false},
    {"CreateDXGIFactory2", "dxgi!CreateDXGIFactory2", (void*)HookCreateDxgiFactory2,
     &g_orig_create_dxgi_factory2, false},
};

static const SvHookSpec kSvServiceSpecs[] = {
    {"OpenSCManagerW", "sechost!OpenSCManagerW", (void*)HookOpenSCManagerW,
     &g_orig_open_sc_manager_w, false},
    {"OpenServiceW", "sechost!OpenServiceW", (void*)HookOpenServiceW, &g_orig_open_service_w,
     false},
    {"CreateServiceW", "sechost!CreateServiceW", (void*)HookCreateServiceW,
     &g_orig_create_service_w, false},
    {"CreateServiceA", "sechost!CreateServiceA", (void*)HookCreateServiceA,
     &g_orig_create_service_a, false},
    {"ChangeServiceConfigW", "sechost!ChangeServiceConfigW", (void*)HookChangeServiceConfigW,
     &g_orig_change_service_config_w, false},
    {"StartServiceW", "sechost!StartServiceW", (void*)HookStartServiceW, &g_orig_start_service_w,
     false},
    {"DeleteService", "sechost!DeleteService", (void*)HookDeleteService, &g_orig_delete_service,
     false},
    {"ControlTraceW", "sechost!ControlTraceW", (void*)HookControlTraceW, &g_orig_control_trace_w,
     false},
    {"StopTraceW", "sechost!StopTraceW", (void*)HookStopTraceW, &g_orig_stop_trace_w, false},
    {"CredEnumerateW", "sechost!CredEnumerateW", (void*)HookCredEnumerateW,
     &g_orig_cred_enumerate_w, false},
    {"ImpersonateLoggedOnUser", "advapi32!ImpersonateLoggedOnUser",
     (void*)HookImpersonateLoggedOnUser, &g_orig_impersonate_logged_on_user, false},
    {"CreateProcessWithLogonW", "advapi32!CreateProcessWithLogonW",
     (void*)HookCreateProcessWithLogonW, &g_orig_create_process_with_logon_w, false},
    {"CreateProcessWithTokenW", "advapi32!CreateProcessWithTokenW",
     (void*)HookCreateProcessWithTokenW, &g_orig_create_process_with_token_w, false},
    {"CreateProcessAsUserW", "advapi32!CreateProcessAsUserW", (void*)HookCreateProcessAsUserW,
     &g_orig_create_process_as_user_w, false},
};

_Use_decl_annotations_ void SvHooksEvasionUnhookGetSpecs(SvModuleId mod_id,
                                                         const SvHookSpec** out_specs,
                                                         size_t* out_count) {
  *out_specs = NULL;
  *out_count = 0u;
  if (mod_id == kSvModNtdll) {
    *out_specs = kSvEvasionNtdllSpecs;
    *out_count = sizeof(kSvEvasionNtdllSpecs) / sizeof(kSvEvasionNtdllSpecs[0]);
  } else if (mod_id == kSvModKernelBase || mod_id == kSvModKernel32) {
    *out_specs = kSvEvasionKernelSpecs;
    *out_count = sizeof(kSvEvasionKernelSpecs) / sizeof(kSvEvasionKernelSpecs[0]);
  } else if (mod_id == kSvModUser32) {
    if ((SvRingGetControlFlags() & kSvControlFlagEnableUser32Hook) != 0u) {
      *out_specs = kSvEvasionUser32Specs;
      *out_count = sizeof(kSvEvasionUser32Specs) / sizeof(kSvEvasionUser32Specs[0]);
    }
  } else if (mod_id == kSvModGdi32) {
    *out_specs = kSvEvasionGdi32Specs;
    *out_count = sizeof(kSvEvasionGdi32Specs) / sizeof(kSvEvasionGdi32Specs[0]);
  } else if (mod_id == kSvModWtsApi32) {
    *out_specs = kSvEvasionWtsSpecs;
    *out_count = sizeof(kSvEvasionWtsSpecs) / sizeof(kSvEvasionWtsSpecs[0]);
  } else if (mod_id == kSvModIphlpApi) {
    *out_specs = kSvEvasionIphlpSpecs;
    *out_count = sizeof(kSvEvasionIphlpSpecs) / sizeof(kSvEvasionIphlpSpecs[0]);
  } else if (mod_id == kSvModSetupApi) {
    *out_specs = kSvEvasionSetupApiSpecs;
    *out_count = sizeof(kSvEvasionSetupApiSpecs) / sizeof(kSvEvasionSetupApiSpecs[0]);
  } else if (mod_id == kSvModPowrProf) {
    *out_specs = kSvEvasionPowrProfSpecs;
    *out_count = sizeof(kSvEvasionPowrProfSpecs) / sizeof(kSvEvasionPowrProfSpecs[0]);
  } else if (mod_id == kSvModDxgi) {
    *out_specs = kSvEvasionDxgiSpecs;
    *out_count = sizeof(kSvEvasionDxgiSpecs) / sizeof(kSvEvasionDxgiSpecs[0]);
  } else if (mod_id == kSvModSechost || mod_id == kSvModAdvapi32) {
    *out_specs = kSvServiceSpecs;
    *out_count = sizeof(kSvServiceSpecs) / sizeof(kSvServiceSpecs[0]);
  }
}
