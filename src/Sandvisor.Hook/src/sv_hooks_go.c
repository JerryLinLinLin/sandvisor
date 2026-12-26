#include "sv_hooks_go.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <intrin.h>
#include <sal.h>
#include <winternl.h>

#if defined(_M_AMD64)

#include "../include/sv_hook_abi.h"
#include "../third_party/zydis/Zydis.h"
#include "sv_atomics.h"
#include "sv_caller.h"
#include "sv_crt_runtime.h"
#include "sv_module_hooks.h"
#include "sv_ntapi.h"
#include "sv_rate_limit.h"
#include "sv_reentrancy.h"
#include "sv_ring.h"
#include "sv_seh.h"
#include "sv_tlv_encoder.h"
#include "sv_trampoline.h"

// ---------------------------------------------------------------------------
// Constants, Shared MASM ABI Structs & Static .bss Scratch-Stack Pool
// ---------------------------------------------------------------------------

enum {
  kSvGoHookSlotCount = 6u,
  kSvGoOrigSlotCapacity = 8u,
  kSvGoAltStackCount = 16u,
  // 8 KiB per scratch stack (128 KiB virtual .bss, 0 bytes on disk) provides
  // headroom for SvOnGoHookEnter (~1.5 KiB) plus full Windows 11 XSTATE
  // KiUserExceptionDispatcher SEH frames (~3.7 KiB) if SvSafeCopyBytes faults.
  kSvGoAltStackBytes = 8192u,
  kSvGoPclntabMagic118 = 0xFFFFFFF0u,  // Go 1.18 - 1.19
  kSvGoPclntabMagic120 = 0xFFFFFFF1u,  // Go 1.20 - 1.25+
  kSvGoMinFuncCount = 100u,
  kSvGoMaxFuncCount = 500000u,
  kSvGoMaxSections = 64u,
  kSvGoMaxExecSections = 8u,
  kSvGoMaxSectionScanBytes = 32u * 1024u * 1024u,
  kSvGoScanChunkBytes = 512u,
  kSvGoFunctabBatchCount = 64u,
  kSvGoTlsRecordTypeAppData = 23u,
  kSvGoSyscallRateLimitSlot = 31u,
  kSvGoUnwindFrameOffset = 0x20u,
};

typedef enum SvGoHookSlotId {
  kSvGoSlotTlsWrite = 0u,
  kSvGoSlotTlsRead = 1u,
  kSvGoSlotHttpRoundTrip = 2u,
  kSvGoSlotExecCmdStart = 3u,
  kSvGoSlotNetDial = 4u,
  kSvGoSlotSyscallN = 5u,
} SvGoHookSlotId;

// Unwind-only Win64 frame layout anchored at RBP + 0x20 (establisher_frame + 0x20)
// inside alt-stack-resident SvGoAltStackInvoke (sv_go_x64.asm).
typedef struct SvGoDispatchUnwindFrame {
  uint64_t saved_stack_base;
  uint64_t saved_stack_limit;
  uint64_t alt_slot_idx;
  uint64_t tib_swapped;
} SvGoDispatchUnwindFrame;

_Static_assert(sizeof(SvGoDispatchUnwindFrame) == 0x20u,
               "SvGoDispatchUnwindFrame size mismatch with sv_go_x64.asm");
_Static_assert(offsetof(SvGoDispatchUnwindFrame, saved_stack_base) == 0x00u,
               "SvGoDispatchUnwindFrame.saved_stack_base offset mismatch");
_Static_assert(offsetof(SvGoDispatchUnwindFrame, saved_stack_limit) == 0x08u,
               "SvGoDispatchUnwindFrame.saved_stack_limit offset mismatch");
_Static_assert(offsetof(SvGoDispatchUnwindFrame, alt_slot_idx) == 0x10u,
               "SvGoDispatchUnwindFrame.alt_slot_idx offset mismatch");
_Static_assert(offsetof(SvGoDispatchUnwindFrame, tib_swapped) == 0x18u,
               "SvGoDispatchUnwindFrame.tib_swapped offset mismatch");

// Exact register snapshot written by sv_go_x64.asm on the acquired scratch stack.
typedef struct SvGoRegSnapshot {
  uint64_t rax;
  uint64_t rbx;
  uint64_t rcx;
  uint64_t rdx;
  uint64_t rdi;
  uint64_t rsi;
  uint64_t r8;
  uint64_t r9;
  uint64_t r10;
  uint64_t r11;
  uint64_t r12;
  uint64_t r13;
  uint64_t r14;
  uint64_t r15;
  uint64_t rbp;
  uint64_t orig_rsp;
  uint64_t rflags;
  uint64_t reserved;
} SvGoRegSnapshot;

_Static_assert(sizeof(SvGoRegSnapshot) == 0x90u,
               "SvGoRegSnapshot size mismatch with sv_go_x64.asm");
_Static_assert(offsetof(SvGoRegSnapshot, rax) == 0x00u, "SvGoRegSnapshot.rax offset mismatch");
_Static_assert(offsetof(SvGoRegSnapshot, rbx) == 0x08u, "SvGoRegSnapshot.rbx offset mismatch");
_Static_assert(offsetof(SvGoRegSnapshot, rcx) == 0x10u, "SvGoRegSnapshot.rcx offset mismatch");
_Static_assert(offsetof(SvGoRegSnapshot, rdx) == 0x18u, "SvGoRegSnapshot.rdx offset mismatch");
_Static_assert(offsetof(SvGoRegSnapshot, rdi) == 0x20u, "SvGoRegSnapshot.rdi offset mismatch");
_Static_assert(offsetof(SvGoRegSnapshot, rsi) == 0x28u, "SvGoRegSnapshot.rsi offset mismatch");
_Static_assert(offsetof(SvGoRegSnapshot, r8) == 0x30u, "SvGoRegSnapshot.r8 offset mismatch");
_Static_assert(offsetof(SvGoRegSnapshot, r9) == 0x38u, "SvGoRegSnapshot.r9 offset mismatch");
_Static_assert(offsetof(SvGoRegSnapshot, r10) == 0x40u, "SvGoRegSnapshot.r10 offset mismatch");
_Static_assert(offsetof(SvGoRegSnapshot, r11) == 0x48u, "SvGoRegSnapshot.r11 offset mismatch");
_Static_assert(offsetof(SvGoRegSnapshot, r12) == 0x50u, "SvGoRegSnapshot.r12 offset mismatch");
_Static_assert(offsetof(SvGoRegSnapshot, r13) == 0x58u, "SvGoRegSnapshot.r13 offset mismatch");
_Static_assert(offsetof(SvGoRegSnapshot, r14) == 0x60u, "SvGoRegSnapshot.r14 offset mismatch");
_Static_assert(offsetof(SvGoRegSnapshot, r15) == 0x68u, "SvGoRegSnapshot.r15 offset mismatch");
_Static_assert(offsetof(SvGoRegSnapshot, rbp) == 0x70u, "SvGoRegSnapshot.rbp offset mismatch");
_Static_assert(offsetof(SvGoRegSnapshot, orig_rsp) == 0x78u,
               "SvGoRegSnapshot.orig_rsp offset mismatch");
_Static_assert(offsetof(SvGoRegSnapshot, rflags) == 0x80u,
               "SvGoRegSnapshot.rflags offset mismatch");
_Static_assert(offsetof(NT_TIB, StackBase) == 0x08u && offsetof(NT_TIB, StackLimit) == 0x10u,
               "NT_TIB StackBase/StackLimit offsets must match sv_go_x64.asm");
_Static_assert(offsetof(PEB, Reserved3) + sizeof(PVOID) == 0x10u,
               "PEB ImageBaseAddress offset must match Windows x64 SDK PEB");

// Go 1.18 - 1.25+ amd64 pcHeader binary layout (runtime/symtab.go).
typedef struct SvGoPcHeader64 {
  uint32_t magic;
  uint8_t pad1;
  uint8_t pad2;
  uint8_t min_lc;
  uint8_t ptr_size;
  uint64_t nfunc;
  uint64_t nfiles;
  uint64_t text_start;
  uint64_t funcname_offset;
  uint64_t cu_offset;
  uint64_t filetab_offset;
  uint64_t pctab_offset;
  uint64_t pcln_offset;
} SvGoPcHeader64;

_Static_assert(sizeof(SvGoPcHeader64) == 72u, "SvGoPcHeader64 must be 72 bytes");

typedef struct SvGoFunctabEntry {
  uint32_t entry_off;
  uint32_t func_off;
} SvGoFunctabEntry;

typedef struct SvGoFuncInfoPrefix {
  uint32_t entry_off;
  int32_t name_off;
} SvGoFuncInfoPrefix;

// Standard Go 1.x amd64 string & slice memory layouts.
typedef struct SvGoString64 {
  uint64_t ptr;
  int64_t len;
} SvGoString64;

typedef struct SvGoSlice64 {
  uint64_t ptr;
  int64_t len;
  int64_t cap;
} SvGoSlice64;

typedef struct SvGoHttpRequestPrefix {
  SvGoString64 method;  // net/http.Request.Method (+0x00)
  uint64_t url_ptr;     // net/http.Request.URL    (+0x10)
} SvGoHttpRequestPrefix;

typedef struct SvGoUrlPrefix {
  SvGoString64 scheme;  // net/url.URL.Scheme (+0x00)
  SvGoString64 opaque;  // net/url.URL.Opaque (+0x10)
  uint64_t user_ptr;    // net/url.URL.User   (+0x20)
  SvGoString64 host;    // net/url.URL.Host   (+0x28)
  SvGoString64 path;    // net/url.URL.Path   (+0x38)
} SvGoUrlPrefix;

typedef struct SvGoExecCmdPrefix {
  SvGoString64 path;  // os/exec.Cmd.Path (+0x00)
  SvGoSlice64 args;   // os/exec.Cmd.Args (+0x10)
} SvGoExecCmdPrefix;

typedef struct SvGoAddrRange {
  uintptr_t start;
  uintptr_t end;
} SvGoAddrRange;

typedef struct SvGoImageLayout {
  uintptr_t image_base;
  uintptr_t image_end;
  uint64_t preferred_base;
  uint32_t size_of_image;
  uintptr_t text_section_va;
  uint32_t exec_range_count;
  SvGoAddrRange exec_ranges[kSvGoMaxExecSections];
} SvGoImageLayout;

typedef struct SvGoPclntabInfo {
  uintptr_t pclntab_va;
  uintptr_t text_start_va;
  uintptr_t funcnametab_va;
  uintptr_t functab_va;
  uint64_t nfunc;
  uint64_t pclntab_avail;
  uint64_t funcname_avail;
  uint64_t functab_avail;
} SvGoPclntabInfo;

typedef struct SvGoHookCandidate {
  void* func_addr;
  uint32_t max_size;
  uint8_t variant;  // 0 = primary symbol, 1 = fallback symbol
  uint8_t found;
  uint16_t reserved;
  const char* display_name;
} SvGoHookCandidate;

typedef struct SvGoTargetSymbol {
  uint8_t slot_id;
  uint8_t variant;
  uint16_t name_len;
  const char* symbol_name;
  const char* display_name;
} SvGoTargetSymbol;

// Externally linked symbols shared with sv_go_x64.asm.
void* g_go_orig_slots[kSvGoOrigSlotCapacity];
__declspec(align(16)) uint8_t g_go_alt_stacks[kSvGoAltStackCount][kSvGoAltStackBytes];
volatile uint32_t g_go_alt_stack_mask = 0u;

extern void SvGoStub0(void);
extern void SvGoStub1(void);
extern void SvGoStub2(void);
extern void SvGoStub3(void);
extern void SvGoStub4(void);
extern void SvGoStub5(void);

void SvOnGoHookEnter(_In_ uint32_t slot_id, _In_opt_ const SvGoRegSnapshot* regs);

EXCEPTION_DISPOSITION SvGoDispatchUnwindHandler(_In_opt_ PEXCEPTION_RECORD exception_record,
                                                _In_opt_ PVOID establisher_frame,
                                                _Inout_opt_ PCONTEXT context_record,
                                                _Inout_opt_ PVOID dispatcher_context);

// Unwind-only language handler for alt-stack-resident SvGoAltStackInvoke (sv_go_x64.asm).
// EstablisherFrame is SvGoAltStackInvoke's RBP (strictly inside [NT_TIB.StackLimit, StackBase]),
// with SvGoDispatchUnwindFrame at establisher_frame + kSvGoUnwindFrameOffset above the 32-byte
// Win64 shadow space. Restores NT_TIB.StackBase/StackLimit and releases the acquired scratch
// stack bit if an exception unwinds past SvOnGoHookEnter without executing normal return cleanup.
_Use_decl_annotations_ EXCEPTION_DISPOSITION
SvGoDispatchUnwindHandler(PEXCEPTION_RECORD exception_record, PVOID establisher_frame,
                          PCONTEXT context_record, PVOID dispatcher_context) {
  (void)context_record;
  (void)dispatcher_context;

  // EXCEPTION_UNWIND == EXCEPTION_UNWINDING (0x2) | EXCEPTION_EXIT_UNWIND (0x4) |
  // EXCEPTION_TARGET_UNWIND (0x20) | EXCEPTION_COLLIDED_UNWIND (0x40) == 0x66.
  if (exception_record == NULL || (exception_record->ExceptionFlags & 0x66u) == 0u ||
      establisher_frame == NULL) {
    return ExceptionContinueSearch;
  }

  SvGoDispatchUnwindFrame* frame =
      (SvGoDispatchUnwindFrame*)(void*)((uint8_t*)establisher_frame + kSvGoUnwindFrameOffset);
  if (frame->tib_swapped != 0u) {
    frame->tib_swapped = 0u;
    if (frame->saved_stack_base != 0u && frame->saved_stack_limit != 0u) {
      __writegsqword(0x08u, frame->saved_stack_base);
      __writegsqword(0x10u, frame->saved_stack_limit);
    }
  }

  const uint64_t slot_idx = frame->alt_slot_idx;
  if (slot_idx < (uint64_t)kSvGoAltStackCount) {
    frame->alt_slot_idx = ~(uint64_t)0u;
    (void)_interlockedbittestandreset((volatile LONG*)&g_go_alt_stack_mask, (LONG)slot_idx);
  }

  return ExceptionContinueSearch;
}

static uint8_t g_go_slot_variant[kSvGoHookSlotCount];
static volatile uint32_t g_go_hooks_attempted = 0u;
static volatile uint32_t g_go_tls_signal_emitted = 0u;

static void* const kSvGoStubs[kSvGoHookSlotCount] = {
    (void*)SvGoStub0, (void*)SvGoStub1, (void*)SvGoStub2,
    (void*)SvGoStub3, (void*)SvGoStub4, (void*)SvGoStub5,
};

#define SV_GO_SYM_ENTRY(slot, var, sym, disp) \
  {(uint8_t)(slot), (uint8_t)(var), (uint16_t)(sizeof(sym) - 1u), (sym), (disp)}

static const SvGoTargetSymbol kSvGoTargets[] = {
    SV_GO_SYM_ENTRY(kSvGoSlotTlsWrite, 0u, "crypto/tls.(*Conn).Write",
                    "go!crypto/tls.(*Conn).Write"),
    SV_GO_SYM_ENTRY(kSvGoSlotTlsWrite, 1u, "crypto/tls.(*Conn).writeRecordLocked",
                    "go!crypto/tls.(*Conn).writeRecordLocked"),
    SV_GO_SYM_ENTRY(kSvGoSlotTlsRead, 0u, "crypto/tls.(*Conn).Read", "go!crypto/tls.(*Conn).Read"),
    SV_GO_SYM_ENTRY(kSvGoSlotTlsRead, 1u, "crypto/tls.(*Conn).readRecordOrCCS",
                    "go!crypto/tls.(*Conn).readRecordOrCCS"),
    SV_GO_SYM_ENTRY(kSvGoSlotHttpRoundTrip, 0u, "net/http.(*Transport).roundTrip",
                    "go!net/http.(*Transport).roundTrip"),
    SV_GO_SYM_ENTRY(kSvGoSlotHttpRoundTrip, 1u, "net/http.(*Client).do",
                    "go!net/http.(*Client).do"),
    SV_GO_SYM_ENTRY(kSvGoSlotExecCmdStart, 0u, "os/exec.(*Cmd).Start", "go!os/exec.(*Cmd).Start"),
    SV_GO_SYM_ENTRY(kSvGoSlotNetDial, 0u, "net.(*Dialer).DialContext",
                    "go!net.(*Dialer).DialContext"),
    SV_GO_SYM_ENTRY(kSvGoSlotNetDial, 1u, "net.Dial", "go!net.Dial"),
    SV_GO_SYM_ENTRY(kSvGoSlotSyscallN, 0u, "syscall.SyscallN", "go!syscall.SyscallN"),
    SV_GO_SYM_ENTRY(kSvGoSlotSyscallN, 1u, "syscall.Syscall", "go!syscall.Syscall"),
};

#undef SV_GO_SYM_ENTRY

// ---------------------------------------------------------------------------
// SEH-Safe Go String / Struct Argument Readers & Runtime Hook Observer
// ---------------------------------------------------------------------------

static size_t SafeCopyGoString(_In_ uint64_t ptr_va, _In_ int64_t raw_len,
                               _Out_writes_bytes_to_(out_cap, return) char* out_buf,
                               _In_ size_t out_cap, _Inout_ uint16_t* io_flags) {
  if (ptr_va < 0x10000ULL || raw_len <= 0 || out_buf == NULL || out_cap == 0u) {
    return 0u;
  }
  size_t copy_len = (raw_len > (int64_t)out_cap) ? out_cap : (size_t)raw_len;
  if (raw_len > (int64_t)out_cap) {
    *io_flags |= (uint16_t)kSvEventFlagTruncated;
  }
  if (!SvSafeCopyBytes(out_buf, (const void*)(uintptr_t)ptr_va, copy_len)) {
    *io_flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
    return 0u;
  }
  return copy_len;
}

static size_t AppendLiteral(_Inout_updates_bytes_(cap) char* dst, _In_ size_t pos, _In_ size_t cap,
                            _In_reads_bytes_(lit_len) const char* lit, _In_ size_t lit_len) {
  if (pos >= cap) {
    return cap;
  }
  const size_t avail = cap - pos;
  const size_t n = (lit_len <= avail) ? lit_len : avail;
  if (n > 0u) {
    memcpy(dst + pos, lit, n);
  }
  return pos + n;
}

__declspec(noinline) static void HandleGoTlsWrite(_In_ const SvGoRegSnapshot* regs,
                                                  _In_ const SvCallerInfo* caller,
                                                  _In_ uint8_t variant) {
  const uint64_t conn_ptr = regs->rax;
  uint64_t data_ptr = 0u;
  int64_t data_len = 0;

  if (variant == 0u) {
    // func (c *Conn) Write(b []byte) (int, error): RAX=c, RBX=b.ptr, RCX=b.len, RDI=b.cap
    data_ptr = regs->rbx;
    data_len = (int64_t)regs->rcx;
  } else {
    // func (c *Conn) writeRecordLocked(typ recordType, data []byte): RAX=c, RBX=typ, RCX=ptr,
    // RDI=len
    if ((regs->rbx & 0xFFu) != kSvGoTlsRecordTypeAppData) {
      return;
    }
    data_ptr = regs->rcx;
    data_len = (int64_t)regs->rdi;
  }

  if (data_len <= 0) {
    return;
  }
  const uint32_t total_len = (data_len > (int64_t)0xFFFFFFFFu) ? 0xFFFFFFFFu : (uint32_t)data_len;
  const void* preview_ptr = (data_ptr >= 0x10000ULL) ? (const void*)(uintptr_t)data_ptr : NULL;

  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddPtr(&tlv, 0u, (const void*)(uintptr_t)conn_ptr);
  (void)SvTlvAddBytesPreview(&tlv, 1u, preview_ptr, total_len, 512u);

  SvHookPublishTlvWithCaller(kSvApiGoTlsConnWrite, kSvApiCatGoRuntime, kSvEventFlagNone, 0, caller,
                             (uint64_t)total_len, &tlv);

  if (preview_ptr != NULL && SvAtomicCompareExchangeU32(&g_go_tls_signal_emitted, 1u, 0u) == 0u) {
    (void)SvRingPublishSecuritySignal(kSvSignalGoTlsCaptured, kSvSeverityMedium, 55u,
                                      caller->trust_tier, caller->caller_rva, (uint64_t)total_len,
                                      "Go crypto/tls plaintext write captured", 38u);
  }
}

__declspec(noinline) static void HandleGoTlsRead(_In_ const SvGoRegSnapshot* regs,
                                                 _In_ const SvCallerInfo* caller,
                                                 _In_ uint8_t variant) {
  const uint64_t conn_ptr = regs->rax;
  uint32_t req_len = 0u;

  if (variant == 0u) {
    // func (c *Conn) Read(b []byte) (int, error): RAX=c, RBX=b.ptr, RCX=b.len
    const int64_t raw_len = (int64_t)regs->rcx;
    if (raw_len > 0) {
      req_len = (raw_len > (int64_t)0xFFFFFFFFu) ? 0xFFFFFFFFu : (uint32_t)raw_len;
    }
  }

  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddPtr(&tlv, 0u, (const void*)(uintptr_t)conn_ptr);
  // Destination buffer is not yet populated at function entry; emit length without garbage bytes.
  (void)SvTlvAddBytesPreview(&tlv, 1u, NULL, req_len, 0u);

  SvHookPublishTlvWithCaller(kSvApiGoTlsConnRead, kSvApiCatGoRuntime, kSvEventFlagNone, 0, caller,
                             (uint64_t)req_len, &tlv);
}

__declspec(noinline) static void HandleGoHttpRoundTrip(_In_ const SvGoRegSnapshot* regs,
                                                       _In_ const SvCallerInfo* caller) {
  // Both net/http.(*Transport).roundTrip(t, req) and net/http.(*Client).do(c, req)
  // pass req *http.Request in RBX.
  const uint64_t req_ptr = regs->rbx;
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);

  if (req_ptr >= 0x10000ULL) {
    SvGoHttpRequestPrefix req = {0};
    if (SvSafeCopyBytes(&req, (const void*)(uintptr_t)req_ptr, sizeof(req))) {
      char method_buf[24];
      const size_t method_len = SafeCopyGoString(req.method.ptr, req.method.len, method_buf,
                                                 sizeof(method_buf), &tlv.flags);
      if (method_len > 0u) {
        (void)SvTlvAddUtf8(&tlv, 0u, method_buf, method_len);
      }

      if (req.url_ptr >= 0x10000ULL) {
        SvGoUrlPrefix url = {0};
        if (SvSafeCopyBytes(&url, (const void*)(uintptr_t)req.url_ptr, sizeof(url))) {
          char url_buf[256] = {0};
          size_t pos = 0u;
          const size_t scheme_len =
              SafeCopyGoString(url.scheme.ptr, url.scheme.len, url_buf, 16u, &tlv.flags);
          if (scheme_len > 0u) {
            pos = scheme_len;
            pos = AppendLiteral(url_buf, pos, sizeof(url_buf), "://", 3u);
          }
          if (pos < sizeof(url_buf)) {
            pos += SafeCopyGoString(url.host.ptr, url.host.len, url_buf + pos,
                                    sizeof(url_buf) - pos, &tlv.flags);
          }
          if (pos < sizeof(url_buf)) {
            pos += SafeCopyGoString(url.path.ptr, url.path.len, url_buf + pos,
                                    sizeof(url_buf) - pos, &tlv.flags);
          }
          if (pos > sizeof(url_buf)) {
            pos = sizeof(url_buf);
          }
          if (pos > 0u) {
            (void)SvTlvAddUtf8(&tlv, 1u, url_buf, pos);
          }
        } else {
          tlv.flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
        }
      }
    } else {
      tlv.flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
    }
  }

  SvHookPublishTlvWithCaller(kSvApiGoHttpTransportRoundTrip, kSvApiCatGoRuntime, kSvEventFlagNone,
                             0, caller, req_ptr, &tlv);
}

__declspec(noinline) static void HandleGoExecCmdStart(_In_ const SvGoRegSnapshot* regs,
                                                      _In_ const SvCallerInfo* caller) {
  // func (c *Cmd) Start() error: RAX = c *exec.Cmd
  const uint64_t cmd_ptr = regs->rax;
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);

  if (cmd_ptr >= 0x10000ULL) {
    SvGoExecCmdPrefix cmd = {0};
    if (SvSafeCopyBytes(&cmd, (const void*)(uintptr_t)cmd_ptr, sizeof(cmd))) {
      char path_buf[256];
      const size_t path_len =
          SafeCopyGoString(cmd.path.ptr, cmd.path.len, path_buf, sizeof(path_buf), &tlv.flags);
      if (path_len > 0u) {
        (void)SvTlvAddUtf8(&tlv, 0u, path_buf, path_len);
      }

      if (cmd.args.ptr >= 0x10000ULL && cmd.args.len > 0) {
        const size_t max_args = (cmd.args.len > 16) ? 16u : (size_t)cmd.args.len;
        char args_buf[256] = {0};
        size_t pos = 0u;
        for (size_t i = 0u; i < max_args && pos < sizeof(args_buf); ++i) {
          SvGoString64 arg_str = {0};
          const uint64_t elem_va = cmd.args.ptr + ((uint64_t)i * (uint64_t)sizeof(SvGoString64));
          if (!SvSafeCopyBytes(&arg_str, (const void*)(uintptr_t)elem_va, sizeof(arg_str))) {
            tlv.flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
            break;
          }
          if (i > 0u && pos < sizeof(args_buf)) {
            args_buf[pos++] = ' ';
          }
          if (pos < sizeof(args_buf)) {
            pos += SafeCopyGoString(arg_str.ptr, arg_str.len, args_buf + pos,
                                    sizeof(args_buf) - pos, &tlv.flags);
          }
        }
        if (pos > sizeof(args_buf)) {
          pos = sizeof(args_buf);
        }
        if (pos > 0u) {
          (void)SvTlvAddUtf8(&tlv, 1u, args_buf, pos);
        }
      }
    } else {
      tlv.flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
    }
  }

  SvHookPublishTlvWithCaller(kSvApiGoExecCmdStart, kSvApiCatGoRuntime, kSvEventFlagNone, 0, caller,
                             cmd_ptr, &tlv);
}

__declspec(noinline) static void HandleGoNetDial(_In_ const SvGoRegSnapshot* regs,
                                                 _In_ const SvCallerInfo* caller,
                                                 _In_ uint8_t variant) {
  uint64_t net_ptr = 0u;
  int64_t net_len = 0;
  uint64_t addr_ptr = 0u;
  int64_t addr_len = 0;

  if (variant == 0u) {
    // net.(*Dialer).DialContext(d, ctx, network, address):
    // RAX=d, RBX/RCX=ctx interface, RDI=net.ptr, RSI=net.len, R8=addr.ptr, R9=addr.len
    net_ptr = regs->rdi;
    net_len = (int64_t)regs->rsi;
    addr_ptr = regs->r8;
    addr_len = (int64_t)regs->r9;
  } else {
    // net.Dial(network, address string): RAX=net.ptr, RBX=net.len, RCX=addr.ptr, RDI=addr.len
    net_ptr = regs->rax;
    net_len = (int64_t)regs->rbx;
    addr_ptr = regs->rcx;
    addr_len = (int64_t)regs->rdi;
  }

  SvTlvBuilder tlv;
  SvTlvInit(&tlv);

  char net_buf[32];
  const size_t nlen = SafeCopyGoString(net_ptr, net_len, net_buf, sizeof(net_buf), &tlv.flags);
  if (nlen > 0u) {
    (void)SvTlvAddUtf8(&tlv, 0u, net_buf, nlen);
  }

  char addr_buf[256];
  const size_t alen = SafeCopyGoString(addr_ptr, addr_len, addr_buf, sizeof(addr_buf), &tlv.flags);
  if (alen > 0u) {
    (void)SvTlvAddUtf8(&tlv, 1u, addr_buf, alen);
  }

  SvHookPublishTlvWithCaller(kSvApiGoNetDial, kSvApiCatGoRuntime, kSvEventFlagNone, 0, caller, 0u,
                             &tlv);
}

__declspec(noinline) static void HandleGoSyscallN(_In_ const SvGoRegSnapshot* regs,
                                                  _In_ const SvCallerInfo* fallback_caller,
                                                  _In_ uint8_t variant) {
  // syscall.SyscallN(trap uintptr, args ...uintptr): RAX=trap, RBX=args.ptr, RCX=args.len
  // syscall.Syscall(trap, nargs, a1, a2, a3 uintptr): RAX=trap, RBX=nargs
  const uint64_t trap = regs->rax;
  const uint64_t raw_argc = (variant == 0u) ? regs->rcx : regs->rbx;
  const uint32_t arg_count = (raw_argc > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (uint32_t)raw_argc;

  SvCallerInfo target_info = *fallback_caller;
  if (trap >= 0x10000ULL) {
    SvClassifyCallerAddressNoWalk((const void*)(uintptr_t)trap, &target_info);
  }

  uint16_t event_flags = kSvEventFlagNone;
  if (target_info.trust_tier != (uint32_t)kSvCallerTrustUnbackedExec &&
      (SvRingGetNoisePolicyFlags() & kSvNoisePolicyRateLimitHotApis) != 0u) {
    const uint32_t cap = SvRingGetRateCapPerSec();
    uint32_t suppressed = 0u;
    if (!SvRateLimitAllow(kSvGoSyscallRateLimitSlot, cap, &suppressed)) {
      return;
    }
    if (suppressed > 0u) {
      event_flags |= (uint16_t)kSvEventFlagRateLimited;
    }
  }

  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddPtr(&tlv, 0u, (const void*)(uintptr_t)trap);
  (void)SvTlvAddU32(&tlv, 1u, arg_count);

  SvHookPublishTlvWithCaller(kSvApiGoSyscallN, kSvApiCatGoRuntime, event_flags, 0, &target_info,
                             trap, &tlv);
}

_Use_decl_annotations_ void SvOnGoHookEnter(uint32_t slot_id, const SvGoRegSnapshot* regs) {
  if (regs == NULL || slot_id >= kSvGoHookSlotCount) {
    return;
  }
  if (!SvRingIsActive() || !SvRingIsCategoryEnabled(kSvApiCatGoRuntime)) {
    return;
  }

  uint32_t reent_slot = 0u;
  if (!SvReentrancyEnter(&reent_slot)) {
    return;
  }

  // Classify Go caller without stack walking (goroutine frames lack Windows .pdata unwind info).
  PVOID caller_ret = NULL;
  if (regs->orig_rsp >= 0x10000ULL) {
    (void)SvSafeReadPtr((const void*)(uintptr_t)regs->orig_rsp, &caller_ret);
  }
  SvCallerInfo caller = {0};
  SvClassifyCallerAddressNoWalk(caller_ret, &caller);

  const uint8_t variant = g_go_slot_variant[slot_id];
  switch ((SvGoHookSlotId)slot_id) {
    case kSvGoSlotTlsWrite:
      HandleGoTlsWrite(regs, &caller, variant);
      break;
    case kSvGoSlotTlsRead:
      HandleGoTlsRead(regs, &caller, variant);
      break;
    case kSvGoSlotHttpRoundTrip:
      HandleGoHttpRoundTrip(regs, &caller);
      break;
    case kSvGoSlotExecCmdStart:
      HandleGoExecCmdStart(regs, &caller);
      break;
    case kSvGoSlotNetDial:
      HandleGoNetDial(regs, &caller, variant);
      break;
    case kSvGoSlotSyscallN:
      HandleGoSyscallN(regs, &caller, variant);
      break;
    default:
      break;
  }

  SvReentrancyLeave(reent_slot);
}

// ---------------------------------------------------------------------------
// PE Image Parsing, .gopclntab Discovery & Post-Split-Stack Site Detection
// ---------------------------------------------------------------------------

static bool IsReadableProtect(_In_ DWORD protect) {
  if ((protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0u) {
    return false;
  }
  const DWORD base = protect & 0xFFu;
  return base == PAGE_READONLY || base == PAGE_READWRITE || base == PAGE_WRITECOPY ||
         base == PAGE_EXECUTE_READ || base == PAGE_EXECUTE_READWRITE ||
         base == PAGE_EXECUTE_WRITECOPY;
}

static bool IsAddressInExecRange(_In_ const SvGoImageLayout* img, _In_ uintptr_t va) {
  for (uint32_t i = 0u; i < img->exec_range_count; ++i) {
    if (va >= img->exec_ranges[i].start && va < img->exec_ranges[i].end) {
      return true;
    }
  }
  return false;
}

static bool SectionNameEquals(_In_reads_bytes_(8) const BYTE sec_name[8], _In_z_ const char* name,
                              _In_ size_t name_len) {
  if (name_len > 8u) {
    return false;
  }
  if (memcmp(sec_name, name, name_len) != 0) {
    return false;
  }
  if (name_len < 8u && sec_name[name_len] != 0u) {
    return false;
  }
  return true;
}

static bool MatchExactSymbol(_In_reads_(len) const char* cand, _In_ size_t len,
                             _In_reads_(target_len) const char* target, _In_ size_t target_len) {
  return len == target_len && memcmp(cand, target, target_len) == 0;
}

static bool ParseMainExeLayout(_Out_ SvGoImageLayout* out_img, _Out_ uint32_t* out_sec_table_rva,
                               _Out_ uint16_t* out_num_sections) {
  memset(out_img, 0, sizeof(*out_img));
  *out_sec_table_rva = 0u;
  *out_num_sections = 0u;

  const SvTebPrefix* teb = (const SvTebPrefix*)NtCurrentTeb();
  const PPEB peb = (teb != NULL) ? teb->process_environment_block : NULL;
  if (peb == NULL) {
    return false;
  }

  PVOID image_base_ptr = NULL;
  if (!SvSafeReadPtr(&peb->Reserved3[1], &image_base_ptr) || image_base_ptr == NULL) {
    return false;
  }

  IMAGE_DOS_HEADER dos = {0};
  if (!SvSafeCopyBytes(&dos, image_base_ptr, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
      dos.e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) || dos.e_lfanew > 0x4000) {
    return false;
  }

  const uintptr_t base_va = (uintptr_t)image_base_ptr;
  IMAGE_NT_HEADERS64 nt = {0};
  if (!SvSafeCopyBytes(&nt, (const void*)(base_va + (uintptr_t)dos.e_lfanew), sizeof(nt)) ||
      nt.Signature != IMAGE_NT_SIGNATURE ||
      nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
    return false;
  }

  const uint32_t img_size = nt.OptionalHeader.SizeOfImage;
  if (img_size < 0x1000u || base_va + (uintptr_t)img_size <= base_va) {
    return false;
  }

  const uint32_t sec_table_rva = (uint32_t)dos.e_lfanew +
                                 (uint32_t)offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
                                 (uint32_t)nt.FileHeader.SizeOfOptionalHeader;
  const uint16_t num_sections = (nt.FileHeader.NumberOfSections <= kSvGoMaxSections)
                                    ? nt.FileHeader.NumberOfSections
                                    : (uint16_t)kSvGoMaxSections;
  if (num_sections == 0u ||
      sec_table_rva + ((uint32_t)num_sections * (uint32_t)sizeof(IMAGE_SECTION_HEADER)) >
          img_size) {
    return false;
  }

  out_img->image_base = base_va;
  out_img->image_end = base_va + (uintptr_t)img_size;
  out_img->preferred_base = nt.OptionalHeader.ImageBase;
  out_img->size_of_image = img_size;

  for (uint16_t i = 0u; i < num_sections; ++i) {
    IMAGE_SECTION_HEADER sec = {0};
    const uintptr_t sec_hdr_va =
        base_va + (uintptr_t)sec_table_rva + ((uintptr_t)i * sizeof(IMAGE_SECTION_HEADER));
    if (!SvSafeCopyBytes(&sec, (const void*)sec_hdr_va, sizeof(sec))) {
      break;
    }
    const uint32_t sec_size =
        (sec.Misc.VirtualSize > 0u) ? sec.Misc.VirtualSize : sec.SizeOfRawData;
    if (sec.VirtualAddress == 0u || sec_size == 0u || sec.VirtualAddress >= img_size) {
      continue;
    }
    const uint32_t max_len = img_size - sec.VirtualAddress;
    const uint32_t clamped_size = (sec_size <= max_len) ? sec_size : max_len;
    const uintptr_t sec_va = base_va + (uintptr_t)sec.VirtualAddress;

    const bool is_text_name = SectionNameEquals(sec.Name, ".text", 5u);
    const bool is_exec = (sec.Characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE)) != 0u;
    if (is_text_name && out_img->text_section_va == 0u) {
      out_img->text_section_va = sec_va;
    } else if (is_exec && out_img->text_section_va == 0u) {
      out_img->text_section_va = sec_va;
    }
    if (is_exec && out_img->exec_range_count < kSvGoMaxExecSections) {
      out_img->exec_ranges[out_img->exec_range_count].start = sec_va;
      out_img->exec_ranges[out_img->exec_range_count].end = sec_va + (uintptr_t)clamped_size;
      ++out_img->exec_range_count;
    }
  }

  *out_sec_table_rva = sec_table_rva;
  *out_num_sections = num_sections;
  return out_img->exec_range_count > 0u;
}

static bool TryValidatePclntabHeader(_In_ const SvGoImageLayout* img, _In_ uintptr_t cand_va,
                                     _Out_ SvGoPclntabInfo* out_info) {
  memset(out_info, 0, sizeof(*out_info));
  if (cand_va < img->image_base || cand_va >= img->image_end) {
    return false;
  }
  const uint64_t avail = (uint64_t)(img->image_end - cand_va);
  if (avail < sizeof(SvGoPcHeader64)) {
    return false;
  }

  SvGoPcHeader64 hdr = {0};
  if (!SvSafeCopyBytes(&hdr, (const void*)cand_va, sizeof(hdr))) {
    return false;
  }

  if (hdr.magic != kSvGoPclntabMagic120 && hdr.magic != kSvGoPclntabMagic118) {
    return false;
  }
  if (hdr.pad1 != 0u || hdr.pad2 != 0u || hdr.min_lc != 1u || hdr.ptr_size != 8u) {
    return false;
  }
  if (hdr.nfunc < kSvGoMinFuncCount || hdr.nfunc > kSvGoMaxFuncCount) {
    return false;
  }
  if (hdr.funcname_offset < sizeof(SvGoPcHeader64) || hdr.funcname_offset >= avail ||
      hdr.pcln_offset < sizeof(SvGoPcHeader64) || hdr.pcln_offset >= avail) {
    return false;
  }

  const uint64_t functab_avail = avail - hdr.pcln_offset;
  const uint64_t functab_bytes = (hdr.nfunc + 1ULL) * (uint64_t)sizeof(SvGoFunctabEntry);
  if (functab_bytes > functab_avail) {
    return false;
  }

  // Resolve textStart relative to runtime image base (handles ASLR/PIE and textStart == 0).
  uintptr_t text_start = 0u;
  if (hdr.text_start == 0u) {
    text_start = img->text_section_va;
  } else if (hdr.text_start >= (uint64_t)img->image_base &&
             hdr.text_start < (uint64_t)img->image_end) {
    text_start = (uintptr_t)hdr.text_start;
  } else if (hdr.text_start >= img->preferred_base &&
             (hdr.text_start - img->preferred_base) < (uint64_t)img->size_of_image) {
    text_start = img->image_base + (uintptr_t)(hdr.text_start - img->preferred_base);
  } else {
    return false;
  }
  if (text_start < img->image_base || text_start >= img->image_end) {
    return false;
  }

  const uintptr_t functab_va = cand_va + (uintptr_t)hdr.pcln_offset;
  const uintptr_t funcnametab_va = cand_va + (uintptr_t)hdr.funcname_offset;
  const uint64_t funcname_avail = avail - hdr.funcname_offset;

  // Cross-check the first two functab entries and first _func name to reject spurious magic hits.
  SvGoFunctabEntry probe_entries[2] = {{0, 0}, {0, 0}};
  if (!SvSafeCopyBytes(probe_entries, (const void*)functab_va, sizeof(probe_entries))) {
    return false;
  }
  if (probe_entries[1].entry_off < probe_entries[0].entry_off) {
    return false;
  }
  if ((uint64_t)probe_entries[0].entry_off >= (uint64_t)(img->image_end - text_start)) {
    return false;
  }
  if ((uint64_t)probe_entries[0].func_off + sizeof(SvGoFuncInfoPrefix) > functab_avail) {
    return false;
  }

  SvGoFuncInfoPrefix first_info = {0, 0};
  if (!SvSafeCopyBytes(&first_info,
                       (const void*)(functab_va + (uintptr_t)probe_entries[0].func_off),
                       sizeof(first_info))) {
    return false;
  }
  if (first_info.entry_off != probe_entries[0].entry_off || first_info.name_off < 0 ||
      (uint64_t)first_info.name_off >= funcname_avail) {
    return false;
  }

  char first_name[16] = {0};
  size_t first_name_len = 0u;
  const size_t probe_cap = ((funcname_avail - (uint64_t)first_info.name_off) < 15u)
                               ? (size_t)(funcname_avail - (uint64_t)first_info.name_off)
                               : 15u;
  if (probe_cap == 0u ||
      !SvSafeReadAnsiString((const char*)(funcnametab_va + (uintptr_t)first_info.name_off),
                            first_name, probe_cap, &first_name_len, NULL) ||
      first_name_len == 0u || (uint8_t)first_name[0] < 0x21u || (uint8_t)first_name[0] > 0x7Eu) {
    return false;
  }

  out_info->pclntab_va = cand_va;
  out_info->text_start_va = text_start;
  out_info->funcnametab_va = funcnametab_va;
  out_info->functab_va = functab_va;
  out_info->nfunc = hdr.nfunc;
  out_info->pclntab_avail = avail;
  out_info->funcname_avail = funcname_avail;
  out_info->functab_avail = functab_avail;
  return true;
}

__declspec(noinline) static bool ScanSectionForPclntab(_In_ const SvGoImageLayout* img,
                                                       _In_ uintptr_t sec_va,
                                                       _In_ uint32_t sec_size,
                                                       _Out_ SvGoPclntabInfo* out_info) {
  memset(out_info, 0, sizeof(*out_info));
  const uint32_t scan_limit =
      (sec_size <= kSvGoMaxSectionScanBytes) ? sec_size : kSvGoMaxSectionScanBytes;
  if (scan_limit < sizeof(SvGoPcHeader64)) {
    return false;
  }

  const uintptr_t sec_end = sec_va + (uintptr_t)scan_limit;
  uintptr_t cur = sec_va;

  while (cur + sizeof(SvGoPcHeader64) <= sec_end) {
    MEMORY_BASIC_INFORMATION mbi = {0};
    SIZE_T ret_len = 0u;
    const NTSTATUS st = NtQueryVirtualMemory(
        SV_NT_CURRENT_PROCESS, (PVOID)cur, kSvMemoryBasicInformation, &mbi, sizeof(mbi), &ret_len);
    if (!NT_SUCCESS(st) || mbi.RegionSize == 0u) {
      break;
    }

    uintptr_t region_end = (uintptr_t)mbi.BaseAddress + (uintptr_t)mbi.RegionSize;
    if (region_end <= cur) {
      break;
    }
    if (region_end > sec_end) {
      region_end = sec_end;
    }

    if (mbi.State != MEM_COMMIT || !IsReadableProtect(mbi.Protect)) {
      cur = region_end;
      continue;
    }

    // Align scan cursor to 4-byte boundary (pclntab headers are >= 4-byte aligned).
    cur = (cur + 3u) & ~(uintptr_t)3u;
    while (cur + sizeof(uint32_t) <= region_end) {
      const uintptr_t remain = region_end - cur;
      const size_t chunk_bytes =
          (remain > kSvGoScanChunkBytes) ? kSvGoScanChunkBytes : (size_t)(remain & ~(uintptr_t)3u);
      if (chunk_bytes < sizeof(uint32_t)) {
        break;
      }

      uint32_t words[kSvGoScanChunkBytes / sizeof(uint32_t)];
      if (!SvSafeCopyBytes(words, (const void*)cur, chunk_bytes)) {
        cur += 4096u;
        cur &= ~(uintptr_t)4095u;
        break;
      }

      const size_t word_count = chunk_bytes / sizeof(uint32_t);
      for (size_t w = 0u; w < word_count; ++w) {
        if (words[w] == kSvGoPclntabMagic120 || words[w] == kSvGoPclntabMagic118) {
          const uintptr_t cand_va = cur + (w * sizeof(uint32_t));
          if (TryValidatePclntabHeader(img, cand_va, out_info)) {
            return true;
          }
        }
      }

      cur += chunk_bytes;
    }

    if (cur < region_end) {
      cur = region_end;
    }
  }

  return false;
}

static bool DiscoverMainExePclntab(_In_ const SvGoImageLayout* img, _In_ uint32_t sec_table_rva,
                                   _In_ uint16_t num_sections, _Out_ SvGoPclntabInfo* out_info) {
  memset(out_info, 0, sizeof(*out_info));

  // Pass 0: .gopclntab, Pass 1: .rdata, Pass 2: .text
  for (int pass = 0; pass < 3; ++pass) {
    for (uint16_t i = 0u; i < num_sections; ++i) {
      IMAGE_SECTION_HEADER sec = {0};
      const uintptr_t sec_hdr_va = img->image_base + (uintptr_t)sec_table_rva +
                                   ((uintptr_t)i * sizeof(IMAGE_SECTION_HEADER));
      if (!SvSafeCopyBytes(&sec, (const void*)sec_hdr_va, sizeof(sec))) {
        break;
      }

      bool match = false;
      if (pass == 0) {
        match = SectionNameEquals(sec.Name, ".gopclnt", 8u);  // ".gopclntab" truncated to 8B PE
      } else if (pass == 1) {
        match = SectionNameEquals(sec.Name, ".rdata", 6u);
      } else {
        match = SectionNameEquals(sec.Name, ".text", 5u);
      }
      if (!match) {
        continue;
      }

      const uint32_t raw_size =
          (sec.Misc.VirtualSize > 0u) ? sec.Misc.VirtualSize : sec.SizeOfRawData;
      if (sec.VirtualAddress == 0u || raw_size < sizeof(SvGoPcHeader64) ||
          sec.VirtualAddress >= img->size_of_image) {
        continue;
      }
      const uint32_t max_len = img->size_of_image - sec.VirtualAddress;
      const uint32_t clamped_size = (raw_size <= max_len) ? raw_size : max_len;
      const uintptr_t sec_va = img->image_base + (uintptr_t)sec.VirtualAddress;

      if (ScanSectionForPclntab(img, sec_va, clamped_size, out_info)) {
        return true;
      }
    }
  }

  return false;
}

__declspec(noinline) static void WalkFunctabAndMatchSymbols(
    _In_ const SvGoImageLayout* img, _In_ const SvGoPclntabInfo* ptab,
    _Out_writes_(kSvGoHookSlotCount) SvGoHookCandidate candidates[kSvGoHookSlotCount],
    _Out_ bool* out_regabi_confirmed) {
  memset(candidates, 0, sizeof(SvGoHookCandidate) * kSvGoHookSlotCount);
  *out_regabi_confirmed = true;

  uint32_t primaries_found = 0u;
  uint32_t regabi_votes = 0u;
  uint32_t stackabi_votes = 0u;
  uint32_t abi_samples = 0u;

  SvGoFunctabEntry batch[kSvGoFunctabBatchCount + 1u];
  uint64_t idx = 0u;

  while (idx < ptab->nfunc) {
    const uint64_t remain = ptab->nfunc - idx;
    const uint32_t count =
        (remain > kSvGoFunctabBatchCount) ? kSvGoFunctabBatchCount : (uint32_t)remain;
    // Read count + 1 entries so batch[j + 1].entry_off yields each function's max size.
    const size_t copy_bytes = ((size_t)count + 1u) * sizeof(SvGoFunctabEntry);
    const uintptr_t batch_va = ptab->functab_va + (uintptr_t)(idx * sizeof(SvGoFunctabEntry));
    if (!SvSafeCopyBytes(batch, (const void*)batch_va, copy_bytes)) {
      break;
    }

    for (uint32_t j = 0u; j < count; ++j) {
      const uint32_t entry_off = batch[j].entry_off;
      const uint32_t func_off = batch[j].func_off;
      const uint32_t next_off = batch[j + 1u].entry_off;

      if ((uint64_t)entry_off >= (uint64_t)(img->image_end - ptab->text_start_va)) {
        continue;
      }
      const uintptr_t func_va = ptab->text_start_va + (uintptr_t)entry_off;
      if (!IsAddressInExecRange(img, func_va)) {
        continue;
      }
      if ((uint64_t)func_off + sizeof(SvGoFuncInfoPrefix) > ptab->functab_avail) {
        continue;
      }

      // Sample a few prologues across the binary to sanity-check amd64 Register ABI (R14 = g).
      if (abi_samples < 64u && ((idx + (uint64_t)j) & 31u) == 0u) {
        uint8_t pro[24] = {0};
        if (SvSafeCopyBytes(pro, (const void*)func_va, sizeof(pro))) {
          ++abi_samples;
          for (size_t k = 0u; k + 5u <= sizeof(pro); ++k) {
            if ((pro[k] == 0x49u || pro[k] == 0x4Du) && pro[k + 1u] == 0x3Bu &&
                pro[k + 2u] == 0x66u && pro[k + 3u] == 0x10u) {
              ++regabi_votes;
              break;
            }
            if ((pro[k] == 0x64u || pro[k] == 0x65u) &&
                (pro[k + 1u] == 0x48u || pro[k + 1u] == 0x4Cu) && pro[k + 2u] == 0x8Bu &&
                (pro[k + 3u] & 0xC7u) == 0x04u && pro[k + 4u] == 0x25u) {
              ++stackabi_votes;
              break;
            }
          }
        }
      }

      SvGoFuncInfoPrefix info = {0, 0};
      if (!SvSafeCopyBytes(&info, (const void*)(ptab->functab_va + (uintptr_t)func_off),
                           sizeof(info))) {
        continue;
      }
      if (info.name_off < 0 || (uint64_t)info.name_off >= ptab->funcname_avail) {
        continue;
      }

      const uint64_t name_avail = ptab->funcname_avail - (uint64_t)info.name_off;
      char name_buf[96];
      const size_t read_cap =
          (name_avail < (sizeof(name_buf) - 1u)) ? (size_t)name_avail : (sizeof(name_buf) - 1u);
      size_t name_len = 0u;
      bool truncated = false;
      if (read_cap == 0u ||
          !SvSafeReadAnsiString((const char*)(ptab->funcnametab_va + (uintptr_t)info.name_off),
                                name_buf, read_cap, &name_len, &truncated) ||
          truncated || name_len == 0u) {
        continue;
      }

      for (size_t t = 0u; t < (sizeof(kSvGoTargets) / sizeof(kSvGoTargets[0])); ++t) {
        const SvGoTargetSymbol* tgt = &kSvGoTargets[t];
        if (!MatchExactSymbol(name_buf, name_len, tgt->symbol_name, tgt->name_len)) {
          continue;
        }
        SvGoHookCandidate* dst = &candidates[tgt->slot_id];
        // Primary (variant 0) always wins over fallback (variant 1).
        if (dst->found == 0u || (tgt->variant == 0u && dst->variant != 0u)) {
          if (tgt->variant == 0u && (dst->found == 0u || dst->variant != 0u)) {
            ++primaries_found;
          }
          uint32_t max_size = 64u;
          if (next_off > entry_off && (next_off - entry_off) <= 0x100000u) {
            max_size = next_off - entry_off;
          }
          const uintptr_t img_remain = img->image_end - func_va;
          if ((uintptr_t)max_size > img_remain) {
            max_size = (uint32_t)img_remain;
          }
          dst->func_addr = (void*)func_va;
          dst->max_size = max_size;
          dst->variant = tgt->variant;
          dst->found = 1u;
          dst->display_name = tgt->display_name;
        }
        break;
      }
    }

    if (primaries_found >= kSvGoHookSlotCount) {
      break;
    }
    idx += count;
  }

  // Go 1.18+ amd64 always uses Register ABI (R14 = g); require positive confirmation so
  // Stack-ABI binaries and CGO binaries where textStart == 0 shifted offsets are safely skipped.
  if ((stackabi_votes >= 8u && regabi_votes == 0u) || (abi_samples >= 16u && regabi_votes < 4u)) {
    *out_regabi_confirmed = false;
  }
}

// Skips past Go's split-stack check (`cmp rsp/r12, [r14+0x10]; jbe morestack`) using Zydis
// so runtime.morestack's `jmp entry` never double-fires our hook and all Go ABI argument
// registers remain untouched at entry values. Returns func_addr ONLY when allow_nosplit is true
// (syscall.SyscallN/Syscall) and no stackguard prologue is present; returns NULL otherwise so
// mid-function bytes on CGO binaries are never patched.
__declspec(noinline) static void* GoFindPostSplitStackSite(_In_ void* func_addr,
                                                           _In_ uint32_t max_func_size,
                                                           _In_ bool allow_nosplit) {
  if (func_addr == NULL || max_func_size < 5u) {
    return NULL;
  }

  uint8_t code[48] = {0};
  const uint32_t scan_len = (max_func_size < sizeof(code)) ? max_func_size : (uint32_t)sizeof(code);
  if (!SvSafeCopyBytes(code, func_addr, scan_len)) {
    return NULL;
  }

  ZydisDecoder decoder;
  if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64))) {
    return NULL;
  }

  typedef struct SvGoDecodedInsn {
    uint8_t offset;
    uint8_t length;
  } SvGoDecodedInsn;

  SvGoDecodedInsn insns[12];
  uint32_t count = 0u;
  uint32_t off = 0u;
  while (off < scan_len && count < 12u) {
    ZydisDecodedInstruction di;
    if (!ZYAN_SUCCESS(
            ZydisDecoderDecodeInstruction(&decoder, NULL, code + off, scan_len - off, &di)) ||
        di.length == 0u) {
      break;
    }
    insns[count].offset = (uint8_t)off;
    insns[count].length = di.length;
    off += di.length;
    ++count;
  }

  if (count == 0u) {
    return NULL;
  }

  const uintptr_t base_va = (uintptr_t)func_addr;
  const uintptr_t func_end_va = base_va + (uintptr_t)max_func_size;
  bool saw_stack_guard = false;

  for (uint32_t i = 0u; i < count && i < 6u && (i + 1u) < count; ++i) {
    const uint8_t* b = code + insns[i].offset;
    const uint8_t sz = insns[i].length;

    // Match `CMP reg, [r14+0x10]` (`49 3B 66 10` / `4D 3B 66 10` or general `[reg+0x10]`).
    const bool is_stack_guard_cmp =
        (sz == 4u && b[0] >= 0x48u && b[0] <= 0x4Fu && b[1] == 0x3Bu && (b[2] & 0xC0u) == 0x40u &&
         (b[2] & 0x07u) != 4u && b[3] == 0x10u);

    // Also recognize large-frame stackguard loads (`MOV reg, [r14+0x10]`, e.g. `4D 8B 66 10`)
    // so we never unsafely patch at +0 if their multi-branch prologue isn't skipped.
    const bool is_stack_guard_load = (sz == 4u && (b[0] == 0x49u || b[0] == 0x4Du) &&
                                      b[1] == 0x8Bu && b[2] == 0x66u && b[3] == 0x10u);

    if (is_stack_guard_load) {
      saw_stack_guard = true;
    }

    if (is_stack_guard_cmp) {
      saw_stack_guard = true;
      const uint8_t* jb = code + insns[i + 1u].offset;
      const uint8_t jsz = insns[i + 1u].length;
      const uintptr_t jbe_end_va = base_va + (uintptr_t)insns[i + 1u].offset + (uintptr_t)jsz;
      uintptr_t jbe_target_va = 0u;

      if (jsz == 2u && jb[0] == 0x76u) {
        const int8_t rel8 = (int8_t)jb[1];
        if (rel8 > 0) {
          jbe_target_va = jbe_end_va + (uintptr_t)(intptr_t)rel8;
        }
      } else if (jsz == 6u && jb[0] == 0x0Fu && jb[1] == 0x86u) {
        int32_t rel32 = 0;
        memcpy(&rel32, jb + 2, sizeof(rel32));
        if (rel32 > 0) {
          jbe_target_va = jbe_end_va + (uintptr_t)(intptr_t)rel32;
        }
      }

      if (jbe_target_va > jbe_end_va) {
        const uintptr_t code_limit = (jbe_target_va <= func_end_va) ? jbe_target_va : func_end_va;
        if (code_limit >= jbe_end_va + 5u) {
          const uint32_t site_off = (uint32_t)(jbe_end_va - base_va);
          if (site_off < scan_len && code[site_off] == 0xE9u) {
            return NULL;  // Already patched by another hook.
          }
          return (void*)jbe_end_va;
        }
      }
      return NULL;
    }

    // Only allow standard split-stack setup instructions ahead of the stackguard CMP.
    uint8_t op = b[0];
    if (op >= 0x40u && op <= 0x4Fu && sz > 1u) {
      op = b[1];
    }
    if (b[0] != 0x64u && b[0] != 0x65u && op != 0x8Bu && op != 0x8Du && op != 0x89u &&
        op != 0x81u && op != 0x83u) {
      break;
    }
  }

  if (saw_stack_guard || !allow_nosplit) {
    return NULL;
  }

  // //go:nosplit function with no stackguard prologue (only permitted for syscall.SyscallN)
  // -> hook directly at entry if not already patched.
  if (code[0] == 0xE9u) {
    return NULL;
  }
  return func_addr;
}

// ---------------------------------------------------------------------------
// Public Entry Point
// ---------------------------------------------------------------------------

uint32_t SvGoHooksTryInstallMainExe(void) {
  if (SvAtomicCompareExchangeU32(&g_go_hooks_attempted, 1u, 0u) != 0u) {
    return 0u;
  }

  uint32_t reent_slot = 0u;
  const bool entered = SvReentrancyEnter(&reent_slot);

  SvGoImageLayout img;
  uint32_t sec_table_rva = 0u;
  uint16_t num_sections = 0u;
  uint32_t installed = 0u;

  if (ParseMainExeLayout(&img, &sec_table_rva, &num_sections)) {
    SvGoPclntabInfo ptab;
    if (DiscoverMainExePclntab(&img, sec_table_rva, num_sections, &ptab)) {
      SvGoHookCandidate candidates[kSvGoHookSlotCount];
      bool regabi_confirmed = false;
      WalkFunctabAndMatchSymbols(&img, &ptab, candidates, &regabi_confirmed);

      if (regabi_confirmed) {
        bool staged[kSvGoHookSlotCount] = {false};
        bool any_staged = false;

        SvTrampolineBeginBatch();
        for (uint32_t s = 0u; s < kSvGoHookSlotCount; ++s) {
          if (candidates[s].found == 0u || candidates[s].func_addr == NULL) {
            continue;
          }
          const bool allow_nosplit = (s == (uint32_t)kSvGoSlotSyscallN);
          void* hook_site = GoFindPostSplitStackSite(candidates[s].func_addr,
                                                     candidates[s].max_size, allow_nosplit);
          if (hook_site == NULL) {
            continue;
          }
          g_go_slot_variant[s] = candidates[s].variant;
          const NTSTATUS st =
              SvTrampolineInstall(candidates[s].display_name, (void*)img.image_base, false,
                                  hook_site, kSvGoStubs[s], &g_go_orig_slots[s]);
          if (NT_SUCCESS(st)) {
            staged[s] = true;
            any_staged = true;
          }
        }

        if (any_staged) {
          (void)SvTrampolineCommitBatch();
          for (uint32_t s = 0u; s < kSvGoHookSlotCount; ++s) {
            if (staged[s] && SvAtomicLoadPtr((void* const volatile*)&g_go_orig_slots[s]) != NULL) {
              ++installed;
            }
          }
        } else {
          (void)SvTrampolineCommitBatch();
        }
      }
    }
  }

  if (entered) {
    SvReentrancyLeave(reent_slot);
  }
  return installed;
}

#else  // _M_IX86

uint32_t SvGoHooksTryInstallMainExe(void) {
  return 0u;
}

#endif  // defined(_M_AMD64)
