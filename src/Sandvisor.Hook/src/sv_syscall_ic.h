#ifndef SANDVISOR_HOOK_SRC_SV_SYSCALL_IC_H_
#define SANDVISOR_HOOK_SRC_SV_SYSCALL_IC_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>
#include <winternl.h>

#include "sv_caller.h"

#ifdef __cplusplus
extern "C" {
#endif

// Standalone hardened x64 ProcessInstrumentationCallback syscall & stack-spoof monitor.
//
// Invariants:
// - x64 native only (_M_AMD64); on x86/WoW64 every entrypoint is a passive no-op.
// - Activates strictly when (SvRingGetControlFlags() & kSvControlFlagEnableSyscallInstrumentation)
//   is non-zero.
// - Zero RtlCaptureContext / RtlRestoreContext / NtContinue; exits via exact register, RFLAGS,
//   and RSP restoration + `jmp r10` (100% Intel CET Shadow Stack safe).
// - Zero writes to undocumented TEB/gs:[0x2EC] slots; uses a lock-free 64-slot per-TID guard
//   table keyed by SDK-verified TEB.ClientId.UniqueThread (gs:[0x48]).
// - SvInstrumentationCallbackStub is address-taken under /guard:cf so MSVC emits it into .gfids.

// Records Sandvisor.Hook's own image range (called from SvModuleHooksSetSelfModule).
void SvSyscallIcSetSelfModule(_In_opt_ PVOID module_base, _In_ size_t image_size);

// Marks whether the DLL was injected via Late-Attach into an already-running process so
// pre-existing in-flight blocking syscalls returning to intact MEM_IMAGE callers do not
// trigger false-positive IndirectSyscallBypass alerts.
void SvSyscallIcSetLateAttachMode(_In_ bool late_attach);

// Initializes kernel-immutable process identity and OS volume prefix for trusted Chromium
// verification on both x64 and x86. Call before installing hooks so late-attach threads never
// race against initialization and checks work regardless of syscall instrumentation flags.
void SvSyscallIcInitProcessIdentity(void);

// Returns true iff BOTH (1) the current process is verified via kernel-immutable
// ProcessImageFileName as a legitimate Microsoft Edge / WebView2 / Google Chrome executable under
// OS Program Files AND (2) caller_addr resides in a committed MEM_IMAGE backed by OS System32 /
// SysWOW64 or the trusted Chromium Program Files install tree (rejects injected shellcode and
// rogue third-party DLLs inside Chromium processes).
bool SvSyscallIcIsTrustedChromiumCaller(_In_opt_ const void* caller_addr);

// Returns true when the x64 ProcessInstrumentationCallback monitor is active.
bool SvSyscallIcIsEnabled(void);

// Fast lock-free check whether any CLR JIT AllocationBase is currently registered.
bool SvSyscallIcHasClrJitAllocBases(void);

// Registers a verified CLR JIT / P/Invoke stub AllocationBase (MEM_PRIVATE or MEM_MAPPED)
// so legitimate managed P/Invokes to unhooked syscalls do not false-positive Layer 2 while
// still enforcing CALL-site, mid-stub gadget, and raw syscall-setup validation.
void SvSyscallIcRegisterClrJitAllocBase(_In_opt_ const void* alloc_base);

// Atomically revokes an AllocationBase from the CLR JIT table on section unmap or fresh
// MEM_RESERVE / section mapping at the same address (defeats VAD-reuse bypasses).
void SvSyscallIcRevokeClrJitAllocBase(_In_opt_ const void* alloc_base);

// Registers an inline-hooked ntdll!Nt* stub target address into the 16-byte granularity
// hooked-stub bitmap. Must be called strictly AFTER WriteCodePatchAtomic succeeds.
// Safe to invoke before SvSyscallIcInit(); entries are buffered and replayed on init.
void SvSyscallIcRegisterHookedNtdllStub(_In_opt_ const void* target_addr);

// Notifies the monitor when a DLL loads (tracks win32u.dll, kernelbase.dll, and core OS DLLs
// in the 16-entry L1 range cache).
void SvSyscallIcNotifyModuleLoaded(_In_opt_ PVOID module_base, _In_ size_t image_size,
                                   _In_reads_opt_(name_len) const char* basename,
                                   _In_ size_t name_len);

// Notifies the monitor when a DLL unloads (atomically invalidates win32u.dll and L1 cache slots).
void SvSyscallIcNotifyModuleUnloaded(_In_opt_ PVOID module_base);

// Initializes and activates ProcessInstrumentationCallback via NtSetInformationProcess(40).
// Must be called from SvHookInit strictly AFTER SvHooksInstallAll().
NTSTATUS SvSyscallIcInit(void);

// Verifies that ProcessInstrumentationCallback is still installed via an empirically verified
// real 0F 05 syscall (ntdll!NtGetCurrentProcessorNumber). Emits
// kSvSignalInstrumentationCallbackTampered (Critical, 98) on tamper.
void SvSyscallIcVerifyWatchdog(_In_ const SvCallerInfo* caller);

#ifdef __cplusplus
}
#endif

#endif  // SANDVISOR_HOOK_SRC_SV_SYSCALL_IC_H_
