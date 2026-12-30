#ifndef SANDVISOR_HOOK_SRC_SV_CALLER_H_
#define SANDVISOR_HOOK_SRC_SV_CALLER_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
  kSvCallerModuleMaxLen = 48u,
};

typedef enum SvClrEngineKind {
  kSvClrEngineNone = 0u,
  // CLR engine DLL under admin-protected \Windows\Microsoft.NET\, \Program Files\dotnet\,
  // or \Program Files (x86)\dotnet\ (trusted for MEM_PRIVATE W^X & Syscall IC tracking).
  kSvClrEngineTrustedPath = 1u,
  // Self-contained coreclr.dll outside protected roots (trust_tier stays App; MEM_MAPPED only).
  kSvClrEngineSelfContainedDll = 2u,
  // .NET 6-10 singlefilehost.exe (trust_tier stays App; MEM_MAPPED W^X tracking only).
  kSvClrEngineSingleFileHost = 3u,
} SvClrEngineKind;

typedef struct SvCallerInfo {
  uint32_t trust_tier;  // SvCallerTrustTier (0=System/UI, 1=App, 2=Unbacked)
  uint32_t caller_rva;  // Offset from image base (0 if unbacked)
  uintptr_t module_base;
  uint16_t module_len;    // UTF-8 length of caller_module (<= 48)
  uint8_t clr_engine_kind;  // SvClrEngineKind (0=None, 1=TrustedPath, 2=SelfContainedDll, 3=SingleFile)
  uint8_t reserved;
  char caller_module[kSvCallerModuleMaxLen];  // Short basename (e.g. "app.exe" or "<unbacked>")
} SvCallerInfo;

// Records Sandvisor.Hook's own image range so stack walking never blames self frames.
void SvCallerSetSelfModule(_In_opt_ const void* module_base, _In_ size_t image_size);

// Invalidates any cached caller image entry matching module_base (called on DLL unload).
void SvCallerInvalidateModule(_In_opt_ const void* module_base);

// Classifies return_address provenance using a lock-free 32-entry caller image cache
// with NtQueryVirtualMemory fallback, skipping forwarding OS thunks safely when applicable.
void SvClassifyCallerAddress(_In_opt_ const void* return_address, _Out_ SvCallerInfo* out_info);

// Classifies return_address directly without stack walking (safe inside JIT/CLR callbacks).
void SvClassifyCallerAddressNoWalk(_In_opt_ const void* return_address,
                                   _Out_ SvCallerInfo* out_info);

// Cross-architecture (x64 & x86) lock-free CLR JIT AllocationBase tracking table.
// Tracks verified CLR JIT code heap allocations so managed frames classify as App
// (not UnbackedExec) and x64 Syscall IC Layer 2 recognizes managed P/Invoke stubs.
bool SvCallerHasClrJitAllocBases(void);
bool SvCallerIsClrJitAllocBase(_In_ uint64_t alloc_base);
void SvCallerRegisterClrJitAllocBase(_In_opt_ const void* alloc_base);
void SvCallerRevokeClrJitAllocBase(_In_opt_ const void* alloc_base);

#ifdef __cplusplus
}
#endif

#endif  // SANDVISOR_HOOK_SRC_SV_CALLER_H_
