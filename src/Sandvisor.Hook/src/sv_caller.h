#ifndef SANDVISOR_HOOK_SRC_SV_CALLER_H_
#define SANDVISOR_HOOK_SRC_SV_CALLER_H_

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

typedef struct SvCallerInfo {
  uint32_t trust_tier;  // SvCallerTrustTier (0=System/UI, 1=App, 2=Unbacked)
  uint32_t caller_rva;  // Offset from image base (0 if unbacked)
  uint16_t module_len;  // UTF-8 length of caller_module (<= 48)
  uint16_t reserved;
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

#ifdef __cplusplus
}
#endif

#endif  // SANDVISOR_HOOK_SRC_SV_CALLER_H_
