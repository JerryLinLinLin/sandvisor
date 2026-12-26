#include <stdbool.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>

#include "../include/sv_hook_abi.h"
#include "sv_atomics.h"
#include "sv_crt_runtime.h"
#include "sv_module_hooks.h"
#include "sv_ntapi.h"
#include "sv_reentrancy.h"
#include "sv_ring.h"
#include "sv_syscall_ic.h"
#include "sv_tlv_encoder.h"
#include "sv_trampoline.h"

static volatile uint32_t g_hook_initialized = 0u;

// Pure no-op Loader-Lock-safe DllMain.
// All ring mapping and hook installation happens outside LdrpLoaderLock in SvHookInit.
_Use_decl_annotations_ BOOL WINAPI SvDllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
  (void)reserved;
  if (reason == DLL_PROCESS_ATTACH) {
    (void)LdrDisableThreadCalloutsForDll((PVOID)instance);
    SvModuleHooksSetSelfModule((PVOID)instance);
  }
  return TRUE;
}

// Exported initialization entry invoked by the 3-arg W^X APC bootstrap stub
// strictly AFTER LdrLoadDll returns and releases LdrpLoaderLock.
__declspec(dllexport) NTSTATUS NTAPI SvHookInit(_Inout_ SvBootstrapBlock* block) {
  if (block == NULL) {
    return STATUS_INVALID_PARAMETER;
  }
  if (block->magic != kSvBootstrapMagic || block->version != kSvHookAbiVersion ||
      block->struct_size < sizeof(SvBootstrapBlock)) {
    block->out_status = (int32_t)STATUS_INVALID_PARAMETER;
    return STATUS_INVALID_PARAMETER;
  }

  if (SvAtomicCompareExchangeU32(&g_hook_initialized, 1u, 0u) != 0u) {
    block->out_status = (int32_t)STATUS_ALREADY_INITIALIZED;
    return STATUS_ALREADY_INITIALIZED;
  }

  SvReentrancyInit();

  NTSTATUS status = SvRingInit(block);
  if (!NT_SUCCESS(status)) {
    block->out_status = (int32_t)status;
    return status;
  }

  status = SvTrampolineEngineInit();
  if (!NT_SUCCESS(status)) {
    SvRingSetInitResult(status, 0u);
    block->out_status = (int32_t)status;
    return status;
  }

  uint32_t installed_count = 0u;
  status = SvHooksInstallAll(&installed_count);
  if (NT_SUCCESS(status)) {
    (void)SvSyscallIcInit();
  }
  SvRingSetInitResult(status, installed_count);
  block->out_status = (int32_t)status;

  if (NT_SUCCESS(status)) {
    const uint32_t arch = (sizeof(void*) == 8u) ? 64u : 32u;
    const uint64_t arch_and_hooks = ((uint64_t)arch << 32) | (uint64_t)installed_count;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU32(&tlv, 0u, arch);
    (void)SvTlvAddU32(&tlv, 1u, installed_count);
    (void)SvTlvAddUtf8(&tlv, 2u, "Sandvisor.Hook", 14u);
    (void)SvRingPublishApiEventTlv(kSvApiHookInitialized, kSvApiCatLifecycle, tlv.flags,
                                   (int32_t)STATUS_SUCCESS, (uint32_t)kSvCallerTrustSystemUi, 0u,
                                   arch_and_hooks, tlv.buf, tlv.len, NULL, 0u);
  }

  return status;
}
