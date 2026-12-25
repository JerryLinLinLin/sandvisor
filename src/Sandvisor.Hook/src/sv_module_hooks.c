#include "sv_module_hooks.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>
#include <winternl.h>

#include "../include/sv_hook_abi.h"
#include "sv_atomics.h"
#include "sv_caller.h"
#include "sv_crt_runtime.h"
#include "sv_ntapi.h"
#include "sv_reentrancy.h"
#include "sv_ring.h"
#include "sv_seh.h"
#include "sv_trampoline.h"

typedef struct SvModuleRange {
  uintptr_t base;
  size_t size;
  const char* name;
  uint16_t name_len;
} SvModuleRange;

enum {
  kSvMaxTrackedModules = 128u,
  kSvMaxDeferredHooks = 8u,
};

typedef struct SvDeferredHookItem {
  const SvHookSpec* spec;
  PVOID module_base;
  PVOID target_addr;
  bool is_critical;
} SvDeferredHookItem;

static PVOID g_self_module_base = NULL;
static SvModuleRange g_core_modules[3];  // 0=ntdll, 1=kernel32, 2=kernelbase
static PVOID g_etw_event_write_addr = NULL;
static uint8_t g_etw_event_write_orig[8] = {0};
static bool g_etw_snapshot_valid = false;
static PVOID g_dll_notify_cookie = NULL;

static volatile uint32_t g_batch_lock = 0u;
static PVOID g_processed_bases[kSvMaxTrackedModules];
static uint32_t g_processed_count = 0u;
static volatile uint32_t g_event_counter_for_integrity = 0u;

static void LockBatches(void) {
  while (SvAtomicCompareExchangeU32(&g_batch_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }
}

static void UnlockBatches(void) {
  SvAtomicStoreU32(&g_batch_lock, 0u);
}

static bool IsModuleAlreadyProcessedLocked(_In_ PVOID base) {
  for (uint32_t i = 0u; i < g_processed_count; ++i) {
    if (g_processed_bases[i] == base) {
      return true;
    }
  }
  return false;
}

static void MarkModuleProcessedLocked(_In_ PVOID base) {
  if (g_processed_count < kSvMaxTrackedModules) {
    g_processed_bases[g_processed_count++] = base;
  }
}

static void UnmarkModuleProcessedLocked(_In_ PVOID base) {
  for (uint32_t i = 0u; i < g_processed_count; ++i) {
    if (g_processed_bases[i] == base) {
      g_processed_bases[i] = g_processed_bases[g_processed_count - 1u];
      g_processed_bases[g_processed_count - 1u] = NULL;
      --g_processed_count;
      return;
    }
  }
}

// ---------------------------------------------------------------------------
// SEH-Protected PE Export Directory Parser (Zero Loader Lock Dependencies)
// ---------------------------------------------------------------------------

_Use_decl_annotations_ bool SvPeGetExportInfo(PVOID module_base, SvPeExportInfo* out_info) {
  if (out_info == NULL) {
    return false;
  }
  memset(out_info, 0, sizeof(*out_info));
  if (module_base == NULL) {
    return false;
  }

  IMAGE_DOS_HEADER dos = {0};
  if (!SvSafeCopyBytes(&dos, module_base, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
    return false;
  }
  if (dos.e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) || dos.e_lfanew > 0x4000) {
    return false;
  }

  const uint8_t* base = (const uint8_t*)module_base;
  IMAGE_NT_HEADERS nt = {0};
  if (!SvSafeCopyBytes(&nt, base + dos.e_lfanew, sizeof(nt)) ||
      nt.Signature != IMAGE_NT_SIGNATURE) {
    return false;
  }

#if defined(_M_AMD64)
  if (nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
    return false;
  }
#else
  if (nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
    return false;
  }
#endif

  const uint32_t img_size = nt.OptionalHeader.SizeOfImage;
  if (img_size < 0x1000u) {
    return false;
  }
  out_info->size_of_image = img_size;

  const IMAGE_DATA_DIRECTORY exp_dd = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
  if (exp_dd.VirtualAddress == 0u || exp_dd.Size < sizeof(IMAGE_EXPORT_DIRECTORY) ||
      exp_dd.VirtualAddress >= img_size || exp_dd.Size > img_size - exp_dd.VirtualAddress) {
    return true;  // Valid PE image, simply no export directory.
  }

  IMAGE_EXPORT_DIRECTORY exp = {0};
  if (!SvSafeCopyBytes(&exp, base + exp_dd.VirtualAddress, sizeof(exp))) {
    return true;
  }

  if (exp.AddressOfFunctions >= img_size || exp.AddressOfNames >= img_size ||
      exp.AddressOfNameOrdinals >= img_size) {
    return true;
  }

  out_info->export_dir_rva = exp_dd.VirtualAddress;
  out_info->export_dir_size = exp_dd.Size;
  out_info->num_names = (exp.NumberOfNames <= 65536u) ? exp.NumberOfNames : 65536u;
  out_info->num_functions = (exp.NumberOfFunctions <= 65536u) ? exp.NumberOfFunctions : 65536u;
  out_info->addr_of_functions = exp.AddressOfFunctions;
  out_info->addr_of_names = exp.AddressOfNames;
  out_info->addr_of_ordinals = exp.AddressOfNameOrdinals;

  if (exp.Name != 0u && exp.Name < img_size) {
    size_t name_len = 0u;
    if (SvSafeReadAnsiString((const char*)(base + exp.Name), out_info->dll_name,
                             sizeof(out_info->dll_name) - 1u, &name_len, NULL)) {
      out_info->dll_name[name_len] = '\0';
      out_info->dll_name_len = name_len;
    }
  }

  return true;
}

static int CompareAsciiExact(_In_z_ const char* a, _In_z_ const char* b) {
  size_t i = 0u;
  while (i < 128u) {
    const unsigned char ca = (unsigned char)a[i];
    const unsigned char cb = (unsigned char)b[i];
    if (ca != cb) {
      return (ca < cb) ? -1 : 1;
    }
    if (ca == 0u) {
      return 0;
    }
    ++i;
  }
  return 0;
}

static PVOID ResolveExportAtNameIndex(_In_ PVOID module_base, _In_ const SvPeExportInfo* exp,
                                      _In_ uint32_t name_idx) {
  const uint8_t* base = (const uint8_t*)module_base;
  uint16_t ordinal = 0u;
  const uint32_t ord_off = exp->addr_of_ordinals + (name_idx * (uint32_t)sizeof(uint16_t));
  if (ord_off + sizeof(uint16_t) > exp->size_of_image ||
      !SvSafeCopyBytes(&ordinal, base + ord_off, sizeof(ordinal))) {
    return NULL;
  }
  if ((uint32_t)ordinal >= exp->num_functions) {
    return NULL;
  }

  uint32_t func_rva = 0u;
  const uint32_t fn_off = exp->addr_of_functions + ((uint32_t)ordinal * (uint32_t)sizeof(uint32_t));
  if (fn_off + sizeof(uint32_t) > exp->size_of_image || !SvSafeReadU32(base + fn_off, &func_rva)) {
    return NULL;
  }

  // Reject forwarded exports (RVA points inside export directory to "DLL.Func" ASCII string).
  if (func_rva == 0u || func_rva >= exp->size_of_image) {
    return NULL;
  }
  if (func_rva >= exp->export_dir_rva && (func_rva - exp->export_dir_rva) < exp->export_dir_size) {
    return NULL;
  }

  return (PVOID)(base + func_rva);
}

_Use_decl_annotations_ PVOID SvPeResolveExport(PVOID module_base, const SvPeExportInfo* exp,
                                               const char* func_name) {
  if (module_base == NULL || exp == NULL || func_name == NULL || exp->num_names == 0u ||
      exp->export_dir_rva == 0u) {
    return NULL;
  }

  const uint8_t* base = (const uint8_t*)module_base;

  // Binary search standard alphabetically sorted PE export name table.
  uint32_t lo = 0u;
  uint32_t hi = exp->num_names;
  while (lo < hi) {
    const uint32_t mid = lo + ((hi - lo) >> 1);
    const uint32_t rva_off = exp->addr_of_names + (mid * (uint32_t)sizeof(uint32_t));
    uint32_t name_rva = 0u;
    if (rva_off + sizeof(uint32_t) > exp->size_of_image ||
        !SvSafeReadU32(base + rva_off, &name_rva) || name_rva >= exp->size_of_image) {
      break;
    }

    char cand[128] = {0};
    size_t cand_len = 0u;
    if (!SvSafeReadAnsiString((const char*)(base + name_rva), cand, sizeof(cand) - 1u, &cand_len,
                              NULL)) {
      break;
    }
    cand[cand_len] = '\0';

    const int cmp = CompareAsciiExact(cand, func_name);
    if (cmp == 0) {
      return ResolveExportAtNameIndex(module_base, exp, mid);
    }
    if (cmp < 0) {
      lo = mid + 1u;
    } else {
      hi = mid;
    }
  }

  return NULL;
}

// ---------------------------------------------------------------------------
// Module Identity Matching (Filename + PE Export Name + OpenSSL/NSS Exports)
// ---------------------------------------------------------------------------

typedef struct SvKnownModuleEntry {
  SvModuleId id;
  const char* name;
  size_t len;
} SvKnownModuleEntry;

static const SvKnownModuleEntry kSvKnownModules[] = {
    {kSvModNtdll, "ntdll.dll", 9u},
    {kSvModKernelBase, "kernelbase.dll", 14u},
    {kSvModKernel32, "kernel32.dll", 12u},
    {kSvModUser32, "user32.dll", 10u},
    {kSvModGdi32, "gdi32.dll", 9u},
    {kSvModAdvapi32, "advapi32.dll", 12u},
    {kSvModSechost, "sechost.dll", 11u},
    {kSvModBcrypt, "bcrypt.dll", 10u},
    {kSvModNcrypt, "ncrypt.dll", 10u},
    {kSvModNcrypt, "ncryptsslp.dll", 14u},
    {kSvModCrypt32, "crypt32.dll", 11u},
    {kSvModCryptsp, "cryptsp.dll", 11u},
    {kSvModWinHttp, "winhttp.dll", 11u},
    {kSvModWinInet, "wininet.dll", 11u},
    {kSvModWs2_32, "ws2_32.dll", 10u},
    {kSvModDnsApi, "dnsapi.dll", 10u},
    {kSvModShell32, "shell32.dll", 11u},
    {kSvModUrlmon, "urlmon.dll", 10u},
    {kSvModWtsApi32, "wtsapi32.dll", 12u},
    {kSvModIphlpApi, "iphlpapi.dll", 12u},
    {kSvModAmsi, "amsi.dll", 8u},
    {kSvModClrJit, "clrjit.dll", 10u},
    {kSvModOle32, "ole32.dll", 9u},
    {kSvModCombase, "combase.dll", 11u},
    {kSvModDbghelp, "dbghelp.dll", 11u},
    {kSvModNetApi32, "netapi32.dll", 12u},
    {kSvModMpr, "mpr.dll", 7u},
    {kSvModOpenSsl, "ssleay32.dll", 12u},
    {kSvModOpenSsl, "libeay32.dll", 12u},
    {kSvModNss, "nss3.dll", 8u},
    {kSvModNss, "ssl3.dll", 8u},
    {kSvModNss, "nspr4.dll", 9u},
};

static SvModuleId MatchAsciiModuleName(_In_reads_(len) const char* name, _In_ size_t len) {
  if (name == NULL || len == 0u) {
    return kSvModUnknown;
  }

  for (size_t i = 0u; i < (sizeof(kSvKnownModules) / sizeof(kSvKnownModules[0])); ++i) {
    if (SvAsciiEqualsIgnoreCase(name, len, kSvKnownModules[i].name, kSvKnownModules[i].len)) {
      return kSvKnownModules[i].id;
    }
  }

  if (SvAsciiStartsWithIgnoreCase(name, len, "libssl", 6u) ||
      SvAsciiStartsWithIgnoreCase(name, len, "libcrypto", 9u) ||
      SvAsciiStartsWithIgnoreCase(name, len, "boringssl", 9u)) {
    return kSvModOpenSsl;
  }
  if (SvAsciiStartsWithIgnoreCase(name, len, "nss3", 4u) ||
      SvAsciiStartsWithIgnoreCase(name, len, "nspr4", 5u)) {
    return kSvModNss;
  }

  return kSvModUnknown;
}

static SvModuleId IdentifyModule(_In_ PVOID module_base, _In_opt_ const uint16_t* base_name_wide,
                                 _In_ size_t base_name_chars, _In_ const SvPeExportInfo* exp) {
  // 1. Check loaded DLL basename (UTF-16 -> ASCII).
  if (base_name_wide != NULL && base_name_chars > 0u) {
    char ascii_base[64] = {0};
    const size_t ascii_len =
        SvUtf16ToUtf8(base_name_wide, base_name_chars, ascii_base, sizeof(ascii_base), NULL);
    const SvModuleId by_file = MatchAsciiModuleName(ascii_base, ascii_len);
    if (by_file != kSvModUnknown) {
      return by_file;
    }
  }

  // 2. Fallback: check PE IMAGE_EXPORT_DIRECTORY.Name (catches renamed DLL copies!).
  if (exp->dll_name_len > 0u) {
    const SvModuleId by_export = MatchAsciiModuleName(exp->dll_name, exp->dll_name_len);
    if (by_export != kSvModUnknown) {
      return by_export;
    }
  }

  // 3. Export-signature fallback for custom/renamed OpenSSL or Mozilla NSS DLLs.
  if (exp->num_names > 0u) {
    if (SvPeResolveExport(module_base, exp, "SSL_write") != NULL ||
        SvPeResolveExport(module_base, exp, "SSL_read") != NULL ||
        SvPeResolveExport(module_base, exp, "EVP_EncryptUpdate") != NULL) {
      return kSvModOpenSsl;
    }
    if (SvPeResolveExport(module_base, exp, "PR_Write") != NULL ||
        SvPeResolveExport(module_base, exp, "PR_Read") != NULL ||
        SvPeResolveExport(module_base, exp, "SSL_ImportFD") != NULL ||
        SvPeResolveExport(module_base, exp, "PK11_Encrypt") != NULL) {
      return kSvModNss;
    }
  }

  return kSvModUnknown;
}

static void RecordCoreModuleIfRelevant(_In_ SvModuleId mod_id, _In_ PVOID module_base,
                                       _In_ const SvPeExportInfo* exp) {
  if (mod_id == kSvModNtdll && g_core_modules[0].base == 0u) {
    g_core_modules[0].base = (uintptr_t)module_base;
    g_core_modules[0].size = exp->size_of_image;
    g_core_modules[0].name = "ntdll.dll";
    g_core_modules[0].name_len = 9u;

    // Snapshot ntdll!EtwEventWrite original entry bytes for tamper detection.
    PVOID etw_fn = SvPeResolveExport(module_base, exp, "EtwEventWrite");
    if (etw_fn != NULL && SvSafeCopyBytes(g_etw_event_write_orig, etw_fn, 8u)) {
      g_etw_event_write_addr = etw_fn;
      g_etw_snapshot_valid = true;
    }
  } else if (mod_id == kSvModKernel32 && g_core_modules[1].base == 0u) {
    g_core_modules[1].base = (uintptr_t)module_base;
    g_core_modules[1].size = exp->size_of_image;
    g_core_modules[1].name = "kernel32.dll";
    g_core_modules[1].name_len = 12u;
  } else if (mod_id == kSvModKernelBase && g_core_modules[2].base == 0u) {
    g_core_modules[2].base = (uintptr_t)module_base;
    g_core_modules[2].size = exp->size_of_image;
    g_core_modules[2].name = "kernelbase.dll";
    g_core_modules[2].name_len = 14u;
  }
}

typedef void (*SvGetSpecsFn)(_In_ SvModuleId mod_id,
                             _Outptr_result_buffer_maybenull_(*out_count)
                                 const SvHookSpec** out_specs,
                             _Out_ size_t* out_count);

static const SvGetSpecsFn kSvCatalogProviders[] = {
    SvHooksProcessGetSpecs, SvHooksFileRegGetSpecs,       SvHooksCryptoTlsGetSpecs,
    SvHooksNetworkGetSpecs, SvHooksEvasionUnhookGetSpecs, SvHooksScriptComGetSpecs,
};

static void StageSpecsForModuleLocked(_In_ SvModuleId mod_id, _In_ PVOID module_base,
                                      _In_ const SvPeExportInfo* exp,
                                      _Inout_opt_ SvDeferredHookItem* deferred,
                                      _Inout_opt_ uint32_t* deferred_count) {
  const bool is_critical = (mod_id == kSvModNtdll);

  for (size_t p = 0u; p < (sizeof(kSvCatalogProviders) / sizeof(kSvCatalogProviders[0])); ++p) {
    const SvHookSpec* specs = NULL;
    size_t count = 0u;
    kSvCatalogProviders[p](mod_id, &specs, &count);
    if (specs == NULL || count == 0u) {
      continue;
    }

    for (size_t i = 0u; i < count; ++i) {
      const SvHookSpec* s = &specs[i];
      if (s->export_name == NULL || s->detour_fn == NULL || s->orig_slot == NULL) {
        continue;
      }
      // Already hooked by a higher-priority implementing DLL (e.g. kernelbase over kernel32).
      if (SvAtomicLoadPtr((void* const volatile*)s->orig_slot) != NULL) {
        continue;
      }

      PVOID target_addr = SvPeResolveExport(module_base, exp, s->export_name);
      if (target_addr == NULL) {
        continue;
      }

      if (s->defer_last && deferred != NULL && deferred_count != NULL &&
          *deferred_count < kSvMaxDeferredHooks) {
        SvDeferredHookItem* item = &deferred[(*deferred_count)++];
        item->spec = s;
        item->module_base = module_base;
        item->target_addr = target_addr;
        item->is_critical = is_critical;
        continue;
      }

      // Pass persistent s->orig_slot directly so SvTrampolineInstall publishes *orig_slot BEFORE
      // patching and clears it atomically if module_base is later unloaded.
      (void)SvTrampolineInstall(s->display_name, module_base, is_critical, target_addr,
                                s->detour_fn, s->orig_slot);
    }
  }
}

static bool IsPass1ImplementingModule(_In_ SvModuleId mod_id) {
  return mod_id == kSvModNtdll || mod_id == kSvModKernelBase || mod_id == kSvModSechost ||
         mod_id == kSvModCombase || mod_id == kSvModBcrypt || mod_id == kSvModNcrypt ||
         mod_id == kSvModCryptsp;
}

static VOID CALLBACK OnLdrDllNotification(_In_ ULONG notification_reason,
                                          _In_ const SvLdrDllNotificationData* data,
                                          _In_opt_ PVOID context) {
  (void)context;
  if (data == NULL) {
    return;
  }

  if (notification_reason == kSvLdrDllNotificationReasonUnloaded) {
    PVOID unloaded_base = data->unloaded.dll_base;
    if (unloaded_base != NULL && unloaded_base != g_self_module_base) {
      LockBatches();
      UnmarkModuleProcessedLocked(unloaded_base);
      SvTrampolineMarkModuleUnloaded(unloaded_base);
      SvRingUpdateHooksInstalledCount(SvTrampolineGetInstalledCount());
      UnlockBatches();
    }
    return;
  }

  if (notification_reason != kSvLdrDllNotificationReasonLoaded) {
    return;
  }
  if (!SvRingIsActive()) {
    return;
  }

  PVOID dll_base = data->loaded.dll_base;
  if (dll_base == NULL || dll_base == g_self_module_base) {
    return;
  }

  // Ensure reentrancy protection is active on this thread so trampoline W^X syscalls
  // never recurse into hooks or emit self-telemetry. If an outer hook (e.g. LdrLoadDll)
  // already owns the slot, we are already protected and simply skip Leave on exit.
  uint32_t slot = 0u;
  const bool entered = SvReentrancyEnter(&slot);

  SvPeExportInfo exp = {0};
  if (SvPeGetExportInfo(dll_base, &exp)) {
    uint16_t wide_base[64] = {0};
    size_t wide_chars = 0u;
    if (data->loaded.base_dll_name != NULL) {
      (void)SvSafeReadUnicodeString(data->loaded.base_dll_name, wide_base, 64u, &wide_chars, NULL);
    }

    const SvModuleId mod_id = IdentifyModule(dll_base, wide_base, wide_chars, &exp);
    if (mod_id != kSvModUnknown) {
      LockBatches();
      if (!IsModuleAlreadyProcessedLocked(dll_base)) {
        MarkModuleProcessedLocked(dll_base);
        RecordCoreModuleIfRelevant(mod_id, dll_base, &exp);
        SvTrampolineBeginBatch();
        StageSpecsForModuleLocked(mod_id, dll_base, &exp, NULL, NULL);
        (void)SvTrampolineCommitBatch();
        SvRingUpdateHooksInstalledCount(SvTrampolineGetInstalledCount());
      }
      UnlockBatches();
    }
  }

  if (entered) {
    SvReentrancyLeave(slot);
  }
}

// ---------------------------------------------------------------------------
// Public Initialization & Dynamic Hook Entrypoints
// ---------------------------------------------------------------------------

_Use_decl_annotations_ void SvModuleHooksSetSelfModule(PVOID module_base) {
  g_self_module_base = module_base;
  if (module_base != NULL) {
    SvPeExportInfo self_exp = {0};
    if (SvPeGetExportInfo(module_base, &self_exp)) {
      SvCallerSetSelfModule(module_base, self_exp.size_of_image);
    }
  }
}

static size_t ExtractWideBasename(_In_reads_(full_chars) const uint16_t* full_path,
                                  _In_ size_t full_chars, _Out_writes_(out_cap) uint16_t* out_base,
                                  _In_ size_t out_cap) {
  size_t last_sep = 0u;
  bool found = false;
  for (size_t i = 0u; i < full_chars; ++i) {
    if (full_path[i] == L'\\' || full_path[i] == L'/') {
      last_sep = i;
      found = true;
    }
  }
  const size_t start = found ? (last_sep + 1u) : 0u;
  size_t len = full_chars - start;
  if (len > out_cap) {
    len = out_cap;
  }
  if (len > 0u) {
    memcpy(out_base, full_path + start, len * sizeof(uint16_t));
  }
  return len;
}

typedef struct SvLoadedModSnapshot {
  PVOID base;
  SvModuleId mod_id;
  SvPeExportInfo exp;
} SvLoadedModSnapshot;

_Use_decl_annotations_ NTSTATUS SvHooksInstallAll(uint32_t* out_installed_count) {
  if (out_installed_count == NULL) {
    return STATUS_INVALID_PARAMETER;
  }
  *out_installed_count = 0u;

  uint32_t slot = 0u;
  const bool entered = SvReentrancyEnter(&slot);

  LockBatches();

  // Walk PEB->Ldr->InMemoryOrderModuleList to discover all already-loaded DLLs.
  // Keep stack compact: process in two passes (Pass 1 = core implementing DLLs so
  // kernelbase/sechost/combase hook ahead of kernel32/advapi32/ole32 thunks; Pass 2 = rest).
  const SvTebPrefix* teb = (const SvTebPrefix*)NtCurrentTeb();
  const PPEB peb = (teb != NULL) ? teb->process_environment_block : NULL;
  PPEB_LDR_DATA ldr = NULL;
  if (peb != NULL) {
    (void)SvSafeReadPtr(&peb->Ldr, (PVOID*)&ldr);
  }

  SvDeferredHookItem deferred[kSvMaxDeferredHooks];
  memset(deferred, 0, sizeof(deferred));
  uint32_t deferred_count = 0u;
  PVOID ntdll_base = NULL;

  SvTrampolineBeginBatch();

  if (ldr != NULL) {
    const LIST_ENTRY* head = &ldr->InMemoryOrderModuleList;
    for (int pass = 0; pass < 2; ++pass) {
      LIST_ENTRY* cur = NULL;
      if (!SvSafeReadPtr(&head->Flink, (PVOID*)&cur)) {
        break;
      }

      for (uint32_t iter = 0u; iter < 512u && cur != NULL && cur != head; ++iter) {
        const LDR_DATA_TABLE_ENTRY* entry =
            CONTAINING_RECORD(cur, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        PVOID dll_base = NULL;
        (void)SvSafeReadPtr(&entry->DllBase, &dll_base);

        LIST_ENTRY* next_link = NULL;
        if (!SvSafeReadPtr(&cur->Flink, (PVOID*)&next_link)) {
          break;
        }
        cur = next_link;

        if (dll_base == NULL || dll_base == g_self_module_base) {
          continue;
        }
        if (IsModuleAlreadyProcessedLocked(dll_base)) {
          continue;
        }

        SvPeExportInfo exp = {0};
        if (!SvPeGetExportInfo(dll_base, &exp) || exp.num_names == 0u) {
          continue;
        }

        uint16_t full_wide[200] = {0};
        size_t full_chars = 0u;
        uint16_t base_wide[64] = {0};
        size_t base_chars = 0u;
        if (SvSafeReadUnicodeString(&entry->FullDllName, full_wide, 200u, &full_chars, NULL) &&
            full_chars > 0u) {
          base_chars = ExtractWideBasename(full_wide, full_chars, base_wide, 64u);
        }

        const SvModuleId mod_id = IdentifyModule(dll_base, base_wide, base_chars, &exp);
        if (mod_id == kSvModUnknown) {
          continue;
        }
        if (pass == 0 && !IsPass1ImplementingModule(mod_id)) {
          continue;
        }
        if (pass == 1 && IsPass1ImplementingModule(mod_id)) {
          continue;
        }

        MarkModuleProcessedLocked(dll_base);
        RecordCoreModuleIfRelevant(mod_id, dll_base, &exp);
        if (mod_id == kSvModNtdll && ntdll_base == NULL) {
          ntdll_base = dll_base;
        }

        StageSpecsForModuleLocked(mod_id, dll_base, &exp, deferred, &deferred_count);
      }
    }
  }

  // Stage deferred hooks (NtProtectVirtualMemory) LAST in startup batch.
  for (uint32_t i = 0u; i < deferred_count; ++i) {
    const SvDeferredHookItem* item = &deferred[i];
    if (SvAtomicLoadPtr((void* const volatile*)item->spec->orig_slot) != NULL) {
      continue;
    }
    (void)SvTrampolineInstall(item->spec->display_name, item->module_base, item->is_critical,
                              item->target_addr, item->spec->detour_fn, item->spec->orig_slot);
  }

  NTSTATUS st = SvTrampolineCommitBatch();
  UnlockBatches();

  // Register dynamic DLL load/unload notification outside batch lock.
  if (ntdll_base == NULL) {
    UNICODE_STRING ntdll_name = {0};
    RtlInitUnicodeString(&ntdll_name, L"ntdll.dll");
    (void)LdrGetDllHandle(NULL, NULL, &ntdll_name, &ntdll_base);
  }
  if (ntdll_base != NULL) {
    SvPeExportInfo nt_exp = {0};
    if (SvPeGetExportInfo(ntdll_base, &nt_exp)) {
      SvLdrRegisterDllNotificationFn reg_fn = (SvLdrRegisterDllNotificationFn)SvPeResolveExport(
          ntdll_base, &nt_exp, "LdrRegisterDllNotification");
      if (reg_fn != NULL) {
        (void)reg_fn(0u, OnLdrDllNotification, NULL, &g_dll_notify_cookie);
      }
    }
  }

  if (entered) {
    SvReentrancyLeave(slot);
  }

  *out_installed_count = SvTrampolineGetInstalledCount();
  if (!NT_SUCCESS(st)) {
    return st;
  }
  return (*out_installed_count > 0u) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

_Use_decl_annotations_ NTSTATUS SvModuleInstallSingleDynamicHook(const char* name,
                                                                 void* module_base,
                                                                 void* target_addr,
                                                                 void* detour_addr,
                                                                 void** out_trampoline) {
  if (out_trampoline == NULL) {
    return STATUS_INVALID_PARAMETER;
  }
  *out_trampoline = NULL;

  uint32_t slot = 0u;
  const bool entered = SvReentrancyEnter(&slot);

  LockBatches();
  SvTrampolineBeginBatch();
  NTSTATUS st =
      SvTrampolineInstall(name, module_base, false, target_addr, detour_addr, out_trampoline);
  if (NT_SUCCESS(st)) {
    st = SvTrampolineCommitBatch();
    if (!NT_SUCCESS(st)) {
      *out_trampoline = NULL;
    } else {
      SvRingUpdateHooksInstalledCount(SvTrampolineGetInstalledCount());
    }
  } else {
    (void)SvTrampolineCommitBatch();
  }
  UnlockBatches();

  if (entered) {
    SvReentrancyLeave(slot);
  }
  return st;
}

// ---------------------------------------------------------------------------
// Shared Core Range & Telemetry Helpers
// ---------------------------------------------------------------------------

_Use_decl_annotations_ bool SvModuleIsSystemCoreAddress(const void* addr, const char** out_dll_name,
                                                        uint16_t* out_name_len) {
  if (out_dll_name != NULL) {
    *out_dll_name = NULL;
  }
  if (out_name_len != NULL) {
    *out_name_len = 0u;
  }
  if (addr == NULL) {
    return false;
  }
  const uintptr_t va = (uintptr_t)addr;
  for (size_t i = 0u; i < 3u; ++i) {
    if (g_core_modules[i].base != 0u && g_core_modules[i].size != 0u &&
        va >= g_core_modules[i].base && (va - g_core_modules[i].base) < g_core_modules[i].size) {
      if (out_dll_name != NULL) {
        *out_dll_name = g_core_modules[i].name;
      }
      if (out_name_len != NULL) {
        *out_name_len = g_core_modules[i].name_len;
      }
      return true;
    }
  }
  return false;
}

_Use_decl_annotations_ bool SvModuleGetEtwEventWriteInfo(PVOID* out_addr,
                                                         uint8_t out_orig_bytes[8]) {
  if (out_addr == NULL || out_orig_bytes == NULL) {
    return false;
  }
  *out_addr = NULL;
  memset(out_orig_bytes, 0, 8u);
  if (!g_etw_snapshot_valid || g_etw_event_write_addr == NULL) {
    return false;
  }
  *out_addr = g_etw_event_write_addr;
  memcpy(out_orig_bytes, g_etw_event_write_orig, 8u);
  return true;
}

_Use_decl_annotations_ uint16_t SvHookReadWideToUtf8(const uint16_t* wide_ptr, char* out_buf,
                                                     size_t out_cap, uint16_t* io_flags) {
  if (wide_ptr == NULL || out_buf == NULL || out_cap == 0u) {
    return 0u;
  }
  uint16_t wide_tmp[180];
  size_t wide_chars = 0u;
  bool trunc_read = false;
  if (!SvSafeReadWideString(wide_ptr, wide_tmp, 180u, &wide_chars, &trunc_read)) {
    if (io_flags != NULL) {
      *io_flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
    }
    return 0u;
  }
  if (wide_chars == 0u) {
    return 0u;
  }
  bool trunc_utf8 = false;
  const size_t n = SvUtf16ToUtf8(wide_tmp, wide_chars, out_buf, out_cap, &trunc_utf8);
  if ((trunc_read || trunc_utf8) && io_flags != NULL) {
    *io_flags |= (uint16_t)kSvEventFlagTruncated;
  }
  return (uint16_t)n;
}

_Use_decl_annotations_ uint16_t SvHookReadUsToUtf8(const UNICODE_STRING* us_ptr, char* out_buf,
                                                   size_t out_cap, uint16_t* io_flags) {
  if (us_ptr == NULL || out_buf == NULL || out_cap == 0u) {
    return 0u;
  }
  uint16_t wide_tmp[180];
  size_t wide_chars = 0u;
  bool trunc_read = false;
  if (!SvSafeReadUnicodeString(us_ptr, wide_tmp, 180u, &wide_chars, &trunc_read)) {
    if (io_flags != NULL) {
      *io_flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
    }
    return 0u;
  }
  if (wide_chars == 0u) {
    return 0u;
  }
  bool trunc_utf8 = false;
  const size_t n = SvUtf16ToUtf8(wide_tmp, wide_chars, out_buf, out_cap, &trunc_utf8);
  if ((trunc_read || trunc_utf8) && io_flags != NULL) {
    *io_flags |= (uint16_t)kSvEventFlagTruncated;
  }
  return (uint16_t)n;
}

_Use_decl_annotations_ uint16_t SvHookReadObjAttrPath(const OBJECT_ATTRIBUTES* oa_ptr,
                                                      char* out_buf, size_t out_cap,
                                                      uint16_t* io_flags) {
  if (oa_ptr == NULL || out_buf == NULL || out_cap == 0u) {
    return 0u;
  }
  OBJECT_ATTRIBUTES local_oa = {0};
  if (!SvSafeCopyBytes(&local_oa, oa_ptr, sizeof(local_oa))) {
    if (io_flags != NULL) {
      *io_flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
    }
    return 0u;
  }
  if (local_oa.ObjectName == NULL) {
    return 0u;
  }
  return SvHookReadUsToUtf8(local_oa.ObjectName, out_buf, out_cap, io_flags);
}

_Use_decl_annotations_ uint16_t SvHookReadAnsiToUtf8(const char* ansi_ptr, char* out_buf,
                                                     size_t out_cap, uint16_t* io_flags) {
  if (ansi_ptr == NULL || out_buf == NULL || out_cap == 0u) {
    return 0u;
  }
  size_t len = 0u;
  bool trunc = false;
  if (!SvSafeReadAnsiString(ansi_ptr, out_buf, out_cap, &len, &trunc)) {
    if (io_flags != NULL) {
      *io_flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
    }
    return 0u;
  }
  if (trunc && io_flags != NULL) {
    *io_flags |= (uint16_t)kSvEventFlagTruncated;
  }
  return (uint16_t)len;
}

_Use_decl_annotations_ uint16_t SvHookReadBufferPreview(const void* buf_ptr, size_t buf_len,
                                                        char* out_buf, size_t out_cap) {
  if (buf_ptr == NULL || buf_len == 0u || out_buf == NULL || out_cap < 4u) {
    return 0u;
  }
  uint8_t raw[128];
  size_t sample_len = (buf_len < sizeof(raw)) ? buf_len : sizeof(raw);
  if (sample_len > out_cap) {
    sample_len = out_cap;
  }
  if (!SvSafeCopyBytes(raw, buf_ptr, sample_len)) {
    return 0u;
  }

  // Count printable ASCII bytes to decide text vs hex encoding.
  size_t printable = 0u;
  for (size_t i = 0u; i < sample_len; ++i) {
    const uint8_t b = raw[i];
    if ((b >= 0x20u && b <= 0x7Eu) || b == '\r' || b == '\n' || b == '\t') {
      ++printable;
    }
  }

  if (printable * 4u >= sample_len * 3u) {
    for (size_t i = 0u; i < sample_len; ++i) {
      const uint8_t b = raw[i];
      out_buf[i] = (b >= 0x20u && b <= 0x7Eu) ? (char)b : '.';
    }
    return (uint16_t)sample_len;
  }

  const size_t hex_src = (sample_len <= 64u) ? sample_len : 64u;
  return (uint16_t)SvHexEncode(raw, hex_src, out_buf, out_cap);
}

_Use_decl_annotations_ uint32_t SvHookQueryPidFromProcessHandle(HANDLE process_handle) {
  if (process_handle == NULL || process_handle == SV_NT_CURRENT_PROCESS) {
    return SvGetCurrentProcessId();
  }
  PROCESS_BASIC_INFORMATION pbi = {0};
  ULONG ret_len = 0u;
  if (NT_SUCCESS(NtQueryInformationProcess(process_handle,
                                           (PROCESSINFOCLASS)kSvProcessBasicInformationClass, &pbi,
                                           (ULONG)sizeof(pbi), &ret_len))) {
    return (uint32_t)(uintptr_t)pbi.UniqueProcessId;
  }
  return 0u;
}

_Use_decl_annotations_ void SvHookQueryPidTidFromThreadHandle(HANDLE thread_handle,
                                                              uint32_t* out_pid,
                                                              uint32_t* out_tid) {
  *out_pid = 0u;
  *out_tid = 0u;
  if (thread_handle == NULL) {
    return;
  }
  if (thread_handle == SV_NT_CURRENT_THREAD) {
    *out_pid = SvGetCurrentProcessId();
    *out_tid = SvGetCurrentThreadId();
    return;
  }
  SvThreadBasicInformation tbi = {0};
  ULONG ret_len = 0u;
  if (NT_SUCCESS(NtQueryInformationThread(thread_handle,
                                          (THREADINFOCLASS)kSvThreadBasicInformationClass, &tbi,
                                          (ULONG)sizeof(tbi), &ret_len))) {
    *out_pid = (uint32_t)(uintptr_t)tbi.client_id.UniqueProcess;
    *out_tid = (uint32_t)(uintptr_t)tbi.client_id.UniqueThread;
  }
}

_Use_decl_annotations_ void SvHookPublishWithCaller(SvApiId api_id, SvApiCategory category,
                                                    uint16_t event_flags, int32_t ntstatus_or_ret,
                                                    const SvCallerInfo* caller, uint64_t aux_value,
                                                    const void* arg1, uint16_t arg1_len,
                                                    const void* arg2, uint16_t arg2_len,
                                                    const void* detail, uint16_t detail_len) {
  const void* eff_detail = detail;
  uint16_t eff_detail_len = detail_len;
  if (eff_detail == NULL && caller->module_len > 0u) {
    eff_detail = caller->caller_module;
    eff_detail_len = caller->module_len;
  }

  (void)SvRingPublishEvent(api_id, category, event_flags, ntstatus_or_ret, caller->trust_tier,
                           caller->caller_rva, aux_value, arg1, arg1_len, arg2, arg2_len,
                           eff_detail, eff_detail_len);

  const uint32_t count = SvAtomicIncrementU32(&g_event_counter_for_integrity);
  if ((count & 127u) == 0u) {
    SvVerifyHookIntegrity(caller, false);
  }
}
