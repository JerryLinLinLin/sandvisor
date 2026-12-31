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
#include "sv_dup_merge.h"
#include "sv_hooks_go.h"
#include "sv_ntapi.h"
#include "sv_reentrancy.h"
#include "sv_ring.h"
#include "sv_seh.h"
#include "sv_syscall_ic.h"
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
  kSvMaxReloadCycleEntries = 64u,
  kSvMaxReloadCyclesPerBasename = 32u,
  kSvReloadBasenameMaxLen = 48u,
  kSvMaxNtdllDataSections = 8u,
};

typedef struct SvAddressRange {
  uintptr_t start;
  uintptr_t end;
} SvAddressRange;

typedef struct SvReloadCycleEntry {
  char basename[kSvReloadBasenameMaxLen];
  uint16_t len;
  uint16_t unload_count;
} SvReloadCycleEntry;

typedef struct SvDeferredHookItem {
  const SvHookSpec* spec;
  PVOID module_base;
  PVOID target_addr;
  bool is_critical;
} SvDeferredHookItem;

static PVOID g_self_module_base = NULL;
static size_t g_self_module_size = 0u;
static SvModuleRange g_core_modules[3];  // 0=ntdll, 1=kernel32, 2=kernelbase
static SvAddressRange g_ntdll_data_sections[kSvMaxNtdllDataSections];
static volatile uint32_t g_ntdll_data_section_count = 0u;
static PVOID g_etw_event_write_addr = NULL;
static uint8_t g_etw_event_write_orig[8] = {0};
static bool g_etw_snapshot_valid = false;
static SvIntegrityGuardSlot g_etw_guard_slots[kSvMaxEtwGuardSlots];
static volatile uint32_t g_etw_guard_slot_count = 0u;
static SvIntegrityGuardSlot g_amsi_guard_slots[kSvMaxAmsiGuardSlots];
static uint32_t g_amsi_guard_slot_count = 0u;
static uint32_t g_amsi_guard_generation = 0u;
static PVOID g_amsi_module_base = NULL;
static size_t g_amsi_module_size = 0u;
static volatile uint32_t g_amsi_guard_lock = 0u;
static PVOID g_dll_notify_cookie = NULL;

static const uint64_t kSvRoutineIntegrityIntervalTicks = 2500000ULL;  // 250 ms (100ns ticks)
static const uint64_t kSvForcedIntegrityCooldownTicks = 100000ULL;    // 10 ms (100ns ticks)

static volatile uint32_t g_batch_lock = 0u;
static PVOID g_processed_bases[kSvMaxTrackedModules];
static uint32_t g_processed_count = 0u;
static SvReloadCycleEntry g_reload_cycles[kSvMaxReloadCycleEntries];
static uint32_t g_reload_cycle_count = 0u;
static volatile uint64_t g_last_integrity_check_ticks = 0ULL;
static volatile uint64_t g_last_sys_relock_check_ticks = 0ULL;
static volatile uint32_t g_exit_integrity_checked = 0u;

static void LockBatches(void) {
  while (SvAtomicCompareExchangeU32(&g_batch_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }
}

static void UnlockBatches(void) {
  SvAtomicStoreU32(&g_batch_lock, 0u);
}

static void LockAmsiGuard(void) {
  while (SvAtomicCompareExchangeU32(&g_amsi_guard_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }
}

static void UnlockAmsiGuard(void) {
  SvAtomicStoreU32(&g_amsi_guard_lock, 0u);
}

__declspec(noinline) static void SnapshotAmsiGuardSlotByBase(_In_opt_ PVOID amsi_base) {
  if (amsi_base == NULL) {
    return;
  }
  SvPeExportInfo exp = {0};
  if (!SvPeGetExportInfo(amsi_base, &exp) || exp.size_of_image < 0x1000u) {
    return;
  }

  static const char* const kAmsiExportNames[kSvMaxAmsiGuardSlots] = {
      "AmsiScanBuffer",
      "AmsiScanString",
      "AmsiOpenSession",
      "AmsiInitialize",
  };
  static const char* const kAmsiDisplayNames[kSvMaxAmsiGuardSlots] = {
      "amsi!AmsiScanBuffer",
      "amsi!AmsiScanString",
      "amsi!AmsiOpenSession",
      "amsi!AmsiInitialize",
  };

  // Perform all PE export resolutions and SEH-guarded 32-byte reads strictly BEFORE
  // acquiring LockAmsiGuard so the spinlock stays pure-leaf with zero syscalls/SEH inside.
  SvIntegrityGuardSlot local_slots[kSvMaxAmsiGuardSlots];
  memset(local_slots, 0, sizeof(local_slots));
  uint32_t captured = 0u;
  const uintptr_t img_base = (uintptr_t)amsi_base;
  const uintptr_t img_end = img_base + (uintptr_t)exp.size_of_image;

  for (uint32_t i = 0u; i < kSvMaxAmsiGuardSlots; ++i) {
    PVOID fn = SvPeResolveExport(amsi_base, &exp, kAmsiExportNames[i]);
    if (fn == NULL) {
      continue;
    }
    const uintptr_t fn_va = (uintptr_t)fn;
    if (fn_va < img_base || fn_va >= img_end) {
      continue;
    }
    const uintptr_t remain = img_end - fn_va;
    uint8_t snap_len = (remain >= (uintptr_t)kSvMaxGuardSnapBytes)
                           ? (uint8_t)kSvMaxGuardSnapBytes
                           : (uint8_t)remain;
    if (snap_len < 8u) {
      continue;
    }
    uint8_t bytes[kSvMaxGuardSnapBytes] = {0};
    if (!SvSafeCopyBytes(bytes, fn, snap_len)) {
      if (snap_len > 8u && SvSafeCopyBytes(bytes, fn, 8u)) {
        snap_len = 8u;
      } else {
        continue;
      }
    }
    local_slots[captured].name = kAmsiDisplayNames[i];
    local_slots[captured].addr = fn;
    local_slots[captured].snap_len = snap_len;
    local_slots[captured].span_bytes = 64u;
    local_slots[captured].valid = true;
    memcpy(local_slots[captured].orig_bytes, bytes, snap_len);
    ++captured;
  }

  LockAmsiGuard();
  ++g_amsi_guard_generation;
  g_amsi_module_base = amsi_base;
  g_amsi_module_size = (size_t)exp.size_of_image;
  g_amsi_guard_slot_count = captured;
  memset(g_amsi_guard_slots, 0, sizeof(g_amsi_guard_slots));
  for (uint32_t i = 0u; i < captured; ++i) {
    local_slots[i].generation = g_amsi_guard_generation;
    g_amsi_guard_slots[i] = local_slots[i];
  }
  UnlockAmsiGuard();
}

static void ClearAmsiGuardSlotIfMatch(_In_ PVOID unloaded_base) {
  LockAmsiGuard();
  if (g_amsi_module_base == unloaded_base) {
    ++g_amsi_guard_generation;
    g_amsi_module_base = NULL;
    g_amsi_module_size = 0u;
    g_amsi_guard_slot_count = 0u;
    memset(g_amsi_guard_slots, 0, sizeof(g_amsi_guard_slots));
  }
  UnlockAmsiGuard();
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

static bool UnmarkModuleProcessedLocked(_In_ PVOID base) {
  for (uint32_t i = 0u; i < g_processed_count; ++i) {
    if (g_processed_bases[i] == base) {
      g_processed_bases[i] = g_processed_bases[g_processed_count - 1u];
      g_processed_bases[g_processed_count - 1u] = NULL;
      --g_processed_count;
      return true;
    }
  }
  return false;
}

static uint32_t GetReloadCycleCountLocked(_In_reads_(len) const char* basename, _In_ size_t len) {
  if (basename == NULL || len == 0u) {
    return 0u;
  }
  const size_t eff_len = (len <= kSvReloadBasenameMaxLen) ? len : kSvReloadBasenameMaxLen;
  for (uint32_t i = 0u; i < g_reload_cycle_count; ++i) {
    if (SvAsciiEqualsIgnoreCase(g_reload_cycles[i].basename, g_reload_cycles[i].len, basename,
                                eff_len)) {
      return g_reload_cycles[i].unload_count;
    }
  }
  return 0u;
}

static void IncrementReloadCycleCountLocked(_In_reads_(len) const char* basename, _In_ size_t len) {
  if (basename == NULL || len == 0u) {
    return;
  }
  const size_t eff_len = (len <= kSvReloadBasenameMaxLen) ? len : kSvReloadBasenameMaxLen;
  for (uint32_t i = 0u; i < g_reload_cycle_count; ++i) {
    if (SvAsciiEqualsIgnoreCase(g_reload_cycles[i].basename, g_reload_cycles[i].len, basename,
                                eff_len)) {
      if (g_reload_cycles[i].unload_count < 0xFFFFu) {
        ++g_reload_cycles[i].unload_count;
      }
      return;
    }
  }
  if (g_reload_cycle_count < kSvMaxReloadCycleEntries) {
    SvReloadCycleEntry* entry = &g_reload_cycles[g_reload_cycle_count++];
    memcpy(entry->basename, basename, eff_len);
    entry->len = (uint16_t)eff_len;
    entry->unload_count = 1u;
  }
}

static size_t ReadNotificationBasenameAscii(_In_opt_ PCUNICODE_STRING base_name_us,
                                            _Out_writes_to_(out_cap, return) char* out_ascii,
                                            _In_ size_t out_cap) {
  if (base_name_us == NULL || out_ascii == NULL || out_cap == 0u) {
    return 0u;
  }
  uint16_t wide_base[64] = {0};
  size_t wide_chars = 0u;
  if (!SvSafeReadUnicodeString(base_name_us, wide_base, 64u, &wide_chars, NULL) ||
      wide_chars == 0u) {
    return 0u;
  }
  return SvUtf16ToUtf8(wide_base, wide_chars, out_ascii, out_cap, NULL);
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

  if (nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) {
    return true;  // Valid PE image with no export data directory entry.
  }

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
  const uint64_t ord_off =
      (uint64_t)exp->addr_of_ordinals + ((uint64_t)name_idx * (uint64_t)sizeof(uint16_t));
  if (ord_off + (uint64_t)sizeof(uint16_t) > (uint64_t)exp->size_of_image ||
      !SvSafeCopyBytes(&ordinal, base + (uintptr_t)ord_off, sizeof(ordinal))) {
    return NULL;
  }
  if ((uint32_t)ordinal >= exp->num_functions) {
    return NULL;
  }

  uint32_t func_rva = 0u;
  const uint64_t fn_off =
      (uint64_t)exp->addr_of_functions + ((uint64_t)ordinal * (uint64_t)sizeof(uint32_t));
  if (fn_off + (uint64_t)sizeof(uint32_t) > (uint64_t)exp->size_of_image ||
      !SvSafeReadU32(base + (uintptr_t)fn_off, &func_rva)) {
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
    const uint64_t rva_off =
        (uint64_t)exp->addr_of_names + ((uint64_t)mid * (uint64_t)sizeof(uint32_t));
    uint32_t name_rva = 0u;
    if (rva_off + (uint64_t)sizeof(uint32_t) > (uint64_t)exp->size_of_image ||
        !SvSafeReadU32(base + (uintptr_t)rva_off, &name_rva) || name_rva >= exp->size_of_image) {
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
    {kSvModClrJit, "mscorjit.dll", 12u},
    {kSvModClrJit, "compatjit.dll", 13u},
    {kSvModMscoree, "mscoree.dll", 11u},
    {kSvModCoreClr, "coreclr.dll", 11u},
    {kSvModHostFxr, "hostfxr.dll", 11u},
    {kSvModOle32, "ole32.dll", 9u},
    {kSvModCombase, "combase.dll", 11u},
    {kSvModDbghelp, "dbghelp.dll", 11u},
    {kSvModDbghelp, "dbgcore.dll", 11u},
    {kSvModNetApi32, "netapi32.dll", 12u},
    {kSvModMpr, "mpr.dll", 7u},
    {kSvModOpenSsl, "ssleay32.dll", 12u},
    {kSvModOpenSsl, "libeay32.dll", 12u},
    {kSvModNss, "nss3.dll", 8u},
    {kSvModNss, "ssl3.dll", 8u},
    {kSvModNss, "nspr4.dll", 9u},
    {kSvModRstrtMgr, "rstrtmgr.dll", 12u},
    {kSvModVssApi, "vssapi.dll", 10u},
    {kSvModVaultCli, "vaultcli.dll", 12u},
    {kSvModSspiCli, "sspicli.dll", 11u},
    {kSvModMsQuic, "msquic.dll", 10u},
    {kSvModSetupApi, "setupapi.dll", 12u},
    {kSvModPowrProf, "powrprof.dll", 12u},
    {kSvModDxgi, "dxgi.dll", 8u},
    {kSvModJscript9Legacy, "jscript9legacy.dll", 18u},
    {kSvModJscript9, "jscript9.dll", 12u},
    {kSvModJscript, "jscript.dll", 11u},
    {kSvModVbscript, "vbscript.dll", 12u},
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

__declspec(noinline) static void SnapshotNtdllDataSections(_In_ PVOID ntdll_base,
                                                           _In_ uint32_t image_size) {
  if (ntdll_base == NULL || image_size < 0x1000u) {
    return;
  }

  IMAGE_DOS_HEADER dos = {0};
  if (!SvSafeCopyBytes(&dos, ntdll_base, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
      dos.e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) || dos.e_lfanew > 0x4000) {
    return;
  }

  const uint8_t* base = (const uint8_t*)ntdll_base;
  IMAGE_NT_HEADERS nt = {0};
  if (!SvSafeCopyBytes(&nt, base + dos.e_lfanew, sizeof(nt)) ||
      nt.Signature != IMAGE_NT_SIGNATURE) {
    return;
  }

  const uint32_t first_sec_off = (uint32_t)dos.e_lfanew + (uint32_t)sizeof(DWORD) +
                                 (uint32_t)sizeof(IMAGE_FILE_HEADER) +
                                 (uint32_t)nt.FileHeader.SizeOfOptionalHeader;
  const uint32_t num_sections =
      (nt.FileHeader.NumberOfSections <= 32u) ? (uint32_t)nt.FileHeader.NumberOfSections : 32u;

  uint32_t recorded = 0u;
  for (uint32_t i = 0u; i < num_sections && recorded < kSvMaxNtdllDataSections; ++i) {
    const uint32_t sec_off = first_sec_off + (i * (uint32_t)sizeof(IMAGE_SECTION_HEADER));
    if (sec_off + (uint32_t)sizeof(IMAGE_SECTION_HEADER) > image_size) {
      break;
    }

    IMAGE_SECTION_HEADER sec = {0};
    if (!SvSafeCopyBytes(&sec, base + sec_off, sizeof(sec))) {
      break;
    }

    const bool is_exec = (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0u;
    size_t sec_name_len = 0u;
    while (sec_name_len < IMAGE_SIZEOF_SHORT_NAME && sec.Name[sec_name_len] != 0u) {
      ++sec_name_len;
    }
    // Match ntdll .data and .mrdata explicitly without filtering .mrdata by IMAGE_SCN_MEM_WRITE
    // (.mrdata is read-only on disk and toggled RW transiently by LdrpProtectMrdata).
    const bool is_target_data =
        SvAsciiEqualsIgnoreCase((const char*)sec.Name, sec_name_len, ".data", 5u) ||
        SvAsciiEqualsIgnoreCase((const char*)sec.Name, sec_name_len, ".mrdata", 7u);
    if (is_exec || !is_target_data || sec.VirtualAddress == 0u ||
        sec.VirtualAddress >= image_size) {
      continue;
    }

    uint32_t sec_size =
        (sec.Misc.VirtualSize > sec.SizeOfRawData) ? sec.Misc.VirtualSize : sec.SizeOfRawData;
    if (sec_size == 0u) {
      continue;
    }
    const uint32_t max_avail = image_size - sec.VirtualAddress;
    if (sec_size > max_avail) {
      sec_size = max_avail;
    }

    const uintptr_t start = (uintptr_t)(base + sec.VirtualAddress);
    const uintptr_t end = start + (uintptr_t)sec_size;
    if (end > start) {
      g_ntdll_data_sections[recorded].start = start;
      g_ntdll_data_sections[recorded].end = end;
      ++recorded;
    }
  }

  SvAtomicMemoryBarrier();
  SvAtomicStoreU32(&g_ntdll_data_section_count, recorded);
}

static void RecordCoreModuleIfRelevant(_In_ SvModuleId mod_id, _In_ PVOID module_base,
                                       _In_ const SvPeExportInfo* exp) {
  if (mod_id == kSvModNtdll && g_core_modules[0].base == 0u) {
    g_core_modules[0].base = (uintptr_t)module_base;
    g_core_modules[0].size = exp->size_of_image;
    g_core_modules[0].name = "ntdll.dll";
    g_core_modules[0].name_len = 9u;
    SnapshotNtdllDataSections(module_base, exp->size_of_image);

    // Snapshot initial 8-byte prologues of all 5 ntdll ETW exports for tamper detection.
    static const char* const kEtwExportNames[kSvMaxEtwGuardSlots] = {
        "EtwEventWrite",         "EtwEventWriteFull", "EtwEventWriteEx",
        "EtwEventWriteTransfer", "NtTraceEvent",
    };
    static const char* const kEtwDisplayNames[kSvMaxEtwGuardSlots] = {
        "ntdll!EtwEventWrite",         "ntdll!EtwEventWriteFull", "ntdll!EtwEventWriteEx",
        "ntdll!EtwEventWriteTransfer", "ntdll!NtTraceEvent",
    };

    uint32_t captured = 0u;
    for (uint32_t i = 0u; i < kSvMaxEtwGuardSlots; ++i) {
      PVOID etw_fn = SvPeResolveExport(module_base, exp, kEtwExportNames[i]);
      uint8_t bytes[8] = {0};
      if (etw_fn != NULL && SvSafeCopyBytes(bytes, etw_fn, sizeof(bytes))) {
        g_etw_guard_slots[captured].name = kEtwDisplayNames[i];
        g_etw_guard_slots[captured].addr = etw_fn;
        g_etw_guard_slots[captured].snap_len = 8u;
        // NtTraceEvent is a 32-byte packed syscall stub; EtwEventWrite* bodies span >= 128 bytes.
        g_etw_guard_slots[captured].span_bytes = (i == 4u) ? 32u : 128u;
        memcpy(g_etw_guard_slots[captured].orig_bytes, bytes, sizeof(bytes));
        g_etw_guard_slots[captured].valid = true;
        if (i == 0u) {
          g_etw_event_write_addr = etw_fn;
          memcpy(g_etw_event_write_orig, bytes, sizeof(bytes));
          g_etw_snapshot_valid = true;
        }
        ++captured;
      }
    }
    SvAtomicStoreU32(&g_etw_guard_slot_count, captured);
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
  if (mod_id == kSvModClrJit) {
    SvHooksClrJitStageModuleLocked(module_base, exp);
    return;
  }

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
         mod_id == kSvModCryptsp || mod_id == kSvModSspiCli;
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
      SvCallerInvalidateModule(unloaded_base);
      SvSyscallIcNotifyModuleUnloaded(unloaded_base);
      char unload_basename[kSvReloadBasenameMaxLen] = {0};
      const size_t unload_name_len = ReadNotificationBasenameAscii(
          data->unloaded.base_dll_name, unload_basename, sizeof(unload_basename));
      LockBatches();
      ClearAmsiGuardSlotIfMatch(unloaded_base);
      const bool was_hooked = UnmarkModuleProcessedLocked(unloaded_base);
      if (was_hooked && unload_name_len > 0u) {
        IncrementReloadCycleCountLocked(unload_basename, unload_name_len);
      }
      SvTrampolineMarkModuleUnloaded(unloaded_base);
      SvHooksClrJitNotifyModuleUnloaded(unloaded_base);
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

    char ascii_basename[kSvReloadBasenameMaxLen] = {0};
    size_t ascii_basename_len = 0u;
    if (wide_chars > 0u) {
      ascii_basename_len =
          SvUtf16ToUtf8(wide_base, wide_chars, ascii_basename, sizeof(ascii_basename), NULL);
    } else if (exp.dll_name_len > 0u) {
      ascii_basename_len =
          (exp.dll_name_len <= sizeof(ascii_basename)) ? exp.dll_name_len : sizeof(ascii_basename);
      memcpy(ascii_basename, exp.dll_name, ascii_basename_len);
    }

    if (ascii_basename_len > 0u) {
      SvSyscallIcNotifyModuleLoaded(dll_base, exp.size_of_image, ascii_basename,
                                    ascii_basename_len);
    }

    const SvModuleId mod_id = IdentifyModule(dll_base, wide_base, wide_chars, &exp);
    if (mod_id != kSvModUnknown) {
      LockBatches();
      const bool reload_capped = (ascii_basename_len > 0u &&
                                  GetReloadCycleCountLocked(ascii_basename, ascii_basename_len) >=
                                      kSvMaxReloadCyclesPerBasename);
      if (!reload_capped && !IsModuleAlreadyProcessedLocked(dll_base)) {
        MarkModuleProcessedLocked(dll_base);
        RecordCoreModuleIfRelevant(mod_id, dll_base, &exp);
        // Newly loaded DLLs inside LdrRegisterDllNotification have zero threads executing in
        // them yet; scope off the Late-Attach single-instruction patch restriction while staging.
        const bool was_late_attach = SvTrampolineGetLateAttachMode();
        if (was_late_attach) {
          SvTrampolineSetLateAttachMode(false);
        }
        SvTrampolineBeginBatch();
        StageSpecsForModuleLocked(mod_id, dll_base, &exp, NULL, NULL);
        (void)SvTrampolineCommitBatch();
        if (was_late_attach) {
          SvTrampolineSetLateAttachMode(true);
        }
        if (mod_id == kSvModAmsi) {
          SnapshotAmsiGuardSlotByBase(dll_base);
        }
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
  g_self_module_size = 0u;
  if (module_base != NULL) {
    SvPeExportInfo self_exp = {0};
    if (SvPeGetExportInfo(module_base, &self_exp)) {
      g_self_module_size = self_exp.size_of_image;
      SvCallerSetSelfModule(module_base, self_exp.size_of_image);
      SvSyscallIcSetSelfModule(module_base, self_exp.size_of_image);
    }
  }
}

_Use_decl_annotations_ PVOID SvModuleHooksGetSelfModule(void) {
  return g_self_module_base;
}

_Use_decl_annotations_ void SvModuleHooksGetSelfRange(uintptr_t* start, uintptr_t* end) {
  *start = 0u;
  *end = 0u;
  if (g_self_module_base == NULL || g_self_module_size == 0u) {
    return;
  }
  const uintptr_t base = (uintptr_t)g_self_module_base;
  const uintptr_t limit = base + (uintptr_t)g_self_module_size;
  if (limit > base) {
    *start = base;
    *end = limit;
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
  PVOID amsi_base = NULL;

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
        } else if (mod_id == kSvModAmsi && amsi_base == NULL) {
          amsi_base = dll_base;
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
  if (amsi_base != NULL) {
    SnapshotAmsiGuardSlotByBase(amsi_base);
  }
  SvTrampolineMarkInitialPhaseComplete();

  // Attempt Go .gopclntab TLS/HTTP/Exec/Syscall hooking on the main EXE (no-op on non-Go/x86)
  // while holding the batch lock so SvModuleInstallSingleDynamicHook cannot interleave g_in_batch.
  (void)SvGoHooksTryInstallMainExe();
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

  // Strictly outside Loader Lock and g_batch_lock: for Late-Attach (or pre-loaded JIT DLLs),
  // probe already-initialized clrjit/mscorjit/compatjit singletons via getJit() so
  // ICorJitCompiler::compileMethod is hooked even when CLR initialized before attachment.
  if (NT_SUCCESS(st)) {
    SvHooksClrJitAttachExistingSlots();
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

_Use_decl_annotations_ NTSTATUS SvModuleInstallSingleDynamicHookGuarded(
    const char* name, void* module_base, void* target_addr, void* detour_addr,
    void** out_trampoline, volatile const uint32_t* guard_gen, uint32_t expected_gen) {
  if (out_trampoline == NULL) {
    return STATUS_INVALID_PARAMETER;
  }
  *out_trampoline = NULL;

  uint32_t slot = 0u;
  const bool entered = SvReentrancyEnter(&slot);

  LockBatches();
  if (guard_gen != NULL && SvAtomicLoadU32(guard_gen) != expected_gen) {
    UnlockBatches();
    if (entered) {
      SvReentrancyLeave(slot);
    }
    return STATUS_UNSUCCESSFUL;
  }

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

_Use_decl_annotations_ NTSTATUS SvModuleInstallSingleDynamicHook(const char* name,
                                                                 void* module_base,
                                                                 void* target_addr,
                                                                 void* detour_addr,
                                                                 void** out_trampoline) {
  return SvModuleInstallSingleDynamicHookGuarded(name, module_base, target_addr, detour_addr,
                                                 out_trampoline, NULL, 0u);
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

_Use_decl_annotations_ bool SvModuleIsNtdllDataAddress(const void* addr) {
  if (addr == NULL || g_core_modules[0].base == 0u || g_core_modules[0].size == 0u) {
    return false;
  }
  const uintptr_t va = (uintptr_t)addr;
  if (va < g_core_modules[0].base || (va - g_core_modules[0].base) >= g_core_modules[0].size) {
    return false;
  }

  uint32_t count = SvAtomicLoadU32(&g_ntdll_data_section_count);
  if (count > kSvMaxNtdllDataSections) {
    count = kSvMaxNtdllDataSections;
  }
  for (uint32_t i = 0u; i < count; ++i) {
    if (va >= g_ntdll_data_sections[i].start && va < g_ntdll_data_sections[i].end) {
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

_Use_decl_annotations_ void SvModuleGetEtwGuardSlots(const SvIntegrityGuardSlot** out_slots,
                                                     uint32_t* out_count) {
  *out_slots = g_etw_guard_slots;
  uint32_t count = SvAtomicLoadU32(&g_etw_guard_slot_count);
  if (count > kSvMaxEtwGuardSlots) {
    count = kSvMaxEtwGuardSlots;
  }
  *out_count = count;
}

_Use_decl_annotations_ bool SvModuleGetAmsiGuardSnapshot(SvAmsiGuardSnapshot* out_snapshot) {
  memset(out_snapshot, 0, sizeof(*out_snapshot));
  LockAmsiGuard();
  const bool valid = (g_amsi_module_base != NULL && g_amsi_module_size >= 0x1000u);
  if (valid) {
    out_snapshot->generation = g_amsi_guard_generation;
    out_snapshot->slot_count = g_amsi_guard_slot_count;
    const uintptr_t base = (uintptr_t)g_amsi_module_base;
    const uintptr_t end = base + (uintptr_t)g_amsi_module_size;
    if (end > base) {
      out_snapshot->amsi_base = base;
      out_snapshot->amsi_end = end;
    }
    for (uint32_t i = 0u; i < g_amsi_guard_slot_count && i < kSvMaxAmsiGuardSlots; ++i) {
      out_snapshot->slots[i] = g_amsi_guard_slots[i];
    }
  }
  UnlockAmsiGuard();
  return valid;
}

_Use_decl_annotations_ bool SvModuleGetAmsiImageRange(uintptr_t* start, uintptr_t* end) {
  *start = 0u;
  *end = 0u;
  LockAmsiGuard();
  const PVOID base_ptr = g_amsi_module_base;
  const size_t img_size = g_amsi_module_size;
  UnlockAmsiGuard();
  if (base_ptr == NULL || img_size < 0x1000u) {
    return false;
  }
  const uintptr_t base = (uintptr_t)base_ptr;
  const uintptr_t limit = base + (uintptr_t)img_size;
  if (limit <= base) {
    return false;
  }
  *start = base;
  *end = limit;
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

static bool TryAcquireIntegrityWindow(_Inout_ volatile uint64_t* stamp_ptr,
                                      _In_ uint64_t min_interval_ticks,
                                      _Out_opt_ uint64_t* out_now) {
  if (out_now != NULL) {
    *out_now = 0ULL;
  }
  LARGE_INTEGER now_li = {0};
  (void)NtQuerySystemTime(&now_li);
  const uint64_t now = (uint64_t)now_li.QuadPart;
  if (now == 0ULL) {
    return false;
  }

  for (uint32_t attempt = 0u; attempt < 4u; ++attempt) {
    const uint64_t prev = SvAtomicLoadU64(stamp_ptr);
    if (prev != 0ULL) {
      const uint64_t delta = (now >= prev) ? (now - prev) : (prev - now);
      if (delta < min_interval_ticks) {
        return false;
      }
    }
    if (SvAtomicCompareExchangeU64(stamp_ptr, now, prev) == prev) {
      if (out_now != NULL) {
        *out_now = now;
      }
      return true;
    }
  }
  return false;
}

static void MaybeVerifyIntegrityRoutine(_In_ const SvCallerInfo* caller) {
  if (caller == NULL || !SvRingIsActive()) {
    return;
  }
  if (TryAcquireIntegrityWindow(&g_last_integrity_check_ticks, kSvRoutineIntegrityIntervalTicks,
                                NULL)) {
    SvVerifyHookIntegrity(caller, false);
  }
}

_Use_decl_annotations_ void SvHookTriggerIntegrityCheck(const SvCallerInfo* caller) {
  if (caller == NULL || !SvRingIsActive()) {
    return;
  }
  if (TryAcquireIntegrityWindow(&g_last_integrity_check_ticks, kSvForcedIntegrityCooldownTicks,
                                NULL)) {
    SvVerifyHookIntegrity(caller, false);
  }
}

_Use_decl_annotations_ void SvHookTriggerIntegrityCheckSysRelock(const SvCallerInfo* caller) {
  if (caller == NULL || !SvRingIsActive()) {
    return;
  }
  uint64_t now = 0ULL;
  if (TryAcquireIntegrityWindow(&g_last_sys_relock_check_ticks, kSvForcedIntegrityCooldownTicks,
                                &now)) {
    if (now != 0ULL) {
      SvAtomicStoreU64(&g_last_integrity_check_ticks, now);
    }
    SvVerifyHookIntegrity(caller, false);
  }
}

bool SvHookIsExitIntegrityChecked(void) {
  return SvAtomicLoadU32(&g_exit_integrity_checked) != 0u;
}

_Use_decl_annotations_ void SvHookTriggerIntegrityCheckBeforeExit(const SvCallerInfo* caller) {
  if (caller == NULL || !SvRingIsActive()) {
    return;
  }
  // Strictly one-shot pre-exit integrity sweep: once NtTerminateProcess(NULL) kills peer threads
  // (which may hold spinlocks such as g_caller_cache_write_lock or g_amsi_guard_lock), the
  // subsequent NtTerminateProcess((HANDLE)-1) must never re-enter SvVerifyHookIntegrity even if
  // LdrShutdownProcess exceeded kSvForcedIntegrityCooldownTicks.
  if (SvAtomicCompareExchangeU32(&g_exit_integrity_checked, 1u, 0u) == 0u) {
    LARGE_INTEGER now_li = {0};
    (void)NtQuerySystemTime(&now_li);
    if (now_li.QuadPart > 0) {
      SvAtomicStoreU64(&g_last_integrity_check_ticks, (uint64_t)now_li.QuadPart);
    }
    SvVerifyHookIntegrity(caller, false);
  }
}

_Use_decl_annotations_ void SvHookPublishWithCaller(SvApiId api_id, SvApiCategory category,
                                                    uint16_t event_flags, int32_t ntstatus_or_ret,
                                                    const SvCallerInfo* caller, uint64_t aux_value,
                                                    const void* arg1, uint16_t arg1_len,
                                                    const void* arg2, uint16_t arg2_len,
                                                    const void* detail, uint16_t detail_len) {
  SvDupMergeFlushExpired();
  const void* eff_detail = detail;
  uint16_t eff_detail_len = detail_len;
  if (eff_detail == NULL && caller->module_len > 0u) {
    eff_detail = caller->caller_module;
    eff_detail_len = caller->module_len;
  }

  (void)SvRingPublishEvent(api_id, category, event_flags, ntstatus_or_ret, caller->trust_tier,
                           caller->caller_rva, aux_value, arg1, arg1_len, arg2, arg2_len,
                           eff_detail, eff_detail_len);

  MaybeVerifyIntegrityRoutine(caller);
}

_Use_decl_annotations_ void SvHookPublishTlvWithCaller(
    SvApiId api_id, SvApiCategory category, uint16_t event_flags, int32_t ntstatus_or_ret,
    const SvCallerInfo* caller, uint64_t aux_value, const SvTlvBuilder* tlv) {
  SvDupMergeFlushExpired();
  const void* eff_detail = (caller->module_len > 0u) ? caller->caller_module : NULL;
  const uint16_t eff_detail_len = (caller->module_len > 0u) ? caller->module_len : 0u;
  const uint16_t combined_flags = (uint16_t)(event_flags | tlv->flags | kSvEventFlagTlvPayload);

  (void)SvRingPublishApiEventTlv(api_id, category, combined_flags, ntstatus_or_ret,
                                 caller->trust_tier, caller->caller_rva, aux_value, tlv->buf,
                                 tlv->len, eff_detail, eff_detail_len);

  MaybeVerifyIntegrityRoutine(caller);
}
