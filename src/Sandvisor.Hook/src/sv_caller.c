#include "sv_caller.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>
#include <winternl.h>

#include "../include/sv_hook_abi.h"
#include "sv_crt_runtime.h"
#include "sv_ntapi.h"

static uintptr_t g_self_base = 0u;
static size_t g_self_size = 0u;

_Use_decl_annotations_ void SvCallerSetSelfModule(const void* module_base, size_t image_size) {
  g_self_base = (uintptr_t)module_base;
  g_self_size = image_size;
}

static bool IsSelfAddress(_In_opt_ const void* addr) {
  if (addr == NULL || g_self_base == 0u || g_self_size == 0u) {
    return false;
  }
  const uintptr_t va = (uintptr_t)addr;
  return va >= g_self_base && (va - g_self_base) < g_self_size;
}

static bool IsExecutableProtection(_In_ DWORD protect) {
  const DWORD base = protect & 0xFFu;
  return base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ || base == PAGE_EXECUTE_READWRITE ||
         base == PAGE_EXECUTE_WRITECOPY;
}

static bool IsForwardingThunkBasename(_In_reads_(len) const char* base, _In_ size_t len) {
  // Never stack-walk when the immediate caller is ntdll.dll: ntdll internal paths
  // (e.g. LdrpProtectMrdata / LdrpInsertModuleToInvertedFunctionTable) hold non-reentrant
  // SRWLocks that RtlCaptureStackBackTrace -> RtlLookupFunctionEntry would self-deadlock on.
  return SvAsciiEqualsIgnoreCase(base, len, "kernelbase.dll", 14u) ||
         SvAsciiEqualsIgnoreCase(base, len, "kernel32.dll", 12u) ||
         SvAsciiEqualsIgnoreCase(base, len, "win32u.dll", 10u) ||
         SvAsciiEqualsIgnoreCase(base, len, "advapi32.dll", 12u) ||
         SvAsciiEqualsIgnoreCase(base, len, "sechost.dll", 11u) ||
         SvAsciiEqualsIgnoreCase(base, len, "ucrtbase.dll", 12u) ||
         SvAsciiEqualsIgnoreCase(base, len, "msvcrt.dll", 10u);
}

static bool IsKnownUiFrameworkBasename(_In_reads_(len) const char* base, _In_ size_t len) {
  return SvAsciiEqualsIgnoreCase(base, len, "PresentationCore.dll", 20u) ||
         SvAsciiStartsWithIgnoreCase(base, len, "wpfgfx", 6u) ||
         SvAsciiEqualsIgnoreCase(base, len, "chrome.dll", 10u) ||
         SvAsciiEqualsIgnoreCase(base, len, "msedge.dll", 10u) ||
         SvAsciiStartsWithIgnoreCase(base, len, "Qt5", 3u) ||
         SvAsciiStartsWithIgnoreCase(base, len, "Qt6", 3u);
}

static bool IsWindowsSystemDirectoryPath(_In_reads_(chars) const uint16_t* path,
                                         _In_ size_t chars) {
  return SvWideContainsAsciiIgnoreCase(path, chars, "\\Windows\\System32\\", 18u) ||
         SvWideContainsAsciiIgnoreCase(path, chars, "\\Windows\\SysWOW64\\", 18u) ||
         SvWideContainsAsciiIgnoreCase(path, chars, "\\Windows\\WinSxS\\", 16u);
}

static void ExtractWideBasenameToUtf8(_In_reads_(chars) const uint16_t* path, _In_ size_t chars,
                                      _Out_ SvCallerInfo* out_info) {
  size_t last_sep = 0u;
  bool found_sep = false;
  for (size_t i = 0u; i < chars; ++i) {
    if (path[i] == L'\\' || path[i] == L'/') {
      last_sep = i;
      found_sep = true;
    }
  }

  const uint16_t* start = found_sep ? (path + last_sep + 1u) : path;
  const size_t base_chars = found_sep ? (chars - last_sep - 1u) : chars;
  const size_t written =
      SvUtf16ToUtf8(start, base_chars, out_info->caller_module, kSvCallerModuleMaxLen, NULL);
  out_info->module_len = (uint16_t)written;
}

static bool ClassifySingleAddress(_In_opt_ const void* addr, _Out_ SvCallerInfo* out_info,
                                  _Out_ bool* out_is_thunk) {
  memset(out_info, 0, sizeof(*out_info));
  out_info->trust_tier = (uint32_t)kSvCallerTrustApp;
  *out_is_thunk = false;

  if (addr == NULL || IsSelfAddress(addr)) {
    *out_is_thunk = true;
    return false;
  }

  MEMORY_BASIC_INFORMATION mbi = {0};
  SIZE_T ret_len = 0u;
  NTSTATUS status = NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, (PVOID)addr,
                                         kSvMemoryBasicInformation, &mbi, sizeof(mbi), &ret_len);
  if (!NT_SUCCESS(status)) {
    return false;
  }

  if ((mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED) && IsExecutableProtection(mbi.Protect)) {
    out_info->trust_tier = (uint32_t)kSvCallerTrustUnbackedExec;
    out_info->caller_rva = 0u;
    memcpy(out_info->caller_module, "<unbacked>", 10u);
    out_info->module_len = 10u;
    return true;
  }

  if (mbi.Type == MEM_IMAGE && mbi.AllocationBase != NULL) {
    const uintptr_t delta = (uintptr_t)addr - (uintptr_t)mbi.AllocationBase;
    out_info->caller_rva = (delta <= 0xFFFFFFFFu) ? (uint32_t)delta : 0u;

    // Query mapped section filename (fits comfortably under 600 bytes on stack).
    struct {
      UNICODE_STRING name;
      uint16_t chars[260];
    } mapped_name = {0};

    status =
        NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, (PVOID)addr, kSvMemoryMappedFilenameInformation,
                             &mapped_name, sizeof(mapped_name), &ret_len);
    if (NT_SUCCESS(status) && mapped_name.name.Buffer != NULL && mapped_name.name.Length > 0u) {
      const size_t char_count = (size_t)(mapped_name.name.Length / sizeof(uint16_t));
      const uint16_t* wide_buf = (const uint16_t*)mapped_name.name.Buffer;
      ExtractWideBasenameToUtf8(wide_buf, char_count, out_info);

      if (IsForwardingThunkBasename(out_info->caller_module, out_info->module_len)) {
        *out_is_thunk = true;
      }

      if (IsWindowsSystemDirectoryPath(wide_buf, char_count) ||
          IsKnownUiFrameworkBasename(out_info->caller_module, out_info->module_len)) {
        out_info->trust_tier = (uint32_t)kSvCallerTrustSystemUi;
      } else {
        out_info->trust_tier = (uint32_t)kSvCallerTrustApp;
      }
      return true;
    }
  }

  return false;
}

static LONG CallerStackWalkFilter(_In_ DWORD code) {
  if (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_IN_PAGE_ERROR ||
      code == EXCEPTION_DATATYPE_MISALIGNMENT) {
    return EXCEPTION_EXECUTE_HANDLER;
  }
  return EXCEPTION_CONTINUE_SEARCH;
}

static USHORT SafeCaptureBackTrace(_Out_writes_(cap) PVOID* frames, _In_ ULONG cap) {
  USHORT count = 0u;
  __try {
    count = RtlCaptureStackBackTrace(1u, cap, frames, NULL);
  } __except (CallerStackWalkFilter(GetExceptionCode())) {
    count = 0u;
  }
  return count;
}

_Use_decl_annotations_ void SvClassifyCallerAddressNoWalk(const void* return_address,
                                                          SvCallerInfo* out_info) {
  if (out_info == NULL) {
    return;
  }
  bool is_thunk = false;
  (void)ClassifySingleAddress(return_address, out_info, &is_thunk);
}

_Use_decl_annotations_ void SvClassifyCallerAddress(const void* return_address,
                                                    SvCallerInfo* out_info) {
  if (out_info == NULL) {
    return;
  }

  bool is_thunk = false;
  SvCallerInfo primary = {0};
  const bool primary_ok = ClassifySingleAddress(return_address, &primary, &is_thunk);

  if (primary_ok && !is_thunk) {
    *out_info = primary;
    return;
  }

  // Return address landed inside a forwarding OS DLL (ntdll/kernelbase/kernel32) or self.
  // Walk a tiny bounded stack slice to attribute the true caller cleanly.
  PVOID frames[8] = {0};
  const USHORT captured = SafeCaptureBackTrace(frames, 8u);
  for (USHORT i = 0u; i < captured; ++i) {
    if (frames[i] == NULL || IsSelfAddress(frames[i])) {
      continue;
    }
    SvCallerInfo cand = {0};
    bool cand_thunk = false;
    if (ClassifySingleAddress(frames[i], &cand, &cand_thunk)) {
      if (!cand_thunk) {
        *out_info = cand;
        return;
      }
    }
  }

  *out_info = primary;
}
