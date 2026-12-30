#include "sv_sfx_crt.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include "sv_sfx_core.h"

// Test-only asInvoker SFX entry point (built strictly under -BuildTests, never shipped).
// Reads SV_SFX_TEST_TEMP_ROOT to extract into an isolated test directory without elevation.
uint32_t SvSfxMain(void) {
  wchar_t temp_root[MAX_PATH];
  const DWORD n = GetEnvironmentVariableW(L"SV_SFX_TEST_TEMP_ROOT", temp_root, MAX_PATH);
  if (n == 0u || n >= MAX_PATH) {
    return 99u;
  }
  return SvSfxRunFromResource(L"Sandvisor-Setup.exe", temp_root, false, false);
}
