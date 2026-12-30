#include "sv_sfx_crt.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sv_sfx_core.h"

// Production SFX entry point: strictly extracts embedded SVLZ/SVPK payload into an
// Admin+SYSTEM-only randomized subdirectory under %WINDIR%\Temp and runs Sandvisor-Setup.exe.
// Zero environment overrides or weakening paths are compiled into production builds.
uint32_t SvSfxMain(void) {
  return SvSfxRunFromResource(L"Sandvisor-Setup.exe", NULL, true, true);
}
