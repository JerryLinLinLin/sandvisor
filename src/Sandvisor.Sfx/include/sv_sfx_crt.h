#ifndef SANDVISOR_SFX_INCLUDE_SV_SFX_CRT_H_
#define SANDVISOR_SFX_INCLUDE_SV_SFX_CRT_H_

#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>

// Implemented by the executable entry translation unit (sv_sfx_main.c or sv_sfx_test_main.c).
// Called by SvSfxEntry after the /GS security cookie has been initialized.
uint32_t SvSfxMain(void);

// Zero-CRT process entry point (/ENTRY:SvSfxEntry).
__declspec(noreturn) void WINAPI SvSfxEntry(void);

#endif  // SANDVISOR_SFX_INCLUDE_SV_SFX_CRT_H_
