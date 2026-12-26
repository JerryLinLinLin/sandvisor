#ifndef SANDVISOR_HOOK_SRC_SV_HOOKS_GO_H_
#define SANDVISOR_HOOK_SRC_SV_HOOKS_GO_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Inspects the current process's main executable PE image for a Go 1.18-1.25+
// .gopclntab table and installs CET/CFG/W^X-safe inline hooks on high-leverage
// Go runtime symbols (crypto/tls, net/http, os/exec, net, syscall).
//
// Thread safety & Loader Lock:
// - Must be called once from SvHooksInstallAll / SvHookInit outside LdrpLoaderLock.
// - Guarded internally by an atomic once-flag and SvReentrancyEnter.
// - On x86 (_M_IX86), compiles cleanly as a passive no-op returning 0.
// - Returns the number of Go runtime hooks successfully installed.
uint32_t SvGoHooksTryInstallMainExe(void);

#ifdef __cplusplus
}
#endif

#endif  // SANDVISOR_HOOK_SRC_SV_HOOKS_GO_H_
