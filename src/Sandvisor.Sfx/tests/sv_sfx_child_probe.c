#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <windows.h>

// Test-only child probe executable packed as "Sandvisor-Setup.exe" inside sv_sfx_test_exec.exe.
// Reports received arguments, CWD, and adjacent payload file presence to stdout/stderr, and exits
// with the requested exit code so sv_sfx_tests.exe can verify end-to-end SFX process orchestration.
int wmain(int argc, wchar_t* argv[]) {
  int exit_code = 0;
  for (int i = 1; i < argc; ++i) {
    if (wcscmp(argv[i], L"--probe-exit") == 0 && i + 1 < argc) {
      exit_code = (int)wcstol(argv[++i], NULL, 10);
    }
  }

  wchar_t cwd[MAX_PATH];
  const DWORD cwd_len = GetCurrentDirectoryW(MAX_PATH, cwd);
  printf("PROBE_CWD=%ls\n", (cwd_len > 0u && cwd_len < MAX_PATH) ? cwd : L"<err>");
  printf("PROBE_ARGC=%d\n", argc);
  for (int i = 1; i < argc; ++i) {
    printf("PROBE_ARG[%d]=%ls\n", i, argv[i]);
  }

  // Verify sibling extracted payload file exists beside this executable.
  wchar_t exe_path[MAX_PATH];
  const DWORD exe_len = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
  bool sibling_ok = false;
  if (exe_len > 0u && exe_len < MAX_PATH) {
    wchar_t* slash = wcsrchr(exe_path, L'\\');
    if (slash != NULL) {
      *(slash + 1) = L'\0';
      wchar_t sibling[MAX_PATH];
      if (swprintf_s(sibling, MAX_PATH, L"%lsnested\\hello.txt", exe_path) > 0) {
        const DWORD attrs = GetFileAttributesW(sibling);
        sibling_ok = (attrs != INVALID_FILE_ATTRIBUTES) && ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0u);
      }
    }
  }
  printf("PROBE_SIBLING=%d\n", sibling_ok ? 1 : 0);
  fflush(stdout);

  fprintf(stderr, "PROBE_STDERR_OK=%d\n", exit_code);
  fflush(stderr);
  return exit_code;
}
