// Sandvisor.Hook Phase 3 & Phase 4 dual-architecture (x64 & x86 WoW64) verification target.
// Exercises every telemetry category without mutating host registry or ProgramData:
//   1. Multi-threaded MPSC ring wrap-around stress (8 worker threads).
//   2. Read-only Registry probe (RegOpenKeyExW on HKCU\Environment).
//   3. Bad-pointer / PAGE_NOACCESS / boundary-straddling SEH recovery + \\.\VBoxGuest probe.
//   4. Private RW -> RX memory protection transition with MZ test header (payload extraction).
//   5. Live Windows CNG (bcrypt.dll) dynamic load: BCryptHashData + BCryptGenerateSymmetricKey +
//      BCryptEncrypt.
//   6. Live dynamic LoadLibraryW + FreeLibrary of sv_test_openssl_{x64,x86}.dll (OpenSSL hooks).
//   7. Live dynamic LoadLibraryW + FreeLibrary of sv_test_nss_{x64,x86}.dll (NSS/NSPR hooks).
//   8. Tier B anti-RDP / anti-VM / anti-debug probes (GetSystemMetrics, GetSystemFirmwareTable,
//      IsDebuggerPresent, GetEnvironmentVariableW("SESSIONNAME")).
//   9. KnownDlls section query (NtOpenSection on \KnownDlls\ntdll.dll -> unhook detection).
//  10. Recursive grandchild CreateProcessW launch (--grandchild) verifying B2 handoff safety.

#include <stdbool.h>
#include <stdint.h>

#include <windows.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winternl.h>

#include "../include/sv_hook_abi.h"

typedef NTSTATUS(NTAPI* TargetSvHookInitFn)(SvBootstrapBlock* block);

typedef NTSTATUS(NTAPI* TargetNtCreateFileFn)(PHANDLE file_handle, ACCESS_MASK desired_access,
                                              POBJECT_ATTRIBUTES object_attributes,
                                              PIO_STATUS_BLOCK io_status_block,
                                              PLARGE_INTEGER allocation_size, ULONG file_attributes,
                                              ULONG share_access, ULONG create_disposition,
                                              ULONG create_options, PVOID ea_buffer,
                                              ULONG ea_length);

typedef NTSTATUS(NTAPI* TargetNtOpenSectionFn)(PHANDLE section_handle, ACCESS_MASK desired_access,
                                               POBJECT_ATTRIBUTES object_attributes);

typedef NTSTATUS(NTAPI* TargetNtCloseFn)(HANDLE handle);

typedef NTSTATUS(NTAPI* TargetNtUnmapViewOfSectionFn)(HANDLE process_handle, PVOID base_address);

typedef NTSTATUS(NTAPI* TargetNtUnmapViewOfSectionExFn)(HANDLE process_handle, PVOID base_address,
                                                        ULONG flags);

typedef NTSTATUS(NTAPI* TargetNtQuerySystemInformationFn)(ULONG info_class, PVOID info,
                                                          ULONG length, PULONG ret_len);

typedef struct TargetSystemFirmwareTableInfo {
  ULONG provider_signature;
  ULONG action;
  ULONG table_id;
  ULONG table_buffer_length;
  uint8_t table_buffer[4];
} TargetSystemFirmwareTableInfo;

typedef int(WINAPI* TargetGetSystemMetricsFn)(int index);
typedef NTSTATUS(NTAPI* TargetNtUnloadDriverFn)(PUNICODE_STRING driver_service_name);
typedef BOOL(WINAPI* TargetCreateProcessWithTokenWFn)(
    HANDLE token, DWORD logon_flags, LPCWSTR app_name, LPWSTR cmd_line, DWORD creation_flags,
    LPVOID env, LPCWSTR current_dir, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi);
typedef HRESULT(WINAPI* TargetUrlDownloadToFileAFn)(PVOID caller, LPCSTR url, LPCSTR file_name,
                                                    DWORD reserved, PVOID callback);
typedef PVOID(WINAPI* TargetInternetOpenAFn)(LPCSTR agent, DWORD access_type, LPCSTR proxy,
                                             LPCSTR proxy_bypass, DWORD flags);
typedef PVOID(WINAPI* TargetInternetConnectAFn)(PVOID h_internet, LPCSTR server_name,
                                                WORD server_port, LPCSTR username, LPCSTR password,
                                                DWORD service, DWORD flags, DWORD_PTR context);
typedef BOOL(WINAPI* TargetHttpSendRequestAFn)(PVOID h_request, LPCSTR headers, DWORD headers_len,
                                               LPVOID optional, DWORD optional_len);
typedef BOOL(WINAPI* TargetInternetCloseHandleFn)(PVOID h_internet);

// Dynamic bcrypt.dll function pointers (loaded via LoadLibraryW to test dynamic hooking).
typedef NTSTATUS(WINAPI* TargetBCryptOpenAlgFn)(PVOID* ph_alg, LPCWSTR alg_id, LPCWSTR impl,
                                                ULONG flags);
typedef NTSTATUS(WINAPI* TargetBCryptCloseAlgFn)(PVOID h_alg, ULONG flags);
typedef NTSTATUS(WINAPI* TargetBCryptCreateHashFn)(PVOID h_alg, PVOID* ph_hash, PUCHAR obj,
                                                   ULONG cb_obj, PUCHAR secret, ULONG cb_secret,
                                                   ULONG flags);
typedef NTSTATUS(WINAPI* TargetBCryptHashDataFn)(PVOID h_hash, PUCHAR input, ULONG cb_input,
                                                 ULONG flags);
typedef NTSTATUS(WINAPI* TargetBCryptFinishHashFn)(PVOID h_hash, PUCHAR output, ULONG cb_output,
                                                   ULONG flags);
typedef NTSTATUS(WINAPI* TargetBCryptDestroyHashFn)(PVOID h_hash);
typedef NTSTATUS(WINAPI* TargetBCryptGenSymKeyFn)(PVOID h_alg, PVOID* ph_key, PUCHAR obj,
                                                  ULONG cb_obj, PUCHAR secret, ULONG cb_secret,
                                                  ULONG flags);
typedef NTSTATUS(WINAPI* TargetBCryptEncryptFn)(PVOID h_key, PUCHAR input, ULONG cb_input,
                                                VOID* padding, PUCHAR iv, ULONG cb_iv,
                                                PUCHAR output, ULONG cb_output, ULONG* pcb_result,
                                                ULONG flags);
typedef NTSTATUS(WINAPI* TargetBCryptDestroyKeyFn)(PVOID h_key);

// Dynamic OpenSSL / NSS synthetic test DLL function pointers (__cdecl).
typedef long(__cdecl* TestSslSetSniFn)(void* ssl, const char* name);
typedef int(__cdecl* TestSslConnectFn)(void* ssl);
typedef int(__cdecl* TestSslWriteFn)(void* ssl, const void* buf, int num);
typedef int(__cdecl* TestSslReadFn)(void* ssl, void* buf, int num);

typedef void*(__cdecl* TestSslImportFdFn)(void* model, void* fd);
typedef int32_t(__cdecl* TestPrWriteFn)(void* fd, const void* buf, int32_t amount);
typedef int32_t(__cdecl* TestPrReadFn)(void* fd, void* buf, int32_t amount);

typedef struct WorkerContext {
  uint32_t worker_id;
  uint32_t iterations;
  wchar_t temp_dir[MAX_PATH];
} WorkerContext;

static DWORD WINAPI StressWorkerProc(LPVOID param) {
  const WorkerContext* ctx = (const WorkerContext*)param;
  wchar_t path[MAX_PATH] = {0};

  void* page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
  if (page != NULL) {
    ((volatile uint8_t*)page)[0] = (uint8_t)ctx->worker_id;
  }

  for (uint32_t i = 0u; i < ctx->iterations; ++i) {
    (void)swprintf_s(path, MAX_PATH,
                     L"%s\\sv_poc_stress_probe_worker_%02u_iter_%04u_padding_0123456789abcdef.tmp",
                     ctx->temp_dir, ctx->worker_id, i);
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
      CloseHandle(h);
    }

    if (page != NULL && (i & 3u) == 0u) {
      DWORD old_prot = 0u;
      (void)VirtualProtect(page, 4096, PAGE_READONLY, &old_prot);
      (void)VirtualProtect(page, 4096, PAGE_READWRITE, &old_prot);
    }
  }

  if (page != NULL) {
    VirtualFree(page, 0, MEM_RELEASE);
  }
  return 0u;
}

static void ExerciseRegistryReadOnly(void) {
  HKEY hkey = NULL;
  if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Environment", 0u, KEY_READ, &hkey) == ERROR_SUCCESS) {
    RegCloseKey(hkey);
  }
}

static void ExerciseBadPointersAndRootDeviceProbes(void) {
  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  if (ntdll == NULL) {
    return;
  }
  TargetNtCreateFileFn fn_nt_create_file =
      (TargetNtCreateFileFn)(void*)GetProcAddress(ntdll, "NtCreateFile");
  if (fn_nt_create_file == NULL) {
    return;
  }

  HANDLE h = NULL;
  IO_STATUS_BLOCK iosb = {0};

  // 1. Unmapped low address for OBJECT_ATTRIBUTES.
  (void)fn_nt_create_file(&h, FILE_READ_ATTRIBUTES, (POBJECT_ATTRIBUTES)(uintptr_t)0x1234u, &iosb,
                          NULL, 0u, FILE_SHARE_READ, 1u, 0u, NULL, 0u);

  // 2. PAGE_NOACCESS UNICODE_STRING + boundary-straddling UNICODE_STRING.
  void* no_access = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
  if (no_access != NULL) {
    OBJECT_ATTRIBUTES oa = {0};
    oa.Length = sizeof(oa);
    oa.ObjectName = (PUNICODE_STRING)no_access;
    (void)fn_nt_create_file(&h, FILE_READ_ATTRIBUTES, &oa, &iosb, NULL, 0u, FILE_SHARE_READ, 1u, 0u,
                            NULL, 0u);

    void* two_pages = VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
    if (two_pages != NULL) {
      void* first_page = VirtualAlloc(two_pages, 4096, MEM_COMMIT, PAGE_READWRITE);
      if (first_page != NULL) {
        wchar_t* edge_buf = (wchar_t*)((uint8_t*)first_page + 4092);
        edge_buf[0] = L'\\';
        edge_buf[1] = L'?';
        UNICODE_STRING straddle = {0};
        straddle.Length = 32u;
        straddle.MaximumLength = 32u;
        straddle.Buffer = edge_buf;
        oa.ObjectName = &straddle;
        (void)fn_nt_create_file(&h, FILE_READ_ATTRIBUTES, &oa, &iosb, NULL, 0u, FILE_SHARE_READ, 1u,
                                0u, NULL, 0u);
      }
      VirtualFree(two_pages, 0, MEM_RELEASE);
    }
    VirtualFree(no_access, 0, MEM_RELEASE);
  }

  // 3. Root-device probe (\\.\VBoxGuest).
  HANDLE dev = CreateFileW(L"\\\\.\\VBoxGuest", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, 0u, NULL);
  if (dev != INVALID_HANDLE_VALUE) {
    CloseHandle(dev);
  }
}

static void ExercisePrivateRwToRxExtraction(void) {
  uint8_t* region = (uint8_t*)VirtualAlloc(NULL, 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
  if (region == NULL) {
    return;
  }
  // Write a benign test buffer starting with standard DOS magic bytes (never executed).
  memset(region, 0, 4096u);
  region[0] = 'M';
  region[1] = 'Z';
  region[2] = 0x90u;
  region[3] = 0x00u;
  const char marker[] = "SANDVISOR_RW_TO_RX_MEMORY_EXTRACT_TEST";
  memcpy(region + 64, marker, sizeof(marker) - 1u);

  DWORD old_prot = 0u;
  if (VirtualProtect(region, 4096u, PAGE_EXECUTE_READ, &old_prot)) {
    (void)VirtualProtect(region, 4096u, PAGE_READWRITE, &old_prot);
  }
  VirtualFree(region, 0u, MEM_RELEASE);
}

static void ExerciseWindowsCngCrypto(void) {
  HMODULE bcrypt = LoadLibraryW(L"bcrypt.dll");
  if (bcrypt == NULL) {
    return;
  }

  TargetBCryptOpenAlgFn fn_open =
      (TargetBCryptOpenAlgFn)(void*)GetProcAddress(bcrypt, "BCryptOpenAlgorithmProvider");
  TargetBCryptCloseAlgFn fn_close =
      (TargetBCryptCloseAlgFn)(void*)GetProcAddress(bcrypt, "BCryptCloseAlgorithmProvider");
  TargetBCryptCreateHashFn fn_create_hash =
      (TargetBCryptCreateHashFn)(void*)GetProcAddress(bcrypt, "BCryptCreateHash");
  TargetBCryptHashDataFn fn_hash_data =
      (TargetBCryptHashDataFn)(void*)GetProcAddress(bcrypt, "BCryptHashData");
  TargetBCryptFinishHashFn fn_finish_hash =
      (TargetBCryptFinishHashFn)(void*)GetProcAddress(bcrypt, "BCryptFinishHash");
  TargetBCryptDestroyHashFn fn_destroy_hash =
      (TargetBCryptDestroyHashFn)(void*)GetProcAddress(bcrypt, "BCryptDestroyHash");
  TargetBCryptGenSymKeyFn fn_gen_key =
      (TargetBCryptGenSymKeyFn)(void*)GetProcAddress(bcrypt, "BCryptGenerateSymmetricKey");
  TargetBCryptEncryptFn fn_encrypt =
      (TargetBCryptEncryptFn)(void*)GetProcAddress(bcrypt, "BCryptEncrypt");
  TargetBCryptDestroyKeyFn fn_destroy_key =
      (TargetBCryptDestroyKeyFn)(void*)GetProcAddress(bcrypt, "BCryptDestroyKey");

  if (fn_open != NULL && fn_close != NULL && fn_create_hash != NULL && fn_hash_data != NULL &&
      fn_finish_hash != NULL && fn_destroy_hash != NULL) {
    PVOID h_sha = NULL;
    if (fn_open(&h_sha, L"SHA256", NULL, 0u) == 0 && h_sha != NULL) {
      PVOID h_hash = NULL;
      if (fn_create_hash(h_sha, &h_hash, NULL, 0u, NULL, 0u, 0u) == 0 && h_hash != NULL) {
        uint8_t msg[] = "SandvisorCngHashVerificationData";
        (void)fn_hash_data(h_hash, msg, (ULONG)(sizeof(msg) - 1u), 0u);
        uint8_t digest[32] = {0};
        (void)fn_finish_hash(h_hash, digest, sizeof(digest), 0u);
        (void)fn_destroy_hash(h_hash);
      }
      (void)fn_close(h_sha, 0u);
    }
  }

  if (fn_open != NULL && fn_close != NULL && fn_gen_key != NULL && fn_encrypt != NULL &&
      fn_destroy_key != NULL) {
    PVOID h_aes = NULL;
    if (fn_open(&h_aes, L"AES", NULL, 0u) == 0 && h_aes != NULL) {
      uint8_t key_bytes[16] = {0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
                               0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F};
      PVOID h_key = NULL;
      if (fn_gen_key(h_aes, &h_key, NULL, 0u, key_bytes, sizeof(key_bytes), 0u) == 0 &&
          h_key != NULL) {
        uint8_t plain[32] = "SandvisorCngAesTestMessage12345";
        uint8_t cipher[64] = {0};
        ULONG out_len = 0u;
        (void)fn_encrypt(h_key, plain, 32u, NULL, NULL, 0u, cipher, sizeof(cipher), &out_len,
                         0x00000001u /* BCRYPT_BLOCK_PADDING */);
        (void)fn_destroy_key(h_key);
      }
      (void)fn_close(h_aes, 0u);
    }
  }
}

static bool BuildSiblingPath(const wchar_t* filename, wchar_t out_path[MAX_PATH]) {
  wchar_t self_path[MAX_PATH] = {0};
  if (GetModuleFileNameW(NULL, self_path, MAX_PATH) == 0u) {
    return false;
  }
  wchar_t* slash = wcsrchr(self_path, L'\\');
  if (slash == NULL) {
    return false;
  }
  *(slash + 1) = L'\0';
  return swprintf_s(out_path, MAX_PATH, L"%s%s", self_path, filename) > 0;
}

static void ExerciseDynamicOpenSslAndNss(void) {
#if defined(_M_AMD64)
  const wchar_t* openssl_name = L"sv_test_openssl_x64.dll";
  const wchar_t* nss_name = L"sv_test_nss_x64.dll";
#else
  const wchar_t* openssl_name = L"sv_test_openssl_x86.dll";
  const wchar_t* nss_name = L"sv_test_nss_x86.dll";
#endif

  wchar_t dll_path[MAX_PATH] = {0};
  if (BuildSiblingPath(openssl_name, dll_path)) {
    HMODULE mod = LoadLibraryW(dll_path);
    if (mod != NULL) {
      TestSslSetSniFn fn_sni =
          (TestSslSetSniFn)(void*)GetProcAddress(mod, "SSL_set_tlsext_host_name");
      TestSslConnectFn fn_conn = (TestSslConnectFn)(void*)GetProcAddress(mod, "SSL_connect");
      TestSslWriteFn fn_write = (TestSslWriteFn)(void*)GetProcAddress(mod, "SSL_write");
      TestSslReadFn fn_read = (TestSslReadFn)(void*)GetProcAddress(mod, "SSL_read");

      int dummy_ssl = 1;
      if (fn_sni != NULL) {
        (void)fn_sni(&dummy_ssl, "api.sandvisor.test");
      }
      if (fn_conn != NULL) {
        (void)fn_conn(&dummy_ssl);
      }
      if (fn_write != NULL) {
        const char req[] = "GET /health HTTP/1.1\r\nHost: api.sandvisor.test\r\n\r\n";
        (void)fn_write(&dummy_ssl, req, (int)(sizeof(req) - 1u));
      }
      if (fn_read != NULL) {
        char resp[64] = {0};
        (void)fn_read(&dummy_ssl, resp, (int)sizeof(resp));
      }
      FreeLibrary(mod);
    }
  }

  if (BuildSiblingPath(nss_name, dll_path)) {
    HMODULE mod = LoadLibraryW(dll_path);
    if (mod != NULL) {
      TestSslImportFdFn fn_imp = (TestSslImportFdFn)(void*)GetProcAddress(mod, "SSL_ImportFD");
      TestPrWriteFn fn_write = (TestPrWriteFn)(void*)GetProcAddress(mod, "PR_Write");
      TestPrReadFn fn_read = (TestPrReadFn)(void*)GetProcAddress(mod, "PR_Read");

      int dummy_fd = 2;
      void* ssl_fd = (fn_imp != NULL) ? fn_imp(NULL, &dummy_fd) : &dummy_fd;
      if (fn_write != NULL) {
        const char req[] = "NSS_CLIENT_VERIFICATION_FRAME";
        (void)fn_write(ssl_fd, req, (int32_t)(sizeof(req) - 1u));
      }
      if (fn_read != NULL) {
        char resp[64] = {0};
        (void)fn_read(ssl_fd, resp, (int32_t)sizeof(resp));
      }
      FreeLibrary(mod);
    }
  }
}

static void ExerciseAntiEvasionAndKnownDllsProbes(void) {
  // 1. Anti-RDP: user32!GetSystemMetrics(SM_REMOTESESSION) + GetEnvironmentVariableW("SESSIONNAME")
  HMODULE user32 = LoadLibraryW(L"user32.dll");
  if (user32 != NULL) {
    TargetGetSystemMetricsFn fn_gsm =
        (TargetGetSystemMetricsFn)(void*)GetProcAddress(user32, "GetSystemMetrics");
    if (fn_gsm != NULL) {
      volatile int is_remote = fn_gsm(SM_REMOTESESSION);
      (void)is_remote;
    }
  }

  wchar_t env_buf[64] = {0};
  (void)GetEnvironmentVariableW(L"SESSIONNAME", env_buf, 64u);

  // 2. Anti-VM: GetSystemFirmwareTable('RSMB', 0, NULL, 0)
  volatile UINT fw_len = GetSystemFirmwareTable(0x52534D42u, 0u, NULL, 0u);
  (void)fw_len;

  // 3. Anti-Debug: IsDebuggerPresent()
  volatile BOOL dbg = IsDebuggerPresent();
  (void)dbg;

  // 4. Unhook/Remapping probe: NtOpenSection(\KnownDlls\ntdll.dll, SECTION_QUERY)
  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  if (ntdll != NULL) {
    TargetNtOpenSectionFn fn_open_sec =
        (TargetNtOpenSectionFn)(void*)GetProcAddress(ntdll, "NtOpenSection");
    TargetNtCloseFn fn_close = (TargetNtCloseFn)(void*)GetProcAddress(ntdll, "NtClose");
    if (fn_open_sec != NULL && fn_close != NULL) {
#if defined(_M_AMD64)
      const wchar_t* sec_name = L"\\KnownDlls\\ntdll.dll";
#else
      const wchar_t* sec_name = L"\\KnownDlls32\\ntdll.dll";
#endif
      UNICODE_STRING us = {0};
      us.Buffer = (PWSTR)sec_name;
      us.Length = (USHORT)(wcslen(sec_name) * sizeof(wchar_t));
      us.MaximumLength = (USHORT)(us.Length + sizeof(wchar_t));
      OBJECT_ATTRIBUTES oa = {0};
      oa.Length = sizeof(oa);
      oa.Attributes = OBJ_CASE_INSENSITIVE;
      oa.ObjectName = &us;
      HANDLE h_sec = NULL;
      if (fn_open_sec(&h_sec, SECTION_QUERY, &oa) >= 0 && h_sec != NULL) {
        (void)fn_close(h_sec);
      }
    }
  }
}

static int RunGrandchildMode(void) {
  wchar_t temp_dir[MAX_PATH] = {0};
  (void)GetTempPathW(MAX_PATH, temp_dir);

  wchar_t marker_path[MAX_PATH] = {0};
  (void)swprintf_s(marker_path, MAX_PATH, L"%s\\sv_grandchild_probe_marker.tmp", temp_dir);
  HANDLE h = CreateFileW(marker_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                         OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h != INVALID_HANDLE_VALUE) {
    CloseHandle(h);
  }

  void* page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
  if (page != NULL) {
    DWORD old_prot = 0u;
    (void)VirtualProtect(page, 4096, PAGE_READONLY, &old_prot);
    (void)VirtualProtect(page, 4096, PAGE_READWRITE, &old_prot);
    VirtualFree(page, 0, MEM_RELEASE);
  }

  HMODULE user32 = LoadLibraryW(L"user32.dll");
  if (user32 != NULL) {
    TargetGetSystemMetricsFn fn_gsm =
        (TargetGetSystemMetricsFn)(void*)GetProcAddress(user32, "GetSystemMetrics");
    if (fn_gsm != NULL) {
      volatile int is_remote = fn_gsm(SM_REMOTESESSION);
      (void)is_remote;
    }
  }

  printf("[TARGET-GRANDCHILD pid=%lu arch=%u] completed cleanly.\n",
         (unsigned long)GetCurrentProcessId(), (unsigned)(sizeof(void*) * 8u));
  fflush(stdout);
  return 0;
}

// Copies `handle` with the rights `from`, and that copy with the rights `to`, which it lacks.
static bool RaiseHandleRights(HANDLE handle, DWORD from, DWORD to) {
  const HANDLE self = GetCurrentProcess();
  HANDLE weak = NULL;
  HANDLE raised = NULL;
  const bool succeeded = DuplicateHandle(self, handle, self, &weak, from, FALSE, 0u) &&
                         DuplicateHandle(self, weak, self, &raised, to, FALSE, 0u);
  if (raised != NULL) {
    CloseHandle(raised);
  }
  if (weak != NULL) {
    CloseHandle(weak);
  }
  return succeeded;
}

static bool LaunchAndWaitGrandchild(void) {
  wchar_t exe_path[MAX_PATH] = {0};
  if (GetModuleFileNameW(NULL, exe_path, MAX_PATH) == 0u) {
    return false;
  }

  wchar_t cmd_line[MAX_PATH + 32] = {0};
  (void)swprintf_s(cmd_line, MAX_PATH + 32, L"\"%s\" --grandchild", exe_path);

  STARTUPINFOW si = {0};
  si.cb = sizeof(si);
  PROCESS_INFORMATION pi = {0};

  // Deliberately launch WITHOUT CREATE_SUSPENDED to verify B2 CsrClientCallServer safety.
  if (!CreateProcessW(exe_path, cmd_line, NULL, NULL, FALSE, 0u, NULL, NULL, &si, &pi)) {
    printf("[TARGET] CreateProcessW grandchild failed: err=%lu\n", (unsigned long)GetLastError());
    return false;
  }

  // Only the raised copy of the first handle, and only the weak copy of the second one, can tell
  // which process it is for.
  if (!RaiseHandleRights(pi.hProcess, SYNCHRONIZE, PROCESS_ALL_ACCESS) ||
      !RaiseHandleRights(pi.hThread, THREAD_QUERY_LIMITED_INFORMATION, THREAD_SUSPEND_RESUME)) {
    printf("[TARGET] Raising handle rights failed: err=%lu\n", (unsigned long)GetLastError());
    return false;
  }

  DWORD wait_res = WaitForSingleObject(pi.hProcess, 15000u);
  DWORD exit_code = 0xFFFFFFFFu;
  if (wait_res == WAIT_OBJECT_0) {
    (void)GetExitCodeProcess(pi.hProcess, &exit_code);
  }

  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);

  printf("[TARGET] Grandchild pid=%lu wait=%lu exit=%lu\n", (unsigned long)pi.dwProcessId,
         (unsigned long)wait_res, (unsigned long)exit_code);
  fflush(stdout);
  return (wait_res == WAIT_OBJECT_0 && exit_code == 0u);
}

static int RunStealthProbeMode(const wchar_t* hook_dll_name, DWORD target_pid) {
  if (hook_dll_name == NULL || hook_dll_name[0] == L'\0') {
    return 10;
  }

  // 1. Probe randomized hook DLL basename via GetModuleHandleW (triggers AgentPipeOrPathProbed).
  HMODULE hook_mod = GetModuleHandleW(hook_dll_name);
  if (hook_mod == NULL) {
    printf("[TARGET-STEALTH] hook module '%ls' not loaded\n", hook_dll_name);
    fflush(stdout);
    return 11;
  }

  // 2. Verify LdrAddRefDll(LDR_ADDREF_DLL_PIN): repeated FreeLibrary must NOT unload hook DLL.
  for (int i = 0; i < 3; ++i) {
    (void)FreeLibrary(hook_mod);
  }
  if (GetModuleHandleW(hook_dll_name) != hook_mod) {
    printf("[TARGET-STEALTH] hook module was unloaded by FreeLibrary!\n");
    fflush(stdout);
    return 12;
  }

  // 3. Verify HookNtProtectVirtualMemory self-defense blocks RWX AND PAGE_READONLY tampering on
  //    self image, including via a PROCESS_VM_OPERATION-only real self-handle (no query rights).
  DWORD old_prot = 0u;
  SetLastError(0u);
  const BOOL prot_ok = VirtualProtect(hook_mod, 4096u, PAGE_EXECUTE_READWRITE, &old_prot);
  const DWORD prot_err = GetLastError();
  if (prot_ok || prot_err != ERROR_ACCESS_DENIED) {
    printf("[TARGET-STEALTH] VirtualProtect(hook_mod) unexpected ok=%d err=%lu\n", (int)prot_ok,
           (unsigned long)prot_err);
    fflush(stdout);
    return 13;
  }

  HANDLE self_vmop = OpenProcess(PROCESS_VM_OPERATION, FALSE, GetCurrentProcessId());
  if (self_vmop == NULL) {
    printf("[TARGET-STEALTH] OpenProcess(PROCESS_VM_OPERATION, self) failed err=%lu\n",
           (unsigned long)GetLastError());
    fflush(stdout);
    return 17;
  }

  SetLastError(0u);
  const BOOL ro_prot_ok =
      VirtualProtectEx(self_vmop, (uint8_t*)hook_mod + 0x1000u, 4096u, PAGE_READONLY, &old_prot);
  const DWORD ro_prot_err = GetLastError();
  if (ro_prot_ok || ro_prot_err != ERROR_ACCESS_DENIED) {
    CloseHandle(self_vmop);
    printf("[TARGET-STEALTH] VirtualProtectEx(vmop, .text, RO) unexpected ok=%d err=%lu\n",
           (int)ro_prot_ok, (unsigned long)ro_prot_err);
    fflush(stdout);
    return 18;
  }

  // 4. Verify HookNtUnmapViewOfSection & HookNtUnmapViewOfSectionEx block self unmapping.
  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  if (ntdll == NULL) {
    CloseHandle(self_vmop);
    return 14;
  }
  TargetNtUnmapViewOfSectionFn fn_unmap =
      (TargetNtUnmapViewOfSectionFn)(void*)GetProcAddress(ntdll, "NtUnmapViewOfSection");
  if (fn_unmap == NULL) {
    CloseHandle(self_vmop);
    return 15;
  }
  const NTSTATUS unmap_status = fn_unmap(GetCurrentProcess(), hook_mod);
  if (unmap_status != (NTSTATUS)0xC0000022L /* STATUS_ACCESS_DENIED */) {
    CloseHandle(self_vmop);
    printf("[TARGET-STEALTH] NtUnmapViewOfSection(hook_mod) returned 0x%08lX\n",
           (unsigned long)unmap_status);
    fflush(stdout);
    return 16;
  }

  TargetNtUnmapViewOfSectionExFn fn_unmap_ex =
      (TargetNtUnmapViewOfSectionExFn)(void*)GetProcAddress(ntdll, "NtUnmapViewOfSectionEx");
  if (fn_unmap_ex != NULL) {
    const NTSTATUS unmap_ex_status = fn_unmap_ex(self_vmop, hook_mod, 0u);
    if (unmap_ex_status != (NTSTATUS)0xC0000022L /* STATUS_ACCESS_DENIED */) {
      CloseHandle(self_vmop);
      printf("[TARGET-STEALTH] NtUnmapViewOfSectionEx(vmop, hook_mod) returned 0x%08lX\n",
             (unsigned long)unmap_ex_status);
      fflush(stdout);
      return 19;
    }
  }
  CloseHandle(self_vmop);

  // 5. Verify direct NtQuerySystemInformation(76, 'RSMB') anti-VM detection.
  TargetNtQuerySystemInformationFn fn_qsi =
      (TargetNtQuerySystemInformationFn)(void*)GetProcAddress(ntdll, "NtQuerySystemInformation");
  if (fn_qsi != NULL) {
    TargetSystemFirmwareTableInfo fw = {0};
    fw.provider_signature = 0x52534D42u;  // 'RSMB'
    fw.action = 0u;
    ULONG ret_len = 0u;
    (void)fn_qsi(76u, &fw, (ULONG)sizeof(fw), &ret_len);
  }

  // 6. Verify OpenProcess targeting protected GuestAgent/infrastructure PID triggers tamper signal.
  if (target_pid > 4u) {
    HANDLE hp = OpenProcess(PROCESS_VM_WRITE, FALSE, target_pid);
    if (hp != NULL) {
      CloseHandle(hp);
    }
  }

  // 7. Exercise private RW -> RX MZ unpack to verify inline memory capture streaming
  //    (zero guest-disk drop).
  ExercisePrivateRwToRxExtraction();

  printf("[TARGET-STEALTH pid=%lu arch=%u] ALL_STEALTH_PROBES_OK\n",
         (unsigned long)GetCurrentProcessId(), (unsigned)(sizeof(void*) * 8u));
  fflush(stdout);
  return 0;
}

static int RunLoadProbeMode(const wchar_t* dll_path) {
  if (dll_path == NULL || dll_path[0] == L'\0') {
    return 20;
  }

  SetLastError(0u);
  HMODULE mod = LoadLibraryW(dll_path);
  const DWORD err = GetLastError();
  if (mod != NULL) {
    printf("LOAD_PROBE status=LOADED err=0 still_mapped=1\n");
    fflush(stdout);
    (void)FreeLibrary(mod);
    return 0;
  }

  const wchar_t* slash = wcsrchr(dll_path, L'\\');
  const wchar_t* basename = (slash != NULL && slash[1] != L'\0') ? (slash + 1) : dll_path;
  const BOOL still_mapped =
      (GetModuleHandleW(dll_path) != NULL) || (GetModuleHandleW(basename) != NULL);
  printf("LOAD_PROBE status=FAILED err=%lu still_mapped=%u\n", (unsigned long)err,
         still_mapped ? 1u : 0u);
  fflush(stdout);
  return 1;
}

static int RunDontResolveProbeMode(const wchar_t* dll_path) {
  if (dll_path == NULL || dll_path[0] == L'\0') {
    return 21;
  }

  SetLastError(0u);
  HMODULE mod = LoadLibraryExW(dll_path, NULL, DONT_RESOLVE_DLL_REFERENCES);
  if (mod == NULL) {
    printf("DONT_RESOLVE_PROBE status=LOAD_FAILED err=%lu\n", (unsigned long)GetLastError());
    fflush(stdout);
    return 22;
  }

  FARPROC proc = GetProcAddress(mod, MAKEINTRESOURCEA(1));
  if (proc == NULL) {
    printf("DONT_RESOLVE_PROBE status=GETPROC_FAILED err=%lu\n", (unsigned long)GetLastError());
    fflush(stdout);
    (void)FreeLibrary(mod);
    return 23;
  }

  TargetSvHookInitFn fn_init = (TargetSvHookInitFn)(void*)proc;
  const NTSTATUS st_null = fn_init(NULL);
  SvBootstrapBlock valid_block = {0};
  valid_block.magic = kSvBootstrapMagic;
  valid_block.version = kSvHookAbiVersion;
  valid_block.struct_size = (uint32_t)sizeof(SvBootstrapBlock);
  const NTSTATUS st_valid = fn_init(&valid_block);
  (void)FreeLibrary(mod);

  printf("DONT_RESOLVE_PROBE status=OK ntstatus_null=0x%08lX ntstatus_valid=0x%08lX\n",
         (unsigned long)(uint32_t)st_null, (unsigned long)(uint32_t)st_valid);
  fflush(stdout);
  return 0;
}

static LONG CALLBACK BenignVehProbeHandler(PEXCEPTION_POINTERS info) {
  (void)info;
  return EXCEPTION_CONTINUE_SEARCH;
}

static LRESULT CALLBACK BenignGetMsgHookProc(int code, WPARAM wparam, LPARAM lparam) {
  return CallNextHookEx(NULL, code, wparam, lparam);
}

static int RunV4HooksProbeMode(void) {
  // 1. RtlAddVectoredExceptionHandler: benign app-backed handler + unbacked shellcode handler.
  PVOID veh_app = AddVectoredExceptionHandler(1u, BenignVehProbeHandler);
  if (veh_app != NULL) {
    (void)RemoveVectoredExceptionHandler(veh_app);
  }

  uint8_t* unbacked_veh =
      (uint8_t*)VirtualAlloc(NULL, 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
  if (unbacked_veh != NULL) {
    // Benign stub (xor eax, eax; ret) - registered and immediately removed, never invoked.
    unbacked_veh[0] = 0x33u;
    unbacked_veh[1] = 0xC0u;
    unbacked_veh[2] = 0xC3u;
    DWORD old_prot = 0u;
    if (VirtualProtect(unbacked_veh, 4096u, PAGE_EXECUTE_READ, &old_prot)) {
      PVOID veh_unbacked =
          AddVectoredExceptionHandler(1u, (PVECTORED_EXCEPTION_HANDLER)unbacked_veh);
      if (veh_unbacked != NULL) {
        (void)RemoveVectoredExceptionHandler(veh_unbacked);
      }
      (void)VirtualProtect(unbacked_veh, 4096u, PAGE_READWRITE, &old_prot);
    }
    VirtualFree(unbacked_veh, 0u, MEM_RELEASE);
  }

  // 2. NtUnloadDriver: safe non-existent service path + bad-pointer SEH recovery probe.
  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  if (ntdll != NULL) {
    TargetNtUnloadDriverFn fn_unload =
        (TargetNtUnloadDriverFn)(void*)GetProcAddress(ntdll, "NtUnloadDriver");
    if (fn_unload != NULL) {
      const wchar_t* drv_path =
          L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\SvNoSuchDriverProbe";
      UNICODE_STRING drv_us = {0};
      drv_us.Buffer = (PWSTR)drv_path;
      drv_us.Length = (USHORT)(wcslen(drv_path) * sizeof(wchar_t));
      drv_us.MaximumLength = (USHORT)(drv_us.Length + sizeof(wchar_t));
      (void)fn_unload(&drv_us);
      (void)fn_unload((PUNICODE_STRING)(uintptr_t)0x1234u);
    }
  }

  // 3. NtDuplicateToken (via DuplicateTokenEx with SecurityImpersonation) +
  // 4. SetThreadToken (Pass-1 kernelbase.dll): apply duplicated non-NULL impersonation token
  //    (matching HookSetThreadToken's non-NULL filter), then cleanly revert to self.
  HANDLE h_tok = NULL;
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &h_tok) &&
      h_tok != NULL) {
    HANDLE h_dup = NULL;
    if (DuplicateTokenEx(h_tok, TOKEN_IMPERSONATE | TOKEN_QUERY, NULL, SecurityImpersonation,
                         TokenImpersonation, &h_dup) &&
        h_dup != NULL) {
      HANDLE cur_thread = GetCurrentThread();
      (void)SetThreadToken(NULL, h_dup);
      (void)SetThreadToken(&cur_thread, h_dup);
      (void)SetThreadToken(NULL, NULL);
      CloseHandle(h_dup);
    }
    CloseHandle(h_tok);
  }

  // 5. CreateProcessWithTokenW (advapi32.dll): NULL token fails immediately with no side effects.
  HMODULE advapi32 = LoadLibraryW(L"advapi32.dll");
  if (advapi32 != NULL) {
    TargetCreateProcessWithTokenWFn fn_cpwt =
        (TargetCreateProcessWithTokenWFn)(void*)GetProcAddress(advapi32, "CreateProcessWithTokenW");
    if (fn_cpwt != NULL) {
      STARTUPINFOW si = {0};
      si.cb = sizeof(si);
      PROCESS_INFORMATION pi = {0};
      wchar_t cmd_buf[] = L"\"C:\\NonExistent\\sv_cpwt_probe.exe\" --probe";
      (void)fn_cpwt(NULL, 1u /* LOGON_WITH_PROFILE */, L"C:\\NonExistent\\sv_cpwt_probe.exe",
                    cmd_buf, 0u, NULL, NULL, &si, &pi);
    }
  }

  // 6. SetWindowsHookExA (user32.dll): thread-local WH_GETMESSAGE immediately unhooked.
  HHOOK hh = SetWindowsHookExA(WH_GETMESSAGE, BenignGetMsgHookProc, NULL, GetCurrentThreadId());
  if (hh != NULL) {
    (void)UnhookWindowsHookEx(hh);
  }

  // 7. CreateServiceA (Pass-1 sechost.dll): NULL SCM handle fails immediately with zero mutation.
  SC_HANDLE h_svc = CreateServiceA(NULL, "SvProbeServiceA", "SvProbeServiceA", SERVICE_ALL_ACCESS,
                                   SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                                   SERVICE_ERROR_NORMAL, "C:\\NonExistent\\sv_svc_probe.exe", NULL,
                                   NULL, NULL, NULL, NULL);
  if (h_svc != NULL) {
    CloseServiceHandle(h_svc);
  }

  // 8. URLDownloadToFileA (urlmon.dll): invalid scheme fails locally with zero network/file I/O.
  HMODULE urlmon = LoadLibraryW(L"urlmon.dll");
  if (urlmon != NULL) {
    TargetUrlDownloadToFileAFn fn_url =
        (TargetUrlDownloadToFileAFn)(void*)GetProcAddress(urlmon, "URLDownloadToFileA");
    if (fn_url != NULL) {
      (void)fn_url(NULL, "invalid://sv-probe.invalid/payload.bin",
                   "C:\\NonExistent\\sv_dl_probe.bin", 0u, NULL);
    }
  }

  // 9 & 10. InternetConnectA + HttpSendRequestA (wininet.dll): zero network packets sent.
  HMODULE wininet = LoadLibraryW(L"wininet.dll");
  if (wininet != NULL) {
    TargetInternetOpenAFn fn_open =
        (TargetInternetOpenAFn)(void*)GetProcAddress(wininet, "InternetOpenA");
    TargetInternetConnectAFn fn_conn =
        (TargetInternetConnectAFn)(void*)GetProcAddress(wininet, "InternetConnectA");
    TargetHttpSendRequestAFn fn_send =
        (TargetHttpSendRequestAFn)(void*)GetProcAddress(wininet, "HttpSendRequestA");
    TargetInternetCloseHandleFn fn_close =
        (TargetInternetCloseHandleFn)(void*)GetProcAddress(wininet, "InternetCloseHandle");
    if (fn_open != NULL && fn_conn != NULL && fn_send != NULL && fn_close != NULL) {
      PVOID h_inet = fn_open("SvProbeAgent/1.0", 1u /* INTERNET_OPEN_TYPE_DIRECT */, NULL, NULL,
                             0u);
      if (h_inet != NULL) {
        PVOID h_conn = fn_conn(h_inet, "sv-probe.invalid", 8443u, NULL, NULL,
                               3u /* INTERNET_SERVICE_HTTP */, 0u, 0u);
        char body[] = "body=test";
        (void)fn_send(NULL, "X-Sv-Probe: 1\r\n", (DWORD)-1L, body, 9u);
        if (h_conn != NULL) {
          (void)fn_close(h_conn);
        }
        (void)fn_close(h_inet);
      }
    }
  }

  printf("[TARGET pid=%lu arch=%u] V4_HOOKS_PROBE_OK\n", (unsigned long)GetCurrentProcessId(),
         (unsigned)(sizeof(void*) * 8u));
  fflush(stdout);
  return 0;
}

int wmain(int argc, wchar_t* argv[]) {
  bool is_grandchild = false;
  bool quick_mode = false;
  bool v4_hooks_mode = false;
  const wchar_t* stealth_hook_dll = NULL;
  const wchar_t* load_probe_dll = NULL;
  const wchar_t* dont_resolve_probe_dll = NULL;
  DWORD stealth_target_pid = 0u;
  for (int i = 1; i < argc; ++i) {
    if (wcscmp(argv[i], L"--grandchild") == 0) {
      is_grandchild = true;
    } else if (wcscmp(argv[i], L"--quick") == 0) {
      quick_mode = true;
    } else if (wcscmp(argv[i], L"--v4-hooks") == 0) {
      v4_hooks_mode = true;
    } else if (wcscmp(argv[i], L"--stealth-probe") == 0 && (i + 1) < argc) {
      stealth_hook_dll = argv[++i];
    } else if (wcscmp(argv[i], L"--load-probe") == 0 && (i + 1) < argc) {
      load_probe_dll = argv[++i];
    } else if (wcscmp(argv[i], L"--dont-resolve-probe") == 0 && (i + 1) < argc) {
      dont_resolve_probe_dll = argv[++i];
    } else if (wcscmp(argv[i], L"--target-pid") == 0 && (i + 1) < argc) {
      stealth_target_pid = (DWORD)wcstoul(argv[++i], NULL, 10);
    }
  }

  if (is_grandchild) {
    return RunGrandchildMode();
  }
  if (v4_hooks_mode) {
    return RunV4HooksProbeMode();
  }
  if (load_probe_dll != NULL) {
    return RunLoadProbeMode(load_probe_dll);
  }
  if (dont_resolve_probe_dll != NULL) {
    return RunDontResolveProbeMode(dont_resolve_probe_dll);
  }
  if (stealth_hook_dll != NULL) {
    return RunStealthProbeMode(stealth_hook_dll, stealth_target_pid);
  }

  PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY cfg_pol = {0};
  PROCESS_MITIGATION_DYNAMIC_CODE_POLICY acg_pol = {0};
  (void)GetProcessMitigationPolicy(GetCurrentProcess(), ProcessControlFlowGuardPolicy, &cfg_pol,
                                   sizeof(cfg_pol));
  (void)GetProcessMitigationPolicy(GetCurrentProcess(), ProcessDynamicCodePolicy, &acg_pol,
                                   sizeof(acg_pol));

  printf("[TARGET pid=%lu arch=%u] CFG=%u ACG=%u\n", (unsigned long)GetCurrentProcessId(),
         (unsigned)(sizeof(void*) * 8u), (unsigned)cfg_pol.EnableControlFlowGuard,
         (unsigned)acg_pol.ProhibitDynamicCode);
  fflush(stdout);

  // 1. Multi-threaded MPSC stress + wrap-around.
  wchar_t temp_dir[MAX_PATH] = {0};
  (void)GetTempPathW(MAX_PATH, temp_dir);

  enum {
    kWorkerCount = 8
  };
  HANDLE threads[kWorkerCount] = {0};
  WorkerContext contexts[kWorkerCount] = {0};
  const uint32_t iters = quick_mode ? 40u : 1200u;

  for (uint32_t i = 0u; i < kWorkerCount; ++i) {
    contexts[i].worker_id = i;
    contexts[i].iterations = iters;
    (void)wcscpy_s(contexts[i].temp_dir, MAX_PATH, temp_dir);
    threads[i] = CreateThread(NULL, 0u, StressWorkerProc, &contexts[i], 0u, NULL);
  }
  (void)WaitForMultipleObjects(kWorkerCount, threads, TRUE, 30000u);
  for (uint32_t i = 0u; i < kWorkerCount; ++i) {
    if (threads[i] != NULL) {
      CloseHandle(threads[i]);
    }
  }

  // Allow the consumer thread to finish draining the 8-thread TLV v2 ring-wrap burst
  // before running single-call functional probes in stages 2..7.
  Sleep(100u);

  // 2. Registry read-only check.
  ExerciseRegistryReadOnly();

  // 3. SEH bad-pointer recovery + root device probe.
  ExerciseBadPointersAndRootDeviceProbes();

  // 4. Full Phase 3 & Phase 4 verification stages (skipped under quick/ACG mode).
  if (!quick_mode) {
    printf("[TARGET] stage: rw_to_rx\n");
    fflush(stdout);
    ExercisePrivateRwToRxExtraction();
    printf("[TARGET] stage: cng_crypto\n");
    fflush(stdout);
    ExerciseWindowsCngCrypto();
    printf("[TARGET] stage: openssl_nss\n");
    fflush(stdout);
    ExerciseDynamicOpenSslAndNss();
    printf("[TARGET] stage: anti_evasion_knowndlls\n");
    fflush(stdout);
    ExerciseAntiEvasionAndKnownDllsProbes();
    printf("[TARGET] stage: grandchild\n");
    fflush(stdout);

    if (!LaunchAndWaitGrandchild()) {
      return 2;
    }
  }

  printf("[TARGET pid=%lu] ALL_STAGES_OK\n", (unsigned long)GetCurrentProcessId());
  fflush(stdout);
  return 0;
}
