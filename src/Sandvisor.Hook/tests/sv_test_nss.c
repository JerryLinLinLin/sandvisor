// Synthetic Mozilla NSS/NSPR-compatible test DLL for Sandvisor.Hook dynamic-load
// verification on both x64 and x86 (WoW64). Exports __cdecl functions with
// standard NSS/NSPR names and distinct bodies so /OPT:ICF preserves unique stubs.

#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <string.h>

static volatile uint32_t g_nss_call_seq = 0u;
static uint8_t g_nss_buf[256] = {0};
static size_t g_nss_len = 0u;

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
  (void)instance;
  (void)reason;
  (void)reserved;
  return TRUE;
}

__declspec(dllexport) void* __cdecl SSL_ImportFD(void* model, void* fd) {
  (void)model;
  g_nss_call_seq += 1u;
  return (fd != NULL) ? fd : (void*)(uintptr_t)0x1001u;
}

__declspec(dllexport) int32_t __cdecl PR_Write(void* fd, const void* buf, int32_t amount) {
  (void)fd;
  g_nss_call_seq += 2u;
  if (buf == NULL || amount <= 0) {
    return -1;
  }
  size_t n = (size_t)amount;
  if (n > sizeof(g_nss_buf)) {
    n = sizeof(g_nss_buf);
  }
  memcpy(g_nss_buf, buf, n);
  g_nss_len = n;
  return (int32_t)n;
}

__declspec(dllexport) int32_t __cdecl PR_Read(void* fd, void* buf, int32_t amount) {
  (void)fd;
  g_nss_call_seq += 3u;
  if (buf == NULL || amount <= 0) {
    return -1;
  }
  const char resp[] = "NSS_LOOPBACK_RESPONSE_OK";
  size_t n = sizeof(resp) - 1u;
  if (n > (size_t)amount) {
    n = (size_t)amount;
  }
  memcpy(buf, resp, n);
  return (int32_t)n;
}

__declspec(dllexport) int32_t __cdecl PR_Send(void* fd, const void* buf, int32_t amount,
                                              int32_t flags, uint32_t timeout) {
  (void)fd;
  (void)flags;
  (void)timeout;
  g_nss_call_seq += 4u;
  if (buf == NULL || amount <= 0) {
    return -1;
  }
  size_t n = (size_t)amount;
  if (n > sizeof(g_nss_buf)) {
    n = sizeof(g_nss_buf);
  }
  memcpy(g_nss_buf, buf, n);
  g_nss_len = n;
  return (int32_t)n;
}

__declspec(dllexport) int32_t __cdecl PR_Recv(void* fd, void* buf, int32_t amount, int32_t flags,
                                              uint32_t timeout) {
  (void)fd;
  (void)flags;
  (void)timeout;
  g_nss_call_seq += 5u;
  if (buf == NULL || amount <= 0) {
    return -1;
  }
  size_t n = (g_nss_len < (size_t)amount) ? g_nss_len : (size_t)amount;
  if (n > 0u) {
    memcpy(buf, g_nss_buf, n);
  }
  return (int32_t)n;
}

__declspec(dllexport) int __cdecl PK11_Encrypt(void* sym_key, uint32_t mechanism, void* param,
                                               uint8_t* out, uint32_t* out_len, uint32_t max_out,
                                               const uint8_t* data, uint32_t data_len) {
  (void)sym_key;
  (void)mechanism;
  (void)param;
  g_nss_call_seq += 6u;
  if (out == NULL || out_len == NULL || data == NULL || data_len > max_out) {
    return -1;
  }
  for (uint32_t i = 0u; i < data_len; ++i) {
    out[i] = (uint8_t)(data[i] ^ 0xA5u);
  }
  *out_len = data_len;
  return 0;
}

__declspec(dllexport) int __cdecl PK11_Decrypt(void* sym_key, uint32_t mechanism, void* param,
                                               uint8_t* out, uint32_t* out_len, uint32_t max_out,
                                               const uint8_t* data, uint32_t data_len) {
  (void)sym_key;
  (void)mechanism;
  (void)param;
  g_nss_call_seq += 7u;
  if (out == NULL || out_len == NULL || data == NULL || data_len > max_out) {
    return -1;
  }
  for (uint32_t i = 0u; i < data_len; ++i) {
    out[i] = (uint8_t)(data[i] ^ 0xA5u);
  }
  *out_len = data_len;
  return 0;
}
