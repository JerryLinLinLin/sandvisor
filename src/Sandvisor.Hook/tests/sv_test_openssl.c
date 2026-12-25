// Synthetic OpenSSL-compatible test DLL for Sandvisor.Hook dynamic-load
// verification on both x64 and x86 (WoW64). Exports __cdecl functions with
// standard OpenSSL names and non-trivial bodies so /OPT:ICF keeps distinct stubs.

#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <string.h>

static volatile uint32_t g_openssl_call_seq = 0u;
static char g_last_sni[128] = {0};
static uint8_t g_loopback_buf[256] = {0};
static size_t g_loopback_len = 0u;

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
  (void)instance;
  (void)reason;
  (void)reserved;
  return TRUE;
}

__declspec(dllexport) long __cdecl SSL_set_tlsext_host_name(void* ssl, const char* name) {
  (void)ssl;
  g_openssl_call_seq += 1u;
  if (name == NULL) {
    return 0;
  }
  size_t len = 0u;
  while (len + 1u < sizeof(g_last_sni) && name[len] != '\0') {
    g_last_sni[len] = name[len];
    ++len;
  }
  g_last_sni[len] = '\0';
  return (len > 0u) ? 1L : 0L;
}

__declspec(dllexport) int __cdecl SSL_connect(void* ssl) {
  g_openssl_call_seq += 2u;
  return (ssl != NULL) ? 1 : -1;
}

__declspec(dllexport) int __cdecl SSL_write(void* ssl, const void* buf, int num) {
  (void)ssl;
  g_openssl_call_seq += 3u;
  if (buf == NULL || num <= 0) {
    return -1;
  }
  size_t n = (size_t)num;
  if (n > sizeof(g_loopback_buf)) {
    n = sizeof(g_loopback_buf);
  }
  memcpy(g_loopback_buf, buf, n);
  g_loopback_len = n;
  return (int)n;
}

__declspec(dllexport) int __cdecl SSL_read(void* ssl, void* buf, int num) {
  (void)ssl;
  g_openssl_call_seq += 4u;
  if (buf == NULL || num <= 0) {
    return -1;
  }
  const char reply[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
  size_t n = sizeof(reply) - 1u;
  if (n > (size_t)num) {
    n = (size_t)num;
  }
  memcpy(buf, reply, n);
  return (int)n;
}

__declspec(dllexport) int __cdecl SSL_write_ex(void* ssl, const void* buf, size_t num,
                                               size_t* written) {
  (void)ssl;
  g_openssl_call_seq += 5u;
  if (buf == NULL || num == 0u) {
    return 0;
  }
  size_t n = (num < sizeof(g_loopback_buf)) ? num : sizeof(g_loopback_buf);
  memcpy(g_loopback_buf, buf, n);
  g_loopback_len = n;
  if (written != NULL) {
    *written = n;
  }
  return 1;
}

__declspec(dllexport) int __cdecl SSL_read_ex(void* ssl, void* buf, size_t num, size_t* readbytes) {
  (void)ssl;
  g_openssl_call_seq += 6u;
  if (buf == NULL || num == 0u) {
    return 0;
  }
  size_t n = (g_loopback_len < num) ? g_loopback_len : num;
  if (n > 0u) {
    memcpy(buf, g_loopback_buf, n);
  }
  if (readbytes != NULL) {
    *readbytes = n;
  }
  return 1;
}

__declspec(dllexport) int __cdecl EVP_EncryptUpdate(void* ctx, uint8_t* out, int* outl,
                                                    const uint8_t* in, int inl) {
  (void)ctx;
  g_openssl_call_seq += 7u;
  if (out == NULL || outl == NULL || in == NULL || inl <= 0) {
    return 0;
  }
  for (int i = 0; i < inl; ++i) {
    out[i] = (uint8_t)(in[i] ^ 0x5Au);
  }
  *outl = inl;
  return 1;
}

__declspec(dllexport) int __cdecl EVP_DecryptUpdate(void* ctx, uint8_t* out, int* outl,
                                                    const uint8_t* in, int inl) {
  (void)ctx;
  g_openssl_call_seq += 8u;
  if (out == NULL || outl == NULL || in == NULL || inl <= 0) {
    return 0;
  }
  for (int i = 0; i < inl; ++i) {
    out[i] = (uint8_t)(in[i] ^ 0x5Au);
  }
  *outl = inl;
  return 1;
}
