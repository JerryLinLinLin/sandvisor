#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <intrin.h>
#include <sal.h>
#include <winternl.h>

#include "../include/sv_hook_abi.h"
#include "sv_atomics.h"
#include "sv_caller.h"
#include "sv_crt_runtime.h"
#include "sv_module_hooks.h"
#include "sv_ntapi.h"
#include "sv_reentrancy.h"
#include "sv_ring.h"
#include "sv_seh.h"

// Minimal Windows CNG / CAPI / DPAPI structs (zero header/import dependencies).
typedef struct SvBCryptBuffer {
  ULONG cbBuffer;
  ULONG BufferType;
  PVOID pvBuffer;
} SvBCryptBuffer;

typedef struct SvBCryptBufferDesc {
  ULONG ulVersion;
  ULONG cBuffers;
  SvBCryptBuffer* pBuffers;
} SvBCryptBufferDesc;

typedef struct SvCryptoBlob {
  DWORD cbData;
  BYTE* pbData;
} SvCryptoBlob;

enum {
  kSvKdfTlsPrfLabel = 0x0Cu,
  kSvKdfTlsPrfSeed = 0x0Du,
  kSvKdfHkdfInfo = 0x14u,
  kSvSslCtrlSetTlsextHostname = 55,
  kSvTlsStateSlots = 64u,
};

// Lock-free per-TID TLS 1.3 ClientRandom stash (zero __declspec(thread)!).
typedef struct SvTlsRandomSlot {
  volatile uint32_t tid;
  volatile uint32_t seq;
  char client_random_hex[64];
} SvTlsRandomSlot;

static SvTlsRandomSlot g_tls_random_table[kSvTlsStateSlots];

static void StashTls13ClientRandom(_In_ uint32_t tid, _In_reads_bytes_(32) const uint8_t cr[32]) {
  if (tid == 0u) {
    return;
  }
  const uint32_t idx = (tid ^ (tid >> 6)) & (kSvTlsStateSlots - 1u);
  SvTlsRandomSlot* s = &g_tls_random_table[idx];
  SvAtomicStoreU32(&s->tid, 0u);  // Mark updating
  (void)SvHexEncode(cr, 32u, s->client_random_hex, sizeof(s->client_random_hex));
  SvAtomicStoreU32(&s->tid, tid);
}

_Success_(return) static bool LoadTls13ClientRandom(_In_ uint32_t tid,
                                                    _Out_writes_bytes_(64) char out_hex[64]) {
  if (tid == 0u) {
    return false;
  }
  const uint32_t idx = (tid ^ (tid >> 6)) & (kSvTlsStateSlots - 1u);
  SvTlsRandomSlot* s = &g_tls_random_table[idx];
  if (SvAtomicLoadU32(&s->tid) != tid) {
    return false;
  }
  memcpy(out_hex, s->client_random_hex, 64u);
  return (SvAtomicLoadU32(&s->tid) == tid);
}

// ---------------------------------------------------------------------------
// Function Pointer Typedefs & Slots (35 Crypto & TLS Hooks)
// ---------------------------------------------------------------------------

// Windows Schannel / CNG / CAPI / DPAPI (WINAPI / __stdcall)
typedef NTSTATUS(WINAPI* SvBCryptHashDataFn)(_Inout_ PVOID h_hash, _In_ PUCHAR input,
                                             _In_ ULONG cb_input, _In_ ULONG flags);

typedef NTSTATUS(WINAPI* SvBCryptKeyDerivationFn)(_In_ PVOID h_key,
                                                  _In_opt_ SvBCryptBufferDesc* param_list,
                                                  _Out_ PUCHAR derived_key, _In_ ULONG cb_derived,
                                                  _Out_ ULONG* pcb_result, _In_ ULONG flags);

typedef NTSTATUS(WINAPI* SvBCryptDeriveKeyFn)(_In_ PVOID h_shared_secret, _In_ LPCWSTR kdf,
                                              _In_opt_ SvBCryptBufferDesc* param_list,
                                              _Out_opt_ PUCHAR derived_key, _In_ ULONG cb_derived,
                                              _Out_ ULONG* pcb_result, _In_ ULONG flags);

typedef NTSTATUS(WINAPI* SvBCryptEncryptFn)(_Inout_ PVOID h_key, _In_ PUCHAR input,
                                            _In_ ULONG cb_input, _In_opt_ VOID* padding_info,
                                            _Inout_opt_ PUCHAR iv, _In_ ULONG cb_iv,
                                            _Out_opt_ PUCHAR output, _In_ ULONG cb_output,
                                            _Out_ ULONG* pcb_result, _In_ ULONG flags);

typedef NTSTATUS(WINAPI* SvBCryptGenerateSymmetricKeyFn)(_Inout_ PVOID h_alg, _Out_ PVOID* ph_key,
                                                         _Out_opt_ PUCHAR key_obj,
                                                         _In_ ULONG cb_key_obj, _In_ PUCHAR secret,
                                                         _In_ ULONG cb_secret, _In_ ULONG flags);

typedef LONG(WINAPI* SvSslEncryptPacketFn)(_In_ ULONG_PTR h_provider, _Inout_ ULONG_PTR h_key,
                                           _In_ PBYTE input, _In_ DWORD cb_input,
                                           _Out_ PBYTE output, _In_ DWORD cb_output,
                                           _Out_ DWORD* pcb_result, _In_ ULONGLONG seq_num,
                                           _In_ DWORD content_type, _In_ DWORD flags);

typedef LONG(WINAPI* SvSslDecryptPacketFn)(_In_ ULONG_PTR h_provider, _Inout_ ULONG_PTR h_key,
                                           _In_ PBYTE input, _In_ DWORD cb_input,
                                           _Out_ PBYTE output, _In_ DWORD cb_output,
                                           _Out_ DWORD* pcb_result, _In_ ULONGLONG seq_num,
                                           _In_ DWORD flags);

typedef LONG(WINAPI* SvNCryptOpenKeyFn)(_In_ ULONG_PTR h_provider, _Out_ ULONG_PTR* ph_key,
                                        _In_ LPCWSTR key_name, _In_ DWORD legacy_spec,
                                        _In_ DWORD flags);

typedef LONG(WINAPI* SvNCryptDecryptFn)(_In_ ULONG_PTR h_key, _In_ PBYTE input, _In_ DWORD cb_input,
                                        _In_opt_ VOID* padding_info, _Out_opt_ PBYTE output,
                                        _In_ DWORD cb_output, _Out_ DWORD* pcb_result,
                                        _In_ DWORD flags);

typedef BOOL(WINAPI* SvCryptEncryptFn)(_In_ ULONG_PTR h_key, _In_ ULONG_PTR h_hash, _In_ BOOL final,
                                       _In_ DWORD flags, _Inout_opt_ BYTE* data,
                                       _Inout_ DWORD* data_len, _In_ DWORD buf_len);

typedef BOOL(WINAPI* SvCryptDecryptFn)(_In_ ULONG_PTR h_key, _In_ ULONG_PTR h_hash, _In_ BOOL final,
                                       _In_ DWORD flags, _Inout_ BYTE* data,
                                       _Inout_ DWORD* data_len);

typedef BOOL(WINAPI* SvCryptUnprotectDataFn)(_In_ SvCryptoBlob* data_in,
                                             _Out_opt_ LPWSTR* data_descr,
                                             _In_opt_ SvCryptoBlob* opt_entropy,
                                             _In_opt_ PVOID reserved, _In_opt_ PVOID prompt_struct,
                                             _In_ DWORD flags, _Out_ SvCryptoBlob* data_out);

typedef BOOL(WINAPI* SvCryptProtectDataFn)(_In_ SvCryptoBlob* data_in, _In_opt_ LPCWSTR data_descr,
                                           _In_opt_ SvCryptoBlob* opt_entropy,
                                           _In_opt_ PVOID reserved, _In_opt_ PVOID prompt_struct,
                                           _In_ DWORD flags, _Out_ SvCryptoBlob* data_out);

typedef BOOL(WINAPI* SvCryptAcquireContextWFn)(_Out_ ULONG_PTR* ph_prov, _In_opt_ LPCWSTR container,
                                               _In_opt_ LPCWSTR provider, _In_ DWORD prov_type,
                                               _In_ DWORD flags);

typedef BOOL(WINAPI* SvCryptHashDataFn)(_In_ ULONG_PTR h_hash, _In_ const BYTE* data,
                                        _In_ DWORD data_len, _In_ DWORD flags);

typedef BOOL(WINAPI* SvCryptImportKeyFn)(_In_ ULONG_PTR h_prov, _In_ const BYTE* data,
                                         _In_ DWORD data_len, _In_ ULONG_PTR h_pub_key,
                                         _In_ DWORD flags, _Out_ ULONG_PTR* ph_key);

typedef PVOID(WINAPI* SvCertOpenSystemStoreWFn)(_In_ ULONG_PTR h_prov,
                                                _In_ LPCWSTR subsystem_protocol);

typedef BOOL(WINAPI* SvCertAddEncodedCertificateToStoreFn)(
    _In_opt_ PVOID cert_store, _In_ DWORD encoding_type, _In_ const BYTE* cert_encoded,
    _In_ DWORD cb_cert_encoded, _In_ DWORD add_disposition, _Out_opt_ PVOID* cert_context);

// OpenSSL / BoringSSL (__cdecl on Windows x86 and standard Win64 on x64!)
typedef int(__cdecl* SvSslWriteFn)(_In_ void* ssl, _In_ const void* buf, _In_ int num);
typedef int(__cdecl* SvSslReadFn)(_In_ void* ssl, _Out_ void* buf, _In_ int num);
typedef int(__cdecl* SvSslWriteExFn)(_In_ void* ssl, _In_ const void* buf, _In_ size_t num,
                                     _Out_opt_ size_t* written);
typedef int(__cdecl* SvSslReadExFn)(_In_ void* ssl, _Out_ void* buf, _In_ size_t num,
                                    _Out_opt_ size_t* readbytes);
typedef int(__cdecl* SvSslConnectFn)(_In_ void* ssl);
typedef long(__cdecl* SvSslSetTlsextHostNameFn)(_In_ void* ssl, _In_opt_ const char* name);
typedef long(__cdecl* SvSslCtrlFn)(_In_ void* ssl, _In_ int cmd, _In_ long larg,
                                   _In_opt_ void* parg);
typedef int(__cdecl* SvEvpCryptUpdateFn)(_In_ void* ctx, _Out_ uint8_t* out, _Out_ int* outl,
                                         _In_ const uint8_t* in, _In_ int inl);

// Mozilla NSS / NSPR (__cdecl)
typedef int32_t(__cdecl* SvPrWriteFn)(_In_ void* fd, _In_ const void* buf, _In_ int32_t amount);
typedef int32_t(__cdecl* SvPrReadFn)(_In_ void* fd, _Out_ void* buf, _In_ int32_t amount);
typedef int32_t(__cdecl* SvPrSendFn)(_In_ void* fd, _In_ const void* buf, _In_ int32_t amount,
                                     _In_ int32_t flags, _In_ uint32_t timeout);
typedef int32_t(__cdecl* SvPrRecvFn)(_In_ void* fd, _Out_ void* buf, _In_ int32_t amount,
                                     _In_ int32_t flags, _In_ uint32_t timeout);
typedef void*(__cdecl* SvSslImportFdFn)(_In_opt_ void* model, _In_ void* fd);
typedef int(__cdecl* SvPk11CryptFn)(_In_ void* sym_key, _In_ uint32_t mechanism,
                                    _In_opt_ void* param, _Out_ uint8_t* out,
                                    _Out_ uint32_t* out_len, _In_ uint32_t max_out,
                                    _In_ const uint8_t* data, _In_ uint32_t data_len);

static void* g_orig_bcrypt_hash_data = NULL;
static void* g_orig_bcrypt_key_derivation = NULL;
static void* g_orig_bcrypt_derive_key = NULL;
static void* g_orig_bcrypt_encrypt = NULL;
static void* g_orig_bcrypt_decrypt = NULL;
static void* g_orig_bcrypt_gen_sym_key = NULL;
static void* g_orig_ssl_encrypt_packet = NULL;
static void* g_orig_ssl_decrypt_packet = NULL;
static void* g_orig_ncrypt_open_key = NULL;
static void* g_orig_ncrypt_decrypt = NULL;
static void* g_orig_crypt_encrypt = NULL;
static void* g_orig_crypt_decrypt = NULL;
static void* g_orig_crypt_unprotect_data = NULL;
static void* g_orig_crypt_protect_data = NULL;
static void* g_orig_crypt_acquire_ctx_w = NULL;
static void* g_orig_crypt_hash_data = NULL;
static void* g_orig_crypt_import_key = NULL;
static void* g_orig_cert_open_sys_store_w = NULL;
static void* g_orig_cert_add_encoded_cert = NULL;

static void* g_orig_ssl_write = NULL;
static void* g_orig_ssl_read = NULL;
static void* g_orig_ssl_write_ex = NULL;
static void* g_orig_ssl_read_ex = NULL;
static void* g_orig_ssl_connect = NULL;
static void* g_orig_ssl_set_sni = NULL;
static void* g_orig_ssl_ctrl = NULL;
static void* g_orig_evp_encrypt_update = NULL;
static void* g_orig_evp_decrypt_update = NULL;

static void* g_orig_pr_write = NULL;
static void* g_orig_pr_read = NULL;
static void* g_orig_pr_send = NULL;
static void* g_orig_pr_recv = NULL;
static void* g_orig_ssl_import_fd = NULL;
static void* g_orig_pk11_encrypt = NULL;
static void* g_orig_pk11_decrypt = NULL;

// ---------------------------------------------------------------------------
// Windows Schannel TLS 1.2 & 1.3 Key Derivation + CNG Hooks (bcrypt.dll)
// ---------------------------------------------------------------------------

static NTSTATUS WINAPI HookBCryptHashData(_Inout_ PVOID h_hash, _In_ PUCHAR input,
                                          _In_ ULONG cb_input, _In_ ULONG flags) {
  SvBCryptHashDataFn orig = (SvBCryptHashDataFn)g_orig_bcrypt_hash_data;
  const void* ret_addr = _ReturnAddress();

  bool is_client_hello = false;
  uint8_t hello_hdr[40] = {0};
  uint32_t slot = 0u;
  if (input != NULL && cb_input >= 40u && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    if (SvSafeCopyBytes(hello_hdr, input, sizeof(hello_hdr))) {
      // RFC 8446 ClientHello: [0]=0x01, [1..3]=body_len (34..16384), [4..5]=0x03 0x03.
      const uint32_t body_len =
          ((uint32_t)hello_hdr[1] << 16) | ((uint32_t)hello_hdr[2] << 8) | (uint32_t)hello_hdr[3];
      if (hello_hdr[0] == 0x01u && body_len >= 34u && body_len <= 0x4000u &&
          hello_hdr[4] == 0x03u && hello_hdr[5] == 0x03u) {
        is_client_hello = true;
        StashTls13ClientRandom(SvGetCurrentThreadId(), hello_hdr + 6);
      }
    }
    SvReentrancyLeave(slot);
  }

  const NTSTATUS status = orig(h_hash, input, cb_input, flags);

  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (is_client_hello || caller.trust_tier >= kSvCallerTrustApp) {
      char preview[128] = {0};
      uint16_t plen = 0u;
      if (is_client_hello) {
        plen = (uint16_t)SvHexEncode(hello_hdr + 6, 32u, preview, sizeof(preview));
      } else if (input != NULL && cb_input > 0u) {
        plen = SvHookReadBufferPreview(input, cb_input, preview, sizeof(preview));
      }
      SvHookPublishWithCaller(kSvApiBCryptHashData, kSvApiCatCryptoTls,
                              is_client_hello ? (uint16_t)kSvEventFlagTlsSecretCaptured : 0u,
                              (int32_t)status, &caller, (uint64_t)cb_input, preview, plen,
                              is_client_hello ? "TLS_CLIENT_HELLO" : NULL,
                              is_client_hello ? 16u : 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

static NTSTATUS WINAPI HookBCryptKeyDerivation(_In_ PVOID h_key,
                                               _In_opt_ SvBCryptBufferDesc* param_list,
                                               _Out_ PUCHAR derived_key, _In_ ULONG cb_derived,
                                               _Out_ ULONG* pcb_result, _In_ ULONG flags) {
  SvBCryptKeyDerivationFn orig = (SvBCryptKeyDerivationFn)g_orig_bcrypt_key_derivation;
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(h_key, param_list, derived_key, cb_derived, pcb_result, flags);

  uint32_t slot = 0u;
  if (NT_SUCCESS(status) && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t derived_len = cb_derived;
    if (pcb_result != NULL) {
      uint32_t res_len = 0u;
      if (SvSafeReadU32(pcb_result, &res_len) && res_len > 0u && res_len <= cb_derived) {
        derived_len = res_len;
      }
    }

    const char* nss_label = NULL;
    size_t nss_label_len = 0u;
    if (param_list != NULL && (derived_len == 32u || derived_len == 48u)) {
      SvBCryptBufferDesc desc = {0};
      if (SvSafeCopyBytes(&desc, param_list, sizeof(desc)) && desc.pBuffers != NULL &&
          desc.cBuffers > 0u) {
        const ULONG max_bufs = (desc.cBuffers <= 16u) ? desc.cBuffers : 16u;
        for (ULONG i = 0u; i < max_bufs; ++i) {
          SvBCryptBuffer buf = {0};
          if (!SvSafeCopyBytes(&buf, &desc.pBuffers[i], sizeof(buf))) {
            break;
          }
          if (buf.BufferType == kSvKdfHkdfInfo && buf.pvBuffer != NULL && buf.cbBuffer >= 10u) {
            uint8_t info[64] = {0};
            const size_t copy_n = (buf.cbBuffer < sizeof(info)) ? buf.cbBuffer : sizeof(info);
            if (SvSafeCopyBytes(info, buf.pvBuffer, copy_n)) {
              const uint32_t label_len = info[2];
              if (label_len >= 7u && (3u + label_len) <= copy_n &&
                  memcmp(info + 3, "tls13 ", 6u) == 0) {
                const char* logical = (const char*)(info + 9);
                const uint32_t log_len = label_len - 6u;
                if (log_len == 12u && memcmp(logical, "c hs traffic", 12u) == 0) {
                  nss_label = "CLIENT_HANDSHAKE_TRAFFIC_SECRET";
                  nss_label_len = 31u;
                } else if (log_len == 12u && memcmp(logical, "s hs traffic", 12u) == 0) {
                  nss_label = "SERVER_HANDSHAKE_TRAFFIC_SECRET";
                  nss_label_len = 31u;
                } else if (log_len == 12u && memcmp(logical, "c ap traffic", 12u) == 0) {
                  nss_label = "CLIENT_TRAFFIC_SECRET_0";
                  nss_label_len = 23u;
                } else if (log_len == 12u && memcmp(logical, "s ap traffic", 12u) == 0) {
                  nss_label = "SERVER_TRAFFIC_SECRET_0";
                  nss_label_len = 23u;
                } else if (log_len == 10u && memcmp(logical, "exp master", 10u) == 0) {
                  nss_label = "EXPORTER_SECRET";
                  nss_label_len = 15u;
                }
              }
            }
            break;
          }
        }
      }
    }

    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);

    if (nss_label != NULL && derived_key != NULL) {
      uint8_t secret_raw[48] = {0};
      if (SvSafeCopyBytes(secret_raw, derived_key, derived_len)) {
        char keylog[224] = {0};
        size_t pos = 0u;
        memcpy(keylog + pos, nss_label, nss_label_len);
        pos += nss_label_len;
        keylog[pos++] = ' ';
        char cr_hex[64] = {0};
        if (LoadTls13ClientRandom(SvGetCurrentThreadId(), cr_hex)) {
          memcpy(keylog + pos, cr_hex, 64u);
          pos += 64u;
        } else {
          keylog[pos++] = '0';
        }
        keylog[pos++] = ' ';
        if (pos < sizeof(keylog)) {
          pos += SvHexEncode(secret_raw, derived_len, keylog + pos, sizeof(keylog) - pos);
        }

        SvHookPublishWithCaller(kSvApiBCryptKeyDerivation, kSvApiCatCryptoTls,
                                (uint16_t)kSvEventFlagTlsSecretCaptured, (int32_t)status, &caller,
                                (uint64_t)derived_len, nss_label, (uint16_t)nss_label_len, keylog,
                                (uint16_t)pos, NULL, 0u);
      }
    } else if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiBCryptKeyDerivation, kSvApiCatCryptoTls, 0u, (int32_t)status,
                              &caller, (uint64_t)derived_len, NULL, 0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

static NTSTATUS WINAPI HookBCryptDeriveKey(_In_ PVOID h_shared_secret, _In_ LPCWSTR kdf,
                                           _In_opt_ SvBCryptBufferDesc* param_list,
                                           _Out_opt_ PUCHAR derived_key, _In_ ULONG cb_derived,
                                           _Out_ ULONG* pcb_result, _In_ ULONG flags) {
  SvBCryptDeriveKeyFn orig = (SvBCryptDeriveKeyFn)g_orig_bcrypt_derive_key;
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status =
      orig(h_shared_secret, kdf, param_list, derived_key, cb_derived, pcb_result, flags);

  uint32_t slot = 0u;
  if (NT_SUCCESS(status) && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char kdf_utf8[48] = {0};
    const uint16_t kdf_len =
        SvHookReadWideToUtf8((const uint16_t*)kdf, kdf_utf8, sizeof(kdf_utf8), NULL);

    uint32_t derived_len = cb_derived;
    if (pcb_result != NULL) {
      uint32_t r = 0u;
      if (SvSafeReadU32(pcb_result, &r) && r > 0u && r <= cb_derived) {
        derived_len = r;
      }
    }

    bool captured_tls12 = false;
    char keylog[224] = {0};
    size_t keylog_len = 0u;

    if (kdf_len == 7u && SvAsciiEqualsIgnoreCase(kdf_utf8, kdf_len, "TLS_PRF", 7u) &&
        param_list != NULL && derived_key != NULL && derived_len == 48u) {
      SvBCryptBufferDesc desc = {0};
      if (SvSafeCopyBytes(&desc, param_list, sizeof(desc)) && desc.pBuffers != NULL &&
          desc.cBuffers > 0u) {
        bool is_master = false;
        uint8_t seed[64] = {0};
        bool have_seed = false;
        const ULONG max_bufs = (desc.cBuffers <= 16u) ? desc.cBuffers : 16u;
        for (ULONG i = 0u; i < max_bufs; ++i) {
          SvBCryptBuffer buf = {0};
          if (!SvSafeCopyBytes(&buf, &desc.pBuffers[i], sizeof(buf))) {
            break;
          }
          if (buf.BufferType == kSvKdfTlsPrfLabel && buf.pvBuffer != NULL && buf.cbBuffer == 13u) {
            char lbl[13] = {0};
            if (SvSafeCopyBytes(lbl, buf.pvBuffer, 13u) && memcmp(lbl, "master secret", 13u) == 0) {
              is_master = true;
            }
          } else if (buf.BufferType == kSvKdfTlsPrfSeed && buf.pvBuffer != NULL &&
                     buf.cbBuffer == 64u) {
            if (SvSafeCopyBytes(seed, buf.pvBuffer, 64u)) {
              have_seed = true;
            }
          }
        }
        uint8_t ms[48] = {0};
        if (is_master && have_seed && SvSafeCopyBytes(ms, derived_key, 48u)) {
          memcpy(keylog, "CLIENT_RANDOM ", 14u);
          keylog_len = 14u;
          keylog_len += SvHexEncode(seed, 32u, keylog + keylog_len, sizeof(keylog) - keylog_len);
          if (keylog_len < sizeof(keylog)) {
            keylog[keylog_len++] = ' ';
          }
          if (keylog_len < sizeof(keylog)) {
            keylog_len += SvHexEncode(ms, 48u, keylog + keylog_len, sizeof(keylog) - keylog_len);
          }
          captured_tls12 = true;
        }
      }
    }

    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (captured_tls12) {
      SvHookPublishWithCaller(kSvApiBCryptDeriveKey, kSvApiCatCryptoTls,
                              (uint16_t)kSvEventFlagTlsSecretCaptured, (int32_t)status, &caller,
                              (uint64_t)derived_len, "TLS_PRF", 7u, keylog, (uint16_t)keylog_len,
                              NULL, 0u);
    } else if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiBCryptDeriveKey, kSvApiCatCryptoTls, 0u, (int32_t)status,
                              &caller, (uint64_t)derived_len, kdf_utf8, kdf_len, NULL, 0u, NULL,
                              0u);
    }
    SvReentrancyLeave(slot);
  }
  return status;
}

static NTSTATUS WINAPI HookBCryptEncrypt(_Inout_ PVOID h_key, _In_ PUCHAR input,
                                         _In_ ULONG cb_input, _In_opt_ VOID* padding_info,
                                         _Inout_opt_ PUCHAR iv, _In_ ULONG cb_iv,
                                         _Out_opt_ PUCHAR output, _In_ ULONG cb_output,
                                         _Out_ ULONG* pcb_result, _In_ ULONG flags) {
  SvBCryptEncryptFn orig = (SvBCryptEncryptFn)g_orig_bcrypt_encrypt;
  const void* ret_addr = _ReturnAddress();

  char preview[128] = {0};
  uint16_t plen = 0u;
  uint32_t slot = 0u;
  if (input != NULL && cb_input > 0u && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    plen = SvHookReadBufferPreview(input, cb_input, preview, sizeof(preview));
    SvReentrancyLeave(slot);
  }

  const NTSTATUS status =
      orig(h_key, input, cb_input, padding_info, iv, cb_iv, output, cb_output, pcb_result, flags);

  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiBCryptEncrypt, kSvApiCatCryptoTls, 0u, (int32_t)status, &caller,
                            (uint64_t)cb_input, preview, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return status;
}

static NTSTATUS WINAPI HookBCryptDecrypt(_Inout_ PVOID h_key, _In_ PUCHAR input,
                                         _In_ ULONG cb_input, _In_opt_ VOID* padding_info,
                                         _Inout_opt_ PUCHAR iv, _In_ ULONG cb_iv,
                                         _Out_opt_ PUCHAR output, _In_ ULONG cb_output,
                                         _Out_ ULONG* pcb_result, _In_ ULONG flags) {
  SvBCryptEncryptFn orig = (SvBCryptEncryptFn)g_orig_bcrypt_decrypt;
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status =
      orig(h_key, input, cb_input, padding_info, iv, cb_iv, output, cb_output, pcb_result, flags);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t out_len = cb_output;
    if (pcb_result != NULL) {
      uint32_t r = 0u;
      if (SvSafeReadU32(pcb_result, &r)) {
        out_len = r;
      }
    }
    char preview[128] = {0};
    uint16_t plen = 0u;
    if (NT_SUCCESS(status) && output != NULL && out_len > 0u) {
      plen = SvHookReadBufferPreview(output, out_len, preview, sizeof(preview));
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiBCryptDecrypt, kSvApiCatCryptoTls, 0u, (int32_t)status, &caller,
                            (uint64_t)out_len, preview, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return status;
}

static NTSTATUS WINAPI HookBCryptGenerateSymmetricKey(_Inout_ PVOID h_alg, _Out_ PVOID* ph_key,
                                                      _Out_opt_ PUCHAR key_obj,
                                                      _In_ ULONG cb_key_obj, _In_ PUCHAR secret,
                                                      _In_ ULONG cb_secret, _In_ ULONG flags) {
  SvBCryptGenerateSymmetricKeyFn orig = (SvBCryptGenerateSymmetricKeyFn)g_orig_bcrypt_gen_sym_key;
  const void* ret_addr = _ReturnAddress();
  const NTSTATUS status = orig(h_alg, ph_key, key_obj, cb_key_obj, secret, cb_secret, flags);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint8_t key_raw[32] = {0};
    char key_hex[64] = {0};
    uint16_t hex_len = 0u;
    if (secret != NULL && cb_secret > 0u) {
      const size_t n = (cb_secret < sizeof(key_raw)) ? cb_secret : sizeof(key_raw);
      if (SvSafeCopyBytes(key_raw, secret, n)) {
        hex_len = (uint16_t)SvHexEncode(key_raw, n, key_hex, sizeof(key_hex));
      }
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiBCryptGenerateSymmetricKey, kSvApiCatCryptoTls, 0u,
                            (int32_t)status, &caller, (uint64_t)cb_secret, key_hex, hex_len, NULL,
                            0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return status;
}

// ---------------------------------------------------------------------------
// NCrypt / Schannel Packet & CAPI / DPAPI / Cert Hooks
// ---------------------------------------------------------------------------

static LONG WINAPI HookSslEncryptPacket(_In_ ULONG_PTR h_provider, _Inout_ ULONG_PTR h_key,
                                        _In_ PBYTE input, _In_ DWORD cb_input, _Out_ PBYTE output,
                                        _In_ DWORD cb_output, _Out_ DWORD* pcb_result,
                                        _In_ ULONGLONG seq_num, _In_ DWORD content_type,
                                        _In_ DWORD flags) {
  SvSslEncryptPacketFn orig = (SvSslEncryptPacketFn)g_orig_ssl_encrypt_packet;
  const void* ret_addr = _ReturnAddress();

  char preview[160] = {0};
  uint16_t plen = 0u;
  uint32_t slot = 0u;
  if (input != NULL && cb_input > 0u && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    plen = SvHookReadBufferPreview(input, cb_input, preview, sizeof(preview));
    SvReentrancyLeave(slot);
  }

  const LONG st = orig(h_provider, h_key, input, cb_input, output, cb_output, pcb_result, seq_num,
                       content_type, flags);

  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiSslEncryptPacket, kSvApiCatCryptoTls, 0u, (int32_t)st, &caller,
                            (uint64_t)cb_input, preview, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return st;
}

static LONG WINAPI HookSslDecryptPacket(_In_ ULONG_PTR h_provider, _Inout_ ULONG_PTR h_key,
                                        _In_ PBYTE input, _In_ DWORD cb_input, _Out_ PBYTE output,
                                        _In_ DWORD cb_output, _Out_ DWORD* pcb_result,
                                        _In_ ULONGLONG seq_num, _In_ DWORD flags) {
  SvSslDecryptPacketFn orig = (SvSslDecryptPacketFn)g_orig_ssl_decrypt_packet;
  const void* ret_addr = _ReturnAddress();
  const LONG st =
      orig(h_provider, h_key, input, cb_input, output, cb_output, pcb_result, seq_num, flags);

  uint32_t slot = 0u;
  if (st == 0 && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t out_len = 0u;
    if (pcb_result != NULL) {
      (void)SvSafeReadU32(pcb_result, &out_len);
    }
    char preview[160] = {0};
    uint16_t plen = 0u;
    if (output != NULL && out_len > 0u) {
      plen = SvHookReadBufferPreview(output, out_len, preview, sizeof(preview));
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiSslDecryptPacket, kSvApiCatCryptoTls, 0u, (int32_t)st, &caller,
                            (uint64_t)out_len, preview, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return st;
}

static LONG WINAPI HookNCryptOpenKey(_In_ ULONG_PTR h_provider, _Out_ ULONG_PTR* ph_key,
                                     _In_ LPCWSTR key_name, _In_ DWORD legacy_spec,
                                     _In_ DWORD flags) {
  SvNCryptOpenKeyFn orig = (SvNCryptOpenKeyFn)g_orig_ncrypt_open_key;
  const void* ret_addr = _ReturnAddress();
  const LONG st = orig(h_provider, ph_key, key_name, legacy_spec, flags);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char name[160] = {0};
    const uint16_t nlen = SvHookReadWideToUtf8((const uint16_t*)key_name, name, sizeof(name), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiNCryptOpenKey, kSvApiCatCryptoTls, 0u, (int32_t)st, &caller,
                            (uint64_t)flags, name, nlen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return st;
}

static LONG WINAPI HookNCryptDecrypt(_In_ ULONG_PTR h_key, _In_ PBYTE input, _In_ DWORD cb_input,
                                     _In_opt_ VOID* padding_info, _Out_opt_ PBYTE output,
                                     _In_ DWORD cb_output, _Out_ DWORD* pcb_result,
                                     _In_ DWORD flags) {
  SvNCryptDecryptFn orig = (SvNCryptDecryptFn)g_orig_ncrypt_decrypt;
  const void* ret_addr = _ReturnAddress();
  const LONG st = orig(h_key, input, cb_input, padding_info, output, cb_output, pcb_result, flags);

  uint32_t slot = 0u;
  if (st == 0 && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t out_len = cb_output;
    if (pcb_result != NULL) {
      (void)SvSafeReadU32(pcb_result, &out_len);
    }
    char preview[128] = {0};
    const uint16_t plen = (output != NULL && out_len > 0u)
                              ? SvHookReadBufferPreview(output, out_len, preview, sizeof(preview))
                              : 0u;
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiNCryptDecrypt, kSvApiCatCryptoTls, 0u, (int32_t)st, &caller,
                            (uint64_t)out_len, preview, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return st;
}

static BOOL WINAPI HookCryptEncrypt(_In_ ULONG_PTR h_key, _In_ ULONG_PTR h_hash, _In_ BOOL final,
                                    _In_ DWORD flags, _Inout_opt_ BYTE* data,
                                    _Inout_ DWORD* data_len, _In_ DWORD buf_len) {
  SvCryptEncryptFn orig = (SvCryptEncryptFn)g_orig_crypt_encrypt;
  const void* ret_addr = _ReturnAddress();

  char preview[128] = {0};
  uint16_t plen = 0u;
  uint32_t in_len = 0u;
  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    if (data_len != NULL && SvSafeReadU32(data_len, &in_len) && data != NULL && in_len > 0u) {
      plen = SvHookReadBufferPreview(data, in_len, preview, sizeof(preview));
    }
    SvReentrancyLeave(slot);
  }

  const BOOL ok = orig(h_key, h_hash, final, flags, data, data_len, buf_len);

  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiCryptEncrypt, kSvApiCatCryptoTls, 0u, ok ? 1 : 0, &caller,
                            (uint64_t)in_len, preview, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookCryptDecrypt(_In_ ULONG_PTR h_key, _In_ ULONG_PTR h_hash, _In_ BOOL final,
                                    _In_ DWORD flags, _Inout_ BYTE* data, _Inout_ DWORD* data_len) {
  SvCryptDecryptFn orig = (SvCryptDecryptFn)g_orig_crypt_decrypt;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(h_key, h_hash, final, flags, data, data_len);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t out_len = 0u;
    char preview[128] = {0};
    uint16_t plen = 0u;
    if (ok && data_len != NULL && SvSafeReadU32(data_len, &out_len) && data != NULL &&
        out_len > 0u) {
      plen = SvHookReadBufferPreview(data, out_len, preview, sizeof(preview));
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiCryptDecrypt, kSvApiCatCryptoTls, 0u, ok ? 1 : 0, &caller,
                            (uint64_t)out_len, preview, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookCryptUnprotectData(_In_ SvCryptoBlob* data_in, _Out_opt_ LPWSTR* data_descr,
                                          _In_opt_ SvCryptoBlob* opt_entropy,
                                          _In_opt_ PVOID reserved, _In_opt_ PVOID prompt_struct,
                                          _In_ DWORD flags, _Out_ SvCryptoBlob* data_out) {
  SvCryptUnprotectDataFn orig = (SvCryptUnprotectDataFn)g_orig_crypt_unprotect_data;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(data_in, data_descr, opt_entropy, reserved, prompt_struct, flags, data_out);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char preview[160] = {0};
    uint16_t plen = 0u;
    uint32_t out_len = 0u;
    if (ok && data_out != NULL) {
      SvCryptoBlob out_blob = {0};
      if (SvSafeCopyBytes(&out_blob, data_out, sizeof(out_blob)) && out_blob.pbData != NULL &&
          out_blob.cbData > 0u) {
        out_len = out_blob.cbData;
        plen = SvHookReadBufferPreview(out_blob.pbData, out_blob.cbData, preview, sizeof(preview));
      }
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiCryptUnprotectData, kSvApiCatCryptoTls, 0u, ok ? 1 : 0, &caller,
                            (uint64_t)out_len, preview, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookCryptProtectData(_In_ SvCryptoBlob* data_in, _In_opt_ LPCWSTR data_descr,
                                        _In_opt_ SvCryptoBlob* opt_entropy, _In_opt_ PVOID reserved,
                                        _In_opt_ PVOID prompt_struct, _In_ DWORD flags,
                                        _Out_ SvCryptoBlob* data_out) {
  SvCryptProtectDataFn orig = (SvCryptProtectDataFn)g_orig_crypt_protect_data;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(data_in, data_descr, opt_entropy, reserved, prompt_struct, flags, data_out);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char descr[128] = {0};
    const uint16_t dlen =
        SvHookReadWideToUtf8((const uint16_t*)data_descr, descr, sizeof(descr), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiCryptProtectData, kSvApiCatCryptoTls, 0u, ok ? 1 : 0, &caller,
                            (uint64_t)flags, descr, dlen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookCryptAcquireContextW(_Out_ ULONG_PTR* ph_prov, _In_opt_ LPCWSTR container,
                                            _In_opt_ LPCWSTR provider, _In_ DWORD prov_type,
                                            _In_ DWORD flags) {
  SvCryptAcquireContextWFn orig = (SvCryptAcquireContextWFn)g_orig_crypt_acquire_ctx_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(ph_prov, container, provider, prov_type, flags);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char prov_utf8[128] = {0};
    const uint16_t plen =
        SvHookReadWideToUtf8((const uint16_t*)provider, prov_utf8, sizeof(prov_utf8), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiCryptAcquireContextW, kSvApiCatCryptoTls, 0u, ok ? 1 : 0,
                              &caller, ((uint64_t)prov_type << 32) | (uint64_t)flags, prov_utf8,
                              plen, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookCryptHashData(_In_ ULONG_PTR h_hash, _In_ const BYTE* data,
                                     _In_ DWORD data_len, _In_ DWORD flags) {
  SvCryptHashDataFn orig = (SvCryptHashDataFn)g_orig_crypt_hash_data;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(h_hash, data, data_len, flags);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      char preview[128] = {0};
      const uint16_t plen = SvHookReadBufferPreview(data, data_len, preview, sizeof(preview));
      SvHookPublishWithCaller(kSvApiCryptHashData, kSvApiCatCryptoTls, 0u, ok ? 1 : 0, &caller,
                              (uint64_t)data_len, preview, plen, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookCryptImportKey(_In_ ULONG_PTR h_prov, _In_ const BYTE* data,
                                      _In_ DWORD data_len, _In_ ULONG_PTR h_pub_key,
                                      _In_ DWORD flags, _Out_ ULONG_PTR* ph_key) {
  SvCryptImportKeyFn orig = (SvCryptImportKeyFn)g_orig_crypt_import_key;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(h_prov, data, data_len, h_pub_key, flags, ph_key);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char preview[128] = {0};
    const uint16_t plen = SvHookReadBufferPreview(data, data_len, preview, sizeof(preview));
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiCryptImportKey, kSvApiCatCryptoTls, 0u, ok ? 1 : 0, &caller,
                            (uint64_t)data_len, preview, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static PVOID WINAPI HookCertOpenSystemStoreW(_In_ ULONG_PTR h_prov,
                                             _In_ LPCWSTR subsystem_protocol) {
  SvCertOpenSystemStoreWFn orig = (SvCertOpenSystemStoreWFn)g_orig_cert_open_sys_store_w;
  const void* ret_addr = _ReturnAddress();
  PVOID store = orig(h_prov, subsystem_protocol);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char store_name[96] = {0};
    const uint16_t slen = SvHookReadWideToUtf8((const uint16_t*)subsystem_protocol, store_name,
                                               sizeof(store_name), NULL);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiCertOpenSystemStoreW, kSvApiCatCryptoTls, 0u,
                            (store != NULL) ? 1 : 0, &caller, 0u, store_name, slen, NULL, 0u, NULL,
                            0u);
    SvReentrancyLeave(slot);
  }
  return store;
}

static BOOL WINAPI HookCertAddEncodedCertificateToStore(
    _In_opt_ PVOID cert_store, _In_ DWORD encoding_type, _In_ const BYTE* cert_encoded,
    _In_ DWORD cb_cert_encoded, _In_ DWORD add_disposition, _Out_opt_ PVOID* cert_context) {
  SvCertAddEncodedCertificateToStoreFn orig =
      (SvCertAddEncodedCertificateToStoreFn)g_orig_cert_add_encoded_cert;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok =
      orig(cert_store, encoding_type, cert_encoded, cb_cert_encoded, add_disposition, cert_context);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiCertAddEncodedCertificateToStore, kSvApiCatCryptoTls, 0u,
                            ok ? 1 : 0, &caller, (uint64_t)cb_cert_encoded, NULL, 0u, NULL, 0u,
                            NULL, 0u);
    if (ok && caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(
          kSvSignalRogueRootCertInstall, kSvSeverityHigh, 85u, caller.trust_tier, caller.caller_rva,
          (uint64_t)cb_cert_encoded, "CertAddEncodedCertificateToStore called by app", 46u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

// ---------------------------------------------------------------------------
// OpenSSL / BoringSSL Dynamic Export Hooks (__cdecl)
// ---------------------------------------------------------------------------

static int __cdecl HookSslWrite(_In_ void* ssl, _In_ const void* buf, _In_ int num) {
  SvSslWriteFn orig = (SvSslWriteFn)g_orig_ssl_write;
  const void* ret_addr = _ReturnAddress();
  const int res = orig(ssl, buf, num);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char preview[192] = {0};
    const uint16_t plen = (buf != NULL && num > 0)
                              ? SvHookReadBufferPreview(buf, (size_t)num, preview, sizeof(preview))
                              : 0u;
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiOpenSslWrite, kSvApiCatCryptoTls, 0u, (int32_t)res, &caller,
                            (uint64_t)(num > 0 ? (uint32_t)num : 0u), preview, plen, NULL, 0u, NULL,
                            0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int __cdecl HookSslRead(_In_ void* ssl, _Out_ void* buf, _In_ int num) {
  SvSslReadFn orig = (SvSslReadFn)g_orig_ssl_read;
  const void* ret_addr = _ReturnAddress();
  const int res = orig(ssl, buf, num);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char preview[192] = {0};
    const uint16_t plen = (res > 0 && buf != NULL)
                              ? SvHookReadBufferPreview(buf, (size_t)res, preview, sizeof(preview))
                              : 0u;
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiOpenSslRead, kSvApiCatCryptoTls, 0u, (int32_t)res, &caller,
                            (uint64_t)(res > 0 ? (uint32_t)res : 0u), preview, plen, NULL, 0u, NULL,
                            0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int __cdecl HookSslWriteEx(_In_ void* ssl, _In_ const void* buf, _In_ size_t num,
                                  _Out_opt_ size_t* written) {
  SvSslWriteExFn orig = (SvSslWriteExFn)g_orig_ssl_write_ex;
  const void* ret_addr = _ReturnAddress();
  const int res = orig(ssl, buf, num, written);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char preview[192] = {0};
    const uint16_t plen = (buf != NULL && num > 0u)
                              ? SvHookReadBufferPreview(buf, num, preview, sizeof(preview))
                              : 0u;
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiOpenSslWriteEx, kSvApiCatCryptoTls, 0u, (int32_t)res, &caller,
                            (uint64_t)num, preview, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int __cdecl HookSslReadEx(_In_ void* ssl, _Out_ void* buf, _In_ size_t num,
                                 _Out_opt_ size_t* readbytes) {
  SvSslReadExFn orig = (SvSslReadExFn)g_orig_ssl_read_ex;
  const void* ret_addr = _ReturnAddress();
  const int res = orig(ssl, buf, num, readbytes);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    size_t got = 0u;
    if (res == 1 && readbytes != NULL) {
      (void)SvSafeCopyBytes(&got, readbytes, sizeof(got));
    }
    char preview[192] = {0};
    const uint16_t plen = (got > 0u && buf != NULL)
                              ? SvHookReadBufferPreview(buf, got, preview, sizeof(preview))
                              : 0u;
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiOpenSslReadEx, kSvApiCatCryptoTls, 0u, (int32_t)res, &caller,
                            (uint64_t)got, preview, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int __cdecl HookSslConnect(_In_ void* ssl) {
  SvSslConnectFn orig = (SvSslConnectFn)g_orig_ssl_connect;
  const void* ret_addr = _ReturnAddress();
  const int res = orig(ssl);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiOpenSslConnect, kSvApiCatCryptoTls, 0u, (int32_t)res, &caller,
                            (uint64_t)(uintptr_t)ssl, NULL, 0u, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static long __cdecl HookSslSetTlsextHostName(_In_ void* ssl, _In_opt_ const char* name) {
  SvSslSetTlsextHostNameFn orig = (SvSslSetTlsextHostNameFn)g_orig_ssl_set_sni;
  const void* ret_addr = _ReturnAddress();
  const long res = orig(ssl, name);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char sni[192] = {0};
    uint16_t flags = 0u;
    const uint16_t slen = SvHookReadAnsiToUtf8(name, sni, sizeof(sni), &flags);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiOpenSslSetSni, kSvApiCatCryptoTls, flags, (int32_t)res, &caller,
                            0u, sni, slen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static long __cdecl HookSslCtrl(_In_ void* ssl, _In_ int cmd, _In_ long larg, _In_opt_ void* parg) {
  SvSslCtrlFn orig = (SvSslCtrlFn)g_orig_ssl_ctrl;
  const void* ret_addr = _ReturnAddress();
  const long res = orig(ssl, cmd, larg, parg);

  uint32_t slot = 0u;
  if (cmd == kSvSslCtrlSetTlsextHostname && parg != NULL && SvRingIsActive() &&
      SvReentrancyEnter(&slot)) {
    char sni[192] = {0};
    uint16_t flags = 0u;
    const uint16_t slen = SvHookReadAnsiToUtf8((const char*)parg, sni, sizeof(sni), &flags);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiOpenSslSetSni, kSvApiCatCryptoTls, flags, (int32_t)res, &caller,
                            (uint64_t)(uint32_t)cmd, sni, slen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int __cdecl HookEvpEncryptUpdate(_In_ void* ctx, _Out_ uint8_t* out, _Out_ int* outl,
                                        _In_ const uint8_t* in, _In_ int inl) {
  SvEvpCryptUpdateFn orig = (SvEvpCryptUpdateFn)g_orig_evp_encrypt_update;
  const void* ret_addr = _ReturnAddress();

  char preview[128] = {0};
  uint16_t plen = 0u;
  uint32_t slot = 0u;
  if (in != NULL && inl > 0 && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    plen = SvHookReadBufferPreview(in, (size_t)inl, preview, sizeof(preview));
    SvReentrancyLeave(slot);
  }

  const int res = orig(ctx, out, outl, in, inl);

  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiOpenSslEvpEncryptUpdate, kSvApiCatCryptoTls, 0u, (int32_t)res,
                            &caller, (uint64_t)(inl > 0 ? (uint32_t)inl : 0u), preview, plen, NULL,
                            0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int __cdecl HookEvpDecryptUpdate(_In_ void* ctx, _Out_ uint8_t* out, _Out_ int* outl,
                                        _In_ const uint8_t* in, _In_ int inl) {
  SvEvpCryptUpdateFn orig = (SvEvpCryptUpdateFn)g_orig_evp_decrypt_update;
  const void* ret_addr = _ReturnAddress();
  const int res = orig(ctx, out, outl, in, inl);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t out_n = 0u;
    if (res == 1 && outl != NULL) {
      (void)SvSafeReadU32(outl, &out_n);
    }
    char preview[128] = {0};
    const uint16_t plen = (out != NULL && out_n > 0u)
                              ? SvHookReadBufferPreview(out, out_n, preview, sizeof(preview))
                              : 0u;
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiOpenSslEvpDecryptUpdate, kSvApiCatCryptoTls, 0u, (int32_t)res,
                            &caller, (uint64_t)out_n, preview, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

// ---------------------------------------------------------------------------
// Mozilla NSS / NSPR Dynamic Export Hooks (__cdecl)
// ---------------------------------------------------------------------------

static int32_t __cdecl HookPrWrite(_In_ void* fd, _In_ const void* buf, _In_ int32_t amount) {
  SvPrWriteFn orig = (SvPrWriteFn)g_orig_pr_write;
  const void* ret_addr = _ReturnAddress();
  const int32_t res = orig(fd, buf, amount);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char preview[192] = {0};
    const uint16_t plen =
        (buf != NULL && amount > 0)
            ? SvHookReadBufferPreview(buf, (size_t)amount, preview, sizeof(preview))
            : 0u;
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiNssPrWrite, kSvApiCatCryptoTls, 0u, res, &caller,
                            (uint64_t)(amount > 0 ? (uint32_t)amount : 0u), preview, plen, NULL, 0u,
                            NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int32_t __cdecl HookPrRead(_In_ void* fd, _Out_ void* buf, _In_ int32_t amount) {
  SvPrReadFn orig = (SvPrReadFn)g_orig_pr_read;
  const void* ret_addr = _ReturnAddress();
  const int32_t res = orig(fd, buf, amount);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char preview[192] = {0};
    const uint16_t plen = (res > 0 && buf != NULL)
                              ? SvHookReadBufferPreview(buf, (size_t)res, preview, sizeof(preview))
                              : 0u;
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiNssPrRead, kSvApiCatCryptoTls, 0u, res, &caller,
                            (uint64_t)(res > 0 ? (uint32_t)res : 0u), preview, plen, NULL, 0u, NULL,
                            0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int32_t __cdecl HookPrSend(_In_ void* fd, _In_ const void* buf, _In_ int32_t amount,
                                  _In_ int32_t flags, _In_ uint32_t timeout) {
  SvPrSendFn orig = (SvPrSendFn)g_orig_pr_send;
  const void* ret_addr = _ReturnAddress();
  const int32_t res = orig(fd, buf, amount, flags, timeout);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char preview[192] = {0};
    const uint16_t plen =
        (buf != NULL && amount > 0)
            ? SvHookReadBufferPreview(buf, (size_t)amount, preview, sizeof(preview))
            : 0u;
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiNssPrSend, kSvApiCatCryptoTls, 0u, res, &caller,
                            (uint64_t)(amount > 0 ? (uint32_t)amount : 0u), preview, plen, NULL, 0u,
                            NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int32_t __cdecl HookPrRecv(_In_ void* fd, _Out_ void* buf, _In_ int32_t amount,
                                  _In_ int32_t flags, _In_ uint32_t timeout) {
  SvPrRecvFn orig = (SvPrRecvFn)g_orig_pr_recv;
  const void* ret_addr = _ReturnAddress();
  const int32_t res = orig(fd, buf, amount, flags, timeout);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char preview[192] = {0};
    const uint16_t plen = (res > 0 && buf != NULL)
                              ? SvHookReadBufferPreview(buf, (size_t)res, preview, sizeof(preview))
                              : 0u;
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiNssPrRecv, kSvApiCatCryptoTls, 0u, res, &caller,
                            (uint64_t)(res > 0 ? (uint32_t)res : 0u), preview, plen, NULL, 0u, NULL,
                            0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static void* __cdecl HookSslImportFd(_In_opt_ void* model, _In_ void* fd) {
  SvSslImportFdFn orig = (SvSslImportFdFn)g_orig_ssl_import_fd;
  const void* ret_addr = _ReturnAddress();
  void* res = orig(model, fd);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiNssSslImportFd, kSvApiCatCryptoTls, 0u, (res != NULL) ? 1 : 0,
                            &caller, (uint64_t)(uintptr_t)fd, NULL, 0u, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int __cdecl HookPk11Encrypt(_In_ void* sym_key, _In_ uint32_t mechanism,
                                   _In_opt_ void* param, _Out_ uint8_t* out,
                                   _Out_ uint32_t* out_len, _In_ uint32_t max_out,
                                   _In_ const uint8_t* data, _In_ uint32_t data_len) {
  SvPk11CryptFn orig = (SvPk11CryptFn)g_orig_pk11_encrypt;
  const void* ret_addr = _ReturnAddress();
  const int res = orig(sym_key, mechanism, param, out, out_len, max_out, data, data_len);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char preview[128] = {0};
    const uint16_t plen = SvHookReadBufferPreview(data, data_len, preview, sizeof(preview));
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiNssPk11Encrypt, kSvApiCatCryptoTls, 0u, (int32_t)res, &caller,
                            ((uint64_t)mechanism << 32) | (uint64_t)data_len, preview, plen, NULL,
                            0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int __cdecl HookPk11Decrypt(_In_ void* sym_key, _In_ uint32_t mechanism,
                                   _In_opt_ void* param, _Out_ uint8_t* out,
                                   _Out_ uint32_t* out_len, _In_ uint32_t max_out,
                                   _In_ const uint8_t* data, _In_ uint32_t data_len) {
  SvPk11CryptFn orig = (SvPk11CryptFn)g_orig_pk11_decrypt;
  const void* ret_addr = _ReturnAddress();
  const int res = orig(sym_key, mechanism, param, out, out_len, max_out, data, data_len);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t dec_len = 0u;
    if (out_len != NULL) {
      (void)SvSafeReadU32(out_len, &dec_len);
    }
    char preview[128] = {0};
    const uint16_t plen = (out != NULL && dec_len > 0u)
                              ? SvHookReadBufferPreview(out, dec_len, preview, sizeof(preview))
                              : 0u;
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiNssPk11Decrypt, kSvApiCatCryptoTls, 0u, (int32_t)res, &caller,
                            ((uint64_t)mechanism << 32) | (uint64_t)dec_len, preview, plen, NULL,
                            0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

// ---------------------------------------------------------------------------
// Catalog Registration Tables
// ---------------------------------------------------------------------------

static const SvHookSpec kSvBcryptSpecs[] = {
    {"BCryptHashData", "bcrypt!BCryptHashData", (void*)HookBCryptHashData, &g_orig_bcrypt_hash_data,
     false},
    {"BCryptKeyDerivation", "bcrypt!BCryptKeyDerivation", (void*)HookBCryptKeyDerivation,
     &g_orig_bcrypt_key_derivation, false},
    {"BCryptDeriveKey", "bcrypt!BCryptDeriveKey", (void*)HookBCryptDeriveKey,
     &g_orig_bcrypt_derive_key, false},
    {"BCryptEncrypt", "bcrypt!BCryptEncrypt", (void*)HookBCryptEncrypt, &g_orig_bcrypt_encrypt,
     false},
    {"BCryptDecrypt", "bcrypt!BCryptDecrypt", (void*)HookBCryptDecrypt, &g_orig_bcrypt_decrypt,
     false},
    {"BCryptGenerateSymmetricKey", "bcrypt!BCryptGenerateSymmetricKey",
     (void*)HookBCryptGenerateSymmetricKey, &g_orig_bcrypt_gen_sym_key, false},
};

static const SvHookSpec kSvNcryptSpecs[] = {
    {"SslEncryptPacket", "ncrypt!SslEncryptPacket", (void*)HookSslEncryptPacket,
     &g_orig_ssl_encrypt_packet, false},
    {"SslDecryptPacket", "ncrypt!SslDecryptPacket", (void*)HookSslDecryptPacket,
     &g_orig_ssl_decrypt_packet, false},
    {"NCryptOpenKey", "ncrypt!NCryptOpenKey", (void*)HookNCryptOpenKey, &g_orig_ncrypt_open_key,
     false},
    {"NCryptDecrypt", "ncrypt!NCryptDecrypt", (void*)HookNCryptDecrypt, &g_orig_ncrypt_decrypt,
     false},
};

static const SvHookSpec kSvCrypt32Specs[] = {
    {"CryptUnprotectData", "crypt32!CryptUnprotectData", (void*)HookCryptUnprotectData,
     &g_orig_crypt_unprotect_data, false},
    {"CryptProtectData", "crypt32!CryptProtectData", (void*)HookCryptProtectData,
     &g_orig_crypt_protect_data, false},
    {"CertOpenSystemStoreW", "crypt32!CertOpenSystemStoreW", (void*)HookCertOpenSystemStoreW,
     &g_orig_cert_open_sys_store_w, false},
    {"CertAddEncodedCertificateToStore", "crypt32!CertAddEncodedCertificateToStore",
     (void*)HookCertAddEncodedCertificateToStore, &g_orig_cert_add_encoded_cert, false},
};

static const SvHookSpec kSvCapiSpecs[] = {
    {"CryptEncrypt", "cryptsp!CryptEncrypt", (void*)HookCryptEncrypt, &g_orig_crypt_encrypt, false},
    {"CryptDecrypt", "cryptsp!CryptDecrypt", (void*)HookCryptDecrypt, &g_orig_crypt_decrypt, false},
    {"CryptAcquireContextW", "cryptsp!CryptAcquireContextW", (void*)HookCryptAcquireContextW,
     &g_orig_crypt_acquire_ctx_w, false},
    {"CryptHashData", "cryptsp!CryptHashData", (void*)HookCryptHashData, &g_orig_crypt_hash_data,
     false},
    {"CryptImportKey", "cryptsp!CryptImportKey", (void*)HookCryptImportKey,
     &g_orig_crypt_import_key, false},
};

static const SvHookSpec kSvOpenSslSpecs[] = {
    {"SSL_write", "openssl!SSL_write", (void*)HookSslWrite, &g_orig_ssl_write, false},
    {"SSL_read", "openssl!SSL_read", (void*)HookSslRead, &g_orig_ssl_read, false},
    {"SSL_write_ex", "openssl!SSL_write_ex", (void*)HookSslWriteEx, &g_orig_ssl_write_ex, false},
    {"SSL_read_ex", "openssl!SSL_read_ex", (void*)HookSslReadEx, &g_orig_ssl_read_ex, false},
    {"SSL_connect", "openssl!SSL_connect", (void*)HookSslConnect, &g_orig_ssl_connect, false},
    {"SSL_set_tlsext_host_name", "openssl!SSL_set_tlsext_host_name",
     (void*)HookSslSetTlsextHostName, &g_orig_ssl_set_sni, false},
    {"SSL_ctrl", "openssl!SSL_ctrl", (void*)HookSslCtrl, &g_orig_ssl_ctrl, false},
    {"EVP_EncryptUpdate", "openssl!EVP_EncryptUpdate", (void*)HookEvpEncryptUpdate,
     &g_orig_evp_encrypt_update, false},
    {"EVP_DecryptUpdate", "openssl!EVP_DecryptUpdate", (void*)HookEvpDecryptUpdate,
     &g_orig_evp_decrypt_update, false},
};

static const SvHookSpec kSvNssSpecs[] = {
    {"PR_Write", "nss!PR_Write", (void*)HookPrWrite, &g_orig_pr_write, false},
    {"PR_Read", "nss!PR_Read", (void*)HookPrRead, &g_orig_pr_read, false},
    {"PR_Send", "nss!PR_Send", (void*)HookPrSend, &g_orig_pr_send, false},
    {"PR_Recv", "nss!PR_Recv", (void*)HookPrRecv, &g_orig_pr_recv, false},
    {"SSL_ImportFD", "nss!SSL_ImportFD", (void*)HookSslImportFd, &g_orig_ssl_import_fd, false},
    {"PK11_Encrypt", "nss!PK11_Encrypt", (void*)HookPk11Encrypt, &g_orig_pk11_encrypt, false},
    {"PK11_Decrypt", "nss!PK11_Decrypt", (void*)HookPk11Decrypt, &g_orig_pk11_decrypt, false},
};

_Use_decl_annotations_ void SvHooksCryptoTlsGetSpecs(SvModuleId mod_id,
                                                     const SvHookSpec** out_specs,
                                                     size_t* out_count) {
  *out_specs = NULL;
  *out_count = 0u;
  if (mod_id == kSvModBcrypt) {
    *out_specs = kSvBcryptSpecs;
    *out_count = sizeof(kSvBcryptSpecs) / sizeof(kSvBcryptSpecs[0]);
  } else if (mod_id == kSvModNcrypt) {
    *out_specs = kSvNcryptSpecs;
    *out_count = sizeof(kSvNcryptSpecs) / sizeof(kSvNcryptSpecs[0]);
  } else if (mod_id == kSvModCrypt32) {
    *out_specs = kSvCrypt32Specs;
    *out_count = sizeof(kSvCrypt32Specs) / sizeof(kSvCrypt32Specs[0]);
  } else if (mod_id == kSvModCryptsp || mod_id == kSvModAdvapi32) {
    *out_specs = kSvCapiSpecs;
    *out_count = sizeof(kSvCapiSpecs) / sizeof(kSvCapiSpecs[0]);
  } else if (mod_id == kSvModOpenSsl) {
    *out_specs = kSvOpenSslSpecs;
    *out_count = sizeof(kSvOpenSslSpecs) / sizeof(kSvOpenSslSpecs[0]);
  } else if (mod_id == kSvModNss) {
    *out_specs = kSvNssSpecs;
    *out_count = sizeof(kSvNssSpecs) / sizeof(kSvNssSpecs[0]);
  }
}
