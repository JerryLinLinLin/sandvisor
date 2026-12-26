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
#include "sv_tlv_encoder.h"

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

typedef struct SvSecBuffer {
  uint32_t cb_buffer;
  uint32_t buffer_type;
  void* pv_buffer;
} SvSecBuffer;

typedef struct SvSecBufferDesc {
  uint32_t ul_version;
  uint32_t c_buffers;
  SvSecBuffer* p_buffers;
} SvSecBufferDesc;

_Static_assert(sizeof(SvSecBuffer) == (sizeof(void*) == 8u ? 16u : 12u),
               "SvSecBuffer layout must match SSPI SecBuffer");
_Static_assert(offsetof(SvSecBuffer, pv_buffer) == 8u, "SvSecBuffer.pv_buffer offset must be 8");
_Static_assert(sizeof(SvSecBufferDesc) == (sizeof(void*) == 8u ? 16u : 12u),
               "SvSecBufferDesc layout must match SSPI SecBufferDesc");
_Static_assert(offsetof(SvSecBufferDesc, p_buffers) == 8u,
               "SvSecBufferDesc.p_buffers offset must be 8");

enum {
  kSvKdfTlsPrfLabel = 0x0Cu,
  kSvKdfTlsPrfSeed = 0x0Du,
  kSvKdfHkdfInfo = 0x14u,
  kSvSslCtrlSetTlsextHostname = 55,
  kSvTlsStateSlots = 64u,
  kSvRootCertStoreSlots = 16u,
  kSvSecBufferData = 1u,
  kSvSecBufferTypeMask = 0x0FFFFFFFu,
  kSvCertSystemStoreRelocateFlag = 0x80000000u,
  kSvNCryptUnprotectNoDecryptFlag = 0x00000001u,
};

static volatile uint64_t g_root_cert_stores[kSvRootCertStoreSlots];
static volatile uint32_t g_root_cert_store_cursor = 0u;

static bool IsTrustedRootStoreName(_In_reads_(len) const char* name, _In_ size_t len) {
  return SvAsciiEqualsIgnoreCase(name, len, "Root", 4u) ||
         SvAsciiEqualsIgnoreCase(name, len, "AuthRoot", 8u) ||
         SvAsciiEqualsIgnoreCase(name, len, "TrustedPublisher", 16u);
}

static void RecordRootCertStoreHandle(_In_opt_ PVOID store) {
  if (store == NULL) {
    return;
  }
  const uint64_t raw = (uint64_t)(uintptr_t)store;
  for (uint32_t i = 0u; i < kSvRootCertStoreSlots; ++i) {
    if (SvAtomicLoadU64(&g_root_cert_stores[i]) == raw) {
      return;
    }
  }
  const uint32_t idx =
      (SvAtomicIncrementU32(&g_root_cert_store_cursor) - 1u) & (kSvRootCertStoreSlots - 1u);
  SvAtomicStoreU64(&g_root_cert_stores[idx], raw);
}

static void RemoveRootCertStoreHandle(_In_opt_ PVOID store) {
  if (store == NULL) {
    return;
  }
  const uint64_t raw = (uint64_t)(uintptr_t)store;
  for (uint32_t i = 0u; i < kSvRootCertStoreSlots; ++i) {
    if (SvAtomicLoadU64(&g_root_cert_stores[i]) == raw) {
      (void)SvAtomicCompareExchangeU64(&g_root_cert_stores[i], 0u, raw);
    }
  }
}

static bool IsTrackedRootCertStoreHandle(_In_opt_ PVOID store) {
  if (store == NULL) {
    return false;
  }
  const uint64_t raw = (uint64_t)(uintptr_t)store;
  for (uint32_t i = 0u; i < kSvRootCertStoreSlots; ++i) {
    if (SvAtomicLoadU64(&g_root_cert_stores[i]) == raw) {
      return true;
    }
  }
  return false;
}

_Success_(return) static bool FindSecBufferData(_In_opt_ const SvSecBufferDesc* desc_ptr,
                                                _Outptr_result_maybenull_ const void** out_ptr,
                                                _Out_ uint32_t* out_len) {
  *out_ptr = NULL;
  *out_len = 0u;
  if (desc_ptr == NULL) {
    return false;
  }
  SvSecBufferDesc desc = {0};
  if (!SvSafeCopyBytes(&desc, desc_ptr, sizeof(desc)) || desc.p_buffers == NULL ||
      desc.c_buffers == 0u) {
    return false;
  }
  const uint32_t max_bufs = (desc.c_buffers <= 16u) ? desc.c_buffers : 16u;
  for (uint32_t i = 0u; i < max_bufs; ++i) {
    SvSecBuffer buf = {0};
    if (!SvSafeCopyBytes(&buf, &desc.p_buffers[i], sizeof(buf))) {
      return false;
    }
    if ((buf.buffer_type & kSvSecBufferTypeMask) == kSvSecBufferData && buf.pv_buffer != NULL &&
        buf.cb_buffer > 0u) {
      *out_ptr = buf.pv_buffer;
      *out_len = buf.cb_buffer;
      return true;
    }
  }
  return false;
}

__declspec(noinline) static bool IsCryptoCallbackUnbackedExec(_In_opt_ const void* addr) {
  if (addr == NULL) {
    return false;
  }
  SvCallerInfo info = {0};
  SvClassifyCallerAddressNoWalk(addr, &info);
  return info.trust_tier == kSvCallerTrustUnbackedExec;
}

// Lock-free per-TID TLS 1.3 ClientRandom stash (zero __declspec(thread)!).
typedef struct SvTlsRandomSlot {
  volatile uint32_t tid;
  volatile uint32_t seq;
  uint8_t client_random[32];
} SvTlsRandomSlot;

static SvTlsRandomSlot g_tls_random_table[kSvTlsStateSlots];

static void StashTls13ClientRandom(_In_ uint32_t tid, _In_reads_bytes_(32) const uint8_t cr[32]) {
  if (tid == 0u) {
    return;
  }
  const uint32_t idx = (tid ^ (tid >> 6)) & (kSvTlsStateSlots - 1u);
  SvTlsRandomSlot* s = &g_tls_random_table[idx];
  SvAtomicStoreU32(&s->tid, 0u);  // Mark updating
  memcpy(s->client_random, cr, 32u);
  SvAtomicStoreU32(&s->tid, tid);
}

_Success_(return) static bool LoadTls13ClientRandom(_In_ uint32_t tid,
                                                    _Out_writes_bytes_(32) uint8_t out_cr[32]) {
  if (tid == 0u) {
    return false;
  }
  const uint32_t idx = (tid ^ (tid >> 6)) & (kSvTlsStateSlots - 1u);
  SvTlsRandomSlot* s = &g_tls_random_table[idx];
  if (SvAtomicLoadU32(&s->tid) != tid) {
    return false;
  }
  memcpy(out_cr, s->client_random, 32u);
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

// Windows Schannel (sspicli.dll), Vault (vaultcli.dll), DPAPI-NG (ncrypt.dll),
// Credential Manager (sechost.dll / advapi32.dll), CertEnum (crypt32.dll).
typedef LONG(WINAPI* SvEncryptMessageFn)(_In_ PVOID ph_context, _In_ ULONG f_qop,
                                         _Inout_ SvSecBufferDesc* p_message,
                                         _In_ ULONG message_seq_no);

typedef LONG(WINAPI* SvDecryptMessageFn)(_In_ PVOID ph_context, _Inout_ SvSecBufferDesc* p_message,
                                         _In_ ULONG message_seq_no, _Out_opt_ PULONG pf_qop);

typedef LONG(WINAPI* SvInitializeSecurityContextWFn)(
    _In_opt_ PVOID ph_credential, _In_opt_ PVOID ph_context, _In_opt_ LPCWSTR target_name,
    _In_ ULONG f_context_req, _In_ ULONG reserved1, _In_ ULONG target_data_rep,
    _In_opt_ SvSecBufferDesc* p_input, _In_ ULONG reserved2, _Inout_opt_ PVOID ph_new_context,
    _Inout_opt_ SvSecBufferDesc* p_output, _Out_ PULONG pf_context_attr,
    _Out_opt_ PLARGE_INTEGER pts_expiry);

typedef DWORD(WINAPI* SvVaultOpenVaultFn)(_In_ const GUID* vault_guid, _In_ DWORD flags,
                                          _Out_ PVOID* vault_handle);

typedef DWORD(WINAPI* SvVaultEnumerateVaultsFn)(_In_ DWORD flags, _Out_ DWORD* count,
                                                _Out_ GUID** vaults);

typedef DWORD(WINAPI* SvVaultEnumerateItemsFn)(_In_ PVOID vault_handle, _In_ DWORD flags,
                                               _Out_ DWORD* count, _Out_ PVOID* items);

typedef DWORD(WINAPI* SvVaultGetItemFn)(_In_ PVOID vault_handle, _In_ const GUID* schema_id,
                                        _In_opt_ PVOID resource, _In_opt_ PVOID identity,
                                        _In_opt_ PVOID package_sid, _In_opt_ HWND hwnd_owner,
                                        _In_ DWORD flags, _Out_ PVOID* item);

typedef LONG(WINAPI* SvNCryptUnprotectSecretFn)(_Out_opt_ PVOID* ph_descriptor, _In_ DWORD flags,
                                                _In_ const BYTE* protected_blob,
                                                _In_ ULONG cb_protected_blob,
                                                _In_opt_ const void* mem_para, _In_opt_ HWND hwnd,
                                                _Out_ BYTE** ppb_data, _Out_ ULONG* pcb_data);

typedef LONG(WINAPI* SvNCryptProtectSecretFn)(_In_ PVOID h_descriptor, _In_ DWORD flags,
                                              _In_ const BYTE* data, _In_ ULONG cb_data,
                                              _In_opt_ const void* mem_para, _In_opt_ HWND hwnd,
                                              _Out_ BYTE** ppb_protected_blob,
                                              _Out_ ULONG* pcb_protected_blob);

typedef BOOL(WINAPI* SvCredReadWFn)(_In_ LPCWSTR target_name, _In_ DWORD type, _In_ DWORD flags,
                                    _Out_ PVOID* credential);

typedef BOOL(WINAPI* SvCredReadDomainCredentialsWFn)(_In_ const void* target_info, _In_ DWORD flags,
                                                     _Out_ DWORD* count, _Out_ PVOID* credentials);

typedef BOOL(WINAPI* SvCertEnumSystemStoreFn)(_In_ DWORD flags,
                                              _In_opt_ PVOID system_store_location_para,
                                              _Inout_opt_ PVOID arg, _In_ PVOID pfn_enum);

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

static void* g_orig_encrypt_message = NULL;
static void* g_orig_decrypt_message = NULL;
static void* g_orig_init_sec_ctx_w = NULL;
static void* g_orig_vault_open_vault = NULL;
static void* g_orig_vault_enum_vaults = NULL;
static void* g_orig_vault_enum_items = NULL;
static void* g_orig_vault_get_item = NULL;
static void* g_orig_ncrypt_unprotect_secret = NULL;
static void* g_orig_ncrypt_protect_secret = NULL;
static void* g_orig_cred_read_w = NULL;
static void* g_orig_cred_read_domain_w = NULL;
static void* g_orig_cert_enum_sys_store = NULL;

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

    uint8_t tls_label_id = 0u;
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
                  tls_label_id = 2u;  // CLIENT_HANDSHAKE_TRAFFIC_SECRET
                } else if (log_len == 12u && memcmp(logical, "s hs traffic", 12u) == 0) {
                  tls_label_id = 3u;  // SERVER_HANDSHAKE_TRAFFIC_SECRET
                } else if (log_len == 12u && memcmp(logical, "c ap traffic", 12u) == 0) {
                  tls_label_id = 4u;  // CLIENT_TRAFFIC_SECRET_0
                } else if (log_len == 12u && memcmp(logical, "s ap traffic", 12u) == 0) {
                  tls_label_id = 5u;  // SERVER_TRAFFIC_SECRET_0
                } else if (log_len == 10u && memcmp(logical, "exp master", 10u) == 0) {
                  tls_label_id = 6u;  // EXPORTER_SECRET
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

    if (tls_label_id != 0u && derived_key != NULL) {
      uint8_t secret_raw[48] = {0};
      if (SvSafeCopyBytes(secret_raw, derived_key, derived_len)) {
        uint8_t cr_raw[32] = {0};
        (void)LoadTls13ClientRandom(SvGetCurrentThreadId(), cr_raw);
        SvTlvBuilder tlv;
        SvTlvInit(&tlv);
        (void)SvTlvAddPtr(&tlv, 0u, h_key);
        (void)SvTlvAddU32(&tlv, 1u, derived_len);
        (void)SvTlvAddTlsSecret(&tlv, 2u, tls_label_id, cr_raw, secret_raw, (uint8_t)derived_len);
        SvHookPublishTlvWithCaller(kSvApiBCryptKeyDerivation, kSvApiCatCryptoTls,
                                   (uint16_t)kSvEventFlagTlsSecretCaptured, (int32_t)status,
                                   &caller, (uint64_t)derived_len, &tlv);
      }
    } else if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, h_key);
      (void)SvTlvAddU32(&tlv, 1u, derived_len);
      SvHookPublishTlvWithCaller(kSvApiBCryptKeyDerivation, kSvApiCatCryptoTls, 0u, (int32_t)status,
                                 &caller, (uint64_t)derived_len, &tlv);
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
    if (store != NULL) {
      if (slen > 0u && IsTrustedRootStoreName(store_name, slen)) {
        RecordRootCertStoreHandle(store);
      } else {
        RemoveRootCertStoreHandle(store);
      }
    }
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
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, cert_store);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)encoding_type);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)cb_cert_encoded);
    (void)SvTlvAddU32(&tlv, 3u, (uint32_t)add_disposition);
    SvHookPublishTlvWithCaller(kSvApiCertAddEncodedCertificateToStore, kSvApiCatCryptoTls, 0u,
                               ok ? 1 : 0, &caller, (uint64_t)cb_cert_encoded, &tlv);
    if (ok && caller.trust_tier >= kSvCallerTrustApp && IsTrackedRootCertStoreHandle(cert_store)) {
      (void)SvRingPublishSecuritySignal(
          kSvSignalRogueRootCertInstall, kSvSeverityHigh, 85u, caller.trust_tier, caller.caller_rva,
          (uint64_t)cb_cert_encoded, "CertAddEncodedCertificateToStore into trusted root store",
          56u);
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
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, ssl);
    SvHookPublishTlvWithCaller(kSvApiOpenSslConnect, kSvApiCatCryptoTls, 0u, (int32_t)res, &caller,
                               (uint64_t)(uintptr_t)ssl, &tlv);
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
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, model);
    (void)SvTlvAddPtr(&tlv, 1u, fd);
    SvHookPublishTlvWithCaller(kSvApiNssSslImportFd, kSvApiCatCryptoTls, 0u, (res != NULL) ? 1 : 0,
                               &caller, (uint64_t)(uintptr_t)fd, &tlv);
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
// Schannel Plaintext (sspicli), Vault (vaultcli), DPAPI-NG, CredRead & CertEnum
// ---------------------------------------------------------------------------

static LONG WINAPI HookEncryptMessage(_In_ PVOID ph_context, _In_ ULONG f_qop,
                                      _Inout_ SvSecBufferDesc* p_message,
                                      _In_ ULONG message_seq_no) {
  SvEncryptMessageFn orig = (SvEncryptMessageFn)g_orig_encrypt_message;
  const void* ret_addr = _ReturnAddress();

  // Capture SECBUFFER_DATA plaintext BEFORE orig() encrypts buffers in place.
  uint8_t pre_plain[160] = {0};
  uint32_t plain_total_len = 0u;
  uint16_t plain_cap_len = 0u;
  uint32_t slot = 0u;
  if (p_message != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    const void* data_ptr = NULL;
    uint32_t data_len = 0u;
    if (FindSecBufferData(p_message, &data_ptr, &data_len) && data_ptr != NULL && data_len > 0u) {
      plain_total_len = data_len;
      const uint16_t to_copy = (data_len < (uint32_t)sizeof(pre_plain))
                                   ? (uint16_t)data_len
                                   : (uint16_t)sizeof(pre_plain);
      if (SvSafeCopyBytes(pre_plain, data_ptr, to_copy)) {
        plain_cap_len = to_copy;
      }
    }
    SvReentrancyLeave(slot);
  }

  const LONG st = orig(ph_context, f_qop, p_message, message_seq_no);

  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, ph_context);
    if (plain_total_len > 0u) {
      (void)SvTlvAddBytesPreview(&tlv, 1u, pre_plain, plain_total_len, plain_cap_len);
    }
    SvHookPublishTlvWithCaller(kSvApiEncryptMessage, kSvApiCatCryptoTls, 0u, (int32_t)st, &caller,
                               (uint64_t)plain_total_len, &tlv);
    SvReentrancyLeave(slot);
  }
  return st;
}

static LONG WINAPI HookDecryptMessage(_In_ PVOID ph_context, _Inout_ SvSecBufferDesc* p_message,
                                      _In_ ULONG message_seq_no, _Out_opt_ PULONG pf_qop) {
  SvDecryptMessageFn orig = (SvDecryptMessageFn)g_orig_decrypt_message;
  const void* ret_addr = _ReturnAddress();
  const LONG st = orig(ph_context, p_message, message_seq_no, pf_qop);

  uint32_t slot = 0u;
  if (st == 0 && p_message != NULL && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    const void* data_ptr = NULL;
    uint32_t data_len = 0u;
    (void)FindSecBufferData(p_message, &data_ptr, &data_len);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, ph_context);
    if (data_ptr != NULL && data_len > 0u) {
      (void)SvTlvAddBytesPreview(&tlv, 1u, data_ptr, data_len, 160u);
    }
    SvHookPublishTlvWithCaller(kSvApiDecryptMessage, kSvApiCatCryptoTls, 0u, (int32_t)st, &caller,
                               (uint64_t)data_len, &tlv);
    SvReentrancyLeave(slot);
  }
  return st;
}

static LONG WINAPI HookInitializeSecurityContextW(
    _In_opt_ PVOID ph_credential, _In_opt_ PVOID ph_context, _In_opt_ LPCWSTR target_name,
    _In_ ULONG f_context_req, _In_ ULONG reserved1, _In_ ULONG target_data_rep,
    _In_opt_ SvSecBufferDesc* p_input, _In_ ULONG reserved2, _Inout_opt_ PVOID ph_new_context,
    _Inout_opt_ SvSecBufferDesc* p_output, _Out_ PULONG pf_context_attr,
    _Out_opt_ PLARGE_INTEGER pts_expiry) {
  SvInitializeSecurityContextWFn orig = (SvInitializeSecurityContextWFn)g_orig_init_sec_ctx_w;
  const void* ret_addr = _ReturnAddress();
  const LONG st =
      orig(ph_credential, ph_context, target_name, f_context_req, reserved1, target_data_rep,
           p_input, reserved2, ph_new_context, p_output, pf_context_attr, pts_expiry);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (target_name != NULL || caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      if (target_name != NULL) {
        (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)target_name, 160u);
      }
      (void)SvTlvAddU32(&tlv, 1u, (uint32_t)f_context_req);
      SvHookPublishTlvWithCaller(kSvApiInitializeSecurityContextW, kSvApiCatCryptoTls, 0u,
                                 (int32_t)st, &caller, (uint64_t)f_context_req, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return st;
}

static DWORD WINAPI HookVaultOpenVault(_In_ const GUID* vault_guid, _In_ DWORD flags,
                                       _Out_ PVOID* vault_handle) {
  SvVaultOpenVaultFn orig = (SvVaultOpenVaultFn)g_orig_vault_open_vault;
  const void* ret_addr = _ReturnAddress();
  const DWORD res = orig(vault_guid, flags, vault_handle);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    if (vault_guid != NULL) {
      GUID g = {0};
      if (SvSafeCopyBytes(&g, vault_guid, sizeof(g))) {
        (void)SvTlvAddGuid(&tlv, 0u, &g);
      }
    }
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)flags);
    SvHookPublishTlvWithCaller(kSvApiVaultOpenVault, kSvApiCatCryptoTls, 0u, (int32_t)res, &caller,
                               (uint64_t)flags, &tlv);
    SvReentrancyLeave(slot);
  }
  return res;
}

static DWORD WINAPI HookVaultEnumerateVaults(_In_ DWORD flags, _Out_ DWORD* count,
                                             _Out_ GUID** vaults) {
  SvVaultEnumerateVaultsFn orig = (SvVaultEnumerateVaultsFn)g_orig_vault_enum_vaults;
  const void* ret_addr = _ReturnAddress();
  const DWORD res = orig(flags, count, vaults);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t cnt = 0u;
    if (res == 0u && count != NULL) {
      (void)SvSafeReadU32(count, &cnt);
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU32(&tlv, 0u, (uint32_t)flags);
    (void)SvTlvAddU32(&tlv, 1u, cnt);
    SvHookPublishTlvWithCaller(kSvApiVaultEnumerateVaults, kSvApiCatCryptoTls, 0u, (int32_t)res,
                               &caller, (uint64_t)cnt, &tlv);
    if (res == 0u && cnt > 0u && caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalCredentialDump, kSvSeverityCritical, 90u,
                                        caller.trust_tier, caller.caller_rva, (uint64_t)cnt,
                                        "VaultEnumerateVaults credential enumeration", 43u);
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

static DWORD WINAPI HookVaultEnumerateItems(_In_ PVOID vault_handle, _In_ DWORD flags,
                                            _Out_ DWORD* count, _Out_ PVOID* items) {
  SvVaultEnumerateItemsFn orig = (SvVaultEnumerateItemsFn)g_orig_vault_enum_items;
  const void* ret_addr = _ReturnAddress();
  const DWORD res = orig(vault_handle, flags, count, items);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t cnt = 0u;
    if (res == 0u && count != NULL) {
      (void)SvSafeReadU32(count, &cnt);
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, vault_handle);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)flags);
    (void)SvTlvAddU32(&tlv, 2u, cnt);
    SvHookPublishTlvWithCaller(kSvApiVaultEnumerateItems, kSvApiCatCryptoTls, 0u, (int32_t)res,
                               &caller, (uint64_t)cnt, &tlv);
    if (res == 0u && cnt > 0u && caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalCredentialDump, kSvSeverityCritical, 92u,
                                        caller.trust_tier, caller.caller_rva, (uint64_t)cnt,
                                        "VaultEnumerateItems credential enumeration", 42u);
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

static DWORD WINAPI HookVaultGetItem(_In_ PVOID vault_handle, _In_ const GUID* schema_id,
                                     _In_opt_ PVOID resource, _In_opt_ PVOID identity,
                                     _In_opt_ PVOID package_sid, _In_opt_ HWND hwnd_owner,
                                     _In_ DWORD flags, _Out_ PVOID* item) {
  SvVaultGetItemFn orig = (SvVaultGetItemFn)g_orig_vault_get_item;
  const void* ret_addr = _ReturnAddress();
  const DWORD res =
      orig(vault_handle, schema_id, resource, identity, package_sid, hwnd_owner, flags, item);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, vault_handle);
    if (schema_id != NULL) {
      GUID g = {0};
      if (SvSafeCopyBytes(&g, schema_id, sizeof(g))) {
        (void)SvTlvAddGuid(&tlv, 1u, &g);
      }
    }
    SvHookPublishTlvWithCaller(kSvApiVaultGetItem, kSvApiCatCryptoTls, 0u, (int32_t)res, &caller,
                               (uint64_t)flags, &tlv);
    if (res == 0u && caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalCredentialDump, kSvSeverityCritical, 95u,
                                        caller.trust_tier, caller.caller_rva, (uint64_t)flags,
                                        "VaultGetItem credential extraction", 34u);
    }
    SvReentrancyLeave(slot);
  }
  return res;
}

static LONG WINAPI HookNCryptUnprotectSecret(_Out_opt_ PVOID* ph_descriptor, _In_ DWORD flags,
                                             _In_ const BYTE* protected_blob,
                                             _In_ ULONG cb_protected_blob,
                                             _In_opt_ const void* mem_para, _In_opt_ HWND hwnd,
                                             _Out_ BYTE** ppb_data, _Out_ ULONG* pcb_data) {
  SvNCryptUnprotectSecretFn orig = (SvNCryptUnprotectSecretFn)g_orig_ncrypt_unprotect_secret;
  const void* ret_addr = _ReturnAddress();
  const LONG st = orig(ph_descriptor, flags, protected_blob, cb_protected_blob, mem_para, hwnd,
                       ppb_data, pcb_data);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    PVOID dec_ptr = NULL;
    uint32_t dec_len = 0u;
    if (st == 0 && ppb_data != NULL && pcb_data != NULL) {
      (void)SvSafeReadPtr((const void*)ppb_data, &dec_ptr);
      (void)SvSafeReadU32(pcb_data, &dec_len);
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    if (dec_ptr != NULL && dec_len > 0u) {
      (void)SvTlvAddBytesPreview(&tlv, 0u, dec_ptr, dec_len, 160u);
    }
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)flags);
    SvHookPublishTlvWithCaller(kSvApiNCryptUnprotectSecret, kSvApiCatCryptoTls, 0u, (int32_t)st,
                               &caller, (uint64_t)dec_len, &tlv);
    if (st == 0 && (flags & kSvNCryptUnprotectNoDecryptFlag) == 0u &&
        caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalCredentialDump, kSvSeverityHigh, 88u,
                                        caller.trust_tier, caller.caller_rva, (uint64_t)dec_len,
                                        "NCryptUnprotectSecret DPAPI-NG decryption", 41u);
    }
    SvReentrancyLeave(slot);
  }
  return st;
}

static LONG WINAPI HookNCryptProtectSecret(_In_ PVOID h_descriptor, _In_ DWORD flags,
                                           _In_ const BYTE* data, _In_ ULONG cb_data,
                                           _In_opt_ const void* mem_para, _In_opt_ HWND hwnd,
                                           _Out_ BYTE** ppb_protected_blob,
                                           _Out_ ULONG* pcb_protected_blob) {
  SvNCryptProtectSecretFn orig = (SvNCryptProtectSecretFn)g_orig_ncrypt_protect_secret;
  const void* ret_addr = _ReturnAddress();
  const LONG st = orig(h_descriptor, flags, data, cb_data, mem_para, hwnd, ppb_protected_blob,
                       pcb_protected_blob);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, h_descriptor);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)cb_data);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)flags);
    SvHookPublishTlvWithCaller(kSvApiNCryptProtectSecret, kSvApiCatCryptoTls, 0u, (int32_t)st,
                               &caller, (uint64_t)cb_data, &tlv);
    SvReentrancyLeave(slot);
  }
  return st;
}

static BOOL WINAPI HookCredReadW(_In_ LPCWSTR target_name, _In_ DWORD type, _In_ DWORD flags,
                                 _Out_ PVOID* credential) {
  SvCredReadWFn orig = (SvCredReadWFn)g_orig_cred_read_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(target_name, type, flags, credential);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)target_name, 160u);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)type);
    SvHookPublishTlvWithCaller(kSvApiCredReadW, kSvApiCatCryptoTls, 0u, ok ? 1 : 0, &caller,
                               (uint64_t)type, &tlv);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookCredReadDomainCredentialsW(_In_ const void* target_info, _In_ DWORD flags,
                                                  _Out_ DWORD* count, _Out_ PVOID* credentials) {
  SvCredReadDomainCredentialsWFn orig = (SvCredReadDomainCredentialsWFn)g_orig_cred_read_domain_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(target_info, flags, count, credentials);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t cnt = 0u;
    if (ok && count != NULL) {
      (void)SvSafeReadU32(count, &cnt);
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    if (target_info != NULL) {
      PVOID target_name_ptr = NULL;
      if (SvSafeReadPtr(target_info, &target_name_ptr) && target_name_ptr != NULL) {
        (void)SvTlvAddWideString(&tlv, 0u, (const uint16_t*)target_name_ptr, 160u);
      }
    }
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)flags);
    (void)SvTlvAddU32(&tlv, 2u, cnt);
    SvHookPublishTlvWithCaller(kSvApiCredReadDomainCredentialsW, kSvApiCatCryptoTls, 0u, ok ? 1 : 0,
                               &caller, (uint64_t)cnt, &tlv);
    if (ok && caller.trust_tier >= kSvCallerTrustApp) {
      (void)SvRingPublishSecuritySignal(kSvSignalCredentialDump, kSvSeverityHigh, 88u,
                                        caller.trust_tier, caller.caller_rva, (uint64_t)cnt,
                                        "CredReadDomainCredentialsW domain credential access", 51u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookCertEnumSystemStore(_In_ DWORD flags,
                                           _In_opt_ PVOID system_store_location_para,
                                           _Inout_opt_ PVOID arg, _In_ PVOID pfn_enum) {
  SvCertEnumSystemStoreFn orig = (SvCertEnumSystemStoreFn)g_orig_cert_enum_sys_store;
  const void* ret_addr = _ReturnAddress();

  bool published_pre = false;
  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    const bool unbacked_cb = IsCryptoCallbackUnbackedExec(pfn_enum);
    if (unbacked_cb) {
      SvCallerInfo caller = {0};
      SvClassifyCallerAddress(ret_addr, &caller);
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, (uint32_t)flags);
      if (system_store_location_para != NULL && (flags & kSvCertSystemStoreRelocateFlag) == 0u) {
        (void)SvTlvAddWideString(&tlv, 1u, (const uint16_t*)system_store_location_para, 128u);
      }
      SvHookPublishTlvWithCaller(kSvApiCertEnumSystemStore, kSvApiCatCryptoTls, 0u, 0, &caller,
                                 (uint64_t)(uintptr_t)pfn_enum, &tlv);
      (void)SvRingPublishSecuritySignal(
          kSvSignalRwToRxUnpack, kSvSeverityHigh, 90u, caller.trust_tier, caller.caller_rva,
          (uint64_t)(uintptr_t)pfn_enum, "CertEnumSystemStore with unbacked executable callback",
          53u);
      published_pre = true;
    }
    SvReentrancyLeave(slot);
  }

  const BOOL ok = orig(flags, system_store_location_para, arg, pfn_enum);

  if (!published_pre && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddU32(&tlv, 0u, (uint32_t)flags);
      if (system_store_location_para != NULL && (flags & kSvCertSystemStoreRelocateFlag) == 0u) {
        (void)SvTlvAddWideString(&tlv, 1u, (const uint16_t*)system_store_location_para, 128u);
      }
      SvHookPublishTlvWithCaller(kSvApiCertEnumSystemStore, kSvApiCatCryptoTls, 0u, ok ? 1 : 0,
                                 &caller, (uint64_t)flags, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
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
    {"NCryptUnprotectSecret", "ncrypt!NCryptUnprotectSecret", (void*)HookNCryptUnprotectSecret,
     &g_orig_ncrypt_unprotect_secret, false},
    {"NCryptProtectSecret", "ncrypt!NCryptProtectSecret", (void*)HookNCryptProtectSecret,
     &g_orig_ncrypt_protect_secret, false},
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
    {"CertEnumSystemStore", "crypt32!CertEnumSystemStore", (void*)HookCertEnumSystemStore,
     &g_orig_cert_enum_sys_store, false},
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

static const SvHookSpec kSvSechostCredSpecs[] = {
    {"CredReadW", "sechost!CredReadW", (void*)HookCredReadW, &g_orig_cred_read_w, false},
    {"CredReadDomainCredentialsW", "sechost!CredReadDomainCredentialsW",
     (void*)HookCredReadDomainCredentialsW, &g_orig_cred_read_domain_w, false},
};

static const SvHookSpec kSvAdvapiCryptoSpecs[] = {
    {"CryptEncrypt", "advapi32!CryptEncrypt", (void*)HookCryptEncrypt, &g_orig_crypt_encrypt,
     false},
    {"CryptDecrypt", "advapi32!CryptDecrypt", (void*)HookCryptDecrypt, &g_orig_crypt_decrypt,
     false},
    {"CryptAcquireContextW", "advapi32!CryptAcquireContextW", (void*)HookCryptAcquireContextW,
     &g_orig_crypt_acquire_ctx_w, false},
    {"CryptHashData", "advapi32!CryptHashData", (void*)HookCryptHashData, &g_orig_crypt_hash_data,
     false},
    {"CryptImportKey", "advapi32!CryptImportKey", (void*)HookCryptImportKey,
     &g_orig_crypt_import_key, false},
    {"CredReadW", "advapi32!CredReadW", (void*)HookCredReadW, &g_orig_cred_read_w, false},
    {"CredReadDomainCredentialsW", "advapi32!CredReadDomainCredentialsW",
     (void*)HookCredReadDomainCredentialsW, &g_orig_cred_read_domain_w, false},
};

static const SvHookSpec kSvSspiCliSpecs[] = {
    {"EncryptMessage", "sspicli!EncryptMessage", (void*)HookEncryptMessage, &g_orig_encrypt_message,
     false},
    {"DecryptMessage", "sspicli!DecryptMessage", (void*)HookDecryptMessage, &g_orig_decrypt_message,
     false},
    {"InitializeSecurityContextW", "sspicli!InitializeSecurityContextW",
     (void*)HookInitializeSecurityContextW, &g_orig_init_sec_ctx_w, false},
};

static const SvHookSpec kSvVaultCliSpecs[] = {
    {"VaultOpenVault", "vaultcli!VaultOpenVault", (void*)HookVaultOpenVault,
     &g_orig_vault_open_vault, false},
    {"VaultEnumerateVaults", "vaultcli!VaultEnumerateVaults", (void*)HookVaultEnumerateVaults,
     &g_orig_vault_enum_vaults, false},
    {"VaultEnumerateItems", "vaultcli!VaultEnumerateItems", (void*)HookVaultEnumerateItems,
     &g_orig_vault_enum_items, false},
    {"VaultGetItem", "vaultcli!VaultGetItem", (void*)HookVaultGetItem, &g_orig_vault_get_item,
     false},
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
  } else if (mod_id == kSvModCryptsp) {
    *out_specs = kSvCapiSpecs;
    *out_count = sizeof(kSvCapiSpecs) / sizeof(kSvCapiSpecs[0]);
  } else if (mod_id == kSvModSechost) {
    *out_specs = kSvSechostCredSpecs;
    *out_count = sizeof(kSvSechostCredSpecs) / sizeof(kSvSechostCredSpecs[0]);
  } else if (mod_id == kSvModAdvapi32) {
    *out_specs = kSvAdvapiCryptoSpecs;
    *out_count = sizeof(kSvAdvapiCryptoSpecs) / sizeof(kSvAdvapiCryptoSpecs[0]);
  } else if (mod_id == kSvModSspiCli) {
    *out_specs = kSvSspiCliSpecs;
    *out_count = sizeof(kSvSspiCliSpecs) / sizeof(kSvSspiCliSpecs[0]);
  } else if (mod_id == kSvModVaultCli) {
    *out_specs = kSvVaultCliSpecs;
    *out_count = sizeof(kSvVaultCliSpecs) / sizeof(kSvVaultCliSpecs[0]);
  } else if (mod_id == kSvModOpenSsl) {
    *out_specs = kSvOpenSslSpecs;
    *out_count = sizeof(kSvOpenSslSpecs) / sizeof(kSvOpenSslSpecs[0]);
  } else if (mod_id == kSvModNss) {
    *out_specs = kSvNssSpecs;
    *out_count = sizeof(kSvNssSpecs) / sizeof(kSvNssSpecs[0]);
  }
}
