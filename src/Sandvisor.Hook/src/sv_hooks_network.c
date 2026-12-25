#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <intrin.h>
#include <sal.h>

#include "../include/sv_hook_abi.h"
#include "sv_caller.h"
#include "sv_crt_runtime.h"
#include "sv_module_hooks.h"
#include "sv_reentrancy.h"
#include "sv_ring.h"
#include "sv_seh.h"

// Minimal binary-compatible Winsock2 / DNS prefixes (avoids <winsock2.h> header conflicts).
typedef struct SvSockAddrPrefix {
  uint16_t family;
  uint16_t port_be;
  uint8_t addr4[4];
} SvSockAddrPrefix;

typedef struct SvWsaBuf {
  ULONG len;
  char* buf;
} SvWsaBuf;

typedef struct SvDnsQueryRequestPrefix {
  ULONG version;
  PCWSTR query_name;
  WORD query_type;
} SvDnsQueryRequestPrefix;

static uint16_t Swap16(_In_ uint16_t v) {
  return (uint16_t)((v >> 8) | ((v & 0xFFu) << 8));
}

static uint16_t FormatSockAddrEndpoint(_In_opt_ const void* sockaddr_ptr, _In_ int namelen,
                                       _Out_writes_bytes_to_(out_cap, return) char* out_buf,
                                       _In_ size_t out_cap) {
  if (sockaddr_ptr == NULL || namelen < (int)sizeof(SvSockAddrPrefix)) {
    return 0u;
  }
  SvSockAddrPrefix sa = {0};
  if (!SvSafeCopyBytes(&sa, sockaddr_ptr, sizeof(sa))) {
    return 0u;
  }
  if (sa.family == 2u) {  // AF_INET
    return (uint16_t)SvFormatIpv4Port(sa.addr4, Swap16(sa.port_be), out_buf, out_cap);
  }
  if (sa.family == 23u && out_cap >= 12u) {  // AF_INET6
    memcpy(out_buf, "ipv6:", 5u);
    return (uint16_t)(5u + SvFormatU32Dec(Swap16(sa.port_be), out_buf + 5, out_cap - 5u));
  }
  return 0u;
}

// ---------------------------------------------------------------------------
// Function Pointer Typedefs & Slots (20 Network & DNS Hooks)
// ---------------------------------------------------------------------------

typedef PVOID(WINAPI* SvWinHttpConnectFn)(_In_ PVOID h_session, _In_ LPCWSTR server_name,
                                          _In_ WORD server_port, _In_ DWORD reserved);

typedef PVOID(WINAPI* SvWinHttpOpenRequestFn)(_In_ PVOID h_connect, _In_opt_ LPCWSTR verb,
                                              _In_opt_ LPCWSTR object_name,
                                              _In_opt_ LPCWSTR version, _In_opt_ LPCWSTR referrer,
                                              _In_opt_ LPCWSTR* accept_types, _In_ DWORD flags);

typedef BOOL(WINAPI* SvWinHttpSendRequestFn)(_In_ PVOID h_request, _In_opt_ LPCWSTR headers,
                                             _In_ DWORD headers_len, _In_opt_ LPVOID optional,
                                             _In_ DWORD optional_len, _In_ DWORD total_len,
                                             _In_ DWORD_PTR context);

typedef BOOL(WINAPI* SvWinHttpReadDataFn)(_In_ PVOID h_request, _Out_ LPVOID buffer,
                                          _In_ DWORD num_to_read, _Out_ LPDWORD num_read);

typedef PVOID(WINAPI* SvInternetConnectWFn)(_In_ PVOID h_internet, _In_ LPCWSTR server_name,
                                            _In_ WORD server_port, _In_opt_ LPCWSTR username,
                                            _In_opt_ LPCWSTR password, _In_ DWORD service,
                                            _In_ DWORD flags, _In_ DWORD_PTR context);

typedef PVOID(WINAPI* SvHttpOpenRequestWFn)(_In_ PVOID h_connect, _In_opt_ LPCWSTR verb,
                                            _In_opt_ LPCWSTR object_name, _In_opt_ LPCWSTR version,
                                            _In_opt_ LPCWSTR referrer,
                                            _In_opt_ LPCWSTR* accept_types, _In_ DWORD flags,
                                            _In_ DWORD_PTR context);

typedef BOOL(WINAPI* SvHttpSendRequestWFn)(_In_ PVOID h_request, _In_opt_ LPCWSTR headers,
                                           _In_ DWORD headers_len, _In_opt_ LPVOID optional,
                                           _In_ DWORD optional_len);

typedef PVOID(WINAPI* SvInternetOpenUrlWFn)(_In_ PVOID h_internet, _In_ LPCWSTR url,
                                            _In_opt_ LPCWSTR headers, _In_ DWORD headers_len,
                                            _In_ DWORD flags, _In_ DWORD_PTR context);

typedef BOOL(WINAPI* SvInternetReadFileFn)(_In_ PVOID h_file, _Out_ LPVOID buffer,
                                           _In_ DWORD num_to_read, _Out_ LPDWORD num_read);

typedef BOOL(WINAPI* SvHttpQueryInfoWFn)(_In_ PVOID h_request, _In_ DWORD info_level,
                                         _Inout_opt_ LPVOID buffer, _Inout_ LPDWORD buffer_len,
                                         _Inout_opt_ LPDWORD index);

typedef int(WINAPI* SvWsaConnectFn)(_In_ UINT_PTR s, _In_ const void* name, _In_ int namelen,
                                    _In_opt_ PVOID caller_data, _Out_opt_ PVOID callee_data,
                                    _In_opt_ PVOID sqos, _In_opt_ PVOID gqos);

typedef int(WINAPI* SvWsaSendFn)(_In_ UINT_PTR s, _In_ SvWsaBuf* buffers, _In_ DWORD buffer_count,
                                 _Out_opt_ LPDWORD bytes_sent, _In_ DWORD flags,
                                 _Inout_opt_ PVOID overlapped, _In_opt_ PVOID completion);

typedef int(WINAPI* SvWsaRecvFn)(_In_ UINT_PTR s, _Inout_ SvWsaBuf* buffers,
                                 _In_ DWORD buffer_count, _Out_opt_ LPDWORD bytes_recvd,
                                 _Inout_ LPDWORD flags, _Inout_opt_ PVOID overlapped,
                                 _In_opt_ PVOID completion);

typedef int(WINAPI* SvSocketConnectFn)(_In_ UINT_PTR s, _In_ const void* name, _In_ int namelen);

typedef int(WINAPI* SvSocketSendFn)(_In_ UINT_PTR s, _In_ const char* buf, _In_ int len,
                                    _In_ int flags);

typedef int(WINAPI* SvSocketRecvFn)(_In_ UINT_PTR s, _Out_ char* buf, _In_ int len, _In_ int flags);

typedef int(WINAPI* SvGetAddrInfoAFn)(_In_opt_ const char* node_name,
                                      _In_opt_ const char* service_name, _In_opt_ const void* hints,
                                      _Out_ PVOID* result);

typedef int(WINAPI* SvGetAddrInfoWFn)(_In_opt_ PCWSTR node_name, _In_opt_ PCWSTR service_name,
                                      _In_opt_ const void* hints, _Out_ PVOID* result);

typedef LONG(WINAPI* SvDnsQueryWFn)(_In_ PCWSTR name, _In_ WORD type, _In_ DWORD options,
                                    _Inout_opt_ PVOID extra, _Out_ PVOID* results,
                                    _Out_opt_ PVOID* reserved);

typedef LONG(WINAPI* SvDnsQueryExFn)(_In_ const SvDnsQueryRequestPrefix* request,
                                     _Inout_ PVOID results, _Inout_opt_ PVOID cancel_handle);

static void* g_orig_winhttp_connect = NULL;
static void* g_orig_winhttp_open_request = NULL;
static void* g_orig_winhttp_send_request = NULL;
static void* g_orig_winhttp_read_data = NULL;
static void* g_orig_internet_connect_w = NULL;
static void* g_orig_http_open_request_w = NULL;
static void* g_orig_http_send_request_w = NULL;
static void* g_orig_internet_open_url_w = NULL;
static void* g_orig_internet_read_file = NULL;
static void* g_orig_http_query_info_w = NULL;
static void* g_orig_wsa_connect = NULL;
static void* g_orig_wsa_send = NULL;
static void* g_orig_wsa_recv = NULL;
static void* g_orig_socket_connect = NULL;
static void* g_orig_socket_send = NULL;
static void* g_orig_socket_recv = NULL;
static void* g_orig_getaddrinfo_a = NULL;
static void* g_orig_getaddrinfo_w = NULL;
static void* g_orig_dns_query_w = NULL;
static void* g_orig_dns_query_ex = NULL;

// ---------------------------------------------------------------------------
// WinHTTP Hooks
// ---------------------------------------------------------------------------

static PVOID WINAPI HookWinHttpConnect(_In_ PVOID h_session, _In_ LPCWSTR server_name,
                                       _In_ WORD server_port, _In_ DWORD reserved) {
  SvWinHttpConnectFn orig = (SvWinHttpConnectFn)g_orig_winhttp_connect;
  const void* ret_addr = _ReturnAddress();
  PVOID res = orig(h_session, server_name, server_port, reserved);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char host[192] = {0};
    uint16_t flags = 0u;
    const uint16_t hlen =
        SvHookReadWideToUtf8((const uint16_t*)server_name, host, sizeof(host), &flags);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiWinHttpConnect, kSvApiCatNetwork, flags, (res != NULL) ? 1 : 0,
                            &caller, (uint64_t)server_port, host, hlen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static PVOID WINAPI HookWinHttpOpenRequest(_In_ PVOID h_connect, _In_opt_ LPCWSTR verb,
                                           _In_opt_ LPCWSTR object_name, _In_opt_ LPCWSTR version,
                                           _In_opt_ LPCWSTR referrer,
                                           _In_opt_ LPCWSTR* accept_types, _In_ DWORD flags) {
  SvWinHttpOpenRequestFn orig = (SvWinHttpOpenRequestFn)g_orig_winhttp_open_request;
  const void* ret_addr = _ReturnAddress();
  PVOID res = orig(h_connect, verb, object_name, version, referrer, accept_types, flags);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char verb_utf8[32] = {0};
    char obj_utf8[224] = {0};
    uint16_t ev_flags = 0u;
    const uint16_t vlen =
        SvHookReadWideToUtf8((const uint16_t*)verb, verb_utf8, sizeof(verb_utf8), &ev_flags);
    const uint16_t olen =
        SvHookReadWideToUtf8((const uint16_t*)object_name, obj_utf8, sizeof(obj_utf8), &ev_flags);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiWinHttpOpenRequest, kSvApiCatNetwork, ev_flags,
                            (res != NULL) ? 1 : 0, &caller, (uint64_t)flags, verb_utf8, vlen,
                            obj_utf8, olen, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static BOOL WINAPI HookWinHttpSendRequest(_In_ PVOID h_request, _In_opt_ LPCWSTR headers,
                                          _In_ DWORD headers_len, _In_opt_ LPVOID optional,
                                          _In_ DWORD optional_len, _In_ DWORD total_len,
                                          _In_ DWORD_PTR context) {
  SvWinHttpSendRequestFn orig = (SvWinHttpSendRequestFn)g_orig_winhttp_send_request;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(h_request, headers, headers_len, optional, optional_len, total_len, context);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char hdr_utf8[192] = {0};
    char body_prev[128] = {0};
    uint16_t ev_flags = 0u;
    const uint16_t hlen =
        (headers != NULL)
            ? SvHookReadWideToUtf8((const uint16_t*)headers, hdr_utf8, sizeof(hdr_utf8), &ev_flags)
            : 0u;
    const uint16_t blen =
        (optional != NULL && optional_len > 0u)
            ? SvHookReadBufferPreview(optional, optional_len, body_prev, sizeof(body_prev))
            : 0u;
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiWinHttpSendRequest, kSvApiCatNetwork, ev_flags, ok ? 1 : 0,
                            &caller, (uint64_t)total_len, hdr_utf8, hlen, body_prev, blen, NULL,
                            0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookWinHttpReadData(_In_ PVOID h_request, _Out_ LPVOID buffer,
                                       _In_ DWORD num_to_read, _Out_ LPDWORD num_read) {
  SvWinHttpReadDataFn orig = (SvWinHttpReadDataFn)g_orig_winhttp_read_data;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(h_request, buffer, num_to_read, num_read);

  uint32_t slot = 0u;
  if (ok && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t got = 0u;
    if (num_read != NULL) {
      (void)SvSafeReadU32(num_read, &got);
    }
    char preview[160] = {0};
    const uint16_t plen = (buffer != NULL && got > 0u)
                              ? SvHookReadBufferPreview(buffer, got, preview, sizeof(preview))
                              : 0u;
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiWinHttpReadData, kSvApiCatNetwork, 0u, 1, &caller, (uint64_t)got,
                            preview, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

// ---------------------------------------------------------------------------
// WinINet Hooks
// ---------------------------------------------------------------------------

static PVOID WINAPI HookInternetConnectW(_In_ PVOID h_internet, _In_ LPCWSTR server_name,
                                         _In_ WORD server_port, _In_opt_ LPCWSTR username,
                                         _In_opt_ LPCWSTR password, _In_ DWORD service,
                                         _In_ DWORD flags, _In_ DWORD_PTR context) {
  SvInternetConnectWFn orig = (SvInternetConnectWFn)g_orig_internet_connect_w;
  const void* ret_addr = _ReturnAddress();
  PVOID res =
      orig(h_internet, server_name, server_port, username, password, service, flags, context);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char host[192] = {0};
    uint16_t ev_flags = 0u;
    const uint16_t hlen =
        SvHookReadWideToUtf8((const uint16_t*)server_name, host, sizeof(host), &ev_flags);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(
        kSvApiInternetConnectW, kSvApiCatNetwork, ev_flags, (res != NULL) ? 1 : 0, &caller,
        ((uint64_t)service << 32) | (uint64_t)server_port, host, hlen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static PVOID WINAPI HookHttpOpenRequestW(_In_ PVOID h_connect, _In_opt_ LPCWSTR verb,
                                         _In_opt_ LPCWSTR object_name, _In_opt_ LPCWSTR version,
                                         _In_opt_ LPCWSTR referrer, _In_opt_ LPCWSTR* accept_types,
                                         _In_ DWORD flags, _In_ DWORD_PTR context) {
  SvHttpOpenRequestWFn orig = (SvHttpOpenRequestWFn)g_orig_http_open_request_w;
  const void* ret_addr = _ReturnAddress();
  PVOID res = orig(h_connect, verb, object_name, version, referrer, accept_types, flags, context);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char verb_utf8[32] = {0};
    char obj_utf8[224] = {0};
    uint16_t ev_flags = 0u;
    const uint16_t vlen =
        SvHookReadWideToUtf8((const uint16_t*)verb, verb_utf8, sizeof(verb_utf8), &ev_flags);
    const uint16_t olen =
        SvHookReadWideToUtf8((const uint16_t*)object_name, obj_utf8, sizeof(obj_utf8), &ev_flags);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiHttpOpenRequestW, kSvApiCatNetwork, ev_flags,
                            (res != NULL) ? 1 : 0, &caller, (uint64_t)flags, verb_utf8, vlen,
                            obj_utf8, olen, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static BOOL WINAPI HookHttpSendRequestW(_In_ PVOID h_request, _In_opt_ LPCWSTR headers,
                                        _In_ DWORD headers_len, _In_opt_ LPVOID optional,
                                        _In_ DWORD optional_len) {
  SvHttpSendRequestWFn orig = (SvHttpSendRequestWFn)g_orig_http_send_request_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(h_request, headers, headers_len, optional, optional_len);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char hdr_utf8[192] = {0};
    char body_prev[128] = {0};
    const uint16_t hlen = (headers != NULL) ? SvHookReadWideToUtf8((const uint16_t*)headers,
                                                                   hdr_utf8, sizeof(hdr_utf8), NULL)
                                            : 0u;
    const uint16_t blen =
        (optional != NULL && optional_len > 0u)
            ? SvHookReadBufferPreview(optional, optional_len, body_prev, sizeof(body_prev))
            : 0u;
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiHttpSendRequestW, kSvApiCatNetwork, 0u, ok ? 1 : 0, &caller,
                            (uint64_t)optional_len, hdr_utf8, hlen, body_prev, blen, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static PVOID WINAPI HookInternetOpenUrlW(_In_ PVOID h_internet, _In_ LPCWSTR url,
                                         _In_opt_ LPCWSTR headers, _In_ DWORD headers_len,
                                         _In_ DWORD flags, _In_ DWORD_PTR context) {
  SvInternetOpenUrlWFn orig = (SvInternetOpenUrlWFn)g_orig_internet_open_url_w;
  const void* ret_addr = _ReturnAddress();
  PVOID res = orig(h_internet, url, headers, headers_len, flags, context);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char url_utf8[256] = {0};
    uint16_t ev_flags = 0u;
    const uint16_t ulen =
        SvHookReadWideToUtf8((const uint16_t*)url, url_utf8, sizeof(url_utf8), &ev_flags);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiInternetOpenUrlW, kSvApiCatNetwork, ev_flags,
                            (res != NULL) ? 1 : 0, &caller, (uint64_t)flags, url_utf8, ulen, NULL,
                            0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static BOOL WINAPI HookInternetReadFile(_In_ PVOID h_file, _Out_ LPVOID buffer,
                                        _In_ DWORD num_to_read, _Out_ LPDWORD num_read) {
  SvInternetReadFileFn orig = (SvInternetReadFileFn)g_orig_internet_read_file;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(h_file, buffer, num_to_read, num_read);

  uint32_t slot = 0u;
  if (ok && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t got = 0u;
    if (num_read != NULL) {
      (void)SvSafeReadU32(num_read, &got);
    }
    char preview[160] = {0};
    const uint16_t plen = (buffer != NULL && got > 0u)
                              ? SvHookReadBufferPreview(buffer, got, preview, sizeof(preview))
                              : 0u;
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiInternetReadFile, kSvApiCatNetwork, 0u, 1, &caller, (uint64_t)got,
                            preview, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookHttpQueryInfoW(_In_ PVOID h_request, _In_ DWORD info_level,
                                      _Inout_opt_ LPVOID buffer, _Inout_ LPDWORD buffer_len,
                                      _Inout_opt_ LPDWORD index) {
  SvHttpQueryInfoWFn orig = (SvHttpQueryInfoWFn)g_orig_http_query_info_w;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(h_request, info_level, buffer, buffer_len, index);

  uint32_t slot = 0u;
  if (ok && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvHookPublishWithCaller(kSvApiHttpQueryInfoW, kSvApiCatNetwork, 0u, 1, &caller,
                              (uint64_t)info_level, NULL, 0u, NULL, 0u, NULL, 0u);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

// ---------------------------------------------------------------------------
// Winsock2 & DNS Hooks
// ---------------------------------------------------------------------------

static int WINAPI HookWsaConnect(_In_ UINT_PTR s, _In_ const void* name, _In_ int namelen,
                                 _In_opt_ PVOID caller_data, _Out_opt_ PVOID callee_data,
                                 _In_opt_ PVOID sqos, _In_opt_ PVOID gqos) {
  SvWsaConnectFn orig = (SvWsaConnectFn)g_orig_wsa_connect;
  const void* ret_addr = _ReturnAddress();
  const int res = orig(s, name, namelen, caller_data, callee_data, sqos, gqos);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char ep[48] = {0};
    const uint16_t eplen = FormatSockAddrEndpoint(name, namelen, ep, sizeof(ep));
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiWsaConnect, kSvApiCatNetwork, 0u, (int32_t)res, &caller,
                            (uint64_t)s, ep, eplen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int WINAPI HookWsaSend(_In_ UINT_PTR s, _In_ SvWsaBuf* buffers, _In_ DWORD buffer_count,
                              _Out_opt_ LPDWORD bytes_sent, _In_ DWORD flags,
                              _Inout_opt_ PVOID overlapped, _In_opt_ PVOID completion) {
  SvWsaSendFn orig = (SvWsaSendFn)g_orig_wsa_send;
  const void* ret_addr = _ReturnAddress();
  const int res = orig(s, buffers, buffer_count, bytes_sent, flags, overlapped, completion);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char preview[160] = {0};
    uint16_t plen = 0u;
    uint32_t sent = 0u;
    if (buffers != NULL && buffer_count > 0u) {
      SvWsaBuf first = {0};
      if (SvSafeCopyBytes(&first, buffers, sizeof(first)) && first.buf != NULL && first.len > 0u) {
        sent = first.len;
        plen = SvHookReadBufferPreview(first.buf, first.len, preview, sizeof(preview));
      }
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiWsaSend, kSvApiCatNetwork, 0u, (int32_t)res, &caller,
                            (uint64_t)sent, preview, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int WINAPI HookWsaRecv(_In_ UINT_PTR s, _Inout_ SvWsaBuf* buffers, _In_ DWORD buffer_count,
                              _Out_opt_ LPDWORD bytes_recvd, _Inout_ LPDWORD flags,
                              _Inout_opt_ PVOID overlapped, _In_opt_ PVOID completion) {
  SvWsaRecvFn orig = (SvWsaRecvFn)g_orig_wsa_recv;
  const void* ret_addr = _ReturnAddress();
  const int res = orig(s, buffers, buffer_count, bytes_recvd, flags, overlapped, completion);

  uint32_t slot = 0u;
  if (res == 0 && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t got = 0u;
    if (bytes_recvd != NULL) {
      (void)SvSafeReadU32(bytes_recvd, &got);
    }
    char preview[160] = {0};
    uint16_t plen = 0u;
    if (got > 0u && buffers != NULL && buffer_count > 0u) {
      SvWsaBuf first = {0};
      if (SvSafeCopyBytes(&first, buffers, sizeof(first)) && first.buf != NULL) {
        const size_t n = (got < first.len) ? got : first.len;
        plen = SvHookReadBufferPreview(first.buf, n, preview, sizeof(preview));
      }
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiWsaRecv, kSvApiCatNetwork, 0u, (int32_t)res, &caller,
                            (uint64_t)got, preview, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int WINAPI HookSocketConnect(_In_ UINT_PTR s, _In_ const void* name, _In_ int namelen) {
  SvSocketConnectFn orig = (SvSocketConnectFn)g_orig_socket_connect;
  const void* ret_addr = _ReturnAddress();
  const int res = orig(s, name, namelen);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char ep[48] = {0};
    const uint16_t eplen = FormatSockAddrEndpoint(name, namelen, ep, sizeof(ep));
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiSocketConnect, kSvApiCatNetwork, 0u, (int32_t)res, &caller,
                            (uint64_t)s, ep, eplen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int WINAPI HookSocketSend(_In_ UINT_PTR s, _In_ const char* buf, _In_ int len,
                                 _In_ int flags) {
  SvSocketSendFn orig = (SvSocketSendFn)g_orig_socket_send;
  const void* ret_addr = _ReturnAddress();
  const int res = orig(s, buf, len, flags);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char preview[160] = {0};
    const uint16_t plen = (buf != NULL && len > 0)
                              ? SvHookReadBufferPreview(buf, (size_t)len, preview, sizeof(preview))
                              : 0u;
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiSocketSend, kSvApiCatNetwork, 0u, (int32_t)res, &caller,
                            (uint64_t)(len > 0 ? (uint32_t)len : 0u), preview, plen, NULL, 0u, NULL,
                            0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int WINAPI HookSocketRecv(_In_ UINT_PTR s, _Out_ char* buf, _In_ int len, _In_ int flags) {
  SvSocketRecvFn orig = (SvSocketRecvFn)g_orig_socket_recv;
  const void* ret_addr = _ReturnAddress();
  const int res = orig(s, buf, len, flags);

  uint32_t slot = 0u;
  if (res > 0 && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char preview[160] = {0};
    const uint16_t plen =
        (buf != NULL) ? SvHookReadBufferPreview(buf, (size_t)res, preview, sizeof(preview)) : 0u;
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiSocketRecv, kSvApiCatNetwork, 0u, (int32_t)res, &caller,
                            (uint64_t)(uint32_t)res, preview, plen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int WINAPI HookGetAddrInfoA(_In_opt_ const char* node_name,
                                   _In_opt_ const char* service_name, _In_opt_ const void* hints,
                                   _Out_ PVOID* result) {
  SvGetAddrInfoAFn orig = (SvGetAddrInfoAFn)g_orig_getaddrinfo_a;
  const void* ret_addr = _ReturnAddress();
  const int res = orig(node_name, service_name, hints, result);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char host[192] = {0};
    char svc[32] = {0};
    uint16_t flags = 0u;
    const uint16_t hlen = SvHookReadAnsiToUtf8(node_name, host, sizeof(host), &flags);
    const uint16_t slen = SvHookReadAnsiToUtf8(service_name, svc, sizeof(svc), &flags);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiGetAddrInfoA, kSvApiCatNetwork, flags, (int32_t)res, &caller, 0u,
                            host, hlen, svc, slen, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static int WINAPI HookGetAddrInfoW(_In_opt_ PCWSTR node_name, _In_opt_ PCWSTR service_name,
                                   _In_opt_ const void* hints, _Out_ PVOID* result) {
  SvGetAddrInfoWFn orig = (SvGetAddrInfoWFn)g_orig_getaddrinfo_w;
  const void* ret_addr = _ReturnAddress();
  const int res = orig(node_name, service_name, hints, result);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char host[192] = {0};
    char svc[32] = {0};
    uint16_t flags = 0u;
    const uint16_t hlen =
        SvHookReadWideToUtf8((const uint16_t*)node_name, host, sizeof(host), &flags);
    const uint16_t slen =
        SvHookReadWideToUtf8((const uint16_t*)service_name, svc, sizeof(svc), &flags);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiGetAddrInfoW, kSvApiCatNetwork, flags, (int32_t)res, &caller, 0u,
                            host, hlen, svc, slen, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return res;
}

static LONG WINAPI HookDnsQueryW(_In_ PCWSTR name, _In_ WORD type, _In_ DWORD options,
                                 _Inout_opt_ PVOID extra, _Out_ PVOID* results,
                                 _Out_opt_ PVOID* reserved) {
  SvDnsQueryWFn orig = (SvDnsQueryWFn)g_orig_dns_query_w;
  const void* ret_addr = _ReturnAddress();
  const LONG st = orig(name, type, options, extra, results, reserved);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char qname[192] = {0};
    uint16_t flags = 0u;
    const uint16_t qlen = SvHookReadWideToUtf8((const uint16_t*)name, qname, sizeof(qname), &flags);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiDnsQueryW, kSvApiCatNetwork, flags, (int32_t)st, &caller,
                            (uint64_t)type, qname, qlen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return st;
}

static LONG WINAPI HookDnsQueryEx(_In_ const SvDnsQueryRequestPrefix* request,
                                  _Inout_ PVOID results, _Inout_opt_ PVOID cancel_handle) {
  SvDnsQueryExFn orig = (SvDnsQueryExFn)g_orig_dns_query_ex;
  const void* ret_addr = _ReturnAddress();
  const LONG st = orig(request, results, cancel_handle);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    char qname[192] = {0};
    uint16_t qlen = 0u;
    uint16_t qtype = 0u;
    uint16_t flags = 0u;
    if (request != NULL) {
      SvDnsQueryRequestPrefix req = {0};
      if (SvSafeCopyBytes(&req, request, sizeof(req))) {
        qtype = req.query_type;
        qlen = SvHookReadWideToUtf8((const uint16_t*)req.query_name, qname, sizeof(qname), &flags);
      }
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishWithCaller(kSvApiDnsQueryEx, kSvApiCatNetwork, flags, (int32_t)st, &caller,
                            (uint64_t)qtype, qname, qlen, NULL, 0u, NULL, 0u);
    SvReentrancyLeave(slot);
  }
  return st;
}

// ---------------------------------------------------------------------------
// Catalog Registration Tables
// ---------------------------------------------------------------------------

static const SvHookSpec kSvWinHttpSpecs[] = {
    {"WinHttpConnect", "winhttp!WinHttpConnect", (void*)HookWinHttpConnect, &g_orig_winhttp_connect,
     false},
    {"WinHttpOpenRequest", "winhttp!WinHttpOpenRequest", (void*)HookWinHttpOpenRequest,
     &g_orig_winhttp_open_request, false},
    {"WinHttpSendRequest", "winhttp!WinHttpSendRequest", (void*)HookWinHttpSendRequest,
     &g_orig_winhttp_send_request, false},
    {"WinHttpReadData", "winhttp!WinHttpReadData", (void*)HookWinHttpReadData,
     &g_orig_winhttp_read_data, false},
};

static const SvHookSpec kSvWinInetSpecs[] = {
    {"InternetConnectW", "wininet!InternetConnectW", (void*)HookInternetConnectW,
     &g_orig_internet_connect_w, false},
    {"HttpOpenRequestW", "wininet!HttpOpenRequestW", (void*)HookHttpOpenRequestW,
     &g_orig_http_open_request_w, false},
    {"HttpSendRequestW", "wininet!HttpSendRequestW", (void*)HookHttpSendRequestW,
     &g_orig_http_send_request_w, false},
    {"InternetOpenUrlW", "wininet!InternetOpenUrlW", (void*)HookInternetOpenUrlW,
     &g_orig_internet_open_url_w, false},
    {"InternetReadFile", "wininet!InternetReadFile", (void*)HookInternetReadFile,
     &g_orig_internet_read_file, false},
    {"HttpQueryInfoW", "wininet!HttpQueryInfoW", (void*)HookHttpQueryInfoW,
     &g_orig_http_query_info_w, false},
};

static const SvHookSpec kSvWs2Specs[] = {
    {"WSAConnect", "ws2_32!WSAConnect", (void*)HookWsaConnect, &g_orig_wsa_connect, false},
    {"WSASend", "ws2_32!WSASend", (void*)HookWsaSend, &g_orig_wsa_send, false},
    {"WSARecv", "ws2_32!WSARecv", (void*)HookWsaRecv, &g_orig_wsa_recv, false},
    {"connect", "ws2_32!connect", (void*)HookSocketConnect, &g_orig_socket_connect, false},
    {"send", "ws2_32!send", (void*)HookSocketSend, &g_orig_socket_send, false},
    {"recv", "ws2_32!recv", (void*)HookSocketRecv, &g_orig_socket_recv, false},
    {"getaddrinfo", "ws2_32!getaddrinfo", (void*)HookGetAddrInfoA, &g_orig_getaddrinfo_a, false},
    {"GetAddrInfoW", "ws2_32!GetAddrInfoW", (void*)HookGetAddrInfoW, &g_orig_getaddrinfo_w, false},
};

static const SvHookSpec kSvDnsSpecs[] = {
    {"DnsQuery_W", "dnsapi!DnsQuery_W", (void*)HookDnsQueryW, &g_orig_dns_query_w, false},
    {"DnsQueryEx", "dnsapi!DnsQueryEx", (void*)HookDnsQueryEx, &g_orig_dns_query_ex, false},
};

_Use_decl_annotations_ void SvHooksNetworkGetSpecs(SvModuleId mod_id, const SvHookSpec** out_specs,
                                                   size_t* out_count) {
  *out_specs = NULL;
  *out_count = 0u;
  if (mod_id == kSvModWinHttp) {
    *out_specs = kSvWinHttpSpecs;
    *out_count = sizeof(kSvWinHttpSpecs) / sizeof(kSvWinHttpSpecs[0]);
  } else if (mod_id == kSvModWinInet) {
    *out_specs = kSvWinInetSpecs;
    *out_count = sizeof(kSvWinInetSpecs) / sizeof(kSvWinInetSpecs[0]);
  } else if (mod_id == kSvModWs2_32) {
    *out_specs = kSvWs2Specs;
    *out_count = sizeof(kSvWs2Specs) / sizeof(kSvWs2Specs[0]);
  } else if (mod_id == kSvModDnsApi) {
    *out_specs = kSvDnsSpecs;
    *out_count = sizeof(kSvDnsSpecs) / sizeof(kSvDnsSpecs[0]);
  }
}
