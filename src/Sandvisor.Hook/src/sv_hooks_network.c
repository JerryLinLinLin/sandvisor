#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <intrin.h>
#include <sal.h>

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

// Minimal binary-compatible Winsock2 / DNS / MsQuic prefixes (avoids header conflicts).
typedef struct SvWsaBuf {
  ULONG len;
  char* buf;
} SvWsaBuf;

typedef struct SvDnsQueryRequestPrefix {
  ULONG version;
  PCWSTR query_name;
  WORD query_type;
} SvDnsQueryRequestPrefix;

typedef struct SvQuicBuffer {
  uint32_t length;
  uint8_t* buffer;
} SvQuicBuffer;

_Static_assert(sizeof(SvQuicBuffer) == (sizeof(void*) == 8u ? 16u : 8u),
               "SvQuicBuffer layout must match MsQuic QUIC_BUFFER");

enum {
  kSvMsQuicApiVersion2 = 2u,
  kSvMsQuicApiTableStreamSendIndex = 25u,
};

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

typedef PVOID(WINAPI* SvInternetConnectAFn)(_In_ PVOID h_internet, _In_ LPCSTR server_name,
                                            _In_ WORD server_port, _In_opt_ LPCSTR username,
                                            _In_opt_ LPCSTR password, _In_ DWORD service,
                                            _In_ DWORD flags, _In_ DWORD_PTR context);

typedef PVOID(WINAPI* SvHttpOpenRequestWFn)(_In_ PVOID h_connect, _In_opt_ LPCWSTR verb,
                                            _In_opt_ LPCWSTR object_name, _In_opt_ LPCWSTR version,
                                            _In_opt_ LPCWSTR referrer,
                                            _In_opt_ LPCWSTR* accept_types, _In_ DWORD flags,
                                            _In_ DWORD_PTR context);

typedef BOOL(WINAPI* SvHttpSendRequestWFn)(_In_ PVOID h_request, _In_opt_ LPCWSTR headers,
                                           _In_ DWORD headers_len, _In_opt_ LPVOID optional,
                                           _In_ DWORD optional_len);

typedef BOOL(WINAPI* SvHttpSendRequestAFn)(_In_ PVOID h_request, _In_opt_ LPCSTR headers,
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

typedef BOOL(WINAPI* SvWinHttpWriteDataFn)(_In_ PVOID h_request, _In_opt_ LPCVOID buffer,
                                           _In_ DWORD bytes_to_write, _Out_opt_ LPDWORD written);

typedef BOOL(WINAPI* SvWinHttpReceiveResponseFn)(_In_ PVOID h_request, _In_opt_ LPVOID reserved);

typedef BOOL(WINAPI* SvWinHttpQueryHeadersFn)(_In_ PVOID h_request, _In_ DWORD info_level,
                                              _In_opt_ LPCWSTR header_name, _Out_opt_ LPVOID buffer,
                                              _Inout_ LPDWORD buffer_len,
                                              _Inout_opt_ LPDWORD index);

typedef BOOL(WINAPI* SvWinHttpSetOptionFn)(_In_opt_ PVOID h_internet, _In_ DWORD option,
                                           _In_opt_ LPVOID buffer, _In_ DWORD buffer_len);

typedef PVOID(WINAPI* SvWinHttpWebSocketCompleteUpgradeFn)(_In_ PVOID h_request,
                                                           _In_ DWORD_PTR context);

typedef DWORD(WINAPI* SvWinHttpWebSocketSendFn)(_In_ PVOID h_websocket, _In_ DWORD buffer_type,
                                                _In_opt_ PVOID buffer, _In_ DWORD buffer_len);

typedef DWORD(WINAPI* SvWinHttpWebSocketReceiveFn)(_In_ PVOID h_websocket, _Out_ PVOID buffer,
                                                   _In_ DWORD buffer_len, _Out_ DWORD* bytes_read,
                                                   _Out_ DWORD* buffer_type);

typedef LONG(__cdecl* SvMsQuicOpenVersionFn)(_In_ uint32_t version, _Out_ const void** quic_api);

typedef LONG(__cdecl* SvMsQuicOpen2Fn)(_Out_ const void** quic_api);

typedef LONG(__cdecl* SvMsQuicStreamSendFn)(_In_ PVOID stream, _In_opt_ const SvQuicBuffer* buffers,
                                            _In_ uint32_t buffer_count, _In_ uint32_t flags,
                                            _In_opt_ PVOID client_send_context);

static void* g_orig_winhttp_connect = NULL;
static void* g_orig_winhttp_open_request = NULL;
static void* g_orig_winhttp_send_request = NULL;
static void* g_orig_winhttp_read_data = NULL;
static void* g_orig_winhttp_write_data = NULL;
static void* g_orig_winhttp_receive_response = NULL;
static void* g_orig_winhttp_query_headers = NULL;
static void* g_orig_winhttp_set_option = NULL;
static void* g_orig_winhttp_ws_complete_upgrade = NULL;
static void* g_orig_winhttp_ws_send = NULL;
static void* g_orig_winhttp_ws_receive = NULL;
static void* g_orig_internet_connect_w = NULL;
static void* g_orig_internet_connect_a = NULL;
static void* g_orig_http_open_request_w = NULL;
static void* g_orig_http_send_request_w = NULL;
static void* g_orig_http_send_request_a = NULL;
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
static void* g_orig_msquic_open_version = NULL;
static void* g_orig_msquic_open2 = NULL;
static void* g_orig_msquic_stream_send = NULL;
static volatile uint32_t g_msquic_hook_in_progress = 0u;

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

static PVOID WINAPI HookInternetConnectA(_In_ PVOID h_internet, _In_ LPCSTR server_name,
                                         _In_ WORD server_port, _In_opt_ LPCSTR username,
                                         _In_opt_ LPCSTR password, _In_ DWORD service,
                                         _In_ DWORD flags, _In_ DWORD_PTR context) {
  SvInternetConnectAFn orig = (SvInternetConnectAFn)g_orig_internet_connect_a;
  const void* ret_addr = _ReturnAddress();
  PVOID res =
      orig(h_internet, server_name, server_port, username, password, service, flags, context);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddAnsiString(&tlv, 0u, server_name, 192u);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)server_port);
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)service);
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishTlvWithCaller(kSvApiInternetConnectA, kSvApiCatNetwork, 0u, (res != NULL) ? 1 : 0,
                               &caller, ((uint64_t)service << 32) | (uint64_t)server_port, &tlv);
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

__declspec(noinline) static void AddCountedAnsiHeadersToTlv(_Inout_ SvTlvBuilder* tlv,
                                                            _In_ uint8_t slot,
                                                            _In_opt_ LPCSTR headers,
                                                            _In_ DWORD headers_len) {
  if (headers == NULL || headers_len == 0u) {
    return;
  }
  if (headers_len == (DWORD)-1L) {
    (void)SvTlvAddAnsiString(tlv, slot, headers, 192u);
    return;
  }
  char hdr_buf[192] = {0};
  const size_t to_copy =
      (headers_len < (DWORD)sizeof(hdr_buf)) ? (size_t)headers_len : sizeof(hdr_buf);
  if (!SvSafeCopyBytes(hdr_buf, headers, to_copy)) {
    tlv->flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
    return;
  }
  size_t actual_len = 0u;
  while (actual_len < to_copy && hdr_buf[actual_len] != '\0') {
    ++actual_len;
  }
  if (headers_len > (DWORD)sizeof(hdr_buf) && actual_len == sizeof(hdr_buf)) {
    tlv->flags |= (uint16_t)kSvEventFlagTruncated;
  }
  if (actual_len > 0u) {
    (void)SvTlvAddUtf8(tlv, slot, hdr_buf, actual_len);
  }
}

static BOOL WINAPI HookHttpSendRequestA(_In_ PVOID h_request, _In_opt_ LPCSTR headers,
                                        _In_ DWORD headers_len, _In_opt_ LPVOID optional,
                                        _In_ DWORD optional_len) {
  SvHttpSendRequestAFn orig = (SvHttpSendRequestAFn)g_orig_http_send_request_a;
  const void* ret_addr = _ReturnAddress();

  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  bool pre_captured = false;
  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    AddCountedAnsiHeadersToTlv(&tlv, 0u, headers, headers_len);
    if (optional != NULL && optional_len > 0u) {
      (void)SvTlvAddBytesPreview(&tlv, 1u, optional, (uint32_t)optional_len, 128u);
    }
    (void)SvTlvAddU32(&tlv, 2u, (uint32_t)optional_len);
    pre_captured = true;
    SvReentrancyLeave(slot);
  }

  const BOOL ok = orig(h_request, headers, headers_len, optional, optional_len);

  if (pre_captured && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvHookPublishTlvWithCaller(kSvApiHttpSendRequestA, kSvApiCatNetwork, 0u, ok ? 1 : 0, &caller,
                               (uint64_t)optional_len, &tlv);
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
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, h_request);
      (void)SvTlvAddU32(&tlv, 1u, (uint32_t)info_level);
      SvHookPublishTlvWithCaller(kSvApiHttpQueryInfoW, kSvApiCatNetwork, 0u, 1, &caller,
                                 (uint64_t)info_level, &tlv);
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
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU64(&tlv, 0u, (uint64_t)s);
    (void)SvTlvAddSockAddr(&tlv, 1u, name, namelen);
    SvHookPublishTlvWithCaller(kSvApiWsaConnect, kSvApiCatNetwork, 0u, (int32_t)res, &caller,
                               (uint64_t)s, &tlv);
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
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU64(&tlv, 0u, (uint64_t)s);
    (void)SvTlvAddSockAddr(&tlv, 1u, name, namelen);
    SvHookPublishTlvWithCaller(kSvApiSocketConnect, kSvApiCatNetwork, 0u, (int32_t)res, &caller,
                               (uint64_t)s, &tlv);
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
// Extended WinHTTP (WriteData, Headers, Options, WebSockets) & MsQuic Hooks
// ---------------------------------------------------------------------------

static BOOL WINAPI HookWinHttpWriteData(_In_ PVOID h_request, _In_opt_ LPCVOID buffer,
                                        _In_ DWORD bytes_to_write, _Out_opt_ LPDWORD written) {
  SvWinHttpWriteDataFn orig = (SvWinHttpWriteDataFn)g_orig_winhttp_write_data;
  const void* ret_addr = _ReturnAddress();

  uint8_t pre_body[160] = {0};
  uint16_t cap_len = 0u;
  uint32_t slot = 0u;
  if (buffer != NULL && bytes_to_write > 0u && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    const uint16_t to_copy = (bytes_to_write < (DWORD)sizeof(pre_body))
                                 ? (uint16_t)bytes_to_write
                                 : (uint16_t)sizeof(pre_body);
    if (SvSafeCopyBytes(pre_body, buffer, to_copy)) {
      cap_len = to_copy;
    }
    SvReentrancyLeave(slot);
  }

  const BOOL ok = orig(h_request, buffer, bytes_to_write, written);

  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, h_request);
    if (bytes_to_write > 0u) {
      (void)SvTlvAddBytesPreview(&tlv, 1u, pre_body, (uint32_t)bytes_to_write, cap_len);
    }
    SvHookPublishTlvWithCaller(kSvApiWinHttpWriteData, kSvApiCatNetwork, 0u, ok ? 1 : 0, &caller,
                               (uint64_t)bytes_to_write, &tlv);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookWinHttpReceiveResponse(_In_ PVOID h_request, _In_opt_ LPVOID reserved) {
  SvWinHttpReceiveResponseFn orig = (SvWinHttpReceiveResponseFn)g_orig_winhttp_receive_response;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(h_request, reserved);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, h_request);
    SvHookPublishTlvWithCaller(kSvApiWinHttpReceiveResponse, kSvApiCatNetwork, 0u, ok ? 1 : 0,
                               &caller, (uint64_t)(uintptr_t)h_request, &tlv);
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookWinHttpQueryHeaders(_In_ PVOID h_request, _In_ DWORD info_level,
                                           _In_opt_ LPCWSTR header_name, _Out_opt_ LPVOID buffer,
                                           _Inout_ LPDWORD buffer_len, _Inout_opt_ LPDWORD index) {
  SvWinHttpQueryHeadersFn orig = (SvWinHttpQueryHeadersFn)g_orig_winhttp_query_headers;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(h_request, info_level, header_name, buffer, buffer_len, index);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    if (caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, h_request);
      (void)SvTlvAddU32(&tlv, 1u, (uint32_t)info_level);
      if (header_name != NULL) {
        (void)SvTlvAddWideString(&tlv, 2u, (const uint16_t*)header_name, 128u);
      }
      SvHookPublishTlvWithCaller(kSvApiWinHttpQueryHeaders, kSvApiCatNetwork, 0u, ok ? 1 : 0,
                                 &caller, (uint64_t)info_level, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static BOOL WINAPI HookWinHttpSetOption(_In_opt_ PVOID h_internet, _In_ DWORD option,
                                        _In_opt_ LPVOID buffer, _In_ DWORD buffer_len) {
  SvWinHttpSetOptionFn orig = (SvWinHttpSetOptionFn)g_orig_winhttp_set_option;
  const void* ret_addr = _ReturnAddress();
  const BOOL ok = orig(h_internet, option, buffer, buffer_len);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    const bool notable_opt = (option == 31u || option == 38u || option == 45u || option == 84u ||
                              option == 114u || option == 133u || option == 9u || option == 10u);
    if (notable_opt || caller.trust_tier >= kSvCallerTrustApp) {
      SvTlvBuilder tlv;
      SvTlvInit(&tlv);
      (void)SvTlvAddPtr(&tlv, 0u, h_internet);
      (void)SvTlvAddU32(&tlv, 1u, (uint32_t)option);
      (void)SvTlvAddU32(&tlv, 2u, (uint32_t)buffer_len);
      SvHookPublishTlvWithCaller(kSvApiWinHttpSetOption, kSvApiCatNetwork, 0u, ok ? 1 : 0, &caller,
                                 ((uint64_t)option << 32) | (uint64_t)buffer_len, &tlv);
    }
    SvReentrancyLeave(slot);
  }
  return ok;
}

static PVOID WINAPI HookWinHttpWebSocketCompleteUpgrade(_In_ PVOID h_request,
                                                        _In_ DWORD_PTR context) {
  SvWinHttpWebSocketCompleteUpgradeFn orig =
      (SvWinHttpWebSocketCompleteUpgradeFn)g_orig_winhttp_ws_complete_upgrade;
  const void* ret_addr = _ReturnAddress();
  PVOID ws = orig(h_request, context);

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, h_request);
    (void)SvTlvAddPtr(&tlv, 1u, ws);
    SvHookPublishTlvWithCaller(kSvApiWinHttpWebSocketCompleteUpgrade, kSvApiCatNetwork, 0u,
                               (ws != NULL) ? 1 : 0, &caller, (uint64_t)(uintptr_t)ws, &tlv);
    SvReentrancyLeave(slot);
  }
  return ws;
}

static DWORD WINAPI HookWinHttpWebSocketSend(_In_ PVOID h_websocket, _In_ DWORD buffer_type,
                                             _In_opt_ PVOID buffer, _In_ DWORD buffer_len) {
  SvWinHttpWebSocketSendFn orig = (SvWinHttpWebSocketSendFn)g_orig_winhttp_ws_send;
  const void* ret_addr = _ReturnAddress();

  uint8_t pre_ws[160] = {0};
  uint16_t cap_len = 0u;
  uint32_t slot = 0u;
  if (buffer != NULL && buffer_len > 0u && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    const uint16_t to_copy =
        (buffer_len < (DWORD)sizeof(pre_ws)) ? (uint16_t)buffer_len : (uint16_t)sizeof(pre_ws);
    if (SvSafeCopyBytes(pre_ws, buffer, to_copy)) {
      cap_len = to_copy;
    }
    SvReentrancyLeave(slot);
  }

  const DWORD res = orig(h_websocket, buffer_type, buffer, buffer_len);

  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, h_websocket);
    (void)SvTlvAddU32(&tlv, 1u, (uint32_t)buffer_type);
    if (buffer_len > 0u) {
      (void)SvTlvAddBytesPreview(&tlv, 2u, pre_ws, (uint32_t)buffer_len, cap_len);
    }
    SvHookPublishTlvWithCaller(kSvApiWinHttpWebSocketSend, kSvApiCatNetwork, 0u, (int32_t)res,
                               &caller, (uint64_t)buffer_len, &tlv);
    SvReentrancyLeave(slot);
  }
  return res;
}

static DWORD WINAPI HookWinHttpWebSocketReceive(_In_ PVOID h_websocket, _Out_ PVOID buffer,
                                                _In_ DWORD buffer_len, _Out_ DWORD* bytes_read,
                                                _Out_ DWORD* buffer_type) {
  SvWinHttpWebSocketReceiveFn orig = (SvWinHttpWebSocketReceiveFn)g_orig_winhttp_ws_receive;
  const void* ret_addr = _ReturnAddress();
  const DWORD res = orig(h_websocket, buffer, buffer_len, bytes_read, buffer_type);

  uint32_t slot = 0u;
  if (res == 0u && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    uint32_t got = 0u;
    uint32_t btype = 0u;
    if (bytes_read != NULL) {
      (void)SvSafeReadU32(bytes_read, &got);
    }
    if (buffer_type != NULL) {
      (void)SvSafeReadU32(buffer_type, &btype);
    }
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, h_websocket);
    (void)SvTlvAddU32(&tlv, 1u, btype);
    if (buffer != NULL && got > 0u) {
      (void)SvTlvAddBytesPreview(&tlv, 2u, buffer, got, 160u);
    }
    SvHookPublishTlvWithCaller(kSvApiWinHttpWebSocketReceive, kSvApiCatNetwork, 0u, (int32_t)res,
                               &caller, (uint64_t)got, &tlv);
    SvReentrancyLeave(slot);
  }
  return res;
}

static LONG __cdecl HookMsQuicStreamSend(_In_ PVOID stream, _In_opt_ const SvQuicBuffer* buffers,
                                         _In_ uint32_t buffer_count, _In_ uint32_t flags,
                                         _In_opt_ PVOID client_send_context) {
  SvMsQuicStreamSendFn orig = (SvMsQuicStreamSendFn)SvAtomicLoadPtr(&g_orig_msquic_stream_send);
  const void* ret_addr = _ReturnAddress();

  uint8_t pre_quic[160] = {0};
  uint32_t total_len = 0u;
  uint16_t cap_len = 0u;
  uint32_t slot = 0u;
  if (buffers != NULL && buffer_count > 0u && SvRingIsActive() && SvReentrancyEnter(&slot)) {
    const uint32_t max_bufs = (buffer_count <= 8u) ? buffer_count : 8u;
    for (uint32_t i = 0u; i < max_bufs; ++i) {
      SvQuicBuffer qb = {0};
      if (!SvSafeCopyBytes(&qb, &buffers[i], sizeof(qb))) {
        break;
      }
      if (qb.length > 0u) {
        if (cap_len == 0u && qb.buffer != NULL) {
          const uint16_t to_copy = (qb.length < (uint32_t)sizeof(pre_quic))
                                       ? (uint16_t)qb.length
                                       : (uint16_t)sizeof(pre_quic);
          if (SvSafeCopyBytes(pre_quic, qb.buffer, to_copy)) {
            cap_len = to_copy;
          }
        }
        if (qb.length <= (0xFFFFFFFFu - total_len)) {
          total_len += qb.length;
        } else {
          total_len = 0xFFFFFFFFu;
        }
      }
    }
    SvReentrancyLeave(slot);
  }

  const LONG st = orig(stream, buffers, buffer_count, flags, client_send_context);

  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, stream);
    (void)SvTlvAddU32(&tlv, 1u, flags);
    if (total_len > 0u) {
      (void)SvTlvAddBytesPreview(&tlv, 2u, pre_quic, total_len, cap_len);
    }
    SvHookPublishTlvWithCaller(kSvApiMsQuicStreamSend, kSvApiCatNetwork, 0u, (int32_t)st, &caller,
                               (uint64_t)total_len, &tlv);
    SvReentrancyLeave(slot);
  }
  return st;
}

static void InstallMsQuicStreamSendHook(_In_opt_ const void* table_ptr) {
  if (table_ptr == NULL || SvAtomicLoadPtr(&g_orig_msquic_stream_send) != NULL) {
    return;
  }
  if (SvAtomicCompareExchangeU32(&g_msquic_hook_in_progress, 1u, 0u) != 0u) {
    return;
  }
  if (SvAtomicLoadPtr(&g_orig_msquic_stream_send) == NULL) {
    const void* const* fn_table = (const void* const*)table_ptr;
    PVOID stream_send_fn = NULL;
    if (SvSafeReadPtr(&fn_table[kSvMsQuicApiTableStreamSendIndex], &stream_send_fn) &&
        stream_send_fn != NULL) {
      PVOID msquic_base = NULL;
      if (RtlPcToFileHeader(stream_send_fn, &msquic_base) != NULL && msquic_base != NULL) {
        (void)SvModuleInstallSingleDynamicHook("msquic!StreamSend", msquic_base, stream_send_fn,
                                               (void*)HookMsQuicStreamSend,
                                               &g_orig_msquic_stream_send);
      }
    }
  }
  SvAtomicStoreU32(&g_msquic_hook_in_progress, 0u);
}

static LONG __cdecl HookMsQuicOpenVersion(_In_ uint32_t version, _Out_ const void** quic_api) {
  SvMsQuicOpenVersionFn orig = (SvMsQuicOpenVersionFn)g_orig_msquic_open_version;
  const void* ret_addr = _ReturnAddress();
  const LONG st = orig(version, quic_api);

  PVOID table_ptr = NULL;
  if (st == 0 && quic_api != NULL && SvSafeReadPtr((const void*)quic_api, &table_ptr) &&
      table_ptr != NULL && version == kSvMsQuicApiVersion2) {
    InstallMsQuicStreamSendHook(table_ptr);
  }

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU32(&tlv, 0u, version);
    SvHookPublishTlvWithCaller(kSvApiMsQuicOpenVersion, kSvApiCatNetwork, 0u, (int32_t)st, &caller,
                               (uint64_t)version, &tlv);
    SvReentrancyLeave(slot);
  }
  return st;
}

static LONG __cdecl HookMsQuicOpen2(_Out_ const void** quic_api) {
  SvMsQuicOpen2Fn orig = (SvMsQuicOpen2Fn)g_orig_msquic_open2;
  const void* ret_addr = _ReturnAddress();
  const LONG st = orig(quic_api);

  PVOID table_ptr = NULL;
  if (st == 0 && quic_api != NULL && SvSafeReadPtr((const void*)quic_api, &table_ptr) &&
      table_ptr != NULL) {
    InstallMsQuicStreamSendHook(table_ptr);
  }

  uint32_t slot = 0u;
  if (SvRingIsActive() && SvReentrancyEnter(&slot)) {
    SvCallerInfo caller = {0};
    SvClassifyCallerAddress(ret_addr, &caller);
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddPtr(&tlv, 0u, table_ptr);
    SvHookPublishTlvWithCaller(kSvApiMsQuicOpen2, kSvApiCatNetwork, 0u, (int32_t)st, &caller,
                               (uint64_t)(uintptr_t)table_ptr, &tlv);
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
    {"WinHttpWriteData", "winhttp!WinHttpWriteData", (void*)HookWinHttpWriteData,
     &g_orig_winhttp_write_data, false},
    {"WinHttpReceiveResponse", "winhttp!WinHttpReceiveResponse", (void*)HookWinHttpReceiveResponse,
     &g_orig_winhttp_receive_response, false},
    {"WinHttpQueryHeaders", "winhttp!WinHttpQueryHeaders", (void*)HookWinHttpQueryHeaders,
     &g_orig_winhttp_query_headers, false},
    {"WinHttpSetOption", "winhttp!WinHttpSetOption", (void*)HookWinHttpSetOption,
     &g_orig_winhttp_set_option, false},
    {"WinHttpWebSocketCompleteUpgrade", "winhttp!WinHttpWebSocketCompleteUpgrade",
     (void*)HookWinHttpWebSocketCompleteUpgrade, &g_orig_winhttp_ws_complete_upgrade, false},
    {"WinHttpWebSocketSend", "winhttp!WinHttpWebSocketSend", (void*)HookWinHttpWebSocketSend,
     &g_orig_winhttp_ws_send, false},
    {"WinHttpWebSocketReceive", "winhttp!WinHttpWebSocketReceive",
     (void*)HookWinHttpWebSocketReceive, &g_orig_winhttp_ws_receive, false},
};

static const SvHookSpec kSvMsQuicSpecs[] = {
    {"MsQuicOpenVersion", "msquic!MsQuicOpenVersion", (void*)HookMsQuicOpenVersion,
     &g_orig_msquic_open_version, false},
    {"MsQuicOpen2", "msquic!MsQuicOpen2", (void*)HookMsQuicOpen2, &g_orig_msquic_open2, false},
};

static const SvHookSpec kSvWinInetSpecs[] = {
    {"InternetConnectW", "wininet!InternetConnectW", (void*)HookInternetConnectW,
     &g_orig_internet_connect_w, false},
    {"InternetConnectA", "wininet!InternetConnectA", (void*)HookInternetConnectA,
     &g_orig_internet_connect_a, false},
    {"HttpOpenRequestW", "wininet!HttpOpenRequestW", (void*)HookHttpOpenRequestW,
     &g_orig_http_open_request_w, false},
    {"HttpSendRequestW", "wininet!HttpSendRequestW", (void*)HookHttpSendRequestW,
     &g_orig_http_send_request_w, false},
    {"HttpSendRequestA", "wininet!HttpSendRequestA", (void*)HookHttpSendRequestA,
     &g_orig_http_send_request_a, false},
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
  } else if (mod_id == kSvModMsQuic) {
    *out_specs = kSvMsQuicSpecs;
    *out_count = sizeof(kSvMsQuicSpecs) / sizeof(kSvMsQuicSpecs[0]);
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
