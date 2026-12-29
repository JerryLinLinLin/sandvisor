#!/usr/bin/env python3
"""
Sandvisor Curated Software Store Catalog Harvester (v2)
=======================================================
1. Verifies every curated WinGet ID against Microsoft's Authenticode-verified source2.msix (index.db).
2. Fetches official merged WinGet manifests via Microsoft's SHA-256-verified v2 CDN chain:
     index.db (packages.hash) -> versionData.mszyml (MSZIP via cabinet.dll) -> merged YAML (s256H)
   Extracts official ShortDescription (en-US, zh-CN/zh-Hans, zh-TW/zh-Hant, ja-JP), Publisher,
   HomepageUrl, License, LicenseUrl, LatestVersion, and Microsoft CDN Icons[].
3. Automatically harvests and normalizes 64x64 RGBA PNG icons (<= 64 KB) with strict SSRF protection
   and luminance-based dark-theme backdrop detection across:
     (1) Existing verified catalog/v2/icons/ (unless --refresh-icons)
     (2) Existing verified legacy catalog/v1/icons/ migration
     (3) Official Microsoft WinGet CDN Icons[] (SHA-256 verified)
     (4) homarr-labs/dashboard-icons PNG catalog
     (5) selfh.st/icons PNG catalog
     (6) Devolutions/UniGetUI screenshot-database-v2.json
     (7) Official GitHub org avatar / HTTPS site favicon
4. Writes compact UTF-8 catalog/v2/manifest.json + NOTICE.txt and preserves legacy catalog/v1/manifest.json
   by refreshing only latestVersion in place for older released v1.6.0 clients.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import datetime
import hashlib
import http.client
import io
import ipaddress
import json
import os
import re
import socket
import sqlite3
import ssl
import sys
import threading
import urllib.error
import urllib.parse
from typing import Any

try:
    from PIL import Image
except ImportError as exc:
    raise SystemExit(
        "Pillow is required for icon normalization. Install with: python -m pip install Pillow"
    ) from exc

# Enforce strict pixel cap before Pillow allocates decode buffers (prevents decompression bombs).
Image.MAX_IMAGE_PIXELS = 4096 * 4096
MAX_ICON_SOURCE_DIM = 4096

USER_AGENT = "Sandvisor-CatalogSync/2.0 (+https://github.com/JerryLinLinLin/sandvisor)"
WINGET_CDN_BASE = "https://cdn.winget.microsoft.com/cache/"
MAX_CDN_BYTES = 512 * 1024
MAX_MSZIP_UNCOMPRESSED = 1024 * 1024
MAX_ICON_DOWNLOAD_BYTES = 2 * 1024 * 1024
MAX_FINAL_ICON_BYTES = 64 * 1024
TARGET_ICON_SIZE = 64
MAX_REDIRECTS = 3

DASHBOARD_ICONS_METADATA_URL = "https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons@main/metadata.json"
DASHBOARD_ICONS_PNG_TMPL = "https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons@main/png/{slug}.png"
SELFHST_INDEX_URL = "https://cdn.jsdelivr.net/gh/selfhst/icons@main/index.json"
SELFHST_PNG_TMPL = "https://cdn.jsdelivr.net/gh/selfhst/icons@main/png/{slug}.png"
UNIGETUI_DB_URL = "https://cdn.jsdelivr.net/gh/Devolutions/UniGetUI@main/WebBasedData/screenshot-database-v2.json"

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SAFE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,80}$")

# ---------- Windows cabinet.dll MSZIP Decompression ----------

_CABINET = None


def decompress_mszip(data: bytes) -> bytes:
    global _CABINET
    if not data:
        raise ValueError("Empty MSZIP payload")
    if os.name != "nt":
        raise RuntimeError("cabinet.dll MSZIP decompression requires Windows")
    if _CABINET is None:
        cab = ctypes.WinDLL("cabinet.dll", use_last_error=True)
        cab.CreateDecompressor.argtypes = [ctypes.c_uint32, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        cab.CreateDecompressor.restype = ctypes.c_int
        cab.Decompress.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        cab.Decompress.restype = ctypes.c_int
        cab.CloseDecompressor.argtypes = [ctypes.c_void_p]
        cab.CloseDecompressor.restype = ctypes.c_int
        _CABINET = cab

    handle = ctypes.c_void_p()
    if not _CABINET.CreateDecompressor(2, None, ctypes.byref(handle)):
        raise OSError(f"CreateDecompressor failed (win32={ctypes.get_last_error()})")
    try:
        out_len = ctypes.c_size_t(0)
        ok = _CABINET.Decompress(handle, data, len(data), None, 0, ctypes.byref(out_len))
        err = ctypes.get_last_error()
        if ok or err != 122:
            raise ValueError(f"Invalid MSZIP header (ok={ok}, win32={err})")
        if out_len.value <= 0 or out_len.value > MAX_MSZIP_UNCOMPRESSED:
            raise ValueError(f"MSZIP uncompressed size out of bounds: {out_len.value}")
        buf = ctypes.create_string_buffer(out_len.value)
        actual = ctypes.c_size_t(0)
        if not _CABINET.Decompress(handle, data, len(data), buf, out_len.value, ctypes.byref(actual)):
            raise OSError(f"Decompress failed (win32={ctypes.get_last_error()})")
        return buf.raw[: actual.value]
    finally:
        _CABINET.CloseDecompressor(handle)


# ---------- SSRF-Hardened IP-Pinned HTTPS Fetcher ----------

_TLS_CONTEXT = ssl.create_default_context()


def validate_public_https_url(url: str) -> tuple[urllib.parse.ParseResult, list[str]]:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError(f"Only HTTPS URLs with a valid host are allowed: {url}")
    if parsed.username or parsed.password:
        raise ValueError(f"URL userinfo is not allowed: {url}")
    if parsed.port not in (None, 443):
        raise ValueError(f"Only standard HTTPS port 443 is allowed: {url}")
    host = parsed.hostname
    if host.lower() in ("localhost", "ip6-localhost"):
        raise ValueError(f"Blocked loopback host: {host}")
    infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError(f"DNS lookup returned no addresses for {host}")
    ipv4_addrs: list[str] = []
    ipv6_addrs: list[str] = []
    seen: set[str] = set()
    for info in infos:
        ip_str = info[4][0]
        raw_ip = ipaddress.ip_address(ip_str)
        ip = getattr(raw_ip, "ipv4_mapped", None) or raw_ip
        if (
            not ip.is_global
            or ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ValueError(f"Blocked non-public IP {ip_str} for host {host}")
        if ip_str not in seen:
            seen.add(ip_str)
            if isinstance(raw_ip, ipaddress.IPv4Address):
                ipv4_addrs.append(ip_str)
            else:
                ipv6_addrs.append(ip_str)
    # Prefer IPv4 first so IPv4-only CI runners connect immediately without IPv6 timeout lag.
    return parsed, ipv4_addrs + ipv6_addrs


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, pinned_ip: str, timeout: float = 15) -> None:
        super().__init__(host=host, port=443, timeout=timeout, context=_TLS_CONTEXT)
        self._pinned_ip = pinned_ip
        self._sni_host = host

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_host)
        except Exception:
            raw_sock.close()
            raise


def fetch_https_bounded(
    url: str,
    max_bytes: int,
    timeout: int = 15,
    allowed_hosts: set[str] | None = None,
) -> bytes:
    current_url = url
    for _ in range(MAX_REDIRECTS + 1):
        parsed, pinned_ips = validate_public_https_url(current_url)
        host = parsed.hostname or ""
        if allowed_hosts is not None and host.lower() not in allowed_hosts:
            raise ValueError(f"Host '{host}' is outside allowlist")

        target = parsed.path or "/"
        if parsed.query:
            target = f"{target}?{parsed.query}"

        last_err: Exception | None = None
        host_header = f"[{host}]" if ":" in host else host
        for pinned_ip in pinned_ips[:3]:
            conn = _PinnedHTTPSConnection(host=host, pinned_ip=pinned_ip, timeout=timeout)
            try:
                conn.request(
                    "GET",
                    target,
                    headers={"User-Agent": USER_AGENT, "Host": host_header, "Accept-Encoding": "identity"},
                )
                resp = conn.getresponse()
                if resp.status in (301, 302, 303, 307, 308):
                    loc = resp.getheader("Location")
                    if not loc:
                        raise urllib.error.HTTPError(current_url, resp.status, resp.reason, resp.headers, None)
                    current_url = urllib.parse.urljoin(current_url, loc)
                    last_err = None
                    break
                if resp.status != 200:
                    raise urllib.error.HTTPError(current_url, resp.status, resp.reason, resp.headers, None)

                declared = resp.getheader("Content-Length")
                if declared and declared.isdigit() and int(declared) > max_bytes:
                    raise ValueError(f"Payload too large ({declared} > {max_bytes})")

                chunks = []
                total = 0
                while True:
                    chunk = resp.read(16384)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError(f"Download exceeded {max_bytes} bytes")
                    chunks.append(chunk)
                return b"".join(chunks)
            except urllib.error.HTTPError:
                raise
            except (OSError, http.client.HTTPException) as exc:
                last_err = exc
                continue
            finally:
                conn.close()
        else:
            if last_err is not None:
                raise last_err
            raise OSError(f"Failed to connect to {host}")
    raise ValueError(f"Too many redirects for {url}")


# ---------- WinGet YAML Parser (mirrors WingetMergedManifestParser.cs) ----------


def _unescape_double_quoted(raw: str) -> str:
    if len(raw) < 2 or raw[0] != '"':
        return raw
    out = []
    i = 1
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == '"':
            break
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        i += 1
        esc = raw[i]
        if esc == '"':
            out.append('"')
        elif esc == "\\":
            out.append("\\")
        elif esc == "/":
            out.append("/")
        elif esc == "n":
            out.append("\n")
        elif esc == "r":
            out.append("\r")
        elif esc == "t":
            out.append("\t")
        elif esc == "x" and i + 2 < n:
            try:
                out.append(chr(int(raw[i + 1 : i + 3], 16)))
                i += 2
            except ValueError:
                out.append(esc)
        elif esc == "u" and i + 4 < n:
            try:
                out.append(chr(int(raw[i + 1 : i + 5], 16)))
                i += 4
            except ValueError:
                out.append(esc)
        elif esc == "U" and i + 8 < n:
            try:
                out.append(chr(int(raw[i + 1 : i + 9], 16)))
                i += 8
            except ValueError:
                out.append(esc)
        else:
            out.append(esc)
        i += 1
    return "".join(out)


def _unescape_single_quoted(raw: str) -> str:
    if len(raw) < 2 or raw[0] != "'":
        return raw
    out = []
    i = 1
    n = len(raw)
    while i < n:
        if raw[i] == "'":
            if i + 1 < n and raw[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            break
        out.append(raw[i])
        i += 1
    return "".join(out)


def _advance_double_closed(segment: str, start: int, escaped: bool) -> tuple[bool, bool]:
    esc = escaped
    for ch in segment[start:]:
        if esc:
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == '"':
            return True, False
    return False, esc


def _advance_single_closed(segment: str, start: int) -> bool:
    i = start
    n = len(segment)
    while i < n:
        if segment[i] == "'":
            if i + 1 < n and segment[i + 1] == "'":
                i += 2
                continue
            return True
        i += 1
    return False


def _parse_block_header(raw: str) -> tuple[bool, str, int] | None:
    if not raw or raw[0] not in ("|", ">"):
        return None
    folded = raw[0] == ">"
    chomp = ""
    explicit_indent = 0
    for ch in raw[1:]:
        if ch in ("-", "+") and not chomp:
            chomp = ch
        elif "1" <= ch <= "9" and explicit_indent == 0:
            explicit_indent = int(ch)
        else:
            return None
    return folded, chomp, explicit_indent


def _split_kv(text: str) -> tuple[str, str] | None:
    if not text or text[0] in ('"', "'", "-"):
        return None
    idx = text.find(":")
    if idx <= 0:
        return None
    if idx + 1 < len(text) and not text[idx + 1].isspace():
        return None
    key = text[:idx].strip()
    if not key:
        return None
    val = text[idx + 1 :].strip() if idx + 1 < len(text) else ""
    return key, val


def _read_scalar(lines: list[str], idx: int, key_indent: int, raw: str) -> tuple[str, int]:
    block_hdr = _parse_block_header(raw)
    if block_hdr is not None:
        folded, chomp, explicit_indent = block_hdr
        idx += 1
        block = []
        block_indent = (key_indent + explicit_indent) if explicit_indent > 0 else -1
        while idx < len(lines):
            ln = lines[idx]
            if not ln.strip():
                block.append("")
                idx += 1
                continue
            ind = len(ln) - len(ln.lstrip(" "))
            if ind <= key_indent:
                break
            if block_indent < 0:
                block_indent = ind
            block.append(ln[min(ind, block_indent) :])
            idx += 1
        while block and not block[-1] and chomp != "+":
            block.pop()
        if not folded:
            return "\n".join(block), idx
        res = []
        for b in block:
            if not b:
                res.append("\n")
            else:
                if res and res[-1] != "\n":
                    res.append(" ")
                res.append(b)
        return "".join(res), idx

    if raw.startswith('"'):
        parts = [raw]
        closed, esc = _advance_double_closed(raw, 1, False)
        idx += 1
        while not closed and idx < len(lines):
            ln = lines[idx]
            if not ln.strip():
                parts.append("\n")
                esc = False
                idx += 1
                continue
            ind = len(ln) - len(ln.lstrip(" "))
            if ind <= key_indent:
                break
            if parts and not parts[-1].endswith("\n"):
                parts.append(" ")
            esc = False
            seg = ln[ind:]
            parts.append(seg)
            closed, esc = _advance_double_closed(seg, 0, esc)
            idx += 1
        return _unescape_double_quoted("".join(parts)), idx

    if raw.startswith("'"):
        parts = [raw]
        closed = _advance_single_closed(raw, 1)
        idx += 1
        while not closed and idx < len(lines):
            ln = lines[idx]
            if not ln.strip():
                parts.append("\n")
                idx += 1
                continue
            ind = len(ln) - len(ln.lstrip(" "))
            if ind <= key_indent:
                break
            if parts and not parts[-1].endswith("\n"):
                parts.append(" ")
            seg = ln[ind:]
            parts.append(seg)
            closed = _advance_single_closed(seg, 0)
            idx += 1
        return _unescape_single_quoted("".join(parts)), idx

    parts = [raw]
    idx += 1
    while idx < len(lines):
        ln = lines[idx]
        if not ln.strip():
            break
        ind = len(ln) - len(ln.lstrip(" "))
        if ind <= key_indent:
            break
        tr = ln[ind:]
        if tr.startswith("#") or tr.startswith("- "):
            break
        parts.append(" " + tr)
        idx += 1
    return "".join(parts).strip(), idx


def parse_version_data_yaml(text: str, preferred_version: str | None) -> tuple[str, str] | None:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    in_vd = False
    entries: list[tuple[str, str, str]] = []
    cur: dict[str, str] = {}

    def flush():
        v = cur.get("v", "").strip()
        rp = cur.get("rP", "").strip()
        sha = cur.get("s256H", "").strip().lower()
        if v and rp.startswith("manifests/") and ".." not in rp and "\\" not in rp and HEX64_RE.match(sha):
            entries.append((v, rp, sha))
        cur.clear()

    for ln in lines:
        if not ln.strip():
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        tr = ln[ind:]
        if tr.startswith("#"):
            continue
        if ind == 0:
            if tr.startswith("vD:"):
                in_vd = True
                continue
            if not tr.startswith("-"):
                if in_vd:
                    flush()
                    in_vd = False
                continue
        if not in_vd:
            continue
        if tr.startswith("-") and (len(tr) == 1 or tr[1] == " "):
            flush()
            rest = tr[2:].lstrip()
            kv = _split_kv(rest)
            if kv:
                val = _unescape_double_quoted(kv[1]) if kv[1].startswith('"') else (_unescape_single_quoted(kv[1]) if kv[1].startswith("'") else kv[1])
                cur[kv[0]] = val
        else:
            kv = _split_kv(tr)
            if kv:
                val = _unescape_double_quoted(kv[1]) if kv[1].startswith('"') else (_unescape_single_quoted(kv[1]) if kv[1].startswith("'") else kv[1])
                cur[kv[0]] = val
    flush()
    if not entries:
        return None
    if preferred_version:
        for v, rp, sha in entries:
            if v.lower() == preferred_version.strip().lower():
                return rp, sha
    return entries[0][1], entries[0][2]


def parse_merged_manifest_yaml(text: str) -> dict[str, Any]:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    root_locale: dict[str, str] = {}
    localizations: list[dict[str, str]] = []
    icons: list[dict[str, str]] = []

    def parse_map_sequence(start_idx: int, target_list: list[dict[str, str]]) -> int:
        i = start_idx
        cur: dict[str, str] | None = None
        dash_ind = -1
        prop_ind = -1
        while i < len(lines):
            ln = lines[i]
            if not ln.strip():
                i += 1
                continue
            ind = len(ln) - len(ln.lstrip(" "))
            tr = ln[ind:]
            if tr.startswith("#"):
                i += 1
                continue
            is_dash = tr.startswith("-") and (len(tr) == 1 or tr[1] == " ")
            if ind == 0 and not is_dash:
                break
            if dash_ind < 0:
                if not is_dash:
                    break
                dash_ind = ind
            if ind < dash_ind:
                break
            if ind == dash_ind and is_dash:
                cur = {}
                target_list.append(cur)
                prop_ind = ind + 2
                rest = tr[2:].lstrip()
                kv = _split_kv(rest) if rest else None
                if kv and kv[1]:
                    val, i = _read_scalar(lines, i, prop_ind, kv[1])
                    cur[kv[0]] = val
                    continue
                i += 1
                continue
            if cur is None or ind > prop_ind:
                i += 1
                continue
            if ind == prop_ind and not is_dash:
                kv = _split_kv(tr)
                if kv and kv[1]:
                    val, i = _read_scalar(lines, i, prop_ind, kv[1])
                    cur[kv[0]] = val
                    continue
            i += 1
        return i

    i = 0
    while i < len(lines):
        ln = lines[i]
        if not ln.strip():
            i += 1
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        tr = ln[ind:]
        if tr.startswith("#") or ind > 0:
            i += 1
            continue
        kv = _split_kv(tr)
        if not kv:
            i += 1
            continue
        key, raw = kv
        if key == "Localization" and not raw:
            i = parse_map_sequence(i + 1, localizations)
            continue
        if key == "Icons" and not raw:
            i = parse_map_sequence(i + 1, icons)
            continue
        if not raw:
            i += 1
            continue
        val, i = _read_scalar(lines, i, 0, raw)
        root_locale[key] = val

    all_locales = [root_locale] + localizations

    def pick_locale_value(priorities: list[str], field: str, allow_en_prefix: bool = False) -> str | None:
        for loc in priorities:
            for blk in all_locales:
                if blk.get("PackageLocale", "").strip().lower() == loc.lower():
                    val = blk.get(field, "").strip()
                    if val:
                        return val
        if allow_en_prefix:
            for blk in all_locales:
                if blk.get("PackageLocale", "").strip().lower().startswith("en-"):
                    val = blk.get(field, "").strip()
                    if val:
                        return val
        return None

    en_short = pick_locale_value(["en-US", "en"], "ShortDescription", allow_en_prefix=True) or root_locale.get("ShortDescription", "").strip() or None
    zh_cn_short = pick_locale_value(["zh-CN", "zh-Hans-CN", "zh-Hans", "zh-SG"], "ShortDescription")
    zh_tw_short = pick_locale_value(["zh-TW", "zh-Hant-TW", "zh-Hant", "zh-HK", "zh-MO"], "ShortDescription")
    ja_jp_short = pick_locale_value(["ja-JP", "ja"], "ShortDescription")

    summary = None
    if en_short:
        summary = {"enUs": en_short}
        if zh_cn_short:
            summary["zhCn"] = zh_cn_short
        if zh_tw_short:
            summary["zhTw"] = zh_tw_short
        if ja_jp_short:
            summary["jaJp"] = ja_jp_short

    publisher = pick_locale_value(["en-US", "en"], "Publisher", allow_en_prefix=True) or root_locale.get("Publisher", "").strip() or None
    homepage = (
        pick_locale_value(["en-US", "en"], "PackageUrl", allow_en_prefix=True)
        or root_locale.get("PackageUrl", "").strip()
        or root_locale.get("PublisherUrl", "").strip()
        or None
    )
    license_name = pick_locale_value(["en-US", "en"], "License", allow_en_prefix=True) or root_locale.get("License", "").strip() or None
    license_url = pick_locale_value(["en-US", "en"], "LicenseUrl", allow_en_prefix=True) or root_locale.get("LicenseUrl", "").strip() or None

    return {
        "summary": summary,
        "publisher": publisher,
        "homepageUrl": homepage,
        "license": license_name,
        "licenseUrl": license_url,
        "publisherUrl": root_locale.get("PublisherUrl", "").strip() or None,
        "icons": icons,
    }


def fetch_winget_cdn_metadata(winget_id: str, latest_version: str | None, hash_hex: str | None) -> dict[str, Any] | None:
    if not hash_hex or not HEX64_RE.match(hash_hex):
        return None
    cdn_hosts = {"cdn.winget.microsoft.com", "winget.azureedge.net"}
    vd_url = f"{WINGET_CDN_BASE}packages/{urllib.parse.quote(winget_id, safe='')}/{hash_hex[:8].lower()}/versionData.mszyml"
    vd_compressed = fetch_https_bounded(vd_url, MAX_CDN_BYTES, timeout=15, allowed_hosts=cdn_hosts)
    if hashlib.sha256(vd_compressed).hexdigest().lower() != hash_hex.lower():
        raise ValueError(f"versionData.mszyml SHA-256 mismatch for {winget_id}")
    vd_yaml = decompress_mszip(vd_compressed).decode("utf-8", errors="replace")
    ref = parse_version_data_yaml(vd_yaml, latest_version)
    if not ref:
        return None
    rp, s256 = ref
    encoded_rp = "/".join(urllib.parse.quote(seg, safe="") for seg in rp.strip("/").split("/"))
    manifest_url = f"{WINGET_CDN_BASE}{encoded_rp}"
    manifest_bytes = fetch_https_bounded(manifest_url, MAX_CDN_BYTES, timeout=15, allowed_hosts=cdn_hosts)
    if hashlib.sha256(manifest_bytes).hexdigest().lower() != s256.lower():
        raise ValueError(f"Merged manifest SHA-256 mismatch for {winget_id}")
    return parse_merged_manifest_yaml(manifest_bytes.decode("utf-8", errors="replace"))


# ---------- Icon Normalization & Multi-Source Harvesting ----------


def _compute_rgba_luminance(rgba: Image.Image) -> tuple[float, int]:
    raw = rgba.tobytes()
    lum_sum = 0.0
    opaque = 0
    for i in range(0, len(raw), 4):
        if raw[i + 3] < 64:
            continue
        lum_sum += 0.2126 * (raw[i] / 255.0) + 0.7152 * (raw[i + 1] / 255.0) + 0.0722 * (raw[i + 2] / 255.0)
        opaque += 1
    return lum_sum, opaque


def normalize_to_png64(raw_bytes: bytes) -> tuple[bytes, bool] | None:
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            # For multi-frame ICO files, pick the largest crisp square frame within safe bounds.
            if getattr(img, "format", "").upper() == "ICO":
                sizes = [
                    s for s in (img.info.get("sizes") or ())
                    if 16 <= s[0] <= MAX_ICON_SOURCE_DIM and 16 <= s[1] <= MAX_ICON_SOURCE_DIM
                ]
                if sizes:
                    best = max(sizes, key=lambda s: (s[0] == s[1], min(s[0], s[1]), s[0] * s[1]))
                    try:
                        img.size = best
                    except Exception:
                        pass
            w, h = img.size
            if w < 16 or h < 16 or w > MAX_ICON_SOURCE_DIM or h > MAX_ICON_SOURCE_DIM:
                return None
            img.load()
            rgba = img.convert("RGBA")
            # Fit inside 64x64 preserving aspect ratio and center on transparent 64x64 canvas.
            scale = min(TARGET_ICON_SIZE / w, TARGET_ICON_SIZE / h)
            nw = max(1, min(TARGET_ICON_SIZE, int(round(w * scale))))
            nh = max(1, min(TARGET_ICON_SIZE, int(round(h * scale))))
            resized = rgba.resize((nw, nh), Image.Resampling.LANCZOS)
            canvas = Image.new("RGBA", (TARGET_ICON_SIZE, TARGET_ICON_SIZE), (0, 0, 0, 0))
            canvas.paste(resized, ((TARGET_ICON_SIZE - nw) // 2, (TARGET_ICON_SIZE - nh) // 2), resized)

            # Luminance analysis for automatic dark-theme light-plate backdrop.
            lum_sum, opaque = _compute_rgba_luminance(canvas)
            if opaque < 32:
                return None
            needs_light_backdrop = (lum_sum / opaque) < 0.24

            out = io.BytesIO()
            canvas.save(out, format="PNG", optimize=True)
            png_bytes = out.getvalue()
            if len(png_bytes) > MAX_FINAL_ICON_BYTES:
                quantized = canvas.quantize(colors=256, method=Image.Quantize.FASTOCTREE)
                out = io.BytesIO()
                quantized.save(out, format="PNG", optimize=True)
                png_bytes = out.getvalue()
            if len(png_bytes) < 33 or len(png_bytes) > MAX_FINAL_ICON_BYTES:
                return None
            return png_bytes, needs_light_backdrop
    except Exception:
        return None


def analyze_existing_png(path: str) -> tuple[str, bool] | None:
    try:
        size = os.path.getsize(path)
        if size < 33 or size > MAX_FINAL_ICON_BYTES:
            return None
        with open(path, "rb") as f:
            data = f.read()
        if data[:8] != b"\x89PNG\r\n\x1a\n":
            return None
        with Image.open(io.BytesIO(data)) as img:
            w, h = img.size
            if w < 1 or h < 1 or w > 128 or h > 128:
                return None
            rgba = img.convert("RGBA")
            lum_sum, opaque = _compute_rgba_luminance(rgba)
            needs_light = (lum_sum / opaque) < 0.24 if opaque > 0 else False
        return hashlib.sha256(data).hexdigest().lower(), needs_light
    except Exception:
        return None


def _norm_slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def load_icon_indexes() -> tuple[set[str], set[str], dict[str, str]]:
    dashboard_slugs: set[str] = set()
    selfhst_slugs: set[str] = set()
    unigetui_icons: dict[str, str] = {}

    try:
        raw = fetch_https_bounded(DASHBOARD_ICONS_METADATA_URL, 4 * 1024 * 1024, timeout=20)
        meta = json.loads(raw.decode("utf-8"))
        if isinstance(meta, dict):
            for slug, info in meta.items():
                if SAFE_SLUG_RE.match(slug.lower()):
                    if not isinstance(info, dict) or info.get("png", True):
                        dashboard_slugs.add(slug.lower())
    except Exception as exc:
        print(f"Warning: could not load dashboard-icons metadata: {exc}", file=sys.stderr)

    try:
        raw = fetch_https_bounded(SELFHST_INDEX_URL, 4 * 1024 * 1024, timeout=20)
        items = json.loads(raw.decode("utf-8"))
        if isinstance(items, list):
            for item in items:
                ref = (item.get("Reference") or "").strip().lower()
                if ref and SAFE_SLUG_RE.match(ref) and str(item.get("PNG", "")).lower() in ("yes", "true", "1"):
                    selfhst_slugs.add(ref)
    except Exception as exc:
        print(f"Warning: could not load selfh.st index: {exc}", file=sys.stderr)

    try:
        raw = fetch_https_bounded(UNIGETUI_DB_URL, 8 * 1024 * 1024, timeout=25)
        doc = json.loads(raw.decode("utf-8"))
        table = doc.get("icons_and_screenshots") if isinstance(doc, dict) else None
        if isinstance(table, dict):
            for key, entry in table.items():
                if not isinstance(entry, dict):
                    continue
                icon_url = (entry.get("icon") or "").strip()
                if icon_url.startswith("https://") and not icon_url.lower().endswith(".svg"):
                    unigetui_icons[key.lower()] = icon_url
    except Exception as exc:
        print(f"Warning: could not load UniGetUI icon database: {exc}", file=sys.stderr)

    print(
        f"Loaded icon indexes: dashboard-icons={len(dashboard_slugs)}, "
        f"selfh.st={len(selfhst_slugs)}, UniGetUI={len(unigetui_icons)}"
    )
    return dashboard_slugs, selfhst_slugs, unigetui_icons


def candidate_slugs(winget_id: str, display_name: str, moniker: str | None) -> list[str]:
    parts = winget_id.split(".")
    tail = parts[-1] if parts else winget_id
    candidates = [
        _norm_slug(display_name),
        _norm_slug(tail),
        _norm_slug(moniker or ""),
        _norm_slug(winget_id.replace(".", "-")),
        re.sub(r"[^a-z0-9]", "", display_name.lower()),
        re.sub(r"[^a-z0-9]", "", tail.lower()),
    ]
    seen: set[str] = set()
    ordered: list[str] = []
    for c in candidates:
        if c and c not in seen:
            seen.add(c)
            ordered.append(c)
    return ordered


def harvest_icon_for_entry(
    entry: dict[str, Any],
    moniker: str | None,
    meta: dict[str, Any] | None,
    dashboard_slugs: set[str],
    selfhst_slugs: set[str],
    unigetui_icons: dict[str, str],
) -> tuple[bytes, bool, str] | None:
    winget_id = entry["wingetId"]
    display_name = entry["displayName"]

    # Priority 1: Official Microsoft WinGet CDN Icons[] (SHA-256 verified)
    if meta and meta.get("icons"):
        for ic in meta["icons"]:
            ic_url = (ic.get("IconUrl") or "").strip()
            ic_sha = (ic.get("IconSha256") or "").strip().lower()
            ic_type = (ic.get("IconFileType") or "").strip().lower()
            if not ic_url.startswith("https://") or ic_type == "svg" or ic_url.lower().endswith(".svg"):
                continue
            try:
                raw = fetch_https_bounded(ic_url, MAX_ICON_DOWNLOAD_BYTES, timeout=12)
                if HEX64_RE.match(ic_sha) and hashlib.sha256(raw).hexdigest().lower() != ic_sha:
                    continue
                norm = normalize_to_png64(raw)
                if norm:
                    return norm[0], norm[1], "winget-cdn"
            except Exception:
                continue

    slugs = candidate_slugs(winget_id, display_name, moniker)

    # Priority 2: homarr-labs/dashboard-icons (pre-rendered PNGs)
    for slug in slugs:
        if slug in dashboard_slugs:
            try:
                raw = fetch_https_bounded(DASHBOARD_ICONS_PNG_TMPL.format(slug=slug), MAX_ICON_DOWNLOAD_BYTES, timeout=12)
                norm = normalize_to_png64(raw)
                if norm:
                    return norm[0], norm[1], "dashboard-icons"
            except Exception:
                continue

    # Priority 3: selfh.st/icons (pre-rendered PNGs)
    for slug in slugs:
        if slug in selfhst_slugs:
            try:
                raw = fetch_https_bounded(SELFHST_PNG_TMPL.format(slug=slug), MAX_ICON_DOWNLOAD_BYTES, timeout=12)
                norm = normalize_to_png64(raw)
                if norm:
                    return norm[0], norm[1], "selfh.st"
            except Exception:
                continue

    # Priority 4: Devolutions/UniGetUI screenshot-database-v2.json
    uniget_keys = [winget_id.lower()] + slugs
    for k in uniget_keys:
        ic_url = unigetui_icons.get(k)
        if not ic_url:
            continue
        try:
            raw = fetch_https_bounded(ic_url, MAX_ICON_DOWNLOAD_BYTES, timeout=12)
            norm = normalize_to_png64(raw)
            if norm:
                return norm[0], norm[1], "unigetui"
        except Exception:
            continue

    # Priority 5: Official GitHub organization avatar or site favicon
    urls_to_check = []
    if meta:
        for field in ("homepageUrl", "publisherUrl"):
            val = (meta.get(field) or "").strip()
            if val.startswith("https://"):
                urls_to_check.append(val)
    for site_url in urls_to_check:
        parsed = urllib.parse.urlparse(site_url)
        host = (parsed.hostname or "").lower()
        if host == "github.com":
            segs = [s for s in parsed.path.split("/") if s]
            if segs:
                gh_avatar = f"https://github.com/{urllib.parse.quote(segs[0], safe='')}.png?size=128"
                try:
                    raw = fetch_https_bounded(gh_avatar, MAX_ICON_DOWNLOAD_BYTES, timeout=10)
                    norm = normalize_to_png64(raw)
                    if norm:
                        return norm[0], norm[1], "github-avatar"
                except Exception:
                    pass
        elif host:
            url_host = f"[{host}]" if ":" in host else host
            for icon_path in ("/apple-touch-icon.png", "/favicon.ico"):
                fav_url = f"https://{url_host}{icon_path}"
                try:
                    raw = fetch_https_bounded(fav_url, MAX_ICON_DOWNLOAD_BYTES, timeout=8)
                    norm = normalize_to_png64(raw)
                    if norm:
                        return norm[0], norm[1], "site-favicon"
                except Exception:
                    continue

    return None


# ---------- SQLite Index Loader ----------


def load_index_db(db_path: str) -> dict[str, tuple[str, str | None, str | None, str | None]]:
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    cur = con.cursor()
    tables = {r[0].lower() for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    records: dict[str, tuple[str, str | None, str | None, str | None]] = {}
    if "packages" in tables:
        cols = {r[1].lower() for r in cur.execute("PRAGMA table_info(packages)")}
        ver_col = "latest_version" if "latest_version" in cols else ("version" if "version" in cols else "NULL")
        moniker_col = "moniker" if "moniker" in cols else "NULL"
        hash_expr = (
            "CASE WHEN typeof(hash) = 'blob' THEN lower(hex(hash)) "
            "WHEN typeof(hash) = 'text' THEN lower(hash) ELSE NULL END"
            if "hash" in cols
            else "NULL"
        )
        for pid, ver, moniker, h in cur.execute(f"SELECT id, {ver_col}, {moniker_col}, {hash_expr} FROM packages WHERE id IS NOT NULL"):
            records[pid.lower()] = (
                pid.strip(),
                str(ver).strip() if ver else None,
                str(moniker).strip() if moniker else None,
                str(h).strip().lower() if h else None,
            )
    elif {"manifest", "ids", "versions"}.issubset(tables):
        for pid, ver in cur.execute("SELECT i.id, v.version FROM manifest m JOIN ids i ON i.rowid=m.id JOIN versions v ON v.rowid=m.version"):
            records[pid.lower()] = (pid.strip(), str(ver).strip() if ver else None, None, None)
    con.close()
    return records


def patch_legacy_v1_manifest(legacy_path: str, index_records: dict[str, tuple[str, str | None, str | None, str | None]]) -> None:
    if not legacy_path or not os.path.isfile(legacy_path):
        return
    with open(legacy_path, "r", encoding="utf-8") as f:
        doc = json.load(f)
    changed = False
    for entry in doc.get("entries", []):
        wid = (entry.get("wingetId") or "").strip().lower()
        rec = index_records.get(wid)
        if rec and rec[1] and entry.get("latestVersion") != rec[1]:
            entry["latestVersion"] = rec[1]
            changed = True
    if changed:
        doc["updatedAtUtc"] = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
        with open(legacy_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(doc, f, ensure_ascii=False, indent=2)
        print(f"Updated latest versions in legacy v1 manifest: {legacy_path}")
    else:
        print("Legacy v1 manifest versions are already up to date.")


def _escape_gha_command(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_md_cell(value: Any) -> str:
    if value is None:
        return ""
    return str(value).replace("|", "\\|").replace("`", "'").replace("\r", " ").replace("\n", " ").strip()


def write_github_step_summary(
    total_curated: int,
    published_count: int,
    missing_entries: list[dict[str, Any]],
    stats: dict[str, int],
    pruned_icons: int,
) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path:
        return
    lines = [
        "### Software Store Catalog Sync",
        "",
        (
            f"- **Published packages**: {published_count} / {total_curated} "
            f"(CDN metadata: {stats['meta_ok']}, official summaries: {stats['summary_ok']})"
        ),
        (
            f"- **Icons**: cached={stats['icon_cached']}, migrated={stats['icon_migrated']}, "
            f"harvested={stats['icon_harvested']}, missing={stats['icon_missing']}, pruned={pruned_icons}"
        ),
    ]
    if missing_entries:
        lines.extend(
            [
                "",
                "> [!WARNING]",
                (
                    f"> Omitted **{len(missing_entries)}** curated package(s) currently absent from "
                    "Microsoft's official `source2.msix` index so live clients do not see un-installable entries."
                ),
                "",
                "| WinGet ID | Display Name | Category |",
                "| :--- | :--- | :--- |",
            ]
        )
        for entry in missing_entries:
            lines.append(
                f"| `{_escape_md_cell(entry.get('wingetId'))}` "
                f"| {_escape_md_cell(entry.get('displayName'))} "
                f"| `{_escape_md_cell(entry.get('category'))}` |"
            )
    lines.append("")
    try:
        with open(summary_path, "a", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(lines))
    except OSError as exc:
        print(f"Warning: could not write GITHUB_STEP_SUMMARY ({summary_path}): {exc}", file=sys.stderr)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--index-db", required=True)
    parser.add_argument("--base-manifest", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--previous-manifest", default="")
    parser.add_argument("--legacy-v1-manifest", default="")
    parser.add_argument("--legacy-v1-icons-dir", default="")
    parser.add_argument("--refresh-icons", action="store_true")
    parser.add_argument("--max-missing", type=int, default=0)
    parser.add_argument("--workers", type=int, default=12)
    args = parser.parse_args()

    if args.max_missing < 0:
        raise SystemExit(f"--max-missing must be >= 0 (got {args.max_missing}).")

    index_records = load_index_db(args.index_db)
    print(f"Loaded {len(index_records)} packages from official WinGet index.")

    with open(args.base_manifest, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    entries: list[dict[str, Any]] = manifest.get("entries", [])
    if not entries:
        raise SystemExit("Base catalog manifest contains no entries.")

    base_icon_keys = {e["iconKey"].lower() for e in entries if e.get("iconKey")}
    present_entries = [e for e in entries if e["wingetId"].lower() in index_records]
    missing_entries = [e for e in entries if e["wingetId"].lower() not in index_records]
    missing_ids = [e["wingetId"] for e in missing_entries]

    # Fail hard if missing curated packages exceed the configured threshold or if zero packages remain.
    if len(missing_ids) > args.max_missing or not present_entries:
        raise SystemExit(
            f"Catalog validation failed: {len(missing_ids)} WinGet ID(s) not found in official source2.msix "
            f"(max allowed: {args.max_missing}): " + ", ".join(missing_ids)
        )

    if missing_entries:
        warn_msg = (
            f"Omitting {len(missing_ids)} curated WinGet package(s) currently absent from official "
            f"source2.msix (threshold={args.max_missing}): " + ", ".join(missing_ids)
        )
        print(f"Warning: {warn_msg}", file=sys.stderr)
        if os.environ.get("GITHUB_ACTIONS", "").lower() == "true":
            print(f"::warning title=Missing Curated WinGet Packages::{_escape_gha_command(warn_msg)}", flush=True)

        manifest["entries"] = present_entries
        if isinstance(manifest.get("combos"), list):
            present_ids = {e["wingetId"].lower() for e in present_entries}
            filtered_combos = []
            for combo in manifest["combos"]:
                if not isinstance(combo, dict):
                    continue
                wids = [
                    wid
                    for wid in (combo.get("wingetIds") or [])
                    if isinstance(wid, str) and wid.lower() in present_ids
                ]
                if wids:
                    updated_combo = dict(combo)
                    updated_combo["wingetIds"] = wids
                    filtered_combos.append(updated_combo)
            manifest["combos"] = filtered_combos

    previous_by_id: dict[str, dict[str, Any]] = {}
    bootstrap_assets = None
    for candidate_prev in (args.previous_manifest, args.legacy_v1_manifest):
        if candidate_prev and os.path.isfile(candidate_prev):
            try:
                with open(candidate_prev, "r", encoding="utf-8") as f:
                    prev_doc = json.load(f)
                if bootstrap_assets is None and prev_doc.get("winGetBootstrapAssets"):
                    bootstrap_assets = prev_doc["winGetBootstrapAssets"]
                if candidate_prev == args.previous_manifest:
                    for item in prev_doc.get("entries", []):
                        wid = (item.get("wingetId") or "").lower()
                        if wid:
                            previous_by_id[wid] = item
            except Exception as exc:
                print(f"Warning: could not read previous manifest {candidate_prev}: {exc}", file=sys.stderr)

    icons_out_dir = os.path.join(args.output_dir, "icons")
    os.makedirs(icons_out_dir, exist_ok=True)

    dashboard_slugs, selfhst_slugs, unigetui_icons = load_icon_indexes()

    stats_lock = threading.Lock()
    stats = {
        "meta_ok": 0,
        "summary_ok": 0,
        "icon_cached": 0,
        "icon_migrated": 0,
        "icon_harvested": 0,
        "icon_missing": 0,
    }

    def inc_stat(key: str) -> None:
        with stats_lock:
            stats[key] += 1

    def process_entry(entry: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        wid = entry["wingetId"]
        canon_id, latest_ver, moniker, hash_hex = index_records[wid.lower()]
        prev = previous_by_id.get(wid.lower()) or {}
        icon_key = entry["iconKey"].lower()
        icon_dest = os.path.join(icons_out_dir, f"{icon_key}.png")

        if latest_ver:
            entry["latestVersion"] = latest_ver
        elif prev.get("latestVersion"):
            entry["latestVersion"] = prev["latestVersion"]

        meta = None
        try:
            meta = fetch_winget_cdn_metadata(canon_id, latest_ver, hash_hex)
        except Exception as exc:
            print(f"Warning: CDN metadata fetch failed for {wid}: {exc}", file=sys.stderr)

        if meta:
            inc_stat("meta_ok")
            if meta.get("summary"):
                entry["summary"] = meta["summary"]
                inc_stat("summary_ok")
            elif prev.get("summary"):
                entry["summary"] = prev["summary"]
            for field in ("publisher", "homepageUrl", "license", "licenseUrl"):
                if meta.get(field):
                    entry[field] = meta[field]
                elif prev.get(field) and not entry.get(field):
                    entry[field] = prev[field]
        elif prev:
            for field in ("summary", "publisher", "homepageUrl", "license", "licenseUrl"):
                if prev.get(field) and not entry.get(field):
                    entry[field] = prev[field]

        # Icon resolution
        existing_info = None if args.refresh_icons else analyze_existing_png(icon_dest)
        if existing_info:
            entry["iconSha256"] = existing_info[0]
            entry["needsLightBackdrop"] = existing_info[1]
            inc_stat("icon_cached")
            return wid, entry

        if not args.refresh_icons and args.legacy_v1_icons_dir:
            legacy_src = os.path.join(args.legacy_v1_icons_dir, f"{icon_key}.png")
            legacy_info = analyze_existing_png(legacy_src)
            if legacy_info:
                with open(legacy_src, "rb") as rf, open(icon_dest, "wb") as wf:
                    wf.write(rf.read())
                entry["iconSha256"] = legacy_info[0]
                entry["needsLightBackdrop"] = legacy_info[1]
                inc_stat("icon_migrated")
                return wid, entry

        harvested = harvest_icon_for_entry(
            entry, moniker, meta, dashboard_slugs, selfhst_slugs, unigetui_icons
        )
        if harvested:
            png_bytes, needs_light, _source = harvested
            with open(icon_dest, "wb") as wf:
                wf.write(png_bytes)
            entry["iconSha256"] = hashlib.sha256(png_bytes).hexdigest().lower()
            entry["needsLightBackdrop"] = needs_light
            inc_stat("icon_harvested")
            return wid, entry

        if args.refresh_icons:
            preserved_info = analyze_existing_png(icon_dest)
            if preserved_info:
                entry["iconSha256"] = preserved_info[0]
                entry["needsLightBackdrop"] = preserved_info[1]
                inc_stat("icon_cached")
                return wid, entry

        # Cleanly strip stale iconSha256 if no verified icon file exists.
        entry.pop("iconSha256", None)
        inc_stat("icon_missing")
        return wid, entry

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = [pool.submit(process_entry, e) for e in present_entries]
        for fut in concurrent.futures.as_completed(futures):
            fut.result()

    manifest["schemaVersion"] = 2
    manifest["updatedAtUtc"] = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    if bootstrap_assets:
        manifest["winGetBootstrapAssets"] = bootstrap_assets

    manifest_path = os.path.join(args.output_dir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(manifest, f, ensure_ascii=False, separators=(",", ":"))

    # Prune retired icons no longer referenced by CuratedSoftwareCatalogDefaults, while preserving
    # cached icons for any curated entries temporarily omitted from source2.msix.
    pruned_icons = 0
    for name in os.listdir(icons_out_dir):
        if not name.lower().endswith(".png"):
            continue
        stem = name[:-4].lower()
        if stem not in base_icon_keys:
            full_path = os.path.join(icons_out_dir, name)
            if os.path.isfile(full_path) and not os.path.islink(full_path):
                os.remove(full_path)
                pruned_icons += 1

    notice_path = os.path.join(args.output_dir, "NOTICE.txt")
    notice_text = "\n".join(
        [
            "Sandvisor Curated Software Store Catalog (v2) - Third-Party Trademark Notice",
            "",
            "Application icons under catalog/v2/icons/ are trademarks and copyrighted assets of",
            "their respective owners. They are harvested automatically from official WinGet",
            "manifests and public icon catalogs solely to identify official WinGet packages",
            "inside Sandvisor's Template Software Store and are excluded from Sandvisor's",
            "Apache-2.0 source tree.",
            "",
            "Rightsholders requesting removal or replacement of any icon may open an issue at:",
            "https://github.com/JerryLinLinLin/sandvisor/issues",
            "",
        ]
    )
    with open(notice_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(notice_text)

    if args.legacy_v1_manifest:
        patch_legacy_v1_manifest(args.legacy_v1_manifest, index_records)

    write_github_step_summary(
        total_curated=len(entries),
        published_count=len(present_entries),
        missing_entries=missing_entries,
        stats=stats,
        pruned_icons=pruned_icons,
    )

    print(
        f"Wrote catalog v2 manifest ({len(present_entries)} apps, skippedMissing={len(missing_entries)}): "
        f"cdnMeta={stats['meta_ok']}, officialSummaries={stats['summary_ok']}, "
        f"icons(cached={stats['icon_cached']}, migrated={stats['icon_migrated']}, "
        f"harvested={stats['icon_harvested']}, missing={stats['icon_missing']}, pruned={pruned_icons})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
