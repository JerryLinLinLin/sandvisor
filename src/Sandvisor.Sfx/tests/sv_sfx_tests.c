#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <windows.h>

#include <bcrypt.h>
#include <winioctl.h>

#include "sv_sfx_core.h"
#include "sv_sfx_format.h"

// Comprehensive native C17 test suite for Sandvisor.Sfx (sv_sfx_pack + sv_sfx_core + live SFX).

static int g_failures = 0;

#define EXPECT_TRUE(cond, msg)                                                           \
  do {                                                                                   \
    if (!(cond)) {                                                                       \
      fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));                  \
      ++g_failures;                                                                      \
    }                                                                                    \
  } while (0)

static bool WriteFileBytes(const wchar_t* path, const uint8_t* data, size_t len) {
  HANDLE h = CreateFileW(path, GENERIC_WRITE, 0u, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE) {
    return false;
  }
  size_t done = 0u;
  while (done < len) {
    DWORD chunk = (len - done > 0x1000000u) ? 0x1000000u : (DWORD)(len - done);
    DWORD written = 0u;
    if (!WriteFile(h, data + done, chunk, &written, NULL) || written == 0u) {
      (void)CloseHandle(h);
      return false;
    }
    done += written;
  }
  return CloseHandle(h) != FALSE;
}

static uint8_t* ReadFileAll(const wchar_t* path, size_t* out_size) {
  *out_size = 0u;
  HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE) {
    return NULL;
  }
  LARGE_INTEGER sz = {0};
  if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > (64LL * 1024LL * 1024LL)) {
    (void)CloseHandle(h);
    return NULL;
  }
  const size_t len = (size_t)sz.QuadPart;
  uint8_t* buf = (uint8_t*)malloc(len > 0u ? len : 1u);
  if (buf == NULL) {
    (void)CloseHandle(h);
    return NULL;
  }
  size_t done = 0u;
  while (done < len) {
    DWORD chunk = (len - done > 0x1000000u) ? 0x1000000u : (DWORD)(len - done);
    DWORD read_n = 0u;
    if (!ReadFile(h, buf + done, chunk, &read_n, NULL) || read_n == 0u) {
      free(buf);
      (void)CloseHandle(h);
      return NULL;
    }
    done += read_n;
  }
  (void)CloseHandle(h);
  *out_size = len;
  return buf;
}

static bool RunCommandSync(const wchar_t* exe_path, wchar_t* cmd_line, DWORD* out_exit,
                           char* stdout_buf, size_t stdout_cap, char* stderr_buf,
                           size_t stderr_cap, bool redirect_stdout, bool redirect_stderr) {
  *out_exit = 999u;
  if (stdout_buf != NULL && stdout_cap > 0u) {
    stdout_buf[0] = '\0';
  }
  if (stderr_buf != NULL && stderr_cap > 0u) {
    stderr_buf[0] = '\0';
  }

  SECURITY_ATTRIBUTES sa;
  sa.nLength = sizeof(sa);
  sa.lpSecurityDescriptor = NULL;
  sa.bInheritHandle = TRUE;

  HANDLE out_r = NULL;
  HANDLE out_w = NULL;
  HANDLE err_r = NULL;
  HANDLE err_w = NULL;

  if (redirect_stdout) {
    if (!CreatePipe(&out_r, &out_w, &sa, 0u)) {
      return false;
    }
    (void)SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0u);
  }
  if (redirect_stderr) {
    if (!CreatePipe(&err_r, &err_w, &sa, 0u)) {
      if (out_r != NULL) {
        (void)CloseHandle(out_r);
      }
      if (out_w != NULL) {
        (void)CloseHandle(out_w);
      }
      return false;
    }
    (void)SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0u);
  }

  STARTUPINFOW si;
  memset(&si, 0, sizeof(si));
  si.cb = sizeof(si);
  if (redirect_stdout || redirect_stderr) {
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = NULL;
    si.hStdOutput = redirect_stdout ? out_w : NULL;
    si.hStdError = redirect_stderr ? err_w : NULL;
  }

  PROCESS_INFORMATION pi;
  memset(&pi, 0, sizeof(pi));
  const BOOL ok = CreateProcessW(exe_path, cmd_line, NULL, NULL,
                                 (redirect_stdout || redirect_stderr) ? TRUE : FALSE,
                                 CREATE_NO_WINDOW, NULL, NULL, &si, &pi);

  if (out_w != NULL) {
    (void)CloseHandle(out_w);
  }
  if (err_w != NULL) {
    (void)CloseHandle(err_w);
  }

  if (!ok) {
    if (out_r != NULL) {
      (void)CloseHandle(out_r);
    }
    if (err_r != NULL) {
      (void)CloseHandle(err_r);
    }
    return false;
  }

  if (out_r != NULL && stdout_buf != NULL && stdout_cap > 1u) {
    size_t pos = 0u;
    DWORD n = 0u;
    while (pos + 1u < stdout_cap &&
           ReadFile(out_r, stdout_buf + pos, (DWORD)(stdout_cap - 1u - pos), &n, NULL) &&
           n > 0u) {
      pos += n;
    }
    stdout_buf[pos] = '\0';
  }
  if (err_r != NULL && stderr_buf != NULL && stderr_cap > 1u) {
    size_t pos = 0u;
    DWORD n = 0u;
    while (pos + 1u < stderr_cap &&
           ReadFile(err_r, stderr_buf + pos, (DWORD)(stderr_cap - 1u - pos), &n, NULL) &&
           n > 0u) {
      pos += n;
    }
    stderr_buf[pos] = '\0';
  }

  (void)WaitForSingleObject(pi.hProcess, 30000u);
  (void)GetExitCodeProcess(pi.hProcess, out_exit);
  (void)CloseHandle(pi.hThread);
  (void)CloseHandle(pi.hProcess);
  if (out_r != NULL) {
    (void)CloseHandle(out_r);
  }
  if (err_r != NULL) {
    (void)CloseHandle(err_r);
  }
  return true;
}

static bool CreateNtfsJunction(const wchar_t* junction_path, const wchar_t* target_dir) {
  if (!CreateDirectoryW(junction_path, NULL)) {
    return false;
  }

  HANDLE h_dir = CreateFileW(junction_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                             OPEN_EXISTING,
                             FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (h_dir == INVALID_HANDLE_VALUE) {
    (void)RemoveDirectoryW(junction_path);
    return false;
  }

  wchar_t nt_target[MAX_PATH + 16];
  if (swprintf_s(nt_target, MAX_PATH + 16, L"\\??\\%ls", target_dir) < 0) {
    (void)CloseHandle(h_dir);
    (void)RemoveDirectoryW(junction_path);
    return false;
  }

  const USHORT sub_bytes = (USHORT)(wcslen(nt_target) * sizeof(wchar_t));
  const USHORT print_bytes = (USHORT)(wcslen(target_dir) * sizeof(wchar_t));
  const DWORD path_buf_bytes = (DWORD)sub_bytes + sizeof(wchar_t) + (DWORD)print_bytes + sizeof(wchar_t);
  const DWORD total_bytes = 8u + 8u + path_buf_bytes;

  uint8_t* raw = (uint8_t*)calloc(1u, total_bytes);
  if (raw == NULL) {
    (void)CloseHandle(h_dir);
    (void)RemoveDirectoryW(junction_path);
    return false;
  }

  // REPARSE_DATA_BUFFER for IO_REPARSE_TAG_MOUNT_POINT (0xA0000003).
  SvWriteU32Le(raw + 0, IO_REPARSE_TAG_MOUNT_POINT);
  SvWriteU16Le(raw + 4, (uint16_t)(8u + path_buf_bytes));
  SvWriteU16Le(raw + 6, 0u);
  SvWriteU16Le(raw + 8, 0u);
  SvWriteU16Le(raw + 10, sub_bytes);
  SvWriteU16Le(raw + 12, (uint16_t)(sub_bytes + sizeof(wchar_t)));
  SvWriteU16Le(raw + 14, print_bytes);
  memcpy(raw + 16, nt_target, sub_bytes + sizeof(wchar_t));
  memcpy(raw + 16 + sub_bytes + sizeof(wchar_t), target_dir, print_bytes + sizeof(wchar_t));

  DWORD returned = 0u;
  const BOOL ok = DeviceIoControl(h_dir, FSCTL_SET_REPARSE_POINT, raw, total_bytes, NULL, 0u,
                                  &returned, NULL);
  free(raw);
  (void)CloseHandle(h_dir);
  if (!ok) {
    (void)RemoveDirectoryW(junction_path);
    return false;
  }
  return true;
}

static void TestPathValidation(void) {
  printf("[1/5] Path validation & DOS device / UTF-8 rules...\n");
  wchar_t wrel[kSvSvpkMaxPathBytes + 1];
  char canon[kSvSvpkMaxPathBytes + 1];

  EXPECT_TRUE(SvSfxValidateRelativePathUtf8("Sandvisor.App.exe", 17u, wrel,
                                            sizeof(wrel) / sizeof(wchar_t), canon, sizeof(canon)),
              "Accept valid root exe");
  EXPECT_TRUE(wcscmp(wrel, L"Sandvisor.App.exe") == 0, "Root wide path exact");
  EXPECT_TRUE(strcmp(canon, "sandvisor.app.exe") == 0, "Canonical lowercase exact");

  EXPECT_TRUE(SvSfxValidateRelativePathUtf8("ShellExt/Sandvisor.ShellExt.dll", 31u, wrel,
                                            sizeof(wrel) / sizeof(wchar_t), canon, sizeof(canon)),
              "Accept valid nested path");
  EXPECT_TRUE(wcscmp(wrel, L"ShellExt\\Sandvisor.ShellExt.dll") == 0, "Slash -> backslash");

  const char* const kBadPaths[] = {
      "",
      "/leading.txt",
      "trailing/",
      "a//b.txt",
      ".",
      "..",
      "../evil.exe",
      "a/../../b.exe",
      "a/./b.exe",
      "C:/Windows/evil.exe",
      "foo:ads.txt",
      "foo\\bar.txt",
      "wild*card.txt",
      "traildot.",
      "trailspace ",
      "a/b/c/d/e.txt",  // depth 5 > max 4
      "CON",
      "con.txt",
      "CON .txt",
      "PRN.dll",
      "AUX",
      "NUL.exe",
      "CONIN$",
      "CONOUT$.txt",
      "COM1",
      "LPT9.dat",
  };

  for (size_t i = 0u; i < sizeof(kBadPaths) / sizeof(kBadPaths[0]); ++i) {
    EXPECT_TRUE(!SvSfxValidateRelativePathUtf8(kBadPaths[i], strlen(kBadPaths[i]), wrel,
                                               sizeof(wrel) / sizeof(wchar_t), canon,
                                               sizeof(canon)),
                kBadPaths[i]);
  }

  // Overlength (> 160 bytes) and invalid UTF-8 byte sequences must be rejected.
  char long_path[180];
  memset(long_path, 'a', 161u);
  long_path[161] = '\0';
  EXPECT_TRUE(!SvSfxValidateRelativePathUtf8(long_path, 161u, wrel, sizeof(wrel) / sizeof(wchar_t),
                                             canon, sizeof(canon)),
              "Reject >160 byte path");

  const uint8_t bad_utf8_raw[] = {'a', 0xFFu, 'b', '.', 't', 'x', 't'};
  EXPECT_TRUE(!SvSfxValidateRelativePathUtf8((const char*)bad_utf8_raw, sizeof(bad_utf8_raw), wrel,
                                             sizeof(wrel) / sizeof(wchar_t), canon, sizeof(canon)),
              "Reject invalid UTF-8 sequence");
}

static void TestCommandLineParsing(void) {
  printf("[2/5] Command-line argv[0] tail & silent flag tokenizer...\n");

  const wchar_t* tail1 = SvSfxExtractArgsTail(L"\"C:\\Program Files\\My App\\setup.exe\" --dir \"C:\\Apps\\My /S Dir\"");
  EXPECT_TRUE(wcscmp(tail1, L"--dir \"C:\\Apps\\My /S Dir\"") == 0, "Quoted argv[0] tail exact");
  EXPECT_TRUE(!SvSfxHasSilentFlag(tail1), "Must NOT match /S inside quoted --dir path");

  const wchar_t* tail2 = SvSfxExtractArgsTail(L"setup.exe --dir \"C:\\Foo\\\" /S");
  EXPECT_TRUE(wcscmp(tail2, L"--dir \"C:\\Foo\\\" /S") == 0, "Unquoted argv[0] tail exact");
  EXPECT_TRUE(!SvSfxHasSilentFlag(L"--dir \"C:\\Foo\\\" /S\""),
              "Escaped quote before /S inside quoted arg");
  EXPECT_TRUE(SvSfxHasSilentFlag(L"--dir \"C:\\Foo\\\\\" /S"),
              "Even backslashes close quote so /S is standalone");

  EXPECT_TRUE(SvSfxHasSilentFlag(L"--silent"), "Detect --silent");
  EXPECT_TRUE(SvSfxHasSilentFlag(L"/s"), "Detect /s case-insensitive");
  EXPECT_TRUE(SvSfxHasSilentFlag(L"--update /SILENT --wait-pid 42"), "Detect /SILENT");
  EXPECT_TRUE(SvSfxHasSilentFlag(L"/VERYSILENT --no-launch"), "Detect /VERYSILENT");
  EXPECT_TRUE(SvSfxHasSilentFlag(L"--store"), "Detect --store");
  EXPECT_TRUE(!SvSfxHasSilentFlag(L"--update --wait-pid 42 --relaunch-ui"), "Non-silent update");
  EXPECT_TRUE(!SvSfxHasSilentFlag(L"--dir \"C:\\--silent\""), "Quoted --silent is not standalone");
  EXPECT_TRUE(wcscmp(SvSfxExtractArgsTail(L"\"C:\\Path With Trailing Backslash\\setup.exe\""), L"") == 0,
              "Empty tail after quoted argv[0]");
}

static void TestPackExtractAndAdversarial(const wchar_t* out_dir, const wchar_t* work_root) {
  printf("[3/5] Real sv_sfx_pack + round-trip + determinism + 64 MiB dict + adversarial tests...\n");

  wchar_t packer_exe[MAX_PATH];
  swprintf_s(packer_exe, MAX_PATH, L"%ls\\sv_sfx_pack.exe", out_dir);

  wchar_t src_dir[MAX_PATH];
  wchar_t nested_dir[MAX_PATH];
  swprintf_s(src_dir, MAX_PATH, L"%ls\\pack-src", work_root);
  swprintf_s(nested_dir, MAX_PATH, L"%ls\\Assets", src_dir);
  EXPECT_TRUE(CreateDirectoryW(src_dir, NULL) != FALSE, "Create pack-src");
  EXPECT_TRUE(CreateDirectoryW(nested_dir, NULL) != FALSE, "Create pack-src\\Assets");

  // Multi-file corpus: empty file (0-byte), nested text, and ~1.5 MiB compressible binary.
  wchar_t f_zero[MAX_PATH];
  wchar_t f_nested[MAX_PATH];
  wchar_t f_bin[MAX_PATH];
  wchar_t f_setup[MAX_PATH];
  swprintf_s(f_zero, MAX_PATH, L"%ls\\zz_empty.bin", src_dir);
  swprintf_s(f_nested, MAX_PATH, L"%ls\\logo.txt", nested_dir);
  swprintf_s(f_bin, MAX_PATH, L"%ls\\Sandvisor.App.exe", src_dir);
  swprintf_s(f_setup, MAX_PATH, L"%ls\\staged-setup.exe", work_root);

  EXPECT_TRUE(WriteFileBytes(f_zero, (const uint8_t*)"", 0u), "Write 0-byte final-order file");
  const uint8_t nested_bytes[] = "Sandvisor nested asset payload!";
  EXPECT_TRUE(WriteFileBytes(f_nested, nested_bytes, sizeof(nested_bytes) - 1u), "Write nested file");

  const size_t bin_len = 1500u * 1024u;
  uint8_t* bin_data = (uint8_t*)malloc(bin_len);
  EXPECT_TRUE(bin_data != NULL, "Alloc synthetic binary");
  if (bin_data == NULL) {
    return;
  }
  for (size_t i = 0u; i < bin_len; ++i) {
    bin_data[i] = (uint8_t)((i * 131u + (i >> 9)) & 0xFFu);
  }
  EXPECT_TRUE(WriteFileBytes(f_bin, bin_data, bin_len), "Write synthetic Sandvisor.App.exe");
  EXPECT_TRUE(WriteFileBytes(f_setup, bin_data, 256u * 1024u), "Write synthetic staged-setup.exe");

  wchar_t svlz_a[MAX_PATH];
  wchar_t svlz_b[MAX_PATH];
  swprintf_s(svlz_a, MAX_PATH, L"%ls\\out_a.svlz", work_root);
  swprintf_s(svlz_b, MAX_PATH, L"%ls\\out_b.svlz", work_root);

  // Pack twice with full default 64 MiB dict to prove 100% byte-for-byte determinism AND prop=28.
  wchar_t cmd[2048];
  DWORD exit_code = 1u;
  char pack_out[1024];
  char pack_err[1024];

  swprintf_s(cmd, 2048, L"\"%ls\" --payload-dir \"%ls\" --setup-exe \"%ls\" --output \"%ls\"",
             packer_exe, src_dir, f_setup, svlz_a);
  EXPECT_TRUE(RunCommandSync(packer_exe, cmd, &exit_code, pack_out, sizeof(pack_out), pack_err,
                             sizeof(pack_err), true, true),
              "Run sv_sfx_pack #1");
  EXPECT_TRUE(exit_code == 0u, "sv_sfx_pack #1 exit 0");

  swprintf_s(cmd, 2048, L"\"%ls\" --payload-dir \"%ls\" --setup-exe \"%ls\" --output \"%ls\"",
             packer_exe, src_dir, f_setup, svlz_b);
  EXPECT_TRUE(RunCommandSync(packer_exe, cmd, &exit_code, pack_out, sizeof(pack_out), pack_err,
                             sizeof(pack_err), true, true),
              "Run sv_sfx_pack #2");
  EXPECT_TRUE(exit_code == 0u, "sv_sfx_pack #2 exit 0");

  size_t len_a = 0u;
  size_t len_b = 0u;
  uint8_t* buf_a = ReadFileAll(svlz_a, &len_a);
  uint8_t* buf_b = ReadFileAll(svlz_b, &len_b);
  EXPECT_TRUE(buf_a != NULL && buf_b != NULL && len_a > kSvSvlzHeaderSize, "Read SVLZ outputs");
  if (buf_a == NULL || buf_b == NULL) {
    free(bin_data);
    free(buf_a);
    free(buf_b);
    return;
  }

  EXPECT_TRUE(len_a == len_b && memcmp(buf_a, buf_b, len_a) == 0,
              "SVLZ output must be 100% deterministic across runs");
  EXPECT_TRUE(buf_a[8] == 28u, "Default 64 MiB dict must emit lzma2_prop == 28");

  // Clean round-trip extraction (including 0-byte last entry and 64 MiB dict!).
  wchar_t dst_ok[MAX_PATH];
  swprintf_s(dst_ok, MAX_PATH, L"%ls\\extract-ok", work_root);
  EXPECT_TRUE(CreateDirectoryW(dst_ok, NULL) != FALSE, "Create extract-ok");

  char err_buf[256];
  EXPECT_TRUE(SvSfxExtractFromBuffer(buf_a, len_a, dst_ok, err_buf, sizeof(err_buf)),
              "Extract valid 64 MiB SVLZ archive");

  wchar_t out_bin[MAX_PATH];
  wchar_t out_setup[MAX_PATH];
  wchar_t out_nested[MAX_PATH];
  wchar_t out_zero[MAX_PATH];
  swprintf_s(out_bin, MAX_PATH, L"%ls\\Sandvisor.App.exe", dst_ok);
  swprintf_s(out_setup, MAX_PATH, L"%ls\\Sandvisor-Setup.exe", dst_ok);
  swprintf_s(out_nested, MAX_PATH, L"%ls\\Assets\\logo.txt", dst_ok);
  swprintf_s(out_zero, MAX_PATH, L"%ls\\zz_empty.bin", dst_ok);

  size_t check_len = 0u;
  uint8_t* check_buf = ReadFileAll(out_bin, &check_len);
  EXPECT_TRUE(check_buf != NULL && check_len == bin_len && memcmp(check_buf, bin_data, bin_len) == 0,
              "Extracted Sandvisor.App.exe matches byte-for-byte");
  free(check_buf);

  check_buf = ReadFileAll(out_setup, &check_len);
  EXPECT_TRUE(check_buf != NULL && check_len == 256u * 1024u &&
                  memcmp(check_buf, bin_data, 256u * 1024u) == 0,
              "Extracted Sandvisor-Setup.exe matches byte-for-byte");
  free(check_buf);

  check_buf = ReadFileAll(out_nested, &check_len);
  EXPECT_TRUE(check_buf != NULL && check_len == sizeof(nested_bytes) - 1u &&
                  memcmp(check_buf, nested_bytes, check_len) == 0,
              "Extracted nested Assets\\logo.txt matches byte-for-byte");
  free(check_buf);

  check_buf = ReadFileAll(out_zero, &check_len);
  EXPECT_TRUE(check_buf != NULL && check_len == 0u, "Extracted 0-byte zz_empty.bin cleanly");
  free(check_buf);

  // Adversarial tests on mutated copies of SVLZ buffer.
  uint8_t* mutated = (uint8_t*)malloc(len_a + 16u);
  EXPECT_TRUE(mutated != NULL, "Alloc mutation buffer");
  if (mutated != NULL) {
    wchar_t adv_dir[MAX_PATH];

    // (a) Bad magic
    memcpy(mutated, buf_a, len_a);
    mutated[0] = 'X';
    swprintf_s(adv_dir, MAX_PATH, L"%ls\\adv-magic", work_root);
    CreateDirectoryW(adv_dir, NULL);
    EXPECT_TRUE(!SvSfxExtractFromBuffer(mutated, len_a, adv_dir, err_buf, sizeof(err_buf)),
                "Reject bad SVLZ magic");

    // (b) lzma2_prop = 31 (> 128 MiB cap)
    memcpy(mutated, buf_a, len_a);
    mutated[8] = 31u;
    swprintf_s(adv_dir, MAX_PATH, L"%ls\\adv-prop", work_root);
    CreateDirectoryW(adv_dir, NULL);
    EXPECT_TRUE(!SvSfxExtractFromBuffer(mutated, len_a, adv_dir, err_buf, sizeof(err_buf)),
                "Reject lzma2_prop > 30");

    // (c) Bit-flip in stream_sha256
    memcpy(mutated, buf_a, len_a);
    mutated[28] ^= 0x01u;
    swprintf_s(adv_dir, MAX_PATH, L"%ls\\adv-stream-sha", work_root);
    CreateDirectoryW(adv_dir, NULL);
    EXPECT_TRUE(!SvSfxExtractFromBuffer(mutated, len_a, adv_dir, err_buf, sizeof(err_buf)),
                "Reject corrupted stream_sha256");

    // (d) Bit-flip in compressed LZMA2 payload
    memcpy(mutated, buf_a, len_a);
    mutated[kSvSvlzHeaderSize + (len_a - kSvSvlzHeaderSize) / 2u] ^= 0x80u;
    swprintf_s(adv_dir, MAX_PATH, L"%ls\\adv-lzma-flip", work_root);
    CreateDirectoryW(adv_dir, NULL);
    EXPECT_TRUE(!SvSfxExtractFromBuffer(mutated, len_a, adv_dir, err_buf, sizeof(err_buf)),
                "Reject corrupted LZMA2 stream");

    // (e) Truncated resource
    swprintf_s(adv_dir, MAX_PATH, L"%ls\\adv-trunc", work_root);
    CreateDirectoryW(adv_dir, NULL);
    EXPECT_TRUE(!SvSfxExtractFromBuffer(buf_a, len_a - 1u, adv_dir, err_buf, sizeof(err_buf)),
                "Reject truncated SVLZ resource");

    // (f) Pre-existing NTFS junction at extraction subdirectory ("Assets") must be refused!
    wchar_t junc_target[MAX_PATH];
    wchar_t junc_dir[MAX_PATH];
    wchar_t junc_assets[MAX_PATH];
    swprintf_s(junc_target, MAX_PATH, L"%ls\\junc-target", work_root);
    swprintf_s(junc_dir, MAX_PATH, L"%ls\\adv-junction", work_root);
    swprintf_s(junc_assets, MAX_PATH, L"%ls\\Assets", junc_dir);
    CreateDirectoryW(junc_target, NULL);
    CreateDirectoryW(junc_dir, NULL);
    if (CreateNtfsJunction(junc_assets, junc_target)) {
      EXPECT_TRUE(!SvSfxExtractFromBuffer(buf_a, len_a, junc_dir, err_buf, sizeof(err_buf)),
                  "Refuse extraction into pre-existing NTFS junction");
      wchar_t target_file[MAX_PATH];
      swprintf_s(target_file, MAX_PATH, L"%ls\\logo.txt", junc_target);
      EXPECT_TRUE(GetFileAttributesW(target_file) == INVALID_FILE_ATTRIBUTES,
                  "Junction target must remain untouched");
      (void)RemoveDirectoryW(junc_assets);
    }

    // (g) Long-path (>= 64-byte) SVPK duplicate-detection regression:
    //     Two distinct files sharing the exact same 64-byte prefix must extract cleanly,
    //     while an exact duplicate >64-byte entry must be rejected with "Duplicate entry path".
    {
      const char* long_path_a =
          "Assets/prefix_0123456789_0123456789_0123456789_0123456789_012345_long.txt";
      const char* exact64_path =
          "Assets/prefix_0123456789_0123456789_0123456789_0123456789_012345";
      const char* setup_path = "Sandvisor-Setup.exe";
      const uint8_t data_a[] = "long-entry-a";
      const uint8_t data_b[] = "exact-64-entry-b";
      const uint8_t data_s[] = "setup-stub";

      BCRYPT_ALG_HANDLE h_alg = NULL;
      EXPECT_TRUE(BCryptOpenAlgorithmProvider(&h_alg, BCRYPT_SHA256_ALGORITHM, NULL, 0u) >= 0,
                  "Open CNG SHA-256 for long-path SVPK regression");
      if (h_alg != NULL) {
        for (int mode = 0; mode < 2; ++mode) {
          // mode 0: distinct 73-byte + 64-byte prefix-sharing paths (must succeed)
          // mode 1: exact duplicate 73-byte paths (must fail with duplicate error)
          const char* p0 = long_path_a;
          const char* p1 = (mode == 0) ? exact64_path : long_path_a;
          const char* p2 = setup_path;
          const uint8_t* d[3] = {data_a, data_b, data_s};
          const uint32_t dl[3] = {
              (uint32_t)(sizeof(data_a) - 1u),
              (uint32_t)(sizeof(data_b) - 1u),
              (uint32_t)(sizeof(data_s) - 1u),
          };
          const char* ps[3] = {p0, p1, p2};

          uint8_t svpk[2048];
          size_t off = 0u;
          memcpy(svpk + off, "SVPK", 4u);
          off += 4u;
          SvWriteU32Le(svpk + off, kSvSvpkVersion);
          off += 4u;
          SvWriteU32Le(svpk + off, 3u);
          off += 4u;
          SvWriteU32Le(svpk + off, 0u);
          off += 4u;

          for (int idx = 0; idx < 3; ++idx) {
            const uint16_t plen = (uint16_t)strlen(ps[idx]);
            uint8_t fsha[32];
            BCRYPT_HASH_HANDLE h_f = NULL;
            (void)BCryptCreateHash(h_alg, &h_f, NULL, 0u, NULL, 0u, 0u);
            (void)BCryptHashData(h_f, (PUCHAR)d[idx], dl[idx], 0u);
            (void)BCryptFinishHash(h_f, fsha, 32u, 0u);
            (void)BCryptDestroyHash(h_f);

            SvWriteU16Le(svpk + off, plen);
            off += 2u;
            SvWriteU16Le(svpk + off, 0u);
            off += 2u;
            SvWriteU64Le(svpk + off, dl[idx]);
            off += 8u;
            memcpy(svpk + off, fsha, 32u);
            off += 32u;
            memcpy(svpk + off, ps[idx], plen);
            off += plen;
            memcpy(svpk + off, d[idx], dl[idx]);
            off += dl[idx];
          }

          // Wrap raw SVPK inside a single valid uncompressed LZMA2 chunk + EOF marker (0x00).
          uint8_t svlz[2560];
          uint8_t stream_sha[32];
          BCRYPT_HASH_HANDLE h_s = NULL;
          (void)BCryptCreateHash(h_alg, &h_s, NULL, 0u, NULL, 0u, 0u);
          (void)BCryptHashData(h_s, svpk, (ULONG)off, 0u);
          (void)BCryptFinishHash(h_s, stream_sha, 32u, 0u);
          (void)BCryptDestroyHash(h_s);

          const uint64_t comp_size = 3u + (uint64_t)off + 1u;
          memcpy(svlz + 0u, "SVLZ", 4u);
          SvWriteU32Le(svlz + 4u, kSvSvlzVersion);
          svlz[8u] = 16u;  // 1 MiB dict
          svlz[9u] = 0u;
          svlz[10u] = 0u;
          svlz[11u] = 0u;
          SvWriteU64Le(svlz + 12u, (uint64_t)off);
          SvWriteU64Le(svlz + 20u, comp_size);
          memcpy(svlz + 28u, stream_sha, 32u);
          svlz[60u] = 0x01u;  // LZMA2 uncompressed chunk with dict reset
          svlz[61u] = (uint8_t)(((off - 1u) >> 8) & 0xFFu);
          svlz[62u] = (uint8_t)((off - 1u) & 0xFFu);
          memcpy(svlz + 63u, svpk, off);
          svlz[63u + off] = 0x00u;  // LZMA2 end-of-payload marker

          wchar_t lp_dir[MAX_PATH];
          swprintf_s(lp_dir, MAX_PATH, L"%ls\\adv-longpath-%d", work_root, mode);
          CreateDirectoryW(lp_dir, NULL);
          memset(err_buf, 0, sizeof(err_buf));
          const bool ok = SvSfxExtractFromBuffer(svlz, (size_t)(60u + comp_size), lp_dir, err_buf,
                                                 sizeof(err_buf));
          if (mode == 0) {
            EXPECT_TRUE(ok, "Distinct 73-byte and 64-byte prefix-sharing paths must extract cleanly");
          } else {
            EXPECT_TRUE(!ok, "Duplicate >64-byte SVPK path must be rejected");
            EXPECT_TRUE(strstr(err_buf, "Duplicate") != NULL,
                        "Duplicate >64-byte path must report Duplicate error");
          }
        }
        (void)BCryptCloseAlgorithmProvider(h_alg, 0u);
      }
    }

    free(mutated);
  }

  free(bin_data);
  free(buf_a);
  free(buf_b);
}

static void TestLiveSfxExecution(const wchar_t* out_dir, const wchar_t* work_root) {
  printf("[4/5] Live sv_sfx_test_exec.exe process execution, quoting, redirection & cleanup...\n");

  wchar_t test_sfx[MAX_PATH];
  swprintf_s(test_sfx, MAX_PATH, L"%ls\\sv_sfx_test_exec.exe", out_dir);
  EXPECT_TRUE(GetFileAttributesW(test_sfx) != INVALID_FILE_ATTRIBUTES,
              "sv_sfx_test_exec.exe exists");

  wchar_t sfx_temp_root[MAX_PATH];
  swprintf_s(sfx_temp_root, MAX_PATH, L"%ls\\sfx-live-temp", work_root);
  EXPECT_TRUE(CreateDirectoryW(sfx_temp_root, NULL) != FALSE, "Create sfx-live-temp");
  EXPECT_TRUE(SetEnvironmentVariableW(L"SV_SFX_TEST_TEMP_ROOT", sfx_temp_root) != FALSE,
              "Set SV_SFX_TEST_TEMP_ROOT");

  // (a) Exit code propagation (0, 4, 3010), --sfx-staged prepending, quoted path with spaces & /S,
  //     and stdout + stderr forwarding.
  const DWORD kExitCodes[] = {0u, 4u, 3010u};
  for (size_t i = 0u; i < sizeof(kExitCodes) / sizeof(kExitCodes[0]); ++i) {
    wchar_t cmd[2048];
    swprintf_s(cmd, 2048,
               L"\"%ls\" --probe-exit %lu --dir \"C:\\Apps\\My /S Dir\" --lang zh-CN",
               test_sfx, (unsigned long)kExitCodes[i]);
    DWORD got_exit = 999u;
    char out_buf[4096];
    char err_buf[1024];
    EXPECT_TRUE(RunCommandSync(test_sfx, cmd, &got_exit, out_buf, sizeof(out_buf), err_buf,
                               sizeof(err_buf), true, true),
                "Run sv_sfx_test_exec.exe");
    EXPECT_TRUE(got_exit == kExitCodes[i], "Exit code propagated verbatim");
    EXPECT_TRUE(strstr(out_buf, "PROBE_ARG[1]=--sfx-staged") != NULL,
                "--sfx-staged prepended as argv[1]");
    EXPECT_TRUE(strstr(out_buf, "PROBE_ARG[5]=C:\\Apps\\My /S Dir") != NULL,
                "Quoted path with spaces and /S preserved verbatim");
    EXPECT_TRUE(strstr(out_buf, "PROBE_SIBLING=1") != NULL,
                "Sibling nested payload file extracted alongside child");
    EXPECT_TRUE(strstr(out_buf, "\\System32") != NULL || strstr(out_buf, "\\system32") != NULL,
                "Child CWD set to System32");
    char expect_err[64];
    snprintf(expect_err, sizeof(expect_err), "PROBE_STDERR_OK=%lu", (unsigned long)kExitCodes[i]);
    EXPECT_TRUE(strstr(err_buf, expect_err) != NULL, "Stderr forwarded cleanly");
  }

  // (b) Partial redirection: ONLY stderr redirected (stdout NULL) -> stderr still captured cleanly.
  {
    wchar_t cmd[1024];
    swprintf_s(cmd, 1024, L"\"%ls\" --probe-exit 2 --silent", test_sfx);
    DWORD got_exit = 999u;
    char err_buf[1024];
    EXPECT_TRUE(RunCommandSync(test_sfx, cmd, &got_exit, NULL, 0u, err_buf, sizeof(err_buf),
                               false, true),
                "Run partial stderr-only redirection");
    EXPECT_TRUE(got_exit == 2u, "Partial redirection exit code 2");
    EXPECT_TRUE(strstr(err_buf, "PROBE_STDERR_OK=2") != NULL,
                "Partial stderr-only redirection preserves stderr");
  }

  // (c) Verify ZERO leftover Sandvisor-Sfx-* temp directories remain after child exits!
  wchar_t search_pat[MAX_PATH];
  swprintf_s(search_pat, MAX_PATH, L"%ls\\*", sfx_temp_root);
  WIN32_FIND_DATAW fd;
  HANDLE h_find = FindFirstFileW(search_pat, &fd);
  int leftover = 0;
  if (h_find != INVALID_HANDLE_VALUE) {
    do {
      if (wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0) {
        ++leftover;
      }
    } while (FindNextFileW(h_find, &fd));
    (void)FindClose(h_find);
  }
  EXPECT_TRUE(leftover == 0, "Zero leftover Sandvisor-Sfx-* temp directories after exit");
  (void)SetEnvironmentVariableW(L"SV_SFX_TEST_TEMP_ROOT", NULL);
}

static void TestCleanupReadOnlyAndJunctionSafety(const wchar_t* work_root) {
  printf("[5/5] Read-only file cleanup & junction non-traversal...\n");
  wchar_t clean_dir[MAX_PATH];
  wchar_t ro_file[MAX_PATH];
  wchar_t target_dir[MAX_PATH];
  wchar_t target_sentinel[MAX_PATH];
  wchar_t junc_sub[MAX_PATH];

  swprintf_s(clean_dir, MAX_PATH, L"%ls\\clean-ro", work_root);
  swprintf_s(ro_file, MAX_PATH, L"%ls\\readonly.dat", clean_dir);
  CreateDirectoryW(clean_dir, NULL);
  EXPECT_TRUE(WriteFileBytes(ro_file, (const uint8_t*)"ro", 2u), "Create read-only test file");
  EXPECT_TRUE(SetFileAttributesW(ro_file, FILE_ATTRIBUTE_READONLY) != FALSE, "Set READONLY");
  EXPECT_TRUE(SvSfxCleanDirectoryTree(clean_dir, false), "Clean read-only file and directory");
  EXPECT_TRUE(GetFileAttributesW(clean_dir) == INVALID_FILE_ATTRIBUTES, "clean-ro removed");

  // Junction inside cleaned dir must NEVER delete target contents.
  swprintf_s(target_dir, MAX_PATH, L"%ls\\clean-junc-target", work_root);
  swprintf_s(target_sentinel, MAX_PATH, L"%ls\\keep.txt", target_dir);
  swprintf_s(clean_dir, MAX_PATH, L"%ls\\clean-junc-parent", work_root);
  swprintf_s(junc_sub, MAX_PATH, L"%ls\\link", clean_dir);
  CreateDirectoryW(target_dir, NULL);
  CreateDirectoryW(clean_dir, NULL);
  EXPECT_TRUE(WriteFileBytes(target_sentinel, (const uint8_t*)"keep", 4u), "Write sentinel");
  if (CreateNtfsJunction(junc_sub, target_dir)) {
    (void)SvSfxCleanDirectoryTree(clean_dir, false);
    EXPECT_TRUE(GetFileAttributesW(target_sentinel) != INVALID_FILE_ATTRIBUTES,
                "Junction target sentinel preserved during cleanup");
    (void)RemoveDirectoryW(junc_sub);
    (void)RemoveDirectoryW(clean_dir);
  }
}

int wmain(int argc, wchar_t* argv[]) {
  (void)argc;
  (void)argv;

  wchar_t exe_path[MAX_PATH];
  const DWORD n = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
  if (n == 0u || n >= MAX_PATH) {
    fprintf(stderr, "Failed to resolve sv_sfx_tests.exe path.\n");
    return 1;
  }
  wchar_t* slash = wcsrchr(exe_path, L'\\');
  if (slash == NULL) {
    return 1;
  }
  *slash = L'\0';

  wchar_t temp_base[MAX_PATH];
  const DWORD tlen = GetTempPathW(MAX_PATH, temp_base);
  if (tlen == 0u || tlen >= MAX_PATH - 40u) {
    return 1;
  }

  uint8_t rnd[8] = {0};
  (void)BCryptGenRandom(NULL, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  wchar_t work_root[MAX_PATH];
  swprintf_s(work_root, MAX_PATH, L"%lsSandvisorSfxTests_%02x%02x%02x%02x%02x%02x%02x%02x",
             temp_base, rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5], rnd[6], rnd[7]);
  if (!CreateDirectoryW(work_root, NULL)) {
    fprintf(stderr, "Failed to create test work root.\n");
    return 1;
  }

  TestPathValidation();
  TestCommandLineParsing();
  TestPackExtractAndAdversarial(exe_path, work_root);
  TestLiveSfxExecution(exe_path, work_root);
  TestCleanupReadOnlyAndJunctionSafety(work_root);

  (void)SvSfxCleanDirectoryTree(work_root, false);

  if (g_failures > 0) {
    fprintf(stderr, "\nsv_sfx_tests FAILED with %d failure(s).\n", g_failures);
    return 1;
  }
  printf("\nAll sv_sfx_tests passed!\n");
  return 0;
}
