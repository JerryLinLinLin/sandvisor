#ifndef SANDVISOR_SFX_INCLUDE_SV_SFX_CORE_H_
#define SANDVISOR_SFX_INCLUDE_SV_SFX_CORE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <sal.h>

// Validates a relative UTF-8 archive path from SVPK and converts it to a
// backslash-separated UTF-16 relative path and an ASCII-lowercased canonical
// UTF-8 key for duplicate detection.
//
// Rejects: empty paths, length > 160 bytes, control/NUL bytes, invalid UTF-8,
// ':', '\', '*', '?', '"', '<', '>', '|', leading/trailing '/', empty segments,
// '.' or '..', segments ending in '.' or space, depth > 4, and reserved Windows
// DOS device stems (CON, PRN, AUX, NUL, CONIN$, CONOUT$, COM1..9, LPT1..9).
_Check_return_ bool SvSfxValidateRelativePathUtf8(
    _In_reads_bytes_(utf8_len) const char* utf8_path, _In_ size_t utf8_len,
    _Out_writes_z_(wide_cap) wchar_t* wide_rel_path, _In_ size_t wide_cap,
    _Out_writes_z_(canonical_cap) char* canonical_lower_utf8, _In_ size_t canonical_cap);

// Skips argv[0] per Windows command-line parsing rules (quotes toggle quote mode;
// backslashes do NOT escape quotes in argv[0]) and returns a pointer into cmd_line
// pointing at the first non-whitespace character of the untouched argument tail.
_Ret_notnull_ const wchar_t* SvSfxExtractArgsTail(_In_z_ const wchar_t* cmd_line);

// Tokenizes an argument tail per Windows CommandLineToArgvW rules without mutating
// the input string and reports whether any standalone token is /S, /SILENT,
// /VERYSILENT, --silent, or --store (ASCII case-insensitive).
_Check_return_ bool SvSfxHasSilentFlag(_In_z_ const wchar_t* raw_args);

// Streaming LZMA2 decompression + SVPK parsing + dual SHA-256 verification
// (per-file + full stream) into an already-created destination directory.
// Refuses reparse points on subdirectories/files and creates files with CREATE_NEW.
_Check_return_ bool SvSfxExtractFromBuffer(_In_reads_bytes_(svlz_size) const uint8_t* svlz_data,
                                           _In_ size_t svlz_size, _In_z_ const wchar_t* dest_dir,
                                           _Out_writes_z_(error_cap) char* error_buf,
                                           _In_ size_t error_cap);

// Recursively removes a directory tree created by SFX, stripping FILE_ATTRIBUTE_READONLY,
// refusing to follow reparse points, retrying transiently locked files, and optionally
// scheduling MoveFileExW(..., NULL, MOVEFILE_DELAY_UNTIL_REBOOT) in strict post-order.
_Check_return_ bool SvSfxCleanDirectoryTree(_In_z_ const wchar_t* dir_path,
                                            _In_ bool allow_reboot_fallback);

// End-to-end SFX execution from embedded RT_RCDATA resource ID 101:
// hardens DLL search order & CWD, attaches parent console safely, creates a randomized
// extraction folder, decompresses & verifies SVLZ/SVPK, spawns child_rel_exe_name with
// `--sfx-staged <raw_args>`, waits synchronously, cleans up, and returns child exit code.
// Production entry points pass temp_root_override=NULL and apply_admin_dacl=true.
uint32_t SvSfxRunFromResource(_In_z_ const wchar_t* child_rel_exe_name,
                              _In_opt_z_ const wchar_t* temp_root_override,
                              _In_ bool apply_admin_dacl, _In_ bool show_error_dialog);

#endif  // SANDVISOR_SFX_INCLUDE_SV_SFX_CORE_H_
