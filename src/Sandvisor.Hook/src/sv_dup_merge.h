#ifndef SANDVISOR_HOOK_SRC_SV_DUP_MERGE_H_
#define SANDVISOR_HOOK_SRC_SV_DUP_MERGE_H_

#include <stdbool.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>

#include "sv_caller.h"

#ifdef __cplusplus
extern "C" {
#endif

// Reports NtDuplicateObject calls, folding floods of identical zero-access copies into records
// that carry a `repeat` count.
//
// A tool that lists open handles copies every handle of every process with no access rights just
// to read its name, thousands of times per second. Only that one shape is folded: a real handle
// taken through a real process handle, not known to be for the caller itself, and copied into the
// caller with DesiredAccess, HandleAttributes and Options all zero, by a caller whose code is
// backed by a known module. Everything else is published one record per call.
//
// Calls are folded together only when source process, NTSTATUS, caller trust tier, caller module
// and call site are all equal, so a folded record never mixes any of these. Its handle values are
// those of one of the calls, and its time and thread are those of the call that published it.
//
// A source handle that allows nothing but copying does not tell which process it is for. Copies
// through such a handle are folded by its value instead. The value can be closed and used again for
// another process, so one record can then stand for copies from both. It says so: its source
// process stays 0.
//
// When a held count is published:
// - The first call of a batch is always published at once, so a touched process is never hidden.
// - The next identical call after one second, or the call that reaches kSvDupMergeMaxRepeat,
//   publishes one record for itself and everything held.
// - A call that needs the slot for another source publishes the evicted count first.
// - A copy that may not be folded publishes the counts held for its source and for unknown sources
//   first, so a copy with rights follows the zero-access copies that the same thread made before
//   it. Copies of other threads can still appear after it: one of them may have taken a count and
//   not yet published it. If the source is unknown, or the handle comes from the caller's own
//   table, every held count is published first.
// - Any other reported API call publishes counts older than one second (checked once per second).
// - Process exit publishes everything.
//
// Bound on loss: a process killed from outside, or crashing, takes its held counts with it. That is
// at most kSvDupMergeMaxRepeat - 1 calls per batch, of a source and call site already reported. A
// record refused by a full ring raises dropped_events like any other.
//
// Thread safety: all functions are lock-free, never block or allocate, and may run concurrently on
// any hooked thread. The caller must hold a re-entrancy slot.

enum {
  kSvDupMergeMaxRepeat = 1024u,
};

typedef struct SvDupObjectCall {
  HANDLE src_process;
  HANDLE src_handle;
  HANDLE dst_process;
  uint32_t src_pid;  // 0 when the source process could not be identified
  uint32_t dst_pid;
  uint32_t desired_access;
  uint32_t handle_attributes;
  uint32_t options;
  int32_t status;
  // The next three are set only when the call succeeded.
  bool raises_access;          // It gave rights to a handle of the caller that had none
  bool raises_process_rights;  // It asked for rights that a process or thread handle of the caller
                               // does not have, so Windows checked the target again
  uint32_t target_pid;         // Process behind that handle, 0 when unknown
  SvCallerInfo caller;
} SvDupObjectCall;

// Publishes `call`, or counts it into a held batch.
void SvDupMergeReport(_In_ const SvDupObjectCall* call);

// Publishes every held count.
void SvDupMergeFlushAll(void);

// Publishes held counts older than one second. Costs one load when nothing is held.
void SvDupMergeFlushExpired(void);

#ifdef __cplusplus
}
#endif

#endif  // SANDVISOR_HOOK_SRC_SV_DUP_MERGE_H_
