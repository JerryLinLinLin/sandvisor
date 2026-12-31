// Sandvisor.Hook handle-copy, privilege and dump verification target (x64 & x86 WoW64).
//
// Usage: sv_test_handles_tokens_<arch>.exe <scenario> <report file>
//
// The dup scenarios make a known number of real NtDuplicateObject calls against benign child
// processes and write what they did to the report file as `key=value` lines. The live injection
// tests compare that report with the records that reached the consumer. Phases are separated by
// marker calls: copies that ask for the access mask kMarkerAccess | <phase>, which are never
// folded.
//
//   dup-flood   Floods of zero-access copies, mixed with every shape that must not be folded.
//   dup-threads Eight threads flooding the same source at once.
//   list-handles       A program that lists handles as fast as it can: a zero-access copy of each,
//                      then a query for its type and its name. After that, zero-access copies mixed
//                      with a copy with rights, from two sources in turn, through a handle value
//                      that is closed and used again for another process, and through many handles
//                      for one process in turn.
//   list-handles-weak  The same through process handles that allow nothing but copying.
//   object-types       Type queries for an event, a debug object and all types, and one for the
//                      event by code without a backing module.
//   privileges  NtAdjustPrivilegesToken on a copy of the own token; each list has its own length.
//   thread-tokens      Threads take copies of the own token, and tokens that differ from it in the
//                      logon, a group, a privilege or the integrity level. The report has the
//                      handle value of each token, and 0 for one that this account does not have.
//
// Each of these posts to an I/O completion port, the last step of a thread-pool injection. The
// handle that is used comes from a copy of a benign child's port:
//
//   dup-direct           A working copy.
//   dup-direct-closed    The same after this process also closed the handle inside the child.
//   dup-raise            A zero-access copy that is raised to a working handle.
//   dup-raise-twice      The same in two steps, first to SYNCHRONIZE only.
//   dup-move-raise-twice The same after the first copy also closed the handle inside the child.
//   dup-recopy           A working copy that is copied once more; only the second one is used.
//   dup-recopy-tagged    The same with the two bits of the handle value set that Windows ignores.
//   dup-weak-source      A working copy; the handle of the child allows nothing but copying.
//   dup-weak-target      The same with such a handle of this process as the receiver.
//
// or is one of the process's own, which only got the value of such a copy after it was closed:
//
//   dup-reuse            The closed copy had no rights.
//   dup-reuse-direct     It had rights, and was made as in dup-weak-source.
//   dup-reuse-recopy     It had rights. The own port and its copies are used.
//
// or is one of the process's own, while nothing was done with the copies but look at them:
//
//   dup-weak-own         The own port is copied through a handle of this process like the above.
//   dup-weak-list        Hundreds of copies from two children. No port is used at all.
//
// This one copies the process's own handles to processes and threads:
//
//   dup-more-rights      Phase 1: copies with rights that the copied handle does not have. Phase 2:
//                        the same calls refused, and what ordinary programs do. Phase 3: a value
//                        that is no handle, in a process that gets an exception for those.
//
// This one passes a working copy of a benign child's thread pool object to the named function. A
// breakpoint in the middle of the call ends the child, so that its own handle is closed:
//
//   dup-target-ends-<function>
//
// Each of these makes one MiniDumpWriteDump call on a benign child or on the process itself:
//
//   dump-honest   The process ID argument names the process behind the handle.
//   dump-wrong-id It names another child.
//   dump-own      The handle is the process itself; the argument names a child.
//   dump-no-query The handle has read access only; the argument names the process itself.
//   dump-snapshot The handle is a snapshot of the child.
//   dump-snapshot-as-own         The same; the argument names the process itself.
//   dump-own-snapshot            The handle is a snapshot of the process itself, which the argument
//                                names too.
//   dump-own-snapshot-strict     The same in a process that gets an exception for a bad handle.
//   dump-own-snapshot-forged     The same, but the snapshot was changed to lead to the child.
//   dump-swapped  A callback puts another child behind the handle value while the dump runs.
//
// This one uses a registry of its own, which is a file next to the report:
//
//   key-names     Creates, opens and writes keys and values with a plain name, with a NUL inside
//                 the name and with a NUL as its last character.
//
// This one calls CreateProcess before it does anything else:
//
//   create-early  Windows writes compatibility data into the new child. After that this process
//                 writes into the child itself, maps code into it, sets its thread context and
//                 resumes it.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <dbghelp.h>
#include <processsnapshot.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winternl.h>

typedef NTSTATUS(NTAPI* TestNtDuplicateObjectFn)(HANDLE src_process, HANDLE src_handle,
                                                 HANDLE dst_process, PHANDLE dst_handle,
                                                 ACCESS_MASK desired_access,
                                                 ULONG handle_attributes, ULONG options);

typedef NTSTATUS(NTAPI* TestNtAdjustPrivilegesTokenFn)(HANDLE token, BOOLEAN disable_all,
                                                       PTOKEN_PRIVILEGES new_state,
                                                       ULONG buffer_length,
                                                       PTOKEN_PRIVILEGES prev_state,
                                                       PULONG return_length);

typedef NTSTATUS(NTAPI* TestNtSetIoCompletionFn)(HANDLE io_completion, PVOID key_ctx, PVOID apc_ctx,
                                                 NTSTATUS io_status, ULONG_PTR io_status_info);

typedef NTSTATUS(NTAPI* TestNtAlpcCreatePortFn)(PHANDLE port, POBJECT_ATTRIBUTES object_attributes,
                                                PVOID port_attributes);

typedef NTSTATUS(NTAPI* TestNtCreateWorkerFactoryFn)(PHANDLE factory, ACCESS_MASK access,
                                                     POBJECT_ATTRIBUTES object_attributes,
                                                     HANDLE port, HANDLE process,
                                                     PVOID start_routine, PVOID start_parameter,
                                                     ULONG max_threads, SIZE_T stack_reserve,
                                                     SIZE_T stack_commit);

typedef NTSTATUS(NTAPI* TestNtCreateKeyFn)(PHANDLE key, ACCESS_MASK access,
                                           POBJECT_ATTRIBUTES object_attributes, ULONG title_index,
                                           PUNICODE_STRING class_name, ULONG options,
                                           PULONG disposition);

typedef NTSTATUS(NTAPI* TestNtQueueApcThreadFn)(HANDLE thread, void* routine, void* argument1,
                                                void* argument2, void* argument3);
typedef NTSTATUS(NTAPI* TestNtOpenKeyFn)(PHANDLE key, ACCESS_MASK access,
                                         POBJECT_ATTRIBUTES object_attributes);

typedef NTSTATUS(NTAPI* TestNtOpenKeyExFn)(PHANDLE key, ACCESS_MASK access,
                                           POBJECT_ATTRIBUTES object_attributes, ULONG options);

typedef NTSTATUS(NTAPI* TestNtSetValueKeyFn)(HANDLE key, PUNICODE_STRING name, ULONG title_index,
                                             ULONG type, PVOID data, ULONG data_size);

typedef NTSTATUS(NTAPI* TestNtDeleteValueKeyFn)(HANDLE key, PUNICODE_STRING name);

typedef NTSTATUS(NTAPI* TestNtCreateFileFn)(PHANDLE file, ACCESS_MASK access,
                                            POBJECT_ATTRIBUTES object_attributes,
                                            PIO_STATUS_BLOCK io_status, PLARGE_INTEGER size,
                                            ULONG attributes, ULONG share, ULONG disposition,
                                            ULONG options, PVOID ea, ULONG ea_length);

typedef NTSTATUS(NTAPI* TestNtQueryObjectFn)(HANDLE handle, ULONG info_class, PVOID info,
                                             ULONG info_len, PULONG return_length);

typedef NTSTATUS(NTAPI* TestNtCreateDebugObjectFn)(PHANDLE debug_object, ACCESS_MASK access,
                                                   POBJECT_ATTRIBUTES object_attributes,
                                                   ULONG flags);

typedef NTSTATUS(NTAPI* TestCall4Fn)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
typedef NTSTATUS(NTAPI* TestCall5Fn)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
typedef NTSTATUS(NTAPI* TestCall6Fn)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR,
                                     ULONG_PTR);
typedef NTSTATUS(NTAPI* TestCall7Fn)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR,
                                     ULONG_PTR, ULONG_PTR);
typedef NTSTATUS(NTAPI* TestCall8Fn)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR,
                                     ULONG_PTR, ULONG_PTR, ULONG_PTR);

enum {
  kMarkerAccess = 0x00100000u,  // SYNCHRONIZE, valid for every object type used here
  kFloodCalls = 5000u,
  kMixedCalls = 500u,
  kShapeCalls = 40u,
  kInterleavedCalls = 1500u,
  kStatusCalls = 600u,
  kUnbackedCalls = 60u,
  kIdleCalls = 100u,
  kTailCalls = 300u,
  kThreadCount = 8u,
  kCallsPerThread = 3000u,
  kRightsCopyEvery = 500u,
  kListedCopies = 200u,
  kListedHandles = 64u,
  kListerCalls = 40000u,
  kSourceHandles = 16u,
};

enum {
  kObjectBasicQuery = 0u,
  kObjectNameQuery = 1u,
  kObjectTypeQuery = 2u,
  kAllObjectTypesQuery = 3u,
};

static const NTSTATUS kAccessDenied = (NTSTATUS)0xC0000022L;
static const NTSTATUS kInvalidHandle = (NTSTATUS)0xC0000008L;
static const NTSTATUS kNameNotFound = (NTSTATUS)0xC0000034L;

typedef struct SourceProcess {
  HANDLE process;
  HANDLE thread;
  DWORD pid;
  HANDLE stop_event;
  HANDLE remote_event;  // Value inside the source's own handle table
} SourceProcess;

static TestNtDuplicateObjectFn g_dup = NULL;
static FILE* g_report = NULL;

static void Report(const char* key, uint32_t value) {
  (void)fprintf(g_report, "%s=%lu\n", key, (unsigned long)value);
}

// Starts a child that only waits, and plants one event handle in its table. `security` applies to
// the process and to its thread.
static bool StartSourceWith(const wchar_t* tag, SECURITY_ATTRIBUTES* security,
                            SourceProcess* out_source) {
  memset(out_source, 0, sizeof(*out_source));
  wchar_t self_path[MAX_PATH] = {0};
  const DWORD path_len = GetModuleFileNameW(NULL, self_path, MAX_PATH);
  if (path_len == 0u || path_len >= MAX_PATH) {
    return false;
  }
  wchar_t stop_name[96] = {0};
  if (swprintf_s(stop_name, 96, L"Local\\SvHandlesStop_%s_%lu", tag,
                 (unsigned long)GetCurrentProcessId()) <= 0) {
    return false;
  }
  out_source->stop_event = CreateEventW(NULL, TRUE, FALSE, stop_name);
  if (out_source->stop_event == NULL) {
    return false;
  }
  wchar_t cmd_line[MAX_PATH + 128] = {0};
  if (swprintf_s(cmd_line, MAX_PATH + 128, L"\"%s\" --source %s", self_path, stop_name) <= 0) {
    return false;
  }
  STARTUPINFOW si = {0};
  si.cb = (DWORD)sizeof(si);
  PROCESS_INFORMATION pi = {0};
  if (!CreateProcessW(self_path, cmd_line, security, security, FALSE, CREATE_NO_WINDOW, NULL, NULL,
                      &si, &pi)) {
    return false;
  }
  out_source->thread = pi.hThread;
  out_source->process = pi.hProcess;
  out_source->pid = pi.dwProcessId;
  HANDLE local_event = CreateEventW(NULL, TRUE, FALSE, NULL);
  if (local_event == NULL) {
    return false;
  }
  const bool planted =
      DuplicateHandle(GetCurrentProcess(), local_event, pi.hProcess, &out_source->remote_event, 0u,
                      FALSE, DUPLICATE_SAME_ACCESS) != FALSE;
  CloseHandle(local_event);
  return planted;
}

static bool StartSource(const wchar_t* tag, SourceProcess* out_source) {
  return StartSourceWith(tag, NULL, out_source);
}

static void StopSource(SourceProcess* source) {
  if (source->stop_event != NULL) {
    (void)SetEvent(source->stop_event);
    CloseHandle(source->stop_event);
  }
  if (source->thread != NULL) {
    CloseHandle(source->thread);
  }
  if (source->process != NULL) {
    if (WaitForSingleObject(source->process, 5000u) != WAIT_OBJECT_0) {
      (void)TerminateProcess(source->process, 1u);
    }
    CloseHandle(source->process);
  }
}

// The only call site of the plain flood, so every flood call has the same caller address.
__declspec(noinline) static NTSTATUS CopyWithoutRights(HANDLE process, HANDLE handle) {
  HANDLE copy = NULL;
  const NTSTATUS status = g_dup(process, handle, GetCurrentProcess(), &copy, 0u, 0u, 0u);
  if (copy != NULL) {
    CloseHandle(copy);
  }
  return status;
}

__declspec(noinline) static void CopyShape(HANDLE process, HANDLE handle, ACCESS_MASK access,
                                           ULONG attributes, ULONG options) {
  HANDLE copy = NULL;
  (void)g_dup(process, handle, GetCurrentProcess(), &copy, access, attributes, options);
  if (copy != NULL) {
    CloseHandle(copy);
  }
}

static void Marker(const SourceProcess* source, uint32_t phase) {
  CopyShape(source->process, source->remote_event, kMarkerAccess | phase, 0u, 0u);
}

// Emits a stub in private executable memory that forwards its seven arguments to `function`, which
// may take fewer, so the call returns into code without a backing module.
static void* BuildUnbackedForwarder(uintptr_t function) {
#if defined(_M_AMD64)
  static const uint8_t kPrologue[] = {
      0x55,                          // push rbp
      0x48, 0x89, 0xE5,              // mov rbp, rsp
      0x48, 0x83, 0xEC, 0x40,        // sub rsp, 40h
      0x48, 0x8B, 0x45, 0x30,        // mov rax, [rbp+30h]
      0x48, 0x89, 0x44, 0x24, 0x20,  // mov [rsp+20h], rax
      0x48, 0x8B, 0x45, 0x38,        // mov rax, [rbp+38h]
      0x48, 0x89, 0x44, 0x24, 0x28,  // mov [rsp+28h], rax
      0x48, 0x8B, 0x45, 0x40,        // mov rax, [rbp+40h]
      0x48, 0x89, 0x44, 0x24, 0x30,  // mov [rsp+30h], rax
      0x48, 0xB8,                    // mov rax, imm64
  };
  static const uint8_t kEpilogue[] = {0xFF, 0xD0, 0xC9, 0xC3};  // call rax; leave; ret
#else
  static const uint8_t kPrologue[] = {
      0x55,              // push ebp
      0x89, 0xE5,        // mov ebp, esp
      0xFF, 0x75, 0x20,  // push [ebp+20h] .. [ebp+08h]
      0xFF, 0x75, 0x1C, 0xFF, 0x75, 0x18, 0xFF, 0x75, 0x14,
      0xFF, 0x75, 0x10, 0xFF, 0x75, 0x0C, 0xFF, 0x75, 0x08,
      0xB8,  // mov eax, imm32
  };
  static const uint8_t kEpilogue[] = {0xFF, 0xD0, 0xC9, 0xC2, 0x1C, 0x00};  // call; leave; ret 28
#endif
  uint8_t* stub =
      (uint8_t*)VirtualAlloc(NULL, 4096u, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
  if (stub == NULL) {
    return NULL;
  }
  memcpy(stub, kPrologue, sizeof(kPrologue));
  memcpy(stub + sizeof(kPrologue), &function, sizeof(function));
  memcpy(stub + sizeof(kPrologue) + sizeof(function), kEpilogue, sizeof(kEpilogue));
  (void)FlushInstructionCache(GetCurrentProcess(), stub, 4096u);
  return stub;
}

static int RunDupFlood(void) {
  SourceProcess a;
  SourceProcess b;
  if (!StartSource(L"A", &a) || !StartSource(L"B", &b)) {
    return 10;
  }
  HANDLE self_handle = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId());
  TestNtDuplicateObjectFn unbacked_dup =
      (TestNtDuplicateObjectFn)BuildUnbackedForwarder((uintptr_t)g_dup);
  if (self_handle == NULL || unbacked_dup == NULL) {
    return 11;
  }
  Report("sourceA", a.pid);
  Report("sourceB", b.pid);

  // Phase 1: a plain flood.
  Marker(&a, 1u);
  const ULONGLONG flood_start = GetTickCount64();
  for (uint32_t i = 0u; i < kFloodCalls; ++i) {
    (void)CopyWithoutRights(a.process, a.remote_event);
  }
  Report("flood", kFloodCalls);
  Report("floodMs", (uint32_t)(GetTickCount64() - flood_start));

  // Phase 2: one copy with rights in the middle of a flood.
  Marker(&a, 2u);
  for (uint32_t i = 0u; i < kMixedCalls; ++i) {
    (void)CopyWithoutRights(a.process, a.remote_event);
  }
  CopyShape(a.process, a.remote_event, EVENT_MODIFY_STATE, 0u, 0u);
  for (uint32_t i = 0u; i < kMixedCalls; ++i) {
    (void)CopyWithoutRights(a.process, a.remote_event);
  }
  Report("mixedEachSide", kMixedCalls);

  // Phase 3: shapes that look close to a plain zero-access copy.
  Marker(&a, 3u);
  for (uint32_t i = 0u; i < kShapeCalls; ++i) {
    CopyShape(a.process, GetCurrentProcess(), 0u, 0u, 0u);
    CopyShape(a.process, GetCurrentThread(), 0u, 0u, 0u);
    CopyShape(a.process, (HANDLE)(LONG_PTR)-4, 0u, 0u, 0u);  // Current process token
    CopyShape(a.process, a.remote_event, 0u, 0u, DUPLICATE_SAME_ACCESS);
    CopyShape(a.process, a.remote_event, 0u, OBJ_INHERIT, 0u);
    CopyShape(self_handle, a.stop_event, 0u, 0u, 0u);
    HANDLE victim = NULL;
    if (!DuplicateHandle(GetCurrentProcess(), a.stop_event, a.process, &victim, 0u, FALSE,
                         DUPLICATE_SAME_ACCESS)) {
      return 12;
    }
    CopyShape(a.process, victim, 0u, 0u, DUPLICATE_CLOSE_SOURCE);
  }
  Report("shapeCalls", kShapeCalls);

  // Phase 4: two sources in turn.
  Marker(&a, 4u);
  for (uint32_t i = 0u; i < kInterleavedCalls; ++i) {
    (void)CopyWithoutRights(a.process, a.remote_event);
    (void)CopyWithoutRights(b.process, b.remote_event);
  }
  Marker(&b, 4u);
  Report("interleavedEach", kInterleavedCalls);

  // Phase 5: successful and failing copies in turn.
  Marker(&a, 5u);
  const HANDLE bogus = (HANDLE)(ULONG_PTR)0x00FFFFF0u;
  NTSTATUS bogus_status = 0;
  for (uint32_t i = 0u; i < kStatusCalls; ++i) {
    (void)CopyWithoutRights(a.process, a.remote_event);
    bogus_status = CopyWithoutRights(a.process, bogus);
  }
  Report("statusEach", kStatusCalls);
  Report("bogusStatus", (uint32_t)bogus_status);

  // Phase 6: the same copy made by code without a backing module.
  Marker(&a, 6u);
  for (uint32_t i = 0u; i < kUnbackedCalls; ++i) {
    HANDLE copy = NULL;
    (void)unbacked_dup(a.process, a.remote_event, GetCurrentProcess(), &copy, 0u, 0u, 0u);
    if (copy != NULL) {
      CloseHandle(copy);
    }
  }
  Report("unbackedCalls", kUnbackedCalls);

  // Phase 7: the flood stops and the process goes on with something else.
  Marker(&a, 7u);
  for (uint32_t i = 0u; i < kIdleCalls; ++i) {
    (void)CopyWithoutRights(a.process, a.remote_event);
  }
  Sleep(1200u);
  (void)GetSystemMetrics(SM_CXSCREEN);
  Report("idleCalls", kIdleCalls);

  // Phase 8: the process exits right after a flood.
  Marker(&a, 8u);
  Marker(&b, 8u);
  StopSource(&b);
  for (uint32_t i = 0u; i < kTailCalls; ++i) {
    (void)CopyWithoutRights(a.process, a.remote_event);
  }
  Report("tailCalls", kTailCalls);
  StopSource(&a);
  return 0;
}

typedef struct FloodWorker {
  const SourceProcess* source;
  HANDLE start_event;
} FloodWorker;

static DWORD WINAPI FloodWorkerProc(LPVOID param) {
  const FloodWorker* worker = (const FloodWorker*)param;
  (void)WaitForSingleObject(worker->start_event, INFINITE);
  for (uint32_t i = 1u; i <= kCallsPerThread; ++i) {
    (void)CopyWithoutRights(worker->source->process, worker->source->remote_event);
    if ((i % kRightsCopyEvery) == 0u) {
      CopyShape(worker->source->process, worker->source->remote_event, EVENT_MODIFY_STATE, 0u, 0u);
    }
  }
  return 0u;
}

static int RunDupThreads(void) {
  SourceProcess a;
  if (!StartSource(L"A", &a)) {
    return 20;
  }
  Report("sourceA", a.pid);
  FloodWorker worker = {&a, CreateEventW(NULL, TRUE, FALSE, NULL)};
  HANDLE threads[kThreadCount] = {0};
  for (uint32_t i = 0u; i < kThreadCount; ++i) {
    threads[i] = CreateThread(NULL, 0u, FloodWorkerProc, &worker, 0u, NULL);
    if (threads[i] == NULL) {
      return 21;
    }
  }
  Marker(&a, 1u);
  const ULONGLONG start = GetTickCount64();
  (void)SetEvent(worker.start_event);
  if (WaitForMultipleObjects(kThreadCount, threads, TRUE, 20000u) != WAIT_OBJECT_0) {
    return 22;
  }
  Report("threadCalls", kThreadCount * kCallsPerThread);
  Report("threadRightsCopies", kThreadCount * (kCallsPerThread / kRightsCopyEvery));
  Report("threadMs", (uint32_t)(GetTickCount64() - start));
  Marker(&a, 2u);
  for (uint32_t i = 0u; i < kThreadCount; ++i) {
    CloseHandle(threads[i]);
  }
  CloseHandle(worker.start_event);
  StopSource(&a);
  return 0;
}

// Moves a handle of this process into the source.
static HANDLE Plant(const SourceProcess* source, HANDLE local) {
  HANDLE remote = NULL;
  (void)DuplicateHandle(GetCurrentProcess(), local, source->process, &remote, 0u, FALSE,
                        DUPLICATE_SAME_ACCESS);
  CloseHandle(local);
  return remote;
}

// Gives the source an I/O completion port that this process has no handle to.
static HANDLE PlantPort(const SourceProcess* source) {
  return Plant(source, CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0u, 1u));
}

static HANDLE CopyFrom(HANDLE process, HANDLE handle, ACCESS_MASK access, ULONG options) {
  HANDLE copy = NULL;
  return (g_dup(process, handle, GetCurrentProcess(), &copy, access, 0u, options) == 0) ? copy
                                                                                        : NULL;
}

// Copies a handle of this process and closes the original.
static HANDLE Recopy(HANDLE handle, ACCESS_MASK access, ULONG options) {
  const HANDLE copy = CopyFrom(GetCurrentProcess(), handle, access, options);
  CloseHandle(handle);
  return copy;
}

static HANDLE TagHandle(HANDLE handle, uint32_t tag) {
  return (HANDLE)((ULONG_PTR)handle | tag);
}

// True when `handle` is the only handle to its object, in this process and in all others.
static bool IsOnlyHandle(HANDLE handle) {
  const TestNtQueryObjectFn query_object =
      (TestNtQueryObjectFn)(void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryObject");
  PUBLIC_OBJECT_BASIC_INFORMATION info = {0};
  return query_object != NULL &&
         query_object(handle, kObjectBasicQuery, &info, (ULONG)sizeof(info), NULL) == 0 &&
         info.HandleCount == 1u;
}

// Creates local ports until one gets `value`, the value of a handle that was just closed.
static HANDLE CreatePortWithValue(HANDLE value) {
  HANDLE port = NULL;
  for (uint32_t i = 0u; i < 64u && port != value; ++i) {
    port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0u, 1u);
  }
  return (port == value) ? port : NULL;
}

// Opens a process for nothing but copying handles, so its ID cannot be queried through the handle.
static HANDLE OpenForCopying(DWORD pid) {
  HANDLE process = OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid);
  return (process != NULL && GetProcessId(process) == 0u) ? process : NULL;
}

static HANDLE OpenForListing(DWORD pid, bool is_weak) {
  return is_weak ? OpenForCopying(pid)
                 : OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION, FALSE, pid);
}

static int RunListHandles(bool is_weak) {
  SourceProcess a;
  SourceProcess b;
  if (!StartSource(L"A", &a) || !StartSource(L"B", &b)) {
    return 90;
  }
  const TestNtQueryObjectFn query_object =
      (TestNtQueryObjectFn)(void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryObject");
  HANDLE handles[kListedHandles] = {0};
  for (uint32_t i = 0u; i < kListedHandles; ++i) {
    handles[i] = Plant(&a, CreateEventW(NULL, TRUE, FALSE, NULL));
  }
  HANDLE source = OpenForListing(a.pid, is_weak);
  HANDLE source_b = OpenForListing(b.pid, is_weak);
  if (query_object == NULL || source == NULL || source_b == NULL) {
    return 91;
  }
  Report("sourceA", a.pid);
  Report("sourceB", b.pid);
  Report("handleA", (uint32_t)(uintptr_t)source);
  Report("handleB", (uint32_t)(uintptr_t)source_b);

  // Phase 1: the list.
  Marker(&a, 1u);
  const ULONGLONG start = GetTickCount64();
  for (uint32_t i = 0u; i < kListerCalls; ++i) {
    HANDLE copy = NULL;
    uint8_t info[512];
    ULONG used = 0u;
    if (g_dup(source, handles[i % kListedHandles], GetCurrentProcess(), &copy, 0u, 0u, 0u) != 0 ||
        query_object(copy, kObjectTypeQuery, info, sizeof(info), &used) != 0 ||
        query_object(copy, kObjectNameQuery, info, sizeof(info), &used) != 0) {
      return 92;
    }
    CloseHandle(copy);
  }
  Report("listed", kListerCalls);
  Report("listMs", (uint32_t)(GetTickCount64() - start));

  // Phase 2: one copy with rights in between, through another handle for the same process.
  Marker(&a, 2u);
  for (uint32_t i = 0u; i < kMixedCalls; ++i) {
    (void)CopyWithoutRights(source, a.remote_event);
  }
  CopyShape(a.process, a.remote_event, EVENT_MODIFY_STATE, 0u, 0u);
  for (uint32_t i = 0u; i < kMixedCalls; ++i) {
    (void)CopyWithoutRights(source, a.remote_event);
  }
  Report("mixedEachSide", kMixedCalls);

  // Phase 3: two sources in turn.
  Marker(&a, 3u);
  for (uint32_t i = 0u; i < kInterleavedCalls; ++i) {
    (void)CopyWithoutRights(source, a.remote_event);
    (void)CopyWithoutRights(source_b, b.remote_event);
  }
  Marker(&b, 3u);
  Report("interleavedEach", kInterleavedCalls);

  // Phase 4: the handle value of the first source is used again for the second process.
  Marker(&a, 4u);
  for (uint32_t i = 0u; i < kMixedCalls; ++i) {
    (void)CopyWithoutRights(source, a.remote_event);
  }
  CloseHandle(source);
  if (OpenForListing(b.pid, is_weak) != source) {
    return 93;
  }
  for (uint32_t i = 0u; i < kMixedCalls; ++i) {
    (void)CopyWithoutRights(source, b.remote_event);
  }
  Marker(&b, 4u);

  // Phase 5: many handles for one process in turn, like a program that lists with several threads.
  HANDLE sources[kSourceHandles] = {0};
  for (uint32_t i = 0u; i < kSourceHandles; ++i) {
    sources[i] = OpenForListing(a.pid, is_weak);
  }
  Marker(&a, 5u);
  for (uint32_t i = 0u; i < kMixedCalls * kSourceHandles; ++i) {
    (void)CopyWithoutRights(sources[i % kSourceHandles], a.remote_event);
  }
  Report("sourceHandles", kSourceHandles);
  Marker(&a, 6u);
  StopSource(&a);
  StopSource(&b);
  return 0;
}

static int RunObjectTypes(void) {
  const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  const TestNtQueryObjectFn query_object =
      (TestNtQueryObjectFn)(void*)GetProcAddress(ntdll, "NtQueryObject");
  const TestNtCreateDebugObjectFn create_debug_object =
      (TestNtCreateDebugObjectFn)(void*)GetProcAddress(ntdll, "NtCreateDebugObject");
  const TestCall7Fn unbacked_query =
      (TestCall7Fn)BuildUnbackedForwarder((uintptr_t)(void*)query_object);
  const HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
  HANDLE debug_object = NULL;
  OBJECT_ATTRIBUTES attributes;
  InitializeObjectAttributes(&attributes, NULL, 0u, NULL, NULL);
  if (query_object == NULL || create_debug_object == NULL || unbacked_query == NULL ||
      event == NULL || create_debug_object(&debug_object, SYNCHRONIZE, &attributes, 0u) != 0) {
    return 95;
  }
  uint8_t info[512];
  ULONG used = 0u;
  if (query_object(event, kObjectTypeQuery, info, sizeof(info), &used) != 0 ||
      query_object(debug_object, kObjectTypeQuery, info, sizeof(info), &used) != 0 ||
      // The buffer is too small for all types. Asking is what counts.
      query_object(NULL, kAllObjectTypesQuery, info, sizeof(info), &used) == 0 ||
      unbacked_query((uintptr_t)event, kObjectTypeQuery, (uintptr_t)info, sizeof(info),
                     (uintptr_t)&used, 0u, 0u) != 0) {
    return 96;
  }
  CloseHandle(debug_object);
  CloseHandle(event);
  return 0;
}

// Looks at a working copy of the same port again and again, like a tool that lists open handles.
static bool ListPort(HANDLE process, HANDLE remote_port) {
  for (uint32_t i = 0u; i < kListedCopies; ++i) {
    DWORD flags = 0u;
    const HANDLE copy = CopyFrom(process, remote_port, 0u, DUPLICATE_SAME_ACCESS);
    if (copy == NULL || !GetHandleInformation(copy, &flags) || !CloseHandle(copy)) {
      return false;
    }
  }
  return true;
}

static int RunListPorts(void) {
  SourceProcess a;
  SourceProcess b;
  if (!StartSource(L"A", &a) || !StartSource(L"B", &b)) {
    return 60;
  }
  if (!ListPort(OpenForCopying(a.pid), PlantPort(&a)) ||
      !ListPort(OpenForCopying(b.pid), PlantPort(&b))) {
    return 61;
  }
  Report("listed", 2u * kListedCopies);
  StopSource(&a);
  StopSource(&b);
  return 0;
}

// Makes a copy of an own handle that allows only `from`, and copies that one asking for `to`.
static NTSTATUS CopyTwice(HANDLE handle, ACCESS_MASK from, ACCESS_MASK to, ULONG options) {
  const HANDLE self = GetCurrentProcess();
  const HANDLE first = CopyFrom(self, handle, from, 0u);
  HANDLE second = NULL;
  const NTSTATUS status = g_dup(self, first, self, &second, to, 0u, options);
  if ((options & DUPLICATE_CLOSE_SOURCE) == 0u) {
    CloseHandle(first);
  }
  if (second != NULL) {
    CloseHandle(second);
  }
  return status;
}

// Copies own handles the way ordinary programs do. None of these copies can do more to another
// process than the handle it was made from.
static bool CopyLikeOrdinaryPrograms(const SourceProcess* source) {
  const HANDLE self = GetCurrentProcess();
  // Equal or fewer rights, and the same rights whatever else is asked for.
  if (CopyTwice(source->process, 0x1440u, 0x1440u, 0u) != 0 ||
      CopyTwice(source->process, 0x1440u, 0x1000u, 0u) != 0 ||
      CopyTwice(source->process, 0x1440u, PROCESS_ALL_ACCESS, DUPLICATE_SAME_ACCESS) != 0 ||
      CopyTwice(source->thread, THREAD_SUSPEND_RESUME, THREAD_SUSPEND_RESUME, 0u) != 0) {
    return false;
  }
  // A runtime needs real handles to its own process and threads.
  HANDLE own_thread = OpenThread(SYNCHRONIZE, FALSE, GetCurrentThreadId());
  HANDLE copies[4] = {
      CopyFrom(self, GetCurrentThread(), THREAD_ALL_ACCESS, 0u),
      CopyFrom(self, GetCurrentThread(), MAXIMUM_ALLOWED, 0u),
      CopyFrom(self, self, PROCESS_ALL_ACCESS, 0u),
      CopyFrom(self, own_thread, THREAD_ALL_ACCESS, 0u),
  };
  for (uint32_t i = 0u; i < 4u; ++i) {
    if (copies[i] == NULL || !CloseHandle(copies[i])) {
      return false;
    }
  }
  CloseHandle(own_thread);
  if (CopyTwice(self, PROCESS_DUP_HANDLE, PROCESS_ALL_ACCESS, 0u) != 0) {
    return false;
  }
  // Objects that are no processes, such as the pipes that a build passes on.
  HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
  HANDLE read_end = NULL;
  HANDLE write_end = NULL;
  if (CopyTwice(event, EVENT_MODIFY_STATE, EVENT_ALL_ACCESS, 0u) != 0 ||
      !CreatePipe(&read_end, &write_end, NULL, 0u)) {
    return false;
  }
  CloseHandle(event);
  read_end = CopyFrom(self, read_end, 0u, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
  write_end = CopyFrom(self, write_end, GENERIC_WRITE | SYNCHRONIZE, DUPLICATE_CLOSE_SOURCE);
  return CloseHandle(read_end) && CloseHandle(write_end);
}

static int RunMoreRights(void) {
  // Everyone may wait for this child, and nothing else.
  SECURITY_ATTRIBUTES guard = {(DWORD)sizeof(guard), NULL, FALSE};
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
          L"D:P(A;;0x100000;;;WD)", SDDL_REVISION_1, &guard.lpSecurityDescriptor, NULL)) {
    return 70;
  }
  SourceProcess a;
  SourceProcess guarded;
  if (!StartSource(L"A", &a) || !StartSourceWith(L"G", &guard, &guarded)) {
    return 71;
  }

  Marker(&a, 1u);
  // PROCESS_DUP_HANDLE and SYNCHRONIZE do not allow asking which process a handle is for.
  if (CopyTwice(a.process, 0x1440u, PROCESS_ALL_ACCESS, 0u) != 0 ||
      CopyTwice(a.process, PROCESS_DUP_HANDLE, PROCESS_ALL_ACCESS, 0u) != 0 ||
      CopyTwice(a.process, 0x1000u, PROCESS_VM_WRITE, DUPLICATE_CLOSE_SOURCE) != 0 ||
      CopyTwice(a.process, 0x1000u, GENERIC_READ, 0u) != 0 ||
      CopyTwice(a.process, 0x1000u, MAXIMUM_ALLOWED, 0u) != 0 ||
      CopyTwice(a.thread, SYNCHRONIZE, THREAD_ALL_ACCESS, 0u) != 0 ||
      CopyTwice(a.thread, THREAD_QUERY_LIMITED_INFORMATION, THREAD_SET_CONTEXT, 0u) != 0) {
    return 72;
  }

  Marker(&a, 2u);
  if (CopyTwice(guarded.process, 0x1440u, PROCESS_ALL_ACCESS, 0u) != kAccessDenied ||
      CopyTwice(guarded.process, 0x1000u, GENERIC_READ, DUPLICATE_CLOSE_SOURCE) != kAccessDenied ||
      CopyTwice(guarded.thread, SYNCHRONIZE, THREAD_ALL_ACCESS, 0u) != kAccessDenied) {
    return 73;
  }
  if (!CopyLikeOrdinaryPrograms(&a)) {
    return 74;
  }

  Marker(&a, 3u);
  PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY strict = {0};
  strict.RaiseExceptionOnInvalidHandleReference = 1u;
  strict.HandleExceptionsPermanentlyEnabled = 1u;
  if (!SetProcessMitigationPolicy(ProcessStrictHandleCheckPolicy, &strict, sizeof(strict))) {
    return 75;
  }
  HANDLE closed = CreateEventW(NULL, TRUE, FALSE, NULL);
  CloseHandle(closed);
  HANDLE copy = NULL;
  const HANDLE self = GetCurrentProcess();
  if (g_dup(self, closed, self, &copy, EVENT_MODIFY_STATE, 0u, 0u) != kInvalidHandle ||
      g_dup(self, closed, self, &copy, EVENT_MODIFY_STATE, 0u, DUPLICATE_CLOSE_SOURCE) !=
          kInvalidHandle) {
    return 76;
  }
  LocalFree(guard.lpSecurityDescriptor);
  StopSource(&a);
  StopSource(&guarded);
  return 0;
}

// Copies an I/O completion port out of the source, or makes a port of its own that reuses the value
// of such a copy, and posts to it.
static int RunDupPort(const wchar_t* scenario) {
  SourceProcess a;
  if (!StartSource(L"A", &a)) {
    return 30;
  }
  Report("sourceA", a.pid);
  TestNtSetIoCompletionFn set_io_completion = (TestNtSetIoCompletionFn)(void*)GetProcAddress(
      GetModuleHandleW(L"ntdll.dll"), "NtSetIoCompletion");
  const HANDLE remote_port = PlantPort(&a);
  if (set_io_completion == NULL || remote_port == NULL) {
    return 31;
  }
  const HANDLE self = GetCurrentProcess();
  HANDLE port = NULL;

  if (wcscmp(scenario, L"dup-raise") == 0) {
    const HANDLE weak = CopyFrom(a.process, remote_port, 0u, 0u);
    // Raised into the source as well, next to an ordinary copy of an own event that asks for
    // rights.
    HANDLE own_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE in_source = NULL;
    if (g_dup(self, weak, a.process, &in_source, IO_COMPLETION_MODIFY_STATE, 0u, 0u) != 0 ||
        g_dup(self, own_event, a.process, &in_source, EVENT_MODIFY_STATE | SYNCHRONIZE, 0u, 0u) !=
            0) {
      return 32;
    }
    CloseHandle(own_event);
    port = Recopy(weak, IO_COMPLETION_ALL_ACCESS, 0u);
  } else if (wcscmp(scenario, L"dup-direct") == 0) {
    port = CopyFrom(a.process, remote_port, 0u, DUPLICATE_SAME_ACCESS);
  } else if (wcscmp(scenario, L"dup-direct-closed") == 0) {
    port = CopyFrom(a.process, remote_port, 0u, DUPLICATE_SAME_ACCESS);
    (void)g_dup(a.process, remote_port, NULL, NULL, 0u, 0u, DUPLICATE_CLOSE_SOURCE);
    // The value proves nothing: the child may still be starting and use it for a new handle.
    if (!IsOnlyHandle(port)) {
      return 38;
    }
  } else if (wcscmp(scenario, L"dup-raise-twice") == 0) {
    port = CopyFrom(a.process, remote_port, 0u, 0u);
    port = Recopy(port, SYNCHRONIZE, 0u);
    port = Recopy(port, IO_COMPLETION_ALL_ACCESS, 0u);
  } else if (wcscmp(scenario, L"dup-move-raise-twice") == 0) {
    port = CopyFrom(a.process, remote_port, 0u, DUPLICATE_CLOSE_SOURCE);
    port = Recopy(port, SYNCHRONIZE, 0u);
    port = Recopy(port, IO_COMPLETION_ALL_ACCESS, 0u);
  } else if (wcscmp(scenario, L"dup-recopy") == 0) {
    port = CopyFrom(a.process, remote_port, 0u, DUPLICATE_SAME_ACCESS);
    port = Recopy(port, 0u, DUPLICATE_SAME_ACCESS);
  } else if (wcscmp(scenario, L"dup-recopy-tagged") == 0) {
    port = CopyFrom(a.process, remote_port, 0u, DUPLICATE_SAME_ACCESS);
    port = TagHandle(Recopy(TagHandle(port, 1u), 0u, DUPLICATE_SAME_ACCESS), 2u);
  } else if (wcscmp(scenario, L"dup-weak-source") == 0) {
    port = CopyFrom(OpenForCopying(a.pid), remote_port, 0u, DUPLICATE_SAME_ACCESS);
  } else if (wcscmp(scenario, L"dup-weak-target") == 0) {
    if (g_dup(a.process, remote_port, OpenForCopying(GetCurrentProcessId()), &port, 0u, 0u,
              DUPLICATE_SAME_ACCESS) != 0) {
      return 36;
    }
  } else if (wcscmp(scenario, L"dup-weak-own") == 0) {
    const HANDLE weak_self = OpenForCopying(GetCurrentProcessId());
    if (g_dup(weak_self, CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0u, 1u), weak_self,
              &port, 0u, 0u, DUPLICATE_SAME_ACCESS) != 0) {
      return 37;
    }
  } else if (wcscmp(scenario, L"dup-reuse") == 0) {
    // A handle lister closes its copy; the next local port gets the same handle value.
    const HANDLE weak = CopyFrom(a.process, remote_port, 0u, 0u);
    CloseHandle(weak);
    port = CreatePortWithValue(weak);
  } else if (wcscmp(scenario, L"dup-reuse-direct") == 0) {
    const HANDLE listed = CopyFrom(OpenForCopying(a.pid), remote_port, 0u, DUPLICATE_SAME_ACCESS);
    CloseHandle(listed);
    port = CreatePortWithValue(listed);
  } else if (wcscmp(scenario, L"dup-reuse-recopy") == 0) {
    // The closed copy had rights. An own port gets its value and is copied, and so is the copy.
    const HANDLE first = CopyFrom(a.process, remote_port, 0u, DUPLICATE_SAME_ACCESS);
    CloseHandle(first);
    const HANDLE own_port = CreatePortWithValue(first);
    const HANDLE own_copy = CopyFrom(self, own_port, 0u, DUPLICATE_SAME_ACCESS);
    if (own_port == NULL || own_copy == NULL ||
        set_io_completion(own_port, NULL, NULL, 0, 0u) != 0 ||
        set_io_completion(own_copy, NULL, NULL, 0, 0u) != 0) {
      return 33;
    }
    // This time the value goes to a copy of the own port, which then has more than two handles.
    const HANDLE second = CopyFrom(a.process, remote_port, 0u, DUPLICATE_SAME_ACCESS);
    CloseHandle(second);
    if (second == NULL || CopyFrom(self, own_port, 0u, DUPLICATE_SAME_ACCESS) != second ||
        set_io_completion(second, NULL, NULL, 0, 0u) != 0) {
      return 34;
    }
    port = CopyFrom(self, second, 0u, DUPLICATE_SAME_ACCESS);
  }

  if (port == NULL || set_io_completion(port, (PVOID)(ULONG_PTR)0x3333u, NULL, 0, 0u) != 0) {
    return 35;
  }
  StopSource(&a);
  return 0;
}

// The breakpoint that this process sets in its own thread.
typedef struct CallTrap {
  const void* address;
  SourceProcess* target;
  bool hit;
} CallTrap;

static CallTrap g_trap;

static LONG CALLBACK EndTargetAtTrap(PEXCEPTION_POINTERS info) {
  if (info->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP ||
      info->ExceptionRecord->ExceptionAddress != g_trap.address) {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  info->ContextRecord->Dr7 = 0u;
  StopSource(g_trap.target);
  g_trap.hit = true;
  return EXCEPTION_CONTINUE_EXECUTION;
}

static bool SetTrap(const void* address, SourceProcess* target) {
  g_trap.address = address;
  g_trap.target = target;
  CONTEXT context = {0};
  context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
  context.Dr0 = (ULONG_PTR)address;
  context.Dr7 = 1u;
  return address != NULL && AddVectoredExceptionHandler(1u, EndTargetAtTrap) != NULL &&
         SetThreadContext(GetCurrentThread(), &context);
}

// Returns the instruction behind the system call of an ntdll function.
static const void* FindSystemCallReturn(FARPROC function) {
#if defined(_M_AMD64)
  static const uint8_t kSystemCall[] = {0x0F, 0x05, 0xC3};  // syscall; ret
#else
  static const uint8_t kSystemCall[] = {0xFF, 0xD2, 0xC2};  // call edx; ret n
#endif
  const uint8_t* code = (const uint8_t*)function;
  for (uint32_t i = 0u; i < 32u; ++i) {
    if (memcmp(code + i, kSystemCall, sizeof(kSystemCall)) == 0) {
      return code + i + 2u;
    }
  }
  return NULL;
}

typedef enum PoolObject {
  kPoolPort,
  kPoolFactory,
  kPoolTimer,
  kPoolAlpcPort,
  kPoolJob,
} PoolObject;

static DWORD WINAPI UnusedPoolRoutine(LPVOID param) {
  (void)param;
  return 0u;
}

static HANDLE CreatePoolObject(PoolObject type) {
  const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  HANDLE object = NULL;
  switch (type) {
    case kPoolPort:
      return CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0u, 1u);
    case kPoolFactory:
      (void)((TestNtCreateWorkerFactoryFn)(void*)GetProcAddress(ntdll, "NtCreateWorkerFactory"))(
          &object, GENERIC_ALL, NULL, CreatePoolObject(kPoolPort), GetCurrentProcess(),
          (PVOID)(ULONG_PTR)UnusedPoolRoutine, NULL, 1u, 0u, 0u);
      return object;
    case kPoolTimer:
      return CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                                    TIMER_ALL_ACCESS);
    case kPoolAlpcPort:
      (void)((TestNtAlpcCreatePortFn)(void*)GetProcAddress(ntdll, "NtAlpcCreatePort"))(&object,
                                                                                       NULL, NULL);
      return object;
    case kPoolJob:
      return CreateJobObjectW(NULL, NULL);
    default:
      return NULL;
  }
}

typedef struct PoolCall {
  const char* function;
  // What a function that is no system call itself passes the handle to. That one is checked too, so
  // the child ends before it is called, and only the check of the outer function can still pass.
  const char* inner;
  PoolObject object;
  uint32_t arg_count;
  uint32_t handle_arg;  // kHandleInPair: the handle is in the structure that args[2] points to
  ULONG_PTR args[8];
} PoolCall;

static int RunTargetEnds(const wchar_t* wanted) {
  enum {
    kHandleInPair = 8u
  };
  ULONG_PTR pair[2] = {0};  // Completion key and port
  ULONG_PTR output[32] = {0};
  LARGE_INTEGER due_time = {.QuadPart = -1};
  ULONG threads = 1u;
  const ULONG_PTR out = (ULONG_PTR)output;
  const ULONG_PTR in = (ULONG_PTR)pair;
  const ULONG_PTR routine = (ULONG_PTR)UnusedPoolRoutine;
  const ULONG_PTR own_alpc_port = (ULONG_PTR)CreatePoolObject(kPoolAlpcPort);
  const ULONG_PTR own_job = (ULONG_PTR)CreatePoolObject(kPoolJob);
  const PoolCall calls[] = {
      {"NtQueryInformationWorkerFactory",
       NULL,
       kPoolFactory,
       5u,
       0u,
       {0u, 7u, out, sizeof(output)}},
      {"NtSetInformationWorkerFactory",
       NULL,
       kPoolFactory,
       4u,
       0u,
       {0u, 5u, (ULONG_PTR)&threads, sizeof(threads)}},
      {"NtSetIoCompletion", NULL, kPoolPort, 5u, 0u, {0u}},
      {"NtSetIoCompletionEx", NULL, kPoolPort, 6u, 0u, {0u}},
      {"NtAssociateWaitCompletionPacket", NULL, kPoolPort, 8u, 1u, {0u}},
      {"NtAlpcSetInformation",
       NULL,
       kPoolPort,
       4u,
       kHandleInPair,
       {own_alpc_port, 2u, in, sizeof(pair)}},
      {"NtSetInformationJobObject",
       NULL,
       kPoolPort,
       4u,
       kHandleInPair,
       {own_job, 7u, in, sizeof(pair)}},
      {"NtSetTimer2", NULL, kPoolTimer, 4u, 0u, {0u, (ULONG_PTR)&due_time}},
      {"TpAllocIoCompletion", "NtSetInformationFile", kPoolPort, 5u, 1u, {out, 0u, routine}},
      {"TpAllocAlpcCompletion", "NtAlpcSetInformation", kPoolAlpcPort, 5u, 1u, {out, 0u, routine}},
      {"TpAllocAlpcCompletionEx",
       "NtAlpcSetInformation",
       kPoolAlpcPort,
       5u,
       1u,
       {out, 0u, routine}},
      {"TpAllocJobNotification", "NtSetInformationJobObject", kPoolJob, 5u, 1u, {out, 0u, routine}},
  };
  PoolCall call = {0};
  for (uint32_t i = 0u; i < sizeof(calls) / sizeof(calls[0]); ++i) {
    wchar_t name[64] = {0};
    if (swprintf_s(name, 64, L"%hs", calls[i].function) > 0 && wcscmp(name, wanted) == 0) {
      call = calls[i];
    }
  }

  const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  SourceProcess target;
  if (call.function == NULL || !StartSource(L"A", &target)) {
    return 70;
  }
  const HANDLE copy = CopyFrom(target.process, Plant(&target, CreatePoolObject(call.object)), 0u,
                               DUPLICATE_SAME_ACCESS);
  if (copy == NULL) {
    return 71;
  }
  if (call.handle_arg == kHandleInPair) {
    pair[1] = (ULONG_PTR)copy;
  } else {
    call.args[call.handle_arg] = (ULONG_PTR)copy;
  }

  const FARPROC function = GetProcAddress(ntdll, call.function);
  if (function == NULL ||
      !SetTrap(call.inner != NULL ? (const void*)GetProcAddress(ntdll, call.inner)
                                  : FindSystemCallReturn(function),
               &target)) {
    return 72;
  }
  // The result does not matter: the hooks report the attempt.
  const ULONG_PTR* a = call.args;
  if (call.arg_count == 4u) {
    (void)((TestCall4Fn)(void*)function)(a[0], a[1], a[2], a[3]);
  } else if (call.arg_count == 5u) {
    (void)((TestCall5Fn)(void*)function)(a[0], a[1], a[2], a[3], a[4]);
  } else if (call.arg_count == 6u) {
    (void)((TestCall6Fn)(void*)function)(a[0], a[1], a[2], a[3], a[4], a[5]);
  } else {
    (void)((TestCall8Fn)(void*)function)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
  }
  return g_trap.hit ? 0 : 73;
}

static LUID_AND_ATTRIBUTES Privilege(DWORD low, LONG high, DWORD attributes) {
  LUID_AND_ATTRIBUTES entry = {{low, high}, attributes};
  return entry;
}

static int RunPrivileges(void) {
  TestNtAdjustPrivilegesTokenFn adjust = (TestNtAdjustPrivilegesTokenFn)(void*)GetProcAddress(
      GetModuleHandleW(L"ntdll.dll"), "NtAdjustPrivilegesToken");
  HANDLE own_token = NULL;
  HANDLE token = NULL;
  if (adjust == NULL || !OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &own_token) ||
      !DuplicateTokenEx(own_token, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, NULL,
                        SecurityImpersonation, TokenImpersonation, &token)) {
    return 40;
  }
  CloseHandle(own_token);

  // The list ends exactly where an unreadable page begins, so a list can also run into that page.
  enum {
    kPage = 4096u,
    kMaxEntries = 65u,
    kReadableOfTruncated = 5u
  };
  uint8_t* pages =
      (uint8_t*)VirtualAlloc(NULL, 2u * kPage, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  DWORD old_protect = 0u;
  if (pages == NULL || !VirtualProtect(pages + kPage, kPage, PAGE_NOACCESS, &old_protect)) {
    return 41;
  }
  TOKEN_PRIVILEGES* list = (TOKEN_PRIVILEGES*)pages;

  // One privilege.
  list->PrivilegeCount = 1u;
  list->Privileges[0] = Privilege(20u, 0, SE_PRIVILEGE_ENABLED);
  (void)adjust(token, FALSE, list, 0u, NULL, NULL);

  // SeDebug behind another high-value privilege.
  list->PrivilegeCount = 3u;
  list->Privileges[0] = Privilege(17u, 0, SE_PRIVILEGE_ENABLED);
  list->Privileges[1] = Privilege(19u, 0, 0u);
  list->Privileges[2] = Privilege(20u, 0, SE_PRIVILEGE_ENABLED);
  (void)adjust(token, FALSE, list, 0u, NULL, NULL);

  // Entries without a bit: a LUID that names no privilege, one above 31, and one being disabled.
  list->PrivilegeCount = 4u;
  list->Privileges[0] = Privilege(8u, 0, SE_PRIVILEGE_ENABLED);
  list->Privileges[1] = Privilege(21u, 1, SE_PRIVILEGE_ENABLED);
  list->Privileges[2] = Privilege(35u, 0, SE_PRIVILEGE_ENABLED);
  list->Privileges[3] = Privilege(10u, 0, 0u);
  (void)adjust(token, FALSE, list, 0u, NULL, NULL);

  // SeDebug as entry 18, after entries that enable nothing.
  list->PrivilegeCount = 18u;
  for (uint32_t i = 0u; i < 17u; ++i) {
    list->Privileges[i] = Privilege(2u + i, 0, 0u);
  }
  list->Privileges[17] = Privilege(20u, 0, SE_PRIVILEGE_ENABLED);
  (void)adjust(token, FALSE, list, 0u, NULL, NULL);

  // Every privilege Windows defines.
  list->PrivilegeCount = 35u;
  for (uint32_t i = 0u; i < 35u; ++i) {
    list->Privileges[i] = Privilege(2u + i, 0, SE_PRIVILEGE_ENABLED);
  }
  (void)adjust(token, FALSE, list, 0u, NULL, NULL);

  // More entries than there are privileges.
  list->PrivilegeCount = kMaxEntries;
  for (uint32_t i = 0u; i < kMaxEntries; ++i) {
    list->Privileges[i] = Privilege(23u, 0, SE_PRIVILEGE_ENABLED);
  }
  list->Privileges[kMaxEntries - 1u] = Privilege(20u, 0, SE_PRIVILEGE_ENABLED);
  (void)adjust(token, FALSE, list, 0u, NULL, NULL);

  // Disabling everything ignores the list.
  list->PrivilegeCount = 2u;
  list->Privileges[0] = Privilege(20u, 0, SE_PRIVILEGE_ENABLED);
  list->Privileges[1] = Privilege(17u, 0, SE_PRIVILEGE_ENABLED);
  (void)adjust(token, TRUE, list, 0u, NULL, NULL);

  // A list of 24 whose sixth entry cannot be read.
  TOKEN_PRIVILEGES* truncated =
      (TOKEN_PRIVILEGES*)(pages + kPage - offsetof(TOKEN_PRIVILEGES, Privileges) -
                          kReadableOfTruncated * sizeof(LUID_AND_ATTRIBUTES));
  truncated->PrivilegeCount = 24u;
  for (uint32_t i = 0u; i < kReadableOfTruncated; ++i) {
    truncated->Privileges[i] = Privilege(23u, 0, SE_PRIVILEGE_ENABLED);
  }
  (void)adjust(token, FALSE, truncated, 0u, NULL, NULL);

  (void)VirtualFree(pages, 0u, MEM_RELEASE);
  CloseHandle(token);
  return 0;
}

static HANDLE CopyToken(HANDLE token, SECURITY_IMPERSONATION_LEVEL level, DWORD access) {
  HANDLE copy = NULL;
  return DuplicateTokenEx(token, access, NULL, level, TokenImpersonation, &copy) ? copy : NULL;
}

static bool SetPrivilege(HANDLE token, DWORD low, DWORD attributes) {
  TOKEN_PRIVILEGES change = {1u, {Privilege(low, 0, attributes)}};
  return AdjustTokenPrivileges(token, FALSE, &change, 0u, NULL, NULL) &&
         GetLastError() == ERROR_SUCCESS;
}

static DWORD ReadIntegrity(HANDLE token) {
  uint64_t buffer[16] = {0};
  DWORD length = 0u;
  if (!GetTokenInformation(token, TokenIntegrityLevel, buffer, sizeof(buffer), &length)) {
    return 0u;
  }
  return *GetSidSubAuthority(((TOKEN_MANDATORY_LABEL*)buffer)->Label.Sid, 0u);
}

static bool LowerIntegrity(HANDLE token, DWORD level) {
  SID_IDENTIFIER_AUTHORITY authority = SECURITY_MANDATORY_LABEL_AUTHORITY;
  SID sid = {SID_REVISION, 1u, {0}, {level}};
  sid.IdentifierAuthority = authority;
  TOKEN_MANDATORY_LABEL label = {{&sid, SE_GROUP_INTEGRITY}};
  return SetTokenInformation(token, TokenIntegrityLevel, &label, sizeof(label) + sizeof(sid)) !=
         FALSE;
}

// Lets a thread take the token, and takes it away again. The calling thread is meant when `thread`
// is NULL.
static bool TakeToken(const char* name, HANDLE thread, HANDLE token) {
  Report(name, (uint32_t)(uintptr_t)token);
  PHANDLE target = (thread != NULL) ? &thread : NULL;
  return SetThreadToken(target, token) && SetThreadToken(target, NULL);
}

static bool Impersonate(const char* name, HANDLE token) {
  Report(name, (uint32_t)(uintptr_t)token);
  return ImpersonateLoggedOnUser(token) && RevertToSelf();
}

static int RunThreadTokens(void) {
  enum {
    kIncreaseWorkingSet = 33u,  // Every account has these two privileges.
    kTimeZone = 34u
  };
  HANDLE own = NULL;
  HANDLE own_later = NULL;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &own) ||
      !DuplicateHandle(GetCurrentProcess(), own, GetCurrentProcess(), &own_later, 0u, FALSE,
                       DUPLICATE_SAME_ACCESS)) {
    return 90;
  }

  // The same token with a privilege switched on, which is why most programs do this.
  const HANDLE plain = CopyToken(own, SecurityImpersonation, TOKEN_ALL_ACCESS);
  const HANDLE switched = CopyToken(own, SecurityImpersonation, TOKEN_ALL_ACCESS);
  if (!SetPrivilege(switched, kIncreaseWorkingSet, SE_PRIVILEGE_ENABLED) ||
      !TakeToken("plainCopy", NULL, plain) || !TakeToken("switchedOn", NULL, switched)) {
    return 91;
  }

  // A thread that holds this one cannot open the token of its own process.
  if (!TakeToken("identifyOnly", NULL, CopyToken(own, SecurityIdentification, TOKEN_ALL_ACCESS))) {
    return 92;
  }

  // Another thread, first of this process and then of a child.
  const HANDLE worker = CreateThread(NULL, 0u, FloodWorkerProc, NULL, CREATE_SUSPENDED, NULL);
  SourceProcess child;
  if (worker == NULL || !StartSource(L"tokens", &child) ||
      !TakeToken("ownThread", worker, CopyToken(own, SecurityImpersonation, TOKEN_ALL_ACCESS)) ||
      !TakeToken("childThread", child.thread,
                 CopyToken(own, SecurityImpersonation, TOKEN_ALL_ACCESS))) {
    return 93;
  }
  StopSource(&child);

  // Nothing can be read from this handle, and the next call is refused.
  if (!TakeToken("noQuery", NULL, CopyToken(own, SecurityImpersonation, TOKEN_IMPERSONATE)) ||
      TakeToken("refused", NULL, own)) {
    return 94;
  }

  // The same user in another logon session. Windows does not check this name and password before
  // they are used on the network.
  HANDLE other_logon = NULL;
  if (!LogonUserW(L"nobody", L"example", L"none", LOGON32_LOGON_NEW_CREDENTIALS,
                  LOGON32_PROVIDER_WINNT50, &other_logon) ||
      !TakeToken("otherLogon", NULL,
                 CopyToken(other_logon, SecurityImpersonation, TOKEN_ALL_ACCESS))) {
    return 95;
  }

  // The elevated or the limited half of the same person, where Windows splits the logon.
  TOKEN_LINKED_TOKEN linked = {0};
  DWORD length = 0u;
  if (!GetTokenInformation(own, TokenLinkedToken, &linked, sizeof(linked), &length)) {
    Report("linkedLogon", 0u);
  } else if (!TakeToken("linkedLogon", NULL, linked.LinkedToken)) {
    return 96;
  }

  // One group in another state.
  uint64_t group[SECURITY_MAX_SID_SIZE / sizeof(uint64_t) + 1u] = {0};
  DWORD group_size = (DWORD)sizeof(group);
  SID_AND_ATTRIBUTES changed = {group, 0u};
  HANDLE regrouped = NULL;
  if (!CreateWellKnownSid(WinAuthenticatedUserSid, NULL, group, &group_size) ||
      !CreateRestrictedToken(own, 0u, 1u, &changed, 0u, NULL, 0u, NULL, &regrouped) ||
      !TakeToken("otherGroups", NULL,
                 CopyToken(regrouped, SecurityImpersonation, TOKEN_ALL_ACCESS))) {
    return 97;
  }

  // The third call is refused, because the token cannot be copied through that handle.
  HANDLE no_copy = NULL;
  if (!Impersonate("impersonateOwn", own) || !Impersonate("impersonateOther", other_logon) ||
      !DuplicateHandle(GetCurrentProcess(), own, GetCurrentProcess(), &no_copy, TOKEN_QUERY, FALSE,
                       0u) ||
      Impersonate("impersonateRefused", no_copy)) {
    return 98;
  }

  // Nothing but the integrity level of this copy differs.
  const HANDLE lowered = CopyToken(own, SecurityImpersonation, TOKEN_ALL_ACCESS);
  if (!LowerIntegrity(lowered, SECURITY_MANDATORY_LOW_RID) ||
      !Impersonate("impersonateLowered", lowered)) {
    return 102;
  }

  // From here on the process gives up rights that the copies from before still have.
  const HANDLE more_privileges = CopyToken(own, SecurityImpersonation, TOKEN_ALL_ACCESS);
  if (!SetPrivilege(own, kTimeZone, SE_PRIVILEGE_REMOVED) ||
      !TakeToken("morePrivileges", NULL, more_privileges)) {
    return 99;
  }
  const HANDLE more_integrity = CopyToken(own, SecurityImpersonation, TOKEN_ALL_ACCESS);
  if (!LowerIntegrity(own, ReadIntegrity(own) > SECURITY_MANDATORY_MEDIUM_RID
                               ? SECURITY_MANDATORY_MEDIUM_RID
                               : SECURITY_MANDATORY_LOW_RID) ||
      !TakeToken("moreIntegrity", NULL, more_integrity)) {
    return 100;
  }

  // A process as limited as a sandbox takes its own token.
  if (!LowerIntegrity(own, SECURITY_MANDATORY_LOW_RID) ||
      !Impersonate("impersonateLimited", own_later)) {
    return 101;
  }
  return 0;
}

typedef BOOL(WINAPI* TestMiniDumpWriteDumpFn)(HANDLE process, DWORD process_id, HANDLE file,
                                              MINIDUMP_TYPE dump_type,
                                              PMINIDUMP_EXCEPTION_INFORMATION exc_param,
                                              PMINIDUMP_USER_STREAM_INFORMATION user_stream,
                                              PMINIDUMP_CALLBACK_INFORMATION callback);

typedef struct HandleSwap {
  HANDLE dumped;  // The handle value given to MiniDumpWriteDump
  HANDLE replacement;
  bool done;
} HandleSwap;

// Leaves out all threads. The dump finds them by the process ID argument, but reads their stacks
// through the handle. If the two do not match, it can follow stray addresses for 100,000s of reads.
static BOOL CALLBACK SkipThreads(PVOID param, PMINIDUMP_CALLBACK_INPUT input,
                                 PMINIDUMP_CALLBACK_OUTPUT output) {
  (void)param;
  (void)output;
  return input->CallbackType != IncludeThreadCallback;
}

static BOOL CALLBACK SwapDumpedHandle(PVOID param, PMINIDUMP_CALLBACK_INPUT input,
                                      PMINIDUMP_CALLBACK_OUTPUT output) {
  HandleSwap* swap = (HandleSwap*)param;
  if (!swap->done) {
    HANDLE copy = NULL;
    CloseHandle(swap->dumped);
    swap->done = DuplicateHandle(GetCurrentProcess(), swap->replacement, GetCurrentProcess(), &copy,
                                 0u, FALSE, DUPLICATE_SAME_ACCESS) != FALSE &&
                 copy == swap->dumped;
  }
  return SkipThreads(NULL, input, output);
}

static BOOL CALLBACK DescribeSnapshot(PVOID param, PMINIDUMP_CALLBACK_INPUT input,
                                      PMINIDUMP_CALLBACK_OUTPUT output) {
  (void)param;
  if (input->CallbackType == IsProcessSnapshotCallback) {
    output->Status = S_FALSE;
  }
  return SkipThreads(NULL, input, output);
}

static HANDLE QuerySnapshotClone(HPSS snapshot) {
  PSS_VA_CLONE_INFORMATION clone = {0};
  return (PssQuerySnapshot(snapshot, PSS_QUERY_VA_CLONE_INFORMATION, &clone, sizeof(clone)) ==
          ERROR_SUCCESS)
             ? clone.VaCloneHandle
             : NULL;
}

// Makes a snapshot lead to another process. The snapshot is a structure in this process. Another
// field can have the same value as the handle, so look at what each change does.
static bool ReplaceSnapshotClone(HPSS snapshot, HANDLE replacement) {
  const HANDLE original = QuerySnapshotClone(snapshot);
  HANDLE* fields = (HANDLE*)snapshot;
  for (uint32_t i = 0u; original != NULL && i < 4096u / sizeof(HANDLE); ++i) {
    if (fields[i] == original) {
      fields[i] = replacement;
      if (QuerySnapshotClone(snapshot) == replacement) {
        return true;
      }
      fields[i] = original;
    }
  }
  return false;
}

static int RunDump(const wchar_t* scenario, const wchar_t* report_path) {
  SourceProcess child;
  SourceProcess other;
  HMODULE dbghelp = LoadLibraryW(L"dbghelp.dll");
  if (dbghelp == NULL || !StartSource(L"A", &child) || !StartSource(L"B", &other)) {
    return 50;
  }
  TestMiniDumpWriteDumpFn write_dump =
      (TestMiniDumpWriteDumpFn)(void*)GetProcAddress(dbghelp, "MiniDumpWriteDump");
  wchar_t dump_path[MAX_PATH] = {0};
  if (write_dump == NULL || swprintf_s(dump_path, MAX_PATH, L"%s.dmp", report_path) <= 0) {
    return 51;
  }
  HANDLE file =
      CreateFileW(dump_path, GENERIC_WRITE, 0u, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (file == INVALID_HANDLE_VALUE) {
    return 52;
  }

  HANDLE process = child.process;
  DWORD argument = child.pid;
  HandleSwap swap = {0};
  MINIDUMP_CALLBACK_INFORMATION callback = {SkipThreads, NULL};
  if (wcscmp(scenario, L"dump-wrong-id") == 0) {
    argument = other.pid;
  } else if (wcscmp(scenario, L"dump-own") == 0) {
    process = GetCurrentProcess();
  } else if (wcscmp(scenario, L"dump-no-query") == 0) {
    process = OpenProcess(PROCESS_VM_READ, FALSE, child.pid);
    argument = GetCurrentProcessId();
  } else if (wcsstr(scenario, L"-snapshot") != NULL) {
    const bool own = wcsncmp(scenario, L"dump-own-", 9u) == 0;
    if (own || wcscmp(scenario, L"dump-snapshot-as-own") == 0) {
      argument = GetCurrentProcessId();
    }
    PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY strict = {0};
    strict.RaiseExceptionOnInvalidHandleReference = 1u;
    strict.HandleExceptionsPermanentlyEnabled = 1u;
    if (wcscmp(scenario, L"dump-own-snapshot-strict") == 0 &&
        !SetProcessMitigationPolicy(ProcessStrictHandleCheckPolicy, &strict, sizeof(strict))) {
      return 56;
    }
    HPSS snapshot = NULL;
    if (PssCaptureSnapshot(own ? GetCurrentProcess() : child.process,
                           PSS_CAPTURE_VA_CLONE | PSS_CAPTURE_THREADS | PSS_CAPTURE_THREAD_CONTEXT,
                           CONTEXT_ALL, &snapshot) != ERROR_SUCCESS) {
      return 53;
    }
    if (wcscmp(scenario, L"dump-own-snapshot-forged") == 0 &&
        !ReplaceSnapshotClone(snapshot, child.process)) {
      return 57;
    }
    process = (HANDLE)snapshot;
    callback.CallbackRoutine = DescribeSnapshot;
  } else if (wcscmp(scenario, L"dump-swapped") == 0) {
    if (!DuplicateHandle(GetCurrentProcess(), child.process, GetCurrentProcess(), &process, 0u,
                         FALSE, DUPLICATE_SAME_ACCESS)) {
      return 54;
    }
    swap.dumped = process;
    swap.replacement = other.process;
    callback.CallbackRoutine = SwapDumpedHandle;
    callback.CallbackParam = &swap;
  }

  const BOOL dumped =
      write_dump(process, argument, file, MiniDumpWithUnloadedModules, NULL, NULL, &callback);
  CloseHandle(file);
  if (callback.CallbackRoutine == SwapDumpedHandle && !swap.done) {
    return 55;
  }
  // A forged snapshot is not freed, because that would end the child.
  if (callback.CallbackRoutine == DescribeSnapshot && wcsstr(scenario, L"-forged") == NULL) {
    (void)PssFreeSnapshot(GetCurrentProcess(), (HPSS)process);
  }
  Report("child", child.pid);
  Report("argument", argument);
  Report("dumped", dumped ? 1u : 0u);
  StopSource(&child);
  StopSource(&other);
  return 0;
}

typedef NTSTATUS(NTAPI* TestNtMapViewOfSectionFn)(HANDLE section, HANDLE process, PVOID* base,
                                                  ULONG_PTR zero_bits, SIZE_T commit_size,
                                                  PLARGE_INTEGER offset, PSIZE_T view_size,
                                                  DWORD inherit, ULONG allocation_type,
                                                  ULONG protect);

static int RunCreateEarly(const wchar_t* self_path, const wchar_t* report_path) {
  wchar_t stop_name[96] = {0};
  wchar_t cmd_line[MAX_PATH + 128] = {0};
  STARTUPINFOW si = {0};
  si.cb = (DWORD)sizeof(si);
  PROCESS_INFORMATION pi = {0};
  // Asking for a layer makes sure that CreateProcess writes compatibility data into the child.
  if (!SetEnvironmentVariableW(L"__COMPAT_LAYER", L"HighDpiAware") ||
      swprintf_s(stop_name, 96, L"Local\\SvHandlesStop_%lu",
                 (unsigned long)GetCurrentProcessId()) <= 0 ||
      swprintf_s(cmd_line, MAX_PATH + 128, L"\"%s\" --source %s", self_path, stop_name) <= 0 ||
      !CreateProcessW(NULL, cmd_line, NULL, NULL, FALSE, CREATE_NO_WINDOW | CREATE_SUSPENDED, NULL,
                      NULL, &si, &pi)) {
    return 60;
  }

  uint8_t data[64];
  memset(data, 0x5A, sizeof(data));
  SIZE_T written = 0u;
  void* target = VirtualAllocEx(pi.hProcess, NULL, 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
  HANDLE stop_event = CreateEventW(NULL, TRUE, FALSE, stop_name);
  HANDLE section =
      CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0u, 4096u, NULL);
  TestNtMapViewOfSectionFn map_view = (TestNtMapViewOfSectionFn)(void*)GetProcAddress(
      GetModuleHandleW(L"ntdll.dll"), "NtMapViewOfSection");
  PVOID view = NULL;
  SIZE_T view_size = 0u;
  CONTEXT context = {0};
  context.ContextFlags = CONTEXT_FULL;
  int result = 0;
  if (target == NULL || stop_event == NULL || section == NULL || map_view == NULL) {
    result = 61;
  } else if (!WriteProcessMemory(pi.hProcess, target, data, sizeof(data), &written)) {
    result = 62;
  } else if (map_view(section, pi.hProcess, &view, 0u, 0u, NULL, &view_size, 2u /* ViewUnmap */, 0u,
                      PAGE_EXECUTE_READ) < 0) {
    result = 63;
  } else if (!GetThreadContext(pi.hThread, &context) || !SetThreadContext(pi.hThread, &context)) {
    result = 64;
  } else if (ResumeThread(pi.hThread) != 1u) {
    result = 65;
  }

  // The child still has to run and end normally.
  DWORD exit_code = 1u;
  if (result != 0) {
    (void)TerminateProcess(pi.hProcess, 1u);
  } else if (!SetEvent(stop_event) || WaitForSingleObject(pi.hProcess, 10000u) != WAIT_OBJECT_0 ||
             !GetExitCodeProcess(pi.hProcess, &exit_code) || exit_code != 0u) {
    result = 66;
  }
  if (_wfopen_s(&g_report, report_path, L"w") != 0 || g_report == NULL) {
    return 67;
  }
  Report("child", pi.dwProcessId);
  (void)fclose(g_report);
  return result;
}

// Lets a new thread read a key before it runs any code of this program, so only Windows is on its
// stack.
static bool OpenKeyFromWindows(TestNtOpenKeyFn open_key, HKEY root, const wchar_t* name) {
  const TestNtQueueApcThreadFn queue_apc = (TestNtQueueApcThreadFn)(void*)GetProcAddress(
      GetModuleHandleW(L"ntdll.dll"), "NtQueueApcThread");
  const LPTHREAD_START_ROUTINE exit_thread = (LPTHREAD_START_ROUTINE)(void*)GetProcAddress(
      GetModuleHandleW(L"kernel32.dll"), "ExitThread");
  const USHORT name_bytes = (USHORT)(wcslen(name) * sizeof(wchar_t));
  UNICODE_STRING key_name = {name_bytes, name_bytes, (PWSTR)(ULONG_PTR)name};
  OBJECT_ATTRIBUTES attributes;
  InitializeObjectAttributes(&attributes, &key_name, OBJ_CASE_INSENSITIVE, root, NULL);
  HANDLE key = NULL;
  const HANDLE thread = CreateThread(NULL, 0u, exit_thread, NULL, CREATE_SUSPENDED, NULL);
  if (thread == NULL) {
    return false;
  }
  const bool queued = queue_apc(thread, (void*)open_key, &key, (void*)(ULONG_PTR)KEY_READ,
                                &attributes) == 0;
  const bool ended =
      ResumeThread(thread) == 1u && WaitForSingleObject(thread, 10000u) == WAIT_OBJECT_0;
  CloseHandle(thread);
  return queued && ended;
}

static int RunKeyNames(const wchar_t* report_path) {
  const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  const TestNtCreateKeyFn create_key =
      (TestNtCreateKeyFn)(void*)GetProcAddress(ntdll, "NtCreateKey");
  const TestNtOpenKeyFn open_key = (TestNtOpenKeyFn)(void*)GetProcAddress(ntdll, "NtOpenKey");
  const TestNtOpenKeyExFn open_key_ex =
      (TestNtOpenKeyExFn)(void*)GetProcAddress(ntdll, "NtOpenKeyEx");
  const TestNtSetValueKeyFn set_value =
      (TestNtSetValueKeyFn)(void*)GetProcAddress(ntdll, "NtSetValueKey");
  const TestNtDeleteValueKeyFn delete_value =
      (TestNtDeleteValueKeyFn)(void*)GetProcAddress(ntdll, "NtDeleteValueKey");
  const TestNtCreateFileFn create_file =
      (TestNtCreateFileFn)(void*)GetProcAddress(ntdll, "NtCreateFile");
  wchar_t hive_path[MAX_PATH] = {0};
  HKEY root = NULL;
  if (swprintf_s(hive_path, MAX_PATH, L"%s.hiv", report_path) <= 0 ||
      RegLoadAppKeyW(hive_path, &root, KEY_ALL_ACCESS, REG_PROCESS_APPKEY, 0u) != ERROR_SUCCESS) {
    return 80;
  }

  wchar_t plain[] = L"SvPlain";
  wchar_t inside[] = L"SvInside\0Tail";
  wchar_t final[] = L"SvFinal";
  // The buffers are one character longer than the first two names. The third one uses it.
  UNICODE_STRING names[3] = {
      {(USHORT)(sizeof(plain) - sizeof(wchar_t)), (USHORT)sizeof(plain), plain},
      {(USHORT)(sizeof(inside) - sizeof(wchar_t)), (USHORT)sizeof(inside), inside},
      {(USHORT)sizeof(final), (USHORT)sizeof(final), final},
  };
  for (uint32_t i = 0u; i < 3u; ++i) {
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &names[i], OBJ_CASE_INSENSITIVE, root, NULL);
    HANDLE keys[3] = {0};
    DWORD data = i;
    if (create_key(&keys[0], KEY_READ, &attributes, 0u, NULL, 0u, NULL) != 0 ||
        open_key(&keys[1], KEY_READ, &attributes) != 0 ||
        open_key_ex(&keys[2], KEY_READ, &attributes, 0u) != 0 ||
        set_value(root, &names[i], 0u, REG_DWORD, &data, sizeof(data)) != 0 ||
        delete_value(root, &names[i]) != 0) {
      return 81;
    }
    for (uint32_t k = 0u; k < 3u; ++k) {
      CloseHandle(keys[k]);
    }
    // There is no such file. Only the name in the record matters.
    IO_STATUS_BLOCK io_status = {0};
    HANDLE file = NULL;
    attributes.RootDirectory = NULL;
    if (create_file(&file, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &attributes, &io_status, NULL, 0u,
                    FILE_SHARE_READ, FILE_OPEN, 0u, NULL, 0u) == 0) {
      return 82;
    }
  }

  // To Windows, the part before the NUL is the name of another key, which does not exist.
  UNICODE_STRING first_part = {(USHORT)(wcslen(inside) * sizeof(wchar_t)), (USHORT)sizeof(inside),
                               inside};
  OBJECT_ATTRIBUTES attributes;
  InitializeObjectAttributes(&attributes, &first_part, OBJ_CASE_INSENSITIVE, root, NULL);
  HANDLE key = NULL;
  if (open_key(&key, KEY_READ, &attributes) != kNameNotFound) {
    return 83;
  }

  if (!OpenKeyFromWindows(open_key, root, L"EventLog-SvSession") ||
      !OpenKeyFromWindows(open_key, root, L"SvUnreported")) {
    return 86;
  }

  // An ordinary string ends at its NUL, whatever follows it in the buffer.
  wchar_t path[MAX_PATH] = L"SvNoSuchFolder\\SvPlain\0Tail";
  if (DeleteFileW(path)) {
    return 84;
  }
  return (RegCloseKey(root) == ERROR_SUCCESS) ? 0 : 85;
}

int wmain(int argc, wchar_t** argv) {
  if (argc >= 3 && wcscmp(argv[1], L"create-early") == 0) {
    return RunCreateEarly(argv[0], argv[2]);
  }
  if (argc >= 3 && wcscmp(argv[1], L"--source") == 0) {
    HANDLE stop_event = OpenEventW(SYNCHRONIZE, FALSE, argv[2]);
    if (stop_event == NULL) {
      return 1;
    }
    (void)WaitForSingleObject(stop_event, 40000u);
    CloseHandle(stop_event);
    return 0;
  }
  if (argc < 3 || _wfopen_s(&g_report, argv[2], L"w") != 0 || g_report == NULL) {
    return 2;
  }
  g_dup = (TestNtDuplicateObjectFn)(void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                         "NtDuplicateObject");
  if (g_dup == NULL) {
    return 3;
  }

  int result = 4;
  if (wcscmp(argv[1], L"dup-flood") == 0) {
    result = RunDupFlood();
  } else if (wcscmp(argv[1], L"dup-threads") == 0) {
    result = RunDupThreads();
  } else if (wcscmp(argv[1], L"dup-weak-list") == 0) {
    result = RunListPorts();
  } else if (wcscmp(argv[1], L"dup-more-rights") == 0) {
    result = RunMoreRights();
  } else if (wcsncmp(argv[1], L"dup-target-ends-", 16u) == 0) {
    result = RunTargetEnds(argv[1] + 16);
  } else if (wcsncmp(argv[1], L"dup-", 4u) == 0) {
    result = RunDupPort(argv[1]);
  } else if (wcscmp(argv[1], L"list-handles") == 0) {
    result = RunListHandles(false);
  } else if (wcscmp(argv[1], L"list-handles-weak") == 0) {
    result = RunListHandles(true);
  } else if (wcscmp(argv[1], L"object-types") == 0) {
    result = RunObjectTypes();
  } else if (wcscmp(argv[1], L"privileges") == 0) {
    result = RunPrivileges();
  } else if (wcscmp(argv[1], L"thread-tokens") == 0) {
    result = RunThreadTokens();
  } else if (wcscmp(argv[1], L"key-names") == 0) {
    result = RunKeyNames(argv[2]);
  } else if (wcsncmp(argv[1], L"dump-", 5u) == 0) {
    result = RunDump(argv[1], argv[2]);
  }
  (void)fclose(g_report);
  return result;
}
