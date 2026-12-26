; x64 zero-CRT security runtime stubs and hardened ProcessInstrumentationCallback
; entry for Sandvisor.Hook.x64.dll.
;
; Security & runtime invariants:
; - Provides /GS stack cookie check and CFG dispatch NOP stubs without libcmt.
; - SvInstrumentationCallbackStub is 16-byte aligned, PROC FRAME annotated, and
;   address-taken in sv_syscall_ic.c (/guard:cf) so MSVC emits it into .gfids.
; - ZERO RtlCaptureContext / RtlRestoreContext / NtContinue; ALWAYS exits via
;   exact register/RFLAGS/RSP restoration + `jmp r10` (100% Intel CET_SS safe).
; - ZERO writes to undocumented gs:[0x2EC]; uses lock-free 64-slot g_ic_active_tids
;   keyed by SDK-verified TEB.ClientId.UniqueThread (gs:[48h]).

EXTERN __security_cookie:QWORD

EXTERN g_ic_enabled:DWORD
EXTERN g_ic_ki_user_exception_dispatcher:QWORD
EXTERN g_ic_probe_tid:QWORD
EXTERN g_ic_probe_hit:DWORD
EXTERN g_ic_self_base:QWORD
EXTERN g_ic_self_end:QWORD
EXTERN g_ic_ntdll_base:QWORD
EXTERN g_ic_ntdll_end:QWORD
EXTERN g_ic_ntdll_stub_min_va:QWORD
EXTERN g_ic_win32u_base:QWORD
EXTERN g_ic_win32u_end:QWORD
EXTERN g_ic_hooked_stub_bitmap:QWORD
EXTERN g_ic_core_ranges:QWORD
EXTERN g_ic_active_tids:QWORD
EXTERN SvOnSyscallIcSlowPathGuarded:PROC

SV_IC_REASON_DIRECT         EQU 1
SV_IC_REASON_HOOKED_STUB    EQU 2
SV_IC_REASON_UNHOOKED_MISS  EQU 3
SV_IC_TID_SLOTS             EQU 64
SV_IC_BITMAP_WINDOW         EQU 32768

.code

PUBLIC _guard_dispatch_icall_nop
_guard_dispatch_icall_nop:
    jmp rax

PUBLIC _guard_xfg_dispatch_icall_nop
_guard_xfg_dispatch_icall_nop:
    jmp rax

PUBLIC __security_check_cookie
__security_check_cookie PROC
    cmp rcx, qword ptr [__security_cookie]
    jne short sv_cookie_fail
    rol rcx, 16
    test cx, 0FFFFh
    jne short sv_cookie_restore_fail
    ret
sv_cookie_restore_fail:
    ror rcx, 16
sv_cookie_fail:
    mov ecx, 2                  ; FAST_FAIL_STACK_COOKIE_CHECK_FAILURE
    int 29h
__security_check_cookie ENDP

; Slow-path CET/SEH-clean dispatcher entered via balanced `call` from
; SvInstrumentationCallbackCore ONLY on syscall anomalies.
;
; Stack layout relative to RBP after prolog (`.setframe rbp, 0`):
;   [rbp + 00h] = saved rbp
;   [rbp + 08h] = saved r11
;   [rbp + 10h] = saved r10 (original syscall return RIP)
;   [rbp + 18h] = saved r9
;   [rbp + 20h] = saved r8
;   [rbp + 28h] = return address into SvInstrumentationCallbackCore
;   [rbp + 30h] = saved rdx
;   [rbp + 38h] = saved rcx
;   [rbp + 40h] = saved rax (original NTSTATUS)
;   [rbp + 48h] = saved rflags
;   rbp + 50h   = orig_rsp (user stack pointer at syscall return)
; Entry register: edx = reason_hint (1=Direct, 2=HookedStub, 3=UnhookedMiss)
ALIGN 16
SvInstrumentationCallbackSlowPath PROC FRAME
    push r8
    .pushreg r8
    push r9
    .pushreg r9
    push r10
    .pushreg r10
    push r11
    .pushreg r11
    push rbp
    .pushreg rbp
    mov  rbp, rsp
    .setframe rbp, 0
    .endprolog

    mov r11d, edx                       ; r11d = reason_hint
    mov r8, qword ptr gs:[48h]          ; r8 = TEB.ClientId.UniqueThread
    test r8, r8
    jz  sv_ic_slow_bail

    ; Phase 1: scan all 64 slots to reject re-entrant calls on this TID and locate first free slot.
    lea r9, [g_ic_active_tids]
    xor ecx, ecx
    mov r10d, SV_IC_TID_SLOTS           ; r10d = first free slot index (64 = none)
sv_ic_tid_scan:
    mov rax, qword ptr [r9 + rcx*8]
    cmp rax, r8
    je  sv_ic_slow_bail                 ; already active on this TID -> deadlock-proof bailout
    test rax, rax
    jnz short sv_ic_tid_scan_next
    cmp r10d, SV_IC_TID_SLOTS
    cmove r10d, ecx
sv_ic_tid_scan_next:
    inc ecx
    cmp ecx, SV_IC_TID_SLOTS
    jb  short sv_ic_tid_scan

    ; Phase 2: claim an empty slot via lock cmpxchg (fail-open if saturated).
    cmp r10d, SV_IC_TID_SLOTS
    jae sv_ic_slow_bail
    mov ecx, r10d
    xor edx, edx
sv_ic_tid_claim:
    xor eax, eax
    lock cmpxchg qword ptr [r9 + rcx*8], r8
    je  short sv_ic_tid_acquired
    inc ecx
    and ecx, (SV_IC_TID_SLOTS - 1)
    inc edx
    cmp edx, SV_IC_TID_SLOTS
    jb  short sv_ic_tid_claim
    jmp sv_ic_slow_bail

sv_ic_tid_acquired:
    ; Align RSP to 16 bytes and allocate 144 bytes (090h):
    ;   [rsp + 00h..1Fh] : 32-byte Win64 home/shadow space
    ;   [rsp + 20h..27h] : arg5 = claimed TID slot index (0..63)
    ;   [rsp + 28h..2Bh] : saved MXCSR
    ;   [rsp + 2Ch..2Fh] : padding (keeps XMM0 at +30h 16-byte aligned)
    ;   [rsp + 30h..8Fh] : saved XMM0..XMM5 (6 x 16B, 16-byte aligned movaps)
    and rsp, -16
    sub rsp, 090h
    mov qword ptr [rsp + 20h], rcx      ; arg5: tid_slot (released in C __finally)
    stmxcsr dword ptr [rsp + 28h]
    movaps xmmword ptr [rsp + 30h], xmm0
    movaps xmmword ptr [rsp + 40h], xmm1
    movaps xmmword ptr [rsp + 50h], xmm2
    movaps xmmword ptr [rsp + 60h], xmm3
    movaps xmmword ptr [rsp + 70h], xmm4
    movaps xmmword ptr [rsp + 80h], xmm5

    ; SvOnSyscallIcSlowPathGuarded(r10_rip, orig_rsp, rax_status, reason_hint, tid_slot)
    mov rcx, qword ptr [rbp + 10h]      ; arg1: original R10 (return RIP)
    lea rdx, [rbp + 50h]                ; arg2: original RSP
    mov r8,  qword ptr [rbp + 40h]      ; arg3: original RAX (NTSTATUS)
    mov r9d, r11d                       ; arg4: reason_hint
    cld
    call SvOnSyscallIcSlowPathGuarded

    ; Restore MXCSR and XMM0..XMM5 bit-for-bit.
    ; g_ic_active_tids[tid_slot] is always released inside SvOnSyscallIcSlowPathGuarded's
    ; __finally block, preventing slot leaks on abnormal exception unwind.
    ldmxcsr dword ptr [rsp + 28h]
    movaps xmm0, xmmword ptr [rsp + 30h]
    movaps xmm1, xmmword ptr [rsp + 40h]
    movaps xmm2, xmmword ptr [rsp + 50h]
    movaps xmm3, xmmword ptr [rsp + 60h]
    movaps xmm4, xmmword ptr [rsp + 70h]
    movaps xmm5, xmmword ptr [rsp + 80h]

sv_ic_slow_bail:
    mov rsp, rbp
    pop rbp
    pop r11
    pop r10
    pop r9
    pop r8
    ret
SvInstrumentationCallbackSlowPath ENDP

; Kernel ProcessInstrumentationCallback entry point (x64, .gfids valid, CET_SS safe).
; Checks KiUserExceptionDispatcher with only 8 bytes pushed (pushfq) so STATUS_STACK_OVERFLOW
; never touches [orig_rsp - 16], then tail-jumps to SvInstrumentationCallbackCore whose
; .pdata records the full 32-byte frame (pushfq + rax/rcx/rdx).
ALIGN 16
PUBLIC SvInstrumentationCallbackStub
SvInstrumentationCallbackStub PROC FRAME
    pushfq
    .allocstack 8
    .endprolog

    ; 0. STATUS_STACK_OVERFLOW guard: immediately bypass KiUserExceptionDispatcher
    ;    without touching [orig_rsp - 16] while preserving caller RFLAGS bit-for-bit
    ;    for NtContinue / VEH / APC callers.
    cmp r10, qword ptr [g_ic_ki_user_exception_dispatcher]
    je  short sv_ic_exit_ki_exc
    jmp SvInstrumentationCallbackCore

sv_ic_exit_ki_exc:
    popfq
    jmp r10
SvInstrumentationCallbackStub ENDP

; Post-KiUserExceptionDispatcher fast/slow dispatcher (~20-30 cycles fast path).
; Entered via tail-jump from SvInstrumentationCallbackStub with saved RFLAGS already at [rsp].
; Win64 .pdata records all 32 stack bytes (.allocstack 8 + .pushreg rax/rcx/rdx) so
; RtlVirtualUnwind from SvInstrumentationCallbackSlowPath -> SvInstrumentationCallbackCore
; restores rsp == orig_rsp where [orig_rsp] is the real syscall caller RIP.
ALIGN 16
SvInstrumentationCallbackCore PROC FRAME
    .allocstack 8
    push rax
    .pushreg rax
    push rcx
    .pushreg rcx
    push rdx
    .pushreg rdx
    .endprolog

    ; Current stack layout:
    ;   [rsp + 00h] = orig rdx
    ;   [rsp + 08h] = orig rcx
    ;   [rsp + 10h] = orig rax (NTSTATUS)
    ;   [rsp + 18h] = orig rflags
    ;   rsp + 20h   = orig_rsp

    ; 1. Fast enabled check.
    cmp dword ptr [g_ic_enabled], 0
    je  sv_ic_exit_fast

    ; 2. Watchdog probe check (TEB.ClientId.UniqueThread == gs:[48h]).
    mov rax, qword ptr [g_ic_probe_tid]
    test rax, rax
    jz  short sv_ic_after_probe
    cmp rax, qword ptr gs:[48h]
    jne short sv_ic_after_probe
    mov dword ptr [g_ic_probe_hit], 1
    jmp sv_ic_exit_fast

sv_ic_after_probe:
    ; 3. Check if R10 is inside [g_ic_ntdll_base, g_ic_ntdll_end).
    cmp r10, qword ptr [g_ic_ntdll_base]
    jb  sv_ic_check_win32u
    cmp r10, qword ptr [g_ic_ntdll_end]
    jae sv_ic_check_win32u

    ; --- R10 is inside ntdll.dll ---
    ; 3a. Check 256-byte hooked-stub bitset at 16-byte granularity.
    mov rax, r10
    sub rax, qword ptr [g_ic_ntdll_stub_min_va]
    cmp rax, SV_IC_BITMAP_WINDOW
    jae sv_ic_ntdll_unhooked

    shr rax, 4                          ; bit_idx = delta >> 4 (0..2047)
    mov edx, eax
    shr edx, 6                          ; qword_idx = bit_idx >> 6 (0..31)
    lea rcx, [g_ic_hooked_stub_bitmap]
    mov rcx, qword ptr [rcx + rdx*8]
    bt  rcx, rax
    jnc sv_ic_ntdll_unhooked

    ; Hooked-stub bit == 1: legitimate calls through our hooks return into [self_base, self_end).
    mov rcx, qword ptr [rsp + 20h]      ; caller_rip = [orig_rsp]
    cmp rcx, qword ptr [g_ic_self_base]
    jb  sv_ic_slow_hooked
    cmp rcx, qword ptr [g_ic_self_end]
    jb  sv_ic_exit_fast

sv_ic_slow_hooked:
    mov edx, SV_IC_REASON_HOOKED_STUB
    jmp sv_ic_enter_slow

sv_ic_ntdll_unhooked:
    ; Hooked-stub bit == 0: verify R10 >= g_ic_ntdll_base + 2 before reading [r10 - 2].
    mov rax, r10
    sub rax, qword ptr [g_ic_ntdll_base]
    cmp rax, 2
    jb  sv_ic_exit_fast

sv_ic_verify_syscall_gadget:
    ; Verify R10 is right at `syscall; ret` (0F 05 C3) or `int 2eh; ret` (CD 2E C3) BEFORE
    ; dereferencing [orig_rsp] so APC/callback/exception returns exit immediately.
    movzx eax, word ptr [r10 - 2]
    cmp ax, 050Fh
    je  short sv_ic_check_ret_byte
    cmp ax, 2ECDh
    jne sv_ic_exit_fast
sv_ic_check_ret_byte:
    cmp byte ptr [r10], 0C3h
    jne sv_ic_exit_fast

    ; Check caller_rip = [orig_rsp] against 16-entry L1 core OS DLL cache (terminated by
    ; immutable {0, 0} sentinel at slot 16). Re-verify slot.start == rdx after reading end
    ; so concurrent PublishRangeOrdered/ClearRangeOrdered updates can never cause a torn hit.
    mov rcx, qword ptr [rsp + 20h]
    lea rax, [g_ic_core_ranges]
sv_ic_core_loop:
    mov rdx, qword ptr [rax]
    test rdx, rdx
    jz  short sv_ic_core_miss
    cmp rcx, rdx
    jb  short sv_ic_core_next
    cmp rcx, qword ptr [rax + 8]
    jae short sv_ic_core_next
    cmp rdx, qword ptr [rax]
    je  sv_ic_exit_fast
sv_ic_core_next:
    add rax, 16
    jmp short sv_ic_core_loop

sv_ic_core_miss:
    mov edx, SV_IC_REASON_UNHOOKED_MISS
    jmp sv_ic_enter_slow

sv_ic_check_win32u:
    ; 4. Check if R10 is inside [g_ic_win32u_base, g_ic_win32u_end) (tear-proof check).
    ;    Route through the exact same `0F 05 C3` / `CD 2E C3` + L1 core-range cache validation
    ;    so unbacked shellcode cannot abuse win32u.dll syscall gadgets to bypass detection.
    mov rdx, qword ptr [g_ic_win32u_base]
    cmp r10, rdx
    jb  short sv_ic_slow_direct
    cmp r10, qword ptr [g_ic_win32u_end]
    jae short sv_ic_slow_direct
    cmp rdx, qword ptr [g_ic_win32u_base]
    jne short sv_ic_slow_direct
    mov rax, r10
    sub rax, rdx
    cmp rax, 2
    jb  short sv_ic_exit_fast
    jmp sv_ic_verify_syscall_gadget

sv_ic_slow_direct:
    ; 5. R10 is outside both ntdll and win32u -> slow path verifies 0F 05 / CD 2E.
    mov edx, SV_IC_REASON_DIRECT

sv_ic_enter_slow:
    call SvInstrumentationCallbackSlowPath
    nop                                 ; Win64 ABI: keep return RIP outside epilog sequence

sv_ic_exit_fast:
    pop rdx
    pop rcx
    pop rax
    popfq
    jmp r10
SvInstrumentationCallbackCore ENDP

END
