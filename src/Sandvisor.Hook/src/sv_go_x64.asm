; x64 Go Register-ABI (ABIInternal) scratch-stack-pivot hook stubs for Sandvisor.Hook.x64.dll.
;
; Security & runtime invariants:
; - Pure .text (W^X RX), 16-byte aligned entries, /CETCOMPAT /GUARD:CF /GUARD:EHCONT safe.
; - Zero 0xCC breakpoints, zero permanent RWX, zero heap allocations.
; - Balanced Intel CET Shadow Stack:
;     1) `call SvGoDispatchCore`    (+1 SSP) ... `ret` (-1 SSP)
;     2) `call SvGoAltStackInvoke`  (+1 SSP) ... `ret` (-1 SSP)
;     3) `call SvOnGoHookEnter`     (+1 SSP) ... `ret` (-1 SSP)
;     4) `jmp qword ptr [g_go_orig_slots + N*8]` (0 SSP delta, zero register clobber)
; - Touches only 56 bytes on Go's goroutine stack before pivoting RSP to an acquired
;   8 KiB static .bss scratch stack (g_go_alt_stacks[16][8192]).
; - Temporarily updates NT_TIB.StackBase (gs:[08h]) and NT_TIB.StackLimit (gs:[10h]) to
;   [alt_bottom, alt_top] and calls alt-stack-resident SvGoAltStackInvoke (which carries
;   PROC FRAME:SvGoDispatchUnwindHandler with .setframe rbp, 0 inside [alt_bottom, alt_top])
;   so Windows x64 RtlDispatchException / RtlUnwindEx passes stack-bounds validation both for
;   inner SEH frames (SvSafeCopyBytes) and for unwinding out of SvOnGoHookEnter to restore
;   NT_TIB.StackBase/StackLimit and release g_go_alt_stack_mask atomically.
; - Preserves ALL 15 Go GPRs (including R14 = g), RFLAGS, XMM0..XMM5, XMM14, and XMM15
;   (Go's zero register) bit-for-bit; Fail-Opens directly to original trampoline if all
;   16 scratch stacks are simultaneously busy.

EXTERN g_go_orig_slots:QWORD
EXTERN g_go_alt_stacks:BYTE
EXTERN g_go_alt_stack_mask:DWORD
EXTERN SvOnGoHookEnter:PROC
EXTERN SvGoDispatchUnwindHandler:PROC

SV_GO_ALT_STACK_COUNT        EQU 16
SV_GO_ALT_STACK_SHIFT        EQU 13     ; 1 << 13 == 8192 bytes per scratch stack
SV_GO_ALT_STACK_BYTES        EQU 8192
SV_GO_ALT_FRAME_BYTES        EQU 140h   ; 320 bytes (16-byte aligned)
SV_GO_ALT_INVOKE_LOCAL_BYTES EQU 40h    ; 32B shadow space + 32B SvGoDispatchUnwindFrame
SV_GO_SLOT_NONE              EQU -1     ; 0FFFFFFFFFFFFFFFFh (no alt stack held)

; Goroutine-stack frame layout in SvGoDispatchCore relative to RBP (.setframe rbp, 0):
;   [rbp + 00h] : orig_rbp
;   [rbp + 08h] : orig_r8
;   [rbp + 10h] : orig_rdx
;   [rbp + 18h] : orig_rcx
;   [rbp + 20h] : orig_rflags
;   [rbp + 28h] : return address into SvGoStub<N>
;   [rbp + 30h] : orig_rax
;   rbp + 38h   : orig_rsp (points to Go caller return address)

; Alt-stack frame layout in SvGoAltStackInvoke relative to RBP (establisher_frame, .setframe rbp, 0):
; Strictly inside [alt_bottom, alt_top] (matching NT_TIB.StackLimit..StackBase):
;   [rbp + 00h..1Fh] : Win64 32-byte home/shadow space for call SvOnGoHookEnter
;   [rbp + 20h..3Fh] : SvGoDispatchUnwindFrame (32 bytes, verified by _Static_assert in C):
;                        [rbp + 20h] : saved_stack_base  (original gs:[08h])
;                        [rbp + 28h] : saved_stack_limit (original gs:[10h])
;                        [rbp + 30h] : alt_slot_idx      (0..15 while acquired; -1 otherwise)
;                        [rbp + 38h] : tib_swapped       (1 while NT_TIB holds alt-stack bounds)
;   [rbp + 40h]      : saved SvGoDispatchCore RBP (goroutine frame pointer)
;   [rbp + 48h]      : return address into SvGoDispatchCore

OFF_UNWIND_TIB_BASE          EQU 20h
OFF_UNWIND_TIB_LIMIT         EQU 28h
OFF_UNWIND_ALT_SLOT_IDX      EQU 30h
OFF_UNWIND_TIB_SWAPPED       EQU 38h

; Alt-stack save area layout relative to frame_base (alt_top - 140h, 16-byte aligned):
;   +000h..+01Fh : Saved NT_TIB bounds and slot index for normal return path
;   +020h..+09Fh : saved XMM0..XMM5, XMM14, XMM15 (8 x 16 bytes)
;   +0A0h..+12Fh : SvGoRegSnapshot (144 bytes == 090h, verified by _Static_assert in C)
;   +130h..+13Fh : 16-byte top alignment guard

OFF_ALT_TIB_BASE             EQU 000h
OFF_ALT_TIB_LIMIT            EQU 008h
OFF_ALT_SLOT_IDX             EQU 010h
OFF_ALT_RESERVED             EQU 018h

OFF_XMM0                     EQU 020h
OFF_XMM1                     EQU 030h
OFF_XMM2                     EQU 040h
OFF_XMM3                     EQU 050h
OFF_XMM4                     EQU 060h
OFF_XMM5                     EQU 070h
OFF_XMM14                    EQU 080h
OFF_XMM15                    EQU 090h

OFF_SNAP_BASE                EQU 0A0h
OFF_SNAP_RAX                 EQU 0A0h
OFF_SNAP_RBX                 EQU 0A8h
OFF_SNAP_RCX                 EQU 0B0h
OFF_SNAP_RDX                 EQU 0B8h
OFF_SNAP_RDI                 EQU 0C0h
OFF_SNAP_RSI                 EQU 0C8h
OFF_SNAP_R8                  EQU 0D0h
OFF_SNAP_R9                  EQU 0D8h
OFF_SNAP_R10                 EQU 0E0h
OFF_SNAP_R11                 EQU 0E8h
OFF_SNAP_R12                 EQU 0F0h
OFF_SNAP_R13                 EQU 0F8h
OFF_SNAP_R14                 EQU 100h
OFF_SNAP_R15                 EQU 108h
OFF_SNAP_RBP                 EQU 110h
OFF_SNAP_ORIG_RSP            EQU 118h
OFF_SNAP_RFLAGS              EQU 120h
OFF_SNAP_RESERVED            EQU 128h

.code

; Alt-stack-resident trampoline owning SvGoDispatchUnwindHandler.
; Entered with RSP already pivoted onto [alt_bottom, alt_top] and NT_TIB updated so
; EstablisherFrame (RBP) is strictly within [NT_TIB.StackLimit, NT_TIB.StackBase].
; Arguments (internal register convention from SvGoDispatchCore):
;   ecx = slot_id (0..5)
;   rdx = &SvGoRegSnapshot
;   r8  = saved_stack_base  (original gs:[08h])
;   r9  = saved_stack_limit (original gs:[10h])
;   r10 = alt_slot_idx      (0..15)
ALIGN 16
SvGoAltStackInvoke PROC FRAME:SvGoDispatchUnwindHandler
    push rbp
    .pushreg rbp
    sub rsp, SV_GO_ALT_INVOKE_LOCAL_BYTES
    .allocstack SV_GO_ALT_INVOKE_LOCAL_BYTES
    mov rbp, rsp
    .setframe rbp, 0
    .endprolog

    ; Populate alt-stack-resident SvGoDispatchUnwindFrame at [rbp + 20h..3Fh].
    mov qword ptr [rbp + OFF_UNWIND_TIB_BASE], r8
    mov qword ptr [rbp + OFF_UNWIND_TIB_LIMIT], r9
    mov qword ptr [rbp + OFF_UNWIND_ALT_SLOT_IDX], r10
    mov qword ptr [rbp + OFF_UNWIND_TIB_SWAPPED], 1

    ; Invoke C17 observer: SvOnGoHookEnter(uint32_t slot_id [ecx], const SvGoRegSnapshot* [rdx])
    cld
    call SvOnGoHookEnter

    ; Mark unwind frame inactive before returning to SvGoDispatchCore's normal epilog.
    xor eax, eax
    mov qword ptr [rbp + OFF_UNWIND_TIB_SWAPPED], rax
    mov qword ptr [rbp + OFF_UNWIND_ALT_SLOT_IDX], SV_GO_SLOT_NONE

    add rsp, SV_GO_ALT_INVOKE_LOCAL_BYTES
    pop rbp
    ret
SvGoAltStackInvoke ENDP

; Shared dispatcher entered via `call SvGoDispatchCore` from SvGoStub<N>.
; Entry state on goroutine stack:
;   eax        = slot_id (0..5, zero-extended)
;   [rsp+00h]  = return address into SvGoStub<N>
;   [rsp+08h]  = original Go RAX
;   [rsp+10h]  = Go caller return address (orig_rsp == rsp + 10h)
;   All other registers & RFLAGS still hold original Go ABIInternal values.
ALIGN 16
SvGoDispatchCore PROC FRAME
    pushfq
    .allocstack 8
    push rcx
    .pushreg rcx
    push rdx
    .pushreg rdx
    push r8
    .pushreg r8
    push rbp
    .pushreg rbp
    mov rbp, rsp
    .setframe rbp, 0
    .endprolog

    ; Wait-free bounded acquisition (<= 16 iterations) of a free scratch stack bit 0..15.
    xor ecx, ecx
    lea r8, [g_go_alt_stack_mask]
sv_go_acquire_loop:
    bt dword ptr [r8], ecx
    jc short sv_go_acquire_next
    lock bts dword ptr [r8], ecx
    jnc short sv_go_acquired
sv_go_acquire_next:
    inc ecx
    cmp ecx, SV_GO_ALT_STACK_COUNT
    jb short sv_go_acquire_loop

    ; All 16 scratch stacks busy -> Fail-Open immediately without touching Go state.
    pop rbp
    pop r8
    pop rdx
    pop rcx
    popfq
    ret

sv_go_acquired:
    ; Compute alt_bottom (rdx) and frame_base = alt_top - SV_GO_ALT_FRAME_BYTES (r8).
    mov edx, ecx
    shl rdx, SV_GO_ALT_STACK_SHIFT
    lea r8, [g_go_alt_stacks]
    add rdx, r8                         ; rdx = alt_bottom (16-byte aligned)
    lea r8, [rdx + SV_GO_ALT_STACK_BYTES - SV_GO_ALT_FRAME_BYTES]

    ; Save all un-pushed live Go GPRs into SvGoRegSnapshot.
    mov qword ptr [r8 + OFF_SNAP_RBX], rbx
    mov qword ptr [r8 + OFF_SNAP_RDI], rdi
    mov qword ptr [r8 + OFF_SNAP_RSI], rsi
    mov qword ptr [r8 + OFF_SNAP_R9],  r9
    mov qword ptr [r8 + OFF_SNAP_R10], r10
    mov qword ptr [r8 + OFF_SNAP_R11], r11
    mov qword ptr [r8 + OFF_SNAP_R12], r12
    mov qword ptr [r8 + OFF_SNAP_R13], r13
    mov qword ptr [r8 + OFF_SNAP_R14], r14
    mov qword ptr [r8 + OFF_SNAP_R15], r15

    ; Save Win64-volatile XMM0..XMM5 plus XMM14 and Go's XMM15 zero register.
    movups xmmword ptr [r8 + OFF_XMM0],  xmm0
    movups xmmword ptr [r8 + OFF_XMM1],  xmm1
    movups xmmword ptr [r8 + OFF_XMM2],  xmm2
    movups xmmword ptr [r8 + OFF_XMM3],  xmm3
    movups xmmword ptr [r8 + OFF_XMM4],  xmm4
    movups xmmword ptr [r8 + OFF_XMM5],  xmm5
    movups xmmword ptr [r8 + OFF_XMM14], xmm14
    movups xmmword ptr [r8 + OFF_XMM15], xmm15

    ; Mirror goroutine-stack saved values into SvGoRegSnapshot (r9 is already saved).
    mov r9, qword ptr [rbp + 30h]       ; orig_rax
    mov qword ptr [r8 + OFF_SNAP_RAX], r9
    mov r9, qword ptr [rbp + 18h]       ; orig_rcx
    mov qword ptr [r8 + OFF_SNAP_RCX], r9
    mov r9, qword ptr [rbp + 10h]       ; orig_rdx
    mov qword ptr [r8 + OFF_SNAP_RDX], r9
    mov r9, qword ptr [rbp + 08h]       ; orig_r8
    mov qword ptr [r8 + OFF_SNAP_R8], r9
    mov r9, qword ptr [rbp + 00h]       ; orig_rbp
    mov qword ptr [r8 + OFF_SNAP_RBP], r9
    lea r9, [rbp + 38h]                 ; orig_rsp
    mov qword ptr [r8 + OFF_SNAP_ORIG_RSP], r9
    mov r9, qword ptr [rbp + 20h]       ; orig_rflags
    mov qword ptr [r8 + OFF_SNAP_RFLAGS], r9
    xor r9d, r9d
    mov qword ptr [r8 + OFF_SNAP_RESERVED], r9

    ; Save original NT_TIB bounds and slot index in the alt-stack save area, then swap
    ; gs:[08h]/[10h] to [alt_bottom, alt_top] before pivoting RSP and calling SvGoAltStackInvoke.
    mov r10, rcx                        ; r10 = alt_slot_idx (0..15)
    mov qword ptr [r8 + OFF_ALT_SLOT_IDX], r10
    mov qword ptr [r8 + OFF_ALT_RESERVED], r9

    mov r9, qword ptr gs:[08h]          ; r9  = saved_stack_base
    mov qword ptr [r8 + OFF_ALT_TIB_BASE], r9
    mov r11, qword ptr gs:[10h]         ; r11 = saved_stack_limit
    mov qword ptr [r8 + OFF_ALT_TIB_LIMIT], r11

    lea rcx, [rdx + SV_GO_ALT_STACK_BYTES]
    mov qword ptr gs:[08h], rcx         ; NT_TIB.StackBase  = alt_top
    mov qword ptr gs:[10h], rdx         ; NT_TIB.StackLimit = alt_bottom

    ; Pivot RSP to 16-byte-aligned alt-stack save area; RBP stays anchored on goroutine stack.
    mov rsp, r8

    ; Call alt-stack-resident helper so EstablisherFrame lies strictly in [alt_bottom, alt_top].
    mov ecx, eax                        ; slot_id (0..5)
    lea rdx, [rsp + OFF_SNAP_BASE]      ; const SvGoRegSnapshot*
    mov r8, r9                          ; saved_stack_base
    mov r9, r11                         ; saved_stack_limit
    call SvGoAltStackInvoke

    ; Restore XMM0..XMM5, XMM14, XMM15 (including Go's zero register XMM15).
    movups xmm0,  xmmword ptr [rsp + OFF_XMM0]
    movups xmm1,  xmmword ptr [rsp + OFF_XMM1]
    movups xmm2,  xmmword ptr [rsp + OFF_XMM2]
    movups xmm3,  xmmword ptr [rsp + OFF_XMM3]
    movups xmm4,  xmmword ptr [rsp + OFF_XMM4]
    movups xmm5,  xmmword ptr [rsp + OFF_XMM5]
    movups xmm14, xmmword ptr [rsp + OFF_XMM14]
    movups xmm15, xmmword ptr [rsp + OFF_XMM15]

    ; Restore all GPRs not backed on the goroutine stack (including R14 = Go g).
    mov rbx, qword ptr [rsp + OFF_SNAP_RBX]
    mov rdi, qword ptr [rsp + OFF_SNAP_RDI]
    mov rsi, qword ptr [rsp + OFF_SNAP_RSI]
    mov r9,  qword ptr [rsp + OFF_SNAP_R9]
    mov r10, qword ptr [rsp + OFF_SNAP_R10]
    mov r11, qword ptr [rsp + OFF_SNAP_R11]
    mov r12, qword ptr [rsp + OFF_SNAP_R12]
    mov r13, qword ptr [rsp + OFF_SNAP_R13]
    mov r14, qword ptr [rsp + OFF_SNAP_R14]
    mov r15, qword ptr [rsp + OFF_SNAP_R15]

    ; Load saved NT_TIB bounds and slot index before pivoting off the alt stack.
    mov rax, qword ptr [rsp + OFF_ALT_TIB_BASE]
    mov r8,  qword ptr [rsp + OFF_ALT_TIB_LIMIT]
    mov rcx, qword ptr [rsp + OFF_ALT_SLOT_IDX]

    ; Pivot RSP back to goroutine frame and restore original NT_TIB bounds before releasing slot.
    mov rsp, rbp
    mov qword ptr gs:[08h], rax
    mov qword ptr gs:[10h], r8

    ; Release scratch stack slot bit `ecx` (no further alt-stack accesses after this).
    lea r8, [g_go_alt_stack_mask]
    lock btr dword ptr [r8], ecx

    ; Restore final goroutine-saved regs (including orig_rbp) and RFLAGS, then return to SvGoStub<N>.
    pop rbp
    pop r8
    pop rdx
    pop rcx
    popfq
    ret
SvGoDispatchCore ENDP

; Per-slot 16-byte-aligned CFG-valid entry stubs (Slots 0..5).
SV_GO_STUB MACRO slot_idx
ALIGN 16
PUBLIC SvGoStub&slot_idx&
SvGoStub&slot_idx& PROC FRAME
    push rax
    .pushreg rax
    .endprolog
    mov eax, slot_idx
    call SvGoDispatchCore
    pop rax
    jmp qword ptr [g_go_orig_slots + (slot_idx * 8)]
SvGoStub&slot_idx& ENDP
ENDM

SV_GO_STUB 0
SV_GO_STUB 1
SV_GO_STUB 2
SV_GO_STUB 3
SV_GO_STUB 4
SV_GO_STUB 5

END
