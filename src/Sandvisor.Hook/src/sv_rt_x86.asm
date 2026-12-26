; x86 (WoW64) zero-CRT security & 64-bit integer runtime stubs for Sandvisor.Hook.x86.dll.
; Assembled with ml.exe /safeseh (contains no SEH handlers).

.686p
.model flat

EXTERN ___security_cookie:DWORD
EXTERN ___guard_check_icall_fptr:DWORD
EXTERN _SvClrCompileMethodCoreClrSlotX86@32:PROC

.code

; void __fastcall __security_check_cookie(uintptr_t cookie)
PUBLIC @__security_check_cookie@4
@__security_check_cookie@4 PROC
    cmp ecx, dword ptr [___security_cookie]
    jne short sv_cookie_fail
    ret
sv_cookie_fail:
    mov ecx, 2                  ; FAST_FAIL_STACK_COOKIE_CHECK_FAILURE
    int 29h
@__security_check_cookie@4 ENDP

; int64_t __stdcall _allmul(int64_t a, int64_t b)
; Stack: [esp+4]=Alo, [esp+8]=Ahi, [esp+12]=Blo, [esp+16]=Bhi
PUBLIC __allmul
__allmul PROC
    mov eax, dword ptr [esp+8]  ; Ahi
    mov ecx, dword ptr [esp+16] ; Bhi
    or ecx, eax
    mov ecx, dword ptr [esp+12] ; Blo
    jnz short sv_mul_full
    mov eax, dword ptr [esp+4]  ; Alo
    mul ecx
    ret 16
sv_mul_full:
    push ebx
    mul ecx                     ; eax = Ahi * Blo
    mov ebx, eax
    mov eax, dword ptr [esp+8]  ; Alo
    mul dword ptr [esp+20]      ; eax = Alo * Bhi
    add ebx, eax
    mov eax, dword ptr [esp+8]  ; Alo
    mul ecx                     ; edx:eax = Alo * Blo
    add edx, ebx
    pop ebx
    ret 16
__allmul ENDP

; int64_t _allshl(edx:eax = val, cl = shift)
PUBLIC __allshl
__allshl PROC
    cmp cl, 64
    jae short sv_shl_zero
    cmp cl, 32
    jae short sv_shl_more32
    shld edx, eax, cl
    shl eax, cl
    ret
sv_shl_more32:
    mov edx, eax
    xor eax, eax
    and cl, 31
    shl edx, cl
    ret
sv_shl_zero:
    xor eax, eax
    xor edx, edx
    ret
__allshl ENDP

; int64_t _allshr(edx:eax = val, cl = shift)
PUBLIC __allshr
__allshr PROC
    cmp cl, 64
    jae short sv_shr_sign
    cmp cl, 32
    jae short sv_shr_more32
    shrd eax, edx, cl
    sar edx, cl
    ret
sv_shr_more32:
    mov eax, edx
    sar edx, 31
    and cl, 31
    sar eax, cl
    ret
sv_shr_sign:
    sar edx, 31
    mov eax, edx
    ret
__allshr ENDP

; uint64_t _aullshr(edx:eax = val, cl = shift)
PUBLIC __aullshr
__aullshr PROC
    cmp cl, 64
    jae short sv_ushr_zero
    cmp cl, 32
    jae short sv_ushr_more32
    shrd eax, edx, cl
    shr edx, cl
    ret
sv_ushr_more32:
    mov eax, edx
    xor edx, edx
    and cl, 31
    shr eax, cl
    ret
sv_ushr_zero:
    xor eax, eax
    xor edx, edx
    ret
__aullshr ENDP

; uint64_t __stdcall _aulldiv(uint64_t dividend, uint64_t divisor)
; Stack: [esp+4]=Nlo, [esp+8]=Nhi, [esp+12]=Dlo, [esp+16]=Dhi (ret 16)
; Provided so Debug builds (non-LTCG) resolve Zydis formatter helper cleanly;
; dead-stripped by /OPT:REF in Release builds.
PUBLIC __aulldiv
__aulldiv PROC
    push ebx
    push esi
    push edi
    ; After 3 pushes (+12): Nlo=[esp+16], Nhi=[esp+20], Dlo=[esp+24], Dhi=[esp+28]
    mov eax, dword ptr [esp+28] ; Dhi
    test eax, eax
    jnz short sv_udiv_full
    mov ecx, dword ptr [esp+24] ; Dlo
    mov eax, dword ptr [esp+20] ; Nhi
    xor edx, edx
    div ecx                     ; eax = q_hi, edx = rem
    mov ebx, eax
    mov eax, dword ptr [esp+16] ; Nlo
    div ecx                     ; eax = q_lo
    mov edx, ebx
    pop edi
    pop esi
    pop ebx
    ret 16
sv_udiv_full:
    ; Standard 64-bit binary restoring division when Dhi != 0 (divisor >= 2^32).
    xor edi, edi                ; quotient lo (hi is always 0 when Dhi != 0)
    xor esi, esi                ; remainder hi
    xor ebx, ebx                ; remainder lo
    mov ecx, 64
sv_udiv_loop:
    ; Shift (Nhi:Nlo) left by 1 into (esi:ebx)
    shl dword ptr [esp+16], 1
    rcl dword ptr [esp+20], 1
    rcl ebx, 1
    rcl esi, 1
    ; Compare remainder (esi:ebx) >= divisor (Dhi:Dlo)
    cmp esi, dword ptr [esp+28]
    jb short sv_udiv_next
    ja short sv_udiv_sub
    cmp ebx, dword ptr [esp+24]
    jb short sv_udiv_next
sv_udiv_sub:
    sub ebx, dword ptr [esp+24]
    sbb esi, dword ptr [esp+28]
    stc
    jmp short sv_udiv_shift_q
sv_udiv_next:
    clc
sv_udiv_shift_q:
    rcl edi, 1
    dec ecx
    jnz short sv_udiv_loop
    mov eax, edi
    xor edx, edx
    pop edi
    pop esi
    pop ebx
    ret 16
__aulldiv ENDP

; x86 CoreCLR ICorJitCompiler::compileMethod 4-slot __thiscall detour bridges.
; Each slot pushes its slot_idx (0..3) and delegates to SvClrCompileMethodCoreClrSlotX86.
; Entry:
;   ECX      = this_ptr
;   [esp+00] = caller return address (ret_addr)
;   [esp+04] = comp_hnd
;   [esp+08] = method_info
;   [esp+12] = flags
;   [esp+16] = entry_address
;   [esp+20] = native_size_of_code
; Preserves EBX, ESI, EDI, EBP; cleans 20 bytes (ret 14h).
ALIGN 16
PUBLIC _SvClrCompileMethodThiscallSlot0X86
_SvClrCompileMethodThiscallSlot0X86 PROC
    push ebp
    mov ebp, esp
    push dword ptr [ebp+4]      ; arg8: ret_addr
    push dword ptr [ebp+24]     ; arg7: native_size_of_code
    push dword ptr [ebp+20]     ; arg6: entry_address
    push dword ptr [ebp+16]     ; arg5: flags
    push dword ptr [ebp+12]     ; arg4: method_info
    push dword ptr [ebp+8]      ; arg3: comp_hnd
    push ecx                    ; arg2: this_ptr
    push 0                      ; arg1: slot_idx
    call _SvClrCompileMethodCoreClrSlotX86@32
    pop ebp
    ret 14h
_SvClrCompileMethodThiscallSlot0X86 ENDP

ALIGN 16
PUBLIC _SvClrCompileMethodThiscallSlot1X86
_SvClrCompileMethodThiscallSlot1X86 PROC
    push ebp
    mov ebp, esp
    push dword ptr [ebp+4]
    push dword ptr [ebp+24]
    push dword ptr [ebp+20]
    push dword ptr [ebp+16]
    push dword ptr [ebp+12]
    push dword ptr [ebp+8]
    push ecx
    push 1
    call _SvClrCompileMethodCoreClrSlotX86@32
    pop ebp
    ret 14h
_SvClrCompileMethodThiscallSlot1X86 ENDP

ALIGN 16
PUBLIC _SvClrCompileMethodThiscallSlot2X86
_SvClrCompileMethodThiscallSlot2X86 PROC
    push ebp
    mov ebp, esp
    push dword ptr [ebp+4]
    push dword ptr [ebp+24]
    push dword ptr [ebp+20]
    push dword ptr [ebp+16]
    push dword ptr [ebp+12]
    push dword ptr [ebp+8]
    push ecx
    push 2
    call _SvClrCompileMethodCoreClrSlotX86@32
    pop ebp
    ret 14h
_SvClrCompileMethodThiscallSlot2X86 ENDP

ALIGN 16
PUBLIC _SvClrCompileMethodThiscallSlot3X86
_SvClrCompileMethodThiscallSlot3X86 PROC
    push ebp
    mov ebp, esp
    push dword ptr [ebp+4]
    push dword ptr [ebp+24]
    push dword ptr [ebp+20]
    push dword ptr [ebp+16]
    push dword ptr [ebp+12]
    push dword ptr [ebp+8]
    push ecx
    push 3
    call _SvClrCompileMethodCoreClrSlotX86@32
    pop ebp
    ret 14h
_SvClrCompileMethodThiscallSlot3X86 ENDP

; int __stdcall SvCallThiscall5X86(void* fn, void* this_ptr, void* comp_hnd,
;                                  void* method_info, unsigned int flags,
;                                  uint8_t** entry_address, uint32_t* native_size_of_code)
; CFG-safe indirect __thiscall invocation of original CoreCLR compileMethod trampoline.
; Preserves EBX, ESI, EDI, EBP; cleans 28 bytes (ret 1Ch).
ALIGN 16
PUBLIC _SvCallThiscall5X86@28
_SvCallThiscall5X86@28 PROC
    push ebp
    mov ebp, esp
    mov ecx, dword ptr [ebp+8]  ; fn target for CFG validation
    call dword ptr [___guard_check_icall_fptr]
    push dword ptr [ebp+32]     ; native_size_of_code
    push dword ptr [ebp+28]     ; entry_address
    push dword ptr [ebp+24]     ; flags
    push dword ptr [ebp+20]     ; method_info
    push dword ptr [ebp+16]     ; comp_hnd
    mov eax, dword ptr [ebp+8]  ; fn
    mov ecx, dword ptr [ebp+12] ; this_ptr
    call eax
    pop ebp
    ret 1Ch
_SvCallThiscall5X86@28 ENDP

END
