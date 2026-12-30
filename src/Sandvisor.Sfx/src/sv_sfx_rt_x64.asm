; x64 zero-CRT /GS security cookie check and CFG dispatch NOP stubs for Sandvisor.Sfx.

EXTERN __security_cookie:QWORD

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
    jne short sv_sfx_cookie_fail
    rol rcx, 16
    test cx, 0FFFFh
    jne short sv_sfx_cookie_restore_fail
    ret
sv_sfx_cookie_restore_fail:
    ror rcx, 16
sv_sfx_cookie_fail:
    mov ecx, 2                  ; FAST_FAIL_STACK_COOKIE_CHECK_FAILURE
    int 29h
__security_check_cookie ENDP

END
