// Raw outer-direct entry: the loader is extracted as __TEXT,__text and entered
// at byte zero. Keep this file first on the ld64.lld command line.
.text
.globl _entry
.align 2
_entry:
    stp x29, x30, [sp, #-16]!
    bl _rlx_loader_main
    ldp x29, x30, [sp], #16
    mov x0, #0
    ret
.globl _rlx_loader_entry_alias
_rlx_loader_entry_alias:
    b _rlx_loader_main

// Fall-through guard target for L1 system imports (never expected to execute).
// This is a plain asm label, so taking its address does not apply function-pointer PAC.
.globl _rlx_external_trap
.align 2
_rlx_external_trap:
    mov w0, #0xe0
    mov x16, #1
    svc #0x80
1:  b 1b

// Call a canonical arm64e leaf that uses only plain `ret` (no PAC prologue).
// C integer-to-function casts compile to `blraaz`, which authenticates an
// unsigned canonical address and faults. These trampolines use plain `blr`.
.globl _rlx_call_leaf1
.align 2
_rlx_call_leaf1:
    str x30, [sp, #-16]!
    mov x9, x0
    mov x0, x1
    blr x9
    ldr x30, [sp], #16
    ret

.globl _rlx_call_leaf3
.align 2
_rlx_call_leaf3:
    str x30, [sp, #-16]!
    mov x9, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    blr x9
    ldr x30, [sp], #16
    ret

// Resolve a symbol in the host process via outer's cached, signed dlsym.
// Raw is now placed at outer+0x8000; outer's dlsym slot is outer+0xa8018.
// x0 = symbol name, returns host dlsym result (canonical address or NULL).
.globl _rlx_host_dlsym
.align 2
_rlx_host_dlsym:
    stp x29, x30, [sp, #-16]!
    adr x9, _entry
    sub x9, x9, #0x8000
    add x9, x9, #0xa8000
    ldr x16, [x9, #0x18]
    mov x1, x0
    mov x0, #-2
    blraaz x16
    ldp x29, x30, [sp], #16
    ret

// Same as above, but strip any PAC tags so the result can be re-signed for a
// specific chained-fixup slot (or used as a canonical data pointer).
.globl _rlx_host_dlsym_canon
.align 2
_rlx_host_dlsym_canon:
    stp x29, x30, [sp, #-16]!
    adr x9, _entry
    sub x9, x9, #0x8000
    add x9, x9, #0xa8000
    ldr x16, [x9, #0x18]
    mov x1, x0
    mov x0, #-2
    blraaz x16
    xpaci x0
    xpacd x0
    ldp x29, x30, [sp], #16
    ret

// Call a PAC-signed host function pointer returned by _rlx_host_dlsym with up
// to four integer/pointer args. x0=fn, x1..x4=args. Authenticated branch matches
// the IA-signed dlsym result (verified low bits 0x2130413fc, signed
// 0x877a2082130413fc for pthread_key_create on this device).
.globl _rlx_host_call4
.align 2
_rlx_host_call4:
    stp x29, x30, [sp, #-16]!
    mov x9, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    blraaz x9
    ldp x29, x30, [sp], #16
    ret

// Call signed host function with six arguments (x0..x5 after dispatch).
// C prototype: u64 fn(fn,a0,a1,a2,a3,a4,a5) -> fn x0, a0 x1 ... a5 x6.
.globl _rlx_host_call7
.align 2
_rlx_host_call7:
    stp x29, x30, [sp, #-16]!
    mov x9, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x5, x6
    blraaz x9
    ldp x29, x30, [sp], #16
    ret
