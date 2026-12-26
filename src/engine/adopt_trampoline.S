// Candidate B: replacement entry for the unreferenced old fork-based
// _kernel_exploit_adopt_root_credential_self body in official RelaxinEngine.
//
// Runtime address: eng_base + 0x7b7d8.  The loader writes the two qwords at
// +0x28 and +0x30 into the downloaded image before map_and_relocate copies it:
//   [0x7b800] = struct rlx_monitor *context   (unsigned data pointer)
//   [0x7b808] = signed rlx_host_adopt_for_engine pointer (IA key, div 0)
//
// The offline diagnostic image keeps both slots zero. It must never execute
// without the runtime literal injection.
    .text
    .globl _rlx_adopt_trampoline
    .p2align 3
_rlx_adopt_trampoline:
    pacibsp
    stp     x29, x30, [sp, #-0x10]!
    mov     x29, sp
    // PC is 0x7b7e4, page is already 0x7b000, so ADRP delta is zero.
    .long   0x90000010              // adrp x16, #0x7b000
    ldr     x0, [x16, #0x800]       // x0 = context at 0x7b800
    ldr     x16, [x16, #0x808]      // x16 = signed helper at 0x7b808
    blraaz  x16                     // authenticated call, IA key, div 0
    ldp     x29, x30, [sp], #0x10
    retab
    nop
    .quad   0                       // 0x7b800: context, runtime-filled
    .quad   0                       // 0x7b808: signed helper, runtime-filled
