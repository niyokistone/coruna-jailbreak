// net_asm.S - self-contained AArch64/Arm64e HTTP/1.0 GET for the Relaxin raw loader.
//
// Exported C ABI:
//   long rlx_asm_http_get(const char *path, void *out, unsigned long expected)
//   x0=path, x1=out, x2=expected. Success returns expected (actual body bytes).
//   Failure returns a negative XNU errno. Raw svc failures return -errno
//   directly; validation/protocol errors use the actual errno values listed
//   below. Callee-saved x19-x28, x29, x30 and SP are preserved; normal arm64e
//   `bl` entry and `retab` return are paired with `pacibsp`.
//
// No imports, GOT entries, libc calls, absolute addresses or external data.
// Every kernel operation is an inline XNU arm64 `svc #0x80`:
//   recvfrom=29, close=6, fcntl=92, socket=97, connect=98,
//   setsockopt=105, getsockopt=118, sendto=133, poll=230.
//
// Wire request (CRLF):
//   GET <path> HTTP/1.0
//   Host: example.com
//   Connection: close
//   <blank line>
// Destination is IPv4 203.0.113.10 port 80. Socket uses SO_NOSIGPIPE, then
// O_NONBLOCK for connect; EINPROGRESS is followed by poll(POLLOUT,2000ms),
// getsockopt(SO_ERROR)==0, and restoration of the original blocking flags
// before send/recv. recv first accumulates HTTP response headers in an 8192-B
// stack buffer (also handling headers split across TCP segments), requires
// "HTTP/... 200", finds CRLFCRLF, copies any body bytes already in the header
// buffer, then recvfrom directly into `out` until exactly `expected` bytes.
//
// Negative returns:
//   any raw syscall error: -errno (including socket/connect/fcntl/poll/
//                           getsockopt/setsockopt/sendto/recvfrom failures,
//                           e.g. -49 EADDRNOTAVAIL, -36 EINPROGRESS not fatal)
//   -22  EINVAL         null path/out or expected==0
//   -63  ENAMETOOLONG   path longer than 447 bytes (request buffer is 512 B)
//   -60  ETIMEDOUT      poll returned 0 before connect became writable
//   -61 etc             negative SO_ERROR when getsockopt reports it
//   -32  EPIPE          sendto returned 0
//   -54  ECONNRESET     peer closed before HTTP status/headers/body complete
//   -100 EPROTO         response did not start with HTTP/x.x 200
//   -40  EMSGSIZE       HTTP headers exceeded 8192-byte receive staging buffer
//   -27  EFBIG          first receive contained more body bytes than expected
//   -5   EIO            unexpected negative non-syscall return

    .section __TEXT,__text,regular,pure_instructions
    .p2align 4
    .globl _rlx_asm_http_get
_rlx_asm_http_get:
    pacibsp
    stp x29, x30, [sp, #-0x60]!
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    stp x23, x24, [sp, #0x30]
    stp x25, x26, [sp, #0x40]
    stp x27, x28, [sp, #0x50]
    sub sp, sp, #0x3000

    // Save ABI arguments in callee-saved registers.
    mov x19, x0                       // path
    mov x20, x1                       // out
    mov x21, x2                       // expected

    cbz x19, .Lerr_einval_plain
    cbz x20, .Lerr_einval_plain
    cbz x21, .Lerr_einval_plain

    // ---------------------------------------------------------------------
    // Bound path length: max 447 chars. Fixed request text is 57 bytes, so
    // worst-case request is 504 bytes in the 512-byte stack request buffer.
    mov x2, #0
.Lpath_len_loop:
    ldrb w3, [x19, x2]
    cbz w3, .Lpath_len_ok
    add x2, x2, #1
    cmp x2, #448
    b.lo .Lpath_len_loop
    b .Lerr_enametoolong_plain
.Lpath_len_ok:

    // Build request at sp+0: "GET " + path + suffix.
    mov x23, sp
    mov x0, x23
    adr x1, .Lget_prefix
    bl .Lcopy_z
    mov x23, x0
    mov x0, x23
    mov x1, x19
    bl .Lcopy_z
    mov x23, x0
    mov x0, x23
    adr x1, .Lget_suffix
    bl .Lcopy_z
    mov x23, x0
    mov x2, sp
    sub x23, x23, x2                  // x23 = request length

    // ---------------------------------------------------------------------
    // socket(AF_INET=2, SOCK_STREAM=1, 0)
    mov x0, #2
    mov x1, #1
    mov x2, #0
    mov x16, #97
    svc #0x80
    b.cs .Lsyserr_nofd
    mov x22, x0                       // x22 = socket fd

    // setsockopt(fd, SOL_SOCKET=0xffff, SO_NOSIGPIPE=0x1022, &one, 4)
    mov w3, #1
    str w3, [sp, #0x210]
    mov x0, x22
    mov x1, #0xffff
    mov x2, #0x1022
    add x3, sp, #0x210
    mov x4, #4
    mov x5, #0
    mov x16, #105
    svc #0x80
    b.cs .Lsyserr_close

    // fcntl(fd, F_GETFL=3, 0), save original flags in x28.
    mov x0, x22
    mov x1, #3
    mov x2, #0
    mov x16, #92
    svc #0x80
    b.cs .Lsyserr_close
    mov x28, x0

    // fcntl(fd, F_SETFL=4, oldfl | O_NONBLOCK=4).
    orr w2, w0, #4
    mov x0, x22
    mov x1, #4
    mov x16, #92
    svc #0x80
    b.cs .Lsyserr_close

    // sockaddr_in at sp+0x220. Packed little-endian bytes:
    // 10 02 00 50 cb 00 71 0a 00 00 00 00 00 00 00 00
    // sin_len=16, AF_INET=2, sin_port=0x0050 (80), addr=203.0.113.10.
    movz x8, #0x0210
    movk x8, #0x5000, lsl #16
    movk x8, #0x00cb, lsl #32
    movk x8, #0x0a71, lsl #48
    add x3, sp, #0x220
    stp x8, xzr, [x3]

    // connect(fd, &sa, 16). Carry clear = immediate success (go poll, which
    // is immediately ready). Carry set errno 36(EINPROGRESS) also goes poll.
    // Any other connect errno is returned as -errno after close.
    mov x0, x22
    add x1, sp, #0x220
    mov x2, #16
    mov x16, #98
    svc #0x80
    b.cc .Lconnect_ok
    cmp x0, #36                       // Darwin EINPROGRESS
    b.ne .Lsyserr_close
.Lconnect_ok:

    // pollfd at sp+0x200: fd, events=POLLOUT(4), revents=0.
    // A word store at +4 sets events=4 low half and revents=0 high half.
    str w22, [sp, #0x200]
    mov w3, #4
    str w3, [sp, #0x204]

    // poll(&pfd, 1, 2000ms).
    add x0, sp, #0x200
    mov x1, #1
    mov x2, #2000
    mov x16, #230
    svc #0x80
    b.cs .Lsyserr_close
    cbz x0, .Lerr_etimedout_close
    tbnz x0, #63, .Lerr_eio_close

    // getsockopt(fd, SOL_SOCKET, SO_ERROR=0x1007, &err, &len).
    mov w3, #-1
    str w3, [sp, #0x208]
    mov w3, #4
    str w3, [sp, #0x20c]
    mov x0, x22
    mov x1, #0xffff
    mov x2, #0x1007
    add x3, sp, #0x208
    add x4, sp, #0x20c
    mov x5, #0
    mov x16, #118
    svc #0x80
    b.cs .Lsyserr_close
    ldr w3, [sp, #0x208]
    cbnz w3, .Lsoerr_close

    // Restore original flags (blocking) before request/response I/O.
    mov x0, x22
    mov x1, #4
    mov x2, x28
    mov x16, #92
    svc #0x80
    b.cs .Lsyserr_close

    // ---------------------------------------------------------------------
    // sendto(fd, req, reqlen, 0, NULL, 0) until all request bytes are sent.
    mov x24, sp                       // current request pointer
    mov x25, x23                      // remaining request bytes
.Lsend_loop:
    cbz x25, .Lsend_done
    mov x0, x22
    mov x1, x24
    mov x2, x25
    mov x3, #0
    mov x4, #0
    mov x5, #0
    mov x16, #133
    svc #0x80
    b.cs .Lsyserr_close
    cbz x0, .Lerr_epipe_close
    tbnz x0, #63, .Lerr_eio_close
    cmp x0, x25
    b.hi .Lerr_eio_close
    add x24, x24, x0
    sub x25, x25, x0
    b .Lsend_loop
.Lsend_done:

    // ---------------------------------------------------------------------
    // Accumulate response headers in RX buffer at sp+0x400, capacity 8192.
    // x23 = total bytes in RX, x26 = RX base.
    mov x23, #0
    add x26, sp, #0x400
.Lrecv_hdr_more:
    mov x25, #0x2000
    sub x25, x25, x23                 // space left in RX
    cbz x25, .Lerr_emsgsize_close
    mov x0, x22
    add x1, x26, x23
    mov x2, x25
    mov x3, #0
    mov x4, #0
    mov x5, #0
    mov x16, #29                      // recvfrom
    svc #0x80
    b.cs .Lsyserr_close
    cbz x0, .Lerr_econnreset_close
    tbnz x0, #63, .Lerr_eio_close
    add x23, x23, x0

    // Need at least 12 bytes before checking the status line.
    cmp x23, #12
    b.lo .Lrecv_hdr_more

    // Require "HTTP/x.x 200" at offsets 0..11 (same strict 200 test as C).
    ldrb w3, [x26, #0]
    cmp w3, #0x48                     // 'H'
    b.ne .Lerr_eproto_close
    ldrb w3, [x26, #1]
    cmp w3, #0x54                     // 'T'
    b.ne .Lerr_eproto_close
    ldrb w3, [x26, #2]
    cmp w3, #0x54
    b.ne .Lerr_eproto_close
    ldrb w3, [x26, #3]
    cmp w3, #0x50                     // 'P'
    b.ne .Lerr_eproto_close
    ldrb w3, [x26, #4]
    cmp w3, #0x2f                     // '/'
    b.ne .Lerr_eproto_close
    ldrb w3, [x26, #8]
    cmp w3, #0x20                     // ' '
    b.ne .Lerr_eproto_close
    ldrb w3, [x26, #9]
    cmp w3, #0x32                     // '2'
    b.ne .Lerr_eproto_close
    ldrb w3, [x26, #10]
    cmp w3, #0x30                     // '0'
    b.ne .Lerr_eproto_close
    ldrb w3, [x26, #11]
    cmp w3, #0x30
    b.ne .Lerr_eproto_close

    // Search rx[0..total) for CRLFCRLF. x4=i, x5=total-3 exclusive bound.
    mov x4, #0
    sub x5, x23, #3
.Lscan_loop:
    cmp x4, x5
    b.hs .Lrecv_hdr_more              // not found yet: recv more or overflow
    add x6, x26, x4
    ldrb w7, [x6]
    cmp w7, #0x0d                     // '\r'
    b.ne .Lscan_next
    ldrb w7, [x6, #1]
    cmp w7, #0x0a                     // '\n'
    b.ne .Lscan_next
    ldrb w7, [x6, #2]
    cmp w7, #0x0d
    b.ne .Lscan_next
    ldrb w7, [x6, #3]
    cmp w7, #0x0a
    b.ne .Lscan_next
    add x24, x4, #4                   // x24 = header-end offset h
    b .Lheader_found
.Lscan_next:
    add x4, x4, #1
    b .Lscan_loop

    // ---------------------------------------------------------------------
    // Header end found at offset h=x24 in RX. Body bytes already received
    // are x25=total-h. Copy them to out, then recv directly into out until
    // have==expected. x27=current out write pointer, x24=have.
.Lheader_found:
    sub x25, x23, x24
    cmp x25, x21
    b.hi .Lerr_efbig_close            // more body in first buffer than wanted
    add x1, x26, x24                  // src = rx + h
    mov x0, x20
    mov x2, x25
    bl .Lcopy_bytes                   // x0 = out + available
    mov x27, x0
    mov x24, x25                      // have = available body bytes
    cmp x24, x21
    b.eq .Lsuccess

.Lrecv_body_loop:
    mov x2, x21
    sub x2, x2, x24                   // remaining
    mov x0, x22
    mov x1, x27
    mov x3, #0
    mov x4, #0
    mov x5, #0
    mov x16, #29
    svc #0x80
    b.cs .Lsyserr_close
    cbz x0, .Lerr_econnreset_close
    tbnz x0, #63, .Lerr_eio_close
    add x27, x27, x0
    add x24, x24, x0
    cmp x24, x21
    b.lo .Lrecv_body_loop
    b.eq .Lsuccess
    b .Lerr_efbig_close

.Lsuccess:
    mov x0, x22
    mov x16, #6                       // close; ignore error on success path
    svc #0x80
    mov x0, x21                       // actual bytes == expected
    b .Lepilogue

    // ---------------------------------------------------------------------
    // Return paths. Raw syscall error: x0=positive errno, carry set.
.Lsyserr_nofd:
    neg x0, x0
    b .Lepilogue

.Lsyserr_close:
    neg x28, x0
    b .Lclose_saved_return

.Lsoerr_close:
    neg x0, x3                        // SO_ERROR positive errno in w3
.Lsemerr_close:
    mov x28, x0
.Lclose_saved_return:
    mov x0, x22
    mov x16, #6
    svc #0x80                         // ignore close error, preserve x28
    mov x0, x28
    b .Lepilogue

.Lerr_einval_plain:
    mov x0, #-22
    b .Lepilogue
.Lerr_enametoolong_plain:
    mov x0, #-63
    b .Lepilogue
.Lerr_etimedout_close:
    mov x0, #-60
    b .Lsemerr_close
.Lerr_epipe_close:
    mov x0, #-32
    b .Lsemerr_close
.Lerr_econnreset_close:
    mov x0, #-54
    b .Lsemerr_close
.Lerr_eproto_close:
    mov x0, #-100
    b .Lsemerr_close
.Lerr_emsgsize_close:
    mov x0, #-40
    b .Lsemerr_close
.Lerr_efbig_close:
    mov x0, #-27
    b .Lsemerr_close
.Lerr_eio_close:
    mov x0, #-5
    b .Lsemerr_close

    // Common return: x0 already holds positive byte count or negative errno.
.Lepilogue:
    add sp, sp, #0x3000
    ldp x27, x28, [sp, #0x50]
    ldp x25, x26, [sp, #0x40]
    ldp x23, x24, [sp, #0x30]
    ldp x21, x22, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    retab

    // ---------------------------------------------------------------------
    // Leaf helpers: caller-saved scratch only, x30 is the BL return address.
// Copy NUL-terminated src to dest, excluding NUL. x0=dest->end.
.Lcopy_z:
    ldrb w2, [x1], #1
    cbz w2, .Lcopy_z_done
    strb w2, [x0], #1
    b .Lcopy_z
.Lcopy_z_done:
    ret

// Copy x2 bytes src->dest. x0=dest->end.
.Lcopy_bytes:
    cbz x2, .Lcopy_bytes_done
.Lcopy_bytes_loop:
    ldrb w3, [x1], #1
    strb w3, [x0], #1
    subs x2, x2, #1
    b.ne .Lcopy_bytes_loop
.Lcopy_bytes_done:
    ret

    // Read-only request strings, in the same __TEXT,__text section as code.
    .p2align 3
.Lget_prefix:
    .asciz "GET "
.Lget_suffix:
    .asciz " HTTP/1.0\r\nHost: example.com\r\nConnection: close\r\n\r\n"

    .p2align 4
.Lblob_end:
