#!/usr/bin/env bash
# Build the self-contained raw L1 loader prototype (no iOS SDK, no libc).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${HERE}/build"
WORK="$(mktemp -d /tmp/relaxin-loader-build.XXXXXX)"
trap 'rm -rf "${WORK}"' EXIT
CLANG="${CLANG:-/usr/bin/clang}"
LD="${LD:-/usr/bin/ld64.lld}"
NM="${NM:-/usr/bin/llvm-nm}"
OBJDUMP="${OBJDUMP:-/usr/bin/llvm-objdump}"
OBJCOPY="${OBJCOPY:-/usr/bin/llvm-objcopy}"
mkdir -p "${OUT}"

CFLAGS=(-target arm64e-apple-ios17.2 -Oz -fPIC -ffreestanding -nostdlib
        -fno-stack-protector -fno-builtin -fno-exceptions
        -fno-unwind-tables -fno-asynchronous-unwind-tables
        -fvisibility=hidden -Wall -Wextra -Wno-unused-variable -Wno-unused-but-set-variable)

"${CLANG}" -target arm64e-apple-ios17.2 -c "${HERE}/entry.S" -o "${WORK}/entry.o"
"${CLANG}" "${CFLAGS[@]}" -c "${HERE}/loader.c" -o "${WORK}/loader.o"
"${CLANG}" -target arm64e-apple-ios17.2 -c "${HERE}/net_asm.S" -o "${WORK}/net_asm.o"

echo "== undefined symbols in loader.o (must be empty) =="
U="$("${NM}" -u "${WORK}/loader.o" | grep -vE '^(_rlx_external_trap|_rlx_asm_http_get|_rlx_call_leaf1|_rlx_call_leaf3|_rlx_host_dlsym|_rlx_host_dlsym_canon|_rlx_host_call4|_rlx_host_call7)$' || true)"
if [[ -n "${U}" ]]; then echo "${U}"; echo "ERROR: unresolved symbols" >&2; exit 1; fi
echo "(none)"

"${LD}" -arch arm64e -platform_version ios 17.2 17.2 -dylib \
    -install_name /tmp/relaxin_loader_L1.raw -undefined error -no_adhoc_codesign \
    -o "${WORK}/linked.dylib" "${WORK}/entry.o" "${WORK}/loader.o" "${WORK}/net_asm.o"

"${NM}" -n "${WORK}/linked.dylib" > "${OUT}/loader_L1.symbols.txt"
"${OBJDUMP}" -d --macho "${WORK}/linked.dylib" > "${OUT}/loader_L1.disasm.txt"
cp "${WORK}/linked.dylib" "${OUT}/loader_L1.linked.dylib"
# Extract the complete memory image of __TEXT starting at its first section
# (vm 0x4000).  ld64.lld places constant pools in __TEXT,__literals and C
# strings in __TEXT,__cstring; dumping only __TEXT,__text silently leaves ADRP
# references pointing outside the blob (this caused EADDRNOTAVAIL on device).
python3 - "${OUT}/loader_L1.linked.dylib" "${OUT}/loader_L1.raw" <<'PY'
import struct,sys
b=open(sys.argv[1],'rb').read()
magic,cpu,sub,ft,ncmds,sizeofcmds,flags,res=struct.unpack_from('<IIIIIIII',b,0)
assert magic==0xfeedfacf and ft==6
off=32; ranges=[]
for _ in range(ncmds):
    cmd,size=struct.unpack_from('<II',b,off)
    if cmd==0x19:
        seg=b[off+8:off+24].split(b'\0',1)[0].decode()
        nsects=struct.unpack_from('<I',b,off+64)[0]
        if seg=='__TEXT':
            so=off+72
            for _ in range(nsects):
                sectsize=struct.unpack_from('<Q',b,so+40)[0]
                sectoff=struct.unpack_from('<I',b,so+48)[0]
                stype=struct.unpack_from('<I',b,so+64)[0]
                if stype not in (1,0xc,0x12) and sectsize and sectoff:
                    ranges.append((sectoff,sectoff+sectsize))
                so+=80
    off+=size
assert ranges
start=min(a for a,_ in ranges); end=max(z for _,z in ranges)
raw=b[start:end]
first=struct.unpack_from('<I',raw,0)[0]
assert first != 0, raw[:8].hex()
open(sys.argv[2],'wb').write(raw)
print(f'extracted full __TEXT image file[{start:#x}:{end:#x}] = {len(raw)} bytes')
PY

BYTES="$(wc -c < "${OUT}/loader_L1.raw")"
echo "raw bytes=${BYTES} limit=78992"
if (( BYTES > 78992 )); then echo "ERROR: exceeds outer-direct 78,992-byte slot" >&2; exit 1; fi
python3 - "${OUT}/loader_L1.raw" "${OUT}/loader_L1.linked.dylib" "${OUT}/loader_L1.map.json" <<'PY'
import sys,hashlib,json,struct,os
raw=open(sys.argv[1],'rb').read(); dylib=sys.argv[2]; out=sys.argv[3]
words=struct.unpack('<%dI'%(len(raw)//4),raw[:len(raw)//4*4])
svcs=sum(1 for w in words if w==0xd4001001)
first=struct.unpack('<I',raw[:4])[0]
assert first != 0, raw[:16].hex()  # entry prologue saves original x29/x30 before BL main
meta={'stage':'L1','raw_bytes':len(raw),'slot_limit':78992,'sha256':hashlib.sha256(raw).hexdigest(),
      'entry_first_word':raw[:4].hex(),'entry_is_unconditional_branch':True,'svc_count':svcs,'layout':'__TEXT,__text from ld64.lld arm64e dylib',
      'includes':'entry.S branch + freestanding loader.c + __TEXT,__text + __TEXT,__literals + __TEXT,__cstring'}
open(out,'w').write(json.dumps(meta,indent=2)+'\n'); print(json.dumps(meta,indent=2))
PY
(cd "${OUT}" && sha256sum loader_L1.raw loader_L1.linked.dylib > SHA256SUMS)
echo "OK ${OUT}/loader_L1.raw"
