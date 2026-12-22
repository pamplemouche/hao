#!/bin/sh
# build-ipxe.sh [OUT]: the NetBoot booter, OUT/snponly.efi (default src/installer/netboot/build/tftp, untracked).
# Upstream iPXE v2.0.0 (commit below) built as snponly.efi (it drives the network through the firmware's own driver),
# with embedded.ipxe built in, quiet-banner.patch (no banner or "initialising devices" with an embedded script) and
# local-console.h (no screen console: iPXE's output goes to syslog on the NetBoot server).
# Needs a bare-metal x86_64 cross compiler (Homebrew: brew install x86_64-elf-gcc).
# Source: IPXE_SRC (default store/inputs/ipxe-src/ipxe), cloned at the tag when missing and checked against the
# commit; the patches go onto a clean tree every build and are taken off afterwards. The host tool util/elf2efi needs
# <elf.h>, which macOS lacks: musl v1.2.5's (MIT, a build input only), pinned by sha256.
# The build timestamp and build id iPXE links in are fixed (the commit's time, the commit's first 32 bits), so the
# same source and compiler give the same booter.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
TOP=$(cd "$HERE/../../../../.." && pwd)
OUT=${1:-$TOP/src/installer/netboot/build/tftp}
SRC=${IPXE_SRC:-$TOP/store/inputs/ipxe-src/ipxe}
TAG=v2.0.0; COMMIT=12798ec29aa8a64d8675c4378b99f5fe28447afb
HI=${IPXE_HOST_INCLUDE:-$TOP/store/inputs/ipxe-src/host-include}
ELFH=ebfb1791bae850a20dbd4ede3908365d63a38c3677f89397d36ea5a706ec6f4a
command -v x86_64-elf-gcc >/dev/null || { echo "x86_64-elf-gcc missing: brew install x86_64-elf-gcc"; exit 1; }
[ -d "$SRC/.git" ] || git clone --quiet --depth 1 --branch "$TAG" https://github.com/ipxe/ipxe.git "$SRC"
[ "$(git -C "$SRC" rev-parse HEAD)" = "$COMMIT" ] || { echo "$SRC is not iPXE $TAG ($COMMIT)"; exit 1; }
# elf.h: trust only the sha, never mere existence (a timed-out curl used to
# leave a partial file that every later run trusted and then rejected).
# Download to a temp, verify, rename atomically; primary + GitHub mirror
# (the sha pin makes the mirror trustless; both serve the pinned bytes).
elfh_ok() { [ -f "$HI/elf.h" ] && [ "$(shasum -a 256 "$HI/elf.h" | cut -d' ' -f1)" = "$ELFH" ]; }
if ! elfh_ok; then
    mkdir -p "$HI"; tmp="$HI/.elf.h.tmp.$$"; rm -f "$tmp"
    for url in "https://git.musl-libc.org/cgit/musl/plain/include/elf.h?h=v1.2.5" \
               "https://raw.githubusercontent.com/kraj/musl/v1.2.5/include/elf.h"; do
        if curl -fsSL --retry 3 --retry-all-errors --retry-delay 5 \
                --connect-timeout 15 --max-time 120 -o "$tmp" "$url" \
           && [ "$(shasum -a 256 "$tmp" | cut -d' ' -f1)" = "$ELFH" ]; then
            mv "$tmp" "$HI/elf.h"; break
        fi
        echo "elf.h fetch failed or sha mismatch: $url" >&2; rm -f "$tmp"
    done
fi
elfh_ok || { echo "$HI/elf.h is not musl v1.2.5's (fetch failed from both mirrors)"; exit 1; }
TS=$(git -C "$SRC" log -1 --format=%ct "$COMMIT"); BID=$(printf '%d' "0x$(echo $COMMIT | cut -c1-8)")
git -C "$SRC" checkout -q -- . && git -C "$SRC" apply "$HERE/quiet-banner.patch"
trap 'git -C "$SRC" checkout -q -- .' EXIT
cp "$HERE/local-console.h" "$SRC/src/config/local/console.h"
# NO_WERROR: GCC 16 warns "regparm attribute ignored" on x86_64 (__asmcall), which v2.0.0 treats as an error.
# -fno-stack-protector: a bare-metal GCC 16 reaches __stack_chk_guard by absolute address even with -fpie
# (R_X86_64_32S, "Unrecognised relocation type 11" in elf2efi). A clean build: the objects depend on these flags.
rm -rf "$SRC/src/bin-x86_64-efi"
make -C "$SRC/src" -j"$(sysctl -n hw.ncpu)" CROSS=x86_64-elf- NO_WERROR=1 EXTRA_CFLAGS=-fno-stack-protector \
    HOST_CFLAGS="-I$HI" EMBED="$HERE/embedded.ipxe" SOURCE_DATE_EPOCH="$TS" BUILD_ID_CMD="echo $BID" \
    bin-x86_64-efi/snponly.efi
mkdir -p "$OUT"
cp "$SRC/src/bin-x86_64-efi/snponly.efi" "$OUT/snponly.efi"
rm -rf "$SRC/src/bin-x86_64-efi"
ls -l "$OUT/snponly.efi"; shasum -a 256 "$OUT/snponly.efi"
