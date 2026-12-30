#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
: "${ISHTAR_CLANG:?Set ISHTAR_CLANG to the verified compiler directory}"
: "${ISHTAR_OUT:?Set ISHTAR_OUT to the kernel object directory}"
: "${ISHTAR_ARTIFACTS:?Set ISHTAR_ARTIFACTS to the artifact directory}"
: "${ISHTAR_THIN_CACHE:?Set ISHTAR_THIN_CACHE to the linker cache directory}"
mkdir -p "$ISHTAR_OUT" "$ISHTAR_ARTIFACTS"
export PATH="$ISHTAR_CLANG/bin:$PATH"
export KBUILD_BUILD_USER=build-user KBUILD_BUILD_HOST=build-host KBUILD_BUILD_VERSION=1
export KBUILD_BUILD_TIMESTAMP='Wed Apr 15 01:39:41 UTC 2026'
export CCACHE_BASEDIR="$root" CCACHE_COMPILERCHECK=content
ccache --max-size=5G
ccache --zero-stats

finish() {
    local result=$?
    trap - EXIT
    for name in arch/arm64/boot/Image Module.symvers System.map .config include/config/kernel.release; do
        if test -f "$ISHTAR_OUT/$name"; then
            cp "$ISHTAR_OUT/$name" "$ISHTAR_ARTIFACTS/$(basename -- "$name")"
        fi
    done
    ccache --show-stats > "$ISHTAR_ARTIFACTS/ccache.log"
    exit "$result"
}
trap finish EXIT

# Catch compiler/BTF tool incompatibility before starting a long kernel build.
pahole --version
printf 'struct probe { int value; }; struct probe instance;\n' > "$ISHTAR_OUT/btf-probe.c"
clang --target=aarch64-linux-gnu -g -gdwarf-4 -c "$ISHTAR_OUT/btf-probe.c" -o "$ISHTAR_OUT/btf-probe.o"
LLVM_OBJCOPY=llvm-objcopy pahole -J "$ISHTAR_OUT/btf-probe.o"
llvm-readelf --sections "$ISHTAR_OUT/btf-probe.o" | tee "$ISHTAR_ARTIFACTS/btf-preflight.log"
grep -q '\.BTF' "$ISHTAR_ARTIFACTS/btf-preflight.log"

python3 ci/ishtar/verify.py prepare "$ISHTAR_OUT" "$ISHTAR_ARTIFACTS"
build_args=(O="$ISHTAR_OUT" ARCH=arm64 LLVM=1 CROSS_COMPILE=aarch64-linux-gnu- LOCALVERSION=
    'CC=ccache clang' 'KCFLAGS=-D__ANDROID_COMMON_KERNEL__'
    "LD=ld.lld --threads=4 --thinlto-jobs=4 --thinlto-cache-dir=$ISHTAR_THIN_CACHE --thinlto-cache-policy=cache_size_bytes=4294967296")
make "${build_args[@]}" olddefconfig
python3 ci/ishtar/verify.py config "$ISHTAR_OUT" "$ISHTAR_ARTIFACTS"
make "${build_args[@]}" -j4 Image modules
python3 ci/ishtar/verify.py verify "$ISHTAR_OUT" "$ISHTAR_ARTIFACTS"

# This module exercises the actual in-kernel LZ4 implementation under QEMU.
make "${build_args[@]}" -j4 M="$root/ci/ishtar/tests" modules
"$ISHTAR_OUT/scripts/sign-file" sha1 "$ISHTAR_OUT/certs/signing_key.pem" \
    "$ISHTAR_OUT/certs/signing_key.x509" ci/ishtar/tests/lz4check.ko
cp ci/ishtar/tests/lz4check.ko "$ISHTAR_ARTIFACTS/lz4check.ko"
