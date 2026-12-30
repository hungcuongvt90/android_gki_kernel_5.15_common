#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
# Probe the runner's actual virt machine before starting the kernel build.
# Older Ubuntu QEMU packages don't provide cortex-a76.
machine=(-machine virt,gic-version=3 -smp 1 -m 768 -nic none -no-reboot)
qemu-system-aarch64 --version
models=$(qemu-system-aarch64 -cpu help)
cpu=
for model in cortex-a76 cortex-a72 max; do
    if grep -Eq "^[[:space:]]*$model([[:space:]]|$)" <<<"$models" &&
        timeout 10 qemu-system-aarch64 "${machine[@]}" -cpu "$model" \
            -S -display none -serial none -monitor stdio <<<quit > /dev/null; then
        cpu=$model
        break
    fi
done
if [[ -z $cpu ]]; then
    printf 'No supported ARM64 CPU for virt with GICv3. Runner reports:\n%s\n' "$models" >&2
    exit 1
fi
printf 'Ishtar QEMU CPU: %s\n' "$cpu"
if [[ ${1:-} == --preflight ]]; then
    exit 0
fi
export PATH="$ISHTAR_CLANG/bin:$PATH"
ramdisk="$RUNNER_TEMP/ishtar-ramdisk"
mkdir -p "$ramdisk/bin" "$ramdisk/dev" "$ramdisk/proc" "$ramdisk/sys"
image=$(python3 -c 'import json; print(json.load(open("ci/ishtar/inputs.json"))["busybox_image"])')
container=$(docker create --platform linux/arm64 "$image" true)
trap 'docker rm "$container" > /dev/null' EXIT
docker cp "$container:/bin/busybox" "$ramdisk/bin/busybox"
aarch64-linux-gnu-gcc -static -O2 -Wall -Wextra ci/ishtar/netcheck.c -o "$ramdisk/netcheck"
clang -target bpf -O2 -I/usr/aarch64-linux-gnu/include -c ci/ishtar/forward.bpf.c -o "$ramdisk/forward.bpf.o"
cp "$ISHTAR_ARTIFACTS/lz4check.ko" "$ramdisk/lz4check.ko"
cat > "$ramdisk/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
uname -a
echo 'ISHTAR EMULATED BOOT'
cat /sys/module/workqueue/parameters/power_efficient
insmod /lz4check.ko
echo LZ4_STATUS=$?
/netcheck
echo NETCHECK_STATUS=$?
poweroff -f
INIT
chmod 755 "$ramdisk/init" "$ramdisk/bin/busybox"
sudo mknod "$ramdisk/dev/console" c 5 1
sudo mknod "$ramdisk/dev/null" c 1 3
sudo chmod 666 "$ramdisk/dev/console" "$ramdisk/dev/null"
(cd "$ramdisk" && find . -print0 | cpio --null -o --format=newc --owner=0:0 | gzip -n) > "$RUNNER_TEMP/ishtar-initramfs.cpio.gz"
set +e
timeout 120 qemu-system-aarch64 "${machine[@]}" -cpu "$cpu" \
    -nographic -kernel "$ISHTAR_OUT/arch/arm64/boot/Image" \
    -initrd "$RUNNER_TEMP/ishtar-initramfs.cpio.gz" \
    -append 'console=ttyAMA0 rdinit=/init panic=-1' 2>&1 | tee "$ISHTAR_ARTIFACTS/qemu.log"
status=${PIPESTATUS[0]}
set -e
test "$status" -eq 0
python3 ci/ishtar/emulate.py "$ISHTAR_ARTIFACTS"
