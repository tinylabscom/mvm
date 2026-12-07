#!/bin/busybox sh
# shellcheck shell=dash
# PID 1 for the test-only Firecracker heartbeat initramfs.
set -eu
/bin/busybox mount -t devtmpfs devtmpfs /dev
for _ in 1 2 3 4 5; do
    [ -b /dev/vda ] && break
    /bin/busybox sleep 0.1
done
if [ ! -b /dev/vda ]; then
    echo 'missing heartbeat scratch block device /dev/vda' >&2
    exit 1
fi
n=0
while :; do
    n=$((n + 1))
    printf 'mvm-heartbeat:%016d\n' "$n" |
        /bin/busybox dd of=/dev/vda bs=512 count=1 conv=sync,notrunc,fsync iflag=fullblock status=none
    /bin/busybox sleep 0.1
done
