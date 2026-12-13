#!/bin/bash
# QEMU test environment: Alpine Linux guest with a virtual NVMe disk.
# Prepare the images first (see the notes at the bottom), then run ./run.sh.
set -euo pipefail

ISO_IMAGE="${ISO_IMAGE:-alpine.iso}"
DISK_IMAGE="${DISK_IMAGE:-nvme_disk.img}"

if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
    echo "error: qemu-system-x86_64 not found in PATH" >&2
    exit 1
fi
if [[ ! -f "$ISO_IMAGE" ]]; then
    echo "error: $ISO_IMAGE not found (see preparation notes at the bottom of this file)" >&2
    exit 1
fi
if [[ ! -f "$DISK_IMAGE" ]]; then
    echo "error: $DISK_IMAGE not found (see preparation notes at the bottom of this file)" >&2
    exit 1
fi

qemu-system-x86_64 \
  -m 2048 \
  -smp 2 \
  -cdrom "$ISO_IMAGE" \
  -drive file="$DISK_IMAGE",if=none,id=drv0 \
  -device nvme,serial=12345678,drive=drv0,id=nvme0 \
  -netdev user,id=n1 -device e1000,netdev=n1 \
  -boot d \
  -nographic

# --- Preparation notes (run once on the host) ---
# wget -O alpine.iso https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/alpine-virt-3.20.2-x86_64.iso
# qemu-img create -f raw nvme_disk.img 100G
# python3 -m http.server 8080   (in WSL, to serve the source files to the guest)
#
# --- Inside the Alpine guest ---
# ./run.sh root   (log in as root)
# ip link set eth0 up && udhcpc -i eth0
# cat <<EOF > /etc/apk/repositories
# https://dl-cdn.alpinelinux.org/alpine/v3.20/main
# https://dl-cdn.alpinelinux.org/alpine/v3.20/community
# EOF
# apk update && apk add build-base linux-headers nvme-cli pciutils
# wget http://10.0.2.2:8080/main.c -O main.c
# wget http://10.0.2.2:8080/Makefile -O Makefile
# make
# ./nvme_checker /dev/nvme0n1 00:03.0
