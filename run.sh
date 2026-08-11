#!/bin/bash
qemu-system-x86_64 \
  -m 2048 \
  -smp 2 \
  -cdrom alpine.iso \
  -drive file=nvme_disk.img,if=none,id=drv0 \
  -device nvme,serial=12345678,drive=drv0,id=nvme0 \
  -netdev user,id=n1 -device e1000,netdev=n1 \
  -boot d \
  -nographic
  
# pkill -f "python3 -m http.server"
# python3 -m http.server 8080 (in WSL)
# ./run.sh root
# ip link set eth0 up && udhcpc -i eth0
# cat <<EOF > /etc/apk/repositories 
# https://dl-cdn.alpinelinux.org/alpine/v3.19/main 
# https://dl-cdn.alpinelinux.org/alpine/v3.19/community 
# EOF
# apk update && apk add build-base
# apk add linux-headers
# apk add nvme-cli
# wget http://10.0.2.2:8080/main.c -O main.c
# gcc main.c -o main
# ./main /dev/nvme0n1