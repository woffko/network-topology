#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prepare the reusable VM2 (hosts) OpenWrt 25.12.6 image with kmod-macvlan, ip-full, and tcpdump-mini."""

import gzip
import os
import shutil
import socket
import subprocess
import sys
import time

BASE_IMG_GZ = "/home/w0w/build/network-topology-sdk/x86_64/download/openwrt-25.12.6-x86-64-generic-squashfs-combined.img.gz"
WORK_DIR = "/home/w0w/network-topology/tests/lab/work"
OUT_IMG = os.path.join(WORK_DIR, "vm2-hosts-base.img")


def send_and_wait(sock: socket.socket, cmd: str, sentinel: str, timeout: float = 90.0) -> str:
    # Split sentinel in printf so echoed command text never matches prematurely.
    half = len(sentinel) // 2
    s1, s2 = sentinel[:half], sentinel[half:]
    full = f"{cmd}\nprintf '{s1}''{s2}\\n'\n"
    sock.sendall(full.encode("utf-8"))
    buf = b""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            chunk = sock.recv(4096)
            if chunk:
                buf += chunk
                if sentinel.encode("utf-8") in buf:
                    return buf.decode("utf-8", errors="replace")
        except socket.timeout:
            pass
    raise TimeoutError(f"Timed out waiting for {sentinel}; partial output:\n{buf.decode('utf-8', errors='replace')[-1500:]}")


def main() -> int:
    os.makedirs(WORK_DIR, exist_ok=True)
    tmp_img = OUT_IMG + ".tmp"
    with gzip.open(BASE_IMG_GZ, "rb") as fin, open(tmp_img, "wb") as fout:
        shutil.copyfileobj(fin, fout)

    sock_path = os.path.join(WORK_DIR, "prep-vm2.sock")
    if os.path.exists(sock_path):
        os.unlink(sock_path)

    kvm_args = ["-enable-kvm", "-cpu", "host"] if os.access("/dev/kvm", os.R_OK | os.W_OK) else []
    proc = subprocess.Popen(
        [
            "qemu-system-x86_64",
            *kvm_args,
            "-smp", "1",
            "-m", "256",
            "-nographic",
            "-no-reboot",
            "-drive", f"file={tmp_img},format=raw,if=virtio",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-pci,netdev=net0",
            "-serial", f"unix:{sock_path},server,nowait",
            "-monitor", "none",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        for _ in range(100):
            if os.path.exists(sock_path):
                break
            time.sleep(0.1)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(sock_path)
        s.settimeout(0.5)

        buf = b""
        deadline = time.time() + 40
        while time.time() < deadline:
            try:
                chunk = s.recv(4096)
                if chunk:
                    buf += chunk
                    if b"Please press Enter" in buf or b"procd: - init complete -" in buf:
                        break
            except socket.timeout:
                s.sendall(b"\n")
                if b"root@" in buf:
                    break

        time.sleep(2)
        s.sendall(b"\n")
        time.sleep(0.5)
        while True:
            try:
                if not s.recv(4096):
                    break
            except socket.timeout:
                break

        # Configure DHCP on eth0 via QEMU user-mode NAT so apk can install lab tools.
        setup_cmd = (
            "uci set network.lan.proto='dhcp'\n"
            "uci delete network.lan.ipaddr 2>/dev/null || true\n"
            "uci delete network.lan.netmask 2>/dev/null || true\n"
            "uci set network.@device[0].ports='eth0'\n"
            "uci commit network\n"
            "/etc/init.d/network restart\n"
            "for i in $(seq 1 20); do ip -4 addr show br-lan | grep -q 'inet ' && break; sleep 1; done\n"
            "apk update && apk add kmod-macvlan ip-full tcpdump-mini\n"
            "echo APK_RC=$?\n"
            "modprobe macvlan && echo MACVLAN_MOD_OK\n"
            "ip netns add testns && ip netns del testns && echo NETNS_OK\n"
            "which tcpdump && echo TCPDUMP_OK\n"
            "sync\n"
        )
        out = send_and_wait(s, setup_cmd, "===PREP_VM2_DONE===", timeout=120)
        print(out)
        if "APK_RC=0" not in out or "MACVLAN_MOD_OK" not in out or "NETNS_OK" not in out or "TCPDUMP_OK" not in out:
            print("ERROR: VM2 image preparation check failed", file=sys.stderr)
            return 1

        s.sendall(b"poweroff\n")
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.terminate()
            proc.wait(timeout=5)
        os.replace(tmp_img, OUT_IMG)
        print(f"Prepared {OUT_IMG}")
        return 0
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        if os.path.exists(tmp_img):
            os.unlink(tmp_img)


if __name__ == "__main__":
    sys.exit(main())
