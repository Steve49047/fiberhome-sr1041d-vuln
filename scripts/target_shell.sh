#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:-${TARGET:-192.168.1.1}}"
TARGET_USER="${TARGET_USER:-root}"
TELNET_KEY="${TELNET_KEY:-}"

if [ -z "${TARGET_PASS:-}" ]; then
    read -r -s -p "root/telnet password: " TARGET_PASS
    printf '\n'
fi

export TARGET TARGET_USER TARGET_PASS TELNET_KEY

CODE=$(cat <<'PY'
import os
import re
import select
import socket
import sys
import termios
import time
import tty
import urllib.parse
import urllib.request

host = os.environ["TARGET"]
user = os.environ.get("TARGET_USER", "root")
password = os.environ["TARGET_PASS"]
key = os.environ.get("TELNET_KEY", "")
port = 23


def connect():
    try:
        return socket.create_connection((host, port), 10)
    except OSError:
        return None


def is_power_command(command):
    for part in re.split(r"\s*(?:;|&&|\|\|)\s*", command):
        words = part.split()
        while words:
            name = os.path.basename(words[0].strip("'\""))
            if name in ("sudo", "doas", "busybox", "env") or name.startswith("-"):
                words.pop(0)
                continue
            break
        if not words:
            continue
        name = os.path.basename(words[0].strip("'\""))
        if name in ("reboot", "shutdown", "poweroff", "halt", "kexec"):
            return True
        if name in ("init", "telinit") and any(word in ("0", "6") for word in words[1:]):
            return True
        if name == "systemctl" and any(word in ("reboot", "poweroff", "halt") for word in words[1:]):
            return True
    return False


sock = connect()
if sock is None:
    if not key:
        print("port 23 closed; set TELNET_KEY or start telnetd first", file=sys.stderr)
        sys.exit(1)
    try:
        url = "http://%s/telnet?enable=1&key=%s" % (host, urllib.parse.quote(key, safe=""))
        urllib.request.urlopen(url, timeout=5).read()
    except Exception as e:
        print("telnet enable failed:", e, file=sys.stderr)
        sys.exit(1)
    time.sleep(1)
    sock = connect()
    if sock is None:
        print("port 23 still closed", file=sys.stderr)
        sys.exit(1)


class TelnetFilter:
    def __init__(self, sock):
        self.sock = sock
        self.pending = b""

    def feed(self, data):
        data = self.pending + data
        self.pending = b""
        out = bytearray()
        i = 0
        while i < len(data):
            b = data[i]
            if b != 255:
                out.append(b)
                i += 1
                continue
            if i + 1 >= len(data):
                self.pending = data[i:]
                break
            cmd = data[i + 1]
            if cmd == 255:
                out.append(255)
                i += 2
                continue
            if cmd in (251, 252, 253, 254):
                if i + 2 >= len(data):
                    self.pending = data[i:]
                    break
                i += 3
                continue
            if cmd == 250:
                j = i + 2
                while j + 1 < len(data):
                    if data[j] == 255 and data[j + 1] == 240:
                        break
                    j += 1
                if j + 1 >= len(data):
                    self.pending = data[i:]
                    break
                i = j + 2
                continue
            i += 2
        return bytes(out)


sock.settimeout(1)
filt = TelnetFilter(sock)


def recv_until(needle, timeout=10, echo=True):
    end = time.time() + timeout
    buf = b""
    while time.time() < end:
        r, _, _ = select.select([sock], [], [], 0.5)
        if not r:
            continue
        data = sock.recv(4096)
        if not data:
            break
        clean = filt.feed(data)
        buf += clean
        if echo and clean:
            sys.stdout.buffer.write(clean)
            sys.stdout.buffer.flush()
        if needle in buf:
            return buf
    return buf


banner = recv_until(b"login:", 10)
if b"login:" not in banner:
    print("\nno login prompt", file=sys.stderr)
    sock.close()
    sys.exit(1)
sock.sendall(user.encode() + b"\r\n")
pw = recv_until(b"Password:", 10)
if b"Password:" not in pw:
    print("\nno password prompt", file=sys.stderr)
    sock.close()
    sys.exit(1)
sock.sendall(password.encode() + b"\r\n")
time.sleep(0.5)
chunk = b""
while True:
    r, _, _ = select.select([sock], [], [], 0.2)
    if not r:
        break
    data = sock.recv(4096)
    if not data:
        break
    chunk += filt.feed(data)
if b"Login incorrect" in chunk or b"incorrect" in chunk:
    sys.stdout.buffer.write(chunk)
    sys.stdout.buffer.flush()
    print("\nlogin failed", file=sys.stderr)
    sock.close()
    sys.exit(1)
sys.stdout.buffer.write(chunk)
sys.stdout.buffer.flush()

interactive = os.isatty(0)
old = None
if interactive:
    old = termios.tcgetattr(0)
    tty.setraw(0)
line = bytearray()
history = []
hist_index = 0
saved_line = b""
esc = b""
power_exit = False
stop = False
try:
    while True:
        r, _, _ = select.select([sock, sys.stdin], [], [], 0.5)
        if sock in r:
            data = sock.recv(4096)
            if not data:
                break
            clean = filt.feed(data)
            if clean:
                sys.stdout.buffer.write(clean)
                sys.stdout.buffer.flush()
        if sys.stdin in r:
            data = os.read(0, 4096)
            if not data:
                end = time.time() + 3
                while time.time() < end:
                    r2, _, _ = select.select([sock], [], [], 0.2)
                    if not r2:
                        break
                    d2 = sock.recv(4096)
                    if not d2:
                        break
                    c2 = filt.feed(d2)
                    if c2:
                        sys.stdout.buffer.write(c2)
                        sys.stdout.buffer.flush()
                break
            for raw in data:
                b = bytes((raw,))
                if esc:
                    esc += b
                    if esc in (b"\x1b[A", b"\x1bOA"):
                        if history:
                            if hist_index == len(history):
                                saved_line = bytes(line)
                            if hist_index > 0:
                                hist_index -= 1
                                line[:] = history[hist_index]
                                sock.sendall(b"\x15" + bytes(line))
                        esc = b""
                        continue
                    if esc in (b"\x1b[B", b"\x1bOB"):
                        if hist_index < len(history):
                            hist_index += 1
                            next_line = history[hist_index] if hist_index < len(history) else saved_line
                            line[:] = next_line
                            sock.sendall(b"\x15" + next_line)
                        esc = b""
                        continue
                    if len(esc) >= 2 and esc[1:2] not in (b"[", b"O"):
                        sock.sendall(esc)
                        esc = b""
                        continue
                    if len(esc) >= 3:
                        sock.sendall(esc)
                        esc = b""
                    continue
                if b == b"\x1b":
                    esc = b
                    continue
                if b == b"\x1d":
                    stop = True
                    break
                if b in (b"\x7f", b"\x08"):
                    if line:
                        line.pop()
                        sock.sendall(b)
                    continue
                if b == b"\x15":
                    line.clear()
                    sock.sendall(b)
                    continue
                if b == b"\x03":
                    line.clear()
                    sock.sendall(b)
                    hist_index = len(history)
                    continue
                if b in (b"\r", b"\n"):
                    command = bytes(line).decode("utf-8", "replace")
                    try:
                        sock.sendall(b"\r\n")
                    except OSError:
                        pass
                    if command.strip():
                        history.append(bytes(line))
                        if len(history) > 1000:
                            del history[0]
                    if is_power_command(command):
                        power_exit = True
                        break
                    line.clear()
                    hist_index = len(history)
                    saved_line = b""
                    continue
                line.append(raw)
                sock.sendall(b)
            if stop or power_exit:
                break
finally:
    if old is not None:
        termios.tcsetattr(0, termios.TCSADRAIN, old)
    sock.close()
if power_exit:
    print("服务器已重启或已关机，脚本已退出，请稍后再重试。")
PY
)

exec python3 -c "$CODE"
