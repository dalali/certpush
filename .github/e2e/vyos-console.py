#!/usr/bin/env python3
"""Sets up a live VyOS over its serial console (QEMU's telnet socket) for
the certpush end-to-end test: logs in as vyos/vyos (the live image's
default), gives eth0 DHCP, turns on the HTTPS API with the key in $VYOS_API_KEY
(never printed) and SSH for the vyos user with the public key in
$VYOS_SSH_PUBKEY (base64 part only).

  vyos-console.py HOST:PORT
"""
import os, socket, sys, time

def read_until(s, needles, timeout):
    buf, end = b"", time.time() + timeout
    while time.time() < end:
        s.settimeout(max(0.1, end - time.time()))
        try:
            chunk = s.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
        for n in needles:
            if n in buf:
                return buf, n
    raise TimeoutError("console: none of %r after %ds; last output: %r" % (needles, timeout, buf[-300:].replace(key.encode(), b"***")))

def send(s, line):
    s.sendall(line.encode() + b"\r")

def show(b):
    sys.stdout.write(b.decode(errors="replace").replace(key, "***"))
    sys.stdout.flush()

key = os.environ.get("VYOS_API_KEY", "unused-key")
host, port = sys.argv[1].rsplit(":", 1)
if len(sys.argv) > 2 and sys.argv[2] == "run":
    # Debug: run shell commands in the session that is still logged in.
    s = socket.create_connection((host, int(port)), timeout=10)
    send(s, "")
    read_until(s, [b"$ ", b"# "], 30)
    for c in sys.argv[3:]:
        send(s, c)
        out, _ = read_until(s, [b"$ ", b"# "], 120)
        show(out)
    sys.exit(0)
s = None
for _ in range(60):
    try:
        s = socket.create_connection((host, int(port)), timeout=10)
        break
    except OSError:
        time.sleep(2)
deadline = time.time() + 480
while True:
    send(s, "")
    try:
        read_until(s, [b"login:"], 15)
        break
    except TimeoutError:
        if time.time() > deadline:
            raise
send(s, "vyos")
read_until(s, [b"assword:"], 30)
send(s, "vyos")
read_until(s, [b"$ "], 90)
send(s, "configure")
read_until(s, [b"# "], 60)
cmds = [
    "set interfaces ethernet eth0 address dhcp",
    "set service https api keys id ci key " + key,
    "set service https api rest",
    "set service ssh port 22",
    "set system login user vyos authentication public-keys ci type ssh-ed25519",
    "set system login user vyos authentication public-keys ci key " + os.environ["VYOS_SSH_PUBKEY"],
]
for c in cmds:
    send(s, c)
    out, _ = read_until(s, [b"# "], 60)
    show(out)
send(s, "commit")
out, _ = read_until(s, [b"# "], 180)
show(out)
if b"failed" in out.lower() or b"error" in out.lower():
    # Older images have no "api rest" node: try once without it.
    send(s, "delete service https api rest")
    read_until(s, [b"# "], 60)
    send(s, "commit")
    out, _ = read_until(s, [b"# "], 180)
    show(out)
send(s, "exit")
read_until(s, [b"$ "], 60)
send(s, "show version")
out, _ = read_until(s, [b"$ "], 60)
show(out)
