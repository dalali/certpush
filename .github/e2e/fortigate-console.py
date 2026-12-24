#!/usr/bin/env python3
"""Drives a FortiGate VM's serial console (QEMU's telnet socket) for CI.

  fortigate-console.py HOST:PORT login      first login as admin (empty
                                            password), sets the password in
                                            $FGT_ADMIN_PASSWORD
  fortigate-console.py HOST:PORT run CMD... logs in, runs CLI commands,
                                            prints their output

The password comes from the environment only and is never printed.
"""
import os, re, socket, sys, time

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
    raise TimeoutError("console: none of %r after %ds; last output: %r" % (needles, timeout, buf[-3000:]))

def send(s, line):
    s.sendall(line.encode() + b"\r")

def main():
    host, port = sys.argv[1].rsplit(":", 1)
    mode = sys.argv[2]
    pw = os.environ["FGT_ADMIN_PASSWORD"]
    s = socket.create_connection((host, int(port)), timeout=30)
    deadline = time.time() + 600
    # Wake the console until the login prompt shows (the VM may still boot).
    while True:
        send(s, "")
        try:
            out, _ = read_until(s, [b"login:"], 20)
            break
        except TimeoutError:
            if time.time() > deadline:
                raise
    send(s, "admin")
    out, n = read_until(s, [b"Password:"], 30)
    send(s, "" if mode == "login" else pw)
    out, n = read_until(s, [b"New Password:", b" # ", b"Login incorrect"], 60)
    if n == b"Login incorrect":
        sys.exit("console: login refused")
    if n == b"New Password:":
        send(s, pw)
        read_until(s, [b"Confirm Password:"], 30)
        send(s, pw)
        read_until(s, [b" # "], 60)
        print("console: admin password set")
    if mode == "apikey":
        # Opens HTTPS on port1 and makes a REST API admin (FortiOS admin
        # guide, "REST API administrator"), then writes its key to the file
        # in argv[3]. The key is never printed.
        cmds = ["config system interface", "edit port1", "set allowaccess ping https ssh", "next", "end",
                "config system api-user", "edit certpush", "set accprofile super_admin", "set vdom root",
                "config trusthost", "edit 1", "set ipv4-trusthost 10.0.2.0 255.255.255.0", "next", "end",
                "next", "end"]
        for c in cmds:
            send(s, c)
            out, n = read_until(s, [b"administrator password:", b" # ", b") # ", b"# "], 60)
            if n == b"administrator password:":
                # FortiOS asks for the current admin password before it
                # changes admin accounts.
                send(s, pw)
                read_until(s, [b" # ", b") # ", b"# "], 60)
        send(s, "execute api-user generate-key certpush")
        out, n = read_until(s, [b"administrator password:", b"(y/n)", b"New API key:"], 60)
        if n == b"administrator password:":
            send(s, pw)
            out, n = read_until(s, [b"(y/n)", b"New API key:"], 60)
        if n == b"(y/n)":
            send(s, "y")
            out, _ = read_until(s, [b"New API key:"], 60)
        rest, _ = read_until(s, [b" # "], 60)
        m = re.search(rb"New API key:\s*(\S+)", out + rest)
        if not m:
            sys.exit("console: no API key in the reply")
        with open(sys.argv[3], "wb") as f:
            f.write(m.group(1))
        print("console: API admin made")
    if mode == "script":
        # Dev check: sends each line of the file in argv[3] (no secrets in
        # it) and prints what comes back.
        for line in open(sys.argv[3]).read().split("\n"):
            if line.startswith("@wait "):
                # Read whatever the console prints for this many seconds.
                try:
                    out, _ = read_until(s, [b"\x00never"], int(line.split()[1]))
                except TimeoutError as e:
                    out = str(e).encode()
                show(out.decode(errors="replace"))
                continue
            send(s, line)
            out, _ = read_until(s, [b" # ", b") # ", b"# ", b"> "], 60)
            show(out.decode(errors="replace").replace(pw, "***"))
    if mode == "run":
        for cmd in sys.argv[3:]:
            send(s, cmd)
            out = b""
            while True:
                part, n = read_until(s, [b" # ", b"--More--"], 120)
                out += part
                if n == b" # ":
                    break
                s.sendall(b" ")  # the pager: next page
            text = out.decode(errors="replace").replace(pw, "***")
            # The answer is the device's output: never printed in CI. It goes
            # to the file in CERTPUSH_CONSOLE_OUT, for the job to read and
            # report on in its own words.
            dest = os.environ.get("CERTPUSH_CONSOLE_OUT")
            if dest:
                with open(dest, "a") as f:
                    f.write(text + "\n")
            else:
                show(text)
    send(s, "exit")

def show(text):
    # The console's output is the vendor's; CI logs only say how much came.
    if os.environ.get("CERTPUSH_SCREEN_DEBUG") == "1" and not os.environ.get("CI"):
        print(text[-3000:])
    else:
        print("console: %d lines answered, not printed" % len(text.splitlines()))

if __name__ == "__main__":
    main()
