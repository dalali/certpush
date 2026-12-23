#!/usr/bin/env python3
"""Drives a FortiGate VM's serial console (QEMU's telnet socket) for CI.

  fortigate-console.py HOST:PORT login      first login as admin (empty
                                            password), sets the password in
                                            $FGT_ADMIN_PASSWORD
  fortigate-console.py HOST:PORT run CMD... logs in, runs CLI commands,
                                            prints their output

The password comes from the environment only and is never printed.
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
    raise TimeoutError("console: none of %r after %ds; last output: %r" % (needles, timeout, buf[-400:]))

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
    if mode == "run":
        for cmd in sys.argv[3:]:
            send(s, cmd)
            out, _ = read_until(s, [b" # "], 120)
            text = out.decode(errors="replace").replace(pw, "***")
            print(text)
    send(s, "exit")

if __name__ == "__main__":
    main()
