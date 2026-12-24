# Dev only: drive FortiOS's SSH CLI and print what it answers, to learn its
# prompts, echo and error text. Never prints the password.
import os, subprocess, sys, time, select
pw = os.environ["FGT_ADMIN_PASSWORD"]
cert, key = open(sys.argv[1]).read().strip(), open(sys.argv[2]).read().strip()
p = subprocess.Popen(["sshpass", "-e", "ssh", "-tt", "-p", "8022", "-o", "StrictHostKeyChecking=no",
                      "-o", "UserKnownHostsFile=/dev/null", "admin@127.0.0.1"],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                     env=dict(os.environ, SSHPASS=pw))
def rd(t=4):
    out = b""; end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([p.stdout], [], [], 0.3)
        if r:
            b = os.read(p.stdout.fileno(), 65536)
            if not b: break
            out += b
    s = out.decode("utf-8", "replace").replace(pw, "<pw>")
    print(repr(s[-1500:])); sys.stdout.flush()
def send(s, t=4):
    print(">>> " + (s[:60] + "..." if len(s) > 60 else s)); p.stdin.write(s.encode() + b"\r"); p.stdin.flush(); rd(t)
rd(8)
send("config vpn certificate local")
send('edit "probe1"')
send('set private-key "%s"' % key)
send('set certificate "%s"' % cert)
send("next")
send("end")
send("config vpn certificate local")
send('edit "probe2"')
send('set certificate "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"')
send("next")
send("end")
send("config system global")
send('set admin-server-cert "probe1"')
send("end", 8)
send('get vpn certificate local details probe1', 4)
send("exit", 2)
