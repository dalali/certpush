#!/usr/bin/env python3
"""Installs TrueNAS from its official ISO onto a QEMU disk, through the
installer's serial console, answering its questions the way an admin does:
Install/Upgrade, the one disk, yes to the warning, an administrative user
with a password. Usage: truenas-install.py ISO DISK PASSWORD LOG."""
import sys
import re
import time

import pexpect

iso, disk, password, log = sys.argv[1:5]
DOWN, ENTER, SPACE = "\x1b[B", "\r", " "
child = pexpect.spawn(
    "qemu-system-x86_64",
    ["-enable-kvm", "-cpu", "host", "-smp", "4", "-m", "6144", "-nographic",
     # cache=unsafe: the test disk is thrown away, so skip host flushes,
     # which made the install write take over ten minutes.
     "-drive", f"file={disk},if=virtio,format=qcow2,cache=unsafe,discard=unmap",
     "-drive", f"file={iso},media=cdrom,readonly=on,cache=unsafe", "-boot", "d", "-nic", "user,model=virtio-net-pci"],
    encoding="utf-8", codec_errors="replace", timeout=600)
child.logfile_read = open(log, "w")


def step(name, pattern, keys, timeout=600):
    print(f"--- waiting for {name}", flush=True)
    child.expect(pattern, timeout=timeout)
    time.sleep(1)
    for k in keys:
        child.send(k)
        time.sleep(0.5)
    print(f"--- {name}: sent", flush=True)


# GRUB: choose the serial-console entry when there is one.
i = child.expect([r"115200", r"Install/Upgrade"], timeout=300)
if i == 0:
    time.sleep(1)
    # Move to the entry that mentions 115200 baud and boot it.
    child.send(DOWN)
    time.sleep(0.5)
    child.send(ENTER)
    step("installer menu", r"Install/Upgrade", ["1", ENTER])
else:
    child.send("1")
    time.sleep(0.5)
    child.send(ENTER)
step("destination disk", r"(?i)choose destination media|select.*disk", [SPACE, ENTER], timeout=120)
step("warning", r"(?i)proceed with the installation|warning", [ENTER], timeout=120)
step("authentication", r"(?i)administrative user|authentication method", ["1", ENTER], timeout=120)
# One form holds Password and Confirm Password: Down moves to the second field.
step("password form", r"Confirm Password", [password, DOWN, password, ENTER], timeout=120)
# Optional questions on some releases (EFI or legacy boot, swap): take the
# default. Only a success message ends the wait; anything else times out.
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
done = False
answered = 0
waited = 0
while waited < 1800 and answered < 10:
    i = child.expect([re.compile(r"installation on \S+ succeeded|installation .{0,40} succeeded|installation is complete", re.I),
                      re.compile(r"\(yes/no\)|\[yes/no\]|allocate .{0,40}swap\?|boot via (uefi|bios)\?|allow efi boot\?|<\s*Yes\s*>", re.I),
                      pexpect.TIMEOUT], timeout=60)
    if i == 0:
        done = True
        break
    if i == 1:
        answered += 1
        if re.search(r"allow efi boot\?", child.after or "", re.I):
            # QEMU boots with SeaBIOS (legacy BIOS) here, so answer No: Tab
            # moves the dialog's focus to the No button.
            print("--- EFI boot question: answering No (legacy BIOS in QEMU)", flush=True)
            child.send("\t")
            time.sleep(0.5)
            child.send(ENTER)
            continue
        print("--- answered an optional question with the default", flush=True)
        child.send(ENTER)
        continue
    # Still waiting: show the last screen text so a stuck install shows
    # where it is in the job log.
    waited += 60
    screen = " ".join(ANSI.sub(" ", child.before or "").split())[-240:]
    print(f"--- still waiting ({waited}s): {screen}", flush=True)
if not done:
    raise SystemExit("installer never reported success")
print("--- install finished", flush=True)
time.sleep(3)
child.terminate(force=True)
