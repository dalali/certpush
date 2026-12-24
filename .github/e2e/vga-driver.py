# Drives a QEMU VM's text-mode installer through its monitor: waits until
# OCR of the screen shows some text, then sends keys. Steps come from a file:
#   expect <regex>        wait (up to 10 minutes) until the screen matches
#   keys <k> [<k> ...]    QEMU sendkey names, e.g. ret tab down spc
#   type <text>           types text (letters, digits, - . / : _ space)
#   sleep <seconds>
#   show                  prints the screen's text
#   stopif <regex> <msg>  fails with msg if the screen matches
#   guard <regex> <msg>   from here on, fails with msg whenever a screen read
#                         matches (for screens that must never appear)
#   watch <secs> <regex>  waits up to secs for regex, printing each new screen
#   seek <max> <key> <regex>  presses key until the highlighted menu row
#                         reads regex, at most max times; fails otherwise
#   goto <regex> <label>  jumps to "label <label>" if the screen matches
#   label <name>          a goto target
#   end                   stops with success; "failed <msg>" stops with failure
# Usage: python3 -I vga-driver.py <monitor socket> <steps file>
import os, base64, re, socket, subprocess, sys, time, zlib

mon = steps = shot = None  # set from the command line in main()

def cmd(c):
    s = socket.socket(socket.AF_UNIX); s.connect(mon); s.settimeout(5)
    try:
        s.recv(4096)
    except Exception:
        pass
    s.sendall((c + "\n").encode()); time.sleep(0.3)
    try:
        s.recv(65536)
    except Exception:
        pass
    s.close()

guards = []

# Screens are the vendor's output, so CI logs never show them (nothing
# copied from a vendor's software goes into certpush, its pull requests or
# its CI logs). CERTPUSH_SCREEN_DEBUG=1 shows them when run by hand, off CI.
SHOW = os.environ.get("CERTPUSH_SCREEN_DEBUG") == "1" and not os.environ.get("CI")

def shown(t):
    if SHOW:
        return t
    return "(%d lines of screen text, not printed)" % len([l for l in t.splitlines() if l.strip()])

def dump():
    # The last screen as compressed base64 PNG, for reading a screen that
    # OCR can't, only with CERTPUSH_SCREEN_DEBUG off CI.
    if not SHOW:
        return
    try:
        data = base64.b64encode(zlib.compress(open(shot, "rb").read(), 9)).decode()
        print("----- screen png (zlib, base64) begin")
        for i in range(0, len(data), 120):
            print(data[i:i + 120])
        print("----- screen png end")
    except OSError:
        pass

def highlighted(path=None):
    # The text of the highlighted row of a dialog menu: the pixel rows where
    # the selection bar's colour, next to the dialog's grey, covers more than
    # a sixth of the screen's width. Reads a fresh screendump, or the PNG at path (tests).
    if path is None:
        cmd("screendump %s -f png" % shot); time.sleep(0.5)
    shot_ = path or shot
    w, h = map(int, subprocess.run(["identify", "-format", "%w %h", shot_], capture_output=True, text=True).stdout.split())
    raw = subprocess.run(["convert", shot_, "-depth", "8", "rgb:-"], capture_output=True).stdout
    px = lambda x, y: raw[3 * (y * w + x):3 * (y * w + x) + 3]
    # The bar is the backdrop's blue (bsddialog's default); the dialog's grey
    # is the colour at the screen's centre.
    bars, grey = {px(2, h - 3), bytes.fromhex("0000a8")}, px(w // 2, h // 2)
    rows, xs = [], []
    for y in range(h):
        # bsddialog draws the bar in pieces (tag, then name, with grey
        # between), so add up every bar run that has grey on both sides.
        x, total, runs = 0, 0, []
        while x < w:
            if px(x, y) in bars and px(x, y) != grey:
                x0, c = x, px(x, y)
                while x < w and px(x, y) == c:
                    x += 1
                # Runs of 16 pixels or more only: blue text on grey makes
                # short runs, the bar long ones.
                if x - x0 >= 16 and x0 > 0 and x < w and \
                        (px(x0 - 1, y) == grey or px(x, y) == grey):
                    total += x - x0
                    runs += [x0, x]
            else:
                x += 1
        if total > w // 6:
            rows.append(y); xs += runs
    if not rows:
        return ""
    # Only the bar itself: white text on the bar's blue, made black on white.
    y0, y1, x0, x1 = rows[0], rows[-1], min(xs), max(xs)
    crop = shot_ + ".sel.png"
    subprocess.run(["convert", shot_, "-crop", "%dx%d+%d+%d" % (x1 - x0, y1 - y0 + 1, x0, y0),
                    "-bordercolor", "#0000a8", "-border", "6", "-resize", "300%",
                    "-colorspace", "Gray", "-normalize", "-negate", "-threshold", "50%", crop], capture_output=True)
    return subprocess.run(["tesseract", crop, "-", "--psm", "7"], capture_output=True, text=True).stdout

def fail(code, text):
    print(text); dump(); sys.stdout.flush(); sys.exit(code)

def screen():
    t = read()
    for rx, msg in guards:
        if re.search(rx, t, re.I | re.S):
            fail(2, "guard: %s; screen: %s" % (msg, shown(t)))
    return t

def read():
    cmd("screendump %s -f png" % shot); time.sleep(0.5)
    # Text-mode screens are small and coloured: enlarge, grey and sharpen
    # them so OCR reads menus and buttons.
    big = shot + ".big.png"
    subprocess.run(["convert", shot, "-resize", "300%", "-colorspace", "Gray", "-normalize", "-negate", "-threshold", "55%", big], capture_output=True)
    r = subprocess.run(["tesseract", big, "-", "--psm", "6"], capture_output=True, text=True)
    # Light-on-dark consoles (ESXi's) read better without the threshold:
    # match against both readings.
    plain = shot + ".plain.png"
    subprocess.run(["convert", shot, "-resize", "200%", "-colorspace", "Gray", "-normalize", plain], capture_output=True)
    r2 = subprocess.run(["tesseract", plain, "-", "--psm", "6"], capture_output=True, text=True)
    return r.stdout + "\n=====\n" + r2.stdout

KEYS = {" ": "spc", "-": "minus", ".": "dot", "/": "slash", ":": "shift-semicolon", "_": "shift-minus",
        "=": "equal", ",": "comma", ";": "semicolon", "'": "apostrophe", '"': "shift-apostrophe",
        "|": "shift-backslash", ">": "shift-dot", "<": "shift-comma", "&": "shift-7", "$": "shift-4",
        "(": "shift-9", ")": "shift-0", "*": "shift-8", "+": "shift-equal", "@": "shift-2", "#": "shift-3"}
def typ(t):
    for ch in t:
        k = KEYS.get(ch) or (("shift-" + ch.lower()) if ch.isupper() else ch)
        # Some consoles (ESXi's) drop keys sent faster than this.
        cmd("sendkey %s 100" % k); time.sleep(0.2)

def main():
    global mon, steps, shot
    mon, steps = sys.argv[1], sys.argv[2]
    shot = mon + ".png"
    lines = [l.strip() for l in open(steps)]
    pc = 0
    while pc < len(lines):
        n, line = pc + 1, lines[pc]
        pc += 1
        if not line or line.startswith("#"):
            continue
        op, _, arg = line.partition(" ")
        if op == "label":
            continue
        if op == "end":
            sys.exit(0)
        if op == "failed":
            fail(1, "step %d: %s" % (n, arg or "failed"))
        if op == "goto":
            rx, _, label = arg.partition(" ")
            if re.search(rx, screen(), re.I | re.S):
                pc = lines.index("label " + label)
            continue
        if op == "expect":
            end = time.time() + 600
            while True:
                t = screen()
                if re.search(arg, t, re.I | re.S):
                    break
                if time.time() > end:
                    fail(1, "step %d: timed out waiting for %r; screen: %s" % (n, arg, shown(t)))
                time.sleep(5)
        elif op == "keys":
            for k in arg.split():
                # "sendkey spc" with an explicit hold time, which some text UIs need
                cmd("sendkey %s 200" % k); time.sleep(0.5)
        elif op == "type":
            typ(arg)
        elif op == "sleep":
            time.sleep(float(arg))
        elif op == "show":
            print("----- screen at step %d: %s" % (n, shown(screen())))
        elif op == "ifmatch":
            # ifmatch <regex> <keys...>: press the keys only while the screen
            # still matches, up to three times
            rx, _, ks = arg.partition(" ")
            for _ in range(3):
                if not re.search(rx, screen(), re.I | re.S):
                    break
                for k in ks.split():
                    cmd("sendkey %s 200" % k); time.sleep(0.5)
                time.sleep(2)
        elif op == "guard":
            rx, _, msg = arg.partition(" ")
            guards.append((rx, msg))
        elif op == "watch":
            secs, _, rx = arg.partition(" ")
            end, last = time.time() + float(secs), None
            while True:
                t = screen()
                if t != last:
                    print("----- screen at step %d (%ds left): %s" % (n, end - time.time(), shown(t)))
                    sys.stdout.flush(); last = t
                if re.search(rx, t, re.I | re.S):
                    break
                if time.time() > end:
                    fail(1, "step %d: timed out waiting for %r" % (n, rx))
                time.sleep(15)
        elif op == "seek":
            mx, _, rest = arg.partition(" ")
            key, _, rx = rest.partition(" ")
            for i in range(int(mx) + 1):
                row = highlighted()
                print("highlighted: %s" % (row.strip() if SHOW else "(not printed)")); sys.stdout.flush()
                if re.search(rx, row, re.I):
                    break
                if i == int(mx):
                    fail(1, "step %d: no highlighted row reads %r" % (n, rx))
                cmd("sendkey %s 200" % key); time.sleep(1)
        elif op == "stopif":
            rx, _, msg = arg.partition(" ")
            if re.search(rx, screen(), re.I | re.S):
                fail(2, "step %d: %s" % (n, msg))
        sys.stdout.flush()


if __name__ == "__main__":
    main()
