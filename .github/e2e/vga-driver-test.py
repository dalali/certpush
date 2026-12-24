# Checks vga-driver.py's reading of the highlighted menu row on drawn
# screens shaped like the Netgate installer's version menu (blue backdrop,
# grey dialog, blue selection bar), including a reordered menu and a bar on
# a pfSense Plus row. Needs ImageMagick and tesseract.
# Usage: python3 -I vga-driver-test.py
import importlib.util, os, re, subprocess, sys, tempfile

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("driver", os.path.join(here, "vga-driver.py"))
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)

CE = r"pfSense\s*CE\s*2\.9\.2(?![0-9.])"
ROW_H, TOP, LEFT, RIGHT = 16, 90, 60, 660

def screen(path, rows, bar):
    # rows: menu lines; bar: index of the highlighted line, or None.
    args = ["convert", "-size", "720x400", "xc:#0000a8", "-fill", "#a8a8a8",
            "-draw", "rectangle %d %d %d %d" % (LEFT, TOP - 30, RIGHT, TOP + ROW_H * len(rows) + 30),
            "-font", "DejaVu-Sans-Mono", "-pointsize", "13"]
    # Like the installer: tag and name in two columns, and on the highlighted
    # row a bar under each, with grey between them.
    for i, text in enumerate(rows):
        y = TOP + i * ROW_H
        tag, name = text.split(" ", 1)
        if i == bar:
            args += ["-fill", "#0000a8",
                     "-draw", "rectangle %d %d %d %d" % (LEFT + 110, y, LEFT + 215, y + ROW_H - 1),
                     "-draw", "rectangle %d %d %d %d" % (LEFT + 230, y, LEFT + 470, y + ROW_H - 1),
                     "-fill", "white"]
        else:
            args += ["-fill", "black"]
        args += ["-draw", "text %d %d '%s'" % (LEFT + 114, y + 12, tag),
                 "-draw", "text %d %d '%s'" % (LEFT + 234, y + 12, name)]
    subprocess.run(args + [path], check=True)

# Made-up rows in the same two-column shape; only the CE 2.9.2 row is what
# the real installer steps look for.
menu = ["r01-90_1_0 pfSense+ 90.1.0 (current)", "r02-89_7_0 pfSense+ 89.7.0",
        "r03-89_1_0 pfSense+ 89.1.0", "r05-2_9_2 pfSense CE 2.9.2 (current)",
        "r06-2_7_9 pfSense CE 2.7.9", "r07-2_9_20 pfSense CE 2.9.20"]
reordered = [menu[3], menu[0], menu[4], menu[1], menu[2]]
cases = [
    ("bar on CE 2.9.2", menu, 3, True),
    ("bar on a Plus row", menu, 0, False),
    ("bar on CE 2.7.9", menu, 4, False),
    ("reordered, bar on CE 2.9.2", reordered, 0, True),
    ("reordered, bar on a Plus row", reordered, 1, False),
    ("bar on CE 2.9.20", menu, 5, False),
    ("no bar", menu, None, False),
]
bad = 0
with tempfile.TemporaryDirectory() as d:
    for name, rows, bar, want in cases:
        p = os.path.join(d, "s.png")
        screen(p, rows, bar)
        got = driver.highlighted(p)
        ok = bool(re.search(CE, got, re.I)) == want
        print("%s %s: read %r" % ("ok  " if ok else "FAIL", name, got.strip()))
        bad += not ok
sys.exit(1 if bad else 0)
