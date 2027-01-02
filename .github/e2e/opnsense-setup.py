#!/usr/bin/env python3
"""Sets up a fresh OPNsense (factory settings, root/opnsense) for the
end-to-end test the way an administrator would in the web GUI:

1. signs in and makes an API key for root (System > Access > Users);
2. imports a self-signed certificate described "certpush"
   (System > Trust > Certificates);
3. selects it for the web GUI (System > Settings > Administration), the
   one-time step certpush's README asks for.

Prints shell lines KEY=... SECRET=... for the caller.
Usage: opnsense-setup.py https://127.0.0.1:8443 cert.pem key.pem
"""
import base64
import functools
import html.parser
import http.client
import http.cookiejar
import json
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

def request(base, opener, method, path, data=None, headers=None):
    h = dict(headers or {})
    body = None
    if data is not None:
        if isinstance(data, (dict, list)) and h.get("Content-Type") == "application/json":
            body = json.dumps(data).encode()
        elif isinstance(data, list):
            body = urllib.parse.urlencode([tuple(f) for f in data]).encode()
            h.setdefault("Content-Type", "application/x-www-form-urlencoded")
        else:
            body = data
    r = urllib.request.Request(base + path, data=body, method=method, headers=h)
    with opener.open(r, timeout=60) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")


class Forms(html.parser.HTMLParser):
    """Collects, for each POST form, the fields a browser would submit."""

    def __init__(self):
        super().__init__()
        self.forms = []
        self.fields = None
        self.select = None
        self.options = []  # [value, text, selected]
        self.opt = None

    def handle_starttag(self, tag, a):
        a = dict(a)
        if tag == "form" and (a.get("method") or "").lower() == "post":
            self.fields = []
            self.forms.append(self.fields)
            return
        if self.fields is None:
            return
        if tag == "input" and a.get("name"):
            t = (a.get("type") or "text").lower()
            if t in ("checkbox", "radio"):
                if "checked" in a:
                    self.fields.append([a["name"], a.get("value") or "on"])
            elif t not in ("submit", "button", "image", "file"):
                self.fields.append([a["name"], a.get("value") or ""])
        elif tag == "select" and a.get("name"):
            self.select = a["name"]
            self.options = []
        elif tag == "option" and self.select is not None:
            self.opt = [a.get("value"), "", "selected" in a]
        elif tag == "textarea" and a.get("name"):
            self.fields.append([a["name"], ""])

    def handle_data(self, d):
        if self.opt is not None:
            self.opt[1] += d

    def handle_endtag(self, tag):
        if tag == "option" and self.opt is not None:
            if self.opt[0] is None:
                self.opt[0] = self.opt[1].strip()
            self.options.append(self.opt)
            self.opt = None
        elif tag == "select" and self.select is not None:
            if self.fields is not None:
                for v, t, sel in self.options:
                    if sel:
                        self.fields.append([self.select, v])
                self.fields.append(["__options__" + self.select, json.dumps([[v, t.strip()] for v, t, _ in self.options])])
            self.select = None
        elif tag == "form":
            self.fields = None


def form(page, having=None):
    p = Forms()
    p.feed(page)
    for f in p.forms:
        if having is None or any(n == having or n == "__options__" + having for n, _ in f):
            return f
    return []


def save_rejected(page):
    class Alerts(html.parser.HTMLParser):
        rejected = False

        def handle_starttag(self, tag, attrs):
            classes = dict(attrs).get("class") or ""
            self.rejected |= "alert-danger" in classes.split()

    alerts = Alerts()
    alerts.feed(page)
    return alerts.rejected


def save_settings(req, fields):
    """Allow only a transport reset or EOF while the GUI restarts."""
    try:
        status, page = req("POST", "/system_advanced_admin.php", fields)
    except urllib.error.HTTPError:
        # HTTPError subclasses URLError; never treat an HTTP refusal as a reset.
        sys.exit("save settings rejected")
    except Exception as e:
        reason = e.reason if isinstance(e, urllib.error.URLError) else e
        if not isinstance(reason, (ConnectionResetError, http.client.RemoteDisconnected,
                                   http.client.IncompleteRead, ssl.SSLEOFError)):
            sys.exit("save settings failed")
        if isinstance(reason, http.client.IncompleteRead) and save_rejected(reason.partial.decode("utf-8", "replace")):
            sys.exit("save settings rejected")
        # A lost response is not evidence of success. Read back the exact leaf.
        print("save settings response interrupted; checking certificate", file=sys.stderr)
        return
    if not 200 <= status < 300 or save_rejected(page):
        sys.exit("save settings rejected")


def wait_selected_certificate(base, cert, timeout=120, interval=2):
    """Poll the local GUI for the exact imported leaf, allowing a restart."""
    url = urllib.parse.urlsplit(base)
    if url.scheme != "https" or not url.hostname:
        sys.exit("invalid web GUI address")
    expected = ssl.PEM_cert_to_DER_cert(cert)
    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls_context.check_hostname = False
    tls_context.verify_mode = ssl.CERT_NONE
    deadline = time.monotonic() + timeout
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            with socket.create_connection((url.hostname, url.port or 443), timeout=min(5, remaining)) as conn:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                conn.settimeout(min(5, remaining))
                with tls_context.wrap_socket(conn, server_hostname=url.hostname) as tls:
                    if tls.getpeercert(binary_form=True) == expected and time.monotonic() <= deadline:
                        return
        except (ConnectionRefusedError, ConnectionResetError, TimeoutError, ssl.SSLEOFError):
            # During the restart the listener might be absent or interrupted.
            pass
        except OSError:
            sys.exit("web GUI TLS certificate readback failed")
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(interval, remaining))
    sys.exit("selected web GUI certificate was not confirmed before timeout")


def main(argv):
    base, certfile, keyfile = argv
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(jar),
        urllib.request.ProxyHandler({}),
    )
    req = functools.partial(request, base, opener)

    # 1. Sign in, then make an API key for root.
    for i in range(60):
        try:
            _, page = req("GET", "/")
            break
        except Exception:  # noqa: BLE001
            print("waiting for the web GUI", file=sys.stderr)
            time.sleep(5)
    else:
        sys.exit("web GUI did not come up")
    fields = [f for f in form(page, "usernamefld") if not f[0].startswith("__options__")]
    fields = [f for f in fields if f[0] not in ("usernamefld", "passwordfld")]
    fields += [["usernamefld", "root"], ["passwordfld", "opnsense"], ["login", "1"]]
    _, page = req("POST", "/", fields)
    if "logout" not in page.lower():
        sys.exit("sign-in failed")
    _, page = req("GET", "/ui/core/dashboard")
    m = re.search(r'X-CSRFToken",\s*"([^"]+)"', page)
    if not m:
        sys.exit("no CSRF token on the dashboard")
    csrf = m.group(1)
    _, out = req("POST", "/api/auth/user/add_api_key/root", {}, {"X-CSRFToken": csrf, "Content-Type": "application/json"})
    k = json.loads(out)
    if k.get("result") != "ok":
        sys.exit("add API key failed")
    auth = {"Authorization": "Basic " + base64.b64encode(f"{k['key']}:{k['secret']}".encode()).decode(), "Content-Type": "application/json"}

    # 2. The certificate the web GUI starts with, described "certpush".
    with open(certfile, encoding="ascii") as f:
        cert = f.read()
    with open(keyfile, encoding="ascii") as f:
        key = f.read()
    _, out = req("POST", "/api/trust/cert/add", {"cert": {
        "action": "import", "descr": "certpush", "cert_type": "usr_cert", "private_key_location": "firewall",
        "crt_payload": cert, "prv_payload": key, "csr_payload": ""}}, auth)
    if json.loads(out).get("result") != "saved":
        sys.exit("import certificate failed")

    # 3. Select it for the web GUI in System > Settings > Administration.
    _, page = req("GET", "/system_advanced_admin.php")
    fields = form(page, "ssl-certref")
    opts = {}
    for n, v in fields:
        if n.startswith("__options__"):
            opts[n[len("__options__"):]] = json.loads(v)
    refs = [v for v, t in opts.get("ssl-certref", []) if t.startswith("certpush")]
    if not refs:
        sys.exit("no certpush certificate in the web GUI list")
    fields = [f for f in fields if not f[0].startswith("__options__") and f[0] != "ssl-certref"]
    fields += [["ssl-certref", refs[0]], ["Submit", "Save"]]

    save_settings(req, fields)
    wait_selected_certificate(base, cert)
    print(f"KEY={k['key']}")
    print(f"SECRET={k['secret']}")


if __name__ == "__main__":
    try:
        main(sys.argv[1:4])
    except Exception:
        sys.exit("OPNsense setup failed")
