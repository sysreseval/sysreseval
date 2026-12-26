#!/usr/bin/env python3
"""The support desk of the web access-control lab (``lab/sre/_DRAFT_misc/web-attacks2.py``).

Two web flaws of that lab need a **real logged-in victim**, not a shell client: cross-site request
forgery (part 3) and session fixation (part 6).  A ``curl`` cannot show either — ``SameSite`` and a
session cookie's cross-site behaviour are browser policies.  So one hidden machine, ``support``, runs
a help desk:

- a small HTTP server (the standard library alone) serves a *contact the support team* page where a
  visitor pastes a link; the link goes into a queue;
- a worker drives ``firefox-esr --headless`` as the support agent — an ordinary user who is signed in
  on the shops — to open the queued links.  The agent's browser carries the agent's session cookies,
  so a page that auto-submits a cross-site form acts **as the agent**, and a link that plants a
  session id fixes the agent's session on it.

The browser runs **only while a ticket is waiting** (an idle project pays no browser memory).  The
grading never depends on it: the solve states apply the repairs and the typed attack values come from
the lab's drawn secrets; the browser is only how a real student obtains those values.

Nothing here is a secret store: ``support`` holds no answer of the lab.  The agent authenticates to
each shop by the help desk's own address (an internal ``desk-login`` endpoint that trusts that one
address), so no password lives on this machine either.
"""
from typing import Dict, List, Sequence

# where the desk lives on the machine
DESK_DIR = "/var/lib/support-desk"
QUEUE_FILE = f"{DESK_DIR}/queue"          # one submitted URL per line (most recent last)
SEEN_FILE = f"{DESK_DIR}/seen"            # the tickets already shown as handled
PROFILE = f"{DESK_DIR}/profile"           # the agent's Firefox profile (its cookies persist here)
DESK_LOG = "/var/log/support-desk.log"
DESK_PROGRAM = "/usr/local/sbin/support-desk"
DESK_PORT = 80
#: the browser is opened again for the standing tickets at most this often
CYCLE_SECONDS = 20
#: a single page load is given this long (Firefox does not exit after loading a URL on the command
#: line; it is killed) — enough for a cold start plus the page's onload script
LOAD_SECONDS = 14
#: at most this many of the most recent tickets are opened each cycle (a bound on the browser runs)
MAX_TICKETS = 3


def firefox_prefs() -> str:
    """The agent profile's ``user.js``.  ``sameSite.laxByDefault = false`` makes a session cookie
    that carries **no** ``SameSite`` attribute behave as the vulnerable baseline (sent on a
    cross-site request), so that adding the attribute is the clear fix; telemetry and updates are
    off so the headless browser never reaches the network for anything but the lab."""
    return (
        'user_pref("browser.shell.checkDefaultBrowser", false);\n'
        'user_pref("datareporting.policy.dataSubmissionEnabled", false);\n'
        'user_pref("datareporting.healthreport.uploadEnabled", false);\n'
        'user_pref("toolkit.telemetry.enabled", false);\n'
        'user_pref("app.update.enabled", false);\n'
        'user_pref("app.update.auto", false);\n'
        'user_pref("extensions.update.enabled", false);\n'
        'user_pref("network.cookie.sameSite.laxByDefault", false);\n'
        'user_pref("network.captive-portal-service.enabled", false);\n'
        'user_pref("browser.startup.homepage_override.mstone", "ignore");\n'
    )


_DESK_PY = r'''#!/usr/bin/env python3
"""The support desk of a teaching lab: a contact page that queues a link, and a worker that opens
the queued links in the support agent's signed-in headless browser.  Standard library only."""
import html
import os
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DESK_DIR = "@@DESK_DIR@@"
QUEUE_FILE = "@@QUEUE_FILE@@"
SEEN_FILE = "@@SEEN_FILE@@"
PROFILE = "@@PROFILE@@"
PORT = @@PORT@@
CYCLE_SECONDS = @@CYCLE@@
LOAD_SECONDS = @@LOAD@@
MAX_TICKETS = @@MAX@@
# the agent signs in on these shop pages (each trusts this machine's address); visited every cycle
LOGIN_URLS = @@LOGIN_URLS@@

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Novashop support</title></head><body>
<h1>Novashop customer support</h1>
<p>Found a problem on one of our shops?  Paste the exact link and our support team will open it and
take a look.</p>
<form method="post" action="/ticket">
<p><input name="url" size="80" placeholder="http://..."></p>
<p><button>Send to support</button></p>
</form>
<h2>Recently handled</h2>
<ul>@@HANDLED@@</ul>
</body></html>
"""


def _read_lines(path):
    try:
        with open(path) as f:
            return [ln.strip() for ln in f if ln.strip()]
    except OSError:
        return []


def _handled_items():
    items = _read_lines(SEEN_FILE)[-MAX_TICKETS:]
    if not items:
        return "<li>(nothing yet)</li>"
    return "".join(f"<li>{html.escape(u)}</li>" for u in items)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, PAGE.replace("@@HANDLED@@", _handled_items()))
        else:
            self._send(404, "not found\n", "text/plain")

    def do_POST(self):
        if self.path != "/ticket":
            self._send(404, "not found\n", "text/plain")
            return
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode(errors="replace")
        url = urllib.parse.parse_qs(body).get("url", [""])[0].strip()
        ok = url[:7] in ("http://",) or url[:8] == "https://"
        if ok:
            with open(QUEUE_FILE, "a") as f:
                f.write(url + "\n")
        msg = ("Thank you, a support agent will look at your link shortly."
               if ok else "Please paste a full http:// link.")
        self._send(200, "<!doctype html><html><body><p>" + html.escape(msg)
                   + '</p><p><a href="/">back</a></p></body></html>')


def fox(url):
    """Open one URL in the agent's headless browser (killed after the page has loaded)."""
    env = dict(os.environ, HOME=DESK_DIR)
    try:
        subprocess.run(["timeout", str(LOAD_SECONDS), "firefox-esr", "--headless", "--no-remote",
                        "--profile", PROFILE, url], env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass
    for name in ("firefox-esr", "firefox"):
        subprocess.run(["pkill", "-x", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)


def worker():
    while True:
        tickets = _read_lines(QUEUE_FILE)[-MAX_TICKETS:]
        if tickets:
            # a link that plants a session id must be opened before the agent signs in; a page that
            # rides the agent's session must be opened after.  Open the tickets, sign in, open again.
            for url in tickets:
                fox(url)
            for url in LOGIN_URLS:
                fox(url)
            for url in tickets:
                fox(url)
            seen = _read_lines(SEEN_FILE)
            for url in tickets:
                if url not in seen:
                    seen.append(url)
            with open(SEEN_FILE, "w") as f:
                f.write("\n".join(seen[-50:]) + "\n")
        time.sleep(CYCLE_SECONDS)


def main():
    os.makedirs(DESK_DIR, exist_ok=True)
    threading.Thread(target=worker, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
'''


def desk_program(login_urls: Sequence[str]) -> str:
    """The support-desk program (stdlib only), with the agent's sign-in URLs baked in."""
    urls = "[" + ", ".join(repr(str(u)) for u in login_urls) + "]"
    mapping = {
        "DESK_DIR": DESK_DIR, "QUEUE_FILE": QUEUE_FILE, "SEEN_FILE": SEEN_FILE, "PROFILE": PROFILE,
        "PORT": str(DESK_PORT), "CYCLE": str(CYCLE_SECONDS), "LOAD": str(LOAD_SECONDS),
        "MAX": str(MAX_TICKETS), "LOGIN_URLS": urls,
    }
    text = _DESK_PY
    for key, value in mapping.items():
        text = text.replace(f"@@{key}@@", value)
    return text


def install_desk(net_scheme, machine: str, login_urls: Sequence[str], step: int = 1) -> None:
    """Write the desk program and the agent's Firefox profile on *machine* and start the desk with
    ``setsid`` (the machine has no init of its own; the browser is spawned by the worker only when a
    ticket waits)."""
    net_scheme.file(machine, DESK_PROGRAM, desk_program(login_urls), permissions=0o755, step=step)
    net_scheme.cmd(machine, f"mkdir -p {PROFILE}", step=step)
    net_scheme.file(machine, f"{PROFILE}/user.js", firefox_prefs(), step=step)
    net_scheme.cmd(machine, f": > {QUEUE_FILE}; : > {SEEN_FILE}", step=step)
    net_scheme.cmd(machine, f"HOME={DESK_DIR} setsid -f {DESK_PROGRAM} "
                            f">{DESK_LOG} 2>&1 < /dev/null", step=step)


def submit_ticket_cmd(desk_ip: str, url: str) -> str:
    """A ``curl`` that submits *url* to the desk at *desk_ip* (what a student does from ``attacker``,
    and what a solve state does to exercise the agent)."""
    import shlex
    return (f"curl -s -o /dev/null --max-time 10 --data-urlencode {shlex.quote('url=' + url)} "
            f"http://{desk_ip}/ticket")
