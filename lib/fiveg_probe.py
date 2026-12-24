#!/usr/bin/env python3
"""The phones of the 5G core lab (lab/sre/_DRAFT_misc/5g-core.py), copied to its hidden machines as
/usr/local/sbin/sre-5g-probe by lib/fiveg.py.  Standard library only; UERANSIM does the radio and the NAS.

    sre-5g-probe attach SPEC [NAME...]     attach the phones of SPEC afresh (all, or those named), one JSON
                                           line: what each got (registration, sessions, checks)
    sre-5g-probe bench SPEC ADDRESS PORT   the same over HTTP for who provisions the subscribers:
                                           GET /  lists the phones, GET /<name> attaches one and reports
    sre-5g-probe beacon SPEC               a phone that stays attached and asks URL every PERIOD seconds,
                                           attached again when its session is lost and every LIFETIME seconds
    sre-5g-probe dn ADDRESS PORT WORD      a data network: every GET is answered WORD and the address it came
                                           from
    sre-5g-probe gnb CONFIG NODE           a gNB that is started again until its NG Setup succeeds, and whenever
                                           it loses its AMF (nr-gnb tries its AMF once, and stays without it)

SPEC is a JSON file: {"timeout": 8, "phones": [{"name", "imsi", "config" (the UERANSIM file), "checks":
[{"type": "ping", "dnn", "target"} | {"type": "http", "dnn", "url"}]}]} and, for the beacon, "url", "period",
"lifetime".  Runs of ``attach`` and ``bench`` never overlap (a lock): they use the same phones.

Each phone is one nr-ue process, and the phones of a run get their sessions in the same millisecond.  nr-ue
protects the set-up of its TUN devices against its own threads only: two processes picked the same device name
(the first free ``uesimtunN``), or the same id for their route tables (the first id /etc/iproute2/rt_tables
lacks), and the second one then failed to add its default route, for good.  So a phone has a device prefix of
its own (``tunName``: ``sim1_0`` for the first session of the phone sim1) and the ids of its route tables are
written before it starts, under a lock.  The names of the phones of one machine must therefore differ in their
first 11 characters.
"""
import fcntl
import json
import os
import re
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

RUN_DIR = "/run/sre-5g"
LOCK_FILE = RUN_DIR + "/lock"
RT_TABLES = "/etc/iproute2/rt_tables"
RT_LOCK = RUN_DIR + "/rt_tables.lock"
TABLE_PREFIX = "rt_"  # nr-ue names the route table of a TUN device rt_<device>
FIRST_TABLE = 1000    # as nr-ue: the ids below are the system's
NR_UE = "/usr/local/bin/nr-ue"
NR_CLI = "/usr/local/bin/nr-cli"
SETTLE = 3.0          # seconds without a new session after the registration before the phone is read
PING_TRIES = 4

REGISTERED = "Initial Registration is successful"
SESSION_UP = re.compile(r"PDU Session establishment is successful PSI\[(\d+)\]")
TUN_UP = re.compile(r"TUN interface\[([\w.-]+), ([0-9.]+)\] is up")
REFUSED = re.compile(r"Initial Registration failed \[([A-Z0-9_]+)\]|(Authentication Reject) received"
                     r"|\[error\] (Registration [Rr]eject[^\[]*\[?[A-Z0-9_]*)")
SESSION_REFUSED = re.compile(r"PDU Session Establishment Reject|PDU session establishment.*(?:fail|reject)", re.I)
ERROR = re.compile(r"\[(?:error|warning)\] (.*)")


def run(command, timeout=6):
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        return done.returncode, (done.stdout + done.stderr).strip()
    except (subprocess.TimeoutExpired, OSError) as exc:
        return -1, str(exc)


def load(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def tun_prefix(name):
    """The prefix of the TUN devices of a phone (nr-ue takes 1 to 12 characters and appends a number)."""
    return re.sub(r"\W", "_", name)[:11] + "_"


def table_entries(text):
    """``(ids, names)`` of the lines of rt_tables."""
    ids, names = set(), set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0].isdigit():
            ids.add(int(fields[0]))
            names.add(fields[1])
    return ids, names


def new_table_lines(text, tables):
    """What to append to rt_tables so that every table of *tables* has an id of its own."""
    ids, names = table_entries(text)
    lines, next_id = [], FIRST_TABLE
    for table in tables:
        if table in names:
            continue
        while next_id in ids:
            next_id += 1
        ids.add(next_id)
        names.add(table)
        lines.append(f"{next_id}\t{table}\n")
    if lines and text and not text.endswith("\n"):
        lines.insert(0, "\n")
    return "".join(lines)


def reserve_tables(tables, path=RT_TABLES, lock_path=RT_LOCK):
    with open(lock_path, "w", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
        except OSError:
            text = ""
        added = new_table_lines(text, tables)
        if added:
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(added)


def rules_of(text, prefix):
    """``(address, table)`` of the lines of ``ip rule show`` that look up a route table of a device prefix."""
    return re.findall(r"from (\S+) lookup (" + re.escape(TABLE_PREFIX + prefix) + r"\d+)\s*$", text, re.M)


def with_tun_name(config, prefix):
    """The UERANSIM file of a phone with the prefix of its TUN devices, unless the file names one."""
    if re.search(r"^tunName:", config, re.M):
        return config
    return config.rstrip("\n") + f"\ntunName: '{prefix}'\n"


class Phone:
    def __init__(self, spec):
        self.spec = spec
        self.name = spec["name"]
        self.prefix = tun_prefix(self.name)
        self.node = "imsi-" + spec["imsi"]
        self.base = os.path.join(RUN_DIR, self.name)
        self.process = None
        self.started = 0.0
        self.last_event = 0.0
        self.seen = 0

    # ---- life

    def start(self):
        self._kill_former()
        self.forget_rules()
        reserve_tables([f"{TABLE_PREFIX}{self.prefix}{index}"
                        for index in range(max(1, wanted_sessions(self.spec)))])
        with open(self.base + ".yaml", "w", encoding="utf-8") as handle:
            handle.write(with_tun_name(self.spec["config"], self.prefix))
        log = open(self.base + ".log", "w", encoding="utf-8")
        self.process = subprocess.Popen([NR_UE, "-c", self.base + ".yaml"], stdout=log, stderr=subprocess.STDOUT,
                                        stdin=subprocess.DEVNULL, start_new_session=True)
        log.close()
        with open(self.base + ".pid", "w", encoding="utf-8") as handle:
            handle.write(str(self.process.pid))
        self.started = self.last_event = time.monotonic()

    def _kill_former(self):
        try:
            with open(self.base + ".pid", encoding="utf-8") as handle:
                pid = int(handle.read().strip())
            with open(f"/proc/{pid}/cmdline", "rb") as handle:
                if b"nr-ue" in handle.read():
                    os.kill(pid, 9)
                    time.sleep(0.2)
        except (OSError, ValueError):
            pass

    def forget_rules(self):
        """nr-ue leaves the rule of a session behind (``from <its address> lookup <its table>``): one per
        address the phone ever had."""
        rc, text = run(["ip", "rule", "show"])
        for address, table in rules_of(text, self.prefix):
            run(["ip", "rule", "del", "from", address, "lookup", table])

    def stop(self):
        if self.process is None:
            return
        if self.process.poll() is None:
            if self.registered():
                run(["timeout", "2", NR_CLI, self.node, "-e", "deregister switch-off"], timeout=3)
                time.sleep(0.3)
            self.process.terminate()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2)
        self.process = None
        self.forget_rules()
        try:
            os.unlink(self.base + ".pid")
        except OSError:
            pass

    # ---- what the log says

    def log(self):
        try:
            with open(self.base + ".log", encoding="utf-8", errors="replace") as handle:
                return handle.read()
        except OSError:
            return ""

    def registered(self):
        return REGISTERED in self.log()

    def refusal(self):
        m = REFUSED.search(self.log())
        return next((g for g in m.groups() if g), "refused") if m else ""

    def sessions_up(self):
        return len(SESSION_UP.findall(self.log()))

    def settled(self, wanted):
        """True once nothing more is expected of this phone."""
        text = self.log()
        if len(text) != self.seen:
            self.seen = len(text)
            self.last_event = time.monotonic()
        if self.process is None or self.process.poll() is not None or REFUSED.search(text):
            return True
        if REGISTERED not in text:
            return False
        if len(TUN_UP.findall(text)) >= wanted:
            return True
        return time.monotonic() - self.last_event > SETTLE

    # ---- the result

    def sessions(self):
        rc, text = run(["timeout", "3", NR_CLI, self.node, "-e", "ps-list"])
        out, current = [], None
        for line in text.splitlines():
            head = re.match(r"PDU Session\s*(\d+):", line)
            if head:
                current = {"id": int(head.group(1))}
                out.append(current)
                continue
            if current is None:
                continue
            key, _, value = line.strip().partition(":")
            value = value.strip()
            if key == "state":
                current["active"] = value == "PS-ACTIVE"
            elif key == "apn":
                current["dnn"] = value
            elif key == "address":
                current["address"] = None if value == "null" else value
            elif key in ("sst", "sd"):
                current[key] = None if value == "null" else int(value, 0)
            elif key == "ambr":
                m = re.match(r"up\[(\d+)Kb/s\] down\[(\d+)Kb/s\]", value)
                if m:
                    current["ambr_up"], current["ambr_down"] = int(m.group(1)), int(m.group(2))
        devices = {address: device for device, address in TUN_UP.findall(self.log())}
        for session in out:
            session["device"] = devices.get(session.get("address"), "")
            if session.get("sd") is not None:
                session["sd"] = f"{session['sd']:06x}"
        return out

    def check(self, check, sessions):
        session = next((s for s in sessions if s.get("dnn") == check.get("dnn") and s.get("active")
                        and s.get("device")), None)
        if session is None:
            return {**check, "ok": False, "output": "no session"}
        if check["type"] == "ping":
            # the downlink half of a session is set a moment after the phone has its address: one answer among
            # a few tries is enough
            for _ in range(PING_TRIES):
                rc, text = run(["ping", "-c", "1", "-W", "1", "-I", session["device"], check["target"]])
                if rc == 0:
                    break
        else:
            rc, text = run(["curl", "-s", "-S", "-m", "3", "--interface", session["device"], check["url"]])
        return {**check, "ok": rc == 0, "output": text[-300:]}

    def result(self):
        registered = self.registered()
        sessions = self.sessions() if registered else []
        errors = [m.group(1)[:160] for m in map(ERROR.search, self.log().splitlines()) if m]
        return {"imsi": self.spec["imsi"], "registered": registered, "refusal": self.refusal(),
                "sessions": sessions, "errors": errors[-4:],
                "checks": [self.check(c, sessions) for c in self.spec.get("checks", [])]}


def wanted_sessions(spec):
    return len(re.findall(r"^\s+apn:", spec["config"], re.M))


def attach(spec, names=()):
    """Attach the phones of *spec* together, read what each got, detach them."""
    os.makedirs(RUN_DIR, exist_ok=True)
    phones = [Phone(p) for p in spec["phones"] if not names or p["name"] in names]
    begin = time.monotonic()
    with open(LOCK_FILE, "w", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            for phone in phones:
                phone.start()
            deadline = time.monotonic() + float(spec.get("timeout", 8))
            wanted = {p.name: wanted_sessions(p.spec) for p in phones}
            while time.monotonic() < deadline and not all(p.settled(wanted[p.name]) for p in phones):
                time.sleep(0.2)
            results = {p.name: p.result() for p in phones}
        finally:
            for phone in phones:
                phone.stop()
    return {"phones": results, "elapsed": round(time.monotonic() - begin, 1)}


# ---------------------------------------------------------------------------
# the bench: the same phones for who provisions the subscribers
# ---------------------------------------------------------------------------


def report(name, result):
    lines = [f"phone {name} (IMSI {result['imsi']})"]
    if result["registered"]:
        lines.append("  registration: accepted")
    elif result["refusal"]:
        lines.append(f"  registration: refused ({result['refusal']})")
    else:
        lines.append("  registration: no answer")
    for session in result["sessions"]:
        sd = f" SD {session['sd']}" if session.get("sd") else ""
        asked = f"DNN {session.get('dnn')}, slice SST {session.get('sst')}{sd}"
        if session.get("active"):
            lines.append(f"  session {session['id']}: active, {asked}, address {session.get('address')}, "
                         f"AMBR down {session.get('ambr_down')} kbit/s up {session.get('ambr_up')} kbit/s")
        else:
            lines.append(f"  session {session['id']}: not active (asked: {asked})")
    if result["registered"] and not result["sessions"]:
        lines.append("  session: none")
    for check in result["checks"]:
        if check.get("output") == "no session":
            continue
        if check["type"] == "ping":
            lines.append(f"  ping {check['target']}: " + ("answered" if check["ok"] else "no answer"))
        else:
            lines_got = [line.strip() for line in str(check.get("output") or "").splitlines() if line.strip()]
            answer = " / ".join(lines_got) if check["ok"] else "no answer"
            lines.append(f"  {check['url']}: {answer}")
    for error in result["errors"]:
        lines.append(f"  the phone says: {error}")
    return "\n".join(lines) + "\n"


def bench(spec_path, address, port):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            spec = load(spec_path)
            names = [p["name"] for p in spec["phones"]]
            name = self.path.strip("/").split("?")[0]
            if name in names:
                body = report(name, attach(spec, (name,))["phones"][name])
            elif name == "all":
                results = attach(spec)["phones"]
                body = "".join(report(n, results[n]) for n in names)
            else:
                body = ("The test phones of the operator. Each request attaches a phone afresh and tells what it "
                        "got.\n" + "".join(f"  GET /{n}\n" for n in names) + "  GET /all\n")
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    ThreadingHTTPServer((address, int(port)), Handler).serve_forever()


# ---------------------------------------------------------------------------
# the beacon: a phone that stays attached and talks
# ---------------------------------------------------------------------------


def beacon(spec_path):
    os.makedirs(RUN_DIR, exist_ok=True)
    while True:
        spec = load(spec_path)
        phone = Phone(spec["phones"][0])
        device = ""
        try:
            phone.start()
            deadline = time.monotonic() + float(spec.get("timeout", 8))
            while time.monotonic() < deadline and not phone.settled(1):
                time.sleep(0.2)
            sessions = phone.sessions() if phone.registered() else []
            device = next((s["device"] for s in sessions if s.get("active") and s.get("device")), "")
            end = time.monotonic() + float(spec.get("lifetime", 60))
            failures = 0
            while device and time.monotonic() < end and failures < 3:
                rc, _ = run(["curl", "-s", "-m", "2", "--interface", device, spec["url"]])
                failures = 0 if rc == 0 else failures + 1
                time.sleep(float(spec.get("period", 4)))
        finally:
            phone.stop()
        time.sleep(4 if device else 8)


# ---------------------------------------------------------------------------
# a data network
# ---------------------------------------------------------------------------


def data_network(address, port, word):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            data = f"{word}\nclient {self.client_address[0]}\n".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    ThreadingHTTPServer((address, int(port)), Handler).serve_forever()


# ---------------------------------------------------------------------------
# a gNB that keeps asking for its AMF
# ---------------------------------------------------------------------------

NR_GNB = "/usr/local/bin/nr-gnb"


def gnb_connected(node):
    """True when the gNB has an AMF in the state CONNECTED.  Its ``status`` is no proof: ``is-ngap-up`` stays
    true after the AMF went away."""
    rc, text = run(["timeout", "2", NR_CLI, node, "-e", "amf-list"], timeout=3)
    for amf in re.findall(r"id:\s*(\d+)", text):
        rc, info = run(["timeout", "2", NR_CLI, node, "-e", "amf-info " + amf], timeout=3)
        if "state: CONNECTED" in info:
            return True
    return False


def gnb(config, node):
    while True:
        process = subprocess.Popen([NR_GNB, "-c", config], stdin=subprocess.DEVNULL)
        misses = 0
        while process.poll() is None and misses < 2:
            time.sleep(3)
            misses = 0 if gnb_connected(node) else misses + 1
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
        time.sleep(2)


def main(argv):
    if len(argv) >= 3 and argv[1] == "attach":
        print(json.dumps(attach(load(argv[2]), tuple(argv[3:])), sort_keys=True))
    elif len(argv) == 5 and argv[1] == "bench":
        bench(argv[2], argv[3], argv[4])
    elif len(argv) == 3 and argv[1] == "beacon":
        beacon(argv[2])
    elif len(argv) == 5 and argv[1] == "dn":
        data_network(argv[2], argv[3], argv[4])
    elif len(argv) == 4 and argv[1] == "gnb":
        gnb(argv[2], argv[3])
    else:
        sys.stderr.write(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
