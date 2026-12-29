#!/usr/bin/env python3
"""The grader's Wi-Fi clients, on a hidden machine of a lab (written there by lib/wifi.py, standard library only).

    wifi_probe.py clients SPEC      several clients at once, each with a radio of its own
    wifi_probe.py profile SPEC      whether a client's own file refuses servers it should not trust

SPEC is a JSON object in base64.  Both print one JSON object, whatever happens, and exit with status 0: what the grader reads
is a fact ("this client got in, by this way, and reached this address"), never a mark.

``clients``: {"wait": 12, "clients": [{"name": "good", "radio": "wlan1", "conf": "...", "addresses": ["10.1.0.50/24"],
"ssid": "x", "ping": {"gateway": "10.1.0.1"}, "roam": "02:...", "wait": 6}]}.  Each radio lives in a network namespace of its own, so that two clients
may have addresses of one network without knowing each other.  All of them try to get in; then those that are in ping, all
at once (two guests of one access point can be told to reach each other); a client with ``roam`` is then sent to another
access point.  Everything is stopped at the end, the radios down: a client that waits sends nothing.  A client gives up
before the end of its wait when its network (``ssid``) is in none of two lists of what its radio hears.  The answer also
has these lists, one per client: address, frequency, signal, what the network announces, name.

``profile``: {"file": "/etc/wpa_supplicant/...", "ssid": "...", "identity": "...", "password": "...", "servers":
[{"name": "stranger", "ca": PEM, "cert": PEM, "key": PEM}]}.  The network block of the file is handed to eapol_test, against
an authentication server of this program on the loopback interface: no radio is used, and nothing leaves the machine.
"""
import base64
import concurrent.futures
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

WORK = "/run/wifi-probe"
CONTROL = f"{WORK}/ctl"
SECRET = "loopback"
FIRST_PORT = 18200
FATAL = ("WRONG_KEY", "AUTH_FAILED")
FAST = "FT: Completed successfully"             # in the log of a client that moved without a new handshake
SCANS = 4                                       # lists without its network before a client gives up: a busy host loses some
EVENTS_KEPT = 14
CHANNELS = " ".join(str(2407 + 5 * channel) for channel in range(1, 14))     # a scan of every band takes 5 to 9 s


def run(*args, timeout=10, text=None):
    """(status, output) of a command; -1 when it does not end or does not exist."""
    try:
        done = subprocess.run(args, input=text, stdin=None if text is not None else subprocess.DEVNULL, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, errors="replace")
        return done.returncode, done.stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        return -1, str(e)


def key_values(text):
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


# -- the clients --------------------------------------------------------------------------------------------------------


class Client:
    def __init__(self, spec):
        self.name, self.radio, self.spec = spec["name"], spec["radio"], spec
        self.space = f"probe-{self.radio}"
        self.log = f"{WORK}/{self.radio}.log"
        self.conf = f"{WORK}/{self.radio}.conf"
        self.process = None
        self.rows = {}                          # address -> what was heard of it last
        self.result = {"in": False, "seconds": None, "reason": "", "status": {}, "ping": {}, "scan": [],
                       "events": []}

    def inside(self, *args, **options):
        return run("ip", "netns", "exec", self.space, *args, **options)

    def prepare(self):
        """The radio in its namespace, where it stays from one evaluation to the next."""
        if not os.path.exists(f"/run/netns/{self.space}"):
            run("ip", "netns", "add", self.space)
        if os.path.exists(f"/sys/class/net/{self.radio}/phy80211/name"):
            with open(f"/sys/class/net/{self.radio}/phy80211/name") as f:
                run("iw", "phy", f.read().strip(), "set", "netns", "name", self.space)
        self.inside("ip", "link", "set", "lo", "up")
        self.inside("ip", "addr", "flush", "dev", self.radio)
        for address in self.spec.get("addresses", ()):
            self.inside("ip", "addr", "add", address, "dev", self.radio)
        with open(self.conf, "w") as f:
            f.write(f"ctrl_interface={CONTROL}\nfreq_list={CHANNELS}\n" + self.spec["conf"])
        os.chmod(self.conf, 0o600)
        with contextlib.suppress(OSError):
            os.unlink(self.log)

    def start(self):
        self.process = subprocess.Popen(
            ["ip", "netns", "exec", self.space, "wpa_supplicant", "-d", "-t", "-i", self.radio, "-c", self.conf, "-f", self.log],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def lines(self):
        try:
            with open(self.log, errors="replace") as f:
                return f.read().splitlines()
        except OSError:
            return []

    def cli(self, *args):
        return run("wpa_cli", "-p", CONTROL, "-i", self.radio, *args, timeout=5)[1]

    def heard(self):
        """What the radio hears: [address, MHz, dBm, flags, name] per network."""
        rows = [line.split("\t") for line in self.cli("scan_results").splitlines()[1:]]
        rows = [[row[0], int(row[1]), int(row[2]), row[3], row[4]] for row in rows if len(row) == 5]
        self.rows.update({row[0]: row for row in rows})
        return rows

    def get_in(self, wait):
        """*wait* seconds at most, those of the client itself once it has heard its network: silence is not a refusal."""
        begin, ssid, scans, heard = time.monotonic(), self.spec.get("ssid"), 0, None
        own = self.spec.get("wait", wait)
        while time.monotonic() - begin < wait and (heard is None or time.monotonic() - heard < own):
            status = key_values(self.cli("status"))
            if status.get("wpa_state") == "COMPLETED":
                self.result.update({"in": True, "seconds": round(time.monotonic() - begin, 1), "status": status})
                return
            lines = self.lines()
            refused = next((word for word in FATAL if any(f"reason={word}" in line for line in lines)), "")
            if refused or self.process.poll() is not None:
                self.result["reason"] = refused or "STOPPED"
                break
            done = sum("Scan completed in" in line for line in lines)
            if done > scans and heard is None:
                if not scans:
                    self.cli("scan_interval", "1")          # 5 s without it
                scans = done
                if ssid is None or any(row[4] == ssid for row in self.heard()):
                    heard = time.monotonic()
                elif scans >= SCANS:
                    self.result["reason"] = "NOT_HEARD"
                    break
            time.sleep(0.1)
        self.result["status"] = key_values(self.cli("status"))
        self.result["reason"] = self.result["reason"] or ("NOT_HEARD" if heard is None else "NOT_IN")

    def look(self):
        self.heard()
        self.result["scan"] = list(self.rows.values())          # one scan may miss a network

    def answers(self, target):
        """How many of five requests are answered."""
        output = self.inside("ping", "-n", "-q", "-c", "5", "-i", "0.2", "-W", "1", target, timeout=12)[1]
        found = re.search(r"(\d+) received", output)
        return int(found.group(1)) if found else 0

    def ping_all(self):
        targets = self.spec.get("ping") or {}
        if not targets:
            return {}
        with concurrent.futures.ThreadPoolExecutor(len(targets)) as pool:
            return dict(zip(targets, pool.map(self.answers, targets.values())))

    def ping(self):
        if self.result["in"]:
            self.result["ping"] = self.ping_all()

    def roam(self, wait=8):
        """Sent to the access point of that address: how it got there, and whether its traffic follows."""
        target = self.spec.get("roam")
        if not target or not self.result["in"]:
            return
        before = len(self.lines())
        first = self.result["status"].get("bssid")
        begin = time.monotonic()
        while time.monotonic() - begin < wait and all(row[0] != target for row in self.heard()):
            self.cli("scan")
            time.sleep(1)
        answer = self.cli("roam", target).strip()
        begin, status = time.monotonic(), {}
        while time.monotonic() - begin < wait:
            status = key_values(self.cli("status"))
            if status.get("bssid") == target and status.get("wpa_state") == "COMPLETED":
                break
            time.sleep(0.1)
        self.result["roam"] = {"from": first, "answer": answer, "status": status, "fast": any(FAST in line for line in self.lines()[before:]),
                               "there": status.get("bssid") == target and status.get("wpa_state") == "COMPLETED"}
        self.result["ping_after"] = self.ping_all()

    def stop(self):
        self.result["events"] = [line for line in self.lines() if re.search(r": (CTRL-EVENT|WPA: [4K]|SME: Trying|Trying to)", line)
                                 and "Control interface" not in line][-EVENTS_KEPT:]
        if self.process is not None:
            self.cli("terminate")
            try:
                self.process.wait(3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.inside("ip", "link", "set", self.radio, "down")
        with contextlib.suppress(OSError):
            os.unlink(self.conf)


def clients(spec):
    os.makedirs(WORK, mode=0o700, exist_ok=True)
    found = [Client(one) for one in spec["clients"]]
    if not found:
        return {"clients": {}}
    everyone = concurrent.futures.ThreadPoolExecutor(len(found))

    def all_of(action):
        list(everyone.map(action, found))
    try:
        all_of(Client.prepare)
        all_of(Client.start)
        all_of(lambda client: client.get_in(spec.get("wait", 12)))
        all_of(Client.look)
        all_of(Client.ping)
        all_of(Client.roam)
    finally:
        all_of(Client.stop)
    return {"clients": {client.name: client.result for client in found}}


# -- the profile of a client -------------------------------------------------------------------------------------------


def network_block(text, ssid):
    """The network={...} block of that name, as it is written."""
    for block in re.findall(r"^[ \t]*network\s*=\s*\{.*?^[ \t]*\}", text, re.M | re.S):
        if re.search(rf'^\s*ssid="{re.escape(ssid)}"', block, re.M):
            return block
    return None


def against(server, port, block, spec, place):
    """The file of the client against one server."""
    def write(name, content):
        path = os.path.join(place, name)
        with open(path, "w") as f:
            f.write(content)
        return path
    users = write("users", f'* PEAP,TTLS\n"{spec["identity"]}" MSCHAPV2,TTLS-MSCHAPV2 "{spec["password"]}" [2]\n')
    conf = write("server.conf", "\n".join([
        "driver=none", "interface=lo", "eap_server=1", f"eap_user_file={users}", f"ca_cert={write('ca', server['ca'])}",
        f"server_cert={write('cert', server['cert'])}", f"private_key={write('key', server['key'])}",
        f"radius_server_clients={write('clients', f'127.0.0.1/32 {SECRET}')}", f"radius_server_auth_port={port}", ""]))
    client = write("client.conf", block + "\n")
    process = subprocess.Popen(["hostapd", conf], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.7)
        if process.poll() is not None:
            return {"ran": False}
        status, output = run("eapol_test", "-c", client, "-a", "127.0.0.1", "-p", str(port), "-s", SECRET, "-t", "8",
                             timeout=15)
    finally:
        process.terminate()
        process.wait()
    lines = output.splitlines()
    return {"ran": True, "accepted": status == 0 and "SUCCESS" in lines[-2:],
            "refused": any("CTRL-EVENT-EAP-TLS-CERT-ERROR" in line for line in lines), "status": status,
            "events": [line for line in lines if "CTRL-EVENT-EAP" in line][-EVENTS_KEPT:]}


def profile(spec):
    try:
        with open(spec["file"], errors="replace") as f:
            block = network_block(f.read(), spec["ssid"])
    except OSError as e:
        return {"block": False, "error": str(e), "servers": {}}
    if block is None:
        return {"block": False, "servers": {}}
    place = tempfile.mkdtemp(prefix="wifi-profile-")
    try:
        found = {}
        for i, server in enumerate(spec["servers"]):
            own = os.path.join(place, str(i))
            os.mkdir(own)
            found[server["name"]] = against(server, FIRST_PORT + i, block, spec, own)
    finally:
        shutil.rmtree(place, ignore_errors=True)
    return {"block": True, "servers": found}


def main(args):
    orders = {"clients": clients, "profile": profile}
    if len(args) != 2 or args[0] not in orders:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    try:
        answer = orders[args[0]](json.loads(base64.b64decode(args[1])))
    except Exception as e:                      # one JSON object, always: the grader tells a fault of ours from a refusal
        answer = {"error": f"{type(e).__name__}: {e}"}
    print(json.dumps(answer))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
