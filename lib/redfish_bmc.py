#!/usr/bin/env python3
"""A power controller (BMC) that speaks Redfish, for the fencing of a cluster of lab machines.

A real server has a small computer of its own, the BMC, that switches its power on and off whatever the state of the
server. The machines of a lab have none: this file plays both ends of it.

* ``serve`` runs on the machine that plays the BMC of every node. It answers, over HTTPS and with a login, the part of
  Redfish that the fencing agent ``fence_redfish`` uses: ``/redfish/v1``, ``/redfish/v1/Systems``,
  ``/redfish/v1/Systems/<node>`` with its ``PowerState``, and the action ``ComputerSystem.Reset`` (``On``,
  ``ForceOff``, ``ForceRestart``). Each request about the power is written in a log, one JSON object per line.
* ``agent`` runs on each node, on a management network of its own. *Off* is a power cut: the links of the node go down,
  then every service is killed at once, without a goodbye, and nothing starts again. *On* is answered at once; the
  node then takes `BOOT_TIME` seconds to boot: the addresses it had when the agent started, its links, and what is
  enabled at boot. A node that came back within a second would be a member again when the cluster announces that it has
  been fenced: Pacemaker then stops on it and stays down.
* ``cut`` and ``back`` do the same from the node itself (the commands ``power-cut`` and ``power-back`` of a lab).

The module holds no lab text and imports nothing but the standard library: it is copied as it is into the machines.
"""

import argparse
import base64
import hmac
import http.client
import json
import os
import signal
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT_URI = "/redfish/v1"
SYSTEMS_URI = f"{ROOT_URI}/Systems"
RESET_ACTION = "#ComputerSystem.Reset"
RESET_SUFFIX = "/Actions/ComputerSystem.Reset"
RESET_TYPES = ("On", "ForceOff", "ForceRestart")

ON = "On"
OFF = "Off"

SERVER_CONFIG = "/etc/redfish-bmc.json"
AGENT_CONFIG = "/etc/power-agent.json"
SERVER_LOG = "/var/log/redfish-bmc.log"
STATE_DIR = "/run/power-agent"
AGENT_PORT = 6230
KEY_HEADER = "X-Power-Key"
RESTART_PAUSE = 2.0
BOOT_TIME = 10.0  # longer than a cluster takes to miss a node (token timeout + consensus)

# The services a power cut leaves alone: the machine itself (a container keeps its PID 1) and the agent.
KEPT_UNITS = ("power-agent.service", "dbus.service", "systemd-journald.service", "systemd-logind.service",
              "systemd-udevd.service", "systemd-networkd.service", "systemd-resolved.service")
CLUSTER_UNITS = ("pacemaker.service", "corosync.service", "corosync-qdevice.service")


def system_uri(node: str) -> str:
    """The Redfish address of one node, what the option ``systems_uri`` of ``fence_redfish`` wants."""
    return f"{SYSTEMS_URI}/{node}"


# --------------------------------------------------------------------------- the node

def _run(*command, check=False) -> str:
    done = subprocess.run(command, capture_output=True, text=True, check=check)
    return done.stdout


def _write_file(path: str, text: str) -> None:
    temporary = f"{path}.{os.getpid()}.{threading.get_ident()}"
    with open(temporary, "w", encoding="utf-8") as out:
        out.write(text)
    os.replace(temporary, path)


class PowerSwitch:
    """The power of the machine this process runs on."""

    def __init__(self, keep: tuple[str, ...] = (), state_dir: str = STATE_DIR, boot_time: float = BOOT_TIME):
        self.keep = tuple(keep)
        self.state_dir = state_dir
        self.boot_time = boot_time
        self.lock = threading.Lock()
        self.moves = 0  # one more at each move: a boot that a new power cut overtook does nothing

    # what the machine is made of

    def links(self) -> list[dict]:
        """The links a power cut takes down, with the addresses a human or the lab gave them."""
        found = []
        for link in json.loads(_run("ip", "-j", "address", "show") or "[]"):
            name = link.get("ifname")
            if not name or name == "lo" or name in self.keep:
                continue
            addresses = [f"{one['local']}/{one['prefixlen']}" for one in link.get("addr_info", ())
                         if one.get("scope") == "global"]
            found.append({"name": name, "addresses": addresses})
        return found

    def remember(self) -> None:
        """Keep the addresses of now: those a node has again when its power comes back."""
        os.makedirs(self.state_dir, mode=0o755, exist_ok=True)
        path = os.path.join(self.state_dir, "links.json")
        if not os.path.exists(path):
            _write_file(path, json.dumps({"links": self.links(), "routes": self._routes()}))

    @staticmethod
    def _routes() -> list[list[str]]:
        routes = []
        for route in json.loads(_run("ip", "-j", "route", "show") or "[]"):
            if route.get("protocol") != "kernel" and route.get("gateway"):
                routes.append([route.get("dst", "default"), "via", route["gateway"]])
        return routes

    def remembered(self) -> dict:
        try:
            with open(os.path.join(self.state_dir, "links.json"), encoding="utf-8") as kept:
                return json.load(kept)
        except (OSError, ValueError):
            return {"links": [], "routes": []}

    @property
    def state(self) -> str:
        return OFF if os.path.exists(os.path.join(self.state_dir, "off")) else ON

    # the two moves

    def off(self) -> None:
        with self.lock:
            if self.state == OFF:
                return
            self.moves += 1
            self.remember()
            _write_file(os.path.join(self.state_dir, "off"), "")
            for link in self.links():
                _run("ip", "link", "set", "dev", link["name"], "down")
            _run("systemctl", "mask", "--runtime", "--quiet", *CLUSTER_UNITS)
            self._kill_everything()
            self._forget_addresses()

    def on(self) -> threading.Thread | None:
        """The power is back at once; the boot that follows is the thread given back."""
        with self.lock:
            if self.state == ON:
                return None
            self.moves += 1
            os.unlink(os.path.join(self.state_dir, "off"))
            boot = threading.Thread(target=self._boot, args=(self.moves,), daemon=True)
            boot.start()
            return boot

    def _boot(self, move: int) -> None:
        time.sleep(self.boot_time)
        with self.lock:
            if move != self.moves:
                return
            for link in self.remembered()["links"]:
                for address in link["addresses"]:
                    _run("ip", "address", "replace", address, "dev", link["name"])
                _run("ip", "link", "set", "dev", link["name"], "up")
            for route in self.remembered()["routes"]:
                _run("ip", "route", "replace", *route)
            _run("sh", "-c", "rm -rf /dev/shm/qb-* /run/resource-agents/*")
            _run("systemctl", "unmask", "--runtime", "--quiet", *CLUSTER_UNITS)
            _run("systemctl", "reset-failed")
            _run("systemctl", "start", "--no-block", "multi-user.target")

    def restart(self) -> None:
        self.off()
        time.sleep(RESTART_PAUSE)
        self.on()

    def _kill_everything(self) -> None:
        """Every process of the machine dies at once, as when the power goes.

        The control groups of the services are not enough: a daemon started through ``su -`` (what the ``mariadb``
        agent does) lives in a login session of its own. What stays: PID 1, the units of `KEPT_UNITS`, this
        process, and the terminals (a shell the container engine opened does not descend from PID 1).
        """
        for _round in range(5):
            left = doomed(processes(), os.getpid())
            for pid in left:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
            if not left:
                return
            time.sleep(0.3)

    def _forget_addresses(self) -> None:
        """An address that was not there at boot (a service address) does not survive a power cut."""
        known = {link["name"]: set(link["addresses"]) for link in self.remembered()["links"]}
        for link in self.links():
            for address in link["addresses"]:
                if address not in known.get(link["name"], set()):
                    _run("ip", "address", "del", address, "dev", link["name"])


def processes(proc: str = "/proc") -> dict[int, tuple[int, str]]:
    """``{pid: (parent, control group)}`` of the processes of this machine."""
    found = {}
    for name in os.listdir(proc):
        if not name.isdigit():
            continue
        try:
            with open(os.path.join(proc, name, "stat"), encoding="utf-8", errors="replace") as stat:
                parent = int(stat.read().rpartition(")")[2].split()[1])
            with open(os.path.join(proc, name, "cgroup"), encoding="utf-8", errors="replace") as cgroup:
                group = cgroup.read().strip().rpartition(":")[2]
        except (OSError, ValueError, IndexError):
            continue
        found[int(name)] = (parent, group)
    return found


def doomed(table: dict[int, tuple[int, str]], own: int) -> list[int]:
    """The processes a power cut kills: those that descend from PID 1, except the kept units and `own`."""
    found = []
    for pid, (_parent, group) in table.items():
        if pid in (1, own) or any(part in KEPT_UNITS for part in group.split("/")):
            continue
        above, seen = pid, set()
        while above in table and above != 1 and above not in seen:
            seen.add(above)
            above = table[above][0]
        if above == 1:
            found.append(pid)
    return sorted(found)


# --------------------------------------------------------------------------- HTTP

class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 20

    def log_message(self, *_args):
        pass

    def answer(self, status: int, document: dict | None = None, headers: dict | None = None) -> None:
        body = b"" if document is None else json.dumps(document).encode()
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        if document is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def document(self) -> dict | None:
        """The JSON object of the request, None when there is none that can be read."""
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 65536)
            found = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return None
        return found if isinstance(found, dict) else None


def agent_handler(switch: PowerSwitch, key: str):
    class Agent(_Handler):
        def allowed(self) -> bool:
            if hmac.compare_digest(self.headers.get(KEY_HEADER, ""), key):
                return True
            self.answer(403, {"error": "key"})
            return False

        def do_GET(self):
            if self.allowed():
                self.answer(200, {"power": switch.state})

        def do_POST(self):
            asked = self.document()
            if not self.allowed():
                return
            wanted = (asked or {}).get("reset")
            if wanted == "On":
                switch.on()
            elif wanted == "ForceOff":
                switch.off()
            elif wanted == "ForceRestart":
                threading.Thread(target=switch.restart, daemon=True).start()
            else:
                self.answer(400, {"error": "reset"})
                return
            self.answer(200, {"power": switch.state})

    return Agent


def ask_agent(address: str, port: int, key: str, reset: str | None = None, timeout: float = 15.0) -> str:
    """The power of a node (after a change when `reset` is given), as its agent tells it."""
    connection = http.client.HTTPConnection(address, port, timeout=timeout)
    try:
        body = None if reset is None else json.dumps({"reset": reset})
        connection.request("GET" if reset is None else "POST", "/power", body=body, headers={KEY_HEADER: key})
        response = connection.getresponse()
        answer = json.loads(response.read())
        if response.status != 200:
            raise OSError(f"the agent answers {response.status}")
        return answer["power"]
    finally:
        connection.close()


def error_document(code: str, message: str) -> dict:
    return {"error": {"code": f"Base.1.0.{code}", "message": message}}


def server_handler(config: dict):
    nodes: dict[str, str] = config["nodes"]
    login = base64.b64encode(f"{config['username']}:{config['password']}".encode()).decode()
    log_path = config.get("log", SERVER_LOG)
    log_lock = threading.Lock()

    class Bmc(_Handler):
        server_version = "Redfish-BMC"
        sys_version = ""

        def note(self, **values) -> None:
            line = json.dumps({"at": round(time.time(), 1), "from": self.client_address[0], **values})
            with log_lock, open(log_path, "a", encoding="utf-8") as log:
                log.write(line + "\n")

        def allowed(self) -> bool:
            kind, _, given = self.headers.get("Authorization", "").partition(" ")
            if kind.lower() == "basic" and hmac.compare_digest(given.strip().encode(), login.encode()):
                return True
            self.note(event="login", accepted=False, path=self.path)
            self.answer(401, error_document("InsufficientPrivilege", "Wrong user name or password."),
                        {"WWW-Authenticate": 'Basic realm="Redfish"'})
            return False

        def node_of(self, path: str) -> str | None:
            name = path[len(SYSTEMS_URI) + 1:]
            return name if path.startswith(SYSTEMS_URI + "/") and name in nodes else None

        def power(self, node: str, reset: str | None = None) -> str | None:
            try:
                return ask_agent(nodes[node], config.get("agent_port", AGENT_PORT), config["agent_key"], reset)
            except (OSError, ValueError, KeyError, http.client.HTTPException):
                return None

        def do_GET(self):
            path = self.path.split("?")[0].rstrip("/")
            if path == ROOT_URI:
                self.answer(200, {"@odata.id": ROOT_URI, "Id": "RootService", "RedfishVersion": "1.15.0",
                                  "Systems": {"@odata.id": SYSTEMS_URI}})
                return
            if not self.allowed():
                return
            if path == SYSTEMS_URI:
                self.answer(200, {"@odata.id": SYSTEMS_URI, "Name": "Computer systems",
                                  "Members@odata.count": len(nodes),
                                  "Members": [{"@odata.id": system_uri(node)} for node in nodes]})
                return
            node = self.node_of(path)
            if node is None:
                self.answer(404, error_document("ResourceMissingAtURI", f"Nothing at {path}."))
                return
            state = self.power(node)
            if state is None:
                self.answer(503, error_document("ServiceTemporarilyUnavailable", f"No contact with {node}."))
                return
            self.answer(200, {"@odata.id": path, "Id": node, "Name": node, "PowerState": state,
                              "Actions": {RESET_ACTION: {"target": path + RESET_SUFFIX,
                                                         "ResetType@Redfish.AllowableValues": list(RESET_TYPES)}}})

        def do_POST(self):
            asked = self.document()
            if not self.allowed():
                return
            path = self.path.split("?")[0].rstrip("/")
            node = self.node_of(path[:-len(RESET_SUFFIX)]) if path.endswith(RESET_SUFFIX) else None
            if node is None:
                self.answer(404, error_document("ResourceMissingAtURI", f"Nothing at {path}."))
                return
            reset = (asked or {}).get("ResetType")
            if reset not in RESET_TYPES:
                self.answer(400, error_document("ActionParameterValueNotInList", "ResetType is not known."))
                return
            state = self.power(node, reset)
            self.note(event="reset", node=node, reset=reset, accepted=state is not None)
            if state is None:
                self.answer(503, error_document("ServiceTemporarilyUnavailable", f"No contact with {node}."))
                return
            self.answer(204)

    return Bmc


def make_server(address: str, port: int, handler, cert: str | None = None, key: str | None = None):
    server = ThreadingHTTPServer((address, port), handler)
    server.daemon_threads = True
    if cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        # the handshake is made by the thread of the connection: a client that says nothing holds nobody else
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    return server


def _config(path: str) -> dict:
    with open(path, encoding="utf-8") as found:
        return json.load(found)


def main(argv: list[str] | None = None) -> int:
    name = os.path.basename(sys.argv[0])
    parser = argparse.ArgumentParser(description="The power of the nodes of a cluster.")
    commands = parser.add_subparsers(dest="command", required=True)
    for command, default in (("serve", SERVER_CONFIG), ("agent", AGENT_CONFIG),
                             ("cut", AGENT_CONFIG), ("back", AGENT_CONFIG)):
        sub = commands.add_parser(command)
        sub.add_argument("--config", default=default)
    if argv is None:
        argv = {"power-cut": ["cut"], "power-back": ["back"]}.get(name, []) + sys.argv[1:]
    args = parser.parse_args(argv)
    config = _config(args.config)
    if args.command == "serve":
        make_server(config.get("listen", ""), config.get("port", 443), server_handler(config),
                    config["cert"], config["key"]).serve_forever()
    if args.command == "agent":
        switch = PowerSwitch(tuple(config.get("keep", ())))
        switch.remember()
        make_server(config["listen"], config.get("agent_port", AGENT_PORT),
                    agent_handler(switch, config["agent_key"])).serve_forever()
    # the two commands typed on a node ask its own agent, so that the cut goes on whatever happens to the terminal
    state = ask_agent(config["listen"], config.get("agent_port", AGENT_PORT), config["agent_key"],
                      "ForceOff" if args.command == "cut" else "On")
    print(f"power: {state.lower()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
