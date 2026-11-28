"""MQTT / Mosquitto helpers of the MQTT lab (``lab/sre/_DRAFT_misc/mqtt.py``).

The machines run the image ``sysreseval/monitoring13`` (since 1.37: Debian 13's Mosquitto 2.0.21 and its
clients, python3-paho-mqtt 2.1, the libcoap 4.3.4 tools ``coap-client`` / ``coap-server``).  A broker
is a privileged init machine (``systemctl restart mosquitto``, its log in ``/var/log/mosquitto``);
the simulated devices and the grader's probe run ``lib/mqtt_probe.py`` (copied into the machines).

State side::

    install_mqtt_probe(net_scheme, 'probe')
    start_simulator(net_scheme, 'plc', [device(conn_spec('broker'), publish=[publication('a/b', qos=1)])])
    net_scheme.cmd('bms', passwd_file_cmd('/etc/mosquitto/passwd', {'admin': 'secret'}))

Grade side::

    res = mqtt_probe_check(grade, 'probe', [scenario('s1', conn_spec('broker'), filters=[('a/#', 1)],
                                                     publish=[pub_spec(conn_spec('broker'), 'a/x', 'n-{nonce}')])])
    find_messages(res.get('s1'), topic='a/x', payload=f"n-{res.get('_nonce')}")
    conns = parse_connection_log(text)       # the "New client connected" lines of a broker's log

Facts measured on s13 (2026-11-28, mosquitto 2.0.21): see ``.claude/rules/lib-mqtt.md``.
"""
import json
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence

from SRE.lib_sre import Grade0, NetScheme0

MOSQUITTO_CONF = "/etc/mosquitto/mosquitto.conf"
MOSQUITTO_CONF_DIR = "/etc/mosquitto/conf.d"
MOSQUITTO_LOG = "/var/log/mosquitto/mosquitto.log"
MOSQUITTO_CERTS = "/etc/mosquitto/certs"
MOSQUITTO_CA_DIR = "/etc/mosquitto/ca_certificates"
MOSQUITTO_USER = "mosquitto"
MQTT_PORT = 1883
MQTTS_PORT = 8883
COAP_PORT = 5683
MQTT_PROBE_PATH = "/usr/local/sbin/sre_mqtt_probe.py"
SIM_PID_FILE = "/run/sre_mqtt_sim.pid"
NONCE = "{nonce}"   # replaced by the probe with a token drawn for each run


# ---------------------------------------------------------------------------
# state side
# ---------------------------------------------------------------------------


def install_mqtt_probe(net_scheme: NetScheme0, machine: str, step: int = 1) -> None:
    script = Path(__file__).with_name("mqtt_probe.py").read_text()
    net_scheme.file(machine, MQTT_PROBE_PATH, script, permissions=0o755, step=step)


def simulate_cmd(devices: Sequence[dict], pid_file: str = SIM_PID_FILE) -> str:
    """The command (re)starting the simulated *devices* (``mqtt_probe.py simulate``) in the background."""
    config = shlex.quote(json.dumps(list(devices), sort_keys=True))
    return (f"[ -f {pid_file} ] && kill $(cat {pid_file}) 2>/dev/null; "
            f"nohup setsid python3 {MQTT_PROBE_PATH} simulate {config} >/dev/null 2>&1 < /dev/null & "
            f"echo $! > {pid_file}")


def start_simulator(net_scheme: NetScheme0, machine: str, devices: Sequence[dict], step: int = 1) -> None:
    install_mqtt_probe(net_scheme, machine, step=step)
    net_scheme.cmd(machine, simulate_cmd(devices), step=step)


def passwd_file_cmd(path: str, users: Dict[str, str], owner: str = MOSQUITTO_USER) -> str:
    """The command writing the Mosquitto password file *path* for *users* (name → password), readable by
    the broker: mosquitto 2.0 opens it after dropping its privileges, and refuses to start on a file
    of root's mode 0600 (what ``mosquitto_passwd -c`` creates)."""
    parts = []
    for k, (user, password) in enumerate(users.items()):
        create = "-c " if k == 0 else ""
        parts.append(f"mosquitto_passwd {create}-b {shlex.quote(path)} {shlex.quote(user)} {shlex.quote(password)}")
    parts.append(f"chown {owner}:{owner} {shlex.quote(path)} && chmod 600 {shlex.quote(path)}")
    return " && ".join(parts) + " 2>/dev/null"


def conf_text(lines: Iterable[str]) -> str:
    return "".join(f"{line}\n" for line in lines)


# ---------------------------------------------------------------------------
# simulated devices
# ---------------------------------------------------------------------------


def conn_spec(host, port: int = MQTT_PORT, username: Optional[str] = None, password: Optional[str] = None,
              client_id: Optional[str] = None, clean: bool = True, version: int = 4, keepalive: int = 30,
              timeout: float = 5.0, tls: Optional[dict] = None) -> dict:
    """A connection of ``mqtt_probe.py`` (a watcher, a publisher or a device)."""
    spec = {"host": str(getattr(host, "ip", host)), "port": int(port), "clean": bool(clean),
            "version": int(version), "keepalive": int(keepalive), "timeout": float(timeout)}
    if username is not None:
        spec["username"], spec["password"] = username, password
    if client_id:
        spec["client_id"] = client_id
    if tls:
        spec["tls"] = tls
    return spec


def tls_spec(ca: str, cert: Optional[str] = None, key: Optional[str] = None, check_hostname: bool = True,
             san_only: bool = False) -> dict:
    spec = {"ca": ca, "check_hostname": bool(check_hostname)}
    if san_only:
        spec["san_only"] = True
    if cert:
        spec["cert"], spec["key"] = cert, key
    return spec


def publication(topic: str, fmt: str = "{n:.1f}", rng: Sequence[float] = (0, 100), qos: int = 0,
                retain: bool = False, interval: float = 5) -> dict:
    """A periodic publication of a simulated device."""
    return {"topic": topic, "format": fmt, "range": [rng[0], rng[1]], "qos": int(qos), "retain": bool(retain),
            "interval": float(interval)}


def device(conn: dict, publish: Sequence[dict] = (), subscribe: Sequence = (), responder: Optional[dict] = None) -> dict:
    out = {"conn": conn, "publish": list(publish), "subscribe": [[f, int(q)] for f, q in subscribe]}
    if responder:
        out["responder"] = responder
    return out


# ---------------------------------------------------------------------------
# grade side: the probe
# ---------------------------------------------------------------------------


def pub_spec(conn: dict, topic: str, payload: str, qos: int = 1, retain: bool = False,
             properties: Optional[dict] = None) -> dict:
    spec = {**conn, "topic": topic, "payload": payload, "qos": int(qos), "retain": bool(retain)}
    if properties:
        spec["properties"] = properties
    return spec


def scenario(ident: str, watch: dict, filters: Sequence = (), publish: Sequence[dict] = (), wait: float = 1.0,
             publish_first: bool = False, retain_as_published: bool = False, cleanup_if_new: bool = False,
             settle: Optional[float] = None) -> dict:
    """One scenario of ``mqtt_probe.py check`` (see its docstring)."""
    spec = {"id": ident, "watch": watch, "filters": [[f, int(q)] for f, q in filters], "publish": list(publish),
            "wait": float(wait)}
    if publish_first:
        spec["publish_first"] = True
    if retain_as_published:
        spec["retain_as_published"] = True
    if cleanup_if_new:
        spec["cleanup_if_new"] = True
    if settle is not None:
        spec["settle"] = float(settle)
    return spec


def mqtt_probe_check_cmd(spec: Sequence[dict]) -> str:
    return f"python3 {MQTT_PROBE_PATH} check {shlex.quote(json.dumps(list(spec), sort_keys=True))}"


def watch_cmd(path: str, spec: dict) -> str:
    """Start the scenario *spec* in the background; the result is written to *path* (see collect_cmd)."""
    return f"python3 {MQTT_PROBE_PATH} watch {shlex.quote(path)} {shlex.quote(json.dumps(spec, sort_keys=True))}"


def collect_cmd(path: str, timeout: float) -> str:
    return f"python3 {MQTT_PROBE_PATH} collect {shlex.quote(path)} {float(timeout)}"


def parse_probe_output(text: str) -> dict:
    """The JSON object of the last line of the probe's output ({} when there is none)."""
    for line in reversed((text or "").strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                data = json.loads(line)
            except ValueError:
                continue
            if isinstance(data, dict):
                return data
    return {}


def mqtt_probe_check(grade: Grade0, machine: str, spec: Sequence[dict], step: int = 1, timeout: int = 90) -> dict:
    """The results of the scenarios of *spec*, run concurrently on *machine* ({} until they have run)."""
    out, _ = grade.test(machine, mqtt_probe_check_cmd(spec), step=step, timeout=timeout, allow_error=True)
    return parse_probe_output(out)


# -- reading the results -------------------------------------------------------------------------


def watcher(result: Optional[dict]) -> dict:
    return (result or {}).get("watcher") or {}


def connected(result: Optional[dict]) -> bool:
    """The watcher of the scenario was accepted (CONNACK success)."""
    return bool(watcher(result).get("connected"))


def answered(result: Optional[dict]) -> bool:
    """The broker answered the watcher's CONNECT with a CONNACK, accepted or not (the transport works)."""
    return watcher(result).get("rc") is not None


def refused(result: Optional[dict]) -> bool:
    """The broker answered with a CONNACK refusing the watcher (bad credentials, not authorised)."""
    return answered(result) and not connected(result)


def find_messages(result: Optional[dict], topic: Optional[str] = None, payload: Optional[str] = None,
                  retain: Optional[bool] = None) -> List[dict]:
    out = []
    for m in (result or {}).get("messages") or []:
        if topic is not None and m.get("topic") != topic:
            continue
        if payload is not None and m.get("payload") != payload:
            continue
        if retain is not None and bool(m.get("retain")) != retain:
            continue
        out.append(m)
    return out


def retained_message(result: Optional[dict], topic: str) -> Optional[dict]:
    """The retained message of *topic* the watcher received when it subscribed (None if none)."""
    found = find_messages(result, topic=topic, retain=True)
    return found[0] if found else None


def user_property(message: Optional[dict], name: str) -> Optional[str]:
    for pair in ((message or {}).get("properties") or {}).get("UserProperty") or []:
        if len(pair) == 2 and pair[0] == name:
            return pair[1]
    return None


# ---------------------------------------------------------------------------
# topics
# ---------------------------------------------------------------------------


def valid_topic_filter(topic_filter: str) -> bool:
    """A filter MQTT accepts: ``#`` alone in the last level, ``+`` alone in its level, no NUL."""
    if not isinstance(topic_filter, str) or not topic_filter or "\0" in topic_filter:
        return False
    levels = topic_filter.split("/")
    for k, level in enumerate(levels):
        if "#" in level and (level != "#" or k != len(levels) - 1):
            return False
        if "+" in level and level != "+":
            return False
    return True


def topic_matches(topic_filter: str, topic: str) -> bool:
    """Whether *topic* matches *topic_filter* (MQTT 3.1.1 § 4.7: a wildcard in the first level does not
    match a topic starting with ``$``)."""
    if not valid_topic_filter(topic_filter) or not topic or any(c in topic for c in "+#"):
        return False
    if topic.startswith("$") and topic_filter[:1] in ("+", "#"):
        return False
    f_levels, t_levels = topic_filter.split("/"), topic.split("/")
    for k, level in enumerate(f_levels):
        if level == "#":
            return True
        if k >= len(t_levels):
            return False
        if level != "+" and level != t_levels[k]:
            return False
    return len(f_levels) == len(t_levels)


def filter_selects(topic_filter: str, wanted: Iterable[str], unwanted: Iterable[str]) -> bool:
    """*topic_filter* matches every topic of *wanted* and none of *unwanted*."""
    f = (topic_filter or "").strip()
    return valid_topic_filter(f) and all(topic_matches(f, t) for t in wanted) and \
        not any(topic_matches(f, t) for t in unwanted)


# ---------------------------------------------------------------------------
# the broker's log
# ---------------------------------------------------------------------------

# "1795886273: New client connected from 127.0.0.1:56183 as sensor-07 (p2, c1, k17, u'thermo1')."
# "1795886565: New bridge connected from 127.0.0.1:49760 as gw-lille (p2, c0, k60, u'site-lille')."
_CONNECTED_RE = re.compile(
    r"^(?:(\d+): )?New (client|bridge) connected from (\S+) as (\S+) "
    r"\(p(\d+), c(\d), k(\d+)(?:, u'([^']*)')?\)\.?\s*$")


@dataclass(frozen=True)
class ClientConnection:
    time: Optional[int]
    bridge: bool
    address: str
    client_id: str
    protocol: int       # 2 = MQTT 3.1.1, 5 = MQTT 5, 1 = MQTT 3.1
    clean: bool
    keepalive: int
    username: Optional[str]


def parse_connection_log(text: str) -> List[ClientConnection]:
    out = []
    for line in (text or "").splitlines():
        m = _CONNECTED_RE.match(line.strip())
        if m:
            out.append(ClientConnection(int(m.group(1)) if m.group(1) else None, m.group(2) == "bridge", m.group(3),
                                        m.group(4), int(m.group(5)), m.group(6) == "1", int(m.group(7)), m.group(8)))
    return out


def connections_log_cmd(lines: int = 400, log: str = MOSQUITTO_LOG) -> str:
    """The last connection lines of a broker's log."""
    return f"grep -a ' connected from ' {log} 2>/dev/null | tail -n {int(lines)}; true"


def last_connection(conns: Sequence[ClientConnection], client_id: Optional[str] = None,
                    username: Optional[str] = None, bridge: Optional[bool] = None) -> Optional[ClientConnection]:
    for c in reversed(list(conns)):
        if client_id is not None and c.client_id != client_id:
            continue
        if username is not None and c.username != username:
            continue
        if bridge is not None and c.bridge != bridge:
            continue
        return c
    return None


# ---------------------------------------------------------------------------
# configuration files
# ---------------------------------------------------------------------------


def config_values(text: str, key: str) -> List[str]:
    """The values of the directive *key* in a Mosquitto configuration text (comments skipped)."""
    out = []
    for line in (text or "").splitlines():
        words = line.split("#", 1)[0].split() if not line.lstrip().startswith("#") else []
        if len(words) >= 2 and words[0] == key:
            out.append(" ".join(words[1:]))
    return out


def acl_files_cmd() -> str:
    """The text of every ACL file the broker's configuration names."""
    return (f"for f in $(awk '$1 == \"acl_file\" {{print $2}}' {MOSQUITTO_CONF} {MOSQUITTO_CONF_DIR}/*.conf "
            f"2>/dev/null); do cat \"$f\"; done; true")


def acl_patterns(text: str) -> List[List[str]]:
    """The ``pattern`` lines of an ACL text, split: [access, topic] (access ``readwrite`` when omitted)."""
    out = []
    for line in (text or "").splitlines():
        words = line.strip().split()
        if not words or words[0] != "pattern" or len(words) < 2:
            continue
        if words[1] in ("read", "write", "readwrite", "deny") and len(words) >= 3:
            out.append([words[1], " ".join(words[2:])])
        else:
            out.append(["readwrite", " ".join(words[1:])])
    return out


def parse_env_file(text: str) -> Dict[str, str]:
    """``KEY=value`` lines (quotes removed) of a shell environment file."""
    out = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        out[key.strip().removeprefix("export ").strip()] = value
    return out
