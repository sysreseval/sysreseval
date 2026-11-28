#!/usr/bin/env python3
"""MQTT helper of the MQTT lab, copied into the machines (Python 3 + paho-mqtt 2.1 of the image).

Sub-commands:

``check SPEC``
    the probes of an evaluation, run concurrently; SPEC is a JSON list of scenarios, each with an
    ``id``.  A scenario is one *watcher* connection, optional *publishers*, and a wait::

        {"id": "x", "watch": CONN, "filters": [["plant/#", 1]], "publish": [PUB, ...],
         "wait": 2.0, "publish_first": false, "retain_as_published": false}

    The watcher connects (and subscribes to ``filters``, possibly none), then every publication of
    ``publish`` is made, each by its own connection, then the messages are collected for ``wait``
    seconds.  With ``publish_first`` the publications are made before the watcher connects (the
    messages queued for a persistent session).  A scenario without ``filters`` nor ``publish`` only
    tests a connection.  CONN is an object::

        {"host": "broker", "port": 1883, "client_id": "...", "username": "...", "password": "...",
         "clean": true, "version": 4 | 5, "keepalive": 30, "timeout": 5,
         "tls": {"ca": "/path", "cert": "/path", "key": "/path", "check_hostname": true}}

    (``san_only``: the server's name must be in its subjectAltName, no fall back to the CN), and PUB
    adds ``topic``, ``payload``, ``qos``, ``retain`` and ``properties`` (MQTT 5:
    ``{"MessageExpiryInterval": 60, "UserProperty": [["k", "v"]]}``) to a CONN.  Every ``{nonce}``
    of SPEC is replaced by a token drawn for the run (the command line stays the same from one pass
    of the grader to the next).  With ``cleanup_if_new``, a watcher whose persistent session
    (``clean`` false) did not exist before connects again with a clean session, so that the probe
    leaves no session behind.  The result is one JSON object ``{id: result, "_nonce": token}`` on
    stdout, a result being::

        {"watcher": CONNECTED, "suback": [codes], "messages": [MESSAGE, ...], "publishers": [CONNECTED, ...]}

    with CONNECTED = ``{"connected", "rc", "reason", "session_present", "error"}`` (``rc`` the
    reason code of the CONNACK, MQTT 3.1.1 codes given as their MQTT 5 equivalents by paho:
    5 "not authorised" is 135) and MESSAGE = ``{"topic", "payload", "qos", "retain", "t",
    "properties"}`` (``t`` seconds since the subscription).

``watch FILE SCENARIO``
    the same as one scenario of ``check``, in the background: the command returns once the
    watcher has subscribed (it prints ``{"subscribed": ...}``), and the result is written to FILE
    after ``wait`` seconds (the death of a device that a later step of the evaluation causes).

``collect FILE TIMEOUT``
    prints the result written by ``watch`` once FILE exists (``{}`` after TIMEOUT seconds).

``simulate CONFIG``
    the simulated devices of the lab, forever (each reconnects when its broker goes away). CONFIG
    is a JSON list of devices::

        [{"conn": CONN, "publish": [{"topic": "...", "format": "{n:.1f}", "range": [18, 24],
                                     "qos": 0, "retain": false, "interval": 2}],
          "subscribe": [["bms/thermo1/setpoint", 1]],
          "responder": {"topic": "...", "answers": {"press-1": "SN-1234"}, "default": "unknown"}}]

    ``format`` may use ``{n}`` (a random number in ``range``), ``{i}`` (a counter) and ``{ts}``
    (the Unix time); a responder (MQTT 5) answers every request on ``topic`` on its response topic,
    with its correlation data, the answer to the request's payload.
"""
import argparse
import json
import os
import random
import ssl
import string
import sys
import threading
import time

import paho.mqtt.client as mqtt
from paho.mqtt.enums import CallbackAPIVersion
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties
from paho.mqtt.subscribeoptions import SubscribeOptions

DEFAULT_TIMEOUT = 5.0
CONNECT_FIELDS = ("connected", "rc", "reason", "session_present", "error")


def random_client_id(prefix: str = "sre-probe") -> str:
    return prefix + "-" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(8))


def make_properties(values: dict, packet_type=PacketTypes.PUBLISH):
    """paho Properties from a JSON object (``UserProperty`` a list of [name, value] pairs)."""
    if not values:
        return None
    props = Properties(packet_type)
    for name, value in values.items():
        if name == "UserProperty":
            value = [tuple(pair) for pair in value]
        elif name == "CorrelationData" and isinstance(value, str):
            value = value.encode()
        setattr(props, name, value)
    return props


def properties_dict(props) -> dict:
    """The properties of a received message as a JSON-friendly object."""
    if props is None:
        return {}
    out = {}
    for name in ("MessageExpiryInterval", "UserProperty", "ResponseTopic", "CorrelationData", "ContentType",
                 "PayloadFormatIndicator", "TopicAlias", "SubscriptionIdentifier"):
        if hasattr(props, name):
            value = getattr(props, name)
            if isinstance(value, bytes):
                value = value.decode("utf-8", "replace")
            elif name == "UserProperty":
                value = [list(pair) for pair in value]
            out[name] = value
    return out


def reason_value(reason_code):
    """The integer of a paho ReasonCode (or of an int)."""
    if reason_code is None:
        return None
    return getattr(reason_code, "value", reason_code)


def is_failure(reason_code) -> bool:
    value = reason_value(reason_code)
    return value is not None and value >= 0x80


class Connection:
    """One paho client run by its own network thread, recording what the broker answers."""

    def __init__(self, conn: dict, will: dict = None):
        self.conn = dict(conn)
        self.version = int(conn.get("version", 4))
        self.timeout = float(conn.get("timeout", DEFAULT_TIMEOUT))
        client_id = conn.get("client_id") or random_client_id()
        if self.version == 5:
            self.client = mqtt.Client(CallbackAPIVersion.VERSION2, client_id=client_id, protocol=mqtt.MQTTv5)
        else:
            self.client = mqtt.Client(CallbackAPIVersion.VERSION2, client_id=client_id,
                                      clean_session=bool(conn.get("clean", True)), protocol=mqtt.MQTTv311)
        if conn.get("username") is not None:
            self.client.username_pw_set(conn["username"], conn.get("password"))
        tls = conn.get("tls")
        if tls:
            context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=tls.get("ca"))
            # Python 3.13 verifies in X.509 strict mode by default: it refuses a CA without key
            # usage that OpenSSL, mosquitto and its clients accept (a CA made by `openssl req -x509`)
            context.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
            context.check_hostname = bool(tls.get("check_hostname", True))
            if tls.get("san_only"):
                context.hostname_checks_common_name = False
            if tls.get("cert"):
                context.load_cert_chain(tls["cert"], tls.get("key"))
            self.client.tls_set_context(context)
            self.client.tls_insecure_set(not context.check_hostname)
        if will:
            self.client.will_set(will["topic"], will.get("payload", ""), int(will.get("qos", 0)),
                                 bool(will.get("retain", False)))
        self.connected = threading.Event()
        self.answered = threading.Event()
        self.subscribed = threading.Event()
        self.result = {"connected": False, "rc": None, "reason": "", "session_present": False, "error": ""}
        self.suback = []
        self.messages = []
        self.published = {}
        self.t0 = time.monotonic()
        self.lock = threading.Lock()
        self.on_message_hook = None
        self.client.on_connect = self._on_connect
        self.client.on_disconnect = self._on_disconnect
        self.client.on_subscribe = self._on_subscribe
        self.client.on_message = self._on_message
        self.client.on_publish = self._on_publish

    # -- callbacks -------------------------------------------------------------------------------

    def _on_connect(self, client, userdata, flags, reason_code, properties):
        self.result["rc"] = reason_value(reason_code)
        self.result["reason"] = str(reason_code)
        self.result["session_present"] = bool(getattr(flags, "session_present", False))
        self.result["connected"] = not is_failure(reason_code)
        self.answered.set()
        if self.result["connected"]:
            self.connected.set()

    def _on_disconnect(self, client, userdata, flags, reason_code, properties):
        if not self.answered.is_set():
            self.result["error"] = self.result["error"] or f"disconnected: {reason_code}"
            self.answered.set()

    def _on_subscribe(self, client, userdata, mid, reason_codes, properties):
        self.suback = [reason_value(rc) for rc in reason_codes]
        self.subscribed.set()

    def _on_message(self, client, userdata, msg):
        record = {"topic": msg.topic, "payload": msg.payload.decode("utf-8", "replace"), "qos": msg.qos,
                  "retain": bool(msg.retain), "t": round(time.monotonic() - self.t0, 3),
                  "properties": properties_dict(getattr(msg, "properties", None))}
        with self.lock:
            self.messages.append(record)
        if self.on_message_hook:
            self.on_message_hook(self, msg)

    def _on_publish(self, client, userdata, mid, reason_code, properties):
        self.published[mid] = reason_value(reason_code)

    # -- actions ---------------------------------------------------------------------------------

    def open(self) -> bool:
        """Connect and wait for the CONNACK; False on any failure (recorded in ``result``)."""
        clean = bool(self.conn.get("clean", True))
        kwargs = {"keepalive": int(self.conn.get("keepalive", 30))}
        if self.version == 5:
            kwargs["clean_start"] = clean
            if not clean:
                kwargs["properties"] = make_properties({"SessionExpiryInterval": 0xFFFFFFFF}, PacketTypes.CONNECT)
        try:
            self.client.connect(self.conn["host"], int(self.conn.get("port", 1883)), **kwargs)
        except (OSError, ssl.SSLError, ValueError) as exc:
            self.result["error"] = f"{type(exc).__name__}: {exc}"
            return False
        self.client.loop_start()
        if not self.answered.wait(self.timeout):
            self.result["error"] = self.result["error"] or "no CONNACK"
        return self.result["connected"]

    def subscribe(self, filters, retain_as_published: bool = False) -> bool:
        if not filters:
            return True
        if self.version == 5:
            topics = [(f, SubscribeOptions(qos=int(q), retainAsPublished=retain_as_published)) for f, q in filters]
        else:
            topics = [(f, int(q)) for f, q in filters]
        self.client.subscribe(topics)
        return self.subscribed.wait(self.timeout)

    def publish(self, topic: str, payload: str, qos: int = 0, retain: bool = False, properties=None):
        """Publish and wait for the end of the exchange (QoS 1 / 2): the reason code or None."""
        info = self.client.publish(topic, payload, int(qos), bool(retain),
                                   properties=make_properties(properties) if self.version == 5 else None)
        try:
            info.wait_for_publish(self.timeout)
        except (RuntimeError, ValueError):
            return None
        return self.published.get(info.mid)

    def close(self):
        try:
            self.client.disconnect()
        except Exception:  # noqa: BLE001 - already gone
            pass
        self.client.loop_stop()


def publish_all(publications) -> list:
    results = []
    for pub in publications or []:
        c = Connection(pub)
        ok = c.open()
        entry = dict(c.result)
        if ok:
            entry["puback"] = c.publish(pub["topic"], pub.get("payload", ""), pub.get("qos", 0),
                                        pub.get("retain", False), pub.get("properties"))
        c.close()
        results.append(entry)
    return results


def run_scenario(scenario: dict, on_subscribed=None) -> dict:
    """One scenario of ``check`` (see the module docstring)."""
    result = {"watcher": {}, "suback": [], "messages": [], "publishers": []}
    filters = scenario.get("filters") or []
    if scenario.get("publish_first"):
        result["publishers"] = publish_all(scenario.get("publish"))
        time.sleep(float(scenario.get("settle", 0.3)))
    watcher = Connection(scenario["watch"])
    if not watcher.open():
        result["watcher"] = dict(watcher.result)
        watcher.close()
        if on_subscribed:
            on_subscribed(result)
        return result
    watcher.subscribe(filters, bool(scenario.get("retain_as_published")))
    watcher.t0 = time.monotonic()
    result["suback"] = watcher.suback
    if on_subscribed:
        on_subscribed({"watcher": dict(watcher.result), "suback": watcher.suback})
    if filters:
        time.sleep(float(scenario.get("settle", 0.3)))
    if not scenario.get("publish_first"):
        result["publishers"] = publish_all(scenario.get("publish"))
    time.sleep(float(scenario.get("wait", 1.0)))
    watcher.close()
    result["watcher"] = dict(watcher.result)
    if scenario.get("cleanup_if_new") and watcher.result["connected"] and not watcher.result["session_present"]:
        cleanup = Connection({**scenario["watch"], "clean": True})
        cleanup.open()
        cleanup.close()
    with watcher.lock:
        result["messages"] = list(watcher.messages)
    return result


def new_nonce() -> str:
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(10))


def with_nonce(text: str, nonce: str):
    """The JSON *text* with every ``{nonce}`` replaced, parsed."""
    return json.loads(text.replace("{nonce}", nonce))


def run_check(spec: list) -> dict:
    results = {}
    threads = []

    def one(scenario):
        try:
            results[scenario["id"]] = run_scenario(scenario)
        except Exception as exc:  # noqa: BLE001 - reported, the other scenarios go on
            results[scenario["id"]] = {"error": f"{type(exc).__name__}: {exc}"}

    for scenario in spec:
        t = threading.Thread(target=one, args=(scenario,), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join(120)
    return results


def write_atomically(path: str, text: str):
    tmp = f"{path}.tmp{os.getpid()}"
    with open(tmp, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def watch(path: str, scenario: dict, nonce: str = "") -> int:
    """Run *scenario* in a child process; return (and print) once it has subscribed."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    read_end, write_end = os.pipe()
    pid = os.fork()
    if pid:
        os.close(write_end)
        with os.fdopen(read_end) as r:
            line = r.readline()
        print(line.strip() or json.dumps({"subscribed": False}))
        return 0
    os.close(read_end)
    os.setsid()
    devnull = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(devnull, fd)
    w = os.fdopen(write_end, "w")

    def subscribed(state):
        w.write(json.dumps({"subscribed": True, **state}, sort_keys=True) + "\n")
        w.flush()
        w.close()

    try:
        result = run_scenario(scenario, on_subscribed=subscribed)
    except Exception as exc:  # noqa: BLE001
        result = {"error": f"{type(exc).__name__}: {exc}"}
    result["_nonce"] = nonce
    write_atomically(path, json.dumps(result, sort_keys=True))
    os._exit(0)


def collect(path: str, timeout: float) -> int:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if os.path.exists(path):
            with open(path) as f:
                print(f.read().strip())
            return 0
        time.sleep(0.2)
    print("{}")
    return 0


# ---------------------------------------------------------------------------
# simulated devices
# ---------------------------------------------------------------------------


def render_payload(pub: dict, counter: int) -> str:
    low, high = (pub.get("range") or [0, 100])[:2]
    return pub.get("format", "{n:.1f}").format(n=random.uniform(low, high), i=counter, ts=int(time.time()))


class Device:
    """A simulated device: publishes, subscribes, answers requests; reconnects forever."""

    def __init__(self, config: dict):
        self.config = config
        conn = dict(config["conn"])
        self.version = int(conn.get("version", 4))
        client_id = conn.get("client_id") or random_client_id("sre-device")
        if self.version == 5:
            self.client = mqtt.Client(CallbackAPIVersion.VERSION2, client_id=client_id, protocol=mqtt.MQTTv5)
        else:
            self.client = mqtt.Client(CallbackAPIVersion.VERSION2, client_id=client_id, protocol=mqtt.MQTTv311)
        if conn.get("username") is not None:
            self.client.username_pw_set(conn["username"], conn.get("password"))
        self.client.reconnect_delay_set(1, 5)
        self.client.on_connect = self._on_connect
        self.client.on_message = self._on_message
        self.conn = conn
        self.counter = 0

    def _on_connect(self, client, userdata, flags, reason_code, properties):
        if is_failure(reason_code):
            return
        topics = [(f, int(q)) for f, q in self.config.get("subscribe") or []]
        responder = self.config.get("responder")
        if responder:
            topics.append((responder["topic"], 1))
        if topics:
            client.subscribe(topics)

    def _on_message(self, client, userdata, msg):
        responder = self.config.get("responder")
        if not responder or not mqtt.topic_matches_sub(responder["topic"], msg.topic):
            return
        props = getattr(msg, "properties", None)
        reply_to = getattr(props, "ResponseTopic", None) if props is not None else None
        if not reply_to:
            return
        request = msg.payload.decode("utf-8", "replace").strip()
        answer = responder.get("answers", {}).get(request, responder.get("default", "unknown"))
        reply = Properties(PacketTypes.PUBLISH)
        if props is not None and hasattr(props, "CorrelationData"):
            reply.CorrelationData = props.CorrelationData
        client.publish(reply_to, answer, 1, False, properties=reply)

    def run(self):
        while True:
            try:
                self.client.connect(self.conn["host"], int(self.conn.get("port", 1883)),
                                    keepalive=int(self.conn.get("keepalive", 30)))
                break
            except OSError:
                time.sleep(2)
        self.client.loop_start()
        publications = self.config.get("publish") or []
        due = [time.monotonic() + random.uniform(0, 1) for _ in publications]
        while True:
            now = time.monotonic()
            for k, pub in enumerate(publications):
                if now >= due[k]:
                    due[k] = now + float(pub.get("interval", 5))
                    if self.client.is_connected():
                        self.counter += 1
                        self.client.publish(pub["topic"], render_payload(pub, self.counter), int(pub.get("qos", 0)),
                                            bool(pub.get("retain", False)))
            time.sleep(0.2)


def simulate(config: list) -> int:
    threads = []
    for device in config:
        t = threading.Thread(target=Device(device).run, daemon=True)
        t.start()
        threads.append(t)
    while True:
        time.sleep(3600)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("check")
    p.add_argument("spec")
    p = sub.add_parser("watch")
    p.add_argument("file")
    p.add_argument("scenario")
    p = sub.add_parser("collect")
    p.add_argument("file")
    p.add_argument("timeout", type=float)
    p = sub.add_parser("simulate")
    p.add_argument("config")
    args = parser.parse_args(argv)
    if args.command == "check":
        nonce = new_nonce()
        results = run_check(with_nonce(args.spec, nonce))
        results["_nonce"] = nonce
        print(json.dumps(results, sort_keys=True))
        return 0
    if args.command == "watch":
        nonce = new_nonce()
        return watch(args.file, with_nonce(args.scenario, nonce), nonce)
    if args.command == "collect":
        return collect(args.file, args.timeout)
    return simulate(json.loads(args.config))


if __name__ == "__main__":
    sys.exit(main())
