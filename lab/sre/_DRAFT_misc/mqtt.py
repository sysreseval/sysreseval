"""MQTT lab: IoT messaging with Mosquitto (and CoAP).

A factory (``factory.lan``) behind the router ``router``: the production network ``plant`` (the broker
``broker``, the students' sensor ``sensor`` and the simulated machines of ``plc``), the operators'
``office`` (``ops``), the building management network ``building`` (the broker ``bms`` and the simulated
thermostats of ``hvac``), a remote ``site`` (its broker ``gw`` and the simulated meters of
``meter``), the Internet (``wan``: the cloud broker ``cloud`` that the lab manages) and the old
production line ``line2`` (the broker ``legacy`` and the ``kiosk`` running a publisher and a
display).

The students publish and subscribe by hand (topics, wildcards, retained messages, ``$SYS``), read the
QoS of the publications and keep a persistent session for an offline historian, write a sensor as a
systemd service with a keepalive, a last will and a birth message, lock ``bms`` down (passwords,
ACLs with patterns), add TLS listeners to it (server certificate, client certificates as
identities), bridge ``gw`` to the cloud with topic remapping, repair ``legacy`` / ``kiosk`` (three
faults drawn among nine), and as bonuses use MQTT 5 (request / response, message expiry, user
properties) and CoAP (discovery, GET, PUT).

Each evaluation runs the hidden machine ``probe`` (an address in every network but ``office``):
``lib/mqtt_probe.py check`` connects, subscribes and publishes as the scenarios of the grader say
(paho-mqtt), reads the brokers' logs and configuration files, kills the sensor's service to see
its last will (``systemctl kill -s KILL sensor``, then ``systemctl start sensor``), and asks the
CoAP server of ``plc`` with ``coap-client``.  The state ``final`` applies the reference solution
(``solve_<part>`` one part); every question ends with its solution, shown to the instructor only.

Image: ``sysreseval/monitoring13`` 1.37 (``images/monitoring13/Dockerfile``: init13 + ... + Mosquitto
2.0.21, its clients, python3-paho-mqtt 2.1, libcoap 4.3.4) for every machine but ``router``
(base13).  The brokers, ``sensor`` and ``kiosk`` run under a genuine systemd (privileged init
machines); the simulated devices and the probe run the image without it.
"""

import random
import secrets
import string
from dataclasses import dataclass, field
from ipaddress import IPv4Network
from typing import Dict, List, Optional

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry, set_ip_forward
from mqtt import (
    COAP_PORT,
    MOSQUITTO_CERTS,
    MOSQUITTO_CONF_DIR,
    MOSQUITTO_LOG,
    MQTTS_PORT,
    MQTT_PORT,
    NONCE,
    acl_files_cmd,
    acl_patterns,
    answered,
    collect_cmd,
    conf_text,
    conn_spec,
    connected,
    connections_log_cmd,
    device,
    filter_selects,
    find_messages,
    install_mqtt_probe,
    last_connection,
    mqtt_probe_check,
    parse_connection_log,
    parse_env_file,
    parse_probe_output,
    passwd_file_cmd,
    pub_spec,
    publication,
    refused,
    retained_message,
    scenario,
    start_simulator,
    tls_spec,
    topic_matches,
    user_property,
    valid_topic_filter,
    watch_cmd,
)
from tls import generate_ca_pem, generate_client_cert_pem, generate_server_cert_pem

default_language = "en"
tr = make_tr(default_language)

title = tr("MQTT: IoT messaging with Mosquitto (and CoAP)")
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
# The Kathara export would reveal the grader's hidden machine.
export_kathara_project = False
eval_interval_without_exam_mode = 180
eval_before_exit = True
record_sessions = False

DOMAIN = "factory.lan"
CLOUD_HOST = "mqtt.cloud.example.net"
IMAGE = sre_docker_image("monitoring13")
# A broker, the sensor and the kiosk: mosquitto and the services under a genuine systemd.  monitoring13
# weighs 14 by default (Prometheus, Nagios...): here systemd and one small daemon, an init13 machine.
INIT = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init", "weight": 12}
# The simulated devices, the operators' workstation and the probe: Python and the clients only.
LIGHT = {"image": IMAGE, "weight": 1}
INIT_MACHINES = ("broker", "sensor", "bms", "gw", "cloud", "legacy", "kiosk")
PROBE_DIR = "/etc/sre-mqtt"
WATCH_FILE = "/run/sre-mqtt-watch.json"
WATCH_WAIT = 8.0

# part 1 / 2: the topics of the plant
NOTICE_TOPIC = "plant/ops/notice"
STALE_TOPIC = "plant/line2/press/alarm"
FIRMWARE_TOPIC = "plant/line1/plc/firmware"
SETPOINT_TOPIC = "plant/line3/furnace/temperature/setpoint"
QOS_TOPICS = ("plant/line1/oven/temperature", "plant/line1/conveyor/speed", "plant/line1/press/strokes")
HIDDEN_MACHINES = ("spindle", "lathe", "mill", "drill", "grinder", "bandsaw", "welder", "polisher")
HISTORIAN = "historian"
ALARM_FILTER = "plant/+/+/alarm"
ALARM_TOPICS = ("plant/line1/oven/alarm", "plant/line3/furnace/alarm")
# part 3
KEEPALIVES = (10, 15, 20, 25, 30)
SENSOR_SCRIPT = "/usr/local/bin/read-temperature"
SENSOR_UNIT = "sensor.service"
RESTART_SEC = 2
# part 4 / 5
BMS_USERS = ("admin", "dashboard", "thermo1", "thermo2")
FACTORY_CA = "/root/ca"
IDENTITY_CN = "thermo3"
CONSOLE_CN = "ops-console"
# part 6
SITES = ("lille", "nantes", "rennes", "grenoble", "toulouse", "metz", "brest", "dijon")
CLOUD_ADMIN = "cloud-admin"
METERS = ("m1", "m2")
# part 7: the faults of line 2, one of each family
BROKER_FAULTS = ("local_only", "loopback", "firewall")
ACCESS_FAULTS = ("acl_read", "bad_password", "panel_topic")
CLIENT_FAULTS = ("same_id", "case", "slash")
PRESS_TOPIC = "line2/press/pressure"
PANEL_LOG = "/var/log/panel.log"
PRESS_ENV, PANEL_ENV = "/etc/default/press-gateway", "/etc/default/panel"
FRESH_SECONDS, FRESH_COUNT = 6, 3     # the press publishes once a second
# bonus MQTT 5
SERIAL_TOPIC = "site/services/serial/request"
MAINTENANCE_TOPIC = "site/notice/maintenance"
ASSETS = ("press-1", "press-2", "press-3", "oven-1", "oven-2", "furnace-1")
EXPIRIES = (1800, 3600, 5400, 7200)
# bonus CoAP
COAP_WORDS = ("k7f2", "q9x4", "z3m8", "h5v1", "r2d6", "w8p3")


def _token(n: int = 8) -> str:
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def _password() -> str:
    return secrets.token_urlsafe(9).replace("-", "x").replace("_", "y")


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    # part 1
    hidden_machine: str = ""
    firmware: str = ""
    notice: str = ""
    stale_payload: str = ""
    filter_line: int = 2
    # part 2: the QoS of each topic of QOS_TOPICS
    qos: list = field(default_factory=list)
    # part 3
    sensor_id: str = ""
    keepalive: int = 15
    # part 4 / 5
    passwords: dict = field(default_factory=dict)
    ca_cert: str = ""
    ca_key: str = ""
    bms_cert: str = ""
    bms_key: str = ""
    thermo3_cert: str = ""
    thermo3_key: str = ""
    console_cert: str = ""
    console_key: str = ""
    rogue_cert: str = ""
    intruder_cert: str = ""
    intruder_key: str = ""
    # part 6
    site: str = ""
    site_password: str = ""
    cloud_admin_password: str = ""
    cloud_ca_cert: str = ""
    cloud_cert: str = ""
    cloud_key: str = ""
    # part 7
    faults: list = field(default_factory=list)
    line2_passwords: dict = field(default_factory=dict)
    wrong_password: str = ""
    # bonus MQTT 5
    serials: dict = field(default_factory=dict)
    asked_asset: str = ""
    expiry: int = 3600
    owner: str = ""
    # bonus CoAP
    coap_word: str = ""
    coap_secret: str = ""
    coap_name: str = ""
    coap_nonce: str = ""

    @classmethod
    def generate(cls):
        data = cls()
        data.hidden_machine = random.choice(HIDDEN_MACHINES)
        data.firmware = f"{random.randint(2, 6)}.{random.randint(0, 9)}.{random.randint(10, 99)}"
        data.notice = f"shift-{_token(6)}"
        data.stale_payload = f"OVERPRESSURE {random.randint(210, 260)} bar"
        data.filter_line = random.choice((2, 3))
        data.qos = random.sample([0, 1, 2], 3)
        data.sensor_id = f"sensor-{random.randint(10, 99)}"
        data.keepalive = random.choice(KEEPALIVES)
        data.passwords = {user: _password() for user in BMS_USERS}
        data.ca_cert, data.ca_key = generate_ca_pem(f"Factory CA {DOMAIN}")
        data.bms_cert, data.bms_key = generate_server_cert_pem(data.ca_cert, data.ca_key, f"bms.{DOMAIN}")
        data.thermo3_cert, data.thermo3_key = generate_client_cert_pem(data.ca_cert, data.ca_key, IDENTITY_CN)
        data.console_cert, data.console_key = generate_client_cert_pem(data.ca_cert, data.ca_key, CONSOLE_CN)
        rogue_cert, rogue_key = generate_ca_pem(f"Factory CA {DOMAIN}")   # the same name, another key
        data.rogue_cert = rogue_cert
        data.intruder_cert, data.intruder_key = generate_client_cert_pem(rogue_cert, rogue_key, IDENTITY_CN)
        data.site = random.choice(SITES)
        data.site_password = _password()
        data.cloud_admin_password = _password()
        cloud_ca_cert, cloud_ca_key = generate_ca_pem("Example Cloud Root CA")
        data.cloud_ca_cert = cloud_ca_cert
        data.cloud_cert, data.cloud_key = generate_server_cert_pem(cloud_ca_cert, cloud_ca_key, CLOUD_HOST)
        data.faults = [random.choice(BROKER_FAULTS), random.choice(ACCESS_FAULTS), random.choice(CLIENT_FAULTS)]
        data.line2_passwords = {user: _password() for user in ("admin", "press", "panel")}
        data.wrong_password = _password()
        data.serials = {asset: f"SN-{random.randint(100000, 999999)}" for asset in ASSETS}
        data.asked_asset = random.choice(ASSETS)
        data.expiry = random.choice(EXPIRIES)
        data.owner = f"team-{_token(4)}"
        data.coap_word = random.choice(COAP_WORDS)
        data.coap_secret = f"CAL-{random.randint(1000, 9999)}-{_token(4).upper()}"
        data.coap_name = f"note-{_token(4)}"
        data.coap_nonce = _token(10)
        # addresses
        data.nets.wan = random_ipv4networks(masks=24, from_network=IPv4Network("198.18.0.0/15"))[0]
        data.nets.plant, data.nets.office, data.nets.building, data.nets.site, data.nets.line2 = random_ipv4networks(
            masks=[24, 24, 24, 24, 24], from_private_network=True,
            exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])
        (data.ips.router_plant, data.ips.broker, data.ips.sensor, data.ips.plc,
         data.ips.probe_plant) = random_ipv4s(data.nets.plant, 5)
        data.ips.router_office, data.ips.ops = random_ipv4s(data.nets.office, 2)
        data.ips.router_building, data.ips.bms, data.ips.hvac, data.ips.probe_building = random_ipv4s(data.nets.building, 4)
        data.ips.router_site, data.ips.gw, data.ips.meter, data.ips.probe_site = random_ipv4s(data.nets.site, 4)
        data.ips.router_wan, data.ips.cloud, data.ips.probe_wan = random_ipv4s(data.nets.wan, 3)
        data.ips.router_line2, data.ips.legacy, data.ips.kiosk, data.ips.probe_line2 = random_ipv4s(
            data.nets.line2, 4)
        return data

    # -- derived values ------------------------------------------------------------------------

    def ip(self, name: str) -> str:
        return str(getattr(self.ips, name).ip)

    @property
    def hidden_topic(self) -> str:
        return f"plant/line1/{self.hidden_machine}/vibration"

    @property
    def sensor_topic(self) -> str:
        return f"plant/line1/{self.sensor_id}/temperature"

    @property
    def status_topic(self) -> str:
        return f"plant/line1/{self.sensor_id}/status"

    @property
    def site_user(self) -> str:
        return f"site-{self.site}"

    @property
    def bridge_id(self) -> str:
        return f"gw-{self.site}"

    def plant_topics(self) -> List[str]:
        """Every topic the plant broker carries once the students' sensor runs (their notice aside)."""
        return [*QOS_TOPICS, self.hidden_topic, FIRMWARE_TOPIC, self.sensor_topic, self.status_topic,
                "plant/line2/oven/temperature", "plant/line2/press/pressure", "plant/line2/press/hydraulics/pressure",
                STALE_TOPIC, "plant/line3/furnace/temperature", SETPOINT_TOPIC, "plant/line3/furnace/status"]

    def temperature_topics(self) -> List[str]:
        return [t for t in self.plant_topics() if t.split("/")[-1] == "temperature" and len(t.split("/")) == 4]


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "router": {"color": "lightblue"},
        "broker": {**INIT, "color": "lightyellow"},
        "sensor": {**INIT, "color": "lightgreen"},
        "plc": {**LIGHT, "color": "lightgrey", "allow_connection": False},
        "ops": {**LIGHT, "color": "lightgreen"},
        "bms": {**INIT, "color": "lightyellow"},
        "hvac": {**LIGHT, "color": "lightgrey", "allow_connection": False},
        "gw": {**INIT, "color": "lightyellow"},
        "meter": {**LIGHT, "color": "lightgrey", "allow_connection": False},
        "cloud": {**INIT, "color": "lightgrey", "allow_connection": False},
        "legacy": {**INIT, "color": "lightyellow"},
        "kiosk": {**INIT, "color": "lightgreen"},
        # Hidden helper of the auto-grader: MQTT scenarios (paho-mqtt) and CoAP requests.
        "probe": {**LIGHT, "hidden": True, "allow_connection": False},
    }
    _network_specs = {
        "plant": {"color": "lightyellow"},
        "office": {"color": "lightgreen"},
        "building": {"color": "lightpink"},
        "site": {"color": "lightblue"},
        "wan": {"color": "lightgrey"},
        "line2": {"color": "orange"},
    }
    _topology = {
        "plant": {"router": 0, "broker": 0, "sensor": 0, "plc": 0, "probe": 0},
        "office": {"router": 1, "ops": 0},
        "building": {"router": 2, "bms": 0, "hvac": 0, "probe": 1},
        "site": {"router": 3, "gw": 0, "meter": 0, "probe": 2},
        "wan": {"router": 4, "cloud": 0, "probe": 3},
        "line2": {"router": 5, "legacy": 0, "kiosk": 0, "probe": 4},
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        default = IPv4Network("0.0.0.0/0")

        def host(ip, gw):
            return [([ip], [(default, gw.ip)])]

        self.net_config = {
            "router": [([d.ips.router_plant], []), ([d.ips.router_office], []), ([d.ips.router_building], []),
                       ([d.ips.router_site], []), ([d.ips.router_wan], []), ([d.ips.router_line2], [])],
            "probe": [([d.ips.probe_plant], [(default, d.ips.router_plant.ip)]), ([d.ips.probe_building], []),
                      ([d.ips.probe_site], []), ([d.ips.probe_wan], []), ([d.ips.probe_line2], [])],
        }
        for net, machines in (("plant", ("broker", "sensor", "plc")), ("office", ("ops",)),
                              ("building", ("bms", "hvac")), ("site", ("gw", "meter")), ("wan", ("cloud",)),
                              ("line2", ("legacy", "kiosk"))):
            for m in machines:
                self.net_config[m] = host(getattr(d.ips, m), getattr(d.ips, f"router_{net}"))

        self.informations = (
            no_tr("## ")
            + title
            + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("MQTT in a nutshell"), tag="intro")
            + tr("""

**MQTT** (*Message Queuing Telemetry Transport*, OASIS standard: version 3.1.1 in 2014, version 5 in
2019) carries the messages of the Internet of Things: sensors, machines, meters, cars, home
automation. It runs over TCP (port **1883**, **8883** with TLS) and costs a two-byte header at the
least: it suits small devices and poor links.

It follows the **publish / subscribe** model. Clients never talk to each other: they all connect to
a server, the **broker**, which receives every message and hands it to the clients that asked for
it.

- A **publisher** sends a message (any bytes: a number, a JSON text, an image) on a **topic**, a
  name such as `plant/line1/oven/temperature`.
- A **subscriber** tells the broker which topics it wants, with **topic filters** that may hold
  wildcards.
- Neither knows about the other. A new consumer (a dashboard, a database) subscribes without
  touching the devices, and a device can publish while nobody listens.

The broker of this lab is **Mosquitto** 2.0 (Eclipse), the most common free broker. Others are EMQX,
HiveMQ, VerneMQ, RabbitMQ (with a plug-in), and the brokers of the clouds (AWS IoT Core, Azure IoT
Hub).

| packet | direction | role |
|---|---|---|
| CONNECT / CONNACK | client → broker / back | opening the session (client id, credentials, keepalive, will); the CONNACK carries the result |
| PUBLISH | both ways | a message: topic, QoS, retain flag, payload |
| PUBACK, PUBREC, PUBREL, PUBCOMP | both ways | the acknowledgements of QoS 1 and 2 |
| SUBSCRIBE / SUBACK | client → broker / back | topic filters and the QoS granted |
| UNSUBSCRIBE / UNSUBACK | client → broker / back | |
| PINGREQ / PINGRESP | client → broker / back | "I am alive" when there is nothing else to send |
| DISCONNECT | client → broker (both in MQTT 5) | a clean end: no last will |
""")
            + info_subtitle(tr("Topics and wildcards"), tag="topics")
            + tr("""

A topic is a UTF-8 string split into **levels** by `/`: `plant/line1/oven/temperature` has four
levels. Topics are not declared: one exists as soon as somebody publishes on it. Usual habits:

- from the general to the particular (`site/building/room/device/measure`);
- no leading `/` (`/plant/x` has an empty first level and is **another** topic than `plant/x`);
- no spaces; and remember that the case matters (`Plant/x` ≠ `plant/x`);
- topics starting with `$` are the broker's own: `$SYS/broker/version`,
  `$SYS/broker/clients/connected`... (Mosquitto's statistics).

A subscriber gives a **filter**, which may hold two wildcards:

| wildcard | matches | example | matches | does not match |
|---|---|---|---|---|
| `+` | exactly one level, whole | `plant/+/oven/temperature` | `plant/line1/oven/temperature` | `plant/line1/oven/temperature/raw` |
| `#` | any number of levels (zero included), **last** level only | `plant/line1/#` | `plant/line1`, `plant/line1/press/strokes` | `plant/line2/press/strokes` |

`+` and `#` stand for whole levels: `plant/line+` and `plant/#/temperature` are **invalid**. A filter
that starts with a wildcard (`#`, `+/...`) does not match the `$...` topics: subscribe to
`$SYS/#` explicitly. Wildcards exist for subscribers only: a message is always published on one
precise topic.
""")
            + info_subtitle(tr("Publishing and subscribing: the Mosquitto clients"), tag="clients")
            + tr("""

`mosquitto_sub` subscribes and prints what it receives; `mosquitto_pub` publishes one message (or
one per line of its input with `-l`). Their common options:

| option | meaning |
|---|---|
| `-h host`, `-p port` | the broker (default `localhost`, 1883) |
| `-t topic` | topic to publish on / filter to subscribe to (several `-t` for `mosquitto_sub`) |
| `-m text`, `-n`, `-l` | the payload, an empty payload, one message per input line (the connection stays open) |
| `-q 0/1/2` | the QoS (section @@ref:qos@@) |
| `-r` | retained message (section @@ref:retained@@) |
| `-i id`, `-c` | client id; persistent session (`mosquitto_sub`, section @@ref:sessions@@) |
| `-k seconds` | keepalive (5 to 65535, default 60) |
| `--will-topic`, `--will-payload`, `--will-qos`, `--will-retain` | the last will (section @@ref:will@@) |
| `-u user`, `-P password` | credentials (section @@ref:auth@@) |
| `--cafile`, `--cert`, `--key` | TLS (section @@ref:tls@@) |
| `-V 5`, `-D command property value` | MQTT 5 and its properties (section @@ref:mqtt5@@) |
| `-v`, `-F format` | (`mosquitto_sub`) print the topic; free format: `%t` topic, `%p` payload, `%q` QoS, `%r` retain flag, `%U` Unix time, `%j` JSON |
| `-C n`, `-W seconds`, `-E` | (`mosquitto_sub`) exit after n messages, after a delay, right after subscribing |
| `-d` | debug: every packet sent and received (`Received PUBLISH (d0, q1, r0, m3, 'a/b', ...)`) |

```
mosquitto_sub -h broker -t 'plant/#' -v                 # everything of the plant
mosquitto_sub -h broker -t 'plant/+/+/temperature' -F '%q %r %t %p'
mosquitto_pub -h broker -t plant/ops/notice -m "hello"
mosquitto_sub -h broker -t '$SYS/broker/version' -C 1   # quote the $ and the wildcards for the shell
```

`tcpdump -n -A port 1883` or `tshark -i eth0 -Y mqtt` shows the packets themselves (tshark decodes
MQTT, its field names start with `mqtt.`: `mqtt.msgtype`, `mqtt.qos`, `mqtt.topic`).
""")
            + info_subtitle(tr("Retained messages"), tag="retained")
            + tr("""

A subscriber normally receives only what is published **after** it subscribed. A device that
publishes its state every hour, or once at boot, would leave a new dashboard blank for an hour.

A message published with the **retain** flag is kept by the broker, **one per topic** (the last one
replaces the previous one), and sent at once to every new subscriber of a matching filter, with the
retain flag set (`%r` = 1 in `mosquitto_sub -F`). It is the "last known value" of the topic:
configuration, firmware version, the status of a device (`online` / `offline`).

A retained message stays until it is replaced. To **delete** it, publish an empty retained message
on its topic: `mosquitto_pub -t topic -r -n`. A wrong retained alarm would otherwise be shown again
to every new subscriber, forever (Mosquitto writes them to its database, so they also survive a
restart).
""")
            + info_subtitle(tr("Quality of service"), tag="qos")
            + tr("""

Each publication has a **QoS** (*quality of service*), on each leg: publisher → broker, then broker →
each subscriber.

| QoS | promise | exchange (sender → receiver) |
|---|---|---|
| 0 | at most once: "fire and forget", lost if the link drops | PUBLISH |
| 1 | at least once: repeated until acknowledged, duplicates possible | PUBLISH → PUBACK |
| 2 | exactly once: a four-step handshake | PUBLISH → PUBREC → PUBREL → PUBCOMP |

A QoS 1 or 2 PUBLISH carries a **packet identifier** that its acknowledgements repeat; the sender
keeps the message until the end of the exchange and sends it again (DUP flag) after a reconnection.
QoS 2 costs two round trips: billing, commands that must not be applied twice.

A subscriber states the **maximum** QoS it wants in its SUBSCRIBE; the broker delivers each message
at the **lower** of the publication's QoS and the subscription's. To see the QoS a device publishes
with, subscribe at QoS 2 (`mosquitto_sub -q 2 -F '%q %t'`), or capture: `mosquitto_sub -d` prints
`q0` / `q1` / `q2`.
""")
            + info_subtitle(tr("Sessions"), tag="sessions")
            + tr("""

The broker identifies a client by its **client id** (`-i`; the clients draw a random one when it is
not given). The **session** of a client is its subscriptions plus, while it is offline, the QoS 1 and
2 messages waiting for it.

- **Clean session** (MQTT 3.1.1 `cleanSession = 1`, the default): the session ends with the
  connection. A client that comes back has no subscription, and has missed everything.
- **Persistent session** (`cleanSession = 0`, `mosquitto_sub -c`): the broker keeps the
  subscriptions after the disconnection and **queues** the QoS 1 / 2 messages that match them
  (QoS 0 messages are not kept). When the client reconnects with the same client id, the CONNACK
  says *session present* and the queued messages arrive at once. Mosquitto keeps up to 1000 messages
  per client (`max_queued_messages`) and writes the sessions to its database (`persistence true`).
- In MQTT 5 the two ideas are split: *clean start* at the connection, and a *session expiry
  interval* (how long the session survives the disconnection; `mosquitto_sub -x`).

A client id must be **unique**: when a second client connects with an id in use, the broker closes
the first connection (log: `Client X already connected, closing old connection.`). Two programs with
the same id kick each other out in a loop.

```
mosquitto_sub -h broker -i historian -c -q 1 -t 'plant/+/+/alarm' -E   # create the session, then leave
```
""")
            + info_subtitle(tr("Keepalive and last will"), tag="will")
            + tr("""

TCP does not notice a peer that vanished (power cut, cable, Wi-Fi out of range) until it tries to
send. So each client announces a **keepalive** K in its CONNECT (`-k`, seconds): it promises to send
a packet at least every K seconds, a **PINGREQ** (answered by a PINGRESP) when it has nothing to
publish. A broker that hears nothing from a client for **1.5 × K** seconds closes the connection
(Mosquitto's log: `Client X has exceeded timeout, disconnecting.`).

The **last will** (*will message*) is a message the client hands over in its CONNECT: topic, payload,
QoS, retain flag. The broker publishes it **if the client disappears without a DISCONNECT**: keepalive
expired, socket closed by a crash, kill -9, network error. A clean disconnection discards it.

The classic pattern, *birth and death messages*, gives the status of a device as a retained message:

- at start, the device publishes `online`, retained, on `.../status` (the birth message);
- its will is `offline`, retained, on the same topic;
- every subscriber of `.../status`, even a new one, knows whether the device is alive.

```
mosquitto_pub -h broker -r -q 1 -t plant/line1/dev1/status -m online
reader | mosquitto_pub -h broker -i dev1 -k 20 -t plant/line1/dev1/temperature -l \\
      --will-topic plant/line1/dev1/status --will-payload offline --will-retain --will-qos 1
```

`mosquitto_pub -l` keeps one connection open and publishes each line of its input; it reconnects
by itself when the broker comes back.

**A device as a service.** systemd keeps a program running: a unit
`/etc/systemd/system/name.service` with `ExecStartPre=` (run first, e.g. the birth message),
`ExecStart=` (the program; a pipeline needs `/bin/sh -c '...'` or a script), `Restart=always` and
`RestartSec=` (restart it after a crash), `[Install] WantedBy=multi-user.target`; then
`systemctl daemon-reload`, `systemctl enable --now name`. `systemctl kill -s KILL name` simulates a
crash.
""")
            + info_subtitle(tr("The Mosquitto broker"), tag="broker")
            + tr("""

Debian's layout:

| file | role |
|---|---|
| `/etc/mosquitto/mosquitto.conf` | main file: persistence, log, `include_dir /etc/mosquitto/conf.d` |
| `/etc/mosquitto/conf.d/*.conf` | **your** settings, one file or several |
| `/var/log/mosquitto/mosquitto.log` | the log: connections, errors (`journalctl -u mosquitto` for the start) |
| `/var/lib/mosquitto/mosquitto.db` | the database: retained messages, persistent sessions |
| `/etc/mosquitto/certs`, `ca_certificates` | conventional places for the TLS files |

`systemctl restart mosquitto` applies a new configuration; `systemctl reload mosquitto` (SIGHUP)
reloads the password and ACL files without dropping the clients. `systemctl status mosquitto` and the
log tell why a broker does not start.

**Listeners.** Since version 2.0, a Mosquitto **without any `listener` line runs in "local only
mode"**: it listens on 127.0.0.1 and ::1 only (log: `Starting in local only mode`). Every broker
reachable from the network needs:

```
listener 1883             # all addresses; "listener 1883 192.0.2.1" binds to one address
allow_anonymous true      # 2.0 refuses the clients without credentials by default
```

`ss -ltnp | grep mosquitto` shows where it listens. The options that follow a `listener` line
(`certfile`, `require_certificate`...) belong to that listener; `allow_anonymous`, `password_file` and
`acl_file` are global unless `per_listener_settings true`.

**Files read as the user `mosquitto`.** The broker starts as root, binds its ports, then drops its
privileges to the user `mosquitto`, and only then opens the password file, the ACL file and the TLS
keys. A file of mode 0600 owned by root (what `mosquitto_passwd -c` and `openssl` create) stops it:
`Error: Unable to open pwfile`, `Unable to load server key file ... Permission denied`. Give them to
it: `chown mosquitto:mosquitto file; chmod 600 file`. (Version 2.0.21 prints warnings about the owner
or group of these files whatever you choose: they are harmless.)
""")
            + info_subtitle(tr("Authentication and access control"), tag="auth")
            + tr("""

**Passwords.** `allow_anonymous false` refuses the clients without a user name. `password_file`
names a file of `user:hash` lines, managed with `mosquitto_passwd`:

```
mosquitto_passwd -c -b /etc/mosquitto/passwd admin S3cret     # -c creates (overwrites!) the file
mosquitto_passwd -b /etc/mosquitto/passwd dashboard Other1    # adds or changes a user
mosquitto_passwd -D /etc/mosquitto/passwd dashboard           # deletes a user
```

The hashes start with `$7$`: PBKDF2 with SHA-512 and a salt (`$6$` was salted SHA-512, Mosquitto 1.x).
A refused login gets a CONNACK "not authorised" (code 5 in MQTT 3.1.1, 0x87 = 135 in MQTT 5), and the
client stops: `Connection error: Connection Refused: not authorised.`

**ACLs.** As soon as `acl_file` is set, **everything not granted is denied**. The file:

```
# rules for everybody (anonymous clients included) come first, before any "user" line
topic read $SYS/#

user admin
topic readwrite #

user dashboard
topic read plant/#

# for every authenticated client: %u = its user name, %c = its client id
pattern write devices/%u/#
pattern read devices/%u/config
```

`topic [read|write|readwrite|deny] filter` (readwrite when omitted) applies to the user of the last
`user` line; `pattern` lines apply to every client, with `%u` and `%c` replaced: one line serves all
the devices, a new device needs an account only. The filter may hold wildcards; `read` covers what a
client receives, `write` what it publishes.

A denial is **silent**: a subscription to a forbidden topic is acknowledged (SUBACK with the QoS
granted) but nothing is ever delivered; a forbidden publication is acknowledged too (PUBACK
"success" in MQTT 3.1.1, "not authorised" 0x87 only in MQTT 5) and dropped. Test each rule with a
second client that watches. `systemctl reload mosquitto` applies a changed password or ACL file.
""")
            + info_subtitle(tr("TLS"), tag="tls")
            + tr("""

Without TLS, passwords and payloads cross the network in clear (`tcpdump -A port 1883`). A TLS
listener, conventionally on **8883**:

```
listener 8883
cafile   /etc/mosquitto/ca_certificates/ca.crt   # the CA of the client certificates (and the chain)
certfile /etc/mosquitto/certs/server.crt
keyfile  /etc/mosquitto/certs/server.key         # readable by the user mosquitto
```

The client checks the server's certificate against a CA it trusts (`--cafile ca.crt`) and checks
the **name**: the host name the client used must be in the certificate's **subjectAltName**
(`DNS:bms.factory.lan`); current clients no longer read the CN. `--insecure` skips the name check (a
test only).

```
openssl req -new -newkey rsa:2048 -nodes -keyout server.key -subj "/CN=bms.factory.lan" -out server.csr
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \\
        -extfile <(printf "subjectAltName=DNS:bms.factory.lan") -out server.crt
openssl x509 -in server.crt -noout -text          # check: Issuer, Subject Alternative Name
mosquitto_sub -h bms.factory.lan -p 8883 --cafile ca.crt -u user -P pass -t '#' -v
```

**Client certificates.** On a listener with `require_certificate true` every client must show a
certificate signed by the `cafile`: the TLS handshake fails otherwise (`ssl/tls alert certificate
unknown` in the log). With `use_identity_as_username true` the **CN** of the certificate becomes
the client's user name (the ACLs and the `%u` patterns apply to it) and the password file is not
used on that listener: a device is authenticated by its key, which never leaves it.

```
listener 8884
cafile   /etc/mosquitto/ca_certificates/ca.crt
certfile /etc/mosquitto/certs/server.crt
keyfile  /etc/mosquitto/certs/server.key
require_certificate true
use_identity_as_username true
```

```
mosquitto_pub -h bms.factory.lan -p 8884 --cafile ca.crt --cert dev.crt --key dev.key -t ... -m ...
```

The log shows the identity: `New client connected from ... as ... (p2, c1, k60, u'thermo3')`.
""")
            + info_subtitle(tr("Bridges"), tag="bridge")
            + tr("""

A **bridge** links two brokers: a site broker connects to a central one as a client and forwards
chosen topics, in one direction or both. The site keeps working when the link is down (local
clients use the local broker) and the central broker sees one connection per site instead of one per
device. In Mosquitto it is a `connection` block of the site broker:

```
connection cloud                                  # the bridge's name
address mqtt.cloud.example.net:8883
bridge_cafile /etc/mosquitto/certs/cloud-ca.crt   # TLS towards the remote broker
remote_username site-x
remote_password ...
remote_clientid gw-x                              # its client id on the remote broker
topic meters/# out 1 "" factory/x/
topic # in 1 commands/ cmd/x/
```

`topic pattern direction qos local_prefix remote_prefix`: `out` (local → remote), `in` (remote →
local) or `both`. The prefixes **remap** the topics: the local topic is `local_prefix + pattern`,
the remote one `remote_prefix + pattern`. Above, the local `meters/m1/power` is published on the
remote broker as `factory/x/meters/m1/power`, and the remote `cmd/x/valve` arrives locally as
`commands/valve`. `""` stands for an empty prefix.

The bridge publishes its state, `1` (connected) or `0`, retained, on
`$SYS/broker/connection/<remote_clientid>/state` (`notifications true`, the default). It connects
with a persistent session by default (`cleansession false`): what the remote side publishes while the
link is down is queued for it. The remote broker logs `New bridge connected ... as gw-x (..., u'site-x')`.
Two bridges forwarding the same topics both ways make a loop: map them to distinct prefixes.
""")
            + info_subtitle(tr("MQTT 5"), tag="mqtt5")
            + tr("""

MQTT 5 (`mosquitto_pub -V 5`; Mosquitto 2.0 speaks 3.1, 3.1.1 and 5) keeps the packets of 3.1.1 and
adds:

- **reason codes** in every acknowledgement: CONNACK, PUBACK, SUBACK... say why
  (0x87 = 135 *not authorised*, 0x97 *quota exceeded*, 0x80 *unspecified error*...);
- **properties**, typed fields of the packets (`-D <packet> <property> <value>` in the Mosquitto
  clients):
  - `message-expiry-interval` (seconds): the broker drops the message when it is too old, retained or
    queued; a subscriber receives the time left;
  - `user-property name value`: free metadata (pairs), like HTTP headers;
  - `response-topic` and `correlation-data`: **request / response** over MQTT; `mosquitto_rr`
    publishes a request with a response topic (`-e`) and prints the first answer;
  - `session-expiry-interval` (CONNECT): how long a session survives the connection (replaces the
    *clean session* flag), `-x` in `mosquitto_sub`;
  - `topic-alias`: a number in place of a long topic;
- **shared subscriptions**: `$share/group/filter`: the subscribers of one group share the messages
  (each message to one of them), a load balancer for consumers;
- server-side DISCONNECT with a reason, flow control (*receive maximum*), maximum packet size.

```
mosquitto_pub -V 5 -h gw -t a/b -m hello -r -D publish message-expiry-interval 600 \\
              -D publish user-property owner me
mosquitto_sub -V 5 -h gw -t a/b -F '%t %p %P'      # %P: the user properties
mosquitto_rr -h gw -t some/request/topic -e my/reply/topic -m question
```
""")
            + info_subtitle(tr("CoAP"), tag="coap")
            + tr("""

**CoAP** (*Constrained Application Protocol*, RFC 7252) is the other protocol of the Internet of
Things: a REST protocol, like HTTP, for devices too small for TCP and HTTP. It runs over **UDP
port 5683** (5684 with DTLS) with a four-byte header.

- **Resources** named by URIs (`coap://host/sensors/temperature`), methods GET, POST, PUT, DELETE.
- Messages **CON** (confirmable: repeated until an **ACK**), **NON** (non confirmable), ACK, RST.
- Response codes `class.detail`, like HTTP's: **2.01 Created**, 2.02 Deleted, **2.04 Changed**,
  **2.05 Content**, 4.04 Not Found, 4.05 Method Not Allowed...
- **Discovery**: `GET /.well-known/core` lists the resources of a server in the *CoRE link format*
  (RFC 6690): `</sensors/temp>;rt="temperature";ct=0;obs`.
- **Observe** (option 6, RFC 7641): a GET with Observe registers the client, which then receives
  each new state of the resource: publish / subscribe on one resource.

Unlike MQTT, CoAP has no broker: a client asks a server, the device itself. Gateways translate
CoAP to MQTT or HTTP. The libcoap tools:

```
coap-client -m get coap://plc/.well-known/core          # discovery
coap-client -m get coap://plc/time                      # GET
coap-client -m get -s 10 coap://plc/time                # observe for 10 s
coap-client -m put coap://plc/a/b -e "text"             # PUT; -v 6 shows the messages and the codes
coap-server -d 32                                       # an example server; -d: resources created by PUT
```
""")
            + info_subtitle(tr("Troubleshooting a broker"), tag="troubleshooting")
            + tr("""

Go from the bottom up:

1. **Does the broker run?** `systemctl status mosquitto`, `journalctl -u mosquitto`, the end of
   `/var/log/mosquitto/mosquitto.log` (a file it cannot read, a syntax error, a port in use).
2. **Where does it listen?** `ss -ltnp`: `127.0.0.1:1883` only means local only mode or a listener bound
   to the loopback.
3. **Does the network reach it?** `nc -vz broker 1883`; a firewall (`nft list ruleset`) on the way or
   on the broker itself.
4. **Is the client accepted?** `mosquitto_sub -d ...` prints the CONNACK; the log names the refused
   clients.
5. **Is the message allowed and delivered?** A forbidden publication or subscription fails silently
   (section @@ref:auth@@): watch with a second client with full rights; mind the case and the
   leading `/` of the topics.
6. **Does the client stay connected?** Repeated `already connected, closing old connection` lines:
   two clients share one client id.
""")
            + info_subtitle(tr("Cheat sheet"), tag="cheatsheet")
            + tr("""

| task | command |
|---|---|
| everything of a broker | `mosquitto_sub -h host -t '#' -v` (and `-t '$SYS/#'`) |
| QoS and retain flag of what arrives | `mosquitto_sub -h host -q 2 -t filter -F '%q %r %t %p'` |
| publish a retained message / delete it | `mosquitto_pub -h host -r -t topic -m text` / `-r -n` |
| persistent session | `mosquitto_sub -h host -i id -c -q 1 -t filter -E` |
| create the password file / add a user | `mosquitto_passwd -c -b file user pass` / `mosquitto_passwd -b file user pass` |
| apply a configuration / reload passwords and ACLs | `systemctl restart mosquitto` / `systemctl reload mosquitto` |
| why it does not start | `systemctl status mosquitto`; `tail /var/log/mosquitto/mosquitto.log` |
| TLS client | `--cafile ca.crt [--cert c.crt --key c.key] -p 8883` |
| check a certificate | `openssl x509 -in c.crt -noout -subject -issuer -ext subjectAltName` |
| MQTT 5 request / response | `mosquitto_rr -h host -t request/topic -e reply/topic -m payload` |
| CoAP | `coap-client -m get coap://host/.well-known/core` |
""")
        )

    # -- files of the machines -------------------------------------------------------------------

    def hosts_content(self) -> str:
        d = self.data
        lines = ["127.0.0.1\tlocalhost"]
        for m in ("broker", "sensor", "plc", "ops", "bms", "hvac", "gw", "meter", "legacy", "kiosk"):
            lines.append(f"{d.ip(m)}\t{m}.{DOMAIN} {m}")
        lines.append(f"{d.ip('router_office')}\trouter.{DOMAIN} router")
        lines.append(f"{d.ip('cloud')}\t{CLOUD_HOST}")
        return "\n".join(lines) + "\n"

    @staticmethod
    def open_conf(comment: str) -> str:
        return conf_text([f"# {comment}", f"listener {MQTT_PORT}", "allow_anonymous true"])

    def sol_bms_auth_conf(self) -> str:
        return conf_text([f"listener {MQTT_PORT}", "allow_anonymous false", "password_file /etc/mosquitto/passwd",
                          "acl_file /etc/mosquitto/acl"])

    @staticmethod
    def sol_bms_acl() -> str:
        return ("user admin\ntopic readwrite #\n\n"
                "user dashboard\ntopic read bms/#\n\n"
                "# every thermostat: its own subtree, and its own set point only\n"
                "pattern write bms/%u/#\npattern read bms/%u/setpoint\n")

    @staticmethod
    def sol_bms_tls_conf() -> str:
        files = ["cafile /etc/mosquitto/ca_certificates/factory-ca.crt", f"certfile {MOSQUITTO_CERTS}/bms.crt",
                 f"keyfile {MOSQUITTO_CERTS}/bms.key"]
        return conf_text([f"listener {MQTTS_PORT}", *files, "", "listener 8884", *files, "require_certificate true",
                          "use_identity_as_username true"])

    def sol_bridge_conf(self) -> str:
        d = self.data
        return conf_text(["connection cloud", f"address {CLOUD_HOST}:{MQTTS_PORT}",
                          f"bridge_cafile {MOSQUITTO_CERTS}/cloud-ca.crt", f"remote_username {d.site_user}",
                          f"remote_password {d.site_password}", f"remote_clientid {d.bridge_id}",
                          f'topic meters/# out 1 "" factory/{d.site}/', f"topic # in 1 commands/ cmd/{d.site}/"])

    def cloud_conf(self) -> str:
        return conf_text(["# The cloud broker (managed by the lab)", f"listener {MQTTS_PORT}",
                          f"certfile {MOSQUITTO_CERTS}/cloud.crt", f"keyfile {MOSQUITTO_CERTS}/cloud.key",
                          "allow_anonymous false", "password_file /etc/mosquitto/passwd",
                          "acl_file /etc/mosquitto/acl"])

    def cloud_acl(self) -> str:
        s = self.data.site
        return (f"user {CLOUD_ADMIN}\ntopic readwrite #\n\n"
                f"user {self.data.site_user}\ntopic write factory/{s}/#\ntopic read cmd/{s}/#\n")

    def legacy_conf(self, fixed: bool = False) -> str:
        fault = None if fixed else self.data.faults[0]
        lines = ["# The broker of line 2"]
        if fault == "loopback":
            lines.append(f"listener {MQTT_PORT} 127.0.0.1")
        elif fault != "local_only":
            lines.append(f"listener {MQTT_PORT}")
        lines += ["allow_anonymous false", "password_file /etc/mosquitto/passwd", "acl_file /etc/mosquitto/acl"]
        return conf_text(lines)

    def legacy_acl(self, fixed: bool = False) -> str:
        fault = None if fixed else self.data.faults[1]
        press = "topic read line2/#" if fault == "acl_read" else "topic write line2/#"
        panel = "topic read line2/press" if fault == "panel_topic" else "topic read line2/#"
        return f"user admin\ntopic readwrite #\n\nuser press\n{press}\n\nuser panel\n{panel}\n"

    @staticmethod
    def legacy_nft() -> str:
        return ("table inet filter {\n"
                "\tchain input {\n"
                "\t\ttype filter hook input priority filter; policy accept;\n"
                f"\t\ttcp dport {MQTT_PORT} drop\n"
                "\t}\n"
                "}\n")

    def press_env(self, fixed: bool = False) -> str:
        d = self.data
        access = None if fixed else d.faults[1]
        client = None if fixed else d.faults[2]
        password = d.wrong_password if access == "bad_password" else d.line2_passwords["press"]
        client_id = "line2-kiosk" if client == "same_id" else "press-gateway"
        return (f"# Pressure gateway of line 2 (read by /usr/local/bin/press-gateway)\n"
                f"BROKER=legacy.{DOMAIN}\nPORT={MQTT_PORT}\nCLIENT_ID={client_id}\nUSERNAME=press\n"
                f"PASSWORD={password}\nTOPIC={PRESS_TOPIC}\n")

    def panel_env(self, fixed: bool = False) -> str:
        d = self.data
        client = None if fixed else d.faults[2]
        topic = {"case": "Line2/press/#", "slash": "/line2/press/#"}.get(client, "line2/press/#")
        client_id = "line2-kiosk" if client == "same_id" else "panel"
        return (f"# Display of line 2 (read by /usr/local/bin/panel)\n"
                f"BROKER=legacy.{DOMAIN}\nPORT={MQTT_PORT}\nCLIENT_ID={client_id}\nUSERNAME=panel\n"
                f"PASSWORD={d.line2_passwords['panel']}\nTOPIC={topic}\n")

    @staticmethod
    def read_temperature_script() -> str:
        return ("#!/bin/bash\n"
                "# The probe of the sensor: one temperature (degrees Celsius) every 2 seconds on its output.\n"
                "while true; do\n"
                "    printf '%d.%d\\n' $((20 + RANDOM % 6)) $((RANDOM % 10))\n"
                "    sleep 2\n"
                "done\n")

    @staticmethod
    def press_script() -> str:
        return ("#!/bin/bash\n"
                "# Pressure gateway of line 2: one reading per second to the broker of the line.\n"
                f". {PRESS_ENV}\n"
                "seq=0\n"
                "while true; do\n"
                "    seq=$((seq + 1))\n"
                "    printf '{\"seq\": %d, \"bar\": %d.%d}\\n' \"$seq\" $((180 + RANDOM % 20)) $((RANDOM % 10))\n"
                "    sleep 1\n"
                "done | mosquitto_pub -h \"$BROKER\" -p \"$PORT\" -i \"$CLIENT_ID\" -u \"$USERNAME\" -P \"$PASSWORD\" "
                "-t \"$TOPIC\" -q 1 -l\n")

    @staticmethod
    def panel_script() -> str:
        return ("#!/bin/bash\n"
                "# Display of line 2: one line per message received (Unix time, topic, payload).\n"
                f". {PANEL_ENV}\n"
                "exec mosquitto_sub -h \"$BROKER\" -p \"$PORT\" -i \"$CLIENT_ID\" -u \"$USERNAME\" -P \"$PASSWORD\" "
                f"-t \"$TOPIC\" -q 1 -F '%U %t %p' >> {PANEL_LOG}\n")

    @staticmethod
    def unit(description: str, exec_start: str, exec_start_pre: str = "") -> str:
        pre = f"ExecStartPre={exec_start_pre}\n" if exec_start_pre else ""
        return (f"[Unit]\nDescription={description}\nWants=network-online.target\nAfter=network-online.target\n\n"
                f"[Service]\n{pre}ExecStart={exec_start}\nRestart=always\nRestartSec={RESTART_SEC}\n\n"
                f"[Install]\nWantedBy=multi-user.target\n")

    def sol_sensor_script(self) -> str:
        d = self.data
        return ("#!/bin/sh\n"
                f"# {d.sensor_id}: its temperatures to the broker, with its last will\n"
                f"{SENSOR_SCRIPT} | mosquitto_pub -h broker.{DOMAIN} -i {d.sensor_id} -k {d.keepalive} "
                f"-t {d.sensor_topic} -l \\\n"
                f"    --will-topic {d.status_topic} --will-payload offline --will-retain --will-qos 1\n")

    def sol_sensor_unit(self) -> str:
        d = self.data
        return self.unit(f"Temperature sensor {d.sensor_id} (MQTT)", "/usr/local/bin/sensor-mqtt",
                         f"/usr/bin/mosquitto_pub -h broker.{DOMAIN} -q 1 -r -t {d.status_topic} -m online")

    # -- simulated devices ---------------------------------------------------------------------

    def plc_devices(self) -> List[dict]:
        d = self.data
        broker = d.ip("broker")
        line1 = [publication(topic, fmt, rng, qos=d.qos[k], interval=2) for k, (topic, fmt, rng) in enumerate(zip(
            QOS_TOPICS, ("{n:.1f}", "{n:.2f}", "{i}"), ((180, 220), (0.8, 1.2), (0, 1))))]
        line1.append(publication(d.hidden_topic, "{n:.3f}", (0.1, 2.5), qos=0, interval=3))
        others = [publication("plant/line2/oven/temperature", "{n:.1f}", (150, 170), interval=4),
                  publication("plant/line2/press/pressure", "{n:.1f}", (180, 200), interval=4),
                  publication("plant/line2/press/hydraulics/pressure", "{n:.1f}", (90, 110), interval=5),
                  publication("plant/line3/furnace/temperature", "{n:.0f}", (840, 860), interval=4),
                  publication("plant/line3/furnace/status", "running", interval=10)]
        return [device(conn_spec(broker, client_id="plc-line1"), publish=line1),
                device(conn_spec(broker, client_id="plc-line23"), publish=others)]

    def hvac_devices(self) -> List[dict]:
        d = self.data
        return [device(conn_spec(d.ip("bms"), username=user, password=d.passwords[user], client_id=f"hvac-{user}"),
                       publish=[publication(f"bms/{user}/temperature", "{n:.1f}", (19, 23), interval=3)],
                       subscribe=[(f"bms/{user}/setpoint", 1)])
                for user in ("thermo1", "thermo2")]

    def meter_devices(self) -> List[dict]:
        d = self.data
        gw = d.ip("gw")
        meters = [publication(f"meters/{m}/power", "{n:.0f}", (900, 1500), qos=1, interval=3) for m in METERS]
        responder = {"topic": SERIAL_TOPIC, "answers": d.serials, "default": "unknown asset"}
        return [device(conn_spec(gw, client_id="meters"), publish=meters),
                device(conn_spec(gw, client_id="asset-registry", version=5), responder=responder)]

    # -- states --------------------------------------------------------------------------------

    def write_and_own(self, machine: str, path: str, text: str, mode: int = 0o600, step: int = 1):
        """A file the broker reads after dropping its privileges (password, ACL, key): owned by mosquitto."""
        self.file(machine, path, text, permissions=mode, step=step)
        self.cmd(machine, f"chown mosquitto:mosquitto {path}", step=step)

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            if m in INIT_MACHINES:
                # privileged: /proc/sys is already writable (set_ip_forward's remount would fail)
                self.cmd(m, "sysctl -w net.ipv4.ip_forward=0 >/dev/null")
            else:
                set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m == "router"))
            self.file(m, "/etc/hosts", self.hosts_content())
            self.file(m, "/etc/resolv.conf", "")
        # the brokers the students configure: Debian's configuration plus a listener open to all
        self.file("broker", f"{MOSQUITTO_CONF_DIR}/plant.conf", self.open_conf("The broker of the plant"))
        self.file("bms", f"{MOSQUITTO_CONF_DIR}/bms.conf", self.open_conf("The broker of the building management"))
        self.file("gw", f"{MOSQUITTO_CONF_DIR}/site.conf", self.open_conf(f"The broker of the {d.site} site"))
        self.file("bms", f"{FACTORY_CA}/ca.crt", d.ca_cert)
        self.file("bms", f"{FACTORY_CA}/ca.key", d.ca_key, permissions=0o600)
        self.file("ops", "/root/factory-ca.crt", d.ca_cert)
        self.file("gw", f"{MOSQUITTO_CERTS}/cloud-ca.crt", d.cloud_ca_cert)
        # the cloud broker
        self.file("cloud", f"{MOSQUITTO_CONF_DIR}/cloud.conf", self.cloud_conf())
        self.file("cloud", f"{MOSQUITTO_CERTS}/cloud.crt", d.cloud_cert)
        self.write_and_own("cloud", f"{MOSQUITTO_CERTS}/cloud.key", d.cloud_key)
        self.write_and_own("cloud", "/etc/mosquitto/acl", self.cloud_acl())
        self.cmd("cloud", passwd_file_cmd("/etc/mosquitto/passwd", {CLOUD_ADMIN: d.cloud_admin_password,
                                                                   d.site_user: d.site_password}))
        # line 2: the broker and the kiosk, with their faults
        self.file("legacy", f"{MOSQUITTO_CONF_DIR}/line2.conf", self.legacy_conf())
        self.write_and_own("legacy", "/etc/mosquitto/acl", self.legacy_acl())
        self.cmd("legacy", passwd_file_cmd("/etc/mosquitto/passwd", d.line2_passwords))
        if d.faults[0] == "firewall":
            self.file("legacy", "/etc/nftables.conf", self.legacy_nft(), permissions=0o755)
            self.cmd("legacy", "nft -f /etc/nftables.conf")
        self.file("kiosk", "/usr/local/bin/press-gateway", self.press_script(), permissions=0o755)
        self.file("kiosk", "/usr/local/bin/panel", self.panel_script(), permissions=0o755)
        self.file("kiosk", PRESS_ENV, self.press_env())
        self.file("kiosk", PANEL_ENV, self.panel_env())
        self.file("kiosk", "/etc/systemd/system/press-gateway.service",
                  self.unit("Pressure gateway of line 2 (MQTT publisher)", "/usr/local/bin/press-gateway"))
        self.file("kiosk", "/etc/systemd/system/panel.service",
                  self.unit("Display of line 2 (MQTT subscriber)", "/usr/local/bin/panel"))
        # the sensor's probe
        self.file("sensor", SENSOR_SCRIPT, self.read_temperature_script(), permissions=0o755)
        for m in ("broker", "bms", "gw", "cloud", "legacy"):
            self.cmd(m, "systemctl start mosquitto; true")
        # the grader's probe and its certificates
        install_mqtt_probe(self, "probe")
        for name, text in (("factory-ca.crt", d.ca_cert), ("rogue-ca.crt", d.rogue_cert),
                           ("cloud-ca.crt", d.cloud_ca_cert), ("thermo3.crt", d.thermo3_cert),
                           ("intruder.crt", d.intruder_cert)):
            self.file("probe", f"{PROBE_DIR}/{name}", text)
        self.file("probe", f"{PROBE_DIR}/thermo3.key", d.thermo3_key, permissions=0o600)
        self.file("probe", f"{PROBE_DIR}/intruder.key", d.intruder_key, permissions=0o600)
        # the simulated devices (they retry until their broker answers)
        start_simulator(self, "plc", self.plc_devices())
        start_simulator(self, "hvac", self.hvac_devices())
        start_simulator(self, "meter", self.meter_devices())
        # libcoap takes an address without a broadcast address (Kathara sets none) for a broadcast address:
        # its server answers no request sent to it, its client refuses to send one there
        self.cmd("plc", f"ip addr del {d.ips.plc} dev eth0 && ip addr add {d.ips.plc} brd + dev eth0 && "
                        f"ip route replace default via {d.ips.router_plant.ip}")
        self.cmd("plc", f"nohup setsid coap-server -d 32 -A {d.ip('plc')} >/dev/null 2>&1 < /dev/null &")
        # step 2, the brokers running: the retained messages of the plant, the CoAP resource, line 2
        for topic, payload in ((FIRMWARE_TOPIC, d.firmware), (STALE_TOPIC, d.stale_payload),
                               (SETPOINT_TOPIC, "850")):
            self.cmd("broker", f"mosquitto_pub -h localhost -q 1 -r -t {topic} -m '{payload}'", step=2)
        self.cmd("plc", f"coap-client -m put -B 5 coap://{d.ip('plc')}/plant/{d.coap_word}/calibration "
                        f"-e {d.coap_secret}", step=2)
        self.cmd("kiosk", "systemctl daemon-reload && systemctl start press-gateway panel; true", step=2)

    # The solve helpers can be applied again: they rewrite their files and restart what reads them.
    def _solve_part1(self):
        d = self.data
        self.cmd("broker", f"mosquitto_pub -h localhost -q 1 -r -t {NOTICE_TOPIC} -m '{d.notice}'")
        self.cmd("broker", f"mosquitto_pub -h localhost -q 1 -r -t {STALE_TOPIC} -n")

    def _solve_part2(self):
        self.cmd("broker", f"mosquitto_sub -h localhost -i {HISTORIAN} -c -q 1 -t '{ALARM_FILTER}' -E")

    def _solve_part3(self):
        self.file("sensor", "/usr/local/bin/sensor-mqtt", self.sol_sensor_script(), permissions=0o755)
        self.file("sensor", f"/etc/systemd/system/{SENSOR_UNIT}", self.sol_sensor_unit())
        self.cmd("sensor", f"systemctl daemon-reload && systemctl enable {SENSOR_UNIT} >/dev/null 2>&1; "
                           f"systemctl restart {SENSOR_UNIT}")

    def _solve_part4(self):
        d = self.data
        self.cmd("bms", passwd_file_cmd("/etc/mosquitto/passwd", d.passwords))
        self.write_and_own("bms", "/etc/mosquitto/acl", self.sol_bms_acl())
        self.file("bms", f"{MOSQUITTO_CONF_DIR}/bms.conf", self.sol_bms_auth_conf())
        self.cmd("bms", "systemctl restart mosquitto")

    def _solve_part5(self):
        d = self.data
        self.file("bms", "/etc/mosquitto/ca_certificates/factory-ca.crt", d.ca_cert)
        self.file("bms", f"{MOSQUITTO_CERTS}/bms.crt", d.bms_cert)
        self.write_and_own("bms", f"{MOSQUITTO_CERTS}/bms.key", d.bms_key)
        self.file("bms", f"{MOSQUITTO_CONF_DIR}/tls.conf", self.sol_bms_tls_conf())
        self.cmd("bms", "systemctl restart mosquitto")
        self.file("ops", f"/root/{CONSOLE_CN}.crt", d.console_cert, step=2)
        self.file("ops", f"/root/{CONSOLE_CN}.key", d.console_key, permissions=0o600, step=2)
        self.cmd("ops", f"mosquitto_pub -h bms.{DOMAIN} -p 8884 --cafile /root/factory-ca.crt "
                        f"--cert /root/{CONSOLE_CN}.crt --key /root/{CONSOLE_CN}.key -t bms/{CONSOLE_CN}/hello "
                        f"-m hello", step=2)

    def _solve_part6(self):
        self.file("gw", f"{MOSQUITTO_CONF_DIR}/bridge.conf", self.sol_bridge_conf())
        self.cmd("gw", "systemctl restart mosquitto")

    def _solve_part7(self):
        self.file("legacy", f"{MOSQUITTO_CONF_DIR}/line2.conf", self.legacy_conf(fixed=True))
        self.write_and_own("legacy", "/etc/mosquitto/acl", self.legacy_acl(fixed=True))
        self.cmd("legacy", "nft delete table inet filter 2>/dev/null; rm -f /etc/nftables.conf; "
                           "systemctl restart mosquitto")
        self.file("kiosk", PRESS_ENV, self.press_env(fixed=True))
        self.file("kiosk", PANEL_ENV, self.panel_env(fixed=True))
        self.cmd("kiosk", "systemctl restart press-gateway panel", step=2)

    def _solve_mqtt5(self):
        d = self.data
        self.cmd("gw", f"mosquitto_pub -h localhost -V 5 -q 1 -r -t {MAINTENANCE_TOPIC} "
                       f"-m 'Site maintenance on Saturday' -D publish message-expiry-interval {d.expiry} "
                       f"-D publish user-property owner {d.owner}")

    def _solve_coap(self):
        d = self.data
        self.cmd("ops", f"coap-client -m put -B 5 coap://plc.{DOMAIN}/ops/{d.coap_name} -e {d.coap_nonce}")

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the retained messages)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the persistent session of the historian)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the sensor as a service, its last will)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (passwords and ACLs on bms)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the TLS listeners of bms)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the bridge from gw to the cloud)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Part 7: solution (line 2 repaired)"))
    def solve_part7(self):
        self._solve_part7()

    @sre_state(user_allowed=False, description=tr("MQTT 5 bonus: solution (the maintenance notice)"))
    def solve_mqtt5(self):
        self._solve_mqtt5()

    @sre_state(user_allowed=False, description=tr("CoAP bonus: solution (the resource created by PUT)"))
    def solve_coap(self):
        self._solve_coap()

    @sre_state(user_allowed=False,
               description=tr("Reference solution: every part and both bonuses, forms filled."))
    def final(self):
        """Reference solution of every part, bonuses included: every grade element is at its maximum
        when the state returns.  The forms are filled through cheat_answers."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_part7()
        self._solve_mqtt5()
        self._solve_coap()



# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------

SEP = "==SRE-MQTT=="   # never "@@@": the separator of the commands of exetests.py
QOS2_PACKETS = ["PUBLISH", "PUBREC", "PUBREL", "PUBCOMP"]
PCT_C_CHOICES = ("the user name", "the client id", "the topic", "the host name of the client")
DENIED_CHOICES = ("a PUBACK with a success code", "a PUBACK with the code not authorised", "no PUBACK at all",
                  "a DISCONNECT")
IDLE_CHOICES = ("PINGREQ", "PUBLISH", "CONNECT", "SUBSCRIBE", "DISCONNECT")
ACK_CHOICES = ("PUBACK", "PUBREC", "PUBREL", "PUBCOMP", "SUBACK")
OPTION_CHOICES = ("require_certificate", "use_identity_as_username", "use_subject_as_username", "allow_anonymous")
SESSION_CHOICES = ("session expiry interval", "message expiry interval", "receive maximum", "topic alias")
CODE_CHOICES = ("2.01 Created", "2.04 Changed", "2.05 Content", "2.02 Deleted", "4.04 Not Found")


def _norm(s) -> str:
    return " ".join(str(s or "").split())


def _int(s) -> Optional[int]:
    text = _norm(s).lower().rstrip("s").strip()
    try:
        return int(text, 16) if text.startswith("0x") else int(float(text.replace(",", ".")))
    except ValueError:
        return None


def _packets(s) -> List[str]:
    """The packet names of an answer, in order (any separator)."""
    return [w.upper() for w in "".join(c if c.isalnum() else " " for c in str(s or "")).split()]


def _fresh_messages(lines: List[str], now: Optional[int], topic: str) -> int:
    """How many lines ``<unix time> <topic> <payload>`` of the panel's log are recent messages of *topic*."""
    if now is None:
        return 0
    count = 0
    for line in lines:
        words = line.split(None, 2)
        if len(words) < 2 or words[1] != topic:
            continue
        try:
            t = float(words[0])
        except ValueError:
            continue
        if now - FRESH_SECONDS <= t <= now + 2:
            count += 1
    return count


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        d = self.get_data()
        ns = self.net_scheme
        broker, bms, gw, legacy = d.ip("broker"), d.ip("bms"), d.ip("gw"), d.ip("legacy")
        pw, l2pw = d.passwords, d.line2_passwords
        bms_host = f"bms.{DOMAIN}"
        factory_ca = f"{PROBE_DIR}/factory-ca.crt"

        def on_bms(user: Optional[str] = None, wrong: bool = False) -> dict:
            if user is None:
                return conn_spec(bms)
            return conn_spec(bms, username=user, password=d.wrong_password if wrong else pw[user])

        def on_line2(user: Optional[str] = None) -> dict:
            return conn_spec(legacy, username=user, password=l2pw[user]) if user else conn_spec(legacy, timeout=4)

        cloud_admin = conn_spec(CLOUD_HOST, MQTTS_PORT, username=CLOUD_ADMIN, password=d.cloud_admin_password,
                                tls=tls_spec(f"{PROBE_DIR}/cloud-ca.crt"))
        identity = (f"{PROBE_DIR}/{IDENTITY_CN}.crt", f"{PROBE_DIR}/{IDENTITY_CN}.key")
        intruder = (f"{PROBE_DIR}/intruder.crt", f"{PROBE_DIR}/intruder.key")

        # ---------------------------------------------------------------------
        # step 1: the probe's scenarios, the logs and files; then the death of the sensor
        # ---------------------------------------------------------------------
        res = mqtt_probe_check(self, "probe", [
            scenario("p1_notice", conn_spec(broker), filters=[(NOTICE_TOPIC, 1)], wait=0.5),
            scenario("p1_stale", conn_spec(broker), filters=[(STALE_TOPIC, 1)], wait=0.5),
            scenario("p2_session", conn_spec(broker, client_id=HISTORIAN, clean=False), publish_first=True,
                     cleanup_if_new=True, wait=1.5,
                     publish=[pub_spec(conn_spec(broker), ALARM_TOPICS[0], f"alarm-a-{NONCE}"),
                              pub_spec(conn_spec(broker), ALARM_TOPICS[1], f"alarm-b-{NONCE}")]),
            scenario("p3_temperature", conn_spec(broker), filters=[(d.sensor_topic, 0)], wait=4.5),
            scenario("p3_status", conn_spec(broker), filters=[(d.status_topic, 1)], wait=0.5),
            scenario("p4_anon", on_bms(), wait=0),
            scenario("p4_badpw", on_bms("admin", wrong=True), wait=0),
            scenario("p4_dash_read", on_bms("dashboard"), filters=[("bms/thermo1/temperature", 1)],
                     publish=[pub_spec(on_bms("admin"), "bms/thermo1/temperature", f"dr-{NONCE}")]),
            scenario("p4_dash_write", on_bms("admin"), filters=[("bms/thermo1/setpoint", 1)],
                     publish=[pub_spec(on_bms("dashboard"), "bms/thermo1/setpoint", f"dw-{NONCE}")]),
            scenario("p4_t1_write", on_bms("admin"), filters=[("bms/thermo1/#", 1)],
                     publish=[pub_spec(on_bms("thermo1"), "bms/thermo1/temperature", f"tw-{NONCE}")]),
            scenario("p4_t1_write_other", on_bms("admin"), filters=[("bms/thermo2/#", 1)],
                     publish=[pub_spec(on_bms("thermo1"), "bms/thermo2/temperature", f"to-{NONCE}")]),
            scenario("p4_t1_read", on_bms("thermo1"), filters=[("bms/thermo1/setpoint", 1)],
                     publish=[pub_spec(on_bms("admin"), "bms/thermo1/setpoint", f"tr-{NONCE}")]),
            scenario("p4_t1_read_other", on_bms("thermo1"), filters=[("bms/thermo2/setpoint", 1)],
                     publish=[pub_spec(on_bms("admin"), "bms/thermo2/setpoint", f"tx-{NONCE}")]),
            scenario("p5_tls", conn_spec(bms_host, MQTTS_PORT, tls=tls_spec(factory_ca, check_hostname=False)),
                     wait=0),
            scenario("p5_tls_name", conn_spec(bms_host, MQTTS_PORT, tls=tls_spec(factory_ca, san_only=True)), wait=0),
            scenario("p5_mtls", conn_spec(bms_host, 8884, tls=tls_spec(factory_ca, *identity, check_hostname=False)),
                     wait=0),
            scenario("p5_nocert", conn_spec(bms_host, 8884, tls=tls_spec(factory_ca, check_hostname=False)), wait=0),
            scenario("p5_rogue", conn_spec(bms_host, 8884, tls=tls_spec(factory_ca, *intruder, check_hostname=False)),
                     wait=0),
            scenario("p6_state", conn_spec(gw), filters=[("$SYS/broker/connection/+/state", 1)], wait=0.6),
            scenario("p6_out", cloud_admin, filters=[(f"factory/{d.site}/meters/{NONCE}/power", 1)], wait=1.5,
                     publish=[pub_spec(conn_spec(gw), f"meters/{NONCE}/power", f"out-{NONCE}")]),
            scenario("p6_in", conn_spec(gw), filters=[(f"commands/{NONCE}/valve", 1)], wait=1.5,
                     publish=[pub_spec(cloud_admin, f"cmd/{d.site}/{NONCE}/valve", f"in-{NONCE}")]),
            scenario("p7_broker", on_line2(), wait=0),
            scenario("p7_access", on_line2("panel"), filters=[("line2/press/#", 1)], wait=1,
                     publish=[pub_spec(on_line2("press"), PRESS_TOPIC, f"acc-{NONCE}")]),
            scenario("m5_notice", conn_spec(gw, version=5), filters=[(MAINTENANCE_TOPIC, 1)], wait=0.5),
        ])
        nonce = res.get("_nonce", "")
        # the logs once the probe has run (its connections of step 1 are logged)
        broker_log = parse_connection_log(self.test("broker", connections_log_cmd(), step=2, timeout=20)[0])
        bms_log = parse_connection_log(self.test("bms", connections_log_cmd(), step=2, timeout=20)[0])
        cloud_log = parse_connection_log(self.test("cloud", connections_log_cmd(), step=2, timeout=20)[0])
        acl_text, _ = self.test("bms", acl_files_cmd(), timeout=20)
        kiosk_out, _ = self.test("kiosk", f"cat {PRESS_ENV}; echo {SEP}; cat {PANEL_ENV}; echo {SEP}; date +%s; "
                                          f"tail -n 80 {PANEL_LOG} 2>/dev/null; true", timeout=20)
        coap_out, _ = self.test("probe", f"coap-client -m get -B 3 coap://{d.ip('plc')}/ops/{d.coap_name}",
                                timeout=20, allow_error=True)
        # the last will: the probe watches the status, the sensor's service is killed, then started again
        status_watch = scenario("p3_watch", conn_spec(broker, version=5), filters=[(d.status_topic, 1)],
                                retain_as_published=True, wait=WATCH_WAIT)
        self.test("probe", watch_cmd(WATCH_FILE, status_watch), step=1, timeout=30, allow_error=True)
        self.test("sensor", f"systemctl kill -s KILL {SENSOR_UNIT}", step=2, timeout=20, allow_error=True)
        watch_out, _ = self.test("probe", collect_cmd(WATCH_FILE, WATCH_WAIT + 6), step=3, timeout=40,
                                 allow_error=True)
        self.test("sensor", f"systemctl start {SENSOR_UNIT}", step=4, timeout=20, allow_error=True)
        watch = parse_probe_output(watch_out)

        self.question_dummy(
            title=tr("How the lab works"),
            hash="1fe9851d54e776fb",
            description=tr("""
Read the **Informations** tab: it explains MQTT, Mosquitto, TLS, bridges, MQTT 5 and CoAP. You take care
of the messaging of a factory, `{domain}`: its sensors, machines and dashboards talk through MQTT
brokers.

**Networks and machines** (every machine knows the others by their short and full names, in
`/etc/hosts`; the router `router` links the networks, and every machine has its default route
through it).

| network | address | machines |
|---|---|---|
| `plant` (production) | {plant} | `broker` ({broker}): the broker of the plant; `sensor`: a temperature sensor to set up; `plc`: the controllers of the lines, without a terminal |
| `office` | {office} | `ops`: the operators' workstation, with the MQTT and CoAP clients |
| `building` (building management) | {bms_net} | `bms` ({bms}): the broker of the building; `hvac`: the thermostats, without a terminal |
| `site` (the {site} site) | {site_net} | `gw` ({gw}): the broker of the site; `meter`: the energy meters, without a terminal |
| `wan` (Internet) | {wan} | the cloud broker `{cloud}`, managed by the provider, without a terminal |
| `line2` (old line 2) | {line2} | `legacy` ({legacy}): the broker of line 2; `kiosk`: its pressure gateway and its display |

The brokers are Mosquitto 2.0 under systemd: your settings go in a file of `/etc/mosquitto/conf.d/`,
`systemctl restart mosquitto` applies them, the log is `/var/log/mosquitto/mosquitto.log`. At the
start, `broker`, `bms` and `gw` accept anonymous clients on port 1883. The clients
(`mosquitto_pub`, `mosquitto_sub`, `mosquitto_rr`, `coap-client`) are on every machine.

Your answers and the behaviour of your machines are graded automatically (evaluation button). The
evaluation connects to the brokers from a hidden machine that has an address in every network but
`office`, reads their logs and configuration files, and **kills the service of your sensor
abruptly (`systemctl kill -s KILL`) to check its last will, then starts it again**.
""").format(domain=DOMAIN, plant=d.nets.plant, broker=broker, office=d.nets.office, bms_net=d.nets.building, bms=bms,
            site=d.site, site_net=d.nets.site, gw=gw, wan=d.nets.wan, cloud=CLOUD_HOST, line2=d.nets.line2,
            legacy=legacy)
            + instructor(tr("""
**For the instructor.** Each question ends with its solution, computed for the values of this
project. The states `solve_part1` to `solve_part7`, `solve_mqtt5` and `solve_coap` apply the
solution of one part, `final` all of them (they fill the forms).

- Faults of line 2: {faults}.
- The evaluation: one run of `mqtt_probe.py check` on the hidden machine (connections, subscriptions
  and publications with a nonce drawn at each run, on `broker`, `bms` 1883 / 8883 / 8884, `gw`, the
  cloud and `legacy`), the connection lines of the logs of `broker`, `bms` and the cloud, the ACL
  files of `bms`, the files and the display's log on `kiosk`, a CoAP GET to `plc`; then a watch of
  `{status}` while `systemctl kill -s KILL {unit}` runs on `sensor`, and `systemctl start {unit}`.
""").format(faults=", ".join(f"`{f}`" for f in d.faults), status=d.status_topic, unit=SENSOR_UNIT)),
        )

        # =====================================================================
        # Part 1 — publish and subscribe
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — Publish and subscribe"))
        line_topics = [t for t in d.plant_topics() if t.startswith(f"plant/line{d.filter_line}/")]
        other_topics = [t for t in d.plant_topics() if t not in line_topics]
        temperatures = d.temperature_topics()
        not_temperatures = [t for t in d.plant_topics() if t not in temperatures]
        q1_answers = {"hidden_topic": d.hidden_topic, "filter_temperature": "plant/+/+/temperature",
                      "filter_line": f"plant/line{d.filter_line}/#", "firmware": d.firmware,
                      "version": "mosquitto version 2.0.21"}
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Topics, wildcards, retained messages"),
            hash="26b8de7d1c569304",
            description=tr("""
Sections @@ref:topics@@ to @@ref:retained@@. Work from `ops` (or any machine) against `broker`.

1. The controllers of `plc` publish the measures of the three lines of the plant under `plant/`.
   Subscribe to everything and look. One machine of line 1 sends **vibrations**: on which topic?
2. Write **one** topic filter that receives the temperature of every machine of every line (the
   topics `plant/<line>/<machine>/temperature`, your sensor's included later) and nothing else, and
   one that receives everything of line {line}, at any depth, and nothing of the other lines.
3. The controller of line 1 announces its firmware version as a retained message on `{firmware_topic}`,
   and the broker its own version on `$SYS/broker/version`: read them.
4. Publish on `{notice_topic}` the retained message `{notice}` (exactly), so that every operator who
   subscribes later reads it.
5. A retained alarm, raised by mistake, is shown to everyone who subscribes to `{stale}`. Delete it.
""").format(line=d.filter_line, firmware_topic=FIRMWARE_TOPIC, notice_topic=NOTICE_TOPIC, notice=d.notice,
            stale=STALE_TOPIC)
            + instructor(tr("""
**Solution.** `mosquitto_sub -h broker -t 'plant/#' -v` shows `{hidden}`. Filters: `plant/+/+/temperature`
(not `plant/#/temperature`, invalid, and `plant/+/+/temperature` leaves out `{setpoint}`, which has five
levels) and `plant/line{line}/#` (`plant/line{line}/+/+` misses the five-level topics of the line).
`mosquitto_sub -h broker -t {firmware_topic} -C 1` gives `{firmware}`;
`mosquitto_sub -h broker -t '$SYS/broker/version' -C 1` gives `mosquitto version 2.0.21`.

```
mosquitto_pub -h broker -r -t {notice_topic} -m '{notice}'
mosquitto_pub -h broker -r -t {stale} -n
```
""").format(hidden=d.hidden_topic, setpoint=SETPOINT_TOPIC, line=d.filter_line, firmware_topic=FIRMWARE_TOPIC,
            firmware=d.firmware, notice_topic=NOTICE_TOPIC, notice=d.notice, stale=STALE_TOPIC))
            + tr("""
**Questions.**

- topic of the vibrations: @@{{hidden_topic:.+}}@@
- filter of every temperature of the plant: @@{{filter_temperature:.+}}@@
- filter of everything of line {line}: @@{{filter_line:.+}}@@
- firmware version of the controller of line 1: @@{{firmware:.+}}@@
- version of the broker (as `$SYS` gives it): @@{{version:.+}}@@
""").format(line=d.filter_line),
            cheat_answers={"final": q1_answers, "solve_part1": q1_answers},
        )
        self.add_grade_element(title=no_tr("answer_hidden_topic"), max_grade=2, grade_part=part1,
                               grade=2 * int(_norm(q1.get("hidden_topic")) == d.hidden_topic),
                               description=tr("the topic of the vibrations"))
        self.add_grade_element(title=no_tr("answer_filter_temperature"), max_grade=2, grade_part=part1,
                               grade=2 * int(filter_selects(q1.get("filter_temperature"), temperatures,
                                                            not_temperatures)),
                               description=tr("a filter of every temperature, and nothing else"))
        self.add_grade_element(title=no_tr("answer_filter_line"), max_grade=2, grade_part=part1,
                               grade=2 * int(filter_selects(q1.get("filter_line"), line_topics, other_topics)),
                               description=tr("a filter of everything of one line"))
        self.add_grade_element(title=no_tr("answer_firmware"), max_grade=1, grade_part=part1,
                               grade=int(_norm(q1.get("firmware")).lstrip("vV") == d.firmware),
                               description=tr("the retained firmware version"))
        self.add_grade_element(title=no_tr("answer_version"), max_grade=1, grade_part=part1,
                               grade=int("2.0.21" in _norm(q1.get("version")).split()),
                               description=tr("the version of the broker, from $SYS"))
        notice = retained_message(res.get("p1_notice"), NOTICE_TOPIC)
        self.add_grade_element(title=no_tr("notice_retained"), max_grade=2, grade_part=part1,
                               grade=2 * int(notice is not None and notice.get("payload") == d.notice),
                               description=tr("the notice is a retained message"))
        stale_gone = connected(res.get("p1_stale")) and retained_message(res.get("p1_stale"), STALE_TOPIC) is None
        self.add_grade_element(title=no_tr("stale_alarm_deleted"), max_grade=2, grade_part=part1,
                               grade=2 * int(stale_gone), description=tr("the stale retained alarm is deleted"))

        # =====================================================================
        # Part 2 — QoS and sessions
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — Quality of service and sessions"))
        q2_answers = {f"qos{k + 1}": str(d.qos[k]) for k in range(3)}
        q2_answers.update({"qos1_ack": "PUBACK", "qos2_packets": " ".join(QOS2_PACKETS)})
        qos_choices = "|".join(("0", "1", "2"))
        q2 = self.question_form(
            section=self.section(0),
            title=tr("The QoS of the controllers, a persistent session for the historian"),
            hash="d77b8ae2babc9f76",
            description=tr("""
Sections @@ref:qos@@ and @@ref:sessions@@.

1. Find the QoS with which the controller of line 1 publishes each of its three measures below
   (subscribing at QoS 2 is not enough by itself: see the course), and capture one exchange of each
   kind (`tcpdump` or `tshark` on `broker`, or `mosquitto_sub -d`).
2. The historian, a program that runs once an hour, must miss no **alarm** (topics
   `plant/<line>/<machine>/alarm`). Create for it, on `broker`, a **persistent session** with the
   client id `{historian}`, subscribed at QoS 1 to every alarm of the plant, and leave it
   **disconnected**: the broker queues the alarms for it.

The evaluation publishes two alarms at QoS 1, then connects as `{historian}` and expects to find
them waiting (the session must still exist afterwards: it disconnects without cleaning it).
""").format(historian=HISTORIAN)
            + instructor(tr("""
**Solution.** `mosquitto_sub -h broker -q 2 -t 'plant/line1/#' -F '%q %t %p'` prints the QoS of each
message: `{t1}` at QoS {q1}, `{t2}` at QoS {q2}, `{t3}` at QoS {q3}. A QoS 1 PUBLISH is acknowledged by a
PUBACK; QoS 2: PUBLISH, PUBREC, PUBREL, PUBCOMP.

```
mosquitto_sub -h broker -i {historian} -c -q 1 -t '{alarms}' -E
```
""").format(t1=QOS_TOPICS[0], t2=QOS_TOPICS[1], t3=QOS_TOPICS[2], q1=d.qos[0], q2=d.qos[1], q3=d.qos[2],
            historian=HISTORIAN, alarms=ALARM_FILTER))
            + tr("""
**Questions.**

- QoS of `{t1}`: @@{{qos1:>{choices}}}@@
- QoS of `{t2}`: @@{{qos2:>{choices}}}@@
- QoS of `{t3}`: @@{{qos3:>{choices}}}@@
- packet that acknowledges a QoS 1 PUBLISH: @@{{qos1_ack:>{acks}}}@@
- the four packets of a QoS 2 publication, in order: @@{{qos2_packets:.+}}@@
""").format(t1=QOS_TOPICS[0], t2=QOS_TOPICS[1], t3=QOS_TOPICS[2], choices=qos_choices, acks="|".join(ACK_CHOICES)),
            cheat_answers={"final": q2_answers, "solve_part2": q2_answers},
        )
        for k in range(3):
            self.add_grade_element(title=no_tr(f"answer_qos{k + 1}"), max_grade=1, grade_part=part2,
                                   grade=int(_norm(q2.get(f"qos{k + 1}")) == str(d.qos[k])),
                                   description=tr("the QoS of {topic}").format(topic=QOS_TOPICS[k]))
        self.add_grade_element(title=no_tr("answer_qos1_ack"), max_grade=1, grade_part=part2,
                               grade=int(_norm(q2.get("qos1_ack")) == "PUBACK"),
                               description=tr("the acknowledgement of QoS 1"))
        packets = _packets(q2.get("qos2_packets"))
        self.add_grade_element(title=no_tr("answer_qos2_packets"), max_grade=2, grade_part=part2,
                               grade=2 * int(packets in (QOS2_PACKETS, QOS2_PACKETS[1:])),
                               description=tr("the exchange of QoS 2"))
        session = res.get("p2_session")
        present = connected(session) and bool((session or {}).get("watcher", {}).get("session_present"))
        self.add_grade_element(title=no_tr("historian_session"), max_grade=3, grade_part=part2,
                               grade=3 * int(present), description=tr("the broker keeps the session of the historian"))
        queued = present and all(find_messages(session, topic=topic, payload=f"alarm-{tag}-{nonce}")
                                 for topic, tag in zip(ALARM_TOPICS, "ab"))
        self.add_grade_element(title=no_tr("historian_queue"), max_grade=5, grade_part=part2,
                               grade=5 * int(queued), description=tr("the alarms are queued for the historian"))

        # =====================================================================
        # Part 3 — keepalive, last will, birth message
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Keepalive and last will"))
        timeout = d.keepalive * 3 // 2
        q3_answers = {"dead_after": str(timeout), "idle_packet": "PINGREQ"}
        q3 = self.question_form(
            section=self.section(0),
            title=tr("A sensor that announces its own death"),
            hash="b09e88c8dcfb36ff",
            description=tr("""
Section @@ref:will@@. The machine `sensor` hosts the temperature sensor `{sensor}`: the program
`{script}` prints one temperature every two seconds. Make it an MQTT device, run by systemd as the
service **`{unit}`**:

- it publishes each temperature on `{topic}` (QoS 0), as client id `{sensor}`, through **one**
  connection kept open, with a keepalive of **{keepalive} s**, to `broker`;
- its status is on `{status}`: `online`, **retained**, when it starts (a birth message), and its
  **last will** is `offline`, retained, QoS 1;
- systemd restarts it by itself after a crash (`Restart=always`, `RestartSec={restart}`) and at
  boot (enabled).

At each evaluation, the service is killed (`systemctl kill -s KILL {unit}`): the broker must publish
the will, then the service must come back and announce itself `online` again.
""").format(sensor=d.sensor_id, script=SENSOR_SCRIPT, unit=SENSOR_UNIT, topic=d.sensor_topic,
            keepalive=d.keepalive, status=d.status_topic, restart=RESTART_SEC)
            + instructor(tr("""
**Solution.** `/usr/local/bin/sensor-mqtt` (mode 755):

```
{script}```

`/etc/systemd/system/{unit}`:

```
{unit_text}```

then `systemctl daemon-reload; systemctl enable --now {unit}`. Answers: 1.5 × {keepalive} = **{timeout} s**;
PINGREQ.
""").format(script=ns.sol_sensor_script(), unit=SENSOR_UNIT, unit_text=ns.sol_sensor_unit(),
            keepalive=d.keepalive, timeout=timeout))
            + tr("""
**Questions.**

- with your keepalive, after how many seconds of silence at most does the broker declare the sensor
  dead: @@{{dead_after:[0-9.,]+}}@@
- packet the sensor sends when it has nothing to publish for a while: @@{{idle_packet:>{choices}}}@@
""").format(choices="|".join(IDLE_CHOICES)),
            cheat_answers={"final": q3_answers, "solve_part3": q3_answers},
        )
        temperature = find_messages(res.get("p3_temperature"), topic=d.sensor_topic)
        self.add_grade_element(title=no_tr("sensor_publishes"), max_grade=2, grade_part=part3,
                               grade=2 * int(bool(temperature)), description=tr("the sensor publishes its temperatures"))
        conn = last_connection(broker_log, client_id=d.sensor_id)
        self.add_grade_element(title=no_tr("sensor_keepalive"), max_grade=2, grade_part=part3,
                               grade=2 * int(conn is not None and conn.keepalive == d.keepalive),
                               description=tr("the sensor connects with its client id and keepalive"))
        status = retained_message(res.get("p3_status"), d.status_topic)
        self.add_grade_element(title=no_tr("sensor_online"), max_grade=2, grade_part=part3,
                               grade=2 * int(status is not None and status.get("payload") == "online"),
                               description=tr("its retained status is online"))
        seen = (watch or {}).get("messages") or []
        will_at = next((k for k, m in enumerate(seen) if m.get("payload") == "offline" and m.get("retain")
                        and (k >= 1 or float(m.get("t", 0)) >= 0.25)), None)
        self.add_grade_element(title=no_tr("sensor_will"), max_grade=4, grade_part=part3,
                               grade=4 * int(will_at is not None),
                               description=tr("its death is announced: retained last will offline"))
        back = will_at is not None and any(m.get("payload") == "online" for m in seen[will_at + 1:])
        self.add_grade_element(title=no_tr("sensor_restarts"), max_grade=2, grade_part=part3,
                               grade=2 * int(back), description=tr("it comes back by itself and says online"))
        self.add_grade_element(title=no_tr("answer_dead_after"), max_grade=1, grade_part=part3,
                               grade=int(_int(q3.get("dead_after")) == timeout),
                               description=tr("1.5 times the keepalive"))
        self.add_grade_element(title=no_tr("answer_idle_packet"), max_grade=1, grade_part=part3,
                               grade=int(_norm(q3.get("idle_packet")) == "PINGREQ"), description=tr("PINGREQ"))

        # =====================================================================
        # Part 4 — authentication and ACLs on bms
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — Authentication and access control"))
        q4_answers = {"pct_c": "the client id", "denied_puback": DENIED_CHOICES[0]}
        q4 = self.question_form(
            section=self.section(0),
            title=tr("Lock the broker of the building down"),
            hash="59fa025c657a774f",
            description=tr("""
Section @@ref:auth@@. Anybody on the network can still read and change the set points of the
thermostats on `bms`. Configure it so that:

- anonymous clients are refused; only these accounts exist:

  | user | password | rights |
  |---|---|---|
  | `admin` | `{admin}` | everything |
  | `dashboard` | `{dashboard}` | reads everything under `bms/`, publishes nothing |
  | `thermo1` | `{thermo1}` | a thermostat |
  | `thermo2` | `{thermo2}` | a thermostat |

- a thermostat may publish only under `bms/<its user name>/` and read only its own set point,
  `bms/<its user name>/setpoint`. Write these two rules **once**, for all the thermostats (the
  next ones too), with a `pattern` and `%u`.

The thermostats of `hvac` already log in with their accounts: they must keep working.
""").format(admin=pw["admin"], dashboard=pw["dashboard"], thermo1=pw["thermo1"], thermo2=pw["thermo2"])
            + instructor(tr("""
**Solution.** On `bms`:

```
mosquitto_passwd -c -b /etc/mosquitto/passwd admin '{admin}'
mosquitto_passwd -b /etc/mosquitto/passwd dashboard '{dashboard}'
mosquitto_passwd -b /etc/mosquitto/passwd thermo1 '{thermo1}'
mosquitto_passwd -b /etc/mosquitto/passwd thermo2 '{thermo2}'
chown mosquitto:mosquitto /etc/mosquitto/passwd /etc/mosquitto/acl
```

`/etc/mosquitto/acl`:

```
{acl}```

`/etc/mosquitto/conf.d/bms.conf`:

```
{conf}```

then `systemctl restart mosquitto`. Without the `chown`, the broker does not start (`Unable to open
pwfile`). `%c` is the client id; a forbidden QoS 1 publication in MQTT 3.1.1 still gets a PUBACK
with a success code.
""").format(admin=pw["admin"], dashboard=pw["dashboard"], thermo1=pw["thermo1"], thermo2=pw["thermo2"],
            acl=ns.sol_bms_acl(), conf=ns.sol_bms_auth_conf()))
            + tr("""
**Questions.**

- in a `pattern` line, `%c` stands for: @@{{pct_c:>{pct}}}@@
- an MQTT 3.1.1 client publishes at QoS 1 on a topic the ACL forbids; it receives: @@{{denied_puback:>{denied}}}@@
""").format(pct="|".join(PCT_C_CHOICES), denied="|".join(DENIED_CHOICES)),
            cheat_answers={"final": q4_answers, "solve_part4": q4_answers},
        )
        secured = refused(res.get("p4_anon"))

        def got(ident: str, payload: str) -> bool:
            return bool(find_messages(res.get(ident), payload=f"{payload}-{nonce}"))

        self.add_grade_element(title=no_tr("bms_anonymous_refused"), max_grade=2, grade_part=part4,
                               grade=2 * int(secured), description=tr("anonymous clients are refused"))
        self.add_grade_element(title=no_tr("bms_bad_password_refused"), max_grade=1, grade_part=part4,
                               grade=int(refused(res.get("p4_badpw"))), description=tr("a wrong password is refused"))
        self.add_grade_element(title=no_tr("bms_dashboard_reads"), max_grade=2, grade_part=part4,
                               grade=2 * int(secured and got("p4_dash_read", "dr")),
                               description=tr("dashboard reads the measures"))
        self.add_grade_element(title=no_tr("bms_dashboard_cannot_write"), max_grade=2, grade_part=part4,
                               grade=2 * int(connected(res.get("p4_dash_write")) and not got("p4_dash_write", "dw")),
                               description=tr("dashboard cannot change a set point"))
        self.add_grade_element(title=no_tr("bms_thermo_writes_own"), max_grade=2, grade_part=part4,
                               grade=2 * int(secured and got("p4_t1_write", "tw")),
                               description=tr("a thermostat publishes under its own name"))
        self.add_grade_element(title=no_tr("bms_thermo_cannot_write_other"), max_grade=2, grade_part=part4,
                               grade=2 * int(connected(res.get("p4_t1_write_other")) and not got("p4_t1_write_other", "to")),
                               description=tr("a thermostat cannot publish under another's name"))
        self.add_grade_element(title=no_tr("bms_thermo_reads_setpoint"), max_grade=1, grade_part=part4,
                               grade=int(secured and got("p4_t1_read", "tr")),
                               description=tr("a thermostat reads its set point"))
        self.add_grade_element(title=no_tr("bms_thermo_cannot_read_other"), max_grade=1, grade_part=part4,
                               grade=int(connected(res.get("p4_t1_read_other")) and not got("p4_t1_read_other", "tx")),
                               description=tr("a thermostat cannot read another's set point"))
        patterns = [topic for _, topic in acl_patterns(acl_text) if "%u" in topic]
        self.add_grade_element(title=no_tr("bms_acl_pattern"), max_grade=2, grade_part=part4,
                               grade=2 * int(secured and bool(patterns)),
                               description=tr("the rules of the thermostats are a pattern with %u"))
        self.add_grade_element(title=no_tr("answer_pct_c"), max_grade=1, grade_part=part4,
                               grade=int(_norm(q4.get("pct_c")) == "the client id"), description=tr("%c"))
        self.add_grade_element(title=no_tr("answer_denied_puback"), max_grade=1, grade_part=part4,
                               grade=int(_norm(q4.get("denied_puback")) == DENIED_CHOICES[0]),
                               description=tr("a denial is silent in MQTT 3.1.1"))

        # =====================================================================
        # Part 5 — TLS on bms
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — TLS and client certificates"))
        q5_answers = {"tls_port": str(MQTTS_PORT), "identity_option": "use_identity_as_username"}
        q5 = self.question_form(
            section=self.section(0),
            title=tr("TLS listeners on bms, devices identified by their certificate"),
            hash="3d2f35b4ee816784",
            description=tr("""
Section @@ref:tls@@. The certificate and the key of the factory's CA are in `{ca_dir}` on `bms`
(the certificate also in `/root/factory-ca.crt` on `ops`). Add two listeners to `bms`, keeping the
port 1883 as it is:

- **8883**: MQTT over TLS, with a server certificate that you issue with the factory's CA for the
  name **`{host}`** (in its subjectAltName); the clients check it with the factory's CA;
- **8884**: MQTT over TLS where every client must show a certificate issued by the factory's CA,
  and where the **CN of that certificate is the user name** of the client (no password): this is
  how the new thermostats log in.

Then issue a client certificate for the CN `{console}` and connect **once** with it to the port
8884 (from `ops`, for instance): the log of `bms` must show it.
""").format(ca_dir=FACTORY_CA, host=bms_host, console=CONSOLE_CN)
            + instructor(tr("""
**Solution.** On `bms` (`cd {ca_dir}`):

```
openssl req -new -newkey rsa:2048 -nodes -keyout bms.key -subj "/CN={host}" -out bms.csr
openssl x509 -req -in bms.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \\
        -extfile <(printf "subjectAltName=DNS:{host}") -out bms.crt
cp ca.crt /etc/mosquitto/ca_certificates/factory-ca.crt
cp bms.crt bms.key {certs}/ && chown mosquitto:mosquitto {certs}/bms.key && chmod 600 {certs}/bms.key
openssl req -new -newkey rsa:2048 -nodes -keyout {console}.key -subj "/CN={console}" -out {console}.csr
openssl x509 -req -in {console}.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 -out {console}.crt
```

`/etc/mosquitto/conf.d/tls.conf`:

```
{conf}```

then `systemctl restart mosquitto`, and from a machine that has `ca.crt`, `{console}.crt` and
`{console}.key`:
`mosquitto_pub -h {host} -p 8884 --cafile ca.crt --cert {console}.crt --key {console}.key -t bms/{console}/hello -m hello`.
The log shows `u'{console}'`.
""").format(ca_dir=FACTORY_CA, host=bms_host, certs=MOSQUITTO_CERTS, console=CONSOLE_CN,
            conf=ns.sol_bms_tls_conf()))
            + tr("""
**Questions.**

- usual port of MQTT over TLS: @@{{tls_port:[0-9]+}}@@
- the option of a listener that makes the CN of the client's certificate its user name: @@{{identity_option:>{options}}}@@
""").format(options="|".join(OPTION_CHOICES)),
            cheat_answers={"final": q5_answers, "solve_part5": q5_answers},
        )
        tls_ok = answered(res.get("p5_tls"))
        self.add_grade_element(title=no_tr("bms_tls"), max_grade=2, grade_part=part5, grade=2 * int(tls_ok),
                               description=tr("8883: TLS with a certificate of the factory's CA"))
        self.add_grade_element(title=no_tr("bms_tls_name"), max_grade=2, grade_part=part5,
                               grade=2 * int(answered(res.get("p5_tls_name"))),
                               description=tr("8883: the certificate carries the name of bms"))
        mtls = connected(res.get("p5_mtls"))
        self.add_grade_element(title=no_tr("bms_client_certificate"), max_grade=2, grade_part=part5,
                               grade=2 * int(mtls), description=tr("8884: a certificate of the factory is accepted"))
        identity_seen = last_connection(bms_log, username=IDENTITY_CN) is not None
        self.add_grade_element(title=no_tr("bms_identity_username"), max_grade=2, grade_part=part5,
                               grade=2 * int(mtls and identity_seen),
                               description=tr("8884: the CN of the certificate is the user name"))
        self.add_grade_element(title=no_tr("bms_no_certificate_refused"), max_grade=1, grade_part=part5,
                               grade=int(mtls and not connected(res.get("p5_nocert"))),
                               description=tr("8884: a client without a certificate is refused"))
        self.add_grade_element(title=no_tr("bms_rogue_certificate_refused"), max_grade=1, grade_part=part5,
                               grade=int(mtls and not connected(res.get("p5_rogue"))),
                               description=tr("8884: a certificate of another CA is refused"))
        self.add_grade_element(title=no_tr("bms_console_connected"), max_grade=2, grade_part=part5,
                               grade=2 * int(last_connection(bms_log, username=CONSOLE_CN) is not None),
                               description=tr("a client logged in as ops-console with its certificate"))
        self.add_grade_element(title=no_tr("answer_tls_port"), max_grade=1, grade_part=part5,
                               grade=int(_int(q5.get("tls_port")) == MQTTS_PORT), description=tr("port 8883"))
        self.add_grade_element(title=no_tr("answer_identity_option"), max_grade=1, grade_part=part5,
                               grade=int(_norm(q5.get("identity_option")) == "use_identity_as_username"),
                               description=tr("use_identity_as_username"))

        # =====================================================================
        # Part 6 — bridge gw to the cloud
        # =====================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — A bridge to the cloud"))
        q6_answers = {"remote_topic": f"factory/{d.site}/meters/m2/energy", "local_topic": "commands/valve/open"}
        q6 = self.question_form(
            section=self.section(0),
            title=tr("Bridge the site broker to the cloud broker"),
            hash="0c8de1a171523f6b",
            description=tr("""
Section @@ref:bridge@@. The meters of the {site} site publish on `gw` (`meters/<meter>/<measure>`).
The company's cloud platform, the broker `{cloud}` (port {tls_port}, TLS; its CA is
`{certs}/cloud-ca.crt` on `gw`), must receive them, and send orders back to the site. Add to `gw` a
bridge to it, which:

- logs in with the account `{user}` / `{password}` and the client id **`{bridge}`**;
- publishes on the cloud every local message `meters/...` under the prefix `factory/{site}/`
  (the local `meters/m1/power` becomes `factory/{site}/meters/m1/power`), at QoS 1;
- brings back every message of the cloud `cmd/{site}/...` as the local `commands/...` (the cloud's
  `cmd/{site}/valve` becomes `commands/valve`), at QoS 1.

The account may publish only under `factory/{site}/` and read only `cmd/{site}/`: nothing else
gets through.
""").format(site=d.site, cloud=CLOUD_HOST, tls_port=MQTTS_PORT, certs=MOSQUITTO_CERTS, user=d.site_user,
            password=d.site_password, bridge=d.bridge_id)
            + instructor(tr("""
**Solution.** `/etc/mosquitto/conf.d/bridge.conf` on `gw`:

```
{conf}```

then `systemctl restart mosquitto`; `mosquitto_sub -h gw -t '$SYS/broker/connection/#' -v` shows
`{bridge}/state 1`.
""").format(conf=ns.sol_bridge_conf(), bridge=d.bridge_id))
            + tr("""
**Questions.**

- topic on the cloud of the local message `meters/m2/energy`: @@{{remote_topic:.+}}@@
- local topic of the cloud's message `cmd/{site}/valve/open`: @@{{local_topic:.+}}@@
""").format(site=d.site),
            cheat_answers={"final": q6_answers, "solve_part6": q6_answers},
        )
        state = find_messages(res.get("p6_state"), topic=f"$SYS/broker/connection/{d.bridge_id}/state", retain=True)
        self.add_grade_element(title=no_tr("bridge_connected"), max_grade=2, grade_part=part6,
                               grade=2 * int(bool(state) and state[-1].get("payload") == "1"),
                               description=tr("the bridge {bridge} is connected").format(bridge=d.bridge_id))
        login = last_connection(cloud_log, client_id=d.bridge_id, username=d.site_user)
        self.add_grade_element(title=no_tr("bridge_login"), max_grade=2, grade_part=part6,
                               grade=2 * int(login is not None),
                               description=tr("it logs in to the cloud with the site's account and client id"))
        out_ok = bool(find_messages(res.get("p6_out"), topic=f"factory/{d.site}/meters/{nonce}/power",
                                    payload=f"out-{nonce}"))
        self.add_grade_element(title=no_tr("bridge_out"), max_grade=4, grade_part=part6, grade=4 * int(out_ok),
                               description=tr("the meters reach the cloud, remapped"))
        in_ok = bool(find_messages(res.get("p6_in"), topic=f"commands/{nonce}/valve", payload=f"in-{nonce}"))
        self.add_grade_element(title=no_tr("bridge_in"), max_grade=4, grade_part=part6, grade=4 * int(in_ok),
                               description=tr("the orders of the cloud reach the site, remapped"))
        self.add_grade_element(title=no_tr("answer_remote_topic"), max_grade=1, grade_part=part6,
                               grade=int(_norm(q6.get("remote_topic")) == q6_answers["remote_topic"]),
                               description=tr("a topic remapped towards the cloud"))
        self.add_grade_element(title=no_tr("answer_local_topic"), max_grade=1, grade_part=part6,
                               grade=int(_norm(q6.get("local_topic")) == q6_answers["local_topic"]),
                               description=tr("a topic remapped from the cloud"))

        # =====================================================================
        # Part 7 — troubleshooting line 2
        # =====================================================================
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 — Troubleshooting"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Line 2 shows nothing"),
            hash="b2c3571419d3a5de",
            description=tr("""
Section @@ref:troubleshooting@@. On line 2, the kiosk `kiosk` runs two services: `press-gateway`
publishes the pressure of the press once a second on `{topic}` (settings in `{press_env}`), and
`panel` displays what it receives under `line2/press/`, one line per message in `{panel_log}`
(settings in `{panel_env}`). Both use the broker `legacy`, whose accounts are `press`, `panel` and
`admin` (password `{admin}`).

Since the line was moved, the display stays empty. The former technician left **three errors**:
one on the broker itself, one in the accounts and rights, one in the clients. Find and repair them,
without reinstalling anything; the services and the broker must keep their accounts and client
roles. The display must receive the pressure again, continuously.

Hints: `systemctl status`, `journalctl -u`, the broker's log, `ss -ltn`, `nft list ruleset`,
`mosquitto_sub -d`, `tail -f {panel_log}`.
""").format(topic=PRESS_TOPIC, press_env=PRESS_ENV, panel_log=PANEL_LOG, panel_env=PANEL_ENV, admin=l2pw["admin"])
            + instructor(tr("""
**Solution.** The errors of this project:

""") + self._fault_explanations(d)),
        )
        press_env, panel_env, rest = (kiosk_out.split(SEP) + ["", "", ""])[:3]
        press, panel = parse_env_file(press_env), parse_env_file(panel_env)
        rest_lines = rest.strip().splitlines()
        now = _int(rest_lines[0]) if rest_lines else None
        broker_ok = answered(res.get("p7_broker"))
        self.add_grade_element(title=no_tr("legacy_reachable"), max_grade=2, grade_part=part7,
                               grade=2 * int(broker_ok), description=tr("legacy answers on the network of line 2"))
        access_ok = got("p7_access", "acc") and press.get("PASSWORD") == l2pw["press"]
        self.add_grade_element(title=no_tr("legacy_access"), max_grade=2, grade_part=part7, grade=2 * int(access_ok),
                               description=tr("the accounts of the kiosk may publish and read the pressure"))
        topic_filter = panel.get("TOPIC", "")
        client_ok = bool(press.get("CLIENT_ID")) and press.get("CLIENT_ID") != panel.get("CLIENT_ID") and \
            valid_topic_filter(topic_filter) and topic_matches(topic_filter, PRESS_TOPIC)
        self.add_grade_element(title=no_tr("kiosk_clients"), max_grade=2, grade_part=part7, grade=2 * int(client_ok),
                               description=tr("the two services are distinct clients and the display's filter is right"))
        fresh = _fresh_messages(rest_lines[1:], now, PRESS_TOPIC)
        self.add_grade_element(title=no_tr("panel_receives"), max_grade=8, grade_part=part7,
                               grade=8 * int(fresh >= FRESH_COUNT),
                               description=tr("the display receives the pressure again"))

        # =====================================================================
        # Bonus — MQTT 5
        # =====================================================================
        bonus5 = self.add_grade_part(no_tr("bonus_mqtt5"), tr("Bonus — MQTT 5"))
        qm_answers = {"serial": d.serials[d.asked_asset], "reason_code": "135", "session_property": SESSION_CHOICES[0]}
        qm = self.question_form(
            section=self.section(0),
            title=tr("Request / response, expiry and user properties"),
            hash="4f27392653fb792b",
            description=tr("""
Section @@ref:mqtt5@@. On `gw`:

1. The asset registry of the site answers MQTT 5 requests on `{serial_topic}`: the payload of the
   request is the name of an asset, the answer (on the response topic of the request) is its serial
   number. Ask it the serial number of **`{asset}`**.
2. Publish on `{maintenance}` a retained message of your choice announcing a maintenance, which the
   broker must drop after **{expiry} s**, and which carries the user property `owner` = `{owner}`.
""").format(serial_topic=SERIAL_TOPIC, asset=d.asked_asset, maintenance=MAINTENANCE_TOPIC, expiry=d.expiry,
            owner=d.owner)
            + instructor(tr("""
**Solution.**

```
mosquitto_rr -h gw -t {serial_topic} -e reply/ops -m {asset}
mosquitto_pub -h gw -V 5 -r -t {maintenance} -m 'Site maintenance on Saturday' \\
    -D publish message-expiry-interval {expiry} -D publish user-property owner {owner}
```

The serial number is `{serial}`; "not authorised" is 0x87 = 135; the session expiry interval.
""").format(serial_topic=SERIAL_TOPIC, asset=d.asked_asset, maintenance=MAINTENANCE_TOPIC, expiry=d.expiry,
            owner=d.owner, serial=d.serials[d.asked_asset]))
            + tr("""
**Questions.**

- serial number of `{asset}`: @@{{serial:.+}}@@
- reason code (in decimal) of "not authorised" in MQTT 5: @@{{reason_code:(0[xX])?[0-9a-fA-F]+}}@@
- property of MQTT 5 that replaces the clean session flag: @@{{session_property:>{choices}}}@@
""").format(asset=d.asked_asset, choices="|".join(SESSION_CHOICES)),
            cheat_answers={"final": qm_answers, "solve_mqtt5": qm_answers},
        )
        self.add_grade_element(title=no_tr("answer_serial"), max_grade=2, grade_part=bonus5, bonus=True,
                               grade=2 * int(_norm(qm.get("serial")) == d.serials[d.asked_asset]),
                               description=tr("a request / response with mosquitto_rr"))
        maintenance = retained_message(res.get("m5_notice"), MAINTENANCE_TOPIC)
        expiry = ((maintenance or {}).get("properties") or {}).get("MessageExpiryInterval")
        self.add_grade_element(title=no_tr("maintenance_expiry"), max_grade=1, grade_part=bonus5, bonus=True,
                               grade=int(isinstance(expiry, int) and 0 < expiry <= d.expiry),
                               description=tr("a retained message with a message expiry"))
        self.add_grade_element(title=no_tr("maintenance_owner"), max_grade=1, grade_part=bonus5, bonus=True,
                               grade=int(user_property(maintenance, "owner") == d.owner),
                               description=tr("a user property"))
        self.add_grade_element(title=no_tr("answer_reason_code"), max_grade=1, grade_part=bonus5, bonus=True,
                               grade=int(_int(qm.get("reason_code")) == 135), description=tr("0x87 = 135"))
        self.add_grade_element(title=no_tr("answer_session_property"), max_grade=1, grade_part=bonus5, bonus=True,
                               grade=int(_norm(qm.get("session_property")) == SESSION_CHOICES[0]),
                               description=tr("the session expiry interval"))

        # =====================================================================
        # Bonus — CoAP
        # =====================================================================
        bonusc = self.add_grade_part(no_tr("bonus_coap"), tr("Bonus — CoAP"))
        qc_answers = {"calibration": d.coap_secret, "coap_port": str(COAP_PORT), "put_code": CODE_CHOICES[0]}
        qc = self.question_form(
            section=self.section(0),
            title=tr("Discover, read and create CoAP resources"),
            hash="6a7f1b32adbc6b1c",
            description=tr("""
Section @@ref:coap@@. `plc` also runs a CoAP server (`coap://plc.{domain}`).

1. List its resources: one of them, under `plant/`, holds the **calibration** code of a machine. Read it.
2. Create on it, with a PUT, the resource `ops/{name}` whose content is `{nonce}` (exactly).
""").format(domain=DOMAIN, name=d.coap_name, nonce=d.coap_nonce)
            + instructor(tr("""
**Solution.**

```
coap-client -m get coap://plc/.well-known/core        # lists </plant/{word}/calibration>
coap-client -m get coap://plc/plant/{word}/calibration
coap-client -m put -v 6 coap://plc/ops/{name} -e {nonce}
```

The code is `{secret}`; the PUT that creates the resource is answered 2.01 Created (2.04 Changed the
next times); CoAP is on UDP port 5683.
""").format(word=d.coap_word, name=d.coap_name, nonce=d.coap_nonce, secret=d.coap_secret))
            + tr("""
**Questions.**

- calibration code: @@{{calibration:.+}}@@
- UDP port of CoAP (without DTLS): @@{{coap_port:[0-9]+}}@@
- response code of the server to the PUT that created your resource: @@{{put_code:>{codes}}}@@
""").format(codes="|".join(CODE_CHOICES)),
            cheat_answers={"final": qc_answers, "solve_coap": qc_answers},
        )
        self.add_grade_element(title=no_tr("answer_calibration"), max_grade=2, grade_part=bonusc, bonus=True,
                               grade=2 * int(_norm(qc.get("calibration")) == d.coap_secret),
                               description=tr("discovery and GET"))
        put_ok = d.coap_nonce in (coap_out or "").split()
        self.add_grade_element(title=no_tr("coap_put"), max_grade=2, grade_part=bonusc, bonus=True,
                               grade=2 * int(put_ok), description=tr("a resource created by PUT"))
        self.add_grade_element(title=no_tr("answer_coap_port"), max_grade=1, grade_part=bonusc, bonus=True,
                               grade=int(_int(qc.get("coap_port")) == COAP_PORT), description=tr("port 5683"))
        self.add_grade_element(title=no_tr("answer_put_code"), max_grade=1, grade_part=bonusc, bonus=True,
                               grade=int(_norm(qc.get("put_code")) == CODE_CHOICES[0]), description=tr("2.01 Created"))

    @staticmethod
    def _fault_explanations(d: Data):
        texts = {
            "local_only": tr("""
- **Broker**: `/etc/mosquitto/conf.d/line2.conf` has no `listener` line, so Mosquitto 2 runs in local
  only mode (log: `Starting in local only mode`, `ss -ltn` shows `127.0.0.1:1883`). Fix: add
  `listener 1883`.
"""),
            "loopback": tr("""
- **Broker**: `listener 1883 127.0.0.1` binds the broker to the loopback (`ss -ltn`). Fix:
  `listener 1883`.
"""),
            "firewall": tr("""
- **Broker**: an nftables rule on `legacy` drops TCP port 1883 (`nft list ruleset`). Fix:
  `nft delete table inet filter` (and remove `/etc/nftables.conf`).
"""),
            "acl_read": tr("""
- **Rights**: the ACL gives `press` `topic read line2/#`: its publications are dropped silently.
  Fix: `topic write line2/#`, then `systemctl reload mosquitto`.
"""),
            "bad_password": tr("""
- **Accounts**: the password in `/etc/default/press-gateway` is wrong (the log: `not authorised`,
  `journalctl -u press-gateway`). Fix: the right password, then `systemctl restart press-gateway`.
"""),
            "panel_topic": tr("""
- **Rights**: the ACL gives `panel` `topic read line2/press` (one topic, no wildcard): it receives
  nothing of `line2/press/pressure`. Fix: `topic read line2/#`, then `systemctl reload mosquitto`.
"""),
            "same_id": tr("""
- **Clients**: both services use the client id `line2-kiosk`: they kick each other out (log: `Client
  line2-kiosk already connected, closing old connection`). Fix: distinct ids (`press-gateway`,
  `panel`), then restart both.
"""),
            "case": tr("""
- **Clients**: the display subscribes to `Line2/press/#` (capital L): topics are case-sensitive. Fix:
  `TOPIC=line2/press/#`, then `systemctl restart panel`.
"""),
            "slash": tr("""
- **Clients**: the display subscribes to `/line2/press/#`: the leading `/` makes an empty first
  level, another topic. Fix: `TOPIC=line2/press/#`, then `systemctl restart panel`.
"""),
        }
        out = no_tr("")
        for fault in d.faults:
            out = out + texts[fault]
        return out


# Translations of the tr() texts (English is the language of the source; the French will come here).
_TRANSLATIONS = {}
