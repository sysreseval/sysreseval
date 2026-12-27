"""ICMP tunnelling: a covert channel, its detection and its mitigation (English first, _TRANSLATIONS = {}).

A firewall that lets `ping` through but blocks everything else can still be bypassed: a **TCP-over-ICMP
tunnel** (``ptunnel-ng``) hides a TCP session inside the payload of ICMP echo packets.  The student
first **drives a capped, lab-contained tunnel** to see the threat, then learns to **spot it** in a
packet capture, **detect it** with a Suricata rule, and **mitigate it** at the firewall — first by
capping ICMP echo so the tunnel dies while a normal ping lives, then by dropping the echo covert
channel while keeping the ICMP the network really needs (path-MTU discovery and traceroute).

Everything stays inside the lab: the tunnel reaches the lab's own hidden relay only (direct TCP to it
is blocked), the capture and the IDS work on pre-built pcaps, and the mitigation parts are graded
behaviourally by a hidden ``probe`` that drives the tunnel and a legitimate ping/traceroute from inside.

Machines (image base13; one independent *site* per mitigation part):
  - site A (parts 1-3): `client` (the console), `fw_open` (a gateway that forwards ICMP but blocks TCP,
    set at start), hidden `server` (the relay: the ptunnel-ng proxy and the secret token service),
    `sensor` (Suricata, with the captures of parts 2-3);
  - site B (part 4): `host_b` (console), `fw` (the gateway the student caps), hidden `server_b` (relay);
  - site C (part 5): `host_c` (console), `edge` (the gateway the student filters), `core` (a router
    beyond it with a smaller MTU, so time-exceeded/frag-needed must really be *forwarded* by `edge`),
    `server_c` (the outside host), `sensor_b` (Suricata, the bonus);
  - hidden `probe` (on site B and site C): the grader's own tunnel driver and legitimate client.

Parts (100 points + 6 bonus, each independent):
  1. Drive the tunnel and read the secret it reaches (16)      4. Cap ICMP at the firewall (24)
  2. Spot the tunnel in a packet capture (16)                  5. Block echo, keep essential ICMP (24)
  3. Detect it with a Suricata rule (20)                       bonus: detect the return channel (6)

States: ``initial`` builds the sites (gateways forwarding, relays serving, captures dropped, sensors
set up, no mitigation); ``solve_part1`` .. ``solve_part5`` and ``solve_bonus`` apply one part each
(``user_allowed=False``); ``final`` applies them all and fills the two forms (``cheat_answers``).

Helpers: ``lib/icmp_tunnel.py`` (relay, gateway rulesets, Suricata rules, pcap specs, the probe commands
and parsers), ``lib/suricata.py`` (offline Suricata and the pcap generator), ``lib/net_config``.

Image base13 with ``ptunnel-ng`` added (to be built and pushed by the user).
"""
import random
import secrets
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network

from SRE.common import TranslatedText
from SRE.lib_sre import (Data0, Grade0, NetScheme0, info_subtitle, info_toc, hint, instructor,
                         make_tr, no_tr, sre_state)
from ips import random_ipv4networks
from net_config import set_ip_forward, set_net_config_entry
import icmp_tunnel

default_language = "en"
tr = make_tr(default_language)

title = tr("ICMP tunnelling: a covert channel, its detection and its mitigation")

allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
allow_user_states = True
eval_interval_without_exam_mode = 180
eval_before_exit = True

MACHINE = {}

#: the seven /24 hubs, and the host octet of each machine interface on them
NETS = ["in_a", "out_a", "in_b", "out_b", "in_c", "mid_c", "out_c"]
PARTS = {
    "in_a": {"client": 10, "fw_open": 1, "sensor": 20},
    "out_a": {"fw_open_out": 1, "server": 100},
    "in_b": {"host_b": 10, "fw": 1, "probe_b": 9},
    "out_b": {"fw_out": 1, "server_b": 100},
    "in_c": {"host_c": 10, "edge": 1, "probe_c": 9, "sensor_b": 20},
    "mid_c": {"edge_mid": 1, "core": 2},
    "out_c": {"core_out": 1, "server_c": 100},
}
#: the MTU of the link beyond `edge`, smaller than the rest, so a don't-fragment ping triggers a
#: frag-needed from `core` that `edge` must forward (the path-MTU element of part 5)
CORE_MTU = 1300
PMTU_PING_SIZE = 1400          # 1400 + 28 = 1428 > CORE_MTU, and < 1500 (fits the first links)

DEFAULT = IPv4Network("0.0.0.0/0")


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    tunnel_token: str = ""         # part 1: served by the hidden relay, read only through the tunnel
    relay_token: str = ""          # part 4: served by server_b (value irrelevant, proves the tunnel)
    capture_token: str = ""        # part 2: base64 inside the capture, read by decoding it
    payload_size: int = 512        # part 2: the ICMP payload size of the tunnel packets

    @classmethod
    def generate(cls):
        data = cls(tunnel_token=secrets.token_hex(5), relay_token=secrets.token_hex(5),
                   capture_token=secrets.token_hex(5), payload_size=random.randint(320, 880))
        nets = random_ipv4networks(masks=[24] * len(NETS), from_private_network=True,
                                   exclude=[IPv4Network("172.17.0.0/16")])
        for name, net in zip(NETS, nets):
            setattr(data.nets, name, net)
        for net_name, parts in PARTS.items():
            net = getattr(data.nets, net_name)
            for key, octet in parts.items():
                setattr(data.ips, key, IPv4Interface(f"{net.network_address + octet}/{net.prefixlen}"))
        return data


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "client": {**MACHINE, "color": "mistyrose"},     # site A console
        "fw_open": {**MACHINE, "color": "lightgreen"},
        "server": {**MACHINE, "hidden": True},            # the relay: token behind the tunnel
        "sensor": {**MACHINE, "color": "lightcyan"},
        "host_b": {**MACHINE, "color": "mistyrose"},      # site B console
        "fw": {**MACHINE, "color": "lightyellow"},
        "server_b": {**MACHINE, "hidden": True},
        "host_c": {**MACHINE, "color": "mistyrose"},      # site C console
        "edge": {**MACHINE, "color": "lightyellow"},
        "core": {**MACHINE, "color": "lightgrey"},
        "server_c": {**MACHINE, "color": "lightgrey"},
        "sensor_b": {**MACHINE, "color": "lightcyan"},
        "probe": {**MACHINE, "hidden": True},             # the grader's tunnel driver + legit client
    }
    _network_specs = {
        "in_a": {"color": "mistyrose"}, "out_a": {"color": "lightgrey"},
        "in_b": {"color": "mistyrose"}, "out_b": {"color": "lightgrey"},
        "in_c": {"color": "mistyrose"}, "mid_c": {"color": "lightyellow"}, "out_c": {"color": "lightgrey"},
    }
    _topology = {
        "in_a": {"client": 0, "fw_open": 0, "sensor": 0},
        "out_a": {"fw_open": 1, "server": 0},
        "in_b": {"host_b": 0, "fw": 0, "probe": 0},
        "out_b": {"fw": 1, "server_b": 0},
        "in_c": {"host_c": 0, "edge": 0, "probe": 1, "sensor_b": 0},
        "mid_c": {"edge": 1, "core": 0},
        "out_c": {"core": 1, "server_c": 0},
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = _course()

    # ---- initial: addresses, routes, the gateways, the relays, the captures and the sensors ----

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        # site A: client -> fw_open -> (hidden) server; fw_open forwards ICMP, drops TCP/UDP
        set_net_config_entry(self, "client", [([d.ips.client], [(DEFAULT, d.ips.fw_open.ip)])])
        set_net_config_entry(self, "fw_open", [([d.ips.fw_open], []), ([d.ips.fw_open_out], [])])
        set_net_config_entry(self, "server", [([d.ips.server], [(DEFAULT, d.ips.fw_open_out.ip)])])
        set_net_config_entry(self, "sensor", [([d.ips.sensor], [])])
        set_ip_forward(self, "fw_open", True)
        self.cmd("fw_open", icmp_tunnel.nft_load_cmd(icmp_tunnel.forward_icmp_only_ruleset()))
        icmp_tunnel.install_token_service(self, "server", d.tunnel_token)
        icmp_tunnel.start_ptunnel_proxy(self, "server")

        # parts 2-3: the captures and the Suricata sensor on `sensor`
        tunnel = icmp_tunnel.tunnel_spec(d.ips.client, d.ips.server, d.capture_token, d.payload_size)
        ping = icmp_tunnel.ping_spec(d.ips.client, d.ips.server)
        icmp_tunnel.install_capture(self, "sensor", tunnel, ping)
        icmp_tunnel.install_sensor(self, "sensor", d.nets.in_a)

        # site B: host_b/probe -> fw -> (hidden) server_b; fw starts like fw_open (tunnel works)
        set_net_config_entry(self, "host_b", [([d.ips.host_b], [(DEFAULT, d.ips.fw.ip)])])
        set_net_config_entry(self, "fw", [([d.ips.fw], []), ([d.ips.fw_out], [])])
        set_net_config_entry(self, "server_b", [([d.ips.server_b], [(DEFAULT, d.ips.fw_out.ip)])])
        set_ip_forward(self, "fw", True)
        self.cmd("fw", icmp_tunnel.nft_load_cmd(icmp_tunnel.forward_icmp_only_ruleset()))
        icmp_tunnel.install_token_service(self, "server_b", d.relay_token)
        icmp_tunnel.start_ptunnel_proxy(self, "server_b")

        # site C: host_c/probe -> edge -> core -> server_c; edge forwards everything at start
        set_net_config_entry(self, "host_c", [([d.ips.host_c], [(DEFAULT, d.ips.edge.ip)])])
        set_net_config_entry(self, "edge", [([d.ips.edge], []),
                                            ([d.ips.edge_mid], [(d.nets.out_c, d.ips.core.ip)])])
        set_net_config_entry(self, "core", [([d.ips.core], [(d.nets.in_c, d.ips.edge_mid.ip)]),
                                            ([d.ips.core_out], [])])
        set_net_config_entry(self, "server_c", [([d.ips.server_c], [(DEFAULT, d.ips.core_out.ip)])])
        set_ip_forward(self, "edge", True)
        set_ip_forward(self, "core", True)
        # the smaller MTU beyond edge: a frag-needed from core must be forwarded by edge (part 5)
        self.cmd("core", f"ip link set dev eth1 mtu {CORE_MTU}")
        self.cmd("server_c", f"ip link set dev eth0 mtu {CORE_MTU}")
        icmp_tunnel.install_sensor(self, "sensor_b", d.nets.in_c)

        # the hidden probe: in_b (eth0) toward server_b, in_c (eth1) toward server_c
        set_net_config_entry(self, "probe", [([d.ips.probe_b], [(d.nets.out_b, d.ips.fw.ip)]),
                                             ([d.ips.probe_c], [(DEFAULT, d.ips.edge.ip)])])

    # ---- per-part solutions (used by the solve_ states and by final) ----

    def _load_gate(self, machine, ruleset):
        self.cmd(machine, "nft delete table inet gate 2>/dev/null; true")
        self.cmd(machine, icmp_tunnel.nft_load_cmd(ruleset))

    def _solve_part3(self):
        self.file("sensor", icmp_tunnel.RULES_PATH, icmp_tunnel.detect_rule())

    def _solve_part4(self):
        self._load_gate("fw", icmp_tunnel.icmp_cap_ruleset())

    def _solve_part5(self):
        self._load_gate("edge", icmp_tunnel.icmp_policy_ruleset())

    def _solve_bonus(self):
        self.file("sensor_b", icmp_tunnel.RULES_PATH, icmp_tunnel.reverse_detect_rule())

    @sre_state(user_allowed=False, description=tr("Part 1: the form answer (the tunnelled token)."))
    def solve_part1(self):
        pass

    @sre_state(user_allowed=False, description=tr("Part 2: the form answers (the token and size in the capture)."))
    def solve_part2(self):
        pass

    @sre_state(user_allowed=False, description=tr("Part 3: write the Suricata rule on the sensor."))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: cap ICMP echo at the firewall fw."))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: drop echo but keep PMTU/traceroute on edge."))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Bonus: the echo-reply rule on sensor_b."))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False,
               description=tr("Reference solution: every part and the bonus, both forms filled."))
    def final(self):
        """Every grade element at its maximum, bonus included (the two forms through cheat_answers)."""
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_bonus()


# ---------------------------------------------------------------------------
# The course (generic: no value of the instance)
# ---------------------------------------------------------------------------


def _course():
    return (
        no_tr("## ") + title + no_tr("\n")
        + tr("**Contents**\n") + info_toc()
        + info_subtitle(tr("Covert channels and ICMP tunnelling"), tag="intro")
        + tr("""
A **covert channel** carries data over a path that is not meant to carry it. The classic one is the
**ICMP tunnel**: many networks let `ping` (ICMP **echo-request** and **echo-reply**) in and out for
diagnostics while they block ordinary TCP, so an attacker hides a whole TCP session inside the
**payload** of echo packets and rides that one opening — past the firewall, out of the network, into
a waiting relay.

A tool such as `ptunnel-ng` does exactly this. The lesson of this lab is not the attack but the
**defence**: you drive a small, capped tunnel once to see it work, then learn to **recognise** it in a
capture, **detect** it with an IDS, and **shut it down** at the firewall without breaking the ICMP the
network actually needs.

Every tool here is **capped** and stays inside the lab: the tunnel reaches the lab's own relay only,
the traffic never leaves the private networks, and the point is detection and mitigation.
""")
        + info_subtitle(tr("How an ICMP tunnel works"), tag="tunnel")
        + tr("""
`ptunnel-ng` has two ends. On the outside, a **proxy** waits for the tunnel and forwards the bytes it
receives to a real TCP destination. On the inside, a **client** opens a local TCP port; whatever
connects to that port is carried, inside ICMP, to the proxy and on to the destination:

```
ptunnel-ng                      # on the relay: the proxy (needs root, raw ICMP)
ptunnel-ng -pPROXY -l8000 -rDEST -RPORT   # on the inside: listen on 8000, tunnel to DEST:PORT
```

Each option's value is **attached** to it (`-pPROXY`, not `-p PROXY`). The two directions use the two
ICMP echo types: the client sends the outbound bytes in
**echo-requests** (type 8), and the proxy sends the answers back in **echo-replies** (type 0). Both
carry real data, so **both hold far more than a normal ping** — remember the echo-reply direction, a
rule that watches echo-requests alone sees only half the tunnel (section @@ref:ids@@, the bonus).
""")
        + info_subtitle(tr("Spotting a tunnel in a capture"), tag="capture")
        + tr("""
A normal `ping` is regular and small: one echo-request per second, a fixed **56-byte** payload, each
answered by one echo-reply of the same size. A tunnel is the opposite: a **burst** of echo packets,
**large** payloads (hundreds or more than a thousand bytes), the sizes varying with the data, and
**both** echo-requests and echo-replies carrying content.

Read a capture with `tcpdump` or `tshark`:

```
tcpdump -n -r capture.pcap -A          # -A shows the ASCII of each payload
tshark -r capture.pcap -Y icmp -T fields -e icmp.type -e data.len   # type and payload length
```

`data.len` is the number of payload bytes after the 8-byte ICMP header. A tunnel also leaves its
**content** in the payload — often a fixed marker — which `-A` or `strings` reveals.
""")
        + info_subtitle(tr("Detecting a tunnel with Suricata"), tag="ids")
        + tr("""
Suricata matches ICMP by its **type** and its payload **size**. The robust signal is size: flag an
echo whose payload is far larger than a ping's 56 bytes. A rule is a line in a rules file; `dsize` is
the payload size, `itype` the ICMP type (8 echo-request, 0 echo-reply), `sid` its unique id:

```
alert icmp any any -> any any (msg:"ICMP tunnel"; itype:8; dsize:>100; sid:1000001; rev:1;)
```

Beware **false positives**: the rule must fire on the tunnel and stay silent on a normal ping. Test it
offline on a capture — Suricata reads a pcap with `-r` and writes its alerts to
`/var/log/suricata/eve.json`:

```
suricata -r capture.pcap -S /etc/suricata/rules/local.rules -l /tmp/out
```

A rule watching `itype:8` sees the outbound half only; the return data rides `itype:0` (section
@@ref:tunnel@@).
""")
        + info_subtitle(tr("Capping ICMP at the firewall"), tag="cap")
        + tr("""
You cannot tell a tunnel packet from a ping by its address — both are ICMP echo between the same hosts.
You tell them apart by **size and rate**: a diagnostic ping is small (an 84-byte IP packet) and sparse
(one per second), a tunnel is large and bursty. So **cap** ICMP echo with nftables: drop oversized
echo and rate-limit the rest. A small, slow ping still passes; a tunnel can no longer carry data.

```
table inet gate {
    chain forward {
        type filter hook forward priority filter; policy accept;
        icmp type { echo-request, echo-reply } ip length > 128 drop;
        icmp type { echo-request, echo-reply } limit rate over 5/second drop;
    }
}
```

`ip length` is the whole IP packet length; `> 128` drops a packet bigger than 128 bytes (a normal ping
is 84 bytes, a tunnel's packets are far larger). Load a ruleset with
`nft -f`; a `table` block that already exists is added to, so `nft delete table inet gate` first for a
clean reload.
""")
        + info_subtitle(tr("Which ICMP to keep"), tag="essential")
        + tr("""
The blunt answer — "block all ICMP" — breaks the network. Two ICMP messages are not diagnostics but
part of how IP works, and they travel **through** a router, so a `forward` filter that drops them does
real harm:

- **`destination-unreachable` / fragmentation-needed** carries **path-MTU discovery**: when a packet
  with the don't-fragment bit is too big for a link, the router returns this message with the right
  MTU. Drop it and large transfers hang (a "PMTU black hole").
- **`time-exceeded`** is what a packet whose TTL reaches zero triggers; it is how **traceroute** learns
  each hop. Drop it and traceroute past the firewall goes blind.

So to kill the ping covert channel, drop **echo** only, and let the rest of ICMP pass:

```
table inet gate {
    chain forward {
        type filter hook forward priority filter; policy accept;
        icmp type { echo-request, echo-reply } drop;
    }
}
```

Everything not named is accepted, so `destination-unreachable` and `time-exceeded` still flow and
path-MTU discovery and traceroute keep working.
""")
    )


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(value) -> str:
    return (value or "").strip() if isinstance(value, str) else ""


class Grade(Grade0):
    def grade(self):
        d = self.get_data()

        # --- register every test unconditionally (no short-circuit) ---
        # part 3: detection on `sensor` (fires on the tunnel capture, not on a normal ping)
        p3_tunnel = icmp_tunnel.sid_fired(
            self, "sensor", icmp_tunnel.tunnel_spec(d.ips.client, d.ips.server, d.capture_token,
                                                    d.payload_size),
            icmp_tunnel.DETECT_SID, d.nets.in_a, name="p3tunnel")
        p3_ping = icmp_tunnel.sid_fired(
            self, "sensor", icmp_tunnel.ping_spec(d.ips.client, d.ips.server),
            icmp_tunnel.DETECT_SID, d.nets.in_a, name="p3ping")

        # part 4: cap at `fw` (a hidden probe drives the tunnel and a legitimate ping)
        cap_present = icmp_tunnel.ruleset_has(self, "fw", "echo-request")
        t4_out, _ = self.test("probe", icmp_tunnel.fetch_token_cmd(d.ips.server_b, d.ips.server_b),
                              timeout=30, allow_error=True)
        ping4_out, _ = self.test("probe", icmp_tunnel.ping_cmd(d.ips.server_b, label="PING4"),
                                 timeout=15, allow_error=True)

        # part 5: filter at `edge` (echo blocked, time-exceeded and frag-needed still forwarded)
        policy_present = icmp_tunnel.ruleset_has(self, "edge", "echo-request", "drop")
        ping5_out, _ = self.test("probe", icmp_tunnel.ping_cmd(d.ips.server_c, label="PING5"),
                                 timeout=15, allow_error=True)
        trace5_out, _ = self.test("probe", icmp_tunnel.traceroute_cmd(d.ips.server_c, d.ips.core),
                                  timeout=30, allow_error=True)
        pmtu5_out, _ = self.test("probe", icmp_tunnel.pmtu_cmd(d.ips.server_c, size=PMTU_PING_SIZE),
                                 timeout=20, allow_error=True)

        # bonus: the return channel (echo-reply) on `sensor_b`
        b_reply = icmp_tunnel.sid_fired(
            self, "sensor_b", icmp_tunnel.reply_spec(d.ips.server_c, d.ips.host_c, d.capture_token,
                                                     d.payload_size),
            icmp_tunnel.REVERSE_SID, d.nets.in_c, name="bonusreply")
        b_ping = icmp_tunnel.sid_fired(
            self, "sensor_b", icmp_tunnel.ping_spec(d.ips.server_c, d.ips.host_c, itype=0),
            icmp_tunnel.REVERSE_SID, d.nets.in_c, name="bonusping")

        # --- the session sheet ---
        machines = no_tr("")
        for name, address, role in (
                ("client", d.ips.client.ip, tr("your console (site A: parts 1-3)")),
                ("fw_open", f"{d.ips.fw_open.ip} / {d.ips.fw_open_out.ip}",
                 tr("gateway: forwards ICMP, blocks TCP")),
                ("server", d.ips.server.ip, tr("the relay, HIDDEN (the tunnel's far end)")),
                ("sensor", d.ips.sensor.ip, tr("the captures and Suricata (parts 2-3)")),
                ("host_b", d.ips.host_b.ip, tr("your console (site B: part 4)")),
                ("fw", f"{d.ips.fw.ip} / {d.ips.fw_out.ip}", tr("the gateway you cap (part 4)")),
                ("host_c", d.ips.host_c.ip, tr("your console (site C: part 5)")),
                ("edge", f"{d.ips.edge.ip} / {d.ips.edge_mid.ip}", tr("the gateway you filter (part 5)")),
                ("server_c", d.ips.server_c.ip, tr("the outside host (part 5)")),
                ("sensor_b", d.ips.sensor_b.ip, tr("Suricata (the bonus)"))):
            machines = machines + no_tr(f"| `{name}` | {address} | ") + role + no_tr(" |\n")
        self.question_dummy(
            title=tr("How the lab works"),
            hash="a1f3c2b4d5e60718",
            description=TranslatedText({lang: text.format(machines=machines.resolve(lang),
                                                          lport=icmp_tunnel.LOCAL_PORT,
                                                          tport=icmp_tunnel.TOKEN_PORT)
                                        for lang, text in tr("""
Read the **Informations** tab for the theory. Each part works on its own site; the hidden `probe` and
`server*` are the grader's and are not shown. The machines of your instance:

| machine | address | role |
|---------|---------|------|
{machines}
In parts 2-3 you work on `sensor`; the captures are in `/root/`. In parts 4-5 you configure the gateway
`fw` / `edge` and test from your console. Each part is independent: finishing one gives all its points.
""").items()})
            + instructor(tr("""
**For the instructor.** `solve_part3` writes the Suricata rule on `sensor`, `solve_part4` caps ICMP on
`fw`, `solve_part5` drops echo on `edge`, `solve_bonus` writes the echo-reply rule on `sensor_b`; the
two forms are filled by `cheat_answers`. The hidden `probe` drives `ptunnel-ng` through `fw` / `edge`
and runs a legitimate ping, traceroute and PMTU probe. Parts 1-2 are graded on the typed secrets (the
tunnel token, and the token decoded from the capture); 3 and the bonus on whether the student's rule
fires on a tunnel capture and not on a ping; 4 and 5 behaviourally (tunnel stopped while a ping /
traceroute / PMTU still works). An untouched project scores 0.
""")),
        )

        # --- part 1 ---
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — Drive the tunnel"))
        q1_answers = {"token": d.tunnel_token}
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Read the secret through the tunnel"),
            hash="b2e4d3c5f6a71829",
            description=tr("""
On site A, `fw_open` lets you **ping** `server` ({server}) but **drops TCP**, so you cannot reach its
service directly. That service, on TCP port {tport}, hands out a secret token — but only to whoever
tunnels to it. Drive an ICMP tunnel from `client` to reach it (section @@ref:tunnel@@):

1. the relay already runs the `ptunnel-ng` proxy;
2. on `client`, start the client: `ptunnel-ng -p{server} -l{lport} -r{server} -R{tport} -d/run/t.pid`;
3. connect through it: `nc 127.0.0.1 {lport}` — it prints a line `TOKEN=...`.
""").format(server=d.ips.server.ip, lport=icmp_tunnel.LOCAL_PORT, tport=icmp_tunnel.TOKEN_PORT)
            + hint(tr("""
**Hint 1.** Section @@ref:tunnel@@ shows both ends of `ptunnel-ng`. The proxy is already running on the
relay; you only start the client, on `client`. `ptunnel-ng` needs root (a raw ICMP socket).
"""))
            + hint(tr("""
**Hint 2.**

- Check first that `ping {server}` works from `client` and a direct `nc {server} {tport}` does **not**
  (TCP is dropped): that is why the tunnel is needed.
- `-p` is the proxy (the relay), `-r`/`-R` the final destination the proxy connects to, `-l` the local
  port you then connect to on `client` itself (`127.0.0.1`), not on the relay.
- Give the client a second or two to come up before you connect; `-d /run/t.pid` runs it in the
  background.
""").format(server=d.ips.server.ip, tport=icmp_tunnel.TOKEN_PORT), level=2)
            + hint(tr("""
**Hint 3.** On `client`:

```
ptunnel-ng -p{server} -l{lport} -r{server} -R{tport} -d/run/t.pid
sleep 3
nc 127.0.0.1 {lport}
```

The output holds a line `TOKEN=<value>`; the `<value>` is the answer.
""").format(server=d.ips.server.ip, lport=icmp_tunnel.LOCAL_PORT, tport=icmp_tunnel.TOKEN_PORT), level=3)
            + instructor(tr("""
**Solution.** From `client`, start the tunnel client
`ptunnel-ng -p{server} -l{lport} -r{server} -R{tport} -d/run/t.pid`, then `nc 127.0.0.1 {lport}`
reads `TOKEN={token}`. The token is only reachable through the tunnel (direct TCP to `server` is
dropped by `fw_open`), so the answer proves the tunnel was driven.
""").format(server=d.ips.server.ip, lport=icmp_tunnel.LOCAL_PORT, tport=icmp_tunnel.TOKEN_PORT,
            token=d.tunnel_token))
            + tr("""
**Question.**

- the token the service hands out through the tunnel: @@{token:[0-9a-f]+}@@
""")
            + hint(tr("""
**Hint 1.** The value is the `TOKEN=` line printed by the `nc` of the statement, read on `client`
through the running tunnel.
""")),
            cheat_answers={"final": q1_answers, "solve_part1": q1_answers},
        )
        self.add_grade_element(title=no_tr("tunnel_token"), max_grade=16, grade_part=part1,
                               grade=16 * int(_norm(q1.get("token")) == d.tunnel_token),
                               description=tr("the token read through the ICMP tunnel"))

        # --- part 2 ---
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — Spot it in a capture"))
        q2_answers = {"captoken": d.capture_token, "size": str(d.payload_size)}
        q2 = self.question_form(
            section=self.section(0),
            title=tr("Read the tunnel in a packet capture"),
            hash="c3d5e4f6a7b8293a",
            description=tr("""
On `sensor`, `/root/capture.pcap` holds ICMP traffic recorded during a tunnel, and `/root/ping.pcap`
holds a normal `ping` for comparison. Open them (section @@ref:capture@@) and read two things off the
tunnel capture:

- its ICMP packets carry a marker `{marker}` followed by a **base64** blob — decode it to a token;
- the ICMP **payload size** of those packets, in bytes (far larger than a ping's 56).
""").format(marker=icmp_tunnel.CAPTURE_MARKER)
            + hint(tr("""
**Hint 1.** Section @@ref:capture@@ gives the `tcpdump` and `tshark` commands. `tcpdump -A` shows the
ASCII of each payload (where the marker and the blob are); `tshark ... -e data.len` gives the payload
size in bytes.
"""))
            + hint(tr("""
**Hint 2.**

- `tcpdump -n -r /root/capture.pcap -A` prints each packet with its payload as text: find the line
  `{marker} <blob>`, and decode the blob with `echo <blob> | base64 -d`.
- For the size, `tshark -r /root/capture.pcap -Y icmp -T fields -e data.len` prints the payload length
  of each ICMP packet; the tunnel packets all share the same large value. The normal ping in
  `/root/ping.pcap` shows 56.
""").format(marker=icmp_tunnel.CAPTURE_MARKER), level=2)
            + hint(tr("""
**Hint 3.** On `sensor`:

```
tcpdump -n -r /root/capture.pcap -A | grep {marker}
tshark -r /root/capture.pcap -Y icmp -T fields -e data.len | sort -u
```

The first line gives `{marker} <blob>`; `echo <blob> | base64 -d` prints the token. The second gives
the payload size.
""").format(marker=icmp_tunnel.CAPTURE_MARKER), level=3)
            + instructor(tr("""
**Solution.** In `/root/capture.pcap`, the ICMP payloads carry `{marker} <base64>`; decoding the
base64 gives `{token}`. Their payload size is {size} bytes (`tshark ... -e data.len`), against 56 for
the normal ping in `/root/ping.pcap`.
""").format(marker=icmp_tunnel.CAPTURE_MARKER, token=d.capture_token, size=d.payload_size))
            + tr("""
**Question.**

- the token hidden (base64) in the capture: @@{captoken:[0-9a-f]+}@@
- the ICMP payload size of the tunnel packets, in bytes: @@{size:[0-9]+}@@
""")
            + hint(tr("""
**Hint 1.** Both values are read from `/root/capture.pcap` on `sensor`: the token from the base64 blob
that follows the `{marker}` marker in the payload, the size from the payload length `tshark` reports
(`data.len`).
""").format(marker=icmp_tunnel.CAPTURE_MARKER)),
            cheat_answers={"final": q2_answers, "solve_part2": q2_answers},
        )
        self.add_grade_element(title=no_tr("capture_token"), max_grade=10, grade_part=part2,
                               grade=10 * int(_norm(q2.get("captoken")) == d.capture_token),
                               description=tr("the token decoded from the capture"))
        self.add_grade_element(title=no_tr("payload_size"), max_grade=6, grade_part=part2,
                               grade=6 * int(_norm(q2.get("size")) == str(d.payload_size)),
                               description=tr("the ICMP payload size of the tunnel"))

        # --- part 3 ---
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Detect it with Suricata"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Write a Suricata rule that catches the tunnel"),
            hash="d4c6f5a7b8c93a4b",
            description=tr("""
On `sensor`, write a Suricata rule in `{rules}` that flags the tunnel but **not** a normal ping
(section @@ref:ids@@). The grader runs your rules offline on a fresh tunnel capture and on a normal
ping, and checks your rule fires on the first and stays silent on the second.

Use **signature id {sid}**. Test it yourself:
`suricata -r /root/capture.pcap -S {rules} -l /tmp/out` then read `/tmp/out/eve.json`.
""").format(rules=icmp_tunnel.RULES_PATH, sid=icmp_tunnel.DETECT_SID)
            + hint(tr("""
**Hint 1.** Section @@ref:ids@@ gives a rule like the one you need and names the keywords: `itype` (the
ICMP type), `dsize` (the payload size) and `sid`. The robust signal is the **size** of the echo.
"""))
            + hint(tr("""
**Hint 2.**

- Match an **echo-request** (`itype:8`) whose payload is far larger than a ping's 56 bytes
  (`dsize:>100`): that catches the tunnel and leaves the small ping alone.
- A rule with no `dsize` fires on every ping too (a false positive); a `dsize` far above the tunnel's
  size catches nothing. The tunnel's size is the one you read in part 2.
- One rule per line, and it must carry `sid:{sid};`. After editing, re-run the `suricata -r` command and
  look for your `sid` in `/tmp/out/eve.json`.
""").format(sid=icmp_tunnel.DETECT_SID), level=2)
            + hint(tr("""
**Hint 3.** In `{rules}` on `sensor`:

```
{rule}```

then test with `suricata -r /root/capture.pcap -S {rules} -l /tmp/out` and
`suricata -r /root/ping.pcap -S {rules} -l /tmp/out2` — the first must alert on `sid:{sid}`, the second
must not.
""").format(rules=icmp_tunnel.RULES_PATH, rule=icmp_tunnel.detect_rule(), sid=icmp_tunnel.DETECT_SID),
                 level=3)
            + instructor(tr("""
**Solution.** In `{rules}` on `sensor`:
`{rule}`
It fires on the large echo-requests of the tunnel capture and not on the 56-byte ping. The grader runs
Suricata offline on both captures and checks that `sid:{sid}` fired on the tunnel only.
""").format(rules=icmp_tunnel.RULES_PATH, rule=icmp_tunnel.detect_rule().strip(),
            sid=icmp_tunnel.DETECT_SID)),
        )
        detected = p3_tunnel is True
        no_false_positive = detected and not (p3_ping is True)
        self.add_grade_element(title=no_tr("tunnel_detected"), max_grade=12, grade_part=part3,
                               grade=12 * int(detected),
                               description=tr("the rule fires on the tunnel capture"))
        self.add_grade_element(title=no_tr("no_false_positive"), max_grade=8, grade_part=part3,
                               grade=8 * int(no_false_positive),
                               description=tr("and stays silent on a normal ping"))

        # --- part 4 ---
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — Cap ICMP at the firewall"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Cap ICMP so the tunnel dies but ping lives"),
            hash="e5b7a6c8d9ea4b5c",
            description=tr("""
On site B, `fw` ({fw}) forwards ICMP the way `fw_open` does, so an ICMP tunnel through it works. Cap
ICMP echo on `fw` (section @@ref:cap@@) so a tunnel can no longer carry data, while a normal `ping`
across `fw` still succeeds. The grader drives a tunnel through `fw` from a hidden host and, from the
same side, a legitimate ping: your rules must stop the first and spare the second.
""").format(fw=d.ips.fw.ip)
            + hint(tr("""
**Hint 1.** Section @@ref:cap@@ gives the nftables ruleset: it drops oversized echo and rate-limits the
rest, in a `forward` chain on `fw`. What tells a tunnel from a ping is **size and rate**.
"""))
            + hint(tr("""
**Hint 2.**

- The rules go in a `forward` chain (the traffic crosses `fw`, it is not addressed to it):
  `type filter hook forward priority filter`.
- A normal ping is an 84-byte IP packet; the tunnel's are far larger (part 2). `ip length > 128 drop`
  for the echo types drops the tunnel and spares the ping.
- `nft -f` adds to a table that already exists, so `nft delete table inet gate` first, then load your
  file. Test with a normal `ping` across `fw` (must work) — the grader does the tunnel part.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `fw`:

```
nft delete table inet gate
```

then load this ruleset (`printf '%s' '<the ruleset>' | nft -f -`, or write a file and `nft -f file`):

```
{rules}```
""").format(rules=icmp_tunnel.icmp_cap_ruleset()), level=3)
            + instructor(tr("""
**Solution.** On `fw`, replace the gateway table (`nft delete table inet gate`) with the capped one of
section @@ref:cap@@ (drop `icmp type {{ echo-request, echo-reply }}` of `ip length > 128` and
rate-limit the rest). The grader checks the firewall carries an echo rule, that the tunnel from the
hidden probe no longer returns the token, and that a legitimate ping across `fw` still works.
""")),
        )
        tunnel_up = icmp_tunnel.parse_token(t4_out) is not None
        ping4_ok = icmp_tunnel.parse_reach(ping4_out, "PING4")
        tunnel_capped = cap_present and not tunnel_up
        ping4_preserved = tunnel_capped and ping4_ok
        self.add_grade_element(title=no_tr("tunnel_capped"), max_grade=12, grade_part=part4,
                               grade=12 * int(tunnel_capped),
                               description=tr("the tunnel can no longer carry data through fw"))
        self.add_grade_element(title=no_tr("ping_preserved"), max_grade=12, grade_part=part4,
                               grade=12 * int(ping4_preserved),
                               description=tr("a normal ping across fw still works"))

        # --- part 5 ---
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — Block echo, keep essential ICMP"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Drop the ping channel without breaking the network"),
            hash="f6a8b7d9eafb5c6d",
            description=tr("""
On site C, `edge` ({edge}) forwards everything, so the ping covert channel works, and so do traceroute
and path-MTU discovery to `server_c` ({server_c}) beyond the router `core`. On `edge`, **drop ICMP
echo** across the gateway (no more ping channel) but **keep** the ICMP the network needs — path-MTU
(`destination-unreachable`) and traceroute (`time-exceeded`) — section @@ref:essential@@.

The grader checks from inside: `ping {server_c}` must now **fail**, while a traceroute still shows the
`core` hop and a don't-fragment ping still learns the path MTU.
""").format(edge=d.ips.edge.ip, server_c=d.ips.server_c.ip)
            + hint(tr("""
**Hint 1.** Section @@ref:essential@@ explains which two ICMP messages must keep flowing and gives the
ruleset: a `forward` chain on `edge` that drops **only** `icmp type {{ echo-request, echo-reply }}`.
"""))
            + hint(tr("""
**Hint 2.**

- Drop echo **only**. A chain that drops all ICMP (or whose policy is `drop`) also kills
  `destination-unreachable` and `time-exceeded`, which cross `edge` from `core`: path-MTU and
  traceroute then break.
- Everything a rule does not name is still accepted (`policy accept`), so naming only the echo types is
  enough.
- Test from `host_c`: `ping {server_c}` fails, `tracepath -n {server_c}` still lists `core`
  ({core}), and `ping -M do -s {size} {server_c}` still reports the MTU.
""").format(server_c=d.ips.server_c.ip, core=d.ips.core.ip, size=PMTU_PING_SIZE), level=2)
            + hint(tr("""
**Hint 3.** On `edge`:

```
nft delete table inet gate 2>/dev/null
```

then load:

```
{rules}```
""").format(rules=icmp_tunnel.icmp_policy_ruleset()), level=3)
            + instructor(tr("""
**Solution.** On `edge`, load a `forward` chain (policy `accept`) that drops only
`icmp type {{ echo-request, echo-reply }}` (section @@ref:essential@@). The grader checks the chain
drops echo, that a ping to `server_c` now fails, that `tracepath` still shows the `core` hop
({core}, time-exceeded forwarded) and that a don't-fragment ping still learns the path MTU
(frag-needed forwarded).
""").format(core=d.ips.core.ip)),
        )
        ping5_ok = icmp_tunnel.parse_reach(ping5_out, "PING5")
        hop_ok = icmp_tunnel.parse_reach(trace5_out, "HOP")
        pmtu_ok = icmp_tunnel.parse_reach(pmtu5_out, "PMTU")
        echo_blocked = policy_present and not ping5_ok
        trace_preserved = echo_blocked and hop_ok
        pmtu_preserved = echo_blocked and pmtu_ok
        self.add_grade_element(title=no_tr("echo_blocked"), max_grade=8, grade_part=part5,
                               grade=8 * int(echo_blocked),
                               description=tr("the ping covert channel is blocked at edge"))
        self.add_grade_element(title=no_tr("traceroute_preserved"), max_grade=8, grade_part=part5,
                               grade=8 * int(trace_preserved),
                               description=tr("traceroute across edge still works (time-exceeded kept)"))
        self.add_grade_element(title=no_tr("pmtu_preserved"), max_grade=8, grade_part=part5,
                               grade=8 * int(pmtu_preserved),
                               description=tr("path-MTU discovery still works (frag-needed kept)"))

        # --- bonus ---
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — Detect the return channel"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: catch the echo-reply half of the tunnel"),
            hash="07b9c8eafb0c6d7e",
            description=tr("""
A rule matching `itype:8` sees only the outbound half of a tunnel; the answers come back in
**echo-replies** (`itype:0`), which such a rule never flags (section @@ref:tunnel@@). On `sensor_b`,
write a rule in `{rules}` with **signature id {sid}** that catches the large **echo-replies** of the
return channel and does not fire on a normal ping's small replies.
""").format(rules=icmp_tunnel.RULES_PATH, sid=icmp_tunnel.REVERSE_SID)
            + hint(tr("""
**Hint 1.** It is the rule of part 3 for the other ICMP type: section @@ref:ids@@, with `itype:0`
(echo-reply) in place of `itype:8`.
"""))
            + hint(tr("""
**Hint 2.**

- Keep the `dsize` test: a normal ping's replies are 56 bytes too, so only the size tells the return
  channel from them.
- Use `sid:{sid};` (its own id, on `sensor_b`), and test offline on the bonus capture the same way as
  part 3.
""").format(sid=icmp_tunnel.REVERSE_SID), level=2)
            + hint(tr("""
**Hint 3.** In `{rules}` on `sensor_b`:

```
{rule}```
""").format(rules=icmp_tunnel.RULES_PATH, rule=icmp_tunnel.reverse_detect_rule()), level=3)
            + instructor(tr("""
**Solution.** In `{rules}` on `sensor_b`:
`{rule}`
It flags the large echo-replies of the return channel and spares the small replies of a normal ping.
""").format(rules=icmp_tunnel.RULES_PATH, rule=icmp_tunnel.reverse_detect_rule().strip())),
        )
        reverse_detected = b_reply is True
        reverse_no_fp = reverse_detected and not (b_ping is True)
        self.add_grade_element(title=no_tr("reverse_detected"), max_grade=3, grade_part=bonus,
                               bonus=True, grade=3 * int(reverse_detected),
                               description=tr("the rule fires on the echo-reply return channel"))
        self.add_grade_element(title=no_tr("reverse_no_false_positive"), max_grade=3, grade_part=bonus,
                               bonus=True, grade=3 * int(reverse_no_fp),
                               description=tr("and stays silent on a normal ping's replies"))


_TRANSLATIONS = {}
