"""Network performance: measuring a path, the bandwidth-delay product, congestion control, bufferbloat.

The students are the network administrator of a company whose office reaches its datacenter over two WAN
links, whose datacenter replicates its storage to a disaster-recovery site over a long and lossy link, and
whose employees work from home behind an ADSL-like access line:

- ``client`` (office, bridged + X11 for Wireshark) ─ ``gw`` ─ [link1] ─ ``isp`` ─ [link2] ─ ``dc`` ─
  ``server``, ``nas`` (datacenter LAN);
- ``dc`` ─ [link3] ─ ``backup`` (disaster-recovery site);
- ``laptop`` ─ ``cpe`` ─ [dsl] ─ ``isp`` ─ ``speedtest`` (the speed test server of the provider).

The four boxes in brackets are hidden transparent bridges that emulate the links: on each port, in egress,
a root ``netem`` (delay, and loss on link3) with a ``tbf`` child (rate, and a buffer given by its
``latency``).  The bottleneck of the office path is link1 or link2 (drawn per instance); the upload of the
dsl line has a bloated buffer.

Parts (42 + 5 bonus), each on its own machines so that they are graded independently:
1 characterise the office → datacenter path (answers: RTT, UDP capacity, bottleneck segment) · 2 the
bandwidth-delay product and the TCP buffers of client and server (``tcp_rmem`` / ``tcp_wmem``, bonus:
persistent) · 3 losses and congestion control, CUBIC vs BBR on nas → backup (bonus: persistent) · 4
bufferbloat and smart queue management on cpe (cake below the uplink rate; bonus: the download through
an ifb).

Evaluation by hidden mirror (``lib/hidden_mirror.py``): the whole topology is cloned (``_h`` suffix, same
addresses, same interfaces).  At each evaluation the buffer sysctls of client / server, the congestion
control of nas (``tcp.transplant_sysctls``) and the tc tree of cpe (``tc.transplant_tc``) are read and
copied onto the clones; every measurement (iperf3, ping under load) runs between clones, out of reach of
the students' own traffic.  The state ``final`` applies the reference solution.

Written in English first (``default_language = "en"``), its French in ``_TRANSLATIONS['fr']``, keyed by the
English texts.  Rates stay below 30 Mbit/s: the Kathara links are userspace VDE switches.
"""
import math
import random
import statistics
from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import Dict

import hidden_mirror
import tc
import tcp
from SRE import params
from SRE.common import TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, instructor, info_subtitle, info_toc
from ips import random_ipv4networks, random_ipv4s, random_ips_from_topology
from net_config import NetConfigEntry, remount_proc_sys, set_ip_forward, set_net_config_entry

default_language = "en"
tr = make_tr(default_language)

title = tr("Network performance: bottleneck, BDP, congestion control, bufferbloat",
           fr="Performances réseau : goulot d'étranglement, BDP, contrôle de congestion, bufferbloat")
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 60
# The Kathara export would reveal the link emulators and the mirror network.
export_kathara_project = False
# An evaluation runs about 25 s of measurements on the mirror network.
eval_interval_without_exam_mode = 180
eval_before_exit = True
record_sessions = False

DOMAIN = "netperf.test"
MIRROR = "_h"                 # suffix of the hidden clones (hidden_mirror.expand_topology)
GRADE_PORT = 5301             # iperf3 servers of the mirror (the students use the default 5201)
MSS = 1448                    # TCP payload of a full segment (MTU 1500, timestamps)
FRAME_BYTES = 1514            # that segment as the Linux shapers count it: + TCP 32 + IP 20 + Ethernet 14
WIRE_BYTES = 1538             # on the wire: + FCS 4 + preamble 8 + inter-frame gap 12
UDP_PAYLOAD = 1448            # iperf3's UDP datagrams (the MSS of its control connection)
MATHIS_C = math.sqrt(1.5)     # the constant of the Mathis formula, about 1.22
INITIAL_BUFFERS = "4096 16384 32768"
INITIAL_MAX = 32768
RMEM, WMEM, CC = 'net.ipv4.tcp_rmem', 'net.ipv4.tcp_wmem', 'net.ipv4.tcp_congestion_control'
BUFFER_HOSTS = ('client', 'server')
SENDERS = ('client', 'server', 'nas', 'laptop', 'speedtest', 'backup')   # hosts that do not reuse TCP metrics
SYSCTL_FILE = "/etc/sysctl.d/90-netperf.conf"
UPLINK = ('cpe', 'eth1')      # part 4: the interface of cpe toward the dsl line
EMULATORS = ('link1', 'link2', 'link3', 'dsl')
AQM_KINDS = ('cake', 'fq_codel', 'codel', 'fq_pie', 'pie')
SEGMENTS = ('client-gw', 'gw-isp', 'isp-dc', 'dc-server')
SQM_RANGE = (0.70, 0.98)      # shaper rate / line rate accepted on cpe
# thresholds of the measurements on the mirror (fractions of the goodput a line allows)
UPLOAD_MIN = 0.80             # part 2, each direction
BBR_MIN = 0.60                # part 3
SQM_GOODPUT_MIN = 0.70        # part 4, upload kept
SQM_LOAD_MIN = 0.30           # part 4: the latency under load counts only with a load (upload at least this)
SQM_DOWN_GOODPUT_MIN = 0.60   # part 4 bonus, download kept
SQM_LATENCY_MS = 30           # part 4: median RTT under upload load at most base + this
SQM_DOWN_LATENCY_MS = 40      # part 4 bonus: under download load
# A form answer picked from a short list is graded for the instructor only: shown in a
# self-evaluation, its grade would let a student try every choice. Typed answers count in both.
CHOICE_SCOPE = params.EXO_EVAL_SCOPE

_TOPOLOGY = {
    'office': {'client': 0, 'gw': 0},
    'wan1a': {'gw': 1, 'link1': 0},          # link1: hidden bridge, same subnet on both sides
    'wan1b': {'link1': 1, 'isp': 0},
    'wan2a': {'isp': 1, 'link2': 0},         # link2: hidden bridge
    'wan2b': {'link2': 1, 'dc': 0},
    'datacenter': {'dc': 1, 'server': 0, 'nas': 0},
    'dra': {'dc': 2, 'link3': 0},            # link3: hidden bridge toward the disaster-recovery site
    'drb': {'link3': 1, 'backup': 0},
    'home': {'laptop': 0, 'cpe': 0},
    'dsla': {'cpe': 1, 'dsl': 0},            # dsl: hidden bridge, the access line of the home
    'dslb': {'dsl': 1, 'isp': 2},
    'isplan': {'isp': 3, 'speedtest': 0},
}
_HOST = {'color': 'lightyellow'}
_ROUTER = {'color': 'lightblue'}
_SERVER = {'color': 'lightgreen'}
_EMULATOR = {'hidden': True, 'allow_connection': False}
_SPECS = {
    'client': {'bridged': True, 'x11_host': True, 'color': 'lightyellow'},
    'gw': _ROUTER, 'isp': _ROUTER, 'dc': _ROUTER, 'cpe': _ROUTER,
    'server': _SERVER, 'nas': _SERVER, 'backup': _SERVER, 'speedtest': _SERVER,
    'laptop': _HOST,
    'link1': _EMULATOR, 'link2': _EMULATOR, 'link3': _EMULATOR, 'dsl': _EMULATOR,
}
_FULL_TOPOLOGY, _FULL_SPECS = hidden_mirror.expand_topology(_TOPOLOGY, _SPECS,
                                                            extra_specs={'client': {'x11_host': False}})
#: addressing topology: the emulators have no IP address
_IP_TOPOLOGY = {net: {m: i for m, i in ms.items() if m not in EMULATORS} for net, ms in _TOPOLOGY.items()}
#: the subnets: one per network, the two sides of an emulator sharing theirs
_SUBNETS = {'office': ('office',), 'wan1': ('wan1a', 'wan1b'), 'wan2': ('wan2a', 'wan2b'),
            'datacenter': ('datacenter',), 'dr': ('dra', 'drb'), 'home': ('home',), 'dsl': ('dsla', 'dslb'),
            'isplan': ('isplan',)}
#: (address drawn on side a, address on side b) of each emulated link: they must differ
_LINK_ENDS = (('gw_wan1a', 'isp_wan1b'), ('isp_wan2a', 'dc_wan2b'), ('dc_dra', 'backup'),
              ('cpe_dsla', 'isp_dslb'))
ROUTERS = ('gw', 'isp', 'dc', 'cpe')
VISIBLE = ('client', 'gw', 'isp', 'dc', 'server', 'nas', 'backup', 'laptop', 'cpe', 'speedtest')


def H(machine: str) -> str:
    """Name of the hidden clone of *machine*."""
    return machine + MIRROR


def goodput(rate_mbit: float) -> float:
    """TCP goodput (bit/s) behind a shaper of *rate_mbit* that counts Ethernet frames."""
    return rate_mbit * 1e6 * MSS / FRAME_BYTES


def mathis_bps(rtt_ms: float, loss_pct: float) -> float:
    """Upper bound of the throughput of a loss-based TCP (Mathis et al.): MSS / RTT × C / √p."""
    return MSS * 8 / (rtt_ms / 1000) * MATHIS_C / math.sqrt(loss_pct / 100)


def burst_bytes(rate_mbit: float) -> int:
    """tbf burst: four full frames, or what the rate sends in 4 ms if more."""
    return max(4 * FRAME_BYTES, int(rate_mbit * 1e6 / 8 * 0.004))


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    d1_ms: int = 0               # link1 one-way delay (gw ↔ isp)
    d2_ms: int = 0               # link2 one-way delay (isp ↔ dc)
    bottleneck: str = ''         # 'link1' or 'link2': the link at rate_mbit
    rate_mbit: int = 0           # R: the bottleneck of the office path
    other_rate_mbit: int = 0     # the other WAN link
    d3_ms: int = 0               # link3 one-way delay (dc ↔ backup)
    loss3_pct: int = 0           # link3 loss, dc → backup only
    rate3_mbit: int = 0          # link3 rate
    dsl_delay_ms: int = 0        # dsl one-way delay
    up_mbit: int = 0             # dsl upload rate
    down_mbit: int = 0           # dsl download rate
    up_buffer_ms: int = 0        # dsl upload buffer (tbf latency): the bufferbloat of part 4
    down_buffer_ms: int = 0      # dsl download buffer

    @classmethod
    def generate(cls):
        data = cls()
        data.d1_ms = random.choice([5, 8, 10, 12, 15])
        data.d2_ms = random.choice([15, 20, 25, 30, 35])
        data.bottleneck = random.choice(['link1', 'link2'])
        data.rate_mbit = random.choice([8, 10, 12])
        data.other_rate_mbit = random.choice([r for r in (20, 25, 30) if r >= 2 * data.rate_mbit])
        data.d3_ms = random.choice([30, 40, 50])
        data.loss3_pct = random.choice([1, 2])
        data.rate3_mbit = random.choice([8, 10])
        data.dsl_delay_ms = random.choice([5, 8, 10])
        data.up_mbit = random.choice([2, 3, 4])
        data.down_mbit = 4 * data.up_mbit
        data.up_buffer_ms = random.choice([300, 400, 500])
        data.down_buffer_ms = random.choice([150, 200])

        nets = random_ipv4networks(masks=[24] * len(_SUBNETS), from_private_network=True,
                                   exclude=[IPv4Network("172.17.0.0/16"), IPv4Network("10.0.0.0/16")])
        for names, subnet in zip(_SUBNETS.values(), nets):
            for name in names:
                setattr(data.nets, name, subnet)
        random_ips_from_topology(data, _IP_TOPOLOGY)
        # both sides of an emulator share one subnet but are drawn independently
        for side_a, side_b in _LINK_ENDS:
            b = getattr(data.ips, side_b)
            setattr(data.ips, side_a, random_ipv4s(b.network, 1, exclude_ips=[b])[0])
        hidden_mirror.copy_addressing(data, _IP_TOPOLOGY)
        return data

    # derived values, shared by the states, the texts and the grading
    def link_rate(self, link: str) -> int:
        return self.rate_mbit if link == self.bottleneck else self.other_rate_mbit

    def rtt_isp_ms(self) -> int:
        return 2 * self.d1_ms

    def rtt_server_ms(self) -> int:
        return 2 * (self.d1_ms + self.d2_ms)

    def bdp_bytes(self) -> int:
        return int(self.rate_mbit * 1e6 * self.rtt_server_ms() / 1000 / 8)

    def buffer_max(self) -> int:
        """Reference maximum of tcp_rmem / tcp_wmem: 4 × BDP rounded up to 64 KiB."""
        return int(math.ceil(4 * self.bdp_bytes() / 65536) * 65536)

    def rtt3_ms(self) -> int:
        return 2 * self.d3_ms

    def mathis_mbit(self) -> float:
        return mathis_bps(self.rtt3_ms(), self.loss3_pct) / 1e6

    def dsl_rtt_ms(self) -> int:
        return 2 * self.dsl_delay_ms

    def up_buffer_kb(self) -> float:
        return self.up_mbit * 1e6 * self.up_buffer_ms / 1000 / 8 / 1000

    def sqm_kbit(self, rate_mbit: int) -> int:
        """Reference shaper rate: 90 % of the line rate."""
        return int(rate_mbit * 900)

    def emulation(self, box: str) -> Dict[str, tuple]:
        """{interface: (delay ms, loss %, rate Mbit/s, tbf latency ms)} of an emulator; eth1 carries the
        traffic away from the office / home (toward isp, dc, backup), eth0 the reverse."""
        if box in ('link1', 'link2'):
            delay = self.d1_ms if box == 'link1' else self.d2_ms
            rate = self.link_rate(box)
            # a buffer of about one BDP of the office path: a TCP with enough window fills the link
            latency = max(50, self.rtt_server_ms())
            return {'eth1': (delay, 0, rate, latency), 'eth0': (delay, 0, rate, latency)}
        if box == 'link3':
            latency = max(50, self.rtt3_ms())
            return {'eth1': (self.d3_ms, self.loss3_pct, self.rate3_mbit, latency),
                    'eth0': (self.d3_ms, 0, self.rate3_mbit, latency)}
        return {'eth1': (self.dsl_delay_ms, 0, self.up_mbit, self.up_buffer_ms),
                'eth0': (self.dsl_delay_ms, 0, self.down_mbit, self.down_buffer_ms)}


def emulator_commands(data: Data, box: str):
    """Commands that make *box* a transparent bridge with its netem + tbf trees."""
    yield ("ip link set eth0 up; ip link set eth1 up; ip link add br0 type bridge; "
           "ip link set eth0 master br0; ip link set eth1 master br0; ip link set br0 up")
    for dev, (delay, loss, rate, latency) in data.emulation(box).items():
        loss_opt = f" loss {loss}%" if loss else ""
        yield f"tc qdisc add dev {dev} root handle 1: netem delay {delay}ms limit 10000{loss_opt}"
        yield (f"tc qdisc add dev {dev} parent 1:1 handle 10: tbf rate {rate}mbit burst {burst_bytes(rate)}b "
               f"latency {latency}ms")


def hosts_file(data: Data, machine: str) -> str:
    """/etc/hosts of a visible machine: every address of the lab; a router answers to its own name on the
    address of its first interface, and to ``<router>_<network>`` on each of them."""
    lines = ["127.0.0.1\tlocalhost", f"127.0.1.1\t{machine}\t{machine}.{DOMAIN}"]
    for m in VISIBLE:
        nets = [net for net, ms in _IP_TOPOLOGY.items() if m in ms]
        if len(nets) == 1:
            lines.append(f"{getattr(data.ips, m).ip}\t{m}\t{m}.{DOMAIN}")
            continue
        for i, net in enumerate(nets):
            names = [f"{m}_{net}", f"{m}_{net}.{DOMAIN}"] + ([m, f"{m}.{DOMAIN}"] if i == 0 else [])
            lines.append(f"{getattr(data.ips, f'{m}_{net}').ip}\t" + "\t".join(names))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _topology = _FULL_TOPOLOGY
    _machine_specs = _FULL_SPECS
    _network_specs = {
        'office': {'mode': 'cable', 'color': 'lightyellow'},
        'home': {'mode': 'cable', 'color': 'lightyellow'},
        'datacenter': {'color': 'lightgreen'},
        'isplan': {'mode': 'cable', 'color': 'lightgreen'},
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        n = d.nets
        default = IPv4Network("0.0.0.0/0")

        def gw_of(name):
            return getattr(d.ips, name).ip

        base: Dict[str, NetConfigEntry] = {
            # client is also linked to the workstation (last interface), where Docker already installs
            # the default route: specific routes only.
            'client': [([d.ips.client], [(net, gw_of('gw_office')) for net in
                                         (n.wan1a, n.wan2a, n.datacenter, n.dra, n.home, n.dsla, n.isplan)])],
            'gw': [([d.ips.gw_office], []), ([d.ips.gw_wan1a], [(default, gw_of('isp_wan1b'))])],
            'isp': [([d.ips.isp_wan1b], [(n.office, gw_of('gw_wan1a'))]),
                    ([d.ips.isp_wan2a], [(n.datacenter, gw_of('dc_wan2b')), (n.dra, gw_of('dc_wan2b'))]),
                    ([d.ips.isp_dslb], [(n.home, gw_of('cpe_dsla'))]),
                    ([d.ips.isp_isplan], [])],
            'dc': [([d.ips.dc_wan2b], [(default, gw_of('isp_wan2a'))]), ([d.ips.dc_datacenter], []),
                   ([d.ips.dc_dra], [])],
            'server': [([d.ips.server], [(default, gw_of('dc_datacenter'))])],
            'nas': [([d.ips.nas], [(default, gw_of('dc_datacenter'))])],
            'backup': [([d.ips.backup], [(default, gw_of('dc_dra'))])],
            'laptop': [([d.ips.laptop], [(default, gw_of('cpe_home'))])],
            'cpe': [([d.ips.cpe_home], []), ([d.ips.cpe_dsla], [(default, gw_of('isp_dslb'))])],
            'speedtest': [([d.ips.speedtest], [(default, gw_of('isp_isplan'))])],
        }
        for box in EMULATORS:
            base[box] = [None, None]
        # the mirror uses the very same addresses and routes
        self.net_config: Dict[str, NetConfigEntry] = dict(base)
        for m, nc in base.items():
            self.net_config[H(m)] = nc
        self.routers = list(ROUTERS) + [H(r) for r in ROUTERS]

        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Contents**\n") + info_toc()
            + info_subtitle(tr("What performance means"), tag="metrics")
            + tr("""
The performance of a network path is described by a few quantities, each with its own unit and its own
tool:

- **Capacity** (or *bandwidth*): the rate at which the slowest link of the path can send bits, in bit/s
  (`Mbit/s` = 10⁶ bit/s). It is a property of the links, not of the traffic.
- **Throughput**: the rate a transfer actually achieves. **Goodput**: the rate of useful data delivered
  to the application, headers and retransmissions left out; it is what `iperf3` reports at the receiver.
- **Latency**: the time a packet takes to cross the path, usually measured as the **round-trip time**
  (RTT, `ping`). It adds four components:
  - *propagation*: distance / speed of light in the medium (about 5 µs per km in fibre);
  - *serialisation* (transmission): frame size / link rate, e.g. 1514 bytes at 10 Mbit/s = 1.2 ms;
  - *queueing*: the time spent waiting in the buffers of the routers, from zero on an idle path to
    seconds on a congested one;
  - *processing*: a few microseconds per router.
- **Jitter**: the variation of the latency (the `mdev` of `ping`, the `Jitter` of `iperf3 -u`).
- **Loss rate**: the fraction of packets that never arrive (full buffers, errors on a radio link).

Mind the units: bytes (`B`) or bits (`b`), and the prefixes: `iperf3` and `tc` count `K`/`M` in powers of
ten for rates, while memory sizes (buffers) are often written in powers of two (`KiB` = 1024 bytes).
""")
            + info_subtitle(tr("Protocol overhead and the maximum goodput"), tag="overhead")
            + tr("""
Every segment carries headers. With an MTU of 1500 bytes and the TCP timestamps option (on by default in
Linux), a full TCP segment carries **1448 bytes** of data (the **MSS** of the connection):

| layer | bytes |
|---|---|
| TCP data (MSS) | 1448 |
| TCP header + timestamps option | 20 + 12 |
| IPv4 header | 20 |
| Ethernet header | 14 |
| **frame as Linux counts it** (`tc`, `ip -s link`) | **1514** |
| FCS + preamble + inter-frame gap, on the wire | 4 + 8 + 12 |
| **frame on the wire** | **1538** |

So on a 1 Gbit/s Ethernet link the best TCP goodput is 1448 / 1538 × 1000 ≈ **941 Mbit/s**; behind a Linux
shaper set to `R` the goodput is at most 1448 / 1514 × `R` ≈ **0.956 × R**. A UDP datagram adds only 8
bytes of header to its data (instead of 32 for TCP with timestamps). The ACKs of the other direction use a
little capacity too.
""")
            + info_subtitle(tr("Measuring: tools and method"), tag="tools")
            + tr("""
### @@sec:ping@@ ping

`ping -c 20 -i 0.2 DEST` sends 20 echo requests, 0.2 s apart, and prints the RTT of each reply and a summary
`rtt min/avg/max/mdev`. The **minimum** is the RTT of the path without queueing (propagation +
serialisation); the average and the maximum show the queues; `mdev` is the jitter. The first echo may be
slower: it waits for the ARP resolution of every hop.

### @@sec:iperf3@@ iperf3

A server (`iperf3 -s`, add `-D` to run it in the background, `-p PORT` for another port: a server serves one
test at a time) and a client:

| command | measures |
|---|---|
| `iperf3 -c SERVER -t 10` | TCP from the client to the server for 10 s |
| `iperf3 -c SERVER -R` | the reverse direction: the server sends |
| `iperf3 -c SERVER -O 2` | omit the first 2 s (the slow start) from the result |
| `iperf3 -c SERVER -P 4` | four parallel TCP connections |
| `iperf3 -c SERVER -C bbr` | this test with another congestion control algorithm |
| `iperf3 -c SERVER -u -b 30M` | UDP at 30 Mbit/s: the receiver reports the rate received, the loss and the jitter |
| `iperf3 -c SERVER -J` | the result in JSON |

The last two lines of a TCP test are the **sender** and the **receiver** figures: the receiver's is the
goodput. The client also prints, each second, the retransmissions (`Retr`) and its congestion window
(`Cwnd`). A UDP test sends at the rate asked whatever happens: sent above the capacity, the excess is lost
in the queue of the bottleneck, and the rate received **is** the capacity of the path.

### @@sec:ss@@ ss and tc

`ss -ti dst ADDRESS` shows the TCP state of a connection while it runs (in a second terminal:
`watch -n 0.5 ss -ti dst ADDRESS`): the algorithm (`cubic`, `bbr`), `rtt:<average>/<variation>`, `mss`,
`cwnd` (congestion window, in segments), `ssthresh`, `send` (cwnd / RTT), `pacing_rate`, `delivery_rate`,
`retrans`, and the time the connection spent limited by the receiver's window (`rwnd_limited`) or by its own
send buffer (`sndbuf_limited`). `tc -s qdisc show dev eth1` shows the queues of an interface with their
counters: packets sent, `dropped`, `overlimits` and the `backlog` waiting.

### @@sec:method@@ Method

1. Measure the **idle RTT** first (minimum of 20 pings), then the **capacity** (UDP above the capacity, or
   TCP with large enough buffers), then the **latency under load** (`ping` while a transfer runs).
2. Change **one thing at a time**; repeat each test (three runs, keep the median); run long enough tests
   (10 s or more) and omit the start (`-O`).
3. Measure **segment by segment**: an `iperf3` server can run on any machine, a router included; a test
   between two points tells the capacity of the links between them.
4. Do not measure through what you measure: a test that saturates a link changes the RTT you read on it.
""")
            + info_subtitle(tr("The bottleneck"), tag="bottleneck")
            + tr("""
A single transfer cannot go faster than the **slowest link** of its path, the **bottleneck**. Packets arrive
at the bottleneck faster than it sends them: they wait in the buffer of the device in front of it, which
is where the queues, the queueing delay and the losses of a congested path appear. The links after the
bottleneck see the packets spaced by the serialisation time of the bottleneck.

To find the bottleneck, measure the capacity between successive points of the path (the client and the
first router, the first and the second router…): the capacity drops at the segment that contains the
bottleneck. Routers also show the latency of each segment (`ping` each of them, or `mtr`); a device that
works at layer 2 (a switch, a bridge, a modem) is invisible to `traceroute` but its delay and its rate count
all the same.
""")
            + info_subtitle(tr("The bandwidth-delay product and the TCP buffers"), tag="bdp")
            + tr("""
### @@sec:window@@ Windows

TCP sends a **window** of data, then waits for the acknowledgments, which come back one RTT later. Whatever
the capacity of the path:

**throughput ≤ window / RTT**

To keep the bottleneck busy, the window must hold at least the **bandwidth-delay product** (BDP), the data
"in flight" on the path: **BDP = capacity × RTT**. At 10 Mbit/s with an RTT of 60 ms: 10⁷ × 0.06 / 8 =
75 000 bytes = 75 KB. With a 32 KB window on that path, the throughput is at most 32 000 × 8 / 0.06 ≈
4.3 Mbit/s, even on a 10 Gbit/s link.

The window actually used is the smallest of:

- the **receive window** (`rwnd`), advertised by the receiver in every segment: the free space of its
  receive buffer;
- the **congestion window** (`cwnd`), computed by the sender's congestion control (section
  @@ref:congestion@@);
- what the sender's **send buffer** can hold: the data sent and not yet acknowledged stays there, in case it
  must be retransmitted.

The window field of the TCP header has 16 bits (64 KiB at most): the **window scaling** option (RFC 7323),
negotiated in the SYN segments, multiplies it by 2^wscale (`ss -ti` shows `wscale:<send>,<receive>`).

### @@sec:autotuning@@ Socket buffers in Linux

Linux sizes the buffers of each connection by itself (**autotuning**), between bounds given by two kernel
parameters, three numbers each, in bytes: `min default max`.

- `net.ipv4.tcp_rmem`: the receive buffers (`net.ipv4.tcp_moderate_rcvbuf = 1` lets them grow up to `max`);
- `net.ipv4.tcp_wmem`: the send buffers.

The kernel's defaults are `4096 131072 6291456` and `4096 16384 4194304`: enough for paths of a few hundred
Mbit/s and some tens of milliseconds. The buffers count the memory the packets occupy, headers and kernel
structures included, not only the data: the receive window advertised is only a fraction (about half to
three quarters) of the receive buffer, and the send buffer holds less data than its size. Rule of thumb:
the **maximum must be at least twice the BDP**, on the receiver (`tcp_rmem`) and on the sender (`tcp_wmem`).
The two directions of a path use different buffers: an upload uses the send buffer of the client and the
receive buffer of the server, a download the reverse.

```
sysctl net.ipv4.tcp_rmem                              # read
sysctl -w net.ipv4.tcp_rmem="4096 131072 1048576"     # write (for the new connections)
```

`sysctl -w` changes the running kernel only; to keep a value across a reboot, write it in a file of
`/etc/sysctl.d/` (`name = value`, one per line), applied at boot or with `sysctl -p FILE` /
`sysctl --system`. In a container these parameters belong to its own network namespace.

An application can also fix the size of its buffers (`setsockopt` `SO_RCVBUF` / `SO_SNDBUF`, what
`iperf3 -w` does): autotuning is then off for that socket, and the size is capped by `net.core.rmem_max` /
`net.core.wmem_max` (212992 bytes by default; the kernel then doubles the value asked for its own
bookkeeping). Most applications leave the buffers to autotuning: the bounds of `tcp_rmem` / `tcp_wmem` are
what matters.
""")
            + info_subtitle(tr("Losses and congestion control"), tag="congestion")
            + tr("""
### @@sec:cubic@@ Loss-based algorithms

The congestion control of the sender decides how much data it may have in flight (`cwnd`). Reno and
**CUBIC** (the Linux default) are **loss-based**: the window grows until a loss, taken as the sign of a
full buffer, then shrinks (Reno halves it, CUBIC multiplies it by 0.7); CUBIC grows it again as a cubic
function of the time since the last loss, quickly at first, slowly near the previous maximum.

On a path that loses packets for another reason than congestion (a radio link, a faulty line), a
loss-based TCP slows down for nothing. Its throughput is bounded by the **Mathis formula** (Mathis et al.,
1997), for a loss rate `p`:

**throughput ≤ (MSS / RTT) × (C / √p)**, with C = √(3/2) ≈ 1.22

With MSS = 1448 bytes, RTT = 80 ms and p = 1 %: 1448 × 8 / 0.08 × 1.22 / 0.1 ≈ 1.8 Mbit/s, whatever the
capacity of the link. The longer the RTT, the worse: the window takes longer to grow back.

### @@sec:bbr@@ BBR

**BBR** (*Bottleneck Bandwidth and Round-trip propagation time*, Google, 2016) builds a model of the path
instead of reacting to losses: it measures the delivery rate (the highest over the last round trips: the
**bottleneck bandwidth**) and the lowest RTT (the **propagation time**), sends **paced** at the bottleneck
bandwidth, and keeps about one or two BDP in flight. Phases: *Startup* (doubles the rate each RTT), *Drain*,
then *ProbeBW* (cycles of 1.25 × / 0.75 × the rate to discover more capacity) and, every 10 s,
*ProbeRTT* (a short pause with a tiny window to measure the propagation time again). A random loss does not
change its model: BBR keeps the bottleneck busy on a lossy path. It is less fair to CUBIC flows sharing a
bottleneck with it, and it can cause losses in shallow buffers.

### @@sec:cc-linux@@ Choosing the algorithm in Linux

```
sysctl net.ipv4.tcp_available_congestion_control     # the algorithms loaded
sysctl -w net.ipv4.tcp_congestion_control=bbr        # the default for the new connections
iperf3 -c SERVER -C bbr                              # one application, one socket (TCP_CONGESTION)
```

The algorithm is chosen by the **sender** only: the receiver has nothing to change. The modules (`tcp_bbr`)
are loaded on demand. `ss -ti` shows the algorithm of each connection and, for BBR, its model
(`bbr:(bw:…,mrtt:…)`).
""")
            + info_subtitle(tr("Queues, bufferbloat and smart queue management"), tag="bufferbloat")
            + tr("""
### @@sec:bloat@@ Bufferbloat

A packet waits in a buffer for the time the bottleneck needs to send what is in front of it:

**queueing delay = backlog / rate**

150 KB of backlog at 3 Mbit/s is 150 000 × 8 / 3·10⁶ = 400 ms. Many devices (modems, home routers, Wi-Fi
access points) have large FIFO buffers, and a loss-based TCP fills any buffer before it slows down: during an
upload, **every** packet of the line, the DNS queries, the voice of a call, the ACKs of a download, waits
behind a full buffer. This is **bufferbloat**; it shows as a **latency under load** much higher than the
idle latency (`ping` while a transfer runs), while the throughput is unchanged.

### @@sec:aqm@@ Active queue management

An **AQM** keeps the queue short by dropping (or ECN-marking) packets early, so that TCP slows down before
the buffer is full:

- **CoDel** (RFC 8289) watches the time each packet spent in the queue (*sojourn time*): above `target`
  (5 ms) for more than `interval` (100 ms), it drops, more and more often;
- **fq_codel** (RFC 8290) spreads the flows over many queues served in turn (*flow queuing*), with CoDel on
  each: a small flow (ping, DNS, voice) does not wait behind a bulk transfer. It is the default queue of many
  Linux distributions;
- **cake** (`sch_cake`) = a shaper + flow queuing (per flow and per host) + an AQM (COBALT) + the
  compensation of the link overhead, in one qdisc: `tc qdisc replace dev eth1 root cake bandwidth 9mbit`.

### @@sec:sqm@@ Smart queue management (SQM)

An AQM only acts where the queue forms, that is in front of the bottleneck: usually the modem of the
provider, out of reach. **SQM** moves the bottleneck into a device you control: shape the traffic slightly
**below** the rate of the line (85 to 95 %), with an AQM, on your router in front of the modem. The queue then forms
in that router, under the AQM, and the buffer of the modem stays empty.

- **Upload** (what leaves through the WAN interface of the router): a root qdisc on that interface,
  `cake bandwidth …`, or an `htb` class at that rate with an `fq_codel` leaf.
- **Download** (what arrives on that interface): Linux can only shape what it sends, so the traffic coming
  in is redirected to an **ifb** device and shaped when it leaves it:

```
ip link add ifb0 type ifb; ip link set ifb0 up
tc qdisc add dev eth1 handle ffff: ingress
tc filter add dev eth1 parent ffff: protocol ip u32 match u32 0 0 action mirred egress redirect dev ifb0
tc qdisc replace dev ifb0 root cake bandwidth 18mbit
```

Shaping the download is less precise: the packets already crossed the bottleneck when the router drops
them, and the sender reacts one RTT later; shape it a bit lower than the upload. `tc qdisc del dev eth1
root` and `tc qdisc del dev eth1 ingress` remove a configuration; `tc` keeps nothing across a reboot.
""")
        )

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in self.get_machine_names():
            remount_proc_sys(self, m)
            # Kathara starts every container with ip_forward=1: routers only.
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m in self.routers))
            # MTU-sized frames (no GSO/GRO super-packets): the shapers and the queues count real packets.
            for i in range(len(self.net_config.get(m, []))):
                self.cmd(m, f"ethtool -K eth{i} gso off tso off gro off", allow_error=True)
        for m in VISIBLE:
            self.file(m, "/etc/hosts", hosts_file(d, m))

        # the link emulators: transparent bridges, netem (delay, loss) with a tbf child (rate, buffer)
        for box in EMULATORS:
            for name in (box, H(box)):
                for c in emulator_commands(d, box):
                    self.cmd(name, c)

        # every test starts afresh: TCP does not reuse the ssthresh / cwnd of an earlier connection
        for m in SENDERS:
            for name in (m, H(m)):
                self.cmd(name, tcp.sysctl_cmd({'net.ipv4.tcp_no_metrics_save': 1}))
        # part 2: small buffers on client and server ("tuned for an embedded system")
        for m in BUFFER_HOSTS:
            for name in (m, H(m)):
                self.cmd(name, tcp.sysctl_cmd({RMEM: INITIAL_BUFFERS, WMEM: INITIAL_BUFFERS}))
        for name in ('nas', H('nas')):
            self.cmd(name, tcp.sysctl_cmd({CC: 'cubic'}))

        # iperf3 servers of the mirror (the students start their own on the real machines)
        for m in ('server', 'backup', 'speedtest'):
            self.cmd(H(m), f"iperf3 -s -D -p {GRADE_PORT} >/dev/null 2>&1")

    @sre_state(user_allowed=False,
               description=tr("Reference solution: every part and every bonus, forms filled.",
                              fr="Solution de référence : toutes les parties et tous les bonus, "
                                 "formulaires remplis."))
    def final(self):
        """Reference solution on the real machines (the mirror is fed by the evaluation); idempotent."""
        d = self.data
        m = d.buffer_max()
        # part 2: buffers of 4 × BDP on client and server, now and at boot
        for h in BUFFER_HOSTS:
            values = {RMEM: f"4096 131072 {m}", WMEM: f"4096 16384 {m}"}
            self.cmd(h, tcp.sysctl_cmd(values))
            self.file(h, SYSCTL_FILE, "".join(f"{k} = {v}\n" for k, v in values.items()))
        # part 3: BBR on nas, now and at boot
        self.cmd('nas', tcp.sysctl_cmd({CC: 'bbr'}))
        self.file('nas', SYSCTL_FILE, f"{CC} = bbr\n")
        # part 4: cake below the line rates on cpe, upload on eth1, download through ifb0
        cpe, dev = UPLINK
        self.cmd(cpe, f"tc qdisc replace dev {dev} root cake bandwidth {d.sqm_kbit(d.up_mbit)}kbit")
        self.cmd(cpe, "ip link add ifb0 type ifb 2>/dev/null; ip link set ifb0 up")
        self.cmd(cpe, f"tc qdisc del dev {dev} ingress 2>/dev/null; true")
        self.cmd(cpe, f"tc qdisc add dev {dev} handle ffff: ingress")
        self.cmd(cpe, f"tc filter add dev {dev} parent ffff: protocol ip u32 match u32 0 0 "
                      f"action mirred egress redirect dev ifb0")
        self.cmd(cpe, f"tc qdisc replace dev ifb0 root cake bandwidth {d.sqm_kbit(d.down_mbit)}kbit")


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _float(s, default=None):
    try:
        return float(str(s).strip().replace(',', '.'))
    except (TypeError, ValueError):
        return default


def _norm(s) -> str:
    return (s or "").strip().lower()


def _approx(value, expected, rel=0.10, abs_margin=0.0) -> bool:
    return value is not None and abs(value - expected) <= rel * expected + abs_margin


def _within(value, low, high) -> bool:
    return value is not None and low <= value <= high


def _num(x: float, digits: int = 1) -> str:
    """A number for the texts and the cheat answers, *digits* decimals at most, no useless zero."""
    return f"{x:.{digits}f}".rstrip('0').rstrip('.') if x != int(x) else str(int(x))


def _dec(x: float, digits: int = 1) -> Dict[str, str]:
    """:func:`_num` for a text, one value per language: the decimal point in English, the comma in French."""
    text = _num(x, digits)
    return {'en': text, 'fr': text.replace('.', ',')}


def _by_language(text: TranslatedText, **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values*; a dict value gives one value per language (:func:`_dec`)."""
    return TranslatedText({lang: version.format(**{k: v[lang] if isinstance(v, dict) else v
                                                  for k, v in values.items()})
                           for lang, version in text.items()})


def _max_of(value) -> int:
    """The max of a tcp_rmem / tcp_wmem value ('4096 16384 32768'), 0 when unreadable."""
    triple = tcp.parse_tcp_rmem(value or '')
    return triple[2] if triple else 0


def _mbps(result) -> float:
    return (result.get('bps') or 0.0) / 1e6


def shaper_rate(model, dev: str):
    """The rate (bit/s) the tc tree of *dev* shapes to: cake's bandwidth, tbf's rate, or the highest
    ceil of its htb classes; None when it shapes nothing."""
    root = tc.root_qdisc(model, dev)
    if root is None:
        return None
    if root.get('kind') == 'cake':
        bw = root.get('bandwidth')
        return bw if isinstance(bw, (int, float)) else None
    if root.get('kind') == 'tbf':
        return root.get('rate')
    if root.get('kind') == 'htb':
        rates = [c.get('ceil') or c.get('rate') for c in tc.classes_of(model, dev)]
        rates = [r for r in rates if r]
        return max(rates) if rates else None
    return None


def has_aqm(model, dev: str) -> bool:
    return any(q.get('kind') in AQM_KINDS for q in tc.qdiscs_of(model, dev))


def _median_rtt(output: str):
    times = tc.ping_times(output)
    return statistics.median(times) if times else None


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2)]

    def grade(self):
        super().grade()
        d = self.get_data()
        cpe, dev = UPLINK

        def ip(m):
            return str(getattr(d.ips, m).ip)

        # ---------------- diagnostics kept in the archive ---------------------------
        self.test(cpe, "tc -s qdisc show", allow_error=True)

        # ---------------- step 1: read the real machines; step 2: copy onto the mirror ----
        bufs = {h: tcp.transplant_sysctls(self, h, H(h), (RMEM, WMEM)) for h in BUFFER_HOSTS}
        congestion = tcp.transplant_sysctls(self, 'nas', H('nas'), (CC,))
        persistent = {h: tcp.get_sysctl_conf(self, h) for h in BUFFER_HOSTS + ('nas',)}
        uplink = tc.transplant_tc(self, cpe, H(cpe), devices=[dev])
        for item in uplink.render.skipped:
            self.add_warning(tr("tc configuration of cpe not reproduced on the mirror: {item}").format(item=item),
                             step=2)
        for h, t in list(bufs.items()) + [('nas', congestion)]:
            for name in t.skipped:
                self.add_warning(tr("{name} of {h} not reproduced on the mirror: {value!r}")
                                 .format(name=name, h=h, value=t.values.get(name)), step=2)
        # step 2: fresh iperf3 servers on the mirror, ARP caches warmed (a lost ARP frame costs a second)
        for m in ('server', 'backup', 'speedtest'):
            self.test(H(m), f"pkill -x iperf3; sleep 0.3; iperf3 -s -D -p {GRADE_PORT}; sleep 0.3; pgrep -x iperf3",
                      step=2, allow_error=True)
        for src, dst in (('client', 'server'), ('nas', 'backup'), ('laptop', 'speedtest')):
            self.test(H(src), tc.ping_cmd(ip(dst), count=3, interval=0.3), step=2, allow_error=True)

        # ---------------- step 3: office path and home line, in parallel -----------------
        upload = tc.parse_iperf3(self.test(H('client'), tc.iperf3_cmd(ip('server'), GRADE_PORT, seconds=5),
                                           step=3, timeout=20, allow_error=True)[0])
        download = tc.parse_iperf3(self.test(H('client'), tc.iperf3_cmd(ip('server'), GRADE_PORT, seconds=5,
                                                                        reverse=True),
                                             step=3, timeout=20, allow_error=True)[0])
        st = ip('speedtest')
        under_load_ping = f"sleep 3; {tc.ping_cmd(st, count=10, interval=0.3, deadline=6)}"
        home_up, _ = self.test(H('laptop'), tcp.parallel_cmd({
            'U': tc.iperf3_cmd(st, GRADE_PORT, seconds=7), 'P': under_load_ping}, prefix='/tmp/.sre_np_'),
            step=3, timeout=30, allow_error=True)
        sqm_up = tc.parse_iperf3(tc.section_text(home_up, 'U'))
        sqm_up_rtt = _median_rtt(tc.section_text(home_up, 'P'))
        ingress_ifbs = tc.ingress_redirect_devices(uplink.model, dev)
        sqm_down, sqm_down_rtt = {}, None
        if ingress_ifbs:
            home_down, _ = self.test(H('laptop'), tcp.parallel_cmd({
                'D': tc.iperf3_cmd(st, GRADE_PORT, seconds=7, reverse=True), 'Q': under_load_ping},
                prefix='/tmp/.sre_np_'), step=3, timeout=30, allow_error=True)
            sqm_down = tc.parse_iperf3(tc.section_text(home_down, 'D'))
            sqm_down_rtt = _median_rtt(tc.section_text(home_down, 'Q'))

        # ---------------- step 4: the disaster-recovery link, alone -----------------------
        bbr_set = congestion.applied.get(CC) == 'bbr'
        replication = {}
        if bbr_set:
            replication = tc.parse_iperf3(self.test(H('nas'), tc.iperf3_cmd(ip('backup'), GRADE_PORT, seconds=6,
                                                                            omit=2),
                                                    step=4, timeout=20, allow_error=True)[0])

        # ---------------- values of the texts ---------------------------------------------
        R, Ro, R3, U, Dn = d.rate_mbit, d.other_rate_mbit, d.rate3_mbit, d.up_mbit, d.down_mbit
        bdp = d.bdp_bytes()
        bottleneck_segment = 'gw-isp' if d.bottleneck == 'link1' else 'isp-dc'
        other_segment = 'isp-dc' if d.bottleneck == 'link1' else 'gw-isp'
        loaded_rtt = d.dsl_rtt_ms() + d.up_buffer_ms
        v = dict(
            office=d.nets.office, wan1=d.nets.wan1a, wan2=d.nets.wan2a, datacenter=d.nets.datacenter,
            dr=d.nets.dra, home=d.nets.home, dsl=d.nets.dsla, isplan=d.nets.isplan,
            client=ip('client'), gw_o=ip('gw_office'), gw_w=ip('gw_wan1a'), isp_1=ip('isp_wan1b'),
            isp_2=ip('isp_wan2a'), isp_d=ip('isp_dslb'), isp_l=ip('isp_isplan'), dc_2=ip('dc_wan2b'),
            dc_d=ip('dc_datacenter'), dc_r=ip('dc_dra'), server=ip('server'), nas=ip('nas'), backup=ip('backup'),
            laptop=ip('laptop'), cpe_h=ip('cpe_home'), cpe_d=ip('cpe_dsla'), speedtest=st,
            R=R, Ro=Ro, R3=R3, U=U, Dn=Dn, d1=d.d1_ms, d2=d.d2_ms, d3=d.d3_ms, ds=d.dsl_delay_ms,
            p=d.loss3_pct, rtt_isp=d.rtt_isp_ms(), rtt_server=d.rtt_server_ms(), rtt3=d.rtt3_ms(),
            dsl_rtt=d.dsl_rtt_ms(), lup=d.up_buffer_ms, ldn=d.down_buffer_ms, loaded=loaded_rtt,
            bottleneck=d.bottleneck, other=('link2' if d.bottleneck == 'link1' else 'link1'),
            seg=bottleneck_segment, other_seg=other_segment,
            # the numbers with decimals: one value per language (_dec), for the texts formatted by _by_language()
            udp=_dec(round(R * UDP_PAYLOAD / (UDP_PAYLOAD + 8 + 20 + 14), 1)),
            udp_o=_dec(round(Ro * UDP_PAYLOAD / (UDP_PAYLOAD + 8 + 20 + 14), 1)),
            G=_dec(round(goodput(R) / 1e6, 1)), G3=_dec(round(goodput(R3) / 1e6, 1)),
            GU=_dec(round(goodput(U) / 1e6, 1)), GD=_dec(round(goodput(Dn) / 1e6, 1)),
            bdp=bdp, bdp_kb=_dec(round(bdp / 1000, 1)), bdp2=2 * bdp, bufmax=d.buffer_max(),
            initial=INITIAL_BUFFERS, initial_max=INITIAL_MAX,
            initial_rate=_dec(round(INITIAL_MAX * 8 / (d.rtt_server_ms() / 1000) / 1e6, 1)),
            mathis=_dec(d.mathis_mbit(), 2), mss=MSS,
            buf_kb=_dec(round(d.up_buffer_kb(), 1)), sqm_up=d.sqm_kbit(U), sqm_down=d.sqm_kbit(Dn),
            up_min=int(UPLOAD_MIN * 100), bbr_min=int(BBR_MIN * 100), lat=SQM_LATENCY_MS, lat_d=SQM_DOWN_LATENCY_MS,
            sqm_lo=int(SQM_RANGE[0] * 100), sqm_hi=int(SQM_RANGE[1] * 100), gp_min=int(SQM_GOODPUT_MIN * 100),
            gpd_min=int(SQM_DOWN_GOODPUT_MIN * 100), port=GRADE_PORT, file=SYSCTL_FILE, dev=dev,
        )

        # ---------------- the session ----------------------------------------------------
        self.question_dummy(
            title=tr("Network performance: this session"),
            hash="863b92792297f836",
            description=_by_language(tr("""
You are the network administrator of a company. Its office reaches the datacenter through the network of
a provider, the datacenter replicates its storage to a disaster-recovery site, and the employees work from
home behind an access line of the same provider. Users complain: transfers between the office and the
datacenter are slow, the nightly replication never ends, and video calls from home freeze whenever
someone sends a file. Your job: measure, understand, fix.

```
client ── gw ══ link1 ══ isp ══ link2 ══ dc ── server, nas
                          │  └── speedtest     └══ link3 ══ backup
laptop ── cpe ══ dsl ═════┘
```

`══` are links of the provider: you see the routers at both ends (`gw`, `isp`, `dc`, `cpe`), not the
equipment in between (`traceroute` does not show it). Addresses:

| network | prefix | machines |
|---|---|---|
| office | `{office}` | `client` {client}, `gw` {gw_o} |
| link1 | `{wan1}` | `gw` {gw_w}, `isp` {isp_1} |
| link2 | `{wan2}` | `isp` {isp_2}, `dc` {dc_2} |
| datacenter | `{datacenter}` | `dc` {dc_d}, `server` {server}, `nas` {nas} |
| link3 | `{dr}` | `dc` {dc_r}, `backup` {backup} |
| home | `{home}` | `laptop` {laptop}, `cpe` {cpe_h} |
| dsl | `{dsl}` | `cpe` {cpe_d}, `isp` {isp_d} |
| provider | `{isplan}` | `isp` {isp_l}, `speedtest` {speedtest} |

What the provider sells you:

- **link3**, toward the disaster-recovery site: **{R3} Mbit/s**, with "up to **{p} %** of packet loss" in
  its contract (an old line, waiting for repair);
- the **home line**: **{U} Mbit/s** upload, **{Dn} Mbit/s** download.

The rates and the delays of link1 and link2 are not documented: you will measure them.

**Already in place** (do not change): addresses, routes, forwarding on the routers, the names of the
machines in `/etc/hosts` (`ping server` works), GSO/TSO/GRO off (the frames have the size of the MTU),
`net.ipv4.tcp_no_metrics_save = 1` on the hosts (each TCP test starts afresh, without the memory of the
previous connection), `/proc/sys` writable (`sysctl -w` works). `client` also has an interface toward your
workstation: `wireshark` started on `client` shows on your screen.

**How to work.**

- Every part has its own machines: do them in any order; a part done gives all its points, whatever the
  state of the others.
- `iperf3` is installed everywhere; no server runs at the start: start one (`iperf3 -s -D`) wherever you
  need it, routers included.
- **Measure before you configure**: some answers describe the network as it is at the start.
- The links between the machines are software switches: about 40 to 50 Mbit/s at most, depending on the
  load of your workstation. The rates of this network are all lower.

**What the evaluation does.** At each evaluation, the TCP buffer sizes of `client` and `server`, the
congestion control of `nas` and the `tc` configuration of `cpe` are read, as they are at that moment, and
copied onto a hidden copy of the network where every measurement is made (`iperf3`, `ping` under load):
your own tests do not disturb the evaluation, but **your configuration must be in place when it runs**.
An evaluation takes about 25 seconds. The self-evaluation does not grade the answers chosen from a list:
only the instructor's evaluation does.
"""), **v)
            + instructor(_by_language(tr("""
**For the instructor.** The values of this instance:

| link | one-way delay | rate | other |
|---|---|---|---|
| link1 (gw ↔ isp) | {d1} ms | {r1} Mbit/s | |
| link2 (isp ↔ dc) | {d2} ms | {r2} Mbit/s | |
| link3 (dc ↔ backup) | {d3} ms | {R3} Mbit/s | {p} % loss toward backup |
| dsl (cpe ↔ isp) | {ds} ms | {U} up / {Dn} down Mbit/s | buffers {lup} ms up / {ldn} ms down |

The bottleneck of the office path is **{bottleneck}** ({R} Mbit/s); RTT client → server {rtt_server} ms;
BDP {bdp} bytes. Each link is a hidden transparent bridge with, on each port, a `netem` (delay, loss) and a
`tbf` child (rate; its `latency` is the buffer). The whole network is doubled by hidden clones (`client_h`,
`server_h`…, same addresses); each evaluation copies `tcp_rmem` / `tcp_wmem` of client and server,
`tcp_congestion_control` of nas and the `tc` tree of cpe (`eth1`, its ingress and ifb devices) onto the
clones and measures between clones. 42 points (7 + 13 + 10 + 12) and 5 bonus points. The four answers
chosen from a list count only in the instructor's evaluation. The Kathara export is disabled: it would
reveal the emulators and the mirror.

Every question ends with its solution for these values; the state `final` (tab *Apply Configuration*)
applies all of them and fills the forms.
"""), r1=d.link_rate('link1'), r2=d.link_rate('link2'), **v)),
        )

        # =====================================================================
        # Part 1 — characterise the office → datacenter path
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — Characterise the office → datacenter path"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Characterise the office → datacenter path"),
            hash="3d55fd817abd06cc",
            description=tr("""
Sections @@ref:metrics@@ to @@ref:bottleneck@@. Before changing anything, describe the path from `client`
to `server`:

1. The **idle RTT** from `client` to `isp`, then to `server` (`ping -c 20 -i 0.2`, read the minimum).
2. The **capacity** of the path: start `iperf3 -s -D` on `server`, then from `client` send UDP faster than
   the path can carry (`iperf3 -c server -u -b 40M -t 10`) and read the rate **received** (last line,
   *receiver*). Why UDP? Try a TCP test too (`iperf3 -c server`): part 2 explains the difference.
3. **Where** is the bottleneck? The path has four segments: `client`–`gw` (office LAN), `gw`–`isp` (link1),
   `isp`–`dc` (link2), `dc`–`server` (datacenter LAN). Measure segment by segment: run `iperf3` servers on
   the routers and test between successive points.
4. The **capacity of the other WAN link**, the one that is not the bottleneck (a UDP test that does not
   cross the bottleneck).
""")
            + instructor(_by_language(tr("""
**Solution.** Nothing to configure, only measurements.

- `ping -c 20 -i 0.2 isp` from `client`: about **{rtt_isp} ms** (2 × {d1} ms of link1); `ping server`:
  about **{rtt_server} ms** (2 × ({d1} + {d2}) ms).
- `iperf3 -c server -u -b 40M` from `client`: the receiver gets about **{udp} Mbit/s** (UDP data in frames
  of {R} Mbit/s); a TCP test gives much less: the small buffers of client and server (part 2).
- Segments: `iperf3 -s -D` on `isp` and `dc`; `iperf3 -c isp -u -b 40M` from `client` crosses link1 only,
  `iperf3 -c server -u -b 40M` from `isp` crosses link2 only (a router has the default buffers, TCP works
  too from it). The bottleneck is **{bottleneck}**, segment **{seg}** ({R} Mbit/s); the other WAN link,
  {other} (segment {other_seg}), carries about **{udp_o} Mbit/s** of UDP ({Ro} Mbit/s).
"""), **v)),
        )
        q1 = self.question_form(
            section=self.section(1),
            title=tr("Your measurements of the path"),
            hash="7dd22c67944228df",
            description=tr("""
- Idle RTT from `client` to `isp`, in ms: @@{rtt_isp:[0-9]+([.,][0-9]+)?}@@
- Idle RTT from `client` to `server`, in ms: @@{rtt_server:[0-9]+([.,][0-9]+)?}@@
- Capacity of the path client → server measured with UDP, in Mbit/s: @@{capacity:[0-9]+([.,][0-9]+)?}@@
- The segment of the bottleneck: @@{segment:>client-gw|gw-isp|isp-dc|dc-server}@@
- Capacity of the other WAN link (UDP), in Mbit/s: @@{other_capacity:[0-9]+([.,][0-9]+)?}@@
""")
            + instructor(_by_language(tr("""
**Solution.** {rtt_isp} ms, {rtt_server} ms, {udp} Mbit/s, `{seg}`, {udp_o} Mbit/s.

Evaluation: `path_rtt_isp` and `path_rtt_server` (1 point each, within 10 % + 3 ms), `path_capacity`
(2 points, between 85 and 105 % of {R} Mbit/s), `path_bottleneck` (2 points, instructor's evaluation only),
`path_other_capacity` (1 point, between 85 and 105 % of {Ro} Mbit/s).
"""), **v)),
            cheat_answers={"final": {"rtt_isp": str(d.rtt_isp_ms()), "rtt_server": str(d.rtt_server_ms()),
                                     "capacity": v['udp']['en'], "segment": bottleneck_segment,
                                     "other_capacity": v['udp_o']['en']}},
        )
        self.add_grade_element(title=no_tr("path_rtt_isp"), max_grade=1, grade_part=part1,
                               grade=int(_approx(_float(q1.get("rtt_isp")), d.rtt_isp_ms(), 0.10, 3)),
                               description=tr("idle RTT client → isp"))
        self.add_grade_element(title=no_tr("path_rtt_server"), max_grade=1, grade_part=part1,
                               grade=int(_approx(_float(q1.get("rtt_server")), d.rtt_server_ms(), 0.10, 3)),
                               description=tr("idle RTT client → server"))
        self.add_grade_element(title=no_tr("path_capacity"), max_grade=2, grade_part=part1,
                               grade=2 * int(_within(_float(q1.get("capacity")), 0.85 * R, 1.05 * R)),
                               description=tr("capacity of the path measured with UDP"))
        self.add_grade_element(title=no_tr("path_bottleneck"), max_grade=2, grade_part=part1, scope=CHOICE_SCOPE,
                               grade=2 * int(_norm(q1.get("segment")) == bottleneck_segment),
                               description=tr("segment of the bottleneck"))
        self.add_grade_element(title=no_tr("path_other_capacity"), max_grade=1, grade_part=part1,
                               grade=int(_within(_float(q1.get("other_capacity")), 0.85 * Ro, 1.05 * Ro)),
                               description=tr("capacity of the other WAN link"))

        # =====================================================================
        # Part 2 — the bandwidth-delay product and the TCP buffers
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — The bandwidth-delay product and the TCP buffers"))
        self.question_dummy(
            section=self.section(0),
            title=tr("The bandwidth-delay product and the TCP buffers"),
            hash="d1298eceeed432d1",
            description=_by_language(tr("""
Section @@ref:bdp@@. A TCP transfer from `client` to `server` gets only a fraction of the capacity you
measured, and so does a download (`iperf3 -c server -R`). A former administrator tuned both machines "for
an embedded system with little memory": `sysctl net.ipv4.tcp_rmem net.ipv4.tcp_wmem`.

1. During a transfer, look at the connection with `ss -ti dst server` (on `client`) and `ss -ti dst client`
   (on `server`): what limits it?
2. Compute the **bandwidth-delay product** of the path (part 1: capacity and RTT).
3. Give `client` and `server` buffers large enough for both directions to reach at least **{up_min} % of
   the goodput the bottleneck allows** (about {G} Mbit/s), with the transfers left to autotuning (no
   `iperf3 -w`): change the **maximum** of the parameters that matter, on the machines where they matter.
4. **Bonus.** Make these values survive a reboot (a file of `/etc/sysctl.d/`).
"""), **v)
            + instructor(_by_language(tr("""
**Solution.** BDP = {R} Mbit/s × {rtt_server} ms = 10⁶ × {R} × {rtt_server} / 1000 / 8 = **{bdp} bytes**
(about {bdp_kb} KB). The initial maximum ({initial_max} bytes) allows at most {initial_rate} Mbit/s, less in
practice since the window is only a fraction of the buffer: `ss -ti` shows `rwnd_limited` (on the sender)
and a small `rcv_space` / window. The upload uses the send buffer of `client` (`tcp_wmem`) and the receive
buffer of `server` (`tcp_rmem`), the download the reverse: raise all four maxima to at least 2 × BDP =
{bdp2} bytes. On both machines:

```
sysctl -w net.ipv4.tcp_rmem="4096 131072 {bufmax}" net.ipv4.tcp_wmem="4096 16384 {bufmax}"
```

({bufmax} = 4 × BDP rounded up to 64 KiB; the kernel's defaults, `4096 131072 6291456` and
`4096 16384 4194304`, work as well.) Bonus: the same two lines in `{file}` (`name = value`) on both
machines, `sysctl -p {file}`. Then `iperf3 -c server` and `iperf3 -c server -R` reach about {G} Mbit/s.
"""), **v)),
        )
        q2 = self.question_form(
            section=self.section(1),
            title=tr("The bandwidth-delay product"),
            hash="5748e57503c662cb",
            description=tr("""
- Bandwidth-delay product of the path client → server, in KB (1 KB = 1000 bytes):
  @@{bdp:[0-9]+([.,][0-9]+)?}@@
- Which parameters limit an upload from `client` to `server`?

  - A: `tcp_rmem` of `client` and `tcp_wmem` of `server`
  - B: `tcp_wmem` of `client` and `tcp_rmem` of `server`
  - C: `tcp_wmem` of both machines
  - D: none, the congestion window alone

  Answer: @@{upload_limit:>A|B|C|D}@@
""")
            + instructor(_by_language(tr("""
**Solution.** {bdp_kb} KB; **B**: the sender keeps the data until it is acknowledged (its send buffer), the
receiver advertises the free space of its receive buffer. Evaluation: `bdp_answer` (2 points, within
15 %), `bdp_upload_limit` (1 point, instructor's evaluation only).
"""), **v)),
            cheat_answers={"final": {"bdp": v['bdp_kb']['en'], "upload_limit": "B"}},
        )
        self.add_grade_element(title=no_tr("bdp_answer"), max_grade=2, grade_part=part2,
                               grade=2 * int(_approx(_float(q2.get("bdp")), bdp / 1000, 0.15)),
                               description=tr("bandwidth-delay product of the office path"))
        self.add_grade_element(title=no_tr("bdp_upload_limit"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
                               grade=int(_norm(q2.get("upload_limit")) == "b"),
                               description=tr("the buffers that limit an upload"))
        self.question_text(
            section=self.section(1),
            title=tr("The throughput with the initial buffers"),
            hash="d211ee6d3e897d2c",
            description=tr("Before changing the buffers: the TCP throughput from `client` to `server`, the window "
                           "it implies (throughput × RTT), and what `ss -ti` shows during the transfer."),
        )
        maxima = {h: {k: _max_of(t.values.get(k)) for k in (RMEM, WMEM)} for h, t in bufs.items()}
        need = 2 * bdp
        upload_set = maxima['client'][WMEM] >= need and maxima['server'][RMEM] >= need
        download_set = maxima['server'][WMEM] >= need and maxima['client'][RMEM] >= need
        self.add_grade_element(
            title=no_tr("buffers_upload"), max_grade=2, grade_part=part2,
            grade=int(maxima['client'][WMEM] >= need) + int(maxima['server'][RMEM] >= need),
            description=tr("upload: tcp_wmem max of client and tcp_rmem max of server ≥ 2 × BDP ({need} bytes)")
            .format(need=need))
        self.add_grade_element(
            title=no_tr("buffers_download"), max_grade=2, grade_part=part2,
            grade=int(maxima['server'][WMEM] >= need) + int(maxima['client'][RMEM] >= need),
            description=tr("download: tcp_wmem max of server and tcp_rmem max of client ≥ 2 × BDP"))
        raised_up = maxima['client'][WMEM] > INITIAL_MAX and maxima['server'][RMEM] > INITIAL_MAX
        raised_down = maxima['server'][WMEM] > INITIAL_MAX and maxima['client'][RMEM] > INITIAL_MAX
        self.add_grade_element(
            title=no_tr("goodput_upload"), max_grade=3, grade_part=part2,
            grade=3 * int(raised_up and (upload.get('bps') or 0) >= UPLOAD_MIN * goodput(R)),
            description=_by_language(
                tr("measured upload client → server ≥ {up_min} % of {G} Mbit/s (measured: {m} Mbit/s)"),
                up_min=v['up_min'], G=v['G'], m=_dec(round(_mbps(upload), 2))))
        self.add_grade_element(
            title=no_tr("goodput_download"), max_grade=3, grade_part=part2,
            grade=3 * int(raised_down and (download.get('bps') or 0) >= UPLOAD_MIN * goodput(R)),
            description=_by_language(
                tr("measured download server → client ≥ {up_min} % of {G} Mbit/s (measured: {m} Mbit/s)"),
                up_min=v['up_min'], G=v['G'], m=_dec(round(_mbps(download), 2))))

        def persistent_ok(h):
            conf = persistent[h]
            return _max_of(conf.get(RMEM)) >= need and _max_of(conf.get(WMEM)) >= need

        self.add_grade_element(
            title=no_tr("buffers_persistent"), max_grade=2, grade_part=part2, bonus=True,
            grade=int(persistent_ok('client')) + int(persistent_ok('server')),
            description=tr("bonus: the buffers of client and server in /etc/sysctl.d (1 point per machine)"))

        # =====================================================================
        # Part 3 — losses and congestion control
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Losses and congestion control"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Losses and congestion control"),
            hash="17610f42e6e11095",
            description=_by_language(tr("""
Section @@ref:congestion@@. Every night `nas` copies its data to `backup`, at the disaster-recovery site,
through link3: **{R3} Mbit/s**, but it loses up to **{p} %** of the packets toward `backup`. The copy
crawls; the buffers of both machines are Linux's defaults, large enough for this path.

1. Measure the RTT from `nas` to `backup` and the TCP throughput (`iperf3 -s -D` on `backup`,
   `iperf3 -c backup -t 20` on `nas`). Watch `ss -ti dst backup` during the transfer: `cwnd`, `retrans`.
2. Compute the **Mathis bound** of a loss-based TCP on this path (MSS, RTT, the loss rate of the contract).
3. Try another algorithm for one test: `iperf3 -c backup -t 20 -C bbr`.
4. The replication software does not choose its algorithm: make **BBR** the default congestion control of
   `nas`, so that the copy reaches at least **{bbr_min} % of the goodput** of link3 (about {G3} Mbit/s).
5. **Bonus.** Make it survive a reboot.
"""), **v)
            + instructor(_by_language(tr("""
**Solution.** RTT ≈ {rtt3} ms (2 × {d3} ms); with CUBIC about the Mathis bound or less, with retransmissions
and a `cwnd` that collapses at each loss. Mathis: {mss} × 8 / {rtt3_s} s × 1.22 / √{p_frac} ≈
**{mathis} Mbit/s**. With BBR (`-C bbr`) the transfer reaches almost {G3} Mbit/s: its rate follows the
measured delivery rate, not the losses. On `nas`:

```
sysctl -w net.ipv4.tcp_congestion_control=bbr
echo "net.ipv4.tcp_congestion_control = bbr" > {file}      # bonus
```

Only the sender (`nas`) changes; `backup` receives. `sysctl net.ipv4.tcp_available_congestion_control`
lists `bbr` once the module is loaded (by the first use).
"""), rtt3_s=_dec(d.rtt3_ms() / 1000, 3), p_frac=_dec(d.loss3_pct / 100, 3), **v)),
        )
        q3 = self.question_form(
            section=self.section(1),
            title=tr("Losses and throughput"),
            hash="651d97d57d144aaf",
            description=tr("""
- Mathis bound of the throughput nas → backup with a loss rate of {p} %, in Mbit/s:
  @@{{mathis:[0-9]+([.,][0-9]+)?}}@@
- Why does BBR do better than CUBIC on this path?

  - A: it retransmits the lost segments faster
  - B: a random loss does not change its estimate of the bottleneck rate, at which it keeps sending
  - C: it sends larger segments
  - D: it ignores the receive window

  Answer: @@{{why_bbr:>A|B|C|D}}@@
""").format(p=d.loss3_pct)
            + instructor(_by_language(tr("""
**Solution.** About {mathis} Mbit/s; **B**. Evaluation: `mathis_answer` (3 points, within 25 %),
`why_bbr` (1 point, instructor's evaluation only).
"""), **v)),
            cheat_answers={"final": {"mathis": v['mathis']['en'], "why_bbr": "B"}},
        )
        self.add_grade_element(title=no_tr("mathis_answer"), max_grade=3, grade_part=part3,
                               grade=3 * int(_approx(_float(q3.get("mathis")), d.mathis_mbit(), 0.25)),
                               description=tr("Mathis bound of the replication link"))
        self.add_grade_element(title=no_tr("why_bbr"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
                               grade=int(_norm(q3.get("why_bbr")) == "b"),
                               description=tr("why BBR keeps its rate on a lossy path"))
        self.question_text(
            section=self.section(1),
            title=tr("CUBIC and BBR on the lossy link"),
            hash="9f0e0aa4116b4602",
            description=tr("The throughputs measured from `nas` to `backup` with CUBIC and with BBR, and what "
                           "`ss -ti` shows of each (cwnd, retransmissions, pacing rate)."),
        )
        self.add_grade_element(title=no_tr("bbr_default"), max_grade=2, grade_part=part3,
                               grade=2 * int(_norm(congestion.values.get(CC)) == 'bbr'),
                               description=tr("nas: net.ipv4.tcp_congestion_control = bbr"))
        self.add_grade_element(
            title=no_tr("bbr_goodput"), max_grade=4, grade_part=part3,
            grade=4 * int(bbr_set and (replication.get('bps') or 0) >= BBR_MIN * goodput(R3)),
            description=_by_language(
                tr("measured replication nas → backup ≥ {bbr_min} % of {G3} Mbit/s (measured: {m} Mbit/s)"),
                bbr_min=v['bbr_min'], G3=v['G3'], m=_dec(round(_mbps(replication), 2))))
        self.add_grade_element(title=no_tr("bbr_persistent"), max_grade=1, grade_part=part3, bonus=True,
                               grade=int(_norm(persistent['nas'].get(CC)) == 'bbr'),
                               description=tr("bonus: BBR in /etc/sysctl.d on nas"))

        # =====================================================================
        # Part 4 — bufferbloat and smart queue management
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — Bufferbloat and smart queue management"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bufferbloat and smart queue management"),
            hash="e7ade4e149f019e9",
            description=_by_language(tr("""
Section @@ref:bufferbloat@@. From home, `laptop` reaches the Internet through `cpe`, the home router, and
the access line `dsl` ({U} Mbit/s up, {Dn} Mbit/s down). The modem of the provider, at the other end of
`cpe`'s `{dev}`, is out of reach. The speed test server of the provider is `speedtest`.

1. Measure the **idle RTT** from `laptop` to `speedtest`.
2. Start `iperf3 -s -D` on `speedtest` and a long upload from `laptop` (`iperf3 -c speedtest -t 40`). The
   buffer takes a few seconds to fill: after about ten seconds of upload, in a second terminal of `laptop`,
   measure the **RTT under load** (`ping -c 20 -i 0.5 speedtest`, read the average). Deduce the size of
   the buffer that fills during the upload (queueing delay × rate).
3. On `cpe`, set up **smart queue management** for the upload: a shaper on `{dev}` slightly below the
   upload rate, with an AQM (`cake`, or `htb` + `fq_codel`). The RTT under upload load must stay at most
   **{lat} ms** above the idle RTT, and the upload must keep at least **{gp_min} %** of the goodput of the line
   (about {GU} Mbit/s).
4. **Bonus.** The same for the download (`iperf3 -c speedtest -R`): the traffic coming in on `{dev}`
   redirected to an `ifb` device, shaped below {Dn} Mbit/s with an AQM; the RTT under download load at most
   {lat_d} ms above the idle RTT, at least {gpd_min} % of the goodput (about {GD} Mbit/s).
"""), **v)
            + instructor(_by_language(tr("""
**Solution.** Idle RTT ≈ **{dsl_rtt} ms** (2 × {ds} ms). Under upload load the modem's buffer fills: RTT ≈
**{loaded} ms** (+ {lup} ms of queue), a buffer of {U} Mbit/s × {lup} ms = **{buf_kb} KB**. On `cpe`:

```
tc qdisc replace dev {dev} root cake bandwidth {sqm_up}kbit
```

The queue now forms in `cpe`, where cake keeps it short and serves the ping apart from the upload: RTT under
load close to {dsl_rtt} ms, upload about 0.9 × {GU} Mbit/s. Bonus (download):

```
ip link add ifb0 type ifb; ip link set ifb0 up
tc qdisc add dev {dev} handle ffff: ingress
tc filter add dev {dev} parent ffff: protocol ip u32 match u32 0 0 action mirred egress redirect dev ifb0
tc qdisc replace dev ifb0 root cake bandwidth {sqm_down}kbit
```
"""), **v)),
        )
        q4 = self.question_form(
            section=self.section(1),
            title=tr("Latency under load"),
            hash="751e1f6468385371",
            description=tr("""
Measured **before** any configuration of `cpe` (remove yours to measure again: `tc qdisc del dev {dev} root`):

- Idle RTT from `laptop` to `speedtest`, in ms: @@{{idle_rtt:[0-9]+([.,][0-9]+)?}}@@
- RTT from `laptop` to `speedtest` during an upload, in ms: @@{{loaded_rtt:[0-9]+([.,][0-9]+)?}}@@
- Size of the buffer that fills during the upload, in KB: @@{{buffer:[0-9]+([.,][0-9]+)?}}@@
- Where must the upload be shaped, and at which rate?

  - A: nowhere on `cpe`: only the modem's buffer could be changed
  - B: on `cpe`'s `{dev}`, slightly below the upload rate, so that the queue forms in `cpe` under an AQM
  - C: on `cpe`'s `{dev}`, slightly above the upload rate, so that the line stays full
  - D: on `laptop`, with larger TCP buffers

  Answer: @@{{sqm_where:>A|B|C|D}}@@
""").format(dev=dev)
            + instructor(_by_language(tr("""
**Solution.** {dsl_rtt} ms, about {loaded} ms (the median sits a little lower: TCP lets the buffer empty
by a third after each loss), {buf_kb} KB, **B**. Evaluation: `sqm_idle_rtt` (1 point, within 10 % + 3 ms),
`sqm_loaded_rtt` (2 points, between {loaded_lo} and {loaded_hi} ms), `sqm_buffer` (1 point, within 35 %),
`sqm_where` (1 point, instructor's evaluation only).
"""), loaded_lo=_dec(d.dsl_rtt_ms() + 0.5 * d.up_buffer_ms), loaded_hi=_dec(d.dsl_rtt_ms() + 1.2 * d.up_buffer_ms),
            **v)),
            cheat_answers={"final": {"idle_rtt": str(d.dsl_rtt_ms()), "loaded_rtt": str(loaded_rtt),
                                     "buffer": v['buf_kb']['en'], "sqm_where": "B"}},
        )
        self.add_grade_element(title=no_tr("sqm_idle_rtt"), max_grade=1, grade_part=part4,
                               grade=int(_approx(_float(q4.get("idle_rtt")), d.dsl_rtt_ms(), 0.10, 3)),
                               description=tr("idle RTT laptop → speedtest"))
        self.add_grade_element(
            title=no_tr("sqm_loaded_rtt"), max_grade=2, grade_part=part4,
            grade=2 * int(_within(_float(q4.get("loaded_rtt")), d.dsl_rtt_ms() + 0.5 * d.up_buffer_ms,
                                  d.dsl_rtt_ms() + 1.2 * d.up_buffer_ms)),
            description=tr("RTT under upload load (bufferbloat)"))
        self.add_grade_element(title=no_tr("sqm_buffer"), max_grade=1, grade_part=part4,
                               grade=int(_approx(_float(q4.get("buffer")), d.up_buffer_kb(), 0.35)),
                               description=tr("size of the upload buffer of the modem"))
        self.add_grade_element(title=no_tr("sqm_where"), max_grade=1, grade_part=part4, scope=CHOICE_SCOPE,
                               grade=int(_norm(q4.get("sqm_where")) == "b"),
                               description=tr("where and how to shape the upload"))
        rate = shaper_rate(uplink.model, dev)
        shaped = rate is not None
        self.add_grade_element(
            title=no_tr("sqm_rate"), max_grade=1, grade_part=part4,
            grade=int(shaped and SQM_RANGE[0] * U * 1e6 <= rate <= SQM_RANGE[1] * U * 1e6),
            description=tr("cpe {dev}: a shaper between {sqm_lo} and {sqm_hi} % of {U} Mbit/s").format(**v))
        self.add_grade_element(title=no_tr("sqm_aqm"), max_grade=1, grade_part=part4,
                               grade=int(has_aqm(uplink.model, dev)),
                               description=tr("cpe {dev}: an AQM queue (cake, fq_codel, codel, fq_pie)").format(**v))
        up_ok = shaped and (sqm_up.get('bps') or 0) >= SQM_GOODPUT_MIN * goodput(U)
        loaded_ok = (shaped and (sqm_up.get('bps') or 0) >= SQM_LOAD_MIN * goodput(U) and sqm_up_rtt is not None
                     and sqm_up_rtt <= d.dsl_rtt_ms() + SQM_LATENCY_MS)
        self.add_grade_element(
            title=no_tr("sqm_latency"), max_grade=3, grade_part=part4, grade=3 * int(loaded_ok),
            description=_by_language(tr("measured RTT under upload load ≤ {base} + {lat} ms (measured: {m} ms)"),
                                     base=d.dsl_rtt_ms(), lat=SQM_LATENCY_MS,
                                     m=_dec(round(sqm_up_rtt, 1)) if sqm_up_rtt is not None else '-'))
        self.add_grade_element(
            title=no_tr("sqm_goodput"), max_grade=2, grade_part=part4, grade=2 * int(up_ok),
            description=_by_language(tr("measured upload ≥ {gp_min} % of {GU} Mbit/s (measured: {m} Mbit/s)"),
                                     gp_min=v['gp_min'], GU=v['GU'], m=_dec(round(_mbps(sqm_up), 2))))
        down_rate = shaper_rate(uplink.model, ingress_ifbs[0]) if ingress_ifbs else None
        down_ok = (down_rate is not None and SQM_RANGE[0] * Dn * 1e6 <= down_rate <= SQM_RANGE[1] * Dn * 1e6
                   and has_aqm(uplink.model, ingress_ifbs[0])
                   and (sqm_down.get('bps') or 0) >= SQM_DOWN_GOODPUT_MIN * goodput(Dn)
                   and sqm_down_rtt is not None and sqm_down_rtt <= d.dsl_rtt_ms() + SQM_DOWN_LATENCY_MS)
        self.add_grade_element(
            title=no_tr("sqm_download"), max_grade=2, grade_part=part4, bonus=True, grade=2 * int(down_ok),
            description=_by_language(
                tr("bonus: download through an ifb, shaped with an AQM: RTT under load ≤ {base} + {lat} ms "
                   "and ≥ {gpd_min} % of {GD} Mbit/s (measured: {m} ms, {r} Mbit/s)"),
                base=d.dsl_rtt_ms(), lat=SQM_DOWN_LATENCY_MS, gpd_min=v['gpd_min'], GD=v['GD'],
                m=_dec(round(sqm_down_rtt, 1)) if sqm_down_rtt is not None else '-',
                r=_dec(round(_mbps(sqm_down), 2))))


_TRANSLATIONS = {'fr': {
    "Network performance: bottleneck, BDP, congestion control, bufferbloat": "Performances réseau : goulot d'étranglement, BDP, contrôle de congestion, bufferbloat",
    "\n**Contents**\n": """
**Sommaire**
""",
    "What performance means": "Les grandeurs de la performance",
    """
The performance of a network path is described by a few quantities, each with its own unit and its own
tool:

- **Capacity** (or *bandwidth*): the rate at which the slowest link of the path can send bits, in bit/s
  (`Mbit/s` = 10⁶ bit/s). It is a property of the links, not of the traffic.
- **Throughput**: the rate a transfer actually achieves. **Goodput**: the rate of useful data delivered
  to the application, headers and retransmissions left out; it is what `iperf3` reports at the receiver.
- **Latency**: the time a packet takes to cross the path, usually measured as the **round-trip time**
  (RTT, `ping`). It adds four components:
  - *propagation*: distance / speed of light in the medium (about 5 µs per km in fibre);
  - *serialisation* (transmission): frame size / link rate, e.g. 1514 bytes at 10 Mbit/s = 1.2 ms;
  - *queueing*: the time spent waiting in the buffers of the routers, from zero on an idle path to
    seconds on a congested one;
  - *processing*: a few microseconds per router.
- **Jitter**: the variation of the latency (the `mdev` of `ping`, the `Jitter` of `iperf3 -u`).
- **Loss rate**: the fraction of packets that never arrive (full buffers, errors on a radio link).

Mind the units: bytes (`B`) or bits (`b`), and the prefixes: `iperf3` and `tc` count `K`/`M` in powers of
ten for rates, while memory sizes (buffers) are often written in powers of two (`KiB` = 1024 bytes).
""": """
La performance d'un chemin réseau se décrit par quelques grandeurs, chacune avec son unité et son
outil :

- **Capacité** (ou *bande passante*) : le débit auquel le lien le plus lent du chemin peut émettre des
  bits, en bit/s (`Mbit/s` = 10⁶ bit/s). C'est une propriété des liens, pas du trafic.
- **Débit** (*throughput*) : la vitesse qu'atteint réellement un transfert. **Débit utile** (*goodput*) : le
  débit des données utiles livrées à l'application, en-têtes et retransmissions exclus ; c'est ce
  qu'`iperf3` affiche côté récepteur.
- **Latence** : le temps que met un paquet à traverser le chemin, mesuré le plus souvent comme **temps
  aller-retour** (RTT, `ping`). Elle additionne quatre composantes :
  - *propagation* : distance / vitesse de la lumière dans le support (environ 5 µs par km dans la fibre) ;
  - *sérialisation* (émission) : taille de la trame / débit du lien, par exemple 1514 octets à 10 Mbit/s
    = 1,2 ms ;
  - *attente en file* : le temps passé à attendre dans les tampons des routeurs, de zéro sur un chemin
    à vide à plusieurs secondes sur un chemin congestionné ;
  - *traitement* : quelques microsecondes par routeur.
- **Gigue** : la variation de la latence (le `mdev` de `ping`, le `Jitter` d'`iperf3 -u`).
- **Taux de pertes** : la proportion de paquets qui n'arrivent jamais (tampons pleins, erreurs sur un lien
  radio).

Attention aux unités, octets (`B`) ou bits (`b`), et aux préfixes : `iperf3` et `tc` comptent `K`/`M` en
puissances de dix pour les débits, alors que les tailles mémoire (tampons) s'écrivent souvent en
puissances de deux (`KiB` = 1024 octets).
""",
    "Protocol overhead and the maximum goodput": "Le surcoût des protocoles et le débit utile maximal",
    """
Every segment carries headers. With an MTU of 1500 bytes and the TCP timestamps option (on by default in
Linux), a full TCP segment carries **1448 bytes** of data (the **MSS** of the connection):

| layer | bytes |
|---|---|
| TCP data (MSS) | 1448 |
| TCP header + timestamps option | 20 + 12 |
| IPv4 header | 20 |
| Ethernet header | 14 |
| **frame as Linux counts it** (`tc`, `ip -s link`) | **1514** |
| FCS + preamble + inter-frame gap, on the wire | 4 + 8 + 12 |
| **frame on the wire** | **1538** |

So on a 1 Gbit/s Ethernet link the best TCP goodput is 1448 / 1538 × 1000 ≈ **941 Mbit/s**; behind a Linux
shaper set to `R` the goodput is at most 1448 / 1514 × `R` ≈ **0.956 × R**. A UDP datagram adds only 8
bytes of header to its data (instead of 32 for TCP with timestamps). The ACKs of the other direction use a
little capacity too.
""": """
Chaque segment porte des en-têtes. Avec un MTU de 1500 octets et l'option TCP d'horodatage (*timestamps*,
active par défaut sous Linux), un segment TCP plein porte **1448 octets** de données (le **MSS** de la
connexion) :

| couche | octets |
|---|---|
| données TCP (MSS) | 1448 |
| en-tête TCP + option d'horodatage | 20 + 12 |
| en-tête IPv4 | 20 |
| en-tête Ethernet | 14 |
| **trame telle que Linux la compte** (`tc`, `ip -s link`) | **1514** |
| FCS + préambule + espace inter-trames, sur le câble | 4 + 8 + 12 |
| **trame sur le câble** | **1538** |

Ainsi, sur un lien Ethernet à 1 Gbit/s, le meilleur débit utile TCP est de 1448 / 1538 × 1000 ≈
**941 Mbit/s** ; derrière un régulateur de débit Linux (*shaper*) réglé à `R`, le débit utile vaut au plus
1448 / 1514 × `R` ≈ **0,956 × R**. Un datagramme UDP n'ajoute que 8 octets d'en-tête à ses données (au
lieu de 32 pour TCP avec horodatage). Les ACK du sens inverse consomment aussi un peu de capacité.
""",
    "Measuring: tools and method": "Mesurer : outils et méthode",
    """
### @@sec:ping@@ ping

`ping -c 20 -i 0.2 DEST` sends 20 echo requests, 0.2 s apart, and prints the RTT of each reply and a summary
`rtt min/avg/max/mdev`. The **minimum** is the RTT of the path without queueing (propagation +
serialisation); the average and the maximum show the queues; `mdev` is the jitter. The first echo may be
slower: it waits for the ARP resolution of every hop.

### @@sec:iperf3@@ iperf3

A server (`iperf3 -s`, add `-D` to run it in the background, `-p PORT` for another port: a server serves one
test at a time) and a client:

| command | measures |
|---|---|
| `iperf3 -c SERVER -t 10` | TCP from the client to the server for 10 s |
| `iperf3 -c SERVER -R` | the reverse direction: the server sends |
| `iperf3 -c SERVER -O 2` | omit the first 2 s (the slow start) from the result |
| `iperf3 -c SERVER -P 4` | four parallel TCP connections |
| `iperf3 -c SERVER -C bbr` | this test with another congestion control algorithm |
| `iperf3 -c SERVER -u -b 30M` | UDP at 30 Mbit/s: the receiver reports the rate received, the loss and the jitter |
| `iperf3 -c SERVER -J` | the result in JSON |

The last two lines of a TCP test are the **sender** and the **receiver** figures: the receiver's is the
goodput. The client also prints, each second, the retransmissions (`Retr`) and its congestion window
(`Cwnd`). A UDP test sends at the rate asked whatever happens: sent above the capacity, the excess is lost
in the queue of the bottleneck, and the rate received **is** the capacity of the path.

### @@sec:ss@@ ss and tc

`ss -ti dst ADDRESS` shows the TCP state of a connection while it runs (in a second terminal:
`watch -n 0.5 ss -ti dst ADDRESS`): the algorithm (`cubic`, `bbr`), `rtt:<average>/<variation>`, `mss`,
`cwnd` (congestion window, in segments), `ssthresh`, `send` (cwnd / RTT), `pacing_rate`, `delivery_rate`,
`retrans`, and the time the connection spent limited by the receiver's window (`rwnd_limited`) or by its own
send buffer (`sndbuf_limited`). `tc -s qdisc show dev eth1` shows the queues of an interface with their
counters: packets sent, `dropped`, `overlimits` and the `backlog` waiting.

### @@sec:method@@ Method

1. Measure the **idle RTT** first (minimum of 20 pings), then the **capacity** (UDP above the capacity, or
   TCP with large enough buffers), then the **latency under load** (`ping` while a transfer runs).
2. Change **one thing at a time**; repeat each test (three runs, keep the median); run long enough tests
   (10 s or more) and omit the start (`-O`).
3. Measure **segment by segment**: an `iperf3` server can run on any machine, a router included; a test
   between two points tells the capacity of the links between them.
4. Do not measure through what you measure: a test that saturates a link changes the RTT you read on it.
""": """
### @@sec:ping@@ ping

`ping -c 20 -i 0.2 DEST` envoie 20 requêtes *echo*, espacées de 0,2 s, et affiche le RTT de chaque réponse
puis un résumé `rtt min/avg/max/mdev`. Le **minimum** est le RTT du chemin sans attente en file
(propagation + sérialisation) ; la moyenne et le maximum révèlent les files d'attente ; `mdev` est la
gigue. Le premier écho peut être plus lent : il attend la résolution ARP de chaque saut.

### @@sec:iperf3@@ iperf3

Un serveur (`iperf3 -s`, ajoutez `-D` pour le lancer en arrière-plan, `-p PORT` pour un autre port : un
serveur ne sert qu'un test à la fois) et un client :

| commande | mesure |
|---|---|
| `iperf3 -c SERVEUR -t 10` | TCP du client vers le serveur pendant 10 s |
| `iperf3 -c SERVEUR -R` | le sens inverse : le serveur émet |
| `iperf3 -c SERVEUR -O 2` | écarte du résultat les 2 premières secondes (le slow start) |
| `iperf3 -c SERVEUR -P 4` | quatre connexions TCP en parallèle |
| `iperf3 -c SERVEUR -C bbr` | ce test avec un autre algorithme de contrôle de congestion |
| `iperf3 -c SERVEUR -u -b 30M` | UDP à 30 Mbit/s : le récepteur indique le débit reçu, les pertes et la gigue |
| `iperf3 -c SERVEUR -J` | le résultat en JSON |

Les deux dernières lignes d'un test TCP donnent les chiffres de l'émetteur (**sender**) et du récepteur
(**receiver**) : celui du récepteur est le débit utile. Le client affiche aussi, chaque seconde, les
retransmissions (`Retr`) et sa fenêtre de congestion (`Cwnd`). Un test UDP émet au débit demandé quoi
qu'il arrive : au-delà de la capacité, l'excédent se perd dans la file d'attente du goulot, et le débit
reçu **est** la capacité du chemin.

### @@sec:ss@@ ss et tc

`ss -ti dst ADRESSE` montre l'état TCP d'une connexion pendant qu'elle est active (dans un second
terminal : `watch -n 0.5 ss -ti dst ADRESSE`) : l'algorithme (`cubic`, `bbr`), `rtt:<moyenne>/<variation>`,
`mss`, `cwnd` (fenêtre de congestion, en segments), `ssthresh`, `send` (cwnd / RTT), `pacing_rate`,
`delivery_rate`, `retrans`, et le temps pendant lequel la connexion a été limitée par la fenêtre du
récepteur (`rwnd_limited`) ou par son propre tampon d'émission (`sndbuf_limited`).
`tc -s qdisc show dev eth1` montre les files d'attente d'une interface avec leurs compteurs : paquets
envoyés, `dropped`, `overlimits` et le `backlog` en attente.

### @@sec:method@@ Méthode

1. Mesurez d'abord le **RTT à vide** (minimum de 20 pings), puis la **capacité** (UDP au-dessus de la
   capacité, ou TCP avec des tampons assez grands), puis la **latence sous charge** (`ping` pendant
   qu'un transfert est en cours).
2. Changez **une seule chose à la fois** ; répétez chaque test (trois essais, gardez la médiane) ; faites
   des tests assez longs (10 s ou plus) et écartez le début (`-O`).
3. Mesurez **tronçon par tronçon** : un serveur `iperf3` peut tourner sur n'importe quelle machine, routeur
   compris ; un test entre deux points donne la capacité des liens qui les séparent.
4. Ne mesurez pas à travers ce que vous mesurez : un test qui sature un lien modifie le RTT que vous y
   lisez.
""",
    "The bottleneck": "Le goulot d'étranglement",
    """
A single transfer cannot go faster than the **slowest link** of its path, the **bottleneck**. Packets arrive
at the bottleneck faster than it sends them: they wait in the buffer of the device in front of it, which
is where the queues, the queueing delay and the losses of a congested path appear. The links after the
bottleneck see the packets spaced by the serialisation time of the bottleneck.

To find the bottleneck, measure the capacity between successive points of the path (the client and the
first router, the first and the second router…): the capacity drops at the segment that contains the
bottleneck. Routers also show the latency of each segment (`ping` each of them, or `mtr`); a device that
works at layer 2 (a switch, a bridge, a modem) is invisible to `traceroute` but its delay and its rate count
all the same.
""": """
Un transfert ne peut pas aller plus vite que le **lien le plus lent** de son chemin, le **goulot
d'étranglement**. Les paquets arrivent au goulot plus vite qu'il ne les émet : ils attendent dans le
tampon de l'équipement placé devant lui, et c'est là qu'apparaissent les files d'attente, le délai
d'attente et les pertes d'un chemin congestionné. Les liens situés après le goulot voient passer les
paquets espacés du temps de sérialisation du goulot.

Pour trouver le goulot, mesurez la capacité entre des points successifs du chemin (le client et le
premier routeur, le premier et le deuxième routeur…) : la capacité chute sur le tronçon qui contient le
goulot. Les routeurs donnent aussi la latence de chaque tronçon (un `ping` vers chacun d'eux, ou `mtr`) ;
un équipement qui travaille en couche 2 (un commutateur, un pont, un modem) est invisible pour
`traceroute`, mais son délai et son débit comptent tout de même.
""",
    "The bandwidth-delay product and the TCP buffers": "Le produit débit × délai et les tampons TCP",
    """
### @@sec:window@@ Windows

TCP sends a **window** of data, then waits for the acknowledgments, which come back one RTT later. Whatever
the capacity of the path:

**throughput ≤ window / RTT**

To keep the bottleneck busy, the window must hold at least the **bandwidth-delay product** (BDP), the data
"in flight" on the path: **BDP = capacity × RTT**. At 10 Mbit/s with an RTT of 60 ms: 10⁷ × 0.06 / 8 =
75 000 bytes = 75 KB. With a 32 KB window on that path, the throughput is at most 32 000 × 8 / 0.06 ≈
4.3 Mbit/s, even on a 10 Gbit/s link.

The window actually used is the smallest of:

- the **receive window** (`rwnd`), advertised by the receiver in every segment: the free space of its
  receive buffer;
- the **congestion window** (`cwnd`), computed by the sender's congestion control (section
  @@ref:congestion@@);
- what the sender's **send buffer** can hold: the data sent and not yet acknowledged stays there, in case it
  must be retransmitted.

The window field of the TCP header has 16 bits (64 KiB at most): the **window scaling** option (RFC 7323),
negotiated in the SYN segments, multiplies it by 2^wscale (`ss -ti` shows `wscale:<send>,<receive>`).

### @@sec:autotuning@@ Socket buffers in Linux

Linux sizes the buffers of each connection by itself (**autotuning**), between bounds given by two kernel
parameters, three numbers each, in bytes: `min default max`.

- `net.ipv4.tcp_rmem`: the receive buffers (`net.ipv4.tcp_moderate_rcvbuf = 1` lets them grow up to `max`);
- `net.ipv4.tcp_wmem`: the send buffers.

The kernel's defaults are `4096 131072 6291456` and `4096 16384 4194304`: enough for paths of a few hundred
Mbit/s and some tens of milliseconds. The buffers count the memory the packets occupy, headers and kernel
structures included, not only the data: the receive window advertised is only a fraction (about half to
three quarters) of the receive buffer, and the send buffer holds less data than its size. Rule of thumb:
the **maximum must be at least twice the BDP**, on the receiver (`tcp_rmem`) and on the sender (`tcp_wmem`).
The two directions of a path use different buffers: an upload uses the send buffer of the client and the
receive buffer of the server, a download the reverse.

```
sysctl net.ipv4.tcp_rmem                              # read
sysctl -w net.ipv4.tcp_rmem="4096 131072 1048576"     # write (for the new connections)
```

`sysctl -w` changes the running kernel only; to keep a value across a reboot, write it in a file of
`/etc/sysctl.d/` (`name = value`, one per line), applied at boot or with `sysctl -p FILE` /
`sysctl --system`. In a container these parameters belong to its own network namespace.

An application can also fix the size of its buffers (`setsockopt` `SO_RCVBUF` / `SO_SNDBUF`, what
`iperf3 -w` does): autotuning is then off for that socket, and the size is capped by `net.core.rmem_max` /
`net.core.wmem_max` (212992 bytes by default; the kernel then doubles the value asked for its own
bookkeeping). Most applications leave the buffers to autotuning: the bounds of `tcp_rmem` / `tcp_wmem` are
what matters.
""": """
### @@sec:window@@ Fenêtres

TCP envoie une **fenêtre** de données, puis attend les acquittements, qui reviennent un RTT plus tard.
Quelle que soit la capacité du chemin :

**débit ≤ fenêtre / RTT**

Pour que le goulot reste occupé, la fenêtre doit contenir au moins le **produit débit × délai** (BDP,
*bandwidth-delay product*), les données « en vol » sur le chemin : **BDP = capacité × RTT**. À 10 Mbit/s
avec un RTT de 60 ms : 10⁷ × 0,06 / 8 = 75 000 octets = 75 ko. Avec une fenêtre de 32 ko sur ce chemin,
le débit vaut au plus 32 000 × 8 / 0,06 ≈ 4,3 Mbit/s, même sur un lien à 10 Gbit/s.

La fenêtre réellement utilisée est la plus petite de ces trois valeurs :

- la **fenêtre de réception** (`rwnd`), annoncée par le récepteur dans chaque segment : l'espace libre de
  son tampon de réception ;
- la **fenêtre de congestion** (`cwnd`), calculée par le contrôle de congestion de l'émetteur (section
  @@ref:congestion@@) ;
- ce que peut contenir le **tampon d'émission** de l'émetteur : les données envoyées et pas encore
  acquittées y restent, au cas où il faudrait les retransmettre.

Le champ fenêtre de l'en-tête TCP fait 16 bits (64 Kio au plus) : l'option **window scaling** (facteur
d'échelle de fenêtre, RFC 7323), négociée dans les segments SYN, le multiplie par 2^wscale (`ss -ti`
affiche `wscale:<émission>,<réception>`).

### @@sec:autotuning@@ Les tampons des sockets sous Linux

Linux dimensionne lui-même les tampons de chaque connexion (**autotuning**), entre des bornes fixées par
deux paramètres du noyau, de trois nombres chacun, en octets : `min default max`.

- `net.ipv4.tcp_rmem` : les tampons de réception (`net.ipv4.tcp_moderate_rcvbuf = 1` les laisse grandir
  jusqu'à `max`) ;
- `net.ipv4.tcp_wmem` : les tampons d'émission.

Les valeurs par défaut du noyau sont `4096 131072 6291456` et `4096 16384 4194304` : assez pour des
chemins de quelques centaines de Mbit/s et de quelques dizaines de millisecondes. Les tampons comptent la
mémoire qu'occupent les paquets, en-têtes et structures du noyau comprises, pas seulement les données : la
fenêtre de réception annoncée n'est qu'une fraction (de la moitié aux trois quarts environ) du tampon de
réception, et le tampon d'émission contient moins de données que sa taille. Règle empirique : le
**maximum doit valoir au moins deux fois le BDP**, sur le récepteur (`tcp_rmem`) comme sur l'émetteur
(`tcp_wmem`). Les deux sens d'un chemin utilisent des tampons différents : un envoi (*upload*) utilise le
tampon d'émission du client et le tampon de réception du serveur, un téléchargement l'inverse.

```
sysctl net.ipv4.tcp_rmem                              # lire
sysctl -w net.ipv4.tcp_rmem="4096 131072 1048576"     # écrire (pour les nouvelles connexions)
```

`sysctl -w` ne modifie que le noyau en cours d'exécution ; pour garder une valeur après un redémarrage,
écrivez-la dans un fichier de `/etc/sysctl.d/` (`nom = valeur`, une par ligne), appliqué au démarrage ou
par `sysctl -p FICHIER` / `sysctl --system`. Dans un conteneur, ces paramètres appartiennent à son propre
espace de noms réseau.

Une application peut aussi fixer elle-même la taille de ses tampons (`setsockopt` `SO_RCVBUF` /
`SO_SNDBUF`, ce que fait `iperf3 -w`) : l'autotuning est alors désactivé pour ce socket, et la taille est
plafonnée par `net.core.rmem_max` / `net.core.wmem_max` (212992 octets par défaut ; le noyau double
ensuite la valeur demandée pour sa propre comptabilité). La plupart des applications laissent les tampons
à l'autotuning : ce sont les bornes de `tcp_rmem` / `tcp_wmem` qui comptent.
""",
    "Losses and congestion control": "Pertes et contrôle de congestion",
    """
### @@sec:cubic@@ Loss-based algorithms

The congestion control of the sender decides how much data it may have in flight (`cwnd`). Reno and
**CUBIC** (the Linux default) are **loss-based**: the window grows until a loss, taken as the sign of a
full buffer, then shrinks (Reno halves it, CUBIC multiplies it by 0.7); CUBIC grows it again as a cubic
function of the time since the last loss, quickly at first, slowly near the previous maximum.

On a path that loses packets for another reason than congestion (a radio link, a faulty line), a
loss-based TCP slows down for nothing. Its throughput is bounded by the **Mathis formula** (Mathis et al.,
1997), for a loss rate `p`:

**throughput ≤ (MSS / RTT) × (C / √p)**, with C = √(3/2) ≈ 1.22

With MSS = 1448 bytes, RTT = 80 ms and p = 1 %: 1448 × 8 / 0.08 × 1.22 / 0.1 ≈ 1.8 Mbit/s, whatever the
capacity of the link. The longer the RTT, the worse: the window takes longer to grow back.

### @@sec:bbr@@ BBR

**BBR** (*Bottleneck Bandwidth and Round-trip propagation time*, Google, 2016) builds a model of the path
instead of reacting to losses: it measures the delivery rate (the highest over the last round trips: the
**bottleneck bandwidth**) and the lowest RTT (the **propagation time**), sends **paced** at the bottleneck
bandwidth, and keeps about one or two BDP in flight. Phases: *Startup* (doubles the rate each RTT), *Drain*,
then *ProbeBW* (cycles of 1.25 × / 0.75 × the rate to discover more capacity) and, every 10 s,
*ProbeRTT* (a short pause with a tiny window to measure the propagation time again). A random loss does not
change its model: BBR keeps the bottleneck busy on a lossy path. It is less fair to CUBIC flows sharing a
bottleneck with it, and it can cause losses in shallow buffers.

### @@sec:cc-linux@@ Choosing the algorithm in Linux

```
sysctl net.ipv4.tcp_available_congestion_control     # the algorithms loaded
sysctl -w net.ipv4.tcp_congestion_control=bbr        # the default for the new connections
iperf3 -c SERVER -C bbr                              # one application, one socket (TCP_CONGESTION)
```

The algorithm is chosen by the **sender** only: the receiver has nothing to change. The modules (`tcp_bbr`)
are loaded on demand. `ss -ti` shows the algorithm of each connection and, for BBR, its model
(`bbr:(bw:…,mrtt:…)`).
""": """
### @@sec:cubic@@ Les algorithmes fondés sur les pertes

Le contrôle de congestion de l'émetteur décide de la quantité de données qu'il peut avoir en vol
(`cwnd`). Reno et **CUBIC** (l'algorithme par défaut de Linux) sont **fondés sur les pertes**
(*loss-based*) : la fenêtre grandit jusqu'à une perte, prise comme le signe d'un tampon plein, puis
diminue (Reno la divise par deux, CUBIC la multiplie par 0,7) ; CUBIC la fait ensuite remonter selon une
fonction cubique du temps écoulé depuis la dernière perte, vite au début, lentement près du maximum
précédent.

Sur un chemin qui perd des paquets pour une autre raison que la congestion (un lien radio, une ligne
défectueuse), un TCP fondé sur les pertes ralentit pour rien. Son débit est borné par la **formule de
Mathis** (Mathis et al., 1997), pour un taux de pertes `p` :

**débit ≤ (MSS / RTT) × (C / √p)**, avec C = √(3/2) ≈ 1,22

Avec MSS = 1448 octets, RTT = 80 ms et p = 1 % : 1448 × 8 / 0,08 × 1,22 / 0,1 ≈ 1,8 Mbit/s, quelle que
soit la capacité du lien. Plus le RTT est long, plus c'est pénalisant : la fenêtre met plus longtemps à remonter.

### @@sec:bbr@@ BBR

**BBR** (*Bottleneck Bandwidth and Round-trip propagation time*, Google, 2016) construit un modèle du
chemin au lieu de réagir aux pertes : il mesure le débit de livraison (le plus élevé sur les derniers
allers-retours : le **débit du goulot**) et le plus petit RTT (le **temps de propagation**), émet de façon
**cadencée** (*paced*) au débit du goulot et garde environ un ou deux BDP en vol. Phases : *Startup*
(double le débit à chaque RTT), *Drain*, puis *ProbeBW* (des cycles à 1,25 × / 0,75 × le débit pour
découvrir de la capacité supplémentaire) et, toutes les 10 s, *ProbeRTT* (une courte pause avec une toute
petite fenêtre pour mesurer de nouveau le temps de propagation). Une perte aléatoire ne change pas son
modèle : BBR garde le goulot occupé sur un chemin avec pertes. Il est moins équitable envers les flux
CUBIC qui partagent un goulot avec lui, et il peut provoquer des pertes dans des tampons peu profonds.

### @@sec:cc-linux@@ Choisir l'algorithme sous Linux

```
sysctl net.ipv4.tcp_available_congestion_control     # les algorithmes chargés
sysctl -w net.ipv4.tcp_congestion_control=bbr        # celui par défaut des nouvelles connexions
iperf3 -c SERVEUR -C bbr                             # une application, un socket (TCP_CONGESTION)
```

L'algorithme est choisi par l'**émetteur** seul : le récepteur n'a rien à changer. Les modules
(`tcp_bbr`) sont chargés à la demande. `ss -ti` affiche l'algorithme de chaque connexion et, pour BBR, son
modèle (`bbr:(bw:…,mrtt:…)`).
""",
    "Queues, bufferbloat and smart queue management": "Files d'attente, bufferbloat et gestion intelligente des files",
    """
### @@sec:bloat@@ Bufferbloat

A packet waits in a buffer for the time the bottleneck needs to send what is in front of it:

**queueing delay = backlog / rate**

150 KB of backlog at 3 Mbit/s is 150 000 × 8 / 3·10⁶ = 400 ms. Many devices (modems, home routers, Wi-Fi
access points) have large FIFO buffers, and a loss-based TCP fills any buffer before it slows down: during an
upload, **every** packet of the line, the DNS queries, the voice of a call, the ACKs of a download, waits
behind a full buffer. This is **bufferbloat**; it shows as a **latency under load** much higher than the
idle latency (`ping` while a transfer runs), while the throughput is unchanged.

### @@sec:aqm@@ Active queue management

An **AQM** keeps the queue short by dropping (or ECN-marking) packets early, so that TCP slows down before
the buffer is full:

- **CoDel** (RFC 8289) watches the time each packet spent in the queue (*sojourn time*): above `target`
  (5 ms) for more than `interval` (100 ms), it drops, more and more often;
- **fq_codel** (RFC 8290) spreads the flows over many queues served in turn (*flow queuing*), with CoDel on
  each: a small flow (ping, DNS, voice) does not wait behind a bulk transfer. It is the default queue of many
  Linux distributions;
- **cake** (`sch_cake`) = a shaper + flow queuing (per flow and per host) + an AQM (COBALT) + the
  compensation of the link overhead, in one qdisc: `tc qdisc replace dev eth1 root cake bandwidth 9mbit`.

### @@sec:sqm@@ Smart queue management (SQM)

An AQM only acts where the queue forms, that is in front of the bottleneck: usually the modem of the
provider, out of reach. **SQM** moves the bottleneck into a device you control: shape the traffic slightly
**below** the rate of the line (85 to 95 %), with an AQM, on your router in front of the modem. The queue then forms
in that router, under the AQM, and the buffer of the modem stays empty.

- **Upload** (what leaves through the WAN interface of the router): a root qdisc on that interface,
  `cake bandwidth …`, or an `htb` class at that rate with an `fq_codel` leaf.
- **Download** (what arrives on that interface): Linux can only shape what it sends, so the traffic coming
  in is redirected to an **ifb** device and shaped when it leaves it:

```
ip link add ifb0 type ifb; ip link set ifb0 up
tc qdisc add dev eth1 handle ffff: ingress
tc filter add dev eth1 parent ffff: protocol ip u32 match u32 0 0 action mirred egress redirect dev ifb0
tc qdisc replace dev ifb0 root cake bandwidth 18mbit
```

Shaping the download is less precise: the packets already crossed the bottleneck when the router drops
them, and the sender reacts one RTT later; shape it a bit lower than the upload. `tc qdisc del dev eth1
root` and `tc qdisc del dev eth1 ingress` remove a configuration; `tc` keeps nothing across a reboot.
""": """
### @@sec:bloat@@ Bufferbloat

Un paquet attend dans un tampon le temps qu'il faut au goulot pour émettre ce qui le précède :

**délai d'attente = backlog (données en attente) / débit**

150 ko en attente à 3 Mbit/s, c'est 150 000 × 8 / 3·10⁶ = 400 ms. Beaucoup d'équipements (modems, box,
points d'accès Wi-Fi) ont de grands tampons FIFO, et un TCP fondé sur les pertes remplit n'importe quel
tampon avant de ralentir : pendant un envoi, **chaque** paquet de la ligne, les requêtes DNS, la voix
d'un appel, les ACK d'un téléchargement, attend derrière un tampon plein. C'est le **bufferbloat**
(« gonflement des tampons ») ; il se manifeste par une **latence sous charge** bien plus élevée que la
latence à vide (`ping` pendant un transfert), alors que le débit ne change pas.

### @@sec:aqm@@ Gestion active des files d'attente

Une **AQM** (*active queue management*) garde la file courte en jetant (ou en marquant ECN) des paquets
tôt, pour que TCP ralentisse avant que le tampon soit plein :

- **CoDel** (RFC 8289) surveille le temps que chaque paquet a passé dans la file (*sojourn time*, temps
  de séjour) : au-dessus de `target` (5 ms) pendant plus de `interval` (100 ms), il jette des paquets, de
  plus en plus souvent ;
- **fq_codel** (RFC 8290) répartit les flux sur de nombreuses files servies à tour de rôle (*flow
  queuing*), avec CoDel sur chacune : un petit flux (ping, DNS, voix) n'attend pas derrière un gros
  transfert. C'est la file par défaut de nombreuses distributions Linux ;
- **cake** (`sch_cake`) = un régulateur de débit + du *flow queuing* (par flux et par hôte) + une AQM
  (COBALT) + la compensation du surcoût du lien, en une seule qdisc :
  `tc qdisc replace dev eth1 root cake bandwidth 9mbit`.

### @@sec:sqm@@ Gestion intelligente des files (SQM)

Une AQM n'agit que là où la file se forme, c'est-à-dire devant le goulot : en général le modem de
l'opérateur, hors de portée. Le **SQM** (*smart queue management*) déplace le goulot dans un équipement
que vous maîtrisez : régulez le trafic un peu **en dessous** du débit de la ligne (85 à 95 %), avec une
AQM, sur votre routeur, devant le modem. La file se forme alors dans ce routeur, sous le contrôle de l'AQM,
et le tampon du modem reste vide.

- **Sens montant** (ce qui sort par l'interface WAN du routeur) : une qdisc racine sur cette interface,
  `cake bandwidth …`, ou une classe `htb` à ce débit avec une feuille `fq_codel`.
- **Sens descendant** (ce qui arrive sur cette interface) : Linux ne peut réguler que ce qu'il émet ; le
  trafic entrant est donc redirigé vers une interface **ifb** et régulé quand il en sort :

```
ip link add ifb0 type ifb; ip link set ifb0 up
tc qdisc add dev eth1 handle ffff: ingress
tc filter add dev eth1 parent ffff: protocol ip u32 match u32 0 0 action mirred egress redirect dev ifb0
tc qdisc replace dev ifb0 root cake bandwidth 18mbit
```

Réguler le sens descendant est moins précis : les paquets ont déjà traversé le goulot quand le routeur
les jette, et l'émetteur ne réagit qu'un RTT plus tard ; régulez-le un peu plus bas que le sens montant.
`tc qdisc del dev eth1 root` et `tc qdisc del dev eth1 ingress` suppriment une configuration ; `tc` ne
conserve rien après un redémarrage.
""",
    "Reference solution: every part and every bonus, forms filled.": "Solution de référence : toutes les parties et tous les bonus, formulaires remplis.",
    "tc configuration of cpe not reproduced on the mirror: {item}": "configuration tc de cpe non reproduite sur le miroir : {item}",
    "{name} of {h} not reproduced on the mirror: {value!r}": "{name} de {h} non reproduit sur le miroir : {value!r}",
    "Network performance: this session": "Performances réseau : cette séance",
    """
You are the network administrator of a company. Its office reaches the datacenter through the network of
a provider, the datacenter replicates its storage to a disaster-recovery site, and the employees work from
home behind an access line of the same provider. Users complain: transfers between the office and the
datacenter are slow, the nightly replication never ends, and video calls from home freeze whenever
someone sends a file. Your job: measure, understand, fix.

```
client ── gw ══ link1 ══ isp ══ link2 ══ dc ── server, nas
                          │  └── speedtest     └══ link3 ══ backup
laptop ── cpe ══ dsl ═════┘
```

`══` are links of the provider: you see the routers at both ends (`gw`, `isp`, `dc`, `cpe`), not the
equipment in between (`traceroute` does not show it). Addresses:

| network | prefix | machines |
|---|---|---|
| office | `{office}` | `client` {client}, `gw` {gw_o} |
| link1 | `{wan1}` | `gw` {gw_w}, `isp` {isp_1} |
| link2 | `{wan2}` | `isp` {isp_2}, `dc` {dc_2} |
| datacenter | `{datacenter}` | `dc` {dc_d}, `server` {server}, `nas` {nas} |
| link3 | `{dr}` | `dc` {dc_r}, `backup` {backup} |
| home | `{home}` | `laptop` {laptop}, `cpe` {cpe_h} |
| dsl | `{dsl}` | `cpe` {cpe_d}, `isp` {isp_d} |
| provider | `{isplan}` | `isp` {isp_l}, `speedtest` {speedtest} |

What the provider sells you:

- **link3**, toward the disaster-recovery site: **{R3} Mbit/s**, with "up to **{p} %** of packet loss" in
  its contract (an old line, waiting for repair);
- the **home line**: **{U} Mbit/s** upload, **{Dn} Mbit/s** download.

The rates and the delays of link1 and link2 are not documented: you will measure them.

**Already in place** (do not change): addresses, routes, forwarding on the routers, the names of the
machines in `/etc/hosts` (`ping server` works), GSO/TSO/GRO off (the frames have the size of the MTU),
`net.ipv4.tcp_no_metrics_save = 1` on the hosts (each TCP test starts afresh, without the memory of the
previous connection), `/proc/sys` writable (`sysctl -w` works). `client` also has an interface toward your
workstation: `wireshark` started on `client` shows on your screen.

**How to work.**

- Every part has its own machines: do them in any order; a part done gives all its points, whatever the
  state of the others.
- `iperf3` is installed everywhere; no server runs at the start: start one (`iperf3 -s -D`) wherever you
  need it, routers included.
- **Measure before you configure**: some answers describe the network as it is at the start.
- The links between the machines are software switches: about 40 to 50 Mbit/s at most, depending on the
  load of your workstation. The rates of this network are all lower.

**What the evaluation does.** At each evaluation, the TCP buffer sizes of `client` and `server`, the
congestion control of `nas` and the `tc` configuration of `cpe` are read, as they are at that moment, and
copied onto a hidden copy of the network where every measurement is made (`iperf3`, `ping` under load):
your own tests do not disturb the evaluation, but **your configuration must be in place when it runs**.
An evaluation takes about 25 seconds. The self-evaluation does not grade the answers chosen from a list:
only the instructor's evaluation does.
""": """
Vous êtes l'administrateur réseau d'une entreprise. Ses bureaux joignent son centre de données à travers
le réseau d'un opérateur, le centre de données réplique son stockage vers un site de secours, et les
salariés travaillent depuis chez eux derrière une ligne d'accès du même opérateur. Les utilisateurs se
plaignent : les transferts entre les bureaux et le centre de données sont lents, la réplication nocturne
n'en finit pas, et les visioconférences depuis le domicile se figent dès que quelqu'un envoie un fichier.
Votre mission : mesurer, comprendre, corriger.

```
client ── gw ══ link1 ══ isp ══ link2 ══ dc ── server, nas
                          │  └── speedtest     └══ link3 ══ backup
laptop ── cpe ══ dsl ═════┘
```

Les `══` sont des liens de l'opérateur : vous voyez les routeurs à leurs extrémités (`gw`, `isp`, `dc`,
`cpe`), pas les équipements intermédiaires (`traceroute` ne les montre pas). Adresses :

| réseau | préfixe | machines |
|---|---|---|
| bureaux | `{office}` | `client` {client}, `gw` {gw_o} |
| link1 | `{wan1}` | `gw` {gw_w}, `isp` {isp_1} |
| link2 | `{wan2}` | `isp` {isp_2}, `dc` {dc_2} |
| centre de données | `{datacenter}` | `dc` {dc_d}, `server` {server}, `nas` {nas} |
| link3 | `{dr}` | `dc` {dc_r}, `backup` {backup} |
| domicile | `{home}` | `laptop` {laptop}, `cpe` {cpe_h} |
| dsl | `{dsl}` | `cpe` {cpe_d}, `isp` {isp_d} |
| opérateur | `{isplan}` | `isp` {isp_l}, `speedtest` {speedtest} |

Ce que l'opérateur vous vend :

- **link3**, vers le site de secours : **{R3} Mbit/s**, avec « jusqu'à **{p} %** de pertes de paquets »
  dans son contrat (une vieille ligne, en attente de réparation) ;
- la **ligne du domicile** : **{U} Mbit/s** en montant, **{Dn} Mbit/s** en descendant.

Les débits et les délais de link1 et link2 ne sont pas documentés : vous les mesurerez.

**Déjà en place** (à ne pas modifier) : adresses, routes, routage (*forwarding*) sur les routeurs, noms des
machines dans `/etc/hosts` (`ping server` fonctionne), GSO/TSO/GRO désactivés (les trames ont la taille du
MTU), `net.ipv4.tcp_no_metrics_save = 1` sur les hôtes (chaque test TCP repart de zéro, sans la mémoire
de la connexion précédente), `/proc/sys` accessible en écriture (`sysctl -w` fonctionne). `client` a aussi
une interface vers votre poste de travail : `wireshark` lancé sur `client` s'affiche sur votre écran.

**Comment travailler.**

- Chaque partie a ses propres machines : faites-les dans l'ordre de votre choix ; une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- `iperf3` est installé partout ; aucun serveur ne tourne au départ : lancez-en un (`iperf3 -s -D`)
  partout où vous en avez besoin, routeurs compris.
- **Mesurez avant de configurer** : certaines réponses décrivent le réseau tel qu'il est au départ.
- Les liens entre les machines sont des commutateurs logiciels : 40 à 50 Mbit/s au plus environ, selon la
  charge de votre poste. Les débits de ce réseau sont tous inférieurs.

**Ce que fait l'évaluation.** À chaque évaluation, les tailles des tampons TCP de `client` et `server`, le
contrôle de congestion de `nas` et la configuration `tc` de `cpe` sont lus, tels qu'ils sont à ce
moment-là, et recopiés sur une copie cachée du réseau où toutes les mesures sont faites (`iperf3`, `ping`
sous charge) : vos propres tests ne perturbent pas l'évaluation, mais **votre configuration doit être en
place quand elle s'exécute**. Une évaluation dure environ 25 secondes. L'auto-évaluation ne note pas les
réponses choisies dans une liste : seule l'évaluation de l'enseignant les note.
""",
    """
**For the instructor.** The values of this instance:

| link | one-way delay | rate | other |
|---|---|---|---|
| link1 (gw ↔ isp) | {d1} ms | {r1} Mbit/s | |
| link2 (isp ↔ dc) | {d2} ms | {r2} Mbit/s | |
| link3 (dc ↔ backup) | {d3} ms | {R3} Mbit/s | {p} % loss toward backup |
| dsl (cpe ↔ isp) | {ds} ms | {U} up / {Dn} down Mbit/s | buffers {lup} ms up / {ldn} ms down |

The bottleneck of the office path is **{bottleneck}** ({R} Mbit/s); RTT client → server {rtt_server} ms;
BDP {bdp} bytes. Each link is a hidden transparent bridge with, on each port, a `netem` (delay, loss) and a
`tbf` child (rate; its `latency` is the buffer). The whole network is doubled by hidden clones (`client_h`,
`server_h`…, same addresses); each evaluation copies `tcp_rmem` / `tcp_wmem` of client and server,
`tcp_congestion_control` of nas and the `tc` tree of cpe (`eth1`, its ingress and ifb devices) onto the
clones and measures between clones. 42 points (7 + 13 + 10 + 12) and 5 bonus points. The four answers
chosen from a list count only in the instructor's evaluation. The Kathara export is disabled: it would
reveal the emulators and the mirror.

Every question ends with its solution for these values; the state `final` (tab *Apply Configuration*)
applies all of them and fills the forms.
""": """
**Pour l'enseignant.** Les valeurs de cette instance :

| lien | délai (aller simple) | débit | autre |
|---|---|---|---|
| link1 (gw ↔ isp) | {d1} ms | {r1} Mbit/s | |
| link2 (isp ↔ dc) | {d2} ms | {r2} Mbit/s | |
| link3 (dc ↔ backup) | {d3} ms | {R3} Mbit/s | {p} % de pertes vers backup |
| dsl (cpe ↔ isp) | {ds} ms | {U} montant / {Dn} descendant Mbit/s | tampons {lup} ms montant / {ldn} ms descendant |

Le goulot du chemin des bureaux est **{bottleneck}** ({R} Mbit/s) ; RTT client → server {rtt_server} ms ;
BDP {bdp} octets. Chaque lien est un pont transparent caché avec, sur chaque port, un `netem` (délai,
pertes) et un `tbf` enfant (débit ; sa `latency` est le tampon). Tout le réseau est doublé par des clones
cachés (`client_h`, `server_h`…, mêmes adresses) ; chaque évaluation recopie `tcp_rmem` / `tcp_wmem` de
client et server, `tcp_congestion_control` de nas et l'arbre `tc` de cpe (`eth1`, son ingress et ses
interfaces ifb) sur les clones, et mesure entre clones. 42 points (7 + 13 + 10 + 12) et 5 points de
bonus. Les quatre réponses choisies dans une liste ne comptent que dans l'évaluation de l'enseignant.
L'export Kathara est désactivé : il révélerait les émulateurs et le miroir.

Chaque question se termine par sa solution pour ces valeurs ; l'état `final` (onglet *Appliquer une
configuration*) les applique toutes et remplit les formulaires.
""",
    "Part 1 — Characterise the office → datacenter path": "Partie 1 — Caractériser le chemin bureaux → centre de données",
    "Characterise the office → datacenter path": "Caractériser le chemin bureaux → centre de données",
    """
Sections @@ref:metrics@@ to @@ref:bottleneck@@. Before changing anything, describe the path from `client`
to `server`:

1. The **idle RTT** from `client` to `isp`, then to `server` (`ping -c 20 -i 0.2`, read the minimum).
2. The **capacity** of the path: start `iperf3 -s -D` on `server`, then from `client` send UDP faster than
   the path can carry (`iperf3 -c server -u -b 40M -t 10`) and read the rate **received** (last line,
   *receiver*). Why UDP? Try a TCP test too (`iperf3 -c server`): part 2 explains the difference.
3. **Where** is the bottleneck? The path has four segments: `client`–`gw` (office LAN), `gw`–`isp` (link1),
   `isp`–`dc` (link2), `dc`–`server` (datacenter LAN). Measure segment by segment: run `iperf3` servers on
   the routers and test between successive points.
4. The **capacity of the other WAN link**, the one that is not the bottleneck (a UDP test that does not
   cross the bottleneck).
""": """
Sections @@ref:metrics@@ à @@ref:bottleneck@@. Avant de changer quoi que ce soit, décrivez le chemin de
`client` à `server` :

1. Le **RTT à vide** de `client` vers `isp`, puis vers `server` (`ping -c 20 -i 0.2`, relevez le minimum).
2. La **capacité** du chemin : lancez `iperf3 -s -D` sur `server`, puis depuis `client` envoyez de l'UDP
   plus vite que le chemin ne peut l'acheminer (`iperf3 -c server -u -b 40M -t 10`) et relevez le débit
   **reçu** (dernière ligne, *receiver*). Pourquoi UDP ? Essayez aussi un test TCP (`iperf3 -c server`) :
   la partie 2 explique la différence.
3. **Où** est le goulot ? Le chemin compte quatre tronçons : `client`–`gw` (LAN des bureaux), `gw`–`isp`
   (link1), `isp`–`dc` (link2), `dc`–`server` (LAN du centre de données). Mesurez tronçon par tronçon :
   lancez des serveurs `iperf3` sur les routeurs et testez entre points successifs.
4. La **capacité de l'autre lien WAN**, celui qui n'est pas le goulot (un test UDP qui ne traverse pas le
   goulot).
""",
    """
**Solution.** Nothing to configure, only measurements.

- `ping -c 20 -i 0.2 isp` from `client`: about **{rtt_isp} ms** (2 × {d1} ms of link1); `ping server`:
  about **{rtt_server} ms** (2 × ({d1} + {d2}) ms).
- `iperf3 -c server -u -b 40M` from `client`: the receiver gets about **{udp} Mbit/s** (UDP data in frames
  of {R} Mbit/s); a TCP test gives much less: the small buffers of client and server (part 2).
- Segments: `iperf3 -s -D` on `isp` and `dc`; `iperf3 -c isp -u -b 40M` from `client` crosses link1 only,
  `iperf3 -c server -u -b 40M` from `isp` crosses link2 only (a router has the default buffers, TCP works
  too from it). The bottleneck is **{bottleneck}**, segment **{seg}** ({R} Mbit/s); the other WAN link,
  {other} (segment {other_seg}), carries about **{udp_o} Mbit/s** of UDP ({Ro} Mbit/s).
""": """
**Solution.** Rien à configurer, uniquement des mesures.

- `ping -c 20 -i 0.2 isp` depuis `client` : environ **{rtt_isp} ms** (2 × {d1} ms de link1) ;
  `ping server` : environ **{rtt_server} ms** (2 × ({d1} + {d2}) ms).
- `iperf3 -c server -u -b 40M` depuis `client` : le récepteur obtient environ **{udp} Mbit/s** (données UDP
  dans des trames à {R} Mbit/s) ; un test TCP donne beaucoup moins : les petits tampons de client et
  server (partie 2).
- Tronçons : `iperf3 -s -D` sur `isp` et `dc` ; `iperf3 -c isp -u -b 40M` depuis `client` ne traverse que
  link1, `iperf3 -c server -u -b 40M` depuis `isp` ne traverse que link2 (un routeur a les tampons par
  défaut, TCP fonctionne aussi depuis lui). Le goulot est **{bottleneck}**, tronçon **{seg}**
  ({R} Mbit/s) ; l'autre lien WAN, {other} (tronçon {other_seg}), achemine environ **{udp_o} Mbit/s**
  d'UDP ({Ro} Mbit/s).
""",
    "Your measurements of the path": "Vos mesures du chemin",
    """
- Idle RTT from `client` to `isp`, in ms: @@{rtt_isp:[0-9]+([.,][0-9]+)?}@@
- Idle RTT from `client` to `server`, in ms: @@{rtt_server:[0-9]+([.,][0-9]+)?}@@
- Capacity of the path client → server measured with UDP, in Mbit/s: @@{capacity:[0-9]+([.,][0-9]+)?}@@
- The segment of the bottleneck: @@{segment:>client-gw|gw-isp|isp-dc|dc-server}@@
- Capacity of the other WAN link (UDP), in Mbit/s: @@{other_capacity:[0-9]+([.,][0-9]+)?}@@
""": """
- RTT à vide de `client` vers `isp`, en ms : @@{rtt_isp:[0-9]+([.,][0-9]+)?}@@
- RTT à vide de `client` vers `server`, en ms : @@{rtt_server:[0-9]+([.,][0-9]+)?}@@
- Capacité du chemin client → server mesurée en UDP, en Mbit/s : @@{capacity:[0-9]+([.,][0-9]+)?}@@
- Le tronçon du goulot : @@{segment:>client-gw|gw-isp|isp-dc|dc-server}@@
- Capacité de l'autre lien WAN (UDP), en Mbit/s : @@{other_capacity:[0-9]+([.,][0-9]+)?}@@
""",
    """
**Solution.** {rtt_isp} ms, {rtt_server} ms, {udp} Mbit/s, `{seg}`, {udp_o} Mbit/s.

Evaluation: `path_rtt_isp` and `path_rtt_server` (1 point each, within 10 % + 3 ms), `path_capacity`
(2 points, between 85 and 105 % of {R} Mbit/s), `path_bottleneck` (2 points, instructor's evaluation only),
`path_other_capacity` (1 point, between 85 and 105 % of {Ro} Mbit/s).
""": """
**Solution.** {rtt_isp} ms, {rtt_server} ms, {udp} Mbit/s, `{seg}`, {udp_o} Mbit/s.

Évaluation : `path_rtt_isp` et `path_rtt_server` (1 point chacun, à 10 % + 3 ms près), `path_capacity`
(2 points, entre 85 et 105 % de {R} Mbit/s), `path_bottleneck` (2 points, évaluation de l'enseignant
seulement), `path_other_capacity` (1 point, entre 85 et 105 % de {Ro} Mbit/s).
""",
    "idle RTT client → isp": "RTT à vide client → isp",
    "idle RTT client → server": "RTT à vide client → server",
    "capacity of the path measured with UDP": "capacité du chemin mesurée en UDP",
    "segment of the bottleneck": "tronçon du goulot",
    "capacity of the other WAN link": "capacité de l'autre lien WAN",
    "Part 2 — The bandwidth-delay product and the TCP buffers": "Partie 2 — Le produit débit × délai et les tampons TCP",
    """
Section @@ref:bdp@@. A TCP transfer from `client` to `server` gets only a fraction of the capacity you
measured, and so does a download (`iperf3 -c server -R`). A former administrator tuned both machines "for
an embedded system with little memory": `sysctl net.ipv4.tcp_rmem net.ipv4.tcp_wmem`.

1. During a transfer, look at the connection with `ss -ti dst server` (on `client`) and `ss -ti dst client`
   (on `server`): what limits it?
2. Compute the **bandwidth-delay product** of the path (part 1: capacity and RTT).
3. Give `client` and `server` buffers large enough for both directions to reach at least **{up_min} % of
   the goodput the bottleneck allows** (about {G} Mbit/s), with the transfers left to autotuning (no
   `iperf3 -w`): change the **maximum** of the parameters that matter, on the machines where they matter.
4. **Bonus.** Make these values survive a reboot (a file of `/etc/sysctl.d/`).
""": """
Section @@ref:bdp@@. Un transfert TCP de `client` vers `server` n'obtient qu'une fraction de la capacité
que vous avez mesurée, et un téléchargement (`iperf3 -c server -R`) pas davantage. Un ancien
administrateur a réglé les deux machines « pour un système embarqué avec peu de mémoire » :
`sysctl net.ipv4.tcp_rmem net.ipv4.tcp_wmem`.

1. Pendant un transfert, observez la connexion avec `ss -ti dst server` (sur `client`) et
   `ss -ti dst client` (sur `server`) : qu'est-ce qui la limite ?
2. Calculez le **produit débit × délai** du chemin (partie 1 : capacité et RTT).
3. Donnez à `client` et `server` des tampons assez grands pour que les deux sens atteignent au moins
   **{up_min} % du débit utile que permet le goulot** (environ {G} Mbit/s), les transferts restant confiés à
   l'autotuning (pas d'`iperf3 -w`) : modifiez le **maximum** des paramètres qui comptent, sur les
   machines où ils comptent.
4. **Bonus.** Faites que ces valeurs survivent à un redémarrage (un fichier de `/etc/sysctl.d/`).
""",
    """
**Solution.** BDP = {R} Mbit/s × {rtt_server} ms = 10⁶ × {R} × {rtt_server} / 1000 / 8 = **{bdp} bytes**
(about {bdp_kb} KB). The initial maximum ({initial_max} bytes) allows at most {initial_rate} Mbit/s, less in
practice since the window is only a fraction of the buffer: `ss -ti` shows `rwnd_limited` (on the sender)
and a small `rcv_space` / window. The upload uses the send buffer of `client` (`tcp_wmem`) and the receive
buffer of `server` (`tcp_rmem`), the download the reverse: raise all four maxima to at least 2 × BDP =
{bdp2} bytes. On both machines:

```
sysctl -w net.ipv4.tcp_rmem="4096 131072 {bufmax}" net.ipv4.tcp_wmem="4096 16384 {bufmax}"
```

({bufmax} = 4 × BDP rounded up to 64 KiB; the kernel's defaults, `4096 131072 6291456` and
`4096 16384 4194304`, work as well.) Bonus: the same two lines in `{file}` (`name = value`) on both
machines, `sysctl -p {file}`. Then `iperf3 -c server` and `iperf3 -c server -R` reach about {G} Mbit/s.
""": """
**Solution.** BDP = {R} Mbit/s × {rtt_server} ms = 10⁶ × {R} × {rtt_server} / 1000 / 8 = **{bdp} octets**
(environ {bdp_kb} ko). Le maximum initial ({initial_max} octets) permet au plus {initial_rate} Mbit/s,
moins en pratique puisque la fenêtre n'est qu'une fraction du tampon : `ss -ti` montre `rwnd_limited`
(sur l'émetteur) et un petit `rcv_space` / une petite fenêtre. L'envoi utilise le tampon d'émission de
`client` (`tcp_wmem`) et le tampon de réception de `server` (`tcp_rmem`), le téléchargement l'inverse :
portez les quatre maxima à au moins 2 × BDP = {bdp2} octets. Sur les deux machines :

```
sysctl -w net.ipv4.tcp_rmem="4096 131072 {bufmax}" net.ipv4.tcp_wmem="4096 16384 {bufmax}"
```

({bufmax} = 4 × BDP arrondi au multiple de 64 Kio supérieur ; les valeurs par défaut du noyau,
`4096 131072 6291456` et `4096 16384 4194304`, conviennent aussi.) Bonus : les deux mêmes lignes dans
`{file}` (`nom = valeur`) sur les deux machines, puis `sysctl -p {file}`. Ensuite `iperf3 -c server` et
`iperf3 -c server -R` atteignent environ {G} Mbit/s.
""",
    "The bandwidth-delay product": "Le produit débit × délai",
    """
- Bandwidth-delay product of the path client → server, in KB (1 KB = 1000 bytes):
  @@{bdp:[0-9]+([.,][0-9]+)?}@@
- Which parameters limit an upload from `client` to `server`?

  - A: `tcp_rmem` of `client` and `tcp_wmem` of `server`
  - B: `tcp_wmem` of `client` and `tcp_rmem` of `server`
  - C: `tcp_wmem` of both machines
  - D: none, the congestion window alone

  Answer: @@{upload_limit:>A|B|C|D}@@
""": """
- Produit débit × délai du chemin client → server, en ko (1 ko = 1000 octets) :
  @@{bdp:[0-9]+([.,][0-9]+)?}@@
- Quels paramètres limitent un envoi de `client` vers `server` ?

  - A : `tcp_rmem` de `client` et `tcp_wmem` de `server`
  - B : `tcp_wmem` de `client` et `tcp_rmem` de `server`
  - C : `tcp_wmem` des deux machines
  - D : aucun, la fenêtre de congestion seule

  Réponse : @@{upload_limit:>A|B|C|D}@@
""",
    """
**Solution.** {bdp_kb} KB; **B**: the sender keeps the data until it is acknowledged (its send buffer), the
receiver advertises the free space of its receive buffer. Evaluation: `bdp_answer` (2 points, within
15 %), `bdp_upload_limit` (1 point, instructor's evaluation only).
""": """
**Solution.** {bdp_kb} ko ; **B** : l'émetteur garde les données jusqu'à leur acquittement (son tampon
d'émission), le récepteur annonce l'espace libre de son tampon de réception. Évaluation : `bdp_answer`
(2 points, à 15 % près), `bdp_upload_limit` (1 point, évaluation de l'enseignant seulement).
""",
    "bandwidth-delay product of the office path": "produit débit × délai du chemin des bureaux",
    "the buffers that limit an upload": "les tampons qui limitent un envoi",
    "The throughput with the initial buffers": "Le débit avec les tampons initiaux",
    "Before changing the buffers: the TCP throughput from `client` to `server`, the window "
                           "it implies (throughput × RTT), and what `ss -ti` shows during the transfer.": "Avant de modifier les tampons : le débit TCP de `client` vers `server`, la fenêtre qu'il implique (débit × RTT), et ce que `ss -ti` montre pendant le transfert.",
    "upload: tcp_wmem max of client and tcp_rmem max of server ≥ 2 × BDP ({need} bytes)": "envoi : maximum de tcp_wmem de client et maximum de tcp_rmem de server ≥ 2 × BDP ({need} octets)",
    "download: tcp_wmem max of server and tcp_rmem max of client ≥ 2 × BDP": "téléchargement : maximum de tcp_wmem de server et maximum de tcp_rmem de client ≥ 2 × BDP",
    "measured upload client → server ≥ {up_min} % of {G} Mbit/s (measured: {m} Mbit/s)": "envoi mesuré client → server ≥ {up_min} % de {G} Mbit/s (mesuré : {m} Mbit/s)",
    "measured download server → client ≥ {up_min} % of {G} Mbit/s (measured: {m} Mbit/s)": "téléchargement mesuré server → client ≥ {up_min} % de {G} Mbit/s (mesuré : {m} Mbit/s)",
    "bonus: the buffers of client and server in /etc/sysctl.d (1 point per machine)": "bonus : les tampons de client et server dans /etc/sysctl.d (1 point par machine)",
    "Part 3 — Losses and congestion control": "Partie 3 — Pertes et contrôle de congestion",
    """
Section @@ref:congestion@@. Every night `nas` copies its data to `backup`, at the disaster-recovery site,
through link3: **{R3} Mbit/s**, but it loses up to **{p} %** of the packets toward `backup`. The copy
crawls; the buffers of both machines are Linux's defaults, large enough for this path.

1. Measure the RTT from `nas` to `backup` and the TCP throughput (`iperf3 -s -D` on `backup`,
   `iperf3 -c backup -t 20` on `nas`). Watch `ss -ti dst backup` during the transfer: `cwnd`, `retrans`.
2. Compute the **Mathis bound** of a loss-based TCP on this path (MSS, RTT, the loss rate of the contract).
3. Try another algorithm for one test: `iperf3 -c backup -t 20 -C bbr`.
4. The replication software does not choose its algorithm: make **BBR** the default congestion control of
   `nas`, so that the copy reaches at least **{bbr_min} % of the goodput** of link3 (about {G3} Mbit/s).
5. **Bonus.** Make it survive a reboot.
""": """
Section @@ref:congestion@@. Chaque nuit, `nas` copie ses données vers `backup`, sur le site de secours, par
link3 : **{R3} Mbit/s**, mais ce lien perd jusqu'à **{p} %** des paquets vers `backup`. La copie se
traîne ; les tampons des deux machines sont ceux de Linux par défaut, assez grands pour ce chemin.

1. Mesurez le RTT de `nas` vers `backup` et le débit TCP (`iperf3 -s -D` sur `backup`,
   `iperf3 -c backup -t 20` sur `nas`). Observez `ss -ti dst backup` pendant le transfert : `cwnd`,
   `retrans`.
2. Calculez la **borne de Mathis** d'un TCP fondé sur les pertes sur ce chemin (MSS, RTT, taux de pertes
   du contrat).
3. Essayez un autre algorithme le temps d'un test : `iperf3 -c backup -t 20 -C bbr`.
4. Le logiciel de réplication ne choisit pas son algorithme : faites de **BBR** le contrôle de congestion
   par défaut de `nas`, pour que la copie atteigne au moins **{bbr_min} % du débit utile** de link3
   (environ {G3} Mbit/s).
5. **Bonus.** Faites que ce réglage survive à un redémarrage.
""",
    """
**Solution.** RTT ≈ {rtt3} ms (2 × {d3} ms); with CUBIC about the Mathis bound or less, with retransmissions
and a `cwnd` that collapses at each loss. Mathis: {mss} × 8 / {rtt3_s} s × 1.22 / √{p_frac} ≈
**{mathis} Mbit/s**. With BBR (`-C bbr`) the transfer reaches almost {G3} Mbit/s: its rate follows the
measured delivery rate, not the losses. On `nas`:

```
sysctl -w net.ipv4.tcp_congestion_control=bbr
echo "net.ipv4.tcp_congestion_control = bbr" > {file}      # bonus
```

Only the sender (`nas`) changes; `backup` receives. `sysctl net.ipv4.tcp_available_congestion_control`
lists `bbr` once the module is loaded (by the first use).
""": """
**Solution.** RTT ≈ {rtt3} ms (2 × {d3} ms) ; avec CUBIC, environ la borne de Mathis ou moins, avec des
retransmissions et un `cwnd` qui s'effondre à chaque perte. Mathis : {mss} × 8 / {rtt3_s} s × 1,22 /
√{p_frac} ≈ **{mathis} Mbit/s**. Avec BBR (`-C bbr`), le transfert atteint presque {G3} Mbit/s : son débit
suit le débit de livraison mesuré, pas les pertes. Sur `nas` :

```
sysctl -w net.ipv4.tcp_congestion_control=bbr
echo "net.ipv4.tcp_congestion_control = bbr" > {file}      # bonus
```

Seul l'émetteur (`nas`) change ; `backup` reçoit. `sysctl net.ipv4.tcp_available_congestion_control`
liste `bbr` une fois le module chargé (par la première utilisation).
""",
    "Losses and throughput": "Pertes et débit",
    """
- Mathis bound of the throughput nas → backup with a loss rate of {p} %, in Mbit/s:
  @@{{mathis:[0-9]+([.,][0-9]+)?}}@@
- Why does BBR do better than CUBIC on this path?

  - A: it retransmits the lost segments faster
  - B: a random loss does not change its estimate of the bottleneck rate, at which it keeps sending
  - C: it sends larger segments
  - D: it ignores the receive window

  Answer: @@{{why_bbr:>A|B|C|D}}@@
""": """
- Borne de Mathis du débit nas → backup avec un taux de pertes de {p} %, en Mbit/s :
  @@{{mathis:[0-9]+([.,][0-9]+)?}}@@
- Pourquoi BBR fait-il mieux que CUBIC sur ce chemin ?

  - A : il retransmet plus vite les segments perdus
  - B : une perte aléatoire ne change pas son estimation du débit du goulot, débit auquel il continue
    d'émettre
  - C : il envoie des segments plus grands
  - D : il ignore la fenêtre de réception

  Réponse : @@{{why_bbr:>A|B|C|D}}@@
""",
    """
**Solution.** About {mathis} Mbit/s; **B**. Evaluation: `mathis_answer` (3 points, within 25 %),
`why_bbr` (1 point, instructor's evaluation only).
""": """
**Solution.** Environ {mathis} Mbit/s ; **B**. Évaluation : `mathis_answer` (3 points, à 25 % près),
`why_bbr` (1 point, évaluation de l'enseignant seulement).
""",
    "Mathis bound of the replication link": "borne de Mathis du lien de réplication",
    "why BBR keeps its rate on a lossy path": "pourquoi BBR garde son débit sur un chemin avec pertes",
    "CUBIC and BBR on the lossy link": "CUBIC et BBR sur le lien avec pertes",
    "The throughputs measured from `nas` to `backup` with CUBIC and with BBR, and what "
                           "`ss -ti` shows of each (cwnd, retransmissions, pacing rate).": "Les débits mesurés de `nas` vers `backup` avec CUBIC et avec BBR, et ce que `ss -ti` montre de chacun (cwnd, retransmissions, débit de cadencement).",
    "nas: net.ipv4.tcp_congestion_control = bbr": "nas : net.ipv4.tcp_congestion_control = bbr",
    "measured replication nas → backup ≥ {bbr_min} % of {G3} Mbit/s (measured: {m} Mbit/s)": "réplication mesurée nas → backup ≥ {bbr_min} % de {G3} Mbit/s (mesuré : {m} Mbit/s)",
    "bonus: BBR in /etc/sysctl.d on nas": "bonus : BBR dans /etc/sysctl.d sur nas",
    "Part 4 — Bufferbloat and smart queue management": "Partie 4 — Bufferbloat et gestion intelligente des files",
    "Bufferbloat and smart queue management": "Bufferbloat et gestion intelligente des files",
    """
Section @@ref:bufferbloat@@. From home, `laptop` reaches the Internet through `cpe`, the home router, and
the access line `dsl` ({U} Mbit/s up, {Dn} Mbit/s down). The modem of the provider, at the other end of
`cpe`'s `{dev}`, is out of reach. The speed test server of the provider is `speedtest`.

1. Measure the **idle RTT** from `laptop` to `speedtest`.
2. Start `iperf3 -s -D` on `speedtest` and a long upload from `laptop` (`iperf3 -c speedtest -t 40`). The
   buffer takes a few seconds to fill: after about ten seconds of upload, in a second terminal of `laptop`,
   measure the **RTT under load** (`ping -c 20 -i 0.5 speedtest`, read the average). Deduce the size of
   the buffer that fills during the upload (queueing delay × rate).
3. On `cpe`, set up **smart queue management** for the upload: a shaper on `{dev}` slightly below the
   upload rate, with an AQM (`cake`, or `htb` + `fq_codel`). The RTT under upload load must stay at most
   **{lat} ms** above the idle RTT, and the upload must keep at least **{gp_min} %** of the goodput of the line
   (about {GU} Mbit/s).
4. **Bonus.** The same for the download (`iperf3 -c speedtest -R`): the traffic coming in on `{dev}`
   redirected to an `ifb` device, shaped below {Dn} Mbit/s with an AQM; the RTT under download load at most
   {lat_d} ms above the idle RTT, at least {gpd_min} % of the goodput (about {GD} Mbit/s).
""": """
Section @@ref:bufferbloat@@. Depuis le domicile, `laptop` accède à Internet par `cpe`, le routeur
domestique (la box), et la ligne d'accès `dsl` ({U} Mbit/s en montant, {Dn} Mbit/s en descendant). Le
modem de l'opérateur, à l'autre bout de l'interface `{dev}` de `cpe`, est hors de portée. Le serveur de
test de débit de l'opérateur est `speedtest`.

1. Mesurez le **RTT à vide** de `laptop` vers `speedtest`.
2. Lancez `iperf3 -s -D` sur `speedtest` et un long envoi depuis `laptop` (`iperf3 -c speedtest -t 40`).
   Le tampon met quelques secondes à se remplir : après une dizaine de secondes d'envoi, dans un second
   terminal de `laptop`, mesurez le **RTT sous charge** (`ping -c 20 -i 0.5 speedtest`, relevez la
   moyenne). Déduisez-en la taille du tampon qui se remplit pendant l'envoi (délai d'attente × débit).
3. Sur `cpe`, mettez en place une **gestion intelligente des files** pour le sens montant : un régulateur
   de débit sur `{dev}` un peu en dessous du débit montant, avec une AQM (`cake`, ou `htb` + `fq_codel`).
   Le RTT sous charge montante doit rester à moins de **{lat} ms** au-dessus du RTT à vide, et l'envoi doit
   garder au moins **{gp_min} %** du débit utile de la ligne (environ {GU} Mbit/s).
4. **Bonus.** La même chose pour le sens descendant (`iperf3 -c speedtest -R`) : le trafic entrant sur
   `{dev}` redirigé vers une interface `ifb`, régulé en dessous de {Dn} Mbit/s avec une AQM ; le RTT sous
   charge descendante à moins de {lat_d} ms au-dessus du RTT à vide, au moins {gpd_min} % du débit utile
   (environ {GD} Mbit/s).
""",
    """
**Solution.** Idle RTT ≈ **{dsl_rtt} ms** (2 × {ds} ms). Under upload load the modem's buffer fills: RTT ≈
**{loaded} ms** (+ {lup} ms of queue), a buffer of {U} Mbit/s × {lup} ms = **{buf_kb} KB**. On `cpe`:

```
tc qdisc replace dev {dev} root cake bandwidth {sqm_up}kbit
```

The queue now forms in `cpe`, where cake keeps it short and serves the ping apart from the upload: RTT under
load close to {dsl_rtt} ms, upload about 0.9 × {GU} Mbit/s. Bonus (download):

```
ip link add ifb0 type ifb; ip link set ifb0 up
tc qdisc add dev {dev} handle ffff: ingress
tc filter add dev {dev} parent ffff: protocol ip u32 match u32 0 0 action mirred egress redirect dev ifb0
tc qdisc replace dev ifb0 root cake bandwidth {sqm_down}kbit
```
""": """
**Solution.** RTT à vide ≈ **{dsl_rtt} ms** (2 × {ds} ms). Sous charge montante, le tampon du modem se
remplit : RTT ≈ **{loaded} ms** (+ {lup} ms de file d'attente), soit un tampon de {U} Mbit/s × {lup} ms =
**{buf_kb} ko**. Sur `cpe` :

```
tc qdisc replace dev {dev} root cake bandwidth {sqm_up}kbit
```

La file se forme désormais dans `cpe`, où cake la garde courte et sert le ping à part de l'envoi : RTT
sous charge proche de {dsl_rtt} ms, envoi à environ 0,9 × {GU} Mbit/s. Bonus (sens descendant) :

```
ip link add ifb0 type ifb; ip link set ifb0 up
tc qdisc add dev {dev} handle ffff: ingress
tc filter add dev {dev} parent ffff: protocol ip u32 match u32 0 0 action mirred egress redirect dev ifb0
tc qdisc replace dev ifb0 root cake bandwidth {sqm_down}kbit
```
""",
    "Latency under load": "Latence sous charge",
    """
Measured **before** any configuration of `cpe` (remove yours to measure again: `tc qdisc del dev {dev} root`):

- Idle RTT from `laptop` to `speedtest`, in ms: @@{{idle_rtt:[0-9]+([.,][0-9]+)?}}@@
- RTT from `laptop` to `speedtest` during an upload, in ms: @@{{loaded_rtt:[0-9]+([.,][0-9]+)?}}@@
- Size of the buffer that fills during the upload, in KB: @@{{buffer:[0-9]+([.,][0-9]+)?}}@@
- Where must the upload be shaped, and at which rate?

  - A: nowhere on `cpe`: only the modem's buffer could be changed
  - B: on `cpe`'s `{dev}`, slightly below the upload rate, so that the queue forms in `cpe` under an AQM
  - C: on `cpe`'s `{dev}`, slightly above the upload rate, so that the line stays full
  - D: on `laptop`, with larger TCP buffers

  Answer: @@{{sqm_where:>A|B|C|D}}@@
""": """
Mesures faites **avant** toute configuration de `cpe` (supprimez la vôtre pour mesurer de nouveau :
`tc qdisc del dev {dev} root`) :

- RTT à vide de `laptop` vers `speedtest`, en ms : @@{{idle_rtt:[0-9]+([.,][0-9]+)?}}@@
- RTT de `laptop` vers `speedtest` pendant un envoi, en ms : @@{{loaded_rtt:[0-9]+([.,][0-9]+)?}}@@
- Taille du tampon qui se remplit pendant l'envoi, en ko : @@{{buffer:[0-9]+([.,][0-9]+)?}}@@
- Où faut-il réguler le sens montant, et à quel débit ?

  - A : nulle part sur `cpe` : seul le tampon du modem pourrait être modifié
  - B : sur l'interface `{dev}` de `cpe`, un peu en dessous du débit montant, pour que la file se forme
    dans `cpe` sous une AQM
  - C : sur l'interface `{dev}` de `cpe`, un peu au-dessus du débit montant, pour que la ligne reste pleine
  - D : sur `laptop`, avec des tampons TCP plus grands

  Réponse : @@{{sqm_where:>A|B|C|D}}@@
""",
    """
**Solution.** {dsl_rtt} ms, about {loaded} ms (the median sits a little lower: TCP lets the buffer empty
by a third after each loss), {buf_kb} KB, **B**. Evaluation: `sqm_idle_rtt` (1 point, within 10 % + 3 ms),
`sqm_loaded_rtt` (2 points, between {loaded_lo} and {loaded_hi} ms), `sqm_buffer` (1 point, within 35 %),
`sqm_where` (1 point, instructor's evaluation only).
""": """
**Solution.** {dsl_rtt} ms, environ {loaded} ms (la médiane est un peu plus basse : TCP laisse le tampon se
vider d'un tiers après chaque perte), {buf_kb} ko, **B**. Évaluation : `sqm_idle_rtt` (1 point, à 10 % +
3 ms près), `sqm_loaded_rtt` (2 points, entre {loaded_lo} et {loaded_hi} ms), `sqm_buffer` (1 point, à
35 % près), `sqm_where` (1 point, évaluation de l'enseignant seulement).
""",
    "idle RTT laptop → speedtest": "RTT à vide laptop → speedtest",
    "RTT under upload load (bufferbloat)": "RTT sous charge montante (bufferbloat)",
    "size of the upload buffer of the modem": "taille du tampon montant du modem",
    "where and how to shape the upload": "où et comment réguler le sens montant",
    "cpe {dev}: a shaper between {sqm_lo} and {sqm_hi} % of {U} Mbit/s": "cpe {dev} : un régulateur de débit entre {sqm_lo} et {sqm_hi} % de {U} Mbit/s",
    "cpe {dev}: an AQM queue (cake, fq_codel, codel, fq_pie)": "cpe {dev} : une file AQM (cake, fq_codel, codel, fq_pie)",
    "measured RTT under upload load ≤ {base} + {lat} ms (measured: {m} ms)": "RTT mesuré sous charge montante ≤ {base} + {lat} ms (mesuré : {m} ms)",
    "measured upload ≥ {gp_min} % of {GU} Mbit/s (measured: {m} Mbit/s)": "envoi mesuré ≥ {gp_min} % de {GU} Mbit/s (mesuré : {m} Mbit/s)",
    "bonus: download through an ifb, shaped with an AQM: RTT under load ≤ {base} + {lat} ms "
                           "and ≥ {gpd_min} % of {GD} Mbit/s (measured: {m} ms, {r} Mbit/s)": "bonus : sens descendant par une ifb, régulé avec une AQM : RTT sous charge ≤ {base} + {lat} ms et ≥ {gpd_min} % de {GD} Mbit/s (mesuré : {m} ms, {r} Mbit/s)",
}}
