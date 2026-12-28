"""IPv6 routing lab with FRR (ospf6d, bgpd): OSPFv3 and BGP over IPv6.

The network is IPv6 only (no IPv4 address anywhere: FRR cannot derive a router-id, the students
set it).  Eight independent sites, one per part (completing a part gives all its points whatever
the others):

- ``o1``: three routers in a triangle and two hosts; OSPFv3 in one area (router-ids, passive LANs,
  a cost that moves the traffic);
- ``o2``: OSPFv3 in two areas: a backbone router that redistributes an outside LAN (ASBR), an ABR
  that summarises area 1 (one /62) and makes it a stub area, an internal router of area 1;
- ``eb``: eBGP / MP-BGP between the students' router (AS 65010) and a given ISP;
- ``ib``: a line of three routers of AS 65020 with OSPFv3 given and the eBGP session of the border
  router given; the students build the iBGP full mesh between loopbacks, with next-hop-self;
- ``po``: AS 65030 with two given ISPs and a given "Internet"; the sessions are given with permit-all
  route-maps; the students set local-preference, AS-path prepend, no transit, bogon filtering;
- ``fix``: a small AS shipped with four faults (MTU mismatch, duplicate router-id, BGP neighbour not
  activated in the IPv6 family, network without route in the RIB);
- ``un`` (bonus): BGP unnumbered on a link without global address;
- ``au`` (bonus): OSPFv3 with the RFC 7166 authentication trailer against a given router.

Every interface has a fixed MAC (EUI-64 link-local addresses known at generation time: the typed
link-local answers have static cheat answers).  Grading reads the json output of vtysh (lib/frr.py),
``ip -j -6 route`` and real pings.  The states ``solve_<part>`` apply the reference solution of one
part, ``final`` all of them.  Facts verified on FRR 9.1.3: memory note frr-ospf6-bgp6-facts; the lab
reaches full marks on the FRR 10.3 of the Debian 13 ``routing-frr`` image (now ``netdev13``) too (2026-11-19).
"""
import json
import random
import re
from dataclasses import dataclass
from ipaddress import IPv6Address, IPv6Interface, IPv6Network, ip_network
from typing import Dict, List

import utils
from SRE import params
from SRE.common import TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv6networks, random_mac_address
from net_config import NetConfigEntry, set_net_config_entry, set_ipv6_forward
from ping import eval_ping
from ipv6 import link_local_from_mac, parse_ipv6, same_ipv6
from frr import (
    bgp_best_path, get_bgp_advertised_routes, get_bgp_neighbor, get_bgp_routes, get_bgp_summary,
    get_frr_running_config, get_kernel_routes, get_ospf6_info, get_ospf6_interfaces, get_ospf6_neighbors,
    get_ospf6_routes, is_bgp_protocol, is_ospf_protocol, neighbor_is_full,
)

default_language = 'fr'
tr = make_tr(default_language)

title = tr("OSPFv3 et BGP : routage IPv6", en="OSPFv3 and BGP: IPv6 routing", de="OSPFv3 und BGP: IPv6-Routing")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 120
eval_before_exit = True
record_sessions = False
ipv6 = True

# ---------------------------------------------------------------------------
# topology
# ---------------------------------------------------------------------------

# Router interfaces in ethN order: the network of each.  Must match _TOPOLOGY.
ROUTER_IFACES = {
    'o1_r1': ['o1_lan1', 'o1_l12', 'o1_l13'],
    'o1_r2': ['o1_l12', 'o1_l23'],
    'o1_r3': ['o1_lan3', 'o1_l13', 'o1_l23'],
    'o2_r0': ['o2_ext', 'o2_l0'],
    'o2_abr': ['o2_l0', 'o2_l1'],
    'o2_r1': ['o2_l1', 'o2_lan1a', 'o2_lan1b'],
    'eb_r1': ['eb_lan', 'eb_link'],
    'eb_isp': ['eb_link', 'eb_srv_lan'],
    'ib_isp': ['ib_srv_lan', 'ib_link'],
    'ib_r1': ['ib_link', 'ib_l12'],
    'ib_r2': ['ib_l12', 'ib_l23'],
    'ib_r3': ['ib_l23', 'ib_lan'],
    'po_r1': ['po_lan', 'po_la', 'po_lb'],
    'po_ispa': ['po_la', 'po_ia'],
    'po_ispb': ['po_lb', 'po_ib'],
    'po_inet': ['po_ia', 'po_ib', 'po_srv_lan'],
    'fix_r1': ['fix_link', 'fix_l12'],
    'fix_r2': ['fix_l12', 'fix_lan'],
    'fix_isp': ['fix_link', 'fix_srv_lan'],
    'un_r1': ['un_link'],
    'un_r2': ['un_link'],
    'au_r1': ['au_link'],
    'au_r2': ['au_link'],
}
# Hosts (one interface, eth0): their network and the router of their default route
HOSTS = {
    'o1_h1': ('o1_lan1', 'o1_r1'),
    'o1_h3': ('o1_lan3', 'o1_r3'),
    'o2_h1': ('o2_lan1a', 'o2_r1'),
    'o2_srv': ('o2_ext', 'o2_r0'),
    'eb_h': ('eb_lan', 'eb_r1'),
    'eb_srv': ('eb_srv_lan', 'eb_isp'),
    'ib_h': ('ib_lan', 'ib_r3'),
    'ib_srv': ('ib_srv_lan', 'ib_isp'),
    'po_h': ('po_lan', 'po_r1'),
    'po_srv': ('po_srv_lan', 'po_inet'),
    'fix_h': ('fix_lan', 'fix_r2'),
    'fix_srv': ('fix_srv_lan', 'fix_isp'),
}
# routers of the operators and given peers: configured by the lab, no terminal
OPERATORS = ('eb_isp', 'ib_isp', 'po_ispa', 'po_ispb', 'po_inet', 'fix_isp', 'un_r2', 'au_r2')
OSPF6_ROUTERS = ('o1_r1', 'o1_r2', 'o1_r3', 'o2_r0', 'o2_abr', 'o2_r1', 'ib_r1', 'ib_r2', 'ib_r3', 'fix_r1',
                 'fix_r2', 'au_r1', 'au_r2')
BGP_ROUTERS = ('eb_r1', 'eb_isp', 'ib_isp', 'ib_r1', 'ib_r2', 'ib_r3', 'po_r1', 'po_ispa', 'po_ispb', 'po_inet',
               'fix_r1', 'fix_isp', 'un_r1', 'un_r2')

_TOPOLOGY: Dict[str, Dict[str, int]] = {}
for _r, _nets in ROUTER_IFACES.items():
    for _i, _n in enumerate(_nets):
        _TOPOLOGY.setdefault(_n, {})[_r] = _i
for _h, (_n, _gw) in HOSTS.items():
    _TOPOLOGY.setdefault(_n, {})[_h] = 0
MACHINES = list(ROUTER_IFACES) + list(HOSTS)

SITE_COLORS = {'o1': 'lightblue', 'o2': 'khaki', 'eb': 'palegreen', 'ib': 'lightpink', 'po': 'plum',
               'fix': 'lightsalmon', 'un': 'lightcyan', 'au': 'wheat'}

# ---------------------------------------------------------------------------
# addressing: one /32 of 3fff::/20 (RFC 9637, documentation) per instance; one /48 per AS or
# site (its third group: BLOCKS), one /64 per network (NET6_PLAN: block, subnet number)
# ---------------------------------------------------------------------------

DOC_SPACE = IPv6Network('3fff::/20')
BLOCKS = {
    'o1': 0x100, 'o2': 0x200, 'eb': 0x300, 'eb_isp': 0x310, 'ib': 0x400, 'ib_isp': 0x410,
    'po': 0x500, 'po_ispa': 0x510, 'po_ispb': 0x520, 'po_inet': 0x530, 'fix': 0x600, 'fix_isp': 0x610,
    'un': 0x700, 'au': 0x800,
}
NET6_PLAN = {
    'o1_lan1': ('o1', 0x1), 'o1_lan3': ('o1', 0x3), 'o1_l12': ('o1', 0x12), 'o1_l13': ('o1', 0x13),
    'o1_l23': ('o1', 0x23),
    # area 1 of o2 (l1, lan1a, lan1b): O2_AREA1_NETS, one /62: o2:10::/62
    'o2_ext': ('o2', 0xe0), 'o2_l0': ('o2', 0x1), 'o2_l1': ('o2', 0x10), 'o2_lan1a': ('o2', 0x11),
    'o2_lan1b': ('o2', 0x12),
    'eb_lan': ('eb', 0x1), 'eb_link': ('eb_isp', 0xc1), 'eb_srv_lan': ('eb_isp', 0x1),
    'ib_lan': ('ib', 0x1), 'ib_l12': ('ib', 0x12), 'ib_l23': ('ib', 0x23), 'ib_link': ('ib_isp', 0xc1),
    'ib_srv_lan': ('ib_isp', 0x1),
    'po_lan': ('po', 0x1), 'po_la': ('po_ispa', 0xc1), 'po_lb': ('po_ispb', 0xc1), 'po_ia': ('po_inet', 0xa),
    'po_ib': ('po_inet', 0xb), 'po_srv_lan': ('po_inet', 0x1),
    'fix_lan': ('fix', 0x1), 'fix_l12': ('fix', 0x12), 'fix_link': ('fix_isp', 0xc1), 'fix_srv_lan': ('fix_isp', 0x1),
    'au_link': ('au', 0x1),
    # un_link: no global address (link-local only: BGP unnumbered)
}
O2_AREA1_NETS = ('o2_l1', 'o2_lan1a', 'o2_lan1b')     # the longest prefix holding the three = the range of area 1
LOOPBACK_SUBNET = 0xff           # loopbacks: <block>:ff::<n>/128
LOOPBACKS = {'ib_r1': ('ib', 1), 'ib_r2': ('ib', 2), 'ib_r3': ('ib', 3), 'un_r1': ('un', 1), 'un_r2': ('un', 2)}
# interface identifier of each router on its networks (the ISP side of a customer link is ::1)
ROUTER_IDS6 = {
    'o1_r1': 1, 'o1_r2': 2, 'o1_r3': 3, 'o2_r0': 1, 'o2_abr': 2, 'o2_r1': 3,
    'eb_isp': 1, 'eb_r1': 2, 'ib_isp': 1, 'ib_r1': 2, 'ib_r2': 3, 'ib_r3': 4,
    'po_ispa': 1, 'po_ispb': 1, 'po_inet': 2, 'po_r1': 2, 'fix_isp': 1, 'fix_r1': 2, 'fix_r2': 3,
    'au_r1': 1, 'au_r2': 2,
}
# po_ia / po_ib: the ISP is ::1, po_inet ::2 (ROUTER_IDS6 above)

# router-ids (32 bits, given): <site number>.0.0.<n>
ROUTER_ID = {
    'o1_r1': '1.0.0.1', 'o1_r2': '1.0.0.2', 'o1_r3': '1.0.0.3',
    'o2_r0': '2.0.0.1', 'o2_abr': '2.0.0.2', 'o2_r1': '2.0.0.3',
    'eb_r1': '3.0.0.1', 'eb_isp': '3.0.0.100',
    'ib_r1': '4.0.0.1', 'ib_r2': '4.0.0.2', 'ib_r3': '4.0.0.3', 'ib_isp': '4.0.0.100',
    'po_r1': '5.0.0.1', 'po_ispa': '5.0.0.101', 'po_ispb': '5.0.0.102', 'po_inet': '5.0.0.100',
    'fix_r1': '6.0.0.1', 'fix_r2': '6.0.0.2', 'fix_isp': '6.0.0.100',
    'un_r1': '7.0.0.1', 'un_r2': '7.0.0.2',
    'au_r1': '8.0.0.1', 'au_r2': '8.0.0.2',
}
STUDENT_ROUTERS = [r for r in ROUTER_IFACES if r not in OPERATORS]

AS_OF = {'eb_r1': 65010, 'eb_isp': 65100, 'ib_r1': 65020, 'ib_r2': 65020, 'ib_r3': 65020, 'ib_isp': 65200,
         'po_r1': 65030, 'po_ispa': 65110, 'po_ispb': 65120, 'po_inet': 65000, 'fix_r1': 65040, 'fix_isp': 65300,
         'un_r1': 65050, 'un_r2': 65051}

O1_COSTS = (30, 40, 50)
FIX_MTUS = (1400, 1420, 1450)
AUTH_ALGO = 'hmac-sha-256'
PREPEND_COUNT = 2                 # part 5: po_r1 prepends its AS twice towards ISP B
LOCAL_PREF = 200
BOGON_DOC = IPv6Network('2001:db8::/32')
GLOBAL_UNICAST = IPv6Network('2000::/3')
MAX_ACCEPTED_PREFIXLEN = 48
MAC_PREFIX = "02:53:52"           # locally administered addresses
# Creation-time sysctls (Kathara meta): EUI-64 link-local addresses whatever the host's defaults
SYSCTLS = ('net.ipv6.conf.default.addr_gen_mode=0', 'net.ipv6.conf.default.use_tempaddr=0',
           'net.ipv6.conf.all.use_tempaddr=0')
# A form answer picked from a short list is graded for the instructor only: shown in a
# self-evaluation, its grade would let a student try every choice. Typed answers count in both.
CHOICE_SCOPE = params.EXO_EVAL_SCOPE
# the reference states wait for the OSPFv3 adjacencies: a broadcast interface stays `Waiting`
# for a Dead interval (40 s) before its DR election
OSPF_WAIT = 50
BGP_WAIT = 15

FRR_DAEMONS = """# /etc/frr/daemons -- généré par le TP{note}
# (zebra, staticd et watchfrr démarrent toujours)
bgpd={bgpd}
ospfd=no
ospf6d={ospf6d}
ripd=no
ripngd=no
isisd=no
pimd=no
pim6d=no
ldpd=no
nhrpd=no
eigrpd=no
babeld=no
sharpd=no
pbrd=no
bfdd=no
fabricd=no
vrrpd=no
pathd=no

vtysh_enable=yes
zebra_options="  -A 127.0.0.1 -s 90000000"
mgmtd_options="  -A 127.0.0.1"
bgpd_options="   -A 127.0.0.1"
ospfd_options="  -A 127.0.0.1"
ospf6d_options=" -A ::1"
ripd_options="   -A 127.0.0.1"
ripngd_options=" -A ::1"
isisd_options="  -A 127.0.0.1"
pimd_options="   -A 127.0.0.1"
pim6d_options="  -A ::1"
ldpd_options="   -A 127.0.0.1"
nhrpd_options="  -A 127.0.0.1"
eigrpd_options=" -A 127.0.0.1"
babeld_options=" -A 127.0.0.1"
sharpd_options=" -A 127.0.0.1"
pbrd_options="   -A 127.0.0.1"
staticd_options="-A 127.0.0.1"
bfdd_options="   -A 127.0.0.1"
fabricd_options="-A 127.0.0.1"
vrrpd_options="  -A 127.0.0.1"
pathd_options="  -A 127.0.0.1"
"""

FRR_VTYSH_CONF = "service integrated-vtysh-config\n"


def site_of(machine: str) -> str:
    return machine.split('_', 1)[0]


def iface(router: str, net: str) -> str:
    """Name of the interface of *router* on *net* (``eth2``)."""
    return f"eth{ROUTER_IFACES[router].index(net)}"


def frr_daemons(router: str) -> str:
    ospf6d, bgpd = router in OSPF6_ROUTERS, router in BGP_ROUTERS
    note = " : " + " et ".join(name for name, on in (("ospf6d", ospf6d), ("bgpd", bgpd)) if on) + " activés"
    return FRR_DAEMONS.format(bgpd='yes' if bgpd else 'no', ospf6d='yes' if ospf6d else 'no', note=note)


def _subnet(block: IPv6Network, number: int, prefixlen: int = 64) -> IPv6Network:
    return IPv6Network((int(block.network_address) + (number << (128 - prefixlen)), prefixlen))


def _longest_common_prefix(networks) -> IPv6Network:
    """The longest prefix that contains every network of *networks*."""
    common = networks[0]
    while not all(n.subnet_of(common) for n in networks):
        common = common.supernet()
    return common


def _host(network: IPv6Network, identifier: int) -> IPv6Interface:
    return IPv6Interface((int(network.network_address) + identifier, network.prefixlen))


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    o1_cost: int = 0                # part 1: OSPFv3 cost of the link o1_l13 (both ends)
    fix_mtu: int = 0                # part 6: MTU of fix_r2's eth0 (the fault)
    au_key: str = ""                # bonus: key of the OSPFv3 authentication trailer
    au_key_id: int = 0

    @classmethod
    def generate(cls):
        data = cls()
        data.o1_cost = random.choice(O1_COSTS)
        data.fix_mtu = random.choice(FIX_MTUS)
        data.au_key = utils.random_password(12)     # letters and digits: typed as is in vtysh
        data.au_key_id = random.randint(1, 255)

        data.nets6.instance = random_ipv6networks(32, from_network=DOC_SPACE)[0]
        for name, number in BLOCKS.items():
            setattr(data.nets6, f"as_{name}", _subnet(data.nets6.instance, number, 48))
        for net, (block, number) in NET6_PLAN.items():
            setattr(data.nets6, net, _subnet(getattr(data.nets6, f"as_{block}"), number))
        data.nets6.o2_area1 = _longest_common_prefix([getattr(data.nets6, n) for n in O2_AREA1_NETS])
        for router, (block, number) in LOOPBACKS.items():
            loopbacks = _subnet(getattr(data.nets6, f"as_{block}"), LOOPBACK_SUBNET)
            setattr(data.ips6, f"{router}_lo", IPv6Interface((int(loopbacks.network_address) + number, 128)))
        for router, nets in ROUTER_IFACES.items():
            for net in nets:
                if net in NET6_PLAN:
                    setattr(data.ips6, f"{router}_{net}", _host(getattr(data.nets6, net), ROUTER_IDS6[router]))
        for host, (net, _gw) in HOSTS.items():
            setattr(data.ips6, host, _host(getattr(data.nets6, net), 0x100 + random.randint(1, 0xeff)))

        # part 5: what ISP B sends besides real routes (to be filtered by po_r1)
        data.nets6.junk_ula = random_ipv6networks(48, from_private_network=True)[0]
        data.nets6.junk_doc = random_ipv6networks(48, from_network=BOGON_DOC)[0]
        data.nets6.junk_long = _subnet(data.nets6.as_po_ispb, random.randint(0x100, 0xfff))

        # one fixed MAC per interface: the link-local addresses are known in advance
        keys = [f"{m}_{i}" for m in MACHINES for i in range(len(ROUTER_IFACES.get(m, [None])))]
        macs = random_mac_address(prefix=MAC_PREFIX, n=len(keys))
        for key, mac in zip(keys, random.sample(macs, len(macs))):
            setattr(data.macs, key, mac)
        return data


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


def _machine_spec(machine: str) -> dict:
    spec = {'image': sre_docker_image("netdev13"), 'color': SITE_COLORS[site_of(machine)], 'sysctls': SYSCTLS}
    if machine in ROUTER_IFACES:
        spec['shape'] = 'box'
    if machine in OPERATORS:
        spec['allow_connection'] = False
    return spec


class NetScheme(NetScheme0):
    _machine_specs = {m: _machine_spec(m) for m in MACHINES}
    # a network that joins two machines is a cable (each end sees the other one go down):
    # all of them but o2_lan1b (one machine)
    _network_specs = {net: {'mode': 'cable'} for net in _TOPOLOGY if net != 'o2_lan1b'}

    @property
    def _topology(self):
        macs = self.data.macs
        return {net: {m: (i, getattr(macs, f"{m}_{i}")) for m, i in members.items()}
                for net, members in _TOPOLOGY.items()}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        default6 = IPv6Network("::/0")

        self.net_config: Dict[str, NetConfigEntry] = {}
        for r, nets in ROUTER_IFACES.items():
            self.net_config[r] = [([getattr(d.ips6, f"{r}_{net}")] if net in NET6_PLAN else [], []) for net in nets]
        for h, (net, gw) in HOSTS.items():
            self.net_config[h] = [([getattr(d.ips6, h)], [(default6, getattr(d.ips6, f"{gw}_{net}").ip)])]

        # /etc/hosts: every router interface gets rX-ethN, the first one also rX
        lines = []
        for r, nets in ROUTER_IFACES.items():
            named = False
            for i, net in enumerate(nets):
                if net not in NET6_PLAN:
                    continue
                names = f"{r}-eth{i}" if named else f"{r}\t{r}-eth{i}"
                named = True
                lines.append(f"{getattr(d.ips6, f'{r}_{net}').ip}\t{names}")
        for r in LOOPBACKS:
            lines.append(f"{self.lo(r)}\t{r}-lo" + ("" if r not in ('un_r1', 'un_r2') else f"\t{r}"))
        for h in HOSTS:
            lines.append(f"{getattr(d.ips6, h).ip}\t{h}")
        self.hosts_content = "\n".join(lines) + "\n"

        self.informations = self._informations()

    # -- addresses ---------------------------------------------------------------

    def addr(self, router: str, net: str) -> IPv6Address:
        """Global address (without prefix) of *router* on *net*."""
        return getattr(self.data.ips6, f"{router}_{net}").ip

    def lo(self, router: str) -> IPv6Address:
        return getattr(self.data.ips6, f"{router}_lo").ip

    def block(self, name: str) -> IPv6Network:
        """The /48 of an AS or site (``'eb'``, ``'po_ispa'``...)."""
        return getattr(self.data.nets6, f"as_{name}")

    def net(self, name: str) -> IPv6Network:
        return getattr(self.data.nets6, name)

    def ll(self, machine: str, net: str) -> IPv6Address:
        """Link-local address of the interface of *machine* on *net* (EUI-64 of its fixed MAC)."""
        index = ROUTER_IFACES[machine].index(net) if machine in ROUTER_IFACES else 0
        return link_local_from_mac(getattr(self.data.macs, f"{machine}_{index}"))

    # -- course ------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Sommaire**\n") + info_toc()
            + info_subtitle(tr("IPv6 et le routage dynamique"), tag="ipv6-routing")
            + tr("""
Les protocoles de routage d'IPv6 reprennent ceux d'IPv4 (OSPF, BGP, RIP, IS-IS), avec quelques
changements qui se voient dès les premières commandes :

- **Les routeurs se parlent en adresses link-local** (`fe80::/10`). Chaque interface en a une,
  construite à partir de son adresse MAC (EUI-64) ou au hasard, toujours présente même sans
  adresse globale. Un routeur OSPFv3 émet ses paquets depuis sa link-local, et le **prochain
  saut** d'une route apprise est une link-local, qui n'a de sens qu'avec l'interface :
  `via fe80::53:52ff:fe12:3456 dev eth1`. Une renumérotation des préfixes globaux ne casse donc
  pas le routage.
- **Le router-id reste un nombre de 32 bits**, écrit comme une adresse IPv4 (`1.0.0.1`), en
  OSPFv3 comme en BGP. Il identifie le routeur, il n'est pas une adresse. FRR le prend d'habitude
  dans les adresses IPv4 du routeur ; sur un routeur **purement IPv6** il n'y en a pas : il faut
  le configurer à la main (`ospf6 router-id`, `bgp router-id`), unique dans le domaine. Sans
  router-id, OSPFv3 tourne avec `0.0.0.0` : deux routeurs laissés ainsi ont le même identifiant et ne
  deviennent pas voisins. Une session BGP, elle, ne s'établit pas.
- **Multicast** : OSPFv3 envoie ses *Hello* à `ff02::5` (*AllSPFRouters*) et le DR et le BDR
  écoutent aussi `ff02::6` (*AllDRouters*), à portée lien.
- Les routeurs doivent relayer les paquets IPv6 : `net.ipv6.conf.all.forwarding=1` (déjà actif
  sur les routeurs du TP).

**Plan d'adressage.** Les adresses du TP sont prises dans `3fff::/20`, le bloc réservé à la
documentation par la RFC 9637 (2024), qui joue ici le rôle de l'espace public : en vrai, il faut
le filtrer comme `2001:db8::/32`. L'usage est d'attribuer un **/48 par site** (ou par
organisation), un **/64 par réseau** (même un lien entre deux routeurs, par simplicité) et un
**/128 par adresse de bouclage**.
""")
            + info_subtitle(tr("OSPFv3"), tag="ospfv3")
            + tr("""
OSPFv3 (RFC 5340) est OSPF pour IPv6 : même algorithme (chaque routeur connaît la carte de sa
zone et calcule les plus courts chemins avec Dijkstra), mêmes zones, mêmes états de voisinage.
Ce qui change :

| | OSPFv2 (IPv4) | OSPFv3 (IPv6) |
|---|---|---|
| transport | IPv4, protocole 89 | IPv6, en-tête suivant 89, source link-local |
| fonctionne | par sous-réseau | par lien (plusieurs préfixes par lien possibles) |
| voisin identifié par | son adresse sur le réseau partagé | son router-id |
| adresses dans les LSA Router / Network | oui | non : des LSA à part portent les préfixes |
| authentification | dans l'en-tête | IPsec ou *trailer* (section @@ref:ospfv3-auth@@) |
| plusieurs instances par lien | non | oui (*Instance ID*) |

**Les LSA.** OSPFv3 sépare la **topologie** (qui est relié à qui) des **préfixes** : un
changement d'adresse ne relance pas le calcul de la topologie.

| type | nom | portée | contenu |
|------|-----|--------|---------|
| 0x2001 | Router-LSA | zone | les liens du routeur (voisins, réseaux de transit), ses bits B (ABR) et E (ASBR) |
| 0x2002 | Network-LSA | zone | émise par le DR : les routeurs attachés au réseau |
| 0x2003 | Inter-Area-Prefix-LSA | zone | émise par un ABR : un préfixe d'une autre zone |
| 0x2004 | Inter-Area-Router-LSA | zone | émise par un ABR : un ASBR d'une autre zone |
| 0x4005 | AS-External-LSA | domaine | émise par un ASBR : une route externe |
| 0x2007 | NSSA-LSA | zone | route externe dans une zone NSSA |
| 0x0008 | Link-LSA | lien | la link-local du routeur et les préfixes qu'il a sur ce lien |
| 0x2009 | Intra-Area-Prefix-LSA | zone | les préfixes d'un routeur ou d'un réseau de transit de la zone |

**Voisinage.** Deux routeurs deviennent voisins s'ils sont d'accord sur la zone, les intervalles
*Hello* / *Dead* (10 s / 40 s par défaut), le type de zone et l'*Instance ID*. Les états
successifs : `Down`, `Init` (j'entends l'autre, il ne m'a pas encore cité), `2-Way` (`Twoway` :
on se voit tous les deux), puis, pour les routeurs qui doivent synchroniser leurs bases,
`ExStart` (négociation de l'échange), `Exchange` (description des bases, paquets DD), `Loading`
(demande des LSA manquantes) et `Full`. Les paquets DD portent le **MTU** de l'interface : un
voisin dont le MTU diffère est refusé et le voisinage reste bloqué en `ExStart` / `Exchange`
(sauf `ipv6 ospf6 mtu-ignore` des deux côtés).

**DR et BDR.** Sur un réseau multipoint (type `BROADCAST`, celui des interfaces Ethernet), les
routeurs élisent un routeur désigné (DR) et un secours (BDR), avec qui seuls ils forment un
voisinage `Full` ; avant l'élection, une interface reste dans l'état `Waiting` pendant un
intervalle *Dead* (40 s). Sur un lien entre deux routeurs, `ipv6 ospf6 network point-to-point`
supprime l'élection et l'attente.

**Coût.** Chaque interface a un coût (par défaut la bande passante de référence divisée par
celle de l'interface : **10** sur les interfaces du TP) ; le coût d'un chemin est la somme des
coûts des interfaces de **sortie** traversées, et chaque routeur calcule ses chemins seul : pour
un trajet symétrique, il faut le même coût aux deux bouts d'un lien.

**Interface passive.** Une interface passive est annoncée (son préfixe est dans les LSA) mais
n'envoie pas de *Hello* : c'est ce qu'on veut sur un réseau d'hôtes, où aucun routeur ne doit
s'inviter.
""")
            + info_subtitle(tr("Zones, ABR, résumés, zones terminales"), level=2, tag="ospfv3-areas")
            + tr("""
Un domaine OSPF se découpe en **zones** autour de la zone **0** (*backbone*) : chaque zone ne
connaît le détail que de sa propre topologie, ce qui limite la taille des bases et le coût des
calculs. Un **ABR** (*Area Border Router*) a des interfaces dans la zone 0 et dans une autre
zone ; il résume chaque zone pour les autres avec des **Inter-Area-Prefix-LSA** (un préfixe et
un coût, sans topologie).

- **Résumé** : `area 1 range 3fff:x:y:40::/61` sur l'ABR remplace, dans les autres zones, tous
  les préfixes de la zone 1 compris dans ce /61 par **une seule** Inter-Area-Prefix-LSA. Pour que
  le résumé marche, le plan d'adressage doit le permettre : tous les réseaux de la zone dans un
  même bloc. Le préfixe le plus long qui les contient garde les **bits** qu'ils ont en commun, pas
  seulement les chiffres : pour les /64 `3fff:x:y:41::`, `3fff:x:y:42::` et `3fff:x:y:45::`, le
  quatrième groupe commence par les douze bits de `004`, puis `1`, `2` et `5` s'écrivent `0001`,
  `0010` et `0101`, avec un seul premier bit commun : la longueur est 48 + 12 + 1 = 61.
- **Zone terminale** (*stub*) : une zone qui n'a qu'une sortie n'a pas besoin des routes
  externes (AS-External-LSA) : `area 1 stub`, sur **tous** les routeurs de la zone (le type de
  zone fait partie des conditions du voisinage), et l'ABR y injecte à la place une **route par
  défaut** (`::/0`, une Inter-Area-Prefix-LSA). `area 1 stub no-summary` (zone *totally stubby*,
  sur l'ABR) supprime aussi les préfixes des autres zones : il ne reste que la route par défaut.
- **NSSA** : une zone terminale qui a quand même son propre ASBR (NSSA-LSA, traduites en
  AS-External-LSA par l'ABR).
""")
            + info_subtitle(tr("Routes externes"), level=2, tag="ospfv3-external")
            + tr("""
Un routeur qui injecte dans OSPF des routes venues d'ailleurs (réseaux connectés hors OSPF,
routes statiques, BGP) est un **ASBR** (bit E de sa Router-LSA) ; chaque route devient une
**AS-External-LSA**, diffusée dans tout le domaine sauf les zones terminales.

- `redistribute connected` (ou `static`, `kernel`, `bgp`) dans `router ospf6` ;
- type de métrique : **E2** par défaut (le coût externe seul, le même partout), **E1** (coût
  externe + coût interne jusqu'à l'ASBR) avec `metric-type 1` ;
- `default-information originate` annonce une route par défaut externe si le routeur en a une ;
  avec `always`, même sans.

Dans `show ipv6 ospf6 route`, la deuxième colonne donne le type : `IA` (*intra-area*), `IE`
(*inter-area*), `E1`, `E2`.
""")
            + info_subtitle(tr("Authentification"), level=2, tag="ospfv3-auth")
            + tr("""
L'en-tête d'OSPFv3 n'a plus de champ d'authentification : la RFC 5340 comptait sur **IPsec**
(AH ou ESP, RFC 4552), lourd à déployer. La **RFC 7166** ajoute un **trailer d'authentification**
à la fin des paquets OSPFv3 : un identifiant de clé (*key ID*), un numéro de séquence (contre le
rejeu) et un HMAC du paquet (SHA-1, SHA-256, SHA-384, SHA-512) calculé avec une clé partagée.

Avec FRR, sur chaque interface du lien :

```
interface eth0
 ipv6 ospf6 authentication key-id 7 hash-algo hmac-sha-256 key UneCleSecrete
```

(ou `ipv6 ospf6 authentication keychain NOM` avec un trousseau de clés). Un routeur qui exige
le trailer **ignore** les paquets sans trailer ou mal signés : le voisinage ne se forme pas, ou
tombe au bout de l'intervalle *Dead*. `show ipv6 ospf6 interface` montre le type
d'authentification et le nombre de paquets rejetés. La clé est en clair dans la configuration.
""")
            + info_subtitle(tr("OSPFv3 avec FRR"), tag="frr-ospf6")
            + tr("""
Le démon d'OSPFv3 est **`ospf6d`** (activé dans `/etc/frr/daemons` sur les routeurs qui en ont
besoin). On le configure dans `vtysh`, comme le reste de FRR : `configure terminal`, les
commandes, `end`, puis `write` pour enregistrer.

```
router ospf6
 ospf6 router-id 1.0.0.1
 area 1 stub
 area 1 range 3fff:x:y:40::/61
 redistribute connected
 default-information originate always
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 passive
 ipv6 ospf6 cost 40
 ipv6 ospf6 network point-to-point
exit
```

Une interface entre dans OSPFv3 par `ipv6 ospf6 area N` **dans son bloc `interface`** (il n'y a
pas de commande `network` comme en OSPFv2 : OSPFv3 annonce tous les préfixes de l'interface).
**Un changement de router-id ne prend effet qu'après `clear ipv6 ospf6 process`.**

| commande | ce qu'elle montre |
|----------|-------------------|
| `show ipv6 ospf6` | router-id, zones (et leur type), interfaces de chaque zone |
| `show ipv6 ospf6 interface [ethX]` | zone, coût, état (DR, BDR, `Waiting`...), passive, MTU, authentification |
| `show ipv6 ospf6 neighbor` | voisins (par router-id), état, interface |
| `show ipv6 ospf6 database` | la base de LSA (`Rtr`, `Net`, `INP` = Intra-Area-Prefix, `IAP` = Inter-Area-Prefix, `ASE`, `Lnk`) |
| `show ipv6 ospf6 route` | les routes calculées, avec leur type et leur prochain saut |
| `show ipv6 ospf6 border-routers` | les ABR (bit B) et ASBR (bit E) connus |
| `show ipv6 route` | la table de routage de zebra (`O` = OSPFv3, `B` = BGP, `C` = connecté) |

La plupart des `show` acceptent `json` en dernier mot.
""")
            + info_subtitle(tr("BGP multiprotocole"), tag="mpbgp")
            + tr("""
BGP-4 ne transportait que des préfixes IPv4. Les **extensions multiprotocoles** (MP-BGP,
RFC 4760) lui font transporter d'autres familles d'adresses, chacune repérée par un couple
**AFI / SAFI** (*Address Family Identifier* / *Subsequent AFI*) :

| AFI / SAFI | famille |
|-----------|---------|
| 1 / 1 | IPv4 unicast |
| 2 / 1 | IPv6 unicast |
| 1 / 2, 2 / 2 | IPv4, IPv6 multicast (RPF) |
| 1 / 128, 2 / 128 | VPN IPv4, VPN IPv6 (MPLS L3VPN) |
| 25 / 70 | EVPN |

- À l'ouverture de la session, chaque routeur annonce dans son OPEN la capacité
  *Multiprotocol* pour chaque famille qu'il veut échanger ; une famille n'est échangée que si les
  deux l'annoncent.
- Les préfixes d'une autre famille qu'IPv4 voyagent dans l'attribut **MP_REACH_NLRI** (type 14 :
  AFI, SAFI, **prochain saut**, préfixes), leurs retraits dans **MP_UNREACH_NLRI** (type 15) ;
  les champs NLRI et NEXT_HOP de BGP-4 ne servent qu'à IPv4.
- **Le prochain saut IPv6** (RFC 2545) est une adresse globale, suivie de la **link-local** du
  routeur quand le voisin est sur le même lien (32 octets en tout). Le routeur qui reçoit la
  route installe la link-local dans le noyau : `via fe80::… dev eth1`.
- La **famille est indépendante du transport** : une session TCP sur IPv6 peut transporter des
  préfixes IPv4 et inversement.

**Avec FRR**, une famille se configure dans un bloc `address-family`. Par défaut, chaque voisin
est activé en IPv4 unicast seulement : sur un réseau IPv6, on désactive ce défaut avec
`no bgp default ipv4-unicast` et on **active** chaque voisin dans la famille IPv6 :

```
router bgp 65010
 bgp router-id 3.0.0.1
 no bgp default ipv4-unicast
 neighbor 3fff:x:y:c1::1 remote-as 65100
 address-family ipv6 unicast
  network 3fff:x:300::/48
  neighbor 3fff:x:y:c1::1 activate
  neighbor 3fff:x:y:c1::1 route-map ALL in
  neighbor 3fff:x:y:c1::1 route-map ALL out
 exit-address-family
exit
```

Un voisin activé dans **aucune** famille reste `Idle` : la session ne démarre même pas.
""")
            + info_subtitle(tr("eBGP"), level=2, tag="ebgp")
            + tr("""
- La session eBGP se monte en général entre les adresses des deux routeurs sur le lien qui les
  relie (TTL 1 par défaut).
- **RFC 8212** : FRR n'échange rien avec un voisin eBGP tant qu'il n'a pas de politique en
  entrée et en sortie (état `(Policy)` dans `show bgp ipv6 unicast summary`). Une politique
  « tout accepter » suffit : `route-map ALL permit 10`, appliquée en `in` et en `out`.
- **`network P`** annonce le préfixe P **s'il est dans la table de routage** (*import-check*).
  Pour annoncer son /48 alors qu'on n'a que des /64, on installe une route vers le trou noir :
  `ipv6 route 3fff:x:300::/48 blackhole` (les /64, plus précis, restent utilisés pour les
  paquets ; le /48 ne sert qu'aux adresses non attribuées). Un préfixe sans route apparaît dans
  `show bgp ipv6 unicast P` comme `inaccessible, import-check enabled` et n'est pas annoncé.
- On annonce son **agrégat** (/48), pas le détail de ses réseaux.
""")
            + info_subtitle(tr("iBGP"), level=2, tag="ibgp")
            + tr("""
Dans un AS qui a plusieurs routeurs BGP, ceux-ci échangent les routes externes en **iBGP**
(même numéro d'AS des deux côtés). Trois règles en découlent :

- **Pas de relais iBGP → iBGP** : une route apprise d'un voisin iBGP n'est pas réannoncée à un
  autre voisin iBGP (l'AS_PATH ne change pas dans l'AS : rien ne détecterait une boucle). Chaque
  routeur doit donc avoir une session avec **chacun** des autres (**maillage complet** :
  n(n-1)/2 sessions pour n routeurs), ou passer par des **réflecteurs de routes**.
- **Sessions entre adresses de bouclage** : une adresse de bouclage (`/128` sur `lo`) ne tombe
  avec aucune interface ; tant que l'IGP (ici OSPFv3) trouve un chemin, la session tient.
  `neighbor X update-source lo` fait partir la session de la boucle locale. L'IGP doit annoncer
  les adresses de bouclage.
- **Le prochain saut ne change pas en iBGP** : une route apprise en eBGP est transmise en iBGP
  avec le prochain saut d'origine (l'adresse du voisin externe, sur un lien que l'IGP ne connaît
  souvent pas). **`next-hop-self`** sur le routeur de bordure remplace ce prochain saut par sa
  propre adresse (celle de `update-source`, donc sa boucle), que tous les routeurs savent
  joindre.

L'IGP ne transporte que les préfixes internes (liens, boucles, réseaux d'hôtes), jamais la
table Internet : **tout routeur traversé par le trafic vers l'extérieur doit connaître les routes
externes**, donc parler BGP, même s'il n'a aucun voisin externe.
""")
            + info_subtitle(tr("Politiques de routage"), level=2, tag="policies")
            + tr("""
**Choix du meilleur chemin** (pour un même préfixe, FRR compare les chemins dans cet ordre et
s'arrête au premier critère qui les départage) :

1. le plus grand **weight** (local au routeur, propre à FRR / Cisco) ;
2. la plus grande **local-preference** (100 par défaut ; transmise en iBGP, commune à tout l'AS) ;
3. une route d'origine locale (`network`, `redistribute`, agrégat) ;
4. l'**AS_PATH le plus court** ;
5. l'origine (IGP < EGP < incomplete) ;
6. le plus petit **MED** (comparé seulement entre chemins venant du même AS voisin) ;
7. eBGP plutôt qu'iBGP ;
8. le plus petit coût IGP jusqu'au prochain saut ;
9. le chemin le plus ancien, puis le plus petit router-id...

**Leviers.** Pour choisir par où **sort** le trafic, on agit sur les routes **reçues** :
`set local-preference 200` sur celles d'un fournisseur fait préférer ce fournisseur par tout
l'AS. Pour influencer par où le trafic **entre**, on agit sur ses **annonces** : `set as-path
prepend 65030 65030` rallonge l'AS_PATH annoncé à un fournisseur, et le reste de l'Internet
préfère alors l'autre chemin (le MED, lui, ne s'adresse qu'aux routeurs d'un même AS voisin).

**Listes de préfixes IPv6** : `ipv6 prefix-list NOM seq N permit|deny PRÉFIXE [ge X] [le Y]`
(un préfixe correspond s'il est dans PRÉFIXE et si sa longueur est entre `ge` et `le` ; sans
`ge` ni `le`, il doit être exactement PRÉFIXE ; refus implicite à la fin). Une **route-map** est
une suite d'entrées numérotées `permit` / `deny`, chacune avec ses conditions (`match ipv6
address prefix-list NOM`) et ses actions (`set ...`) ; une route qui ne correspond à aucune
entrée est refusée. Une route-map s'applique à un voisin dans sa famille :
`neighbor X route-map NOM in|out`. Après une modification, `clear bgp ipv6 unicast * soft`
(ou `clear bgp ipv6 unicast X soft in|out`) fait réévaluer les routes sans couper la session.

**Filtrer ce qu'on reçoit.** On n'accepte pas les **bogons**, ces préfixes qui n'ont rien à
faire sur l'Internet : adresses uniques locales `fc00::/7`, documentation `2001:db8::/32` (et
`3fff::/20`), link-local `fe80::/10`, multicast `ff00::/8`, et en général tout ce qui n'est pas
dans l'espace unicast global `2000::/3`. On refuse aussi les préfixes **trop longs** : l'usage
est de ne pas accepter plus précis qu'un **/48** en IPv6 (`le 48`), pour limiter la taille de la
table et les détournements par préfixe plus spécifique.

**Ne pas devenir un AS de transit.** Un client relié à deux fournisseurs ne doit annoncer à
chacun que **ses propres préfixes** : s'il réannonce à B les routes apprises de A, B peut faire
passer par lui le trafic destiné à A. Un filtre en sortie qui n'autorise que son /48 l'empêche.
""")
            + info_subtitle(tr("BGP sans adresse (unnumbered)"), level=2, tag="unnumbered")
            + tr("""
Puisque chaque interface IPv6 a une link-local, deux routeurs voisins peuvent monter leur
session BGP **sans aucune adresse globale sur le lien** : c'est le BGP *unnumbered*, très
utilisé dans les centres de données.

```
router bgp 65050
 bgp router-id 7.0.0.1
 no bgp default ipv4-unicast
 neighbor eth0 interface remote-as external
 address-family ipv6 unicast
  neighbor eth0 activate
  ...
```

- `neighbor eth0 interface` : le voisin est désigné par l'interface ; FRR apprend son adresse
  link-local par les annonces de routeur (RA) que zebra active sur cette interface ;
- `remote-as external` (ou `internal`) : n'importe quel AS autre que le sien (ou le même), sans
  avoir à le connaître ;
- la session et les prochains sauts sont des link-local ; dans `show bgp ipv6 unicast summary`,
  le voisin s'appelle `eth0`.

Le même mécanisme permet, avec l'extension *extended next hop* (RFC 8950), d'annoncer des
préfixes **IPv4** avec un prochain saut IPv6 : un cœur de réseau sans aucune adresse IPv4.
""")
            + info_subtitle(tr("BGP avec FRR"), tag="frr-bgp")
            + tr("""
Le démon BGP est **`bgpd`**. Les commandes utiles, dans `vtysh` :

| commande | ce qu'elle montre |
|----------|-------------------|
| `show bgp ipv6 unicast summary` | les voisins actifs en IPv6 : état (`Established`, `Active`, `Idle`...), `(Policy)`, préfixes reçus / envoyés |
| `show bgp summary` | toutes les familles |
| `show bgp neighbors X` | le détail d'une session : familles négociées, temporisateurs, politiques, prochains sauts envoyés |
| `show bgp ipv6 unicast` | la table BGP : `*` valide, `>` meilleur, `i` appris en iBGP, prochain saut, AS_PATH |
| `show bgp ipv6 unicast P` | les chemins de P en détail (prochains sauts global et link-local, attributs, raison du choix) |
| `show bgp ipv6 unicast neighbors X advertised-routes` | ce qui est annoncé à X, après la politique de sortie |
| `show bgp ipv6 unicast neighbors X routes` | ce qui est accepté de X |
| `show ipv6 route` | la table de zebra (`B` = BGP) |

Dans le noyau (`ip -6 route`), les routes de bgpd ont `proto bgp`, celles d'ospf6d `proto ospf` ;
une route BGP apprise d'un voisin direct passe par sa link-local.
""")
            + info_subtitle(tr("Diagnostic"), tag="diagnostic")
            + tr("""
| symptôme | causes à vérifier |
|----------|-------------------|
| `show ipv6 ospf6` ne montre rien, ou un router-id `0.0.0.0` | `router ospf6` absent, pas de router-id sur un routeur sans IPv4, `ospf6d` non activé |
| aucun voisin OSPFv3 sur une interface | interface hors OSPFv3 (pas de `ipv6 ospf6 area`), passive, zones différentes, intervalles *Hello* / *Dead* différents, zone terminale d'un côté seulement, authentification d'un côté seulement ou clés différentes, **router-id identique** des deux côtés (`Duplicate Router-ID` dans `/var/log/frr/frr.log`) |
| voisin bloqué en `Init` | l'autre ne reçoit pas nos *Hello* (filtre) |
| voisin bloqué en `ExStart` / `Exchange` | **MTU différents** (`MTU mismatch` dans le journal) |
| voisin en `Twoway` depuis moins de 40 s | élection du DR en attente (`Waiting`) : patience |
| route OSPFv3 absente | interface d'origine hors OSPF, zone terminale (pas d'externes), résumé `range` |
| session BGP `Idle` | voisin activé dans aucune famille, `remote-as` faux, router-id absent |
| session BGP `Active` / `Connect` | pas de route vers le voisin, mauvaise adresse, TCP 179 filtré, `update-source` d'un seul côté |
| session `Established` mais `(Policy)` | voisin eBGP sans route-map en entrée et en sortie (RFC 8212) |
| préfixe non annoncé | pas de route exacte dans la RIB (*import-check*), filtre de sortie |
| route BGP présente mais `inaccessible` | prochain saut inconnu de l'IGP (`next-hop-self` manquant) |
| les paquets se perdent au milieu de l'AS | un routeur traversé n'a pas les routes BGP |
""")
            + info_subtitle(tr("Outils"), tag="tools")
            + tr("""
- `ping o1_h3` ou `ping 3fff:…` (la commande `ping` traite IPv4 et IPv6), `ping -I <adresse
  source> <destination>` pour choisir la source (une adresse de bouclage par exemple) ;
- `traceroute -n <destination>` : les routeurs traversés ;
- `ip -6 route`, `ip -6 route get <destination>` (la route choisie : prochain saut et interface) ;
- `ip -6 neigh` (le cache des voisins : link-local et MAC), `ip -6 addr`, `ip link` (MTU) ;
- `tcpdump -ni eth0 ip6 proto 89` (OSPFv3), `tcpdump -ni eth0 tcp port 179` (BGP),
  `tcpdump -ni eth0 icmp6` ;
- les fichiers `/etc/hosts` contiennent les noms des machines et des interfaces des routeurs.
""")
        )

    # -- FRR configuration files -------------------------------------------------

    @staticmethod
    def _bgp_block(router: str, neighbors, networks=(), activate: bool = True) -> List[str]:
        """``router bgp`` of a given router; *neighbors*: ``[(peer, remote_as, description,
        route_map_in, route_map_out)]`` (a peer ``ethN`` is unnumbered)."""
        lines = [f"router bgp {AS_OF[router]}", f" bgp router-id {ROUTER_ID[router]}", " no bgp default ipv4-unicast"]
        for peer, remote_as, description, _in, _out in neighbors:
            if str(peer).startswith('eth'):
                lines.append(f" neighbor {peer} interface remote-as {remote_as}")
            else:
                lines.append(f" neighbor {peer} remote-as {remote_as}")
            if description:
                lines.append(f" neighbor {peer} description {description}")
        lines += [" !", " address-family ipv6 unicast"]
        lines += [f"  network {n}" for n in networks]
        for peer, _as, _description, route_map_in, route_map_out in neighbors:
            if activate:
                lines.append(f"  neighbor {peer} activate")
            if route_map_in:
                lines.append(f"  neighbor {peer} route-map {route_map_in} in")
            if route_map_out:
                lines.append(f"  neighbor {peer} route-map {route_map_out} out")
        return lines + [" exit-address-family", "exit", "!"]

    @staticmethod
    def _ospf6_block(router: str, router_lines=(), interfaces=()) -> List[str]:
        """``router ospf6`` + interface blocks; *interfaces*: ``[(ifname, [statements])]``."""
        lines = ["router ospf6", f" ospf6 router-id {ROUTER_ID[router]}"] + [f" {x}" for x in router_lines] + ["exit", "!"]
        for name, statements in interfaces:
            lines += [f"interface {name}"] + [f" {x}" for x in statements] + ["exit", "!"]
        return lines

    def _frr_conf(self, router: str) -> str:
        """Initial /etc/frr/frr.conf: empty on the students' routers of o1, o2, eb, un, au; the
        operators and given peers configured; ib and po partly given; fix broken."""
        d = self.data
        a, b = self.addr, self.block
        lines = ["!", "! FRRouting configuration file (initial state generated by the lab)", "!",
                 "frr defaults traditional", "log file /var/log/frr/frr.log", "!"]
        allow_all = ["route-map ALL permit 10", "exit", "!"]
        p2p_area0 = ["ipv6 ospf6 area 0", "ipv6 ospf6 network point-to-point"]
        if router == 'eb_isp':
            lines += [f"ipv6 route {b('eb_isp')} blackhole", "!"] + allow_all
            lines += self._bgp_block(router, [(a('eb_r1', 'eb_link'), AS_OF['eb_r1'], 'CUSTOMER', 'ALL', 'ALL')],
                                     [b('eb_isp')])
        elif router == 'ib_isp':
            lines += [f"ipv6 route {b('ib_isp')} blackhole", "!"] + allow_all
            lines += self._bgp_block(router, [(a('ib_r1', 'ib_link'), AS_OF['ib_r1'], 'CUSTOMER', 'ALL', 'ALL')],
                                     [b('ib_isp')])
        elif router == 'ib_r1':
            lines += [f"ipv6 route {b('ib')} blackhole", "!"] + allow_all
            lines += self._bgp_block(router, [(a('ib_isp', 'ib_link'), AS_OF['ib_isp'], 'ISP', 'ALL', 'ALL')], [b('ib')])
            lines += self._ospf6_block(router, interfaces=[('eth1', p2p_area0), ('lo', ["ipv6 ospf6 area 0"])])
        elif router == 'ib_r2':
            lines += self._ospf6_block(router, interfaces=[('eth0', p2p_area0), ('eth1', p2p_area0),
                                                           ('lo', ["ipv6 ospf6 area 0"])])
        elif router == 'ib_r3':
            lines += self._ospf6_block(router, interfaces=[('eth0', p2p_area0),
                                                           ('eth1', ["ipv6 ospf6 area 0", "ipv6 ospf6 passive"]),
                                                           ('lo', ["ipv6 ospf6 area 0"])])
        elif router == 'po_ispa':
            # ISP A prepends its own AS on every announcement: untouched, po_r1 prefers ISP B
            # towards the Internet and the Internet reaches po through ISP B
            lines += [f"ipv6 route {b('po_ispa')} blackhole", "!"] + allow_all
            lines += ["route-map PREPEND permit 10", f" set as-path prepend {AS_OF['po_ispa']}", "exit", "!"]
            lines += self._bgp_block(router, [(a('po_r1', 'po_la'), AS_OF['po_r1'], 'CUSTOMER', 'ALL', 'PREPEND'),
                                              (a('po_inet', 'po_ia'), AS_OF['po_inet'], 'INTERNET', 'ALL', 'PREPEND')],
                                     [b('po_ispa')])
        elif router == 'po_ispb':
            junk = [d.nets6.junk_ula, d.nets6.junk_doc, d.nets6.junk_long]
            lines += [f"ipv6 route {n} blackhole" for n in [b('po_ispb')] + junk] + ["!"] + allow_all
            lines += self._bgp_block(router, [(a('po_r1', 'po_lb'), AS_OF['po_r1'], 'CUSTOMER', 'ALL', 'ALL'),
                                              (a('po_inet', 'po_ib'), AS_OF['po_inet'], 'INTERNET', 'ALL', 'ALL')],
                                     [b('po_ispb')] + junk)
        elif router == 'po_inet':
            lines += [f"ipv6 route {b('po_inet')} blackhole", "!"] + allow_all
            lines += self._bgp_block(router, [(a('po_ispa', 'po_ia'), AS_OF['po_ispa'], 'ISP-A', 'ALL', 'ALL'),
                                              (a('po_ispb', 'po_ib'), AS_OF['po_ispb'], 'ISP-B', 'ALL', 'ALL')],
                                     [b('po_inet')])
        elif router == 'po_r1':
            lines += [f"ipv6 route {b('po')} blackhole", "!"]
            for name in ('ISPA-IN', 'ISPA-OUT', 'ISPB-IN', 'ISPB-OUT'):
                lines += [f"route-map {name} permit 10", "exit", "!"]
            lines += self._bgp_block(router, [(a('po_ispa', 'po_la'), AS_OF['po_ispa'], 'ISP-A', 'ISPA-IN', 'ISPA-OUT'),
                                              (a('po_ispb', 'po_lb'), AS_OF['po_ispb'], 'ISP-B', 'ISPB-IN', 'ISPB-OUT')],
                                     [b('po')])
        elif router == 'fix_isp':
            lines += [f"ipv6 route {b('fix_isp')} blackhole", "!"] + allow_all
            lines += self._bgp_block(router, [(a('fix_r1', 'fix_link'), AS_OF['fix_r1'], 'CUSTOMER', 'ALL', 'ALL')],
                                     [b('fix_isp')])
        elif router == 'fix_r1':
            # fault 3: the ISP is not activated in the IPv6 family; fault 4: no route for the /48
            lines += allow_all
            lines += self._bgp_block(router, [(a('fix_isp', 'fix_link'), AS_OF['fix_isp'], 'ISP', 'ALL', 'ALL')],
                                     [b('fix')], activate=False)
            lines += self._ospf6_block(router, ["default-information originate always"],
                                       [('eth1', ["ipv6 ospf6 area 0"])])
        elif router == 'fix_r2':
            # fault 2: the router-id of fix_r1 (fault 1, the MTU, is set by initial())
            lines += ["router ospf6", f" ospf6 router-id {ROUTER_ID['fix_r1']}", "exit", "!",
                      "interface eth0", " ipv6 ospf6 area 0", "exit", "!",
                      "interface eth1", " ipv6 ospf6 area 0", " ipv6 ospf6 passive", "exit", "!"]
        elif router == 'un_r2':
            lines += allow_all
            lines += self._bgp_block(router, [('eth0', 'external', None, 'ALL', 'ALL')], [f"{self.lo('un_r2')}/128"])
        elif router == 'au_r2':
            lines += self._ospf6_block(router, interfaces=[('eth0', [
                "ipv6 ospf6 area 0",
                f"ipv6 ospf6 authentication key-id {d.au_key_id} hash-algo {AUTH_ALGO} key {d.au_key}"])])
        return "\n".join(lines) + "\n"

    def _vtysh(self, machine: str, *cmds: str, step: int = 1, allow_error: bool = False):
        """Register a vtysh configuration session: configure terminal, cmds..., end, write."""
        args = " ".join(f'-c "{c}"' for c in ("configure terminal", *cmds, "end", "write"))
        self.cmd(machine, f"vtysh {args}", step=step, allow_error=allow_error)

    # -- reference solutions, one per part (texts shown by the instructor solutions) ------

    def ospf6_cmds(self, router: str, router_lines=(), interfaces=()) -> List[str]:
        """vtysh commands of an OSPFv3 configuration (see :meth:`_ospf6_block`)."""
        cmds = ["router ospf6", f"ospf6 router-id {ROUTER_ID[router]}", *router_lines, "exit"]
        for name, statements in interfaces:
            cmds += [f"interface {name}", *statements, "exit"]
        return cmds

    def solution_ospf(self) -> Dict[str, List[str]]:
        x = f"ipv6 ospf6 cost {self.data.o1_cost}"
        return {
            'o1_r1': self.ospf6_cmds('o1_r1', interfaces=[('eth0', ["ipv6 ospf6 area 0", "ipv6 ospf6 passive"]),
                                                         ('eth1', ["ipv6 ospf6 area 0"]),
                                                         ('eth2', ["ipv6 ospf6 area 0", x])]),
            'o1_r2': self.ospf6_cmds('o1_r2', interfaces=[('eth0', ["ipv6 ospf6 area 0"]),
                                                         ('eth1', ["ipv6 ospf6 area 0"])]),
            'o1_r3': self.ospf6_cmds('o1_r3', interfaces=[('eth0', ["ipv6 ospf6 area 0", "ipv6 ospf6 passive"]),
                                                         ('eth1', ["ipv6 ospf6 area 0", x]),
                                                         ('eth2', ["ipv6 ospf6 area 0"])]),
        }

    def area1_range(self) -> IPv6Network:
        """The range asked in part 2 (data.nets6.o2_area1 is a /60 in a project started before 2026-12-23)."""
        return _longest_common_prefix([self.net(n) for n in O2_AREA1_NETS])

    def solution_areas(self) -> Dict[str, List[str]]:
        area1 = self.area1_range()
        return {
            'o2_r0': self.ospf6_cmds('o2_r0', ["redistribute connected"], [('eth1', ["ipv6 ospf6 area 0"])]),
            'o2_abr': self.ospf6_cmds('o2_abr', ["area 1 stub", f"area 1 range {area1}"],
                                      [('eth0', ["ipv6 ospf6 area 0"]), ('eth1', ["ipv6 ospf6 area 1"])]),
            'o2_r1': self.ospf6_cmds('o2_r1', ["area 1 stub"],
                                     [('eth0', ["ipv6 ospf6 area 1"]),
                                      ('eth1', ["ipv6 ospf6 area 1", "ipv6 ospf6 passive"]),
                                      ('eth2', ["ipv6 ospf6 area 1", "ipv6 ospf6 passive"])]),
        }

    def solution_ebgp(self) -> Dict[str, List[str]]:
        isp, mine = self.addr('eb_isp', 'eb_link'), self.block('eb')
        return {'eb_r1': [
            f"ipv6 route {mine} blackhole", "route-map ALL permit 10", "exit",
            f"router bgp {AS_OF['eb_r1']}", f"bgp router-id {ROUTER_ID['eb_r1']}", "no bgp default ipv4-unicast",
            f"neighbor {isp} remote-as {AS_OF['eb_isp']}", "address-family ipv6 unicast", f"network {mine}",
            f"neighbor {isp} activate", f"neighbor {isp} route-map ALL in", f"neighbor {isp} route-map ALL out",
            "exit-address-family", "exit"]}

    def solution_ibgp(self) -> Dict[str, List[str]]:
        result = {}
        routers = ('ib_r1', 'ib_r2', 'ib_r3')
        for r in routers:
            peers = [self.lo(p) for p in routers if p != r]
            cmds = [f"router bgp {AS_OF[r]}"]
            if r != 'ib_r1':
                cmds += [f"bgp router-id {ROUTER_ID[r]}", "no bgp default ipv4-unicast"]
            for p in peers:
                cmds += [f"neighbor {p} remote-as {AS_OF[r]}", f"neighbor {p} update-source lo"]
            cmds.append("address-family ipv6 unicast")
            for p in peers:
                cmds.append(f"neighbor {p} activate")
                if r == 'ib_r1':
                    cmds.append(f"neighbor {p} next-hop-self")
            result[r] = cmds + ["exit-address-family", "exit"]
        return result

    def solution_policy(self) -> Dict[str, List[str]]:
        prepend = " ".join([str(AS_OF['po_r1'])] * PREPEND_COUNT)
        return {'po_r1': [
            f"ipv6 prefix-list BOGONS seq 5 deny {BOGON_DOC} le 128",
            f"ipv6 prefix-list BOGONS seq 10 permit {GLOBAL_UNICAST} le {MAX_ACCEPTED_PREFIXLEN}",
            f"ipv6 prefix-list MINE seq 5 permit {self.block('po')}",
            "route-map ISPA-IN permit 10", "match ipv6 address prefix-list BOGONS",
            f"set local-preference {LOCAL_PREF}", "exit",
            "route-map ISPB-IN permit 10", "match ipv6 address prefix-list BOGONS", "exit",
            "route-map ISPA-OUT permit 10", "match ipv6 address prefix-list MINE", "exit",
            "route-map ISPB-OUT permit 10", "match ipv6 address prefix-list MINE", f"set as-path prepend {prepend}",
            "exit"]}

    def solution_fix(self) -> Dict[str, List[str]]:
        isp = self.addr('fix_isp', 'fix_link')
        return {
            'fix_r2': ["router ospf6", f"ospf6 router-id {ROUTER_ID['fix_r2']}", "exit"],
            'fix_r1': [f"ipv6 route {self.block('fix')} blackhole", f"router bgp {AS_OF['fix_r1']}",
                       "address-family ipv6 unicast", f"neighbor {isp} activate", "exit-address-family", "exit"],
        }

    def solution_unnumbered(self) -> Dict[str, List[str]]:
        return {'un_r1': [
            "route-map ALL permit 10", "exit", f"router bgp {AS_OF['un_r1']}", f"bgp router-id {ROUTER_ID['un_r1']}",
            "no bgp default ipv4-unicast", "neighbor eth0 interface remote-as external", "address-family ipv6 unicast",
            f"network {self.lo('un_r1')}/128", "neighbor eth0 activate", "neighbor eth0 route-map ALL in",
            "neighbor eth0 route-map ALL out", "exit-address-family", "exit"]}

    def solution_auth(self) -> Dict[str, List[str]]:
        d = self.data
        return {'au_r1': self.ospf6_cmds('au_r1', interfaces=[('eth0', [
            "ipv6 ospf6 area 0", f"ipv6 ospf6 authentication key-id {d.au_key_id} hash-algo {AUTH_ALGO} key {d.au_key}"])])}

    def _apply(self, solution: Dict[str, List[str]], step: int = 1):
        for router, cmds in solution.items():
            self._vtysh(router, *cmds, step=step)

    def _apply_fix(self, step: int = 1):
        self.cmd('fix_r2', "ip link set dev eth0 mtu 1500", step=step)
        self._apply(self.solution_fix(), step=step)
        # a new router-id only takes effect after the process is cleared
        self.cmd('fix_r2', 'vtysh -c "clear ipv6 ospf6 process"', step=step)

    def _apply_ibgp(self, step: int = 1):
        """The iBGP solution, each router configured once OSPFv3 gives it the routes to the two
        other loopbacks: a session configured before (``final`` right after the start) fails its
        first connection and FRR only retries after its connect timer (120 s; seen live)."""
        routers = ('ib_r1', 'ib_r2', 'ib_r3')
        solution = self.solution_ibgp()
        for r in routers:
            routes = " && ".join(f"ip -6 route show {self.lo(p)}/128 | grep -q via" for p in routers if p != r)
            self.cmd(r, f"i=0; until {routes}; do i=$((i+1)); [ $i -ge 60 ] && break; sleep 1; done", step=step)
            self._vtysh(r, *solution[r], step=step)

    def _apply_policy(self, step: int = 1):
        self._apply(self.solution_policy(), step=step)
        self.cmd('po_r1', 'vtysh -c "clear bgp ipv6 unicast * soft"', step=step)

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for h in HOSTS:
            set_ipv6_forward(net_scheme=self, machine_name=h, ipv6_forward=False)
        for m in self.get_machine_names():
            self.file(m, "/etc/hosts", f"127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost\n127.0.1.1\t{m}\n"
                      + self.hosts_content)
        for r in LOOPBACKS:
            self.cmd(r, f"ip addr add {getattr(d.ips6, f'{r}_lo')} dev lo")
        # fault 1 of the fix site: an MTU that differs from fix_r1's on the link
        self.cmd('fix_r2', f"ip link set dev eth0 mtu {d.fix_mtu}")
        for r in ROUTER_IFACES:
            self.file(r, "/etc/frr/daemons", frr_daemons(r), permissions=0o640, owner="frr:frr")
            self.file(r, "/etc/frr/vtysh.conf", FRR_VTYSH_CONF, permissions=0o640, owner="frr:frrvty")
            self.file(r, "/etc/frr/frr.conf", self._frr_conf(r), permissions=0o640, owner="frr:frr")
            self.cmd(r, "systemctl start frr", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (OSPFv3, une zone)",
                                                  en="Part 1: solution (OSPFv3, one area)",
                                                  de="Teil 1: Lösung (OSPFv3, eine Area)"))
    def solve_ospf(self):
        self._apply(self.solution_ospf())
        self.cmd('o1_r1', f"sleep {OSPF_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (OSPFv3, plusieurs zones)",
                                                  en="Part 2: solution (OSPFv3, several areas)",
                                                  de="Teil 2: Lösung (OSPFv3, mehrere Areas)"))
    def solve_areas(self):
        self._apply(self.solution_areas())
        self.cmd('o2_r0', f"sleep {OSPF_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 3 : solution (eBGP)", en="Part 3: solution (eBGP)",
                                                  de="Teil 3: Lösung (eBGP)"))
    def solve_ebgp(self):
        self._apply(self.solution_ebgp())
        self.cmd('eb_r1', f"sleep {BGP_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 4 : solution (iBGP)", en="Part 4: solution (iBGP)",
                                                  de="Teil 4: Lösung (iBGP)"))
    def solve_ibgp(self):
        self._apply_ibgp()
        self.cmd('ib_r1', f"sleep {BGP_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 5 : solution (politiques BGP)",
                                                  en="Part 5: solution (BGP policies)",
                                                  de="Teil 5: Lösung (BGP-Policies)"))
    def solve_policy(self):
        self._apply_policy()
        self.cmd('po_r1', f"sleep {BGP_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 6 : solution (dépannage)",
                                                  en="Part 6: solution (troubleshooting)",
                                                  de="Teil 6: Lösung (Fehlersuche)"))
    def solve_fix(self):
        self._apply_fix()
        self.cmd('fix_r1', f"sleep {OSPF_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 7 : solution (BGP unnumbered, bonus)",
                                                  en="Part 7: solution (BGP unnumbered, bonus)",
                                                  de="Teil 7: Lösung (BGP unnumbered, Bonus)"))
    def solve_unnumbered(self):
        self._apply(self.solution_unnumbered())
        self.cmd('un_r1', f"sleep {BGP_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 8 : solution (authentification OSPFv3, bonus)",
                                                  en="Part 8: solution (OSPFv3 authentication, bonus)",
                                                  de="Teil 8: Lösung (OSPFv3-Authentifizierung, Bonus)"))
    def solve_auth(self):
        self._apply(self.solution_auth())
        self.cmd('au_r1', f"sleep {OSPF_WAIT}", step=2)

    @sre_state(user_allowed=False)
    def final(self):
        """Reference solution of every part: every grade element is at its maximum when the state
        returns (it waits for the OSPFv3 adjacencies and the BGP sessions).  Form questions are
        filled through cheat_answers."""
        for solution in (self.solution_ospf(), self.solution_areas(), self.solution_ebgp(), self.solution_unnumbered(),
                         self.solution_auth()):
            self._apply(solution)
        self._apply_ibgp()
        self._apply_policy()
        self._apply_fix()
        # a broadcast interface waits a Dead interval (40 s) before its DR election
        self.cmd('o1_r1', f"sleep {OSPF_WAIT}", step=2)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(s) -> str:
    return (s or "").strip().lower().rstrip('.')


def _ints(s) -> List[int]:
    """The numbers of a typed answer (``'2/1'`` -> ``[2, 1]``, an AS path -> its ASes)."""
    return [int(x) for x in re.findall(r'\d+', str(s or ''))]


def _ipv6_net(answer):
    """The IPv6 prefix of a typed answer, None when unreadable."""
    try:
        network = ip_network(_norm(answer).replace(' ', ''), strict=False)
    except ValueError:
        return None
    return network if network.version == 6 else None


def _same_address(a, b) -> bool:
    """Two IPv6 addresses (strings or objects) are equal; False when one is not an address."""
    pa, pb = parse_ipv6(a), parse_ipv6(b)
    return pa is not None and pa == pb


def _is_link_local(address) -> bool:
    parsed = parse_ipv6(address)
    return parsed is not None and parsed.is_link_local


def _global_addresses(output: str) -> List[str]:
    """Global addresses in ``ip -j -6 addr show dev X`` (``[]`` on the placeholder)."""
    try:
        links = json.loads(output or '[]')
    except ValueError:
        return []
    return [a.get('local') for link in links if isinstance(link, dict)
            for a in link.get('addr_info') or [] if isinstance(a, dict) and a.get('scope') == 'global']


def _vtysh_text(solution: Dict[str, List[str]]) -> Dict[str, str]:
    """The reference configuration of a part, as vtysh sessions (one block per router), one text per
    language (the French one has a space before the colon)."""
    blocks = []
    for router, cmds in solution.items():
        blocks.append((router, "\n".join(["configure terminal"] + [f" {c}" for c in cmds] + ["end", "write"])))
    return {lang: "\n\n".join(f"`{router}`{colon}\n\n```\n{body}\n```" for router, body in blocks)
            for lang, colon in (('fr', " :"), ('en', ":"), ('de', ":"))}


def _by_language(text: TranslatedText, **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values*; a dict value (a tr() text, the result of
    _vtysh_text) gives one value per language."""
    return TranslatedText({lang: version.format(**{k: v[lang] if isinstance(v, dict) else v
                                                  for k, v in values.items()})
                           for lang, version in text.items()})


def _join(separator: str, items):
    """``separator.join(items)`` for plain strings and tr() texts (``str.join`` refuses translated texts)."""
    text = ""
    for k, item in enumerate(items):
        text = (text + separator if k else text) + item
    return text


def _kernel_nexthops(routes: Dict[str, Dict], prefix, bgp: bool = False) -> List[tuple]:
    """``[(gateway, dev)]`` of *prefix* in a kernel table when ospf6d (bgpd) installed it."""
    entry = routes.get(str(prefix))
    if not entry:
        return []
    ok = is_bgp_protocol(entry['protocol']) if bgp else is_ospf_protocol(entry['protocol'])
    return entry['nexthops'] if ok else []


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def ping(self, src: str, dest) -> bool:
        return eval_ping(self, src, dest, count=2, deadline=4, allow_error=True)

    def grade(self):
        super().grade()
        d = self.get_data()
        ns = self.net_scheme
        a, lo, b, ll = ns.addr, ns.lo, ns.block, ns.ll

        # ---------------- diagnostics kept in the archive -------------------------
        for r in STUDENT_ROUTERS:
            self.test(r, 'vtysh -c "show running-config"', allow_error=True)

        # ---------------- what the elements read (all at step 1) ------------------
        o1 = ('o1_r1', 'o1_r2', 'o1_r3')
        o1_info = {r: get_ospf6_info(self, r, allow_error=True) for r in o1}
        o1_nb = {r: get_ospf6_neighbors(self, r, allow_error=True) for r in ('o1_r1', 'o1_r2')}
        o1_if = {r: get_ospf6_interfaces(self, r, allow_error=True) for r in ('o1_r1', 'o1_r3')}
        o1_k = {r: get_kernel_routes(self, r, allow_error=True, ipv6=True) for r in ('o1_r1', 'o1_r3')}
        o1_ping = self.ping('o1_h1', d.ips6.o1_h3.ip)

        o2_nb = {r: get_ospf6_neighbors(self, r, allow_error=True) for r in ('o2_r0', 'o2_r1')}
        o2_info = {r: get_ospf6_info(self, r, allow_error=True) for r in ('o2_abr', 'o2_r1')}
        o2_routes = {r: get_ospf6_routes(self, r, allow_error=True) for r in ('o2_r0', 'o2_abr', 'o2_r1')}
        o2_ping = self.ping('o2_h1', d.ips6.o2_srv.ip)

        eb_cfg = get_frr_running_config(self, 'eb_r1', allow_error=True)
        eb_isp_summary = get_bgp_summary(self, 'eb_isp', allow_error=True, afi='ipv6')
        eb_r1_summary = get_bgp_summary(self, 'eb_r1', allow_error=True, afi='ipv6')
        eb_isp_routes = get_bgp_routes(self, 'eb_isp', allow_error=True, afi='ipv6')
        eb_k = get_kernel_routes(self, 'eb_r1', allow_error=True, ipv6=True)
        eb_ping = self.ping('eb_h', d.ips6.eb_srv.ip)

        ib_pairs = (('ib_r1', 'ib_r2'), ('ib_r1', 'ib_r3'), ('ib_r2', 'ib_r3'))
        ib_nb = {(x, y): get_bgp_neighbor(self, x, lo(y), allow_error=True, afi='ipv6') for x, y in ib_pairs}
        ib_r3_routes = get_bgp_routes(self, 'ib_r3', allow_error=True, afi='ipv6')
        ib_k2 = get_kernel_routes(self, 'ib_r2', allow_error=True, ipv6=True)
        ib_ping = self.ping('ib_h', d.ips6.ib_srv.ip)

        po_r1_routes = get_bgp_routes(self, 'po_r1', allow_error=True, afi='ipv6')
        po_inet_routes = get_bgp_routes(self, 'po_inet', allow_error=True, afi='ipv6')
        po_adv = {isp: get_bgp_advertised_routes(self, 'po_r1', a(isp, link), allow_error=True, afi='ipv6')
                  for isp, link in (('po_ispa', 'po_la'), ('po_ispb', 'po_lb'))}

        fix_info = {r: get_ospf6_info(self, r, allow_error=True) for r in ('fix_r1', 'fix_r2')}
        fix_if = {'fix_r1': get_ospf6_interfaces(self, 'fix_r1', allow_error=True).get('eth1') or {},
                  'fix_r2': get_ospf6_interfaces(self, 'fix_r2', allow_error=True).get('eth0') or {}}
        fix_nb = get_ospf6_neighbors(self, 'fix_r1', allow_error=True)
        fix_r1_routes = get_bgp_routes(self, 'fix_r1', allow_error=True, afi='ipv6')
        fix_isp_routes = get_bgp_routes(self, 'fix_isp', allow_error=True, afi='ipv6')
        fix_ping = self.ping('fix_h', d.ips6.fix_srv.ip)

        un_summary = get_bgp_summary(self, 'un_r1', allow_error=True, afi='ipv6')
        un_addrs, _ = self.test('un_r1', 'ip -j -6 addr show dev eth0', allow_error=True)
        un_routes = get_bgp_routes(self, 'un_r1', allow_error=True, afi='ipv6')
        un_k = get_kernel_routes(self, 'un_r1', allow_error=True, ipv6=True)
        un_ping, _ = self.test('un_r1', f"ping -c 2 -w 4 -I {lo('un_r1')} {lo('un_r2')}", allow_error=True)

        au_nb = get_ospf6_neighbors(self, 'au_r1', allow_error=True)
        au_if = get_ospf6_interfaces(self, 'au_r1', allow_error=True).get('eth0') or {}

        # ---------------- texts shared by the questions ---------------------------
        sites = [('o1', tr("1 — OSPFv3, une zone"),
                  tr("`o1_r1`, `o1_r2`, `o1_r3` (triangle), les hôtes `o1_h1` et `o1_h3`")),
                 ('o2', tr("2 — OSPFv3, plusieurs zones"),
                  tr("`o2_r0` (zone 0), `o2_abr`, `o2_r1` (zone 1), l'hôte `o2_h1`, "
                     "le serveur `o2_srv` (réseau extérieur)")),
                 ('eb', "3 — eBGP",
                  tr("`eb_r1` (AS 65010), le fournisseur `eb_isp`, l'hôte `eb_h`, le serveur `eb_srv`")),
                 ('ib', "4 — iBGP",
                  tr("`ib_r1`, `ib_r2`, `ib_r3` (AS 65020), le fournisseur `ib_isp`, `ib_h`, `ib_srv`")),
                 ('po', tr("5 — politiques"), tr("`po_r1` (AS 65030), les fournisseurs `po_ispa` et `po_ispb`, "
                                                 "l'Internet `po_inet`, `po_h`, `po_srv`")),
                 ('fix', tr("6 — dépannage"),
                  tr("`fix_r1`, `fix_r2` (AS 65040), le fournisseur `fix_isp`, `fix_h`, `fix_srv`")),
                 ('un', "7 — BGP unnumbered (bonus)", "`un_r1` (AS 65050), `un_r2` (AS 65051)"),
                 ('au', tr("8 — authentification OSPFv3 (bonus)"), "`au_r1`, `au_r2`")]
        site_rows = _join("\n", ("| " + part + f" | `{site}_*` | " + machines + " |" for site, part, machines in sites))
        members = {net: [] for net in NET6_PLAN}
        for r, nets in ROUTER_IFACES.items():
            for i, net in enumerate(nets):
                if net in members:
                    members[net].append(f"`{r}` eth{i} (`::{ROUTER_IDS6[r]:x}`)")
        for h, (net, _gw) in HOSTS.items():
            members[net].append(f"`{h}` (`{getattr(d.ips6, h).ip}`)")
        address_rows = [f"| `{net}` | `{ns.net(net)}` | {', '.join(members[net])} |" for net in NET6_PLAN]
        address_rows.append("| `un_link` | " + tr("aucune adresse globale") + " | `un_r1` eth0, `un_r2` eth0 |")
        address_rows += [f"| `{r}` lo | `{lo(r)}/128` | `{r}` |" for r in LOOPBACKS]
        addressing = _join("\n", address_rows)
        id_rows = "\n".join(f"| `{r}` | `{ROUTER_ID[r]}` | {AS_OF.get(r, '—')} |" for r in ROUTER_IFACES)

        # ---------------- organisation ---------------------------------------------
        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="1cf3641d07201ea2",
            description=_by_language(tr("""
Lisez l'onglet **Informations** : il présente le routage IPv6 avec OSPFv3 et BGP, et leur
configuration avec FRR.

**Le réseau.** Il est **uniquement IPv6** (aucune adresse IPv4) et fait de **huit sites
indépendants**, un par partie. Chaque site a sa couleur sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs font tourner **FRRouting** (FRR) : configurez-les avec `vtysh`. Les démons
  utiles (`ospf6d`, `bgpd`) sont déjà activés.
- Toutes les adresses sont en place, ainsi que la route par défaut des hôtes.
- Les routeurs des fournisseurs et les voisins déjà configurés (`eb_isp`, `ib_isp`, `po_ispa`,
  `po_ispb`, `po_inet`, `fix_isp`, `un_r2`, `au_r2`) n'ont pas de terminal.
- Les fichiers `/etc/hosts` contiennent les noms : `o1_r2-eth1` désigne l'adresse de
  l'interface `eth1` d'`o1_r2`, `ib_r1-lo` l'adresse de bouclage d'`ib_r1`, `o1_h3` l'hôte.

**Plan d'adressage.** Les préfixes de votre instance sont pris dans `{instance}` (un /32 du bloc
de documentation `3fff::/20`) ; le troisième groupe d'un préfixe indique son AS ou son site.
Une interface de routeur a l'identifiant indiqué entre parenthèses dans son réseau.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

Préfixes (/48) des AS et des sites : `o1` `{as_o1}`, `o2` `{as_o2}`, `eb` (AS 65010) `{as_eb}`,
`eb_isp` `{as_eb_isp}`, `ib` (AS 65020) `{as_ib}`, `ib_isp` `{as_ib_isp}`, `po` (AS 65030)
`{as_po}`, ISP A `{as_po_ispa}`, ISP B `{as_po_ispb}`, l'Internet `{as_po_inet}`, `fix`
(AS 65040) `{as_fix}`, `fix_isp` `{as_fix_isp}`.

**Router-id et numéros d'AS** (à utiliser tels quels) :

| routeur | router-id | AS |
|---------|-----------|----|
{id_rows}

**Valeurs propres à votre instance** : coût du lien `o1_l13` (partie 1) : **{o1_cost}** ;
authentification d'`au_r2` (partie 8) : identifiant de clé **{au_key_id}**, clé **`{au_key}`**.

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie
  terminée rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration des routeurs (`write` dans `vtysh`).
- OSPFv3 n'est pas instantané : sur un réseau Ethernet, un voisinage met **environ 45 s** à
  devenir `Full` (élection du DR) ; une session BGP s'établit en quelques secondes, mais FRR
  n'échange rien avec un voisin eBGP sans politique (RFC 8212).

**Évaluation.** Chaque évaluation lit vos réponses, l'état d'OSPFv3 et de BGP sur les routeurs
(voisins, routes, tables BGP, ce qui est annoncé) et la table de routage du noyau, et fait des
`ping` entre les hôtes de chaque site. Elle dure une dizaine de secondes.
"""), site_rows=site_rows, addressing=addressing, id_rows=id_rows, instance=d.nets6.instance,
            as_o1=b('o1'), as_o2=b('o2'), as_eb=b('eb'), as_eb_isp=b('eb_isp'), as_ib=b('ib'), as_ib_isp=b('ib_isp'),
            as_po=b('po'), as_po_ispa=b('po_ispa'), as_po_ispb=b('po_ispb'), as_po_inet=b('po_inet'),
            as_fix=b('fix'), as_fix_isp=b('fix_isp'), o1_cost=d.o1_cost, au_key_id=d.au_key_id, au_key=d.au_key)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_ospf`, `solve_areas`, `solve_ebgp`, `solve_ibgp`, `solve_policy`,
`solve_fix`, `solve_unnumbered` et `solve_auth` (onglet *Appliquer une configuration*)
appliquent la solution d'une seule partie et remplissent ses formulaires. L'état `final` les
applique toutes, attend {wait} s (élection des DR d'OSPFv3) puis remplit tous les formulaires :
une évaluation lancée dès son retour donne tous les points, bonus compris.

Les pannes du site `fix` : MTU d'`eth0` d'`fix_r2` à {mtu} (voisinage bloqué en `ExStart`),
router-id d'`fix_r2` égal à celui d'`fix_r1` (`6.0.0.1` : aucun voisin, `Duplicate Router-ID`),
voisin `fix_isp` non activé en IPv6 unicast sur `fix_r1` (`Idle`), `network {fix48}` sans route
dans la RIB (*import-check*). ISP B envoie à `po_r1` trois préfixes à filtrer : `{ula}`, `{doc}`
et `{long}`.
""").format(wait=OSPF_WAIT, mtu=d.fix_mtu, fix48=b('fix'), ula=d.nets6.junk_ula, doc=d.nets6.junk_doc,
            long=d.nets6.junk_long)),
        )

        # =====================================================================
        # Part 1 — OSPFv3 in one area (o1)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("ospf"), tr("Partie 1 — OSPFv3 dans une zone (site o1)"))
        lan1, lan3 = ns.net('o1_lan1'), ns.net('o1_lan3')
        self.question_dummy(
            section=self.section(0),
            title=tr("OSPFv3 dans une zone"),
            hash="188d2e9a5155bd0e",
            description=tr("""
Les trois routeurs `o1_r1`, `o1_r2` et `o1_r3` forment un triangle (liens `o1_l12`, `o1_l13`,
`o1_l23`) ; l'hôte `o1_h1` est sur le réseau `o1_lan1` d'`o1_r1`, l'hôte `o1_h3` sur le réseau
`o1_lan3` d'`o1_r3`. Aucun routeur ne fait encore d'OSPF (sections @@ref:ospfv3@@ et
@@ref:frr-ospf6@@).

1. Sur chaque routeur, configurez OSPFv3 dans la zone 0 sur toutes ses interfaces, avec le
   router-id donné dans l'organisation du TP. Suivez la formation des voisinages
   (`show ipv6 ospf6 neighbor`, `show ipv6 ospf6 interface`) jusqu'à l'état `Full`.
2. Regardez les routes (`show ipv6 ospf6 route`, `ip -6 route`) : quelles sont les adresses des
   prochains sauts ? Vérifiez que `o1_h1` joint `o1_h3`.
3. Les réseaux `o1_lan1` et `o1_lan3` n'ont aucun autre routeur : rendez ces deux interfaces
   **passives**.
4. Donnez au lien `o1_l13` le coût **{cost}**, à ses deux extrémités. Par où passe maintenant le
   trafic d'`o1_h1` vers `o1_h3`, et le retour (`traceroute`) ?
5. Observez la base de données (`show ipv6 ospf6 database`) et les paquets OSPFv3
   (`tcpdump -ni eth1 ip6 proto 89` sur `o1_r1`).
""").format(cost=d.o1_cost)
            + hint(tr("""
**Indice 1.** La syntaxe est dans la section @@ref:frr-ospf6@@ (une interface entre dans OSPFv3 dans
son propre bloc) ; les états d'un voisinage, le coût et l'interface passive sont dans la section
@@ref:ospfv3@@. Le plan d'adressage de « Organisation du TP » dit quelle interface mène à quel réseau.
"""))
            + hint(tr("""
**Indice 2.**

- `show ipv6 ospf6` doit d'abord montrer votre router-id. `% OSPFv3 instance not found` :
  il manque `router ospf6`. `Router-ID 0.0.0.0` : les voisinages atteignent quand même `Full`, mais les
  routes manquent ; un router-id donné après coup attend `clear ipv6 ospf6 process`.
- Pendant une quarantaine de secondes, `show ipv6 ospf6 neighbor` montre `Twoway` et `Waiting` :
  attendez, sans rien changer.
- Une interface passive a besoin aussi de `ipv6 ospf6 area 0` : sans cette ligne, son réseau n'est pas
  annoncé.
- Un coût mis à un seul bout du lien ne se voit pas avec `ping`, qui marche toujours : faites
  `traceroute -n` dans les deux sens, l'aller et le retour doivent passer par les mêmes routeurs.
"""), level=2)
            + hint(tr("""
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `o1_r1` :

```
router ospf6
 ospf6 router-id {rid1}
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 passive
exit
interface eth1
 ipv6 ospf6 area 0
exit
interface eth2
 ipv6 ospf6 area 0
exit
```

sur `o1_r2` :

```
router ospf6
 ospf6 router-id {rid2}
exit
interface eth0
 ipv6 ospf6 area 0
exit
interface eth1
 ipv6 ospf6 area 0
exit
```

et sur `o1_r3` :

```
router ospf6
 ospf6 router-id {rid3}
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 passive
exit
interface eth1
 ipv6 ospf6 area 0
exit
interface eth2
 ipv6 ospf6 area 0
exit
```

puis `end` et `write` sur chacun. Une fois les voisinages `Full` et le `ping` vérifié, le coût
d'`o1_l13`, de la même façon, sur `o1_r1` :

```
interface eth2
 ipv6 ospf6 cost {cost}
exit
```

et sur `o1_r3` :

```
interface eth1
 ipv6 ospf6 cost {cost}
exit
```

Vérifiez les deux sens, avec `traceroute -n o1_h3` sur `o1_h1` et `traceroute -n o1_h1` sur `o1_h3`.
""").format(rid1=ROUTER_ID['o1_r1'], rid2=ROUTER_ID['o1_r2'], rid3=ROUTER_ID['o1_r3'], cost=d.o1_cost), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Les prochains sauts sont les adresses link-local des voisins. Avec le coût {cost} sur `o1_l13`,
`o1_r1` joint `o1_lan3` par `o1_r2` (10 + 10 < {cost}) et `o1_r3` joint `o1_lan1` par `o1_r2`.

Évaluation : `o1_router_id_o1_r1`, `o1_router_id_o1_r2`, `o1_router_id_o1_r3` (1 chacun),
`o1_adjacencies` (3 : un point par voisinage `Full`), `o1_passive` (2 : un point par réseau
d'hôtes, dans OSPFv3 et passif), `o1_routes` (2 : routes OSPF des deux réseaux d'hôtes via une
link-local), `o1_cost` (2 : le coût aux deux bouts, puis le chemin par `o1_r2` dans les deux
sens), `o1_ping` (2).
"""), solution=_vtysh_text(ns.solution_ospf()), cost=d.o1_cost)),
        )
        cheat_o1 = {'nexthop': str(ll('o1_r2', 'o1_l12')), 'hello_group': 'ff02::5', 'lsa': 'intra-area-prefix'}
        q1 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site o1"),
            hash="49ff60e842543b01",
            description=tr("""
- adresse du prochain saut d'`o1_r1` vers `o1_lan3`, une fois le coût en place :
  @@{nexthop:[0-9a-zA-Z:%./]+}@@
- adresse de destination des *Hello* d'OSPFv3 : @@{hello_group:[0-9a-fA-F:]+}@@
- type de LSA qui porte le préfixe d'`o1_lan3` dans la zone :
  @@{lsa:>Router-LSA>>>router|Network-LSA>>>network|Link-LSA>>>link|Intra-Area-Prefix-LSA>>>intra-area-prefix|Inter-Area-Prefix-LSA>>>inter-area-prefix|AS-External-LSA>>>as-external}@@
""")
            + hint(tr("""
**Indice 1.**

- le prochain saut : `show ipv6 ospf6 route` ou `ip -6 route` sur `o1_r1`, à la ligne
  d'`o1_lan3` ;
- l'adresse des *Hello* : la destination affichée par `tcpdump`, ou la section @@ref:ipv6-routing@@ ;
- le type de LSA : la base de données (`show ipv6 ospf6 database`) et le tableau des LSA de la section
  @@ref:ospfv3@@.
"""))
            + hint(tr("""
**Indice 2.**

- Lisez le prochain saut une fois le coût en place **aux deux bouts** d'`o1_l13` : la
  ligne d'`o1_lan3` doit avoir changé d'interface. Recopiez l'adresse seule, sans le nom de l'interface.
- Dans une ligne de `tcpdump`, l'adresse avant `>` est la source, l'adresse après `>` la destination. Un
  *Hello* part toutes les 10 s.
- Dans `show ipv6 ospf6 database`, la colonne `Payload` montre ce que chaque LSA porte, la colonne
  `Type` son type en abrégé : les abréviations sont expliquées dans la section @@ref:frr-ospf6@@.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `o1_r1`, dans `vtysh` :

```
show ipv6 ospf6 route
show ipv6 ospf6 database
```

- dans les routes, la ligne `{lan3}` : le prochain saut est entre le préfixe et l'interface ;
- dans la base de données, la ligne dont le `Payload` est `{lan3}` : cherchez l'abréviation de sa
  colonne `Type` dans le tableau de la section @@ref:frr-ospf6@@, puis le nom complet dans la liste.

Dans le shell d'`o1_r1`, l'adresse après `>` :

```
tcpdump -c 2 -ni eth1 ip6 proto 89
```
""").format(lan3=lan3), level=3)
            + instructor(tr("""
**Solution.** Le prochain saut est la link-local d'`o1_r2` sur `o1_l12` : **`{nexthop}`**. Les
*Hello* vont à **`ff02::5`** (*AllSPFRouters*). Le préfixe d'un réseau d'hôtes est porté par
l'**Intra-Area-Prefix-LSA** d'`o1_r3` (les Router-LSA d'OSPFv3 ne contiennent plus d'adresse).

Évaluation : `o1_q_nexthop`, `o1_q_hello_group` (1 chacun) ; pour l'enseignant seulement :
`o1_q_lsa` (1).
""").format(nexthop=cheat_o1['nexthop'])),
            cheat_answers={"final": cheat_o1, "solve_ospf": cheat_o1},
        )
        for r in o1:
            self.add_grade_element(
                title=no_tr(f"o1_router_id_{r}"), max_grade=1, grade_part=part1,
                grade=int(o1_info[r].get('router_id') == ROUTER_ID[r]), description=tr("router-id OSPFv3 donné"),
            )
        adjacencies = [neighbor_is_full(o1_nb['o1_r1'], interface=iface('o1_r1', 'o1_l12')),
                       neighbor_is_full(o1_nb['o1_r1'], interface=iface('o1_r1', 'o1_l13')),
                       neighbor_is_full(o1_nb['o1_r2'], interface=iface('o1_r2', 'o1_l23'))]
        self.add_grade_element(
            title=no_tr("o1_adjacencies"), max_grade=3, grade_part=part1, grade=sum(adjacencies),
            description=tr("voisinages OSPFv3 Full sur les trois liens"),
        )
        passive = [bool((o1_if[r].get('eth0') or {}).get('enabled')) and (o1_if[r].get('eth0') or {}).get('passive') is True
                   for r in ('o1_r1', 'o1_r3')]
        self.add_grade_element(
            title=no_tr("o1_passive"), max_grade=2, grade_part=part1, grade=sum(passive),
            description=tr("réseaux d'hôtes annoncés, interfaces passives"),
        )
        routes_ok = [bool(nh) and all(_is_link_local(gw) for gw, _dev in nh)
                     for nh in (_kernel_nexthops(o1_k['o1_r1'], lan3), _kernel_nexthops(o1_k['o1_r3'], lan1))]
        self.add_grade_element(
            title=no_tr("o1_routes"), max_grade=2, grade_part=part1, grade=sum(routes_ok),
            description=tr("routes OSPFv3 des réseaux d'hôtes, via une link-local"),
        )
        costs = [(o1_if['o1_r1'].get(iface('o1_r1', 'o1_l13')) or {}).get('cost'),
                 (o1_if['o1_r3'].get(iface('o1_r3', 'o1_l13')) or {}).get('cost')]
        paths = ({dev for _gw, dev in _kernel_nexthops(o1_k['o1_r1'], lan3)} == {iface('o1_r1', 'o1_l12')}
                 and {dev for _gw, dev in _kernel_nexthops(o1_k['o1_r3'], lan1)} == {iface('o1_r3', 'o1_l23')})
        self.add_grade_element(
            title=no_tr("o1_cost"), max_grade=2, grade_part=part1,
            grade=int(costs == [d.o1_cost, d.o1_cost]) + int(costs == [d.o1_cost, d.o1_cost] and paths),
            description=tr("coût du lien o1_l13, chemin par o1_r2"),
        )
        self.add_grade_element(
            title=no_tr("o1_ping"), max_grade=2, grade_part=part1, grade=2 * int(o1_ping),
            description=tr("o1_h1 joint o1_h3"),
        )
        self.add_grade_element(
            title=no_tr("o1_q_nexthop"), max_grade=1, grade_part=part1,
            grade=int(same_ipv6(q1.get('nexthop'), ll('o1_r2', 'o1_l12'))), description=tr("prochain saut link-local"),
        )
        self.add_grade_element(
            title=no_tr("o1_q_hello_group"), max_grade=1, grade_part=part1,
            grade=int(same_ipv6(q1.get('hello_group'), 'ff02::5')), description=tr("groupe des Hello d'OSPFv3"),
        )
        self.add_grade_element(
            title=no_tr("o1_q_lsa"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
            grade=int(_norm(q1.get('lsa')) == cheat_o1['lsa']), description=tr("LSA des préfixes"),
        )

        # =====================================================================
        # Part 2 — OSPFv3 in several areas (o2)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("areas"), tr("Partie 2 — OSPFv3 dans plusieurs zones (site o2)"))
        area1 = ns.area1_range()
        self.question_dummy(
            section=self.section(0),
            title=tr("Zones, résumé, zone terminale, routes externes"),
            hash="f1402ef85cb3b41e",
            description=tr("""
Le site `o2` a deux zones : la **zone 0** entre `o2_r0` et `o2_abr` (lien `o2_l0`), la **zone 1**
entre `o2_abr` et `o2_r1` (lien `o2_l1`) avec les réseaux `o2_lan1a` (l'hôte `o2_h1`) et
`o2_lan1b` d'`o2_r1`. Le réseau `o2_ext` d'`o2_r0` (le serveur `o2_srv`) représente un réseau
extérieur : il ne doit **pas** être dans OSPF (sections @@ref:ospfv3-areas@@ et
@@ref:ospfv3-external@@).

1. Configurez OSPFv3 avec les router-id donnés : `o2_r0` dans la zone 0 sur `o2_l0` seulement,
   `o2_abr` dans les zones 0 et 1, `o2_r1` dans la zone 1 sur ses trois interfaces (ses réseaux
   d'hôtes passifs). Regardez la table d'`o2_r0`.
2. Faites annoncer `o2_ext` par `o2_r0` comme **route externe**, sans mettre son interface dans
   OSPF.
3. **Résumez** la zone 1 : `o2_r0` ne doit plus voir qu'un seul préfixe, le plus long possible,
   pour les trois réseaux de la zone 1.
4. Faites de la zone 1 une **zone terminale** (*stub*). Comparez la table d'`o2_r1` avant et
   après. `o2_h1` doit toujours joindre `o2_srv`.
""")
            + hint(tr("""
**Indice 1.** L'ABR, le résumé et la zone terminale sont dans la section @@ref:ospfv3-areas@@ ;
l'annonce d'un réseau hors d'OSPF et les lettres `IA`, `IE`, `E2` de `show ipv6 ospf6 route`, dans la
section @@ref:ospfv3-external@@ ; la place de chaque ligne, dans l'exemple de la section
@@ref:frr-ospf6@@.
"""))
            + hint(tr("""
**Indice 2.**

- `o2_ext` doit apparaître en `E2` dans `show ipv6 ospf6 route` d'`o2_abr`. S'il y est en
  `IA`, l'interface `eth0` d'`o2_r0` est dans OSPFv3 : retirez-la.
- Avant le résumé, `o2_r0` a trois lignes `IE` pour la zone 1 ; après, une seule. S'il en reste
  plusieurs, le préfixe est trop étroit ; si un préfixe plus long d'un bit contient encore les trois
  réseaux, il est trop large. Comptez en bits, pas en chiffres hexadécimaux, comme dans l'exemple de la
  section @@ref:ospfv3-areas@@.
- Dès que `stub` est mis d'un seul côté d'`o2_l1`, `show ipv6 ospf6 neighbor` d'`o2_r1` est vide : le
  voisinage revient quand les deux routeurs l'ont.
- Le résumé ne se met que sur l'ABR ; `stub`, sur tous les routeurs de la zone.
"""), level=2)
            + hint(tr("""
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `o2_r0` :

```
router ospf6
 ospf6 router-id {rid0}
 redistribute connected
exit
interface eth1
 ipv6 ospf6 area 0
exit
```

sur `o2_abr` :

```
router ospf6
 ospf6 router-id {rid_abr}
exit
interface eth0
 ipv6 ospf6 area 0
exit
interface eth1
 ipv6 ospf6 area 1
exit
```

et sur `o2_r1` :

```
router ospf6
 ospf6 router-id {rid1}
exit
interface eth0
 ipv6 ospf6 area 1
exit
interface eth1
 ipv6 ospf6 area 1
 ipv6 ospf6 passive
exit
interface eth2
 ipv6 ospf6 area 1
 ipv6 ospf6 passive
exit
```

puis `end` et `write` sur chacun.

Le résumé se tape sur `o2_abr`, dans `router ospf6` : `area 1 range` suivi du préfixe, à calculer ainsi.
Écrivez en binaire, sur seize bits, le quatrième groupe d'`o2_l1`, d'`o2_lan1a` et d'`o2_lan1b` ;
gardez les premiers bits, communs aux trois, et remplacez les suivants par des zéros ; la longueur vaut 48
(les trois premiers groupes) plus le nombre de bits gardés.

Enfin la zone terminale, sur `o2_abr` **et** sur `o2_r1` :

```
router ospf6
 area 1 stub
exit
```

Une minute après, `show ipv6 ospf6 route` sur `o2_r0` et `o2_r1`, puis `ping o2_srv` sur `o2_h1`.
""").format(rid0=ROUTER_ID['o2_r0'], rid_abr=ROUTER_ID['o2_abr'], rid1=ROUTER_ID['o2_r1']), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Le préfixe le plus long qui contient les trois réseaux de la zone 1 est **`{area1}`** : leurs
quatrièmes groupes `0010`, `0011` et `0012` ont 14 bits en commun. `o2_r0` voit ce préfixe (`IE`), `o2_abr`
voit `o2_ext` en `E2` ; dans la zone terminale, `o2_r1` n'a plus de route externe mais une route
par défaut (`::/0`, `IE`) injectée par `o2_abr`.

Évaluation : `o2_adjacencies` (2), `o2_abr` (2 : zones 0 et 1 sur les bonnes interfaces),
`o2_range` (3 : ce préfixe et aucun des trois /64 dans la table d'`o2_r0`), `o2_external` (2 :
`o2_ext` externe sur `o2_abr`), `o2_stub` (3 : zone terminale des deux côtés, route par défaut,
plus de route externe sur `o2_r1`), `o2_ping` (2).
"""), solution=_vtysh_text(ns.solution_areas()), area1=area1)),
        )
        cheat_o2 = {'range': str(area1), 'summary_lsa': 'inter-area-prefix', 'stub_gets': 'default'}
        q2 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site o2"),
            hash="021b83c15d469504",
            description=tr("""
- préfixe qui résume la zone 1 : @@{range:[0-9a-fA-F:/]+}@@
- LSA qui porte ce résumé dans la zone 0 :
  @@{summary_lsa:>Router-LSA>>>router|Intra-Area-Prefix-LSA>>>intra-area-prefix|Inter-Area-Prefix-LSA>>>inter-area-prefix|Inter-Area-Router-LSA>>>inter-area-router|AS-External-LSA>>>as-external}@@
- ce qu'une zone terminale reçoit à la place des routes externes :
  @@{stub_gets:>une route par défaut>>>default|rien>>>nothing|les routes externes résumées>>>summarized|les routes de la zone 0 seulement>>>backbone}@@
""")
            + hint(tr("""
**Indice 1.**

- le préfixe : celui que vous avez donné à `area 1 range`, que `show ipv6 ospf6 route`
  montre sur `o2_r0` ;
- la LSA du résumé : `show ipv6 ospf6 database` sur `o2_r0`, et le tableau des LSA de la section
  @@ref:ospfv3@@ ;
- ce que reçoit la zone terminale : la section @@ref:ospfv3-areas@@, et la table d'`o2_r1`.
"""))
            + hint(tr("""
**Indice 2.**

- Le préfixe se répond avec sa longueur (`préfixe/longueur`), écrit comme dans la table
  d'`o2_r0`.
- Dans la base de données d'`o2_r0`, la LSA du résumé est émise par l'ABR : son `AdvRouter` est
  `{rid_abr}` et son `Payload` est votre préfixe. Les abréviations de la colonne `Type` sont expliquées
  dans la section @@ref:frr-ospf6@@.
- Pour la zone terminale, comparez la table d'`o2_r1` sans et avec `stub` : cherchez la ligne qui
  disparaît et celle qui arrive.
""").format(rid_abr=ROUTER_ID['o2_abr']), level=2)
            + hint(tr("""
**Indice 3.** Sur `o2_r0`, dans `vtysh` :

```
show ipv6 ospf6 route
show ipv6 ospf6 database
```

La ligne `IE` des routes donne le préfixe. Dans la base de données, prenez la ligne qui a ce préfixe
dans sa colonne `Payload`, puis cherchez l'abréviation de sa colonne `Type` dans le tableau de la
section @@ref:frr-ospf6@@.

Sur `o2_r1`, dans `vtysh` :

```
show ipv6 ospf6 route
```

La réponse est la ligne dont le préfixe n'est celui d'aucun réseau du plan d'adressage.
"""), level=3)
            + instructor(tr("""
**Solution.** **`{area1}`** ; une **Inter-Area-Prefix-LSA** émise par `o2_abr` ; une **route par
défaut** (`::/0`).

Évaluation : `o2_q_range` (1) ; pour l'enseignant seulement : `o2_q_summary_lsa`, `o2_q_stub`
(1 chacun).
""").format(area1=area1)),
            cheat_answers={"final": cheat_o2, "solve_areas": cheat_o2},
        )
        self.add_grade_element(
            title=no_tr("o2_adjacencies"), max_grade=2, grade_part=part2,
            grade=int(neighbor_is_full(o2_nb['o2_r0'], interface=iface('o2_r0', 'o2_l0')))
            + int(neighbor_is_full(o2_nb['o2_r1'], interface=iface('o2_r1', 'o2_l1'))),
            description=tr("voisinages OSPFv3 Full dans les deux zones"),
        )
        abr_areas = o2_info['o2_abr'].get('areas') or {}
        self.add_grade_element(
            title=no_tr("o2_abr"), max_grade=2, grade_part=part2,
            grade=2 * int(iface('o2_abr', 'o2_l0') in (abr_areas.get('0.0.0.0') or {}).get('interfaces', [])
                          and iface('o2_abr', 'o2_l1') in (abr_areas.get('0.0.0.1') or {}).get('interfaces', [])),
            description=tr("o2_abr est un ABR entre les zones 0 et 1"),
        )
        r0_routes = o2_routes['o2_r0']
        area1_nets = [ns.net(n) for n in O2_AREA1_NETS]
        # the stored prefix differs in a project started before 2026-12-23 only: its /60 still counts there
        area1_accepted = {area1, d.nets6.o2_area1}
        self.add_grade_element(
            title=no_tr("o2_range"), max_grade=3, grade_part=part2,
            grade=3 * int(any((r0_routes.get(str(p)) or {}).get('type') == 'inter-area' for p in area1_accepted)
                          and not any(str(n) in r0_routes for n in area1_nets)),
            description=tr("la zone 1 résumée par le préfixe le plus long qui contient ses trois réseaux"),
        )
        self.add_grade_element(
            title=no_tr("o2_external"), max_grade=2, grade_part=part2,
            grade=2 * int(str((o2_routes['o2_abr'].get(str(ns.net('o2_ext'))) or {}).get('type')).startswith('external')),
            description=tr("o2_ext annoncé comme route externe"),
        )
        r1_routes = o2_routes['o2_r1']
        r1_default = (r1_routes.get('::/0') or {}).get('type') == 'inter-area'
        stub_both = bool((abr_areas.get('0.0.0.1') or {}).get('stub')
                         and ((o2_info['o2_r1'].get('areas') or {}).get('0.0.0.1') or {}).get('stub'))
        self.add_grade_element(
            title=no_tr("o2_stub"), max_grade=3, grade_part=part2,
            grade=int(stub_both) + int(r1_default)
            + int(r1_default and not any(str(r['type']).startswith('external') for r in r1_routes.values())),
            description=tr("zone 1 terminale : une route par défaut, aucune route externe"),
        )
        self.add_grade_element(
            title=no_tr("o2_ping"), max_grade=2, grade_part=part2, grade=2 * int(o2_ping),
            description=tr("o2_h1 joint o2_srv"),
        )
        self.add_grade_element(
            title=no_tr("o2_q_range"), max_grade=1, grade_part=part2,
            grade=int(_ipv6_net(q2.get('range')) in area1_accepted), description=tr("préfixe du résumé"),
        )
        for field, title_ in (('summary_lsa', 'o2_q_summary_lsa'), ('stub_gets', 'o2_q_stub')):
            self.add_grade_element(
                title=no_tr(title_), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
                grade=int(_norm(q2.get(field)) == cheat_o2[field]), description=tr("question de cours sur les zones"),
            )

        # =====================================================================
        # Part 3 — eBGP / MP-BGP (eb)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("ebgp"), tr("Partie 3 — eBGP en IPv6 (site eb)"))
        isp_link = a('eb_isp', 'eb_link')
        self.question_dummy(
            section=self.section(0),
            title=tr("eBGP multiprotocole avec un fournisseur"),
            hash="072f3369a62cff15",
            description=tr("""
Votre AS {as_eb} (`eb_r1`, le réseau `eb_lan` et l'hôte `eb_h`) a reçu le préfixe `{eb48}`. Son
fournisseur `eb_isp` (AS {as_isp}, déjà configuré) vous attend sur le lien `eb_link` : `eb_r1` y
a l'adresse `{r1_link}`, `eb_isp` l'adresse `{isp_link}`. Derrière lui se trouve le serveur
`eb_srv` (`{srv}`). Sections @@ref:mpbgp@@ et @@ref:ebgp@@.

1. Configurez BGP sur `eb_r1` : AS {as_eb}, router-id `{rid}`, le voisin `eb_isp` activé dans la
   **seule** famille IPv6 unicast, une politique « tout accepter » en entrée et en sortie.
2. Annoncez le préfixe `{eb48}` de votre AS (et lui seul).
3. Vérifiez : `show bgp ipv6 unicast summary`, `show bgp ipv6 unicast`, `ip -6 route`, puis
   `ping eb_srv` depuis `eb_h`.
4. Regardez le détail de la route reçue d'`eb_isp` (`show bgp ipv6 unicast <préfixe>`) : quels
   sont ses prochains sauts ? Lequel est installé dans le noyau ?
""").format(as_eb=AS_OF['eb_r1'], eb48=b('eb'), as_isp=AS_OF['eb_isp'], r1_link=a('eb_r1', 'eb_link'),
            isp_link=isp_link, srv=d.ips6.eb_srv.ip, rid=ROUTER_ID['eb_r1'])
            + hint(tr("""
**Indice 1.** Le bloc `router bgp` d'un voisin IPv6 est à la fin de la section @@ref:mpbgp@@ ; la
politique « tout accepter » et la condition pour qu'un préfixe soit annoncé, dans la section
@@ref:ebgp@@ ; les commandes de contrôle, dans la section @@ref:frr-bgp@@.
"""))
            + hint(tr("""
**Indice 2.**

- `show bgp ipv6 unicast summary` répond `% No BGP neighbors found` alors que vous avez
  déclaré le voisin : il n'est pas activé dans la famille IPv6 unicast.
- `(Policy)` à la place des nombres de préfixes : la session est établie, mais il manque une route-map,
  en entrée ou en sortie.
- `show bgp ipv6 unicast` montre `{mine}` sans `*>` devant : le préfixe n'est pas dans la table de
  routage, où `eb_r1` n'a qu'un /64 ; `show bgp ipv6 unicast {mine}` le dit aussi (`import-check`).
- `ping eb_srv` répond `Destination unreachable: No route`, envoyé par `eb_r1` : il n'a pas encore reçu
  la route de son fournisseur.
""").format(mine=b('eb')), level=2)
            + hint(tr("""
**Indice 3.** Sur `eb_r1`, dans `vtysh`, après `configure terminal` :

```
ipv6 route {mine} blackhole
route-map ALL permit 10
exit
router bgp {as_eb}
 bgp router-id {rid}
 no bgp default ipv4-unicast
 neighbor {isp} remote-as {as_isp}
 address-family ipv6 unicast
  network {mine}
  neighbor {isp} activate
  neighbor {isp} route-map ALL in
  neighbor {isp} route-map ALL out
 exit-address-family
exit
```

puis `end` et `write`. Quelques secondes après, `show bgp ipv6 unicast summary` compte un préfixe reçu,
et `ping eb_srv` répond sur `eb_h`.
""").format(mine=b('eb'), as_eb=AS_OF['eb_r1'], rid=ROUTER_ID['eb_r1'], isp=isp_link,
                  as_isp=AS_OF['eb_isp']), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Sans la route vers le trou noir, le `network` reste `inaccessible, import-check enabled` et
n'est pas annoncé ; sans route-map, la session est `(Policy)`. La route d'`eb_isp` porte deux
prochains sauts : `{isp_link}` (global) et `{isp_ll}` (link-local), et c'est la link-local qui
est installée dans le noyau.

Évaluation : `eb_router_id` (1), `eb_session` (3 : session établie en IPv6 unicast, vue par
`eb_isp`), `eb_policy` (1 : des préfixes reçus, pas de `(Policy)`), `eb_announce` (3 : `eb_isp`
a `{eb48}` avec l'AS_PATH `{as_eb}`), `eb_kernel` (2 : route BGP dans le noyau via une
link-local), `eb_ping` (3).
"""), solution=_vtysh_text(ns.solution_ebgp()), isp_link=isp_link, isp_ll=ll('eb_isp', 'eb_link'),
            eb48=b('eb'), as_eb=AS_OF['eb_r1'])),
        )
        cheat_eb = {'afi_safi': '2/1', 'attribute': 'mp_reach_nlri', 'nh_global': str(isp_link),
                    'nh_ll': str(ll('eb_isp', 'eb_link'))}
        q3 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site eb"),
            hash="36a0801b05eade39",
            description=tr("""
- AFI / SAFI de la famille IPv6 unicast (sous la forme `AFI/SAFI`) : @@{afi_safi:[0-9 /]+}@@
- attribut BGP qui transporte les préfixes IPv6 :
  @@{attribute:>NEXT_HOP>>>next_hop|MP_REACH_NLRI>>>mp_reach_nlri|AS_PATH>>>as_path|COMMUNITIES>>>communities|ORIGINATOR_ID>>>originator_id}@@
- prochain saut **global** de la route d'`eb_isp` reçue par `eb_r1` : @@{nh_global:[0-9a-zA-Z:%./]+}@@
- prochain saut **link-local** de cette route : @@{nh_ll:[0-9a-zA-Z:%./]+}@@
""")
            + hint(tr("""
**Indice 1.**

- AFI / SAFI : le tableau des familles de la section @@ref:mpbgp@@ ;
- l'attribut : la même section, sous ce tableau ;
- les deux prochains sauts : `show bgp ipv6 unicast` suivi du préfixe d'`eb_isp`, sur `eb_r1`.
"""))
            + hint(tr("""
**Indice 2.**

- Demandez le détail du préfixe d'`eb_isp`, pas du vôtre : pour un préfixe que `eb_r1`
  annonce lui-même, le prochain saut est `::`.
- Le détail montre deux adresses pour un seul chemin, l'une sous l'autre. Les premiers chiffres disent
  laquelle est link-local : section @@ref:ipv6-routing@@.
- `show bgp ipv6 unicast` sans préfixe et `ip -6 route` n'en montrent qu'une des deux : cela ne suffit
  pas.
- Pour l'attribut, cherchez dans la section ce qui voyage à part pour les familles autres qu'IPv4.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `eb_r1`, dans `vtysh` :

```
show bgp ipv6 unicast {isp48}
```

Sous l'AS_PATH `{as_isp}`, l'adresse avant `from` est le prochain saut global ; l'adresse entre
parenthèses au début de la ligne suivante est le prochain saut link-local.

Dans la section @@ref:mpbgp@@ : la ligne « IPv6 unicast » du tableau donne les deux nombres, et le
deuxième point de la liste qui le suit nomme l'attribut des préfixes annoncés (pas celui de leurs
retraits).
""").format(isp48=b('eb_isp'), as_isp=AS_OF['eb_isp']), level=3)
            + instructor(tr("""
**Solution.** **2/1** ; **MP_REACH_NLRI** (attribut 14) ; **`{nh_global}`** et **`{nh_ll}`**.

Évaluation : `eb_q_afi_safi`, `eb_q_nh_global`, `eb_q_nh_ll` (1 chacun) ; pour l'enseignant
seulement : `eb_q_attribute` (1).
""").format(nh_global=cheat_eb['nh_global'], nh_ll=cheat_eb['nh_ll'])),
            cheat_answers={"final": cheat_eb, "solve_ebgp": cheat_eb},
        )
        r1_bgp = (eb_cfg.get('router_bgp') or {}) if eb_cfg else {}
        self.add_grade_element(
            title=no_tr("eb_router_id"), max_grade=1, grade_part=part3,
            grade=int(r1_bgp.get('router_id') == ROUTER_ID['eb_r1']), description=tr("router-id BGP donné"),
        )
        isp_peer = (eb_isp_summary.get('peers') or {}).get(str(a('eb_r1', 'eb_link'))) or {}
        self.add_grade_element(
            title=no_tr("eb_session"), max_grade=3, grade_part=part3, grade=3 * int(bool(isp_peer.get('established'))),
            description=tr("session eBGP établie en IPv6 unicast"),
        )
        r1_peer = next((p for ip, p in (eb_r1_summary.get('peers') or {}).items() if _same_address(ip, isp_link)), {})
        self.add_grade_element(
            title=no_tr("eb_policy"), max_grade=1, grade_part=part3,
            grade=int(bool(r1_peer.get('established')) and not r1_peer.get('policy_blocked') and r1_peer.get('pfx_rcd', 0) >= 1),
            description=tr("politique en place : des préfixes reçus"),
        )
        announced = bgp_best_path(eb_isp_routes, b('eb'))
        self.add_grade_element(
            title=no_tr("eb_announce"), max_grade=3, grade_part=part3,
            grade=3 * int(bool(announced.get('valid')) and announced.get('as_list') == [AS_OF['eb_r1']]),
            description=tr("le /48 de l'AS annoncé au fournisseur"),
        )
        eb_nh = _kernel_nexthops(eb_k, b('eb_isp'), bgp=True)
        self.add_grade_element(
            title=no_tr("eb_kernel"), max_grade=2, grade_part=part3,
            grade=2 * int(bool(eb_nh) and all(_is_link_local(gw) for gw, _dev in eb_nh)),
            description=tr("route BGP dans le noyau, via une link-local"),
        )
        self.add_grade_element(
            title=no_tr("eb_ping"), max_grade=3, grade_part=part3, grade=3 * int(eb_ping),
            description=tr("eb_h joint eb_srv"),
        )
        self.add_grade_element(
            title=no_tr("eb_q_afi_safi"), max_grade=1, grade_part=part3, grade=int(_ints(q3.get('afi_safi')) == [2, 1]),
            description=tr("AFI / SAFI d'IPv6 unicast"),
        )
        self.add_grade_element(
            title=no_tr("eb_q_attribute"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
            grade=int(_norm(q3.get('attribute')) == cheat_eb['attribute']), description=tr("attribut MP_REACH_NLRI"),
        )
        self.add_grade_element(
            title=no_tr("eb_q_nh_global"), max_grade=1, grade_part=part3,
            grade=int(same_ipv6(q3.get('nh_global'), isp_link)), description=tr("prochain saut global"),
        )
        self.add_grade_element(
            title=no_tr("eb_q_nh_ll"), max_grade=1, grade_part=part3,
            grade=int(same_ipv6(q3.get('nh_ll'), ll('eb_isp', 'eb_link'))), description=tr("prochain saut link-local"),
        )

        # =====================================================================
        # Part 4 — iBGP (ib)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("ibgp"), tr("Partie 4 — iBGP entre adresses de bouclage (site ib)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("iBGP : maillage complet et next-hop-self"),
            hash="6e50ef762ae72cc6",
            description=tr("""
L'AS {as_ib} a trois routeurs en ligne : `ib_r1` (bordure, relié au fournisseur `ib_isp`, AS
{as_isp}), `ib_r2` et `ib_r3` (le réseau `ib_lan` et l'hôte `ib_h`). OSPFv3 tourne déjà entre
eux et annonce leurs adresses de bouclage (`ib_r1-lo` `{lo1}`, `ib_r2-lo` `{lo2}`, `ib_r3-lo`
`{lo3}`) ; la session eBGP d'`ib_r1` avec `ib_isp` est en place et annonce `{ib48}`. Pourtant
`ib_h` ne joint pas `ib_srv` (`{srv}`). Section @@ref:ibgp@@.

1. Regardez les tables BGP et les tables de routage des trois routeurs : lequel connaît la
   route vers `ib_srv` ?
2. Montez le **maillage complet** iBGP entre les trois routeurs, **entre leurs adresses de
   bouclage**, en IPv6 unicast seulement (router-id donnés). Regardez sur `ib_r3` la route
   reçue : son prochain saut, est-elle utilisable ?
3. Corrigez avec `next-hop-self` sur `ib_r1`, puis vérifiez `ping ib_srv` depuis `ib_h`.
""").format(as_ib=AS_OF['ib_r1'], as_isp=AS_OF['ib_isp'], lo1=lo('ib_r1'), lo2=lo('ib_r2'), lo3=lo('ib_r3'),
            ib48=b('ib'), srv=d.ips6.ib_srv.ip)
            + hint(tr("""
**Indice 1.** Les trois règles d'iBGP (maillage, sessions entre adresses de bouclage, prochain saut)
sont dans la section @@ref:ibgp@@ ; l'activation d'un voisin en IPv6, dans la section @@ref:mpbgp@@.
`show running-config` sur `ib_r1` montre ce qui est déjà configuré : gardez-le.
"""))
            + hint(tr("""
**Indice 2.**

- Avant de taper les sessions, `ip -6 route` doit montrer sur chaque routeur les deux
  autres adresses de bouclage : OSPFv3 met environ 45 s au démarrage du projet, et une session ouverte
  trop tôt échoue, puis tarde à réessayer.
- `Active` et `never` dans `show bgp ipv6 unicast summary` : `update-source lo` manque d'un côté, ou
  l'adresse du voisin n'est pas celle de sa boucle.
- `inaccessible` dans `show bgp ipv6 unicast {isp48}` : la route est reçue, mais OSPFv3 ne connaît pas
  son prochain saut.
- `next-hop-self` se met vers **chacun** des deux voisins iBGP d'`ib_r1` : oublié vers `ib_r2`, `ib_r3`
  a une bonne route et `ping` répond pourtant `Destination unreachable: No route`, envoyé par `ib_r2`.
""").format(isp48=b('ib_isp')), level=2)
            + hint(tr("""
**Indice 3.** Quand `ip -6 route` montre sur les trois routeurs les adresses de bouclage des deux
autres, dans `vtysh`, après `configure terminal`, sur `ib_r1` :

```
router bgp {asn}
 neighbor {lo2} remote-as {asn}
 neighbor {lo2} update-source lo
 neighbor {lo3} remote-as {asn}
 neighbor {lo3} update-source lo
 address-family ipv6 unicast
  neighbor {lo2} activate
  neighbor {lo3} activate
 exit-address-family
exit
```

sur `ib_r2` :

```
router bgp {asn}
 bgp router-id {rid2}
 no bgp default ipv4-unicast
 neighbor {lo1} remote-as {asn}
 neighbor {lo1} update-source lo
 neighbor {lo3} remote-as {asn}
 neighbor {lo3} update-source lo
 address-family ipv6 unicast
  neighbor {lo1} activate
  neighbor {lo3} activate
 exit-address-family
exit
```

et sur `ib_r3` :

```
router bgp {asn}
 bgp router-id {rid3}
 no bgp default ipv4-unicast
 neighbor {lo1} remote-as {asn}
 neighbor {lo1} update-source lo
 neighbor {lo2} remote-as {asn}
 neighbor {lo2} update-source lo
 address-family ipv6 unicast
  neighbor {lo1} activate
  neighbor {lo2} activate
 exit-address-family
exit
```

puis `end` et `write` sur chacun. Regardez la route reçue sur `ib_r3` (et son prochain saut, demandé à
la question suivante), puis, de la même façon, sur `ib_r1` :

```
router bgp {asn}
 address-family ipv6 unicast
  neighbor {lo2} next-hop-self
  neighbor {lo3} next-hop-self
 exit-address-family
exit
```
""").format(asn=AS_OF['ib_r1'], lo1=lo('ib_r1'), lo2=lo('ib_r2'), lo3=lo('ib_r3'),
                  rid2=ROUTER_ID['ib_r2'], rid3=ROUTER_ID['ib_r3']), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Sans `next-hop-self`, `ib_r3` reçoit la route de `{isp48}` avec le prochain saut `{nh_before}`
(l'adresse d'`ib_isp` sur `ib_link`, lien qu'OSPFv3 ne connaît pas) : la route est
`inaccessible`. Avec, le prochain saut est la boucle d'`ib_r1` (`{lo1}`), jointe par OSPFv3.
`ib_r2` doit avoir la route aussi : c'est lui qui relaie les paquets d'`ib_r3` vers `ib_r1`.

Évaluation : `ib_session_ib_r1_ib_r2`, `ib_session_ib_r1_ib_r3`, `ib_session_ib_r2_ib_r3`
(1 chacune : session iBGP établie entre les adresses de bouclage, active en IPv6),
`ib_next_hop_self` (3 : sur `ib_r3`, le prochain saut est la boucle d'`ib_r1`), `ib_r2_route`
(2 : route BGP dans le noyau d'`ib_r2`), `ib_ping` (3).
"""), solution=_vtysh_text(ns.solution_ibgp()), isp48=b('ib_isp'), nh_before=a('ib_isp', 'ib_link'),
            lo1=lo('ib_r1'))),
        )
        cheat_ib = {'why_loopback': 'survives_link_failure', 'nh_before': str(a('ib_isp', 'ib_link')),
                    'why_r2': 'transit_router', 'mesh10': '45'}
        q4 = self.question_form(
            section=self.section(1),
            title=tr("Questions sur le site ib"),
            hash="391b2d8da88f4491",
            description=tr("""
- on monte les sessions iBGP entre adresses de bouclage parce qu'une telle adresse :
  @@{why_loopback:>ne tombe avec aucune interface : la session survit à la panne d'un lien>>>survives_link_failure|accélère l'établissement de la session>>>faster|dispense de la politique de la RFC 8212>>>rfc8212|est imposée par le protocole en iBGP>>>mandatory}@@
- prochain saut de la route d'`ib_isp` vue par `ib_r3` **sans** `next-hop-self` :
  @@{nh_before:[0-9a-zA-Z:%./]+}@@
- `ib_r2`, qui n'a aucun voisin externe, doit parler BGP parce que :
  @@{why_r2:>il est traversé par le trafic vers l'extérieur et OSPFv3 ne transporte pas les routes externes>>>transit_router|il doit annoncer le /48 de l'AS>>>announce|il est le réflecteur de routes de l'AS>>>reflector|la session entre ib_r1 et ib_r3 passe par lui>>>session_path}@@
- nombre de sessions iBGP d'un maillage complet de 10 routeurs : @@{mesh10:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.**

- les deux listes et le nombre de sessions : la section @@ref:ibgp@@ ;
- le prochain saut sans `next-hop-self` : le détail de la route (`show bgp ipv6 unicast` suivi du
  préfixe d'`ib_isp`) sur `ib_r3`, avant l'étape 3.
"""))
            + hint(tr("""
**Indice 2.**

- `next-hop-self` est déjà en place ? Pas besoin de le retirer : en iBGP, le prochain
  saut est transmis tel quel, et celui qu'aurait `ib_r3` se lit donc sur `ib_r1`, dans le détail de la
  même route. C'est l'adresse globale qui est demandée.
- Pour les deux listes, cherchez dans la section la règle qui parle des adresses de bouclage, puis la
  phrase sur ce que l'IGP transporte : un seul des choix dit la même chose.
- Pour le maillage, une session relie deux routeurs : comptez les paires, chacune une seule fois.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `ib_r1`, dans `vtysh` (ou sur `ib_r3`, avant `next-hop-self`) :

```
show bgp ipv6 unicast {isp48}
```

L'adresse à recopier est la première de la ligne qui contient `from`.

Dans la section @@ref:ibgp@@ : la formule du maillage complet est dans la première règle, à calculer
pour n = 10 ; la raison des adresses de bouclage est la première phrase de la deuxième règle ; celle
d'`ib_r2` est la phrase en gras à la fin de la section.
""").format(isp48=b('ib_isp')), level=3)
            + instructor(tr("""
**Solution.** Une adresse de bouclage **ne tombe avec aucune interface** ; **`{nh_before}`** ;
**`ib_r2` est traversé** par le trafic et OSPFv3 ne connaît pas les routes externes ;
10 × 9 / 2 = **45** sessions.

Évaluation : `ib_q_nh_before`, `ib_q_mesh` (1 chacun) ; pour l'enseignant seulement :
`ib_q_why_loopback`, `ib_q_why_r2` (1 chacun).
""").format(nh_before=cheat_ib['nh_before'])),
            cheat_answers={"final": cheat_ib, "solve_ibgp": cheat_ib},
        )
        for x, y in ib_pairs:
            n = ib_nb[(x, y)]
            self.add_grade_element(
                title=no_tr(f"ib_session_{x}_{y}"), max_grade=1, grade_part=part4,
                grade=int(bool(n.get('established')) and n.get('link') == 'internal' and bool(n.get('af'))
                          and _same_address(n.get('local_host'), lo(x)) and _same_address(n.get('foreign_host'), lo(y))),
                description=tr("session iBGP entre adresses de bouclage"),
            )
        r3_best = bgp_best_path(ib_r3_routes, b('ib_isp'))
        self.add_grade_element(
            title=no_tr("ib_next_hop_self"), max_grade=3, grade_part=part4,
            grade=3 * int(bool(r3_best.get('valid')) and _same_address(r3_best.get('nexthop_global'), lo('ib_r1'))),
            description=tr("next-hop-self : prochain saut = boucle d'ib_r1"),
        )
        self.add_grade_element(
            title=no_tr("ib_r2_route"), max_grade=2, grade_part=part4,
            grade=2 * int(bool(_kernel_nexthops(ib_k2, b('ib_isp'), bgp=True))),
            description=tr("ib_r2 a la route externe"),
        )
        self.add_grade_element(
            title=no_tr("ib_ping"), max_grade=3, grade_part=part4, grade=3 * int(ib_ping),
            description=tr("ib_h joint ib_srv"),
        )
        self.add_grade_element(
            title=no_tr("ib_q_nh_before"), max_grade=1, grade_part=part4,
            grade=int(same_ipv6(q4.get('nh_before'), a('ib_isp', 'ib_link'))),
            description=tr("prochain saut sans next-hop-self"),
        )
        self.add_grade_element(
            title=no_tr("ib_q_mesh"), max_grade=1, grade_part=part4, grade=int(_ints(q4.get('mesh10')) == [45]),
            description=tr("taille d'un maillage complet"),
        )
        for field, title_ in (('why_loopback', 'ib_q_why_loopback'), ('why_r2', 'ib_q_why_r2')):
            self.add_grade_element(
                title=no_tr(title_), max_grade=1, grade_part=part4, scope=CHOICE_SCOPE,
                grade=int(_norm(q4.get(field)) == cheat_ib[field]), description=tr("question de cours sur iBGP"),
            )

        # =====================================================================
        # Part 5 — policies (po)
        # =====================================================================
        part5 = self.add_grade_part(no_tr("policy"), tr("Partie 5 — Politiques BGP (site po)"))
        ispa, ispb = a('po_ispa', 'po_la'), a('po_ispb', 'po_lb')
        path_b = [AS_OF['po_ispb']] + [AS_OF['po_r1']] * (1 + PREPEND_COUNT)
        self.question_dummy(
            section=self.section(0),
            title=tr("Deux fournisseurs : préférences, prepend, transit, bogons"),
            hash="8ccaed5541b7138f",
            description=tr("""
L'AS {as_po} (`po_r1`, le réseau `po_lan` et l'hôte `po_h`, le préfixe `{po48}`) a deux
fournisseurs : `po_ispa` (ISP A, AS {as_a}) et `po_ispb` (ISP B, AS {as_b}), reliés tous deux à
« l'Internet » `po_inet` (AS {as_inet}, le serveur `po_srv`, le préfixe `{inet48}`). Les sessions
de `po_r1` sont en place, avec quatre route-maps vides qui acceptent tout : `ISPA-IN`,
`ISPA-OUT`, `ISPB-IN` et `ISPB-OUT`. Section @@ref:policies@@.

Objectifs, à atteindre en complétant ces route-maps (et des listes de préfixes) :

1. **Trafic sortant par ISP A** : `po_r1` doit préférer les routes d'ISP A, avec une
   local-preference de {lp}. Aujourd'hui il préfère ISP B pour joindre `{inet48}` : pourquoi ?
2. **Trafic entrant par ISP A** : l'Internet doit joindre `{po48}` par ISP A. Annoncez votre
   préfixe à ISP B avec votre numéro d'AS ajouté **deux fois** de plus (prepend).
3. **Pas de transit** : n'annoncez à chaque fournisseur que `{po48}`. Que fait `po_r1`
   aujourd'hui des routes apprises d'ISP A ?
4. **Bogons** : n'acceptez des fournisseurs que des préfixes de `2000::/3` de longueur au plus
   /48, à l'exception de ceux de `2001:db8::/32`. ISP B vous envoie en ce moment des préfixes qui
   ne passent pas ce filtre : lesquels ?

Après chaque modification : `clear bgp ipv6 unicast * soft`, puis `show bgp ipv6 unicast` et
`show bgp ipv6 unicast neighbors <adresse d'un ISP> advertised-routes`.
""").format(as_po=AS_OF['po_r1'], po48=b('po'), as_a=AS_OF['po_ispa'], as_b=AS_OF['po_ispb'],
            as_inet=AS_OF['po_inet'], inet48=b('po_inet'), lp=LOCAL_PREF)
            + hint(tr("""
**Indice 1.** Le choix du meilleur chemin, les leviers dans chaque sens, la syntaxe des listes de
préfixes et celle des route-maps sont dans la section @@ref:policies@@. `show running-config` sur
`po_r1` montre les quatre route-maps, déjà attachées aux voisins : il n'y a rien à changer dans
`router bgp`.
"""))
            + hint(tr("""
**Indice 2.**

- `match ipv6 address MINE`, sans le mot `prefix-list`, est accepté sans message, mais
  plus aucune route ne correspond : `advertised-routes` devient vide.
- Une ligne `permit 2000::/3` sans `le` n'accepte que ce préfixe exact : le fournisseur passe à 0
  préfixe reçu dans `show bgp ipv6 unicast summary`.
- `2001:db8::/32` est **dans** `2000::/3` : la ligne qui le refuse doit avoir un numéro plus petit, et
  un `le` qui couvre les préfixes plus longs.
- Filtrez **les deux** entrées : ISP A vous transmet aussi des préfixes venus d'ISP B, par l'Internet.
- À la fin, `advertised-routes` vers chaque fournisseur ne montre plus qu'une ligne, et
  `show bgp ipv6 unicast` garde les deux chemins vers le préfixe de l'Internet.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `po_r1`, dans `vtysh`, après `configure terminal` :

```
ipv6 prefix-list BOGONS seq 5 deny {doc} le 128
ipv6 prefix-list BOGONS seq 10 permit {gua} le {maxlen}
ipv6 prefix-list MINE seq 5 permit {mine}
route-map ISPA-IN permit 10
 match ipv6 address prefix-list BOGONS
 set local-preference {lp}
exit
route-map ISPB-IN permit 10
 match ipv6 address prefix-list BOGONS
exit
route-map ISPA-OUT permit 10
 match ipv6 address prefix-list MINE
exit
route-map ISPB-OUT permit 10
 match ipv6 address prefix-list MINE
 set as-path prepend {asn} {asn}
exit
```

puis `end`, `write`, et toujours dans `vtysh` :

```
clear bgp ipv6 unicast * soft
show bgp ipv6 unicast
show bgp ipv6 unicast neighbors {ispa} advertised-routes
show bgp ipv6 unicast neighbors {ispb} advertised-routes
```
""").format(doc=BOGON_DOC, gua=GLOBAL_UNICAST, maxlen=MAX_ACCEPTED_PREFIXLEN, mine=b('po'),
                  lp=LOCAL_PREF, asn=AS_OF['po_r1'], ispa=ispa, ispb=ispb), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

ISP A ajoute son AS une fois à toutes ses annonces : sans local-preference, le chemin par ISP B
est plus court. Sans filtre de sortie, `po_r1` réannonce à chaque fournisseur les routes de
l'autre (transit). ISP B envoie `{ula}` (adresses uniques locales), `{doc}` (documentation) et
`{long}` (plus long qu'un /48).

Évaluation : `po_local_pref` (3 : meilleur chemin vers `{inet48}` par ISP A, local-preference
au-dessus de 100), `po_prepend` (3 : `po_inet` passe par ISP A, le chemin par ISP B a l'AS
{as_po} trois fois), `po_no_transit_a`, `po_no_transit_b` (2 chacun : seul `{po48}` est
annoncé), `po_bogons` (3 : aucun des trois préfixes dans la table, `{inet48}` toujours reçu des
deux fournisseurs).
"""), solution=_vtysh_text(ns.solution_policy()), ula=d.nets6.junk_ula, doc=d.nets6.junk_doc,
            long=d.nets6.junk_long, inet48=b('po_inet'), as_po=AS_OF['po_r1'], po48=b('po'))),
        )
        cheat_po = {'decision': 'local_pref', 'path_b': " ".join(str(x) for x in path_b), 'why_long': 'table_hijack',
                    'med': 'neighbor_as'}
        q5 = self.question_form(
            section=self.section(1),
            title=tr("Questions sur le site po"),
            hash="649efd729335e03d",
            description=tr("""
- critère examiné **en premier** pour départager deux chemins :
  @@{{decision:>la local-preference>>>local_pref|la longueur de l'AS_PATH>>>as_path|le MED>>>med|le router-id>>>router_id}}@@
- AS_PATH de `{po48}` reçu par `po_inet` **par ISP B**, une fois le prepend en place (numéros
  séparés par des espaces) : @@{{path_b:[0-9 ]+}}@@
- on refuse les préfixes plus longs qu'un /48 :
  @@{{why_long:>pour limiter la taille de la table et les détournements par préfixe plus spécifique>>>table_hijack|parce qu'un /64 n'est pas routable>>>not_routable|parce que BGP ne peut pas transporter un /64>>>bgp_limit|pour économiser la bande passante des sessions>>>bandwidth}}@@
- le MED aurait-il pu remplacer le prepend pour attirer le trafic de l'Internet par ISP A ?
  @@{{med:>non : le MED n'est comparé qu'entre chemins venant d'un même AS voisin>>>neighbor_as|oui, il a le même effet>>>same|oui, mais seulement en iBGP>>>ibgp}}@@
""").format(po48=b('po'))
            + hint(tr("""
**Indice 1.** Tout est dans la section @@ref:policies@@ : le premier critère et le MED, dans la liste
numérotée ; le prepend, dans le paragraphe des leviers ; la longueur des préfixes, dans celui sur ce
qu'on reçoit. `po_inet` n'a pas de terminal : son AS_PATH se construit à la main, avec les numéros d'AS
de la question précédente.
"""))
            + hint(tr("""
**Indice 2.**

- Regardez les AS_PATH de `show bgp ipv6 unicast` sur `po_r1` : le voisin qui vient
  d'annoncer la route est à gauche, l'AS d'origine à droite, et les chemins par ISP A montrent à quoi
  ressemble un AS qui s'ajoute plusieurs fois.
- Le premier critère de la liste numérotée ne figure pas toujours parmi les choix : prenez alors le
  premier qui y figure.
- Pour le MED, lisez la condition entre parenthèses dans la liste, et comparez-la aux deux AS par
  lesquels l'Internet reçoit votre préfixe.
"""), level=2)
            + hint(tr("""
**Indice 3.** L'AS_PATH reçu par `po_inet` s'écrit de gauche à droite : d'abord le numéro d'AS d'ISP B,
qui le lui annonce ; puis le vôtre, autant de fois que `po_r1` l'a mis, c'est-à-dire une fois comme dans
toute annonce eBGP, plus une fois par numéro de la ligne `set as-path prepend`. Pour voir les autres
AS_PATH, sur `po_r1`, dans `vtysh` :

```
show bgp ipv6 unicast
```

Dans la section @@ref:policies@@ : parcourez la liste numérotée depuis le haut et arrêtez-vous au
premier critère proposé ; lisez la parenthèse du critère MED ; la raison de la limite à /48 est la fin
du paragraphe qui commence par « Filtrer ce qu'on reçoit ».
"""), level=3)
            + instructor(tr("""
**Solution.** La **local-preference** (avant la longueur de l'AS_PATH) ; **`{path_b}`** ; pour
**limiter la table et les détournements** ; **non**, le MED ne départage que des chemins venant
d'un même AS voisin.

Évaluation : `po_q_path_b` (2) ; pour l'enseignant seulement : `po_q_decision`, `po_q_why_long`,
`po_q_med` (1 chacun).
""").format(path_b=cheat_po['path_b'])),
            cheat_answers={"final": cheat_po, "solve_policy": cheat_po},
        )
        best_out = bgp_best_path(po_r1_routes, b('po_inet'))
        self.add_grade_element(
            title=no_tr("po_local_pref"), max_grade=3, grade_part=part5,
            grade=3 * int(_same_address(best_out.get('peer'), ispa) and (best_out.get('locprf') or 100) > 100),
            description=tr("trafic sortant par ISP A (local-preference)"),
        )
        best_in = bgp_best_path(po_inet_routes, b('po'))
        via_b = [p for p in po_inet_routes.get(str(b('po')), []) if _same_address(p.get('peer'), a('po_ispb', 'po_ib'))]
        self.add_grade_element(
            title=no_tr("po_prepend"), max_grade=3, grade_part=part5,
            grade=3 * int(_same_address(best_in.get('peer'), a('po_ispa', 'po_ia')) and bool(via_b)
                          and all(p['as_list'].count(AS_OF['po_r1']) >= 1 + PREPEND_COUNT for p in via_b)),
            description=tr("trafic entrant par ISP A (prepend vers ISP B)"),
        )
        for isp, label in (('po_ispa', 'a'), ('po_ispb', 'b')):
            self.add_grade_element(
                title=no_tr(f"po_no_transit_{label}"), max_grade=2, grade_part=part5,
                grade=2 * int(set(po_adv[isp]) == {str(b('po'))}),
                description=tr("seul le préfixe de l'AS est annoncé au fournisseur"),
            )
        junk = [d.nets6.junk_ula, d.nets6.junk_doc, d.nets6.junk_long]
        srv_paths = po_r1_routes.get(str(b('po_inet')), [])
        from_both = all(any(_same_address(p.get('peer'), peer) for p in srv_paths) for peer in (ispa, ispb))
        self.add_grade_element(
            title=no_tr("po_bogons"), max_grade=3, grade_part=part5,
            grade=3 * int(from_both and not any(str(n) in po_r1_routes for n in junk)),
            description=tr("bogons et préfixes trop longs refusés"),
        )
        self.add_grade_element(
            title=no_tr("po_q_path_b"), max_grade=2, grade_part=part5, grade=2 * int(_ints(q5.get('path_b')) == path_b),
            description=tr("AS_PATH après le prepend"),
        )
        for field, title_ in (('decision', 'po_q_decision'), ('why_long', 'po_q_why_long'), ('med', 'po_q_med')):
            self.add_grade_element(
                title=no_tr(title_), max_grade=1, grade_part=part5, scope=CHOICE_SCOPE,
                grade=int(_norm(q5.get(field)) == cheat_po[field]), description=tr("question de cours sur les politiques"),
            )

        # =====================================================================
        # Part 6 — troubleshooting (fix)
        # =====================================================================
        part6 = self.add_grade_part(no_tr("fix"), tr("Partie 6 — Dépannage (site fix)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Quatre pannes"),
            hash="213e482ead5e739b",
            description=tr("""
L'AS {as_fix} a deux routeurs reliés par `fix_l12`, avec OSPFv3 entre eux : `fix_r1` (bordure,
relié au fournisseur `fix_isp`, AS {as_isp}) et `fix_r2` (le réseau `fix_lan` et l'hôte `fix_h`).
`fix_r1` annonce une route par défaut dans OSPFv3 et doit annoncer `{fix48}` à `fix_isp`. Tout
est configuré... mais `fix_h` ne joint pas `fix_srv` (`{srv}`).

**Quatre pannes** se cachent sur `fix_r1` et `fix_r2` (rien n'est à corriger sur `fix_isp`).
Trouvez-les et corrigez-les, en gardant les router-id donnés (`fix_r1` : `{rid1}`, `fix_r2` :
`{rid2}`). Les journaux de FRR (`/var/log/frr/frr.log`) et la section @@ref:diagnostic@@
aident ; une panne peut en cacher une autre.
""").format(as_fix=AS_OF['fix_r1'], as_isp=AS_OF['fix_isp'], fix48=b('fix'), srv=d.ips6.fix_srv.ip,
            rid1=ROUTER_ID['fix_r1'], rid2=ROUTER_ID['fix_r2'])
            + hint(tr("""
**Indice 1.** Le tableau de la section @@ref:diagnostic@@ va du symptôme aux causes. Les commandes qui
montrent un voisinage OSPFv3 sont dans la section @@ref:frr-ospf6@@, celles d'une session BGP dans la
section @@ref:frr-bgp@@, et `ip link` dans la section @@ref:tools@@.
"""))
            + hint(tr("""
**Indice 2.**

- Séparez les deux protocoles : OSPFv3 entre `fix_r1` et `fix_r2`, BGP entre `fix_r1` et
  `fix_isp`. Ils se dépannent l'un sans l'autre.
- OSPFv3 : `show ipv6 ospf6 neighbor` est vide et la fin de `/var/log/frr/frr.log` dit pourquoi
  (`Duplicate Router-ID`). Une fois cette panne réparée, le voisin apparaît mais n'arrive pas à `Full` :
  le journal nomme alors la suivante (`MTU mismatch`).
- Un router-id changé attend `clear ipv6 ospf6 process` : FRR le rappelle quand vous le tapez.
- BGP : `show bgp ipv6 unicast summary` ne trouve aucun voisin alors que `show running-config` en a un ;
  `show bgp neighbors` donne la raison à la fin (`No AFI/SAFI activated for peer`).
- Une session établie ne suffit pas : dans `show bgp ipv6 unicast`, votre préfixe doit avoir `*>` devant
  lui.
"""), level=2)
            + hint(tr("""
**Indice 3.** Le MTU de `fix_l12`, dans le shell de `fix_r2` :

```
ip link set dev eth0 mtu 1500
```

Le router-id, toujours sur `fix_r2`, dans `vtysh`, après `configure terminal` :

```
router ospf6
 ospf6 router-id {rid2}
exit
```

puis `end`, `write`, et :

```
clear ipv6 ospf6 process
```

La route du préfixe et l'activation du voisin, sur `fix_r1`, dans `vtysh`, après `configure terminal` :

```
ipv6 route {fix48} blackhole
router bgp {asn}
 address-family ipv6 unicast
  neighbor {isp} activate
 exit-address-family
exit
```

puis `end` et `write`. Une minute après, le voisinage est `Full` et `ping fix_srv` répond sur `fix_h`.
""").format(rid2=ROUTER_ID['fix_r2'], fix48=b('fix'), asn=AS_OF['fix_r1'], isp=a('fix_isp',
                  'fix_link')), level=3)
            + instructor(_by_language(tr("""
**Solution.** Sur `fix_r2` : `ip link set dev eth0 mtu 1500` (le MTU était {mtu} : voisinage
bloqué en `ExStart`, `MTU mismatch` dans le journal ; `ipv6 ospf6 mtu-ignore` des deux côtés
marche aussi), puis :

{solution}

et `clear ipv6 ospf6 process` sur `fix_r2` (son router-id était celui d'`fix_r1` : aucun voisin,
`Duplicate Router-ID` dans le journal). Sur `fix_r1`, le voisin n'était activé dans aucune
famille (session `Idle`) et `{fix48}` n'avait pas de route dans la RIB (*import-check*).

Évaluation : `fix_mtu` (2 : MTU égaux, ou `mtu-ignore` des deux côtés), `fix_router_id` (2 :
router-id distincts), `fix_adjacency` (2 : voisinage `Full`), `fix_activate` (3 : `fix_r1` reçoit
les routes de `fix_isp`), `fix_network` (2 : `fix_isp` reçoit `{fix48}`), `fix_ping` (3).
"""), mtu=d.fix_mtu, solution=_vtysh_text(ns.solution_fix()), fix48=b('fix'))),
        )
        cheat_fix = {'mtu_state': 'exstart', 'not_activated': 'idle'}
        q6 = self.question_form(
            section=self.section(1),
            title=tr("Symptômes"),
            hash="cb0c5820c1e6f033",
            description=tr("""
- état d'un voisinage OSPFv3 entre deux interfaces de MTU différents :
  @@{mtu_state:>Init>>>init|2-Way>>>twoway|ExStart / Exchange>>>exstart|Loading>>>loading|Full>>>full}@@
- état d'une session BGP dont le voisin n'est activé dans aucune famille :
  @@{not_activated:>Idle>>>idle|Active>>>active|Established, sans préfixe échangé>>>established|OpenConfirm>>>openconfirm}@@
""")
            + hint(tr("""
**Indice 1.**

- le voisinage : la colonne `State` de `show ipv6 ospf6 neighbor` sur `fix_r1`, tant que
  les MTU diffèrent ;
- la session : la ligne `BGP state` de `show bgp neighbors` sur `fix_r1`, tant que le voisin n'est pas
  activé ;
- déjà réparé ? Les deux symptômes sont dans le tableau de la section @@ref:diagnostic@@.
"""))
            + hint(tr("""
**Indice 2.**

- Le voisin n'est dans la liste qu'une fois les deux router-id différents : réparez cette
  panne d'abord, et lisez l'état avant de toucher au MTU.
- L'état à lire est celui où le voisinage **reste** : `Twoway` ne dure qu'une quarantaine de secondes,
  le temps de l'élection du DR.
- `show bgp ipv6 unicast summary` ne montre pas un voisin qui n'est activé dans aucune famille : il faut
  `show bgp neighbors`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Si tout est réparé, remettez une panne à la fois. Le MTU, dans le shell de `fix_r2` :

```
ip link set dev eth0 mtu 1300
vtysh -c "clear ipv6 ospf6 process"
```

Une minute après, lisez la colonne `State` sur `fix_r1` avec `show ipv6 ospf6 neighbor` (le mot avant
`/`), puis réparez sur `fix_r2` :

```
ip link set dev eth0 mtu 1500
```

Le voisin BGP, sur `fix_r1`, dans `vtysh`, après `configure terminal` :

```
router bgp {asn}
 address-family ipv6 unicast
  no neighbor {isp} activate
 exit-address-family
exit
```

puis `end`, et lisez la ligne `BGP state` de :

```
show bgp neighbors {isp}
```

Retapez ensuite le même bloc avec `neighbor {isp} activate`, sans `no`.
""").format(asn=AS_OF['fix_r1'], isp=a('fix_isp', 'fix_link')), level=3)
            + instructor(tr("""
**Solution.** **ExStart / Exchange** ; **Idle**.

Évaluation, pour l'enseignant seulement : `fix_q_mtu_state`, `fix_q_not_activated` (1 chacun).
""")),
            cheat_answers={"final": cheat_fix, "solve_fix": cheat_fix},
        )
        mtus = [fix_if[r].get('mtu') for r in ('fix_r1', 'fix_r2')]
        ignored = all(fix_if[r].get('mtu_ignore') for r in ('fix_r1', 'fix_r2'))
        self.add_grade_element(
            title=no_tr("fix_mtu"), max_grade=2, grade_part=part6,
            grade=2 * int(None not in mtus and (mtus[0] == mtus[1] or ignored)),
            description=tr("MTU cohérents sur fix_l12"),
        )
        rids = [fix_info[r].get('router_id') for r in ('fix_r1', 'fix_r2')]
        self.add_grade_element(
            title=no_tr("fix_router_id"), max_grade=2, grade_part=part6,
            grade=2 * int(None not in rids and '0.0.0.0' not in rids and rids[0] != rids[1]),
            description=tr("router-id distincts"),
        )
        self.add_grade_element(
            title=no_tr("fix_adjacency"), max_grade=2, grade_part=part6,
            grade=2 * int(neighbor_is_full(fix_nb, interface=iface('fix_r1', 'fix_l12'))),
            description=tr("voisinage OSPFv3 Full"),
        )
        isp_paths = [p for p in fix_r1_routes.get(str(b('fix_isp')), [])
                     if p.get('valid') and _same_address(p.get('peer'), a('fix_isp', 'fix_link'))]
        self.add_grade_element(
            title=no_tr("fix_activate"), max_grade=3, grade_part=part6, grade=3 * int(bool(isp_paths)),
            description=tr("fix_r1 reçoit les routes du fournisseur"),
        )
        fix_announced = bgp_best_path(fix_isp_routes, b('fix'))
        self.add_grade_element(
            title=no_tr("fix_network"), max_grade=2, grade_part=part6,
            grade=2 * int(bool(fix_announced.get('valid')) and fix_announced.get('as_list') == [AS_OF['fix_r1']]),
            description=tr("le /48 de l'AS est annoncé"),
        )
        self.add_grade_element(
            title=no_tr("fix_ping"), max_grade=3, grade_part=part6, grade=3 * int(fix_ping),
            description=tr("fix_h joint fix_srv"),
        )
        for field, title_ in (('mtu_state', 'fix_q_mtu_state'), ('not_activated', 'fix_q_not_activated')):
            self.add_grade_element(
                title=no_tr(title_), max_grade=1, grade_part=part6, scope=CHOICE_SCOPE,
                grade=int(_norm(q6.get(field)) == cheat_fix[field]), description=tr("symptôme d'une panne"),
            )

        # =====================================================================
        # Part 7 — BGP unnumbered (un, bonus)
        # =====================================================================
        part7 = self.add_grade_part(no_tr("unnumbered"), tr("Partie 7 — BGP unnumbered (site un, bonus)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("BGP sans adresse globale (bonus)"),
            hash="a6d06b347a9b53dc",
            description=tr("""
`un_r1` (AS {as1}) et `un_r2` (AS {as2}, déjà configuré) sont reliés par `un_link`, un lien
**sans adresse globale** : leurs interfaces n'ont que leur link-local. Chacun a une adresse de
bouclage : `un_r1` `{lo1}`, `un_r2` `{lo2}`. Section @@ref:unnumbered@@.

Configurez sur `un_r1` une session BGP *unnumbered* avec `un_r2` (router-id `{rid}`), en IPv6
unicast, et annoncez l'adresse de bouclage d'`un_r1`. Vérifiez avec
`ping -I {lo1} {lo2}` depuis `un_r1`.
""").format(as1=AS_OF['un_r1'], as2=AS_OF['un_r2'], lo1=lo('un_r1'), lo2=lo('un_r2'), rid=ROUTER_ID['un_r1'])
            + hint(tr("""
**Indice 1.** Le bloc à compléter est dans la section @@ref:unnumbered@@ : il lui manque le `network`
et la politique, qui s'écrivent comme pour un voisin désigné par son adresse (sections @@ref:mpbgp@@ et
@@ref:ebgp@@).
"""))
            + hint(tr("""
**Indice 2.**

- `% Create the peer-group or interface first` : il manque le mot `interface` dans la
  ligne `neighbor eth0`.
- Partout ailleurs, `eth0` prend la place de l'adresse du voisin : `activate` et les deux `route-map`.
- L'adresse de bouclage s'annonce en `/128`, exactement comme elle est sur `lo` : elle est déjà dans la
  table de routage, aucune route vers le trou noir n'est nécessaire.
- Ne donnez aucune adresse globale à `eth0`. Quand la session est établie,
  `show bgp ipv6 unicast summary` montre le voisin `eth0` et un préfixe reçu.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `un_r1`, dans `vtysh`, après `configure terminal` :

```
route-map ALL permit 10
exit
router bgp {asn}
 bgp router-id {rid}
 no bgp default ipv4-unicast
 neighbor eth0 interface remote-as external
 address-family ipv6 unicast
  network {lo1}/128
  neighbor eth0 activate
  neighbor eth0 route-map ALL in
  neighbor eth0 route-map ALL out
 exit-address-family
exit
```

puis `end` et `write`. Quelques secondes après, dans le shell :

```
ping -c 3 -I {lo1} {lo2}
```
""").format(asn=AS_OF['un_r1'], rid=ROUTER_ID['un_r1'], lo1=lo('un_r1'), lo2=lo('un_r2')), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Évaluation (bonus) : `un_session` (1 : session établie avec le voisin `eth0`, sans adresse
globale sur le lien), `un_route` (1 : la boucle d'`un_r2` apprise en BGP, via une link-local),
`un_ping` (1 : ping entre les deux boucles).
"""), solution=_vtysh_text(ns.solution_unnumbered()))),
        )
        un_peer = next((p for p in (un_summary.get('peers') or {}).values() if p.get('id_type') == 'interface'), {})
        self.add_grade_element(
            title=no_tr("un_session"), max_grade=1, grade_part=part7, bonus=True,
            grade=int(bool(un_peer.get('established')) and not _global_addresses(un_addrs)),
            description=tr("session BGP unnumbered établie"),
        )
        un_best = bgp_best_path(un_routes, f"{lo('un_r2')}/128")
        un_nh = _kernel_nexthops(un_k, f"{lo('un_r2')}/128", bgp=True)
        self.add_grade_element(
            title=no_tr("un_route"), max_grade=1, grade_part=part7, bonus=True,
            grade=int(bool(un_best.get('valid')) and bool(un_nh) and all(_is_link_local(gw) for gw, _dev in un_nh)),
            description=tr("boucle d'un_r2 apprise en BGP"),
        )
        self.add_grade_element(
            title=no_tr("un_ping"), max_grade=1, grade_part=part7, bonus=True,
            grade=int('bytes from' in (un_ping or '')), description=tr("ping entre les boucles"),
        )

        # =====================================================================
        # Part 8 — OSPFv3 authentication (au, bonus)
        # =====================================================================
        part8 = self.add_grade_part(no_tr("auth"), tr("Partie 8 — Authentification OSPFv3 (site au, bonus)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Trailer d'authentification (bonus)"),
            hash="ee06f1994e89ffa6",
            description=tr("""
`au_r2` (déjà configuré) fait OSPFv3 dans la zone 0 sur `au_link` et exige le trailer
d'authentification de la RFC 7166 : identifiant de clé **{key_id}**, algorithme
**HMAC-SHA-256**, clé **`{key}`**. Configurez OSPFv3 sur `au_r1` (router-id `{rid}`, zone 0 sur
`eth0`) pour former un voisinage `Full` avec `au_r2`. Que montre `show ipv6 ospf6 neighbor`
avant que l'authentification soit en place ? Section @@ref:ospfv3-auth@@.
""").format(key_id=d.au_key_id, key=d.au_key, rid=ROUTER_ID['au_r1'])
            + hint(tr("""
**Indice 1.** La ligne `ipv6 ospf6 authentication` est dans la section @@ref:ospfv3-auth@@ ; elle
s'ajoute au bloc de l'interface, à côté de la zone (section @@ref:frr-ospf6@@).
"""))
            + hint(tr("""
**Indice 2.**

- Le nom de l'algorithme s'écrit `hmac-sha-256` : avec `sha256`, `vtysh` répond
  `% Unknown command` et la ligne n'est pas prise.
- `show ipv6 ospf6 interface eth0` dit où vous en êtes : `Authentication Trailer is disabled`, ou
  `Authentication trailer is enabled with manual key`.
- Si la clé est fausse, rien n'est écrit dans le journal, et le voisin n'apparaît pas : c'est le nombre
  après `Packet drop Rx`, dans la même commande, qui augmente.
- `tcpdump -vni eth0 ip6 proto 89` montre lesquels des *Hello* ont le trailer (`Authentication Trailer`
  parmi leurs options).
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `au_r1`, dans `vtysh`, après `configure terminal` :

```
router ospf6
 ospf6 router-id {rid}
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 authentication key-id {key_id} hash-algo {algo} key {key}
exit
```

puis `end` et `write`. Une minute après, `show ipv6 ospf6 neighbor` montre `au_r2` en `Full`.
""").format(rid=ROUTER_ID['au_r1'], key_id=d.au_key_id, algo=AUTH_ALGO, key=d.au_key), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Sans le trailer, la liste des voisins d'`au_r1` reste vide : les *Hello* d'`au_r2`, qui portent le
trailer, arrivent bien (`tcpdump` les montre) mais `au_r1` les ignore, et `au_r2` rejette les siens
(`Packet drop Rx` dans son `show ipv6 ospf6 interface eth0`).

Évaluation (bonus) : `au_adjacency` (2 : voisinage `Full`), `au_auth` (1 : authentification
configurée sur `eth0` d'`au_r1`).
"""), solution=_vtysh_text(ns.solution_auth()))),
        )
        self.add_grade_element(
            title=no_tr("au_adjacency"), max_grade=2, grade_part=part8, bonus=True,
            grade=2 * int(neighbor_is_full(au_nb, interface='eth0')), description=tr("voisinage authentifié Full"),
        )
        self.add_grade_element(
            title=no_tr("au_auth"), max_grade=1, grade_part=part8, bonus=True,
            grade=int(au_if.get('auth_type') in ('manualkey', 'keychain')),
            description=tr("trailer d'authentification configuré"),
        )


_TRANSLATIONS = {'en': {
    "OSPFv3 et BGP : routage IPv6": "OSPFv3 and BGP: IPv6 routing",
    """
**Sommaire**
""": """
**Contents**
""",
    "IPv6 et le routage dynamique": "IPv6 and dynamic routing",
    """
Les protocoles de routage d'IPv6 reprennent ceux d'IPv4 (OSPF, BGP, RIP, IS-IS), avec quelques
changements qui se voient dès les premières commandes :

- **Les routeurs se parlent en adresses link-local** (`fe80::/10`). Chaque interface en a une,
  construite à partir de son adresse MAC (EUI-64) ou au hasard, toujours présente même sans
  adresse globale. Un routeur OSPFv3 émet ses paquets depuis sa link-local, et le **prochain
  saut** d'une route apprise est une link-local, qui n'a de sens qu'avec l'interface :
  `via fe80::53:52ff:fe12:3456 dev eth1`. Une renumérotation des préfixes globaux ne casse donc
  pas le routage.
- **Le router-id reste un nombre de 32 bits**, écrit comme une adresse IPv4 (`1.0.0.1`), en
  OSPFv3 comme en BGP. Il identifie le routeur, il n'est pas une adresse. FRR le prend d'habitude
  dans les adresses IPv4 du routeur ; sur un routeur **purement IPv6** il n'y en a pas : il faut
  le configurer à la main (`ospf6 router-id`, `bgp router-id`), unique dans le domaine. Sans
  router-id, OSPFv3 tourne avec `0.0.0.0` : deux routeurs laissés ainsi ont le même identifiant et ne
  deviennent pas voisins. Une session BGP, elle, ne s'établit pas.
- **Multicast** : OSPFv3 envoie ses *Hello* à `ff02::5` (*AllSPFRouters*) et le DR et le BDR
  écoutent aussi `ff02::6` (*AllDRouters*), à portée lien.
- Les routeurs doivent relayer les paquets IPv6 : `net.ipv6.conf.all.forwarding=1` (déjà actif
  sur les routeurs du TP).

**Plan d'adressage.** Les adresses du TP sont prises dans `3fff::/20`, le bloc réservé à la
documentation par la RFC 9637 (2024), qui joue ici le rôle de l'espace public : en vrai, il faut
le filtrer comme `2001:db8::/32`. L'usage est d'attribuer un **/48 par site** (ou par
organisation), un **/64 par réseau** (même un lien entre deux routeurs, par simplicité) et un
**/128 par adresse de bouclage**.
""": """
The routing protocols of IPv6 are those of IPv4 (OSPF, BGP, RIP, IS-IS), with a few changes
that show from the very first commands:

- **Routers talk to each other with link-local addresses** (`fe80::/10`). Every interface has
  one, built from its MAC address (EUI-64) or at random, always present even without a global
  address. An OSPFv3 router sends its packets from its link-local address, and the **next hop**
  of a learnt route is a link-local address, which only makes sense together with the interface:
  `via fe80::53:52ff:fe12:3456 dev eth1`. Renumbering the global prefixes therefore does not
  break routing.
- **The router-id is still a 32-bit number**, written like an IPv4 address (`1.0.0.1`), in
  OSPFv3 as in BGP. It identifies the router; it is not an address. FRR usually takes it from
  the router's IPv4 addresses; a **pure IPv6** router has none: it must be configured by hand
  (`ospf6 router-id`, `bgp router-id`), unique in the domain. Without a router-id, OSPFv3 runs
  with `0.0.0.0`: two routers left that way have the same identifier and do not become neighbours. As for a
  BGP session, it does not come up.
- **Multicast**: OSPFv3 sends its *Hello* packets to `ff02::5` (*AllSPFRouters*), and the DR
  and the BDR also listen on `ff02::6` (*AllDRouters*), both with link scope.
- Routers must forward IPv6 packets: `net.ipv6.conf.all.forwarding=1` (already on for the
  routers of the lab).

**Addressing plan.** The addresses of the lab are taken from `3fff::/20`, the block reserved for
documentation by RFC 9637 (2024), which plays the role of public space here: in real life, it
must be filtered like `2001:db8::/32`. The custom is to assign **one /48 per site** (or per
organisation), **one /64 per network** (even a link between two routers, for simplicity) and
**one /128 per loopback address**.
""",
    "OSPFv3": "OSPFv3",
    """
OSPFv3 (RFC 5340) est OSPF pour IPv6 : même algorithme (chaque routeur connaît la carte de sa
zone et calcule les plus courts chemins avec Dijkstra), mêmes zones, mêmes états de voisinage.
Ce qui change :

| | OSPFv2 (IPv4) | OSPFv3 (IPv6) |
|---|---|---|
| transport | IPv4, protocole 89 | IPv6, en-tête suivant 89, source link-local |
| fonctionne | par sous-réseau | par lien (plusieurs préfixes par lien possibles) |
| voisin identifié par | son adresse sur le réseau partagé | son router-id |
| adresses dans les LSA Router / Network | oui | non : des LSA à part portent les préfixes |
| authentification | dans l'en-tête | IPsec ou *trailer* (section @@ref:ospfv3-auth@@) |
| plusieurs instances par lien | non | oui (*Instance ID*) |

**Les LSA.** OSPFv3 sépare la **topologie** (qui est relié à qui) des **préfixes** : un
changement d'adresse ne relance pas le calcul de la topologie.

| type | nom | portée | contenu |
|------|-----|--------|---------|
| 0x2001 | Router-LSA | zone | les liens du routeur (voisins, réseaux de transit), ses bits B (ABR) et E (ASBR) |
| 0x2002 | Network-LSA | zone | émise par le DR : les routeurs attachés au réseau |
| 0x2003 | Inter-Area-Prefix-LSA | zone | émise par un ABR : un préfixe d'une autre zone |
| 0x2004 | Inter-Area-Router-LSA | zone | émise par un ABR : un ASBR d'une autre zone |
| 0x4005 | AS-External-LSA | domaine | émise par un ASBR : une route externe |
| 0x2007 | NSSA-LSA | zone | route externe dans une zone NSSA |
| 0x0008 | Link-LSA | lien | la link-local du routeur et les préfixes qu'il a sur ce lien |
| 0x2009 | Intra-Area-Prefix-LSA | zone | les préfixes d'un routeur ou d'un réseau de transit de la zone |

**Voisinage.** Deux routeurs deviennent voisins s'ils sont d'accord sur la zone, les intervalles
*Hello* / *Dead* (10 s / 40 s par défaut), le type de zone et l'*Instance ID*. Les états
successifs : `Down`, `Init` (j'entends l'autre, il ne m'a pas encore cité), `2-Way` (`Twoway` :
on se voit tous les deux), puis, pour les routeurs qui doivent synchroniser leurs bases,
`ExStart` (négociation de l'échange), `Exchange` (description des bases, paquets DD), `Loading`
(demande des LSA manquantes) et `Full`. Les paquets DD portent le **MTU** de l'interface : un
voisin dont le MTU diffère est refusé et le voisinage reste bloqué en `ExStart` / `Exchange`
(sauf `ipv6 ospf6 mtu-ignore` des deux côtés).

**DR et BDR.** Sur un réseau multipoint (type `BROADCAST`, celui des interfaces Ethernet), les
routeurs élisent un routeur désigné (DR) et un secours (BDR), avec qui seuls ils forment un
voisinage `Full` ; avant l'élection, une interface reste dans l'état `Waiting` pendant un
intervalle *Dead* (40 s). Sur un lien entre deux routeurs, `ipv6 ospf6 network point-to-point`
supprime l'élection et l'attente.

**Coût.** Chaque interface a un coût (par défaut la bande passante de référence divisée par
celle de l'interface : **10** sur les interfaces du TP) ; le coût d'un chemin est la somme des
coûts des interfaces de **sortie** traversées, et chaque routeur calcule ses chemins seul : pour
un trajet symétrique, il faut le même coût aux deux bouts d'un lien.

**Interface passive.** Une interface passive est annoncée (son préfixe est dans les LSA) mais
n'envoie pas de *Hello* : c'est ce qu'on veut sur un réseau d'hôtes, où aucun routeur ne doit
s'inviter.
""": """
OSPFv3 (RFC 5340) is OSPF for IPv6: the same algorithm (each router knows the map of its area
and computes the shortest paths with Dijkstra), the same areas, the same neighbour states.
What changes:

| | OSPFv2 (IPv4) | OSPFv3 (IPv6) |
|---|---|---|
| transport | IPv4, protocol 89 | IPv6, next header 89, link-local source |
| works | per subnet | per link (several prefixes per link possible) |
| neighbour identified by | its address on the shared network | its router-id |
| addresses in the Router / Network LSAs | yes | no: separate LSAs carry the prefixes |
| authentication | in the header | IPsec or *trailer* (section @@ref:ospfv3-auth@@) |
| several instances per link | no | yes (*Instance ID*) |

**The LSAs.** OSPFv3 separates the **topology** (who is connected to whom) from the
**prefixes**: an address change does not restart the topology computation.

| type | name | scope | content |
|------|-----|--------|---------|
| 0x2001 | Router-LSA | area | the links of the router (neighbours, transit networks), its bits B (ABR) and E (ASBR) |
| 0x2002 | Network-LSA | area | sent by the DR: the routers attached to the network |
| 0x2003 | Inter-Area-Prefix-LSA | area | sent by an ABR: a prefix of another area |
| 0x2004 | Inter-Area-Router-LSA | area | sent by an ABR: an ASBR of another area |
| 0x4005 | AS-External-LSA | domain | sent by an ASBR: an external route |
| 0x2007 | NSSA-LSA | area | external route in an NSSA area |
| 0x0008 | Link-LSA | link | the link-local address of the router and the prefixes it has on this link |
| 0x2009 | Intra-Area-Prefix-LSA | area | the prefixes of a router or of a transit network of the area |

**Adjacency.** Two routers become neighbours if they agree on the area, the *Hello* / *Dead*
intervals (10 s / 40 s by default), the area type and the *Instance ID*. The successive states:
`Down`, `Init` (I hear the other one, it has not listed me yet), `2-Way` (`Twoway`: we both see
each other), then, for the routers that must synchronise their databases, `ExStart` (negotiation
of the exchange), `Exchange` (description of the databases, DD packets), `Loading` (request for
the missing LSAs) and `Full`. The DD packets carry the **MTU** of the interface: a neighbour
whose MTU differs is rejected and the adjacency stays stuck in `ExStart` / `Exchange` (unless
`ipv6 ospf6 mtu-ignore` is set on both sides).

**DR and BDR.** On a multi-access network (type `BROADCAST`, that of Ethernet interfaces), the
routers elect a designated router (DR) and a backup (BDR), the only routers with which they form
a `Full` adjacency; before the election, an interface stays in the `Waiting` state for a *Dead*
interval (40 s). On a link between two routers, `ipv6 ospf6 network point-to-point` removes the
election and the wait.

**Cost.** Each interface has a cost (by default the reference bandwidth divided by that of the
interface: **10** on the interfaces of the lab); the cost of a path is the sum of the costs of
the **outgoing** interfaces crossed, and each router computes its paths on its own: for a
symmetric path, both ends of a link need the same cost.

**Passive interface.** A passive interface is advertised (its prefix is in the LSAs) but sends
no *Hello*: this is what we want on a host network, where no router must be able to join in.
""",
    "Zones, ABR, résumés, zones terminales": "Areas, ABRs, summaries, stub areas",
    """
Un domaine OSPF se découpe en **zones** autour de la zone **0** (*backbone*) : chaque zone ne
connaît le détail que de sa propre topologie, ce qui limite la taille des bases et le coût des
calculs. Un **ABR** (*Area Border Router*) a des interfaces dans la zone 0 et dans une autre
zone ; il résume chaque zone pour les autres avec des **Inter-Area-Prefix-LSA** (un préfixe et
un coût, sans topologie).

- **Résumé** : `area 1 range 3fff:x:y:40::/61` sur l'ABR remplace, dans les autres zones, tous
  les préfixes de la zone 1 compris dans ce /61 par **une seule** Inter-Area-Prefix-LSA. Pour que
  le résumé marche, le plan d'adressage doit le permettre : tous les réseaux de la zone dans un
  même bloc. Le préfixe le plus long qui les contient garde les **bits** qu'ils ont en commun, pas
  seulement les chiffres : pour les /64 `3fff:x:y:41::`, `3fff:x:y:42::` et `3fff:x:y:45::`, le
  quatrième groupe commence par les douze bits de `004`, puis `1`, `2` et `5` s'écrivent `0001`,
  `0010` et `0101`, avec un seul premier bit commun : la longueur est 48 + 12 + 1 = 61.
- **Zone terminale** (*stub*) : une zone qui n'a qu'une sortie n'a pas besoin des routes
  externes (AS-External-LSA) : `area 1 stub`, sur **tous** les routeurs de la zone (le type de
  zone fait partie des conditions du voisinage), et l'ABR y injecte à la place une **route par
  défaut** (`::/0`, une Inter-Area-Prefix-LSA). `area 1 stub no-summary` (zone *totally stubby*,
  sur l'ABR) supprime aussi les préfixes des autres zones : il ne reste que la route par défaut.
- **NSSA** : une zone terminale qui a quand même son propre ASBR (NSSA-LSA, traduites en
  AS-External-LSA par l'ABR).
""": """
An OSPF domain is divided into **areas** around area **0** (the *backbone*): each area only
knows the details of its own topology, which limits the size of the databases and the cost of
the computations. An **ABR** (*Area Border Router*) has interfaces in area 0 and in another
area; it summarises each area for the others with **Inter-Area-Prefix-LSAs** (a prefix and a
cost, without topology).

- **Summary**: `area 1 range 3fff:x:y:40::/61` on the ABR replaces, in the other areas, all the
  prefixes of area 1 contained in this /61 with **a single** Inter-Area-Prefix-LSA. For the
  summary to work, the addressing plan must allow it: all the networks of the area in the same
  block. The longest prefix that contains them keeps the **bits** they have in common, not only the
  digits: for the /64s `3fff:x:y:41::`, `3fff:x:y:42::` and `3fff:x:y:45::`, the fourth group starts
  with the twelve bits of `004`, then `1`, `2` and `5` are written `0001`, `0010` and `0101`, with
  only the first bit in common: the length is 48 + 12 + 1 = 61.
- **Stub area**: an area with a single exit does not need the external routes
  (AS-External-LSAs): `area 1 stub`, on **every** router of the area (the area type is one of
  the conditions of the adjacency), and the ABR injects a **default route** there instead
  (`::/0`, an Inter-Area-Prefix-LSA). `area 1 stub no-summary` (a *totally stubby* area, on the
  ABR) also removes the prefixes of the other areas: only the default route remains.
- **NSSA**: a stub area that nevertheless has its own ASBR (NSSA-LSAs, translated into
  AS-External-LSAs by the ABR).
""",
    "Routes externes": "External routes",
    """
Un routeur qui injecte dans OSPF des routes venues d'ailleurs (réseaux connectés hors OSPF,
routes statiques, BGP) est un **ASBR** (bit E de sa Router-LSA) ; chaque route devient une
**AS-External-LSA**, diffusée dans tout le domaine sauf les zones terminales.

- `redistribute connected` (ou `static`, `kernel`, `bgp`) dans `router ospf6` ;
- type de métrique : **E2** par défaut (le coût externe seul, le même partout), **E1** (coût
  externe + coût interne jusqu'à l'ASBR) avec `metric-type 1` ;
- `default-information originate` annonce une route par défaut externe si le routeur en a une ;
  avec `always`, même sans.

Dans `show ipv6 ospf6 route`, la deuxième colonne donne le type : `IA` (*intra-area*), `IE`
(*inter-area*), `E1`, `E2`.
""": """
A router that injects into OSPF routes coming from elsewhere (connected networks outside OSPF,
static routes, BGP) is an **ASBR** (bit E of its Router-LSA); each route becomes an
**AS-External-LSA**, flooded through the whole domain except the stub areas.

- `redistribute connected` (or `static`, `kernel`, `bgp`) in `router ospf6`;
- metric type: **E2** by default (the external cost alone, the same everywhere), **E1**
  (external cost + internal cost up to the ASBR) with `metric-type 1`;
- `default-information originate` advertises an external default route if the router has one;
  with `always`, even without one.

In `show ipv6 ospf6 route`, the second column gives the type: `IA` (*intra-area*), `IE`
(*inter-area*), `E1`, `E2`.
""",
    "Authentification": "Authentication",
    """
L'en-tête d'OSPFv3 n'a plus de champ d'authentification : la RFC 5340 comptait sur **IPsec**
(AH ou ESP, RFC 4552), lourd à déployer. La **RFC 7166** ajoute un **trailer d'authentification**
à la fin des paquets OSPFv3 : un identifiant de clé (*key ID*), un numéro de séquence (contre le
rejeu) et un HMAC du paquet (SHA-1, SHA-256, SHA-384, SHA-512) calculé avec une clé partagée.

Avec FRR, sur chaque interface du lien :

```
interface eth0
 ipv6 ospf6 authentication key-id 7 hash-algo hmac-sha-256 key UneCleSecrete
```

(ou `ipv6 ospf6 authentication keychain NOM` avec un trousseau de clés). Un routeur qui exige
le trailer **ignore** les paquets sans trailer ou mal signés : le voisinage ne se forme pas, ou
tombe au bout de l'intervalle *Dead*. `show ipv6 ospf6 interface` montre le type
d'authentification et le nombre de paquets rejetés. La clé est en clair dans la configuration.
""": """
The OSPFv3 header no longer has an authentication field: RFC 5340 relied on **IPsec** (AH or
ESP, RFC 4552), cumbersome to deploy. **RFC 7166** adds an **authentication trailer** at the end
of the OSPFv3 packets: a key identifier (*key ID*), a sequence number (against replay) and an
HMAC of the packet (SHA-1, SHA-256, SHA-384, SHA-512) computed with a shared key.

With FRR, on each interface of the link:

```
interface eth0
 ipv6 ospf6 authentication key-id 7 hash-algo hmac-sha-256 key SomeSecretKey
```

(or `ipv6 ospf6 authentication keychain NAME` with a keychain). A router that requires the
trailer **ignores** the packets without a trailer or badly signed: the adjacency does not form,
or goes down at the end of the *Dead* interval. `show ipv6 ospf6 interface` shows the
authentication type and the number of rejected packets. The key is in clear text in the
configuration.
""",
    "OSPFv3 avec FRR": "OSPFv3 with FRR",
    """
Le démon d'OSPFv3 est **`ospf6d`** (activé dans `/etc/frr/daemons` sur les routeurs qui en ont
besoin). On le configure dans `vtysh`, comme le reste de FRR : `configure terminal`, les
commandes, `end`, puis `write` pour enregistrer.

```
router ospf6
 ospf6 router-id 1.0.0.1
 area 1 stub
 area 1 range 3fff:x:y:40::/61
 redistribute connected
 default-information originate always
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 passive
 ipv6 ospf6 cost 40
 ipv6 ospf6 network point-to-point
exit
```

Une interface entre dans OSPFv3 par `ipv6 ospf6 area N` **dans son bloc `interface`** (il n'y a
pas de commande `network` comme en OSPFv2 : OSPFv3 annonce tous les préfixes de l'interface).
**Un changement de router-id ne prend effet qu'après `clear ipv6 ospf6 process`.**

| commande | ce qu'elle montre |
|----------|-------------------|
| `show ipv6 ospf6` | router-id, zones (et leur type), interfaces de chaque zone |
| `show ipv6 ospf6 interface [ethX]` | zone, coût, état (DR, BDR, `Waiting`...), passive, MTU, authentification |
| `show ipv6 ospf6 neighbor` | voisins (par router-id), état, interface |
| `show ipv6 ospf6 database` | la base de LSA (`Rtr`, `Net`, `INP` = Intra-Area-Prefix, `IAP` = Inter-Area-Prefix, `ASE`, `Lnk`) |
| `show ipv6 ospf6 route` | les routes calculées, avec leur type et leur prochain saut |
| `show ipv6 ospf6 border-routers` | les ABR (bit B) et ASBR (bit E) connus |
| `show ipv6 route` | la table de routage de zebra (`O` = OSPFv3, `B` = BGP, `C` = connecté) |

La plupart des `show` acceptent `json` en dernier mot.
""": """
The OSPFv3 daemon is **`ospf6d`** (enabled in `/etc/frr/daemons` on the routers that need it).
It is configured in `vtysh`, like the rest of FRR: `configure terminal`, the commands, `end`,
then `write` to save.

```
router ospf6
 ospf6 router-id 1.0.0.1
 area 1 stub
 area 1 range 3fff:x:y:40::/61
 redistribute connected
 default-information originate always
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 passive
 ipv6 ospf6 cost 40
 ipv6 ospf6 network point-to-point
exit
```

An interface joins OSPFv3 with `ipv6 ospf6 area N` **in its `interface` block** (there is no
`network` command as in OSPFv2: OSPFv3 advertises all the prefixes of the interface).
**A router-id change only takes effect after `clear ipv6 ospf6 process`.**

| command | what it shows |
|----------|-------------------|
| `show ipv6 ospf6` | router-id, areas (and their type), interfaces of each area |
| `show ipv6 ospf6 interface [ethX]` | area, cost, state (DR, BDR, `Waiting`...), passive, MTU, authentication |
| `show ipv6 ospf6 neighbor` | neighbours (by router-id), state, interface |
| `show ipv6 ospf6 database` | the LSA database (`Rtr`, `Net`, `INP` = Intra-Area-Prefix, `IAP` = Inter-Area-Prefix, `ASE`, `Lnk`) |
| `show ipv6 ospf6 route` | the computed routes, with their type and their next hop |
| `show ipv6 ospf6 border-routers` | the known ABRs (bit B) and ASBRs (bit E) |
| `show ipv6 route` | the routing table of zebra (`O` = OSPFv3, `B` = BGP, `C` = connected) |

Most `show` commands accept `json` as their last word.
""",
    "BGP multiprotocole": "Multiprotocol BGP",
    """
BGP-4 ne transportait que des préfixes IPv4. Les **extensions multiprotocoles** (MP-BGP,
RFC 4760) lui font transporter d'autres familles d'adresses, chacune repérée par un couple
**AFI / SAFI** (*Address Family Identifier* / *Subsequent AFI*) :

| AFI / SAFI | famille |
|-----------|---------|
| 1 / 1 | IPv4 unicast |
| 2 / 1 | IPv6 unicast |
| 1 / 2, 2 / 2 | IPv4, IPv6 multicast (RPF) |
| 1 / 128, 2 / 128 | VPN IPv4, VPN IPv6 (MPLS L3VPN) |
| 25 / 70 | EVPN |

- À l'ouverture de la session, chaque routeur annonce dans son OPEN la capacité
  *Multiprotocol* pour chaque famille qu'il veut échanger ; une famille n'est échangée que si les
  deux l'annoncent.
- Les préfixes d'une autre famille qu'IPv4 voyagent dans l'attribut **MP_REACH_NLRI** (type 14 :
  AFI, SAFI, **prochain saut**, préfixes), leurs retraits dans **MP_UNREACH_NLRI** (type 15) ;
  les champs NLRI et NEXT_HOP de BGP-4 ne servent qu'à IPv4.
- **Le prochain saut IPv6** (RFC 2545) est une adresse globale, suivie de la **link-local** du
  routeur quand le voisin est sur le même lien (32 octets en tout). Le routeur qui reçoit la
  route installe la link-local dans le noyau : `via fe80::… dev eth1`.
- La **famille est indépendante du transport** : une session TCP sur IPv6 peut transporter des
  préfixes IPv4 et inversement.

**Avec FRR**, une famille se configure dans un bloc `address-family`. Par défaut, chaque voisin
est activé en IPv4 unicast seulement : sur un réseau IPv6, on désactive ce défaut avec
`no bgp default ipv4-unicast` et on **active** chaque voisin dans la famille IPv6 :

```
router bgp 65010
 bgp router-id 3.0.0.1
 no bgp default ipv4-unicast
 neighbor 3fff:x:y:c1::1 remote-as 65100
 address-family ipv6 unicast
  network 3fff:x:300::/48
  neighbor 3fff:x:y:c1::1 activate
  neighbor 3fff:x:y:c1::1 route-map ALL in
  neighbor 3fff:x:y:c1::1 route-map ALL out
 exit-address-family
exit
```

Un voisin activé dans **aucune** famille reste `Idle` : la session ne démarre même pas.
""": """
BGP-4 only carried IPv4 prefixes. The **multiprotocol extensions** (MP-BGP, RFC 4760) make it
carry other address families, each identified by an **AFI / SAFI** pair (*Address Family
Identifier* / *Subsequent AFI*):

| AFI / SAFI | family |
|-----------|---------|
| 1 / 1 | IPv4 unicast |
| 2 / 1 | IPv6 unicast |
| 1 / 2, 2 / 2 | IPv4, IPv6 multicast (RPF) |
| 1 / 128, 2 / 128 | VPN IPv4, VPN IPv6 (MPLS L3VPN) |
| 25 / 70 | EVPN |

- When the session opens, each router announces in its OPEN the *Multiprotocol* capability for
  each family it wants to exchange; a family is exchanged only if both announce it.
- The prefixes of a family other than IPv4 travel in the **MP_REACH_NLRI** attribute (type 14:
  AFI, SAFI, **next hop**, prefixes), their withdrawals in **MP_UNREACH_NLRI** (type 15); the
  NLRI and NEXT_HOP fields of BGP-4 serve IPv4 only.
- **The IPv6 next hop** (RFC 2545) is a global address, followed by the **link-local** address
  of the router when the neighbour is on the same link (32 bytes in all). The router that
  receives the route installs the link-local address in the kernel: `via fe80::… dev eth1`.
- The **family is independent of the transport**: a TCP session over IPv6 can carry IPv4
  prefixes and vice versa.

**With FRR**, a family is configured in an `address-family` block. By default, each neighbour is
activated in IPv4 unicast only: on an IPv6 network, this default is turned off with
`no bgp default ipv4-unicast` and each neighbour is **activated** in the IPv6 family:

```
router bgp 65010
 bgp router-id 3.0.0.1
 no bgp default ipv4-unicast
 neighbor 3fff:x:y:c1::1 remote-as 65100
 address-family ipv6 unicast
  network 3fff:x:300::/48
  neighbor 3fff:x:y:c1::1 activate
  neighbor 3fff:x:y:c1::1 route-map ALL in
  neighbor 3fff:x:y:c1::1 route-map ALL out
 exit-address-family
exit
```

A neighbour activated in **no** family stays `Idle`: the session does not even start.
""",
    "eBGP": "eBGP",
    """
- La session eBGP se monte en général entre les adresses des deux routeurs sur le lien qui les
  relie (TTL 1 par défaut).
- **RFC 8212** : FRR n'échange rien avec un voisin eBGP tant qu'il n'a pas de politique en
  entrée et en sortie (état `(Policy)` dans `show bgp ipv6 unicast summary`). Une politique
  « tout accepter » suffit : `route-map ALL permit 10`, appliquée en `in` et en `out`.
- **`network P`** annonce le préfixe P **s'il est dans la table de routage** (*import-check*).
  Pour annoncer son /48 alors qu'on n'a que des /64, on installe une route vers le trou noir :
  `ipv6 route 3fff:x:300::/48 blackhole` (les /64, plus précis, restent utilisés pour les
  paquets ; le /48 ne sert qu'aux adresses non attribuées). Un préfixe sans route apparaît dans
  `show bgp ipv6 unicast P` comme `inaccessible, import-check enabled` et n'est pas annoncé.
- On annonce son **agrégat** (/48), pas le détail de ses réseaux.
""": """
- The eBGP session is usually set up between the addresses of the two routers on the link that
  connects them (TTL 1 by default).
- **RFC 8212**: FRR exchanges nothing with an eBGP neighbour as long as it has no inbound and
  outbound policy (state `(Policy)` in `show bgp ipv6 unicast summary`). An "accept everything"
  policy is enough: `route-map ALL permit 10`, applied `in` and `out`.
- **`network P`** advertises the prefix P **if it is in the routing table** (*import-check*).
  To advertise your /48 when you only have /64s, you install a route to a blackhole:
  `ipv6 route 3fff:x:300::/48 blackhole` (the /64s, more specific, are still used for the
  packets; the /48 only serves the unassigned addresses). A prefix without a route appears in
  `show bgp ipv6 unicast P` as `inaccessible, import-check enabled` and is not advertised.
- You advertise your **aggregate** (/48), not the details of your networks.
""",
    "iBGP": "iBGP",
    """
Dans un AS qui a plusieurs routeurs BGP, ceux-ci échangent les routes externes en **iBGP**
(même numéro d'AS des deux côtés). Trois règles en découlent :

- **Pas de relais iBGP → iBGP** : une route apprise d'un voisin iBGP n'est pas réannoncée à un
  autre voisin iBGP (l'AS_PATH ne change pas dans l'AS : rien ne détecterait une boucle). Chaque
  routeur doit donc avoir une session avec **chacun** des autres (**maillage complet** :
  n(n-1)/2 sessions pour n routeurs), ou passer par des **réflecteurs de routes**.
- **Sessions entre adresses de bouclage** : une adresse de bouclage (`/128` sur `lo`) ne tombe
  avec aucune interface ; tant que l'IGP (ici OSPFv3) trouve un chemin, la session tient.
  `neighbor X update-source lo` fait partir la session de la boucle locale. L'IGP doit annoncer
  les adresses de bouclage.
- **Le prochain saut ne change pas en iBGP** : une route apprise en eBGP est transmise en iBGP
  avec le prochain saut d'origine (l'adresse du voisin externe, sur un lien que l'IGP ne connaît
  souvent pas). **`next-hop-self`** sur le routeur de bordure remplace ce prochain saut par sa
  propre adresse (celle de `update-source`, donc sa boucle), que tous les routeurs savent
  joindre.

L'IGP ne transporte que les préfixes internes (liens, boucles, réseaux d'hôtes), jamais la
table Internet : **tout routeur traversé par le trafic vers l'extérieur doit connaître les routes
externes**, donc parler BGP, même s'il n'a aucun voisin externe.
""": """
In an AS with several BGP routers, these exchange the external routes over **iBGP** (the same AS
number on both sides). Three rules follow:

- **No iBGP → iBGP relaying**: a route learnt from an iBGP neighbour is not advertised again to
  another iBGP neighbour (the AS_PATH does not change inside the AS: nothing would detect a
  loop). Each router must therefore have a session with **each** of the others (**full mesh**:
  n(n-1)/2 sessions for n routers), or go through **route reflectors**.
- **Sessions between loopback addresses**: a loopback address (`/128` on `lo`) does not go down
  with any interface; as long as the IGP (OSPFv3 here) finds a path, the session holds.
  `neighbor X update-source lo` makes the session start from the local loopback. The IGP must
  advertise the loopback addresses.
- **The next hop does not change in iBGP**: a route learnt over eBGP is passed on over iBGP with
  its original next hop (the address of the external neighbour, on a link the IGP often does not
  know). **`next-hop-self`** on the border router replaces this next hop with its own address
  (that of `update-source`, hence its loopback), which every router can reach.

The IGP only carries the internal prefixes (links, loopbacks, host networks), never the Internet
table: **every router crossed by the traffic to the outside must know the external routes**,
hence speak BGP, even if it has no external neighbour.
""",
    "Politiques de routage": "Routing policies",
    """
**Choix du meilleur chemin** (pour un même préfixe, FRR compare les chemins dans cet ordre et
s'arrête au premier critère qui les départage) :

1. le plus grand **weight** (local au routeur, propre à FRR / Cisco) ;
2. la plus grande **local-preference** (100 par défaut ; transmise en iBGP, commune à tout l'AS) ;
3. une route d'origine locale (`network`, `redistribute`, agrégat) ;
4. l'**AS_PATH le plus court** ;
5. l'origine (IGP < EGP < incomplete) ;
6. le plus petit **MED** (comparé seulement entre chemins venant du même AS voisin) ;
7. eBGP plutôt qu'iBGP ;
8. le plus petit coût IGP jusqu'au prochain saut ;
9. le chemin le plus ancien, puis le plus petit router-id...

**Leviers.** Pour choisir par où **sort** le trafic, on agit sur les routes **reçues** :
`set local-preference 200` sur celles d'un fournisseur fait préférer ce fournisseur par tout
l'AS. Pour influencer par où le trafic **entre**, on agit sur ses **annonces** : `set as-path
prepend 65030 65030` rallonge l'AS_PATH annoncé à un fournisseur, et le reste de l'Internet
préfère alors l'autre chemin (le MED, lui, ne s'adresse qu'aux routeurs d'un même AS voisin).

**Listes de préfixes IPv6** : `ipv6 prefix-list NOM seq N permit|deny PRÉFIXE [ge X] [le Y]`
(un préfixe correspond s'il est dans PRÉFIXE et si sa longueur est entre `ge` et `le` ; sans
`ge` ni `le`, il doit être exactement PRÉFIXE ; refus implicite à la fin). Une **route-map** est
une suite d'entrées numérotées `permit` / `deny`, chacune avec ses conditions (`match ipv6
address prefix-list NOM`) et ses actions (`set ...`) ; une route qui ne correspond à aucune
entrée est refusée. Une route-map s'applique à un voisin dans sa famille :
`neighbor X route-map NOM in|out`. Après une modification, `clear bgp ipv6 unicast * soft`
(ou `clear bgp ipv6 unicast X soft in|out`) fait réévaluer les routes sans couper la session.

**Filtrer ce qu'on reçoit.** On n'accepte pas les **bogons**, ces préfixes qui n'ont rien à
faire sur l'Internet : adresses uniques locales `fc00::/7`, documentation `2001:db8::/32` (et
`3fff::/20`), link-local `fe80::/10`, multicast `ff00::/8`, et en général tout ce qui n'est pas
dans l'espace unicast global `2000::/3`. On refuse aussi les préfixes **trop longs** : l'usage
est de ne pas accepter plus précis qu'un **/48** en IPv6 (`le 48`), pour limiter la taille de la
table et les détournements par préfixe plus spécifique.

**Ne pas devenir un AS de transit.** Un client relié à deux fournisseurs ne doit annoncer à
chacun que **ses propres préfixes** : s'il réannonce à B les routes apprises de A, B peut faire
passer par lui le trafic destiné à A. Un filtre en sortie qui n'autorise que son /48 l'empêche.
""": """
**Choice of the best path** (for the same prefix, FRR compares the paths in this order and stops
at the first criterion that separates them):

1. the highest **weight** (local to the router, specific to FRR / Cisco);
2. the highest **local-preference** (100 by default; passed on over iBGP, common to the whole AS);
3. a locally originated route (`network`, `redistribute`, aggregate);
4. the **shortest AS_PATH**;
5. the origin (IGP < EGP < incomplete);
6. the lowest **MED** (compared only between paths coming from the same neighbouring AS);
7. eBGP rather than iBGP;
8. the lowest IGP cost to the next hop;
9. the oldest path, then the lowest router-id...

**Levers.** To choose where the traffic **leaves**, you act on the **received** routes:
`set local-preference 200` on those of a provider makes the whole AS prefer that provider. To
influence where the traffic **enters**, you act on your **announcements**:
`set as-path prepend 65030 65030` lengthens the AS_PATH announced to a provider, and the rest of
the Internet then prefers the other path (the MED, for its part, only speaks to the routers of a
single neighbouring AS).

**IPv6 prefix lists**: `ipv6 prefix-list NAME seq N permit|deny PREFIX [ge X] [le Y]` (a prefix
matches if it is within PREFIX and its length is between `ge` and `le`; without `ge` or `le`, it
must be exactly PREFIX; implicit deny at the end). A **route-map** is a sequence of numbered
`permit` / `deny` entries, each with its conditions (`match ipv6 address prefix-list NAME`) and
its actions (`set ...`); a route that matches no entry is denied. A route-map is applied to a
neighbour in its family: `neighbor X route-map NAME in|out`. After a change,
`clear bgp ipv6 unicast * soft` (or `clear bgp ipv6 unicast X soft in|out`) has the routes
evaluated again without resetting the session.

**Filtering what you receive.** You do not accept **bogons**, the prefixes that have no business
on the Internet: unique local addresses `fc00::/7`, documentation `2001:db8::/32` (and
`3fff::/20`), link-local `fe80::/10`, multicast `ff00::/8`, and in general anything that is not
in the global unicast space `2000::/3`. You also refuse prefixes that are **too long**: the
custom is not to accept anything more specific than a **/48** in IPv6 (`le 48`), to limit the
size of the table and hijacks through more specific prefixes.

**Not becoming a transit AS.** A customer connected to two providers must announce to each one
only **its own prefixes**: if it announces to B the routes learnt from A, B may send the traffic
destined for A through it. An outbound filter that only allows its /48 prevents this.
""",
    "BGP sans adresse (unnumbered)": "BGP without addresses (unnumbered)",
    """
Puisque chaque interface IPv6 a une link-local, deux routeurs voisins peuvent monter leur
session BGP **sans aucune adresse globale sur le lien** : c'est le BGP *unnumbered*, très
utilisé dans les centres de données.

```
router bgp 65050
 bgp router-id 7.0.0.1
 no bgp default ipv4-unicast
 neighbor eth0 interface remote-as external
 address-family ipv6 unicast
  neighbor eth0 activate
  ...
```

- `neighbor eth0 interface` : le voisin est désigné par l'interface ; FRR apprend son adresse
  link-local par les annonces de routeur (RA) que zebra active sur cette interface ;
- `remote-as external` (ou `internal`) : n'importe quel AS autre que le sien (ou le même), sans
  avoir à le connaître ;
- la session et les prochains sauts sont des link-local ; dans `show bgp ipv6 unicast summary`,
  le voisin s'appelle `eth0`.

Le même mécanisme permet, avec l'extension *extended next hop* (RFC 8950), d'annoncer des
préfixes **IPv4** avec un prochain saut IPv6 : un cœur de réseau sans aucune adresse IPv4.
""": """
Since every IPv6 interface has a link-local address, two neighbouring routers can set up their
BGP session **without any global address on the link**: this is *unnumbered* BGP, widely used in
data centres.

```
router bgp 65050
 bgp router-id 7.0.0.1
 no bgp default ipv4-unicast
 neighbor eth0 interface remote-as external
 address-family ipv6 unicast
  neighbor eth0 activate
  ...
```

- `neighbor eth0 interface`: the neighbour is designated by the interface; FRR learns its
  link-local address from the router advertisements (RA) that zebra turns on on this interface;
- `remote-as external` (or `internal`): any AS other than its own (or the same one), without
  having to know it;
- the session and the next hops use link-local addresses; in `show bgp ipv6 unicast summary`,
  the neighbour is called `eth0`.

With the *extended next hop* extension (RFC 8950), the same mechanism makes it possible to
advertise **IPv4** prefixes with an IPv6 next hop: a network core without any IPv4 address.
""",
    "BGP avec FRR": "BGP with FRR",
    """
Le démon BGP est **`bgpd`**. Les commandes utiles, dans `vtysh` :

| commande | ce qu'elle montre |
|----------|-------------------|
| `show bgp ipv6 unicast summary` | les voisins actifs en IPv6 : état (`Established`, `Active`, `Idle`...), `(Policy)`, préfixes reçus / envoyés |
| `show bgp summary` | toutes les familles |
| `show bgp neighbors X` | le détail d'une session : familles négociées, temporisateurs, politiques, prochains sauts envoyés |
| `show bgp ipv6 unicast` | la table BGP : `*` valide, `>` meilleur, `i` appris en iBGP, prochain saut, AS_PATH |
| `show bgp ipv6 unicast P` | les chemins de P en détail (prochains sauts global et link-local, attributs, raison du choix) |
| `show bgp ipv6 unicast neighbors X advertised-routes` | ce qui est annoncé à X, après la politique de sortie |
| `show bgp ipv6 unicast neighbors X routes` | ce qui est accepté de X |
| `show ipv6 route` | la table de zebra (`B` = BGP) |

Dans le noyau (`ip -6 route`), les routes de bgpd ont `proto bgp`, celles d'ospf6d `proto ospf` ;
une route BGP apprise d'un voisin direct passe par sa link-local.
""": """
The BGP daemon is **`bgpd`**. The useful commands, in `vtysh`:

| command | what it shows |
|----------|-------------------|
| `show bgp ipv6 unicast summary` | the neighbours active in IPv6: state (`Established`, `Active`, `Idle`...), `(Policy)`, prefixes received / sent |
| `show bgp summary` | all the families |
| `show bgp neighbors X` | the details of a session: negotiated families, timers, policies, next hops sent |
| `show bgp ipv6 unicast` | the BGP table: `*` valid, `>` best, `i` learnt over iBGP, next hop, AS_PATH |
| `show bgp ipv6 unicast P` | the paths of P in detail (global and link-local next hops, attributes, reason for the choice) |
| `show bgp ipv6 unicast neighbors X advertised-routes` | what is advertised to X, after the outbound policy |
| `show bgp ipv6 unicast neighbors X routes` | what is accepted from X |
| `show ipv6 route` | the zebra table (`B` = BGP) |

In the kernel (`ip -6 route`), the routes of bgpd have `proto bgp`, those of ospf6d
`proto ospf`; a BGP route learnt from a directly connected neighbour goes through its
link-local address.
""",
    "Diagnostic": "Diagnostics",
    """
| symptôme | causes à vérifier |
|----------|-------------------|
| `show ipv6 ospf6` ne montre rien, ou un router-id `0.0.0.0` | `router ospf6` absent, pas de router-id sur un routeur sans IPv4, `ospf6d` non activé |
| aucun voisin OSPFv3 sur une interface | interface hors OSPFv3 (pas de `ipv6 ospf6 area`), passive, zones différentes, intervalles *Hello* / *Dead* différents, zone terminale d'un côté seulement, authentification d'un côté seulement ou clés différentes, **router-id identique** des deux côtés (`Duplicate Router-ID` dans `/var/log/frr/frr.log`) |
| voisin bloqué en `Init` | l'autre ne reçoit pas nos *Hello* (filtre) |
| voisin bloqué en `ExStart` / `Exchange` | **MTU différents** (`MTU mismatch` dans le journal) |
| voisin en `Twoway` depuis moins de 40 s | élection du DR en attente (`Waiting`) : patience |
| route OSPFv3 absente | interface d'origine hors OSPF, zone terminale (pas d'externes), résumé `range` |
| session BGP `Idle` | voisin activé dans aucune famille, `remote-as` faux, router-id absent |
| session BGP `Active` / `Connect` | pas de route vers le voisin, mauvaise adresse, TCP 179 filtré, `update-source` d'un seul côté |
| session `Established` mais `(Policy)` | voisin eBGP sans route-map en entrée et en sortie (RFC 8212) |
| préfixe non annoncé | pas de route exacte dans la RIB (*import-check*), filtre de sortie |
| route BGP présente mais `inaccessible` | prochain saut inconnu de l'IGP (`next-hop-self` manquant) |
| les paquets se perdent au milieu de l'AS | un routeur traversé n'a pas les routes BGP |
""": """
| symptom | causes to check |
|----------|-------------------|
| `show ipv6 ospf6` shows nothing, or a router-id `0.0.0.0` | `router ospf6` missing, no router-id on a router without IPv4, `ospf6d` not enabled |
| no OSPFv3 neighbour on an interface | interface outside OSPFv3 (no `ipv6 ospf6 area`), passive, different areas, different *Hello* / *Dead* intervals, stub area on one side only, authentication on one side only or different keys, **identical router-id** on both sides (`Duplicate Router-ID` in `/var/log/frr/frr.log`) |
| neighbour stuck in `Init` | the other one does not receive our *Hello* packets (filter) |
| neighbour stuck in `ExStart` / `Exchange` | **different MTUs** (`MTU mismatch` in the log) |
| neighbour in `Twoway` for less than 40 s | DR election pending (`Waiting`): be patient |
| OSPFv3 route missing | originating interface outside OSPF, stub area (no external routes), `range` summary |
| BGP session `Idle` | neighbour activated in no family, wrong `remote-as`, router-id missing |
| BGP session `Active` / `Connect` | no route to the neighbour, wrong address, TCP 179 filtered, `update-source` on one side only |
| session `Established` but `(Policy)` | eBGP neighbour without an inbound and outbound route-map (RFC 8212) |
| prefix not advertised | no exact route in the RIB (*import-check*), outbound filter |
| BGP route present but `inaccessible` | next hop unknown to the IGP (`next-hop-self` missing) |
| packets get lost in the middle of the AS | a router crossed does not have the BGP routes |
""",
    "Outils": "Tools",
    """
- `ping o1_h3` ou `ping 3fff:…` (la commande `ping` traite IPv4 et IPv6), `ping -I <adresse
  source> <destination>` pour choisir la source (une adresse de bouclage par exemple) ;
- `traceroute -n <destination>` : les routeurs traversés ;
- `ip -6 route`, `ip -6 route get <destination>` (la route choisie : prochain saut et interface) ;
- `ip -6 neigh` (le cache des voisins : link-local et MAC), `ip -6 addr`, `ip link` (MTU) ;
- `tcpdump -ni eth0 ip6 proto 89` (OSPFv3), `tcpdump -ni eth0 tcp port 179` (BGP),
  `tcpdump -ni eth0 icmp6` ;
- les fichiers `/etc/hosts` contiennent les noms des machines et des interfaces des routeurs.
""": """
- `ping o1_h3` or `ping 3fff:…` (the `ping` command handles both IPv4 and IPv6),
  `ping -I <source address> <destination>` to choose the source (a loopback address for
  instance);
- `traceroute -n <destination>`: the routers crossed;
- `ip -6 route`, `ip -6 route get <destination>` (the chosen route: next hop and interface);
- `ip -6 neigh` (the neighbour cache: link-local and MAC addresses), `ip -6 addr`, `ip link` (MTU);
- `tcpdump -ni eth0 ip6 proto 89` (OSPFv3), `tcpdump -ni eth0 tcp port 179` (BGP),
  `tcpdump -ni eth0 icmp6`;
- the `/etc/hosts` files contain the names of the machines and of the router interfaces.
""",
    "Partie 1 : solution (OSPFv3, une zone)": "Part 1: solution (OSPFv3, one area)",
    "Partie 2 : solution (OSPFv3, plusieurs zones)": "Part 2: solution (OSPFv3, several areas)",
    "Partie 3 : solution (eBGP)": "Part 3: solution (eBGP)",
    "Partie 4 : solution (iBGP)": "Part 4: solution (iBGP)",
    "Partie 5 : solution (politiques BGP)": "Part 5: solution (BGP policies)",
    "Partie 6 : solution (dépannage)": "Part 6: solution (troubleshooting)",
    "Partie 7 : solution (BGP unnumbered, bonus)": "Part 7: solution (BGP unnumbered, bonus)",
    "Partie 8 : solution (authentification OSPFv3, bonus)": "Part 8: solution (OSPFv3 authentication, bonus)",
    "1 — OSPFv3, une zone": "1 — OSPFv3, one area",
    "`o1_r1`, `o1_r2`, `o1_r3` (triangle), les hôtes `o1_h1` et `o1_h3`": "`o1_r1`, `o1_r2`, `o1_r3` (triangle), the hosts `o1_h1` and `o1_h3`",
    "2 — OSPFv3, plusieurs zones": "2 — OSPFv3, several areas",
    "`o2_r0` (zone 0), `o2_abr`, `o2_r1` (zone 1), l'hôte `o2_h1`, le serveur `o2_srv` (réseau extérieur)": "`o2_r0` (area 0), `o2_abr`, `o2_r1` (area 1), the host `o2_h1`, the server `o2_srv` (outside network)",
    "`eb_r1` (AS 65010), le fournisseur `eb_isp`, l'hôte `eb_h`, le serveur `eb_srv`": "`eb_r1` (AS 65010), the provider `eb_isp`, the host `eb_h`, the server `eb_srv`",
    "`ib_r1`, `ib_r2`, `ib_r3` (AS 65020), le fournisseur `ib_isp`, `ib_h`, `ib_srv`": "`ib_r1`, `ib_r2`, `ib_r3` (AS 65020), the provider `ib_isp`, `ib_h`, `ib_srv`",
    "5 — politiques": "5 — policies",
    "`po_r1` (AS 65030), les fournisseurs `po_ispa` et `po_ispb`, l'Internet `po_inet`, `po_h`, `po_srv`": "`po_r1` (AS 65030), the providers `po_ispa` and `po_ispb`, the Internet `po_inet`, `po_h`, `po_srv`",
    "6 — dépannage": "6 — troubleshooting",
    "`fix_r1`, `fix_r2` (AS 65040), le fournisseur `fix_isp`, `fix_h`, `fix_srv`": "`fix_r1`, `fix_r2` (AS 65040), the provider `fix_isp`, `fix_h`, `fix_srv`",
    "8 — authentification OSPFv3 (bonus)": "8 — OSPFv3 authentication (bonus)",
    "aucune adresse globale": "no global address",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : il présente le routage IPv6 avec OSPFv3 et BGP, et leur
configuration avec FRR.

**Le réseau.** Il est **uniquement IPv6** (aucune adresse IPv4) et fait de **huit sites
indépendants**, un par partie. Chaque site a sa couleur sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs font tourner **FRRouting** (FRR) : configurez-les avec `vtysh`. Les démons
  utiles (`ospf6d`, `bgpd`) sont déjà activés.
- Toutes les adresses sont en place, ainsi que la route par défaut des hôtes.
- Les routeurs des fournisseurs et les voisins déjà configurés (`eb_isp`, `ib_isp`, `po_ispa`,
  `po_ispb`, `po_inet`, `fix_isp`, `un_r2`, `au_r2`) n'ont pas de terminal.
- Les fichiers `/etc/hosts` contiennent les noms : `o1_r2-eth1` désigne l'adresse de
  l'interface `eth1` d'`o1_r2`, `ib_r1-lo` l'adresse de bouclage d'`ib_r1`, `o1_h3` l'hôte.

**Plan d'adressage.** Les préfixes de votre instance sont pris dans `{instance}` (un /32 du bloc
de documentation `3fff::/20`) ; le troisième groupe d'un préfixe indique son AS ou son site.
Une interface de routeur a l'identifiant indiqué entre parenthèses dans son réseau.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

Préfixes (/48) des AS et des sites : `o1` `{as_o1}`, `o2` `{as_o2}`, `eb` (AS 65010) `{as_eb}`,
`eb_isp` `{as_eb_isp}`, `ib` (AS 65020) `{as_ib}`, `ib_isp` `{as_ib_isp}`, `po` (AS 65030)
`{as_po}`, ISP A `{as_po_ispa}`, ISP B `{as_po_ispb}`, l'Internet `{as_po_inet}`, `fix`
(AS 65040) `{as_fix}`, `fix_isp` `{as_fix_isp}`.

**Router-id et numéros d'AS** (à utiliser tels quels) :

| routeur | router-id | AS |
|---------|-----------|----|
{id_rows}

**Valeurs propres à votre instance** : coût du lien `o1_l13` (partie 1) : **{o1_cost}** ;
authentification d'`au_r2` (partie 8) : identifiant de clé **{au_key_id}**, clé **`{au_key}`**.

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie
  terminée rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration des routeurs (`write` dans `vtysh`).
- OSPFv3 n'est pas instantané : sur un réseau Ethernet, un voisinage met **environ 45 s** à
  devenir `Full` (élection du DR) ; une session BGP s'établit en quelques secondes, mais FRR
  n'échange rien avec un voisin eBGP sans politique (RFC 8212).

**Évaluation.** Chaque évaluation lit vos réponses, l'état d'OSPFv3 et de BGP sur les routeurs
(voisins, routes, tables BGP, ce qui est annoncé) et la table de routage du noyau, et fait des
`ping` entre les hôtes de chaque site. Elle dure une dizaine de secondes.
""": """
Read the **Informations** tab: it presents IPv6 routing with OSPFv3 and BGP, and their
configuration with FRR.

**The network.** It is **IPv6 only** (no IPv4 address) and made of **eight independent
sites**, one per part. Each site has its own colour on the diagram:

| part | site | machines |
|--------|------|----------|
{site_rows}

- The routers run **FRRouting** (FRR): configure them with `vtysh`. The daemons they need
  (`ospf6d`, `bgpd`) are already enabled.
- All the addresses are in place, as well as the default route of the hosts.
- The routers of the providers and the neighbours already configured (`eb_isp`, `ib_isp`,
  `po_ispa`, `po_ispb`, `po_inet`, `fix_isp`, `un_r2`, `au_r2`) have no terminal.
- The `/etc/hosts` files contain the names: `o1_r2-eth1` is the address of the interface `eth1`
  of `o1_r2`, `ib_r1-lo` the loopback address of `ib_r1`, `o1_h3` the host.

**Addressing plan.** The prefixes of your instance are taken from `{instance}` (a /32 of the
documentation block `3fff::/20`); the third group of a prefix indicates its AS or its site.
A router interface has the identifier shown in brackets within its network.

| network | prefix | interfaces |
|--------|---------|------------|
{addressing}

Prefixes (/48) of the ASes and of the sites: `o1` `{as_o1}`, `o2` `{as_o2}`, `eb` (AS 65010)
`{as_eb}`, `eb_isp` `{as_eb_isp}`, `ib` (AS 65020) `{as_ib}`, `ib_isp` `{as_ib_isp}`, `po`
(AS 65030) `{as_po}`, ISP A `{as_po_ispa}`, ISP B `{as_po_ispb}`, the Internet `{as_po_inet}`,
`fix` (AS 65040) `{as_fix}`, `fix_isp` `{as_fix_isp}`.

**Router-ids and AS numbers** (to be used as they are):

| router | router-id | AS |
|---------|-----------|----|
{id_rows}

**Values specific to your instance**: cost of the link `o1_l13` (part 1): **{o1_cost}**;
authentication of `au_r2` (part 8): key identifier **{au_key_id}**, key **`{au_key}`**.

**Instructions.**

- The parts are **independent**: do them in the order you like. A completed part gives all its
  points, whatever the state of the others.
- Save the configuration of the routers (`write` in `vtysh`).
- OSPFv3 is not instantaneous: on an Ethernet network, an adjacency takes **about 45 s** to
  become `Full` (DR election); a BGP session comes up in a few seconds, but FRR exchanges
  nothing with an eBGP neighbour without a policy (RFC 8212).

**Evaluation.** Each evaluation reads your answers, the state of OSPFv3 and BGP on the routers
(neighbours, routes, BGP tables, what is advertised) and the kernel routing table, and runs
`ping` between the hosts of each site. It takes about ten seconds.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_ospf`, `solve_areas`, `solve_ebgp`, `solve_ibgp`, `solve_policy`,
`solve_fix`, `solve_unnumbered` et `solve_auth` (onglet *Appliquer une configuration*)
appliquent la solution d'une seule partie et remplissent ses formulaires. L'état `final` les
applique toutes, attend {wait} s (élection des DR d'OSPFv3) puis remplit tous les formulaires :
une évaluation lancée dès son retour donne tous les points, bonus compris.

Les pannes du site `fix` : MTU d'`eth0` d'`fix_r2` à {mtu} (voisinage bloqué en `ExStart`),
router-id d'`fix_r2` égal à celui d'`fix_r1` (`6.0.0.1` : aucun voisin, `Duplicate Router-ID`),
voisin `fix_isp` non activé en IPv6 unicast sur `fix_r1` (`Idle`), `network {fix48}` sans route
dans la RIB (*import-check*). ISP B envoie à `po_r1` trois préfixes à filtrer : `{ula}`, `{doc}`
et `{long}`.
""": """
**For the instructor.** Each question ends with its solution for the values of this instance.
The states `solve_ospf`, `solve_areas`, `solve_ebgp`, `solve_ibgp`, `solve_policy`, `solve_fix`,
`solve_unnumbered` and `solve_auth` (*Apply Configuration* tab) apply the solution of a single
part and fill in its forms. The `final` state applies them all, waits {wait} s (election of the
OSPFv3 DRs), then fills in all the forms: an evaluation started as soon as it returns gives all
the points, bonus included.

The faults of the site `fix`: MTU of `eth0` of `fix_r2` set to {mtu} (adjacency stuck in
`ExStart`), router-id of `fix_r2` equal to that of `fix_r1` (`6.0.0.1`: no neighbour,
`Duplicate Router-ID`), neighbour `fix_isp` not activated in IPv6 unicast on `fix_r1` (`Idle`),
`network {fix48}` without a route in the RIB (*import-check*). ISP B sends `po_r1` three
prefixes to filter: `{ula}`, `{doc}` and `{long}`.
""",
    "Partie 1 — OSPFv3 dans une zone (site o1)": "Part 1 — OSPFv3 in one area (site o1)",
    "OSPFv3 dans une zone": "OSPFv3 in one area",
    """
Les trois routeurs `o1_r1`, `o1_r2` et `o1_r3` forment un triangle (liens `o1_l12`, `o1_l13`,
`o1_l23`) ; l'hôte `o1_h1` est sur le réseau `o1_lan1` d'`o1_r1`, l'hôte `o1_h3` sur le réseau
`o1_lan3` d'`o1_r3`. Aucun routeur ne fait encore d'OSPF (sections @@ref:ospfv3@@ et
@@ref:frr-ospf6@@).

1. Sur chaque routeur, configurez OSPFv3 dans la zone 0 sur toutes ses interfaces, avec le
   router-id donné dans l'organisation du TP. Suivez la formation des voisinages
   (`show ipv6 ospf6 neighbor`, `show ipv6 ospf6 interface`) jusqu'à l'état `Full`.
2. Regardez les routes (`show ipv6 ospf6 route`, `ip -6 route`) : quelles sont les adresses des
   prochains sauts ? Vérifiez que `o1_h1` joint `o1_h3`.
3. Les réseaux `o1_lan1` et `o1_lan3` n'ont aucun autre routeur : rendez ces deux interfaces
   **passives**.
4. Donnez au lien `o1_l13` le coût **{cost}**, à ses deux extrémités. Par où passe maintenant le
   trafic d'`o1_h1` vers `o1_h3`, et le retour (`traceroute`) ?
5. Observez la base de données (`show ipv6 ospf6 database`) et les paquets OSPFv3
   (`tcpdump -ni eth1 ip6 proto 89` sur `o1_r1`).
""": """
The three routers `o1_r1`, `o1_r2` and `o1_r3` form a triangle (links `o1_l12`, `o1_l13`,
`o1_l23`); the host `o1_h1` is on the network `o1_lan1` of `o1_r1`, the host `o1_h3` on the
network `o1_lan3` of `o1_r3`. No router runs OSPF yet (sections @@ref:ospfv3@@ and
@@ref:frr-ospf6@@).

1. On each router, configure OSPFv3 in area 0 on all its interfaces, with the router-id given
   in the organisation of the lab. Follow the formation of the adjacencies
   (`show ipv6 ospf6 neighbor`, `show ipv6 ospf6 interface`) up to the `Full` state.
2. Look at the routes (`show ipv6 ospf6 route`, `ip -6 route`): what are the addresses of the
   next hops? Check that `o1_h1` reaches `o1_h3`.
3. The networks `o1_lan1` and `o1_lan3` have no other router: make these two interfaces
   **passive**.
4. Give the link `o1_l13` the cost **{cost}**, at both ends. Which way does the traffic from
   `o1_h1` to `o1_h3` take now, and the return traffic (`traceroute`)?
5. Observe the database (`show ipv6 ospf6 database`) and the OSPFv3 packets
   (`tcpdump -ni eth1 ip6 proto 89` on `o1_r1`).
""",
    """
**Indice 1.** La syntaxe est dans la section @@ref:frr-ospf6@@ (une interface entre dans OSPFv3 dans
son propre bloc) ; les états d'un voisinage, le coût et l'interface passive sont dans la section
@@ref:ospfv3@@. Le plan d'adressage de « Organisation du TP » dit quelle interface mène à quel réseau.
""": """
**Hint 1.** The syntax is in section @@ref:frr-ospf6@@ (an interface enters OSPFv3 in its own block);
the states of an adjacency, the cost and the passive interface are in section @@ref:ospfv3@@. The
addressing plan of “Organisation of the lab” says which interface leads to which network.
""",
    """
**Indice 2.**

- `show ipv6 ospf6` doit d'abord montrer votre router-id. `% OSPFv3 instance not found` :
  il manque `router ospf6`. `Router-ID 0.0.0.0` : les voisinages atteignent quand même `Full`, mais les
  routes manquent ; un router-id donné après coup attend `clear ipv6 ospf6 process`.
- Pendant une quarantaine de secondes, `show ipv6 ospf6 neighbor` montre `Twoway` et `Waiting` :
  attendez, sans rien changer.
- Une interface passive a besoin aussi de `ipv6 ospf6 area 0` : sans cette ligne, son réseau n'est pas
  annoncé.
- Un coût mis à un seul bout du lien ne se voit pas avec `ping`, qui marche toujours : faites
  `traceroute -n` dans les deux sens, l'aller et le retour doivent passer par les mêmes routeurs.
""": """
**Hint 2.**

- `show ipv6 ospf6` must first show your router-id. `% OSPFv3 instance not found`:
  `router ospf6` is missing. `Router-ID 0.0.0.0`: the adjacencies reach `Full` all the same, but the
  routes are missing; a router-id given afterwards waits for `clear ipv6 ospf6 process`.
- For about forty seconds, `show ipv6 ospf6 neighbor` shows `Twoway` and `Waiting`: wait, without
  changing anything.
- A passive interface also needs `ipv6 ospf6 area 0`: without this line, its network is not advertised.
- A cost set at one end of the link only does not show with `ping`, which still works: run
  `traceroute -n` in both directions, the way there and the way back must cross the same routers.
""",
    """
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `o1_r1` :

```
router ospf6
 ospf6 router-id {rid1}
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 passive
exit
interface eth1
 ipv6 ospf6 area 0
exit
interface eth2
 ipv6 ospf6 area 0
exit
```

sur `o1_r2` :

```
router ospf6
 ospf6 router-id {rid2}
exit
interface eth0
 ipv6 ospf6 area 0
exit
interface eth1
 ipv6 ospf6 area 0
exit
```

et sur `o1_r3` :

```
router ospf6
 ospf6 router-id {rid3}
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 passive
exit
interface eth1
 ipv6 ospf6 area 0
exit
interface eth2
 ipv6 ospf6 area 0
exit
```

puis `end` et `write` sur chacun. Une fois les voisinages `Full` et le `ping` vérifié, le coût
d'`o1_l13`, de la même façon, sur `o1_r1` :

```
interface eth2
 ipv6 ospf6 cost {cost}
exit
```

et sur `o1_r3` :

```
interface eth1
 ipv6 ospf6 cost {cost}
exit
```

Vérifiez les deux sens, avec `traceroute -n o1_h3` sur `o1_h1` et `traceroute -n o1_h1` sur `o1_h3`.
""": """
**Hint 3.** In `vtysh`, after `configure terminal`, on `o1_r1`:

```
router ospf6
 ospf6 router-id {rid1}
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 passive
exit
interface eth1
 ipv6 ospf6 area 0
exit
interface eth2
 ipv6 ospf6 area 0
exit
```

on `o1_r2`:

```
router ospf6
 ospf6 router-id {rid2}
exit
interface eth0
 ipv6 ospf6 area 0
exit
interface eth1
 ipv6 ospf6 area 0
exit
```

and on `o1_r3`:

```
router ospf6
 ospf6 router-id {rid3}
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 passive
exit
interface eth1
 ipv6 ospf6 area 0
exit
interface eth2
 ipv6 ospf6 area 0
exit
```

then `end` and `write` on each of them. Once the adjacencies are `Full` and the `ping` is checked, the
cost of `o1_l13`, in the same way, on `o1_r1`:

```
interface eth2
 ipv6 ospf6 cost {cost}
exit
```

and on `o1_r3`:

```
interface eth1
 ipv6 ospf6 cost {cost}
exit
```

Check both directions, with `traceroute -n o1_h3` on `o1_h1` and `traceroute -n o1_h1` on `o1_h3`.
""",
    """
**Solution.**

{solution}

Les prochains sauts sont les adresses link-local des voisins. Avec le coût {cost} sur `o1_l13`,
`o1_r1` joint `o1_lan3` par `o1_r2` (10 + 10 < {cost}) et `o1_r3` joint `o1_lan1` par `o1_r2`.

Évaluation : `o1_router_id_o1_r1`, `o1_router_id_o1_r2`, `o1_router_id_o1_r3` (1 chacun),
`o1_adjacencies` (3 : un point par voisinage `Full`), `o1_passive` (2 : un point par réseau
d'hôtes, dans OSPFv3 et passif), `o1_routes` (2 : routes OSPF des deux réseaux d'hôtes via une
link-local), `o1_cost` (2 : le coût aux deux bouts, puis le chemin par `o1_r2` dans les deux
sens), `o1_ping` (2).
""": """
**Solution.**

{solution}

The next hops are the link-local addresses of the neighbours. With the cost {cost} on `o1_l13`,
`o1_r1` reaches `o1_lan3` through `o1_r2` (10 + 10 < {cost}) and `o1_r3` reaches `o1_lan1`
through `o1_r2`.

Evaluation: `o1_router_id_o1_r1`, `o1_router_id_o1_r2`, `o1_router_id_o1_r3` (1 each),
`o1_adjacencies` (3: one point per `Full` adjacency), `o1_passive` (2: one point per host
network, in OSPFv3 and passive), `o1_routes` (2: OSPF routes of the two host networks via a
link-local address), `o1_cost` (2: the cost at both ends, then the path through `o1_r2` in both
directions), `o1_ping` (2).
""",
    "Observations sur le site o1": "Observations on site o1",
    """
- adresse du prochain saut d'`o1_r1` vers `o1_lan3`, une fois le coût en place :
  @@{nexthop:[0-9a-zA-Z:%./]+}@@
- adresse de destination des *Hello* d'OSPFv3 : @@{hello_group:[0-9a-fA-F:]+}@@
- type de LSA qui porte le préfixe d'`o1_lan3` dans la zone :
  @@{lsa:>Router-LSA>>>router|Network-LSA>>>network|Link-LSA>>>link|Intra-Area-Prefix-LSA>>>intra-area-prefix|Inter-Area-Prefix-LSA>>>inter-area-prefix|AS-External-LSA>>>as-external}@@
""": """
- address of the next hop of `o1_r1` towards `o1_lan3`, once the cost is in place:
  @@{nexthop:[0-9a-zA-Z:%./]+}@@
- destination address of the OSPFv3 *Hello* packets: @@{hello_group:[0-9a-fA-F:]+}@@
- type of LSA that carries the prefix of `o1_lan3` within the area:
  @@{lsa:>Router-LSA>>>router|Network-LSA>>>network|Link-LSA>>>link|Intra-Area-Prefix-LSA>>>intra-area-prefix|Inter-Area-Prefix-LSA>>>inter-area-prefix|AS-External-LSA>>>as-external}@@
""",
    """
**Indice 1.**

- le prochain saut : `show ipv6 ospf6 route` ou `ip -6 route` sur `o1_r1`, à la ligne
  d'`o1_lan3` ;
- l'adresse des *Hello* : la destination affichée par `tcpdump`, ou la section @@ref:ipv6-routing@@ ;
- le type de LSA : la base de données (`show ipv6 ospf6 database`) et le tableau des LSA de la section
  @@ref:ospfv3@@.
""": """
**Hint 1.**

- the next hop: `show ipv6 ospf6 route` or `ip -6 route` on `o1_r1`, on the line of
  `o1_lan3`;
- the address of the *Hello* packets: the destination displayed by `tcpdump`, or section
  @@ref:ipv6-routing@@;
- the type of LSA: the database (`show ipv6 ospf6 database`) and the table of the LSAs in section
  @@ref:ospfv3@@.
""",
    """
**Indice 2.**

- Lisez le prochain saut une fois le coût en place **aux deux bouts** d'`o1_l13` : la
  ligne d'`o1_lan3` doit avoir changé d'interface. Recopiez l'adresse seule, sans le nom de l'interface.
- Dans une ligne de `tcpdump`, l'adresse avant `>` est la source, l'adresse après `>` la destination. Un
  *Hello* part toutes les 10 s.
- Dans `show ipv6 ospf6 database`, la colonne `Payload` montre ce que chaque LSA porte, la colonne
  `Type` son type en abrégé : les abréviations sont expliquées dans la section @@ref:frr-ospf6@@.
""": """
**Hint 2.**

- Read the next hop once the cost is in place **at both ends** of `o1_l13`: the line of
  `o1_lan3` must have changed interface. Copy the address alone, without the name of the interface.
- In a line of `tcpdump`, the address before `>` is the source, the address after `>` the destination. A
  *Hello* leaves every 10 s.
- In `show ipv6 ospf6 database`, the column `Payload` shows what each LSA carries, the column `Type` its
  type in short form: the abbreviations are explained in section @@ref:frr-ospf6@@.
""",
    """
**Indice 3.** Sur `o1_r1`, dans `vtysh` :

```
show ipv6 ospf6 route
show ipv6 ospf6 database
```

- dans les routes, la ligne `{lan3}` : le prochain saut est entre le préfixe et l'interface ;
- dans la base de données, la ligne dont le `Payload` est `{lan3}` : cherchez l'abréviation de sa
  colonne `Type` dans le tableau de la section @@ref:frr-ospf6@@, puis le nom complet dans la liste.

Dans le shell d'`o1_r1`, l'adresse après `>` :

```
tcpdump -c 2 -ni eth1 ip6 proto 89
```
""": """
**Hint 3.** On `o1_r1`, in `vtysh`:

```
show ipv6 ospf6 route
show ipv6 ospf6 database
```

- in the routes, the line `{lan3}`: the next hop is between the prefix and the interface;
- in the database, the line whose `Payload` is `{lan3}`: look for the abbreviation of its column `Type`
  in the table of section @@ref:frr-ospf6@@, then for the full name in the list.

In the shell of `o1_r1`, the address after `>`:

```
tcpdump -c 2 -ni eth1 ip6 proto 89
```
""",
    """
**Solution.** Le prochain saut est la link-local d'`o1_r2` sur `o1_l12` : **`{nexthop}`**. Les
*Hello* vont à **`ff02::5`** (*AllSPFRouters*). Le préfixe d'un réseau d'hôtes est porté par
l'**Intra-Area-Prefix-LSA** d'`o1_r3` (les Router-LSA d'OSPFv3 ne contiennent plus d'adresse).

Évaluation : `o1_q_nexthop`, `o1_q_hello_group` (1 chacun) ; pour l'enseignant seulement :
`o1_q_lsa` (1).
""": """
**Solution.** The next hop is the link-local address of `o1_r2` on `o1_l12`: **`{nexthop}`**.
The *Hello* packets go to **`ff02::5`** (*AllSPFRouters*). The prefix of a host network is
carried by the **Intra-Area-Prefix-LSA** of `o1_r3` (the Router-LSAs of OSPFv3 no longer
contain any address).

Evaluation: `o1_q_nexthop`, `o1_q_hello_group` (1 each); for the instructor only: `o1_q_lsa` (1).
""",
    "router-id OSPFv3 donné": "given OSPFv3 router-id",
    "voisinages OSPFv3 Full sur les trois liens": "OSPFv3 adjacencies Full on the three links",
    "réseaux d'hôtes annoncés, interfaces passives": "host networks advertised, passive interfaces",
    "routes OSPFv3 des réseaux d'hôtes, via une link-local": "OSPFv3 routes of the host networks, via a link-local address",
    "coût du lien o1_l13, chemin par o1_r2": "cost of the link o1_l13, path through o1_r2",
    "o1_h1 joint o1_h3": "o1_h1 reaches o1_h3",
    "prochain saut link-local": "link-local next hop",
    "groupe des Hello d'OSPFv3": "group of the OSPFv3 Hello packets",
    "LSA des préfixes": "LSA of the prefixes",
    "Partie 2 — OSPFv3 dans plusieurs zones (site o2)": "Part 2 — OSPFv3 in several areas (site o2)",
    "Zones, résumé, zone terminale, routes externes": "Areas, summary, stub area, external routes",
    """
Le site `o2` a deux zones : la **zone 0** entre `o2_r0` et `o2_abr` (lien `o2_l0`), la **zone 1**
entre `o2_abr` et `o2_r1` (lien `o2_l1`) avec les réseaux `o2_lan1a` (l'hôte `o2_h1`) et
`o2_lan1b` d'`o2_r1`. Le réseau `o2_ext` d'`o2_r0` (le serveur `o2_srv`) représente un réseau
extérieur : il ne doit **pas** être dans OSPF (sections @@ref:ospfv3-areas@@ et
@@ref:ospfv3-external@@).

1. Configurez OSPFv3 avec les router-id donnés : `o2_r0` dans la zone 0 sur `o2_l0` seulement,
   `o2_abr` dans les zones 0 et 1, `o2_r1` dans la zone 1 sur ses trois interfaces (ses réseaux
   d'hôtes passifs). Regardez la table d'`o2_r0`.
2. Faites annoncer `o2_ext` par `o2_r0` comme **route externe**, sans mettre son interface dans
   OSPF.
3. **Résumez** la zone 1 : `o2_r0` ne doit plus voir qu'un seul préfixe, le plus long possible,
   pour les trois réseaux de la zone 1.
4. Faites de la zone 1 une **zone terminale** (*stub*). Comparez la table d'`o2_r1` avant et
   après. `o2_h1` doit toujours joindre `o2_srv`.
""": """
The site `o2` has two areas: **area 0** between `o2_r0` and `o2_abr` (link `o2_l0`), **area 1**
between `o2_abr` and `o2_r1` (link `o2_l1`) with the networks `o2_lan1a` (the host `o2_h1`) and
`o2_lan1b` of `o2_r1`. The network `o2_ext` of `o2_r0` (the server `o2_srv`) represents an
outside network: it must **not** be in OSPF (sections @@ref:ospfv3-areas@@ and
@@ref:ospfv3-external@@).

1. Configure OSPFv3 with the given router-ids: `o2_r0` in area 0 on `o2_l0` only, `o2_abr` in
   areas 0 and 1, `o2_r1` in area 1 on its three interfaces (its host networks passive). Look at
   the table of `o2_r0`.
2. Have `o2_r0` advertise `o2_ext` as an **external route**, without putting its interface into
   OSPF.
3. **Summarise** area 1: `o2_r0` must see only one prefix, the longest possible, for the three
   networks of area 1.
4. Make area 1 a **stub area** (*stub*). Compare the table of `o2_r1` before and after. `o2_h1`
   must still reach `o2_srv`.
""",
    """
**Indice 1.** L'ABR, le résumé et la zone terminale sont dans la section @@ref:ospfv3-areas@@ ;
l'annonce d'un réseau hors d'OSPF et les lettres `IA`, `IE`, `E2` de `show ipv6 ospf6 route`, dans la
section @@ref:ospfv3-external@@ ; la place de chaque ligne, dans l'exemple de la section
@@ref:frr-ospf6@@.
""": """
**Hint 1.** The ABR, the summary and the stub area are in section @@ref:ospfv3-areas@@; the
announcement of a network outside OSPF and the letters `IA`, `IE`, `E2` of `show ipv6 ospf6 route`, in
section @@ref:ospfv3-external@@; the place of each line, in the example of section @@ref:frr-ospf6@@.
""",
    """
**Indice 2.**

- `o2_ext` doit apparaître en `E2` dans `show ipv6 ospf6 route` d'`o2_abr`. S'il y est en
  `IA`, l'interface `eth0` d'`o2_r0` est dans OSPFv3 : retirez-la.
- Avant le résumé, `o2_r0` a trois lignes `IE` pour la zone 1 ; après, une seule. S'il en reste
  plusieurs, le préfixe est trop étroit ; si un préfixe plus long d'un bit contient encore les trois
  réseaux, il est trop large. Comptez en bits, pas en chiffres hexadécimaux, comme dans l'exemple de la
  section @@ref:ospfv3-areas@@.
- Dès que `stub` est mis d'un seul côté d'`o2_l1`, `show ipv6 ospf6 neighbor` d'`o2_r1` est vide : le
  voisinage revient quand les deux routeurs l'ont.
- Le résumé ne se met que sur l'ABR ; `stub`, sur tous les routeurs de la zone.
""": """
**Hint 2.**

- `o2_ext` must appear as `E2` in `show ipv6 ospf6 route` of `o2_abr`. If it is there as
  `IA`, the interface `eth0` of `o2_r0` is in OSPFv3: take it out.
- Before the summary, `o2_r0` has three `IE` lines for area 1; after it, only one. If several are left,
  the prefix is too narrow; if a prefix one bit longer still contains the three networks, it is too wide.
  Count in bits, not in hexadecimal digits, as in the example of section @@ref:ospfv3-areas@@.
- As soon as `stub` is set on one side only of `o2_l1`, `show ipv6 ospf6 neighbor` of `o2_r1` is empty:
  the adjacency comes back when both routers have it.
- The summary goes on the ABR only; `stub`, on all the routers of the area.
""",
    """
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `o2_r0` :

```
router ospf6
 ospf6 router-id {rid0}
 redistribute connected
exit
interface eth1
 ipv6 ospf6 area 0
exit
```

sur `o2_abr` :

```
router ospf6
 ospf6 router-id {rid_abr}
exit
interface eth0
 ipv6 ospf6 area 0
exit
interface eth1
 ipv6 ospf6 area 1
exit
```

et sur `o2_r1` :

```
router ospf6
 ospf6 router-id {rid1}
exit
interface eth0
 ipv6 ospf6 area 1
exit
interface eth1
 ipv6 ospf6 area 1
 ipv6 ospf6 passive
exit
interface eth2
 ipv6 ospf6 area 1
 ipv6 ospf6 passive
exit
```

puis `end` et `write` sur chacun.

Le résumé se tape sur `o2_abr`, dans `router ospf6` : `area 1 range` suivi du préfixe, à calculer ainsi.
Écrivez en binaire, sur seize bits, le quatrième groupe d'`o2_l1`, d'`o2_lan1a` et d'`o2_lan1b` ;
gardez les premiers bits, communs aux trois, et remplacez les suivants par des zéros ; la longueur vaut 48
(les trois premiers groupes) plus le nombre de bits gardés.

Enfin la zone terminale, sur `o2_abr` **et** sur `o2_r1` :

```
router ospf6
 area 1 stub
exit
```

Une minute après, `show ipv6 ospf6 route` sur `o2_r0` et `o2_r1`, puis `ping o2_srv` sur `o2_h1`.
""": """
**Hint 3.** In `vtysh`, after `configure terminal`, on `o2_r0`:

```
router ospf6
 ospf6 router-id {rid0}
 redistribute connected
exit
interface eth1
 ipv6 ospf6 area 0
exit
```

on `o2_abr`:

```
router ospf6
 ospf6 router-id {rid_abr}
exit
interface eth0
 ipv6 ospf6 area 0
exit
interface eth1
 ipv6 ospf6 area 1
exit
```

and on `o2_r1`:

```
router ospf6
 ospf6 router-id {rid1}
exit
interface eth0
 ipv6 ospf6 area 1
exit
interface eth1
 ipv6 ospf6 area 1
 ipv6 ospf6 passive
exit
interface eth2
 ipv6 ospf6 area 1
 ipv6 ospf6 passive
exit
```

then `end` and `write` on each of them.

The summary is typed on `o2_abr`, in `router ospf6`: `area 1 range` followed by the prefix, computed as
follows. Write the fourth group of `o2_l1`, `o2_lan1a` and `o2_lan1b` in binary, on sixteen bits; keep the
first bits, common to the three, and replace the next ones with zeros; the length is 48 (the first three
groups) plus the number of bits kept.

Last, the stub area, on `o2_abr` **and** on `o2_r1`:

```
router ospf6
 area 1 stub
exit
```

One minute later, `show ipv6 ospf6 route` on `o2_r0` and `o2_r1`, then `ping o2_srv` on `o2_h1`.
""",
    """
**Solution.**

{solution}

Le préfixe le plus long qui contient les trois réseaux de la zone 1 est **`{area1}`** : leurs
quatrièmes groupes `0010`, `0011` et `0012` ont 14 bits en commun. `o2_r0` voit ce préfixe (`IE`), `o2_abr`
voit `o2_ext` en `E2` ; dans la zone terminale, `o2_r1` n'a plus de route externe mais une route
par défaut (`::/0`, `IE`) injectée par `o2_abr`.

Évaluation : `o2_adjacencies` (2), `o2_abr` (2 : zones 0 et 1 sur les bonnes interfaces),
`o2_range` (3 : ce préfixe et aucun des trois /64 dans la table d'`o2_r0`), `o2_external` (2 :
`o2_ext` externe sur `o2_abr`), `o2_stub` (3 : zone terminale des deux côtés, route par défaut,
plus de route externe sur `o2_r1`), `o2_ping` (2).
""": """
**Solution.**

{solution}

The longest prefix that contains the three networks of area 1 is **`{area1}`**: their fourth groups
`0010`, `0011` and `0012` have 14 bits in common. `o2_r0` sees this prefix (`IE`), `o2_abr` sees
`o2_ext` as `E2`; in the stub area, `o2_r1` no longer has any external route but a default route
(`::/0`, `IE`) injected by `o2_abr`.

Evaluation: `o2_adjacencies` (2), `o2_abr` (2: areas 0 and 1 on the right interfaces),
`o2_range` (3: this prefix and none of the three /64s in the table of `o2_r0`), `o2_external` (2:
`o2_ext` external on `o2_abr`), `o2_stub` (3: stub area on both sides, default route, no more
external route on `o2_r1`), `o2_ping` (2).
""",
    "Observations sur le site o2": "Observations on site o2",
    """
- préfixe qui résume la zone 1 : @@{range:[0-9a-fA-F:/]+}@@
- LSA qui porte ce résumé dans la zone 0 :
  @@{summary_lsa:>Router-LSA>>>router|Intra-Area-Prefix-LSA>>>intra-area-prefix|Inter-Area-Prefix-LSA>>>inter-area-prefix|Inter-Area-Router-LSA>>>inter-area-router|AS-External-LSA>>>as-external}@@
- ce qu'une zone terminale reçoit à la place des routes externes :
  @@{stub_gets:>une route par défaut>>>default|rien>>>nothing|les routes externes résumées>>>summarized|les routes de la zone 0 seulement>>>backbone}@@
""": """
- prefix that summarises area 1: @@{range:[0-9a-fA-F:/]+}@@
- LSA that carries this summary in area 0:
  @@{summary_lsa:>Router-LSA>>>router|Intra-Area-Prefix-LSA>>>intra-area-prefix|Inter-Area-Prefix-LSA>>>inter-area-prefix|Inter-Area-Router-LSA>>>inter-area-router|AS-External-LSA>>>as-external}@@
- what a stub area receives instead of the external routes:
  @@{stub_gets:>a default route>>>default|nothing>>>nothing|the external routes, summarised>>>summarized|only the routes of area 0>>>backbone}@@
""",
    """
**Indice 1.**

- le préfixe : celui que vous avez donné à `area 1 range`, que `show ipv6 ospf6 route`
  montre sur `o2_r0` ;
- la LSA du résumé : `show ipv6 ospf6 database` sur `o2_r0`, et le tableau des LSA de la section
  @@ref:ospfv3@@ ;
- ce que reçoit la zone terminale : la section @@ref:ospfv3-areas@@, et la table d'`o2_r1`.
""": """
**Hint 1.**

- the prefix: the one you gave to `area 1 range`, which `show ipv6 ospf6 route` shows on
  `o2_r0`;
- the LSA of the summary: `show ipv6 ospf6 database` on `o2_r0`, and the table of the LSAs in section
  @@ref:ospfv3@@;
- what the stub area receives: section @@ref:ospfv3-areas@@, and the table of `o2_r1`.
""",
    """
**Indice 2.**

- Le préfixe se répond avec sa longueur (`préfixe/longueur`), écrit comme dans la table
  d'`o2_r0`.
- Dans la base de données d'`o2_r0`, la LSA du résumé est émise par l'ABR : son `AdvRouter` est
  `{rid_abr}` et son `Payload` est votre préfixe. Les abréviations de la colonne `Type` sont expliquées
  dans la section @@ref:frr-ospf6@@.
- Pour la zone terminale, comparez la table d'`o2_r1` sans et avec `stub` : cherchez la ligne qui
  disparaît et celle qui arrive.
""": """
**Hint 2.**

- The prefix is answered with its length (`prefix/length`), written as in the table of
  `o2_r0`.
- In the database of `o2_r0`, the LSA of the summary is sent by the ABR: its `AdvRouter` is `{rid_abr}`
  and its `Payload` is your prefix. The abbreviations of the column `Type` are explained in section
  @@ref:frr-ospf6@@.
- For the stub area, compare the table of `o2_r1` without and with `stub`: look for the line that
  disappears and the one that comes.
""",
    """
**Indice 3.** Sur `o2_r0`, dans `vtysh` :

```
show ipv6 ospf6 route
show ipv6 ospf6 database
```

La ligne `IE` des routes donne le préfixe. Dans la base de données, prenez la ligne qui a ce préfixe
dans sa colonne `Payload`, puis cherchez l'abréviation de sa colonne `Type` dans le tableau de la
section @@ref:frr-ospf6@@.

Sur `o2_r1`, dans `vtysh` :

```
show ipv6 ospf6 route
```

La réponse est la ligne dont le préfixe n'est celui d'aucun réseau du plan d'adressage.
""": """
**Hint 3.** On `o2_r0`, in `vtysh`:

```
show ipv6 ospf6 route
show ipv6 ospf6 database
```

The `IE` line of the routes gives the prefix. In the database, take the line that has this prefix in its
column `Payload`, then look for the abbreviation of its column `Type` in the table of section
@@ref:frr-ospf6@@.

On `o2_r1`, in `vtysh`:

```
show ipv6 ospf6 route
```

The answer is the line whose prefix is that of no network of the addressing plan.
""",
    """
**Solution.** **`{area1}`** ; une **Inter-Area-Prefix-LSA** émise par `o2_abr` ; une **route par
défaut** (`::/0`).

Évaluation : `o2_q_range` (1) ; pour l'enseignant seulement : `o2_q_summary_lsa`, `o2_q_stub`
(1 chacun).
""": """
**Solution.** **`{area1}`**; an **Inter-Area-Prefix-LSA** sent by `o2_abr`; a **default route**
(`::/0`).

Evaluation: `o2_q_range` (1); for the instructor only: `o2_q_summary_lsa`, `o2_q_stub` (1 each).
""",
    "voisinages OSPFv3 Full dans les deux zones": "OSPFv3 adjacencies Full in both areas",
    "o2_abr est un ABR entre les zones 0 et 1": "o2_abr is an ABR between areas 0 and 1",
    "la zone 1 résumée par le préfixe le plus long qui contient ses trois réseaux": "area 1 summarised by the longest prefix that contains its three networks",
    "o2_ext annoncé comme route externe": "o2_ext advertised as an external route",
    "zone 1 terminale : une route par défaut, aucune route externe": "area 1 stub: a default route, no external route",
    "o2_h1 joint o2_srv": "o2_h1 reaches o2_srv",
    "préfixe du résumé": "prefix of the summary",
    "question de cours sur les zones": "course question on areas",
    "Partie 3 — eBGP en IPv6 (site eb)": "Part 3 — eBGP over IPv6 (site eb)",
    "eBGP multiprotocole avec un fournisseur": "Multiprotocol eBGP with a provider",
    """
Votre AS {as_eb} (`eb_r1`, le réseau `eb_lan` et l'hôte `eb_h`) a reçu le préfixe `{eb48}`. Son
fournisseur `eb_isp` (AS {as_isp}, déjà configuré) vous attend sur le lien `eb_link` : `eb_r1` y
a l'adresse `{r1_link}`, `eb_isp` l'adresse `{isp_link}`. Derrière lui se trouve le serveur
`eb_srv` (`{srv}`). Sections @@ref:mpbgp@@ et @@ref:ebgp@@.

1. Configurez BGP sur `eb_r1` : AS {as_eb}, router-id `{rid}`, le voisin `eb_isp` activé dans la
   **seule** famille IPv6 unicast, une politique « tout accepter » en entrée et en sortie.
2. Annoncez le préfixe `{eb48}` de votre AS (et lui seul).
3. Vérifiez : `show bgp ipv6 unicast summary`, `show bgp ipv6 unicast`, `ip -6 route`, puis
   `ping eb_srv` depuis `eb_h`.
4. Regardez le détail de la route reçue d'`eb_isp` (`show bgp ipv6 unicast <préfixe>`) : quels
   sont ses prochains sauts ? Lequel est installé dans le noyau ?
""": """
Your AS {as_eb} (`eb_r1`, the network `eb_lan` and the host `eb_h`) has been given the prefix
`{eb48}`. Its provider `eb_isp` (AS {as_isp}, already configured) is waiting for you on the link
`eb_link`: there `eb_r1` has the address `{r1_link}`, `eb_isp` the address `{isp_link}`. Behind
it is the server `eb_srv` (`{srv}`). Sections @@ref:mpbgp@@ and @@ref:ebgp@@.

1. Configure BGP on `eb_r1`: AS {as_eb}, router-id `{rid}`, the neighbour `eb_isp` activated in
   the IPv6 unicast family **only**, an "accept everything" policy inbound and outbound.
2. Advertise the prefix `{eb48}` of your AS (and only that one).
3. Check: `show bgp ipv6 unicast summary`, `show bgp ipv6 unicast`, `ip -6 route`, then
   `ping eb_srv` from `eb_h`.
4. Look at the details of the route received from `eb_isp` (`show bgp ipv6 unicast <prefix>`):
   what are its next hops? Which one is installed in the kernel?
""",
    """
**Indice 1.** Le bloc `router bgp` d'un voisin IPv6 est à la fin de la section @@ref:mpbgp@@ ; la
politique « tout accepter » et la condition pour qu'un préfixe soit annoncé, dans la section
@@ref:ebgp@@ ; les commandes de contrôle, dans la section @@ref:frr-bgp@@.
""": """
**Hint 1.** The `router bgp` block of an IPv6 neighbour is at the end of section @@ref:mpbgp@@; the
“accept everything” policy and the condition for a prefix to be advertised, in section @@ref:ebgp@@; the
commands to check, in section @@ref:frr-bgp@@.
""",
    """
**Indice 2.**

- `show bgp ipv6 unicast summary` répond `% No BGP neighbors found` alors que vous avez
  déclaré le voisin : il n'est pas activé dans la famille IPv6 unicast.
- `(Policy)` à la place des nombres de préfixes : la session est établie, mais il manque une route-map,
  en entrée ou en sortie.
- `show bgp ipv6 unicast` montre `{mine}` sans `*>` devant : le préfixe n'est pas dans la table de
  routage, où `eb_r1` n'a qu'un /64 ; `show bgp ipv6 unicast {mine}` le dit aussi (`import-check`).
- `ping eb_srv` répond `Destination unreachable: No route`, envoyé par `eb_r1` : il n'a pas encore reçu
  la route de son fournisseur.
""": """
**Hint 2.**

- `show bgp ipv6 unicast summary` answers `% No BGP neighbors found` although you have
  declared the neighbour: it is not activated in the IPv6 unicast family.
- `(Policy)` in place of the numbers of prefixes: the session is established, but a route-map is
  missing, inbound or outbound.
- `show bgp ipv6 unicast` shows `{mine}` without `*>` in front: the prefix is not in the routing table,
  where `eb_r1` only has a /64; `show bgp ipv6 unicast {mine}` says so too (`import-check`).
- `ping eb_srv` answers `Destination unreachable: No route`, sent by `eb_r1`: it has not received the
  route from its provider yet.
""",
    """
**Indice 3.** Sur `eb_r1`, dans `vtysh`, après `configure terminal` :

```
ipv6 route {mine} blackhole
route-map ALL permit 10
exit
router bgp {as_eb}
 bgp router-id {rid}
 no bgp default ipv4-unicast
 neighbor {isp} remote-as {as_isp}
 address-family ipv6 unicast
  network {mine}
  neighbor {isp} activate
  neighbor {isp} route-map ALL in
  neighbor {isp} route-map ALL out
 exit-address-family
exit
```

puis `end` et `write`. Quelques secondes après, `show bgp ipv6 unicast summary` compte un préfixe reçu,
et `ping eb_srv` répond sur `eb_h`.
""": """
**Hint 3.** On `eb_r1`, in `vtysh`, after `configure terminal`:

```
ipv6 route {mine} blackhole
route-map ALL permit 10
exit
router bgp {as_eb}
 bgp router-id {rid}
 no bgp default ipv4-unicast
 neighbor {isp} remote-as {as_isp}
 address-family ipv6 unicast
  network {mine}
  neighbor {isp} activate
  neighbor {isp} route-map ALL in
  neighbor {isp} route-map ALL out
 exit-address-family
exit
```

then `end` and `write`. A few seconds later, `show bgp ipv6 unicast summary` counts one prefix received,
and `ping eb_srv` answers on `eb_h`.
""",
    """
**Solution.**

{solution}

Sans la route vers le trou noir, le `network` reste `inaccessible, import-check enabled` et
n'est pas annoncé ; sans route-map, la session est `(Policy)`. La route d'`eb_isp` porte deux
prochains sauts : `{isp_link}` (global) et `{isp_ll}` (link-local), et c'est la link-local qui
est installée dans le noyau.

Évaluation : `eb_router_id` (1), `eb_session` (3 : session établie en IPv6 unicast, vue par
`eb_isp`), `eb_policy` (1 : des préfixes reçus, pas de `(Policy)`), `eb_announce` (3 : `eb_isp`
a `{eb48}` avec l'AS_PATH `{as_eb}`), `eb_kernel` (2 : route BGP dans le noyau via une
link-local), `eb_ping` (3).
""": """
**Solution.**

{solution}

Without the route to the blackhole, the `network` stays `inaccessible, import-check enabled` and
is not advertised; without a route-map, the session is `(Policy)`. The route of `eb_isp` carries
two next hops: `{isp_link}` (global) and `{isp_ll}` (link-local), and the link-local one is the
one installed in the kernel.

Evaluation: `eb_router_id` (1), `eb_session` (3: session established in IPv6 unicast, seen by
`eb_isp`), `eb_policy` (1: prefixes received, no `(Policy)`), `eb_announce` (3: `eb_isp` has
`{eb48}` with the AS_PATH `{as_eb}`), `eb_kernel` (2: BGP route in the kernel via a link-local
address), `eb_ping` (3).
""",
    "Observations sur le site eb": "Observations on site eb",
    """
- AFI / SAFI de la famille IPv6 unicast (sous la forme `AFI/SAFI`) : @@{afi_safi:[0-9 /]+}@@
- attribut BGP qui transporte les préfixes IPv6 :
  @@{attribute:>NEXT_HOP>>>next_hop|MP_REACH_NLRI>>>mp_reach_nlri|AS_PATH>>>as_path|COMMUNITIES>>>communities|ORIGINATOR_ID>>>originator_id}@@
- prochain saut **global** de la route d'`eb_isp` reçue par `eb_r1` : @@{nh_global:[0-9a-zA-Z:%./]+}@@
- prochain saut **link-local** de cette route : @@{nh_ll:[0-9a-zA-Z:%./]+}@@
""": """
- AFI / SAFI of the IPv6 unicast family (in the form `AFI/SAFI`): @@{afi_safi:[0-9 /]+}@@
- BGP attribute that carries the IPv6 prefixes:
  @@{attribute:>NEXT_HOP>>>next_hop|MP_REACH_NLRI>>>mp_reach_nlri|AS_PATH>>>as_path|COMMUNITIES>>>communities|ORIGINATOR_ID>>>originator_id}@@
- **global** next hop of the route of `eb_isp` received by `eb_r1`: @@{nh_global:[0-9a-zA-Z:%./]+}@@
- **link-local** next hop of this route: @@{nh_ll:[0-9a-zA-Z:%./]+}@@
""",
    """
**Indice 1.**

- AFI / SAFI : le tableau des familles de la section @@ref:mpbgp@@ ;
- l'attribut : la même section, sous ce tableau ;
- les deux prochains sauts : `show bgp ipv6 unicast` suivi du préfixe d'`eb_isp`, sur `eb_r1`.
""": """
**Hint 1.**

- AFI / SAFI: the table of the families in section @@ref:mpbgp@@;
- the attribute: the same section, below this table;
- the two next hops: `show bgp ipv6 unicast` followed by the prefix of `eb_isp`, on `eb_r1`.
""",
    """
**Indice 2.**

- Demandez le détail du préfixe d'`eb_isp`, pas du vôtre : pour un préfixe que `eb_r1`
  annonce lui-même, le prochain saut est `::`.
- Le détail montre deux adresses pour un seul chemin, l'une sous l'autre. Les premiers chiffres disent
  laquelle est link-local : section @@ref:ipv6-routing@@.
- `show bgp ipv6 unicast` sans préfixe et `ip -6 route` n'en montrent qu'une des deux : cela ne suffit
  pas.
- Pour l'attribut, cherchez dans la section ce qui voyage à part pour les familles autres qu'IPv4.
""": """
**Hint 2.**

- Ask for the detail of the prefix of `eb_isp`, not of yours: for a prefix that `eb_r1`
  advertises itself, the next hop is `::`.
- The detail shows two addresses for a single path, one below the other. The first digits say which one
  is link-local: section @@ref:ipv6-routing@@.
- `show bgp ipv6 unicast` without a prefix and `ip -6 route` show only one of the two: that is not
  enough.
- For the attribute, look in the section for what travels separately for the families other than IPv4.
""",
    """
**Indice 3.** Sur `eb_r1`, dans `vtysh` :

```
show bgp ipv6 unicast {isp48}
```

Sous l'AS_PATH `{as_isp}`, l'adresse avant `from` est le prochain saut global ; l'adresse entre
parenthèses au début de la ligne suivante est le prochain saut link-local.

Dans la section @@ref:mpbgp@@ : la ligne « IPv6 unicast » du tableau donne les deux nombres, et le
deuxième point de la liste qui le suit nomme l'attribut des préfixes annoncés (pas celui de leurs
retraits).
""": """
**Hint 3.** On `eb_r1`, in `vtysh`:

```
show bgp ipv6 unicast {isp48}
```

Below the AS_PATH `{as_isp}`, the address before `from` is the global next hop; the address in
parentheses at the beginning of the next line is the link-local next hop.

In section @@ref:mpbgp@@: the line “IPv6 unicast” of the table gives the two numbers, and the second
item of the list that follows it names the attribute of the prefixes advertised (not that of their
withdrawals).
""",
    """
**Solution.** **2/1** ; **MP_REACH_NLRI** (attribut 14) ; **`{nh_global}`** et **`{nh_ll}`**.

Évaluation : `eb_q_afi_safi`, `eb_q_nh_global`, `eb_q_nh_ll` (1 chacun) ; pour l'enseignant
seulement : `eb_q_attribute` (1).
""": """
**Solution.** **2/1**; **MP_REACH_NLRI** (attribute 14); **`{nh_global}`** and **`{nh_ll}`**.

Evaluation: `eb_q_afi_safi`, `eb_q_nh_global`, `eb_q_nh_ll` (1 each); for the instructor only:
`eb_q_attribute` (1).
""",
    "router-id BGP donné": "given BGP router-id",
    "session eBGP établie en IPv6 unicast": "eBGP session established in IPv6 unicast",
    "politique en place : des préfixes reçus": "policy in place: prefixes received",
    "le /48 de l'AS annoncé au fournisseur": "the /48 of the AS advertised to the provider",
    "route BGP dans le noyau, via une link-local": "BGP route in the kernel, via a link-local address",
    "eb_h joint eb_srv": "eb_h reaches eb_srv",
    "AFI / SAFI d'IPv6 unicast": "AFI / SAFI of IPv6 unicast",
    "attribut MP_REACH_NLRI": "MP_REACH_NLRI attribute",
    "prochain saut global": "global next hop",
    "Partie 4 — iBGP entre adresses de bouclage (site ib)": "Part 4 — iBGP between loopback addresses (site ib)",
    "iBGP : maillage complet et next-hop-self": "iBGP: full mesh and next-hop-self",
    """
L'AS {as_ib} a trois routeurs en ligne : `ib_r1` (bordure, relié au fournisseur `ib_isp`, AS
{as_isp}), `ib_r2` et `ib_r3` (le réseau `ib_lan` et l'hôte `ib_h`). OSPFv3 tourne déjà entre
eux et annonce leurs adresses de bouclage (`ib_r1-lo` `{lo1}`, `ib_r2-lo` `{lo2}`, `ib_r3-lo`
`{lo3}`) ; la session eBGP d'`ib_r1` avec `ib_isp` est en place et annonce `{ib48}`. Pourtant
`ib_h` ne joint pas `ib_srv` (`{srv}`). Section @@ref:ibgp@@.

1. Regardez les tables BGP et les tables de routage des trois routeurs : lequel connaît la
   route vers `ib_srv` ?
2. Montez le **maillage complet** iBGP entre les trois routeurs, **entre leurs adresses de
   bouclage**, en IPv6 unicast seulement (router-id donnés). Regardez sur `ib_r3` la route
   reçue : son prochain saut, est-elle utilisable ?
3. Corrigez avec `next-hop-self` sur `ib_r1`, puis vérifiez `ping ib_srv` depuis `ib_h`.
""": """
AS {as_ib} has three routers in a line: `ib_r1` (border router, connected to the provider
`ib_isp`, AS {as_isp}), `ib_r2` and `ib_r3` (the network `ib_lan` and the host `ib_h`). OSPFv3
already runs between them and advertises their loopback addresses (`ib_r1-lo` `{lo1}`,
`ib_r2-lo` `{lo2}`, `ib_r3-lo` `{lo3}`); the eBGP session of `ib_r1` with `ib_isp` is in place
and advertises `{ib48}`. Yet `ib_h` does not reach `ib_srv` (`{srv}`). Section @@ref:ibgp@@.

1. Look at the BGP tables and the routing tables of the three routers: which one knows the
   route to `ib_srv`?
2. Set up the iBGP **full mesh** between the three routers, **between their loopback
   addresses**, in IPv6 unicast only (router-ids given). On `ib_r3`, look at the route received:
   what is its next hop, is the route usable?
3. Fix this with `next-hop-self` on `ib_r1`, then check `ping ib_srv` from `ib_h`.
""",
    """
**Indice 1.** Les trois règles d'iBGP (maillage, sessions entre adresses de bouclage, prochain saut)
sont dans la section @@ref:ibgp@@ ; l'activation d'un voisin en IPv6, dans la section @@ref:mpbgp@@.
`show running-config` sur `ib_r1` montre ce qui est déjà configuré : gardez-le.
""": """
**Hint 1.** The three rules of iBGP (mesh, sessions between loopback addresses, next hop) are in
section @@ref:ibgp@@; the activation of a neighbour in IPv6, in section @@ref:mpbgp@@.
`show running-config` on `ib_r1` shows what is already configured: keep it.
""",
    """
**Indice 2.**

- Avant de taper les sessions, `ip -6 route` doit montrer sur chaque routeur les deux
  autres adresses de bouclage : OSPFv3 met environ 45 s au démarrage du projet, et une session ouverte
  trop tôt échoue, puis tarde à réessayer.
- `Active` et `never` dans `show bgp ipv6 unicast summary` : `update-source lo` manque d'un côté, ou
  l'adresse du voisin n'est pas celle de sa boucle.
- `inaccessible` dans `show bgp ipv6 unicast {isp48}` : la route est reçue, mais OSPFv3 ne connaît pas
  son prochain saut.
- `next-hop-self` se met vers **chacun** des deux voisins iBGP d'`ib_r1` : oublié vers `ib_r2`, `ib_r3`
  a une bonne route et `ping` répond pourtant `Destination unreachable: No route`, envoyé par `ib_r2`.
""": """
**Hint 2.**

- Before typing the sessions, `ip -6 route` must show on each router the two other
  loopback addresses: OSPFv3 takes about 45 s when the project starts, and a session opened too early
  fails, then is slow to try again.
- `Active` and `never` in `show bgp ipv6 unicast summary`: `update-source lo` is missing on one side, or
  the address of the neighbour is not that of its loopback.
- `inaccessible` in `show bgp ipv6 unicast {isp48}`: the route is received, but OSPFv3 does not know its
  next hop.
- `next-hop-self` goes towards **each** of the two iBGP neighbours of `ib_r1`: forgotten towards
  `ib_r2`, `ib_r3` has a good route and yet `ping` answers `Destination unreachable: No route`, sent by
  `ib_r2`.
""",
    """
**Indice 3.** Quand `ip -6 route` montre sur les trois routeurs les adresses de bouclage des deux
autres, dans `vtysh`, après `configure terminal`, sur `ib_r1` :

```
router bgp {asn}
 neighbor {lo2} remote-as {asn}
 neighbor {lo2} update-source lo
 neighbor {lo3} remote-as {asn}
 neighbor {lo3} update-source lo
 address-family ipv6 unicast
  neighbor {lo2} activate
  neighbor {lo3} activate
 exit-address-family
exit
```

sur `ib_r2` :

```
router bgp {asn}
 bgp router-id {rid2}
 no bgp default ipv4-unicast
 neighbor {lo1} remote-as {asn}
 neighbor {lo1} update-source lo
 neighbor {lo3} remote-as {asn}
 neighbor {lo3} update-source lo
 address-family ipv6 unicast
  neighbor {lo1} activate
  neighbor {lo3} activate
 exit-address-family
exit
```

et sur `ib_r3` :

```
router bgp {asn}
 bgp router-id {rid3}
 no bgp default ipv4-unicast
 neighbor {lo1} remote-as {asn}
 neighbor {lo1} update-source lo
 neighbor {lo2} remote-as {asn}
 neighbor {lo2} update-source lo
 address-family ipv6 unicast
  neighbor {lo1} activate
  neighbor {lo2} activate
 exit-address-family
exit
```

puis `end` et `write` sur chacun. Regardez la route reçue sur `ib_r3` (et son prochain saut, demandé à
la question suivante), puis, de la même façon, sur `ib_r1` :

```
router bgp {asn}
 address-family ipv6 unicast
  neighbor {lo2} next-hop-self
  neighbor {lo3} next-hop-self
 exit-address-family
exit
```
""": """
**Hint 3.** When `ip -6 route` shows on the three routers the loopback addresses of the two others,
in `vtysh`, after `configure terminal`, on `ib_r1`:

```
router bgp {asn}
 neighbor {lo2} remote-as {asn}
 neighbor {lo2} update-source lo
 neighbor {lo3} remote-as {asn}
 neighbor {lo3} update-source lo
 address-family ipv6 unicast
  neighbor {lo2} activate
  neighbor {lo3} activate
 exit-address-family
exit
```

on `ib_r2`:

```
router bgp {asn}
 bgp router-id {rid2}
 no bgp default ipv4-unicast
 neighbor {lo1} remote-as {asn}
 neighbor {lo1} update-source lo
 neighbor {lo3} remote-as {asn}
 neighbor {lo3} update-source lo
 address-family ipv6 unicast
  neighbor {lo1} activate
  neighbor {lo3} activate
 exit-address-family
exit
```

and on `ib_r3`:

```
router bgp {asn}
 bgp router-id {rid3}
 no bgp default ipv4-unicast
 neighbor {lo1} remote-as {asn}
 neighbor {lo1} update-source lo
 neighbor {lo2} remote-as {asn}
 neighbor {lo2} update-source lo
 address-family ipv6 unicast
  neighbor {lo1} activate
  neighbor {lo2} activate
 exit-address-family
exit
```

then `end` and `write` on each of them. Look at the route received on `ib_r3` (and at its next hop,
asked in the next question), then, in the same way, on `ib_r1`:

```
router bgp {asn}
 address-family ipv6 unicast
  neighbor {lo2} next-hop-self
  neighbor {lo3} next-hop-self
 exit-address-family
exit
```
""",
    """
**Solution.**

{solution}

Sans `next-hop-self`, `ib_r3` reçoit la route de `{isp48}` avec le prochain saut `{nh_before}`
(l'adresse d'`ib_isp` sur `ib_link`, lien qu'OSPFv3 ne connaît pas) : la route est
`inaccessible`. Avec, le prochain saut est la boucle d'`ib_r1` (`{lo1}`), jointe par OSPFv3.
`ib_r2` doit avoir la route aussi : c'est lui qui relaie les paquets d'`ib_r3` vers `ib_r1`.

Évaluation : `ib_session_ib_r1_ib_r2`, `ib_session_ib_r1_ib_r3`, `ib_session_ib_r2_ib_r3`
(1 chacune : session iBGP établie entre les adresses de bouclage, active en IPv6),
`ib_next_hop_self` (3 : sur `ib_r3`, le prochain saut est la boucle d'`ib_r1`), `ib_r2_route`
(2 : route BGP dans le noyau d'`ib_r2`), `ib_ping` (3).
""": """
**Solution.**

{solution}

Without `next-hop-self`, `ib_r3` receives the route of `{isp48}` with the next hop `{nh_before}`
(the address of `ib_isp` on `ib_link`, a link OSPFv3 does not know): the route is
`inaccessible`. With it, the next hop is the loopback of `ib_r1` (`{lo1}`), reached through
OSPFv3. `ib_r2` must have the route too: it is the router that relays the packets of `ib_r3` to
`ib_r1`.

Evaluation: `ib_session_ib_r1_ib_r2`, `ib_session_ib_r1_ib_r3`, `ib_session_ib_r2_ib_r3`
(1 each: iBGP session established between the loopback addresses, active in IPv6),
`ib_next_hop_self` (3: on `ib_r3`, the next hop is the loopback of `ib_r1`), `ib_r2_route`
(2: BGP route in the kernel of `ib_r2`), `ib_ping` (3).
""",
    "Questions sur le site ib": "Questions on site ib",
    """
- on monte les sessions iBGP entre adresses de bouclage parce qu'une telle adresse :
  @@{why_loopback:>ne tombe avec aucune interface : la session survit à la panne d'un lien>>>survives_link_failure|accélère l'établissement de la session>>>faster|dispense de la politique de la RFC 8212>>>rfc8212|est imposée par le protocole en iBGP>>>mandatory}@@
- prochain saut de la route d'`ib_isp` vue par `ib_r3` **sans** `next-hop-self` :
  @@{nh_before:[0-9a-zA-Z:%./]+}@@
- `ib_r2`, qui n'a aucun voisin externe, doit parler BGP parce que :
  @@{why_r2:>il est traversé par le trafic vers l'extérieur et OSPFv3 ne transporte pas les routes externes>>>transit_router|il doit annoncer le /48 de l'AS>>>announce|il est le réflecteur de routes de l'AS>>>reflector|la session entre ib_r1 et ib_r3 passe par lui>>>session_path}@@
- nombre de sessions iBGP d'un maillage complet de 10 routeurs : @@{mesh10:[0-9]+}@@
""": """
- iBGP sessions are set up between loopback addresses because such an address:
  @@{why_loopback:>does not go down with any interface: the session survives a link failure>>>survives_link_failure|speeds up the establishment of the session>>>faster|exempts the session from the policy of RFC 8212>>>rfc8212|is required by the protocol in iBGP>>>mandatory}@@
- next hop of the route of `ib_isp` seen by `ib_r3` **without** `next-hop-self`:
  @@{nh_before:[0-9a-zA-Z:%./]+}@@
- `ib_r2`, which has no external neighbour, must speak BGP because:
  @@{why_r2:>it is crossed by the traffic to the outside and OSPFv3 does not carry the external routes>>>transit_router|it must advertise the /48 of the AS>>>announce|it is the route reflector of the AS>>>reflector|the session between ib_r1 and ib_r3 goes through it>>>session_path}@@
- number of iBGP sessions in a full mesh of 10 routers: @@{mesh10:[0-9]+}@@
""",
    """
**Indice 1.**

- les deux listes et le nombre de sessions : la section @@ref:ibgp@@ ;
- le prochain saut sans `next-hop-self` : le détail de la route (`show bgp ipv6 unicast` suivi du
  préfixe d'`ib_isp`) sur `ib_r3`, avant l'étape 3.
""": """
**Hint 1.**

- the two lists and the number of sessions: section @@ref:ibgp@@;
- the next hop without `next-hop-self`: the detail of the route (`show bgp ipv6 unicast` followed by the
  prefix of `ib_isp`) on `ib_r3`, before step 3.
""",
    """
**Indice 2.**

- `next-hop-self` est déjà en place ? Pas besoin de le retirer : en iBGP, le prochain
  saut est transmis tel quel, et celui qu'aurait `ib_r3` se lit donc sur `ib_r1`, dans le détail de la
  même route. C'est l'adresse globale qui est demandée.
- Pour les deux listes, cherchez dans la section la règle qui parle des adresses de bouclage, puis la
  phrase sur ce que l'IGP transporte : un seul des choix dit la même chose.
- Pour le maillage, une session relie deux routeurs : comptez les paires, chacune une seule fois.
""": """
**Hint 2.**

- Is `next-hop-self` already in place? No need to remove it: in iBGP, the next hop is
  passed on as it is, so the one `ib_r3` would have can be read on `ib_r1`, in the detail of the same
  route. The global address is asked for.
- For the two lists, look in the section for the rule about the loopback addresses, then for the
  sentence on what the IGP carries: only one of the choices says the same thing.
- For the mesh, a session connects two routers: count the pairs, each only once.
""",
    """
**Indice 3.** Sur `ib_r1`, dans `vtysh` (ou sur `ib_r3`, avant `next-hop-self`) :

```
show bgp ipv6 unicast {isp48}
```

L'adresse à recopier est la première de la ligne qui contient `from`.

Dans la section @@ref:ibgp@@ : la formule du maillage complet est dans la première règle, à calculer
pour n = 10 ; la raison des adresses de bouclage est la première phrase de la deuxième règle ; celle
d'`ib_r2` est la phrase en gras à la fin de la section.
""": """
**Hint 3.** On `ib_r1`, in `vtysh` (or on `ib_r3`, before `next-hop-self`):

```
show bgp ipv6 unicast {isp48}
```

The address to copy is the first one of the line that contains `from`.

In section @@ref:ibgp@@: the formula of the full mesh is in the first rule, to be computed for n = 10;
the reason for the loopback addresses is the first sentence of the second rule; that for `ib_r2` is the
sentence in bold at the end of the section.
""",
    """
**Solution.** Une adresse de bouclage **ne tombe avec aucune interface** ; **`{nh_before}`** ;
**`ib_r2` est traversé** par le trafic et OSPFv3 ne connaît pas les routes externes ;
10 × 9 / 2 = **45** sessions.

Évaluation : `ib_q_nh_before`, `ib_q_mesh` (1 chacun) ; pour l'enseignant seulement :
`ib_q_why_loopback`, `ib_q_why_r2` (1 chacun).
""": """
**Solution.** A loopback address **does not go down with any interface**; **`{nh_before}`**;
**`ib_r2` is crossed** by the traffic and OSPFv3 does not know the external routes;
10 × 9 / 2 = **45** sessions.

Evaluation: `ib_q_nh_before`, `ib_q_mesh` (1 each); for the instructor only:
`ib_q_why_loopback`, `ib_q_why_r2` (1 each).
""",
    "session iBGP entre adresses de bouclage": "iBGP session between loopback addresses",
    "next-hop-self : prochain saut = boucle d'ib_r1": "next-hop-self: next hop = loopback of ib_r1",
    "ib_r2 a la route externe": "ib_r2 has the external route",
    "ib_h joint ib_srv": "ib_h reaches ib_srv",
    "prochain saut sans next-hop-self": "next hop without next-hop-self",
    "taille d'un maillage complet": "size of a full mesh",
    "question de cours sur iBGP": "course question on iBGP",
    "Partie 5 — Politiques BGP (site po)": "Part 5 — BGP policies (site po)",
    "Deux fournisseurs : préférences, prepend, transit, bogons": "Two providers: preferences, prepend, transit, bogons",
    """
L'AS {as_po} (`po_r1`, le réseau `po_lan` et l'hôte `po_h`, le préfixe `{po48}`) a deux
fournisseurs : `po_ispa` (ISP A, AS {as_a}) et `po_ispb` (ISP B, AS {as_b}), reliés tous deux à
« l'Internet » `po_inet` (AS {as_inet}, le serveur `po_srv`, le préfixe `{inet48}`). Les sessions
de `po_r1` sont en place, avec quatre route-maps vides qui acceptent tout : `ISPA-IN`,
`ISPA-OUT`, `ISPB-IN` et `ISPB-OUT`. Section @@ref:policies@@.

Objectifs, à atteindre en complétant ces route-maps (et des listes de préfixes) :

1. **Trafic sortant par ISP A** : `po_r1` doit préférer les routes d'ISP A, avec une
   local-preference de {lp}. Aujourd'hui il préfère ISP B pour joindre `{inet48}` : pourquoi ?
2. **Trafic entrant par ISP A** : l'Internet doit joindre `{po48}` par ISP A. Annoncez votre
   préfixe à ISP B avec votre numéro d'AS ajouté **deux fois** de plus (prepend).
3. **Pas de transit** : n'annoncez à chaque fournisseur que `{po48}`. Que fait `po_r1`
   aujourd'hui des routes apprises d'ISP A ?
4. **Bogons** : n'acceptez des fournisseurs que des préfixes de `2000::/3` de longueur au plus
   /48, à l'exception de ceux de `2001:db8::/32`. ISP B vous envoie en ce moment des préfixes qui
   ne passent pas ce filtre : lesquels ?

Après chaque modification : `clear bgp ipv6 unicast * soft`, puis `show bgp ipv6 unicast` et
`show bgp ipv6 unicast neighbors <adresse d'un ISP> advertised-routes`.
""": """
AS {as_po} (`po_r1`, the network `po_lan` and the host `po_h`, the prefix `{po48}`) has two
providers: `po_ispa` (ISP A, AS {as_a}) and `po_ispb` (ISP B, AS {as_b}), both connected to
"the Internet" `po_inet` (AS {as_inet}, the server `po_srv`, the prefix `{inet48}`). The sessions
of `po_r1` are in place, with four empty route-maps that accept everything: `ISPA-IN`,
`ISPA-OUT`, `ISPB-IN` and `ISPB-OUT`. Section @@ref:policies@@.

Goals, to be reached by completing these route-maps (and with prefix lists):

1. **Outbound traffic through ISP A**: `po_r1` must prefer the routes of ISP A, with a
   local-preference of {lp}. Today it prefers ISP B to reach `{inet48}`: why?
2. **Inbound traffic through ISP A**: the Internet must reach `{po48}` through ISP A. Announce
   your prefix to ISP B with your AS number added **twice** more (prepend).
3. **No transit**: announce only `{po48}` to each provider. What does `po_r1` do today with the
   routes learnt from ISP A?
4. **Bogons**: only accept from the providers prefixes of `2000::/3` with a length of at most
   /48, except those of `2001:db8::/32`. ISP B is currently sending you prefixes that do not
   pass this filter: which ones?

After each change: `clear bgp ipv6 unicast * soft`, then `show bgp ipv6 unicast` and
`show bgp ipv6 unicast neighbors <address of an ISP> advertised-routes`.
""",
    """
**Indice 1.** Le choix du meilleur chemin, les leviers dans chaque sens, la syntaxe des listes de
préfixes et celle des route-maps sont dans la section @@ref:policies@@. `show running-config` sur
`po_r1` montre les quatre route-maps, déjà attachées aux voisins : il n'y a rien à changer dans
`router bgp`.
""": """
**Hint 1.** The choice of the best path, the levers in each direction, the syntax of the prefix lists
and that of the route-maps are in section @@ref:policies@@. `show running-config` on `po_r1` shows the
four route-maps, already attached to the neighbours: there is nothing to change in `router bgp`.
""",
    """
**Indice 2.**

- `match ipv6 address MINE`, sans le mot `prefix-list`, est accepté sans message, mais
  plus aucune route ne correspond : `advertised-routes` devient vide.
- Une ligne `permit 2000::/3` sans `le` n'accepte que ce préfixe exact : le fournisseur passe à 0
  préfixe reçu dans `show bgp ipv6 unicast summary`.
- `2001:db8::/32` est **dans** `2000::/3` : la ligne qui le refuse doit avoir un numéro plus petit, et
  un `le` qui couvre les préfixes plus longs.
- Filtrez **les deux** entrées : ISP A vous transmet aussi des préfixes venus d'ISP B, par l'Internet.
- À la fin, `advertised-routes` vers chaque fournisseur ne montre plus qu'une ligne, et
  `show bgp ipv6 unicast` garde les deux chemins vers le préfixe de l'Internet.
""": """
**Hint 2.**

- `match ipv6 address MINE`, without the word `prefix-list`, is accepted without a
  message, but no route matches any more: `advertised-routes` becomes empty.
- A line `permit 2000::/3` without `le` accepts only this exact prefix: the provider drops to 0 prefixes
  received in `show bgp ipv6 unicast summary`.
- `2001:db8::/32` is **inside** `2000::/3`: the line that refuses it must have a smaller number, and an
  `le` that covers the longer prefixes.
- Filter **both** inputs: ISP A also passes on to you prefixes that come from ISP B, through the
  Internet.
- At the end, `advertised-routes` towards each provider shows only one line, and `show bgp ipv6 unicast`
  keeps the two paths to the prefix of the Internet.
""",
    """
**Indice 3.** Sur `po_r1`, dans `vtysh`, après `configure terminal` :

```
ipv6 prefix-list BOGONS seq 5 deny {doc} le 128
ipv6 prefix-list BOGONS seq 10 permit {gua} le {maxlen}
ipv6 prefix-list MINE seq 5 permit {mine}
route-map ISPA-IN permit 10
 match ipv6 address prefix-list BOGONS
 set local-preference {lp}
exit
route-map ISPB-IN permit 10
 match ipv6 address prefix-list BOGONS
exit
route-map ISPA-OUT permit 10
 match ipv6 address prefix-list MINE
exit
route-map ISPB-OUT permit 10
 match ipv6 address prefix-list MINE
 set as-path prepend {asn} {asn}
exit
```

puis `end`, `write`, et toujours dans `vtysh` :

```
clear bgp ipv6 unicast * soft
show bgp ipv6 unicast
show bgp ipv6 unicast neighbors {ispa} advertised-routes
show bgp ipv6 unicast neighbors {ispb} advertised-routes
```
""": """
**Hint 3.** On `po_r1`, in `vtysh`, after `configure terminal`:

```
ipv6 prefix-list BOGONS seq 5 deny {doc} le 128
ipv6 prefix-list BOGONS seq 10 permit {gua} le {maxlen}
ipv6 prefix-list MINE seq 5 permit {mine}
route-map ISPA-IN permit 10
 match ipv6 address prefix-list BOGONS
 set local-preference {lp}
exit
route-map ISPB-IN permit 10
 match ipv6 address prefix-list BOGONS
exit
route-map ISPA-OUT permit 10
 match ipv6 address prefix-list MINE
exit
route-map ISPB-OUT permit 10
 match ipv6 address prefix-list MINE
 set as-path prepend {asn} {asn}
exit
```

then `end`, `write`, and still in `vtysh`:

```
clear bgp ipv6 unicast * soft
show bgp ipv6 unicast
show bgp ipv6 unicast neighbors {ispa} advertised-routes
show bgp ipv6 unicast neighbors {ispb} advertised-routes
```
""",
    """
**Solution.**

{solution}

ISP A ajoute son AS une fois à toutes ses annonces : sans local-preference, le chemin par ISP B
est plus court. Sans filtre de sortie, `po_r1` réannonce à chaque fournisseur les routes de
l'autre (transit). ISP B envoie `{ula}` (adresses uniques locales), `{doc}` (documentation) et
`{long}` (plus long qu'un /48).

Évaluation : `po_local_pref` (3 : meilleur chemin vers `{inet48}` par ISP A, local-preference
au-dessus de 100), `po_prepend` (3 : `po_inet` passe par ISP A, le chemin par ISP B a l'AS
{as_po} trois fois), `po_no_transit_a`, `po_no_transit_b` (2 chacun : seul `{po48}` est
annoncé), `po_bogons` (3 : aucun des trois préfixes dans la table, `{inet48}` toujours reçu des
deux fournisseurs).
""": """
**Solution.**

{solution}

ISP A adds its AS once to all its announcements: without local-preference, the path through
ISP B is shorter. Without an outbound filter, `po_r1` announces to each provider the routes of
the other one (transit). ISP B sends `{ula}` (unique local addresses), `{doc}` (documentation)
and `{long}` (longer than a /48).

Evaluation: `po_local_pref` (3: best path to `{inet48}` through ISP A, local-preference above
100), `po_prepend` (3: `po_inet` goes through ISP A, the path through ISP B has AS {as_po} three
times), `po_no_transit_a`, `po_no_transit_b` (2 each: only `{po48}` is advertised), `po_bogons`
(3: none of the three prefixes in the table, `{inet48}` still received from both providers).
""",
    "Questions sur le site po": "Questions on site po",
    """
- critère examiné **en premier** pour départager deux chemins :
  @@{{decision:>la local-preference>>>local_pref|la longueur de l'AS_PATH>>>as_path|le MED>>>med|le router-id>>>router_id}}@@
- AS_PATH de `{po48}` reçu par `po_inet` **par ISP B**, une fois le prepend en place (numéros
  séparés par des espaces) : @@{{path_b:[0-9 ]+}}@@
- on refuse les préfixes plus longs qu'un /48 :
  @@{{why_long:>pour limiter la taille de la table et les détournements par préfixe plus spécifique>>>table_hijack|parce qu'un /64 n'est pas routable>>>not_routable|parce que BGP ne peut pas transporter un /64>>>bgp_limit|pour économiser la bande passante des sessions>>>bandwidth}}@@
- le MED aurait-il pu remplacer le prepend pour attirer le trafic de l'Internet par ISP A ?
  @@{{med:>non : le MED n'est comparé qu'entre chemins venant d'un même AS voisin>>>neighbor_as|oui, il a le même effet>>>same|oui, mais seulement en iBGP>>>ibgp}}@@
""": """
- criterion examined **first** to decide between two paths:
  @@{{decision:>the local-preference>>>local_pref|the length of the AS_PATH>>>as_path|the MED>>>med|the router-id>>>router_id}}@@
- AS_PATH of `{po48}` received by `po_inet` **through ISP B**, once the prepend is in place
  (numbers separated by spaces): @@{{path_b:[0-9 ]+}}@@
- prefixes longer than a /48 are refused:
  @@{{why_long:>to limit the size of the table and hijacks through more specific prefixes>>>table_hijack|because a /64 is not routable>>>not_routable|because BGP cannot carry a /64>>>bgp_limit|to save the bandwidth of the sessions>>>bandwidth}}@@
- could the MED have replaced the prepend to attract the traffic from the Internet through ISP A?
  @@{{med:>no: the MED is only compared between paths coming from the same neighbouring AS>>>neighbor_as|yes, it has the same effect>>>same|yes, but only in iBGP>>>ibgp}}@@
""",
    """
**Indice 1.** Tout est dans la section @@ref:policies@@ : le premier critère et le MED, dans la liste
numérotée ; le prepend, dans le paragraphe des leviers ; la longueur des préfixes, dans celui sur ce
qu'on reçoit. `po_inet` n'a pas de terminal : son AS_PATH se construit à la main, avec les numéros d'AS
de la question précédente.
""": """
**Hint 1.** Everything is in section @@ref:policies@@: the first criterion and the MED, in the
numbered list; the prepend, in the paragraph on the levers; the length of the prefixes, in the one on
what you receive. `po_inet` has no terminal: its AS_PATH is built by hand, with the AS numbers of the
previous question.
""",
    """
**Indice 2.**

- Regardez les AS_PATH de `show bgp ipv6 unicast` sur `po_r1` : le voisin qui vient
  d'annoncer la route est à gauche, l'AS d'origine à droite, et les chemins par ISP A montrent à quoi
  ressemble un AS qui s'ajoute plusieurs fois.
- Le premier critère de la liste numérotée ne figure pas toujours parmi les choix : prenez alors le
  premier qui y figure.
- Pour le MED, lisez la condition entre parenthèses dans la liste, et comparez-la aux deux AS par
  lesquels l'Internet reçoit votre préfixe.
""": """
**Hint 2.**

- Look at the AS_PATHs of `show bgp ipv6 unicast` on `po_r1`: the neighbour that has just
  advertised the route is on the left, the AS of origin on the right, and the paths through ISP A show
  what an AS that adds itself several times looks like.
- The first criterion of the numbered list is not always among the choices: then take the first one that
  is.
- For the MED, read the condition in parentheses in the list, and compare it with the two ASes through
  which the Internet receives your prefix.
""",
    """
**Indice 3.** L'AS_PATH reçu par `po_inet` s'écrit de gauche à droite : d'abord le numéro d'AS d'ISP B,
qui le lui annonce ; puis le vôtre, autant de fois que `po_r1` l'a mis, c'est-à-dire une fois comme dans
toute annonce eBGP, plus une fois par numéro de la ligne `set as-path prepend`. Pour voir les autres
AS_PATH, sur `po_r1`, dans `vtysh` :

```
show bgp ipv6 unicast
```

Dans la section @@ref:policies@@ : parcourez la liste numérotée depuis le haut et arrêtez-vous au
premier critère proposé ; lisez la parenthèse du critère MED ; la raison de la limite à /48 est la fin
du paragraphe qui commence par « Filtrer ce qu'on reçoit ».
""": """
**Hint 3.** The AS_PATH received by `po_inet` is written from left to right: first the AS number of
ISP B, which advertises it to it; then yours, as many times as `po_r1` has put it, that is once as in
any eBGP announcement, plus once per number of the line `set as-path prepend`. To see the other
AS_PATHs, on `po_r1`, in `vtysh`:

```
show bgp ipv6 unicast
```

In section @@ref:policies@@: go through the numbered list from the top and stop at the first criterion
that is offered; read the parentheses of the MED criterion; the reason for the limit at /48 is the end
of the paragraph that begins with “Filtering what you receive”.
""",
    """
**Solution.** La **local-preference** (avant la longueur de l'AS_PATH) ; **`{path_b}`** ; pour
**limiter la table et les détournements** ; **non**, le MED ne départage que des chemins venant
d'un même AS voisin.

Évaluation : `po_q_path_b` (2) ; pour l'enseignant seulement : `po_q_decision`, `po_q_why_long`,
`po_q_med` (1 chacun).
""": """
**Solution.** The **local-preference** (before the length of the AS_PATH); **`{path_b}`**; to
**limit the table and the hijacks**; **no**, the MED only decides between paths coming from the
same neighbouring AS.

Evaluation: `po_q_path_b` (2); for the instructor only: `po_q_decision`, `po_q_why_long`,
`po_q_med` (1 each).
""",
    "trafic sortant par ISP A (local-preference)": "outbound traffic through ISP A (local-preference)",
    "trafic entrant par ISP A (prepend vers ISP B)": "inbound traffic through ISP A (prepend towards ISP B)",
    "seul le préfixe de l'AS est annoncé au fournisseur": "only the prefix of the AS is advertised to the provider",
    "bogons et préfixes trop longs refusés": "bogons and prefixes that are too long refused",
    "AS_PATH après le prepend": "AS_PATH after the prepend",
    "question de cours sur les politiques": "course question on policies",
    "Partie 6 — Dépannage (site fix)": "Part 6 — Troubleshooting (site fix)",
    "Quatre pannes": "Four faults",
    """
L'AS {as_fix} a deux routeurs reliés par `fix_l12`, avec OSPFv3 entre eux : `fix_r1` (bordure,
relié au fournisseur `fix_isp`, AS {as_isp}) et `fix_r2` (le réseau `fix_lan` et l'hôte `fix_h`).
`fix_r1` annonce une route par défaut dans OSPFv3 et doit annoncer `{fix48}` à `fix_isp`. Tout
est configuré... mais `fix_h` ne joint pas `fix_srv` (`{srv}`).

**Quatre pannes** se cachent sur `fix_r1` et `fix_r2` (rien n'est à corriger sur `fix_isp`).
Trouvez-les et corrigez-les, en gardant les router-id donnés (`fix_r1` : `{rid1}`, `fix_r2` :
`{rid2}`). Les journaux de FRR (`/var/log/frr/frr.log`) et la section @@ref:diagnostic@@
aident ; une panne peut en cacher une autre.
""": """
AS {as_fix} has two routers connected by `fix_l12`, with OSPFv3 between them: `fix_r1` (border
router, connected to the provider `fix_isp`, AS {as_isp}) and `fix_r2` (the network `fix_lan` and
the host `fix_h`). `fix_r1` advertises a default route into OSPFv3 and must advertise `{fix48}`
to `fix_isp`. Everything is configured... but `fix_h` does not reach `fix_srv` (`{srv}`).

**Four faults** are hidden on `fix_r1` and `fix_r2` (nothing needs fixing on `fix_isp`). Find
them and fix them, keeping the given router-ids (`fix_r1`: `{rid1}`, `fix_r2`: `{rid2}`). The
FRR logs (`/var/log/frr/frr.log`) and the section @@ref:diagnostic@@ help; one fault may hide
another.
""",
    """
**Indice 1.** Le tableau de la section @@ref:diagnostic@@ va du symptôme aux causes. Les commandes qui
montrent un voisinage OSPFv3 sont dans la section @@ref:frr-ospf6@@, celles d'une session BGP dans la
section @@ref:frr-bgp@@, et `ip link` dans la section @@ref:tools@@.
""": """
**Hint 1.** The table of section @@ref:diagnostic@@ goes from the symptom to the causes. The commands
that show an OSPFv3 adjacency are in section @@ref:frr-ospf6@@, those of a BGP session in section
@@ref:frr-bgp@@, and `ip link` in section @@ref:tools@@.
""",
    """
**Indice 2.**

- Séparez les deux protocoles : OSPFv3 entre `fix_r1` et `fix_r2`, BGP entre `fix_r1` et
  `fix_isp`. Ils se dépannent l'un sans l'autre.
- OSPFv3 : `show ipv6 ospf6 neighbor` est vide et la fin de `/var/log/frr/frr.log` dit pourquoi
  (`Duplicate Router-ID`). Une fois cette panne réparée, le voisin apparaît mais n'arrive pas à `Full` :
  le journal nomme alors la suivante (`MTU mismatch`).
- Un router-id changé attend `clear ipv6 ospf6 process` : FRR le rappelle quand vous le tapez.
- BGP : `show bgp ipv6 unicast summary` ne trouve aucun voisin alors que `show running-config` en a un ;
  `show bgp neighbors` donne la raison à la fin (`No AFI/SAFI activated for peer`).
- Une session établie ne suffit pas : dans `show bgp ipv6 unicast`, votre préfixe doit avoir `*>` devant
  lui.
""": """
**Hint 2.**

- Separate the two protocols: OSPFv3 between `fix_r1` and `fix_r2`, BGP between `fix_r1`
  and `fix_isp`. Each can be repaired without the other.
- OSPFv3: `show ipv6 ospf6 neighbor` is empty and the end of `/var/log/frr/frr.log` says why
  (`Duplicate Router-ID`). Once this fault is repaired, the neighbour appears but does not get to
  `Full`: the log then names the next one (`MTU mismatch`).
- A changed router-id waits for `clear ipv6 ospf6 process`: FRR reminds you of it when you type it.
- BGP: `show bgp ipv6 unicast summary` finds no neighbour although `show running-config` has one;
  `show bgp neighbors` gives the reason at the end (`No AFI/SAFI activated for peer`).
- An established session is not enough: in `show bgp ipv6 unicast`, your prefix must have `*>` in front
  of it.
""",
    """
**Indice 3.** Le MTU de `fix_l12`, dans le shell de `fix_r2` :

```
ip link set dev eth0 mtu 1500
```

Le router-id, toujours sur `fix_r2`, dans `vtysh`, après `configure terminal` :

```
router ospf6
 ospf6 router-id {rid2}
exit
```

puis `end`, `write`, et :

```
clear ipv6 ospf6 process
```

La route du préfixe et l'activation du voisin, sur `fix_r1`, dans `vtysh`, après `configure terminal` :

```
ipv6 route {fix48} blackhole
router bgp {asn}
 address-family ipv6 unicast
  neighbor {isp} activate
 exit-address-family
exit
```

puis `end` et `write`. Une minute après, le voisinage est `Full` et `ping fix_srv` répond sur `fix_h`.
""": """
**Hint 3.** The MTU of `fix_l12`, in the shell of `fix_r2`:

```
ip link set dev eth0 mtu 1500
```

The router-id, still on `fix_r2`, in `vtysh`, after `configure terminal`:

```
router ospf6
 ospf6 router-id {rid2}
exit
```

then `end`, `write`, and:

```
clear ipv6 ospf6 process
```

The route of the prefix and the activation of the neighbour, on `fix_r1`, in `vtysh`, after
`configure terminal`:

```
ipv6 route {fix48} blackhole
router bgp {asn}
 address-family ipv6 unicast
  neighbor {isp} activate
 exit-address-family
exit
```

then `end` and `write`. One minute later, the adjacency is `Full` and `ping fix_srv` answers on `fix_h`.
""",
    """
**Solution.** Sur `fix_r2` : `ip link set dev eth0 mtu 1500` (le MTU était {mtu} : voisinage
bloqué en `ExStart`, `MTU mismatch` dans le journal ; `ipv6 ospf6 mtu-ignore` des deux côtés
marche aussi), puis :

{solution}

et `clear ipv6 ospf6 process` sur `fix_r2` (son router-id était celui d'`fix_r1` : aucun voisin,
`Duplicate Router-ID` dans le journal). Sur `fix_r1`, le voisin n'était activé dans aucune
famille (session `Idle`) et `{fix48}` n'avait pas de route dans la RIB (*import-check*).

Évaluation : `fix_mtu` (2 : MTU égaux, ou `mtu-ignore` des deux côtés), `fix_router_id` (2 :
router-id distincts), `fix_adjacency` (2 : voisinage `Full`), `fix_activate` (3 : `fix_r1` reçoit
les routes de `fix_isp`), `fix_network` (2 : `fix_isp` reçoit `{fix48}`), `fix_ping` (3).
""": """
**Solution.** On `fix_r2`: `ip link set dev eth0 mtu 1500` (the MTU was {mtu}: adjacency stuck in
`ExStart`, `MTU mismatch` in the log; `ipv6 ospf6 mtu-ignore` on both sides works too), then:

{solution}

and `clear ipv6 ospf6 process` on `fix_r2` (its router-id was that of `fix_r1`: no neighbour,
`Duplicate Router-ID` in the log). On `fix_r1`, the neighbour was activated in no family
(session `Idle`) and `{fix48}` had no route in the RIB (*import-check*).

Evaluation: `fix_mtu` (2: equal MTUs, or `mtu-ignore` on both sides), `fix_router_id` (2:
distinct router-ids), `fix_adjacency` (2: `Full` adjacency), `fix_activate` (3: `fix_r1` receives
the routes of `fix_isp`), `fix_network` (2: `fix_isp` receives `{fix48}`), `fix_ping` (3).
""",
    "Symptômes": "Symptoms",
    """
- état d'un voisinage OSPFv3 entre deux interfaces de MTU différents :
  @@{mtu_state:>Init>>>init|2-Way>>>twoway|ExStart / Exchange>>>exstart|Loading>>>loading|Full>>>full}@@
- état d'une session BGP dont le voisin n'est activé dans aucune famille :
  @@{not_activated:>Idle>>>idle|Active>>>active|Established, sans préfixe échangé>>>established|OpenConfirm>>>openconfirm}@@
""": """
- state of an OSPFv3 adjacency between two interfaces with different MTUs:
  @@{mtu_state:>Init>>>init|2-Way>>>twoway|ExStart / Exchange>>>exstart|Loading>>>loading|Full>>>full}@@
- state of a BGP session whose neighbour is activated in no family:
  @@{not_activated:>Idle>>>idle|Active>>>active|Established, no prefix exchanged>>>established|OpenConfirm>>>openconfirm}@@
""",
    """
**Indice 1.**

- le voisinage : la colonne `State` de `show ipv6 ospf6 neighbor` sur `fix_r1`, tant que
  les MTU diffèrent ;
- la session : la ligne `BGP state` de `show bgp neighbors` sur `fix_r1`, tant que le voisin n'est pas
  activé ;
- déjà réparé ? Les deux symptômes sont dans le tableau de la section @@ref:diagnostic@@.
""": """
**Hint 1.**

- the adjacency: the column `State` of `show ipv6 ospf6 neighbor` on `fix_r1`, as long as
  the MTUs differ;
- the session: the line `BGP state` of `show bgp neighbors` on `fix_r1`, as long as the neighbour is not
  activated;
- already repaired? Both symptoms are in the table of section @@ref:diagnostic@@.
""",
    """
**Indice 2.**

- Le voisin n'est dans la liste qu'une fois les deux router-id différents : réparez cette
  panne d'abord, et lisez l'état avant de toucher au MTU.
- L'état à lire est celui où le voisinage **reste** : `Twoway` ne dure qu'une quarantaine de secondes,
  le temps de l'élection du DR.
- `show bgp ipv6 unicast summary` ne montre pas un voisin qui n'est activé dans aucune famille : il faut
  `show bgp neighbors`.
""": """
**Hint 2.**

- The neighbour is in the list only once the two router-ids differ: repair this fault
  first, and read the state before you touch the MTU.
- The state to read is the one in which the adjacency **stays**: `Twoway` lasts only about forty
  seconds, the time of the DR election.
- `show bgp ipv6 unicast summary` does not show a neighbour that is activated in no family: you need
  `show bgp neighbors`.
""",
    """
**Indice 3.** Si tout est réparé, remettez une panne à la fois. Le MTU, dans le shell de `fix_r2` :

```
ip link set dev eth0 mtu 1300
vtysh -c "clear ipv6 ospf6 process"
```

Une minute après, lisez la colonne `State` sur `fix_r1` avec `show ipv6 ospf6 neighbor` (le mot avant
`/`), puis réparez sur `fix_r2` :

```
ip link set dev eth0 mtu 1500
```

Le voisin BGP, sur `fix_r1`, dans `vtysh`, après `configure terminal` :

```
router bgp {asn}
 address-family ipv6 unicast
  no neighbor {isp} activate
 exit-address-family
exit
```

puis `end`, et lisez la ligne `BGP state` de :

```
show bgp neighbors {isp}
```

Retapez ensuite le même bloc avec `neighbor {isp} activate`, sans `no`.
""": """
**Hint 3.** If everything is repaired, put back one fault at a time. The MTU, in the shell of
`fix_r2`:

```
ip link set dev eth0 mtu 1300
vtysh -c "clear ipv6 ospf6 process"
```

One minute later, read the column `State` on `fix_r1` with `show ipv6 ospf6 neighbor` (the word before
`/`), then repair on `fix_r2`:

```
ip link set dev eth0 mtu 1500
```

The BGP neighbour, on `fix_r1`, in `vtysh`, after `configure terminal`:

```
router bgp {asn}
 address-family ipv6 unicast
  no neighbor {isp} activate
 exit-address-family
exit
```

then `end`, and read the line `BGP state` of:

```
show bgp neighbors {isp}
```

Then type the same block again with `neighbor {isp} activate`, without `no`.
""",
    """
**Solution.** **ExStart / Exchange** ; **Idle**.

Évaluation, pour l'enseignant seulement : `fix_q_mtu_state`, `fix_q_not_activated` (1 chacun).
""": """
**Solution.** **ExStart / Exchange**; **Idle**.

Evaluation, for the instructor only: `fix_q_mtu_state`, `fix_q_not_activated` (1 each).
""",
    "MTU cohérents sur fix_l12": "consistent MTUs on fix_l12",
    "router-id distincts": "distinct router-ids",
    "voisinage OSPFv3 Full": "OSPFv3 adjacency Full",
    "fix_r1 reçoit les routes du fournisseur": "fix_r1 receives the routes of the provider",
    "le /48 de l'AS est annoncé": "the /48 of the AS is advertised",
    "fix_h joint fix_srv": "fix_h reaches fix_srv",
    "symptôme d'une panne": "symptom of a fault",
    "Partie 7 — BGP unnumbered (site un, bonus)": "Part 7 — BGP unnumbered (site un, bonus)",
    "BGP sans adresse globale (bonus)": "BGP without a global address (bonus)",
    """
`un_r1` (AS {as1}) et `un_r2` (AS {as2}, déjà configuré) sont reliés par `un_link`, un lien
**sans adresse globale** : leurs interfaces n'ont que leur link-local. Chacun a une adresse de
bouclage : `un_r1` `{lo1}`, `un_r2` `{lo2}`. Section @@ref:unnumbered@@.

Configurez sur `un_r1` une session BGP *unnumbered* avec `un_r2` (router-id `{rid}`), en IPv6
unicast, et annoncez l'adresse de bouclage d'`un_r1`. Vérifiez avec
`ping -I {lo1} {lo2}` depuis `un_r1`.
""": """
`un_r1` (AS {as1}) and `un_r2` (AS {as2}, already configured) are connected by `un_link`, a link
**without a global address**: their interfaces only have their link-local address. Each has a
loopback address: `un_r1` `{lo1}`, `un_r2` `{lo2}`. Section @@ref:unnumbered@@.

Configure on `un_r1` an *unnumbered* BGP session with `un_r2` (router-id `{rid}`), in IPv6
unicast, and advertise the loopback address of `un_r1`. Check with
`ping -I {lo1} {lo2}` from `un_r1`.
""",
    """
**Indice 1.** Le bloc à compléter est dans la section @@ref:unnumbered@@ : il lui manque le `network`
et la politique, qui s'écrivent comme pour un voisin désigné par son adresse (sections @@ref:mpbgp@@ et
@@ref:ebgp@@).
""": """
**Hint 1.** The block to complete is in section @@ref:unnumbered@@: it lacks the `network` and the
policy, which are written as for a neighbour designated by its address (sections @@ref:mpbgp@@ and
@@ref:ebgp@@).
""",
    """
**Indice 2.**

- `% Create the peer-group or interface first` : il manque le mot `interface` dans la
  ligne `neighbor eth0`.
- Partout ailleurs, `eth0` prend la place de l'adresse du voisin : `activate` et les deux `route-map`.
- L'adresse de bouclage s'annonce en `/128`, exactement comme elle est sur `lo` : elle est déjà dans la
  table de routage, aucune route vers le trou noir n'est nécessaire.
- Ne donnez aucune adresse globale à `eth0`. Quand la session est établie,
  `show bgp ipv6 unicast summary` montre le voisin `eth0` et un préfixe reçu.
""": """
**Hint 2.**

- `% Create the peer-group or interface first`: the word `interface` is missing in the
  `neighbor eth0` line.
- Everywhere else, `eth0` takes the place of the address of the neighbour: `activate` and the two
  `route-map` lines.
- The loopback address is advertised as a `/128`, exactly as it is on `lo`: it is already in the routing
  table, no blackhole route is needed.
- Give no global address to `eth0`. When the session is established, `show bgp ipv6 unicast summary`
  shows the neighbour `eth0` and one prefix received.
""",
    """
**Indice 3.** Sur `un_r1`, dans `vtysh`, après `configure terminal` :

```
route-map ALL permit 10
exit
router bgp {asn}
 bgp router-id {rid}
 no bgp default ipv4-unicast
 neighbor eth0 interface remote-as external
 address-family ipv6 unicast
  network {lo1}/128
  neighbor eth0 activate
  neighbor eth0 route-map ALL in
  neighbor eth0 route-map ALL out
 exit-address-family
exit
```

puis `end` et `write`. Quelques secondes après, dans le shell :

```
ping -c 3 -I {lo1} {lo2}
```
""": """
**Hint 3.** On `un_r1`, in `vtysh`, after `configure terminal`:

```
route-map ALL permit 10
exit
router bgp {asn}
 bgp router-id {rid}
 no bgp default ipv4-unicast
 neighbor eth0 interface remote-as external
 address-family ipv6 unicast
  network {lo1}/128
  neighbor eth0 activate
  neighbor eth0 route-map ALL in
  neighbor eth0 route-map ALL out
 exit-address-family
exit
```

then `end` and `write`. A few seconds later, in the shell:

```
ping -c 3 -I {lo1} {lo2}
```
""",
    """
**Solution.**

{solution}

Évaluation (bonus) : `un_session` (1 : session établie avec le voisin `eth0`, sans adresse
globale sur le lien), `un_route` (1 : la boucle d'`un_r2` apprise en BGP, via une link-local),
`un_ping` (1 : ping entre les deux boucles).
""": """
**Solution.**

{solution}

Evaluation (bonus): `un_session` (1: session established with the neighbour `eth0`, without a
global address on the link), `un_route` (1: the loopback of `un_r2` learnt over BGP, via a
link-local address), `un_ping` (1: ping between the two loopbacks).
""",
    "session BGP unnumbered établie": "unnumbered BGP session established",
    "boucle d'un_r2 apprise en BGP": "loopback of un_r2 learnt over BGP",
    "ping entre les boucles": "ping between the loopbacks",
    "Partie 8 — Authentification OSPFv3 (site au, bonus)": "Part 8 — OSPFv3 authentication (site au, bonus)",
    "Trailer d'authentification (bonus)": "Authentication trailer (bonus)",
    """
`au_r2` (déjà configuré) fait OSPFv3 dans la zone 0 sur `au_link` et exige le trailer
d'authentification de la RFC 7166 : identifiant de clé **{key_id}**, algorithme
**HMAC-SHA-256**, clé **`{key}`**. Configurez OSPFv3 sur `au_r1` (router-id `{rid}`, zone 0 sur
`eth0`) pour former un voisinage `Full` avec `au_r2`. Que montre `show ipv6 ospf6 neighbor`
avant que l'authentification soit en place ? Section @@ref:ospfv3-auth@@.
""": """
`au_r2` (already configured) runs OSPFv3 in area 0 on `au_link` and requires the authentication
trailer of RFC 7166: key identifier **{key_id}**, algorithm **HMAC-SHA-256**, key **`{key}`**.
Configure OSPFv3 on `au_r1` (router-id `{rid}`, area 0 on `eth0`) to form a `Full` adjacency with
`au_r2`. What does `show ipv6 ospf6 neighbor` show before the authentication is in place?
Section @@ref:ospfv3-auth@@.
""",
    """
**Indice 1.** La ligne `ipv6 ospf6 authentication` est dans la section @@ref:ospfv3-auth@@ ; elle
s'ajoute au bloc de l'interface, à côté de la zone (section @@ref:frr-ospf6@@).
""": """
**Hint 1.** The line `ipv6 ospf6 authentication` is in section @@ref:ospfv3-auth@@; it is added to
the block of the interface, next to the area (section @@ref:frr-ospf6@@).
""",
    """
**Indice 2.**

- Le nom de l'algorithme s'écrit `hmac-sha-256` : avec `sha256`, `vtysh` répond
  `% Unknown command` et la ligne n'est pas prise.
- `show ipv6 ospf6 interface eth0` dit où vous en êtes : `Authentication Trailer is disabled`, ou
  `Authentication trailer is enabled with manual key`.
- Si la clé est fausse, rien n'est écrit dans le journal, et le voisin n'apparaît pas : c'est le nombre
  après `Packet drop Rx`, dans la même commande, qui augmente.
- `tcpdump -vni eth0 ip6 proto 89` montre lesquels des *Hello* ont le trailer (`Authentication Trailer`
  parmi leurs options).
""": """
**Hint 2.**

- The name of the algorithm is written `hmac-sha-256`: with `sha256`, `vtysh` answers
  `% Unknown command` and the line is not taken.
- `show ipv6 ospf6 interface eth0` says where you are: `Authentication Trailer is disabled`, or
  `Authentication trailer is enabled with manual key`.
- If the key is wrong, nothing is written in the log, and the neighbour does not appear: it is the
  number after `Packet drop Rx`, in the same command, that increases.
- `tcpdump -vni eth0 ip6 proto 89` shows which of the *Hello* packets have the trailer
  (`Authentication Trailer` among their options).
""",
    """
**Indice 3.** Sur `au_r1`, dans `vtysh`, après `configure terminal` :

```
router ospf6
 ospf6 router-id {rid}
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 authentication key-id {key_id} hash-algo {algo} key {key}
exit
```

puis `end` et `write`. Une minute après, `show ipv6 ospf6 neighbor` montre `au_r2` en `Full`.
""": """
**Hint 3.** On `au_r1`, in `vtysh`, after `configure terminal`:

```
router ospf6
 ospf6 router-id {rid}
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 authentication key-id {key_id} hash-algo {algo} key {key}
exit
```

then `end` and `write`. One minute later, `show ipv6 ospf6 neighbor` shows `au_r2` as `Full`.
""",
    """
**Solution.**

{solution}

Sans le trailer, la liste des voisins d'`au_r1` reste vide : les *Hello* d'`au_r2`, qui portent le
trailer, arrivent bien (`tcpdump` les montre) mais `au_r1` les ignore, et `au_r2` rejette les siens
(`Packet drop Rx` dans son `show ipv6 ospf6 interface eth0`).

Évaluation (bonus) : `au_adjacency` (2 : voisinage `Full`), `au_auth` (1 : authentification
configurée sur `eth0` d'`au_r1`).
""": """
**Solution.**

{solution}

Without the trailer, the neighbour list of `au_r1` stays empty: the *Hello* packets of `au_r2`, which
carry the trailer, do arrive (`tcpdump` shows them) but `au_r1` ignores them, and `au_r2` rejects those of
`au_r1` (`Packet drop Rx` in its `show ipv6 ospf6 interface eth0`).

Evaluation (bonus): `au_adjacency` (2: `Full` adjacency), `au_auth` (1: authentication
configured on `eth0` of `au_r1`).
""",
    "voisinage authentifié Full": "authenticated adjacency Full",
    "trailer d'authentification configuré": "authentication trailer configured",
}, 'de': {
    "OSPFv3 et BGP : routage IPv6": "OSPFv3 und BGP: IPv6-Routing",
    """
**Sommaire**
""": """
**Inhalt**
""",
    "IPv6 et le routage dynamique": "IPv6 und dynamisches Routing",
    """
Les protocoles de routage d'IPv6 reprennent ceux d'IPv4 (OSPF, BGP, RIP, IS-IS), avec quelques
changements qui se voient dès les premières commandes :

- **Les routeurs se parlent en adresses link-local** (`fe80::/10`). Chaque interface en a une,
  construite à partir de son adresse MAC (EUI-64) ou au hasard, toujours présente même sans
  adresse globale. Un routeur OSPFv3 émet ses paquets depuis sa link-local, et le **prochain
  saut** d'une route apprise est une link-local, qui n'a de sens qu'avec l'interface :
  `via fe80::53:52ff:fe12:3456 dev eth1`. Une renumérotation des préfixes globaux ne casse donc
  pas le routage.
- **Le router-id reste un nombre de 32 bits**, écrit comme une adresse IPv4 (`1.0.0.1`), en
  OSPFv3 comme en BGP. Il identifie le routeur, il n'est pas une adresse. FRR le prend d'habitude
  dans les adresses IPv4 du routeur ; sur un routeur **purement IPv6** il n'y en a pas : il faut
  le configurer à la main (`ospf6 router-id`, `bgp router-id`), unique dans le domaine. Sans
  router-id, OSPFv3 tourne avec `0.0.0.0` : deux routeurs laissés ainsi ont le même identifiant et ne
  deviennent pas voisins. Une session BGP, elle, ne s'établit pas.
- **Multicast** : OSPFv3 envoie ses *Hello* à `ff02::5` (*AllSPFRouters*) et le DR et le BDR
  écoutent aussi `ff02::6` (*AllDRouters*), à portée lien.
- Les routeurs doivent relayer les paquets IPv6 : `net.ipv6.conf.all.forwarding=1` (déjà actif
  sur les routeurs du TP).

**Plan d'adressage.** Les adresses du TP sont prises dans `3fff::/20`, le bloc réservé à la
documentation par la RFC 9637 (2024), qui joue ici le rôle de l'espace public : en vrai, il faut
le filtrer comme `2001:db8::/32`. L'usage est d'attribuer un **/48 par site** (ou par
organisation), un **/64 par réseau** (même un lien entre deux routeurs, par simplicité) et un
**/128 par adresse de bouclage**.
""": """
Die Routing-Protokolle von IPv6 übernehmen die von IPv4 (OSPF, BGP, RIP, IS-IS), mit einigen
Änderungen, die schon bei den ersten Befehlen sichtbar werden:

- **Die Router sprechen über Link-Local-Adressen miteinander** (`fe80::/10`). Jedes Interface hat
  eine, gebildet aus seiner MAC-Adresse (EUI-64) oder zufällig, und immer vorhanden, auch ohne
  globale Adresse. Ein OSPFv3-Router sendet seine Pakete von seiner Link-Local-Adresse aus, und der
  **Next Hop** einer gelernten Route ist eine Link-Local-Adresse, die nur zusammen mit dem
  Interface einen Sinn ergibt: `via fe80::53:52ff:fe12:3456 dev eth1`. Eine Umnummerierung der
  globalen Präfixe bricht das Routing also nicht.
- **Die Router-ID bleibt eine 32-Bit-Zahl**, geschrieben wie eine IPv4-Adresse (`1.0.0.1`), in
  OSPFv3 wie in BGP. Sie identifiziert den Router, sie ist keine Adresse. FRR nimmt sie gewöhnlich
  aus den IPv4-Adressen des Routers; auf einem **reinen IPv6**-Router gibt es keine: Sie muss von
  Hand konfiguriert werden (`ospf6 router-id`, `bgp router-id`), eindeutig in der Domäne. Ohne
  Router-ID läuft OSPFv3 mit `0.0.0.0`: Zwei so belassene Router haben dieselbe Kennung und werden keine
  Nachbarn. Eine BGP-Sitzung kommt gar nicht zustande.
- **Multicast**: OSPFv3 sendet seine *Hello*-Pakete an `ff02::5` (*AllSPFRouters*), und DR und
  BDR hören zusätzlich auf `ff02::6` (*AllDRouters*), beide mit Geltungsbereich Link.
- Die Router müssen IPv6-Pakete weiterleiten: `net.ipv6.conf.all.forwarding=1` (auf den Routern
  des Labors bereits aktiv).

**Adressplan.** Die Adressen des Labors stammen aus `3fff::/20`, dem von RFC 9637 (2024) für die
Dokumentation reservierten Block, der hier die Rolle des öffentlichen Adressraums spielt: In der
Praxis muss er wie `2001:db8::/32` gefiltert werden. Üblich ist es, **ein /48 pro Standort** (oder
pro Organisation), **ein /64 pro Netz** (der Einfachheit halber auch für einen Link zwischen zwei
Routern) und **ein /128 pro Loopback-Adresse** zu vergeben.
""",
    "OSPFv3": "OSPFv3",
    """
OSPFv3 (RFC 5340) est OSPF pour IPv6 : même algorithme (chaque routeur connaît la carte de sa
zone et calcule les plus courts chemins avec Dijkstra), mêmes zones, mêmes états de voisinage.
Ce qui change :

| | OSPFv2 (IPv4) | OSPFv3 (IPv6) |
|---|---|---|
| transport | IPv4, protocole 89 | IPv6, en-tête suivant 89, source link-local |
| fonctionne | par sous-réseau | par lien (plusieurs préfixes par lien possibles) |
| voisin identifié par | son adresse sur le réseau partagé | son router-id |
| adresses dans les LSA Router / Network | oui | non : des LSA à part portent les préfixes |
| authentification | dans l'en-tête | IPsec ou *trailer* (section @@ref:ospfv3-auth@@) |
| plusieurs instances par lien | non | oui (*Instance ID*) |

**Les LSA.** OSPFv3 sépare la **topologie** (qui est relié à qui) des **préfixes** : un
changement d'adresse ne relance pas le calcul de la topologie.

| type | nom | portée | contenu |
|------|-----|--------|---------|
| 0x2001 | Router-LSA | zone | les liens du routeur (voisins, réseaux de transit), ses bits B (ABR) et E (ASBR) |
| 0x2002 | Network-LSA | zone | émise par le DR : les routeurs attachés au réseau |
| 0x2003 | Inter-Area-Prefix-LSA | zone | émise par un ABR : un préfixe d'une autre zone |
| 0x2004 | Inter-Area-Router-LSA | zone | émise par un ABR : un ASBR d'une autre zone |
| 0x4005 | AS-External-LSA | domaine | émise par un ASBR : une route externe |
| 0x2007 | NSSA-LSA | zone | route externe dans une zone NSSA |
| 0x0008 | Link-LSA | lien | la link-local du routeur et les préfixes qu'il a sur ce lien |
| 0x2009 | Intra-Area-Prefix-LSA | zone | les préfixes d'un routeur ou d'un réseau de transit de la zone |

**Voisinage.** Deux routeurs deviennent voisins s'ils sont d'accord sur la zone, les intervalles
*Hello* / *Dead* (10 s / 40 s par défaut), le type de zone et l'*Instance ID*. Les états
successifs : `Down`, `Init` (j'entends l'autre, il ne m'a pas encore cité), `2-Way` (`Twoway` :
on se voit tous les deux), puis, pour les routeurs qui doivent synchroniser leurs bases,
`ExStart` (négociation de l'échange), `Exchange` (description des bases, paquets DD), `Loading`
(demande des LSA manquantes) et `Full`. Les paquets DD portent le **MTU** de l'interface : un
voisin dont le MTU diffère est refusé et le voisinage reste bloqué en `ExStart` / `Exchange`
(sauf `ipv6 ospf6 mtu-ignore` des deux côtés).

**DR et BDR.** Sur un réseau multipoint (type `BROADCAST`, celui des interfaces Ethernet), les
routeurs élisent un routeur désigné (DR) et un secours (BDR), avec qui seuls ils forment un
voisinage `Full` ; avant l'élection, une interface reste dans l'état `Waiting` pendant un
intervalle *Dead* (40 s). Sur un lien entre deux routeurs, `ipv6 ospf6 network point-to-point`
supprime l'élection et l'attente.

**Coût.** Chaque interface a un coût (par défaut la bande passante de référence divisée par
celle de l'interface : **10** sur les interfaces du TP) ; le coût d'un chemin est la somme des
coûts des interfaces de **sortie** traversées, et chaque routeur calcule ses chemins seul : pour
un trajet symétrique, il faut le même coût aux deux bouts d'un lien.

**Interface passive.** Une interface passive est annoncée (son préfixe est dans les LSA) mais
n'envoie pas de *Hello* : c'est ce qu'on veut sur un réseau d'hôtes, où aucun routeur ne doit
s'inviter.
""": """
OSPFv3 (RFC 5340) ist OSPF für IPv6: derselbe Algorithmus (jeder Router kennt die Karte seiner
Area und berechnet die kürzesten Pfade mit Dijkstra), dieselben Areas, dieselben
Nachbarschaftszustände. Was sich ändert:

| | OSPFv2 (IPv4) | OSPFv3 (IPv6) |
|---|---|---|
| Transport | IPv4, Protokoll 89 | IPv6, Next Header 89, Link-Local-Quelladresse |
| arbeitet | pro Subnetz | pro Link (mehrere Präfixe pro Link möglich) |
| Nachbar identifiziert durch | seine Adresse im gemeinsamen Netz | seine Router-ID |
| Adressen in den Router- / Network-LSAs | ja | nein: eigene LSAs tragen die Präfixe |
| Authentifizierung | im Header | IPsec oder *Trailer* (Abschnitt @@ref:ospfv3-auth@@) |
| mehrere Instanzen pro Link | nein | ja (*Instance ID*) |

**Die LSAs.** OSPFv3 trennt die **Topologie** (wer mit wem verbunden ist) von den **Präfixen**:
Eine Adressänderung stößt keine neue Berechnung der Topologie an.

| Typ | Name | Geltungsbereich | Inhalt |
|------|-----|--------|---------|
| 0x2001 | Router-LSA | Area | die Links des Routers (Nachbarn, Transitnetze), seine Bits B (ABR) und E (ASBR) |
| 0x2002 | Network-LSA | Area | vom DR erzeugt: die an das Netz angeschlossenen Router |
| 0x2003 | Inter-Area-Prefix-LSA | Area | von einem ABR erzeugt: ein Präfix einer anderen Area |
| 0x2004 | Inter-Area-Router-LSA | Area | von einem ABR erzeugt: ein ASBR einer anderen Area |
| 0x4005 | AS-External-LSA | Domäne | von einem ASBR erzeugt: eine externe Route |
| 0x2007 | NSSA-LSA | Area | externe Route in einer NSSA |
| 0x0008 | Link-LSA | Link | die Link-Local-Adresse des Routers und die Präfixe, die er auf diesem Link hat |
| 0x2009 | Intra-Area-Prefix-LSA | Area | die Präfixe eines Routers oder eines Transitnetzes der Area |

**Nachbarschaft.** Zwei Router werden Nachbarn, wenn sie sich über die Area, die *Hello*- /
*Dead*-Intervalle (standardmäßig 10 s / 40 s), den Area-Typ und die *Instance ID* einig sind. Die
aufeinanderfolgenden Zustände: `Down`, `Init` (ich höre den anderen, er hat mich noch nicht
genannt), `2-Way` (`Twoway`: wir sehen uns beide), dann, für die Router, die ihre Datenbanken
synchronisieren müssen, `ExStart` (Aushandlung des Austauschs), `Exchange` (Beschreibung der
Datenbanken, DD-Pakete), `Loading` (Anforderung der fehlenden LSAs) und `Full`. Die DD-Pakete
tragen die **MTU** des Interfaces: Ein Nachbar mit abweichender MTU wird abgewiesen, und die
Nachbarschaft bleibt in `ExStart` / `Exchange` hängen (außer mit `ipv6 ospf6 mtu-ignore` auf
beiden Seiten).

**DR und BDR.** In einem Multi-Access-Netz (Typ `BROADCAST`, der der Ethernet-Interfaces) wählen
die Router einen Designated Router (DR) und einen Backup (BDR), mit denen allein sie eine
`Full`-Nachbarschaft bilden; vor der Wahl bleibt ein Interface ein *Dead*-Intervall lang (40 s)
im Zustand `Waiting`. Auf einem Link zwischen zwei Routern entfallen mit
`ipv6 ospf6 network point-to-point` die Wahl und das Warten.

**Kosten.** Jedes Interface hat Kosten (standardmäßig die Referenzbandbreite geteilt durch die des
Interfaces: **10** auf den Interfaces des Labors); die Kosten eines Pfades sind die Summe der
Kosten der durchlaufenen **ausgehenden** Interfaces, und jeder Router berechnet seine Pfade allein:
Für einen symmetrischen Weg braucht es an beiden Enden eines Links dieselben Kosten.

**Passives Interface.** Ein passives Interface wird angekündigt (sein Präfix steht in den LSAs),
sendet aber keine *Hello*-Pakete: Das will man in einem Netz von Hosts, in dem sich kein Router
einklinken darf.
""",
    "Zones, ABR, résumés, zones terminales": "Areas, ABR, Zusammenfassungen, Stub-Areas",
    """
Un domaine OSPF se découpe en **zones** autour de la zone **0** (*backbone*) : chaque zone ne
connaît le détail que de sa propre topologie, ce qui limite la taille des bases et le coût des
calculs. Un **ABR** (*Area Border Router*) a des interfaces dans la zone 0 et dans une autre
zone ; il résume chaque zone pour les autres avec des **Inter-Area-Prefix-LSA** (un préfixe et
un coût, sans topologie).

- **Résumé** : `area 1 range 3fff:x:y:40::/61` sur l'ABR remplace, dans les autres zones, tous
  les préfixes de la zone 1 compris dans ce /61 par **une seule** Inter-Area-Prefix-LSA. Pour que
  le résumé marche, le plan d'adressage doit le permettre : tous les réseaux de la zone dans un
  même bloc. Le préfixe le plus long qui les contient garde les **bits** qu'ils ont en commun, pas
  seulement les chiffres : pour les /64 `3fff:x:y:41::`, `3fff:x:y:42::` et `3fff:x:y:45::`, le
  quatrième groupe commence par les douze bits de `004`, puis `1`, `2` et `5` s'écrivent `0001`,
  `0010` et `0101`, avec un seul premier bit commun : la longueur est 48 + 12 + 1 = 61.
- **Zone terminale** (*stub*) : une zone qui n'a qu'une sortie n'a pas besoin des routes
  externes (AS-External-LSA) : `area 1 stub`, sur **tous** les routeurs de la zone (le type de
  zone fait partie des conditions du voisinage), et l'ABR y injecte à la place une **route par
  défaut** (`::/0`, une Inter-Area-Prefix-LSA). `area 1 stub no-summary` (zone *totally stubby*,
  sur l'ABR) supprime aussi les préfixes des autres zones : il ne reste que la route par défaut.
- **NSSA** : une zone terminale qui a quand même son propre ASBR (NSSA-LSA, traduites en
  AS-External-LSA par l'ABR).
""": """
Eine OSPF-Domäne wird in **Areas** rund um die Area **0** (*Backbone*) aufgeteilt: Jede Area kennt
nur die Einzelheiten ihrer eigenen Topologie, was die Größe der Datenbanken und den Rechenaufwand
begrenzt. Ein **ABR** (*Area Border Router*) hat Interfaces in der Area 0 und in einer anderen
Area; er fasst jede Area für die anderen mit **Inter-Area-Prefix-LSAs** zusammen (ein Präfix und
Kosten, ohne Topologie).

- **Zusammenfassung**: `area 1 range 3fff:x:y:40::/61` auf dem ABR ersetzt in den anderen Areas
  alle in diesem /61 enthaltenen Präfixe der Area 1 durch **eine einzige** Inter-Area-Prefix-LSA.
  Damit die Zusammenfassung funktioniert, muss der Adressplan sie zulassen: alle Netze der Area in
  demselben Block. Das längste Präfix, das sie alle enthält, behält die **Bits**, die ihnen gemeinsam
  sind, nicht nur die Ziffern: Bei den /64 `3fff:x:y:41::`, `3fff:x:y:42::` und `3fff:x:y:45::` beginnt
  die vierte Gruppe mit den zwölf Bits von `004`, dann werden `1`, `2` und `5` als `0001`, `0010` und
  `0101` geschrieben, mit nur dem ersten Bit gemeinsam: Die Länge ist 48 + 12 + 1 = 61.
- **Stub-Area** (*stub*): Eine Area mit nur einem Ausgang braucht die externen Routen
  (AS-External-LSA) nicht: `area 1 stub`, auf **allen** Routern der Area (der Area-Typ gehört zu
  den Bedingungen der Nachbarschaft), und der ABR speist dort stattdessen eine **Default-Route**
  ein (`::/0`, eine Inter-Area-Prefix-LSA). `area 1 stub no-summary` (*Totally-Stubby*-Area, auf
  dem ABR) unterdrückt auch die Präfixe der anderen Areas: Es bleibt nur die Default-Route.
- **NSSA**: eine Stub-Area, die trotzdem ihren eigenen ASBR hat (NSSA-LSAs, vom ABR in
  AS-External-LSAs übersetzt).
""",
    "Routes externes": "Externe Routen",
    """
Un routeur qui injecte dans OSPF des routes venues d'ailleurs (réseaux connectés hors OSPF,
routes statiques, BGP) est un **ASBR** (bit E de sa Router-LSA) ; chaque route devient une
**AS-External-LSA**, diffusée dans tout le domaine sauf les zones terminales.

- `redistribute connected` (ou `static`, `kernel`, `bgp`) dans `router ospf6` ;
- type de métrique : **E2** par défaut (le coût externe seul, le même partout), **E1** (coût
  externe + coût interne jusqu'à l'ASBR) avec `metric-type 1` ;
- `default-information originate` annonce une route par défaut externe si le routeur en a une ;
  avec `always`, même sans.

Dans `show ipv6 ospf6 route`, la deuxième colonne donne le type : `IA` (*intra-area*), `IE`
(*inter-area*), `E1`, `E2`.
""": """
Ein Router, der von anderswo stammende Routen in OSPF einspeist (verbundene Netze außerhalb von
OSPF, statische Routen, BGP), ist ein **ASBR** (Bit E seiner Router-LSA); jede Route wird zu einer
**AS-External-LSA**, die in der ganzen Domäne außer in den Stub-Areas verbreitet wird.

- `redistribute connected` (oder `static`, `kernel`, `bgp`) in `router ospf6`;
- Metriktyp: standardmäßig **E2** (nur die externen Kosten, überall dieselben), **E1** (externe
  Kosten + interne Kosten bis zum ASBR) mit `metric-type 1`;
- `default-information originate` kündigt eine externe Default-Route an, wenn der Router eine hat;
  mit `always` auch ohne.

In `show ipv6 ospf6 route` gibt die zweite Spalte den Typ an: `IA` (*intra-area*), `IE`
(*inter-area*), `E1`, `E2`.
""",
    "Authentification": "Authentifizierung",
    """
L'en-tête d'OSPFv3 n'a plus de champ d'authentification : la RFC 5340 comptait sur **IPsec**
(AH ou ESP, RFC 4552), lourd à déployer. La **RFC 7166** ajoute un **trailer d'authentification**
à la fin des paquets OSPFv3 : un identifiant de clé (*key ID*), un numéro de séquence (contre le
rejeu) et un HMAC du paquet (SHA-1, SHA-256, SHA-384, SHA-512) calculé avec une clé partagée.

Avec FRR, sur chaque interface du lien :

```
interface eth0
 ipv6 ospf6 authentication key-id 7 hash-algo hmac-sha-256 key UneCleSecrete
```

(ou `ipv6 ospf6 authentication keychain NOM` avec un trousseau de clés). Un routeur qui exige
le trailer **ignore** les paquets sans trailer ou mal signés : le voisinage ne se forme pas, ou
tombe au bout de l'intervalle *Dead*. `show ipv6 ospf6 interface` montre le type
d'authentification et le nombre de paquets rejetés. La clé est en clair dans la configuration.
""": """
Der OSPFv3-Header hat kein Authentifizierungsfeld mehr: RFC 5340 setzte auf **IPsec** (AH oder
ESP, RFC 4552), das aufwendig einzurichten ist. **RFC 7166** fügt am Ende der OSPFv3-Pakete einen
**Authentifizierungs-Trailer** hinzu: eine Schlüsselkennung (*key ID*), eine Sequenznummer (gegen
Replay-Angriffe) und einen HMAC des Pakets (SHA-1, SHA-256, SHA-384, SHA-512), berechnet mit einem
gemeinsamen Schlüssel.

Mit FRR, auf jedem Interface des Links:

```
interface eth0
 ipv6 ospf6 authentication key-id 7 hash-algo hmac-sha-256 key EinGeheimerSchluessel
```

(oder `ipv6 ospf6 authentication keychain NAME` mit einem Schlüsselbund). Ein Router, der den
Trailer verlangt, **ignoriert** die Pakete ohne Trailer oder mit falscher Signatur: Die
Nachbarschaft bildet sich nicht oder bricht nach Ablauf des *Dead*-Intervalls zusammen.
`show ipv6 ospf6 interface` zeigt den Authentifizierungstyp und die Zahl der abgewiesenen Pakete.
Der Schlüssel steht im Klartext in der Konfiguration.
""",
    "OSPFv3 avec FRR": "OSPFv3 mit FRR",
    """
Le démon d'OSPFv3 est **`ospf6d`** (activé dans `/etc/frr/daemons` sur les routeurs qui en ont
besoin). On le configure dans `vtysh`, comme le reste de FRR : `configure terminal`, les
commandes, `end`, puis `write` pour enregistrer.

```
router ospf6
 ospf6 router-id 1.0.0.1
 area 1 stub
 area 1 range 3fff:x:y:40::/61
 redistribute connected
 default-information originate always
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 passive
 ipv6 ospf6 cost 40
 ipv6 ospf6 network point-to-point
exit
```

Une interface entre dans OSPFv3 par `ipv6 ospf6 area N` **dans son bloc `interface`** (il n'y a
pas de commande `network` comme en OSPFv2 : OSPFv3 annonce tous les préfixes de l'interface).
**Un changement de router-id ne prend effet qu'après `clear ipv6 ospf6 process`.**

| commande | ce qu'elle montre |
|----------|-------------------|
| `show ipv6 ospf6` | router-id, zones (et leur type), interfaces de chaque zone |
| `show ipv6 ospf6 interface [ethX]` | zone, coût, état (DR, BDR, `Waiting`...), passive, MTU, authentification |
| `show ipv6 ospf6 neighbor` | voisins (par router-id), état, interface |
| `show ipv6 ospf6 database` | la base de LSA (`Rtr`, `Net`, `INP` = Intra-Area-Prefix, `IAP` = Inter-Area-Prefix, `ASE`, `Lnk`) |
| `show ipv6 ospf6 route` | les routes calculées, avec leur type et leur prochain saut |
| `show ipv6 ospf6 border-routers` | les ABR (bit B) et ASBR (bit E) connus |
| `show ipv6 route` | la table de routage de zebra (`O` = OSPFv3, `B` = BGP, `C` = connecté) |

La plupart des `show` acceptent `json` en dernier mot.
""": """
Der Daemon von OSPFv3 ist **`ospf6d`** (in `/etc/frr/daemons` auf den Routern aktiviert, die ihn
brauchen). Er wird wie der Rest von FRR in `vtysh` konfiguriert: `configure terminal`, die Befehle,
`end`, dann `write` zum Speichern.

```
router ospf6
 ospf6 router-id 1.0.0.1
 area 1 stub
 area 1 range 3fff:x:y:40::/61
 redistribute connected
 default-information originate always
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 passive
 ipv6 ospf6 cost 40
 ipv6 ospf6 network point-to-point
exit
```

Ein Interface wird mit `ipv6 ospf6 area N` **in seinem `interface`-Block** in OSPFv3 aufgenommen
(es gibt keinen `network`-Befehl wie bei OSPFv2: OSPFv3 kündigt alle Präfixe des Interfaces an).
**Eine Änderung der Router-ID wird erst nach `clear ipv6 ospf6 process` wirksam.**

| Befehl | was er zeigt |
|----------|-------------------|
| `show ipv6 ospf6` | Router-ID, Areas (und ihr Typ), Interfaces jeder Area |
| `show ipv6 ospf6 interface [ethX]` | Area, Kosten, Zustand (DR, BDR, `Waiting`...), passiv, MTU, Authentifizierung |
| `show ipv6 ospf6 neighbor` | Nachbarn (nach Router-ID), Zustand, Interface |
| `show ipv6 ospf6 database` | die LSA-Datenbank (`Rtr`, `Net`, `INP` = Intra-Area-Prefix, `IAP` = Inter-Area-Prefix, `ASE`, `Lnk`) |
| `show ipv6 ospf6 route` | die berechneten Routen, mit ihrem Typ und ihrem Next Hop |
| `show ipv6 ospf6 border-routers` | die bekannten ABR (Bit B) und ASBR (Bit E) |
| `show ipv6 route` | die Routingtabelle von zebra (`O` = OSPFv3, `B` = BGP, `C` = verbunden) |

Die meisten `show`-Befehle akzeptieren `json` als letztes Wort.
""",
    "BGP multiprotocole": "Multiprotokoll-BGP",
    """
BGP-4 ne transportait que des préfixes IPv4. Les **extensions multiprotocoles** (MP-BGP,
RFC 4760) lui font transporter d'autres familles d'adresses, chacune repérée par un couple
**AFI / SAFI** (*Address Family Identifier* / *Subsequent AFI*) :

| AFI / SAFI | famille |
|-----------|---------|
| 1 / 1 | IPv4 unicast |
| 2 / 1 | IPv6 unicast |
| 1 / 2, 2 / 2 | IPv4, IPv6 multicast (RPF) |
| 1 / 128, 2 / 128 | VPN IPv4, VPN IPv6 (MPLS L3VPN) |
| 25 / 70 | EVPN |

- À l'ouverture de la session, chaque routeur annonce dans son OPEN la capacité
  *Multiprotocol* pour chaque famille qu'il veut échanger ; une famille n'est échangée que si les
  deux l'annoncent.
- Les préfixes d'une autre famille qu'IPv4 voyagent dans l'attribut **MP_REACH_NLRI** (type 14 :
  AFI, SAFI, **prochain saut**, préfixes), leurs retraits dans **MP_UNREACH_NLRI** (type 15) ;
  les champs NLRI et NEXT_HOP de BGP-4 ne servent qu'à IPv4.
- **Le prochain saut IPv6** (RFC 2545) est une adresse globale, suivie de la **link-local** du
  routeur quand le voisin est sur le même lien (32 octets en tout). Le routeur qui reçoit la
  route installe la link-local dans le noyau : `via fe80::… dev eth1`.
- La **famille est indépendante du transport** : une session TCP sur IPv6 peut transporter des
  préfixes IPv4 et inversement.

**Avec FRR**, une famille se configure dans un bloc `address-family`. Par défaut, chaque voisin
est activé en IPv4 unicast seulement : sur un réseau IPv6, on désactive ce défaut avec
`no bgp default ipv4-unicast` et on **active** chaque voisin dans la famille IPv6 :

```
router bgp 65010
 bgp router-id 3.0.0.1
 no bgp default ipv4-unicast
 neighbor 3fff:x:y:c1::1 remote-as 65100
 address-family ipv6 unicast
  network 3fff:x:300::/48
  neighbor 3fff:x:y:c1::1 activate
  neighbor 3fff:x:y:c1::1 route-map ALL in
  neighbor 3fff:x:y:c1::1 route-map ALL out
 exit-address-family
exit
```

Un voisin activé dans **aucune** famille reste `Idle` : la session ne démarre même pas.
""": """
BGP-4 transportierte nur IPv4-Präfixe. Die **Multiprotokoll-Erweiterungen** (MP-BGP, RFC 4760)
lassen es weitere Adressfamilien transportieren, jede durch ein Paar **AFI / SAFI** (*Address
Family Identifier* / *Subsequent AFI*) gekennzeichnet:

| AFI / SAFI | Familie |
|-----------|---------|
| 1 / 1 | IPv4 unicast |
| 2 / 1 | IPv6 unicast |
| 1 / 2, 2 / 2 | IPv4, IPv6 multicast (RPF) |
| 1 / 128, 2 / 128 | VPN IPv4, VPN IPv6 (MPLS L3VPN) |
| 25 / 70 | EVPN |

- Beim Öffnen der Sitzung kündigt jeder Router in seiner OPEN-Nachricht die Capability
  *Multiprotocol* für jede Familie an, die er austauschen will; eine Familie wird nur ausgetauscht,
  wenn beide sie ankündigen.
- Die Präfixe einer anderen Familie als IPv4 reisen im Attribut **MP_REACH_NLRI** (Typ 14: AFI,
  SAFI, **Next Hop**, Präfixe), zurückgezogen werden sie in **MP_UNREACH_NLRI** (Typ 15); die
  Felder NLRI und NEXT_HOP von BGP-4 dienen nur IPv4.
- **Der IPv6-Next-Hop** (RFC 2545) ist eine globale Adresse, gefolgt von der **Link-Local-Adresse**
  des Routers, wenn der Nachbar am selben Link liegt (insgesamt 32 Bytes). Der Router, der die
  Route empfängt, installiert die Link-Local-Adresse im Kernel: `via fe80::… dev eth1`.
- Die **Familie ist unabhängig vom Transport**: Eine TCP-Sitzung über IPv6 kann IPv4-Präfixe
  transportieren und umgekehrt.

**Mit FRR** wird eine Familie in einem `address-family`-Block konfiguriert. Standardmäßig wird
jeder Nachbar nur in IPv4 unicast aktiviert: In einem IPv6-Netz schaltet man diese Voreinstellung
mit `no bgp default ipv4-unicast` ab und **aktiviert** jeden Nachbarn in der IPv6-Familie:

```
router bgp 65010
 bgp router-id 3.0.0.1
 no bgp default ipv4-unicast
 neighbor 3fff:x:y:c1::1 remote-as 65100
 address-family ipv6 unicast
  network 3fff:x:300::/48
  neighbor 3fff:x:y:c1::1 activate
  neighbor 3fff:x:y:c1::1 route-map ALL in
  neighbor 3fff:x:y:c1::1 route-map ALL out
 exit-address-family
exit
```

Ein in **keiner** Familie aktivierter Nachbar bleibt `Idle`: Die Sitzung startet nicht einmal.
""",
    "eBGP": "eBGP",
    """
- La session eBGP se monte en général entre les adresses des deux routeurs sur le lien qui les
  relie (TTL 1 par défaut).
- **RFC 8212** : FRR n'échange rien avec un voisin eBGP tant qu'il n'a pas de politique en
  entrée et en sortie (état `(Policy)` dans `show bgp ipv6 unicast summary`). Une politique
  « tout accepter » suffit : `route-map ALL permit 10`, appliquée en `in` et en `out`.
- **`network P`** annonce le préfixe P **s'il est dans la table de routage** (*import-check*).
  Pour annoncer son /48 alors qu'on n'a que des /64, on installe une route vers le trou noir :
  `ipv6 route 3fff:x:300::/48 blackhole` (les /64, plus précis, restent utilisés pour les
  paquets ; le /48 ne sert qu'aux adresses non attribuées). Un préfixe sans route apparaît dans
  `show bgp ipv6 unicast P` comme `inaccessible, import-check enabled` et n'est pas annoncé.
- On annonce son **agrégat** (/48), pas le détail de ses réseaux.
""": """
- Die eBGP-Sitzung wird in der Regel zwischen den Adressen der beiden Router auf dem Link
  aufgebaut, der sie verbindet (standardmäßig TTL 1).
- **RFC 8212**: FRR tauscht mit einem eBGP-Nachbarn nichts aus, solange keine Policy für die
  eingehende und die ausgehende Richtung gesetzt ist (Zustand `(Policy)` in
  `show bgp ipv6 unicast summary`). Eine Policy „alles annehmen“ genügt: `route-map ALL permit 10`,
  angewendet als `in` und als `out`.
- **`network P`** kündigt das Präfix P an, **wenn es in der Routingtabelle steht** (*import-check*).
  Um sein /48 anzukündigen, obwohl man nur /64 hat, installiert man eine Route ins Leere
  (Blackhole): `ipv6 route 3fff:x:300::/48 blackhole` (die spezifischeren /64 werden für die
  Pakete weiterhin verwendet; das /48 dient nur den nicht vergebenen Adressen). Ein Präfix ohne
  Route erscheint in `show bgp ipv6 unicast P` als `inaccessible, import-check enabled` und wird
  nicht angekündigt.
- Man kündigt sein **Aggregat** (/48) an, nicht die Einzelheiten seiner Netze.
""",
    "iBGP": "iBGP",
    """
Dans un AS qui a plusieurs routeurs BGP, ceux-ci échangent les routes externes en **iBGP**
(même numéro d'AS des deux côtés). Trois règles en découlent :

- **Pas de relais iBGP → iBGP** : une route apprise d'un voisin iBGP n'est pas réannoncée à un
  autre voisin iBGP (l'AS_PATH ne change pas dans l'AS : rien ne détecterait une boucle). Chaque
  routeur doit donc avoir une session avec **chacun** des autres (**maillage complet** :
  n(n-1)/2 sessions pour n routeurs), ou passer par des **réflecteurs de routes**.
- **Sessions entre adresses de bouclage** : une adresse de bouclage (`/128` sur `lo`) ne tombe
  avec aucune interface ; tant que l'IGP (ici OSPFv3) trouve un chemin, la session tient.
  `neighbor X update-source lo` fait partir la session de la boucle locale. L'IGP doit annoncer
  les adresses de bouclage.
- **Le prochain saut ne change pas en iBGP** : une route apprise en eBGP est transmise en iBGP
  avec le prochain saut d'origine (l'adresse du voisin externe, sur un lien que l'IGP ne connaît
  souvent pas). **`next-hop-self`** sur le routeur de bordure remplace ce prochain saut par sa
  propre adresse (celle de `update-source`, donc sa boucle), que tous les routeurs savent
  joindre.

L'IGP ne transporte que les préfixes internes (liens, boucles, réseaux d'hôtes), jamais la
table Internet : **tout routeur traversé par le trafic vers l'extérieur doit connaître les routes
externes**, donc parler BGP, même s'il n'a aucun voisin externe.
""": """
In einem AS mit mehreren BGP-Routern tauschen diese die externen Routen über **iBGP** aus
(dieselbe AS-Nummer auf beiden Seiten). Daraus ergeben sich drei Regeln:

- **Keine Weitergabe iBGP → iBGP**: Eine von einem iBGP-Nachbarn gelernte Route wird nicht an
  einen anderen iBGP-Nachbarn weiter angekündigt (der AS_PATH ändert sich innerhalb des AS nicht:
  Nichts würde eine Schleife erkennen). Jeder Router muss daher eine Sitzung mit **jedem** der
  anderen haben (**Full Mesh**: n(n-1)/2 Sitzungen für n Router) oder über **Route Reflectors**
  gehen.
- **Sitzungen zwischen Loopback-Adressen**: Eine Loopback-Adresse (`/128` auf `lo`) fällt mit
  keinem Interface aus; solange das IGP (hier OSPFv3) einen Pfad findet, hält die Sitzung.
  `neighbor X update-source lo` lässt die Sitzung von der lokalen Loopback ausgehen. Das IGP muss
  die Loopback-Adressen ankündigen.
- **Der Next Hop ändert sich in iBGP nicht**: Eine über eBGP gelernte Route wird über iBGP mit
  dem ursprünglichen Next Hop weitergegeben (der Adresse des externen Nachbarn, auf einem Link,
  den das IGP oft nicht kennt). **`next-hop-self`** auf dem Border-Router ersetzt diesen Next Hop
  durch seine eigene Adresse (die von `update-source`, also seine Loopback), die alle Router
  erreichen können.

Das IGP transportiert nur die internen Präfixe (Links, Loopbacks, Host-Netze), niemals die
Internet-Tabelle: **Jeder Router, den der Verkehr nach außen durchquert, muss die externen Routen
kennen**, also BGP sprechen, auch wenn er keinen externen Nachbarn hat.
""",
    "Politiques de routage": "Routing-Policies",
    """
**Choix du meilleur chemin** (pour un même préfixe, FRR compare les chemins dans cet ordre et
s'arrête au premier critère qui les départage) :

1. le plus grand **weight** (local au routeur, propre à FRR / Cisco) ;
2. la plus grande **local-preference** (100 par défaut ; transmise en iBGP, commune à tout l'AS) ;
3. une route d'origine locale (`network`, `redistribute`, agrégat) ;
4. l'**AS_PATH le plus court** ;
5. l'origine (IGP < EGP < incomplete) ;
6. le plus petit **MED** (comparé seulement entre chemins venant du même AS voisin) ;
7. eBGP plutôt qu'iBGP ;
8. le plus petit coût IGP jusqu'au prochain saut ;
9. le chemin le plus ancien, puis le plus petit router-id...

**Leviers.** Pour choisir par où **sort** le trafic, on agit sur les routes **reçues** :
`set local-preference 200` sur celles d'un fournisseur fait préférer ce fournisseur par tout
l'AS. Pour influencer par où le trafic **entre**, on agit sur ses **annonces** : `set as-path
prepend 65030 65030` rallonge l'AS_PATH annoncé à un fournisseur, et le reste de l'Internet
préfère alors l'autre chemin (le MED, lui, ne s'adresse qu'aux routeurs d'un même AS voisin).

**Listes de préfixes IPv6** : `ipv6 prefix-list NOM seq N permit|deny PRÉFIXE [ge X] [le Y]`
(un préfixe correspond s'il est dans PRÉFIXE et si sa longueur est entre `ge` et `le` ; sans
`ge` ni `le`, il doit être exactement PRÉFIXE ; refus implicite à la fin). Une **route-map** est
une suite d'entrées numérotées `permit` / `deny`, chacune avec ses conditions (`match ipv6
address prefix-list NOM`) et ses actions (`set ...`) ; une route qui ne correspond à aucune
entrée est refusée. Une route-map s'applique à un voisin dans sa famille :
`neighbor X route-map NOM in|out`. Après une modification, `clear bgp ipv6 unicast * soft`
(ou `clear bgp ipv6 unicast X soft in|out`) fait réévaluer les routes sans couper la session.

**Filtrer ce qu'on reçoit.** On n'accepte pas les **bogons**, ces préfixes qui n'ont rien à
faire sur l'Internet : adresses uniques locales `fc00::/7`, documentation `2001:db8::/32` (et
`3fff::/20`), link-local `fe80::/10`, multicast `ff00::/8`, et en général tout ce qui n'est pas
dans l'espace unicast global `2000::/3`. On refuse aussi les préfixes **trop longs** : l'usage
est de ne pas accepter plus précis qu'un **/48** en IPv6 (`le 48`), pour limiter la taille de la
table et les détournements par préfixe plus spécifique.

**Ne pas devenir un AS de transit.** Un client relié à deux fournisseurs ne doit annoncer à
chacun que **ses propres préfixes** : s'il réannonce à B les routes apprises de A, B peut faire
passer par lui le trafic destiné à A. Un filtre en sortie qui n'autorise que son /48 l'empêche.
""": """
**Wahl des besten Pfades** (für dasselbe Präfix vergleicht FRR die Pfade in dieser Reihenfolge
und hält beim ersten Kriterium an, das sie unterscheidet):

1. das höchste **weight** (lokal auf dem Router, eine Eigenheit von FRR / Cisco);
2. die höchste **local-preference** (standardmäßig 100; über iBGP weitergegeben, im ganzen AS
   gleich);
3. eine lokal erzeugte Route (`network`, `redistribute`, Aggregat);
4. der **kürzeste AS_PATH**;
5. der Ursprung (IGP < EGP < incomplete);
6. der niedrigste **MED** (nur zwischen Pfaden verglichen, die aus demselben Nachbar-AS kommen);
7. eBGP vor iBGP;
8. die niedrigsten IGP-Kosten bis zum Next Hop;
9. der älteste Pfad, dann die kleinste Router-ID...

**Stellschrauben.** Um zu wählen, wo der Verkehr das AS **verlässt**, wirkt man auf die
**empfangenen** Routen: `set local-preference 200` auf denen eines Providers lässt das ganze AS
diesen Provider bevorzugen. Um zu beeinflussen, wo der Verkehr **hereinkommt**, wirkt man auf die
eigenen **Ankündigungen**: `set as-path prepend 65030 65030` verlängert den einem Provider
angekündigten AS_PATH, und der Rest des Internets bevorzugt dann den anderen Pfad (der MED
dagegen richtet sich nur an die Router ein und desselben Nachbar-AS).

**IPv6-Präfixlisten**: `ipv6 prefix-list NAME seq N permit|deny PRÄFIX [ge X] [le Y]` (ein Präfix
passt, wenn es in PRÄFIX liegt und seine Länge zwischen `ge` und `le` liegt; ohne `ge` und `le`
muss es genau PRÄFIX sein; am Ende steht ein implizites Ablehnen). Eine **Route-Map** ist eine
Folge nummerierter Einträge `permit` / `deny`, jeder mit seinen Bedingungen
(`match ipv6 address prefix-list NAME`) und seinen Aktionen (`set ...`); eine Route, die zu keinem
Eintrag passt, wird abgelehnt. Eine Route-Map wird auf einen Nachbarn in seiner Familie
angewendet: `neighbor X route-map NAME in|out`. Nach einer Änderung lässt
`clear bgp ipv6 unicast * soft` (oder `clear bgp ipv6 unicast X soft in|out`) die Routen neu
bewerten, ohne die Sitzung zu unterbrechen.

**Filtern, was man empfängt.** Man akzeptiert keine **Bogons**, also Präfixe, die im Internet
nichts zu suchen haben: Unique Local Addresses `fc00::/7`, Dokumentation `2001:db8::/32` (und
`3fff::/20`), Link-Local `fe80::/10`, Multicast `ff00::/8` und allgemein alles, was nicht im
globalen Unicast-Adressraum `2000::/3` liegt. Man lehnt auch **zu lange** Präfixe ab: Üblich ist
es, in IPv6 nichts Spezifischeres als ein **/48** anzunehmen (`le 48`), um die Größe der Tabelle
und Hijacking durch spezifischere Präfixe zu begrenzen.

**Kein Transit-AS werden.** Ein mit zwei Providern verbundener Kunde darf jedem nur **seine
eigenen Präfixe** ankündigen: Kündigt er B die von A gelernten Routen an, kann B den für A
bestimmten Verkehr über ihn leiten. Ein ausgehender Filter, der nur sein /48 erlaubt, verhindert
das.
""",
    "BGP sans adresse (unnumbered)": "BGP ohne Adressen (unnumbered)",
    """
Puisque chaque interface IPv6 a une link-local, deux routeurs voisins peuvent monter leur
session BGP **sans aucune adresse globale sur le lien** : c'est le BGP *unnumbered*, très
utilisé dans les centres de données.

```
router bgp 65050
 bgp router-id 7.0.0.1
 no bgp default ipv4-unicast
 neighbor eth0 interface remote-as external
 address-family ipv6 unicast
  neighbor eth0 activate
  ...
```

- `neighbor eth0 interface` : le voisin est désigné par l'interface ; FRR apprend son adresse
  link-local par les annonces de routeur (RA) que zebra active sur cette interface ;
- `remote-as external` (ou `internal`) : n'importe quel AS autre que le sien (ou le même), sans
  avoir à le connaître ;
- la session et les prochains sauts sont des link-local ; dans `show bgp ipv6 unicast summary`,
  le voisin s'appelle `eth0`.

Le même mécanisme permet, avec l'extension *extended next hop* (RFC 8950), d'annoncer des
préfixes **IPv4** avec un prochain saut IPv6 : un cœur de réseau sans aucune adresse IPv4.
""": """
Da jedes IPv6-Interface eine Link-Local-Adresse hat, können zwei benachbarte Router ihre
BGP-Sitzung **ohne jede globale Adresse auf dem Link** aufbauen: Das ist *unnumbered* BGP, das in
Rechenzentren weit verbreitet ist.

```
router bgp 65050
 bgp router-id 7.0.0.1
 no bgp default ipv4-unicast
 neighbor eth0 interface remote-as external
 address-family ipv6 unicast
  neighbor eth0 activate
  ...
```

- `neighbor eth0 interface`: Der Nachbar wird über das Interface bezeichnet; FRR lernt seine
  Link-Local-Adresse aus den Router Advertisements (RA), die zebra auf diesem Interface
  aktiviert;
- `remote-as external` (oder `internal`): ein beliebiges anderes AS als das eigene (oder
  dasselbe), ohne es kennen zu müssen;
- die Sitzung und die Next Hops sind Link-Local-Adressen; in `show bgp ipv6 unicast summary`
  heißt der Nachbar `eth0`.

Derselbe Mechanismus erlaubt mit der Erweiterung *extended next hop* (RFC 8950), **IPv4**-Präfixe
mit einem IPv6-Next-Hop anzukündigen: ein Kernnetz ganz ohne IPv4-Adresse.
""",
    "BGP avec FRR": "BGP mit FRR",
    """
Le démon BGP est **`bgpd`**. Les commandes utiles, dans `vtysh` :

| commande | ce qu'elle montre |
|----------|-------------------|
| `show bgp ipv6 unicast summary` | les voisins actifs en IPv6 : état (`Established`, `Active`, `Idle`...), `(Policy)`, préfixes reçus / envoyés |
| `show bgp summary` | toutes les familles |
| `show bgp neighbors X` | le détail d'une session : familles négociées, temporisateurs, politiques, prochains sauts envoyés |
| `show bgp ipv6 unicast` | la table BGP : `*` valide, `>` meilleur, `i` appris en iBGP, prochain saut, AS_PATH |
| `show bgp ipv6 unicast P` | les chemins de P en détail (prochains sauts global et link-local, attributs, raison du choix) |
| `show bgp ipv6 unicast neighbors X advertised-routes` | ce qui est annoncé à X, après la politique de sortie |
| `show bgp ipv6 unicast neighbors X routes` | ce qui est accepté de X |
| `show ipv6 route` | la table de zebra (`B` = BGP) |

Dans le noyau (`ip -6 route`), les routes de bgpd ont `proto bgp`, celles d'ospf6d `proto ospf` ;
une route BGP apprise d'un voisin direct passe par sa link-local.
""": """
Der BGP-Daemon ist **`bgpd`**. Die nützlichen Befehle, in `vtysh`:

| Befehl | was er zeigt |
|----------|-------------------|
| `show bgp ipv6 unicast summary` | die in IPv6 aktiven Nachbarn: Zustand (`Established`, `Active`, `Idle`...), `(Policy)`, empfangene / gesendete Präfixe |
| `show bgp summary` | alle Familien |
| `show bgp neighbors X` | die Einzelheiten einer Sitzung: ausgehandelte Familien, Timer, Policies, gesendete Next Hops |
| `show bgp ipv6 unicast` | die BGP-Tabelle: `*` gültig, `>` bester, `i` über iBGP gelernt, Next Hop, AS_PATH |
| `show bgp ipv6 unicast P` | die Pfade von P im Detail (globaler und Link-Local-Next-Hop, Attribute, Grund der Wahl) |
| `show bgp ipv6 unicast neighbors X advertised-routes` | was X angekündigt wird, nach der ausgehenden Policy |
| `show bgp ipv6 unicast neighbors X routes` | was von X angenommen wird |
| `show ipv6 route` | die Tabelle von zebra (`B` = BGP) |

Im Kernel (`ip -6 route`) haben die Routen von bgpd `proto bgp`, die von ospf6d `proto ospf`;
eine von einem direkten Nachbarn gelernte BGP-Route läuft über dessen Link-Local-Adresse.
""",
    "Diagnostic": "Diagnose",
    """
| symptôme | causes à vérifier |
|----------|-------------------|
| `show ipv6 ospf6` ne montre rien, ou un router-id `0.0.0.0` | `router ospf6` absent, pas de router-id sur un routeur sans IPv4, `ospf6d` non activé |
| aucun voisin OSPFv3 sur une interface | interface hors OSPFv3 (pas de `ipv6 ospf6 area`), passive, zones différentes, intervalles *Hello* / *Dead* différents, zone terminale d'un côté seulement, authentification d'un côté seulement ou clés différentes, **router-id identique** des deux côtés (`Duplicate Router-ID` dans `/var/log/frr/frr.log`) |
| voisin bloqué en `Init` | l'autre ne reçoit pas nos *Hello* (filtre) |
| voisin bloqué en `ExStart` / `Exchange` | **MTU différents** (`MTU mismatch` dans le journal) |
| voisin en `Twoway` depuis moins de 40 s | élection du DR en attente (`Waiting`) : patience |
| route OSPFv3 absente | interface d'origine hors OSPF, zone terminale (pas d'externes), résumé `range` |
| session BGP `Idle` | voisin activé dans aucune famille, `remote-as` faux, router-id absent |
| session BGP `Active` / `Connect` | pas de route vers le voisin, mauvaise adresse, TCP 179 filtré, `update-source` d'un seul côté |
| session `Established` mais `(Policy)` | voisin eBGP sans route-map en entrée et en sortie (RFC 8212) |
| préfixe non annoncé | pas de route exacte dans la RIB (*import-check*), filtre de sortie |
| route BGP présente mais `inaccessible` | prochain saut inconnu de l'IGP (`next-hop-self` manquant) |
| les paquets se perdent au milieu de l'AS | un routeur traversé n'a pas les routes BGP |
""": """
| Symptom | zu prüfende Ursachen |
|----------|-------------------|
| `show ipv6 ospf6` zeigt nichts oder eine Router-ID `0.0.0.0` | `router ospf6` fehlt, keine Router-ID auf einem Router ohne IPv4, `ospf6d` nicht aktiviert |
| kein OSPFv3-Nachbar auf einem Interface | Interface außerhalb von OSPFv3 (kein `ipv6 ospf6 area`), passiv, verschiedene Areas, verschiedene *Hello*- / *Dead*-Intervalle, Stub-Area nur auf einer Seite, Authentifizierung nur auf einer Seite oder verschiedene Schlüssel, **identische Router-ID** auf beiden Seiten (`Duplicate Router-ID` in `/var/log/frr/frr.log`) |
| Nachbar hängt in `Init` | der andere empfängt unsere *Hello*-Pakete nicht (Filter) |
| Nachbar hängt in `ExStart` / `Exchange` | **verschiedene MTUs** (`MTU mismatch` im Log) |
| Nachbar seit weniger als 40 s in `Twoway` | DR-Wahl steht noch aus (`Waiting`): Geduld |
| OSPFv3-Route fehlt | Ursprungs-Interface außerhalb von OSPF, Stub-Area (keine externen Routen), Zusammenfassung `range` |
| BGP-Sitzung `Idle` | Nachbar in keiner Familie aktiviert, falsches `remote-as`, Router-ID fehlt |
| BGP-Sitzung `Active` / `Connect` | keine Route zum Nachbarn, falsche Adresse, TCP 179 gefiltert, `update-source` nur auf einer Seite |
| Sitzung `Established`, aber `(Policy)` | eBGP-Nachbar ohne eingehende und ausgehende Route-Map (RFC 8212) |
| Präfix nicht angekündigt | keine exakte Route in der RIB (*import-check*), ausgehender Filter |
| BGP-Route vorhanden, aber `inaccessible` | Next Hop dem IGP unbekannt (`next-hop-self` fehlt) |
| Pakete gehen mitten im AS verloren | einem durchquerten Router fehlen die BGP-Routen |
""",
    "Outils": "Werkzeuge",
    """
- `ping o1_h3` ou `ping 3fff:…` (la commande `ping` traite IPv4 et IPv6), `ping -I <adresse
  source> <destination>` pour choisir la source (une adresse de bouclage par exemple) ;
- `traceroute -n <destination>` : les routeurs traversés ;
- `ip -6 route`, `ip -6 route get <destination>` (la route choisie : prochain saut et interface) ;
- `ip -6 neigh` (le cache des voisins : link-local et MAC), `ip -6 addr`, `ip link` (MTU) ;
- `tcpdump -ni eth0 ip6 proto 89` (OSPFv3), `tcpdump -ni eth0 tcp port 179` (BGP),
  `tcpdump -ni eth0 icmp6` ;
- les fichiers `/etc/hosts` contiennent les noms des machines et des interfaces des routeurs.
""": """
- `ping o1_h3` oder `ping 3fff:…` (der Befehl `ping` behandelt IPv4 und IPv6),
  `ping -I <Quelladresse> <Ziel>`, um die Quelle zu wählen (zum Beispiel eine Loopback-Adresse);
- `traceroute -n <Ziel>`: die durchquerten Router;
- `ip -6 route`, `ip -6 route get <Ziel>` (die gewählte Route: Next Hop und Interface);
- `ip -6 neigh` (der Nachbar-Cache: Link-Local- und MAC-Adressen), `ip -6 addr`, `ip link` (MTU);
- `tcpdump -ni eth0 ip6 proto 89` (OSPFv3), `tcpdump -ni eth0 tcp port 179` (BGP),
  `tcpdump -ni eth0 icmp6`;
- die Dateien `/etc/hosts` enthalten die Namen der Maschinen und der Router-Interfaces.
""",
    "Partie 1 : solution (OSPFv3, une zone)": "Teil 1: Lösung (OSPFv3, eine Area)",
    "Partie 2 : solution (OSPFv3, plusieurs zones)": "Teil 2: Lösung (OSPFv3, mehrere Areas)",
    "Partie 3 : solution (eBGP)": "Teil 3: Lösung (eBGP)",
    "Partie 4 : solution (iBGP)": "Teil 4: Lösung (iBGP)",
    "Partie 5 : solution (politiques BGP)": "Teil 5: Lösung (BGP-Policies)",
    "Partie 6 : solution (dépannage)": "Teil 6: Lösung (Fehlersuche)",
    "Partie 7 : solution (BGP unnumbered, bonus)": "Teil 7: Lösung (BGP unnumbered, Bonus)",
    "Partie 8 : solution (authentification OSPFv3, bonus)": "Teil 8: Lösung (OSPFv3-Authentifizierung, Bonus)",
    "1 — OSPFv3, une zone": "1 — OSPFv3, eine Area",
    "`o1_r1`, `o1_r2`, `o1_r3` (triangle), les hôtes `o1_h1` et `o1_h3`": "`o1_r1`, `o1_r2`, `o1_r3` (Dreieck), die Hosts `o1_h1` und `o1_h3`",
    "2 — OSPFv3, plusieurs zones": "2 — OSPFv3, mehrere Areas",
    "`o2_r0` (zone 0), `o2_abr`, `o2_r1` (zone 1), l'hôte `o2_h1`, le serveur `o2_srv` (réseau extérieur)": "`o2_r0` (Area 0), `o2_abr`, `o2_r1` (Area 1), der Host `o2_h1`, der Server `o2_srv` (externes Netz)",
    "`eb_r1` (AS 65010), le fournisseur `eb_isp`, l'hôte `eb_h`, le serveur `eb_srv`": "`eb_r1` (AS 65010), der Provider `eb_isp`, der Host `eb_h`, der Server `eb_srv`",
    "`ib_r1`, `ib_r2`, `ib_r3` (AS 65020), le fournisseur `ib_isp`, `ib_h`, `ib_srv`": "`ib_r1`, `ib_r2`, `ib_r3` (AS 65020), der Provider `ib_isp`, `ib_h`, `ib_srv`",
    "5 — politiques": "5 — Policies",
    "`po_r1` (AS 65030), les fournisseurs `po_ispa` et `po_ispb`, l'Internet `po_inet`, `po_h`, `po_srv`": "`po_r1` (AS 65030), die Provider `po_ispa` und `po_ispb`, das Internet `po_inet`, `po_h`, `po_srv`",
    "6 — dépannage": "6 — Fehlersuche",
    "`fix_r1`, `fix_r2` (AS 65040), le fournisseur `fix_isp`, `fix_h`, `fix_srv`": "`fix_r1`, `fix_r2` (AS 65040), der Provider `fix_isp`, `fix_h`, `fix_srv`",
    "8 — authentification OSPFv3 (bonus)": "8 — OSPFv3-Authentifizierung (Bonus)",
    "aucune adresse globale": "keine globale Adresse",
    "Organisation du TP": "Aufbau des Labors",
    """
Lisez l'onglet **Informations** : il présente le routage IPv6 avec OSPFv3 et BGP, et leur
configuration avec FRR.

**Le réseau.** Il est **uniquement IPv6** (aucune adresse IPv4) et fait de **huit sites
indépendants**, un par partie. Chaque site a sa couleur sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs font tourner **FRRouting** (FRR) : configurez-les avec `vtysh`. Les démons
  utiles (`ospf6d`, `bgpd`) sont déjà activés.
- Toutes les adresses sont en place, ainsi que la route par défaut des hôtes.
- Les routeurs des fournisseurs et les voisins déjà configurés (`eb_isp`, `ib_isp`, `po_ispa`,
  `po_ispb`, `po_inet`, `fix_isp`, `un_r2`, `au_r2`) n'ont pas de terminal.
- Les fichiers `/etc/hosts` contiennent les noms : `o1_r2-eth1` désigne l'adresse de
  l'interface `eth1` d'`o1_r2`, `ib_r1-lo` l'adresse de bouclage d'`ib_r1`, `o1_h3` l'hôte.

**Plan d'adressage.** Les préfixes de votre instance sont pris dans `{instance}` (un /32 du bloc
de documentation `3fff::/20`) ; le troisième groupe d'un préfixe indique son AS ou son site.
Une interface de routeur a l'identifiant indiqué entre parenthèses dans son réseau.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

Préfixes (/48) des AS et des sites : `o1` `{as_o1}`, `o2` `{as_o2}`, `eb` (AS 65010) `{as_eb}`,
`eb_isp` `{as_eb_isp}`, `ib` (AS 65020) `{as_ib}`, `ib_isp` `{as_ib_isp}`, `po` (AS 65030)
`{as_po}`, ISP A `{as_po_ispa}`, ISP B `{as_po_ispb}`, l'Internet `{as_po_inet}`, `fix`
(AS 65040) `{as_fix}`, `fix_isp` `{as_fix_isp}`.

**Router-id et numéros d'AS** (à utiliser tels quels) :

| routeur | router-id | AS |
|---------|-----------|----|
{id_rows}

**Valeurs propres à votre instance** : coût du lien `o1_l13` (partie 1) : **{o1_cost}** ;
authentification d'`au_r2` (partie 8) : identifiant de clé **{au_key_id}**, clé **`{au_key}`**.

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie
  terminée rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration des routeurs (`write` dans `vtysh`).
- OSPFv3 n'est pas instantané : sur un réseau Ethernet, un voisinage met **environ 45 s** à
  devenir `Full` (élection du DR) ; une session BGP s'établit en quelques secondes, mais FRR
  n'échange rien avec un voisin eBGP sans politique (RFC 8212).

**Évaluation.** Chaque évaluation lit vos réponses, l'état d'OSPFv3 et de BGP sur les routeurs
(voisins, routes, tables BGP, ce qui est annoncé) et la table de routage du noyau, et fait des
`ping` entre les hôtes de chaque site. Elle dure une dizaine de secondes.
""": """
Lesen Sie den Reiter **Informationen**: Er stellt das IPv6-Routing mit OSPFv3 und BGP sowie
deren Konfiguration mit FRR vor.

**Das Netz.** Es ist **reines IPv6** (keine IPv4-Adresse) und besteht aus **acht unabhängigen
Standorten**, einem pro Teil. Jeder Standort hat im Schema seine eigene Farbe:

| Teil | Standort | Maschinen |
|--------|------|----------|
{site_rows}

- Auf den Routern läuft **FRRouting** (FRR): Konfigurieren Sie sie mit `vtysh`. Die benötigten
  Daemons (`ospf6d`, `bgpd`) sind bereits aktiviert.
- Alle Adressen sind eingerichtet, ebenso die Default-Route der Hosts.
- Die Router der Provider und die bereits konfigurierten Nachbarn (`eb_isp`, `ib_isp`, `po_ispa`,
  `po_ispb`, `po_inet`, `fix_isp`, `un_r2`, `au_r2`) haben kein Terminal.
- Die Dateien `/etc/hosts` enthalten die Namen: `o1_r2-eth1` bezeichnet die Adresse des Interfaces
  `eth1` von `o1_r2`, `ib_r1-lo` die Loopback-Adresse von `ib_r1`, `o1_h3` den Host.

**Adressplan.** Die Präfixe Ihrer Instanz stammen aus `{instance}` (ein /32 des
Dokumentationsblocks `3fff::/20`); die dritte Gruppe eines Präfixes gibt sein AS oder seinen
Standort an. Ein Router-Interface hat in seinem Netz die in Klammern angegebene Kennung.

| Netz | Präfix | Interfaces |
|--------|---------|------------|
{addressing}

Präfixe (/48) der AS und der Standorte: `o1` `{as_o1}`, `o2` `{as_o2}`, `eb` (AS 65010) `{as_eb}`,
`eb_isp` `{as_eb_isp}`, `ib` (AS 65020) `{as_ib}`, `ib_isp` `{as_ib_isp}`, `po` (AS 65030)
`{as_po}`, ISP A `{as_po_ispa}`, ISP B `{as_po_ispb}`, das Internet `{as_po_inet}`, `fix`
(AS 65040) `{as_fix}`, `fix_isp` `{as_fix_isp}`.

**Router-IDs und AS-Nummern** (unverändert zu verwenden):

| Router | Router-ID | AS |
|---------|-----------|----|
{id_rows}

**Werte Ihrer Instanz**: Kosten des Links `o1_l13` (Teil 1): **{o1_cost}**; Authentifizierung
von `au_r2` (Teil 8): Schlüsselkennung **{au_key_id}**, Schlüssel **`{au_key}`**.

**Hinweise.**

- Die Teile sind **unabhängig**: Bearbeiten Sie sie in beliebiger Reihenfolge. Ein
  abgeschlossener Teil bringt alle seine Punkte, unabhängig vom Zustand der anderen.
- Speichern Sie die Konfiguration der Router (`write` in `vtysh`).
- OSPFv3 wirkt nicht sofort: In einem Ethernet-Netz braucht eine Nachbarschaft **etwa 45 s**, bis
  sie `Full` ist (DR-Wahl); eine BGP-Sitzung kommt in wenigen Sekunden zustande, aber FRR tauscht
  mit einem eBGP-Nachbarn ohne Policy nichts aus (RFC 8212).

**Bewertung.** Jede Bewertung liest Ihre Antworten, den Zustand von OSPFv3 und BGP auf den
Routern (Nachbarn, Routen, BGP-Tabellen, was angekündigt wird) und die Routingtabelle des Kernels
und führt `ping` zwischen den Hosts jedes Standorts aus. Sie dauert etwa zehn Sekunden.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_ospf`, `solve_areas`, `solve_ebgp`, `solve_ibgp`, `solve_policy`,
`solve_fix`, `solve_unnumbered` et `solve_auth` (onglet *Appliquer une configuration*)
appliquent la solution d'une seule partie et remplissent ses formulaires. L'état `final` les
applique toutes, attend {wait} s (élection des DR d'OSPFv3) puis remplit tous les formulaires :
une évaluation lancée dès son retour donne tous les points, bonus compris.

Les pannes du site `fix` : MTU d'`eth0` d'`fix_r2` à {mtu} (voisinage bloqué en `ExStart`),
router-id d'`fix_r2` égal à celui d'`fix_r1` (`6.0.0.1` : aucun voisin, `Duplicate Router-ID`),
voisin `fix_isp` non activé en IPv6 unicast sur `fix_r1` (`Idle`), `network {fix48}` sans route
dans la RIB (*import-check*). ISP B envoie à `po_r1` trois préfixes à filtrer : `{ula}`, `{doc}`
et `{long}`.
""": """
**Für die Lehrkraft.** Jede Frage endet mit ihrer Lösung für die Werte dieser Instanz. Die
Zustände `solve_ospf`, `solve_areas`, `solve_ebgp`, `solve_ibgp`, `solve_policy`, `solve_fix`,
`solve_unnumbered` und `solve_auth` (Reiter *Konfiguration anwenden*) wenden die Lösung eines
einzigen Teils an und füllen dessen Formulare aus. Der Zustand `final` wendet sie alle an, wartet
{wait} s (Wahl der DRs von OSPFv3) und füllt dann alle Formulare aus: Eine Bewertung, die gleich
nach seiner Rückkehr gestartet wird, ergibt alle Punkte, Bonus inbegriffen.

Die Fehler des Standorts `fix`: MTU von `eth0` von `fix_r2` auf {mtu} (Nachbarschaft hängt in
`ExStart`), Router-ID von `fix_r2` gleich der von `fix_r1` (`6.0.0.1`: kein Nachbar,
`Duplicate Router-ID`), Nachbar `fix_isp` auf `fix_r1` nicht in IPv6 unicast aktiviert (`Idle`),
`network {fix48}` ohne Route in der RIB (*import-check*). ISP B sendet `po_r1` drei zu filternde
Präfixe: `{ula}`, `{doc}` und `{long}`.
""",
    "Partie 1 — OSPFv3 dans une zone (site o1)": "Teil 1 — OSPFv3 in einer Area (Standort o1)",
    "OSPFv3 dans une zone": "OSPFv3 in einer Area",
    """
Les trois routeurs `o1_r1`, `o1_r2` et `o1_r3` forment un triangle (liens `o1_l12`, `o1_l13`,
`o1_l23`) ; l'hôte `o1_h1` est sur le réseau `o1_lan1` d'`o1_r1`, l'hôte `o1_h3` sur le réseau
`o1_lan3` d'`o1_r3`. Aucun routeur ne fait encore d'OSPF (sections @@ref:ospfv3@@ et
@@ref:frr-ospf6@@).

1. Sur chaque routeur, configurez OSPFv3 dans la zone 0 sur toutes ses interfaces, avec le
   router-id donné dans l'organisation du TP. Suivez la formation des voisinages
   (`show ipv6 ospf6 neighbor`, `show ipv6 ospf6 interface`) jusqu'à l'état `Full`.
2. Regardez les routes (`show ipv6 ospf6 route`, `ip -6 route`) : quelles sont les adresses des
   prochains sauts ? Vérifiez que `o1_h1` joint `o1_h3`.
3. Les réseaux `o1_lan1` et `o1_lan3` n'ont aucun autre routeur : rendez ces deux interfaces
   **passives**.
4. Donnez au lien `o1_l13` le coût **{cost}**, à ses deux extrémités. Par où passe maintenant le
   trafic d'`o1_h1` vers `o1_h3`, et le retour (`traceroute`) ?
5. Observez la base de données (`show ipv6 ospf6 database`) et les paquets OSPFv3
   (`tcpdump -ni eth1 ip6 proto 89` sur `o1_r1`).
""": """
Die drei Router `o1_r1`, `o1_r2` und `o1_r3` bilden ein Dreieck (Links `o1_l12`, `o1_l13`,
`o1_l23`); der Host `o1_h1` liegt im Netz `o1_lan1` von `o1_r1`, der Host `o1_h3` im Netz
`o1_lan3` von `o1_r3`. Noch kein Router macht OSPF (Abschnitte @@ref:ospfv3@@ und
@@ref:frr-ospf6@@).

1. Konfigurieren Sie auf jedem Router OSPFv3 in der Area 0 auf allen seinen Interfaces, mit der
   unter „Aufbau des Labors“ angegebenen Router-ID. Verfolgen Sie die Bildung der Nachbarschaften
   (`show ipv6 ospf6 neighbor`, `show ipv6 ospf6 interface`) bis zum Zustand `Full`.
2. Sehen Sie sich die Routen an (`show ipv6 ospf6 route`, `ip -6 route`): Welche Adressen haben
   die Next Hops? Prüfen Sie, dass `o1_h1` den Host `o1_h3` erreicht.
3. Die Netze `o1_lan1` und `o1_lan3` haben keinen anderen Router: Machen Sie diese beiden
   Interfaces **passiv**.
4. Geben Sie dem Link `o1_l13` an seinen beiden Enden die Kosten **{cost}**. Welchen Weg nimmt nun
   der Verkehr von `o1_h1` zu `o1_h3`, und welchen der Rückweg (`traceroute`)?
5. Beobachten Sie die Datenbank (`show ipv6 ospf6 database`) und die OSPFv3-Pakete
   (`tcpdump -ni eth1 ip6 proto 89` auf `o1_r1`).
""",
    """
**Indice 1.** La syntaxe est dans la section @@ref:frr-ospf6@@ (une interface entre dans OSPFv3 dans
son propre bloc) ; les états d'un voisinage, le coût et l'interface passive sont dans la section
@@ref:ospfv3@@. Le plan d'adressage de « Organisation du TP » dit quelle interface mène à quel réseau.
""": """
**Hinweis 1.** Die Syntax steht im Abschnitt @@ref:frr-ospf6@@ (ein Interface kommt in seinem eigenen
Block in OSPFv3); die Zustände einer Nachbarschaft, die Kosten und das passive Interface stehen im
Abschnitt @@ref:ospfv3@@. Der Adressplan unter „Aufbau des Labors“ sagt, welches Interface zu welchem
Netz führt.
""",
    """
**Indice 2.**

- `show ipv6 ospf6` doit d'abord montrer votre router-id. `% OSPFv3 instance not found` :
  il manque `router ospf6`. `Router-ID 0.0.0.0` : les voisinages atteignent quand même `Full`, mais les
  routes manquent ; un router-id donné après coup attend `clear ipv6 ospf6 process`.
- Pendant une quarantaine de secondes, `show ipv6 ospf6 neighbor` montre `Twoway` et `Waiting` :
  attendez, sans rien changer.
- Une interface passive a besoin aussi de `ipv6 ospf6 area 0` : sans cette ligne, son réseau n'est pas
  annoncé.
- Un coût mis à un seul bout du lien ne se voit pas avec `ping`, qui marche toujours : faites
  `traceroute -n` dans les deux sens, l'aller et le retour doivent passer par les mêmes routeurs.
""": """
**Hinweis 2.**

- `show ipv6 ospf6` muss zuerst Ihre Router-ID zeigen. `% OSPFv3 instance not found`: Es
  fehlt `router ospf6`. `Router-ID 0.0.0.0`: Die Nachbarschaften erreichen trotzdem `Full`, aber die
  Routen fehlen; eine nachträglich angegebene Router-ID wartet auf `clear ipv6 ospf6 process`.
- Etwa vierzig Sekunden lang zeigt `show ipv6 ospf6 neighbor` die Zustände `Twoway` und `Waiting`:
  Warten Sie, ohne etwas zu ändern.
- Auch ein passives Interface braucht `ipv6 ospf6 area 0`: Ohne diese Zeile wird sein Netz nicht
  angekündigt.
- Kosten, die nur an einem Ende des Links gesetzt sind, bemerkt man mit `ping` nicht, das weiterhin
  funktioniert: Führen Sie `traceroute -n` in beiden Richtungen aus, Hin- und Rückweg müssen über
  dieselben Router gehen.
""",
    """
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `o1_r1` :

```
router ospf6
 ospf6 router-id {rid1}
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 passive
exit
interface eth1
 ipv6 ospf6 area 0
exit
interface eth2
 ipv6 ospf6 area 0
exit
```

sur `o1_r2` :

```
router ospf6
 ospf6 router-id {rid2}
exit
interface eth0
 ipv6 ospf6 area 0
exit
interface eth1
 ipv6 ospf6 area 0
exit
```

et sur `o1_r3` :

```
router ospf6
 ospf6 router-id {rid3}
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 passive
exit
interface eth1
 ipv6 ospf6 area 0
exit
interface eth2
 ipv6 ospf6 area 0
exit
```

puis `end` et `write` sur chacun. Une fois les voisinages `Full` et le `ping` vérifié, le coût
d'`o1_l13`, de la même façon, sur `o1_r1` :

```
interface eth2
 ipv6 ospf6 cost {cost}
exit
```

et sur `o1_r3` :

```
interface eth1
 ipv6 ospf6 cost {cost}
exit
```

Vérifiez les deux sens, avec `traceroute -n o1_h3` sur `o1_h1` et `traceroute -n o1_h1` sur `o1_h3`.
""": """
**Hinweis 3.** In `vtysh`, nach `configure terminal`, auf `o1_r1`:

```
router ospf6
 ospf6 router-id {rid1}
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 passive
exit
interface eth1
 ipv6 ospf6 area 0
exit
interface eth2
 ipv6 ospf6 area 0
exit
```

auf `o1_r2`:

```
router ospf6
 ospf6 router-id {rid2}
exit
interface eth0
 ipv6 ospf6 area 0
exit
interface eth1
 ipv6 ospf6 area 0
exit
```

und auf `o1_r3`:

```
router ospf6
 ospf6 router-id {rid3}
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 passive
exit
interface eth1
 ipv6 ospf6 area 0
exit
interface eth2
 ipv6 ospf6 area 0
exit
```

dann auf jedem Router `end` und `write`. Sobald die Nachbarschaften `Full` sind und das `ping` geprüft
ist, folgen die Kosten von `o1_l13`, auf dieselbe Weise, auf `o1_r1`:

```
interface eth2
 ipv6 ospf6 cost {cost}
exit
```

und auf `o1_r3`:

```
interface eth1
 ipv6 ospf6 cost {cost}
exit
```

Prüfen Sie beide Richtungen, mit `traceroute -n o1_h3` auf `o1_h1` und `traceroute -n o1_h1` auf
`o1_h3`.
""",
    """
**Solution.**

{solution}

Les prochains sauts sont les adresses link-local des voisins. Avec le coût {cost} sur `o1_l13`,
`o1_r1` joint `o1_lan3` par `o1_r2` (10 + 10 < {cost}) et `o1_r3` joint `o1_lan1` par `o1_r2`.

Évaluation : `o1_router_id_o1_r1`, `o1_router_id_o1_r2`, `o1_router_id_o1_r3` (1 chacun),
`o1_adjacencies` (3 : un point par voisinage `Full`), `o1_passive` (2 : un point par réseau
d'hôtes, dans OSPFv3 et passif), `o1_routes` (2 : routes OSPF des deux réseaux d'hôtes via une
link-local), `o1_cost` (2 : le coût aux deux bouts, puis le chemin par `o1_r2` dans les deux
sens), `o1_ping` (2).
""": """
**Lösung.**

{solution}

Die Next Hops sind die Link-Local-Adressen der Nachbarn. Mit den Kosten {cost} auf `o1_l13`
erreicht `o1_r1` das Netz `o1_lan3` über `o1_r2` (10 + 10 < {cost}), und `o1_r3` erreicht
`o1_lan1` über `o1_r2`.

Bewertung: `o1_router_id_o1_r1`, `o1_router_id_o1_r2`, `o1_router_id_o1_r3` (je 1),
`o1_adjacencies` (3: ein Punkt pro `Full`-Nachbarschaft), `o1_passive` (2: ein Punkt pro
Host-Netz, in OSPFv3 und passiv), `o1_routes` (2: OSPF-Routen der beiden Host-Netze über eine
Link-Local-Adresse), `o1_cost` (2: die Kosten an beiden Enden, dann der Pfad über `o1_r2` in
beiden Richtungen), `o1_ping` (2).
""",
    "Observations sur le site o1": "Beobachtungen zum Standort o1",
    """
- adresse du prochain saut d'`o1_r1` vers `o1_lan3`, une fois le coût en place :
  @@{nexthop:[0-9a-zA-Z:%./]+}@@
- adresse de destination des *Hello* d'OSPFv3 : @@{hello_group:[0-9a-fA-F:]+}@@
- type de LSA qui porte le préfixe d'`o1_lan3` dans la zone :
  @@{lsa:>Router-LSA>>>router|Network-LSA>>>network|Link-LSA>>>link|Intra-Area-Prefix-LSA>>>intra-area-prefix|Inter-Area-Prefix-LSA>>>inter-area-prefix|AS-External-LSA>>>as-external}@@
""": """
- Adresse des Next Hops von `o1_r1` in Richtung `o1_lan3`, sobald die Kosten gesetzt sind:
  @@{nexthop:[0-9a-zA-Z:%./]+}@@
- Zieladresse der *Hello*-Pakete von OSPFv3: @@{hello_group:[0-9a-fA-F:]+}@@
- LSA-Typ, der das Präfix von `o1_lan3` innerhalb der Area trägt:
  @@{lsa:>Router-LSA>>>router|Network-LSA>>>network|Link-LSA>>>link|Intra-Area-Prefix-LSA>>>intra-area-prefix|Inter-Area-Prefix-LSA>>>inter-area-prefix|AS-External-LSA>>>as-external}@@
""",
    """
**Indice 1.**

- le prochain saut : `show ipv6 ospf6 route` ou `ip -6 route` sur `o1_r1`, à la ligne
  d'`o1_lan3` ;
- l'adresse des *Hello* : la destination affichée par `tcpdump`, ou la section @@ref:ipv6-routing@@ ;
- le type de LSA : la base de données (`show ipv6 ospf6 database`) et le tableau des LSA de la section
  @@ref:ospfv3@@.
""": """
**Hinweis 1.**

- der Next Hop: `show ipv6 ospf6 route` oder `ip -6 route` auf `o1_r1`, in der Zeile von
  `o1_lan3`;
- die Adresse der *Hello*-Pakete: das von `tcpdump` angezeigte Ziel oder der Abschnitt
  @@ref:ipv6-routing@@;
- der LSA-Typ: die Datenbank (`show ipv6 ospf6 database`) und die Tabelle der LSAs im Abschnitt
  @@ref:ospfv3@@.
""",
    """
**Indice 2.**

- Lisez le prochain saut une fois le coût en place **aux deux bouts** d'`o1_l13` : la
  ligne d'`o1_lan3` doit avoir changé d'interface. Recopiez l'adresse seule, sans le nom de l'interface.
- Dans une ligne de `tcpdump`, l'adresse avant `>` est la source, l'adresse après `>` la destination. Un
  *Hello* part toutes les 10 s.
- Dans `show ipv6 ospf6 database`, la colonne `Payload` montre ce que chaque LSA porte, la colonne
  `Type` son type en abrégé : les abréviations sont expliquées dans la section @@ref:frr-ospf6@@.
""": """
**Hinweis 2.**

- Lesen Sie den Next Hop ab, sobald die Kosten **an beiden Enden** von `o1_l13` gesetzt
  sind: In der Zeile von `o1_lan3` muss sich das Interface geändert haben. Übernehmen Sie nur die
  Adresse, ohne den Namen des Interfaces.
- In einer Zeile von `tcpdump` ist die Adresse vor `>` die Quelle, die Adresse nach `>` das Ziel. Alle
  10 s wird ein *Hello* gesendet.
- In `show ipv6 ospf6 database` zeigt die Spalte `Payload`, was jede LSA trägt, und die Spalte `Type`
  ihren Typ in Kurzform: Die Abkürzungen sind im Abschnitt @@ref:frr-ospf6@@ erklärt.
""",
    """
**Indice 3.** Sur `o1_r1`, dans `vtysh` :

```
show ipv6 ospf6 route
show ipv6 ospf6 database
```

- dans les routes, la ligne `{lan3}` : le prochain saut est entre le préfixe et l'interface ;
- dans la base de données, la ligne dont le `Payload` est `{lan3}` : cherchez l'abréviation de sa
  colonne `Type` dans le tableau de la section @@ref:frr-ospf6@@, puis le nom complet dans la liste.

Dans le shell d'`o1_r1`, l'adresse après `>` :

```
tcpdump -c 2 -ni eth1 ip6 proto 89
```
""": """
**Hinweis 3.** Auf `o1_r1`, in `vtysh`:

```
show ipv6 ospf6 route
show ipv6 ospf6 database
```

- bei den Routen die Zeile `{lan3}`: Der Next Hop steht zwischen dem Präfix und dem Interface;
- in der Datenbank die Zeile, deren `Payload` `{lan3}` ist: Suchen Sie die Abkürzung ihrer Spalte `Type`
  in der Tabelle des Abschnitts @@ref:frr-ospf6@@, dann den vollen Namen in der Liste.

In der Shell von `o1_r1` die Adresse nach `>`:

```
tcpdump -c 2 -ni eth1 ip6 proto 89
```
""",
    """
**Solution.** Le prochain saut est la link-local d'`o1_r2` sur `o1_l12` : **`{nexthop}`**. Les
*Hello* vont à **`ff02::5`** (*AllSPFRouters*). Le préfixe d'un réseau d'hôtes est porté par
l'**Intra-Area-Prefix-LSA** d'`o1_r3` (les Router-LSA d'OSPFv3 ne contiennent plus d'adresse).

Évaluation : `o1_q_nexthop`, `o1_q_hello_group` (1 chacun) ; pour l'enseignant seulement :
`o1_q_lsa` (1).
""": """
**Lösung.** Der Next Hop ist die Link-Local-Adresse von `o1_r2` auf `o1_l12`: **`{nexthop}`**.
Die *Hello*-Pakete gehen an **`ff02::5`** (*AllSPFRouters*). Das Präfix eines Host-Netzes wird von
der **Intra-Area-Prefix-LSA** von `o1_r3` getragen (die Router-LSAs von OSPFv3 enthalten keine
Adresse mehr).

Bewertung: `o1_q_nexthop`, `o1_q_hello_group` (je 1); nur für die Lehrkraft: `o1_q_lsa` (1).
""",
    "router-id OSPFv3 donné": "vorgegebene OSPFv3-Router-ID",
    "voisinages OSPFv3 Full sur les trois liens": "OSPFv3-Nachbarschaften Full auf den drei Links",
    "réseaux d'hôtes annoncés, interfaces passives": "Host-Netze angekündigt, passive Interfaces",
    "routes OSPFv3 des réseaux d'hôtes, via une link-local": "OSPFv3-Routen der Host-Netze, über eine Link-Local-Adresse",
    "coût du lien o1_l13, chemin par o1_r2": "Kosten des Links o1_l13, Pfad über o1_r2",
    "o1_h1 joint o1_h3": "o1_h1 erreicht o1_h3",
    "prochain saut link-local": "Link-Local-Next-Hop",
    "groupe des Hello d'OSPFv3": "Gruppe der OSPFv3-Hello-Pakete",
    "LSA des préfixes": "LSA der Präfixe",
    "Partie 2 — OSPFv3 dans plusieurs zones (site o2)": "Teil 2 — OSPFv3 in mehreren Areas (Standort o2)",
    "Zones, résumé, zone terminale, routes externes": "Areas, Zusammenfassung, Stub-Area, externe Routen",
    """
Le site `o2` a deux zones : la **zone 0** entre `o2_r0` et `o2_abr` (lien `o2_l0`), la **zone 1**
entre `o2_abr` et `o2_r1` (lien `o2_l1`) avec les réseaux `o2_lan1a` (l'hôte `o2_h1`) et
`o2_lan1b` d'`o2_r1`. Le réseau `o2_ext` d'`o2_r0` (le serveur `o2_srv`) représente un réseau
extérieur : il ne doit **pas** être dans OSPF (sections @@ref:ospfv3-areas@@ et
@@ref:ospfv3-external@@).

1. Configurez OSPFv3 avec les router-id donnés : `o2_r0` dans la zone 0 sur `o2_l0` seulement,
   `o2_abr` dans les zones 0 et 1, `o2_r1` dans la zone 1 sur ses trois interfaces (ses réseaux
   d'hôtes passifs). Regardez la table d'`o2_r0`.
2. Faites annoncer `o2_ext` par `o2_r0` comme **route externe**, sans mettre son interface dans
   OSPF.
3. **Résumez** la zone 1 : `o2_r0` ne doit plus voir qu'un seul préfixe, le plus long possible,
   pour les trois réseaux de la zone 1.
4. Faites de la zone 1 une **zone terminale** (*stub*). Comparez la table d'`o2_r1` avant et
   après. `o2_h1` doit toujours joindre `o2_srv`.
""": """
Der Standort `o2` hat zwei Areas: die **Area 0** zwischen `o2_r0` und `o2_abr` (Link `o2_l0`),
die **Area 1** zwischen `o2_abr` und `o2_r1` (Link `o2_l1`) mit den Netzen `o2_lan1a` (der Host
`o2_h1`) und `o2_lan1b` von `o2_r1`. Das Netz `o2_ext` von `o2_r0` (der Server `o2_srv`) stellt
ein externes Netz dar: Es darf **nicht** in OSPF sein (Abschnitte @@ref:ospfv3-areas@@ und
@@ref:ospfv3-external@@).

1. Konfigurieren Sie OSPFv3 mit den vorgegebenen Router-IDs: `o2_r0` in der Area 0 nur auf
   `o2_l0`, `o2_abr` in den Areas 0 und 1, `o2_r1` in der Area 1 auf seinen drei Interfaces (seine
   Host-Netze passiv). Sehen Sie sich die Tabelle von `o2_r0` an.
2. Lassen Sie `o2_r0` das Netz `o2_ext` als **externe Route** ankündigen, ohne sein Interface in
   OSPF aufzunehmen.
3. **Fassen Sie** die Area 1 **zusammen**: `o2_r0` darf für die drei Netze der Area 1 nur noch ein
   einziges Präfix sehen, das längstmögliche.
4. Machen Sie die Area 1 zu einer **Stub-Area** (*stub*). Vergleichen Sie die Tabelle von `o2_r1`
   vorher und nachher. `o2_h1` muss `o2_srv` weiterhin erreichen.
""",
    """
**Indice 1.** L'ABR, le résumé et la zone terminale sont dans la section @@ref:ospfv3-areas@@ ;
l'annonce d'un réseau hors d'OSPF et les lettres `IA`, `IE`, `E2` de `show ipv6 ospf6 route`, dans la
section @@ref:ospfv3-external@@ ; la place de chaque ligne, dans l'exemple de la section
@@ref:frr-ospf6@@.
""": """
**Hinweis 1.** Der ABR, die Zusammenfassung und die Stub-Area stehen im Abschnitt @@ref:ospfv3-areas@@;
die Ankündigung eines Netzes außerhalb von OSPF und die Buchstaben `IA`, `IE`, `E2` von
`show ipv6 ospf6 route` im Abschnitt @@ref:ospfv3-external@@; wo jede Zeile hingehört, zeigt das
Beispiel im Abschnitt @@ref:frr-ospf6@@.
""",
    """
**Indice 2.**

- `o2_ext` doit apparaître en `E2` dans `show ipv6 ospf6 route` d'`o2_abr`. S'il y est en
  `IA`, l'interface `eth0` d'`o2_r0` est dans OSPFv3 : retirez-la.
- Avant le résumé, `o2_r0` a trois lignes `IE` pour la zone 1 ; après, une seule. S'il en reste
  plusieurs, le préfixe est trop étroit ; si un préfixe plus long d'un bit contient encore les trois
  réseaux, il est trop large. Comptez en bits, pas en chiffres hexadécimaux, comme dans l'exemple de la
  section @@ref:ospfv3-areas@@.
- Dès que `stub` est mis d'un seul côté d'`o2_l1`, `show ipv6 ospf6 neighbor` d'`o2_r1` est vide : le
  voisinage revient quand les deux routeurs l'ont.
- Le résumé ne se met que sur l'ABR ; `stub`, sur tous les routeurs de la zone.
""": """
**Hinweis 2.**

- `o2_ext` muss in `show ipv6 ospf6 route` von `o2_abr` als `E2` erscheinen. Steht es
  dort als `IA`, ist das Interface `eth0` von `o2_r0` in OSPFv3: Nehmen Sie es heraus.
- Vor der Zusammenfassung hat `o2_r0` drei `IE`-Zeilen für die Area 1, danach nur noch eine. Bleiben
  mehrere, ist das Präfix zu eng; enthält ein um ein Bit längeres Präfix die drei Netze immer noch, ist es
  zu weit. Zählen Sie in Bits, nicht in Hexadezimalziffern, wie im Beispiel des Abschnitts
  @@ref:ospfv3-areas@@.
- Sobald `stub` nur auf einer Seite von `o2_l1` gesetzt ist, ist `show ipv6 ospf6 neighbor` von `o2_r1`
  leer: Die Nachbarschaft kommt zurück, wenn beide Router es haben.
- Die Zusammenfassung gehört nur auf den ABR, `stub` auf alle Router der Area.
""",
    """
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `o2_r0` :

```
router ospf6
 ospf6 router-id {rid0}
 redistribute connected
exit
interface eth1
 ipv6 ospf6 area 0
exit
```

sur `o2_abr` :

```
router ospf6
 ospf6 router-id {rid_abr}
exit
interface eth0
 ipv6 ospf6 area 0
exit
interface eth1
 ipv6 ospf6 area 1
exit
```

et sur `o2_r1` :

```
router ospf6
 ospf6 router-id {rid1}
exit
interface eth0
 ipv6 ospf6 area 1
exit
interface eth1
 ipv6 ospf6 area 1
 ipv6 ospf6 passive
exit
interface eth2
 ipv6 ospf6 area 1
 ipv6 ospf6 passive
exit
```

puis `end` et `write` sur chacun.

Le résumé se tape sur `o2_abr`, dans `router ospf6` : `area 1 range` suivi du préfixe, à calculer ainsi.
Écrivez en binaire, sur seize bits, le quatrième groupe d'`o2_l1`, d'`o2_lan1a` et d'`o2_lan1b` ;
gardez les premiers bits, communs aux trois, et remplacez les suivants par des zéros ; la longueur vaut 48
(les trois premiers groupes) plus le nombre de bits gardés.

Enfin la zone terminale, sur `o2_abr` **et** sur `o2_r1` :

```
router ospf6
 area 1 stub
exit
```

Une minute après, `show ipv6 ospf6 route` sur `o2_r0` et `o2_r1`, puis `ping o2_srv` sur `o2_h1`.
""": """
**Hinweis 3.** In `vtysh`, nach `configure terminal`, auf `o2_r0`:

```
router ospf6
 ospf6 router-id {rid0}
 redistribute connected
exit
interface eth1
 ipv6 ospf6 area 0
exit
```

auf `o2_abr`:

```
router ospf6
 ospf6 router-id {rid_abr}
exit
interface eth0
 ipv6 ospf6 area 0
exit
interface eth1
 ipv6 ospf6 area 1
exit
```

und auf `o2_r1`:

```
router ospf6
 ospf6 router-id {rid1}
exit
interface eth0
 ipv6 ospf6 area 1
exit
interface eth1
 ipv6 ospf6 area 1
 ipv6 ospf6 passive
exit
interface eth2
 ipv6 ospf6 area 1
 ipv6 ospf6 passive
exit
```

dann auf jedem Router `end` und `write`.

Die Zusammenfassung geben Sie auf `o2_abr` in `router ospf6` ein: `area 1 range`, gefolgt vom Präfix,
das sich so berechnet: Schreiben Sie die vierte Gruppe von `o2_l1`, `o2_lan1a` und `o2_lan1b` binär mit
sechzehn Bits; behalten Sie die ersten, allen drei gemeinsamen Bits und ersetzen Sie die folgenden durch
Nullen; die Länge ist 48 (die ersten drei Gruppen) plus die Anzahl der behaltenen Bits.

Zuletzt die Stub-Area, auf `o2_abr` **und** auf `o2_r1`:

```
router ospf6
 area 1 stub
exit
```

Eine Minute später `show ipv6 ospf6 route` auf `o2_r0` und `o2_r1`, dann `ping o2_srv` auf `o2_h1`.
""",
    """
**Solution.**

{solution}

Le préfixe le plus long qui contient les trois réseaux de la zone 1 est **`{area1}`** : leurs
quatrièmes groupes `0010`, `0011` et `0012` ont 14 bits en commun. `o2_r0` voit ce préfixe (`IE`), `o2_abr`
voit `o2_ext` en `E2` ; dans la zone terminale, `o2_r1` n'a plus de route externe mais une route
par défaut (`::/0`, `IE`) injectée par `o2_abr`.

Évaluation : `o2_adjacencies` (2), `o2_abr` (2 : zones 0 et 1 sur les bonnes interfaces),
`o2_range` (3 : ce préfixe et aucun des trois /64 dans la table d'`o2_r0`), `o2_external` (2 :
`o2_ext` externe sur `o2_abr`), `o2_stub` (3 : zone terminale des deux côtés, route par défaut,
plus de route externe sur `o2_r1`), `o2_ping` (2).
""": """
**Lösung.**

{solution}

Das längste Präfix, das die drei Netze der Area 1 enthält, ist **`{area1}`**: Ihre vierten Gruppen
`0010`, `0011` und `0012` haben 14 Bits gemeinsam. `o2_r0` sieht dieses Präfix (`IE`), `o2_abr` sieht
`o2_ext` als `E2`; in der Stub-Area hat `o2_r1` keine externe Route mehr, sondern eine von
`o2_abr` eingespeiste Default-Route (`::/0`, `IE`).

Bewertung: `o2_adjacencies` (2), `o2_abr` (2: Areas 0 und 1 auf den richtigen Interfaces),
`o2_range` (3: dieses Präfix und keines der drei /64 in der Tabelle von `o2_r0`), `o2_external` (2:
`o2_ext` extern auf `o2_abr`), `o2_stub` (3: Stub-Area auf beiden Seiten, Default-Route, keine
externe Route mehr auf `o2_r1`), `o2_ping` (2).
""",
    "Observations sur le site o2": "Beobachtungen zum Standort o2",
    """
- préfixe qui résume la zone 1 : @@{range:[0-9a-fA-F:/]+}@@
- LSA qui porte ce résumé dans la zone 0 :
  @@{summary_lsa:>Router-LSA>>>router|Intra-Area-Prefix-LSA>>>intra-area-prefix|Inter-Area-Prefix-LSA>>>inter-area-prefix|Inter-Area-Router-LSA>>>inter-area-router|AS-External-LSA>>>as-external}@@
- ce qu'une zone terminale reçoit à la place des routes externes :
  @@{stub_gets:>une route par défaut>>>default|rien>>>nothing|les routes externes résumées>>>summarized|les routes de la zone 0 seulement>>>backbone}@@
""": """
- Präfix, das die Area 1 zusammenfasst: @@{range:[0-9a-fA-F:/]+}@@
- LSA, die diese Zusammenfassung in der Area 0 trägt:
  @@{summary_lsa:>Router-LSA>>>router|Intra-Area-Prefix-LSA>>>intra-area-prefix|Inter-Area-Prefix-LSA>>>inter-area-prefix|Inter-Area-Router-LSA>>>inter-area-router|AS-External-LSA>>>as-external}@@
- was eine Stub-Area anstelle der externen Routen erhält:
  @@{stub_gets:>eine Default-Route>>>default|nichts>>>nothing|die externen Routen, zusammengefasst>>>summarized|nur die Routen der Area 0>>>backbone}@@
""",
    """
**Indice 1.**

- le préfixe : celui que vous avez donné à `area 1 range`, que `show ipv6 ospf6 route`
  montre sur `o2_r0` ;
- la LSA du résumé : `show ipv6 ospf6 database` sur `o2_r0`, et le tableau des LSA de la section
  @@ref:ospfv3@@ ;
- ce que reçoit la zone terminale : la section @@ref:ospfv3-areas@@, et la table d'`o2_r1`.
""": """
**Hinweis 1.**

- das Präfix: das, was Sie bei `area 1 range` angegeben haben und `show ipv6 ospf6 route`
  auf `o2_r0` zeigt;
- die LSA der Zusammenfassung: `show ipv6 ospf6 database` auf `o2_r0` und die Tabelle der LSAs im
  Abschnitt @@ref:ospfv3@@;
- was die Stub-Area erhält: der Abschnitt @@ref:ospfv3-areas@@ und die Tabelle von `o2_r1`.
""",
    """
**Indice 2.**

- Le préfixe se répond avec sa longueur (`préfixe/longueur`), écrit comme dans la table
  d'`o2_r0`.
- Dans la base de données d'`o2_r0`, la LSA du résumé est émise par l'ABR : son `AdvRouter` est
  `{rid_abr}` et son `Payload` est votre préfixe. Les abréviations de la colonne `Type` sont expliquées
  dans la section @@ref:frr-ospf6@@.
- Pour la zone terminale, comparez la table d'`o2_r1` sans et avec `stub` : cherchez la ligne qui
  disparaît et celle qui arrive.
""": """
**Hinweis 2.**

- Das Präfix gibt man mit seiner Länge an (`Präfix/Länge`), geschrieben wie in der
  Tabelle von `o2_r0`.
- In der Datenbank von `o2_r0` stammt die LSA der Zusammenfassung vom ABR: Ihr `AdvRouter` ist
  `{rid_abr}` und ihr `Payload` ist Ihr Präfix. Die Abkürzungen der Spalte `Type` sind im Abschnitt
  @@ref:frr-ospf6@@ erklärt.
- Vergleichen Sie für die Stub-Area die Tabelle von `o2_r1` ohne und mit `stub`: Suchen Sie die Zeile,
  die verschwindet, und die, die hinzukommt.
""",
    """
**Indice 3.** Sur `o2_r0`, dans `vtysh` :

```
show ipv6 ospf6 route
show ipv6 ospf6 database
```

La ligne `IE` des routes donne le préfixe. Dans la base de données, prenez la ligne qui a ce préfixe
dans sa colonne `Payload`, puis cherchez l'abréviation de sa colonne `Type` dans le tableau de la
section @@ref:frr-ospf6@@.

Sur `o2_r1`, dans `vtysh` :

```
show ipv6 ospf6 route
```

La réponse est la ligne dont le préfixe n'est celui d'aucun réseau du plan d'adressage.
""": """
**Hinweis 3.** Auf `o2_r0`, in `vtysh`:

```
show ipv6 ospf6 route
show ipv6 ospf6 database
```

Die `IE`-Zeile der Routen nennt das Präfix. Nehmen Sie in der Datenbank die Zeile, die dieses Präfix in
ihrer Spalte `Payload` hat, und suchen Sie die Abkürzung ihrer Spalte `Type` in der Tabelle des
Abschnitts @@ref:frr-ospf6@@.

Auf `o2_r1`, in `vtysh`:

```
show ipv6 ospf6 route
```

Die Antwort ist die Zeile, deren Präfix zu keinem Netz des Adressplans gehört.
""",
    """
**Solution.** **`{area1}`** ; une **Inter-Area-Prefix-LSA** émise par `o2_abr` ; une **route par
défaut** (`::/0`).

Évaluation : `o2_q_range` (1) ; pour l'enseignant seulement : `o2_q_summary_lsa`, `o2_q_stub`
(1 chacun).
""": """
**Lösung.** **`{area1}`**; eine von `o2_abr` erzeugte **Inter-Area-Prefix-LSA**; eine
**Default-Route** (`::/0`).

Bewertung: `o2_q_range` (1); nur für die Lehrkraft: `o2_q_summary_lsa`, `o2_q_stub` (je 1).
""",
    "voisinages OSPFv3 Full dans les deux zones": "OSPFv3-Nachbarschaften Full in beiden Areas",
    "o2_abr est un ABR entre les zones 0 et 1": "o2_abr ist ein ABR zwischen den Areas 0 und 1",
    "la zone 1 résumée par le préfixe le plus long qui contient ses trois réseaux": "Area 1 durch das längste Präfix zusammengefasst, das ihre drei Netze enthält",
    "o2_ext annoncé comme route externe": "o2_ext als externe Route angekündigt",
    "zone 1 terminale : une route par défaut, aucune route externe": "Area 1 als Stub-Area: eine Default-Route, keine externe Route",
    "o2_h1 joint o2_srv": "o2_h1 erreicht o2_srv",
    "préfixe du résumé": "Präfix der Zusammenfassung",
    "question de cours sur les zones": "Theoriefrage zu den Areas",
    "Partie 3 — eBGP en IPv6 (site eb)": "Teil 3 — eBGP über IPv6 (Standort eb)",
    "eBGP multiprotocole avec un fournisseur": "Multiprotokoll-eBGP mit einem Provider",
    """
Votre AS {as_eb} (`eb_r1`, le réseau `eb_lan` et l'hôte `eb_h`) a reçu le préfixe `{eb48}`. Son
fournisseur `eb_isp` (AS {as_isp}, déjà configuré) vous attend sur le lien `eb_link` : `eb_r1` y
a l'adresse `{r1_link}`, `eb_isp` l'adresse `{isp_link}`. Derrière lui se trouve le serveur
`eb_srv` (`{srv}`). Sections @@ref:mpbgp@@ et @@ref:ebgp@@.

1. Configurez BGP sur `eb_r1` : AS {as_eb}, router-id `{rid}`, le voisin `eb_isp` activé dans la
   **seule** famille IPv6 unicast, une politique « tout accepter » en entrée et en sortie.
2. Annoncez le préfixe `{eb48}` de votre AS (et lui seul).
3. Vérifiez : `show bgp ipv6 unicast summary`, `show bgp ipv6 unicast`, `ip -6 route`, puis
   `ping eb_srv` depuis `eb_h`.
4. Regardez le détail de la route reçue d'`eb_isp` (`show bgp ipv6 unicast <préfixe>`) : quels
   sont ses prochains sauts ? Lequel est installé dans le noyau ?
""": """
Ihr AS {as_eb} (`eb_r1`, das Netz `eb_lan` und der Host `eb_h`) hat das Präfix `{eb48}` erhalten.
Sein Provider `eb_isp` (AS {as_isp}, bereits konfiguriert) erwartet Sie auf dem Link `eb_link`:
`eb_r1` hat dort die Adresse `{r1_link}`, `eb_isp` die Adresse `{isp_link}`. Hinter ihm befindet
sich der Server `eb_srv` (`{srv}`). Abschnitte @@ref:mpbgp@@ und @@ref:ebgp@@.

1. Konfigurieren Sie BGP auf `eb_r1`: AS {as_eb}, Router-ID `{rid}`, der Nachbar `eb_isp`
   **nur** in der Familie IPv6 unicast aktiviert, eine Policy „alles annehmen“ für die eingehende
   und die ausgehende Richtung.
2. Kündigen Sie das Präfix `{eb48}` Ihres AS an (und nur dieses).
3. Prüfen Sie: `show bgp ipv6 unicast summary`, `show bgp ipv6 unicast`, `ip -6 route`, dann
   `ping eb_srv` von `eb_h` aus.
4. Sehen Sie sich die Einzelheiten der von `eb_isp` empfangenen Route an
   (`show bgp ipv6 unicast <Präfix>`): Welche Next Hops hat sie? Welcher davon wird im Kernel
   installiert?
""",
    """
**Indice 1.** Le bloc `router bgp` d'un voisin IPv6 est à la fin de la section @@ref:mpbgp@@ ; la
politique « tout accepter » et la condition pour qu'un préfixe soit annoncé, dans la section
@@ref:ebgp@@ ; les commandes de contrôle, dans la section @@ref:frr-bgp@@.
""": """
**Hinweis 1.** Der `router bgp`-Block eines IPv6-Nachbarn steht am Ende des Abschnitts @@ref:mpbgp@@;
die Policy „alles akzeptieren“ und die Bedingung, unter der ein Präfix angekündigt wird, im Abschnitt
@@ref:ebgp@@; die Befehle zum Prüfen im Abschnitt @@ref:frr-bgp@@.
""",
    """
**Indice 2.**

- `show bgp ipv6 unicast summary` répond `% No BGP neighbors found` alors que vous avez
  déclaré le voisin : il n'est pas activé dans la famille IPv6 unicast.
- `(Policy)` à la place des nombres de préfixes : la session est établie, mais il manque une route-map,
  en entrée ou en sortie.
- `show bgp ipv6 unicast` montre `{mine}` sans `*>` devant : le préfixe n'est pas dans la table de
  routage, où `eb_r1` n'a qu'un /64 ; `show bgp ipv6 unicast {mine}` le dit aussi (`import-check`).
- `ping eb_srv` répond `Destination unreachable: No route`, envoyé par `eb_r1` : il n'a pas encore reçu
  la route de son fournisseur.
""": """
**Hinweis 2.**

- `show bgp ipv6 unicast summary` antwortet `% No BGP neighbors found`, obwohl Sie den
  Nachbarn deklariert haben: Er ist in der Familie IPv6 unicast nicht aktiviert.
- `(Policy)` anstelle der Präfixzahlen: Die Sitzung steht, aber es fehlt eine Route-Map, eingehend oder
  ausgehend.
- `show bgp ipv6 unicast` zeigt `{mine}` ohne `*>` davor: Das Präfix ist nicht in der Routingtabelle, in
  der `eb_r1` nur ein /64 hat; `show bgp ipv6 unicast {mine}` sagt es ebenfalls (`import-check`).
- `ping eb_srv` antwortet `Destination unreachable: No route`, gesendet von `eb_r1`: Er hat die Route
  seines Providers noch nicht empfangen.
""",
    """
**Indice 3.** Sur `eb_r1`, dans `vtysh`, après `configure terminal` :

```
ipv6 route {mine} blackhole
route-map ALL permit 10
exit
router bgp {as_eb}
 bgp router-id {rid}
 no bgp default ipv4-unicast
 neighbor {isp} remote-as {as_isp}
 address-family ipv6 unicast
  network {mine}
  neighbor {isp} activate
  neighbor {isp} route-map ALL in
  neighbor {isp} route-map ALL out
 exit-address-family
exit
```

puis `end` et `write`. Quelques secondes après, `show bgp ipv6 unicast summary` compte un préfixe reçu,
et `ping eb_srv` répond sur `eb_h`.
""": """
**Hinweis 3.** Auf `eb_r1`, in `vtysh`, nach `configure terminal`:

```
ipv6 route {mine} blackhole
route-map ALL permit 10
exit
router bgp {as_eb}
 bgp router-id {rid}
 no bgp default ipv4-unicast
 neighbor {isp} remote-as {as_isp}
 address-family ipv6 unicast
  network {mine}
  neighbor {isp} activate
  neighbor {isp} route-map ALL in
  neighbor {isp} route-map ALL out
 exit-address-family
exit
```

dann `end` und `write`. Einige Sekunden später zählt `show bgp ipv6 unicast summary` ein empfangenes
Präfix, und `ping eb_srv` bekommt auf `eb_h` eine Antwort.
""",
    """
**Solution.**

{solution}

Sans la route vers le trou noir, le `network` reste `inaccessible, import-check enabled` et
n'est pas annoncé ; sans route-map, la session est `(Policy)`. La route d'`eb_isp` porte deux
prochains sauts : `{isp_link}` (global) et `{isp_ll}` (link-local), et c'est la link-local qui
est installée dans le noyau.

Évaluation : `eb_router_id` (1), `eb_session` (3 : session établie en IPv6 unicast, vue par
`eb_isp`), `eb_policy` (1 : des préfixes reçus, pas de `(Policy)`), `eb_announce` (3 : `eb_isp`
a `{eb48}` avec l'AS_PATH `{as_eb}`), `eb_kernel` (2 : route BGP dans le noyau via une
link-local), `eb_ping` (3).
""": """
**Lösung.**

{solution}

Ohne die Route ins Leere (Blackhole) bleibt das `network` `inaccessible, import-check enabled`
und wird nicht angekündigt; ohne Route-Map ist die Sitzung `(Policy)`. Die Route von `eb_isp`
trägt zwei Next Hops: `{isp_link}` (global) und `{isp_ll}` (Link-Local), und im Kernel wird die
Link-Local-Adresse installiert.

Bewertung: `eb_router_id` (1), `eb_session` (3: Sitzung in IPv6 unicast aufgebaut, von `eb_isp`
gesehen), `eb_policy` (1: Präfixe empfangen, kein `(Policy)`), `eb_announce` (3: `eb_isp` hat
`{eb48}` mit dem AS_PATH `{as_eb}`), `eb_kernel` (2: BGP-Route im Kernel über eine
Link-Local-Adresse), `eb_ping` (3).
""",
    "Observations sur le site eb": "Beobachtungen zum Standort eb",
    """
- AFI / SAFI de la famille IPv6 unicast (sous la forme `AFI/SAFI`) : @@{afi_safi:[0-9 /]+}@@
- attribut BGP qui transporte les préfixes IPv6 :
  @@{attribute:>NEXT_HOP>>>next_hop|MP_REACH_NLRI>>>mp_reach_nlri|AS_PATH>>>as_path|COMMUNITIES>>>communities|ORIGINATOR_ID>>>originator_id}@@
- prochain saut **global** de la route d'`eb_isp` reçue par `eb_r1` : @@{nh_global:[0-9a-zA-Z:%./]+}@@
- prochain saut **link-local** de cette route : @@{nh_ll:[0-9a-zA-Z:%./]+}@@
""": """
- AFI / SAFI der Familie IPv6 unicast (in der Form `AFI/SAFI`): @@{afi_safi:[0-9 /]+}@@
- BGP-Attribut, das die IPv6-Präfixe transportiert:
  @@{attribute:>NEXT_HOP>>>next_hop|MP_REACH_NLRI>>>mp_reach_nlri|AS_PATH>>>as_path|COMMUNITIES>>>communities|ORIGINATOR_ID>>>originator_id}@@
- **globaler** Next Hop der von `eb_r1` empfangenen Route von `eb_isp`: @@{nh_global:[0-9a-zA-Z:%./]+}@@
- **Link-Local**-Next-Hop dieser Route: @@{nh_ll:[0-9a-zA-Z:%./]+}@@
""",
    """
**Indice 1.**

- AFI / SAFI : le tableau des familles de la section @@ref:mpbgp@@ ;
- l'attribut : la même section, sous ce tableau ;
- les deux prochains sauts : `show bgp ipv6 unicast` suivi du préfixe d'`eb_isp`, sur `eb_r1`.
""": """
**Hinweis 1.**

- AFI / SAFI: die Tabelle der Familien im Abschnitt @@ref:mpbgp@@;
- das Attribut: derselbe Abschnitt, unter dieser Tabelle;
- die beiden Next Hops: `show bgp ipv6 unicast`, gefolgt vom Präfix von `eb_isp`, auf `eb_r1`.
""",
    """
**Indice 2.**

- Demandez le détail du préfixe d'`eb_isp`, pas du vôtre : pour un préfixe que `eb_r1`
  annonce lui-même, le prochain saut est `::`.
- Le détail montre deux adresses pour un seul chemin, l'une sous l'autre. Les premiers chiffres disent
  laquelle est link-local : section @@ref:ipv6-routing@@.
- `show bgp ipv6 unicast` sans préfixe et `ip -6 route` n'en montrent qu'une des deux : cela ne suffit
  pas.
- Pour l'attribut, cherchez dans la section ce qui voyage à part pour les familles autres qu'IPv4.
""": """
**Hinweis 2.**

- Lassen Sie sich die Einzelheiten zum Präfix von `eb_isp` zeigen, nicht zu Ihrem: Bei
  einem Präfix, das `eb_r1` selbst ankündigt, ist der Next Hop `::`.
- Die Ausgabe zeigt zwei Adressen für einen einzigen Pfad, untereinander. An den ersten Ziffern erkennt
  man, welche die Link-Local-Adresse ist: Abschnitt @@ref:ipv6-routing@@.
- `show bgp ipv6 unicast` ohne Präfix und `ip -6 route` zeigen nur eine der beiden: Das reicht nicht.
- Suchen Sie für das Attribut in dem Abschnitt, was bei anderen Familien als IPv4 getrennt übertragen
  wird.
""",
    """
**Indice 3.** Sur `eb_r1`, dans `vtysh` :

```
show bgp ipv6 unicast {isp48}
```

Sous l'AS_PATH `{as_isp}`, l'adresse avant `from` est le prochain saut global ; l'adresse entre
parenthèses au début de la ligne suivante est le prochain saut link-local.

Dans la section @@ref:mpbgp@@ : la ligne « IPv6 unicast » du tableau donne les deux nombres, et le
deuxième point de la liste qui le suit nomme l'attribut des préfixes annoncés (pas celui de leurs
retraits).
""": """
**Hinweis 3.** Auf `eb_r1`, in `vtysh`:

```
show bgp ipv6 unicast {isp48}
```

Unter dem AS_PATH `{as_isp}` ist die Adresse vor `from` der globale Next Hop; die Adresse in Klammern am
Anfang der nächsten Zeile ist der Link-Local-Next-Hop.

Im Abschnitt @@ref:mpbgp@@ nennt die Zeile „IPv6 unicast“ der Tabelle die beiden Zahlen, und der zweite
Punkt der Liste darunter nennt das Attribut der angekündigten Präfixe (nicht das ihrer Rücknahmen).
""",
    """
**Solution.** **2/1** ; **MP_REACH_NLRI** (attribut 14) ; **`{nh_global}`** et **`{nh_ll}`**.

Évaluation : `eb_q_afi_safi`, `eb_q_nh_global`, `eb_q_nh_ll` (1 chacun) ; pour l'enseignant
seulement : `eb_q_attribute` (1).
""": """
**Lösung.** **2/1**; **MP_REACH_NLRI** (Attribut 14); **`{nh_global}`** und **`{nh_ll}`**.

Bewertung: `eb_q_afi_safi`, `eb_q_nh_global`, `eb_q_nh_ll` (je 1); nur für die Lehrkraft:
`eb_q_attribute` (1).
""",
    "router-id BGP donné": "vorgegebene BGP-Router-ID",
    "session eBGP établie en IPv6 unicast": "eBGP-Sitzung in IPv6 unicast aufgebaut",
    "politique en place : des préfixes reçus": "Policy gesetzt: Präfixe empfangen",
    "le /48 de l'AS annoncé au fournisseur": "das /48 des AS dem Provider angekündigt",
    "route BGP dans le noyau, via une link-local": "BGP-Route im Kernel, über eine Link-Local-Adresse",
    "eb_h joint eb_srv": "eb_h erreicht eb_srv",
    "AFI / SAFI d'IPv6 unicast": "AFI / SAFI von IPv6 unicast",
    "attribut MP_REACH_NLRI": "Attribut MP_REACH_NLRI",
    "prochain saut global": "globaler Next Hop",
    "Partie 4 — iBGP entre adresses de bouclage (site ib)": "Teil 4 — iBGP zwischen Loopback-Adressen (Standort ib)",
    "iBGP : maillage complet et next-hop-self": "iBGP: Full Mesh und next-hop-self",
    """
L'AS {as_ib} a trois routeurs en ligne : `ib_r1` (bordure, relié au fournisseur `ib_isp`, AS
{as_isp}), `ib_r2` et `ib_r3` (le réseau `ib_lan` et l'hôte `ib_h`). OSPFv3 tourne déjà entre
eux et annonce leurs adresses de bouclage (`ib_r1-lo` `{lo1}`, `ib_r2-lo` `{lo2}`, `ib_r3-lo`
`{lo3}`) ; la session eBGP d'`ib_r1` avec `ib_isp` est en place et annonce `{ib48}`. Pourtant
`ib_h` ne joint pas `ib_srv` (`{srv}`). Section @@ref:ibgp@@.

1. Regardez les tables BGP et les tables de routage des trois routeurs : lequel connaît la
   route vers `ib_srv` ?
2. Montez le **maillage complet** iBGP entre les trois routeurs, **entre leurs adresses de
   bouclage**, en IPv6 unicast seulement (router-id donnés). Regardez sur `ib_r3` la route
   reçue : son prochain saut, est-elle utilisable ?
3. Corrigez avec `next-hop-self` sur `ib_r1`, puis vérifiez `ping ib_srv` depuis `ib_h`.
""": """
Das AS {as_ib} hat drei hintereinander geschaltete Router: `ib_r1` (Border-Router, mit dem Provider
`ib_isp` verbunden, AS {as_isp}), `ib_r2` und `ib_r3` (das Netz `ib_lan` und der Host `ib_h`).
OSPFv3 läuft bereits zwischen ihnen und kündigt ihre Loopback-Adressen an (`ib_r1-lo` `{lo1}`,
`ib_r2-lo` `{lo2}`, `ib_r3-lo` `{lo3}`); die eBGP-Sitzung von `ib_r1` mit `ib_isp` steht und
kündigt `{ib48}` an. Trotzdem erreicht `ib_h` den Server `ib_srv` (`{srv}`) nicht. Abschnitt
@@ref:ibgp@@.

1. Sehen Sie sich die BGP-Tabellen und die Routingtabellen der drei Router an: Welcher kennt die
   Route zu `ib_srv`?
2. Bauen Sie das iBGP-**Full-Mesh** zwischen den drei Routern auf, **zwischen ihren
   Loopback-Adressen**, nur in IPv6 unicast (vorgegebene Router-IDs). Sehen Sie sich auf `ib_r3`
   die empfangene Route an: Welchen Next Hop hat sie, ist sie verwendbar?
3. Korrigieren Sie das mit `next-hop-self` auf `ib_r1` und prüfen Sie dann `ping ib_srv` von
   `ib_h` aus.
""",
    """
**Indice 1.** Les trois règles d'iBGP (maillage, sessions entre adresses de bouclage, prochain saut)
sont dans la section @@ref:ibgp@@ ; l'activation d'un voisin en IPv6, dans la section @@ref:mpbgp@@.
`show running-config` sur `ib_r1` montre ce qui est déjà configuré : gardez-le.
""": """
**Hinweis 1.** Die drei Regeln von iBGP (Vermaschung, Sitzungen zwischen Loopback-Adressen, Next Hop)
stehen im Abschnitt @@ref:ibgp@@; die Aktivierung eines Nachbarn in IPv6 im Abschnitt @@ref:mpbgp@@.
`show running-config` auf `ib_r1` zeigt, was schon konfiguriert ist: Behalten Sie es bei.
""",
    """
**Indice 2.**

- Avant de taper les sessions, `ip -6 route` doit montrer sur chaque routeur les deux
  autres adresses de bouclage : OSPFv3 met environ 45 s au démarrage du projet, et une session ouverte
  trop tôt échoue, puis tarde à réessayer.
- `Active` et `never` dans `show bgp ipv6 unicast summary` : `update-source lo` manque d'un côté, ou
  l'adresse du voisin n'est pas celle de sa boucle.
- `inaccessible` dans `show bgp ipv6 unicast {isp48}` : la route est reçue, mais OSPFv3 ne connaît pas
  son prochain saut.
- `next-hop-self` se met vers **chacun** des deux voisins iBGP d'`ib_r1` : oublié vers `ib_r2`, `ib_r3`
  a une bonne route et `ping` répond pourtant `Destination unreachable: No route`, envoyé par `ib_r2`.
""": """
**Hinweis 2.**

- Bevor Sie die Sitzungen eingeben, muss `ip -6 route` auf jedem Router die beiden
  anderen Loopback-Adressen zeigen: OSPFv3 braucht beim Start des Projekts etwa 45 s, und eine zu früh
  geöffnete Sitzung scheitert und versucht es erst spät erneut.
- `Active` und `never` in `show bgp ipv6 unicast summary`: Auf einer Seite fehlt `update-source lo`,
  oder die Adresse des Nachbarn ist nicht die seiner Loopback.
- `inaccessible` in `show bgp ipv6 unicast {isp48}`: Die Route ist empfangen, aber OSPFv3 kennt ihren
  Next Hop nicht.
- `next-hop-self` gehört zu **jedem** der beiden iBGP-Nachbarn von `ib_r1`: Fehlt es bei `ib_r2`, hat
  `ib_r3` eine gute Route, und trotzdem antwortet `ping` mit `Destination unreachable: No route`,
  gesendet von `ib_r2`.
""",
    """
**Indice 3.** Quand `ip -6 route` montre sur les trois routeurs les adresses de bouclage des deux
autres, dans `vtysh`, après `configure terminal`, sur `ib_r1` :

```
router bgp {asn}
 neighbor {lo2} remote-as {asn}
 neighbor {lo2} update-source lo
 neighbor {lo3} remote-as {asn}
 neighbor {lo3} update-source lo
 address-family ipv6 unicast
  neighbor {lo2} activate
  neighbor {lo3} activate
 exit-address-family
exit
```

sur `ib_r2` :

```
router bgp {asn}
 bgp router-id {rid2}
 no bgp default ipv4-unicast
 neighbor {lo1} remote-as {asn}
 neighbor {lo1} update-source lo
 neighbor {lo3} remote-as {asn}
 neighbor {lo3} update-source lo
 address-family ipv6 unicast
  neighbor {lo1} activate
  neighbor {lo3} activate
 exit-address-family
exit
```

et sur `ib_r3` :

```
router bgp {asn}
 bgp router-id {rid3}
 no bgp default ipv4-unicast
 neighbor {lo1} remote-as {asn}
 neighbor {lo1} update-source lo
 neighbor {lo2} remote-as {asn}
 neighbor {lo2} update-source lo
 address-family ipv6 unicast
  neighbor {lo1} activate
  neighbor {lo2} activate
 exit-address-family
exit
```

puis `end` et `write` sur chacun. Regardez la route reçue sur `ib_r3` (et son prochain saut, demandé à
la question suivante), puis, de la même façon, sur `ib_r1` :

```
router bgp {asn}
 address-family ipv6 unicast
  neighbor {lo2} next-hop-self
  neighbor {lo3} next-hop-self
 exit-address-family
exit
```
""": """
**Hinweis 3.** Sobald `ip -6 route` auf den drei Routern die Loopback-Adressen der beiden anderen zeigt,
in `vtysh`, nach `configure terminal`, auf `ib_r1`:

```
router bgp {asn}
 neighbor {lo2} remote-as {asn}
 neighbor {lo2} update-source lo
 neighbor {lo3} remote-as {asn}
 neighbor {lo3} update-source lo
 address-family ipv6 unicast
  neighbor {lo2} activate
  neighbor {lo3} activate
 exit-address-family
exit
```

auf `ib_r2`:

```
router bgp {asn}
 bgp router-id {rid2}
 no bgp default ipv4-unicast
 neighbor {lo1} remote-as {asn}
 neighbor {lo1} update-source lo
 neighbor {lo3} remote-as {asn}
 neighbor {lo3} update-source lo
 address-family ipv6 unicast
  neighbor {lo1} activate
  neighbor {lo3} activate
 exit-address-family
exit
```

und auf `ib_r3`:

```
router bgp {asn}
 bgp router-id {rid3}
 no bgp default ipv4-unicast
 neighbor {lo1} remote-as {asn}
 neighbor {lo1} update-source lo
 neighbor {lo2} remote-as {asn}
 neighbor {lo2} update-source lo
 address-family ipv6 unicast
  neighbor {lo1} activate
  neighbor {lo2} activate
 exit-address-family
exit
```

dann auf jedem Router `end` und `write`. Sehen Sie sich auf `ib_r3` die empfangene Route an (und ihren
Next Hop, nach dem die nächste Frage fragt), dann auf dieselbe Weise auf `ib_r1`:

```
router bgp {asn}
 address-family ipv6 unicast
  neighbor {lo2} next-hop-self
  neighbor {lo3} next-hop-self
 exit-address-family
exit
```
""",
    """
**Solution.**

{solution}

Sans `next-hop-self`, `ib_r3` reçoit la route de `{isp48}` avec le prochain saut `{nh_before}`
(l'adresse d'`ib_isp` sur `ib_link`, lien qu'OSPFv3 ne connaît pas) : la route est
`inaccessible`. Avec, le prochain saut est la boucle d'`ib_r1` (`{lo1}`), jointe par OSPFv3.
`ib_r2` doit avoir la route aussi : c'est lui qui relaie les paquets d'`ib_r3` vers `ib_r1`.

Évaluation : `ib_session_ib_r1_ib_r2`, `ib_session_ib_r1_ib_r3`, `ib_session_ib_r2_ib_r3`
(1 chacune : session iBGP établie entre les adresses de bouclage, active en IPv6),
`ib_next_hop_self` (3 : sur `ib_r3`, le prochain saut est la boucle d'`ib_r1`), `ib_r2_route`
(2 : route BGP dans le noyau d'`ib_r2`), `ib_ping` (3).
""": """
**Lösung.**

{solution}

Ohne `next-hop-self` empfängt `ib_r3` die Route von `{isp48}` mit dem Next Hop `{nh_before}` (der
Adresse von `ib_isp` auf `ib_link`, einem Link, den OSPFv3 nicht kennt): Die Route ist
`inaccessible`. Mit `next-hop-self` ist der Next Hop die Loopback von `ib_r1` (`{lo1}`), die über
OSPFv3 erreicht wird. `ib_r2` muss die Route ebenfalls haben: Er leitet die Pakete von `ib_r3` zu
`ib_r1` weiter.

Bewertung: `ib_session_ib_r1_ib_r2`, `ib_session_ib_r1_ib_r3`, `ib_session_ib_r2_ib_r3` (je 1:
iBGP-Sitzung zwischen den Loopback-Adressen aufgebaut, in IPv6 aktiv), `ib_next_hop_self` (3: auf
`ib_r3` ist der Next Hop die Loopback von `ib_r1`), `ib_r2_route` (2: BGP-Route im Kernel von
`ib_r2`), `ib_ping` (3).
""",
    "Questions sur le site ib": "Fragen zum Standort ib",
    """
- on monte les sessions iBGP entre adresses de bouclage parce qu'une telle adresse :
  @@{why_loopback:>ne tombe avec aucune interface : la session survit à la panne d'un lien>>>survives_link_failure|accélère l'établissement de la session>>>faster|dispense de la politique de la RFC 8212>>>rfc8212|est imposée par le protocole en iBGP>>>mandatory}@@
- prochain saut de la route d'`ib_isp` vue par `ib_r3` **sans** `next-hop-self` :
  @@{nh_before:[0-9a-zA-Z:%./]+}@@
- `ib_r2`, qui n'a aucun voisin externe, doit parler BGP parce que :
  @@{why_r2:>il est traversé par le trafic vers l'extérieur et OSPFv3 ne transporte pas les routes externes>>>transit_router|il doit annoncer le /48 de l'AS>>>announce|il est le réflecteur de routes de l'AS>>>reflector|la session entre ib_r1 et ib_r3 passe par lui>>>session_path}@@
- nombre de sessions iBGP d'un maillage complet de 10 routeurs : @@{mesh10:[0-9]+}@@
""": """
- Man baut die iBGP-Sitzungen zwischen Loopback-Adressen auf, weil eine solche Adresse:
  @@{why_loopback:>mit keinem Interface ausfällt: Die Sitzung übersteht den Ausfall eines Links>>>survives_link_failure|den Aufbau der Sitzung beschleunigt>>>faster|von der Policy der RFC 8212 befreit>>>rfc8212|vom Protokoll in iBGP vorgeschrieben ist>>>mandatory}@@
- Next Hop der Route von `ib_isp`, wie `ib_r3` sie **ohne** `next-hop-self` sieht:
  @@{nh_before:[0-9a-zA-Z:%./]+}@@
- `ib_r2`, der keinen externen Nachbarn hat, muss BGP sprechen, weil:
  @@{why_r2:>der Verkehr nach außen ihn durchquert und OSPFv3 die externen Routen nicht transportiert>>>transit_router|er das /48 des AS ankündigen muss>>>announce|er der Route Reflector des AS ist>>>reflector|die Sitzung zwischen ib_r1 und ib_r3 über ihn läuft>>>session_path}@@
- Zahl der iBGP-Sitzungen eines Full Mesh aus 10 Routern: @@{mesh10:[0-9]+}@@
""",
    """
**Indice 1.**

- les deux listes et le nombre de sessions : la section @@ref:ibgp@@ ;
- le prochain saut sans `next-hop-self` : le détail de la route (`show bgp ipv6 unicast` suivi du
  préfixe d'`ib_isp`) sur `ib_r3`, avant l'étape 3.
""": """
**Hinweis 1.**

- die beiden Listen und die Zahl der Sitzungen: der Abschnitt @@ref:ibgp@@;
- der Next Hop ohne `next-hop-self`: die Einzelheiten der Route (`show bgp ipv6 unicast`, gefolgt vom
  Präfix von `ib_isp`) auf `ib_r3`, vor Schritt 3.
""",
    """
**Indice 2.**

- `next-hop-self` est déjà en place ? Pas besoin de le retirer : en iBGP, le prochain
  saut est transmis tel quel, et celui qu'aurait `ib_r3` se lit donc sur `ib_r1`, dans le détail de la
  même route. C'est l'adresse globale qui est demandée.
- Pour les deux listes, cherchez dans la section la règle qui parle des adresses de bouclage, puis la
  phrase sur ce que l'IGP transporte : un seul des choix dit la même chose.
- Pour le maillage, une session relie deux routeurs : comptez les paires, chacune une seule fois.
""": """
**Hinweis 2.**

- Ist `next-hop-self` schon gesetzt? Sie müssen es nicht entfernen: In iBGP wird der Next
  Hop unverändert weitergegeben, also liest man den, den `ib_r3` hätte, auf `ib_r1` ab, in den
  Einzelheiten derselben Route. Gefragt ist die globale Adresse.
- Suchen Sie für die beiden Listen in dem Abschnitt die Regel zu den Loopback-Adressen, dann den Satz
  darüber, was das IGP transportiert: Nur eine der Möglichkeiten sagt dasselbe.
- Beim Full Mesh verbindet eine Sitzung zwei Router: Zählen Sie die Paare, jedes nur einmal.
""",
    """
**Indice 3.** Sur `ib_r1`, dans `vtysh` (ou sur `ib_r3`, avant `next-hop-self`) :

```
show bgp ipv6 unicast {isp48}
```

L'adresse à recopier est la première de la ligne qui contient `from`.

Dans la section @@ref:ibgp@@ : la formule du maillage complet est dans la première règle, à calculer
pour n = 10 ; la raison des adresses de bouclage est la première phrase de la deuxième règle ; celle
d'`ib_r2` est la phrase en gras à la fin de la section.
""": """
**Hinweis 3.** Auf `ib_r1`, in `vtysh` (oder auf `ib_r3`, vor `next-hop-self`):

```
show bgp ipv6 unicast {isp48}
```

Die gesuchte Adresse ist die erste der Zeile, die `from` enthält.

Im Abschnitt @@ref:ibgp@@: Die Formel des Full Mesh steht in der ersten Regel, zu berechnen für n = 10;
der Grund für die Loopback-Adressen ist der erste Satz der zweiten Regel; der für `ib_r2` ist der fett
gedruckte Satz am Ende des Abschnitts.
""",
    """
**Solution.** Une adresse de bouclage **ne tombe avec aucune interface** ; **`{nh_before}`** ;
**`ib_r2` est traversé** par le trafic et OSPFv3 ne connaît pas les routes externes ;
10 × 9 / 2 = **45** sessions.

Évaluation : `ib_q_nh_before`, `ib_q_mesh` (1 chacun) ; pour l'enseignant seulement :
`ib_q_why_loopback`, `ib_q_why_r2` (1 chacun).
""": """
**Lösung.** Eine Loopback-Adresse **fällt mit keinem Interface aus**; **`{nh_before}`**;
**`ib_r2` wird** vom Verkehr **durchquert**, und OSPFv3 kennt die externen Routen nicht;
10 × 9 / 2 = **45** Sitzungen.

Bewertung: `ib_q_nh_before`, `ib_q_mesh` (je 1); nur für die Lehrkraft: `ib_q_why_loopback`,
`ib_q_why_r2` (je 1).
""",
    "session iBGP entre adresses de bouclage": "iBGP-Sitzung zwischen Loopback-Adressen",
    "next-hop-self : prochain saut = boucle d'ib_r1": "next-hop-self: Next Hop = Loopback von ib_r1",
    "ib_r2 a la route externe": "ib_r2 hat die externe Route",
    "ib_h joint ib_srv": "ib_h erreicht ib_srv",
    "prochain saut sans next-hop-self": "Next Hop ohne next-hop-self",
    "taille d'un maillage complet": "Größe eines Full Mesh",
    "question de cours sur iBGP": "Theoriefrage zu iBGP",
    "Partie 5 — Politiques BGP (site po)": "Teil 5 — BGP-Policies (Standort po)",
    "Deux fournisseurs : préférences, prepend, transit, bogons": "Zwei Provider: Präferenzen, Prepend, Transit, Bogons",
    """
L'AS {as_po} (`po_r1`, le réseau `po_lan` et l'hôte `po_h`, le préfixe `{po48}`) a deux
fournisseurs : `po_ispa` (ISP A, AS {as_a}) et `po_ispb` (ISP B, AS {as_b}), reliés tous deux à
« l'Internet » `po_inet` (AS {as_inet}, le serveur `po_srv`, le préfixe `{inet48}`). Les sessions
de `po_r1` sont en place, avec quatre route-maps vides qui acceptent tout : `ISPA-IN`,
`ISPA-OUT`, `ISPB-IN` et `ISPB-OUT`. Section @@ref:policies@@.

Objectifs, à atteindre en complétant ces route-maps (et des listes de préfixes) :

1. **Trafic sortant par ISP A** : `po_r1` doit préférer les routes d'ISP A, avec une
   local-preference de {lp}. Aujourd'hui il préfère ISP B pour joindre `{inet48}` : pourquoi ?
2. **Trafic entrant par ISP A** : l'Internet doit joindre `{po48}` par ISP A. Annoncez votre
   préfixe à ISP B avec votre numéro d'AS ajouté **deux fois** de plus (prepend).
3. **Pas de transit** : n'annoncez à chaque fournisseur que `{po48}`. Que fait `po_r1`
   aujourd'hui des routes apprises d'ISP A ?
4. **Bogons** : n'acceptez des fournisseurs que des préfixes de `2000::/3` de longueur au plus
   /48, à l'exception de ceux de `2001:db8::/32`. ISP B vous envoie en ce moment des préfixes qui
   ne passent pas ce filtre : lesquels ?

Après chaque modification : `clear bgp ipv6 unicast * soft`, puis `show bgp ipv6 unicast` et
`show bgp ipv6 unicast neighbors <adresse d'un ISP> advertised-routes`.
""": """
Das AS {as_po} (`po_r1`, das Netz `po_lan` und der Host `po_h`, das Präfix `{po48}`) hat zwei
Provider: `po_ispa` (ISP A, AS {as_a}) und `po_ispb` (ISP B, AS {as_b}), beide mit „dem Internet“
`po_inet` verbunden (AS {as_inet}, der Server `po_srv`, das Präfix `{inet48}`). Die Sitzungen von
`po_r1` stehen, mit vier leeren Route-Maps, die alles annehmen: `ISPA-IN`, `ISPA-OUT`, `ISPB-IN`
und `ISPB-OUT`. Abschnitt @@ref:policies@@.

Ziele, die Sie durch Ergänzen dieser Route-Maps (und mit Präfixlisten) erreichen sollen:

1. **Ausgehender Verkehr über ISP A**: `po_r1` muss die Routen von ISP A bevorzugen, mit einer
   local-preference von {lp}. Derzeit bevorzugt er ISP B, um `{inet48}` zu erreichen: Warum?
2. **Eingehender Verkehr über ISP A**: Das Internet muss `{po48}` über ISP A erreichen. Kündigen
   Sie Ihr Präfix ISP B mit Ihrer AS-Nummer an, die **zweimal** zusätzlich vorangestellt ist
   (Prepend).
3. **Kein Transit**: Kündigen Sie jedem Provider nur `{po48}` an. Was macht `po_r1` derzeit mit
   den von ISP A gelernten Routen?
4. **Bogons**: Nehmen Sie von den Providern nur Präfixe aus `2000::/3` mit einer Länge von
   höchstens /48 an, ausgenommen die aus `2001:db8::/32`. ISP B sendet Ihnen gerade Präfixe, die
   diesen Filter nicht passieren: Welche?

Nach jeder Änderung: `clear bgp ipv6 unicast * soft`, dann `show bgp ipv6 unicast` und
`show bgp ipv6 unicast neighbors <Adresse eines ISP> advertised-routes`.
""",
    """
**Indice 1.** Le choix du meilleur chemin, les leviers dans chaque sens, la syntaxe des listes de
préfixes et celle des route-maps sont dans la section @@ref:policies@@. `show running-config` sur
`po_r1` montre les quatre route-maps, déjà attachées aux voisins : il n'y a rien à changer dans
`router bgp`.
""": """
**Hinweis 1.** Die Wahl des besten Pfades, die Stellschrauben in jeder Richtung, die Syntax der
Präfixlisten und die der Route-Maps stehen im Abschnitt @@ref:policies@@. `show running-config` auf
`po_r1` zeigt die vier Route-Maps, die den Nachbarn schon zugewiesen sind: In `router bgp` ist nichts zu
ändern.
""",
    """
**Indice 2.**

- `match ipv6 address MINE`, sans le mot `prefix-list`, est accepté sans message, mais
  plus aucune route ne correspond : `advertised-routes` devient vide.
- Une ligne `permit 2000::/3` sans `le` n'accepte que ce préfixe exact : le fournisseur passe à 0
  préfixe reçu dans `show bgp ipv6 unicast summary`.
- `2001:db8::/32` est **dans** `2000::/3` : la ligne qui le refuse doit avoir un numéro plus petit, et
  un `le` qui couvre les préfixes plus longs.
- Filtrez **les deux** entrées : ISP A vous transmet aussi des préfixes venus d'ISP B, par l'Internet.
- À la fin, `advertised-routes` vers chaque fournisseur ne montre plus qu'une ligne, et
  `show bgp ipv6 unicast` garde les deux chemins vers le préfixe de l'Internet.
""": """
**Hinweis 2.**

- `match ipv6 address MINE` ohne das Wort `prefix-list` wird ohne Meldung angenommen,
  aber keine Route passt mehr: `advertised-routes` wird leer.
- Eine Zeile `permit 2000::/3` ohne `le` akzeptiert nur genau dieses Präfix: Der Provider fällt in
  `show bgp ipv6 unicast summary` auf 0 empfangene Präfixe.
- `2001:db8::/32` liegt **in** `2000::/3`: Die Zeile, die es ablehnt, braucht eine kleinere Nummer und
  ein `le`, das auch die längeren Präfixe abdeckt.
- Filtern Sie **beide** Eingänge: ISP A gibt Ihnen auch Präfixe weiter, die von ISP B kommen, über das
  Internet.
- Am Ende zeigt `advertised-routes` zu jedem Provider nur noch eine Zeile, und `show bgp ipv6 unicast`
  behält die beiden Pfade zum Präfix des Internets.
""",
    """
**Indice 3.** Sur `po_r1`, dans `vtysh`, après `configure terminal` :

```
ipv6 prefix-list BOGONS seq 5 deny {doc} le 128
ipv6 prefix-list BOGONS seq 10 permit {gua} le {maxlen}
ipv6 prefix-list MINE seq 5 permit {mine}
route-map ISPA-IN permit 10
 match ipv6 address prefix-list BOGONS
 set local-preference {lp}
exit
route-map ISPB-IN permit 10
 match ipv6 address prefix-list BOGONS
exit
route-map ISPA-OUT permit 10
 match ipv6 address prefix-list MINE
exit
route-map ISPB-OUT permit 10
 match ipv6 address prefix-list MINE
 set as-path prepend {asn} {asn}
exit
```

puis `end`, `write`, et toujours dans `vtysh` :

```
clear bgp ipv6 unicast * soft
show bgp ipv6 unicast
show bgp ipv6 unicast neighbors {ispa} advertised-routes
show bgp ipv6 unicast neighbors {ispb} advertised-routes
```
""": """
**Hinweis 3.** Auf `po_r1`, in `vtysh`, nach `configure terminal`:

```
ipv6 prefix-list BOGONS seq 5 deny {doc} le 128
ipv6 prefix-list BOGONS seq 10 permit {gua} le {maxlen}
ipv6 prefix-list MINE seq 5 permit {mine}
route-map ISPA-IN permit 10
 match ipv6 address prefix-list BOGONS
 set local-preference {lp}
exit
route-map ISPB-IN permit 10
 match ipv6 address prefix-list BOGONS
exit
route-map ISPA-OUT permit 10
 match ipv6 address prefix-list MINE
exit
route-map ISPB-OUT permit 10
 match ipv6 address prefix-list MINE
 set as-path prepend {asn} {asn}
exit
```

dann `end`, `write`, und weiterhin in `vtysh`:

```
clear bgp ipv6 unicast * soft
show bgp ipv6 unicast
show bgp ipv6 unicast neighbors {ispa} advertised-routes
show bgp ipv6 unicast neighbors {ispb} advertised-routes
```
""",
    """
**Solution.**

{solution}

ISP A ajoute son AS une fois à toutes ses annonces : sans local-preference, le chemin par ISP B
est plus court. Sans filtre de sortie, `po_r1` réannonce à chaque fournisseur les routes de
l'autre (transit). ISP B envoie `{ula}` (adresses uniques locales), `{doc}` (documentation) et
`{long}` (plus long qu'un /48).

Évaluation : `po_local_pref` (3 : meilleur chemin vers `{inet48}` par ISP A, local-preference
au-dessus de 100), `po_prepend` (3 : `po_inet` passe par ISP A, le chemin par ISP B a l'AS
{as_po} trois fois), `po_no_transit_a`, `po_no_transit_b` (2 chacun : seul `{po48}` est
annoncé), `po_bogons` (3 : aucun des trois préfixes dans la table, `{inet48}` toujours reçu des
deux fournisseurs).
""": """
**Lösung.**

{solution}

ISP A fügt allen seinen Ankündigungen einmal sein AS hinzu: Ohne local-preference ist der Pfad
über ISP B kürzer. Ohne ausgehenden Filter kündigt `po_r1` jedem Provider die Routen des anderen
an (Transit). ISP B sendet `{ula}` (Unique Local Addresses), `{doc}` (Dokumentation) und `{long}`
(länger als ein /48).

Bewertung: `po_local_pref` (3: bester Pfad zu `{inet48}` über ISP A, local-preference über 100),
`po_prepend` (3: `po_inet` geht über ISP A, der Pfad über ISP B enthält das AS {as_po} dreimal),
`po_no_transit_a`, `po_no_transit_b` (je 2: nur `{po48}` wird angekündigt), `po_bogons` (3: keines
der drei Präfixe in der Tabelle, `{inet48}` weiterhin von beiden Providern empfangen).
""",
    "Questions sur le site po": "Fragen zum Standort po",
    """
- critère examiné **en premier** pour départager deux chemins :
  @@{{decision:>la local-preference>>>local_pref|la longueur de l'AS_PATH>>>as_path|le MED>>>med|le router-id>>>router_id}}@@
- AS_PATH de `{po48}` reçu par `po_inet` **par ISP B**, une fois le prepend en place (numéros
  séparés par des espaces) : @@{{path_b:[0-9 ]+}}@@
- on refuse les préfixes plus longs qu'un /48 :
  @@{{why_long:>pour limiter la taille de la table et les détournements par préfixe plus spécifique>>>table_hijack|parce qu'un /64 n'est pas routable>>>not_routable|parce que BGP ne peut pas transporter un /64>>>bgp_limit|pour économiser la bande passante des sessions>>>bandwidth}}@@
- le MED aurait-il pu remplacer le prepend pour attirer le trafic de l'Internet par ISP A ?
  @@{{med:>non : le MED n'est comparé qu'entre chemins venant d'un même AS voisin>>>neighbor_as|oui, il a le même effet>>>same|oui, mais seulement en iBGP>>>ibgp}}@@
""": """
- **zuerst** geprüftes Kriterium, um zwischen zwei Pfaden zu entscheiden:
  @@{{decision:>die local-preference>>>local_pref|die Länge des AS_PATH>>>as_path|der MED>>>med|die Router-ID>>>router_id}}@@
- AS_PATH von `{po48}`, wie `po_inet` es **über ISP B** empfängt, sobald das Prepend gesetzt ist
  (Nummern durch Leerzeichen getrennt): @@{{path_b:[0-9 ]+}}@@
- Man lehnt Präfixe ab, die länger als ein /48 sind:
  @@{{why_long:>um die Größe der Tabelle und Hijacking durch spezifischere Präfixe zu begrenzen>>>table_hijack|weil ein /64 nicht routbar ist>>>not_routable|weil BGP kein /64 transportieren kann>>>bgp_limit|um die Bandbreite der Sitzungen zu sparen>>>bandwidth}}@@
- Hätte der MED das Prepend ersetzen können, um den Verkehr aus dem Internet über ISP A zu ziehen?
  @@{{med:>nein: Der MED wird nur zwischen Pfaden verglichen, die aus demselben Nachbar-AS kommen>>>neighbor_as|ja, er hat dieselbe Wirkung>>>same|ja, aber nur in iBGP>>>ibgp}}@@
""",
    """
**Indice 1.** Tout est dans la section @@ref:policies@@ : le premier critère et le MED, dans la liste
numérotée ; le prepend, dans le paragraphe des leviers ; la longueur des préfixes, dans celui sur ce
qu'on reçoit. `po_inet` n'a pas de terminal : son AS_PATH se construit à la main, avec les numéros d'AS
de la question précédente.
""": """
**Hinweis 1.** Alles steht im Abschnitt @@ref:policies@@: das erste Kriterium und der MED in der
nummerierten Liste; das Prepend im Absatz zu den Stellschrauben; die Länge der Präfixe im Absatz
darüber, was man empfängt. `po_inet` hat kein Terminal: Seinen AS_PATH bildet man von Hand, mit den
AS-Nummern der vorigen Frage.
""",
    """
**Indice 2.**

- Regardez les AS_PATH de `show bgp ipv6 unicast` sur `po_r1` : le voisin qui vient
  d'annoncer la route est à gauche, l'AS d'origine à droite, et les chemins par ISP A montrent à quoi
  ressemble un AS qui s'ajoute plusieurs fois.
- Le premier critère de la liste numérotée ne figure pas toujours parmi les choix : prenez alors le
  premier qui y figure.
- Pour le MED, lisez la condition entre parenthèses dans la liste, et comparez-la aux deux AS par
  lesquels l'Internet reçoit votre préfixe.
""": """
**Hinweis 2.**

- Sehen Sie sich die AS_PATHs von `show bgp ipv6 unicast` auf `po_r1` an: Der Nachbar,
  der die Route zuletzt angekündigt hat, steht links, das Ursprungs-AS rechts, und die Pfade über ISP A
  zeigen, wie ein AS aussieht, das sich mehrmals hinzufügt.
- Das erste Kriterium der nummerierten Liste steht nicht immer zur Auswahl: Nehmen Sie dann das erste,
  das dort vorkommt.
- Lesen Sie zum MED die Bedingung in Klammern in der Liste und vergleichen Sie sie mit den beiden AS,
  über die das Internet Ihr Präfix empfängt.
""",
    """
**Indice 3.** L'AS_PATH reçu par `po_inet` s'écrit de gauche à droite : d'abord le numéro d'AS d'ISP B,
qui le lui annonce ; puis le vôtre, autant de fois que `po_r1` l'a mis, c'est-à-dire une fois comme dans
toute annonce eBGP, plus une fois par numéro de la ligne `set as-path prepend`. Pour voir les autres
AS_PATH, sur `po_r1`, dans `vtysh` :

```
show bgp ipv6 unicast
```

Dans la section @@ref:policies@@ : parcourez la liste numérotée depuis le haut et arrêtez-vous au
premier critère proposé ; lisez la parenthèse du critère MED ; la raison de la limite à /48 est la fin
du paragraphe qui commence par « Filtrer ce qu'on reçoit ».
""": """
**Hinweis 3.** Der von `po_inet` empfangene AS_PATH wird von links nach rechts geschrieben: zuerst die
AS-Nummer von ISP B, der ihn ankündigt; dann Ihre, so oft, wie `po_r1` sie gesetzt hat, also einmal wie
in jeder eBGP-Ankündigung und dazu einmal für jede Nummer der Zeile `set as-path prepend`. Um die
anderen AS_PATHs zu sehen, auf `po_r1`, in `vtysh`:

```
show bgp ipv6 unicast
```

Im Abschnitt @@ref:policies@@: Gehen Sie die nummerierte Liste von oben durch und halten Sie beim ersten
Kriterium an, das zur Auswahl steht; lesen Sie die Klammer beim Kriterium MED; der Grund für die Grenze
bei /48 steht am Ende des Absatzes, der mit „Filtern, was man empfängt“ beginnt.
""",
    """
**Solution.** La **local-preference** (avant la longueur de l'AS_PATH) ; **`{path_b}`** ; pour
**limiter la table et les détournements** ; **non**, le MED ne départage que des chemins venant
d'un même AS voisin.

Évaluation : `po_q_path_b` (2) ; pour l'enseignant seulement : `po_q_decision`, `po_q_why_long`,
`po_q_med` (1 chacun).
""": """
**Lösung.** Die **local-preference** (vor der Länge des AS_PATH); **`{path_b}`**; um **die
Tabelle und Hijacking zu begrenzen**; **nein**, der MED entscheidet nur zwischen Pfaden, die aus
demselben Nachbar-AS kommen.

Bewertung: `po_q_path_b` (2); nur für die Lehrkraft: `po_q_decision`, `po_q_why_long`,
`po_q_med` (je 1).
""",
    "trafic sortant par ISP A (local-preference)": "ausgehender Verkehr über ISP A (local-preference)",
    "trafic entrant par ISP A (prepend vers ISP B)": "eingehender Verkehr über ISP A (Prepend in Richtung ISP B)",
    "seul le préfixe de l'AS est annoncé au fournisseur": "nur das Präfix des AS wird dem Provider angekündigt",
    "bogons et préfixes trop longs refusés": "Bogons und zu lange Präfixe abgelehnt",
    "AS_PATH après le prepend": "AS_PATH nach dem Prepend",
    "question de cours sur les politiques": "Theoriefrage zu den Policies",
    "Partie 6 — Dépannage (site fix)": "Teil 6 — Fehlersuche (Standort fix)",
    "Quatre pannes": "Vier Fehler",
    """
L'AS {as_fix} a deux routeurs reliés par `fix_l12`, avec OSPFv3 entre eux : `fix_r1` (bordure,
relié au fournisseur `fix_isp`, AS {as_isp}) et `fix_r2` (le réseau `fix_lan` et l'hôte `fix_h`).
`fix_r1` annonce une route par défaut dans OSPFv3 et doit annoncer `{fix48}` à `fix_isp`. Tout
est configuré... mais `fix_h` ne joint pas `fix_srv` (`{srv}`).

**Quatre pannes** se cachent sur `fix_r1` et `fix_r2` (rien n'est à corriger sur `fix_isp`).
Trouvez-les et corrigez-les, en gardant les router-id donnés (`fix_r1` : `{rid1}`, `fix_r2` :
`{rid2}`). Les journaux de FRR (`/var/log/frr/frr.log`) et la section @@ref:diagnostic@@
aident ; une panne peut en cacher une autre.
""": """
Das AS {as_fix} hat zwei über `fix_l12` verbundene Router, mit OSPFv3 zwischen ihnen: `fix_r1`
(Border-Router, mit dem Provider `fix_isp` verbunden, AS {as_isp}) und `fix_r2` (das Netz
`fix_lan` und der Host `fix_h`). `fix_r1` kündigt in OSPFv3 eine Default-Route an und muss
`{fix48}` an `fix_isp` ankündigen. Alles ist konfiguriert... aber `fix_h` erreicht `fix_srv`
(`{srv}`) nicht.

**Vier Fehler** verstecken sich auf `fix_r1` und `fix_r2` (auf `fix_isp` ist nichts zu
korrigieren). Finden und beheben Sie sie und behalten Sie dabei die vorgegebenen Router-IDs bei
(`fix_r1`: `{rid1}`, `fix_r2`: `{rid2}`). Die Logs von FRR (`/var/log/frr/frr.log`) und der
Abschnitt @@ref:diagnostic@@ helfen; ein Fehler kann einen anderen verdecken.
""",
    """
**Indice 1.** Le tableau de la section @@ref:diagnostic@@ va du symptôme aux causes. Les commandes qui
montrent un voisinage OSPFv3 sont dans la section @@ref:frr-ospf6@@, celles d'une session BGP dans la
section @@ref:frr-bgp@@, et `ip link` dans la section @@ref:tools@@.
""": """
**Hinweis 1.** Die Tabelle im Abschnitt @@ref:diagnostic@@ führt vom Symptom zu den Ursachen. Die
Befehle, die eine OSPFv3-Nachbarschaft zeigen, stehen im Abschnitt @@ref:frr-ospf6@@, die einer
BGP-Sitzung im Abschnitt @@ref:frr-bgp@@ und `ip link` im Abschnitt @@ref:tools@@.
""",
    """
**Indice 2.**

- Séparez les deux protocoles : OSPFv3 entre `fix_r1` et `fix_r2`, BGP entre `fix_r1` et
  `fix_isp`. Ils se dépannent l'un sans l'autre.
- OSPFv3 : `show ipv6 ospf6 neighbor` est vide et la fin de `/var/log/frr/frr.log` dit pourquoi
  (`Duplicate Router-ID`). Une fois cette panne réparée, le voisin apparaît mais n'arrive pas à `Full` :
  le journal nomme alors la suivante (`MTU mismatch`).
- Un router-id changé attend `clear ipv6 ospf6 process` : FRR le rappelle quand vous le tapez.
- BGP : `show bgp ipv6 unicast summary` ne trouve aucun voisin alors que `show running-config` en a un ;
  `show bgp neighbors` donne la raison à la fin (`No AFI/SAFI activated for peer`).
- Une session établie ne suffit pas : dans `show bgp ipv6 unicast`, votre préfixe doit avoir `*>` devant
  lui.
""": """
**Hinweis 2.**

- Trennen Sie die beiden Protokolle: OSPFv3 zwischen `fix_r1` und `fix_r2`, BGP zwischen
  `fix_r1` und `fix_isp`. Jedes lässt sich ohne das andere reparieren.
- OSPFv3: `show ipv6 ospf6 neighbor` ist leer, und das Ende von `/var/log/frr/frr.log` sagt, warum
  (`Duplicate Router-ID`). Ist dieser Fehler behoben, erscheint der Nachbar, kommt aber nicht bis
  `Full`: Das Log nennt dann den nächsten (`MTU mismatch`).
- Eine geänderte Router-ID wartet auf `clear ipv6 ospf6 process`: FRR erinnert Sie bei der Eingabe
  daran.
- BGP: `show bgp ipv6 unicast summary` findet keinen Nachbarn, obwohl `show running-config` einen hat;
  `show bgp neighbors` nennt am Ende den Grund (`No AFI/SAFI activated for peer`).
- Eine aufgebaute Sitzung genügt nicht: In `show bgp ipv6 unicast` muss vor Ihrem Präfix `*>` stehen.
""",
    """
**Indice 3.** Le MTU de `fix_l12`, dans le shell de `fix_r2` :

```
ip link set dev eth0 mtu 1500
```

Le router-id, toujours sur `fix_r2`, dans `vtysh`, après `configure terminal` :

```
router ospf6
 ospf6 router-id {rid2}
exit
```

puis `end`, `write`, et :

```
clear ipv6 ospf6 process
```

La route du préfixe et l'activation du voisin, sur `fix_r1`, dans `vtysh`, après `configure terminal` :

```
ipv6 route {fix48} blackhole
router bgp {asn}
 address-family ipv6 unicast
  neighbor {isp} activate
 exit-address-family
exit
```

puis `end` et `write`. Une minute après, le voisinage est `Full` et `ping fix_srv` répond sur `fix_h`.
""": """
**Hinweis 3.** Die MTU von `fix_l12`, in der Shell von `fix_r2`:

```
ip link set dev eth0 mtu 1500
```

Die Router-ID, weiterhin auf `fix_r2`, in `vtysh`, nach `configure terminal`:

```
router ospf6
 ospf6 router-id {rid2}
exit
```

dann `end`, `write` und:

```
clear ipv6 ospf6 process
```

Die Route des Präfixes und die Aktivierung des Nachbarn, auf `fix_r1`, in `vtysh`, nach
`configure terminal`:

```
ipv6 route {fix48} blackhole
router bgp {asn}
 address-family ipv6 unicast
  neighbor {isp} activate
 exit-address-family
exit
```

dann `end` und `write`. Eine Minute später ist die Nachbarschaft `Full`, und `ping fix_srv` bekommt auf
`fix_h` eine Antwort.
""",
    """
**Solution.** Sur `fix_r2` : `ip link set dev eth0 mtu 1500` (le MTU était {mtu} : voisinage
bloqué en `ExStart`, `MTU mismatch` dans le journal ; `ipv6 ospf6 mtu-ignore` des deux côtés
marche aussi), puis :

{solution}

et `clear ipv6 ospf6 process` sur `fix_r2` (son router-id était celui d'`fix_r1` : aucun voisin,
`Duplicate Router-ID` dans le journal). Sur `fix_r1`, le voisin n'était activé dans aucune
famille (session `Idle`) et `{fix48}` n'avait pas de route dans la RIB (*import-check*).

Évaluation : `fix_mtu` (2 : MTU égaux, ou `mtu-ignore` des deux côtés), `fix_router_id` (2 :
router-id distincts), `fix_adjacency` (2 : voisinage `Full`), `fix_activate` (3 : `fix_r1` reçoit
les routes de `fix_isp`), `fix_network` (2 : `fix_isp` reçoit `{fix48}`), `fix_ping` (3).
""": """
**Lösung.** Auf `fix_r2`: `ip link set dev eth0 mtu 1500` (die MTU war {mtu}: Nachbarschaft hängt
in `ExStart`, `MTU mismatch` im Log; `ipv6 ospf6 mtu-ignore` auf beiden Seiten funktioniert
auch), dann:

{solution}

und `clear ipv6 ospf6 process` auf `fix_r2` (seine Router-ID war die von `fix_r1`: kein Nachbar,
`Duplicate Router-ID` im Log). Auf `fix_r1` war der Nachbar in keiner Familie aktiviert (Sitzung
`Idle`), und `{fix48}` hatte keine Route in der RIB (*import-check*).

Bewertung: `fix_mtu` (2: gleiche MTUs oder `mtu-ignore` auf beiden Seiten), `fix_router_id` (2:
verschiedene Router-IDs), `fix_adjacency` (2: `Full`-Nachbarschaft), `fix_activate` (3: `fix_r1`
empfängt die Routen von `fix_isp`), `fix_network` (2: `fix_isp` empfängt `{fix48}`), `fix_ping` (3).
""",
    "Symptômes": "Symptome",
    """
- état d'un voisinage OSPFv3 entre deux interfaces de MTU différents :
  @@{mtu_state:>Init>>>init|2-Way>>>twoway|ExStart / Exchange>>>exstart|Loading>>>loading|Full>>>full}@@
- état d'une session BGP dont le voisin n'est activé dans aucune famille :
  @@{not_activated:>Idle>>>idle|Active>>>active|Established, sans préfixe échangé>>>established|OpenConfirm>>>openconfirm}@@
""": """
- Zustand einer OSPFv3-Nachbarschaft zwischen zwei Interfaces mit verschiedenen MTUs:
  @@{mtu_state:>Init>>>init|2-Way>>>twoway|ExStart / Exchange>>>exstart|Loading>>>loading|Full>>>full}@@
- Zustand einer BGP-Sitzung, deren Nachbar in keiner Familie aktiviert ist:
  @@{not_activated:>Idle>>>idle|Active>>>active|Established, ohne ausgetauschte Präfixe>>>established|OpenConfirm>>>openconfirm}@@
""",
    """
**Indice 1.**

- le voisinage : la colonne `State` de `show ipv6 ospf6 neighbor` sur `fix_r1`, tant que
  les MTU diffèrent ;
- la session : la ligne `BGP state` de `show bgp neighbors` sur `fix_r1`, tant que le voisin n'est pas
  activé ;
- déjà réparé ? Les deux symptômes sont dans le tableau de la section @@ref:diagnostic@@.
""": """
**Hinweis 1.**

- die Nachbarschaft: die Spalte `State` von `show ipv6 ospf6 neighbor` auf `fix_r1`,
  solange die MTUs verschieden sind;
- die Sitzung: die Zeile `BGP state` von `show bgp neighbors` auf `fix_r1`, solange der Nachbar nicht
  aktiviert ist;
- schon repariert? Beide Symptome stehen in der Tabelle des Abschnitts @@ref:diagnostic@@.
""",
    """
**Indice 2.**

- Le voisin n'est dans la liste qu'une fois les deux router-id différents : réparez cette
  panne d'abord, et lisez l'état avant de toucher au MTU.
- L'état à lire est celui où le voisinage **reste** : `Twoway` ne dure qu'une quarantaine de secondes,
  le temps de l'élection du DR.
- `show bgp ipv6 unicast summary` ne montre pas un voisin qui n'est activé dans aucune famille : il faut
  `show bgp neighbors`.
""": """
**Hinweis 2.**

- Der Nachbar steht erst in der Liste, wenn die beiden Router-IDs verschieden sind:
  Beheben Sie zuerst diesen Fehler und lesen Sie den Zustand ab, bevor Sie die MTU ändern.
- Gesucht ist der Zustand, in dem die Nachbarschaft **bleibt**: `Twoway` dauert nur etwa vierzig
  Sekunden, bis der DR gewählt ist.
- `show bgp ipv6 unicast summary` zeigt keinen Nachbarn, der in keiner Familie aktiviert ist: Dafür
  braucht man `show bgp neighbors`.
""",
    """
**Indice 3.** Si tout est réparé, remettez une panne à la fois. Le MTU, dans le shell de `fix_r2` :

```
ip link set dev eth0 mtu 1300
vtysh -c "clear ipv6 ospf6 process"
```

Une minute après, lisez la colonne `State` sur `fix_r1` avec `show ipv6 ospf6 neighbor` (le mot avant
`/`), puis réparez sur `fix_r2` :

```
ip link set dev eth0 mtu 1500
```

Le voisin BGP, sur `fix_r1`, dans `vtysh`, après `configure terminal` :

```
router bgp {asn}
 address-family ipv6 unicast
  no neighbor {isp} activate
 exit-address-family
exit
```

puis `end`, et lisez la ligne `BGP state` de :

```
show bgp neighbors {isp}
```

Retapez ensuite le même bloc avec `neighbor {isp} activate`, sans `no`.
""": """
**Hinweis 3.** Wenn alles repariert ist, stellen Sie jeweils einen Fehler wieder her. Die MTU, in der
Shell von `fix_r2`:

```
ip link set dev eth0 mtu 1300
vtysh -c "clear ipv6 ospf6 process"
```

Lesen Sie eine Minute später auf `fix_r1` die Spalte `State` mit `show ipv6 ospf6 neighbor` ab (das Wort
vor `/`) und reparieren Sie dann auf `fix_r2`:

```
ip link set dev eth0 mtu 1500
```

Der BGP-Nachbar, auf `fix_r1`, in `vtysh`, nach `configure terminal`:

```
router bgp {asn}
 address-family ipv6 unicast
  no neighbor {isp} activate
 exit-address-family
exit
```

dann `end`, und lesen Sie die Zeile `BGP state` von:

```
show bgp neighbors {isp}
```

Geben Sie danach denselben Block noch einmal mit `neighbor {isp} activate` ein, ohne `no`.
""",
    """
**Solution.** **ExStart / Exchange** ; **Idle**.

Évaluation, pour l'enseignant seulement : `fix_q_mtu_state`, `fix_q_not_activated` (1 chacun).
""": """
**Lösung.** **ExStart / Exchange**; **Idle**.

Bewertung, nur für die Lehrkraft: `fix_q_mtu_state`, `fix_q_not_activated` (je 1).
""",
    "MTU cohérents sur fix_l12": "konsistente MTUs auf fix_l12",
    "router-id distincts": "verschiedene Router-IDs",
    "voisinage OSPFv3 Full": "OSPFv3-Nachbarschaft Full",
    "fix_r1 reçoit les routes du fournisseur": "fix_r1 empfängt die Routen des Providers",
    "le /48 de l'AS est annoncé": "das /48 des AS wird angekündigt",
    "fix_h joint fix_srv": "fix_h erreicht fix_srv",
    "symptôme d'une panne": "Symptom eines Fehlers",
    "Partie 7 — BGP unnumbered (site un, bonus)": "Teil 7 — BGP unnumbered (Standort un, Bonus)",
    "BGP sans adresse globale (bonus)": "BGP ohne globale Adresse (Bonus)",
    """
`un_r1` (AS {as1}) et `un_r2` (AS {as2}, déjà configuré) sont reliés par `un_link`, un lien
**sans adresse globale** : leurs interfaces n'ont que leur link-local. Chacun a une adresse de
bouclage : `un_r1` `{lo1}`, `un_r2` `{lo2}`. Section @@ref:unnumbered@@.

Configurez sur `un_r1` une session BGP *unnumbered* avec `un_r2` (router-id `{rid}`), en IPv6
unicast, et annoncez l'adresse de bouclage d'`un_r1`. Vérifiez avec
`ping -I {lo1} {lo2}` depuis `un_r1`.
""": """
`un_r1` (AS {as1}) und `un_r2` (AS {as2}, bereits konfiguriert) sind über `un_link` verbunden,
einen Link **ohne globale Adresse**: Ihre Interfaces haben nur ihre Link-Local-Adresse. Jeder der
beiden hat eine Loopback-Adresse: `un_r1` `{lo1}`, `un_r2` `{lo2}`. Abschnitt @@ref:unnumbered@@.

Konfigurieren Sie auf `un_r1` eine *unnumbered* BGP-Sitzung mit `un_r2` (Router-ID `{rid}`), in
IPv6 unicast, und kündigen Sie die Loopback-Adresse von `un_r1` an. Prüfen Sie mit
`ping -I {lo1} {lo2}` von `un_r1` aus.
""",
    """
**Indice 1.** Le bloc à compléter est dans la section @@ref:unnumbered@@ : il lui manque le `network`
et la politique, qui s'écrivent comme pour un voisin désigné par son adresse (sections @@ref:mpbgp@@ et
@@ref:ebgp@@).
""": """
**Hinweis 1.** Der zu ergänzende Block steht im Abschnitt @@ref:unnumbered@@: Ihm fehlen das `network`
und die Policy, die man wie bei einem über seine Adresse bezeichneten Nachbarn schreibt (Abschnitte
@@ref:mpbgp@@ und @@ref:ebgp@@).
""",
    """
**Indice 2.**

- `% Create the peer-group or interface first` : il manque le mot `interface` dans la
  ligne `neighbor eth0`.
- Partout ailleurs, `eth0` prend la place de l'adresse du voisin : `activate` et les deux `route-map`.
- L'adresse de bouclage s'annonce en `/128`, exactement comme elle est sur `lo` : elle est déjà dans la
  table de routage, aucune route vers le trou noir n'est nécessaire.
- Ne donnez aucune adresse globale à `eth0`. Quand la session est établie,
  `show bgp ipv6 unicast summary` montre le voisin `eth0` et un préfixe reçu.
""": """
**Hinweis 2.**

- `% Create the peer-group or interface first`: In der Zeile `neighbor eth0` fehlt das
  Wort `interface`.
- Überall sonst steht `eth0` anstelle der Adresse des Nachbarn: bei `activate` und den beiden
  `route-map`-Zeilen.
- Die Loopback-Adresse wird als `/128` angekündigt, genau wie sie auf `lo` steht: Sie ist schon in der
  Routingtabelle, eine Blackhole-Route ist nicht nötig.
- Geben Sie `eth0` keine globale Adresse. Wenn die Sitzung steht, zeigt `show bgp ipv6 unicast summary`
  den Nachbarn `eth0` und ein empfangenes Präfix.
""",
    """
**Indice 3.** Sur `un_r1`, dans `vtysh`, après `configure terminal` :

```
route-map ALL permit 10
exit
router bgp {asn}
 bgp router-id {rid}
 no bgp default ipv4-unicast
 neighbor eth0 interface remote-as external
 address-family ipv6 unicast
  network {lo1}/128
  neighbor eth0 activate
  neighbor eth0 route-map ALL in
  neighbor eth0 route-map ALL out
 exit-address-family
exit
```

puis `end` et `write`. Quelques secondes après, dans le shell :

```
ping -c 3 -I {lo1} {lo2}
```
""": """
**Hinweis 3.** Auf `un_r1`, in `vtysh`, nach `configure terminal`:

```
route-map ALL permit 10
exit
router bgp {asn}
 bgp router-id {rid}
 no bgp default ipv4-unicast
 neighbor eth0 interface remote-as external
 address-family ipv6 unicast
  network {lo1}/128
  neighbor eth0 activate
  neighbor eth0 route-map ALL in
  neighbor eth0 route-map ALL out
 exit-address-family
exit
```

dann `end` und `write`. Einige Sekunden später in der Shell:

```
ping -c 3 -I {lo1} {lo2}
```
""",
    """
**Solution.**

{solution}

Évaluation (bonus) : `un_session` (1 : session établie avec le voisin `eth0`, sans adresse
globale sur le lien), `un_route` (1 : la boucle d'`un_r2` apprise en BGP, via une link-local),
`un_ping` (1 : ping entre les deux boucles).
""": """
**Lösung.**

{solution}

Bewertung (Bonus): `un_session` (1: Sitzung mit dem Nachbarn `eth0` aufgebaut, ohne globale
Adresse auf dem Link), `un_route` (1: die Loopback von `un_r2` über BGP gelernt, über eine
Link-Local-Adresse), `un_ping` (1: Ping zwischen den beiden Loopbacks).
""",
    "session BGP unnumbered établie": "unnumbered BGP-Sitzung aufgebaut",
    "boucle d'un_r2 apprise en BGP": "Loopback von un_r2 über BGP gelernt",
    "ping entre les boucles": "Ping zwischen den Loopbacks",
    "Partie 8 — Authentification OSPFv3 (site au, bonus)": "Teil 8 — OSPFv3-Authentifizierung (Standort au, Bonus)",
    "Trailer d'authentification (bonus)": "Authentifizierungs-Trailer (Bonus)",
    """
`au_r2` (déjà configuré) fait OSPFv3 dans la zone 0 sur `au_link` et exige le trailer
d'authentification de la RFC 7166 : identifiant de clé **{key_id}**, algorithme
**HMAC-SHA-256**, clé **`{key}`**. Configurez OSPFv3 sur `au_r1` (router-id `{rid}`, zone 0 sur
`eth0`) pour former un voisinage `Full` avec `au_r2`. Que montre `show ipv6 ospf6 neighbor`
avant que l'authentification soit en place ? Section @@ref:ospfv3-auth@@.
""": """
`au_r2` (bereits konfiguriert) betreibt OSPFv3 in der Area 0 auf `au_link` und verlangt den
Authentifizierungs-Trailer von RFC 7166: Schlüsselkennung **{key_id}**, Algorithmus
**HMAC-SHA-256**, Schlüssel **`{key}`**. Konfigurieren Sie OSPFv3 auf `au_r1` (Router-ID `{rid}`,
Area 0 auf `eth0`), um eine `Full`-Nachbarschaft mit `au_r2` zu bilden. Was zeigt
`show ipv6 ospf6 neighbor`, bevor die Authentifizierung eingerichtet ist? Abschnitt
@@ref:ospfv3-auth@@.
""",
    """
**Indice 1.** La ligne `ipv6 ospf6 authentication` est dans la section @@ref:ospfv3-auth@@ ; elle
s'ajoute au bloc de l'interface, à côté de la zone (section @@ref:frr-ospf6@@).
""": """
**Hinweis 1.** Die Zeile `ipv6 ospf6 authentication` steht im Abschnitt @@ref:ospfv3-auth@@; sie kommt
in den Block des Interfaces, neben die Area (Abschnitt @@ref:frr-ospf6@@).
""",
    """
**Indice 2.**

- Le nom de l'algorithme s'écrit `hmac-sha-256` : avec `sha256`, `vtysh` répond
  `% Unknown command` et la ligne n'est pas prise.
- `show ipv6 ospf6 interface eth0` dit où vous en êtes : `Authentication Trailer is disabled`, ou
  `Authentication trailer is enabled with manual key`.
- Si la clé est fausse, rien n'est écrit dans le journal, et le voisin n'apparaît pas : c'est le nombre
  après `Packet drop Rx`, dans la même commande, qui augmente.
- `tcpdump -vni eth0 ip6 proto 89` montre lesquels des *Hello* ont le trailer (`Authentication Trailer`
  parmi leurs options).
""": """
**Hinweis 2.**

- Der Name des Algorithmus lautet `hmac-sha-256`: Bei `sha256` antwortet `vtysh` mit
  `% Unknown command`, und die Zeile wird nicht übernommen.
- `show ipv6 ospf6 interface eth0` sagt, wie weit Sie sind: `Authentication Trailer is disabled` oder
  `Authentication trailer is enabled with manual key`.
- Ist der Schlüssel falsch, steht nichts im Log, und der Nachbar erscheint nicht: Es steigt die Zahl
  nach `Packet drop Rx`, im selben Befehl.
- `tcpdump -vni eth0 ip6 proto 89` zeigt, welche *Hello*-Pakete den Trailer haben
  (`Authentication Trailer` unter ihren Optionen).
""",
    """
**Indice 3.** Sur `au_r1`, dans `vtysh`, après `configure terminal` :

```
router ospf6
 ospf6 router-id {rid}
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 authentication key-id {key_id} hash-algo {algo} key {key}
exit
```

puis `end` et `write`. Une minute après, `show ipv6 ospf6 neighbor` montre `au_r2` en `Full`.
""": """
**Hinweis 3.** Auf `au_r1`, in `vtysh`, nach `configure terminal`:

```
router ospf6
 ospf6 router-id {rid}
exit
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 authentication key-id {key_id} hash-algo {algo} key {key}
exit
```

dann `end` und `write`. Eine Minute später zeigt `show ipv6 ospf6 neighbor` den Nachbarn `au_r2` als
`Full`.
""",
    """
**Solution.**

{solution}

Sans le trailer, la liste des voisins d'`au_r1` reste vide : les *Hello* d'`au_r2`, qui portent le
trailer, arrivent bien (`tcpdump` les montre) mais `au_r1` les ignore, et `au_r2` rejette les siens
(`Packet drop Rx` dans son `show ipv6 ospf6 interface eth0`).

Évaluation (bonus) : `au_adjacency` (2 : voisinage `Full`), `au_auth` (1 : authentification
configurée sur `eth0` d'`au_r1`).
""": """
**Lösung.**

{solution}

Ohne den Trailer bleibt die Nachbarliste von `au_r1` leer: Die *Hello*-Pakete von `au_r2`, die den
Trailer tragen, kommen zwar an (`tcpdump` zeigt sie), aber `au_r1` ignoriert sie, und `au_r2` verwirft
die von `au_r1` (`Packet drop Rx` in seinem `show ipv6 ospf6 interface eth0`).

Bewertung (Bonus): `au_adjacency` (2: `Full`-Nachbarschaft), `au_auth` (1: Authentifizierung auf
`eth0` von `au_r1` konfiguriert).
""",
    "voisinage authentifié Full": "authentifizierte Nachbarschaft Full",
    "trailer d'authentification configuré": "Authentifizierungs-Trailer konfiguriert",
}}
