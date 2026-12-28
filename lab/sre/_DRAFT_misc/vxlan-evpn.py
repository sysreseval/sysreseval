"""VXLAN and EVPN lab with Linux and FRR (bgpd, ospfd, pimd): VXLAN overlays in a data centre, the
EVPN control plane, routing between VNIs.

IPv4 only, the fabric is AS 65000 and its underlay runs OSPF (given).  Five independent sites, one
per part (completing a part gives all its points whatever the others):

- ``static``: three VTEPs around a router; the students create the VXLAN devices and their bridges,
  the head-end replication flood list, and raise the underlay MTU so that 1500-byte packets cross
  without fragmentation;
- ``evpn_l2``: a spine and three leaves with their VXLAN devices given (two VNIs sharing one
  subnet); the students build the iBGP EVPN sessions with the spine as route reflector;
- ``irb``: two leaves and a border leaf with the layer-2 EVPN given; the students add symmetric IRB
  (VRF, L3VNI), a distributed anycast gateway, ARP suppression and type-5 routes (the subnets of
  the leaves, an external network behind the border);
- ``fix``: a layer-2 EVPN shipped with four faults (wrong VNI, no route reflector client on the
  spine, no ``advertise-all-vni``, VXLAN device outside its bridge);
- ``mcast`` (bonus): flood-and-learn VXLAN with a multicast group over a PIM-SM underlay.

The ``vxlan``, ``vrf`` and ``bridge`` modules of the host are loaded by the kernel itself when a
container creates such a device.  Grading reads the VXLAN devices and forwarding databases of the
kernel (lib/vxlan.py), the EVPN json of vtysh (lib/frr.py), the VRF tables, the fragmentation counter
of the underlay router and real pings.  The states ``solve_<part>`` apply the reference solution of
one part, ``final`` all of them.  Texts are French (``tr()``) with their English in ``_TRANSLATIONS``,
identifiers English.
"""
import random
import re
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Dict, List

from SRE import params
from SRE.common import TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks
from net_config import NetConfigEntry, set_net_config_entry
from openvpn import get_ip_addresses_json
from bridging import addresses_of
from frr import (
    evpn_family, evpn_routes, get_bgp_evpn_routes, get_bgp_evpn_summary, get_evpn_vnis, get_frr_running_config,
    get_kernel_routes, get_mroutes,
)
from vxlan import (
    VXLAN_PORT, bridge_cmds, df_ping_cmd, flood_cmds, flood_list, frag_delta, get_bridge_port_flags, get_fdb_all,
    get_frag_creates, get_ip_links, l3vni_cmds, link_address, link_master, normalize_mac, remote_macs, vxlan_cmds,
    vxlan_devices, vxlan_of_vni,
)

default_language = 'fr'
tr = make_tr(default_language)

title = tr("VXLAN et EVPN : réseau overlay d'un data centre", en="VXLAN and EVPN: data centre overlay network")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 120
eval_before_exit = True
record_sessions = False

# ---------------------------------------------------------------------------
# topology
# ---------------------------------------------------------------------------

# Router interfaces in ethN order: the network of each (underlay links first, then the host LANs).
ROUTER_IFACES = {
    'st_r': ['st_u1', 'st_u2', 'st_u3'],
    'st_vtep1': ['st_u1', 'st_lan1'],
    'st_vtep2': ['st_u2', 'st_lan2'],
    'st_vtep3': ['st_u3', 'st_lan3'],
    'l2_spine': ['l2_u1', 'l2_u2', 'l2_u3'],
    'l2_leaf1': ['l2_u1', 'l2_a1_lan'],
    'l2_leaf2': ['l2_u2', 'l2_a2_lan', 'l2_b2_lan'],
    'l2_leaf3': ['l2_u3', 'l2_b3_lan'],
    'irb_spine': ['irb_u1', 'irb_u2', 'irb_u3'],
    'irb_leaf1': ['irb_u1', 'irb_a1_lan'],
    'irb_leaf2': ['irb_u2', 'irb_a2_lan', 'irb_b2_lan'],
    'irb_border': ['irb_u3', 'irb_x'],
    'fix_spine': ['fix_u1', 'fix_u2'],
    'fix_leaf1': ['fix_u1', 'fix_h1_lan'],
    'fix_leaf2': ['fix_u2', 'fix_h2_lan'],
    'mc_r': ['mc_u1', 'mc_u2', 'mc_u3'],
    'mc_vtep1': ['mc_u1', 'mc_lan1'],
    'mc_vtep2': ['mc_u2', 'mc_lan2'],
    'mc_vtep3': ['mc_u3', 'mc_lan3'],
}
# Hosts (one interface, eth0): their LAN, their subnet and the address key of their default
# gateway (None: no default route)
HOSTS = {
    'st_h1': ('st_lan1', 'st_net', None), 'st_h2': ('st_lan2', 'st_net', None), 'st_h3': ('st_lan3', 'st_net', None),
    'l2_a1': ('l2_a1_lan', 'l2_net', None), 'l2_a2': ('l2_a2_lan', 'l2_net', None),
    'l2_b2': ('l2_b2_lan', 'l2_net', None), 'l2_b3': ('l2_b3_lan', 'l2_net', None),
    'irb_a1': ('irb_a1_lan', 'irb_net_a', 'irb_gw_a'), 'irb_a2': ('irb_a2_lan', 'irb_net_a', 'irb_gw_a'),
    'irb_b2': ('irb_b2_lan', 'irb_net_b', 'irb_gw_b'),
    'fix_h1': ('fix_h1_lan', 'fix_net', None), 'fix_h2': ('fix_h2_lan', 'fix_net', None),
    'mc_h1': ('mc_lan1', 'mc_net', None), 'mc_h2': ('mc_lan2', 'mc_net', None), 'mc_h3': ('mc_lan3', 'mc_net', None),
}
# the external router behind the border leaf (a plain machine: an address on irb_x, a dummy
# interface holding the external network, a default route to the border)
EXTERNAL = 'irb_ext'
# underlay links (/30): the first router gets .1, the second .2; irb_x is the link border - external
# router, inside the VRF of the border
LINKS = {
    'st_u1': ('st_r', 'st_vtep1'), 'st_u2': ('st_r', 'st_vtep2'), 'st_u3': ('st_r', 'st_vtep3'),
    'l2_u1': ('l2_spine', 'l2_leaf1'), 'l2_u2': ('l2_spine', 'l2_leaf2'), 'l2_u3': ('l2_spine', 'l2_leaf3'),
    'irb_u1': ('irb_spine', 'irb_leaf1'), 'irb_u2': ('irb_spine', 'irb_leaf2'), 'irb_u3': ('irb_spine', 'irb_border'),
    'irb_x': ('irb_border', EXTERNAL),
    'fix_u1': ('fix_spine', 'fix_leaf1'), 'fix_u2': ('fix_spine', 'fix_leaf2'),
    'mc_u1': ('mc_r', 'mc_vtep1'), 'mc_u2': ('mc_r', 'mc_vtep2'), 'mc_u3': ('mc_r', 'mc_vtep3'),
}
VRF_LINKS = ('irb_x',)
LOOPBACKS = {
    'st_r': 1, 'st_vtep1': 11, 'st_vtep2': 12, 'st_vtep3': 13,
    'l2_spine': 1, 'l2_leaf1': 11, 'l2_leaf2': 12, 'l2_leaf3': 13,
    'irb_spine': 1, 'irb_leaf1': 11, 'irb_leaf2': 12, 'irb_border': 20,
    'fix_spine': 1, 'fix_leaf1': 11, 'fix_leaf2': 12,
    'mc_r': 1, 'mc_vtep1': 11, 'mc_vtep2': 12, 'mc_vtep3': 13,
}
ST_VTEPS = ['st_vtep1', 'st_vtep2', 'st_vtep3']
MC_VTEPS = ['mc_vtep1', 'mc_vtep2', 'mc_vtep3']
SPINES = {'l2': 'l2_spine', 'irb': 'irb_spine', 'fix': 'fix_spine'}
LEAVES = {'l2': ['l2_leaf1', 'l2_leaf2', 'l2_leaf3'], 'irb': ['irb_leaf1', 'irb_leaf2', 'irb_border'],
          'fix': ['fix_leaf1', 'fix_leaf2']}
BGP_ROUTERS = [SPINES[s] for s in SPINES] + [x for s in LEAVES for x in LEAVES[s]]
MACHINES = list(ROUTER_IFACES) + list(HOSTS) + [EXTERNAL]

_TOPOLOGY: Dict[str, Dict[str, int]] = {}
for _r, _nets in ROUTER_IFACES.items():
    for _i, _n in enumerate(_nets):
        _TOPOLOGY.setdefault(_n, {})[_r] = _i
for _h, (_n, _s, _g) in HOSTS.items():
    _TOPOLOGY.setdefault(_n, {})[_h] = 0
_TOPOLOGY.setdefault('irb_x', {})[EXTERNAL] = 0

SITE_COLORS = {'st': 'lightblue', 'l2': 'palegreen', 'irb': 'khaki', 'fix': 'lightsalmon', 'mc': 'lightcyan'}
SITE_NUMBER = {'st': 1, 'l2': 2, 'irb': 3, 'fix': 4, 'mc': 5}
LOOPBACK_OCTET = 15
FABRIC_AS = 65000
VRF = 'TENANT'
VRF_TABLE = 100
MTU_SOLUTION = 1600          # the underlay MTU of the reference solution (>= 1500 + 50)
MC_TTL = 5
CONVERGE_WAIT = 12
OSPF_WAIT = 45               # an MTU change resets the OSPF adjacencies of the interface
CHOICE_SCOPE = params.EXO_EVAL_SCOPE

FRR_DAEMONS = """# /etc/frr/daemons -- généré par le TP{note}
# (zebra, mgmtd, staticd et watchfrr démarrent toujours)
bgpd={bgpd}
ospfd={ospfd}
ospf6d=no
ripd=no
ripngd=no
isisd=no
pimd={pimd}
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


def frr_daemons(router: str) -> str:
    on = {'bgpd': router in BGP_ROUTERS, 'ospfd': True, 'pimd': router == 'mc_r'}
    note = " : " + ", ".join(name for name, value in on.items() if value) + " activés"
    return FRR_DAEMONS.format(note=note, **{k: 'yes' if v else 'no' for k, v in on.items()})


def _subnet(block: IPv4Network, third: int, prefixlen: int = 24) -> IPv4Network:
    return IPv4Network((int(block.network_address) + (third << 8), prefixlen))


def vx(vni: int) -> str:
    """The name of the VXLAN device of *vni* in the given configurations and the solutions."""
    return f"vxlan{vni}"


def br(vni: int) -> str:
    """The name of the bridge of *vni* in the given configurations and the solutions."""
    return f"br{vni}"


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    st_vni: int = 0           # the VNI of each part (random per instance)
    l2_vni_a: int = 0
    l2_vni_b: int = 0
    irb_vni_a: int = 0
    irb_vni_b: int = 0
    irb_l3vni: int = 0
    fix_vni: int = 0
    mc_vni: int = 0
    mc_group: str = ''        # the multicast group of the bonus
    gw_mac: str = ''          # the MAC address of the anycast gateway (part 3)
    fix_no_client: bool = False  # part 4: neither leaf is a route reflector client (False, a project started before: fix_leaf2 is)

    @classmethod
    def generate(cls):
        data = cls()
        (data.st_vni, data.l2_vni_a, data.l2_vni_b, data.irb_vni_a, data.irb_vni_b, data.fix_vni,
         data.mc_vni) = random.sample(range(1000, 10000), 7)
        data.irb_l3vni = random.randint(10000, 16000)
        data.mc_group = f"239.{random.randint(1, 254)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
        data.gw_mac = "02:00:5e:{:02x}:{:02x}:01".format(random.randint(0, 255), random.randint(0, 255))
        data.fix_no_client = True

        data.nets.instance = random_ipv4networks(16, from_network=IPv4Network('10.0.0.0/8'))[0]
        (data.nets.st_net, data.nets.l2_net, data.nets.irb_net_a, data.nets.irb_net_b, data.nets.fix_net,
         data.nets.mc_net) = random_ipv4networks([24] * 6, from_network=IPv4Network('192.168.0.0/16'))
        data.nets.irb_ext_net = random_ipv4networks(24, from_network=IPv4Network('172.16.0.0/12'))[0]
        for site, number in SITE_NUMBER.items():
            base = 16 * number
            for k, net in enumerate(n for n in LINKS if site_of(n) == site):
                block = _subnet(data.nets.instance, base)
                setattr(data.nets, net, IPv4Network((int(block.network_address) + 4 * k, 30)))
            setattr(data.nets, f"{site}_lo", _subnet(data.nets.instance, base + LOOPBACK_OCTET, 24))
        for net, (first, second) in LINKS.items():
            network = getattr(data.nets, net)
            setattr(data.ips, f"{first}_{net}", IPv4Interface((int(network.network_address) + 1, 30)))
            setattr(data.ips, f"{second}_{net}", IPv4Interface((int(network.network_address) + 2, 30)))
        for router, number in LOOPBACKS.items():
            block = getattr(data.nets, f"{site_of(router)}_lo")
            setattr(data.ips, f"{router}_lo", IPv4Interface((int(block.network_address) + number, 32)))
        subnets = sorted({s for _n, s, _g in HOSTS.values()})
        for subnet in subnets:
            network = getattr(data.nets, subnet)
            hosts = [h for h, (_n, s, _g) in HOSTS.items() if s == subnet]
            for host, number in zip(hosts, random.sample(range(10, 250), len(hosts))):
                setattr(data.ips, host, IPv4Interface((int(network.network_address) + number, 24)))
        data.ips.irb_gw_a = IPv4Interface((int(data.nets.irb_net_a.network_address) + 1, 24))
        data.ips.irb_gw_b = IPv4Interface((int(data.nets.irb_net_b.network_address) + 1, 24))
        data.ips.irb_ext_addr = IPv4Interface((int(data.nets.irb_ext_net.network_address) + 1, 24))
        return data

    def leaf_vnis(self, leaf: str) -> List[tuple]:
        """[(vni, host interface)] of the layer-2 VNIs given on a leaf (parts 2, 3, 4)."""
        return {
            'l2_leaf1': [(self.l2_vni_a, 'eth1')],
            'l2_leaf2': [(self.l2_vni_a, 'eth1'), (self.l2_vni_b, 'eth2')],
            'l2_leaf3': [(self.l2_vni_b, 'eth1')],
            'irb_leaf1': [(self.irb_vni_a, 'eth1')],
            'irb_leaf2': [(self.irb_vni_a, 'eth1'), (self.irb_vni_b, 'eth2')],
            'fix_leaf1': [(self.fix_vni, 'eth1')],
            'fix_leaf2': [(self.fix_vni, 'eth1')],
        }.get(leaf, [])


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


def _machine_spec(machine: str) -> dict:
    spec = {'color': SITE_COLORS[site_of(machine)]}
    if machine in ROUTER_IFACES:
        spec['image'] = sre_docker_image("netdev13")
        spec['shape'] = 'box'
    return spec


class NetScheme(NetScheme0):
    _machine_specs = {m: _machine_spec(m) for m in MACHINES}
    # every network joins two machines: a cable, each end sees the other one go down
    _network_specs = {net: {'mode': 'cable'} for net in _TOPOLOGY}
    _topology = _TOPOLOGY

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data

        self.net_config: Dict[str, NetConfigEntry] = {}
        for r, nets in ROUTER_IFACES.items():
            self.net_config[r] = [([getattr(d.ips, f"{r}_{net}")] if net in LINKS else [], []) for net in nets]
        for h, (_net, _subnet, gw) in HOSTS.items():
            routes = [(IPv4Network("0.0.0.0/0"), getattr(d.ips, gw).ip)] if gw else []
            self.net_config[h] = [([getattr(d.ips, h)], routes)]
        self.net_config[EXTERNAL] = [([getattr(d.ips, f"{EXTERNAL}_irb_x")],
                                      [(IPv4Network("0.0.0.0/0"), self.addr('irb_border', 'irb_x'))])]

        lines = []
        for r, nets in ROUTER_IFACES.items():
            first = True
            for i, net in enumerate(nets):
                if net not in LINKS:
                    continue
                names = f"{r}\t{r}-eth{i}" if first else f"{r}-eth{i}"
                first = False
                lines.append(f"{self.addr(r, net)}\t{names}")
        for r in LOOPBACKS:
            lines.append(f"{self.lo(r)}\t{r}-lo")
        for h in HOSTS:
            lines.append(f"{getattr(d.ips, h).ip}\t{h}")
        lines.append(f"{self.addr(EXTERNAL, 'irb_x')}\t{EXTERNAL}")
        self.hosts_content = "\n".join(lines) + "\n"

        self.informations = self._informations()

    # -- addresses ---------------------------------------------------------------

    def addr(self, router: str, net: str) -> IPv4Address:
        return getattr(self.data.ips, f"{router}_{net}").ip

    def lo(self, router: str) -> IPv4Address:
        return getattr(self.data.ips, f"{router}_lo").ip

    def net(self, name: str) -> IPv4Network:
        return getattr(self.data.nets, name)

    def host_ip(self, host: str) -> IPv4Address:
        return getattr(self.data.ips, host).ip

    def rt(self, vni: int) -> str:
        return f"{FABRIC_AS}:{vni}"

    # -- course ------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Overlay et underlay"), tag="overlay")
            + tr("""
Un data centre moderne est une **fabrique IP** : des *leaves* (les commutateurs de bord, qui
reçoivent les serveurs) reliés à des *spines*, tous routés. Ce réseau routé, l'**underlay**, offre de
nombreux chemins de même coût et se passe de spanning tree. Les machines virtuelles et les
conteneurs veulent pourtant souvent partager un réseau de niveau 2 (une même adresse de sous-réseau,
la migration d'une machine d'un serveur à l'autre), et les clients d'un hébergeur veulent leurs
propres réseaux isolés.

On construit donc des réseaux de niveau 2 **virtuels** par-dessus l'underlay : c'est l'**overlay**.
Chaque trame Ethernet est encapsulée dans un paquet IP qui traverse l'underlay. Les équipements qui
encapsulent et décapsulent sont les **VTEP** (*VXLAN Tunnel End Point*) : en général les leaves, ou
l'hyperviseur lui-même.

- un segment de niveau 2 est désigné par un **VNI** (*VXLAN Network Identifier*) de 24 bits : 16
  millions de segments, au lieu des 4094 VLAN de 802.1Q ;
- l'underlay ne connaît que les adresses des VTEP (une interface de bouclage par VTEP, annoncée
  par l'IGP) ; il ignore tout des machines de l'overlay.
""")
            + info_subtitle(tr("L'encapsulation VXLAN"), tag="vxlan-header")
            + tr("""
VXLAN (RFC 7348) transporte la trame Ethernet complète dans un datagramme **UDP**, port de
destination **4789** :

```
| Ethernet ext. | IPv4 ext. | UDP     | VXLAN         | trame Ethernet d'origine     |
| 14 octets     | 20 octets | 8 oct.  | 8 octets      | (en-tête 14 + données)       |
                  VTEP -> VTEP  dport 4789  flags I + VNI
```

- l'en-tête VXLAN (8 octets) porte le drapeau *I* (VNI valide) et le VNI ;
- le **port source UDP** est calculé par un hachage de la trame intérieure : deux flux différents
  prennent des chemins différents dans un underlay à chemins multiples (ECMP) ;
- le surcoût est de **50 octets** (14 + 20 + 8 + 8) : une trame dont le paquet IP fait 1500 octets
  devient un paquet IP de 1550 octets dans l'underlay (section @@ref:mtu@@).

`tcpdump` et `tshark` décodent VXLAN sur le port 4789 : `tcpdump -nei eth0 udp port 4789` montre
l'en-tête extérieur, le VNI puis la trame intérieure.
""")
            + info_subtitle(tr("VXLAN sous Linux"), tag="vxlan-linux")
            + tr("""
Linux réalise un VTEP avec une interface de type `vxlan`, branchée sur un pont (`bridge`) avec les
interfaces des machines du segment :

```
ip link add vxlan100 type vxlan id 100 local 10.0.15.11 dstport 4789
ip link add br100 type bridge
ip link set vxlan100 master br100
ip link set eth1 master br100
ip link set vxlan100 up
ip link set br100 up
ip link set eth1 up
```

- `id` : le VNI ; `local` : l'adresse source des paquets VXLAN (l'interface de bouclage du VTEP) ;
  `dstport 4789` : le port de l'IANA (Linux utilise 8472 par défaut, un reste de l'histoire) ;
- `nolearning` désactive l'apprentissage des adresses MAC dans les paquets reçus (avec EVPN, c'est
  BGP qui les installe) ;
- le VNI d'une interface existante **ne peut pas être changé** : il faut la supprimer et la
  recréer ;
- sans `dev`, l'interface a une MTU de 1500 ; avec `dev eth0`, elle prend celle d'`eth0` moins 50.

| commande | ce qu'elle montre |
|----------|-------------------|
| `ip -d link show vxlan100` | les paramètres : `vxlan id 100 local … dstport 4789 nolearning ttl …` |
| `ip -br link show master br100` | les ports du pont |
| `bridge fdb show dev vxlan100` | la table de l'interface : liste d'inondation (`00:00:00:00:00:00 dst …`) et adresses MAC distantes (`dst` = le VTEP) |
| `bridge fdb show br br100` | toute la table du pont |
""")
            + info_subtitle(tr("Le trafic BUM et l'apprentissage"), tag="bum")
            + tr("""
Un pont doit inonder le trafic **BUM** (*Broadcast, Unknown unicast, Multicast*) : une requête ARP,
une trame vers une adresse MAC qu'il ne connaît pas encore. Un VTEP l'envoie à tous les VTEP qui
portent le même VNI, de deux manières :

- la **réplication en tête de réseau** (*head-end replication*, HER) : le VTEP envoie une copie en
  unicast à chaque VTEP de sa **liste d'inondation**. Sous Linux, cette liste est faite d'entrées
  `00:00:00:00:00:00` de la table de l'interface `vxlan` :

```
bridge fdb append 00:00:00:00:00:00 dev vxlan100 dst 10.0.15.12
bridge fdb append 00:00:00:00:00:00 dev vxlan100 dst 10.0.15.13
```

- un **groupe multicast** par VNI : le VTEP envoie une seule copie au groupe, l'underlay la
  distribue aux VTEP abonnés (section @@ref:mcast-underlay@@).

Dans les deux cas, le VTEP **apprend** l'adresse MAC source des trames qu'il décapsule et l'associe
au VTEP qui les a envoyées (`… dst 10.0.15.12 self`) : les trames suivantes vers cette adresse
partent en unicast vers ce seul VTEP. C'est le modèle *flood and learn* de VXLAN « nu » : il
fonctionne, mais la liste d'inondation est écrite à la main sur chaque VTEP, et toutes les adresses
s'apprennent en inondant. EVPN (section @@ref:evpn@@) remplace les deux par BGP.
""")
            + info_subtitle(tr("La MTU de l'underlay"), tag="mtu")
            + tr("""
Une trame dont le paquet IP fait 1500 octets donne un paquet VXLAN de 1550 octets. Sur des liens à
1500 octets :

- le VTEP refuse d'envoyer un paquet trop grand avec le bit DF : il répond à l'hôte par un ICMP
  *fragmentation needed* (comme un routeur, bien qu'il soit un pont pour l'hôte), et l'hôte garde une
  **PMTU de 1450** pendant une dizaine de minutes (`ip route get <dest>` : `cache … mtu 1450`) ;
- un routeur de l'underlay dont le lien suivant est trop petit **fragmente** le paquet VXLAN (son bit
  DF n'est pas mis) : les fragments sont réassemblés par le VTEP d'arrivée, au prix de performances
  dégradées.

Deux remèdes : **augmenter la MTU de l'underlay** à au moins 1550 sur tous ses liens (les data
centres utilisent 9000, les *jumbo frames*), ou réduire la MTU des hôtes à 1450. Le premier ne
change rien pour les hôtes.

```
ip link set eth0 mtu 1600                  # sur les deux extrémités de chaque lien
ping -M do -s 1472 <dest>                  # un paquet de 1500 octets avec DF
mount -o rw,remount /proc/sys              # sur l'hôte ; sinon, la suivante : Read-only file system
ip route flush cache                       # oublier les PMTU apprises (sur l'hôte)
nstat -az IpFragCreates                    # les fragments créés par un routeur
```

OSPF compare la MTU des deux extrémités d'un lien : tant qu'elles diffèrent, l'adjacence reste
bloquée (état *ExStart*), et changer la MTU d'une interface relance ses adjacences.
""")
            + info_subtitle(tr("EVPN, un plan de contrôle pour VXLAN"), tag="evpn")
            + tr("""
**EVPN** (*Ethernet VPN*, RFC 7432, et RFC 8365 pour VXLAN) annonce par **MP-BGP** ce que VXLAN
devait apprendre en inondant. Les VTEP sont des voisins BGP dans la famille **L2VPN EVPN** (AFI 25 /
SAFI 70) ; chaque route porte un RD, des RT (section @@ref:evpn-rd-rt@@) et la communauté étendue
d'encapsulation VXLAN (`ET:8`). Les types de route :

| type | nom | rôle |
|------|-----|------|
| 1 | *Ethernet Auto-Discovery* | multi-attachement d'un serveur à deux leaves (ESI) |
| 2 | *MAC/IP Advertisement* | une adresse MAC apprise sur un port local, avec son adresse IP si le VTEP la connaît |
| 3 | *Inclusive Multicast Ethernet Tag* | « je porte ce VNI » : construit la liste d'inondation des autres VTEP |
| 4 | *Ethernet Segment* | élection du *designated forwarder* d'un segment multi-attaché |
| 5 | *IP Prefix* | un préfixe IP, pour router entre VNI et vers l'extérieur (section @@ref:type5@@) |

Ce que gagne la fabrique :

- la liste d'inondation de chaque VNI se construit seule (routes de type 3) : ajouter un VTEP ne
  demande de configurer que lui ;
- les adresses MAC distantes sont installées dès leur apprentissage par le leaf local (routes de type
  2), sans inondation : `bridge fdb` les marque `extern_learn` ;
- un leaf qui connaît aussi l'adresse IP d'un hôte peut répondre lui-même aux requêtes ARP (section
  @@ref:arp-suppression@@) et router (section @@ref:irb@@).
""")
            + info_subtitle(tr("RD et RT en EVPN"), tag="evpn-rd-rt")
            + tr("""
Comme pour les VPN BGP/MPLS, chaque VNI a un **RD** (il rend uniques les routes de deux VNI qui
annoncent la même adresse) et des **RT** d'import et d'export (elles décident quel VNI importe une
route). FRR les calcule tout seul :

- **RD automatique** : `adresse-du-routeur:numéro`, où le numéro est un index interne attribué à
  chaque VNI (ni le VNI ni une valeur prévisible) ;
- **RT automatique** : `AS:VNI` ; deux leaves du même AS qui portent le même VNI ont donc la même RT,
  sans rien configurer. Entre deux AS (eBGP), les RT automatiques diffèrent (`65101:100` et
  `65102:100`), et FRR importe tout de même la route : il ne compare que la partie VNI d'une RT
  automatique.

On peut les fixer à la main, VNI par VNI :

```
router bgp 65000
 address-family l2vpn evpn
  vni 100
   rd 10.0.15.11:100
   route-target import 65000:100
   route-target export 65000:100
  exit-vni
```
""")
            + info_subtitle(tr("EVPN avec FRR"), tag="evpn-frr")
            + tr("""
Les interfaces `vxlan` (avec `nolearning`) et leurs ponts existent déjà dans le noyau ; FRR les
découvre. Sur un leaf :

```
configure terminal
router bgp 65000
 bgp router-id 10.0.15.11
 no bgp default ipv4-unicast
 neighbor 10.0.15.1 remote-as 65000
 neighbor 10.0.15.1 update-source lo
 address-family l2vpn evpn
  neighbor 10.0.15.1 activate
  advertise-all-vni
 exit-address-family
exit
end
write
```

- `advertise-all-vni` : annoncer tous les VNI du noyau, et installer dans le noyau ce qu'annoncent
  les autres ; sans lui, BGP échange la famille EVPN mais ignore les VNI ;
- la session part de l'interface de bouclage, que l'IGP de l'underlay annonce.

Les leaves forment des sessions **iBGP** avec les spines. Un routeur iBGP ne transmet pas à un voisin
iBGP ce qu'il a appris d'un autre voisin iBGP : sans maillage complet entre les leaves, le spine doit
être **route reflector**, et chaque leaf son client :

```
router bgp 65000
 bgp router-id 10.0.15.1
 no bgp default ipv4-unicast
 neighbor 10.0.15.11 remote-as 65000
 neighbor 10.0.15.11 update-source lo
 address-family l2vpn evpn
  neighbor 10.0.15.11 activate
  neighbor 10.0.15.11 route-reflector-client
 exit-address-family
exit
```

Le spine ne porte aucun VNI et n'est pas un VTEP : il ne fait que refléter les routes ; les paquets
VXLAN le traversent comme n'importe quel paquet IP.

| commande | ce qu'elle montre |
|----------|-------------------|
| `show bgp l2vpn evpn summary` | les sessions EVPN |
| `show bgp l2vpn evpn route` | la table EVPN, rangée par RD (`[2]:…:[MAC]`, `[3]:…:[VTEP]`, `[5]:…:[préfixe]`) |
| `show bgp l2vpn evpn route type macip` / `multicast` / `prefix` | les routes d'un type |
| `show bgp l2vpn evpn vni` | les VNI de BGP : RD, RT d'import et d'export |
| `show evpn vni` / `show evpn vni detail` | les VNI de zebra et leurs VTEP distants |
| `show evpn mac vni all` | les adresses MAC locales et distantes |
""")
            + info_subtitle(tr("La suppression ARP"), tag="arp-suppression")
            + tr("""
Une route de type 2 peut porter, avec l'adresse MAC, l'**adresse IP** de l'hôte : le leaf l'apprend
dans sa table ARP, quand il a une adresse dans le sous-réseau (une SVI, section @@ref:irb@@). Les
autres leaves connaissent alors le couple IP / MAC de chaque hôte distant, et peuvent **répondre
eux-mêmes** aux requêtes ARP de leurs hôtes au lieu de les inonder dans toute la fabrique :

```
ip link set vxlan100 type bridge_slave neigh_suppress on
bridge -d link show dev vxlan100              # … neigh_suppress on …
show evpn arp-cache vni all                   # (vtysh) les couples IP / MAC connus
```

Le couple IP / MAC d'un hôte suit l'état de la table ARP du leaf : quand l'entrée vieillit (`STALE`),
FRR la marque *inactive* et retire la route MAC/IP correspondante.
""")
            + info_subtitle(tr("Router entre VNI : l'IRB"), tag="irb")
            + tr("""
Pour router entre deux VNI (deux sous-réseaux), le leaf donne une adresse au pont du VNI : c'est la
**SVI** (*Switched Virtual Interface*), passerelle des hôtes du segment. On parle d'**IRB**
(*Integrated Routing and Bridging*). Deux modèles :

- **IRB asymétrique** : le leaf d'entrée route vers le sous-réseau de destination, puis **pont** la
  trame dans le VNI de destination. Chaque leaf doit porter **tous** les VNI de tous les
  sous-réseaux, et apprendre toutes les adresses ;
- **IRB symétrique** : le leaf d'entrée route le paquet vers le **leaf de sortie**, dans un VNI de
  routage propre à la VRF, le **L3VNI** ; le leaf de sortie route une seconde fois vers l'hôte. Chaque
  leaf ne porte que les VNI de ses hôtes, plus le L3VNI.

En IRB symétrique, les sous-réseaux d'un client forment une **VRF** ; le L3VNI est le VNI de cette
VRF entre les VTEP. Chaque VTEP a une **adresse MAC de routeur** (*router MAC*), annoncée dans la
communauté étendue `Rmac` de ses routes ; la trame intérieure d'un paquet routé va de la *router
MAC* du leaf d'entrée à celle du leaf de sortie. Une route de type 2 MAC/IP porte alors **deux VNI**
(celui du segment, puis le L3VNI) et deux RT.
""")
            + info_subtitle(tr("La passerelle anycast distribuée"), tag="anycast-gw")
            + tr("""
Un hôte peut être branché sur n'importe quel leaf, et migrer d'un leaf à l'autre. Pour qu'il garde
sa passerelle, **tous les leaves** qui portent un VNI donnent à sa SVI la **même adresse IP et la
même adresse MAC** : chaque hôte trouve sa passerelle sur son propre leaf, le trafic routé ne
traverse jamais la fabrique pour atteindre une passerelle lointaine, et une migration ne change rien
pour l'hôte.

```
ip link set br100 address 02:00:5e:00:00:01      # la même sur tous les leaves
ip addr add 192.168.10.1/24 dev br100            # la même sur tous les leaves
```

Ces adresses ne sont jamais annoncées comme des hôtes : chaque leaf les considère comme locales.
""")
            + info_subtitle(tr("IRB symétrique sous Linux et FRR"), tag="irb-linux")
            + tr("""
Le noyau d'abord, sur chaque leaf :

```
ip link add TENANT type vrf table 100            # la VRF
ip link set TENANT up
ip link add vxlan4000 type vxlan id 4000 local 10.0.15.11 dstport 4789 nolearning
ip link add br4000 type bridge                   # le L3VNI : interface vxlan + pont, dans la VRF
ip link set br4000 master TENANT
ip link set vxlan4000 master br4000
ip link set vxlan4000 up
ip link set br4000 up
ip link set br100 master TENANT                  # la SVI du VNI 100 dans la VRF
```

Puis FRR, qui associe le L3VNI à la VRF :

```
configure terminal
vrf TENANT
 vni 4000
exit-vrf
end
write
```

Le pont du L3VNI n'a pas d'adresse. Les routes des hôtes distants apparaissent dans la table de la
VRF sous la forme `192.168.20.15 via 10.0.15.12 dev br4000 onlink` : le prochain saut est le VTEP de
sortie, joint par une entrée de voisinage vers sa *router MAC*.

| commande | ce qu'elle montre |
|----------|-------------------|
| `show evpn vni` | le L3VNI (type `L3`) et sa VRF |
| `show vrf vni` | la VRF, son L3VNI et sa *router MAC* |
| `show evpn rmac vni all` | les *router MAC* des VTEP distants |
| `ip route show vrf TENANT`, `ip neigh show vrf TENANT` | ce que le noyau en a fait |
""")
            + info_subtitle(tr("Les routes de type 5"), tag="type5")
            + tr("""
Les routes de type 2 ne décrivent que les hôtes que les leaves ont **déjà vus**. Deux cas ont besoin
de préfixes :

- un **hôte silencieux** : tant qu'il n'a rien émis, aucun leaf ne connaît son adresse et aucune
  route /32 ne mène à lui ; si le leaf d'entrée ne porte pas son VNI, il ne peut même pas le chercher
  par ARP. Chaque leaf annonce donc aussi ses **sous-réseaux** ; le leaf qui les porte fera la
  résolution ARP lui-même ;
- les **réseaux extérieurs** à la fabrique, connus d'un *border leaf* par une route statique ou un
  protocole de routage.

Une route de **type 5** annonce un préfixe d'une VRF, avec le L3VNI et la *router MAC* du VTEP qui
l'annonce. Avec FRR, dans l'instance BGP de la VRF :

```
configure terminal
router bgp 65000 vrf TENANT
 bgp router-id 10.0.15.11
 address-family ipv4 unicast
  redistribute connected               # ou redistribute static, des sessions...
 exit-address-family
 address-family l2vpn evpn
  advertise ipv4 unicast
 exit-address-family
exit
end
write
```

L'instance BGP de la VRF n'est pas nécessaire à l'IRB symétrique (les routes de type 2 suffisent) ;
elle l'est pour annoncer des routes de type 5.
""")
            + info_subtitle(tr("Un underlay multicast"), tag="mcast-underlay")
            + tr("""
Au lieu d'une liste d'inondation, chaque VNI peut utiliser un **groupe multicast** : le VTEP envoie
le trafic BUM au groupe, et rejoint ce groupe (IGMP) pour recevoir celui des autres. L'underlay doit
router le multicast, en général avec **PIM-SM** (RP statique, arbre partagé puis arbre des sources) :

```
ip link add vxlan500 type vxlan id 500 group 239.1.1.5 dev eth0 ttl 5 dstport 4789
```

- `group` exige `dev` : l'interface par laquelle le VTEP rejoint le groupe et l'envoie ;
- le **TTL par défaut d'un paquet VXLAN multicast est 1** : il ne franchirait aucun routeur ; `ttl`
  le fixe ;
- un routeur PIM ne prend en charge (enregistrement auprès du RP) que les sources **directement
  connectées** : sans `local`, le VTEP utilise l'adresse de `dev`, sur le lien du routeur. Un VTEP
  qui envoie depuis son interface de bouclage doit faire tourner PIM lui-même.

Les adresses MAC distantes s'apprennent toujours dans les paquets reçus (*flood and learn*) : le
multicast ne remplace que la liste d'inondation. EVPN peut aussi s'en servir pour son trafic BUM
(au lieu de la réplication en tête de réseau).

Sur le routeur (FRR) :

```
configure terminal
ip pim rp 10.0.15.1 239.0.0.0/8
interface lo
 ip pim
exit
interface eth0
 ip pim
 ip igmp
exit
end
write
```

`show ip igmp groups` montre les VTEP abonnés, `show ip mroute` l'entrée `(*,G)` puis une entrée
`(S,G)` par VTEP qui émet.
""")
            + info_subtitle(tr("Dépannage d'une fabrique EVPN"), tag="evpn-debug")
            + tr("""
Le chemin d'une adresse MAC d'un leaf à l'autre, étape par étape :

1. l'interface `vxlan` a-t-elle le bon VNI (`ip -d link show`), est-elle dans le pont du segment,
   avec l'interface de l'hôte (`ip -br link show master brX`) ?
2. la session EVPN du leaf est-elle établie **et activée** dans la famille L2VPN EVPN, le leaf
   annonce-t-il ses VNI (`advertise-all-vni`, `show bgp l2vpn evpn vni`) ?
3. le spine reflète-t-il les routes (`route-reflector-client` pour chaque leaf) ?
4. l'autre leaf a-t-il reçu la route de type 3 du VNI, et le VTEP est-il dans sa liste d'inondation
   (`show evpn vni detail`, `bridge fdb show dev vxlanX`) ?
5. l'adresse MAC de l'hôte est-elle apprise localement, puis annoncée en type 2 (`show evpn mac vni
   all`) ?

| symptôme | cause probable |
|----------|----------------|
| `show bgp l2vpn evpn summary` vide | voisin non activé dans la famille EVPN |
| la session est établie, aucune route de VNI | pas d'`advertise-all-vni` |
| le spine a les routes de deux leaves, aucun des deux n'a celles de l'autre | ni l'un ni l'autre n'est client du route reflector |
| les routes arrivent mais ne sont pas importées | VNI ou RT différents d'un leaf à l'autre |
| les VTEP se connaissent, l'hôte local n'est pas appris | interface `vxlan` ou de l'hôte hors du pont |
| les petits paquets passent, pas les gros | MTU de l'underlay trop petite |
""")
        )

    # -- FRR configuration ---------------------------------------------------------

    def _ospf_lines(self, router: str) -> List[str]:
        lines = ["router ospf", f" ospf router-id {self.lo(router)}", "exit", "!"]
        for i, net in enumerate(ROUTER_IFACES[router]):
            if net in LINKS and net not in VRF_LINKS:
                lines += [f"interface eth{i}", " ip ospf area 0", " ip ospf network point-to-point", "exit", "!"]
        return lines + ["interface lo", " ip ospf area 0", "exit", "!"]

    def evpn_leaf_lines(self, leaf: str, advertise: bool = True) -> List[str]:
        """The iBGP EVPN session of a leaf with the spine of its site."""
        spine = self.lo(SPINES[site_of(leaf)])
        lines = [f"router bgp {FABRIC_AS}", f" bgp router-id {self.lo(leaf)}", " no bgp default ipv4-unicast",
                 f" neighbor {spine} remote-as {FABRIC_AS}", f" neighbor {spine} update-source lo", " !",
                 " address-family l2vpn evpn", f"  neighbor {spine} activate"]
        if advertise:
            lines.append("  advertise-all-vni")
        return lines + [" exit-address-family", "exit", "!"]

    def evpn_spine_lines(self, site: str, rr_clients: List[str] = None) -> List[str]:
        """The spine of a site: iBGP EVPN with every leaf, route reflector for *rr_clients* (all
        the leaves by default)."""
        spine = SPINES[site]
        leaves = LEAVES[site]
        clients = leaves if rr_clients is None else rr_clients
        lines = [f"router bgp {FABRIC_AS}", f" bgp router-id {self.lo(spine)}", " no bgp default ipv4-unicast"]
        for leaf in leaves:
            lines += [f" neighbor {self.lo(leaf)} remote-as {FABRIC_AS}", f" neighbor {self.lo(leaf)} update-source lo"]
        lines += [" !", " address-family l2vpn evpn"]
        for leaf in leaves:
            lines.append(f"  neighbor {self.lo(leaf)} activate")
            if leaf in clients:
                lines.append(f"  neighbor {self.lo(leaf)} route-reflector-client")
        return lines + [" exit-address-family", "exit", "!"]

    def vrf_vni_lines(self, static: bool = False) -> List[str]:
        """``vrf TENANT`` / `` vni L3VNI`` (+ the static route of the border to the external network)."""
        lines = [f"vrf {VRF}", f" vni {self.data.irb_l3vni}"]
        if static:
            lines.append(f" ip route {self.net('irb_ext_net')} {self.addr(EXTERNAL, 'irb_x')}")
        return lines + ["exit-vrf", "!"]

    def vrf_bgp_lines(self, router: str, redistribute: str) -> List[str]:
        """The BGP instance of the VRF: type-5 routes of what *redistribute* puts in its table."""
        return [f"router bgp {FABRIC_AS} vrf {VRF}", f" bgp router-id {self.lo(router)}", " !",
                " address-family ipv4 unicast", f"  redistribute {redistribute}", " exit-address-family", " !",
                " address-family l2vpn evpn", "  advertise ipv4 unicast", " exit-address-family", "exit", "!"]

    def _frr_conf(self, router: str) -> str:
        lines = ["!", "! FRRouting configuration file (initial state generated by the lab)", "!",
                 "frr defaults traditional", "log file /var/log/frr/frr.log", "!"]
        if router == 'irb_border':
            lines += self.vrf_vni_lines(static=True)
        lines += self._ospf_lines(router)
        if router == 'irb_spine':
            lines += self.evpn_spine_lines('irb')
        elif router in LEAVES['irb']:
            lines += self.evpn_leaf_lines(router)
        elif router == 'fix_spine':
            # fault 2: no route reflector client (a single one is enough for the spine to reflect the
            # routes of both leaves)
            lines += self.evpn_spine_lines('fix', rr_clients=[] if self.data.fix_no_client else ['fix_leaf2'])
        elif router in LEAVES['fix']:
            # fault 3: no advertise-all-vni on fix_leaf2
            lines += self.evpn_leaf_lines(router, advertise=(router != 'fix_leaf2'))
        return "\n".join(lines) + "\n"

    def _vtysh(self, machine: str, *cmds: str, step: int = 1, allow_error: bool = False):
        args = " ".join(f'-c "{c}"' for c in ("configure terminal", *cmds, "end", "write"))
        self.cmd(machine, f"vtysh {args}", step=step, allow_error=allow_error)

    @staticmethod
    def _flat(lines: List[str]) -> List[str]:
        """vtysh commands from configuration lines (indentation, ``!`` and blank lines dropped)."""
        return [x.strip() for x in lines if x.strip() and x.strip() != '!']

    def wait_route_cmd(self, dest, seconds: int = 60) -> str:
        """Wait until the kernel has a route to *dest* through a gateway (the IGP has converged): an
        iBGP session configured before retries only after its connect timer."""
        return (f"i=0; while ! ip route get {dest} 2>/dev/null | grep -q ' via ' && [ $i -lt {seconds} ]; "
                f"do sleep 1; i=$((i+1)); done")

    # -- reference solutions -------------------------------------------------------

    def solution_static(self) -> Dict[str, Dict[str, List[str]]]:
        d = self.data
        vni = d.st_vni
        result = {}
        for v in ST_VTEPS:
            others = [self.lo(o) for o in ST_VTEPS if o != v]
            sh = (vxlan_cmds(vx(vni), vni, local=self.lo(v)) + bridge_cmds(br(vni), ['eth1', vx(vni)])
                  + flood_cmds(vx(vni), others) + [f"ip link set eth0 mtu {MTU_SOLUTION}"])
            result[v] = {'sh': sh, 'vtysh': []}
        result['st_r'] = {'sh': [f"ip link set eth{i} mtu {MTU_SOLUTION}" for i in range(3)], 'vtysh': []}
        return result

    def solution_l2(self) -> Dict[str, List[str]]:
        result = {'l2_spine': self._flat(self.evpn_spine_lines('l2'))}
        for leaf in LEAVES['l2']:
            result[leaf] = self._flat(self.evpn_leaf_lines(leaf))
        return result

    def solution_irb(self) -> Dict[str, Dict[str, List[str]]]:
        d = self.data
        result = {}
        gateways = {d.irb_vni_a: d.ips.irb_gw_a, d.irb_vni_b: d.ips.irb_gw_b}
        for leaf in ('irb_leaf1', 'irb_leaf2'):
            sh = l3vni_cmds(VRF, VRF_TABLE, d.irb_l3vni, self.lo(leaf), vxlan=vx(d.irb_l3vni), bridge=br(d.irb_l3vni))
            for vni, _ifname in d.leaf_vnis(leaf):
                sh += [f"ip link set {br(vni)} address {d.gw_mac}", f"ip addr add {gateways[vni]} dev {br(vni)}",
                       f"ip link set {br(vni)} master {VRF}",
                       f"ip link set {vx(vni)} type bridge_slave neigh_suppress on"]
            vtysh = self._flat(self.vrf_vni_lines()) + self._flat(self.vrf_bgp_lines(leaf, 'connected'))
            result[leaf] = {'sh': sh, 'vtysh': vtysh}
        result['irb_border'] = {'sh': [], 'vtysh': self._flat(self.vrf_bgp_lines('irb_border', 'static'))}
        return result

    def solution_fix(self) -> Dict[str, Dict[str, List[str]]]:
        v = self.data.fix_vni
        return {
            'fix_spine': {'sh': [], 'vtysh': [f"router bgp {FABRIC_AS}", "address-family l2vpn evpn",
                                              *(f"neighbor {self.lo(leaf)} route-reflector-client"
                                                for leaf in LEAVES['fix']),
                                              "exit-address-family", "exit"]},
            'fix_leaf1': {'sh': [f"ip link set {vx(v)} master {br(v)}"], 'vtysh': []},
            'fix_leaf2': {'sh': [f"ip link del {vx(v)}"] + vxlan_cmds(vx(v), v, local=self.lo('fix_leaf2'), learning=False)
                          + [f"ip link set {vx(v)} master {br(v)}"],
                          'vtysh': [f"router bgp {FABRIC_AS}", "address-family l2vpn evpn", "advertise-all-vni",
                                    "exit-address-family", "exit"]},
        }

    def solution_mcast(self) -> Dict[str, Dict[str, List[str]]]:
        d = self.data
        v = d.mc_vni
        result = {m: {'sh': vxlan_cmds(vx(v), v, group=d.mc_group, dev='eth0', ttl=MC_TTL)
                      + [f"ip link set {vx(v)} master {br(v)}"], 'vtysh': []} for m in MC_VTEPS}
        vtysh = [f"ip pim rp {self.lo('mc_r')} 239.0.0.0/8", "interface lo", "ip pim", "exit"]
        for i in range(3):
            vtysh += [f"interface eth{i}", "ip pim", "ip igmp", "exit"]
        result['mc_r'] = {'sh': [], 'vtysh': vtysh}
        return result

    # -- applying the solutions ----------------------------------------------------

    def _apply_mixed(self, solution: Dict[str, Dict[str, List[str]]], step: int = 1):
        for r, parts in solution.items():
            for c in parts['sh']:
                self.cmd(r, c, step=step)
            if parts['vtysh']:
                self._vtysh(r, *parts['vtysh'], step=step)

    def _apply_l2(self, step: int = 1):
        for r, cmds in self.solution_l2().items():
            target = SPINES['l2'] if r != 'l2_spine' else 'l2_leaf1'
            self.cmd(r, self.wait_route_cmd(self.lo(target)), step=step, timeout=90)
            self._vtysh(r, *cmds, step=step)

    def _apply_static(self, step: int = 1):
        self._apply_mixed(self.solution_static(), step=step)

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in self.get_machine_names():
            self.file(m, "/etc/hosts", f"127.0.0.1\tlocalhost\n127.0.1.1\t{m}\n" + self.hosts_content)
        for r in LOOPBACKS:
            self.cmd(r, f"ip addr add {getattr(d.ips, f'{r}_lo')} dev lo")
        # the layer-2 VNIs given on the leaves of parts 2 and 3
        for leaf in LEAVES['l2'] + ['irb_leaf1', 'irb_leaf2']:
            for vni, ifname in d.leaf_vnis(leaf):
                for c in vxlan_cmds(vx(vni), vni, local=self.lo(leaf), learning=False) + bridge_cmds(br(vni), [ifname, vx(vni)]):
                    self.cmd(leaf, c)
        # the border leaf: VRF, L3VNI and the link to the external router in the VRF
        for c in l3vni_cmds(VRF, VRF_TABLE, d.irb_l3vni, self.lo('irb_border'), vxlan=vx(d.irb_l3vni),
                            bridge=br(d.irb_l3vni)) + [f"ip link set eth1 master {VRF}"]:
            self.cmd('irb_border', c)
        for c in ("ip link add ext0 type dummy", f"ip addr add {d.ips.irb_ext_addr} dev ext0", "ip link set ext0 up"):
            self.cmd(EXTERNAL, c)
        # part 4: fix_leaf1's VXLAN device outside the bridge (fault 4), fix_leaf2's with the wrong
        # VNI under the right name (fault 1)
        v = d.fix_vni
        for c in vxlan_cmds(vx(v), v, local=self.lo('fix_leaf1'), learning=False) + bridge_cmds(br(v), ['eth1']):
            self.cmd('fix_leaf1', c)
        for c in vxlan_cmds(vx(v), v + 1, local=self.lo('fix_leaf2'), learning=False) + bridge_cmds(br(v), ['eth1', vx(v)]):
            self.cmd('fix_leaf2', c)
        # bonus: the bridges of the VTEPs, without VXLAN device
        for m in MC_VTEPS:
            for c in bridge_cmds(br(d.mc_vni), ['eth1']):
                self.cmd(m, c)
        for r in ROUTER_IFACES:
            self.file(r, "/etc/frr/daemons", frr_daemons(r), permissions=0o640, owner="frr:frr")
            self.file(r, "/etc/frr/vtysh.conf", FRR_VTYSH_CONF, permissions=0o640, owner="frr:frrvty")
            self.file(r, "/etc/frr/frr.conf", self._frr_conf(r), permissions=0o640, owner="frr:frr")
            self.cmd(r, "systemctl start frr", step=3)

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (VXLAN statique)",
                                                  en="Part 1: solution (static VXLAN)"))
    def solve_static(self):
        self._apply_static()
        self.cmd('st_r', f"sleep {OSPF_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (EVPN)", en="Part 2: solution (EVPN)"))
    def solve_l2(self):
        self._apply_l2()
        self.cmd('l2_spine', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 3 : solution (IRB symétrique, type 5)",
                                                  en="Part 3: solution (symmetric IRB, type 5)"))
    def solve_irb(self):
        self._apply_mixed(self.solution_irb())
        self.cmd('irb_spine', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 4 : solution (dépannage)",
                                                  en="Part 4: solution (troubleshooting)"))
    def solve_fix(self):
        self._apply_mixed(self.solution_fix())
        self.cmd('fix_spine', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 5 : solution (underlay multicast, bonus)",
                                                  en="Part 5: solution (multicast underlay, bonus)"))
    def solve_mcast(self):
        self._apply_mixed(self.solution_mcast())
        self.cmd('mc_r', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False)
    def final(self):
        self._apply_static()
        self._apply_l2()
        self._apply_mixed(self.solution_irb())
        self._apply_mixed(self.solution_fix())
        self._apply_mixed(self.solution_mcast())
        self.cmd('st_r', f"sleep {OSPF_WAIT}", step=2)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(s) -> str:
    return (s or "").strip().lower().rstrip('.')


def _int(s):
    try:
        return int(_norm(s).replace(' ', ''))
    except ValueError:
        return None


def _rt(s) -> str:
    found = re.findall(r'\d+:\d+', str(s or ''))
    return found[0] if found else ''


_COLONS = (('fr', " :"), ('en', ":"))      # the header of a router's block, per language


def _vtysh_text(solution: Dict[str, List[str]]) -> Dict[str, str]:
    """The vtysh sessions of a solution, one block per router, one text per language (the French one
    has a space before the colon)."""
    blocks = []
    for router, cmds in solution.items():
        body = "\n".join(["configure terminal"] + [f" {c}" for c in cmds] + ["end", "write"])
        blocks.append((router, f"\n\n```\n{body}\n```"))
    return {lang: "\n\n".join(f"`{router}`{colon}{body}" for router, body in blocks) for lang, colon in _COLONS}


def _mixed_text(solution: Dict[str, Dict[str, List[str]]]) -> Dict[str, str]:
    """The shell commands and vtysh sessions of a solution, one block per router, one text per language."""
    blocks = []
    for router, parts in solution.items():
        text = "\n\n"
        if parts['sh']:
            text += "```\n" + "\n".join(parts['sh']) + "\n```\n\n"
        if parts['vtysh']:
            text += "```\n" + "\n".join(["configure terminal"] + [f" {c}" for c in parts['vtysh']]
                                        + ["end", "write"]) + "\n```"
        blocks.append((router, text.rstrip()))
    return {lang: "\n\n".join(f"`{router}`{colon}{text}" for router, text in blocks) for lang, colon in _COLONS}


def _by_language(text: TranslatedText, **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values*; a dict value (a tr() text, the result of
    _vtysh_text / _mixed_text) gives one value per language."""
    return TranslatedText({lang: version.format(**{k: v[lang] if isinstance(v, dict) else v
                                                  for k, v in values.items()})
                           for lang, version in text.items()})


def _join(separator: str, items):
    """``separator.join(items)`` for plain strings and tr() texts (``str.join`` refuses translated texts)."""
    text = ""
    for k, item in enumerate(items):
        text = (text + separator if k else text) + item
    return text


def _port_ok(links: List[dict], devices: Dict[str, dict], dev: str, host_if: str) -> bool:
    """*dev* exists, is up and sits in the same bridge as the host interface *host_if*."""
    if dev is None or dev not in devices:
        return False
    master = devices[dev]['master']
    return bool(master) and devices[dev]['up'] and link_master(links, host_if) == master


def _route_via(routes: Dict[str, dict], prefix, gateway, dev: str = None) -> bool:
    entry = routes.get(str(prefix)) or {}
    return any(str(gw) == str(gateway) and (dev is None or ifname == dev) for gw, ifname in entry.get('nexthops', []))


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _ping(self, src: str, dest, count: int = 3, step: int = 1) -> bool:
        _out, code = self.test(src, f"ping -c {count} -i 0.2 -w 3 {dest}", step=step, allow_error=True)
        return code == 0

    def _mac(self, host: str) -> str:
        out, code = self.test(host, "cat /sys/class/net/eth0/address", allow_error=True)
        return normalize_mac(out.strip()) if code == 0 else ''

    def grade(self):
        super().grade()
        d = self.get_data()
        ns = self.net_scheme
        lo, addr, net, rt = ns.lo, ns.addr, ns.net, ns.rt
        ip = ns.host_ip

        # ---------------- diagnostics kept in the archive -------------------------
        for r in ROUTER_IFACES:
            self.test(r, 'vtysh -c "show running-config"', allow_error=True)

        # ---------------- part 1: what the elements read ----------------------------
        st_links = {v: get_ip_links(self, v) for v in ST_VTEPS}
        st_fdb = {v: get_fdb_all(self, v) for v in ST_VTEPS}
        st_mac = {h: self._mac(h) for h in ('st_h2', 'st_h3')}
        st_pings = [self._ping('st_h1', ip('st_h2')), self._ping('st_h1', ip('st_h3')),
                    self._ping('st_h2', ip('st_h3'))]
        st_fdb2 = get_fdb_all(self, 'st_vtep1', step=2)
        st_frag0 = get_frag_creates(self, 'st_r', step=1)
        st_df = [self.test(h, df_ping_cmd(ip(dest)), step=2, allow_error=True)[1] == 0
                 for h, dest in (('st_h1', 'st_h2'), ('st_h1', 'st_h3'))]
        st_frag1 = get_frag_creates(self, 'st_r', step=3)

        # ---------------- part 2 ------------------------------------------------------
        l2_sum = get_bgp_evpn_summary(self, 'l2_spine')
        l2_routes = {leaf: get_bgp_evpn_routes(self, leaf) for leaf in LEAVES['l2']}
        l2_vnis = {leaf: get_evpn_vnis(self, leaf) for leaf in LEAVES['l2']}
        l2_mac = {h: self._mac(h) for h in ('l2_a1', 'l2_a2', 'l2_b2', 'l2_b3')}
        l2_ping_a = self._ping('l2_a1', ip('l2_a2'))
        l2_ping_b = self._ping('l2_b2', ip('l2_b3'))
        l2_cross = self._ping('l2_a1', ip('l2_b2'), count=2)
        l2_links = {leaf: get_ip_links(self, leaf, step=2) for leaf in LEAVES['l2']}
        l2_fdb = {leaf: get_fdb_all(self, leaf, step=2) for leaf in LEAVES['l2']}

        # ---------------- part 3 ------------------------------------------------------
        irb_leaves = ('irb_leaf1', 'irb_leaf2')
        irb_vnis = {leaf: get_evpn_vnis(self, leaf) for leaf in irb_leaves}
        irb_links = {leaf: get_ip_links(self, leaf) for leaf in irb_leaves}
        irb_addrs = {leaf: get_ip_addresses_json(self, leaf) for leaf in irb_leaves}
        irb_ports = {leaf: get_bridge_port_flags(self, leaf) for leaf in irb_leaves}
        # the hosts refresh the ARP entries of their leaf (a MAC+IP route lives while the entry is fresh)
        for h, gw in (('irb_a1', d.ips.irb_gw_a), ('irb_a2', d.ips.irb_gw_a), ('irb_b2', d.ips.irb_gw_b)):
            self.test(h, f"ping -c 2 -i 0.2 -w 2 {gw.ip}", allow_error=True)
        irb_routes = {r: get_bgp_evpn_routes(self, r, step=2) for r in ('irb_leaf1', 'irb_border')}
        irb_k = {leaf: get_kernel_routes(self, leaf, step=2, allow_error=True, vrf=VRF) for leaf in irb_leaves}
        irb_ping_b = self.test('irb_a1', f"sleep 2; ping -c 3 -i 0.2 -w 4 {ip('irb_b2')}", step=2,
                               allow_error=True)[1] == 0
        irb_ping_ext = self.test('irb_a1', f"ping -c 3 -i 0.2 -w 4 {d.ips.irb_ext_addr.ip}", step=2,
                                 allow_error=True)[1] == 0

        # ---------------- part 4 ------------------------------------------------------
        fix_links = {leaf: get_ip_links(self, leaf) for leaf in LEAVES['fix']}
        fix_cfg = {r: get_frr_running_config(self, r, allow_error=True) for r in ('fix_spine', 'fix_leaf2')}
        fix_mac = self._mac('fix_h2')
        fix_ping = self._ping('fix_h1', ip('fix_h2'))
        fix_fdb = get_fdb_all(self, 'fix_leaf1', step=2)

        # ---------------- part 5 ------------------------------------------------------
        mc_links = {m: get_ip_links(self, m) for m in MC_VTEPS}
        mc_pings = [self._ping('mc_h1', ip('mc_h2')), self._ping('mc_h1', ip('mc_h3'))]
        mc_routes = get_mroutes(self, 'mc_r', step=2, allow_error=True)

        # ---------------- texts shared by the questions ---------------------------
        sites = [('st', tr("1 — VXLAN statique"),
                  tr("`st_r`, les VTEP `st_vtep1` à `st_vtep3`, les hôtes `st_h1` à `st_h3`")),
                 ('l2', "2 — EVPN", tr("`l2_spine`, `l2_leaf1` à `l2_leaf3`, les hôtes `l2_a1`, `l2_a2` (VNI A), "
                                       "`l2_b2`, `l2_b3` (VNI B)")),
                 ('irb', tr("3 — IRB symétrique, type 5"),
                  tr("`irb_spine`, `irb_leaf1`, `irb_leaf2`, `irb_border`, le routeur extérieur `irb_ext`, les "
                     "hôtes `irb_a1`, `irb_a2` (sous-réseau A), `irb_b2` (sous-réseau B)")),
                 ('fix', tr("4 — dépannage"), tr("`fix_spine`, `fix_leaf1`, `fix_leaf2`, les hôtes `fix_h1`, `fix_h2`")),
                 ('mc', tr("5 — underlay multicast (bonus)"),
                  tr("`mc_r`, les VTEP `mc_vtep1` à `mc_vtep3`, les hôtes `mc_h1` à `mc_h3`"))]
        site_rows = _join("\n", ("| " + part + f" | `{site}_*` | " + machines + " |" for site, part, machines in sites))
        members: Dict[str, List[str]] = {n: [] for n in LINKS}
        for r, nets in ROUTER_IFACES.items():
            for i, n in enumerate(nets):
                if n in LINKS:
                    members[n].append(f"`{r}` eth{i} (`{addr(r, n)}`)")
        members['irb_x'].append(f"`{EXTERNAL}` eth0 (`{addr(EXTERNAL, 'irb_x')}`)")
        rows = [f"| `{n}` | `{net(n)}` | {', '.join(members[n])} |" for n in LINKS]
        rows += [f"| `{site}_lo` | `{net(site + '_lo')}` | "
                 + ", ".join(f"`{r}` `{lo(r)}/32`" for r in LOOPBACKS if site_of(r) == site) + " |"
                 for site in SITE_NUMBER]
        subnet_names = {'st_net': "site 1", 'l2_net': tr("site 2 (VNI A et VNI B)"),
                        'irb_net_a': tr("site 3, sous-réseau A"), 'irb_net_b': tr("site 3, sous-réseau B"),
                        'fix_net': "site 4", 'mc_net': "site 5"}
        for subnet, label in subnet_names.items():
            hosts = ", ".join(f"`{h}` (`{ip(h)}`)" for h, (_n, s, _g) in HOSTS.items() if s == subnet)
            rows.append("| " + label + f" | `{net(subnet)}` | {hosts} |")
        rows.append("| " + tr("réseau extérieur")
                    + f" | `{net('irb_ext_net')}` | `{EXTERNAL}` ext0 (`{d.ips.irb_ext_addr.ip}`) |")
        addressing = _join("\n", rows)

        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="6e11fd142af56f19",
            description=_by_language(tr("""
Lisez l'onglet **Informations** : il présente VXLAN, EVPN et le routage entre VNI, et leur mise en
œuvre avec Linux et FRR. Le TP suppose connus OSPF et BGP (iBGP entre interfaces de bouclage).

**Le réseau.** Il est fait de **cinq sites indépendants**, un par partie ; chaque site a sa couleur
sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs, les spines, les leaves et les VTEP font tourner **FRRouting** (FRR) : configurez-les
  avec `vtysh`. Dans chaque site, l'**underlay fonctionne** : OSPF annonce les liens et les
  interfaces de bouclage (les adresses des VTEP).
- Sur les sites 2 et 3, les interfaces `vxlan` et les ponts des VNI de niveau 2 existent déjà sur les
  leaves (noms `vxlan<VNI>` et `br<VNI>`) ; `bgpd` est activé sur les spines et les leaves des sites 2
  à 4, `pimd` sur `mc_r`.
- Les fichiers `/etc/hosts` contiennent les noms : `st_r-eth1` désigne l'adresse de l'interface
  `eth1` de `st_r`, `st_vtep2-lo` l'adresse de bouclage de `st_vtep2`.
- L'AS de la fabrique est **{asn}** (sites 2 à 4).

**Plan d'adressage.** Les liens de l'underlay sont des /30 ; les hôtes d'un même site partagent un
sous-réseau de niveau 2 (sauf au site 3).

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Valeurs propres à votre instance.**

- Partie 1 : VNI **{st_vni}**.
- Partie 2 : VNI A **{l2_a}** (`l2_leaf1`, `l2_leaf2`), VNI B **{l2_b}** (`l2_leaf2`, `l2_leaf3`).
- Partie 3 : VNI du sous-réseau A **{irb_a}** (`irb_leaf1`, `irb_leaf2`), du sous-réseau B **{irb_b}**
  (`irb_leaf2`) ; VRF `{vrf}` (table {table}), L3VNI **{l3vni}** ; passerelle anycast : `{gw_a}` (A),
  `{gw_b}` (B), adresse MAC `{gw_mac}`.
- Partie 4 : VNI **{fix_vni}**.
- Partie 5 : VNI **{mc_vni}**, groupe **{group}**.

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`). Les commandes `ip` et `bridge` ne sont
  pas enregistrées : ne redémarrez pas les machines.
- Une session BGP s'établit en quelques secondes ; une route EVPN met quelques secondes de plus à
  arriver dans le noyau des autres leaves.

**Évaluation.** Chaque évaluation lit vos réponses, les interfaces et les tables du noyau, l'état
d'EVPN dans FRR, puis envoie des `ping` (dont des paquets de 1500 octets avec le bit DF). Elle dure
une quinzaine de secondes.
"""), site_rows=site_rows, addressing=addressing, asn=FABRIC_AS, st_vni=d.st_vni, l2_a=d.l2_vni_a,
            l2_b=d.l2_vni_b, irb_a=d.irb_vni_a, irb_b=d.irb_vni_b, vrf=VRF, table=VRF_TABLE, l3vni=d.irb_l3vni,
            gw_a=d.ips.irb_gw_a, gw_b=d.ips.irb_gw_b, gw_mac=d.gw_mac, fix_vni=d.fix_vni, mc_vni=d.mc_vni,
            group=d.mc_group)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_static`, `solve_l2`, `solve_irb`, `solve_fix` et `solve_mcast` (onglet
*Appliquer une configuration*) appliquent la solution d'une seule partie et remplissent ses
formulaires. L'état `final` les applique toutes, attend {wait} s (les adjacences OSPF relancées par
le changement de MTU) puis remplit tous les formulaires : une évaluation lancée dès son retour donne
tous les points, bonus compris.

Les pannes du site `fix` : l'interface `{vx}` de `fix_leaf2` a le VNI {wrong} (son nom est juste),
aucun leaf n'est client du route reflector sur `fix_spine`, `fix_leaf2` n'a pas
`advertise-all-vni`, l'interface `{vx}` de `fix_leaf1` est hors du pont `{br}`.
""").format(wait=OSPF_WAIT, vx=vx(d.fix_vni), br=br(d.fix_vni), wrong=d.fix_vni + 1)),
        )

        # =====================================================================
        # Part 1 — static VXLAN (st)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("static"), tr("Partie 1 — VXLAN statique (site st)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Un segment VXLAN entre trois VTEP"),
            hash="7993df24cb75e825",
            description=tr("""
`st_vtep1`, `st_vtep2` et `st_vtep3` sont reliés par le routeur `st_r` ; OSPF annonce leurs
interfaces de bouclage. Chaque VTEP a, sur `eth1`, un hôte du même sous-réseau `{subnet}` : `st_h1`,
`st_h2`, `st_h3`. Pour l'instant, les hôtes ne se joignent pas (sections @@ref:vxlan-header@@ à
@@ref:mtu@@).

1. Sur chaque VTEP, créez une interface `vxlan` pour le VNI **{vni}** (adresse locale : l'interface de
   bouclage, port UDP de l'IANA) et un pont qui la relie à `eth1`.
2. Donnez à chaque VTEP la liste d'inondation des deux autres (réplication en tête de réseau).
   Vérifiez que les hôtes se joignent ; regardez la table de l'interface `vxlan` de `st_vtep1`, et
   les paquets sur `st_r` (`tcpdump -nei eth0 udp port 4789`).
3. Essayez `ping -M do -s 1472` d'un hôte à l'autre. Que se passe-t-il, et pourquoi ? Faites passer
   ces paquets de 1500 octets **sans fragmentation**, sans changer la MTU des hôtes.
""").format(subnet=net('st_net'), vni=d.st_vni)
            + hint(tr("""
**Indice 1.** L'exemple de la section @@ref:vxlan-linux@@ crée l'interface `vxlan` et son pont ; la
liste d'inondation est dans la section @@ref:bum@@, la MTU et ses remèdes dans la section @@ref:mtu@@.
Les adresses de bouclage des VTEP sont dans le plan d'adressage (*Organisation du TP*).
"""))
            + hint(tr("""
**Indice 2.**

- Sur chaque VTEP, `ip -d link show {vx}` doit montrer sa propre adresse de bouclage après `local`, et
  le port de l'IANA après `dstport` (`8472` : l'option `dstport` a été oubliée).
  `ip -br link show master {br}` doit lister `eth1` et `{vx}`.
- La liste d'inondation se lit avec `bridge fdb show dev {vx}` : une ligne `00:00:00:00:00:00` par VTEP
  distant, sur **chacun** des trois VTEP.
- `Frag needed and DF set`, puis `Message too long` : l'hôte a retenu une MTU plus petite, pour une
  dizaine de minutes. Après votre correction, faites-la-lui oublier avec `ip route flush cache` (réponse
  `Read-only file system` : tapez d'abord `mount -o rw,remount /proc/sys`).
- Changez la MTU aux **deux** bouts de chaque lien : tant qu'ils diffèrent, OSPF reste en `ExStart`
  (`show ip ospf neighbor`) et plus rien ne passe. Il revient ensuite en moins d'une minute.
""").format(vx=vx(d.st_vni), br=br(d.st_vni)), level=2)
            + hint(tr("""
**Indice 3.** Sur `st_vtep1` :

```
{v1}
```

Sur `st_vtep2` :

```
{v2}
```

Sur `st_vtep3` :

```
{v3}
```

Puis, sur **chacun** des trois VTEP :

```
{all3}
```

et sur `st_r` :

```
{r}
```
""").format(v1="\n".join(c for c in ns.solution_static()['st_vtep1']['sh'] if 'dstport' in c or
                  'fdb' in c), v2="\n".join(c for c in ns.solution_static()['st_vtep2']['sh'] if 'dstport'
                  in c or 'fdb' in c), v3="\n".join(c for c in ns.solution_static()['st_vtep3']['sh'] if
                  'dstport' in c or 'fdb' in c), all3="\n".join(c for c in
                  ns.solution_static()['st_vtep1']['sh'] if 'dstport' not in c and 'fdb' not in c),
                  r="\n".join(ns.solution_static()['st_r']['sh'])), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Sans changement de MTU, le VTEP répond par un ICMP *fragmentation needed* (MTU 1450) : l'hôte refuse
ensuite d'envoyer (`Message too long`) pendant une dizaine de minutes (`mount -o rw,remount /proc/sys`
puis `ip route flush cache` sur l'hôte pour l'oublier). Si seule la MTU des VTEP augmente, leurs
adjacences OSPF avec `st_r` restent en `ExStart` et plus rien ne passe.

Évaluation : `st_vxlan` (6 : 2 par VTEP, une interface du bon VNI, adresse locale et port 4789, dans
le pont d'`eth1`), `st_flood` (3 : 1 par VTEP dont la liste d'inondation contient exactement les
deux autres), `st_ping` (3 : `st_h1` → `st_h2`, `st_h1` → `st_h3`, `st_h2` → `st_h3`), `st_learn` (2 :
`st_vtep1` a appris l'adresse MAC de `st_h2` et de `st_h3` derrière le bon VTEP), `st_mtu` (3 : ping
de 1500 octets avec DF de `st_h1` vers `st_h2` et `st_h3`, sans fragment créé par `st_r`) ;
`st_q_port`, `st_q_overhead` (1 chacun) ; pour l'enseignant seulement : `st_q_copies` (1).
"""), solution=_mixed_text(ns.solution_static()))),
        )
        cheat_st = {'port': str(VXLAN_PORT), 'overhead': '50', 'copies': 'two'}
        q1 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site st"),
            hash="62fa57ea72b2df64",
            description=tr("""
- port UDP de destination des paquets VXLAN : @@{port:[0-9]+}@@
- nombre d'octets que l'encapsulation VXLAN ajoute à un paquet IP (de l'en-tête Ethernet extérieur à
  l'en-tête VXLAN) : @@{overhead:[0-9]+}@@
- nombre de paquets VXLAN que `st_vtep1` envoie pour une requête ARP de `st_h1` :
  @@{copies:>deux, un par VTEP distant>>>two|un seul, en broadcast>>>one|un par lien de st_r>>>three|aucun : st_vtep1 répond lui-même>>>none}@@
""")
            + hint(tr("""
**Indice 1.** Les en-têtes d'un paquet VXLAN, avec leurs tailles, sont dans le schéma de la section
@@ref:vxlan-header@@ ; ce qu'un VTEP fait d'une trame diffusée, dans la section @@ref:bum@@.
"""))
            + hint(tr("""
**Indice 2.**

- Dans une capture sur `st_r`, chaque adresse est suivie d'un point et du port. Des deux ports, un seul
  reste le même d'un flux à l'autre et dans les deux sens : c'est celui de destination.
- Le surcoût se calcule en additionnant les en-têtes placés devant la trame d'origine, et se vérifie sur
  la capture : la première ligne donne la longueur (`length`) de la trame extérieure, la suivante celle
  de la trame intérieure.
- Pas de requête ARP dans la capture ? `st_h1` connaît déjà l'adresse MAC de l'autre hôte : videz sa
  table. Ne comptez que les paquets qui portent **la même** requête, et qui viennent de `st_vtep1`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `st_r`, dont l'interface `eth0` mène à `st_vtep1` :

```
tcpdump -nei eth0 udp
```

Sur `st_h1`, pendant la capture :

```
ip neigh flush all
ping -c 1 st_h2
```

Le port est le nombre qui précède `: VXLAN`. Le surcoût est la différence entre les deux `length` d'un
même paquet. Pour les copies, comptez les paquets de `st_vtep1` suivis d'une ligne
`ARP … Request who-has`.
"""), level=3)
            + instructor(tr("""
**Solution.** **4789** ; **50** ; deux, un par VTEP distant.

Évaluation : `st_q_port`, `st_q_overhead` (1 chacun) ; pour l'enseignant seulement : `st_q_copies` (1).
""")),
            cheat_answers={"final": cheat_st, "solve_static": cheat_st},
        )
        vni = d.st_vni
        vxlan_ok, flood_ok = [], []
        for v in ST_VTEPS:
            devices = vxlan_devices(st_links[v])
            dev = vxlan_of_vni(devices, vni)
            good = (dev is not None and _port_ok(st_links[v], devices, dev, 'eth1')
                    and devices[dev]['local'] == str(lo(v)) and devices[dev]['port'] == VXLAN_PORT)
            vxlan_ok.append(good)
            expected = sorted(str(lo(o)) for o in ST_VTEPS if o != v)
            flood_ok.append(dev is not None and flood_list(st_fdb[v], dev) == expected)
        self.add_grade_element(
            title=no_tr("st_vxlan"), max_grade=6, grade_part=part1, grade=2 * sum(vxlan_ok),
            description=tr("interfaces VXLAN et ponts des trois VTEP"),
        )
        self.add_grade_element(
            title=no_tr("st_flood"), max_grade=3, grade_part=part1, grade=sum(flood_ok),
            description=tr("listes d'inondation"),
        )
        self.add_grade_element(
            title=no_tr("st_ping"), max_grade=3, grade_part=part1, grade=sum(st_pings),
            description=tr("les trois hôtes se joignent"),
        )
        dev1 = vxlan_of_vni(vxlan_devices(st_links['st_vtep1']), vni)
        learned = remote_macs(st_fdb2, dev1) if dev1 else {}
        learn_ok = [bool(st_mac[h]) and learned.get(st_mac[h]) == str(lo(vt))
                    for h, vt in (('st_h2', 'st_vtep2'), ('st_h3', 'st_vtep3'))]
        self.add_grade_element(
            title=no_tr("st_learn"), max_grade=2, grade_part=part1, grade=sum(learn_ok),
            description=tr("adresses MAC apprises derrière leur VTEP"),
        )
        delta = frag_delta(st_frag0, st_frag1)
        self.add_grade_element(
            title=no_tr("st_mtu"), max_grade=3, grade_part=part1, grade=3 * int(all(st_df) and delta == 0),
            description=tr("paquets de 1500 octets sans fragmentation"),
        )
        self.add_grade_element(
            title=no_tr("st_q_port"), max_grade=1, grade_part=part1, grade=int(_int(q1.get('port')) == VXLAN_PORT),
            description=tr("port de VXLAN"),
        )
        self.add_grade_element(
            title=no_tr("st_q_overhead"), max_grade=1, grade_part=part1, grade=int(_int(q1.get('overhead')) == 50),
            description=tr("surcoût de l'encapsulation"),
        )
        self.add_grade_element(
            title=no_tr("st_q_copies"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
            grade=int(_norm(q1.get('copies')) == 'two'), description=tr("réplication en tête de réseau"),
        )

        # =====================================================================
        # Part 2 — EVPN (l2)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("evpn_l2"), tr("Partie 2 — EVPN, le plan de contrôle (site l2)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Une fabrique EVPN"),
            hash="89a2f1418b27162c",
            description=tr("""
`l2_spine` relie `l2_leaf1`, `l2_leaf2` et `l2_leaf3` ; OSPF annonce leurs interfaces de bouclage.
Les leaves portent deux VNI, qui utilisent **le même sous-réseau** `{subnet}` : le VNI A **{a}**
(`l2_a1` derrière `l2_leaf1`, `l2_a2` derrière `l2_leaf2`) et le VNI B **{b}** (`l2_b2` derrière
`l2_leaf2`, `l2_b3` derrière `l2_leaf3`). Leurs interfaces `vxlan` (sans apprentissage) et leurs ponts
existent ; aucune liste d'inondation n'est configurée (sections @@ref:evpn@@ à @@ref:evpn-frr@@).

1. Établissez une session iBGP entre chaque leaf et `l2_spine`, entre interfaces de bouclage, dans la
   seule famille L2VPN EVPN ; les leaves annoncent tous leurs VNI. Faites de `l2_spine` le route
   reflector des leaves.
2. Regardez la table EVPN d'un leaf (`show bgp l2vpn evpn route`) : quelles routes de type 3, de
   type 2 ? Puis la liste d'inondation des interfaces `vxlan` dans le noyau (`bridge fdb show`).
3. Vérifiez que `l2_a1` joint `l2_a2` et que `l2_b2` joint `l2_b3`, mais que `l2_a1` ne joint pas
   l'adresse de `l2_b2`, pourtant dans le même sous-réseau.
""").format(subnet=net('l2_net'), a=d.l2_vni_a, b=d.l2_vni_b)
            + hint(tr("""
**Indice 1.** La section @@ref:evpn-frr@@ donne la configuration d'un leaf, puis celle du spine, et le
tableau des commandes de contrôle ; les adresses de bouclage sont dans le plan d'adressage
(*Organisation du TP*).
"""))
            + hint(tr("""
**Indice 2.** Contrôlez dans cet ordre :

- la session : `show bgp l2vpn evpn summary` sur `l2_spine` doit lister les trois leaves, avec un nombre
  dans la colonne `State/PfxRcd`. Sinon, vérifiez `update-source lo` et `activate` aux deux bouts ;
- `0` dans cette colonne : le leaf n'annonce rien. `show bgp l2vpn evpn vni` y affiche
  `Advertise All VNI flag: Disabled` tant qu'il manque une commande ;
- un leaf ne voit que ses propres routes dans `show bgp l2vpn evpn route` : le spine ne les reflète pas.
  La commande se donne pour **chaque** leaf, dans la famille `l2vpn evpn` ;
- les adresses MAC (`extern_learn` dans `bridge fdb show dev {vx}`) n'arrivent qu'après une première
  trame de l'hôte : lancez d'abord un `ping`.
""").format(vx=vx(d.l2_vni_a)), level=2)
            + hint(tr("""
**Indice 3.** Sur **chacune** des trois leaves, dans `vtysh`, entre `configure terminal` et `end` (puis
`write`) :

```
{leaf}
```

(`bgp router-id` est facultatif ici : FRR prend l'adresse de bouclage.) Sur `l2_spine`, de même :

```
{spine}
```
""").format(leaf="\n".join(c for c in ns.solution_l2()['l2_leaf1'] if 'router-id' not in c),
                  spine="\n".join(ns.solution_l2()['l2_spine'])), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Les routes de type 3 d'un VNI ne viennent que des leaves qui le portent : `l2_leaf1` n'a que
`l2_leaf2` dans sa liste d'inondation du VNI A. Les adresses MAC distantes apparaissent dans le noyau
avec `extern_learn`.

Évaluation : `l2_sessions` (3 : 1 par leaf dont la session EVPN est établie sur le spine), `l2_rr`
(2 : `l2_leaf1` a la route de type 3 de `l2_leaf2` pour le VNI A, `l2_leaf3` celle de `l2_leaf2`
pour le VNI B, reflétées par le spine), `l2_vni` (3 : 1 par leaf dont zebra connaît exactement les
VTEP distants de chaque VNI), `l2_macs` (3 : 1 par leaf dont le noyau a installé les adresses MAC des
hôtes distants de ses VNI), `l2_ping` (4 : 2 par VNI), `l2_isolation` (2 : `l2_a1` ne joint pas
`l2_b2`) ; `l2_q_rt`, `l2_q_type3`, `l2_q_type2` (1 chacun) ; pour l'enseignant seulement :
`l2_q_rr`, `l2_q_rd` (1 chacun).
"""), solution=_vtysh_text(ns.solution_l2()))),
        )
        cheat_l2 = {'rt': rt(d.l2_vni_a), 'type3': '3', 'type2': '2', 'rr': 'ibgp', 'rd': 'rid_index'}
        q2 = self.question_form(
            section=self.section(1),
            title=tr("Les routes EVPN"),
            hash="375433b52b3c9047",
            description=tr("""
- route target (automatique) du VNI A : @@{rt:[0-9: ]+}@@
- type des routes qui construisent la liste d'inondation : @@{type3:[0-9]}@@
- type des routes qui annoncent une adresse MAC : @@{type2:[0-9]}@@
- sans route reflector, `l2_leaf1` apprendrait-il les routes de `l2_leaf2` par `l2_spine` ?
  @@{rr:>non : un routeur iBGP ne transmet pas à un voisin iBGP ce qu'il a appris d'un autre voisin iBGP>>>ibgp|oui : le spine transmet toutes les routes>>>yes|non : les RT diffèrent>>>rt|oui, mais sans les routes de type 3>>>type3}@@
- le RD automatique d'un VNI est :
  @@{rd:>l'adresse du routeur suivie d'un numéro interne>>>rid_index|l'AS suivi du VNI>>>as_vni|l'adresse du routeur suivie du VNI>>>rid_vni|le même que la RT>>>rt}@@
""")
            + hint(tr("""
**Indice 1.** Le rôle de chaque type de route est dans le tableau de la section @@ref:evpn@@ ; la
construction du RD et de la RT automatiques, dans la section @@ref:evpn-rd-rt@@ ; la règle de l'iBGP,
dans la section @@ref:evpn-frr@@.
"""))
            + hint(tr("""
**Indice 2.**

- `show bgp l2vpn evpn vni` a une colonne pour le RD et deux pour les RT : ne les confondez pas.
  Regardez-la sur `l2_leaf2`, qui a deux VNI, puis sur un autre leaf : cherchez ce qui change d'un VNI à
  l'autre, et d'un leaf à l'autre.
- Dans `show bgp l2vpn evpn route`, le type est le premier nombre entre crochets. Regardez ce que
  contiennent les autres crochets : l'adresse d'un VTEP, ou l'adresse MAC d'un hôte (elle n'apparaît
  qu'après un `ping`).
- Pour le route reflector, comparez la table de `l2_leaf1` avant et après les lignes
  `route-reflector-client` de `l2_spine`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `l2_leaf2`, après un `ping l2_a2` lancé depuis `l2_a1` :

```
vtysh -c 'show bgp l2vpn evpn vni'
vtysh -c 'show bgp l2vpn evpn route'
bridge fdb show dev {vx}
```

La RT est sur la ligne du VNI `{a}`, colonnes `Import RT` et `Export RT` ; le RD, dans la colonne `RD` :
comparez le nombre qui suit les deux-points au VNI de la ligne. Dans la table des routes, cherchez celle
qui porte l'adresse MAC de `l2_a1`, et celle qui porte l'adresse du VTEP que la dernière commande montre
à côté de `00:00:00:00:00:00`.
""").format(a=d.l2_vni_a, vx=vx(d.l2_vni_a)), level=3)
            + instructor(tr("""
**Solution.** **`{rt}`** ; **3** ; **2** ; non : un routeur iBGP ne transmet pas à un voisin iBGP ce
qu'il a appris d'un autre voisin iBGP ; l'adresse du routeur suivie d'un numéro interne.

Évaluation : `l2_q_rt`, `l2_q_type3`, `l2_q_type2` (1 chacun) ; pour l'enseignant seulement :
`l2_q_rr`, `l2_q_rd` (1 chacun).
""").format(rt=cheat_l2['rt'])),
            cheat_answers={"final": cheat_l2, "solve_l2": cheat_l2},
        )
        peers = l2_sum.get('peers') or {}
        sessions = [bool((peers.get(str(lo(leaf))) or {}).get('established')) for leaf in LEAVES['l2']]
        self.add_grade_element(
            title=no_tr("l2_sessions"), max_grade=3, grade_part=part2, grade=sum(sessions),
            description=tr("sessions EVPN des leaves sur le spine"),
        )
        reflected = [bool(evpn_routes(l2_routes['l2_leaf1'], route_type=3, vtep=lo('l2_leaf2'), rt=rt(d.l2_vni_a))),
                     bool(evpn_routes(l2_routes['l2_leaf3'], route_type=3, vtep=lo('l2_leaf2'), rt=rt(d.l2_vni_b)))]
        self.add_grade_element(
            title=no_tr("l2_rr"), max_grade=2, grade_part=part2, grade=sum(reflected),
            description=tr("routes reflétées par le spine"),
        )
        expected_remote = {
            'l2_leaf1': {d.l2_vni_a: ['l2_leaf2']},
            'l2_leaf2': {d.l2_vni_a: ['l2_leaf1'], d.l2_vni_b: ['l2_leaf3']},
            'l2_leaf3': {d.l2_vni_b: ['l2_leaf2']},
        }
        vni_ok = [all((l2_vnis[leaf].get(v) or {}).get('remote_vteps') == sorted(str(lo(o)) for o in others)
                      for v, others in expected_remote[leaf].items())
                  for leaf in LEAVES['l2']]
        self.add_grade_element(
            title=no_tr("l2_vni"), max_grade=3, grade_part=part2, grade=sum(vni_ok),
            description=tr("VTEP distants de chaque VNI"),
        )
        expected_macs = {
            'l2_leaf1': [(d.l2_vni_a, 'l2_a2', 'l2_leaf2')],
            'l2_leaf2': [(d.l2_vni_a, 'l2_a1', 'l2_leaf1'), (d.l2_vni_b, 'l2_b3', 'l2_leaf3')],
            'l2_leaf3': [(d.l2_vni_b, 'l2_b2', 'l2_leaf2')],
        }
        macs_ok = []
        for leaf in LEAVES['l2']:
            devices = vxlan_devices(l2_links[leaf])
            good = True
            for v, host, origin in expected_macs[leaf]:
                dev = vxlan_of_vni(devices, v)
                installed = remote_macs(l2_fdb[leaf], dev, extern_only=True) if dev else {}
                good = good and bool(l2_mac[host]) and installed.get(l2_mac[host]) == str(lo(origin))
            macs_ok.append(good)
        self.add_grade_element(
            title=no_tr("l2_macs"), max_grade=3, grade_part=part2, grade=sum(macs_ok),
            description=tr("adresses MAC distantes installées par EVPN"),
        )
        self.add_grade_element(
            title=no_tr("l2_ping"), max_grade=4, grade_part=part2, grade=2 * int(l2_ping_a) + 2 * int(l2_ping_b),
            description=tr("les hôtes de chaque VNI se joignent"),
        )
        self.add_grade_element(
            title=no_tr("l2_isolation"), max_grade=2, grade_part=part2, grade=2 * int(l2_ping_a and not l2_cross),
            description=tr("les deux VNI sont isolés"),
        )
        self.add_grade_element(
            title=no_tr("l2_q_rt"), max_grade=1, grade_part=part2, grade=int(_rt(q2.get('rt')) == rt(d.l2_vni_a)),
            description=tr("RT du VNI A"),
        )
        self.add_grade_element(
            title=no_tr("l2_q_type3"), max_grade=1, grade_part=part2, grade=int(_int(q2.get('type3')) == 3),
            description=tr("routes de type 3"),
        )
        self.add_grade_element(
            title=no_tr("l2_q_type2"), max_grade=1, grade_part=part2, grade=int(_int(q2.get('type2')) == 2),
            description=tr("routes de type 2"),
        )
        self.add_grade_element(
            title=no_tr("l2_q_rr"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
            grade=int(_norm(q2.get('rr')) == 'ibgp'), description=tr("rôle du route reflector"),
        )
        self.add_grade_element(
            title=no_tr("l2_q_rd"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
            grade=int(_norm(q2.get('rd')) == 'rid_index'), description=tr("RD automatique"),
        )

        # =====================================================================
        # Part 3 — symmetric IRB, anycast gateway, type 5 (irb)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("irb"), tr("Partie 3 — routage entre VNI et vers l'extérieur (site irb)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("IRB symétrique, passerelle anycast et routes de type 5"),
            hash="6b5b347835856640",
            description=tr("""
`irb_spine` est le route reflector de `irb_leaf1`, `irb_leaf2` et du *border leaf* `irb_border` ;
EVPN fonctionne déjà pour les VNI de niveau 2 : le sous-réseau A `{net_a}` (VNI **{a}**, `irb_a1`
derrière `irb_leaf1`, `irb_a2` derrière `irb_leaf2`) et le sous-réseau B `{net_b}` (VNI **{b}**,
`irb_b2` derrière `irb_leaf2` seulement). Les hôtes ont pour passerelle `{gw_a}` (A) ou `{gw_b}` (B),
qui n'existent pas encore. `irb_border` a déjà la VRF `{vrf}`, le L3VNI **{l3}** et une route
statique vers le réseau extérieur `{ext}` de `irb_ext` (sections @@ref:arp-suppression@@ à
@@ref:type5@@).

1. Sur `irb_leaf1` et `irb_leaf2`, créez la VRF `{vrf}` (table {table}) et son L3VNI **{l3}**
   (interface `vxlan`, pont, déclaration dans FRR).
2. Faites des ponts des VNI de niveau 2 les passerelles de leurs hôtes : sur **les deux leaves**, la
   même adresse IP et la même adresse MAC `{gw_mac}`, dans la VRF. Activez la suppression ARP sur les
   interfaces `vxlan` des VNI de niveau 2.
3. Faites annoncer en type 5 les sous-réseaux des leaves (leurs réseaux connectés dans la VRF) et,
   par `irb_border`, le réseau extérieur.
4. Vérifiez que `irb_a1` joint `irb_b2` et l'adresse `{ext_addr}` de `irb_ext`. Regardez les routes
   de la VRF, et les paquets entre les leaves (`tcpdump -nei eth0 udp port 4789` sur `irb_spine`) :
   quel VNI, quelles adresses MAC intérieures ?
""").format(net_a=net('irb_net_a'), net_b=net('irb_net_b'), a=d.irb_vni_a, b=d.irb_vni_b, gw_a=d.ips.irb_gw_a.ip,
            gw_b=d.ips.irb_gw_b.ip, vrf=VRF, table=VRF_TABLE, l3=d.irb_l3vni, ext=net('irb_ext_net'),
            gw_mac=d.gw_mac, ext_addr=d.ips.irb_ext_addr.ip)
            + hint(tr("""
**Indice 1.** Les commandes du noyau, puis celles de FRR, sont dans la section @@ref:irb-linux@@ ;
l'adresse commune de la passerelle dans la section @@ref:anycast-gw@@, la suppression ARP dans la
section @@ref:arp-suppression@@, l'instance BGP de la VRF dans la section @@ref:type5@@.
"""))
            + hint(tr("""
**Indice 2.** Avancez par étapes, en contrôlant chacune :

- la passerelle : `irb_a1` joint `{gw}` ;
- le L3VNI : `show evpn vni` doit donner le type `L3` au VNI {l3}. S'il affiche `L2`, FRR ne sait pas à
  quelle VRF il appartient ; `show vrf vni` doit ensuite afficher `Up` ;
- la suppression ARP : `bridge -d link show dev {vxa}` montre `neigh_suppress on` ; sur `irb_leaf2`,
  elle se règle pour les **deux** VNI de niveau 2 ;
- les routes : `Destination Net Unreachable` veut dire que la VRF du leaf n'a pas de route vers la
  destination. Cherchez-la dans `ip route show vrf {vrf}` ;
- le réseau extérieur : `irb_border` le connaît par une route **statique**. Avec
  `redistribute connected`, il n'annoncerait que son lien vers `irb_ext`. Pour l'essai, visez `{ext}` :
  le nom `irb_ext` désigne l'adresse du lien, qui reste injoignable.
""").format(l3=d.irb_l3vni, vrf=VRF, vxa=vx(d.irb_vni_a), gw=d.ips.irb_gw_a.ip,
                  ext=d.ips.irb_ext_addr.ip), level=2)
            + hint(tr("""
**Indice 3.** L'interface du L3VNI, sur `irb_leaf1` puis sur `irb_leaf2` :

```
{x1}
```

```
{x2}
```

Puis, sur les **deux** leaves :

```
{both}
```

et, sur `irb_leaf2` seulement :

```
{only2}
```

Dans `vtysh` sur `irb_leaf1`, entre `configure terminal` et `end` (puis `write`) :

```
{f1}
```

Le même bloc sur `irb_leaf2`, avec `bgp router-id {lo2}`. Sur `irb_border` :

```
{fb}
```
""").format(x1="\n".join(c for c in ns.solution_irb()['irb_leaf1']['sh'] if 'dstport' in c),
                  x2="\n".join(c for c in ns.solution_irb()['irb_leaf2']['sh'] if 'dstport' in c),
                  both="\n".join(c for c in ns.solution_irb()['irb_leaf1']['sh'] if 'dstport' not in c),
                  only2="\n".join(c for c in ns.solution_irb()['irb_leaf2']['sh'] if c not in
                  ns.solution_irb()['irb_leaf1']['sh'] and 'dstport' not in c),
                  f1="\n".join(ns.solution_irb()['irb_leaf1']['vtysh']), lo2=lo('irb_leaf2'),
                  fb="\n".join(ns.solution_irb()['irb_border']['vtysh'])), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

`irb_leaf1` ne porte pas le VNI du sous-réseau B : il route les paquets vers `irb_leaf2` dans le
L3VNI ({l3}), la trame intérieure allant de sa *router MAC* à celle d'`irb_leaf2`. La route de type
2 d'`irb_b2` porte deux VNI ({b}/{l3}). Sans les routes de type 5 des sous-réseaux, `irb_b2` ne serait
joignable depuis `irb_leaf1` qu'après avoir lui-même émis (hôte silencieux).

Évaluation : `irb_l3vni` (4 : 2 par leaf dont zebra a le L3VNI, de type L3, dans la VRF, état Up),
`irb_gateway` (4 : 2 par leaf dont les ponts des VNI de niveau 2 ont l'adresse IP et l'adresse MAC de
la passerelle, dans la VRF), `irb_suppress` (2 : 1 par leaf, suppression ARP sur ses interfaces
`vxlan` de niveau 2), `irb_macip` (3 : sur `irb_leaf1`, la route MAC/IP d'`irb_b2` avec les deux VNI ;
dans la VRF d'`irb_leaf1`, la route /32 d'`irb_b2` par `irb_leaf2` ; dans la VRF d'`irb_leaf2`, celle
d'`irb_a1` par `irb_leaf1`), `irb_type5` (3 : sur `irb_leaf1`, le réseau extérieur par `irb_border`
et le sous-réseau B par `irb_leaf2` ; sur `irb_border`, le sous-réseau A), `irb_ping` (6 : `irb_a1` →
`irb_b2`, `irb_a1` → `irb_ext`, 3 chacun) ; `irb_q_l3vni` (1) ; pour l'enseignant seulement :
`irb_q_mac`, `irb_q_silent`, `irb_q_sym` (1 chacun).
"""), solution=_mixed_text(ns.solution_irb()), l3=d.irb_l3vni, b=d.irb_vni_b)),
        )
        cheat_irb = {'l3vni': str(d.irb_l3vni), 'mac': 'rmac', 'silent': 'unreachable', 'sym': 'own'}
        q3 = self.question_form(
            section=self.section(1),
            title=tr("Le routage dans la fabrique"),
            hash="db51bcf1cdf729ca",
            description=tr("""
- VNI des paquets VXLAN de `irb_a1` vers `irb_b2` entre les deux leaves : @@{l3vni:[0-9]+}@@
- adresse MAC de destination de la trame intérieure de ces paquets :
  @@{mac:>la router MAC d'irb_leaf2>>>rmac|l'adresse MAC d'irb_b2>>>host|l'adresse MAC de la passerelle anycast>>>gw|ff:ff:ff:ff:ff:ff>>>bcast}@@
- sans routes de type 5 pour les sous-réseaux, un hôte du sous-réseau B qui n'a encore rien émis
  est, depuis `irb_a1` :
  @@{silent:>injoignable : aucune route ne mène à lui depuis irb_leaf1>>>unreachable|joignable : irb_leaf1 le cherche par ARP>>>arp|joignable par la passerelle anycast>>>gw|joignable par irb_border>>>border}@@
- en IRB symétrique, un leaf doit porter :
  @@{sym:>les VNI de ses hôtes, plus le L3VNI>>>own|tous les VNI de la fabrique>>>all|seulement le L3VNI>>>l3|un VNI par VTEP distant>>>per_vtep}@@
""")
            + hint(tr("""
**Indice 1.** Le trajet d'un paquet routé (quel VNI, quelles adresses MAC, quels VNI sur chaque leaf)
est dans la section @@ref:irb@@ ; le cas d'un hôte silencieux, dans la section @@ref:type5@@.
"""))
            + hint(tr("""
**Indice 2.**

- Dans la capture, chaque paquet VXLAN prend deux lignes : le VNI est à la fin de la première, la trame
  intérieure au début de la seconde (`source > destination`). Prenez une demande (`echo request`), pas
  une réponse.
- Une adresse MAC ne dit pas à qui elle appartient : comparez-la à celles des machines que proposent les
  réponses.
- Pour l'hôte silencieux, partez de ce qu'`irb_leaf1` sait de lui quand il n'a rien émis, et
  demandez-vous si `irb_leaf1` porte le VNI du sous-réseau B.
- Pour le dernier point, regardez combien d'interfaces `vxlan` a `irb_leaf1`, qui joint pourtant tous
  les sous-réseaux.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `irb_spine`, pendant un `ping irb_b2` lancé depuis `irb_a1` :

```
tcpdump -nei eth0 udp port 4789
```

Les adresses MAC à comparer à celle de destination de la trame intérieure :

```
vtysh -c 'show evpn rmac vni all'      # sur irb_leaf1
ip -br link show eth0                  # sur irb_b2
ip -br link show {brb}                # sur irb_leaf2 : la passerelle
```

Sur `irb_leaf1`, les routes de la VRF et les VNI portés :

```
ip route show vrf {vrf}
ip -br link show type vxlan
```

Dans la première liste, retirez ce que les routes de type 5 y ont mis, puis ce qui n'existe qu'après un
paquet de l'hôte, et voyez ce qui reste pour le sous-réseau B.
""").format(vrf=VRF, brb=br(d.irb_vni_b)), level=3)
            + instructor(tr("""
**Solution.** **{l3}** ; la *router MAC* d'`irb_leaf2` ; injoignable : aucune route ne mène à lui
depuis `irb_leaf1` ; les VNI de ses hôtes, plus le L3VNI.

Évaluation : `irb_q_l3vni` (1) ; pour l'enseignant seulement : `irb_q_mac`, `irb_q_silent`,
`irb_q_sym` (1 chacun).
""").format(l3=d.irb_l3vni)),
            cheat_answers={"final": cheat_irb, "solve_irb": cheat_irb},
        )
        gateways = {d.irb_vni_a: d.ips.irb_gw_a, d.irb_vni_b: d.ips.irb_gw_b}
        l3_ok, gw_ok, sup_ok = [], [], []
        for leaf in irb_leaves:
            l3 = irb_vnis[leaf].get(d.irb_l3vni) or {}
            l3_ok.append(l3.get('type') == 'L3' and l3.get('vrf') == VRF and l3.get('state') == 'Up')
            devices = vxlan_devices(irb_links[leaf])
            good_gw, good_sup = True, True
            for v, _ifname in d.leaf_vnis(leaf):
                dev = vxlan_of_vni(devices, v)
                bridge = devices[dev]['master'] if dev else None
                good_gw = good_gw and bool(bridge) and link_master(irb_links[leaf], bridge) == VRF \
                    and normalize_mac(link_address(irb_links[leaf], bridge)) == normalize_mac(d.gw_mac) \
                    and str(gateways[v]) in addresses_of(irb_addrs[leaf], bridge)
                good_sup = good_sup and bool(dev) and bool((irb_ports[leaf].get(dev) or {}).get('neigh_suppress'))
            gw_ok.append(good_gw)
            sup_ok.append(good_sup)
        self.add_grade_element(
            title=no_tr("irb_l3vni"), max_grade=4, grade_part=part3, grade=2 * sum(l3_ok),
            description=tr("VRF et L3VNI des leaves"),
        )
        self.add_grade_element(
            title=no_tr("irb_gateway"), max_grade=4, grade_part=part3, grade=2 * sum(gw_ok),
            description=tr("passerelle anycast sur les deux leaves"),
        )
        self.add_grade_element(
            title=no_tr("irb_suppress"), max_grade=2, grade_part=part3, grade=sum(sup_ok),
            description=tr("suppression ARP"),
        )
        l3_bridge1 = (irb_vnis['irb_leaf1'].get(d.irb_l3vni) or {}).get('svi')
        l3_bridge2 = (irb_vnis['irb_leaf2'].get(d.irb_l3vni) or {}).get('svi')
        macip = evpn_routes(irb_routes['irb_leaf1'], route_type=2, ip=ip('irb_b2'))
        macip_ok = [any(r['vnis'] == [d.irb_vni_b, d.irb_l3vni] for r in macip),
                    bool(l3_bridge1) and _route_via(irb_k['irb_leaf1'], f"{ip('irb_b2')}/32", lo('irb_leaf2'), l3_bridge1),
                    bool(l3_bridge2) and _route_via(irb_k['irb_leaf2'], f"{ip('irb_a1')}/32", lo('irb_leaf1'), l3_bridge2)]
        self.add_grade_element(
            title=no_tr("irb_macip"), max_grade=3, grade_part=part3, grade=sum(macip_ok),
            description=tr("routes MAC/IP et routes des hôtes dans la VRF"),
        )
        type5_ok = [bool(evpn_routes(irb_routes['irb_leaf1'], route_type=5, network=net('irb_ext_net'),
                                     nexthop=lo('irb_border'))),
                    bool(evpn_routes(irb_routes['irb_leaf1'], route_type=5, network=net('irb_net_b'),
                                     nexthop=lo('irb_leaf2'))),
                    bool(evpn_routes(irb_routes['irb_border'], route_type=5, network=net('irb_net_a'), local=False))]
        self.add_grade_element(
            title=no_tr("irb_type5"), max_grade=3, grade_part=part3, grade=sum(type5_ok),
            description=tr("routes de type 5"),
        )
        self.add_grade_element(
            title=no_tr("irb_ping"), max_grade=6, grade_part=part3, grade=3 * int(irb_ping_b) + 3 * int(irb_ping_ext),
            description=tr("routage entre sous-réseaux et vers l'extérieur"),
        )
        self.add_grade_element(
            title=no_tr("irb_q_l3vni"), max_grade=1, grade_part=part3, grade=int(_int(q3.get('l3vni')) == d.irb_l3vni),
            description=tr("VNI des paquets routés"),
        )
        self.add_grade_element(
            title=no_tr("irb_q_mac"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
            grade=int(_norm(q3.get('mac')) == 'rmac'), description=tr("router MAC"),
        )
        self.add_grade_element(
            title=no_tr("irb_q_silent"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
            grade=int(_norm(q3.get('silent')) == 'unreachable'), description=tr("hôte silencieux"),
        )
        self.add_grade_element(
            title=no_tr("irb_q_sym"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
            grade=int(_norm(q3.get('sym')) == 'own'), description=tr("IRB symétrique"),
        )

        # =====================================================================
        # Part 4 — troubleshooting (fix)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("fix"), tr("Partie 4 — dépannage d'une fabrique EVPN (site fix)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Une fabrique EVPN en panne"),
            hash="7b9181c4a5efc853",
            description=tr("""
Le site `fix` est une petite fabrique EVPN : `fix_spine`, route reflector de `fix_leaf1` et
`fix_leaf2`, et un VNI **{vni}** (sous-réseau `{subnet}`) qui relie `fix_h1` (derrière `fix_leaf1`) et
`fix_h2` (derrière `fix_leaf2`). OSPF, les sessions EVPN, les interfaces `vxlan` et les ponts sont
configurés. Pourtant `fix_h1` ne joint pas `fix_h2` : **quatre pannes** ont été glissées dans la
configuration (section @@ref:evpn-debug@@).

Trouvez et corrigez chaque panne sans tout reconfigurer : suivez le chemin d'une route EVPN et d'une
trame d'un leaf à l'autre, dans les deux sens.
""").format(vni=d.fix_vni, subnet=net('fix_net'))
            + hint(tr("""
**Indice 1.** La section @@ref:evpn-debug@@ donne les cinq étapes à vérifier, dans l'ordre, et un
tableau des symptômes ; la configuration attendue d'un leaf et d'un spine est dans la section
@@ref:evpn-frr@@.
"""))
            + hint(tr("""
**Indice 2.** Les deux leaves devraient être le miroir l'un de l'autre : lancez chaque commande sur les
deux, et cherchez la différence.

- `ip -d link show {vx}` : le VNI est le nombre qui suit `vxlan id` ; le nom de l'interface ne prouve
  rien.
- `ip -br link show master {br}` : deux ports attendus, `eth1` et `{vx}`.
- `show bgp l2vpn evpn vni` : `Advertise All VNI flag`, et le nombre de VNI que BGP connaît.
- `show running-config` sur `fix_spine` : comparez ses lignes `neighbor` à celles d'`irb_spine`, un spine qui
  fonctionne.

Une panne en cache une autre : `fix_h1` ne joint `fix_h2` qu'une fois les quatre corrigées.
""").format(vx=vx(d.fix_vni), br=br(d.fix_vni)), level=2)
            + hint(tr("""
**Indice 3.** Sur `fix_leaf1` :

```
{l1}
```

Sur `fix_leaf2` :

```
{l2}
```

puis dans `vtysh`, entre `configure terminal` et `end` (et `write`) :

```
{f2}
```

Sur `fix_spine`, de même dans `vtysh` :

```
{sp}
```
""").format(l1="\n".join(ns.solution_fix()['fix_leaf1']['sh']),
                  l2="\n".join(ns.solution_fix()['fix_leaf2']['sh']),
                  f2="\n".join(ns.solution_fix()['fix_leaf2']['vtysh']),
                  sp="\n".join(ns.solution_fix()['fix_spine']['vtysh'])), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Évaluation : `fix_vni` (3 : l'interface `vxlan` de `fix_leaf2` a le VNI {vni}, dans le pont
d'`eth1`), `fix_rr` (3 : `fix_spine` a un client du route reflector ; un seul suffit pour que les routes
passent dans les deux sens), `fix_advertise` (3 :
`advertise-all-vni` sur `fix_leaf2`), `fix_bridge` (3 : l'interface `vxlan` de `fix_leaf1` dans le pont
d'`eth1`), `fix_ping` (4), `fix_macs` (2 : `fix_leaf1` a installé l'adresse MAC de `fix_h2` derrière
`fix_leaf2`) ; pour l'enseignant seulement : `fix_q_vni`, `fix_q_rr` (1 chacun).
"""), solution=_mixed_text(ns.solution_fix()), vni=d.fix_vni)),
        )
        cheat_fix = {'vni': 'recreate', 'rr': 'rr_client'}
        q4 = self.question_form(
            section=self.section(1),
            title=tr("Ce que montraient les pannes"),
            hash="73f75eb9a366b59d",
            description=tr("""
- pour corriger le VNI d'une interface `vxlan` :
  @@{vni:>il faut la supprimer et la recréer>>>recreate|ip link set … type vxlan id N suffit>>>set|il faut redémarrer FRR>>>frr|il faut changer le nom de l'interface>>>name}@@
- l'interface `vxlan` de `fix_leaf1` remise dans son pont, `fix_leaf2` recevait les routes de `fix_leaf1` :
  @@{rr:>non, tant qu'aucun leaf n'était client du route reflector>>>rr_client|oui, dès que la session était établie>>>yes|non, tant que les RT différaient>>>rt|non, tant que fix_leaf2 n'annonçait pas ses VNI>>>advertise}@@
""")
            + hint(tr("""
**Indice 1.** Ce que l'on peut changer sur une interface `vxlan` existante est dans la liste de la
section @@ref:vxlan-linux@@ ; ce qu'un routeur iBGP transmet à ses voisins, dans la section
@@ref:evpn-frr@@.
"""))
            + hint(tr("""
**Indice 2.**

- Pour le VNI, le noyau répond lui-même : essayez de changer celui d'une interface `vxlan`, et lisez son
  message.
- Pour les routes, suivez le chemin de l'une d'elles : `fix_leaf1` l'annonce au spine, puis le spine la
  transmet, ou non, à `fix_leaf2`. Regardez quel rôle la configuration du spine donne à chaque voisin.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `fix_leaf2`, la commande que propose l'une des réponses, avec un numéro quelconque :

```
ip link set {vx} type vxlan id 100
```

Sur `fix_spine`, le rôle donné à chaque voisin :

```
vtysh -c 'show running-config' | grep neighbor
```

Relisez alors le paragraphe de la section @@ref:evpn-frr@@ qui suit l'exemple du leaf.
""").format(vx=vx(d.fix_vni)), level=3)
            + instructor(tr("""
**Solution.** Il faut la supprimer et la recréer (« Cannot change VNI ») ; non, tant qu'aucun leaf
n'était client du route reflector : le spine avait la route et ne la transmettait pas. Un seul client
suffit pour que les routes passent dans les deux sens.

Évaluation, pour l'enseignant seulement : `fix_q_vni`, `fix_q_rr` (1 chacun).
""")),
            cheat_answers={"final": cheat_fix, "solve_fix": cheat_fix},
        )
        fix_devices = {leaf: vxlan_devices(fix_links[leaf]) for leaf in LEAVES['fix']}
        dev2 = vxlan_of_vni(fix_devices['fix_leaf2'], d.fix_vni)
        dev1 = vxlan_of_vni(fix_devices['fix_leaf1'], d.fix_vni)
        spine_af = evpn_family((fix_cfg['fix_spine'] or {}).get('router_bgp'))
        clients = [leaf for leaf in LEAVES['fix']
                   if (spine_af['neighbors'].get(str(lo(leaf))) or {}).get('route_reflector_client')]
        # one client is enough: the spine reflects its routes to the other leaf, and those of the other
        # to it.  A project started with fix_leaf2 as a client needs fix_leaf1; there, the routes of
        # fix_leaf1 came with its bridge: the answer 'bridge' of its form was right too
        rr_client = bool(clients) if d.fix_no_client else 'fix_leaf1' in clients
        rr_answers = ('rr_client',) if d.fix_no_client else ('rr_client', 'bridge')
        self.add_grade_element(
            title=no_tr("fix_vni"), max_grade=3, grade_part=part4,
            grade=3 * int(_port_ok(fix_links['fix_leaf2'], fix_devices['fix_leaf2'], dev2, 'eth1')),
            description=tr("VNI de fix_leaf2"),
        )
        self.add_grade_element(
            title=no_tr("fix_rr"), max_grade=3, grade_part=part4, grade=3 * int(rr_client),
            description=tr("fix_spine reflète les routes des leaves"),
        )
        self.add_grade_element(
            title=no_tr("fix_advertise"), max_grade=3, grade_part=part4,
            grade=3 * int(evpn_family((fix_cfg['fix_leaf2'] or {}).get('router_bgp'))['advertise_all_vni']),
            description=tr("advertise-all-vni sur fix_leaf2"),
        )
        self.add_grade_element(
            title=no_tr("fix_bridge"), max_grade=3, grade_part=part4,
            grade=3 * int(_port_ok(fix_links['fix_leaf1'], fix_devices['fix_leaf1'], dev1, 'eth1')),
            description=tr("interface vxlan de fix_leaf1 dans son pont"),
        )
        self.add_grade_element(
            title=no_tr("fix_ping"), max_grade=4, grade_part=part4, grade=4 * int(fix_ping),
            description=tr("fix_h1 joint fix_h2"),
        )
        installed = remote_macs(fix_fdb, dev1, extern_only=True) if dev1 else {}
        self.add_grade_element(
            title=no_tr("fix_macs"), max_grade=2, grade_part=part4,
            grade=2 * int(fix_ping and bool(fix_mac) and installed.get(fix_mac) == str(lo('fix_leaf2'))),
            description=tr("adresse MAC distante installée par EVPN"),
        )
        self.add_grade_element(
            title=no_tr("fix_q_vni"), max_grade=1, grade_part=part4, scope=CHOICE_SCOPE,
            grade=int(_norm(q4.get('vni')) == 'recreate'), description=tr("changer un VNI"),
        )
        self.add_grade_element(
            title=no_tr("fix_q_rr"), max_grade=1, grade_part=part4, scope=CHOICE_SCOPE,
            grade=int(_norm(q4.get('rr')) in rr_answers), description=tr("client du route reflector"),
        )

        # =====================================================================
        # Part 5 — multicast underlay (mc, bonus)
        # =====================================================================
        part5 = self.add_grade_part(no_tr("mcast"), tr("Partie 5 — un underlay multicast (site mc, bonus)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Inonder par un groupe multicast (bonus)"),
            hash="940e7a22e03b4fc1",
            description=tr("""
`mc_vtep1`, `mc_vtep2` et `mc_vtep3` sont reliés par le routeur `mc_r` (OSPF fonctionne) ; chaque VTEP
a déjà un pont `{br}` avec `eth1`, vers son hôte (`mc_h1` à `mc_h3`, sous-réseau `{subnet}`). Ici, pas
de liste d'inondation : le trafic BUM du VNI **{vni}** doit passer par le groupe **{group}** (section
@@ref:mcast-underlay@@).

1. Sur chaque VTEP, créez l'interface `vxlan` du VNI {vni} avec ce groupe, et branchez-la sur le pont.
2. Sur `mc_r`, activez PIM et IGMP sur les interfaces vers les VTEP, et faites de `mc_r` le RP des
   groupes `239.0.0.0/8`.
3. Vérifiez que les hôtes se joignent ; regardez `show ip mroute` sur `mc_r` et la table des
   interfaces `vxlan`.
""").format(br=br(d.mc_vni), subnet=net('mc_net'), vni=d.mc_vni, group=d.mc_group)
            + hint(tr("""
**Indice 1.** La section @@ref:mcast-underlay@@ a tout : la création de l'interface avec un groupe, ses
trois pièges, et la configuration du routeur.
"""))
            + hint(tr("""
**Indice 2.**

- `'group' requires 'dev' to be specified` : donnez l'interface qui mène à `mc_r`. N'ajoutez pas
  `local`.
- Tout semble en place, mais aucun `ping` ne passe : lisez le TTL dans `ip -d link show {vx}`.
  `ttl auto` veut dire 1 pour un groupe, et `mc_r` ne route pas ces paquets. Il se change à chaud
  (`ip link set {vx} type vxlan ttl …`).
- Sur `mc_r`, `show ip igmp groups` doit lister `{group}` sur les **trois** interfaces, et
  `show ip pim rp-info` répondre `yes` sous `I am RP`. N'oubliez pas `ip pim` sur `lo`, qui porte
  l'adresse du RP ; le message `No Path to RP address specified`, affiché avant cette commande, est sans
  gravité.
- Les entrées `(S,G)` de `show ip mroute` n'apparaissent qu'après un premier paquet d'un hôte.
""").format(vx=vx(d.mc_vni), group=d.mc_group), level=2)
            + hint(tr("""
**Indice 3.** Sur **chacun** des trois VTEP :

```
{v}
```

Sur `mc_r`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{r}
```
""").format(v="\n".join(ns.solution_mcast()['mc_vtep1']['sh']),
                  r="\n".join(ns.solution_mcast()['mc_r']['vtysh'])), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Sans `ttl`, les paquets multicast partent avec un TTL de 1 et `mc_r` ne les route pas ; avec `local`
(l'interface de bouclage), `mc_r` ne prend pas en charge une source qui n'est pas directement
connectée.

Évaluation (bonus) : `mc_vxlan` (2 : les trois VTEP ont une interface du VNI {vni} avec le groupe
{group}, un TTL supérieur à 1, dans le pont d'`eth1`), `mc_mroute` (2 : sur `mc_r`, l'entrée `(*,G)` du
groupe vers les trois VTEP, puis une entrée `(S,G)` d'un VTEP), `mc_ping` (2 : `mc_h1` joint `mc_h2` et
`mc_h3`).
"""), solution=_mixed_text(ns.solution_mcast()), vni=d.mc_vni, group=d.mc_group)),
        )
        mc_ok = []
        for m in MC_VTEPS:
            devices = vxlan_devices(mc_links[m])
            dev = vxlan_of_vni(devices, d.mc_vni)
            mc_ok.append(dev is not None and _port_ok(mc_links[m], devices, dev, 'eth1')
                         and devices[dev]['group'] == d.mc_group and devices[dev]['ttl'] > 1)
        star = mc_routes.get(('*', d.mc_group)) or {}
        sources = {str(addr(m, f"mc_u{i + 1}")) for i, m in enumerate(MC_VTEPS)}
        sg = any(key[1] == d.mc_group and key[0] in sources for key in mc_routes)
        self.add_grade_element(
            title=no_tr("mc_vxlan"), max_grade=2, grade_part=part5, bonus=True, grade=2 * int(all(mc_ok)),
            description=tr("interfaces VXLAN multicast"),
        )
        self.add_grade_element(
            title=no_tr("mc_mroute"), max_grade=2, grade_part=part5, bonus=True,
            grade=int({'eth0', 'eth1', 'eth2'} <= set(star.get('oil') or [])) + int(sg),
            description=tr("routes multicast de mc_r"),
        )
        self.add_grade_element(
            title=no_tr("mc_ping"), max_grade=2, grade_part=part5, bonus=True, grade=2 * int(all(mc_pings)),
            description=tr("les hôtes se joignent"),
        )


_TRANSLATIONS = {'en': {
    "VXLAN et EVPN : réseau overlay d'un data centre": "VXLAN and EVPN: data centre overlay network",
    """
**Sommaire**
""": """
**Contents**
""",
    "Overlay et underlay": "Overlay and underlay",
    """
Un data centre moderne est une **fabrique IP** : des *leaves* (les commutateurs de bord, qui
reçoivent les serveurs) reliés à des *spines*, tous routés. Ce réseau routé, l'**underlay**, offre de
nombreux chemins de même coût et se passe de spanning tree. Les machines virtuelles et les
conteneurs veulent pourtant souvent partager un réseau de niveau 2 (une même adresse de sous-réseau,
la migration d'une machine d'un serveur à l'autre), et les clients d'un hébergeur veulent leurs
propres réseaux isolés.

On construit donc des réseaux de niveau 2 **virtuels** par-dessus l'underlay : c'est l'**overlay**.
Chaque trame Ethernet est encapsulée dans un paquet IP qui traverse l'underlay. Les équipements qui
encapsulent et décapsulent sont les **VTEP** (*VXLAN Tunnel End Point*) : en général les leaves, ou
l'hyperviseur lui-même.

- un segment de niveau 2 est désigné par un **VNI** (*VXLAN Network Identifier*) de 24 bits : 16
  millions de segments, au lieu des 4094 VLAN de 802.1Q ;
- l'underlay ne connaît que les adresses des VTEP (une interface de bouclage par VTEP, annoncée
  par l'IGP) ; il ignore tout des machines de l'overlay.
""": """
A modern data centre is an **IP fabric**: *leaves* (the edge switches, which the servers connect
to) linked to *spines*, all of them routed. This routed network, the **underlay**, offers many
equal-cost paths and needs no spanning tree. Virtual machines and containers nevertheless often
want to share a layer-2 network (the same subnet address, the migration of a machine from one
server to another), and the customers of a hosting provider want their own isolated networks.

So **virtual** layer-2 networks are built on top of the underlay: this is the **overlay**. Each
Ethernet frame is encapsulated in an IP packet that crosses the underlay. The devices that
encapsulate and decapsulate are the **VTEPs** (*VXLAN Tunnel End Points*): usually the leaves, or
the hypervisor itself.

- a layer-2 segment is identified by a 24-bit **VNI** (*VXLAN Network Identifier*): 16 million
  segments, instead of the 4094 VLANs of 802.1Q;
- the underlay only knows the addresses of the VTEPs (one loopback interface per VTEP, advertised
  by the IGP); it knows nothing of the machines of the overlay.
""",
    "L'encapsulation VXLAN": "VXLAN encapsulation",
    """
VXLAN (RFC 7348) transporte la trame Ethernet complète dans un datagramme **UDP**, port de
destination **4789** :

```
| Ethernet ext. | IPv4 ext. | UDP     | VXLAN         | trame Ethernet d'origine     |
| 14 octets     | 20 octets | 8 oct.  | 8 octets      | (en-tête 14 + données)       |
                  VTEP -> VTEP  dport 4789  flags I + VNI
```

- l'en-tête VXLAN (8 octets) porte le drapeau *I* (VNI valide) et le VNI ;
- le **port source UDP** est calculé par un hachage de la trame intérieure : deux flux différents
  prennent des chemins différents dans un underlay à chemins multiples (ECMP) ;
- le surcoût est de **50 octets** (14 + 20 + 8 + 8) : une trame dont le paquet IP fait 1500 octets
  devient un paquet IP de 1550 octets dans l'underlay (section @@ref:mtu@@).

`tcpdump` et `tshark` décodent VXLAN sur le port 4789 : `tcpdump -nei eth0 udp port 4789` montre
l'en-tête extérieur, le VNI puis la trame intérieure.
""": """
VXLAN (RFC 7348) carries the complete Ethernet frame in a **UDP** datagram, destination port
**4789**:

```
| outer Ethernet | outer IPv4 | UDP     | VXLAN         | original Ethernet frame      |
| 14 bytes       | 20 bytes   | 8 bytes | 8 bytes       | (14-byte header + data)      |
                   VTEP -> VTEP  dport 4789  flags I + VNI
```

- the VXLAN header (8 bytes) carries the *I* flag (valid VNI) and the VNI;
- the **UDP source port** is computed from a hash of the inner frame: two different flows take
  different paths in an underlay with multiple paths (ECMP);
- the overhead is **50 bytes** (14 + 20 + 8 + 8): a frame whose IP packet is 1500 bytes long
  becomes a 1550-byte IP packet in the underlay (section @@ref:mtu@@).

`tcpdump` and `tshark` decode VXLAN on port 4789: `tcpdump -nei eth0 udp port 4789` shows the outer
header, the VNI, then the inner frame.
""",
    "VXLAN sous Linux": "VXLAN on Linux",
    """
Linux réalise un VTEP avec une interface de type `vxlan`, branchée sur un pont (`bridge`) avec les
interfaces des machines du segment :

```
ip link add vxlan100 type vxlan id 100 local 10.0.15.11 dstport 4789
ip link add br100 type bridge
ip link set vxlan100 master br100
ip link set eth1 master br100
ip link set vxlan100 up
ip link set br100 up
ip link set eth1 up
```

- `id` : le VNI ; `local` : l'adresse source des paquets VXLAN (l'interface de bouclage du VTEP) ;
  `dstport 4789` : le port de l'IANA (Linux utilise 8472 par défaut, un reste de l'histoire) ;
- `nolearning` désactive l'apprentissage des adresses MAC dans les paquets reçus (avec EVPN, c'est
  BGP qui les installe) ;
- le VNI d'une interface existante **ne peut pas être changé** : il faut la supprimer et la
  recréer ;
- sans `dev`, l'interface a une MTU de 1500 ; avec `dev eth0`, elle prend celle d'`eth0` moins 50.

| commande | ce qu'elle montre |
|----------|-------------------|
| `ip -d link show vxlan100` | les paramètres : `vxlan id 100 local … dstport 4789 nolearning ttl …` |
| `ip -br link show master br100` | les ports du pont |
| `bridge fdb show dev vxlan100` | la table de l'interface : liste d'inondation (`00:00:00:00:00:00 dst …`) et adresses MAC distantes (`dst` = le VTEP) |
| `bridge fdb show br br100` | toute la table du pont |
""": """
Linux implements a VTEP with an interface of type `vxlan`, attached to a bridge (`bridge`) together
with the interfaces of the machines of the segment:

```
ip link add vxlan100 type vxlan id 100 local 10.0.15.11 dstport 4789
ip link add br100 type bridge
ip link set vxlan100 master br100
ip link set eth1 master br100
ip link set vxlan100 up
ip link set br100 up
ip link set eth1 up
```

- `id`: the VNI; `local`: the source address of the VXLAN packets (the loopback interface of the
  VTEP); `dstport 4789`: the IANA port (Linux uses 8472 by default, a leftover of history);
- `nolearning` disables the learning of MAC addresses from the received packets (with EVPN, BGP
  installs them);
- the VNI of an existing interface **cannot be changed**: it has to be deleted and created
  again;
- without `dev`, the interface has an MTU of 1500; with `dev eth0`, it takes that of `eth0` minus 50.

| command | what it shows |
|----------|-------------------|
| `ip -d link show vxlan100` | the parameters: `vxlan id 100 local … dstport 4789 nolearning ttl …` |
| `ip -br link show master br100` | the ports of the bridge |
| `bridge fdb show dev vxlan100` | the table of the interface: flood list (`00:00:00:00:00:00 dst …`) and remote MAC addresses (`dst` = the VTEP) |
| `bridge fdb show br br100` | the whole table of the bridge |
""",
    "Le trafic BUM et l'apprentissage": "BUM traffic and learning",
    """
Un pont doit inonder le trafic **BUM** (*Broadcast, Unknown unicast, Multicast*) : une requête ARP,
une trame vers une adresse MAC qu'il ne connaît pas encore. Un VTEP l'envoie à tous les VTEP qui
portent le même VNI, de deux manières :

- la **réplication en tête de réseau** (*head-end replication*, HER) : le VTEP envoie une copie en
  unicast à chaque VTEP de sa **liste d'inondation**. Sous Linux, cette liste est faite d'entrées
  `00:00:00:00:00:00` de la table de l'interface `vxlan` :

```
bridge fdb append 00:00:00:00:00:00 dev vxlan100 dst 10.0.15.12
bridge fdb append 00:00:00:00:00:00 dev vxlan100 dst 10.0.15.13
```

- un **groupe multicast** par VNI : le VTEP envoie une seule copie au groupe, l'underlay la
  distribue aux VTEP abonnés (section @@ref:mcast-underlay@@).

Dans les deux cas, le VTEP **apprend** l'adresse MAC source des trames qu'il décapsule et l'associe
au VTEP qui les a envoyées (`… dst 10.0.15.12 self`) : les trames suivantes vers cette adresse
partent en unicast vers ce seul VTEP. C'est le modèle *flood and learn* de VXLAN « nu » : il
fonctionne, mais la liste d'inondation est écrite à la main sur chaque VTEP, et toutes les adresses
s'apprennent en inondant. EVPN (section @@ref:evpn@@) remplace les deux par BGP.
""": """
A bridge must flood **BUM** traffic (*Broadcast, Unknown unicast, Multicast*): an ARP request, a
frame to a MAC address it does not know yet. A VTEP sends it to every VTEP that carries the same
VNI, in one of two ways:

- **head-end replication** (HER): the VTEP sends a unicast copy to each VTEP of its **flood
  list**. On Linux, this list is made of `00:00:00:00:00:00` entries in the table of the `vxlan`
  interface:

```
bridge fdb append 00:00:00:00:00:00 dev vxlan100 dst 10.0.15.12
bridge fdb append 00:00:00:00:00:00 dev vxlan100 dst 10.0.15.13
```

- one **multicast group** per VNI: the VTEP sends a single copy to the group, and the underlay
  delivers it to the VTEPs that joined it (section @@ref:mcast-underlay@@).

In both cases, the VTEP **learns** the source MAC address of the frames it decapsulates and
associates it with the VTEP that sent them (`… dst 10.0.15.12 self`): the following frames to that
address go in unicast to that VTEP alone. This is the *flood and learn* model of "bare" VXLAN: it
works, but the flood list is written by hand on every VTEP, and every address is learned by
flooding. EVPN (section @@ref:evpn@@) replaces both with BGP.
""",
    "La MTU de l'underlay": "The MTU of the underlay",
    """
Une trame dont le paquet IP fait 1500 octets donne un paquet VXLAN de 1550 octets. Sur des liens à
1500 octets :

- le VTEP refuse d'envoyer un paquet trop grand avec le bit DF : il répond à l'hôte par un ICMP
  *fragmentation needed* (comme un routeur, bien qu'il soit un pont pour l'hôte), et l'hôte garde une
  **PMTU de 1450** pendant une dizaine de minutes (`ip route get <dest>` : `cache … mtu 1450`) ;
- un routeur de l'underlay dont le lien suivant est trop petit **fragmente** le paquet VXLAN (son bit
  DF n'est pas mis) : les fragments sont réassemblés par le VTEP d'arrivée, au prix de performances
  dégradées.

Deux remèdes : **augmenter la MTU de l'underlay** à au moins 1550 sur tous ses liens (les data
centres utilisent 9000, les *jumbo frames*), ou réduire la MTU des hôtes à 1450. Le premier ne
change rien pour les hôtes.

```
ip link set eth0 mtu 1600                  # sur les deux extrémités de chaque lien
ping -M do -s 1472 <dest>                  # un paquet de 1500 octets avec DF
mount -o rw,remount /proc/sys              # sur l'hôte ; sinon, la suivante : Read-only file system
ip route flush cache                       # oublier les PMTU apprises (sur l'hôte)
nstat -az IpFragCreates                    # les fragments créés par un routeur
```

OSPF compare la MTU des deux extrémités d'un lien : tant qu'elles diffèrent, l'adjacence reste
bloquée (état *ExStart*), et changer la MTU d'une interface relance ses adjacences.
""": """
A frame whose IP packet is 1500 bytes long gives a 1550-byte VXLAN packet. On 1500-byte links:

- the VTEP refuses to send a packet that is too big and has the DF bit: it answers the host with an
  ICMP *fragmentation needed* (like a router, although it is a bridge for the host), and the host
  keeps a **PMTU of 1450** for about ten minutes (`ip route get <dest>`: `cache … mtu 1450`);
- an underlay router whose next link is too small **fragments** the VXLAN packet (its DF bit is
  not set): the fragments are reassembled by the receiving VTEP, at the cost of degraded
  performance.

Two remedies: **raise the MTU of the underlay** to at least 1550 on all its links (data centres use
9000, *jumbo frames*), or lower the MTU of the hosts to 1450. The first changes nothing for the
hosts.

```
ip link set eth0 mtu 1600                  # on both ends of every link
ping -M do -s 1472 <dest>                  # a 1500-byte packet with DF
mount -o rw,remount /proc/sys              # on the host; otherwise, the next one: Read-only file system
ip route flush cache                       # forget the learned PMTUs (on the host)
nstat -az IpFragCreates                    # the fragments created by a router
```

OSPF compares the MTU of the two ends of a link: as long as they differ, the adjacency stays stuck
(*ExStart* state), and changing the MTU of an interface restarts its adjacencies.
""",
    "EVPN, un plan de contrôle pour VXLAN": "EVPN, a control plane for VXLAN",
    """
**EVPN** (*Ethernet VPN*, RFC 7432, et RFC 8365 pour VXLAN) annonce par **MP-BGP** ce que VXLAN
devait apprendre en inondant. Les VTEP sont des voisins BGP dans la famille **L2VPN EVPN** (AFI 25 /
SAFI 70) ; chaque route porte un RD, des RT (section @@ref:evpn-rd-rt@@) et la communauté étendue
d'encapsulation VXLAN (`ET:8`). Les types de route :

| type | nom | rôle |
|------|-----|------|
| 1 | *Ethernet Auto-Discovery* | multi-attachement d'un serveur à deux leaves (ESI) |
| 2 | *MAC/IP Advertisement* | une adresse MAC apprise sur un port local, avec son adresse IP si le VTEP la connaît |
| 3 | *Inclusive Multicast Ethernet Tag* | « je porte ce VNI » : construit la liste d'inondation des autres VTEP |
| 4 | *Ethernet Segment* | élection du *designated forwarder* d'un segment multi-attaché |
| 5 | *IP Prefix* | un préfixe IP, pour router entre VNI et vers l'extérieur (section @@ref:type5@@) |

Ce que gagne la fabrique :

- la liste d'inondation de chaque VNI se construit seule (routes de type 3) : ajouter un VTEP ne
  demande de configurer que lui ;
- les adresses MAC distantes sont installées dès leur apprentissage par le leaf local (routes de type
  2), sans inondation : `bridge fdb` les marque `extern_learn` ;
- un leaf qui connaît aussi l'adresse IP d'un hôte peut répondre lui-même aux requêtes ARP (section
  @@ref:arp-suppression@@) et router (section @@ref:irb@@).
""": """
**EVPN** (*Ethernet VPN*, RFC 7432, and RFC 8365 for VXLAN) advertises with **MP-BGP** what VXLAN
had to learn by flooding. The VTEPs are BGP neighbours in the **L2VPN EVPN** family (AFI 25 /
SAFI 70); each route carries an RD, RTs (section @@ref:evpn-rd-rt@@) and the VXLAN encapsulation
extended community (`ET:8`). The route types:

| type | name | role |
|------|-----|------|
| 1 | *Ethernet Auto-Discovery* | multihoming of a server to two leaves (ESI) |
| 2 | *MAC/IP Advertisement* | a MAC address learned on a local port, with its IP address if the VTEP knows it |
| 3 | *Inclusive Multicast Ethernet Tag* | "I carry this VNI": builds the flood list of the other VTEPs |
| 4 | *Ethernet Segment* | election of the *designated forwarder* of a multihomed segment |
| 5 | *IP Prefix* | an IP prefix, to route between VNIs and to the outside (section @@ref:type5@@) |

What the fabric gains:

- the flood list of each VNI builds itself (type 3 routes): adding a VTEP only requires
  configuring that VTEP;
- the remote MAC addresses are installed as soon as the local leaf learns them (type 2 routes),
  without flooding: `bridge fdb` marks them `extern_learn`;
- a leaf that also knows the IP address of a host can answer the ARP requests itself (section
  @@ref:arp-suppression@@) and route (section @@ref:irb@@).
""",
    "RD et RT en EVPN": "RD and RT in EVPN",
    """
Comme pour les VPN BGP/MPLS, chaque VNI a un **RD** (il rend uniques les routes de deux VNI qui
annoncent la même adresse) et des **RT** d'import et d'export (elles décident quel VNI importe une
route). FRR les calcule tout seul :

- **RD automatique** : `adresse-du-routeur:numéro`, où le numéro est un index interne attribué à
  chaque VNI (ni le VNI ni une valeur prévisible) ;
- **RT automatique** : `AS:VNI` ; deux leaves du même AS qui portent le même VNI ont donc la même RT,
  sans rien configurer. Entre deux AS (eBGP), les RT automatiques diffèrent (`65101:100` et
  `65102:100`), et FRR importe tout de même la route : il ne compare que la partie VNI d'une RT
  automatique.

On peut les fixer à la main, VNI par VNI :

```
router bgp 65000
 address-family l2vpn evpn
  vni 100
   rd 10.0.15.11:100
   route-target import 65000:100
   route-target export 65000:100
  exit-vni
```
""": """
As for BGP/MPLS VPNs, each VNI has an **RD** (it keeps distinct the routes of two VNIs that
advertise the same address) and import and export **RTs** (they decide which VNI imports a route). FRR
computes them on its own:

- **automatic RD**: `router-address:number`, where the number is an internal index assigned to
  each VNI (neither the VNI nor a predictable value);
- **automatic RT**: `AS:VNI`; two leaves of the same AS that carry the same VNI therefore have the
  same RT, without any configuration. Between two ASes (eBGP), the automatic RTs differ
  (`65101:100` and `65102:100`), and FRR still imports the route: it only compares the VNI part of
  an automatic RT.

They can be set by hand, VNI by VNI:

```
router bgp 65000
 address-family l2vpn evpn
  vni 100
   rd 10.0.15.11:100
   route-target import 65000:100
   route-target export 65000:100
  exit-vni
```
""",
    "EVPN avec FRR": "EVPN with FRR",
    """
Les interfaces `vxlan` (avec `nolearning`) et leurs ponts existent déjà dans le noyau ; FRR les
découvre. Sur un leaf :

```
configure terminal
router bgp 65000
 bgp router-id 10.0.15.11
 no bgp default ipv4-unicast
 neighbor 10.0.15.1 remote-as 65000
 neighbor 10.0.15.1 update-source lo
 address-family l2vpn evpn
  neighbor 10.0.15.1 activate
  advertise-all-vni
 exit-address-family
exit
end
write
```

- `advertise-all-vni` : annoncer tous les VNI du noyau, et installer dans le noyau ce qu'annoncent
  les autres ; sans lui, BGP échange la famille EVPN mais ignore les VNI ;
- la session part de l'interface de bouclage, que l'IGP de l'underlay annonce.

Les leaves forment des sessions **iBGP** avec les spines. Un routeur iBGP ne transmet pas à un voisin
iBGP ce qu'il a appris d'un autre voisin iBGP : sans maillage complet entre les leaves, le spine doit
être **route reflector**, et chaque leaf son client :

```
router bgp 65000
 bgp router-id 10.0.15.1
 no bgp default ipv4-unicast
 neighbor 10.0.15.11 remote-as 65000
 neighbor 10.0.15.11 update-source lo
 address-family l2vpn evpn
  neighbor 10.0.15.11 activate
  neighbor 10.0.15.11 route-reflector-client
 exit-address-family
exit
```

Le spine ne porte aucun VNI et n'est pas un VTEP : il ne fait que refléter les routes ; les paquets
VXLAN le traversent comme n'importe quel paquet IP.

| commande | ce qu'elle montre |
|----------|-------------------|
| `show bgp l2vpn evpn summary` | les sessions EVPN |
| `show bgp l2vpn evpn route` | la table EVPN, rangée par RD (`[2]:…:[MAC]`, `[3]:…:[VTEP]`, `[5]:…:[préfixe]`) |
| `show bgp l2vpn evpn route type macip` / `multicast` / `prefix` | les routes d'un type |
| `show bgp l2vpn evpn vni` | les VNI de BGP : RD, RT d'import et d'export |
| `show evpn vni` / `show evpn vni detail` | les VNI de zebra et leurs VTEP distants |
| `show evpn mac vni all` | les adresses MAC locales et distantes |
""": """
The `vxlan` interfaces (with `nolearning`) and their bridges already exist in the kernel; FRR
discovers them. On a leaf:

```
configure terminal
router bgp 65000
 bgp router-id 10.0.15.11
 no bgp default ipv4-unicast
 neighbor 10.0.15.1 remote-as 65000
 neighbor 10.0.15.1 update-source lo
 address-family l2vpn evpn
  neighbor 10.0.15.1 activate
  advertise-all-vni
 exit-address-family
exit
end
write
```

- `advertise-all-vni`: advertise every VNI of the kernel, and install in the kernel what the
  others advertise; without it, BGP exchanges the EVPN family but ignores the VNIs;
- the session starts from the loopback interface, which the IGP of the underlay advertises.

The leaves form **iBGP** sessions with the spines. An iBGP router does not pass on to an iBGP
neighbour what it learned from another iBGP neighbour: without a full mesh between the leaves, the
spine must be a **route reflector**, and each leaf its client:

```
router bgp 65000
 bgp router-id 10.0.15.1
 no bgp default ipv4-unicast
 neighbor 10.0.15.11 remote-as 65000
 neighbor 10.0.15.11 update-source lo
 address-family l2vpn evpn
  neighbor 10.0.15.11 activate
  neighbor 10.0.15.11 route-reflector-client
 exit-address-family
exit
```

The spine carries no VNI and is not a VTEP: it only reflects the routes; the VXLAN packets cross it
like any other IP packet.

| command | what it shows |
|----------|-------------------|
| `show bgp l2vpn evpn summary` | the EVPN sessions |
| `show bgp l2vpn evpn route` | the EVPN table, sorted by RD (`[2]:…:[MAC]`, `[3]:…:[VTEP]`, `[5]:…:[prefix]`) |
| `show bgp l2vpn evpn route type macip` / `multicast` / `prefix` | the routes of one type |
| `show bgp l2vpn evpn vni` | the VNIs of BGP: RD, import and export RTs |
| `show evpn vni` / `show evpn vni detail` | the VNIs of zebra and their remote VTEPs |
| `show evpn mac vni all` | the local and remote MAC addresses |
""",
    "La suppression ARP": "ARP suppression",
    """
Une route de type 2 peut porter, avec l'adresse MAC, l'**adresse IP** de l'hôte : le leaf l'apprend
dans sa table ARP, quand il a une adresse dans le sous-réseau (une SVI, section @@ref:irb@@). Les
autres leaves connaissent alors le couple IP / MAC de chaque hôte distant, et peuvent **répondre
eux-mêmes** aux requêtes ARP de leurs hôtes au lieu de les inonder dans toute la fabrique :

```
ip link set vxlan100 type bridge_slave neigh_suppress on
bridge -d link show dev vxlan100              # … neigh_suppress on …
show evpn arp-cache vni all                   # (vtysh) les couples IP / MAC connus
```

Le couple IP / MAC d'un hôte suit l'état de la table ARP du leaf : quand l'entrée vieillit (`STALE`),
FRR la marque *inactive* et retire la route MAC/IP correspondante.
""": """
A type 2 route can carry, with the MAC address, the **IP address** of the host: the leaf learns it
from its ARP table, when it has an address in the subnet (an SVI, section @@ref:irb@@). The other
leaves then know the IP / MAC pair of every remote host, and can **answer themselves** the ARP
requests of their hosts instead of flooding them through the whole fabric:

```
ip link set vxlan100 type bridge_slave neigh_suppress on
bridge -d link show dev vxlan100              # … neigh_suppress on …
show evpn arp-cache vni all                   # (vtysh) the known IP / MAC pairs
```

The IP / MAC pair of a host follows the state of the ARP table of the leaf: when the entry ages
(`STALE`), FRR marks it *inactive* and withdraws the corresponding MAC/IP route.
""",
    "Router entre VNI : l'IRB": "Routing between VNIs: IRB",
    """
Pour router entre deux VNI (deux sous-réseaux), le leaf donne une adresse au pont du VNI : c'est la
**SVI** (*Switched Virtual Interface*), passerelle des hôtes du segment. On parle d'**IRB**
(*Integrated Routing and Bridging*). Deux modèles :

- **IRB asymétrique** : le leaf d'entrée route vers le sous-réseau de destination, puis **pont** la
  trame dans le VNI de destination. Chaque leaf doit porter **tous** les VNI de tous les
  sous-réseaux, et apprendre toutes les adresses ;
- **IRB symétrique** : le leaf d'entrée route le paquet vers le **leaf de sortie**, dans un VNI de
  routage propre à la VRF, le **L3VNI** ; le leaf de sortie route une seconde fois vers l'hôte. Chaque
  leaf ne porte que les VNI de ses hôtes, plus le L3VNI.

En IRB symétrique, les sous-réseaux d'un client forment une **VRF** ; le L3VNI est le VNI de cette
VRF entre les VTEP. Chaque VTEP a une **adresse MAC de routeur** (*router MAC*), annoncée dans la
communauté étendue `Rmac` de ses routes ; la trame intérieure d'un paquet routé va de la *router
MAC* du leaf d'entrée à celle du leaf de sortie. Une route de type 2 MAC/IP porte alors **deux VNI**
(celui du segment, puis le L3VNI) et deux RT.
""": """
To route between two VNIs (two subnets), the leaf gives an address to the bridge of the VNI: this is
the **SVI** (*Switched Virtual Interface*), the gateway of the hosts of the segment. This is called
**IRB** (*Integrated Routing and Bridging*). Two models:

- **asymmetric IRB**: the ingress leaf routes to the destination subnet, then **bridges** the
  frame into the destination VNI. Every leaf must carry **all** the VNIs of all the subnets, and
  learn every address;
- **symmetric IRB**: the ingress leaf routes the packet to the **egress leaf**, in a routing VNI
  of the VRF, the **L3VNI**; the egress leaf routes a second time to the host. Each leaf only
  carries the VNIs of its hosts, plus the L3VNI.

In symmetric IRB, the subnets of a customer form a **VRF**; the L3VNI is the VNI of this VRF between
the VTEPs. Each VTEP has a **router MAC address** (*router MAC*), advertised in the `Rmac` extended
community of its routes; the inner frame of a routed packet goes from the *router MAC* of the
ingress leaf to that of the egress leaf. A type 2 MAC/IP route then carries **two VNIs** (that of
the segment, then the L3VNI) and two RTs.
""",
    "La passerelle anycast distribuée": "The distributed anycast gateway",
    """
Un hôte peut être branché sur n'importe quel leaf, et migrer d'un leaf à l'autre. Pour qu'il garde
sa passerelle, **tous les leaves** qui portent un VNI donnent à sa SVI la **même adresse IP et la
même adresse MAC** : chaque hôte trouve sa passerelle sur son propre leaf, le trafic routé ne
traverse jamais la fabrique pour atteindre une passerelle lointaine, et une migration ne change rien
pour l'hôte.

```
ip link set br100 address 02:00:5e:00:00:01      # la même sur tous les leaves
ip addr add 192.168.10.1/24 dev br100            # la même sur tous les leaves
```

Ces adresses ne sont jamais annoncées comme des hôtes : chaque leaf les considère comme locales.
""": """
A host can be connected to any leaf, and migrate from one leaf to another. So that it keeps its
gateway, **every leaf** that carries a VNI gives its SVI the **same IP address and the same MAC
address**: each host finds its gateway on its own leaf, routed traffic never crosses the fabric to
reach a distant gateway, and a migration changes nothing for the host.

```
ip link set br100 address 02:00:5e:00:00:01      # the same on every leaf
ip addr add 192.168.10.1/24 dev br100            # the same on every leaf
```

These addresses are never advertised as hosts: each leaf considers them local.
""",
    "IRB symétrique sous Linux et FRR": "Symmetric IRB on Linux and FRR",
    """
Le noyau d'abord, sur chaque leaf :

```
ip link add TENANT type vrf table 100            # la VRF
ip link set TENANT up
ip link add vxlan4000 type vxlan id 4000 local 10.0.15.11 dstport 4789 nolearning
ip link add br4000 type bridge                   # le L3VNI : interface vxlan + pont, dans la VRF
ip link set br4000 master TENANT
ip link set vxlan4000 master br4000
ip link set vxlan4000 up
ip link set br4000 up
ip link set br100 master TENANT                  # la SVI du VNI 100 dans la VRF
```

Puis FRR, qui associe le L3VNI à la VRF :

```
configure terminal
vrf TENANT
 vni 4000
exit-vrf
end
write
```

Le pont du L3VNI n'a pas d'adresse. Les routes des hôtes distants apparaissent dans la table de la
VRF sous la forme `192.168.20.15 via 10.0.15.12 dev br4000 onlink` : le prochain saut est le VTEP de
sortie, joint par une entrée de voisinage vers sa *router MAC*.

| commande | ce qu'elle montre |
|----------|-------------------|
| `show evpn vni` | le L3VNI (type `L3`) et sa VRF |
| `show vrf vni` | la VRF, son L3VNI et sa *router MAC* |
| `show evpn rmac vni all` | les *router MAC* des VTEP distants |
| `ip route show vrf TENANT`, `ip neigh show vrf TENANT` | ce que le noyau en a fait |
""": """
The kernel first, on each leaf:

```
ip link add TENANT type vrf table 100            # the VRF
ip link set TENANT up
ip link add vxlan4000 type vxlan id 4000 local 10.0.15.11 dstport 4789 nolearning
ip link add br4000 type bridge                   # the L3VNI: vxlan interface + bridge, in the VRF
ip link set br4000 master TENANT
ip link set vxlan4000 master br4000
ip link set vxlan4000 up
ip link set br4000 up
ip link set br100 master TENANT                  # the SVI of VNI 100 in the VRF
```

Then FRR, which associates the L3VNI with the VRF:

```
configure terminal
vrf TENANT
 vni 4000
exit-vrf
end
write
```

The bridge of the L3VNI has no address. The routes of the remote hosts appear in the table of the
VRF in the form `192.168.20.15 via 10.0.15.12 dev br4000 onlink`: the next hop is the egress VTEP,
reached through a neighbour entry pointing to its *router MAC*.

| command | what it shows |
|----------|-------------------|
| `show evpn vni` | the L3VNI (type `L3`) and its VRF |
| `show vrf vni` | the VRF, its L3VNI and its *router MAC* |
| `show evpn rmac vni all` | the *router MACs* of the remote VTEPs |
| `ip route show vrf TENANT`, `ip neigh show vrf TENANT` | what the kernel made of them |
""",
    "Les routes de type 5": "Type 5 routes",
    """
Les routes de type 2 ne décrivent que les hôtes que les leaves ont **déjà vus**. Deux cas ont besoin
de préfixes :

- un **hôte silencieux** : tant qu'il n'a rien émis, aucun leaf ne connaît son adresse et aucune
  route /32 ne mène à lui ; si le leaf d'entrée ne porte pas son VNI, il ne peut même pas le chercher
  par ARP. Chaque leaf annonce donc aussi ses **sous-réseaux** ; le leaf qui les porte fera la
  résolution ARP lui-même ;
- les **réseaux extérieurs** à la fabrique, connus d'un *border leaf* par une route statique ou un
  protocole de routage.

Une route de **type 5** annonce un préfixe d'une VRF, avec le L3VNI et la *router MAC* du VTEP qui
l'annonce. Avec FRR, dans l'instance BGP de la VRF :

```
configure terminal
router bgp 65000 vrf TENANT
 bgp router-id 10.0.15.11
 address-family ipv4 unicast
  redistribute connected               # ou redistribute static, des sessions...
 exit-address-family
 address-family l2vpn evpn
  advertise ipv4 unicast
 exit-address-family
exit
end
write
```

L'instance BGP de la VRF n'est pas nécessaire à l'IRB symétrique (les routes de type 2 suffisent) ;
elle l'est pour annoncer des routes de type 5.
""": """
Type 2 routes only describe the hosts that the leaves have **already seen**. Two cases need
prefixes:

- a **silent host**: as long as it has sent nothing, no leaf knows its address and no /32 route
  leads to it; if the ingress leaf does not carry its VNI, it cannot even look for it with ARP.
  Each leaf therefore also advertises its **subnets**; the leaf that carries them will do the ARP
  resolution itself;
- the **networks outside** the fabric, known to a *border leaf* through a static route or a
  routing protocol.

A **type 5** route advertises a prefix of a VRF, with the L3VNI and the *router MAC* of the VTEP
that advertises it. With FRR, in the BGP instance of the VRF:

```
configure terminal
router bgp 65000 vrf TENANT
 bgp router-id 10.0.15.11
 address-family ipv4 unicast
  redistribute connected               # or redistribute static, sessions...
 exit-address-family
 address-family l2vpn evpn
  advertise ipv4 unicast
 exit-address-family
exit
end
write
```

The BGP instance of the VRF is not needed for symmetric IRB (type 2 routes are enough); it is
needed to advertise type 5 routes.
""",
    "Un underlay multicast": "A multicast underlay",
    """
Au lieu d'une liste d'inondation, chaque VNI peut utiliser un **groupe multicast** : le VTEP envoie
le trafic BUM au groupe, et rejoint ce groupe (IGMP) pour recevoir celui des autres. L'underlay doit
router le multicast, en général avec **PIM-SM** (RP statique, arbre partagé puis arbre des sources) :

```
ip link add vxlan500 type vxlan id 500 group 239.1.1.5 dev eth0 ttl 5 dstport 4789
```

- `group` exige `dev` : l'interface par laquelle le VTEP rejoint le groupe et l'envoie ;
- le **TTL par défaut d'un paquet VXLAN multicast est 1** : il ne franchirait aucun routeur ; `ttl`
  le fixe ;
- un routeur PIM ne prend en charge (enregistrement auprès du RP) que les sources **directement
  connectées** : sans `local`, le VTEP utilise l'adresse de `dev`, sur le lien du routeur. Un VTEP
  qui envoie depuis son interface de bouclage doit faire tourner PIM lui-même.

Les adresses MAC distantes s'apprennent toujours dans les paquets reçus (*flood and learn*) : le
multicast ne remplace que la liste d'inondation. EVPN peut aussi s'en servir pour son trafic BUM
(au lieu de la réplication en tête de réseau).

Sur le routeur (FRR) :

```
configure terminal
ip pim rp 10.0.15.1 239.0.0.0/8
interface lo
 ip pim
exit
interface eth0
 ip pim
 ip igmp
exit
end
write
```

`show ip igmp groups` montre les VTEP abonnés, `show ip mroute` l'entrée `(*,G)` puis une entrée
`(S,G)` par VTEP qui émet.
""": """
Instead of a flood list, each VNI can use a **multicast group**: the VTEP sends the BUM traffic to
the group, and joins that group (IGMP) to receive that of the others. The underlay must route
multicast, usually with **PIM-SM** (static RP, shared tree then source tree):

```
ip link add vxlan500 type vxlan id 500 group 239.1.1.5 dev eth0 ttl 5 dstport 4789
```

- `group` requires `dev`: the interface through which the VTEP joins the group and sends to it;
- the **default TTL of a multicast VXLAN packet is 1**: it would not cross any router; `ttl` sets
  it;
- a PIM router only takes charge of (registers with the RP) **directly connected** sources:
  without `local`, the VTEP uses the address of `dev`, on the link of the router. A VTEP that
  sends from its loopback interface must run PIM itself.

The remote MAC addresses are still learned from the received packets (*flood and learn*):
multicast only replaces the flood list. EVPN can also use it for its BUM traffic (instead of
head-end replication).

On the router (FRR):

```
configure terminal
ip pim rp 10.0.15.1 239.0.0.0/8
interface lo
 ip pim
exit
interface eth0
 ip pim
 ip igmp
exit
end
write
```

`show ip igmp groups` shows the VTEPs that joined, `show ip mroute` the `(*,G)` entry, then one
`(S,G)` entry per sending VTEP.
""",
    "Dépannage d'une fabrique EVPN": "Troubleshooting an EVPN fabric",
    """
Le chemin d'une adresse MAC d'un leaf à l'autre, étape par étape :

1. l'interface `vxlan` a-t-elle le bon VNI (`ip -d link show`), est-elle dans le pont du segment,
   avec l'interface de l'hôte (`ip -br link show master brX`) ?
2. la session EVPN du leaf est-elle établie **et activée** dans la famille L2VPN EVPN, le leaf
   annonce-t-il ses VNI (`advertise-all-vni`, `show bgp l2vpn evpn vni`) ?
3. le spine reflète-t-il les routes (`route-reflector-client` pour chaque leaf) ?
4. l'autre leaf a-t-il reçu la route de type 3 du VNI, et le VTEP est-il dans sa liste d'inondation
   (`show evpn vni detail`, `bridge fdb show dev vxlanX`) ?
5. l'adresse MAC de l'hôte est-elle apprise localement, puis annoncée en type 2 (`show evpn mac vni
   all`) ?

| symptôme | cause probable |
|----------|----------------|
| `show bgp l2vpn evpn summary` vide | voisin non activé dans la famille EVPN |
| la session est établie, aucune route de VNI | pas d'`advertise-all-vni` |
| le spine a les routes de deux leaves, aucun des deux n'a celles de l'autre | ni l'un ni l'autre n'est client du route reflector |
| les routes arrivent mais ne sont pas importées | VNI ou RT différents d'un leaf à l'autre |
| les VTEP se connaissent, l'hôte local n'est pas appris | interface `vxlan` ou de l'hôte hors du pont |
| les petits paquets passent, pas les gros | MTU de l'underlay trop petite |
""": """
The path of a MAC address from one leaf to the other, step by step:

1. does the `vxlan` interface have the right VNI (`ip -d link show`), is it in the bridge of the
   segment, with the interface of the host (`ip -br link show master brX`)?
2. is the EVPN session of the leaf established **and activated** in the L2VPN EVPN family, does
   the leaf advertise its VNIs (`advertise-all-vni`, `show bgp l2vpn evpn vni`)?
3. does the spine reflect the routes (`route-reflector-client` for each leaf)?
4. has the other leaf received the type 3 route of the VNI, and is the VTEP in its flood list
   (`show evpn vni detail`, `bridge fdb show dev vxlanX`)?
5. is the MAC address of the host learned locally, then advertised as type 2 (`show evpn mac vni
   all`)?

| symptom | probable cause |
|----------|----------------|
| `show bgp l2vpn evpn summary` empty | neighbour not activated in the EVPN family |
| the session is established, no VNI route | no `advertise-all-vni` |
| the spine has the routes of two leaves, neither has those of the other | neither of them is a client of the route reflector |
| the routes arrive but are not imported | VNI or RT different from one leaf to the other |
| the VTEPs know each other, the local host is not learned | `vxlan` interface or host interface outside the bridge |
| small packets get through, large ones do not | underlay MTU too small |
""",
    "Partie 1 : solution (VXLAN statique)": "Part 1: solution (static VXLAN)",
    "Partie 2 : solution (EVPN)": "Part 2: solution (EVPN)",
    "Partie 3 : solution (IRB symétrique, type 5)": "Part 3: solution (symmetric IRB, type 5)",
    "Partie 4 : solution (dépannage)": "Part 4: solution (troubleshooting)",
    "Partie 5 : solution (underlay multicast, bonus)": "Part 5: solution (multicast underlay, bonus)",
    "1 — VXLAN statique": "1 — static VXLAN",
    "`st_r`, les VTEP `st_vtep1` à `st_vtep3`, les hôtes `st_h1` à `st_h3`": "`st_r`, the VTEPs `st_vtep1` to `st_vtep3`, the hosts `st_h1` to `st_h3`",
    "`l2_spine`, `l2_leaf1` à `l2_leaf3`, les hôtes `l2_a1`, `l2_a2` (VNI A), `l2_b2`, `l2_b3` (VNI B)": "`l2_spine`, `l2_leaf1` to `l2_leaf3`, the hosts `l2_a1`, `l2_a2` (VNI A), `l2_b2`, `l2_b3` (VNI B)",
    "3 — IRB symétrique, type 5": "3 — symmetric IRB, type 5",
    "`irb_spine`, `irb_leaf1`, `irb_leaf2`, `irb_border`, le routeur extérieur `irb_ext`, les hôtes `irb_a1`, `irb_a2` (sous-réseau A), `irb_b2` (sous-réseau B)": "`irb_spine`, `irb_leaf1`, `irb_leaf2`, `irb_border`, the external router `irb_ext`, the hosts `irb_a1`, `irb_a2` (subnet A), `irb_b2` (subnet B)",
    "4 — dépannage": "4 — troubleshooting",
    "`fix_spine`, `fix_leaf1`, `fix_leaf2`, les hôtes `fix_h1`, `fix_h2`": "`fix_spine`, `fix_leaf1`, `fix_leaf2`, the hosts `fix_h1`, `fix_h2`",
    "5 — underlay multicast (bonus)": "5 — multicast underlay (bonus)",
    "`mc_r`, les VTEP `mc_vtep1` à `mc_vtep3`, les hôtes `mc_h1` à `mc_h3`": "`mc_r`, the VTEPs `mc_vtep1` to `mc_vtep3`, the hosts `mc_h1` to `mc_h3`",
    "site 2 (VNI A et VNI B)": "site 2 (VNI A and VNI B)",
    "site 3, sous-réseau A": "site 3, subnet A",
    "site 3, sous-réseau B": "site 3, subnet B",
    "réseau extérieur": "external network",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : il présente VXLAN, EVPN et le routage entre VNI, et leur mise en
œuvre avec Linux et FRR. Le TP suppose connus OSPF et BGP (iBGP entre interfaces de bouclage).

**Le réseau.** Il est fait de **cinq sites indépendants**, un par partie ; chaque site a sa couleur
sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs, les spines, les leaves et les VTEP font tourner **FRRouting** (FRR) : configurez-les
  avec `vtysh`. Dans chaque site, l'**underlay fonctionne** : OSPF annonce les liens et les
  interfaces de bouclage (les adresses des VTEP).
- Sur les sites 2 et 3, les interfaces `vxlan` et les ponts des VNI de niveau 2 existent déjà sur les
  leaves (noms `vxlan<VNI>` et `br<VNI>`) ; `bgpd` est activé sur les spines et les leaves des sites 2
  à 4, `pimd` sur `mc_r`.
- Les fichiers `/etc/hosts` contiennent les noms : `st_r-eth1` désigne l'adresse de l'interface
  `eth1` de `st_r`, `st_vtep2-lo` l'adresse de bouclage de `st_vtep2`.
- L'AS de la fabrique est **{asn}** (sites 2 à 4).

**Plan d'adressage.** Les liens de l'underlay sont des /30 ; les hôtes d'un même site partagent un
sous-réseau de niveau 2 (sauf au site 3).

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Valeurs propres à votre instance.**

- Partie 1 : VNI **{st_vni}**.
- Partie 2 : VNI A **{l2_a}** (`l2_leaf1`, `l2_leaf2`), VNI B **{l2_b}** (`l2_leaf2`, `l2_leaf3`).
- Partie 3 : VNI du sous-réseau A **{irb_a}** (`irb_leaf1`, `irb_leaf2`), du sous-réseau B **{irb_b}**
  (`irb_leaf2`) ; VRF `{vrf}` (table {table}), L3VNI **{l3vni}** ; passerelle anycast : `{gw_a}` (A),
  `{gw_b}` (B), adresse MAC `{gw_mac}`.
- Partie 4 : VNI **{fix_vni}**.
- Partie 5 : VNI **{mc_vni}**, groupe **{group}**.

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`). Les commandes `ip` et `bridge` ne sont
  pas enregistrées : ne redémarrez pas les machines.
- Une session BGP s'établit en quelques secondes ; une route EVPN met quelques secondes de plus à
  arriver dans le noyau des autres leaves.

**Évaluation.** Chaque évaluation lit vos réponses, les interfaces et les tables du noyau, l'état
d'EVPN dans FRR, puis envoie des `ping` (dont des paquets de 1500 octets avec le bit DF). Elle dure
une quinzaine de secondes.
""": """
Read the **Informations** tab: it presents VXLAN, EVPN and routing between VNIs, and how they are
implemented with Linux and FRR. The lab assumes you know OSPF and BGP (iBGP between loopback
interfaces).

**The network.** It is made of **five independent sites**, one per part; each site has its own
colour on the diagram:

| part | site | machines |
|--------|------|----------|
{site_rows}

- The routers, the spines, the leaves and the VTEPs run **FRRouting** (FRR): configure them with
  `vtysh`. In each site, the **underlay works**: OSPF advertises the links and the loopback
  interfaces (the addresses of the VTEPs).
- On sites 2 and 3, the `vxlan` interfaces and the bridges of the layer-2 VNIs already exist on the
  leaves (names `vxlan<VNI>` and `br<VNI>`); `bgpd` is enabled on the spines and the leaves of sites
  2 to 4, `pimd` on `mc_r`.
- The `/etc/hosts` files contain the names: `st_r-eth1` is the address of the `eth1` interface of
  `st_r`, `st_vtep2-lo` the loopback address of `st_vtep2`.
- The AS of the fabric is **{asn}** (sites 2 to 4).

**Addressing plan.** The underlay links are /30s; the hosts of a site share a layer-2 subnet
(except on site 3).

| network | prefix | interfaces |
|--------|---------|------------|
{addressing}

**Values specific to your instance.**

- Part 1: VNI **{st_vni}**.
- Part 2: VNI A **{l2_a}** (`l2_leaf1`, `l2_leaf2`), VNI B **{l2_b}** (`l2_leaf2`, `l2_leaf3`).
- Part 3: VNI of subnet A **{irb_a}** (`irb_leaf1`, `irb_leaf2`), of subnet B **{irb_b}**
  (`irb_leaf2`); VRF `{vrf}` (table {table}), L3VNI **{l3vni}**; anycast gateway: `{gw_a}` (A),
  `{gw_b}` (B), MAC address `{gw_mac}`.
- Part 4: VNI **{fix_vni}**.
- Part 5: VNI **{mc_vni}**, group **{group}**.

**Instructions.**

- The parts are **independent**: do them in the order you like. A completed part gives all its
  points, whatever the state of the others.
- Save the configuration of FRR (`write` in `vtysh`). The `ip` and `bridge` commands are not saved:
  do not restart the machines.
- A BGP session comes up in a few seconds; an EVPN route takes a few more seconds to reach the
  kernel of the other leaves.

**Evaluation.** Each evaluation reads your answers, the interfaces and tables of the kernel, the
state of EVPN in FRR, then sends `ping`s (including 1500-byte packets with the DF bit). It takes
about fifteen seconds.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_static`, `solve_l2`, `solve_irb`, `solve_fix` et `solve_mcast` (onglet
*Appliquer une configuration*) appliquent la solution d'une seule partie et remplissent ses
formulaires. L'état `final` les applique toutes, attend {wait} s (les adjacences OSPF relancées par
le changement de MTU) puis remplit tous les formulaires : une évaluation lancée dès son retour donne
tous les points, bonus compris.

Les pannes du site `fix` : l'interface `{vx}` de `fix_leaf2` a le VNI {wrong} (son nom est juste),
aucun leaf n'est client du route reflector sur `fix_spine`, `fix_leaf2` n'a pas
`advertise-all-vni`, l'interface `{vx}` de `fix_leaf1` est hors du pont `{br}`.
""": """
**For the instructor.** Each question ends with its solution for the values of this instance. The
states `solve_static`, `solve_l2`, `solve_irb`, `solve_fix` and `solve_mcast` (the *Apply
Configuration* tab) apply the solution of a single part and fill in its forms. The `final` state
applies them all, waits {wait} s (the OSPF adjacencies restarted by the MTU change), then fills in
every form: an evaluation started as soon as it returns gives all the points, bonus included.

The faults of the `fix` site: the `{vx}` interface of `fix_leaf2` has VNI {wrong} (its name is
right), no leaf is a client of the route reflector on `fix_spine`, `fix_leaf2` lacks
`advertise-all-vni`, the `{vx}` interface of `fix_leaf1` is outside the `{br}` bridge.
""",
    "Partie 1 — VXLAN statique (site st)": "Part 1 — static VXLAN (site st)",
    "Un segment VXLAN entre trois VTEP": "A VXLAN segment between three VTEPs",
    """
`st_vtep1`, `st_vtep2` et `st_vtep3` sont reliés par le routeur `st_r` ; OSPF annonce leurs
interfaces de bouclage. Chaque VTEP a, sur `eth1`, un hôte du même sous-réseau `{subnet}` : `st_h1`,
`st_h2`, `st_h3`. Pour l'instant, les hôtes ne se joignent pas (sections @@ref:vxlan-header@@ à
@@ref:mtu@@).

1. Sur chaque VTEP, créez une interface `vxlan` pour le VNI **{vni}** (adresse locale : l'interface de
   bouclage, port UDP de l'IANA) et un pont qui la relie à `eth1`.
2. Donnez à chaque VTEP la liste d'inondation des deux autres (réplication en tête de réseau).
   Vérifiez que les hôtes se joignent ; regardez la table de l'interface `vxlan` de `st_vtep1`, et
   les paquets sur `st_r` (`tcpdump -nei eth0 udp port 4789`).
3. Essayez `ping -M do -s 1472` d'un hôte à l'autre. Que se passe-t-il, et pourquoi ? Faites passer
   ces paquets de 1500 octets **sans fragmentation**, sans changer la MTU des hôtes.
""": """
`st_vtep1`, `st_vtep2` and `st_vtep3` are linked by the router `st_r`; OSPF advertises their
loopback interfaces. Each VTEP has, on `eth1`, a host of the same subnet `{subnet}`: `st_h1`,
`st_h2`, `st_h3`. For now, the hosts cannot reach each other (sections @@ref:vxlan-header@@ to
@@ref:mtu@@).

1. On each VTEP, create a `vxlan` interface for VNI **{vni}** (local address: the loopback
   interface, the IANA UDP port) and a bridge that connects it to `eth1`.
2. Give each VTEP the flood list of the two others (head-end replication). Check that the hosts
   reach each other; look at the table of the `vxlan` interface of `st_vtep1`, and at the packets
   on `st_r` (`tcpdump -nei eth0 udp port 4789`).
3. Try `ping -M do -s 1472` from one host to another. What happens, and why? Get these 1500-byte
   packets through **without fragmentation**, without changing the MTU of the hosts.
""",
    """
**Indice 1.** L'exemple de la section @@ref:vxlan-linux@@ crée l'interface `vxlan` et son pont ; la
liste d'inondation est dans la section @@ref:bum@@, la MTU et ses remèdes dans la section @@ref:mtu@@.
Les adresses de bouclage des VTEP sont dans le plan d'adressage (*Organisation du TP*).
""": """
**Hint 1.** The example of section @@ref:vxlan-linux@@ creates the `vxlan` interface and its bridge;
the flood list is in section @@ref:bum@@, the MTU and its remedies in section @@ref:mtu@@. The loopback
addresses of the VTEPs are in the addressing plan (*Organisation of the lab*).
""",
    """
**Indice 2.**

- Sur chaque VTEP, `ip -d link show {vx}` doit montrer sa propre adresse de bouclage après `local`, et
  le port de l'IANA après `dstport` (`8472` : l'option `dstport` a été oubliée).
  `ip -br link show master {br}` doit lister `eth1` et `{vx}`.
- La liste d'inondation se lit avec `bridge fdb show dev {vx}` : une ligne `00:00:00:00:00:00` par VTEP
  distant, sur **chacun** des trois VTEP.
- `Frag needed and DF set`, puis `Message too long` : l'hôte a retenu une MTU plus petite, pour une
  dizaine de minutes. Après votre correction, faites-la-lui oublier avec `ip route flush cache` (réponse
  `Read-only file system` : tapez d'abord `mount -o rw,remount /proc/sys`).
- Changez la MTU aux **deux** bouts de chaque lien : tant qu'ils diffèrent, OSPF reste en `ExStart`
  (`show ip ospf neighbor`) et plus rien ne passe. Il revient ensuite en moins d'une minute.
""": """
**Hint 2.**

- On each VTEP, `ip -d link show {vx}` must show its own loopback address after `local`, and the IANA
  port after `dstport` (`8472`: the `dstport` option was forgotten). `ip -br link show master {br}` must
  list `eth1` and `{vx}`.
- The flood list is read with `bridge fdb show dev {vx}`: one `00:00:00:00:00:00` line per remote VTEP,
  on **each** of the three VTEPs.
- `Frag needed and DF set`, then `Message too long`: the host has remembered a smaller MTU, for about
  ten minutes. After your correction, make it forget it with `ip route flush cache` (answer
  `Read-only file system`: first type `mount -o rw,remount /proc/sys`).
- Change the MTU at **both** ends of each link: as long as they differ, OSPF stays in `ExStart`
  (`show ip ospf neighbor`) and nothing gets through any more. It then comes back in less than a minute.
""",
    """
**Indice 3.** Sur `st_vtep1` :

```
{v1}
```

Sur `st_vtep2` :

```
{v2}
```

Sur `st_vtep3` :

```
{v3}
```

Puis, sur **chacun** des trois VTEP :

```
{all3}
```

et sur `st_r` :

```
{r}
```
""": """
**Hint 3.** On `st_vtep1`:

```
{v1}
```

On `st_vtep2`:

```
{v2}
```

On `st_vtep3`:

```
{v3}
```

Then, on **each** of the three VTEPs:

```
{all3}
```

and on `st_r`:

```
{r}
```
""",
    """
**Solution.**

{solution}

Sans changement de MTU, le VTEP répond par un ICMP *fragmentation needed* (MTU 1450) : l'hôte refuse
ensuite d'envoyer (`Message too long`) pendant une dizaine de minutes (`mount -o rw,remount /proc/sys`
puis `ip route flush cache` sur l'hôte pour l'oublier). Si seule la MTU des VTEP augmente, leurs
adjacences OSPF avec `st_r` restent en `ExStart` et plus rien ne passe.

Évaluation : `st_vxlan` (6 : 2 par VTEP, une interface du bon VNI, adresse locale et port 4789, dans
le pont d'`eth1`), `st_flood` (3 : 1 par VTEP dont la liste d'inondation contient exactement les
deux autres), `st_ping` (3 : `st_h1` → `st_h2`, `st_h1` → `st_h3`, `st_h2` → `st_h3`), `st_learn` (2 :
`st_vtep1` a appris l'adresse MAC de `st_h2` et de `st_h3` derrière le bon VTEP), `st_mtu` (3 : ping
de 1500 octets avec DF de `st_h1` vers `st_h2` et `st_h3`, sans fragment créé par `st_r`) ;
`st_q_port`, `st_q_overhead` (1 chacun) ; pour l'enseignant seulement : `st_q_copies` (1).
""": """
**Solution.**

{solution}

Without an MTU change, the VTEP answers with an ICMP *fragmentation needed* (MTU 1450): the host then
refuses to send (`Message too long`) for about ten minutes (`mount -o rw,remount /proc/sys` then
`ip route flush cache` on the host to forget it). If only the MTU of the VTEPs is raised, their OSPF
adjacencies with `st_r` stay in `ExStart` and nothing gets through any more.

Evaluation: `st_vxlan` (6: 2 per VTEP, an interface with the right VNI, local address and port 4789,
in the bridge of `eth1`), `st_flood` (3: 1 per VTEP whose flood list holds exactly the two others),
`st_ping` (3: `st_h1` → `st_h2`, `st_h1` → `st_h3`, `st_h2` → `st_h3`), `st_learn` (2: `st_vtep1`
has learned the MAC address of `st_h2` and of `st_h3` behind the right VTEP), `st_mtu` (3: 1500-byte
ping with DF from `st_h1` to `st_h2` and `st_h3`, with no fragment created by `st_r`); `st_q_port`,
`st_q_overhead` (1 each); for the instructor only: `st_q_copies` (1).
""",
    "Observations sur le site st": "Observations on site st",
    """
- port UDP de destination des paquets VXLAN : @@{port:[0-9]+}@@
- nombre d'octets que l'encapsulation VXLAN ajoute à un paquet IP (de l'en-tête Ethernet extérieur à
  l'en-tête VXLAN) : @@{overhead:[0-9]+}@@
- nombre de paquets VXLAN que `st_vtep1` envoie pour une requête ARP de `st_h1` :
  @@{copies:>deux, un par VTEP distant>>>two|un seul, en broadcast>>>one|un par lien de st_r>>>three|aucun : st_vtep1 répond lui-même>>>none}@@
""": """
- destination UDP port of the VXLAN packets: @@{port:[0-9]+}@@
- number of bytes that VXLAN encapsulation adds to an IP packet (from the outer Ethernet header to
  the VXLAN header): @@{overhead:[0-9]+}@@
- number of VXLAN packets that `st_vtep1` sends for an ARP request of `st_h1`:
  @@{copies:>two, one per remote VTEP>>>two|a single one, as a broadcast>>>one|one per link of st_r>>>three|none: st_vtep1 answers itself>>>none}@@
""",
    """
**Indice 1.** Les en-têtes d'un paquet VXLAN, avec leurs tailles, sont dans le schéma de la section
@@ref:vxlan-header@@ ; ce qu'un VTEP fait d'une trame diffusée, dans la section @@ref:bum@@.
""": """
**Hint 1.** The headers of a VXLAN packet, with their sizes, are in the diagram of section
@@ref:vxlan-header@@; what a VTEP does with a broadcast frame, in section @@ref:bum@@.
""",
    """
**Indice 2.**

- Dans une capture sur `st_r`, chaque adresse est suivie d'un point et du port. Des deux ports, un seul
  reste le même d'un flux à l'autre et dans les deux sens : c'est celui de destination.
- Le surcoût se calcule en additionnant les en-têtes placés devant la trame d'origine, et se vérifie sur
  la capture : la première ligne donne la longueur (`length`) de la trame extérieure, la suivante celle
  de la trame intérieure.
- Pas de requête ARP dans la capture ? `st_h1` connaît déjà l'adresse MAC de l'autre hôte : videz sa
  table. Ne comptez que les paquets qui portent **la même** requête, et qui viennent de `st_vtep1`.
""": """
**Hint 2.**

- In a capture on `st_r`, each address is followed by a dot and the port. Of the two ports, only one
  stays the same from one flow to another and in both directions: it is the destination one.
- The overhead is computed by adding up the headers placed in front of the original frame, and is
  checked on the capture: the first line gives the length (`length`) of the outer frame, the next one
  that of the inner frame.
- No ARP request in the capture? `st_h1` already knows the MAC address of the other host: empty its
  table. Count only the packets that carry **the same** request, and that come from `st_vtep1`.
""",
    """
**Indice 3.** Sur `st_r`, dont l'interface `eth0` mène à `st_vtep1` :

```
tcpdump -nei eth0 udp
```

Sur `st_h1`, pendant la capture :

```
ip neigh flush all
ping -c 1 st_h2
```

Le port est le nombre qui précède `: VXLAN`. Le surcoût est la différence entre les deux `length` d'un
même paquet. Pour les copies, comptez les paquets de `st_vtep1` suivis d'une ligne
`ARP … Request who-has`.
""": """
**Hint 3.** On `st_r`, whose interface `eth0` leads to `st_vtep1`:

```
tcpdump -nei eth0 udp
```

On `st_h1`, during the capture:

```
ip neigh flush all
ping -c 1 st_h2
```

The port is the number before `: VXLAN`. The overhead is the difference between the two `length` values
of one packet. For the copies, count the packets of `st_vtep1` followed by a line
`ARP … Request who-has`.
""",
    """
**Solution.** **4789** ; **50** ; deux, un par VTEP distant.

Évaluation : `st_q_port`, `st_q_overhead` (1 chacun) ; pour l'enseignant seulement : `st_q_copies` (1).
""": """
**Solution.** **4789**; **50**; two, one per remote VTEP.

Evaluation: `st_q_port`, `st_q_overhead` (1 each); for the instructor only: `st_q_copies` (1).
""",
    "interfaces VXLAN et ponts des trois VTEP": "VXLAN interfaces and bridges of the three VTEPs",
    "listes d'inondation": "flood lists",
    "les trois hôtes se joignent": "the three hosts reach each other",
    "adresses MAC apprises derrière leur VTEP": "MAC addresses learned behind their VTEP",
    "paquets de 1500 octets sans fragmentation": "1500-byte packets without fragmentation",
    "port de VXLAN": "VXLAN port",
    "surcoût de l'encapsulation": "encapsulation overhead",
    "réplication en tête de réseau": "head-end replication",
    "Partie 2 — EVPN, le plan de contrôle (site l2)": "Part 2 — EVPN, the control plane (site l2)",
    "Une fabrique EVPN": "An EVPN fabric",
    """
`l2_spine` relie `l2_leaf1`, `l2_leaf2` et `l2_leaf3` ; OSPF annonce leurs interfaces de bouclage.
Les leaves portent deux VNI, qui utilisent **le même sous-réseau** `{subnet}` : le VNI A **{a}**
(`l2_a1` derrière `l2_leaf1`, `l2_a2` derrière `l2_leaf2`) et le VNI B **{b}** (`l2_b2` derrière
`l2_leaf2`, `l2_b3` derrière `l2_leaf3`). Leurs interfaces `vxlan` (sans apprentissage) et leurs ponts
existent ; aucune liste d'inondation n'est configurée (sections @@ref:evpn@@ à @@ref:evpn-frr@@).

1. Établissez une session iBGP entre chaque leaf et `l2_spine`, entre interfaces de bouclage, dans la
   seule famille L2VPN EVPN ; les leaves annoncent tous leurs VNI. Faites de `l2_spine` le route
   reflector des leaves.
2. Regardez la table EVPN d'un leaf (`show bgp l2vpn evpn route`) : quelles routes de type 3, de
   type 2 ? Puis la liste d'inondation des interfaces `vxlan` dans le noyau (`bridge fdb show`).
3. Vérifiez que `l2_a1` joint `l2_a2` et que `l2_b2` joint `l2_b3`, mais que `l2_a1` ne joint pas
   l'adresse de `l2_b2`, pourtant dans le même sous-réseau.
""": """
`l2_spine` links `l2_leaf1`, `l2_leaf2` and `l2_leaf3`; OSPF advertises their loopback interfaces.
The leaves carry two VNIs, which use **the same subnet** `{subnet}`: VNI A **{a}** (`l2_a1` behind
`l2_leaf1`, `l2_a2` behind `l2_leaf2`) and VNI B **{b}** (`l2_b2` behind `l2_leaf2`, `l2_b3` behind
`l2_leaf3`). Their `vxlan` interfaces (without learning) and their bridges exist; no flood list is
configured (sections @@ref:evpn@@ to @@ref:evpn-frr@@).

1. Establish an iBGP session between each leaf and `l2_spine`, between loopback interfaces, in the
   L2VPN EVPN family only; the leaves advertise all their VNIs. Make `l2_spine` the route
   reflector of the leaves.
2. Look at the EVPN table of a leaf (`show bgp l2vpn evpn route`): which type 3 routes, which type
   2 routes? Then at the flood list of the `vxlan` interfaces in the kernel (`bridge fdb show`).
3. Check that `l2_a1` reaches `l2_a2` and that `l2_b2` reaches `l2_b3`, but that `l2_a1` does not
   reach the address of `l2_b2`, although it is in the same subnet.
""",
    """
**Indice 1.** La section @@ref:evpn-frr@@ donne la configuration d'un leaf, puis celle du spine, et le
tableau des commandes de contrôle ; les adresses de bouclage sont dans le plan d'adressage
(*Organisation du TP*).
""": """
**Hint 1.** Section @@ref:evpn-frr@@ gives the configuration of a leaf, then that of the spine, and
the table of the commands to check them; the loopback addresses are in the addressing plan
(*Organisation of the lab*).
""",
    """
**Indice 2.** Contrôlez dans cet ordre :

- la session : `show bgp l2vpn evpn summary` sur `l2_spine` doit lister les trois leaves, avec un nombre
  dans la colonne `State/PfxRcd`. Sinon, vérifiez `update-source lo` et `activate` aux deux bouts ;
- `0` dans cette colonne : le leaf n'annonce rien. `show bgp l2vpn evpn vni` y affiche
  `Advertise All VNI flag: Disabled` tant qu'il manque une commande ;
- un leaf ne voit que ses propres routes dans `show bgp l2vpn evpn route` : le spine ne les reflète pas.
  La commande se donne pour **chaque** leaf, dans la famille `l2vpn evpn` ;
- les adresses MAC (`extern_learn` dans `bridge fdb show dev {vx}`) n'arrivent qu'après une première
  trame de l'hôte : lancez d'abord un `ping`.
""": """
**Hint 2.** Check in this order:

- the session: `show bgp l2vpn evpn summary` on `l2_spine` must list the three leaves, with a number in
  the `State/PfxRcd` column. Otherwise, check `update-source lo` and `activate` at both ends;
- `0` in this column: the leaf announces nothing. `show bgp l2vpn evpn vni` displays
  `Advertise All VNI flag: Disabled` on it as long as a command is missing;
- a leaf sees only its own routes in `show bgp l2vpn evpn route`: the spine does not reflect them. The
  command is given for **each** leaf, in the `l2vpn evpn` family;
- the MAC addresses (`extern_learn` in `bridge fdb show dev {vx}`) arrive only after a first frame of
  the host: run a `ping` first.
""",
    """
**Indice 3.** Sur **chacune** des trois leaves, dans `vtysh`, entre `configure terminal` et `end` (puis
`write`) :

```
{leaf}
```

(`bgp router-id` est facultatif ici : FRR prend l'adresse de bouclage.) Sur `l2_spine`, de même :

```
{spine}
```
""": """
**Hint 3.** On **each** of the three leaves, in `vtysh`, between `configure terminal` and `end` (then
`write`):

```
{leaf}
```

(`bgp router-id` is optional here: FRR takes the loopback address.) On `l2_spine`, likewise:

```
{spine}
```
""",
    """
**Solution.**

{solution}

Les routes de type 3 d'un VNI ne viennent que des leaves qui le portent : `l2_leaf1` n'a que
`l2_leaf2` dans sa liste d'inondation du VNI A. Les adresses MAC distantes apparaissent dans le noyau
avec `extern_learn`.

Évaluation : `l2_sessions` (3 : 1 par leaf dont la session EVPN est établie sur le spine), `l2_rr`
(2 : `l2_leaf1` a la route de type 3 de `l2_leaf2` pour le VNI A, `l2_leaf3` celle de `l2_leaf2`
pour le VNI B, reflétées par le spine), `l2_vni` (3 : 1 par leaf dont zebra connaît exactement les
VTEP distants de chaque VNI), `l2_macs` (3 : 1 par leaf dont le noyau a installé les adresses MAC des
hôtes distants de ses VNI), `l2_ping` (4 : 2 par VNI), `l2_isolation` (2 : `l2_a1` ne joint pas
`l2_b2`) ; `l2_q_rt`, `l2_q_type3`, `l2_q_type2` (1 chacun) ; pour l'enseignant seulement :
`l2_q_rr`, `l2_q_rd` (1 chacun).
""": """
**Solution.**

{solution}

The type 3 routes of a VNI only come from the leaves that carry it: `l2_leaf1` only has `l2_leaf2`
in its flood list of VNI A. The remote MAC addresses appear in the kernel with `extern_learn`.

Evaluation: `l2_sessions` (3: 1 per leaf whose EVPN session is established on the spine), `l2_rr`
(2: `l2_leaf1` has the type 3 route of `l2_leaf2` for VNI A, `l2_leaf3` that of `l2_leaf2` for VNI
B, reflected by the spine), `l2_vni` (3: 1 per leaf whose zebra knows exactly the remote VTEPs of
each VNI), `l2_macs` (3: 1 per leaf whose kernel has installed the MAC addresses of the remote hosts
of its VNIs), `l2_ping` (4: 2 per VNI), `l2_isolation` (2: `l2_a1` does not reach `l2_b2`);
`l2_q_rt`, `l2_q_type3`, `l2_q_type2` (1 each); for the instructor only: `l2_q_rr`, `l2_q_rd` (1
each).
""",
    "Les routes EVPN": "The EVPN routes",
    """
- route target (automatique) du VNI A : @@{rt:[0-9: ]+}@@
- type des routes qui construisent la liste d'inondation : @@{type3:[0-9]}@@
- type des routes qui annoncent une adresse MAC : @@{type2:[0-9]}@@
- sans route reflector, `l2_leaf1` apprendrait-il les routes de `l2_leaf2` par `l2_spine` ?
  @@{rr:>non : un routeur iBGP ne transmet pas à un voisin iBGP ce qu'il a appris d'un autre voisin iBGP>>>ibgp|oui : le spine transmet toutes les routes>>>yes|non : les RT diffèrent>>>rt|oui, mais sans les routes de type 3>>>type3}@@
- le RD automatique d'un VNI est :
  @@{rd:>l'adresse du routeur suivie d'un numéro interne>>>rid_index|l'AS suivi du VNI>>>as_vni|l'adresse du routeur suivie du VNI>>>rid_vni|le même que la RT>>>rt}@@
""": """
- route target (automatic) of VNI A: @@{rt:[0-9: ]+}@@
- type of the routes that build the flood list: @@{type3:[0-9]}@@
- type of the routes that advertise a MAC address: @@{type2:[0-9]}@@
- without a route reflector, would `l2_leaf1` learn the routes of `l2_leaf2` through `l2_spine`?
  @@{rr:>no: an iBGP router does not pass on to an iBGP neighbour what it learned from another iBGP neighbour>>>ibgp|yes: the spine passes on every route>>>yes|no: the RTs differ>>>rt|yes, but without the type 3 routes>>>type3}@@
- the automatic RD of a VNI is:
  @@{rd:>the address of the router followed by an internal number>>>rid_index|the AS followed by the VNI>>>as_vni|the address of the router followed by the VNI>>>rid_vni|the same as the RT>>>rt}@@
""",
    """
**Indice 1.** Le rôle de chaque type de route est dans le tableau de la section @@ref:evpn@@ ; la
construction du RD et de la RT automatiques, dans la section @@ref:evpn-rd-rt@@ ; la règle de l'iBGP,
dans la section @@ref:evpn-frr@@.
""": """
**Hint 1.** The role of each route type is in the table of section @@ref:evpn@@; the construction of
the automatic RD and RT, in section @@ref:evpn-rd-rt@@; the iBGP rule, in section @@ref:evpn-frr@@.
""",
    """
**Indice 2.**

- `show bgp l2vpn evpn vni` a une colonne pour le RD et deux pour les RT : ne les confondez pas.
  Regardez-la sur `l2_leaf2`, qui a deux VNI, puis sur un autre leaf : cherchez ce qui change d'un VNI à
  l'autre, et d'un leaf à l'autre.
- Dans `show bgp l2vpn evpn route`, le type est le premier nombre entre crochets. Regardez ce que
  contiennent les autres crochets : l'adresse d'un VTEP, ou l'adresse MAC d'un hôte (elle n'apparaît
  qu'après un `ping`).
- Pour le route reflector, comparez la table de `l2_leaf1` avant et après les lignes
  `route-reflector-client` de `l2_spine`.
""": """
**Hint 2.**

- `show bgp l2vpn evpn vni` has one column for the RD and two for the RTs: do not mix them up. Look at
  it on `l2_leaf2`, which has two VNIs, then on another leaf: look for what changes from one VNI to the
  other, and from one leaf to another.
- In `show bgp l2vpn evpn route`, the type is the first number between brackets. Look at what the other
  brackets hold: the address of a VTEP, or the MAC address of a host (it appears only after a `ping`).
- For the route reflector, compare the table of `l2_leaf1` before and after the `route-reflector-client`
  lines of `l2_spine`.
""",
    """
**Indice 3.** Sur `l2_leaf2`, après un `ping l2_a2` lancé depuis `l2_a1` :

```
vtysh -c 'show bgp l2vpn evpn vni'
vtysh -c 'show bgp l2vpn evpn route'
bridge fdb show dev {vx}
```

La RT est sur la ligne du VNI `{a}`, colonnes `Import RT` et `Export RT` ; le RD, dans la colonne `RD` :
comparez le nombre qui suit les deux-points au VNI de la ligne. Dans la table des routes, cherchez celle
qui porte l'adresse MAC de `l2_a1`, et celle qui porte l'adresse du VTEP que la dernière commande montre
à côté de `00:00:00:00:00:00`.
""": """
**Hint 3.** On `l2_leaf2`, after a `ping l2_a2` run from `l2_a1`:

```
vtysh -c 'show bgp l2vpn evpn vni'
vtysh -c 'show bgp l2vpn evpn route'
bridge fdb show dev {vx}
```

The RT is on the line of VNI `{a}`, columns `Import RT` and `Export RT`; the RD, in the `RD` column:
compare the number after the colon with the VNI of the line. In the table of the routes, look for the
one that carries the MAC address of `l2_a1`, and the one that carries the address of the VTEP that the
last command shows beside `00:00:00:00:00:00`.
""",
    """
**Solution.** **`{rt}`** ; **3** ; **2** ; non : un routeur iBGP ne transmet pas à un voisin iBGP ce
qu'il a appris d'un autre voisin iBGP ; l'adresse du routeur suivie d'un numéro interne.

Évaluation : `l2_q_rt`, `l2_q_type3`, `l2_q_type2` (1 chacun) ; pour l'enseignant seulement :
`l2_q_rr`, `l2_q_rd` (1 chacun).
""": """
**Solution.** **`{rt}`**; **3**; **2**; no: an iBGP router does not pass on to an iBGP neighbour
what it learned from another iBGP neighbour; the address of the router followed by an internal
number.

Evaluation: `l2_q_rt`, `l2_q_type3`, `l2_q_type2` (1 each); for the instructor only: `l2_q_rr`,
`l2_q_rd` (1 each).
""",
    "sessions EVPN des leaves sur le spine": "EVPN sessions of the leaves on the spine",
    "routes reflétées par le spine": "routes reflected by the spine",
    "VTEP distants de chaque VNI": "remote VTEPs of each VNI",
    "adresses MAC distantes installées par EVPN": "remote MAC addresses installed by EVPN",
    "les hôtes de chaque VNI se joignent": "the hosts of each VNI reach each other",
    "les deux VNI sont isolés": "the two VNIs are isolated",
    "RT du VNI A": "RT of VNI A",
    "routes de type 3": "type 3 routes",
    "routes de type 2": "type 2 routes",
    "rôle du route reflector": "role of the route reflector",
    "RD automatique": "automatic RD",
    "Partie 3 — routage entre VNI et vers l'extérieur (site irb)": "Part 3 — routing between VNIs and to the outside (site irb)",
    "IRB symétrique, passerelle anycast et routes de type 5": "Symmetric IRB, anycast gateway and type 5 routes",
    """
`irb_spine` est le route reflector de `irb_leaf1`, `irb_leaf2` et du *border leaf* `irb_border` ;
EVPN fonctionne déjà pour les VNI de niveau 2 : le sous-réseau A `{net_a}` (VNI **{a}**, `irb_a1`
derrière `irb_leaf1`, `irb_a2` derrière `irb_leaf2`) et le sous-réseau B `{net_b}` (VNI **{b}**,
`irb_b2` derrière `irb_leaf2` seulement). Les hôtes ont pour passerelle `{gw_a}` (A) ou `{gw_b}` (B),
qui n'existent pas encore. `irb_border` a déjà la VRF `{vrf}`, le L3VNI **{l3}** et une route
statique vers le réseau extérieur `{ext}` de `irb_ext` (sections @@ref:arp-suppression@@ à
@@ref:type5@@).

1. Sur `irb_leaf1` et `irb_leaf2`, créez la VRF `{vrf}` (table {table}) et son L3VNI **{l3}**
   (interface `vxlan`, pont, déclaration dans FRR).
2. Faites des ponts des VNI de niveau 2 les passerelles de leurs hôtes : sur **les deux leaves**, la
   même adresse IP et la même adresse MAC `{gw_mac}`, dans la VRF. Activez la suppression ARP sur les
   interfaces `vxlan` des VNI de niveau 2.
3. Faites annoncer en type 5 les sous-réseaux des leaves (leurs réseaux connectés dans la VRF) et,
   par `irb_border`, le réseau extérieur.
4. Vérifiez que `irb_a1` joint `irb_b2` et l'adresse `{ext_addr}` de `irb_ext`. Regardez les routes
   de la VRF, et les paquets entre les leaves (`tcpdump -nei eth0 udp port 4789` sur `irb_spine`) :
   quel VNI, quelles adresses MAC intérieures ?
""": """
`irb_spine` is the route reflector of `irb_leaf1`, `irb_leaf2` and of the *border leaf* `irb_border`;
EVPN already works for the layer-2 VNIs: subnet A `{net_a}` (VNI **{a}**, `irb_a1` behind
`irb_leaf1`, `irb_a2` behind `irb_leaf2`) and subnet B `{net_b}` (VNI **{b}**, `irb_b2` behind
`irb_leaf2` only). The hosts have `{gw_a}` (A) or `{gw_b}` (B) as their gateway, which do not exist
yet. `irb_border` already has the VRF `{vrf}`, the L3VNI **{l3}** and a static route to the external
network `{ext}` of `irb_ext` (sections @@ref:arp-suppression@@ to @@ref:type5@@).

1. On `irb_leaf1` and `irb_leaf2`, create the VRF `{vrf}` (table {table}) and its L3VNI **{l3}**
   (`vxlan` interface, bridge, declaration in FRR).
2. Make the bridges of the layer-2 VNIs the gateways of their hosts: on **both leaves**, the same IP
   address and the same MAC address `{gw_mac}`, in the VRF. Enable ARP suppression on the `vxlan`
   interfaces of the layer-2 VNIs.
3. Have the subnets of the leaves (their connected networks in the VRF) advertised as type 5 and,
   by `irb_border`, the external network.
4. Check that `irb_a1` reaches `irb_b2` and the address `{ext_addr}` of `irb_ext`. Look at the
   routes of the VRF, and at the packets between the leaves (`tcpdump -nei eth0 udp port 4789` on
   `irb_spine`): which VNI, which inner MAC addresses?
""",
    """
**Indice 1.** Les commandes du noyau, puis celles de FRR, sont dans la section @@ref:irb-linux@@ ;
l'adresse commune de la passerelle dans la section @@ref:anycast-gw@@, la suppression ARP dans la
section @@ref:arp-suppression@@, l'instance BGP de la VRF dans la section @@ref:type5@@.
""": """
**Hint 1.** The commands of the kernel, then those of FRR, are in section @@ref:irb-linux@@; the
common address of the gateway in section @@ref:anycast-gw@@, the ARP suppression in section
@@ref:arp-suppression@@, the BGP instance of the VRF in section @@ref:type5@@.
""",
    """
**Indice 2.** Avancez par étapes, en contrôlant chacune :

- la passerelle : `irb_a1` joint `{gw}` ;
- le L3VNI : `show evpn vni` doit donner le type `L3` au VNI {l3}. S'il affiche `L2`, FRR ne sait pas à
  quelle VRF il appartient ; `show vrf vni` doit ensuite afficher `Up` ;
- la suppression ARP : `bridge -d link show dev {vxa}` montre `neigh_suppress on` ; sur `irb_leaf2`,
  elle se règle pour les **deux** VNI de niveau 2 ;
- les routes : `Destination Net Unreachable` veut dire que la VRF du leaf n'a pas de route vers la
  destination. Cherchez-la dans `ip route show vrf {vrf}` ;
- le réseau extérieur : `irb_border` le connaît par une route **statique**. Avec
  `redistribute connected`, il n'annoncerait que son lien vers `irb_ext`. Pour l'essai, visez `{ext}` :
  le nom `irb_ext` désigne l'adresse du lien, qui reste injoignable.
""": """
**Hint 2.** Go step by step, checking each one:

- the gateway: `irb_a1` reaches `{gw}`;
- the L3VNI: `show evpn vni` must give the type `L3` to VNI {l3}. If it displays `L2`, FRR does not know
  to which VRF it belongs; `show vrf vni` must then display `Up`;
- the ARP suppression: `bridge -d link show dev {vxa}` shows `neigh_suppress on`; on `irb_leaf2`, it is
  set for the **two** layer-2 VNIs;
- the routes: `Destination Net Unreachable` means that the VRF of the leaf has no route to the
  destination. Look for it in `ip route show vrf {vrf}`;
- the external network: `irb_border` knows it through a **static** route. With `redistribute connected`,
  it would announce only its link to `irb_ext`. For the test, aim at `{ext}`: the name `irb_ext` means
  the address of the link, which stays unreachable.
""",
    """
**Indice 3.** L'interface du L3VNI, sur `irb_leaf1` puis sur `irb_leaf2` :

```
{x1}
```

```
{x2}
```

Puis, sur les **deux** leaves :

```
{both}
```

et, sur `irb_leaf2` seulement :

```
{only2}
```

Dans `vtysh` sur `irb_leaf1`, entre `configure terminal` et `end` (puis `write`) :

```
{f1}
```

Le même bloc sur `irb_leaf2`, avec `bgp router-id {lo2}`. Sur `irb_border` :

```
{fb}
```
""": """
**Hint 3.** The interface of the L3VNI, on `irb_leaf1` then on `irb_leaf2`:

```
{x1}
```

```
{x2}
```

Then, on **both** leaves:

```
{both}
```

and, on `irb_leaf2` only:

```
{only2}
```

In `vtysh` on `irb_leaf1`, between `configure terminal` and `end` (then `write`):

```
{f1}
```

The same block on `irb_leaf2`, with `bgp router-id {lo2}`. On `irb_border`:

```
{fb}
```
""",
    """
**Solution.**

{solution}

`irb_leaf1` ne porte pas le VNI du sous-réseau B : il route les paquets vers `irb_leaf2` dans le
L3VNI ({l3}), la trame intérieure allant de sa *router MAC* à celle d'`irb_leaf2`. La route de type
2 d'`irb_b2` porte deux VNI ({b}/{l3}). Sans les routes de type 5 des sous-réseaux, `irb_b2` ne serait
joignable depuis `irb_leaf1` qu'après avoir lui-même émis (hôte silencieux).

Évaluation : `irb_l3vni` (4 : 2 par leaf dont zebra a le L3VNI, de type L3, dans la VRF, état Up),
`irb_gateway` (4 : 2 par leaf dont les ponts des VNI de niveau 2 ont l'adresse IP et l'adresse MAC de
la passerelle, dans la VRF), `irb_suppress` (2 : 1 par leaf, suppression ARP sur ses interfaces
`vxlan` de niveau 2), `irb_macip` (3 : sur `irb_leaf1`, la route MAC/IP d'`irb_b2` avec les deux VNI ;
dans la VRF d'`irb_leaf1`, la route /32 d'`irb_b2` par `irb_leaf2` ; dans la VRF d'`irb_leaf2`, celle
d'`irb_a1` par `irb_leaf1`), `irb_type5` (3 : sur `irb_leaf1`, le réseau extérieur par `irb_border`
et le sous-réseau B par `irb_leaf2` ; sur `irb_border`, le sous-réseau A), `irb_ping` (6 : `irb_a1` →
`irb_b2`, `irb_a1` → `irb_ext`, 3 chacun) ; `irb_q_l3vni` (1) ; pour l'enseignant seulement :
`irb_q_mac`, `irb_q_silent`, `irb_q_sym` (1 chacun).
""": """
**Solution.**

{solution}

`irb_leaf1` does not carry the VNI of subnet B: it routes the packets to `irb_leaf2` in the L3VNI
({l3}), the inner frame going from its *router MAC* to that of `irb_leaf2`. The type 2 route of
`irb_b2` carries two VNIs ({b}/{l3}). Without the type 5 routes of the subnets, `irb_b2` would only
be reachable from `irb_leaf1` after sending something itself (silent host).

Evaluation: `irb_l3vni` (4: 2 per leaf whose zebra has the L3VNI, of type L3, in the VRF, state Up),
`irb_gateway` (4: 2 per leaf whose layer-2 VNI bridges have the IP address and the MAC address of
the gateway, in the VRF), `irb_suppress` (2: 1 per leaf, ARP suppression on its layer-2 `vxlan`
interfaces), `irb_macip` (3: on `irb_leaf1`, the MAC/IP route of `irb_b2` with both VNIs; in the
VRF of `irb_leaf1`, the /32 route of `irb_b2` via `irb_leaf2`; in the VRF of `irb_leaf2`, that of
`irb_a1` via `irb_leaf1`), `irb_type5` (3: on `irb_leaf1`, the external network via `irb_border`
and subnet B via `irb_leaf2`; on `irb_border`, subnet A), `irb_ping` (6: `irb_a1` → `irb_b2`,
`irb_a1` → `irb_ext`, 3 each); `irb_q_l3vni` (1); for the instructor only: `irb_q_mac`,
`irb_q_silent`, `irb_q_sym` (1 each).
""",
    "Le routage dans la fabrique": "Routing in the fabric",
    """
- VNI des paquets VXLAN de `irb_a1` vers `irb_b2` entre les deux leaves : @@{l3vni:[0-9]+}@@
- adresse MAC de destination de la trame intérieure de ces paquets :
  @@{mac:>la router MAC d'irb_leaf2>>>rmac|l'adresse MAC d'irb_b2>>>host|l'adresse MAC de la passerelle anycast>>>gw|ff:ff:ff:ff:ff:ff>>>bcast}@@
- sans routes de type 5 pour les sous-réseaux, un hôte du sous-réseau B qui n'a encore rien émis
  est, depuis `irb_a1` :
  @@{silent:>injoignable : aucune route ne mène à lui depuis irb_leaf1>>>unreachable|joignable : irb_leaf1 le cherche par ARP>>>arp|joignable par la passerelle anycast>>>gw|joignable par irb_border>>>border}@@
- en IRB symétrique, un leaf doit porter :
  @@{sym:>les VNI de ses hôtes, plus le L3VNI>>>own|tous les VNI de la fabrique>>>all|seulement le L3VNI>>>l3|un VNI par VTEP distant>>>per_vtep}@@
""": """
- VNI of the VXLAN packets from `irb_a1` to `irb_b2` between the two leaves: @@{l3vni:[0-9]+}@@
- destination MAC address of the inner frame of these packets:
  @@{mac:>the router MAC of irb_leaf2>>>rmac|the MAC address of irb_b2>>>host|the MAC address of the anycast gateway>>>gw|ff:ff:ff:ff:ff:ff>>>bcast}@@
- without type 5 routes for the subnets, a host of subnet B that has not sent anything yet is,
  from `irb_a1`:
  @@{silent:>unreachable: no route leads to it from irb_leaf1>>>unreachable|reachable: irb_leaf1 looks for it with ARP>>>arp|reachable through the anycast gateway>>>gw|reachable through irb_border>>>border}@@
- in symmetric IRB, a leaf must carry:
  @@{sym:>the VNIs of its hosts, plus the L3VNI>>>own|every VNI of the fabric>>>all|only the L3VNI>>>l3|one VNI per remote VTEP>>>per_vtep}@@
""",
    """
**Indice 1.** Le trajet d'un paquet routé (quel VNI, quelles adresses MAC, quels VNI sur chaque leaf)
est dans la section @@ref:irb@@ ; le cas d'un hôte silencieux, dans la section @@ref:type5@@.
""": """
**Hint 1.** The path of a routed packet (which VNI, which MAC addresses, which VNIs on each leaf) is
in section @@ref:irb@@; the case of a silent host, in section @@ref:type5@@.
""",
    """
**Indice 2.**

- Dans la capture, chaque paquet VXLAN prend deux lignes : le VNI est à la fin de la première, la trame
  intérieure au début de la seconde (`source > destination`). Prenez une demande (`echo request`), pas
  une réponse.
- Une adresse MAC ne dit pas à qui elle appartient : comparez-la à celles des machines que proposent les
  réponses.
- Pour l'hôte silencieux, partez de ce qu'`irb_leaf1` sait de lui quand il n'a rien émis, et
  demandez-vous si `irb_leaf1` porte le VNI du sous-réseau B.
- Pour le dernier point, regardez combien d'interfaces `vxlan` a `irb_leaf1`, qui joint pourtant tous
  les sous-réseaux.
""": """
**Hint 2.**

- In the capture, each VXLAN packet takes two lines: the VNI is at the end of the first one, the inner
  frame at the beginning of the second one (`source > destination`). Take a request (`echo request`),
  not a reply.
- A MAC address does not say whose it is: compare it with those of the machines that the answers
  propose.
- For the silent host, start from what `irb_leaf1` knows about it when it has sent nothing, and ask
  yourself whether `irb_leaf1` carries the VNI of subnet B.
- For the last item, look at how many `vxlan` interfaces `irb_leaf1` has, although it reaches all the
  subnets.
""",
    """
**Indice 3.** Sur `irb_spine`, pendant un `ping irb_b2` lancé depuis `irb_a1` :

```
tcpdump -nei eth0 udp port 4789
```

Les adresses MAC à comparer à celle de destination de la trame intérieure :

```
vtysh -c 'show evpn rmac vni all'      # sur irb_leaf1
ip -br link show eth0                  # sur irb_b2
ip -br link show {brb}                # sur irb_leaf2 : la passerelle
```

Sur `irb_leaf1`, les routes de la VRF et les VNI portés :

```
ip route show vrf {vrf}
ip -br link show type vxlan
```

Dans la première liste, retirez ce que les routes de type 5 y ont mis, puis ce qui n'existe qu'après un
paquet de l'hôte, et voyez ce qui reste pour le sous-réseau B.
""": """
**Hint 3.** On `irb_spine`, during a `ping irb_b2` run from `irb_a1`:

```
tcpdump -nei eth0 udp port 4789
```

The MAC addresses to compare with the destination one of the inner frame:

```
vtysh -c 'show evpn rmac vni all'      # on irb_leaf1
ip -br link show eth0                  # on irb_b2
ip -br link show {brb}                # on irb_leaf2: the gateway
```

On `irb_leaf1`, the routes of the VRF and the VNIs it carries:

```
ip route show vrf {vrf}
ip -br link show type vxlan
```

In the first list, take away what the type-5 routes have put there, then what exists only after a packet
of the host, and see what is left for subnet B.
""",
    """
**Solution.** **{l3}** ; la *router MAC* d'`irb_leaf2` ; injoignable : aucune route ne mène à lui
depuis `irb_leaf1` ; les VNI de ses hôtes, plus le L3VNI.

Évaluation : `irb_q_l3vni` (1) ; pour l'enseignant seulement : `irb_q_mac`, `irb_q_silent`,
`irb_q_sym` (1 chacun).
""": """
**Solution.** **{l3}**; the *router MAC* of `irb_leaf2`; unreachable: no route leads to it from
`irb_leaf1`; the VNIs of its hosts, plus the L3VNI.

Evaluation: `irb_q_l3vni` (1); for the instructor only: `irb_q_mac`, `irb_q_silent`, `irb_q_sym` (1
each).
""",
    "VRF et L3VNI des leaves": "VRF and L3VNI of the leaves",
    "passerelle anycast sur les deux leaves": "anycast gateway on both leaves",
    "suppression ARP": "ARP suppression",
    "routes MAC/IP et routes des hôtes dans la VRF": "MAC/IP routes and host routes in the VRF",
    "routes de type 5": "type 5 routes",
    "routage entre sous-réseaux et vers l'extérieur": "routing between subnets and to the outside",
    "VNI des paquets routés": "VNI of the routed packets",
    "router MAC": "router MAC",
    "hôte silencieux": "silent host",
    "IRB symétrique": "symmetric IRB",
    "Partie 4 — dépannage d'une fabrique EVPN (site fix)": "Part 4 — troubleshooting an EVPN fabric (site fix)",
    "Une fabrique EVPN en panne": "A broken EVPN fabric",
    """
Le site `fix` est une petite fabrique EVPN : `fix_spine`, route reflector de `fix_leaf1` et
`fix_leaf2`, et un VNI **{vni}** (sous-réseau `{subnet}`) qui relie `fix_h1` (derrière `fix_leaf1`) et
`fix_h2` (derrière `fix_leaf2`). OSPF, les sessions EVPN, les interfaces `vxlan` et les ponts sont
configurés. Pourtant `fix_h1` ne joint pas `fix_h2` : **quatre pannes** ont été glissées dans la
configuration (section @@ref:evpn-debug@@).

Trouvez et corrigez chaque panne sans tout reconfigurer : suivez le chemin d'une route EVPN et d'une
trame d'un leaf à l'autre, dans les deux sens.
""": """
The `fix` site is a small EVPN fabric: `fix_spine`, route reflector of `fix_leaf1` and `fix_leaf2`,
and a VNI **{vni}** (subnet `{subnet}`) that links `fix_h1` (behind `fix_leaf1`) and `fix_h2`
(behind `fix_leaf2`). OSPF, the EVPN sessions, the `vxlan` interfaces and the bridges are
configured. Yet `fix_h1` does not reach `fix_h2`: **four faults** have been slipped into the
configuration (section @@ref:evpn-debug@@).

Find and fix each fault without reconfiguring everything: follow the path of an EVPN route and of a
frame from one leaf to the other, in both directions.
""",
    """
**Indice 1.** La section @@ref:evpn-debug@@ donne les cinq étapes à vérifier, dans l'ordre, et un
tableau des symptômes ; la configuration attendue d'un leaf et d'un spine est dans la section
@@ref:evpn-frr@@.
""": """
**Hint 1.** Section @@ref:evpn-debug@@ gives the five steps to check, in order, and a table of the
symptoms; the expected configuration of a leaf and of a spine is in section @@ref:evpn-frr@@.
""",
    """
**Indice 2.** Les deux leaves devraient être le miroir l'un de l'autre : lancez chaque commande sur les
deux, et cherchez la différence.

- `ip -d link show {vx}` : le VNI est le nombre qui suit `vxlan id` ; le nom de l'interface ne prouve
  rien.
- `ip -br link show master {br}` : deux ports attendus, `eth1` et `{vx}`.
- `show bgp l2vpn evpn vni` : `Advertise All VNI flag`, et le nombre de VNI que BGP connaît.
- `show running-config` sur `fix_spine` : comparez ses lignes `neighbor` à celles d'`irb_spine`, un spine qui
  fonctionne.

Une panne en cache une autre : `fix_h1` ne joint `fix_h2` qu'une fois les quatre corrigées.
""": """
**Hint 2.** The two leaves should be the mirror of each other: run each command on both, and look for
the difference.

- `ip -d link show {vx}`: the VNI is the number after `vxlan id`; the name of the interface proves
  nothing.
- `ip -br link show master {br}`: two ports expected, `eth1` and `{vx}`.
- `show bgp l2vpn evpn vni`: `Advertise All VNI flag`, and the number of VNIs that BGP knows.
- `show running-config` on `fix_spine`: compare its `neighbor` lines with those of `irb_spine`, a spine that
  works.

One fault hides another: `fix_h1` reaches `fix_h2` only once the four are corrected.
""",
    """
**Indice 3.** Sur `fix_leaf1` :

```
{l1}
```

Sur `fix_leaf2` :

```
{l2}
```

puis dans `vtysh`, entre `configure terminal` et `end` (et `write`) :

```
{f2}
```

Sur `fix_spine`, de même dans `vtysh` :

```
{sp}
```
""": """
**Hint 3.** On `fix_leaf1`:

```
{l1}
```

On `fix_leaf2`:

```
{l2}
```

then in `vtysh`, between `configure terminal` and `end` (and `write`):

```
{f2}
```

On `fix_spine`, likewise in `vtysh`:

```
{sp}
```
""",
    """
**Solution.**

{solution}

Évaluation : `fix_vni` (3 : l'interface `vxlan` de `fix_leaf2` a le VNI {vni}, dans le pont
d'`eth1`), `fix_rr` (3 : `fix_spine` a un client du route reflector ; un seul suffit pour que les routes
passent dans les deux sens), `fix_advertise` (3 :
`advertise-all-vni` sur `fix_leaf2`), `fix_bridge` (3 : l'interface `vxlan` de `fix_leaf1` dans le pont
d'`eth1`), `fix_ping` (4), `fix_macs` (2 : `fix_leaf1` a installé l'adresse MAC de `fix_h2` derrière
`fix_leaf2`) ; pour l'enseignant seulement : `fix_q_vni`, `fix_q_rr` (1 chacun).
""": """
**Solution.**

{solution}

Evaluation: `fix_vni` (3: the `vxlan` interface of `fix_leaf2` has VNI {vni}, in the bridge of
`eth1`), `fix_rr` (3: `fix_spine` has a route reflector client; a single one is enough for the routes to
go both ways), `fix_advertise` (3:
`advertise-all-vni` on `fix_leaf2`), `fix_bridge` (3: the `vxlan` interface of `fix_leaf1` in the
bridge of `eth1`), `fix_ping` (4), `fix_macs` (2: `fix_leaf1` has installed the MAC address of
`fix_h2` behind `fix_leaf2`); for the instructor only: `fix_q_vni`, `fix_q_rr` (1 each).
""",
    "Ce que montraient les pannes": "What the faults showed",
    """
- pour corriger le VNI d'une interface `vxlan` :
  @@{vni:>il faut la supprimer et la recréer>>>recreate|ip link set … type vxlan id N suffit>>>set|il faut redémarrer FRR>>>frr|il faut changer le nom de l'interface>>>name}@@
- l'interface `vxlan` de `fix_leaf1` remise dans son pont, `fix_leaf2` recevait les routes de `fix_leaf1` :
  @@{rr:>non, tant qu'aucun leaf n'était client du route reflector>>>rr_client|oui, dès que la session était établie>>>yes|non, tant que les RT différaient>>>rt|non, tant que fix_leaf2 n'annonçait pas ses VNI>>>advertise}@@
""": """
- to correct the VNI of a `vxlan` interface:
  @@{vni:>it must be deleted and created again>>>recreate|ip link set … type vxlan id N is enough>>>set|FRR must be restarted>>>frr|the name of the interface must be changed>>>name}@@
- once the `vxlan` interface of `fix_leaf1` was back in its bridge, `fix_leaf2` received the routes of `fix_leaf1`:
  @@{rr:>no, as long as no leaf was a client of the route reflector>>>rr_client|yes, as soon as the session was established>>>yes|no, as long as the RTs differed>>>rt|no, as long as fix_leaf2 did not announce its VNIs>>>advertise}@@
""",
    """
**Indice 1.** Ce que l'on peut changer sur une interface `vxlan` existante est dans la liste de la
section @@ref:vxlan-linux@@ ; ce qu'un routeur iBGP transmet à ses voisins, dans la section
@@ref:evpn-frr@@.
""": """
**Hint 1.** What can be changed on an existing `vxlan` interface is in the list of section
@@ref:vxlan-linux@@; what an iBGP router passes on to its neighbours, in section @@ref:evpn-frr@@.
""",
    """
**Indice 2.**

- Pour le VNI, le noyau répond lui-même : essayez de changer celui d'une interface `vxlan`, et lisez son
  message.
- Pour les routes, suivez le chemin de l'une d'elles : `fix_leaf1` l'annonce au spine, puis le spine la
  transmet, ou non, à `fix_leaf2`. Regardez quel rôle la configuration du spine donne à chaque voisin.
""": """
**Hint 2.**

- For the VNI, the kernel answers by itself: try to change that of a `vxlan` interface, and read its
  message.
- For the routes, follow the path of one of them: `fix_leaf1` announces it to the spine, then the spine
  passes it on, or not, to `fix_leaf2`. Look at which role the configuration of the spine gives to each
  neighbour.
""",
    """
**Indice 3.** Sur `fix_leaf2`, la commande que propose l'une des réponses, avec un numéro quelconque :

```
ip link set {vx} type vxlan id 100
```

Sur `fix_spine`, le rôle donné à chaque voisin :

```
vtysh -c 'show running-config' | grep neighbor
```

Relisez alors le paragraphe de la section @@ref:evpn-frr@@ qui suit l'exemple du leaf.
""": """
**Hint 3.** On `fix_leaf2`, the command that one of the answers proposes, with any number:

```
ip link set {vx} type vxlan id 100
```

On `fix_spine`, the role given to each neighbour:

```
vtysh -c 'show running-config' | grep neighbor
```

Then read again the paragraph of section @@ref:evpn-frr@@ that follows the example of the leaf.
""",
    """
**Solution.** Il faut la supprimer et la recréer (« Cannot change VNI ») ; non, tant qu'aucun leaf
n'était client du route reflector : le spine avait la route et ne la transmettait pas. Un seul client
suffit pour que les routes passent dans les deux sens.

Évaluation, pour l'enseignant seulement : `fix_q_vni`, `fix_q_rr` (1 chacun).
""": """
**Solution.** It must be deleted and created again ("Cannot change VNI"); no, as long as no leaf was
a client of the route reflector: the spine had the route and did not pass it on. A single client is
enough for the routes to go both ways.

Evaluation, for the instructor only: `fix_q_vni`, `fix_q_rr` (1 each).
""",
    "VNI de fix_leaf2": "VNI of fix_leaf2",
    "fix_spine reflète les routes des leaves": "fix_spine reflects the routes of the leaves",
    "advertise-all-vni sur fix_leaf2": "advertise-all-vni on fix_leaf2",
    "interface vxlan de fix_leaf1 dans son pont": "vxlan interface of fix_leaf1 in its bridge",
    "fix_h1 joint fix_h2": "fix_h1 reaches fix_h2",
    "adresse MAC distante installée par EVPN": "remote MAC address installed by EVPN",
    "changer un VNI": "changing a VNI",
    "client du route reflector": "route reflector client",
    "Partie 5 — un underlay multicast (site mc, bonus)": "Part 5 — a multicast underlay (site mc, bonus)",
    "Inonder par un groupe multicast (bonus)": "Flooding through a multicast group (bonus)",
    """
`mc_vtep1`, `mc_vtep2` et `mc_vtep3` sont reliés par le routeur `mc_r` (OSPF fonctionne) ; chaque VTEP
a déjà un pont `{br}` avec `eth1`, vers son hôte (`mc_h1` à `mc_h3`, sous-réseau `{subnet}`). Ici, pas
de liste d'inondation : le trafic BUM du VNI **{vni}** doit passer par le groupe **{group}** (section
@@ref:mcast-underlay@@).

1. Sur chaque VTEP, créez l'interface `vxlan` du VNI {vni} avec ce groupe, et branchez-la sur le pont.
2. Sur `mc_r`, activez PIM et IGMP sur les interfaces vers les VTEP, et faites de `mc_r` le RP des
   groupes `239.0.0.0/8`.
3. Vérifiez que les hôtes se joignent ; regardez `show ip mroute` sur `mc_r` et la table des
   interfaces `vxlan`.
""": """
`mc_vtep1`, `mc_vtep2` and `mc_vtep3` are linked by the router `mc_r` (OSPF works); each VTEP already
has a bridge `{br}` with `eth1`, towards its host (`mc_h1` to `mc_h3`, subnet `{subnet}`). Here, no
flood list: the BUM traffic of VNI **{vni}** must go through the group **{group}** (section
@@ref:mcast-underlay@@).

1. On each VTEP, create the `vxlan` interface of VNI {vni} with this group, and attach it to the
   bridge.
2. On `mc_r`, enable PIM and IGMP on the interfaces towards the VTEPs, and make `mc_r` the RP of the
   groups `239.0.0.0/8`.
3. Check that the hosts reach each other; look at `show ip mroute` on `mc_r` and at the table of
   the `vxlan` interfaces.
""",
    """
**Indice 1.** La section @@ref:mcast-underlay@@ a tout : la création de l'interface avec un groupe, ses
trois pièges, et la configuration du routeur.
""": """
**Hint 1.** Section @@ref:mcast-underlay@@ has everything: the creation of the interface with a group,
its three traps, and the configuration of the router.
""",
    """
**Indice 2.**

- `'group' requires 'dev' to be specified` : donnez l'interface qui mène à `mc_r`. N'ajoutez pas
  `local`.
- Tout semble en place, mais aucun `ping` ne passe : lisez le TTL dans `ip -d link show {vx}`.
  `ttl auto` veut dire 1 pour un groupe, et `mc_r` ne route pas ces paquets. Il se change à chaud
  (`ip link set {vx} type vxlan ttl …`).
- Sur `mc_r`, `show ip igmp groups` doit lister `{group}` sur les **trois** interfaces, et
  `show ip pim rp-info` répondre `yes` sous `I am RP`. N'oubliez pas `ip pim` sur `lo`, qui porte
  l'adresse du RP ; le message `No Path to RP address specified`, affiché avant cette commande, est sans
  gravité.
- Les entrées `(S,G)` de `show ip mroute` n'apparaissent qu'après un premier paquet d'un hôte.
""": """
**Hint 2.**

- `'group' requires 'dev' to be specified`: give the interface that leads to `mc_r`. Do not add `local`.
- Everything seems in place, but no `ping` works: read the TTL in `ip -d link show {vx}`. `ttl auto`
  means 1 for a group, and `mc_r` does not route these packets. It can be changed on a live interface
  (`ip link set {vx} type vxlan ttl …`).
- On `mc_r`, `show ip igmp groups` must list `{group}` on the **three** interfaces, and
  `show ip pim rp-info` must answer `yes` under `I am RP`. Do not forget `ip pim` on `lo`, which holds
  the address of the RP; the message `No Path to RP address specified`, displayed before this command,
  is harmless.
- The `(S,G)` entries of `show ip mroute` appear only after a first packet of a host.
""",
    """
**Indice 3.** Sur **chacun** des trois VTEP :

```
{v}
```

Sur `mc_r`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{r}
```
""": """
**Hint 3.** On **each** of the three VTEPs:

```
{v}
```

On `mc_r`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{r}
```
""",
    """
**Solution.**

{solution}

Sans `ttl`, les paquets multicast partent avec un TTL de 1 et `mc_r` ne les route pas ; avec `local`
(l'interface de bouclage), `mc_r` ne prend pas en charge une source qui n'est pas directement
connectée.

Évaluation (bonus) : `mc_vxlan` (2 : les trois VTEP ont une interface du VNI {vni} avec le groupe
{group}, un TTL supérieur à 1, dans le pont d'`eth1`), `mc_mroute` (2 : sur `mc_r`, l'entrée `(*,G)` du
groupe vers les trois VTEP, puis une entrée `(S,G)` d'un VTEP), `mc_ping` (2 : `mc_h1` joint `mc_h2` et
`mc_h3`).
""": """
**Solution.**

{solution}

Without `ttl`, the multicast packets leave with a TTL of 1 and `mc_r` does not route them; with
`local` (the loopback interface), `mc_r` does not take charge of a source that is not directly
connected.

Evaluation (bonus): `mc_vxlan` (2: the three VTEPs have an interface of VNI {vni} with the group
{group}, a TTL greater than 1, in the bridge of `eth1`), `mc_mroute` (2: on `mc_r`, the `(*,G)`
entry of the group towards the three VTEPs, then an `(S,G)` entry of a VTEP), `mc_ping` (2: `mc_h1`
reaches `mc_h2` and `mc_h3`).
""",
    "interfaces VXLAN multicast": "multicast VXLAN interfaces",
    "routes multicast de mc_r": "multicast routes of mc_r",
    "les hôtes se joignent": "the hosts reach each other",
}}
