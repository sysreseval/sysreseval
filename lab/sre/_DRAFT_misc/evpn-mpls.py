"""EVPN and MPLS lab with Linux and FRR (bgpd, ospfd, ldpd): interconnecting data centres over an
operator's BGP/MPLS L3VPN.

IPv4 only, the operator is AS 65000.  Four independent sites, one per part (completing a part gives
all its points whatever the others):

- ``stretch``: two data centres (one VTEP each, AS 65101 and 65102) are two sites of an operator
  L3VPN (OSPF, LDP, VPNv4, PE-CE eBGP given); the students build the multihop eBGP EVPN session
  between the VTEPs through the VPN, then raise the MTU so that 1500-byte packets cross the VXLAN
  and MPLS encapsulations without fragmentation;
- ``gateway``: a leaf with symmetric IRB (VRF, L3VNI, type-5 subnets given) and a border leaf that is
  also a PE of the operator; the students make the border re-originate the EVPN routes of the data
  centre into VPNv4 and the VPNv4 routes of a remote site into EVPN type-5 routes;
- ``fix``: a stretch over an L3VPN shipped with four faults (no ``ebgp-multihop``, no outbound
  route-map, a VTEP loopback not announced to its PE, MPLS input off on a P router interface);
- ``aggregate`` (bonus): a working gateway that leaks the /32 host routes of the data centre into the
  VPN; the students keep only the subnets with a ``route-map vpn export``.

The MPLS modules of the host are loaded by the kernel itself when ``initial`` asks a container for
an ``encap mpls`` route (lib/mpls.py), the VXLAN ones when a container creates a VXLAN device.
Grading reads the EVPN and VPNv4 json of vtysh (lib/frr.py), the VXLAN devices and forwarding
databases (lib/vxlan.py), the VRF tables, the MPLS counters, the fragmentation counters of the PEs and
real pings.  The states ``solve_<part>`` apply the reference solution of one part, ``final`` all of
them.  Texts are French (``tr()``) with their English in ``_TRANSLATIONS``, identifiers English.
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
from net_config import NetConfigEntry, set_net_config_entry, remount_proc_sys
from frr import (
    evpn_routes, get_bgp_evpn_routes, get_bgp_evpn_summary, get_bgp_vpn_routes, get_bgp_vpn_summary,
    get_frr_running_config, get_kernel_routes, kernel_route_labels,
)
from mpls import get_mpls_counters, get_mpls_sysctls, mpls_counter_delta, trigger_mpls_modules_cmd
from vxlan import (
    VXLAN_PORT, bridge_cmds, df_ping_cmd, frag_delta, get_frag_creates, l3vni_cmds, vxlan_cmds,
)

default_language = 'fr'
tr = make_tr(default_language)

# evaluated at import time, before _TRANSLATIONS (end of the file): the English inline too
title = tr("EVPN et MPLS : interconnexion de data centres", en="EVPN and MPLS: data centre interconnection")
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

# Router interfaces in ethN order.  A PE has its customer interface first.
ROUTER_IFACES = {
    'st_dc1': ['st_c1', 'st_lan1'],
    'st_pe1': ['st_c1', 'st_l1'],
    'st_p': ['st_l1', 'st_l2'],
    'st_pe2': ['st_c2', 'st_l2'],
    'st_dc2': ['st_c2', 'st_lan2'],
    'gw_leaf': ['gw_u1', 'gw_lan1'],
    'gw_border': ['gw_u1', 'gw_l1'],
    'gw_p': ['gw_l1', 'gw_l2'],
    'gw_pe': ['gw_lan2', 'gw_l2'],
    'fix_dc1': ['fix_c1', 'fix_lan1'],
    'fix_pe1': ['fix_c1', 'fix_l1'],
    'fix_p': ['fix_l1', 'fix_l2'],
    'fix_pe2': ['fix_c2', 'fix_l2'],
    'fix_dc2': ['fix_c2', 'fix_lan2'],
    'ag_leaf': ['ag_u1', 'ag_lan1'],
    'ag_border': ['ag_u1', 'ag_l1'],
    'ag_p': ['ag_l1', 'ag_l2'],
    'ag_pe': ['ag_lan2', 'ag_l2'],
}
# Hosts (eth0): their LAN, their subnet, the address key of their default gateway (None: none)
HOSTS = {
    'st_h1': ('st_lan1', 'st_net', None), 'st_h2': ('st_lan2', 'st_net', None),
    'gw_h1': ('gw_lan1', 'gw_net', 'gw_leaf_gw'), 'gw_h2': ('gw_lan2', 'gw_remote_net', 'gw_pe_gw'),
    'fix_h1': ('fix_lan1', 'fix_net', None), 'fix_h2': ('fix_lan2', 'fix_net', None),
    'ag_h1': ('ag_lan1', 'ag_net', 'ag_leaf_gw'), 'ag_h2': ('ag_lan2', 'ag_remote_net', 'ag_pe_gw'),
}
# /30 links: the first router gets .1, the second .2
LINKS = {
    'st_c1': ('st_pe1', 'st_dc1'), 'st_l1': ('st_pe1', 'st_p'), 'st_l2': ('st_p', 'st_pe2'), 'st_c2': ('st_pe2', 'st_dc2'),
    'gw_u1': ('gw_border', 'gw_leaf'), 'gw_l1': ('gw_border', 'gw_p'), 'gw_l2': ('gw_p', 'gw_pe'),
    'fix_c1': ('fix_pe1', 'fix_dc1'), 'fix_l1': ('fix_pe1', 'fix_p'), 'fix_l2': ('fix_p', 'fix_pe2'),
    'fix_c2': ('fix_pe2', 'fix_dc2'),
    'ag_u1': ('ag_border', 'ag_leaf'), 'ag_l1': ('ag_border', 'ag_p'), 'ag_l2': ('ag_p', 'ag_pe'),
}
CORE_LINKS = ('st_l1', 'st_l2', 'gw_l1', 'gw_l2', 'fix_l1', 'fix_l2', 'ag_l1', 'ag_l2')   # OSPF, LDP, MPLS input
CE_LINKS = ('st_c1', 'st_c2', 'fix_c1', 'fix_c2')                                       # in the VRF DCI of the PE
DC_LINKS = ('gw_u1', 'ag_u1')                                                           # OSPF, no MPLS
LOOPBACKS = {
    'st_pe1': 1, 'st_p': 2, 'st_pe2': 3, 'st_dc1': 11, 'st_dc2': 12,
    'gw_border': 1, 'gw_p': 2, 'gw_pe': 3, 'gw_leaf': 11,
    'fix_pe1': 1, 'fix_p': 2, 'fix_pe2': 3, 'fix_dc1': 11, 'fix_dc2': 12,
    'ag_border': 1, 'ag_p': 2, 'ag_pe': 3, 'ag_leaf': 11,
}
STRETCH_SITES = ('st', 'fix')
GATEWAY_SITES = ('gw', 'ag')
DC_AS = {'dc1': 65101, 'dc2': 65102}
MPLS_ROUTERS = [r for r in ROUTER_IFACES if any(n in CORE_LINKS for n in ROUTER_IFACES[r])]
OSPF_ROUTERS = MPLS_ROUTERS + ['gw_leaf', 'ag_leaf']
MACHINES = list(ROUTER_IFACES) + list(HOSTS)

_TOPOLOGY: Dict[str, Dict[str, int]] = {}
for _r, _nets in ROUTER_IFACES.items():
    for _i, _n in enumerate(_nets):
        _TOPOLOGY.setdefault(_n, {})[_r] = _i
for _h, (_n, _s, _g) in HOSTS.items():
    _TOPOLOGY.setdefault(_n, {})[_h] = 0

SITE_COLORS = {'st': 'lightblue', 'gw': 'khaki', 'fix': 'lightsalmon', 'ag': 'lightcyan'}
SITE_NUMBER = {'st': 1, 'gw': 2, 'fix': 3, 'ag': 4}
LOOPBACK_OCTET = 15
PROVIDER_AS = 65000
PLATFORM_LABELS = 100000
VRF_DCI, VRF_DCI_TABLE = 'DCI', 10
VRF, VRF_TABLE = 'TENANT', 100
MTU_SOLUTION = 1600          # >= 1500 + 50 (VXLAN) + 8 (two labels)
EBGP_MULTIHOP = 5
CONVERGE_WAIT = 15
OSPF_WAIT = 50               # an MTU change resets the OSPF adjacencies of the interface
CHOICE_SCOPE = params.EXO_EVAL_SCOPE

FRR_DAEMONS = """# /etc/frr/daemons -- généré par le TP{note}
# (zebra, mgmtd, staticd et watchfrr démarrent toujours)
bgpd={bgpd}
ospfd={ospfd}
ospf6d=no
ripd=no
ripngd=no
isisd=no
pimd=no
pim6d=no
ldpd={ldpd}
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


def role_of(machine: str) -> str:
    return machine.split('_', 1)[1]


def iface(router: str, net: str) -> str:
    return f"eth{ROUTER_IFACES[router].index(net)}"


def core_ifaces(router: str) -> List[str]:
    return [f"eth{i}" for i, net in enumerate(ROUTER_IFACES[router]) if net in CORE_LINKS]


def frr_daemons(router: str) -> str:
    on = {'bgpd': role_of(router) != 'p', 'ospfd': router in OSPF_ROUTERS, 'ldpd': router in MPLS_ROUTERS}
    note = " : " + ", ".join(name for name, value in on.items() if value) + " activés"
    return FRR_DAEMONS.format(note=note, **{k: 'yes' if v else 'no' for k, v in on.items()})


def _subnet(block: IPv4Network, third: int, prefixlen: int = 24) -> IPv4Network:
    return IPv4Network((int(block.network_address) + (third << 8), prefixlen))


def vx(vni: int) -> str:
    return f"vxlan{vni}"


def br(vni: int) -> str:
    return f"br{vni}"


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    st_vni: int = 0           # the stretched VNI of the st and fix sites
    fix_vni: int = 0
    gw_vni: int = 0           # the layer-2 VNI and the L3VNI of the gateway sites
    gw_l3vni: int = 0
    ag_vni: int = 0
    ag_l3vni: int = 0
    rt_dci: int = 0           # route targets (65000:N) of the operator VRFs
    rt_tenant: int = 0
    rd_pe: int = 0            # RD numbers (65000:N) of the gateway sites: the PE, the border
    rd_border: int = 0

    @classmethod
    def generate(cls):
        data = cls()
        data.st_vni, data.fix_vni, data.gw_vni, data.ag_vni = random.sample(range(1000, 10000), 4)
        data.gw_l3vni, data.ag_l3vni = random.sample(range(10000, 16000), 2)
        data.rt_dci, data.rt_tenant, data.rd_pe, data.rd_border = random.sample(range(10, 100), 4)

        data.nets.instance = random_ipv4networks(16, from_network=IPv4Network('10.0.0.0/8'))[0]
        (data.nets.st_net, data.nets.gw_net, data.nets.gw_remote_net, data.nets.fix_net, data.nets.ag_net,
         data.nets.ag_remote_net) = random_ipv4networks([24] * 6, from_network=IPv4Network('192.168.0.0/16'))
        for site, number in SITE_NUMBER.items():
            base = 16 * number
            for k, net in enumerate(n for n in LINKS if site_of(n) == site):
                block = _subnet(data.nets.instance, base)
                setattr(data.nets, net, IPv4Network((int(block.network_address) + 4 * k, 30)))
            setattr(data.nets, f"{site}_lo", _subnet(data.nets.instance, base + LOOPBACK_OCTET))
        for net, (first, second) in LINKS.items():
            network = getattr(data.nets, net)
            setattr(data.ips, f"{first}_{net}", IPv4Interface((int(network.network_address) + 1, 30)))
            setattr(data.ips, f"{second}_{net}", IPv4Interface((int(network.network_address) + 2, 30)))
        for router, number in LOOPBACKS.items():
            block = getattr(data.nets, f"{site_of(router)}_lo")
            setattr(data.ips, f"{router}_lo", IPv4Interface((int(block.network_address) + number, 32)))
        for subnet in sorted({s for _n, s, _g in HOSTS.values()}):
            network = getattr(data.nets, subnet)
            hosts = [h for h, (_n, s, _g) in HOSTS.items() if s == subnet]
            for host, number in zip(hosts, random.sample(range(10, 250), len(hosts))):
                setattr(data.ips, host, IPv4Interface((int(network.network_address) + number, 24)))
        for site in GATEWAY_SITES:
            for key, subnet in ((f"{site}_leaf_gw", f"{site}_net"), (f"{site}_pe_gw", f"{site}_remote_net")):
                network = getattr(data.nets, subnet)
                setattr(data.ips, key, IPv4Interface((int(network.network_address) + 1, 24)))
        return data

    def vni(self, site: str) -> int:
        return getattr(self, f"{site}_vni")

    def l3vni(self, site: str) -> int:
        return getattr(self, f"{site}_l3vni")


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
            entry = []
            for net in nets:
                if net in LINKS:
                    entry.append(([getattr(d.ips, f"{r}_{net}")], []))
                elif role_of(r) == 'pe':
                    # the customer interface of a gateway site PE: the gateway of the remote host
                    entry.append(([getattr(d.ips, f"{site_of(r)}_pe_gw")], []))
                else:
                    entry.append(([], []))
            self.net_config[r] = entry
        for h, (_net, _subnet, gw) in HOSTS.items():
            routes = [(IPv4Network("0.0.0.0/0"), getattr(d.ips, gw).ip)] if gw else []
            self.net_config[h] = [([getattr(d.ips, h)], routes)]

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

    @staticmethod
    def rt(number: int) -> str:
        return f"{PROVIDER_AS}:{number}"

    # -- course ------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Interconnecter des data centres"), tag="dci")
            + tr("""
Une entreprise ou un hébergeur exploite souvent plusieurs data centres : pour la redondance, pour
rapprocher les services des utilisateurs. L'**interconnexion de data centres** (DCI, *Data Centre
Interconnect*) doit transporter :

- du **niveau 2** : un même VNI (un même sous-réseau) de part et d'autre, pour déplacer une machine
  virtuelle d'un site à l'autre sans changer son adresse, ou pour un cluster qui exige un segment
  commun ;
- du **niveau 3** : les sous-réseaux d'un client (une VRF) joignables depuis ses autres sites,
  y compris des sites qui ne sont pas des data centres (agences, sièges).

Entre les sites, le transport est souvent le réseau d'un **opérateur**, et ce réseau est un cœur
**MPLS** qui vend des VPN de niveau 3 (L3VPN BGP/MPLS) ou de niveau 2.

| solution | ce qui traverse l'opérateur | plan de données |
|----------|-----------------------------|-----------------|
| fibre noire, longueur d'onde | les trames, telles quelles | celui du data centre |
| VXLAN au-dessus d'un L3VPN | des paquets IP entre VTEP (UDP 4789), étiquetés dans le cœur | VXLAN puis MPLS |
| EVPN-MPLS (RFC 7432) | des trames étiquetées : un label par segment (EVI) au lieu d'un VNI | MPLS |
| VPLS, pseudowires (RFC 4761, 4762, 4448) | des trames étiquetées, émulation d'un commutateur ou d'un câble | MPLS |
| passerelle EVPN ↔ L3VPN | des paquets IP du client, dans le VPN | VXLAN dans le data centre, MPLS chez l'opérateur |

EVPN décrit les deux plans de données, VXLAN et MPLS, avec le même plan de contrôle BGP (les mêmes
types de route). Le noyau Linux sait commuter des labels pour IP (routes `encap mpls`, table des
labels), mais **pas pour des trames Ethernet** : ni EVPN-MPLS, ni VPLS, ni pseudowires. Ce TP réalise
donc les deux solutions qui reposent sur VXLAN : un VNI étendu au-dessus d'un L3VPN (section
@@ref:vxlan-over-l3vpn@@), et une passerelle EVPN ↔ L3VPN (section @@ref:gateway@@).
""")
            + info_subtitle(tr("Rappels : VXLAN, EVPN, L3VPN"), tag="reminders")
            + tr("""
- **VXLAN** (RFC 7348) transporte une trame Ethernet dans UDP (port 4789) entre deux **VTEP** ; le
  **VNI** (24 bits) désigne le segment. Linux : une interface `vxlan` (`id`, `local`, `dstport 4789`,
  `nolearning` avec EVPN) dans un pont avec les interfaces des hôtes.
- **EVPN** (RFC 7432, 8365) annonce par MP-BGP, famille **L2VPN EVPN**, les VNI de chaque VTEP (type 3 :
  la liste d'inondation), les adresses MAC et IP des hôtes (type 2) et des préfixes (type 5). Avec FRR :
  `advertise-all-vni` dans `address-family l2vpn evpn`. RT automatique d'un VNI : `AS:VNI`.
- **IRB symétrique** : les sous-réseaux d'un client forment une VRF ; entre VTEP, les paquets routés
  utilisent le **L3VNI** de la VRF (`vrf X` / ` vni N` dans FRR, une interface `vxlan` et un pont dans
  la VRF), avec la *router MAC* de chaque VTEP.
- **L3VPN BGP/MPLS** (RFC 4364) : chaque PE range les routes d'un client dans une VRF ; les PE les
  échangent en **VPNv4** (RD, RT, label VPN) ; un paquet traverse le cœur avec deux labels, le label
  de transport vers le PE de sortie (LDP) et le label VPN qui désigne la VRF. Le CE parle IP (ici eBGP)
  avec son PE.
""")
            + info_subtitle(tr("VXLAN au-dessus d'un L3VPN"), tag="vxlan-over-l3vpn")
            + tr("""
Les deux data centres sont deux **sites d'un même L3VPN** : chaque VTEP est un CE, qui annonce son
interface de bouclage à son PE par eBGP. Pour le VPN, les paquets VXLAN ne sont que des paquets IP
entre deux adresses de bouclage de clients. Sur le lien entre le PE d'entrée et le routeur P :

```
| Ethernet | label LDP | label VPN | IPv4 VTEP -> VTEP | UDP 4789 | VXLAN (VNI) | trame de l'hôte |
| 14       | 4         | 4         | 20                | 8        | 8           | 14 + IP         |
```

- Le cœur ne voit ni le VNI, ni les adresses MAC : il commute des labels vers le PE de sortie. Le
  PE ne voit qu'un paquet IP de client.
- Le plan de contrôle EVPN des VTEP passe lui aussi dans le VPN : une session BGP entre les deux
  interfaces de bouclage, que le VPN transporte comme le reste.
- L'opérateur ne sait rien d'EVPN : ajouter un VNI ne change rien chez lui.
""")
            + info_subtitle(tr("Une session EVPN entre deux AS"), tag="ebgp-evpn")
            + tr("""
Chaque data centre a son propre AS : la session EVPN entre les VTEP est une session **eBGP**, entre
deux adresses qui ne sont pas sur le même lien. Trois points à régler :

- **`ebgp-multihop`** : par défaut, FRR n'établit une session eBGP qu'avec un voisin directement
  connecté, et envoie ses paquets avec un TTL de 1 ; `neighbor X ebgp-multihop 5` lève les deux ;
- **`update-source lo`** : la session part de l'interface de bouclage, que l'autre VTEP connaît ;
- **une politique d'entrée et de sortie** : la RFC 8212 s'applique aussi à la famille L2VPN EVPN :
  sans route-map, FRR établit la session mais n'échange rien (`(Policy)` dans `show bgp l2vpn evpn
  summary`).

```
configure terminal
route-map ALL permit 10
exit
router bgp 65101
 neighbor 10.0.31.12 remote-as 65102
 neighbor 10.0.31.12 ebgp-multihop 5
 neighbor 10.0.31.12 update-source lo
 address-family l2vpn evpn
  neighbor 10.0.31.12 activate
  neighbor 10.0.31.12 route-map ALL in
  neighbor 10.0.31.12 route-map ALL out
  advertise-all-vni
 exit-address-family
exit
end
write
```

La RT automatique d'un VNI vaut `AS:VNI` : les deux VTEP exportent donc des RT différentes
(`65101:100` et `65102:100`). FRR importe tout de même les routes : pour une RT automatique, il ne
compare que la partie VNI. Avec des RT fixées à la main (bloc `vni N` / `route-target`), il faut
qu'elles correspondent.

Avec `no bgp default ipv4-unicast`, le voisin n'est actif que dans la famille EVPN : le VTEP n'échange
pas de routes IPv4 avec l'autre data centre par cette session (le VPN s'en charge).
""")
            + info_subtitle(tr("La MTU de bout en bout"), tag="mtu")
            + tr("""
Une trame dont le paquet IP fait 1500 octets donne un paquet VXLAN de **1550** octets, puis, dans le
cœur, **1558** octets avec ses deux labels. Ce qui arrive sur des liens à 1500 octets :

- le **VTEP** répond à l'hôte par un ICMP *fragmentation needed* (l'hôte garde une PMTU de 1450
  pendant une dizaine de minutes : pour l'oublier, `ip route flush cache` ou, si `/proc/sys` est en
  lecture seule, `ip link set eth0 down` puis `up`) ;
- le **PE** fragmente le paquet VXLAN (son bit DF n'est pas mis) **avant** de l'étiqueter ; les
  fragments sont réassemblés par le VTEP d'arrivée ;
- le **routeur P** ne fragmente pas un paquet étiqueté : il le **jette** si son lien de sortie est trop
  petit.

Pour transporter sans fragmentation les paquets de 1500 octets des hôtes : au moins 1550 sur les
liens VTEP – PE (dans les deux sens), au moins 1558 sur les liens du cœur. En pratique, l'opérateur
offre une MTU de 9000 (ou 1600) dans son cœur et sur les accès de ses clients data centre.

```
ip link set eth0 mtu 1600                  # sur les deux extrémités de chaque lien
ping -M do -s 1472 <dest>                  # depuis un hôte : 1500 octets avec DF
nstat -az IpFragCreates                    # les fragments créés par un PE
ip -s -s link show eth0                    # erreurs et paquets perdus d'une interface
```

OSPF compare la MTU des deux extrémités d'un lien : changer la MTU d'une interface relance ses
adjacences (plusieurs dizaines de secondes), et elles restent bloquées tant que les deux extrémités
diffèrent.
""")
            + info_subtitle(tr("La passerelle EVPN ↔ L3VPN"), tag="gateway")
            + tr("""
Le client a, dans le data centre, une VRF en IRB symétrique (L3VNI, routes de type 2 et 5) ; ailleurs,
il a des sites reliés par le L3VPN de l'opérateur. Un routeur de bordure, à la fois *border leaf* de
la fabrique et **PE** de l'opérateur, relie les deux mondes dans **la même VRF** :

- il importe les routes EVPN de la VRF (routes de type 5 des sous-réseaux, routes MAC/IP des hôtes)
  et les **exporte en VPNv4**, avec son RD, ses RT VPN et un label VPN ;
- il importe les routes VPNv4 de la VRF et les **ré-annonce en EVPN** comme routes de **type 5**, avec
  sa propre adresse de VTEP comme prochain saut et le L3VNI.

Ces routes sont **ré-originées** : la route qui sort a d'autres RD et RT que celle qui est entrée, un
autre prochain saut (la passerelle elle-même), une autre encapsulation (VNI ou label). Le plan de
données suit :

```
hôte DC -- leaf ==(VXLAN, L3VNI)==> passerelle ==(MPLS : LDP + label VPN)==> PE distant -- site
```

La passerelle termine les deux tunnels : elle décapsule le paquet VXLAN, cherche la destination dans
la VRF, et l'étiquette vers le PE distant ; dans l'autre sens, elle retire le label VPN, cherche dans
la VRF et encapsule en VXLAN vers le leaf.

Avec FRR, sur la passerelle, tout tient dans l'instance BGP de la VRF :

```
configure terminal
router bgp 65000 vrf TENANT
 bgp router-id 10.0.47.1
 address-family ipv4 unicast
  label vpn export auto
  rd vpn export 65000:1
  rt vpn both 65000:500
  export vpn
  import vpn
 exit-address-family
 address-family l2vpn evpn
  advertise ipv4 unicast
 exit-address-family
exit
end
write
```

plus, dans l'instance principale, la session VPNv4 avec les autres PE (voisin activé dans
`address-family ipv4 vpn`). FRR ré-exporte en VPNv4 une route importée d'EVPN, et en EVPN une route
importée de VPNv4 ; il ne ré-exporte jamais en VPNv4 une route importée de VPNv4.

| commande | ce qu'elle montre |
|----------|-------------------|
| `show bgp vrf TENANT ipv4 unicast` | la table BGP de la VRF : routes d'EVPN et routes du VPN |
| `show bgp ipv4 vpn` | ce qui part et arrive en VPNv4 |
| `show bgp l2vpn evpn route type prefix` | les routes de type 5, dont celles que la passerelle ré-origine |
| `ip route show vrf TENANT` | sur la passerelle : `encap mpls X/Y` vers le site distant, `dev brL3 onlink` vers le data centre |
""")
            + info_subtitle(tr("Ce qui fuit vers le VPN"), tag="leak")
            + tr("""
Une VRF en IRB symétrique contient, en plus des sous-réseaux (type 5), **une route /32 par hôte**
connu (les routes MAC/IP de type 2). La passerelle les exporte toutes en VPNv4 : les PE de l'opérateur
reçoivent une route par machine du data centre, et une mise à jour à chaque fois qu'un hôte apparaît
ou que son entrée ARP vieillit chez son leaf.

On ne garde vers le VPN que les préfixes utiles avec une **route-map d'export** :

```
configure terminal
ip prefix-list NO-HOST seq 5 deny 0.0.0.0/0 ge 32
ip prefix-list NO-HOST seq 10 permit 0.0.0.0/0 le 32
route-map VPN-OUT permit 10
 match ip address prefix-list NO-HOST
exit
router bgp 65000 vrf TENANT
 address-family ipv4 unicast
  route-map vpn export VPN-OUT
 exit-address-family
exit
end
write
```

`aggregate-address … summary-only` ne suffit pas ici : il cache les routes plus spécifiques aux
voisins BGP de la VRF, mais pas à l'export VPN.
""")
            + info_subtitle(tr("Dépannage"), tag="debug")
            + tr("""
Pour un VNI étendu au-dessus d'un L3VPN, de bas en haut :

1. chaque VTEP annonce-t-il son interface de bouclage à son PE, et le PE l'exporte-t-il dans le VPN
   (`show bgp vrf DCI ipv4 unicast`, `show bgp ipv4 vpn`) ?
2. les deux interfaces de bouclage se joignent-elles (`ping -I lo`, `traceroute`) ? Sinon, le VPN :
   labels des routes de la VRF (`ip route show vrf DCI`), LDP, entrée MPLS des interfaces du cœur
   (`sysctl net.mpls.conf.ethX.input`, compteurs `ip -s link`, `ip stats show group afstats subgroup
   mpls`) ;
3. la session EVPN est-elle établie (`ebgp-multihop`, `update-source`), et échange-t-elle des routes
   (politique d'entrée et de sortie) ?
4. les routes de type 3 et 2 arrivent-elles, et sont-elles installées dans le noyau (`bridge fdb show
   dev vxlanN`) ?
5. les petits paquets passent mais pas les gros : la MTU d'un lien.

| symptôme | cause probable |
|----------|----------------|
| session EVPN `Active` alors que les interfaces de bouclage se joignent | pas d'`ebgp-multihop` |
| session établie, `(Policy)` | pas de route-map d'entrée ou de sortie |
| un VTEP n'a pas de route vers l'autre | interface de bouclage non annoncée au PE, ou route non exportée par le PE |
| les routes sont là, les paquets se perdent dans le cœur | entrée MPLS désactivée, LSP absent |

Après une correction, une session BGP qui attendait peut rester bloquée plusieurs minutes :
`clear bgp *` sur les **deux** voisins la relance (sur un seul, cela ne suffit pas toujours).
""")
        )

    # -- FRR configuration ---------------------------------------------------------

    def _ospf_lines(self, router: str) -> List[str]:
        lines = ["router ospf", f" ospf router-id {self.lo(router)}", "exit", "!"]
        for i, net in enumerate(ROUTER_IFACES[router]):
            if net in CORE_LINKS or net in DC_LINKS:
                lines += [f"interface eth{i}", " ip ospf area 0", " ip ospf network point-to-point", "exit", "!"]
        return lines + ["interface lo", " ip ospf area 0", "exit", "!"]

    def _ldp_lines(self, router: str) -> List[str]:
        lo = self.lo(router)
        lines = ["mpls ldp", f" router-id {lo}", " !", " address-family ipv4", f"  discovery transport-address {lo}"]
        lines += [f"  interface {name}" for name in core_ifaces(router)]
        return lines + [" exit-address-family", " !", "exit", "!"]

    def vpnv4_lines(self, pe: str, peer: str, activate: bool = True, header: bool = True) -> List[str]:
        """The iBGP VPNv4 session of a PE with *peer*, between loopbacks."""
        lines = [f"router bgp {PROVIDER_AS}"]
        if header:
            lines += [f" bgp router-id {self.lo(pe)}", " no bgp default ipv4-unicast"]
        lines += [f" neighbor {self.lo(peer)} remote-as {PROVIDER_AS}", f" neighbor {self.lo(peer)} update-source lo",
                  " !", " address-family ipv4 vpn"]
        if activate:
            lines.append(f"  neighbor {self.lo(peer)} activate")
        return lines + [" exit-address-family", "exit", "!"]

    def dci_vrf_lines(self, pe: str, export_label: bool = True) -> List[str]:
        """The VRF DCI of a PE of a stretch site: eBGP with the VTEP of its data centre."""
        site = site_of(pe)
        dc = f"{site}_dc1" if pe.endswith('pe1') else f"{site}_dc2"
        link = f"{site}_c1" if pe.endswith('pe1') else f"{site}_c2"
        ce = self.addr(dc, link)
        rt = self.rt(self.data.rt_dci)
        lines = [f"router bgp {PROVIDER_AS} vrf {VRF_DCI}", f" bgp router-id {self.lo(pe)}",
                 f" neighbor {ce} remote-as {DC_AS[role_of(dc)]}", " !", " address-family ipv4 unicast",
                 f"  neighbor {ce} route-map ALL in", f"  neighbor {ce} route-map ALL out"]
        if export_label:
            lines.append("  label vpn export auto")
        lines += [f"  rd vpn export {rt}", f"  rt vpn both {rt}", "  export vpn", "  import vpn",
                  " exit-address-family", "exit", "!"]
        return lines

    def dc_lines(self, dc: str, announce_lo: bool = True) -> List[str]:
        """A VTEP of a stretch site: eBGP with its PE, its loopback announced."""
        site = site_of(dc)
        pe, link = (f"{site}_pe1", f"{site}_c1") if dc.endswith('dc1') else (f"{site}_pe2", f"{site}_c2")
        pe_addr = self.addr(pe, link)
        lines = [f"router bgp {DC_AS[role_of(dc)]}", f" bgp router-id {self.lo(dc)}", " no bgp default ipv4-unicast",
                 f" neighbor {pe_addr} remote-as {PROVIDER_AS}", " !", " address-family ipv4 unicast"]
        if announce_lo:
            lines.append(f"  network {self.lo(dc)}/32")
        lines += [f"  neighbor {pe_addr} activate", f"  neighbor {pe_addr} route-map ALL in",
                  f"  neighbor {pe_addr} route-map ALL out", " exit-address-family", "exit", "!"]
        return lines

    def evpn_dc_lines(self, dc: str, multihop: bool = True, policy_out: bool = True) -> List[str]:
        """The multihop eBGP EVPN session of a VTEP with the other VTEP of its site."""
        site = site_of(dc)
        other = f"{site}_dc2" if dc.endswith('dc1') else f"{site}_dc1"
        peer = self.lo(other)
        lines = [f"router bgp {DC_AS[role_of(dc)]}", f" neighbor {peer} remote-as {DC_AS[role_of(other)]}"]
        if multihop:
            lines.append(f" neighbor {peer} ebgp-multihop {EBGP_MULTIHOP}")
        lines += [f" neighbor {peer} update-source lo", " !", " address-family l2vpn evpn",
                  f"  neighbor {peer} activate", f"  neighbor {peer} route-map ALL in"]
        if policy_out:
            lines.append(f"  neighbor {peer} route-map ALL out")
        return lines + ["  advertise-all-vni", " exit-address-family", "exit", "!"]

    def evpn_ibgp_lines(self, router: str, peer: str, header: bool = True) -> List[str]:
        """The iBGP EVPN session between the leaf and the border of a gateway site."""
        lines = [f"router bgp {PROVIDER_AS}"]
        if header:
            lines += [f" bgp router-id {self.lo(router)}", " no bgp default ipv4-unicast"]
        lines += [f" neighbor {self.lo(peer)} remote-as {PROVIDER_AS}", f" neighbor {self.lo(peer)} update-source lo",
                  " !", " address-family l2vpn evpn", f"  neighbor {self.lo(peer)} activate", "  advertise-all-vni",
                  " exit-address-family", "exit", "!"]
        return lines

    def vrf_vni_lines(self, site: str) -> List[str]:
        return [f"vrf {VRF}", f" vni {self.data.l3vni(site)}", "exit-vrf", "!"]

    def leaf_vrf_lines(self, leaf: str) -> List[str]:
        """The leaf of a gateway site: its subnet as a type-5 route."""
        return [f"router bgp {PROVIDER_AS} vrf {VRF}", f" bgp router-id {self.lo(leaf)}", " !",
                " address-family ipv4 unicast", "  redistribute connected", " exit-address-family", " !",
                " address-family l2vpn evpn", "  advertise ipv4 unicast", " exit-address-family", "exit", "!"]

    def pe_vrf_lines(self, pe: str) -> List[str]:
        """The VRF TENANT of the PE of a gateway site (the remote site of the customer)."""
        d = self.data
        return [f"router bgp {PROVIDER_AS} vrf {VRF}", f" bgp router-id {self.lo(pe)}", " !",
                " address-family ipv4 unicast", "  redistribute connected", "  label vpn export auto",
                f"  rd vpn export {self.rt(d.rd_pe)}", f"  rt vpn both {self.rt(d.rt_tenant)}", "  export vpn",
                "  import vpn", " exit-address-family", "exit", "!"]

    def border_vrf_lines(self, border: str) -> List[str]:
        """The gateway: VPN export / import of the VRF and type-5 routes of what it imports."""
        d = self.data
        return [f"router bgp {PROVIDER_AS} vrf {VRF}", f" bgp router-id {self.lo(border)}", " !",
                " address-family ipv4 unicast", "  label vpn export auto", f"  rd vpn export {self.rt(d.rd_border)}",
                f"  rt vpn both {self.rt(d.rt_tenant)}", "  export vpn", "  import vpn", " exit-address-family", " !",
                " address-family l2vpn evpn", "  advertise ipv4 unicast", " exit-address-family", "exit", "!"]

    @staticmethod
    def route_map_all() -> List[str]:
        return ["route-map ALL permit 10", "exit", "!"]

    def _frr_conf(self, router: str) -> str:
        lines = ["!", "! FRRouting configuration file (initial state generated by the lab)", "!",
                 "frr defaults traditional", "log file /var/log/frr/frr.log", "!"]
        site, role = site_of(router), role_of(router)
        if site in GATEWAY_SITES and role in ('leaf', 'border'):
            lines += self.vrf_vni_lines(site)
        if router in OSPF_ROUTERS:
            lines += self._ospf_lines(router)
        if router in MPLS_ROUTERS:
            lines += self._ldp_lines(router)
        if site in STRETCH_SITES:
            if role in ('pe1', 'pe2'):
                other = f"{site}_pe2" if role == 'pe1' else f"{site}_pe1"
                lines += self.route_map_all() + self.vpnv4_lines(router, other)
                lines += self.dci_vrf_lines(router)
            elif role in ('dc1', 'dc2'):
                lines += self.route_map_all()
                # fault 3 (fix site): fix_dc2 does not announce its loopback
                lines += self.dc_lines(router, announce_lo=(router != 'fix_dc2'))
                if site == 'fix':
                    # fault 1: no ebgp-multihop on fix_dc1; fault 2: no outbound route-map on fix_dc2
                    lines += self.evpn_dc_lines(router, multihop=(router != 'fix_dc1'), policy_out=(router != 'fix_dc2'))
        else:
            if role == 'leaf':
                lines += self.evpn_ibgp_lines(router, f"{site}_border") + self.leaf_vrf_lines(router)
            elif role == 'border':
                lines += self.evpn_ibgp_lines(router, f"{site}_leaf")
                if site == 'ag':
                    lines += self.vpnv4_lines(router, f"{site}_pe", header=False) + self.border_vrf_lines(router)
            elif role == 'pe':
                lines += self.vpnv4_lines(router, f"{site}_border") + self.pe_vrf_lines(router)
        return "\n".join(lines) + "\n"

    def _vtysh(self, machine: str, *cmds: str, step: int = 1, allow_error: bool = False):
        args = " ".join(f'-c "{c}"' for c in ("configure terminal", *cmds, "end", "write"))
        self.cmd(machine, f"vtysh {args}", step=step, allow_error=allow_error)

    @staticmethod
    def _flat(lines: List[str]) -> List[str]:
        return [x.strip() for x in lines if x.strip() and x.strip() != '!']

    @staticmethod
    def wait_route_cmd(dest, vrf: str = None, seconds: int = 90) -> str:
        """Wait until the kernel has a route to *dest* (in *vrf*): the IGP, LDP and the VPN have
        converged (a BGP session configured before retries only after its connect timer)."""
        where = f" vrf {vrf}" if vrf else ""
        return (f"i=0; while ! ip route get {dest}{where} 2>/dev/null | grep -q ' via ' && [ $i -lt {seconds} ]; "
                f"do sleep 1; i=$((i+1)); done")

    # -- reference solutions -------------------------------------------------------

    def solution_stretch(self) -> Dict[str, Dict[str, List[str]]]:
        result = {}
        for dc in ('st_dc1', 'st_dc2'):
            result[dc] = {'sh': [f"ip link set eth0 mtu {MTU_SOLUTION}"], 'vtysh': self._flat(self.evpn_dc_lines(dc))}
        for r in ('st_pe1', 'st_p', 'st_pe2'):
            result[r] = {'sh': [f"ip link set eth{i} mtu {MTU_SOLUTION}" for i in range(2)], 'vtysh': []}
        return result

    def solution_gateway(self) -> Dict[str, Dict[str, List[str]]]:
        vtysh = self._flat(self.vpnv4_lines('gw_border', 'gw_pe', header=False)) + self._flat(self.border_vrf_lines('gw_border'))
        return {'gw_border': {'sh': [], 'vtysh': vtysh}}

    def solution_fix(self) -> Dict[str, Dict[str, List[str]]]:
        dc1, dc2 = self.lo('fix_dc1'), self.lo('fix_dc2')
        return {
            'fix_dc1': {'sh': [], 'vtysh': [f"router bgp {DC_AS['dc1']}", f"neighbor {dc2} ebgp-multihop {EBGP_MULTIHOP}",
                                            "exit"]},
            'fix_dc2': {'sh': [], 'vtysh': [f"router bgp {DC_AS['dc2']}", "address-family ipv4 unicast",
                                            f"network {dc2}/32", "exit-address-family", "address-family l2vpn evpn",
                                            f"neighbor {dc1} route-map ALL out", "exit-address-family", "exit"]},
            'fix_p': {'sh': [f"sysctl -w net.mpls.conf.{iface('fix_p', 'fix_l2')}.input=1"], 'vtysh': []},
        }

    def solution_aggregate(self) -> Dict[str, List[str]]:
        return {'ag_border': ["ip prefix-list NO-HOST seq 5 deny 0.0.0.0/0 ge 32",
                              "ip prefix-list NO-HOST seq 10 permit 0.0.0.0/0 le 32",
                              "route-map VPN-OUT permit 10", "match ip address prefix-list NO-HOST", "exit",
                              f"router bgp {PROVIDER_AS} vrf {VRF}", "address-family ipv4 unicast",
                              "route-map vpn export VPN-OUT", "exit-address-family", "exit"]}

    # -- applying the solutions ----------------------------------------------------

    def _apply_mixed(self, solution: Dict[str, Dict[str, List[str]]], step: int = 1):
        for r, parts in solution.items():
            for c in parts['sh']:
                self.cmd(r, c, step=step)
            if parts['vtysh']:
                self._vtysh(r, *parts['vtysh'], step=step)

    def _apply_stretch(self, step: int = 1):
        # the EVPN session first (the VTEPs reach each other through the VPN), then the MTU
        for dc in ('st_dc1', 'st_dc2'):
            other = 'st_dc2' if dc == 'st_dc1' else 'st_dc1'
            self.cmd(dc, self.wait_route_cmd(self.lo(other)), step=step, timeout=120)
            self._vtysh(dc, *self._flat(self.evpn_dc_lines(dc)), step=step)
        for r, parts in self.solution_stretch().items():
            for c in parts['sh']:
                self.cmd(r, c, step=step + 1)

    def _apply_gateway(self, step: int = 1):
        self.cmd('gw_border', self.wait_route_cmd(self.lo('gw_pe')), step=step, timeout=120)
        self._apply_mixed(self.solution_gateway(), step=step)

    def _apply_fix(self, step: int = 1):
        self._apply_mixed(self.solution_fix(), step=step)
        for dc, other in (('fix_dc1', 'fix_dc2'), ('fix_dc2', 'fix_dc1')):
            self.cmd(dc, self.wait_route_cmd(self.lo(other)), step=step + 1, timeout=120)
            self.cmd(dc, 'vtysh -c "clear bgp *"', step=step + 1, allow_error=True)

    def _apply_aggregate(self, step: int = 1):
        for r, cmds in self.solution_aggregate().items():
            self._vtysh(r, *cmds, step=step)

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
        for r in MPLS_ROUTERS:
            remount_proc_sys(self, r)
            self.cmd(r, trigger_mpls_modules_cmd())
        # the VRFs of the PEs
        for site in STRETCH_SITES:
            for pe in (f"{site}_pe1", f"{site}_pe2"):
                for c in (f"ip link add {VRF_DCI} type vrf table {VRF_DCI_TABLE}", f"ip link set {VRF_DCI} up",
                          f"ip link set eth0 master {VRF_DCI}"):
                    self.cmd(pe, c)
        for site in GATEWAY_SITES:
            pe = f"{site}_pe"
            for c in (f"ip link add {VRF} type vrf table {VRF_TABLE}", f"ip link set {VRF} up", f"ip link set eth0 master {VRF}"):
                self.cmd(pe, c)
        # the VTEPs of the stretch sites: the VXLAN device of the stretched VNI and its bridge
        for site in STRETCH_SITES:
            vni = d.vni(site)
            for dc in (f"{site}_dc1", f"{site}_dc2"):
                for c in vxlan_cmds(vx(vni), vni, local=self.lo(dc), learning=False) + bridge_cmds(br(vni), ['eth1', vx(vni)]):
                    self.cmd(dc, c)
        # the gateway sites: symmetric IRB on the leaf (L2VNI with its gateway, L3VNI), the L3VNI
        # of the border
        for site in GATEWAY_SITES:
            vni, l3 = d.vni(site), d.l3vni(site)
            leaf, border = f"{site}_leaf", f"{site}_border"
            cmds = (l3vni_cmds(VRF, VRF_TABLE, l3, self.lo(leaf), vxlan=vx(l3), bridge=br(l3))
                    + vxlan_cmds(vx(vni), vni, local=self.lo(leaf), learning=False)
                    + bridge_cmds(br(vni), ['eth1', vx(vni)], address=getattr(d.ips, f"{site}_leaf_gw"), vrf=VRF))
            for c in cmds:
                self.cmd(leaf, c)
            for c in l3vni_cmds(VRF, VRF_TABLE, l3, self.lo(border), vxlan=vx(l3), bridge=br(l3)):
                self.cmd(border, c)
        for r in MPLS_ROUTERS:
            self.cmd(r, f"sysctl -w net.mpls.platform_labels={PLATFORM_LABELS}", step=2)
            for name in core_ifaces(r):
                # fault 4 (fix site): MPLS input off on the interface of fix_p towards fix_pe2
                value = 0 if (r == 'fix_p' and name == iface('fix_p', 'fix_l2')) else 1
                self.cmd(r, f"sysctl -w net.mpls.conf.{name}.input={value}", step=2)
        for r in ROUTER_IFACES:
            self.file(r, "/etc/frr/daemons", frr_daemons(r), permissions=0o640, owner="frr:frr")
            self.file(r, "/etc/frr/vtysh.conf", FRR_VTYSH_CONF, permissions=0o640, owner="frr:frrvty")
            self.file(r, "/etc/frr/frr.conf", self._frr_conf(r), permissions=0o640, owner="frr:frr")
            self.cmd(r, "systemctl start frr", step=3)

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (VNI étendu au-dessus du L3VPN)",
                                                  en="Part 1: solution (VNI stretched over the L3VPN)"))
    def solve_stretch(self):
        self._apply_stretch()
        self.cmd('st_p', f"sleep {OSPF_WAIT}", step=3)

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (passerelle EVPN - L3VPN)",
                                                  en="Part 2: solution (EVPN - L3VPN gateway)"))
    def solve_gateway(self):
        self._apply_gateway()
        self.cmd('gw_border', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 3 : solution (dépannage)",
                                                  en="Part 3: solution (troubleshooting)"))
    def solve_fix(self):
        self._apply_fix()
        self.cmd('fix_dc1', f"sleep {CONVERGE_WAIT}", step=3)

    @sre_state(user_allowed=False, description=tr("Partie 4 : solution (routes exportées vers le VPN, bonus)",
                                                  en="Part 4: solution (routes exported to the VPN, bonus)"))
    def solve_aggregate(self):
        self._apply_aggregate()
        self.cmd('ag_border', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False)
    def final(self):
        self._apply_stretch()
        self._apply_gateway()
        self._apply_fix()
        self._apply_aggregate()
        self.cmd('st_p', f"sleep {OSPF_WAIT}", step=3)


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


# the colon after the name of a router in the solutions: French typography puts a space before it
_COLONS = (('fr', " :"), ('en', ":"))


def _vtysh_text(solution: Dict[str, List[str]]) -> Dict[str, str]:
    """The reference configuration of a part, as vtysh sessions (one block per router), one text per
    language for _by_language()."""
    blocks = []
    for router, cmds in solution.items():
        body = "\n".join(["configure terminal"] + [f" {c}" for c in cmds] + ["end", "write"])
        blocks.append((router, f"\n\n```\n{body}\n```"))
    return {lang: "\n\n".join(f"`{router}`{colon}{text}" for router, text in blocks) for lang, colon in _COLONS}


def _mixed_text(solution: Dict[str, Dict[str, List[str]]]) -> Dict[str, str]:
    """The reference solution of a part, shell commands then a vtysh session per router, one text per
    language for _by_language()."""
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
    """*text* (a tr() text) formatted with *values*; a dict value gives one value per language (the
    tables of the sites and of the addressing plan, with their texts in French or in English; the
    solutions of _mixed_text and _vtysh_text, French typography)."""
    return TranslatedText({lang: version.format(**{k: v[lang] if isinstance(v, dict) else v
                                                  for k, v in values.items()})
                           for lang, version in text.items()})


def _vpn_paths(vpn: Dict[str, Dict[str, list]], prefix, nexthop=None) -> List[dict]:
    """The VPNv4 paths of *prefix* under any RD (with *nexthop* when given)."""
    paths = []
    for routes in (vpn or {}).values():
        for p in routes.get(str(prefix), []):
            if nexthop is None or p.get('nexthop') == str(nexthop):
                paths.append(p)
    return paths


def _host_routes(vpn: Dict[str, Dict[str, list]], network: IPv4Network, nexthop) -> List[str]:
    """The /32 VPNv4 prefixes inside *network* announced by *nexthop*."""
    found = []
    for routes in (vpn or {}).values():
        for prefix, paths in routes.items():
            try:
                net = IPv4Network(prefix)
            except ValueError:
                continue
            if net.prefixlen == 32 and net.subnet_of(network) and any(p.get('nexthop') == str(nexthop) for p in paths):
                found.append(prefix)
    return found


def _route_via(routes: Dict[str, dict], prefix, gateway) -> bool:
    entry = routes.get(str(prefix)) or {}
    return any(str(gw) == str(gateway) for gw, _dev in entry.get('nexthops', []))


def _stack_of(routes: Dict[str, dict], prefix) -> List[int]:
    stacks = kernel_route_labels(routes, prefix)
    return stacks[0] if stacks else []


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _ping(self, src: str, dest, count: int = 3, step: int = 1) -> bool:
        _out, code = self.test(src, f"ping -c {count} -i 0.2 -w 4 {dest}", step=step, allow_error=True)
        return code == 0

    def _burst(self, src: str, dest) -> bool:
        _out, code = self.test(src, f"ping -c 5 -i 0.2 -w 4 {dest}", step=2, allow_error=True)
        return code == 0

    def _counters_delta(self, router: str, ifname: str) -> int:
        return mpls_counter_delta(get_mpls_counters(self, router, step=1), get_mpls_counters(self, router, step=3),
                                  ifname)

    def _mac(self, host: str) -> str:
        out, code = self.test(host, "cat /sys/class/net/eth0/address", allow_error=True)
        return out.strip().lower() if code == 0 else ''

    @staticmethod
    def _established(summary: Dict, peer) -> bool:
        p = (summary.get('peers') or {}).get(str(peer)) or {}
        return bool(p.get('established')) and not p.get('policy_blocked')

    def grade(self):
        super().grade()
        d = self.get_data()
        ns = self.net_scheme
        lo, addr, net, rt = ns.lo, ns.addr, ns.net, ns.rt
        ip = ns.host_ip

        # ---------------- diagnostics kept in the archive -------------------------
        for r in ROUTER_IFACES:
            self.test(r, 'vtysh -c "show running-config"', allow_error=True)

        # ---------------- part 1 --------------------------------------------------
        st_sum = get_bgp_evpn_summary(self, 'st_dc1')
        # read after the ping of step 2: the type-2 routes of the hosts exist once they have sent a frame
        st_routes = {dc: get_bgp_evpn_routes(self, dc, step=3) for dc in ('st_dc1', 'st_dc2')}
        st_mac = {h: self._mac(h) for h in ('st_h1', 'st_h2')}
        st_frag0 = {pe: get_frag_creates(self, pe, step=1) for pe in ('st_pe1', 'st_pe2')}
        st_ping = self._burst('st_h1', ip('st_h2'))
        st_delta = self._counters_delta('st_p', 'eth0')
        st_df = self.test('st_h1', df_ping_cmd(ip('st_h2')), step=2, allow_error=True)[1] == 0
        st_frag1 = {pe: get_frag_creates(self, pe, step=3) for pe in ('st_pe1', 'st_pe2')}

        # ---------------- part 2 --------------------------------------------------
        gw_sum = get_bgp_vpn_summary(self, 'gw_border')
        gw_vpn = get_bgp_vpn_routes(self, 'gw_pe')
        gw_k_pe = get_kernel_routes(self, 'gw_pe', allow_error=True, vrf=VRF)
        gw_routes = get_bgp_evpn_routes(self, 'gw_leaf')
        gw_k_leaf = get_kernel_routes(self, 'gw_leaf', allow_error=True, vrf=VRF)
        gw_k_border = get_kernel_routes(self, 'gw_border', allow_error=True, vrf=VRF)
        gw_ping = self._burst('gw_h1', ip('gw_h2'))
        gw_delta = self._counters_delta('gw_p', 'eth0')

        # ---------------- part 3 --------------------------------------------------
        fix_cfg = {dc: get_frr_running_config(self, dc, allow_error=True) for dc in ('fix_dc1', 'fix_dc2')}
        fix_k = get_kernel_routes(self, 'fix_dc1', allow_error=True)
        fix_sysctl = get_mpls_sysctls(self, 'fix_p')
        fix_sum = get_bgp_evpn_summary(self, 'fix_dc1')
        fix_ping = self._ping('fix_h1', ip('fix_h2'))

        # ---------------- part 4 --------------------------------------------------
        # the host refreshes the ARP entry of its leaf (its MAC+IP route lives while the entry is fresh)
        self.test('ag_h1', f"ping -c 2 -i 0.2 -w 2 {d.ips.ag_leaf_gw.ip}", allow_error=True)
        self.test('ag_pe', "sleep 4", step=2)
        ag_vpn = get_bgp_vpn_routes(self, 'ag_pe', step=2)
        ag_ping = self._ping('ag_h1', ip('ag_h2'), step=2)

        # ---------------- texts shared by the questions ---------------------------
        sites = [('st', tr("1 — VNI étendu au-dessus d'un L3VPN"),
                  tr("les VTEP `st_dc1` (AS 65101), `st_dc2` (AS 65102), l'opérateur `st_pe1`, `st_p`, `st_pe2`, "
                     "les hôtes `st_h1`, `st_h2`")),
                 ('gw', tr("2 — passerelle EVPN ↔ L3VPN"),
                  tr("le leaf `gw_leaf`, la passerelle `gw_border`, `gw_p`, `gw_pe`, les hôtes `gw_h1` (data "
                     "centre), `gw_h2` (site distant)")),
                 ('fix', tr("3 — dépannage"), tr("`fix_dc1`, `fix_dc2`, `fix_pe1`, `fix_p`, `fix_pe2`, les hôtes "
                                                 "`fix_h1`, `fix_h2`")),
                 ('ag', tr("4 — ce qui part vers le VPN (bonus)"), tr("`ag_leaf`, `ag_border`, `ag_p`, `ag_pe`, les "
                                                                      "hôtes `ag_h1`, `ag_h2`"))]
        # one table per language (its cells are tr() texts)
        languages = ('fr', 'en')
        site_rows = {lang: "\n".join(f"| {part.resolve(lang)} | `{site}_*` | {machines.resolve(lang)} |"
                                     for site, part, machines in sites)
                     for lang in languages}
        members: Dict[str, List[str]] = {n: [] for n in LINKS}
        for r, nets in ROUTER_IFACES.items():
            for i, n in enumerate(nets):
                if n in LINKS:
                    members[n].append(f"`{r}` eth{i} (`{addr(r, n)}`)")
        rows = [f"| `{n}` | `{net(n)}` | {', '.join(members[n])} |" for n in LINKS]
        rows += [f"| `{site}_lo` | `{net(site + '_lo')}` | "
                 + ", ".join(f"`{r}` `{lo(r)}/32`" for r in LOOPBACKS if site_of(r) == site) + " |"
                 for site in SITE_NUMBER]
        labels = {'st_net': tr("site 1, VNI étendu"), 'gw_net': tr("site 2, data centre"),
                  'gw_remote_net': tr("site 2, site distant"), 'fix_net': tr("site 3, VNI étendu"),
                  'ag_net': tr("site 4, data centre"), 'ag_remote_net': tr("site 4, site distant")}
        gateway = tr("passerelle")
        gws = {'gw_net': ('gw_leaf', 'gw_leaf_gw'), 'gw_remote_net': ('gw_pe', 'gw_pe_gw'),
               'ag_net': ('ag_leaf', 'ag_leaf_gw'), 'ag_remote_net': ('ag_pe', 'ag_pe_gw')}
        addressing = {}
        for lang in languages:
            subnet_rows = []
            for subnet, label in labels.items():
                hosts = ", ".join(f"`{h}` (`{ip(h)}`)" for h, (_n, s, _g) in HOSTS.items() if s == subnet)
                if subnet in gws:
                    router, key = gws[subnet]
                    hosts += f", `{router}` (`{getattr(d.ips, key).ip}`, {gateway.resolve(lang)})"
                subnet_rows.append(f"| {label.resolve(lang)} | `{net(subnet)}` | {hosts} |")
            addressing[lang] = "\n".join(rows + subnet_rows)

        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="a6c8fad83747c685",
            description=_by_language(tr("""
Lisez l'onglet **Informations** : il présente l'interconnexion de data centres au-dessus d'un réseau
MPLS, avec Linux et FRR. Le TP suppose connus VXLAN et EVPN (TP « VXLAN et EVPN dans un data
centre ») et les VPN BGP/MPLS (TP « VPN MPLS/BGP »).

**Le réseau.** Il est fait de **quatre sites indépendants**, un par partie ; chaque site a sa couleur
sur le schéma. L'opérateur est l'AS **{pas}** :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs font tourner **FRRouting** (FRR) : configurez-les avec `vtysh`. Dans le cœur de
  l'opérateur, **OSPF et LDP fonctionnent** ; MPLS est activé dans les noyaux (table des labels,
  entrée MPLS des interfaces du cœur).
- Sites 1 et 3 : le L3VPN `{dci}` relie les deux data centres ; chaque VTEP annonce son interface de
  bouclage à son PE par eBGP ; l'interface `vxlan` du VNI étendu et son pont existent sur les VTEP.
- Sites 2 et 4 : le leaf est en IRB symétrique (VRF `{vrf}`, L3VNI, passerelle des hôtes, ses
  sous-réseaux annoncés en type 5) ; sa session EVPN avec la passerelle fonctionne ; le PE a la VRF
  `{vrf}` du site distant et sa session VPNv4 avec la passerelle. Tout est dans l'AS {pas}.
- Les fichiers `/etc/hosts` contiennent les noms : `st_p-eth1` désigne l'adresse de l'interface
  `eth1` de `st_p`, `st_dc2-lo` l'adresse de bouclage de `st_dc2`.

**Plan d'adressage.**

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Valeurs propres à votre instance.**

- Partie 1 : VNI **{st_vni}** ; VRF `{dci}` des PE : RD et RT {rt_dci}.
- Partie 2 : VNI du data centre **{gw_vni}**, L3VNI **{gw_l3}** ; VRF `{vrf}` : RT VPN **{rt_t}**, RD du
  PE {rd_pe}, RD à utiliser sur la passerelle **{rd_b}**.
- Partie 3 : VNI **{fix_vni}** ; VRF `{dci}` : RD et RT {rt_dci}.
- Partie 4 : VNI du data centre {ag_vni}, L3VNI {ag_l3} ; RT VPN {rt_t}.

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`). Les commandes `ip` et `sysctl` ne sont
  pas enregistrées : ne redémarrez pas les machines.
- Après un changement de MTU, OSPF met plusieurs dizaines de secondes à rétablir ses adjacences ;
  une session BGP qui attendait peut rester bloquée plusieurs minutes (`clear bgp *` sur les deux
  voisins).

**Évaluation.** Chaque évaluation lit vos réponses, l'état de BGP (EVPN, VPNv4), les tables du noyau,
les compteurs MPLS et de fragmentation, puis envoie des `ping`. Elle dure une vingtaine de secondes.
"""), site_rows=site_rows, addressing=addressing, pas=PROVIDER_AS, dci=VRF_DCI, vrf=VRF, st_vni=d.st_vni,
            rt_dci=rt(d.rt_dci), gw_vni=d.gw_vni, gw_l3=d.gw_l3vni, rt_t=rt(d.rt_tenant), rd_pe=rt(d.rd_pe),
            rd_b=rt(d.rd_border), fix_vni=d.fix_vni, ag_vni=d.ag_vni, ag_l3=d.ag_l3vni)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_stretch`, `solve_gateway`, `solve_fix` et `solve_aggregate` (onglet
*Appliquer une configuration*) appliquent la solution d'une seule partie et remplissent ses
formulaires. L'état `final` les applique toutes, attend {wait} s (les adjacences OSPF relancées par
le changement de MTU) puis remplit tous les formulaires : une évaluation lancée dès son retour donne
tous les points, bonus compris.

Les pannes du site `fix` : pas d'`ebgp-multihop` sur `fix_dc1`, pas de route-map de sortie EVPN sur
`fix_dc2`, `fix_dc2` n'annonce pas son interface de bouclage à `fix_pe2`, entrée MPLS désactivée sur
l'interface `{fix_if}` de `fix_p` (vers `fix_pe2`).
""").format(wait=OSPF_WAIT, fix_if=iface('fix_p', 'fix_l2'))),
        )

        # =====================================================================
        # Part 1 — a VNI stretched over an L3VPN (st)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("stretch"), tr("Partie 1 — un VNI étendu au-dessus d'un L3VPN (site st)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Étendre un VNI entre deux data centres"),
            hash="1c4fa00d2d245aee",
            description=tr("""
Les VTEP `st_dc1` (AS 65101) et `st_dc2` (AS 65102) sont deux sites du L3VPN `{dci}` de l'opérateur :
`st_pe1`, `st_p`, `st_pe2`. Chacun annonce son interface de bouclage à son PE, et ces adresses se
joignent déjà à travers le VPN. Chaque VTEP a l'interface `vxlan` du VNI **{vni}** (sans
apprentissage) dans un pont avec `eth1`, vers son hôte (`st_h1`, `st_h2`, sous-réseau `{subnet}`)
(sections @@ref:vxlan-over-l3vpn@@ à @@ref:mtu@@).

1. Établissez une session EVPN entre `st_dc1` et `st_dc2`, entre leurs interfaces de bouclage, avec
   une politique d'entrée et de sortie qui laisse tout passer (une route-map `ALL` existe déjà).
   Vérifiez que `st_h1` joint `st_h2` ; regardez les RT des routes reçues.
2. Regardez les paquets sur le lien `st_l1` (`tcpdump -nei eth0 mpls` sur `st_p`) : combien de labels,
   quels en-têtes ?
3. Faites passer les paquets de 1500 octets des hôtes (`ping -M do -s 1472`) **sans fragmentation**,
   sans changer la MTU des hôtes.
""").format(dci=VRF_DCI, vni=d.st_vni, subnet=net('st_net'))
            + hint(tr("""
**Indice 1.** Le modèle complet de la session est dans la section @@ref:ebgp-evpn@@, avec les trois points à régler. Les
tailles à prévoir sur chaque lien et les commandes de mesure sont dans la section @@ref:mtu@@. Les adresses
de bouclage sont sur la ligne `st_lo` du plan d'adressage.
"""))
            + hint(tr("""
**Indice 2.**

- `show bgp l2vpn evpn summary` sur les **deux** VTEP : `Active`, vérifiez `ebgp-multihop` et
  `update-source lo` des deux côtés ; `(Policy)`, il manque une route-map. Une session qui reste `Active`,
  `Idle` ou `OpenSent` alors que tout y est attend plusieurs minutes : `clear bgp *` sur les deux.
- Session établie mais aucune route de type 3 de l'autre VTEP : il lui manque `advertise-all-vni`.
- `Frag needed and DF set` : le lien du VTEP est trop petit. Le `ping` passe, mais `IpFragCreates` augmente
  sur un PE : c'est l'un de ses deux liens. Un lien du cœur changé d'un seul côté coupe tout : OSPF reste en
  `Exchange` (`show ip ospf neighbor`). Changez les deux bouts, puis attendez jusqu'à une minute.
- Après un échec, l'hôte garde la petite MTU dix minutes (`ip route get {h2}`). Si `ip route flush cache`
  répond `Read-only file system`, faites `ip link set eth0 down` puis `up` sur l'hôte.
""").format(h2=ip('st_h2')), level=2)
            + hint(tr("""
**Indice 3.** Sur `st_dc1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Sur `st_dc2`, le même bloc avec les deux AS échangés ({as1} et {as2}) et `{lo1}` à la place de `{lo2}`.

Pour la MTU, sur `st_dc1` et sur `st_dc2` :

```
{dc}
```

puis sur `st_pe1`, `st_p` et `st_pe2` :

```
{core}
```
""").format(conf="\n".join(ns.solution_stretch()['st_dc1']['vtysh']),
                  dc="\n".join(ns.solution_stretch()['st_dc1']['sh']),
                  core="\n".join(ns.solution_stretch()['st_p']['sh']), lo1=lo('st_dc1'), lo2=lo('st_dc2'),
                  as1=DC_AS['dc1'], as2=DC_AS['dc2']), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Les deux VTEP exportent des RT automatiques différentes (`65101:{vni}`, `65102:{vni}`) ; FRR importe
tout de même les routes (il ne compare que le VNI). Sur `st_l1`, un paquet porte deux labels (LDP puis
VPN), puis l'en-tête IP des VTEP, UDP 4789, VXLAN et la trame de l'hôte : 58 octets de plus que le
paquet de l'hôte. Avec la MTU du cœur seule à 1500, `st_pe1` fragmente les paquets VXLAN ; avec celle
des VTEP, ils répondent par un ICMP *fragmentation needed*.

Évaluation : `st_session` (4 : session EVPN établie, avec politique), `st_routes` (4 : chaque VTEP a
la route de type 3 de l'autre et l'adresse MAC de l'hôte distant en type 2), `st_ping` (4), `st_mpls`
(2 : `st_p` reçoit des paquets étiquetés pendant le ping), `st_mtu` (6 : ping de 1500 octets avec DF,
sans fragment créé par `st_pe1` ni `st_pe2`) ; `st_q_labels`, `st_q_overhead`, `st_q_rt` (1 chacun) ;
pour l'enseignant seulement : `st_q_import`, `st_q_core`, `st_q_policy` (1 chacun).
"""), solution=_mixed_text(ns.solution_stretch()), vni=d.st_vni)),
        )
        cheat_st = {'labels': '2', 'overhead': '58', 'rt': f"{DC_AS['dc2']}:{d.st_vni}", 'import': 'vni',
                    'core': 'none', 'policy': 'nothing'}
        q1 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site st"),
            hash="7758d984065bd4f0",
            description=tr("""
- nombre de labels des paquets de `st_h1` vers `st_h2` sur le lien `st_l1` : @@{labels:[0-9]+}@@
- octets ajoutés sur ce lien au paquet IP de `st_h1` (VXLAN et labels) : @@{overhead:[0-9]+}@@
- route target des routes EVPN du VNI que `st_dc1` reçoit de `st_dc2` : @@{rt:[0-9: ]+}@@
- `st_dc1` importe ces routes parce que :
  @@{import:>FRR ne compare que le VNI d'une RT automatique>>>vni|les RT sont égales>>>equal|le RD est le même>>>rd|toute route EVPN reçue est importée>>>all}@@
- ce que `st_p` sait du VNI étendu :
  @@{core:>rien : il commute des labels vers le PE de sortie>>>none|il connaît le VNI par EVPN>>>evpn|il apprend les adresses MAC>>>mac|il connaît les adresses des VTEP>>>vtep}@@
- sans route-map sur la session EVPN, les deux VTEP :
  @@{policy:>établissent la session mais n'échangent rien>>>nothing|n'établissent pas la session>>>down|échangent tout>>>all|n'échangent que les routes de type 3>>>type3}@@
""")
            + hint(tr("""
**Indice 1.**

- Labels et octets ajoutés : `tcpdump -nei eth0 mpls` sur `st_p`, et le schéma des en-têtes de la section
  @@ref:vxlan-over-l3vpn@@ ; la première ligne de la liste qui le suit parle du cœur.
- Route target : `show bgp l2vpn evpn` sur `st_dc1`. Pourquoi ces routes sont importées, et l'effet d'une
  politique absente : section @@ref:ebgp-evpn@@.
"""))
            + hint(tr("""
**Indice 2.**

- Lisez un paquet qui **part** de `st_h1` (`echo request`) : dans l'autre sens, `st_p` a déjà retiré un
  label. Chaque label a sa parenthèse, `(label …, ttl 63)`.
- Octets ajoutés : tout ce qui est entre l'en-tête Ethernet du lien et le paquet IP de `st_h1`, y compris
  l'en-tête Ethernet de la trame de l'hôte.
- `st_dc1` montre aussi ses propres routes : prenez la RT sous le *Route Distinguisher* de `st_dc2`.
  Comparez-la ensuite, morceau par morceau, avec celle des routes de `st_dc1`.
- Pour la politique, demandez-vous ce que disent `Up/Down` et `State/PfxRcd` dans le résumé de la session
  tant que la route-map manque.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `st_h1`, `ping st_h2` ; en même temps, sur `st_p` :

```
tcpdump -nei eth0 mpls
```

Un paquet y prend deux lignes. Prenez celui dont la seconde dit `{h1} > {h2}`, et sur sa première ligne
comptez les mots `label`. Octets ajoutés : le premier `length` de la première ligne (la trame du lien) moins
le premier `length` de la seconde (la trame de l'hôte) ; chacun compte un en-tête Ethernet, qui s'annule.

Sur `st_dc1`, la valeur qui suit `RT:` sous une route dont le *Next Hop* est `{lo2}` :

```
vtysh -c "show bgp l2vpn evpn"
```
""").format(h1=ip('st_h1'), h2=ip('st_h2'), lo2=lo('st_dc2')), level=3)
            + instructor(tr("""
**Solution.** **2** ; **58** ; **`{rt}`** ; FRR ne compare que le VNI d'une RT automatique ; rien ;
ils établissent la session mais n'échangent rien (RFC 8212).

Évaluation : `st_q_labels`, `st_q_overhead`, `st_q_rt` (1 chacun) ; pour l'enseignant seulement :
`st_q_import`, `st_q_core`, `st_q_policy` (1 chacun).
""").format(rt=cheat_st['rt'])),
            cheat_answers={"final": cheat_st, "solve_stretch": cheat_st},
        )
        routes_ok = [bool(evpn_routes(st_routes['st_dc1'], route_type=3, vtep=lo('st_dc2'))),
                     bool(evpn_routes(st_routes['st_dc2'], route_type=3, vtep=lo('st_dc1'))),
                     bool(st_mac['st_h2']) and bool(evpn_routes(st_routes['st_dc1'], route_type=2, mac=st_mac['st_h2'])),
                     bool(st_mac['st_h1']) and bool(evpn_routes(st_routes['st_dc2'], route_type=2, mac=st_mac['st_h1']))]
        self.add_grade_element(
            title=no_tr("st_session"), max_grade=4, grade_part=part1,
            grade=4 * int(self._established(st_sum, lo('st_dc2'))), description=tr("session EVPN entre les VTEP"),
        )
        self.add_grade_element(
            title=no_tr("st_routes"), max_grade=4, grade_part=part1, grade=sum(routes_ok),
            description=tr("routes de type 3 et 2 échangées"),
        )
        self.add_grade_element(
            title=no_tr("st_ping"), max_grade=4, grade_part=part1, grade=4 * int(st_ping),
            description=tr("st_h1 joint st_h2"),
        )
        self.add_grade_element(
            title=no_tr("st_mpls"), max_grade=2, grade_part=part1, grade=2 * int(st_ping and st_delta >= 5),
            description=tr("trafic étiqueté dans le cœur"),
        )
        no_frag = all(frag_delta(st_frag0[pe], st_frag1[pe]) == 0 for pe in ('st_pe1', 'st_pe2'))
        self.add_grade_element(
            title=no_tr("st_mtu"), max_grade=6, grade_part=part1, grade=6 * int(st_df and no_frag),
            description=tr("paquets de 1500 octets sans fragmentation"),
        )
        self.add_grade_element(
            title=no_tr("st_q_labels"), max_grade=1, grade_part=part1, grade=int(_int(q1.get('labels')) == 2),
            description=tr("labels dans le cœur"),
        )
        self.add_grade_element(
            title=no_tr("st_q_overhead"), max_grade=1, grade_part=part1, grade=int(_int(q1.get('overhead')) == 58),
            description=tr("surcoût VXLAN et MPLS"),
        )
        self.add_grade_element(
            title=no_tr("st_q_rt"), max_grade=1, grade_part=part1, grade=int(_rt(q1.get('rt')) == cheat_st['rt']),
            description=tr("RT automatique de st_dc2"),
        )
        self.add_grade_element(
            title=no_tr("st_q_import"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
            grade=int(_norm(q1.get('import')) == 'vni'), description=tr("import des RT automatiques"),
        )
        self.add_grade_element(
            title=no_tr("st_q_core"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
            grade=int(_norm(q1.get('core')) == 'none'), description=tr("ce que sait le cœur"),
        )
        self.add_grade_element(
            title=no_tr("st_q_policy"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
            grade=int(_norm(q1.get('policy')) == 'nothing'), description=tr("RFC 8212"),
        )

        # =====================================================================
        # Part 2 — EVPN <-> L3VPN gateway (gw)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("gateway"), tr("Partie 2 — une passerelle EVPN ↔ L3VPN (site gw)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Relier la VRF du data centre au VPN de l'opérateur"),
            hash="c2bbd9f8bade05b8",
            description=tr("""
Dans le data centre, `gw_leaf` route le sous-réseau `{dc}` de `gw_h1` en IRB symétrique (VRF `{vrf}`,
L3VNI **{l3}**) et l'annonce en type 5 à `gw_border`, son voisin EVPN. `gw_border` est aussi un **PE**
de l'opérateur : OSPF et LDP fonctionnent avec `gw_p` et `gw_pe`, et il a la VRF `{vrf}` avec le même
L3VNI. `gw_pe` a la VRF `{vrf}` du site distant (sous-réseau `{remote}`, hôte `gw_h2`), avec la RT
**{rt_t}**, et attend une session VPNv4 de `gw_border` (section @@ref:gateway@@).

1. Sur `gw_border`, établissez la session VPNv4 avec `gw_pe` (entre interfaces de bouclage).
2. Toujours sur `gw_border`, dans l'instance BGP de la VRF `{vrf}` : exportez la VRF en VPNv4 (label,
   RD **{rd_b}**, RT {rt_t}), importez les routes VPNv4 de cette RT, et annoncez le contenu de la VRF
   en routes de type 5.
3. Vérifiez que `gw_h1` joint `gw_h2`. Regardez la table EVPN de `gw_leaf`, la table VPNv4 de
   `gw_pe`, la table de la VRF sur chacun des trois routeurs (`ip route show vrf {vrf}`), et les
   paquets sur `gw_u1` et `gw_l1`.
""").format(dc=net('gw_net'), vrf=VRF, l3=d.gw_l3vni, remote=net('gw_remote_net'), rt_t=rt(d.rt_tenant),
            rd_b=rt(d.rd_border))
            + hint(tr("""
**Indice 1.** Le modèle de l'instance BGP de la VRF et le tableau des commandes de vérification sont dans la section
@@ref:gateway@@. La session VPNv4 s'écrit comme la session EVPN déjà présente sur `gw_border` (`show
running-config`), dans une autre famille d'adresses.
"""))
            + hint(tr("""
**Indice 2.**

- `show bgp ipv4 vpn summary` sur `gw_border` : `No BGP neighbors found` tant que le voisin n'est pas activé
  dans `address-family ipv4 vpn` ; un nombre dans `State/PfxRcd` une fois la session établie.
- Vérifiez un sens après l'autre : le sous-réseau distant dans `ip route show vrf {vrf}` de `gw_border`
  (`encap mpls`), puis dans celle de `gw_leaf` ; le sous-réseau du data centre dans celle de `gw_pe`.
- `gw_h1` reçoit `Destination Net Unreachable` de sa passerelle alors que `gw_border` a la route : elle
  n'est pas annoncée en EVPN. La commande se met dans la famille `l2vpn evpn` de l'instance **de la VRF**.
- Pas de `redistribute` ici : les routes à exporter viennent d'EVPN.
""").format(vrf=VRF), level=2)
            + hint(tr("""
**Indice 3.** Sur `gw_border`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```
""").format(conf="\n".join(ns.solution_gateway()['gw_border']['vtysh'])), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

`gw_leaf` reçoit le sous-réseau distant en type 5, avec `gw_border` comme prochain saut et le L3VNI ;
`gw_pe` reçoit en VPNv4 le sous-réseau du data centre (et les /32 des hôtes connus), avec `gw_border`
comme prochain saut et le label VPN de la VRF. Sur `gw_u1`, les paquets sont en VXLAN (VNI {l3}) ;
sur `gw_l1`, ils portent deux labels.

Évaluation : `gw_vpnv4` (4 : session VPNv4 établie), `gw_to_vpn` (5 : `gw_pe` a le sous-réseau du data
centre en VPNv4 par `gw_border`, et sa route dans la VRF avec deux labels), `gw_to_evpn` (5 :
`gw_leaf` a le sous-réseau distant en type 5 par `gw_border`, et sa route dans la VRF vers
`gw_border`), `gw_border_routes` (2 : sur `gw_border`, la route du site distant avec deux labels),
`gw_ping` (6), `gw_mpls` (2 : `gw_p` reçoit des paquets étiquetés pendant le ping) ; `gw_q_labels`,
`gw_q_vni` (1 chacun) ; pour l'enseignant seulement : `gw_q_reoriginate`, `gw_q_core` (1 chacun).
"""), solution=_mixed_text(ns.solution_gateway()), l3=d.gw_l3vni)),
        )
        cheat_gw = {'labels': '2', 'vni': str(d.gw_l3vni), 'reoriginate': 'type5_self', 'core': 'none'}
        q2 = self.question_form(
            section=self.section(1),
            title=tr("Ce que fait la passerelle"),
            hash="192bd25d26fa8dcd",
            description=tr("""
- nombre de labels des paquets de `gw_h1` vers `gw_h2` sur le lien `gw_l1` : @@{labels:[0-9]+}@@
- VNI des paquets VXLAN de `gw_h1` vers `gw_h2` sur le lien `gw_u1` : @@{vni:[0-9]+}@@
- `gw_border` reçoit en VPNv4 la route du site distant ; il annonce à `gw_leaf` :
  @@{reoriginate:>une route de type 5, avec sa propre adresse de VTEP comme prochain saut>>>type5_self|la route VPNv4 telle quelle>>>vpnv4|une route de type 5 avec gw_pe comme prochain saut>>>type5_pe|une route de type 2>>>type2}@@
- ce que `gw_p` sait des sous-réseaux du client :
  @@{core:>rien : il commute des labels vers les PE>>>none|il les apprend par OSPF>>>ospf|il les apprend en EVPN>>>evpn|il les apprend en VPNv4>>>vpnv4}@@
""")
            + hint(tr("""
**Indice 1.**

- Labels : `tcpdump -nei eth0 mpls` sur `gw_p` ; VNI : `tcpdump -nei eth0 udp port 4789` sur `gw_border`.
- Ce que reçoit `gw_leaf` : `show bgp l2vpn evpn route type prefix` sur `gw_leaf`, et la section
  @@ref:gateway@@.
- Ce que sait `gw_p` : ses tables, `ip route` et `ip -f mpls route`.
"""))
            + hint(tr("""
**Indice 2.**

- Lisez les demandes de `gw_h1` (`echo request`) : dans l'autre sens, `gw_p` a déjà retiré un label.
- Le data centre a deux VNI. Ici, le paquet est **routé** d'un sous-réseau à un autre : la section
  @@ref:reminders@@ dit lequel sert alors, et `tcpdump` le confirme.
- Pour la route annoncée à `gw_leaf`, lisez deux choses : le chiffre entre les premiers crochets du préfixe,
  et l'adresse de *Next Hop*, à chercher dans la ligne `gw_lo` du plan d'adressage.
"""), level=2)
            + hint(tr("""
**Indice 3.** Pendant un `ping gw_h2` lancé depuis `gw_h1`, sur `gw_p`, comptez les mots `label` d'une ligne
`{h1} > {h2}` :

```
tcpdump -nei eth0 mpls
```

et sur `gw_border`, lisez le nombre qui suit `vni` :

```
tcpdump -nei eth0 udp port 4789
```

Sur `gw_leaf`, la route de `{remote}` et son *Next Hop* :

```
vtysh -c "show bgp l2vpn evpn route type prefix"
```

Sur `gw_p`, cherchez `{dc}` et `{remote}` :

```
ip route
```
""").format(h1=ip('gw_h1'), h2=ip('gw_h2'), dc=net('gw_net'), remote=net('gw_remote_net')), level=3)
            + instructor(tr("""
**Solution.** **2** ; **{l3}** (le L3VNI) ; une route de type 5, avec sa propre adresse de VTEP comme
prochain saut ; rien.

Évaluation : `gw_q_labels`, `gw_q_vni` (1 chacun) ; pour l'enseignant seulement : `gw_q_reoriginate`,
`gw_q_core` (1 chacun).
""").format(l3=d.gw_l3vni)),
            cheat_answers={"final": cheat_gw, "solve_gateway": cheat_gw},
        )
        self.add_grade_element(
            title=no_tr("gw_vpnv4"), max_grade=4, grade_part=part2, grade=4 * int(self._established(gw_sum, lo('gw_pe'))),
            description=tr("session VPNv4 de la passerelle"),
        )
        self.add_grade_element(
            title=no_tr("gw_to_vpn"), max_grade=5, grade_part=part2,
            grade=3 * int(bool(_vpn_paths(gw_vpn, net('gw_net'), lo('gw_border'))))
            + 2 * int(len(_stack_of(gw_k_pe, net('gw_net'))) == 2),
            description=tr("routes du data centre exportées en VPNv4"),
        )
        self.add_grade_element(
            title=no_tr("gw_to_evpn"), max_grade=5, grade_part=part2,
            grade=3 * int(bool(evpn_routes(gw_routes, route_type=5, network=net('gw_remote_net'), nexthop=lo('gw_border'))))
            + 2 * int(_route_via(gw_k_leaf, net('gw_remote_net'), lo('gw_border'))),
            description=tr("route du site distant ré-originée en type 5"),
        )
        self.add_grade_element(
            title=no_tr("gw_border_routes"), max_grade=2, grade_part=part2,
            grade=2 * int(len(_stack_of(gw_k_border, net('gw_remote_net'))) == 2),
            description=tr("route du site distant étiquetée sur la passerelle"),
        )
        self.add_grade_element(
            title=no_tr("gw_ping"), max_grade=6, grade_part=part2, grade=6 * int(gw_ping),
            description=tr("gw_h1 joint gw_h2"),
        )
        self.add_grade_element(
            title=no_tr("gw_mpls"), max_grade=2, grade_part=part2, grade=2 * int(gw_ping and gw_delta >= 5),
            description=tr("trafic étiqueté dans le cœur"),
        )
        self.add_grade_element(
            title=no_tr("gw_q_labels"), max_grade=1, grade_part=part2, grade=int(_int(q2.get('labels')) == 2),
            description=tr("labels dans le cœur"),
        )
        self.add_grade_element(
            title=no_tr("gw_q_vni"), max_grade=1, grade_part=part2, grade=int(_int(q2.get('vni')) == d.gw_l3vni),
            description=tr("VNI dans le data centre"),
        )
        self.add_grade_element(
            title=no_tr("gw_q_reoriginate"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
            grade=int(_norm(q2.get('reoriginate')) == 'type5_self'), description=tr("ré-origination"),
        )
        self.add_grade_element(
            title=no_tr("gw_q_core"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
            grade=int(_norm(q2.get('core')) == 'none'), description=tr("ce que sait le cœur"),
        )

        # =====================================================================
        # Part 3 — troubleshooting (fix)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("fix"), tr("Partie 3 — dépannage (site fix)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Une interconnexion en panne"),
            hash="8818fca1f249e13a",
            description=tr("""
Le site `fix` reproduit le site 1, une fois la session EVPN configurée : les VTEP `fix_dc1` (AS
65101) et `fix_dc2` (AS 65102), le L3VPN `{dci}` (`fix_pe1`, `fix_p`, `fix_pe2`), le VNI **{vni}** entre
`fix_h1` et `fix_h2` (sous-réseau `{subnet}`). Les MTU sont restées à 1500, ce qui suffit pour des
`ping` ordinaires. Pourtant `fix_h1` ne joint pas `fix_h2` : **quatre pannes** ont été glissées, côté
data centres et côté opérateur (section @@ref:debug@@).

Trouvez et corrigez chaque panne sans tout reconfigurer : vérifiez de bas en haut, des interfaces
de bouclage des VTEP jusqu'aux routes EVPN.
""").format(dci=VRF_DCI, vni=d.fix_vni, subnet=net('fix_net'))
            + hint(tr("""
**Indice 1.** La liste de la section @@ref:debug@@ donne l'ordre des vérifications et leurs commandes. Une configuration
saine de la session : le modèle de la section @@ref:ebgp-evpn@@ ; celle des sites voisins : `show
running-config` sur `st_dc1` et `st_dc2`, qui annoncent bien leur interface de bouclage.
"""))
            + hint(tr("""
**Indice 2.** Commencez par le cœur : tant qu'il perd des paquets, même les routes échangées par les PE se perdent.

- `sysctl net.mpls.conf | grep input` sur `fix_p` : ses deux interfaces du cœur doivent être à 1.
- `ip route` sur `fix_dc1` et sur `fix_dc2` : chacun doit avoir l'interface de bouclage de l'autre. Sinon,
  `show running-config` sur celui qui n'est **pas** connu : que dit-il à son PE ?
- `show running-config` des deux VTEP côte à côte : pour la session EVPN, les mêmes lignes `neighbor`
  doivent être des deux côtés, dans les deux sens.
- Une session qui reste `Idle` ou `OpenSent` après la correction : `clear bgp *` sur les **deux** VTEP.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `fix_p` :

```
{p}
```

Sur `fix_dc1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{dc1}
```

Sur `fix_dc2`, de la même façon :

```
{dc2}
```

Quelques secondes plus tard, sur `fix_dc1` **et** sur `fix_dc2` :

```
vtysh -c "clear bgp *"
```
""").format(p="\n".join(ns.solution_fix()['fix_p']['sh']),
                  dc1="\n".join(ns.solution_fix()['fix_dc1']['vtysh']),
                  dc2="\n".join(ns.solution_fix()['fix_dc2']['vtysh'])), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

puis `clear bgp *` sur les **deux** VTEP (la session peut sinon rester bloquée plusieurs minutes).

Évaluation : `fix_multihop` (3 : `ebgp-multihop` sur `fix_dc1`), `fix_policy` (3 : route-map de sortie
EVPN sur `fix_dc2`), `fix_loopback` (3 : `fix_dc1` a une route vers l'interface de bouclage de
`fix_dc2`), `fix_mpls_input` (3 : entrée MPLS de `{fix_if}` sur `fix_p`), `fix_session` (2 : session
EVPN établie, avec politique), `fix_ping` (4) ; pour l'enseignant seulement : `fix_q_multihop`,
`fix_q_input` (1 chacun).
"""), solution=_mixed_text(ns.solution_fix()), fix_if=iface('fix_p', 'fix_l2'))),
        )
        cheat_fix = {'multihop': 'connected', 'input': 'dropped'}
        q3 = self.question_form(
            section=self.section(1),
            title=tr("Ce que montraient les pannes"),
            hash="46f338099e831103",
            description=tr("""
- sans `ebgp-multihop`, `fix_dc1` :
  @@{multihop:>refuse un voisin eBGP qui n'est pas directement connecté>>>connected|établit la session sans échanger de routes>>>policy|établit la session normalement>>>ok|attend une session iBGP>>>ibgp}@@
- les paquets étiquetés reçus par `fix_p` sur l'interface dont l'entrée MPLS est désactivée sont :
  @@{input:>comptés en réception puis jetés>>>dropped|routés sans leurs labels>>>popped|renvoyés au PE>>>returned|rejetés avec un ICMP>>>icmp}@@
""")
            + hint(tr("""
**Indice 1.** Le rôle d'`ebgp-multihop` est le premier des trois points de la section @@ref:ebgp-evpn@@. Le sort des
paquets étiquetés se lit dans les compteurs MPLS de `fix_p`, dont la commande est au point 2 de la section
@@ref:debug@@.
"""))
            + hint(tr("""
**Indice 2.**

- Sur `fix_dc1`, `show bgp neighbors` dit pour chaque voisin : `External BGP neighbor may be up to … hops
  away`. Comparez le nombre pour le PE, qui n'a pas l'option, et pour `fix_dc2` une fois réparé ; puis
  demandez-vous où se trouve `fix_dc2`.
- Sur `fix_p`, regardez les compteurs de l'interface deux fois, avant et après quelques paquets : quelles
  colonnes de la ligne `RX` ont augmenté ?
- Un ICMP ou un paquet renvoyé se verrait dans `tcpdump` sur cette même interface.
"""), level=2)
            + hint(tr("""
**Indice 3.** Une fois le site réparé, remettez la panne un instant sur `fix_p` :

```
sysctl -w net.mpls.conf.{dev}.input=0
ip stats show dev {dev} group afstats subgroup mpls
```

Sur `fix_dc1`, envoyez cinq paquets, dont les réponses arrivent étiquetées par cette interface :

```
ping -c 5 -W 1 -I {dc1} {dc2}
```

Sur `fix_p`, relisez les compteurs, comparez, et réparez aussitôt :

```
ip stats show dev {dev} group afstats subgroup mpls
sysctl -w net.mpls.conf.{dev}.input=1
```

Pour `ebgp-multihop`, la phrase du cours suffit.
""").format(dev=iface('fix_p', 'fix_l2'), dc1=lo('fix_dc1'), dc2=lo('fix_dc2')), level=3)
            + instructor(tr("""
**Solution.** Il refuse un voisin eBGP qui n'est pas directement connecté ; comptés en réception puis
jetés (`rx_dropped` des compteurs MPLS).

Évaluation, pour l'enseignant seulement : `fix_q_multihop`, `fix_q_input` (1 chacun).
""")),
            cheat_answers={"final": cheat_fix, "solve_fix": cheat_fix},
        )
        rb1 = (fix_cfg['fix_dc1'] or {}).get('router_bgp') or {}
        rb2 = (fix_cfg['fix_dc2'] or {}).get('router_bgp') or {}
        n1 = (rb1.get('neighbors') or {}).get(str(lo('fix_dc2'))) or {}
        evpn2 = ((rb2.get('address_families') or {}).get('l2vpn evpn') or {}).get('neighbors') or {}
        self.add_grade_element(
            title=no_tr("fix_multihop"), max_grade=3, grade_part=part3, grade=3 * int(bool(n1.get('ebgp_multihop'))),
            description=tr("ebgp-multihop sur fix_dc1"),
        )
        self.add_grade_element(
            title=no_tr("fix_policy"), max_grade=3, grade_part=part3,
            grade=3 * int(bool((evpn2.get(str(lo('fix_dc1'))) or {}).get('route_map_out'))),
            description=tr("route-map de sortie EVPN sur fix_dc2"),
        )
        self.add_grade_element(
            title=no_tr("fix_loopback"), max_grade=3, grade_part=part3,
            grade=3 * int(f"{lo('fix_dc2')}/32" in fix_k), description=tr("interface de bouclage de fix_dc2 annoncée"),
        )
        self.add_grade_element(
            title=no_tr("fix_mpls_input"), max_grade=3, grade_part=part3,
            grade=3 * int(fix_sysctl.get('input', {}).get(iface('fix_p', 'fix_l2')) == 1),
            description=tr("entrée MPLS de fix_p"),
        )
        self.add_grade_element(
            title=no_tr("fix_session"), max_grade=2, grade_part=part3, grade=2 * int(self._established(fix_sum, lo('fix_dc2'))),
            description=tr("session EVPN établie"),
        )
        self.add_grade_element(
            title=no_tr("fix_ping"), max_grade=4, grade_part=part3, grade=4 * int(fix_ping),
            description=tr("fix_h1 joint fix_h2"),
        )
        self.add_grade_element(
            title=no_tr("fix_q_multihop"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
            grade=int(_norm(q3.get('multihop')) == 'connected'), description=tr("eBGP multihop"),
        )
        self.add_grade_element(
            title=no_tr("fix_q_input"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
            grade=int(_norm(q3.get('input')) == 'dropped'), description=tr("entrée MPLS désactivée"),
        )

        # =====================================================================
        # Part 4 — what leaks into the VPN (ag, bonus)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("aggregate"), tr("Partie 4 — ce qui part vers le VPN (site ag, bonus)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Ne pas exporter les routes des hôtes (bonus)"),
            hash="1df30240e1823345",
            description=tr("""
Le site `ag` est une passerelle complète, comme le site 2 une fois résolu : `ag_h1` (data centre,
`{dc}`) joint `ag_h2` (site distant). Mais `ag_pe` reçoit en VPNv4, en plus du sous-réseau du data
centre, une route /32 par hôte connu de `ag_leaf` (section @@ref:leak@@).

1. Regardez la table VPNv4 de `ag_pe` après un `ping` de `ag_h1` vers sa passerelle.
2. Sur `ag_border`, n'exportez plus vers le VPN que les préfixes plus courts qu'un /32, sans toucher
   à `ag_leaf` ni à `ag_pe`. `ag_h1` doit toujours joindre `ag_h2`.
""").format(dc=net('ag_net'))
            + hint(tr("""
**Indice 1.** Le modèle est dans la section @@ref:leak@@ : une liste de préfixes, une route-map qui la lit, et la ligne
de l'instance BGP de la VRF qui l'applique à l'export. La vérification : `show bgp ipv4 vpn` sur `ag_pe`.
"""))
            + hint(tr("""
**Indice 2.**

- La route /32 n'existe que si l'hôte vient de parler : faites `ping {gw}` depuis `ag_h1`, attendez
  quelques secondes, puis regardez `ag_pe`. Sans cela, le filtre semble marcher avant d'être écrit.
- Le sous-réseau `{dc}` a disparu lui aussi ? Une liste de préfixes refuse tout ce qu'elle ne cite pas : il
  faut une seconde ligne `permit`. Une route-map nommée mais pas encore créée donne le même effet.
- `ge 32` ne retient que les /32 ; `le 32` retient toutes les longueurs. L'ordre des `seq` compte.
""").format(gw=d.ips.ag_leaf_gw.ip, dc=net('ag_net')), level=2)
            + hint(tr("""
**Indice 3.** Sur `ag_border`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```
""").format(conf="\n".join(ns.solution_aggregate()['ag_border'])), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Évaluation (bonus) : `ag_no_host` (4 : `ag_pe` a le sous-réseau du data centre par `ag_border`, et
aucune route /32 de ce sous-réseau, juste après un `ping` d'`ag_h1` vers sa passerelle), `ag_ping` (2 :
`ag_h1` joint `ag_h2`, les /32 filtrées).
"""), solution=_vtysh_text(ns.solution_aggregate()))),
        )
        # the subnet is exported from the start: it only counts with the host routes gone
        subnet_ok = bool(_vpn_paths(ag_vpn, net('ag_net'), lo('ag_border')))
        no_host = subnet_ok and not _host_routes(ag_vpn, net('ag_net'), lo('ag_border'))
        self.add_grade_element(
            title=no_tr("ag_no_host"), max_grade=4, grade_part=part4, bonus=True, grade=4 * int(no_host),
            description=tr("le sous-réseau du data centre, sans les routes des hôtes"),
        )
        self.add_grade_element(
            title=no_tr("ag_ping"), max_grade=2, grade_part=part4, bonus=True, grade=2 * int(no_host and ag_ping),
            description=tr("ag_h1 joint ag_h2"),
        )


_TRANSLATIONS = {'en': {
    "EVPN et MPLS : interconnexion de data centres": "EVPN and MPLS: data centre interconnection",
    """
**Sommaire**
""": """
**Contents**
""",
    "Interconnecter des data centres": "Interconnecting data centres",
    """
Une entreprise ou un hébergeur exploite souvent plusieurs data centres : pour la redondance, pour
rapprocher les services des utilisateurs. L'**interconnexion de data centres** (DCI, *Data Centre
Interconnect*) doit transporter :

- du **niveau 2** : un même VNI (un même sous-réseau) de part et d'autre, pour déplacer une machine
  virtuelle d'un site à l'autre sans changer son adresse, ou pour un cluster qui exige un segment
  commun ;
- du **niveau 3** : les sous-réseaux d'un client (une VRF) joignables depuis ses autres sites,
  y compris des sites qui ne sont pas des data centres (agences, sièges).

Entre les sites, le transport est souvent le réseau d'un **opérateur**, et ce réseau est un cœur
**MPLS** qui vend des VPN de niveau 3 (L3VPN BGP/MPLS) ou de niveau 2.

| solution | ce qui traverse l'opérateur | plan de données |
|----------|-----------------------------|-----------------|
| fibre noire, longueur d'onde | les trames, telles quelles | celui du data centre |
| VXLAN au-dessus d'un L3VPN | des paquets IP entre VTEP (UDP 4789), étiquetés dans le cœur | VXLAN puis MPLS |
| EVPN-MPLS (RFC 7432) | des trames étiquetées : un label par segment (EVI) au lieu d'un VNI | MPLS |
| VPLS, pseudowires (RFC 4761, 4762, 4448) | des trames étiquetées, émulation d'un commutateur ou d'un câble | MPLS |
| passerelle EVPN ↔ L3VPN | des paquets IP du client, dans le VPN | VXLAN dans le data centre, MPLS chez l'opérateur |

EVPN décrit les deux plans de données, VXLAN et MPLS, avec le même plan de contrôle BGP (les mêmes
types de route). Le noyau Linux sait commuter des labels pour IP (routes `encap mpls`, table des
labels), mais **pas pour des trames Ethernet** : ni EVPN-MPLS, ni VPLS, ni pseudowires. Ce TP réalise
donc les deux solutions qui reposent sur VXLAN : un VNI étendu au-dessus d'un L3VPN (section
@@ref:vxlan-over-l3vpn@@), et une passerelle EVPN ↔ L3VPN (section @@ref:gateway@@).
""": """
A company or a hosting provider often runs several data centres: for redundancy, to bring the
services closer to the users. The **data centre interconnection** (DCI, *Data Centre
Interconnect*) must carry:

- **layer 2**: the same VNI (the same subnet) on both sides, to move a virtual machine from one
  site to the other without changing its address, or for a cluster that requires a common
  segment;
- **layer 3**: the subnets of a customer (a VRF) reachable from its other sites, including sites
  that are not data centres (branches, headquarters).

Between the sites, the transport is often the network of an **operator**, and this network is an
**MPLS** core that sells layer-3 VPNs (BGP/MPLS L3VPN) or layer-2 VPNs.

| solution | what crosses the operator | data plane |
|----------|---------------------------|------------|
| dark fibre, wavelength | the frames, as they are | that of the data centre |
| VXLAN over an L3VPN | IP packets between VTEPs (UDP 4789), labelled in the core | VXLAN then MPLS |
| EVPN-MPLS (RFC 7432) | labelled frames: one label per segment (EVI) instead of a VNI | MPLS |
| VPLS, pseudowires (RFC 4761, 4762, 4448) | labelled frames, emulation of a switch or of a cable | MPLS |
| EVPN ↔ L3VPN gateway | IP packets of the customer, in the VPN | VXLAN in the data centre, MPLS at the operator |

EVPN describes both data planes, VXLAN and MPLS, with the same BGP control plane (the same route
types). The Linux kernel can switch labels for IP (`encap mpls` routes, label table), but **not for
Ethernet frames**: neither EVPN-MPLS, nor VPLS, nor pseudowires. This lab therefore builds the two
solutions that rely on VXLAN: a VNI stretched over an L3VPN (section @@ref:vxlan-over-l3vpn@@), and
an EVPN ↔ L3VPN gateway (section @@ref:gateway@@).
""",
    "Rappels : VXLAN, EVPN, L3VPN": "Reminders: VXLAN, EVPN, L3VPN",
    """
- **VXLAN** (RFC 7348) transporte une trame Ethernet dans UDP (port 4789) entre deux **VTEP** ; le
  **VNI** (24 bits) désigne le segment. Linux : une interface `vxlan` (`id`, `local`, `dstport 4789`,
  `nolearning` avec EVPN) dans un pont avec les interfaces des hôtes.
- **EVPN** (RFC 7432, 8365) annonce par MP-BGP, famille **L2VPN EVPN**, les VNI de chaque VTEP (type 3 :
  la liste d'inondation), les adresses MAC et IP des hôtes (type 2) et des préfixes (type 5). Avec FRR :
  `advertise-all-vni` dans `address-family l2vpn evpn`. RT automatique d'un VNI : `AS:VNI`.
- **IRB symétrique** : les sous-réseaux d'un client forment une VRF ; entre VTEP, les paquets routés
  utilisent le **L3VNI** de la VRF (`vrf X` / ` vni N` dans FRR, une interface `vxlan` et un pont dans
  la VRF), avec la *router MAC* de chaque VTEP.
- **L3VPN BGP/MPLS** (RFC 4364) : chaque PE range les routes d'un client dans une VRF ; les PE les
  échangent en **VPNv4** (RD, RT, label VPN) ; un paquet traverse le cœur avec deux labels, le label
  de transport vers le PE de sortie (LDP) et le label VPN qui désigne la VRF. Le CE parle IP (ici eBGP)
  avec son PE.
""": """
- **VXLAN** (RFC 7348) carries an Ethernet frame in UDP (port 4789) between two **VTEPs**; the
  **VNI** (24 bits) identifies the segment. Linux: a `vxlan` interface (`id`, `local`, `dstport 4789`,
  `nolearning` with EVPN) in a bridge with the interfaces towards the hosts.
- **EVPN** (RFC 7432, 8365) advertises through MP-BGP, family **L2VPN EVPN**, the VNIs of each VTEP
  (type 3: the flood list), the MAC and IP addresses of the hosts (type 2) and prefixes (type 5). With
  FRR: `advertise-all-vni` in `address-family l2vpn evpn`. Automatic RT of a VNI: `AS:VNI`.
- **Symmetric IRB**: the subnets of a customer form a VRF; between VTEPs, the routed packets use the
  **L3VNI** of the VRF (`vrf X` / ` vni N` in FRR, a `vxlan` interface and a bridge in the VRF), with
  the *router MAC* of each VTEP.
- **BGP/MPLS L3VPN** (RFC 4364): each PE stores the routes of a customer in a VRF; the PEs exchange
  them as **VPNv4** (RD, RT, VPN label); a packet crosses the core with two labels, the transport
  label towards the egress PE (LDP) and the VPN label that identifies the VRF. The CE speaks IP (here
  eBGP) with its PE.
""",
    "VXLAN au-dessus d'un L3VPN": "VXLAN over an L3VPN",
    """
Les deux data centres sont deux **sites d'un même L3VPN** : chaque VTEP est un CE, qui annonce son
interface de bouclage à son PE par eBGP. Pour le VPN, les paquets VXLAN ne sont que des paquets IP
entre deux adresses de bouclage de clients. Sur le lien entre le PE d'entrée et le routeur P :

```
| Ethernet | label LDP | label VPN | IPv4 VTEP -> VTEP | UDP 4789 | VXLAN (VNI) | trame de l'hôte |
| 14       | 4         | 4         | 20                | 8        | 8           | 14 + IP         |
```

- Le cœur ne voit ni le VNI, ni les adresses MAC : il commute des labels vers le PE de sortie. Le
  PE ne voit qu'un paquet IP de client.
- Le plan de contrôle EVPN des VTEP passe lui aussi dans le VPN : une session BGP entre les deux
  interfaces de bouclage, que le VPN transporte comme le reste.
- L'opérateur ne sait rien d'EVPN : ajouter un VNI ne change rien chez lui.
""": """
The two data centres are two **sites of the same L3VPN**: each VTEP is a CE, which announces its
loopback interface to its PE over eBGP. For the VPN, the VXLAN packets are just IP packets between
two loopback addresses of customers. On the link between the ingress PE and the P router:

```
| Ethernet | LDP label | VPN label | IPv4 VTEP -> VTEP | UDP 4789 | VXLAN (VNI) | host's frame    |
| 14       | 4         | 4         | 20                | 8        | 8           | 14 + IP         |
```

- The core sees neither the VNI nor the MAC addresses: it switches labels towards the egress PE. The
  PE only sees an IP packet of a customer.
- The EVPN control plane of the VTEPs goes through the VPN too: a BGP session between the two
  loopback interfaces, which the VPN carries like everything else.
- The operator knows nothing about EVPN: adding a VNI changes nothing on its side.
""",
    "Une session EVPN entre deux AS": "An EVPN session between two ASes",
    """
Chaque data centre a son propre AS : la session EVPN entre les VTEP est une session **eBGP**, entre
deux adresses qui ne sont pas sur le même lien. Trois points à régler :

- **`ebgp-multihop`** : par défaut, FRR n'établit une session eBGP qu'avec un voisin directement
  connecté, et envoie ses paquets avec un TTL de 1 ; `neighbor X ebgp-multihop 5` lève les deux ;
- **`update-source lo`** : la session part de l'interface de bouclage, que l'autre VTEP connaît ;
- **une politique d'entrée et de sortie** : la RFC 8212 s'applique aussi à la famille L2VPN EVPN :
  sans route-map, FRR établit la session mais n'échange rien (`(Policy)` dans `show bgp l2vpn evpn
  summary`).

```
configure terminal
route-map ALL permit 10
exit
router bgp 65101
 neighbor 10.0.31.12 remote-as 65102
 neighbor 10.0.31.12 ebgp-multihop 5
 neighbor 10.0.31.12 update-source lo
 address-family l2vpn evpn
  neighbor 10.0.31.12 activate
  neighbor 10.0.31.12 route-map ALL in
  neighbor 10.0.31.12 route-map ALL out
  advertise-all-vni
 exit-address-family
exit
end
write
```

La RT automatique d'un VNI vaut `AS:VNI` : les deux VTEP exportent donc des RT différentes
(`65101:100` et `65102:100`). FRR importe tout de même les routes : pour une RT automatique, il ne
compare que la partie VNI. Avec des RT fixées à la main (bloc `vni N` / `route-target`), il faut
qu'elles correspondent.

Avec `no bgp default ipv4-unicast`, le voisin n'est actif que dans la famille EVPN : le VTEP n'échange
pas de routes IPv4 avec l'autre data centre par cette session (le VPN s'en charge).
""": """
Each data centre has its own AS: the EVPN session between the VTEPs is an **eBGP** session, between
two addresses that are not on the same link. Three points to settle:

- **`ebgp-multihop`**: by default, FRR only establishes an eBGP session with a directly connected
  neighbour, and sends its packets with a TTL of 1; `neighbor X ebgp-multihop 5` lifts both;
- **`update-source lo`**: the session starts from the loopback interface, which the other VTEP knows;
- **an inbound and outbound policy**: RFC 8212 also applies to the L2VPN EVPN family: without a
  route-map, FRR establishes the session but exchanges nothing (`(Policy)` in `show bgp l2vpn evpn
  summary`).

```
configure terminal
route-map ALL permit 10
exit
router bgp 65101
 neighbor 10.0.31.12 remote-as 65102
 neighbor 10.0.31.12 ebgp-multihop 5
 neighbor 10.0.31.12 update-source lo
 address-family l2vpn evpn
  neighbor 10.0.31.12 activate
  neighbor 10.0.31.12 route-map ALL in
  neighbor 10.0.31.12 route-map ALL out
  advertise-all-vni
 exit-address-family
exit
end
write
```

The automatic RT of a VNI is `AS:VNI`: the two VTEPs therefore export different RTs (`65101:100` and
`65102:100`). FRR imports the routes all the same: for an automatic RT, it only compares the VNI
part. With RTs set by hand (a `vni N` / `route-target` block), they must match.

With `no bgp default ipv4-unicast`, the neighbour is only active in the EVPN family: the VTEP does
not exchange IPv4 routes with the other data centre over this session (the VPN takes care of that).
""",
    "La MTU de bout en bout": "The end-to-end MTU",
    """
Une trame dont le paquet IP fait 1500 octets donne un paquet VXLAN de **1550** octets, puis, dans le
cœur, **1558** octets avec ses deux labels. Ce qui arrive sur des liens à 1500 octets :

- le **VTEP** répond à l'hôte par un ICMP *fragmentation needed* (l'hôte garde une PMTU de 1450
  pendant une dizaine de minutes : pour l'oublier, `ip route flush cache` ou, si `/proc/sys` est en
  lecture seule, `ip link set eth0 down` puis `up`) ;
- le **PE** fragmente le paquet VXLAN (son bit DF n'est pas mis) **avant** de l'étiqueter ; les
  fragments sont réassemblés par le VTEP d'arrivée ;
- le **routeur P** ne fragmente pas un paquet étiqueté : il le **jette** si son lien de sortie est trop
  petit.

Pour transporter sans fragmentation les paquets de 1500 octets des hôtes : au moins 1550 sur les
liens VTEP – PE (dans les deux sens), au moins 1558 sur les liens du cœur. En pratique, l'opérateur
offre une MTU de 9000 (ou 1600) dans son cœur et sur les accès de ses clients data centre.

```
ip link set eth0 mtu 1600                  # sur les deux extrémités de chaque lien
ping -M do -s 1472 <dest>                  # depuis un hôte : 1500 octets avec DF
nstat -az IpFragCreates                    # les fragments créés par un PE
ip -s -s link show eth0                    # erreurs et paquets perdus d'une interface
```

OSPF compare la MTU des deux extrémités d'un lien : changer la MTU d'une interface relance ses
adjacences (plusieurs dizaines de secondes), et elles restent bloquées tant que les deux extrémités
diffèrent.
""": """
A frame whose IP packet is 1500 bytes long gives a VXLAN packet of **1550** bytes, then, in the core,
**1558** bytes with its two labels. What happens on 1500-byte links:

- the **VTEP** answers the host with an ICMP *fragmentation needed* (the host keeps a PMTU of 1450
  for about ten minutes: to forget it, `ip route flush cache` or, if `/proc/sys` is read-only,
  `ip link set eth0 down` then `up`);
- the **PE** fragments the VXLAN packet (its DF bit is not set) **before** labelling it; the
  fragments are reassembled by the receiving VTEP;
- the **P router** does not fragment a labelled packet: it **drops** it if its outgoing link is too
  small.

To carry the 1500-byte packets of the hosts without fragmentation: at least 1550 on the VTEP – PE
links (in both directions), at least 1558 on the core links. In practice, the operator offers an MTU
of 9000 (or 1600) in its core and on the access links of its data centre customers.

```
ip link set eth0 mtu 1600                  # on both ends of each link
ping -M do -s 1472 <dest>                  # from a host: 1500 bytes with DF
nstat -az IpFragCreates                    # the fragments created by a PE
ip -s -s link show eth0                    # errors and lost packets of an interface
```

OSPF compares the MTU of both ends of a link: changing the MTU of an interface restarts its
adjacencies (several tens of seconds), and they stay stuck as long as the two ends differ.
""",
    "La passerelle EVPN ↔ L3VPN": "The EVPN ↔ L3VPN gateway",
    """
Le client a, dans le data centre, une VRF en IRB symétrique (L3VNI, routes de type 2 et 5) ; ailleurs,
il a des sites reliés par le L3VPN de l'opérateur. Un routeur de bordure, à la fois *border leaf* de
la fabrique et **PE** de l'opérateur, relie les deux mondes dans **la même VRF** :

- il importe les routes EVPN de la VRF (routes de type 5 des sous-réseaux, routes MAC/IP des hôtes)
  et les **exporte en VPNv4**, avec son RD, ses RT VPN et un label VPN ;
- il importe les routes VPNv4 de la VRF et les **ré-annonce en EVPN** comme routes de **type 5**, avec
  sa propre adresse de VTEP comme prochain saut et le L3VNI.

Ces routes sont **ré-originées** : la route qui sort a d'autres RD et RT que celle qui est entrée, un
autre prochain saut (la passerelle elle-même), une autre encapsulation (VNI ou label). Le plan de
données suit :

```
hôte DC -- leaf ==(VXLAN, L3VNI)==> passerelle ==(MPLS : LDP + label VPN)==> PE distant -- site
```

La passerelle termine les deux tunnels : elle décapsule le paquet VXLAN, cherche la destination dans
la VRF, et l'étiquette vers le PE distant ; dans l'autre sens, elle retire le label VPN, cherche dans
la VRF et encapsule en VXLAN vers le leaf.

Avec FRR, sur la passerelle, tout tient dans l'instance BGP de la VRF :

```
configure terminal
router bgp 65000 vrf TENANT
 bgp router-id 10.0.47.1
 address-family ipv4 unicast
  label vpn export auto
  rd vpn export 65000:1
  rt vpn both 65000:500
  export vpn
  import vpn
 exit-address-family
 address-family l2vpn evpn
  advertise ipv4 unicast
 exit-address-family
exit
end
write
```

plus, dans l'instance principale, la session VPNv4 avec les autres PE (voisin activé dans
`address-family ipv4 vpn`). FRR ré-exporte en VPNv4 une route importée d'EVPN, et en EVPN une route
importée de VPNv4 ; il ne ré-exporte jamais en VPNv4 une route importée de VPNv4.

| commande | ce qu'elle montre |
|----------|-------------------|
| `show bgp vrf TENANT ipv4 unicast` | la table BGP de la VRF : routes d'EVPN et routes du VPN |
| `show bgp ipv4 vpn` | ce qui part et arrive en VPNv4 |
| `show bgp l2vpn evpn route type prefix` | les routes de type 5, dont celles que la passerelle ré-origine |
| `ip route show vrf TENANT` | sur la passerelle : `encap mpls X/Y` vers le site distant, `dev brL3 onlink` vers le data centre |
""": """
The customer has, in the data centre, a VRF in symmetric IRB (L3VNI, type-2 and type-5 routes);
elsewhere, it has sites connected by the operator's L3VPN. A border router, both *border leaf* of
the fabric and **PE** of the operator, joins the two worlds in **the same VRF**:

- it imports the EVPN routes of the VRF (type-5 routes of the subnets, MAC/IP routes of the hosts)
  and **exports them as VPNv4**, with its RD, its VPN RTs and a VPN label;
- it imports the VPNv4 routes of the VRF and **re-advertises them in EVPN** as **type-5** routes,
  with its own VTEP address as next hop and the L3VNI.

These routes are **re-originated**: the route that goes out has other RDs and RTs than the one that
came in, another next hop (the gateway itself), another encapsulation (VNI or label). The data plane
follows:

```
DC host -- leaf ==(VXLAN, L3VNI)==> gateway ==(MPLS: LDP + VPN label)==> remote PE -- site
```

The gateway terminates both tunnels: it decapsulates the VXLAN packet, looks the destination up in
the VRF, and labels it towards the remote PE; in the other direction, it removes the VPN label,
looks up in the VRF and encapsulates in VXLAN towards the leaf.

With FRR, on the gateway, everything fits in the BGP instance of the VRF:

```
configure terminal
router bgp 65000 vrf TENANT
 bgp router-id 10.0.47.1
 address-family ipv4 unicast
  label vpn export auto
  rd vpn export 65000:1
  rt vpn both 65000:500
  export vpn
  import vpn
 exit-address-family
 address-family l2vpn evpn
  advertise ipv4 unicast
 exit-address-family
exit
end
write
```

plus, in the main instance, the VPNv4 session with the other PEs (neighbour activated in
`address-family ipv4 vpn`). FRR re-exports as VPNv4 a route imported from EVPN, and into EVPN a
route imported from VPNv4; it never re-exports as VPNv4 a route imported from VPNv4.

| command | what it shows |
|---------|---------------|
| `show bgp vrf TENANT ipv4 unicast` | the BGP table of the VRF: routes from EVPN and routes from the VPN |
| `show bgp ipv4 vpn` | what leaves and arrives as VPNv4 |
| `show bgp l2vpn evpn route type prefix` | the type-5 routes, including those the gateway re-originates |
| `ip route show vrf TENANT` | on the gateway: `encap mpls X/Y` towards the remote site, `dev brL3 onlink` towards the data centre |
""",
    "Ce qui fuit vers le VPN": "What leaks into the VPN",
    """
Une VRF en IRB symétrique contient, en plus des sous-réseaux (type 5), **une route /32 par hôte**
connu (les routes MAC/IP de type 2). La passerelle les exporte toutes en VPNv4 : les PE de l'opérateur
reçoivent une route par machine du data centre, et une mise à jour à chaque fois qu'un hôte apparaît
ou que son entrée ARP vieillit chez son leaf.

On ne garde vers le VPN que les préfixes utiles avec une **route-map d'export** :

```
configure terminal
ip prefix-list NO-HOST seq 5 deny 0.0.0.0/0 ge 32
ip prefix-list NO-HOST seq 10 permit 0.0.0.0/0 le 32
route-map VPN-OUT permit 10
 match ip address prefix-list NO-HOST
exit
router bgp 65000 vrf TENANT
 address-family ipv4 unicast
  route-map vpn export VPN-OUT
 exit-address-family
exit
end
write
```

`aggregate-address … summary-only` ne suffit pas ici : il cache les routes plus spécifiques aux
voisins BGP de la VRF, mais pas à l'export VPN.
""": """
A VRF in symmetric IRB contains, in addition to the subnets (type 5), **one /32 route per known
host** (the type-2 MAC/IP routes). The gateway exports them all as VPNv4: the PEs of the operator
receive one route per machine of the data centre, and an update every time a host appears or its
ARP entry ages on its leaf.

Only the useful prefixes are kept towards the VPN, with an **export route-map**:

```
configure terminal
ip prefix-list NO-HOST seq 5 deny 0.0.0.0/0 ge 32
ip prefix-list NO-HOST seq 10 permit 0.0.0.0/0 le 32
route-map VPN-OUT permit 10
 match ip address prefix-list NO-HOST
exit
router bgp 65000 vrf TENANT
 address-family ipv4 unicast
  route-map vpn export VPN-OUT
 exit-address-family
exit
end
write
```

`aggregate-address … summary-only` is not enough here: it hides the more specific routes from the
BGP neighbours of the VRF, but not from the VPN export.
""",
    "Dépannage": "Troubleshooting",
    """
Pour un VNI étendu au-dessus d'un L3VPN, de bas en haut :

1. chaque VTEP annonce-t-il son interface de bouclage à son PE, et le PE l'exporte-t-il dans le VPN
   (`show bgp vrf DCI ipv4 unicast`, `show bgp ipv4 vpn`) ?
2. les deux interfaces de bouclage se joignent-elles (`ping -I lo`, `traceroute`) ? Sinon, le VPN :
   labels des routes de la VRF (`ip route show vrf DCI`), LDP, entrée MPLS des interfaces du cœur
   (`sysctl net.mpls.conf.ethX.input`, compteurs `ip -s link`, `ip stats show group afstats subgroup
   mpls`) ;
3. la session EVPN est-elle établie (`ebgp-multihop`, `update-source`), et échange-t-elle des routes
   (politique d'entrée et de sortie) ?
4. les routes de type 3 et 2 arrivent-elles, et sont-elles installées dans le noyau (`bridge fdb show
   dev vxlanN`) ?
5. les petits paquets passent mais pas les gros : la MTU d'un lien.

| symptôme | cause probable |
|----------|----------------|
| session EVPN `Active` alors que les interfaces de bouclage se joignent | pas d'`ebgp-multihop` |
| session établie, `(Policy)` | pas de route-map d'entrée ou de sortie |
| un VTEP n'a pas de route vers l'autre | interface de bouclage non annoncée au PE, ou route non exportée par le PE |
| les routes sont là, les paquets se perdent dans le cœur | entrée MPLS désactivée, LSP absent |

Après une correction, une session BGP qui attendait peut rester bloquée plusieurs minutes :
`clear bgp *` sur les **deux** voisins la relance (sur un seul, cela ne suffit pas toujours).
""": """
For a VNI stretched over an L3VPN, from the bottom up:

1. does each VTEP announce its loopback interface to its PE, and does the PE export it into the VPN
   (`show bgp vrf DCI ipv4 unicast`, `show bgp ipv4 vpn`)?
2. do the two loopback interfaces reach each other (`ping -I lo`, `traceroute`)? If not, the VPN:
   labels of the routes of the VRF (`ip route show vrf DCI`), LDP, MPLS input of the core interfaces
   (`sysctl net.mpls.conf.ethX.input`, `ip -s link` counters, `ip stats show group afstats subgroup
   mpls`);
3. is the EVPN session established (`ebgp-multihop`, `update-source`), and does it exchange routes
   (inbound and outbound policy)?
4. do the type-3 and type-2 routes arrive, and are they installed in the kernel (`bridge fdb show
   dev vxlanN`)?
5. small packets get through but not big ones: the MTU of a link.

| symptom | probable cause |
|---------|----------------|
| EVPN session `Active` although the loopback interfaces reach each other | no `ebgp-multihop` |
| session established, `(Policy)` | no inbound or outbound route-map |
| a VTEP has no route to the other | loopback interface not announced to the PE, or route not exported by the PE |
| the routes are there, the packets get lost in the core | MPLS input disabled, LSP missing |

After a fix, a BGP session that was waiting may stay blocked for several minutes: `clear bgp *` on
**both** neighbours restarts it (on one of them only, it is not always enough).
""",
    "Partie 1 : solution (VNI étendu au-dessus du L3VPN)": "Part 1: solution (VNI stretched over the L3VPN)",
    "Partie 2 : solution (passerelle EVPN - L3VPN)": "Part 2: solution (EVPN - L3VPN gateway)",
    "Partie 3 : solution (dépannage)": "Part 3: solution (troubleshooting)",
    "Partie 4 : solution (routes exportées vers le VPN, bonus)": "Part 4: solution (routes exported to the VPN, bonus)",
    "1 — VNI étendu au-dessus d'un L3VPN": "1 — VNI stretched over an L3VPN",
    "les VTEP `st_dc1` (AS 65101), `st_dc2` (AS 65102), l'opérateur `st_pe1`, `st_p`, `st_pe2`, les hôtes `st_h1`, `st_h2`": "the VTEPs `st_dc1` (AS 65101), `st_dc2` (AS 65102), the operator `st_pe1`, `st_p`, `st_pe2`, the hosts `st_h1`, `st_h2`",
    "2 — passerelle EVPN ↔ L3VPN": "2 — EVPN ↔ L3VPN gateway",
    "le leaf `gw_leaf`, la passerelle `gw_border`, `gw_p`, `gw_pe`, les hôtes `gw_h1` (data centre), `gw_h2` (site distant)": "the leaf `gw_leaf`, the gateway `gw_border`, `gw_p`, `gw_pe`, the hosts `gw_h1` (data centre), `gw_h2` (remote site)",
    "3 — dépannage": "3 — troubleshooting",
    "`fix_dc1`, `fix_dc2`, `fix_pe1`, `fix_p`, `fix_pe2`, les hôtes `fix_h1`, `fix_h2`": "`fix_dc1`, `fix_dc2`, `fix_pe1`, `fix_p`, `fix_pe2`, the hosts `fix_h1`, `fix_h2`",
    "4 — ce qui part vers le VPN (bonus)": "4 — what goes to the VPN (bonus)",
    "`ag_leaf`, `ag_border`, `ag_p`, `ag_pe`, les hôtes `ag_h1`, `ag_h2`": "`ag_leaf`, `ag_border`, `ag_p`, `ag_pe`, the hosts `ag_h1`, `ag_h2`",
    "site 1, VNI étendu": "site 1, stretched VNI",
    "site 2, data centre": "site 2, data centre",
    "site 2, site distant": "site 2, remote site",
    "site 3, VNI étendu": "site 3, stretched VNI",
    "site 4, data centre": "site 4, data centre",
    "site 4, site distant": "site 4, remote site",
    "passerelle": "gateway",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : il présente l'interconnexion de data centres au-dessus d'un réseau
MPLS, avec Linux et FRR. Le TP suppose connus VXLAN et EVPN (TP « VXLAN et EVPN dans un data
centre ») et les VPN BGP/MPLS (TP « VPN MPLS/BGP »).

**Le réseau.** Il est fait de **quatre sites indépendants**, un par partie ; chaque site a sa couleur
sur le schéma. L'opérateur est l'AS **{pas}** :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs font tourner **FRRouting** (FRR) : configurez-les avec `vtysh`. Dans le cœur de
  l'opérateur, **OSPF et LDP fonctionnent** ; MPLS est activé dans les noyaux (table des labels,
  entrée MPLS des interfaces du cœur).
- Sites 1 et 3 : le L3VPN `{dci}` relie les deux data centres ; chaque VTEP annonce son interface de
  bouclage à son PE par eBGP ; l'interface `vxlan` du VNI étendu et son pont existent sur les VTEP.
- Sites 2 et 4 : le leaf est en IRB symétrique (VRF `{vrf}`, L3VNI, passerelle des hôtes, ses
  sous-réseaux annoncés en type 5) ; sa session EVPN avec la passerelle fonctionne ; le PE a la VRF
  `{vrf}` du site distant et sa session VPNv4 avec la passerelle. Tout est dans l'AS {pas}.
- Les fichiers `/etc/hosts` contiennent les noms : `st_p-eth1` désigne l'adresse de l'interface
  `eth1` de `st_p`, `st_dc2-lo` l'adresse de bouclage de `st_dc2`.

**Plan d'adressage.**

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Valeurs propres à votre instance.**

- Partie 1 : VNI **{st_vni}** ; VRF `{dci}` des PE : RD et RT {rt_dci}.
- Partie 2 : VNI du data centre **{gw_vni}**, L3VNI **{gw_l3}** ; VRF `{vrf}` : RT VPN **{rt_t}**, RD du
  PE {rd_pe}, RD à utiliser sur la passerelle **{rd_b}**.
- Partie 3 : VNI **{fix_vni}** ; VRF `{dci}` : RD et RT {rt_dci}.
- Partie 4 : VNI du data centre {ag_vni}, L3VNI {ag_l3} ; RT VPN {rt_t}.

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`). Les commandes `ip` et `sysctl` ne sont
  pas enregistrées : ne redémarrez pas les machines.
- Après un changement de MTU, OSPF met plusieurs dizaines de secondes à rétablir ses adjacences ;
  une session BGP qui attendait peut rester bloquée plusieurs minutes (`clear bgp *` sur les deux
  voisins).

**Évaluation.** Chaque évaluation lit vos réponses, l'état de BGP (EVPN, VPNv4), les tables du noyau,
les compteurs MPLS et de fragmentation, puis envoie des `ping`. Elle dure une vingtaine de secondes.
""": """
Read the **Informations** tab: it presents data centre interconnection over an MPLS network, with
Linux and FRR. The lab assumes you know VXLAN and EVPN (lab "VXLAN and EVPN in a data centre") and
BGP/MPLS VPNs (lab "MPLS/BGP VPN").

**The network.** It is made of **four independent sites**, one per part; each site has its colour on
the diagram. The operator is AS **{pas}**:

| part | site | machines |
|------|------|----------|
{site_rows}

- The routers run **FRRouting** (FRR): configure them with `vtysh`. In the operator's core, **OSPF
  and LDP are running**; MPLS is enabled in the kernels (label table, MPLS input of the core
  interfaces).
- Sites 1 and 3: the L3VPN `{dci}` connects the two data centres; each VTEP announces its loopback
  interface to its PE over eBGP; the `vxlan` interface of the stretched VNI and its bridge exist on
  the VTEPs.
- Sites 2 and 4: the leaf is in symmetric IRB (VRF `{vrf}`, L3VNI, gateway of the hosts, its subnets
  advertised as type 5); its EVPN session with the gateway works; the PE has the VRF `{vrf}` of the
  remote site and its VPNv4 session with the gateway. Everything is in AS {pas}.
- The `/etc/hosts` files contain the names: `st_p-eth1` is the address of the interface `eth1` of
  `st_p`, `st_dc2-lo` the loopback address of `st_dc2`.

**Addressing plan.**

| network | prefix | interfaces |
|---------|--------|------------|
{addressing}

**Values of your instance.**

- Part 1: VNI **{st_vni}**; VRF `{dci}` of the PEs: RD and RT {rt_dci}.
- Part 2: VNI of the data centre **{gw_vni}**, L3VNI **{gw_l3}**; VRF `{vrf}`: VPN RT **{rt_t}**, RD of
  the PE {rd_pe}, RD to use on the gateway **{rd_b}**.
- Part 3: VNI **{fix_vni}**; VRF `{dci}`: RD and RT {rt_dci}.
- Part 4: VNI of the data centre {ag_vni}, L3VNI {ag_l3}; VPN RT {rt_t}.

**Instructions.**

- The parts are **independent**: do them in any order. A completed part gives all its points,
  whatever the state of the others.
- Save the FRR configuration (`write` in `vtysh`). The `ip` and `sysctl` commands are not saved: do
  not restart the machines.
- After an MTU change, OSPF takes several tens of seconds to restore its adjacencies; a BGP session
  that was waiting may stay blocked for several minutes (`clear bgp *` on both neighbours).

**Evaluation.** Each evaluation reads your answers, the state of BGP (EVPN, VPNv4), the kernel
tables, the MPLS and fragmentation counters, then sends `ping`s. It lasts about twenty seconds.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_stretch`, `solve_gateway`, `solve_fix` et `solve_aggregate` (onglet
*Appliquer une configuration*) appliquent la solution d'une seule partie et remplissent ses
formulaires. L'état `final` les applique toutes, attend {wait} s (les adjacences OSPF relancées par
le changement de MTU) puis remplit tous les formulaires : une évaluation lancée dès son retour donne
tous les points, bonus compris.

Les pannes du site `fix` : pas d'`ebgp-multihop` sur `fix_dc1`, pas de route-map de sortie EVPN sur
`fix_dc2`, `fix_dc2` n'annonce pas son interface de bouclage à `fix_pe2`, entrée MPLS désactivée sur
l'interface `{fix_if}` de `fix_p` (vers `fix_pe2`).
""": """
**For the instructor.** Each question ends with its solution for the values of this instance. The
states `solve_stretch`, `solve_gateway`, `solve_fix` and `solve_aggregate` (*Apply Configuration*
tab) apply the solution of a single part and fill its forms. The state `final` applies them all,
waits {wait} s (the OSPF adjacencies restarted by the MTU change) then fills every form: an
evaluation run as soon as it returns gives every point, bonus included.

The faults of the `fix` site: no `ebgp-multihop` on `fix_dc1`, no outbound EVPN route-map on
`fix_dc2`, `fix_dc2` does not announce its loopback interface to `fix_pe2`, MPLS input disabled on
the interface `{fix_if}` of `fix_p` (towards `fix_pe2`).
""",
    "Partie 1 — un VNI étendu au-dessus d'un L3VPN (site st)": "Part 1 — a VNI stretched over an L3VPN (site st)",
    "Étendre un VNI entre deux data centres": "Stretching a VNI between two data centres",
    """
Les VTEP `st_dc1` (AS 65101) et `st_dc2` (AS 65102) sont deux sites du L3VPN `{dci}` de l'opérateur :
`st_pe1`, `st_p`, `st_pe2`. Chacun annonce son interface de bouclage à son PE, et ces adresses se
joignent déjà à travers le VPN. Chaque VTEP a l'interface `vxlan` du VNI **{vni}** (sans
apprentissage) dans un pont avec `eth1`, vers son hôte (`st_h1`, `st_h2`, sous-réseau `{subnet}`)
(sections @@ref:vxlan-over-l3vpn@@ à @@ref:mtu@@).

1. Établissez une session EVPN entre `st_dc1` et `st_dc2`, entre leurs interfaces de bouclage, avec
   une politique d'entrée et de sortie qui laisse tout passer (une route-map `ALL` existe déjà).
   Vérifiez que `st_h1` joint `st_h2` ; regardez les RT des routes reçues.
2. Regardez les paquets sur le lien `st_l1` (`tcpdump -nei eth0 mpls` sur `st_p`) : combien de labels,
   quels en-têtes ?
3. Faites passer les paquets de 1500 octets des hôtes (`ping -M do -s 1472`) **sans fragmentation**,
   sans changer la MTU des hôtes.
""": """
The VTEPs `st_dc1` (AS 65101) and `st_dc2` (AS 65102) are two sites of the operator's L3VPN `{dci}`:
`st_pe1`, `st_p`, `st_pe2`. Each one announces its loopback interface to its PE, and these addresses
already reach each other through the VPN. Each VTEP has the `vxlan` interface of the VNI **{vni}**
(without learning) in a bridge with `eth1`, towards its host (`st_h1`, `st_h2`, subnet `{subnet}`)
(sections @@ref:vxlan-over-l3vpn@@ to @@ref:mtu@@).

1. Establish an EVPN session between `st_dc1` and `st_dc2`, between their loopback interfaces, with
   an inbound and outbound policy that lets everything through (a route-map `ALL` already exists).
   Check that `st_h1` reaches `st_h2`; look at the RTs of the routes received.
2. Look at the packets on the link `st_l1` (`tcpdump -nei eth0 mpls` on `st_p`): how many labels,
   which headers?
3. Get the 1500-byte packets of the hosts (`ping -M do -s 1472`) through **without fragmentation**,
   without changing the MTU of the hosts.
""",
    """
**Indice 1.** Le modèle complet de la session est dans la section @@ref:ebgp-evpn@@, avec les trois points à régler. Les
tailles à prévoir sur chaque lien et les commandes de mesure sont dans la section @@ref:mtu@@. Les adresses
de bouclage sont sur la ligne `st_lo` du plan d'adressage.
""": """
**Hint 1.** The complete model of the session is in section @@ref:ebgp-evpn@@, with the three points to settle. The
sizes to allow on each link and the commands to measure them are in section @@ref:mtu@@. The loopback
addresses are on the line `st_lo` of the addressing plan.
""",
    """
**Indice 2.**

- `show bgp l2vpn evpn summary` sur les **deux** VTEP : `Active`, vérifiez `ebgp-multihop` et
  `update-source lo` des deux côtés ; `(Policy)`, il manque une route-map. Une session qui reste `Active`,
  `Idle` ou `OpenSent` alors que tout y est attend plusieurs minutes : `clear bgp *` sur les deux.
- Session établie mais aucune route de type 3 de l'autre VTEP : il lui manque `advertise-all-vni`.
- `Frag needed and DF set` : le lien du VTEP est trop petit. Le `ping` passe, mais `IpFragCreates` augmente
  sur un PE : c'est l'un de ses deux liens. Un lien du cœur changé d'un seul côté coupe tout : OSPF reste en
  `Exchange` (`show ip ospf neighbor`). Changez les deux bouts, puis attendez jusqu'à une minute.
- Après un échec, l'hôte garde la petite MTU dix minutes (`ip route get {h2}`). Si `ip route flush cache`
  répond `Read-only file system`, faites `ip link set eth0 down` puis `up` sur l'hôte.
""": """
**Hint 2.**

- `show bgp l2vpn evpn summary` on **both** VTEPs: `Active`, check `ebgp-multihop` and `update-source lo` on
  both sides; `(Policy)`, a route-map is missing. A session that stays `Active`, `Idle` or `OpenSent`
  although everything is there waits for several minutes: `clear bgp *` on both.
- Session established but no type-3 route of the other VTEP: `advertise-all-vni` is missing on that one.
- `Frag needed and DF set`: the link of the VTEP is too small. The `ping` goes through, but `IpFragCreates`
  increases on a PE: it is one of its two links. A core link changed on one side only cuts everything:
  OSPF stays in `Exchange` (`show ip ospf neighbor`). Change both ends, then wait up to a minute.
- After a failure, the host keeps the small MTU for ten minutes (`ip route get {h2}`). If
  `ip route flush cache` answers `Read-only file system`, do `ip link set eth0 down` then `up` on the host.
""",
    """
**Indice 3.** Sur `st_dc1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Sur `st_dc2`, le même bloc avec les deux AS échangés ({as1} et {as2}) et `{lo1}` à la place de `{lo2}`.

Pour la MTU, sur `st_dc1` et sur `st_dc2` :

```
{dc}
```

puis sur `st_pe1`, `st_p` et `st_pe2` :

```
{core}
```
""": """
**Hint 3.** On `st_dc1`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{conf}
```

On `st_dc2`, the same block with the two ASes exchanged ({as1} and {as2}) and `{lo1}` in place of `{lo2}`.

For the MTU, on `st_dc1` and on `st_dc2`:

```
{dc}
```

then on `st_pe1`, `st_p` and `st_pe2`:

```
{core}
```
""",
    """
**Solution.**

{solution}

Les deux VTEP exportent des RT automatiques différentes (`65101:{vni}`, `65102:{vni}`) ; FRR importe
tout de même les routes (il ne compare que le VNI). Sur `st_l1`, un paquet porte deux labels (LDP puis
VPN), puis l'en-tête IP des VTEP, UDP 4789, VXLAN et la trame de l'hôte : 58 octets de plus que le
paquet de l'hôte. Avec la MTU du cœur seule à 1500, `st_pe1` fragmente les paquets VXLAN ; avec celle
des VTEP, ils répondent par un ICMP *fragmentation needed*.

Évaluation : `st_session` (4 : session EVPN établie, avec politique), `st_routes` (4 : chaque VTEP a
la route de type 3 de l'autre et l'adresse MAC de l'hôte distant en type 2), `st_ping` (4), `st_mpls`
(2 : `st_p` reçoit des paquets étiquetés pendant le ping), `st_mtu` (6 : ping de 1500 octets avec DF,
sans fragment créé par `st_pe1` ni `st_pe2`) ; `st_q_labels`, `st_q_overhead`, `st_q_rt` (1 chacun) ;
pour l'enseignant seulement : `st_q_import`, `st_q_core`, `st_q_policy` (1 chacun).
""": """
**Solution.**

{solution}

The two VTEPs export different automatic RTs (`65101:{vni}`, `65102:{vni}`); FRR imports the routes
all the same (it only compares the VNI). On `st_l1`, a packet carries two labels (LDP then VPN), then
the IP header of the VTEPs, UDP 4789, VXLAN and the host's frame: 58 bytes more than the host's
packet. With only the core MTU at 1500, `st_pe1` fragments the VXLAN packets; with that of the VTEPs
at 1500, the VTEPs answer with an ICMP *fragmentation needed*.

Evaluation: `st_session` (4: EVPN session established, with policy), `st_routes` (4: each VTEP has
the type-3 route of the other and the MAC address of the remote host as type 2), `st_ping` (4),
`st_mpls` (2: `st_p` receives labelled packets during the ping), `st_mtu` (6: 1500-byte ping with
DF, without any fragment created by `st_pe1` or `st_pe2`); `st_q_labels`, `st_q_overhead`, `st_q_rt`
(1 each); for the instructor only: `st_q_import`, `st_q_core`, `st_q_policy` (1 each).
""",
    "Observations sur le site st": "Observations on the st site",
    """
- nombre de labels des paquets de `st_h1` vers `st_h2` sur le lien `st_l1` : @@{labels:[0-9]+}@@
- octets ajoutés sur ce lien au paquet IP de `st_h1` (VXLAN et labels) : @@{overhead:[0-9]+}@@
- route target des routes EVPN du VNI que `st_dc1` reçoit de `st_dc2` : @@{rt:[0-9: ]+}@@
- `st_dc1` importe ces routes parce que :
  @@{import:>FRR ne compare que le VNI d'une RT automatique>>>vni|les RT sont égales>>>equal|le RD est le même>>>rd|toute route EVPN reçue est importée>>>all}@@
- ce que `st_p` sait du VNI étendu :
  @@{core:>rien : il commute des labels vers le PE de sortie>>>none|il connaît le VNI par EVPN>>>evpn|il apprend les adresses MAC>>>mac|il connaît les adresses des VTEP>>>vtep}@@
- sans route-map sur la session EVPN, les deux VTEP :
  @@{policy:>établissent la session mais n'échangent rien>>>nothing|n'établissent pas la session>>>down|échangent tout>>>all|n'échangent que les routes de type 3>>>type3}@@
""": """
- number of labels of the packets from `st_h1` to `st_h2` on the link `st_l1`: @@{labels:[0-9]+}@@
- bytes added on this link to the IP packet of `st_h1` (VXLAN and labels): @@{overhead:[0-9]+}@@
- route target of the EVPN routes of the VNI that `st_dc1` receives from `st_dc2`: @@{rt:[0-9: ]+}@@
- `st_dc1` imports these routes because:
  @@{import:>FRR only compares the VNI of an automatic RT>>>vni|the RTs are equal>>>equal|the RD is the same>>>rd|every EVPN route received is imported>>>all}@@
- what `st_p` knows about the stretched VNI:
  @@{core:>nothing: it switches labels towards the egress PE>>>none|it knows the VNI through EVPN>>>evpn|it learns the MAC addresses>>>mac|it knows the addresses of the VTEPs>>>vtep}@@
- without a route-map on the EVPN session, the two VTEPs:
  @@{policy:>establish the session but exchange nothing>>>nothing|do not establish the session>>>down|exchange everything>>>all|only exchange the type-3 routes>>>type3}@@
""",
    """
**Indice 1.**

- Labels et octets ajoutés : `tcpdump -nei eth0 mpls` sur `st_p`, et le schéma des en-têtes de la section
  @@ref:vxlan-over-l3vpn@@ ; la première ligne de la liste qui le suit parle du cœur.
- Route target : `show bgp l2vpn evpn` sur `st_dc1`. Pourquoi ces routes sont importées, et l'effet d'une
  politique absente : section @@ref:ebgp-evpn@@.
""": """
**Hint 1.**

- Labels and bytes added: `tcpdump -nei eth0 mpls` on `st_p`, and the diagram of the headers of section
  @@ref:vxlan-over-l3vpn@@; the first line of the list that follows it speaks of the core.
- Route target: `show bgp l2vpn evpn` on `st_dc1`. Why these routes are imported, and the effect of a
  missing policy: section @@ref:ebgp-evpn@@.
""",
    """
**Indice 2.**

- Lisez un paquet qui **part** de `st_h1` (`echo request`) : dans l'autre sens, `st_p` a déjà retiré un
  label. Chaque label a sa parenthèse, `(label …, ttl 63)`.
- Octets ajoutés : tout ce qui est entre l'en-tête Ethernet du lien et le paquet IP de `st_h1`, y compris
  l'en-tête Ethernet de la trame de l'hôte.
- `st_dc1` montre aussi ses propres routes : prenez la RT sous le *Route Distinguisher* de `st_dc2`.
  Comparez-la ensuite, morceau par morceau, avec celle des routes de `st_dc1`.
- Pour la politique, demandez-vous ce que disent `Up/Down` et `State/PfxRcd` dans le résumé de la session
  tant que la route-map manque.
""": """
**Hint 2.**

- Read a packet that **leaves** `st_h1` (`echo request`): in the other direction, `st_p` has already removed
  one label. Each label has its own parenthesis, `(label …, ttl 63)`.
- Bytes added: all that is between the Ethernet header of the link and the IP packet of `st_h1`, including
  the Ethernet header of the frame of the host.
- `st_dc1` also shows its own routes: take the RT under the *Route Distinguisher* of `st_dc2`. Then compare
  it, piece by piece, with that of the routes of `st_dc1`.
- For the policy, ask yourself what `Up/Down` and `State/PfxRcd` say in the summary of the session as long
  as the route-map is missing.
""",
    """
**Indice 3.** Sur `st_h1`, `ping st_h2` ; en même temps, sur `st_p` :

```
tcpdump -nei eth0 mpls
```

Un paquet y prend deux lignes. Prenez celui dont la seconde dit `{h1} > {h2}`, et sur sa première ligne
comptez les mots `label`. Octets ajoutés : le premier `length` de la première ligne (la trame du lien) moins
le premier `length` de la seconde (la trame de l'hôte) ; chacun compte un en-tête Ethernet, qui s'annule.

Sur `st_dc1`, la valeur qui suit `RT:` sous une route dont le *Next Hop* est `{lo2}` :

```
vtysh -c "show bgp l2vpn evpn"
```
""": """
**Hint 3.** On `st_h1`, `ping st_h2`; at the same time, on `st_p`:

```
tcpdump -nei eth0 mpls
```

A packet takes two lines there. Take the one whose second line says `{h1} > {h2}`, and on its first line
count the words `label`. Bytes added: the first `length` of the first line (the frame of the link) minus the
first `length` of the second (the frame of the host); each counts one Ethernet header, which cancels out.

On `st_dc1`, the value that follows `RT:` under a route whose *Next Hop* is `{lo2}`:

```
vtysh -c "show bgp l2vpn evpn"
```
""",
    """
**Solution.** **2** ; **58** ; **`{rt}`** ; FRR ne compare que le VNI d'une RT automatique ; rien ;
ils établissent la session mais n'échangent rien (RFC 8212).

Évaluation : `st_q_labels`, `st_q_overhead`, `st_q_rt` (1 chacun) ; pour l'enseignant seulement :
`st_q_import`, `st_q_core`, `st_q_policy` (1 chacun).
""": """
**Solution.** **2**; **58**; **`{rt}`**; FRR only compares the VNI of an automatic RT; nothing; they
establish the session but exchange nothing (RFC 8212).

Evaluation: `st_q_labels`, `st_q_overhead`, `st_q_rt` (1 each); for the instructor only:
`st_q_import`, `st_q_core`, `st_q_policy` (1 each).
""",
    "session EVPN entre les VTEP": "EVPN session between the VTEPs",
    "routes de type 3 et 2 échangées": "type-3 and type-2 routes exchanged",
    "st_h1 joint st_h2": "st_h1 reaches st_h2",
    "trafic étiqueté dans le cœur": "labelled traffic in the core",
    "paquets de 1500 octets sans fragmentation": "1500-byte packets without fragmentation",
    "labels dans le cœur": "labels in the core",
    "surcoût VXLAN et MPLS": "VXLAN and MPLS overhead",
    "RT automatique de st_dc2": "automatic RT of st_dc2",
    "import des RT automatiques": "import of the automatic RTs",
    "ce que sait le cœur": "what the core knows",
    "RFC 8212": "RFC 8212",
    "Partie 2 — une passerelle EVPN ↔ L3VPN (site gw)": "Part 2 — an EVPN ↔ L3VPN gateway (site gw)",
    "Relier la VRF du data centre au VPN de l'opérateur": "Connecting the VRF of the data centre to the operator's VPN",
    """
Dans le data centre, `gw_leaf` route le sous-réseau `{dc}` de `gw_h1` en IRB symétrique (VRF `{vrf}`,
L3VNI **{l3}**) et l'annonce en type 5 à `gw_border`, son voisin EVPN. `gw_border` est aussi un **PE**
de l'opérateur : OSPF et LDP fonctionnent avec `gw_p` et `gw_pe`, et il a la VRF `{vrf}` avec le même
L3VNI. `gw_pe` a la VRF `{vrf}` du site distant (sous-réseau `{remote}`, hôte `gw_h2`), avec la RT
**{rt_t}**, et attend une session VPNv4 de `gw_border` (section @@ref:gateway@@).

1. Sur `gw_border`, établissez la session VPNv4 avec `gw_pe` (entre interfaces de bouclage).
2. Toujours sur `gw_border`, dans l'instance BGP de la VRF `{vrf}` : exportez la VRF en VPNv4 (label,
   RD **{rd_b}**, RT {rt_t}), importez les routes VPNv4 de cette RT, et annoncez le contenu de la VRF
   en routes de type 5.
3. Vérifiez que `gw_h1` joint `gw_h2`. Regardez la table EVPN de `gw_leaf`, la table VPNv4 de
   `gw_pe`, la table de la VRF sur chacun des trois routeurs (`ip route show vrf {vrf}`), et les
   paquets sur `gw_u1` et `gw_l1`.
""": """
In the data centre, `gw_leaf` routes the subnet `{dc}` of `gw_h1` in symmetric IRB (VRF `{vrf}`,
L3VNI **{l3}**) and advertises it as type 5 to `gw_border`, its EVPN neighbour. `gw_border` is also a
**PE** of the operator: OSPF and LDP are running with `gw_p` and `gw_pe`, and it has the VRF `{vrf}`
with the same L3VNI. `gw_pe` has the VRF `{vrf}` of the remote site (subnet `{remote}`, host
`gw_h2`), with the RT **{rt_t}**, and expects a VPNv4 session from `gw_border` (section
@@ref:gateway@@).

1. On `gw_border`, establish the VPNv4 session with `gw_pe` (between loopback interfaces).
2. Still on `gw_border`, in the BGP instance of the VRF `{vrf}`: export the VRF as VPNv4 (label,
   RD **{rd_b}**, RT {rt_t}), import the VPNv4 routes of this RT, and advertise the content of the
   VRF as type-5 routes.
3. Check that `gw_h1` reaches `gw_h2`. Look at the EVPN table of `gw_leaf`, the VPNv4 table of
   `gw_pe`, the table of the VRF on each of the three routers (`ip route show vrf {vrf}`), and the
   packets on `gw_u1` and `gw_l1`.
""",
    """
**Indice 1.** Le modèle de l'instance BGP de la VRF et le tableau des commandes de vérification sont dans la section
@@ref:gateway@@. La session VPNv4 s'écrit comme la session EVPN déjà présente sur `gw_border` (`show
running-config`), dans une autre famille d'adresses.
""": """
**Hint 1.** The model of the BGP instance of the VRF and the table of the commands to check it are in section
@@ref:gateway@@. The VPNv4 session is written like the EVPN session already present on `gw_border` (`show
running-config`), in another address family.
""",
    """
**Indice 2.**

- `show bgp ipv4 vpn summary` sur `gw_border` : `No BGP neighbors found` tant que le voisin n'est pas activé
  dans `address-family ipv4 vpn` ; un nombre dans `State/PfxRcd` une fois la session établie.
- Vérifiez un sens après l'autre : le sous-réseau distant dans `ip route show vrf {vrf}` de `gw_border`
  (`encap mpls`), puis dans celle de `gw_leaf` ; le sous-réseau du data centre dans celle de `gw_pe`.
- `gw_h1` reçoit `Destination Net Unreachable` de sa passerelle alors que `gw_border` a la route : elle
  n'est pas annoncée en EVPN. La commande se met dans la famille `l2vpn evpn` de l'instance **de la VRF**.
- Pas de `redistribute` ici : les routes à exporter viennent d'EVPN.
""": """
**Hint 2.**

- `show bgp ipv4 vpn summary` on `gw_border`: `No BGP neighbors found` as long as the neighbour is not
  activated in `address-family ipv4 vpn`; a number in `State/PfxRcd` once the session is established.
- Check one direction after the other: the remote subnet in `ip route show vrf {vrf}` of `gw_border`
  (`encap mpls`), then in that of `gw_leaf`; the subnet of the data centre in that of `gw_pe`.
- `gw_h1` gets `Destination Net Unreachable` from its gateway although `gw_border` has the route: it is not
  announced in EVPN. The command goes in the family `l2vpn evpn` of the instance **of the VRF**.
- No `redistribute` here: the routes to export come from EVPN.
""",
    """
**Indice 3.** Sur `gw_border`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```
""": """
**Hint 3.** On `gw_border`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{conf}
```
""",
    """
**Solution.**

{solution}

`gw_leaf` reçoit le sous-réseau distant en type 5, avec `gw_border` comme prochain saut et le L3VNI ;
`gw_pe` reçoit en VPNv4 le sous-réseau du data centre (et les /32 des hôtes connus), avec `gw_border`
comme prochain saut et le label VPN de la VRF. Sur `gw_u1`, les paquets sont en VXLAN (VNI {l3}) ;
sur `gw_l1`, ils portent deux labels.

Évaluation : `gw_vpnv4` (4 : session VPNv4 établie), `gw_to_vpn` (5 : `gw_pe` a le sous-réseau du data
centre en VPNv4 par `gw_border`, et sa route dans la VRF avec deux labels), `gw_to_evpn` (5 :
`gw_leaf` a le sous-réseau distant en type 5 par `gw_border`, et sa route dans la VRF vers
`gw_border`), `gw_border_routes` (2 : sur `gw_border`, la route du site distant avec deux labels),
`gw_ping` (6), `gw_mpls` (2 : `gw_p` reçoit des paquets étiquetés pendant le ping) ; `gw_q_labels`,
`gw_q_vni` (1 chacun) ; pour l'enseignant seulement : `gw_q_reoriginate`, `gw_q_core` (1 chacun).
""": """
**Solution.**

{solution}

`gw_leaf` receives the remote subnet as type 5, with `gw_border` as next hop and the L3VNI; `gw_pe`
receives as VPNv4 the subnet of the data centre (and the /32s of the known hosts), with `gw_border`
as next hop and the VPN label of the VRF. On `gw_u1`, the packets are in VXLAN (VNI {l3}); on
`gw_l1`, they carry two labels.

Evaluation: `gw_vpnv4` (4: VPNv4 session established), `gw_to_vpn` (5: `gw_pe` has the subnet of the
data centre as VPNv4 through `gw_border`, and its route in the VRF with two labels), `gw_to_evpn` (5:
`gw_leaf` has the remote subnet as type 5 through `gw_border`, and its route in the VRF towards
`gw_border`), `gw_border_routes` (2: on `gw_border`, the route of the remote site with two labels),
`gw_ping` (6), `gw_mpls` (2: `gw_p` receives labelled packets during the ping); `gw_q_labels`,
`gw_q_vni` (1 each); for the instructor only: `gw_q_reoriginate`, `gw_q_core` (1 each).
""",
    "Ce que fait la passerelle": "What the gateway does",
    """
- nombre de labels des paquets de `gw_h1` vers `gw_h2` sur le lien `gw_l1` : @@{labels:[0-9]+}@@
- VNI des paquets VXLAN de `gw_h1` vers `gw_h2` sur le lien `gw_u1` : @@{vni:[0-9]+}@@
- `gw_border` reçoit en VPNv4 la route du site distant ; il annonce à `gw_leaf` :
  @@{reoriginate:>une route de type 5, avec sa propre adresse de VTEP comme prochain saut>>>type5_self|la route VPNv4 telle quelle>>>vpnv4|une route de type 5 avec gw_pe comme prochain saut>>>type5_pe|une route de type 2>>>type2}@@
- ce que `gw_p` sait des sous-réseaux du client :
  @@{core:>rien : il commute des labels vers les PE>>>none|il les apprend par OSPF>>>ospf|il les apprend en EVPN>>>evpn|il les apprend en VPNv4>>>vpnv4}@@
""": """
- number of labels of the packets from `gw_h1` to `gw_h2` on the link `gw_l1`: @@{labels:[0-9]+}@@
- VNI of the VXLAN packets from `gw_h1` to `gw_h2` on the link `gw_u1`: @@{vni:[0-9]+}@@
- `gw_border` receives the route of the remote site as VPNv4; it advertises to `gw_leaf`:
  @@{reoriginate:>a type-5 route, with its own VTEP address as next hop>>>type5_self|the VPNv4 route as it is>>>vpnv4|a type-5 route with gw_pe as next hop>>>type5_pe|a type-2 route>>>type2}@@
- what `gw_p` knows about the subnets of the customer:
  @@{core:>nothing: it switches labels towards the PEs>>>none|it learns them through OSPF>>>ospf|it learns them through EVPN>>>evpn|it learns them through VPNv4>>>vpnv4}@@
""",
    """
**Indice 1.**

- Labels : `tcpdump -nei eth0 mpls` sur `gw_p` ; VNI : `tcpdump -nei eth0 udp port 4789` sur `gw_border`.
- Ce que reçoit `gw_leaf` : `show bgp l2vpn evpn route type prefix` sur `gw_leaf`, et la section
  @@ref:gateway@@.
- Ce que sait `gw_p` : ses tables, `ip route` et `ip -f mpls route`.
""": """
**Hint 1.**

- Labels: `tcpdump -nei eth0 mpls` on `gw_p`; VNI: `tcpdump -nei eth0 udp port 4789` on `gw_border`.
- What `gw_leaf` receives: `show bgp l2vpn evpn route type prefix` on `gw_leaf`, and section
  @@ref:gateway@@.
- What `gw_p` knows: its tables, `ip route` and `ip -f mpls route`.
""",
    """
**Indice 2.**

- Lisez les demandes de `gw_h1` (`echo request`) : dans l'autre sens, `gw_p` a déjà retiré un label.
- Le data centre a deux VNI. Ici, le paquet est **routé** d'un sous-réseau à un autre : la section
  @@ref:reminders@@ dit lequel sert alors, et `tcpdump` le confirme.
- Pour la route annoncée à `gw_leaf`, lisez deux choses : le chiffre entre les premiers crochets du préfixe,
  et l'adresse de *Next Hop*, à chercher dans la ligne `gw_lo` du plan d'adressage.
""": """
**Hint 2.**

- Read the requests of `gw_h1` (`echo request`): in the other direction, `gw_p` has already removed one
  label.
- The data centre has two VNIs. Here, the packet is **routed** from one subnet to another: section
  @@ref:reminders@@ says which one is then used, and `tcpdump` confirms it.
- For the route announced to `gw_leaf`, read two things: the figure between the first brackets of the
  prefix, and the *Next Hop* address, to look for in the line `gw_lo` of the addressing plan.
""",
    """
**Indice 3.** Pendant un `ping gw_h2` lancé depuis `gw_h1`, sur `gw_p`, comptez les mots `label` d'une ligne
`{h1} > {h2}` :

```
tcpdump -nei eth0 mpls
```

et sur `gw_border`, lisez le nombre qui suit `vni` :

```
tcpdump -nei eth0 udp port 4789
```

Sur `gw_leaf`, la route de `{remote}` et son *Next Hop* :

```
vtysh -c "show bgp l2vpn evpn route type prefix"
```

Sur `gw_p`, cherchez `{dc}` et `{remote}` :

```
ip route
```
""": """
**Hint 3.** During a `ping gw_h2` run from `gw_h1`, on `gw_p`, count the words `label` of a line `{h1} > {h2}`:

```
tcpdump -nei eth0 mpls
```

and on `gw_border`, read the number that follows `vni`:

```
tcpdump -nei eth0 udp port 4789
```

On `gw_leaf`, the route of `{remote}` and its *Next Hop*:

```
vtysh -c "show bgp l2vpn evpn route type prefix"
```

On `gw_p`, look for `{dc}` and `{remote}`:

```
ip route
```
""",
    """
**Solution.** **2** ; **{l3}** (le L3VNI) ; une route de type 5, avec sa propre adresse de VTEP comme
prochain saut ; rien.

Évaluation : `gw_q_labels`, `gw_q_vni` (1 chacun) ; pour l'enseignant seulement : `gw_q_reoriginate`,
`gw_q_core` (1 chacun).
""": """
**Solution.** **2**; **{l3}** (the L3VNI); a type-5 route, with its own VTEP address as next hop;
nothing.

Evaluation: `gw_q_labels`, `gw_q_vni` (1 each); for the instructor only: `gw_q_reoriginate`,
`gw_q_core` (1 each).
""",
    "session VPNv4 de la passerelle": "VPNv4 session of the gateway",
    "routes du data centre exportées en VPNv4": "routes of the data centre exported as VPNv4",
    "route du site distant ré-originée en type 5": "route of the remote site re-originated as type 5",
    "route du site distant étiquetée sur la passerelle": "route of the remote site labelled on the gateway",
    "gw_h1 joint gw_h2": "gw_h1 reaches gw_h2",
    "VNI dans le data centre": "VNI in the data centre",
    "ré-origination": "re-origination",
    "Partie 3 — dépannage (site fix)": "Part 3 — troubleshooting (site fix)",
    "Une interconnexion en panne": "A broken interconnection",
    """
Le site `fix` reproduit le site 1, une fois la session EVPN configurée : les VTEP `fix_dc1` (AS
65101) et `fix_dc2` (AS 65102), le L3VPN `{dci}` (`fix_pe1`, `fix_p`, `fix_pe2`), le VNI **{vni}** entre
`fix_h1` et `fix_h2` (sous-réseau `{subnet}`). Les MTU sont restées à 1500, ce qui suffit pour des
`ping` ordinaires. Pourtant `fix_h1` ne joint pas `fix_h2` : **quatre pannes** ont été glissées, côté
data centres et côté opérateur (section @@ref:debug@@).

Trouvez et corrigez chaque panne sans tout reconfigurer : vérifiez de bas en haut, des interfaces
de bouclage des VTEP jusqu'aux routes EVPN.
""": """
The `fix` site reproduces site 1, once the EVPN session is configured: the VTEPs `fix_dc1` (AS
65101) and `fix_dc2` (AS 65102), the L3VPN `{dci}` (`fix_pe1`, `fix_p`, `fix_pe2`), the VNI **{vni}**
between `fix_h1` and `fix_h2` (subnet `{subnet}`). The MTUs have stayed at 1500, which is enough for
ordinary `ping`s. Yet `fix_h1` does not reach `fix_h2`: **four faults** have been slipped in, on the
data centre side and on the operator side (section @@ref:debug@@).

Find and fix each fault without reconfiguring everything: check from the bottom up, from the
loopback interfaces of the VTEPs up to the EVPN routes.
""",
    """
**Indice 1.** La liste de la section @@ref:debug@@ donne l'ordre des vérifications et leurs commandes. Une configuration
saine de la session : le modèle de la section @@ref:ebgp-evpn@@ ; celle des sites voisins : `show
running-config` sur `st_dc1` et `st_dc2`, qui annoncent bien leur interface de bouclage.
""": """
**Hint 1.** The list of section @@ref:debug@@ gives the order of the checks and their commands. A healthy configuration
of the session: the model of section @@ref:ebgp-evpn@@; that of the neighbouring sites: `show
running-config` on `st_dc1` and `st_dc2`, which do announce their loopback interface.
""",
    """
**Indice 2.** Commencez par le cœur : tant qu'il perd des paquets, même les routes échangées par les PE se perdent.

- `sysctl net.mpls.conf | grep input` sur `fix_p` : ses deux interfaces du cœur doivent être à 1.
- `ip route` sur `fix_dc1` et sur `fix_dc2` : chacun doit avoir l'interface de bouclage de l'autre. Sinon,
  `show running-config` sur celui qui n'est **pas** connu : que dit-il à son PE ?
- `show running-config` des deux VTEP côte à côte : pour la session EVPN, les mêmes lignes `neighbor`
  doivent être des deux côtés, dans les deux sens.
- Une session qui reste `Idle` ou `OpenSent` après la correction : `clear bgp *` sur les **deux** VTEP.
""": """
**Hint 2.** Begin with the core: as long as it loses packets, even the routes exchanged by the PEs are lost.

- `sysctl net.mpls.conf | grep input` on `fix_p`: its two core interfaces must be at 1.
- `ip route` on `fix_dc1` and on `fix_dc2`: each must have the loopback interface of the other. If not,
  `show running-config` on the one that is **not** known: what does it tell its PE?
- `show running-config` of the two VTEPs side by side: for the EVPN session, the same `neighbor` lines must
  be on both sides, in both directions.
- A session that stays `Idle` or `OpenSent` after the fix: `clear bgp *` on **both** VTEPs.
""",
    """
**Indice 3.** Sur `fix_p` :

```
{p}
```

Sur `fix_dc1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{dc1}
```

Sur `fix_dc2`, de la même façon :

```
{dc2}
```

Quelques secondes plus tard, sur `fix_dc1` **et** sur `fix_dc2` :

```
vtysh -c "clear bgp *"
```
""": """
**Hint 3.** On `fix_p`:

```
{p}
```

On `fix_dc1`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{dc1}
```

On `fix_dc2`, in the same way:

```
{dc2}
```

A few seconds later, on `fix_dc1` **and** on `fix_dc2`:

```
vtysh -c "clear bgp *"
```
""",
    """
**Solution.**

{solution}

puis `clear bgp *` sur les **deux** VTEP (la session peut sinon rester bloquée plusieurs minutes).

Évaluation : `fix_multihop` (3 : `ebgp-multihop` sur `fix_dc1`), `fix_policy` (3 : route-map de sortie
EVPN sur `fix_dc2`), `fix_loopback` (3 : `fix_dc1` a une route vers l'interface de bouclage de
`fix_dc2`), `fix_mpls_input` (3 : entrée MPLS de `{fix_if}` sur `fix_p`), `fix_session` (2 : session
EVPN établie, avec politique), `fix_ping` (4) ; pour l'enseignant seulement : `fix_q_multihop`,
`fix_q_input` (1 chacun).
""": """
**Solution.**

{solution}

then `clear bgp *` on **both** VTEPs (otherwise the session may stay blocked for several minutes).

Evaluation: `fix_multihop` (3: `ebgp-multihop` on `fix_dc1`), `fix_policy` (3: outbound EVPN
route-map on `fix_dc2`), `fix_loopback` (3: `fix_dc1` has a route to the loopback interface of
`fix_dc2`), `fix_mpls_input` (3: MPLS input of `{fix_if}` on `fix_p`), `fix_session` (2: EVPN
session established, with policy), `fix_ping` (4); for the instructor only: `fix_q_multihop`,
`fix_q_input` (1 each).
""",
    "Ce que montraient les pannes": "What the faults showed",
    """
- sans `ebgp-multihop`, `fix_dc1` :
  @@{multihop:>refuse un voisin eBGP qui n'est pas directement connecté>>>connected|établit la session sans échanger de routes>>>policy|établit la session normalement>>>ok|attend une session iBGP>>>ibgp}@@
- les paquets étiquetés reçus par `fix_p` sur l'interface dont l'entrée MPLS est désactivée sont :
  @@{input:>comptés en réception puis jetés>>>dropped|routés sans leurs labels>>>popped|renvoyés au PE>>>returned|rejetés avec un ICMP>>>icmp}@@
""": """
- without `ebgp-multihop`, `fix_dc1`:
  @@{multihop:>refuses an eBGP neighbour that is not directly connected>>>connected|establishes the session without exchanging routes>>>policy|establishes the session normally>>>ok|waits for an iBGP session>>>ibgp}@@
- the labelled packets received by `fix_p` on the interface whose MPLS input is disabled are:
  @@{input:>counted as received then dropped>>>dropped|routed without their labels>>>popped|sent back to the PE>>>returned|rejected with an ICMP message>>>icmp}@@
""",
    """
**Indice 1.** Le rôle d'`ebgp-multihop` est le premier des trois points de la section @@ref:ebgp-evpn@@. Le sort des
paquets étiquetés se lit dans les compteurs MPLS de `fix_p`, dont la commande est au point 2 de la section
@@ref:debug@@.
""": """
**Hint 1.** The role of `ebgp-multihop` is the first of the three points of section @@ref:ebgp-evpn@@. What becomes of
the labelled packets is read in the MPLS counters of `fix_p`, whose command is in point 2 of section
@@ref:debug@@.
""",
    """
**Indice 2.**

- Sur `fix_dc1`, `show bgp neighbors` dit pour chaque voisin : `External BGP neighbor may be up to … hops
  away`. Comparez le nombre pour le PE, qui n'a pas l'option, et pour `fix_dc2` une fois réparé ; puis
  demandez-vous où se trouve `fix_dc2`.
- Sur `fix_p`, regardez les compteurs de l'interface deux fois, avant et après quelques paquets : quelles
  colonnes de la ligne `RX` ont augmenté ?
- Un ICMP ou un paquet renvoyé se verrait dans `tcpdump` sur cette même interface.
""": """
**Hint 2.**

- On `fix_dc1`, `show bgp neighbors` says for each neighbour: `External BGP neighbor may be up to … hops
  away`. Compare the number for the PE, which does not have the option, and for `fix_dc2` once repaired; then
  ask yourself where `fix_dc2` is.
- On `fix_p`, look at the counters of the interface twice, before and after a few packets: which columns of
  the `RX` line have increased?
- An ICMP message or a packet sent back would be seen in `tcpdump` on this same interface.
""",
    """
**Indice 3.** Une fois le site réparé, remettez la panne un instant sur `fix_p` :

```
sysctl -w net.mpls.conf.{dev}.input=0
ip stats show dev {dev} group afstats subgroup mpls
```

Sur `fix_dc1`, envoyez cinq paquets, dont les réponses arrivent étiquetées par cette interface :

```
ping -c 5 -W 1 -I {dc1} {dc2}
```

Sur `fix_p`, relisez les compteurs, comparez, et réparez aussitôt :

```
ip stats show dev {dev} group afstats subgroup mpls
sysctl -w net.mpls.conf.{dev}.input=1
```

Pour `ebgp-multihop`, la phrase du cours suffit.
""": """
**Hint 3.** Once the site is repaired, put the fault back for a moment on `fix_p`:

```
sysctl -w net.mpls.conf.{dev}.input=0
ip stats show dev {dev} group afstats subgroup mpls
```

On `fix_dc1`, send five packets, whose replies arrive labelled through this interface:

```
ping -c 5 -W 1 -I {dc1} {dc2}
```

On `fix_p`, read the counters again, compare, and repair at once:

```
ip stats show dev {dev} group afstats subgroup mpls
sysctl -w net.mpls.conf.{dev}.input=1
```

For `ebgp-multihop`, the sentence of the course is enough.
""",
    """
**Solution.** Il refuse un voisin eBGP qui n'est pas directement connecté ; comptés en réception puis
jetés (`rx_dropped` des compteurs MPLS).

Évaluation, pour l'enseignant seulement : `fix_q_multihop`, `fix_q_input` (1 chacun).
""": """
**Solution.** It refuses an eBGP neighbour that is not directly connected; counted as received then
dropped (`rx_dropped` of the MPLS counters).

Evaluation, for the instructor only: `fix_q_multihop`, `fix_q_input` (1 each).
""",
    "ebgp-multihop sur fix_dc1": "ebgp-multihop on fix_dc1",
    "route-map de sortie EVPN sur fix_dc2": "outbound EVPN route-map on fix_dc2",
    "interface de bouclage de fix_dc2 annoncée": "loopback interface of fix_dc2 announced",
    "entrée MPLS de fix_p": "MPLS input of fix_p",
    "session EVPN établie": "EVPN session established",
    "fix_h1 joint fix_h2": "fix_h1 reaches fix_h2",
    "eBGP multihop": "eBGP multihop",
    "entrée MPLS désactivée": "MPLS input disabled",
    "Partie 4 — ce qui part vers le VPN (site ag, bonus)": "Part 4 — what goes to the VPN (site ag, bonus)",
    "Ne pas exporter les routes des hôtes (bonus)": "Not exporting the host routes (bonus)",
    """
Le site `ag` est une passerelle complète, comme le site 2 une fois résolu : `ag_h1` (data centre,
`{dc}`) joint `ag_h2` (site distant). Mais `ag_pe` reçoit en VPNv4, en plus du sous-réseau du data
centre, une route /32 par hôte connu de `ag_leaf` (section @@ref:leak@@).

1. Regardez la table VPNv4 de `ag_pe` après un `ping` de `ag_h1` vers sa passerelle.
2. Sur `ag_border`, n'exportez plus vers le VPN que les préfixes plus courts qu'un /32, sans toucher
   à `ag_leaf` ni à `ag_pe`. `ag_h1` doit toujours joindre `ag_h2`.
""": """
The `ag` site is a complete gateway, like site 2 once solved: `ag_h1` (data centre, `{dc}`) reaches
`ag_h2` (remote site). But `ag_pe` receives as VPNv4, in addition to the subnet of the data centre,
one /32 route per host known to `ag_leaf` (section @@ref:leak@@).

1. Look at the VPNv4 table of `ag_pe` after a `ping` from `ag_h1` to its gateway.
2. On `ag_border`, export to the VPN only the prefixes shorter than a /32, without touching
   `ag_leaf` or `ag_pe`. `ag_h1` must still reach `ag_h2`.
""",
    """
**Indice 1.** Le modèle est dans la section @@ref:leak@@ : une liste de préfixes, une route-map qui la lit, et la ligne
de l'instance BGP de la VRF qui l'applique à l'export. La vérification : `show bgp ipv4 vpn` sur `ag_pe`.
""": """
**Hint 1.** The model is in section @@ref:leak@@: a prefix list, a route-map that reads it, and the line of the BGP
instance of the VRF that applies it to the export. The check: `show bgp ipv4 vpn` on `ag_pe`.
""",
    """
**Indice 2.**

- La route /32 n'existe que si l'hôte vient de parler : faites `ping {gw}` depuis `ag_h1`, attendez
  quelques secondes, puis regardez `ag_pe`. Sans cela, le filtre semble marcher avant d'être écrit.
- Le sous-réseau `{dc}` a disparu lui aussi ? Une liste de préfixes refuse tout ce qu'elle ne cite pas : il
  faut une seconde ligne `permit`. Une route-map nommée mais pas encore créée donne le même effet.
- `ge 32` ne retient que les /32 ; `le 32` retient toutes les longueurs. L'ordre des `seq` compte.
""": """
**Hint 2.**

- The /32 route exists only if the host has just spoken: do `ping {gw}` from `ag_h1`, wait a few seconds,
  then look at `ag_pe`. Without this, the filter seems to work before it is written.
- The subnet `{dc}` has disappeared too? A prefix list refuses all that it does not mention: a second line,
  `permit`, is needed. A route-map that is named but not created yet has the same effect.
- `ge 32` keeps only the /32s; `le 32` keeps every length. The order of the `seq` numbers matters.
""",
    """
**Indice 3.** Sur `ag_border`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```
""": """
**Hint 3.** On `ag_border`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{conf}
```
""",
    """
**Solution.**

{solution}

Évaluation (bonus) : `ag_no_host` (4 : `ag_pe` a le sous-réseau du data centre par `ag_border`, et
aucune route /32 de ce sous-réseau, juste après un `ping` d'`ag_h1` vers sa passerelle), `ag_ping` (2 :
`ag_h1` joint `ag_h2`, les /32 filtrées).
""": """
**Solution.**

{solution}

Evaluation (bonus): `ag_no_host` (4: `ag_pe` has the subnet of the data centre through `ag_border`,
and no /32 route of this subnet, just after a `ping` from `ag_h1` to its gateway), `ag_ping` (2:
`ag_h1` reaches `ag_h2`, the /32s filtered).
""",
    "le sous-réseau du data centre, sans les routes des hôtes": "the subnet of the data centre, without the host routes",
    "ag_h1 joint ag_h2": "ag_h1 reaches ag_h2",
}}
