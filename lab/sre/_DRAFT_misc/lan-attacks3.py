"""IPv6 LAN attacks and defences: the attacks of a local IPv6 network and the switch-side defences.
English first, the French in ``_TRANSLATIONS['fr']``.

The IPv6 companion of ``lan-attacks2.py`` (layer-2 / IPv4): the same model — each part an independent
site around a Linux bridge ``swN`` the student hardens, every attack capped and lab-contained, a
hidden ``probe`` grading behaviourally (the defence read on ``swN`` **and** the attack confirmed
blocked while legitimate traffic still works).  Helpers in ``lib/ipv6_lan.py``, the grader's raw
ICMPv6 sender in ``lib/ipv6_attack_probe.py``, the reading of RAs / DHCPv6 reused from ``lib/ipv6.py``;
the image is ``security13`` (base13 + the offensive tools, thc-ipv6 among them).

1. Rogue Router Advertisement (20): a forged RA (``fake_router6``) hijacks the default route and the
   SLAAC prefix.  Defence: RA guard — an nft bridge rule accepting RAs only from the router's port.
2. NDP spoofing (18): a forged Neighbour Advertisement (``parasite6``) poisons a victim's neighbour
   cache.  Defence: NDP inspection — an nft bridge rule binding each port's ND target address.
3. Rogue DHCPv6 (16): a rogue DHCPv6 server answers the clients.  Defence: DHCPv6 snooping — drop
   server messages (UDP 547) from any port but the real server's.
4. RA/prefix flood (16): a storm of RAs (``flood_router26``) fills the neighbour and route tables.
   Defence: an ICMPv6 RA rate limit on the bridge.
Bonus (6): MACsec between two hosts, so the switch carries only ciphertext and no L2 attack reaches.

States: ``initial``, ``solve_part1``..``solve_part4``, ``solve_bonus``, ``final``.  16 machines (4
hidden probes); every container has IPv6 (``ipv6 = True``).  Checked offline with ``audit.py``; the
live behaviour (the nft ICMPv6 bridge rules, radvd, the raw RA/NA frames) is verified on a test host.
"""
import random
from dataclasses import dataclass
from ipaddress import IPv6Interface, IPv6Network
from typing import Dict, List

from SRE import params
from SRE.lib_sre import (Data0, Grade0, NetScheme0, hint, info_subtitle, info_toc, instructor,
                         make_tr, no_tr, sre_state)
from ips import random_ipv6networks, random_mac_address
from state_helpers import set_radvd, set_slaac_client
import ipv6 as ipv6lib
import ipv6_lan as il
import switch_security as ss

default_language = "en"
tr = make_tr(default_language)

title = tr("IPv6 LAN attacks and defences", fr="Attaques et défenses sur un LAN IPv6")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
allow_user_states = True
export_kathara_project = True
eval_interval_without_exam_mode = 120
eval_before_exit = True
ipv6 = True

IMG = params.sre_docker_image("security13")
MAC_PREFIX = "02:53:52"
#: a documentation prefix (RFC 3849) the rogue RA announces: never one of the drawn prefixes
BOGUS_PREFIX = IPv6Network("2001:db8:bad::/64")
#: the base prefix of the RA flood (each forged RA a distinct child of it)
FLOOD_BASE = "2001:db8:f10"

MACHINES = [
    "sw1", "router1", "attacker1", "probe1",
    "sw2", "victim2", "server2", "attacker2", "spy2",
    "sw3", "server3", "rogue3", "client3",
    "sw4", "attacker4", "probe4",
]
HIDDEN = {"probe1", "spy2", "rogue3", "probe4"}
SWITCH_PORTS = {
    "sw1": ["eth0", "eth1", "eth2"],
    "sw2": ["eth0", "eth1", "eth2"],
    "sw3": ["eth0", "eth1", "eth2"],
    "sw4": ["eth0", "eth1"],
}
_TOPOLOGY = {
    "n1r": {"sw1": 0, "router1": 0},               # the router's port (RA guard trusts it)
    "n1a": {"sw1": 1, "attacker1": 0, "probe1": 0},  # the attacker's port + the grader's RA sender
    "n1v": {"sw1": 2, "probe1": 1},                # the victim's port (the grader reads here)
    "n2v": {"sw2": 0, "victim2": 0},
    "n2s": {"sw2": 1, "server2": 0},
    "n2a": {"sw2": 2, "attacker2": 0, "spy2": 0},  # the attacker's port + the hidden forger
    "n3s": {"sw3": 0, "server3": 0},
    "n3r": {"sw3": 1, "rogue3": 0},
    "n3c": {"sw3": 2, "client3": 0},
    "n4a": {"sw4": 0, "attacker4": 0, "probe4": 0},  # the flood sender
    "n4v": {"sw4": 1, "probe4": 1},                # where the grader counts the installed routes
}
#: machines whose bridge-facing MAC is fixed (an NDP binding, a forged NA, or the MACsec peer)
FIXED_MAC = {"victim2", "server2", "spy2"}
#: {machine: (prefix key, host part)} for the static global IPv6 address put on eth0 by `initial`
ADDR = {
    "router1": ("net1", 1),
    "victim2": ("net2", 0x11), "server2": ("net2", 1), "spy2": ("net2", 0x13),
    "server3": ("net3", 1), "rogue3": ("net3", 0x66),
}
DHCP_RANGE = (0x100, 0x150)
ROGUE_RANGE = (0x200, 0x210)


@dataclass(slots=True)
class Data(Data0):
    @classmethod
    def generate(cls):
        data = cls()
        nets = random_ipv6networks(masks=[64, 64, 64, 64], from_private_network=True)
        data.nets6.net1, data.nets6.net2, data.nets6.net3, data.nets6.mnet2 = nets
        for machine, (key, part) in ADDR.items():
            net = getattr(data.nets6, key)
            setattr(data.ips6, machine, IPv6Interface(f"{net.network_address + part}/{net.prefixlen}"))
        data.ips6.victim2_m = IPv6Interface(f"{data.nets6.mnet2.network_address + 1}/64")
        data.ips6.server2_m = IPv6Interface(f"{data.nets6.mnet2.network_address + 2}/64")
        keys = sorted(FIXED_MAC)
        macs = random_mac_address(prefix=MAC_PREFIX, n=len(keys))
        for key, mac in zip(keys, random.sample(macs, len(macs))):
            setattr(data.macs, key, mac)
        return data


def mac_text(mac) -> str:
    import bridging
    return bridging.normalize_mac(mac)


class NetScheme(NetScheme0):
    _machine_specs = {name: ({"image": IMG, "hidden": True} if name in HIDDEN
                             else {"image": IMG}) for name in MACHINES}
    _network_specs = {net: {} for net in _TOPOLOGY}

    @property
    def _topology(self):
        macs = self.data.macs
        topology = {}
        for net, machines in _TOPOLOGY.items():
            topology[net] = {}
            for machine, idx in machines.items():
                if machine in FIXED_MAC and idx == 0:
                    topology[net][machine] = (idx, getattr(macs, machine))
                else:
                    topology[net][machine] = idx
        return topology

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("IPv6 on the local link: NDP, SLAAC and DHCPv6"), tag="ndp")
            + tr("""
On an IPv6 link a host finds its neighbours and its router without ARP or (usually) a DHCP server:

- **Neighbour Discovery (NDP, ICMPv6)** replaces ARP.  To learn the MAC of a neighbour a host sends
  a **Neighbour Solicitation** (NS, type 135) and the owner answers a **Neighbour Advertisement**
  (NA, type 136) carrying its link-layer address; the pair goes into the neighbour cache
  (`ip -6 neigh`).  Like ARP, NDP has no authentication.
- **Router discovery / SLAAC**: a router sends **Router Advertisements** (RA, type 134) announcing
  itself as a default router and one or more **prefixes**; a host builds its own address in each
  prefix (SLAAC) and installs the default route.  A host asks with a **Router Solicitation** (RS,
  type 133).  `ip -6 route` shows the RA-learned default route (`proto ra`).
- **DHCPv6** (UDP 546/547, multicast `ff02::1:2`) can hand out addresses and options instead of, or
  beside, SLAAC; a **server** message (ADVERTISE, REPLY) comes from UDP source port **547**.

Every one of these can be forged by any machine on the link; the defences below live on the switch.
""")
            + info_subtitle(tr("Rogue Router Advertisements and RA guard"), tag="ra")
            + tr("""
A **rogue RA** is the IPv6 twin of a rogue DHCP server: a machine announces itself as a router (and
a prefix), and every host that accepts RAs takes it as a default gateway — a man in the middle, or
an outage.  `fake_router6` (of thc-ipv6) does it:

```
fake_router6 eth0 2001:db8:bad::/64        # cap it: timeout 5 fake_router6 ...
```

**Defence — RA guard.**  An RA must come only from the real router.  On a Linux bridge, an nft
rule in the **bridge** family drops RAs (ICMPv6 type 134 = `nd-router-advert`) on every port but the
router's:

```
nft add table bridge raguard
nft 'add chain bridge raguard forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge raguard forward iifname != "eth0" icmpv6 type nd-router-advert drop
```

(`eth0` is the switch port of the real router.)  The hosts then ignore any RA from elsewhere.
""")
            + info_subtitle(tr("NDP spoofing and NDP inspection"), tag="ndp-spoof")
            + tr("""
**NDP spoofing** is the IPv6 twin of ARP poisoning: an attacker sends forged Neighbour
Advertisements — "this address is at **my** MAC" — and the victim's neighbour cache is poisoned.
`parasite6` answers every solicitation.

**Defence — NDP inspection.**  The switch knows which IPv6 address belongs on each port and accepts
an NA on a port only when its **target address** is that port's address.  On a Linux bridge the
target is read from the ICMPv6 message by its offset in the network header:

```
nft add table bridge ndinspect
nft 'add chain bridge ndinspect forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge ndinspect forward icmpv6 type nd-neighbor-advert iifname "eth0" \\
    @nh,384,128 2001:db8::11 accept
nft add rule bridge ndinspect forward icmpv6 type nd-neighbor-advert drop
```

(`@nh,384,128` is the 128-bit ND target address: 40 bytes of IPv6 header + 8 bytes of ICMPv6.)
""")
            + info_subtitle(tr("Rogue DHCPv6 and DHCPv6 snooping"), tag="dhcp6")
            + tr("""
A **rogue DHCPv6 server** answers the clients with its own addresses, DNS or options.  As in IPv4,
a server message comes from UDP **source port 547**, and a client never sends one.

**Defence — DHCPv6 snooping.**  Accept server messages only on the real server's port:

```
nft add table bridge dhcp6snoop
nft 'add chain bridge dhcp6snoop forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge dhcp6snoop forward iifname != "eth0" udp sport 547 drop
```
""")
            + info_subtitle(tr("RA floods and rate limiting"), tag="ra-flood")
            + tr("""
A **flood of RAs** with many different prefixes (`flood_router26`) makes every host build an address
and a route per prefix, filling its neighbour and route tables and pinning the CPU — a denial of
service.

**Defence — rate-limit RAs on the switch** (and cap the hosts' neighbour tables with
`net.ipv6.neigh.default.gc_thresh*`):

```
nft add table bridge ralimit
nft 'add chain bridge ralimit forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge ralimit forward icmpv6 type nd-router-advert limit rate 5/second accept
nft add rule bridge ralimit forward icmpv6 type nd-router-advert drop
```
""")
            + info_subtitle(tr("Bonus: MACsec"), tag="macsec")
            + tr("""
**MACsec** (802.1AE) encrypts and authenticates every frame between two machines, below IP, so a
switch or an attacker between them carries only ciphertext and cannot read or forge NDP, RAs or
anything else.  On Linux:

```
ip link add macsec0 link eth0 type macsec encrypt on
ip macsec add macsec0 tx sa 0 pn 1 on key 01 <32-hex-key>
ip macsec add macsec0 rx address <peer-mac> port 1
ip macsec add macsec0 rx address <peer-mac> port 1 sa 0 pn 1 on key 01 <32-hex-key>
ip -6 addr add <addr> dev macsec0 ; ip link set macsec0 up
```

MACsec needs the `macsec` kernel module: the bonus is earned with the Docker-based engines (Kathara,
kathara-kvm); on a rootless engine the module may not be usable.
""")
        )

    # --- helpers --------------------------------------------------------------------------------

    def _dnsmasq6(self, machine, lo, hi):
        d = self.data
        return il.dnsmasq_dhcpv6_cmd(d.nets6.net3, lo, hi)

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        # Site 1 — a plain bridge; the real router advertises net1, the grader's victim accepts RAs
        ss.build_bridge(self, "sw1", SWITCH_PORTS["sw1"])
        self.cmd("router1", f"ip -6 addr add {d.ips6.router1} dev eth0")
        set_radvd(self, "router1", {"eth0": [d.nets6.net1]})
        set_slaac_client(self, "probe1", ["eth1"])
        il.install_attack_probe(net_scheme=self, machine="probe1")
        # Site 2 — static addresses, the hidden NDP forger; no inspection
        ss.build_bridge(self, "sw2", SWITCH_PORTS["sw2"])
        for m in ("victim2", "server2", "spy2"):
            self.cmd(m, f"ip -6 addr add {getattr(d.ips6, m)} dev eth0")
        il.install_attack_probe(net_scheme=self, machine="spy2")
        # Site 3 — a legit DHCPv6 server and a hidden rogue one; the grader's client
        ss.build_bridge(self, "sw3", SWITCH_PORTS["sw3"])
        self.cmd("server3", f"ip -6 addr add {d.ips6.server3} dev eth0")
        self.cmd("server3", self._dnsmasq6("server3", DHCP_RANGE[0], DHCP_RANGE[1]))
        self.cmd("rogue3", f"ip -6 addr add {d.ips6.rogue3} dev eth0")
        self.cmd("rogue3", self._dnsmasq6("rogue3", ROGUE_RANGE[0], ROGUE_RANGE[1]))
        ipv6lib.install_ipv6_probe(net_scheme=self, machine="client3")
        # Site 4 — the grader floods and counts; no rate limit
        ss.build_bridge(self, "sw4", SWITCH_PORTS["sw4"])
        set_slaac_client(self, "probe4", ["eth1"])
        il.install_attack_probe(net_scheme=self, machine="probe4")

    def _solve_part1(self):
        self.cmd("sw1", il.nft_load_cmd(il.ra_guard_ruleset("eth0")))

    def _solve_part2(self):
        d = self.data
        bindings = {"eth0": d.ips6.victim2.ip, "eth1": d.ips6.server2.ip, "eth2": d.ips6.spy2.ip}
        self.cmd("sw2", il.nft_load_cmd(il.ndp_inspection_ruleset(bindings)))

    def _solve_part3(self):
        self.cmd("sw3", il.nft_load_cmd(il.dhcpv6_snoop_ruleset("eth0")))

    def _solve_part4(self):
        self.cmd("sw4", il.nft_load_cmd(il.ra_limit_ruleset(5)))

    def _solve_bonus(self):
        d = self.data
        key = "0123456789abcdef0123456789abcdef"
        for me, peer, addr in (("victim2", "server2", d.ips6.victim2_m),
                               ("server2", "victim2", d.ips6.server2_m)):
            peer_mac = mac_text(getattr(d.macs, peer))
            self.cmd(me, "ip link add link eth0 macsec0 type macsec encrypt on")
            self.cmd(me, f"ip macsec add macsec0 tx sa 0 pn 1 on key 01 {key}")
            self.cmd(me, f"ip macsec add macsec0 rx address {peer_mac} port 1")
            self.cmd(me, f"ip macsec add macsec0 rx address {peer_mac} port 1 sa 0 pn 1 on key 01 {key}")
            self.cmd(me, f"ip -6 addr add {addr} dev macsec0")
            self.cmd(me, "ip link set macsec0 up")

    @sre_state(user_allowed=False, description=tr("Part 1: solution (RA guard on sw1)",
                                                  fr="Partie 1 : solution (garde RA sur sw1)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (NDP inspection on sw2)",
                                                  fr="Partie 2 : solution (inspection NDP sur sw2)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (DHCPv6 snooping on sw3)",
                                                  fr="Partie 3 : solution (DHCPv6 snooping sur sw3)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (an ICMPv6 RA rate limit on sw4)",
                                                  fr="Partie 4 : solution (une limitation de débit des RA ICMPv6 sur sw4)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (MACsec between victim2 and server2)",
                                                  fr="Bonus : solution (MACsec entre victim2 et server2)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus.",
                                                  fr="Solution de référence : chaque partie et le bonus."))
    def final(self):
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_bonus()


class Grade(Grade0):
    def grade(self):
        d = self.get_data()

        ra_guard_rule = il.ruleset_has(self, "sw1", "nd-router-advert", "drop")
        il.fake_ra(self, "probe1", iface="eth0", router_ll="fe80::dead:1", src_mac="02:00:00:00:0b:ad",
                   prefix=str(BOGUS_PREFIX.network_address), prefix_len=64, dst="ff02::1", count=4, step=1)
        bogus_route = il.route_mentions(self, "probe1", "2001:db8:bad", step=2)
        real_route = il.route_mentions(self, "probe1", str(d.nets6.net1.network_address)[:12], step=2)

        ndp_rule = il.ruleset_has(self, "sw2", "nd-neighbor-advert", "drop")
        self.test("victim2", f"ping -6 -c 2 -w 3 {d.ips6.server2.ip}", step=1, allow_error=True)
        il.fake_na(self, "spy2", iface="eth0", target=d.ips6.server2.ip, target_mac=d.macs.spy2,
                   src_ip=d.ips6.spy2.ip, dst_ip=d.ips6.victim2.ip, dst_mac=d.macs.victim2, count=4, step=2)
        victim_lladdr = il.neigh_lladdr(self, "victim2", d.ips6.server2.ip, step=3)

        snoop_rule = il.ruleset_has(self, "sw3", "sport 547", "drop")
        probe_result = ipv6lib.ipv6_probe(self, "client3",
                                       ipv6lib.ipv6_probe_spec("eth0", rs=False,
                                                            queries=[ipv6lib.dhcp6_query(
                                                                "s3", "solicit",
                                                                duid=ipv6lib.duid_ll("02:00:00:00:c1:13"))]))
        sources = il.server_sources(probe_result)

        ra_limit_rule = il.ruleset_has(self, "sw4", "nd-router-advert", "limit")
        il.ra_flood(self, "probe4", iface="eth0", base_prefix=FLOOD_BASE, prefix_len=64, count=40, step=1)
        flood_routes = il.count_routes(self, "probe4", FLOOD_BASE, step=2)

        macsec_v, _ = self.test("victim2", "ip -o link show macsec0 2>/dev/null", allow_error=True)
        macsec_s, _ = self.test("server2", "ip -o link show macsec0 2>/dev/null", allow_error=True)
        macsec_ping, macsec_code = self.test("victim2", f"ping -6 -c 2 -w 3 {d.ips6.server2_m.ip}",
                                             allow_error=True)

        # ---- the session question ------------------------------------------------------------
        self.question_dummy(
            title=tr("How this lab works"),
            hash="3f89c06fcd076ba3",
            description=tr("""
Read the **Informations** tab for the course.  Each part is an independent **site** around a switch
`swN` you harden (a Linux bridge inside that machine).  Run the attack from the attacker host to see
it, then configure the defence on `swN`.

The sites of your instance:

| Part | Switch | Attack | Defence | Addresses |
|------|--------|--------|---------|-----------|
| 1 | `sw1` | `fake_router6` on `attacker1` | RA guard | router `router1` {r1}, prefix {n1} |
| 2 | `sw2` | `parasite6` on `attacker2` | NDP inspection | `victim2` {v2}, `server2` {s2} |
| 3 | `sw3` | a hidden rogue DHCPv6 server | DHCPv6 snooping | server `server3` {s3} |
| 4 | `sw4` | `flood_router26` on `attacker4` | an ICMPv6 RA rate limit | — |
| Bonus | `sw2` | any L2 attack | MACsec between `victim2` and `server2` | {mnet} |

Every container has IPv6.  Some machines are hidden graders.  The fixed MAC addresses are read on
each machine with `ip link show eth0`.
""").format(r1=d.ips6.router1, n1=d.nets6.net1, v2=d.ips6.victim2, s2=d.ips6.server2,
            s3=d.ips6.server3, mnet=d.nets6.mnet2)
            + instructor(tr("""
**For the instructor.** Each `solve_partN` loads one nft bridge table on its `swN`; `final` does them
all.  Part 1: the grader forges an RA announcing `2001:db8:bad::/64` from the attacker's port; with RA
guard `probe1` does not install that route.  Part 2: `spy2` forges an NA claiming `server2`'s address,
and `victim2` must keep `server2`'s real MAC.  Part 3: a SOLICIT from `client3` must see only
`server3`'s DUID, not the rogue `{rogue}`.  Part 4: the grader floods RAs under `{flood}`, and with
the rate limit `probe4` installs few routes.  Bonus: `macsec0` on `victim2` / `server2` and a ping
over it.
""").format(rogue=d.ips6.rogue3.ip, flood=FLOOD_BASE)),
        )

        # ---- Part 1 — rogue RA ----------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — Rogue Router Advertisement"))
        self.question_text(
            section=self.section(0),
            title=tr("RA guard on sw1"),
            hash="dcbfd8fa39c835d0",
            description=tr("""
On `sw1`, the real router `router1` (port `eth0`) advertises the prefix {n1}.  From `attacker1`,
announce a rogue router and watch a host take the bogus route:

```
timeout 5 atk6-fake_router6 eth0 2001:db8:bad::/64
```

Then **harden `sw1`**: accept Router Advertisements only from the router's port, so a rogue RA from
any other port is dropped.  The real RA must still reach the hosts.
""").format(n1=d.nets6.net1)
            + hint(tr("""
**Hint 1.** RA guard is in section @@ref:ra@@.  It is an nftables rule in the **bridge** family
matching `icmpv6 type nd-router-advert`.
"""))
            + hint(tr("""
**Hint 2.** On `sw1`, a `table bridge …` with a `forward` chain: `iifname != "eth0" icmpv6 type
nd-router-advert drop` (`eth0` is the real router's port).  Check with `nft list ruleset`; the hosts
must still get `router1`'s RA.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `sw1`:

```
nft add table bridge raguard
nft 'add chain bridge raguard forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge raguard forward iifname != "eth0" icmpv6 type nd-router-advert drop
```
"""), level=3)
            + instructor(tr("""
**Solution.** On `sw1`, the `raguard` bridge table above (router port `eth0`). The grader's rogue RA
(`2001:db8:bad::/64`) from the attacker's port is dropped, so `probe1` keeps only `router1`'s route.
""")),
        )
        self.add_grade_element(title=no_tr("ra_guard_rule"), max_grade=8, grade_part=part1,
                               grade=8 * int(ra_guard_rule),
                               description=tr("sw1 drops RAs that do not come from the router's port"))
        self.add_grade_element(title=no_tr("rogue_ra_blocked"), max_grade=12, grade_part=part1,
                               grade=12 * int(real_route and not bogus_route),
                               description=tr("the rogue RA is blocked while the real one still passes"))

        # ---- Part 2 — NDP spoofing ------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — NDP spoofing"))
        self.question_text(
            section=self.section(0),
            title=tr("NDP inspection on sw2"),
            hash="8e93716ac15431aa",
            description=tr("""
On `sw2`, `victim2` ({v2}) and `server2` ({s2}) are hosts; a hidden attacker forges Neighbour
Advertisements claiming `server2`'s address is at the attacker's MAC.  You can see the principle
from `attacker2` with `atk6-parasite6 -l eth0`.

**Harden `sw2`** with NDP inspection: bind each port to the IPv6 address that belongs on it and drop
any NA whose target address is not the port's.
""").format(v2=d.ips6.victim2, s2=d.ips6.server2)
            + hint(tr("""
**Hint 1.** NDP inspection is in section @@ref:ndp-spoof@@.  It is an nft bridge rule matching
`icmpv6 type nd-neighbor-advert` and the ND **target address** read raw with `@nh,384,128`.
"""))
            + hint(tr("""
**Hint 2.** On `sw2`, a `table bridge …`: one `icmpv6 type nd-neighbor-advert iifname "<port>"
@nh,384,128 <ip> accept` per host port, then `icmpv6 type nd-neighbor-advert drop`.  Port `eth0` is
`victim2`, `eth1` is `server2`.  Legitimate NDP must still work (the hosts still reach each other).
"""), level=2)
            + hint(tr("""
**Hint 3.** On `sw2` (your addresses differ):

```
nft add table bridge ndinspect
nft 'add chain bridge ndinspect forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge ndinspect forward icmpv6 type nd-neighbor-advert iifname "eth0" @nh,384,128 {v2} accept
nft add rule bridge ndinspect forward icmpv6 type nd-neighbor-advert iifname "eth1" @nh,384,128 {s2} accept
nft add rule bridge ndinspect forward icmpv6 type nd-neighbor-advert drop
```
""").format(v2=d.ips6.victim2.ip, s2=d.ips6.server2.ip), level=3)
            + instructor(tr("""
**Solution.** On `sw2`, the `ndinspect` bridge table binding `eth0`→`{v2}`, `eth1`→`{s2}`,
`eth2`→`{sp}`, then drop. The forger on `eth2` claims `server2`'s address, which is not `eth2`'s
binding, so its NA is dropped and `victim2` keeps `server2`'s real MAC.
""").format(v2=d.ips6.victim2.ip, s2=d.ips6.server2.ip, sp=d.ips6.spy2.ip)),
        )
        poison_blocked = bool(victim_lladdr) and victim_lladdr == mac_text(d.macs.server2)
        self.add_grade_element(title=no_tr("ndp_rule"), max_grade=6, grade_part=part2,
                               grade=6 * int(ndp_rule),
                               description=tr("sw2 drops NAs that do not match the port binding"))
        self.add_grade_element(title=no_tr("spoof_blocked"), max_grade=12, grade_part=part2,
                               grade=12 * int(poison_blocked),
                               description=tr("victim2 keeps server2's real MAC under the forged NA"))

        # ---- Part 3 — rogue DHCPv6 ------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Rogue DHCPv6 server"))
        self.question_text(
            section=self.section(0),
            title=tr("DHCPv6 snooping on sw3"),
            hash="f726f3dccc854f92",
            description=tr("""
`sw3` joins the legitimate DHCPv6 server `server3` (port `eth0`), a hidden **rogue** DHCPv6 server
(another port) and a client.  The rogue server answers the clients.

**Harden `sw3`** so that DHCPv6 **server** messages are accepted only from the real server's port.
""")
            + hint(tr("""
**Hint 1.** The rule and the reason (server messages come from UDP source port 547) are in section
@@ref:dhcp6@@.  It is an nft bridge rule.
"""))
            + hint(tr("""
**Hint 2.** On `sw3`, a `table bridge …`: `iifname != "eth0" udp sport 547 drop` (`eth0` is the real
server's port).  The client must still get an answer from `server3`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `sw3`:

```
nft add table bridge dhcp6snoop
nft 'add chain bridge dhcp6snoop forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge dhcp6snoop forward iifname != "eth0" udp sport 547 drop
```
"""), level=3)
            + instructor(tr("""
**Solution.** On `sw3`, the `dhcp6snoop` bridge table above. A SOLICIT from `client3` then sees only
`server3`'s DUID, not the rogue server at `{rogue}`.
""").format(rogue=d.ips6.rogue3.ip)),
        )
        rogue_blocked3 = len(sources) == 1
        self.add_grade_element(title=no_tr("snoop_rule"), max_grade=6, grade_part=part3,
                               grade=6 * int(snoop_rule),
                               description=tr("sw3 drops DHCPv6 server messages off the server port"))
        self.add_grade_element(title=no_tr("rogue_dhcp6_blocked"), max_grade=10, grade_part=part3,
                               grade=10 * int(rogue_blocked3),
                               description=tr("only the legitimate DHCPv6 server answers the client"))

        # ---- Part 4 — RA flood ----------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — RA / prefix flood"))
        self.question_text(
            section=self.section(0),
            title=tr("Rate-limit RAs on sw4"),
            hash="d67ad4457a4d24ff",
            description=tr("""
On `sw4`, a flood of Router Advertisements with many prefixes fills the hosts' neighbour and route
tables.  See it from `attacker4`:

```
timeout 5 atk6-flood_router26 eth0
```

**Harden `sw4`**: rate-limit Router Advertisements on the bridge, so only a few a second pass and a
flood can no longer fill the tables.
""")
            + hint(tr("""
**Hint 1.** The rate limit is in section @@ref:ra-flood@@.  It is an nft bridge rule with a `limit
rate` on `icmpv6 type nd-router-advert`.
"""))
            + hint(tr("""
**Hint 2.** On `sw4`, a `table bridge …`: `icmpv6 type nd-router-advert limit rate 5/second accept`
then `icmpv6 type nd-router-advert drop`.  A legitimate RA still passes; a flood is capped.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `sw4`:

```
nft add table bridge ralimit
nft 'add chain bridge ralimit forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge ralimit forward icmpv6 type nd-router-advert limit rate 5/second accept
nft add rule bridge ralimit forward icmpv6 type nd-router-advert drop
```
"""), level=3)
            + instructor(tr("""
**Solution.** On `sw4`, the `ralimit` bridge table above. The grader floods 40 prefixes under
`{flood}`; with the limit, `probe4` installs only a few routes of that base.
""").format(flood=FLOOD_BASE)),
        )
        self.add_grade_element(title=no_tr("ra_limit_rule"), max_grade=6, grade_part=part4,
                               grade=6 * int(ra_limit_rule),
                               description=tr("sw4 rate-limits Router Advertisements"))
        self.add_grade_element(title=no_tr("flood_capped"), max_grade=10, grade_part=part4,
                               grade=10 * int(ra_limit_rule and flood_routes <= 20),
                               description=tr("an RA flood no longer fills the route table"))

        # ---- Bonus — MACsec -------------------------------------------------------------------
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — MACsec"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: MACsec between victim2 and server2"),
            hash="d375b813236d633e",
            description=tr("""
Set up **MACsec** between `victim2` and `server2` over `eth0`, with a shared key, and give each a
`macsec0` address in {mnet} (`victim2` → {v}, `server2` → {s}).  `victim2` must reach `server2` over
`macsec0`; `sw2` then carries only encrypted frames, and no L2 attack reaches.
""").format(mnet=d.nets6.mnet2, v=d.ips6.victim2_m, s=d.ips6.server2_m)
            + hint(tr("""
**Hint 1.** The commands are in section @@ref:macsec@@: `ip link add macsec0 link eth0 type macsec`,
`ip macsec add macsec0 tx/rx sa …`, then an IPv6 address on `macsec0`.  Both ends share the same key.
"""))
            + hint(tr("""
**Hint 2.** Each side needs a **tx** association and a **rx** one keyed on the **peer's** MAC (read
it with `ip link show eth0` on the other machine).  Then `ip -6 addr add … dev macsec0`,
`ip link set macsec0 up`, and `ping -6` the peer's `macsec0` address.
"""), level=2)
            + hint(tr("""
**Hint 3.** The `macsec` kernel module must be available.  On each machine: add `macsec0`, its tx SA
(key 01 …) and the rx SA for the peer (same key), `ip -6 addr add {v} dev macsec0` on `victim2`
(`{s}` on `server2`), `ip link set macsec0 up`, then `ping -6 {sip}` from `victim2`.
""").format(v=d.ips6.victim2_m, s=d.ips6.server2_m, sip=d.ips6.server2_m.ip), level=3)
            + instructor(tr("""
**Solution.** `macsec0` over `eth0` on `victim2` and `server2` with a shared key, addresses `{v}` /
`{s}`, and a ping over it.
""").format(v=d.ips6.victim2_m, s=d.ips6.server2_m)),
        )
        macsec_up = bool(macsec_v.strip()) and bool(macsec_s.strip())
        self.add_grade_element(title=no_tr("macsec"), max_grade=6, grade_part=bonus, bonus=True,
                               grade=6 * int(macsec_up and macsec_code == 0),
                               description=tr("MACsec between victim2 and server2, a ping over it"))


_TRANSLATIONS = {'fr': {
    "IPv6 LAN attacks and defences": "Attaques et défenses sur un LAN IPv6",
    "**Contents**\n": """**Sommaire**
""",
    "IPv6 on the local link: NDP, SLAAC and DHCPv6": "IPv6 sur le lien local : NDP, SLAAC et DHCPv6",
    """
On an IPv6 link a host finds its neighbours and its router without ARP or (usually) a DHCP server:

- **Neighbour Discovery (NDP, ICMPv6)** replaces ARP.  To learn the MAC of a neighbour a host sends
  a **Neighbour Solicitation** (NS, type 135) and the owner answers a **Neighbour Advertisement**
  (NA, type 136) carrying its link-layer address; the pair goes into the neighbour cache
  (`ip -6 neigh`).  Like ARP, NDP has no authentication.
- **Router discovery / SLAAC**: a router sends **Router Advertisements** (RA, type 134) announcing
  itself as a default router and one or more **prefixes**; a host builds its own address in each
  prefix (SLAAC) and installs the default route.  A host asks with a **Router Solicitation** (RS,
  type 133).  `ip -6 route` shows the RA-learned default route (`proto ra`).
- **DHCPv6** (UDP 546/547, multicast `ff02::1:2`) can hand out addresses and options instead of, or
  beside, SLAAC; a **server** message (ADVERTISE, REPLY) comes from UDP source port **547**.

Every one of these can be forged by any machine on the link; the defences below live on the switch.
""": """
Sur un lien IPv6, un hôte trouve ses voisins et son routeur sans ARP ni (en général) serveur DHCP :

- La **découverte de voisins** (NDP, ICMPv6) remplace ARP. Pour apprendre la MAC d'un voisin, un
  hôte envoie une **sollicitation de voisin** (NS, type 135) et le propriétaire répond par une
  **annonce de voisin** (NA, type 136) portant son adresse de couche liaison ; le couple entre dans
  le cache de voisins (`ip -6 neigh`). Comme ARP, NDP ne comporte aucune authentification.
- **Découverte de routeur / SLAAC** : un routeur envoie des **annonces de routeur** (RA, type 134)
  qui l'annoncent comme routeur par défaut et annoncent un ou plusieurs **préfixes** ; un hôte
  construit sa propre adresse dans chaque préfixe (SLAAC) et installe la route par défaut. Un hôte
  interroge avec une **sollicitation de routeur** (RS, type 133). `ip -6 route` montre la route par
  défaut apprise d'une RA (`proto ra`).
- **DHCPv6** (UDP 546/547, multicast `ff02::1:2`) peut distribuer des adresses et des options à la
  place de SLAAC, ou à côté de lui ; un message de **serveur** (ADVERTISE, REPLY) vient du port
  source UDP **547**.

Chacun de ces mécanismes peut être forgé par n'importe quelle machine du lien ; les défenses
ci-dessous résident sur le switch.
""",
    "Rogue Router Advertisements and RA guard": "Annonces de routeur pirates et garde RA",
    """
A **rogue RA** is the IPv6 twin of a rogue DHCP server: a machine announces itself as a router (and
a prefix), and every host that accepts RAs takes it as a default gateway — a man in the middle, or
an outage.  `fake_router6` (of thc-ipv6) does it:

```
fake_router6 eth0 2001:db8:bad::/64        # cap it: timeout 5 fake_router6 ...
```

**Defence — RA guard.**  An RA must come only from the real router.  On a Linux bridge, an nft
rule in the **bridge** family drops RAs (ICMPv6 type 134 = `nd-router-advert`) on every port but the
router's:

```
nft add table bridge raguard
nft 'add chain bridge raguard forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge raguard forward iifname != "eth0" icmpv6 type nd-router-advert drop
```

(`eth0` is the switch port of the real router.)  The hosts then ignore any RA from elsewhere.
""": """
Une **RA pirate** est le pendant IPv6 d'un serveur DHCP pirate : une machine s'annonce comme routeur
(et annonce un préfixe), et tout hôte qui accepte les RA la prend comme passerelle par défaut — un
homme du milieu, ou une panne. `fake_router6` (de thc-ipv6) le fait :

```
fake_router6 eth0 2001:db8:bad::/64        # limitez-le : timeout 5 fake_router6 ...
```

**Défense — garde RA.** Une RA ne doit venir que du vrai routeur. Sur un pont Linux, une règle nft
de la famille **bridge** jette les RA (ICMPv6 type 134 = `nd-router-advert`) sur tous les ports sauf
celui du routeur :

```
nft add table bridge raguard
nft 'add chain bridge raguard forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge raguard forward iifname != "eth0" icmpv6 type nd-router-advert drop
```

(`eth0` est le port du switch relié au vrai routeur.) Les hôtes ignorent alors toute RA venue
d'ailleurs.
""",
    "NDP spoofing and NDP inspection": "Usurpation NDP et inspection NDP",
    """
**NDP spoofing** is the IPv6 twin of ARP poisoning: an attacker sends forged Neighbour
Advertisements — "this address is at **my** MAC" — and the victim's neighbour cache is poisoned.
`parasite6` answers every solicitation.

**Defence — NDP inspection.**  The switch knows which IPv6 address belongs on each port and accepts
an NA on a port only when its **target address** is that port's address.  On a Linux bridge the
target is read from the ICMPv6 message by its offset in the network header:

```
nft add table bridge ndinspect
nft 'add chain bridge ndinspect forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge ndinspect forward icmpv6 type nd-neighbor-advert iifname "eth0" \\
    @nh,384,128 2001:db8::11 accept
nft add rule bridge ndinspect forward icmpv6 type nd-neighbor-advert drop
```

(`@nh,384,128` is the 128-bit ND target address: 40 bytes of IPv6 header + 8 bytes of ICMPv6.)
""": """
L'**usurpation NDP** est le pendant IPv6 de l'empoisonnement ARP : un attaquant envoie des annonces
de voisin forgées — « cette adresse est à **ma** MAC » — et le cache de voisins de la victime est
empoisonné. `parasite6` répond à chaque sollicitation.

**Défense — inspection NDP.** Le switch sait quelle adresse IPv6 appartient à chaque port et
n'accepte une NA sur un port que lorsque son **adresse cible** est l'adresse de ce port. Sur un pont
Linux, la cible est lue dans le message ICMPv6 par son décalage dans l'en-tête réseau :

```
nft add table bridge ndinspect
nft 'add chain bridge ndinspect forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge ndinspect forward icmpv6 type nd-neighbor-advert iifname "eth0" \\
    @nh,384,128 2001:db8::11 accept
nft add rule bridge ndinspect forward icmpv6 type nd-neighbor-advert drop
```

(`@nh,384,128` est l'adresse cible ND sur 128 bits : 40 octets d'en-tête IPv6 + 8 octets d'ICMPv6.)
""",
    "Rogue DHCPv6 and DHCPv6 snooping": "DHCPv6 pirate et DHCPv6 snooping",
    """
A **rogue DHCPv6 server** answers the clients with its own addresses, DNS or options.  As in IPv4,
a server message comes from UDP **source port 547**, and a client never sends one.

**Defence — DHCPv6 snooping.**  Accept server messages only on the real server's port:

```
nft add table bridge dhcp6snoop
nft 'add chain bridge dhcp6snoop forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge dhcp6snoop forward iifname != "eth0" udp sport 547 drop
```
""": """
Un **serveur DHCPv6 pirate** répond aux clients avec ses propres adresses, son DNS ou ses options.
Comme en IPv4, un message de serveur vient du **port source UDP 547**, et un client n'en envoie
jamais.

**Défense — DHCPv6 snooping.** N'acceptez les messages de serveur que sur le port du vrai serveur :

```
nft add table bridge dhcp6snoop
nft 'add chain bridge dhcp6snoop forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge dhcp6snoop forward iifname != "eth0" udp sport 547 drop
```
""",
    "RA floods and rate limiting": "Inondations de RA et limitation de débit",
    """
A **flood of RAs** with many different prefixes (`flood_router26`) makes every host build an address
and a route per prefix, filling its neighbour and route tables and pinning the CPU — a denial of
service.

**Defence — rate-limit RAs on the switch** (and cap the hosts' neighbour tables with
`net.ipv6.neigh.default.gc_thresh*`):

```
nft add table bridge ralimit
nft 'add chain bridge ralimit forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge ralimit forward icmpv6 type nd-router-advert limit rate 5/second accept
nft add rule bridge ralimit forward icmpv6 type nd-router-advert drop
```
""": """
Une **inondation de RA** avec de nombreux préfixes différents (`flood_router26`) fait que chaque hôte
construit une adresse et une route par préfixe, remplit ses tables de voisins et de routes et sature
le CPU — un déni de service.

**Défense — limitez le débit des RA sur le switch** (et plafonnez les tables de voisins des
hôtes avec `net.ipv6.neigh.default.gc_thresh*`) :

```
nft add table bridge ralimit
nft 'add chain bridge ralimit forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge ralimit forward icmpv6 type nd-router-advert limit rate 5/second accept
nft add rule bridge ralimit forward icmpv6 type nd-router-advert drop
```
""",
    "Bonus: MACsec": "Bonus : MACsec",
    """
**MACsec** (802.1AE) encrypts and authenticates every frame between two machines, below IP, so a
switch or an attacker between them carries only ciphertext and cannot read or forge NDP, RAs or
anything else.  On Linux:

```
ip link add macsec0 link eth0 type macsec encrypt on
ip macsec add macsec0 tx sa 0 pn 1 on key 01 <32-hex-key>
ip macsec add macsec0 rx address <peer-mac> port 1
ip macsec add macsec0 rx address <peer-mac> port 1 sa 0 pn 1 on key 01 <32-hex-key>
ip -6 addr add <addr> dev macsec0 ; ip link set macsec0 up
```

MACsec needs the `macsec` kernel module: the bonus is earned with the Docker-based engines (Kathara,
kathara-kvm); on a rootless engine the module may not be usable.
""": """
**MACsec** (802.1AE) chiffre et authentifie chaque trame entre deux machines, sous IP, de sorte qu'un
switch ou un attaquant entre elles ne transporte que du chiffré et ne peut ni lire ni forger
NDP, RA ou quoi que ce soit d'autre. Sous Linux :

```
ip link add macsec0 link eth0 type macsec encrypt on
ip macsec add macsec0 tx sa 0 pn 1 on key 01 <clé-32-hex>
ip macsec add macsec0 rx address <mac-du-pair> port 1
ip macsec add macsec0 rx address <mac-du-pair> port 1 sa 0 pn 1 on key 01 <clé-32-hex>
ip -6 addr add <adresse> dev macsec0 ; ip link set macsec0 up
```

MACsec a besoin du module noyau `macsec` : le bonus s'obtient avec les moteurs fondés sur Docker
(Kathara, kathara-kvm) ; sur un moteur non privilégié, le module peut ne pas être utilisable.
""",
    "Part 1: solution (RA guard on sw1)": "Partie 1 : solution (garde RA sur sw1)",
    "Part 2: solution (NDP inspection on sw2)": "Partie 2 : solution (inspection NDP sur sw2)",
    "Part 3: solution (DHCPv6 snooping on sw3)": "Partie 3 : solution (DHCPv6 snooping sur sw3)",
    "Part 4: solution (an ICMPv6 RA rate limit on sw4)": "Partie 4 : solution (une limitation de débit des RA ICMPv6 sur sw4)",
    "Bonus: solution (MACsec between victim2 and server2)": "Bonus : solution (MACsec entre victim2 et server2)",
    "Reference solution: every part and the bonus.": "Solution de référence : chaque partie et le bonus.",
    "How this lab works": "Comment fonctionne ce TP",
    """
Read the **Informations** tab for the course.  Each part is an independent **site** around a switch
`swN` you harden (a Linux bridge inside that machine).  Run the attack from the attacker host to see
it, then configure the defence on `swN`.

The sites of your instance:

| Part | Switch | Attack | Defence | Addresses |
|------|--------|--------|---------|-----------|
| 1 | `sw1` | `fake_router6` on `attacker1` | RA guard | router `router1` {r1}, prefix {n1} |
| 2 | `sw2` | `parasite6` on `attacker2` | NDP inspection | `victim2` {v2}, `server2` {s2} |
| 3 | `sw3` | a hidden rogue DHCPv6 server | DHCPv6 snooping | server `server3` {s3} |
| 4 | `sw4` | `flood_router26` on `attacker4` | an ICMPv6 RA rate limit | — |
| Bonus | `sw2` | any L2 attack | MACsec between `victim2` and `server2` | {mnet} |

Every container has IPv6.  Some machines are hidden graders.  The fixed MAC addresses are read on
each machine with `ip link show eth0`.
""": """
Lisez l'onglet **Informations** pour le cours. Chaque partie est un **site** indépendant autour d'un
switch `swN` que vous durcissez (un pont Linux à l'intérieur de cette machine). Lancez l'attaque
depuis la machine attaquante pour la voir, puis configurez la défense sur `swN`.

Les sites de votre instance :

| Partie | Commutateur | Attaque | Défense | Adresses |
|------|--------|--------|---------|-----------|
| 1 | `sw1` | `fake_router6` sur `attacker1` | garde RA | routeur `router1` {r1}, préfixe {n1} |
| 2 | `sw2` | `parasite6` sur `attacker2` | inspection NDP | `victim2` {v2}, `server2` {s2} |
| 3 | `sw3` | un serveur DHCPv6 pirate caché | DHCPv6 snooping | serveur `server3` {s3} |
| 4 | `sw4` | `flood_router26` sur `attacker4` | une limitation de débit des RA ICMPv6 | — |
| Bonus | `sw2` | toute attaque L2 | MACsec entre `victim2` et `server2` | {mnet} |

Chaque conteneur a IPv6. Certaines machines sont des sondes cachées. Les adresses MAC fixes se
lisent sur chaque machine avec `ip link show eth0`.
""",
    """
**For the instructor.** Each `solve_partN` loads one nft bridge table on its `swN`; `final` does them
all.  Part 1: the grader forges an RA announcing `2001:db8:bad::/64` from the attacker's port; with RA
guard `probe1` does not install that route.  Part 2: `spy2` forges an NA claiming `server2`'s address,
and `victim2` must keep `server2`'s real MAC.  Part 3: a SOLICIT from `client3` must see only
`server3`'s DUID, not the rogue `{rogue}`.  Part 4: the grader floods RAs under `{flood}`, and with
the rate limit `probe4` installs few routes.  Bonus: `macsec0` on `victim2` / `server2` and a ping
over it.
""": """
**Pour l'enseignant.** Chaque `solve_partN` charge une table nft bridge sur son `swN` ; `final` les
charge toutes. Partie 1 : la sonde forge une RA qui annonce `2001:db8:bad::/64` depuis le port
de l'attaquant ; avec la garde RA, `probe1` n'installe pas cette route. Partie 2 : `spy2` forge une
NA prétendant détenir l'adresse de `server2`, et `victim2` doit conserver la vraie MAC de `server2`.
Partie 3 : un SOLICIT de `client3` ne doit voir que le DUID de `server3`, pas celui du pirate
`{rogue}`. Partie 4 : la sonde inonde de RA sous `{flood}`, et avec la limitation de débit,
`probe4` n'installe que peu de routes. Bonus : `macsec0` sur `victim2` / `server2` et un ping
par-dessus.
""",
    "Part 1 — Rogue Router Advertisement": "Partie 1 — Annonce de routeur pirate",
    "RA guard on sw1": "Garde RA sur sw1",
    """
On `sw1`, the real router `router1` (port `eth0`) advertises the prefix {n1}.  From `attacker1`,
announce a rogue router and watch a host take the bogus route:

```
timeout 5 atk6-fake_router6 eth0 2001:db8:bad::/64
```

Then **harden `sw1`**: accept Router Advertisements only from the router's port, so a rogue RA from
any other port is dropped.  The real RA must still reach the hosts.
""": """
Sur `sw1`, le vrai routeur `router1` (port `eth0`) annonce le préfixe {n1}. Depuis `attacker1`,
annoncez un routeur pirate et observez un hôte prendre la route frauduleuse :

```
timeout 5 atk6-fake_router6 eth0 2001:db8:bad::/64
```

Puis **durcissez `sw1`** : n'acceptez les annonces de routeur que depuis le port du routeur, de sorte
qu'une RA pirate venue de tout autre port soit jetée. La vraie RA doit toujours atteindre les hôtes.
""",
    """
**Hint 1.** RA guard is in section @@ref:ra@@.  It is an nftables rule in the **bridge** family
matching `icmpv6 type nd-router-advert`.
""": """
**Indice 1.** La garde RA est dans la section @@ref:ra@@. C'est une règle nftables de la famille
**bridge** qui correspond à `icmpv6 type nd-router-advert`.
""",
    """
**Hint 2.** On `sw1`, a `table bridge …` with a `forward` chain: `iifname != "eth0" icmpv6 type
nd-router-advert drop` (`eth0` is the real router's port).  Check with `nft list ruleset`; the hosts
must still get `router1`'s RA.
""": """
**Indice 2.** Sur `sw1`, une `table bridge …` avec une chaîne `forward` : `iifname != "eth0" icmpv6
type nd-router-advert drop` (`eth0` est le port du vrai routeur). Vérifiez avec `nft list ruleset` ;
les hôtes doivent toujours recevoir la RA de `router1`.
""",
    """
**Hint 3.** On `sw1`:

```
nft add table bridge raguard
nft 'add chain bridge raguard forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge raguard forward iifname != "eth0" icmpv6 type nd-router-advert drop
```
""": """
**Indice 3.** Sur `sw1` :

```
nft add table bridge raguard
nft 'add chain bridge raguard forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge raguard forward iifname != "eth0" icmpv6 type nd-router-advert drop
```
""",
    """
**Solution.** On `sw1`, the `raguard` bridge table above (router port `eth0`). The grader's rogue RA
(`2001:db8:bad::/64`) from the attacker's port is dropped, so `probe1` keeps only `router1`'s route.
""": """
**Solution.** Sur `sw1`, la table bridge `raguard` ci-dessus (port du routeur `eth0`). La RA pirate
de la sonde (`2001:db8:bad::/64`) venue du port de l'attaquant est jetée, donc `probe1` ne garde
que la route de `router1`.
""",
    "sw1 drops RAs that do not come from the router's port": "sw1 jette les RA qui ne viennent pas du port du routeur",
    "the rogue RA is blocked while the real one still passes": "la RA pirate est bloquée tandis que la vraie passe encore",
    "Part 2 — NDP spoofing": "Partie 2 — Usurpation NDP",
    "NDP inspection on sw2": "Inspection NDP sur sw2",
    """
On `sw2`, `victim2` ({v2}) and `server2` ({s2}) are hosts; a hidden attacker forges Neighbour
Advertisements claiming `server2`'s address is at the attacker's MAC.  You can see the principle
from `attacker2` with `atk6-parasite6 -l eth0`.

**Harden `sw2`** with NDP inspection: bind each port to the IPv6 address that belongs on it and drop
any NA whose target address is not the port's.
""": """
Sur `sw2`, `victim2` ({v2}) et `server2` ({s2}) sont des hôtes ; un attaquant caché forge des annonces
de voisin prétendant que l'adresse de `server2` est à la MAC de l'attaquant. Vous pouvez voir le
principe depuis `attacker2` avec `atk6-parasite6 -l eth0`.

**Durcissez `sw2`** avec l'inspection NDP : liez chaque port à l'adresse IPv6 qui lui appartient et
jetez toute NA dont l'adresse cible n'est pas celle du port.
""",
    """
**Hint 1.** NDP inspection is in section @@ref:ndp-spoof@@.  It is an nft bridge rule matching
`icmpv6 type nd-neighbor-advert` and the ND **target address** read raw with `@nh,384,128`.
""": """
**Indice 1.** L'inspection NDP est dans la section @@ref:ndp-spoof@@. C'est une règle nft bridge qui
correspond à `icmpv6 type nd-neighbor-advert` et à l'**adresse cible** ND lue brute avec
`@nh,384,128`.
""",
    """
**Hint 2.** On `sw2`, a `table bridge …`: one `icmpv6 type nd-neighbor-advert iifname "<port>"
@nh,384,128 <ip> accept` per host port, then `icmpv6 type nd-neighbor-advert drop`.  Port `eth0` is
`victim2`, `eth1` is `server2`.  Legitimate NDP must still work (the hosts still reach each other).
""": """
**Indice 2.** Sur `sw2`, une `table bridge …` : un `icmpv6 type nd-neighbor-advert iifname "<port>"
@nh,384,128 <ip> accept` par port d'hôte, puis `icmpv6 type nd-neighbor-advert drop`. Le port `eth0`
est `victim2`, `eth1` est `server2`. Le NDP légitime doit toujours fonctionner (les hôtes s'atteignent
toujours mutuellement).
""",
    """
**Hint 3.** On `sw2` (your addresses differ):

```
nft add table bridge ndinspect
nft 'add chain bridge ndinspect forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge ndinspect forward icmpv6 type nd-neighbor-advert iifname "eth0" @nh,384,128 {v2} accept
nft add rule bridge ndinspect forward icmpv6 type nd-neighbor-advert iifname "eth1" @nh,384,128 {s2} accept
nft add rule bridge ndinspect forward icmpv6 type nd-neighbor-advert drop
```
""": """
**Indice 3.** Sur `sw2` (vos adresses diffèrent) :

```
nft add table bridge ndinspect
nft 'add chain bridge ndinspect forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge ndinspect forward icmpv6 type nd-neighbor-advert iifname "eth0" @nh,384,128 {v2} accept
nft add rule bridge ndinspect forward icmpv6 type nd-neighbor-advert iifname "eth1" @nh,384,128 {s2} accept
nft add rule bridge ndinspect forward icmpv6 type nd-neighbor-advert drop
```
""",
    """
**Solution.** On `sw2`, the `ndinspect` bridge table binding `eth0`→`{v2}`, `eth1`→`{s2}`,
`eth2`→`{sp}`, then drop. The forger on `eth2` claims `server2`'s address, which is not `eth2`'s
binding, so its NA is dropped and `victim2` keeps `server2`'s real MAC.
""": """
**Solution.** Sur `sw2`, la table bridge `ndinspect` liant `eth0`→`{v2}`, `eth1`→`{s2}`,
`eth2`→`{sp}`, puis drop. Le faussaire sur `eth2` prétend détenir l'adresse de `server2`, qui n'est
pas la liaison d'`eth2`, donc sa NA est jetée et `victim2` conserve la vraie MAC de `server2`.
""",
    "sw2 drops NAs that do not match the port binding": "sw2 jette les NA qui ne correspondent pas à la liaison du port",
    "victim2 keeps server2's real MAC under the forged NA": "victim2 conserve la vraie MAC de server2 sous la NA forgée",
    "Part 3 — Rogue DHCPv6 server": "Partie 3 — Serveur DHCPv6 pirate",
    "DHCPv6 snooping on sw3": "DHCPv6 snooping sur sw3",
    """
`sw3` joins the legitimate DHCPv6 server `server3` (port `eth0`), a hidden **rogue** DHCPv6 server
(another port) and a client.  The rogue server answers the clients.

**Harden `sw3`** so that DHCPv6 **server** messages are accepted only from the real server's port.
""": """
`sw3` relie le serveur DHCPv6 légitime `server3` (port `eth0`), un serveur DHCPv6 **pirate** caché (un
autre port) et un client. Le serveur pirate répond aux clients.

**Durcissez `sw3`** pour que les messages de **serveur** DHCPv6 ne soient acceptés que depuis le port
du vrai serveur.
""",
    """
**Hint 1.** The rule and the reason (server messages come from UDP source port 547) are in section
@@ref:dhcp6@@.  It is an nft bridge rule.
""": """
**Indice 1.** La règle et la raison (les messages de serveur viennent du port source UDP 547) sont
dans la section @@ref:dhcp6@@. C'est une règle nft bridge.
""",
    """
**Hint 2.** On `sw3`, a `table bridge …`: `iifname != "eth0" udp sport 547 drop` (`eth0` is the real
server's port).  The client must still get an answer from `server3`.
""": """
**Indice 2.** Sur `sw3`, une `table bridge …` : `iifname != "eth0" udp sport 547 drop` (`eth0` est le
port du vrai serveur). Le client doit toujours recevoir une réponse de `server3`.
""",
    """
**Hint 3.** On `sw3`:

```
nft add table bridge dhcp6snoop
nft 'add chain bridge dhcp6snoop forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge dhcp6snoop forward iifname != "eth0" udp sport 547 drop
```
""": """
**Indice 3.** Sur `sw3` :

```
nft add table bridge dhcp6snoop
nft 'add chain bridge dhcp6snoop forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge dhcp6snoop forward iifname != "eth0" udp sport 547 drop
```
""",
    """
**Solution.** On `sw3`, the `dhcp6snoop` bridge table above. A SOLICIT from `client3` then sees only
`server3`'s DUID, not the rogue server at `{rogue}`.
""": """
**Solution.** Sur `sw3`, la table bridge `dhcp6snoop` ci-dessus. Un SOLICIT de `client3` ne voit alors
que le DUID de `server3`, pas le serveur pirate à `{rogue}`.
""",
    "sw3 drops DHCPv6 server messages off the server port": "sw3 jette les messages de serveur DHCPv6 hors du port du serveur",
    "only the legitimate DHCPv6 server answers the client": "seul le serveur DHCPv6 légitime répond au client",
    "Part 4 — RA / prefix flood": "Partie 4 — Inondation de RA / de préfixes",
    "Rate-limit RAs on sw4": "Limiter le débit des RA sur sw4",
    """
On `sw4`, a flood of Router Advertisements with many prefixes fills the hosts' neighbour and route
tables.  See it from `attacker4`:

```
timeout 5 atk6-flood_router26 eth0
```

**Harden `sw4`**: rate-limit Router Advertisements on the bridge, so only a few a second pass and a
flood can no longer fill the tables.
""": """
Sur `sw4`, une inondation d'annonces de routeur avec de nombreux préfixes remplit les tables de
voisins et de routes des hôtes. Observez-la depuis `attacker4` :

```
timeout 5 atk6-flood_router26 eth0
```

**Durcissez `sw4`** : limitez le débit des annonces de routeur sur le pont, de sorte que seules
quelques-unes par seconde passent et qu'une inondation ne puisse plus remplir les tables.
""",
    """
**Hint 1.** The rate limit is in section @@ref:ra-flood@@.  It is an nft bridge rule with a `limit
rate` on `icmpv6 type nd-router-advert`.
""": """
**Indice 1.** La limitation de débit est dans la section @@ref:ra-flood@@. C'est une règle nft bridge
avec un `limit rate` sur `icmpv6 type nd-router-advert`.
""",
    """
**Hint 2.** On `sw4`, a `table bridge …`: `icmpv6 type nd-router-advert limit rate 5/second accept`
then `icmpv6 type nd-router-advert drop`.  A legitimate RA still passes; a flood is capped.
""": """
**Indice 2.** Sur `sw4`, une `table bridge …` : `icmpv6 type nd-router-advert limit rate 5/second
accept` puis `icmpv6 type nd-router-advert drop`. Une RA légitime passe encore ; une inondation est
plafonnée.
""",
    """
**Hint 3.** On `sw4`:

```
nft add table bridge ralimit
nft 'add chain bridge ralimit forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge ralimit forward icmpv6 type nd-router-advert limit rate 5/second accept
nft add rule bridge ralimit forward icmpv6 type nd-router-advert drop
```
""": """
**Indice 3.** Sur `sw4` :

```
nft add table bridge ralimit
nft 'add chain bridge ralimit forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge ralimit forward icmpv6 type nd-router-advert limit rate 5/second accept
nft add rule bridge ralimit forward icmpv6 type nd-router-advert drop
```
""",
    """
**Solution.** On `sw4`, the `ralimit` bridge table above. The grader floods 40 prefixes under
`{flood}`; with the limit, `probe4` installs only a few routes of that base.
""": """
**Solution.** Sur `sw4`, la table bridge `ralimit` ci-dessus. La sonde inonde 40 préfixes sous
`{flood}` ; avec la limite, `probe4` n'installe que quelques routes de cette base.
""",
    "sw4 rate-limits Router Advertisements": "sw4 limite le débit des annonces de routeur",
    "an RA flood no longer fills the route table": "une inondation de RA ne remplit plus la table de routes",
    "Bonus — MACsec": "Bonus — MACsec sur le lien",
    "Bonus: MACsec between victim2 and server2": "Bonus : MACsec entre victim2 et server2",
    """
Set up **MACsec** between `victim2` and `server2` over `eth0`, with a shared key, and give each a
`macsec0` address in {mnet} (`victim2` → {v}, `server2` → {s}).  `victim2` must reach `server2` over
`macsec0`; `sw2` then carries only encrypted frames, and no L2 attack reaches.
""": """
Mettez en place **MACsec** entre `victim2` et `server2` par-dessus `eth0`, avec une clé partagée, et
donnez à chacun une adresse `macsec0` dans {mnet} (`victim2` → {v}, `server2` → {s}). `victim2` doit
atteindre `server2` par `macsec0` ; `sw2` ne transporte alors que des trames chiffrées, et aucune
attaque L2 n'aboutit.
""",
    """
**Hint 1.** The commands are in section @@ref:macsec@@: `ip link add macsec0 link eth0 type macsec`,
`ip macsec add macsec0 tx/rx sa …`, then an IPv6 address on `macsec0`.  Both ends share the same key.
""": """
**Indice 1.** Les commandes sont dans la section @@ref:macsec@@ : `ip link add macsec0 link eth0 type
macsec`, `ip macsec add macsec0 tx/rx sa …`, puis une adresse IPv6 sur `macsec0`. Les deux extrémités
partagent la même clé.
""",
    """
**Hint 2.** Each side needs a **tx** association and a **rx** one keyed on the **peer's** MAC (read
it with `ip link show eth0` on the other machine).  Then `ip -6 addr add … dev macsec0`,
`ip link set macsec0 up`, and `ping -6` the peer's `macsec0` address.
""": """
**Indice 2.** Chaque côté a besoin d'une association **tx** et d'une **rx** indexée sur la MAC du
**pair** (lisez-la avec `ip link show eth0` sur l'autre machine). Puis `ip -6 addr add … dev macsec0`,
`ip link set macsec0 up`, et un `ping -6` vers l'adresse `macsec0` du pair.
""",
    """
**Hint 3.** The `macsec` kernel module must be available.  On each machine: add `macsec0`, its tx SA
(key 01 …) and the rx SA for the peer (same key), `ip -6 addr add {v} dev macsec0` on `victim2`
(`{s}` on `server2`), `ip link set macsec0 up`, then `ping -6 {sip}` from `victim2`.
""": """
**Indice 3.** Le module noyau `macsec` doit être disponible. Sur chaque machine : ajoutez `macsec0`,
sa SA tx (`key 01 …`) et la SA rx pour le pair (même clé), `ip -6 addr add {v} dev macsec0` sur
`victim2` (`{s}` sur `server2`), `ip link set macsec0 up`, puis `ping -6 {sip}` depuis `victim2`.
""",
    """
**Solution.** `macsec0` over `eth0` on `victim2` and `server2` with a shared key, addresses `{v}` /
`{s}`, and a ping over it.
""": """
**Solution.** `macsec0` par-dessus `eth0` sur `victim2` et `server2` avec une clé partagée, adresses
`{v}` / `{s}`, et un ping par-dessus.
""",
    "MACsec between victim2 and server2, a ping over it": "MACsec entre victim2 et server2, un ping par-dessus",
}}
