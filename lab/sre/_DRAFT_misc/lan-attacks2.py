"""Switch attacks and defences (layer 2 / IPv4): the attacks a switch sees and the defences that
belong on the switch.  English first, the French in ``_TRANSLATIONS['fr']``.

Companion of ``lan-attacks.py`` (ARP poisoning, rogue DHCP, ICMP redirect, with host-side
defences).  Here every defence is a **Linux-bridge** feature, so in each part the "switch" is a
machine ``swN`` running a Linux bridge that the student hardens, and each host hangs off its own
bridge port (one hub per ``sw`` interface, exactly one host on it), so ``swN`` behaves like a
managed switch.  The pattern is that of ``dos.py`` / ``icmp-tunnel.py``: every attack is capped and
stays in the lab; the student runs it from an attacker host to see it, then configures the defence;
a hidden ``probe`` grades behaviourally (the defence is read on ``swN`` **and** the attack is
confirmed blocked while legitimate traffic still passes).

Independent sites, one per part (``lib/switch_security.py`` has the helpers, ``lib/switch_probe.py``
the grader's scapy-free probe; the image is ``security13`` = base13 + the offensive command-line
tools):

1. MAC flooding (14): a1 floods random source MACs (``macof``) → the switch floods unicast to the
   attacker.  Defence: port security (a locked bridge port) on the host ports of ``sw1``.
2. Rogue DHCP server (14): a hidden rogue DHCP server answers the clients with a false gateway.
   Defence: DHCP snooping — an nft bridge rule accepting DHCP server messages only from the real
   server's port on ``sw2``.
3. The native-VLAN trap (14): an untagged frame on a trunk lands in the port's native VLAN, so a
   trunk whose native is a user VLAN lets an attacker reach it.  Defence: native-VLAN hygiene on
   the VLAN-aware bridge ``sw3`` (the trunk's native VLAN an id no host uses).
4. STP root takeover (16): superior BPDUs make an attacker the spanning-tree root.  Defence: root
   guard (``root_block``) and BPDU guard (``guard``) on the edge port of ``sw4``.
5. ARP spoofing (14): a hidden forger poisons a victim's neighbour cache.  Defence: dynamic ARP
   inspection — an nft bridge rule binding each port's ARP sender IP and MAC on ``sw5``.
6. IP source spoofing (12): a host sends with a neighbour's source address.  Defence: IP source
   guard — an nft bridge rule binding each port's source IP and MAC on ``sw6``.
7. TLS interception after a man in the middle (16): the secret of a cleartext site is read by the
   man in the middle.  Defence: HTTPS with a trusted certificate, HSTS and an HTTP→HTTPS redirect
   on ``web7`` (the forged certificate of the interceptor is then refused and the downgrade blocked).
Bonus (6): MACsec between two hosts of a switch, so the switch carries only ciphertext.

States: ``initial`` (each site set up with its defence absent and the attack reachable),
``solve_part1``..``solve_part7``, ``solve_bonus``, ``final``.  Grading: a structural read of the
switch gated with the behavioural probe, so an untouched project scores 0 and each part stands
alone.  26 machines (6 hidden probes); weight from the image.  Checked offline with
``audit.py``; the live behaviour (bridge features per engine, MACsec, the probes) is verified on a
test host.
"""
import random
import secrets
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network
from typing import Dict, List

from SRE import params
from SRE.lib_sre import (Data0, Grade0, NetScheme0, hint, info_subtitle, info_toc, instructor,
                         make_tr, no_tr, sre_state)
from ips import random_ipv4networks, random_mac_address
import switch_security as ss
import bridging
import arp
import dhcp

default_language = "en"
tr = make_tr(default_language)

title = tr("Switch attacks and defences", fr="Attaques et parades sur les switchs")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
allow_user_states = True
export_kathara_project = True
eval_interval_without_exam_mode = 120
eval_before_exit = True

IMG = params.sre_docker_image("security13")
MAC_PREFIX = "02:53:52"               # locally administered ("SR" + random): the fixed lab MACs
DOMAIN = "lab"
PING = "ping -c 2 -w 3"

# ---------------------------------------------------------------------------
# machines, hubs (one per bridge port), interface indices
# ---------------------------------------------------------------------------

MACHINES = [
    "sw1", "a1", "h1",
    "sw2", "srv2", "rogue2", "a2",
    "sw3", "a3", "probe3",
    "sw4", "a4", "probe4", "h4",
    "sw5", "victim5", "a5", "spy5",
    "sw6", "a6", "h6", "probe6",
    "sw7", "web7", "mitm7", "probe7",
]
HIDDEN = {"rogue2", "probe3", "probe4", "spy5", "probe6", "probe7"}
#: the switches (a Linux bridge inside each) and, for each, the ordered list of its bridge ports
SWITCH_PORTS = {
    "sw1": ["eth0", "eth1"],
    "sw2": ["eth0", "eth1", "eth2"],
    "sw3": ["eth0", "eth1"],
    "sw4": ["eth0", "eth1"],
    "sw5": ["eth0", "eth1", "eth2"],
    "sw6": ["eth0", "eth1"],
    "sw7": ["eth0", "eth1", "eth2"],
}
#: {hub network: {machine: interface index}}; a hub joins one switch port to its host(s)
_TOPOLOGY = {
    "n1a": {"sw1": 0, "a1": 0},
    "n1h": {"sw1": 1, "h1": 0},
    "n2s": {"sw2": 0, "srv2": 0},
    "n2r": {"sw2": 1, "rogue2": 0},
    "n2c": {"sw2": 2, "a2": 0},
    "n3t": {"sw3": 0, "a3": 0, "probe3": 0},     # the trunk port: attacker + the grader's sender
    "n3v": {"sw3": 1, "probe3": 1},              # the victim VLAN access port: the grader's sniffer
    "n4a": {"sw4": 0, "a4": 0, "probe4": 0},     # the edge port: attacker + the grader's BPDU sender
    "n4h": {"sw4": 1, "h4": 0},
    "n5v": {"sw5": 0, "victim5": 0},
    "n5a": {"sw5": 1, "a5": 0},
    "n5s": {"sw5": 2, "spy5": 0},                # the hidden forger's port
    "n6a": {"sw6": 0, "a6": 0, "probe6": 0},
    "n6h": {"sw6": 1, "h6": 0, "probe6": 1},
    "n7w": {"sw7": 0, "web7": 0},
    "n7m": {"sw7": 1, "mitm7": 0},
    "n7p": {"sw7": 2, "probe7": 0},
}
#: machines whose bridge-facing MAC is fixed (a binding in a reference nft rule, a forged frame, or
#: the MACsec peer of the bonus names it): the student reads them and the solutions hardcode them
FIXED_MAC = {"a1", "h1", "victim5", "a5", "spy5", "a6", "h6"}
#: {machine: (subnet key, host part)} for the static IPv4 address put on its eth0 by `initial`
ADDR = {
    "a1": ("lan1", 11), "h1": ("lan1", 12),
    "srv2": ("lan2", 1), "rogue2": ("lan2", 66),
    "victim5": ("lan5", 11), "a5": ("lan5", 12), "spy5": ("lan5", 13),
    "a6": ("lan6", 11), "h6": ("lan6", 12),
    "web7": ("lan7", 11), "mitm7": ("lan7", 12), "probe7": ("lan7", 13),
}
#: the DHCP ranges of site 2 (the legit server and the rogue one)
DHCP_RANGE = (100, 150)
ROGUE_RANGE = (200, 210)
SPOOF_PART6 = 99                      # an unused host part of lan6: the spoofed source of part 6
WEB_HOST = f"web7.{DOMAIN}"          # the TLS name of part 7 (the certificate's SAN)

# ---------------------------------------------------------------------------
# the static lab certificate authority and the web7 server certificate (part 7).  Not secret: a
# fixed CA so the grader can validate web7's HTTPS the same way in every instance.  The student
# enables HTTPS with the provided certificate; the attacker's forged one is then refused.
# ---------------------------------------------------------------------------

CA_CERT = """-----BEGIN CERTIFICATE-----
MIIDHjCCAgagAwIBAgIUM7QcErChb4BLZbgeHdXtNPRWyNQwDQYJKoZIhvcNAQEL
BQAwLzETMBEGA1UECgwKU1JFIExhYiBDQTEYMBYGA1UEAwwPU1JFIExhYiBSb290
IENBMB4XDTI2MTIyOTEyMDIwN1oXDTQ2MTIyNDEyMDIwN1owLzETMBEGA1UECgwK
U1JFIExhYiBDQTEYMBYGA1UEAwwPU1JFIExhYiBSb290IENBMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvI3104CnZ9PLFKstBwPltnyzIPlt4pnm6sZr
jDNXpENFm3kKvJQwVDqN4FoTFH9ub530QIuU9dwDUG8FatUB/18PeAB3/CMcRByC
NKyfE2mVlBrrsMqPY7L9la1gxrxJUjPvVG5QilMWyljlgSlAfcEqRcW2hmsD+gqK
2eV29kJAoyke2nc0wBw2DqWfxlrTemiPzBpZAttRie9mtO/lDextx/Op+GDpsT6l
3FvQPIdfOfi+tEiVRVnwJya6aQT+zPywxMcLW7oo1diJ493ivJ4NC2SAc3qe7xXS
0WZgpVhwDaDkKONmpxQ+gy+hzHgm+P0MYjUUI0JsnkDSiw7iQwIDAQABozIwMDAd
BgNVHQ4EFgQUjKY2KxXhkYpamP0nOVBp0nXFiqQwDwYDVR0TAQH/BAUwAwEB/zAN
BgkqhkiG9w0BAQsFAAOCAQEAewX6M3acjLw5OeRzaVVlPSVw7ddPb2cxt17SygAa
MT5oDZaZuFJc/Z7qvDogceJNbReCGSrjE0stpoQHqYE9UXXm7II8kmGqJfJnRtOH
ct8pQWY2AfmJOVJ6qK85mq3/e7/7MsdxcKVYI6Dx9R6lJv2g5Yv4/SkAUpA9x8k6
iDiVijhNwZw/+yow/fQ4GilwDespwJzEw5on9TS7V++LgUEAJPUux6B1WUW9zo1j
eeozu9w/8q3q3hdifNckJtWSFm65w0P74zLXNjqQMUtknWjeJwYcRF+s2qzKbKVw
c4TU5AjWDpT0FmweNqBxZ9DO0pAowHKYVcqhWAxj0kminA==
-----END CERTIFICATE-----
"""
WEB7_CERT = """-----BEGIN CERTIFICATE-----
MIIDJjCCAg6gAwIBAgIUdV3ljm4Axzx6XkSvkodHQQsZ7GUwDQYJKoZIhvcNAQEL
BQAwLzETMBEGA1UECgwKU1JFIExhYiBDQTEYMBYGA1UEAwwPU1JFIExhYiBSb290
IENBMB4XDTI2MTIyOTEyMDIwN1oXDTM2MTIyNjEyMDIwN1owJTEQMA4GA1UECgwH
U1JFIExhYjERMA8GA1UEAwwId2ViNy5sYWIwggEiMA0GCSqGSIb3DQEBAQUAA4IB
DwAwggEKAoIBAQCf8lRCMzCD5qjb8+V9pVLxBm6lIQOqG8Dk80a4xusPXG9SpFJc
SKwE2cXOaMS9DKObLOJstbcNsR1M0Z02FZv6w0vRsXg59iqL4LoC5waux/boTp7G
Rs3apWQOuxTFjfxYLt6Skx6JFpBzz7288UrjIbvT6qgwNAOeUbUT5E3bc3fq00+b
Q2B00ORat6XZbZYPEdzbQapDcDo9NwZwxowVnxNls5pBNur0Pzd4p9P1eQ+vd5T3
iwHiLW32M17onoVBA/jxgz81qV6PplSeE41ZOKA9eQhJpyosvDHrrkQbVj6Vwqcd
euBWM/CQNGDLfhPjIYuteirDPTYs9wJZsfajAgMBAAGjRDBCMBMGA1UdEQQMMAqC
CHdlYjcubGFiMAkGA1UdEwQCMAAwCwYDVR0PBAQDAgWgMBMGA1UdJQQMMAoGCCsG
AQUFBwMBMA0GCSqGSIb3DQEBCwUAA4IBAQAu2juE1Ve7UaiJt4IRbA4H5O+HypmF
fHb8keAAdeAyebA6UpR0QwW5Mn11944Y67JPGAKiOLuNWBspevpSPVUhIJQxEuCA
Kq8hkQ3fQ3FzZ3B91zYGZmqwB5jgBS0PJGkYmdA4WyTP535uJ5/reGIX/jPQrs6M
63PwDb3oFhFmQx2EM2s6v0HiXNiDUHjNXB6o/23dEQHj6IpFUGAwb2suIqvFTe9l
HCuQqufPDd+gl685dLMakhyrWBvmvHF5xyM4BWiGxf00oHmF2dptTdA0kxkYAUqf
5PCCheE1dXx8tE4rUYNpuOIfcyb8ujjQkVlucWKpAq/AEWKgHOf6j8lf
-----END CERTIFICATE-----
"""
WEB7_KEY = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCf8lRCMzCD5qjb
8+V9pVLxBm6lIQOqG8Dk80a4xusPXG9SpFJcSKwE2cXOaMS9DKObLOJstbcNsR1M
0Z02FZv6w0vRsXg59iqL4LoC5waux/boTp7GRs3apWQOuxTFjfxYLt6Skx6JFpBz
z7288UrjIbvT6qgwNAOeUbUT5E3bc3fq00+bQ2B00ORat6XZbZYPEdzbQapDcDo9
NwZwxowVnxNls5pBNur0Pzd4p9P1eQ+vd5T3iwHiLW32M17onoVBA/jxgz81qV6P
plSeE41ZOKA9eQhJpyosvDHrrkQbVj6VwqcdeuBWM/CQNGDLfhPjIYuteirDPTYs
9wJZsfajAgMBAAECggEABauOQuyHcN2cwqaYtGwUdSWKIM6ugqzKMubQhoNl8naP
hO/88kP3QsX1/7VYgbuXEmZOC2Mjv3E2CmYFIaI0rd6XhP8HT1+DlM+qK6krl2DQ
xxDmcXDLVZyp+X9QIxkl+ka34dCKWa5gzGI8cs+UNo1L5QOhsIr5GxDNddkqZp5y
dHaxg643lm2ogWiVP+JNNBeEVFVMVyB55IVfA8sQmdRyLZfIPmoCqti5+HphY1Ph
4wThZSAEYWzkLo3Ls4GMntg45xZ+CraLXEVbUz6esBfUEBaAlicnRCKZ5DySXX8k
WtaGKm/uwiryurwv2MCy5TJh4yDbc6lL+rbhX9VdsQKBgQDLSIbHx0+zoWXpgtMq
oTKt8iAdGfsbh0BaoYlh/NvClYpwAFVseD9v9ThBYPeoAuvB+7YBVZuqW6S6Qlq2
T5yhotnrtdPiEYP2qi7lgPklB0/gOeE1rTgEDvVeuob9CPJHXBZDqcbBOE0gCdRI
PXtagRbSMPKrOpJEoFjNb10+8QKBgQDJbMlJt8BR55aZfu2LHMbQW3OokN3v11MT
j+c2M9hR+tjWm2tlulmMxjcDLrCYGKAOUmL05R2ClRT4ehlmJ3Eko/dqQLidybdd
KY+Wc2Aes61itHiIN411o+xaIpzWTD0Kp1W8dIToC3SVNmYohEEE6tqYnbwuaU2I
WfrgShR20wKBgCnViB8u7kEKUv3GNYzNVa+kZ2V1xk54/A5qteobbmJSAgZgmzPS
X0O8FFKoEO9bgocONPt7UaiyaWkHZMGmCpbc+7ndVnhsoFqv1SzX6O3s3kxHvQgd
2KxFI8vV2RfTsoBq/A36r3NuEbkpLK2dMXiDnl2tQxNn31gOI5hLdcYRAoGAZ9MI
SlRJ8K30BbjUTrGNlVaeXlQV4gvWia3SWzEMHu2zGaPRDwWoJRUCxEQryKpgziEP
WvZCaM3Zml6teud3vZA69uzXfJW+S2oh1kYwVIL/K3Kk8mnYI7xUFv3iY9+2Uyh/
2/0fiNBmzobUz6ukLBm2hZZAqpei3FatJzFoLPsCgYEAsuRHn8FwU369iwh7lYG3
Ubh8uCVnwlQnpjs6jEj+JMKo7qYCty4DZ4LUsMW+cigBnosDLJ+8mw+Ma/UXY0ZE
w4n9VIlPgW2ILYo3z7aCIwQVlkptaeXmI8YTH6wMhZ907IbmblmgbvalFGGuDN2N
vXAdunal9Q3dzHvWSWtE2V8=
-----END PRIVATE KEY-----
"""


# ---------------------------------------------------------------------------
# Data: the values of the instance (rule 16)
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    user_vlan_a: int = 10            # the victim VLAN of site 3 (an access port)
    user_vlan_b: int = 20            # a second user VLAN carried on the trunk
    native_vlan: int = 909           # the unused VLAN the native should become (the hygiene)
    secret: str = "secret"           # the token web7 serves (read by the MITM, typed in part 7)

    @classmethod
    def generate(cls):
        data = cls()
        # six /24 networks, one per site that is addressed (site 3 and 4 are layer 2 only)
        nets = random_ipv4networks(masks=[24, 24, 24, 24, 24, 24], from_private_network=True,
                                   exclude=[IPv4Network("172.17.0.0/16")])
        data.nets.lan1, data.nets.lan2, data.nets.lan5, data.nets.lan6, data.nets.lan7 = nets[:5]
        # the MACsec bonus subnet of site 1 (a /30 on macsec0 of a1 and h1)
        data.nets.mlan1 = random_ipv4networks(masks=30, from_private_network=True,
                                              exclude=list(nets))[0]
        for machine, (key, part) in ADDR.items():
            net = getattr(data.nets, key)
            setattr(data.ips, machine, IPv4Interface(f"{net.network_address + part}/{net.prefixlen}"))
        data.ips.a1_m = IPv4Interface(f"{data.nets.mlan1.network_address + 1}/30")
        data.ips.h1_m = IPv4Interface(f"{data.nets.mlan1.network_address + 2}/30")
        data.ips.spoof6 = IPv4Interface(
            f"{data.nets.lan6.network_address + SPOOF_PART6}/{data.nets.lan6.prefixlen}")
        # the fixed MAC addresses the students read and the solutions name
        keys = sorted(FIXED_MAC)
        macs = random_mac_address(prefix=MAC_PREFIX, n=len(keys))
        for key, mac in zip(keys, random.sample(macs, len(macs))):
            setattr(data.macs, key, mac)
        # three distinct VLAN ids (not 1): two user VLANs and the unused native of the hygiene
        vlans = random.sample(range(10, 200), 3)
        data.user_vlan_a, data.user_vlan_b = vlans[0], vlans[1]
        data.native_vlan = 900 + vlans[2]           # well away from the user VLANs
        data.secret = "FLAG-" + secrets.token_hex(4)
        return data


def mac_text(mac) -> str:
    return bridging.normalize_mac(mac)


# ---------------------------------------------------------------------------
# NetScheme: topology, course, states
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {name: ({"image": IMG, "hidden": True} if name in HIDDEN
                             else {"image": IMG}) for name in MACHINES}
    # every hub is a plain collision domain; the switching is done by the Linux bridge of each swN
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

    # --- small helpers shared by initial and the solve states ---------------------------------

    def _dnsmasq(self, machine: str, lo: int, hi: int, gateway) -> str:
        net = self.data.nets.lan2
        low = net.network_address + lo
        high = net.network_address + hi
        gw = str(gateway).split('/')[0]
        return (f"dnsmasq --conf-file=/dev/null --interface=eth0 --bind-interfaces --no-ping "
                f"--dhcp-authoritative --dhcp-range={low},{high},2m "
                f"--dhcp-option=3,{gw} --dhcp-option=6,{gw}")

    def _nginx_conf(self, tls: bool) -> str:
        secret = self.data.secret
        if not tls:
            return ("events {}\nhttp {\n"
                    "    server {\n"
                    "        listen 80 default_server;\n"
                    f"        server_name {WEB_HOST};\n"
                    f"        location / {{ return 200 \"SECRET={secret}\\n\"; }}\n"
                    "    }\n}\n")
        return ("events {}\nhttp {\n"
                "    server {\n"
                "        listen 80 default_server;\n"
                f"        server_name {WEB_HOST};\n"
                "        return 308 https://$host$request_uri;\n"
                "    }\n"
                "    server {\n"
                "        listen 443 ssl default_server;\n"
                f"        server_name {WEB_HOST};\n"
                "        ssl_certificate /etc/ssl/web7.crt;\n"
                "        ssl_certificate_key /etc/ssl/web7.key;\n"
                "        add_header Strict-Transport-Security \"max-age=31536000\" always;\n"
                f"        location / {{ return 200 \"SECRET={secret}\\n\"; }}\n"
                "    }\n}\n")

    def _start_nginx(self, tls: bool, step: int = 1):
        self.file("web7", "/etc/nginx/nginx.conf", self._nginx_conf(tls), step=step)
        self.cmd("web7", "nginx -t && (nginx -s reload 2>/dev/null || nginx)", step=step)

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("The switch and its MAC table"), tag="switch")
            + tr("""
A **switch** (a *bridge*) forwards Ethernet frames between its **ports**.  It learns where each
machine is by reading the **source** MAC address of every frame: the pair *(MAC, port)* goes into
its **forwarding database** (the *FDB*, or MAC table).  A frame for a known destination is sent to
that one port; a frame for an **unknown** destination (or a broadcast) is **flooded** to every
port.  A switch therefore normally keeps the unicast traffic of two machines off the other ports —
which is exactly what some of the attacks below defeat.

On Linux a switch is a **bridge** device.  In this lab each switch is a machine `swN` whose
interfaces are enslaved into a bridge `br0`, one interface per host:

```
ip link add name br0 type bridge
ip link set eth0 master br0 ; ip link set eth0 up
ip link set br0 up
bridge link show        # the ports and their state
bridge fdb show br br0  # the MAC table (learned entries have no "permanent")
```
""")
            + info_subtitle(tr("Flooding the MAC table"), tag="mac-flood")
            + tr("""
The FDB has a finite size.  If an attacker sends a storm of frames with **random source MAC
addresses**, the table fills with junk and the switch can no longer hold the real entries: it falls
back to **flooding** every unicast frame to every port.  The attacker then sees traffic meant for
other machines — a switch turned into a hub.  `macof` (of the `dsniff` package) does this:

```
macof -i eth0        # a storm of random-source frames (cap it: timeout 5 macof -i eth0)
```

**Defence — port security (a *locked* port).**  A port that should see only one known host need not
learn addresses at all.  Turn dynamic learning off, **lock** the port so a frame from an unknown
source MAC is dropped (not learned, not flooded), and authorise the host's own MAC with a **static**
FDB entry.  A MAC flood from that port then goes nowhere, while the host's own traffic still passes.

```
bridge link set dev eth0 learning off
bridge link set dev eth0 locked on
bridge fdb add 02:53:52:aa:bb:cc dev eth0 master static   # the host's own MAC
bridge -d link show eth0        # shows "learning off ... locked on"
```
""")
            + info_subtitle(tr("Rogue DHCP and DHCP snooping"), tag="dhcp")
            + tr("""
A machine configured by **DHCP** broadcasts "who configures me?"; **any** machine on the segment may
answer.  A **rogue DHCP server** answers first with its own address as the **gateway** and resolver:
the victim then sends all its traffic through the attacker (a man in the middle), or is simply cut
off.  (The sibling attack, **DHCP starvation**, drains the real server's pool with thousands of
requests so only the rogue is left to answer.)

**Defence — DHCP snooping.**  A DHCP **server** message (`DHCPOFFER`, `DHCPACK`) always comes from
UDP **source port 67**.  A client never sends one.  So a switch should accept server messages on the
**one** port where the real server lives and drop them everywhere else.  On a Linux bridge this is an
nftables rule in the **bridge** family, on the `forward` hook:

```
nft add table bridge dhcpsnoop
nft 'add chain bridge dhcpsnoop forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge dhcpsnoop forward iifname != "eth0" udp sport 67 drop
```

(`eth0` is the switch port of the **legitimate** server.)  A rogue server on any other port can no
longer answer the clients.
""")
            + info_subtitle(tr("VLANs and the native-VLAN trap"), tag="vlan")
            + tr("""
A **VLAN** splits one switch into several virtual switches: each port belongs to a VLAN, and a frame
never leaves its VLAN.  A **trunk** port carries several VLANs, each frame **tagged** (802.1Q) with
its VLAN id — except the **native VLAN**, whose frames travel **untagged**.  On a Linux bridge this
is a *VLAN-aware* bridge (`vlan_filtering 1`), configured with `bridge vlan`:

```
ip link set br0 type bridge vlan_filtering 1
bridge vlan add dev eth1 vid 10 pvid untagged     # an access port in VLAN 10
bridge vlan add dev eth0 vid 10                    # a trunk carrying VLAN 10 tagged
```

A port's **PVID** is the VLAN an **untagged** frame is put in.  The trap: if a trunk's native
(PVID) VLAN is a **user** VLAN, then an attacker on the trunk who sends an **untagged** frame lands
straight in that user VLAN — reaching machines it should not.  (The classic *double-tagging* attack
exploits the same native VLAN across two switches.)

**Defence — native-VLAN hygiene.**  Make the trunk's native VLAN an id **no host uses** (and do not
carry it to any access port).  An untagged frame then lands in that empty VLAN and reaches nobody.
""")
            + info_subtitle(tr("Spanning tree and its takeover"), tag="stp")
            + tr("""
To survive loops, switches run the **Spanning Tree Protocol**: they elect a **root** (the switch
with the lowest *bridge id* = priority then MAC) and block the ports that would make a loop.  They
exchange **BPDUs** (bridge protocol data units) to do it.  An attacker who injects **superior**
BPDUs (a lower priority) becomes the **root**: the tree reconverges through the attacker, who now
sees or disrupts the traffic.

**Defence — guards on the edge ports.**  A port facing a host should never receive BPDUs, and must
never let an outsider become root:

```
bridge link set dev eth0 root_block on    # root guard: a superior BPDU here is ignored
bridge link set dev eth0 guard on          # BPDU guard: BPDUs on this port are dropped
```

The switch then stays root whatever the attacker sends.  Read the tree with `ip -d link show br0`
(`root_id` = `bridge_id` means this switch is the root).
""")
            + info_subtitle(tr("ARP spoofing and dynamic ARP inspection"), tag="arp")
            + tr("""
**ARP** maps an IPv4 address to a MAC address, with no authentication: a machine believes any ARP
**reply** it receives.  An attacker sends forged replies — "the gateway is at **my** MAC" — and the
victim's cache is **poisoned**, sending the attacker all its traffic.  (`lan-attacks.py` defends
this on the **host**; here we defend it on the **switch**, for every host at once.)

**Defence — dynamic ARP inspection (DAI).**  The switch knows which IP and MAC belong on each port
(from DHCP snooping, or configured).  It accepts an ARP reply on a port only when its sender IP and
MAC are that port's binding, and drops every other reply:

```
nft add table bridge dai
nft 'add chain bridge dai forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge dai forward arp operation reply iifname "eth0" \\
    arp saddr ip 10.0.0.2 arp saddr ether 02:53:52:aa:bb:cc accept
nft add rule bridge dai forward arp operation reply drop
```

A forged reply from the wrong port, or claiming an IP that is not that port's, is dropped before it
reaches the victim.
""")
            + info_subtitle(tr("IP source guard"), tag="srcguard")
            + tr("""
A host can also lie about its **source IP address** (spoofing), to impersonate a neighbour or to
hide.  **IP source guard** binds each port to the IP (and MAC) that belongs on it and drops any
IPv4 frame whose source does not match — again an nftables rule in the **bridge** family:

```
nft add table bridge srcguard
nft 'add chain bridge srcguard forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge srcguard forward iifname "eth0" ether saddr 02:53:52:aa:bb:cc ip saddr 10.0.0.2 accept
nft add rule bridge srcguard forward iifname "eth0" ip saddr != 10.0.0.2 drop
```
""")
            + info_subtitle(tr("Man in the middle and TLS"), tag="tls")
            + tr("""
Several of the attacks above put the attacker **between** a client and a server (a *man in the
middle*).  Anything sent **in clear** — an HTTP page, a password, a secret — is then read and may be
changed.  The defence is not on the switch but in the **protocol**: **TLS** (HTTPS) encrypts the
traffic and **authenticates the server by its certificate**.  A man in the middle can only present a
**forged** certificate, which a client that checks it against a trusted **certificate authority**
refuses.

Two more points matter:

- **HSTS** (`Strict-Transport-Security`): a header telling the browser to use HTTPS **only** for
  this site from now on, so an attacker cannot **downgrade** it to HTTP.
- an **HTTP→HTTPS redirect**, so a first plain request is sent straight to the secure site.

```
# nginx: serve HTTPS, send HSTS, redirect HTTP
server { listen 80; server_name web7.lab; return 308 https://$host$request_uri; }
server {
    listen 443 ssl; server_name web7.lab;
    ssl_certificate /etc/ssl/web7.crt; ssl_certificate_key /etc/ssl/web7.key;
    add_header Strict-Transport-Security "max-age=31536000" always;
}
```
""")
            + info_subtitle(tr("Bonus: MACsec"), tag="macsec")
            + tr("""
**MACsec** (802.1AE) encrypts and authenticates every frame **on the wire**, between two machines,
below IP.  A switch (or an attacker) between them then carries only **ciphertext** and cannot read
or forge anything.  On Linux:

```
ip link add macsec0 link eth0 type macsec encrypt on
ip macsec add macsec0 tx sa 0 pn 1 on key 00 <32-hex-key>
ip macsec add macsec0 rx address <peer-mac> port 1
ip macsec add macsec0 rx address <peer-mac> port 1 sa 0 pn 1 on key 01 <32-hex-key>
ip addr add <addr> dev macsec0 ; ip link set macsec0 up
```

Both ends share the same keys; traffic then flows over `macsec0`, and a capture on the switch shows
only MACsec frames (ethertype `0x88e5`).

MACsec needs the `macsec` kernel module: the bonus is earned with the Docker-based engines (Kathara,
kathara-kvm); on a rootless engine the module may not be usable.
""")
        )

    # --- initial: every site set up, each with its defence absent ------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        # Site 1 — a plain switch; a1 and h1 addressed (the MAC-flood target)
        ss.build_bridge(self, "sw1", SWITCH_PORTS["sw1"])
        self.cmd("a1", f"ip addr add {d.ips.a1} dev eth0")
        self.cmd("h1", f"ip addr add {d.ips.h1} dev eth0")
        # Site 2 — a legit DHCP server and a hidden rogue one; a2 is a client (the grader's probe)
        ss.build_bridge(self, "sw2", SWITCH_PORTS["sw2"])
        self.cmd("srv2", f"ip addr add {d.ips.srv2} dev eth0")
        self.cmd("srv2", self._dnsmasq("srv2", DHCP_RANGE[0], DHCP_RANGE[1], d.ips.srv2))
        self.cmd("rogue2", f"ip addr add {d.ips.rogue2} dev eth0")
        self.cmd("rogue2", self._dnsmasq("rogue2", ROGUE_RANGE[0], ROGUE_RANGE[1], d.ips.rogue2))
        dhcp.install_dhcp_probe(net_scheme=self, machine="a2")
        # Site 3 — a VLAN-aware bridge whose trunk native is a USER VLAN (the trap)
        ss.build_bridge(self, "sw3", SWITCH_PORTS["sw3"], vlan_aware=True)
        # the trap: the trunk's native (PVID, untagged) VLAN is the user VLAN of the victim port
        ss.set_trunk_vlans(self, "sw3", "eth0", pvid=d.user_vlan_a, tagged=[d.user_vlan_b])
        self.cmd("sw3", f"bridge vlan del dev eth1 vid 1")
        self.cmd("sw3", f"bridge vlan add dev eth1 vid {d.user_vlan_a} pvid untagged")
        ss.install_switch_probe(net_scheme=self, machine="probe3")
        # Site 4 — STP on, no guard on the edge port
        ss.build_bridge(self, "sw4", SWITCH_PORTS["sw4"], stp=True)
        ss.install_switch_probe(net_scheme=self, machine="probe4")
        # Site 5 — a plain switch, the ARP victim and the hidden forger; no DAI
        ss.build_bridge(self, "sw5", SWITCH_PORTS["sw5"])
        for m in ("victim5", "a5", "spy5"):
            self.cmd(m, f"ip addr add {getattr(d.ips, m)} dev eth0")
        arp.install_arp_probe(net_scheme=self, machine="spy5")
        # Site 6 — a plain switch, a6 the bound host, h6 a peer; no source guard
        ss.build_bridge(self, "sw6", SWITCH_PORTS["sw6"])
        self.cmd("a6", f"ip addr add {d.ips.a6} dev eth0")
        self.cmd("h6", f"ip addr add {d.ips.h6} dev eth0")
        ss.install_switch_probe(net_scheme=self, machine="probe6")
        # Site 7 — a cleartext web server with the secret; the CA on the probe
        ss.build_bridge(self, "sw7", SWITCH_PORTS["sw7"])
        self.cmd("web7", f"ip addr add {d.ips.web7} dev eth0")
        self.cmd("mitm7", f"ip addr add {d.ips.mitm7} dev eth0")
        self.cmd("probe7", f"ip addr add {d.ips.probe7} dev eth0")
        self.file("web7", "/etc/ssl/web7.crt", WEB7_CERT)
        self.file("web7", "/etc/ssl/web7.key", WEB7_KEY, permissions=0o600)
        self.file("probe7", "/usr/local/share/ca.crt", CA_CERT)
        self._start_nginx(tls=False)

    # --- one helper per part, used by its solve_ state and by final ----------------------------

    def _solve_part1(self):
        d = self.data
        ss.set_port_security(self, "sw1", "eth0", d.macs.a1)   # a1's port, locked to a1's MAC
        ss.set_port_security(self, "sw1", "eth1", d.macs.h1)   # h1's port, locked to h1's MAC

    def _solve_part2(self):
        self.cmd("sw2", ss.nft_load_cmd(ss.dhcp_snoop_ruleset("eth0")))

    def _solve_part3(self):
        d = self.data
        # hygiene: the native VLAN becomes an unused id, and the former native user VLAN is now
        # carried tagged only (an untagged frame on the trunk lands in the empty native VLAN)
        self.cmd("sw3", f"bridge vlan del dev eth0 vid {d.user_vlan_a}")
        self.cmd("sw3", f"bridge vlan add dev eth0 vid {d.native_vlan} pvid untagged")
        self.cmd("sw3", f"bridge vlan add dev eth0 vid {d.user_vlan_a}")
        self.cmd("sw3", f"bridge vlan add dev eth0 vid {d.user_vlan_b}")

    def _solve_part4(self):
        ss.set_root_block(self, "sw4", "eth0")

    def _solve_part5(self):
        d = self.data
        bindings = {"eth0": (d.ips.victim5, d.macs.victim5),
                    "eth1": (d.ips.a5, d.macs.a5),
                    "eth2": (d.ips.spy5, d.macs.spy5)}
        self.cmd("sw5", ss.nft_load_cmd(ss.dai_ruleset(bindings)))

    def _solve_part6(self):
        d = self.data
        self.cmd("sw6", ss.nft_load_cmd(ss.source_guard_ruleset({"eth0": (d.ips.a6, d.macs.a6)})))

    def _solve_part7(self):
        self._start_nginx(tls=True)

    def _solve_bonus(self):
        d = self.data
        key = "0123456789abcdef0123456789abcdef"      # one shared SAK, both directions
        for me, peer, addr in (("a1", "h1", d.ips.a1_m), ("h1", "a1", d.ips.h1_m)):
            peer_mac = mac_text(getattr(d.macs, peer))
            self.cmd(me, "ip link add link eth0 macsec0 type macsec encrypt on")
            self.cmd(me, f"ip macsec add macsec0 tx sa 0 pn 1 on key 01 {key}")
            self.cmd(me, f"ip macsec add macsec0 rx address {peer_mac} port 1")
            self.cmd(me, f"ip macsec add macsec0 rx address {peer_mac} port 1 sa 0 pn 1 on key 01 {key}")
            self.cmd(me, f"ip addr add {addr} dev macsec0")
            self.cmd(me, "ip link set macsec0 up")

    @sre_state(user_allowed=False,
               description=tr("Part 1: solution (a locked port on sw1)",
                              fr="Partie 1 : solution (un port verrouillé sur sw1)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False,
               description=tr("Part 2: solution (DHCP snooping on sw2)",
                              fr="Partie 2 : solution (DHCP snooping sur sw2)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False,
               description=tr("Part 3: solution (native-VLAN hygiene on sw3)",
                              fr="Partie 3 : solution (hygiène du VLAN natif sur sw3)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False,
               description=tr("Part 4: solution (root and BPDU guard on sw4)",
                              fr="Partie 4 : solution (garde racine et garde BPDU sur sw4)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False,
               description=tr("Part 5: solution (dynamic ARP inspection on sw5)",
                              fr="Partie 5 : solution (inspection ARP dynamique sur sw5)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False,
               description=tr("Part 6: solution (IP source guard on sw6)",
                              fr="Partie 6 : solution (garde de source IP sur sw6)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False,
               description=tr("Part 7: solution (HTTPS, HSTS and the redirect on web7)",
                              fr="Partie 7 : solution (HTTPS, HSTS et la redirection sur web7)"))
    def solve_part7(self):
        self._solve_part7()

    @sre_state(user_allowed=False,
               description=tr("Bonus: solution (MACsec between a1 and h1)",
                              fr="Bonus : solution (MACsec entre a1 et h1)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False,
               description=tr("Reference solution: every part and the bonus.",
                              fr="Solution de référence : toutes les parties et le bonus."))
    def final(self):
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_part7()
        self._solve_bonus()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _server_ids(probe_result: dict, iface: str = "eth0") -> set:
    """The set of DHCP server identifiers (as strings) seen by a dhcp_probe DISCOVER."""
    ids = set()
    for _qid, replies in (probe_result.get(iface, {}) or {}).items():
        for reply in replies:
            sid = getattr(reply, "server_id", None)
            if sid:
                ids.add(str(sid))
    return ids


class Grade(Grade0):
    def grade(self):
        d = self.get_data()

        # ---- reads (every test registered unconditionally; combined afterwards) --------------
        set1 = ss.port_settings(self, "sw1")
        ping1_out, ping1_code = self.test("a1", f"{PING} {d.ips.h1.ip}", allow_error=True)

        snoop_rule = ss.ruleset_has(self, "sw2", "sport 67", "drop")
        dhcp_result = dhcp.dhcp_probe(self, "a2",
                                      {"interfaces": {"eth0": [dhcp.dhcp_probe_query("d2", "02:00:00:00:02:02")]}})
        ids = _server_ids(dhcp_result)

        vlans3 = bridging.get_bridge_vlans(self, "sw3")
        hop = ss.vlan_hop(self, "probe3", "eth0", "eth1", "SRE-HOP-" + d.secret[-4:], tags=())

        set4 = ss.port_settings(self, "sw4")
        ss.send_bpdu(self, "probe4", "eth0", step=1)
        root4 = ss.is_root(self, "sw4", step=2)

        dai_rule = ss.ruleset_has(self, "sw5", "arp", "reply", "drop")
        self.test("victim5", f"{PING} {d.ips.a5.ip}", step=1, allow_error=True)
        arp.arp_spoof(self, "spy5", "eth0", d.ips.a5.ip, d.macs.spy5, d.ips.victim5.ip,
                      d.macs.victim5, step=2)
        neigh5 = arp.get_neigh(self, "victim5", step=3)

        srcguard_rule = ss.ruleset_has(self, "sw6", "ip saddr", "drop")
        spoof = ss.source_spoof(self, "probe6", send_iface="eth0", sniff_iface="eth1",
                                legit_ip=d.ips.a6.ip, legit_mac=d.macs.a6,
                                spoof_ip=d.ips.spoof6.ip, spoof_mac=d.macs.a6,
                                dst_ip=d.ips.h6.ip, dst_mac=d.macs.h6,
                                marker="SRE-SRC-" + d.secret[-4:])

        web = str(d.ips.web7.ip)
        https_out, _ = self.test(
            "probe7",
            f"curl -sS -D - -o /dev/null --cacert /usr/local/share/ca.crt "
            f"--resolve {WEB_HOST}:443:{web} https://{WEB_HOST}/ 2>&1", allow_error=True)
        https_code_out, _ = self.test(
            "probe7",
            f"curl -sS -o /dev/null -w '%{{http_code}}' --cacert /usr/local/share/ca.crt "
            f"--resolve {WEB_HOST}:443:{web} https://{WEB_HOST}/ 2>/dev/null", allow_error=True)
        http_code_out, _ = self.test(
            "probe7",
            f"curl -sS -o /dev/null -w '%{{http_code}}' "
            f"--resolve {WEB_HOST}:80:{web} http://{WEB_HOST}/ 2>/dev/null", allow_error=True)

        macsec_a1, _ = self.test("a1", "ip -o link show macsec0 2>/dev/null", allow_error=True)
        macsec_h1, _ = self.test("h1", "ip -o link show macsec0 2>/dev/null", allow_error=True)
        macsec_ping, macsec_code = self.test("a1", f"ping -c 2 -w 3 {d.ips.h1_m.ip}",
                                             allow_error=True)

        # ---- the session question ------------------------------------------------------------
        self.question_dummy(
            title=tr("How this lab works"),
            hash="4d8811b08f79f83a",
            description=tr("""
Read the **Informations** tab for the course.  Each part is an independent **site** built around a
switch `swN` you harden (a Linux bridge inside that machine).  First run the attack from the
attacker host to see it, then configure the defence on `swN`.

The sites of your instance:

| Part | Switch | Attacker | Defence to configure | Addresses |
|------|--------|----------|----------------------|-----------|
| 1 | `sw1` | `a1` (`macof`) | locked port security | `a1` {a1}, `h1` {h1} |
| 2 | `sw2` | the rogue DHCP server (hidden) | DHCP snooping | server `srv2` {srv2} |
| 3 | `sw3` | `a3` (an untagged frame on the trunk) | native-VLAN hygiene | VLANs {va}/{vb}, native → {nv} |
| 4 | `sw4` | `a4` (superior BPDUs) | root / BPDU guard | — |
| 5 | `sw5` | `a5` (ARP spoofing) | dynamic ARP inspection | `victim5` {v5}, `a5` {a5} |
| 6 | `sw6` | `a6` (a spoofed source IP) | IP source guard | `a6` {a6}, `h6` {h6} |
| 7 | `web7` | `mitm7` (a man in the middle) | HTTPS + HSTS + redirect | `web7` = {web} (`{host}`) |

Some machines are hidden graders; you never see them.  The fixed MAC addresses you may need are
read on each machine with `ip link show eth0`.
""").format(a1=d.ips.a1, h1=d.ips.h1, srv2=d.ips.srv2, va=d.user_vlan_a, vb=d.user_vlan_b,
            nv=d.native_vlan, v5=d.ips.victim5, a5=d.ips.a5, a6=d.ips.a6, h6=d.ips.h6,
            web=web, host=WEB_HOST)
            + instructor(tr("""
**For the instructor.** Each `solve_partN` applies one defence on its `swN`; `final` applies them
all.  The grader reads the switch (structural) and runs a hidden probe (behavioural): part 1 the
FDB cap + a ping; part 2 a DISCOVER from `a2` counts the DHCP server ids (the rogue one is
`{rogue}`); part 3 the probe `probe3` sends an untagged frame on the trunk and checks the victim
VLAN; part 4 `probe4` sends a superior BPDU and the switch must stay root; part 5 `spy5` forges an
ARP reply and `victim5`'s cache must keep `a5`'s real MAC; part 6 `probe6` sends a legit and a
spoofed-source frame; part 7 `probe7` validates HTTPS against the lab CA and checks HSTS and the
redirect; the bonus checks `macsec0` on `a1`/`h1` and a ping over it.  The web secret is `{secret}`.
""").format(rogue=d.ips.rogue2.ip, secret=d.secret)),
        )

        # ---- Part 1 — MAC flooding -----------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — MAC flooding"))
        self.question_text(
            section=self.section(0),
            title=tr("Port security on sw1"),
            hash="615172db9e78d32b",
            description=tr("""
On `sw1`, `a1` and `h1` each hang off a bridge port.  From `a1`, run a capped MAC flood and watch
`sw1` start flooding unicast traffic to every port:

```
timeout 5 macof -i eth0
```

Then **harden `sw1`**: make each host port a **locked** port with learning off, and authorise the
one host's MAC with a static FDB entry.  A frame from an unknown source is then dropped, so the flood
goes nowhere; `a1` must still reach `h1` afterwards.  Read each host's MAC with `ip link show eth0`.
""")
            + hint(tr("""
**Hint 1.** Port security (a locked port) and how to read it are in section @@ref:mac-flood@@.  The
options are on `bridge link set`, the static entry on `bridge fdb add`, not on `ip`.
"""))
            + hint(tr("""
**Hint 2.** On `sw1`, for a host port: `bridge link set dev <port> learning off`, then
`bridge link set dev <port> locked on`, then `bridge fdb add <host MAC> dev <port> master static`
(the MAC read on the host).  `bridge -d link show <port>` shows `learning off` and `locked on`.  Do
both host ports; the host's own traffic must still pass.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `sw1`:

```
bridge link set dev eth0 learning off; bridge link set dev eth0 locked on
bridge fdb add {a1} dev eth0 master static
bridge link set dev eth1 learning off; bridge link set dev eth1 locked on
bridge fdb add {h1} dev eth1 master static
```
""").format(a1=mac_text(d.macs.a1), h1=mac_text(d.macs.h1)), level=3)
            + instructor(tr("""
**Solution.** On `sw1`, lock both host ports with learning off and a static FDB entry for the one
host (`eth0` → `{a1}`, `eth1` → `{h1}`). The flood's random sources are dropped; `a1` → `h1` still
works.
""").format(a1=mac_text(d.macs.a1), h1=mac_text(d.macs.h1))),
        )
        secured1 = ss.port_secured(set1, "eth0")
        self.add_grade_element(title=no_tr("port_secured"), max_grade=10, grade_part=part1,
                               grade=10 * int(secured1),
                               description=tr("the attacker's port on sw1 is a locked port (learning off)"))
        self.add_grade_element(title=no_tr("legit_unaffected"), max_grade=4, grade_part=part1,
                               grade=4 * int(secured1 and ping1_code == 0),
                               description=tr("a1 still reaches h1 with the port locked"))

        # ---- Part 2 — rogue DHCP -------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — Rogue DHCP server"))
        self.question_text(
            section=self.section(0),
            title=tr("DHCP snooping on sw2"),
            hash="f6d3f86dc768be5f",
            description=tr("""
`sw2` joins the legitimate DHCP server `srv2` (on port `eth0`), a **rogue** DHCP server (hidden,
another port) and a client.  The rogue server answers clients with a false gateway.  See it from
the client `a2`:

```
dhclient -v eth0        # note the gateway you receive; run it again to see it change
```

Then **harden `sw2`** so that DHCP **server** messages are accepted only from the port of the real
server, and the rogue server can no longer answer.
""")
            + hint(tr("""
**Hint 1.** The rule and the reason (server messages come from UDP source port 67; the real server
is on `eth0`) are in section @@ref:dhcp@@.  It is an nftables rule in the **bridge** family.
"""))
            + hint(tr("""
**Hint 2.** Create a `table bridge …` with a `forward` chain (`policy accept`), then drop
`udp sport 67` on every ingress port **but** the server's: `iifname != "eth0" udp sport 67 drop`.
Check with `nft list ruleset`.  The legitimate client must still get a lease from `srv2`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `sw2`:

```
nft add table bridge dhcpsnoop
nft 'add chain bridge dhcpsnoop forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge dhcpsnoop forward iifname != "eth0" udp sport 67 drop
```
"""), level=3)
            + instructor(tr("""
**Solution.** On `sw2`, the `dhcpsnoop` bridge table above (server port `eth0`).  The grader's
DISCOVER then sees only `srv2`'s offer, not the rogue `{rogue}`.
""").format(rogue=d.ips.rogue2.ip)),
        )
        rogue_blocked = (str(d.ips.srv2.ip) in ids) and (str(d.ips.rogue2.ip) not in ids)
        self.add_grade_element(title=no_tr("snoop_rule"), max_grade=6, grade_part=part2,
                               grade=6 * int(snoop_rule),
                               description=tr("sw2 drops DHCP server messages off the server port"))
        self.add_grade_element(title=no_tr("rogue_blocked"), max_grade=8, grade_part=part2,
                               grade=8 * int(rogue_blocked),
                               description=tr("only the legitimate DHCP server reaches the client"))

        # ---- Part 3 — native-VLAN trap -------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — The native-VLAN trap"))
        self.question_text(
            section=self.section(0),
            title=tr("Native-VLAN hygiene on sw3"),
            hash="025638baca805115",
            description=tr("""
`sw3` is a VLAN-aware bridge.  Its trunk port `eth0` (where `a3` sits) currently has VLAN
**{va}** as its native (untagged) VLAN — the very VLAN of the victim access port `eth1`.  So an
**untagged** frame sent on the trunk lands in VLAN {va} and reaches the victim.

**Harden `sw3`**: make the trunk's native VLAN an id that **no host uses** (VLAN **{nv}**), still
carrying the user VLANs {va} and {vb} tagged.  An untagged frame on the trunk then reaches nobody.
""").format(va=d.user_vlan_a, vb=d.user_vlan_b, nv=d.native_vlan)
            + hint(tr("""
**Hint 1.** The PVID (the VLAN of untagged frames) and native-VLAN hygiene are in section
@@ref:vlan@@.  You change the **trunk** port's PVID with `bridge vlan`.
"""))
            + hint(tr("""
**Hint 2.** On `sw3`, replace `eth0`'s untagged VLAN: `bridge vlan del dev eth0 vid {va}` (remove
the old native), then add VLAN {nv} as the new PVID untagged, and keep {va} and {vb} tagged.
`bridge vlan show` must show `eth0` PVID = {nv} and the user VLANs tagged.
""").format(va=d.user_vlan_a, vb=d.user_vlan_b, nv=d.native_vlan), level=2)
            + hint(tr("""
**Hint 3.** On `sw3`:

```
bridge vlan del dev eth0 vid {va}
bridge vlan add dev eth0 vid {nv} pvid untagged
bridge vlan add dev eth0 vid {va}
bridge vlan add dev eth0 vid {vb}
```
""").format(va=d.user_vlan_a, vb=d.user_vlan_b, nv=d.native_vlan), level=3)
            + instructor(tr("""
**Solution.** On `sw3`, set the trunk `eth0` PVID to the unused VLAN {nv} and carry {va}/{vb}
tagged (see the hint). An untagged frame on the trunk then lands in {nv}, which no access port
uses, so `probe3`'s frame does not reach the victim VLAN {va}.
""").format(va=d.user_vlan_a, vb=d.user_vlan_b, nv=d.native_vlan)),
        )
        native_ok = False
        eth0_vlans = (vlans3 or {}).get("eth0", {})
        for vid, flags in eth0_vlans.items():
            if flags.get("pvid"):
                native_ok = (vid == d.native_vlan)
        self.add_grade_element(title=no_tr("native_unused"), max_grade=8, grade_part=part3,
                               grade=8 * int(native_ok),
                               description=tr("the trunk's native VLAN is an unused id"))
        self.add_grade_element(title=no_tr("hop_blocked"), max_grade=6, grade_part=part3,
                               grade=6 * int(native_ok and not hop.get("arrived", True)),
                               description=tr("an untagged frame on the trunk reaches no user VLAN"))

        # ---- Part 4 — STP root takeover ------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — STP root takeover"))
        self.question_text(
            section=self.section(0),
            title=tr("Root and BPDU guard on sw4"),
            hash="6882099410ee1d6f",
            description=tr("""
`sw4` runs the spanning tree.  `a4` is on an **edge** port (`eth0`).  An attacker there can send
**superior** BPDUs and become the root, drawing the traffic through itself.

**Harden `sw4`**: on the edge port `eth0`, ignore superior BPDUs (**root guard**) and drop any BPDU
received there (**BPDU guard**).  `sw4` must stay the root whatever the attacker sends.
""")
            + hint(tr("""
**Hint 1.** The two guards and how to read the tree are in section @@ref:stp@@.  Both are
`bridge link set` options on the edge port.
"""))
            + hint(tr("""
**Hint 2.** On `sw4`: `bridge link set dev eth0 root_block on` and
`bridge link set dev eth0 guard on`.  Read the result with `ip -d link show br0`: `root_id` equal
to `bridge_id` means `sw4` is the root.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `sw4`:

```
bridge link set dev eth0 root_block on
bridge link set dev eth0 guard on
```
"""), level=3)
            + instructor(tr("""
**Solution.** On `sw4`: `root_block on` and `guard on` on `eth0`. The grader sends a superior BPDU
from the edge port; with the guards, `sw4` stays root (`is_root` true).
""")),
        )
        self.add_grade_element(title=no_tr("root_guard"), max_grade=6, grade_part=part4,
                               grade=6 * int(ss.root_blocked(set4, "eth0")),
                               description=tr("root guard on the edge port of sw4"))
        self.add_grade_element(title=no_tr("bpdu_guard"), max_grade=4, grade_part=part4,
                               grade=4 * int(ss.bpdu_guarded(set4, "eth0")),
                               description=tr("BPDU guard on the edge port of sw4"))
        self.add_grade_element(title=no_tr("stays_root"), max_grade=6, grade_part=part4,
                               grade=6 * int(ss.root_blocked(set4, "eth0") and root4 is True),
                               description=tr("sw4 stays root under a superior BPDU"))

        # ---- Part 5 — ARP spoofing / DAI -----------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — ARP spoofing"))
        self.question_text(
            section=self.section(0),
            title=tr("Dynamic ARP inspection on sw5"),
            hash="ca684bd874ed9ed3",
            description=tr("""
On `sw5`, `victim5` ({v5}) and `a5` ({a5}) are hosts; a hidden attacker forges ARP replies to
poison `victim5`'s cache (claiming `a5`'s address is at the attacker's MAC).  You can see the
principle from `a5` with `arpspoof -i eth0 -t {v5ip} {a5ip}`.

**Harden `sw5`** with dynamic ARP inspection: bind each port to the IP **and** MAC that belong on
it, and drop every other ARP reply.  Read the MACs on each host with `ip link show eth0`.
""").format(v5=d.ips.victim5, a5=d.ips.a5, v5ip=d.ips.victim5.ip, a5ip=d.ips.a5.ip)
            + hint(tr("""
**Hint 1.** The rule and the idea (accept an ARP reply only from the port that owns its sender
IP/MAC) are in section @@ref:arp@@.  It is an nftables rule in the **bridge** family.
"""))
            + hint(tr("""
**Hint 2.** On `sw5`, a `table bridge …` with a `forward` chain: one `arp operation reply iifname
"<port>" arp saddr ip <ip> arp saddr ether <mac> accept` per host port, then a final
`arp operation reply drop`.  Port `eth0` is `victim5`, `eth1` is `a5`.  Legitimate ARP (a real
reply from the right port) must still pass.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `sw5` (your MACs differ):

```
nft add table bridge dai
nft 'add chain bridge dai forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge dai forward arp operation reply iifname "eth0" arp saddr ip {v5} arp saddr ether {vmac} accept
nft add rule bridge dai forward arp operation reply iifname "eth1" arp saddr ip {a5} arp saddr ether {amac} accept
nft add rule bridge dai forward arp operation reply drop
```
""").format(v5=d.ips.victim5.ip, vmac=mac_text(d.macs.victim5), a5=d.ips.a5.ip,
            amac=mac_text(d.macs.a5)), level=3)
            + instructor(tr("""
**Solution.** On `sw5`, the `dai` bridge table binding `eth0`→(`{v5}`,`{vmac}`),
`eth1`→(`{a5}`,`{amac}`), `eth2`→(`{s5}`,`{smac}`), then `arp operation reply drop`. The forger on
`eth2` claims `a5`'s IP, which does not match `eth2`'s binding, so it is dropped and `victim5`
keeps `a5`'s real MAC.
""").format(v5=d.ips.victim5.ip, vmac=mac_text(d.macs.victim5), a5=d.ips.a5.ip,
            amac=mac_text(d.macs.a5), s5=d.ips.spy5.ip, smac=mac_text(d.macs.spy5))),
        )
        poisoned_mac = arp.neigh_lladdr(neigh5, d.ips.a5.ip)
        poison_blocked = bool(poisoned_mac) and bridging.normalize_mac(poisoned_mac) == mac_text(d.macs.a5)
        self.add_grade_element(title=no_tr("dai_rule"), max_grade=6, grade_part=part5,
                               grade=6 * int(dai_rule),
                               description=tr("sw5 drops ARP replies that do not match the port binding"))
        self.add_grade_element(title=no_tr("poison_blocked"), max_grade=8, grade_part=part5,
                               grade=8 * int(poison_blocked),
                               description=tr("victim5 keeps a5's real MAC under the forged reply"))

        # ---- Part 6 — IP source guard --------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — IP source spoofing"))
        self.question_text(
            section=self.section(0),
            title=tr("IP source guard on sw6"),
            hash="c9b2aa3946fcf816",
            description=tr("""
On `sw6`, `a6` ({a6}) is a host bound to its port.  A host can lie about its **source IP** to
impersonate a neighbour; from `a6` you can send such a frame with
`hping3 --spoof {spoof} -c 1 {h6ip}`.

**Harden `sw6`** with IP source guard: bind `a6`'s port to `a6`'s IP and MAC, and drop any IPv4
frame from that port whose source IP is not `a6`'s.
""").format(a6=d.ips.a6, spoof=d.ips.spoof6.ip, h6ip=d.ips.h6.ip)
            + hint(tr("""
**Hint 1.** The rule is in section @@ref:srcguard@@.  It is an nftables rule in the **bridge**
family, matching the ingress port and the source IP.
"""))
            + hint(tr("""
**Hint 2.** On `sw6`, a `table bridge …` with a `forward` chain: accept `iifname "eth0" ether saddr
<a6-mac> ip saddr <a6-ip>`, then `iifname "eth0" ip saddr != <a6-ip> drop`.  `a6`'s own traffic must
still pass.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `sw6`:

```
nft add table bridge srcguard
nft 'add chain bridge srcguard forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge srcguard forward iifname "eth0" ether saddr {mac} ip saddr {ip} accept
nft add rule bridge srcguard forward iifname "eth0" ip saddr != {ip} drop
```
""").format(mac=mac_text(d.macs.a6), ip=d.ips.a6.ip), level=3)
            + instructor(tr("""
**Solution.** On `sw6`, the `srcguard` bridge table binding `eth0`→(`{ip}`,`{mac}`). The grader
sends a legit frame (source `a6`) and a spoofed one (source `{spoof}`); the spoofed one is dropped,
the legit one passes.
""").format(ip=d.ips.a6.ip, mac=mac_text(d.macs.a6), spoof=d.ips.spoof6.ip)),
        )
        spoof_blocked = bool(spoof.get("legit_arrived")) and not spoof.get("spoof_arrived", True)
        self.add_grade_element(title=no_tr("srcguard_rule"), max_grade=4, grade_part=part6,
                               grade=4 * int(srcguard_rule),
                               description=tr("sw6 drops frames with a source IP off the port binding"))
        self.add_grade_element(title=no_tr("spoof_blocked"), max_grade=8, grade_part=part6,
                               grade=8 * int(spoof_blocked),
                               description=tr("a spoofed source is dropped, the legitimate one passes"))

        # ---- Part 7 — TLS / HSTS -------------------------------------------------------------
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 — Man in the middle and TLS"))
        q7 = self.question_form(
            section=self.section(0),
            title=tr("HTTPS, HSTS and the redirect on web7"),
            hash="df16890fea1e4f48",
            description=tr("""
`web7` ({web}, name `{host}`) serves a secret page in **clear HTTP**.  `mitm7` is a man in the
middle on the switch and reads the secret.  First read it yourself over HTTP (e.g.
`curl http://{web}/`), and note the secret.

**Harden `web7`**: serve the page over **HTTPS** with the provided certificate
(`/etc/ssl/web7.crt`, key `/etc/ssl/web7.key`), send the **HSTS** header, and **redirect** HTTP to
HTTPS.  The interceptor's forged certificate is then refused by a client that checks it, and the
site cannot be downgraded to HTTP.
""").format(web=web, host=WEB_HOST)
            + hint(tr("""
**Hint 1.** The nginx directives (an HTTPS `server` on 443, `add_header Strict-Transport-Security`,
and an HTTP `server` that returns a redirect) are in section @@ref:tls@@.  The certificate and key
are already on `web7` at `/etc/ssl/web7.crt` and `/etc/ssl/web7.key`.
"""))
            + hint(tr("""
**Hint 2.** Edit `/etc/nginx/nginx.conf` on `web7`: keep a `server {{ listen 80; … return 308
https://$host$request_uri; }}` and add a `server {{ listen 443 ssl; … }}` with `ssl_certificate` /
`ssl_certificate_key` and `add_header Strict-Transport-Security "max-age=31536000" always;`.  Then
`nginx -t && nginx -s reload`.  Test from another machine with `curl -I https://{host}/` and
`curl -I http://{host}/`.
""").format(host=WEB_HOST), level=2)
            + hint(tr("""
**Hint 3.** `/etc/nginx/nginx.conf` on `web7`:

```
events {{}}
http {{
    server {{ listen 80 default_server; server_name {host}; return 308 https://$host$request_uri; }}
    server {{
        listen 443 ssl default_server; server_name {host};
        ssl_certificate /etc/ssl/web7.crt; ssl_certificate_key /etc/ssl/web7.key;
        add_header Strict-Transport-Security "max-age=31536000" always;
        location / {{ return 200 "the page"; }}
    }}
}}
```
then `nginx -t && nginx -s reload`.
""").format(host=WEB_HOST), level=3)
            + instructor(tr("""
**Solution.** On `web7`, the TLS nginx configuration above (the lab installs the certificate and
key, and the lab CA on the probe). The grader validates HTTPS against the CA, checks the HSTS header
and the HTTP→HTTPS redirect. The secret is `{secret}`.
""").format(secret=d.secret))
            + tr("""
**Question.**

- the secret served by `web7` (you read it over HTTP before securing the site): @@{secret:[-0-9A-Za-z]+}@@
""")
            + hint(tr("""
**Hint 1.** The secret is on the page `web7` serves at `/`: read it with `curl http://{web}/` (or,
once secured, `curl --cacert <ca> https://{host}/`).
""").format(web=web, host=WEB_HOST)),
            cheat_answers={"final": {"secret": d.secret}, "solve_part7": {"secret": d.secret}},
        )
        hsts_ok = "strict-transport-security" in (https_out or "").lower()
        cert_ok = https_code_out.strip() == "200"
        redirect_ok = http_code_out.strip() in ("301", "302", "307", "308")
        self.add_grade_element(title=no_tr("https_valid"), max_grade=4, grade_part=part7,
                               grade=4 * int(cert_ok),
                               description=tr("web7 serves HTTPS with a certificate the client trusts"))
        self.add_grade_element(title=no_tr("hsts"), max_grade=4, grade_part=part7,
                               grade=4 * int(cert_ok and hsts_ok),
                               description=tr("web7 sends the HSTS header"))
        self.add_grade_element(title=no_tr("http_redirect"), max_grade=5, grade_part=part7,
                               grade=5 * int(redirect_ok),
                               description=tr("HTTP is redirected to HTTPS"))
        self.add_grade_element(title=no_tr("secret"), max_grade=3, grade_part=part7,
                               grade=3 * int(q7.get("secret", "").strip() == d.secret),
                               description=tr("the secret read from web7"))

        # ---- Bonus — MACsec ------------------------------------------------------------------
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — MACsec"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: MACsec between a1 and h1"),
            hash="96f2460eb8bcf3f3",
            description=tr("""
On site 1, set up **MACsec** between `a1` and `h1` over `eth0`, with a shared key, and give each a
`macsec0` address in {mnet} (`a1` → {a1m}, `h1` → {h1m}).  `a1` must reach `h1` over `macsec0`;
`sw1` then carries only encrypted frames.
""").format(mnet=d.nets.mlan1, a1m=d.ips.a1_m, h1m=d.ips.h1_m)
            + hint(tr("""
**Hint 1.** The commands are in section @@ref:macsec@@: `ip link add macsec0 link eth0 type macsec`,
`ip macsec add macsec0 tx/rx sa …`, then an address on `macsec0`.  Both ends share the same keys.
"""))
            + hint(tr("""
**Hint 2.** Each side needs a **tx** security association with its own key and a **rx** one keyed
on the **peer's** MAC with the peer's key.  Read the peer's MAC with `ip link show eth0` on the
other machine.  Then `ip addr add … dev macsec0` and `ip link set macsec0 up`, and ping the peer's
`macsec0` address.
"""), level=2)
            + hint(tr("""
**Hint 3.** The `macsec` kernel module must be available.  On each machine:
`ip link add link eth0 macsec0 type macsec encrypt on`, add the tx SA (key 00 …) and the rx SA for
the peer (key 01 …, same pair of keys on both sides), `ip addr add {a1m} dev macsec0` on `a1`
(`{h1m}` on `h1`), `ip link set macsec0 up`, then `ping {h1ip}` from `a1`.
""").format(a1m=d.ips.a1_m, h1m=d.ips.h1_m, h1ip=d.ips.h1_m.ip), level=3)
            + instructor(tr("""
**Solution.** `macsec0` over `eth0` on `a1` and `h1` with a shared pair of keys, addresses
`{a1m}` / `{h1m}`, and a ping over it. The grader checks `macsec0` exists on both and the ping
succeeds.
""").format(a1m=d.ips.a1_m, h1m=d.ips.h1_m)),
        )
        macsec_up = bool(macsec_a1.strip()) and bool(macsec_h1.strip())
        self.add_grade_element(title=no_tr("macsec"), max_grade=6, grade_part=bonus, bonus=True,
                               grade=6 * int(macsec_up and macsec_code == 0),
                               description=tr("MACsec between a1 and h1, a ping over it"))


_TRANSLATIONS = {'fr': {
    "Switch attacks and defences": "Attaques et parades sur les switchs",
    "**Contents**\n": """**Sommaire**
""",
    "The switch and its MAC table": "Le switch et sa table MAC",
    """
A **switch** (a *bridge*) forwards Ethernet frames between its **ports**.  It learns where each
machine is by reading the **source** MAC address of every frame: the pair *(MAC, port)* goes into
its **forwarding database** (the *FDB*, or MAC table).  A frame for a known destination is sent to
that one port; a frame for an **unknown** destination (or a broadcast) is **flooded** to every
port.  A switch therefore normally keeps the unicast traffic of two machines off the other ports —
which is exactly what some of the attacks below defeat.

On Linux a switch is a **bridge** device.  In this lab each switch is a machine `swN` whose
interfaces are enslaved into a bridge `br0`, one interface per host:

```
ip link add name br0 type bridge
ip link set eth0 master br0 ; ip link set eth0 up
ip link set br0 up
bridge link show        # the ports and their state
bridge fdb show br br0  # the MAC table (learned entries have no "permanent")
```
""": """
Un **switch** (un *pont*) achemine les trames Ethernet entre ses **ports**.  Il apprend où se
trouve chaque machine en lisant l'adresse MAC **source** de chaque trame : le couple *(MAC, port)*
entre dans sa **table de transmission** (la *FDB*, ou table MAC).  Une trame vers une destination
connue est envoyée sur ce seul port ; une trame vers une destination **inconnue** (ou une diffusion)
est **inondée** vers tous les ports.  Un switch garde donc normalement le trafic unicast de deux
machines à l'écart des autres ports — ce que certaines des attaques ci-dessous mettent justement en
défaut.

Sous Linux, un switch est un périphérique **bridge**.  Dans ce TP, chaque switch est une machine
`swN` dont les interfaces sont rattachées à un pont `br0`, une interface par hôte :

```
ip link add name br0 type bridge
ip link set eth0 master br0 ; ip link set eth0 up
ip link set br0 up
bridge link show        # les ports et leur état
bridge fdb show br br0  # la table MAC (les entrées apprises n'ont pas "permanent")
```
""",
    "Flooding the MAC table": "Inonder la table MAC",
    """
The FDB has a finite size.  If an attacker sends a storm of frames with **random source MAC
addresses**, the table fills with junk and the switch can no longer hold the real entries: it falls
back to **flooding** every unicast frame to every port.  The attacker then sees traffic meant for
other machines — a switch turned into a hub.  `macof` (of the `dsniff` package) does this:

```
macof -i eth0        # a storm of random-source frames (cap it: timeout 5 macof -i eth0)
```

**Defence — port security (a *locked* port).**  A port that should see only one known host need not
learn addresses at all.  Turn dynamic learning off, **lock** the port so a frame from an unknown
source MAC is dropped (not learned, not flooded), and authorise the host's own MAC with a **static**
FDB entry.  A MAC flood from that port then goes nowhere, while the host's own traffic still passes.

```
bridge link set dev eth0 learning off
bridge link set dev eth0 locked on
bridge fdb add 02:53:52:aa:bb:cc dev eth0 master static   # the host's own MAC
bridge -d link show eth0        # shows "learning off ... locked on"
```
""": """
La FDB a une taille finie.  Si un attaquant envoie une rafale de trames avec des **adresses MAC
source aléatoires**, la table se remplit de déchets et le switch ne peut plus retenir les vraies
entrées : il se rabat sur l'**inondation** de chaque trame unicast vers tous les ports.  L'attaquant
voit alors le trafic destiné à d'autres machines — un switch transformé en concentrateur.  `macof`
(du paquet `dsniff`) fait cela :

```
macof -i eth0        # une rafale de trames à source aléatoire (limitez-la : timeout 5 macof -i eth0)
```

**Parade — sécurité de port (un port *verrouillé*).**  Un port qui ne doit voir qu'un seul hôte
connu n'a pas besoin d'apprendre d'adresses.  Désactivez l'apprentissage dynamique, **verrouillez**
le port pour qu'une trame d'une MAC source inconnue soit rejetée (ni apprise, ni inondée), et
autorisez la MAC propre de l'hôte par une entrée FDB **statique**.  Une inondation MAC depuis ce port
n'aboutit alors à rien, tandis que le trafic propre de l'hôte passe toujours.

```
bridge link set dev eth0 learning off
bridge link set dev eth0 locked on
bridge fdb add 02:53:52:aa:bb:cc dev eth0 master static   # la MAC propre de l'hôte
bridge -d link show eth0        # affiche "learning off ... locked on"
```
""",
    "Rogue DHCP and DHCP snooping": "DHCP pirate et DHCP snooping",
    """
A machine configured by **DHCP** broadcasts "who configures me?"; **any** machine on the segment may
answer.  A **rogue DHCP server** answers first with its own address as the **gateway** and resolver:
the victim then sends all its traffic through the attacker (a man in the middle), or is simply cut
off.  (The sibling attack, **DHCP starvation**, drains the real server's pool with thousands of
requests so only the rogue is left to answer.)

**Defence — DHCP snooping.**  A DHCP **server** message (`DHCPOFFER`, `DHCPACK`) always comes from
UDP **source port 67**.  A client never sends one.  So a switch should accept server messages on the
**one** port where the real server lives and drop them everywhere else.  On a Linux bridge this is an
nftables rule in the **bridge** family, on the `forward` hook:

```
nft add table bridge dhcpsnoop
nft 'add chain bridge dhcpsnoop forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge dhcpsnoop forward iifname != "eth0" udp sport 67 drop
```

(`eth0` is the switch port of the **legitimate** server.)  A rogue server on any other port can no
longer answer the clients.
""": """
Une machine configurée par **DHCP** diffuse « qui me configure ? » ; **n'importe quelle** machine du
segment peut répondre.  Un **serveur DHCP pirate** répond en premier avec sa propre adresse comme
**passerelle** et résolveur : la victime envoie alors tout son trafic à travers l'attaquant (un homme
du milieu), ou se retrouve simplement coupée.  (L'attaque jumelle, l'**épuisement DHCP**
(*DHCP starvation*), vide le pool du vrai serveur avec des milliers de requêtes pour qu'il ne reste
que le pirate à répondre.)

**Parade — DHCP snooping.**  Un message de **serveur** DHCP (`DHCPOFFER`, `DHCPACK`) vient toujours du
**port source 67** en UDP.  Un client n'en envoie jamais.  Un switch doit donc accepter les messages
de serveur sur le **seul** port où vit le vrai serveur et les rejeter partout ailleurs.  Sur un pont
Linux, c'est une règle nftables dans la famille **bridge**, sur le hook `forward` :

```
nft add table bridge dhcpsnoop
nft 'add chain bridge dhcpsnoop forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge dhcpsnoop forward iifname != "eth0" udp sport 67 drop
```

(`eth0` est le port du switch où est branché le serveur **légitime**.)  Un serveur pirate sur
n'importe quel autre port ne peut plus répondre aux clients.
""",
    "VLANs and the native-VLAN trap": "Les VLAN et le piège du VLAN natif",
    """
A **VLAN** splits one switch into several virtual switches: each port belongs to a VLAN, and a frame
never leaves its VLAN.  A **trunk** port carries several VLANs, each frame **tagged** (802.1Q) with
its VLAN id — except the **native VLAN**, whose frames travel **untagged**.  On a Linux bridge this
is a *VLAN-aware* bridge (`vlan_filtering 1`), configured with `bridge vlan`:

```
ip link set br0 type bridge vlan_filtering 1
bridge vlan add dev eth1 vid 10 pvid untagged     # an access port in VLAN 10
bridge vlan add dev eth0 vid 10                    # a trunk carrying VLAN 10 tagged
```

A port's **PVID** is the VLAN an **untagged** frame is put in.  The trap: if a trunk's native
(PVID) VLAN is a **user** VLAN, then an attacker on the trunk who sends an **untagged** frame lands
straight in that user VLAN — reaching machines it should not.  (The classic *double-tagging* attack
exploits the same native VLAN across two switches.)

**Defence — native-VLAN hygiene.**  Make the trunk's native VLAN an id **no host uses** (and do not
carry it to any access port).  An untagged frame then lands in that empty VLAN and reaches nobody.
""": """
Un **VLAN** découpe un switch en plusieurs switchs virtuels : chaque port appartient à un VLAN, et
une trame ne quitte jamais son VLAN.  Un port **trunk** transporte plusieurs VLAN, chaque trame
**étiquetée** (802.1Q) de son identifiant de VLAN — sauf le **VLAN natif**, dont les trames circulent
**sans étiquette**.  Sur un pont Linux, c'est un pont *gérant les VLAN* (`vlan_filtering 1`),
configuré avec `bridge vlan` :

```
ip link set br0 type bridge vlan_filtering 1
bridge vlan add dev eth1 vid 10 pvid untagged     # un port d'accès dans le VLAN 10
bridge vlan add dev eth0 vid 10                    # un trunk transportant le VLAN 10 étiqueté
```

Le **PVID** d'un port est le VLAN dans lequel est placée une trame **sans étiquette**.  Le piège : si
le VLAN natif (PVID) d'un trunk est un VLAN **utilisateur**, alors un attaquant sur le trunk qui
envoie une trame **sans étiquette** atterrit droit dans ce VLAN utilisateur — joignant des machines
qu'il ne devrait pas.  (L'attaque classique du *double étiquetage* exploite ce même VLAN natif entre
deux switchs.)

**Parade — hygiène du VLAN natif.**  Faites du VLAN natif du trunk un identifiant **qu'aucun hôte
n'utilise** (et ne le transportez vers aucun port d'accès).  Une trame sans étiquette atterrit alors
dans ce VLAN vide et ne joint personne.
""",
    "Spanning tree and its takeover": "Le spanning tree et sa prise de contrôle",
    """
To survive loops, switches run the **Spanning Tree Protocol**: they elect a **root** (the switch
with the lowest *bridge id* = priority then MAC) and block the ports that would make a loop.  They
exchange **BPDUs** (bridge protocol data units) to do it.  An attacker who injects **superior**
BPDUs (a lower priority) becomes the **root**: the tree reconverges through the attacker, who now
sees or disrupts the traffic.

**Defence — guards on the edge ports.**  A port facing a host should never receive BPDUs, and must
never let an outsider become root:

```
bridge link set dev eth0 root_block on    # root guard: a superior BPDU here is ignored
bridge link set dev eth0 guard on          # BPDU guard: BPDUs on this port are dropped
```

The switch then stays root whatever the attacker sends.  Read the tree with `ip -d link show br0`
(`root_id` = `bridge_id` means this switch is the root).
""": """
Pour survivre aux boucles, les switchs exécutent le **Spanning Tree Protocol** : ils élisent une
**racine** (le switch dont l'*identifiant de pont* — priorité puis MAC — est le plus bas) et bloquent
les ports qui formeraient une boucle.  Ils échangent des **BPDU** (*bridge protocol data units*) pour
cela.  Un attaquant qui injecte des BPDU **supérieures** (une priorité plus basse) devient la
**racine** : l'arbre se reconstruit à travers l'attaquant, qui voit ou perturbe désormais le trafic.

**Parade — des gardes sur les ports de bordure.**  Un port face à un hôte ne devrait jamais recevoir
de BPDU, et ne doit jamais laisser un tiers devenir racine :

```
bridge link set dev eth0 root_block on    # garde racine : une BPDU supérieure ici est ignorée
bridge link set dev eth0 guard on          # garde BPDU : les BPDU sur ce port sont rejetées
```

Le switch reste alors racine quoi que l'attaquant envoie.  Lisez l'arbre avec `ip -d link show br0`
(`root_id` = `bridge_id` signifie que ce switch est la racine).
""",
    "ARP spoofing and dynamic ARP inspection": "Usurpation ARP et inspection ARP dynamique",
    """
**ARP** maps an IPv4 address to a MAC address, with no authentication: a machine believes any ARP
**reply** it receives.  An attacker sends forged replies — "the gateway is at **my** MAC" — and the
victim's cache is **poisoned**, sending the attacker all its traffic.  (`lan-attacks.py` defends
this on the **host**; here we defend it on the **switch**, for every host at once.)

**Defence — dynamic ARP inspection (DAI).**  The switch knows which IP and MAC belong on each port
(from DHCP snooping, or configured).  It accepts an ARP reply on a port only when its sender IP and
MAC are that port's binding, and drops every other reply:

```
nft add table bridge dai
nft 'add chain bridge dai forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge dai forward arp operation reply iifname "eth0" \\
    arp saddr ip 10.0.0.2 arp saddr ether 02:53:52:aa:bb:cc accept
nft add rule bridge dai forward arp operation reply drop
```

A forged reply from the wrong port, or claiming an IP that is not that port's, is dropped before it
reaches the victim.
""": """
**ARP** associe une adresse IPv4 à une adresse MAC, sans aucune authentification : une machine croit
n'importe quelle **réponse** ARP qu'elle reçoit.  Un attaquant envoie des réponses forgées — « la
passerelle est à **ma** MAC » — et le cache de la victime est **empoisonné** : elle envoie alors tout
son trafic à l'attaquant.  (`lan-attacks.py` s'en défend sur l'**hôte** ; ici, nous nous en défendons
sur le **switch**, pour tous les hôtes à la fois.)

**Parade — inspection ARP dynamique (DAI).**  Le switch sait quelle IP et quelle MAC appartiennent à
chaque port (par le DHCP snooping, ou configurées à la main).  Il n'accepte une réponse ARP sur un
port que lorsque l'IP et la MAC de l'émetteur sont l'association de ce port, et rejette toute autre
réponse :

```
nft add table bridge dai
nft 'add chain bridge dai forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge dai forward arp operation reply iifname "eth0" \\
    arp saddr ip 10.0.0.2 arp saddr ether 02:53:52:aa:bb:cc accept
nft add rule bridge dai forward arp operation reply drop
```

Une réponse forgée depuis le mauvais port, ou revendiquant une IP qui n'est pas celle de ce port, est
rejetée avant d'atteindre la victime.
""",
    "IP source guard": "Garde de source IP",
    """
A host can also lie about its **source IP address** (spoofing), to impersonate a neighbour or to
hide.  **IP source guard** binds each port to the IP (and MAC) that belongs on it and drops any
IPv4 frame whose source does not match — again an nftables rule in the **bridge** family:

```
nft add table bridge srcguard
nft 'add chain bridge srcguard forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge srcguard forward iifname "eth0" ether saddr 02:53:52:aa:bb:cc ip saddr 10.0.0.2 accept
nft add rule bridge srcguard forward iifname "eth0" ip saddr != 10.0.0.2 drop
```
""": """
Un hôte peut aussi mentir sur son **adresse IP source** (usurpation), pour se faire passer pour un
voisin ou pour se cacher.  La **garde de source IP** associe à chaque port l'IP (et la MAC) qui lui
appartient et rejette toute trame IPv4 dont la source ne correspond pas — là encore une règle
nftables dans la famille **bridge** :

```
nft add table bridge srcguard
nft 'add chain bridge srcguard forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge srcguard forward iifname "eth0" ether saddr 02:53:52:aa:bb:cc ip saddr 10.0.0.2 accept
nft add rule bridge srcguard forward iifname "eth0" ip saddr != 10.0.0.2 drop
```
""",
    "Man in the middle and TLS": "Homme du milieu et TLS",
    """
Several of the attacks above put the attacker **between** a client and a server (a *man in the
middle*).  Anything sent **in clear** — an HTTP page, a password, a secret — is then read and may be
changed.  The defence is not on the switch but in the **protocol**: **TLS** (HTTPS) encrypts the
traffic and **authenticates the server by its certificate**.  A man in the middle can only present a
**forged** certificate, which a client that checks it against a trusted **certificate authority**
refuses.

Two more points matter:

- **HSTS** (`Strict-Transport-Security`): a header telling the browser to use HTTPS **only** for
  this site from now on, so an attacker cannot **downgrade** it to HTTP.
- an **HTTP→HTTPS redirect**, so a first plain request is sent straight to the secure site.

```
# nginx: serve HTTPS, send HSTS, redirect HTTP
server { listen 80; server_name web7.lab; return 308 https://$host$request_uri; }
server {
    listen 443 ssl; server_name web7.lab;
    ssl_certificate /etc/ssl/web7.crt; ssl_certificate_key /etc/ssl/web7.key;
    add_header Strict-Transport-Security "max-age=31536000" always;
}
```
""": """
Plusieurs des attaques ci-dessus placent l'attaquant **entre** un client et un serveur (un *homme du
milieu*).  Tout ce qui est envoyé **en clair** — une page HTTP, un mot de passe, un secret — est alors
lu et peut être modifié.  La parade n'est pas sur le switch mais dans le **protocole** : **TLS**
(HTTPS) chiffre le trafic et **authentifie le serveur par son certificat**.  Un homme du milieu ne
peut présenter qu'un certificat **forgé**, qu'un client qui le vérifie face à une **autorité de
certification** de confiance refuse.

Deux points de plus comptent :

- **HSTS** (`Strict-Transport-Security`) : un en-tête qui indique au navigateur de n'utiliser **que**
  HTTPS pour ce site désormais, de sorte qu'un attaquant ne puisse pas le **rétrograder** vers HTTP.
- une **redirection HTTP→HTTPS**, pour qu'une première requête en clair soit envoyée directement vers
  le site sécurisé.

```
# nginx : servir HTTPS, envoyer HSTS, rediriger HTTP
server { listen 80; server_name web7.lab; return 308 https://$host$request_uri; }
server {
    listen 443 ssl; server_name web7.lab;
    ssl_certificate /etc/ssl/web7.crt; ssl_certificate_key /etc/ssl/web7.key;
    add_header Strict-Transport-Security "max-age=31536000" always;
}
```
""",
    "Bonus: MACsec": "Bonus : MACsec",
    """
**MACsec** (802.1AE) encrypts and authenticates every frame **on the wire**, between two machines,
below IP.  A switch (or an attacker) between them then carries only **ciphertext** and cannot read
or forge anything.  On Linux:

```
ip link add macsec0 link eth0 type macsec encrypt on
ip macsec add macsec0 tx sa 0 pn 1 on key 00 <32-hex-key>
ip macsec add macsec0 rx address <peer-mac> port 1
ip macsec add macsec0 rx address <peer-mac> port 1 sa 0 pn 1 on key 01 <32-hex-key>
ip addr add <addr> dev macsec0 ; ip link set macsec0 up
```

Both ends share the same keys; traffic then flows over `macsec0`, and a capture on the switch shows
only MACsec frames (ethertype `0x88e5`).

MACsec needs the `macsec` kernel module: the bonus is earned with the Docker-based engines (Kathara,
kathara-kvm); on a rootless engine the module may not be usable.
""": """
**MACsec** (802.1AE) chiffre et authentifie chaque trame **sur le fil**, entre deux machines, sous IP.
Un switch (ou un attaquant) entre elles ne transporte alors que du **texte chiffré** et ne peut rien
lire ni forger.  Sous Linux :

```
ip link add macsec0 link eth0 type macsec encrypt on
ip macsec add macsec0 tx sa 0 pn 1 on key 00 <32-hex-key>
ip macsec add macsec0 rx address <peer-mac> port 1
ip macsec add macsec0 rx address <peer-mac> port 1 sa 0 pn 1 on key 01 <32-hex-key>
ip addr add <addr> dev macsec0 ; ip link set macsec0 up
```

Les deux extrémités partagent les mêmes clés ; le trafic circule alors sur `macsec0`, et une capture
sur le switch ne montre que des trames MACsec (ethertype `0x88e5`).

MACsec a besoin du module noyau `macsec` : le bonus s'obtient avec les moteurs fondés sur Docker
(Kathara, kathara-kvm) ; sur un moteur sans privilèges (rootless), le module peut ne pas être
utilisable.
""",
    "Part 1: solution (a locked port on sw1)": "Partie 1 : solution (un port verrouillé sur sw1)",
    "Part 2: solution (DHCP snooping on sw2)": "Partie 2 : solution (DHCP snooping sur sw2)",
    "Part 3: solution (native-VLAN hygiene on sw3)": "Partie 3 : solution (hygiène du VLAN natif sur sw3)",
    "Part 4: solution (root and BPDU guard on sw4)": "Partie 4 : solution (garde racine et garde BPDU sur sw4)",
    "Part 5: solution (dynamic ARP inspection on sw5)": "Partie 5 : solution (inspection ARP dynamique sur sw5)",
    "Part 6: solution (IP source guard on sw6)": "Partie 6 : solution (garde de source IP sur sw6)",
    "Part 7: solution (HTTPS, HSTS and the redirect on web7)": "Partie 7 : solution (HTTPS, HSTS et la redirection sur web7)",
    "Bonus: solution (MACsec between a1 and h1)": "Bonus : solution (MACsec entre a1 et h1)",
    "Reference solution: every part and the bonus.": "Solution de référence : toutes les parties et le bonus.",
    "How this lab works": "Comment fonctionne ce TP",
    """
Read the **Informations** tab for the course.  Each part is an independent **site** built around a
switch `swN` you harden (a Linux bridge inside that machine).  First run the attack from the
attacker host to see it, then configure the defence on `swN`.

The sites of your instance:

| Part | Switch | Attacker | Defence to configure | Addresses |
|------|--------|----------|----------------------|-----------|
| 1 | `sw1` | `a1` (`macof`) | locked port security | `a1` {a1}, `h1` {h1} |
| 2 | `sw2` | the rogue DHCP server (hidden) | DHCP snooping | server `srv2` {srv2} |
| 3 | `sw3` | `a3` (an untagged frame on the trunk) | native-VLAN hygiene | VLANs {va}/{vb}, native → {nv} |
| 4 | `sw4` | `a4` (superior BPDUs) | root / BPDU guard | — |
| 5 | `sw5` | `a5` (ARP spoofing) | dynamic ARP inspection | `victim5` {v5}, `a5` {a5} |
| 6 | `sw6` | `a6` (a spoofed source IP) | IP source guard | `a6` {a6}, `h6` {h6} |
| 7 | `web7` | `mitm7` (a man in the middle) | HTTPS + HSTS + redirect | `web7` = {web} (`{host}`) |

Some machines are hidden graders; you never see them.  The fixed MAC addresses you may need are
read on each machine with `ip link show eth0`.
""": """
Lisez l'onglet *Informations* pour le cours.  Chaque partie est un **site** indépendant construit
autour d'un switch `swN` que vous durcissez (un pont Linux à l'intérieur de cette machine).  Lancez
d'abord l'attaque depuis l'hôte attaquant pour la voir, puis configurez la parade sur `swN`.

Les sites de votre instance :

| Partie | Switch | Attaquant | Parade à configurer | Adresses |
|------|--------|----------|----------------------|-----------|
| 1 | `sw1` | `a1` (`macof`) | sécurité de port verrouillé | `a1` {a1}, `h1` {h1} |
| 2 | `sw2` | le serveur DHCP pirate (caché) | DHCP snooping | serveur `srv2` {srv2} |
| 3 | `sw3` | `a3` (une trame sans étiquette sur le trunk) | hygiène du VLAN natif | VLAN {va}/{vb}, natif → {nv} |
| 4 | `sw4` | `a4` (des BPDU supérieures) | garde racine / garde BPDU | — |
| 5 | `sw5` | `a5` (usurpation ARP) | inspection ARP dynamique | `victim5` {v5}, `a5` {a5} |
| 6 | `sw6` | `a6` (une IP source usurpée) | garde de source IP | `a6` {a6}, `h6` {h6} |
| 7 | `web7` | `mitm7` (un homme du milieu) | HTTPS + HSTS + redirection | `web7` = {web} (`{host}`) |

Certaines machines sont des sondes cachées de l'évaluation ; vous ne les voyez jamais.  Les adresses
MAC fixes dont vous pourriez avoir besoin se lisent sur chaque machine avec `ip link show eth0`.
""",
    """
**For the instructor.** Each `solve_partN` applies one defence on its `swN`; `final` applies them
all.  The grader reads the switch (structural) and runs a hidden probe (behavioural): part 1 the
FDB cap + a ping; part 2 a DISCOVER from `a2` counts the DHCP server ids (the rogue one is
`{rogue}`); part 3 the probe `probe3` sends an untagged frame on the trunk and checks the victim
VLAN; part 4 `probe4` sends a superior BPDU and the switch must stay root; part 5 `spy5` forges an
ARP reply and `victim5`'s cache must keep `a5`'s real MAC; part 6 `probe6` sends a legit and a
spoofed-source frame; part 7 `probe7` validates HTTPS against the lab CA and checks HSTS and the
redirect; the bonus checks `macsec0` on `a1`/`h1` and a ping over it.  The web secret is `{secret}`.
""": """
**Pour l'enseignant.** Chaque `solve_partN` applique une parade sur son `swN` ; `final` les applique
toutes.  L'évaluation lit le switch (structure) et lance une sonde cachée (comportement) : partie 1,
le plafond de la FDB + un ping ; partie 2, un DISCOVER depuis `a2` compte les identifiants de serveur
DHCP (celui du pirate est `{rogue}`) ; partie 3, la sonde `probe3` envoie une trame sans étiquette sur
le trunk et vérifie le VLAN de la victime ; partie 4, `probe4` envoie une BPDU supérieure et le switch
doit rester racine ; partie 5, `spy5` forge une réponse ARP et le cache de `victim5` doit garder la
vraie MAC de `a5` ; partie 6, `probe6` envoie une trame légitime et une à source usurpée ; partie 7,
`probe7` valide HTTPS face à la CA du TP et vérifie HSTS et la redirection ; le bonus vérifie
`macsec0` sur `a1`/`h1` et un ping par-dessus.  Le secret web est `{secret}`.
""",
    "Part 1 — MAC flooding": "Partie 1 — Inondation de la table MAC",
    "Port security on sw1": "Sécurité de port sur sw1",
    """
On `sw1`, `a1` and `h1` each hang off a bridge port.  From `a1`, run a capped MAC flood and watch
`sw1` start flooding unicast traffic to every port:

```
timeout 5 macof -i eth0
```

Then **harden `sw1`**: make each host port a **locked** port with learning off, and authorise the
one host's MAC with a static FDB entry.  A frame from an unknown source is then dropped, so the flood
goes nowhere; `a1` must still reach `h1` afterwards.  Read each host's MAC with `ip link show eth0`.
""": """
Sur `sw1`, `a1` et `h1` sont chacun accrochés à un port du pont.  Depuis `a1`, lancez une inondation
MAC plafonnée et regardez `sw1` se mettre à inonder le trafic unicast vers tous les ports :

```
timeout 5 macof -i eth0
```

Puis **durcissez `sw1`** : faites de chaque port d'hôte un port **verrouillé** avec l'apprentissage
désactivé, et autorisez la MAC de l'unique hôte par une entrée FDB statique.  Une trame d'une source
inconnue est alors rejetée, si bien que l'inondation n'aboutit à rien ; `a1` doit toujours joindre
`h1` ensuite.  Lisez la MAC de chaque hôte avec `ip link show eth0`.
""",
    """
**Hint 1.** Port security (a locked port) and how to read it are in section @@ref:mac-flood@@.  The
options are on `bridge link set`, the static entry on `bridge fdb add`, not on `ip`.
""": """
**Indice 1.** La sécurité de port (un port verrouillé) et comment la lire sont dans la section
@@ref:mac-flood@@.  Les options sont sur `bridge link set`, l'entrée statique sur `bridge fdb add`,
pas sur `ip`.
""",
    """
**Hint 2.** On `sw1`, for a host port: `bridge link set dev <port> learning off`, then
`bridge link set dev <port> locked on`, then `bridge fdb add <host MAC> dev <port> master static`
(the MAC read on the host).  `bridge -d link show <port>` shows `learning off` and `locked on`.  Do
both host ports; the host's own traffic must still pass.
""": """
**Indice 2.** Sur `sw1`, pour un port d'hôte : `bridge link set dev <port> learning off`, puis
`bridge link set dev <port> locked on`, puis `bridge fdb add <host MAC> dev <port> master static`
(la MAC lue sur l'hôte).  `bridge -d link show <port>` affiche `learning off` et `locked on`.  Faites
les deux ports d'hôte ; le trafic propre de l'hôte doit toujours passer.
""",
    """
**Hint 3.** On `sw1`:

```
bridge link set dev eth0 learning off; bridge link set dev eth0 locked on
bridge fdb add {a1} dev eth0 master static
bridge link set dev eth1 learning off; bridge link set dev eth1 locked on
bridge fdb add {h1} dev eth1 master static
```
""": """
**Indice 3.** Sur `sw1` :

```
bridge link set dev eth0 learning off; bridge link set dev eth0 locked on
bridge fdb add {a1} dev eth0 master static
bridge link set dev eth1 learning off; bridge link set dev eth1 locked on
bridge fdb add {h1} dev eth1 master static
```
""",
    """
**Solution.** On `sw1`, lock both host ports with learning off and a static FDB entry for the one
host (`eth0` → `{a1}`, `eth1` → `{h1}`). The flood's random sources are dropped; `a1` → `h1` still
works.
""": """
**Solution.** Sur `sw1`, verrouillez les deux ports d'hôte avec l'apprentissage désactivé et une
entrée FDB statique pour l'unique hôte (`eth0` → `{a1}`, `eth1` → `{h1}`).  Les sources aléatoires de
l'inondation sont rejetées ; `a1` → `h1` fonctionne toujours.
""",
    "the attacker's port on sw1 is a locked port (learning off)": "le port de l'attaquant sur sw1 est un port verrouillé (apprentissage désactivé)",
    "a1 still reaches h1 with the port locked": "a1 joint toujours h1 avec le port verrouillé",
    "Part 2 — Rogue DHCP server": "Partie 2 — Serveur DHCP pirate",
    "DHCP snooping on sw2": "DHCP snooping sur sw2",
    """
`sw2` joins the legitimate DHCP server `srv2` (on port `eth0`), a **rogue** DHCP server (hidden,
another port) and a client.  The rogue server answers clients with a false gateway.  See it from
the client `a2`:

```
dhclient -v eth0        # note the gateway you receive; run it again to see it change
```

Then **harden `sw2`** so that DHCP **server** messages are accepted only from the port of the real
server, and the rogue server can no longer answer.
""": """
`sw2` relie le serveur DHCP légitime `srv2` (sur le port `eth0`), un serveur DHCP **pirate** (caché,
un autre port) et un client.  Le serveur pirate répond aux clients avec une fausse passerelle.
Voyez-le depuis le client `a2` :

```
dhclient -v eth0        # notez la passerelle que vous recevez ; relancez-le pour la voir changer
```

Puis **durcissez `sw2`** pour que les messages de **serveur** DHCP ne soient acceptés que depuis le
port du vrai serveur, et que le serveur pirate ne puisse plus répondre.
""",
    """
**Hint 1.** The rule and the reason (server messages come from UDP source port 67; the real server
is on `eth0`) are in section @@ref:dhcp@@.  It is an nftables rule in the **bridge** family.
""": """
**Indice 1.** La règle et la raison (les messages de serveur viennent du port source 67 en UDP ; le
vrai serveur est sur `eth0`) sont dans la section @@ref:dhcp@@.  C'est une règle nftables dans la
famille **bridge**.
""",
    """
**Hint 2.** Create a `table bridge …` with a `forward` chain (`policy accept`), then drop
`udp sport 67` on every ingress port **but** the server's: `iifname != "eth0" udp sport 67 drop`.
Check with `nft list ruleset`.  The legitimate client must still get a lease from `srv2`.
""": """
**Indice 2.** Créez une `table bridge …` avec une chaîne `forward` (`policy accept`), puis rejetez
`udp sport 67` sur tous les ports d'entrée **sauf** celui du serveur :
`iifname != "eth0" udp sport 67 drop`.  Vérifiez avec `nft list ruleset`.  Le client légitime doit
toujours obtenir un bail de `srv2`.
""",
    """
**Hint 3.** On `sw2`:

```
nft add table bridge dhcpsnoop
nft 'add chain bridge dhcpsnoop forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge dhcpsnoop forward iifname != "eth0" udp sport 67 drop
```
""": """
**Indice 3.** Sur `sw2` :

```
nft add table bridge dhcpsnoop
nft 'add chain bridge dhcpsnoop forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge dhcpsnoop forward iifname != "eth0" udp sport 67 drop
```
""",
    """
**Solution.** On `sw2`, the `dhcpsnoop` bridge table above (server port `eth0`).  The grader's
DISCOVER then sees only `srv2`'s offer, not the rogue `{rogue}`.
""": """
**Solution.** Sur `sw2`, la table bridge `dhcpsnoop` ci-dessus (port serveur `eth0`).  Le DISCOVER de
l'évaluation ne voit alors que l'offre de `srv2`, pas le pirate `{rogue}`.
""",
    "sw2 drops DHCP server messages off the server port": "sw2 rejette les messages de serveur DHCP hors du port serveur",
    "only the legitimate DHCP server reaches the client": "seul le serveur DHCP légitime atteint le client",
    "Part 3 — The native-VLAN trap": "Partie 3 — Le piège du VLAN natif",
    "Native-VLAN hygiene on sw3": "Hygiène du VLAN natif sur sw3",
    """
`sw3` is a VLAN-aware bridge.  Its trunk port `eth0` (where `a3` sits) currently has VLAN
**{va}** as its native (untagged) VLAN — the very VLAN of the victim access port `eth1`.  So an
**untagged** frame sent on the trunk lands in VLAN {va} and reaches the victim.

**Harden `sw3`**: make the trunk's native VLAN an id that **no host uses** (VLAN **{nv}**), still
carrying the user VLANs {va} and {vb} tagged.  An untagged frame on the trunk then reaches nobody.
""": """
`sw3` est un pont gérant les VLAN.  Son port trunk `eth0` (où se trouve `a3`) a actuellement le VLAN
**{va}** comme VLAN natif (sans étiquette) — précisément le VLAN du port d'accès victime `eth1`.
Ainsi, une trame **sans étiquette** envoyée sur le trunk atterrit dans le VLAN {va} et joint la
victime.

**Durcissez `sw3`** : faites du VLAN natif du trunk un identifiant **qu'aucun hôte n'utilise**
(VLAN **{nv}**), tout en transportant encore les VLAN utilisateurs {va} et {vb} étiquetés.  Une trame
sans étiquette sur le trunk ne joint alors personne.
""",
    """
**Hint 1.** The PVID (the VLAN of untagged frames) and native-VLAN hygiene are in section
@@ref:vlan@@.  You change the **trunk** port's PVID with `bridge vlan`.
""": """
**Indice 1.** Le PVID (le VLAN des trames sans étiquette) et l'hygiène du VLAN natif sont dans la
section @@ref:vlan@@.  Vous changez le PVID du port **trunk** avec `bridge vlan`.
""",
    """
**Hint 2.** On `sw3`, replace `eth0`'s untagged VLAN: `bridge vlan del dev eth0 vid {va}` (remove
the old native), then add VLAN {nv} as the new PVID untagged, and keep {va} and {vb} tagged.
`bridge vlan show` must show `eth0` PVID = {nv} and the user VLANs tagged.
""": """
**Indice 2.** Sur `sw3`, remplacez le VLAN sans étiquette de `eth0` :
`bridge vlan del dev eth0 vid {va}` (retirez l'ancien natif), puis ajoutez le VLAN {nv} comme nouveau
PVID sans étiquette, et gardez {va} et {vb} étiquetés.  `bridge vlan show` doit montrer `eth0`
PVID = {nv} et les VLAN utilisateurs étiquetés.
""",
    """
**Hint 3.** On `sw3`:

```
bridge vlan del dev eth0 vid {va}
bridge vlan add dev eth0 vid {nv} pvid untagged
bridge vlan add dev eth0 vid {va}
bridge vlan add dev eth0 vid {vb}
```
""": """
**Indice 3.** Sur `sw3` :

```
bridge vlan del dev eth0 vid {va}
bridge vlan add dev eth0 vid {nv} pvid untagged
bridge vlan add dev eth0 vid {va}
bridge vlan add dev eth0 vid {vb}
```
""",
    """
**Solution.** On `sw3`, set the trunk `eth0` PVID to the unused VLAN {nv} and carry {va}/{vb}
tagged (see the hint). An untagged frame on the trunk then lands in {nv}, which no access port
uses, so `probe3`'s frame does not reach the victim VLAN {va}.
""": """
**Solution.** Sur `sw3`, réglez le PVID du trunk `eth0` sur le VLAN inutilisé {nv} et transportez
{va}/{vb} étiquetés (voir l'indice).  Une trame sans étiquette sur le trunk atterrit alors dans {nv},
qu'aucun port d'accès n'utilise, si bien que la trame de `probe3` n'atteint pas le VLAN victime {va}.
""",
    "the trunk's native VLAN is an unused id": "le VLAN natif du trunk est un identifiant inutilisé",
    "an untagged frame on the trunk reaches no user VLAN": "une trame sans étiquette sur le trunk n'atteint aucun VLAN utilisateur",
    "Part 4 — STP root takeover": "Partie 4 — Prise de contrôle de la racine STP",
    "Root and BPDU guard on sw4": "Garde racine et garde BPDU sur sw4",
    """
`sw4` runs the spanning tree.  `a4` is on an **edge** port (`eth0`).  An attacker there can send
**superior** BPDUs and become the root, drawing the traffic through itself.

**Harden `sw4`**: on the edge port `eth0`, ignore superior BPDUs (**root guard**) and drop any BPDU
received there (**BPDU guard**).  `sw4` must stay the root whatever the attacker sends.
""": """
`sw4` exécute le spanning tree.  `a4` est sur un port de **bordure** (`eth0`).  Un attaquant là peut
envoyer des BPDU **supérieures** et devenir la racine, attirant le trafic à travers lui.

**Durcissez `sw4`** : sur le port de bordure `eth0`, ignorez les BPDU supérieures (**garde racine**)
et rejetez toute BPDU y reçue (**garde BPDU**).  `sw4` doit rester la racine quoi que l'attaquant
envoie.
""",
    """
**Hint 1.** The two guards and how to read the tree are in section @@ref:stp@@.  Both are
`bridge link set` options on the edge port.
""": """
**Indice 1.** Les deux gardes et comment lire l'arbre sont dans la section @@ref:stp@@.  Les deux sont
des options de `bridge link set` sur le port de bordure.
""",
    """
**Hint 2.** On `sw4`: `bridge link set dev eth0 root_block on` and
`bridge link set dev eth0 guard on`.  Read the result with `ip -d link show br0`: `root_id` equal
to `bridge_id` means `sw4` is the root.
""": """
**Indice 2.** Sur `sw4` : `bridge link set dev eth0 root_block on` et
`bridge link set dev eth0 guard on`.  Lisez le résultat avec `ip -d link show br0` : `root_id` égal à
`bridge_id` signifie que `sw4` est la racine.
""",
    """
**Hint 3.** On `sw4`:

```
bridge link set dev eth0 root_block on
bridge link set dev eth0 guard on
```
""": """
**Indice 3.** Sur `sw4` :

```
bridge link set dev eth0 root_block on
bridge link set dev eth0 guard on
```
""",
    """
**Solution.** On `sw4`: `root_block on` and `guard on` on `eth0`. The grader sends a superior BPDU
from the edge port; with the guards, `sw4` stays root (`is_root` true).
""": """
**Solution.** Sur `sw4` : `root_block on` et `guard on` sur `eth0`.  L'évaluation envoie une BPDU
supérieure depuis le port de bordure ; avec les gardes, `sw4` reste racine (`is_root` vrai).
""",
    "root guard on the edge port of sw4": "garde racine sur le port de bordure de sw4",
    "BPDU guard on the edge port of sw4": "garde BPDU sur le port de bordure de sw4",
    "sw4 stays root under a superior BPDU": "sw4 reste racine sous une BPDU supérieure",
    "Part 5 — ARP spoofing": "Partie 5 — Usurpation ARP",
    "Dynamic ARP inspection on sw5": "Inspection ARP dynamique sur sw5",
    """
On `sw5`, `victim5` ({v5}) and `a5` ({a5}) are hosts; a hidden attacker forges ARP replies to
poison `victim5`'s cache (claiming `a5`'s address is at the attacker's MAC).  You can see the
principle from `a5` with `arpspoof -i eth0 -t {v5ip} {a5ip}`.

**Harden `sw5`** with dynamic ARP inspection: bind each port to the IP **and** MAC that belong on
it, and drop every other ARP reply.  Read the MACs on each host with `ip link show eth0`.
""": """
Sur `sw5`, `victim5` ({v5}) et `a5` ({a5}) sont des hôtes ; un attaquant caché forge des réponses ARP
pour empoisonner le cache de `victim5` (en prétendant que l'adresse de `a5` est à la MAC de
l'attaquant).  Vous pouvez voir le principe depuis `a5` avec `arpspoof -i eth0 -t {v5ip} {a5ip}`.

**Durcissez `sw5`** avec l'inspection ARP dynamique : associez à chaque port l'IP **et** la MAC qui
lui appartiennent, et rejetez toute autre réponse ARP.  Lisez les MAC sur chaque hôte avec
`ip link show eth0`.
""",
    """
**Hint 1.** The rule and the idea (accept an ARP reply only from the port that owns its sender
IP/MAC) are in section @@ref:arp@@.  It is an nftables rule in the **bridge** family.
""": """
**Indice 1.** La règle et l'idée (n'accepter une réponse ARP que depuis le port qui possède l'IP/MAC
de son émetteur) sont dans la section @@ref:arp@@.  C'est une règle nftables dans la famille
**bridge**.
""",
    """
**Hint 2.** On `sw5`, a `table bridge …` with a `forward` chain: one `arp operation reply iifname
"<port>" arp saddr ip <ip> arp saddr ether <mac> accept` per host port, then a final
`arp operation reply drop`.  Port `eth0` is `victim5`, `eth1` is `a5`.  Legitimate ARP (a real
reply from the right port) must still pass.
""": """
**Indice 2.** Sur `sw5`, une `table bridge …` avec une chaîne `forward` : une règle
`arp operation reply iifname "<port>" arp saddr ip <ip> arp saddr ether <mac> accept` par port d'hôte,
puis un `arp operation reply drop` final.  Le port `eth0` est `victim5`, `eth1` est `a5`.  L'ARP
légitime (une vraie réponse depuis le bon port) doit toujours passer.
""",
    """
**Hint 3.** On `sw5` (your MACs differ):

```
nft add table bridge dai
nft 'add chain bridge dai forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge dai forward arp operation reply iifname "eth0" arp saddr ip {v5} arp saddr ether {vmac} accept
nft add rule bridge dai forward arp operation reply iifname "eth1" arp saddr ip {a5} arp saddr ether {amac} accept
nft add rule bridge dai forward arp operation reply drop
```
""": """
**Indice 3.** Sur `sw5` (vos MAC diffèrent) :

```
nft add table bridge dai
nft 'add chain bridge dai forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge dai forward arp operation reply iifname "eth0" arp saddr ip {v5} arp saddr ether {vmac} accept
nft add rule bridge dai forward arp operation reply iifname "eth1" arp saddr ip {a5} arp saddr ether {amac} accept
nft add rule bridge dai forward arp operation reply drop
```
""",
    """
**Solution.** On `sw5`, the `dai` bridge table binding `eth0`→(`{v5}`,`{vmac}`),
`eth1`→(`{a5}`,`{amac}`), `eth2`→(`{s5}`,`{smac}`), then `arp operation reply drop`. The forger on
`eth2` claims `a5`'s IP, which does not match `eth2`'s binding, so it is dropped and `victim5`
keeps `a5`'s real MAC.
""": """
**Solution.** Sur `sw5`, la table bridge `dai` associant `eth0`→(`{v5}`,`{vmac}`),
`eth1`→(`{a5}`,`{amac}`), `eth2`→(`{s5}`,`{smac}`), puis `arp operation reply drop`.  La réponse forgée
venue de `eth2` revendique l'IP de `a5`, qui ne correspond pas à l'association de `eth2`, donc elle est
rejetée et `victim5` garde la vraie MAC de `a5`.
""",
    "sw5 drops ARP replies that do not match the port binding": "sw5 rejette les réponses ARP qui ne correspondent pas à l'association du port",
    "victim5 keeps a5's real MAC under the forged reply": "victim5 garde la vraie MAC de a5 malgré la réponse forgée",
    "Part 6 — IP source spoofing": "Partie 6 — Usurpation d'IP source",
    "IP source guard on sw6": "Garde de source IP sur sw6",
    """
On `sw6`, `a6` ({a6}) is a host bound to its port.  A host can lie about its **source IP** to
impersonate a neighbour; from `a6` you can send such a frame with
`hping3 --spoof {spoof} -c 1 {h6ip}`.

**Harden `sw6`** with IP source guard: bind `a6`'s port to `a6`'s IP and MAC, and drop any IPv4
frame from that port whose source IP is not `a6`'s.
""": """
Sur `sw6`, `a6` ({a6}) est un hôte associé à son port.  Un hôte peut mentir sur son **IP source** pour
se faire passer pour un voisin ; depuis `a6`, vous pouvez envoyer une telle trame avec
`hping3 --spoof {spoof} -c 1 {h6ip}`.

**Durcissez `sw6`** avec la garde de source IP : associez le port de `a6` à l'IP et la MAC de `a6`, et
rejetez toute trame IPv4 venue de ce port dont l'IP source n'est pas celle de `a6`.
""",
    """
**Hint 1.** The rule is in section @@ref:srcguard@@.  It is an nftables rule in the **bridge**
family, matching the ingress port and the source IP.
""": """
**Indice 1.** La règle est dans la section @@ref:srcguard@@.  C'est une règle nftables dans la famille
**bridge**, qui filtre sur le port d'entrée et l'IP source.
""",
    """
**Hint 2.** On `sw6`, a `table bridge …` with a `forward` chain: accept `iifname "eth0" ether saddr
<a6-mac> ip saddr <a6-ip>`, then `iifname "eth0" ip saddr != <a6-ip> drop`.  `a6`'s own traffic must
still pass.
""": """
**Indice 2.** Sur `sw6`, une `table bridge …` avec une chaîne `forward` : acceptez
`iifname "eth0" ether saddr <a6-mac> ip saddr <a6-ip>`, puis `iifname "eth0" ip saddr != <a6-ip> drop`.
Le trafic propre de `a6` doit toujours passer.
""",
    """
**Hint 3.** On `sw6`:

```
nft add table bridge srcguard
nft 'add chain bridge srcguard forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge srcguard forward iifname "eth0" ether saddr {mac} ip saddr {ip} accept
nft add rule bridge srcguard forward iifname "eth0" ip saddr != {ip} drop
```
""": """
**Indice 3.** Sur `sw6` :

```
nft add table bridge srcguard
nft 'add chain bridge srcguard forward {{ type filter hook forward priority 0; policy accept; }}'
nft add rule bridge srcguard forward iifname "eth0" ether saddr {mac} ip saddr {ip} accept
nft add rule bridge srcguard forward iifname "eth0" ip saddr != {ip} drop
```
""",
    """
**Solution.** On `sw6`, the `srcguard` bridge table binding `eth0`→(`{ip}`,`{mac}`). The grader
sends a legit frame (source `a6`) and a spoofed one (source `{spoof}`); the spoofed one is dropped,
the legit one passes.
""": """
**Solution.** Sur `sw6`, la table bridge `srcguard` associant `eth0`→(`{ip}`,`{mac}`).  L'évaluation
envoie une trame légitime (source `a6`) et une usurpée (source `{spoof}`) ; l'usurpée est rejetée, la
légitime passe.
""",
    "sw6 drops frames with a source IP off the port binding": "sw6 rejette les trames dont l'IP source est hors de l'association du port",
    "a spoofed source is dropped, the legitimate one passes": "une source usurpée est rejetée, la légitime passe",
    "Part 7 — Man in the middle and TLS": "Partie 7 — Homme du milieu et TLS",
    "HTTPS, HSTS and the redirect on web7": "HTTPS, HSTS et la redirection sur web7",
    """
`web7` ({web}, name `{host}`) serves a secret page in **clear HTTP**.  `mitm7` is a man in the
middle on the switch and reads the secret.  First read it yourself over HTTP (e.g.
`curl http://{web}/`), and note the secret.

**Harden `web7`**: serve the page over **HTTPS** with the provided certificate
(`/etc/ssl/web7.crt`, key `/etc/ssl/web7.key`), send the **HSTS** header, and **redirect** HTTP to
HTTPS.  The interceptor's forged certificate is then refused by a client that checks it, and the
site cannot be downgraded to HTTP.
""": """
`web7` ({web}, nom `{host}`) sert une page secrète en **HTTP clair**.  `mitm7` est un homme du milieu
sur le switch et lit le secret.  Lisez-le d'abord vous-même par HTTP (p. ex. `curl http://{web}/`), et
notez le secret.

**Durcissez `web7`** : servez la page par **HTTPS** avec le certificat fourni (`/etc/ssl/web7.crt`,
clé `/etc/ssl/web7.key`), envoyez l'en-tête **HSTS**, et **redirigez** HTTP vers HTTPS.  Le certificat
forgé de l'intercepteur est alors refusé par un client qui le vérifie, et le site ne peut pas être
rétrogradé vers HTTP.
""",
    """
**Hint 1.** The nginx directives (an HTTPS `server` on 443, `add_header Strict-Transport-Security`,
and an HTTP `server` that returns a redirect) are in section @@ref:tls@@.  The certificate and key
are already on `web7` at `/etc/ssl/web7.crt` and `/etc/ssl/web7.key`.
""": """
**Indice 1.** Les directives nginx (un `server` HTTPS sur 443, `add_header Strict-Transport-Security`,
et un `server` HTTP qui renvoie une redirection) sont dans la section @@ref:tls@@.  Le certificat et
la clé sont déjà sur `web7`, à `/etc/ssl/web7.crt` et `/etc/ssl/web7.key`.
""",
    """
**Hint 2.** Edit `/etc/nginx/nginx.conf` on `web7`: keep a `server {{ listen 80; … return 308
https://$host$request_uri; }}` and add a `server {{ listen 443 ssl; … }}` with `ssl_certificate` /
`ssl_certificate_key` and `add_header Strict-Transport-Security "max-age=31536000" always;`.  Then
`nginx -t && nginx -s reload`.  Test from another machine with `curl -I https://{host}/` and
`curl -I http://{host}/`.
""": """
**Indice 2.** Modifiez `/etc/nginx/nginx.conf` sur `web7` : gardez un
`server {{ listen 80; … return 308 https://$host$request_uri; }}` et ajoutez un
`server {{ listen 443 ssl; … }}` avec `ssl_certificate` / `ssl_certificate_key` et
`add_header Strict-Transport-Security "max-age=31536000" always;`.  Puis
`nginx -t && nginx -s reload`.  Testez depuis une autre machine avec `curl -I https://{host}/` et
`curl -I http://{host}/`.
""",
    """
**Hint 3.** `/etc/nginx/nginx.conf` on `web7`:

```
events {{}}
http {{
    server {{ listen 80 default_server; server_name {host}; return 308 https://$host$request_uri; }}
    server {{
        listen 443 ssl default_server; server_name {host};
        ssl_certificate /etc/ssl/web7.crt; ssl_certificate_key /etc/ssl/web7.key;
        add_header Strict-Transport-Security "max-age=31536000" always;
        location / {{ return 200 "the page"; }}
    }}
}}
```
then `nginx -t && nginx -s reload`.
""": """
**Indice 3.** `/etc/nginx/nginx.conf` sur `web7` :

```
events {{}}
http {{
    server {{ listen 80 default_server; server_name {host}; return 308 https://$host$request_uri; }}
    server {{
        listen 443 ssl default_server; server_name {host};
        ssl_certificate /etc/ssl/web7.crt; ssl_certificate_key /etc/ssl/web7.key;
        add_header Strict-Transport-Security "max-age=31536000" always;
        location / {{ return 200 "the page"; }}
    }}
}}
```
puis `nginx -t && nginx -s reload`.
""",
    """
**Solution.** On `web7`, the TLS nginx configuration above (the lab installs the certificate and
key, and the lab CA on the probe). The grader validates HTTPS against the CA, checks the HSTS header
and the HTTP→HTTPS redirect. The secret is `{secret}`.
""": """
**Solution.** Sur `web7`, la configuration nginx TLS ci-dessus (le TP installe le certificat et la
clé, et la CA du TP sur la sonde).  L'évaluation valide HTTPS face à la CA, vérifie l'en-tête HSTS et
la redirection HTTP→HTTPS.  Le secret est `{secret}`.
""",
    """
**Question.**

- the secret served by `web7` (you read it over HTTP before securing the site): @@{secret:[-0-9A-Za-z]+}@@
""": """
**Question.**

- le secret servi par `web7` (vous l'avez lu par HTTP avant de sécuriser le site) : @@{secret:[-0-9A-Za-z]+}@@
""",
    """
**Hint 1.** The secret is on the page `web7` serves at `/`: read it with `curl http://{web}/` (or,
once secured, `curl --cacert <ca> https://{host}/`).
""": """
**Indice 1.** Le secret est sur la page que `web7` sert à `/` : lisez-le avec `curl http://{web}/` (ou,
une fois sécurisé, `curl --cacert <ca> https://{host}/`).
""",
    "web7 serves HTTPS with a certificate the client trusts": "web7 sert HTTPS avec un certificat auquel le client fait confiance",
    "web7 sends the HSTS header": "web7 envoie l'en-tête HSTS",
    "HTTP is redirected to HTTPS": "HTTP est redirigé vers HTTPS",
    "the secret read from web7": "le secret lu sur web7",
    "Bonus — MACsec": "Bonus — Le MACsec",
    "Bonus: MACsec between a1 and h1": "Bonus : MACsec entre a1 et h1",
    """
On site 1, set up **MACsec** between `a1` and `h1` over `eth0`, with a shared key, and give each a
`macsec0` address in {mnet} (`a1` → {a1m}, `h1` → {h1m}).  `a1` must reach `h1` over `macsec0`;
`sw1` then carries only encrypted frames.
""": """
Sur le site 1, mettez en place **MACsec** entre `a1` et `h1` par-dessus `eth0`, avec une clé partagée,
et donnez à chacun une adresse `macsec0` dans {mnet} (`a1` → {a1m}, `h1` → {h1m}).  `a1` doit joindre
`h1` par-dessus `macsec0` ; `sw1` ne transporte alors que des trames chiffrées.
""",
    """
**Hint 1.** The commands are in section @@ref:macsec@@: `ip link add macsec0 link eth0 type macsec`,
`ip macsec add macsec0 tx/rx sa …`, then an address on `macsec0`.  Both ends share the same keys.
""": """
**Indice 1.** Les commandes sont dans la section @@ref:macsec@@ :
`ip link add macsec0 link eth0 type macsec`, `ip macsec add macsec0 tx/rx sa …`, puis une adresse sur
`macsec0`.  Les deux extrémités partagent les mêmes clés.
""",
    """
**Hint 2.** Each side needs a **tx** security association with its own key and a **rx** one keyed
on the **peer's** MAC with the peer's key.  Read the peer's MAC with `ip link show eth0` on the
other machine.  Then `ip addr add … dev macsec0` and `ip link set macsec0 up`, and ping the peer's
`macsec0` address.
""": """
**Indice 2.** Chaque côté a besoin d'une association de sécurité **tx** avec sa propre clé et d'une
**rx** indexée sur la MAC du **pair** avec la clé du pair.  Lisez la MAC du pair avec
`ip link show eth0` sur l'autre machine.  Puis `ip addr add … dev macsec0` et
`ip link set macsec0 up`, et pinguez l'adresse `macsec0` du pair.
""",
    """
**Hint 3.** The `macsec` kernel module must be available.  On each machine:
`ip link add link eth0 macsec0 type macsec encrypt on`, add the tx SA (key 00 …) and the rx SA for
the peer (key 01 …, same pair of keys on both sides), `ip addr add {a1m} dev macsec0` on `a1`
(`{h1m}` on `h1`), `ip link set macsec0 up`, then `ping {h1ip}` from `a1`.
""": """
**Indice 3.** Le module noyau `macsec` doit être disponible.  Sur chaque machine :
`ip link add link eth0 macsec0 type macsec encrypt on`, ajoutez la SA tx (clé 00 …) et la SA rx pour
le pair (clé 01 …, la même paire de clés des deux côtés), `ip addr add {a1m} dev macsec0` sur `a1`
(`{h1m}` sur `h1`), `ip link set macsec0 up`, puis `ping {h1ip}` depuis `a1`.
""",
    """
**Solution.** `macsec0` over `eth0` on `a1` and `h1` with a shared pair of keys, addresses
`{a1m}` / `{h1m}`, and a ping over it. The grader checks `macsec0` exists on both and the ping
succeeds.
""": """
**Solution.** `macsec0` par-dessus `eth0` sur `a1` et `h1` avec une paire de clés partagée, les
adresses `{a1m}` / `{h1m}`, et un ping par-dessus.  L'évaluation vérifie que `macsec0` existe des deux
côtés et que le ping réussit.
""",
    "MACsec between a1 and h1, a ping over it": "MACsec entre a1 et h1, un ping par-dessus",
}}
