"""Wi-Fi: an access point and its clients, WPA2, WPA3, one account per user (802.1X), several networks on one access point.

The radios are simulated (the module ``mac80211_hwsim`` of Linux): ``hostapd``, ``wpa_supplicant`` and ``iw`` use them like a
card.  They belong to the kernel, so every machine with a radio is a small Debian 13 with a **kernel of its own** (User Mode
Linux, ``lib/uml.py``, image ``wifi13``), an ordinary process of its container: the lab is the same with every engine, and the
students may reboot these machines.  A small service of each machine (``sre-air``, ``lib/wifi_air.py``) carries the frames
from one kernel to the others over a network of the lab, drawn as a hub: "the air".  One air per part, so that no part
disturbs another.  Two ordinary machines: ``radius`` (FreeRADIUS, given) and ``gw6`` (the wired side of part 6).

- ``ap1``, ``laptop1``: an access point from an empty file, a client, both kept after a reboot; the neighbours read in a scan
  (part 1, the only typed answers);
- ``ap2``, ``laptop2``: old settings (TKIP, WPS, eight digits) brought up to date without losing the laptop (part 2);
- ``ap3``, ``laptop3``: WPA3 with protected management frames, and a second network in transition mode for older devices
  (part 3);
- ``ap4``, ``laptop4``, ``radius``: an account per user, a client that checks the server, the accounting (part 4);
- ``laptop5``: a client profile that trusts any server, corrected (part 5);
- ``ap6``, ``laptop6``, ``gw6``: staff and visitors on one radio, the VLAN of a user given by RADIUS, visitors kept apart
  (part 6);
- ``ap7``, ``laptop7``: the second access point of a network, with fast transition (802.11r), and a laptop that changes over by
  itself (bonus).

Points: part 1 = 16, part 2 = 14, part 3 = 18, part 4 = 18, part 5 = 12, part 6 = 18 (96), bonus 6.

Each instance draws (rule 16) the names of the networks, the channels, the passphrases, the addresses, the accounts, the RADIUS
secrets, the domain and its certificates, the VLAN numbers, the hardware addresses.

The grading looks at what the networks do: hidden clients (``lib/wifi_probe.py`` on ``probe1`` for parts 1 to 4, ``probe2`` for
part 6 and the bonus), each with a radio of its own, try to get in with the right and the wrong settings, and ping.  A refusal
counts only when what must work works.  The profiles of ``laptop4`` and ``laptop5`` are handed, on the laptop itself, to three
authentication servers, two of which must be refused.  ``probe2`` also gives the network of part 5 and the first access point
of the bonus.

``final`` (and one ``solve_...`` state per part and for the bonus) applies the reference solution; every question ends with its
solution, shown to the instructor only.  The students may start a machine again as it was (``restart_...``).

Written in English first (``_TRANSLATIONS`` is empty until its French is asked for).
"""

import random
import secrets
from dataclasses import dataclass
from typing import Dict, List, Tuple

import dot1x
import radius
import uml
import wifi
from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ips_from_topology
from sysadmin import marked_cmd, parse_marked, same
from state_helpers import WAIT_FOR_SYSTEMD_CMD
from tls import generate_ca_pem, generate_server_cert_pem

default_language = "en"
tr = make_tr(default_language)

title = tr("Wi-Fi: access points, WPA2, WPA3, 802.1X, several networks")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True
allow_save_restore = True
allow_user_states = True              # only "Start ... again" (restart_...)

TOPOLOGY = {
    "air1": {"ap1": 0, "laptop1": 0, "probe1": 0},
    "air2": {"ap2": 0, "laptop2": 0, "probe1": 1},
    "air3": {"ap3": 0, "laptop3": 0, "probe1": 2},
    "air4": {"ap4": 0, "laptop4": 0, "probe1": 3},
    "air5": {"laptop5": 0, "probe2": 0},
    "air6": {"ap6": 0, "laptop6": 0, "probe2": 1},
    "air7": {"ap7": 0, "laptop7": 0, "probe2": 2},
    "wire4": {"ap4": 1, "radius": 0},
    "wire6": {"ap6": 1, "radius": 1, "gw6": 0},
    "wire7": {"ap7": 1, "probe2": 3},
}
# The IP networks and who has an address there: those of the wireless clients are not those of the links above
ADDRESSES = {
    "lan1": ("ap1", "laptop1", "client11"),
    "lan2": ("ap2", "laptop2"),
    "lan3": ("ap3", "laptop3", "client31", "client33", "client34"),
    "lan4": ("ap4", "laptop4", "client41"),
    "lan5": ("door5", "laptop5"),
    "wire4": ("ap4", "radius"),
    "wire6": ("ap6", "radius", "gw6"),
    "office": ("gw6", "laptop6", "client61", "client62"),
    "labs": ("gw6", "client61", "client62"),
    "visitors": ("gw6", "client63", "client64"),
    "lan7": ("door7", "laptop7", "client71"),
}
# The radios: the last two bytes of their hardware address, the interface of the machine on the air.  That of an access point
# ends with 0: its other networks take the next addresses
RADIOS = {
    "ap1": {"wlan0": (0x1010, "eth0")}, "laptop1": {"wlan0": (0x1001, "eth0")},
    "ap2": {"wlan0": (0x2010, "eth0")}, "laptop2": {"wlan0": (0x2001, "eth0")},
    "ap3": {"wlan0": (0x3010, "eth0")}, "laptop3": {"wlan0": (0x3001, "eth0")},
    "ap4": {"wlan0": (0x4010, "eth0")}, "laptop4": {"wlan0": (0x4001, "eth0")},
    "laptop5": {"wlan0": (0x5001, "eth0")},
    "ap6": {"wlan0": (0x6010, "eth0")}, "laptop6": {"wlan0": (0x6001, "eth0")},
    "ap7": {"wlan0": (0x7010, "eth0")}, "laptop7": {"wlan0": (0x7001, "eth0")},
    "probe1": {"wlan11": (0x1002, "eth0"), "wlan18": (0x1020, "eth0"), "wlan19": (0x1030, "eth0"), "wlan21": (0x2002, "eth1"),
               "wlan31": (0x3002, "eth2"), "wlan32": (0x3003, "eth2"), "wlan33": (0x3004, "eth2"), "wlan34": (0x3005, "eth2"),
               "wlan41": (0x4002, "eth3"), "wlan42": (0x4003, "eth3")},
    "probe2": {"wlan58": (0x5020, "eth0"), "wlan61": (0x6002, "eth1"), "wlan62": (0x6003, "eth1"), "wlan63": (0x6004, "eth1"),
               "wlan64": (0x6005, "eth1"), "wlan78": (0x7020, "eth2"), "wlan71": (0x7002, "eth2")},
}
ACCESS_POINTS = ("ap1", "ap2", "ap3", "ap4", "ap6", "ap7")
LAPTOPS = ("laptop1", "laptop2", "laptop3", "laptop4", "laptop5", "laptop6", "laptop7")
GUESTS = (*ACCESS_POINTS, *LAPTOPS, "probe1", "probe2")
MEMORY = 128                            # MiB, of each guest
TRUNKS = {"ap6": "eth1"}                # the interfaces whose frames keep their VLAN tag up to the guest
FAR = -72                               # dBm: the access point one is not near
CLIENT_WAIT = 20                        # seconds a hidden client tries: time for a second attempt (wpa_supplicant leaves 10 to the first)
OUT_WAIT = 6                            # ... when it should not get in
LONG = 16                               # characters of a passphrase
HOSTAPD = "/etc/hostapd/wlan0.conf"
SUPPLICANT = "/etc/wpa_supplicant/wpa_supplicant-wlan0.conf"
VLANS = "/etc/hostapd/vlans"
AUTHORITY = "/etc/ssl/wifi-ca.pem"
EAP_FILE = f"{radius.FREERADIUS_DIR}/mods-available/eap"
CERTS = f"{radius.FREERADIUS_DIR}/certs"

# The names of the course (cafe, marie, example.org...) are in none of these lists
PLACES = ("orchard", "quarry", "foundry", "greenhouse", "boathouse", "windmill", "bakery", "citadel", "terrace", "lagoon",
          "brewery", "gallery", "stadium", "pavilion", "arcade", "marina", "chapel", "depot", "forum", "harbour", "lighthouse",
          "observatory", "rotunda", "tannery")
USERS = ("alice", "bruno", "chloe", "david", "elena", "farid", "gloria", "hugo", "irene", "jonas", "karim", "lucia", "milan",
         "nadia", "oscar", "petra", "quentin", "rosa", "stefan", "tania")
DOMAINS = ("atlas", "boreal", "cobalt", "ember", "fjord", "garnet", "indigo", "jasper", "meadow", "onyx")
WORDS = ("amber", "basalt", "cedar", "comet", "coral", "falcon", "glacier", "heron", "juniper", "kestrel", "lantern", "maple",
         "nimbus", "orchid", "pebble", "raven", "saffron", "tundra", "walnut", "zephyr")


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(kw_only=True, slots=True)
class Data(Data0):
    seed: str
    domain: str
    mac_base: str               # the first four bytes of every radio
    channels: Dict[str, int]    # by access point, those of the probes included
    # part 1
    ssid1: str
    word1: str
    neighbour: str
    open_neighbour: str
    # part 2
    ssid2: str
    old_word2: str
    # part 3
    ssid3: str
    word3: str
    older3: str
    older_word3: str
    # part 4
    ssid4: str
    secret4: str
    laptop_user4: str
    other_user4: str
    closed_user4: str
    # part 5
    ssid5: str
    user5: str
    # part 6
    ssid6: str
    visitors6: str
    visitors_word6: str
    secret6: str
    office_user6: str
    labs_user6: str
    vlans: Dict[str, int]       # office, labs, visitors
    # bonus
    ssid7: str
    word7: str
    mobility: str
    passwords: Dict[str, str]
    # the authority of the domain, its server, another certificate it signed, and a server nobody knows
    authority: str
    server_cert: str
    server_key: str
    printer_cert: str
    printer_key: str
    stranger_authority: str
    stranger_cert: str
    stranger_key: str

    @classmethod
    def generate(cls):
        rnd = random.SystemRandom()
        places = iter(rnd.sample(PLACES, 11))
        users = rnd.sample(USERS, 6)
        domain = f"{rnd.choice(DOMAINS)}.lan"

        def words(count: int) -> str:
            return f"{'-'.join(rnd.sample(WORDS, count))}-{rnd.randrange(100, 1000)}"

        authority, authority_key = generate_ca_pem(f"{domain} Wi-Fi authority", key_size=2048)
        server_cert, server_key = generate_server_cert_pem(authority, authority_key, f"radius.{domain}", days=3650)
        printer_cert, printer_key = generate_server_cert_pem(authority, authority_key, f"printer.{domain}", days=3650)
        stranger, stranger_key = generate_ca_pem("Free Wi-Fi authority", key_size=2048)
        stranger_cert, stranger_cert_key = generate_server_cert_pem(stranger, stranger_key, f"radius.{domain}", days=3650)
        numbers = rnd.sample(range(101, 899), 3)
        first, neighbour, open_neighbour = rnd.sample(range(1, 13), 3)          # 13 is the example of the course
        data = cls(
            seed=secrets.token_hex(8), domain=domain,
            mac_base=f"02:{rnd.randrange(16, 256):02x}:{rnd.randrange(256):02x}:{rnd.randrange(256):02x}",
            channels={"ap1": first, "wlan18": neighbour, "wlan19": open_neighbour, "ap7": rnd.choice((9, 10, 11)),
                      "wlan78": rnd.choice((1, 2, 3)), "wlan58": rnd.choice((1, 6, 11)),
                      **{machine: rnd.choice((1, 6, 11)) for machine in ("ap2", "ap3", "ap4", "ap6")}},
            ssid1=next(places), word1=words(3), neighbour=next(places), open_neighbour=next(places),
            ssid2=next(places), old_word2=f"{rnd.randrange(10 ** 7, 10 ** 8)}",
            ssid3=next(places), word3=words(3), older3=next(places), older_word3=words(3),
            ssid4=next(places), secret4=secrets.token_hex(12), laptop_user4=users[0], other_user4=users[1], closed_user4=users[2],
            ssid5=next(places), user5=users[3],
            ssid6=next(places), visitors6=next(places), visitors_word6=words(2), secret6=secrets.token_hex(12),
            office_user6=users[4], labs_user6=users[5], vlans=dict(zip(("office", "labs", "visitors"), numbers)),
            ssid7=next(places), word7=words(3), mobility=f"{rnd.randrange(0x1000, 0x10000):04x}",
            passwords={user: words(2) for user in users},
            authority=authority, server_cert=server_cert, server_key=server_key, printer_cert=printer_cert, printer_key=printer_key,
            stranger_authority=stranger, stranger_cert=stranger_cert, stranger_key=stranger_cert_key)
        for name, network in zip(ADDRESSES, random_ipv4networks([24] * len(ADDRESSES), from_private_network=True)):
            setattr(data.nets, name, network)
        random_ips_from_topology(data, {name: list(members) for name, members in ADDRESSES.items()})
        return data

    @property
    def server(self) -> str:
        """The name in the certificate of the authentication server."""
        return f"radius.{self.domain}"

    def ip(self, machine: str, net: str) -> str:
        """The address of a machine on one IP network."""
        alone = sum(machine in members for members in ADDRESSES.values()) == 1
        return str(getattr(self.ips, machine if alone else f"{machine}_{net}").ip)

    def cidr(self, machine: str, net: str) -> str:
        return f"{self.ip(machine, net)}/24"

    def mac(self, machine: str, interface: str = "wlan0") -> str:
        """The hardware address of a radio."""
        last = RADIOS[machine][interface][0]
        return f"{self.mac_base}:{last >> 8:02x}:{last & 255:02x}"


# ---------------------------------------------------------------------------
# what is on the machines at the start (deterministic from Data)
# ---------------------------------------------------------------------------


def air(d, machine: str) -> str:
    """The lines of a script that give a guest its radios.  ``laptop7`` and the client that moves start near the first access
    point of the bonus."""
    hears = {("laptop7", "wlan0"): {d.mac("ap7"): FAR}, ("probe2", "wlan71"): {d.mac("ap7"): FAR}}
    return wifi.air_script([wifi.radio(name, d.mac(machine, name), interface, hears=hears.get((machine, name)))
                            for name, (_, interface) in RADIOS[machine].items()])


def hosts(*lines: Tuple[str, str]) -> str:
    return uml.write_file("/etc/hosts", "127.0.0.1 localhost\n" + "".join(f"{address} {name}\n" for name, address in lines))


def access_point(conf: str, start: bool = True) -> str:
    """The lines of a script that write the file of an access point, and start it for good."""
    return uml.write_file(HOSTAPD, conf, mode=0o600) + (
        "systemctl enable -q hostapd@wlan0\nsystemctl restart hostapd@wlan0\n" if start else "")


def laptop(networks, start: bool = True, settings=()) -> str:
    """The lines of a script that write the file of a client, and start it for good."""
    return uml.write_file(SUPPLICANT, wifi.render_supplicant(networks, settings=settings), mode=0o600) + (
        "systemctl enable -q wpa_supplicant@wlan0\nsystemctl restart wpa_supplicant@wlan0\n" if start else "")


#: the client is in its network, or half a minute has gone by
ASSOCIATED = "for i in $(seq 60); do wpa_cli -i wlan0 status | grep -q '^wpa_state=COMPLETED' && break; sleep 0.5; done\n"
# in the evaluation: 12 s at most, none for a client that is in, or whose service does not run
SETTLED = ("for i in $(seq 24); do wpa_cli -i wlan0 status 2>/dev/null | grep -Eq '^wpa_state=(DISC|SCAN|AUTH|ASSOC|4WAY|GROUP)' "
           "|| break; sleep 0.5; done; ")


def wpa2(ssid: str, word: str, *more) -> list:
    return [("ssid", ssid), *more, ("wpa", 2), ("wpa_key_mgmt", "WPA-PSK"), ("rsn_pairwise", "CCMP"), ("wpa_passphrase", word)]


def wpa2_client(ssid: str, word: str) -> list:
    return [("ssid", ssid), ("key_mgmt", "WPA-PSK"), ("psk", word)]


def sae_client(ssid: str, word: str) -> list:
    return [("ssid", ssid), ("key_mgmt", "SAE"), ("sae_password", word), ("ieee80211w", 2)]


def user_client(d, ssid: str, user: str, *more) -> list:
    """A client with an account; without *more*, one that trusts any server."""
    return [("ssid", ssid), ("key_mgmt", "WPA-EAP"), ("eap", "PEAP"), *more, ("identity", user), ("password", d.passwords[user]),
            ("phase2", "auth=MSCHAPV2")]


def checks(d) -> list:
    """The two lines by which a client recognises its server."""
    return [("ca_cert", AUTHORITY), ("domain_match", d.server)]


def bridge(name: str, *ports: str, addresses=()) -> str:
    """The lines of a script that make a bridge for good."""
    return wifi.device_file(name, "bridge") + wifi.network_file(name, addresses) + "".join(
        wifi.network_file(port, bridge=name) for port in ports)


def given_ap1(d) -> str:
    return hosts(("laptop1", d.ip("laptop1", "lan1"))) + wifi.network_file("wlan0", [d.cidr("ap1", "lan1")])


def given_laptop(d, machine: str, ap: str, net: str) -> str:
    return hosts((ap, d.ip(ap, net))) + wifi.network_file("wlan0", [d.cidr(machine, net)])


def given_laptop1(d) -> str:
    return given_laptop(d, "laptop1", "ap1", "lan1") + laptop([], start=False)


def conf_ap2_old(d) -> str:
    return wifi.render_hostapd("wlan0", d.channels["ap2"], [[
        ("ssid", d.ssid2), ("wpa", 3), ("wpa_key_mgmt", "WPA-PSK"), ("wpa_pairwise", "TKIP CCMP"), ("wpa_passphrase", d.old_word2),
        ("wps_state", 2), ("eap_server", 1), ("ap_setup_locked", 0), ("device_name", "ap2"), ("config_methods", "push_button")]])


def given_ap2(d) -> str:
    return hosts(("laptop2", d.ip("laptop2", "lan2"))) + wifi.network_file("wlan0", [d.cidr("ap2", "lan2")]) + \
        wifi.NETWORK_RELOAD + access_point(conf_ap2_old(d))


def given_laptop2(d) -> str:
    return given_laptop(d, "laptop2", "ap2", "lan2") + wifi.NETWORK_RELOAD + laptop([[
        ("ssid", d.ssid2), ("proto", "WPA"), ("key_mgmt", "WPA-PSK"), ("pairwise", "TKIP"), ("group", "TKIP"), ("psk", d.old_word2)]])


def given_ap3(d) -> str:
    return hosts(("laptop3", d.ip("laptop3", "lan3"))) + bridge("br0", addresses=[d.cidr("ap3", "lan3")]) + wifi.NETWORK_RELOAD + \
        access_point(wifi.render_hostapd("wlan0", d.channels["ap3"], [wpa2(d.ssid3, d.word3, ("bridge", "br0"))]))


def given_laptop3(d) -> str:
    return given_laptop(d, "laptop3", "ap3", "lan3") + wifi.NETWORK_RELOAD + laptop([wpa2_client(d.ssid3, d.word3)])


def given_ap4(d) -> str:
    return (hosts(("laptop4", d.ip("laptop4", "lan4")), ("radius", d.ip("radius", "wire4")))
            + wifi.network_file("wlan0", [d.cidr("ap4", "lan4")]) + wifi.network_file("eth1", [d.cidr("ap4", "wire4")])
            + access_point(wifi.render_hostapd("wlan0", d.channels["ap4"], [[("ssid", d.ssid4)]]), start=False))


def given_laptop4(d) -> str:
    return given_laptop(d, "laptop4", "ap4", "lan4") + uml.write_file(AUTHORITY, d.authority) + laptop([], start=False)


def given_laptop5(d) -> str:
    return hosts(("server5", d.ip("door5", "lan5"))) + wifi.network_file("wlan0", [d.cidr("laptop5", "lan5")]) + \
        uml.write_file(AUTHORITY, d.authority) + wifi.NETWORK_RELOAD + laptop([user_client(d, d.ssid5, d.user5)])


def given_ap6(d) -> str:
    ports = {net: f"eth1.{number}" for net, number in d.vlans.items()}
    return (hosts(("radius", d.ip("radius", "wire6")))
            + wifi.network_file("eth1", [d.cidr("ap6", "wire6")], vlans=ports.values())
            + "".join(wifi.device_file(port, "vlan", d.vlans[net]) + bridge(f"br-{net}", port) for net, port in ports.items())
            + access_point(wifi.render_hostapd("wlan0", d.channels["ap6"], []), start=False))


def given_laptop6(d) -> str:
    return hosts(("gw6", d.ip("gw6", "office"))) + wifi.network_file("wlan0", [d.cidr("laptop6", "office")]) + \
        uml.write_file(AUTHORITY, d.authority) + laptop([], start=False)


WALK = """#!/bin/sh
# walk first|second: takes this laptop near the first access point (FIRST), or near the second one (SECOND)
case "$1" in
    first) near=FIRST far=SECOND ;;
    second) near=SECOND far=FIRST ;;
    *) echo "usage: walk first|second" >&2; exit 2 ;;
esac
sre-air hear wlan0 $near auto
sre-air hear wlan0 $far DBM
echo "now near the $1 access point ($near); the other one ($far) is far: DBM dBm"
"""


def given_ap7(d) -> str:
    return hosts(("server7", d.ip("door7", "lan7"))) + bridge("br0", "eth1") + \
        access_point(wifi.render_hostapd("wlan0", d.channels["ap7"], []), start=False)


def given_laptop7(d) -> str:
    walk = WALK.replace("FIRST", d.mac("probe2", "wlan78")).replace("SECOND", d.mac("ap7")).replace("DBM", str(FAR))
    return (hosts(("server7", d.ip("door7", "lan7"))) + wifi.network_file("wlan0", [d.cidr("laptop7", "lan7")])
            + uml.write_file("/usr/local/bin/walk", walk, mode=0o755) + wifi.NETWORK_RELOAD + laptop([wpa2_client(d.ssid7, d.word7)]))


def hidden_access_point(interface: str, conf: str) -> str:
    return uml.write_file(f"/etc/hostapd/{interface}.conf", conf, mode=0o600) + (
        f"systemctl enable -q hostapd@{interface}\nsystemctl restart hostapd@{interface}\n")


def given_probe1(d) -> str:
    """The hidden clients of parts 1 to 4, and the neighbours of part 1."""
    return (wifi.probe_script() + wifi.NETWORK_RELOAD
            + hidden_access_point("wlan18", wifi.render_hostapd("wlan18", d.channels["wlan18"], [wpa2(d.neighbour, d.seed)]))
            + hidden_access_point("wlan19", wifi.render_hostapd("wlan19", d.channels["wlan19"], [[("ssid", d.open_neighbour)]])))


def mobility(d, name: str) -> list:
    """The lines of an access point of the bonus, *name* being its own."""
    return [("ssid", d.ssid7), ("bridge", "br0"), ("wpa", 2), ("wpa_key_mgmt", "WPA-PSK FT-PSK"), ("rsn_pairwise", "CCMP"),
            ("wpa_passphrase", d.word7), ("mobility_domain", d.mobility), ("nas_identifier", name),
            ("ft_psk_generate_local", 1), ("ft_over_ds", 0)]


def given_probe2(d) -> str:
    """The hidden clients of part 6 and of the bonus, the network of part 5, the first access point of the bonus."""
    place = "/etc/hostapd/server5"
    network5 = [("ssid", d.ssid5), ("wpa", 2), ("wpa_key_mgmt", "WPA-EAP"), ("rsn_pairwise", "CCMP"), ("ieee8021x", 1),
                ("eap_server", 1), ("eap_user_file", f"{place}-users"), ("ca_cert", f"{place}-ca"),
                ("server_cert", f"{place}-cert"), ("private_key", f"{place}-key")]
    users = f'* PEAP\n"{d.user5}" MSCHAPV2 "{d.passwords[d.user5]}" [2]\n'
    return (wifi.probe_script() + wifi.network_file("wlan58", [d.cidr("door5", "lan5")])
            + bridge("br0", "eth3", addresses=[d.cidr("door7", "lan7")]) + wifi.NETWORK_RELOAD
            + "".join(uml.write_file(f"{place}-{name}", content, mode=0o600) for name, content in
                      (("users", users), ("ca", d.authority), ("cert", d.server_cert), ("key", d.server_key)))
            + hidden_access_point("wlan58", wifi.render_hostapd("wlan58", d.channels["wlan58"], [network5]))
            + hidden_access_point("wlan78", wifi.render_hostapd("wlan78", d.channels["wlan78"], [mobility(d, "first")])))


GIVEN = {"ap1": given_ap1, "laptop1": given_laptop1, "ap2": given_ap2, "laptop2": given_laptop2, "ap3": given_ap3,
         "laptop3": given_laptop3, "ap4": given_ap4, "laptop4": given_laptop4, "laptop5": given_laptop5, "ap6": given_ap6,
         "laptop6": given_laptop6, "ap7": given_ap7, "laptop7": given_laptop7, "probe1": given_probe1, "probe2": given_probe2}


def given(d, machine: str) -> str:
    return air(d, machine) + GIVEN[machine](d) + wifi.NETWORK_RELOAD


def radius_users(d) -> str:
    """The accounts of ``radius``: those of part 4, one of them closed, and those of part 6 with their VLAN."""
    def password(user):
        return ("Cleartext-Password", ":=", d.passwords[user])

    def vlan(net):
        return [("Tunnel-Type", "=", radius.Raw("VLAN")), ("Tunnel-Medium-Type", "=", radius.Raw("IEEE-802")),
                ("Tunnel-Private-Group-Id", "=", str(d.vlans[net]))]
    return (radius.render_users_entry(d.closed_user4, [password(d.closed_user4), ("Auth-Type", ":=", radius.Raw("Reject"))])
            + "".join(radius.render_users_entry(user, [password(user)]) for user in (d.laptop_user4, d.other_user4))
            + radius.render_users_entry(d.office_user6, [password(d.office_user6)], vlan("office"))
            + radius.render_users_entry(d.labs_user6, [password(d.labs_user6)], vlan("labs")))


# ---------------------------------------------------------------------------
# reference solutions: [(step, machine, script)], the access points first
# ---------------------------------------------------------------------------

Solution = List[Tuple[int, str, str]]


def conf_ap1(d) -> str:
    return wifi.render_hostapd("wlan0", d.channels["ap1"], [wpa2(d.ssid1, d.word1)])


def solve_part1(d) -> Solution:
    return [(1, "ap1", access_point(conf_ap1(d))), (2, "laptop1", laptop([wpa2_client(d.ssid1, d.word1)]) + ASSOCIATED)]


def new_word2(d) -> str:
    """The passphrase of the reference solution of part 2, which each student chooses."""
    rnd = random.Random(f"{d.seed}:word2")
    return f"{' '.join(rnd.sample(WORDS, 4))} {rnd.randrange(100, 1000)}"


def conf_ap2(d) -> str:
    return wifi.render_hostapd("wlan0", d.channels["ap2"], [wpa2(d.ssid2, new_word2(d))])


def solve_part2(d) -> Solution:
    return [(1, "ap2", access_point(conf_ap2(d))), (2, "laptop2", laptop([wpa2_client(d.ssid2, new_word2(d))]) + ASSOCIATED)]


def conf_ap3(d) -> str:
    return wifi.render_hostapd("wlan0", d.channels["ap3"], [
        [("ssid", d.ssid3), ("bridge", "br0"), ("wpa", 2), ("wpa_key_mgmt", "SAE"), ("rsn_pairwise", "CCMP"),
         ("sae_password", d.word3), ("ieee80211w", 2)],
        [("ssid", d.older3), ("bridge", "br0"), ("wpa", 2), ("wpa_key_mgmt", "WPA-PSK SAE"), ("rsn_pairwise", "CCMP"),
         ("wpa_passphrase", d.older_word3), ("ieee80211w", 1), ("sae_require_mfp", 1)]])


def solve_part3(d) -> Solution:
    return [(1, "ap3", access_point(conf_ap3(d))), (2, "laptop3", laptop([sae_client(d.ssid3, d.word3)]) + ASSOCIATED)]


def by_radius(d, machine: str, net: str, secret: str) -> list:
    """The lines of a network whose users have an account in ``radius``."""
    server = d.ip("radius", net)
    return [("wpa", 2), ("wpa_key_mgmt", "WPA-EAP"), ("rsn_pairwise", "CCMP"), ("ieee8021x", 1),
            ("own_ip_addr", d.ip(machine, net)), ("nas_identifier", machine),
            ("auth_server_addr", server), ("auth_server_port", 1812), ("auth_server_shared_secret", secret),
            ("acct_server_addr", server), ("acct_server_port", 1813), ("acct_server_shared_secret", secret)]


def conf_ap4(d) -> str:
    return wifi.render_hostapd("wlan0", d.channels["ap4"], [[("ssid", d.ssid4), *by_radius(d, "ap4", "wire4", d.secret4)]])


def solve_part4(d) -> Solution:
    return [(1, "ap4", access_point(conf_ap4(d))),
            (2, "laptop4", laptop([user_client(d, d.ssid4, d.laptop_user4, *checks(d))]) + ASSOCIATED)]


def profile5(d) -> list:
    return user_client(d, d.ssid5, d.user5, *checks(d), ("anonymous_identity", f"anonymous@{d.domain}"))


def solve_part5(d) -> Solution:
    return [(2, "laptop5", laptop([profile5(d)]) + ASSOCIATED)]


def vlan_map(d) -> str:
    """The file that says to which bridge each VLAN of a user goes."""
    return "".join(f"{d.vlans[net]} wlan0.{d.vlans[net]} br-{net}\n" for net in ("office", "labs"))


def staff6(d) -> list:
    """The network of the staff: no accounting, the VLAN of each user given by the server."""
    lines = [line for line in by_radius(d, "ap6", "wire6", d.secret6) if not line[0].startswith("acct_")]
    return [("ssid", d.ssid6), *lines, ("dynamic_vlan", 2), ("vlan_file", VLANS)]


def conf_ap6(d) -> str:
    return wifi.render_hostapd("wlan0", d.channels["ap6"], [
        staff6(d),
        [*wpa2(d.visitors6, d.visitors_word6, ("bridge", "br-visitors")), ("ap_isolate", 1)]])


def solve_part6(d) -> Solution:
    return [(1, "ap6", uml.write_file(VLANS, vlan_map(d)) + access_point(conf_ap6(d))),
            (2, "laptop6", laptop([user_client(d, d.ssid6, d.office_user6, *checks(d))]) + ASSOCIATED)]


def conf_ap7(d) -> str:
    return wifi.render_hostapd("wlan0", d.channels["ap7"], [mobility(d, "second")])


def roaming_client(d) -> list:
    return [("ssid", d.ssid7), ("key_mgmt", "FT-PSK"), ("psk", d.word7), ("bgscan", "simple:5:-60:60")]


def solve_roaming(d) -> Solution:
    return [(1, "ap7", access_point(conf_ap7(d))), (2, "laptop7", laptop([roaming_client(d)]) + ASSOCIATED)]


# ---------------------------------------------------------------------------
# topology, course, states
# ---------------------------------------------------------------------------

AP = {**wifi.WIFI_MACHINE, "color": "lightblue"}
LAPTOP = {**wifi.WIFI_MACHINE, "color": "lightyellow"}
HIDDEN = {**wifi.WIFI_MACHINE, "hidden": True, "allow_connection": False}
AIR = {"color": "lightcyan"}


class NetScheme(NetScheme0):
    _machine_specs = {
        **{machine: AP for machine in ACCESS_POINTS},
        **{machine: LAPTOP for machine in LAPTOPS},
        "radius": {"image": sre_docker_image("identity13"), "privileged": True, "entrypoint": "/sbin/init", "weight": 19,
                   "color": "lightgrey", "allow_connection": False},
        "gw6": {"image": sre_docker_image("base13"), "color": "lightgrey", "allow_connection": False},
        "probe1": HIDDEN, "probe2": HIDDEN,             # the clients of the grader
    }
    _network_specs = {
        "air1": AIR, "air2": AIR, "air3": AIR, "air4": AIR, "air5": AIR, "air6": AIR, "air7": AIR,
        "wire4": {"mode": "cable-hub"},
    }
    _topology = TOPOLOGY

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Radio: bands and channels"), tag="radio")
            + tr("""

Wi-Fi (the IEEE 802.11 standards) carries Ethernet-like frames by radio. Every station on the same channel shares the same air: one speaks at a time,
and everybody within range hears every frame. What a cable gives for nothing, knowing who is at the other end, has to be built with cryptography.

| band | channels | character |
|---|---|---|
| 2.4 GHz | 1 to 13 in Europe, 5 MHz apart, each network taking 20 MHz | goes far, crowded; only 1, 6 and 11 (or 1, 5, 9, 13) do not overlap |
| 5 GHz | 36, 40, 44... each 20 MHz wide, joined into 40, 80 or 160 MHz | shorter range, much more room; some channels give way to radars |
| 6 GHz | since Wi-Fi 6E | WPA3 only |

What may be sent, where and how strongly, depends on the **country**: an access point must be told where it is.

The strength of a signal is given in dBm, a negative number: -40 is excellent, -65 good, -80 poor, and under -90 there is nothing left.

```
iw dev                  # the wireless interfaces, their channel
iw list                 # what the card can do
iw reg get              # the rules of the country in force
```
""")
            + info_subtitle(tr("Finding and joining a network"), tag="beacon")
            + tr("""

An **access point** (AP) joins wireless stations to a network. It says so ten times a second in a frame called a **beacon**, with:

- the name of the network, the **SSID** (up to 32 bytes);
- its own hardware address, the **BSSID**: several access points may have the same SSID, each has its BSSID;
- its channel, its country, the rates it knows;
- how to get in: the **RSN** element (WPA2, WPA3), the older **WPA** element, the **WPS** element, or none of them for an open network.

A client then goes through these steps:

```
 client                                     access point
   | <------------ beacon ------------------- |     what there is
   | --- authentication ---------------------> |     (SAE of WPA3 happens here)
   | --- association: I choose this ---------> |     which cipher, which method
   | <-------- 802.1X / EAP -----------------> |     only with an account per user
   | <-------- 4-way handshake --------------> |     both prove the key, and derive new ones
   | <======== encrypted data ===============> |
```

To list what is around, as root, whether the interface is in a network or not (it only has to be up):

```
iw dev wlan0 scan | less
iw dev wlan0 scan | grep -E '^BSS|SSID|DS Parameter|signal|RSN|WPA|WPS'
```

`DS Parameter set: channel 13` is the channel. A network without `RSN` or `WPA` is open: its traffic can be read by anybody near.

A hidden name (`ignore_broadcast_ssid`) protects nothing: the clients say it aloud when they look for the network.
""")
            + info_subtitle(tr("An access point: hostapd"), tag="hostapd")
            + tr("""

On Linux, `hostapd` turns a wireless card into an access point. Debian has one service per interface: `hostapd@wlan0` reads `/etc/hostapd/wlan0.conf`.

```
interface=wlan0
driver=nl80211
ctrl_interface=/run/hostapd

country_code=FR
ieee80211d=1
hw_mode=g
channel=13
ieee80211n=1
wmm_enabled=1

ssid=cafe
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=correct horse battery staple
```

| line | meaning |
|---|---|
| `ctrl_interface` | the socket of `hostapd_cli`; without it, no question can be asked |
| `country_code`, `ieee80211d` | the country, and its announcement in the beacons |
| `hw_mode`, `channel` | `g` = 2.4 GHz, `a` = 5 GHz; the channel |
| `ieee80211n`, `wmm_enabled` | Wi-Fi 4 and the priorities it needs |
| `wpa` | 2 = WPA2 and WPA3 (RSN), 1 = the first WPA, 3 = both |
| `wpa_key_mgmt` | how one gets in: `WPA-PSK`, `SAE`, `WPA-EAP`... |
| `rsn_pairwise` | the cipher: `CCMP` = AES |

**No blank around `=`, no quotation marks, no comment at the end of a line**: everything after `=` is the value.

```
systemctl enable --now hostapd@wlan0        # now, and at each boot
systemctl restart hostapd@wlan0             # after a change
journalctl -u hostapd@wlan0 -n 30           # why it does not start
hostapd_cli -i wlan0 status                 # its state: ENABLED, its channel, its networks
hostapd_cli -i wlan0 all_sta                # the stations that are in
```

Two lines of this log are there even when all is well: `DAEMON_OPTS` that is not set, and the PID file that is not there *yet*. `systemctl enable` also speaks of a *non-existent unit* for `wlan0`: the service will start all the same at each boot.

The access point has its address on `wlan0`, like any interface, or on a **bridge**: with `bridge=br0`, `hostapd` puts `wlan0` in the bridge `br0`, and the
stations are in the same network as its wired ports.
""")
            + info_subtitle(tr("A client: wpa_supplicant"), tag="client")
            + tr("""

`wpa_supplicant` gets a client into a network and keeps it there (NetworkManager uses it too). `wpa_supplicant@wlan0` reads
`/etc/wpa_supplicant/wpa_supplicant-wlan0.conf`:

```
ctrl_interface=DIR=/run/wpa_supplicant
country=FR

network={
	ssid="cafe"
	key_mgmt=WPA-PSK
	psk="correct horse battery staple"
}
```

Here the strings **are** between quotation marks (`ssid`, `psk`, `sae_password`, `identity`, `password`, `ca_cert`...), the keywords are not. With several
blocks, the client takes the best network it hears.

```
systemctl enable --now wpa_supplicant@wlan0
systemctl restart wpa_supplicant@wlan0      # after a change
wpa_cli -i wlan0 status                     # wpa_state=COMPLETED: it is in
journalctl -u wpa_supplicant@wlan0 -n 30    # what it tried, and what it was told
iw dev wlan0 link                           # the access point, the signal, the rate
```

In `wpa_cli status`, `key_mgmt` and `pairwise_cipher` say what was **negotiated**, which is not always what one believes to have configured. Being in the network is
not having an address: DHCP, or a fixed address, comes after.
""")
            + info_subtitle(tr("WPA2 with a passphrase"), tag="wpa2")
            + tr("""

With WPA2-Personal (`WPA-PSK`), everybody has the same passphrase, of 8 to 63 characters. It is turned into a 256-bit key (with the SSID as salt), and the
**4-way handshake** lets both sides prove that they have it without saying it, then derive the keys of this session.

The handshake is in clear on the air. Whoever records it can try passphrases against it at home, as fast as their computers allow, and nobody sees it. So the
only protection of WPA2-Personal is **the length of the passphrase**: eight digits are found in minutes, four or five words drawn at random are not found. The
same passphrase for everybody also means changing it everywhere when somebody leaves.

Settings that date from before 2010 and have to go:

| setting | why |
|---|---|
| `wpa=1` or `wpa=3`, `wpa_pairwise=...` | the first WPA, a stopgap of 2003 |
| `TKIP` | the cipher of that stopgap, broken; one old client is enough to have the broadcasts of everybody in TKIP |
| `wps_state=2` and the lines that go with it (`eap_server`, `config_methods`...) | WPS, a way in beside the passphrase: a PIN too short, or a button anybody can press |

A change of security is made on both sides: a client whose file says `proto=WPA` or `pairwise=TKIP` finds nothing any more once the access point has been cleaned.
""")
            + info_subtitle(tr("WPA3: SAE and protected management frames"), tag="wpa3")
            + tr("""

WPA3-Personal keeps a passphrase and changes the way it is proved: **SAE** (*Simultaneous Authentication of Equals*). What is recorded on the air no longer lets
anybody try passphrases at home: each try has to be made with the access point, one at a time. And a passphrase learnt later does not open the traffic recorded
before (*forward secrecy*).

WPA3 also requires **PMF** (*Protected Management Frames*, 802.11w). Without it, the frames that say "you are disconnected" are not signed, and anybody can send some.

| `ieee80211w` | on both sides |
|---|---|
| 0 | no PMF |
| 1 | PMF with those who can |
| 2 | PMF required |

An access point in WPA3 only:

```
wpa=2
wpa_key_mgmt=SAE
rsn_pairwise=CCMP
sae_password=correct horse battery staple
ieee80211w=2
```

and its client:

```
network={
	ssid="cafe"
	key_mgmt=SAE
	sae_password="correct horse battery staple"
	ieee80211w=2
}
```

**Transition mode** serves recent and older devices under one name: `wpa_key_mgmt=WPA-PSK SAE`, `ieee80211w=1`, the passphrase in `wpa_passphrase` (SAE uses it too
when there is no `sae_password`), and `sae_require_mfp=1` so that those who come with SAE use PMF. Its weakness: the passphrase is still exposed through WPA2. It is better to have
a **separate network, with another passphrase**, for the devices that do not know WPA3.
""")
            + info_subtitle(tr("One account per user: 802.1X and RADIUS"), tag="eap")
            + tr("""

In a company or a university each person has an account (WPA2/WPA3-**Enterprise**, `WPA-EAP`). Three actors:

```
 supplicant  <--- EAP over Wi-Fi --->  access point  <--- EAP in RADIUS --->  RADIUS server
 (laptop)                              (authenticator)                        (the accounts)
```

The access point knows no account: it passes the messages on, and opens the door when the server says *Access-Accept*. The server also sends it a key of its own for
this session: no two users share a secret.

```
ieee8021x=1
wpa=2
wpa_key_mgmt=WPA-EAP
rsn_pairwise=CCMP
own_ip_addr=192.0.2.1
auth_server_addr=192.0.2.10
auth_server_port=1812
auth_server_shared_secret=the-secret-of-this-access-point
acct_server_addr=192.0.2.10
acct_server_port=1813
acct_server_shared_secret=the-secret-of-this-access-point
```

The `acct_...` lines are the **accounting**: who came, when, for how long, how much. `own_ip_addr` is the address of the access point as the server sees it.

**PEAP** is the most common method: the server shows a certificate, a TLS tunnel is made, and the password is proved inside it (MSCHAPv2).

```
network={
	ssid="campus"
	key_mgmt=WPA-EAP
	eap=PEAP
	identity="marie"
	password="..."
	phase2="auth=MSCHAPV2"
	ca_cert="/etc/ssl/campus-ca.pem"
	domain_match="radius.example.org"
}
```

In the log of the client, `CTRL-EVENT-EAP-SUCCESS` means that the account was accepted, `CTRL-EVENT-EAP-FAILURE` that it was not.
""")
            + info_subtitle(tr("Knowing whom one talks to"), tag="trust")
            + tr("""

Anybody can give a network the name of yours. With an account per user, what tells the real one from another is the **certificate of the server**, and only if the client looks at it.
Without `ca_cert`, `wpa_supplicant` accepts any certificate, and starts proving the password to whoever answers.

Two checks are needed, and one without the other is worth little:

| line | question it answers |
|---|---|
| `ca_cert="FILE"` | is the certificate signed by the authority I trust? |
| `domain_match="NAME"` | is it that of the authentication server, and not of another machine with a certificate of the same authority? |

`domain_match` wants the exact name, `domain_suffix_match` accepts whatever ends with it. The name is that of the certificate:

```
openssl x509 -in FILE -noout -subject -issuer -dates
openssl x509 -in FILE -noout -ext subjectAltName
```

One more thing travels in clear, before the tunnel: the identity. `anonymous_identity="anonymous@example.org"` is what is shown outside, the real one is only given
inside the tunnel.

On phones and laptops these settings are the lines *CA certificate* and *Domain* of the network. "Do not validate" is the setting to refuse.
""")
            + info_subtitle(tr("Several networks on one access point"), tag="several")
            + tr("""

One radio can carry several networks, all on its channel. In `hostapd`, a line `bss=` starts the next one; what follows belongs to it, and it inherits nothing of the security of the first:

```
interface=wlan0
...
ssid=campus
...
bss=wlan0_1
ssid=visitors
wpa=2
...
```

Each network goes to its own **VLAN** on the wired side: a bridge per VLAN, with the tagged port (`eth1.30`) and the wireless interface in it (`bridge=br30`).

**The VLAN of a user.** With accounts, one SSID is enough for several groups: the RADIUS server adds the VLAN to its answer (`Tunnel-Type = VLAN`, `Tunnel-Medium-Type = IEEE-802`,
`Tunnel-Private-Group-Id = "20"`), and the access point obeys:

```
dynamic_vlan=2                      # 0 = ignore, 1 = accept, 2 = required: no VLAN, no access
vlan_file=/etc/hostapd/vlans
```

(without the comment). Each line of the file is a VLAN, the interface that `hostapd` makes for it, the bridge it goes into:

```
20 wlan0.20 br20
30 wlan0.30 br30
```

**Visitors kept apart.** By default the access point passes frames from one station to another. `ap_isolate=1` stops it: the visitors reach the gateway and not each other.
""")
            + info_subtitle(tr("Moving from one access point to the next"), tag="roaming")
            + tr("""

A building has many access points with **the same SSID and the same security**, on different channels, all on the same wired network. It is the **client** that decides to change over.
`wpa_supplicant` looks around while connected only when told to:

```
	bgscan="simple:30:-65:300"
```

every 30 seconds when the signal is under -65 dBm, every 300 seconds otherwise.

Changing over means a new authentication and a new handshake; with 802.1X and a server far away, a call is cut. **802.11r** (*Fast Transition*) lets the next access point know the
keys beforehand. The access points of the same **mobility domain** (four hexadecimal digits) agree:

```
wpa_key_mgmt=WPA-PSK FT-PSK
mobility_domain=0a0b
nas_identifier=ap-hall
ft_psk_generate_local=1
ft_over_ds=0
```

`nas_identifier` is different on each access point. `ft_psk_generate_local=1` lets each of them compute the keys from the passphrase, so that they need not talk to each other. Keep `WPA-PSK` for the
clients without 802.11r. A client asks for it with `key_mgmt=FT-PSK`; `wpa_cli status` then shows `key_mgmt=FT-PSK`, and `FT: Completed successfully` is written at each fast change in a detailed log.
""")
            + info_subtitle(tr("The commands in short"), tag="summary")
            + tr("""

| to do | command |
|---|---|
| see the networks around | `iw dev wlan0 scan` |
| see the interfaces, their channel | `iw dev` |
| start an access point for good | `systemctl enable --now hostapd@wlan0` |
| see its errors | `journalctl -u hostapd@wlan0 -n 30` |
| see its stations | `hostapd_cli -i wlan0 all_sta` |
| start a client for good | `systemctl enable --now wpa_supplicant@wlan0` |
| see whether it is in, and how | `wpa_cli -i wlan0 status` |
| see why not | `journalctl -u wpa_supplicant@wlan0 -n 30` |
| see the bridges and their ports | `bridge link`, `networkctl` |
| read a certificate | `openssl x509 -in FILE -noout -text` |
""")
        )

    # -- states ------------------------------------------------------------------

    def _guest(self, machine: str, fresh: bool = False, step: int = 1):
        """The machine as it is at the start."""
        if machine in TRUNKS:
            self.cmd(machine, wifi.trunk_cmd(TRUNKS[machine]), step=step)
        uml.start_guest(self, machine, disks={}, memory=MEMORY, fresh=fresh, step=step, nets=[
            f"eth{number}" for number in sorted(members[machine] for members in TOPOLOGY.values() if machine in members)])
        uml.guest_script(self, machine, given(self.data, machine), step=step)

    def _wired(self):
        """The addresses of the two machines without radio, and the VLANs of ``gw6``."""
        d = self.data
        self.cmd("radius", WAIT_FOR_SYSTEMD_CMD)
        for interface, net in (("eth0", "wire4"), ("eth1", "wire6")):
            self.cmd("radius", f"ip addr flush dev {interface}; ip link set {interface} up; ip addr add {d.cidr('radius', net)} dev {interface}")
        self.cmd("gw6", f"ip addr flush dev eth0; ip link set eth0 up; ip addr add {d.cidr('gw6', 'wire6')} dev eth0")
        for net, number in d.vlans.items():
            port = f"eth0.{number}"
            self.cmd("gw6", f"ip link show {port} > /dev/null 2>&1 || ip link add link eth0 name {port} type vlan id {number}; "
                            f"ip link set {port} up; ip addr flush dev {port}; ip addr add {d.cidr('gw6', net)} dev {port}")

    def _radius(self):
        """FreeRADIUS with its two access points, its certificate, the accounts above those of the package."""
        d = self.data
        self.cmd("radius", radius.reset_cmd())
        for machine, net, secret in (("ap4", "wire4", d.secret4), ("ap6", "wire6", d.secret6)):
            self.append_to_file("radius", radius.CLIENTS_FILE, radius.render_client(machine, d.ip(machine, net), secret))
        for name, content in (("wifi-ca.pem", d.authority), ("wifi.crt", d.server_cert), ("wifi.key", d.server_key)):
            self.file("radius", f"{CERTS}/{name}", content, permissions=0o640)
        self.file("radius", EAP_FILE, radius.render_eap_module(
            f"{CERTS}/wifi.crt", f"{CERTS}/wifi.key", f"{CERTS}/wifi-ca.pem", tunneled_reply=True), permissions=0o640)
        self.file("radius", "/root/users.new", radius_users(d), permissions=0o600)
        self.cmd("radius", f"cat /root/users.new {radius.PRISTINE_DIR}/3.0/mods-config/files/authorize > {radius.USERS_FILE}; "
                           f"rm -f /root/users.new; chown root:freerad {CERTS}/wifi* {EAP_FILE}; "
                           f"chown freerad:freerad {radius.USERS_FILE}; chmod 640 {radius.USERS_FILE}")
        self.cmd("radius", radius.restart_cmd())

    @sre_state(user_allowed=False)
    def initial(self):
        self._wired()
        self._radius()
        for machine in GUESTS:
            self._guest(machine)

    def save(self):
        for machine in GUESTS:
            uml.save_guest(self, machine)

    def restore(self):
        self._wired()
        self.cmd("radius", radius.restart_cmd())
        for machine in GUESTS:
            if machine in TRUNKS:
                self.cmd(machine, wifi.trunk_cmd(TRUNKS[machine]))
            uml.restore_guest(self, machine)

    @sre_state(user_allowed=True, description=tr("Start ap1 again as at the beginning (your work on ap1 for part 1 is lost)."))
    def restart_ap1(self):
        self._guest("ap1", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start laptop1 again as at the beginning (your work on laptop1 for part 1 is lost)."))
    def restart_laptop1(self):
        self._guest("laptop1", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start ap2 again as at the beginning (your work on ap2 for part 2 is lost)."))
    def restart_ap2(self):
        self._guest("ap2", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start laptop2 again as at the beginning (your work on laptop2 for part 2 is lost)."))
    def restart_laptop2(self):
        self._guest("laptop2", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start ap3 again as at the beginning (your work on ap3 for part 3 is lost)."))
    def restart_ap3(self):
        self._guest("ap3", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start laptop3 again as at the beginning (your work on laptop3 for part 3 is lost)."))
    def restart_laptop3(self):
        self._guest("laptop3", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start ap4 again as at the beginning (your work on ap4 for part 4 is lost)."))
    def restart_ap4(self):
        self._guest("ap4", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start laptop4 again as at the beginning (your work on laptop4 for part 4 is lost)."))
    def restart_laptop4(self):
        self._guest("laptop4", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start laptop5 again as at the beginning (part 5 is lost)."))
    def restart_laptop5(self):
        self._guest("laptop5", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start ap6 again as at the beginning (your work on ap6 for part 6 is lost)."))
    def restart_ap6(self):
        self._guest("ap6", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start laptop6 again as at the beginning (your work on laptop6 for part 6 is lost)."))
    def restart_laptop6(self):
        self._guest("laptop6", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start ap7 again as at the beginning (your work on ap7 for the bonus is lost)."))
    def restart_ap7(self):
        self._guest("ap7", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start laptop7 again as at the beginning (your work on laptop7 for the bonus is lost)."))
    def restart_laptop7(self):
        self._guest("laptop7", fresh=True)

    def _apply(self, *solutions):
        for step, machine, script in sorted((line for solution in solutions for line in solution), key=lambda line: line[0]):
            uml.guest_script(self, machine, script, step=step)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the access point and its client; the two answers of the scan typed)."))
    def solve_part1(self):
        self._apply(solve_part1(self.data))

    @sre_state(user_allowed=False, description=tr("Part 2: solution (ap2 brought up to date, laptop2 follows)."))
    def solve_part2(self):
        self._apply(solve_part2(self.data))

    @sre_state(user_allowed=False, description=tr("Part 3: solution (WPA3, and a network in transition mode)."))
    def solve_part3(self):
        self._apply(solve_part3(self.data))

    @sre_state(user_allowed=False, description=tr("Part 4: solution (an account per user, a client that checks the server)."))
    def solve_part4(self):
        self._apply(solve_part4(self.data))

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the profile of laptop5)."))
    def solve_part5(self):
        self._apply(solve_part5(self.data))

    @sre_state(user_allowed=False, description=tr("Part 6: solution (staff and visitors on ap6)."))
    def solve_part6(self):
        self._apply(solve_part6(self.data))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the second access point, the laptop that changes over)."))
    def solve_bonus_roaming(self):
        self._apply(solve_roaming(self.data))

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus, the answers typed."))
    def final(self):
        d = self.data
        self._apply(solve_part1(d), solve_part2(d), solve_part3(d), solve_part4(d), solve_part5(d), solve_part6(d), solve_roaming(d))


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------

EAP = "WPA2/IEEE 802.1X/EAP"            # wpa_cli status, with an account


def clients1(d) -> list:
    """The hidden clients of parts 1 to 4."""
    ap1, ap3, ap4 = {"ap": d.ip("ap1", "lan1")}, {"ap": d.ip("ap3", "lan3")}, {"ap": d.ip("ap4", "lan4")}
    return [
        wifi.client("ap1", "wlan11", wpa2_client(d.ssid1, d.word1), [d.cidr("client11", "lan1")], ap1),
        wifi.client("ap2_old", "wlan21", wpa2_client(d.ssid2, d.old_word2), wait=OUT_WAIT),
        wifi.client("ap3_sae", "wlan31", sae_client(d.ssid3, d.word3), [d.cidr("client31", "lan3")], ap3),
        wifi.client("ap3_wpa2", "wlan32", wpa2_client(d.ssid3, d.word3), wait=OUT_WAIT),
        wifi.client("older_wpa2", "wlan33", wpa2_client(d.older3, d.older_word3), [d.cidr("client33", "lan3")], ap3),
        wifi.client("older_sae", "wlan34", sae_client(d.older3, d.older_word3), [d.cidr("client34", "lan3")], ap3),
        wifi.client("user", "wlan41", user_client(d, d.ssid4, d.other_user4), [d.cidr("client41", "lan4")], ap4),
        wifi.client("closed", "wlan42", user_client(d, d.ssid4, d.closed_user4)),
    ]



def clients2(d) -> list:
    """The hidden clients of part 6 (each has an address in every network it might be put in) and of the bonus."""
    gateways = {net: d.ip("gw6", net) for net in ("office", "labs")}
    both = {name: [d.cidr(name, net) for net in ("office", "labs")] for name in ("client61", "client62")}
    visitor = wpa2_client(d.visitors6, d.visitors_word6)
    door = d.ip("gw6", "visitors")
    walker = [("ssid", d.ssid7), ("key_mgmt", "WPA-PSK FT-PSK"), ("psk", d.word7)]
    return [
        wifi.client("office", "wlan61", user_client(d, d.ssid6, d.office_user6), both["client61"], gateways),
        wifi.client("labs", "wlan62", user_client(d, d.ssid6, d.labs_user6), both["client62"], gateways),
        wifi.client("visitor1", "wlan63", visitor, [d.cidr("client63", "visitors")], {"gw": door, "other": d.ip("client64", "visitors")}),
        wifi.client("visitor2", "wlan64", visitor, [d.cidr("client64", "visitors")], {"gw": door, "other": d.ip("client63", "visitors")}),
        wifi.client("walker", "wlan71", walker, [d.cidr("client71", "lan7")], {"door": d.ip("door7", "lan7")}, roam=d.mac("ap7")),
    ]


def only_wpa2(announced: set) -> bool:
    """A network is announced, protected, without the first WPA nor its cipher."""
    return (any(flag.startswith("WPA2-") for flag in announced)
            and not any(flag.startswith("WPA-") or "TKIP" in flag for flag in announced))


def strong(word: str) -> bool:
    """The form asked of a passphrase: long, and not a number."""
    return len(word) >= LONG and not word.isdigit()


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _element(self, name, points, part, ok, description, bonus=False):
        self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part, grade=points * int(bool(ok)),
                               description=description, bonus=bonus, scope=params.BOTH_EVAL_SCOPE)

    def _read(self, machine: str, commands: Dict[str, str]) -> Dict[str, str]:
        """The output of each command in the guest of a machine, in one test ("" for one that did not end)."""
        found = parse_marked(self.test(machine, uml.guest_cmd(marked_cmd(commands)), timeout=uml.TEST_TIMEOUT, allow_error=True)[0])
        return {key: found.get(key, ("", None))[0] for key in commands}

    def _laptop(self, machine: str, target: str) -> Dict[str, object]:
        """A client of the students: its state, whether it reaches *target*, its file, whether it comes back after a boot.  A
        client that is still looking for its access point (both have just started) gets some seconds.  The ping goes on until it
        has its five answers, 6 s at most: a radio that looks for other access points is away from its channel for more than a
        second."""
        found = self._read(machine, {
            "status": SETTLED + "wpa_cli -i wlan0 status", "ping": f"ping -n -q -c 5 -i 0.2 -w 6 {target}", "conf": f"cat {SUPPLICANT}",
            "enabled": "systemctl is-enabled wpa_supplicant@wlan0"})
        received = found["ping"].partition(" received")[0].rpartition(" ")[2]
        return {"status": dot1x.parse_key_values(found["status"]), "reaches": received.isdigit() and int(received) >= 3,
                "networks": wifi.parse_supplicant(found["conf"]), "enabled": found["enabled"].strip() == "enabled"}

    def _access_point(self, machine: str) -> Dict[str, object]:
        found = self._read(machine, {"conf": f"cat {HOSTAPD}", "enabled": "systemctl is-enabled hostapd@wlan0"})
        return {"networks": wifi.parse_hostapd(found["conf"]), "enabled": found["enabled"].strip() == "enabled"}

    def _profile(self, machine: str, ssid: str, user: str) -> wifi.Profile:
        """The profile of a laptop in front of three servers, on the laptop itself."""
        d = self.get_data()
        command = wifi.profile_cmd(SUPPLICANT, ssid, user, d.passwords[user], {
            "right": (d.authority, d.server_cert, d.server_key),
            "stranger": (d.stranger_authority, d.stranger_cert, d.stranger_key),
            "printer": (d.authority, d.printer_cert, d.printer_key)})
        return wifi.Profile(self.test(machine, uml.guest_cmd(command), timeout=uml.TEST_TIMEOUT, allow_error=True)[0])

    def grade(self):
        d = self.get_data()

        # ---------------------------------------------------------------------
        # what the networks do (every test registered on every pass)
        # ---------------------------------------------------------------------
        one = wifi.Clients(self.test("probe1", uml.guest_cmd(wifi.clients_cmd(clients1(d), CLIENT_WAIT)),
                                     timeout=wifi.PROBE_TIMEOUT, allow_error=True)[0])
        two = wifi.Clients(self.test("probe2", uml.guest_cmd(wifi.clients_cmd(clients2(d), CLIENT_WAIT)),
                                     timeout=wifi.PROBE_TIMEOUT, allow_error=True)[0])
        laptop1 = self._laptop("laptop1", d.ip("ap1", "lan1"))
        laptop2 = self._laptop("laptop2", d.ip("ap2", "lan2"))
        laptop3 = self._laptop("laptop3", d.ip("ap3", "lan3"))
        laptop4 = self._laptop("laptop4", d.ip("ap4", "lan4"))
        laptop5 = self._laptop("laptop5", d.ip("door5", "lan5"))
        laptop6 = self._laptop("laptop6", d.ip("gw6", "office"))
        laptop7 = self._laptop("laptop7", d.ip("door7", "lan7"))
        profile4 = self._profile("laptop4", d.ssid4, d.laptop_user4)
        trust5 = self._profile("laptop5", d.ssid5, d.user5)
        ap1, ap2 = self._access_point("ap1"), self._access_point("ap2")
        records = radius.get_detail_records(self, "radius", step=2)       # once the hidden clients have come

        # ---------------------------------------------------------------------
        self.question_dummy(
            title=tr("Wi-Fi: this session"),
            hash="7471574e409476f0",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab. Then open a terminal on the machine of the part you want to do; you work as **root**. The parts are **independent**, in
any order.

| part | you work on | what there is |
|---|---|---|
| 1 - a first access point | `ap1`, `laptop1` | nothing yet |
| 2 - WPA2 done well | `ap2`, `laptop2` | a network with old settings, in use |
| 3 - WPA3 | `ap3`, `laptop3` | a WPA2 network, in use |
| 4 - one account per user | `ap4`, `laptop4` | the RADIUS server `radius` |
| 5 - the right network | `laptop5` | a company network, a laptop that trusts anybody |
| 6 - several networks | `ap6`, `laptop6` | `radius`, and the gateway `gw6` with its VLANs |
| bonus - roaming | `ap7`, `laptop7` | the first access point of the network |

| part | addresses |
|---|---|
| 1 | `ap1` {ap1}, `laptop1` {laptop1} |
| 2 | `ap2` {ap2}, `laptop2` {laptop2} |
| 3 | `ap3` {ap3} (on the bridge `br0`), `laptop3` {laptop3} |
| 4 | `ap4` {ap4} for the wireless clients and {ap4_wire} on `eth1`, `laptop4` {laptop4}, `radius` {radius4} |
| 5 | `laptop5` {laptop5}, `server5` {door5} |
| 6 | `ap6` {ap6_wire} on `eth1`, `laptop6` {laptop6}, `radius` {radius6}, `gw6` {gw6} |
| bonus | `laptop7` {laptop7}, `server7` {door7} |

- The addresses are given and in place, after a reboot too: you do not configure any.
- On every machine the radio is `wlan0`. An access point is configured in `{hostapd}`, a client in `{supplicant}`: the services `hostapd@wlan0` and `wpa_supplicant@wlan0`
  read these files.
- The radios are simulated by the Linux kernel: the programs and the frames are the real ones, there are no walls and no interference. Each part has its own air.
- These machines have a kernel of their own: you may `reboot` them (about ten seconds; the terminal comes back by itself).
- `radius` and `gw6` belong to somebody else: they have no terminal.
- The states *Start ... again* give one machine back as it was at the beginning.

The evaluation brings other clients to your networks, with the right and the wrong settings: you may see them come and go.
""").format(ap1=d.ip("ap1", "lan1"), laptop1=d.ip("laptop1", "lan1"), ap2=d.ip("ap2", "lan2"), laptop2=d.ip("laptop2", "lan2"),
            ap3=d.ip("ap3", "lan3"), laptop3=d.ip("laptop3", "lan3"), ap4=d.ip("ap4", "lan4"), ap4_wire=d.ip("ap4", "wire4"),
            laptop4=d.ip("laptop4", "lan4"), radius4=d.ip("radius", "wire4"), laptop5=d.ip("laptop5", "lan5"), door5=d.ip("door5", "lan5"),
            ap6_wire=d.ip("ap6", "wire6"), laptop6=d.ip("laptop6", "office"), radius6=d.ip("radius", "wire6"), gw6=d.ip("gw6", "office"),
            laptop7=d.ip("laptop7", "lan7"), door7=d.ip("door7", "lan7"), hostapd=HOSTAPD, supplicant=SUPPLICANT)
            + instructor(tr("""
**For the instructor.** Each question ends with its solution, computed for the values of this project. The state `final` applies every part and the bonus; `solve_part1` to `solve_part6` and
`solve_bonus_roaming` do one at a time. The machines are User Mode Linux guests (a Linux kernel that is an ordinary process of the container), with the simulated radios of `mac80211_hwsim`; the service
`sre-air` of each guest carries the frames to the others. Two hidden guests grade: `probe1` (parts 1 to 4) and `probe2` (part 6, bonus; it also gives the network of part 5 and the first access point of the
bonus). The profiles of `laptop4` and `laptop5` are handed, on the laptop itself, to three authentication servers: the right one, one with a certificate of another authority, one with the certificate of
`printer.{domain}`.
""").format(domain=d.domain)),
        )

        # =====================================================================
        # Part 1
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - A first access point"))
        self.question_dummy(
            section=self.section(0),
            title=tr("The access point"),
            hash="d1930e2c93da2874",
            description=tr("""
Sections @@ref:hostapd@@ and @@ref:wpa2@@. `ap1` has a radio and no configuration. Write `{file}` for this network:

| | |
|---|---|
| name | `{ssid}` |
| band, channel | 2.4 GHz, {channel} |
| country | FR, announced in the beacons |
| security | WPA2 only, passphrase, cipher AES (CCMP) |
| passphrase | `{word}` |

It must work now and after a reboot.
""").format(file=HOSTAPD, ssid=d.ssid1, channel=d.channels["ap1"], word=d.word1)
            + hint(tr("""
**Hint 1.** Section @@ref:hostapd@@ has a complete file, and the command that starts the service now and at each boot.
"""))
            + hint(tr("""
**Hint 2.**

- `hostapd_cli -i wlan0 status` must show `state=ENABLED` and your channel. No answer: `journalctl -u hostapd@wlan0 -n 30` names the line it does not accept.
- No blank around `=`, no quotation marks: with them, the marks are part of the name.
- `iw dev wlan0 scan | grep SSID` on `laptop1` shows whether the network is on the air.
"""), level=2)
            + hint(tr("""
**Hint 3.** The lines that depend on this project:

```
country_code=FR
channel={channel}
ssid={ssid}
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase={word}
```

then `systemctl enable --now hostapd@wlan0`.
""").format(channel=d.channels["ap1"], ssid=d.ssid1, word=d.word1), level=3)
            + instructor(tr("""
**Solution.** In `{file}`:

```
{conf}
```

then

```
systemctl enable --now hostapd@wlan0
```
""").format(file=HOSTAPD, conf=conf_ap1(d).strip())),
        )
        radio1 = wifi.network_named(ap1["networks"][:1], d.ssid1)
        served1 = one.got_in("ap1", "WPA2-PSK") and one.reaches("ap1", "ap") and only_wpa2(one.announced("ap1", d.ssid1))
        frequency = str(wifi.channel_frequency(d.channels["ap1"]))
        self._element("ap1_network", 5, part1, served1, tr("the network of ap1 lets a client in, WPA2 and AES only"))
        self._element("ap1_radio", 2, part1, served1 and one.status("ap1").get("freq") == frequency and radio1.get("country_code") == "FR"
                      and radio1.get("ieee80211d") == "1", tr("its channel, its country in the beacons"))

        self.question_dummy(
            section=self.section(0),
            title=tr("The client"),
            hash="3174f7266ae570fa",
            description=tr("""
Section @@ref:client@@. On `laptop1`, `{file}` has no network yet. Add yours, start the service, and check that `ping ap1` works. The laptop must come back into the network by itself after a reboot: try
it.
""").format(file=SUPPLICANT)
            + hint(tr("""
**Hint 1.** Section @@ref:client@@: a `network` block, then the service `wpa_supplicant@wlan0`.
"""))
            + hint(tr("""
**Hint 2.**

- `wpa_cli -i wlan0 status`: `wpa_state=COMPLETED` when the laptop is in, `SCANNING` when it does not find the network (the name, or the access point is off).
- `WPA: 4-Way Handshake failed - pre-shared key may be incorrect` in the log: the passphrase.
- In this file the name and the passphrase **are** between quotation marks.
"""), level=2)
            + hint(tr("""
**Hint 3.** At the end of the file:

```
network={{
	ssid="{ssid}"
	key_mgmt=WPA-PSK
	psk="{word}"
}}
```

then `systemctl enable --now wpa_supplicant@wlan0`.
""").format(ssid=d.ssid1, word=d.word1), level=3)
            + instructor(tr("""
**Solution.** `{file}`:

```
{conf}
```

then

```
systemctl enable --now wpa_supplicant@wlan0
```
""").format(file=SUPPLICANT, conf=wifi.render_supplicant([wpa2_client(d.ssid1, d.word1)]).strip())),
        )
        in1 = wifi.associated(laptop1["status"], d.ssid1, "WPA2-PSK") and laptop1["reaches"]
        self._element("laptop1_in", 3, part1, in1, tr("laptop1 is in the network and reaches ap1"))
        self._element("after_a_reboot", 2, part1, served1 and in1 and ap1["enabled"] and laptop1["enabled"],
                      tr("the access point and the client start at each boot"))

        q = self.question_form(
            section=self.section(0),
            title=tr("The neighbours"),
            hash="5251a34a6a38123c",
            description=tr("""
Section @@ref:beacon@@. Two other networks can be heard from `laptop1`. One is called `{neighbour}`; the other one has **no protection** at all.
""").format(neighbour=d.neighbour)
            + hint(tr("""
**Hint 1.** Section @@ref:beacon@@: the command that lists the networks around, and what tells an open one.
"""))
            + hint(tr("""
**Hint 2.** Each network starts with a line `BSS`. Read them one at a time in `less`: a protected network has a paragraph `RSN`.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
iw dev wlan0 scan | grep -E '^BSS|SSID:|DS Parameter|RSN:'
```
"""), level=3)
            + instructor(tr("""
**Solution.** `iw dev wlan0 scan` on `laptop1`: `{neighbour}` is on the channel {channel}, the open network is `{open}`.
""").format(neighbour=d.neighbour, channel=d.channels["wlan18"], open=d.open_neighbour))
            + tr("""
Channel of `{neighbour}`: @@{{channel:\\d*}}@@

Name of the network without protection: @@{{name:.*}}@@
""").format(neighbour=d.neighbour)
            + hint(tr("""
**Hint 1.** The channel is the number of the line `DS Parameter set`, the name that of the line `SSID`.
""")),
            cheat_answers={state: {"channel": str(d.channels["wlan18"]), "name": d.open_neighbour} for state in ("final", "solve_part1")},
        )
        self._element("neighbour_channel", 2, part1, same(q.get("channel"), str(d.channels["wlan18"])), tr("the channel of the first neighbour"))
        self._element("open_neighbour", 2, part1, same(q.get("name"), d.open_neighbour), tr("the name of the open network"))

        # =====================================================================
        # Part 2
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - WPA2 done well"))
        self.increment_section_counter(0)
        self.question_dummy(
            section=self.section(0),
            title=tr("An access point from another age"),
            hash="0b8f9e894dd0eb32",
            description=tr("""
Section @@ref:wpa2@@. The network `{ssid}` of `ap2` works, `laptop2` uses it, and nobody has touched its settings for fifteen years. Bring `ap2` up to date, with the same name and the same channel:

- WPA2 only (or WPA3 if you prefer), the cipher AES (CCMP) only: neither the first WPA nor TKIP is announced any more;
- no WPS;
- a new passphrase of your choice, in the line `wpa_passphrase`: at least {length} characters, and not only digits.
""").format(ssid=d.ssid2, length=LONG)
            + hint(tr("""
**Hint 1.** Section @@ref:wpa2@@, the table of the settings that have to go. Look first at what the network announces: `iw dev wlan0 scan` on `laptop2`.
"""))
            + hint(tr("""
**Hint 2.**

- `wpa_pairwise` is the cipher of the first WPA, `rsn_pairwise` that of WPA2. Without `rsn_pairwise`, WPA2 takes the value of `wpa_pairwise`, TKIP included.
- WPS is off when there is no line `wps_state`; `eap_server`, `ap_setup_locked`, `device_name` and `config_methods` only served it.
- Restart the service, then scan again: `WPA:` and `WPS:` must have disappeared, and `RSN:` must show `CCMP` alone.
"""), level=2)
            + hint(tr("""
**Hint 3.** Remove `wpa_pairwise`, `wps_state`, `eap_server`, `ap_setup_locked`, `device_name` and `config_methods`. The security is then:

```
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=FOUR OR FIVE WORDS OF YOUR CHOICE
```

and `systemctl restart hostapd@wlan0`.
"""), level=3)
            + instructor(tr("""
**Solution.** `{file}`, with for instance this passphrase:

```
{conf}
```

then

```
systemctl restart hostapd@wlan0
```
""").format(file=HOSTAPD, conf=conf_ap2(d).strip())),
        )
        announced2 = one.announced("ap2_old", d.ssid2)
        network2 = wifi.network_named(ap2["networks"], d.ssid2)
        word2 = network2.get("sae_password") or network2.get("wpa_passphrase") or ""
        self._element("ciphers", 4, part2, only_wpa2(announced2), tr("neither the first WPA nor TKIP"))
        self._element("no_wps", 3, part2, bool(announced2) and "WPS" not in announced2, tr("no WPS"))
        self._element("passphrase", 4, part2, bool(announced2) and strong(word2) and not one.got_in("ap2_old")
                      and one["ap2_old"].get("reason") in ("WRONG_KEY", "NOT_IN"),
                      tr("a long passphrase, the old one refused"))

        self.question_dummy(
            section=self.section(0),
            title=tr("The laptop that was left outside"),
            hash="d4466e77f7b1d796",
            description=tr("""
Sections @@ref:client@@ and @@ref:wpa2@@. `laptop2` has just lost its network: its file dates from the same time. Get it back in, and check what it negotiates: `ping ap2` must work, and its traffic, broadcasts
included, must be in AES (CCMP).
""")
            + hint(tr("""
**Hint 1.** `{file}`: which lines say what the client accepts? `wpa_cli -i wlan0 status` shows what was negotiated.
""").format(file=SUPPLICANT))
            + hint(tr("""
**Hint 2.**

- `proto=WPA`, `pairwise=TKIP` and `group=TKIP` allow the first WPA and TKIP only. Without these lines the client accepts what is reasonable today.
- After a change: `systemctl restart wpa_supplicant@wlan0`.
- `pairwise_cipher` and `group_cipher` of `wpa_cli -i wlan0 status` must both be `CCMP`.
"""), level=2)
            + hint(tr("""
**Hint 3.** The block becomes:

```
network={{
	ssid="{ssid}"
	key_mgmt=WPA-PSK
	psk="YOUR NEW PASSPHRASE"
}}
```
""").format(ssid=d.ssid2), level=3)
            + instructor(tr("""
**Solution.** `{file}`, with the passphrase given to `ap2`:

```
{conf}
```

then

```
systemctl restart wpa_supplicant@wlan0
```
""").format(file=SUPPLICANT, conf=wifi.render_supplicant([wpa2_client(d.ssid2, new_word2(d))]).strip())),
        )
        status2 = laptop2["status"]
        self._element("laptop2_in", 3, part2, wifi.associated(status2, d.ssid2) and laptop2["reaches"]
                      and status2.get("pairwise_cipher") == "CCMP" and status2.get("group_cipher") == "CCMP",
                      tr("laptop2 is in the network, everything in AES"))

        # =====================================================================
        # Part 3
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - WPA3"))
        self.increment_section_counter(0)
        self.question_dummy(
            section=self.section(0),
            title=tr("From WPA2 to WPA3"),
            hash="9ba698a89173b518",
            description=tr("""
Section @@ref:wpa3@@. The network `{ssid}` of `ap3` is in WPA2. Make it a **WPA3-only** network, with the same name and the same passphrase: SAE, protected management frames required. A client that only knows WPA2
is no longer accepted.

Then bring `laptop3` back in, in WPA3 too, and check with `ping ap3`.
""").format(ssid=d.ssid3)
            + hint(tr("""
**Hint 1.** Section @@ref:wpa3@@ has both files. The rest of what is already in `{file}` does not change, the bridge included.
""").format(file=HOSTAPD))
            + hint(tr("""
**Hint 2.**

- WPA3 is still `wpa=2` for `hostapd`: `wpa_key_mgmt` makes the difference.
- On `laptop3`, `wpa_cli -i wlan0 status` must show `key_mgmt=SAE` and `pmf=2`.
- A client that asks for `SAE` without `ieee80211w=2` is refused by a network that requires protected management frames.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `ap3`, then on `laptop3`:

```
wpa_key_mgmt=SAE
sae_password={word}
ieee80211w=2
```

```
	key_mgmt=SAE
	sae_password="{word}"
	ieee80211w=2
```
""").format(word=d.word3), level=3)
            + instructor(tr("""
**Solution.** On `ap3`, the first network of `{hostapd}` (the file also has the answer of the next question):

```
{conf}
```

on `laptop3`, `{supplicant}`:

```
{client}
```

then `systemctl restart hostapd@wlan0` on `ap3` and `systemctl restart wpa_supplicant@wlan0` on `laptop3`.
""").format(hostapd=HOSTAPD, supplicant=SUPPLICANT, conf=conf_ap3(d).strip(), client=wifi.render_supplicant([sae_client(d.ssid3, d.word3)]).strip())),
        )
        sae3 = one.got_in("ap3_sae", "SAE") and one.reaches("ap3_sae", "ap") and one.status("ap3_sae").get("pmf") == "2"
        status3 = laptop3["status"]
        self._element("wpa3_only", 5, part3, sae3, tr("a WPA3 client gets in, protected management frames required"))
        self._element("wpa2_refused", 2, part3, sae3 and one["ap3_wpa2"].get("reason") == "NOT_IN",
                      tr("a WPA2 client is refused"))
        self._element("laptop3_in", 4, part3, wifi.associated(status3, d.ssid3, "SAE") and laptop3["reaches"] and status3.get("pmf") == "2",
                      tr("laptop3 is in the network, in WPA3"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A place for the older devices"),
            hash="f2f405c07b84b61f",
            description=tr("""
Sections @@ref:wpa3@@ and @@ref:several@@. A printer and two telephones do not know WPA3. On `ap3`, add a second network for them, on the same radio and in the same bridge `br0`:

| | |
|---|---|
| name | `{ssid}` |
| passphrase | `{word}` |
| security | transition mode: WPA2 and WPA3, AES only |
| management frames | protected with the clients that can, required from those that come in WPA3 |

`{first}` stays in WPA3 only.
""").format(ssid=d.older3, word=d.older_word3, first=d.ssid3)
            + hint(tr("""
**Hint 1.** Section @@ref:several@@ for the second network, the end of section @@ref:wpa3@@ for the transition mode.
"""))
            + hint(tr("""
**Hint 2.**

- The lines after `bss=wlan0_1` belong to the second network, the lines before it to the first one: the new network goes to the **end** of the file.
- It inherits nothing: `wpa`, `rsn_pairwise` and `bridge` have to be written again.
- `hostapd_cli -i wlan0 status` lists both (`ssid[0]`, `ssid[1]`), `bridge link` shows `wlan0_1` in `br0`.
"""), level=2)
            + hint(tr("""
**Hint 3.** At the end of the file of `ap3`:

```
bss=wlan0_1
ssid={ssid}
bridge=br0
wpa=2
wpa_key_mgmt=WPA-PSK SAE
rsn_pairwise=CCMP
wpa_passphrase={word}
ieee80211w=1
sae_require_mfp=1
```
""").format(ssid=d.older3, word=d.older_word3), level=3)
            + instructor(tr("""
**Solution.** The end of the file of the question before, from `bss=wlan0_1` on, then `systemctl restart hostapd@wlan0`.
""")),
        )
        self._element("older_wpa2", 4, part3, one.got_in("older_wpa2", "WPA2-PSK") and one.reaches("older_wpa2", "ap")
                      and only_wpa2(one.announced("older_wpa2", d.older3)), tr("a WPA2 client gets into the second network"))
        self._element("older_wpa3", 3, part3, one.got_in("older_sae", "SAE") and one.reaches("older_sae", "ap")
                      and one.status("older_sae").get("pmf") in ("1", "2") and one.got_in("older_wpa2"),
                      tr("a WPA3 client gets in too, its management frames protected"))

        # =====================================================================
        # Part 4
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - One account per user"))
        self.increment_section_counter(0)
        self.question_dummy(
            section=self.section(0),
            title=tr("The access point in front of the server"),
            hash="fa40ad73d59eeacd",
            description=tr("""
Section @@ref:eap@@. The accounts are on the RADIUS server `radius`, which already knows `ap4`. `{file}` has the name of the network, `{ssid}`, and its channel; the service is off. Complete it:

- WPA2 with an account per user (`WPA-EAP`), AES only;
- authentication by `radius`, {server}, port 1812, and accounting to the same server, port 1813;
- the secret `ap4` shares with it: `{secret}`; it knows `ap4` by the address {own}.

It must start at each boot.
""").format(file=HOSTAPD, ssid=d.ssid4, server=d.ip("radius", "wire4"), secret=d.secret4, own=d.ip("ap4", "wire4"))
            + hint(tr("""
**Hint 1.** Section @@ref:eap@@, the lines of the access point.
"""))
            + hint(tr("""
**Hint 2.**

- `ping radius` from `ap4` first.
- `ieee8021x=1` is needed besides `wpa_key_mgmt=WPA-EAP`.
- In the log of `laptop4`, `CTRL-EVENT-EAP-STARTED` and nothing after it: the RADIUS server does not answer `ap4`. The address, the port or the secret is wrong: a RADIUS server says nothing to a client whose secret is wrong.
- `journalctl -u hostapd@wlan0`: *No response from Accounting server*, after some twenty seconds, is the same thing for the accounting.
- The accounting has a secret line of its own.
"""), level=2)
            + hint(tr("""
**Hint 3.** To add to the file:

```
{lines}
```
""").format(lines="\n".join(f"{key}={value}" for key, value in by_radius(d, "ap4", "wire4", d.secret4))), level=3)
            + instructor(tr("""
**Solution.** `{file}`:

```
{conf}
```

then

```
systemctl enable --now hostapd@wlan0
```
""").format(file=HOSTAPD, conf=conf_ap4(d).strip())),
        )
        user4 = one.got_in("user", EAP) and one.reaches("user", "ap")
        stations = {d.mac("probe1", "wlan41"), d.mac("laptop4")}
        counted = any(record.get("acct-status-type") == "Start" and record.get("user-name") in (d.other_user4, d.laptop_user4)
                      and radius.normalize_station_id(record.get("calling-station-id", "")) in stations for record in records)
        self._element("accounts", 5, part4, user4, tr("a user with an account gets in"))
        self._element("closed_account", 2, part4, user4 and one["closed"].get("reason") == "AUTH_FAILED", tr("a closed account is refused"))
        self._element("accounting", 3, part4, user4 and counted, tr("the server is told who comes"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A client that checks"),
            hash="25aac32daa608058",
            description=tr("""
Sections @@ref:eap@@ and @@ref:trust@@. Get `laptop4` into `{ssid}` with this account, now and after a reboot:

| | |
|---|---|
| user | `{user}` |
| password | `{password}` |
| method | PEAP, MSCHAPv2 inside the tunnel |
| authority that signed the certificate of the server | `{authority}` |
| name of the server | `{server}` |

The laptop must refuse any other server: one whose certificate comes from another authority, **and** one that has a certificate of this authority with another name.
""").format(ssid=d.ssid4, user=d.laptop_user4, password=d.passwords[d.laptop_user4], authority=AUTHORITY, server=d.server)
            + hint(tr("""
**Hint 1.** Section @@ref:eap@@ has the block of the client, section @@ref:trust@@ says which two lines check the server.
"""))
            + hint(tr("""
**Hint 2.**

- `journalctl -u wpa_supplicant@wlan0`: `CTRL-EVENT-EAP-TLS-CERT-ERROR` is the certificate (its authority or its name), `CTRL-EVENT-EAP-FAILURE` alone is the account.
- `eap`, `key_mgmt` have no quotation marks; `identity`, `password`, `phase2`, `ca_cert` and `domain_match` have some.
- After a refusal the client waits longer and longer before it tries again: restart the service after a correction.
"""), level=2)
            + hint(tr("""
**Hint 3.** The lines of the block that are not in clear in the table:

```
	key_mgmt=WPA-EAP
	eap=PEAP
	phase2="auth=MSCHAPV2"
	ca_cert="{authority}"
	domain_match="{server}"
```
""").format(authority=AUTHORITY, server=d.server), level=3)
            + instructor(tr("""
**Solution.** `{file}`:

```
{conf}
```

then

```
systemctl enable --now wpa_supplicant@wlan0
```
""").format(file=SUPPLICANT, conf=wifi.render_supplicant([user_client(d, d.ssid4, d.laptop_user4, *checks(d))]).strip())),
        )
        in4 = (wifi.associated(laptop4["status"], d.ssid4, EAP) and laptop4["reaches"] and laptop4["enabled"])
        self._element("laptop4_in", 4, part4, in4, tr("laptop4 is in the network with its account"))
        self._element("laptop4_checks", 4, part4, profile4.accepts("right") and profile4.refuses("stranger") and profile4.refuses("printer"),
                      tr("laptop4 refuses the servers it should not trust"))

        # =====================================================================
        # Part 5
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - The right network"))
        self.increment_section_counter(0)
        self.question_dummy(
            section=self.section(0),
            title=tr("A laptop that trusts anybody"),
            hash="fb0d029d469915bd",
            description=tr("""
Section @@ref:trust@@. `laptop5` is in the network `{ssid}` with the account `{user}`, and everything seems to work. But its profile would give itself to any access point with that name. Correct
`{file}`, so that the laptop

- only accepts a server whose certificate was signed by the authority `{authority}`;
- only accepts the server called `{server}`;
- does not say `{user}` in clear before the tunnel, but `{anonymous}`.

It must still join `{ssid}` (`ping server5`). The account does not change.
""").format(ssid=d.ssid5, user=d.user5, file=SUPPLICANT, authority=AUTHORITY, server=d.server, anonymous=f"anonymous@{d.domain}")
            + hint(tr("""
**Hint 1.** Section @@ref:trust@@: one line per demand.
"""))
            + hint(tr("""
**Hint 2.**

- The three lines go **inside** the `network` block, their values between quotation marks.
- Restart the service: `wpa_cli -i wlan0 status` must come back to `COMPLETED`.
- If it does not, `journalctl -u wpa_supplicant@wlan0`: `Domain mismatch` is the name, `self-signed certificate in certificate chain` the authority.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
	anonymous_identity="{anonymous}"
	ca_cert="{authority}"
	domain_match="{server}"
```
""").format(anonymous=f"anonymous@{d.domain}", authority=AUTHORITY, server=d.server), level=3)
            + instructor(tr("""
**Solution.** `{file}`:

```
{conf}
```

then

```
systemctl restart wpa_supplicant@wlan0
```

`domain_suffix_match` with the full name is accepted too. The names in the certificate: `openssl x509 -noout -ext subjectAltName`.
""").format(file=SUPPLICANT, conf=wifi.render_supplicant([profile5(d)]).strip())),
        )
        in5 = wifi.associated(laptop5["status"], d.ssid5, EAP) and laptop5["reaches"] and trust5.accepts("right")
        shown = wifi.network_named(laptop5["networks"], d.ssid5).get("anonymous_identity", "")
        self._element("authority", 5, part5, in5 and trust5.refuses("stranger"), tr("a server of another authority is refused, the real one accepted"))
        self._element("server_name", 4, part5, in5 and trust5.refuses("printer"), tr("a server with another name is refused"))
        self._element("identity", 3, part5, in5 and same(shown, f"anonymous@{d.domain}"), tr("the name of the user is not shown in clear"))

        # =====================================================================
        # Part 6
        # =====================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 - Several networks on one access point"))
        self.increment_section_counter(0)
        self.question_dummy(
            section=self.section(0),
            title=tr("The staff, each in their VLAN"),
            hash="6a7a62e4efa80015",
            description=tr("""
Sections @@ref:several@@ and @@ref:eap@@. The cable of `ap6` (`eth1`) carries three VLANs to the gateway `gw6`. Their bridges are ready on `ap6`, each with its tagged port:

| network | VLAN | bridge | port |
|---|---|---|---|
| `office` | {office} | `br-office` | `eth1.{office}` |
| `labs` | {labs} | `br-labs` | `eth1.{labs}` |
| `visitors` | {visitors} | `br-visitors` | `eth1.{visitors}` |

`{file}` has the settings of the radio, without any network. Make the network `{ssid}` for the staff:

- WPA2 with an account per user, AES only; the server `radius` is at {server}, port 1812; the secret of `ap6` is `{secret}`, and its address {own};
- the server gives the VLAN of each user, `office` or `labs`: the user is put into the bridge of that VLAN. An account without VLAN is refused.

No accounting here. The service must start at each boot.
""").format(**d.vlans, file=HOSTAPD, ssid=d.ssid6, server=d.ip("radius", "wire6"), secret=d.secret6, own=d.ip("ap6", "wire6"))
            + hint(tr("""
**Hint 1.** Section @@ref:eap@@ for the accounts; section @@ref:several@@, *The VLAN of a user*, for the two other lines and the file they name.
"""))
            + hint(tr("""
**Hint 2.**

- `dynamic_vlan=2` makes the VLAN compulsory, `vlan_file` names the list. A line of the list has three words: number, interface, bridge.
- No `bridge=` for this network: the VLAN decides.
- Once a user is in, `bridge link` shows the interface of the VLAN in its bridge.
"""), level=2)
            + hint(tr("""
**Hint 3.** In `{vlans}`, then in `{file}`:

```
{map}
```

```
{lines}
```
""").format(vlans=VLANS, file=HOSTAPD, map=vlan_map(d).strip(), lines="\n".join(f"{key}={value}" for key, value in staff6(d))), level=3)
            + instructor(tr("""
**Solution.** `{vlans}`:

```
{map}
```

`{file}` (the end is the answer of the question about the visitors):

```
{conf}
```

then

```
systemctl enable --now hostapd@wlan0
```
""").format(vlans=VLANS, map=vlan_map(d).strip(), file=HOSTAPD, conf=conf_ap6(d).strip())),
        )
        office = two.got_in("office", EAP) and two.reaches("office", "office") and two.silent("office", "labs")
        labs = two.got_in("labs", EAP) and two.reaches("labs", "labs") and two.silent("labs", "office")
        self._element("office_vlan", 5, part6, office, tr("a user of office is in the VLAN of office, and there only"))
        self._element("labs_vlan", 3, part6, labs, tr("a user of labs is in the VLAN of labs, and there only"))

        self.question_dummy(
            section=self.section(0),
            title=tr("The laptop of the office"),
            hash="d1e310764357bc25",
            description=tr("""
Section @@ref:eap@@. Get `laptop6` into `{ssid}`, now and after a reboot, with the account `{user}`, password `{password}` (PEAP, MSCHAPv2). The server is `{server}`, its authority is in `{authority}`.
`ping gw6` must work: `laptop6` has an address of the network `office`.
""").format(ssid=d.ssid6, user=d.office_user6, password=d.passwords[d.office_user6], server=d.server, authority=AUTHORITY)
            + hint(tr("""
**Hint 1.** The block of the client is in section @@ref:eap@@, the two lines that check the server in section @@ref:trust@@.
"""))
            + hint(tr("""
**Hint 2.** `wpa_state=COMPLETED` and no answer to the ping: the laptop is in, but not in the right VLAN. Look at the list of the VLANs on `ap6`, and at `bridge link` there. `CTRL-EVENT-EAP-FAILURE`: the account,
or an access point that found no VLAN for it.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
	ssid="{ssid}"
	key_mgmt=WPA-EAP
	eap=PEAP
	identity="{user}"
	password="{password}"
	phase2="auth=MSCHAPV2"
	ca_cert="{authority}"
	domain_match="{server}"
```
""").format(ssid=d.ssid6, user=d.office_user6, password=d.passwords[d.office_user6], server=d.server, authority=AUTHORITY), level=3)
            + instructor(tr("""
**Solution.** `{file}`:

```
{conf}
```

then

```
systemctl enable --now wpa_supplicant@wlan0
```
""").format(file=SUPPLICANT, conf=wifi.render_supplicant([user_client(d, d.ssid6, d.office_user6, *checks(d))]).strip())),
        )
        self._element("laptop6_in", 3, part6, wifi.associated(laptop6["status"], d.ssid6, EAP) and laptop6["reaches"] and laptop6["enabled"],
                      tr("laptop6 is in the network and reaches its gateway"))

        self.question_dummy(
            section=self.section(0),
            title=tr("The visitors"),
            hash="18fa1c9e190d1d84",
            description=tr("""
Section @@ref:several@@. On the same radio, add the network `{ssid}` for the visitors: WPA2 with the passphrase `{word}`, AES only, in the bridge `br-visitors`. The visitors reach the gateway, and **not each other**.
""").format(ssid=d.visitors6, word=d.visitors_word6)
            + hint(tr("""
**Hint 1.** Section @@ref:several@@: `bss=`, `bridge=`, and the last paragraph.
"""))
            + hint(tr("""
**Hint 2.**

- The new network goes to the end of the file; a line written before `bss=wlan0_1` belongs to the staff.
- `hostapd_cli -i wlan0 status` must list both networks, `bridge link` must show `wlan0_1` in `br-visitors`.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
bss=wlan0_1
ssid={ssid}
bridge=br-visitors
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase={word}
ap_isolate=1
```
""").format(ssid=d.visitors6, word=d.visitors_word6), level=3)
            + instructor(tr("""
**Solution.** The end of the file of `ap6` shown above, from `bss=wlan0_1` on, then `systemctl restart hostapd@wlan0`.
""")),
        )
        visitors = all(two.got_in(name, "WPA2-PSK") and two.reaches(name, "gw") for name in ("visitor1", "visitor2"))
        self._element("visitors", 4, part6, visitors and only_wpa2(two.announced("visitor1", d.visitors6)),
                      tr("the visitors get in and reach the gateway"))
        self._element("visitors_apart", 3, part6, visitors and two.silent("visitor1", "other") and two.silent("visitor2", "other"),
                      tr("the visitors do not reach each other"))

        # =====================================================================
        # Bonus
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus_roaming"), tr("Bonus - Moving without a cut"))
        self.increment_section_counter(0)
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a second access point"),
            hash="b5ed987fef7f3ac3",
            description=tr("""
Section @@ref:roaming@@. The network `{ssid}` has one access point, on the channel {channel}. `ap7` becomes the second one: `{file}` already has the settings of its radio. Its cable is `eth1`, in the bridge `br0`, on the
same network as the first one.

| | |
|---|---|
| passphrase | `{word}` |
| security | WPA2, AES only, with and without fast transition (802.11r) |
| mobility domain | `{mobility}` |
| name of the first access point (`nas_identifier`) | `first` |

The first access point computes its keys from the passphrase and does not use the cable for the transitions. `ap7` must do the same, and start at each boot.
""").format(ssid=d.ssid7, channel=d.channels["wlan78"], file=HOSTAPD, word=d.word7, mobility=d.mobility)
            + hint(tr("""
**Hint 1.** Section @@ref:roaming@@ has the five lines of 802.11r; the others are those of any WPA2 network in a bridge.
"""))
            + hint(tr("""
**Hint 2.**

- Everything is the same on both access points but the channel and `nas_identifier`.
- `iw dev wlan0 scan` on `laptop7` must show the name twice, with two addresses, `FT/PSK` among the *Authentication suites* of both.
"""), level=2)
            + hint(tr("""
**Hint 3.** To add to the file:

```
{lines}
```
""").format(lines="\n".join(f"{key}={value}" for key, value in mobility(d, "second"))), level=3)
            + instructor(tr("""
**Solution.** `{file}`:

```
{conf}
```

then

```
systemctl enable --now hostapd@wlan0
```
""").format(file=HOSTAPD, conf=conf_ap7(d).strip())),
        )
        self._element("second_access_point", 2, bonus, two.moved("walker"), tr("a client goes from the first access point to ap7, its traffic follows"), bonus=True)
        self._element("fast_transition", 2, bonus, two.moved("walker", fast=True), tr("it does so by a fast transition"), bonus=True)

        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a laptop that changes over by itself"),
            hash="7af4ff3116cb6878",
            description=tr("""
Section @@ref:roaming@@. `laptop7` is near the first access point. `walk second` takes it near `ap7`, `walk first` takes it back: these commands only change the strength of the signals.

As it is, the laptop stays with the access point it knows, however weak. Change its file: fast transition (802.11r) only, and a look around every 5 seconds as soon as the signal is under -60 dBm (every 60
seconds otherwise). Then start `ping server7` in one terminal, `walk second` in another one, and watch the address of the access point change.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:roaming@@: `key_mgmt` and `bgscan`.
"""))
            + hint(tr("""
**Hint 2.**

- `watch -n 1 "wpa_cli -i wlan0 status | grep -E 'bssid|key_mgmt'"` shows the change; it may take a minute.
- If nothing happens: is the service restarted, does `iw dev wlan0 scan` show `ap7`?
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
	key_mgmt=FT-PSK
	bgscan="simple:5:-60:60"
```
"""), level=3)
            + instructor(tr("""
**Solution.** `{file}`:

```
{conf}
```

then

```
systemctl restart wpa_supplicant@wlan0
```

The evaluation reads the file and what the laptop negotiated, wherever it is: it does not make it walk.
""").format(file=SUPPLICANT, conf=wifi.render_supplicant([roaming_client(d)]).strip())),
        )
        own7 = wifi.network_named(laptop7["networks"], d.ssid7)
        self._element("laptop_changes_over", 2, bonus, wifi.associated(laptop7["status"], d.ssid7, "FT-PSK") and laptop7["reaches"]
                      and own7.get("bgscan") == "simple:5:-60:60", tr("laptop7 looks around when its signal is weak, and moves by a fast transition"),
                      bonus=True)


_TRANSLATIONS = {}
