"""Wi-Fi helpers: access points (``hostapd``), clients (``wpa_supplicant``) and simulated radios in the guests of ``uml``.

The radios are those of the kernel module ``mac80211_hwsim``: ``hostapd``, ``wpa_supplicant``, ``iw`` and ``tcpdump`` use them
like a card.  A machine of such a lab runs the image ``wifi13``, whose guest has a kernel of its own (``lib/uml.py``), and the
frames go from one machine to another through ``lib/wifi_air.py`` (``sre-air``), a service of the guest: a network of the lab,
drawn as a hub, is "the air", and the radios on it hear each other when they are on the same channel.

A lab writes::

    import uml, wifi

    _machine_specs = {"ap1": {**wifi.WIFI_MACHINE}, "laptop1": {**wifi.WIFI_MACHINE}}

    def initial(self):
        uml.start_guest(self, "ap1", disks={}, memory=128, nets=["eth0"])
        uml.guest_script(self, "ap1", wifi.air_script([wifi.radio("wlan0", mac, "eth0")])
                                      + wifi.network_file("wlan0", ["10.1.0.1/24"]) + wifi.NETWORK_RELOAD)

**Renderers**: :func:`render_hostapd` (one radio, one or several networks), :func:`render_supplicant` (the file of a client),
:func:`network_file` (the addresses of ``wlan0``, of a bridge or of a VLAN, for systemd-networkd).

**Parsers**: :func:`parse_hostapd` (the networks of a file, as ``hostapd`` reads it), :func:`parse_supplicant` (the
``network={...}`` blocks), :func:`associated` (``wpa_cli status``, read by ``dot1x.parse_key_values``).

**The hidden clients**: ``lib/wifi_probe.py`` on a hidden machine (:func:`probe_script`), :func:`client` and
:func:`clients_cmd` for what they try, :class:`Clients` for what they found; :func:`profile_cmd` and :class:`Profile`: does the
file of a student's client refuse the servers it should not trust.

**A VLAN trunk into a guest**: :func:`trunk_cmd`, on the machine, before its guest starts.
"""
import base64
import json
import re
import shlex
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

import uml
from SRE.params import sre_docker_image

HERE = Path(__file__).resolve().parent
AIR_PATH = "/usr/local/sbin/sre-air"
AIR_CONF = "/etc/sre-air.json"
AIR_UNIT = "sre-air.service"
HOSTAPD_DIR = "/etc/hostapd"                    # hostapd@wlan0 reads /etc/hostapd/wlan0.conf
SUPPLICANT_DIR = "/etc/wpa_supplicant"          # wpa_supplicant@wlan0 reads .../wpa_supplicant-wlan0.conf
HOSTAPD_CONTROL = "/run/hostapd"
SUPPLICANT_CONTROL = "/run/wpa_supplicant"
#: the usual keys of a machine with a simulated radio
WIFI_MACHINE = {"image": sre_docker_image("wifi13"), "shell": uml.GUEST_SHELL, "weight": 33}

Pairs = Sequence[Tuple[str, Any]]

AIR_UNIT_TEXT = f"""[Unit]
Description=The radios of this machine
DefaultDependencies=no
After=systemd-modules-load.service systemd-sysctl.service systemd-udevd.service local-fs.target
Before=network-pre.target systemd-networkd.service
Wants=network-pre.target

[Service]
Type=notify
ExecStart=/usr/bin/python3 -I {AIR_PATH} run
Restart=on-failure
RestartSec=1

[Install]
WantedBy=multi-user.target
"""


def air_source() -> str:
    """The source of ``lib/wifi_air.py``."""
    return (HERE / "wifi_air.py").read_text()


def radio(name: str, mac: str, air: str, power: Optional[int] = None, hears: Optional[Dict[str, int]] = None) -> Dict[str, Any]:
    """A radio of a machine: its interface, its hardware address, the interface of the machine on the network that is the
    air, the strength (dBm) at which the others hear it, and that at which it *hears* some transmitters ``{mac: dBm}``."""
    if not re.fullmatch(r"02(:[0-9a-f]{2}){5}", mac):
        raise ValueError(f"bad hardware address {mac!r}: 02:xx:xx:xx:xx:xx, in lower case")
    return {"name": name, "mac": mac, "air": air, **({} if power is None else {"power": int(power)}),
            **({"hears": dict(hears)} if hears else {})}


def render_air(radios: Iterable[Dict[str, Any]]) -> str:
    """The content of ``/etc/sre-air.json``."""
    radios = list(radios)
    for key in ("name", "mac"):
        if len({r[key] for r in radios}) != len(radios):
            raise ValueError(f"two radios with the same {key}")
    return json.dumps({"radios": radios}) + "\n"


def air_script(radios: Iterable[Dict[str, Any]]) -> str:
    """The lines of a script that give the guest its radios for good (``uml.guest_script``)."""
    return (uml.write_file(AIR_PATH, air_source(), mode=0o755) + uml.write_file(AIR_CONF, render_air(radios))
            + uml.write_file(f"/etc/systemd/system/{AIR_UNIT}", AIR_UNIT_TEXT)
            + f"systemctl daemon-reload\nsystemctl enable -q --now {AIR_UNIT}\n")


# ---------------------------------------------------------------------------
# renderers
# ---------------------------------------------------------------------------

NETWORK_RELOAD = "networkctl reload\n"


def network_file(name: str, addresses: Iterable[Any] = (), routes: Iterable[Tuple[Any, Any]] = (),
                 bridge: Optional[str] = None, vlans: Iterable[str] = ()) -> str:
    """The lines of a script that write the systemd-networkd file of an interface: its *addresses*, its *routes*
    ``[(destination, gateway)]``, or the *bridge* it belongs to; *vlans* = the VLAN devices on top of it.  The addresses are
    there without waiting for a carrier: that of a radio comes with the association."""
    text = f"[Match]\nName={name}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\n"
    text += f"Bridge={bridge}\n" if bridge else "LinkLocalAddressing=no\nIPv6AcceptRA=no\nConfigureWithoutCarrier=yes\n"
    text += "".join(f"VLAN={vlan}\n" for vlan in vlans) + "".join(f"Address={address}\n" for address in addresses)
    text += "".join(f"\n[Route]\nDestination={to}\nGateway={via}\nGatewayOnLink=yes\n" for to, via in routes)
    return uml.write_file(f"/etc/systemd/network/20-{name}.network", text)


def device_file(name: str, kind: str, vlan_id: Optional[int] = None) -> str:
    """The lines of a script that write the systemd-networkd file of a virtual device: a ``bridge``, or a ``vlan``."""
    text = f"[NetDev]\nName={name}\nKind={kind}\n" + (f"\n[VLAN]\nId={vlan_id}\n" if kind == "vlan" else "")
    return uml.write_file(f"/etc/systemd/network/10-{name}.netdev", text)


def render_hostapd(interface: str, channel: int, networks: Sequence[Pairs], country: str = "FR",
                   radio_settings: Pairs = ()) -> str:
    """The file of an access point: the radio, then one group of lines per network, each a list of ``(key, value)`` that
    starts with its ``ssid``; from the second one on, ``bss=wlan0_1`` (then ``_2``...) begins the group."""
    lines = [f"interface={interface}", "driver=nl80211", f"ctrl_interface={HOSTAPD_CONTROL}",
             f"country_code={country}", "ieee80211d=1", "hw_mode=g", f"channel={channel}", "ieee80211n=1", "wmm_enabled=1"]
    lines += [f"{key}={value}" for key, value in radio_settings]
    for i, network in enumerate(networks):
        lines += ([f"\nbss={interface}_{i}"] if i else [""])
        lines += [f"{key}={value}" for key, value in network]
    return "\n".join(lines) + "\n"


#: the values of wpa_supplicant.conf that are strings, between quotation marks
QUOTED = {"ssid", "psk", "sae_password", "identity", "anonymous_identity", "password", "ca_cert", "client_cert",
          "private_key", "phase1", "phase2", "domain_match", "domain_suffix_match", "altsubject_match", "subject_match",
          "bgscan"}


def render_network(network: Pairs) -> str:
    """A ``network={...}`` block; the strings get their quotation marks."""
    return "network={\n" + "".join(f'\t{key}="{value}"\n' if key in QUOTED else f"\t{key}={value}\n"
                                   for key, value in network) + "}\n"


def render_supplicant(networks: Sequence[Pairs], country: str = "FR", settings: Pairs = ()) -> str:
    """The file of a client: the control socket of ``wpa_cli``, the country, the networks."""
    head = f"ctrl_interface={SUPPLICANT_CONTROL}\ncountry={country}\n" + "".join(f"{k}={v}\n" for k, v in settings)
    return head + "".join("\n" + render_network(network) for network in networks)


# ---------------------------------------------------------------------------
# parsers
# ---------------------------------------------------------------------------


def parse_hostapd(text: str) -> List[Dict[str, str]]:
    """The networks of a ``hostapd`` file: one ``{key: value}`` for ``interface=`` and one per ``bss=``, in the order of the
    file.  The first one also holds the settings of the radio; the last line wins, as for ``hostapd``."""
    networks: List[Dict[str, str]] = [{}]
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key == "bss":
            networks.append({"interface": value})
        else:
            networks[-1][key] = value
    return networks if networks != [{}] else []


def network_named(networks: Iterable[Dict[str, str]], ssid: str) -> Dict[str, str]:
    """The network of that name, ``{}`` when there is none."""
    return next((network for network in networks if network.get("ssid") == ssid), {})


def key_management(network: Dict[str, str]) -> set:
    """The ways into a network of :func:`parse_hostapd` (or of :func:`parse_supplicant`)."""
    return set((network.get("wpa_key_mgmt") or network.get("key_mgmt") or "").split())


def parse_supplicant(text: str) -> List[Dict[str, str]]:
    """The ``network={...}`` blocks of a ``wpa_supplicant`` file, the strings without their quotation marks; a block
    with ``disabled=1`` is left out."""
    networks: List[Dict[str, str]] = []
    current: Optional[Dict[str, str]] = None
    for line in (text or "").splitlines():
        line = line.strip()
        if re.fullmatch(r"network\s*=\s*\{", line):
            current = {}
        elif line == "}" and current is not None:
            if current.get("disabled") != "1":
                networks.append(current)
            current = None
        elif current is not None and line and not line.startswith("#") and "=" in line:
            key, value = (part.strip() for part in line.split("=", 1))
            quoted = re.match(r'"(.*)"\s*(#.*)?$', value)
            current[key] = quoted.group(1) if quoted else value.split("#")[0].strip()
    return networks


def associated(status: Dict[str, str], ssid: str, key_mgmt: Union[str, Iterable[str], None] = None) -> bool:
    """``wpa_cli status``: the client is in the network *ssid*, its keys agreed, by one of the ways *key_mgmt*
    (``WPA2-PSK``, ``SAE``, ``WPA2/IEEE 802.1X/EAP``, ``FT-PSK``...)."""
    wanted = [key_mgmt] if isinstance(key_mgmt, str) else key_mgmt
    return (status.get("wpa_state") == "COMPLETED" and status.get("ssid") == ssid
            and (wanted is None or status.get("key_mgmt") in set(wanted)))


def channel_frequency(channel: int) -> int:
    """The frequency in MHz of a channel of the 2.4 GHz band (1 to 13)."""
    if not 1 <= channel <= 13:
        raise ValueError(f"bad channel {channel}")
    return 2407 + 5 * channel


# ---------------------------------------------------------------------------
# the hidden clients
# ---------------------------------------------------------------------------

PROBE_PATH = "/usr/local/sbin/wifi-probe"
PROBE_TIMEOUT = 90                      # seconds: the wait of a client, its pings, a move


def probe_source() -> str:
    """The source of ``lib/wifi_probe.py``."""
    return (HERE / "wifi_probe.py").read_text()


def probe_script() -> str:
    """The lines of a script that write the program of the hidden clients in the guest of a hidden machine."""
    return uml.write_file(PROBE_PATH, probe_source(), mode=0o755)


def _packed(spec: Dict[str, Any]) -> str:
    return base64.b64encode(json.dumps(spec).encode()).decode()


def client(name: str, radio_name: str, network: Pairs, addresses: Iterable[Any] = (), ping: Optional[Dict[str, Any]] = None,
           wait: Optional[int] = None, roam: Optional[str] = None) -> Dict[str, Any]:
    """A client of :func:`clients_cmd`: the *network* it asks for (as for :func:`render_network`), its *addresses*, whom it
    pings once in ``{name: address}``, how long it tries once it has heard the network, the access point it is then sent to."""
    return {"name": name, "radio": radio_name, "ssid": dict(network)["ssid"], "conf": render_network(network),
            "addresses": [str(address) for address in addresses], "ping": {k: str(v) for k, v in (ping or {}).items()},
            **({} if wait is None else {"wait": wait}), **({} if roam is None else {"roam": roam})}


def clients_cmd(clients: Iterable[Dict[str, Any]], wait: int = 12) -> str:
    """The command of the guest of a hidden machine that runs the clients, all at once."""
    clients = list(clients)
    for key in ("name", "radio"):
        if len({one[key] for one in clients}) != len(clients):
            raise ValueError(f"two clients with the same {key}")
    return f"{PROBE_PATH} clients {_packed({'wait': wait, 'clients': clients})}"


def _document(text: str) -> Dict[str, Any]:
    """The JSON object of the program, ``{}`` when there is none (a machine that did not answer)."""
    for line in reversed((text or "").splitlines()):
        if line.startswith("{"):
            try:
                found = json.loads(line)
            except ValueError:
                continue
            return found if isinstance(found, dict) else {}
    return {}


class Clients:
    """What the hidden clients found (:func:`clients_cmd`); a client that did not run is one that did not get in."""

    def __init__(self, text: str):
        self.document = _document(text)
        self._clients = self.document.get("clients") or {}

    def __getitem__(self, name: str) -> Dict[str, Any]:
        return self._clients.get(name) or {}

    def got_in(self, name: str, key_mgmt: Optional[str] = None) -> bool:
        """The client is in its network, its keys agreed (by the way *key_mgmt*: ``SAE``, ``WPA2-PSK``...)."""
        one = self[name]
        return bool(one.get("in")) and (key_mgmt is None or self.status(name).get("key_mgmt") == key_mgmt)

    def refused(self, name: str) -> bool:
        """The network said no: a wrong passphrase, an account it does not want.  A network that is not there says nothing."""
        return self[name].get("reason") in ("WRONG_KEY", "AUTH_FAILED")

    def status(self, name: str) -> Dict[str, str]:
        """``wpa_cli status`` of the client."""
        return self[name].get("status") or {}

    def reaches(self, name: str, target: str) -> bool:
        """At least three of five requests were answered."""
        return (self[name].get("ping") or {}).get(target, 0) >= 3

    def silent(self, name: str, target: str) -> bool:
        """The client got in and none of its five requests was answered."""
        return self.got_in(name) and (self[name].get("ping") or {}).get(target) == 0

    def announced(self, name: str, ssid: str) -> set:
        """What the network *ssid* announces, as this client hears it: ``{"WPA2-PSK-CCMP", "WPS", "ESS"}``, an empty set
        when it does not hear it."""
        found = set()
        for row in self[name].get("scan") or []:
            if row[4] == ssid:
                found.update(re.findall(r"\[([^\]]+)\]", row[3]))
        return found

    def moved(self, name: str, fast: bool = False) -> bool:
        """The client went to the other access point and its traffic followed (*fast*: without a new handshake)."""
        roam = self[name].get("roam") or {}
        return bool(roam.get("there")) and max((self[name].get("ping_after") or {"": 0}).values()) >= 3 and (
            not fast or bool(roam.get("fast")))


def profile_cmd(path: str, ssid: str, identity: str, password: str, servers: Dict[str, Tuple[str, str, str]]) -> str:
    """The command of the guest of a client that hands the block *ssid* of its file to several authentication servers, all on
    the loopback interface: *servers* = ``{name: (authority, certificate, private key)}``.  The program comes with the
    command: nothing is left on the machine (not compressed: the bytes of zlib may differ from one host to another, and an
    archive is evaluated again by the text of its commands)."""
    program = base64.b64encode(probe_source().encode()).decode()
    start = f"import base64; exec(compile(base64.b64decode('{program}'), 'wifi_probe', 'exec'))"
    spec = _packed({"file": path, "ssid": ssid, "identity": identity, "password": password, "servers": [
        {"name": name, "ca": ca, "cert": cert, "key": key} for name, (ca, cert, key) in servers.items()]})
    return f"python3 -I -c {shlex.quote(start)} profile {spec}"


class Profile:
    """What :func:`profile_cmd` found."""

    def __init__(self, text: str):
        self._servers = _document(text).get("servers") or {}

    def accepts(self, name: str) -> bool:
        return bool((self._servers.get(name) or {}).get("accepted"))

    def refuses(self, name: str) -> bool:
        """The client looked at the certificate and went no further."""
        one = self._servers.get(name) or {}
        return bool(one.get("refused")) and not one.get("accepted")


# ---------------------------------------------------------------------------
# a VLAN trunk into a guest
# ---------------------------------------------------------------------------


def trunk_cmd(interface: str) -> str:
    """The command of the machine that lets the 802.1Q tags of the frames of *interface* reach its guest, before the guest
    starts.  The guest reads its frames from a raw socket, which never sees a tag: the kernel takes the outer one off first.
    The interface becomes one end of a pair, and each frame gets a second tag on the way, the one that is taken off."""
    if not re.fullmatch(r"eth[0-3]", interface):
        raise ValueError(f"bad interface {interface!r}")
    outside, peer = f"t-{interface}", f"p-{interface}"
    return (f"[ -e /sys/class/net/{outside} ] || {{ ip link set {interface} down && ip link set {interface} name {outside} && "
            f"ip link add {interface} type veth peer name {peer} && "
            f"for d in {outside} {peer} {interface}; do ip link set $d up || exit 1; done && "
            f"tc qdisc add dev {outside} clsact && tc qdisc add dev {peer} clsact && "
            f"tc filter add dev {outside} ingress matchall action vlan push id 1 protocol 802.1Q pipe "
            f"action mirred egress redirect dev {peer} && "
            f"tc filter add dev {peer} ingress matchall action mirred egress redirect dev {outside}; }}")
