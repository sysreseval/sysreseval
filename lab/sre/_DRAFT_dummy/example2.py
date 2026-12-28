"""Example 2: a NAT gateway to the Internet, a router and two hosts (hidden from students by the
_DRAFT_ directory).  No question and no course text: the network alone, configured and ready.

    Internet --- gw --- net1 --- routeur --- net2 --- m1
                                                  --- m2

* ``gw`` (``10.0.0.1/24``) is ``bridged``: its last interface is on the Docker bridge of the host,
  drawn as the *Internet* network; it masquerades everything it forwards there (NAT) and runs
  an ``unbound`` resolver that also knows the names of the lab;
* ``routeur`` (``10.0.0.254/24`` and ``192.168.1.1/24``) routes between the two networks;
* ``m1`` (``192.168.1.10/24``) and ``m2`` (``192.168.1.20/24``) are plain hosts;
* every machine is an ``x11_host``: the graphical applications it runs display on the X server
  of the host (``DISPLAY`` set by the ``.bashrc`` of the images; the three machines behind ``gw``
  reach the host through its NAT) or, on the web site, in the Display tab of the project.

Every machine gets its addresses and routes, an ``/etc/hosts`` with the names of the lab
(``m1``, ``m1.example.lan``, ``routeur_net1``...) and ``gw`` as DNS server in ``/etc/resolv.conf``.
The addresses are fixed (``Data.generate()`` draws nothing).
"""
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network

from SRE.lib_sre import NetScheme0, Data0, Grade0, sre_state, make_tr
from net_config import get_net_config_from_topology, set_net_config_entry, set_ip_forward
from state_helpers import create_hosts_file, set_nat_gateway

allow_self_grade = False  # nothing to grade
eval_interval_without_exam_mode = 0
eval_before_exit = False
export_kathara_project = True
allow_save_restore = True

host_network_name = "Internet"  # the Docker bridge gw is connected to, on the schema

default_language = 'fr'
tr = make_tr(default_language)
title = tr("Exemple 2", en="Example 2")
lab_version = "1.0"

DOMAIN = "example.lan"
ROUTERS = ("gw", "routeur")


@dataclass(slots=True)
class Data(Data0):
    @classmethod
    def generate(cls):
        data = cls()
        data.nets.net1 = IPv4Network("10.0.0.0/24")
        data.nets.net2 = IPv4Network("192.168.1.0/24")
        # names expected by get_net_config_from_topology() and create_hosts_file(): the machine
        # name alone on one network, machine_network on several
        data.ips.gw = IPv4Interface("10.0.0.1/24")
        data.ips.routeur_net1 = IPv4Interface("10.0.0.254/24")
        data.ips.routeur_net2 = IPv4Interface("192.168.1.1/24")
        data.ips.m1 = IPv4Interface("192.168.1.10/24")
        data.ips.m2 = IPv4Interface("192.168.1.20/24")
        return data


class NetScheme(NetScheme0):
    _network_specs = {
        "net1": {"color": "lightyellow"},
        "net2": {"color": "lightblue"},
    }
    _machine_specs = {
        "gw": {"bridged": True, "x11_host": True, "color": "green"},  # eth1 on the Docker bridge: the Internet side
        "routeur": {"x11_host": True},
        "m1": {"x11_host": True},
        "m2": {"x11_host": True},
    }
    _topology = {
        "net1": {"gw": 0, "routeur": 0},
        "net2": {"routeur": 1, "m1": 0, "m2": 0},
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        # addresses and routes of every machine from the topology, the default routes toward gw;
        # default_route=None: Docker installs the default route of the bridged gw itself
        self.net_config = get_net_config_from_topology(self, gateway="gw", default_route=None)

    def _lab_names(self) -> list[tuple[str, str]]:
        """``(name, address)`` of every interface of the lab, named as in /etc/hosts
        (``m1``, ``routeur_net1``...)."""
        names = []
        for machine, nets in self.host_interfaces_from_topology().items():
            for net in nets:
                name = machine if len(nets) == 1 else f"{machine}_{net}"
                names.append((name, str(getattr(self.data.ips, name).ip)))
        return names

    def _unbound_conf(self) -> str:
        """unbound on gw: a recursive resolver for the lab networks, serving the lab names too."""
        d = self.data
        records = "".join(f'    local-data: "{name}.{DOMAIN}. IN A {ip}"\n' for name, ip in self._lab_names())
        ptrs = "".join(f'    local-data-ptr: "{ip} {name}.{DOMAIN}."\n' for name, ip in self._lab_names())
        return f"""# Resolver of the lab: recursive resolution through the Internet for the lab networks,
# plus the names of the lab (the same as /etc/hosts) in the zone {DOMAIN}.
include-toplevel: "/etc/unbound/unbound.conf.d/*.conf"
server:
    interface: 0.0.0.0
    access-control: 127.0.0.0/8 allow
    access-control: {d.nets.net1} allow
    access-control: {d.nets.net2} allow

    local-zone: "{DOMAIN}." static
{records}{ptrs}"""

    def _configure_network(self):
        """Runtime configuration, applied at start and again after a restore (a restored
        container keeps its files, not its addresses, routes, rules or daemons)."""
        for machine, nc in self.net_config.items():
            set_net_config_entry(self, machine, nc)
        for m in self.get_machine_names():
            set_ip_forward(self, m, m in ROUTERS)
        set_nat_gateway(self, "gw")  # MASQUERADE on the bridged interface
        self.cmd("gw", "systemctl restart unbound")

    @sre_state()
    def initial(self):
        create_hosts_file(self, domain_extension=DOMAIN)
        for m in self.get_machine_names():
            self.file(m, "/etc/resolv.conf", f"search {DOMAIN}\nnameserver {self.data.ips.gw.ip}\n")
        self.file("gw", "/etc/unbound/unbound.conf", self._unbound_conf())
        self._configure_network()

    @sre_state(user_allowed=False)
    def restore(self):
        self._configure_network()


class Grade(Grade0):
    def grade(self):
        super().grade()  # no question, no grade element
