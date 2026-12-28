import random
from ipaddress import IPv4Network

from typing import List, Dict
import utils
from SRE.lib_sre import (
    NetScheme0,
    Machine,
    Network,
    NetAdapter,
    Data0,
    Grade0,
    sre_state,
    no_tr, make_tr,
)

from dataclasses import dataclass

from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from net_config import get_net_config_from_topology, NetConfigEntry, set_net_config_entry, set_ip_forward, set_sysctl
from state_helpers import create_hosts_file

no_mark_on_self_grade = True
allow_self_grade = True
delay_between_self_grade = 10
export_kathara_project = True

allow_user_states = True

eval_interval_without_exam_mode = 60
eval_before_exit = True

record_sessions = False

hide_potential_penalty_grades_in_self_grade = False

show_nat_network = True
host_network_color = "violet"
host_network_name = "HOST"
host_network_exploded = True
host_network_edge_relative_length = 0.5

allow_save_restore = True


schema_splines = "spline"  # or "ortho", "polyline", etc.
schema_overlap = "false"  # or "vpsc", "voronoi", etc.

# if the file use only one language, no need for that, you just use "normal" strings for title, question text, etc..
default_language = 'fr'
tr = make_tr(default_language)

title = tr("Exemple 1", en="Example 1")
lab_version = "1.0"


@dataclass(slots=True)
class Data(Data0):
    secret: str = ""
    default_ttl_m3: int = 0

    @classmethod
    def generate(cls):
        data = cls()
        data.secret = utils.random_sentence(7)
        data.default_ttl_m3 = random.randint(30, 50)

        (data.nets.net1, data.nets.net2, data.nets.net3,
         data.nets.net4, data.nets.net5, data.nets.net6, data.nets.net7) = (
            random_ipv4networks(
                masks=[24, 24, 16, 24, 24, 24, 24],
                from_private_network=True,
                exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/24")],
            )
        )
        data.ips.gw, data.ips.m1_net1, data.ips.m2, data.ips.h1 = random_ipv4s(
            data.nets.net1, 4
        )
        data.ips.m1_net2, data.ips.m3 = random_ipv4s(data.nets.net2, 2)
        data.ips.gw2, data.ips.m4 = random_ipv4s(data.nets.net3, 2)
        data.ips.m1_net4, data.ips.m5_net4, data.ips.m6_net4 = random_ipv4s(data.nets.net4, 3)
        data.ips.m7_net5, data.ips.m8_net5 = random_ipv4s(data.nets.net5, 2)
        data.ips.m5_net6, data.ips.m7_net6 = random_ipv4s(data.nets.net6, 2)
        data.ips.m6_net7, data.ips.m8_net7, data.ips.h2 = random_ipv4s(data.nets.net7, 3)
        return data


class NetScheme(NetScheme0):
    # networks can be defined implicitly in _topology, _network_specs is used only when you need to change some
    # default parameter
    # a network without 'mode' is a hub (net1, net2, net3); 'switch', 'managed' and 'cable' need the
    # Kathara fork and its VDE network plugin (make network-plugin), a 'cable-hub' is a hub for the engine
    _network_specs = {
        'net1': {'shape': 'star', 'color': 'lightyellow'},
        # a switch: no VLAN, no console
        'net4': {'mode': 'switch', 'color': 'lightgrey'},
        # a managed switch: its console is open to the students (allow_connection defaults to True);
        # no 'vlans' declared, so every port is in the default VLAN
        'net5': {'mode': 'managed'},
        # a cable: exactly two machines, each one sees the interface at the other end go down
        'net6': {'mode': 'cable', 'color': 'orange'},
        # a cable-hub: a hub drawn as a line between its two visible machines (exactly two); the
        # hidden h2 is plugged into it too and hears what m6 and m8 say to each other; only the
        # Full Schema of a debug project draws its hub (name in red) and h2
        'net7': {'mode': 'cable-hub'},
    }

    _machine_specs = {
        "gw": {
            "bridged": True,
            "x11_host": True,
            "color": "green",
        },
        "m1": {
            # env -u HOME: login -p (util-linux 2.41) keeps the HOME=/root of `sre connect`
            "shell": r"/usr/bin/env -u HOME /sbin/agetty -o '-p -- \u' --noclear - linux"},
        "m2": {"allow_connection": False, "color": "red"},
        "m3": {},
        "h1": {"hidden": True},
        "gw2": {"bridged": True, "color": "green", "ports": ["80XX:80/tcp", "53XX:53/udp"], },
        "m4": {"shape": "diamond",
               "image": sre_docker_image("init13"),
               "entrypoint": "/sbin/init",
               "privileged": True,
               },
        "m5": {},
        "m6": {},
        "m7": {},
        "m8": {},
        "h2": {"hidden": True},
    }

    _topology = {
        "net1": {"gw": 0, "m1": 0, "m2": 0, "h1": 0},
        "net2": {"m1": 1, "m3": 0},
        "net3": {"gw2", "m4"},
        "net4": {"m1": 2, "m5": 0, "m6": 0},   # switch
        "net5": {"m7": 1, "m8": 1},             # managed switch
        "net6": {"m5": 1, "m7": 0},             # cable: m5 — m7
        "net7": {"m6": 1, "m8": 0, "h2": 0},    # cable-hub: m6 — m8, h2 hidden
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)

        self.informations = (
                no_tr("##")
                + title
                + no_tr("##\n")
                + tr("\nSome information..")
                + no_tr("""Lorem Ipsum is simply dummy text of the printing and typesetting industry. Lorem Ipsum has been the industry's standard dummy text ever since the 1500s, when an unknown printer took a galley of type and scramble
d it to make a type specimen book. It has survived not only five centuries, but also the leap into electronic typesetting, remaining essentially unchanged. It was popularised in the 1960s with the release of Let
raset sheets containing Lorem Ipsum passages, and more recently with desktop publishing software like Aldus PageMaker including versions of Lorem Ipsum.
                """)
        )

        # to set up net_config automatically from _topology:
        # self.net_config = get_net_config_from_topology(net_scheme=self, gateway="gw")
        # otherwise we can do it manually:
        default = IPv4Network("0.0.0.0/0")
        d = self.data
        self.net_config: Dict[str, NetConfigEntry] = {
            "gw": [([d.ips.gw], [(d.nets.net2, d.ips.m1_net1)])],
            "m1": [
                ([d.ips.m1_net1], [(default, d.ips.gw)]),
                ([d.ips.m1_net2], []),
                ([d.ips.m1_net4], []),
            ],
            "m2": [([d.ips.m2], [(default, d.ips.gw), (d.nets.net2, d.ips.m1_net1)])],
            "h1": [([d.ips.h1], [(default, d.ips.gw), (d.nets.net2, d.ips.m1_net1)])],
            "m3": [([d.ips.m3], [(default, d.ips.m1_net2)])],
            "gw2": [([d.ips.gw2], [])],
            "m4": [([d.ips.m4], [(default, d.ips.gw2)])],
            # the new machines: their addresses only (each one reaches its neighbours)
            "m5": [([d.ips.m5_net4], []), ([d.ips.m5_net6], [])],
            "m6": [([d.ips.m6_net4], []), ([d.ips.m6_net7], [])],
            "m7": [([d.ips.m7_net6], []), ([d.ips.m7_net5], [])],
            "m8": [([d.ips.m8_net7], []), ([d.ips.m8_net5], [])],
            "h2": [([d.ips.h2], [])],
        }

    def initial(self):
        for machine_name, nc in self.net_config.items():
            set_net_config_entry(
                net_scheme=self, machine_name=machine_name, nc_entry=nc
            )
        for m in self.get_machine_names():
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m in ["gw", "m1"]))

        # create /etc/hosts files:
        machines_net1_net2 = ["m1", "gw", "m3"]
        create_hosts_file(net_scheme=self, domain_extension="srenet1", included=machines_net1_net2,
                          machine_list=machines_net1_net2)
        machines_net3 = ["gw2", "m4"]
        create_hosts_file(net_scheme=self, domain_extension="srenet2", included=machines_net3,
                          machine_list=machines_net3)

        self.file("m1", "/root/secret", content=self.get_data().secret + "\n")

    @sre_state(user_allowed=False)
    def final(self):
        d, _ = self.cmd("m3", "date")
        set_sysctl(net_scheme=self, machine_name="m3",
                   sysctl_config={"net.ipv4.ip_default_ttl": self.get_data().default_ttl_m3})

    @sre_state(user_allowed=False)
    def save(self):
        pass

    @sre_state(user_allowed=False)
    def restore(self):
        self.cmd("m3", "date > /tmp/restore")



class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)

    def grade(self):
        super().grade()

        d = self.get_data()

        self.question_dummy(
            section=self.section(0),
            title=tr("Première partie"),
            description=tr("C'est la première partie"),
        )

        q1 = self.question_form(
            "Contenu du fichier /root/secret sur m1",
            section=self.section(1),
            description=
            "Copier le contenu du fichier `/root/secret` de `m1` ici:@@{secret:.+}@@",
            cheat_answers={"final": {"secret": d.secret}},
        )

        self.add_grade_element(
            title="/root/secret",
            grade=(2 if q1.get("secret") == d.secret else 0),
            max_grade=2,
            description=tr("Contenu du fichier /root/secret sur m1"),
        )

        q2 = self.question_text(
            "Une zone de texte",
            section=self.section(1),
            description="Entrer ici ce que vous voulez",
            cheat_answers={"final": "bla bla bla"},
        )

        # a multi-line free-text field: '+N' = N visible lines ('+' alone: the default height)
        self.question_form(
            "Commandes utilisées",
            section=self.section(1),
            description="Copier ici les commandes exécutées sur `m1` :@@{commands:+6}@@",
        )

        self.question_dummy(
            section=self.section(0),
            title=tr("Deuxième partie"),
            description=tr("C'est la deuxième partie"),
        )
        self.question_dummy(section=self.section(1), title="Changement du TTL par défaut",
                            description=f"Sur la machine `m3` changer le TTL par défaut pour les paquets émis à {d.default_ttl_m3}"
                            )

        ttl_m3, _ = self.test("m3", "cat /proc/sys/net/ipv4/ip_default_ttl")

        max_ttl_default_m3 = 3
        ttl_defaut_m3 = max_ttl_default_m3 if ttl_m3.strip() == str(d.default_ttl_m3) else 0
        self.add_grade_element(
            title="ttl_defaut_m3",
            grade=ttl_defaut_m3,
            max_grade=max_ttl_default_m3,
            description=tr("TTL par défaut sur m3"),
        )

        self.question_dummy(section=self.section(1), title="une question")
        self.question_dummy(section=self.section(1), title="une autre question")

        ipr_m1 = self.test("m1", "ip r")
        t2 = self.test("m2", "who", timeout=35)
        t3 = self.test("m3", "sleep 20", timeout=2)
        t4 = self.test("m3", "cat /etc/group", step=2)
        t5 = self.test("m3", "cat /etc/sudoers", step=3)
        t6 = self.test("m1", "dateaaaaa", allow_error=True)
