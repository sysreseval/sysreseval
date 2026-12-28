from typing import Dict, Tuple, Literal, List

import net_config
from SRE.lib_sre import (
    NetScheme0,
    Machine,
    Network,
    NetAdapter,
    Data0,
    Grade0,
    sre_state,
    make_tr,
    Flavor0, no_tr,
    instructor,
)
from SRE import params
from SRE.utils import error_quit
from ips import random_ipv4networks, random_ipv4s, random_ips_from_topology
from net_config import (
    set_net_config_entry,
    set_sysctl,
    NetConfigEntry,
    SysctlConfig,
    get_net_config_from_topology,
    get_ip_forward,
    set_persistent_net_config_entry,
    render_persistent_net_config_entry,
)
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv4Interface

from ping import eval_ping
from state_helpers import create_hosts_file

no_mark_on_self_grade = True
hide_potential_penalty_grades_in_self_grade = True
allow_self_grade = True
delay_between_self_grade = 30
export_kathara_project = True

allow_user_states = False

eval_interval_without_exam_mode = 60
eval_before_exit = True

record_sessions = False
# archive_dirs = ["/home/.resultats"]
save_record_interval_during_exams = 60

# Forwarding enabled on a machine that is not a router costs 1 point per machine, this many
# points at most for the whole lab.
forwarding_maximum_penalty = 3

# The default bridge network of Docker: `gw` is bridged on it (its default route toward the
# host, 172.17.0.1, goes through that interface), so no network of the lab may overlap it.
# `Data.generate()` refuses any set of addresses that does.
docker_network = IPv4Network("172.17.0.0/16")

# The pings of the grade must stay in the lab.  `gw` reaches the outside through that bridge (its
# default route, toward the host), and an address the lab draws may also be one of a real network
# of the site, which then answers a ping that left through it: seen on a pool host, a ping from an
# untouched gw to a drawn 192.168.217.70 answered by a host of the site (ttl 55), a point for
# nothing; a project with the default routes set and a route missing would leak the same way,
# through gw.  So on gw a network of the lab is looked up in the main table without its default
# route (`suppress_prefixlength 0`), and is unreachable otherwise: the routes of the lab (the
# connected one, those the student adds) are used as before, nothing addressed to the lab leaves
# through the outside interface, and `ip route` shows nothing new.  `initial()` sets the rules.
lab_rules_priority = 100


def lab_networks_stay_inside_cmd(networks) -> str:
    """The command that gives `gw` the two rules of each network of *networks*: the main table
    without its default route first, then unreachable."""
    commands = ["set -e"]
    for network in networks:
        commands.append(f"ip rule add to {network} table main suppress_prefixlength 0 priority {lab_rules_priority}")
        commands.append(f"ip rule add to {network} unreachable priority {lab_rules_priority + 1}")
    return "\n".join(commands)

default_language = "fr"
tr = make_tr(default_language)

title = tr("Routage statique", en="Static routing", de="Statisches Routing")
lab_version = "1.0"
shared_path = True

flavor_form_at_startup = True

# The machines depend on the flavor (6, 9 or 13 of them): the weight of the lab is the one of the
# large network, where `sre make-titles` would only see the default flavor (the small one).
lab_weight = 13


@dataclass(slots=True)
class Flavor(Flavor0):
    network_size: Literal["small", "medium", "large"] = "small"
    ip_choice: str = "random"
    shell: Literal["standard", "login"] = "standard"
    hosts: bool = True
    persistent: bool = True
    # "basic": the self-evaluation shows one line per machine (an error in its configuration or
    # not) in place of the graded items, which stay in the instructor's evaluation alone.
    self_evaluation: Literal["detailed", "basic"] = "detailed"

    form_size = (800, 680)  # width, height in pixels
    flavor_form = (
        "# "
        + title
        + "\n\n"
        + tr("**Taille du réseau :**\n", en="**Network size:**\n", de="""**Größe des Netzes:**
""")
        + tr(
            "@@{network_size:>Petit réseau>>>small|Moyen réseau>>>medium|Grand réseau>>>large}@@\n\n",
            en="@@{network_size:>Small network>>>small|Medium network>>>medium|Large network>>>large}@@\n\n",
            de="""@@{network_size:>Kleines Netz>>>small|Mittleres Netz>>>medium|Großes Netz>>>large}@@

""",
        )
        + tr("**Adresses IP :**\n", en="**IP addresses:**\n", de="""**IP-Adressen:**
""")
        + tr(
            "@@{ip_choice:>Aléatoires>>>random|Jeu 1>>>set1|Jeu 2>>>set2}@@\n\n",
            en="@@{ip_choice:>Random>>>random|Set 1>>>set1|Set 2>>>set2}@@\n\n",
            de="""@@{ip_choice:>Zufällig>>>random|Satz 1>>>set1|Satz 2>>>set2}@@

""",
        )
        + tr(
            "**Inclure la configuration persistante du réseaux sur certaines marchines:**\n",
            en="**Ask for persistent routing configuration on some machines:**\n",
            de="""**Persistente Netzwerkkonfiguration auf einigen Maschinen einbeziehen:**
""",
        )
        + tr(
            "@@{persistent:Demander la configuration persistante du réseau sur certaines machines>>>True|"
            "Ne pas demander de configuration persistante des machines>>>False}@@\n\n",
            en="@@{persistent:Ask for persistent routing configuration on some machines>>>True|"
            "Don't ask for persistent routing configuration>>>False}@@\n\n",
            de="""@@{persistent:Persistente Netzwerkkonfiguration auf einigen Maschinen verlangen>>>True|Keine persistente Konfiguration der Maschinen verlangen>>>False}@@

""",
        )
        + tr("**Démarrage des terminaux :**\n", en="**Start of terminals:**\n", de="""**Start der Terminals:**
""")
        + tr(
            "@@{shell:>Shell (/bin/bash)>>>shell|Login>>>login}@@\n\n",
            en="@@{shell:>Shell (/bin/bash)>>>shell|Login>>>login}@@\n\n",
            de="""@@{shell:>Shell (/bin/bash)>>>shell|Anmeldung (Login)>>>login}@@

""",
        )
        + tr("**Fichier /etc/hosts :**\n", en="**/etc/hosts file:**\n", de="""**Datei /etc/hosts:**
""")
        + tr(
            "@@{hosts:>Générer le fichier /etc/hosts>>>True|Ne pas générer le fichier /etc/hosts>>>False}@@\n\n",
            en="@@{hosts:>Populate /etc/hosts>>>True|Don't populate /etc/hosts>>>False}@@\n\n",
            de="""@@{hosts:>Datei /etc/hosts erzeugen>>>True|Datei /etc/hosts nicht erzeugen>>>False}@@

""",
        )
        + tr("**Auto-évaluation :**\n", en="**Self-evaluation:**\n", de="""**Selbstbewertung:**
""")
        + tr(
            "@@{self_evaluation:>Détaillée (une ligne par élément noté)>>>detailed|"
            "Simple (une ligne par machine : erreur ou non)>>>basic}@@\n\n",
            en="@@{self_evaluation:>Detailed (one line per graded item)>>>detailed|"
            "Basic (one line per machine: error or not)>>>basic}@@\n\n",
            de="""@@{self_evaluation:>Ausführlich (eine Zeile pro bewertetem Punkt)>>>detailed|Einfach (eine Zeile pro Maschine: Fehler oder nicht)>>>basic}@@

""",
        )
        + tr("@@{name::Démarrer le projet}@@", en="@@{name::Start project}@@", de="@@{name::Projekt starten}@@")
    )


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    pass

    @classmethod
    def compute_pre_generate(cls, flavor=None):
        if flavor is None:
            flavor = Flavor()
        match flavor.network_size:
            case "small":
                r_max = 2
                m_max = 2
            case "medium":
                r_max = 3
                m_max = 4
            case _:
                r_max = 4
                m_max = 7

        cls.routers = [f"r{i}" for i in range(1, r_max + 1)]
        cls.non_routers = [f"m{i}" for i in range(0, m_max + 1)]

        if flavor.persistent:
            cls.persistent_machines = ["m0", "r1"]
            if flavor.network_size != "small":
                cls.persistent_machines.append("r3")
            if flavor.network_size == "large":
                cls.persistent_machines.append("r4")
        else:
            cls.persistent_machines = []

        # machine_specs

        if flavor.shell == "login":
            # env -u HOME: login -p (util-linux 2.41, Debian 13) keeps the HOME=/root of the
            # exec of `sre connect` and would log the user in with that home
            shell = r"/usr/bin/env -u HOME /sbin/agetty -o '-p -- \u' --noclear - linux"
        else:
            shell = "/bin/bash"

        cls.machine_specs = {
            "gw": {"bridged": True, "shell": shell},
        }
        for m in cls.routers + cls.non_routers:
            if m in cls.persistent_machines:
                cls.machine_specs[m] = {"color": "lightgreen", "shell": shell}
            else:
                cls.machine_specs[m] = {"shell": shell}
        cls.routers.append("gw")

        # topology :

        topology = {
            "net0": ["gw", "m0", "r1", "r2"],
            "net1": ["r1", "m1"],
            "net2": ["r2", "m2"],
        }
        if flavor.network_size != "small":
            topology["net1"].append("r3")
            topology["net3"] = ["r3", "m3"]
            topology["net4"] = ["r2", "m4"]
        if flavor.network_size == "large":
            topology["net5"] = ["r1", "r4", "m5"]
            topology["net6"] = ["r4", "m6"]
            topology["net7"] = ["r3", "m7"]
        cls.topology = topology
        # a network of two machines (every machine of this lab is visible) is drawn as a cable
        cls.network_specs = {net: {"mode": "cable"} for net, machines in topology.items() if len(machines) == 2}

    @classmethod
    def generate(cls, flavor: Flavor = None):
        if flavor is None:
            flavor = Flavor()
        data = cls()

        if flavor.ip_choice == "random":
            # Generate disjoint /24 networks
            nets = random_ipv4networks(
                masks=[24] * len(data.topology.keys()),
                from_private_network=True,
                exclude=[docker_network, IPv4Network("10.0.0.0/16")],
            )
            for i in range(len(data.topology.keys())):
                setattr(data.nets, f"net{i}", nets[i])
            random_ips_from_topology(data, data.topology)
        else:
            # A fixed set holds the addresses of the large network, named like those of
            # random_ips_from_topology(): the smaller networks use a part of it.
            match flavor.ip_choice:
                case "set1":
                    ip_dict = {
                        "gw": IPv4Interface("172.31.128.183/24"),
                        "m0": IPv4Interface("172.31.128.254/24"),
                        "r1_net0": IPv4Interface("172.31.128.229/24"),
                        "r1_net1": IPv4Interface("192.168.182.42/24"),
                        "r1_net5": IPv4Interface("192.168.161.91/24"),
                        "r2_net0": IPv4Interface("172.31.128.195/24"),
                        "r2_net2": IPv4Interface("172.18.15.61/24"),
                        "r2_net4": IPv4Interface("172.30.4.167/24"),
                        "m1": IPv4Interface("192.168.182.214/24"),
                        "r3_net1": IPv4Interface("192.168.182.77/24"),
                        "r3_net3": IPv4Interface("192.168.236.21/24"),
                        "r3_net7": IPv4Interface("172.19.47.39/24"),
                        "m2": IPv4Interface("172.18.15.131/24"),
                        "m3": IPv4Interface("192.168.236.46/24"),
                        "m4": IPv4Interface("172.30.4.219/24"),
                        "r4_net5": IPv4Interface("192.168.161.159/24"),
                        "r4_net6": IPv4Interface("172.29.15.148/24"),
                        "m5": IPv4Interface("192.168.161.218/24"),
                        "m6": IPv4Interface("172.29.15.71/24"),
                        "m7": IPv4Interface("172.19.47.163/24"),
                    }
                case "set2":
                    ip_dict = {
                        "gw": IPv4Interface("10.118.56.97/24"),
                        "m0": IPv4Interface("10.118.56.12/24"),
                        "r1_net0": IPv4Interface("10.118.56.201/24"),
                        "r1_net1": IPv4Interface("192.168.74.129/24"),
                        "r1_net5": IPv4Interface("172.27.140.7/24"),
                        "r2_net0": IPv4Interface("10.118.56.143/24"),
                        "r2_net2": IPv4Interface("172.22.201.18/24"),
                        "r2_net4": IPv4Interface("192.168.19.222/24"),
                        "m1": IPv4Interface("192.168.74.33/24"),
                        "r3_net1": IPv4Interface("192.168.74.240/24"),
                        "r3_net3": IPv4Interface("10.203.9.66/24"),
                        "r3_net7": IPv4Interface("192.168.250.101/24"),
                        "m2": IPv4Interface("172.22.201.176/24"),
                        "m3": IPv4Interface("10.203.9.151/24"),
                        "m4": IPv4Interface("192.168.19.85/24"),
                        "r4_net5": IPv4Interface("172.27.140.190/24"),
                        "r4_net6": IPv4Interface("10.61.233.54/24"),
                        "m5": IPv4Interface("172.27.140.112/24"),
                        "m6": IPv4Interface("10.61.233.209/24"),
                        "m7": IPv4Interface("192.168.250.28/24"),
                    }
                case _:
                    error_quit("Invalid choice for ip_choice")
            machine_nets = {}
            for net_name, machines in data.topology.items():
                for m in machines:
                    machine_nets.setdefault(m, []).append(net_name)
            for net_name, machines in data.topology.items():
                for m in machines:
                    name = m if len(machine_nets[m]) == 1 else f"{m}_{net_name}"
                    setattr(data.ips, name, ip_dict[name])
                    setattr(data.nets, net_name, ip_dict[name].network)
        overlapping = {
            name: net for name, net in vars(data.nets).items() if net.overlaps(docker_network)
        }
        if overlapping:
            raise ValueError(
                f"networks overlapping the Docker bridge network {docker_network}: "
                + ", ".join(f"{name} = {net}" for name, net in overlapping.items())
            )
        return data


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    # @property
    # def _machine_specs(self):
    #     return self.data.machine_specs
    #
    # @property
    # def _topology(self):
    #     return self.data.topology

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)

        d = self.data

        self.net_config_final = get_net_config_from_topology(
            net_scheme=self, gateway="gw"
        )
        self.net_config_initial: net_config.NetConfig = dict()

        def _strip_routes(
            nc: net_config.NetConfigInterface,
        ) -> net_config.NetConfigInterface:
            if isinstance(nc, tuple):
                ips, _ = nc
                return (ips, [])
            return nc

        for m, nc_entry in self.net_config_final.items():
            self.net_config_initial[m] = [_strip_routes(nc) for nc in nc_entry]

        self.informations = no_tr("**") + title + no_tr("**") + tr("""

# Cours : le routage statique IPv4

## 1. Qu'est-ce que le routage ?

Le **routage** est la décision, prise paquet par paquet, du *prochain saut*
(*next-hop*) vers lequel envoyer un datagramme IP afin qu'il atteigne sa
destination. Chaque hôte (poste de travail, serveur ou routeur) prend cette
décision en consultant sa **table de routage**.

Un **routeur** est une machine qui *retransmet* les paquets qui ne lui sont pas
destinés (depuis une interface vers une autre). Un hôte ordinaire ne le fait
pas : s'il reçoit un paquet qui ne lui est pas adressé, il le détruit tout simplement.

## 2. La table de routage

La table de routage est une liste d'entrées de la forme :

```
<réseau de destination>   via   <next-hop>   dev <interface>   [metric N]
```

À l'arrivée d'un paquet à émettre, le noyau cherche l'entrée dont le préfixe
*correspond le plus précisément* à l'adresse de destination
(*longest prefix match*) :

1. s'il existe une route directe (le destinataire est sur un réseau auquel la
   machine est directement connectée), le paquet est envoyé en couche 2 (ARP +
   trame Ethernet) ;
2. sinon, il est transmis au *next-hop* indiqué par la route ;
3. si aucune entrée ne correspond, la **route par défaut** (`0.0.0.0/0`) est
   utilisée ;
4. à défaut, le paquet est rejeté avec une erreur *Network unreachable*.

Visualiser la table sous Linux :

```
ip route show
ip -4 route
```

## 3. Routes directes, indirectes, par défaut

- **Route directe** : créée automatiquement quand on configure une adresse IP
  sur une interface (ex. `192.168.10.0/24 dev eth0 scope link`).
- **Route indirecte** (ou *route statique*) : ajoutée à la main, elle indique
  comment joindre un réseau distant via un voisin déjà accessible directement.
- **Route par défaut** : route indirecte spéciale couvrant *tous* les réseaux
  non listés ailleurs (`0.0.0.0/0`). Indispensable pour atteindre Internet.

## 4. Le routage des paquets (*IP forwarding*)

Par défaut, le noyau Linux **ne retransmet pas** les paquets reçus qui ne lui
sont pas destinés. Pour transformer une machine en routeur, il faut activer
explicitement le *forwarding* :

```
# état courant
cat /proc/sys/net/ipv4/ip_forward
# activer (volatile)
sysctl -w net.ipv4.ip_forward=1
# ou
echo 1 > /proc/sys/net/ipv4/ip_forward
```

⚠️ Cette modification est **volatile** : elle est perdue au redémarrage. Pour
la rendre persistante, on l'écrit dans un fichier de `/etc/sysctl.d/` (Debian 13 ne lit
plus `/etc/sysctl.conf` au démarrage).

**Règle dans ce TP :** activer `ip_forward=1` *uniquement* sur les routeurs.
Une machine simple qui forwarde des paquets est une erreur de configuration
(et sera pénalisée).

## 5. Configurer les routes : la commande `ip route`

Ajouter une route indirecte :

```
ip route add <réseau>/<préfixe> via <next-hop> [dev <iface>]
```

Ajouter / remplacer la route par défaut :

```
ip route add default via <ip-du-routeur>
ip route replace default via <ip-du-routeur>
```

Supprimer une route :

```
ip route del <réseau>/<préfixe>
```

**Le *next-hop* doit toujours être une adresse située sur un réseau auquel
la machine est directement connectée**, sinon le noyau refuse la route
(*nexthop has invalid gateway*).

## 6. Configuration persistante (Debian / Ubuntu)

Les commandes `ip` ne survivent pas au redémarrage. Sur les machines marquées
en **vert** sur le schéma, la configuration doit être *pérenne*, c'est-à-dire
écrite dans `/etc/network/interfaces` (ou un fichier de
`/etc/network/interfaces.d/`).

Exemple typique :

```
auto eth0
iface eth0 inet static
    address 192.168.10.2/24
    gateway 192.168.10.1
    up   ip route add 10.0.0.0/8 via 192.168.10.254
    down ip route del 10.0.0.0/8 via 192.168.10.254
```

- `gateway` exprime la route par défaut ;
- les lignes `up` / `down` exécutent des commandes au montage / démontage de
  l'interface (utilisées ici pour les routes indirectes).

Alternative moderne : `post-up` / `pre-down`, ou un fichier dédié
`/etc/network/interfaces.d/eth0`.

## 7. Le principe du chemin le plus court

Quand plusieurs chemins existent vers la même destination, **on choisit
toujours celui qui traverse le moins de routeurs** (*hop count* minimal). Sur
ce TP, ce critère est suffisant : il n'y a pas de pondération de liens.

Méthode de travail conseillée :

1. dessiner le graphe des routeurs ;
2. pour chaque routeur, lister les réseaux *non directement connectés* ;
3. pour chacun, choisir le voisin par lequel le nombre de sauts est minimal ;
4. écrire la commande `ip route add` correspondante.

Sur les hôtes terminaux (non routeurs), il suffit en général d'une route par
défaut pointant vers leur routeur local.

## 8. Outils de diagnostic

| Besoin                          | Commande                          |
|---------------------------------|-----------------------------------|
| Voir les interfaces et IP       | `ip -4 addr` (ou `ip a`)          |
| Voir les routes                 | `ip route`                        |
| Voir le cache ARP               | `ip neigh`                        |
| Tester la connectivité L3       | `ping -c2 <ip>`                   |
| Tracer le chemin                | `traceroute <ip>` / `tracepath`   |
| État de l'IP forwarding         | `sysctl net.ipv4.ip_forward`      |

Si un `ping` échoue :

- `Network is unreachable` → il manque une route sur l'**émetteur** ;
- `Destination Host Unreachable` → ARP échoue (problème L2 ou IP voisin) ;
- pas de réponse mais aucune erreur → la route *aller* est correcte mais la
  route *retour* manque côté destinataire (penser au routage *symétrique* !).

## 9. Erreurs fréquentes

- Oublier d'activer `ip_forward` sur un routeur.
- L'activer sur un hôte non routeur (pénalité dans ce TP).
- Mettre un *next-hop* qui n'est pas un voisin direct.
- Confondre `address 192.168.10.2/24` (CIDR) et l'ancienne syntaxe
  `address 192.168.10.2 / netmask 255.255.255.0`.
- Configurer la route en volatile mais oublier la version persistante (ou
  l'inverse).
- Choisir un chemin qui n'est pas le plus court.

## 10. Mémo des objectifs de ce TP

1. Activer le routage IPv4 sur **tous les routeurs**, et seulement sur eux.
2. Configurer sur chaque machine **les routes nécessaires** pour que toutes
   les machines se *pinguent* mutuellement.
3. Configurer la **route par défaut** sur toutes les machines vers le routeur
   `gw` (notée *Internet* sur le schéma).
4. Faire en sorte que les paquets empruntent toujours le **chemin le plus
   court**.
5. Sur les machines en vert, rendre toute cette configuration **persistante**
   via `/etc/network/interfaces`.
""")

    @sre_state(user_allowed=False)
    def initial(self):
        for m in self.get_machine_names():
            # Kathara start all machines with a ro /proc/sys.
            net_config.remount_proc_sys(net_scheme=self, machine_name=m)
            set_net_config_entry(
                net_scheme=self, machine_name=m, nc_entry=self.net_config_initial[m]
            )

            # Kathara has all the containers start with ip_forward=1...
            net_config.set_ip_forward(net_scheme=self, machine_name=m, ip_forward=False)

        # what is addressed to the lab never leaves it through gw (see lab_networks_stay_inside_cmd)
        self.cmd("gw", lab_networks_stay_inside_cmd(
            network for _name, network in sorted(vars(self.data.nets).items())))

        if self.data.flavor.hosts:
            create_hosts_file(net_scheme=self, domain_extension="srenet")

        if self.data.flavor.shell == "login":
            for m in self.get_machine_names():
                self.idempotent_append_to_file(
                    m,
                    filename="/etc/issue",
                    content="\nto log in, use admin (password: admin) or root (password: root)\n\n",
                )

    @sre_state(user_allowed=False)
    def final(self):
        for m in self.get_machine_names():
            set_net_config_entry(
                net_scheme=self, machine_name=m, nc_entry=self.net_config_final[m]
            )
            net_config.set_ip_forward(
                net_scheme=self, machine_name=m, ip_forward=(m in self.data.routers)
            )

        for m in self.data.persistent_machines:
            set_persistent_net_config_entry(
                net_scheme=self, machine_name=m, nc_entry=self.net_config_final[m]
            )


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)

    def _solution_routers(self) -> List[str]:
        """Routers of the lab, gw first."""
        return ["gw"] + [m for m in self.get_data().routers if m != "gw"]

    def _routed_destinations(self, m: str) -> List[Tuple[str, IPv4Interface]]:
        """``(machine, address)`` of the other accessible machines *m* can only reach through a
        router: the address `eval_ping()` pings (the first address of the first static interface
        of `net_config_final`) when it is on none of the networks *m* is connected to.  The
        machines of a shared network answer without any route: pinging them grades nothing."""
        net_config_final = self.net_scheme.net_config_final
        local_nets = {ip.network for nc in net_config_final[m] if isinstance(nc, tuple) for ip in nc[0]}
        routed = []
        for m_dest in self.net_scheme.get_accessible_machine_names():
            if m_dest == m:
                continue
            first = net_config_final[m_dest][0]
            if not isinstance(first, tuple) or not first[0]:
                continue
            addr = first[0][0]
            if not any(addr.ip in net for net in local_nets):
                routed.append((m_dest, addr))
        return routed

    def _solution_route_commands(self) -> str:
        """`ip route add` commands of the solution, machine by machine: the routes the `final`
        state adds, each one followed by the same route written with names as a comment."""
        data = self.get_data()
        net_config_final = self.net_scheme.net_config_final
        default = IPv4Network("0.0.0.0/0")
        net_names = {getattr(data.nets, name): name for name in self.net_scheme.get_topology()}
        owners = {
            ip.ip: m
            for m, nc_entry in net_config_final.items()
            for nc in nc_entry if isinstance(nc, tuple)
            for ip in nc[0]
        }
        solution = []  # (machine, [(command, comment), ...])
        for m in self._solution_routers() + data.non_routers:
            routes = [route for nc in net_config_final[m] if isinstance(nc, tuple) for route in nc[1]]
            commands = []
            for net, via in sorted(routes, key=lambda route: route[0] != default):
                if net != default:
                    commands.append((f"ip route add {net} via {via}", f"{net_names[net]} via {owners[via]}"))
                elif m != "gw":  # gw keeps the default route Docker gave it
                    commands.append((f"ip route add default via {via}", f"default via {owners[via]}"))
            solution.append((m, commands))
        width = max(len(command) for _, commands in solution for command, _ in commands)
        lines = []
        for m, commands in solution:
            lines.append(f"# {m}")
            lines += [f"{command:<{width}}  # {comment}" for command, comment in commands]
        return "\n".join(lines)

    def _solution_persistent_files(self) -> str:
        """Markdown showing /etc/network/interfaces of every persistent machine, as the `final`
        state writes it."""
        net_config_final = self.net_scheme.net_config_final
        return "\n\n".join(
            f"**{m}**\n\n```\n{render_persistent_net_config_entry(net_config_final[m], m).strip()}\n```"
            for m in self.get_data().persistent_machines
        )

    def grade(self):
        super().grade()

        self.question_dummy(
            section=self.section(0),
            title=tr("Routage des paquets"),
            hash="8c673e13ff27a5d4138539ca86fb8efce7ecb07ad988d2abe2d7f84994d4c066",
            description=tr("Autoriser le routage des paquets ipv4 pour les routeurs (et uniquement pour eux).")
            + instructor(tr("""

**Solution.** Sur chaque routeur ({routers}) :

```
sysctl -w net.ipv4.ip_forward=1
```

- Équivalent : `echo 1 > /proc/sys/net/ipv4/ip_forward`.
- Rien à faire sur les autres machines ({non_routers}) : `ip_forward` y vaut déjà 0 et doit le rester
  (1 point de pénalité par machine où il est activé, {forwarding_maximum_penalty} au plus).
- Vérification : `sysctl net.ipv4.ip_forward` affiche 1 sur les routeurs, 0 ailleurs.
- Seule la valeur courante est évaluée : la rendre persistante (`net.ipv4.ip_forward=1` dans
  un fichier de `/etc/sysctl.d/`) n'est pas noté.
""").format(routers=", ".join(self._solution_routers()), non_routers=", ".join(self.get_data().non_routers),
           forwarding_maximum_penalty=forwarding_maximum_penalty)),
        )

        if len(self.get_data().persistent_machines) > 0:
            description_persistent = tr("""
    
De plus, pour les machines **{_arg0}** (en vert sur le schéma), la configuration sera
*persistante* 
, c'est-à-dire que le fichier /etc/network/interfaces (ou des fichiers dans /etc/network/interfaces.d/)
seront configurées.
""").format(_arg0=", ".join(self.get_data().persistent_machines))
            solution_persistent = tr("""
Configuration persistante (machines en vert) : fichier `/etc/network/interfaces`, avec les mêmes routes
et la route par défaut dans `gateway`.

{files}

- `up` convient comme `post-up` ; `ip route add default via …` y est en revanche compté comme une erreur
  de syntaxe : utiliser `gateway` (ou `0.0.0.0/0`).
- Un fichier de `/etc/network/interfaces.d/` n'est lu que si `/etc/network/interfaces` contient la ligne
  `source /etc/network/interfaces.d/*`.
- Seul le contenu des fichiers est évalué, pas son application : les commandes ci-dessus restent
  nécessaires.
""").format(files=self._solution_persistent_files())
        else:
            description_persistent = ""
            solution_persistent = ""

        self.question_dummy(
            section=self.section(0),
            title=tr("Configuration des routes indirectes"),
            hash="300d1d382b55b67ebff473cfad8d4c3e220fd474b73a4b0b3bfc1a1f2f8c50a5",
            description=tr("""
Configurer le routage statique de toutes les machines afin que :

- Les machines soient toutes accessibles les unes par les autres ;
- La route par défaut soit configurée sur toutes les machines (vers le routeur noté *Internet* sur le schéma) ;
- Les paquets suivent toujours le ***chemin le plus court*** pour aller d'une machine à une autre
""")
            + description_persistent
            + instructor(tr("""
**Solution.** Sur chaque machine :

- une route par défaut vers le voisin situé sur le plus court chemin vers `gw` (rien à ajouter sur `gw` :
  sa route par défaut vers l'hôte existe déjà et n'est pas évaluée) ;
- une route pour chaque réseau distant dont le plus court chemin ne passe pas par ce voisin. Les autres
  réseaux sont couverts par la route par défaut : une route en trop, même redondante, est comptée comme
  fausse.

Configuration volatile (en commentaire, la même route écrite avec les noms) :

```
{commands}
```

Vérification : `ip route` sur chaque machine, puis `ping` et `traceroute` entre machines éloignées.
""").format(commands=self._solution_route_commands())
                         + solution_persistent
                         + tr("""
L'état `final` (onglet *Appliquer une configuration*) applique toute cette solution, routage des paquets
compris.
""")),
        )

        # The "basic" self-evaluation (Flavor.self_evaluation): the graded items below go to the
        # instructor's evaluation alone, and the self-evaluation gets one line per machine instead,
        # OK when every item of that machine's own configuration has its maximum.  The pings are left
        # out: a ping from a machine also fails for a fault of a router on its way.
        basic = getattr(self.get_data().flavor, "self_evaluation", "detailed") == "basic"
        detail_scope = params.EXO_EVAL_SCOPE if basic else params.BOTH_EVAL_SCOPE
        machine_ok = {m: True for m in self.net_scheme.get_accessible_machine_names()}

        def add_config_element(m, **element):
            """A graded item of the configuration of *m*: below its maximum, *m* has an error."""
            self.add_grade_element(scope=detail_scope, **element)
            if element["grade"] < element["max_grade"]:
                machine_ok[m] = False

        forward_penalty = 0
        for m in self.net_scheme.get_accessible_machine_names():
            f = get_ip_forward(self, machine_name=m)
            # we add 1 for routers well set and -1 for non routers set as routers
            # (-forwarding_maximum_penalty at most for the whole lab)...
            if m in self.get_data().routers:
                max_grade = 1
                grade = int(f) * max_grade
                add_config_element(
                    m,
                    title=no_tr("ip_forward_{m}").format(m=m),
                    grade=grade,
                    max_grade=max_grade,
                    description=tr(
                        "routage des paquets pour {m}").format(m=m),
                )
            else:
                max_grade = 0
                grade = -int(f and forward_penalty > -forwarding_maximum_penalty)
                forward_penalty += grade
                self.add_grade_element(
                    title=no_tr("ip_forward_{m}").format(m=m),
                    grade=grade,
                    max_grade=max_grade,
                    description=tr(
                        "pénalité pour routage des paquets sur {m}").format(m=m),
                    scope=detail_scope,
                )
                if f:  # an error even beyond the maximum penalty, where the item above is 0 / 0
                    machine_ok[m] = False

        pings = {}
        for m in self.net_scheme.get_accessible_machine_names():
            res = net_config.eval_net_config(
                grade=self, machine_name=m, expected=self.net_scheme.net_config_final[m]
            )
            # self.add_grade_element(
            #     title=f"config_volatile_de_{m}_ip", max_grade=res.ips_expected,
            #     description=f"Config volatile de {m} - adresse(s) IP",
            #     grade=res.ips)
            if res.default_route_expected > 0 and m != "gw":
                add_config_element(
                    m,
                    title=tr("config_volatile_de_{m}_route_par_defaut").format(m=m),
                    max_grade=1,
                    description=tr("Config volatile de {m} - route par défaut").format(m=m),
                    grade=res.default_route,
                )
            if res.other_routes_expected > 0:
                add_config_element(
                    m,
                    title=tr("config_volatile_de_{m}_ip_autres_routes_statiques").format(m=m),
                    max_grade=res.other_routes_expected,
                    description=tr("Config volatile de {m} - autres routes statiques").format(m=m),
                    grade=max(0, res.other_routes - res.wrong_routes),
                )

            # Only the destinations behind a router are pinged: the machines of a shared network
            # answer without any route, so they would grade routing that was never configured.
            routed = self._routed_destinations(m)
            nb_pings = 0

            for m_dest, addr in routed:
                pings[m, m_dest] = eval_ping(
                    grade=self,
                    src=m,
                    dest=addr.ip,
                    net_config=self.net_scheme.net_config_final,
                    allow_error=True,  # unreachable until the routes are set: not a test error
                )
                if self.net_scheme.debug_project:
                    self.add_grade_element(
                        title=no_tr("pings_{m}_{m_dest}").format(m=m, m_dest=m_dest),
                        max_grade=1,
                        description=tr("DEBUG: ping depuis {m} vers {m_dest}").format(m=m, m_dest=m_dest),
                        grade=int(pings[m, m_dest]),
                        scope=detail_scope,
                    )

                nb_pings += int(pings[m, m_dest])

            if routed:
                self.add_grade_element(
                    title=no_tr("pings_{m}").format(m=m),
                    max_grade=1,
                    description=tr("ping depuis {m}").format(m=m),
                    grade=nb_pings / len(routed),
                    scope=detail_scope,
                )

            if m in self.get_data().persistent_machines:
                netconfig_persistant, erreurs = (
                    net_config.get_persistent_net_config_entry(
                        grade=self, machine_name=m
                    )
                )
                res_statique = net_config.eval_net_config(
                    grade=self,
                    current=netconfig_persistant,
                    expected=self.net_scheme.net_config_final[m],
                )
                note_statique_autres_routes = max(
                    0, res_statique.other_routes - res_statique.wrong_routes
                )
                note_totale_config_statique = (
                    res_statique.ips
                    + res_statique.default_route
                    + note_statique_autres_routes
                )
                # self.add_grade_element(
                #     title=f"config_perenne_de_{m}_ip", max_grade=res_statique.ips_expected,
                #     description=f"Config pérenne de {m} - adresse(s) IP",
                #     grade=res_statique.ips)
                if res_statique.default_route_expected > 0:
                    add_config_element(
                        m,
                        title=tr("config_perenne_de_{m}_route_par_defaut").format(m=m),
                        max_grade=res_statique.default_route_expected,
                        description=tr("Config pérenne de {m} - route par défaut").format(m=m),
                        grade=res_statique.default_route,
                    )
                if res_statique.other_routes_expected > 0:
                    add_config_element(
                        m,
                        title=tr("config_perenne_de_{m}_autres_routes_statiques").format(m=m),
                        max_grade=res_statique.other_routes_expected,
                        description=tr("Config pérenne de {m} - autres routes statiques").format(m=m),
                        grade=note_statique_autres_routes,
                    )
                add_config_element(
                    m,
                    title=tr("config_perenne_de_{m}_erreurs").format(m=m),
                    max_grade=0,
                    description=tr("Config pérenne de {m} - malus des erreurs de syntaxe").format(m=m),
                    grade=-min(erreurs, note_totale_config_statique),
                )

        if basic:
            for m in self.net_scheme.get_accessible_machine_names():
                self.add_grade_element(
                    title=no_tr("configuration_{m}").format(m=m),
                    max_grade=1,
                    description=tr("Configuration de {m}").format(m=m),
                    grade=int(machine_ok[m]),
                    scope=params.SELF_EVAL_SCOPE,
                )


_TRANSLATIONS = {
    'en': {
        """

# Cours : le routage statique IPv4

## 1. Qu'est-ce que le routage ?

Le **routage** est la décision, prise paquet par paquet, du *prochain saut*
(*next-hop*) vers lequel envoyer un datagramme IP afin qu'il atteigne sa
destination. Chaque hôte (poste de travail, serveur ou routeur) prend cette
décision en consultant sa **table de routage**.

Un **routeur** est une machine qui *retransmet* les paquets qui ne lui sont pas
destinés (depuis une interface vers une autre). Un hôte ordinaire ne le fait
pas : s'il reçoit un paquet qui ne lui est pas adressé, il le détruit tout simplement.

## 2. La table de routage

La table de routage est une liste d'entrées de la forme :

```
<réseau de destination>   via   <next-hop>   dev <interface>   [metric N]
```

À l'arrivée d'un paquet à émettre, le noyau cherche l'entrée dont le préfixe
*correspond le plus précisément* à l'adresse de destination
(*longest prefix match*) :

1. s'il existe une route directe (le destinataire est sur un réseau auquel la
   machine est directement connectée), le paquet est envoyé en couche 2 (ARP +
   trame Ethernet) ;
2. sinon, il est transmis au *next-hop* indiqué par la route ;
3. si aucune entrée ne correspond, la **route par défaut** (`0.0.0.0/0`) est
   utilisée ;
4. à défaut, le paquet est rejeté avec une erreur *Network unreachable*.

Visualiser la table sous Linux :

```
ip route show
ip -4 route
```

## 3. Routes directes, indirectes, par défaut

- **Route directe** : créée automatiquement quand on configure une adresse IP
  sur une interface (ex. `192.168.10.0/24 dev eth0 scope link`).
- **Route indirecte** (ou *route statique*) : ajoutée à la main, elle indique
  comment joindre un réseau distant via un voisin déjà accessible directement.
- **Route par défaut** : route indirecte spéciale couvrant *tous* les réseaux
  non listés ailleurs (`0.0.0.0/0`). Indispensable pour atteindre Internet.

## 4. Le routage des paquets (*IP forwarding*)

Par défaut, le noyau Linux **ne retransmet pas** les paquets reçus qui ne lui
sont pas destinés. Pour transformer une machine en routeur, il faut activer
explicitement le *forwarding* :

```
# état courant
cat /proc/sys/net/ipv4/ip_forward
# activer (volatile)
sysctl -w net.ipv4.ip_forward=1
# ou
echo 1 > /proc/sys/net/ipv4/ip_forward
```

⚠️ Cette modification est **volatile** : elle est perdue au redémarrage. Pour
la rendre persistante, on l'écrit dans un fichier de `/etc/sysctl.d/` (Debian 13 ne lit
plus `/etc/sysctl.conf` au démarrage).

**Règle dans ce TP :** activer `ip_forward=1` *uniquement* sur les routeurs.
Une machine simple qui forwarde des paquets est une erreur de configuration
(et sera pénalisée).

## 5. Configurer les routes : la commande `ip route`

Ajouter une route indirecte :

```
ip route add <réseau>/<préfixe> via <next-hop> [dev <iface>]
```

Ajouter / remplacer la route par défaut :

```
ip route add default via <ip-du-routeur>
ip route replace default via <ip-du-routeur>
```

Supprimer une route :

```
ip route del <réseau>/<préfixe>
```

**Le *next-hop* doit toujours être une adresse située sur un réseau auquel
la machine est directement connectée**, sinon le noyau refuse la route
(*nexthop has invalid gateway*).

## 6. Configuration persistante (Debian / Ubuntu)

Les commandes `ip` ne survivent pas au redémarrage. Sur les machines marquées
en **vert** sur le schéma, la configuration doit être *pérenne*, c'est-à-dire
écrite dans `/etc/network/interfaces` (ou un fichier de
`/etc/network/interfaces.d/`).

Exemple typique :

```
auto eth0
iface eth0 inet static
    address 192.168.10.2/24
    gateway 192.168.10.1
    up   ip route add 10.0.0.0/8 via 192.168.10.254
    down ip route del 10.0.0.0/8 via 192.168.10.254
```

- `gateway` exprime la route par défaut ;
- les lignes `up` / `down` exécutent des commandes au montage / démontage de
  l'interface (utilisées ici pour les routes indirectes).

Alternative moderne : `post-up` / `pre-down`, ou un fichier dédié
`/etc/network/interfaces.d/eth0`.

## 7. Le principe du chemin le plus court

Quand plusieurs chemins existent vers la même destination, **on choisit
toujours celui qui traverse le moins de routeurs** (*hop count* minimal). Sur
ce TP, ce critère est suffisant : il n'y a pas de pondération de liens.

Méthode de travail conseillée :

1. dessiner le graphe des routeurs ;
2. pour chaque routeur, lister les réseaux *non directement connectés* ;
3. pour chacun, choisir le voisin par lequel le nombre de sauts est minimal ;
4. écrire la commande `ip route add` correspondante.

Sur les hôtes terminaux (non routeurs), il suffit en général d'une route par
défaut pointant vers leur routeur local.

## 8. Outils de diagnostic

| Besoin                          | Commande                          |
|---------------------------------|-----------------------------------|
| Voir les interfaces et IP       | `ip -4 addr` (ou `ip a`)          |
| Voir les routes                 | `ip route`                        |
| Voir le cache ARP               | `ip neigh`                        |
| Tester la connectivité L3       | `ping -c2 <ip>`                   |
| Tracer le chemin                | `traceroute <ip>` / `tracepath`   |
| État de l'IP forwarding         | `sysctl net.ipv4.ip_forward`      |

Si un `ping` échoue :

- `Network is unreachable` → il manque une route sur l'**émetteur** ;
- `Destination Host Unreachable` → ARP échoue (problème L2 ou IP voisin) ;
- pas de réponse mais aucune erreur → la route *aller* est correcte mais la
  route *retour* manque côté destinataire (penser au routage *symétrique* !).

## 9. Erreurs fréquentes

- Oublier d'activer `ip_forward` sur un routeur.
- L'activer sur un hôte non routeur (pénalité dans ce TP).
- Mettre un *next-hop* qui n'est pas un voisin direct.
- Confondre `address 192.168.10.2/24` (CIDR) et l'ancienne syntaxe
  `address 192.168.10.2 / netmask 255.255.255.0`.
- Configurer la route en volatile mais oublier la version persistante (ou
  l'inverse).
- Choisir un chemin qui n'est pas le plus court.

## 10. Mémo des objectifs de ce TP

1. Activer le routage IPv4 sur **tous les routeurs**, et seulement sur eux.
2. Configurer sur chaque machine **les routes nécessaires** pour que toutes
   les machines se *pinguent* mutuellement.
3. Configurer la **route par défaut** sur toutes les machines vers le routeur
   `gw` (notée *Internet* sur le schéma).
4. Faire en sorte que les paquets empruntent toujours le **chemin le plus
   court**.
5. Sur les machines en vert, rendre toute cette configuration **persistante**
   via `/etc/network/interfaces`.
""": """

# Course: IPv4 static routing

## 1. What is routing?

**Routing** is the packet-by-packet decision of which *next-hop* to send an
IP datagram to so that it reaches its destination. Every host (workstation,
server, or router) makes this decision by consulting its **routing table**.

A **router** is a machine that *forwards* packets not addressed to it
(from one interface to another). An ordinary host does not: if it receives
a packet that is not addressed to it, it simply drops it.

## 2. The routing table

The routing table is a list of entries of the form:

```
<destination network>   via   <next-hop>   dev <interface>   [metric N]
```

When a packet arrives for transmission, the kernel looks for the entry
whose prefix *most precisely matches* the destination address
(*longest prefix match*):

1. if a direct route exists (the recipient is on a network to which the
   machine is directly connected), the packet is sent at Layer 2 (ARP +
   Ethernet frame);
2. otherwise, it is forwarded to the *next-hop* indicated by the route;
3. if no entry matches, the **default route** (`0.0.0.0/0`) is used;
4. failing that, the packet is rejected with a *Network unreachable* error.

View the table on Linux:

```
ip route show
ip -4 route
```

## 3. Direct, indirect, and default routes

- **Direct route**: created automatically when an IP address is configured
  on an interface (e.g. `192.168.10.0/24 dev eth0 scope link`).
- **Indirect route** (or *static route*): added by hand, indicates how to
  reach a remote network via a neighbor that is already directly reachable.
- **Default route**: a special indirect route covering *all* networks not
  listed elsewhere (`0.0.0.0/0`). Required to reach the Internet.

## 4. Packet forwarding (*IP forwarding*)

By default, the Linux kernel **does not** forward received packets that are
not addressed to it. To turn a machine into a router, forwarding must be
explicitly enabled:

```
# current state
cat /proc/sys/net/ipv4/ip_forward
# enable (volatile)
sysctl -w net.ipv4.ip_forward=1
# or
echo 1 > /proc/sys/net/ipv4/ip_forward
```

⚠️ This change is **volatile**: it is lost on reboot. To make it
persistent, write it in a file of `/etc/sysctl.d/` (Debian 13 no longer reads
`/etc/sysctl.conf` at boot).

**Rule for this lab:** enable `ip_forward=1` *only* on routers. A
non-router machine forwarding packets is a configuration error (and will
be penalized).

## 5. Configuring routes: the `ip route` command

Add an indirect route:

```
ip route add <network>/<prefix> via <next-hop> [dev <iface>]
```

Add / replace the default route:

```
ip route add default via <router-ip>
ip route replace default via <router-ip>
```

Delete a route:

```
ip route del <network>/<prefix>
```

**The *next-hop* must always be an address on a network to which the
machine is directly connected**, otherwise the kernel refuses the route
(*nexthop has invalid gateway*).

## 6. Persistent configuration (Debian / Ubuntu)

`ip` commands do not survive a reboot. On machines marked in **green** on
the diagram, the configuration must be *persistent*, i.e. written in
`/etc/network/interfaces` (or a file in `/etc/network/interfaces.d/`).

Typical example:

```
auto eth0
iface eth0 inet static
    address 192.168.10.2/24
    gateway 192.168.10.1
    up   ip route add 10.0.0.0/8 via 192.168.10.254
    down ip route del 10.0.0.0/8 via 192.168.10.254
```

- `gateway` expresses the default route;
- `up` / `down` lines execute commands when the interface is brought up /
  down (used here for indirect routes).

Modern alternative: `post-up` / `pre-down`, or a dedicated file
`/etc/network/interfaces.d/eth0`.

## 7. The shortest-path principle

When several paths exist to the same destination, **always pick the one
that crosses the fewest routers** (minimum *hop count*). In this lab, that
criterion is sufficient: there is no link weighting.

Recommended working method:

1. draw the router graph;
2. for each router, list the networks *not directly connected*;
3. for each, choose the neighbor through which the number of hops is
   minimal;
4. write the corresponding `ip route add` command.

On terminal hosts (non-routers), a default route pointing to their local
router is usually sufficient.

## 8. Diagnostic tools

| Need                            | Command                           |
|---------------------------------|-----------------------------------|
| View interfaces and IPs         | `ip -4 addr` (or `ip a`)          |
| View routes                     | `ip route`                        |
| View ARP cache                  | `ip neigh`                        |
| Test L3 connectivity            | `ping -c2 <ip>`                   |
| Trace the path                  | `traceroute <ip>` / `tracepath`   |
| IP forwarding status            | `sysctl net.ipv4.ip_forward`      |

If a `ping` fails:

- `Network is unreachable` → a route is missing on the **sender**;
- `Destination Host Unreachable` → ARP fails (Layer 2 or neighbor IP
  problem);
- no response but no error → the *outbound* route is correct but the
  *return* route is missing on the destination side (remember *symmetric*
  routing!).

## 9. Common mistakes

- Forgetting to enable `ip_forward` on a router.
- Enabling it on a non-router host (penalty in this lab).
- Setting a *next-hop* that is not a direct neighbor.
- Confusing `address 192.168.10.2/24` (CIDR) with the old syntax
  `address 192.168.10.2 / netmask 255.255.255.0`.
- Configuring the volatile route but forgetting the persistent version (or
  vice versa).
- Choosing a path that is not the shortest.

## 10. Lab objectives summary

1. Enable IPv4 routing on **all routers**, and only on them.
2. Configure on each machine **the necessary routes** so that every
   machine can *ping* every other one.
3. Configure the **default route** on all machines toward the `gw` router
   (marked *Internet* on the diagram).
4. Ensure that packets always take the **shortest path**.
5. On the green machines, make all this configuration **persistent** via
   `/etc/network/interfaces`.
""",
        """

**Solution.** Sur chaque routeur ({routers}) :

```
sysctl -w net.ipv4.ip_forward=1
```

- Équivalent : `echo 1 > /proc/sys/net/ipv4/ip_forward`.
- Rien à faire sur les autres machines ({non_routers}) : `ip_forward` y vaut déjà 0 et doit le rester
  (1 point de pénalité par machine où il est activé, {forwarding_maximum_penalty} au plus).
- Vérification : `sysctl net.ipv4.ip_forward` affiche 1 sur les routeurs, 0 ailleurs.
- Seule la valeur courante est évaluée : la rendre persistante (`net.ipv4.ip_forward=1` dans
  un fichier de `/etc/sysctl.d/`) n'est pas noté.
""": """

**Solution.** On each router ({routers}):

```
sysctl -w net.ipv4.ip_forward=1
```

- Equivalent: `echo 1 > /proc/sys/net/ipv4/ip_forward`.
- Nothing to do on the other machines ({non_routers}): `ip_forward` is already 0 there and must stay so
  (1 penalty point per machine where it is enabled, {forwarding_maximum_penalty} at most).
- Check: `sysctl net.ipv4.ip_forward` prints 1 on the routers, 0 elsewhere.
- Only the current value is graded: making it persistent (`net.ipv4.ip_forward=1` in
  a file of `/etc/sysctl.d/`) is not graded.
""",
        """
    
De plus, pour les machines **{_arg0}** (en vert sur le schéma), la configuration sera
*persistante* 
, c'est-à-dire que le fichier /etc/network/interfaces (ou des fichiers dans /etc/network/interfaces.d/)
seront configurées.
""": """

In addition, for the **{_arg0}** machines (shown in green on the diagram),
the configuration will be *persistent*, i.e. the `/etc/network/interfaces`
file (or files in `/etc/network/interfaces.d/`) will be configured.
""",
        """
Configuration persistante (machines en vert) : fichier `/etc/network/interfaces`, avec les mêmes routes
et la route par défaut dans `gateway`.

{files}

- `up` convient comme `post-up` ; `ip route add default via …` y est en revanche compté comme une erreur
  de syntaxe : utiliser `gateway` (ou `0.0.0.0/0`).
- Un fichier de `/etc/network/interfaces.d/` n'est lu que si `/etc/network/interfaces` contient la ligne
  `source /etc/network/interfaces.d/*`.
- Seul le contenu des fichiers est évalué, pas son application : les commandes ci-dessus restent
  nécessaires.
""": """
Persistent configuration (green machines): file `/etc/network/interfaces`, with the same routes
and the default route in `gateway`.

{files}

- `up` works as well as `post-up`; `ip route add default via …` there is counted as a syntax error,
  however: use `gateway` (or `0.0.0.0/0`).
- A file of `/etc/network/interfaces.d/` is read only if `/etc/network/interfaces` holds the line
  `source /etc/network/interfaces.d/*`.
- Only the content of the files is graded, not whether it is applied: the commands above are still
  needed.
""",
        """
Configurer le routage statique de toutes les machines afin que :

- Les machines soient toutes accessibles les unes par les autres ;
- La route par défaut soit configurée sur toutes les machines (vers le routeur noté *Internet* sur le schéma) ;
- Les paquets suivent toujours le ***chemin le plus court*** pour aller d'une machine à une autre
""": """
Configure static routing on all machines so that:

- every machine is reachable from every other;
- the default route is configured on all machines (toward the router
  marked *Internet* on the diagram);
- packets always follow the ***shortest path*** from one machine to another.
""",
        """
**Solution.** Sur chaque machine :

- une route par défaut vers le voisin situé sur le plus court chemin vers `gw` (rien à ajouter sur `gw` :
  sa route par défaut vers l'hôte existe déjà et n'est pas évaluée) ;
- une route pour chaque réseau distant dont le plus court chemin ne passe pas par ce voisin. Les autres
  réseaux sont couverts par la route par défaut : une route en trop, même redondante, est comptée comme
  fausse.

Configuration volatile (en commentaire, la même route écrite avec les noms) :

```
{commands}
```

Vérification : `ip route` sur chaque machine, puis `ping` et `traceroute` entre machines éloignées.
""": """
**Solution.** On each machine:

- a default route to the neighbor on the shortest path to `gw` (nothing to add on `gw`: its default
  route to the host already exists and is not graded);
- a route for each remote network whose shortest path does not go through that neighbor. The other
  networks are covered by the default route: one route too many, even a redundant one, counts as
  wrong.

Volatile configuration (as a comment, the same route written with the names):

```
{commands}
```

Check: `ip route` on each machine, then `ping` and `traceroute` between distant machines.
""",
        """
L'état `final` (onglet *Appliquer une configuration*) applique toute cette solution, routage des paquets
compris.
""": """
The state `final` (tab *Apply Configuration*) applies this whole solution, packet forwarding
included.
""",
        """**Adresses IP :**
""": """**IP addresses:**
""",
        """**Auto-évaluation :**
""": """**Self-evaluation:**
""",
        """**Démarrage des terminaux :**
""": """**Start of terminals:**
""",
        """**Fichier /etc/hosts :**
""": """**/etc/hosts file:**
""",
        """**Inclure la configuration persistante du réseaux sur certaines marchines:**
""": """**Ask for persistent routing configuration on some machines:**
""",
        """**Taille du réseau :**
""": """**Network size:**
""",
        """@@{hosts:>Générer le fichier /etc/hosts>>>True|Ne pas générer le fichier /etc/hosts>>>False}@@

""": """@@{hosts:>Populate /etc/hosts>>>True|Don't populate /etc/hosts>>>False}@@

""",
        """@@{ip_choice:>Aléatoires>>>random|Jeu 1>>>set1|Jeu 2>>>set2}@@

""": """@@{ip_choice:>Random>>>random|Set 1>>>set1|Set 2>>>set2}@@

""",
        '@@{name::Démarrer le projet}@@': '@@{name::Start project}@@',
        """@@{network_size:>Petit réseau>>>small|Moyen réseau>>>medium|Grand réseau>>>large}@@

""": """@@{network_size:>Small network>>>small|Medium network>>>medium|Large network>>>large}@@

""",
        """@@{persistent:Demander la configuration persistante du réseau sur certaines machines>>>True|Ne pas demander de configuration persistante des machines>>>False}@@

""": """@@{persistent:Ask for persistent routing configuration on some machines>>>True|Don't ask for persistent routing configuration>>>False}@@

""",
        """@@{self_evaluation:>Détaillée (une ligne par élément noté)>>>detailed|Simple (une ligne par machine : erreur ou non)>>>basic}@@

""": """@@{self_evaluation:>Detailed (one line per graded item)>>>detailed|Basic (one line per machine: error or not)>>>basic}@@

""",
        """@@{shell:>Shell (/bin/bash)>>>shell|Login>>>login}@@

""": """@@{shell:>Shell (/bin/bash)>>>shell|Login>>>login}@@

""",
        'Autoriser le routage des paquets ipv4 pour les routeurs (et uniquement pour eux).': 'Enable ipv4 packet routing for routers (and only routers).',
        'Config pérenne de {m} - autres routes statiques': 'Persistent config of {m} - other static routes',
        'Config pérenne de {m} - malus des erreurs de syntaxe': 'Persistent config of {m} - syntax error penalty',
        'Config pérenne de {m} - route par défaut': 'Persistent config of {m} - default route',
        'Config volatile de {m} - autres routes statiques': 'Volatile config of {m} - other static routes',
        'Config volatile de {m} - route par défaut': 'Volatile config of {m} - default route',
        'Configuration de {m}': 'Configuration of {m}',
        'Configuration des routes indirectes': 'Indirect route configuration',
        'DEBUG: ping depuis {m} vers {m_dest}': 'DEBUG: ping from {m} to {m_dest}',
        'Routage des paquets': 'Packet routing',
        'Routage statique': 'Static routing',
        'config_perenne_de_{m}_autres_routes_statiques': 'persistent_config_of_{m}_other_static_routes',
        'config_perenne_de_{m}_erreurs': 'persistent_config_of_{m}_errors',
        'config_perenne_de_{m}_route_par_defaut': 'persistent_config_of_{m}_default_route',
        'config_volatile_de_{m}_ip_autres_routes_statiques': 'volatile_config_of_{m}_other_static_routes',
        'config_volatile_de_{m}_route_par_defaut': 'volatile_config_of_{m}_default_route',
        'ping depuis {m}': 'ping from {m}',
        'pénalité pour routage des paquets sur {m}': 'penalty for packet forwarding on {m}',
        'routage des paquets pour {m}': 'packet forwarding for {m}',
    },
    'de': {
        """

# Cours : le routage statique IPv4

## 1. Qu'est-ce que le routage ?

Le **routage** est la décision, prise paquet par paquet, du *prochain saut*
(*next-hop*) vers lequel envoyer un datagramme IP afin qu'il atteigne sa
destination. Chaque hôte (poste de travail, serveur ou routeur) prend cette
décision en consultant sa **table de routage**.

Un **routeur** est une machine qui *retransmet* les paquets qui ne lui sont pas
destinés (depuis une interface vers une autre). Un hôte ordinaire ne le fait
pas : s'il reçoit un paquet qui ne lui est pas adressé, il le détruit tout simplement.

## 2. La table de routage

La table de routage est une liste d'entrées de la forme :

```
<réseau de destination>   via   <next-hop>   dev <interface>   [metric N]
```

À l'arrivée d'un paquet à émettre, le noyau cherche l'entrée dont le préfixe
*correspond le plus précisément* à l'adresse de destination
(*longest prefix match*) :

1. s'il existe une route directe (le destinataire est sur un réseau auquel la
   machine est directement connectée), le paquet est envoyé en couche 2 (ARP +
   trame Ethernet) ;
2. sinon, il est transmis au *next-hop* indiqué par la route ;
3. si aucune entrée ne correspond, la **route par défaut** (`0.0.0.0/0`) est
   utilisée ;
4. à défaut, le paquet est rejeté avec une erreur *Network unreachable*.

Visualiser la table sous Linux :

```
ip route show
ip -4 route
```

## 3. Routes directes, indirectes, par défaut

- **Route directe** : créée automatiquement quand on configure une adresse IP
  sur une interface (ex. `192.168.10.0/24 dev eth0 scope link`).
- **Route indirecte** (ou *route statique*) : ajoutée à la main, elle indique
  comment joindre un réseau distant via un voisin déjà accessible directement.
- **Route par défaut** : route indirecte spéciale couvrant *tous* les réseaux
  non listés ailleurs (`0.0.0.0/0`). Indispensable pour atteindre Internet.

## 4. Le routage des paquets (*IP forwarding*)

Par défaut, le noyau Linux **ne retransmet pas** les paquets reçus qui ne lui
sont pas destinés. Pour transformer une machine en routeur, il faut activer
explicitement le *forwarding* :

```
# état courant
cat /proc/sys/net/ipv4/ip_forward
# activer (volatile)
sysctl -w net.ipv4.ip_forward=1
# ou
echo 1 > /proc/sys/net/ipv4/ip_forward
```

⚠️ Cette modification est **volatile** : elle est perdue au redémarrage. Pour
la rendre persistante, on l'écrit dans un fichier de `/etc/sysctl.d/` (Debian 13 ne lit
plus `/etc/sysctl.conf` au démarrage).

**Règle dans ce TP :** activer `ip_forward=1` *uniquement* sur les routeurs.
Une machine simple qui forwarde des paquets est une erreur de configuration
(et sera pénalisée).

## 5. Configurer les routes : la commande `ip route`

Ajouter une route indirecte :

```
ip route add <réseau>/<préfixe> via <next-hop> [dev <iface>]
```

Ajouter / remplacer la route par défaut :

```
ip route add default via <ip-du-routeur>
ip route replace default via <ip-du-routeur>
```

Supprimer une route :

```
ip route del <réseau>/<préfixe>
```

**Le *next-hop* doit toujours être une adresse située sur un réseau auquel
la machine est directement connectée**, sinon le noyau refuse la route
(*nexthop has invalid gateway*).

## 6. Configuration persistante (Debian / Ubuntu)

Les commandes `ip` ne survivent pas au redémarrage. Sur les machines marquées
en **vert** sur le schéma, la configuration doit être *pérenne*, c'est-à-dire
écrite dans `/etc/network/interfaces` (ou un fichier de
`/etc/network/interfaces.d/`).

Exemple typique :

```
auto eth0
iface eth0 inet static
    address 192.168.10.2/24
    gateway 192.168.10.1
    up   ip route add 10.0.0.0/8 via 192.168.10.254
    down ip route del 10.0.0.0/8 via 192.168.10.254
```

- `gateway` exprime la route par défaut ;
- les lignes `up` / `down` exécutent des commandes au montage / démontage de
  l'interface (utilisées ici pour les routes indirectes).

Alternative moderne : `post-up` / `pre-down`, ou un fichier dédié
`/etc/network/interfaces.d/eth0`.

## 7. Le principe du chemin le plus court

Quand plusieurs chemins existent vers la même destination, **on choisit
toujours celui qui traverse le moins de routeurs** (*hop count* minimal). Sur
ce TP, ce critère est suffisant : il n'y a pas de pondération de liens.

Méthode de travail conseillée :

1. dessiner le graphe des routeurs ;
2. pour chaque routeur, lister les réseaux *non directement connectés* ;
3. pour chacun, choisir le voisin par lequel le nombre de sauts est minimal ;
4. écrire la commande `ip route add` correspondante.

Sur les hôtes terminaux (non routeurs), il suffit en général d'une route par
défaut pointant vers leur routeur local.

## 8. Outils de diagnostic

| Besoin                          | Commande                          |
|---------------------------------|-----------------------------------|
| Voir les interfaces et IP       | `ip -4 addr` (ou `ip a`)          |
| Voir les routes                 | `ip route`                        |
| Voir le cache ARP               | `ip neigh`                        |
| Tester la connectivité L3       | `ping -c2 <ip>`                   |
| Tracer le chemin                | `traceroute <ip>` / `tracepath`   |
| État de l'IP forwarding         | `sysctl net.ipv4.ip_forward`      |

Si un `ping` échoue :

- `Network is unreachable` → il manque une route sur l'**émetteur** ;
- `Destination Host Unreachable` → ARP échoue (problème L2 ou IP voisin) ;
- pas de réponse mais aucune erreur → la route *aller* est correcte mais la
  route *retour* manque côté destinataire (penser au routage *symétrique* !).

## 9. Erreurs fréquentes

- Oublier d'activer `ip_forward` sur un routeur.
- L'activer sur un hôte non routeur (pénalité dans ce TP).
- Mettre un *next-hop* qui n'est pas un voisin direct.
- Confondre `address 192.168.10.2/24` (CIDR) et l'ancienne syntaxe
  `address 192.168.10.2 / netmask 255.255.255.0`.
- Configurer la route en volatile mais oublier la version persistante (ou
  l'inverse).
- Choisir un chemin qui n'est pas le plus court.

## 10. Mémo des objectifs de ce TP

1. Activer le routage IPv4 sur **tous les routeurs**, et seulement sur eux.
2. Configurer sur chaque machine **les routes nécessaires** pour que toutes
   les machines se *pinguent* mutuellement.
3. Configurer la **route par défaut** sur toutes les machines vers le routeur
   `gw` (notée *Internet* sur le schéma).
4. Faire en sorte que les paquets empruntent toujours le **chemin le plus
   court**.
5. Sur les machines en vert, rendre toute cette configuration **persistante**
   via `/etc/network/interfaces`.
""": """

# Kurs: Statisches IPv4-Routing

## 1. Was ist Routing?

**Routing** ist die Entscheidung, die für jedes Paket einzeln getroffen wird, an welchen *nächsten Hop*
(*Next Hop*) ein IP-Datagramm gesendet wird, damit es sein Ziel erreicht. Jeder Host (Arbeitsplatzrechner,
Server oder Router) trifft diese Entscheidung anhand seiner **Routingtabelle**.

Ein **Router** ist eine Maschine, die Pakete, die nicht für sie bestimmt sind, *weiterleitet* (von einem
Interface auf ein anderes). Ein gewöhnlicher Host tut das nicht: Empfängt er ein Paket, das nicht an ihn
adressiert ist, verwirft er es einfach.

## 2. Die Routingtabelle

Die Routingtabelle ist eine Liste von Einträgen der Form:

```
<Zielnetz>   via   <Next-Hop>   dev <Interface>   [metric N]
```

Soll ein Paket gesendet werden, sucht der Kernel den Eintrag, dessen Präfix *am genauesten* zur
Zieladresse passt (*Longest Prefix Match*):

1. gibt es eine direkte Route (der Empfänger liegt in einem Netz, an das die Maschine direkt
   angeschlossen ist), wird das Paket auf Schicht 2 gesendet (ARP + Ethernet-Frame);
2. andernfalls wird es an den *Next Hop* weitergeleitet, den die Route angibt;
3. passt kein Eintrag, wird die **Default-Route** (`0.0.0.0/0`) verwendet;
4. fehlt auch diese, wird das Paket mit dem Fehler *Network unreachable* verworfen.

Die Tabelle unter Linux anzeigen:

```
ip route show
ip -4 route
```

## 3. Direkte, indirekte und Default-Routen

- **Direkte Route**: automatisch angelegt, wenn man einem Interface eine IP-Adresse zuweist
  (z. B. `192.168.10.0/24 dev eth0 scope link`).
- **Indirekte Route** (oder *statische Route*): von Hand hinzugefügt; sie gibt an, wie ein entferntes
  Netz über einen bereits direkt erreichbaren Nachbarn erreicht wird.
- **Default-Route**: eine besondere indirekte Route, die *alle* anderswo nicht aufgeführten Netze
  abdeckt (`0.0.0.0/0`). Unverzichtbar, um das Internet zu erreichen.

## 4. Die Weiterleitung der Pakete (*IP Forwarding*)

Standardmäßig leitet der Linux-Kernel empfangene Pakete, die nicht für ihn bestimmt sind, **nicht
weiter**. Um eine Maschine zu einem Router zu machen, muss das *Forwarding* ausdrücklich aktiviert
werden:

```
# aktueller Zustand
cat /proc/sys/net/ipv4/ip_forward
# aktivieren (flüchtig)
sysctl -w net.ipv4.ip_forward=1
# oder
echo 1 > /proc/sys/net/ipv4/ip_forward
```

⚠️ Diese Änderung ist **flüchtig**: Sie geht beim Neustart verloren. Um sie dauerhaft zu machen,
trägt man sie in eine Datei in `/etc/sysctl.d/` ein (Debian 13 liest `/etc/sysctl.conf` beim Systemstart
nicht mehr).

**Regel in diesem Labor:** Aktivieren Sie `ip_forward=1` *ausschließlich* auf den Routern.
Eine einfache Maschine, die Pakete weiterleitet, ist ein Konfigurationsfehler
(und führt zu Punktabzug).

## 5. Routen konfigurieren: der Befehl `ip route`

Eine indirekte Route hinzufügen:

```
ip route add <Netz>/<Präfix> via <Next-Hop> [dev <iface>]
```

Die Default-Route hinzufügen / ersetzen:

```
ip route add default via <Router-IP>
ip route replace default via <Router-IP>
```

Eine Route löschen:

```
ip route del <Netz>/<Präfix>
```

**Der *Next Hop* muss immer eine Adresse in einem Netz sein, an das die Maschine direkt
angeschlossen ist**, sonst lehnt der Kernel die Route ab (*nexthop has invalid gateway*).

## 6. Persistente Konfiguration (Debian / Ubuntu)

Die `ip`-Befehle überstehen keinen Neustart. Auf den Maschinen, die im Schema **grün** markiert
sind, muss die Konfiguration *dauerhaft* sein, das heißt in `/etc/network/interfaces` (oder in einer
Datei in `/etc/network/interfaces.d/`) stehen.

Typisches Beispiel:

```
auto eth0
iface eth0 inet static
    address 192.168.10.2/24
    gateway 192.168.10.1
    up   ip route add 10.0.0.0/8 via 192.168.10.254
    down ip route del 10.0.0.0/8 via 192.168.10.254
```

- `gateway` gibt die Default-Route an;
- die Zeilen `up` / `down` führen Befehle beim Aktivieren / Deaktivieren des Interfaces aus
  (hier für die indirekten Routen verwendet).

Moderne Alternative: `post-up` / `pre-down` oder eine eigene Datei
`/etc/network/interfaces.d/eth0`.

## 7. Das Prinzip des kürzesten Pfads

Gibt es mehrere Pfade zum selben Ziel, **wählt man immer den, der die wenigsten Router
durchläuft** (minimale *Hop-Anzahl*). In diesem Labor genügt dieses Kriterium: Die Links sind nicht
gewichtet.

Empfohlene Vorgehensweise:

1. den Graphen der Router zeichnen;
2. für jeden Router die *nicht direkt angeschlossenen* Netze auflisten;
3. für jedes dieser Netze den Nachbarn wählen, über den die Anzahl der Hops minimal ist;
4. den entsprechenden Befehl `ip route add` schreiben.

Auf den Endhosts (die keine Router sind) genügt in der Regel eine Default-Route, die auf ihren
lokalen Router zeigt.

## 8. Diagnosewerkzeuge

| Bedarf                              | Befehl                            |
|-------------------------------------|-----------------------------------|
| Interfaces und IP-Adressen anzeigen | `ip -4 addr` (oder `ip a`)        |
| Routen anzeigen                     | `ip route`                        |
| ARP-Cache anzeigen                  | `ip neigh`                        |
| L3-Konnektivität testen             | `ping -c2 <ip>`                   |
| Den Pfad verfolgen                  | `traceroute <ip>` / `tracepath`   |
| Zustand des IP Forwarding           | `sysctl net.ipv4.ip_forward`      |

Wenn ein `ping` fehlschlägt:

- `Network is unreachable` → auf dem **Sender** fehlt eine Route;
- `Destination Host Unreachable` → ARP schlägt fehl (Problem auf Schicht 2 oder IP-Adresse des
  Nachbarn);
- keine Antwort, aber auch kein Fehler → die Route für den *Hinweg* ist korrekt, aber auf der Seite
  des Empfängers fehlt die Route für den *Rückweg* (denken Sie an *symmetrisches* Routing!).

## 9. Häufige Fehler

- Vergessen, `ip_forward` auf einem Router zu aktivieren.
- Es auf einem Host aktivieren, der kein Router ist (Punktabzug in diesem Labor).
- Einen *Next Hop* angeben, der kein direkter Nachbar ist.
- `address 192.168.10.2/24` (CIDR) mit der alten Syntax
  `address 192.168.10.2 / netmask 255.255.255.0` verwechseln.
- Die Route flüchtig konfigurieren, aber die persistente Version vergessen (oder
  umgekehrt).
- Einen Pfad wählen, der nicht der kürzeste ist.

## 10. Die Ziele dieses Labors auf einen Blick

1. Das IPv4-Routing auf **allen Routern** aktivieren, und nur auf ihnen.
2. Auf jeder Maschine **die nötigen Routen** konfigurieren, damit sich alle Maschinen
   gegenseitig *anpingen* können.
3. Auf allen Maschinen die **Default-Route** zum Router `gw` konfigurieren (im Schema als
   *Internet* bezeichnet).
4. Dafür sorgen, dass die Pakete immer den **kürzesten Pfad** nehmen.
5. Auf den grünen Maschinen diese gesamte Konfiguration über `/etc/network/interfaces`
   **persistent** machen.
""",
        """
    
De plus, pour les machines **{_arg0}** (en vert sur le schéma), la configuration sera
*persistante* 
, c'est-à-dire que le fichier /etc/network/interfaces (ou des fichiers dans /etc/network/interfaces.d/)
seront configurées.
""": """
    
Außerdem ist die Konfiguration der Maschinen **{_arg0}** (im Schema grün)
*persistent* zu machen, das heißt, die Datei /etc/network/interfaces (oder Dateien in /etc/network/interfaces.d/)
ist zu konfigurieren.
""",
        """
Configurer le routage statique de toutes les machines afin que :

- Les machines soient toutes accessibles les unes par les autres ;
- La route par défaut soit configurée sur toutes les machines (vers le routeur noté *Internet* sur le schéma) ;
- Les paquets suivent toujours le ***chemin le plus court*** pour aller d'une machine à une autre
""": """
Konfigurieren Sie das statische Routing aller Maschinen so, dass:

- alle Maschinen untereinander erreichbar sind;
- die Default-Route auf allen Maschinen konfiguriert ist (zum Router, der im Schema mit *Internet* bezeichnet ist);
- die Pakete immer den ***kürzesten Pfad*** nehmen, um von einer Maschine zu einer anderen zu gelangen
""",
        """**Adresses IP :**
""": """**IP-Adressen:**
""",
        """**Auto-évaluation :**
""": """**Selbstbewertung:**
""",
        """**Démarrage des terminaux :**
""": """**Start der Terminals:**
""",
        """**Fichier /etc/hosts :**
""": """**Datei /etc/hosts:**
""",
        """**Inclure la configuration persistante du réseaux sur certaines marchines:**
""": """**Persistente Netzwerkkonfiguration auf einigen Maschinen einbeziehen:**
""",
        """**Taille du réseau :**
""": """**Größe des Netzes:**
""",
        """@@{hosts:>Générer le fichier /etc/hosts>>>True|Ne pas générer le fichier /etc/hosts>>>False}@@

""": """@@{hosts:>Datei /etc/hosts erzeugen>>>True|Datei /etc/hosts nicht erzeugen>>>False}@@

""",
        """@@{ip_choice:>Aléatoires>>>random|Jeu 1>>>set1|Jeu 2>>>set2}@@

""": """@@{ip_choice:>Zufällig>>>random|Satz 1>>>set1|Satz 2>>>set2}@@

""",
        '@@{name::Démarrer le projet}@@': "@@{name::Projekt starten}@@",
        """@@{network_size:>Petit réseau>>>small|Moyen réseau>>>medium|Grand réseau>>>large}@@

""": """@@{network_size:>Kleines Netz>>>small|Mittleres Netz>>>medium|Großes Netz>>>large}@@

""",
        """@@{persistent:Demander la configuration persistante du réseau sur certaines machines>>>True|Ne pas demander de configuration persistante des machines>>>False}@@

""": """@@{persistent:Persistente Netzwerkkonfiguration auf einigen Maschinen verlangen>>>True|Keine persistente Konfiguration der Maschinen verlangen>>>False}@@

""",
        """@@{self_evaluation:>Détaillée (une ligne par élément noté)>>>detailed|Simple (une ligne par machine : erreur ou non)>>>basic}@@

""": """@@{self_evaluation:>Ausführlich (eine Zeile pro bewertetem Punkt)>>>detailed|Einfach (eine Zeile pro Maschine: Fehler oder nicht)>>>basic}@@

""",
        """@@{shell:>Shell (/bin/bash)>>>shell|Login>>>login}@@

""": """@@{shell:>Shell (/bin/bash)>>>shell|Anmeldung (Login)>>>login}@@

""",
        'Autoriser le routage des paquets ipv4 pour les routeurs (et uniquement pour eux).': "Erlauben Sie die Weiterleitung von IPv4-Paketen auf den Routern (und nur auf ihnen).",
        'Config pérenne de {m} - autres routes statiques': "Persistente Konfiguration von {m} - weitere statische Routen",
        'Config pérenne de {m} - malus des erreurs de syntaxe': "Persistente Konfiguration von {m} - Abzug für Syntaxfehler",
        'Config pérenne de {m} - route par défaut': "Persistente Konfiguration von {m} - Default-Route",
        'Config volatile de {m} - autres routes statiques': "Flüchtige Konfiguration von {m} - weitere statische Routen",
        'Config volatile de {m} - route par défaut': "Flüchtige Konfiguration von {m} - Default-Route",
        'Configuration de {m}': "Konfiguration von {m}",
        'Configuration des routes indirectes': "Konfiguration der indirekten Routen",
        'DEBUG: ping depuis {m} vers {m_dest}': "DEBUG: Ping von {m} nach {m_dest}",
        'Routage des paquets': "Paketweiterleitung",
        'Routage statique': "Statisches Routing",
        'ping depuis {m}': "Ping von {m}",
        'pénalité pour routage des paquets sur {m}': "Punktabzug für Paketweiterleitung auf {m}",
        'routage des paquets pour {m}': "Paketweiterleitung auf {m}",
        """

**Solution.** Sur chaque routeur ({routers}) :

```
sysctl -w net.ipv4.ip_forward=1
```

- Équivalent : `echo 1 > /proc/sys/net/ipv4/ip_forward`.
- Rien à faire sur les autres machines ({non_routers}) : `ip_forward` y vaut déjà 0 et doit le rester
  (1 point de pénalité par machine où il est activé, {forwarding_maximum_penalty} au plus).
- Vérification : `sysctl net.ipv4.ip_forward` affiche 1 sur les routeurs, 0 ailleurs.
- Seule la valeur courante est évaluée : la rendre persistante (`net.ipv4.ip_forward=1` dans
  un fichier de `/etc/sysctl.d/`) n'est pas noté.
""": """

**Lösung.** Auf jedem Router ({routers}):

```
sysctl -w net.ipv4.ip_forward=1
```

- Gleichwertig: `echo 1 > /proc/sys/net/ipv4/ip_forward`.
- Auf den anderen Maschinen ({non_routers}) ist nichts zu tun: `ip_forward` steht dort bereits auf 0 und muss
  so bleiben (1 Punkt Abzug pro Maschine, auf der es aktiviert ist, höchstens {forwarding_maximum_penalty}).
- Prüfung: `sysctl net.ipv4.ip_forward` zeigt 1 auf den Routern, 0 auf den anderen Maschinen.
- Nur der aktuelle Wert wird bewertet: Ihn persistent zu machen (`net.ipv4.ip_forward=1` in
  einer Datei in `/etc/sysctl.d/`), wird nicht bewertet.
""",
        """
Configuration persistante (machines en vert) : fichier `/etc/network/interfaces`, avec les mêmes routes
et la route par défaut dans `gateway`.

{files}

- `up` convient comme `post-up` ; `ip route add default via …` y est en revanche compté comme une erreur
  de syntaxe : utiliser `gateway` (ou `0.0.0.0/0`).
- Un fichier de `/etc/network/interfaces.d/` n'est lu que si `/etc/network/interfaces` contient la ligne
  `source /etc/network/interfaces.d/*`.
- Seul le contenu des fichiers est évalué, pas son application : les commandes ci-dessus restent
  nécessaires.
""": """
Persistente Konfiguration (grüne Maschinen): Datei `/etc/network/interfaces`, mit denselben Routen
und der Default-Route in `gateway`.

{files}

- `up` ist ebenso geeignet wie `post-up`; `ip route add default via …` wird dort dagegen als Syntaxfehler
  gezählt: Verwenden Sie `gateway` (oder `0.0.0.0/0`).
- Eine Datei in `/etc/network/interfaces.d/` wird nur gelesen, wenn `/etc/network/interfaces` die Zeile
  `source /etc/network/interfaces.d/*` enthält.
- Nur der Inhalt der Dateien wird bewertet, nicht ihre Anwendung: Die obigen Befehle bleiben
  nötig.
""",
        """
**Solution.** Sur chaque machine :

- une route par défaut vers le voisin situé sur le plus court chemin vers `gw` (rien à ajouter sur `gw` :
  sa route par défaut vers l'hôte existe déjà et n'est pas évaluée) ;
- une route pour chaque réseau distant dont le plus court chemin ne passe pas par ce voisin. Les autres
  réseaux sont couverts par la route par défaut : une route en trop, même redondante, est comptée comme
  fausse.

Configuration volatile (en commentaire, la même route écrite avec les noms) :

```
{commands}
```

Vérification : `ip route` sur chaque machine, puis `ping` et `traceroute` entre machines éloignées.
""": """
**Lösung.** Auf jeder Maschine:

- eine Default-Route zu dem Nachbarn, der auf dem kürzesten Pfad zu `gw` liegt (auf `gw` ist nichts
  hinzuzufügen: Seine Default-Route zum Host besteht bereits und wird nicht bewertet);
- eine Route für jedes entfernte Netz, dessen kürzester Pfad nicht über diesen Nachbarn führt. Die übrigen
  Netze deckt die Default-Route ab: Eine überzählige Route, selbst eine redundante, wird als
  falsch gezählt.

Flüchtige Konfiguration (als Kommentar dieselbe Route, mit den Namen geschrieben):

```
{commands}
```

Prüfung: `ip route` auf jeder Maschine, dann `ping` und `traceroute` zwischen weit voneinander entfernten Maschinen.
""",
        """
L'état `final` (onglet *Appliquer une configuration*) applique toute cette solution, routage des paquets
compris.
""": """
Der Zustand `final` (Reiter *Konfiguration anwenden*) wendet diese gesamte Lösung an, einschließlich der
Paketweiterleitung.
""",
    },
}
