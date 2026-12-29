"""Skeleton of an sre lab, the reference of the skills sre-standard-lab-fr and sre-standard-lab-en.

The usual layout, French first with its complete English: two machines, one part and a bonus. It reminds of the
order of a lab file and of its conventions; it is no lab to copy. Real labs written this way:
lab/sre/_DRAFT_misc/ntp.py (French first), linux-backup.py and mariadb.py (English first).

English first (sre-standard-lab-en): `default_language = "en"`, the English text in the tr() literals, no
inline `fr=`, `_TRANSLATIONS = {}` until the user asks for the French.

Hints (rule 18 of rules.md): free, three levels on the question of the part and on the bonus (where to read, the
method and the pitfalls, the key lines with the values of the instance), and after the field a level-1 text that
says where to find the value, never the value.

The module docstring of a real lab says, in English: what the lab teaches, its machines, its parts with their
points, what the states do, how each part is graded.
"""
import random
from dataclasses import dataclass

from SRE.lib_sre import (Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, instructor, hint, info_subtitle,
                         info_toc)
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry

default_language = "fr"
tr = make_tr(default_language)

# A tr() run at import time (the title, the descriptions of the states, a Flavor form) cannot see
# _TRANSLATIONS, defined at the end of the file: its translation goes inline too, equal to the dict entry.
# Title convention of _DRAFT_misc: the software or the topic, a colon, the details (the same in titles.json).
title = tr("Adressage IPv4 : premiers pas", en="IPv4 addressing: first steps")
# "1.0" for a new lab, a text. Every later change of the file raises it (rule 19 of rules.md): the minor number, or
# the major one when the archives of before can no longer be re-evaluated with the new file.
lab_version = "1.0"

allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 180
eval_before_exit = True

# English for every name outside tr(): machines, networks, states, Data fields, grade titles, files, comments.
# No "image" key: the default image (base13). A lab that needs other software asks the user which image
# (the role images first: netdev13, identity13, devops13, monitoring13, web13...).
MACHINE = {"weight": 1}
INTERFACES = "auto eth0\niface eth0 inet static\n    address {address}\n"


@dataclass(slots=True)
class Data(Data0):
    # Each instance draws its own values (rule 16 of rules.md): the prefix, the network, the addresses. What
    # the student configures or types differs from one student to the next; the session question shows it.
    prefix: int = 24  # the prefix length of lan, drawn

    @classmethod
    def generate(cls):
        data = cls(prefix=random.randint(24, 28))
        data.nets.lan = random_ipv4networks(masks=data.prefix, from_private_network=True)[0]
        data.ips.server, data.ips.client = random_ipv4s(data.nets.lan, 2)
        return data


class NetScheme(NetScheme0):
    _machine_specs = {
        "server": {**MACHINE, "color": "lightyellow"},
        "client": {**MACHINE, "color": "lightgreen"},
    }
    _network_specs = {"lan": {"color": "lightgreen"}}
    _topology = {"lan": {"server": 0, "client": 0}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        # The course: comprehensive but concise, and the same for every instance. A value of the instance goes in
        # the first question, and an example number stays outside every range Data.generate() draws from
        # (here a /30 of a documentation network). instructor() is called here or in grade(), never at module level.
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Adresses et préfixes"), tag="prefix")
            + tr("""
Une adresse IPv4 s'écrit avec la longueur de son préfixe : dans `198.51.100.10/30`, les 30 premiers
bits désignent le réseau, les 2 autres la machine. Un réseau /N compte 2^(32 − N) adresses, dont deux
réservées : celle du réseau et celle de diffusion.
""")
            + info_subtitle(tr("Configurer une adresse"), tag="ip-addr")
            + tr("""
`ip addr add <adresse>/<préfixe> dev <interface>` ajoute une adresse (le préfixe : section
@@ref:prefix@@), `ip addr show` les montre. Debian lit au démarrage celles qui sont écrites dans
`/etc/network/interfaces`.
""")
        )

    @sre_state(user_allowed=False)
    def initial(self):
        set_net_config_entry(net_scheme=self, machine_name="server", nc_entry=[([self.data.ips.server], [])])

    # One helper per part, used by its solve_ state and by final.
    def _solve_part1(self):
        self.cmd("client", f"ip addr add {self.data.ips.client} dev eth0")

    def _solve_bonus(self):
        self.file("client", "/etc/network/interfaces", INTERFACES.format(address=self.data.ips.client))

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (l'adresse de client, le formulaire)",
                                                  en="Part 1: solution (the address of client, the form)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Bonus : solution (/etc/network/interfaces de client)",
                                                  en="Bonus: solution (/etc/network/interfaces of client)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False,
               description=tr("Solution de référence : la partie et le bonus, formulaire rempli.",
                              en="Reference solution: the part and the bonus, form filled."))
    def final(self):
        """Every grade element at its maximum, bonus included (the form through cheat_answers)."""
        self._solve_part1()
        self._solve_bonus()


class Grade(Grade0):
    def grade(self):
        d = self.get_data()
        server, client = d.ips.server, d.ips.client
        usable = 2 ** (32 - d.prefix) - 2

        # Every test registered on every pass, never behind `and` / `or` / `if` / an early return: the first
        # pass returns placeholders, and a test it does not reach is never run. Combine the results afterwards.
        _, ping_code = self.test("server", f"ping -c 2 -W 1 {client.ip}", allow_error=True)
        addr_out, _ = self.test("client", "ip -4 -o addr show dev eth0", allow_error=True)
        _, saved_code = self.test("client", f"grep -Fqs 'address {client}' /etc/network/interfaces",
                                  allow_error=True)

        # First question: what is specific to this session (the values of the instance), never in the course.
        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="4b026278858ed0d0",
            description=tr("""
Lisez l'onglet **Informations**. Les machines de votre instance :

| machine | adresse |
|---------|---------|
| `server` | {server} |
| `client` | {client} (à configurer : partie 1) |
""").format(server=server, client=client)
            + instructor(tr("""
**Pour l'enseignant.** Les états `solve_part1`, `solve_bonus` et `final` appliquent les solutions et
remplissent le formulaire. L'évaluation lance un `ping` de `server` vers `client` et lit
`/etc/network/interfaces` sur `client`.
""")),
        )

        # Part 1: independent of every other part; its title is an archive key, hence no_tr().
        part1 = self.add_grade_part(no_tr("part1"), tr("Partie 1 — L'adresse de client"))
        q1_answers = {"usable": str(usable)}
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Configurer client"),
            hash="0526a13e5aef41ba",
            description=tr("""
Section @@ref:ip-addr@@.

1. Donnez à `client` l'adresse `{client}` sur `eth0`.
2. Vérifiez-la avec `ping {server}` depuis `client`.
""").format(client=client, server=server.ip)
            # Hints (rule 18 of rules.md), free: no hint_penalties, no hints_used() below, no set_hints_text().
            # After the task and before the solution, side by side with instructor(), never nested; each text
            # starts with a blank line.
            + hint(tr("""
**Indice 1.** La commande et l'écriture d'une adresse sont dans la section @@ref:ip-addr@@, la longueur
du préfixe dans la section @@ref:prefix@@.
"""))
            + hint(tr("""
**Indice 2.**

- `ip addr show dev eth0` doit montrer l'adresse **avec** sa longueur de préfixe : sans elle, `ip`
  donne à l'adresse le préfixe /32, et aucune route ne mène plus au réseau de `server`.
- Une adresse ajoutée par `ip addr add` est perdue quand la machine redémarre : c'est le bonus.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `client` : `ip addr add {client} dev eth0`, puis `ping -c 2 {server}`.
""").format(client=client, server=server.ip), level=3)
            + instructor(tr("""
**Solution.** Sur `client` : `ip addr add {client} dev eth0`. Le réseau /{prefix} compte {usable}
adresses utilisables (2^{bits} − 2).
""").format(client=client, prefix=d.prefix, usable=usable, bits=32 - d.prefix))
            # A typed number, not a dropdown (rule 17 of rules.md): it cannot be picked by chance, and the main
            # points are read on the machine. A paragraph before the fields: a description ending with a list would
            # merge with them.
            + tr("""
**Question.**

- nombre d'adresses utilisables par des machines dans ce réseau : @@{usable:[0-9]+}@@
""")
            # After the fields: where to find the value, never the value (or the form would be free).
            + hint(tr("""
**Indice 1.** Le nombre d'adresses d'un réseau /N et les deux adresses réservées : section
@@ref:prefix@@.
""")),
            cheat_answers={"final": q1_answers, "solve_part1": q1_answers},
        )
        address_ok = str(client) in addr_out
        self.add_grade_element(title=no_tr("client_address"), max_grade=2, grade_part=part1,
                               grade=2 * int(address_ok), description=tr("adresse de client"))
        self.add_grade_element(title=no_tr("client_reachable"), max_grade=2, grade_part=part1,
                               grade=2 * int(address_ok and ping_code == 0), description=tr("server joint client"))
        self.add_grade_element(title=no_tr("answer_usable"), max_grade=1, grade_part=part1,
                               grade=int(q1.get("usable", "").strip() == str(usable)),
                               description=tr("adresses utilisables"))

        # Bonus: a part of its own, its elements with bonus=True.
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — Une adresse permanente"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus : une adresse permanente"),
            hash="db52c1a0313e055b",
            description=tr("""
Écrivez l'adresse de `client` dans son fichier `/etc/network/interfaces` (interface `eth0`, méthode
`static`).
""")
            + hint(tr("""
**Indice 1.** La section @@ref:ip-addr@@ dit quel fichier Debian lit au démarrage.
"""))
            + hint(tr("""
**Indice 2.** Une interface y est décrite par une ligne `auto` et un bloc `iface <interface> inet static`,
l'adresse sur une ligne `address` en retrait, avec sa longueur de préfixe.
"""), level=2)
            + hint(tr("""
**Indice 3.** Dans `/etc/network/interfaces` de `client` :

```
{conf}```
""").format(conf=INTERFACES.format(address=client)), level=3)
            + instructor(tr("""
**Solution.** `/etc/network/interfaces` sur `client` :

```
{conf}```
""").format(conf=INTERFACES.format(address=client))),
        )
        self.add_grade_element(title=no_tr("client_saved"), max_grade=1, grade_part=bonus, bonus=True,
                               grade=int(saved_code == 0), description=tr("adresse dans /etc/network/interfaces"))


# Every tr() literal of the file, keyed by its exact text (the import-time ones too).
_TRANSLATIONS = {'en': {
    "Adressage IPv4 : premiers pas": "IPv4 addressing: first steps",
    "**Sommaire**\n": "**Contents**\n",
    "Adresses et préfixes": "Addresses and prefixes",
    """
Une adresse IPv4 s'écrit avec la longueur de son préfixe : dans `198.51.100.10/30`, les 30 premiers
bits désignent le réseau, les 2 autres la machine. Un réseau /N compte 2^(32 − N) adresses, dont deux
réservées : celle du réseau et celle de diffusion.
""": """
An IPv4 address is written with the length of its prefix: in `198.51.100.10/30`, the first 30 bits
name the network, the other 2 the machine. A /N network holds 2^(32 − N) addresses, two of which are
reserved: the network address and the broadcast address.
""",
    "Configurer une adresse": "Configuring an address",
    """
`ip addr add <adresse>/<préfixe> dev <interface>` ajoute une adresse (le préfixe : section
@@ref:prefix@@), `ip addr show` les montre. Debian lit au démarrage celles qui sont écrites dans
`/etc/network/interfaces`.
""": """
`ip addr add <address>/<prefix> dev <interface>` adds an address (the prefix: section
@@ref:prefix@@), `ip addr show` shows them. At boot Debian reads those written in
`/etc/network/interfaces`.
""",
    "Partie 1 : solution (l'adresse de client, le formulaire)": "Part 1: solution (the address of client, the form)",
    "Bonus : solution (/etc/network/interfaces de client)": "Bonus: solution (/etc/network/interfaces of client)",
    "Solution de référence : la partie et le bonus, formulaire rempli.":
        "Reference solution: the part and the bonus, form filled.",
    "Organisation du TP": "How the lab works",
    """
Lisez l'onglet **Informations**. Les machines de votre instance :

| machine | adresse |
|---------|---------|
| `server` | {server} |
| `client` | {client} (à configurer : partie 1) |
""": """
Read the **Informations** tab. The machines of your instance:

| machine | address |
|---------|---------|
| `server` | {server} |
| `client` | {client} (to configure: part 1) |
""",
    """
**Pour l'enseignant.** Les états `solve_part1`, `solve_bonus` et `final` appliquent les solutions et
remplissent le formulaire. L'évaluation lance un `ping` de `server` vers `client` et lit
`/etc/network/interfaces` sur `client`.
""": """
**For the instructor.** The states `solve_part1`, `solve_bonus` and `final` apply the solutions and
fill the form. The evaluation runs a `ping` from `server` to `client` and reads
`/etc/network/interfaces` on `client`.
""",
    "Partie 1 — L'adresse de client": "Part 1 — The address of client",
    "Configurer client": "Configuring client",
    """
Section @@ref:ip-addr@@.

1. Donnez à `client` l'adresse `{client}` sur `eth0`.
2. Vérifiez-la avec `ping {server}` depuis `client`.
""": """
Section @@ref:ip-addr@@.

1. Give `client` the address `{client}` on `eth0`.
2. Check it with `ping {server}` from `client`.
""",
    """
**Indice 1.** La commande et l'écriture d'une adresse sont dans la section @@ref:ip-addr@@, la longueur
du préfixe dans la section @@ref:prefix@@.
""": """
**Hint 1.** The command and the way an address is written are in section @@ref:ip-addr@@, the length
of the prefix in section @@ref:prefix@@.
""",
    """
**Indice 2.**

- `ip addr show dev eth0` doit montrer l'adresse **avec** sa longueur de préfixe : sans elle, `ip`
  donne à l'adresse le préfixe /32, et aucune route ne mène plus au réseau de `server`.
- Une adresse ajoutée par `ip addr add` est perdue quand la machine redémarre : c'est le bonus.
""": """
**Hint 2.**

- `ip addr show dev eth0` must show the address **with** the length of its prefix: without it, `ip`
  gives the address the prefix /32, and no route leads to the network of `server` any more.
- An address added by `ip addr add` is lost when the machine restarts: that is the bonus.
""",
    """
**Indice 3.** Sur `client` : `ip addr add {client} dev eth0`, puis `ping -c 2 {server}`.
""": """
**Hint 3.** On `client`: `ip addr add {client} dev eth0`, then `ping -c 2 {server}`.
""",
    """
**Solution.** Sur `client` : `ip addr add {client} dev eth0`. Le réseau /{prefix} compte {usable}
adresses utilisables (2^{bits} − 2).
""": """
**Solution.** On `client`: `ip addr add {client} dev eth0`. The /{prefix} network holds {usable}
usable addresses (2^{bits} − 2).
""",
    """
**Question.**

- nombre d'adresses utilisables par des machines dans ce réseau : @@{usable:[0-9]+}@@
""": """
**Question.**

- number of addresses usable by machines in this network: @@{usable:[0-9]+}@@
""",
    """
**Indice 1.** Le nombre d'adresses d'un réseau /N et les deux adresses réservées : section
@@ref:prefix@@.
""": """
**Hint 1.** The number of addresses of a /N network and the two reserved addresses: section
@@ref:prefix@@.
""",
    "adresse de client": "address of client",
    "server joint client": "server reaches client",
    "adresses utilisables": "usable addresses",
    "Bonus — Une adresse permanente": "Bonus — A permanent address",
    "Bonus : une adresse permanente": "Bonus: a permanent address",
    """
Écrivez l'adresse de `client` dans son fichier `/etc/network/interfaces` (interface `eth0`, méthode
`static`).
""": """
Write the address of `client` in its file `/etc/network/interfaces` (interface `eth0`, method
`static`).
""",
    """
**Indice 1.** La section @@ref:ip-addr@@ dit quel fichier Debian lit au démarrage.
""": """
**Hint 1.** Section @@ref:ip-addr@@ says which file Debian reads at boot.
""",
    """
**Indice 2.** Une interface y est décrite par une ligne `auto` et un bloc `iface <interface> inet static`,
l'adresse sur une ligne `address` en retrait, avec sa longueur de préfixe.
""": """
**Hint 2.** An interface is described there by an `auto` line and an `iface <interface> inet static` block,
the address on an indented `address` line, with the length of its prefix.
""",
    """
**Indice 3.** Dans `/etc/network/interfaces` de `client` :

```
{conf}```
""": """
**Hint 3.** In `/etc/network/interfaces` of `client`:

```
{conf}```
""",
    """
**Solution.** `/etc/network/interfaces` sur `client` :

```
{conf}```
""": """
**Solution.** `/etc/network/interfaces` on `client`:

```
{conf}```
""",
    "adresse dans /etc/network/interfaces": "address in /etc/network/interfaces",
}}
