"""An Active Directory domain with Samba.

What the lab teaches: what a domain is made of (a directory, Kerberos, DNS, file shares) and how to run one
with Samba alone: provisioning a domain controller, its DNS, its accounts and password policies; joining a
Linux workstation (realmd, sssd) and a file server (Samba, winbind); a second controller, the replication and
the roles; the usual breakdowns. Bonus: a web page opened by a Kerberos ticket.

English first (``default_language = "en"``), its French in ``_TRANSLATIONS['fr']``. No form: every point is read in
a directory or measured by the hidden machine ``probe``, which plays the clients.

Machines (image ``ad13``), all on the network ``lan``:

==========  ===========================================================  =======================
machine     role                                                         kind
==========  ===========================================================  =======================
``dc1``     part 1: the controller the student provisions                guest
``dc2``     part 2 and bonus: a controller that is given, to administer  guest
``hq``      parts 3, 4 and 6: the controller of the company (given)      guest, no terminal
``ws3``     part 3: a workstation, sssd                                  guest
``fs4``     part 4: a file server, Samba and winbind                     guest
``dc5a``    part 5: the first controller of a domain (given)             guest, no terminal
``dc5b``    part 5: the second controller the student adds               guest
``ws6a``    part 6: a member whose name resolution is broken             guest
``ws6b``    part 6: a member whose machine account is broken             guest
``web7``    bonus: Apache                                                systemd
``admin``   the students' test client                                    plain
``ns``      the resolver of the site (given)                             plain, no terminal
``probe``   the grader's client                                          plain, hidden
==========  ===========================================================  =======================

A guest is a small Debian 13 with a **kernel of its own** (User Mode Linux, ``lib/uml.py``). A controller writes the
``security.*`` attributes of its sysvol and the accounts of a domain have numbers far above 65536: a rootless machine
(Podman) may not do the first and does not have the second. The root of a guest has both, with every engine, and the
students may reboot these machines.

Four domains: one each for part 1, part 2 (and the bonus) and part 5, and the company's, that parts 3, 4 and 6 share
without sharing an account: no part depends on another. ``hq`` and ``dc5a`` have no terminal, their configuration
would be the answer of part 1; ``ns`` sends the questions about each domain to its controllers.

Parts and points (100 + 6):

1. A domain controller from nothing on ``dc1`` (18): the domain, its DNS records, the forwarder, the reverse zone.
2. Accounts and policies on ``dc2`` (14): units, users, nested groups, length and lockout, a policy for one group.
3. A Linux workstation, ``ws3`` (18): DNS, ``realm join`` into a unit, short names, homes, access for one group.
4. A file server, ``fs4`` (16): ``net ads join``, winbind and its numbers, a share for writers and readers.
5. A second controller, ``dc5b`` (18): the join, the replication both ways, the sysvol, the seven roles.
6. Three tickets (16): one fault drawn per family among four (name resolution, machine account, user account).
7. Bonus on ``web7`` (+6): a service account, its principal and keytab, Apache's ``mod_auth_gssapi``.

What each instance draws (``Data.generate``): the network and the addresses; the four domains with their NetBIOS
names and administrator passwords; every account, group, unit, password, share; the numbers of the policies and of
winbind; the name only the forwarder knows, the logon script, the web name and its page; the three faults.

States: ``initial`` (the three given domains and their accounts, the two members of part 6 and their faults, the test
tools); ``solve_part1`` … ``solve_part6`` and ``solve_bonus`` (one part each, not for students); ``final`` (all of
them: 100 + 6); ``restart_…`` (dc1, dc2, ws3, fs4, dc5b, ws6), the only ones for the students: the machines of a part as
they were at the beginning, and in the given domain what the part had changed there.

Grading: behavioural. ``probe`` reads each directory with the Samba library (lib/ad_probe.py), measures the password
policy of ``dc2`` with an account of its own, writes on each controller of part 5 and reads on the other, asks tickets
from a named controller, opens SMB sessions with a ticket and nothing else; a login is a real ``su`` in a terminal
(lib/login_probe.py). A refusal only counts with the access it protects, so an untouched project has 0 point.

Measured on the image: Samba 4.22, sssd 2.10, realmd 0.17; the facts are in the notes of lib/samba_ad.py.
"""
import hashlib
import random
from collections import namedtuple
from dataclasses import dataclass, field
from ipaddress import IPv4Interface, IPv4Network

from SRE.lib_sre import (Data0, Grade0, NetScheme0, hint, info_subtitle, info_toc, instructor, make_tr, no_tr,
                         sre_state)
from SRE.params import sre_docker_image
import dns
import kerberos
import openldap
import samba
import samba_ad
import uml
from ips import random_ipv4networks
from net_config import set_net_config_entry
from ssh import generate_ed25519_keypair
from state_helpers import WAIT_FOR_SYSTEMD_CMD
from web_hosting import units_cmd, unit_state

default_language = "en"
tr = make_tr(default_language)

title = tr("Active Directory with Samba: a domain, its members, a second controller",
           fr="Active Directory avec Samba : un domaine, ses membres, un second contrôleur")
lab_version = "1.0"
shared_path = False
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 180
eval_before_exit = True
allow_user_states = True              # only "Start ... again" (restart_...)
# The Kathara export would reveal the grader's hidden machine.
export_kathara_project = False

IMAGE = sre_docker_image("ad13")
# The machines with a kernel of their own: their memory in MiB, beside a swap disk (/dev/ubdb, a file with holes).  dc5a and
# dc5b need more: once a second controller has joined, each process of Samba loads the schema for itself at its first request.
# dc5b so grows for some minutes: without the swap disk it is killed at the fourth evaluation, not at the first.
MEMORY = {"dc1": 384, "dc2": 384, "hq": 384, "ws3": 160, "fs4": 160, "dc5a": 448, "dc5b": 640, "ws6a": 160, "ws6b": 160}
SWAP = 512
SWAP_ON = 'mkswap -q /dev/ubdb\nswapon /dev/ubdb\necho "/dev/ubdb none swap sw 0 0" >> /etc/fstab\n'
# At 3.9 MiB a unit of weight, measured: a guest ends up holding all the memory it was given.
WEIGHTS = {"dc1": 95, "dc2": 95, "hq": 95, "dc5a": 111, "dc5b": 161, "ws3": 38, "fs4": 38, "ws6a": 38, "ws6b": 38,
           "web7": 11}
GUEST = {"image": IMAGE, "shell": uml.GUEST_SHELL}
PLAIN = {"image": IMAGE, "weight": 1}
HOSTS = tuple(MEMORY) + ("web7", "admin", "ns", "probe")

COMPANIES = ("harbor", "meridian", "northwind", "bluepeak", "silvermoor", "redcliff", "oakfield", "stormgate",
             "larkspur", "ironwood")
PREFIXES = ("ad", "corp", "int", "dir")
USERS = ("alice", "bruno", "chloe", "david", "elena", "farid", "greta", "hugo", "ines", "jonas", "karim", "lea",
         "marco", "nadia", "oscar", "priya", "quentin", "rosa", "samir", "tessa", "ulrich", "vera", "walid", "xenia")
SURNAMES = ("Arnold", "Becker", "Castel", "Dupin", "Evans", "Fabre", "Garnier", "Holt", "Ivanov", "Jansen")
PASSWORD_WORDS = ("Maple", "Walnut", "Quartz", "Willow", "Copper", "Meadow", "Falcon", "Cedar", "Ember", "Lagoon")
GROUPS = ("analysts", "planners", "designers", "buyers", "testers", "auditors", "drivers", "curators", "editors",
          "trainers", "pilots", "brokers")
SITES = ("Berlin", "Oslo", "Lisbon", "Dublin", "Vienna", "Prague", "Turin", "Ghent")
DEPARTMENTS = ("Engineering", "Logistics", "Finance", "Research", "Support")
WORKSTATION_UNITS = ("Workstations", "Desktops", "Laptops", "Stations")
KIOSK_UNITS = ("Kiosks", "Counters", "Terminals", "Displays")
SHARES = ("plans", "contracts", "blueprints", "tenders", "surveys")
SHARE_ROOT = "/srv/share"
FORWARDED_HOSTS = ("printer", "depot", "gateway", "scanner")
WEB_HOSTS = ("intranet", "wiki", "portal", "timesheets")
WEB_PATHS = ("docs", "internal", "notes", "staff")
RETIRED_CONTROLLERS = ("dc-old", "srv-ad1", "pdc01", "winsrv3")
CONTROLLERS_UNIT = "Domain Controllers"
# the seven roles are one operation (samba-tool fsmo transfer --role=all)

# one fault per ticket of part 6, drawn in its family
NAME_FAULTS = ("resolver", "hosts", "ad_server", "discovery")
MACHINE_FAULTS = ("password", "disabled", "deleted", "keytab")
USER_FAULTS = ("disabled", "expired", "must_change", "group")

# the given controllers and the domain of each (Data.domains)
GIVEN = {"dc2": "lab", "hq": "hq", "dc5a": "pair"}

NO_RESOLVER = "# no DNS server is configured on this machine yet\n"
SERVER_TRUST_ACCOUNT = 0x2000
HTTP_KEYTAB = "/etc/apache2/http.keytab"
WEB_ROOT = "/var/www/html"
GSSAPI_CONF = "/etc/apache2/conf-available/kerberos-page.conf"
SCRIPT_SHARE = "netlogon"
ENABLE_QUIETLY = "systemctl enable {units} >/dev/null 2>&1; systemctl restart {units}"


class Domain(namedtuple("Domain", "name netbios password")):
    """One of the four domains of an instance."""
    __slots__ = ()

    @property
    def realm(self) -> str:
        return self.name.upper()

    @property
    def base(self) -> str:
        return samba_ad.base_dn(self.name)

    @property
    def administrator(self) -> str:
        """The options of samba-tool that name the administrator."""
        return f"-U Administrator --password={self.password}"

    def host(self, machine: str) -> str:
        return f"{machine}.{self.name}"

    def account(self, user: str) -> str:
        return f"{self.netbios}\\{user}"


def password() -> str:
    """16 characters or more, every class of the complexity rule, nothing a shell reads."""
    first, second = random.sample(PASSWORD_WORDS, 2)
    return f"{first}-{second}-{random.randrange(1000, 10000)}"


def nonce(d, tag: str) -> str:
    """A text of the grader for this instance and this use (the same at every evaluation)."""
    return hashlib.sha256(f"{d.seed}:{tag}".encode()).hexdigest()[:16]


def check_name(d, tag: str, suffix: str = "") -> str:
    """The name of a file or of an account the grader makes (and removes)."""
    return f"sre-check-{nonce(d, tag)[:8]}{suffix}"


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    seed: int = 0
    domains: dict = field(default_factory=dict)         # new, lab, hq, pair -> [name, NetBIOS name, password]
    passwords: dict = field(default_factory=dict)       # account -> password
    # part 1: dc1
    forwarded_name: str = ""        # a name only the resolver of the site knows
    forwarded_address: str = ""
    # part 2: dc2
    site_unit: str = ""
    department_unit: str = ""
    staff: list = field(default_factory=list)           # [login, given name, surname] of the three accounts
    inner_group: str = ""           # the first two accounts; it gets the stricter policy
    outer_group: str = ""           # the inner group and the third account
    min_length: int = 0
    lock_threshold: int = 0
    lock_minutes: int = 0
    group_policy: str = ""
    group_length: int = 0
    # part 3: ws3
    ws_unit: str = ""
    ws_group: str = ""
    ws_user: str = ""
    ws_other: str = ""              # a valid account outside the group
    # part 4: fs4
    share: str = ""
    writers: str = ""
    readers: str = ""
    writer: str = ""
    reader: str = ""
    outsider: str = ""
    id_low: int = 0
    id_high: int = 0
    # part 5: dc5a and dc5b
    pair_user: str = ""
    script_name: str = ""
    script_token: str = ""
    # part 6: ws6a, ws6b and an account
    name_fault: str = ""
    machine_fault: str = ""
    user_fault: str = ""
    kiosk_unit: str = ""
    kiosk_group: str = ""
    kiosk_user: str = ""            # opens a session on both machines once they are repaired
    kiosk_other: str = ""           # a valid account outside the group
    blocked_user: str = ""          # the third ticket
    former_user: str = ""           # an account closed on purpose
    retired_controller: str = ""
    retired_domain: str = ""
    # bonus: web7
    web_name: str = ""
    web_path: str = ""
    web_token: str = ""
    web_user: str = ""
    copy_key: str = ""              # dc2 copies files to web7 with this key
    copy_key_pub: str = ""

    @classmethod
    def generate(cls):
        data = cls(seed=random.randrange(1, 2 ** 31))
        lan = random_ipv4networks(masks=[24], from_private_network=True,
                                  exclude=[IPv4Network("172.17.0.0/16"), IPv4Network("10.0.0.0/16")])[0]
        data.nets.lan = lan
        for name, part in zip(HOSTS + ("retired",), random.sample(range(2, 250), len(HOSTS) + 1)):
            setattr(data.ips, name, IPv4Interface(f"{lan.network_address + part}/{lan.prefixlen}"))

        companies = random.sample(COMPANIES, 6)
        for key, company in zip(("new", "lab", "hq", "pair"), companies):
            data.domains[key] = [f"{random.choice(PREFIXES)}.{company}.test", company.upper(), password()]
        data.retired_domain = f"{random.choice(PREFIXES)}.{companies[4]}.test"
        data.forwarded_name = f"{random.choice(FORWARDED_HOSTS)}-{random.randrange(0x100, 0x1000):03x}.{companies[5]}.test"
        data.forwarded_address = f"203.0.113.{random.randrange(10, 250)}"

        users = random.sample(USERS, 14)
        logins = users[:3]
        (data.ws_user, data.ws_other, data.writer, data.reader, data.outsider, data.pair_user, data.kiosk_user,
         data.kiosk_other, data.blocked_user, data.former_user, data.web_user) = users[3:]
        data.passwords = {user: password() for user in users}
        data.staff = [[login, login.capitalize(), surname]
                      for login, surname in zip(logins, random.sample(SURNAMES, 3))]
        (data.inner_group, data.outer_group, data.ws_group, data.writers, data.readers,
         data.kiosk_group) = random.sample(GROUPS, 6)

        data.site_unit = random.choice(SITES)
        data.department_unit = random.choice(DEPARTMENTS)
        data.min_length = random.randrange(9, 13)
        data.lock_threshold = random.randrange(3, 7)
        data.lock_minutes = random.choice((10, 15, 20, 45))
        data.group_length = random.randrange(14, 17)
        data.group_policy = f"{data.inner_group}-policy"

        data.ws_unit = random.choice(WORKSTATION_UNITS)
        data.kiosk_unit = random.choice(KIOSK_UNITS)
        data.share = random.choice(SHARES)
        data.id_low = 10000 * random.randrange(10, 40)
        data.id_high = data.id_low + 49999

        data.script_name = f"logon-{random.randrange(0x1000, 0x10000):04x}.cmd"
        data.script_token = f"{random.getrandbits(48):012x}"

        data.name_fault = random.choice(NAME_FAULTS)
        data.machine_fault = random.choice(MACHINE_FAULTS)
        data.user_fault = random.choice(USER_FAULTS)
        data.retired_controller = random.choice(RETIRED_CONTROLLERS)

        data.web_name = random.choice(WEB_HOSTS)
        data.web_path = random.choice(WEB_PATHS)
        data.web_token = f"{random.getrandbits(48):012x}"
        data.copy_key, data.copy_key_pub = generate_ed25519_keypair("root@dc2")
        return data


# ---------------------------------------------------------------------------
# what the states write and the texts show (functions of the instance only)
# ---------------------------------------------------------------------------


def domain(d, key: str) -> Domain:
    return Domain(*d.domains[key])


def ip(d, machine: str) -> str:
    return str(getattr(d.ips, machine).ip)


def hosts_file(d, machine: str, key: str = "", others=()) -> str:
    """``/etc/hosts``: the full name on the LAN address with a domain (*key*), else what an installer writes."""
    if key:
        return samba_ad.render_hosts(machine, ip(d, machine), domain(d, key).name, others)
    return samba_ad.render_hosts(machine)


def resolver_file(d, key: str, *servers: str) -> str:
    return samba_ad.render_resolv_conf([ip(d, server) for server in servers], domain(d, key).name)


def reverse_zone(d) -> str:
    return dns.reverse_zone_name(d.nets.lan)


def written(path: str, text: str) -> str:
    """The here-document that writes *text* in *path*, as a student types it."""
    return f"cat > {path} <<'EOF'\n{text}EOF"


# ---- part 1 ----

def dc1_provision(d) -> str:
    new = domain(d, "new")
    return samba_ad.provision_command(new.name, new.netbios, new.password, ip(d, "ns"))


def dc1_dns_commands(d) -> list:
    new, zone = domain(d, "new"), reverse_zone(d)
    label = dns.reverse_label(d.ips.dc1, d.nets.lan)
    return [f"samba-tool dns zonecreate 127.0.0.1 {zone} {new.administrator}",
            f"samba-tool dns add 127.0.0.1 {zone} {label} PTR {new.host('dc1')} {new.administrator}"]


def dc1_files(d) -> str:
    return "\n".join([written("/etc/hosts", hosts_file(d, "dc1", "new")),
                      written("/etc/resolv.conf", resolver_file(d, "new", "dc1"))])


# ---- part 2 ----

def department_dn(d) -> str:
    """Where the accounts of part 2 go, as samba-tool takes it (without the domain)."""
    return f"OU={d.department_unit},OU={d.site_unit}"


def mail_address(d, login: str) -> str:
    return f"{login}@{domain(d, 'lab').name.partition('.')[2]}"


def dc2_account_commands(d) -> list:
    commands = [f"samba-tool ou add 'OU={d.site_unit}'", f"samba-tool ou add '{department_dn(d)}'"]
    for login, given, surname in d.staff:
        commands.append(f"samba-tool user add {login} {d.passwords[login]} --userou='{department_dn(d)}' "
                        f"--given-name={given} --surname={surname} --mail-address={mail_address(d, login)}")
    first, second, third = (person[0] for person in d.staff)
    return commands + [f"samba-tool group add {d.inner_group}", f"samba-tool group add {d.outer_group}",
                       f"samba-tool group addmembers {d.inner_group} {first},{second}",
                       f"samba-tool group addmembers {d.outer_group} {d.inner_group},{third}"]


def dc2_policy_commands(d) -> list:
    return [f"samba-tool domain passwordsettings set --min-pwd-length={d.min_length} "
            f"--account-lockout-threshold={d.lock_threshold} --account-lockout-duration={d.lock_minutes} "
            f"--reset-account-lockout-after={d.lock_minutes}",
            f"samba-tool domain passwordsettings pso create {d.group_policy} 10 --min-pwd-length={d.group_length}",
            f"samba-tool domain passwordsettings pso apply {d.group_policy} {d.inner_group}"]


# ---- part 3 ----

SHORT_NAMES = ("sed -i -e 's|^use_fully_qualified_names.*|use_fully_qualified_names = False|' "
               f"-e 's|^fallback_homedir.*|fallback_homedir = /home/%u|' {samba_ad.SSSD_CONF}")


def realm_join(d, unit: str) -> str:
    return f"realm join -v --computer-ou='OU={unit}' {domain(d, 'hq').name}"


def realm_join_with_password(d, unit: str) -> str:
    """The same for a state: the password comes from a pipe."""
    return f"echo {domain(d, 'hq').password} | {realm_join(d, unit)} >/dev/null 2>&1"


def realm_permit(d, group: str) -> str:
    return f"realm permit -g {group}@{domain(d, 'hq').name}"


def ws3_commands(d) -> list:
    """After the join."""
    return [realm_permit(d, d.ws_group), SHORT_NAMES, "pam-auth-update --enable mkhomedir",
            "systemctl restart sssd"]


# ---- part 4 ----

def share_dir(d) -> str:
    return f"{SHARE_ROOT}/{d.share}"


def share_options(d) -> dict:
    hq = domain(d, "hq")
    return {"path": share_dir(d), "read only": "yes",
            "valid users": f'@"{hq.account(d.writers)}" @"{hq.account(d.readers)}"',
            "write list": f'@"{hq.account(d.writers)}"', "force group": f'"{hq.account(d.writers)}"',
            "create mask": "0660", "directory mask": "2770"}


def fs4_conf(d) -> str:
    hq = domain(d, "hq")
    return samba_ad.render_member_smb_conf(hq.name, hq.netbios, d.id_low, d.id_high, {d.share: share_options(d)})


def fs4_directory_commands(d) -> list:
    return [f"mkdir -p {share_dir(d)}", f"chgrp {d.writers} {share_dir(d)}", f"chmod 2770 {share_dir(d)}"]


# ---- part 5 ----

def dc5b_join(d) -> str:
    pair = domain(d, "pair")
    return (f"samba-tool domain join {pair.name} DC {pair.administrator} --dns-backend=SAMBA_INTERNAL "
            f"--option='dns forwarder = {ip(d, 'ns')}'")


def dc5b_sysvol_commands(d) -> list:
    pair = domain(d, "pair")
    return [f"smbclient //{pair.host('dc5a')}/sysvol {pair.administrator} "
            f"-c 'recurse; prompt; lcd {samba_ad.SYSVOL}; mget {pair.name}'",
            "samba-tool ntacl sysvolreset"]


def dc5b_roles(d) -> str:
    return f"samba-tool fsmo transfer --role=all {domain(d, 'pair').administrator}"


# ---- part 6 ----

def on_hq(d, command: str) -> str:
    """A samba-tool command about the company's domain, as typed on another machine."""
    hq = domain(d, "hq")
    return f"samba-tool {command} -H ldap://{hq.host('hq')} {hq.administrator}"


def user_repair(d) -> dict:
    """What each fault of the third ticket needs (samba-tool, without the server)."""
    user = d.blocked_user
    return {"disabled": f"user enable {user}", "expired": f"user setexpiry {user} --days=365",
            "must_change": f"user setpassword {user} --newpassword={d.passwords[user]}",
            "group": f"group addmembers {d.kiosk_group} {user}"}


def kiosk_login(d, user: str) -> str:
    return f"{user}@{domain(d, 'hq').name}"


# ---- bonus ----

def web_host(d) -> str:
    return domain(d, "lab").host(d.web_name)


def web_url(d) -> str:
    return f"http://{web_host(d)}/{d.web_path}/"


def service_account(d) -> str:
    return f"svc-{d.web_name}"


def service_principal(d) -> str:
    return f"HTTP/{web_host(d)}"


def dc2_keytab_commands(d) -> list:
    lab, account = domain(d, "lab"), service_account(d)
    return [f"samba-tool user add {account} --random-password",
            f"samba-tool spn add {service_principal(d)} {account}",
            f"net ads enctypes set {account} 24 -U Administrator%{lab.password}",
            f"samba-tool domain exportkeytab /root/http.keytab --principal={service_principal(d)}",
            f"scp /root/http.keytab root@{ip(d, 'web7')}:{HTTP_KEYTAB}",
            "rm /root/http.keytab"]


def gssapi_conf(d) -> str:
    return (f'<Location "/{d.web_path}/">\n'
            "    AuthType GSSAPI\n"
            '    AuthName "Domain account"\n'
            f"    GssapiCredStore keytab:{HTTP_KEYTAB}\n"
            "    Require valid-user\n"
            "</Location>\n")


WEB7_RIGHTS = [f"chown root:www-data {HTTP_KEYTAB}", f"chmod 640 {HTTP_KEYTAB}"]
WEB7_ENABLE = ["a2enmod auth_gssapi", "a2enconf kerberos-page", "systemctl restart apache2"]


# ---- what the grader's machine is told ----

def probe_specs(d) -> dict:
    """The specifications of lib/ad_probe.py, by name."""
    new, lab, hq, pair = (domain(d, key) for key in ("new", "lab", "hq", "pair"))
    named = samba_ad.by_name

    def unit(name):
        return {"filter": f"(&(objectClass=organizationalUnit)(ou={name}))"}

    def server(machine, of):
        return samba_ad.connection(ip(d, machine), of.name, of.netbios, of.password)

    account = ("givenName", "sn", "mail", "userAccountControl", "memberOf")
    staff = {f"user{i}": named(person[0], *account) for i, person in enumerate(d.staff)}
    return {
        "new": server("dc1", new),
        "accounts": {**server("dc2", lab), "search": {
            "site": unit(d.site_unit), "department": unit(d.department_unit), **staff,
            "inner": named(d.inner_group, "memberOf"), "outer": named(d.outer_group, "memberOf")}},
        "policy": {**server("dc2", lab), "check_user": check_name(d, "policy"), "group": d.inner_group,
                   "lengths": [d.min_length - 1, d.min_length], "most_failures": d.lock_threshold + 2,
                   "group_lengths": [d.group_length - 1, d.group_length]},
        "company": {**server("hq", hq), "search": {
            "ws3": named("WS3$", "userAccountControl"), "fs4": named("FS4$", "userAccountControl"),
            "ws6b": named("WS6B$", "userAccountControl"), "kiosk_group": named(d.kiosk_group),
            "blocked": named(d.blocked_user, "userAccountControl", "memberOf"),
            "other": named(d.kiosk_other, "memberOf"), "former": named(d.former_user, "userAccountControl")}},
        "second": {**server("dc5b", pair), "search": {"dc5b": named("DC5B$", "userAccountControl")}},
        "replication": {**server("dc5b", pair), "object": f"CN={d.pair_user},CN=Users,{pair.base}",
                        "first": {"name": pair.host("dc5a"), "address": ip(d, "dc5a")},
                        "second": {"name": pair.host("dc5b"), "address": ip(d, "dc5b")}},
        "service": {**server("dc2", lab), "search": {
            "service": {"filter": f"(servicePrincipalName={service_principal(d)})",
                        "attributes": ["sAMAccountName", "objectClass", "userAccountControl"]}}},
    }


def given_accounts(d) -> dict:
    """Units, accounts and groups that ``initial`` makes in the three given domains; ``part6``: those of the company that
    part 6 alone uses."""
    def users(*names):
        return [{"name": name, "password": d.passwords[name], "given": name.capitalize()} for name in names]

    part6 = {"users": users(d.kiosk_user, d.kiosk_other, d.blocked_user, d.former_user),
             "groups": {d.kiosk_group: [d.kiosk_user, d.former_user]
                        + ([] if d.user_fault == "group" else [d.blocked_user])}}
    return {
        "lab": {"users": users(d.web_user)},
        "pair": {"users": users(d.pair_user)},
        "hq": {"units": [f"OU={d.ws_unit}", f"OU={d.kiosk_unit}"],
               "users": users(d.ws_user, d.ws_other, d.writer, d.reader, d.outsider) + part6["users"],
               "groups": {d.ws_group: [d.ws_user], d.writers: [d.writer], d.readers: [d.reader], **part6["groups"]}},
        "part6": part6,
    }


def site_resolver(d) -> str:
    domains = {domain(d, key).name: [ip(d, machine) for machine in machines]
               for key, machines in (("new", ("dc1",)), ("lab", ("dc2",)), ("hq", ("hq",)), ("pair", ("dc5a", "dc5b")))}
    return samba_ad.render_site_resolver(
        domains, records=[(d.forwarded_name, d.forwarded_address)],
        pointers=[(ip(d, "hq"), domain(d, "hq").host("hq")), (ip(d, "dc5a"), domain(d, "pair").host("dc5a"))])


# ---------------------------------------------------------------------------
# the course (Informations tab): the same for every instance
# ---------------------------------------------------------------------------


def _course():
    return (
        no_tr("## ") + title + no_tr("\n")
        + tr("**Contents**\n") + info_toc()
        + info_subtitle(tr("What a domain is"), tag="overview")
        + tr("""
On ten machines, ten lists of accounts can be kept by hand. On five hundred, the accounts must be in
**one** place that every machine asks: that is a **domain**. Active Directory, Microsoft's domain since
Windows 2000, is four well-known services that work together on a server called a **domain controller**
(DC):

| service | port | what it does in the domain |
|---------|------|----------------------------|
| **DNS** | 53 | tells the machines where the controllers are |
| **Kerberos** | 88 (464 to change a password) | proves who somebody is, without sending a password to each server |
| **LDAP** | 389 (636 with TLS) | the directory: accounts, groups, machines, policies |
| **SMB** | 445 | the shares `sysvol` and `netlogon`: logon scripts and group policies |

There are also RPC services (port 135 and high ports), used to join the domain, to administer it and to
replicate it.

**Samba** plays every role with free software: the controller itself, for Windows and Linux clients
(this lab), or a mere member of a domain. A Samba domain behaves like a Windows one at the functional
level 2008 R2, the default of `samba-tool domain provision`.

A domain has three names, and a machine may ask for any of them:

| name | example | where it is used |
|------|---------|------------------|
| the DNS domain | `ad.example.org` | the names of the machines: `dc.ad.example.org` |
| the Kerberos realm | `AD.EXAMPLE.ORG` | the same name **in capitals**: `zoe@AD.EXAMPLE.ORG` |
| the NetBIOS name | `EXAMPLE` | the short name, 15 characters at most: `EXAMPLE\\zoe` |

- The DNS domain of a directory is a sub-domain kept for it (`ad.example.org`, not `example.org`): the
  controllers answer for the whole zone, and the web site of the company is in the other one.
- A machine of the domain has an account too, as a user does: its name in capitals followed by `$`
  (`PC7$`), with a password that it chose when it joined.
- In the directory each object has a **distinguished name** (DN), read from right to left:
  `CN=Zoe Martin,OU=Sales,OU=Paris,DC=ad,DC=example,DC=org`.

The machines of the lab run Debian 13: Samba 4.22, sssd 2.10, realmd 0.17. No service starts by itself:
`systemctl enable --now <unit>` starts one now and at every boot; `journalctl -u <unit>` says why it did
not start.
""")
        + info_subtitle(tr("DNS, on which everything depends"), tag="dns")
        + tr("""
Nobody configures the address of a controller on a workstation: the workstation asks the DNS. The
controllers publish **SRV** records, which give the name and the port of a service:

```
$ dig +noall +answer SRV _ldap._tcp.ad.example.org
_ldap._tcp.ad.example.org. 900 IN SRV 0 100 389 dc.ad.example.org.
```

`_kerberos._udp.ad.example.org` gives the port 88 in the same way. So the first rule of a domain:
**every machine of the domain uses a controller as its DNS server** (`nameserver` in
`/etc/resolv.conf`), and the controller uses itself. A machine with another resolver finds no domain at
all, unless this resolver sends the questions about the domain to the controllers.

Samba has a DNS server of its own (the backend `SAMBA_INTERNAL`):

- it answers for the zone of the domain, which is stored in the directory, and lets the members register
  their name;
- it sends every other question to **one** resolver, the parameter `dns forwarder` of
  `/etc/samba/smb.conf`. If this resolver does not answer, each lookup of an outside name waits until it
  gives up, and logins become slow;
- it creates no **reverse zone** (address → name) by itself.

`samba-tool dns` changes the zones while the server runs; the password of the administrator is asked, or
given with `--password=`:

```
samba-tool dns zonelist 127.0.0.1 -U Administrator
samba-tool dns add 127.0.0.1 ad.example.org www A 192.0.2.80 -U Administrator
samba-tool dns zonecreate 127.0.0.1 2.0.192.in-addr.arpa -U Administrator
samba-tool dns add 127.0.0.1 2.0.192.in-addr.arpa 80 PTR www.ad.example.org -U Administrator
```

The first argument is the server to change. The zone `2.0.192.in-addr.arpa` holds the addresses of
192.0.2.0/24 (the bytes of the network in the reverse order); in it, the name of the record is the last
byte of the address. An address without a reverse record is no trouble for the domain; an address of a
controller whose reverse record gives **another name** is: joining then fails with *Server not found in
Kerberos database*.
""")
        + info_subtitle(tr("Kerberos in five minutes"), tag="kerberos")
        + tr("""
Kerberos replaces "send your password to each server" by tickets, given by the **KDC** (key distribution
center), which is a service of each controller:

1. `zoe` proves once to the KDC that she knows her password and receives a **ticket-granting ticket**
   (TGT), valid for ten hours.
2. To open a service, her machine shows the TGT to the KDC and receives a **service ticket** for the
   name of this service (`cifs/srv9.ad.example.org`, `HTTP/www.ad.example.org`).
3. The server reads the service ticket with its own secret key. It asks nobody, and never sees a
   password.

```
$ kinit zoe@AD.EXAMPLE.ORG
Password for zoe@AD.EXAMPLE.ORG:
$ klist
$ kdestroy
```

`klist` lists the tickets, `kdestroy` forgets them. `/etc/krb5.conf` is almost empty in a domain, since
the DNS gives the KDC:

```
[libdefaults]
    default_realm = AD.EXAMPLE.ORG
    dns_lookup_realm = false
    dns_lookup_kdc = true
```

With `default_realm`, `kinit zoe` is enough. The messages of `kinit` name the cause:

| message | cause |
|---------|-------|
| *Cannot find KDC for realm* | the DNS does not know this domain: wrong resolver, or a misspelt realm |
| *Client '...' not found in Kerberos database* | no such account |
| *Password incorrect* | the account exists, the password is wrong |
| *Client's credentials have been revoked* | the account is disabled, has expired, or is locked |
| *Password expired. You must change it now* | the password must be changed at this login |
| *Clock skew too great* | the clocks differ by more than five minutes |

**The clock.** A ticket request carries the time, so that nobody can record it and replay it later: the
KDC refuses a request that is more than **five minutes** away from its own clock. All the machines of a
domain follow the same time source, usually the controllers. (`kinit` hides a wrong clock when it can:
it reads the time in the refusal of the KDC and tries again, unless `kdc_timesync = 0` is in
`krb5.conf`. Windows and most of the other clients just fail.)

**The keys.** The secret key of an account comes from its password, in several forms: AES, or RC4, the
form of Windows 2000, now considered broken. What a service accepts is written in its account.
""")
        + info_subtitle(tr("Creating a domain: the first controller"), tag="provision")
        + tr("""
Before anything else, give the machine its final name and a fixed address. In `/etc/hosts` its **full
name** must be on the address of its network card, not on the 127.0.1.1 that an installer writes:

```
127.0.0.1 localhost
192.0.2.10 dc.ad.example.org dc
```

`samba-tool domain provision` creates the directory, the DNS zone, the keys and a new
`/etc/samba/smb.conf`. It refuses to run over the file of the package, which must be removed first:

```
rm /etc/samba/smb.conf
samba-tool domain provision --realm=AD.EXAMPLE.ORG --domain=EXAMPLE --server-role=dc \\
    --dns-backend=SAMBA_INTERNAL --adminpass='Blue-Canary-77' --option='dns forwarder = 192.0.2.53'
```

| option | meaning |
|--------|---------|
| `--realm` | the DNS domain, in capitals |
| `--domain` | the NetBIOS name (the option has a misleading name) |
| `--adminpass` | the password of the account `Administrator`: 7 characters or more, of three kinds among capitals, small letters, digits and signs |
| `--option='dns forwarder = ...'` | the resolver for the names outside the domain; without it, the first `nameserver` of `/etc/resolv.conf` is written |

Then, **in this order**:

1. copy `/var/lib/samba/private/krb5.conf`, which the command has just written, to `/etc/krb5.conf`;
2. make the machine its own resolver in `/etc/resolv.conf`: at its first start the controller registers
   its records, and it asks the resolver of the machine where to do it;
3. start the controller: `systemctl enable --now samba-ad-dc`.

A controller runs **one** unit, `samba-ad-dc`, which starts its own file server and its own winbind. The
units `smbd`, `nmbd` and `winbind` are for the members, never for a controller.

Check from the outside, as a client would:

```
dig @192.0.2.10 SRV _ldap._tcp.ad.example.org
kinit Administrator@AD.EXAMPLE.ORG
smbclient -L //dc.ad.example.org -N
ldapsearch -x -LLL -H ldap://dc.ad.example.org -s base -b '' defaultNamingContext
```

To start again after a mistake: stop the unit, remove `/etc/samba/smb.conf` and provision again. The new
domain replaces the old one.
""")
        + info_subtitle(tr("Accounts, groups and organizational units"), tag="accounts")
        + tr("""
`samba-tool` does on the command line what the Windows consoles do. On a controller, root needs no
password:

```
samba-tool ou add 'OU=Paris'
samba-tool ou add 'OU=Sales,OU=Paris'
samba-tool user add zoe 'Blue-Canary-77' --userou='OU=Sales,OU=Paris' \\
    --given-name=Zoe --surname=Martin --mail-address=zoe@example.org
samba-tool group add accounting
samba-tool group addmembers accounting zoe,yann
samba-tool user show zoe
samba-tool group listmembers accounting
```

- An **organizational unit** (OU) is a folder of the directory. It serves to sort the objects, to
  delegate their administration and to apply group policies; it gives no right by itself. Its DN is
  given without the domain, the child first. Without `--userou`, an account goes to the container
  `CN=Users`.
- A **group** gives rights. A group may be a member of a group: whoever is in the inner one has the
  rights of the outer one, and arrivals are handled in one place.
- `samba-tool user` also has `list`, `disable`, `enable`, `unlock`, `setexpiry`, `setpassword`, `move`,
  `delete`.
- `ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=zoe)'` shows an object as it is stored.

**From another machine**, add the server and an account that has the right to do it. Everything can be
administered this way, without a session on the controller:

```
samba-tool user list -H ldap://dc.ad.example.org -U Administrator
samba-tool group listmembers accounting -H ldap://dc.ad.example.org -U Administrator
```
""")
        + info_subtitle(tr("Password policies"), tag="policies")
        + tr("""
One policy applies to the whole domain:

```
samba-tool domain passwordsettings show
samba-tool domain passwordsettings set --min-pwd-length=8 --account-lockout-threshold=10 \\
    --account-lockout-duration=60 --reset-account-lockout-after=60
```

| setting | default of Samba | meaning |
|---------|------------------|---------|
| `--complexity` | on | three kinds among capitals, small letters, digits and signs |
| `--min-pwd-length` | 7 | the shortest password accepted |
| `--max-pwd-age` | 42 days | after that, it must be changed |
| `--account-lockout-threshold` | 0: never | how many failures lock the account |
| `--account-lockout-duration` | 30 minutes | how long it stays locked (0: until an administrator unlocks it) |
| `--reset-account-lockout-after` | 30 minutes | how long without a failure before the count goes back to zero |

The lockout stops who guesses passwords one after another, and lets a prankster lock everybody out: the
threshold is a compromise. `samba-tool user unlock zoe` opens the account at once. A policy concerns the
**new** passwords: those that exist stay valid.

A **password settings object** (PSO) is a policy for some groups or accounts only, for example a longer
minimum for the administrators:

```
samba-tool domain passwordsettings pso create strong 10 --min-pwd-length=20
samba-tool domain passwordsettings pso apply strong accounting
samba-tool domain passwordsettings pso show-user zoe
```

The number after its name is its **precedence**: when several objects apply to an account, the smallest
number wins. What the command does not set is copied from the policy of the domain at this moment.
`show-user` tells which policy an account really gets.
""")
        + info_subtitle(tr("A Linux workstation in the domain: realmd and sssd"), tag="sssd")
        + tr("""
Three things must know the accounts of the domain on a Linux machine: the name service (NSS: `id zoe`,
`ls -l`), the logins (PAM) and Kerberos. The daemon **sssd** does all three and keeps a cache, so that a
laptop still opens a session without network; **realmd** writes its configuration.

```
realm discover ad.example.org
realm join -v --computer-ou='OU=Machines' ad.example.org
realm list
```

`realm join` asks for the password of `Administrator` (`-U` for another account), then:

- creates the account of the machine (`PC7$`) in the directory, in the unit given, or in `CN=Computers`
  without the option;
- writes the keys of this account in `/etc/krb5.keytab` (`klist -k` lists them);
- writes `/etc/sssd/sssd.conf` and starts `sssd`.

`adcli testjoin -D ad.example.org` tells whether the account of the machine still works. `realm leave`
undoes the join on the machine; the account stays in the directory.

What `realm join` writes can be changed, followed by `systemctl restart sssd`:

| parameter of `[domain/...]` | written by `realm join` | effect |
|------------------------------|--------------------------|--------|
| `use_fully_qualified_names` | `True` | the accounts are named `zoe@ad.example.org`; with `False`, simply `zoe` |
| `fallback_homedir` | `/home/%u@%d` | the home: `%u` = the account, `%d` = the domain |
| `access_provider` | `ad` | every valid account of the domain may open a session |

**Who may open a session?** `realm permit -g accounting@ad.example.org` lets in the members of a group
only (`access_provider = simple`, `simple_allow_groups`). The others still exist on the machine (`id`
shows them), their password is right, and the login is refused.

**The homes.** The accounts are not created on the machine, neither are their homes. A PAM module
creates the home at the first login: `pam-auth-update --enable mkhomedir`.

Test with a real login (`su - zoe` from an ordinary account: root needs no password, and proves
nothing), then `klist` in the session: the login gave a ticket.

sssd remembers what it has seen, right or wrong. `sss_cache -E` marks everything as out of date; to
start afresh, stop `sssd`, remove the files of `/var/lib/sss/db/` and start it again. systemd refuses to
start a service again and again in a few seconds: `systemctl reset-failed sssd` clears the count.
""")
        + info_subtitle(tr("A file server in the domain: Samba and winbind"), tag="winbind")
        + tr("""
A file server that runs Samba joins the domain with Samba's own tools, and **winbind** plays the part of
sssd: `smbd` needs it to check the domain accounts.

Windows names an account by its **SID** (`S-1-5-21-...-1103`), Unix by a number. winbind translates, and
the configuration says how:

```
[global]
   workgroup = EXAMPLE
   realm = AD.EXAMPLE.ORG
   security = ads
   winbind use default domain = yes
   idmap config * : backend = tdb
   idmap config * : range = 3000-7999
   idmap config EXAMPLE : backend = rid
   idmap config EXAMPLE : range = 500000-599999
```

- `idmap config EXAMPLE : ...`, with the NetBIOS name, is for the accounts of the domain. The backend
  **`rid`** adds the last number of the SID to the start of the range: the account 1103 gets the number
  501103, **the same on every server** that has the same lines. The backend `tdb` numbers in the order
  of arrival, differently on each server.
- `idmap config * : ...` is for everything else (the built-in groups). The two ranges must not overlap,
  nor meet the local accounts (1000 and more).
- `winbind use default domain = yes` allows `zoe` where `EXAMPLE\\zoe` would be needed.

The order matters: the file, then `net ads join -U Administrator`, then
`systemctl enable --now winbind smbd`. To check:

```
testparm -s
net ads testjoin
wbinfo -t
wbinfo -i zoe
id zoe
```

A share names the groups with the domain, between double quotes, whatever `winbind use default domain`
says:

```
[ledger]
   path = /srv/share/ledger
   read only = yes
   valid users = @"EXAMPLE\\accounting" @"EXAMPLE\\auditing"
   write list = @"EXAMPLE\\accounting"
   force group = "EXAMPLE\\accounting"
   create mask = 0660
   directory mask = 2770
```

`valid users` says who may connect at all, `write list` who writes although the share is read-only for
the others, `force group` to which group everything belongs, whoever creates it. The Unix permissions of
the directory apply as well: with `force group`, every session acts with this group, so a directory
`root:accounting 2770` is enough for the readers too, and `read only = yes` keeps them from writing.

A client that holds a ticket opens the share without a password; the **name** of the server is then
compulsory (a ticket is for a name, not for an address):

```
kinit zoe@AD.EXAMPLE.ORG
smbclient //srv9.ad.example.org/ledger --use-kerberos=required -c ls
```
""")
        + info_subtitle(tr("A second controller"), tag="second-dc")
        + tr("""
When the only controller stops, nobody opens a session any more. A domain has at least two. They are
equal: each one holds a writable copy of the directory and **replicates** with the others (the last
write wins, attribute by attribute).

A second controller **joins** the domain, it does not provision one. Its resolver must know the domain,
so it is the first controller:

```
rm /etc/samba/smb.conf
samba-tool domain join ad.example.org DC -U Administrator --dns-backend=SAMBA_INTERNAL \\
    --option='dns forwarder = 192.0.2.53'
```

Then as for the first one: `/etc/krb5.conf`, its own address first in `/etc/resolv.conf` (the other
controller second), `systemctl enable --now samba-ad-dc`.

**Replication.** A controller tells the others about a change, or they ask at intervals: some seconds in
one direction, up to a minute in the other in a small Samba domain. To look, and to force it:

```
samba-tool drs showrepl --summary
samba-tool drs replicate <destination> <source> DC=ad,DC=example,DC=org -U Administrator
```

**The sysvol is not replicated by Samba.** The directory `/var/lib/samba/sysvol` holds the logon scripts
(the share `netlogon`) and the group policies. Windows servers replicate it with a protocol that Samba
does not have: it must be copied, at the join and then regularly (`rsync` or `osync` from the controller
where the policies are edited). The access rights are in extended attributes;
`samba-tool ntacl sysvolreset` writes them again after a copy, `samba-tool ntacl sysvolcheck` checks
them.

```
smbclient //dc.ad.example.org/sysvol -U Administrator \\
    -c 'recurse; prompt; lcd /var/lib/samba/sysvol; mget ad.example.org'
samba-tool ntacl sysvolreset
```

**The roles.** Some operations tolerate no conflict and belong to one controller at a time, the holder
of the role (FSMO, *flexible single master operations*):

| role | what depends on it |
|------|--------------------|
| schema master | the changes of the schema of the directory |
| domain naming master | adding or removing domains |
| PDC emulator | the latest passwords, the time, the group policies |
| RID master | the ranges of numbers from which each controller makes its SIDs |
| infrastructure master | the references to the objects of the other domains |
| the two DNS roles | the partitions of the DNS zones |

`samba-tool fsmo show` lists the holders. `samba-tool fsmo transfer --role=all`, run on the **new**
holder, moves them with the agreement of the former one. `fsmo seize` takes them without it: only when
the former holder is dead and will never come back. A controller that is retired is first emptied of its
roles, then removed with `samba-tool domain demote`.
""")
        + info_subtitle(tr("Finding the fault"), tag="troubleshooting")
        + tr("""
"I cannot log in" has three families of causes. Take them in this order, on the machine where it fails:

1. **Does the machine find a controller?** `cat /etc/resolv.conf`, `dig SRV _ldap._tcp.ad.example.org`,
   `getent hosts dc.ad.example.org`. `/etc/hosts` wins over the DNS, and `sssd.conf` may impose a server
   (`ad_server`) or the domain in which the records are searched (`dns_discovery_domain`): both are
   useless in a healthy domain. `kinit zoe@AD.EXAMPLE.ORG` from this machine tests the DNS and the KDC,
   without sssd.
2. **Does the controller still recognize the machine?** `adcli testjoin -D ad.example.org` or
   `net ads testjoin` use the account of the machine. If its account was disabled, deleted or given
   another password, or if `/etc/krb5.keytab` is lost, sssd cannot read the directory, and **no**
   account of the domain exists on this machine any more.
3. **Is it the user?** The machine works for the others. `samba-tool user show zoe` on the controller,
   and `kinit`:

| in `samba-tool user show` | meaning |
|---------------------------|---------|
| `userAccountControl: 512` | an ordinary account (514: disabled; 66048: its password never expires) |
| `accountExpires` | 0 or 9223372036854775807: never; else a date, in units of 100 ns since 1601 |
| `pwdLastSet: 0` | the password must be changed at the next login |
| `lockoutTime` | not 0: locked after too many failures |
| `memberOf` | the groups: is the one that `realm permit` lets in among them? |

What each tool says:

| symptom | family |
|---------|--------|
| `id`: *no such user*, and `kinit`: *Cannot find KDC for realm* | 1 |
| `id`: *no such user*, and `kinit` works | 1 (sssd or `/etc/hosts`) or 2 |
| `adcli testjoin`: *Preauthentication failed*, *credentials have been revoked*, *not found in Kerberos database* | 2 |
| `id` works, `su`: *Authentication failure* | 3: the password or the state of the account |
| `id` works, `su`: *Permission denied* | 3: the account is not among those let in |

`journalctl -u sssd` and the files of `/var/log/sssd/` give the detail. **Repair the cause, not the
symptom**: letting everybody in, or giving an account a password that never expires, makes the call end
and the domain weaker. Joining again is the general repair of the second family: `realm leave`,
`realm join` with the same unit, then the restriction of access, which `realm leave` removed.
""")
        + info_subtitle(tr("A web page opened by a ticket"), tag="web")
        + tr("""
A browser of the domain may open an internal page without asking for a password: the server answers
`401` with the header `WWW-Authenticate: Negotiate`, the browser asks the KDC for a ticket for
`HTTP/www.ad.example.org` and sends it. The server needs the key that reads this ticket:

1. **a service account**, one per service: never a person, never `Administrator`. Its password is
   random, nobody types it;
2. **a principal** (SPN, *service principal name*), the name of the service, attached to this account.
   It holds the name that the users type in their browser;
3. **a keytab**, the file that holds the keys of this principal, copied to the server.

```
samba-tool user add svc-www --random-password
samba-tool spn add HTTP/www.ad.example.org svc-www
net ads enctypes set svc-www 24 -U Administrator
samba-tool domain exportkeytab /root/www.keytab --principal=HTTP/www.ad.example.org
klist -ke /root/www.keytab
```

An account that says nothing of its keys gets tickets encrypted with **RC4**.
`net ads enctypes set ... 24` (8 + 16: AES 128 and AES 256) allows AES alone; do it **before** the
export, which adds to the file if it exists and never removes an old key from it. The export works on a
controller only.

Whoever reads the keytab can read the tickets of the service and forge some: the file belongs to root,
is readable by the group of the server (`www-data` for Apache) and closed to all the others.

In Apache, the module `auth_gssapi` (`a2enmod auth_gssapi`):

```
<Location "/reports/">
    AuthType GSSAPI
    AuthName "Domain account"
    GssapiCredStore keytab:/etc/apache2/www.keytab
    Require valid-user
</Location>
```

With curl, `--negotiate -u :` uses the ticket of `kinit`:
`curl --negotiate -u : http://www.ad.example.org/reports/`. A page that still answers `401` with a
ticket: look at `/var/log/apache2/error.log` (a keytab that Apache cannot read is said *nonexistent or
empty*).
""")
    )


# ---------------------------------------------------------------------------
# the topology and the states
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "dc1": {**GUEST, "weight": WEIGHTS["dc1"], "color": "lightyellow"},
        "dc2": {**GUEST, "weight": WEIGHTS["dc2"], "color": "lightyellow"},
        # given: its configuration would be the answer of part 1
        "hq": {**GUEST, "weight": WEIGHTS["hq"], "color": "lightgrey", "allow_connection": False},
        "ws3": {**GUEST, "weight": WEIGHTS["ws3"], "color": "lightyellow"},
        "fs4": {**GUEST, "weight": WEIGHTS["fs4"], "color": "lightyellow"},
        "dc5a": {**GUEST, "weight": WEIGHTS["dc5a"], "color": "lightgrey", "allow_connection": False},
        "dc5b": {**GUEST, "weight": WEIGHTS["dc5b"], "color": "lightyellow"},
        "ws6a": {**GUEST, "weight": WEIGHTS["ws6a"], "color": "lightcyan"},
        "ws6b": {**GUEST, "weight": WEIGHTS["ws6b"], "color": "lightcyan"},
        "web7": {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init", "weight": WEIGHTS["web7"], "color": "plum"},
        "admin": {**PLAIN, "color": "lightgreen"},
        "ns": {**PLAIN, "color": "lightgrey", "allow_connection": False},
        "probe": {**PLAIN, "hidden": True, "allow_connection": False},          # the grader's client
    }
    _network_specs = {"lan": {"color": "lightcyan"}}
    _topology = {"lan": {name: 0 for name in HOSTS}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = _course()
        self.inside = uml.Inside(self, MEMORY)          # what a state does on a guest, it does in its system

    def _cmds(self, machine, commands, **kwargs):
        for command in commands:
            self.inside.cmd(machine, command, **kwargs)

    # ---- initial: addresses, the three given domains, the two members and their faults, the test tools ----

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for name in MEMORY:
            self._start(name)
        for name in ("web7", "admin", "ns", "probe"):
            set_net_config_entry(self, name, [([getattr(d.ips, name)], [])])
        self._initial_clients()
        self._initial_web7()
        for name in ("dc2", "hq", "dc5a"):
            self._initial_controller(name)
        for name in ("dc1", "ws3", "fs4", "dc5b"):
            self._initial_machine(name)
        self._initial_part6()

    def _start(self, machine, fresh=False):
        """The guest of a machine, on the network and with its swap disk; *fresh*: without anything of what it was."""
        uml.start_guest(self, machine, disks={"b": SWAP}, memory=MEMORY[machine], nets=["eth0"], fresh=fresh)
        uml.guest_script(self, machine, SWAP_ON + uml.network_script({"eth0": [str(getattr(self.data.ips, machine))]}))

    def _initial_clients(self):
        d = self.data
        # ns: each domain asked to its controllers, one name of its own
        self.file("ns", "/etc/unbound/unbound.conf", site_resolver(d))
        self.cmd("ns", "unbound")
        self.file("admin", "/etc/resolv.conf", samba_ad.render_resolv_conf([ip(d, "ns")]))
        # probe: each realm asked to one controller, the names of the servers without any DNS
        domains = {key: domain(d, key) for key in ("new", "lab", "hq", "pair")}
        self.file("probe", samba_ad.KRB5_CONF, samba_ad.render_probe_krb5_conf(
            {domains["new"].name: ip(d, "dc1"), domains["lab"].name: ip(d, "dc2"),
             domains["hq"].name: ip(d, "hq"), domains["pair"].name: ip(d, "dc5b")}))
        self.file("probe", "/etc/hosts", samba_ad.render_hosts("probe", others=[
            (ip(d, "fs4"), domains["hq"].host("fs4")), (ip(d, "hq"), domains["hq"].host("hq")),
            (ip(d, "dc5a"), domains["pair"].host("dc5a")), (ip(d, "dc5b"), domains["pair"].host("dc5b")),
            (ip(d, "web7"), web_host(d))]))
        self.file("probe", "/etc/resolv.conf", NO_RESOLVER)
        samba_ad.install_ad_probe(self, "probe")
        for name, spec in probe_specs(d).items():
            samba_ad.write_spec(self, "probe", name, spec)

    def _start_controller(self, machine, key, resolver, step=1):
        """After the provisioning or the join: Kerberos, the resolver, the unit, and wait until it answers."""
        d, inside = self.data, self.inside
        inside.cmd(machine, f"cp {samba_ad.DC_KRB5_CONF} {samba_ad.KRB5_CONF}", step=step)
        inside.file(machine, "/etc/resolv.conf", resolver_file(d, key, *resolver), step=step)
        inside.cmd(machine, ENABLE_QUIETLY.format(units=samba_ad.DC_UNIT), step=step)
        inside.cmd(machine, samba_ad.dc_ready_cmd(domain(d, key).password), step=step, timeout=90)

    def _populate(self, machine, accounts):
        """Make these accounts (one of :func:`given_accounts`) in the domain of a given controller."""
        of = domain(self.data, GIVEN[machine])
        samba_ad.populate(self.inside, machine, {**samba_ad.connection("127.0.0.1", of.name, of.netbios, of.password),
                                                 **given_accounts(self.data)[accounts]})

    def _initial_controller(self, machine):
        d, inside, key = self.data, self.inside, GIVEN[machine]
        of = domain(d, key)
        inside.file(machine, "/etc/hosts", hosts_file(d, machine, key))
        inside.cmd(machine, f"rm -f {samba_ad.SMB_CONF}")
        inside.cmd(machine, samba_ad.provision_command(of.name, of.netbios, of.password, ip(d, "ns"))
                   + " >/dev/null 2>&1", timeout=90)
        inside.cmd(machine, samba_ad.one_worker_cmd())
        self._start_controller(machine, key, (machine,))
        self._populate(machine, key)
        if machine == "dc5a":       # the logon script to find on the second controller
            script = f"{samba_ad.SYSVOL}/{of.name}/scripts/{d.script_name}"
            inside.file(machine, script, f"@echo {d.script_token}\n")
            inside.cmd(machine, "samba-tool ntacl sysvolreset >/dev/null 2>&1")
        if machine == "dc2":        # the name of web7, and the way to copy a file there
            inside.cmd(machine, f"samba-tool dns add 127.0.0.1 {of.name} {d.web_name} A {ip(d, 'web7')} "
                                f"{of.administrator} >/dev/null")
            inside.file(machine, "/root/.ssh/id_ed25519", d.copy_key, permissions=0o600)
            inside.file(machine, "/root/.ssh/config",
                        "Host *\n    StrictHostKeyChecking accept-new\n    LogLevel ERROR\n", permissions=0o600)
            inside.cmd(machine, "chmod 700 /root/.ssh")

    def _initial_machine(self, machine):
        """A machine of the students (parts 1, 3, 4 and 5): its packages, and nothing configured."""
        d, inside = self.data, self.inside
        inside.file(machine, "/etc/hosts", hosts_file(d, machine))
        inside.file(machine, "/etc/resolv.conf",
                    samba_ad.render_resolv_conf([ip(d, "ns")]) if machine == "dc1" else NO_RESOLVER)
        if machine == "ws3":
            self._sssd_packages(machine)
        if machine == "fs4":
            inside.cmd(machine, samba_ad.nsswitch_cmd("winbind"))

    def _sssd_packages(self, machine):
        """What the packages of sssd do when they are installed on a machine of its own; the test tool of the logins."""
        self.inside.cmd(machine, samba_ad.nsswitch_cmd("sss"))
        self.inside.cmd(machine, "pam-auth-update --package --enable sss >/dev/null 2>&1")
        openldap.install_login_probe(self.inside, machine)

    def _initial_web7(self):
        """Bonus: a page open to everybody, and the way to copy a file from dc2."""
        d = self.data
        self.cmd("web7", WAIT_FOR_SYSTEMD_CMD, timeout=40)
        self.file("web7", f"{WEB_ROOT}/{d.web_path}/index.html",
                  f"<!DOCTYPE html>\n<title>{d.web_path}</title>\n<p>Reference {d.web_token}</p>\n")
        self.cmd("web7", ENABLE_QUIETLY.format(units="apache2"))
        self.file("web7", "/root/.ssh/authorized_keys", d.copy_key_pub + "\n", permissions=0o600)
        self.cmd("web7", "chmod 700 /root/.ssh; systemctl start ssh")

    def _initial_part6(self):
        """The two members join once hq works (step 2), then the three faults (steps 3 and 4)."""
        d, inside = self.data, self.inside
        for name in ("ws6a", "ws6b"):
            self._sssd_packages(name)
            inside.file(name, "/etc/hosts", hosts_file(d, name, "hq"))
            inside.file(name, "/etc/resolv.conf", resolver_file(d, "hq", "hq"))
            inside.cmd(name, "pam-auth-update --package --enable mkhomedir >/dev/null 2>&1")
            self._cmds(name, [realm_join_with_password(d, d.kiosk_unit), realm_permit(d, d.kiosk_group)],
                       step=2, timeout=90)
        self._initial_faults()

    def _initial_faults(self):
        d, inside = self.data, self.inside
        hq, user = domain(d, "hq"), d.blocked_user
        # an account closed on purpose, and the third ticket (the fault "group": given_accounts)
        inside.cmd("hq", f"samba-tool user disable {d.former_user} >/dev/null", step=3)
        if d.user_fault == "disabled":
            inside.cmd("hq", f"samba-tool user disable {user} >/dev/null", step=3)
        if d.user_fault == "expired":
            inside.cmd("hq", f"samba-tool user setexpiry {user} --days=-2 >/dev/null", step=3)
        if d.user_fault == "must_change":
            inside.cmd("hq", f"samba-tool user setpassword {user} --newpassword={d.passwords[user]} "
                             "--must-change-at-next-login >/dev/null", step=3)
        # ws6b: the account of the machine
        if d.machine_fault == "password":
            inside.cmd("hq", f"samba-tool user setpassword 'WS6B$' --newpassword={nonce(d, 'machine')}-Aa1 >/dev/null",
                       step=3)
        if d.machine_fault == "disabled":
            inside.cmd("hq", "samba-tool user disable 'WS6B$' >/dev/null", step=3)
        if d.machine_fault == "deleted":
            inside.cmd("hq", "samba-tool computer delete WS6B >/dev/null", step=3)
        if d.machine_fault == "keytab":
            inside.cmd("ws6b", f"rm -f {samba_ad.KEYTAB}", step=3)
        # ws6a: how the machine finds the controller
        if d.name_fault == "resolver":
            inside.file("ws6a", "/etc/resolv.conf", resolver_file(d, "hq", "retired"), step=3)
        if d.name_fault == "hosts":
            inside.file("ws6a", "/etc/hosts",
                        hosts_file(d, "ws6a", "hq", [(ip(d, "retired"), f"{hq.host('hq')} hq")]), step=3)
        if d.name_fault == "ad_server":
            inside.cmd("ws6a", sssd_line(f"ad_server = {hq.host(d.retired_controller)}"), step=3)
        if d.name_fault == "discovery":
            inside.cmd("ws6a", sssd_line(f"dns_discovery_domain = {d.retired_domain}"), step=3)
        for name in ("ws6a", "ws6b"):
            inside.cmd(name, samba_ad.sssd_restart_cmd(), step=4, timeout=60)

    # ---- the machines of a part as they were at the beginning, for the students ----

    def _forget(self, *computers):
        """The domain of the company without these members."""
        self._cmds("hq", [f"samba-tool computer delete {name.upper()} >/dev/null 2>&1; true" for name in computers],
                   timeout=60)

    @sre_state(user_allowed=True, description=tr("Start dc1 again as at the beginning (part 1 is lost).",
                                                 fr="Recommencer avec dc1 comme au début (la partie 1 est perdue)."))
    def restart_dc1(self):
        self._start("dc1", fresh=True)
        self._initial_machine("dc1")

    @sre_state(user_allowed=True,
               description=tr("Start dc2 again as at the beginning (part 2 and your work on dc2 for the bonus are lost).",
                              fr="Recommencer avec dc2 comme au début (la partie 2 et votre travail sur dc2 pour le bonus sont perdus)."))
    def restart_dc2(self):
        self._start("dc2", fresh=True)
        self._initial_controller("dc2")

    @sre_state(user_allowed=True, description=tr("Start ws3 again as at the beginning (part 3 is lost).",
                                                 fr="Recommencer avec ws3 comme au début (la partie 3 est perdue)."))
    def restart_ws3(self):
        self._forget("ws3")
        self._start("ws3", fresh=True)
        self._initial_machine("ws3")

    @sre_state(user_allowed=True, description=tr("Start fs4 again as at the beginning (part 4 is lost).",
                                                 fr="Recommencer avec fs4 comme au début (la partie 4 est perdue)."))
    def restart_fs4(self):
        self._forget("fs4")
        self._start("fs4", fresh=True)
        self._initial_machine("fs4")

    @sre_state(user_allowed=True,
               description=tr("Start dc5b again as at the beginning, and dc5a with it (part 5 is lost).",
                              fr="Recommencer avec dc5b comme au début, et dc5a avec lui (la partie 5 est perdue)."))
    def restart_dc5b(self):
        """Both: the first controller may have given its roles away, and it knows the second one."""
        for name in ("dc5a", "dc5b"):
            self._start(name, fresh=True)
        self._initial_controller("dc5a")
        self._initial_machine("dc5b")

    @sre_state(user_allowed=True,
               description=tr("Start ws6a and ws6b again as at the beginning, with the three faults (part 6 is lost).",
                              fr="Recommencer avec ws6a et ws6b comme au début, avec les trois pannes (la partie 6 est perdue)."))
    def restart_ws6(self):
        d = self.data
        self._forget("ws6a", "ws6b")
        self._cmds("hq", [f"samba-tool user delete {user} >/dev/null 2>&1; true"
                          for user in (d.kiosk_user, d.kiosk_other, d.blocked_user, d.former_user)]
                   + [f"samba-tool group delete {d.kiosk_group} >/dev/null 2>&1; true"], timeout=60)
        self._populate("hq", "part6")
        for name in ("ws6a", "ws6b"):
            self._start(name, fresh=True)
        self._initial_part6()

    # ---- one helper per part, used by its solve_ state and by final ----

    def _solve_part1(self):
        d = self.data
        new = domain(d, "new")
        self.inside.file("dc1", "/etc/hosts", hosts_file(d, "dc1", "new"))
        self.inside.cmd("dc1", f"systemctl stop {samba_ad.DC_UNIT} 2>/dev/null; rm -f {samba_ad.SMB_CONF}")
        self.inside.cmd("dc1", dc1_provision(d) + " >/dev/null 2>&1", timeout=90)
        self._start_controller("dc1", "new", ("dc1",))
        self.inside.cmd("dc1", f"samba-tool dns zonedelete 127.0.0.1 {reverse_zone(d)} {new.administrator} >/dev/null 2>&1; true")
        self._cmds("dc1", [f"{command} >/dev/null" for command in dc1_dns_commands(d)])

    def _solve_part2(self):
        # a part done halfway: what exists already is left as it is
        self._cmds("dc2", [f"{command} >/dev/null 2>&1; true"
                           for command in dc2_account_commands(self.data) + dc2_policy_commands(self.data)])

    def _solve_part3(self):
        d = self.data
        self.inside.file("ws3", "/etc/resolv.conf", resolver_file(d, "hq", "hq"))
        self.inside.cmd("ws3", "realm leave >/dev/null 2>&1; true", timeout=60)
        self.inside.cmd("ws3", realm_join_with_password(d, d.ws_unit), timeout=90)
        self._cmds("ws3", ws3_commands(d)[:-1])
        self.inside.cmd("ws3", samba_ad.sssd_restart_cmd(), timeout=60)

    def _solve_part4(self):
        d, hq = self.data, domain(self.data, "hq")
        self.inside.file("fs4", "/etc/resolv.conf", resolver_file(d, "hq", "hq"))
        self.inside.cmd("fs4", "systemctl stop smbd winbind 2>/dev/null; true")
        self.inside.file("fs4", samba_ad.SMB_CONF, fs4_conf(d))
        self.inside.cmd("fs4", f"net ads join -U Administrator%{hq.password} >/dev/null", timeout=60)
        self.inside.cmd("fs4", ENABLE_QUIETLY.format(units="winbind smbd"), timeout=60)
        self.inside.cmd("fs4", f"for i in $(seq 40); do getent group {d.writers} >/dev/null && break; sleep 0.5; done", timeout=60)
        self._cmds("fs4", fs4_directory_commands(d))

    def _solve_part5(self):
        d = self.data
        self.inside.file("dc5b", "/etc/hosts", hosts_file(d, "dc5b", "pair"))
        self.inside.cmd("dc5b", f"systemctl stop {samba_ad.DC_UNIT} 2>/dev/null; rm -f {samba_ad.SMB_CONF}")
        self.inside.file("dc5b", "/etc/resolv.conf", resolver_file(d, "pair", "dc5a"))
        self.inside.cmd("dc5b", dc5b_join(d) + " >/dev/null 2>&1", timeout=90)
        self._start_controller("dc5b", "pair", ("dc5b", "dc5a"))
        self._cmds("dc5b", [f"{command} >/dev/null 2>&1" for command in dc5b_sysvol_commands(d)], timeout=60)
        self.inside.cmd("dc5b", dc5b_roles(d) + " >/dev/null", timeout=60)

    def _solve_part6(self):
        """The two members and the account put back as they should be, whatever their fault was."""
        d = self.data
        self._cmds("hq", ["samba-tool computer delete WS6B >/dev/null 2>&1; true"]
                   + [f"samba-tool {command} >/dev/null 2>&1; true" for command in user_repair(d).values()])
        self.inside.file("ws6a", "/etc/hosts", hosts_file(d, "ws6a", "hq"))
        self.inside.file("ws6a", "/etc/resolv.conf", resolver_file(d, "hq", "hq"))
        self.inside.cmd("ws6a", f"sed -i -E '/^(ad_server|dns_discovery_domain) /d' {samba_ad.SSSD_CONF}")
        self.inside.cmd("ws6a", samba_ad.sssd_restart_cmd(), timeout=60)
        self.inside.cmd("ws6b", "realm leave >/dev/null 2>&1; true", step=2, timeout=60)
        self.inside.cmd("ws6b", realm_join_with_password(d, d.kiosk_unit), step=2, timeout=90)
        self.inside.cmd("ws6b", realm_permit(d, d.kiosk_group), step=2)
        self.inside.cmd("ws6b", samba_ad.sssd_restart_cmd(), step=2, timeout=60)

    def _solve_bonus(self):
        d = self.data
        self.inside.cmd("dc2", "rm -f /root/http.keytab")
        self._cmds("dc2", [f"{command} >/dev/null 2>&1; true" for command in dc2_keytab_commands(d)])
        self.inside.file("web7", GSSAPI_CONF, gssapi_conf(d), step=2)
        self._cmds("web7", [f"{command} >/dev/null" for command in WEB7_RIGHTS + WEB7_ENABLE], step=2)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the domain controller dc1)",
                                                  fr="Partie 1 : solution (le contrôleur de domaine dc1)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the accounts and the policies of dc2)",
                                                  fr="Partie 2 : solution (les comptes et les politiques de dc2)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the workstation ws3 in the domain)",
                                                  fr="Partie 3 : solution (le poste de travail ws3 dans le domaine)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the file server fs4 and its share)",
                                                  fr="Partie 4 : solution (le serveur de fichiers fs4 et son partage)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the second controller dc5b)",
                                                  fr="Partie 5 : solution (le second contrôleur dc5b)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the three tickets)",
                                                  fr="Partie 6 : solution (les trois demandes d'assistance)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the page of web7 opened by a ticket)",
                                                  fr="Bonus : solution (la page de web7 ouverte par un ticket)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus.",
                                                  fr="Solution de référence : toutes les parties et le bonus."))
    def final(self):
        """Every grade element at its maximum, bonus included (the lab has no form)."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_bonus()


def sssd_line(line: str) -> str:
    """Add *line* under the title of the domain in sssd.conf (a fault of part 6)."""
    return f"sed -i '/^\\[domain/a {line}' {samba_ad.SSSD_CONF}"


# ---------------------------------------------------------------------------
# texts that depend on what the instance drew
# ---------------------------------------------------------------------------


def dc1_solution_before(d) -> str:
    return "\n".join([
        written("/etc/hosts", hosts_file(d, "dc1", "new")),
        f"rm {samba_ad.SMB_CONF}",
        dc1_provision(d),
        f"cp {samba_ad.DC_KRB5_CONF} {samba_ad.KRB5_CONF}",
        written("/etc/resolv.conf", resolver_file(d, "new", "dc1")),
        f"systemctl enable --now {samba_ad.DC_UNIT}"])


def ws3_solution(d) -> str:
    return "\n".join([written("/etc/resolv.conf", resolver_file(d, "hq", "hq")), realm_join(d, d.ws_unit),
                      *ws3_commands(d), f"id {d.ws_user}"])


def fs4_solution(d) -> str:
    return "\n".join([written("/etc/resolv.conf", resolver_file(d, "hq", "hq")),
                      written(samba_ad.SMB_CONF, fs4_conf(d)), "testparm -s",
                      f"net ads join -U Administrator%{domain(d, 'hq').password}",
                      "systemctl enable --now winbind smbd", f"id {d.writer}", *fs4_directory_commands(d)])


def dc5b_solution_before(d) -> str:
    return "\n".join([
        written("/etc/hosts", hosts_file(d, "dc5b", "pair")),
        written("/etc/resolv.conf", resolver_file(d, "pair", "dc5a")),
        f"rm {samba_ad.SMB_CONF}",
        dc5b_join(d),
        f"cp {samba_ad.DC_KRB5_CONF} {samba_ad.KRB5_CONF}",
        written("/etc/resolv.conf", resolver_file(d, "pair", "dc5b", "dc5a")),
        f"systemctl enable --now {samba_ad.DC_UNIT}"])


def web7_solution(d) -> str:
    return "\n".join(WEB7_RIGHTS + [written(GSSAPI_CONF, gssapi_conf(d))] + WEB7_ENABLE)


def name_fault_text(d):
    hq = domain(d, "hq")
    return {
        "resolver": tr("""
**`ws6a`.** `dig SRV _ldap._tcp.{domain}` gets no answer: `/etc/resolv.conf` names {retired}, where
nothing answers any more. The resolver of a member is its controller, {hq}.

```
sed -i 's/^nameserver .*/nameserver {hq}/' /etc/resolv.conf
systemctl restart sssd
```
"""),
        "hosts": tr("""
**`ws6a`.** `dig` gives the right address of `{controller}`, and `getent hosts {controller}` another
one, {retired}: a line of `/etc/hosts` wins over the DNS. It dates from a former controller.

```
sed '/^{retired} /d' /etc/hosts > /tmp/hosts
cat /tmp/hosts > /etc/hosts
systemctl restart sssd
```
"""),
        "ad_server": tr("""
**`ws6a`.** The DNS and `kinit` work, `id` does not: `/etc/sssd/sssd.conf` imposes
`ad_server = {old_server}`, a controller that no longer exists. Without this line, sssd finds the controllers by the
DNS.

```
sed -i '/^ad_server/d' /etc/sssd/sssd.conf
systemctl restart sssd
```
"""),
        "discovery": tr("""
**`ws6a`.** The DNS and `kinit` work, `id` does not: `/etc/sssd/sssd.conf` says
`dns_discovery_domain = {old_domain}`, so sssd searches the records of the controllers in a former domain. Without this line, it
searches them in its own.

```
sed -i '/^dns_discovery_domain/d' /etc/sssd/sssd.conf
systemctl restart sssd
```
"""),
    }[d.name_fault].format(domain=hq.name, controller=hq.host("hq"), hq=ip(d, "hq"), retired=ip(d, "retired"),
                           old_server=hq.host(d.retired_controller), old_domain=d.retired_domain)


def machine_fault_text(d):
    hq = domain(d, "hq")
    return {
        "password": tr("""
**`ws6b`.** `adcli testjoin -D {domain}` says *Preauthentication failed*: the account `WS6B$` was given
another password than the one whose keys are in `/etc/krb5.keytab`. The machine joins again, in the same
unit, and the access is limited again:

```
realm leave
{join}
{permit}
```
"""),
        "disabled": tr("""
**`ws6b`.** `adcli testjoin -D {domain}` says that the *credentials have been revoked*: the account
`WS6B$` is disabled in the directory (`userAccountControl` 69634 in place of 69632). It is enabled
again, then sssd restarted:

```
{enable}
systemctl restart sssd
```
"""),
        "deleted": tr("""
**`ws6b`.** `adcli testjoin -D {domain}` says that the client is *not found in Kerberos database*: the
account `WS6B$` was deleted from the directory. The machine joins again, in the same unit, and the
access is limited again:

```
realm leave
{join}
{permit}
```
"""),
        "keytab": tr("""
**`ws6b`.** `/etc/krb5.keytab` no longer exists: the machine has lost the keys of its account, and sssd
does not start (`systemctl status sssd`, `journalctl -u sssd`). The machine joins again, in the same
unit, and the access is limited again:

```
realm leave
{join}
{permit}
```
"""),
    }[d.machine_fault].format(domain=hq.name, join=realm_join(d, d.kiosk_unit), permit=realm_permit(d, d.kiosk_group),
                              enable=on_hq(d, "user enable 'WS6B$'"))


def user_fault_text(d):
    return {
        "disabled": tr("""
**`{user}`.** `kinit` says that the *credentials have been revoked* and `samba-tool user show` gives
`userAccountControl: 514`: the account is disabled.

```
{repair}
```
"""),
        "expired": tr("""
**`{user}`.** `kinit` says that the *credentials have been revoked*, `userAccountControl` is 512, and
`accountExpires` is a date in the past: the account has expired. It gets a new date (`--noexpiry` would
also make its **password** eternal):

```
{repair}
```
"""),
        "must_change": tr("""
**`{user}`.** `kinit` says *Password expired. You must change it now* and `pwdLastSet` is 0: the
password must be changed at the next login. The agreed password is set again, without this condition:

```
{repair}
```
"""),
        "group": tr("""
**`{user}`.** `kinit` works: the password and the account are right. `samba-tool user show` gives no
`memberOf`: the account is not in `{group}`, the only group that may open a session on these machines.

```
{repair}
```
"""),
    }[d.user_fault].format(user=d.blocked_user, group=d.kiosk_group, repair=on_hq(d, user_repair(d)[d.user_fault]))


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------

UPLOAD_TMP = "/tmp/.sre-up"
DOWNLOAD_TMP = "/tmp/.sre-down"


def _srv_targets(result) -> set:
    """``{(port, server)}`` of the SRV records of an answer."""
    found = set()
    for record in result.rrs("SRV"):
        parts = record.rdata.split()
        if len(parts) == 4:
            found.add((parts[2], parts[3].rstrip(".").lower()))
    return found


def _addresses(result) -> set:
    return {record.rdata for record in result.rrs("A")}


def _logged_in(login, user: str) -> bool:
    """A login of the probe opened a session of *user* (under its short name or its full one)."""
    return bool(login) and login.get("ok") is True and samba_ad.short_name(login.get("login") or "") == user


def _login_refused(login) -> bool:
    """The machine asked for the password and opened no session."""
    return bool(login) and login.get("prompted") is True and login.get("ok") is False


class Grade(Grade0):

    def grade(self):
        d = self.get_data()
        pw = d.passwords
        new, lab, hq, pair = (domain(d, key) for key in ("new", "lab", "hq", "pair"))
        dc1, dc2, dc5b = ip(d, "dc1"), ip(d, "dc2"), ip(d, "dc5b")

        inside = uml.Inside(self, MEMORY)           # a test of a guest runs in its system

        def run(machine, command, step=1, timeout=20):
            return inside.test(machine, command, step=step, timeout=timeout, allow_error=True)[0]

        # ------------------------------------------------------------------
        # every test is registered here, on every pass (no short-circuit)
        # ------------------------------------------------------------------

        # ---- part 1: dc1 ----
        new_directory = samba_ad.ad_directory(self, "probe", "new")
        new_ticket = samba_ad.ticket(self, "probe", "Administrator", new.name, new.password, "new")
        new_ldap = dns.dig_query(self, "probe", dc1, f"_ldap._tcp.{new.name} SRV")
        new_kerberos = dns.dig_query(self, "probe", dc1, f"_kerberos._udp.{new.name} SRV")
        new_address = dns.dig_query(self, "probe", dc1, f"{new.host('dc1')} A")
        forwarded = dns.dig_query(self, "probe", dc1, f"{d.forwarded_name} A", timeout=3)
        pointer = dns.dig_query(self, "probe", dc1, f"-x {dc1}", timeout=3)
        dc1_ticket = kerberos.kinit_test(inside, "dc1", "Administrator", new.password, "/tmp/.sre-cc-self")
        dc1_units = run("dc1", units_cmd([samba_ad.DC_UNIT]))

        # ---- part 2: dc2 ----
        accounts = samba_ad.ad_directory(self, "probe", "accounts")
        staff_tickets = [samba_ad.ticket(self, "probe", person[0], lab.name, pw[person[0]], f"staff{i}")
                         for i, person in enumerate(d.staff)]
        policy = samba_ad.ad_policy(self, "probe", "policy")

        # ---- parts 3, 4 and 6: the directory of the company ----
        company = samba_ad.ad_directory(self, "probe", "company")

        # ---- part 3: ws3 ----
        ws3_dns = dns.parse_dig(run("ws3", f"dig +time=3 +tries=1 SRV _ldap._tcp.{hq.name} 2>&1"))
        ws3_join = samba_ad.parse_testjoin(run("ws3", samba_ad.testjoin_cmd(hq.name)))
        ws3_id = samba_ad.parse_domain_id(run("ws3", f"id {d.ws_user} 2>&1"))
        ws3_login = openldap.login_probe(inside, "ws3", "su", d.ws_user, pw[d.ws_user], timeout=20, klist=True)
        ws3_refused = openldap.login_probe(inside, "ws3", "su", d.ws_other, pw[d.ws_other], timeout=20)

        # ---- part 4: fs4 ----
        server = hq.host("fs4")
        written_file, refused_file = check_name(d, "p4-writer", ".txt"), check_name(d, "p4-reader", ".txt")
        fs4_units = run("fs4", units_cmd([samba.SMBD_UNIT, "winbind"]))
        fs4_join = samba_ad.parse_testjoin(run("fs4", samba_ad.testjoin_cmd()))
        writer_id, reader_id = (samba_ad.parse_domain_id(run("fs4", f"id '{hq.account(user)}' 2>&1"))
                                for user in (d.writer, d.reader))
        writer = samba_ad.ticket_session(self, "probe", f"{d.writer}@{hq.realm}", pw[d.writer], server, d.share,
                                         commands=(f"put {UPLOAD_TMP} {written_file}",),
                                         upload=(UPLOAD_TMP, nonce(d, "p4-writer")))
        reader = samba_ad.ticket_session(self, "probe", f"{d.reader}@{hq.realm}", pw[d.reader], server, d.share,
                                         commands=(f"get {written_file} {DOWNLOAD_TMP}", f"put {UPLOAD_TMP} {refused_file}"),
                                         upload=(UPLOAD_TMP, nonce(d, "p4-reader")), download=DOWNLOAD_TMP)
        outsider = samba_ad.ticket_session(self, "probe", f"{d.outsider}@{hq.realm}", pw[d.outsider], server, d.share)
        owner = samba.parse_stat(run("fs4", samba.share_file_stat_cmd(d.share, written_file), step=2))
        run("fs4", samba.share_file_remove_cmd(d.share, (written_file, refused_file)), step=3)

        # ---- part 5: dc5b ----
        second = samba_ad.ad_directory(self, "probe", "second")
        second_ticket = samba_ad.ticket(self, "probe", d.pair_user, pair.name, pw[d.pair_user], "pair")
        second_dns = dns.dig_query(self, "probe", dc5b, f"_kerberos._udp.{pair.name} SRV")
        second_address = dns.dig_query(self, "probe", dc5b, f"{pair.host('dc5b')} A")
        script = samba.smb_session(self, "probe", dc5b, SCRIPT_SHARE, pair.account(d.pair_user), pw[d.pair_user],
                                   commands=(f"get {d.script_name} {DOWNLOAD_TMP}",), download=DOWNLOAD_TMP)
        sysvol = run("dc5b", f"test -d {samba_ad.SYSVOL}/{pair.name}/Policies && samba-tool ntacl sysvolcheck "
                             ">/dev/null 2>&1; echo \"SYSVOL $?\"", timeout=30)
        dc5b_units = run("dc5b", units_cmd([samba_ad.DC_UNIT]))
        replication = samba_ad.ad_replication(self, "probe", "replication")

        # ---- part 6: ws6a, ws6b and the third account ----
        kiosk_logins = {name: openldap.login_probe(inside, name, "su", kiosk_login(d, d.kiosk_user), pw[d.kiosk_user],
                                                   timeout=20) for name in ("ws6a", "ws6b")}
        kiosk_refused = {name: openldap.login_probe(inside, name, "su", kiosk_login(d, d.kiosk_other), pw[d.kiosk_other],
                                                    timeout=20) for name in ("ws6a", "ws6b")}
        ws6b_join = samba_ad.parse_testjoin(run("ws6b", samba_ad.testjoin_cmd(hq.name)))
        blocked_ticket = samba_ad.ticket(self, "probe", d.blocked_user, hq.name, pw[d.blocked_user], "blocked")

        # ---- bonus: web7 ----
        service = samba_ad.ad_directory(self, "probe", "service")
        with_ticket = kerberos.kinit_test(self, "probe", f"{d.web_user}@{lab.realm}", pw[d.web_user], "/tmp/.sre-cc-web",
                                          then=[kerberos.negotiate_curl(web_url(d))])
        without_ticket, without_code = kerberos.parse_http(run("probe", kerberos.plain_curl(web_url(d))))
        keytab = samba_ad.parse_keytab_keys(run("web7", f"klist -ke {HTTP_KEYTAB} 2>&1"))
        keytab_mode = samba.mode_value(run("web7", f"stat -c %a {HTTP_KEYTAB} 2>/dev/null").strip())

        # ------------------------------------------------------------------
        # how the lab works
        # ------------------------------------------------------------------
        self.question_dummy(
            title=tr("How the lab works"),
            hash="79835d857be79b27",
            description=tr("""
Read the **Informations** tab for the theory: each part names the sections it needs. All the machines
are on the network {lan}:

| machine | address | what it is | part |
|---------|---------|------------|------|
| `dc1` | {dc1} | a new machine, to become a controller | 1 |
| `dc2` | {dc2} | the controller of `{lab}` | 2, bonus |
| `hq` | {hq} | the controller of `{company}`, the company's domain (no terminal) | 3, 4, 6 |
| `ws3` | {ws3} | a workstation | 3 |
| `fs4` | {fs4} | a file server | 4 |
| `dc5a` | {dc5a} | the controller of `{pair}` (no terminal) | 5 |
| `dc5b` | {dc5b} | a new machine, to become its second controller | 5 |
| `ws6a`, `ws6b` | {ws6a}, {ws6b} | two workstations of `{company}` that no longer work | 6 |
| `web7` | {web7} | a web server | bonus |
| `admin` | {admin} | your test client | all |
| `ns` | {ns} | the resolver of the site (no terminal) | all |

The domains, and the password of the account `Administrator` of each:

| DNS domain | NetBIOS name | password of `Administrator` | part |
|------------|--------------|------------------------------|------|
| `{new}` | `{new_nb}` | `{new_pw}` | 1 (to create) |
| `{lab}` | `{lab_nb}` | `{lab_pw}` | 2, bonus |
| `{company}` | `{company_nb}` | `{company_pw}` | 3, 4, 6 |
| `{pair}` | `{pair_nb}` | `{pair_pw}` | 5 |

- The parts are independent: do them in any order. Parts 3, 4 and 6 use the same domain with accounts of
  their own.
- `hq` and `dc5a` have no terminal, as in real life: they are administered from the other machines, with
  `samba-tool ... -H ldap://<controller> -U Administrator`.
- `admin` asks `ns`, which sends the questions about each domain to its controllers. It has the clients:
  `kinit`, `smbclient`, `ldapsearch`, `dig`, `curl`.
- Nothing is typed in this tab: the evaluation asks tickets, opens sessions, reads the directories and
  measures the policies from a client of its own. A refusal only counts together with the access it
  protects. The accounts and files named `sre-check-...` are those of the evaluation, which removes
  them.
- `web7`, `admin` and `ns` are ordinary machines; the others are small Debian systems with a **kernel of
  their own**: you may `reboot` them. The terminal comes back by itself after some ten seconds, a domain
  controller answers a few seconds later.
- A service must still be there after a reboot: enable it.
- If a machine is beyond repair, a state *Start ... again as at the beginning* gives you a new one.
""").format(lan=d.nets.lan, new=new.name, lab=lab.name, company=hq.name, pair=pair.name, new_nb=new.netbios,
            lab_nb=lab.netbios, company_nb=hq.netbios, pair_nb=pair.netbios, new_pw=new.password, lab_pw=lab.password,
            company_pw=hq.password, pair_pw=pair.password, **{name: ip(d, name) for name in HOSTS})
            + instructor(tr("""
**For the instructor.** The states `solve_part1` ... `solve_part6`, `solve_bonus` and `final` apply the
solutions. A hidden machine, `probe`, plays the clients: it reads the directories with Samba's Python
library (`lib/ad_probe.py`), measures the password policy of `dc2` with a temporary account, writes on
each controller of part 5 and reads on the other one, asks tickets from a named controller (so without
the DNS) and opens SMB sessions with a ticket alone. The logins are real ones (`su` from an ordinary
account). `hq` and `dc5a` have no terminal because their configuration would be the answer of part 1.
Nine machines are guests of a User Mode Linux kernel (`lib/uml.py`): a rootless machine can neither write
the access rights of the `sysvol` nor hold the numbers of the accounts of a domain, and the lab runs with
every engine. The states `restart_...` are the only ones the students may apply.
""")),
        )

        # ------------------------------------------------------------------
        # part 1
        # ------------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - A domain controller from nothing"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Creating a domain"),
            hash="f7c94b42af2fe34c",
            description=tr("""
Samba is installed on `dc1` ({dc1}), nothing is configured. Make it the first controller of a new
domain:

| | |
|---|---|
| DNS domain | `{domain}` |
| NetBIOS name | `{netbios}` |
| password of `Administrator` | `{password}` |
| resolver for the other names | `ns`, {ns} |

1. The full name of the machine is `{host}`, on the address {dc1}.
2. The controller runs now and starts at every boot.
3. `dc1` is itself a client of its domain: with its own resolver and its own Kerberos configuration,
   `kinit Administrator` works on `dc1` without naming the realm.
4. The names outside the domain are asked to `ns`: `dc1` answers for `{forwarded}`, which only `ns`
   knows.
5. A reverse zone for the network {lan} gives the name of `dc1` for its address.

Test from `admin`: `dig @{dc1} SRV _ldap._tcp.{domain}`, `kinit Administrator@{realm}`,
`dig @{dc1} {forwarded}`, `dig @{dc1} -x {dc1}`. Sections @@ref:overview@@, @@ref:dns@@, @@ref:kerberos@@ and @@ref:provision@@.
""").format(dc1=dc1, domain=new.name, netbios=new.netbios, password=new.password, ns=ip(d, "ns"), host=new.host("dc1"),
            forwarded=d.forwarded_name, lan=d.nets.lan, realm=new.realm)
            + hint(tr("""
**Hint 1.** The command, its options and the order of the steps are in section @@ref:provision@@. The
forwarder and the reverse zone are in section @@ref:dns@@: the reverse zone is made once the controller
runs.
"""))
            + hint(tr("""
**Hint 2.**

- *guess_names: Workgroup ... in smb.conf must match chosen domain*, or a message about the *server
  role*: the file `/etc/samba/smb.conf` of the package is still there. Remove it, and run the command
  again.
- `--realm` takes the DNS domain in capitals, `--domain` the NetBIOS name. Put
  `--option='dns forwarder = ...'` in the command, or write the line in `smb.conf` afterwards and
  restart `samba-ad-dc`.
- Change `/etc/resolv.conf` **before** the first start, or the controller asks `ns` where to register
  its records. If you started it too early, correct the file and restart the unit.
- The controller needs a few seconds after its start. Then `kinit Administrator` on `dc1` tests at once
  the resolver, `/etc/krb5.conf` and the KDC.
- The reverse zone of a /24 network has the first three bytes of the address in the reverse order, then
  `.in-addr.arpa`. In `samba-tool dns add`, the name of the record is the last byte alone, its type
  `PTR`, its value the full name of `dc1`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dc1`, after `rm /etc/samba/smb.conf`:

```
{provision}
```

The two files to write:

```
{files}
```

Copy `/var/lib/samba/private/krb5.conf` to `/etc/krb5.conf`, start the unit
(`systemctl enable --now samba-ad-dc`), wait until `kinit Administrator` works, then:

```
{dns}
```
""").format(provision=dc1_provision(d), files=dc1_files(d), dns="\n".join(dc1_dns_commands(d))), level=3)
            + instructor(tr("""
**Solution.** On `dc1`:

```
{before}
```

After a few seconds, when `kinit Administrator` works:

```
{after}
```

The evaluation reads the directory of `dc1` with the password of `Administrator`, asks a ticket and the
records from another machine, then runs `kinit Administrator` on `dc1` itself.
""").format(before=dc1_solution_before(d), after="\n".join(dc1_dns_commands(d)))),
        )
        dc1_name = new.host("dc1")
        created = (new_directory.connected and samba_ad.same_dn(new_directory.naming_context, new.base)
                   and new_directory.netbios == new.netbios and new_directory.host_name.lower() == dc1_name)
        records = (("389", dc1_name) in _srv_targets(new_ldap) and ("88", dc1_name) in _srv_targets(new_kerberos)
                   and _addresses(new_address) == {dc1})
        reverse = any(dns.same_name(record.rdata, dc1_name) for record in pointer.rrs("PTR"))
        unit = unit_state(dc1_units, samba_ad.DC_UNIT)
        self.add_grade_element(title=no_tr("p1_domain"), max_grade=4, grade_part=part1, grade=4 * int(created),
                               description=tr("dc1: the directory of the domain, with its names and the password asked"))
        self.add_grade_element(title=no_tr("p1_ticket"), max_grade=3, grade_part=part1, grade=3 * int(new_ticket["ok"]),
                               description=tr("dc1: the KDC gives a ticket to Administrator"))
        self.add_grade_element(title=no_tr("p1_records"), max_grade=4, grade_part=part1, grade=4 * int(records),
                               description=tr("dc1: the DNS gives the services and the address of the controller"))
        self.add_grade_element(title=no_tr("p1_forwarder"), max_grade=2, grade_part=part1,
                               grade=2 * int(d.forwarded_address in _addresses(forwarded)),
                               description=tr("dc1: the names outside the domain are asked to the resolver of the site"))
        self.add_grade_element(title=no_tr("p1_reverse"), max_grade=2, grade_part=part1, grade=2 * int(reverse),
                               description=tr("dc1: the reverse zone gives the name of the controller"))
        self.add_grade_element(title=no_tr("p1_own_client"), max_grade=2, grade_part=part1, grade=2 * int(dc1_ticket["ok"]),
                               description=tr("dc1: kinit works on the controller itself, without naming the realm"))
        self.add_grade_element(title=no_tr("p1_service"), max_grade=1, grade_part=part1,
                               grade=int(unit.active and unit.enabled),
                               description=tr("dc1: the controller runs and is enabled at boot"))

        # ------------------------------------------------------------------
        # part 2
        # ------------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - Accounts and password policies"))
        (u1, g1, s1), (u2, g2, s2), (u3, g3, s3) = d.staff
        self.question_dummy(
            section=self.section(0),
            title=tr("Accounts, groups and policies"),
            hash="9ec534a6982cb564",
            description=tr("""
`dc2` ({dc2}) is the controller of `{domain}`. A new team arrives. Everything is done with `samba-tool`
on `dc2`.

**Units.** Create the unit `{site}` at the top of the domain, and in it the unit `{department}`.

**Accounts**, all three in the unit `{department}`:

| account | first name | last name | mail address | password |
|---------|------------|-----------|--------------|----------|
| `{u1}` | {g1} | {s1} | `{m1}` | `{p1}` |
| `{u2}` | {g2} | {s2} | `{m2}` | `{p2}` |
| `{u3}` | {g3} | {s3} | `{m3}` | `{p3}` |

**Groups.** `{inner}` has the members `{u1}` and `{u2}`. `{outer}` has the members `{u3}` and **the
group** `{inner}`.

**Policy of the domain.** A password has {length} characters or more. An account is locked after
{threshold} failures, for {minutes} minutes, and the count of failures goes back to zero after the same
time.

**Policy of a group.** For the members of `{inner}` only, a password has {group_length} characters or
more: a password settings object named `{pso}`.

Test: `kinit {u1}@{realm}` from `admin`; on `dc2`, `samba-tool user setpassword` with a password that is
too short, and `samba-tool domain passwordsettings pso show-user {u1}`. Sections @@ref:accounts@@ and
@@ref:policies@@.

**To see, without points: the clock.** The five minutes of section @@ref:kerberos@@, from `admin`, with
a program that lies about the time to `kinit`:

```
printf '[libdefaults]\\n    kdc_timesync = 0\\n' > /tmp/strict.conf
KRB5_CONFIG=/tmp/strict.conf faketime -f +3m kinit Administrator@{realm}
KRB5_CONFIG=/tmp/strict.conf faketime -f +10m kinit Administrator@{realm}
```
""").format(dc2=dc2, domain=lab.name, realm=lab.realm, site=d.site_unit, department=d.department_unit, u1=u1, u2=u2, u3=u3,
            g1=g1, g2=g2, g3=g3, s1=s1, s2=s2, s3=s3, m1=mail_address(d, u1), m2=mail_address(d, u2),
            m3=mail_address(d, u3), p1=pw[u1], p2=pw[u2], p3=pw[u3], inner=d.inner_group, outer=d.outer_group,
            length=d.min_length, threshold=d.lock_threshold, minutes=d.lock_minutes, group_length=d.group_length,
            pso=d.group_policy)
            + hint(tr("""
**Hint 1.** The units, the accounts and the groups are in section @@ref:accounts@@, the two kinds of
policies in section @@ref:policies@@. `samba-tool <command> --help` lists the options.
"""))
            + hint(tr("""
**Hint 2.**

- A unit inside another one is named with both, the child first: `OU=child,OU=parent`, without the
  domain. `--userou` takes the same form. An account created in the wrong place:
  `samba-tool user move <account> 'OU=...,OU=...'`.
- `samba-tool group addmembers` takes accounts and groups in the same way, separated by commas.
- The two durations of the lockout are two options, in minutes.
  `samba-tool domain passwordsettings show` shows the result.
- A password settings object is created, **then applied** to a group: without the second command it does
  nothing. A domain password that is one character too short is refused with *the password is too
  short*, and the message gives the minimum that applies.
- `samba-tool user show <account>` shows `givenName`, `sn`, `mail` and `memberOf`.
"""), level=2)
            + hint(tr("""
**Hint 3.** The units and the first account; the two others in the same way:

```
{accounts}
```

The groups and the policies:

```
{groups}
```
""").format(accounts="\n".join(dc2_account_commands(d)[:3]),
            groups="\n".join(dc2_account_commands(d)[5:] + dc2_policy_commands(d))), level=3)
            + instructor(tr("""
**Solution.** On `dc2`:

```
{script}
```

The evaluation reads the directory, then measures the two policies with an account of its own: a
password of {short} characters refused for its length and one of {length} accepted, {group_short} and
{group_length} once this account is in `{inner}`, and the number of wrong passwords that lock it. The
clock: `kinit` works with 3 minutes of difference and says *Clock skew too great* with 10.
""").format(script="\n".join(dc2_account_commands(d) + dc2_policy_commands(d)), short=d.min_length - 1, length=d.min_length,
            group_short=d.group_length - 1, group_length=d.group_length, inner=d.inner_group)),
        )
        department = f"{department_dn(d)},{lab.base}"
        units = accounts.inside("site", lab.base) and accounts.inside("department", f"OU={d.site_unit},{lab.base}")

        def right_account(i, login, given, surname):
            label = f"user{i}"
            control = accounts.number(label, "userAccountControl")
            return (accounts.inside(label, department) and accounts.value(label, "givenName") == given
                    and accounts.value(label, "sn") == surname and accounts.value(label, "mail") == mail_address(d, login)
                    and control is not None and not control & samba_ad.ACCOUNT_DISABLED)

        right_accounts = all([right_account(i, *person) for i, person in enumerate(d.staff)])
        nested = (accounts.member_of("user0", "inner") and accounts.member_of("user1", "inner")
                  and accounts.member_of("user2", "outer") and accounts.member_of("inner", "outer")
                  and not accounts.member_of("user2", "inner"))
        durations = [samba_ad.minutes(accounts.policy.get(name)) for name in ("lockoutDuration", "lockOutObservationWindow")]
        self.add_grade_element(title=no_tr("p2_units"), max_grade=2, grade_part=part2, grade=2 * int(units),
                               description=tr("dc2: the two units, one inside the other"))
        self.add_grade_element(title=no_tr("p2_accounts"), max_grade=3, grade_part=part2, grade=3 * int(right_accounts),
                               description=tr("dc2: the three accounts in their unit, with their names and mail addresses"))
        self.add_grade_element(title=no_tr("p2_passwords"), max_grade=1, grade_part=part2,
                               grade=int(all(ticket["ok"] for ticket in staff_tickets)),
                               description=tr("dc2: each account gets a ticket with its password"))
        self.add_grade_element(title=no_tr("p2_groups"), max_grade=2, grade_part=part2, grade=2 * int(nested),
                               description=tr("dc2: the two groups and their members, one group inside the other"))
        self.add_grade_element(title=no_tr("p2_length"), max_grade=2, grade_part=part2,
                               grade=2 * int(policy.minimum(d.min_length)),
                               description=tr("dc2: the shortest password of the domain is the one asked"))
        self.add_grade_element(title=no_tr("p2_lockout"), max_grade=2, grade_part=part2,
                               grade=2 * int(policy.locked_after == d.lock_threshold
                                             and durations == [d.lock_minutes, d.lock_minutes]),
                               description=tr("dc2: an account is locked after the number of failures asked, for the time asked"))
        self.add_grade_element(title=no_tr("p2_group_policy"), max_grade=2, grade_part=part2,
                               grade=2 * int(bool(policy.group_policy) and policy.group_minimum(d.group_length)),
                               description=tr("dc2: the members of the group need a longer password"))

        # ------------------------------------------------------------------
        # part 3
        # ------------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - A Linux workstation in the domain"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A workstation for one group"),
            hash="f266f09e67f1c226",
            description=tr("""
`ws3` ({ws3}) is a new workstation. sssd and realmd are installed; the machine has no DNS server and
knows only its local accounts. Make it a member of `{domain}`, whose controller is `hq` ({hq}), with
realmd and sssd:

1. its DNS server is the controller of the domain;
2. the account of the machine is in the unit `{unit}`, which exists in the directory;
3. the accounts of the domain have their **short** name on this machine (`{user}`, not
   `{user}@{domain}`), and the home `/home/<account>`;
4. the home is created at the first login;
5. only the members of the group `{group}` open a session.

To test, two accounts of the domain:

| account | password | member of `{group}` |
|---------|----------|---------------------|
| `{user}` | `{p1}` | yes |
| `{other}` | `{p2}` | no |

`student` is an ordinary local account of the machine: `su - student`, then `su - {user}` asks for the
password as a login screen would. In the session, `klist` shows a ticket. Sections @@ref:dns@@ and
@@ref:sssd@@.
""").format(ws3=ip(d, "ws3"), domain=hq.name, hq=ip(d, "hq"), unit=d.ws_unit, user=d.ws_user, other=d.ws_other,
            group=d.ws_group, p1=pw[d.ws_user], p2=pw[d.ws_other])
            + hint(tr("""
**Hint 1.** The join, the parameters of `sssd.conf`, the restriction of access and the homes are in
section @@ref:sssd@@, in this order. Why the DNS server comes first: section @@ref:dns@@.
"""))
            + hint(tr("""
**Hint 2.**

- `realm discover {domain}` must answer before you join. *No such realm found*: the machine does not ask
  the controller, look at `/etc/resolv.conf`.
- `realm join` takes the unit in the form `OU=...`, and asks for the password of `Administrator`. If you
  forgot the unit: `realm leave`, then join again.
- `id {user}@{domain}` works right after the join: the short name needs `use_fully_qualified_names`, and
  the home `fallback_homedir`, both in `/etc/sssd/sssd.conf`. Restart `sssd` after a change.
- `realm permit -g` takes the group **with** its domain. `realm list` shows the result
  (`permitted-groups`).
- If the login works but the session starts in `/` with a message about the home, the PAM module of the
  homes is missing.
- Try both accounts, from an ordinary account and not from root.
""").format(domain=hq.name, user=d.ws_user), level=2)
            + hint(tr("""
**Hint 3.** `/etc/resolv.conf` on `ws3`:

```
{resolver}```

Then the join, and what follows it:

```
{join}
{commands}
```
""").format(resolver=resolver_file(d, "hq", "hq"), join=realm_join(d, d.ws_unit), commands="\n".join(ws3_commands(d))), level=3)
            + instructor(tr("""
**Solution.** On `ws3` (`realm join` asks for the password of `Administrator`, `{password}`):

```
{script}
```

The evaluation opens a session on `ws3` as `{user}` with `su`, from the account `student`, and looks at
the name, the home and the ticket of the session; then it tries as `{other}`, whose password is right
and who must be refused.
""").format(script=ws3_solution(d), password=hq.password, user=d.ws_user, other=d.ws_other)),
        )
        entered = _logged_in(ws3_login, d.ws_user)
        short_login = entered and ws3_login.get("login") == d.ws_user
        own_home = (entered and ws3_login.get("home") == f"/home/{d.ws_user}" and ws3_login.get("home_exists") is True)
        self.add_grade_element(title=no_tr("p3_dns"), max_grade=2, grade_part=part3,
                               grade=2 * int(("389", hq.host("hq")) in _srv_targets(ws3_dns)),
                               description=tr("ws3: its DNS server knows the services of the domain"))
        self.add_grade_element(title=no_tr("p3_machine_account"), max_grade=4, grade_part=part3,
                               grade=4 * int(ws3_join and company.inside("ws3", f"OU={d.ws_unit},{hq.base}")),
                               description=tr("ws3: the machine has a valid account, in the unit asked"))
        self.add_grade_element(title=no_tr("p3_short_names"), max_grade=3, grade_part=part3,
                               grade=3 * int(ws3_id.user == d.ws_user and d.ws_group in ws3_id.groups),
                               description=tr("ws3: an account of the domain is known by its short name, with its groups"))
        self.add_grade_element(title=no_tr("p3_login"), max_grade=4, grade_part=part3,
                               grade=4 * int(short_login and ws3_login.get("tgt") is True),
                               description=tr("ws3: a member of the group opens a session with a password and gets a ticket"))
        self.add_grade_element(title=no_tr("p3_home"), max_grade=2, grade_part=part3, grade=2 * int(own_home),
                               description=tr("ws3: the session has a home of its own"))
        self.add_grade_element(title=no_tr("p3_access"), max_grade=3, grade_part=part3,
                               grade=3 * int(entered and _login_refused(ws3_refused)),
                               description=tr("ws3: a valid account outside the group is refused (counted once a member gets in)"))

        # ------------------------------------------------------------------
        # part 4
        # ------------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - A file server in the domain"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A share for the accounts of the domain"),
            hash="094ad5019fb4a46d",
            description=tr("""
`fs4` ({fs4}) is a new server. Samba and winbind are installed, not configured; the machine has no DNS
server. Make it a file server of `{domain}` (NetBIOS name `{netbios}`), whose controller is `hq` ({hq}):

1. it joins the domain with Samba's own tools, and `winbind` gives the accounts of the domain numbers
   from {low} to {high}, the same as on any other server configured in this way (backend `rid`);
2. it shares the directory `{path}` under the name `{share}`:

| who | rights in the share |
|-----|---------------------|
| the members of `{writers}` | read and write |
| the members of `{readers}` | read only |
| everybody else, even with a valid account | cannot connect |

3. whatever is created in the share belongs to the group `{writers}`;
4. `smbd` and `winbind` run now and start at every boot.

To test, three accounts of the domain:

| account | password | group |
|---------|----------|-------|
| `{writer}` | `{p1}` | `{writers}` |
| `{reader}` | `{p2}` | `{readers}` |
| `{outsider}` | `{p3}` | none |

From `admin`, with a ticket and without a password:

```
kinit {writer}@{realm}
smbclient //{server}/{share} --use-kerberos=required -c 'put /etc/hostname try.txt; ls'
```

Section @@ref:winbind@@.
""").format(fs4=ip(d, "fs4"), domain=hq.name, netbios=hq.netbios, hq=ip(d, "hq"), low=d.id_low, high=d.id_high,
            path=share_dir(d), share=d.share, writers=d.writers, readers=d.readers, writer=d.writer, reader=d.reader,
            outsider=d.outsider, p1=pw[d.writer], p2=pw[d.reader], p3=pw[d.outsider], realm=hq.realm, server=server)
            + hint(tr("""
**Hint 1.** Section @@ref:winbind@@ has the two halves of `/etc/samba/smb.conf` (`[global]`, then a
share), the order of the steps and the commands that check each one.
"""))
            + hint(tr("""
**Hint 2.**

- The order: `/etc/resolv.conf`, the whole `smb.conf` (it replaces the one of the package),
  `testparm -s`, `net ads join`, the two units, **then** the directory: `chgrp` only knows a group of
  the domain once `winbind` runs.
- In the lines `idmap config NAME : ...`, the name is the NetBIOS name of the domain. With another one
  the accounts get no number, and `id {writer}` answers *no such user*. If you change a range
  afterwards: `net cache flush` and restart `winbind`.
- Three tests on `fs4`: `net ads testjoin`, `wbinfo -t`, `id {writer}`.
- In the share, the names of the groups are between double quotes, with the domain and a backslash.
  *tree connect failed: NT_STATUS_ACCESS_DENIED* for everybody: `valid users` does not say what you
  think.
- *NT_STATUS_ACCESS_DENIED opening remote file* for a writer: either `write list`, or the Unix rights of
  the directory (`ls -ld`).
- With a ticket, name the server in full: a ticket is given for a name. If `admin` does not find it,
  `net ads dns register -P` on `fs4` registers the name again.
""").format(writer=d.writer), level=2)
            + hint(tr("""
**Hint 3.** The whole `/etc/samba/smb.conf`:

```
{conf}```

Then `net ads join -U Administrator`, `systemctl enable --now winbind smbd`, and the directory:

```
{directory}
```
""").format(conf=fs4_conf(d), directory="\n".join(fs4_directory_commands(d))), level=3)
            + instructor(tr("""
**Solution.** On `fs4`:

```
{script}
```

The session of a reader also has the group `{writers}` on the server (`force group`): it is
`read only = yes` that keeps it from writing. The evaluation opens the three sessions with a ticket
alone, writes a file as `{writer}`, reads it as `{reader}`, who also tries to write, and looks at its
owner on `fs4`.
""").format(script=fs4_solution(d), writers=d.writers, writer=d.writer, reader=d.reader)),
        )
        numbers = [found.uid for found in (writer_id, reader_id)]
        read_back = reader.fetched(written_file) and (reader.content or "").strip() == nonce(d, "p4-writer")
        ownership = (owner is not None and samba_ad.short_name(owner[0]) == d.writer
                     and samba_ad.short_name(owner[1]) == d.writers)
        smbd, winbind = unit_state(fs4_units, samba.SMBD_UNIT), unit_state(fs4_units, "winbind")
        self.add_grade_element(title=no_tr("p4_machine_account"), max_grade=3, grade_part=part4,
                               grade=3 * int(fs4_join and bool(company.entry("fs4"))),
                               description=tr("fs4: the server has a valid account in the domain"))
        self.add_grade_element(title=no_tr("p4_numbers"), max_grade=2, grade_part=part4,
                               grade=2 * int(all(d.id_low <= number <= d.id_high for number in numbers)),
                               description=tr("fs4: the accounts of the domain have numbers in the range asked"))
        self.add_grade_element(title=no_tr("p4_writer"), max_grade=3, grade_part=part4,
                               grade=3 * int(writer.wrote(written_file)),
                               description=tr("fs4: a member of the first group writes in the share, with a ticket"))
        self.add_grade_element(title=no_tr("p4_reader"), max_grade=3, grade_part=part4,
                               grade=3 * int(read_back and not reader.wrote(refused_file)),
                               description=tr("fs4: a member of the second group reads the file and cannot write"))
        self.add_grade_element(title=no_tr("p4_outsider"), max_grade=2, grade_part=part4,
                               grade=2 * int(writer.connected and outsider.tree_refused),
                               description=tr("fs4: another account cannot connect to the share (counted once a writer can)"))
        self.add_grade_element(title=no_tr("p4_ownership"), max_grade=2, grade_part=part4, grade=2 * int(ownership),
                               description=tr("fs4: a new file belongs to its author and to the first group"))
        self.add_grade_element(title=no_tr("p4_services"), max_grade=1, grade_part=part4,
                               grade=int(smbd.active and smbd.enabled and winbind.active and winbind.enabled),
                               description=tr("fs4: smbd and winbind run and are enabled at boot"))

        # ------------------------------------------------------------------
        # part 5
        # ------------------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - A second controller"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A domain that survives its first controller"),
            hash="2f5e9d4896305731",
            description=tr("""
The domain `{domain}` has one controller, `dc5a` ({dc5a}), which will be retired soon. Make `dc5b`
({dc5b}), where Samba is installed and nothing is configured, a second controller, able to do everything
alone:

1. `dc5b` joins the domain as a controller, under the name `{host}`; the names outside the domain are
   asked to `ns` ({ns});
2. what is changed on one of the controllers arrives on the other, in both directions;
3. it gives tickets and answers for the zone of the domain;
4. it serves the logon scripts and the group policies of the domain (the shares `netlogon` and
   `sysvol`), with their access rights;
5. it holds the **seven** roles;
6. it runs now and starts at every boot.

The account `Administrator` of this domain has the password `{password}`. `{user}` (password
`{user_password}`) is an ordinary account to test with, from `admin`: `kinit {user}@{realm}`,
`smbclient //{dc5b}/netlogon -U '{account}' -c ls`. The script to find there is `{script}`.

Section @@ref:second-dc@@.
""").format(domain=pair.name, dc5a=ip(d, "dc5a"), dc5b=dc5b, host=pair.host("dc5b"), ns=ip(d, "ns"), password=pair.password,
            user=d.pair_user, user_password=pw[d.pair_user], realm=pair.realm, account=pair.account(d.pair_user),
            script=d.script_name)
            + hint(tr("""
**Hint 1.** The join, the replication, the sysvol and the roles are the four paragraphs of section
@@ref:second-dc@@. The files `/etc/hosts`, `/etc/krb5.conf` and `/etc/resolv.conf` of a controller:
section @@ref:provision@@.
"""))
            + hint(tr("""
**Hint 2.**

- To join, `dc5b` must find the domain: its DNS server is `dc5a` at first. Once it has joined, it asks
  itself first, and `dc5a` second.
- `/etc/samba/smb.conf` of the package must be removed before the join, as for a first controller.
- `samba-tool drs showrepl --summary` must say *[ALL GOOD]* on `dc5b`. A new account appears on the
  other controller after a few seconds in one direction and up to a minute in the other;
  `samba-tool drs replicate` forces it.
- After the join, `ls /var/lib/samba/sysvol/` holds almost nothing: the scripts and the policies must be
  **copied** from `dc5a`, then their access rights written again. `samba-tool ntacl sysvolcheck` says
  nothing when all is well.
- The roles are transferred from `dc5b`, the new holder. `samba-tool fsmo show` lists seven of them.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dc5b`, with `nameserver {dc5a}` in `/etc/resolv.conf` and without `/etc/samba/smb.conf`:

```
{join}
```

Copy `/var/lib/samba/private/krb5.conf` to `/etc/krb5.conf`, put `nameserver {dc5b}` before the other
one in `/etc/resolv.conf`, run `systemctl enable --now samba-ad-dc`, wait a few seconds, then:

```
{sysvol}
{roles}
```
""").format(dc5a=ip(d, "dc5a"), dc5b=dc5b, join=dc5b_join(d), sysvol="\n".join(dc5b_sysvol_commands(d)),
            roles=dc5b_roles(d)), level=3)
            + instructor(tr("""
**Solution.** On `dc5b`:

```
{before}
```

After a few seconds, when `kinit Administrator` works:

```
{after}
samba-tool drs showrepl --summary
samba-tool fsmo show
```

The evaluation writes a value in the account `{user}` on each controller, asks the other one to
replicate, and reads it there. The tickets, the records and the script are asked to `dc5b` alone.
""").format(before=dc5b_solution_before(d), after="\n".join(dc5b_sysvol_commands(d) + [dc5b_roles(d)]), user=d.pair_user)),
        )
        dc5b_name = pair.host("dc5b")
        control = second.number("dc5b", "userAccountControl") or 0
        joined = (second.connected and second.host_name.lower() == dc5b_name and bool(control & SERVER_TRUST_ACCOUNT)
                  and second.inside("dc5b", f"OU={CONTROLLERS_UNIT},{pair.base}"))
        answers = ("88", dc5b_name) in _srv_targets(second_dns) and _addresses(second_address) == {dc5b}
        unit = unit_state(dc5b_units, samba_ad.DC_UNIT)
        self.add_grade_element(title=no_tr("p5_controller"), max_grade=4, grade_part=part5, grade=4 * int(joined),
                               description=tr("dc5b: a controller of the domain, with a copy of the directory"))
        self.add_grade_element(title=no_tr("p5_replication_in"), max_grade=2, grade_part=part5,
                               grade=2 * int(replication.first_to_second),
                               description=tr("dc5b: receives what is changed on dc5a"))
        self.add_grade_element(title=no_tr("p5_replication_out"), max_grade=2, grade_part=part5,
                               grade=2 * int(replication.second_to_first),
                               description=tr("dc5b: dc5a receives what is changed on it"))
        self.add_grade_element(title=no_tr("p5_tickets_and_dns"), max_grade=3, grade_part=part5,
                               grade=3 * int(second_ticket["ok"] and answers),
                               description=tr("dc5b: gives tickets and answers for the zone of the domain"))
        self.add_grade_element(title=no_tr("p5_logon_script"), max_grade=2, grade_part=part5,
                               grade=2 * int(script.fetched(d.script_name) and d.script_token in (script.content or "")),
                               description=tr("dc5b: an account of the domain reads the logon script"))
        self.add_grade_element(title=no_tr("p5_sysvol"), max_grade=1, grade_part=part5,
                               grade=int("SYSVOL 0" in (sysvol or "")),
                               description=tr("dc5b: the group policies are there, with their access rights"))
        self.add_grade_element(title=no_tr("p5_roles"), max_grade=3, grade_part=part5,
                               grade=3 * int(second.holds_every_role("dc5b")),
                               description=tr("dc5b: holds the seven roles"))
        self.add_grade_element(title=no_tr("p5_service"), max_grade=1, grade_part=part5,
                               grade=int(unit.active and unit.enabled),
                               description=tr("dc5b: the controller runs and is enabled at boot"))

        # ------------------------------------------------------------------
        # part 6
        # ------------------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 - Three tickets"))
        self.question_dummy(
            section=self.section(0),
            title=tr("I cannot log in"),
            hash="becbc833e933b14c",
            description=tr("""
`ws6a` ({ws6a}) and `ws6b` ({ws6b}) are members of `{domain}`, set up with realmd and sssd. The account
names there have the long form, `{user}@{domain}`. Only the group `{group}` may open a session, and the
accounts of the two machines are in the unit `{unit}`. All of this worked last week. Three tickets this
morning, each with **one** cause:

1. **`ws6a`.** Nobody can log in any more. `{user}` (password `{p1}`) should.
2. **`ws6b`.** Nobody can log in any more either, and the cause is another one. `{user}` should.
3. **`{blocked}`** cannot log in anywhere, while the colleagues of the group could until last week. The
   password agreed with this person is `{p3}`; it must work, without a change.

Find each cause and repair it, **without loosening what protects the domain**:

- `{other}` (password `{p2}`) has a valid account outside the group and must stay refused on both
  machines;
- the account `{former}` was closed on purpose, and stays closed;
- the passwords go on expiring.

To reproduce, on `ws6a` and `ws6b`: `id {user}@{domain}`, then `su - student` and
`su - {user}@{domain}`. `hq` has no terminal: administer the domain from any machine that finds it, for
example `samba-tool user show {blocked} -H ldap://{controller} -U Administrator` on `admin`. Section
@@ref:troubleshooting@@.
""").format(ws6a=ip(d, "ws6a"), ws6b=ip(d, "ws6b"), domain=hq.name, user=d.kiosk_user, group=d.kiosk_group, unit=d.kiosk_unit,
            p1=pw[d.kiosk_user], p2=pw[d.kiosk_other], p3=pw[d.blocked_user], blocked=d.blocked_user, other=d.kiosk_other,
            former=d.former_user, controller=hq.host("hq"))
            + hint(tr("""
**Hint 1.** Follow the three questions of section @@ref:troubleshooting@@, in their order, on each
machine; its last table gives the family of each symptom. The third ticket is not about a machine: the
directory and `kinit` are enough.
"""))
            + hint(tr("""
**Hint 2.** What to look at:

- **`ws6a`**, how it finds the controller: does `dig SRV _ldap._tcp.{domain}` answer, and from which
  server? Does `getent hosts {controller}` give the address of `hq`, {hq}? Which lines of
  `/etc/sssd/sssd.conf` name a server or a domain that does not exist?
- **`ws6b`**, its account: `adcli testjoin -D {domain}`, `klist -k`, and on the side of the directory
  `samba-tool computer show WS6B`.
- **`{blocked}`**: `kinit {blocked}@{realm}` first, then `samba-tool user show {blocked}`:
  `userAccountControl`, `accountExpires`, `pwdLastSet`, `memberOf`. Compare with `{user}`.
- After a repair, restart `sssd`. If it still answers from its memory: `systemctl stop sssd`,
  `rm -f /var/lib/sss/db/*`, `systemctl start sssd`. *Start request repeated too quickly*:
  `systemctl reset-failed sssd` first.
- `realm leave` and `realm join` write a new `sssd.conf`: the restriction to the group must be made
  again, and the unit given again.
""").format(domain=hq.name, controller=hq.host("hq"), hq=ip(d, "hq"), realm=hq.realm, blocked=d.blocked_user,
            user=d.kiosk_user), level=2)
            + hint(tr("""
**Hint 3.** The three causes of your instance, with a repair that keeps the protections:
""") + name_fault_text(d) + machine_fault_text(d) + user_fault_text(d), level=3)
            + instructor(tr("""
**Solution.** One fault is drawn per ticket among four (`ws6a`: the DNS server, `/etc/hosts`,
`ad_server`, `dns_discovery_domain`; `ws6b`: the password of the machine account, the account disabled,
deleted, the keytab lost; the account: disabled, expired, password to change, missing from the group).
For this instance:
""") + name_fault_text(d) + machine_fault_text(d) + user_fault_text(d) + tr("""
Each ticket gives 4 points when its symptom is gone, and 1 or 2 points when the protections are still
there, counted only with the repair: an account outside the group refused on the machine, the account of
`ws6b` in its unit; for the third ticket, a password that still expires, the former account closed, and
nobody else in the group.
""")),
        )
        kiosk_in = {name: _logged_in(login, d.kiosk_user) for name, login in kiosk_logins.items()}
        machine_repaired = kiosk_in["ws6b"] and ws6b_join
        control = company.number("blocked", "userAccountControl")
        former = company.number("former", "userAccountControl")
        user_repaired = blocked_ticket["ok"] and company.member_of("blocked", "kiosk_group")
        user_guard = (control is not None and not control & samba_ad.PASSWORD_NEVER_EXPIRES
                      and former is not None and bool(former & samba_ad.ACCOUNT_DISABLED)
                      and bool(company.entry("other")) and not company.member_of("other", "kiosk_group"))
        self.add_grade_element(title=no_tr("p6_name_repaired"), max_grade=4, grade_part=part6,
                               grade=4 * int(kiosk_in["ws6a"]),
                               description=tr("ws6a: a member of the group opens a session"))
        self.add_grade_element(title=no_tr("p6_name_protected"), max_grade=1, grade_part=part6,
                               grade=int(kiosk_in["ws6a"] and _login_refused(kiosk_refused["ws6a"])),
                               description=tr("ws6a: an account outside the group is still refused"))
        self.add_grade_element(title=no_tr("p6_machine_repaired"), max_grade=4, grade_part=part6,
                               grade=4 * int(machine_repaired),
                               description=tr("ws6b: the machine has a valid account and a member of the group opens a session"))
        self.add_grade_element(title=no_tr("p6_machine_protected"), max_grade=1, grade_part=part6,
                               grade=int(machine_repaired and _login_refused(kiosk_refused["ws6b"])),
                               description=tr("ws6b: an account outside the group is still refused"))
        self.add_grade_element(title=no_tr("p6_machine_unit"), max_grade=1, grade_part=part6,
                               grade=int(machine_repaired and company.inside("ws6b", f"OU={d.kiosk_unit},{hq.base}")),
                               description=tr("ws6b: the account of the machine is still in its unit"))
        self.add_grade_element(title=no_tr("p6_user_repaired"), max_grade=4, grade_part=part6,
                               grade=4 * int(user_repaired),
                               description=tr("the account of the third ticket gets a ticket and is in the group"))
        self.add_grade_element(title=no_tr("p6_user_protected"), max_grade=1, grade_part=part6,
                               grade=int(user_repaired and user_guard),
                               description=tr("the passwords still expire, the closed account and the group are as they were"))

        # ------------------------------------------------------------------
        # bonus
        # ------------------------------------------------------------------
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus - A web page opened by a ticket"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a page without a password"),
            hash="5ea53b17a8acf4c9",
            description=tr("""
Apache runs on `web7` ({web7}), and everybody reads `{url}`. `web7` is **not** a member of the domain
`{domain}`, whose controller is `dc2`; the DNS of the domain already knows the name `{host}`. Keep this
page for the accounts of the domain, without any password typed:

1. the principal `{principal}` belongs to an account made for it, `{account}`, with a random password;
2. its keys are **AES** keys only; they are in `{keytab}` on `web7`, which Apache can read and the other
   accounts of the machine cannot;
3. Apache asks for a ticket (`mod_auth_gssapi`) for everything under `/{path}/`: `401` without a ticket,
   the page with one.

`dc2` can copy a file to `web7` without a password: `scp <file> root@{web7}:<directory>`.

Test from `admin` with `{user}` (password `{password}`):

```
curl -i {url}
kinit {user}@{realm}
curl --negotiate -u : {url}
```

Section @@ref:web@@.
""").format(web7=ip(d, "web7"), url=web_url(d), domain=lab.name, host=web_host(d), principal=service_principal(d),
            account=service_account(d), keytab=HTTP_KEYTAB, path=d.web_path, user=d.web_user, password=pw[d.web_user],
            realm=lab.realm)
            + hint(tr("""
**Hint 1.** The three objects (service account, principal, keytab), the commands of the controller and
the block of Apache are in section @@ref:web@@.
"""))
            + hint(tr("""
**Hint 2.**

- The first half is done on `dc2`: the account, the principal, the types of keys, **then** the export.
  `klist -ke <file>` must show the principal with `aes256` and `aes128`, and no `arcfour`. An export
  adds to a file that exists: remove it before a second one.
- After the copy, look at the owner and the mode of the keytab on `web7`: Apache runs as `www-data`.
- The block `<Location>` goes in a file of `/etc/apache2/conf-available/`, enabled with `a2enconf`; the
  module with `a2enmod`. Then restart Apache.
- `401` even with a ticket: `/var/log/apache2/error.log` says why. *Keytab ... is nonexistent or empty*
  also means that Apache may not read it. On `admin`, `klist` must show a ticket for `{principal}` after
  the `curl`.
""").format(principal=service_principal(d)), level=2)
            + hint(tr("""
**Hint 3.** On `dc2`:

```
{commands}
```

On `web7`, the rights of the keytab are `root:www-data`, `640`, and the block of Apache is:

```
{conf}```
""").format(commands="\n".join(dc2_keytab_commands(d)[:-1]), conf=gssapi_conf(d)), level=3)
            + instructor(tr("""
**Solution.** On `dc2`:

```
{dc2}
```

On `web7`:

```
{web7}
```

The evaluation asks for the page without a ticket, then as `{user}` with a ticket, reads the types of
the keys and the mode of the keytab on `web7`, and looks in the directory for the account that holds the
principal.
""").format(dc2="\n".join(dc2_keytab_commands(d)), web7=web7_solution(d), user=d.web_user)),
        )
        page, page_code = kerberos.parse_http(with_ticket["then"][0][0]) if with_ticket["then"] else ("", None)
        opened = (with_ticket["ok"] and page_code == 200 and d.web_token in page and without_code == 401
                  and "www-authenticate: negotiate" in without_ticket.lower())
        classes = service.values("service", "objectClass")
        control = service.number("service", "userAccountControl")
        dedicated = (len(service.objects.get("service") or []) == 1
                     and service.value("service", "sAMAccountName").lower() == service_account(d)
                     and "user" in classes and "computer" not in classes
                     and control is not None and not control & samba_ad.ACCOUNT_DISABLED)
        keys = [kind.lower() for name, kind in keytab if name == service_principal(d)]
        closed = keytab_mode is not None and not keytab_mode & 0o007
        self.add_grade_element(title=no_tr("bonus_page"), max_grade=3, grade_part=bonus, bonus=True, grade=3 * int(opened),
                               description=tr("web7: the page needs a ticket, and opens with one"))
        self.add_grade_element(title=no_tr("bonus_account"), max_grade=1, grade_part=bonus, bonus=True,
                               grade=int(dedicated),
                               description=tr("dc2: the principal belongs to the account made for it"))
        self.add_grade_element(title=no_tr("bonus_keytab"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(bool(keys) and all("aes" in kind for kind in keys) and closed),
                               description=tr("web7: the keytab holds AES keys only and is closed to the other accounts"))


# English first: the English tr() texts stay the source, their French is _TRANSLATIONS['fr'] = {english: french}.
_TRANSLATIONS = {'fr': {
    "Active Directory with Samba: a domain, its members, a second controller": "Active Directory avec Samba : un domaine, ses membres, un second contrôleur",
    "**Contents**\n": """**Sommaire**
""",
    "What a domain is": "Ce qu'est un domaine",
    """
On ten machines, ten lists of accounts can be kept by hand. On five hundred, the accounts must be in
**one** place that every machine asks: that is a **domain**. Active Directory, Microsoft's domain since
Windows 2000, is four well-known services that work together on a server called a **domain controller**
(DC):

| service | port | what it does in the domain |
|---------|------|----------------------------|
| **DNS** | 53 | tells the machines where the controllers are |
| **Kerberos** | 88 (464 to change a password) | proves who somebody is, without sending a password to each server |
| **LDAP** | 389 (636 with TLS) | the directory: accounts, groups, machines, policies |
| **SMB** | 445 | the shares `sysvol` and `netlogon`: logon scripts and group policies |

There are also RPC services (port 135 and high ports), used to join the domain, to administer it and to
replicate it.

**Samba** plays every role with free software: the controller itself, for Windows and Linux clients
(this lab), or a mere member of a domain. A Samba domain behaves like a Windows one at the functional
level 2008 R2, the default of `samba-tool domain provision`.

A domain has three names, and a machine may ask for any of them:

| name | example | where it is used |
|------|---------|------------------|
| the DNS domain | `ad.example.org` | the names of the machines: `dc.ad.example.org` |
| the Kerberos realm | `AD.EXAMPLE.ORG` | the same name **in capitals**: `zoe@AD.EXAMPLE.ORG` |
| the NetBIOS name | `EXAMPLE` | the short name, 15 characters at most: `EXAMPLE\\zoe` |

- The DNS domain of a directory is a sub-domain kept for it (`ad.example.org`, not `example.org`): the
  controllers answer for the whole zone, and the web site of the company is in the other one.
- A machine of the domain has an account too, as a user does: its name in capitals followed by `$`
  (`PC7$`), with a password that it chose when it joined.
- In the directory each object has a **distinguished name** (DN), read from right to left:
  `CN=Zoe Martin,OU=Sales,OU=Paris,DC=ad,DC=example,DC=org`.

The machines of the lab run Debian 13: Samba 4.22, sssd 2.10, realmd 0.17. No service starts by itself:
`systemctl enable --now <unit>` starts one now and at every boot; `journalctl -u <unit>` says why it did
not start.
""": """
Sur dix machines, dix listes de comptes peuvent se tenir à la main. Sur cinq cents, les comptes doivent être
à **un seul** endroit, que toutes les machines interrogent : c'est un **domaine**. Active Directory, le domaine
de Microsoft depuis Windows 2000, ce sont quatre services bien connus qui travaillent ensemble sur un serveur
appelé **contrôleur de domaine** (DC) :

| service | port | son rôle dans le domaine |
|---------|------|----------------------------|
| **DNS** | 53 | dit aux machines où sont les contrôleurs |
| **Kerberos** | 88 (464 pour changer un mot de passe) | prouve qui est quelqu'un, sans envoyer de mot de passe à chaque serveur |
| **LDAP** | 389 (636 avec TLS) | l'annuaire : comptes, groupes, machines, stratégies |
| **SMB** | 445 | les partages `sysvol` et `netlogon` : scripts d'ouverture de session et stratégies de groupe |

S'y ajoutent des services RPC (le port 135 et des ports élevés), qui servent à rejoindre le domaine, à
l'administrer et à le répliquer.

**Samba** joue tous les rôles avec du logiciel libre : le contrôleur lui-même, pour des clients Windows et Linux
(ce TP), ou un simple membre d'un domaine. Un domaine Samba se comporte comme un domaine Windows au niveau
fonctionnel 2008 R2, la valeur par défaut de `samba-tool domain provision`.

Un domaine a trois noms, et une machine peut demander n'importe lequel :

| nom | exemple | où il sert |
|------|---------|------------------|
| le domaine DNS | `ad.example.org` | les noms des machines : `dc.ad.example.org` |
| le royaume Kerberos | `AD.EXAMPLE.ORG` | le même nom **en majuscules** : `zoe@AD.EXAMPLE.ORG` |
| le nom NetBIOS | `EXAMPLE` | le nom court, 15 caractères au plus : `EXAMPLE\\zoe` |

- Le domaine DNS d'un annuaire est un sous-domaine qui lui est réservé (`ad.example.org`, pas `example.org`) :
  les contrôleurs répondent pour toute la zone, et le site web de l'entreprise est dans l'autre.
- Une machine du domaine a elle aussi un compte, comme un utilisateur : son nom en majuscules suivi de `$`
  (`PC7$`), avec un mot de passe qu'elle a choisi en rejoignant le domaine.
- Dans l'annuaire, chaque objet a un **nom distinctif** (DN), qui se lit de droite à gauche :
  `CN=Zoe Martin,OU=Sales,OU=Paris,DC=ad,DC=example,DC=org`.

Les machines du TP sont sous Debian 13 : Samba 4.22, sssd 2.10, realmd 0.17. Aucun service ne démarre seul :
`systemctl enable --now <unité>` en démarre un maintenant et à chaque démarrage de la machine ;
`journalctl -u <unité>` dit pourquoi il n'a pas démarré.
""",
    "DNS, on which everything depends": "Le DNS, dont tout dépend",
    """
Nobody configures the address of a controller on a workstation: the workstation asks the DNS. The
controllers publish **SRV** records, which give the name and the port of a service:

```
$ dig +noall +answer SRV _ldap._tcp.ad.example.org
_ldap._tcp.ad.example.org. 900 IN SRV 0 100 389 dc.ad.example.org.
```

`_kerberos._udp.ad.example.org` gives the port 88 in the same way. So the first rule of a domain:
**every machine of the domain uses a controller as its DNS server** (`nameserver` in
`/etc/resolv.conf`), and the controller uses itself. A machine with another resolver finds no domain at
all, unless this resolver sends the questions about the domain to the controllers.

Samba has a DNS server of its own (the backend `SAMBA_INTERNAL`):

- it answers for the zone of the domain, which is stored in the directory, and lets the members register
  their name;
- it sends every other question to **one** resolver, the parameter `dns forwarder` of
  `/etc/samba/smb.conf`. If this resolver does not answer, each lookup of an outside name waits until it
  gives up, and logins become slow;
- it creates no **reverse zone** (address → name) by itself.

`samba-tool dns` changes the zones while the server runs; the password of the administrator is asked, or
given with `--password=`:

```
samba-tool dns zonelist 127.0.0.1 -U Administrator
samba-tool dns add 127.0.0.1 ad.example.org www A 192.0.2.80 -U Administrator
samba-tool dns zonecreate 127.0.0.1 2.0.192.in-addr.arpa -U Administrator
samba-tool dns add 127.0.0.1 2.0.192.in-addr.arpa 80 PTR www.ad.example.org -U Administrator
```

The first argument is the server to change. The zone `2.0.192.in-addr.arpa` holds the addresses of
192.0.2.0/24 (the bytes of the network in the reverse order); in it, the name of the record is the last
byte of the address. An address without a reverse record is no trouble for the domain; an address of a
controller whose reverse record gives **another name** is: joining then fails with *Server not found in
Kerberos database*.
""": """
Personne ne configure l'adresse d'un contrôleur sur un poste de travail : le poste la demande au DNS. Les
contrôleurs publient des enregistrements **SRV**, qui donnent le nom et le port d'un service :

```
$ dig +noall +answer SRV _ldap._tcp.ad.example.org
_ldap._tcp.ad.example.org. 900 IN SRV 0 100 389 dc.ad.example.org.
```

`_kerberos._udp.ad.example.org` donne de la même façon le port 88. D'où la première règle d'un domaine :
**toute machine du domaine a un contrôleur pour serveur DNS** (`nameserver` dans `/etc/resolv.conf`), et le
contrôleur s'interroge lui-même. Une machine qui a un autre résolveur ne trouve pas le domaine du tout, à moins
que ce résolveur ne transmette aux contrôleurs les questions sur le domaine.

Samba a son propre serveur DNS (le backend `SAMBA_INTERNAL`) :

- il répond pour la zone du domaine, qui est stockée dans l'annuaire, et laisse les membres enregistrer leur
  nom ;
- il transmet toute autre question à **un** résolveur, le paramètre `dns forwarder` de `/etc/samba/smb.conf`. Si
  ce résolveur ne répond pas, chaque recherche d'un nom extérieur attend qu'il renonce, et les ouvertures de
  session deviennent lentes ;
- il ne crée pas lui-même de **zone inverse** (adresse → nom).

`samba-tool dns` modifie les zones pendant que le serveur fonctionne ; le mot de passe de l'administrateur est
demandé, ou donné par `--password=` :

```
samba-tool dns zonelist 127.0.0.1 -U Administrator
samba-tool dns add 127.0.0.1 ad.example.org www A 192.0.2.80 -U Administrator
samba-tool dns zonecreate 127.0.0.1 2.0.192.in-addr.arpa -U Administrator
samba-tool dns add 127.0.0.1 2.0.192.in-addr.arpa 80 PTR www.ad.example.org -U Administrator
```

Le premier argument est le serveur à modifier. La zone `2.0.192.in-addr.arpa` contient les adresses de
192.0.2.0/24 (les octets du réseau dans l'ordre inverse) ; dans cette zone, le nom de l'enregistrement est le
dernier octet de l'adresse. L'absence d'enregistrement inverse ne gêne pas le domaine. Un enregistrement inverse
qui donne **un autre nom** pour l'adresse d'un contrôleur le gêne : rejoindre le domaine échoue alors avec
*Server not found in Kerberos database*.
""",
    "Kerberos in five minutes": "Kerberos en cinq minutes",
    """
Kerberos replaces "send your password to each server" by tickets, given by the **KDC** (key distribution
center), which is a service of each controller:

1. `zoe` proves once to the KDC that she knows her password and receives a **ticket-granting ticket**
   (TGT), valid for ten hours.
2. To open a service, her machine shows the TGT to the KDC and receives a **service ticket** for the
   name of this service (`cifs/srv9.ad.example.org`, `HTTP/www.ad.example.org`).
3. The server reads the service ticket with its own secret key. It asks nobody, and never sees a
   password.

```
$ kinit zoe@AD.EXAMPLE.ORG
Password for zoe@AD.EXAMPLE.ORG:
$ klist
$ kdestroy
```

`klist` lists the tickets, `kdestroy` forgets them. `/etc/krb5.conf` is almost empty in a domain, since
the DNS gives the KDC:

```
[libdefaults]
    default_realm = AD.EXAMPLE.ORG
    dns_lookup_realm = false
    dns_lookup_kdc = true
```

With `default_realm`, `kinit zoe` is enough. The messages of `kinit` name the cause:

| message | cause |
|---------|-------|
| *Cannot find KDC for realm* | the DNS does not know this domain: wrong resolver, or a misspelt realm |
| *Client '...' not found in Kerberos database* | no such account |
| *Password incorrect* | the account exists, the password is wrong |
| *Client's credentials have been revoked* | the account is disabled, has expired, or is locked |
| *Password expired. You must change it now* | the password must be changed at this login |
| *Clock skew too great* | the clocks differ by more than five minutes |

**The clock.** A ticket request carries the time, so that nobody can record it and replay it later: the
KDC refuses a request that is more than **five minutes** away from its own clock. All the machines of a
domain follow the same time source, usually the controllers. (`kinit` hides a wrong clock when it can:
it reads the time in the refusal of the KDC and tries again, unless `kdc_timesync = 0` is in
`krb5.conf`. Windows and most of the other clients just fail.)

**The keys.** The secret key of an account comes from its password, in several forms: AES, or RC4, the
form of Windows 2000, now considered broken. What a service accepts is written in its account.
""": """
Au lieu d'« envoyer son mot de passe à chaque serveur », Kerberos utilise des tickets, donnés par le **KDC**
(*key distribution center*, le centre de distribution des clés), qui est un service de chaque contrôleur :

1. `zoe` prouve une fois au KDC qu'elle connaît son mot de passe et reçoit un **TGT** (*ticket-granting ticket*,
   le ticket qui permet d'en obtenir d'autres), valable dix heures.
2. Pour ouvrir un service, sa machine montre le TGT au KDC et reçoit un **ticket de service** au nom de ce
   service (`cifs/srv9.ad.example.org`, `HTTP/www.ad.example.org`).
3. Le serveur lit le ticket de service avec sa propre clé secrète. Il n'interroge personne, et ne voit jamais de
   mot de passe.

```
$ kinit zoe@AD.EXAMPLE.ORG
Password for zoe@AD.EXAMPLE.ORG:
$ klist
$ kdestroy
```

`klist` liste les tickets, `kdestroy` les oublie. `/etc/krb5.conf` est presque vide dans un domaine, puisque le
DNS donne le KDC :

```
[libdefaults]
    default_realm = AD.EXAMPLE.ORG
    dns_lookup_realm = false
    dns_lookup_kdc = true
```

Avec `default_realm`, `kinit zoe` suffit. Les messages de `kinit` nomment la cause :

| message | cause |
|---------|-------|
| *Cannot find KDC for realm* | le DNS ne connaît pas ce domaine : mauvais résolveur, ou royaume mal écrit |
| *Client '...' not found in Kerberos database* | ce compte n'existe pas |
| *Password incorrect* | le compte existe, le mot de passe est faux |
| *Client's credentials have been revoked* | le compte est désactivé, expiré ou verrouillé |
| *Password expired. You must change it now* | le mot de passe doit être changé à cette connexion |
| *Clock skew too great* | les horloges diffèrent de plus de cinq minutes |

**L'horloge.** Une demande de ticket porte l'heure, pour que personne ne puisse l'enregistrer et la rejouer plus
tard : le KDC refuse une demande qui s'écarte de plus de **cinq minutes** de sa propre horloge. Toutes les
machines d'un domaine suivent la même source de temps, en général les contrôleurs. (`kinit` cache une horloge
fausse quand il le peut : il lit l'heure dans le refus du KDC et recommence, sauf si `kdc_timesync = 0` est dans
`krb5.conf`. Windows et la plupart des autres clients échouent, tout simplement.)

**Les clés.** La clé secrète d'un compte vient de son mot de passe, sous plusieurs formes : AES, ou RC4, la forme
de Windows 2000, considérée aujourd'hui comme cassée. Ce qu'un service accepte est écrit dans son compte.
""",
    "Creating a domain: the first controller": "Créer un domaine : le premier contrôleur",
    """
Before anything else, give the machine its final name and a fixed address. In `/etc/hosts` its **full
name** must be on the address of its network card, not on the 127.0.1.1 that an installer writes:

```
127.0.0.1 localhost
192.0.2.10 dc.ad.example.org dc
```

`samba-tool domain provision` creates the directory, the DNS zone, the keys and a new
`/etc/samba/smb.conf`. It refuses to run over the file of the package, which must be removed first:

```
rm /etc/samba/smb.conf
samba-tool domain provision --realm=AD.EXAMPLE.ORG --domain=EXAMPLE --server-role=dc \\
    --dns-backend=SAMBA_INTERNAL --adminpass='Blue-Canary-77' --option='dns forwarder = 192.0.2.53'
```

| option | meaning |
|--------|---------|
| `--realm` | the DNS domain, in capitals |
| `--domain` | the NetBIOS name (the option has a misleading name) |
| `--adminpass` | the password of the account `Administrator`: 7 characters or more, of three kinds among capitals, small letters, digits and signs |
| `--option='dns forwarder = ...'` | the resolver for the names outside the domain; without it, the first `nameserver` of `/etc/resolv.conf` is written |

Then, **in this order**:

1. copy `/var/lib/samba/private/krb5.conf`, which the command has just written, to `/etc/krb5.conf`;
2. make the machine its own resolver in `/etc/resolv.conf`: at its first start the controller registers
   its records, and it asks the resolver of the machine where to do it;
3. start the controller: `systemctl enable --now samba-ad-dc`.

A controller runs **one** unit, `samba-ad-dc`, which starts its own file server and its own winbind. The
units `smbd`, `nmbd` and `winbind` are for the members, never for a controller.

Check from the outside, as a client would:

```
dig @192.0.2.10 SRV _ldap._tcp.ad.example.org
kinit Administrator@AD.EXAMPLE.ORG
smbclient -L //dc.ad.example.org -N
ldapsearch -x -LLL -H ldap://dc.ad.example.org -s base -b '' defaultNamingContext
```

To start again after a mistake: stop the unit, remove `/etc/samba/smb.conf` and provision again. The new
domain replaces the old one.
""": """
Avant toute chose, donnez à la machine son nom définitif et une adresse fixe. Dans `/etc/hosts`, son **nom
complet** doit être sur l'adresse de sa carte réseau, pas sur le 127.0.1.1 qu'écrit un installateur :

```
127.0.0.1 localhost
192.0.2.10 dc.ad.example.org dc
```

`samba-tool domain provision` crée l'annuaire, la zone DNS, les clés et un nouveau `/etc/samba/smb.conf`. La
commande refuse de s'exécuter par-dessus le fichier du paquet, qu'il faut d'abord supprimer :

```
rm /etc/samba/smb.conf
samba-tool domain provision --realm=AD.EXAMPLE.ORG --domain=EXAMPLE --server-role=dc \\
    --dns-backend=SAMBA_INTERNAL --adminpass='Blue-Canary-77' --option='dns forwarder = 192.0.2.53'
```

| option | signification |
|--------|---------|
| `--realm` | le domaine DNS, en majuscules |
| `--domain` | le nom NetBIOS (le nom de l'option est trompeur) |
| `--adminpass` | le mot de passe du compte `Administrator` : 7 caractères ou plus, de trois sortes parmi majuscules, minuscules, chiffres et signes |
| `--option='dns forwarder = ...'` | le résolveur pour les noms extérieurs au domaine ; sans elle, c'est le premier `nameserver` de `/etc/resolv.conf` qui est écrit |

Ensuite, **dans cet ordre** :

1. copiez `/var/lib/samba/private/krb5.conf`, que la commande vient d'écrire, dans `/etc/krb5.conf` ;
2. faites de la machine son propre résolveur dans `/etc/resolv.conf` : à son premier démarrage, le contrôleur
   enregistre ses noms, et il demande au résolveur de la machine où le faire ;
3. démarrez le contrôleur : `systemctl enable --now samba-ad-dc`.

Un contrôleur fait tourner **une seule** unité, `samba-ad-dc`, qui démarre son propre serveur de fichiers et son
propre winbind. Les unités `smbd`, `nmbd` et `winbind` sont pour les membres, jamais pour un contrôleur.

Vérifiez de l'extérieur, comme le ferait un client :

```
dig @192.0.2.10 SRV _ldap._tcp.ad.example.org
kinit Administrator@AD.EXAMPLE.ORG
smbclient -L //dc.ad.example.org -N
ldapsearch -x -LLL -H ldap://dc.ad.example.org -s base -b '' defaultNamingContext
```

Pour recommencer après une erreur : arrêtez l'unité, supprimez `/etc/samba/smb.conf` et créez à nouveau le
domaine. Le nouveau remplace l'ancien.
""",
    "Accounts, groups and organizational units": "Comptes, groupes et unités d'organisation",
    """
`samba-tool` does on the command line what the Windows consoles do. On a controller, root needs no
password:

```
samba-tool ou add 'OU=Paris'
samba-tool ou add 'OU=Sales,OU=Paris'
samba-tool user add zoe 'Blue-Canary-77' --userou='OU=Sales,OU=Paris' \\
    --given-name=Zoe --surname=Martin --mail-address=zoe@example.org
samba-tool group add accounting
samba-tool group addmembers accounting zoe,yann
samba-tool user show zoe
samba-tool group listmembers accounting
```

- An **organizational unit** (OU) is a folder of the directory. It serves to sort the objects, to
  delegate their administration and to apply group policies; it gives no right by itself. Its DN is
  given without the domain, the child first. Without `--userou`, an account goes to the container
  `CN=Users`.
- A **group** gives rights. A group may be a member of a group: whoever is in the inner one has the
  rights of the outer one, and arrivals are handled in one place.
- `samba-tool user` also has `list`, `disable`, `enable`, `unlock`, `setexpiry`, `setpassword`, `move`,
  `delete`.
- `ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=zoe)'` shows an object as it is stored.

**From another machine**, add the server and an account that has the right to do it. Everything can be
administered this way, without a session on the controller:

```
samba-tool user list -H ldap://dc.ad.example.org -U Administrator
samba-tool group listmembers accounting -H ldap://dc.ad.example.org -U Administrator
```
""": """
`samba-tool` fait en ligne de commande ce que font les consoles de Windows. Sur un contrôleur, root n'a pas
besoin de mot de passe :

```
samba-tool ou add 'OU=Paris'
samba-tool ou add 'OU=Sales,OU=Paris'
samba-tool user add zoe 'Blue-Canary-77' --userou='OU=Sales,OU=Paris' \\
    --given-name=Zoe --surname=Martin --mail-address=zoe@example.org
samba-tool group add accounting
samba-tool group addmembers accounting zoe,yann
samba-tool user show zoe
samba-tool group listmembers accounting
```

- Une **unité d'organisation** (OU) est un dossier de l'annuaire. Elle sert à ranger les objets, à déléguer leur
  administration et à appliquer des stratégies de groupe ; elle ne donne aucun droit par elle-même. Son DN se
  donne sans le domaine, l'enfant en premier. Sans `--userou`, un compte va dans le conteneur `CN=Users`.
- Un **groupe** donne des droits. Un groupe peut être membre d'un groupe : qui est dans le groupe intérieur a les
  droits du groupe extérieur, et les arrivées se traitent à un seul endroit.
- `samba-tool user` a aussi `list`, `disable`, `enable`, `unlock`, `setexpiry`, `setpassword`, `move`, `delete`.
- `ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=zoe)'` montre un objet tel qu'il est stocké.

**Depuis une autre machine**, ajoutez le serveur et un compte qui a le droit de le faire. Tout s'administre ainsi,
sans session sur le contrôleur :

```
samba-tool user list -H ldap://dc.ad.example.org -U Administrator
samba-tool group listmembers accounting -H ldap://dc.ad.example.org -U Administrator
```
""",
    "Password policies": "Politiques de mots de passe",
    """
One policy applies to the whole domain:

```
samba-tool domain passwordsettings show
samba-tool domain passwordsettings set --min-pwd-length=8 --account-lockout-threshold=10 \\
    --account-lockout-duration=60 --reset-account-lockout-after=60
```

| setting | default of Samba | meaning |
|---------|------------------|---------|
| `--complexity` | on | three kinds among capitals, small letters, digits and signs |
| `--min-pwd-length` | 7 | the shortest password accepted |
| `--max-pwd-age` | 42 days | after that, it must be changed |
| `--account-lockout-threshold` | 0: never | how many failures lock the account |
| `--account-lockout-duration` | 30 minutes | how long it stays locked (0: until an administrator unlocks it) |
| `--reset-account-lockout-after` | 30 minutes | how long without a failure before the count goes back to zero |

The lockout stops who guesses passwords one after another, and lets a prankster lock everybody out: the
threshold is a compromise. `samba-tool user unlock zoe` opens the account at once. A policy concerns the
**new** passwords: those that exist stay valid.

A **password settings object** (PSO) is a policy for some groups or accounts only, for example a longer
minimum for the administrators:

```
samba-tool domain passwordsettings pso create strong 10 --min-pwd-length=20
samba-tool domain passwordsettings pso apply strong accounting
samba-tool domain passwordsettings pso show-user zoe
```

The number after its name is its **precedence**: when several objects apply to an account, the smallest
number wins. What the command does not set is copied from the policy of the domain at this moment.
`show-user` tells which policy an account really gets.
""": """
Une politique s'applique à tout le domaine :

```
samba-tool domain passwordsettings show
samba-tool domain passwordsettings set --min-pwd-length=8 --account-lockout-threshold=10 \\
    --account-lockout-duration=60 --reset-account-lockout-after=60
```

| réglage | valeur par défaut de Samba | signification |
|---------|------------------|---------|
| `--complexity` | on | trois sortes parmi majuscules, minuscules, chiffres et signes |
| `--min-pwd-length` | 7 | le mot de passe le plus court accepté |
| `--max-pwd-age` | 42 jours | passé ce délai, il doit être changé |
| `--account-lockout-threshold` | 0 : jamais | combien d'échecs verrouillent le compte |
| `--account-lockout-duration` | 30 minutes | combien de temps il reste verrouillé (0 : jusqu'à ce qu'un administrateur le déverrouille) |
| `--reset-account-lockout-after` | 30 minutes | combien de temps sans échec avant que le compteur ne revienne à zéro |

Le verrouillage arrête qui essaie des mots de passe l'un après l'autre, et permet à un mauvais plaisant de
bloquer tout le monde : le seuil est un compromis. `samba-tool user unlock zoe` rouvre le compte aussitôt. Une
politique concerne les **nouveaux** mots de passe : ceux qui existent restent valables.

Un **objet de paramètres de mot de passe** (PSO, *password settings object*) est une politique réservée à
certains groupes ou comptes, par exemple une longueur minimale plus grande pour les administrateurs :

```
samba-tool domain passwordsettings pso create strong 10 --min-pwd-length=20
samba-tool domain passwordsettings pso apply strong accounting
samba-tool domain passwordsettings pso show-user zoe
```

Le nombre après son nom est sa **précédence** : quand plusieurs objets s'appliquent à un compte, le plus petit
nombre l'emporte. Ce que la commande ne fixe pas est copié de la politique du domaine à cet instant. `show-user`
dit quelle politique un compte reçoit réellement.
""",
    "A Linux workstation in the domain: realmd and sssd": "Un poste de travail Linux dans le domaine : realmd et sssd",
    """
Three things must know the accounts of the domain on a Linux machine: the name service (NSS: `id zoe`,
`ls -l`), the logins (PAM) and Kerberos. The daemon **sssd** does all three and keeps a cache, so that a
laptop still opens a session without network; **realmd** writes its configuration.

```
realm discover ad.example.org
realm join -v --computer-ou='OU=Machines' ad.example.org
realm list
```

`realm join` asks for the password of `Administrator` (`-U` for another account), then:

- creates the account of the machine (`PC7$`) in the directory, in the unit given, or in `CN=Computers`
  without the option;
- writes the keys of this account in `/etc/krb5.keytab` (`klist -k` lists them);
- writes `/etc/sssd/sssd.conf` and starts `sssd`.

`adcli testjoin -D ad.example.org` tells whether the account of the machine still works. `realm leave`
undoes the join on the machine; the account stays in the directory.

What `realm join` writes can be changed, followed by `systemctl restart sssd`:

| parameter of `[domain/...]` | written by `realm join` | effect |
|------------------------------|--------------------------|--------|
| `use_fully_qualified_names` | `True` | the accounts are named `zoe@ad.example.org`; with `False`, simply `zoe` |
| `fallback_homedir` | `/home/%u@%d` | the home: `%u` = the account, `%d` = the domain |
| `access_provider` | `ad` | every valid account of the domain may open a session |

**Who may open a session?** `realm permit -g accounting@ad.example.org` lets in the members of a group
only (`access_provider = simple`, `simple_allow_groups`). The others still exist on the machine (`id`
shows them), their password is right, and the login is refused.

**The homes.** The accounts are not created on the machine, neither are their homes. A PAM module
creates the home at the first login: `pam-auth-update --enable mkhomedir`.

Test with a real login (`su - zoe` from an ordinary account: root needs no password, and proves
nothing), then `klist` in the session: the login gave a ticket.

sssd remembers what it has seen, right or wrong. `sss_cache -E` marks everything as out of date; to
start afresh, stop `sssd`, remove the files of `/var/lib/sss/db/` and start it again. systemd refuses to
start a service again and again in a few seconds: `systemctl reset-failed sssd` clears the count.
""": """
Sur une machine Linux, trois choses doivent connaître les comptes du domaine : le service de noms (NSS : `id zoe`,
`ls -l`), les ouvertures de session (PAM) et Kerberos. Le démon **sssd** fait les trois et garde un cache, si bien
qu'un portable ouvre encore une session sans réseau ; **realmd** écrit sa configuration.

```
realm discover ad.example.org
realm join -v --computer-ou='OU=Machines' ad.example.org
realm list
```

`realm join` demande le mot de passe d'`Administrator` (`-U` pour un autre compte), puis :

- crée le compte de la machine (`PC7$`) dans l'annuaire, dans l'unité donnée, ou dans `CN=Computers` sans
  l'option ;
- écrit les clés de ce compte dans `/etc/krb5.keytab` (`klist -k` les liste) ;
- écrit `/etc/sssd/sssd.conf` et démarre `sssd`.

`adcli testjoin -D ad.example.org` dit si le compte de la machine fonctionne toujours. `realm leave` défait la
jonction sur la machine ; le compte reste dans l'annuaire.

Ce qu'écrit `realm join` peut être modifié, suivi de `systemctl restart sssd` :

| paramètre de `[domain/...]` | écrit par `realm join` | effet |
|------------------------------|--------------------------|--------|
| `use_fully_qualified_names` | `True` | les comptes s'appellent `zoe@ad.example.org` ; avec `False`, simplement `zoe` |
| `fallback_homedir` | `/home/%u@%d` | le répertoire personnel : `%u` = le compte, `%d` = le domaine |
| `access_provider` | `ad` | tout compte valide du domaine peut ouvrir une session |

**Qui peut ouvrir une session ?** `realm permit -g accounting@ad.example.org` ne laisse entrer que les membres
d'un groupe (`access_provider = simple`, `simple_allow_groups`). Les autres existent toujours sur la machine (`id`
les montre), leur mot de passe est juste, et la session leur est refusée.

**Les répertoires personnels.** Les comptes ne sont pas créés sur la machine, leurs répertoires personnels non
plus. Un module PAM crée le répertoire à la première ouverture de session :
`pam-auth-update --enable mkhomedir`.

Testez avec une vraie ouverture de session (`su - zoe` depuis un compte ordinaire : root n'a pas besoin de mot de
passe, et ne prouve rien), puis `klist` dans la session : l'ouverture de session a donné un ticket.

sssd se souvient de ce qu'il a vu, juste ou faux. `sss_cache -E` marque tout comme périmé ; pour repartir de zéro,
arrêtez `sssd`, supprimez les fichiers de `/var/lib/sss/db/` et redémarrez-le. systemd refuse de démarrer un
service encore et encore en quelques secondes : `systemctl reset-failed sssd` remet le compteur à zéro.
""",
    "A file server in the domain: Samba and winbind": "Un serveur de fichiers dans le domaine : Samba et winbind",
    """
A file server that runs Samba joins the domain with Samba's own tools, and **winbind** plays the part of
sssd: `smbd` needs it to check the domain accounts.

Windows names an account by its **SID** (`S-1-5-21-...-1103`), Unix by a number. winbind translates, and
the configuration says how:

```
[global]
   workgroup = EXAMPLE
   realm = AD.EXAMPLE.ORG
   security = ads
   winbind use default domain = yes
   idmap config * : backend = tdb
   idmap config * : range = 3000-7999
   idmap config EXAMPLE : backend = rid
   idmap config EXAMPLE : range = 500000-599999
```

- `idmap config EXAMPLE : ...`, with the NetBIOS name, is for the accounts of the domain. The backend
  **`rid`** adds the last number of the SID to the start of the range: the account 1103 gets the number
  501103, **the same on every server** that has the same lines. The backend `tdb` numbers in the order
  of arrival, differently on each server.
- `idmap config * : ...` is for everything else (the built-in groups). The two ranges must not overlap,
  nor meet the local accounts (1000 and more).
- `winbind use default domain = yes` allows `zoe` where `EXAMPLE\\zoe` would be needed.

The order matters: the file, then `net ads join -U Administrator`, then
`systemctl enable --now winbind smbd`. To check:

```
testparm -s
net ads testjoin
wbinfo -t
wbinfo -i zoe
id zoe
```

A share names the groups with the domain, between double quotes, whatever `winbind use default domain`
says:

```
[ledger]
   path = /srv/share/ledger
   read only = yes
   valid users = @"EXAMPLE\\accounting" @"EXAMPLE\\auditing"
   write list = @"EXAMPLE\\accounting"
   force group = "EXAMPLE\\accounting"
   create mask = 0660
   directory mask = 2770
```

`valid users` says who may connect at all, `write list` who writes although the share is read-only for
the others, `force group` to which group everything belongs, whoever creates it. The Unix permissions of
the directory apply as well: with `force group`, every session acts with this group, so a directory
`root:accounting 2770` is enough for the readers too, and `read only = yes` keeps them from writing.

A client that holds a ticket opens the share without a password; the **name** of the server is then
compulsory (a ticket is for a name, not for an address):

```
kinit zoe@AD.EXAMPLE.ORG
smbclient //srv9.ad.example.org/ledger --use-kerberos=required -c ls
```
""": """
Un serveur de fichiers sous Samba rejoint le domaine avec les outils de Samba, et **winbind** tient le rôle de
sssd : `smbd` en a besoin pour vérifier les comptes du domaine.

Windows désigne un compte par son **SID** (`S-1-5-21-...-1103`), Unix par un numéro. winbind traduit, et la
configuration dit comment :

```
[global]
   workgroup = EXAMPLE
   realm = AD.EXAMPLE.ORG
   security = ads
   winbind use default domain = yes
   idmap config * : backend = tdb
   idmap config * : range = 3000-7999
   idmap config EXAMPLE : backend = rid
   idmap config EXAMPLE : range = 500000-599999
```

- `idmap config EXAMPLE : ...`, avec le nom NetBIOS, est pour les comptes du domaine. Le backend **`rid`** ajoute
  le dernier nombre du SID au début de la plage : le compte 1103 reçoit le numéro 501103, **le même sur chaque
  serveur** qui a les mêmes lignes. Le backend `tdb` numérote par ordre d'arrivée, différemment sur chaque
  serveur.
- `idmap config * : ...` est pour tout le reste (les groupes prédéfinis). Les deux plages ne doivent pas se
  chevaucher, ni rencontrer les comptes locaux (1000 et plus).
- `winbind use default domain = yes` permet d'écrire `zoe` là où il faudrait `EXAMPLE\\zoe`.

L'ordre compte : le fichier, puis `net ads join -U Administrator`, puis `systemctl enable --now winbind smbd`.
Pour vérifier :

```
testparm -s
net ads testjoin
wbinfo -t
wbinfo -i zoe
id zoe
```

Un partage désigne les groupes avec le domaine, entre guillemets doubles, quoi que dise
`winbind use default domain` :

```
[ledger]
   path = /srv/share/ledger
   read only = yes
   valid users = @"EXAMPLE\\accounting" @"EXAMPLE\\auditing"
   write list = @"EXAMPLE\\accounting"
   force group = "EXAMPLE\\accounting"
   create mask = 0660
   directory mask = 2770
```

`valid users` dit qui peut se connecter, `write list` qui écrit alors que le partage est en lecture seule pour les
autres, `force group` à quel groupe tout appartient, quel qu'en soit l'auteur. Les permissions Unix du répertoire
s'appliquent aussi : avec `force group`, chaque session agit avec ce groupe, si bien qu'un répertoire
`root:accounting 2770` suffit aussi pour les lecteurs, et que c'est `read only = yes` qui les empêche d'écrire.

Un client qui détient un ticket ouvre le partage sans mot de passe ; le **nom** du serveur est alors obligatoire
(un ticket est pour un nom, pas pour une adresse) :

```
kinit zoe@AD.EXAMPLE.ORG
smbclient //srv9.ad.example.org/ledger --use-kerberos=required -c ls
```
""",
    "A second controller": "Un second contrôleur",
    """
When the only controller stops, nobody opens a session any more. A domain has at least two. They are
equal: each one holds a writable copy of the directory and **replicates** with the others (the last
write wins, attribute by attribute).

A second controller **joins** the domain, it does not provision one. Its resolver must know the domain,
so it is the first controller:

```
rm /etc/samba/smb.conf
samba-tool domain join ad.example.org DC -U Administrator --dns-backend=SAMBA_INTERNAL \\
    --option='dns forwarder = 192.0.2.53'
```

Then as for the first one: `/etc/krb5.conf`, its own address first in `/etc/resolv.conf` (the other
controller second), `systemctl enable --now samba-ad-dc`.

**Replication.** A controller tells the others about a change, or they ask at intervals: some seconds in
one direction, up to a minute in the other in a small Samba domain. To look, and to force it:

```
samba-tool drs showrepl --summary
samba-tool drs replicate <destination> <source> DC=ad,DC=example,DC=org -U Administrator
```

**The sysvol is not replicated by Samba.** The directory `/var/lib/samba/sysvol` holds the logon scripts
(the share `netlogon`) and the group policies. Windows servers replicate it with a protocol that Samba
does not have: it must be copied, at the join and then regularly (`rsync` or `osync` from the controller
where the policies are edited). The access rights are in extended attributes;
`samba-tool ntacl sysvolreset` writes them again after a copy, `samba-tool ntacl sysvolcheck` checks
them.

```
smbclient //dc.ad.example.org/sysvol -U Administrator \\
    -c 'recurse; prompt; lcd /var/lib/samba/sysvol; mget ad.example.org'
samba-tool ntacl sysvolreset
```

**The roles.** Some operations tolerate no conflict and belong to one controller at a time, the holder
of the role (FSMO, *flexible single master operations*):

| role | what depends on it |
|------|--------------------|
| schema master | the changes of the schema of the directory |
| domain naming master | adding or removing domains |
| PDC emulator | the latest passwords, the time, the group policies |
| RID master | the ranges of numbers from which each controller makes its SIDs |
| infrastructure master | the references to the objects of the other domains |
| the two DNS roles | the partitions of the DNS zones |

`samba-tool fsmo show` lists the holders. `samba-tool fsmo transfer --role=all`, run on the **new**
holder, moves them with the agreement of the former one. `fsmo seize` takes them without it: only when
the former holder is dead and will never come back. A controller that is retired is first emptied of its
roles, then removed with `samba-tool domain demote`.
""": """
Quand l'unique contrôleur s'arrête, plus personne n'ouvre de session. Un domaine en a au moins deux. Ils sont
égaux : chacun détient une copie de l'annuaire où il peut écrire, et la **réplique** avec les autres (la dernière
écriture l'emporte, attribut par attribut).

Un second contrôleur **rejoint** le domaine, il n'en crée pas un. Son résolveur doit connaître le domaine : c'est
donc le premier contrôleur :

```
rm /etc/samba/smb.conf
samba-tool domain join ad.example.org DC -U Administrator --dns-backend=SAMBA_INTERNAL \\
    --option='dns forwarder = 192.0.2.53'
```

Ensuite, comme pour le premier : `/etc/krb5.conf`, sa propre adresse en premier dans `/etc/resolv.conf` (l'autre
contrôleur en second), `systemctl enable --now samba-ad-dc`.

**La réplication.** Un contrôleur prévient les autres d'une modification, ou ils la demandent à intervalles :
dans un petit domaine Samba, quelques secondes dans un sens, jusqu'à une minute dans l'autre. Pour l'observer, et
pour la forcer :

```
samba-tool drs showrepl --summary
samba-tool drs replicate <destination> <source> DC=ad,DC=example,DC=org -U Administrator
```

**Samba ne réplique pas le sysvol.** Le répertoire `/var/lib/samba/sysvol` contient les scripts d'ouverture de
session (le partage `netlogon`) et les stratégies de groupe. Les serveurs Windows le répliquent par un protocole
que Samba n'a pas : il faut le copier, à la jonction puis régulièrement (`rsync` ou `osync` depuis le contrôleur
où les stratégies sont modifiées). Les droits d'accès sont dans des attributs étendus ;
`samba-tool ntacl sysvolreset` les réécrit après une copie, `samba-tool ntacl sysvolcheck` les vérifie.

```
smbclient //dc.ad.example.org/sysvol -U Administrator \\
    -c 'recurse; prompt; lcd /var/lib/samba/sysvol; mget ad.example.org'
samba-tool ntacl sysvolreset
```

**Les rôles.** Certaines opérations ne supportent aucun conflit et appartiennent à un seul contrôleur à la fois,
le détenteur du rôle (FSMO, *flexible single master operations*) :

| rôle | ce qui en dépend |
|------|--------------------|
| maître de schéma | les modifications du schéma de l'annuaire |
| maître d'attribution des noms de domaine | l'ajout ou la suppression de domaines |
| émulateur PDC | les derniers mots de passe, l'heure, les stratégies de groupe |
| maître RID | les plages de nombres dont chaque contrôleur tire ses SID |
| maître d'infrastructure | les références aux objets des autres domaines |
| les deux rôles DNS | les partitions des zones DNS |

`samba-tool fsmo show` liste les détenteurs. `samba-tool fsmo transfer --role=all`, exécuté sur le **nouveau**
détenteur, les déplace avec l'accord de l'ancien. `fsmo seize` les prend sans cet accord : seulement quand
l'ancien détenteur est mort et ne reviendra jamais. Un contrôleur mis à la retraite est d'abord vidé de ses rôles,
puis retiré par `samba-tool domain demote`.
""",
    "Finding the fault": "Trouver la panne",
    """
"I cannot log in" has three families of causes. Take them in this order, on the machine where it fails:

1. **Does the machine find a controller?** `cat /etc/resolv.conf`, `dig SRV _ldap._tcp.ad.example.org`,
   `getent hosts dc.ad.example.org`. `/etc/hosts` wins over the DNS, and `sssd.conf` may impose a server
   (`ad_server`) or the domain in which the records are searched (`dns_discovery_domain`): both are
   useless in a healthy domain. `kinit zoe@AD.EXAMPLE.ORG` from this machine tests the DNS and the KDC,
   without sssd.
2. **Does the controller still recognize the machine?** `adcli testjoin -D ad.example.org` or
   `net ads testjoin` use the account of the machine. If its account was disabled, deleted or given
   another password, or if `/etc/krb5.keytab` is lost, sssd cannot read the directory, and **no**
   account of the domain exists on this machine any more.
3. **Is it the user?** The machine works for the others. `samba-tool user show zoe` on the controller,
   and `kinit`:

| in `samba-tool user show` | meaning |
|---------------------------|---------|
| `userAccountControl: 512` | an ordinary account (514: disabled; 66048: its password never expires) |
| `accountExpires` | 0 or 9223372036854775807: never; else a date, in units of 100 ns since 1601 |
| `pwdLastSet: 0` | the password must be changed at the next login |
| `lockoutTime` | not 0: locked after too many failures |
| `memberOf` | the groups: is the one that `realm permit` lets in among them? |

What each tool says:

| symptom | family |
|---------|--------|
| `id`: *no such user*, and `kinit`: *Cannot find KDC for realm* | 1 |
| `id`: *no such user*, and `kinit` works | 1 (sssd or `/etc/hosts`) or 2 |
| `adcli testjoin`: *Preauthentication failed*, *credentials have been revoked*, *not found in Kerberos database* | 2 |
| `id` works, `su`: *Authentication failure* | 3: the password or the state of the account |
| `id` works, `su`: *Permission denied* | 3: the account is not among those let in |

`journalctl -u sssd` and the files of `/var/log/sssd/` give the detail. **Repair the cause, not the
symptom**: letting everybody in, or giving an account a password that never expires, makes the call end
and the domain weaker. Joining again is the general repair of the second family: `realm leave`,
`realm join` with the same unit, then the restriction of access, which `realm leave` removed.
""": """
« Je n'arrive pas à me connecter » a trois familles de causes. Prenez-les dans cet ordre, sur la machine où cela
échoue :

1. **La machine trouve-t-elle un contrôleur ?** `cat /etc/resolv.conf`, `dig SRV _ldap._tcp.ad.example.org`,
   `getent hosts dc.ad.example.org`. `/etc/hosts` l'emporte sur le DNS, et `sssd.conf` peut imposer un serveur
   (`ad_server`) ou le domaine dans lequel les enregistrements sont cherchés (`dns_discovery_domain`) : les deux
   sont inutiles dans un domaine sain. `kinit zoe@AD.EXAMPLE.ORG` depuis cette machine teste le DNS et le KDC,
   sans sssd.
2. **Le contrôleur reconnaît-il encore la machine ?** `adcli testjoin -D ad.example.org` ou `net ads testjoin`
   utilisent le compte de la machine. Si ce compte a été désactivé, supprimé ou a reçu un autre mot de passe, ou si
   `/etc/krb5.keytab` est perdu, sssd ne peut pas lire l'annuaire, et **aucun** compte du domaine n'existe plus sur
   cette machine.
3. **Est-ce l'utilisateur ?** La machine fonctionne pour les autres. `samba-tool user show zoe` sur le contrôleur,
   et `kinit` :

| dans `samba-tool user show` | signification |
|---------------------------|---------|
| `userAccountControl: 512` | un compte ordinaire (514 : désactivé ; 66048 : son mot de passe n'expire jamais) |
| `accountExpires` | 0 ou 9223372036854775807 : jamais ; sinon une date, en unités de 100 ns depuis 1601 |
| `pwdLastSet: 0` | le mot de passe doit être changé à la prochaine ouverture de session |
| `lockoutTime` | différent de 0 : verrouillé après trop d'échecs |
| `memberOf` | les groupes : celui que `realm permit` laisse entrer en fait-il partie ? |

Ce que dit chaque outil :

| symptôme | famille |
|---------|--------|
| `id` : *no such user*, et `kinit` : *Cannot find KDC for realm* | 1 |
| `id` : *no such user*, et `kinit` fonctionne | 1 (sssd ou `/etc/hosts`) ou 2 |
| `adcli testjoin` : *Preauthentication failed*, *credentials have been revoked*, *not found in Kerberos database* | 2 |
| `id` fonctionne, `su` : *Authentication failure* | 3 : le mot de passe ou l'état du compte |
| `id` fonctionne, `su` : *Permission denied* | 3 : le compte n'est pas parmi ceux qui peuvent entrer |

`journalctl -u sssd` et les fichiers de `/var/log/sssd/` donnent le détail. **Réparez la cause, pas le
symptôme** : laisser entrer tout le monde, ou donner à un compte un mot de passe qui n'expire jamais, met fin à
l'appel et affaiblit le domaine. Rejoindre à nouveau le domaine est la réparation générale de la deuxième
famille : `realm leave`, `realm join` avec la même unité, puis la restriction d'accès, que `realm leave` a
supprimée.
""",
    "A web page opened by a ticket": "Une page web ouverte par un ticket",
    """
A browser of the domain may open an internal page without asking for a password: the server answers
`401` with the header `WWW-Authenticate: Negotiate`, the browser asks the KDC for a ticket for
`HTTP/www.ad.example.org` and sends it. The server needs the key that reads this ticket:

1. **a service account**, one per service: never a person, never `Administrator`. Its password is
   random, nobody types it;
2. **a principal** (SPN, *service principal name*), the name of the service, attached to this account.
   It holds the name that the users type in their browser;
3. **a keytab**, the file that holds the keys of this principal, copied to the server.

```
samba-tool user add svc-www --random-password
samba-tool spn add HTTP/www.ad.example.org svc-www
net ads enctypes set svc-www 24 -U Administrator
samba-tool domain exportkeytab /root/www.keytab --principal=HTTP/www.ad.example.org
klist -ke /root/www.keytab
```

An account that says nothing of its keys gets tickets encrypted with **RC4**.
`net ads enctypes set ... 24` (8 + 16: AES 128 and AES 256) allows AES alone; do it **before** the
export, which adds to the file if it exists and never removes an old key from it. The export works on a
controller only.

Whoever reads the keytab can read the tickets of the service and forge some: the file belongs to root,
is readable by the group of the server (`www-data` for Apache) and closed to all the others.

In Apache, the module `auth_gssapi` (`a2enmod auth_gssapi`):

```
<Location "/reports/">
    AuthType GSSAPI
    AuthName "Domain account"
    GssapiCredStore keytab:/etc/apache2/www.keytab
    Require valid-user
</Location>
```

With curl, `--negotiate -u :` uses the ticket of `kinit`:
`curl --negotiate -u : http://www.ad.example.org/reports/`. A page that still answers `401` with a
ticket: look at `/var/log/apache2/error.log` (a keytab that Apache cannot read is said *nonexistent or
empty*).
""": """
Un navigateur du domaine peut ouvrir une page interne sans demander de mot de passe : le serveur répond `401` avec
l'en-tête `WWW-Authenticate: Negotiate`, le navigateur demande au KDC un ticket pour `HTTP/www.ad.example.org` et
l'envoie. Le serveur a besoin de la clé qui lit ce ticket :

1. **un compte de service**, un par service : jamais une personne, jamais `Administrator`. Son mot de passe est
   aléatoire, personne ne le tape ;
2. **un principal** (SPN, *service principal name*), le nom du service, attaché à ce compte. Il contient le nom que
   les utilisateurs tapent dans leur navigateur ;
3. **un keytab**, le fichier qui contient les clés de ce principal, copié sur le serveur.

```
samba-tool user add svc-www --random-password
samba-tool spn add HTTP/www.ad.example.org svc-www
net ads enctypes set svc-www 24 -U Administrator
samba-tool domain exportkeytab /root/www.keytab --principal=HTTP/www.ad.example.org
klist -ke /root/www.keytab
```

Un compte qui ne dit rien de ses clés reçoit des tickets chiffrés en **RC4**. `net ads enctypes set ... 24`
(8 + 16 : AES 128 et AES 256) n'autorise qu'AES ; faites-le **avant** l'export, qui ajoute au fichier s'il existe
et n'en retire jamais une ancienne clé. L'export ne fonctionne que sur un contrôleur.

Qui lit le keytab peut lire les tickets du service et en fabriquer : le fichier appartient à root, il est lisible
par le groupe du serveur (`www-data` pour Apache) et fermé à tous les autres.

Dans Apache, le module `auth_gssapi` (`a2enmod auth_gssapi`) :

```
<Location "/reports/">
    AuthType GSSAPI
    AuthName "Domain account"
    GssapiCredStore keytab:/etc/apache2/www.keytab
    Require valid-user
</Location>
```

Avec curl, `--negotiate -u :` utilise le ticket de `kinit` :
`curl --negotiate -u : http://www.ad.example.org/reports/`. Si une page répond encore `401` malgré un ticket, regardez
`/var/log/apache2/error.log` (un keytab qu'Apache ne peut pas lire est dit *nonexistent or empty*).
""",
    "Start dc1 again as at the beginning (part 1 is lost).":
        "Recommencer avec dc1 comme au début (la partie 1 est perdue).",
    "Start dc2 again as at the beginning (part 2 and your work on dc2 for the bonus are lost).":
        "Recommencer avec dc2 comme au début (la partie 2 et votre travail sur dc2 pour le bonus sont perdus).",
    "Start ws3 again as at the beginning (part 3 is lost).":
        "Recommencer avec ws3 comme au début (la partie 3 est perdue).",
    "Start fs4 again as at the beginning (part 4 is lost).":
        "Recommencer avec fs4 comme au début (la partie 4 est perdue).",
    "Start dc5b again as at the beginning, and dc5a with it (part 5 is lost).":
        "Recommencer avec dc5b comme au début, et dc5a avec lui (la partie 5 est perdue).",
    "Start ws6a and ws6b again as at the beginning, with the three faults (part 6 is lost).":
        "Recommencer avec ws6a et ws6b comme au début, avec les trois pannes (la partie 6 est perdue).",
    "Part 1: solution (the domain controller dc1)": "Partie 1 : solution (le contrôleur de domaine dc1)",
    "Part 2: solution (the accounts and the policies of dc2)": "Partie 2 : solution (les comptes et les politiques de dc2)",
    "Part 3: solution (the workstation ws3 in the domain)": "Partie 3 : solution (le poste de travail ws3 dans le domaine)",
    "Part 4: solution (the file server fs4 and its share)": "Partie 4 : solution (le serveur de fichiers fs4 et son partage)",
    "Part 5: solution (the second controller dc5b)": "Partie 5 : solution (le second contrôleur dc5b)",
    "Part 6: solution (the three tickets)": "Partie 6 : solution (les trois demandes d'assistance)",
    "Bonus: solution (the page of web7 opened by a ticket)": "Bonus : solution (la page de web7 ouverte par un ticket)",
    "Reference solution: every part and the bonus.": "Solution de référence : toutes les parties et le bonus.",
    """
**`ws6a`.** `dig SRV _ldap._tcp.{domain}` gets no answer: `/etc/resolv.conf` names {retired}, where
nothing answers any more. The resolver of a member is its controller, {hq}.

```
sed -i 's/^nameserver .*/nameserver {hq}/' /etc/resolv.conf
systemctl restart sssd
```
""": """
**`ws6a`.** `dig SRV _ldap._tcp.{domain}` ne reçoit aucune réponse : `/etc/resolv.conf` désigne {retired}, où plus
rien ne répond. Le résolveur d'un membre est son contrôleur, {hq}.

```
sed -i 's/^nameserver .*/nameserver {hq}/' /etc/resolv.conf
systemctl restart sssd
```
""",
    """
**`ws6a`.** `dig` gives the right address of `{controller}`, and `getent hosts {controller}` another
one, {retired}: a line of `/etc/hosts` wins over the DNS. It dates from a former controller.

```
sed '/^{retired} /d' /etc/hosts > /tmp/hosts
cat /tmp/hosts > /etc/hosts
systemctl restart sssd
```
""": """
**`ws6a`.** `dig` donne la bonne adresse de `{controller}`, et `getent hosts {controller}` une autre, {retired} :
une ligne de `/etc/hosts` l'emporte sur le DNS. Elle date d'un ancien contrôleur.

```
sed '/^{retired} /d' /etc/hosts > /tmp/hosts
cat /tmp/hosts > /etc/hosts
systemctl restart sssd
```
""",
    """
**`ws6a`.** The DNS and `kinit` work, `id` does not: `/etc/sssd/sssd.conf` imposes
`ad_server = {old_server}`, a controller that no longer exists. Without this line, sssd finds the controllers by the
DNS.

```
sed -i '/^ad_server/d' /etc/sssd/sssd.conf
systemctl restart sssd
```
""": """
**`ws6a`.** Le DNS et `kinit` fonctionnent, pas `id` : `/etc/sssd/sssd.conf` impose `ad_server = {old_server}`, un
contrôleur qui n'existe plus. Sans cette ligne, sssd trouve les contrôleurs par le DNS.

```
sed -i '/^ad_server/d' /etc/sssd/sssd.conf
systemctl restart sssd
```
""",
    """
**`ws6a`.** The DNS and `kinit` work, `id` does not: `/etc/sssd/sssd.conf` says
`dns_discovery_domain = {old_domain}`, so sssd searches the records of the controllers in a former domain. Without this line, it
searches them in its own.

```
sed -i '/^dns_discovery_domain/d' /etc/sssd/sssd.conf
systemctl restart sssd
```
""": """
**`ws6a`.** Le DNS et `kinit` fonctionnent, pas `id` : `/etc/sssd/sssd.conf` dit
`dns_discovery_domain = {old_domain}`, si bien que sssd cherche les enregistrements des contrôleurs dans un ancien
domaine. Sans cette ligne, il les cherche dans le sien.

```
sed -i '/^dns_discovery_domain/d' /etc/sssd/sssd.conf
systemctl restart sssd
```
""",
    """
**`ws6b`.** `adcli testjoin -D {domain}` says *Preauthentication failed*: the account `WS6B$` was given
another password than the one whose keys are in `/etc/krb5.keytab`. The machine joins again, in the same
unit, and the access is limited again:

```
realm leave
{join}
{permit}
```
""": """
**`ws6b`.** `adcli testjoin -D {domain}` dit *Preauthentication failed* : le compte `WS6B$` a reçu un autre mot de
passe que celui dont les clés sont dans `/etc/krb5.keytab`. La machine rejoint à nouveau le domaine, dans la même
unité, et l'accès est à nouveau limité :

```
realm leave
{join}
{permit}
```
""",
    """
**`ws6b`.** `adcli testjoin -D {domain}` says that the *credentials have been revoked*: the account
`WS6B$` is disabled in the directory (`userAccountControl` 69634 in place of 69632). It is enabled
again, then sssd restarted:

```
{enable}
systemctl restart sssd
```
""": """
**`ws6b`.** `adcli testjoin -D {domain}` dit *credentials have been revoked* : le compte `WS6B$` est désactivé dans
l'annuaire (`userAccountControl` vaut 69634 au lieu de 69632). Il faut le réactiver, puis redémarrer sssd :

```
{enable}
systemctl restart sssd
```
""",
    """
**`ws6b`.** `adcli testjoin -D {domain}` says that the client is *not found in Kerberos database*: the
account `WS6B$` was deleted from the directory. The machine joins again, in the same unit, and the
access is limited again:

```
realm leave
{join}
{permit}
```
""": """
**`ws6b`.** `adcli testjoin -D {domain}` dit que le client est *not found in Kerberos database* : le compte `WS6B$`
a été supprimé de l'annuaire. La machine rejoint à nouveau le domaine, dans la même unité, et l'accès est à
nouveau limité :

```
realm leave
{join}
{permit}
```
""",
    """
**`ws6b`.** `/etc/krb5.keytab` no longer exists: the machine has lost the keys of its account, and sssd
does not start (`systemctl status sssd`, `journalctl -u sssd`). The machine joins again, in the same
unit, and the access is limited again:

```
realm leave
{join}
{permit}
```
""": """
**`ws6b`.** `/etc/krb5.keytab` n'existe plus : la machine a perdu les clés de son compte, et sssd ne démarre pas
(`systemctl status sssd`, `journalctl -u sssd`). La machine rejoint à nouveau le domaine, dans la même unité, et
l'accès est à nouveau limité :

```
realm leave
{join}
{permit}
```
""",
    """
**`{user}`.** `kinit` says that the *credentials have been revoked* and `samba-tool user show` gives
`userAccountControl: 514`: the account is disabled.

```
{repair}
```
""": """
**`{user}`.** `kinit` dit *credentials have been revoked* et `samba-tool user show` donne
`userAccountControl: 514` : le compte est désactivé.

```
{repair}
```
""",
    """
**`{user}`.** `kinit` says that the *credentials have been revoked*, `userAccountControl` is 512, and
`accountExpires` is a date in the past: the account has expired. It gets a new date (`--noexpiry` would
also make its **password** eternal):

```
{repair}
```
""": """
**`{user}`.** `kinit` dit *credentials have been revoked*, `userAccountControl` vaut 512, et `accountExpires` est
une date passée : le compte a expiré. Il reçoit une nouvelle date (`--noexpiry` rendrait aussi son **mot de passe**
éternel) :

```
{repair}
```
""",
    """
**`{user}`.** `kinit` says *Password expired. You must change it now* and `pwdLastSet` is 0: the
password must be changed at the next login. The agreed password is set again, without this condition:

```
{repair}
```
""": """
**`{user}`.** `kinit` dit *Password expired. You must change it now* et `pwdLastSet` vaut 0 : le mot de passe doit
être changé à la prochaine ouverture de session. Le mot de passe convenu est remis, sans cette condition :

```
{repair}
```
""",
    """
**`{user}`.** `kinit` works: the password and the account are right. `samba-tool user show` gives no
`memberOf`: the account is not in `{group}`, the only group that may open a session on these machines.

```
{repair}
```
""": """
**`{user}`.** `kinit` fonctionne : le mot de passe et le compte sont bons. `samba-tool user show` ne donne aucun
`memberOf` : le compte n'est pas dans `{group}`, le seul groupe qui peut ouvrir une session sur ces machines.

```
{repair}
```
""",
    "How the lab works": "Comment fonctionne le TP",
    """
Read the **Informations** tab for the theory: each part names the sections it needs. All the machines
are on the network {lan}:

| machine | address | what it is | part |
|---------|---------|------------|------|
| `dc1` | {dc1} | a new machine, to become a controller | 1 |
| `dc2` | {dc2} | the controller of `{lab}` | 2, bonus |
| `hq` | {hq} | the controller of `{company}`, the company's domain (no terminal) | 3, 4, 6 |
| `ws3` | {ws3} | a workstation | 3 |
| `fs4` | {fs4} | a file server | 4 |
| `dc5a` | {dc5a} | the controller of `{pair}` (no terminal) | 5 |
| `dc5b` | {dc5b} | a new machine, to become its second controller | 5 |
| `ws6a`, `ws6b` | {ws6a}, {ws6b} | two workstations of `{company}` that no longer work | 6 |
| `web7` | {web7} | a web server | bonus |
| `admin` | {admin} | your test client | all |
| `ns` | {ns} | the resolver of the site (no terminal) | all |

The domains, and the password of the account `Administrator` of each:

| DNS domain | NetBIOS name | password of `Administrator` | part |
|------------|--------------|------------------------------|------|
| `{new}` | `{new_nb}` | `{new_pw}` | 1 (to create) |
| `{lab}` | `{lab_nb}` | `{lab_pw}` | 2, bonus |
| `{company}` | `{company_nb}` | `{company_pw}` | 3, 4, 6 |
| `{pair}` | `{pair_nb}` | `{pair_pw}` | 5 |

- The parts are independent: do them in any order. Parts 3, 4 and 6 use the same domain with accounts of
  their own.
- `hq` and `dc5a` have no terminal, as in real life: they are administered from the other machines, with
  `samba-tool ... -H ldap://<controller> -U Administrator`.
- `admin` asks `ns`, which sends the questions about each domain to its controllers. It has the clients:
  `kinit`, `smbclient`, `ldapsearch`, `dig`, `curl`.
- Nothing is typed in this tab: the evaluation asks tickets, opens sessions, reads the directories and
  measures the policies from a client of its own. A refusal only counts together with the access it
  protects. The accounts and files named `sre-check-...` are those of the evaluation, which removes
  them.
- `web7`, `admin` and `ns` are ordinary machines; the others are small Debian systems with a **kernel of
  their own**: you may `reboot` them. The terminal comes back by itself after some ten seconds, a domain
  controller answers a few seconds later.
- A service must still be there after a reboot: enable it.
- If a machine is beyond repair, a state *Start ... again as at the beginning* gives you a new one.
""": """
Lisez l'onglet **Informations** pour la théorie : chaque partie nomme les sections dont elle a besoin. Toutes les
machines sont sur le réseau {lan} :

| machine | adresse | ce que c'est | partie |
|---------|---------|------------|------|
| `dc1` | {dc1} | une machine neuve, à transformer en contrôleur | 1 |
| `dc2` | {dc2} | le contrôleur de `{lab}` | 2, bonus |
| `hq` | {hq} | le contrôleur de `{company}`, le domaine de l'entreprise (sans terminal) | 3, 4, 6 |
| `ws3` | {ws3} | un poste de travail | 3 |
| `fs4` | {fs4} | un serveur de fichiers | 4 |
| `dc5a` | {dc5a} | le contrôleur de `{pair}` (sans terminal) | 5 |
| `dc5b` | {dc5b} | une machine neuve, à transformer en second contrôleur de ce domaine | 5 |
| `ws6a`, `ws6b` | {ws6a}, {ws6b} | deux postes de travail de `{company}` qui ne fonctionnent plus | 6 |
| `web7` | {web7} | un serveur web | bonus |
| `admin` | {admin} | votre client de test | toutes |
| `ns` | {ns} | le résolveur du site (sans terminal) | toutes |

Les domaines, et le mot de passe du compte `Administrator` de chacun :

| domaine DNS | nom NetBIOS | mot de passe d'`Administrator` | partie |
|------------|--------------|------------------------------|------|
| `{new}` | `{new_nb}` | `{new_pw}` | 1 (à créer) |
| `{lab}` | `{lab_nb}` | `{lab_pw}` | 2, bonus |
| `{company}` | `{company_nb}` | `{company_pw}` | 3, 4, 6 |
| `{pair}` | `{pair_nb}` | `{pair_pw}` | 5 |

- Les parties sont indépendantes : faites-les dans l'ordre que vous voulez. Les parties 3, 4 et 6 utilisent le même
  domaine, chacune avec ses propres comptes.
- `hq` et `dc5a` n'ont pas de terminal, comme dans la vraie vie : on les administre depuis les autres machines, avec
  `samba-tool ... -H ldap://<contrôleur> -U Administrator`.
- `admin` interroge `ns`, qui transmet les questions sur chaque domaine à ses contrôleurs. Cette machine a les
  clients : `kinit`, `smbclient`, `ldapsearch`, `dig`, `curl`.
- Rien ne se tape dans cet onglet : l'évaluation demande des tickets, ouvre des sessions, lit les annuaires et
  mesure les politiques depuis un client à elle. Un refus ne compte qu'avec l'accès qu'il protège. Les comptes et
  les fichiers nommés `sre-check-...` sont ceux de l'évaluation, qui les supprime.
- `web7`, `admin` et `ns` sont des machines ordinaires ; les autres sont de petits systèmes Debian avec un
  **noyau à eux** : vous pouvez les redémarrer (`reboot`). Le terminal revient tout seul après une dizaine de
  secondes, un contrôleur de domaine répond quelques secondes plus tard.
- Un service doit encore être là après un redémarrage de la machine : activez-le.
- Si une machine n'est plus réparable, un état *Recommencer avec ... comme au début* vous en donne une neuve.
""",
    """
**For the instructor.** The states `solve_part1` ... `solve_part6`, `solve_bonus` and `final` apply the
solutions. A hidden machine, `probe`, plays the clients: it reads the directories with Samba's Python
library (`lib/ad_probe.py`), measures the password policy of `dc2` with a temporary account, writes on
each controller of part 5 and reads on the other one, asks tickets from a named controller (so without
the DNS) and opens SMB sessions with a ticket alone. The logins are real ones (`su` from an ordinary
account). `hq` and `dc5a` have no terminal because their configuration would be the answer of part 1.
Nine machines are guests of a User Mode Linux kernel (`lib/uml.py`): a rootless machine can neither write
the access rights of the `sysvol` nor hold the numbers of the accounts of a domain, and the lab runs with
every engine. The states `restart_...` are the only ones the students may apply.
""": """
**Pour l'enseignant.** Les états `solve_part1` ... `solve_part6`, `solve_bonus` et `final` appliquent les
solutions. Une machine cachée, `probe`, joue les clients : elle lit les annuaires avec la bibliothèque Python de
Samba (`lib/ad_probe.py`), mesure la politique de mots de passe de `dc2` avec un compte temporaire, écrit sur
chaque contrôleur de la partie 5 et lit sur l'autre, demande des tickets à un contrôleur désigné (donc sans le DNS)
et ouvre des sessions SMB avec un ticket seul. Les ouvertures de session sont réelles (`su` depuis un compte
ordinaire). `hq` et `dc5a` n'ont pas de terminal parce que leur configuration serait la réponse de la partie 1.
Neuf machines sont des invités d'un noyau User Mode Linux (`lib/uml.py`) : une machine *rootless* ne peut ni
écrire les droits d'accès du `sysvol`, ni avoir les numéros des comptes d'un domaine, et le TP fonctionne avec
tous les moteurs. Les états `restart_...` sont les seuls que les étudiants peuvent appliquer.
""",
    "Part 1 - A domain controller from nothing": "Partie 1 - Un contrôleur de domaine à partir de rien",
    "Creating a domain": "Créer un domaine",
    """
Samba is installed on `dc1` ({dc1}), nothing is configured. Make it the first controller of a new
domain:

| | |
|---|---|
| DNS domain | `{domain}` |
| NetBIOS name | `{netbios}` |
| password of `Administrator` | `{password}` |
| resolver for the other names | `ns`, {ns} |

1. The full name of the machine is `{host}`, on the address {dc1}.
2. The controller runs now and starts at every boot.
3. `dc1` is itself a client of its domain: with its own resolver and its own Kerberos configuration,
   `kinit Administrator` works on `dc1` without naming the realm.
4. The names outside the domain are asked to `ns`: `dc1` answers for `{forwarded}`, which only `ns`
   knows.
5. A reverse zone for the network {lan} gives the name of `dc1` for its address.

Test from `admin`: `dig @{dc1} SRV _ldap._tcp.{domain}`, `kinit Administrator@{realm}`,
`dig @{dc1} {forwarded}`, `dig @{dc1} -x {dc1}`. Sections @@ref:overview@@, @@ref:dns@@, @@ref:kerberos@@ and @@ref:provision@@.
""": """
Samba est installé sur `dc1` ({dc1}), rien n'est configuré. Faites-en le premier contrôleur d'un nouveau domaine :

| | |
|---|---|
| domaine DNS | `{domain}` |
| nom NetBIOS | `{netbios}` |
| mot de passe d'`Administrator` | `{password}` |
| résolveur pour les autres noms | `ns`, {ns} |

1. Le nom complet de la machine est `{host}`, sur l'adresse {dc1}.
2. Le contrôleur fonctionne maintenant et démarre avec la machine.
3. `dc1` est lui-même client de son domaine : avec son propre résolveur et sa propre configuration Kerberos,
   `kinit Administrator` fonctionne sur `dc1` sans nommer le royaume.
4. Les noms extérieurs au domaine sont demandés à `ns` : `dc1` répond pour `{forwarded}`, que seul `ns` connaît.
5. Une zone inverse pour le réseau {lan} donne le nom de `dc1` à partir de son adresse.

Testez depuis `admin` : `dig @{dc1} SRV _ldap._tcp.{domain}`, `kinit Administrator@{realm}`,
`dig @{dc1} {forwarded}`, `dig @{dc1} -x {dc1}`. Sections @@ref:overview@@, @@ref:dns@@, @@ref:kerberos@@ et @@ref:provision@@.
""",
    """
**Hint 1.** The command, its options and the order of the steps are in section @@ref:provision@@. The
forwarder and the reverse zone are in section @@ref:dns@@: the reverse zone is made once the controller
runs.
""": """
**Indice 1.** La commande, ses options et l'ordre des étapes sont dans la section @@ref:provision@@. Le résolveur
des noms extérieurs et la zone inverse sont dans la section @@ref:dns@@ : la zone inverse se crée une fois le
contrôleur démarré.
""",
    """
**Hint 2.**

- *guess_names: Workgroup ... in smb.conf must match chosen domain*, or a message about the *server
  role*: the file `/etc/samba/smb.conf` of the package is still there. Remove it, and run the command
  again.
- `--realm` takes the DNS domain in capitals, `--domain` the NetBIOS name. Put
  `--option='dns forwarder = ...'` in the command, or write the line in `smb.conf` afterwards and
  restart `samba-ad-dc`.
- Change `/etc/resolv.conf` **before** the first start, or the controller asks `ns` where to register
  its records. If you started it too early, correct the file and restart the unit.
- The controller needs a few seconds after its start. Then `kinit Administrator` on `dc1` tests at once
  the resolver, `/etc/krb5.conf` and the KDC.
- The reverse zone of a /24 network has the first three bytes of the address in the reverse order, then
  `.in-addr.arpa`. In `samba-tool dns add`, the name of the record is the last byte alone, its type
  `PTR`, its value the full name of `dc1`.
""": """
**Indice 2.**

- *guess_names: Workgroup ... in smb.conf must match chosen domain*, ou un message sur le *server role* : le
  fichier `/etc/samba/smb.conf` du paquet est encore là. Supprimez-le et relancez la commande.
- `--realm` prend le domaine DNS en majuscules, `--domain` le nom NetBIOS. Mettez
  `--option='dns forwarder = ...'` dans la commande, ou écrivez la ligne dans `smb.conf` ensuite et redémarrez
  `samba-ad-dc`.
- Modifiez `/etc/resolv.conf` **avant** le premier démarrage, sinon le contrôleur demande à `ns` où enregistrer ses
  noms. Si vous l'avez démarré trop tôt, corrigez le fichier et redémarrez l'unité.
- Le contrôleur a besoin de quelques secondes après son démarrage. Ensuite, `kinit Administrator` sur `dc1` teste
  d'un coup le résolveur, `/etc/krb5.conf` et le KDC.
- La zone inverse d'un réseau en /24 a les trois premiers octets de l'adresse dans l'ordre inverse, puis
  `.in-addr.arpa`. Dans `samba-tool dns add`, le nom de l'enregistrement est le dernier octet seul, son type `PTR`,
  sa valeur le nom complet de `dc1`.
""",
    """
**Hint 3.** On `dc1`, after `rm /etc/samba/smb.conf`:

```
{provision}
```

The two files to write:

```
{files}
```

Copy `/var/lib/samba/private/krb5.conf` to `/etc/krb5.conf`, start the unit
(`systemctl enable --now samba-ad-dc`), wait until `kinit Administrator` works, then:

```
{dns}
```
""": """
**Indice 3.** Sur `dc1`, après `rm /etc/samba/smb.conf` :

```
{provision}
```

Les deux fichiers à écrire :

```
{files}
```

Copiez `/var/lib/samba/private/krb5.conf` dans `/etc/krb5.conf`, démarrez l'unité
(`systemctl enable --now samba-ad-dc`), attendez que `kinit Administrator` fonctionne, puis :

```
{dns}
```
""",
    """
**Solution.** On `dc1`:

```
{before}
```

After a few seconds, when `kinit Administrator` works:

```
{after}
```

The evaluation reads the directory of `dc1` with the password of `Administrator`, asks a ticket and the
records from another machine, then runs `kinit Administrator` on `dc1` itself.
""": """
**Solution.** Sur `dc1` :

```
{before}
```

Après quelques secondes, quand `kinit Administrator` fonctionne :

```
{after}
```

L'évaluation lit l'annuaire de `dc1` avec le mot de passe d'`Administrator`, demande un ticket et les
enregistrements depuis une autre machine, puis exécute `kinit Administrator` sur `dc1` même.
""",
    "dc1: the directory of the domain, with its names and the password asked": "dc1 : l'annuaire du domaine, avec ses noms et le mot de passe demandé",
    "dc1: the KDC gives a ticket to Administrator": "dc1 : le KDC donne un ticket à Administrator",
    "dc1: the DNS gives the services and the address of the controller": "dc1 : le DNS donne les services et l'adresse du contrôleur",
    "dc1: the names outside the domain are asked to the resolver of the site": "dc1 : les noms extérieurs au domaine sont demandés au résolveur du site",
    "dc1: the reverse zone gives the name of the controller": "dc1 : la zone inverse donne le nom du contrôleur",
    "dc1: kinit works on the controller itself, without naming the realm": "dc1 : kinit fonctionne sur le contrôleur lui-même, sans nommer le royaume",
    "dc1: the controller runs and is enabled at boot": "dc1 : le contrôleur fonctionne et est activé au démarrage",
    "Part 2 - Accounts and password policies": "Partie 2 - Comptes et politiques de mots de passe",
    "Accounts, groups and policies": "Comptes, groupes et politiques",
    """
`dc2` ({dc2}) is the controller of `{domain}`. A new team arrives. Everything is done with `samba-tool`
on `dc2`.

**Units.** Create the unit `{site}` at the top of the domain, and in it the unit `{department}`.

**Accounts**, all three in the unit `{department}`:

| account | first name | last name | mail address | password |
|---------|------------|-----------|--------------|----------|
| `{u1}` | {g1} | {s1} | `{m1}` | `{p1}` |
| `{u2}` | {g2} | {s2} | `{m2}` | `{p2}` |
| `{u3}` | {g3} | {s3} | `{m3}` | `{p3}` |

**Groups.** `{inner}` has the members `{u1}` and `{u2}`. `{outer}` has the members `{u3}` and **the
group** `{inner}`.

**Policy of the domain.** A password has {length} characters or more. An account is locked after
{threshold} failures, for {minutes} minutes, and the count of failures goes back to zero after the same
time.

**Policy of a group.** For the members of `{inner}` only, a password has {group_length} characters or
more: a password settings object named `{pso}`.

Test: `kinit {u1}@{realm}` from `admin`; on `dc2`, `samba-tool user setpassword` with a password that is
too short, and `samba-tool domain passwordsettings pso show-user {u1}`. Sections @@ref:accounts@@ and
@@ref:policies@@.

**To see, without points: the clock.** The five minutes of section @@ref:kerberos@@, from `admin`, with
a program that lies about the time to `kinit`:

```
printf '[libdefaults]\\n    kdc_timesync = 0\\n' > /tmp/strict.conf
KRB5_CONFIG=/tmp/strict.conf faketime -f +3m kinit Administrator@{realm}
KRB5_CONFIG=/tmp/strict.conf faketime -f +10m kinit Administrator@{realm}
```
""": """
`dc2` ({dc2}) est le contrôleur de `{domain}`. Une nouvelle équipe arrive. Tout se fait avec `samba-tool` sur
`dc2`.

**Unités d'organisation.** Créez l'unité `{site}` à la racine du domaine et, dedans, l'unité `{department}`.

**Comptes**, tous les trois dans l'unité `{department}` :

| compte | prénom | nom | adresse de messagerie | mot de passe |
|---------|------------|-----------|--------------|----------|
| `{u1}` | {g1} | {s1} | `{m1}` | `{p1}` |
| `{u2}` | {g2} | {s2} | `{m2}` | `{p2}` |
| `{u3}` | {g3} | {s3} | `{m3}` | `{p3}` |

**Groupes.** `{inner}` a pour membres `{u1}` et `{u2}`. `{outer}` a pour membres `{u3}` et **le groupe**
`{inner}`.

**Politique du domaine.** Un mot de passe a {length} caractères ou plus. Un compte est verrouillé après {threshold}
échecs, pendant {minutes} minutes, et le compteur d'échecs revient à zéro après la même durée.

**Politique d'un groupe.** Pour les membres de `{inner}` seulement, un mot de passe a {group_length} caractères ou
plus : un objet de paramètres de mot de passe nommé `{pso}`.

Testez : `kinit {u1}@{realm}` depuis `admin` ; sur `dc2`, `samba-tool user setpassword` avec un mot de passe trop
court, et `samba-tool domain passwordsettings pso show-user {u1}`. Sections @@ref:accounts@@ et @@ref:policies@@.

**Pour voir, sans points : l'horloge.** Les cinq minutes de la section @@ref:kerberos@@, depuis `admin`, avec un
programme qui ment sur l'heure à `kinit` :

```
printf '[libdefaults]\\n    kdc_timesync = 0\\n' > /tmp/strict.conf
KRB5_CONFIG=/tmp/strict.conf faketime -f +3m kinit Administrator@{realm}
KRB5_CONFIG=/tmp/strict.conf faketime -f +10m kinit Administrator@{realm}
```
""",
    """
**Hint 1.** The units, the accounts and the groups are in section @@ref:accounts@@, the two kinds of
policies in section @@ref:policies@@. `samba-tool <command> --help` lists the options.
""": """
**Indice 1.** Les unités, les comptes et les groupes sont dans la section @@ref:accounts@@, les deux sortes de
politiques dans la section @@ref:policies@@. `samba-tool <commande> --help` liste les options.
""",
    """
**Hint 2.**

- A unit inside another one is named with both, the child first: `OU=child,OU=parent`, without the
  domain. `--userou` takes the same form. An account created in the wrong place:
  `samba-tool user move <account> 'OU=...,OU=...'`.
- `samba-tool group addmembers` takes accounts and groups in the same way, separated by commas.
- The two durations of the lockout are two options, in minutes.
  `samba-tool domain passwordsettings show` shows the result.
- A password settings object is created, **then applied** to a group: without the second command it does
  nothing. A domain password that is one character too short is refused with *the password is too
  short*, and the message gives the minimum that applies.
- `samba-tool user show <account>` shows `givenName`, `sn`, `mail` and `memberOf`.
""": """
**Indice 2.**

- Une unité à l'intérieur d'une autre se nomme avec les deux, l'enfant en premier : `OU=enfant,OU=parent`, sans le
  domaine. `--userou` prend la même forme. Un compte créé au mauvais endroit :
  `samba-tool user move <compte> 'OU=...,OU=...'`.
- `samba-tool group addmembers` prend des comptes et des groupes de la même façon, séparés par des virgules.
- Les deux durées du verrouillage sont deux options, en minutes. `samba-tool domain passwordsettings show` montre le
  résultat.
- Un objet de paramètres de mot de passe se crée, **puis s'applique** à un groupe : sans la seconde commande, il ne
  fait rien. Un mot de passe du domaine trop court d'un caractère est refusé avec *the password is too short*, et le
  message donne le minimum qui s'applique.
- `samba-tool user show <compte>` montre `givenName`, `sn`, `mail` et `memberOf`.
""",
    """
**Hint 3.** The units and the first account; the two others in the same way:

```
{accounts}
```

The groups and the policies:

```
{groups}
```
""": """
**Indice 3.** Les unités et le premier compte ; les deux autres de la même façon :

```
{accounts}
```

Les groupes et les politiques :

```
{groups}
```
""",
    """
**Solution.** On `dc2`:

```
{script}
```

The evaluation reads the directory, then measures the two policies with an account of its own: a
password of {short} characters refused for its length and one of {length} accepted, {group_short} and
{group_length} once this account is in `{inner}`, and the number of wrong passwords that lock it. The
clock: `kinit` works with 3 minutes of difference and says *Clock skew too great* with 10.
""": """
**Solution.** Sur `dc2` :

```
{script}
```

L'évaluation lit l'annuaire, puis mesure les deux politiques avec un compte à elle : un mot de passe de {short}
caractères refusé pour sa longueur et un de {length} accepté, {group_short} et {group_length} une fois ce compte
dans `{inner}`, et le nombre de mots de passe faux qui le verrouillent. L'horloge : `kinit` fonctionne avec
3 minutes d'écart et dit *Clock skew too great* avec 10.
""",
    "dc2: the two units, one inside the other": "dc2 : les deux unités, l'une dans l'autre",
    "dc2: the three accounts in their unit, with their names and mail addresses": "dc2 : les trois comptes dans leur unité, avec leurs noms et leurs adresses de messagerie",
    "dc2: each account gets a ticket with its password": "dc2 : chaque compte obtient un ticket avec son mot de passe",
    "dc2: the two groups and their members, one group inside the other": "dc2 : les deux groupes et leurs membres, un groupe dans l'autre",
    "dc2: the shortest password of the domain is the one asked": "dc2 : le mot de passe le plus court du domaine est celui demandé",
    "dc2: an account is locked after the number of failures asked, for the time asked": "dc2 : un compte est verrouillé après le nombre d'échecs demandé, pendant la durée demandée",
    "dc2: the members of the group need a longer password": "dc2 : les membres du groupe ont besoin d'un mot de passe plus long",
    "Part 3 - A Linux workstation in the domain": "Partie 3 - Un poste de travail Linux dans le domaine",
    "A workstation for one group": "Un poste de travail pour un seul groupe",
    """
`ws3` ({ws3}) is a new workstation. sssd and realmd are installed; the machine has no DNS server and
knows only its local accounts. Make it a member of `{domain}`, whose controller is `hq` ({hq}), with
realmd and sssd:

1. its DNS server is the controller of the domain;
2. the account of the machine is in the unit `{unit}`, which exists in the directory;
3. the accounts of the domain have their **short** name on this machine (`{user}`, not
   `{user}@{domain}`), and the home `/home/<account>`;
4. the home is created at the first login;
5. only the members of the group `{group}` open a session.

To test, two accounts of the domain:

| account | password | member of `{group}` |
|---------|----------|---------------------|
| `{user}` | `{p1}` | yes |
| `{other}` | `{p2}` | no |

`student` is an ordinary local account of the machine: `su - student`, then `su - {user}` asks for the
password as a login screen would. In the session, `klist` shows a ticket. Sections @@ref:dns@@ and
@@ref:sssd@@.
""": """
`ws3` ({ws3}) est un poste de travail neuf. sssd et realmd sont installés ; la machine n'a pas de serveur DNS et ne
connaît que ses comptes locaux. Faites-en un membre de `{domain}`, dont le contrôleur est `hq` ({hq}), avec realmd et
sssd :

1. son serveur DNS est le contrôleur du domaine ;
2. le compte de la machine est dans l'unité `{unit}`, qui existe dans l'annuaire ;
3. les comptes du domaine ont leur nom **court** sur cette machine (`{user}`, pas `{user}@{domain}`), et le
   répertoire personnel `/home/<compte>` ;
4. le répertoire personnel est créé à la première ouverture de session ;
5. seuls les membres du groupe `{group}` ouvrent une session.

Pour tester, deux comptes du domaine :

| compte | mot de passe | membre de `{group}` |
|---------|----------|---------------------|
| `{user}` | `{p1}` | oui |
| `{other}` | `{p2}` | non |

`student` est un compte local ordinaire de la machine : `su - student`, puis `su - {user}` demande le mot de passe
comme le ferait un écran de connexion. Dans la session, `klist` montre un ticket. Sections @@ref:dns@@ et
@@ref:sssd@@.
""",
    """
**Hint 1.** The join, the parameters of `sssd.conf`, the restriction of access and the homes are in
section @@ref:sssd@@, in this order. Why the DNS server comes first: section @@ref:dns@@.
""": """
**Indice 1.** La jonction, les paramètres de `sssd.conf`, la restriction d'accès et les répertoires personnels sont
dans la section @@ref:sssd@@, dans cet ordre. Pourquoi le serveur DNS vient en premier : section @@ref:dns@@.
""",
    """
**Hint 2.**

- `realm discover {domain}` must answer before you join. *No such realm found*: the machine does not ask
  the controller, look at `/etc/resolv.conf`.
- `realm join` takes the unit in the form `OU=...`, and asks for the password of `Administrator`. If you
  forgot the unit: `realm leave`, then join again.
- `id {user}@{domain}` works right after the join: the short name needs `use_fully_qualified_names`, and
  the home `fallback_homedir`, both in `/etc/sssd/sssd.conf`. Restart `sssd` after a change.
- `realm permit -g` takes the group **with** its domain. `realm list` shows the result
  (`permitted-groups`).
- If the login works but the session starts in `/` with a message about the home, the PAM module of the
  homes is missing.
- Try both accounts, from an ordinary account and not from root.
""": """
**Indice 2.**

- `realm discover {domain}` doit répondre avant que vous ne rejoigniez le domaine. *No such realm found* : la
  machine n'interroge pas le contrôleur, regardez `/etc/resolv.conf`.
- `realm join` prend l'unité sous la forme `OU=...`, et demande le mot de passe d'`Administrator`. Si vous avez
  oublié l'unité : `realm leave`, puis rejoignez à nouveau le domaine.
- `id {user}@{domain}` fonctionne juste après la jonction : le nom court demande `use_fully_qualified_names`, et le
  répertoire personnel `fallback_homedir`, tous deux dans `/etc/sssd/sssd.conf`. Redémarrez `sssd` après une
  modification.
- `realm permit -g` prend le groupe **avec** son domaine. `realm list` montre le résultat (`permitted-groups`).
- Si l'on peut se connecter mais que la session commence dans `/` avec un message sur le répertoire personnel, il
  manque le module PAM qui crée ces répertoires.
- Essayez les deux comptes, depuis un compte ordinaire et non depuis root.
""",
    """
**Hint 3.** `/etc/resolv.conf` on `ws3`:

```
{resolver}```

Then the join, and what follows it:

```
{join}
{commands}
```
""": """
**Indice 3.** `/etc/resolv.conf` sur `ws3` :

```
{resolver}```

Puis la jonction, et ce qui la suit :

```
{join}
{commands}
```
""",
    """
**Solution.** On `ws3` (`realm join` asks for the password of `Administrator`, `{password}`):

```
{script}
```

The evaluation opens a session on `ws3` as `{user}` with `su`, from the account `student`, and looks at
the name, the home and the ticket of the session; then it tries as `{other}`, whose password is right
and who must be refused.
""": """
**Solution.** Sur `ws3` (`realm join` demande le mot de passe d'`Administrator`, `{password}`) :

```
{script}
```

L'évaluation ouvre une session sur `ws3` en tant que `{user}` avec `su`, depuis le compte `student`, et regarde le
nom, le répertoire personnel et le ticket de la session ; puis elle essaie avec `{other}`, dont le mot de passe est
juste et qui doit être refusé.
""",
    "ws3: its DNS server knows the services of the domain": "ws3 : son serveur DNS connaît les services du domaine",
    "ws3: the machine has a valid account, in the unit asked": "ws3 : la machine a un compte valide, dans l'unité demandée",
    "ws3: an account of the domain is known by its short name, with its groups": "ws3 : un compte du domaine est connu par son nom court, avec ses groupes",
    "ws3: a member of the group opens a session with a password and gets a ticket": "ws3 : un membre du groupe ouvre une session avec un mot de passe et obtient un ticket",
    "ws3: the session has a home of its own": "ws3 : la session a son propre répertoire personnel",
    "ws3: a valid account outside the group is refused (counted once a member gets in)": "ws3 : un compte valide extérieur au groupe est refusé (compté une fois qu'un membre peut entrer)",
    "Part 4 - A file server in the domain": "Partie 4 - Un serveur de fichiers dans le domaine",
    "A share for the accounts of the domain": "Un partage pour les comptes du domaine",
    """
`fs4` ({fs4}) is a new server. Samba and winbind are installed, not configured; the machine has no DNS
server. Make it a file server of `{domain}` (NetBIOS name `{netbios}`), whose controller is `hq` ({hq}):

1. it joins the domain with Samba's own tools, and `winbind` gives the accounts of the domain numbers
   from {low} to {high}, the same as on any other server configured in this way (backend `rid`);
2. it shares the directory `{path}` under the name `{share}`:

| who | rights in the share |
|-----|---------------------|
| the members of `{writers}` | read and write |
| the members of `{readers}` | read only |
| everybody else, even with a valid account | cannot connect |

3. whatever is created in the share belongs to the group `{writers}`;
4. `smbd` and `winbind` run now and start at every boot.

To test, three accounts of the domain:

| account | password | group |
|---------|----------|-------|
| `{writer}` | `{p1}` | `{writers}` |
| `{reader}` | `{p2}` | `{readers}` |
| `{outsider}` | `{p3}` | none |

From `admin`, with a ticket and without a password:

```
kinit {writer}@{realm}
smbclient //{server}/{share} --use-kerberos=required -c 'put /etc/hostname try.txt; ls'
```

Section @@ref:winbind@@.
""": """
`fs4` ({fs4}) est un serveur neuf. Samba et winbind sont installés, non configurés ; la machine n'a pas de serveur
DNS. Faites-en un serveur de fichiers de `{domain}` (nom NetBIOS `{netbios}`), dont le contrôleur est `hq` ({hq}) :

1. il rejoint le domaine avec les outils de Samba, et `winbind` donne aux comptes du domaine des numéros de {low} à
   {high}, les mêmes que sur tout autre serveur configuré ainsi (backend `rid`) ;
2. il partage le répertoire `{path}` sous le nom `{share}` :

| qui | droits dans le partage |
|-----|---------------------|
| les membres de `{writers}` | lecture et écriture |
| les membres de `{readers}` | lecture seule |
| tous les autres, même avec un compte valide | ne peuvent pas se connecter |

3. tout ce qui est créé dans le partage appartient au groupe `{writers}` ;
4. `smbd` et `winbind` fonctionnent maintenant et démarrent avec la machine.

Pour tester, trois comptes du domaine :

| compte | mot de passe | groupe |
|---------|----------|-------|
| `{writer}` | `{p1}` | `{writers}` |
| `{reader}` | `{p2}` | `{readers}` |
| `{outsider}` | `{p3}` | aucun |

Depuis `admin`, avec un ticket et sans mot de passe :

```
kinit {writer}@{realm}
smbclient //{server}/{share} --use-kerberos=required -c 'put /etc/hostname try.txt; ls'
```

Section @@ref:winbind@@.
""",
    """
**Hint 1.** Section @@ref:winbind@@ has the two halves of `/etc/samba/smb.conf` (`[global]`, then a
share), the order of the steps and the commands that check each one.
""": """
**Indice 1.** La section @@ref:winbind@@ a les deux moitiés de `/etc/samba/smb.conf` (`[global]`, puis un partage),
l'ordre des étapes et les commandes qui vérifient chacune d'elles.
""",
    """
**Hint 2.**

- The order: `/etc/resolv.conf`, the whole `smb.conf` (it replaces the one of the package),
  `testparm -s`, `net ads join`, the two units, **then** the directory: `chgrp` only knows a group of
  the domain once `winbind` runs.
- In the lines `idmap config NAME : ...`, the name is the NetBIOS name of the domain. With another one
  the accounts get no number, and `id {writer}` answers *no such user*. If you change a range
  afterwards: `net cache flush` and restart `winbind`.
- Three tests on `fs4`: `net ads testjoin`, `wbinfo -t`, `id {writer}`.
- In the share, the names of the groups are between double quotes, with the domain and a backslash.
  *tree connect failed: NT_STATUS_ACCESS_DENIED* for everybody: `valid users` does not say what you
  think.
- *NT_STATUS_ACCESS_DENIED opening remote file* for a writer: either `write list`, or the Unix rights of
  the directory (`ls -ld`).
- With a ticket, name the server in full: a ticket is given for a name. If `admin` does not find it,
  `net ads dns register -P` on `fs4` registers the name again.
""": """
**Indice 2.**

- L'ordre : `/etc/resolv.conf`, le `smb.conf` entier (il remplace celui du paquet), `testparm -s`, `net ads join`,
  les deux unités, **puis** le répertoire : `chgrp` ne connaît un groupe du domaine qu'une fois `winbind` démarré.
- Dans les lignes `idmap config NOM : ...`, le nom est le nom NetBIOS du domaine. Avec un autre, les comptes ne
  reçoivent pas de numéro, et `id {writer}` répond *no such user*. Si vous modifiez une plage ensuite :
  `net cache flush`, puis redémarrez `winbind`.
- Trois tests sur `fs4` : `net ads testjoin`, `wbinfo -t`, `id {writer}`.
- Dans le partage, les noms des groupes sont entre guillemets doubles, avec le domaine et une barre oblique inverse.
  *tree connect failed: NT_STATUS_ACCESS_DENIED* pour tout le monde : `valid users` ne dit pas ce que vous croyez.
- *NT_STATUS_ACCESS_DENIED opening remote file* pour quelqu'un qui devrait écrire : soit `write list`, soit les
  droits Unix du répertoire (`ls -ld`).
- Avec un ticket, donnez le nom complet du serveur : un ticket est donné pour un nom. Si `admin` ne le trouve pas,
  `net ads dns register -P` sur `fs4` enregistre à nouveau ce nom.
""",
    """
**Hint 3.** The whole `/etc/samba/smb.conf`:

```
{conf}```

Then `net ads join -U Administrator`, `systemctl enable --now winbind smbd`, and the directory:

```
{directory}
```
""": """
**Indice 3.** Le fichier `/etc/samba/smb.conf` entier :

```
{conf}```

Puis `net ads join -U Administrator`, `systemctl enable --now winbind smbd`, et le répertoire :

```
{directory}
```
""",
    """
**Solution.** On `fs4`:

```
{script}
```

The session of a reader also has the group `{writers}` on the server (`force group`): it is
`read only = yes` that keeps it from writing. The evaluation opens the three sessions with a ticket
alone, writes a file as `{writer}`, reads it as `{reader}`, who also tries to write, and looks at its
owner on `fs4`.
""": """
**Solution.** Sur `fs4` :

```
{script}
```

La session d'un lecteur a aussi le groupe `{writers}` sur le serveur (`force group`) : c'est `read only = yes` qui
l'empêche d'écrire. L'évaluation ouvre les trois sessions avec un ticket seul, écrit un fichier en tant que
`{writer}`, le lit en tant que `{reader}`, qui essaie aussi d'écrire, et regarde son propriétaire sur `fs4`.
""",
    "fs4: the server has a valid account in the domain": "fs4 : le serveur a un compte valide dans le domaine",
    "fs4: the accounts of the domain have numbers in the range asked": "fs4 : les comptes du domaine ont des numéros dans la plage demandée",
    "fs4: a member of the first group writes in the share, with a ticket": "fs4 : un membre du premier groupe écrit dans le partage, avec un ticket",
    "fs4: a member of the second group reads the file and cannot write": "fs4 : un membre du second groupe lit le fichier et ne peut pas écrire",
    "fs4: another account cannot connect to the share (counted once a writer can)": "fs4 : un autre compte ne peut pas se connecter au partage (compté une fois que l'écriture fonctionne)",
    "fs4: a new file belongs to its author and to the first group": "fs4 : un nouveau fichier appartient à son auteur et au premier groupe",
    "fs4: smbd and winbind run and are enabled at boot": "fs4 : smbd et winbind fonctionnent et sont activés au démarrage",
    "Part 5 - A second controller": "Partie 5 - Un second contrôleur",
    "A domain that survives its first controller": "Un domaine qui survit à son premier contrôleur",
    """
The domain `{domain}` has one controller, `dc5a` ({dc5a}), which will be retired soon. Make `dc5b`
({dc5b}), where Samba is installed and nothing is configured, a second controller, able to do everything
alone:

1. `dc5b` joins the domain as a controller, under the name `{host}`; the names outside the domain are
   asked to `ns` ({ns});
2. what is changed on one of the controllers arrives on the other, in both directions;
3. it gives tickets and answers for the zone of the domain;
4. it serves the logon scripts and the group policies of the domain (the shares `netlogon` and
   `sysvol`), with their access rights;
5. it holds the **seven** roles;
6. it runs now and starts at every boot.

The account `Administrator` of this domain has the password `{password}`. `{user}` (password
`{user_password}`) is an ordinary account to test with, from `admin`: `kinit {user}@{realm}`,
`smbclient //{dc5b}/netlogon -U '{account}' -c ls`. The script to find there is `{script}`.

Section @@ref:second-dc@@.
""": """
Le domaine `{domain}` a un seul contrôleur, `dc5a` ({dc5a}), qui sera bientôt mis à la retraite. Faites de `dc5b`
({dc5b}), où Samba est installé et rien n'est configuré, un second contrôleur, capable de tout faire seul :

1. `dc5b` rejoint le domaine comme contrôleur, sous le nom `{host}` ; les noms extérieurs au domaine sont demandés à
   `ns` ({ns}) ;
2. ce qui est modifié sur l'un des contrôleurs arrive sur l'autre, dans les deux sens ;
3. il donne des tickets et répond pour la zone du domaine ;
4. il sert les scripts d'ouverture de session et les stratégies de groupe du domaine (les partages `netlogon` et
   `sysvol`), avec leurs droits d'accès ;
5. il détient les **sept** rôles ;
6. il fonctionne maintenant et démarre avec la machine.

Le compte `Administrator` de ce domaine a le mot de passe `{password}`. `{user}` (mot de passe `{user_password}`) est
un compte ordinaire pour tester, depuis `admin` : `kinit {user}@{realm}`,
`smbclient //{dc5b}/netlogon -U '{account}' -c ls`. Le script à y trouver est `{script}`.

Section @@ref:second-dc@@.
""",
    """
**Hint 1.** The join, the replication, the sysvol and the roles are the four paragraphs of section
@@ref:second-dc@@. The files `/etc/hosts`, `/etc/krb5.conf` and `/etc/resolv.conf` of a controller:
section @@ref:provision@@.
""": """
**Indice 1.** La jonction, la réplication, le sysvol et les rôles sont les quatre paragraphes de la section
@@ref:second-dc@@. Les fichiers `/etc/hosts`, `/etc/krb5.conf` et `/etc/resolv.conf` d'un contrôleur : section
@@ref:provision@@.
""",
    """
**Hint 2.**

- To join, `dc5b` must find the domain: its DNS server is `dc5a` at first. Once it has joined, it asks
  itself first, and `dc5a` second.
- `/etc/samba/smb.conf` of the package must be removed before the join, as for a first controller.
- `samba-tool drs showrepl --summary` must say *[ALL GOOD]* on `dc5b`. A new account appears on the
  other controller after a few seconds in one direction and up to a minute in the other;
  `samba-tool drs replicate` forces it.
- After the join, `ls /var/lib/samba/sysvol/` holds almost nothing: the scripts and the policies must be
  **copied** from `dc5a`, then their access rights written again. `samba-tool ntacl sysvolcheck` says
  nothing when all is well.
- The roles are transferred from `dc5b`, the new holder. `samba-tool fsmo show` lists seven of them.
""": """
**Indice 2.**

- Pour rejoindre le domaine, `dc5b` doit le trouver : son serveur DNS est d'abord `dc5a`. Une fois la jonction faite,
  il s'interroge lui-même en premier, et `dc5a` en second.
- Le fichier `/etc/samba/smb.conf` du paquet doit être supprimé avant la jonction, comme pour un premier contrôleur.
- `samba-tool drs showrepl --summary` doit dire *[ALL GOOD]* sur `dc5b`. Un nouveau compte apparaît sur l'autre
  contrôleur après quelques secondes dans un sens et jusqu'à une minute dans l'autre ; `samba-tool drs replicate`
  force la réplication.
- Après la jonction, `ls /var/lib/samba/sysvol/` ne contient presque rien : les scripts et les stratégies doivent être
  **copiés** depuis `dc5a`, puis leurs droits d'accès réécrits. `samba-tool ntacl sysvolcheck` ne dit rien quand tout
  va bien.
- Les rôles se transfèrent depuis `dc5b`, le nouveau détenteur. `samba-tool fsmo show` en liste sept.
""",
    """
**Hint 3.** On `dc5b`, with `nameserver {dc5a}` in `/etc/resolv.conf` and without `/etc/samba/smb.conf`:

```
{join}
```

Copy `/var/lib/samba/private/krb5.conf` to `/etc/krb5.conf`, put `nameserver {dc5b}` before the other
one in `/etc/resolv.conf`, run `systemctl enable --now samba-ad-dc`, wait a few seconds, then:

```
{sysvol}
{roles}
```
""": """
**Indice 3.** Sur `dc5b`, avec `nameserver {dc5a}` dans `/etc/resolv.conf` et sans `/etc/samba/smb.conf` :

```
{join}
```

Copiez `/var/lib/samba/private/krb5.conf` dans `/etc/krb5.conf`, mettez `nameserver {dc5b}` avant l'autre dans
`/etc/resolv.conf`, exécutez `systemctl enable --now samba-ad-dc`, attendez quelques secondes, puis :

```
{sysvol}
{roles}
```
""",
    """
**Solution.** On `dc5b`:

```
{before}
```

After a few seconds, when `kinit Administrator` works:

```
{after}
samba-tool drs showrepl --summary
samba-tool fsmo show
```

The evaluation writes a value in the account `{user}` on each controller, asks the other one to
replicate, and reads it there. The tickets, the records and the script are asked to `dc5b` alone.
""": """
**Solution.** Sur `dc5b` :

```
{before}
```

Après quelques secondes, quand `kinit Administrator` fonctionne :

```
{after}
samba-tool drs showrepl --summary
samba-tool fsmo show
```

L'évaluation écrit une valeur dans le compte `{user}` sur chaque contrôleur, demande à l'autre de la répliquer, et
l'y lit. Les tickets, les enregistrements et le script sont demandés à `dc5b` seul.
""",
    "dc5b: a controller of the domain, with a copy of the directory": "dc5b : un contrôleur du domaine, avec une copie de l'annuaire",
    "dc5b: receives what is changed on dc5a": "dc5b : reçoit ce qui est modifié sur dc5a",
    "dc5b: dc5a receives what is changed on it": "dc5b : ce qui y est modifié arrive sur dc5a",
    "dc5b: gives tickets and answers for the zone of the domain": "dc5b : donne des tickets et répond pour la zone du domaine",
    "dc5b: an account of the domain reads the logon script": "dc5b : un compte du domaine lit le script d'ouverture de session",
    "dc5b: the group policies are there, with their access rights": "dc5b : les stratégies de groupe sont là, avec leurs droits d'accès",
    "dc5b: holds the seven roles": "dc5b : détient les sept rôles",
    "dc5b: the controller runs and is enabled at boot": "dc5b : le contrôleur fonctionne et est activé au démarrage",
    "Part 6 - Three tickets": "Partie 6 - Trois demandes d'assistance",
    "I cannot log in": "Je n'arrive pas à me connecter",
    """
`ws6a` ({ws6a}) and `ws6b` ({ws6b}) are members of `{domain}`, set up with realmd and sssd. The account
names there have the long form, `{user}@{domain}`. Only the group `{group}` may open a session, and the
accounts of the two machines are in the unit `{unit}`. All of this worked last week. Three tickets this
morning, each with **one** cause:

1. **`ws6a`.** Nobody can log in any more. `{user}` (password `{p1}`) should.
2. **`ws6b`.** Nobody can log in any more either, and the cause is another one. `{user}` should.
3. **`{blocked}`** cannot log in anywhere, while the colleagues of the group could until last week. The
   password agreed with this person is `{p3}`; it must work, without a change.

Find each cause and repair it, **without loosening what protects the domain**:

- `{other}` (password `{p2}`) has a valid account outside the group and must stay refused on both
  machines;
- the account `{former}` was closed on purpose, and stays closed;
- the passwords go on expiring.

To reproduce, on `ws6a` and `ws6b`: `id {user}@{domain}`, then `su - student` and
`su - {user}@{domain}`. `hq` has no terminal: administer the domain from any machine that finds it, for
example `samba-tool user show {blocked} -H ldap://{controller} -U Administrator` on `admin`. Section
@@ref:troubleshooting@@.
""": """
`ws6a` ({ws6a}) et `ws6b` ({ws6b}) sont membres de `{domain}`, configurés avec realmd et sssd. Les noms de comptes y
ont la forme longue, `{user}@{domain}`. Seul le groupe `{group}` peut ouvrir une session, et les comptes des deux
machines sont dans l'unité `{unit}`. Tout cela fonctionnait la semaine dernière. Trois demandes d'assistance ce matin,
chacune avec **une seule** cause :

1. **`ws6a`.** Plus personne ne peut se connecter. `{user}` (mot de passe `{p1}`) devrait pouvoir.
2. **`ws6b`.** Plus personne ne peut se connecter non plus, et la cause est différente. `{user}` devrait pouvoir.
3. **`{blocked}`** ne peut se connecter nulle part, alors que les collègues du groupe le pouvaient encore la semaine
   dernière. Le mot de passe convenu avec cette personne est `{p3}` ; il doit fonctionner tel quel, sans devoir être changé.

Trouvez chaque cause et réparez-la, **sans affaiblir ce qui protège le domaine** :

- `{other}` (mot de passe `{p2}`) a un compte valide extérieur au groupe et doit rester refusé sur les deux
  machines ;
- le compte `{former}` a été fermé volontairement, et reste fermé ;
- les mots de passe continuent d'expirer.

Pour reproduire, sur `ws6a` et `ws6b` : `id {user}@{domain}`, puis `su - student` et `su - {user}@{domain}`. `hq` n'a
pas de terminal : administrez le domaine depuis n'importe quelle machine qui le trouve, par exemple
`samba-tool user show {blocked} -H ldap://{controller} -U Administrator` sur `admin`. Section
@@ref:troubleshooting@@.
""",
    """
**Hint 1.** Follow the three questions of section @@ref:troubleshooting@@, in their order, on each
machine; its last table gives the family of each symptom. The third ticket is not about a machine: the
directory and `kinit` are enough.
""": """
**Indice 1.** Suivez les trois questions de la section @@ref:troubleshooting@@, dans leur ordre, sur chaque machine ;
son dernier tableau donne la famille de chaque symptôme. La troisième demande ne concerne pas une machine : l'annuaire
et `kinit` suffisent.
""",
    """
**Hint 2.** What to look at:

- **`ws6a`**, how it finds the controller: does `dig SRV _ldap._tcp.{domain}` answer, and from which
  server? Does `getent hosts {controller}` give the address of `hq`, {hq}? Which lines of
  `/etc/sssd/sssd.conf` name a server or a domain that does not exist?
- **`ws6b`**, its account: `adcli testjoin -D {domain}`, `klist -k`, and on the side of the directory
  `samba-tool computer show WS6B`.
- **`{blocked}`**: `kinit {blocked}@{realm}` first, then `samba-tool user show {blocked}`:
  `userAccountControl`, `accountExpires`, `pwdLastSet`, `memberOf`. Compare with `{user}`.
- After a repair, restart `sssd`. If it still answers from its memory: `systemctl stop sssd`,
  `rm -f /var/lib/sss/db/*`, `systemctl start sssd`. *Start request repeated too quickly*:
  `systemctl reset-failed sssd` first.
- `realm leave` and `realm join` write a new `sssd.conf`: the restriction to the group must be made
  again, and the unit given again.
""": """
**Indice 2.** Ce qu'il faut regarder :

- **`ws6a`**, comment elle trouve le contrôleur : `dig SRV _ldap._tcp.{domain}` répond-il, et depuis quel serveur ?
  `getent hosts {controller}` donne-t-il l'adresse de `hq`, {hq} ? Quelles lignes de `/etc/sssd/sssd.conf` nomment un
  serveur ou un domaine qui n'existe pas ?
- **`ws6b`**, son compte : `adcli testjoin -D {domain}`, `klist -k`, et du côté de l'annuaire
  `samba-tool computer show WS6B`.
- **`{blocked}`** : d'abord `kinit {blocked}@{realm}`, puis `samba-tool user show {blocked}` : `userAccountControl`,
  `accountExpires`, `pwdLastSet`, `memberOf`. Comparez avec `{user}`.
- Après une réparation, redémarrez `sssd`. S'il répond encore de mémoire : `systemctl stop sssd`,
  `rm -f /var/lib/sss/db/*`, `systemctl start sssd`. *Start request repeated too quickly* :
  `systemctl reset-failed sssd` d'abord.
- `realm leave` et `realm join` écrivent un nouveau `sssd.conf` : la restriction au groupe est à refaire, et l'unité à
  redonner.
""",
    """
**Hint 3.** The three causes of your instance, with a repair that keeps the protections:
""": """
**Indice 3.** Les trois causes de votre instance, avec une réparation qui garde les protections :
""",
    """
**Solution.** One fault is drawn per ticket among four (`ws6a`: the DNS server, `/etc/hosts`,
`ad_server`, `dns_discovery_domain`; `ws6b`: the password of the machine account, the account disabled,
deleted, the keytab lost; the account: disabled, expired, password to change, missing from the group).
For this instance:
""": """
**Solution.** Une panne est tirée au sort parmi quatre pour chaque demande (`ws6a` : le serveur DNS, `/etc/hosts`,
`ad_server`, `dns_discovery_domain` ; `ws6b` : le mot de passe du compte de la machine, le compte désactivé, supprimé,
le keytab perdu ; le compte : désactivé, expiré, mot de passe à changer, absent du groupe). Pour cette instance :
""",
    """
Each ticket gives 4 points when its symptom is gone, and 1 or 2 points when the protections are still
there, counted only with the repair: an account outside the group refused on the machine, the account of
`ws6b` in its unit; for the third ticket, a password that still expires, the former account closed, and
nobody else in the group.
""": """
Chaque demande donne 4 points quand son symptôme a disparu, et 1 ou 2 points quand les protections sont toujours là,
comptés seulement avec la réparation : un compte extérieur au groupe refusé sur la machine, le compte de `ws6b` dans son
unité ; pour la troisième demande, un mot de passe qui expire toujours, l'ancien compte fermé, et personne d'autre dans
le groupe.
""",
    "ws6a: a member of the group opens a session": "ws6a : un membre du groupe ouvre une session",
    "ws6a: an account outside the group is still refused": "ws6a : un compte extérieur au groupe est toujours refusé",
    "ws6b: the machine has a valid account and a member of the group opens a session": "ws6b : la machine a un compte valide et un membre du groupe ouvre une session",
    "ws6b: an account outside the group is still refused": "ws6b : un compte extérieur au groupe est toujours refusé",
    "ws6b: the account of the machine is still in its unit": "ws6b : le compte de la machine est toujours dans son unité",
    "the account of the third ticket gets a ticket and is in the group": "le compte de la troisième demande obtient un ticket et est dans le groupe",
    "the passwords still expire, the closed account and the group are as they were": "les mots de passe expirent toujours, le compte fermé et le groupe sont comme avant",
    "Bonus - A web page opened by a ticket": "Bonus - Une page web ouverte par un ticket",
    "Bonus: a page without a password": "Bonus : une page sans mot de passe",
    """
Apache runs on `web7` ({web7}), and everybody reads `{url}`. `web7` is **not** a member of the domain
`{domain}`, whose controller is `dc2`; the DNS of the domain already knows the name `{host}`. Keep this
page for the accounts of the domain, without any password typed:

1. the principal `{principal}` belongs to an account made for it, `{account}`, with a random password;
2. its keys are **AES** keys only; they are in `{keytab}` on `web7`, which Apache can read and the other
   accounts of the machine cannot;
3. Apache asks for a ticket (`mod_auth_gssapi`) for everything under `/{path}/`: `401` without a ticket,
   the page with one.

`dc2` can copy a file to `web7` without a password: `scp <file> root@{web7}:<directory>`.

Test from `admin` with `{user}` (password `{password}`):

```
curl -i {url}
kinit {user}@{realm}
curl --negotiate -u : {url}
```

Section @@ref:web@@.
""": """
Apache fonctionne sur `web7` ({web7}), et tout le monde lit `{url}`. `web7` n'est **pas** membre du domaine
`{domain}`, dont le contrôleur est `dc2` ; le DNS du domaine connaît déjà le nom `{host}`. Réservez cette page aux
comptes du domaine, sans qu'aucun mot de passe ne soit tapé :

1. le principal `{principal}` appartient à un compte créé pour lui, `{account}`, avec un mot de passe aléatoire ;
2. ses clés sont **seulement** des clés AES ; elles sont dans `{keytab}` sur `web7`, qu'Apache peut lire et que les
   autres comptes de la machine ne peuvent pas lire ;
3. Apache demande un ticket (`mod_auth_gssapi`) pour tout ce qui est sous `/{path}/` : `401` sans ticket, la page avec.

`dc2` peut copier un fichier sur `web7` sans mot de passe : `scp <fichier> root@{web7}:<répertoire>`.

Testez depuis `admin` avec `{user}` (mot de passe `{password}`) :

```
curl -i {url}
kinit {user}@{realm}
curl --negotiate -u : {url}
```

Section @@ref:web@@.
""",
    """
**Hint 1.** The three objects (service account, principal, keytab), the commands of the controller and
the block of Apache are in section @@ref:web@@.
""": """
**Indice 1.** Les trois objets (compte de service, principal, keytab), les commandes du contrôleur et le bloc d'Apache
sont dans la section @@ref:web@@.
""",
    """
**Hint 2.**

- The first half is done on `dc2`: the account, the principal, the types of keys, **then** the export.
  `klist -ke <file>` must show the principal with `aes256` and `aes128`, and no `arcfour`. An export
  adds to a file that exists: remove it before a second one.
- After the copy, look at the owner and the mode of the keytab on `web7`: Apache runs as `www-data`.
- The block `<Location>` goes in a file of `/etc/apache2/conf-available/`, enabled with `a2enconf`; the
  module with `a2enmod`. Then restart Apache.
- `401` even with a ticket: `/var/log/apache2/error.log` says why. *Keytab ... is nonexistent or empty*
  also means that Apache may not read it. On `admin`, `klist` must show a ticket for `{principal}` after
  the `curl`.
""": """
**Indice 2.**

- La première moitié se fait sur `dc2` : le compte, le principal, les types de clés, **puis** l'export.
  `klist -ke <fichier>` doit montrer le principal avec `aes256` et `aes128`, et aucun `arcfour`. Un export ajoute à un
  fichier qui existe : supprimez-le avant d'en faire un second.
- Après la copie, regardez le propriétaire et le mode du keytab sur `web7` : Apache tourne sous le compte `www-data`.
- Le bloc `<Location>` va dans un fichier de `/etc/apache2/conf-available/`, activé par `a2enconf` ; le module par
  `a2enmod`. Redémarrez ensuite Apache.
- `401` même avec un ticket : `/var/log/apache2/error.log` dit pourquoi. *Keytab ... is nonexistent or empty* signifie
  aussi qu'Apache n'a pas le droit de le lire. Sur `admin`, `klist` doit montrer un ticket pour `{principal}` après le
  `curl`.
""",
    """
**Hint 3.** On `dc2`:

```
{commands}
```

On `web7`, the rights of the keytab are `root:www-data`, `640`, and the block of Apache is:

```
{conf}```
""": """
**Indice 3.** Sur `dc2` :

```
{commands}
```

Sur `web7`, les droits du keytab sont `root:www-data`, `640`, et le bloc d'Apache est :

```
{conf}```
""",
    """
**Solution.** On `dc2`:

```
{dc2}
```

On `web7`:

```
{web7}
```

The evaluation asks for the page without a ticket, then as `{user}` with a ticket, reads the types of
the keys and the mode of the keytab on `web7`, and looks in the directory for the account that holds the
principal.
""": """
**Solution.** Sur `dc2` :

```
{dc2}
```

Sur `web7` :

```
{web7}
```

L'évaluation demande la page sans ticket, puis en tant que `{user}` avec un ticket, lit les types des clés et le mode du
keytab sur `web7`, et cherche dans l'annuaire le compte qui détient le principal.
""",
    "web7: the page needs a ticket, and opens with one": "web7 : la page demande un ticket, et s'ouvre avec un ticket",
    "dc2: the principal belongs to the account made for it": "dc2 : le principal appartient au compte créé pour lui",
    "web7: the keytab holds AES keys only and is closed to the other accounts": "web7 : le keytab ne contient que des clés AES et est fermé aux autres comptes",
}}
