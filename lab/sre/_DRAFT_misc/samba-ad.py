"""An Active Directory domain with Samba.

What the lab teaches: what a domain is made of (a directory, Kerberos, DNS, file shares) and how to run one
with Samba alone: provisioning a domain controller, its DNS, its accounts and password policies; joining a
Linux workstation (realmd, sssd) and a file server (Samba, winbind); a second controller, the replication and
the roles; the usual breakdowns. Bonus: a web page opened by a Kerberos ticket.

English first (``default_language = "en"``, ``_TRANSLATIONS`` empty until the French is asked for). No form: every
point is read in a directory or measured by the hidden machine ``probe``, which plays the clients.

Machines (image ``ad13``), all on the network ``lan``:

==========  ===========================================================  =======================
machine     role                                                         kind
==========  ===========================================================  =======================
``dc1``     part 1: the controller the student provisions                systemd
``dc2``     part 2 and bonus: a controller that is given, to administer  systemd
``hq``      parts 3, 4 and 6: the controller of the company (given)      systemd, no terminal
``ws3``     part 3: a workstation, sssd                                  systemd
``fs4``     part 4: a file server, Samba and winbind                     systemd
``dc5a``    part 5: the first controller of a domain (given)             systemd, no terminal
``dc5b``    part 5: the second controller the student adds               systemd
``ws6a``    part 6: a member whose name resolution is broken             systemd
``ws6b``    part 6: a member whose machine account is broken             systemd
``web7``    bonus: Apache                                                systemd
``admin``   the students' test client                                    plain
``ns``      the resolver of the site (given)                             plain, no terminal
``probe``   the grader's client                                          plain, hidden
==========  ===========================================================  =======================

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
them: 100 + 6).

Grading: behavioural. ``probe`` reads each directory with the Samba library (lib/ad_probe.py), measures the password
policy of ``dc2`` with an account of its own, writes on each controller of part 5 and reads on the other, asks tickets
from a named controller, opens SMB sessions with a ticket and nothing else; a login is a real ``su`` in a terminal
(lib/login_probe.py). A refusal only counts with the access it protects, so an untouched project has 0 point.

Measured on the image (Samba 4.22, sssd 2.10, realmd 0.17): the sysvol needs the ``security.*`` attributes, which a
rootless machine cannot write, hence ``container_engines``. The other facts are in the notes of lib/samba_ad.py.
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
from ips import random_ipv4networks
from net_config import set_net_config_entry
from ssh import generate_ed25519_keypair
from state_helpers import WAIT_FOR_SYSTEMD_CMD
from web_hosting import units_cmd, unit_state

default_language = "en"
tr = make_tr(default_language)

title = tr("Active Directory with Samba: a domain, its members, a second controller")
shared_path = False
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 180
eval_before_exit = True
# The Kathara export would reveal the grader's hidden machine.
export_kathara_project = False
# The sysvol of a controller needs the security.* extended attributes: not in a rootless machine.
container_engines = ("kathara", "kathara-kvm")

IMAGE = sre_docker_image("ad13")
# What a machine holds once it is configured and evaluated, measured on a real project at 3.9 MiB a unit of weight.
# dc5a and dc5b hold more: once a second controller has joined, each process of Samba loads the schema for itself.
WEIGHTS = {"dc1": 67, "dc2": 60, "hq": 63, "dc5a": 100, "dc5b": 137, "ws3": 26, "ws6a": 26, "ws6b": 27, "fs4": 18,
           "web7": 11}
SERVER = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
PLAIN = {"image": IMAGE, "weight": 1}
SERVERS = ("dc1", "dc2", "hq", "ws3", "fs4", "dc5a", "dc5b", "ws6a", "ws6b", "web7")
HOSTS = SERVERS + ("admin", "ns", "probe")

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

NO_RESOLVER = "# no DNS server is configured on this machine yet\n"
SERVER_TRUST_ACCOUNT = 0x2000
HTTP_KEYTAB = "/etc/apache2/http.keytab"
WEB_ROOT = "/var/www/html"
GSSAPI_CONF = "/etc/apache2/conf-available/kerberos-page.conf"
SCRIPT_SHARE = "netlogon"
ENABLE_QUIETLY = "systemctl enable {units} >/dev/null 2>&1; systemctl restart {units}"
MOVE_LOGINUID = "sed -i 's/^session\\s\\+required\\s\\+pam_loginuid.so/session optional pam_loginuid.so/' /etc/pam.d/sshd /etc/pam.d/login"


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
    """Units, accounts and groups that ``initial`` makes in the three given domains."""
    def users(*names):
        return [{"name": name, "password": d.passwords[name], "given": name.capitalize()} for name in names]

    return {
        "lab": {"users": users(d.web_user)},
        "pair": {"users": users(d.pair_user)},
        "hq": {"units": [f"OU={d.ws_unit}", f"OU={d.kiosk_unit}"],
               "users": users(d.ws_user, d.ws_other, d.writer, d.reader, d.outsider, d.kiosk_user, d.kiosk_other,
                              d.blocked_user, d.former_user),
               "groups": {d.ws_group: [d.ws_user], d.writers: [d.writer], d.readers: [d.reader],
                          d.kiosk_group: [d.kiosk_user, d.former_user]
                          + ([] if d.user_fault == "group" else [d.blocked_user])}},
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
        "dc1": {**SERVER, "weight": WEIGHTS["dc1"], "color": "lightyellow"},
        "dc2": {**SERVER, "weight": WEIGHTS["dc2"], "color": "lightyellow"},
        # given: its configuration would be the answer of part 1
        "hq": {**SERVER, "weight": WEIGHTS["hq"], "color": "lightgrey", "allow_connection": False},
        "ws3": {**SERVER, "weight": WEIGHTS["ws3"], "color": "lightyellow"},
        "fs4": {**SERVER, "weight": WEIGHTS["fs4"], "color": "lightyellow"},
        "dc5a": {**SERVER, "weight": WEIGHTS["dc5a"], "color": "lightgrey", "allow_connection": False},
        "dc5b": {**SERVER, "weight": WEIGHTS["dc5b"], "color": "lightyellow"},
        "ws6a": {**SERVER, "weight": WEIGHTS["ws6a"], "color": "lightcyan"},
        "ws6b": {**SERVER, "weight": WEIGHTS["ws6b"], "color": "lightcyan"},
        "web7": {**SERVER, "weight": WEIGHTS["web7"], "color": "plum"},
        "admin": {**PLAIN, "color": "lightgreen"},
        "ns": {**PLAIN, "color": "lightgrey", "allow_connection": False},
        "probe": {**PLAIN, "hidden": True, "allow_connection": False},          # the grader's client
    }
    _network_specs = {"lan": {"color": "lightcyan"}}
    _topology = {"lan": {name: 0 for name in HOSTS}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = _course()

    def _cmds(self, machine, commands, **kwargs):
        for command in commands:
            self.cmd(machine, command, **kwargs)

    # ---- initial: addresses, the three given domains, the two members and their faults, the test tools ----

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for name in HOSTS:
            set_net_config_entry(self, name, [([getattr(d.ips, name)], [])])
        for name in SERVERS:
            self.cmd(name, WAIT_FOR_SYSTEMD_CMD, timeout=40)
        self._initial_clients()
        for machine, key in (("dc2", "lab"), ("hq", "hq"), ("dc5a", "pair")):
            self._initial_controller(machine, key)
        self._initial_students_machines()
        # step 2: the two members of part 6 join, once hq works; steps 3 and 4: the faults
        for name in ("ws6a", "ws6b"):
            self._cmds(name, [realm_join_with_password(d, d.kiosk_unit),
                              realm_permit(d, d.kiosk_group)], step=2, timeout=90)
        self._initial_faults()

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
        d = self.data
        self.cmd(machine, f"cp {samba_ad.DC_KRB5_CONF} {samba_ad.KRB5_CONF}", step=step)
        self.file(machine, "/etc/resolv.conf", resolver_file(d, key, *resolver), step=step)
        self.cmd(machine, ENABLE_QUIETLY.format(units=samba_ad.DC_UNIT), step=step)
        self.cmd(machine, samba_ad.dc_ready_cmd(domain(d, key).password), step=step, timeout=90)

    def _initial_controller(self, machine, key):
        d, of = self.data, domain(self.data, key)
        self.file(machine, "/etc/hosts", hosts_file(d, machine, key))
        self.cmd(machine, f"rm -f {samba_ad.SMB_CONF}")
        self.cmd(machine, samba_ad.provision_command(of.name, of.netbios, of.password, ip(d, "ns"))
                 + " >/dev/null 2>&1", timeout=90)
        self.cmd(machine, samba_ad.one_worker_cmd())
        self._start_controller(machine, key, (machine,))
        samba_ad.populate(self, machine, {**samba_ad.connection("127.0.0.1", of.name, of.netbios, of.password),
                                          **given_accounts(d)[key]})
        if machine == "dc5a":       # the logon script to find on the second controller
            script = f"{samba_ad.SYSVOL}/{of.name}/scripts/{d.script_name}"
            self.file(machine, script, f"@echo {d.script_token}\n")
            self.cmd(machine, "samba-tool ntacl sysvolreset >/dev/null 2>&1")
        if machine == "dc2":        # the name of web7
            self.cmd(machine, f"samba-tool dns add 127.0.0.1 {of.name} {d.web_name} A {ip(d, 'web7')} "
                              f"{of.administrator} >/dev/null")

    def _initial_students_machines(self):
        d = self.data
        self.file("dc1", "/etc/hosts", hosts_file(d, "dc1"))
        self.file("dc1", "/etc/resolv.conf", samba_ad.render_resolv_conf([ip(d, "ns")]))
        for name in ("ws3", "fs4", "dc5b"):
            self.file(name, "/etc/hosts", hosts_file(d, name))
            self.file(name, "/etc/resolv.conf", NO_RESOLVER)
        # what the packages do when they are installed on a machine of its own
        for name in ("ws3", "ws6a", "ws6b"):
            self.cmd(name, samba_ad.nsswitch_cmd("sss"))
            self.cmd(name, "pam-auth-update --package --enable sss >/dev/null 2>&1")
            self.cmd(name, MOVE_LOGINUID)
            openldap.install_login_probe(self, name)
        self.cmd("fs4", samba_ad.nsswitch_cmd("winbind"))
        for name in ("ws6a", "ws6b"):
            self.file(name, "/etc/hosts", hosts_file(d, name, "hq"))
            self.file(name, "/etc/resolv.conf", resolver_file(d, "hq", "hq"))
            self.cmd(name, "pam-auth-update --package --enable mkhomedir >/dev/null 2>&1")
        # bonus: a page open to everybody, and the way to copy a file from dc2
        self.file("web7", f"{WEB_ROOT}/{d.web_path}/index.html",
                  f"<!DOCTYPE html>\n<title>{d.web_path}</title>\n<p>Reference {d.web_token}</p>\n")
        self.cmd("web7", ENABLE_QUIETLY.format(units="apache2"))
        self.file("web7", "/root/.ssh/authorized_keys", d.copy_key_pub + "\n", permissions=0o600)
        self.cmd("web7", "chmod 700 /root/.ssh; systemctl start ssh")
        self.file("dc2", "/root/.ssh/id_ed25519", d.copy_key, permissions=0o600)
        self.file("dc2", "/root/.ssh/config", "Host *\n    StrictHostKeyChecking accept-new\n    LogLevel ERROR\n",
                  permissions=0o600)
        self.cmd("dc2", "chmod 700 /root/.ssh")

    def _initial_faults(self):
        d = self.data
        hq, user = domain(d, "hq"), d.blocked_user
        # an account closed on purpose, and the third ticket (the fault "group": given_accounts)
        self.cmd("hq", f"samba-tool user disable {d.former_user} >/dev/null", step=3)
        if d.user_fault == "disabled":
            self.cmd("hq", f"samba-tool user disable {user} >/dev/null", step=3)
        if d.user_fault == "expired":
            self.cmd("hq", f"samba-tool user setexpiry {user} --days=-2 >/dev/null", step=3)
        if d.user_fault == "must_change":
            self.cmd("hq", f"samba-tool user setpassword {user} --newpassword={d.passwords[user]} "
                           "--must-change-at-next-login >/dev/null", step=3)
        # ws6b: the account of the machine
        if d.machine_fault == "password":
            self.cmd("hq", f"samba-tool user setpassword 'WS6B$' --newpassword={nonce(d, 'machine')}-Aa1 >/dev/null",
                     step=3)
        if d.machine_fault == "disabled":
            self.cmd("hq", "samba-tool user disable 'WS6B$' >/dev/null", step=3)
        if d.machine_fault == "deleted":
            self.cmd("hq", "samba-tool computer delete WS6B >/dev/null", step=3)
        if d.machine_fault == "keytab":
            self.cmd("ws6b", f"rm -f {samba_ad.KEYTAB}", step=3)
        # ws6a: how the machine finds the controller
        if d.name_fault == "resolver":
            self.file("ws6a", "/etc/resolv.conf", resolver_file(d, "hq", "retired"), step=3)
        if d.name_fault == "hosts":
            self.file("ws6a", "/etc/hosts",
                      hosts_file(d, "ws6a", "hq", [(ip(d, "retired"), f"{hq.host('hq')} hq")]), step=3)
        if d.name_fault == "ad_server":
            self.cmd("ws6a", sssd_line(f"ad_server = {hq.host(d.retired_controller)}"), step=3)
        if d.name_fault == "discovery":
            self.cmd("ws6a", sssd_line(f"dns_discovery_domain = {d.retired_domain}"), step=3)
        for name in ("ws6a", "ws6b"):
            self.cmd(name, samba_ad.sssd_restart_cmd(), step=4, timeout=60)

    # ---- one helper per part, used by its solve_ state and by final ----

    def _solve_part1(self):
        d = self.data
        new = domain(d, "new")
        self.file("dc1", "/etc/hosts", hosts_file(d, "dc1", "new"))
        self.cmd("dc1", f"systemctl stop {samba_ad.DC_UNIT} 2>/dev/null; rm -f {samba_ad.SMB_CONF}")
        self.cmd("dc1", dc1_provision(d) + " >/dev/null 2>&1", timeout=90)
        self._start_controller("dc1", "new", ("dc1",))
        self.cmd("dc1", f"samba-tool dns zonedelete 127.0.0.1 {reverse_zone(d)} {new.administrator} >/dev/null 2>&1; true")
        self._cmds("dc1", [f"{command} >/dev/null" for command in dc1_dns_commands(d)])

    def _solve_part2(self):
        # a part done halfway: what exists already is left as it is
        self._cmds("dc2", [f"{command} >/dev/null 2>&1; true"
                           for command in dc2_account_commands(self.data) + dc2_policy_commands(self.data)])

    def _solve_part3(self):
        d = self.data
        self.file("ws3", "/etc/resolv.conf", resolver_file(d, "hq", "hq"))
        self.cmd("ws3", "realm leave >/dev/null 2>&1; true", timeout=60)
        self.cmd("ws3", realm_join_with_password(d, d.ws_unit), timeout=90)
        self._cmds("ws3", ws3_commands(d)[:-1])
        self.cmd("ws3", samba_ad.sssd_restart_cmd(), timeout=60)

    def _solve_part4(self):
        d, hq = self.data, domain(self.data, "hq")
        self.file("fs4", "/etc/resolv.conf", resolver_file(d, "hq", "hq"))
        self.cmd("fs4", "systemctl stop smbd winbind 2>/dev/null; true")
        self.file("fs4", samba_ad.SMB_CONF, fs4_conf(d))
        self.cmd("fs4", f"net ads join -U Administrator%{hq.password} >/dev/null", timeout=60)
        self.cmd("fs4", ENABLE_QUIETLY.format(units="winbind smbd"), timeout=60)
        self.cmd("fs4", f"for i in $(seq 40); do getent group {d.writers} >/dev/null && break; sleep 0.5; done", timeout=60)
        self._cmds("fs4", fs4_directory_commands(d))

    def _solve_part5(self):
        d = self.data
        self.file("dc5b", "/etc/hosts", hosts_file(d, "dc5b", "pair"))
        self.cmd("dc5b", f"systemctl stop {samba_ad.DC_UNIT} 2>/dev/null; rm -f {samba_ad.SMB_CONF}")
        self.file("dc5b", "/etc/resolv.conf", resolver_file(d, "pair", "dc5a"))
        self.cmd("dc5b", dc5b_join(d) + " >/dev/null 2>&1", timeout=90)
        self._start_controller("dc5b", "pair", ("dc5b", "dc5a"))
        self._cmds("dc5b", [f"{command} >/dev/null 2>&1" for command in dc5b_sysvol_commands(d)], timeout=60)
        self.cmd("dc5b", dc5b_roles(d) + " >/dev/null", timeout=60)

    def _solve_part6(self):
        """The two members and the account put back as they should be, whatever their fault was."""
        d = self.data
        self._cmds("hq", ["samba-tool computer delete WS6B >/dev/null 2>&1; true"]
                   + [f"samba-tool {command} >/dev/null 2>&1; true" for command in user_repair(d).values()])
        self.file("ws6a", "/etc/hosts", hosts_file(d, "ws6a", "hq"))
        self.file("ws6a", "/etc/resolv.conf", resolver_file(d, "hq", "hq"))
        self.cmd("ws6a", f"sed -i -E '/^(ad_server|dns_discovery_domain) /d' {samba_ad.SSSD_CONF}")
        self.cmd("ws6a", samba_ad.sssd_restart_cmd(), timeout=60)
        self.cmd("ws6b", "realm leave >/dev/null 2>&1; true", step=2, timeout=60)
        self.cmd("ws6b", realm_join_with_password(d, d.kiosk_unit), step=2, timeout=90)
        self.cmd("ws6b", realm_permit(d, d.kiosk_group), step=2)
        self.cmd("ws6b", samba_ad.sssd_restart_cmd(), step=2, timeout=60)

    def _solve_bonus(self):
        d = self.data
        self.cmd("dc2", "rm -f /root/http.keytab")
        self._cmds("dc2", [f"{command} >/dev/null 2>&1; true" for command in dc2_keytab_commands(d)])
        self.file("web7", GSSAPI_CONF, gssapi_conf(d), step=2)
        self._cmds("web7", [f"{command} >/dev/null" for command in WEB7_RIGHTS + WEB7_ENABLE], step=2)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the domain controller dc1)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the accounts and the policies of dc2)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the workstation ws3 in the domain)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the file server fs4 and its share)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the second controller dc5b)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the three tickets)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the page of web7 opened by a ticket)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus."))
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

        def run(machine, command, step=1, timeout=20):
            return self.test(machine, command, step=step, timeout=timeout, allow_error=True)[0]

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
        dc1_ticket = kerberos.kinit_test(self, "dc1", "Administrator", new.password, "/tmp/.sre-cc-self")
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
        ws3_login = openldap.login_probe(self, "ws3", "su", d.ws_user, pw[d.ws_user], timeout=20, klist=True)
        ws3_refused = openldap.login_probe(self, "ws3", "su", d.ws_other, pw[d.ws_other], timeout=20)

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
        kiosk_logins = {name: openldap.login_probe(self, name, "su", kiosk_login(d, d.kiosk_user), pw[d.kiosk_user],
                                                   timeout=20) for name in ("ws6a", "ws6b")}
        kiosk_refused = {name: openldap.login_probe(self, name, "su", kiosk_login(d, d.kiosk_other), pw[d.kiosk_other],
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
- A service must still be there after a reboot: enable it.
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
The lab needs a Kathara engine: a rootless machine cannot write the access rights of the `sysvol`.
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


# English first: the English tr() texts are the source; their French will be _TRANSLATIONS['fr'] = {english: french}.
_TRANSLATIONS = {}
