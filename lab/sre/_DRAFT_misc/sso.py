"""Single sign-on: OAuth 2, OpenID Connect and SAML.

What it teaches: what happens between a browser, an application and an identity provider when a user "signs in
with the company account": the authorization code flow played by hand (a client with a secret, then a public
client with PKCE); what an ID token says and the checks that make it worth something; a provider set up from its
command line (LemonLDAP::NG on an LDAP directory); Apache as a client (mod_auth_openidc); one sign-in and one
sign-out for several sites (back-channel logout); the usual breakdowns; bonus, the same sign-on by SAML
(mod_auth_mellon).

Machines, one network ``lan`` (a switch, a /24 drawn in 172.16.0.0/12), image ``sysreseval/web13`` 1.51; every
name is in ``/etc/hosts``, every service speaks HTTPS with a certificate of the company's authority, which all
the machines trust:

- ``desk``: the student's workstation (Firefox, ``curl``, ``jq``, ``jose``, python3-jwcrypto): parts 1 and 2;
- ``idp``: the company's provider ``sso.DOMAIN``, given, **no terminal** (its configuration would answer part 3):
  the portal, and on port 8443 the administration API, open to the two sites of part 5 only;
- ``ldap``: the company's directory, given, no terminal;
- ``sso3``: a second provider ``auth.DOMAIN``, installed and not configured (part 3); ``app3``: the given
  application that uses it, no terminal;
- ``app4``: a site to protect with Apache (part 4); ``app5``: two sites (part 5);
- ``app6``: four small applications (``lib/oidc_app.py``), one unit ``lab-app@NAME`` each (part 6);
- ``app7``: a site to protect by SAML (bonus);
- ``probe``: hidden, the browser of the evaluation (``lib/oidc_probe.py``).

Parts (100 + 6), each on its own machine or with its own clients: 1 ``flow`` two sign-ins by hand, the token
replies kept in files, two code words only ``userinfo`` gives (typed) 18 · 2 ``token`` the program
``check-token`` 16 · 3 ``provider`` 18 · 4 ``site`` 18 · 5 ``sites`` 14 · 6 ``tickets`` four applications with one
fault each, drawn among three 16 · bonus ``saml`` 6.

States: ``initial`` addresses the machines, fills the directory, loads the configuration of ``idp`` in one go
(``lemonldap-ng-cli merge``), puts the sites and the applications in place.  Each ``solve_partN`` applies its part
(a shell script, the same text as the solution and the last hint of the question; the sign-ins of part 1 are
played by a program, removed afterwards), ``solve_bonus`` the bonus, ``final`` all of them (the typed answers
through the cheat answers).

Grading: the two saved replies are read on the host, where the signature of each ID token is checked with the
key of ``idp``.  ``check-token`` runs on tokens it has never seen, signed by keys of its own.  Everything else is
what ``probe`` meets: it signs in as two people of the company, reads the pages, signs out, and hands forged
tokens to the applications of the tickets.  Only the session limits of part 4 are read in the configuration of
Apache.  A refusal gives points only when the access it protects works.
"""
import json
import random
import secrets
import string
from dataclasses import dataclass, field
from ipaddress import IPv4Interface, IPv4Network
from urllib.parse import quote, urlencode

from SRE.common import TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks
from net_config import set_net_config_entry
from oidc import (
    API_PATH, API_PORT, APP_PATH, CA_FILE, FIREFOX_POLICIES, CLI, PROBE_PATH, Client, Person, altered_token,
    app_config, app_source, at, audiences, basic_auth_line, directory_ldif, firefox_policies, generate_signing_key,
    jwks, oidc_directives_cmd, parse_directives, parse_probe, parse_token_reply, probe_cmd, probe_source,
    provider_api_site, provider_config, provider_portal_site, read_token, sign_token, sp_metadata, suffix_of,
    tls_lines, token_signed_by,
)
from openldap import render_slapd_config_ldif, ssha_hash
from program_check import CheckEntry, ProgramCase, case_ok, check_cmd, check_script, parse_runs
from state_helpers import WAIT_FOR_SYSTEMD_CMD
from tls import generate_ca_pem, generate_server_cert_pem

default_language = "en"
tr = make_tr(default_language)

title = tr("Single sign-on: OAuth 2, OpenID Connect and SAML",
           fr="Authentification unique : OAuth 2, OpenID Connect et SAML")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 180
eval_before_exit = True

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

IMAGE = sre_docker_image("web13")
INIT = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
# the machines and the host part of their address
MACHINES = {"desk": 10, "idp": 20, "ldap": 21, "sso3": 30, "app3": 31, "app4": 40, "app5": 50, "app6": 60,
            "app7": 70, "probe": 200}
# the memory measured during the evaluations of a finished project, at 3.9 MiB a unit; Firefox on desk: 360 MiB
WEIGHTS = {"desk": 90, "idp": 43, "ldap": 3, "sso3": 31, "app3": 5, "app4": 38, "app5": 50, "app6": 26, "app7": 20,
           "probe": 1}
SYSTEMD = ("idp", "sso3", "app4", "app5", "app6", "app7")
NO_TERMINAL = ("idp", "ldap", "app3")

TLS_CERT = "/etc/ssl/lab/site.crt"
TLS_KEY = "/etc/ssl/lab/site.key"
SOLVE_DIR = "/root/.solve"
LLNG = "/usr/local/bin/llng"
IDP_CONFIG = "/var/tmp/idp-config.json"

FLOW_DIR = "/root/flow"
CONFIDENTIAL_FILE = f"{FLOW_DIR}/confidential.json"
PUBLIC_FILE = f"{FLOW_DIR}/public.json"

TOKEN_DIR = "/root/token"
CHECK_TOKEN = f"{TOKEN_DIR}/check-token"

APACHE_SITES = "/etc/apache2/sites-available"
GOODBYE = "/bye.html"
LOGOUT = "/logout"

APPS_DIR = "/etc/lab-apps"
APPS_CACHE = "/var/cache/lab-apps"
APP_UNIT = "lab-app@"
APP_PORTS = (9441, 9442, 9443, 9444)
TICKETS = ("address", "token", "keys", "access")
# one fault per ticket, drawn among three
FAULTS = {
    "address": ("path", "scheme", "port"),
    "token": ("slash", "old_issuer", "other_audience"),
    "keys": ("stale_file", "pinned", "never_refreshed"),
    "access": ("scope", "claim", "old_group"),
}

SAML_DIR = "/etc/apache2/saml"
SAML_ENDPOINT = "/saml"

# the dates of the tokens of part 2: far from now, so that the tests are the same on every pass
LONG_AGO, PAST, FUTURE, FAR = 1700000000, 1700003600, 3900000000, 4102444800

WORDS = ("amber", "basil", "cedar", "delta", "ember", "flint", "garnet", "hazel", "indigo", "jasper", "kestrel",
         "laurel", "maple", "nectar", "onyx", "poplar", "quartz", "raven", "saffron", "topaz", "umber", "velvet")
PEOPLE = (("alice", "Martin"), ("bruno", "Keller"), ("chloe", "Stone"), ("dario", "Costa"), ("elena", "Novak"),
          ("farid", "Haddad"), ("greta", "Lind"), ("hugo", "Perrin"), ("irene", "Walsh"), ("jonas", "Berg"),
          ("karim", "Saadi"), ("lucie", "Moreau"))
GROUPS = ("finance", "support", "design", "legal", "research", "logistics", "marketing", "purchasing")
SITES = ("wiki", "news", "blog", "library", "photos", "projects", "forum", "catalog", "archive", "press")
APPLICATIONS = ("expenses", "holidays", "helpdesk", "payroll", "training", "inventory", "meetings", "parking")
PAGES = ("notes", "minutes", "drafts", "reports", "plans")
GROUP_PAGES = ("budget", "contracts", "salaries", "audits", "invoices")
CALLBACKS = ("/oidc/callback", "/sso/return", "/signin/done", "/oidc/back")
COMPANY = "staff"                   # the group of everybody

WHO_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{site}: {page}</title></head>
<body><h1>{site}: {page}</h1>
<?php
// the application believes what Apache tells it about its user
$headers = getallheaders();
$facts = array("login" => $_SERVER["REMOTE_USER"] ?? "-",
               "name" => $headers["{name}"] ?? $_SERVER["{name}"] ?? "-",
               "mail" => $headers["{mail}"] ?? $_SERVER["{mail}"] ?? "-");
echo "<pre>\\n";
foreach ($facts as $key => $value) echo $key, ": ", htmlspecialchars($value), "\\n";
echo "</pre>\\n";
?>
</body></html>
"""

PLAIN_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{site}</title></head>
<body><h1>{site}</h1><p>{text}</p></body></html>
"""

GIVEN_SITE = """<VirtualHost *:443>
    ServerName {host}
{tls}    DocumentRoot /var/www/{site}
</VirtualHost>
"""

APP_SERVICE = f"""[Unit]
Description=Company application %i
After=network.target

[Service]
ExecStart=/usr/bin/python3 {APP_PATH} {APPS_DIR}/%i.ini
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
"""

CHECK_TOKEN_SKELETON = """#!/usr/bin/env python3
# check-token CONFIGURATION TOKEN
#
# CONFIGURATION: a JSON file, {"issuer": ..., "client_id": ..., "jwks": {"keys": [...]}}
# TOKEN: a file that holds an ID token
#
# A token that can be trusted: prints its user (the claim "sub"), exit status 0.
# Any other token: prints nothing on the standard output, exit status 1.
import json
import sys

config = json.load(open(sys.argv[1]))
token = open(sys.argv[2]).read().strip()

sys.exit("check-token: to be written")
"""

CHECK_TOKEN_SOLUTION = """#!/usr/bin/env python3
import json
import sys
import time

from jwcrypto import jwk, jwt

config = json.load(open(sys.argv[1]))
token = open(sys.argv[2]).read().strip()

try:
    keys = jwk.JWKSet.from_json(json.dumps(config["jwks"]))
    checked = jwt.JWT(jwt=token, key=keys, algs=["RS256"], check_claims={
        "iss": config["issuer"], "aud": config["client_id"], "exp": None, "sub": None})
    claims = json.loads(checked.claims)
    if claims.get("nbf", 0) > time.time() + 60:
        raise ValueError("not valid yet")
except Exception as error:
    sys.exit(f"refused: {error}")
print(claims["sub"])
"""


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    domain: str = ''
    ca_cert: str = ''
    ca_key: str = ''
    certs: dict = field(default_factory=dict)          # {machine: [certificate, key]}
    # the company: [login, first name, last name, mail, password] and {group: [logins]}
    people: list = field(default_factory=list)
    groups: dict = field(default_factory=dict)
    member: str = ''
    other: str = ''
    group: str = ''
    other_group: str = ''
    old_group: str = ''
    directory_password: str = ''
    # the keys, [private, public]: of idp, of idp before its rotation, of the tokens of part 2
    keys: dict = field(default_factory=dict)
    kids: dict = field(default_factory=dict)
    # part 1
    confidential: str = ''
    confidential_secret: str = ''
    public: str = ''
    nonce_confidential: str = ''
    nonce_public: str = ''
    badge: str = ''
    locker: str = ''
    # part 2: the configuration and the tokens, given and hidden
    samples: dict = field(default_factory=dict)
    hidden: dict = field(default_factory=dict)
    # part 3
    demo_secret: str = ''
    # part 4
    site4: str = ''
    secret4: str = ''
    page4: str = ''
    group_page4: str = ''
    callback4: str = ''
    idle_minutes: int = 0
    session_hours: int = 0
    # part 5
    site5a: str = ''
    site5b: str = ''
    secret5a: str = ''
    secret5b: str = ''
    page5: str = ''
    callback5: str = ''
    api_user: str = ''
    api_password: str = ''
    # part 6: {ticket: name of the application}, {ticket: fault}, {name: secret}
    apps: dict = field(default_factory=dict)
    faults: dict = field(default_factory=dict)
    app_secrets: dict = field(default_factory=dict)
    # bonus
    site7: str = ''
    page7: str = ''
    group_page7: str = ''
    saml_key: str = ''
    saml_cert: str = ''
    idp_saml: list = field(default_factory=list)       # [certificate, key] of the assertions of idp

    @classmethod
    def generate(cls):
        rng = random.SystemRandom()
        alphabet = string.ascii_letters + string.digits

        def password(length=12):
            return ''.join(rng.choice(alphabet) for _ in range(length))

        words = rng.sample(WORDS, 6)
        domain = f"{words[0]}.example"
        people = [[first, first.capitalize(), last, f"{first}.{last.lower()}@{domain}", password()]
                  for first, last in rng.sample(PEOPLE, 6)]
        logins = [p[0] for p in people]
        group, other_group, old_group = rng.sample(GROUPS, 3)
        sites = rng.sample(SITES, 4)
        pages = rng.sample(PAGES, 3)
        group_pages = rng.sample(GROUP_PAGES, 2)
        callbacks = rng.sample(CALLBACKS, 2)
        apps = dict(zip(TICKETS, rng.sample(APPLICATIONS, len(TICKETS))))
        data = cls(
            domain=domain, people=people, member=logins[0], other=logins[1], group=group, other_group=other_group,
            old_group=old_group,
            groups={COMPANY: logins, group: [logins[0], logins[2]], other_group: [logins[1], logins[3], logins[4]]},
            directory_password=password(16),
            keys={name: list(generate_signing_key())
                  for name in ("idp", "retired", "sample1", "sample2", "hidden1", "hidden2", "stranger")},
            kids={"idp": f"{words[0]}-{secrets.token_hex(3)}", "retired": f"{words[0]}-{secrets.token_hex(3)}"},
            confidential=f"{words[1]}-report", confidential_secret=password(24), public=f"{words[2]}-cli",
            nonce_confidential=secrets.token_hex(8), nonce_public=secrets.token_hex(8),
            badge=f"{words[3]}-{secrets.token_hex(3)}", locker=f"{words[4]}-{secrets.token_hex(3)}",
            demo_secret=password(24),
            site4=sites[0], secret4=password(24), page4=pages[0], group_page4=group_pages[0], callback4=callbacks[0],
            idle_minutes=rng.choice((10, 15, 20, 25, 40, 45)), session_hours=rng.choice((2, 3, 4, 5, 6, 7, 9, 10)),
            site5a=sites[1], site5b=sites[2], secret5a=password(24), secret5b=password(24), page5=pages[1],
            callback5=callbacks[1], api_user=f"{words[5]}-sites", api_password=password(16),
            apps=apps, faults={ticket: rng.choice(FAULTS[ticket]) for ticket in TICKETS},
            app_secrets={name: password(24) for name in apps.values()},
            site7=sites[3], page7=pages[2], group_page7=group_pages[1],
        )
        data.nets.lan = random_ipv4networks(24, from_network=IPv4Network("172.16.0.0/12"),
                                            exclude=[IPv4Network("172.17.0.0/16")])[0]
        hosts = list(data.nets.lan.hosts())
        for name, index in MACHINES.items():
            setattr(data.ips, name, IPv4Interface(f"{hosts[index - 1]}/{data.nets.lan.prefixlen}"))
        data.ca_cert, data.ca_key = generate_ca_pem(f"{domain} internal CA")
        for machine, names in data.names.items():
            if machine != "desk":
                data.certs[machine] = list(generate_server_cert_pem(data.ca_cert, data.ca_key, names[0], days=3650,
                                                                    extra_names=tuple(names[1:])))
        data.saml_cert, data.saml_key = generate_ca_pem(data.host7)
        data.idp_saml = list(generate_ca_pem(data.names["idp"][0]))
        data.samples = token_set(data, "sample", f"https://sso.{words[1]}.example/", f"{words[2]}-shop")
        data.hidden = token_set(data, "hidden", f"https://login.{words[3]}.example/", f"{words[4]}-desk")
        return data

    def ip(self, machine: str) -> str:
        return str(getattr(self.ips, machine).ip)

    # -- the names --------------------------------------------------------------------------------

    @property
    def names(self) -> dict:
        """``{machine: [the names of its services]}``."""
        return {"desk": [f"desk.{self.domain}"], "idp": [f"sso.{self.domain}"], "sso3": [f"auth.{self.domain}"],
                "app3": [f"demo.{self.domain}"], "app4": [self.host4], "app5": [self.host5a, self.host5b],
                "app6": [f"{name}.{self.domain}" for name in self.apps.values()], "app7": [self.host7]}

    @property
    def portal(self) -> str:
        return f"https://sso.{self.domain}/"

    @property
    def portal3(self) -> str:
        return f"https://auth.{self.domain}/"

    @property
    def app3(self) -> str:
        return f"https://demo.{self.domain}"

    @property
    def desk_callback(self) -> str:
        return f"https://desk.{self.domain}/callback"

    @property
    def host4(self) -> str:
        return f"{self.site4}.{self.domain}"

    @property
    def host5a(self) -> str:
        return f"{self.site5a}.{self.domain}"

    @property
    def host5b(self) -> str:
        return f"{self.site5b}.{self.domain}"

    @property
    def host7(self) -> str:
        return f"{self.site7}.{self.domain}"

    @property
    def api(self) -> str:
        return f"https://sso.{self.domain}:{API_PORT}{API_PATH}"

    @property
    def suffix(self) -> str:
        return suffix_of(self.domain)

    @property
    def service_dn(self) -> str:
        return f"cn=sso,ou=services,{self.suffix}"

    @property
    def saml_entity(self) -> str:
        return f"https://{self.host7}{SAML_ENDPOINT}/metadata"

    def app_address(self, ticket: str) -> str:
        return f"https://{self.apps[ticket]}.{self.domain}:{APP_PORTS[TICKETS.index(ticket)]}"

    # -- the people -------------------------------------------------------------------------------

    def person(self, login: str) -> Person:
        return Person(*next(p for p in self.people if p[0] == login))

    def credentials(self, login: str) -> list:
        return [login, self.person(login).password]


def token_set(d: Data, prefix: str, issuer: str, client_id: str) -> dict:
    """The configuration of ``check-token`` and its tokens (``{name: [token, user or None]}``, None: to refuse),
    signed with the keys ``<prefix>1`` and ``<prefix>2``."""
    rng = random.SystemRandom()
    first, second = (d.keys[f"{prefix}{i}"] for i in (1, 2))
    kid1, kid2 = (f"k{secrets.token_hex(3)}" for _ in range(2))
    users = [f"{name}{rng.randint(10, 99)}" for name, _ in rng.sample(PEOPLE, 3)]
    claims = {"iss": issuer, "aud": client_id, "sub": users[0], "iat": LONG_AGO, "exp": FAR,
              "nonce": secrets.token_hex(6)}

    def token(key=first, kid=kid1, alg="RS256", without=(), **changes):
        content = {k: v for k, v in {**claims, **changes}.items() if k not in without}
        return sign_token(content, key[0] if alg == "RS256" else key[1], kid, alg)

    tokens = {
        "good": [token(), users[0]],
        "good-audiences": [token(aud=["another-client", client_id], sub=users[1]), users[1]],
        "good-second-key": [token(second, kid2, sub=users[2]), users[2]],
        "altered": [altered_token(token(), sub=users[1]), None],
        "stranger-key": [token(d.keys["stranger"]), None],
        "unknown-key": [token(d.keys["stranger"], "k000000"), None],
        "no-algorithm": [token(alg="none"), None],
        "shared-secret": [token(alg="HS256"), None],
        "other-issuer": [token(iss=issuer.replace("https://", "https://my-")), None],
        "issuer-prefix": [token(iss=issuer + "evil"), None],
        "other-client": [token(aud="another-client"), None],
        "other-clients": [token(aud=["another-client", client_id + "2"]), None],
        "expired": [token(exp=PAST), None],
        "without-expiry": [token(without=("exp",)), None],
        "not-yet": [token(nbf=FUTURE), None],
    }
    return {"config": {"issuer": issuer, "client_id": client_id, "jwks": jwks({kid1: first[1], kid2: second[1]})},
            "tokens": tokens}


# the hidden tokens of each grade element of part 2
VALID_TOKENS = ("good", "good-audiences", "good-second-key")
SIGNATURE_TOKENS = ("altered", "stranger-key", "unknown-key")
ALGORITHM_TOKENS = ("no-algorithm", "shared-secret")
NAME_TOKENS = ("other-issuer", "issuer-prefix", "other-client", "other-clients")
DATE_TOKENS = ("expired", "without-expiry", "not-yet")
# the ones given with the exercise
SAMPLE_TOKENS = ("good", "good-audiences", "good-second-key", "altered", "stranger-key", "no-algorithm",
                 "other-issuer", "other-client", "expired")


def token_cases(d: Data) -> list:
    return [ProgramCase(key=name, command=f"{CHECK_TOKEN} config.json {name}.jwt",
                        expected=f"{user}\n" if user else "", status=0 if user else 1)
            for name, (_, user) in d.hidden["tokens"].items()]


def token_files(d: Data) -> dict:
    return {"config.json": json.dumps(d.hidden["config"], sort_keys=True) + "\n",
            **{f"{name}.jwt": text + "\n" for name, (text, _) in d.hidden["tokens"].items()}}


# ---------------------------------------------------------------------------
# what initial gives
# ---------------------------------------------------------------------------


def idp_clients(d: Data) -> list:
    """The clients registered at ``idp`` (those of part 5 are the student's work)."""
    standard = {"name": "cn", "email": "mail", "groups": "groups;string;always"}
    groups = {"groups": "groups"}
    clients = [
        Client(d.confidential, (d.desk_callback,), d.confidential_secret, {"name": "cn", "badge": "badge"},
               {"badge": "badge"}, code_seconds=600),
        Client(d.public, (d.desk_callback,), None, {"name": "cn", "locker": "locker"}, {"locker": "locker"},
               code_seconds=600),
        Client(d.site4, (f"https://{d.host4}{d.callback4}",), d.secret4, standard, groups),
    ]
    for ticket in TICKETS:
        name = d.apps[ticket]
        clients.append(Client(name, (d.app_address(ticket) + "/callback",), d.app_secrets[name], standard, groups))
    return clients


def idp_config(d: Data) -> dict:
    return provider_config(
        portal=d.portal, domain=d.domain, key=tuple(d.keys["idp"]), kid=d.kids["idp"], clients=idp_clients(d),
        directory={"server": "ldap://ldap", "base": f"ou=people,{d.suffix}", "groups": f"ou=groups,{d.suffix}",
                   "dn": d.service_dn, "password": d.directory_password},
        macros={"badge": d.badge, "locker": d.locker}, saml=tuple(d.idp_saml),
        service_providers={d.site7: sp_metadata(d.saml_entity, f"https://{d.host7}{SAML_ENDPOINT}", d.saml_cert)},
        saml_attributes={"uid": "uid", "mail": "mail", "groups": "groups"})


def right_app(d: Data, ticket: str) -> dict:
    """The configuration of an application that works (``lib/oidc_app.py``)."""
    name, address = d.apps[ticket], d.app_address(ticket)
    return {
        "application": {"name": name, "address": address, "port": APP_PORTS[TICKETS.index(ticket)],
                        "certificate": TLS_CERT, "key": TLS_KEY},
        "provider": {"issuer": d.portal, "client_id": name, "client_secret": d.app_secrets[name],
                     "redirect_uri": f"{address}/callback", "scope": "openid profile email groups"},
        "token": {"issuer": d.portal, "audience": name, "keys": "provider", "key_id": "", "keys_refresh": "hourly",
                  "keys_cache": f"{APPS_CACHE}/{name}.json", "check_issuer": "yes", "check_audience": "yes",
                  "check_signature": "yes", "check_state": "yes"},
        "access": {"groups_claim": "groups", "allowed_group": d.group},
    }


def fault_of(d: Data, ticket: str) -> dict:
    """``{(section, setting): wrong value}``: the fault of an application."""
    name, address = d.apps[ticket], d.app_address(ticket)
    port = f":{APP_PORTS[TICKETS.index(ticket)]}"
    return {
        "path": {("provider", "redirect_uri"): f"{address}/oauth/callback"},
        "scheme": {("provider", "redirect_uri"): f"{address}/callback".replace("https://", "http://")},
        "port": {("provider", "redirect_uri"): f"{address}/callback".replace(port, "")},
        "slash": {("token", "issuer"): d.portal.rstrip("/")},
        "old_issuer": {("token", "issuer"): d.portal.replace("//sso.", "//login.")},
        "other_audience": {("token", "audience"): address},
        "stale_file": {("token", "keys"): stale_keys_file(d)},
        "pinned": {("token", "key_id"): d.kids["retired"]},
        "never_refreshed": {("token", "keys_refresh"): "never"},
        "scope": {("provider", "scope"): "openid profile email"},
        "claim": {("access", "groups_claim"): "roles"},
        "old_group": {("access", "allowed_group"): d.old_group},
    }[d.faults[ticket]]


def stale_keys_file(d: Data) -> str:
    return f"{APPS_DIR}/{d.apps['keys']}-keys.json"


def given_app(d: Data, ticket: str) -> str:
    sections = right_app(d, ticket)
    for (section, setting), value in fault_of(d, ticket).items():
        sections[section][setting] = value
    return app_config(sections)


def demo_app(d: Data) -> str:
    """The application of part 3: it uses the provider the student configures."""
    return app_config({
        "application": {"name": "demo", "address": d.app3, "port": 443, "certificate": TLS_CERT, "key": TLS_KEY},
        "provider": {"issuer": d.portal3, "client_id": "demo", "client_secret": d.demo_secret,
                     "redirect_uri": f"{d.app3}/callback", "scope": "openid profile email groups"},
        "token": {"issuer": d.portal3, "audience": "demo", "keys": "provider", "keys_refresh": "hourly",
                  "keys_cache": f"{APPS_CACHE}/demo.json"},
        "access": {"groups_claim": "groups", "allowed_group": "*"}})


def app_tokens(d: Data, ticket: str) -> dict:
    """The ID tokens the evaluation hands to an application: one it must take, the others forged."""
    member = d.person(d.member)
    claims = {"iss": d.portal, "aud": d.apps[ticket], "sub": d.member, "name": member.name, "email": member.mail,
              "groups": [d.group, COMPANY], "iat": LONG_AGO, "exp": FAR}
    good = sign_token(claims, d.keys["idp"][0], d.kids["idp"])
    return {
        "good": good,
        "altered": altered_token(good, sub=d.other),
        "stranger": sign_token(claims, d.keys["stranger"][0], d.kids["idp"]),
        "no_algorithm": sign_token(claims, "", d.kids["idp"], "none"),
        "other_issuer": sign_token({**claims, "iss": f"https://sso.elsewhere.{d.domain}/"}, d.keys["idp"][0],
                                   d.kids["idp"]),
        "other_client": sign_token({**claims, "aud": d.site4}, d.keys["idp"][0], d.kids["idp"]),
        "expired": sign_token({**claims, "exp": PAST}, d.keys["idp"][0], d.kids["idp"]),
    }


# ---------------------------------------------------------------------------
# the reference solutions: the text of the last hint, of the solution and of the state
# ---------------------------------------------------------------------------


def _heredoc(command: str, text: str, mark: str = "EOF") -> list:
    return [f"{command} <<'{mark}'"] + text.rstrip("\n").split("\n") + [mark]


def authorize_url(d: Data, client_id: str, scope: str, nonce: str, challenge: str = "") -> str:
    query = {"response_type": "code", "client_id": client_id, "redirect_uri": d.desk_callback, "scope": scope,
             "state": "abc123", "nonce": nonce}
    if challenge:
        query.update(code_challenge=challenge, code_challenge_method="S256")
    return f"{d.portal}oauth2/authorize?{urlencode(query, quote_via=quote)}"


def _userinfo(d: Data, file: str) -> list:
    return [f"curl -s -H \"Authorization: Bearer $(jq -r .access_token {file})\" {d.portal}oauth2/userinfo; echo"]


def token_confidential(d: Data) -> list:
    return [f"curl -s -u {d.confidential}:{d.confidential_secret} -d grant_type=authorization_code \\",
            f"  -d redirect_uri={d.desk_callback} -d code=\"$code\" {d.portal}oauth2/token > {CONFIDENTIAL_FILE}"
            ] + _userinfo(d, CONFIDENTIAL_FILE)


PKCE_LINES = ["verifier=$(openssl rand -hex 32)",
              "challenge=$(printf %s \"$verifier\" | openssl dgst -sha256 -binary | basenc --base64url | tr -d =)"]


def token_public(d: Data) -> list:
    return [f"curl -s -d client_id={d.public} -d code_verifier=\"$verifier\" -d grant_type=authorization_code \\",
            f"  -d redirect_uri={d.desk_callback} -d code=\"$code\" {d.portal}oauth2/token > {PUBLIC_FILE}"
            ] + _userinfo(d, PUBLIC_FILE)


def sol_part3(d: Data) -> list:
    return [
        "cd /root",
        "openssl genrsa -out oidc.key 2048",
        "openssl rsa -in oidc.key -pubout -out oidc.pub",
        f"llng set portal {d.portal3} domain {d.domain} securedCookie 1",
        "llng set authentication LDAP userDB Same passwordDB Null ldapServer ldap://ldap \\",
        f"  ldapBase ou=people,{d.suffix} ldapGroupBase ou=groups,{d.suffix} \\",
        f"  managerDn {d.service_dn} managerPassword {d.directory_password}",
        "llng set issuerDBOpenIDConnectActivation 1 oidcServiceKeyIdSig key1 \\",
        "  oidcServicePrivateKeySig \"$(cat oidc.key)\" oidcServicePublicKeySig \"$(cat oidc.pub)\"",
        "o=oidcRPMetaDataOptions",
        f"llng addKey $o/demo ${{o}}ClientID demo $o/demo ${{o}}ClientSecret {d.demo_secret} \\",
        f"  $o/demo ${{o}}RedirectUris {d.app3}/callback $o/demo ${{o}}IDTokenSignAlg RS256 \\",
        f"  $o/demo ${{o}}BypassConsent 1 $o/demo ${{o}}Rule \"inGroup('{d.group}')\"",
        "llng addKey oidcRPMetaDataExportedVars/demo name cn oidcRPMetaDataExportedVars/demo email mail \\",
        "  oidcRPMetaDataExportedVars/demo groups groups",
    ]


def _protected(path: str, *requirements: str) -> str:
    lines = "".join(f"        Require {r}\n" for r in requirements)
    return f"    <Location {path}>\n        AuthType openid-connect\n{lines}    </Location>\n"


def client_site(d: Data, site: str, host: str, secret: str, callback: str, more: str) -> str:
    """The complete site of a client of ``idp`` (parts 4 and 5)."""
    return (f"<VirtualHost *:443>\n    ServerName {host}\n{tls_lines(TLS_CERT, TLS_KEY)}    DocumentRoot /var/www/{site}\n\n"
            f"    OIDCProviderMetadataURL {d.portal}.well-known/openid-configuration\n"
            f"    OIDCClientID {site}\n"
            f"    OIDCClientSecret {secret}\n"
            f"    OIDCRedirectURI https://{host}{callback}\n"
            f"    OIDCCryptoPassphrase {secret[:12]}-cookies\n"
            f"{more}{_protected(callback, 'valid-user')}</VirtualHost>\n")


def sol_part4(d: Data) -> list:
    more = ("    OIDCScope \"openid profile email groups\"\n"
            "    OIDCRemoteUserClaim sub\n"
            f"    OIDCSessionInactivityTimeout {d.idle_minutes * 60}\n"
            f"    OIDCSessionMaxDuration {d.session_hours * 3600}\n"
            + _protected(f"/{d.page4}/", "valid-user") + _protected(f"/{d.group_page4}/", f"claim groups:{d.group}"))
    return (_heredoc(f"cat > {APACHE_SITES}/{d.site4}.conf", client_site(d, d.site4, d.host4, d.secret4, d.callback4,
                                                                       more))
            + ["a2enmod auth_openidc", "apache2ctl configtest && systemctl restart apache2"])


def registration(d: Data, site: str, host: str, secret: str) -> dict:
    """The document that registers a site of part 5 through the API of ``idp``."""
    base = f"https://{host}"
    return {"confKey": site, "clientId": site, "redirectUris": [base + d.callback5],
            "options": {"clientSecret": secret, "IDTokenSignAlg": "RS256", "bypassConsent": 1,
                        "postLogoutRedirectUris": [base + GOODBYE], "logoutBypassConfirm": 1, "logoutType": "back",
                        "logoutUrl": f"{base}{d.callback5}?logout=backchannel", "logoutSessionRequired": 1}}


def sol_part5(d: Data) -> list:
    lines = [f"api={d.api}", f"account={d.api_user}:{d.api_password}"]
    for site, host, secret in ((d.site5a, d.host5a, d.secret5a), (d.site5b, d.host5b, d.secret5b)):
        lines += [f"curl -s -u $account -X DELETE $api/{site} > /dev/null"]
        lines += _heredoc("curl -s -u $account -H 'Content-Type: application/json' -d @- $api",
                          json.dumps(registration(d, site, host, secret), indent=2))
        out = quote(f"https://{host}{GOODBYE}", safe="")
        more = ("    OIDCRemoteUserClaim sub\n" + _protected(f"/{d.page5}/", "valid-user")
                + f"    Redirect {LOGOUT} \"https://{host}{d.callback5}?logout={out}\"\n")
        lines += _heredoc(f"cat > {APACHE_SITES}/{site}.conf", client_site(d, site, host, secret, d.callback5, more))
    return lines + ["a2enmod auth_openidc", "apache2ctl configtest && systemctl restart apache2"]


def ticket_fix(d: Data, ticket: str) -> list:
    """The commands that repair one application."""
    name, right = d.apps[ticket], right_app(d, ticket)
    lines = []
    for section, setting in fault_of(d, ticket):
        value = right[section][setting]
        lines.append(f"sed -i '/^\\[{section}\\]/,/^\\[/ s|^{setting} = .*|{setting} = {value}|' {APPS_DIR}/{name}.ini")
    return lines + [f"systemctl restart {APP_UNIT}{name}"]


def sol_part6(d: Data) -> list:
    return [line for ticket in TICKETS for line in ticket_fix(d, ticket)]


def sol_bonus(d: Data) -> list:
    site = (f"<VirtualHost *:443>\n    ServerName {d.host7}\n{tls_lines(TLS_CERT, TLS_KEY)}    DocumentRoot /var/www/{d.site7}\n\n"
            "    <Location />\n"
            f"        MellonEndpointPath {SAML_ENDPOINT}\n"
            f"        MellonSPPrivateKeyFile {SAML_DIR}/sp.key\n"
            f"        MellonSPCertFile {SAML_DIR}/sp.crt\n"
            f"        MellonSPMetadataFile {SAML_DIR}/sp.xml\n"
            f"        MellonIdPMetadataFile {SAML_DIR}/idp.xml\n"
            "        MellonUser uid\n"
            "    </Location>\n"
            f"    <Location /{d.page7}/>\n        AuthType Mellon\n        MellonEnable auth\n"
            "        Require valid-user\n    </Location>\n"
            f"    <Location /{d.group_page7}/>\n        AuthType Mellon\n        MellonEnable auth\n"
            f"        MellonCond groups {d.group}\n        Require valid-user\n    </Location>\n"
            "</VirtualHost>\n")
    return ([f"curl -s {d.portal}saml/metadata > {SAML_DIR}/idp.xml"]
            + _heredoc(f"cat > {APACHE_SITES}/{d.site7}.conf", site)
            + ["a2enmod auth_mellon", "apache2ctl configtest && systemctl restart apache2"])


def _script(lines) -> str:
    return "\n".join(lines)


def _code(lines, lang: str = '') -> str:
    text = _script(lines) if isinstance(lines, (list, tuple)) else lines
    return f"\n```{lang}\n{text.rstrip(chr(10))}\n```\n"


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "desk": {"image": IMAGE, "color": "lightblue", "weight": WEIGHTS["desk"]},
        "idp": {**INIT, "color": "orange", "allow_connection": False, "weight": WEIGHTS["idp"]},
        "ldap": {"image": IMAGE, "color": "lightgrey", "allow_connection": False, "weight": WEIGHTS["ldap"]},
        "sso3": {**INIT, "color": "lightyellow", "weight": WEIGHTS["sso3"]},
        "app3": {"image": IMAGE, "color": "lightgrey", "allow_connection": False, "weight": WEIGHTS["app3"]},
        "app4": {**INIT, "color": "lightgreen", "weight": WEIGHTS["app4"]},
        "app5": {**INIT, "color": "lightgreen", "weight": WEIGHTS["app5"]},
        "app6": {**INIT, "color": "lightgreen", "weight": WEIGHTS["app6"]},
        "app7": {**INIT, "color": "lightgreen", "weight": WEIGHTS["app7"]},
        "probe": {"image": IMAGE, "hidden": True, "allow_connection": False, "weight": WEIGHTS["probe"]},
    }
    _network_specs = {"lan": {"mode": "switch", "color": "lightblue"}}
    _topology = {"lan": {m: 0 for m in MACHINES}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self.informations = self._informations()

    # -- the course ----------------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("One account for every application"), tag="why")
            + tr("""
A company has twenty web applications. If each of them keeps its own passwords, users choose the same one
everywhere, a stolen database opens the nineteen others, and somebody who leaves the company keeps an account
in the application everybody forgot.

**Single sign-on** (SSO) gives this work to one server. An application that needs to know its user sends the
browser to that server; the user types their password **there**, once; the browser comes back with a proof. The
application never sees the password, and the next application does not ask for it again.

Three families of protocols do this on the web, and they use different words for the same roles:

| role | OAuth 2 | OpenID Connect | SAML 2 |
|---|---|---|---|
| who signs the users in | authorization server | OpenID provider (OP) | identity provider (IdP) |
| the application | client | relying party (RP) | service provider (SP) |
| the proof | access token | ID token | assertion |

- **OAuth 2** (RFC 6749) lets an application act for a user: "this calendar program may read my contacts". It
  gives an **access token**, a key to an API. It says nothing about who the user is.
- **OpenID Connect** (OIDC) is a thin layer above OAuth 2 that answers this question: the provider also gives
  an **ID token**, a signed document about the user.
- **SAML 2** is older, made of XML, and still in many companies and universities.

The provider does not keep the accounts itself: it checks the passwords in the directory of the company (LDAP,
Active Directory), and reads there the name, the address and the groups of the user.
""")
            + info_subtitle(tr("The authorization code flow"), tag="flow")
            + tr("""
A client must first be **registered** at the provider. The registration holds its **client identifier**, its
**secret**, and its **redirect addresses**: the only addresses where the provider will send a user back.

```
 browser                      application                 provider
    | -- 1. GET /private --------> |                         |
    | <- 2. go to the provider --- |                         |
    | -- 3. GET /authorize?... ----------------------------> |
    | <------------------- 4. login page, password --------> |
    | <- 5. go back to the application, with a code -------- |
    | -- 6. GET /callback?code=... |                         |
    |                              | -- 7. code + secret --> |
    |                              | <- 8. the tokens ------ |
    | <- 9. the page ------------- |                         |
```

**The request (3)** is an ordinary address that the browser opens:

```
https://sso.example.com/oauth2/authorize?response_type=code
    &client_id=intranet
    &redirect_uri=https%3A%2F%2Fwww.example.com%2Fcallback
    &scope=openid%20email
    &state=af0ifjsldkj
    &nonce=n-0S6_WzA2Mj
```

(on one line; the values are URL-encoded: `%3A` is `:`, `%2F` is `/`, `%20` is a space)

- `response_type=code` asks for this flow;
- `scope` lists what is asked. `openid` is what makes it an OpenID Connect request: without it there is no ID
  token;
- `state` is a random value the application invents and finds again in the answer (5). It proves that the answer
  belongs to a sign-in started **by this browser**;
- `nonce` is another random value, which the provider copies **into the ID token**. It proves that the token was
  made for this sign-in.

**The answer (5)** sends the browser to the redirect address, with the code added:
`https://www.example.com/callback?code=4f9c...&state=af0ifjsldkj` (in any order, and a provider may add other
parameters). The code went through the browser, so it may have been seen: it is worth nothing alone, serves **once**,
and lives one minute or so.

**The exchange (7, 8)** goes directly from the application to the provider, where nobody else sees it. It is a
`POST` of a form; the client proves who it is with its identifier and its secret, usually as HTTP Basic
authentication:

```
curl -u intranet:SECRET \\
  -d grant_type=authorization_code \\
  -d code=4f9c... \\
  -d redirect_uri=https://www.example.com/callback \\
  https://sso.example.com/oauth2/token
```

`redirect_uri` must be the one of the request, written plainly here: `-d` sends the text as it is. The reply is a JSON
object:

```
{"access_token": "...", "token_type": "Bearer", "expires_in": 3600, "id_token": "eyJ..."}
```

A refused exchange answers `invalid_client` (identifier or secret) or `invalid_grant` (a code already used, too
old, or asked with another redirect address): ask for a new code.

**The user information.** With the access token, the client may ask the provider more about the user:

```
curl -H "Authorization: Bearer ACCESS_TOKEN" https://sso.example.com/oauth2/userinfo
```
""")
            + info_subtitle(tr("A client that cannot keep a secret: PKCE"), tag="pkce")
            + tr("""
A program installed on a phone, a command-line tool or a page of JavaScript cannot hide a secret: every copy
contains it. Such a client is registered as **public**, without a secret. Then whoever catches the code could
exchange it.

**PKCE** (RFC 7636, pronounced "pixy") replaces the fixed secret by one invented for each sign-in:

1. the client draws a random text of 43 to 128 characters, the **verifier**, and keeps it;
2. it sends the hash of the verifier, the **challenge**, in the authorization request:
   `code_challenge=...&code_challenge_method=S256`;
3. it sends the verifier itself in the exchange: `code_verifier=...`, with `client_id=...` in the form since there
   is no Basic authentication.

The provider hashes the verifier and compares. Whoever saw the request and the code knows the challenge, and cannot
find the verifier from it.

The challenge is the SHA-256 hash of the verifier, **as 32 bytes**, written in base64url without the final `=`.
In a shell:

```
verifier=$(openssl rand -hex 32)
challenge=$(printf %s "$verifier" | openssl dgst -sha256 -binary | basenc --base64url | tr -d =)
```

(`printf %s`: `echo` would add a newline to the text, and the hash would be another one.)

PKCE is now recommended for every client, with or without a secret.
""")
            + info_subtitle(tr("Reading and checking a token"), tag="token")
            + tr("""
An ID token is a **JWT** (JSON Web Token, RFC 7519): three parts separated by dots, each in base64url.

```
eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0 . eyJpc3MiOiJodHRwczovL3Nzby5l... . Q2hsb2UuLi4
            header                                 claims                 signature
```

The header says how it is signed: `{"alg": "RS256", "kid": "k1"}`. The second part holds the **claims**:

| claim | meaning |
|---|---|
| `iss` | the issuer: the address of the provider |
| `sub` | the subject: the user |
| `aud` | the audience: the client it was made for, a text **or a list** |
| `exp`, `iat`, `nbf` | expires at, issued at, not valid before (seconds since 1970) |
| `nonce` | the value sent in the request |

To read one in a shell: `cut -d. -f2 token.txt | basenc --base64url -d 2>/dev/null | jq .`

**Reading is not checking.** Base64 is not encryption, and anybody can write three parts separated by dots. A
program that receives a token must refuse it unless **all** of this is true:

1. the **algorithm** is the one it expects. `alg` is written by whoever made the token: with `none` there is no
   signature at all; with `HS256` the signature is a hash with a shared secret, and an attacker signs with the only
   thing they know, the **public** key of the provider, hoping that the program uses it as that secret;
2. the **signature** is right, with the key of the provider that `kid` names. An unknown key is a refusal;
3. `iss` is **exactly** the expected provider, to the last character;
4. `aud` contains its own client identifier: a token made for another application is a true token, and it is not
   for you;
5. `exp` is there and is not past, and `nbf`, if it is there, is not in the future. A minute of tolerance covers
   the difference between two clocks.

Nobody writes the cryptography themselves. In Python, the library `jwcrypto` does most of it:

```
from jwcrypto import jwk, jwt

keys = jwk.JWKSet.from_json(text_of_the_key_set)
checked = jwt.JWT(jwt=token, key=keys, algs=["RS256"], check_claims={"iss": "...", "aud": "...", "exp": None})
checked.claims          # the claims, a JSON text
```

It raises an exception when a check fails. `algs` lists the algorithms accepted; `check_claims` the claims that
must be there, with their value (`None`: any value; `exp` is then compared with the current time). A claim that is
not listed in `check_claims` is not checked.

In a shell, `jose` checks the signature and `jq` reads the claims; the other checks are yours:

```
tr -d '\\n' < token.txt | jose jws ver -i - -k keys.json -O -
```

It does not accept a newline after the token, hence the `tr`. It prints the claims **even when the signature is wrong**:
only its exit status tells.
""")
            + info_subtitle(tr("Discovery and keys"), tag="discovery")
            + tr("""
A provider describes itself at a fixed place under its issuer address:

```
curl -s https://sso.example.com/.well-known/openid-configuration | jq .
```

The document gives `issuer` (what the tokens will say, to the last `/`), the addresses `authorization_endpoint`,
`token_endpoint`, `userinfo_endpoint`, `end_session_endpoint`, and `jwks_uri`: the **key set** (JWKS), the public
keys that check its signatures. A client needs only the issuer address and finds everything else.

Each key has an identifier, `kid`. A provider **rotates** its keys: it publishes a new one, signs with it, and
withdraws the old one some time later. A client that reads the key set again when it needs to does not notice. A
client that keeps a copy for ever, or that was told to accept one key only, stops working that day.
""")
            + info_subtitle(tr("Claims, scopes and groups"), tag="claims")
            + tr("""
The application asks for **scopes**, the provider answers with **claims**. Some scopes are standard: `profile`
gives `name` and a few others, `email` gives `email`. Others are chosen by the provider: there is no standard
scope for the groups of a user, and a provider often has a scope `groups` that gives a claim `groups`, a list of
names.

A claim appears only if the provider was told to give it to this client, **and** if the client asked for its scope.
The provider may put it in the ID token, or keep it for `userinfo`: a claim that is not in the token may still be
there.

Two places can decide who enters:

- the **provider**, which refuses to send some users to this client: the application never sees them;
- the **application**, which receives everybody and looks at the claim `groups`.
""")
            + info_subtitle(tr("A provider with LemonLDAP::NG"), tag="lemonldap")
            + tr("""
LemonLDAP::NG is a free SSO server. Its **portal** is the web site where the users sign in; it speaks OpenID Connect,
SAML and CAS. Its configuration is a set of keys, changed on a web page (the *Manager*) or from the command line
(`lemonldap-ng-cli`, in `/usr/share/lemonldap-ng/bin` on Debian):

```
lemonldap-ng-cli get portal authentication          show some keys
lemonldap-ng-cli set portal https://sso.example.com/ domain example.com
lemonldap-ng-cli addKey KEY SUBKEY VALUE            add an entry to a key that is a table
lemonldap-ng-cli delKey KEY SUBKEY                  remove it
lemonldap-ng-cli info                               the number and the date of the configuration
lemonldap-ng-cli rollback                           go back to the one before
```

Several pairs may follow `set`, and several triples `addKey`. Each change makes a new numbered configuration, which
the portal reads within a second or two. Values with spaces or parentheses need quotes.

**The portal and the accounts.**

| key | value |
|---|---|
| `portal` | the address of the portal, with its final `/`. It is also the **issuer** of the tokens |
| `domain` | the domain of its cookie, `example.com` |
| `securedCookie` | `1`: the cookie travels over HTTPS only |
| `authentication` | where the passwords are checked. A fresh installation has `Demo`: three known accounts (`dwho`, `rtyler`, `msmith`) whose password is their name. `LDAP`: a directory |
| `userDB` | where the names and the groups are read; `Same`: at the same place |
| `passwordDB` | where the users change their password; `Null`: nowhere |
| `ldapServer`, `ldapBase` | the directory, `ldap://ldap.example.com`, and the branch of the users |
| `managerDn`, `managerPassword` | the account the portal uses to search the directory |
| `ldapGroupBase` | the branch of the groups (`groupOfNames` entries by default) |

The session of a user then has variables: `uid`, `cn`, `mail`, and `groups`, the names of their groups.

**The OpenID Connect issuer.**

| key | value |
|---|---|
| `issuerDBOpenIDConnectActivation` | `1` turns it on |
| `oidcServicePrivateKeySig`, `oidcServicePublicKeySig` | the RSA key pair that signs, the **contents** of two PEM files: `"$(cat file.key)"` |
| `oidcServiceKeyIdSig` | its identifier, the `kid` of the tokens: any short name |

`openssl genrsa` makes the private key, `openssl rsa -pubout` writes its public half.

**A client** has a short name of your choice, and its options are in a table of tables:
`addKey oidcRPMetaDataOptions/NAME OPTION VALUE`, where the options are

| option | value |
|---|---|
| `oidcRPMetaDataOptionsClientID`, `oidcRPMetaDataOptionsClientSecret` | its identifier and its secret |
| `oidcRPMetaDataOptionsRedirectUris` | its redirect addresses, separated by spaces |
| `oidcRPMetaDataOptionsIDTokenSignAlg` | `RS256`. Without it the client gets no ID token (`server_error`) |
| `oidcRPMetaDataOptionsBypassConsent` | `1`: do not ask the user whether they agree to share their information |
| `oidcRPMetaDataOptionsRule` | who may use it: an expression such as `inGroup('sales')`. Without it, everybody |

The claims it receives are in another table, one entry per claim, whose value is a variable of the session:
`addKey oidcRPMetaDataExportedVars/NAME email mail`.
""")
            + info_subtitle(tr("Apache as a client: mod_auth_openidc"), tag="apache")
            + tr("""
With the module `auth_openidc`, Apache does the whole flow itself. The site behind it receives only users who are
signed in, and needs no code for it. In the site (`<VirtualHost>`):

```
OIDCProviderMetadataURL https://sso.example.com/.well-known/openid-configuration
OIDCClientID            intranet
OIDCClientSecret        SECRET
OIDCRedirectURI         https://www.example.com/callback
OIDCCryptoPassphrase    any-long-private-text
OIDCScope               "openid email"

<Location /callback>
    AuthType openid-connect
    Require valid-user
</Location>
<Location /private/>
    AuthType openid-connect
    Require valid-user
</Location>
```

- `OIDCRedirectURI` is the registered redirect address. It is **not a page of yours**: the module answers there
  itself. No file must exist at this place, and the module must cover it, hence the first `<Location>`.
- `OIDCCryptoPassphrase` protects the cookies of the module.
- Everything outside the `<Location>` blocks stays open.

**What the site receives.** The claims arrive as request headers and as variables: `OIDC_CLAIM_email`,
`OIDC_CLAIM_name`... On a protected page the module removes the headers of the same names that the browser would
send. `REMOTE_USER` is made from the claim `sub` **and the name of the provider** (`carol@sso.example.com`): with
several providers two people may have the same `sub`. `OIDCRemoteUserClaim sub` keeps the claim alone.

**Who may enter.** `Require claim NAME:VALUE` accepts the users whose claim has this value, or whose list contains
it: `Require claim groups:sales`. A user who is refused gets an error, not a new login page.

**How long.** The module keeps its own session, apart from the one of the provider:
`OIDCSessionInactivityTimeout` closes it after so many **seconds** without a request (300 by default),
`OIDCSessionMaxDuration` after so many seconds in any case (8 hours by default).

Enable the module with `a2enmod auth_openidc`; check with `apache2ctl configtest`; the messages are in
`/var/log/apache2/error.log`.
""")
            + info_subtitle(tr("Sessions, and signing out"), tag="logout")
            + tr("""
After a sign-in there are **several sessions**: one at the provider, which is why the second application asks for
nothing, and one in each application. Closing one leaves the others. A user who clicks *Sign out* in one application
and leaves the computer has often closed nothing at all: one click on *Sign in* and the provider, whose session is
still open, lets the next person in.

A complete sign-out has two halves:

1. **the application closes its session and sends the browser to the provider** (`end_session_endpoint`), which
   closes its own and sends the browser back to a page of the application. This page must be registered, as the
   redirect address is: it is the *post-logout* address, and it must be open to everybody;
2. **the provider tells the other applications.** With **back-channel logout** it calls each of them directly, with a
   signed *logout token* that names the session to close. The browser is not involved. The address to call is part of
   the registration of each client.

**With mod_auth_openidc**, everything goes through the redirect address:

- `REDIRECT-ADDRESS?logout=PAGE` starts a sign-out: `PAGE` is the address of the final page, URL-encoded
  (`https%3A%2F%2Fwww.example.com%2Fbye.html`). A site gives its users a simpler address with
  `Redirect /logout "https://www.example.com/callback?logout=https%3A%2F%2F..."`;
- `REDIRECT-ADDRESS?logout=backchannel` is the address the provider calls.

**Registering a client through the API of LemonLDAP::NG.** The administrators of a provider can let others manage
their own clients through its API, with an account:

```
API=https://sso.example.com:8443/api/v1/providers/oidc/rp

curl -u ACCOUNT -H 'Content-Type: application/json' -d @client.json $API          register
curl -u ACCOUNT $API/intranet                                                     read it back
curl -u ACCOUNT -H 'Content-Type: application/json' -X PATCH -d @part.json $API/intranet     change
curl -u ACCOUNT -X DELETE $API/intranet                                           remove
```

where `client.json` is:

```
{
  "confKey": "intranet",
  "clientId": "intranet",
  "redirectUris": ["https://www.example.com/callback"],
  "options": {
    "clientSecret": "SECRET",
    "IDTokenSignAlg": "RS256",
    "bypassConsent": 1,
    "postLogoutRedirectUris": ["https://www.example.com/bye.html"],
    "logoutBypassConfirm": 1,
    "logoutType": "back",
    "logoutUrl": "https://www.example.com/callback?logout=backchannel",
    "logoutSessionRequired": 1
  }
}
```

`confKey` is the name of the client in the API. `logoutType` is `back` for back-channel; without
`logoutBypassConfirm` the provider asks the user to confirm the sign-out. A registration answers
`Successful operation`, a change or a removal nothing at all; an error says which value is wrong.
""")
            + info_subtitle(tr("SAML with mod_auth_mellon"), tag="saml")
            + tr("""
SAML plays the same scene with other words. The application (the **service provider**) sends the browser to the
**identity provider** with a request; the browser comes back with an **assertion**, an XML document about the user,
signed. There is no exchange behind the scenes: the assertion itself travels through the browser, in a form that posts
itself.

Neither side needs a shared secret. Each publishes its **metadata**, an XML file with its name (the *entity ID*), its
addresses and its certificate, and each is given the file of the other. With LemonLDAP::NG the metadata are at
`https://sso.example.com/saml/metadata`.

In Apache the module `auth_mellon` is the service provider:

```
<Location />
    MellonEndpointPath      /mellon
    MellonSPPrivateKeyFile  /etc/apache2/saml/sp.key
    MellonSPCertFile        /etc/apache2/saml/sp.crt
    MellonSPMetadataFile    /etc/apache2/saml/sp.xml
    MellonIdPMetadataFile   /etc/apache2/saml/idp.xml
    MellonUser              uid
</Location>
<Location /private/>
    AuthType Mellon
    MellonEnable auth
    Require valid-user
</Location>
```

- under `MellonEndpointPath` the module answers itself, as at the redirect address of OpenID Connect; the path must be
  the one of the addresses written in `sp.xml`;
- the **attributes** of the assertion play the role of the claims; the site receives them as `MELLON_name` variables.
  `MellonUser` chooses the one that becomes `REMOTE_USER` (by default the *name ID*, often a random identifier);
- `MellonCond ATTRIBUTE VALUE` accepts only the users who have this value.

A provider that speaks both protocols has **one** session per user: signed in by OpenID Connect, they enter a SAML
application without a password.
""")
            + info_subtitle(tr("When it does not work"), tag="diagnosis")
            + tr("""
Follow the browser: the step where it stops says whom to ask.

| what the user sees | where to look |
|---|---|
| an error page **of the provider**, before or after the password | the request: unknown client, redirect address that is not registered, user not allowed. Compare the address bar with the registration |
| back at the application, "sign-in failed" | the exchange or the token: the journal of the **application** says which check refused it |
| signed in, but "you may not enter" | the claims: were they asked, given, read under the right name, compared with the right value? |
| works for some time, then not for anybody | something changed at the provider: its keys, its address |

- The registration and the application must agree **to the character**: `https` and `http`, a port, a final `/`.
- The discovery document says what the provider really is; the key set, which keys it uses today.
- Decode the token and look at it before guessing.
- Most programs have a setting that turns a check off (`verify = no`). It makes the error disappear, and the
  protection with it: from that day the application lets in whoever writes their own token. **A check that fails is
  telling you what is wrong: repair the cause.**
""")
        )

    # -- the states ------------------------------------------------------------------------------

    def hosts_content(self) -> str:
        d = self.data
        return "\n".join(["127.0.0.1 localhost"] + [
            " ".join([d.ip(m)] + d.names.get(m, []) + [m]) for m in MACHINES if m != "probe"]) + "\n"

    def _site(self, machine: str, site: str, host: str, pages: dict, step: int):
        """A given site of Apache over HTTPS, open to everybody: ``{path: (title, variable of the name, of the
        mail)}`` for the pages that show their visitor."""
        self.file(machine, f"{APACHE_SITES}/{site}.conf",
                  GIVEN_SITE.format(host=host, tls=tls_lines(TLS_CERT, TLS_KEY), site=site), step=step)
        self.file(machine, f"/var/www/{site}/index.html",
                  PLAIN_PAGE.format(site=site, text="The home page, open to everybody."), step=step)
        for path, (name, mail) in pages.items():
            text = WHO_PAGE.replace("{site}", site).replace("{page}", path).replace("{name}", name)
            self.file(machine, f"/var/www/{site}/{path}/index.php", text.replace("{mail}", mail), step=step)

    def _start_sites(self, machine: str, sites: list, step: int):
        self.cmd(machine, "a2dissite -q 000-default >/dev/null 2>&1; a2enmod -q ssl headers >/dev/null; "
                          f"a2ensite -q {' '.join(sites)} >/dev/null; echo 'ServerName {machine}' > "
                          "/etc/apache2/conf-available/name.conf; a2enconf -q name >/dev/null; "
                          "systemctl enable apache2 >/dev/null 2>&1; systemctl restart apache2", step=step, timeout=60)

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            self.file(m, "/etc/hosts", self.hosts_content())
            self.file(m, "/etc/resolv.conf", "")
            self.file(m, CA_FILE, d.ca_cert)
            self.cmd(m, "update-ca-certificates >/dev/null 2>&1", timeout=60)
        for m in SYSTEMD:
            self.cmd(m, WAIT_FOR_SYSTEMD_CMD, timeout=60)
        for m, (cert, key) in d.certs.items():
            self.file(m, TLS_CERT, cert, permissions=0o644, step=2)
            self.file(m, TLS_KEY, key, permissions=0o600, step=2)

        # -- ldap: the directory, read by the account of the providers alone
        self.file("ldap", "/root/config.ldif", render_slapd_config_ldif(
            d.suffix, f"cn=admin,{d.suffix}", ssha_hash(secrets.token_hex(16)), max_size=67108864,
            access=("to attrs=userPassword by anonymous auth by * none",
                    f"to * by dn.exact=\"{d.service_dn}\" read by anonymous auth by * none")), permissions=0o600, step=2)
        self.file("ldap", "/root/people.ldif", directory_ldif(
            d.domain, [d.person(p[0]) for p in d.people], d.groups, d.service_dn, d.directory_password),
            permissions=0o600, step=2)
        self.cmd("ldap", "pkill -x slapd; rm -rf /etc/ldap/slapd.d /var/lib/ldap; "
                         "mkdir -p /etc/ldap/slapd.d /var/lib/ldap /run/slapd; "
                         "slapadd -n 0 -F /etc/ldap/slapd.d -l /root/config.ldif && "
                         "slapadd -n 1 -F /etc/ldap/slapd.d -l /root/people.ldif; "
                         "chown -R openldap:openldap /etc/ldap/slapd.d /var/lib/ldap /run/slapd; "
                         "slapd -h ldap:/// -u openldap -g openldap -F /etc/ldap/slapd.d; "
                         "rm -f /root/config.ldif /root/people.ldif", step=2, timeout=60)

        # -- idp: the given provider, its portal and its API
        host = d.names["idp"][0]
        # the command line of LemonLDAP becomes www-data before it reads its file
        self.file("idp", IDP_CONFIG, json.dumps(idp_config(d)), permissions=0o600, owner="www-data:www-data", step=2)
        self.file("idp", f"{APACHE_SITES}/portal.conf", provider_portal_site(host, TLS_CERT, TLS_KEY), step=2)
        self.file("idp", f"{APACHE_SITES}/api.conf", provider_api_site(
            host, TLS_CERT, TLS_KEY, [d.site5a, d.site5b], "/etc/apache2/api.users"), step=2)
        self.file("idp", "/etc/apache2/api.users", basic_auth_line(d.api_user, d.api_password), step=2)
        self._provider("idp", ["portal", "api"], f"{CLI} -yes 1 merge {IDP_CONFIG}")

        # -- sso3: the provider to configure: its site, the default configuration, a short name for the command
        self.file("sso3", f"{APACHE_SITES}/portal.conf", provider_portal_site(d.names["sso3"][0], TLS_CERT, TLS_KEY),
                  step=2)
        self.file("sso3", LLNG, f"#!/bin/sh\n# lemonldap-ng-cli, which asks nothing\nexec {CLI} -yes 1 \"$@\"\n",
                  permissions=0o755, step=2)
        self._provider("sso3", ["portal"], "true")

        # -- the given applications
        for m in ("app3", "app6"):
            self.file(m, APP_PATH, app_source(), permissions=0o755, step=2)
        self.file("app3", f"{APPS_DIR}/demo.ini", demo_app(d), permissions=0o600, step=2)
        self.cmd("app3", f"setsid python3 {APP_PATH} {APPS_DIR}/demo.ini >/var/log/demo.log 2>&1 </dev/null &", step=2)
        self.file("app6", f"/etc/systemd/system/{APP_UNIT}.service", APP_SERVICE, step=2)
        for ticket, name in d.apps.items():
            self.file("app6", f"{APPS_DIR}/{name}.ini", given_app(d, ticket), permissions=0o600, step=2)
        stale = json.dumps(jwks({d.kids["retired"]: d.keys["retired"][1]})) + "\n"
        if d.faults["keys"] == "stale_file":
            self.file("app6", stale_keys_file(d), stale, step=2)
        if d.faults["keys"] == "never_refreshed":
            self.file("app6", f"{APPS_CACHE}/{d.apps['keys']}.json", stale, step=2)
        units = " ".join(APP_UNIT + name for name in d.apps.values())
        self.cmd("app6", f"systemctl daemon-reload; systemctl enable --now {units} >/dev/null 2>&1", step=2, timeout=60)

        # -- the sites to protect
        claims = ("OIDC_CLAIM_name", "OIDC_CLAIM_email")
        self._site("app4", d.site4, d.host4, {d.page4: claims, d.group_page4: claims}, step=2)
        self._start_sites("app4", [d.site4], step=2)
        for site, host in ((d.site5a, d.host5a), (d.site5b, d.host5b)):
            self._site("app5", site, host, {d.page5: claims}, step=2)
            self.file("app5", f"/var/www/{site}{GOODBYE}", PLAIN_PAGE.format(site=site, text="You are signed out."),
                      step=2)
        self._start_sites("app5", [d.site5a, d.site5b], step=2)
        attributes = ("MELLON_name", "MELLON_mail")
        self._site("app7", d.site7, d.host7, {d.page7: attributes, d.group_page7: attributes}, step=2)
        self.file("app7", f"{SAML_DIR}/sp.key", d.saml_key, permissions=0o640, owner="root:www-data", step=2)
        self.file("app7", f"{SAML_DIR}/sp.crt", d.saml_cert, step=2)
        self.file("app7", f"{SAML_DIR}/sp.xml", sp_metadata(
            d.saml_entity, f"https://{d.host7}{SAML_ENDPOINT}", d.saml_cert), step=2)
        self._start_sites("app7", [d.site7], step=2)

        # -- desk: Firefox, the files of parts 1 and 2
        self.file("desk", FIREFOX_POLICIES, firefox_policies(), step=2)
        self.cmd("desk", f"mkdir -p {FLOW_DIR}", step=2)
        self.file("desk", CHECK_TOKEN, CHECK_TOKEN_SKELETON, permissions=0o755, step=2)
        self.file("desk", f"{TOKEN_DIR}/config.json", json.dumps(d.samples["config"], indent=2) + "\n", step=2)
        entries = []
        for name in SAMPLE_TOKENS:
            text, user = d.samples["tokens"][name]
            self.file("desk", f"{TOKEN_DIR}/samples/{name}.jwt", text + "\n", step=2)
            self.file("desk", f"{TOKEN_DIR}/expected/{name}", f"{user}\n" if user else "", step=2)
            entries.append(CheckEntry(name=name, program=CHECK_TOKEN, expected=f"{TOKEN_DIR}/expected/{name}",
                                      command=f"{CHECK_TOKEN} {TOKEN_DIR}/config.json {TOKEN_DIR}/samples/{name}.jwt",
                                      status=0 if user else 1))
        self.file("desk", "/usr/local/bin/token-check", check_script(entries, "token-check", f"{TOKEN_DIR}/expected"),
                  permissions=0o755, step=2)

        # -- probe: the browser of the evaluation
        self.file("probe", PROBE_PATH, probe_source(), permissions=0o700, step=2)

    def _provider(self, machine: str, sites: list, configure: str):
        """Start LemonLDAP on *machine*: the example sites of Debian's configuration out (each command would warn
        about them), *configure*, then Apache with the portal."""
        first = "/var/lib/lemonldap-ng/conf/lmConf-1.json"
        self.cmd(machine, "jq '.locationRules = {} | .exportedHeaders = {} | .reloadUrls = {} | .applicationList = {}' "
                          f"{first} > /root/first.json && cat /root/first.json > {first}; rm -f /root/first.json; "
                          f"{configure} >/root/setup.log 2>&1; rm -f {IDP_CONFIG}; "
                          "a2enmod -q ssl rewrite headers fcgid >/dev/null; a2dissite -q 000-default >/dev/null 2>&1; "
                          f"a2ensite -q {' '.join(sites)} >/dev/null; echo 'ServerName {machine}' > "
                          "/etc/apache2/conf-available/name.conf; a2enconf -q name >/dev/null; "
                          "systemctl enable --now liblemonldap-ng-portal-perl.timer apache2 >/dev/null 2>&1; "
                          "systemctl restart apache2", step=2, timeout=120)

    # one helper per part, used by its solve_ state and by final: the solution of the question, as a script

    def _run_solution(self, machine: str, key: str, lines: list, step: int = 1):
        script = f"{SOLVE_DIR}/{key}.sh"
        self.file(machine, script, _script(lines) + "\n", permissions=0o700, step=step)
        self.cmd(machine, f"bash {script} > {SOLVE_DIR}/{key}.log 2>&1; rm -f {script}", allow_error=True, timeout=120,
                 step=step)

    def _solve_part1(self):
        """The sign-ins of the browser are played by the tool of the evaluation, copied then removed."""
        d = self.data
        tool = f"{SOLVE_DIR}/browser.py"
        self.file("desk", tool, probe_source(), permissions=0o700)

        def sign_in(url: str) -> list:
            return ["code=$(python3 - \"" + url + "\" <<'EOF'", "import sys, urllib.parse",
                    f"sys.path.insert(0, '{SOLVE_DIR}')", "from browser import Browser",
                    f"page = Browser().open(sys.argv[1], {d.member!r}, {d.person(d.member).password!r}, "
                    f"stop={d.desk_callback!r})",
                    "print(urllib.parse.parse_qs(urllib.parse.urlsplit(page.location).query)['code'][0])", "EOF", ")"]

        self._run_solution("desk", "part1", [f"mkdir -p {FLOW_DIR}"] + sign_in(
            authorize_url(d, d.confidential, "openid badge", d.nonce_confidential)) + token_confidential(d) + PKCE_LINES
            + sign_in(authorize_url(d, d.public, "openid locker", d.nonce_public, "CHALLENGE").replace(
                "CHALLENGE", "$challenge")) + token_public(d) + [f"rm -rf {tool} {SOLVE_DIR}/__pycache__"])

    def _solve_part2(self):
        self.file("desk", CHECK_TOKEN, CHECK_TOKEN_SOLUTION, permissions=0o755)

    def _solve_part3(self):
        self._run_solution("sso3", "part3", sol_part3(self.data))
        # the processes of the portal read a new configuration a second or two later
        self.cmd("sso3", "systemctl restart apache2; sleep 2", timeout=60, step=2)

    def _solve_part4(self):
        self._run_solution("app4", "part4", sol_part4(self.data))

    def _solve_part5(self):
        self._run_solution("app5", "part5", sol_part5(self.data))

    def _solve_part6(self):
        self._run_solution("app6", "part6", sol_part6(self.data))

    def _solve_bonus(self):
        self._run_solution("app7", "bonus", sol_bonus(self.data))

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the two token replies; the answers)",
                                                  fr="Partie 1 : solution (les deux réponses avec les jetons ; les réponses du formulaire)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the program check-token)",
                                                  fr="Partie 2 : solution (le programme check-token)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the provider of sso3 and its client)",
                                                  fr="Partie 3 : solution (le fournisseur de sso3 et son client)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the protected site of app4)",
                                                  fr="Partie 4 : solution (le site protégé d'app4)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the two sites of app5, registered and protected)",
                                                  fr="Partie 5 : solution (les deux sites d'app5, enregistrés et protégés)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the four applications repaired)",
                                                  fr="Partie 6 : solution (les quatre applications réparées)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the site of app7, by SAML)",
                                                  fr="Bonus : solution (le site d'app7, par SAML)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr("Every part and the bonus, the answers filled.",
                                                  fr="Toutes les parties et le bonus, les réponses remplies."))
    def final(self):
        """Every grade element at its maximum, bonus included (the typed answers through cheat_answers)."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_bonus()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(value) -> str:
    return str(value or '').strip()


def _id_token_ok(d: Data, reply: dict, client_id: str, nonce: str) -> bool:
    """The ID token of a saved reply: signed by idp, for this client, this sign-in and the member."""
    token = reply.get("id_token")
    claims = read_token(token)[1]
    return bool(claims) and (claims.get("iss") == d.portal and client_id in audiences(claims)
                             and claims.get("nonce") == nonce and claims.get("sub") == d.member
                             and token_signed_by(token, d.keys["idp"][1]))


def _seen(facts: dict, person: Person) -> bool:
    """A page that asked for the password, then knew its visitor."""
    return _opened(facts) and _norm(at(facts, "login")).split("@")[0] == person.login


def _opened(facts: dict) -> bool:
    """A page given after one password, whatever it says of its visitor."""
    return at(facts, "status") == 200 and at(facts, "passwords") == 1


def _refused(facts: dict) -> bool:
    """Signed in, and turned away by the site."""
    return at(facts, "passwords") == 1 and at(facts, "status") in (401, 403)


def _closed(facts: dict) -> bool:
    """The page is not given any more without a new sign-in."""
    return at(facts, "elsewhere") is True or at(facts, "status") in (401, 403)


def _user_table(d: Data) -> str:
    lines = []
    for login in (d.member, d.other):
        person = d.person(login)
        groups = ", ".join(f"`{name}`" for name, members in d.groups.items() if login in members)
        lines.append(f"| `{login}` | `{person.password}` | {person.name} | `{person.mail}` | {groups} |")
    return "\n".join(lines)


def _app_table(d: Data) -> str:
    return "\n".join(f"| `{d.apps[t]}` | `{d.app_address(t)}/callback` | `{d.app_secrets[d.apps[t]]}` | `{d.group}` |"
                     for t in TICKETS)


def _ticket_story(d: Data, ticket: str) -> dict:
    """What was changed, for the instructor, one text per language (:func:`_by_language`)."""
    (section, setting), value = next(iter(fault_of(d, ticket).items()))
    return {lang: f"`{d.apps[ticket]}`{colon} `[{section}]`, `{setting} = {value}`"
            for lang, colon in (("en", ":"), ("fr", " :"))}


def _by_language(text: TranslatedText, **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values*; a dict value gives one value per language."""
    return TranslatedText({lang: version.format(**{k: v[lang] if isinstance(v, dict) else v
                                                  for k, v in values.items()})
                           for lang, version in text.items()})


class Grade(Grade0):
    def grade(self):
        d = self.get_data()
        member, other = d.person(d.member), d.person(d.other)
        people = {"member": d.credentials(d.member), "other": d.credentials(d.other)}

        def run(machine, command, timeout=60):
            return self.test(machine, command, timeout=timeout, allow_error=True)[0]

        def probe(part, spec):
            return parse_probe(run("probe", probe_cmd(part, {**people, **spec}), timeout=90))

        # -- every test first (no short circuit: the commands are the same on every pass) --
        reply_confidential = parse_token_reply(run("desk", f"cat {CONFIDENTIAL_FILE}", timeout=10))
        reply_public = parse_token_reply(run("desk", f"cat {PUBLIC_FILE}", timeout=10))
        cases = token_cases(d)
        runs = parse_runs(run("desk", check_cmd(token_files(d), cases, timeout=10), timeout=90))
        provider = probe("provider", {
            "portal": d.portal3, "demo": ["dwho", "dwho"], "app": d.app3, "client_id": "demo",
            "elsewhere": f"{d.app3}/elsewhere"})
        site = probe("site", {
            "base": f"https://{d.host4}", "page": f"/{d.page4}/", "group_page": f"/{d.group_page4}/", "public": "/",
            "headers": ["OIDC_CLAIM_name", "OIDC_CLAIM_email"], "forged": "forged"})
        directives = parse_directives(run("app4", oidc_directives_cmd()))
        sites = probe("sites", {
            "sites": [f"https://{d.host5a}", f"https://{d.host5b}"], "page": f"/{d.page5}/", "logout": LOGOUT,
            "portal": d.portal})
        shown = {t: app_tokens(d, t) for t in TICKETS}
        apps = probe("apps", {"apps": {t: {"base": d.app_address(t), "tokens": shown[t]} for t in TICKETS}})
        saml = probe("saml", {
            "base": f"https://{d.host7}", "page": f"/{d.page7}/", "group_page": f"/{d.group_page7}/",
            "portal": d.portal})

        # -- the session -------------------------------------------------------------------------
        self.question_dummy(
            title=tr("Single sign-on: this session"),
            hash="02f5b7d84229b4a3",
            description=tr("""
The company `{domain}`, on the network `{net}`. Every service speaks HTTPS; every name is known to every machine,
and every machine trusts the authority that signed the certificates.

| machine | address | role |
|---|---|---|
| `desk` | {desk} | your workstation: parts 1 and 2, and the browser of all the others. Firefox (`firefox &`), `curl`, `jq`, `jose`, Python with `jwcrypto` |
| `idp` | {idp} | the **provider** of the company, `{portal}`. It works; you have no terminal on it |
| `ldap` | {ldap} | the directory of the company, `ldap://ldap`. No terminal |
| `sso3` | {sso3} | a second provider, `{portal3}`, installed and **not configured** (part 3) |
| `app3` | {app3} | an application that will use it, `{demo}`. No terminal |
| `app4` | {app4} | the site `https://{host4}/` (part 4) |
| `app5` | {app5} | the sites `https://{host5a}/` and `https://{host5b}/` (part 5) |
| `app6` | {app6} | four small applications (part 6) |
| `app7` | {app7} | the site `https://{host7}/` (bonus) |

**Two people of the company**, to try what you do. Both are in the directory:

| login | password | name | address | groups |
|---|---|---|---|---|
{users}

**How to work.**

- The names and the values of the sheets are **imposed**. The parts are independent: do them in any order; a part
  done gives all its points.
- To try something as another person, close the sessions first: sign out at `{portal}`, or open a private window of
  Firefox (`firefox --private-window &`).
- The machines have no Internet access; everything needed is installed.

**What the evaluation does.** A browser that you do not see signs in as these two people at your sites and
applications, reads the pages, signs out. It also shows them forged tokens. Your program of part 2 runs on tokens that
you have not seen. Nothing is left behind, except lines in the logs.
""").format(domain=d.domain, net=d.nets.lan, desk=d.ip("desk"), idp=d.ip("idp"), ldap=d.ip("ldap"), sso3=d.ip("sso3"),
            app3=d.ip("app3"), app4=d.ip("app4"), app5=d.ip("app5"), app6=d.ip("app6"), app7=d.ip("app7"),
            portal=d.portal, portal3=d.portal3, demo=f"{d.app3}/", host4=d.host4, host5a=d.host5a, host5b=d.host5b,
            host7=d.host7, users=_user_table(d))
            + instructor(_by_language(tr("""
**For the instructor.** Every question ends with its solution, a script to run on the machine it names. `final`
applies every part and the bonus (100 + 6, the two typed answers through the cheat answers); `solve_part1` to
`solve_part6` and `solve_bonus` apply one part each. The hidden machine `probe` plays the users. On `idp` and `sso3`
the start-up messages are in `/root/setup.log`, those of the portal in `/var/log/apache2/error.log`: each sign-in, each
refusal and its reason. The code words of part 1 are `{badge}` and `{locker}`. The faults of part 6:

- {address}
- {token}
- {keys}
- {access}
"""), badge=d.badge, locker=d.locker, address=_ticket_story(d, "address"), token=_ticket_story(d, "token"),
            keys=_ticket_story(d, "keys"), access=_ticket_story(d, "access"))),
        )

        # -- part 1 ---------------------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — The code flow by hand"))
        q1_answers = {"badge": d.badge, "locker": d.locker}
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Two sign-ins without an application"),
            hash="600a60c9e93f8f3d",
            description=tr("""
Sections @@ref:flow@@ and @@ref:pkce@@. On `desk` you play the application: Firefox does what the browser does, `curl`
what the application does. Two clients are registered at `{portal}`:

| client | secret | scope to ask | nonce to send |
|---|---|---|---|
| `{confidential}` | `{secret}` | `openid badge` | `{nonce1}` |
| `{public}` | none: a public client, PKCE required | `openid locker` | `{nonce2}` |

Both have the redirect address `{callback}`. **Nothing listens there**, on purpose: the browser shows an error, and
the code is in its address bar.

For each client, sign in as `{member}` and exchange the code. Save the complete reply of the token endpoint, as it
comes, in `{file1}` for the first client and in `{file2}` for the second.

Then ask the provider for the user information with each access token. Each reply holds a code word that is nowhere
else.

The provider leaves you ten minutes between a code and its exchange for these two clients; the access tokens live one
hour.
""").format(portal=d.portal, confidential=d.confidential, secret=d.confidential_secret, nonce1=d.nonce_confidential,
            public=d.public, nonce2=d.nonce_public, callback=d.desk_callback, member=d.member, file1=CONFIDENTIAL_FILE,
            file2=PUBLIC_FILE)
            + hint(tr("""
**Hint 1.** Section @@ref:flow@@ has the authorization request with its parameters and the `curl` command of the
exchange; section @@ref:pkce@@ what a public client adds to the first and changes in the second. The addresses of the
provider are in its discovery document (section @@ref:discovery@@).
"""))
            + hint(tr("""
**Hint 2.**

- Write the authorization address on one line in a file, and give it to Firefox **between quotes**: the shell would
  cut it at the first `&`.
- After the password, copy the value of `code` from the address bar: up to the next `&`, or to the end when it comes
  last.
- A code serves once, even when the exchange fails: after an error, open the authorization address again. The provider
  remembers you and answers at once.
- For the public client, make the verifier and the challenge **before** you open the address, in the shell where you
  will do the exchange. No `-u` there: `client_id` goes in the form.
- `curl -s ... > FILE` saves the reply; `jq . FILE` shows it. The nonce is inside the ID token.
"""), level=2)
            + hint(tr("""
**Hint 3.** The first client. Open this address in Firefox and sign in as `{member}`:

```
{url1}
```

then, with the code of the address bar:

```
code=THE_CODE
{code1}
```

The second client. First the verifier and the address:

```
{pkce}
echo "{url2}"
```

Open the address that is printed, then in the same shell:

```
code=THE_CODE
{code2}
```
""").format(member=d.member, url1=authorize_url(d, d.confidential, "openid badge", d.nonce_confidential),
            code1=_script(token_confidential(d)), pkce=_script(PKCE_LINES),
            url2=authorize_url(d, d.public, "openid locker", d.nonce_public, "CHALLENGE").replace(
                "CHALLENGE", "$challenge"), code2=_script(token_public(d))), level=3)
            + instructor(tr("""
**Solution.** First client: open in Firefox, as `{member}` (password `{password}`),
{url1}
copy the code of the address bar, then
{code1}
Second client:
{pkce}
open the address
{url2}
with the value of `$challenge` in it, copy the code, then
{code2}
The code words are `{badge}` (claim `badge`) and `{locker}` (claim `locker`). A wrong verifier uses the code up:
the next try with the right one answers `invalid_grant` too.
""").format(member=d.member, password=member.password,
            url1=_code(authorize_url(d, d.confidential, "openid badge", d.nonce_confidential)),
            code1=_code(["code=THE_CODE"] + token_confidential(d)), pkce=_code(PKCE_LINES),
            url2=_code(authorize_url(d, d.public, "openid locker", d.nonce_public, "CHALLENGE").replace(
                "CHALLENGE", "$challenge")), code2=_code(["code=THE_CODE"] + token_public(d)), badge=d.badge,
            locker=d.locker))
            + tr("""
**Questions.**

The code word given to the first client (claim `badge`): @@{badge:[0-9A-Za-z-]*}@@

The code word given to the second client (claim `locker`): @@{locker:[0-9A-Za-z-]*}@@
""")
            + hint(tr("""
**Hint 1.** Both code words are in the replies of the address `userinfo`, asked with the access token of each file.
They are not in the ID tokens.
""")),
            cheat_answers={"final": q1_answers, "solve_part1": q1_answers},
        )
        self.add_grade_element(title=no_tr("flow_confidential"), max_grade=6, grade_part=part1,
                               grade=6 * int(_id_token_ok(d, reply_confidential, d.confidential, d.nonce_confidential)),
                               description=tr("the reply of the first client is saved, its ID token is the right one"))
        self.add_grade_element(title=no_tr("flow_public"), max_grade=6, grade_part=part1,
                               grade=6 * int(_id_token_ok(d, reply_public, d.public, d.nonce_public)),
                               description=tr("the reply of the public client is saved, its ID token is the right one"))
        self.add_grade_element(title=no_tr("flow_badge"), max_grade=3, grade_part=part1,
                               grade=3 * int(_norm(q1.get("badge")) == d.badge),
                               description=tr("the code word given to the first client"))
        self.add_grade_element(title=no_tr("flow_locker"), max_grade=3, grade_part=part1,
                               grade=3 * int(_norm(q1.get("locker")) == d.locker),
                               description=tr("the code word given to the second client"))

        # -- part 2 ---------------------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — Checking a token"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A program that trusts nobody"),
            hash="cd9e207d7d5a6e8f",
            description=tr("""
Section @@ref:token@@. On `desk`, write the program `{program}`:

```
check-token CONFIGURATION TOKEN
```

- `CONFIGURATION` is a JSON file with the expected issuer (`issuer`), the client identifier of the application
  (`client_id`) and the key set of the provider (`jwks`): see `{dir}/config.json`;
- `TOKEN` is a file that holds one ID token.

For a token that can be trusted, it prints the user (the claim `sub`), alone on a line, and ends with the status 0.
For **any other** token it prints nothing on its standard output and ends with the status 1; the reason may go to the
error output. Only `RS256` is accepted. A token without `exp` is refused.

The file is there, in Python, and refuses everything; you may write it in another language. Sample tokens are in
`{dir}/samples`; the command `token-check` runs your program on each of them and says which ones it judges wrong. The
evaluation uses other tokens, other keys and another issuer, with every trick of the section.
""").format(program=CHECK_TOKEN, dir=TOKEN_DIR)
            + hint(tr("""
**Hint 1.** Section @@ref:token@@ has the list of the five checks and the call of `jwcrypto` that does most of them.
Compare the list with the arguments of the call: each check must come from somewhere.
"""))
            + hint(tr("""
**Hint 2.**

- `jwk.JWKSet.from_json` wants a text: `json.dumps(config["jwks"])`. The library chooses the key with `kid`, and
  accepts a list as audience.
- Without `algs`, more algorithms than yours are accepted.
- `check_claims` requires the claims it names, `exp` and `sub` too; one that may be absent, `nbf`, is better compared
  by your own code, afterwards, on the claims.
- Catch the exceptions around **everything**: a file that is not a token is a refusal, not a crash with a page of
  text. `sys.exit("text")` writes the text on the error output and ends with the status 1.
- Print `sub` at the very end, when nothing can fail any more.
"""), level=2)
            + hint(tr("""
**Hint 3.** The complete program:

```
{code}
```
""").format(code=CHECK_TOKEN_SOLUTION.rstrip()), level=3)
            + instructor(tr("""
**Solution.** `{program}` on `desk`, mode 755:
{code}
The hidden tokens: three valid ones (an audience as a list, the second key of the set); an altered one, a key of a
stranger under a known `kid`, an unknown `kid`; `none` and `HS256` with the public key as the secret; another issuer,
the right one with a few letters more, two other audiences; expired, without `exp`, `nbf` in the future. The refusals
count only when the three valid tokens are accepted, and the valid ones only when at least one bad token is refused.
""").format(program=CHECK_TOKEN, code=_code(CHECK_TOKEN_SOLUTION, "python"))),
        )
        judged = {c.key: case_ok(runs, c) for c in cases}

        def all_judged(names) -> bool:
            return all(judged[name] for name in names)

        accepts = all_judged(VALID_TOKENS)
        refuses_one = any(judged[n] for n in SIGNATURE_TOKENS + ALGORITHM_TOKENS + NAME_TOKENS + DATE_TOKENS)
        self.add_grade_element(title=no_tr("token_valid"), max_grade=4, grade_part=part2,
                               grade=4 * int(accepts and refuses_one),
                               description=tr("the valid tokens are accepted and their user printed, without accepting "
                                              "everything"))
        self.add_grade_element(title=no_tr("token_signature"), max_grade=4, grade_part=part2,
                               grade=4 * int(accepts and all_judged(SIGNATURE_TOKENS)),
                               description=tr("a changed token and the keys of a stranger are refused"))
        self.add_grade_element(title=no_tr("token_algorithm"), max_grade=3, grade_part=part2,
                               grade=3 * int(accepts and all_judged(ALGORITHM_TOKENS)),
                               description=tr("the algorithms other than RS256 are refused"))
        self.add_grade_element(title=no_tr("token_names"), max_grade=3, grade_part=part2,
                               grade=3 * int(accepts and all_judged(NAME_TOKENS)),
                               description=tr("another issuer and another audience are refused"))
        self.add_grade_element(title=no_tr("token_dates"), max_grade=2, grade_part=part2,
                               grade=2 * int(accepts and all_judged(DATE_TOKENS)),
                               description=tr("a token that is expired, not valid yet or without expiry is refused"))

        # -- part 3 ---------------------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — A provider"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Setting up a provider"),
            hash="1fc5bab8c93fa05f",
            description=tr("""
Section @@ref:lemonldap@@. On `sso3`, LemonLDAP::NG is installed with its default configuration, and Apache serves its
portal at `{portal}`. The command `llng` is `lemonldap-ng-cli` without its questions: `llng get portal`.

1. **The portal**: its address is `{portal}`, its domain `{domain}`.
2. **The accounts** are those of the directory `ldap://ldap`: the people are under `ou=people,{suffix}`, the groups
   under `ou=groups,{suffix}`. The portal reads them with the account `{dn}`, password `{password}`. The demonstration
   accounts do not work any more.
3. **OpenID Connect**: the provider is on, and signs with an RSA key pair that you make.
4. **A first client**, `demo`: secret `{secret}`, redirect address `{app}/callback`, tokens signed with `RS256`. It
   receives the claims `name`, `email` and `groups`. Whether the provider asks the users to agree is up to you.
5. **Only the members of the group `{group}`** may use this client. The provider itself refuses the others.

To try it, open `{app}/` in Firefox on `desk` and sign in as `{member}`, then as `{other}`.
""").format(portal=d.portal3, domain=d.domain, suffix=d.suffix, dn=d.service_dn, password=d.directory_password,
            secret=d.demo_secret, app=d.app3, group=d.group, member=d.member, other=d.other)
            + hint(tr("""
**Hint 1.** The tables of section @@ref:lemonldap@@ follow the order of the task: the portal and the accounts, the
issuer, the options of a client, then its claims.
"""))
            + hint(tr("""
**Hint 2.**

- Work in this order and try each step: first the portal alone, `{portal}`, with the account of `{member}`; then the
  discovery document; then the application.
- The final `/` of `portal` matters: the application expects the issuer `{portal}`.
- The keys are given by their contents: `oidcServicePrivateKeySig "$(cat FILE)"`, with the quotes.
- The options of the client have long names; a shell variable helps: `o=oidcRPMetaDataOptions`, then
  `llng addKey $o/demo "$o"ClientID demo`.
- The variable that holds the name is `cn`, the one of the address `mail`: `addKey` takes the name of the claim, then
  the variable.
- `llng get oidcRPMetaDataOptions/demo` shows what is there. The reasons of a refusal are in
  `/var/log/apache2/error.log`.
""").format(portal=d.portal3, member=d.member), level=2)
            + hint(tr("""
**Hint 3.** On `sso3`:

```
{code}
```
""").format(code=_script(sol_part3(d))), level=3)
            + instructor(tr("""
**Solution.** On `sso3`:
{code}
`{other}` signs in at the portal, and is refused when the application asks for them ("not authorized"). Without
`IDTokenSignAlg` the token endpoint answers `server_error`; without the rule everybody enters.
""").format(code=_code(sol_part3(d)), other=d.other)),
        )
        portal_ok = (at(provider, "member", "session") is True and at(provider, "member", "refused") is False
                     and at(provider, "demo", "refused") is True and at(provider, "demo", "session") is False)
        keys_ok = (at(provider, "keys", "issuer") == d.portal3
                   and any(k.get("kty") == "RSA" for k in at(provider, "keys", "keys", default=[])))
        user3 = at(provider, "app_member", "user", default={})
        flow3 = (at(provider, "app_member", "me") == 200 and at(provider, "app_member", "passwords") == 1
                 and user3.get("login") == d.member)
        self.add_grade_element(title=no_tr("provider_accounts"), max_grade=4, grade_part=part3,
                               grade=4 * int(portal_ok),
                               description=tr("the people of the directory sign in at the portal, the demonstration "
                                              "accounts do not"))
        self.add_grade_element(title=no_tr("provider_keys"), max_grade=3, grade_part=part3, grade=3 * int(keys_ok),
                               description=tr("the provider publishes its address and a signing key"))
        self.add_grade_element(title=no_tr("provider_flow"), max_grade=5, grade_part=part3, grade=5 * int(flow3),
                               description=tr("a member of the group signs in at the application"))
        self.add_grade_element(title=no_tr("provider_claims"), max_grade=3, grade_part=part3,
                               grade=3 * int(flow3 and user3.get("name") == member.name
                                             and user3.get("email") == member.mail
                                             and d.group in (user3.get("groups") or [])),
                               description=tr("the application receives the name, the address and the groups"))
        self.add_grade_element(title=no_tr("provider_refusals"), max_grade=3, grade_part=part3,
                               grade=3 * int(flow3 and at(provider, "app_other", "passwords") == 1
                                             and at(provider, "app_other", "me") == 401
                                             and at(provider, "elsewhere", "sent") is False),
                               description=tr("the provider refuses the people of other groups and an address that is "
                                              "not registered"))

        # -- part 4 ---------------------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — Apache as a client"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A site that knows its visitors"),
            hash="d6b64374c687f154",
            description=tr("""
Sections @@ref:apache@@ and @@ref:claims@@. On `app4`, Apache serves `https://{host}/` from the file
`{file}`, and everybody reads everything. The site is registered at `{portal}`:

| client | secret | redirect address | scopes it may ask |
|---|---|---|---|
| `{site}` | `{secret}` | `https://{host}{callback}` | `openid`, `profile`, `email`, `groups` |

1. `/{page}/` is for the people of the company, signed in at the provider. The page shows what it knows of its visitor:
   it must show their **login alone** (`{member}`, without anything after it), their name and their address.
2. `/{group_page}/` is for the members of the group `{group}` only. Another colleague who signs in is refused.
3. The home page stays open to everybody, without any sign-in.
4. The session of a visitor ends after **{idle} minutes** without a request, and after **{hours} hours** in any case.

The pages are written: do not change them.
""").format(host=d.host4, file=f"{APACHE_SITES}/{d.site4}.conf", portal=d.portal, site=d.site4, secret=d.secret4,
            callback=d.callback4, page=d.page4, member=d.member, group_page=d.group_page4, group=d.group,
            idle=d.idle_minutes, hours=d.session_hours)
            + hint(tr("""
**Hint 1.** Section @@ref:apache@@ has a complete example, then one paragraph for each of the points 1, 2 and 4.
Section @@ref:claims@@ says why a claim may be missing.
"""))
            + hint(tr("""
**Hint 2.**

- The `OIDC...` lines go in the `<VirtualHost>` of the site; the module must be enabled, and the redirect address
  covered by a `<Location>` too.
- A `-` in place of the name or of the address: the claim did not come, its scope was not asked. `OIDCScope` replaces
  the default list, `openid` included.
- The login followed by `@` and the name of the provider is the default `REMOTE_USER`: one directive changes it.
- `Require valid-user` and `Require claim ...` in the same block are alternatives: one is enough to enter. Keep only
  the second for the group.
- The two limits are in seconds.
- After each change: `apache2ctl configtest`, `systemctl restart apache2`, and a new private window.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `app4`:

```
{code}
```
""").format(code=_script(sol_part4(d))), level=3)
            + instructor(tr("""
**Solution.** On `app4`:
{code}
`{other}`, who is not in the group, receives an error 401 on `/{group_page}/` (403 with
`AuthzSendForbiddenOnFailure on`).
""").format(code=_code(sol_part4(d)), other=d.other, group_page=d.group_page4)),
        )
        page4 = _seen(at(site, "member"), member) and _seen(at(site, "other"), other)

        def told(facts, person) -> bool:
            return (at(facts, "login"), at(facts, "name"), at(facts, "mail")) == (person.login, person.name, person.mail)

        self.add_grade_element(title=no_tr("site_page"), max_grade=6, grade_part=part4, grade=6 * int(page4),
                               description=tr("the page of the company opens after a sign-in at the provider"))
        self.add_grade_element(title=no_tr("site_claims"), max_grade=3, grade_part=part4,
                               grade=3 * int(page4 and told(at(site, "member"), member) and told(at(site, "other"), other)
                                             and told(at(site, "forged"), member)),
                               description=tr("the page knows the login alone, the name and the address, whatever "
                                              "headers the browser sends"))
        self.add_grade_element(title=no_tr("site_group"), max_grade=4, grade_part=part4,
                               grade=4 * int(_seen(at(site, "group_member"), member)
                                             and _refused(at(site, "group_other"))),
                               description=tr("the page of the group opens for its members and refuses the others"))
        self.add_grade_element(title=no_tr("site_public"), max_grade=2, grade_part=part4,
                               grade=2 * int(page4 and at(site, "public", "status") == 200
                                             and at(site, "public", "asked") is False),
                               description=tr("the home page stays open to everybody"))
        self.add_grade_element(title=no_tr("site_limits"), max_grade=3, grade_part=part4,
                               grade=3 * int(page4
                                             and directives.get("oidcsessioninactivitytimeout")
                                             == [str(d.idle_minutes * 60)]
                                             and directives.get("oidcsessionmaxduration")
                                             == [str(d.session_hours * 3600)]),
                               description=tr("the two limits of the session"))

        # -- part 5 ---------------------------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — One sign-in, one sign-out"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Two sites, one session"),
            hash="48ae0bd12f4436aa",
            description=tr("""
Sections @@ref:logout@@ and @@ref:apache@@. On `app5`, Apache serves two sites, `https://{host1}/` and
`https://{host2}/`, open to everybody. They are **not registered** at `{portal}`. You register them yourself, through
the API `{api}`, with the account `{account}`, password `{password}`. This account may only manage the clients `{site1}`
and `{site2}`.

| client | secret | redirect address |
|---|---|---|
| `{site1}` | `{secret1}` | `https://{host1}{callback}` |
| `{site2}` | `{secret2}` | `https://{host2}{callback}` |

1. On each site, `/{page}/` is for the people of the company, signed in at the provider. Whoever is signed in on one
   site enters the other **without a password**.
2. On each site, the address `{logout}` signs the visitor out, and ends on the page `{goodbye}` of the same site (the
   page exists, and stays open to everybody).
3. This sign-out is complete: the session at the provider is closed, and **the other site is closed too**: the provider
   calls it directly (back-channel), the visitor does nothing there.
""").format(host1=d.host5a, host2=d.host5b, portal=d.portal, api=d.api, account=d.api_user, password=d.api_password,
            site1=d.site5a, site2=d.site5b, secret1=d.secret5a, secret2=d.secret5b, callback=d.callback5, page=d.page5,
            logout=LOGOUT, goodbye=GOODBYE)
            + hint(tr("""
**Hint 1.** Section @@ref:logout@@ explains the two halves of a sign-out, the two special addresses of the module, and
the document that registers a client. The configuration of each site is the example of section @@ref:apache@@.
"""))
            + hint(tr("""
**Hint 2.**

- Four addresses per site: the redirect address, the page `{goodbye}` (`postLogoutRedirectUris`), the address the
  provider calls (`logoutUrl`, with `?logout=backchannel`), and `{logout}`, which exists on the site only.
- The API refuses to register the same name twice: remove the client, or change it with `PATCH`.
- `{logout}` is a `Redirect` to the redirect address with `?logout=` and the **encoded** address of the final page.
- If the sign-out ends on a page of the provider, the final page is not registered to the character.
- If the other site stays open, read its registration again: `logoutType` and `logoutUrl`. Each call of the provider is
  a line `logout=backchannel` in `/var/log/apache2/other_vhosts_access.log`; `error.log` beside it says why one failed.
- `/{page}/` in one tab for each site shows the result: reload them after the sign-out.
""").format(goodbye=GOODBYE, logout=LOGOUT, page=d.page5), level=2)
            + hint(tr("""
**Hint 3.** On `app5`:

```
{code}
```
""").format(code=_script(sol_part5(d))), level=3)
            + instructor(tr("""
**Solution.** On `app5`:
{code}
Without `logoutUrl` the second site stays open until its own session ends: the visitor believes they signed out. The
evaluation signs in on `{site1}`, opens `{site2}`, signs out of `{site1}`, then asks both sites and the portal again
with the same browser.
""").format(code=_code(sol_part5(d)), site1=d.site5a, site2=d.site5b)),
        )
        both = (_seen(at(sites, "first"), member) and _seen(at(sites, "second"), member))
        self.add_grade_element(title=no_tr("sites_one_password"), max_grade=4, grade_part=part5, grade=4 * int(both),
                               description=tr("signed in on one site, the visitor enters the other without a password"))
        self.add_grade_element(title=no_tr("sites_goodbye"), max_grade=4, grade_part=part5,
                               grade=4 * int(both and at(sites, "goodbye", "status") == 200
                                             and at(sites, "goodbye", "url") == f"https://{d.host5a}{GOODBYE}"
                                             and _closed(at(sites, "first_after"))),
                               description=tr("the sign-out closes the site and ends on its page"))
        self.add_grade_element(title=no_tr("sites_provider"), max_grade=2, grade_part=part5,
                               grade=2 * int(both and at(sites, "provider_after", "asked") is True),
                               description=tr("the session at the provider is closed"))
        self.add_grade_element(title=no_tr("sites_other"), max_grade=4, grade_part=part5,
                               grade=4 * int(both and _closed(at(sites, "second_after"))),
                               description=tr("the other site is closed too"))

        # -- part 6 ---------------------------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — Four tickets"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Four applications that refuse their users"),
            hash="b1ed03451753d609",
            description=tr("""
Section @@ref:diagnosis@@. On `app6`, four applications of the company use the provider `{portal}`. Each has its file
`{dir}/NAME.ini` and its service `{unit}NAME`; they were all working last month. Four tickets came in:

- **`{address}`**: "I click on *Sign in* and I land on an error page. It is not even a page of the application."
- **`{token}`**: "My password is accepted, then the application says that the sign-in failed. It is so for everybody
  since we moved the application."
- **`{keys}`**: "The sign-in failed. It worked before the maintenance of the provider, last week-end; the other
  applications work."
- **`{access}`**: "I am signed in, I see my name, and it says that my account may not use this application. I am in the
  right group!"

What the registrations at the provider say, which is right:

| application | redirect address | secret | group that may use it |
|---|---|---|---|
{apps}

Each client identifier is the name of the application. Its scopes are `openid`, `profile`, `email` and `groups`.

Find the fault of each application and repair it **in its file**, then restart its service. There is one fault per
application. The protections must stay: the evaluation signs in, then tries what an attacker would.
""").format(portal=d.portal, dir=APPS_DIR, unit=APP_UNIT, address=d.apps["address"], token=d.apps["token"],
            keys=d.apps["keys"], access=d.apps["access"], apps=_app_table(d))
            + hint(tr("""
**Hint 1.** The table of section @@ref:diagnosis@@ says where to look for each of the four symptoms. The journal of an
application is `journalctl -u {unit}NAME`: try to sign in, then read its last lines.
""").format(unit=APP_UNIT))
            + hint(tr("""
**Hint 2.**

- `{address}`: the request leaves the application and the provider refuses it. In the address bar, decode
  `redirect_uri` and compare it with the table, to the character.
- `{token}`: the journal says what the token contains and what the application expects. The discovery document of the
  provider says which of the two is right about the issuer.
- `{keys}`: the journal names the key of the token. Compare it with the key set the provider publishes today, then see
  where the application takes its keys from (section `[token]`).
- `{access}`: the journal says which claim was read, what it contained and what was required. An empty list: the claim
  was not asked, or it has another name.
- The settings `check_...` switch protections off: none of them is the fault.
""").format(address=d.apps["address"], token=d.apps["token"], keys=d.apps["keys"], access=d.apps["access"]), level=2)
            + hint(tr("""
**Hint 3.** The four repairs, on `app6`:

```
{code}
```
""").format(code=_script(sol_part6(d))), level=3)
            + instructor(_by_language(tr("""
**Solution.** The faults: {address}; {token}; {keys}; {access}. On `app6`:
{code}
The evaluation signs in at each application as `{member}` and as `{other}` (refused: another group), sends ID tokens to
`/api/me` (a true one, then an altered one, the key of a stranger, no algorithm, another issuer, another client, an
expired one), and gives a browser the code obtained by another one. A repair by `check_... = no` or by
`allowed_group = *` keeps the points of the service and loses the one of the protection.
"""), address=_ticket_story(d, "address"), token=_ticket_story(d, "token"), keys=_ticket_story(d, "keys"),
            access=_ticket_story(d, "access"), code=_code(sol_part6(d)), member=d.member, other=d.other)),
        )
        labels = {
            "address": (tr("the first ticket: a member of the group signs in"),
                        tr("the first ticket: the application refuses what it must")),
            "token": (tr("the second ticket: a member of the group signs in"),
                      tr("the second ticket: the application refuses what it must")),
            "keys": (tr("the third ticket: a member of the group signs in"),
                     tr("the third ticket: the application refuses what it must")),
            "access": (tr("the fourth ticket: a member of the group signs in"),
                       tr("the fourth ticket: the application refuses what it must")),
        }
        for ticket in TICKETS:
            facts = at(apps, ticket, default={})
            answers = at(facts, "tokens", default={})
            service = (at(facts, "member", "me") == 200 and at(facts, "member", "user", "login") == d.member
                       and at(facts, "member", "user", "email") == member.mail)
            protected = (answers.get("good") == 200
                         and all(answers.get(name) == 401 for name in shown[ticket] if name != "good")
                         and at(facts, "other", "me") == 403
                         and at(facts, "stolen", "code") is True and at(facts, "stolen", "signed_in") is False)
            self.add_grade_element(title=no_tr(f"ticket_{ticket}"), max_grade=3, grade_part=part6,
                                   grade=3 * int(service), description=labels[ticket][0])
            self.add_grade_element(title=no_tr(f"ticket_{ticket}_protection"), max_grade=1, grade_part=part6,
                                   grade=int(service and protected), description=labels[ticket][1])

        # -- bonus ----------------------------------------------------------------------------
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — The same by SAML"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a SAML application"),
            hash="ebc55b8b77f48668",
            description=tr("""
Section @@ref:saml@@. On `app7`, Apache serves `https://{host}/` from the file `{file}`, open to everybody. The provider
`{portal}` knows this site as a SAML service provider: its metadata, its key and its certificate are in `{dir}`
(`sp.xml`, `sp.key`, `sp.crt`). The provider sends the attributes `uid`, `mail` and `groups`.

1. `/{page}/` is for the people of the company, signed in **by SAML**. The page must show their login (`{member}`) and
   their address.
2. `/{group_page}/` is for the members of the group `{group}` only.

Whoever is already signed in at the provider, by any application, enters without a password.
""").format(host=d.host7, file=f"{APACHE_SITES}/{d.site7}.conf", portal=d.portal, dir=SAML_DIR, page=d.page7,
            member=d.member, group_page=d.group_page7, group=d.group)
            + hint(tr("""
**Hint 1.** Section @@ref:saml@@ has the complete configuration. One file is missing in `{dir}`: the metadata of the
provider, and the section says where they are.
""").format(dir=SAML_DIR))
            + hint(tr("""
**Hint 2.**

- `MellonEndpointPath` must match the addresses written in `sp.xml`: look for `Location=`.
- Save the metadata of the provider with `curl` before you restart Apache.
- The login shown is a random text as long as `MellonUser` does not name the right attribute.
- For the group, `MellonCond` comes in addition to `Require valid-user`, in the same block.
- `apache2ctl configtest` checks the files; `/var/log/apache2/error.log` says why a sign-in failed.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `app7`:

```
{code}
```
""").format(code=_script(sol_bonus(d))), level=3)
            + instructor(tr("""
**Solution.** On `app7`:
{code}
""").format(code=_code(sol_bonus(d)))),
        )
        saml_page = (_seen(at(saml, "member"), member) and at(saml, "member", "login") == member.login
                     and at(saml, "member", "mail") == member.mail)
        self.add_grade_element(title=no_tr("saml_page"), max_grade=3, grade_part=bonus, bonus=True,
                               grade=3 * int(saml_page),
                               description=tr("the page opens after a sign-in by SAML and knows its visitor"))
        self.add_grade_element(title=no_tr("saml_group"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(_opened(at(saml, "group_member")) and _refused(at(saml, "group_other"))),
                               description=tr("the page of the group opens for its members and refuses the others"))
        self.add_grade_element(title=no_tr("saml_one_password"), max_grade=1, grade_part=bonus, bonus=True,
                               grade=int(_opened(at(saml, "member")) and _opened(at(saml, "after_portal"))),
                               description=tr("already signed in at the provider, the visitor enters without a password"))


_TRANSLATIONS = {'fr': {
    "Single sign-on: OAuth 2, OpenID Connect and SAML": "Authentification unique : OAuth 2, OpenID Connect et SAML",
    "**Contents**\n": """**Sommaire**
""",
    "One account for every application": "Un seul compte pour toutes les applications",
    """
A company has twenty web applications. If each of them keeps its own passwords, users choose the same one
everywhere, a stolen database opens the nineteen others, and somebody who leaves the company keeps an account
in the application everybody forgot.

**Single sign-on** (SSO) gives this work to one server. An application that needs to know its user sends the
browser to that server; the user types their password **there**, once; the browser comes back with a proof. The
application never sees the password, and the next application does not ask for it again.

Three families of protocols do this on the web, and they use different words for the same roles:

| role | OAuth 2 | OpenID Connect | SAML 2 |
|---|---|---|---|
| who signs the users in | authorization server | OpenID provider (OP) | identity provider (IdP) |
| the application | client | relying party (RP) | service provider (SP) |
| the proof | access token | ID token | assertion |

- **OAuth 2** (RFC 6749) lets an application act for a user: "this calendar program may read my contacts". It
  gives an **access token**, a key to an API. It says nothing about who the user is.
- **OpenID Connect** (OIDC) is a thin layer above OAuth 2 that answers this question: the provider also gives
  an **ID token**, a signed document about the user.
- **SAML 2** is older, made of XML, and still in many companies and universities.

The provider does not keep the accounts itself: it checks the passwords in the directory of the company (LDAP,
Active Directory), and reads there the name, the address and the groups of the user.
""": """
Une entreprise a vingt applications web. Si chacune garde ses propres mots de passe, les utilisateurs choisissent le
même partout, une base de données volée ouvre les dix-neuf autres, et une personne qui quitte l'entreprise conserve un
compte dans l'application que tout le monde a oubliée.

L'**authentification unique** (*single sign-on*, SSO) confie ce travail à un seul serveur. Une application qui a besoin
de connaître son utilisateur envoie le navigateur vers ce serveur ; c'est **là** que l'utilisateur tape son mot de
passe, une seule fois ; le navigateur revient avec une preuve. L'application ne voit jamais le mot de passe, et
l'application suivante ne le redemande pas.

Trois familles de protocoles font cela sur le web, avec des mots différents pour les mêmes rôles :

| rôle | OAuth 2 | OpenID Connect | SAML 2 |
|---|---|---|---|
| celui qui authentifie les utilisateurs | serveur d'autorisation (*authorization server*) | fournisseur OpenID (*OpenID provider*, OP) | fournisseur d'identité (*identity provider*, IdP) |
| l'application | client | *relying party* (RP) | fournisseur de service (*service provider*, SP) |
| la preuve | jeton d'accès (*access token*) | jeton d'identité (*ID token*) | assertion |

- **OAuth 2** (RFC 6749) permet à une application d'agir pour un utilisateur : « ce programme d'agenda peut lire mes
  contacts ». Il donne un **jeton d'accès**, la clé d'une API. Il ne dit rien de l'identité de l'utilisateur.
- **OpenID Connect** (OIDC) est une couche mince au-dessus d'OAuth 2 qui répond à cette question : le fournisseur donne
  aussi un **jeton d'identité**, un document signé qui décrit l'utilisateur.
- **SAML 2** est plus ancien, fait de XML, et encore présent dans beaucoup d'entreprises et d'universités.

Le fournisseur ne garde pas les comptes lui-même : il vérifie les mots de passe dans l'annuaire de l'entreprise (LDAP,
Active Directory), et y lit le nom, l'adresse électronique et les groupes de l'utilisateur.
""",
    "The authorization code flow": "Le flux avec code d'autorisation",
    """
A client must first be **registered** at the provider. The registration holds its **client identifier**, its
**secret**, and its **redirect addresses**: the only addresses where the provider will send a user back.

```
 browser                      application                 provider
    | -- 1. GET /private --------> |                         |
    | <- 2. go to the provider --- |                         |
    | -- 3. GET /authorize?... ----------------------------> |
    | <------------------- 4. login page, password --------> |
    | <- 5. go back to the application, with a code -------- |
    | -- 6. GET /callback?code=... |                         |
    |                              | -- 7. code + secret --> |
    |                              | <- 8. the tokens ------ |
    | <- 9. the page ------------- |                         |
```

**The request (3)** is an ordinary address that the browser opens:

```
https://sso.example.com/oauth2/authorize?response_type=code
    &client_id=intranet
    &redirect_uri=https%3A%2F%2Fwww.example.com%2Fcallback
    &scope=openid%20email
    &state=af0ifjsldkj
    &nonce=n-0S6_WzA2Mj
```

(on one line; the values are URL-encoded: `%3A` is `:`, `%2F` is `/`, `%20` is a space)

- `response_type=code` asks for this flow;
- `scope` lists what is asked. `openid` is what makes it an OpenID Connect request: without it there is no ID
  token;
- `state` is a random value the application invents and finds again in the answer (5). It proves that the answer
  belongs to a sign-in started **by this browser**;
- `nonce` is another random value, which the provider copies **into the ID token**. It proves that the token was
  made for this sign-in.

**The answer (5)** sends the browser to the redirect address, with the code added:
`https://www.example.com/callback?code=4f9c...&state=af0ifjsldkj` (in any order, and a provider may add other
parameters). The code went through the browser, so it may have been seen: it is worth nothing alone, serves **once**,
and lives one minute or so.

**The exchange (7, 8)** goes directly from the application to the provider, where nobody else sees it. It is a
`POST` of a form; the client proves who it is with its identifier and its secret, usually as HTTP Basic
authentication:

```
curl -u intranet:SECRET \\
  -d grant_type=authorization_code \\
  -d code=4f9c... \\
  -d redirect_uri=https://www.example.com/callback \\
  https://sso.example.com/oauth2/token
```

`redirect_uri` must be the one of the request, written plainly here: `-d` sends the text as it is. The reply is a JSON
object:

```
{"access_token": "...", "token_type": "Bearer", "expires_in": 3600, "id_token": "eyJ..."}
```

A refused exchange answers `invalid_client` (identifier or secret) or `invalid_grant` (a code already used, too
old, or asked with another redirect address): ask for a new code.

**The user information.** With the access token, the client may ask the provider more about the user:

```
curl -H "Authorization: Bearer ACCESS_TOKEN" https://sso.example.com/oauth2/userinfo
```
""": """
Un client doit d'abord être **enregistré** auprès du fournisseur. L'enregistrement contient son **identifiant de
client**, son **secret** et ses **adresses de redirection** : les seules adresses où le fournisseur renverra un
utilisateur.

```
navigateur                    application               fournisseur
    | -- 1. GET /private --------> |                         |
    | <- 2. allez au fournisseur - |                         |
    | -- 3. GET /authorize?... ----------------------------> |
    | <------------ 4. page de connexion, mot de passe ----> |
    | <- 5. retournez à l'application, avec un code -------- |
    | -- 6. GET /callback?code=... |                         |
    |                              | -- 7. code + secret --> |
    |                              | <- 8. les jetons ------ |
    | <- 9. la page -------------- |                         |
```

**La requête (3)** est une adresse ordinaire que le navigateur ouvre :

```
https://sso.example.com/oauth2/authorize?response_type=code
    &client_id=intranet
    &redirect_uri=https%3A%2F%2Fwww.example.com%2Fcallback
    &scope=openid%20email
    &state=af0ifjsldkj
    &nonce=n-0S6_WzA2Mj
```

(sur une seule ligne ; les valeurs sont encodées pour une URL : `%3A` est `:`, `%2F` est `/`, `%20` est une espace)

- `response_type=code` demande ce flux ;
- `scope` énumère ce qui est demandé. C'est `openid` qui en fait une requête OpenID Connect : sans lui, il n'y a pas de
  jeton d'identité ;
- `state` est une valeur aléatoire que l'application invente et retrouve dans la réponse (5). Elle prouve que la réponse
  appartient à une connexion commencée **par ce navigateur** ;
- `nonce` est une autre valeur aléatoire, que le fournisseur recopie **dans le jeton d'identité**. Elle prouve que le
  jeton a été fait pour cette connexion.

**La réponse (5)** envoie le navigateur à l'adresse de redirection, à laquelle le code est ajouté :
`https://www.example.com/callback?code=4f9c...&state=af0ifjsldkj` (dans n'importe quel ordre, et un fournisseur peut
ajouter d'autres paramètres). Le code est passé par le navigateur, quelqu'un a donc pu le voir : il ne vaut rien seul,
sert **une fois** et vit environ une minute.

**L'échange (7, 8)** va directement de l'application au fournisseur, là où personne d'autre ne le voit. C'est le `POST`
d'un formulaire ; le client prouve qui il est avec son identifiant et son secret, en général par une authentification
HTTP Basic :

```
curl -u intranet:SECRET \\
  -d grant_type=authorization_code \\
  -d code=4f9c... \\
  -d redirect_uri=https://www.example.com/callback \\
  https://sso.example.com/oauth2/token
```

`redirect_uri` doit être celle de la requête, écrite ici telle quelle : `-d` envoie le texte sans le changer. La réponse
est un objet JSON :

```
{"access_token": "...", "token_type": "Bearer", "expires_in": 3600, "id_token": "eyJ..."}
```

Un échange refusé répond `invalid_client` (identifiant ou secret) ou `invalid_grant` (code déjà utilisé, trop ancien, ou
demandé avec une autre adresse de redirection) : demandez un nouveau code.

**Les informations sur l'utilisateur.** Avec le jeton d'accès, le client peut en demander davantage au fournisseur :

```
curl -H "Authorization: Bearer JETON_D_ACCES" https://sso.example.com/oauth2/userinfo
```
""",
    "A client that cannot keep a secret: PKCE": "Un client qui ne peut pas garder un secret : PKCE",
    """
A program installed on a phone, a command-line tool or a page of JavaScript cannot hide a secret: every copy
contains it. Such a client is registered as **public**, without a secret. Then whoever catches the code could
exchange it.

**PKCE** (RFC 7636, pronounced "pixy") replaces the fixed secret by one invented for each sign-in:

1. the client draws a random text of 43 to 128 characters, the **verifier**, and keeps it;
2. it sends the hash of the verifier, the **challenge**, in the authorization request:
   `code_challenge=...&code_challenge_method=S256`;
3. it sends the verifier itself in the exchange: `code_verifier=...`, with `client_id=...` in the form since there
   is no Basic authentication.

The provider hashes the verifier and compares. Whoever saw the request and the code knows the challenge, and cannot
find the verifier from it.

The challenge is the SHA-256 hash of the verifier, **as 32 bytes**, written in base64url without the final `=`.
In a shell:

```
verifier=$(openssl rand -hex 32)
challenge=$(printf %s "$verifier" | openssl dgst -sha256 -binary | basenc --base64url | tr -d =)
```

(`printf %s`: `echo` would add a newline to the text, and the hash would be another one.)

PKCE is now recommended for every client, with or without a secret.
""": """
Un programme installé sur un téléphone, un outil en ligne de commande ou une page en JavaScript ne peut pas cacher un
secret : chaque copie le contient. Un tel client est enregistré comme **public**, sans secret. Quiconque intercepte le
code pourrait alors l'échanger.

**PKCE** (RFC 7636, prononcé « pixy ») remplace le secret fixe par un secret inventé à chaque connexion :

1. le client tire au hasard un texte de 43 à 128 caractères, le **vérificateur** (*verifier*), et le garde ;
2. il envoie l'empreinte du vérificateur, le **défi** (*challenge*), dans la requête d'autorisation :
   `code_challenge=...&code_challenge_method=S256` ;
3. il envoie le vérificateur lui-même dans l'échange : `code_verifier=...`, avec `client_id=...` dans le formulaire
   puisqu'il n'y a pas d'authentification Basic.

Le fournisseur calcule l'empreinte du vérificateur et compare. Celui qui a vu la requête et le code connaît le défi, et
ne peut pas en déduire le vérificateur.

Le défi est l'empreinte SHA-256 du vérificateur, **sous la forme de 32 octets**, écrite en base64url sans le `=` final.
Dans un shell :

```
verifier=$(openssl rand -hex 32)
challenge=$(printf %s "$verifier" | openssl dgst -sha256 -binary | basenc --base64url | tr -d =)
```

(`printf %s` : `echo` ajouterait un saut de ligne au texte, et l'empreinte serait une autre.)

PKCE est aujourd'hui recommandé pour tous les clients, avec ou sans secret.
""",
    "Reading and checking a token": "Lire et vérifier un jeton",
    """
An ID token is a **JWT** (JSON Web Token, RFC 7519): three parts separated by dots, each in base64url.

```
eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0 . eyJpc3MiOiJodHRwczovL3Nzby5l... . Q2hsb2UuLi4
            header                                 claims                 signature
```

The header says how it is signed: `{"alg": "RS256", "kid": "k1"}`. The second part holds the **claims**:

| claim | meaning |
|---|---|
| `iss` | the issuer: the address of the provider |
| `sub` | the subject: the user |
| `aud` | the audience: the client it was made for, a text **or a list** |
| `exp`, `iat`, `nbf` | expires at, issued at, not valid before (seconds since 1970) |
| `nonce` | the value sent in the request |

To read one in a shell: `cut -d. -f2 token.txt | basenc --base64url -d 2>/dev/null | jq .`

**Reading is not checking.** Base64 is not encryption, and anybody can write three parts separated by dots. A
program that receives a token must refuse it unless **all** of this is true:

1. the **algorithm** is the one it expects. `alg` is written by whoever made the token: with `none` there is no
   signature at all; with `HS256` the signature is a hash with a shared secret, and an attacker signs with the only
   thing they know, the **public** key of the provider, hoping that the program uses it as that secret;
2. the **signature** is right, with the key of the provider that `kid` names. An unknown key is a refusal;
3. `iss` is **exactly** the expected provider, to the last character;
4. `aud` contains its own client identifier: a token made for another application is a true token, and it is not
   for you;
5. `exp` is there and is not past, and `nbf`, if it is there, is not in the future. A minute of tolerance covers
   the difference between two clocks.

Nobody writes the cryptography themselves. In Python, the library `jwcrypto` does most of it:

```
from jwcrypto import jwk, jwt

keys = jwk.JWKSet.from_json(text_of_the_key_set)
checked = jwt.JWT(jwt=token, key=keys, algs=["RS256"], check_claims={"iss": "...", "aud": "...", "exp": None})
checked.claims          # the claims, a JSON text
```

It raises an exception when a check fails. `algs` lists the algorithms accepted; `check_claims` the claims that
must be there, with their value (`None`: any value; `exp` is then compared with the current time). A claim that is
not listed in `check_claims` is not checked.

In a shell, `jose` checks the signature and `jq` reads the claims; the other checks are yours:

```
tr -d '\\n' < token.txt | jose jws ver -i - -k keys.json -O -
```

It does not accept a newline after the token, hence the `tr`. It prints the claims **even when the signature is wrong**:
only its exit status tells.
""": """
Un jeton d'identité est un **JWT** (JSON Web Token, RFC 7519) : trois parties séparées par des points, chacune en
base64url.

```
eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0 . eyJpc3MiOiJodHRwczovL3Nzby5l... . Q2hsb2UuLi4
            en-tête                                claims                 signature
```

L'en-tête dit comment il est signé : `{"alg": "RS256", "kid": "k1"}`. La deuxième partie contient les **claims**, ce que
le fournisseur affirme :

| claim | signification |
|---|---|
| `iss` | l'émetteur (*issuer*) : l'adresse du fournisseur |
| `sub` | le sujet (*subject*) : l'utilisateur |
| `aud` | l'audience : le client pour lequel il a été fait, un texte **ou une liste** |
| `exp`, `iat`, `nbf` | expire à, émis à, pas valable avant (en secondes depuis 1970) |
| `nonce` | la valeur envoyée dans la requête |

Pour en lire un dans un shell : `cut -d. -f2 token.txt | basenc --base64url -d 2>/dev/null | jq .`

**Lire n'est pas vérifier.** Base64 n'est pas un chiffrement, et n'importe qui peut écrire trois parties séparées par des
points. Un programme qui reçoit un jeton doit le refuser, sauf si **tout** ce qui suit est vrai :

1. l'**algorithme** est celui qu'il attend. `alg` est écrit par celui qui a fait le jeton : avec `none`, il n'y a pas de
   signature du tout ; avec `HS256`, la signature est une empreinte calculée avec un secret partagé, et un attaquant
   signe avec la seule chose qu'il connaît, la clé **publique** du fournisseur, en espérant que le programme s'en serve
   comme de ce secret ;
2. la **signature** est juste, avec la clé du fournisseur que `kid` désigne. Une clé inconnue, c'est un refus ;
3. `iss` est **exactement** le fournisseur attendu, jusqu'au dernier caractère ;
4. `aud` contient son propre identifiant de client : un jeton fait pour une autre application est un vrai jeton, mais il
   n'est pas pour vous ;
5. `exp` est présent et n'est pas dépassé, et `nbf`, s'il est présent, n'est pas dans le futur. Une minute de tolérance
   couvre l'écart entre deux horloges.

Personne n'écrit la cryptographie soi-même. En Python, la bibliothèque `jwcrypto` en fait l'essentiel :

```
from jwcrypto import jwk, jwt

keys = jwk.JWKSet.from_json(text_of_the_key_set)
checked = jwt.JWT(jwt=token, key=keys, algs=["RS256"], check_claims={"iss": "...", "aud": "...", "exp": None})
checked.claims          # les claims, un texte JSON
```

Elle lève une exception quand une vérification échoue. `algs` énumère les algorithmes acceptés ; `check_claims`, les
claims qui doivent être présents, avec leur valeur (`None` : n'importe laquelle ; `exp` est alors comparé à l'heure
courante). Un claim qui ne figure pas dans `check_claims` n'est pas vérifié.

Dans un shell, `jose` vérifie la signature et `jq` lit les claims ; les autres vérifications sont à votre charge :

```
tr -d '\\n' < token.txt | jose jws ver -i - -k keys.json -O -
```

`jose` n'accepte pas de saut de ligne après le jeton, d'où le `tr`. Il affiche les claims **même quand la signature est
fausse** : seul son code de retour le dit.
""",
    "Discovery and keys": "Découverte et clés",
    """
A provider describes itself at a fixed place under its issuer address:

```
curl -s https://sso.example.com/.well-known/openid-configuration | jq .
```

The document gives `issuer` (what the tokens will say, to the last `/`), the addresses `authorization_endpoint`,
`token_endpoint`, `userinfo_endpoint`, `end_session_endpoint`, and `jwks_uri`: the **key set** (JWKS), the public
keys that check its signatures. A client needs only the issuer address and finds everything else.

Each key has an identifier, `kid`. A provider **rotates** its keys: it publishes a new one, signs with it, and
withdraws the old one some time later. A client that reads the key set again when it needs to does not notice. A
client that keeps a copy for ever, or that was told to accept one key only, stops working that day.
""": """
Un fournisseur se décrit lui-même à un endroit fixe, sous son adresse d'émetteur :

```
curl -s https://sso.example.com/.well-known/openid-configuration | jq .
```

Ce document de découverte donne `issuer` (ce que diront les jetons, jusqu'au dernier `/`), les adresses
`authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `end_session_endpoint`, et `jwks_uri` : le **jeu de
clés** (JWKS), les clés publiques qui servent à vérifier ses signatures. L'adresse de l'émetteur suffit à un client pour
trouver tout le reste.

Chaque clé a un identifiant, `kid`. Un fournisseur **renouvelle** ses clés (*rotation*) : il en publie une nouvelle,
signe avec elle, et retire l'ancienne quelque temps plus tard. Un client qui relit le jeu de clés quand il en a besoin ne
s'aperçoit de rien. Un client qui en garde une copie pour toujours, ou à qui l'on a dit de n'accepter qu'une seule clé,
cesse de fonctionner ce jour-là.
""",
    "Claims, scopes and groups": "Claims, scopes et groupes",
    """
The application asks for **scopes**, the provider answers with **claims**. Some scopes are standard: `profile`
gives `name` and a few others, `email` gives `email`. Others are chosen by the provider: there is no standard
scope for the groups of a user, and a provider often has a scope `groups` that gives a claim `groups`, a list of
names.

A claim appears only if the provider was told to give it to this client, **and** if the client asked for its scope.
The provider may put it in the ID token, or keep it for `userinfo`: a claim that is not in the token may still be
there.

Two places can decide who enters:

- the **provider**, which refuses to send some users to this client: the application never sees them;
- the **application**, which receives everybody and looks at the claim `groups`.
""": """
L'application demande des **scopes**, le fournisseur répond par des **claims**. Certains scopes sont normalisés :
`profile` donne `name` et quelques autres, `email` donne `email`. D'autres sont choisis par le fournisseur : il n'y a pas
de scope normalisé pour les groupes d'un utilisateur, et un fournisseur a souvent un scope `groups` qui donne un claim
`groups`, une liste de noms.

Un claim n'apparaît que si le fournisseur est configuré pour le donner à ce client **et** si le client a demandé son
scope. Le fournisseur peut le mettre dans le jeton d'identité ou le réserver à `userinfo` : un claim absent du jeton peut
donc se lire là.

Deux endroits peuvent décider de qui entre :

- le **fournisseur**, qui refuse d'envoyer certains utilisateurs à ce client : l'application ne les voit jamais ;
- l'**application**, qui reçoit tout le monde et regarde le claim `groups`.
""",
    "A provider with LemonLDAP::NG": "Un fournisseur avec LemonLDAP::NG",
    """
LemonLDAP::NG is a free SSO server. Its **portal** is the web site where the users sign in; it speaks OpenID Connect,
SAML and CAS. Its configuration is a set of keys, changed on a web page (the *Manager*) or from the command line
(`lemonldap-ng-cli`, in `/usr/share/lemonldap-ng/bin` on Debian):

```
lemonldap-ng-cli get portal authentication          show some keys
lemonldap-ng-cli set portal https://sso.example.com/ domain example.com
lemonldap-ng-cli addKey KEY SUBKEY VALUE            add an entry to a key that is a table
lemonldap-ng-cli delKey KEY SUBKEY                  remove it
lemonldap-ng-cli info                               the number and the date of the configuration
lemonldap-ng-cli rollback                           go back to the one before
```

Several pairs may follow `set`, and several triples `addKey`. Each change makes a new numbered configuration, which
the portal reads within a second or two. Values with spaces or parentheses need quotes.

**The portal and the accounts.**

| key | value |
|---|---|
| `portal` | the address of the portal, with its final `/`. It is also the **issuer** of the tokens |
| `domain` | the domain of its cookie, `example.com` |
| `securedCookie` | `1`: the cookie travels over HTTPS only |
| `authentication` | where the passwords are checked. A fresh installation has `Demo`: three known accounts (`dwho`, `rtyler`, `msmith`) whose password is their name. `LDAP`: a directory |
| `userDB` | where the names and the groups are read; `Same`: at the same place |
| `passwordDB` | where the users change their password; `Null`: nowhere |
| `ldapServer`, `ldapBase` | the directory, `ldap://ldap.example.com`, and the branch of the users |
| `managerDn`, `managerPassword` | the account the portal uses to search the directory |
| `ldapGroupBase` | the branch of the groups (`groupOfNames` entries by default) |

The session of a user then has variables: `uid`, `cn`, `mail`, and `groups`, the names of their groups.

**The OpenID Connect issuer.**

| key | value |
|---|---|
| `issuerDBOpenIDConnectActivation` | `1` turns it on |
| `oidcServicePrivateKeySig`, `oidcServicePublicKeySig` | the RSA key pair that signs, the **contents** of two PEM files: `"$(cat file.key)"` |
| `oidcServiceKeyIdSig` | its identifier, the `kid` of the tokens: any short name |

`openssl genrsa` makes the private key, `openssl rsa -pubout` writes its public half.

**A client** has a short name of your choice, and its options are in a table of tables:
`addKey oidcRPMetaDataOptions/NAME OPTION VALUE`, where the options are

| option | value |
|---|---|
| `oidcRPMetaDataOptionsClientID`, `oidcRPMetaDataOptionsClientSecret` | its identifier and its secret |
| `oidcRPMetaDataOptionsRedirectUris` | its redirect addresses, separated by spaces |
| `oidcRPMetaDataOptionsIDTokenSignAlg` | `RS256`. Without it the client gets no ID token (`server_error`) |
| `oidcRPMetaDataOptionsBypassConsent` | `1`: do not ask the user whether they agree to share their information |
| `oidcRPMetaDataOptionsRule` | who may use it: an expression such as `inGroup('sales')`. Without it, everybody |

The claims it receives are in another table, one entry per claim, whose value is a variable of the session:
`addKey oidcRPMetaDataExportedVars/NAME email mail`.
""": """
LemonLDAP::NG est un serveur SSO libre. Son **portail** est le site web où les utilisateurs se connectent ; il parle
OpenID Connect, SAML et CAS. Sa configuration est un ensemble de clés, que l'on change dans une page web (le *Manager*)
ou en ligne de commande (`lemonldap-ng-cli`, dans `/usr/share/lemonldap-ng/bin` sur Debian) :

```
lemonldap-ng-cli get portal authentication          affiche des clés
lemonldap-ng-cli set portal https://sso.example.com/ domain example.com
lemonldap-ng-cli addKey CLÉ SOUS-CLÉ VALEUR         ajoute une entrée à une clé qui est une table
lemonldap-ng-cli delKey CLÉ SOUS-CLÉ                la retire
lemonldap-ng-cli info                               le numéro et la date de la configuration
lemonldap-ng-cli rollback                           revient à la configuration précédente
```

`set` accepte plusieurs couples à la suite, et `addKey` plusieurs triplets. Chaque changement crée une nouvelle
configuration numérotée, que le portail lit en une seconde ou deux. Les valeurs qui contiennent des espaces ou des
parenthèses s'écrivent entre guillemets.

**Le portail et les comptes.**

| clé | valeur |
|---|---|
| `portal` | l'adresse du portail, avec son `/` final. C'est aussi l'**émetteur** des jetons |
| `domain` | le domaine de son cookie, `example.com` |
| `securedCookie` | `1` : le cookie ne voyage qu'en HTTPS |
| `authentication` | où les mots de passe sont vérifiés. Une installation neuve a `Demo` : trois comptes connus (`dwho`, `rtyler`, `msmith`) dont le mot de passe est le nom. `LDAP` : un annuaire |
| `userDB` | où les noms et les groupes sont lus ; `Same` : au même endroit |
| `passwordDB` | où les utilisateurs changent leur mot de passe ; `Null` : nulle part |
| `ldapServer`, `ldapBase` | l'annuaire, `ldap://ldap.example.com`, et la branche des utilisateurs |
| `managerDn`, `managerPassword` | le compte dont le portail se sert pour chercher dans l'annuaire |
| `ldapGroupBase` | la branche des groupes (par défaut, des entrées `groupOfNames`) |

La session d'un utilisateur a alors des variables : `uid`, `cn`, `mail`, et `groups`, les noms de ses groupes.

**L'émetteur OpenID Connect.**

| clé | valeur |
|---|---|
| `issuerDBOpenIDConnectActivation` | `1` l'active |
| `oidcServicePrivateKeySig`, `oidcServicePublicKeySig` | la paire de clés RSA qui signe, le **contenu** de deux fichiers PEM : `"$(cat file.key)"` |
| `oidcServiceKeyIdSig` | son identifiant, le `kid` des jetons : un nom court quelconque |

`openssl genrsa` fabrique la clé privée, `openssl rsa -pubout` en écrit la moitié publique.

**Un client** a un nom court de votre choix, et ses options sont dans une table de tables :
`addKey oidcRPMetaDataOptions/NOM OPTION VALEUR`, où les options sont

| option | valeur |
|---|---|
| `oidcRPMetaDataOptionsClientID`, `oidcRPMetaDataOptionsClientSecret` | son identifiant et son secret |
| `oidcRPMetaDataOptionsRedirectUris` | ses adresses de redirection, séparées par des espaces |
| `oidcRPMetaDataOptionsIDTokenSignAlg` | `RS256`. Sans elle, le client ne reçoit pas de jeton d'identité (`server_error`) |
| `oidcRPMetaDataOptionsBypassConsent` | `1` : ne pas demander à l'utilisateur s'il accepte de partager ses informations |
| `oidcRPMetaDataOptionsRule` | qui peut l'utiliser : une expression comme `inGroup('sales')`. Sans elle, tout le monde |

Les claims qu'il reçoit sont dans une autre table, une entrée par claim, dont la valeur est une variable de la session :
`addKey oidcRPMetaDataExportedVars/NOM email mail`.
""",
    "Apache as a client: mod_auth_openidc": "Apache comme client : mod_auth_openidc",
    """
With the module `auth_openidc`, Apache does the whole flow itself. The site behind it receives only users who are
signed in, and needs no code for it. In the site (`<VirtualHost>`):

```
OIDCProviderMetadataURL https://sso.example.com/.well-known/openid-configuration
OIDCClientID            intranet
OIDCClientSecret        SECRET
OIDCRedirectURI         https://www.example.com/callback
OIDCCryptoPassphrase    any-long-private-text
OIDCScope               "openid email"

<Location /callback>
    AuthType openid-connect
    Require valid-user
</Location>
<Location /private/>
    AuthType openid-connect
    Require valid-user
</Location>
```

- `OIDCRedirectURI` is the registered redirect address. It is **not a page of yours**: the module answers there
  itself. No file must exist at this place, and the module must cover it, hence the first `<Location>`.
- `OIDCCryptoPassphrase` protects the cookies of the module.
- Everything outside the `<Location>` blocks stays open.

**What the site receives.** The claims arrive as request headers and as variables: `OIDC_CLAIM_email`,
`OIDC_CLAIM_name`... On a protected page the module removes the headers of the same names that the browser would
send. `REMOTE_USER` is made from the claim `sub` **and the name of the provider** (`carol@sso.example.com`): with
several providers two people may have the same `sub`. `OIDCRemoteUserClaim sub` keeps the claim alone.

**Who may enter.** `Require claim NAME:VALUE` accepts the users whose claim has this value, or whose list contains
it: `Require claim groups:sales`. A user who is refused gets an error, not a new login page.

**How long.** The module keeps its own session, apart from the one of the provider:
`OIDCSessionInactivityTimeout` closes it after so many **seconds** without a request (300 by default),
`OIDCSessionMaxDuration` after so many seconds in any case (8 hours by default).

Enable the module with `a2enmod auth_openidc`; check with `apache2ctl configtest`; the messages are in
`/var/log/apache2/error.log`.
""": """
Avec le module `auth_openidc`, Apache joue lui-même tout le flux. Le site placé derrière ne reçoit que des utilisateurs
connectés, et n'a besoin d'aucun code pour cela. Dans le site (`<VirtualHost>`) :

```
OIDCProviderMetadataURL https://sso.example.com/.well-known/openid-configuration
OIDCClientID            intranet
OIDCClientSecret        SECRET
OIDCRedirectURI         https://www.example.com/callback
OIDCCryptoPassphrase    un-long-texte-secret
OIDCScope               "openid email"

<Location /callback>
    AuthType openid-connect
    Require valid-user
</Location>
<Location /private/>
    AuthType openid-connect
    Require valid-user
</Location>
```

- `OIDCRedirectURI` est l'adresse de redirection enregistrée. Ce n'est **pas une de vos pages** : le module y répond
  lui-même. Aucun fichier ne doit exister à cet endroit, et le module doit le couvrir, d'où le premier `<Location>`.
- `OIDCCryptoPassphrase` protège les cookies du module.
- Tout ce qui est en dehors des blocs `<Location>` reste ouvert.

**Ce que reçoit le site.** Les claims arrivent sous forme d'en-têtes de requête et de variables : `OIDC_CLAIM_email`,
`OIDC_CLAIM_name`... Sur une page protégée, le module retire les en-têtes de mêmes noms que le navigateur enverrait.
`REMOTE_USER` est fait du claim `sub` **et du nom du fournisseur** (`carol@sso.example.com`) : avec plusieurs
fournisseurs, deux personnes peuvent avoir le même `sub`. `OIDCRemoteUserClaim sub` garde le claim seul.

**Qui peut entrer.** `Require claim NOM:VALEUR` accepte les utilisateurs dont le claim a cette valeur, ou dont la liste la
contient : `Require claim groups:sales`. Un utilisateur refusé reçoit une erreur, pas une nouvelle page de connexion.

**Pour combien de temps.** Le module tient sa propre session, distincte de celle du fournisseur :
`OIDCSessionInactivityTimeout` la ferme après ce nombre de **secondes** sans requête (300 par défaut),
`OIDCSessionMaxDuration` après ce nombre de secondes dans tous les cas (8 heures par défaut).

Activez le module avec `a2enmod auth_openidc` ; vérifiez avec `apache2ctl configtest` ; les messages sont dans
`/var/log/apache2/error.log`.
""",
    "Sessions, and signing out": "Les sessions, et la déconnexion",
    """
After a sign-in there are **several sessions**: one at the provider, which is why the second application asks for
nothing, and one in each application. Closing one leaves the others. A user who clicks *Sign out* in one application
and leaves the computer has often closed nothing at all: one click on *Sign in* and the provider, whose session is
still open, lets the next person in.

A complete sign-out has two halves:

1. **the application closes its session and sends the browser to the provider** (`end_session_endpoint`), which
   closes its own and sends the browser back to a page of the application. This page must be registered, as the
   redirect address is: it is the *post-logout* address, and it must be open to everybody;
2. **the provider tells the other applications.** With **back-channel logout** it calls each of them directly, with a
   signed *logout token* that names the session to close. The browser is not involved. The address to call is part of
   the registration of each client.

**With mod_auth_openidc**, everything goes through the redirect address:

- `REDIRECT-ADDRESS?logout=PAGE` starts a sign-out: `PAGE` is the address of the final page, URL-encoded
  (`https%3A%2F%2Fwww.example.com%2Fbye.html`). A site gives its users a simpler address with
  `Redirect /logout "https://www.example.com/callback?logout=https%3A%2F%2F..."`;
- `REDIRECT-ADDRESS?logout=backchannel` is the address the provider calls.

**Registering a client through the API of LemonLDAP::NG.** The administrators of a provider can let others manage
their own clients through its API, with an account:

```
API=https://sso.example.com:8443/api/v1/providers/oidc/rp

curl -u ACCOUNT -H 'Content-Type: application/json' -d @client.json $API          register
curl -u ACCOUNT $API/intranet                                                     read it back
curl -u ACCOUNT -H 'Content-Type: application/json' -X PATCH -d @part.json $API/intranet     change
curl -u ACCOUNT -X DELETE $API/intranet                                           remove
```

where `client.json` is:

```
{
  "confKey": "intranet",
  "clientId": "intranet",
  "redirectUris": ["https://www.example.com/callback"],
  "options": {
    "clientSecret": "SECRET",
    "IDTokenSignAlg": "RS256",
    "bypassConsent": 1,
    "postLogoutRedirectUris": ["https://www.example.com/bye.html"],
    "logoutBypassConfirm": 1,
    "logoutType": "back",
    "logoutUrl": "https://www.example.com/callback?logout=backchannel",
    "logoutSessionRequired": 1
  }
}
```

`confKey` is the name of the client in the API. `logoutType` is `back` for back-channel; without
`logoutBypassConfirm` the provider asks the user to confirm the sign-out. A registration answers
`Successful operation`, a change or a removal nothing at all; an error says which value is wrong.
""": """
Après une connexion, il y a **plusieurs sessions** : une chez le fournisseur, grâce à laquelle la deuxième application ne
demande rien, et une dans chaque application. En fermer une laisse les autres ouvertes. Un utilisateur qui clique sur *Se
déconnecter* dans une application et quitte l'ordinateur n'a souvent rien fermé du tout : un clic sur *Se connecter*, et
le fournisseur, dont la session est toujours ouverte, laisse entrer la personne suivante.

Une déconnexion complète a deux moitiés :

1. **l'application ferme sa session et envoie le navigateur au fournisseur** (`end_session_endpoint`), qui ferme la
   sienne et renvoie le navigateur vers une page de l'application. Cette page doit être enregistrée, comme l'adresse de
   redirection : c'est l'adresse *post-logout*, et elle doit être ouverte à tout le monde ;
2. **le fournisseur prévient les autres applications.** Avec la **déconnexion directe** (*back-channel logout*), il
   appelle chacune d'elles sans intermédiaire, avec un jeton de déconnexion signé (*logout token*) qui désigne la session à
   fermer. Le navigateur n'intervient pas. L'adresse à appeler fait partie de l'enregistrement de chaque client.

**Avec mod_auth_openidc**, tout passe par l'adresse de redirection :

- `ADRESSE-DE-REDIRECTION?logout=PAGE` commence une déconnexion : `PAGE` est l'adresse de la page finale, encodée pour une
  URL (`https%3A%2F%2Fwww.example.com%2Fbye.html`). Un site donne à ses utilisateurs une adresse plus simple avec
  `Redirect /logout "https://www.example.com/callback?logout=https%3A%2F%2F..."` ;
- `ADRESSE-DE-REDIRECTION?logout=backchannel` est l'adresse que le fournisseur appelle.

**Enregistrer un client par l'API de LemonLDAP::NG.** Les administrateurs d'un fournisseur peuvent laisser d'autres
personnes gérer leurs propres clients par son API, avec un compte :

```
API=https://sso.example.com:8443/api/v1/providers/oidc/rp

curl -u COMPTE -H 'Content-Type: application/json' -d @client.json $API           enregistrer
curl -u COMPTE $API/intranet                                                      relire
curl -u COMPTE -H 'Content-Type: application/json' -X PATCH -d @part.json $API/intranet      modifier
curl -u COMPTE -X DELETE $API/intranet                                            supprimer
```

où `client.json` est :

```
{
  "confKey": "intranet",
  "clientId": "intranet",
  "redirectUris": ["https://www.example.com/callback"],
  "options": {
    "clientSecret": "SECRET",
    "IDTokenSignAlg": "RS256",
    "bypassConsent": 1,
    "postLogoutRedirectUris": ["https://www.example.com/bye.html"],
    "logoutBypassConfirm": 1,
    "logoutType": "back",
    "logoutUrl": "https://www.example.com/callback?logout=backchannel",
    "logoutSessionRequired": 1
  }
}
```

`confKey` est le nom du client dans l'API. `logoutType` vaut `back` pour la déconnexion directe ; sans
`logoutBypassConfirm`, le fournisseur demande à l'utilisateur de confirmer la déconnexion. Un enregistrement répond
`Successful operation`, une modification ou une suppression ne répondent rien ; une erreur dit quelle valeur est fausse.
""",
    "SAML with mod_auth_mellon": "SAML avec mod_auth_mellon",
    """
SAML plays the same scene with other words. The application (the **service provider**) sends the browser to the
**identity provider** with a request; the browser comes back with an **assertion**, an XML document about the user,
signed. There is no exchange behind the scenes: the assertion itself travels through the browser, in a form that posts
itself.

Neither side needs a shared secret. Each publishes its **metadata**, an XML file with its name (the *entity ID*), its
addresses and its certificate, and each is given the file of the other. With LemonLDAP::NG the metadata are at
`https://sso.example.com/saml/metadata`.

In Apache the module `auth_mellon` is the service provider:

```
<Location />
    MellonEndpointPath      /mellon
    MellonSPPrivateKeyFile  /etc/apache2/saml/sp.key
    MellonSPCertFile        /etc/apache2/saml/sp.crt
    MellonSPMetadataFile    /etc/apache2/saml/sp.xml
    MellonIdPMetadataFile   /etc/apache2/saml/idp.xml
    MellonUser              uid
</Location>
<Location /private/>
    AuthType Mellon
    MellonEnable auth
    Require valid-user
</Location>
```

- under `MellonEndpointPath` the module answers itself, as at the redirect address of OpenID Connect; the path must be
  the one of the addresses written in `sp.xml`;
- the **attributes** of the assertion play the role of the claims; the site receives them as `MELLON_name` variables.
  `MellonUser` chooses the one that becomes `REMOTE_USER` (by default the *name ID*, often a random identifier);
- `MellonCond ATTRIBUTE VALUE` accepts only the users who have this value.

A provider that speaks both protocols has **one** session per user: signed in by OpenID Connect, they enter a SAML
application without a password.
""": """
SAML joue la même scène avec d'autres mots. L'application (le **fournisseur de service**) envoie le navigateur au
**fournisseur d'identité** avec une requête ; le navigateur revient avec une **assertion**, un document XML signé qui
décrit l'utilisateur. Il n'y a pas d'échange en coulisse : l'assertion elle-même voyage par le navigateur, dans un
formulaire qui s'envoie tout seul.

Aucun des deux côtés n'a besoin d'un secret partagé. Chacun publie ses **métadonnées**, un fichier XML avec son nom
(l'*entity ID*), ses adresses et son certificat, et chacun reçoit le fichier de l'autre. Avec LemonLDAP::NG, les
métadonnées sont à l'adresse `https://sso.example.com/saml/metadata`.

Dans Apache, le module `auth_mellon` est le fournisseur de service :

```
<Location />
    MellonEndpointPath      /mellon
    MellonSPPrivateKeyFile  /etc/apache2/saml/sp.key
    MellonSPCertFile        /etc/apache2/saml/sp.crt
    MellonSPMetadataFile    /etc/apache2/saml/sp.xml
    MellonIdPMetadataFile   /etc/apache2/saml/idp.xml
    MellonUser              uid
</Location>
<Location /private/>
    AuthType Mellon
    MellonEnable auth
    Require valid-user
</Location>
```

- sous `MellonEndpointPath`, le module répond lui-même, comme à l'adresse de redirection d'OpenID Connect ; ce chemin doit
  être celui des adresses écrites dans `sp.xml` ;
- les **attributs** de l'assertion jouent le rôle des claims ; le site les reçoit dans des variables `MELLON_nom`.
  `MellonUser` choisit celui qui devient `REMOTE_USER` (par défaut le *name ID*, souvent un identifiant aléatoire) ;
- `MellonCond ATTRIBUT VALEUR` n'accepte que les utilisateurs qui ont cette valeur.

Un fournisseur qui parle les deux protocoles a **une seule** session par utilisateur : une personne connectée par OpenID
Connect entre dans une application SAML sans mot de passe.
""",
    "When it does not work": "Quand cela ne marche pas",
    """
Follow the browser: the step where it stops says whom to ask.

| what the user sees | where to look |
|---|---|
| an error page **of the provider**, before or after the password | the request: unknown client, redirect address that is not registered, user not allowed. Compare the address bar with the registration |
| back at the application, "sign-in failed" | the exchange or the token: the journal of the **application** says which check refused it |
| signed in, but "you may not enter" | the claims: were they asked, given, read under the right name, compared with the right value? |
| works for some time, then not for anybody | something changed at the provider: its keys, its address |

- The registration and the application must agree **to the character**: `https` and `http`, a port, a final `/`.
- The discovery document says what the provider really is; the key set, which keys it uses today.
- Decode the token and look at it before guessing.
- Most programs have a setting that turns a check off (`verify = no`). It makes the error disappear, and the
  protection with it: from that day the application lets in whoever writes their own token. **A check that fails is
  telling you what is wrong: repair the cause.**
""": """
Suivez le navigateur : l'étape où il s'arrête dit qui interroger.

| ce que voit l'utilisateur | où regarder |
|---|---|
| une page d'erreur **du fournisseur**, avant ou après le mot de passe | la requête : client inconnu, adresse de redirection non enregistrée, utilisateur non autorisé. Comparez la barre d'adresse avec l'enregistrement |
| de retour dans l'application, « la connexion a échoué » | l'échange ou le jeton : le journal de l'**application** dit quelle vérification l'a refusé |
| connecté, mais « vous ne pouvez pas entrer » | les claims : ont-ils été demandés, donnés, lus sous le bon nom, comparés à la bonne valeur ? |
| cela marche un certain temps, puis plus pour personne | quelque chose a changé chez le fournisseur : ses clés, son adresse |

- L'enregistrement et l'application doivent concorder **au caractère près** : `https` et `http`, un port, un `/` final.
- Le document de découverte dit ce que le fournisseur est vraiment ; le jeu de clés, quelles clés il utilise aujourd'hui.
- Décodez le jeton et regardez-le avant de deviner.
- La plupart des programmes ont un réglage qui désactive une vérification (`verify = no`). Il fait disparaître l'erreur, et
  la protection avec elle : à partir de ce jour, l'application laisse entrer quiconque écrit son propre jeton. **Une
  vérification qui échoue vous dit ce qui ne va pas : réparez la cause.**
""",
    "Part 1: solution (the two token replies; the answers)": "Partie 1 : solution (les deux réponses avec les jetons ; les réponses du formulaire)",
    "Part 2: solution (the program check-token)": "Partie 2 : solution (le programme check-token)",
    "Part 3: solution (the provider of sso3 and its client)": "Partie 3 : solution (le fournisseur de sso3 et son client)",
    "Part 4: solution (the protected site of app4)": "Partie 4 : solution (le site protégé d'app4)",
    "Part 5: solution (the two sites of app5, registered and protected)": "Partie 5 : solution (les deux sites d'app5, enregistrés et protégés)",
    "Part 6: solution (the four applications repaired)": "Partie 6 : solution (les quatre applications réparées)",
    "Bonus: solution (the site of app7, by SAML)": "Bonus : solution (le site d'app7, par SAML)",
    "Every part and the bonus, the answers filled.": "Toutes les parties et le bonus, les réponses remplies.",
    "Single sign-on: this session": "Authentification unique : cette séance",
    """
The company `{domain}`, on the network `{net}`. Every service speaks HTTPS; every name is known to every machine,
and every machine trusts the authority that signed the certificates.

| machine | address | role |
|---|---|---|
| `desk` | {desk} | your workstation: parts 1 and 2, and the browser of all the others. Firefox (`firefox &`), `curl`, `jq`, `jose`, Python with `jwcrypto` |
| `idp` | {idp} | the **provider** of the company, `{portal}`. It works; you have no terminal on it |
| `ldap` | {ldap} | the directory of the company, `ldap://ldap`. No terminal |
| `sso3` | {sso3} | a second provider, `{portal3}`, installed and **not configured** (part 3) |
| `app3` | {app3} | an application that will use it, `{demo}`. No terminal |
| `app4` | {app4} | the site `https://{host4}/` (part 4) |
| `app5` | {app5} | the sites `https://{host5a}/` and `https://{host5b}/` (part 5) |
| `app6` | {app6} | four small applications (part 6) |
| `app7` | {app7} | the site `https://{host7}/` (bonus) |

**Two people of the company**, to try what you do. Both are in the directory:

| login | password | name | address | groups |
|---|---|---|---|---|
{users}

**How to work.**

- The names and the values of the sheets are **imposed**. The parts are independent: do them in any order; a part
  done gives all its points.
- To try something as another person, close the sessions first: sign out at `{portal}`, or open a private window of
  Firefox (`firefox --private-window &`).
- The machines have no Internet access; everything needed is installed.

**What the evaluation does.** A browser that you do not see signs in as these two people at your sites and
applications, reads the pages, signs out. It also shows them forged tokens. Your program of part 2 runs on tokens that
you have not seen. Nothing is left behind, except lines in the logs.
""": """
L'entreprise `{domain}`, sur le réseau `{net}`. Chaque service parle HTTPS ; chaque nom est connu de toutes les machines,
et chaque machine fait confiance à l'autorité qui a signé les certificats.

| machine | adresse | rôle |
|---|---|---|
| `desk` | {desk} | votre poste de travail : les parties 1 et 2, et le navigateur de toutes les autres. Firefox (`firefox &`), `curl`, `jq`, `jose`, Python avec `jwcrypto` |
| `idp` | {idp} | le **fournisseur** de l'entreprise, `{portal}`. Il fonctionne ; vous n'y avez pas de terminal |
| `ldap` | {ldap} | l'annuaire de l'entreprise, `ldap://ldap`. Pas de terminal |
| `sso3` | {sso3} | un deuxième fournisseur, `{portal3}`, installé et **non configuré** (partie 3) |
| `app3` | {app3} | une application qui l'utilisera, `{demo}`. Pas de terminal |
| `app4` | {app4} | le site `https://{host4}/` (partie 4) |
| `app5` | {app5} | les sites `https://{host5a}/` et `https://{host5b}/` (partie 5) |
| `app6` | {app6} | quatre petites applications (partie 6) |
| `app7` | {app7} | le site `https://{host7}/` (bonus) |

**Deux personnes de l'entreprise**, pour essayer ce que vous faites. Elles sont toutes deux dans l'annuaire :

| identifiant | mot de passe | nom | adresse électronique | groupes |
|---|---|---|---|---|
{users}

**Comment travailler.**

- Les noms et les valeurs des énoncés sont **imposés**. Les parties sont indépendantes : faites-les dans l'ordre que vous
  voulez ; une partie faite donne tous ses points.
- Pour essayer quelque chose en tant qu'une autre personne, fermez d'abord les sessions : déconnectez-vous sur `{portal}`,
  ou ouvrez une fenêtre privée de Firefox (`firefox --private-window &`).
- Les machines n'ont pas accès à Internet ; tout le nécessaire est installé.

**Ce que fait l'évaluation.** Un navigateur que vous ne voyez pas se connecte en tant que ces deux personnes à vos sites
et à vos applications, lit les pages, se déconnecte. Il leur présente aussi des jetons falsifiés. Votre programme de la
partie 2 est exécuté sur des jetons que vous n'avez pas vus. L'évaluation ne laisse rien derrière elle, sauf des
lignes dans les journaux.
""",
    """
**For the instructor.** Every question ends with its solution, a script to run on the machine it names. `final`
applies every part and the bonus (100 + 6, the two typed answers through the cheat answers); `solve_part1` to
`solve_part6` and `solve_bonus` apply one part each. The hidden machine `probe` plays the users. On `idp` and `sso3`
the start-up messages are in `/root/setup.log`, those of the portal in `/var/log/apache2/error.log`: each sign-in, each
refusal and its reason. The code words of part 1 are `{badge}` and `{locker}`. The faults of part 6:

- {address}
- {token}
- {keys}
- {access}
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution, un script à lancer sur la machine qu'elle nomme.
`final` applique toutes les parties et le bonus (100 + 6, les deux réponses saisies par les réponses de triche) ;
`solve_part1` à `solve_part6` et `solve_bonus` appliquent une partie chacun. La machine cachée `probe` joue les
utilisateurs. Sur `idp` et `sso3`, les messages du démarrage sont dans `/root/setup.log`, ceux du portail dans
`/var/log/apache2/error.log` : chaque connexion, chaque refus et sa raison. Les mots de code de la partie 1 sont `{badge}`
et `{locker}`. Les pannes de la partie 6 :

- {address}
- {token}
- {keys}
- {access}
""",
    "Part 1 — The code flow by hand": "Partie 1 — Le flux avec code, à la main",
    "Two sign-ins without an application": "Deux connexions sans application",
    """
Sections @@ref:flow@@ and @@ref:pkce@@. On `desk` you play the application: Firefox does what the browser does, `curl`
what the application does. Two clients are registered at `{portal}`:

| client | secret | scope to ask | nonce to send |
|---|---|---|---|
| `{confidential}` | `{secret}` | `openid badge` | `{nonce1}` |
| `{public}` | none: a public client, PKCE required | `openid locker` | `{nonce2}` |

Both have the redirect address `{callback}`. **Nothing listens there**, on purpose: the browser shows an error, and
the code is in its address bar.

For each client, sign in as `{member}` and exchange the code. Save the complete reply of the token endpoint, as it
comes, in `{file1}` for the first client and in `{file2}` for the second.

Then ask the provider for the user information with each access token. Each reply holds a code word that is nowhere
else.

The provider leaves you ten minutes between a code and its exchange for these two clients; the access tokens live one
hour.
""": """
Sections @@ref:flow@@ et @@ref:pkce@@. Sur `desk`, vous jouez l'application : Firefox fait ce que fait le navigateur,
`curl` ce que fait l'application. Deux clients sont enregistrés sur `{portal}` :

| client | secret | scope à demander | nonce à envoyer |
|---|---|---|---|
| `{confidential}` | `{secret}` | `openid badge` | `{nonce1}` |
| `{public}` | aucun : un client public, PKCE obligatoire | `openid locker` | `{nonce2}` |

Tous deux ont l'adresse de redirection `{callback}`. **Rien n'écoute à cette adresse**, et c'est voulu : le navigateur
affiche une erreur, et le code est dans sa barre d'adresse.

Pour chaque client, connectez-vous en tant que `{member}` et échangez le code. Enregistrez la réponse complète de
`token_endpoint`, telle quelle, dans `{file1}` pour le premier client et dans `{file2}` pour le second.

Demandez ensuite au fournisseur les informations sur l'utilisateur avec chacun des deux jetons d'accès. Chaque réponse
contient un mot de code qui ne se trouve nulle part ailleurs.

Pour ces deux clients, le fournisseur vous laisse dix minutes entre un code et son échange ; les jetons d'accès vivent une
heure.
""",
    """
**Hint 1.** Section @@ref:flow@@ has the authorization request with its parameters and the `curl` command of the
exchange; section @@ref:pkce@@ what a public client adds to the first and changes in the second. The addresses of the
provider are in its discovery document (section @@ref:discovery@@).
""": """
**Indice 1.** La section @@ref:flow@@ donne la requête d'autorisation avec ses paramètres et la commande `curl` de
l'échange ; la section @@ref:pkce@@, ce qu'un client public ajoute à la première et change dans la seconde. Les adresses
du fournisseur sont dans son document de découverte (section @@ref:discovery@@).
""",
    """
**Hint 2.**

- Write the authorization address on one line in a file, and give it to Firefox **between quotes**: the shell would
  cut it at the first `&`.
- After the password, copy the value of `code` from the address bar: up to the next `&`, or to the end when it comes
  last.
- A code serves once, even when the exchange fails: after an error, open the authorization address again. The provider
  remembers you and answers at once.
- For the public client, make the verifier and the challenge **before** you open the address, in the shell where you
  will do the exchange. No `-u` there: `client_id` goes in the form.
- `curl -s ... > FILE` saves the reply; `jq . FILE` shows it. The nonce is inside the ID token.
""": """
**Indice 2.**

- Écrivez l'adresse d'autorisation sur une seule ligne dans un fichier, et donnez-la à Firefox **entre guillemets** : sans
  eux, le shell la couperait au premier `&`.
- Après le mot de passe, copiez la valeur de `code` dans la barre d'adresse : jusqu'au `&` suivant, ou jusqu'à la fin
  quand elle vient en dernier.
- Un code sert une fois, même quand l'échange échoue : après une erreur, rouvrez l'adresse d'autorisation. Le fournisseur
  se souvient de vous et répond aussitôt.
- Pour le client public, fabriquez le vérificateur et le défi **avant** d'ouvrir l'adresse, dans le shell où vous ferez
  l'échange. Pas de `-u` ici : `client_id` va dans le formulaire.
- `curl -s ... > FICHIER` enregistre la réponse ; `jq . FICHIER` l'affiche. Le nonce est dans le jeton d'identité.
""",
    """
**Hint 3.** The first client. Open this address in Firefox and sign in as `{member}`:

```
{url1}
```

then, with the code of the address bar:

```
code=THE_CODE
{code1}
```

The second client. First the verifier and the address:

```
{pkce}
echo "{url2}"
```

Open the address that is printed, then in the same shell:

```
code=THE_CODE
{code2}
```
""": """
**Indice 3.** Le premier client. Ouvrez cette adresse dans Firefox et connectez-vous en tant que `{member}` :

```
{url1}
```

puis, avec le code de la barre d'adresse :

```
code=LE_CODE
{code1}
```

Le second client. D'abord le vérificateur et l'adresse :

```
{pkce}
echo "{url2}"
```

Ouvrez l'adresse affichée, puis, dans le même shell :

```
code=LE_CODE
{code2}
```
""",
    """
**Solution.** First client: open in Firefox, as `{member}` (password `{password}`),
{url1}
copy the code of the address bar, then
{code1}
Second client:
{pkce}
open the address
{url2}
with the value of `$challenge` in it, copy the code, then
{code2}
The code words are `{badge}` (claim `badge`) and `{locker}` (claim `locker`). A wrong verifier uses the code up:
the next try with the right one answers `invalid_grant` too.
""": """
**Solution.** Premier client : ouvrir dans Firefox, en tant que `{member}` (mot de passe `{password}`),
{url1}
copier le code de la barre d'adresse, puis
{code1}
Second client :
{pkce}
ouvrir l'adresse
{url2}
en y mettant la valeur de `$challenge`, copier le code, puis
{code2}
Les mots de code sont `{badge}` (claim `badge`) et `{locker}` (claim `locker`). Un mauvais vérificateur consomme le code :
l'essai suivant, avec le bon, répond lui aussi `invalid_grant`.
""",
    """
**Questions.**

The code word given to the first client (claim `badge`): @@{badge:[0-9A-Za-z-]*}@@

The code word given to the second client (claim `locker`): @@{locker:[0-9A-Za-z-]*}@@
""": """
**Questions.**

Le mot de code donné au premier client (claim `badge`) : @@{badge:[0-9A-Za-z-]*}@@

Le mot de code donné au second client (claim `locker`) : @@{locker:[0-9A-Za-z-]*}@@
""",
    """
**Hint 1.** Both code words are in the replies of the address `userinfo`, asked with the access token of each file.
They are not in the ID tokens.
""": """
**Indice 1.** Les deux mots de code sont dans les réponses de l'adresse `userinfo`, interrogée avec le jeton d'accès de
chaque fichier. Ils ne sont pas dans les jetons d'identité.
""",
    "the reply of the first client is saved, its ID token is the right one": "la réponse du premier client est enregistrée, son jeton d'identité est le bon",
    "the reply of the public client is saved, its ID token is the right one": "la réponse du client public est enregistrée, son jeton d'identité est le bon",
    "the code word given to the first client": "le mot de code donné au premier client",
    "the code word given to the second client": "le mot de code donné au second client",
    "Part 2 — Checking a token": "Partie 2 — Vérifier un jeton",
    "A program that trusts nobody": "Un programme qui ne fait confiance à personne",
    """
Section @@ref:token@@. On `desk`, write the program `{program}`:

```
check-token CONFIGURATION TOKEN
```

- `CONFIGURATION` is a JSON file with the expected issuer (`issuer`), the client identifier of the application
  (`client_id`) and the key set of the provider (`jwks`): see `{dir}/config.json`;
- `TOKEN` is a file that holds one ID token.

For a token that can be trusted, it prints the user (the claim `sub`), alone on a line, and ends with the status 0.
For **any other** token it prints nothing on its standard output and ends with the status 1; the reason may go to the
error output. Only `RS256` is accepted. A token without `exp` is refused.

The file is there, in Python, and refuses everything; you may write it in another language. Sample tokens are in
`{dir}/samples`; the command `token-check` runs your program on each of them and says which ones it judges wrong. The
evaluation uses other tokens, other keys and another issuer, with every trick of the section.
""": """
Section @@ref:token@@. Sur `desk`, écrivez le programme `{program}` :

```
check-token CONFIGURATION JETON
```

- `CONFIGURATION` est un fichier JSON avec l'émetteur attendu (`issuer`), l'identifiant de client de l'application
  (`client_id`) et le jeu de clés du fournisseur (`jwks`) : voyez `{dir}/config.json` ;
- `JETON` est un fichier qui contient un jeton d'identité.

Pour un jeton digne de confiance, il affiche l'utilisateur (le claim `sub`), seul sur une ligne, et se termine avec le
code de retour 0. Pour **tout autre** jeton, il n'affiche rien sur sa sortie standard et se termine avec le code de
retour 1 ; la raison peut aller sur la sortie d'erreur. Seul `RS256` est accepté. Un jeton sans `exp` est refusé.

Le fichier est là, en Python, et refuse tout ; vous pouvez l'écrire dans un autre langage. Des exemples de jetons sont
dans `{dir}/samples` ; la commande `token-check` lance votre programme sur chacun d'eux et dit lesquels il juge mal.
L'évaluation utilise d'autres jetons, d'autres clés et un autre émetteur, avec toutes les ruses de la section.
""",
    """
**Hint 1.** Section @@ref:token@@ has the list of the five checks and the call of `jwcrypto` that does most of them.
Compare the list with the arguments of the call: each check must come from somewhere.
""": """
**Indice 1.** La section @@ref:token@@ donne la liste des cinq vérifications et l'appel de `jwcrypto` qui en fait la
plupart. Comparez la liste avec les arguments de l'appel : chaque vérification doit venir de quelque part.
""",
    """
**Hint 2.**

- `jwk.JWKSet.from_json` wants a text: `json.dumps(config["jwks"])`. The library chooses the key with `kid`, and
  accepts a list as audience.
- Without `algs`, more algorithms than yours are accepted.
- `check_claims` requires the claims it names, `exp` and `sub` too; one that may be absent, `nbf`, is better compared
  by your own code, afterwards, on the claims.
- Catch the exceptions around **everything**: a file that is not a token is a refusal, not a crash with a page of
  text. `sys.exit("text")` writes the text on the error output and ends with the status 1.
- Print `sub` at the very end, when nothing can fail any more.
""": """
**Indice 2.**

- `jwk.JWKSet.from_json` attend un texte : `json.dumps(config["jwks"])`. La bibliothèque choisit la clé d'après `kid`, et
  accepte une liste comme audience.
- Sans `algs`, d'autres algorithmes que le vôtre sont acceptés.
- `check_claims` exige les claims qu'il nomme, donc aussi `exp` et `sub` ; celui qui peut être absent, `nbf`, se compare
  mieux dans votre propre code, ensuite, sur les claims.
- Interceptez les exceptions autour de **tout** : un fichier qui n'est pas un jeton est un refus, pas un plantage avec une
  page de texte. `sys.exit("texte")` écrit le texte sur la sortie d'erreur et se termine avec le code de retour 1.
- Affichez `sub` tout à la fin, quand plus rien ne peut échouer.
""",
    """
**Hint 3.** The complete program:

```
{code}
```
""": """
**Indice 3.** Le programme complet :

```
{code}
```
""",
    """
**Solution.** `{program}` on `desk`, mode 755:
{code}
The hidden tokens: three valid ones (an audience as a list, the second key of the set); an altered one, a key of a
stranger under a known `kid`, an unknown `kid`; `none` and `HS256` with the public key as the secret; another issuer,
the right one with a few letters more, two other audiences; expired, without `exp`, `nbf` in the future. The refusals
count only when the three valid tokens are accepted, and the valid ones only when at least one bad token is refused.
""": """
**Solution.** `{program}` sur `desk`, mode 755 :
{code}
Les jetons cachés : trois valables (une audience sous forme de liste, la deuxième clé du jeu) ; un jeton modifié, la clé
d'un inconnu sous un `kid` connu, un `kid` inconnu ; `none`, et `HS256` avec la clé publique comme secret ; un autre
émetteur, le bon avec quelques lettres de plus, deux autres audiences ; expiré, sans `exp`, `nbf` dans le futur. Les refus
ne comptent que si les trois jetons valables sont acceptés, et les jetons valables que si au moins un mauvais jeton est
refusé.
""",
    "the valid tokens are accepted and their user printed, without accepting "
                                              "everything": "les jetons valables sont acceptés et leur utilisateur affiché, sans que tout soit accepté",
    "a changed token and the keys of a stranger are refused": "un jeton modifié et les clés d'un inconnu sont refusés",
    "the algorithms other than RS256 are refused": "les algorithmes autres que RS256 sont refusés",
    "another issuer and another audience are refused": "un autre émetteur et une autre audience sont refusés",
    "a token that is expired, not valid yet or without expiry is refused": "un jeton expiré, pas encore valable ou sans date d'expiration est refusé",
    "Part 3 — A provider": "Partie 3 — Un fournisseur",
    "Setting up a provider": "Mettre en place un fournisseur",
    """
Section @@ref:lemonldap@@. On `sso3`, LemonLDAP::NG is installed with its default configuration, and Apache serves its
portal at `{portal}`. The command `llng` is `lemonldap-ng-cli` without its questions: `llng get portal`.

1. **The portal**: its address is `{portal}`, its domain `{domain}`.
2. **The accounts** are those of the directory `ldap://ldap`: the people are under `ou=people,{suffix}`, the groups
   under `ou=groups,{suffix}`. The portal reads them with the account `{dn}`, password `{password}`. The demonstration
   accounts do not work any more.
3. **OpenID Connect**: the provider is on, and signs with an RSA key pair that you make.
4. **A first client**, `demo`: secret `{secret}`, redirect address `{app}/callback`, tokens signed with `RS256`. It
   receives the claims `name`, `email` and `groups`. Whether the provider asks the users to agree is up to you.
5. **Only the members of the group `{group}`** may use this client. The provider itself refuses the others.

To try it, open `{app}/` in Firefox on `desk` and sign in as `{member}`, then as `{other}`.
""": """
Section @@ref:lemonldap@@. Sur `sso3`, LemonLDAP::NG est installé avec sa configuration par défaut, et Apache sert son
portail à l'adresse `{portal}`. La commande `llng` est `lemonldap-ng-cli` sans ses questions : `llng get portal`.

1. **Le portail** : son adresse est `{portal}`, son domaine `{domain}`.
2. **Les comptes** sont ceux de l'annuaire `ldap://ldap` : les personnes sont sous `ou=people,{suffix}`, les groupes sous
   `ou=groups,{suffix}`. Le portail les lit avec le compte `{dn}`, mot de passe `{password}`. Les comptes de démonstration
   ne fonctionnent plus.
3. **OpenID Connect** : le fournisseur est activé, et signe avec une paire de clés RSA que vous fabriquez.
4. **Un premier client**, `demo` : secret `{secret}`, adresse de redirection `{app}/callback`, jetons signés avec `RS256`.
   Il reçoit les claims `name`, `email` et `groups`. Que le fournisseur demande ou non leur accord aux utilisateurs, c'est
   à vous de voir.
5. **Seuls les membres du groupe `{group}`** peuvent utiliser ce client. C'est le fournisseur lui-même qui refuse les
   autres.

Pour l'essayer, ouvrez `{app}/` dans Firefox sur `desk` et connectez-vous en tant que `{member}`, puis en tant que
`{other}`.
""",
    """
**Hint 1.** The tables of section @@ref:lemonldap@@ follow the order of the task: the portal and the accounts, the
issuer, the options of a client, then its claims.
""": """
**Indice 1.** Les tables de la section @@ref:lemonldap@@ suivent l'ordre du travail : le portail et les comptes,
l'émetteur, les options d'un client, puis ses claims.
""",
    """
**Hint 2.**

- Work in this order and try each step: first the portal alone, `{portal}`, with the account of `{member}`; then the
  discovery document; then the application.
- The final `/` of `portal` matters: the application expects the issuer `{portal}`.
- The keys are given by their contents: `oidcServicePrivateKeySig "$(cat FILE)"`, with the quotes.
- The options of the client have long names; a shell variable helps: `o=oidcRPMetaDataOptions`, then
  `llng addKey $o/demo "$o"ClientID demo`.
- The variable that holds the name is `cn`, the one of the address `mail`: `addKey` takes the name of the claim, then
  the variable.
- `llng get oidcRPMetaDataOptions/demo` shows what is there. The reasons of a refusal are in
  `/var/log/apache2/error.log`.
""": """
**Indice 2.**

- Travaillez dans cet ordre et essayez chaque étape : d'abord le portail seul, `{portal}`, avec le compte de `{member}` ;
  puis le document de découverte ; puis l'application.
- Le `/` final de `portal` compte : l'application attend l'émetteur `{portal}`.
- Les clés se donnent par leur contenu : `oidcServicePrivateKeySig "$(cat FICHIER)"`, avec les guillemets.
- Les options du client ont des noms longs ; une variable du shell aide : `o=oidcRPMetaDataOptions`, puis
  `llng addKey $o/demo "$o"ClientID demo`.
- La variable qui contient le nom est `cn`, celle de l'adresse électronique `mail` : `addKey` prend le nom du claim, puis
  la variable.
- `llng get oidcRPMetaDataOptions/demo` montre ce qui est en place. Les raisons d'un refus sont dans
  `/var/log/apache2/error.log`.
""",
    """
**Hint 3.** On `sso3`:

```
{code}
```
""": """
**Indice 3.** Sur `sso3` :

```
{code}
```
""",
    """
**Solution.** On `sso3`:
{code}
`{other}` signs in at the portal, and is refused when the application asks for them ("not authorized"). Without
`IDTokenSignAlg` the token endpoint answers `server_error`; without the rule everybody enters.
""": """
**Solution.** Sur `sso3` :
{code}
`{other}` se connecte au portail, et essuie un refus quand l'application demande son identité (« not authorized »). Sans `IDTokenSignAlg`, `token_endpoint` répond `server_error` ; sans la règle, tout le monde entre.
""",
    "the people of the directory sign in at the portal, the demonstration "
                                              "accounts do not": "les personnes de l'annuaire se connectent au portail, pas les comptes de démonstration",
    "the provider publishes its address and a signing key": "le fournisseur publie son adresse et une clé de signature",
    "a member of the group signs in at the application": "un membre du groupe se connecte à l'application",
    "the application receives the name, the address and the groups": "l'application reçoit le nom, l'adresse électronique et les groupes",
    "the provider refuses the people of other groups and an address that is "
                                              "not registered": "le fournisseur refuse les personnes des autres groupes et une adresse non enregistrée",
    "Part 4 — Apache as a client": "Partie 4 — Apache comme client",
    "A site that knows its visitors": "Un site qui connaît ses visiteurs",
    """
Sections @@ref:apache@@ and @@ref:claims@@. On `app4`, Apache serves `https://{host}/` from the file
`{file}`, and everybody reads everything. The site is registered at `{portal}`:

| client | secret | redirect address | scopes it may ask |
|---|---|---|---|
| `{site}` | `{secret}` | `https://{host}{callback}` | `openid`, `profile`, `email`, `groups` |

1. `/{page}/` is for the people of the company, signed in at the provider. The page shows what it knows of its visitor:
   it must show their **login alone** (`{member}`, without anything after it), their name and their address.
2. `/{group_page}/` is for the members of the group `{group}` only. Another colleague who signs in is refused.
3. The home page stays open to everybody, without any sign-in.
4. The session of a visitor ends after **{idle} minutes** without a request, and after **{hours} hours** in any case.

The pages are written: do not change them.
""": """
Sections @@ref:apache@@ et @@ref:claims@@. Sur `app4`, Apache sert `https://{host}/` d'après le fichier `{file}`, et tout
le monde lit tout. Le site est enregistré sur `{portal}` :

| client | secret | adresse de redirection | scopes qu'il peut demander |
|---|---|---|---|
| `{site}` | `{secret}` | `https://{host}{callback}` | `openid`, `profile`, `email`, `groups` |

1. `/{page}/` est pour les personnes de l'entreprise, connectées chez le fournisseur. La page montre ce qu'elle sait de son
   visiteur : elle doit afficher son **identifiant seul** (`{member}`, sans rien derrière), son nom et son adresse
   électronique.
2. `/{group_page}/` est pour les seuls membres du groupe `{group}`. Un autre collègue qui se connecte est refusé.
3. La page d'accueil reste ouverte à tout le monde, sans aucune connexion.
4. La session d'un visiteur se termine après **{idle} minutes** sans requête, et après **{hours} heures** dans tous les
   cas.

Les pages sont écrites : ne les modifiez pas.
""",
    """
**Hint 1.** Section @@ref:apache@@ has a complete example, then one paragraph for each of the points 1, 2 and 4.
Section @@ref:claims@@ says why a claim may be missing.
""": """
**Indice 1.** La section @@ref:apache@@ a un exemple complet, puis un paragraphe pour chacun des points 1, 2 et 4. La
section @@ref:claims@@ dit pourquoi un claim peut manquer.
""",
    """
**Hint 2.**

- The `OIDC...` lines go in the `<VirtualHost>` of the site; the module must be enabled, and the redirect address
  covered by a `<Location>` too.
- A `-` in place of the name or of the address: the claim did not come, its scope was not asked. `OIDCScope` replaces
  the default list, `openid` included.
- The login followed by `@` and the name of the provider is the default `REMOTE_USER`: one directive changes it.
- `Require valid-user` and `Require claim ...` in the same block are alternatives: one is enough to enter. Keep only
  the second for the group.
- The two limits are in seconds.
- After each change: `apache2ctl configtest`, `systemctl restart apache2`, and a new private window.
""": """
**Indice 2.**

- Les lignes `OIDC...` vont dans le `<VirtualHost>` du site ; le module doit être activé, et l'adresse de redirection
  couverte elle aussi par un `<Location>`.
- Un `-` à la place du nom ou de l'adresse électronique : le claim n'est pas venu, son scope n'a pas été demandé.
  `OIDCScope` remplace la liste par défaut, `openid` compris.
- L'identifiant suivi de `@` et du nom du fournisseur est le `REMOTE_USER` par défaut : une directive le change.
- `Require valid-user` et `Require claim ...` dans le même bloc sont des alternatives : une seule suffit pour entrer. Pour
  le groupe, ne gardez que la seconde.
- Les deux limites sont en secondes.
- Après chaque changement : `apache2ctl configtest`, `systemctl restart apache2`, et une nouvelle fenêtre privée.
""",
    """
**Hint 3.** On `app4`:

```
{code}
```
""": """
**Indice 3.** Sur `app4` :

```
{code}
```
""",
    """
**Solution.** On `app4`:
{code}
`{other}`, who is not in the group, receives an error 401 on `/{group_page}/` (403 with
`AuthzSendForbiddenOnFailure on`).
""": """
**Solution.** Sur `app4` :
{code}
`{other}`, qui n'est pas dans le groupe, reçoit une erreur 401 sur `/{group_page}/` (403 avec
`AuthzSendForbiddenOnFailure on`).
""",
    "the page of the company opens after a sign-in at the provider": "la page de l'entreprise s'ouvre après une connexion chez le fournisseur",
    "the page knows the login alone, the name and the address, whatever "
                                              "headers the browser sends": "la page connaît l'identifiant seul, le nom et l'adresse électronique, quels que soient les en-têtes du navigateur",
    "the page of the group opens for its members and refuses the others": "la page du groupe s'ouvre pour ses membres et refuse les autres",
    "the home page stays open to everybody": "la page d'accueil reste ouverte à tout le monde",
    "the two limits of the session": "les deux limites de la session",
    "Part 5 — One sign-in, one sign-out": "Partie 5 — Une connexion, une déconnexion",
    "Two sites, one session": "Deux sites, une seule session",
    """
Sections @@ref:logout@@ and @@ref:apache@@. On `app5`, Apache serves two sites, `https://{host1}/` and
`https://{host2}/`, open to everybody. They are **not registered** at `{portal}`. You register them yourself, through
the API `{api}`, with the account `{account}`, password `{password}`. This account may only manage the clients `{site1}`
and `{site2}`.

| client | secret | redirect address |
|---|---|---|
| `{site1}` | `{secret1}` | `https://{host1}{callback}` |
| `{site2}` | `{secret2}` | `https://{host2}{callback}` |

1. On each site, `/{page}/` is for the people of the company, signed in at the provider. Whoever is signed in on one
   site enters the other **without a password**.
2. On each site, the address `{logout}` signs the visitor out, and ends on the page `{goodbye}` of the same site (the
   page exists, and stays open to everybody).
3. This sign-out is complete: the session at the provider is closed, and **the other site is closed too**: the provider
   calls it directly (back-channel), the visitor does nothing there.
""": """
Sections @@ref:logout@@ et @@ref:apache@@. Sur `app5`, Apache sert deux sites, `https://{host1}/` et `https://{host2}/`,
ouverts à tout le monde. Ils ne sont **pas enregistrés** sur `{portal}`. C'est vous qui les enregistrez, par l'API
`{api}`, avec le compte `{account}`, mot de passe `{password}`. Ce compte ne peut gérer que les clients `{site1}` et
`{site2}`.

| client | secret | adresse de redirection |
|---|---|---|
| `{site1}` | `{secret1}` | `https://{host1}{callback}` |
| `{site2}` | `{secret2}` | `https://{host2}{callback}` |

1. Sur chaque site, `/{page}/` est pour les personnes de l'entreprise, connectées chez le fournisseur. Une personne
   connectée sur un site entre dans l'autre **sans mot de passe**.
2. Sur chaque site, l'adresse `{logout}` déconnecte le visiteur, et aboutit à la page `{goodbye}` du même site (la page
   existe, et reste ouverte à tout le monde).
3. Cette déconnexion est complète : la session chez le fournisseur est fermée, et **l'autre site l'est aussi** : le
   fournisseur l'appelle directement (*back-channel*), le visiteur n'y fait rien.
""",
    """
**Hint 1.** Section @@ref:logout@@ explains the two halves of a sign-out, the two special addresses of the module, and
the document that registers a client. The configuration of each site is the example of section @@ref:apache@@.
""": """
**Indice 1.** La section @@ref:logout@@ explique les deux moitiés d'une déconnexion, les deux adresses spéciales du module
et le document qui enregistre un client. La configuration de chaque site est l'exemple de la section @@ref:apache@@.
""",
    """
**Hint 2.**

- Four addresses per site: the redirect address, the page `{goodbye}` (`postLogoutRedirectUris`), the address the
  provider calls (`logoutUrl`, with `?logout=backchannel`), and `{logout}`, which exists on the site only.
- The API refuses to register the same name twice: remove the client, or change it with `PATCH`.
- `{logout}` is a `Redirect` to the redirect address with `?logout=` and the **encoded** address of the final page.
- If the sign-out ends on a page of the provider, the final page is not registered to the character.
- If the other site stays open, read its registration again: `logoutType` and `logoutUrl`. Each call of the provider is
  a line `logout=backchannel` in `/var/log/apache2/other_vhosts_access.log`; `error.log` beside it says why one failed.
- `/{page}/` in one tab for each site shows the result: reload them after the sign-out.
""": """
**Indice 2.**

- Quatre adresses par site : l'adresse de redirection, la page `{goodbye}` (`postLogoutRedirectUris`), l'adresse que le
  fournisseur appelle (`logoutUrl`, avec `?logout=backchannel`), et `{logout}`, qui n'existe que sur le site.
- L'API refuse d'enregistrer deux fois le même nom : supprimez le client, ou modifiez-le avec `PATCH`.
- `{logout}` est un `Redirect` vers l'adresse de redirection avec `?logout=` et l'adresse **encodée** de la page finale.
- Si la déconnexion aboutit à une page du fournisseur, la page finale n'est pas enregistrée au caractère près.
- Si l'autre site reste ouvert, relisez son enregistrement : `logoutType` et `logoutUrl`. Chaque appel du fournisseur est
  une ligne `logout=backchannel` dans `/var/log/apache2/other_vhosts_access.log` ; à côté, `error.log` dit pourquoi un
  appel a échoué.
- `/{page}/` dans un onglet pour chaque site montre le résultat : rechargez-les après la déconnexion.
""",
    """
**Hint 3.** On `app5`:

```
{code}
```
""": """
**Indice 3.** Sur `app5` :

```
{code}
```
""",
    """
**Solution.** On `app5`:
{code}
Without `logoutUrl` the second site stays open until its own session ends: the visitor believes they signed out. The
evaluation signs in on `{site1}`, opens `{site2}`, signs out of `{site1}`, then asks both sites and the portal again
with the same browser.
""": """
**Solution.** Sur `app5` :
{code}
Sans `logoutUrl`, le second site reste ouvert jusqu'à la fin de sa propre session : le visiteur croit s'être déconnecté.
L'évaluation se connecte sur `{site1}`, ouvre `{site2}`, se déconnecte de `{site1}`, puis interroge de nouveau les deux
sites et le portail avec le même navigateur.
""",
    "signed in on one site, the visitor enters the other without a password": "connecté sur un site, le visiteur entre dans l'autre sans mot de passe",
    "the sign-out closes the site and ends on its page": "la déconnexion ferme le site et aboutit à sa page",
    "the session at the provider is closed": "la session chez le fournisseur est fermée",
    "the other site is closed too": "l'autre site est fermé aussi",
    "Part 6 — Four tickets": "Partie 6 — Quatre tickets",
    "Four applications that refuse their users": "Quatre applications qui refusent leurs utilisateurs",
    """
Section @@ref:diagnosis@@. On `app6`, four applications of the company use the provider `{portal}`. Each has its file
`{dir}/NAME.ini` and its service `{unit}NAME`; they were all working last month. Four tickets came in:

- **`{address}`**: "I click on *Sign in* and I land on an error page. It is not even a page of the application."
- **`{token}`**: "My password is accepted, then the application says that the sign-in failed. It is so for everybody
  since we moved the application."
- **`{keys}`**: "The sign-in failed. It worked before the maintenance of the provider, last week-end; the other
  applications work."
- **`{access}`**: "I am signed in, I see my name, and it says that my account may not use this application. I am in the
  right group!"

What the registrations at the provider say, which is right:

| application | redirect address | secret | group that may use it |
|---|---|---|---|
{apps}

Each client identifier is the name of the application. Its scopes are `openid`, `profile`, `email` and `groups`.

Find the fault of each application and repair it **in its file**, then restart its service. There is one fault per
application. The protections must stay: the evaluation signs in, then tries what an attacker would.
""": """
Section @@ref:diagnosis@@. Sur `app6`, quatre applications de l'entreprise utilisent le fournisseur `{portal}`. Chacune a
son fichier `{dir}/NOM.ini` et son service `{unit}NOM` ; toutes fonctionnaient le mois dernier. Quatre tickets sont
arrivés :

- **`{address}`** : « Je clique sur *Sign in* et j'arrive sur une page d'erreur. Ce n'est même pas une page de
  l'application. »
- **`{token}`** : « Mon mot de passe est accepté, puis l'application dit que la connexion a échoué. C'est pareil pour tout
  le monde depuis que nous avons déplacé l'application. »
- **`{keys}`** : « La connexion a échoué. Cela marchait avant la maintenance du fournisseur, le week-end dernier ; les
  autres applications marchent. »
- **`{access}`** : « Je suis connecté, je vois mon nom, et on me dit que mon compte ne peut pas utiliser cette
  application. Je suis pourtant dans le bon groupe ! »

Ce que disent les enregistrements chez le fournisseur, qui sont justes :

| application | adresse de redirection | secret | groupe qui peut l'utiliser |
|---|---|---|---|
{apps}

Chaque identifiant de client est le nom de l'application. Ses scopes sont `openid`, `profile`, `email` et `groups`.

Trouvez la panne de chaque application et réparez-la **dans son fichier**, puis redémarrez son service. Il y a une seule
panne par application. Les protections doivent rester : l'évaluation se connecte, puis essaie ce que ferait un attaquant.
""",
    """
**Hint 1.** The table of section @@ref:diagnosis@@ says where to look for each of the four symptoms. The journal of an
application is `journalctl -u {unit}NAME`: try to sign in, then read its last lines.
""": """
**Indice 1.** La table de la section @@ref:diagnosis@@ dit où regarder pour chacun des quatre symptômes. Le journal d'une
application est `journalctl -u {unit}NOM` : essayez de vous connecter, puis lisez ses dernières lignes.
""",
    """
**Hint 2.**

- `{address}`: the request leaves the application and the provider refuses it. In the address bar, decode
  `redirect_uri` and compare it with the table, to the character.
- `{token}`: the journal says what the token contains and what the application expects. The discovery document of the
  provider says which of the two is right about the issuer.
- `{keys}`: the journal names the key of the token. Compare it with the key set the provider publishes today, then see
  where the application takes its keys from (section `[token]`).
- `{access}`: the journal says which claim was read, what it contained and what was required. An empty list: the claim
  was not asked, or it has another name.
- The settings `check_...` switch protections off: none of them is the fault.
""": """
**Indice 2.**

- `{address}` : la requête quitte l'application et le fournisseur la refuse. Dans la barre d'adresse, décodez
  `redirect_uri` et comparez-la avec la table, au caractère près.
- `{token}` : le journal dit ce que contient le jeton et ce qu'attend l'application. Au sujet de l'émetteur, le document
  de découverte du fournisseur dit lequel des deux a raison.
- `{keys}` : le journal nomme la clé du jeton. Comparez-la avec le jeu de clés que le fournisseur publie aujourd'hui, puis
  voyez où l'application prend ses clés (section `[token]`).
- `{access}` : le journal dit quel claim a été lu, ce qu'il contenait et ce qui était exigé. Une liste vide : le claim n'a
  pas été demandé, ou il porte un autre nom.
- Les réglages `check_...` désactivent des protections : aucun d'eux n'est la panne.
""",
    """
**Hint 3.** The four repairs, on `app6`:

```
{code}
```
""": """
**Indice 3.** Les quatre réparations, sur `app6` :

```
{code}
```
""",
    """
**Solution.** The faults: {address}; {token}; {keys}; {access}. On `app6`:
{code}
The evaluation signs in at each application as `{member}` and as `{other}` (refused: another group), sends ID tokens to
`/api/me` (a true one, then an altered one, the key of a stranger, no algorithm, another issuer, another client, an
expired one), and gives a browser the code obtained by another one. A repair by `check_... = no` or by
`allowed_group = *` keeps the points of the service and loses the one of the protection.
""": """
**Solution.** Les pannes : {address} ; {token} ; {keys} ; {access}. Sur `app6` :
{code}
L'évaluation se connecte à chaque application en tant que `{member}` et en tant que `{other}` (refusé : un autre groupe),
envoie des jetons d'identité à `/api/me` (un vrai, puis un jeton modifié, la clé d'un inconnu, aucun algorithme, un autre
émetteur, un autre client, un jeton expiré), et donne à un navigateur le code obtenu par un autre. Une réparation par
`check_... = no` ou par `allowed_group = *` garde les points du service et perd celui de la protection.
""",
    "the first ticket: a member of the group signs in": "le premier ticket : un membre du groupe se connecte",
    "the first ticket: the application refuses what it must": "le premier ticket : l'application refuse ce qu'elle doit refuser",
    "the second ticket: a member of the group signs in": "le deuxième ticket : un membre du groupe se connecte",
    "the second ticket: the application refuses what it must": "le deuxième ticket : l'application refuse ce qu'elle doit refuser",
    "the third ticket: a member of the group signs in": "le troisième ticket : un membre du groupe se connecte",
    "the third ticket: the application refuses what it must": "le troisième ticket : l'application refuse ce qu'elle doit refuser",
    "the fourth ticket: a member of the group signs in": "le quatrième ticket : un membre du groupe se connecte",
    "the fourth ticket: the application refuses what it must": "le quatrième ticket : l'application refuse ce qu'elle doit refuser",
    "Bonus — The same by SAML": "Bonus — La même chose par SAML",
    "Bonus: a SAML application": "Bonus : une application SAML",
    """
Section @@ref:saml@@. On `app7`, Apache serves `https://{host}/` from the file `{file}`, open to everybody. The provider
`{portal}` knows this site as a SAML service provider: its metadata, its key and its certificate are in `{dir}`
(`sp.xml`, `sp.key`, `sp.crt`). The provider sends the attributes `uid`, `mail` and `groups`.

1. `/{page}/` is for the people of the company, signed in **by SAML**. The page must show their login (`{member}`) and
   their address.
2. `/{group_page}/` is for the members of the group `{group}` only.

Whoever is already signed in at the provider, by any application, enters without a password.
""": """
Section @@ref:saml@@. Sur `app7`, Apache sert `https://{host}/` d'après le fichier `{file}`, ouvert à tout le monde. Le
fournisseur `{portal}` connaît ce site comme fournisseur de service SAML : ses métadonnées, sa clé et son certificat sont
dans `{dir}` (`sp.xml`, `sp.key`, `sp.crt`). Le fournisseur envoie les attributs `uid`, `mail` et `groups`.

1. `/{page}/` est pour les personnes de l'entreprise, connectées **par SAML**. La page doit afficher leur identifiant
   (`{member}`) et leur adresse électronique.
2. `/{group_page}/` est pour les seuls membres du groupe `{group}`.

Une personne déjà connectée chez le fournisseur, par n'importe quelle application, entre sans mot de passe.
""",
    """
**Hint 1.** Section @@ref:saml@@ has the complete configuration. One file is missing in `{dir}`: the metadata of the
provider, and the section says where they are.
""": """
**Indice 1.** La section @@ref:saml@@ a la configuration complète. Un fichier manque dans `{dir}` : les métadonnées du
fournisseur, et la section dit où elles sont.
""",
    """
**Hint 2.**

- `MellonEndpointPath` must match the addresses written in `sp.xml`: look for `Location=`.
- Save the metadata of the provider with `curl` before you restart Apache.
- The login shown is a random text as long as `MellonUser` does not name the right attribute.
- For the group, `MellonCond` comes in addition to `Require valid-user`, in the same block.
- `apache2ctl configtest` checks the files; `/var/log/apache2/error.log` says why a sign-in failed.
""": """
**Indice 2.**

- `MellonEndpointPath` doit correspondre aux adresses écrites dans `sp.xml` : cherchez `Location=`.
- Enregistrez les métadonnées du fournisseur avec `curl` avant de redémarrer Apache.
- L'identifiant affiché est un texte aléatoire tant que `MellonUser` ne nomme pas le bon attribut.
- Pour le groupe, `MellonCond` s'ajoute à `Require valid-user`, dans le même bloc.
- `apache2ctl configtest` vérifie les fichiers ; `/var/log/apache2/error.log` dit pourquoi une connexion a échoué.
""",
    """
**Hint 3.** On `app7`:

```
{code}
```
""": """
**Indice 3.** Sur `app7` :

```
{code}
```
""",
    """
**Solution.** On `app7`:
{code}
""": """
**Solution.** Sur `app7` :
{code}
""",
    "the page opens after a sign-in by SAML and knows its visitor": "la page s'ouvre après une connexion par SAML et connaît son visiteur",
    "already signed in at the provider, the visitor enters without a password": "déjà connecté chez le fournisseur, le visiteur entre sans mot de passe",
}}
