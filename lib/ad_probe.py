#!/usr/bin/env python3
"""What the grader asks an Active Directory domain controller (the Samba Python library), copied to
a hidden machine by ``samba_ad.install_ad_probe()``.

``sre-ad-probe directory SPEC`` reads: the root DSE, the NetBIOS name, the password policy, the
owners of the FSMO roles and the objects of the searches of the specification.
``sre-ad-probe policy SPEC`` measures the password policy with an account of its own: the lengths
that are refused, the policy a group gives, the number of failures that lock an account.
``sre-ad-probe replication SPEC`` writes on each of two controllers and reads on the other one.
``sre-ad-probe populate SPEC`` fills a domain that a lab gives: units, accounts, groups.

SPEC is a JSON file. Each command prints one JSON document of facts (never a verdict, never a
password) and exits 0, also when nothing answers: ``connected`` is false and ``error`` says why.
What the measures create has the name given by the specification and is removed before they end.
"""
import json
import secrets
import subprocess
import sys

ROLE_OBJECTS = {
    "schema": "CN=Schema,CN=Configuration,{base}",
    "naming": "CN=Partitions,CN=Configuration,{base}",
    "pdc": "{base}",
    "rid": "CN=RID Manager$,CN=System,{base}",
    "infrastructure": "CN=Infrastructure,{base}",
    "domaindns": "CN=Infrastructure,DC=DomainDnsZones,{base}",
    "forestdns": "CN=Infrastructure,DC=ForestDnsZones,{base}",
}
POLICY_ATTRIBUTES = ("minPwdLength", "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow", "pwdProperties",
                     "maxPwdAge")
ROOT_ATTRIBUTES = ("defaultNamingContext", "dnsHostName")
WRONG_PASSWORD = "Wrong-password-0"


def base_dn(domain):
    """``ad.example.org`` -> ``DC=ad,DC=example,DC=org``."""
    return ",".join(f"DC={label}" for label in domain.strip(".").split("."))


def server_of_role(owner):
    """The controller named by a ``fSMORoleOwner`` value (``CN=NTDS Settings,CN=DC1,CN=Servers,...``)."""
    parts = [part.strip() for part in (owner or "").split(",")]
    if len(parts) > 1 and parts[0].lower() == "cn=ntds settings" and parts[1].lower().startswith("cn="):
        return parts[1][3:]
    return ""


def password_of_length(length):
    """A random password of exactly *length* characters that has every class the complexity rule asks for."""
    return ("Aa1-" + secrets.token_hex(32))[:length]


def refusal(text):
    """``short`` (refused for its length), else ``refused``: what a password change answered."""
    return "short" if "too short" in text else "refused"


def message_facts(message):
    """An LDAP entry as ``{"dn": ..., attribute: [text, ...]}``."""
    facts = {"dn": str(message.dn)}
    for name in message.keys():
        if name != "dn":
            facts[name] = [bytes(value).decode("utf-8", "replace") for value in message[name]]
    return facts


class Directory:
    """One LDAP connection to a controller, by password (NTLM: no DNS, no clock, no KDC involved)."""

    def __init__(self, server, domain, netbios, user, password):
        import ldb
        from samba.credentials import DONT_USE_KERBEROS, Credentials
        from samba.param import LoadParm
        from samba.samdb import SamDB
        self.ldb = ldb
        parameters = LoadParm()
        parameters.load_default()
        credentials = Credentials()
        credentials.guess(parameters)
        credentials.set_username(user)
        credentials.set_password(password)
        credentials.set_domain(netbios)
        credentials.set_kerberos_state(DONT_USE_KERBEROS)
        self.db = SamDB(url=f"ldap://{server}", credentials=credentials, lp=parameters)
        self.base = base_dn(domain)

    def search(self, base=None, scope=None, expression="(objectClass=*)", attributes=()):
        scope = self.ldb.SCOPE_SUBTREE if scope is None else scope
        try:
            found = self.db.search(base=self.base if base is None else base, scope=scope, expression=expression,
                                   attrs=list(attributes) or ["name"])
        except self.ldb.LdbError:
            return []
        return [message_facts(message) for message in found]

    def read(self, dn, attributes=()):
        found = self.search(base=dn, scope=self.ldb.SCOPE_BASE, attributes=attributes)
        return found[0] if found else {}

    def account(self, name, attributes=()):
        found = self.search(expression=f"(sAMAccountName={name})", attributes=attributes)
        return found[0] if found else {}

    def set_password(self, name, password):
        """``accepted``, ``short`` or ``refused``."""
        try:
            self.db.setpassword(f"(sAMAccountName={name})", password)
        except Exception as e:      # an LdbError, or what the library makes of it
            return refusal(str(e))
        return "accepted"

    def remove(self, name):
        try:
            self.db.deleteuser(name)
        except Exception:           # it is not there
            pass

    def write(self, dn, attribute, value):
        message = self.ldb.Message(self.ldb.Dn(self.db, dn))
        message[attribute] = self.ldb.MessageElement(value, self.ldb.FLAG_MOD_REPLACE, attribute)
        self.db.modify(message)


def connect(spec, server=None):
    return Directory(server or spec["server"], spec["domain"], spec["netbios"], spec["user"], spec["password"])


def directory(spec):
    ad = connect(spec)
    facts = {"connected": True, "error": ""}
    root = ad.read("", ROOT_ATTRIBUTES)
    facts["root"] = {name: root.get(name, [""])[0] for name in ROOT_ATTRIBUTES}
    partitions = ad.search(base=f"CN=Partitions,CN=Configuration,{ad.base}",
                           expression=f"(&(nETBIOSName=*)(nCName={ad.base}))", attributes=("nETBIOSName",))
    facts["netbios"] = partitions[0]["nETBIOSName"][0] if partitions else ""
    policy = ad.read(ad.base, POLICY_ATTRIBUTES)
    facts["policy"] = {name: int(policy[name][0]) for name in POLICY_ATTRIBUTES if name in policy}
    facts["roles"] = {role: server_of_role(ad.read(dn.format(base=ad.base), ("fSMORoleOwner",))
                                           .get("fSMORoleOwner", [""])[0])
                      for role, dn in ROLE_OBJECTS.items()}
    facts["objects"] = {label: ad.search(expression=wanted["filter"], attributes=wanted.get("attributes", ()))
                        for label, wanted in spec.get("search", {}).items()}
    return facts


def lengths(ad, name, wanted):
    return {str(length): ad.set_password(name, password_of_length(length)) for length in wanted}


def failures_that_lock(spec, ad, name, most):
    """How many wrong passwords in a row lock the account (None: more than *most*)."""
    for count in range(1, most + 1):
        try:
            Directory(spec["server"], spec["domain"], spec["netbios"], name, WRONG_PASSWORD)
        except Exception:           # the refusal that is wanted
            pass
        if ad.account(name, ("lockoutTime",)).get("lockoutTime", ["0"])[0] not in ("", "0"):
            return count
    return None


def policy(spec):
    ad = connect(spec)
    name, group = spec["check_user"], spec.get("group", "")
    facts = {"connected": True, "error": "", "lengths": {}, "group_policy": "", "group_lengths": {}, "locked_after": None}
    ad.remove(name)
    try:
        ad.db.newuser(name, password_of_length(40))
        facts["lengths"] = lengths(ad, name, spec.get("lengths", ()))
        if group and ad.account(group):
            ad.db.add_remove_group_members(group, [name], add_members_operation=True)
            facts["group_policy"] = ad.account(name, ("msDS-ResultantPSO",)).get("msDS-ResultantPSO", [""])[0]
            facts["group_lengths"] = lengths(ad, name, spec.get("group_lengths", ()))
            ad.db.add_remove_group_members(group, [name], add_members_operation=False)
        ad.set_password(name, password_of_length(40))
        facts["locked_after"] = failures_that_lock(spec, ad, name, int(spec.get("most_failures", 10)))
    finally:
        ad.remove(name)
    return facts


def pull(spec, destination, source):
    """Ask *destination* to replicate the domain from *source* now: True when it did."""
    command = ["samba-tool", "drs", "replicate", destination, source, base_dn(spec["domain"]),
               "-U", f"{spec['netbios']}\\{spec['user']}", f"--password={spec['password']}"]
    try:
        return subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def one_way(spec, writer, reader, destination, source, attribute):
    """Write a value on one controller, have the other one pull it, read it there."""
    facts = {"written": False, "pulled": False, "read": False}
    if writer is None or reader is None:
        return facts
    value = secrets.token_hex(8)
    try:
        writer.write(spec["object"], attribute, value)
        facts["written"] = True
    except Exception:               # refused, or the object is not there
        return facts
    facts["pulled"] = pull(spec, destination, source)
    facts["read"] = reader.read(spec["object"], (attribute,)).get(attribute) == [value]
    return facts


def replication(spec):
    facts = {"connected": False, "error": "", "controllers": {}}
    opened = {}
    for label in ("first", "second"):
        try:
            opened[label] = connect(spec, spec[label]["address"])
        except Exception as e:
            opened[label] = None
            facts["error"] = short(e)
        facts["controllers"][label] = opened[label] is not None
    facts["connected"] = all(facts["controllers"].values())
    first, second = spec["first"]["name"], spec["second"]["name"]
    facts["first_to_second"] = one_way(spec, opened["first"], opened["second"], second, first, "description")
    facts["second_to_first"] = one_way(spec, opened["second"], opened["first"], first, second, "info")
    return facts


def populate(spec):
    """Units (``["OU=Berlin", ...]``, a parent before its children), accounts and groups of a given domain."""
    ad = connect(spec)
    for unit in spec.get("units", ()):
        ad.db.create_ou(f"{unit},{ad.base}")
    for user in spec.get("users", ()):
        ad.db.newuser(user["name"], user["password"], userou=user.get("unit") or None,
                      givenname=user.get("given") or None, surname=user.get("surname") or None)
    for name, members in spec.get("groups", {}).items():
        ad.db.newgroup(name)
        if members:
            ad.db.add_remove_group_members(name, list(members), add_members_operation=True)
    return {"connected": True, "error": ""}


def short(error):
    return f"{type(error).__name__}: {error}"[:200]


COMMANDS = {"directory": directory, "policy": policy, "replication": replication, "populate": populate}


def main(argv):
    if len(argv) != 3 or argv[1] not in COMMANDS:
        print(f"usage: sre-ad-probe {'|'.join(COMMANDS)} SPEC", file=sys.stderr)
        return 2
    with open(argv[2], encoding="utf-8") as f:
        spec = json.load(f)
    try:
        facts = COMMANDS[argv[1]](spec)
    except Exception as e:          # nothing answers, or the password is refused
        facts = {"connected": False, "error": short(e)}
    print(json.dumps(facts, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
