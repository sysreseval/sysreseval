"""The questions of ``scripts/install-web.sh``: every one has a default (the answer of the run
before, or what a configuration written by hand already says), nothing is changed while they
are asked, and a password is never echoed nor kept in the answers."""
import getpass
import os
import socket

from . import answers as A
from . import render


class Stop(Exception):
    """The administrator gave up (end of input, or "no" at the summary)."""


class Asker:
    def __init__(self, system, *, read=None, read_secret=None):
        self.system = system
        self._read = read or input
        self._read_secret = read_secret or getpass.getpass

    def say(self, text: str = ''):
        self.system.say(text)

    def _line(self, prompt: str) -> str:
        try:
            return self._read(prompt).strip()
        except EOFError:
            raise Stop() from None

    def text(self, question: str, default: str = '', check=None, empty: bool = False) -> str:
        """One line.  *check* gives the reason an answer is refused ('' when it is fine);
        *empty*: no answer and no default is an answer."""
        while True:
            answer = self._line(f"{question}{f' [{default}]' if default else ''}: ")
            if answer == '-' and empty:       # the way to remove a default
                return ''
            answer = answer or default
            if not answer and not empty:
                self.say("  An answer is needed.")
                continue
            error = check(answer) if check and answer else ''
            if not error:
                return answer
            self.say(f"  {error}")

    def number(self, question: str, default: int, low: int = 1, high: int = 65535) -> int:
        def check(answer):
            return '' if answer.isdigit() and low <= int(answer) <= high else f"A number from {low} to {high}."
        return int(self.text(question, str(default), check))

    def yes(self, question: str, default: bool) -> bool:
        while True:
            answer = self._line(f"{question} [{'Y/n' if default else 'y/N'}]: ").lower()
            if not answer:
                return default
            if answer in ('y', 'yes', 'n', 'no'):
                return answer.startswith('y')
            self.say("  y or n.")

    def choice(self, question: str, options: list, default: str) -> str:
        """One of *options* (``(key, description)``), chosen by its number or its key."""
        self.say(question)
        keys = [key for key, _ in options]
        for number, (key, description) in enumerate(options, 1):
            self.say(f"  {number}. {key}: {description}")
        while True:
            answer = self._line(f"Choice [{default}]: ") or default
            if answer.isdigit() and 1 <= int(answer) <= len(keys):
                return keys[int(answer) - 1]
            if answer in keys:
                return answer
            self.say(f"  One of: {', '.join(keys)} (or its number).")

    def names(self, question: str, default: list, check=None) -> list:
        """A list given on one line, separated by commas or blanks; "-" for none."""
        def all_fine(answer):
            for name in _split(answer):
                error = check(name) if check else ''
                if error:
                    return f"{name}: {error}"
            return ''
        return _split(self.text(question + ' ("-": none)' if default else question, ' '.join(default), all_fine,
                                empty=True))

    def secret(self, question: str) -> str:
        try:
            return self._read_secret(f"{question}: ")
        except EOFError:
            raise Stop() from None


def _split(line: str) -> list:
    return list(dict.fromkeys(line.replace(',', ' ').split()))


def _is_file(path: str) -> str:
    return '' if os.path.isfile(path) else "No such file."


def _a_host(name: str) -> str:
    return '' if A.is_host(name) else "A DNS name or an IP address."


def _a_filter(value: str) -> str:
    return '' if value.startswith('(') and value.endswith(')') else "An LDAP filter, between parentheses."


# ---------------------------------------------------------------------------------------------
# The directory

def directory(asker: Asker, ldap: A.Ldap, held_password: str) -> str:
    """The questions about the directory, answered into *ldap*.  The password of the service
    account ('' for an anonymous search; *held_password* when the one already set is kept)."""
    asker.say()
    asker.say("The directory (an existing LDAP server: none is installed here).")
    while True:
        ldap.uri = asker.text("URI of the directory (ldaps://server, or ldap://server with StartTLS)", ldap.uri)
        ldap.start_tls = ldap.uri.lower().startswith('ldap://')
        errors = [e for e in A.check_ldap(A.Ldap(uri=ldap.uri, start_tls=ldap.start_tls, search_base='x'))]
        if not errors:
            break
        asker.say(f"  {errors[0]}.")
    if ldap.start_tls:
        asker.say("  A plain ldap:// URI: StartTLS will be used (the passwords never travel in clear).")
    if A.is_address(A.ldap_host(ldap.uri)):
        asker.say("  An address: the portal checks the certificate of the directory against DNS names only,")
        asker.say("  so the sign-in works only when the directory is named by a name of its certificate.")
    ldap.ca_file = asker.text("File of the CA that signed the certificate of the directory, when it is a private one\n"
                              "(PEM; empty: the CAs this system trusts; \"-\" to remove)", ldap.ca_file, _is_file,
                              empty=True)
    ldap.search_base = asker.text("Base of the search of the users (ou=people,dc=example,dc=org)", ldap.search_base)
    ldap.login_attribute = asker.text("Attribute holding the login", ldap.login_attribute)
    ldap.user_filter = asker.text("Filter the users must also match (empty: everybody under the base; \"-\" to remove)",
                                  ldap.user_filter, _a_filter, empty=True)
    ldap.bind_dn = asker.text("DN of the service account that searches the users (empty: an anonymous search;\n"
                              "\"-\" to remove)", ldap.bind_dn, empty=True)
    password = ''
    if ldap.bind_dn:
        if not held_password or not asker.yes("Keep the password of that account already set?", True):
            password = asker.secret("Password of the service account (not shown)")
        else:
            password = held_password
    ldap.attr_fullname = asker.text("Attribute of the full name", ldap.attr_fullname)
    ldap.attr_mail = asker.text("Attribute of the e-mail address", ldap.attr_mail)
    ldap.attr_group = asker.text("Attribute of the student group, shown to the instructors (empty: none; \"-\" to remove)",
                                 ldap.attr_group, empty=True)
    kind = 'group' if ldap.instructor_group_filter else 'filter' if ldap.instructor_filter else 'none'
    kind = asker.choice("How the directory tells an instructor from a student:", [
        ('filter', "the entry of an instructor matches a filter, such as (gidNumber=2000) or (employeeType=staff)"),
        ('group', "the instructors are the members of a group"),
        ('none', "it does not: everybody is a student (instructor_groups of web.toml can still name groups)")], kind)
    if kind == 'filter':
        ldap.instructor_filter = asker.text("Filter an instructor's entry matches", ldap.instructor_filter, _a_filter)
        ldap.instructor_group_filter = ''
    elif kind == 'group':
        ldap.instructor_filter = ''
        ldap.group_search_base = asker.text("Base of the search of the groups (ou=groups,dc=example,dc=org)",
                                            ldap.group_search_base)
        ldap.instructor_group_filter = asker.text(
            "Filter that finds the group of the instructors when the user is in it; {login} and {dn} stand for\n"
            "the user: (&(cn=teachers)(memberUid={login})), (&(cn=staff)(member={dn}))",
            ldap.instructor_group_filter, _a_group_filter)
    else:
        ldap.instructor_filter = ldap.instructor_group_filter = ''
    if ldap.group_search_base:
        ldap.administrator_group_filter = asker.text(
            "Filter that finds the group of the administrators of the site, in the same way (empty: none;\n"
            "\"-\" to remove)", ldap.administrator_group_filter, _a_group_filter, empty=True)
    else:
        ldap.administrator_group_filter = ''
    return password


def _a_group_filter(value: str) -> str:
    if _a_filter(value):
        return _a_filter(value)
    return '' if '{login}' in value or '{dn}' in value else "It must name the user: {login} or {dn}."


# ---------------------------------------------------------------------------------------------
# The whole set

def portal(asker: Asker, defaults: A.Answers, held: render.Secrets, *, pool_host_possible: bool,
           pool_host_note: str = '', pool_host_elsewhere: str = '') -> tuple:
    """Every question of ``portal``: ``(answers, the secrets given now)``.  ``Stop`` when the
    administrator does not confirm the summary."""
    a = A.answers_from_dict(defaults.to_dict())            # a copy to answer into
    given = render.Secrets()
    asker.say("The web site of SysResEval: a few questions, then a summary; nothing is changed before it.")
    asker.say()
    a.mode = asker.choice("Where the services of the site run:", [
        (A.MODE_HOST, "on this machine itself (systemd, the packages of the distribution)"),
        (A.MODE_COMPOSE, "in containers (a Docker Compose stack; Docker must be installed)")], a.mode)
    asker.say()
    a.site_name = asker.text("Name of the site as the browsers will type it (a DNS name, or an IP address)",
                             a.site_name or socket.getfqdn(), _a_host)
    a.port = asker.number("Port of the site (https)", a.port)
    asker.say()
    a.signin = asker.choice("How the users sign in:", [
        (A.SIGNIN_ANONYMOUS, "they do not: every visitor is an anonymous student (a demonstration, a closed network)"),
        (A.SIGNIN_LDAP, "on the login page of the portal, with the accounts of an LDAP directory"),
        (A.SIGNIN_APACHE, "Apache asks their password itself (the dialog of the browser), with an LDAP directory")],
        a.signin)
    if a.uses_ldap:
        given.ldap_bind_password = directory(asker, a.ldap, held.ldap_bind_password)
        a.administrators = asker.names("Logins of the administrators of the site (they see every page; instructors only)",
                                       a.administrators)
    else:
        a.administrators = []
    asker.say()
    cert = a.certificate
    cert.kind = asker.choice("The certificate of the site:", [
        (A.CERT_PRIVATE_CA, "made here, signed by a private CA made here too (each browser must trust that CA once)"),
        (A.CERT_FILES, "files you have (from your institution, a public CA...)")], cert.kind)
    if cert.kind == A.CERT_FILES:
        cert.cert_file = asker.text("Certificate file (PEM, with its chain)", cert.cert_file, _is_file)
        cert.key_file = asker.text("Its key file (PEM, without passphrase)", cert.key_file, _is_file)
        cert.names = []
    else:
        cert.names = asker.names("Other names or addresses the site is reached by, for the certificate", cert.names,
                                 _a_host)
    asker.say()
    db = a.database
    db.kind = asker.choice("The database of the History, Archives, Groups and Exams pages (MariaDB):", [
        (A.DB_NONE, "none: those pages are off"),
        (A.DB_LOCAL, "installed here, with a database and an account for the portal"),
        (A.DB_EXISTING, "a server you have, where the database and the account exist")], db.kind)
    if db.kind == A.DB_EXISTING:
        db.host = asker.text("Server of the database", db.host, _a_host)
        db.port = asker.number("Its port", db.port)
        db.name = asker.text("Name of the database", db.name)
        db.user = asker.text("Account of the portal", db.user)
        if not held.database_password or not asker.yes("Keep the password of that account already set?", True):
            given.database_password = asker.secret("Password of that account (not shown)")
    elif db.kind == A.DB_LOCAL:
        db.host, db.port = '127.0.0.1', 3306
    asker.say()
    agent = a.agent
    if pool_host_possible:
        asker.say("The labs are installed on this machine: it can be a pool host of the site (the projects of the")
        asker.say("web users run here), through its agent, asked by the portal on the loopback.")
        if pool_host_elsewhere:
            asker.say(f"  Its agent is set up already and listens on {pool_host_elsewhere}: for a portal of another machine.")
            asker.say("  As a pool host of this site it would answer this portal only, and leave that one.")
        agent.enabled = asker.yes("Make this machine a pool host?",
                                  agent.enabled or (not defaults.site_name and not pool_host_elsewhere))
        if agent.enabled and a.signin == A.SIGNIN_APACHE:
            asker.say("  With the Apache sign-in the portal takes the identity of a user from the headers of any")
            asker.say("  request that comes from this machine: whoever has a shell here (in a terminal of a lab run")
            asker.say("  on this machine too, if it reaches the loopback) could be anybody on the site.")
            if not asker.yes("  Keep the Apache sign-in on a machine that also runs the labs?", False):
                a.signin = A.SIGNIN_LDAP
                asker.say("  The users will sign in on the login page of the portal (same directory).")
        if agent.enabled:
            agent.name = asker.text("Name of this machine in the pool", agent.name or socket.gethostname().split('.')[0])
            agent.max_projects = asker.number("Projects it may run at once", agent.max_projects, 1, 10000)
            agent.occupied_check = asker.choice("When somebody uses this machine at its screen:", [
                ('both', "a workstation: no web project while a local session or a local project is there"),
                ('never', "a server: the web projects come whatever runs locally")],
                agent.occupied_check if agent.occupied_check in ('both', 'never') else 'both')
    else:
        agent.enabled = False
        if pool_host_note:
            asker.say(pool_host_note)
    a.languages = asker.names("Languages of the site, the first one offered first", a.languages,
                              lambda lang: '' if lang in A.LANGUAGES else f"One of: {', '.join(A.LANGUAGES)}.") \
        or list(A.LANGUAGES)
    errors = A.check(a)
    summary(asker, a)
    if errors:
        for error in errors:
            asker.say(f"  cannot be applied: {error}")
        raise Stop()
    if not asker.yes("Set the site up this way?", True):
        raise Stop()
    return a, given


def summary(asker: Asker, a: A.Answers):
    asker.say()
    asker.say("Summary")
    asker.say(f"  the site        {a.public_url}  ({a.mode}: " + ("the services on this machine)" if a.mode == A.MODE_HOST
                                                               else "a Docker Compose stack)"))
    asker.say(f"  reverse proxy   {a.proxy}")
    asker.say(f"  sign-in         {a.signin}" + (f", directory {a.ldap.uri}" if a.uses_ldap else ''))
    if a.administrators:
        asker.say(f"  administrators  {', '.join(a.administrators)}")
    asker.say("  certificate     " + (f"the files {a.certificate.cert_file} and {a.certificate.key_file}"
                                      if a.certificate.kind == A.CERT_FILES
                                      else f"a private CA made here, for {', '.join(a.certificate_names)}"))
    asker.say("  database        " + {A.DB_NONE: "none", A.DB_LOCAL: "MariaDB installed here",
                                      A.DB_EXISTING: f"{a.database.name} on {a.database.host}:{a.database.port}"}[
        a.database.kind])
    asker.say("  pool host       " + (f"this machine, as {a.agent.name} ({a.agent.max_projects} projects)"
                                      if a.agent.enabled else "not this machine"))
    asker.say(f"  languages       {', '.join(a.languages)}")
    asker.say()


def test_login(asker: Asker):
    """A login to try the directory settings with, and its password: ``None`` to skip."""
    asker.say()
    asker.say("A test login checks the directory settings before the configuration is written (the password")
    asker.say("is used once and kept nowhere).")
    login = asker.text("Login to test with (empty: no test)", empty=True)
    if not login:
        return None
    return login, asker.secret(f"Password of {login} (not shown)")


def retry_directory(asker: Asker, site) -> bool:
    """After a failed test login: other settings, another login, or stop."""
    what = asker.choice("What now:", [('settings', "change the settings of the directory"),
                                      ('login', "try another login or password"),
                                      ('stop', "stop here: the configuration is not written")], 'settings')
    if what == 'stop':
        return False
    if what == 'settings':
        password = directory(asker, site.answers.ldap, site.secrets.ldap_bind_password)
        site.secrets.ldap_bind_password = password
    return True
