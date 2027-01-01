"""The run of ``portal``: from the answers to a site that answers.

In order: what the mode needs on the machine, the certificates, every configuration file
rendered in a staging directory and read there by the real loaders, then the files put in
place together, the services started, or restarted when one of their files changed, and the
checks.  When the site does not answer after that, the files are put back as they were and the
services restarted on them: a run that fails leaves the site it found."""
import json
import os
import sys
import time
import tomllib
from dataclasses import dataclass, field, replace

from .. import config
from . import answers as A
from . import check, composemode, hostmode
from . import layout as L
from . import render, tls
from .plan import AGENT, PORTAL, PROXY, File, Plan
from .system import SetupError, System

STAGING = '.staging'
#: The seconds a service is given to answer after its start.
PATIENCE = 60
BACK_PATIENCE = 30      # the same, for the site of before, once a failed run put its files back


@dataclass
class Site:
    """Everything one run works with."""
    system: System
    lay: L.Layout
    answers: A.Answers
    secrets: render.Secrets
    hosts: list = field(default_factory=list)     # the entries of web.d/50-hosts.toml
    agent_token: str = ''
    previous: object = None                       # the answers of the run before (None: a first set-up)
    confirm: object = None                        # (question, default) -> bool
    test_login: object = None                     # () -> (login, password) or None: the test of the directory
    retry_directory: object = None                # (site) -> bool: after a failed test, whether to try again
    proxy_restart: bool = False                   # the reverse proxy must be restarted, not only reloaded
    tested: object = None                         # (login, password) of the test login that passed: this run only

    @property
    def mode(self):
        return composemode if self.answers.mode == A.MODE_COMPOSE else hostmode

    @property
    def setup_script(self) -> str:
        return os.path.join(self.lay.tree, 'src', 'sre_web_setup.py')

    def probe(self, python: list, *args, input: str | None = None, timeout: float = 120) -> dict:
        """One question to ``sreweb.setup.probe``, run by *python* (the command of a Python:
        the one of this installer, or the one of the portal)."""
        said = self.system.run([*python, *args], input=input, query=True, check=False, timeout=timeout)
        try:
            answer = json.loads(said.stdout)
        except ValueError:
            answer = None
        if not said.ok or not isinstance(answer, dict):
            raise SetupError(f"{' '.join(args[:2])}: no answer" + (f":\n{said.output}" if said.output else ''))
        return answer


class Transaction:
    """The files of a run, replaced together and put back together."""

    def __init__(self, system: System):
        self.system = system
        self.before = {}            # path -> what it was before this run touched it
        self.changed = []           # the paths this run changed, in order
        self.parts = set()          # the parts those paths belong to
        self.made = []              # the directories this run made

    def _note(self, path: str, part: str, changed: bool) -> bool:
        if changed:
            self.changed.append(path)
            self.parts.add(part)
        return changed

    def _remember(self, path: str):
        if path not in self.before:
            self.before[path] = self.system.state(path)

    def write(self, path: str, file: File) -> bool:
        self._remember(path)
        return self._note(path, file.part, self.system.write(path, file.content, mode=file.mode, owner=file.owner,
                                                             group=file.group))

    def link(self, link: str, target: str, part: str) -> bool:
        self._remember(link)
        return self._note(link, part, self.system.symlink(target, link))

    def remove(self, path: str, part: str) -> bool:
        self._remember(path)
        return self._note(path, part, self.system.remove(path))

    def apply(self, plan: Plan):
        for path, mode, owner, group in plan.directories:
            if not os.path.isdir(path) and not self.system.dry_run:
                self.made.append(path)
            self.system.mkdir(path, mode=mode, owner=owner, group=group)
        for path, part in plan.removals.items():
            self.remove(path, part)
        for path, file in plan.files.items():
            self.write(path, file)
        for link, (target, part) in plan.links.items():
            self.link(link, target, part)

    def restore(self):
        for path in reversed(self.changed):
            self.system.put_back(path, self.before[path])
        for path in reversed(self.made):        # the directories made for them, when nothing else is in
            try:
                os.rmdir(path)
            except OSError:
                pass

    def keep_backup(self, directory: str):
        """The former content of every file this run replaced or removed, under *directory*
        (root only: some held secrets).  The directory made, or ``None`` when nothing was
        replaced."""
        replaced = [(path, self.before[path]) for path in dict.fromkeys(self.changed)
                    if self.before[path] is not None and self.before[path][0] == 'file']
        if not replaced or self.system.dry_run:
            return None
        self.system.mkdir(os.path.dirname(directory), mode=0o700)
        self.system.mkdir(directory, mode=0o700)
        for path, state in replaced:
            copy = os.path.join(directory, path.lstrip('/'))
            os.makedirs(os.path.dirname(copy), mode=0o700, exist_ok=True)
            self.system.write(copy, state[1], mode=0o600)
        return directory


# ---------------------------------------------------------------------------------------------
# What the machine already has

def existing_config(system: System, lay: L.Layout) -> dict:
    """The configuration of the portal as it is now (its imports merged): ``{}`` without one."""
    if not system.exists(lay.web_toml):
        return {}
    try:
        return config.read_config(lay.web_toml)
    except config.ConfigError as e:
        raise SetupError(f"the configuration of the site cannot be read: {e}\n"
                         "Correct it (or move it away to start from the example), then run this again.") from e


def existing_agent_config(system: System, lay: L.Layout) -> dict:
    if not system.exists(lay.agent_toml):
        return {}
    try:
        return config.read_config(lay.agent_toml)
    except config.ConfigError as e:
        raise SetupError(f"the configuration of the agent cannot be read: {e}") from e


def agent_of_another_portal(system: System, lay: L.Layout, previous) -> str:
    """Where the agent of this machine listens when it is set up for a portal of another
    machine (not on the loopback, and not by an earlier run that made it the local host of this
    site); ``''`` otherwise.  Making it the pool host of this site takes it from that portal.
    The example file scripts/install.sh copies has a token nobody was given (and listened on
    every address before it listened on the loopback): an agent set up for no portal yet."""
    if previous is not None and previous.agent.enabled:
        return ''
    existing = existing_agent_config(system, lay)
    if A.is_placeholder(existing.get('token')):
        return ''
    listen = str(existing.get('listen') or '')
    host = listen.rsplit(':', 1)[0].strip('[]')
    return '' if not listen or host in ('127.0.0.1', '::1', 'localhost') else listen


def existing_hosts(system: System, lay: L.Layout) -> list:
    """The pool hosts this installer wrote before (``web.d/50-hosts.toml``)."""
    text = system.read(lay.web_file(L.HOSTS_FILE))
    if text is None:
        return []
    try:
        hosts = tomllib.loads(text).get('hosts', [])
    except tomllib.TOMLDecodeError as e:
        raise SetupError(f"{lay.web_file(L.HOSTS_FILE)}: {e}") from e
    return [dict(host) for host in hosts if isinstance(host, dict)]


def previous_answers(system: System, lay: L.Layout):
    text = system.read(lay.answers)
    if text is None:
        return None
    try:
        return A.loads(text, lay.answers)
    except A.AnswersError as e:
        raise SetupError(str(e)) from e


def is_local(host: dict) -> bool:
    return host.get('url') == L.LOCAL_AGENT_URL


def hand_made_local_host(system: System, lay: L.Layout) -> str:
    """The name of a pool host of the administrator's own files that is the agent of this
    machine ('' without one): the installer then leaves that agent alone."""
    ours = {host.get('name') for host in existing_hosts(system, lay)}
    for host in existing_config(system, lay).get('hosts', []):
        if isinstance(host, dict) and is_local(host) and host.get('name') not in ours:
            return str(host.get('name', ''))
    return ''


def labs_installed(system: System, lay: L.Layout) -> bool:
    """Whether this machine runs the labs, and so can be a pool host: it has the account of
    the labs and an agent to start, the unit of another installation (a Debian package, the
    tree of a site: its settings alone are written then) or the labs of this checkout
    (``scripts/install.sh`` was run in it: the unit is made for it)."""
    if not system.user_exists('sre'):
        return False
    here = system.exists(os.path.join(lay.tree, 'venv', 'bin', 'python3')) \
        and not system.exists(os.path.join(lay.tree, 'venv', hostmode.WEB_VENV_MARKER))
    return here or has_agent_unit(system, lay)


NO_LABS = ("it has no agent (no unit sre-agent.service), and the labs are not installed in this checkout "
           "(scripts/install.sh)")


def gather(system: System, lay: L.Layout, answers: A.Answers, *, given: render.Secrets | None = None,
           previous=None, confirm=None, test_login=None, retry_directory=None) -> Site:
    """The site of a run: the answers, the secrets the machine already has completed by those
    *given* now and by new ones, and the pool hosts."""
    held = render.Secrets.from_config(existing_config(system, lay))
    given = given or render.Secrets()
    secrets = render.Secrets(secret=held.secret, admin_token=held.admin_token,
                             ldap_bind_password=given.ldap_bind_password or held.ldap_bind_password,
                             database_password=given.database_password or held.database_password).completed(answers)
    hosts = [host for host in existing_hosts(system, lay) if not is_local(host)]
    token = ''
    if answers.agent.enabled:
        local = next((host for host in existing_hosts(system, lay) if is_local(host)), {})
        agent_token = existing_agent_config(system, lay).get('token')
        if A.is_placeholder(agent_token) or agent_of_another_portal(system, lay, previous):
            agent_token = ''            # the token another portal knows is not the one of this site
        token = local.get('token') or agent_token or render.new_secret()
        hosts.insert(0, render.local_host(answers.agent, token))
    return Site(system=system, lay=lay, answers=answers, secrets=secrets, hosts=hosts, agent_token=token,
                previous=previous, confirm=confirm or (lambda question, default: default), test_login=test_login,
                retry_directory=retry_directory)


# ---------------------------------------------------------------------------------------------
# The checks made before anything is touched

def missing_secrets(site: Site) -> list:
    answers, secrets = site.answers, site.secrets
    missing = []
    if answers.uses_ldap and answers.ldap.bind_dn and not secrets.ldap_bind_password:
        missing.append("the password of the service account of the directory")
    if answers.database.kind == A.DB_EXISTING and not secrets.database_password:
        missing.append("the password of the account of the database")
    return missing


def preflight(site: Site):
    """Every reason not to start, found before anything is changed."""
    system, lay, answers = site.system, site.lay, site.answers
    errors = A.check(answers)
    if errors:
        raise SetupError("these answers cannot be applied:\n" + '\n'.join(f"  - {e}" for e in errors))
    missing = missing_secrets(site)
    if missing:
        raise SetupError("missing: " + '; '.join(missing))
    if site.previous is not None and site.previous.mode != answers.mode:
        raise SetupError(
            f"this site was set up in {site.previous.mode} mode: changing to {answers.mode} is not done by this "
            "installer.\nBy hand: stop what runs ("
            + ("systemctl disable --now sre-web nginx apache2" if site.previous.mode == A.MODE_HOST
               else f"docker compose -f {render.compose_paths(lay)['file']} down")
            + f"), remove {lay.answers}, then run this again: the configuration in {lay.etc} is kept.")
    if existing_config(system, lay).get('base_path'):
        raise SetupError("this site is served under a sub-path (base_path): the reverse proxy this installer "
                         "writes does not handle it.  Nothing was changed.")
    if answers.agent.enabled:
        if not labs_installed(system, lay):
            raise SetupError(f"this machine cannot be a pool host: {NO_LABS}")
        if system.exists(os.path.join(lay.etc, 'DO_NOT_START_AGENT')):
            raise SetupError(f"{lay.etc}/DO_NOT_START_AGENT keeps the agent of this machine from starting: "
                             "remove it, or do not make this machine a pool host")
        other = hand_made_local_host(system, lay)
        if other:
            raise SetupError(f"the agent of this machine is already the pool host {other} of {lay.web_toml}: "
                             "answer that this machine is no pool host (the entry stays), or remove the entry")
    if answers.mode == A.MODE_HOST and render._under(lay.tree, render.CLOSED_HOMES):
        raise SetupError(f"a checkout under /root ({lay.tree}) cannot be served by a portal of this machine: it runs "
                         f"as {L.PORTAL_USER}, and /root is closed to every user but root.  Move the checkout "
                         "(/opt/sre, /srv/...), or run the site in containers (compose)")
    unreadable = hostmode.unreadable_checkout(system, lay, above=answers.mode == A.MODE_HOST)
    if unreadable:
        raise SetupError(f"the portal runs as {L.PORTAL_USER} and could not read {unreadable}: give the others the "
                         "right to read the checkout (chmod -R o+rX), or put it elsewhere")
    ports(site)


def ports(site: Site):
    """The ports of the site are free, or held by the programs that are to hold them."""
    system, answers = site.system, site.answers
    proxy = ('nginx',) if answers.proxy == A.PROXY_NGINX else ('apache2', 'httpd')
    wanted = [(80, proxy, "the reverse proxy"), (answers.port, proxy, "the reverse proxy")]
    if site.previous is None:
        # a first set-up: nothing of ours runs yet
        if not site.mode.portal_runs(site):
            wanted.append((int(L.PORTAL_LISTEN.rsplit(':', 1)[1]), (), "the portal"))
        if answers.database.kind == A.DB_LOCAL:
            wanted.append((L.DATABASE_PORT, site.mode.DATABASE_PROGRAMS, "the database"))
    for port, allowed, what in wanted:
        holders = system.listeners(port)
        if holders is None:
            system.detail("the ports are not checked: ss is not installed")
            return
        others = [name for name in holders if name not in allowed]
        if others:
            raise SetupError(f"port {port} is held by {', '.join(others)}: {what} cannot listen there.  "
                             "Stop that program, or free the port, then run this again.")


# ---------------------------------------------------------------------------------------------
# The configuration files

def _main_file(system: System, path: str, example: str, transform, name: str) -> str:
    text = system.read(path)
    if text is None:
        text = system.read(example)
        if text is None:
            raise SetupError(f"{example} is missing from the checkout")
    try:
        return transform(text, name)[0]
    except (render.RenderError, ValueError) as e:
        raise SetupError(str(e)) from e


def configuration(site: Site) -> Plan:
    """The files of ``/etc/sreweb`` the portal and the local agent read."""
    lay, answers = site.lay, site.answers
    portal = dict(part=PORTAL, mode=0o640, group=L.PORTAL_USER)
    plan = Plan(directories=[(lay.etc, 0o755, 'root', 'root'), (lay.web_d, 0o750, 'root', L.PORTAL_USER)])
    plan.files[lay.web_toml] = File(_main_file(site.system, lay.web_toml, os.path.join(lay.examples, 'web.toml'),
                                               render.web_main, lay.web_toml), **portal)
    for name, text in render.web_files(answers, lay, site.secrets, site.hosts).items():
        plan.files[lay.web_file(name)] = File(text, **portal)
    if answers.agent.enabled:
        plan.directories.append((lay.agent_d, 0o700, 'root', 'root'))
        plan.files[lay.agent_toml] = File(
            _main_file(site.system, lay.agent_toml, os.path.join(lay.examples, 'agent.toml'), render.agent_main,
                       lay.agent_toml), AGENT, mode=0o600)
        plan.files[lay.agent_file] = File(render.local_agent_file(answers.agent, site.agent_token), AGENT, mode=0o600)
    return plan


def stage(site: Site, plan: Plan) -> str:
    """The configuration files of *plan* written in a staging directory laid out as
    ``/etc/sreweb``, with the files of the administrator the main files import: what the
    loaders will read once the files are in place.  The directory."""
    system, lay = site.system, site.lay
    staging = os.path.join(lay.etc, STAGING)
    system.remove(staging)
    if system.dry_run:
        return staging
    system.mkdir(lay.etc, mode=0o755)
    system.mkdir(staging, mode=0o750, group=L.PORTAL_USER)
    for directory, mode, group in ((lay.web_d, 0o750, L.PORTAL_USER), (lay.agent_d, 0o700, 'root')):
        copy = os.path.join(staging, os.path.basename(directory))
        system.mkdir(copy, mode=mode, group=group)
        if system.isdir(directory):
            for name in sorted(os.listdir(directory)):
                path = os.path.join(directory, name)
                if name.endswith('.toml') and path not in plan.files and path not in plan.removals:
                    system.write(os.path.join(copy, name), system.read_bytes(path), mode=0o640, group=group)
    for path, file in plan.files.items():
        if os.path.dirname(path) in (lay.etc, lay.web_d, lay.agent_d):
            system.write(os.path.join(staging, os.path.relpath(path, lay.etc)), file.content, mode=file.mode,
                         owner=file.owner, group=file.group)
    return staging


def validate(site: Site, staging: str):
    """The staged configuration read by the loaders of the portal and of the agent, and each
    file the portal needs read as the user it runs as."""
    system, lay, answers = site.system, site.lay, site.answers
    if system.dry_run:
        return
    web = os.path.join(staging, 'web.toml')
    try:
        config.load_web_config(web)
        if answers.agent.enabled:
            config.load_agent_config(os.path.join(staging, 'agent.toml'))
    except config.ConfigError as e:
        raise SetupError("the configuration this run would write is refused:\n  "
                         + str(e).replace(staging + os.sep, lay.etc + os.sep)
                         + "\nNo configuration file was replaced and nothing running was touched.  A key named "
                           "in two files is one of yours that the installer also manages: remove yours.") from e
    needed = [web] + [os.path.join(staging, L.WEB_IMPORT, name) for name in sorted(os.listdir(
        os.path.join(staging, L.WEB_IMPORT)))]
    needed += [os.path.join(lay.pool_tls, name) for name in ('ca.crt', 'portal.crt', 'portal.key')]
    if answers.uses_ldap and answers.ldap.ca_file:
        needed.append(lay.ldap_ca)
    said = system.run(['runuser', '-u', L.PORTAL_USER, '--', 'sh', '-c',
                       'for f; do test -r "$f" || echo "$f"; done', 'sh', *needed], query=True, check=False)
    if not said.ok:
        raise SetupError(f"the files cannot be read as the user {L.PORTAL_USER}:\n{said.output}")
    unreadable = [line.replace(staging + os.sep, lay.etc + os.sep) for line in said.stdout.splitlines() if line]
    if unreadable:
        raise SetupError(f"the portal runs as {L.PORTAL_USER} and could not read: {', '.join(unreadable)}")


# ---------------------------------------------------------------------------------------------
# The certificates and the other files nothing running reads yet

def certificates(site: Site) -> bool:
    """The certificates of the pool and of the site.  True when the certificate of the site
    changed (the reverse proxy reads it again)."""
    system, lay, answers = site.system, site.lay, site.answers
    system.mkdir(lay.etc, mode=0o755)
    tls.ensure_pool(system, lay, answers.site_name)
    return tls.ensure_site(system, lay, answers)


def directory_ca(site: Site):
    """The copy of the CA of the directory the portal reads."""
    system, lay, answers = site.system, site.lay, site.answers
    if answers.uses_ldap and answers.ldap.ca_file:
        data = system.read_bytes(answers.ldap.ca_file)
        if data is None:
            raise SetupError(f"{answers.ldap.ca_file}: no such file (the CA of the directory)")
        if not system.run(['openssl', 'x509', '-noout'], input=data.decode('utf-8', 'replace'), query=True,
                          check=False).ok:
            raise SetupError(f"{answers.ldap.ca_file} is not a certificate in PEM form")
        system.write(lay.ldap_ca, data, mode=0o644)


def apache_secrets(site: Site) -> Plan:
    """The two files the Apache sign-in reads besides its site: the password of the service
    account (root only: Apache reads it once, as root, when it reads its configuration) and
    the CA the certificate of the directory is checked against (the store of the system
    without one of its own).  That one is read by the processes that serve the requests, as
    www-data, at each connection to the directory: in a directory they could not enter, every
    sign-in was a 500 "Can't contact LDAP server" (seen live)."""
    system, lay, answers = site.system, site.lay, site.answers
    plan = Plan()
    directory = lay.apache_secrets
    if answers.signin != A.SIGNIN_APACHE:
        if system.exists(directory):
            plan.removals[directory] = PROXY
        return plan
    plan.directories.append((directory, 0o755, 'root', 'root'))
    password = os.path.join(directory, render.APACHE_BIND_PASSWORD)
    if answers.ldap.bind_dn:
        plan.files[password] = File(site.secrets.ldap_bind_password + '\n', PROXY, mode=0o600)
    elif system.exists(password):
        plan.removals[password] = PROXY
    ca = answers.ldap.ca_file or lay.system_ca_bundle
    data = system.read_bytes(ca)
    if data is None:
        raise SetupError(f"{ca}: no such file (the CA certificates Apache checks the directory against)")
    plan.files[os.path.join(directory, render.APACHE_LDAP_CA)] = File(data, PROXY)
    return plan



# ---------------------------------------------------------------------------------------------
# The tests that need the Python of the portal

def test_directory(site: Site, staging: str) -> bool:
    """A test login in the directory with the staged configuration: what the portal will
    answer to a user.  True when it passed, or when none was asked."""
    system = site.system
    if not site.answers.uses_ldap or site.test_login is None or system.dry_run:
        return True
    asked = site.test_login()
    if not asked:
        system.say("No test login: the directory settings are not checked.")
        return True
    login, password = asked
    answer = site.probe(site.mode.portal_python(site), 'probe', 'ldap', os.path.join(staging, 'web.toml'),
                        input=json.dumps({'login': login, 'password': password}))
    if not answer.get('ok'):
        system.say(f"The test login failed: {answer.get('error')}")
        if "doesn't match any name" in str(answer.get('error')):
            # (ldap3 prints the whole certificate; what it means, in one line)
            system.say("  That is: the certificate of the directory is not for the name of its URI.  The portal "
                       "matches DNS names only: an address in the URI never matches.")
        return False
    system.say(f"The directory knows {answer['login']}: {answer.get('fullname') or '(no full name)'}, "
               f"{answer.get('email') or '(no e-mail)'}; role {answer['role']}"
               + (", administrator" if answer.get('administrator') else '')
               + (f", group {answer['group']}" if answer.get('group') else ''))
    site.tested = (login, password)     # with the Apache sign-in, Apache itself is asked the same once it runs
    return True


def test_database(site: Site, web_toml: str):
    if site.answers.database.kind == A.DB_NONE or site.system.dry_run:
        return
    answer = site.probe(site.mode.portal_python(site), 'probe', 'database', web_toml)
    if not answer.get('ok'):
        raise SetupError(f"the database refuses the portal: {answer.get('error')}")
    site.system.say("The database answers the account of the portal.")


# ---------------------------------------------------------------------------------------------
# The local agent

AGENT_UNIT = 'sre-agent.service'


def has_agent_unit(system: System, lay: L.Layout) -> bool:
    """Whether systemd knows the unit of the agent, wherever its file is (``scripts/install.sh``
    puts it in /etc, a package or the image of a site in /usr/lib)."""
    return system.exists(os.path.join(lay.systemd, AGENT_UNIT)) \
        or system.run(['systemctl', 'cat', AGENT_UNIT], query=True, check=False).ok


def agent_unit(system: System, lay: L.Layout) -> Plan:
    """The unit of the agent, for a machine that has none."""
    plan = Plan()
    if not has_agent_unit(system, lay):
        example = system.read(os.path.join(lay.examples, AGENT_UNIT))
        if example is None:
            raise SetupError(f"{os.path.join(lay.examples, AGENT_UNIT)} is missing from the checkout")
        plan.files[os.path.join(lay.systemd, AGENT_UNIT)] = File(render.unit_file(example, lay), AGENT)
    return plan


def agent_files(site: Site) -> Plan:
    return agent_unit(site.system, site.lay) if site.answers.agent.enabled else Plan()


def apply_agent(site: Site, parts: set, changed: list):
    system = site.system
    if not site.answers.agent.enabled:
        return
    if os.path.join(site.lay.systemd, AGENT_UNIT) in changed:
        system.run(['systemctl', 'daemon-reload'])
    hostmode.start_unit(system, AGENT_UNIT, restart=AGENT in parts, what="the agent of this machine")


# ---------------------------------------------------------------------------------------------
# The run

def wait_healthy(site: Site) -> list:
    """The failed checks a site that works cannot have, looked at until none is left or the
    patience is over."""
    system = site.system
    if system.dry_run:
        return []
    failed = []
    for _ in range(PATIENCE):
        failed = [c for c in check.vital(site) if not c.ok]
        if not failed:
            break
        system.sleep(1)
    return failed


def back_as_before(site: Site):
    """After a run that failed put the files back: whether the site of before answers again
    (its services were restarted on their old files a moment ago)."""
    system = site.system
    if site.previous is None:           # a first set-up: there was no site
        return
    before = replace(site, answers=site.previous)
    failed = []
    for _ in range(BACK_PATIENCE):
        failed = [c for c in check.vital(before) if not c.ok]
        if not failed:
            system.say("The site answers again as it did before this run.")
            return
        system.sleep(1)
    system.warn("the site as it was before this run does not answer:\n" + '\n'.join(f"  - {c.text}" for c in failed)
                + site.mode.portal_log(site))


def run(site: Site) -> int:
    """Set the site up as the answers say.  0 when it answers and every check passes, 1 when
    a check failed; ``SetupError`` when nothing could be done (the site is then as it was)."""
    system, lay, answers, mode = site.system, site.lay, site.answers, site.mode
    system.step("Checking the machine")
    preflight(site)
    elsewhere = agent_of_another_portal(system, lay, site.previous) if answers.agent.enabled else ''
    if elsewhere:
        system.warn(f"the agent of this machine was set up for a portal of another machine (it listens on {elsewhere}): "
                    "as the pool host of this site it will answer this portal only")
    system.step("What the site needs on this machine")
    mode.prerequisites(site)
    system.step("Certificates")
    site_certificate_changed = certificates(site)
    if answers.database.kind == A.DB_LOCAL and mode is hostmode:
        system.step("Database")
        mode.database_before(site)

    system.step("Configuration")
    while True:
        directory_ca(site)
        plan = configuration(site)
        staging = stage(site, plan)
        try:
            validate(site, staging)
            confirmed = test_directory(site, staging)
            if confirmed and (answers.database.kind == A.DB_EXISTING
                              or (answers.database.kind == A.DB_LOCAL and mode is hostmode)):
                test_database(site, os.path.join(staging, 'web.toml'))
        finally:
            system.remove(staging)
        if confirmed:
            break
        if site.retry_directory is None or not site.retry_directory(site):
            raise SetupError("the directory settings were not confirmed by a login: the configuration was not "
                             "written, nothing running was touched")

    plan.add(apache_secrets(site))
    plan.add(agent_files(site))
    plan.add(mode.files(site))
    was = mode.running(site)
    transaction = Transaction(system)
    system.step("Putting the files in place")
    try:
        transaction.apply(plan)
        parts = set(transaction.parts)
        if site_certificate_changed:
            parts.add(PROXY)
        mode.validate(site, parts)
        if answers.database.kind == A.DB_LOCAL and mode is composemode:
            mode.database_after(site)
            test_database(site, lay.web_toml)
        system.step("Services")
        try:
            mode.apply(site, parts, transaction.changed)
            apply_agent(site, parts, transaction.changed)
        except SetupError as e:         # a service that does not start: its own words say why
            raise SetupError(f"{e}{mode.portal_log(site)}") from e
        failed = wait_healthy(site)
        if failed:
            raise SetupError("the site does not answer as it should:\n" + '\n'.join(f"  - {c.text}" for c in failed)
                             + mode.portal_log(site))
    except (SetupError, OSError, KeyboardInterrupt) as e:
        # (an interruption too: files replaced and services not restarted on them is no state to leave)
        if transaction.changed and not system.dry_run:
            system.say()
            system.say(f"FAILED: {e}" if str(e) else "Interrupted.")
            system.step("Putting the site back as it was")
            try:
                mode.undo(site, transaction, was)
            except (SetupError, OSError) as again:
                system.warn(f"while putting the site back: {again}")
            else:
                back_as_before(site)
            raise SetupError("the set-up failed (above) and the files were put back as they were") from e
        raise

    if not system.dry_run:
        system.write(lay.answers, A.dumps(answers), mode=0o600)
        kept = transaction.keep_backup(os.path.join(lay.backup, time.strftime('%Y%m%d-%H%M%S')))
        if kept:
            system.say(f"The files this run replaced are kept in {kept}.")
    if system.dry_run:
        system.say()
        system.say("A dry run: nothing was changed, the checks are not run.")
        return 0
    if not transaction.changed:
        system.say("No file had to change: the site was already set up this way.")
    return check.report(site, check.every(site))


def python_of_this_run() -> list:
    return [sys.executable, '-I', '-B']
