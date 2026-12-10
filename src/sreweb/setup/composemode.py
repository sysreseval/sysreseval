"""The site as a Docker Compose stack (``/etc/sreweb/compose``): the portal in an image made
here, the reverse proxy and, when asked, MariaDB from their official images.  The services use
the network of the host and the configuration of ``/etc/sreweb``, so the portal is set up
exactly as on the machine; only who runs it differs."""
import os

from . import answers as A
from . import hostmode
from . import layout as L
from . import render
from .plan import PORTAL, PROXY, STACK, File, Plan
from .system import SetupError, System

#: The programs that may hold the port of a database installed here: the server of the stack.
DATABASE_PROGRAMS = ('mariadbd',)
ROOT_CLIENT = 'root.cnf'
TOOL_WRAPPER = '/usr/local/sbin/sre-web-tool'


def paths(lay: L.Layout) -> dict:
    return render.compose_paths(lay)


def compose(site, *args, **options):
    return site.system.run(['docker', 'compose', '-f', paths(site.lay)['file'], *args], **options)


def portal_ids(system: System) -> tuple:
    """The ids the portal runs with in its container: those of its user on this machine (its
    files are that user's)."""
    if system.user_exists(L.PORTAL_USER):
        return system.uid(L.PORTAL_USER), system.gid(L.PORTAL_USER)
    return 0, 0                 # a dry run before the user is made


def portal_python(site) -> list:
    """A Python of the image of the portal, run as the portal is: on the network of the host,
    with its ids and its environment, the configuration and the checkout where it has them.
    What a probe finds is then what the portal will find (seen live: the MariaDB client does
    not load for ids without a name, which a probe run as root did not show)."""
    lay = site.lay
    uid, gid = portal_ids(site.system)
    return ['docker', 'run', '--rm', '-i', '--network', 'host', '--user', f"{uid}:{gid}",
            '-e', f"USER={L.PORTAL_USER}", '-e', f"LOGNAME={L.PORTAL_USER}",
            '-v', f"{lay.tree}:{render.TREE_IN_CONTAINER}:ro", '-v', f"{lay.etc}:{lay.etc}:ro",
            render.PORTAL_IMAGE, 'python3', '-I', '-B', f"{render.TREE_IN_CONTAINER}/src/sre_web_setup.py"]


def timezone(system: System, lay: L.Layout) -> str:
    """The time zone of the machine, for the dates the portal shows."""
    text = system.read(lay.path('/etc/timezone'))
    if text and text.strip():
        return text.strip()
    try:
        target = os.readlink(lay.path('/etc/localtime'))
    except OSError:
        return 'UTC'
    return target.split('zoneinfo/', 1)[1] if 'zoneinfo/' in target else 'UTC'


# ---------------------------------------------------------------------------------------------
# What the machine needs

def image_exists(system: System, image: str) -> bool:
    return system.run(['docker', 'image', 'inspect', '--format', '{{.Id}}', image], query=True, check=False).ok


def prerequisites(site):
    system, lay = site.system, site.lay
    if not system.run(['docker', 'compose', 'version'], query=True, check=False).ok:
        raise SetupError("`docker compose version` does not answer: the Compose mode needs Docker with its compose "
                         "plugin (the package docker-compose-plugin of Docker, or docker-compose-v2), and its daemon "
                         "running")
    packages = [package for program, package in (('openssl', 'openssl'), ('runuser', 'util-linux'))
                if not system.which(program)]
    if hostmode.needs_static_files(system, lay):
        packages += [package for program, package in (('make', 'make'), ('curl', 'curl')) if not system.which(program)]
    if packages:
        hostmode.install_packages(site, packages)
    hostmode.ensure_user(system)
    hostmode.ensure_static_files(system, lay)
    # the image of the portal: needed now, for the tests made with its Python before anything is started
    files = paths(lay)
    system.mkdir(lay.etc, mode=0o755)
    system.mkdir(lay.compose, mode=0o755)
    dockerfile = system.read(os.path.join(lay.templates, 'Dockerfile.portal'))
    if dockerfile is None:
        raise SetupError(f"{os.path.join(lay.templates, 'Dockerfile.portal')} is missing from the checkout")
    changed = system.write(files['dockerfile'], dockerfile)
    if changed or system.dry_run or not image_exists(system, render.PORTAL_IMAGE):
        system.say(f"Building the image of the portal ({render.PORTAL_IMAGE}).")
        system.run(['docker', 'build', '--pull', '-t', render.PORTAL_IMAGE, '-f', files['dockerfile'], lay.compose],
                   timeout=3600)
    if system.dry_run:
        return
    missing = site.probe(portal_python(site), 'probe', 'modules',
                         *sorted({**hostmode.MODULES, **hostmode.LDAP_MODULES, **hostmode.DATABASE_MODULES}))['missing']
    if missing:
        raise SetupError(f"the image of the portal lacks the Python modules {', '.join(missing)}")


# ---------------------------------------------------------------------------------------------
# The files

WRAPPER_MARK = "# Written by scripts/install-web.sh.\n"


def tool_wrapper(lay: L.Layout) -> str:
    return ("#!/bin/sh\n"
            "# sre-web-tool of the Compose stack of the SRE web site: run in the container of the portal.\n"
            + WRAPPER_MARK +
            f"exec docker compose -f {paths(lay)['file']} exec -T portal "
            f"python3 -W ignore {render.TREE_IN_CONTAINER}/src/sre_web_tool.py \"$@\"\n")


def files(site) -> Plan:
    system, lay, answers = site.system, site.lay, site.answers
    where = paths(lay)
    plan = Plan(directories=[(lay.compose, 0o755, 'root', 'root'),
                             # what systemd makes for the unit of the host mode
                             (lay.state, 0o750, L.PORTAL_USER, L.PORTAL_USER),
                             (lay.logs, 0o750, L.PORTAL_USER, L.PORTAL_USER),
                             (lay.www, 0o755, 'root', 'root')])
    read = lambda name: hostmode._template(system, lay, name)       # noqa: E731
    uid, gid = portal_ids(system)
    plan.files[where['file']] = File(
        render.compose_file(answers, lay, read('docker-compose.yml.in'), uid=uid, gid=gid,
                            timezone=timezone(system, lay)), STACK)
    if answers.proxy == A.PROXY_NGINX:
        plan.directories.append((where['nginx_dir'], 0o755, 'root', 'root'))
        plan.files[where['nginx_site']] = File(
            render.nginx_site(answers, lay, read('nginx.conf.in'), ipv6=system.has_ipv6()), PROXY)
        gone = where['apache_dir']
    else:
        plan.directories.append((where['apache_dir'], 0o755, 'root', 'root'))
        plan.files[where['httpd_conf']] = File(render.httpd_conf(answers, read('httpd.conf.in'), where['apache_site']),
                                               PROXY)
        plan.files[where['apache_site']] = File(
            render.apache_site(answers, lay, read('apache-site.conf.in'), listen=False), PROXY)
        gone = where['nginx_dir']
    if system.exists(gone):
        plan.removals[gone] = PROXY
    if answers.database.kind == A.DB_LOCAL:
        if not system.exists(where['mariadb_root']) and has_database(lay):
            # the server takes its root password when it makes its first files: another one now
            # would be refused by it for ever (seen live after a run that failed half-way)
            raise SetupError(f"{lay.database_data} holds a database, and the password of its root is not in "
                             f"{where['secrets_dir']}: no run of this installer that completed made it.  Move that "
                             "directory away (or remove it, when it holds nothing you keep) to start from an empty "
                             "database")
        plan.directories += [(where['secrets_dir'], 0o700, 'root', 'root')]
        root_password = system.read(where['mariadb_root']) or render.new_secret()
        plan.files[where['mariadb_root']] = File(root_password.strip() + '\n', STACK, mode=0o600)
        plan.files[os.path.join(where['secrets_dir'], ROOT_CLIENT)] = File(
            f"[client]\nuser = root\npassword = {root_password.strip()}\n", STACK, mode=0o600)
    if not system.exists(os.path.join(lay.tree, 'venv', 'bin', 'python3')):
        # no Python of the portal on the machine itself: its command line goes through the container
        wrapper = lay.path(TOOL_WRAPPER)
        there = system.read(wrapper) if os.path.lexists(wrapper) else None
        if os.path.lexists(wrapper) and WRAPPER_MARK not in (there or ''):
            # a command of that name the administrator has (a link to another installation...)
            system.say(f"{TOOL_WRAPPER} exists and is not this installer's: left as it is.  The pool from the "
                       f"command line: docker compose -f {where['file']} exec portal python3 "
                       f"{render.TREE_IN_CONTAINER}/src/sre_web_tool.py list")
        else:
            if not system.isdir(os.path.dirname(wrapper)):       # an existing one keeps its mode and its group
                plan.directories.append((os.path.dirname(wrapper), 0o755, 'root', 'root'))
            plan.files[wrapper] = File(tool_wrapper(lay), STACK, mode=0o755)
    return plan


# ---------------------------------------------------------------------------------------------
# The services

def started(site, service: str) -> str:
    """What names one run of the container of *service*: '' when it does not run."""
    system = site.system
    found = compose(site, 'ps', '-q', service, query=True, check=False)
    container = found.stdout.strip().splitlines()[0] if found.ok and found.stdout.strip() else ''
    if not container:
        return ''
    said = system.run(['docker', 'inspect', '--format', '{{.State.Running}} {{.State.StartedAt}}', container],
                      query=True, check=False)
    return f"{container} {said.stdout.strip()}" if said.ok and said.stdout.startswith('true') else ''


def portal_runs(site) -> bool:
    return site.system.exists(paths(site.lay)['file']) and bool(started(site, 'portal'))


def has_database(lay: L.Layout) -> bool:
    """Whether the server of the stack has made its files: the test of the image itself, which
    takes its root password only when its system database is not there yet.  (An empty
    directory, or the lost+found of a file system given to the data, is no database.)"""
    return os.path.isdir(os.path.join(lay.database_data, 'mysql'))


def _entries(directory: str):
    """What *directory* holds; ``None`` when it does not exist."""
    try:
        return set(os.listdir(directory))
    except OSError:
        return None


def running(site) -> dict:
    had_stack = site.system.exists(paths(site.lay)['file'])
    return {'stack': had_stack, 'database': has_database(site.lay),
            'database_entries': _entries(site.lay.database_data),
            'sre-agent.service': (hostmode.is_active(site.system, 'sre-agent.service'),
                                  hostmode.is_enabled(site.system, 'sre-agent.service'))}


def database_before(site):
    """Nothing before the files are in place: the server is a service of the stack."""


def _root_client(site, *args, **options):
    client = os.path.join(paths(site.lay)['secrets_dir'], ROOT_CLIENT)
    return compose(site, 'exec', '-T', 'mariadb', 'mariadb', f"--defaults-extra-file={client}", *args, **options)


def database_after(site):
    """The server of the stack started, then the database and the account of the portal."""
    system = site.system
    system.say("Starting MariaDB (the service mariadb of the stack).")
    if not system.isdir(site.lay.database_data):
        # made here, closed: Docker would make it 0755, and the server takes it as it finds it
        # (its entry point gives it to its own user, the mode stays)
        system.mkdir(site.lay.database_data, mode=0o700)
    compose(site, 'up', '-d', 'mariadb', timeout=1800)
    if system.dry_run:
        return
    for _ in range(90):               # its first start makes the system tables
        if _root_client(site, '--batch', '-e', 'SELECT 1', query=True, check=False).ok:
            break
        system.sleep(1)
    else:
        logs = compose(site, 'logs', '--tail', '20', 'mariadb', query=True, check=False)
        raise SetupError(f"MariaDB does not answer in its container:\n{logs.output}")
    system.say("Giving the portal its database and its account.")
    _root_client(site, '--batch', input=render.database_sql(site.answers.database, site.secrets.database_password))


def proxy_test(site) -> list:
    """What makes the reverse proxy of the stack read its configuration without serving it."""
    if site.answers.proxy == A.PROXY_APACHE:
        return ['httpd', '-t', '-f', paths(site.lay)['httpd_conf']]
    return ['nginx', '-t']


def validate(site, parts=None):
    """The Compose file read by Compose, then, when one of its files changed (*parts*), the
    configuration of the reverse proxy read by the proxy itself, in a container of its service
    that serves nothing: before the stack is asked to use either."""
    compose(site, 'config', '--quiet')
    if parts is None or parts & {PROXY, STACK}:
        compose(site, 'run', '--rm', '--no-deps', '-T', 'proxy', *proxy_test(site), timeout=1800)


def apply(site, parts: set, changed=()):
    """The stack brought up (Compose makes again the containers whose definition changed),
    then the portal and the proxy restarted when their files changed and they were not."""
    system = site.system
    before = {service: started(site, service) for service in ('portal', 'proxy')}
    system.say("Bringing the stack up (docker compose up -d).")
    compose(site, 'up', '-d', '--remove-orphans', timeout=3600)
    for service, part, what in (('portal', PORTAL, "the portal"), ('proxy', PROXY, "the reverse proxy")):
        if part in parts and before[service] and (system.dry_run or started(site, service) == before[service]):
            system.say(f"Restarting {what} (the service {service} of the stack).")
            compose(site, 'restart', service, timeout=300)


def undo(site, transaction, was: dict):
    system = site.system
    if not was['stack']:
        # a stack this run made: taken down with the file that describes it
        compose(site, 'down', '--remove-orphans', check=False, timeout=600)
        transaction.restore()
    else:
        transaction.restore()
        compose(site, 'up', '-d', '--remove-orphans', check=False, timeout=3600)
        for service in ('portal', 'proxy'):
            compose(site, 'restart', service, check=False, timeout=300)
    if not was['database'] and has_database(site.lay):
        # the database this run started: empty but for the account of the portal, and locked by
        # a root password that goes away with the files put back
        data = site.lay.database_data
        system.say(f"Removing the database this run started ({data}).")
        if was['stack']:
            compose(site, 'rm', '--stop', '--force', 'mariadb', check=False, timeout=300)
        try:
            for entry in sorted(_entries(data) - (was['database_entries'] or set())):
                system.remove(os.path.join(data, entry))
            if was['database_entries'] is None:
                os.rmdir(data)          # the directory itself only when this run made it
        except OSError as e:
            system.warn(f"{data} could not be emptied ({e.strerror}): remove what it holds before the next run")
    if site.answers.agent.enabled:
        ran, at_boot = was['sre-agent.service']
        system.run(['systemctl', 'reload-or-restart' if ran else 'stop', 'sre-agent.service'], check=False)
        if not ran and not at_boot:
            system.run(['systemctl', 'disable', '--quiet', 'sre-agent.service'], check=False)


def proxy_log_hint(site) -> str:
    return f"docker compose -p {L.COMPOSE_PROJECT} logs proxy"


def portal_log(site) -> str:
    said = compose(site, 'logs', '--tail', '25', '--no-log-prefix', 'portal', query=True, check=False)
    return f"\nThe last lines of the portal (docker compose logs portal):\n{said.output}" if said.output else ''
