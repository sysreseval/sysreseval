"""The site installed on the machine itself: the portal as the systemd unit ``sre-web.service``
running the checkout, nginx or Apache from the packages of the distribution, and MariaDB from
them too when the database is installed here."""
import os
import re
import sys

from . import answers as A
from . import layout as L
from . import render
from .plan import PORTAL, PROXY, File, Plan
from .system import SetupError, System

PORTAL_UNIT = 'sre-web.service'
DROPIN = '10-web-setup.conf'
#: What says that ``venv/`` is the small venv of ``make web-venv``, not the one of the labs.
WEB_VENV_MARKER = '.sre-web-venv'
#: The programs that may hold the port of a database installed here.
DATABASE_PROGRAMS = ('mariadbd', 'mysqld')
#: The Python modules of the portal and the Debian packages that bring them (those the package
#: sysreseval-web names).
MODULES = {'aiohttp': 'python3-aiohttp', 'aiohttp_jinja2': 'python3-aiohttp-jinja2', 'jinja2': 'python3-jinja2',
           'yarl': 'python3-yarl'}
LDAP_MODULES = {'ldap3': 'python3-ldap3'}
DATABASE_MODULES = {'pymysql': 'python3-pymysql', 'zstandard': 'python3-zstandard', 'msgpack': 'python3-msgpack'}
#: The files `make xterm novnc` downloads into the checkout: the terminals and the Display tab.
STATIC_FILES = ('web/static/vendor/xterm/xterm.js', 'web/static/vendor/novnc/core/rfb.js')


def _others_may(path: str, bits: int) -> bool:
    try:
        return os.stat(path).st_mode & bits == bits
    except OSError:
        return False


def unreadable_checkout(system: System, lay: L.Layout, above: bool = True) -> str:
    """A path of the checkout the user of the portal could not read ('' when it can read it
    all, as far as a few of its files tell).  The directories above it are looked at when
    *above* (the Compose stack mounts the checkout: they do not matter there), and not those
    of a checkout placed under a home directory: the unit binds the checkout itself
    (``unit_dropin``)."""
    tree = lay.tree
    if above and not render._under(tree, render.HIDDEN_HOMES + render.CLOSED_HOMES):
        above = os.path.dirname(tree)
        while above not in ('/', ''):
            if not _others_may(above, 0o001):
                return above
            above = os.path.dirname(above)
    for directory in ('', 'src', 'src/sreweb', 'src/sreweb/portal', 'web', 'web/templates', 'sbin', 'locale'):
        path = os.path.join(tree, directory) if directory else tree
        if os.path.isdir(path) and not _others_may(path, 0o005):
            return path
    for name in ('src/sre_web.py', 'sbin/sre-web'):
        path = os.path.join(tree, name)
        if os.path.isfile(path) and not _others_may(path, 0o004):
            return path
    return ''


# ---------------------------------------------------------------------------------------------
# What the machine needs

def venv_python(lay: L.Layout) -> str:
    return os.path.join(lay.tree, 'venv', 'bin', 'python3')


def has_web_venv(system: System, lay: L.Layout) -> bool:
    return system.exists(os.path.join(lay.tree, 'venv', WEB_VENV_MARKER))


def web_venv_is_current(system: System, lay: L.Layout) -> bool:
    """Whether the small venv was made at this place by this version of Python: a checkout
    moved since, or a system upgraded to another Python, leaves one that names what is gone
    (``venv/bin/activate``, which ``sbin/sre-web`` reads, holds the path)."""
    text = system.read(os.path.join(lay.tree, 'venv', 'pyvenv.cfg')) or ''
    values = dict((key.strip(), value.strip()) for key, _, value in (line.partition('=') for line in text.splitlines()))
    version = '.'.join(values.get('version', '').split('.')[:2])
    return values.get('command', '').endswith(' ' + os.path.join(lay.tree, 'venv')) \
        and version == f"{sys.version_info[0]}.{sys.version_info[1]}"


def portal_python(site) -> list:
    """The Python the portal runs with, and the script of this installer: what a probe is
    run by."""
    return [venv_python(site.lay), '-I', '-B', site.setup_script]


def wanted_modules(answers: A.Answers) -> dict:
    modules = dict(MODULES)
    if answers.uses_ldap:
        modules.update(LDAP_MODULES)
    if answers.database.kind != A.DB_NONE:
        modules.update(DATABASE_MODULES)
    return modules


def missing_modules(site, python: list) -> list:
    return site.probe(python, 'probe', 'modules', *sorted(wanted_modules(site.answers)))['missing']


def needs_static_files(system: System, lay: L.Layout) -> bool:
    return not all(system.exists(os.path.join(lay.tree, name)) for name in STATIC_FILES)


def missing_packages(site) -> list:
    """The Debian packages to install: the programs not found, and the Python modules the
    portal would miss with the Python of the system."""
    system, lay, answers = site.system, site.lay, site.answers
    packages = []
    programs = [('openssl', 'openssl'), ('runuser', 'util-linux')]
    programs.append(('nginx', 'nginx') if answers.proxy == A.PROXY_NGINX else ('apache2ctl', 'apache2'))
    if answers.database.kind == A.DB_LOCAL:
        programs += [('mariadbd', 'mariadb-server'), ('mariadb', 'mariadb-client')]
    if needs_static_files(system, lay):
        programs += [('make', 'make'), ('curl', 'curl')]
    for program, package in programs:
        if not system.which(program) and package not in packages:
            packages.append(package)
    if not system.exists(venv_python(lay)) or has_web_venv(system, lay):
        # the small venv sees the modules of the system: they come from its packages
        if not system.which('make') and 'make' not in packages:
            packages.append('make')
        modules = wanted_modules(answers)
        packages += [modules[name] for name in missing_modules(site, [sys.executable, '-I', '-B', site.setup_script])]
    return packages


def install_packages(site, packages: list):
    system = site.system
    system.say(f"Missing on this machine: {' '.join(packages)}")
    if not system.which('apt-get'):
        raise SetupError("this is no Debian-like system: install them with its package manager (the names are "
                         "Debian's), then run this again")
    if not site.confirm(f"Install them now with apt-get ({' '.join(packages)})?", True):
        raise SetupError("the site cannot be set up without them")
    env = {'DEBIAN_FRONTEND': 'noninteractive'}
    if not system.run(['apt-get', 'update'], env=env, check=False, timeout=900).ok:
        system.warn("apt-get update failed; going on with the lists the machine has")
    system.run(['apt-get', 'install', '-y', '--no-install-recommends', *packages], env=env, timeout=3600)


def ensure_user(system: System):
    if not system.user_exists(L.PORTAL_USER):
        system.say(f"Creating the system user {L.PORTAL_USER} (the portal runs as it).")
        system.run(['adduser', '--system', '--group', '--home', '/nonexistent', '--no-create-home',
                    '--shell', '/usr/sbin/nologin', L.PORTAL_USER])


def ensure_static_files(system: System, lay: L.Layout):
    if needs_static_files(system, lay):
        system.say("Downloading xterm.js and noVNC into the checkout (make xterm novnc).")
        system.run(['make', '-C', lay.tree, 'xterm', 'novnc'], timeout=900)


def ensure_venv(site):
    """The Python of the portal: the venv of the labs when the checkout has one (it holds the
    modules of the web site), else the small venv of ``make web-venv``, which sees the Python
    modules of the system."""
    system, lay = site.system, site.lay
    if not system.exists(venv_python(lay)) or has_web_venv(system, lay) and not web_venv_is_current(system, lay):
        system.say("Making the Python environment of the portal (make web-venv).")
        system.run(['make', '-C', lay.tree, 'web-venv'], timeout=600)
    if system.dry_run:
        return
    missing = missing_modules(site, portal_python(site))
    if missing:
        raise SetupError(f"the Python of the portal ({venv_python(lay)}) lacks the modules {', '.join(missing)}: "
                         + ("install their packages" if has_web_venv(system, lay)
                            else "make the environment of the checkout again (make venv)"))


def prerequisites(site):
    system, lay = site.system, site.lay
    packages = missing_packages(site)
    if packages:
        install_packages(site, packages)
    else:
        system.say("The programs the site needs are installed.")
    ensure_user(system)
    ensure_static_files(system, lay)
    ensure_venv(site)
    if site.answers.proxy == A.PROXY_NGINX and not system.dry_run and not system.isdir(os.path.dirname(lay.nginx_enabled)):
        raise SetupError(f"{os.path.dirname(lay.nginx_enabled)} does not exist: this nginx is not laid out as "
                         "Debian's, which is what this installer writes for")


# ---------------------------------------------------------------------------------------------
# The files

def _template(system: System, lay: L.Layout, name: str) -> str:
    text = system.read(os.path.join(lay.templates, name))
    if text is None:
        raise SetupError(f"{os.path.join(lay.templates, name)} is missing from the checkout")
    return text


def nginx_takes_http2_directive(system: System) -> bool:
    """nginx 1.25.1 and later: ``http2 on;`` (``listen ... http2`` is deprecated there, and the
    only form before)."""
    said = system.run(['nginx', '-v'], query=True, check=False)
    found = re.search(r'nginx/(\d+)\.(\d+)\.(\d+)', said.stdout + said.stderr)
    return found is None or tuple(int(n) for n in found.groups()) >= (1, 25, 1)


def apache_modules_missing(system: System, lay: L.Layout) -> list:
    enabled = lay.path('/etc/apache2/mods-enabled')
    return [name for name in render.APACHE_MODULES if not system.exists(os.path.join(enabled, name + '.load'))]


def files(site):
    system, lay, answers = site.system, site.lay, site.answers
    plan = Plan()
    example = system.read(os.path.join(lay.examples, PORTAL_UNIT))
    if example is None:
        raise SetupError(f"{os.path.join(lay.examples, PORTAL_UNIT)} is missing from the checkout")
    plan.files[os.path.join(lay.systemd, PORTAL_UNIT)] = File(render.unit_file(example, lay), PORTAL)
    dropin_dir = os.path.join(lay.systemd, PORTAL_UNIT + '.d')
    dropin = render.unit_dropin(answers, lay)
    if dropin:
        plan.directories.append((dropin_dir, 0o755, 'root', 'root'))
        plan.files[os.path.join(dropin_dir, DROPIN)] = File(dropin, PORTAL)
    elif system.exists(os.path.join(dropin_dir, DROPIN)):
        plan.removals[os.path.join(dropin_dir, DROPIN)] = PORTAL
    apache_enabled = os.path.join(os.path.dirname(os.path.dirname(lay.apache_site)), 'sites-enabled', 'sre-web.conf')
    if answers.proxy == A.PROXY_NGINX:
        plan.files[lay.nginx_site] = File(
            render.nginx_site(answers, lay, _template(system, lay, 'nginx.conf.in'), ipv6=system.has_ipv6(),
                              http2_directive=nginx_takes_http2_directive(system)), PROXY)
        plan.links[lay.nginx_enabled] = ('../sites-available/sre-web', PROXY)
        gone = (lay.apache_site, apache_enabled)
    else:
        plan.files[lay.apache_site] = File(render.apache_site(answers, lay, _template(system, lay, 'apache-site.conf.in')),
                                           PROXY)
        plan.links[apache_enabled] = ('../sites-available/sre-web.conf', PROXY)
        gone = (lay.nginx_site, lay.nginx_enabled)
    for path in gone:              # the site of the other proxy, after a change of sign-in
        if system.exists(path):
            plan.removals[path] = PROXY
    return plan


# ---------------------------------------------------------------------------------------------
# The services

def is_active(system: System, unit: str) -> bool:
    return system.run(['systemctl', 'is-active', '--quiet', unit], query=True, check=False).ok


def start_unit(system: System, unit: str, *, restart: bool, what: str, reload: bool = False):
    """Start *unit* now and at boot; one that already runs is restarted (or told to read its
    files again) only when asked."""
    if not is_active(system, unit):
        system.say(f"Starting {what} ({unit}).")
        system.run(['systemctl', 'enable', '--now', unit])
    elif restart:
        system.say(f"{'Reloading' if reload else 'Restarting'} {what} ({unit}).")
        system.run(['systemctl', 'reload' if reload else 'restart', unit])


def proxy_unit(answers: A.Answers) -> str:
    return 'nginx.service' if answers.proxy == A.PROXY_NGINX else 'apache2.service'


def portal_runs(site) -> bool:
    return is_active(site.system, PORTAL_UNIT)


def is_enabled(system: System, unit: str) -> bool:
    return system.run(['systemctl', 'is-enabled', '--quiet', unit], query=True, check=False).ok


def running(site) -> dict:
    """The units of the site as they are now, ``(runs, started at boot)``: what a run that
    fails must leave as it found."""
    system = site.system
    return {unit: (is_active(system, unit), is_enabled(system, unit))
            for unit in (PORTAL_UNIT, proxy_unit(site.answers), 'sre-agent.service')}


def database_before(site):
    """The MariaDB of this machine started, with the database and the account of the portal."""
    system = site.system
    start_unit(system, 'mariadb.service', restart=False, what="MariaDB")
    system.say("Giving the portal its database and its account.")
    # the statements on the standard input: the password is in them
    system.run(['mariadb', '--batch'], input=render.database_sql(site.answers.database, site.secrets.database_password))


def validate(site, parts=None):
    """The whole configuration of the reverse proxy read by the proxy itself, with the new site
    in it and before it is asked to use it (at every run: it costs nothing here)."""
    system, lay, answers = site.system, site.lay, site.answers
    if answers.proxy == A.PROXY_NGINX:
        system.run(['nginx', '-t'])
        return
    missing = apache_modules_missing(system, lay)
    if missing:
        system.say(f"Enabling the Apache modules {' '.join(missing)}.")
        system.run(['a2enmod', '-q', *missing])
        site.proxy_restart = True          # a reload does not load a module
    system.run(['apache2ctl', 'configtest'])


def apply(site, parts: set, changed=()):
    """*parts*: what must read its files again; *changed*: the paths this run wrote."""
    system, answers = site.system, site.answers
    if any(path.startswith(site.lay.systemd + os.sep) for path in changed):
        system.run(['systemctl', 'daemon-reload'])
    start_unit(system, PORTAL_UNIT, restart=PORTAL in parts, what="the portal")
    # a reload keeps the connections of the proxy (the terminals); new modules need a restart
    start_unit(system, proxy_unit(answers), restart=PROXY in parts, what="the reverse proxy",
               reload=not site.proxy_restart)


def undo(site, transaction, was: dict):
    """The files back as they were, and the units back on them: restarted when they ran
    before this run, stopped when it started them."""
    system = site.system
    transaction.restore()
    system.run(['systemctl', 'daemon-reload'], check=False)
    for unit, (ran, at_boot) in was.items():
        if unit == 'sre-agent.service' and not site.answers.agent.enabled:
            continue
        if ran:
            system.run(['systemctl', 'reload-or-restart', unit], check=False)
            continue
        system.run(['systemctl', 'stop', unit], check=False)
        if not at_boot:
            system.run(['systemctl', 'disable', '--quiet', unit], check=False)
        system.run(['systemctl', 'reset-failed', unit], check=False)


def proxy_log_hint(site) -> str:
    return '/var/log/apache2/error.log' if site.answers.proxy == A.PROXY_APACHE else 'journalctl -u nginx.service'


def portal_log(site) -> str:
    said = site.system.run(['journalctl', '-u', PORTAL_UNIT, '-n', '25', '--no-pager', '-o', 'cat'], query=True,
                           check=False)
    return f"\nThe last lines of the portal (journalctl -u {PORTAL_UNIT}):\n{said.stdout.rstrip()}" if said.stdout.strip() \
        else ''
