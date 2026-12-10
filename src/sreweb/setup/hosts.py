"""The pool hosts besides this machine, and the certificates:

* ``add-host NAME ADDRESS`` (on the machine of the portal) makes what the agent of a remote
  host needs — its certificate, signed by the CA of the pool, its token and its settings — as
  one file, the **bundle**, and adds the host to the pool: in ``web.d/50-hosts.toml``, and in
  the running portal through its administration API (no restart);
* ``agent --bundle FILE`` (on that host, which runs the labs: from a checkout there)
  takes the bundle;
* ``renew-certs`` gives new dates to the certificate of the site and to the client certificate
  of the portal."""
import io
import os
import socket
import tarfile
import time
import tomllib

from .. import config
from . import answers as A
from . import apply, hostmode
from . import layout as L
from . import render, tls
from .plan import AGENT, PORTAL, PROXY, File, Plan
from .system import SetupError, System

BUNDLE_VERSION = 1
BUNDLE_INFO = 'bundle.toml'
MAX_MEMBER = 1 << 20
#: The certificate of the agent of a remote host: its place in the bundle, and the directory of
#: /etc/sreweb where the host keeps it (root only).  Not ``tls``: a machine may be the portal of
#: one site and a pool host of another, and ``tls`` is where a portal has the CA of its own pool
#: (seen live: the CA of the other site replaced it, and the directory was closed to the portal).
AGENT_TLS = 'tls'
AGENT_TLS_DIR = 'agent-tls'


def source_address(address: str) -> str:
    """The address of this machine as *address* sees it: the one its agent must let in."""
    family = socket.AF_INET6 if ':' in address else socket.AF_INET
    try:
        target = socket.getaddrinfo(address, L.AGENT_PORT, type=socket.SOCK_DGRAM)[0]
        family = target[0]
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.connect(target[4])            # no packet is sent: the route is looked up
            return sock.getsockname()[0]
    except OSError as e:
        raise SetupError(f"no route to {address} from this machine ({e.strerror or e}): give the address of "
                         "this machine as the host sees it with --portal-address") from e


def _tar(members: dict) -> bytes:
    """A tar archive of *members* (name → bytes), root-owned files, keys 0600."""
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w', format=tarfile.PAX_FORMAT) as tar:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o644 if name.endswith('.crt') else 0o600
            info.mtime = int(time.time())
            info.uname = info.gname = 'root'
            tar.addfile(info, io.BytesIO(content))
    return data.getvalue()


def add_host(system: System, lay: L.Layout, name: str, address: str, *, max_projects: int = 25, mac: str = '',
             power: bool = False, instructors_only: bool = False, renew: bool = False,
             portal_addresses: list | None = None) -> int:
    answers = apply.previous_answers(system, lay)
    if answers is None:
        raise SetupError("the site is not set up on this machine yet: scripts/install-web.sh first")
    if not A._POOL_NAME_RE.match(name):
        raise SetupError("the name of a pool host may hold letters, digits, . _ -")
    if not A.is_host(address):
        raise SetupError("the address of the host must be an IP address or a DNS name the portal resolves")
    for peer in portal_addresses or []:
        if not A.is_address(peer):
            raise SetupError(f"--portal-address {peer}: an IP address is expected")
    hosts = apply.existing_hosts(system, lay)
    known = next((host for host in hosts if host.get('name') == name), None)
    if known is not None and not renew:
        raise SetupError(f"{name} is already a pool host of this site: --renew makes a new certificate and a new "
                         "bundle for it")
    if known is None and renew:
        raise SetupError(f"{name} is no pool host of this installer (see {lay.web_file(L.HOSTS_FILE)})")
    if known is None and name in {h.get('name') for h in apply.existing_config(system, lay).get('hosts', [])
                                  if isinstance(h, dict)}:
        raise SetupError(f"{name} is already a pool host in the files of the administrator")
    if known is not None and apply.is_local(known):
        raise SetupError(f"{name} is this machine: its agent is asked on the loopback and needs no bundle")
    url = f"https://{'[' + address + ']' if ':' in address else address}:{L.AGENT_PORT}"
    if known is None:
        entry = {'name': name, 'url': url, 'token': render.new_secret(), 'max_projects': max_projects}
        if mac:
            entry['mac'] = mac
        if power:
            entry['power'] = True
        if instructors_only:
            entry['instructors_only'] = True
    else:
        entry = dict(known, url=url)           # the same token: the running portal needs nothing new
    peers = list(portal_addresses or []) or [source_address(address)]
    system.step(f"The pool host {name}")
    key, crt, ca = tls.agent_certificate(system, lay, name, list(dict.fromkeys([name, address])))
    if system.dry_run:
        system.say(f"   would write the bundle {os.path.join(lay.bundles, name + '.tar')} and add {name} to the pool")
        return 0
    tls_dir = os.path.join(L.Layout(tree=lay.tree).etc, AGENT_TLS_DIR)  # on the host: always /etc/sreweb/agent-tls
    info = render.tomlout.dumps({'version': BUNDLE_VERSION, 'name': name, 'address': address,
                                 'site': answers.public_url},
                                f"The bundle of the pool host {name}: scripts/install-web.sh agent --bundle THIS-FILE")
    bundle = _tar({BUNDLE_INFO: info.encode(),
                   f"{L.AGENT_IMPORT}/{L.AGENT_FILE}": render.remote_agent_file(
                       token=entry['token'], name=name, tls_dir=tls_dir, portal_addresses=peers).encode(),
                   f"{AGENT_TLS}/ca.crt": ca, f"{AGENT_TLS}/{name}.crt": crt, f"{AGENT_TLS}/{name}.key": key})
    system.mkdir(lay.bundles, mode=0o700)
    path = os.path.join(lay.bundles, name + '.tar')
    system.write(path, bundle, mode=0o600)
    new = [entry if host.get('name') == name else host for host in hosts] if known is not None else hosts + [entry]
    system.write(lay.web_file(L.HOSTS_FILE), render.hosts_file(new), mode=0o640, group=L.PORTAL_USER)
    if known is None:
        _tell_portal(system, lay, entry)
    system.say()
    system.say(f"The bundle of {name}: {path} (it holds the key and the token of its agent: root only).")
    system.say(f"On {name}, a machine that runs the labs: copy it there (scp), then, in a checkout,")
    system.say(f"    scripts/install-web.sh agent --bundle {name}.tar")
    system.say(f"Its agent will let in {', '.join(peers)} (this machine as {address} sees it).")
    return 0


def _tell_portal(system: System, lay: L.Layout, entry: dict):
    """The new host given to the running portal: no restart (which would cut the open
    terminals).  The token travels in the body of a request on the loopback, never on a
    command line."""
    from ..portal import poolctl
    try:
        cfg = config.load_web_config(lay.web_toml)
    except config.ConfigError as e:
        raise SetupError(f"the configuration of the portal is refused with the new host: {e}") from e
    client = poolctl.PoolClient(poolctl._portal_url(cfg), cfg.admin.token, cfg.tls_cert)
    body = {'name': entry['name'], 'url': entry['url'], 'token': entry['token'],
            'max_projects': entry['max_projects'], 'mac': entry.get('mac', ''), 'wake_command': '',
            'power': bool(entry.get('power')), 'instructors_only': bool(entry.get('instructors_only'))}
    try:
        client.call('POST', '/api/pool/hosts', body)
    except poolctl.CallError as e:
        system.warn(f"the running portal did not take the new host ({e}): it is in its configuration, and will be "
                    "in the pool at the next start of the portal")
    else:
        system.say(f"{entry['name']} is in the pool of the running portal (no restart).")


# ---------------------------------------------------------------------------------------------
# On the pool host: taking the bundle

def read_bundle(path: str) -> dict:
    """The members of a bundle (name → bytes), after the checks: the names expected and no
    other, plain files of a sane size.  Nothing is extracted to the disk by tarfile."""
    try:
        with tarfile.open(path, mode='r:') as tar:
            members = {}
            for info in tar.getmembers():
                if not info.isfile() or info.size > MAX_MEMBER or info.name in members:
                    raise SetupError(f"{path}: {info.name!r} is not what a bundle holds")
                members[info.name] = tar.extractfile(info).read()
    except (tarfile.TarError, OSError) as e:
        raise SetupError(f"{path} is not a bundle of scripts/install-web.sh add-host: {e}") from e
    try:
        info = tomllib.loads(members.get(BUNDLE_INFO, b'').decode('utf-8'))
        name = info['name']
        if info.get('version') != BUNDLE_VERSION or not isinstance(name, str) or not A._POOL_NAME_RE.match(name):
            raise KeyError('name')
    except (KeyError, ValueError, UnicodeDecodeError):
        raise SetupError(f"{path} is not a bundle this installer knows (an older or a newer one?)") from None
    expected = {BUNDLE_INFO, f"{L.AGENT_IMPORT}/{L.AGENT_FILE}", f"{AGENT_TLS}/ca.crt", f"{AGENT_TLS}/{name}.crt",
                f"{AGENT_TLS}/{name}.key"}
    if set(members) != expected:
        odd = sorted(set(members) ^ expected)
        raise SetupError(f"{path}: not the files of a bundle ({odd[0]})")
    return {'info': info, 'name': name, 'members': members}


def take_bundle(system: System, lay: L.Layout, path: str) -> int:
    bundle = read_bundle(path)
    name, members = bundle['name'], bundle['members']
    if not apply.labs_installed(system, lay):
        raise SetupError(f"this machine cannot be a pool host: {apply.NO_LABS}")
    if system.exists(os.path.join(lay.etc, 'DO_NOT_START_AGENT')):
        raise SetupError(f"{lay.etc}/DO_NOT_START_AGENT keeps the agent of this machine from starting: remove it first")
    system.step(f"The agent of the pool host {name} (the site {bundle['info'].get('site', '?')})")
    tls_dir = os.path.join(lay.etc, AGENT_TLS_DIR)
    plan = Plan(directories=[(lay.etc, 0o755, 'root', 'root'), (tls_dir, 0o700, 'root', 'root'),
                             (lay.agent_d, 0o700, 'root', 'root')])
    for member, content in members.items():
        if member.startswith(AGENT_TLS + '/'):
            plan.files[os.path.join(tls_dir, os.path.basename(member))] = File(
                content, AGENT, mode=0o600 if member.endswith('.key') else 0o644)
    plan.files[lay.agent_toml] = File(
        apply._main_file(system, lay.agent_toml, os.path.join(lay.examples, 'agent.toml'), render.agent_main,
                         lay.agent_toml), AGENT, mode=0o600)
    plan.files[lay.agent_file] = File(members[f"{L.AGENT_IMPORT}/{L.AGENT_FILE}"], AGENT, mode=0o600)
    unit = os.path.join(lay.systemd, apply.AGENT_UNIT)
    plan.add(apply.agent_unit(system, lay))
    was_active = hostmode.is_active(system, apply.AGENT_UNIT)
    was_at_boot = hostmode.is_enabled(system, apply.AGENT_UNIT)
    transaction = apply.Transaction(system)
    try:
        transaction.apply(plan)
        if not system.dry_run:
            try:
                cfg = config.load_agent_config(lay.agent_toml)
            except config.ConfigError as e:
                raise SetupError(f"the configuration of the agent is refused: {e}\nA key named in two files is one "
                                 "of yours that the bundle also sets: remove yours.") from e
            port = cfg.listen[1]
        if unit in transaction.changed:
            system.run(['systemctl', 'daemon-reload'])
        hostmode.start_unit(system, apply.AGENT_UNIT, restart=bool(transaction.changed), what="the agent")
        if not system.dry_run:
            error = 'no answer'
            for _ in range(apply.PATIENCE):
                error = system.tls_error('127.0.0.1', port, name, os.path.join(tls_dir, 'ca.crt'), timeout=5)
                if not error:
                    break
                system.sleep(1)
            if error:
                raise SetupError(f"the agent does not answer on port {port} with its certificate: {error}"
                                 + _agent_log(system))
    except (SetupError, OSError, KeyboardInterrupt) as e:
        if transaction.changed and not system.dry_run:
            system.say(f"FAILED: {e}" if str(e) else "Interrupted.")
            system.step("Putting the agent back as it was")
            transaction.restore()
            system.run(['systemctl', 'daemon-reload'], check=False)
            system.run(['systemctl', 'restart' if was_active else 'stop', apply.AGENT_UNIT], check=False)
            if not was_active and not was_at_boot:
                system.run(['systemctl', 'disable', '--quiet', apply.AGENT_UNIT], check=False)
            raise SetupError("the bundle was not taken (above) and the files were put back as they were") from e
        raise
    if system.dry_run:
        return 0
    kept = transaction.keep_backup(os.path.join(lay.backup, time.strftime('%Y%m%d-%H%M%S')))
    if kept:
        system.say(f"The files this run replaced are kept in {kept}.")
    system.say(f"The agent of {name} runs and shows its certificate on port {port}.  On the machine of the portal:")
    system.say("    sre-web-tool list        (the host must be reachable there)")
    return 0


def _agent_log(system: System) -> str:
    said = system.run(['journalctl', '-u', apply.AGENT_UNIT, '-n', '20', '--no-pager', '-o', 'cat'], query=True,
                      check=False)
    return f"\nThe last lines of the agent:\n{said.stdout.rstrip()}" if said.stdout.strip() else ''


# ---------------------------------------------------------------------------------------------
# New dates for the certificates

def renew_certificates(system: System, lay: L.Layout, *, restart_portal: bool = False) -> int:
    answers = apply.previous_answers(system, lay)
    if answers is None:
        raise SetupError("the site is not set up on this machine yet: scripts/install-web.sh first")
    site = apply.gather(system, lay, answers, previous=answers)
    parts = set()
    system.step("Certificates")
    if answers.certificate.kind == A.CERT_PRIVATE_CA:
        tls.renew(system, lay, lay.site_tls, 'site')
        system.say(f"The certificate of the site has new dates ({tls.CERT_DAYS} days), the same key and names.")
        parts.add(PROXY)
    else:
        system.say("The certificate of the site is made of files of yours: put the new ones in place of those "
                   "named in the answers and run scripts/install-web.sh again.")
    if system.exists(os.path.join(lay.pool_tls, 'ca.key')):
        tls.renew(system, lay, lay.pool_tls, 'portal')
        system.own(os.path.join(lay.pool_tls, 'portal.crt'), mode=0o644)
        system.say("The client certificate of the portal has new dates.")
        if restart_portal:
            parts.add(PORTAL)
        else:
            system.say("  The portal reads it when it starts: restart it when no terminal is open (they are cut), or "
                       "run this again with --restart-portal.")
    else:
        system.say(f"The CA of the pool is not kept on this machine ({lay.pool_tls} has no ca.key): the client "
                   "certificate of the portal is renewed where it is.")
    system.say("The certificate of a remote pool host: scripts/install-web.sh add-host NAME ADDRESS --renew")
    if parts:
        system.step("Services")
        site.mode.apply(site, parts)
    return 0
