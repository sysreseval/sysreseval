"""The certificates of the site, all made by ``scripts/web-tls.sh`` (openssl):

* the **pool** (``/etc/sreweb/tls``): a private CA, the client certificate of the portal and,
  for ``add-host``, the certificate of each remote agent: the portal and the agents authenticate
  each other;
* the **site** (``/etc/sreweb/site-tls``): what the reverse proxy presents to the browsers, the
  files the administrator gives or a certificate signed by a second private CA made here, whose
  certificate the port 80 server then gives at ``/sre-ca.crt``.

Two CAs, with two names: the one the browsers are asked to trust signs nothing but the site."""
import os
import shutil
import ssl
import tempfile
import time
from dataclasses import dataclass

from . import answers as A
from . import layout as L
from .system import SetupError, System

#: Days a certificate made here is valid: the most the browsers take from a private CA.
CERT_DAYS = 825
#: ``check`` fails this many days before a certificate ends.
WARN_DAYS = 30
#: What the port 80 server gives the CA certificate of the site as.
CA_DOWNLOAD = 'sre-ca.crt'


def _script(system: System, lay: L.Layout, *args, subject: str = '', days: int = CERT_DAYS):
    env = {'CERT_DAYS': str(days)}
    if subject:
        env['CA_SUBJECT'] = subject
    return system.run(['bash', lay.tls_script, *args], env=env)


def _san(name: str) -> str:
    return ('IP:' if A.is_address(name) else 'DNS:') + name


def ends_at(system: System, path: str) -> float:
    """When the certificate *path* ends (seconds since the epoch)."""
    said = system.run(['openssl', 'x509', '-in', path, '-noout', '-enddate'], query=True).stdout.strip()
    try:
        # "notAfter=Mar 14 16:39:29 2029 GMT": English month names whatever the locale
        return float(ssl.cert_time_to_seconds(said.split('=', 1)[1]))
    except (IndexError, ValueError):
        raise SetupError(f"{path}: the end date of the certificate cannot be read ({said!r})") from None


def days_left(system: System, path: str, now: float | None = None) -> int:
    return int((ends_at(system, path) - (time.time() if now is None else now)) // 86400)


def names_missing(system: System, path: str, names) -> list:
    """Those of *names* (DNS names and addresses) the certificate *path* is not for."""
    missing = []
    for name in names:
        option = '-checkip' if A.is_address(name) else '-checkhost'
        said = system.run(['openssl', 'x509', '-in', path, '-noout', option, name], query=True, check=False)
        # the exit status differs between the versions of openssl: the sentence does not
        if 'does match certificate' not in said.stdout + said.stderr:
            missing.append(name)
    return missing


def key_matches(system: System, cert: str, key: str) -> bool:
    public = system.run(['openssl', 'x509', '-in', cert, '-noout', '-pubkey'], query=True, check=False)
    private = system.run(['openssl', 'pkey', '-in', key, '-pubout'], query=True, check=False)
    return public.ok and private.ok and public.stdout.strip() == private.stdout.strip() != ''


def signed_by(system: System, cert: str, ca: str) -> bool:
    return system.run(['openssl', 'verify', '-CAfile', ca, cert], query=True, check=False).ok


def _pair(directory: str, name: str):
    return os.path.join(directory, name + '.key'), os.path.join(directory, name + '.crt')


def _have(system: System, *paths) -> int:
    return sum(1 for path in paths if system.exists(path))


def ensure_pool(system: System, lay: L.Layout, site_name: str) -> bool:
    """The CA of the pool and the client certificate of the portal, made when missing.  A
    directory that holds a certificate of the portal and no CA key is a site whose CA lives
    elsewhere (``scripts/make-web-hosts.sh``): left as it is.  True when something was made."""
    directory = lay.pool_tls
    system.mkdir(directory, mode=0o750, group=L.PORTAL_USER)
    ca_key, ca_crt = _pair(directory, 'ca')
    key, crt = _pair(directory, 'portal')
    made = False
    if _have(system, key, crt) == 1:
        raise SetupError(f"{directory} holds one of portal.key and portal.crt without the other")
    if _have(system, ca_key, ca_crt) == 0 and _have(system, key, crt) == 0:
        _script(system, lay, 'init-ca', directory, subject=f"SysResEval pool CA ({site_name})")
        made = True
    elif not system.exists(ca_crt):
        raise SetupError(f"{directory} holds certificates and no ca.crt: the CA that signed them is needed there")
    if _have(system, key, crt) == 0:
        if not made and not system.exists(ca_key):
            raise SetupError(f"{directory} holds a CA certificate without its key (ca.key), and no certificate "
                             "of the portal: make it where the key is (scripts/web-tls.sh portal) and copy "
                             "portal.key and portal.crt there")
        _script(system, lay, 'portal', directory)
        made = True
    if not system.dry_run or not made:
        if system.exists(ca_key):
            system.own(ca_key, mode=0o600)
        system.own(ca_crt, mode=0o644)
        system.own(key, mode=0o640, group=L.PORTAL_USER)      # the portal reads its key, nobody else
        system.own(crt, mode=0o644)
    return made


def has_pool_ca(system: System, lay: L.Layout) -> bool:
    return _have(system, *_pair(lay.pool_tls, 'ca')) == 2


def site_paths(lay: L.Layout):
    """``(key, certificate)`` of the site, what the reverse proxy is given."""
    return _pair(lay.site_tls, 'site')


def site_ca(lay: L.Layout) -> str:
    return os.path.join(lay.site_tls, 'ca.crt')


def ca_download(lay: L.Layout) -> str:
    return os.path.join(lay.www, CA_DOWNLOAD)


def check_given_files(system: System, cert: str, key: str, names) -> list:
    """What is wrong with the certificate files an administrator gives: the reasons they
    cannot be used (empty: fine).  Names it is not for are a warning of the caller's."""
    for path, what in ((cert, 'certificate'), (key, 'key')):
        if not os.path.isfile(path):
            return [f"{path}: no such {what} file"]
    if not system.run(['openssl', 'x509', '-in', cert, '-noout'], query=True, check=False).ok:
        return [f"{cert} is not a certificate in PEM form"]
    if not key_matches(system, cert, key):
        return [f"{key} is not the key of {cert} (or it is protected by a passphrase)"]
    if days_left(system, cert) < 0:
        return [f"{cert} is no longer valid"]
    return []


def ensure_site(system: System, lay: L.Layout, answers: A.Answers) -> bool:
    """The certificate of the site in ``site-tls`` as the answers say.  True when it changed
    (the reverse proxy must read it again)."""
    directory = lay.site_tls
    system.mkdir(directory, mode=0o700)
    key, crt = site_paths(lay)
    cert = answers.certificate
    names = answers.certificate_names
    if cert.kind == A.CERT_FILES:
        errors = check_given_files(system, cert.cert_file, cert.key_file, names)
        if errors:
            raise SetupError(errors[0])
        missing = names_missing(system, cert.cert_file, names)
        if missing:
            system.warn(f"{cert.cert_file} is not a certificate for {', '.join(missing)}: "
                        "the browsers will refuse the site under that name")
        left = days_left(system, cert.cert_file)
        if left < WARN_DAYS:
            system.warn(f"{cert.cert_file} ends in {left} days")
        changed = system.write(crt, system.read_bytes(cert.cert_file), mode=0o644)
        changed = system.write(key, system.read_bytes(cert.key_file), mode=0o600) or changed
        system.remove(ca_download(lay))          # no CA of ours behind this certificate
        return changed
    ca_key, ca_crt = _pair(directory, 'ca')
    if _have(system, ca_key, ca_crt) == 1:
        raise SetupError(f"{directory} holds one of ca.key and ca.crt without the other")
    made = False
    if _have(system, ca_key, ca_crt) == 0:
        _script(system, lay, 'init-ca', directory, subject=f"SysResEval site CA ({answers.site_name})")
        made = True
    fresh = made and system.dry_run       # a dry run made nothing: nothing to look at
    if not fresh and _have(system, key, crt) == 2 and signed_by(system, crt, ca_crt) \
            and key_matches(system, crt, key) and not names_missing(system, crt, names):
        keep = True
    else:
        keep = False
        system.remove(key)
        system.remove(crt)
        _script(system, lay, 'agent', directory, 'site', *[_san(name) for name in names])
        made = True
    if not system.dry_run:
        system.own(ca_key, mode=0o600)
        system.own(ca_crt, mode=0o644)
        system.own(key, mode=0o600)
        system.own(crt, mode=0o644)
        system.mkdir(lay.www, mode=0o755)
        system.write(ca_download(lay), system.read_bytes(ca_crt), mode=0o644)
    return made or not keep


def renew(system: System, lay: L.Layout, directory: str, name: str):
    """A new certificate for the key *name* of *directory*: the same key and names, new dates."""
    _script(system, lay, 'renew', directory, name)


def agent_certificate(system: System, lay: L.Layout, name: str, names) -> tuple:
    """A new key and certificate for the agent of the pool host *name*, valid for *names* (its
    DNS names and addresses): ``(key, certificate, CA certificate)`` as bytes.  Made in a
    directory of its own that is removed: the key of an agent is not kept on this machine."""
    ca_key, ca_crt = _pair(lay.pool_tls, 'ca')
    if _have(system, ca_key, ca_crt) != 2:
        raise SetupError(f"{lay.pool_tls} does not hold the CA of the pool (ca.key and ca.crt): the certificates "
                         "of this site are made elsewhere")
    work = tempfile.mkdtemp(prefix='.agent-', dir=lay.pool_tls)
    try:
        os.symlink(ca_key, os.path.join(work, 'ca.key'))
        os.symlink(ca_crt, os.path.join(work, 'ca.crt'))
        _script(system, lay, 'agent', work, name, *[_san(n) for n in names])
        key, crt = _pair(work, name)
        return system.read_bytes(key), system.read_bytes(crt), system.read_bytes(ca_crt)
    finally:
        shutil.rmtree(work, ignore_errors=True)


@dataclass
class Expiry:
    what: str
    path: str
    days: int

    @property
    def soon(self) -> bool:
        return self.days < WARN_DAYS


def expiries(system: System, lay: L.Layout) -> list:
    """The days left to every certificate of the site that exists."""
    found = []
    for what, path in (("the certificate of the site", site_paths(lay)[1]),
                       ("the CA of the site", site_ca(lay)),
                       ("the client certificate of the portal", _pair(lay.pool_tls, 'portal')[1]),
                       ("the CA of the pool", _pair(lay.pool_tls, 'ca')[1])):
        if system.exists(path):
            found.append(Expiry(what, path, days_left(system, path)))
    return found
