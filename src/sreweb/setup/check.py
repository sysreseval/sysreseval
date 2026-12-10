"""The checks of a site that is set up: what ``scripts/install-web.sh check`` prints, and what
ends every run of the installer.  Each asks the running services, as a browser or the portal
would: nothing is read from what the installer believes it did."""
from dataclasses import dataclass

from .. import config
from . import answers as A
from . import layout as L
from . import tls
from .system import SetupError

OK, FAILED, NOTE = 'ok', 'FAILED', 'note'
LOOPBACK = '127.0.0.1'
#: The seconds the portal is given to have asked the local agent once.
POOL_PATIENCE = 40


@dataclass
class Check:
    state: str
    text: str

    @property
    def ok(self) -> bool:
        return self.state != FAILED


def _check(passed: bool, text: str, failure: str = '') -> Check:
    return Check(OK, text) if passed else Check(FAILED, failure or text)


def _why(answer) -> str:
    return answer.error or f"HTTP status {answer.status}"


def portal_url(path: str = '') -> str:
    return f"http://{L.PORTAL_LISTEN}{path}"


def portal(site) -> Check:
    answer = site.system.http(portal_url('/login'), timeout=5)
    return _check(0 < answer.status < 500, f"the portal answers on {L.PORTAL_LISTEN}",
                  f"the portal does not answer on {L.PORTAL_LISTEN}: {_why(answer)}")


def proxy(site) -> Check:
    """The site asked as a browser does, by its name and with its certificate checked, on the
    loopback (the name need not resolve on the machine itself).  With the Apache sign-in the
    answer wanted is its request for a password."""
    answers, lay, system = site.answers, site.lay, site.system
    url = answers.public_url + '/'
    private = answers.certificate.kind == A.CERT_PRIVATE_CA
    answer = system.http(url, cafile=tls.site_ca(lay) if private else '', connect_to=LOOPBACK, timeout=10)
    wanted = (401,) if answers.signin == A.SIGNIN_APACHE else (200, 301, 302, 303, 307, 308)
    if answer.status in wanted:
        return Check(OK, f"the site answers at {answers.public_url} with a certificate for {answers.site_name}")
    if not answer.status and not private:
        # a certificate of the administrator's, from a CA this machine may not know
        again = system.http(url, connect_to=LOOPBACK, timeout=10, verify=False)
        if again.status in wanted:
            return Check(NOTE, f"the site answers at {answers.public_url}; its certificate is not one this machine "
                               f"can check ({answer.error})")
    return Check(FAILED, f"the site does not answer as it should at {answers.public_url}: {_why(answer)}")


def signin(site) -> Check:
    """The Apache sign-in, with the login the directory settings were tested with: signed in
    through Apache as a browser does it.  Apache has files of its own for this (the password of
    the service account, the CA of the directory) and its own LDAP client: the test of the
    settings by the portal says nothing of them."""
    import base64
    import json
    answers, lay, system = site.answers, site.lay, site.system
    login, password = site.tested
    private = answers.certificate.kind == A.CERT_PRIVATE_CA
    basic = base64.b64encode(f"{login}:{password}".encode()).decode()
    answer = system.http(answers.public_url + '/api/me', headers={'Authorization': f"Basic {basic}"},
                         cafile=tls.site_ca(lay) if private else '', connect_to=LOOPBACK, timeout=20, verify=private)
    seen = None
    if answer.status == 200:
        try:
            seen = json.loads(answer.body)['identity']['login']
        except (ValueError, KeyError, TypeError):
            pass
    return _check(seen == login, f"Apache signs {login} in with the directory",
                  f"Apache does not sign {login} in with the directory: "
                  + (f"the portal was told {seen!r}" if answer.status == 200 else _why(answer))
                  + f" (the reasons are in the error log of Apache: {site.mode.proxy_log_hint(site)})")


def redirection(site) -> Check:
    answers = site.answers
    answer = site.system.http(f"http://{answers.url_host}/", connect_to=LOOPBACK, timeout=10)
    there = answer.headers.get('location', '')
    return _check(answer.status in (301, 302, 307, 308) and there.startswith(answers.public_url),
                  f"http://{answers.url_host} sends the browsers to {answers.public_url}",
                  f"http://{answers.url_host} does not send the browsers to {answers.public_url}: "
                  + (f"it sends them to {there}" if there else _why(answer)))


def ca_download(site) -> Check:
    answers, lay, system = site.answers, site.lay, site.system
    url = f"http://{answers.url_host}/{tls.CA_DOWNLOAD}"
    answer = system.http(url, connect_to=LOOPBACK, timeout=10)
    return _check(answer.status == 200 and answer.body == system.read_bytes(tls.site_ca(lay)),
                  f"the certificate of the CA of the site is given at {url}",
                  f"the certificate of the CA of the site is not given at {url}: {_why(answer)}")


def _bearer(token: str) -> dict:
    return {'Authorization': f"Bearer {token}"}


def agent(site) -> Check:
    answer = site.system.http(f"{L.LOCAL_AGENT_URL}/v1/status", headers=_bearer(site.agent_token), timeout=10)
    return _check(answer.status == 200, f"the agent of this machine answers on {L.LOCAL_AGENT_LISTEN}",
                  f"the agent of this machine does not answer on {L.LOCAL_AGENT_LISTEN}: {_why(answer)}")


def vital(site) -> list:
    """What a site that works cannot fail: the checks a run is undone for."""
    checks = [portal(site), proxy(site), redirection(site)]
    if site.answers.signin == A.SIGNIN_APACHE and getattr(site, 'tested', None):
        checks.append(signin(site))
    if site.answers.agent.enabled:
        checks.append(agent(site))
    return checks


def pool(site) -> list:
    """What the portal says of its pool hosts.  The agent of this machine must be reachable;
    a remote host that does not answer may simply be off."""
    import json
    system = site.system
    local = site.answers.agent.name if site.answers.agent.enabled else ''
    rows, answer = {}, None
    for _ in range(POOL_PATIENCE):
        answer = system.http(portal_url('/api/pool'), headers=_bearer(site.secrets.admin_token), timeout=10)
        try:
            rows = {row['name']: row for row in json.loads(answer.text)} if answer.status == 200 else {}
        except (ValueError, TypeError, KeyError):
            rows = {}
        if answer.status != 200 or not local or rows.get(local, {}).get('reachable'):
            break
        system.sleep(1)
    if answer.status != 200:
        return [Check(FAILED, f"the portal does not give its pool to the administration token: {_why(answer)}")]
    checks = []
    for host in site.hosts:
        name = host['name']
        row = rows.get(name)
        if row is None:
            checks.append(Check(FAILED, f"the pool of the running portal has no host {name}"))
        elif row.get('reachable'):
            checks.append(Check(OK, f"the pool host {name} answers the portal"))
        elif name == local:
            checks.append(Check(FAILED, f"the agent of this machine ({name}) does not answer the portal"))
        else:
            checks.append(Check(NOTE, f"the pool host {name} does not answer the portal (off, or its agent not set up yet)"))
    if not site.hosts:
        checks.append(Check(NOTE, "the pool has no host yet: scripts/install-web.sh add-host NAME ADDRESS"))
    return checks


def database(site) -> Check:
    try:
        answer = site.probe(site.mode.portal_python(site), 'probe', 'database', site.lay.web_toml)
    except SetupError as e:
        return Check(FAILED, f"the database could not be asked: {e}")
    return _check(bool(answer.get('ok')), "the database answers the account of the portal",
                  f"the database refuses the portal: {answer.get('error')}")


def certificates(site) -> list:
    checks = []
    for expiry in tls.expiries(site.system, site.lay):
        checks.append(_check(not expiry.soon, f"{expiry.what} is valid for {expiry.days} more days",
                             f"{expiry.what} ({expiry.path}) "
                             + (f"ends in {expiry.days} days" if expiry.days >= 0 else "is no longer valid")
                             + ": scripts/install-web.sh renew-certs"))
    return checks


def every(site) -> list:
    system, lay, answers = site.system, site.lay, site.answers
    try:
        config.load_web_config(lay.web_toml)
    except config.ConfigError as e:
        return [Check(FAILED, f"the configuration of the portal is refused: {e}")]
    checks = vital(site)
    if answers.certificate.kind == A.CERT_PRIVATE_CA:
        checks.append(ca_download(site))
    if checks[0].ok:
        checks.extend(pool(site))
    if answers.database.kind != A.DB_NONE:
        checks.append(database(site))
    checks.extend(certificates(site))
    if answers.agent.enabled and not system.user_exists('sreweb-x11'):
        checks.append(Check(NOTE, "the Display tab is off on this pool host: scripts/install.sh sets its user and "
                                  "its packages up, then [display] enabled = true in agent.toml"))
    return checks


def fingerprint(system, path: str) -> str:
    said = system.run(['openssl', 'x509', '-in', path, '-noout', '-fingerprint', '-sha256'], query=True, check=False)
    return said.stdout.strip().split('=', 1)[1] if said.ok and '=' in said.stdout else ''


def report(site, checks: list) -> int:
    """The checks and what the administrator needs next, printed; 1 when a check failed."""
    system, lay, answers = site.system, site.lay, site.answers
    system.step("Checks")
    for c in checks:
        system.say(f" {c.state:<6} {c.text}")
    failed = [c for c in checks if not c.ok]
    system.say()
    if failed:
        system.say(f"{len(failed)} check(s) failed.")
        return 1
    signin = {A.SIGNIN_ANONYMOUS: "nobody signs in (every visitor is an anonymous student)",
              A.SIGNIN_LDAP: "the users sign in on the page of the portal, with the directory",
              A.SIGNIN_APACHE: "Apache asks the users their password, checked in the directory"}[answers.signin]
    system.say(f"The site: {answers.public_url}  ({signin})")
    if answers.certificate.kind == A.CERT_PRIVATE_CA:
        system.say("  Its certificate is signed by a private CA made here: each browser must be told once to trust")
        system.say(f"  that CA.  Its certificate: http://{answers.url_host}/{tls.CA_DOWNLOAD} (on this machine: "
                   f"{tls.site_ca(lay)}),")
        system.say(f"  SHA-256 fingerprint {fingerprint(system, tls.site_ca(lay))}")
    system.say(f"  Configuration: {lay.web_toml} is yours; the files of {lay.web_d} are written by this installer.")
    system.say("  The pool: sre-web-tool list; another host: scripts/install-web.sh add-host NAME ADDRESS")
    return 0
