"""What the administrator answered: the model, its checks, and the file that keeps it between
two runs (``/etc/sreweb/setup.toml``, root only).  **No secret is part of it**: the passwords
and tokens live in the files the services read (``web.d/90-secrets.toml``...), and a run takes
them from there.

``answers_from_config()`` reads the same answers out of a ``web.toml`` set up by hand, so that
the first run on such a site offers what it already has."""
import ipaddress
import re
import tomllib
import urllib.parse
from dataclasses import dataclass, field, fields, is_dataclass

from . import tomlout
from ..config import is_example_secret

VERSION = 1
MODE_HOST, MODE_COMPOSE = 'host', 'compose'
MODES = (MODE_HOST, MODE_COMPOSE)
SIGNIN_ANONYMOUS, SIGNIN_LDAP, SIGNIN_APACHE = 'anonymous', 'ldap', 'apache'
SIGNINS = (SIGNIN_ANONYMOUS, SIGNIN_LDAP, SIGNIN_APACHE)
CERT_PRIVATE_CA, CERT_FILES = 'private-ca', 'files'
CERTIFICATES = (CERT_PRIVATE_CA, CERT_FILES)
DB_NONE, DB_LOCAL, DB_EXISTING = 'none', 'local', 'existing'
DATABASES = (DB_NONE, DB_LOCAL, DB_EXISTING)
OCCUPIED_CHECKS = ('both', 'sessions', 'projects', 'never')
#: The languages of the web site (its gettext catalogs), the first one offered first.
LANGUAGES = ('en', 'fr', 'de')
PROXY_NGINX, PROXY_APACHE = 'nginx', 'apache'

_HOSTNAME_RE = re.compile(r'^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
                          r'(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$')
_ATTRIBUTE_RE = re.compile(r'^[A-Za-z][A-Za-z0-9;-]*$')
_POOL_NAME_RE = re.compile(r'^[A-Za-z0-9._-]+$')
_SQL_NAME_RE = re.compile(r'^[A-Za-z][A-Za-z0-9_]{0,63}$')
_LOGIN_RE = re.compile(r'^[A-Za-z0-9._@-]{1,64}$')


class AnswersError(ValueError):
    pass


def is_address(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True


def is_host(name: str) -> bool:
    """A DNS name or an IP address, as a URL and a certificate name them."""
    return is_address(name) or bool(_HOSTNAME_RE.match(name))


@dataclass
class Ldap:
    uri: str = ''
    start_tls: bool = False
    ca_file: str = ''                 # the CA of the directory, a file the administrator gives ('' = the system store)
    search_base: str = ''
    login_attribute: str = 'uid'
    user_filter: str = ''             # who may sign in, besides having the login: "(objectClass=person)"
    bind_dn: str = ''                 # the service account of the search ('' = an anonymous search)
    attr_fullname: str = 'cn'
    attr_mail: str = 'mail'
    attr_group: str = ''              # the student group of a user ('' = none)
    instructor_filter: str = ''       # a filter the entry of an instructor matches
    group_search_base: str = ''       # or: where the groups are ...
    instructor_group_filter: str = ''  # ... and the group naming the instructors ({login}, {dn})
    administrator_group_filter: str = ''


@dataclass
class Certificate:
    kind: str = CERT_PRIVATE_CA
    cert_file: str = ''               # with files: what the administrator gives (copied to site-tls)
    key_file: str = ''
    names: list = field(default_factory=list)   # private CA: other names and addresses of the site


@dataclass
class Database:
    kind: str = DB_NONE
    host: str = '127.0.0.1'
    port: int = 3306
    name: str = 'sre'
    user: str = 'sre_web'


@dataclass
class LocalAgent:
    enabled: bool = False
    name: str = ''                    # the name of this machine in the pool
    max_projects: int = 25
    occupied_check: str = 'both'


@dataclass
class Answers:
    version: int = VERSION
    mode: str = MODE_HOST
    site_name: str = ''               # the DNS name, or the address, the browsers use
    port: int = 443
    signin: str = SIGNIN_ANONYMOUS
    administrators: list = field(default_factory=list)
    languages: list = field(default_factory=lambda: list(LANGUAGES))
    ldap: Ldap = field(default_factory=Ldap)
    certificate: Certificate = field(default_factory=Certificate)
    database: Database = field(default_factory=Database)
    agent: LocalAgent = field(default_factory=LocalAgent)

    @property
    def proxy(self) -> str:
        """The reverse proxy follows the sign-in: Apache when it authenticates the users itself."""
        return PROXY_APACHE if self.signin == SIGNIN_APACHE else PROXY_NGINX

    @property
    def uses_ldap(self) -> bool:
        return self.signin in (SIGNIN_LDAP, SIGNIN_APACHE)

    @property
    def url_host(self) -> str:
        """The site name as a URL writes it (an IPv6 address between brackets)."""
        return f"[{self.site_name}]" if ':' in self.site_name else self.site_name

    @property
    def public_url(self) -> str:
        return f"https://{self.url_host}" + ('' if self.port == 443 else f":{self.port}")

    @property
    def certificate_names(self) -> list:
        """Every name of the certificate of the site, the site name first, each once."""
        names = []
        for name in (self.site_name, *self.certificate.names):
            if name and name not in names:
                names.append(name)
        return names

    def to_dict(self) -> dict:
        return _to_dict(self)


def _to_dict(obj) -> dict:
    return {f.name: (_to_dict(getattr(obj, f.name)) if is_dataclass(getattr(obj, f.name))
                     else list(getattr(obj, f.name)) if isinstance(getattr(obj, f.name), list)
                     else getattr(obj, f.name))
            for f in fields(obj)}


def _from_dict(cls, data, where: str):
    if not isinstance(data, dict):
        raise AnswersError(f"{where} must be a table")
    known = {f.name: f for f in fields(cls)}
    unknown = sorted(set(data) - set(known))
    if unknown:
        raise AnswersError(f"{where}: unknown key {unknown[0]}")
    obj = cls()
    for name, value in data.items():
        current = getattr(obj, name)
        if is_dataclass(current):
            value = _from_dict(type(current), value, f"{where}{name}.")
        elif isinstance(current, bool):
            if not isinstance(value, bool):
                raise AnswersError(f"{where}{name} must be true or false")
        elif isinstance(current, int):
            if isinstance(value, bool) or not isinstance(value, int):
                raise AnswersError(f"{where}{name} must be an integer")
        elif isinstance(current, list):
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise AnswersError(f"{where}{name} must be a list of strings")
            value = list(value)
        elif not isinstance(value, str):
            raise AnswersError(f"{where}{name} must be a string")
        setattr(obj, name, value)
    return obj


def answers_from_dict(data: dict) -> Answers:
    answers = _from_dict(Answers, data, '')
    if answers.version != VERSION:
        raise AnswersError(f"version {answers.version} of the answers is not the one of this installer ({VERSION})")
    return answers


def loads(text: str, name: str = 'the answers') -> Answers:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise AnswersError(f"{name}: {e}") from e
    try:
        return answers_from_dict(data)
    except AnswersError as e:
        raise AnswersError(f"{name}: {e}") from e


def dumps(answers: Answers) -> str:
    return tomlout.dumps(answers.to_dict(),
                         "The answers given to scripts/install-web.sh: the next run offers them again, and\n"
                         "`scripts/install-web.sh --answers FILE` takes a file like this one without asking.\n"
                         "No password and no token is kept here.")


def _filter_error(value: str, what: str, placeholders: bool = False) -> str:
    if value and not (value.startswith('(') and value.endswith(')')):
        return f"{what} must be an LDAP filter between parentheses"
    if value and placeholders and '{login}' not in value and '{dn}' not in value:
        return f"{what} must name the user with {{login}} or {{dn}}"
    return ''


def ldap_host(uri: str) -> str:
    """The server an LDAP URI names ('' when it names none)."""
    try:
        return urllib.parse.urlsplit(uri).hostname or ''
    except ValueError:
        return ''


def check_ldap(ldap: Ldap) -> list:
    errors = []
    scheme = ldap.uri.lower()
    if not scheme.startswith(('ldap://', 'ldaps://')) or not urllib.parse.urlsplit(ldap.uri).hostname:
        errors.append("the URI of the directory must be ldaps://server or ldap://server")
    elif scheme.startswith('ldaps://') and ldap.start_tls:
        errors.append("StartTLS applies to an ldap:// URI (ldaps:// is TLS from the start)")
    elif scheme.startswith('ldap://') and not ldap.start_tls:
        errors.append("a plain ldap:// URI sends the passwords in clear: use ldaps://, or StartTLS")
    if not ldap.search_base.strip():
        errors.append("the base of the search of the users is required")
    if not _ATTRIBUTE_RE.match(ldap.login_attribute):
        errors.append("the login attribute must be an LDAP attribute name")
    for name, what in (('attr_fullname', "the attribute of the full name"), ('attr_mail', "the attribute of the e-mail")):
        if not _ATTRIBUTE_RE.match(getattr(ldap, name)):
            errors.append(f"{what} must be an LDAP attribute name")
    if ldap.attr_group and not _ATTRIBUTE_RE.match(ldap.attr_group):
        errors.append("the attribute of the student group must be an LDAP attribute name")
    errors.extend(filter(None, (
        _filter_error(ldap.user_filter, "the filter of the users"),
        _filter_error(ldap.instructor_filter, "the filter of the instructors"),
        _filter_error(ldap.instructor_group_filter, "the filter of the group of the instructors", True),
        _filter_error(ldap.administrator_group_filter, "the filter of the group of the administrators", True))))
    if '{' in ldap.user_filter or '}' in ldap.user_filter:
        errors.append("the filter of the users cannot hold { or } (it is joined to the test of the login)")
    if (ldap.instructor_group_filter or ldap.administrator_group_filter) and not ldap.group_search_base.strip():
        errors.append("a group filter needs the base of the search of the groups")
    for name in ('uri', 'search_base', 'bind_dn', 'group_search_base', 'ca_file'):
        if any(ord(c) < 0x20 for c in getattr(ldap, name)):
            errors.append(f"{name} holds a control character")
    return errors


def check(answers: Answers) -> list:
    """Every reason these answers cannot be applied (texts for the administrator; empty: fine).
    Only what needs no look at the machine: the files named are checked where they are read."""
    errors = []
    if answers.mode not in MODES:
        errors.append(f"mode must be one of: {', '.join(MODES)}")
    if not is_host(answers.site_name):
        errors.append("the name of the site must be a DNS name or an IP address")
    if not 0 < answers.port < 65536:
        errors.append("the port of the site must be a TCP port number")
    elif answers.port == 80:
        errors.append("port 80 is the one of the redirection to https: choose another port for the site")
    if answers.signin not in SIGNINS:
        errors.append(f"signin must be one of: {', '.join(SIGNINS)}")
    if not answers.languages or any(lang not in LANGUAGES for lang in answers.languages) \
            or len(set(answers.languages)) != len(answers.languages):
        errors.append(f"languages must be a list, without repetition, of: {', '.join(LANGUAGES)}")
    if any(not _LOGIN_RE.match(login) for login in answers.administrators):
        errors.append("administrators must be a list of logins")
    if answers.uses_ldap:
        errors.extend(check_ldap(answers.ldap))
    if answers.signin == SIGNIN_APACHE:
        # Apache exports an attribute as the variable AUTHENTICATE_<NAME>, read back by name
        for name in ('login_attribute', 'attr_fullname', 'attr_mail'):
            if not re.match(r'^[A-Za-z][A-Za-z0-9]*$', getattr(answers.ldap, name)):
                errors.append(f"with the Apache sign-in, ldap.{name} must be made of letters and digits only")
    cert = answers.certificate
    if cert.kind not in CERTIFICATES:
        errors.append(f"certificate.kind must be one of: {', '.join(CERTIFICATES)}")
    elif cert.kind == CERT_FILES and not (cert.cert_file.startswith('/') and cert.key_file.startswith('/')):
        errors.append("the certificate and its key must be given as absolute paths")
    if any(not is_host(name) for name in cert.names):
        errors.append("the other names of the certificate must be DNS names or IP addresses")
    db = answers.database
    if db.kind not in DATABASES:
        errors.append(f"database.kind must be one of: {', '.join(DATABASES)}")
    elif db.kind != DB_NONE:
        if not _SQL_NAME_RE.match(db.name) or not _SQL_NAME_RE.match(db.user):
            errors.append("the names of the database and of its account must be plain identifiers "
                          "(a letter, then letters, digits, _)")
        if not 0 < db.port < 65536:
            errors.append("the port of the database must be a TCP port number")
        if db.kind == DB_EXISTING and not is_host(db.host):
            errors.append("the server of the database must be a DNS name or an IP address")
        if db.kind == DB_LOCAL and (db.host != '127.0.0.1' or db.port != 3306):
            errors.append("a database installed here listens on 127.0.0.1:3306")
    agent = answers.agent
    if agent.enabled:
        if not _POOL_NAME_RE.match(agent.name):
            errors.append("the name of this machine in the pool may hold letters, digits, . _ -")
        if agent.max_projects < 1:
            errors.append("the number of projects of this machine must be positive")
        if agent.occupied_check not in OCCUPIED_CHECKS:
            errors.append(f"agent.occupied_check must be one of: {', '.join(OCCUPIED_CHECKS)}")
    return errors


# ---------------------------------------------------------------------------------------------
# The answers a configuration written by hand already gives

_LOGIN_FILTER_RE = re.compile(r'^\(([A-Za-z][A-Za-z0-9;-]*)=\{login\}\)$')
_JOINED_FILTER_RE = re.compile(r'^\(&\(([A-Za-z][A-Za-z0-9;-]*)=\{login\}\)(\(.*\))\)$')


def is_placeholder(value) -> bool:
    """A value of the example files, never a real secret."""
    return not isinstance(value, str) or not value or is_example_secret(value) or value == '...'


def answers_from_config(data: dict) -> Answers:
    """The answers a ``web.toml`` already holds (*data*: the file with its imports merged, as
    ``sreweb.config.read_config`` gives it), each left at its default when the file says
    nothing usable: what the first run on a site set up by hand offers.  A file whose secret
    was never set is no site."""
    answers = Answers()
    if is_placeholder(data.get('secret')):
        return answers          # the example file install.sh copies: no site yet, nothing of it is offered
    try:
        url = urllib.parse.urlsplit(data.get('public_url', '') if isinstance(data.get('public_url'), str) else '')
        scheme, host, port = url.scheme, url.hostname or '', url.port
    except ValueError:
        scheme, host, port = '', '', None
    if scheme == 'https' and host and is_host(host):
        answers.site_name, answers.port = host, port or 443
    languages = data.get('languages')
    if isinstance(languages, list) and languages and all(lang in LANGUAGES for lang in languages):
        answers.languages = list(dict.fromkeys(languages))
    auth = data.get('auth') if isinstance(data.get('auth'), dict) else {}
    proxy = auth.get('proxy') if isinstance(auth.get('proxy'), dict) else {}
    mode = auth.get('mode')
    if mode == 'ldap':
        answers.signin = SIGNIN_LDAP
    elif mode == 'proxy' and proxy.get('ldap_roles') is True:
        answers.signin = SIGNIN_APACHE
    admins = auth.get('administrators')
    if isinstance(admins, list) and all(isinstance(a, str) and _LOGIN_RE.match(a) for a in admins):
        answers.administrators = list(admins)
    ldap = auth.get('ldap') if isinstance(auth.get('ldap'), dict) else {}
    if answers.uses_ldap:
        _ldap_from_config(answers.ldap, ldap)
    database = data.get('access_log', {}).get('database', {}) if isinstance(data.get('access_log'), dict) else {}
    if isinstance(database, dict) and isinstance(database.get('host'), str) and database['host']:
        db = answers.database
        db.kind = DB_EXISTING
        db.host = database['host']
        for name, kind in (('port', int), ('name', str), ('user', str)):
            if isinstance(database.get(name), kind) and not isinstance(database.get(name), bool):
                setattr(db, name, database[name])
    return answers


def _ldap_from_config(ldap: Ldap, data: dict):
    def text(key):
        return data[key].strip() if isinstance(data.get(key), str) else ''
    ldap.uri = text('uri')
    ldap.start_tls = data.get('start_tls') is True
    ldap.ca_file = text('tls_ca')
    ldap.search_base = text('search_base')
    ldap.bind_dn = text('bind_dn')
    for key in ('attr_fullname', 'attr_mail', 'attr_group', 'instructor_filter', 'group_search_base',
                'instructor_group_filter', 'administrator_group_filter'):
        if key in data and isinstance(data[key], str):
            setattr(ldap, key, data[key].strip())
    search_filter = text('search_filter')
    simple, joined = _LOGIN_FILTER_RE.match(search_filter), _JOINED_FILTER_RE.match(search_filter)
    if simple:
        ldap.login_attribute = simple.group(1)
    elif joined:
        ldap.login_attribute, ldap.user_filter = joined.group(1), joined.group(2)
    template = re.match(r'^([A-Za-z][A-Za-z0-9;-]*)=\{login\},(.+)$', text('bind_dn_template'))
    if template and not ldap.search_base:
        # a DN template is a search of one level under its base: the same users are found
        ldap.login_attribute, ldap.search_base = template.group(1), template.group(2)
