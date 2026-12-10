"""From the answers to the text of each file: pure functions, no file read or written here.

The configuration is split in two.  The main files (``web.toml``, ``agent.toml``) stay the
administrator's: the installer only comments out there the keys it manages (``web_main()`` /
``agent_main()``).  Their values are in files of ``web.d`` / ``agent.d`` that every run writes
again, one file per subject, the secrets in a file of their own."""
import json
import os
import re
import secrets as _secrets
import urllib.parse
from dataclasses import dataclass

from . import answers as A
from . import layout as L
from . import tomlout

#: The keys of ``web.toml`` the installer manages, as ``(table, key)``.
_LDAP_OWNED = ('uri', 'bind_dn_template', 'search_base', 'search_filter', 'bind_dn', 'bind_password',
               'attr_fullname', 'attr_mail', 'attr_group', 'attr_login', 'instructor_filter', 'group_search_base',
               'instructor_group_filter', 'administrator_group_filter', 'start_tls', 'tls_ca', 'allow_cleartext')
_DATABASE_OWNED = ('host', 'port', 'unix_socket', 'user', 'password', 'name')
WEB_OWNED = frozenset(
    [('', key) for key in ('listen', 'public_url', 'secret', 'trusted_proxies', 'languages', 'tls_cert', 'tls_key')]
    + [('auth', 'mode'), ('auth', 'administrators'), ('auth.proxy', 'ldap_roles'), ('auth.proxy', 'logout_url'),
       ('pool', 'ca'), ('pool', 'client_cert'), ('pool', 'client_key'), ('admin', 'token')]
    + [('auth.ldap', key) for key in _LDAP_OWNED]
    + [('access_log.database', key) for key in _DATABASE_OWNED])
#: The same for ``agent.toml``.
AGENT_OWNED = frozenset(('', key) for key in ('listen', 'token', 'tls_cert', 'tls_key', 'tls_ca', 'allowed_clients',
                                              'occupied_check'))

TRUSTED_PROXIES = ['127.0.0.1', '::1']
#: Where Logout sends the browser with the Apache sign-in (a location of the generated site).
APACHE_LOGOUT = '/apache-logout'
_WRITTEN_BY = "Written by scripts/install-web.sh at each of its runs: change these settings by running it\n" \
              "again (your own settings go in {main}, or in another file of this directory).\n"


def _marker(directory: str) -> str:
    return f"# [in {directory}] "


def _note(main: str, directory: str) -> str:
    return (f"Set up by scripts/install-web.sh: the settings it manages are in the files it writes in\n"
            f"{directory}/, and their lines below are commented out behind \"[in {directory}]\" (a key given\n"
            f"in two files is refused).  Change them by running the script again; everything else in\n"
            f"this file is yours and is never rewritten.")


def _example_host(entry: dict) -> bool:
    """A ``[[hosts]]`` entry of the example file: its token was never changed."""
    return A.is_placeholder(entry.get('token'))


def web_main(text: str, name: str = 'web.toml'):
    """The main file of the portal as the installer leaves it: ``(text, taken)``, *taken* the
    keys and example hosts commented out (empty when the file was already transformed)."""
    text, taken = tomlout.comment_out(text, WEB_OWNED, marker=_marker(L.WEB_IMPORT), array='hosts',
                                      drop=_example_host, name=name)
    return tomlout.with_import(text, L.WEB_IMPORT, note=_note('web.toml', L.WEB_IMPORT), name=name), taken


def agent_main(text: str, name: str = 'agent.toml'):
    """The same for the main file of the agent."""
    text, taken = tomlout.comment_out(text, AGENT_OWNED, marker=_marker(L.AGENT_IMPORT), name=name)
    return tomlout.with_import(text, L.AGENT_IMPORT, note=_note('agent.toml', L.AGENT_IMPORT), name=name), taken


# ---------------------------------------------------------------------------------------------
# The secrets

@dataclass
class Secrets:
    """What must never be printed, kept in an answers file or given on a command line."""
    secret: str = ''                  # signs the session cookies
    admin_token: str = ''             # sre-web-tool
    ldap_bind_password: str = ''      # the service account of the directory (given by the administrator)
    database_password: str = ''       # made here for a database installed here, given otherwise

    @classmethod
    def from_config(cls, data: dict) -> 'Secrets':
        """The secrets a configuration already holds (*data*: the merged file), the values of
        the example files left out: a site keeps its secret, so nobody is logged out."""
        def value(*path):
            node = data
            for part in path:
                node = node.get(part) if isinstance(node, dict) else None
            return '' if A.is_placeholder(node) else node
        return cls(secret=value('secret'), admin_token=value('admin', 'token'),
                   ldap_bind_password=value('auth', 'ldap', 'bind_password'),
                   database_password=value('access_log', 'database', 'password'))

    def completed(self, answers: A.Answers) -> 'Secrets':
        """These secrets with the missing ones the installer makes itself: random, in
        hexadecimal (no character any of the files they go to would need escaped)."""
        return Secrets(secret=self.secret or new_secret(), admin_token=self.admin_token or new_secret(),
                       ldap_bind_password=self.ldap_bind_password,
                       database_password=self.database_password
                       or (new_secret() if answers.database.kind == A.DB_LOCAL else ''))

    def values(self) -> list:
        return [v for v in (self.secret, self.admin_token, self.ldap_bind_password, self.database_password) if v]


def new_secret() -> str:
    return _secrets.token_hex(32)


# ---------------------------------------------------------------------------------------------
# The files of web.d

def _file(data: dict, what: str, main: str = 'web.toml') -> str:
    return tomlout.dumps(data, f"{what}\n" + _WRITTEN_BY.format(main=main))


def site_file(answers: A.Answers) -> str:
    return _file({'listen': L.PORTAL_LISTEN, 'public_url': answers.public_url,
                  'trusted_proxies': list(TRUSTED_PROXIES), 'languages': list(answers.languages)},
                 "The address of the site: the portal listens on the loopback, behind the reverse proxy.")


def search_filter(ldap: A.Ldap) -> str:
    login = f"({ldap.login_attribute}={{login}})"
    return f"(&{login}{ldap.user_filter})" if ldap.user_filter else login


def ldap_table(ldap: A.Ldap, lay: L.Layout) -> dict:
    """``[auth.ldap]``.  The role tests are always written, an unused one as ``""``: left out,
    the defaults of the portal (the group of gid 2000) would apply."""
    table = {'uri': ldap.uri, 'start_tls': ldap.start_tls}
    if ldap.ca_file:
        table['tls_ca'] = lay.ldap_ca
    table.update(search_base=ldap.search_base, search_filter=search_filter(ldap), attr_login=ldap.login_attribute)
    if ldap.bind_dn:
        table['bind_dn'] = ldap.bind_dn
    table.update(attr_fullname=ldap.attr_fullname, attr_mail=ldap.attr_mail, attr_group=ldap.attr_group,
                 instructor_filter=ldap.instructor_filter)
    if ldap.group_search_base:
        table['group_search_base'] = ldap.group_search_base
    table['instructor_group_filter'] = ldap.instructor_group_filter
    if ldap.administrator_group_filter:
        table['administrator_group_filter'] = ldap.administrator_group_filter
    return table


def auth_file(answers: A.Answers, lay: L.Layout) -> str:
    mode = {A.SIGNIN_ANONYMOUS: 'anonymous', A.SIGNIN_LDAP: 'ldap', A.SIGNIN_APACHE: 'proxy'}[answers.signin]
    auth = {'mode': mode, 'administrators': list(answers.administrators)}
    if answers.uses_ldap:
        auth['ldap'] = ldap_table(answers.ldap, lay)
    if answers.signin == A.SIGNIN_APACHE:
        # Apache authenticates and gives the login; the portal reads the role and the group in
        # the directory itself
        auth['proxy'] = {'ldap_roles': True, 'logout_url': APACHE_LOGOUT}
    return _file({'auth': auth}, "How the users sign in.")


def database_file(answers: A.Answers) -> str:
    db = answers.database
    data = {}
    if db.kind != A.DB_NONE:
        data = {'access_log': {'database': {'host': db.host, 'port': db.port, 'user': db.user, 'name': db.name}}}
    return _file(data, "The database of the History, Archives, Groups and Exams pages"
                 + (" (none: those pages are off)." if not data else " (its password: 90-secrets.toml)."))


def pool_tls_file(lay: L.Layout) -> str:
    return _file({'pool': {'ca': f"{lay.pool_tls}/ca.crt", 'client_cert': f"{lay.pool_tls}/portal.crt",
                           'client_key': f"{lay.pool_tls}/portal.key"}},
                 "Mutual TLS with the agents of the remote pool hosts: the private CA of the pool and the\n"
                 "client certificate of the portal (made by scripts/web-tls.sh).")


#: The keys of a ``[[hosts]]`` entry, in the order they are written.
HOST_KEYS = ('name', 'url', 'token', 'max_projects', 'mac', 'wake_command', 'power', 'enabled', 'instructors_only',
             'priority', 'total_usable_capacity')


def hosts_file(hosts: list) -> str:
    """The pool hosts the installer knows (the local agent, those of ``add-host``), each a
    dict of ``[[hosts]]`` keys.  The file holds their tokens."""
    entries = [{key: host[key] for key in HOST_KEYS if key in host} for host in hosts]
    return _file({'hosts': entries} if entries else {},
                 "The pool hosts set up by scripts/install-web.sh (this machine, and those of its add-host\n"
                 "command).  `sre-web-tool` changes the running pool without a restart.")


def local_host(agent: A.LocalAgent, token: str) -> dict:
    return {'name': agent.name, 'url': L.LOCAL_AGENT_URL, 'token': token, 'max_projects': agent.max_projects}


def secrets_file(answers: A.Answers, secrets: Secrets) -> str:
    data = {'secret': secrets.secret, 'admin': {'token': secrets.admin_token}}
    if answers.uses_ldap and answers.ldap.bind_dn:
        data['auth'] = {'ldap': {'bind_password': secrets.ldap_bind_password}}
    if answers.database.kind != A.DB_NONE:
        data['access_log'] = {'database': {'password': secrets.database_password}}
    return _file(data, "The secrets of the portal.  Kept from one run to the next: a new `secret` would log everybody out.")


def web_files(answers: A.Answers, lay: L.Layout, secrets: Secrets, hosts: list) -> dict:
    """Every file of ``web.d`` the installer writes: name → text."""
    return {L.SITE_FILE: site_file(answers), L.AUTH_FILE: auth_file(answers, lay),
            L.DATABASE_FILE: database_file(answers), L.POOL_TLS_FILE: pool_tls_file(lay),
            L.HOSTS_FILE: hosts_file(hosts), L.SECRETS_FILE: secrets_file(answers, secrets)}


# ---------------------------------------------------------------------------------------------
# The file of agent.d

def local_agent_file(agent: A.LocalAgent, token: str) -> str:
    """The agent of the machine of the portal: on the loopback, where only this machine
    reaches it, so without TLS."""
    return _file({'listen': L.LOCAL_AGENT_LISTEN, 'token': token, 'allowed_clients': list(TRUSTED_PROXIES),
                  'occupied_check': agent.occupied_check},
                 "The agent of this machine, asked by the portal of the same machine.", main='agent.toml')


def remote_agent_file(*, token: str, name: str, tls_dir: str, portal_addresses: list, occupied_check: str = '') -> str:
    """The agent of a remote pool host (the file of its bundle): every interface, the
    certificate of the host, and the portal alone let in (its address, and its client
    certificate signed by the CA of the pool)."""
    data = {'listen': f"0.0.0.0:{L.AGENT_PORT}", 'token': token, 'tls_cert': f"{tls_dir}/{name}.crt",
            'tls_key': f"{tls_dir}/{name}.key", 'tls_ca': f"{tls_dir}/ca.crt",
            'allowed_clients': list(portal_addresses)}
    if occupied_check:
        data['occupied_check'] = occupied_check
    return _file(data, f"The agent of the pool host {name}, asked by the portal over mutual TLS.", main='agent.toml')


# ---------------------------------------------------------------------------------------------
# The templates of scripts/etc/web-setup: @NAME@ holders

class RenderError(ValueError):
    """A value that cannot be written in the file it goes to, or a template out of step."""


_HOLDER_RE = re.compile(r'@([A-Z][A-Z0-9_]*)@')


def fill(template: str, values: dict, name: str = 'the template') -> str:
    """*template* with each ``@NAME@`` replaced by ``values['NAME']``.  A holder alone on its
    line takes the indentation of the line for every line of its value, and the line goes
    when the value is empty.  A holder without value, or a value without holder, is an error:
    the templates and this module are kept in step."""
    used, lines = set(), []
    for line in template.split('\n'):
        found = _HOLDER_RE.findall(line)
        unknown = [holder for holder in found if holder not in values]
        if unknown:
            raise RenderError(f"{name}: no value for @{unknown[0]}@")
        used.update(found)
        if found and line.strip() == f"@{found[0]}@":
            value = values[found[0]]
            indent = line[:len(line) - len(line.lstrip())]
            lines.extend((indent + part) if part else '' for part in value.split('\n') if value)
        else:
            lines.append(_HOLDER_RE.sub(lambda m: values[m.group(1)], line))
    unused = sorted(set(values) - used)
    if unused:
        raise RenderError(f"{name}: no holder @{unused[0]}@")
    return '\n'.join(lines)


def _plain(text: str, what: str) -> str:
    if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in text):
        raise RenderError(f"{what} holds a control character")
    return text


def apache_quote(text: str, what: str = 'a value') -> str:
    """*text* as one argument of an Apache directive: between double quotes, backslash and
    quote escaped."""
    return '"' + _plain(text, what).replace('\\', '\\\\').replace('"', '\\"') + '"'


def json_string(text: str, what: str = 'a value') -> str:
    """*text* as a JSON string, which is also a YAML one (the Compose file)."""
    return json.dumps(_plain(text, what), ensure_ascii=False)


def sql_string(text: str, what: str = 'a value') -> str:
    """*text* as a MariaDB string literal."""
    return "'" + _plain(text, what).replace('\\', '\\\\').replace("'", "\\'") + "'"


# --- nginx

def nginx_site(answers: A.Answers, lay: L.Layout, template: str, *, ipv6: bool = True, http2_directive: bool = True,
               www: str = '') -> str:
    """The site of nginx.  *http2_directive*: nginx 1.25.1 and later take ``http2 on;``, the
    older ones ``listen ... http2``.  *ipv6*: whether the machine has IPv6 at all (nginx
    refuses to start on a ``[::]`` it cannot open)."""
    key, cert = _site_pair(lay)
    families = ['', '[::]:'] if ipv6 else ['']
    old_http2 = '' if http2_directive else ' http2'
    tls = [f"listen {family}{answers.port} ssl{old_http2};" for family in families]
    if http2_directive:
        tls.append("http2 on;")
    ca = ''
    if answers.certificate.kind == A.CERT_PRIVATE_CA:
        ca = ("# The certificate of the private CA that signed the certificate of the site: what a\n"
              "# browser must trust (once, checked against the fingerprint the installer printed).\n"
              "location = /sre-ca.crt {\n"
              f"    root {www or lay.www};\n"
              "    default_type application/x-x509-ca-cert;\n"
              "}")
    return fill(template, {
        'LISTEN_HTTP': '\n'.join(f"listen {family}80;" for family in families),
        'LISTEN_TLS': '\n'.join(tls),
        'SERVER_NAMES': ' '.join(f"[{n}]" if ':' in n else n for n in answers.certificate_names),
        'CA_LOCATION': ca, 'PUBLIC_URL': answers.public_url, 'SITE_CERT': cert, 'SITE_KEY': key,
        'PORTAL': L.PORTAL_LISTEN}, 'nginx.conf.in')


def _site_pair(lay: L.Layout):
    return os.path.join(lay.site_tls, 'site.key'), os.path.join(lay.site_tls, 'site.crt')


# --- Apache

#: The files of the Apache sign-in in ``Layout.apache_secrets``.
APACHE_BIND_PASSWORD = 'ldap-bind-password'
APACHE_LDAP_CA = 'ldap-ca.pem'
_URL_SAFE = "=,+()&|!*:;@'~-._"


def ldap_url(ldap: A.Ldap) -> str:
    """The ``AuthLDAPURL`` of the directory of the answers: the server, the base of the
    users, the login attribute first then the two attributes Apache exports, a search of the
    whole subtree, and the filter of the users (everybody without one)."""
    parts = urllib.parse.urlsplit(ldap.uri)
    host = parts.hostname or ''
    server = f"{parts.scheme.lower()}://" + (f"[{host}]" if ':' in host else host) + (f":{parts.port}" if parts.port else '')
    attributes = list(dict.fromkeys([ldap.login_attribute, ldap.attr_fullname, ldap.attr_mail]))
    return (f"{server}/{urllib.parse.quote(ldap.search_base, safe=_URL_SAFE)}?{','.join(attributes)}?sub?"
            + urllib.parse.quote(ldap.user_filter or '(objectClass=*)', safe=_URL_SAFE))


def apache_site(answers: A.Answers, lay: L.Layout, template: str, *, listen: bool = True, www: str = '') -> str:
    """The site of Apache.  *listen*: on a Debian apache2, whose ``ports.conf`` opens 80 and
    443, the file opens another port itself; the configuration of the httpd image opens both."""
    ldap = answers.ldap
    key, cert = _site_pair(lay)
    secrets_dir = lay.apache_secrets
    bind = ''
    if ldap.bind_dn:
        # the password is read from a file of root's when Apache starts: it is in no file a
        # dump of the configuration prints
        bind = (f"AuthLDAPBindDN {apache_quote(ldap.bind_dn, 'the DN of the service account')}\n"
                f"AuthLDAPBindPassword \"exec:/bin/cat {secrets_dir}/{APACHE_BIND_PASSWORD}\"")
    ca = ''
    if answers.certificate.kind == A.CERT_PRIVATE_CA:
        ca = ("# The certificate of the private CA that signed the certificate of the site.\n"
              f"Alias \"/sre-ca.crt\" \"{www or lay.www}/sre-ca.crt\"\n"
              f"<Directory \"{www or lay.www}\">\n"
              "    Require all granted\n"
              "</Directory>")
    others = [n for n in answers.certificate_names if n != answers.site_name]
    return fill(template, {
        'LISTEN': f"Listen {answers.port}" if listen and answers.port != 443 else '',
        'LDAP_CA': apache_quote(f"{secrets_dir}/{APACHE_LDAP_CA}"),
        'SERVER_NAME': answers.site_name, 'SERVER_ALIASES': ('ServerAlias ' + ' '.join(others)) if others else '',
        'CA_ALIAS': ca, 'PUBLIC_URL': answers.public_url, 'PORT': str(answers.port),
        'SITE_CERT': cert, 'SITE_KEY': key,
        'LDAP_URL': apache_quote(ldap_url(ldap), 'the directory') + (' STARTTLS' if ldap.start_tls else ''),
        'LDAP_BIND': bind, 'LOGIN_ATTRIBUTE': ldap.login_attribute,
        'FULLNAME': ldap.attr_fullname.upper(), 'MAIL': ldap.attr_mail.upper(),
        'PORTAL': L.PORTAL_LISTEN}, 'apache-site.conf.in')


#: The modules a Debian apache2 needs enabled for the generated site (a2enmod).
APACHE_MODULES = ('ssl', 'proxy', 'proxy_http', 'proxy_wstunnel', 'headers', 'authnz_ldap')


def httpd_conf(answers: A.Answers, template: str, site_file: str) -> str:
    return fill(template, {'SERVER_NAME': answers.site_name, 'PORT': str(answers.port), 'SITE_FILE': site_file},
                'httpd.conf.in')


# --- the unit of the portal

#: The directories ``ProtectHome=yes`` of the unit hides, and ``ProtectHome=tmpfs`` replaces by
#: empty ones every user may enter: a checkout bound there is seen by the portal.
HIDDEN_HOMES = ('/home', '/run/user')
#: The one neither shows to the user of the portal: with ``ProtectHome=tmpfs`` systemd mounts
#: /root with mode 0700, as the directory itself is (seen live: 203/EXEC, Permission denied).
CLOSED_HOMES = ('/root',)
#: Those its ``PrivateTmp=yes`` replaces by directories of its own.
PRIVATE_TMP = ('/tmp', '/var/tmp')


def _under(path: str, directories) -> bool:
    return any(path == directory or path.startswith(directory + '/') for directory in directories)


def unit_file(example: str, lay: L.Layout) -> str:
    """The unit of the tree with the place of the checkout (what ``install_templated`` of
    ``scripts/install.sh`` does)."""
    return example.replace('/opt/sre', lay.tree)


def unit_dropin(answers: A.Answers, lay: L.Layout) -> str:
    """What the unit of the portal needs besides the file of the tree: started after a
    database of this machine, and a checkout the unit would not see made visible again:
    ``ProtectHome=yes`` hides the home directories, ``PrivateTmp=yes`` gives the unit a /tmp
    and a /var/tmp of its own.  Empty when none applies."""
    unit, service = [], []
    if answers.mode == A.MODE_HOST and answers.database.kind == A.DB_LOCAL:
        unit.append("After=mariadb.service")
    if _under(lay.tree, HIDDEN_HOMES):
        service.extend(["ProtectHome=tmpfs", f"BindReadOnlyPaths={lay.tree}"])
    elif _under(lay.tree, PRIVATE_TMP):
        service.append(f"BindReadOnlyPaths={lay.tree}")
    if not unit and not service:
        return ''
    lines = ["# Written by scripts/install-web.sh at each of its runs."]
    if unit:
        lines.extend(["[Unit]", *unit])
    if service:
        lines.extend(["[Service]", *service])
    return '\n'.join(lines) + '\n'


# --- the Compose stack

PORTAL_IMAGE = 'sreweb-portal:local'
NGINX_IMAGE = 'nginx:stable'
HTTPD_IMAGE = 'httpd:2.4'
MARIADB_IMAGE = 'mariadb:11.8'
#: Where the checkout is in the container of the portal (the default paths of the portal are
#: relative to its sources).
TREE_IN_CONTAINER = '/opt/sre'
MARIADB_ROOT_PASSWORD = 'mariadb-root-password'


def compose_paths(lay: L.Layout) -> dict:
    compose = lay.compose
    return {'file': f"{compose}/docker-compose.yml", 'dockerfile': f"{compose}/Dockerfile.portal",
            'nginx_dir': f"{compose}/nginx", 'nginx_site': f"{compose}/nginx/sre-web.conf",
            'apache_dir': f"{compose}/apache", 'httpd_conf': f"{compose}/apache/httpd.conf",
            'apache_site': f"{compose}/apache/apache-site.conf",
            'secrets_dir': f"{compose}/secrets", 'mariadb_root': f"{compose}/secrets/{MARIADB_ROOT_PASSWORD}"}


def _mount(source: str, target: str = '', read_only: bool = True) -> str:
    return '- ' + json_string(f"{source}:{target or source}" + (':ro' if read_only else ''), 'a path')


def compose_file(answers: A.Answers, lay: L.Layout, template: str, *, uid: int, gid: int, timezone: str) -> str:
    """The Compose file.  Every directory of the machine is mounted at its own path, so that
    the files of ``/etc/sreweb`` name the same paths inside and outside; the checkout alone is
    mounted elsewhere (``/opt/sre``: a checkout under ``/root`` could not be reached at its own
    path by the user of the portal)."""
    paths = compose_paths(lay)
    if answers.proxy == A.PROXY_APACHE:
        image, command = HTTPD_IMAGE, 'command: ' + json.dumps(["httpd-foreground", "-f", paths['httpd_conf']])
        mounts = [_mount(paths['apache_dir']), _mount(lay.apache_secrets)]
    else:
        image, command = NGINX_IMAGE, ''
        mounts = [_mount(paths['nginx_dir'], '/etc/nginx/conf.d')]
    mounts.extend([_mount(lay.site_tls), _mount(lay.www)])
    database = ''
    if answers.database.kind == A.DB_LOCAL:
        database = '\n'.join([
            "mariadb:",
            f"  image: {MARIADB_IMAGE}",
            "  network_mode: host",
            "  restart: unless-stopped",
            f"  command: {json.dumps(['--bind-address=127.0.0.1', f'--port={answers.database.port}'])}",
            "  environment:",
            f"    MARIADB_ROOT_PASSWORD_FILE: {json_string(paths['mariadb_root'], 'a path')}",
            "  volumes:",
            "    " + _mount(lay.database_data, '/var/lib/mysql', read_only=False),
            "    " + _mount(paths['secrets_dir'])])
    return fill(template, {
        'PROJECT': L.COMPOSE_PROJECT, 'COMPOSE_DIR': json_string(lay.compose, 'a path'), 'PORTAL_IMAGE': PORTAL_IMAGE,
        'PORTAL_IDS': json_string(f"{uid}:{gid}"), 'TIMEZONE': json_string(timezone, 'the time zone'),
        'PORTAL_USER': L.PORTAL_USER,
        'PORTAL_MOUNTS': '\n'.join([_mount(lay.tree, TREE_IN_CONTAINER), _mount(lay.etc),
                                    _mount(lay.state, read_only=False), _mount(lay.logs, read_only=False)]),
        'PORTAL_COMMAND': json.dumps(portal_command(lay)),
        'PROXY_IMAGE': image, 'PROXY_COMMAND': command, 'PROXY_MOUNTS': '\n'.join(mounts),
        'DATABASE_SERVICE': database}, 'docker-compose.yml.in')


def portal_command(lay: L.Layout) -> list:
    """What the container of the portal runs: the configuration named, since the root of the
    layout may not be ``/``."""
    return ["python3", "-W", "ignore", f"{TREE_IN_CONTAINER}/src/sre_web.py", "--config", lay.web_toml]


# --- the database

#: What the account of the portal may do in its database: it creates its tables itself.
DATABASE_GRANTS = 'SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, ALTER'


def database_sql(db: A.Database, password: str) -> str:
    """The statements that give the portal its database and its account on a MariaDB server
    of this machine: each can be run again (the password of the account is set again to the
    one the portal has).  The account is made for the two names a local client is seen under."""
    if not re.match(r'^[A-Za-z][A-Za-z0-9_]{0,63}$', db.name) or not re.match(r'^[A-Za-z][A-Za-z0-9_]{0,63}$', db.user):
        raise RenderError("the names of the database and of its account must be plain identifiers")
    secret = sql_string(password, 'the password of the database')
    lines = [f"CREATE DATABASE IF NOT EXISTS `{db.name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"]
    for host in ('localhost', '127.0.0.1'):
        account = f"'{db.user}'@'{host}'"
        lines.extend([f"CREATE USER IF NOT EXISTS {account} IDENTIFIED BY {secret};",
                      f"ALTER USER {account} IDENTIFIED BY {secret};",
                      f"GRANT {DATABASE_GRANTS} ON `{db.name}`.* TO {account};"])
    return '\n'.join(lines) + '\n'
