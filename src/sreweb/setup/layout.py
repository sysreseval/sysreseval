"""The paths of the web site set-up, all derived from two directories: the checkout (*tree*) and
the root of the system (*root*, ``/``; the tests give a temporary directory, and every file
then names the others under it, so that the real loaders read what was written)."""
import os
from dataclasses import dataclass

#: The name of the directories of imported files, as ``import = [...]`` names them.
WEB_IMPORT = 'web.d'
AGENT_IMPORT = 'agent.d'

#: The files of ``web.d`` the installer writes (and no other): their names sort between the
#: files an administrator may add (``00-…``, ``60-…``).
SITE_FILE = '10-site.toml'
AUTH_FILE = '20-auth.toml'
DATABASE_FILE = '30-database.toml'
POOL_TLS_FILE = '40-pool-tls.toml'
HOSTS_FILE = '50-hosts.toml'
SECRETS_FILE = '90-secrets.toml'
WEB_FILES = (SITE_FILE, AUTH_FILE, DATABASE_FILE, POOL_TLS_FILE, HOSTS_FILE, SECRETS_FILE)
#: The one file of ``agent.d`` the installer writes.
AGENT_FILE = '10-web-setup.toml'

PORTAL_USER = 'sre-web'
PORTAL_LISTEN = '127.0.0.1:8450'
AGENT_PORT = 8451
LOCAL_AGENT_LISTEN = f'127.0.0.1:{AGENT_PORT}'
LOCAL_AGENT_URL = f'http://127.0.0.1:{AGENT_PORT}'
DATABASE_PORT = 3306
#: The project name of the Compose stack.  Not ``kathara…``: ``sre wipe`` removes the
#: containers named that way.
COMPOSE_PROJECT = 'sreweb'


@dataclass(frozen=True)
class Layout:
    tree: str            # the checkout: scripts/, src/, web/
    root: str = '/'

    def path(self, absolute: str) -> str:
        """*absolute* (a path of the real system) under the root."""
        if self.root in ('', '/'):
            return absolute
        return os.path.join(self.root, absolute.lstrip('/'))

    # --- the checkout
    @property
    def examples(self) -> str:
        return os.path.join(self.tree, 'scripts', 'etc')

    @property
    def templates(self) -> str:
        return os.path.join(self.tree, 'scripts', 'etc', 'web-setup')

    @property
    def tls_script(self) -> str:
        return os.path.join(self.tree, 'scripts', 'web-tls.sh')

    # --- /etc/sreweb
    @property
    def etc(self) -> str:
        return self.path('/etc/sreweb')

    @property
    def web_toml(self) -> str:
        return os.path.join(self.etc, 'web.toml')

    @property
    def web_d(self) -> str:
        return os.path.join(self.etc, WEB_IMPORT)

    def web_file(self, name: str) -> str:
        return os.path.join(self.web_d, name)

    @property
    def agent_toml(self) -> str:
        return os.path.join(self.etc, 'agent.toml')

    @property
    def agent_d(self) -> str:
        return os.path.join(self.etc, AGENT_IMPORT)

    @property
    def agent_file(self) -> str:
        return os.path.join(self.agent_d, AGENT_FILE)

    @property
    def answers(self) -> str:
        return os.path.join(self.etc, 'setup.toml')

    @property
    def pool_tls(self) -> str:
        """The private CA of the pool: the agents' certificates and the portal's client one."""
        return os.path.join(self.etc, 'tls')

    @property
    def site_tls(self) -> str:
        """The certificate of the site (what the browsers see) and, when made here, its CA."""
        return os.path.join(self.etc, 'site-tls')

    @property
    def ldap_ca(self) -> str:
        """The copy of the CA file of the directory the portal (and Apache) read."""
        return os.path.join(self.etc, 'ldap-ca.pem')

    @property
    def apache_secrets(self) -> str:
        """Root-only files of the Apache sign-in (the password of the service account)."""
        return os.path.join(self.etc, 'apache')

    @property
    def backup(self) -> str:
        return os.path.join(self.etc, 'backup')

    @property
    def bundles(self) -> str:
        """The bundles of ``add-host``, kept until taken to their host."""
        return os.path.join(self.etc, 'bundles')

    @property
    def compose(self) -> str:
        return os.path.join(self.etc, 'compose')

    # --- the rest of the system
    @property
    def state(self) -> str:
        return self.path('/var/lib/sre-web')

    @property
    def logs(self) -> str:
        return self.path('/var/log/sre-web')

    @property
    def database_data(self) -> str:
        """The data of the MariaDB service of the Compose stack (a directory, never a volume)."""
        return self.path('/var/lib/sre-web-db')

    @property
    def www(self) -> str:
        """What the port 80 server gives besides the redirection: the CA certificate of the site."""
        return self.path('/var/www/sre-web')

    @property
    def system_ca_bundle(self) -> str:
        """The CA certificates of the system in one file (Debian's ca-certificates)."""
        return self.path('/etc/ssl/certs/ca-certificates.crt')

    @property
    def systemd(self) -> str:
        return self.path('/etc/systemd/system')

    @property
    def nginx_site(self) -> str:
        return self.path('/etc/nginx/sites-available/sre-web')

    @property
    def nginx_enabled(self) -> str:
        return self.path('/etc/nginx/sites-enabled/sre-web')

    @property
    def apache_site(self) -> str:
        return self.path('/etc/apache2/sites-available/sre-web.conf')
