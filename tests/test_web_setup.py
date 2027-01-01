"""The guided set-up of the web site (``scripts/install-web.sh`` → ``sreweb.setup``), offline:
what it writes is read back by the real loaders of the portal and of the agent."""
import ast
import base64
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import tomllib

import pytest

from sreweb import config
from sreweb.setup import answers as A
from sreweb.setup import layout as L
from sreweb.setup import apply, ask, check, composemode, hostmode, hosts, render, tls, tomlout
from sreweb.setup import __main__ as cli
from sreweb.setup.plan import AGENT, PORTAL, PROXY, STACK, File, Plan
from sreweb.setup.system import Answer, Result, SetupError, System

TREE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB_EXAMPLE = os.path.join(TREE, 'scripts', 'etc', 'web.toml')
AGENT_EXAMPLE = os.path.join(TREE, 'scripts', 'etc', 'agent.toml')
SECRET = '0123456789abcdef' * 4


def read(path) -> str:
    with open(path, encoding='utf-8') as f:
        return f.read()


def write(path, text, mode=0o640):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(text)
    os.chmod(path, mode)


@pytest.fixture
def lay(tmp_path):
    return L.Layout(tree=TREE, root=str(tmp_path / 'root'))


class Recorder(System):
    """A ``System`` for the tests: the files are really written, under the root of the layout
    and as the user of the test (the owners asked for are recorded, not applied); bash and
    openssl really run (the certificates are real ones); every other command is recorded and
    answered by *answers* (``{first words of the command: Result or callable(argv, input)}``,
    the longest match), exit status 0 otherwise."""
    REAL = ('bash', 'openssl')

    def __init__(self, **options):
        self.text = io.StringIO()
        super().__init__(out=self.text, **options)
        self.commands = []          # (argv, input, env) of every command run
        self.owners = {}            # path -> (owner, group) of what was written
        self.answers = {}
        self.users = {'root', L.PORTAL_USER}
        self.absent = set()         # the programs `which` does not find
        self.active = set()         # the systemd units that run
        self.units = set()          # the units systemd knows from elsewhere than /etc/systemd/system
        self.at_boot = set()        # the units enabled
        self.ports = {}             # port -> the programs listening there
        self.web = {}               # URL -> Answer, or callable(url, headers): what `http` answers
        self.requests = []          # (url, headers) of every request
        self.slept = 0

    def which(self, program):
        return None if program in self.absent else f"/usr/bin/{program}"

    def sleep(self, seconds):
        self.slept += seconds

    def has_ipv6(self):
        return True

    def listeners(self, port):
        return list(self.ports.get(port, []))

    def tls_error(self, address, port, name, cafile, timeout=10.0):
        answer = self.web.get(('tls', port), '')
        return answer() if callable(answer) else answer

    def http(self, url, *, headers=None, cafile='', connect_to='', timeout=10.0, verify=True):
        self.requests.append((url, dict(headers or {})))
        answer = self.web.get(url, Answer(error='connection refused'))
        return answer(url, dict(headers or {})) if callable(answer) else answer

    def _systemctl(self, argv):
        """A systemd that starts what it is told to."""
        verb, units = argv[1], [a for a in argv[2:] if not a.startswith('-')]
        if verb == 'is-active':
            return Result(0 if units and units[0] in self.active else 3)
        if verb == 'cat':
            return Result(0 if units and units[0] in self.units else 1)
        if verb == 'is-enabled':
            return Result(0 if units and units[0] in self.at_boot else 1)
        if verb == 'enable':
            self.at_boot.update(units)
        if verb == 'disable':
            self.at_boot.difference_update(units)
        if verb in ('enable', 'disable') and '--now' in argv or verb in ('restart', 'stop'):
            (self.active.update if verb in ('enable', 'restart') else self.active.difference_update)(units)
        return Result(0)

    def _probe(self, argv, input):
        """What the Python of the portal answers to a probe: everything is fine."""
        what = argv[argv.index('probe') + 1]
        if what == 'modules':
            return Result(0, json.dumps({'missing': []}))
        if what == 'ldap':
            return Result(0, json.dumps({'ok': True, 'error': '', 'login': json.loads(input)['login'],
                                         'fullname': 'Ada Lovelace', 'email': 'ada@example.net', 'role': 'instructor',
                                         'group': '', 'administrator': False}))
        return Result(0, json.dumps({'ok': True, 'error': ''}))

    @property
    def said(self) -> str:
        return self.text.getvalue()

    def ran(self, *words) -> list:
        """The commands run that start with *words*."""
        return [argv for argv, _, _ in self.commands if tuple(argv[:len(words)]) == words]

    def _execute(self, argv, input, env, timeout):
        self.commands.append((list(argv), input, dict(env or {})))
        if argv[0] in self.REAL:
            return super()._execute(argv, input, env, timeout)
        best = max((k for k in self.answers if tuple(argv[:len(k)]) == k), key=len, default=None)
        if best is not None:
            answer = self.answers[best]
            return answer(argv, input) if callable(answer) else answer
        if argv[0] == 'systemctl':
            return self._systemctl(argv)
        if 'probe' in argv:
            return self._probe(argv, input)
        if argv[:2] == ['nginx', '-v']:
            return Result(0, '', 'nginx version: nginx/1.26.3')
        return Result(0)

    def uid(self, user):
        if user not in self.users:
            raise SetupError(f"the user {user} does not exist")
        return os.getuid()

    gid = uid

    def user_exists(self, user):
        return user in self.users

    def _owner_is(self, st, owner, group):
        return True

    def _chown(self, path_or_fd, owner, group):
        if isinstance(path_or_fd, str):
            self.owners[path_or_fd] = (owner, group)

    def write(self, path, content, *, mode=0o644, owner='root', group='root'):
        changed = super().write(path, content, mode=mode, owner=owner, group=group)
        if not self.dry_run:
            self.owners[path] = (owner, group)
        return changed


def mode_of(path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def openssl(*args) -> str:
    done = subprocess.run(['openssl', *args], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    return done.stdout


needs_openssl = pytest.mark.skipif(not shutil.which('bash') or not shutil.which('openssl'),
                                   reason='bash and openssl needed')


def ldap_answers(**changes) -> A.Ldap:
    values = dict(uri='ldaps://ldap.example.net', search_base='ou=people,dc=example,dc=net',
                  bind_dn='cn=sre,ou=services,dc=example,dc=net', instructor_filter='(employeeType=teacher)')
    values.update(changes)
    return A.Ldap(**values)


def some_answers(signin=A.SIGNIN_ANONYMOUS, db_kind=A.DB_NONE, local_agent=False, **changes) -> A.Answers:
    answers = A.Answers(site_name='sre.example.net', signin=signin, administrators=['alice'])
    if signin != A.SIGNIN_ANONYMOUS:
        answers.ldap = ldap_answers()
    answers.database.kind = db_kind
    if db_kind == A.DB_EXISTING:
        answers.database.host = 'db.example.net'
    if local_agent:
        answers.agent = A.LocalAgent(enabled=True, name='here', max_projects=12, occupied_check='never')
    for key, value in changes.items():
        setattr(answers, key, value)
    return answers


def install(lay, answers, secrets=None, hosts=None, main=None) -> render.Secrets:
    """The configuration of the portal as a run leaves it under the root of *lay*."""
    secrets = (secrets or render.Secrets()).completed(answers)
    if answers.uses_ldap and answers.ldap.bind_dn and not secrets.ldap_bind_password:
        secrets.ldap_bind_password = 'pa"ss\\word $1 #x'
    if answers.database.kind == A.DB_EXISTING and not secrets.database_password:
        secrets.database_password = "it's a 'password'"
    if hosts is None:
        hosts = [render.local_host(answers.agent, 'a' * 64)] if answers.agent.enabled else []
    text, _ = render.web_main(read(WEB_EXAMPLE) if main is None else main)
    write(lay.web_toml, text)
    for name, content in render.web_files(answers, lay, secrets, hosts).items():
        write(lay.web_file(name), content)
    if answers.uses_ldap and answers.ldap.ca_file:
        write(lay.ldap_ca, 'not read by the loader\n', 0o644)
    return secrets


# ---------------------------------------------------------------------------------------------
# The TOML writer

class TestTomlWriter:
    @pytest.mark.parametrize('text', ['', 'plain', 'quo"te', 'back\\slash', 'dollar $HOME ${x}', "single 'quote'",
                                      'hash # not a comment', 'tab\there', 'line\nbreak', 'bell\x07', 'délai é ü €',
                                      '(&(uid={login})(memberOf=cn=a b,dc=x))', '\x7f', '"""', "'''"])
    def test_a_string_reads_back_as_it_was(self, text):
        assert tomllib.loads('k = ' + tomlout.toml_string(text)) == {'k': text}

    def test_a_document_reads_back_as_it_was(self):
        data = {'listen': '127.0.0.1:8450', 'port': 443, 'on': True, 'off': False, 'ratio': 0.7, 'empty': [],
                'names': ['a', 'b c'], 'numbers': [1, 2],
                'auth': {'mode': 'ldap', 'ldap': {'uri': 'ldaps://x', 'start_tls': False}, 'proxy': {}},
                'access_log': {'database': {'password': 'p"q'}},
                'hosts': [{'name': 'a01', 'url': 'https://10.0.0.1:8451', 'power': True}, {'name': 'a02'}]}
        text = tomlout.dumps(data, "A comment\nof two lines")
        assert text.startswith("# A comment\n# of two lines\n")
        assert text.endswith('\n') and not text.endswith('\n\n')
        assert tomllib.loads(text) == data

    def test_an_empty_document_is_only_its_comment(self):
        assert tomlout.dumps({}, "Nothing here") == "# Nothing here\n"
        assert tomllib.loads(tomlout.dumps({})) == {}

    def test_a_table_of_tables_only_has_no_header_of_its_own(self):
        text = tomlout.dumps({'access_log': {'database': {'host': 'h'}}})
        assert '[access_log]' not in text and '[access_log.database]' in text

    @pytest.mark.parametrize('value', [float('nan'), float('inf'), None, object(), [{'a': 1}, 2]])
    def test_what_cannot_be_written_is_refused(self, value):
        with pytest.raises(ValueError):
            tomlout.dumps({'k': value})

    def test_a_key_that_is_not_bare_is_quoted(self):
        assert tomllib.loads(tomlout.dumps({'a b': 1, 'fr': {'x.y': 'z'}})) == {'a b': 1, 'fr': {'x.y': 'z'}}


# ---------------------------------------------------------------------------------------------
# The transformation of the main files

def owned_left(text: str, owned) -> list:
    data = tomllib.loads(text)
    left = []
    for table, key in owned:
        node = data
        for part in filter(None, table.split('.')):
            node = node.get(part, {})
        if key in node:
            left.append((table, key))
    return left


class TestMainFiles:
    def test_the_example_of_the_portal(self):
        example = read(WEB_EXAMPLE)
        text, taken = render.web_main(example)
        data = tomllib.loads(text)
        assert owned_left(text, render.WEB_OWNED) == []
        assert data['import'] == ['web.d']
        assert 'hosts' not in data                       # the example host a01 is gone
        assert '[[hosts]] a01' in taken
        # every key the example sets and the installer manages was taken, and no other
        active = owned_left(example, render.WEB_OWNED)
        assert sorted(taken) == sorted([f"{t}.{k}" if t else k for t, k in active] + ['[[hosts]] a01'])
        assert {'listen', 'secret', 'auth.mode', 'auth.ldap.uri', 'auth.ldap.bind_dn_template', 'admin.token',
                'auth.proxy.logout_url'} <= set(taken)
        # what is not managed stays set
        assert data['pool']['spare_projects'] == 5 and data['auth']['proxy']['header_login'] == 'X-Remote-User'
        assert data['auth']['ldap']['instructor_groups'] == [] and data['limits']['eval_interval'] == 10

    def test_every_line_of_the_example_is_kept(self):
        """Nothing is removed or reworded: a line is as it was, or the same behind a comment mark."""
        example = read(WEB_EXAMPLE)
        text, _ = render.web_main(example)
        after = text.split('\n')
        head = after.index('import = ["web.d"]')
        assert all(line.startswith('#') for line in after[:head]) and after[head + 1] == ''
        before = example.split('\n')
        assert len(after[head + 2:]) == len(before)
        for old, new in zip(before, after[head + 2:]):
            assert new in (old, '# [in web.d] ' + old, '# ' + old), (old, new)
            if new != old:
                assert old.strip() and not old.startswith('#')

    def test_a_second_pass_changes_nothing(self):
        text, _ = render.web_main(read(WEB_EXAMPLE))
        again, taken = render.web_main(text)
        assert again == text and taken == []
        agent, _ = render.agent_main(read(AGENT_EXAMPLE))
        assert render.agent_main(agent) == (agent, [])

    def test_the_example_of_the_agent(self):
        example = read(AGENT_EXAMPLE)
        text, taken = render.agent_main(example)
        data = tomllib.loads(text)
        assert sorted(taken) == ['listen', 'token'] and data['import'] == ['agent.d']
        assert owned_left(text, render.AGENT_OWNED) == []
        assert data['max_idle'] == '24h' and data['display']['enabled'] is False
        assert '# [in agent.d] listen = "127.0.0.1:8451"' in text.split('\n')

    def test_a_file_edited_by_hand(self):
        main = '''# my site
import = ["rooms/*.toml"]
listen = "0.0.0.0:8450"   # was the default
secret = "0123456789abcdef0123456789abcdef"
languages = [
    "fr",     # first
    "en",
]

[auth]
mode = "ldap"

[auth.ldap]
uri = "ldaps://old.example.net"
timeout = 5
search_filter = """(uid={login})"""

[bbb]
url = "https://bbb.example.net/bigbluebutton/"

[[hosts]]
name = "real"
url = "https://10.0.0.1:8451"
token = "0123456789abcdef0123456789abcdef"

[[hosts]]
name = "a01"
token = "change-me-to-a-long-random-string"
url = "https://10.0.0.11:8451"
'''
        text, taken = render.web_main(main)
        data = tomllib.loads(text)
        assert data == {'import': ['rooms/*.toml', 'web.d'], 'auth': {'ldap': {'timeout': 5}},
                        'bbb': {'url': 'https://bbb.example.net/bigbluebutton/'},
                        'hosts': [{'name': 'real', 'url': 'https://10.0.0.1:8451',
                                   'token': '0123456789abcdef0123456789abcdef'}]}
        assert taken == ['listen', 'secret', 'languages', 'auth.mode', 'auth.ldap.uri', 'auth.ldap.search_filter',
                         '[[hosts]] a01']
        lines = text.split('\n')
        assert '# my site' in lines and '# [in web.d] listen = "0.0.0.0:8450"   # was the default' in lines
        assert '# [in web.d]     "fr",     # first' in lines and '# [in web.d] ]' in lines
        assert '# name = "a01"' in lines and 'name = "real"' in lines

    @pytest.mark.parametrize('main, said', [
        ('auth.mode = "ldap"\n', '[auth] mode'),
        ('"secret" = "0123456789abcdef0123456789abcdef"\n', 'secret'),
        ('[auth]\nldap = { uri = "ldaps://x" }\n', '[auth.ldap] uri'),
        ('pool = { ca = "/x" }\n', '[pool] ca'),
        ('hosts = [ { name = "a01", url = "http://x", token = "change-me" } ]\n', 'example [[hosts]]'),
    ])
    def test_a_form_the_scanner_does_not_follow_is_reported(self, main, said):
        with pytest.raises(tomlout.TransformError, match='does not follow') as e:
            render.web_main(main, name='/etc/sreweb/web.toml')
        assert said in str(e.value) and '/etc/sreweb/web.toml' in str(e.value)

    def test_a_file_that_is_not_toml_is_reported(self):
        with pytest.raises(tomlout.TransformError, match='web.toml'):
            render.web_main('listen = \n')

    def test_a_key_in_a_multi_line_string_is_nobodys(self):
        main = 'welcome = """\nsecret = "not a key"\n[auth]\n"""\nsecret = "0123456789abcdef0123456789abcdef"\n'
        text, taken = render.web_main(main)
        assert taken == ['secret']
        assert tomllib.loads(text) == {'import': ['web.d'], 'welcome': 'secret = "not a key"\n[auth]\n'}


class TestImport:
    def test_added_at_the_top_with_its_note(self):
        text = tomlout.with_import('# top\nlisten = "x"\n[auth]\nmode = "ldap"\n', 'web.d', note="Line one\nLine two")
        assert text == '# Line one\n# Line two\nimport = ["web.d"]\n\n# top\nlisten = "x"\n[auth]\nmode = "ldap"\n'

    def test_an_empty_file(self):
        assert tomllib.loads(tomlout.with_import('', 'agent.d')) == {'import': ['agent.d']}

    @pytest.mark.parametrize('line, entries', [
        ('import = "secrets.toml"', ['secrets.toml', 'web.d']),
        ('import = ["a.toml", "b.toml"]  # mine', ['a.toml', 'b.toml', 'web.d']),
        ('import = [\n  "a.toml",\n]', ['a.toml', 'web.d']),
        ('import = []', ['web.d']),
    ])
    def test_added_to_the_list_of_the_file(self, line, entries):
        text = tomlout.with_import(f"# c\n{line}\nlisten = \"x\"\n", 'web.d')
        assert tomllib.loads(text) == {'import': entries, 'listen': 'x'}
        assert text.startswith('# c\nimport = ')

    @pytest.mark.parametrize('line', ['import = ["web.d"]', 'import = "web.d"', 'import = ["x", "web.d/"]'])
    def test_already_there(self, line):
        text = f"{line}\nlisten = \"x\"\n"
        assert tomlout.with_import(text, 'web.d') == text

    def test_an_import_that_is_no_list_of_paths(self):
        with pytest.raises(tomlout.TransformError, match='list of paths'):
            tomlout.with_import('import = 3\n', 'web.d')


# ---------------------------------------------------------------------------------------------
# What is written loads

SIGNINS = [A.SIGNIN_ANONYMOUS, A.SIGNIN_LDAP, A.SIGNIN_APACHE]


class TestWebConfiguration:
    @pytest.mark.parametrize('signin', SIGNINS)
    @pytest.mark.parametrize('database', [A.DB_NONE, A.DB_LOCAL, A.DB_EXISTING])
    @pytest.mark.parametrize('agent', [False, True])
    def test_it_loads(self, lay, signin, database, agent):
        answers = some_answers(signin, database, agent)
        assert A.check(answers) == []
        secrets = install(lay, answers)
        cfg = config.load_web_config(lay.web_toml)
        assert cfg.listen == ('127.0.0.1', 8450) and cfg.public_url == 'https://sre.example.net'
        assert cfg.secret == secrets.secret and cfg.admin.token == secrets.admin_token
        assert len(cfg.secret) == 64 and cfg.secret != cfg.admin.token
        assert cfg.auth.mode == {'anonymous': 'anonymous', 'ldap': 'ldap', 'apache': 'proxy'}[signin]
        assert cfg.auth.administrators == ['alice'] and cfg.languages == ['en', 'fr', 'de']
        assert [str(n) for n in cfg.trusted_proxies] == ['127.0.0.1/32', '::1/128']
        assert cfg.pool.ca == f"{lay.pool_tls}/ca.crt" and cfg.pool.client_key == f"{lay.pool_tls}/portal.key"
        assert cfg.auth.proxy.ldap_roles is (signin == A.SIGNIN_APACHE)
        assert cfg.auth.proxy.logout_url == ('/apache-logout' if signin == A.SIGNIN_APACHE else '')
        if signin == A.SIGNIN_ANONYMOUS:
            assert cfg.auth.ldap.uri == ''
        else:
            ldap = cfg.auth.ldap
            assert (ldap.uri, ldap.search_base) == ('ldaps://ldap.example.net', 'ou=people,dc=example,dc=net')
            assert (ldap.search_filter, ldap.attr_login, ldap.bind_dn_template) == ('(uid={login})', 'uid', '')
            assert ldap.bind_password == 'pa"ss\\word $1 #x'
            # the two role tests as answered, never the defaults of the portal
            assert (ldap.instructor_filter, ldap.instructor_group_filter) == ('(employeeType=teacher)', '')
        db = cfg.access_log.database
        assert db.enabled is (database != A.DB_NONE)
        if database == A.DB_LOCAL:
            assert (db.host, db.port, db.user, db.name) == ('127.0.0.1', 3306, 'sre_web', 'sre')
            assert db.password == secrets.database_password and len(db.password) == 64
        elif database == A.DB_EXISTING:
            assert (db.host, db.password) == ('db.example.net', "it's a 'password'")
        if agent:
            (host,) = cfg.hosts
            assert (host.name, host.url, host.max_projects) == ('here', 'http://127.0.0.1:8451', 12)
        else:
            assert cfg.hosts == []

    def test_the_role_tests_of_a_group(self, lay):
        answers = some_answers(A.SIGNIN_LDAP)
        answers.ldap = ldap_answers(
            uri='ldap://ldap.example.net', start_tls=True, ca_file='/root/ca.pem', bind_dn='', login_attribute='cn',
            user_filter='(objectClass=person)', instructor_filter='', attr_group='departmentNumber',
            group_search_base='ou=groups,dc=example,dc=net',
            instructor_group_filter='(&(cn=teachers)(member={dn}))',
            administrator_group_filter='(&(cn=admins)(memberUid={login}))')
        assert A.check(answers) == []
        install(lay, answers)
        ldap = config.load_web_config(lay.web_toml).auth.ldap
        assert ldap.start_tls is True and ldap.tls_ca == lay.ldap_ca and ldap.bind_dn == '' and ldap.bind_password == ''
        assert ldap.search_filter == '(&(cn={login})(objectClass=person))' and ldap.attr_login == 'cn'
        assert ldap.instructor_filter == '' and ldap.instructor_group_filter == '(&(cn=teachers)(member={dn}))'
        assert ldap.administrator_group_filter == '(&(cn=admins)(memberUid={login}))'
        assert ldap.attr_group == 'departmentNumber'

    def test_no_role_test_at_all_is_not_the_default_of_the_portal(self, lay):
        answers = some_answers(A.SIGNIN_LDAP)
        answers.ldap = ldap_answers(instructor_filter='')
        install(lay, answers)
        ldap = config.load_web_config(lay.web_toml).auth.ldap
        assert (ldap.instructor_filter, ldap.instructor_group_filter, ldap.group_search_base) == ('', '', '')

    def test_a_key_left_in_both_places_is_named_with_both_files(self, lay):
        install(lay, some_answers())
        mark = '# [in web.d] token = '
        assert read(lay.web_toml).count(mark) == 1
        write(lay.web_toml, read(lay.web_toml).replace(mark, 'token = '))      # the administrator sets it again
        with pytest.raises(config.ConfigError) as e:
            config.load_web_config(lay.web_toml)
        assert str(e.value) == f"{lay.web_file('90-secrets.toml')}: admin.token is also given in {lay.web_toml}"

    def test_the_settings_of_the_administrator_stay(self, lay):
        main = read(WEB_EXAMPLE).replace('spare_projects = 5', 'spare_projects = 9')
        main += '\n[[hosts]]\nname = "far"\nurl = "https://10.1.2.3:8451"\ntoken = "0123456789abcdef0123456789abcdef"\n'
        install(lay, some_answers(local_agent=True), main=main)
        cfg = config.load_web_config(lay.web_toml)
        assert cfg.pool.spare_projects == 9 and [h.name for h in cfg.hosts] == ['far', 'here']

    def test_no_secret_outside_the_two_files_that_hold_them(self, lay):
        answers = some_answers(A.SIGNIN_LDAP, A.DB_LOCAL, True)
        secrets = install(lay, answers)
        values = [*secrets.values(), 'a' * 64]
        assert len(values) == 5
        holders = {lay.web_file(L.SECRETS_FILE), lay.web_file(L.HOSTS_FILE)}
        texts = {lay.web_toml: read(lay.web_toml), '(answers)': A.dumps(answers)}
        texts.update((lay.web_file(n), read(lay.web_file(n))) for n in L.WEB_FILES)
        for path, text in texts.items():
            found = [v for v in values if v in text or tomlout.toml_string(v)[1:-1] in text]
            if path not in holders:
                assert found == [], path
        assert 'a' * 64 in texts[lay.web_file(L.HOSTS_FILE)]
        assert secrets.secret in texts[lay.web_file(L.SECRETS_FILE)]

    def test_the_secrets_of_a_site_are_kept(self, lay):
        answers = some_answers(A.SIGNIN_LDAP, A.DB_EXISTING)
        first = install(lay, answers)
        kept = render.Secrets.from_config(config.read_config(lay.web_toml))
        assert kept == first
        assert kept.completed(answers) == first                 # nothing made again
        assert render.Secrets().completed(answers).secret != first.secret

    def test_the_values_of_the_examples_are_no_secrets(self):
        found = render.Secrets.from_config(config.read_config(WEB_EXAMPLE))
        assert found == render.Secrets()
        data = {'secret': 'change-me-to-a-long-random-string', 'admin': {'token': 7},
                'auth': {'ldap': {'bind_password': '...'}}, 'access_log': 'x'}
        assert render.Secrets.from_config(data) == render.Secrets()

    def test_a_placeholder_is_what_the_loaders_refuse(self):
        """One rule for a secret of the example files: what this set-up takes for a value
        nobody set is what the loaders of the daemons refuse."""
        for value in ('change-me-to-a-long-random-string', 'change-me-to-another-long-random-string', 'change-me',
                      'Change-Me-now', '  change-me-later  '):
            assert A.is_placeholder(value) and config.is_example_secret(value), value
        for value in ('', '...', None, 7):                      # no secret, and no text of the examples
            assert A.is_placeholder(value) and not config.is_example_secret(value), value
        for value in (SECRET, 'x-change-me', 'please change-me'):
            assert not A.is_placeholder(value) and not config.is_example_secret(value), value

    def test_a_password_is_only_made_for_a_database_installed_here(self):
        assert render.Secrets().completed(some_answers(db_kind=A.DB_EXISTING)).database_password == ''
        assert render.Secrets().completed(some_answers(db_kind=A.DB_NONE)).database_password == ''
        assert len(render.Secrets().completed(some_answers(db_kind=A.DB_LOCAL)).database_password) == 64

    def test_the_hosts_file_keeps_the_keys_of_an_entry(self):
        hosts = [{'name': 'x10', 'url': 'https://10.0.0.10:8451', 'token': 't' * 32, 'max_projects': 30,
                  'mac': 'aa:bb:cc:dd:ee:ff', 'power': True, 'instructors_only': True, 'priority': '1:0',
                  'not a key': 1}]
        data = tomllib.loads(render.hosts_file(hosts))
        assert data == {'hosts': [{k: v for k, v in hosts[0].items() if k != 'not a key'}]}
        assert config.host_config_from_dict(data['hosts'][0], 'hosts[0]').power is True
        assert tomllib.loads(render.hosts_file([])) == {}


class TestAgentConfiguration:
    def install(self, lay, text):
        main, _ = render.agent_main(read(AGENT_EXAMPLE))
        write(lay.agent_toml, main, 0o600)
        write(lay.agent_file, text, 0o600)
        return config.load_agent_config(lay.agent_toml)

    def test_the_local_agent(self, lay):
        agent = A.LocalAgent(enabled=True, name='here', occupied_check='never')
        cfg = self.install(lay, render.local_agent_file(agent, 'b' * 64))
        assert cfg.listen == ('127.0.0.1', 8451) and cfg.token == 'b' * 64 and cfg.occupied_check == 'never'
        assert [str(n) for n in cfg.allowed_clients] == ['127.0.0.1/32', '::1/128']
        assert (cfg.tls_cert, cfg.tls_ca) == ('', '') and cfg.max_idle == 24 * 3600

    def test_a_remote_agent(self, lay):
        text = render.remote_agent_file(token='c' * 64, name='x10', tls_dir='/etc/sreweb/tls',
                                        portal_addresses=['10.0.0.1', '2001:db8::1'])
        cfg = self.install(lay, text)
        assert cfg.listen == ('0.0.0.0', 8451) and cfg.occupied_check == 'both'
        assert (cfg.tls_cert, cfg.tls_key, cfg.tls_ca) == ('/etc/sreweb/tls/x10.crt', '/etc/sreweb/tls/x10.key',
                                                            '/etc/sreweb/tls/ca.crt')
        assert [str(n) for n in cfg.allowed_clients] == ['10.0.0.1/32', '2001:db8::1/128']
        assert 'occupied_check' not in tomllib.loads(text)
        again = render.remote_agent_file(token='c' * 64, name='x10', tls_dir='/t', portal_addresses=[],
                                         occupied_check='sessions')
        assert tomllib.loads(again)['occupied_check'] == 'sessions'


# ---------------------------------------------------------------------------------------------
# The answers

class TestAnswers:
    def test_the_file_reads_back_as_it_was(self):
        answers = some_answers(A.SIGNIN_APACHE, A.DB_EXISTING, True, port=8443, languages=['de', 'en'])
        answers.certificate = A.Certificate(kind=A.CERT_FILES, cert_file='/root/site.crt', key_file='/root/site.key',
                                            names=['10.0.0.1'])
        text = A.dumps(answers)
        assert A.loads(text) == answers and text.startswith('# The answers given to')
        assert A.loads('site_name = "x.example.net"\n').mode == 'host'      # every key has a default

    @pytest.mark.parametrize('text, said', [
        ('nothing = 1\n', 'unknown key nothing'),
        ('[ldap]\nurl = "x"\n', 'ldap.: unknown key url'),
        ('port = "443"\n', 'port must be an integer'),
        ('port = true\n', 'port must be an integer'),
        ('languages = "fr"\n', 'languages must be a list of strings'),
        ('[agent]\nenabled = 1\n', 'agent.enabled must be true or false'),
        ('ldap = 3\n', 'ldap. must be a table'),
        ('site_name = 3\n', 'site_name must be a string'),
        ('version = 2\n', 'version 2'),
        ('site_name = \n', 'the file'),
    ])
    def test_a_bad_file(self, text, said):
        with pytest.raises(A.AnswersError) as e:
            A.loads(text, 'the file')
        assert said in str(e.value) and str(e.value).startswith('the file: ')

    def test_the_address_of_the_site(self):
        assert some_answers().public_url == 'https://sre.example.net'
        assert some_answers(port=8443).public_url == 'https://sre.example.net:8443'
        assert some_answers(site_name='2001:db8::1', port=8443).public_url == 'https://[2001:db8::1]:8443'
        names = some_answers(certificate=A.Certificate(names=['10.0.0.1', 'sre.example.net', 'sre'])).certificate_names
        assert names == ['sre.example.net', '10.0.0.1', 'sre']

    def test_the_proxy_follows_the_sign_in(self):
        assert [some_answers(s).proxy for s in SIGNINS] == ['nginx', 'nginx', 'apache']

    @pytest.mark.parametrize('change, said', [
        (dict(mode='vm'), 'mode must be one of'),
        (dict(site_name=''), 'name of the site'),
        (dict(site_name='https://x'), 'name of the site'),
        (dict(site_name='a b'), 'name of the site'),
        (dict(port=0), 'TCP port'),
        (dict(port=80), 'port 80'),
        (dict(signin='pam'), 'signin must be one of'),
        (dict(languages=[]), 'languages'),
        (dict(languages=['fr', 'it']), 'languages'),
        (dict(languages=['fr', 'fr']), 'languages'),
        (dict(administrators=['a b']), 'administrators'),
        (dict(certificate=A.Certificate(kind='acme')), 'certificate.kind'),
        (dict(certificate=A.Certificate(kind=A.CERT_FILES, cert_file='site.crt', key_file='/k')), 'absolute paths'),
        (dict(certificate=A.Certificate(names=['a b'])), 'other names'),
        (dict(database=A.Database(kind='sqlite')), 'database.kind'),
        (dict(database=A.Database(kind=A.DB_LOCAL, name='my-db')), 'plain identifiers'),
        (dict(database=A.Database(kind=A.DB_LOCAL, user="x'; DROP")), 'plain identifiers'),
        (dict(database=A.Database(kind=A.DB_EXISTING, host='db;x')), 'server of the database'),
        (dict(database=A.Database(kind=A.DB_LOCAL, host='10.0.0.1')), '127.0.0.1:3306'),
        (dict(agent=A.LocalAgent(enabled=True, name='')), 'name of this machine'),
        (dict(agent=A.LocalAgent(enabled=True, name='x', max_projects=0)), 'must be positive'),
        (dict(agent=A.LocalAgent(enabled=True, name='x', occupied_check='no')), 'occupied_check'),
    ])
    def test_what_cannot_be_applied(self, change, said):
        errors = A.check(some_answers(**change))
        assert len(errors) == 1 and said in errors[0], errors

    def test_a_disabled_agent_is_not_checked(self):
        assert A.check(some_answers(agent=A.LocalAgent(enabled=False, name='', max_projects=0))) == []

    @pytest.mark.parametrize('change, said', [
        (dict(uri='ldap.example.net'), 'ldaps://server'),
        (dict(uri='ldaps://'), 'ldaps://server'),
        (dict(uri='ldap://ldap.example.net'), 'in clear'),
        (dict(start_tls=True), 'StartTLS applies'),
        (dict(search_base=' '), 'base of the search of the users'),
        (dict(login_attribute='uid)(x'), 'login attribute'),
        (dict(attr_mail=''), 'e-mail'),
        (dict(attr_group='a b'), 'student group'),
        (dict(user_filter='objectClass=person'), 'filter of the users must be'),
        (dict(user_filter='(uid={login})'), 'cannot hold'),
        (dict(instructor_filter='gidNumber=2000'), 'filter of the instructors'),
        (dict(group_search_base='ou=g', instructor_group_filter='(cn=teachers)'), '{login} or {dn}'),
        (dict(instructor_group_filter='(member={dn})'), 'base of the search of the groups'),
        (dict(group_search_base='ou=g', administrator_group_filter='(cn=x)'), '{login} or {dn}'),
        (dict(bind_dn='cn=a\nb'), 'control character'),
    ])
    def test_what_a_directory_cannot_be(self, change, said):
        answers = some_answers(A.SIGNIN_LDAP)
        answers.ldap = ldap_answers(**change)
        errors = A.check(answers)
        assert len(errors) == 1 and said in errors[0], errors
        answers.signin = A.SIGNIN_ANONYMOUS             # the directory is not asked for: not checked
        assert A.check(answers) == []

    def test_what_passes_the_checks_loads(self, lay):
        """The checks of the answers are those of the loader: nothing they accept is refused there."""
        for change in (dict(uri='ldap://[2001:db8::1]:389', start_tls=True), dict(login_attribute='sAMAccountName'),
                       dict(search_base='ou=My People,dc=example,dc=net', bind_dn='cn=a "b" \\ c,dc=x'),
                       dict(user_filter='(&(objectClass=person)(!(shadowExpire=0)))')):
            answers = some_answers(A.SIGNIN_LDAP)
            answers.ldap = ldap_answers(**change)
            assert A.check(answers) == []
            install(lay, answers)
            ldap = config.load_web_config(lay.web_toml).auth.ldap
            assert (ldap.uri, ldap.search_base, ldap.bind_dn) == (answers.ldap.uri, answers.ldap.search_base,
                                                                  answers.ldap.bind_dn)


class TestAnswersOfAnExistingSite:
    def test_the_example_gives_the_defaults(self):
        """The file install.sh copies is no site: nothing of it is offered (its example.org names,
        its French first), nor of the same file with settings changed but no secret set."""
        example = config.read_config(WEB_EXAMPLE)
        assert A.answers_from_config(example) == A.Answers()
        example['auth']['mode'] = 'ldap'
        assert A.answers_from_config(example) == A.Answers()
        example['secret'] = SECRET
        assert A.answers_from_config(example).signin == 'ldap'

    def test_what_a_run_wrote_is_read_back(self, lay):
        for signin, database in ((A.SIGNIN_LDAP, A.DB_EXISTING), (A.SIGNIN_APACHE, A.DB_NONE),
                                 (A.SIGNIN_ANONYMOUS, A.DB_EXISTING)):
            answers = some_answers(signin, database, port=8443, languages=['fr', 'en'])
            if signin != A.SIGNIN_ANONYMOUS:
                answers.ldap = ldap_answers(user_filter='(objectClass=person)', attr_group='ou',
                                            group_search_base='ou=g,dc=x', instructor_filter='',
                                            instructor_group_filter='(member={dn})')
            install(lay, answers)
            found = A.answers_from_config(config.read_config(lay.web_toml))
            assert found == answers

    def test_a_site_set_up_by_hand(self):
        data = {'secret': SECRET, 'public_url': 'https://tp.example.net/', 'languages': ['de'],
                'auth': {'mode': 'ldap', 'administrators': ['bob'],
                         'ldap': {'uri': 'ldaps://dir.example.net',
                                  'bind_dn_template': 'uid={login},ou=people,dc=example,dc=net',
                                  'instructor_filter': '(gidNumber=2000)', 'tls_ca': '/etc/ssl/dir.pem'}},
                'access_log': {'database': {'host': 'localhost', 'port': 3307, 'user': 'u', 'name': 'n',
                                            'password': 'never part of the answers'}}}
        answers = A.answers_from_config(data)
        assert (answers.site_name, answers.port, answers.signin) == ('tp.example.net', 443, 'ldap')
        assert answers.languages == ['de'] and answers.administrators == ['bob']
        assert (answers.ldap.login_attribute, answers.ldap.search_base) == ('uid', 'ou=people,dc=example,dc=net')
        assert answers.ldap.ca_file == '/etc/ssl/dir.pem' and answers.ldap.instructor_filter == '(gidNumber=2000)'
        assert answers.database == A.Database(kind=A.DB_EXISTING, host='localhost', port=3307, user='u', name='n')
        assert 'never part' not in A.dumps(answers)

    @pytest.mark.parametrize('data', [{}, {'public_url': 3, 'languages': 'fr', 'auth': 'x', 'access_log': []},
                                      {'public_url': 'https://[bad', 'auth': {'ldap': 3, 'proxy': 4, 'mode': 'ldap'}},
                                      {'public_url': 'http://plain.example.net', 'languages': ['xx'],
                                       'auth': {'mode': 'proxy', 'administrators': [1]},
                                       'access_log': {'database': {'host': '', 'port': True}}}])
    def test_what_says_nothing_usable_leaves_the_defaults(self, data):
        answers = A.answers_from_config({'secret': SECRET, **data})
        expected = A.Answers(signin='ldap') if data.get('auth', {}) and data['auth'] != 'x' \
            and data['auth'].get('mode') == 'ldap' else A.Answers()
        assert answers == expected


# ---------------------------------------------------------------------------------------------
# The machine: files and commands

class TestSystem:
    def test_a_file_is_written_once(self, tmp_path):
        system = Recorder()
        path = str(tmp_path / 'd' / 'f.toml')
        assert system.mkdir(str(tmp_path / 'd'), mode=0o750, group='sre-web') is True
        assert system.mkdir(str(tmp_path / 'd'), mode=0o750, group='sre-web') is False
        assert system.write(path, 'a = 1\n', mode=0o640, group='sre-web') is True
        assert (read(path), mode_of(path), system.owners[path]) == ('a = 1\n', 0o640, ('root', 'sre-web'))
        assert system.write(path, 'a = 1\n', mode=0o640, group='sre-web') is False
        assert system.write(path, 'a = 2\n', mode=0o640, group='sre-web') is True
        assert system.write(path, 'a = 2\n', mode=0o600) is True and mode_of(path) == 0o600      # the mode alone
        assert system.changed == [str(tmp_path / 'd'), path, path, path]
        assert os.listdir(tmp_path / 'd') == ['f.toml']                 # no temporary file left
        assert system.read(path) == 'a = 2\n' and system.read(str(tmp_path / 'none')) is None

    def test_a_secret_file_is_never_readable_by_others(self, tmp_path, monkeypatch):
        """The file has its mode before it has its name."""
        seen = []
        real = os.replace
        monkeypatch.setattr(os, 'replace', lambda a, b: (seen.append(mode_of(a)), real(a, b)))
        Recorder().write(str(tmp_path / 'secret'), 'x', mode=0o600)
        assert seen == [0o600]

    def test_a_dry_run_changes_nothing_and_tells_everything(self, tmp_path):
        system = Recorder(dry_run=True)
        existing = tmp_path / 'old'
        existing.write_text('kept')
        assert system.mkdir(str(tmp_path / 'd')) is True
        assert system.write(str(tmp_path / 'd' / 'f'), 'x') is True
        assert system.remove(str(existing)) is True
        assert system.symlink('/a', str(tmp_path / 'link')) is True
        assert system.run(['systemctl', 'restart', 'sre-web']).ok
        assert system.run(['openssl', 'version'], query=True).stdout.startswith(('OpenSSL', 'LibreSSL')) \
            or not shutil.which('openssl')
        assert sorted(os.listdir(tmp_path)) == ['old'] and existing.read_text() == 'kept'
        assert system.ran('systemctl') == []
        for line in ('would make the directory', 'would write', 'would remove', 'would link',
                     'would run: systemctl restart sre-web'):
            assert line in system.said
        assert len(system.changed) == 4

    def test_a_command_that_fails(self):
        system = Recorder()
        system.answers[('apt-get',)] = Result(100, 'out\n', 'E: no such package\n')
        with pytest.raises(SetupError) as e:
            system.run(['apt-get', 'install', '-y', 'nginx', 'more'])
        assert str(e.value) == "apt-get install -y ... failed (exit status 100):\nout\nE: no such package"
        assert system.run(['apt-get', 'x'], check=False).returncode == 100
        assert System(out=io.StringIO()).run(['/nonexistent/program'], check=False).returncode == 127

    def test_what_is_typed_into_a_command_is_never_shown(self):
        system = Recorder(verbose=True)
        system.run(['mariadb'], input="ALTER USER x IDENTIFIED BY 'hunter2-secret';", env={'CERT_DAYS': '3'})
        assert '+ CERT_DAYS=3 mariadb' in system.said and 'hunter2' not in system.said
        assert system.commands == [(['mariadb'], "ALTER USER x IDENTIFIED BY 'hunter2-secret';", {'CERT_DAYS': '3'})]

    def test_the_commands_answer_in_one_language(self, monkeypatch):
        """Their output is read: it must not follow the locale of the administrator."""
        monkeypatch.setenv('LC_ALL', 'fr_FR.UTF-8')
        monkeypatch.setenv('LANGUAGE', 'fr')
        said = System(out=io.StringIO()).run(['sh', '-c', 'echo $LC_ALL $LANGUAGE'], query=True).stdout.split()
        assert said == ['C', 'C']

    def test_a_user_that_does_not_exist(self):
        with pytest.raises(SetupError, match='the user no-such-user-here does not exist'):
            System(out=io.StringIO()).uid('no-such-user-here')
        assert System(out=io.StringIO()).user_exists('no-such-user-here') is False


# ---------------------------------------------------------------------------------------------
# The certificates

def tls_script(*args, env=None, check=True):
    done = subprocess.run(['bash', os.path.join(TREE, 'scripts', 'web-tls.sh'), *args], capture_output=True,
                          text=True, env={'PATH': os.environ['PATH'], **(env or {})})
    if check:
        assert done.returncode == 0, done.stderr
    return done


def subject_of(path) -> str:
    return openssl('x509', '-in', path, '-noout', '-subject', '-nameopt', 'RFC2253').strip()


def issuer_of(path) -> str:
    return openssl('x509', '-in', path, '-noout', '-issuer', '-nameopt', 'RFC2253').strip()


@needs_openssl
class TestTlsScript:
    def test_the_days_and_the_name_of_the_ca_come_from_the_environment(self, tmp_path):
        d = str(tmp_path / 'tls')
        tls_script('init-ca', d, env={'CA_SUBJECT': 'SysResEval pool CA (sre.example.net)', 'CA_DAYS': '30'})
        tls_script('agent', d, 'a01', '10.0.0.11', 'a01.example.net', env={'CERT_DAYS': '3'})
        assert subject_of(f"{d}/ca.crt") == 'subject=CN=SysResEval pool CA (sre.example.net)'
        system = Recorder()
        assert tls.days_left(system, f"{d}/ca.crt") in (29, 30) and tls.days_left(system, f"{d}/a01.crt") in (2, 3)

    def test_the_defaults_are_those_of_before(self, tmp_path):
        d = str(tmp_path / 'tls')
        tls_script('init-ca', d)
        tls_script('portal', d)
        assert subject_of(f"{d}/ca.crt") == 'subject=CN=SysResEval web CA'
        system = Recorder()
        assert tls.days_left(system, f"{d}/ca.crt") in (3649, 3650) and tls.days_left(system, f"{d}/portal.crt") in (364, 365)

    @pytest.mark.parametrize('env, said', [({'CA_SUBJECT': 'a/b'}, 'CA_SUBJECT'), ({'CA_SUBJECT': 'a,b'}, 'CA_SUBJECT'),
                                           ({'CERT_DAYS': '0'}, 'CERT_DAYS'), ({'CERT_DAYS': '1 2'}, 'CERT_DAYS'),
                                           ({'CA_DAYS': 'ten'}, 'CA_DAYS')])
    def test_a_bad_value_of_the_environment(self, tmp_path, env, said):
        done = tls_script('init-ca', str(tmp_path / 'tls'), env=env, check=False)
        assert done.returncode == 1 and done.stderr.startswith(f"web-tls: {said}")
        assert not (tmp_path / 'tls').exists()

    def test_renew_keeps_the_key_the_names_and_the_usage(self, tmp_path):
        d = str(tmp_path / 'tls')
        tls_script('init-ca', d)
        tls_script('agent', d, 'a01', '10.0.0.11', 'a01.example.net', env={'CERT_DAYS': '3'})
        tls_script('portal', d, env={'CERT_DAYS': '3'})
        key = read(f"{d}/a01.key")

        def extensions(name):
            return openssl('x509', '-in', f"{d}/{name}.crt", '-noout', '-ext',
                           'subjectAltName,extendedKeyUsage,keyUsage,basicConstraints')
        before = {name: (extensions(name), subject_of(f"{d}/{name}.crt")) for name in ('a01', 'portal')}
        serial = openssl('x509', '-in', f"{d}/a01.crt", '-noout', '-serial')
        done = tls_script('renew', d, 'a01', env={'CERT_DAYS': '825'})
        assert done.stdout == f"web-tls: {d}/a01.crt renewed (825 days)\n" and done.stderr == ''
        tls_script('renew', d, 'portal', env={'CERT_DAYS': '825'})
        system = Recorder()
        for name in ('a01', 'portal'):
            assert (extensions(name), subject_of(f"{d}/{name}.crt")) == before[name]
            assert tls.days_left(system, f"{d}/{name}.crt") in (824, 825)
            assert tls.signed_by(system, f"{d}/{name}.crt", f"{d}/ca.crt")
            assert tls.key_matches(system, f"{d}/{name}.crt", f"{d}/{name}.key")
        assert 'Web Client Authentication' in before['portal'][0] and 'IP Address:10.0.0.11' in before['a01'][0]
        assert read(f"{d}/a01.key") == key and openssl('x509', '-in', f"{d}/a01.crt", '-noout', '-serial') != serial
        assert mode_of(f"{d}/a01.crt") == 0o644 and not os.path.exists(f"{d}/a01.crt.new")

    def test_what_renew_refuses(self, tmp_path):
        d = str(tmp_path / 'tls')
        assert 'no CA in' in tls_script('renew', d, 'a01', check=False).stderr
        tls_script('init-ca', d)
        assert 'the CA is not renewed' in tls_script('renew', d, 'ca', check=False).stderr
        assert 'to renew' in tls_script('renew', d, 'a01', check=False).stderr
        tls_script('agent', d, 'a01', '10.0.0.11')
        other = str(tmp_path / 'other')
        tls_script('init-ca', other)
        tls_script('agent', other, 'a01', '10.0.0.11')
        shutil.copy(f"{other}/a01.key", f"{d}/a01.key")          # a key that is not the certificate's
        certificate = read(f"{d}/a01.crt")
        done = tls_script('renew', d, 'a01', check=False)
        assert done.returncode == 1 and 'left as it was' in done.stderr
        assert read(f"{d}/a01.crt") == certificate and not os.path.exists(f"{d}/a01.crt.new")
        assert tls_script('renew', d, check=False).returncode == 1


@needs_openssl
class TestCertificates:
    def test_the_pool(self, lay):
        system = Recorder()
        assert tls.ensure_pool(system, lay, 'sre.example.net') is True
        d = lay.pool_tls
        assert sorted(os.listdir(d)) == ['ca.crt', 'ca.key', 'ca.srl', 'portal.crt', 'portal.key']
        assert subject_of(f"{d}/ca.crt") == 'subject=CN=SysResEval pool CA (sre.example.net)'
        assert (mode_of(d), system.owners[d]) == (0o750, ('root', 'sre-web'))
        assert (mode_of(f"{d}/ca.key"), mode_of(f"{d}/ca.crt")) == (0o600, 0o644)
        assert (mode_of(f"{d}/portal.key"), system.owners[f"{d}/portal.key"]) == (0o640, ('root', 'sre-web'))
        assert tls.signed_by(system, f"{d}/portal.crt", f"{d}/ca.crt")
        assert tls.days_left(system, f"{d}/portal.crt") in (824, 825)
        assert tls.has_pool_ca(system, lay)
        before = {name: read(f"{d}/{name}") for name in os.listdir(d)}
        again = Recorder()
        assert tls.ensure_pool(again, lay, 'sre.example.net') is False
        assert again.ran('bash') == [] and {name: read(f"{d}/{name}") for name in os.listdir(d)} == before

    def test_a_pool_whose_ca_lives_elsewhere(self, lay, tmp_path):
        """The files scripts/make-web-hosts.sh gives the portal: no CA key on this machine."""
        elsewhere = str(tmp_path / 'elsewhere')
        tls_script('init-ca', elsewhere)
        tls_script('portal', elsewhere)
        os.makedirs(lay.pool_tls)
        for name in ('ca.crt', 'portal.crt', 'portal.key'):
            shutil.copy(f"{elsewhere}/{name}", lay.pool_tls)
        system = Recorder()
        assert tls.ensure_pool(system, lay, 'sre.example.net') is False and system.ran('bash') == []
        assert not tls.has_pool_ca(system, lay)
        with pytest.raises(SetupError, match='made elsewhere'):
            tls.agent_certificate(system, lay, 'x10', ['10.0.0.10'])

    @pytest.mark.parametrize('present, said', [(['ca.crt'], 'without its key'), (['portal.key'], 'without the other'),
                                               (['ca.key'], 'no ca.crt'), (['portal.key', 'portal.crt'], 'no ca.crt')])
    def test_a_pool_directory_that_cannot_be_completed(self, lay, tmp_path, present, said):
        elsewhere = str(tmp_path / 'elsewhere')
        tls_script('init-ca', elsewhere)
        tls_script('portal', elsewhere)
        os.makedirs(lay.pool_tls)
        for name in present:
            shutil.copy(f"{elsewhere}/{name}", lay.pool_tls)
        with pytest.raises(SetupError, match=said):
            tls.ensure_pool(Recorder(), lay, 'sre.example.net')
        assert sorted(os.listdir(lay.pool_tls)) == sorted(present)

    def test_the_site_with_a_private_ca(self, lay):
        answers = some_answers(certificate=A.Certificate(names=['10.0.0.1', 'sre']))
        system = Recorder()
        assert tls.ensure_site(system, lay, answers) is True
        d = lay.site_tls
        key, crt = tls.site_paths(lay)
        assert (key, crt) == (f"{d}/site.key", f"{d}/site.crt")
        assert subject_of(f"{d}/ca.crt") == 'subject=CN=SysResEval site CA (sre.example.net)'
        assert issuer_of(crt) == 'issuer=CN=SysResEval site CA (sre.example.net)'
        assert tls.names_missing(system, crt, ['sre.example.net', '10.0.0.1', 'sre', 'other.example.net', '10.0.0.2']) \
            == ['other.example.net', '10.0.0.2']
        assert 'TLS Web Server Authentication' in openssl('x509', '-in', crt, '-noout', '-ext', 'extendedKeyUsage')
        assert tls.days_left(system, crt) in (824, 825)
        assert (mode_of(d), mode_of(key), mode_of(f"{d}/ca.key"), mode_of(crt)) == (0o700, 0o600, 0o600, 0o644)
        # the CA certificate, and nothing else, where the port 80 server gives it
        assert os.listdir(lay.www) == ['sre-ca.crt'] and read(tls.ca_download(lay)) == read(f"{d}/ca.crt")
        assert mode_of(tls.ca_download(lay)) == 0o644 and mode_of(lay.www) == 0o755
        certificate = read(crt)
        again = Recorder()
        assert tls.ensure_site(again, lay, answers) is False and again.ran('bash') == [] and read(crt) == certificate

    def test_a_new_name_makes_a_new_certificate_of_the_same_ca(self, lay):
        answers = some_answers()
        tls.ensure_site(Recorder(), lay, answers)
        ca, certificate = read(tls.site_ca(lay)), read(tls.site_paths(lay)[1])
        answers.certificate.names = ['tp.example.net']
        system = Recorder()
        assert tls.ensure_site(system, lay, answers) is True
        assert read(tls.site_ca(lay)) == ca and read(tls.site_paths(lay)[1]) != certificate
        assert tls.names_missing(system, tls.site_paths(lay)[1], ['sre.example.net', 'tp.example.net']) == []
        assert tls.signed_by(system, tls.site_paths(lay)[1], tls.site_ca(lay))
        answers.certificate.names = []                    # a name less: the certificate still fits
        assert tls.ensure_site(Recorder(), lay, answers) is False

    def test_the_files_of_the_administrator(self, lay, tmp_path):
        given = str(tmp_path / 'given')
        tls_script('init-ca', given)
        tls_script('agent', given, 'site', 'sre.example.net', '*.tp.example.net')
        answers = some_answers(certificate=A.Certificate(kind=A.CERT_FILES, cert_file=f"{given}/site.crt",
                                                         key_file=f"{given}/site.key"))
        tls.ensure_site(Recorder(), lay, some_answers())             # the site had a private CA before
        assert os.path.exists(tls.ca_download(lay))
        system = Recorder()
        assert tls.ensure_site(system, lay, answers) is True
        key, crt = tls.site_paths(lay)
        assert read(crt) == read(f"{given}/site.crt") and read(key) == read(f"{given}/site.key")
        assert (mode_of(key), mode_of(crt)) == (0o600, 0o644) and 'WARNING' not in system.said
        assert not os.path.exists(tls.ca_download(lay))              # no CA of ours to offer any more
        assert tls.ensure_site(Recorder(), lay, answers) is False
        # a name the certificate is not for: said, not refused (the administrator may know better)
        answers.site_name = 'elsewhere.example.net'
        system = Recorder()
        tls.ensure_site(system, lay, answers)
        assert 'is not a certificate for elsewhere.example.net' in system.said
        answers.site_name = 'a.tp.example.net'
        system = Recorder()
        tls.ensure_site(system, lay, answers)
        assert 'WARNING' not in system.said
        # and back to a private CA: the certificate of the administrator is not kept under it
        assert tls.ensure_site(Recorder(), lay, some_answers()) is True
        assert tls.signed_by(Recorder(), crt, tls.site_ca(lay)) and os.path.exists(tls.ca_download(lay))

    def test_files_that_cannot_be_used(self, lay, tmp_path):
        given = str(tmp_path / 'given')
        tls_script('init-ca', given)
        tls_script('agent', given, 'site', 'sre.example.net')
        tls_script('agent', given, 'other', 'sre.example.net')
        (tmp_path / 'given' / 'text').write_text('not a certificate\n')

        def refused(cert, key):
            answers = some_answers(certificate=A.Certificate(kind=A.CERT_FILES, cert_file=f"{given}/{cert}",
                                                             key_file=f"{given}/{key}"))
            with pytest.raises(SetupError) as e:
                tls.ensure_site(Recorder(), lay, answers)
            assert not os.path.exists(tls.site_paths(lay)[1])
            return str(e.value)
        assert refused('none.crt', 'site.key') == f"{given}/none.crt: no such certificate file"
        assert refused('site.crt', 'none.key') == f"{given}/none.key: no such key file"
        assert refused('text', 'site.key') == f"{given}/text is not a certificate in PEM form"
        assert 'is not the key of' in refused('site.crt', 'other.key')
        assert 'is not the key of' in refused('site.crt', 'text')

    def test_a_dry_run_makes_no_certificate(self, lay):
        system = Recorder(dry_run=True)
        assert tls.ensure_pool(system, lay, 'sre.example.net') is True
        assert tls.ensure_site(system, lay, some_answers()) is True
        assert not os.path.exists(lay.root)
        assert system.said.count('would run: bash') == 4 and system.ran('bash') == []

    def test_renew(self, lay):
        system = Recorder()
        tls.ensure_pool(system, lay, 'sre.example.net')
        key, certificate = read(f"{lay.pool_tls}/portal.key"), read(f"{lay.pool_tls}/portal.crt")
        tls.renew(system, lay, lay.pool_tls, 'portal')
        assert read(f"{lay.pool_tls}/portal.key") == key and read(f"{lay.pool_tls}/portal.crt") != certificate
        assert system.commands[-1][2] == {'CERT_DAYS': '825'}

    def test_the_certificate_of_a_remote_agent(self, lay):
        system = Recorder()
        tls.ensure_pool(system, lay, 'sre.example.net')
        before = sorted(os.listdir(lay.pool_tls))
        key, crt, ca = tls.agent_certificate(system, lay, 'x10', ['10.0.0.10', 'x10.example.net'])
        assert sorted(os.listdir(lay.pool_tls)) == before           # the key of the agent is not kept here
        assert ca == open(f"{lay.pool_tls}/ca.crt", 'rb').read() and key.startswith(b'-----BEGIN')
        work = lay.path('/work')
        os.makedirs(work)
        for name, data in (('x10.key', key), ('x10.crt', crt), ('ca.crt', ca)):
            with open(f"{work}/{name}", 'wb') as f:
                f.write(data)
        assert tls.key_matches(system, f"{work}/x10.crt", f"{work}/x10.key")
        assert tls.signed_by(system, f"{work}/x10.crt", f"{work}/ca.crt")
        assert tls.names_missing(system, f"{work}/x10.crt", ['10.0.0.10', 'x10.example.net', 'x11']) == ['x11']
        other, _, _ = tls.agent_certificate(system, lay, 'x10', ['10.0.0.10'])
        assert other != key                                          # a new key each time

    def test_the_days_left(self, lay):
        system = Recorder()
        tls.ensure_pool(system, lay, 'sre.example.net')
        tls.ensure_site(system, lay, some_answers())
        found = {e.what: e for e in tls.expiries(system, lay)}
        assert sorted(found) == ['the CA of the pool', 'the CA of the site', 'the certificate of the site',
                                 'the client certificate of the portal']
        assert all(not e.soon for e in found.values()) and found['the CA of the pool'].days in (3649, 3650)
        end = tls.ends_at(system, tls.site_paths(lay)[1])
        assert tls.days_left(system, tls.site_paths(lay)[1], now=end - 29.5 * 86400) == 29
        assert tls.Expiry('x', 'p', 29).soon and not tls.Expiry('x', 'p', 30).soon
        assert tls.days_left(system, tls.site_paths(lay)[1], now=end + 1) == -1
        assert abs(end - time.time() - 825 * 86400) < 120
        assert tls.expiries(system, L.Layout(tree=TREE, root=lay.root + '-empty')) == []


# ---------------------------------------------------------------------------------------------
# The proxies, the unit, the Compose stack, the database

def template(name) -> str:
    return read(os.path.join(TREE, 'scripts', 'etc', 'web-setup', name))


def directives(text) -> list:
    """The lines of a configuration file that are no comment, without their indentation."""
    return [line.strip() for line in text.split('\n') if line.strip() and not line.strip().startswith('#')]


class TestFill:
    def test_holders(self):
        text = render.fill("a @ONE@ b @TWO@\n    @BLOCK@\n  @NONE@\nend @ONE@\n",
                           {'ONE': '1', 'TWO': 'x y', 'BLOCK': 'first\n\n  second', 'NONE': ''})
        assert text == "a 1 b x y\n    first\n\n      second\nend 1\n"

    def test_what_is_not_a_holder_stays(self):
        text = "root@localhost $http_host @lower@ 50%@ @ONE"
        assert render.fill(text, {}) == text

    def test_the_templates_and_the_values_are_kept_in_step(self):
        with pytest.raises(render.RenderError, match='x.in: no value for @TWO@'):
            render.fill("@ONE@ @TWO@", {'ONE': '1'}, 'x.in')
        with pytest.raises(render.RenderError, match='x.in: no holder @TWO@'):
            render.fill("@ONE@", {'ONE': '1', 'TWO': '2'}, 'x.in')

    @pytest.mark.parametrize('quote', [render.apache_quote, render.json_string, render.sql_string])
    def test_a_control_character_is_refused_everywhere(self, quote):
        for bad in ('a\nb', 'a\x00b', 'a\rb', 'a\x7fb', 'a\tb'):
            with pytest.raises(render.RenderError, match='control character'):
                quote(bad)

    def test_quoting(self):
        assert render.apache_quote('cn=a "b" \\ c $x') == '"cn=a \\"b\\" \\\\ c $x"'
        assert render.sql_string("it's a \\ test") == "'it\\'s a \\\\ test'"
        assert render.json_string('a "b" é') == '"a \\"b\\" é"'


class TestNginx:
    def site(self, lay, **options):
        answers = some_answers(port=8443, certificate=A.Certificate(names=['10.0.0.1']))
        return render.nginx_site(answers, lay, template('nginx.conf.in'), **options)

    def test_the_site(self, lay):
        lines = directives(self.site(lay))
        assert lines.count('server_name sre.example.net 10.0.0.1;') == 2
        for line in ('listen 80;', 'listen [::]:80;', 'listen 8443 ssl;', 'listen [::]:8443 ssl;', 'http2 on;',
                     'return 301 https://sre.example.net:8443$request_uri;', 'location = /sre-ca.crt {',
                     f"root {lay.www};", f"ssl_certificate     {lay.site_tls}/site.crt;",
                     f"ssl_certificate_key {lay.site_tls}/site.key;", 'proxy_pass http://127.0.0.1:8450;'):
            assert lines.count(line) == 1, line
        assert not [line for line in lines if '@' in line]

    def test_an_older_nginx_and_a_machine_without_ipv6(self, lay):
        lines = directives(self.site(lay, http2_directive=False, ipv6=False))
        assert 'listen 8443 ssl http2;' in lines and 'http2 on;' not in lines
        assert not [line for line in lines if '[::]' in line] and 'listen 80;' in lines

    def test_no_ca_to_offer_with_the_files_of_the_administrator(self, lay):
        answers = some_answers(certificate=A.Certificate(kind=A.CERT_FILES, cert_file='/c', key_file='/k'))
        text = render.nginx_site(answers, lay, template('nginx.conf.in'))
        assert 'sre-ca.crt' not in text and 'listen 443 ssl;' in directives(text)
        assert 'return 301 https://sre.example.net$request_uri;' in directives(text)

    def test_in_step_with_the_example_of_the_documentation(self, lay):
        """What the portal needs of a reverse proxy is in the example: the generated site has it all."""
        example = directives(read(os.path.join(TREE, 'scripts', 'etc', 'sre-web-nginx.conf')))
        wanted = [line for line in example if line.startswith(('proxy_', 'default upgrade', "''"))]
        assert len(wanted) == 11 and 'proxy_set_header Host $http_host;' in wanted
        generated = directives(self.site(lay))
        for line in wanted:
            line = line.replace('$connection_upgrade', '$sre_web_connection_upgrade')
            assert generated.count(line) == 1, line
        # a map of its own name: a site that already has the usual one must still load
        assert 'map $http_upgrade $sre_web_connection_upgrade {' in generated


class TestApache:
    def site(self, lay, **changes):
        answers = some_answers(A.SIGNIN_APACHE, port=changes.pop('port', 443))
        answers.ldap = ldap_answers(**changes)
        assert A.check(answers) == []
        return render.apache_site(answers, lay, template('apache-site.conf.in'))

    def test_the_site(self, lay):
        lines = directives(self.site(lay))
        url = '"ldaps://ldap.example.net/ou=people,dc=example,dc=net?uid,cn,mail?sub?(objectClass=*)"'
        for line in (f"AuthLDAPURL {url}", 'AuthLDAPBindDN "cn=sre,ou=services,dc=example,dc=net"',
                     f"AuthLDAPBindPassword \"exec:/bin/cat {lay.apache_secrets}/ldap-bind-password\"",
                     'AuthLDAPRemoteUserAttribute uid', f"LDAPTrustedGlobalCert CA_BASE64 \"{lay.apache_secrets}/ldap-ca.pem\"",
                     '<VirtualHost *:443>', '<VirtualHost *:80>', f"SSLCertificateFile    {lay.site_tls}/site.crt",
                     'RedirectMatch permanent "^/(?!sre-ca\\.crt$)(.*)$" "https://sre.example.net/$1"',
                     f"Alias \"/sre-ca.crt\" \"{lay.www}/sre-ca.crt\"",
                     'ProxyPass        "/" "http://127.0.0.1:8450/" upgrade=websocket timeout=3600'):
            assert lines.count(line) == 1, line
        assert lines.count('ServerName sre.example.net') == 2 and not [x for x in lines if x.startswith('Listen')]
        assert not [line for line in lines if '@' in line and 'ServerAdmin' not in line]

    def test_the_password_is_not_in_the_file(self, lay):
        text = self.site(lay)
        assert 'AuthLDAPBindPassword "exec:' in text and text.count('AuthLDAPBindPassword') == 1

    def test_the_directory_as_answered(self, lay):
        lines = directives(self.site(lay, uri='ldap://[2001:db8::1]:3389', start_tls=True, bind_dn='',
                                     search_base='ou=My People,o=A?B#C%,dc=x', login_attribute='sAMAccountName',
                                     attr_fullname='displayName', attr_mail='userPrincipalName',
                                     user_filter='(&(objectClass=person)(!(cn=a b)))', port=8443))
        url = ('"ldap://[2001:db8::1]:3389/ou=My%20People,o=A%3FB%23C%25,dc=x?sAMAccountName,displayName,'
               'userPrincipalName?sub?(&(objectClass=person)(!(cn=a%20b)))" STARTTLS')
        assert f"AuthLDAPURL {url}" in lines and 'Listen 8443' in lines and '<VirtualHost *:8443>' in lines
        assert not [line for line in lines if line.startswith('AuthLDAPBind')]            # an anonymous search
        assert 'AuthLDAPRemoteUserAttribute sAMAccountName' in lines
        assert 'RequestHeader set X-Remote-Name "%{AUTHENTICATE_DISPLAYNAME}e" env=AUTHENTICATE_DISPLAYNAME' in lines
        assert 'RequestHeader set X-Remote-Email "%{AUTHENTICATE_USERPRINCIPALNAME}e" ' \
               'env=AUTHENTICATE_USERPRINCIPALNAME' in lines

    def test_an_attribute_apache_could_not_read_back_is_refused_by_the_answers(self):
        answers = some_answers(A.SIGNIN_APACHE)
        answers.ldap = ldap_answers(attr_fullname='cn;lang-fr')
        assert A.check(answers) == ["with the Apache sign-in, ldap.attr_fullname must be made of letters and digits only"]
        answers.signin = A.SIGNIN_LDAP                         # the portal itself reads any attribute
        assert A.check(answers) == []

    def test_a_dn_cannot_leave_its_quotes(self, lay):
        answers = some_answers(A.SIGNIN_APACHE)
        answers.ldap = ldap_answers(bind_dn='cn=x"\nRequire all granted')
        assert A.check(answers) != []                          # the answers refuse the line break ...
        with pytest.raises(render.RenderError, match='control character'):
            render.apache_site(answers, lay, template('apache-site.conf.in'))     # ... and so does the writer
        answers.ldap = ldap_answers(bind_dn='cn=x" Require all granted', search_base='dc=x"</Location>')
        lines = directives(render.apache_site(answers, lay, template('apache-site.conf.in')))
        assert 'AuthLDAPBindDN "cn=x\\" Require all granted"' in lines
        assert [x for x in lines if x.startswith('AuthLDAPURL')] == [
            'AuthLDAPURL "ldaps://ldap.example.net/dc=x%22%3C%2FLocation%3E?uid,cn,mail?sub?(objectClass=*)"']

    def test_every_identity_header_of_the_example_is_handled(self, lay):
        """A header the portal reads and Apache leaves as the browser sent it would be a forged identity:
        each X-Remote-* header of the example is set or removed here, and the password never passes."""
        example = directives(read(os.path.join(TREE, 'scripts', 'etc', 'sre-web-apache.conf')))
        headers = sorted({line.split()[2] for line in example if line.startswith('RequestHeader') and 'X-Remote-' in line})
        assert headers == ['X-Remote-Email', 'X-Remote-Gid', 'X-Remote-Group', 'X-Remote-Groups', 'X-Remote-Name',
                           'X-Remote-User']
        generated = directives(self.site(lay))
        for header in headers:
            first = next(line for line in generated if line.startswith('RequestHeader') and line.split()[2] == header)
            assert first in (f"RequestHeader unset {header}", 'RequestHeader set X-Remote-User "expr=%{REMOTE_USER}"')
        for header in ('X-Remote-Groups', 'X-Remote-Gid', 'X-Remote-Group'):       # the roles are the portal's
            assert [line for line in generated if header + ' ' in line + ' '] == [f"RequestHeader unset {header}"]
        assert 'RequestHeader unset Authorization' in generated
        for line in ('ProxyPreserveHost On', 'ProxyPassReverse "/" "http://127.0.0.1:8450/"',
                     'ProxyPass "/apache-logout" !', 'AuthUserFile /dev/null', 'Require valid-user'):
            assert line in example and line in generated, line
        assert config.load_web_config  # (the names of the headers are the defaults of [auth.proxy])
        proxy = config.ProxyAuthConfig()
        assert (proxy.header_login, proxy.header_fullname, proxy.header_email, proxy.header_groups) == \
            ('X-Remote-User', 'X-Remote-Name', 'X-Remote-Email', 'X-Remote-Groups')

    def test_the_configuration_of_the_image(self, lay):
        answers = some_answers(A.SIGNIN_APACHE, port=8443)
        text = render.httpd_conf(answers, template('httpd.conf.in'), '/etc/sreweb/compose/apache/apache-site.conf')
        lines = directives(text)
        assert 'Listen 80' in lines and 'Listen 8443' in lines and lines[-1] == 'Include /etc/sreweb/compose/apache/apache-site.conf'
        loaded = {line.split()[1].removesuffix('_module') for line in lines if line.startswith('LoadModule')}
        assert set(render.APACHE_MODULES) <= loaded
        assert {'authn_file', 'auth_basic', 'authz_user', 'alias', 'ldap', 'socache_shmcb', 'mpm_event', 'unixd'} <= loaded
        site = render.apache_site(answers, lay, template('apache-site.conf.in'), listen=False)
        assert not [x for x in directives(site) if x.startswith('Listen')]


class TestUnit:
    def test_the_unit_names_the_checkout(self):
        example = read(os.path.join(TREE, 'scripts', 'etc', 'sre-web.service'))
        unit = render.unit_file(example, L.Layout(tree='/srv/sysreseval'))
        assert 'ExecStart=/srv/sysreseval/sbin/sre-web' in unit.split('\n') and '/opt/sre' not in unit

    @pytest.mark.parametrize('tree, hidden', [('/opt/sre', ''), ('/srv/sre', ''), ('/homework/sre', ''),
                                              ('/var/tmpfiles/sre', ''), ('/var/tmp/sre', 'tmp'), ('/tmp/x/sre', 'tmp'),
                                              ('/home/admin/sre', 'home'), ('/run/user/0/sre', 'home'),
                                              ('/root/sre', ''), ('/root', '')])       # (refused before: see below)
    def test_a_checkout_the_unit_would_not_see(self, tree, hidden):
        """ProtectHome=yes hides the home directories, PrivateTmp=yes replaces /tmp and /var/tmp."""
        example = read(os.path.join(TREE, 'scripts', 'etc', 'sre-web.service'))
        assert 'ProtectHome=yes' in example and 'PrivateTmp=yes' in example
        text = render.unit_dropin(some_answers(), L.Layout(tree=tree))
        if hidden == 'home':
            assert text.split('\n')[1:] == ['[Service]', 'ProtectHome=tmpfs', f"BindReadOnlyPaths={tree}", '']
        elif hidden == 'tmp':
            assert text.split('\n')[1:] == ['[Service]', f"BindReadOnlyPaths={tree}", '']
        else:
            assert text == ''

    def test_after_the_database_of_the_machine(self):
        lay = L.Layout(tree='/opt/sre')
        assert 'After=mariadb.service' in render.unit_dropin(some_answers(db_kind=A.DB_LOCAL), lay).split('\n')
        assert render.unit_dropin(some_answers(db_kind=A.DB_EXISTING), lay) == ''
        assert render.unit_dropin(some_answers(db_kind=A.DB_LOCAL, mode=A.MODE_COMPOSE), lay) == ''


class TestCompose:
    def compose(self, lay, **options):
        text = render.compose_file(some_answers(**options), lay, template('docker-compose.yml.in'),
                                   uid=120, gid=130, timezone='Europe/Paris')
        yaml = pytest.importorskip('yaml')
        return yaml.safe_load(text), text

    def test_the_stack(self, lay):
        data, text = self.compose(lay, db_kind=A.DB_LOCAL, mode=A.MODE_COMPOSE)
        assert data['name'] == 'sreweb' and sorted(data['services']) == ['mariadb', 'portal', 'proxy']
        assert all(s['network_mode'] == 'host' and s['restart'] == 'unless-stopped' for s in data['services'].values())
        portal = data['services']['portal']
        assert portal['user'] == '120:130'
        assert portal['environment'] == {'TZ': 'Europe/Paris', 'USER': 'sre-web', 'LOGNAME': 'sre-web'}
        assert portal['command'] == ['python3', '-W', 'ignore', '/opt/sre/src/sre_web.py', '--config', lay.web_toml]
        assert portal['volumes'] == [f"{TREE}:/opt/sre:ro", f"{lay.etc}:{lay.etc}:ro", f"{lay.state}:{lay.state}",
                                     f"{lay.logs}:{lay.logs}"]
        assert portal['build'] == {'context': lay.compose, 'dockerfile': 'Dockerfile.portal'}
        proxy = data['services']['proxy']
        assert proxy['image'] == 'nginx:stable' and 'command' not in proxy
        assert proxy['volumes'] == [f"{lay.compose}/nginx:/etc/nginx/conf.d:ro", f"{lay.site_tls}:{lay.site_tls}:ro",
                                    f"{lay.www}:{lay.www}:ro"]
        db = data['services']['mariadb']
        assert db['image'] == 'mariadb:11.8' and db['command'] == ['--bind-address=127.0.0.1', '--port=3306']
        assert db['environment'] == {'MARIADB_ROOT_PASSWORD_FILE': f"{lay.compose}/secrets/mariadb-root-password"}
        assert db['volumes'] == [f"{lay.database_data}:/var/lib/mysql", f"{lay.compose}/secrets:{lay.compose}/secrets:ro"]
        # directories, never single files nor named volumes; nothing `sre wipe` would take for a lab
        assert 'volumes' not in data and 'kathara' not in text
        for service in data['services'].values():
            for mount in service['volumes']:
                host = mount.split(':')[0]
                # the name of the tree itself may hold a dot (sysreseval-0.25.1 in the package build)
                assert host.startswith('/') and (host == TREE or os.path.splitext(host)[1] == '')

    def test_apache_and_no_database(self, lay):
        data, _ = self.compose(lay, signin=A.SIGNIN_APACHE, mode=A.MODE_COMPOSE)
        assert sorted(data['services']) == ['portal', 'proxy']
        proxy = data['services']['proxy']
        assert proxy['image'] == 'httpd:2.4'
        assert proxy['command'] == ['httpd-foreground', '-f', f"{lay.compose}/apache/httpd.conf"]
        assert proxy['volumes'][:2] == [f"{lay.compose}/apache:{lay.compose}/apache:ro",
                                        f"{lay.apache_secrets}:{lay.apache_secrets}:ro"]

    def test_the_image_has_the_modules_the_debian_package_names(self):
        """debian/control is where the dependencies of the portal are kept: the image follows it."""
        control = read(os.path.join(TREE, 'debian', 'control'))
        stanza = next(s for s in control.split('\n\n') if s.startswith('Package: sysreseval-web\n'))
        import re
        wanted = set(re.findall(r'python3-[a-z0-9-]+', stanza))
        assert wanted == {'python3-aiohttp', 'python3-aiohttp-jinja2', 'python3-yarl', 'python3-jinja2',
                          'python3-ldap3', 'python3-pymysql', 'python3-zstandard', 'python3-msgpack'}
        dockerfile = read(os.path.join(TREE, 'scripts', 'etc', 'web-setup', 'Dockerfile.portal'))
        installed = set(dockerfile.split('--no-install-recommends')[1].split('&&')[0].replace('\\', ' ').split())
        assert wanted <= installed and {'python3', 'ca-certificates', 'tzdata'} <= installed
        assert 'rm -rf /var/lib/apt/lists/*' in dockerfile and dockerfile.count('FROM ') == 1


class TestDatabaseSql:
    def test_the_statements(self):
        sql = render.database_sql(A.Database(kind=A.DB_LOCAL), 'f00d' * 16)
        lines = sql.strip().split('\n')
        assert lines[0] == "CREATE DATABASE IF NOT EXISTS `sre` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
        assert len(lines) == 7 and all(line.endswith(';') for line in lines)
        for host in ('localhost', '127.0.0.1'):
            assert f"CREATE USER IF NOT EXISTS 'sre_web'@'{host}' IDENTIFIED BY '{'f00d' * 16}';" in lines
            assert f"ALTER USER 'sre_web'@'{host}' IDENTIFIED BY '{'f00d' * 16}';" in lines
            assert f"GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, ALTER ON `sre`.* TO 'sre_web'@'{host}';" in lines
        assert 'ALL' not in sql and 'DROP' not in sql

    def test_a_password_with_quotes(self):
        sql = render.database_sql(A.Database(kind=A.DB_LOCAL), "a'b\\c")
        assert "IDENTIFIED BY 'a\\'b\\\\c';" in sql

    @pytest.mark.parametrize('change', [dict(name='a`b'), dict(user="x'@'%"), dict(name=''), dict(user='a b')])
    def test_names_that_are_no_identifiers(self, change):
        with pytest.raises(render.RenderError, match='plain identifiers'):
            render.database_sql(A.Database(kind=A.DB_LOCAL, **change), 'x')


# ---------------------------------------------------------------------------------------------
# The run: from the answers to a site that answers

ROOT_DIRECTORIES = ('etc/nginx/sites-available', 'etc/nginx/sites-enabled', 'etc/apache2/sites-available',
                    'etc/apache2/sites-enabled', 'etc/apache2/mods-enabled', 'etc/systemd/system', 'etc/ssl/certs')


def make_tree(directory, venv=True, static=True) -> str:
    """A checkout as the installer reads one: the examples, the templates and the certificate
    script of this tree, and empty files where it only looks whether they exist."""
    tree = os.path.join(str(directory), 'tree')
    shutil.copytree(os.path.join(TREE, 'scripts', 'etc'), os.path.join(tree, 'scripts', 'etc'))
    shutil.copy(os.path.join(TREE, 'scripts', 'web-tls.sh'), os.path.join(tree, 'scripts', 'web-tls.sh'))
    names = ['src/sre_web_setup.py', 'src/sre_web.py', 'sbin/sre-web']
    names += ['venv/bin/python3'] if venv else []
    names += list(hostmode.STATIC_FILES) if static else []
    for name in names:
        write(os.path.join(tree, name), '', 0o644)
    return tree


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A machine for a run: a checkout and a root of its own, laid out as Debian's."""
    root = tmp_path / 'root'
    for directory in ROOT_DIRECTORIES:
        os.makedirs(root / directory)
    write(str(root / 'etc/ssl/certs/ca-certificates.crt'), 'the CAs of the system\n', 0o644)
    # the temporary directory of the tests is nobody else's: not what this checks
    monkeypatch.setattr(hostmode, 'unreadable_checkout', lambda system, lay, above=True: '')
    return L.Layout(tree=make_tree(tmp_path), root=str(root))


def healthy(system, lay, answers):
    """The services answer as those of a site that works."""
    public = answers.public_url
    system.web.update({
        f"http://{L.PORTAL_LISTEN}/login": Answer(200),
        public + '/': Answer(401 if answers.signin == A.SIGNIN_APACHE else 302),
        f"http://{answers.url_host}/": Answer(301, {'location': public + '/'}),
        f"http://{answers.url_host}/sre-ca.crt": lambda url, headers: Answer(200, {}, open(tls.site_ca(lay), 'rb').read()),
        f"{L.LOCAL_AGENT_URL}/v1/status": Answer(200),
        # (with the Apache sign-in: the portal is told the login Apache accepted)
        public + '/api/me': lambda url, headers: Answer(200, {}, json.dumps({'identity': {'login': base64.b64decode(
            headers['Authorization'].split()[1]).decode().split(':')[0]}}).encode()),
        f"http://{L.PORTAL_LISTEN}/api/pool": lambda url, headers: Answer(200, {}, json.dumps(
            [{'name': host['name'], 'reachable': True} for host in apply.existing_hosts(system, lay)]).encode())})


def set_up(lay, answers, system=None, given=None, **options):
    """One run of ``portal``: ``(system, site, exit status)``.  A *system* given again is the
    same machine at a later run."""
    system = system or Recorder()
    system.commands.clear()
    system.text.seek(0)
    system.text.truncate()
    if not system.web:
        healthy(system, lay, answers)
    site = apply.gather(system, lay, answers, given=given, previous=apply.previous_answers(system, lay), **options)
    return system, site, apply.run(site)


def everything_said(system) -> str:
    """Whatever could show a secret: the output, and every command with its environment."""
    return system.said + '\n'.join(' '.join(argv) + ' ' + ' '.join(f"{k}={v}" for k, v in env.items())
                                    for argv, _, env in system.commands)


def secrets_of(site) -> list:
    return site.secrets.values() + ([site.agent_token] if site.agent_token else [])


def tree_of(directory) -> dict:
    """Every file under *directory*: path → (bytes, mode), links as their target."""
    found = {}
    for where, _, names in os.walk(directory):
        for name in names:
            path = os.path.join(where, name)
            found[path] = os.readlink(path) if os.path.islink(path) else (open(path, 'rb').read(), mode_of(path))
    return found


@needs_openssl
class TestFirstRun:
    def test_the_site_on_the_machine(self, machine):
        lay = machine
        system, site, status = set_up(lay, some_answers())
        assert status == 0, system.said
        cfg = config.load_web_config(lay.web_toml)
        assert cfg.public_url == 'https://sre.example.net' and cfg.listen == ('127.0.0.1', 8450)
        assert cfg.secret == site.secrets.secret and cfg.admin.token == site.secrets.admin_token
        assert cfg.pool.ca == f"{lay.pool_tls}/ca.crt" and os.path.isfile(cfg.pool.client_key)
        # who reads what
        assert mode_of(lay.web_toml) == 0o640 and system.owners[lay.web_toml] == ('root', 'sre-web')
        assert mode_of(lay.web_d) == 0o750 and system.owners[lay.web_d] == ('root', 'sre-web')
        for name in L.WEB_FILES:
            assert mode_of(lay.web_file(name)) == 0o640 and system.owners[lay.web_file(name)] == ('root', 'sre-web')
        assert mode_of(lay.answers) == 0o600 and mode_of(lay.site_tls) == 0o700
        assert mode_of(os.path.join(lay.site_tls, 'site.key')) == 0o600
        # the unit, the site of nginx, read by nginx before it is asked to use it
        unit = read(os.path.join(lay.systemd, 'sre-web.service'))
        assert f"ExecStart={lay.tree}/sbin/sre-web" in unit
        assert os.readlink(lay.nginx_enabled) == '../sites-available/sre-web'
        assert 'proxy_pass http://127.0.0.1:8450;' in read(lay.nginx_site)
        order = [' '.join(argv[:4]) for argv, _, _ in system.commands if argv[0] in ('nginx', 'systemctl')]
        assert order.index('nginx -t') < order.index('systemctl enable --now sre-web.service') \
            < order.index('systemctl enable --now nginx.service')
        assert 'systemctl daemon-reload' in order
        assert system.active == {'sre-web.service', 'nginx.service'}
        # the staging directory is gone, nothing to back up at a first run
        assert not os.path.exists(os.path.join(lay.etc, apply.STAGING)) and not os.path.exists(lay.backup)
        assert ' ok     the site answers at https://sre.example.net' in system.said
        assert 'SHA-256 fingerprint ' + check.fingerprint(system, tls.site_ca(lay)) in system.said

    def test_no_secret_leaves_the_files_made_for_it(self, machine):
        lay = machine
        answers = some_answers(A.SIGNIN_LDAP, A.DB_LOCAL, local_agent=True)
        system = Recorder()
        system.users.add('sre')
        given = render.Secrets(ldap_bind_password='the "bind" pass\\word')
        system, site, status = set_up(lay, answers, system, given, test_login=lambda: ('ada', 'the password of ada'))
        assert status == 0, system.said
        secrets = secrets_of(site) + ['the password of ada']
        assert len(secrets) == 6 and all(len(s) >= 16 for s in secrets)
        shown = everything_said(system)
        for name in ('web.toml', 'setup.toml', 'agent.toml'):
            shown += read(os.path.join(lay.etc, name))
        for name in (L.SITE_FILE, L.AUTH_FILE, L.DATABASE_FILE, L.POOL_TLS_FILE):
            shown += read(lay.web_file(name))
        for secret in secrets:
            assert secret not in shown
        # they are where the services read them, and reached the commands on their standard input
        held = read(lay.web_file(L.SECRETS_FILE))
        assert all(json.dumps(s) in held for s in site.secrets.values())
        assert site.agent_token in read(lay.web_file(L.HOSTS_FILE)) and site.agent_token in read(lay.agent_file)
        inputs = {' '.join(argv[:2]) if argv[0] == 'mariadb' else 'probe': text
                  for argv, text, _ in system.commands if text and (argv[0] == 'mariadb' or 'ldap' in argv)}
        assert site.secrets.database_password in inputs['mariadb --batch']
        assert json.loads(inputs['probe']) == {'login': 'ada', 'password': 'the password of ada'}
        assert 'The directory knows ada: Ada Lovelace, ada@example.net; role instructor' in system.said

    def test_the_database_and_the_agent_of_the_machine(self, machine):
        lay = machine
        system = Recorder()
        system.users.add('sre')
        system, site, status = set_up(lay, some_answers(db_kind=A.DB_LOCAL, local_agent=True), system)
        assert status == 0, system.said
        cfg = config.load_web_config(lay.web_toml)
        assert [(h.name, h.url, h.max_projects) for h in cfg.hosts] == [('here', 'http://127.0.0.1:8451', 12)]
        agent = config.load_agent_config(lay.agent_toml)
        assert agent.listen == ('127.0.0.1', 8451) and agent.token == cfg.hosts[0].token == site.agent_token
        assert agent.occupied_check == 'never'
        assert mode_of(lay.agent_toml) == 0o600 and mode_of(lay.agent_file) == 0o600 and mode_of(lay.agent_d) == 0o700
        assert f"ExecStart={lay.tree}/sbin/sre-agent" in read(os.path.join(lay.systemd, 'sre-agent.service'))
        assert cfg.access_log.database.host == '127.0.0.1' and cfg.access_log.database.password
        assert 'After=mariadb.service' in read(os.path.join(lay.systemd, 'sre-web.service.d', '10-web-setup.conf'))
        units = [argv[-1] for argv in system.ran('systemctl', 'enable', '--now')]
        assert units == ['mariadb.service', 'sre-web.service', 'nginx.service', 'sre-agent.service']
        said = system.said
        for line in ('the agent of this machine answers on 127.0.0.1:8451', 'the pool host here answers the portal',
                     'the database answers the account of the portal'):
            assert f" ok     {line}" in said
        assert ' note   the Display tab is off on this pool host' in said

    def test_what_is_missing_is_installed(self, machine, tmp_path):
        lay = L.Layout(tree=make_tree(tmp_path / 'bare', venv=False, static=False), root=machine.root)
        system = Recorder()
        system.absent = {'nginx', 'mariadbd', 'mariadb', 'curl'}
        system.users.discard(L.PORTAL_USER)
        system.answers[('adduser',)] = lambda argv, text: system.users.add(L.PORTAL_USER) or Result(0)
        modules = iter([['aiohttp', 'aiohttp_jinja2', 'pymysql'], []])
        system.answers[(sys.executable, '-I', '-B', os.path.join(lay.tree, 'src', 'sre_web_setup.py'), 'probe',
                        'modules')] = lambda argv, text: Result(0, json.dumps({'missing': next(modules)}))
        asked = []
        system, site, status = set_up(lay, some_answers(db_kind=A.DB_LOCAL), system,
                                      confirm=lambda question, default: asked.append(question) or True)
        assert status == 0, system.said
        assert asked == ["Install them now with apt-get (nginx mariadb-server mariadb-client curl python3-aiohttp "
                         "python3-aiohttp-jinja2 python3-pymysql)?"]
        install = system.ran('apt-get', 'install')[0]
        assert install[2:4] == ['-y', '--no-install-recommends']
        assert install[4:] == asked[0].split('(')[1].split(')')[0].split()
        assert system.ran('adduser')[0][-1] == 'sre-web'
        assert system.ran('make') == [['make', '-C', lay.tree, 'xterm', 'novnc'], ['make', '-C', lay.tree, 'web-venv']]

    def test_packages_refused(self, machine):
        system = Recorder()
        system.absent = {'nginx'}
        with pytest.raises(SetupError, match='cannot be set up without them'):
            set_up(machine, some_answers(), system, confirm=lambda question, default: False)
        assert not system.ran('apt-get') and not os.path.exists(machine.web_toml)


@needs_openssl
class TestLaterRuns:
    def test_the_same_answers_change_nothing(self, machine):
        lay = machine
        answers = some_answers(A.SIGNIN_LDAP, A.DB_EXISTING)
        given = render.Secrets(ldap_bind_password='bind password', database_password='database password')
        system, first, status = set_up(lay, answers, None, given)
        assert status == 0, system.said
        before = tree_of(lay.root)
        # no password given this time: those the site has are kept, like its secret
        system, second, status = set_up(lay, some_answers(A.SIGNIN_LDAP, A.DB_EXISTING), system)
        assert status == 0, system.said
        assert tree_of(lay.root) == before
        assert second.secrets == first.secrets
        assert 'No file had to change' in system.said
        for verb in ('restart', 'reload', 'enable', 'daemon-reload'):
            assert not system.ran('systemctl', verb), verb
        assert system.ran('nginx', '-t')              # read again all the same

    def test_one_answer_changed(self, machine):
        lay = machine
        system, _, _ = set_up(lay, some_answers())
        before = tree_of(lay.root)
        system, _, status = set_up(lay, some_answers(languages=['fr', 'en']), system)
        assert status == 0
        after = tree_of(lay.root)
        changed = sorted(os.path.relpath(path, lay.etc) for path in after if after[path] != before.get(path))
        assert changed[0].startswith('backup/') and changed[0].endswith('/web.d/10-site.toml')
        assert changed[1:] == ['setup.toml', 'web.d/10-site.toml']
        assert before[lay.web_file(L.SITE_FILE)][0] == after[os.path.join(lay.etc, changed[0])][0]
        assert mode_of(lay.backup) == 0o700 and mode_of(os.path.join(lay.etc, changed[0])) == 0o600
        # the portal read that file: restarted; the proxy did not: left alone
        assert system.ran('systemctl', 'restart') == [['systemctl', 'restart', 'sre-web.service']]
        assert not system.ran('systemctl', 'reload')

    def test_another_name_for_the_site(self, machine):
        lay = machine
        system, _, _ = set_up(lay, some_answers())
        serial = openssl('x509', '-in', os.path.join(lay.site_tls, 'site.crt'), '-noout', '-serial')
        answers = some_answers(certificate=A.Certificate(names=['10.1.2.3']))
        system.web.clear()
        system, _, status = set_up(lay, answers, system)
        assert status == 0
        assert openssl('x509', '-in', os.path.join(lay.site_tls, 'site.crt'), '-noout', '-serial') != serial
        assert 'server_name sre.example.net 10.1.2.3;' in read(lay.nginx_site)
        assert system.ran('systemctl', 'reload') == [['systemctl', 'reload', 'nginx.service']]
        assert not system.ran('systemctl', 'restart')

    def test_a_dry_run_changes_nothing(self, machine):
        lay = machine
        before = tree_of(lay.root)
        system = Recorder(dry_run=True)
        system.users.add('sre')
        system, _, status = set_up(lay, some_answers(db_kind=A.DB_LOCAL, local_agent=True), system)
        assert status == 0 and tree_of(lay.root) == before
        said = system.said
        for line in (f"would write {lay.web_toml}", f"would write {lay.web_file(L.SECRETS_FILE)}",
                     'would run: systemctl enable --now sre-web.service', 'would run: nginx -t',
                     'would run: mariadb --batch', 'A dry run: nothing was changed'):
            assert line in said, line
        # and on a site that exists
        system, _, _ = set_up(lay, some_answers())
        before = tree_of(lay.root)
        dry = Recorder(dry_run=True)
        dry.active = set(system.active)
        dry, _, status = set_up(lay, some_answers(languages=['de']), dry)
        assert status == 0 and tree_of(lay.root) == before
        assert f"would write {lay.web_file(L.SITE_FILE)}" in dry.said
        assert 'would run: systemctl restart sre-web.service' in dry.said and 'nginx.service' not in dry.said

    def test_a_site_set_up_by_hand_keeps_what_is_its_own(self, machine):
        lay = machine
        main = read(WEB_EXAMPLE).replace('secret = "change-me-to-a-long-random-string"', f'secret = "{SECRET}"')
        assert SECRET in main
        main = main.replace('spare_projects = 5', 'spare_projects = 9').replace('journal = true', 'journal = false')
        write(lay.web_toml, main)
        system, site, status = set_up(lay, some_answers())
        assert status == 0, system.said
        cfg = config.load_web_config(lay.web_toml)
        assert cfg.secret == SECRET == site.secrets.secret            # nobody is logged out
        assert cfg.pool.spare_projects == 9 and cfg.access_log.journal is False
        kept = [path for path in tree_of(lay.backup) if path.endswith('/web.toml')]
        assert len(kept) == 1 and read(kept[0]) == main
        assert f"The files this run replaced are kept in {lay.backup}/" in system.said


@needs_openssl
class TestFailures:
    def test_a_site_that_stops_answering_is_put_back(self, machine):
        lay = machine
        system, _, _ = set_up(lay, some_answers())
        before = tree_of(lay.root)
        # the portal does not start with the new file, and does with the one of before
        system.web[f"http://{L.PORTAL_LISTEN}/login"] = lambda url, headers: \
            Answer(200) if '"en"' in read(lay.web_d + '/10-site.toml') else Answer(error='connection refused')
        system.answers[('journalctl',)] = Result(0, 'sre-web: languages: unknown language\n')
        with pytest.raises(SetupError, match='the files were put back as they were'):
            set_up(lay, some_answers(languages=['fr']), system)
        assert tree_of(lay.root) == before
        assert system.slept == apply.PATIENCE
        said = system.said
        assert 'the portal does not answer on 127.0.0.1:8450: connection refused' in said
        assert 'sre-web: languages: unknown language' in said and 'Putting the site back as it was' in said
        assert said.rstrip().endswith('The site answers again as it did before this run.')
        # restarted on the new file, then on the old one
        units = [argv[1:] for argv in system.ran('systemctl') if argv[1] in ('restart', 'reload-or-restart')]
        assert units == [['restart', 'sre-web.service'], ['reload-or-restart', 'sre-web.service'],
                         ['reload-or-restart', 'nginx.service']]

    def test_a_site_that_does_not_come_back_is_said(self, machine):
        lay = machine
        system, _, _ = set_up(lay, some_answers())
        system.web[f"http://{L.PORTAL_LISTEN}/login"] = Answer(error='connection refused')
        with pytest.raises(SetupError, match='the files were put back as they were'):
            set_up(lay, some_answers(languages=['fr']), system)
        assert system.slept == apply.PATIENCE + apply.BACK_PATIENCE
        assert 'WARNING: the site as it was before this run does not answer:\n' \
               '  - the portal does not answer on 127.0.0.1:8450: connection refused' in system.said

    def test_a_service_that_refuses_to_start_says_why(self, machine):
        lay = machine
        system, _, _ = set_up(lay, some_answers())
        before = tree_of(lay.root)
        system.answers[('systemctl', 'restart', 'sre-web.service')] = Result(1, '', 'Job for sre-web.service failed')
        system.answers[('journalctl',)] = Result(0, 'sre-web.service: Control process exited, status=1/FAILURE\n')
        with pytest.raises(SetupError, match='the files were put back as they were'):
            set_up(lay, some_answers(languages=['fr']), system)
        said = system.said
        assert 'Job for sre-web.service failed' in said and 'Control process exited, status=1/FAILURE' in said
        assert tree_of(lay.root) == before and 'The site answers again as it did before this run.' in said

    def test_an_interruption_puts_the_files_back_too(self, machine, monkeypatch):
        lay = machine
        system, _, _ = set_up(lay, some_answers())
        before = tree_of(lay.root)

        def interrupted(site, parts, changed=()):
            raise KeyboardInterrupt
        monkeypatch.setattr(hostmode, 'apply', interrupted)
        with pytest.raises(SetupError, match='the files were put back as they were'):
            set_up(lay, some_answers(languages=['fr']), system)
        assert tree_of(lay.root) == before and 'Interrupted.' in system.said

    def test_an_output_nobody_reads_does_not_stop_the_work(self, machine):
        """`install-web.sh | head`: the pipe closes while the files are being replaced."""
        lay = machine
        read_end, write_end = os.pipe()
        os.close(read_end)
        system = Recorder()
        system.out = os.fdopen(write_end, 'w')
        healthy(system, lay, some_answers())
        site = apply.gather(system, lay, some_answers(), given=None, previous=None)
        assert apply.run(site) == 0
        assert config.load_web_config(lay.web_toml).public_url == 'https://sre.example.net'
        assert A.loads(read(lay.answers)) == some_answers()
        system.out.close()

    def test_a_first_run_that_fails_leaves_nothing_running(self, machine):
        lay = machine
        system = Recorder()
        system.users.add('sre')
        system.active, system.at_boot = {'nginx.service'}, {'nginx.service'}       # as the package leaves it
        healthy(system, lay, some_answers())
        del system.web['https://sre.example.net/']
        with pytest.raises(SetupError, match='put back'):
            set_up(lay, some_answers(local_agent=True), system)
        assert system.active == {'nginx.service'} == system.at_boot
        assert ['systemctl', 'reset-failed', 'sre-web.service'] in system.ran('systemctl')
        for path in (lay.web_toml, lay.web_d + '/10-site.toml', lay.nginx_site, lay.nginx_enabled, lay.agent_toml,
                     os.path.join(lay.systemd, 'sre-web.service'), lay.answers):
            assert not os.path.lexists(path), path
        assert 'the site does not answer as it should at https://sre.example.net: connection refused' in system.said

    def test_a_proxy_this_run_started_is_stopped_again(self, machine):
        """nginx installed and left off by the administrator: a run that fails does not leave it on."""
        lay = machine
        for at_boot in (set(), {'nginx.service'}):
            system = Recorder()
            system.at_boot = set(at_boot)
            healthy(system, lay, some_answers())
            system.web[f"http://{L.PORTAL_LISTEN}/login"] = Answer(error='connection refused')
            with pytest.raises(SetupError, match='put back'):
                set_up(lay, some_answers(), system)
            assert system.active == set() and system.at_boot == at_boot

    def test_a_proxy_that_refuses_its_configuration(self, machine):
        lay = machine
        system, _, _ = set_up(lay, some_answers())
        before = tree_of(lay.root)
        system.answers[('nginx', '-t')] = Result(1, '', 'nginx: [emerg] unknown directive')
        with pytest.raises(SetupError, match='put back'):
            set_up(lay, some_answers(port=8443), system)
        assert tree_of(lay.root) == before and 'nginx: [emerg] unknown directive' in system.said
        assert not system.ran('systemctl', 'restart')          # nothing running was touched before the test

    def test_a_key_of_the_administrator_the_installer_manages(self, machine):
        lay = machine
        system, _, _ = set_up(lay, some_answers())
        # a file of the administrator's own, fine as long as the installer writes no database
        write(lay.web_file('60-mine.toml'), '[access_log.database]\nhost = "db0.example.net"\nuser = "u"\n'
                                            f'name = "n"\npassword = "{SECRET}"\n')
        assert config.load_web_config(lay.web_toml).access_log.database.host == 'db0.example.net'
        before = tree_of(lay.root)
        with pytest.raises(SetupError) as error:
            set_up(lay, some_answers(db_kind=A.DB_EXISTING), system)
        said = str(error.value)
        assert 'the configuration this run would write is refused' in said and 'nothing running was touched' in said
        # named as the files will be, not as the staged copies
        assert f"{lay.web_d}/60-mine.toml: access_log.database.host is also given in {lay.web_d}/30-database.toml" in said
        assert apply.STAGING not in said and tree_of(lay.root) == before
        assert not system.ran('systemctl', 'restart')
        # a configuration already refused as it is: said before anything else
        write(lay.web_file('60-mine.toml'), 'languages = ["fr"]\n')
        with pytest.raises(SetupError, match='the configuration of the site cannot be read: .*60-mine.toml: languages '
                                             'is also given in .*10-site.toml'):
            set_up(lay, some_answers(), system)

    def test_a_test_login_that_fails(self, machine):
        lay = machine
        system = Recorder()
        system.answers[(os.path.join(lay.tree, 'venv', 'bin', 'python3'), '-I', '-B',
                        os.path.join(lay.tree, 'src', 'sre_web_setup.py'), 'probe', 'ldap')] = Result(
            0, json.dumps({'ok': False, 'error': 'the directory does not know this login, or the password is wrong'}))
        tries = []
        given = render.Secrets(ldap_bind_password='bind password')
        with pytest.raises(SetupError, match='not confirmed by a login: the configuration was not written'):
            set_up(lay, some_answers(A.SIGNIN_LDAP), system, given, test_login=lambda: ('ada', 'x' * 20),
                   retry_directory=None)
        assert 'The test login failed: the directory does not know this login' in system.said
        assert not os.path.exists(lay.web_toml) and not os.path.exists(os.path.join(lay.etc, apply.STAGING))
        assert not system.ran('systemctl', 'enable') and tries == []

    def test_what_stops_a_run_before_it_starts(self, machine):
        lay = machine
        system = Recorder()
        bind = render.Secrets(ldap_bind_password='bind password')
        cases = [(some_answers(port=80), {}, None, 'port 80 is the one of the redirection'),
                 (some_answers(), {80: ['apache2']}, None, 'port 80 is held by apache2: the reverse proxy cannot listen'),
                 (some_answers(A.SIGNIN_APACHE), {443: ['nginx']}, bind, 'port 443 is held by nginx'),
                 (some_answers(), {8450: ['python3']}, None, 'port 8450 is held by python3: the portal cannot listen'),
                 (some_answers(db_kind=A.DB_LOCAL, mode=A.MODE_COMPOSE), {3306: ['mysqld']}, None,
                  'port 3306 is held by mysqld'),
                 (some_answers(A.SIGNIN_LDAP), {}, None, 'missing: the password of the service account'),
                 (some_answers(db_kind=A.DB_EXISTING), {}, None, 'missing: the password of the account of the database'),
                 (some_answers(local_agent=True), {}, None, 'it has no agent .* the labs are not installed in this checkout')]
        for answers, ports, given, message in cases:
            system.ports = ports
            with pytest.raises(SetupError, match=message):
                set_up(lay, answers, system, given)
        assert tree_of(lay.etc) == {} and system.commands == []
        # ports held by the programs that are to hold them
        system.ports = {80: ['nginx'], 443: ['nginx'], 3306: ['mariadbd']}
        system.web.clear()
        assert set_up(lay, some_answers(db_kind=A.DB_LOCAL), system)[2] == 0

    def test_a_site_is_not_moved_from_one_mode_to_the_other(self, machine):
        lay = machine
        system, _, _ = set_up(lay, some_answers())
        before = tree_of(lay.root)
        with pytest.raises(SetupError, match='this site was set up in host mode: changing to compose is not done'):
            set_up(lay, some_answers(mode=A.MODE_COMPOSE), system)
        assert tree_of(lay.root) == before

    def test_the_unit_of_the_agent_a_package_brought_is_left_alone(self, machine):
        lay = machine
        system = Recorder()
        system.users.add('sre')
        system.units.add('sre-agent.service')              # in /usr/lib/systemd/system
        system, _, status = set_up(lay, some_answers(local_agent=True), system)
        assert status == 0 and not os.path.exists(os.path.join(lay.systemd, 'sre-agent.service'))
        assert ['systemctl', 'enable', '--now', 'sre-agent.service'] in system.ran('systemctl')

    def test_an_agent_that_serves_the_portal_of_another_machine(self, machine):
        """Its settings in the main file, which the installer may comment out: taken for this
        site when the administrator asks, and said."""
        lay = machine
        system = Recorder()
        system.users.add('sre')
        assert apply.agent_of_another_portal(system, lay, None) == ''
        write(lay.agent_toml, f'listen = "0.0.0.0:8451"\ntoken = "{SECRET}"\nmax_idle = "24h"\n', 0o600)
        assert apply.agent_of_another_portal(system, lay, None) == '0.0.0.0:8451'
        system, _, status = set_up(lay, some_answers(local_agent=True), system)
        assert status == 0
        assert 'was set up for a portal of another machine (it listens on 0.0.0.0:8451)' in system.said
        agent = config.load_agent_config(lay.agent_toml)
        assert agent.listen == ('127.0.0.1', L.AGENT_PORT) and agent.max_idle == 24 * 3600
        assert agent.token != SECRET and len(agent.token) == 64        # not the token the other portal knows
        # the next runs: it is the host of this site, nothing more to say
        previous = apply.previous_answers(system, lay)
        assert apply.agent_of_another_portal(system, lay, previous) == ''
        system, _, status = set_up(lay, some_answers(local_agent=True), system)
        assert status == 0 and 'another machine' not in system.said

    @pytest.mark.parametrize('listen', ['127.0.0.1:8451', '0.0.0.0:8451'])
    def test_the_example_files_install_sh_leaves(self, machine, listen):
        """scripts/install.sh, its two web questions answered yes, leaves the example files and
        the two units, then offers this set-up: the agent of the example has a token nobody was
        given, which is no agent of another portal, whether it listens on the loopback (the
        example as it ships) or on every address (as it shipped before).  Neither daemon takes
        these files; it takes what the set-up makes of them."""
        lay = machine
        system = Recorder()
        system.users.update(('sre', 'sre-web'))
        examples = os.path.join(lay.tree, 'scripts', 'etc')
        shipped = '\nlisten = "127.0.0.1:8451"\n'
        for name, mode in (('agent.toml', 0o600), ('web.toml', 0o640)):
            with open(os.path.join(examples, name)) as f:
                text = f.read()
            if name == 'agent.toml':
                assert text.count(shipped) == 1
                text = text.replace(shipped, f'\nlisten = "{listen}"\n')
            write(os.path.join(lay.etc, name), text, mode)
        units = {}
        for name in ('sre-agent.service', 'sre-web.service'):
            with open(os.path.join(examples, name)) as f:
                units[name] = f.read().replace('/opt/sre', lay.tree)       # install_templated of install.sh
            write(os.path.join(lay.systemd, name), units[name], 0o644)
        assert config.read_config(lay.agent_toml)['listen'] == listen
        for load, file in ((config.load_agent_config, lay.agent_toml), (config.load_web_config, lay.web_toml)):
            with pytest.raises(config.ConfigError, match='is the value of the example file'):
                load(file)
        assert apply.agent_of_another_portal(system, lay, None) == ''
        system, _, status = set_up(lay, some_answers(local_agent=True), system)
        assert status == 0 and 'another machine' not in system.said
        agent = config.load_agent_config(lay.agent_toml)
        assert agent.listen == ('127.0.0.1', L.AGENT_PORT) and len(agent.token) == 64
        web = config.load_web_config(lay.web_toml)
        assert [host.token for host in web.hosts] == [agent.token]
        for name, text in units.items():                    # what install.sh wrote is what this writes
            with open(os.path.join(lay.systemd, name)) as f:
                assert f.read() == text, name

    def test_the_labs_of_another_installation(self, tmp_path):
        """A host of a site, or of a Debian package: the labs are not in this checkout, their
        agent has its unit.  Its settings are written, its unit is left alone."""
        lay = L.Layout(tree=make_tree(tmp_path, venv=False), root=str(tmp_path / 'root'))
        system = Recorder()
        assert not apply.labs_installed(system, lay)
        system.users.add('sre')
        assert not apply.labs_installed(system, lay)
        system.units.add('sre-agent.service')
        assert apply.labs_installed(system, lay)
        write(os.path.join(lay.tree, 'venv', 'bin', 'python3'), '')
        write(os.path.join(lay.tree, 'venv', hostmode.WEB_VENV_MARKER), '')
        assert apply.labs_installed(system, lay)
        system.units.clear()
        assert not apply.labs_installed(system, lay)           # the small venv of the portal is no lab installation
        os.remove(os.path.join(lay.tree, 'venv', hostmode.WEB_VENV_MARKER))
        assert apply.labs_installed(system, lay)

    def test_an_agent_already_set_up_for_another_portal(self, machine):
        """Its own file names the settings the installer writes: said, with both files, and left."""
        lay = machine
        system = Recorder()
        system.users.add('sre')
        write(lay.agent_toml, 'import = ["agent.d"]\nmax_idle = "24h"\n')
        write(os.path.join(lay.agent_d, 'agent-x05.toml'), f'listen = "10.0.224.5:8451"\ntoken = "{SECRET}"\n')
        before = tree_of(lay.etc)
        with pytest.raises(SetupError) as error:
            set_up(lay, some_answers(local_agent=True), system)
        said = str(error.value)
        assert f"{lay.agent_d}/agent-x05.toml: listen is also given in {lay.agent_d}/10-web-setup.toml" in said
        assert 'remove yours' in said
        # only the certificates were made, which nothing reads yet
        after = tree_of(lay.etc)
        assert {path: after[path] for path in before} == before
        assert {os.path.relpath(path, lay.etc).split(os.sep)[0] for path in after if path not in before} == {'tls', 'site-tls'}
        assert not system.ran('systemctl', 'enable') and not system.ran('systemctl', 'restart')

    def test_a_pool_host_that_must_not_start_its_agent(self, machine):
        lay = machine
        system = Recorder()
        system.users.add('sre')
        write(os.path.join(lay.etc, 'DO_NOT_START_AGENT'), '')
        with pytest.raises(SetupError, match='DO_NOT_START_AGENT keeps the agent of this machine from starting'):
            set_up(lay, some_answers(local_agent=True), system)

    def test_a_checkout_under_the_home_of_root(self, machine, monkeypatch):
        """systemd mounts /root with mode 0700 under ProtectHome=tmpfs: the portal, as sre-web,
        could not run its own program there (seen live).  Containers mount the checkout."""
        lay = machine
        monkeypatch.setattr(render, 'CLOSED_HOMES', (os.path.dirname(lay.tree),))
        with pytest.raises(SetupError, match=r'a checkout under /root .* cannot be served by a portal of this machine'):
            set_up(lay, some_answers(), Recorder())
        assert not os.path.exists(lay.web_toml)
        system = Recorder()
        system.docker = True
        _, _, status = set_up(lay, some_answers(mode=A.MODE_COMPOSE), system)
        assert status == 0, system.said

    def test_the_small_venv_of_another_place_is_made_again(self, tmp_path, monkeypatch):
        tree = make_tree(tmp_path, venv=False)
        lay = L.Layout(tree=tree, root=str(tmp_path / 'root'))
        system = Recorder()
        here = f"{sys.version_info[0]}.{sys.version_info[1]}.7"
        cfg = os.path.join(tree, 'venv', 'pyvenv.cfg')
        for text, current in (
                (f"home = /usr/bin\nversion = {here}\ncommand = /usr/bin/python3 -m venv --without-pip {tree}/venv\n", True),
                (f"home = /usr/bin\nversion = {here}\ncommand = /usr/bin/python3 -m venv --without-pip /root/sre/venv\n", False),
                (f"home = /usr/bin\nversion = 3.9.2\ncommand = /usr/bin/python3 -m venv --without-pip {tree}/venv\n", False),
                ('', False)):
            write(cfg, text)
            assert hostmode.web_venv_is_current(system, lay) is current, text
        # only the small venv is ever made again: the venv of the labs is not this installer's
        write(os.path.join(tree, 'venv', 'bin', 'python3'), '')
        site = apply.gather(system, lay, some_answers(), given=None, previous=None)
        hostmode.ensure_venv(site)
        assert not system.ran('make')
        write(os.path.join(tree, 'venv', hostmode.WEB_VENV_MARKER), '')
        hostmode.ensure_venv(site)
        assert system.ran('make') == [['make', '-C', tree, 'web-venv']]

    def test_a_checkout_the_portal_could_not_read(self, tmp_path, monkeypatch):
        monkeypatch.undo()
        tree = make_tree(tmp_path)
        lay = L.Layout(tree=tree, root=str(tmp_path / 'root'))
        os.chmod(tmp_path, 0o755)
        system = Recorder()
        above = hostmode.unreadable_checkout(system, lay)
        if above:                                   # the temporary directory of this machine is private
            assert not tree.startswith(above + '/src') and tree.startswith(above)
            monkeypatch.setattr(render, 'HIDDEN_HOMES', (os.path.dirname(tree),))
        assert hostmode.unreadable_checkout(system, lay) == ''
        os.chmod(os.path.join(tree, 'src'), 0o750)
        assert hostmode.unreadable_checkout(system, lay) == os.path.join(tree, 'src')
        os.chmod(os.path.join(tree, 'src'), 0o755)
        os.chmod(os.path.join(tree, 'sbin', 'sre-web'), 0o750)
        assert hostmode.unreadable_checkout(system, lay) == os.path.join(tree, 'sbin', 'sre-web')


@needs_openssl
class TestApacheSignIn:
    def test_on_the_machine(self, machine):
        lay = machine
        system = Recorder()
        given = render.Secrets(ldap_bind_password='the bind "password"')
        system, site, status = set_up(lay, some_answers(A.SIGNIN_APACHE), system, given)
        assert status == 0, system.said
        cfg = config.load_web_config(lay.web_toml)
        assert cfg.auth.mode == 'proxy' and cfg.auth.proxy.ldap_roles is True
        assert cfg.auth.proxy.logout_url == '/apache-logout' and cfg.auth.ldap.bind_password == 'the bind "password"'
        site_file = read(lay.apache_site)
        assert f'AuthLDAPBindPassword "exec:/bin/cat {lay.apache_secrets}/ldap-bind-password"' in site_file
        assert 'the bind' not in site_file
        # the password Apache reads as root when it starts: root only.  The CAs are read by the
        # processes that serve the requests (www-data), at each connection to the directory: in
        # a directory closed to them every sign-in was a 500 (seen live); those of the system
        # without a CA of the directory
        assert mode_of(lay.apache_secrets) == 0o755
        assert read(os.path.join(lay.apache_secrets, 'ldap-bind-password')) == 'the bind "password"\n'
        assert mode_of(os.path.join(lay.apache_secrets, 'ldap-bind-password')) == 0o600
        assert read(os.path.join(lay.apache_secrets, 'ldap-ca.pem')) == 'the CAs of the system\n'
        assert mode_of(os.path.join(lay.apache_secrets, 'ldap-ca.pem')) == 0o644
        # no test login was given: Apache is only asked whether it wants a password
        assert not [url for url, _ in system.requests if url.endswith('/api/me')]
        enabled = os.path.join(lay.root, 'etc/apache2/sites-enabled/sre-web.conf')
        assert os.readlink(enabled) == '../sites-available/sre-web.conf' and not os.path.lexists(lay.nginx_site)
        assert system.ran('a2enmod') == [['a2enmod', '-q', *render.APACHE_MODULES]]
        order = [' '.join(argv) for argv, _, _ in system.commands if argv[0] in ('a2enmod', 'apache2ctl', 'systemctl')]
        assert order.index('apache2ctl configtest') < order.index('systemctl enable --now apache2.service')
        assert ' ok     the site answers at https://sre.example.net' in system.said
        assert 'Apache asks the users their password' in system.said
        assert 'the bind' not in everything_said(system)

    def test_the_test_login_is_signed_in_through_apache_itself(self, machine):
        """The portal's own test of the directory says nothing of Apache's LDAP client and files."""
        lay = machine
        system = Recorder()
        given = render.Secrets(ldap_bind_password='bind password')
        system, site, status = set_up(lay, some_answers(A.SIGNIN_APACHE), system, given,
                                      test_login=lambda: ('ada', 'the password of ada'))
        assert status == 0, system.said
        asked = [headers for url, headers in system.requests if url == 'https://sre.example.net/api/me']
        assert asked and base64.b64decode(asked[0]['Authorization'].split()[1]) == b'ada:the password of ada'
        assert 'the password of ada' not in everything_said(system)
        assert base64.b64encode(b'ada:the password of ada').decode() not in everything_said(system)
        # the standalone checks have no password: they do not sign anybody in
        system.requests.clear()
        check.every(apply.gather(system, lay, some_answers(A.SIGNIN_APACHE), given=None,
                                 previous=apply.previous_answers(system, lay)))
        assert not [url for url, _ in system.requests if url.endswith('/api/me')]

    def test_an_apache_that_cannot_ask_the_directory_is_put_back(self, machine):
        lay = machine
        system = Recorder()
        healthy(system, lay, some_answers(A.SIGNIN_APACHE))
        system.web['https://sre.example.net/api/me'] = Answer(500)
        with pytest.raises(SetupError, match='put back'):
            set_up(lay, some_answers(A.SIGNIN_APACHE), system, render.Secrets(ldap_bind_password='bind password'),
                   test_login=lambda: ('ada', 'the password of ada'))
        assert ('Apache does not sign ada in with the directory: HTTP status 500 (the reasons are in the error log of '
                'Apache: /var/log/apache2/error.log)') in system.said
        assert not os.path.exists(lay.web_toml) and not os.path.lexists(lay.apache_site)

    def test_modules_enabled_on_a_running_apache_need_a_restart(self, machine):
        lay = machine
        system = Recorder()
        system.active = {'apache2.service'}
        system, _, status = set_up(lay, some_answers(A.SIGNIN_APACHE), system, render.Secrets(ldap_bind_password='bind password'))
        assert status == 0
        assert ['systemctl', 'restart', 'apache2.service'] in system.ran('systemctl') and not system.ran('systemctl', 'reload')
        # the modules are there now: a change of the site is a reload
        for name in render.APACHE_MODULES:
            write(os.path.join(lay.root, 'etc/apache2/mods-enabled', name + '.load'), '')
        system.web.clear()
        system, _, status = set_up(lay, some_answers(A.SIGNIN_APACHE, port=8443), system)
        assert status == 0 and not system.ran('a2enmod')
        assert system.ran('systemctl', 'reload') == [['systemctl', 'reload', 'apache2.service']]

    def test_from_the_page_of_the_portal_to_apache_and_back(self, machine):
        lay = machine
        system = Recorder()
        given = render.Secrets(ldap_bind_password='bind password')
        system, _, _ = set_up(lay, some_answers(A.SIGNIN_LDAP), system, given)
        assert os.path.lexists(lay.nginx_enabled) and not os.path.exists(lay.apache_secrets)
        system.ports = {80: ['nginx'], 443: ['nginx']}
        with pytest.raises(SetupError, match='port 80 is held by nginx: the reverse proxy cannot listen there'):
            set_up(lay, some_answers(A.SIGNIN_APACHE), system)
        system.ports = {}
        system.web.clear()
        system, _, status = set_up(lay, some_answers(A.SIGNIN_APACHE), system)
        assert status == 0 and os.path.isfile(lay.apache_site)
        assert not os.path.lexists(lay.nginx_enabled) and not os.path.lexists(lay.nginx_site)
        system.web.clear()
        system, _, status = set_up(lay, some_answers(A.SIGNIN_LDAP), system)
        assert status == 0 and os.path.lexists(lay.nginx_enabled)
        assert not os.path.exists(lay.apache_site) and not os.path.exists(lay.apache_secrets)

    def test_the_ca_of_the_directory(self, machine, tmp_path):
        lay = machine
        tls_script('init-ca', str(tmp_path / 'ldap'))
        ca = str(tmp_path / 'ldap' / 'ca.crt')
        answers = some_answers(A.SIGNIN_APACHE)
        answers.ldap = ldap_answers(ca_file=ca)
        system, _, status = set_up(lay, answers, None, render.Secrets(ldap_bind_password='bind password'))
        assert status == 0
        assert read(lay.ldap_ca) == read(ca) == read(os.path.join(lay.apache_secrets, 'ldap-ca.pem'))
        assert config.load_web_config(lay.web_toml).auth.ldap.tls_ca == lay.ldap_ca
        answers.ldap = ldap_answers(ca_file=lay.web_toml)
        with pytest.raises(SetupError, match='is not a certificate in PEM form'):
            set_up(lay, answers, system)


@needs_openssl
class TestComposeMode:
    @pytest.fixture
    def stack(self, machine):
        """A machine whose Docker answers: one container per service once the stack is up."""
        system = Recorder()
        up = set()
        seen = system.seen = {}

        def compose(argv, text):
            args = argv[4:]
            if args[0] == 'up':
                up.update(a for a in args[1:] if not a.startswith('-') or None)
                if 'mariadb' in args:           # the server makes its files at its first start
                    seen['data_mode'] = mode_of(machine.database_data)
                    write(os.path.join(machine.database_data, 'ibdata1'), 'data')
                    os.makedirs(os.path.join(machine.database_data, 'mysql'), exist_ok=True)
                if not [a for a in args[1:] if not a.startswith('-')]:
                    up.update(('portal', 'proxy'))
            if args[0] == 'down':
                up.clear()
            if args[0] == 'ps':
                return Result(0, f"id-{args[-1]}\n" if args[-1] in up else '')
            return Result(0)
        system.answers[('docker', 'compose', '-f')] = compose
        system.answers[('docker', 'compose', 'version')] = Result(0, 'Docker Compose version v2.40.0')
        system.answers[('docker', 'inspect')] = lambda argv, text: Result(0, 'true 2026-12-10T10:00:00Z\n')
        system.answers[('docker', 'image', 'inspect')] = Result(1)
        system.answers[('docker', 'run')] = lambda argv, text: system._probe(argv, text)
        system.stack_up = up
        return machine, system

    def docker(self, system) -> list:
        return [' '.join(argv[4:] if argv[1] == 'compose' and argv[2] == '-f' else argv[1:3])
                for argv, _, _ in system.commands if argv[0] == 'docker' and 'probe' not in argv]

    def test_the_stack(self, stack):
        yaml = pytest.importorskip('yaml')
        lay, system = stack
        answers = some_answers(A.SIGNIN_LDAP, A.DB_LOCAL, mode=A.MODE_COMPOSE)
        system, site, status = set_up(lay, answers, system, render.Secrets(ldap_bind_password='bind password'),
                                      test_login=lambda: ('ada', 'the password of ada'))
        assert status == 0, system.said
        where = render.compose_paths(lay)
        data = yaml.safe_load(read(where['file']))
        assert sorted(data['services']) == ['mariadb', 'portal', 'proxy']
        assert read(where['dockerfile']) == read(os.path.join(lay.templates, 'Dockerfile.portal'))
        assert 'proxy_pass http://127.0.0.1:8450;' in read(where['nginx_site'])
        # the same configuration as on the machine, the same owners
        cfg = config.load_web_config(lay.web_toml)
        assert cfg.listen == ('127.0.0.1', 8450) and cfg.access_log.database.host == '127.0.0.1'
        assert system.owners[lay.web_toml] == ('root', 'sre-web') and system.owners[lay.state] == ('sre-web', 'sre-web')
        assert mode_of(lay.state) == 0o750 and mode_of(lay.logs) == 0o750
        # the secrets of the server of the stack
        root = read(where['mariadb_root']).strip()
        assert len(root) == 64 and mode_of(where['mariadb_root']) == 0o600 and mode_of(where['secrets_dir']) == 0o700
        assert f"password = {root}" in read(os.path.join(where['secrets_dir'], 'root.cnf'))
        shown = everything_said(system)
        for secret in secrets_of(site) + [root, 'the password of ada']:
            assert secret not in shown
        # the image first (the tests need its Python), the database before the portal is started on it
        done = self.docker(system)
        assert done[:2] == ['compose version', 'build --pull']
        for earlier, later in (('build --pull', 'config --quiet'),
                               ('config --quiet', 'run --rm --no-deps -T proxy nginx -t'),
                               ('run --rm --no-deps -T proxy nginx -t', 'up -d mariadb'),
                               ('up -d mariadb', 'up -d --remove-orphans')):
            assert done.index(earlier) < done.index(later), (earlier, later)
        client = [argv for argv, text, _ in system.commands if 'exec' in argv and text]
        assert client == [['docker', 'compose', '-f', where['file'], 'exec', '-T', 'mariadb', 'mariadb',
                           f"--defaults-extra-file={where['secrets_dir']}/root.cnf", '--batch']]
        probes = [argv for argv, _, _ in system.commands if argv[:2] == ['docker', 'run']]
        assert probes and all(argv[2:6] == ['--rm', '-i', '--network', 'host'] for argv in probes)
        # as the portal runs: its ids, and a name for them (the image has no entry for those ids)
        ids = f"{system.uid('sre-web')}:{system.gid('sre-web')}"
        assert all(argv[6:12] == ['--user', ids, '-e', 'USER=sre-web', '-e', 'LOGNAME=sre-web'] for argv in probes)
        assert f"user: \"{ids}\"" in read(where['file'])
        assert f"{lay.tree}:/opt/sre:ro" in probes[0] and f"{lay.etc}:{lay.etc}:ro" in probes[0]
        # no unit of the portal, no package of a proxy
        assert not system.ran('systemctl', 'enable') and not system.ran('apt-get')
        assert not os.path.exists(os.path.join(lay.systemd, 'sre-web.service'))
        # the command line of the portal goes through its container when the machine has no Python for it
        assert not os.path.exists(lay.path('/usr/local/sbin/sre-web-tool'))

    def test_a_second_run_restarts_nothing(self, stack):
        lay, system = stack
        answers = some_answers(mode=A.MODE_COMPOSE)
        system, _, _ = set_up(lay, answers, system)
        system.answers[('docker', 'image', 'inspect')] = Result(0, 'sha256:1')
        before = tree_of(lay.root)
        system, _, status = set_up(lay, some_answers(mode=A.MODE_COMPOSE), system)
        assert status == 0 and tree_of(lay.root) == before
        assert self.docker(system) == ['compose version', 'image inspect', 'config --quiet', 'ps -q portal',
                                       'inspect --format', 'ps -q proxy', 'inspect --format', 'up -d --remove-orphans']
        # a changed answer: the portal read it
        system.web.clear()
        system, _, status = set_up(lay, some_answers(mode=A.MODE_COMPOSE, languages=['de']), system)
        assert status == 0 and self.docker(system)[-1] == 'restart portal'
        assert 'restart proxy' not in self.docker(system)

    def test_a_database_started_by_a_run_that_fails_goes_with_its_password(self, stack):
        """Seen live: the files were put back, the root password with them, and the data stayed:
        the next run made another password, which the server refused for ever."""
        lay, system = stack
        answers = some_answers(mode=A.MODE_COMPOSE, db_kind=A.DB_LOCAL)
        healthy(system, lay, answers)
        system.web[f"http://{L.PORTAL_LISTEN}/login"] = Answer(error='connection refused')
        with pytest.raises(SetupError, match='put back'):
            set_up(lay, answers, system)
        assert not os.path.exists(lay.database_data) and not os.path.exists(lay.compose + '/secrets')
        assert f"Removing the database this run started ({lay.database_data})." in system.said
        assert system.seen['data_mode'] == 0o700            # made closed before the server has it
        # the next run starts from nothing, and its database is kept by a later run that fails
        system.web.clear()
        system, _, status = set_up(lay, answers, system)
        assert status == 0 and sorted(os.listdir(lay.database_data)) == ['ibdata1', 'mysql']
        password = read(lay.compose + '/secrets/mariadb-root-password')
        system.web[f"http://{L.PORTAL_LISTEN}/login"] = Answer(error='connection refused')
        with pytest.raises(SetupError, match='put back'):
            set_up(lay, some_answers(mode=A.MODE_COMPOSE, db_kind=A.DB_LOCAL, languages=['fr']), system)
        assert sorted(os.listdir(lay.database_data)) == ['ibdata1', 'mysql']
        assert read(lay.compose + '/secrets/mariadb-root-password') == password
        assert 'Removing the database' not in system.said

    def test_a_file_system_given_to_the_database(self, stack):
        """A directory the administrator made for the data (a mount point with its lost+found):
        no database yet, so it is used; after a run that fails it is theirs again, as it was."""
        lay, system = stack
        os.makedirs(os.path.join(lay.database_data, 'lost+found'))
        os.chmod(lay.database_data, 0o750)
        answers = some_answers(mode=A.MODE_COMPOSE, db_kind=A.DB_LOCAL)
        healthy(system, lay, answers)
        system.web[f"http://{L.PORTAL_LISTEN}/login"] = Answer(error='connection refused')
        with pytest.raises(SetupError, match='put back'):
            set_up(lay, answers, system)
        assert os.listdir(lay.database_data) == ['lost+found'] and mode_of(lay.database_data) == 0o750
        system.web.clear()
        system, _, status = set_up(lay, answers, system)
        assert status == 0 and sorted(os.listdir(lay.database_data)) == ['ibdata1', 'lost+found', 'mysql']

    def test_a_database_whose_root_password_is_not_known(self, stack):
        lay, system = stack
        write(os.path.join(lay.database_data, 'mysql', 'db.frm'), 'data of before')
        with pytest.raises(SetupError, match='holds a database, and the password of its root is not in'):
            set_up(lay, some_answers(mode=A.MODE_COMPOSE, db_kind=A.DB_LOCAL), system)
        assert read(os.path.join(lay.database_data, 'mysql', 'db.frm')) == 'data of before'
        assert not os.path.exists(lay.web_toml) and not [c for c in self.docker(system) if c.startswith('up')]

    def test_the_proxy_reads_its_configuration_before_the_stack_uses_it(self, stack):
        """Refused by the proxy itself: the files are put back and no container was touched."""
        lay, system = stack
        answers = some_answers(mode=A.MODE_COMPOSE, signin=A.SIGNIN_APACHE)
        healthy(system, lay, answers)
        set_up(lay, answers, system, render.Secrets(ldap_bind_password='bind password'))
        test = f"run --rm --no-deps -T proxy httpd -t -f {lay.compose}/apache/httpd.conf"
        assert test in self.docker(system)
        before = tree_of(lay.etc)
        answer = system.answers[('docker', 'compose', '-f')]
        system.answers[('docker', 'compose', '-f')] = lambda argv, text: (
            Result(1, '', 'AH00526: Syntax error on line 3') if 'run' in argv[4:5] else answer(argv, text))
        with pytest.raises(SetupError, match='put back'):
            set_up(lay, some_answers(mode=A.MODE_COMPOSE, signin=A.SIGNIN_APACHE, port=8443), system)
        assert tree_of(lay.etc) == before
        later = self.docker(system)                         # the commands of that second run alone
        assert test in later and 'AH00526: Syntax error on line 3' in system.said
        assert not [c for c in later[:later.index(test)] if c.startswith(('up', 'restart'))]

    def test_a_machine_without_python_for_the_portal(self, stack, tmp_path):
        machine, system = stack
        lay = L.Layout(tree=make_tree(tmp_path / 'bare', venv=False), root=machine.root)
        system, _, status = set_up(lay, some_answers(mode=A.MODE_COMPOSE), system)
        assert status == 0
        wrapper = lay.path('/usr/local/sbin/sre-web-tool')
        assert mode_of(wrapper) == 0o755 and read(wrapper).startswith('#!/bin/sh\n')
        assert f"exec docker compose -f {lay.compose}/docker-compose.yml exec -T portal python3 -W ignore " \
               '/opt/sre/src/sre_web_tool.py "$@"' in read(wrapper)
        assert not system.ran('make')                       # no venv is made for a stack
        # written again by a later run; a command of that name that is not this installer's is left
        os.remove(wrapper)
        system.web.clear()
        set_up(lay, some_answers(mode=A.MODE_COMPOSE), system)
        assert os.path.isfile(wrapper)
        os.remove(wrapper)
        os.symlink('/opt/other/sbin/sre-web-tool', wrapper)
        system.web.clear()
        system, _, status = set_up(lay, some_answers(mode=A.MODE_COMPOSE), system)
        assert status == 0 and os.readlink(wrapper) == '/opt/other/sbin/sre-web-tool'
        assert "/usr/local/sbin/sre-web-tool exists and is not this installer's: left as it is" in system.said

    def test_apache_in_the_stack(self, stack):
        lay, system = stack
        system, _, status = set_up(lay, some_answers(A.SIGNIN_APACHE, mode=A.MODE_COMPOSE, port=8443), system,
                                   render.Secrets(ldap_bind_password='bind password'))
        assert status == 0, system.said
        where = render.compose_paths(lay)
        conf = directives(read(where['httpd_conf']))
        assert conf[-1] == f"Include {where['apache_site']}" and 'Listen 8443' in conf
        site_file = directives(read(where['apache_site']))
        assert '<VirtualHost *:8443>' in site_file and not [x for x in site_file if x.startswith('Listen')]
        assert not system.ran('a2enmod') and not system.ran('apache2ctl')
        assert os.path.isfile(os.path.join(lay.apache_secrets, 'ldap-bind-password'))

    def test_a_stack_that_does_not_answer_is_taken_down(self, stack):
        lay, system = stack
        healthy(system, lay, some_answers())
        system.web[f"http://{L.PORTAL_LISTEN}/login"] = Answer(503)
        system.answers[('docker', 'compose', '-f', render.compose_paths(lay)['file'], 'logs')] = Result(
            0, 'ConfigError: something\n')
        with pytest.raises(SetupError, match='put back'):
            set_up(lay, some_answers(mode=A.MODE_COMPOSE), system)
        assert 'ConfigError: something' in system.said and 'HTTP status 503' in system.said
        assert self.docker(system)[-1] == 'down --remove-orphans' and system.stack_up == set()
        assert not os.path.exists(render.compose_paths(lay)['file']) and not os.path.exists(lay.web_toml)

    def test_without_docker(self, machine):
        system = Recorder()
        system.answers[('docker', 'compose', 'version')] = Result(127, '', 'docker: command not found')
        with pytest.raises(SetupError, match='`docker compose version` does not answer'):
            set_up(machine, some_answers(mode=A.MODE_COMPOSE), system)


# ---------------------------------------------------------------------------------------------
# The remote pool hosts, the certificates, the checks

class FakePortal:
    """The administration API of a running portal, as ``poolctl.PoolClient`` asks it."""
    def __init__(self, monkeypatch, refuse=''):
        from sreweb.portal import poolctl
        self.calls = []
        portal = self

        class Client:
            def __init__(self, url, token, cafile=''):
                portal.url, portal.token = url, token

            def call(self, method, path, body=None):
                portal.calls.append((method, path, body))
                if refuse:
                    raise poolctl.CallError(refuse)
                return {'name': body['name']}
        monkeypatch.setattr(poolctl, 'PoolClient', Client)


@needs_openssl
class TestRemoteHosts:
    @pytest.fixture
    def portal_machine(self, machine):
        system, site, status = set_up(machine, some_answers())
        assert status == 0
        return machine, system, site

    def members(self, path) -> dict:
        with tarfile.open(path) as tar:
            return {m.name: (tar.extractfile(m).read(), m.mode, m.uname) for m in tar.getmembers()}

    def test_the_bundle_and_the_pool(self, portal_machine, monkeypatch, tmp_path):
        lay, system, site = portal_machine
        portal = FakePortal(monkeypatch)
        system.commands.clear()
        assert hosts.add_host(system, lay, 'z01', '192.0.2.11', max_projects=8, mac='52:54:00:00:00:01', power=True,
                              portal_addresses=['192.0.2.1']) == 0
        path = os.path.join(lay.bundles, 'z01.tar')
        assert mode_of(path) == 0o600 and mode_of(lay.bundles) == 0o700
        members = self.members(path)
        assert sorted(members) == ['agent.d/10-web-setup.toml', 'bundle.toml', 'tls/ca.crt', 'tls/z01.crt', 'tls/z01.key']
        assert members['tls/z01.key'][1] == 0o600 and members['tls/z01.crt'][1] == 0o644
        assert all(uname == 'root' for _, _, uname in members.values())
        agent = tomllib.loads(members['agent.d/10-web-setup.toml'][0].decode())
        # the paths of the host, whatever the root of this test
        assert agent == {'listen': '0.0.0.0:8451', 'token': agent['token'], 'tls_cert': '/etc/sreweb/agent-tls/z01.crt',
                         'tls_key': '/etc/sreweb/agent-tls/z01.key', 'tls_ca': '/etc/sreweb/agent-tls/ca.crt',
                         'allowed_clients': ['192.0.2.1']}
        assert tomllib.loads(members['bundle.toml'][0].decode()) == {
            'version': 1, 'name': 'z01', 'address': '192.0.2.11', 'site': 'https://sre.example.net'}
        # a certificate of the CA of the pool for the name and the address; its key is not kept here
        for name in ('z01.crt', 'z01.key', 'ca.crt'):
            write(str(tmp_path / 'x' / name), members[f"tls/{name}"][0].decode())
        crt = str(tmp_path / 'x' / 'z01.crt')
        assert tls.signed_by(system, crt, os.path.join(lay.pool_tls, 'ca.crt'))
        assert tls.key_matches(system, crt, str(tmp_path / 'x' / 'z01.key'))
        assert tls.names_missing(system, crt, ['z01', '192.0.2.11', 'other']) == ['other']
        assert sorted(os.listdir(lay.pool_tls)) == ['ca.crt', 'ca.key', 'ca.srl', 'portal.crt', 'portal.key']
        # in the configuration, and given to the running portal with the token of the portal
        cfg = config.load_web_config(lay.web_toml)
        host = cfg.hosts[0]
        assert (host.name, host.url, host.token, host.max_projects, host.mac, host.power) == \
            ('z01', 'https://192.0.2.11:8451', agent['token'], 8, '52:54:00:00:00:01', True)
        assert portal.calls == [('POST', '/api/pool/hosts', {
            'name': 'z01', 'url': 'https://192.0.2.11:8451', 'token': agent['token'], 'max_projects': 8,
            'mac': '52:54:00:00:00:01', 'wake_command': '', 'power': True, 'instructors_only': False})]
        assert portal.url == 'http://127.0.0.1:8450' and portal.token == site.secrets.admin_token
        assert agent['token'] not in everything_said(system) and site.secrets.admin_token not in everything_said(system)
        assert not system.ran('systemctl')                 # no restart: the terminals stay open
        assert 'z01 is in the pool of the running portal (no restart)' in system.said

    def test_a_second_host_and_a_renewal(self, portal_machine, monkeypatch):
        lay, system, _ = portal_machine
        portal = FakePortal(monkeypatch)
        hosts.add_host(system, lay, 'z01', '192.0.2.11', portal_addresses=['192.0.2.1'])
        hosts.add_host(system, lay, 'z02', 'z02.example.net', instructors_only=True, portal_addresses=['192.0.2.1'])
        cfg = config.load_web_config(lay.web_toml)
        assert [(h.name, h.url, h.instructors_only) for h in cfg.hosts] == [
            ('z01', 'https://192.0.2.11:8451', False), ('z02', 'https://z02.example.net:8451', True)]
        with pytest.raises(SetupError, match='z01 is already a pool host of this site: --renew'):
            hosts.add_host(system, lay, 'z01', '192.0.2.11')
        with pytest.raises(SetupError, match='z09 is no pool host of this installer'):
            hosts.add_host(system, lay, 'z09', '192.0.2.19', renew=True)
        before = self.members(os.path.join(lay.bundles, 'z01.tar'))
        calls = len(portal.calls)
        assert hosts.add_host(system, lay, 'z01', '192.0.2.21', renew=True, portal_addresses=['192.0.2.1']) == 0
        after = self.members(os.path.join(lay.bundles, 'z01.tar'))
        # a new key and certificate, for the new address; the same token, so the running portal is told nothing
        assert after['tls/z01.key'][0] != before['tls/z01.key'][0] and after['tls/ca.crt'] == before['tls/ca.crt']
        assert tomllib.loads(after['agent.d/10-web-setup.toml'][0].decode())['token'] == \
            tomllib.loads(before['agent.d/10-web-setup.toml'][0].decode())['token']
        assert len(portal.calls) == calls
        assert config.load_web_config(lay.web_toml).hosts[0].url == 'https://192.0.2.21:8451'
        # the next run of the installer keeps them
        system.web.clear()
        system, _, status = set_up(lay, some_answers(languages=['en']), system)
        assert status == 0 and [h.name for h in config.load_web_config(lay.web_toml).hosts] == ['z01', 'z02']
        assert ' ok     the pool host z02 answers the portal' in system.said

    def test_a_portal_that_does_not_take_the_host(self, portal_machine, monkeypatch):
        lay, system, _ = portal_machine
        FakePortal(monkeypatch, refuse='cannot reach the portal at http://127.0.0.1:8450: refused')
        assert hosts.add_host(system, lay, 'z01', '192.0.2.11', portal_addresses=['192.0.2.1']) == 0
        assert 'WARNING: the running portal did not take the new host (cannot reach the portal' in system.said
        assert [h.name for h in config.load_web_config(lay.web_toml).hosts] == ['z01']

    def test_refusals(self, portal_machine, machine, monkeypatch):
        lay, system, _ = portal_machine
        FakePortal(monkeypatch)
        for args, message in ((('bad name', '192.0.2.1'), 'the name of a pool host'),
                              (('z01', 'not a host!'), 'the address of the host'),):
            with pytest.raises(SetupError, match=message):
                hosts.add_host(system, lay, *args)
        with pytest.raises(SetupError, match='--portal-address here: an IP address is expected'):
            hosts.add_host(system, lay, 'z01', '192.0.2.11', portal_addresses=['here'])
        assert not os.path.exists(lay.bundles)
        os.remove(lay.answers)
        with pytest.raises(SetupError, match='the site is not set up on this machine yet'):
            hosts.add_host(system, lay, 'z01', '192.0.2.11')

    def test_the_host_takes_its_bundle(self, portal_machine, monkeypatch, tmp_path):
        lay, system, _ = portal_machine
        FakePortal(monkeypatch)
        hosts.add_host(system, lay, 'z01', '192.0.2.11', portal_addresses=['192.0.2.1'])
        bundle = os.path.join(lay.bundles, 'z01.tar')
        # another machine: the labs, an agent.toml of before with settings of its own
        root = tmp_path / 'z01'
        os.makedirs(root / 'etc/systemd/system')
        there = L.Layout(tree=lay.tree, root=str(root))
        write(there.agent_toml, read(AGENT_EXAMPLE).replace('token = "change-me-to-a-long-random-string"',
                                                           f'token = "{SECRET}"'), 0o600)
        host = Recorder()
        with pytest.raises(SetupError, match='this machine cannot be a pool host: it has no agent'):
            hosts.take_bundle(host, there, bundle)
        host.users.add('sre')
        assert hosts.take_bundle(host, there, bundle) == 0, host.said
        # (the paths of the bundle are those of a real host: read here as the files they name)
        agent = config.read_config(there.agent_toml)
        token = tomllib.loads(self.members(bundle)['agent.d/10-web-setup.toml'][0].decode())['token']
        assert agent['token'] == token != SECRET and agent['listen'] == '0.0.0.0:8451'
        assert agent['allowed_clients'] == ['192.0.2.1'] and agent['tls_key'] == '/etc/sreweb/agent-tls/z01.key'
        tls_dir = os.path.join(there.etc, 'agent-tls')
        assert mode_of(tls_dir) == 0o700 and sorted(os.listdir(tls_dir)) == ['ca.crt', 'z01.crt', 'z01.key']
        assert mode_of(os.path.join(tls_dir, 'z01.key')) == 0o600 and mode_of(there.agent_file) == 0o600
        assert host.ran('systemctl', 'enable') == [['systemctl', 'enable', '--now', 'sre-agent.service']]
        assert os.path.isfile(os.path.join(there.systemd, 'sre-agent.service'))
        assert token not in everything_said(host)
        kept = [path for path in tree_of(there.backup) if path.endswith('agent.toml')]
        assert len(kept) == 1 and SECRET in read(kept[0])
        # again: nothing changes, nothing restarts
        host.commands.clear()
        before = tree_of(there.root)
        assert hosts.take_bundle(host, there, bundle) == 0 and tree_of(there.root) == before
        assert not host.ran('systemctl', 'restart') and not host.ran('systemctl', 'enable')

    def test_the_portal_of_one_site_as_a_pool_host_of_another(self, portal_machine, monkeypatch, tmp_path):
        """Its own pool has a CA in /etc/sreweb/tls, which the portal reads as sre-web: the
        certificate of its agent, signed by the CA of the other site, goes elsewhere."""
        lay, system, _ = portal_machine
        FakePortal(monkeypatch)
        hosts.add_host(system, lay, 'z01', '192.0.2.11', portal_addresses=['192.0.2.1'])
        other = tmp_path / 'other'
        for directory in ROOT_DIRECTORIES:
            os.makedirs(other / directory)
        write(str(other / 'etc/ssl/certs/ca-certificates.crt'), 'the CAs of the system\n', 0o644)
        there = L.Layout(tree=lay.tree, root=str(other))
        host = Recorder()
        host.users.add('sre')
        host, _, status = set_up(there, some_answers(site_name='other.example.net'), host)
        assert status == 0
        before = tree_of(there.pool_tls)
        assert hosts.take_bundle(host, there, os.path.join(lay.bundles, 'z01.tar')) == 0, host.said
        assert tree_of(there.pool_tls) == before and mode_of(there.pool_tls) == 0o750
        assert sorted(os.listdir(os.path.join(there.etc, 'agent-tls'))) == ['ca.crt', 'z01.crt', 'z01.key']
        assert read(os.path.join(there.etc, 'agent-tls', 'ca.crt')) != read(os.path.join(there.pool_tls, 'ca.crt'))
        assert config.load_web_config(there.web_toml).public_url == 'https://other.example.net'

    def test_an_agent_that_does_not_come_up_is_put_back(self, portal_machine, monkeypatch, tmp_path):
        lay, system, _ = portal_machine
        FakePortal(monkeypatch)
        hosts.add_host(system, lay, 'z01', '192.0.2.11', portal_addresses=['192.0.2.1'])
        root = tmp_path / 'z01'
        os.makedirs(root / 'etc/systemd/system')
        there = L.Layout(tree=lay.tree, root=str(root))
        host = Recorder()
        host.users.add('sre')
        host.web[('tls', 8451)] = 'connection refused'
        host.answers[('journalctl',)] = Result(0, 'sre-agent: tls_key: cannot be read\n')
        with pytest.raises(SetupError, match='the bundle was not taken'):
            hosts.take_bundle(host, there, os.path.join(lay.bundles, 'z01.tar'))
        assert tree_of(there.etc) == {} and host.active == set()
        assert 'the agent does not answer on port 8451 with its certificate: connection refused' in host.said
        assert 'sre-agent: tls_key: cannot be read' in host.said

    def test_what_is_no_bundle(self, portal_machine, monkeypatch, tmp_path):
        lay, system, _ = portal_machine
        FakePortal(monkeypatch)
        hosts.add_host(system, lay, 'z01', '192.0.2.11', portal_addresses=['192.0.2.1'])
        good = self.members(os.path.join(lay.bundles, 'z01.tar'))

        def bundle(members, kind=None) -> str:
            path = str(tmp_path / 'bundle.tar')
            with tarfile.open(path, 'w') as tar:
                for name, content in members.items():
                    info = tarfile.TarInfo(name)
                    info.size = len(content)
                    if kind and name == kind[0]:
                        info.type, info.linkname, info.size = kind[1], '/etc/shadow', 0
                        tar.addfile(info)
                    else:
                        tar.addfile(info, io.BytesIO(content))
            return path
        plain = {name: content for name, (content, _, _) in good.items()}
        assert hosts.read_bundle(bundle(plain))['name'] == 'z01'
        cases = [({**plain, '../../etc/cron.d/x': b'* * * * * root id'}, None, 'not the files of a bundle'),
                 ({**plain, '/etc/passwd': b'x'}, None, 'not the files of a bundle'),
                 ({k: v for k, v in plain.items() if k != 'tls/ca.crt'}, None, 'not the files of a bundle'),
                 (plain, ('tls/z01.key', tarfile.SYMTYPE), 'is not what a bundle holds'),
                 ({**plain, 'bundle.toml': b'version = 2\nname = "z01"\n'}, None, 'not a bundle this installer knows'),
                 ({**plain, 'bundle.toml': b'version = 1\nname = "../x"\n'}, None, 'not a bundle this installer knows'),
                 ({**plain, 'tls/ca.crt': b'x' * (hosts.MAX_MEMBER + 1)}, None, 'is not what a bundle holds')]
        for members, kind, message in cases:
            with pytest.raises(SetupError, match=message):
                hosts.read_bundle(bundle(members, kind))
        write(str(tmp_path / 'text'), 'not a tar file\n')
        with pytest.raises(SetupError, match='is not a bundle of scripts/install-web.sh add-host'):
            hosts.read_bundle(str(tmp_path / 'text'))


@needs_openssl
class TestRenewalAndChecks:
    def test_new_dates(self, machine):
        lay = machine
        system, _, _ = set_up(lay, some_answers())
        crt = os.path.join(lay.site_tls, 'site.crt')
        serial, key = openssl('x509', '-in', crt, '-noout', '-serial'), read(os.path.join(lay.site_tls, 'site.key'))
        portal_serial = openssl('x509', '-in', os.path.join(lay.pool_tls, 'portal.crt'), '-noout', '-serial')
        system.commands.clear()
        assert hosts.renew_certificates(system, lay) == 0
        assert openssl('x509', '-in', crt, '-noout', '-serial') != serial and read(os.path.join(lay.site_tls, 'site.key')) == key
        assert openssl('x509', '-in', os.path.join(lay.pool_tls, 'portal.crt'), '-noout', '-serial') != portal_serial
        assert tls.days_left(system, crt) in (tls.CERT_DAYS - 1, tls.CERT_DAYS)
        # the proxy reads the new certificate; the portal is restarted only when asked (the terminals)
        assert [argv[1:] for argv in system.ran('systemctl') if argv[1] != 'is-active'] == [['reload', 'nginx.service']]
        assert 'restart it when no terminal is open' in system.said
        system.commands.clear()
        assert hosts.renew_certificates(system, lay, restart_portal=True) == 0
        assert ['restart', 'sre-web.service'] in [argv[1:] for argv in system.ran('systemctl')]

    def test_the_checks_of_a_site(self, machine, monkeypatch):
        lay = machine
        system = Recorder()
        system.users.add('sre')
        system, site, _ = set_up(lay, some_answers(db_kind=A.DB_LOCAL, local_agent=True), system)
        monkeypatch.setattr(cli, 'System', lambda **options: system)
        system.text.truncate(0)
        assert cli.main(['check', '--tree', lay.tree, '--root', lay.root]) == 0
        said = system.said
        assert said.count(' ok     ') == 11 and ' FAILED ' not in said, said
        tokens = {url: headers.get('Authorization') for url, headers in system.requests}
        assert tokens['http://127.0.0.1:8450/api/pool'] == f"Bearer {site.secrets.admin_token}"
        assert tokens['http://127.0.0.1:8451/v1/status'] == f"Bearer {site.agent_token}"
        assert tokens['https://sre.example.net/'] is None
        # what fails is said, one line each, and the exit status tells
        system.web['http://sre.example.net/'] = Answer(200)
        system.web['http://127.0.0.1:8450/api/pool'] = Answer(200, {}, b'[{"name": "here", "reachable": false}]')
        system.answers[(os.path.join(lay.tree, 'venv', 'bin', 'python3'), '-I', '-B',
                        os.path.join(lay.tree, 'src', 'sre_web_setup.py'), 'probe', 'database')] = Result(
            0, json.dumps({'ok': False, 'error': "(1045, \"Access denied for user 'sre_web'\")"}))
        system.text.truncate(0)
        assert cli.main(['check', '--tree', lay.tree, '--root', lay.root]) == 1
        said = system.said
        for line in ('http://sre.example.net does not send the browsers to https://sre.example.net: HTTP status 200',
                     'the agent of this machine (here) does not answer the portal',
                     "the database refuses the portal: (1045, \"Access denied for user 'sre_web'\")"):
            assert f" FAILED {line}" in said, said
        assert '3 check(s) failed.' in said and system.slept >= check.POOL_PATIENCE

    def test_a_certificate_about_to_end(self, machine, monkeypatch):
        lay = machine
        system, site, _ = set_up(lay, some_answers())
        monkeypatch.setattr(tls, 'days_left', lambda system, path, now=None: 12 if path.endswith('site.crt') else 700)
        checks = check.certificates(site)
        assert [c.ok for c in checks] == [False, True, True, True]
        assert checks[0].text == (f"the certificate of the site ({lay.site_tls}/site.crt) ends in 12 days: "
                                  "scripts/install-web.sh renew-certs")
        assert check.report(site, check.every(site)) == 1

    def test_a_certificate_of_the_administrator_this_machine_cannot_check(self, machine, tmp_path):
        lay = machine
        tls_script('init-ca', str(tmp_path / 'ca'))
        tls_script('agent', str(tmp_path / 'ca'), 'site', 'DNS:sre.example.net')
        answers = some_answers(certificate=A.Certificate(kind=A.CERT_FILES, cert_file=str(tmp_path / 'ca' / 'site.crt'),
                                                         key_file=str(tmp_path / 'ca' / 'site.key')))
        system = Recorder()
        healthy(system, lay, answers)
        seen = []

        def unknown_ca(url, headers):
            seen.append(url)
            return Answer(error='certificate verify failed: unable to get local issuer certificate') \
                if len(seen) % 2 else Answer(302)
        system.web['https://sre.example.net/'] = unknown_ca
        system, site, status = set_up(lay, answers, system)
        assert status == 0, system.said
        assert ' note   the site answers at https://sre.example.net; its certificate is not one this machine can check' \
            in system.said
        assert 'sre-ca.crt' not in system.said and not os.path.exists(tls.site_ca(lay))


# ---------------------------------------------------------------------------------------------
# The questions

class Script:
    """The answers an administrator types, in order; every prompt is kept."""
    def __init__(self, *lines, secrets=()):
        self.lines, self.secrets, self.prompts = list(lines), list(secrets), []

    def read(self, prompt):
        self.prompts.append(prompt)
        if not self.lines:
            raise EOFError
        return self.lines.pop(0)

    def read_secret(self, prompt):
        self.prompts.append(prompt)
        return self.secrets.pop(0)

    def asker(self):
        self.system = Recorder()
        return ask.Asker(self.system, read=self.read, read_secret=self.read_secret)


class TestQuestions:
    def test_the_defaults_make_a_site(self):
        script = Script('', 'sre.example.net', '', '', '', '', '', '', '')
        answers, given = ask.portal(script.asker(), A.Answers(), render.Secrets(), pool_host_possible=False)
        assert answers == A.Answers(site_name='sre.example.net') and given == render.Secrets()
        assert A.check(answers) == [] and script.lines == []
        said = script.system.said
        assert 'the site        https://sre.example.net  (host: the services on this machine)' in said
        assert 'pool host       not this machine' in said and script.prompts[-1] == 'Set the site up this way? [Y/n]: '

    def test_every_question(self, tmp_path):
        ca = str(tmp_path / 'ca.pem')
        write(ca, 'x')
        script = Script(
            'compose', 'sre.example.net', '8443',
            '2',                                                      # ldap, by its number
            'ldap://ldap.example.net', ca, 'ou=people,dc=example,dc=net', 'uid', '(objectClass=person)',
            'cn=sre,dc=example,dc=net', 'displayName', '', 'departmentNumber',
            'group', 'ou=groups,dc=example,dc=net', '(&(cn=teachers)(memberUid={login}))',
            '(&(cn=admins)(member={dn}))', 'alice, bob',
            'private-ca', '10.0.0.1 sre',
            'existing', 'db.example.net', '3307', 'sre_db', 'sre_user',
            'y', 'here', '12', 'never',
            'fr en', 'y',
            secrets=['bind password', 'database password'])
        answers, given = ask.portal(script.asker(), A.Answers(), render.Secrets(), pool_host_possible=True)
        assert script.lines == [] and script.secrets == []
        assert given == render.Secrets(ldap_bind_password='bind password', database_password='database password')
        assert answers == A.Answers(
            mode='compose', site_name='sre.example.net', port=8443, signin='ldap', administrators=['alice', 'bob'],
            languages=['fr', 'en'],
            ldap=A.Ldap(uri='ldap://ldap.example.net', start_tls=True, ca_file=ca, search_base='ou=people,dc=example,dc=net',
                        user_filter='(objectClass=person)', bind_dn='cn=sre,dc=example,dc=net', attr_fullname='displayName',
                        attr_group='departmentNumber', group_search_base='ou=groups,dc=example,dc=net',
                        instructor_group_filter='(&(cn=teachers)(memberUid={login}))',
                        administrator_group_filter='(&(cn=admins)(member={dn}))'),
            certificate=A.Certificate(names=['10.0.0.1', 'sre']),
            database=A.Database(kind='existing', host='db.example.net', port=3307, name='sre_db', user='sre_user'),
            agent=A.LocalAgent(enabled=True, name='here', max_projects=12, occupied_check='never'))
        assert A.check(answers) == []
        assert 'bind password' not in script.system.said and 'database password' not in ''.join(script.prompts)
        assert 'StartTLS will be used' in script.system.said and 'An address:' not in script.system.said

    @pytest.mark.parametrize('uri, told', [('ldaps://192.0.2.7', True), ('ldap://[2001:db8::7]:389', True),
                                           ('ldaps://ldap7.example.net:636', False)])
    def test_a_directory_named_by_an_address(self, uri, told):
        """ldap3 on Python 3.12 and later matches the DNS names of a certificate only (seen live)."""
        script = Script(uri, '', 'dc=example,dc=net', '', '', '', '', '', '', 'none', '')
        ask.directory(script.asker(), A.Ldap(), '')
        assert ('the portal checks the certificate of the directory against DNS names only' in script.system.said) is told

    def test_the_answers_of_the_run_before_are_offered(self):
        before = some_answers(A.SIGNIN_LDAP, A.DB_EXISTING, local_agent=True, port=8443)
        held = render.Secrets(ldap_bind_password='held bind', database_password='held database')
        script = Script(*[''] * 40)
        answers, given = ask.portal(script.asker(), before, held, pool_host_possible=True)
        assert answers == before
        # the passwords the site has are kept without being typed again
        assert given == render.Secrets(ldap_bind_password='held bind') and script.secrets == []
        assert 'Port of the site (https) [8443]: ' in script.prompts
        assert 'Keep the password of that account already set? [Y/n]: ' in script.prompts
        # "-" removes an answer that has a default
        script = Script(*[''] * 9, '-', *[''] * 30)
        answers, _ = ask.portal(script.asker(), before, held, pool_host_possible=True)
        assert answers.ldap.bind_dn == '' and before.ldap.bind_dn

    def test_answers_that_are_refused_are_asked_again(self):
        script = Script('3', 'host', 'not a name!', 'sre.example.net', '0', 'abc', '443', 'x', 'anonymous', '', '', '',
                        'klingon', '', 'maybe', 'y')
        answers, _ = ask.portal(script.asker(), A.Answers(), render.Secrets(), pool_host_possible=False)
        assert answers == A.Answers(site_name='sre.example.net')
        said = script.system.said
        for line in ('One of: host, compose (or its number).', 'A DNS name or an IP address.', 'A number from 1 to 65535.',
                     'klingon: One of: en, fr, de.', 'y or n.'):
            assert line in said, line

    def test_a_machine_whose_agent_serves_another_portal(self):
        """Said at the question, whose default is then no."""
        script = Script('', 'sre.example.net', '', '', '', '', '', '', '', 'y')
        answers, _ = ask.portal(script.asker(), A.Answers(), render.Secrets(), pool_host_possible=True,
                                pool_host_elsewhere='10.0.224.5:8451')
        assert not answers.agent.enabled and script.lines == []
        assert 'Its agent is set up already and listens on 10.0.224.5:8451' in script.system.said
        assert [p for p in script.prompts if 'pool host' in p] == ['Make this machine a pool host? [y/N]: ']
        script = Script('', 'sre.example.net', '', '', '', '', '', '', '', 'y')
        with pytest.raises(ask.Stop):               # without it the default is yes, and more is asked
            ask.portal(script.asker(), A.Answers(), render.Secrets(), pool_host_possible=True)
        assert [p for p in script.prompts if 'pool host' in p] == ['Make this machine a pool host? [Y/n]: ']

    def test_apache_on_a_machine_that_runs_the_labs(self):
        lines = ['', 'sre.example.net', '', 'apache', 'ldaps://ldap.example.net', '', 'dc=example,dc=net', '', '', '', '',
                 '', '', 'none', '', '', '', '', 'y']
        script = Script(*lines, '', 'here', '', '', '', '')
        answers, _ = ask.portal(script.asker(), A.Answers(), render.Secrets(), pool_host_possible=True)
        assert answers.signin == A.SIGNIN_LDAP and answers.agent.enabled       # the default: not kept
        assert 'whoever has a shell here' in script.system.said
        assert 'The users will sign in on the login page of the portal' in script.system.said
        script = Script(*lines, 'y', 'here', '', '', '', '')
        answers, _ = ask.portal(script.asker(), A.Answers(), render.Secrets(), pool_host_possible=True)
        assert answers.signin == A.SIGNIN_APACHE and answers.agent.enabled and answers.proxy == 'apache'

    def test_no_at_the_summary_and_the_end_of_the_input(self):
        script = Script('', 'sre.example.net', '', '', '', '', '', '', 'n')
        with pytest.raises(ask.Stop):
            ask.portal(script.asker(), A.Answers(), render.Secrets(), pool_host_possible=False)
        with pytest.raises(ask.Stop):
            ask.portal(Script('', 'sre.example.net').asker(), A.Answers(), render.Secrets(), pool_host_possible=False)

    def test_the_test_login_and_what_follows_a_failure(self):
        script = Script('ada', secrets=['the password'])
        assert ask.test_login(script.asker()) == ('ada', 'the password')
        assert ask.test_login(Script('').asker()) is None

        class Site:
            answers = some_answers(A.SIGNIN_LDAP)
            secrets = render.Secrets(ldap_bind_password='held')
        assert ask.retry_directory(Script('stop').asker(), Site) is False
        assert ask.retry_directory(Script('login').asker(), Site) is True and Site.secrets.ldap_bind_password == 'held'
        script = Script('', 'ldaps://other.example.net', *[''] * 4, 'cn=other,dc=example,dc=net', 'n', *[''] * 6,
                        secrets=['new bind'])
        assert ask.retry_directory(script.asker(), Site) is True
        assert Site.answers.ldap.uri == 'ldaps://other.example.net' and Site.secrets.ldap_bind_password == 'new bind'


# ---------------------------------------------------------------------------------------------
# The command

@needs_openssl
class TestCommand:
    def run(self, monkeypatch, lay, *argv, system=None, env=None):
        system = system or Recorder()
        made = []

        def make(**options):
            system.dry_run, system.verbose = options['dry_run'], options['verbose']
            made.append(options)
            return system
        monkeypatch.setattr(cli, 'System', make)
        for name in (cli.ENV_LDAP_PASSWORD, cli.ENV_DB_PASSWORD, cli.ENV_TEST_LOGIN, cli.ENV_TEST_PASSWORD):
            monkeypatch.delenv(name, raising=False)
        for name, value in (env or {}).items():
            monkeypatch.setenv(name, value)
        return system, cli.main([*argv, '--tree', lay.tree, '--root', lay.root])

    def test_the_answers_of_a_file(self, machine, monkeypatch, tmp_path, capsys):
        lay = machine
        answers = some_answers(A.SIGNIN_LDAP)
        path = str(tmp_path / 'answers.toml')
        write(path, A.dumps(answers))
        system = Recorder()
        healthy(system, lay, answers)
        # without the password of the service account: said, nothing done
        system, status = self.run(monkeypatch, lay, '--answers', path, system=system)
        assert status == 1 and 'missing: the password of the service account' in capsys.readouterr().err
        assert not os.path.exists(lay.web_toml)
        system, status = self.run(monkeypatch, lay, 'portal', '--answers', path, system=system,
                                  env={cli.ENV_LDAP_PASSWORD: 'bind password', cli.ENV_TEST_LOGIN: 'ada',
                                       cli.ENV_TEST_PASSWORD: 'the password of ada'})
        assert status == 0, system.said
        assert config.load_web_config(lay.web_toml).auth.ldap.bind_password == 'bind password'
        assert 'The directory knows ada' in system.said
        assert A.loads(read(lay.answers)) == answers
        for secret in ('bind password', 'the password of ada'):
            assert secret not in everything_said(system) and secret not in read(lay.answers)
        # the file the installer keeps is such a file: the same run again, no password needed
        system.commands.clear()
        system, status = self.run(monkeypatch, lay, '--answers', lay.answers, system=system)
        assert status == 0 and 'No file had to change' in system.said and 'No test login' in system.said

    def test_a_file_that_is_no_answers(self, machine, monkeypatch, tmp_path, capsys):
        path = str(tmp_path / 'answers.toml')
        for text, message in (('mode = "cloud"\nsite_name = "x.example.net"\n', 'mode must be one of: host, compose'),
                              ('colour = "red"\n', 'unknown key colour'), ('version = 7\n', 'version 7 of the answers'),
                              ('mode = \n', path)):
            write(path, text)
            assert self.run(monkeypatch, machine, '--answers', path)[1] == 1
            assert message in capsys.readouterr().err
        assert self.run(monkeypatch, machine, '--answers', str(tmp_path / 'none'))[1] == 1
        assert os.strerror(2) in capsys.readouterr().err
        assert not os.path.exists(machine.web_toml)

    def test_the_questions_need_a_terminal(self, machine, monkeypatch, capsys):
        monkeypatch.setattr(sys, 'stdin', io.StringIO(''))
        assert self.run(monkeypatch, machine)[1] == 1
        assert 'the questions need a terminal' in capsys.readouterr().err

    def test_the_other_commands(self, machine, monkeypatch, capsys):
        lay = machine
        assert self.run(monkeypatch, lay, 'check')[1] == 1
        assert 'the site is not set up on this machine' in capsys.readouterr().err
        assert self.run(monkeypatch, lay, 'renew-certs')[1] == 1
        assert self.run(monkeypatch, lay, 'add-host', 'z01', '192.0.2.11')[1] == 1
        assert self.run(monkeypatch, lay, 'agent', '--bundle', '/nonexistent/z01.tar')[1] == 1
        assert 'is not a bundle' in capsys.readouterr().err
        system, _, _ = set_up(lay, some_answers())
        FakePortal(monkeypatch)
        system, status = self.run(monkeypatch, lay, 'add-host', 'z01', '192.0.2.11', '--portal-address', '192.0.2.1',
                                  '--max-projects', '4', '--dry-run', system=system)
        assert status == 0 and not os.path.exists(lay.bundles) and 'would write the bundle' in system.said
        system, status = self.run(monkeypatch, lay, 'add-host', 'z01', '192.0.2.11', '--portal-address', '192.0.2.1',
                                  '--max-projects', '4', system=system)
        assert status == 0 and config.load_web_config(lay.web_toml).hosts[0].max_projects == 4
        with pytest.raises(SystemExit):
            cli.main(['frobnicate'])

    def test_the_probe_of_the_modules(self, capsys):
        assert cli.main(['probe', 'modules', 'json', 'no_such_module_here', 'os']) == 0
        assert json.loads(capsys.readouterr().out) == {'missing': ['no_such_module_here']}
        assert cli.main(['probe', 'frobnicate']) == 2


class TestTheSourcesThemselves:
    """What the installer is run by: the Python of the system, 3.11 at the least, and bash."""

    def test_python_3_11_reads_every_module(self):
        directory = os.path.join(TREE, 'src', 'sreweb', 'setup')
        names = sorted(name for name in os.listdir(directory) if name.endswith('.py'))
        assert {'__main__.py', 'apply.py', 'ask.py', 'check.py', 'hosts.py', 'probe.py'} <= set(names)
        for path in [os.path.join(directory, name) for name in names] + [
                os.path.join(TREE, 'src', 'sre_web_setup.py'), os.path.join(TREE, 'src', 'sreweb', 'config.py'),
                os.path.join(TREE, 'src', 'sreweb', 'portal', 'poolctl.py')]:
            ast.parse(read(path), path, feature_version=(3, 11))

    def test_nothing_but_the_standard_library(self):
        """A machine that only serves the site has no venv when the installer starts."""
        allowed = set(sys.stdlib_module_names)
        directory = os.path.join(TREE, 'src', 'sreweb', 'setup')
        for name in sorted(os.listdir(directory)):
            if not name.endswith('.py'):
                continue
            for node in ast.walk(ast.parse(read(os.path.join(directory, name)))):
                if isinstance(node, ast.Import):
                    modules = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    modules = [node.module]
                else:
                    continue
                for module in modules:
                    assert module.split('.')[0] in allowed, f"{name} imports {module}"

    def test_the_script_runs_only_from_a_checkout(self, tmp_path):
        if not shutil.which('bash'):
            pytest.skip('no bash')
        script = os.path.join(TREE, 'scripts', 'install-web.sh')
        assert os.access(script, os.X_OK)
        assert subprocess.run(['bash', '-n', script]).returncode == 0
        os.makedirs(tmp_path / 'elsewhere' / 'scripts')
        copy = str(tmp_path / 'elsewhere' / 'scripts' / 'install-web.sh')
        shutil.copy(script, copy)
        done = subprocess.run(['bash', copy], capture_output=True, text=True)
        assert done.returncode == 1 and 'not run from a checkout of SysResEval' in done.stderr

    def test_the_help(self):
        done = subprocess.run([sys.executable, '-I', '-B', os.path.join(TREE, 'src', 'sre_web_setup.py'), '--help'],
                              capture_output=True, text=True)
        assert done.returncode == 0 and done.stderr == ''
        for word in ('add-host NAME ADDRESS', 'agent --bundle FILE', 'renew-certs', 'SRE_WEB_SETUP_LDAP_PASSWORD',
                     '--answers FILE'):
            assert word in done.stdout
