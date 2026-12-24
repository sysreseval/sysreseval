"""lib/bao_probe.py: the grader's tool of the OpenBao lab.

The tool is run for real, in this process, against a stand-in of the OpenBao API over plain HTTP that answers
what a test gives it and notes every request; the ``mariadb`` and ``openssl`` programs are stand-ins put first in
PATH.  The audit entries are those a real server wrote (``tests/mock_data/bao_probe/audit.log``: a data key
answered, one refused by the policy, one the engine rejected).
"""
import base64
import json
import os
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import bao_probe as bp  # noqa: E402

MOCK = Path(__file__).resolve().parent / 'mock_data' / 'bao_probe'
ROOT = 'root-token-of-the-test'
NOT_FOUND = (404, {'errors': ['no handler for route']})


class FakeBao:
    """`routes[(method, path)]` = (status, document), a text (sent as it is), or a function of the request."""

    def __init__(self):
        self.routes = {('GET', 'sys/seal-status'): (200, {'sealed': False, 'initialized': True})}
        self.requests = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def _serve(self):
                length = int(self.headers.get('Content-Length') or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                path = self.path[len('/v1/'):]
                request = {'method': self.command, 'path': path, 'body': body,
                           'token': self.headers.get('X-Vault-Token'), 'host': self.headers.get('Host')}
                fake.requests.append(request)
                answer = fake.routes.get((self.command, path), NOT_FOUND)
                if callable(answer):
                    answer = answer(request)
                if isinstance(answer, str):
                    status, payload = 200, answer.encode()
                else:
                    status, payload = answer[0], json.dumps(answer[1]).encode()
                self.send_response(status)
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = do_PUT = do_DELETE = do_LIST = _serve

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    @property
    def address(self):
        return f'http://127.0.0.1:{self.port}'

    def sent(self, method=None, path=None):
        return [r for r in self.requests if (method is None or r['method'] == method)
                and (path is None or r['path'] == path)]

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)


@pytest.fixture()
def bao():
    fake = FakeBao()
    yield fake
    fake.close()


@pytest.fixture()
def server(bao):
    return bp.Server(address=bao.address, token=ROOT)


@pytest.fixture()
def programs(tmp_path, monkeypatch):
    """`programs(name, script)`: a stand-in program first in PATH; `programs.log` is where they may write."""
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    monkeypatch.setenv('PATH', f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setenv('FAKE', str(tmp_path))

    def add(name, script):
        path = bin_dir / name
        path.write_text('#!/bin/sh\n' + script)
        path.chmod(0o755)
    add.log = tmp_path
    return add


def _mounts(**mounts):
    table = {f'{path}/': {'type': kind, 'options': options} for path, (kind, options) in mounts.items()}
    return 200, {'data': table, **table}


# ---------------------------------------------------------------------------
# the calls
# ---------------------------------------------------------------------------


class TestServer:
    def test_a_call(self, bao, server):
        bao.routes[('GET', 'sys/x')] = (200, {'data': {'a': 1}})
        assert server.get('sys/x') == (200, {'data': {'a': 1}})
        assert server.get('/sys/x')[0] == 200
        assert server.get('sys/none') == NOT_FOUND
        assert bao.requests[0]['token'] == ROOT and bao.requests[0]['body'] is None

    def test_the_token_of_a_call(self, bao, server):
        server.get('sys/x')
        server.get('sys/x', token='')
        server.get('sys/x', token='another')
        assert [r['token'] for r in bao.requests] == [ROOT, None, 'another']

    def test_the_methods(self, bao, server):
        server.post('a/b', {'k': 'v'})
        server.post('a/b')
        server.list('a/b')
        server.delete('a/b')
        assert [(r['method'], r['body']) for r in bao.requests] == [('POST', {'k': 'v'}), ('POST', {}), ('LIST', None),
                                                                     ('DELETE', None)]

    def test_answers_that_are_no_document(self, bao, server):
        bao.routes[('GET', 'pem')] = '-----BEGIN CERTIFICATE-----\n'
        bao.routes[('GET', 'list')] = (200, [1, 2])
        bao.routes[('DELETE', 'gone')] = ''
        assert server.get('pem') == (200, {'error': 'an answer that is no JSON'})
        assert server.get('pem', raw=True) == (200, '-----BEGIN CERTIFICATE-----\n')
        assert server.get('list') == (200, {'value': [1, 2]})
        assert server.delete('gone') == (200, {})

    def test_no_answer(self):
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        status, document = bp.Server(address=f'http://127.0.0.1:{port}', token=ROOT).get('sys/seal-status')
        assert status == 0 and document['error']

    def test_the_address_of_the_tool(self):
        assert bp.Server().address == bp.ADDRESS == 'https://127.0.0.1:8200'
        # the authority is checked, the name is not: the tool talks to the server of its own machine
        context = bp.Server().context
        assert context.check_hostname is False and context.verify_mode.name == 'CERT_REQUIRED'


class TestRun:
    def test_the_command_line(self, capsys):
        assert bp.main([]) == 2 and bp.main(['kv']) == 2 and bp.main(['status', 'e30=']) == 2
        assert 'usage: bao_probe.py' in capsys.readouterr().err

    def _main(self, bao, monkeypatch, tmp_path, capsys, part, spec, token=ROOT):
        token_file = tmp_path / 'root-token'
        if token is not None:
            token_file.write_text(token + '\n')
        monkeypatch.setattr(bp, 'TOKEN_FILE', str(token_file))
        monkeypatch.setattr(bp, 'ADDRESS', bao.address)
        code = bp.main([part, base64.b64encode(json.dumps(spec).encode()).decode()])
        lines = capsys.readouterr().out.splitlines()
        assert code == 0 and len(lines) == 1
        return json.loads(lines[0])

    def test_one_line_with_the_token_of_the_file(self, bao, monkeypatch, tmp_path, capsys):
        bao.routes[('GET', 'sys/mounts')] = _mounts(team=('kv', {'version': '2'}))
        document = self._main(bao, monkeypatch, tmp_path, capsys, 'kv', {'mount': 'team', 'path': 'a/b'})
        assert document['ok'] is True and document['part'] == 'kv' and document['mount'] == {'type': 'kv', 'version': '2'}
        # the seal status is asked without a token, the rest with the token of the file (its newline cut)
        assert bao.requests[0]['path'] == 'sys/seal-status' and bao.requests[0]['token'] is None
        assert {r['token'] for r in bao.requests[1:]} == {ROOT}

    def test_no_token_file(self, bao, monkeypatch, tmp_path, capsys):
        document = self._main(bao, monkeypatch, tmp_path, capsys, 'kv', {'mount': 'm', 'path': 'p'}, token=None)
        assert document['ok'] is False and document['part'] == 'kv' and 'root-token' in document['error']
        assert bao.requests == []

    def test_a_spec_that_is_no_spec(self, bao, monkeypatch, tmp_path, capsys):
        monkeypatch.setattr(bp, 'TOKEN_FILE', str(tmp_path / 'missing'))
        assert bp.main(['kv', 'not base64 at all']) == 0
        assert json.loads(capsys.readouterr().out)['ok'] is False

    def test_a_sealed_server(self, bao, monkeypatch, tmp_path, capsys):
        bao.routes[('GET', 'sys/seal-status')] = (200, {'sealed': True})
        document = self._main(bao, monkeypatch, tmp_path, capsys, 'kv', {'mount': 'm', 'path': 'p'})
        assert document == {'part': 'kv', 'ok': False, 'error': 'the server is sealed'}
        assert len(bao.requests) == 1

    def test_a_server_that_does_not_answer(self, bao, monkeypatch, tmp_path, capsys):
        bao.routes[('GET', 'sys/seal-status')] = (503, {'errors': ['starting']})
        document = self._main(bao, monkeypatch, tmp_path, capsys, 'kv', {'mount': 'm', 'path': 'p'})
        assert document['ok'] is False and document['error'] == 'the server does not answer: starting'

    def test_a_spec_that_lacks_a_key(self, bao, monkeypatch, tmp_path, capsys):
        document = self._main(bao, monkeypatch, tmp_path, capsys, 'kv', {'mount': 'm'})
        assert document == {'part': 'kv', 'ok': False, 'error': "the spec lacks 'path'"}

    @pytest.mark.parametrize('part', sorted(bp.PARTS))
    def test_every_part_answers_on_a_server_with_nothing(self, bao, monkeypatch, tmp_path, capsys, programs, part):
        # a fresh server: every route answers 404, the programs are missing or fail
        programs('mariadb', 'echo "ERROR 2002 (HY000): Can\'t connect to server on \'db\' (115)" >&2\nexit 1\n')
        spec = {'mount': 'm', 'path': 'p', 'auth': 'a', 'users': {'reader': {'name': 'u', 'password': 'p'}},
                'allowed': 'x', 'list': 'x', 'restricted': 'x', 'other': 'x', 'probe': 'x', 'probe_other': 'y',
                'probe_policy': 'z', 'connection': 'c', 'role': 'r', 'host': 'db', 'database': 'd', 'table': 't',
                'admin': 'adm', 'admin_password': 'pw', 'policy': 'pol', 'key': 'k', 'state_key': 's',
                'notes_mount': 'n', 'outbox': 'o'}
        monkeypatch.setattr(bp, 'AUDIT_FILE', str(tmp_path / 'no-audit.log'))
        document = self._main(bao, monkeypatch, tmp_path, capsys, part, spec)
        assert document['ok'] is True and document['part'] == part


# ---------------------------------------------------------------------------
# key-value
# ---------------------------------------------------------------------------


class TestKv:
    def test_a_secret_with_a_destroyed_version(self, bao, server):
        bao.routes[('GET', 'sys/mounts')] = _mounts(team=('kv', {'version': '2'}), old=('kv', None))
        bao.routes[('GET', 'team/metadata/app/config')] = (200, {'data': {
            'current_version': 2, 'max_versions': 6, 'custom_metadata': {'owner': 'elena'},
            'versions': {'1': {'deletion_time': '', 'destroyed': True},
                         '2': {'deletion_time': '', 'destroyed': False},
                         '3': {'deletion_time': '2026-12-24T18:29:37Z', 'destroyed': False}}}})
        bao.routes[('GET', 'team/data/app/config')] = (200, {'data': {'data': {'user': 'u', 'password': 'p'}}})
        bao.routes[('GET', 'team/data/app/config?version=1')] = (404, {'data': {'data': None, 'metadata': {}}})
        out = bp.part_kv(server, {'mount': 'team', 'path': 'app/config'})
        assert out['mount'] == {'type': 'kv', 'version': '2'}
        assert out['metadata'] == {'status': 200, 'current_version': 2, 'max_versions': 6,
                                   'custom_metadata': {'owner': 'elena'},
                                   'versions': {'1': {'deleted': False, 'destroyed': True},
                                                '2': {'deleted': False, 'destroyed': False},
                                                '3': {'deleted': True, 'destroyed': False}}}
        assert out['current'] == {'status': 200, 'data': {'user': 'u', 'password': 'p'}}
        assert out['first'] == {'status': 404, 'data': {}}
        # nothing is written
        assert {r['method'] for r in bao.requests} == {'GET'}

    def test_a_mount_of_the_first_version_of_the_engine(self, bao, server):
        bao.routes[('GET', 'sys/mounts')] = _mounts(old=('kv', None))
        assert bp.part_kv(server, {'mount': 'old', 'path': 'x'})['mount'] == {'type': 'kv', 'version': ''}

    def test_nothing_there(self, server):
        out = bp.part_kv(server, {'mount': 'team', 'path': 'app/config'})
        assert out['mount'] == {} and out['metadata']['status'] == 404 and out['metadata']['versions'] == {}
        assert out['metadata']['custom_metadata'] == {} and out['current'] == {'status': 404, 'data': {}}


# ---------------------------------------------------------------------------
# policies
# ---------------------------------------------------------------------------

POLICY_SPEC = {'auth': 'userpass', 'mount': 'teams', 'allowed': 'sales/app', 'list': 'sales',
               'restricted': 'sales/board/report', 'other': 'support/app', 'probe': 'sales/sre-probe-1',
               'probe_other': 'support/sre-probe-1', 'probe_policy': 'sre-probe-1',
               'users': {'reader': {'name': 'alice', 'password': 'pw-a'}, 'writer': {'name': 'bruno', 'password': 'pw-b'}}}


def _login(policies, ttl, token):
    return 200, {'auth': {'client_token': token, 'token_policies': policies, 'lease_duration': ttl}}


class TestPolicies:
    def _routes(self, bao):
        bao.routes[('GET', 'sys/auth')] = _mounts(userpass=('userpass', None))
        bao.routes[('POST', 'auth/userpass/login/alice')] = _login(['default', 'sales-read'], 1800, 't-alice')
        bao.routes[('POST', 'auth/userpass/login/bruno')] = _login(['default', 'sales-write'], 900, 't-bruno')

        def by_token(**statuses):
            return lambda request: (statuses.get(request['token'].split('-')[1], 403), {})
        bao.routes[('GET', 'teams/data/sales/app')] = by_token(alice=200, bruno=200)
        bao.routes[('LIST', 'teams/metadata/sales')] = by_token(alice=200, bruno=200)
        bao.routes[('GET', 'teams/data/sales/board/report')] = by_token(bruno=200)
        bao.routes[('POST', 'teams/data/sales/sre-probe-1')] = by_token(bruno=200)
        for path in ('teams/data/support/app', 'sys/mounts'):
            bao.routes[('GET', path)] = by_token()
        for path in ('teams/data/support/sre-probe-1', 'sys/policies/acl/sre-probe-1'):
            bao.routes[('POST', path)] = by_token()

    def test_what_each_user_may_do(self, bao, server):
        self._routes(bao)
        out = bp.part_policies(server, POLICY_SPEC)
        assert out['auth'] == {'type': 'userpass', 'version': ''}
        assert out['users']['reader'] == {
            'login': 200, 'policies': ['default', 'sales-read'], 'ttl': 1800, 'read': 200, 'list': 200,
            'restricted': 403, 'other': 403, 'write': 403, 'write_other': 403, 'mounts': 403, 'policy_write': 403}
        assert out['users']['writer'] == {
            'login': 200, 'policies': ['default', 'sales-write'], 'ttl': 900, 'read': 200, 'list': 200,
            'restricted': 200, 'other': 403, 'write': 200, 'write_other': 403, 'mounts': 403, 'policy_write': 403}

    def test_the_logins_carry_the_password_and_no_token(self, bao, server):
        self._routes(bao)
        bp.part_policies(server, POLICY_SPEC)
        [alice] = bao.sent('POST', 'auth/userpass/login/alice')
        assert alice['body'] == {'password': 'pw-a'} and alice['token'] is None

    def test_what_is_left_behind_nothing(self, bao, server):
        self._routes(bao)
        bp.part_policies(server, POLICY_SPEC)
        # each token of a user is given back, by itself
        assert [r['token'] for r in bao.sent('POST', 'auth/token/revoke-self')] == ['t-alice', 't-bruno']
        # what a write that passed left: the secrets with their metadata, the policy; removed with the tool's token
        removed = bao.sent('DELETE')
        assert [r['path'] for r in removed] == ['teams/metadata/sales/sre-probe-1', 'teams/metadata/support/sre-probe-1',
                                                'sys/policies/acl/sre-probe-1']
        assert {r['token'] for r in removed} == {ROOT}
        # a user's token never reads with the token of the tool
        tried = [r for r in bao.requests if r['path'].startswith('teams/data/')]
        assert tried and ROOT not in {r['token'] for r in tried}

    def test_a_login_that_is_refused(self, bao, server):
        self._routes(bao)
        bao.routes[('POST', 'auth/userpass/login/alice')] = (400, {'errors': ['invalid username or password']})
        out = bp.part_policies(server, POLICY_SPEC)
        assert out['users']['reader'] == {'login': 400, 'policies': [], 'ttl': None,
                                          'error': 'invalid username or password'}
        assert out['users']['writer']['login'] == 200
        assert 't-alice' not in {r['token'] for r in bao.requests}

    def test_no_method_at_all(self, server):
        out = bp.part_policies(server, POLICY_SPEC)
        assert out['auth'] == {} and out['users']['reader']['login'] == 404 and out['users']['writer']['login'] == 404


# ---------------------------------------------------------------------------
# database
# ---------------------------------------------------------------------------

DB_SPEC = {'mount': 'sql', 'connection': 'shop', 'role': 'shop-reader', 'host': 'db', 'database': 'shop',
           'table': 'orders', 'admin': 'shop_admin', 'admin_password': 'sheet-password'}
# a MariaDB that knows one dynamic account: reads, refuses the writes; and refuses the password of the sheet
MARIADB = '''echo "$*" >> "$FAKE/mariadb-args"
echo "${MYSQL_PWD:-none}" >> "$FAKE/mariadb-passwords"
while [ $# -gt 1 ]; do [ "$1" = -u ] && user=$2; shift; done
statement=$1
case "$user" in
  v-token-*) if [ -e "$FAKE/revoked" ]; then echo "ERROR 1045 (28000): Access denied for user" >&2; exit 1; fi
             case "$statement" in
               *INSERT*) echo "ERROR 1142 (42000) at line 1: INSERT command denied to user" >&2; exit 1 ;;
               *COUNT*) echo 7 ;;
               *GRANTS*) echo "GRANT SELECT ON shop.* TO x" ;;
               *) echo 1 ;;
             esac ;;
  *) echo "ERROR 1045 (28000): Access denied for user '$user'@'10.0.0.1' (using password: YES)" >&2; exit 1 ;;
esac
'''


class TestDatabase:
    def _routes(self, bao, programs):
        programs('mariadb', MARIADB)
        bao.routes[('GET', 'sys/mounts')] = _mounts(sql=('database', None))
        bao.routes[('GET', 'sql/config/shop')] = (200, {'data': {
            'plugin_name': 'mysql-database-plugin', 'allowed_roles': ['shop-reader'],
            'connection_details': {'connection_url': '{{username}}:{{password}}@tcp(db:3306)/',
                                   'username': 'shop_admin'}}})
        bao.routes[('GET', 'sql/roles/shop-reader')] = (200, {'data': {
            'db_name': 'shop', 'default_ttl': 600, 'max_ttl': 3600, 'creation_statements': ['CREATE USER …']}})
        bao.routes[('GET', 'sql/creds/shop-reader')] = (200, {
            'lease_id': 'sql/creds/shop-reader/abc', 'lease_duration': 600,
            'data': {'username': 'v-token-shop-reade-1', 'password': 'dynamic-password'}})

        def revoke(request):
            (programs.log / 'revoked').write_text('')
            return 204, {}
        bao.routes[('POST', 'sys/leases/revoke')] = revoke

    def test_an_account_asked_tried_and_revoked(self, bao, server, programs):
        self._routes(bao, programs)
        out = bp.part_database(server, DB_SPEC)
        assert out['mount'] == {'type': 'database', 'version': ''}
        assert out['config'] == {'status': 200, 'plugin': 'mysql-database-plugin', 'allowed_roles': ['shop-reader'],
                                 'url': '{{username}}:{{password}}@tcp(db:3306)/', 'username': 'shop_admin'}
        assert out['role'] == {'status': 200, 'db_name': 'shop', 'default_ttl': 600, 'max_ttl': 3600,
                               'creation_statements': ['CREATE USER …']}
        assert out['creds'] == {'status': 200, 'ttl': 600, 'username': 'v-token-shop-reade-1', 'error': ''}
        assert out['select'] == {'rc': 0, 'errno': 0, 'out': '7'}
        assert out['insert'] == {'rc': 1, 'errno': 1142, 'out': ''}
        assert out['grants']['out'] == 'GRANT SELECT ON shop.* TO x'
        assert out['revoke'] == 204 and out['after_revoke'] == {'rc': 1, 'errno': 1045, 'out': ''}
        assert out['sheet_password'] == {'rc': 1, 'errno': 1045, 'out': ''}
        # the lease the tool asked for is the one it revokes
        assert [r['body'] for r in bao.sent('POST', 'sys/leases/revoke')] == [{'lease_id': 'sql/creds/shop-reader/abc'}]
        # the document never holds the password of the account
        assert 'dynamic-password' not in json.dumps(out) and 'sheet-password' not in json.dumps(out)

    def test_the_statements_and_where_the_passwords_travel(self, bao, server, programs):
        self._routes(bao, programs)
        bp.part_database(server, DB_SPEC)
        args = (programs.log / 'mariadb-args').read_text().splitlines()
        assert len(args) == 5
        assert all('-h db' in line and '--skip-ssl' in line and '--connect-timeout=5' in line for line in args)
        assert 'SELECT COUNT(*) FROM `shop`.`orders`' in args[0]
        # a write that is rolled back should the account have the privilege
        assert 'START TRANSACTION; INSERT INTO `shop`.`orders` () VALUES (); ROLLBACK' in args[1]
        assert '-u shop_admin' in args[4] and all('-u v-token-shop-reade-1' in line for line in args[:4])
        # never on a command line: ps would show them
        assert 'password' not in "\n".join(args)
        assert (programs.log / 'mariadb-passwords').read_text().split() == ['dynamic-password'] * 4 + ['sheet-password']

    def test_no_credentials_no_account_to_try(self, bao, server, programs):
        self._routes(bao, programs)
        bao.routes[('GET', 'sql/creds/shop-reader')] = (500, {'errors': ['error verifying connection']})
        out = bp.part_database(server, DB_SPEC)
        assert out['creds'] == {'status': 500, 'ttl': None, 'username': '', 'error': 'error verifying connection'}
        assert 'select' not in out and 'revoke' not in out and bao.sent('POST', 'sys/leases/revoke') == []
        # the password of the sheet is tried all the same
        assert out['sheet_password']['errno'] == 1045
        assert len((programs.log / 'mariadb-args').read_text().splitlines()) == 1

    def test_an_error_that_is_no_refusal(self, programs):
        programs('mariadb', 'echo "ERROR 2002 (HY000): Can\'t connect to server on \'db\' (115)" >&2\nexit 1\n')
        assert bp.sql('db', 'u', 'p', 'SELECT 1') == {'rc': 1, 'errno': 2002, 'out': ''}

    def test_no_client(self, monkeypatch, tmp_path):
        monkeypatch.setenv('PATH', str(tmp_path))
        answer = bp.sql('db', 'u', 'p', 'SELECT 1')
        assert answer['rc'] == -1 and answer['errno'] == 0 and answer['error']


# ---------------------------------------------------------------------------
# AppRole
# ---------------------------------------------------------------------------

ROLE_SPEC = {'auth': 'approle', 'role': 'shop-role', 'policy': 'shop-app', 'mount': 'apps', 'path': 'shop/config',
             'other': 'mail/config'}


class TestApprole:
    def _routes(self, bao, login=(400, {'errors': ['source address "10.0.0.22" unauthorized by CIDR restrictions']})):
        bao.routes[('GET', 'sys/auth')] = _mounts(approle=('approle', None))
        bao.routes[('GET', 'auth/approle/role/shop-role')] = (200, {'data': {
            'token_policies': ['shop-app'], 'token_ttl': 1200, 'token_max_ttl': 2400, 'bind_secret_id': True,
            'token_bound_cidrs': ['10.0.0.40'], 'secret_id_bound_cidrs': ['10.0.0.40/32'], 'secret_id_ttl': 0}})
        bao.routes[('GET', 'apps/data/shop/config')] = lambda r: (
            (200, {'data': {'data': {'api_key': 'KEY'}}}) if r['token'] in (ROOT, 'probe-1') else (403, {}))
        bao.routes[('GET', 'apps/data/mail/config')] = lambda r: (200 if r['token'] == ROOT else 403, {})
        bao.routes[('GET', 'sys/mounts')] = lambda r: (200 if r['token'] == ROOT else 403, {})
        bao.routes[('GET', 'sys/policies/acl/shop-app')] = (200, {'data': {'policy': '…'}})
        bao.routes[('POST', 'auth/token/create-orphan')] = (200, {'auth': {'client_token': 'probe-1'}})
        bao.routes[('POST', 'sys/capabilities')] = (200, {'data': {'apps/data/shop/config': ['read']}})
        bao.routes[('GET', 'auth/approle/role/shop-role/role-id')] = (200, {'data': {'role_id': 'ROLE-ID'}})
        bao.routes[('POST', 'auth/approle/role/shop-role/secret-id')] = (200, {'data': {
            'secret_id': 'SECRET-ID', 'secret_id_accessor': 'ACCESSOR'}})
        bao.routes[('POST', 'auth/approle/login')] = login

    def test_the_role_and_what_its_policy_allows(self, bao, server):
        self._routes(bao)
        out = bp.part_approle(server, ROLE_SPEC)
        assert out['auth'] == {'type': 'approle', 'version': ''}
        assert out['role'] == {'status': 200, 'token_policies': ['shop-app'], 'token_ttl': 1200,
                               'token_max_ttl': 2400, 'token_bound_cidrs': ['10.0.0.40'],
                               'secret_id_bound_cidrs': ['10.0.0.40/32'], 'bind_secret_id': True,
                               'token_no_default_policy': None}
        assert out['secret'] == {'status': 200, 'data': {'api_key': 'KEY'}}
        assert out['policy'] == {'status': 200, 'token': True, 'read': 200, 'other': 403, 'mounts': 403,
                                 'capabilities': ['read']}
        assert out['foreign_login'] == {'role_id': True, 'secret_id': 200, 'login': 400,
                                        'error': 'source address "10.0.0.22" unauthorized by CIDR restrictions'}

    def test_the_token_of_the_policy_alone(self, bao, server):
        self._routes(bao)
        bp.part_approle(server, ROLE_SPEC)
        [created] = bao.sent('POST', 'auth/token/create-orphan')
        assert created['body'] == {'policies': ['shop-app'], 'no_default_policy': True, 'ttl': bp.PROBE_TTL,
                                   'renewable': False}
        [asked] = bao.sent('POST', 'sys/capabilities')
        assert asked['body'] == {'token': 'probe-1', 'paths': ['apps/data/shop/config']} and asked['token'] == ROOT
        assert {'token': 'probe-1'} in [r['body'] for r in bao.sent('POST', 'auth/token/revoke')]

    def test_the_secret_of_the_application_is_never_written(self, bao, server):
        self._routes(bao)
        bp.part_approle(server, ROLE_SPEC)
        assert [r for r in bao.requests if r['path'].startswith('apps/') and r['method'] != 'GET'] == []

    def test_the_login_comes_from_the_address_given(self, bao, server):
        self._routes(bao)
        bp.part_approle(server, {**ROLE_SPEC, 'login_address': f'http://localhost:{bao.port}'})
        [login] = bao.sent('POST', 'auth/approle/login')
        assert login['host'] == f'localhost:{bao.port}' and login['token'] is None
        assert login['body'] == {'role_id': 'ROLE-ID', 'secret_id': 'SECRET-ID'}
        assert {r['host'] for r in bao.requests if r is not login} == {f'127.0.0.1:{bao.port}'}

    def test_the_secret_id_of_the_tool_is_destroyed(self, bao, server):
        self._routes(bao)
        bp.part_approle(server, ROLE_SPEC)
        [destroyed] = bao.sent('POST', 'auth/approle/role/shop-role/secret-id-accessor/destroy')
        assert destroyed['body'] == {'secret_id_accessor': 'ACCESSOR'} and destroyed['token'] == ROOT

    def test_a_login_that_passes_gives_its_token_back(self, bao, server):
        self._routes(bao, login=(200, {'auth': {'client_token': 'foreign-token'}}))
        out = bp.part_approle(server, ROLE_SPEC)
        assert out['foreign_login']['login'] == 200 and out['foreign_login']['error'] == ''
        assert {'token': 'foreign-token'} in [r['body'] for r in bao.sent('POST', 'auth/token/revoke')]
        assert bao.sent('POST', 'auth/approle/role/shop-role/secret-id-accessor/destroy')

    def test_no_role(self, server):
        out = bp.part_approle(server, ROLE_SPEC)
        assert out['auth'] == {} and out['role']['status'] == 404 and out['role']['token_policies'] is None
        assert out['policy'] == {'status': 404, 'token': False}
        assert out['foreign_login'] == {'role_id': False, 'secret_id': 404, 'error': 'no handler for route'}


# ---------------------------------------------------------------------------
# transit
# ---------------------------------------------------------------------------

TRANSIT_SPEC = {'mount': 'crypt', 'key': 'docs', 'state_key': 'state', 'policy': 'state-only', 'notes_mount': 'notes',
                'outbox': 'outbox'}
KEY = {'type': 'aes256-gcm96', 'latest_version': 2, 'min_decryption_version': 2, 'min_encryption_version': 0,
       'auto_rotate_period': 0, 'deletion_allowed': False, 'exportable': False}
PATHS = {'datakey': 'crypt/datakey/plaintext/state', 'decrypt': 'crypt/decrypt/state', 'other_key': 'crypt/decrypt/docs',
         'manage': 'crypt/keys/state', 'rotate': 'crypt/keys/state/rotate', 'mounts': 'sys/mounts',
         'policies': 'sys/policies/acl'}


class TestTransit:
    def _routes(self, bao, ciphertext='vault:v2:AAAA'):
        bao.routes[('GET', 'sys/mounts')] = _mounts(crypt=('transit', None))
        bao.routes[('GET', 'crypt/keys/docs')] = (200, {'data': KEY})
        bao.routes[('GET', 'crypt/keys/state')] = (200, {'data': {**KEY, 'latest_version': 1,
                                                                 'min_decryption_version': 1}})
        bao.routes[('GET', 'notes/data/outbox')] = (200, {'data': {'data': {'ciphertext': ciphertext}}})
        bao.routes[('POST', 'crypt/decrypt/docs')] = (200, {'data': {
            'plaintext': base64.b64encode('amber raven 1234'.encode()).decode()}})
        bao.routes[('GET', 'sys/policies/acl/state-only')] = (200, {})
        bao.routes[('POST', 'auth/token/create-orphan')] = (200, {'auth': {'client_token': 'probe-1'}})
        allowed = {PATHS['datakey']: ['update'], PATHS['decrypt']: ['update']}
        bao.routes[('POST', 'sys/capabilities')] = lambda r: (200, {'data': {
            path: allowed.get(path, ['deny']) for path in r['body']['paths']}})

    def test_the_keys_the_ciphertext_and_the_policy(self, bao, server, monkeypatch, tmp_path):
        self._routes(bao)
        monkeypatch.setattr(bp, 'AUDIT_FILE', str(tmp_path / 'none.log'))
        out = bp.part_transit(server, TRANSIT_SPEC)
        assert out['mount'] == {'type': 'transit', 'version': ''}
        assert out['key'] == {'status': 200, **KEY}
        assert out['state_key']['latest_version'] == 1 and out['state_key']['status'] == 200
        assert out['outbox'] == {'status': 200, 'ciphertext': True, 'version': 2, 'decrypt': 200,
                                 'plaintext': 'amber raven 1234'}
        assert out['policy'] == {'status': 200, 'token': True, 'capabilities': {
            'datakey': ['update'], 'decrypt': ['update'], 'other_key': ['deny'], 'manage': ['deny'],
            'rotate': ['deny'], 'mounts': ['deny'], 'policies': ['deny']}}
        assert out['audit'] == []
        [decrypt] = bao.sent('POST', 'crypt/decrypt/docs')
        assert decrypt['body'] == {'ciphertext': 'vault:v2:AAAA'}
        [asked] = bao.sent('POST', 'sys/capabilities')
        assert sorted(asked['body']['paths']) == sorted(PATHS.values())
        assert {'token': 'probe-1'} in [r['body'] for r in bao.sent('POST', 'auth/token/revoke')]

    @pytest.mark.parametrize('stored, version', [('', 0), ('amber raven 1234', 0), ('vault:v:AAAA', 0),
                                                 ('  vault:v1:BBBB\n', 1)])
    def test_what_is_stored_in_place_of_a_ciphertext(self, bao, server, monkeypatch, tmp_path, stored, version):
        self._routes(bao, ciphertext=stored)
        monkeypatch.setattr(bp, 'AUDIT_FILE', str(tmp_path / 'none.log'))
        outbox = bp.part_transit(server, TRANSIT_SPEC)['outbox']
        assert outbox['version'] == version and outbox['ciphertext'] is bool(stored.strip())
        # what is no ciphertext is not sent to the engine
        assert len(bao.sent('POST', 'crypt/decrypt/docs')) == (1 if version else 0)
        assert (outbox['plaintext'] is None) is (version == 0)

    def test_a_ciphertext_the_key_no_longer_reads(self, bao, server, monkeypatch, tmp_path):
        self._routes(bao, ciphertext='vault:v1:AAAA')
        bao.routes[('POST', 'crypt/decrypt/docs')] = (400, {'errors': ['ciphertext or signature version is disallowed']})
        monkeypatch.setattr(bp, 'AUDIT_FILE', str(tmp_path / 'none.log'))
        outbox = bp.part_transit(server, TRANSIT_SPEC)['outbox']
        assert outbox == {'status': 200, 'ciphertext': True, 'version': 1, 'decrypt': 400, 'plaintext': ''}

    def test_the_audit_file_is_read_for_the_data_key_of_the_state(self, bao, server, monkeypatch):
        self._routes(bao)
        monkeypatch.setattr(bp, 'AUDIT_FILE', str(MOCK / 'audit.log'))
        spec = {**TRANSIT_SPEC, 'mount': 'hazel-transit', 'state_key': 'topaz-state'}
        assert bp.part_transit(server, spec)['audit'] == [['topaz-state-only']]

    def test_nothing_there(self, server, monkeypatch, tmp_path):
        monkeypatch.setattr(bp, 'AUDIT_FILE', str(tmp_path / 'none.log'))
        out = bp.part_transit(server, TRANSIT_SPEC)
        assert out['mount'] == {} and out['key']['status'] == 404 and out['key']['latest_version'] is None
        assert out['outbox'] == {'status': 404, 'ciphertext': False, 'version': 0, 'plaintext': None}
        assert out['policy'] == {'status': 404, 'token': False} and out['audit'] == []


class TestAudit:
    PATH = 'hazel-transit/datakey/plaintext/topaz-state'

    def test_real_entries(self):
        lines = (MOCK / 'audit.log').read_text().splitlines()
        entries = [json.loads(line) for line in lines]
        # what the file holds: three requests and their three answers, one of them a data key
        assert [e['type'] for e in entries] == ['request', 'response'] * 3
        assert [bool(e.get('error')) for e in entries if e['type'] == 'response'] == [True, True, False]
        # only the answered request counts: neither the one the policy refused nor the one the engine rejected
        assert bp.audit_requests(self.PATH, str(MOCK / 'audit.log')) == [['topaz-state-only']]

    def test_another_path(self):
        assert bp.audit_requests('hazel-transit/datakey/plaintext/topaz', str(MOCK / 'audit.log')) == []
        assert bp.audit_requests('hazel-transit/decrypt/topaz-state', str(MOCK / 'audit.log')) == []

    def test_lines_that_are_no_entries(self, tmp_path):
        good = json.loads((MOCK / 'audit.log').read_text().splitlines()[-1])
        twice = dict(good, auth={'policies': ['b', 'a']})
        elsewhere = dict(good, request=dict(good['request'], path='sys/mounts', data={'note': self.PATH}))
        no_data = dict(good, response={'mount_type': 'transit'})
        audit = tmp_path / 'audit.log'
        audit.write_text("\n".join([json.dumps(good)[:200], f'"{self.PATH}"', f'[1, "{self.PATH}"]', '',
                                    json.dumps(elsewhere), json.dumps(no_data), json.dumps(twice),
                                    json.dumps(dict(good, auth=None))]) + "\n")
        assert bp.audit_requests(self.PATH, str(audit)) == [['a', 'b'], []]

    def test_no_file(self, tmp_path):
        assert bp.audit_requests(self.PATH, str(tmp_path / 'missing.log')) == []
        assert bp.audit_requests(self.PATH, str(tmp_path)) == []


# ---------------------------------------------------------------------------
# PKI
# ---------------------------------------------------------------------------

PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n'
OPENSSL = '''cat > "$FAKE/openssl-stdin"
echo "$*" > "$FAKE/openssl-args"
echo "subject=CN=corp.example internal CA"
echo "X509v3 Basic Constraints: critical"
echo "    CA:TRUE"
echo "notAfter=2036-12-21 18:30:01Z"
'''


class TestPki:
    def test_the_authority_and_the_role(self, bao, server, programs):
        programs('openssl', OPENSSL)
        bao.routes[('GET', 'sys/mounts')] = _mounts(pki=('pki', None))
        bao.routes[('GET', 'pki/ca/pem')] = PEM
        bao.routes[('GET', 'pki/roles/web')] = (200, {'data': {
            'allowed_domains': ['corp.example'], 'allow_subdomains': True, 'allow_bare_domains': False,
            'allow_any_name': False, 'allow_glob_domains': False, 'max_ttl': 259200, 'ttl': 0, 'key_type': 'rsa'}})
        out = bp.part_pki(server, {'mount': 'pki', 'role': 'web'})
        assert out['mount'] == {'type': 'pki', 'version': ''}
        assert out['ca'] == {'status': 200, 'subject': 'CN=corp.example internal CA', 'ca': True,
                             'not_after': '2036-12-21 18:30:01Z'}
        assert out['role'] == {'status': 200, 'allowed_domains': ['corp.example'], 'allow_subdomains': True,
                               'allow_bare_domains': False, 'allow_any_name': False, 'allow_glob_domains': False,
                               'max_ttl': 259200, 'ttl': 0, 'key_type': 'rsa'}
        # the certificate of an authority is public: read without a token, as a client would
        [ca] = bao.sent('GET', 'pki/ca/pem')
        assert ca['token'] is None
        assert (programs.log / 'openssl-stdin').read_text() == PEM
        assert (programs.log / 'openssl-args').read_text().split()[:2] == ['x509', '-noout']

    def test_a_mount_without_an_authority(self, bao, server, programs):
        programs('openssl', 'touch "$FAKE/openssl-ran"\n')
        bao.routes[('GET', 'sys/mounts')] = _mounts(pki=('pki', None))
        bao.routes[('GET', 'pki/ca/pem')] = (204, {})
        out = bp.part_pki(server, {'mount': 'pki', 'role': 'web'})
        assert out['ca'] == {'status': 204} and out['role']['status'] == 404
        bao.routes[('GET', 'pki/ca/pem')] = 'not a certificate'
        assert bp.part_pki(server, {'mount': 'pki', 'role': 'web'})['ca'] == {'status': 200}
        assert not (programs.log / 'openssl-ran').exists()

    def test_a_certificate_that_is_no_authority(self, bao, server, programs):
        programs('openssl', 'cat > /dev/null\necho "subject=CN=www.corp.example"\necho "    CA:FALSE"\n')
        bao.routes[('GET', 'pki/ca/pem')] = PEM
        assert bp.part_pki(server, {'mount': 'pki', 'role': 'web'})['ca'] == {
            'status': 200, 'subject': 'CN=www.corp.example', 'ca': False, 'not_after': ''}

    def test_no_openssl(self, bao, server, monkeypatch, tmp_path):
        monkeypatch.setenv('PATH', str(tmp_path))
        bao.routes[('GET', 'pki/ca/pem')] = PEM
        assert bp.part_pki(server, {'mount': 'pki', 'role': 'web'})['ca'] == {'status': 200}
