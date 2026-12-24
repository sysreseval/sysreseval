"""lib/bao_app.py: the demo application of the OpenBao lab.

The application is run for real: in this process against a small stand-in of the OpenBao API (the AppRole
login and the read of a KV version 2 secret, over plain HTTP), and as a child process for its command line
(the key in the environment, the TLS service of the bonus with a certificate made for the test).
"""
import hashlib
import hmac
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import bao_app  # noqa: E402

APP = _REPO / 'lib' / 'bao_app.py'
KEY = 'k' * 32


class FakeBao:
    """What the application asks an OpenBao server: an AppRole login, then the secret."""

    def __init__(self):
        self.role_id, self.secret_id = 'role-1', 'secret-1'
        self.secret = {'api_key': KEY}
        self.lease = 600
        self.requests = []
        self.tokens = 0
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def _send(self, code, document):
                body = json.dumps(document).encode()
                self.send_response(code)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get('Content-Length') or 0)) or b'{}')
                fake.requests.append(('POST', self.path, body, self.headers.get('X-Vault-Token')))
                if self.path != '/v1/auth/approle/login':
                    return self._send(404, {'errors': ['no handler for route']})
                if (body.get('role_id'), body.get('secret_id')) != (fake.role_id, fake.secret_id):
                    return self._send(400, {'errors': ['invalid role or secret ID']})
                fake.tokens += 1
                self._send(200, {'auth': {'client_token': f'token-{fake.tokens}', 'lease_duration': fake.lease,
                                          'policies': ['default', 'shop-app'],
                                          'metadata': {'role_name': 'shop-role'}}})

            def do_GET(self):
                fake.requests.append(('GET', self.path, None, self.headers.get('X-Vault-Token')))
                if self.path != '/v1/apps/data/shop/config':
                    return self._send(404, {'errors': []})
                if self.headers.get('X-Vault-Token') != f'token-{fake.tokens}':
                    return self._send(403, {'errors': ['permission denied']})
                self._send(200, {'data': {'data': fake.secret, 'metadata': {'version': 1}}})

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def address(self):
        return f'http://127.0.0.1:{self.server.server_address[1]}'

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
def identity(tmp_path):
    role, secret = tmp_path / 'role-id', tmp_path / 'secret-id'
    role.write_text('role-1\n')
    secret.write_text('secret-1\n')
    return role, secret


def _env(bao, identity, **more):
    return {'APP_NAME': 'shop', 'BAO_ADDR': bao.address, 'BAO_ROLE_ID_FILE': str(identity[0]),
            'BAO_SECRET_ID_FILE': str(identity[1]), 'BAO_SECRET_MOUNT': 'apps', 'BAO_SECRET_PATH': 'shop/config',
            **more}


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class TestProof:
    def test_proof_is_an_hmac_sha256_of_the_nonce(self):
        assert bao_app.proof_of('secret', 'abc') == hmac.new(b'secret', b'abc', hashlib.sha256).hexdigest()
        assert bao_app.proof_of('secret', 'abc') != bao_app.proof_of('other', 'abc')
        assert bao_app.proof_of('secret', 'abc') != bao_app.proof_of('secret', 'abd')


class TestSettings:
    def test_where_the_key_comes_from(self):
        assert bao_app.Settings({}).source == bao_app.SOURCE_NONE
        assert bao_app.Settings({'API_KEY': 'x'}).source == bao_app.SOURCE_ENVIRONMENT
        # with an OpenBao address the key of the environment is ignored
        assert bao_app.Settings({'API_KEY': 'x', 'BAO_ADDR': 'https://bao:8200/'}).source == bao_app.SOURCE_OPENBAO
        assert bao_app.Settings({'BAO_ADDR': 'https://bao:8200/'}).address == 'https://bao:8200'

    def test_defaults(self):
        settings = bao_app.Settings({})
        assert (settings.name, settings.port, settings.key, settings.auth_mount) == ('app', 8080, 'api_key', 'approle')
        assert bao_app.Settings({'APP_PORT': '9000', 'BAO_SECRET_MOUNT': '/apps/'}).port == 9000
        assert bao_app.Settings({'BAO_SECRET_MOUNT': '/apps/', 'BAO_SECRET_PATH': '/shop/config/'}).mount == 'apps'

    def test_what_is_missing(self):
        assert bao_app.Settings({'BAO_ADDR': 'x'}).missing() == [
            'BAO_ROLE_ID_FILE', 'BAO_SECRET_ID_FILE', 'BAO_SECRET_MOUNT', 'BAO_SECRET_PATH']
        assert bao_app.Settings({'BAO_ROLE_ID_FILE': 'a', 'BAO_SECRET_ID_FILE': 'b', 'BAO_SECRET_MOUNT': 'c',
                                 'BAO_SECRET_PATH': 'd'}).missing() == []


class TestKeySource:
    def test_the_key_of_the_environment(self):
        source = bao_app.KeySource(bao_app.Settings({'API_KEY': KEY, 'APP_NAME': 'shop'}))
        assert source.status() == {'service': 'shop', 'source': 'environment', 'ready': True}
        assert source.secret == KEY

    def test_no_key_at_all(self):
        source = bao_app.KeySource(bao_app.Settings({}))
        status = source.status()
        assert status['ready'] is False and status['source'] == 'none' and 'API_KEY' in status['error']

    def test_login_then_read(self, bao, identity):
        source = bao_app.KeySource(bao_app.Settings(_env(bao, identity)))
        status = source.status()
        assert status == {'service': 'shop', 'source': 'openbao', 'ready': True, 'role': 'shop-role',
                          'policies': ['default', 'shop-app'], 'address': bao.address, 'secret': 'apps/shop/config'}
        assert source.secret == KEY
        assert [(m, p) for m, p, _b, _t in bao.requests] == [('POST', '/v1/auth/approle/login'),
                                                               ('GET', '/v1/apps/data/shop/config')]
        # the identifiers are sent without the newline of their files; the secret is read with the token
        assert bao.requests[0][2] == {'role_id': 'role-1', 'secret_id': 'secret-1'}
        assert bao.requests[0][3] is None and bao.requests[1][3] == 'token-1'

    def test_the_status_never_shows_the_key(self, bao, identity):
        source = bao_app.KeySource(bao_app.Settings(_env(bao, identity)))
        assert KEY not in json.dumps(source.status())

    def test_the_key_is_kept_until_the_token_is_about_to_end(self, bao, identity):
        clock = Clock()
        source = bao_app.KeySource(bao_app.Settings(_env(bao, identity)), clock=clock)
        source.refresh()
        clock.now += bao.lease - bao_app.RENEW_MARGIN - 1
        source.refresh()
        assert bao.tokens == 1
        # a key changed in OpenBao is taken at the next login, without a restart
        bao.secret = {'api_key': 'n' * 32}
        clock.now += 2
        source.refresh()
        assert bao.tokens == 2 and source.secret == 'n' * 32

    def test_a_refused_login(self, bao, identity):
        identity[1].write_text('another-secret\n')
        clock = Clock()
        source = bao_app.KeySource(bao_app.Settings(_env(bao, identity)), clock=clock)
        status = source.status()
        assert status['ready'] is False and status['role'] == '' and status['policies'] == []
        assert 'HTTP 400' in status['error'] and 'invalid role or secret ID' in status['error']
        # not tried again at each request, then tried again
        source.refresh()
        assert len(bao.requests) == 1
        identity[1].write_text('secret-1\n')
        clock.now += bao_app.RETRY_AFTER + 0.1
        assert source.status()['ready'] is True and 'error' not in source.status()

    def test_a_file_of_the_identity_is_missing(self, bao, identity):
        identity[0].unlink()
        status = bao_app.KeySource(bao_app.Settings(_env(bao, identity))).status()
        assert status['ready'] is False and str(identity[0]) in status['error'] and bao.requests == []

    def test_settings_are_missing(self, bao, identity):
        env = _env(bao, identity)
        del env['BAO_SECRET_PATH']
        status = bao_app.KeySource(bao_app.Settings(env)).status()
        assert status['ready'] is False and status['error'] == 'not set: BAO_SECRET_PATH' and bao.requests == []

    def test_a_secret_without_the_key(self, bao, identity):
        bao.secret = {'password': 'x'}
        status = bao_app.KeySource(bao_app.Settings(_env(bao, identity))).status()
        assert status['ready'] is False and 'has no key api_key' in status['error']

    def test_another_key_name_and_another_mount_of_the_method(self, bao, identity):
        bao.secret = {'token': KEY}
        source = bao_app.KeySource(bao_app.Settings(_env(bao, identity, BAO_SECRET_KEY='token')))
        assert source.status()['ready'] is True and source.secret == KEY
        other = bao_app.KeySource(bao_app.Settings(_env(bao, identity, BAO_AUTH_MOUNT='machines')))
        assert other.status()['ready'] is False and bao.requests[-1][1] == '/v1/auth/machines/login'

    def test_a_server_that_does_not_answer(self, identity):
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        env = {'BAO_ADDR': f'http://127.0.0.1:{port}', 'BAO_ROLE_ID_FILE': str(identity[0]),
               'BAO_SECRET_ID_FILE': str(identity[1]), 'BAO_SECRET_MOUNT': 'apps', 'BAO_SECRET_PATH': 'shop/config'}
        status = bao_app.KeySource(bao_app.Settings(env)).status()
        assert status['ready'] is False and status['error'].startswith('POST auth/approle/login: ')


@pytest.fixture()
def served():
    """The HTTP service of the application for a key source, in this process: `served(source)` -> get(path)."""
    servers = []

    def start(source):
        server = ThreadingHTTPServer(('127.0.0.1', 0), bao_app.make_handler(source))
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        servers.append((server, thread))

        def get(path):
            try:
                with urllib.request.urlopen(f'http://127.0.0.1:{server.server_address[1]}{path}', timeout=5) as r:
                    return r.status, json.loads(r.read())
            except urllib.error.HTTPError as error:
                return error.code, json.loads(error.read())
        return get

    yield start
    for server, thread in servers:
        server.shutdown()
        server.server_close()
        thread.join(5)


class TestPages:
    def test_the_three_pages(self, served, bao, identity):
        get = served(bao_app.KeySource(bao_app.Settings(_env(bao, identity))))
        assert get('/') == (200, {'service': 'shop', 'source': 'openbao'})
        code, status = get('/status')
        assert code == 200 and status['ready'] is True and status['role'] == 'shop-role'
        assert get('/proof?nonce=abc123') == (200, {'nonce': 'abc123', 'proof': bao_app.proof_of(KEY, 'abc123')})

    def test_the_proof_needs_a_nonce_and_a_key(self, served, bao, identity):
        get = served(bao_app.KeySource(bao_app.Settings(_env(bao, identity))))
        assert get('/proof') == (400, {'error': 'nonce missing'})
        assert get('/proof?other=1')[0] == 400
        assert get('/nothing') == (404, {'error': 'not found'})
        identity[1].write_text('wrong\n')
        get = served(bao_app.KeySource(bao_app.Settings(_env(bao, identity))))
        code, document = get('/proof?nonce=abc')
        assert code == 503 and 'invalid role or secret ID' in document['error'] and 'proof' not in document

    def test_no_page_holds_the_key(self, served):
        get = served(bao_app.KeySource(bao_app.Settings({'API_KEY': KEY})))
        for path in ('/', '/status', '/proof?nonce=n'):
            assert KEY not in json.dumps(get(path)[1])


def _free_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def _wait_for(port, process, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if process.poll() is not None:
            return False
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


@pytest.fixture()
def child():
    """Run the application as a child process: `child(args, env)` -> the process; ended by the fixture."""
    started = []

    def start(args, env):
        process = subprocess.Popen([sys.executable, str(APP), *args], env={'PATH': os.environ.get('PATH', ''), **env},
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        started.append(process)
        return process

    yield start
    for process in started:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(10)
        process.stdout.close()
        process.stderr.close()


class TestCommandLine:
    def test_the_service_with_a_key_in_its_environment(self, child):
        port = _free_port()
        process = child([], {'API_KEY': KEY, 'APP_PORT': str(port), 'APP_NAME': 'shop'})
        assert _wait_for(port, process)
        with urllib.request.urlopen(f'http://127.0.0.1:{port}/proof?nonce=n1', timeout=5) as answer:
            assert json.loads(answer.read()) == {'nonce': 'n1', 'proof': bao_app.proof_of(KEY, 'n1')}
        with urllib.request.urlopen(f'http://127.0.0.1:{port}/status', timeout=5) as answer:
            assert json.loads(answer.read()) == {'ready': True, 'service': 'shop', 'source': 'environment'}

    def test_the_service_starts_without_a_key_and_says_so(self, child):
        port = _free_port()
        process = child(['--port', str(port)], {})
        assert _wait_for(port, process)
        with urllib.request.urlopen(f'http://127.0.0.1:{port}/status', timeout=5) as answer:
            assert json.loads(answer.read())['ready'] is False

    def test_tls_refuses_to_start_without_its_files(self, child, tmp_path):
        process = child(['--tls', str(tmp_path / 'no.crt'), str(tmp_path / 'no.key'), '--port', str(_free_port())], {})
        assert process.wait(15) == 1
        assert 'cannot use' in process.stderr.read()

    def test_the_tls_service_presents_its_certificate(self, child, tmp_path):
        tls = pytest.importorskip('tls')
        ca_cert, ca_key = tls.generate_ca_pem('test CA')
        cert, key = tls.generate_server_cert_pem(ca_cert, ca_key, 'portal.corp.example')
        (tmp_path / 'ca.pem').write_text(ca_cert)
        (tmp_path / 'portal.crt').write_text(cert)
        (tmp_path / 'portal.key').write_text(key)
        port = _free_port()
        process = child(['--tls', str(tmp_path / 'portal.crt'), str(tmp_path / 'portal.key'), '--port', str(port)],
                        {'APP_NAME': 'portal'})
        assert _wait_for(port, process)
        context = ssl.create_default_context(cafile=str(tmp_path / 'ca.pem'))
        with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname='portal.corp.example') as secured:
                secured.sendall(b'GET / HTTP/1.0\r\n\r\n')
                answer = b''
                while chunk := secured.recv(4096):
                    answer += chunk
        assert answer.startswith(b'HTTP/1.0 200') and json.loads(answer.split(b'\r\n\r\n', 1)[1]) == {
            'service': 'portal', 'tls': True}
        # a key that is not the one of the certificate: no service
        other_cert, other_key = tls.generate_server_cert_pem(ca_cert, ca_key, 'other.corp.example')
        (tmp_path / 'other.key').write_text(other_key)
        broken = child(['--tls', str(tmp_path / 'portal.crt'), str(tmp_path / 'other.key'), '--port',
                        str(_free_port())], {})
        assert broken.wait(15) == 1
