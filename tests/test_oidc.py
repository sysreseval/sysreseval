"""lib/oidc.py, lib/oidc_probe.py and lib/oidc_app.py: the single sign-on lab's library, browser and application.

- The library: tokens (signed, altered, read, checked), the documents and the sites of a provider, the parsers.
- The browser of the evaluation meets a small provider and its sites, played by an HTTP server of this process:
  redirects, cookies, the login page, the pages that post themselves, the sign-outs.
- The application: its faults and its protections, with a provider whose answers are written here.  Its checks of a
  token are done by ``jwcrypto``, which the lab machines have and a test host may not: those tests are then skipped.
"""
import base64
import configparser
import hashlib
import hmac
import http.cookiejar
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import oidc  # noqa: E402
import oidc_app  # noqa: E402
import oidc_probe  # noqa: E402

FAR = 4102444800


@pytest.fixture(scope='module')
def keys():
    """Two RSA key pairs."""
    return oidc.generate_signing_key(), oidc.generate_signing_key()


# ---------------------------------------------------------------------------
# tokens
# ---------------------------------------------------------------------------


class TestTokens:
    CLAIMS = {'iss': 'https://sso.example.com/', 'aud': 'shop', 'sub': 'carol', 'exp': FAR}

    def test_base64url(self):
        assert oidc.b64url(b'\xfb\xff') == '-_8' and oidc.b64url('a') == 'YQ'
        for size in range(5):
            assert oidc.b64url_decode(oidc.b64url(bytes(range(size)))) == bytes(range(size))

    def test_a_token_is_the_same_each_time(self, keys):
        # grade() writes the tokens in its commands: they must not change between two passes
        first, second = (oidc.sign_token(self.CLAIMS, keys[0][0], 'k1') for _ in range(2))
        assert first == second
        header, claims = oidc.read_token(first)
        assert header == {'alg': 'RS256', 'kid': 'k1', 'typ': 'JWT'} and claims == self.CLAIMS

    def test_who_signed(self, keys):
        token = oidc.sign_token(self.CLAIMS, keys[0][0], 'k1')
        assert oidc.token_signed_by(token, keys[0][1]) is True
        assert oidc.token_signed_by(token, keys[1][1]) is False
        assert oidc.token_signed_by(oidc.altered_token(token, sub='mallory'), keys[0][1]) is False

    def test_an_altered_token_keeps_its_signature(self, keys):
        token = oidc.sign_token(self.CLAIMS, keys[0][0], 'k1')
        changed = oidc.altered_token(token, sub='mallory')
        assert oidc.read_token(changed)[1] == {**self.CLAIMS, 'sub': 'mallory'}
        assert changed.split('.')[2] == token.split('.')[2] and changed.split('.')[0] == token.split('.')[0]

    def test_the_forged_algorithms(self, keys):
        none = oidc.sign_token(self.CLAIMS, '', 'k1', 'none')
        assert none.endswith('.') and oidc.read_token(none)[0]['alg'] == 'none'
        shared = oidc.sign_token(self.CLAIMS, keys[0][1], 'k1', 'HS256')
        signed, _, signature = shared.rpartition('.')
        assert oidc.b64url_decode(signature) == hmac.new(keys[0][1].encode(), signed.encode(), hashlib.sha256).digest()
        for forged in (none, shared):
            assert oidc.token_signed_by(forged, keys[0][1]) is False
        with pytest.raises(ValueError):
            oidc.sign_token(self.CLAIMS, keys[0][0], 'k1', 'ES256')

    def test_a_token_without_a_key_name(self, keys):
        assert 'kid' not in oidc.read_token(oidc.sign_token(self.CLAIMS, keys[0][0], None))[0]

    @pytest.mark.parametrize('junk', ['', 'a.b', 'a.b.c', 'a.b.c.d', None, 12, {'a': 1}, 'W10.W10.', '!!.??.',
                                      'e30.W10.x'])
    def test_what_is_not_a_token(self, junk, keys):
        assert oidc.read_token(junk) == ({}, {})
        assert oidc.token_signed_by(junk, keys[0][1]) is False

    def test_a_signature_that_is_not_base64(self, keys):
        token = oidc.sign_token(self.CLAIMS, keys[0][0], 'k1').rpartition('.')[0]
        for signature in ('', 'x', 'AAAA'):
            assert oidc.token_signed_by(f'{token}.{signature}', keys[0][1]) is False

    def test_a_key_set(self, keys):
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        document = oidc.jwks({'k1': keys[0][1], 'k2': keys[1][1]})
        assert [k['kid'] for k in document['keys']] == ['k1', 'k2']
        for entry, (_, public) in zip(document['keys'], keys):
            numbers = load_pem_public_key(public.encode()).public_numbers()
            assert int.from_bytes(oidc.b64url_decode(entry['n'])) == numbers.n
            assert int.from_bytes(oidc.b64url_decode(entry['e'])) == numbers.e
            assert (entry['kty'], entry['alg'], entry['use']) == ('RSA', 'RS256', 'sig')

    @pytest.mark.parametrize('aud,expected', [('a', ['a']), (['a', 'b'], ['a', 'b']), (['a', 3], ['a']), (None, []),
                                              ({'a': 1}, [])])
    def test_audiences(self, aud, expected):
        assert oidc.audiences({'aud': aud}) == expected and oidc.audiences({}) == []

    def test_a_saved_reply(self):
        reply = {'access_token': 'x', 'id_token': 'a.b.c'}
        text = json.dumps(reply)
        assert oidc.parse_token_reply(text) == reply
        assert oidc.parse_token_reply(json.dumps(reply, indent=2) + '\n') == reply      # after `jq .`
        assert oidc.parse_token_reply(f'HTTP/1.1 200 OK\nServer: x\n\n{text}\nmore') == reply      # `curl -i`
        for junk in (None, '', 'nothing', '{', '["a"]', '{"a": ', '"text"'):
            assert oidc.parse_token_reply(junk) == {}, junk


# ---------------------------------------------------------------------------
# the provider
# ---------------------------------------------------------------------------

DIRECTORY = {'server': 'ldap://ldap', 'base': 'ou=people,dc=x', 'groups': 'ou=groups,dc=x', 'dn': 'cn=sso',
             'password': 'secret'}


def _config(**kwargs):
    clients = [oidc.Client('shop', ('https://a/back', 'https://b/back'), 's3cret', {'name': 'cn'},
                           {'badge': 'badge'}, code_seconds=600),
               oidc.Client('phone', ('https://c/back',))]
    return oidc.provider_config(portal='https://sso.example.com/', domain='example.com', directory=DIRECTORY,
                                key=('PRIVATE', 'PUBLIC'), kid='k1', clients=clients, **kwargs)


class TestProvider:
    def test_the_clients(self):
        options = _config()['oidcRPMetaDataOptions']
        prefix = 'oidcRPMetaDataOptions'
        shop, phone = options['shop'], options['phone']
        assert shop[prefix + 'ClientSecret'] == 's3cret' and prefix + 'Public' not in shop
        assert shop[prefix + 'RedirectUris'] == 'https://a/back https://b/back'
        assert shop[prefix + 'AuthorizationCodeExpiration'] == 600
        assert phone[prefix + 'Public'] == 1 and phone[prefix + 'RequirePKCE'] == 1
        assert prefix + 'ClientSecret' not in phone and prefix + 'AuthorizationCodeExpiration' not in phone
        # without an algorithm the token endpoint answers server_error
        assert {o[prefix + 'IDTokenSignAlg'] for o in options.values()} == {'RS256'}

    def test_the_claims_follow_the_scopes(self):
        config = _config(macros={'badge': 'a "word"'})
        assert config['oidcServiceIgnoreScopeForClaims'] == 0
        assert config['oidcRPMetaDataExportedVars'] == {'shop': {'name': 'cn'}, 'phone': {}}
        assert config['oidcRPMetaDataOptionsExtraClaims']['shop'] == {'badge': 'badge'}
        assert config['macros'] == {'badge': '"a \\"word\\""'}          # a Perl expression: a quoted text

    def test_the_accounts_and_the_keys(self):
        config = _config()
        assert (config['authentication'], config['userDB'], config['passwordDB']) == ('LDAP', 'Same', 'Null')
        assert (config['managerDn'], config['managerPassword']) == ('cn=sso', 'secret')
        assert (config['oidcServicePrivateKeySig'], config['oidcServicePublicKeySig']) == ('PRIVATE', 'PUBLIC')
        # two portals of one domain must not share the name of their cookie
        assert config['cookieName'] != 'lemonldap'

    def test_saml_only_when_there_is_a_service_provider(self):
        assert not [k for k in _config() if 'saml' in k.lower()]
        config = _config(saml=('CERT', 'KEY'), service_providers={'photos': '<xml/>'},
                         saml_attributes={'uid': 'uid', 'mail': 'mail'})
        assert (config['samlServicePublicKeySig'], config['samlServicePrivateKeySig']) == ('CERT', 'KEY')
        assert config['samlSPMetaDataXML'] == {'photos': {'samlSPMetaDataXML': '<xml/>'}}
        assert config['samlSPMetaDataExportedAttributes'] == {'photos': {'uid': '1;uid;;', 'mail': '1;mail;;'}}

    def test_the_document_is_json(self):
        assert json.loads(json.dumps(_config())) == _config()

    def test_the_portal_site(self):
        text = oidc.provider_portal_site('sso.example.com', '/c.crt', '/c.key')
        assert 'ServerName sso.example.com' in text and 'SSLCertificateFile /c.crt' in text
        assert 'RewriteCond "%{REQUEST_URI}"' in text and '{' not in text.replace('%{REQUEST_URI}', '')

    def test_the_api_opens_the_given_names_only(self):
        text = oidc.provider_api_site('sso.example.com', '/c.crt', '/c.key', ['wiki', 'news'], '/users')
        [pattern] = re.findall(r'<LocationMatch "(.*)">', text)
        for path in ('', '/wiki', '/news'):
            assert re.search(pattern, oidc.API_PATH + path) and re.search(pattern, '/api.fcgi' + oidc.API_PATH + path)
        for path in ('/shop', '/wiki2', '/wiki/more', '/wiki,shop', 'x', '/findByClientId'):
            assert not re.search(pattern, oidc.API_PATH + path), path
        assert not re.search(pattern, '/api/v1/providers/saml/sp')
        assert 'Require all denied' in text and 'AuthUserFile /users' in text and f'*:{oidc.API_PORT}' in text

    @pytest.mark.parametrize('names', [[], ['a|b'], ['.*'], ['ok', '']])
    def test_the_names_of_the_api_are_plain(self, names):
        with pytest.raises(ValueError):
            oidc.provider_api_site('h', 'c', 'k', names, 'u')

    def test_a_password_file(self):
        assert oidc.basic_auth_line('web', 'pw') == \
            f"web:{{SHA}}{base64.b64encode(hashlib.sha1(b'pw').digest()).decode()}\n"

    def test_the_directory(self):
        people = [oidc.Person('carol', 'Carol', 'Dean', 'carol@acme.example', 'pw1'),
                  oidc.Person('dave', 'Dave', 'Eck', 'dave@acme.example', 'pw2')]
        assert people[0].name == 'Carol Dean' and oidc.suffix_of('acme.example') == 'dc=acme,dc=example'
        ldif = oidc.directory_ldif('acme.example', people, {'staff': ['carol', 'dave'], 'sales': ['dave']},
                                   'cn=sso,ou=services,dc=acme,dc=example', 'pw3')
        for dn in ('uid=carol,ou=people', 'cn=sales,ou=groups', 'cn=sso,ou=services'):
            assert f'dn: {dn},dc=acme,dc=example\n' in ldif
        assert ldif.count('member: uid=dave,ou=people') == 2 and ldif.count('member: uid=carol,ou=people') == 1
        assert not re.search(r'\bpw[123]\b', ldif)                      # hashed

    def test_the_metadata_of_a_service_provider(self):
        text = oidc.sp_metadata('https://p/saml/metadata', 'https://p/saml',
                                '-----BEGIN CERTIFICATE-----\nAAA\nBBB\n-----END CERTIFICATE-----\n')
        root = ET.fromstring(text.encode())
        md, ds = '{urn:oasis:names:tc:SAML:2.0:metadata}', '{http://www.w3.org/2000/09/xmldsig#}'
        assert root.get('entityID') == 'https://p/saml/metadata'
        assert root.find(f'.//{ds}X509Certificate').text == 'AAABBB'
        assert root.find(f'.//{md}AssertionConsumerService').get('Location') == 'https://p/saml/postResponse'


# ---------------------------------------------------------------------------
# the tool and Apache's directives
# ---------------------------------------------------------------------------


class TestCommandsAndParsers:
    def test_the_command_of_the_tool(self):
        spec = {'portal': 'https://sso/', 'member': ['carol', "p'w $x"]}
        command = oidc.probe_cmd('site', spec)
        assert command == oidc.probe_cmd('site', dict(reversed(spec.items())))      # the same on every pass
        program, path, part, encoded = command.split(' ')
        assert (program, path, part) == ('python3', oidc.PROBE_PATH, 'site')
        assert json.loads(base64.b64decode(encoded)) == spec
        with pytest.raises(ValueError):
            oidc.probe_cmd('everything', spec)
        assert set(oidc.PROBE_PARTS) == set(oidc_probe.PARTS)

    def test_the_document_of_the_tool(self):
        assert oidc.parse_probe('a warning\n{"a": 1}\n') == {'a': 1}
        for junk in (None, '', 'Traceback', '{"a": ', '[1]'):
            assert oidc.parse_probe(junk) == {}, junk

    def test_at(self):
        document = {'a': {'b': None, 'c': 0}}
        assert oidc.at(document, 'a', 'c') == 0 and oidc.at(document, 'a', 'b', default=1) is None
        assert oidc.at(document, 'a', 'x') is None and oidc.at(document, 'a', 'c', 'd', default=2) == 2
        assert oidc.at(None, 'a') is None and oidc.at([1], 0, default=3) == 3

    @pytest.fixture()
    def apache(self, tmp_path):
        """The command of the directives, run on a tree of files and with an `apache2ctl` of the test."""
        etc = tmp_path / 'apache2'
        for d in ('mods-enabled', 'conf-enabled', 'sites-enabled', 'sites-available'):
            (etc / d).mkdir(parents=True)
        (etc / 'apache2.conf').write_text('# OIDCClientID no\n')
        tools = tmp_path / 'bin'
        tools.mkdir()

        def run(valid=True):
            (tools / 'apache2ctl').write_text(f"#!/bin/sh\nexit {0 if valid else 1}\n")
            (tools / 'apache2ctl').chmod(0o755)
            command = oidc.oidc_directives_cmd().replace('/etc/apache2', str(etc))
            done = subprocess.run(['sh', '-c', command], capture_output=True, text=True, timeout=20,
                                  env={**os.environ, 'PATH': f"{tools}{os.pathsep}{os.environ['PATH']}"})
            return oidc.parse_directives(done.stdout)
        return etc, run

    def test_the_directives_of_the_enabled_files(self, apache):
        etc, run = apache
        available = etc / 'sites-available' / 'wiki.conf'
        available.write_text('<VirtualHost *:443>\n    OIDCScope "openid email"\n  oidcsessionmaxduration   7200  \n'
                             '#   OIDCRemoteUserClaim sub\n    ServerName OIDCx\n</VirtualHost>\n')
        assert run() == {}                                              # not enabled
        (etc / 'sites-enabled' / 'wiki.conf').symlink_to(available)
        assert run() == {'oidcscope': ['openid email'], 'oidcsessionmaxduration': ['7200']}
        (etc / 'conf-enabled' / 'more.conf').write_text('OIDCSessionMaxDuration 60\n')
        assert sorted(run()['oidcsessionmaxduration']) == ['60', '7200']
        assert run(valid=False) == {}                                   # Apache would not start

    def test_firefox_trusts_the_company(self):
        policies = json.loads(oidc.firefox_policies())['policies']
        assert policies['Certificates'] == {'Install': [oidc.CA_FILE]}

    def test_the_sources_are_the_files(self):
        assert oidc.app_source() == Path(oidc_app.__file__).read_text()
        assert oidc.probe_source() == Path(oidc_probe.__file__).read_text()


# ---------------------------------------------------------------------------
# the browser of the evaluation
# ---------------------------------------------------------------------------

PASSWORDS = {'carol': 'right', 'dave': 'right'}
LOGIN_PAGE = """<form action="/other"><input name="search"></form>
<form method="POST" action="/sso/login"><input type="hidden" name="url" value="{url}">
<input name="user"><input type="password" name="password"><button type="submit" name="go">Sign in</button></form>"""
AGREE_PAGE = """<form method="post" action="agree"><input type="hidden" name="confirm" value="1">
<input type="hidden" name="url" value="{url}"></form>"""
# the menu of a signed-in portal: its password fields are not a login page
MENU_PAGE = """<form method="post" action="/sso/change"><input type="password" name="oldpassword">
<input type="password" name="newpassword"><input type="password" name="confirmpassword"></form>"""


class FakeCompany:
    """A provider under /sso/ and two sites under /one/ and /two/, on one server: each has a cookie of its own."""

    def __init__(self):
        self.sessions, self.codes, self.signed_in = {}, {}, {'one': set(), 'two': set()}
        self.back_channel, self.close_provider, self.saml, self.consent = True, True, False, False
        self.registered = set()                     # the redirect addresses of the application
        self.posts = []
        company = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def answer(self, status, body='', location=None, cookie=None):
                self.send_response(status)
                if location:
                    self.send_header('Location', location)
                if cookie:
                    self.send_header('Set-Cookie', cookie + '; Path=/')
                self.send_header('Content-Length', str(len(body.encode())))
                self.end_headers()
                self.wfile.write(body.encode())

            def cookie(self, name):
                found = re.search(rf'\b{name}=(\w+)', self.headers.get('Cookie') or '')
                return found.group(1) if found else None

            def do_POST(self):
                form = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers['Content-Length'])).decode()))
                company.posts.append((self.path, form))
                if self.path == '/sso/login':
                    if PASSWORDS.get(form.get('user')) != form.get('password'):
                        return self.answer(200, LOGIN_PAGE.format(url=form.get('url', '')))
                    key = f"s{len(company.sessions)}"
                    company.sessions[key] = form['user']
                    return self.answer(302, location=form['url'], cookie=f'lemonldap={key}')
                if self.path == '/sso/agree':
                    return self.answer(302, location=form['url'] + '&agreed=1')
                if self.path.startswith('/one/assertion'):
                    return self.enter('one', form['SAMLResponse'])
                self.answer(404)

            def enter(self, site, user, page='page'):
                key = f'{user}{len(company.codes)}{len(company.sessions)}'
                company.signed_in[site].add(key)
                company.codes[key] = user
                self.answer(302, location=f'/{site}/{page}/', cookie=f'{site}={key}')

            def do_GET(self):
                path, _, query = self.path.partition('?')
                query = dict(urllib.parse.parse_qsl(query))
                user = company.sessions.get(self.cookie('lemonldap'))
                if path == '/loop':
                    return self.answer(302, location='/loop')
                if path == '/sso/.well-known/openid-configuration':
                    base = company.base + '/sso/'
                    return self.answer(200, json.dumps({'issuer': base, 'jwks_uri': base + 'jwks',
                                                        'authorization_endpoint': base + 'oauth2/authorize'}))
                if path == '/sso/jwks':
                    return self.answer(200, json.dumps({'keys': [{'kty': 'RSA', 'use': 'sig', 'kid': 'k1', 'n': 'x'}]}))
                if path == '/sso/oauth2/authorize':
                    if not user:
                        return self.answer(200, LOGIN_PAGE.format(url=self.path.replace('&', '&amp;')))
                    if query['redirect_uri'] not in company.registered:
                        return self.answer(200, 'Your redirect address is refused.')
                    return self.answer(302, location=f"{query['redirect_uri']}?code={user}&state={query['state']}")
                if path == '/sso/':
                    return self.answer(200, MENU_PAGE if user else LOGIN_PAGE.format(url='/sso/'))
                if path == '/sso/authorize':
                    if not user:
                        return self.answer(200, LOGIN_PAGE.format(url=self.path.replace('&', '&amp;')))
                    if company.consent and 'agreed' not in query:
                        return self.answer(200, AGREE_PAGE.format(url=self.path))
                    if company.saml:
                        return self.answer(200, '<form method="post" action="/one/assertion"><input type="hidden" '
                                                f'name="SAMLResponse" value="{user}"></form>')
                    return self.answer(302, location=f"{query['back']}?code={user}&page={query['page']}")
                if path == '/sso/logout':
                    if company.close_provider:
                        company.sessions.pop(self.cookie('lemonldap'), None)
                    if company.back_channel:
                        company.signed_in['two'].clear()
                    return self.answer(302, location=query['back'])
                site, _, page = path[1:].partition('/')
                visitor = company.codes.get(self.cookie(site)) if self.cookie(site) in company.signed_in.get(site, ()) \
                    else None
                if page == 'callback':
                    return self.enter(site, query['code'], query['page'])
                if page == 'logout':
                    company.signed_in[site].discard(self.cookie(site))
                    return self.answer(302, location=f'/sso/logout?back=/{site}/bye.html')
                if page in ('page/', 'group/'):
                    if not visitor:
                        return self.answer(302, location=f'/sso/authorize?back=/{site}/callback&page={page[:-1]}')
                    if page == 'group/' and visitor != 'carol':
                        return self.answer(403, 'Forbidden')
                    name = self.headers.get('X-Name') or f'{visitor} &amp; co'
                    return self.answer(200, f'<pre>\nlogin: {visitor}\nname: {name}\nmail: -\n</pre>')
                self.answer(200 if page in ('', 'bye.html') else 404, 'A page.')

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.server.daemon_threads = True
        self.base = f'http://127.0.0.1:{self.server.server_port}'
        threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def company(monkeypatch):
    for name in ('http_proxy', 'https_proxy', 'all_proxy'):
        monkeypatch.delenv(name, raising=False)
    fake = FakeCompany()
    yield fake
    fake.close()


CAROL, DAVE = ('carol', 'right'), ('dave', 'right')


class TestBrowser:
    def test_a_sign_in(self, company):
        browser = oidc_probe.Browser()
        page = browser.open(company.base + '/one/page/', *CAROL)
        assert oidc_probe.shown(page) == {'status': 200, 'url': company.base + '/one/page/', 'asked': False,
                                          'login': 'carol', 'name': 'carol & co', 'mail': '-'}
        assert browser.passwords == 1
        assert [status for status, _ in browser.trace] == [302, 200, 302, 302, 302, 200]
        # the hidden field came back as it was, its entities decoded; neither the button nor another form
        assert company.posts == [('/sso/login', {'url': '/sso/authorize?back=/one/callback&page=page', 'user': 'carol',
                                                 'password': 'right'})]

    def test_a_wrong_password_is_tried_once(self, company):
        browser = oidc_probe.Browser()
        page = browser.open(company.base + '/one/page/', 'carol', 'wrong')
        assert browser.passwords == 1 and page.login_form() and len(company.posts) == 1

    def test_without_a_person_the_login_page_is_left(self, company):
        browser = oidc_probe.Browser()
        assert browser.open(company.base + '/one/page/').login_form() and browser.passwords == 0

    def test_the_menu_of_a_portal_is_not_a_login_page(self, company):
        browser = oidc_probe.Browser()
        assert browser.open(company.base + '/sso/', *CAROL).login_form() is None
        assert [form['password'] for form in oidc_probe.Page('u', 200, {}, MENU_PAGE).forms()] == ['confirmpassword']

    def test_stop_before_an_address(self, company):
        browser = oidc_probe.Browser()
        page = browser.open(company.base + '/one/page/', *CAROL, stop=company.base + '/one/callback')
        assert page.location == company.base + '/one/callback?code=carol&page=page'
        assert not company.signed_in['one']

    def test_a_page_that_posts_itself(self, company):
        company.saml = True
        page = oidc_probe.Browser().open(company.base + '/one/page/', *CAROL)
        assert oidc_probe.shown(page)['login'] == 'carol' and company.posts[-1] == (
            '/one/assertion', {'SAMLResponse': 'carol'})

    def test_a_provider_that_asks_whether_the_user_agrees(self, company):
        company.consent = True
        browser = oidc_probe.Browser()
        page = browser.open(company.base + '/one/page/', *CAROL)
        assert oidc_probe.shown(page)['login'] == 'carol' and browser.passwords == 1

    def test_a_loop_ends(self, company):
        with pytest.raises(RuntimeError, match='more than'):
            oidc_probe.Browser().open(company.base + '/loop')

    def test_an_error_page_is_a_page(self, company):
        page = oidc_probe.Browser().open(company.base + '/one/nothing')
        assert (page.status, page.body) == (404, 'A page.')

    def test_the_fields_of_a_form(self):
        page = oidc_probe.Page('u', 200, {}, '''<input name="before"><form action="a"><input name="empty">
            <input type="hidden" name="h" value="&lt;1&gt;"><input type="checkbox" name="stay" value="1">
            <input type="RADIO" name="r" value="1"><input type="submit" name="s" value="1"><button name="b">x</button>
            <textarea name="t"></textarea><input value="no name"><p></p><input name="last"></form>
            <input name="after">''')
        assert page.forms() == [{'action': 'a', 'method': 'get', 'password': None,
                                 'fields': {'empty': '', 'h': '<1>', 'b': '', 'last': ''}}]
        assert page.login_form() is None

    def test_what_a_redirect_is(self):
        def location(status, value='/x'):
            return oidc_probe.Page('http://a/b', status, {'Location': value} if value else {}, '').location
        assert location(302) == location(303) == 'http://a/x'
        assert location(201) is None and location(302, None) is None

    def test_a_form_sent_by_get(self, company):
        browser = oidc_probe.Browser()
        page = browser.open(company.base + '/one/')
        page = browser.submit(page, {'action': '/two/?old=1', 'method': 'get', 'fields': {'a': 'b c'}})
        assert page.url == company.base + '/two/?a=b+c'


class TestParts:
    def _run(self, part, spec):
        facts = oidc_probe.Facts()
        oidc_probe.PARTS[part](spec, facts)
        return json.loads(json.dumps(facts))

    def test_a_step_that_fails_leaves_its_reason(self):
        facts = oidc_probe.Facts()
        facts.step('good', lambda: 1)
        assert facts.step('bad', lambda: {}['x' * 400]) is None
        assert facts['good'] == 1 and 'bad' not in facts
        assert facts['errors']['bad'].startswith('KeyError: ') and len(facts['errors']['bad']) <= 300

    def test_a_site(self, company):
        facts = self._run('site', {'base': company.base + '/one', 'page': '/page/', 'group_page': '/group/',
                                   'public': '/', 'member': CAROL, 'other': DAVE, 'headers': ['X-Name'],
                                   'forged': 'forged'})
        assert (facts['member']['login'], facts['other']['login']) == ('carol', 'dave')
        assert facts['group_member']['status'] == 200 and facts['group_other']['status'] == 403
        assert facts['public'] == {'status': 200, 'url': company.base + '/one/', 'asked': False, 'passwords': 0}
        assert facts['forged']['name'] == 'forged'                      # this site believes the browser
        assert 'errors' not in facts

    def _sites(self, company):
        return self._run('sites', {'sites': [company.base + '/one', company.base + '/two'], 'page': '/page/',
                                   'logout': '/logout', 'portal': company.base + '/sso/', 'member': CAROL})

    def test_two_sites_closed_together(self, company):
        facts = self._sites(company)
        assert facts['first']['passwords'] == facts['second']['passwords'] == 1
        assert facts['goodbye'] == {'status': 200, 'url': company.base + '/one/bye.html'}
        assert facts['first_after'] == facts['second_after'] == {'status': 302, 'elsewhere': True}
        assert facts['provider_after'] == {'asked': True}

    def test_the_other_site_left_open(self, company):
        company.back_channel = False
        facts = self._sites(company)
        assert facts['second_after'] == {'status': 200, 'elsewhere': False}
        assert facts['first_after']['elsewhere'] is True and facts['provider_after'] == {'asked': True}

    def test_the_provider_left_open(self, company):
        company.close_provider = False
        assert self._sites(company)['provider_after'] == {'asked': False}

    def test_saml(self, company):
        facts = self._run('saml', {'base': company.base + '/one', 'page': '/page/', 'group_page': '/group/',
                                   'portal': company.base + '/sso/', 'member': CAROL, 'other': DAVE})
        assert facts['member']['passwords'] == facts['after_portal']['passwords'] == 1
        assert facts['after_portal']['login'] == 'carol' and facts['group_other']['status'] == 403

    def test_a_portal(self, company):
        assert oidc_probe.portal_login(company.base + '/sso/', CAROL) == {
            'status': 200, 'passwords': 1, 'refused': False, 'session': True}
        assert oidc_probe.portal_login(company.base + '/sso/', ('dwho', 'dwho')) == {
            'status': 200, 'passwords': 1, 'refused': True, 'session': False}

    def test_the_command_line(self, company, capsys):
        spec = {'sites': [company.base + '/one', company.base + '/two'], 'page': '/page/', 'logout': '/logout',
                'portal': company.base + '/sso/', 'member': CAROL}
        assert oidc_probe.main(oidc.probe_cmd('sites', spec).split(' ')[1:]) == 0
        assert oidc.parse_probe(capsys.readouterr().out)['goodbye']['status'] == 200
        assert oidc_probe.main(['oidc-probe', 'nothing', 'e30=']) == 2 and oidc_probe.main(['oidc-probe']) == 2


# ---------------------------------------------------------------------------
# the application
# ---------------------------------------------------------------------------


class TestFetch:
    def test_a_document(self, company):
        portal = company.base + '/sso/'
        assert oidc_app.fetch(portal + '.well-known/openid-configuration')['issuer'] == portal

    def test_a_form_and_its_headers(self, monkeypatch):
        import io
        sent = []
        monkeypatch.setattr(oidc_app.urllib.request, 'urlopen', lambda request, timeout: (
            sent.append((request.data, request.headers)), io.BytesIO(b'{"a": 1}'))[1])
        assert oidc_app.fetch('http://x/', form={'a': 'b c'}, headers={'Authorization': 'B'}) == {'a': 1}
        assert sent == [(b'a=b+c', {'Authorization': 'B'})]

    def test_what_the_journal_says_of_a_failure(self, company):
        with pytest.raises(oidc_app.SignInError, match='nothing answered 404: A page.'):
            oidc_app.fetch(company.base + '/one/nothing')
        with pytest.raises(oidc_app.SignInError, match='Expecting value'):
            oidc_app.fetch(company.base + '/one/')
        with pytest.raises(oidc_app.SignInError, match='http://127.0.0.1:1/'):
            oidc_app.fetch('http://127.0.0.1:1/')

ISSUER = 'https://sso.example.com/'
USER = {'sub': 'carol', 'name': 'Carol Dean', 'email': 'carol@example.com', 'groups': ['staff', 'sales']}


def _settings(tmp_path, **changes):
    """The settings of an application that works, `section__setting=value` changing one."""
    sections = {
        'application': {'name': 'shop', 'address': 'http://127.0.0.1', 'port': 0, 'certificate': '-', 'key': '-'},
        'provider': {'issuer': ISSUER, 'client_id': 'shop', 'client_secret': 's3', 'redirect_uri': 'http://x/callback',
                     'scope': 'openid profile'},
        'token': {'issuer': ISSUER, 'audience': 'shop', 'keys': 'provider', 'key_id': '', 'keys_refresh': 'hourly',
                  'keys_cache': tmp_path / 'cache' / 'shop.json', 'check_issuer': 'yes', 'check_audience': 'yes',
                  'check_signature': 'yes', 'check_state': 'yes'},
        'access': {'groups_claim': 'groups', 'allowed_group': 'sales'}}
    for name, value in changes.items():
        section, setting = name.split('__')
        sections[section][setting] = value
    config = configparser.ConfigParser(interpolation=None)
    config.read_string(oidc.app_config(sections))
    return config


class FakeProvider:
    """The answers of a provider to the application: what `oidc_app.fetch` would bring."""

    def __init__(self, key, kid='k1'):
        self.private, self.public = key
        self.kid = kid
        self.keys = oidc.jwks({kid: self.public})
        self.claims, self.userinfo, self.nonce, self.asked = {}, dict(USER), None, []

    def token(self, **changes):
        claims = {'iss': ISSUER, 'aud': 'shop', 'exp': FAR, **USER, **changes}
        return oidc.sign_token(claims, self.private, self.kid)

    def fetch(self, url, form=None, headers=None):
        self.asked.append(url)
        if url.endswith('/.well-known/openid-configuration'):
            return {'issuer': ISSUER, 'jwks_uri': ISSUER + 'jwks', 'authorization_endpoint': ISSUER + 'authorize',
                    'token_endpoint': ISSUER + 'token', 'userinfo_endpoint': ISSUER + 'userinfo'}
        if url == ISSUER + 'jwks':
            return self.keys
        if url == ISSUER + 'token':
            assert form['grant_type'] == 'authorization_code' and form['redirect_uri'] == 'http://x/callback'
            assert headers == {'Authorization': 'Basic ' + base64.b64encode(b'shop:s3').decode()}
            if form['code'] != 'good':
                raise oidc_app.SignInError('invalid_grant')
            return {'access_token': 'at', 'id_token': self.token(nonce=self.nonce, **self.claims)}
        assert url == ISSUER + 'userinfo' and headers == {'Authorization': 'Bearer at'}
        return self.userinfo


@pytest.fixture()
def provider(monkeypatch, keys):
    fake = FakeProvider(keys[0])
    monkeypatch.setattr(oidc_app, 'fetch', fake.fetch)
    return fake


class TestApplicationSettings:
    """What needs no signature."""

    def test_who_may_enter(self, tmp_path, capsys):
        def user(claims=USER, **changes):
            return oidc_app.Application(_settings(tmp_path, **changes)).user(claims)
        assert user() == {'login': 'carol', 'name': 'Carol Dean', 'email': 'carol@example.com',
                          'groups': ['staff', 'sales'], 'allowed': True}
        assert user({**USER, 'groups': 'sales'})['allowed'] is True     # one group: a text, not a list
        assert capsys.readouterr().err == ''
        assert user(access__groups_claim='roles')['allowed'] is False
        assert "claim 'roles' = []" in capsys.readouterr().err          # the journal says what was read
        assert user(access__allowed_group='legal')['allowed'] is False
        assert "'legal' is required" in capsys.readouterr().err
        assert user({'sub': 'x'}, access__allowed_group='*')['allowed'] is True

    def test_the_keys_come_from_the_provider(self, tmp_path, provider):
        app = oidc_app.Application(_settings(tmp_path))
        cache = tmp_path / 'cache' / 'shop.json'
        cache.parent.mkdir()
        cache.write_text('{"keys": []}')                                # left by an earlier process: read again
        assert json.loads(app.key_set()) == provider.keys == json.loads(cache.read_text())
        provider.asked.clear()
        assert json.loads(app.key_set()) == provider.keys and provider.asked == []         # within the hour
        old = time.time() - oidc_app.REFRESH - 1
        os.utime(cache, (old, old))
        app.key_set()
        assert ISSUER + 'jwks' in provider.asked

    def test_keys_kept_for_ever(self, tmp_path, provider):
        app = oidc_app.Application(_settings(tmp_path, token__keys_refresh='never'))
        cache = tmp_path / 'cache' / 'shop.json'
        cache.parent.mkdir()
        cache.write_text('{"keys": ["old"]}')
        os.utime(cache, (1, 1))
        assert app.key_set() == '{"keys": ["old"]}' and provider.asked == []

    def test_keys_of_a_file(self, tmp_path, provider):
        (tmp_path / 'keys.json').write_text('{"keys": ["mine"]}')
        app = oidc_app.Application(_settings(tmp_path, token__keys=tmp_path / 'keys.json'))
        assert app.key_set() == '{"keys": ["mine"]}' and provider.asked == []

    def test_the_discovery_document_is_kept_for_a_time(self, tmp_path, provider, monkeypatch):
        app = oidc_app.Application(_settings(tmp_path))
        now = time.time()
        for elapsed, asked in ((0, 1), (20, 1), (31, 2), (40, 2)):
            monkeypatch.setattr(oidc_app.time, 'time', lambda: now + elapsed)
            assert app.discovery()['issuer'] == ISSUER and len(provider.asked) == asked, elapsed

    def test_the_request(self, tmp_path, provider):
        url = oidc_app.Application(_settings(tmp_path)).login_url('st', 'no')
        base, _, query = url.partition('?')
        assert base == ISSUER + 'authorize' and dict(urllib.parse.parse_qsl(query)) == {
            'response_type': 'code', 'client_id': 'shop', 'redirect_uri': 'http://x/callback',
            'scope': 'openid profile', 'state': 'st', 'nonce': 'no'}

    def test_a_missing_file(self, tmp_path, capsys):
        assert oidc_app.main(str(tmp_path / 'none.ini')) == 1 and 'cannot read' in capsys.readouterr().err


class TestApplicationTokens:
    @pytest.fixture(autouse=True)
    def _library(self):
        pytest.importorskip('jwcrypto', reason='jwcrypto is on the lab machines, not here')

    def _refused(self, app, token):
        with pytest.raises(oidc_app.SignInError) as error:
            app.checked(token)
        return str(error.value)

    def test_a_good_token(self, tmp_path, provider):
        app = oidc_app.Application(_settings(tmp_path))
        assert app.checked(provider.token())['sub'] == 'carol'
        assert app.checked(provider.token(aud=['x', 'shop']))['sub'] == 'carol'
        assert app.checked(provider.token(exp=time.time() - 30))        # within the tolerance

    def test_what_is_refused(self, tmp_path, provider, keys):
        app = oidc_app.Application(_settings(tmp_path))
        claims = {'iss': ISSUER, 'aud': 'shop', 'exp': FAR, 'sub': 'carol'}
        assert 'wrong signature' in self._refused(app, oidc.altered_token(provider.token(), sub='dave'))
        assert 'wrong signature' in self._refused(app, oidc.sign_token(claims, keys[1][0], 'k1'))
        assert "'k9', which is not in the key set" in self._refused(app, oidc.sign_token(claims, keys[1][0], 'k9'))
        assert "algorithm 'none'" in self._refused(app, oidc.sign_token(claims, '', 'k1', 'none'))
        assert "algorithm 'HS256'" in self._refused(app, oidc.sign_token(claims, keys[0][1], 'k1', 'HS256'))
        assert 'its issuer is' in self._refused(app, provider.token(iss=ISSUER.rstrip('/')))
        assert "made for ['other']" in self._refused(app, provider.token(aud='other'))
        assert 'expired' in self._refused(app, provider.token(exp=1700000000))
        assert 'expired' in self._refused(app, provider.token(exp=None))
        for junk in ('', 'a.b.c', 'x'):
            assert 'not a token' in self._refused(app, junk)

    def test_the_settings_that_switch_a_check_off(self, tmp_path, provider, keys):
        stranger = oidc.sign_token({'iss': ISSUER, 'aud': 'shop', 'exp': FAR, 'sub': 'm'}, keys[1][0], 'k1')
        for setting, token in (('check_signature', stranger), ('check_issuer', provider.token(iss='x')),
                               ('check_audience', provider.token(aud='x'))):
            assert self._refused(oidc_app.Application(_settings(tmp_path)), token)
            assert oidc_app.Application(_settings(tmp_path, **{f'token__{setting}': 'no'})).checked(token)

    def test_one_key_only(self, tmp_path, provider):
        app = oidc_app.Application(_settings(tmp_path, token__key_id='old'))
        assert "signed with the key 'k1', only 'old' is accepted" in self._refused(app, provider.token())
        assert oidc_app.Application(_settings(tmp_path, token__key_id='k1')).checked(provider.token())

    def test_a_sign_in(self, tmp_path, provider):
        app = oidc_app.Application(_settings(tmp_path))
        provider.nonce = 'n1'
        assert app.sign_in('good', 'n1')['login'] == 'carol'
        with pytest.raises(oidc_app.SignInError, match='nonce'):
            app.sign_in('good', 'n2')
        with pytest.raises(oidc_app.SignInError, match='invalid_grant'):
            app.sign_in('used', 'n1')
        provider.userinfo = {**USER, 'sub': 'dave'}
        with pytest.raises(oidc_app.SignInError, match='somebody else'):
            app.sign_in('good', 'n1')


@pytest.fixture()
def serve_app(tmp_path):
    """The pages of an application over plain HTTP; the exchange of the code is played (`sign_in`: the code is the
    login of the user, and the nonce must be known)."""
    servers = []

    def serve(groups=None, **changes):
        server = ThreadingHTTPServer(('127.0.0.1', 0), type('H', (oidc_app.Handler,), {}))
        base = f'http://127.0.0.1:{server.server_port}'
        changes.setdefault('provider__redirect_uri', base + '/callback')
        app = oidc_app.Application(_settings(tmp_path, application__address=base, **changes))

        def sign_in(code, nonce):
            if not nonce:
                raise oidc_app.SignInError('no nonce')
            return app.user({**USER, 'sub': code, 'groups': (groups or {}).get(code, USER['groups'])})
        app.sign_in = sign_in
        server.RequestHandlerClass.app = app
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True).start()
        servers.append(server)
        return base
    yield serve
    for server in servers:
        server.shutdown()
        server.server_close()


class TestBrowserAndApplication:
    """The browser of the evaluation, the provider of FakeCompany and the application, together over HTTP."""

    @pytest.fixture()
    def start(self, company, serve_app, monkeypatch):
        # the cookies of the application are for HTTPS only; here everything is plain HTTP
        jar = http.cookiejar.CookieJar
        policy = http.cookiejar.DefaultCookiePolicy(secure_protocols=('http', 'https'))
        monkeypatch.setattr(oidc_probe.http.cookiejar, 'CookieJar', lambda: jar(policy))

        def start(**changes):
            base = serve_app(groups={'dave': ['staff']}, provider__issuer=company.base + '/sso/', **changes)
            company.registered.add(base + '/callback')
            return base
        return start

    def test_the_two_people(self, start):
        base = start()
        member, other = (oidc_probe.app_login(base, person) for person in (CAROL, DAVE))
        assert (member['me'], member['passwords'], member['end']) == (200, 1, base + '/')
        assert member['user']['login'] == 'carol' and member['user']['groups'] == ['staff', 'sales']
        assert (other['me'], other['passwords'], other['user']) == (403, 1, {'error': 'not allowed'})

    def test_an_address_that_is_not_registered(self, start, company):
        base = start(provider__redirect_uri='http://127.0.0.1:1/callback')
        facts = oidc_probe.app_login(base, CAROL)
        assert facts['me'] == 401 and facts['end'] == company.base + '/sso/oauth2/authorize'

    def test_a_stolen_code(self, start):
        assert oidc_probe.stolen_code(start(), CAROL) == {'code': True, 'signed_in': False}
        assert oidc_probe.stolen_code(start(token__check_state='no'), CAROL) == {'code': True, 'signed_in': True}

    def test_the_provider(self, start, company):
        portal, base = company.base + '/sso/', start()
        facts = oidc_probe.Facts()
        oidc_probe.provider({'portal': portal, 'member': CAROL, 'other': DAVE, 'demo': ('dwho', 'dwho'), 'app': base,
                             'client_id': 'shop', 'elsewhere': base + '/elsewhere'}, facts)
        assert 'errors' not in facts
        assert facts['keys'] == {'issuer': portal, 'keys': [{'kty': 'RSA', 'use': 'sig', 'kid': 'k1'}]}
        assert facts['member']['session'] is True and facts['demo']['session'] is False
        assert facts['app_member']['me'] == 200 and facts['app_other']['me'] == 403
        assert facts['elsewhere'] == {'passwords': 1, 'sent': False}
        assert oidc_probe.authorize(portal, CAROL, 'shop', base + '/callback') == {'passwords': 1, 'sent': True}
        assert oidc_probe.get_json(company.base + '/one/nothing') == {'status': 404}

    def test_the_tokens_of_a_program(self, start):
        pytest.importorskip('jwcrypto', reason='jwcrypto is on the lab machines, not here')
        base = start()
        facts = oidc_probe.Facts()
        oidc_probe.apps({'member': CAROL, 'other': DAVE, 'apps': {'first': {'base': base, 'tokens': {'junk': 'x'}}}},
                        facts)
        assert facts['first']['tokens'] == {'junk': 401} and facts['first']['stolen']['signed_in'] is False


class TestApplicationPages:
    @pytest.fixture()
    def served(self, provider, serve_app):
        return serve_app

    @staticmethod
    def _cookies(browser):
        """The cookies are for HTTPS only: over the plain HTTP of the test they are sent by hand."""
        return {'Cookie': '; '.join(f'{c.name}={c.value}' for c in browser.jar)}

    def _start(self, base):
        browser = oidc_probe.Browser()
        page = browser.request(base + '/login')
        assert page.status == 302 and page.location.startswith(ISSUER + 'authorize?')
        return browser, dict(urllib.parse.parse_qsl(page.location.partition('?')[2]))['state']

    def test_a_visit(self, served):
        base = served()
        browser, state = self._start(base)
        assert browser.request(base + '/me', headers=self._cookies(browser)).status == 401
        page = browser.request(f'{base}/callback?code=carol&state={state}', headers=self._cookies(browser))
        assert page.location == base + '/'
        me = browser.request(base + '/me', headers=self._cookies(browser))
        assert me.status == 200 and json.loads(me.body)['login'] == 'carol'
        home = browser.request(base + '/', headers=self._cookies(browser)).body
        assert 'Carol Dean (carol)' in home and 'You may work here.' in home
        browser.request(base + '/logout', headers=self._cookies(browser))
        assert all(c.secure for c in browser.jar)

    def test_the_wrong_group(self, served):
        base = served(access__allowed_group='legal')
        browser, state = self._start(base)
        browser.request(f'{base}/callback?code=carol&state={state}', headers=self._cookies(browser))
        assert browser.request(base + '/me', headers=self._cookies(browser)).status == 403
        assert 'may not use this application' in browser.request(base + '/', headers=self._cookies(browser)).body

    def test_a_code_brought_by_another_browser(self, served, capsys):
        base = served()
        _thief, state = self._start(base)
        page = oidc_probe.Browser().request(f'{base}/callback?code=carol&state={state}')
        assert page.status == 502 and 'state' not in page.body          # the reason is for the journal
        assert 'not started by this browser' in capsys.readouterr().err
        browser, state = self._start(base)
        assert browser.request(f'{base}/callback?code=carol&state=x', headers=self._cookies(browser)).status == 502

    def test_without_the_check_of_the_state(self, served):
        base = served(token__check_state='no')
        _thief, state = self._start(base)
        assert oidc_probe.Browser().request(f'{base}/callback?code=carol&state={state}').status == 302

    def test_a_visitor_the_provider_says_little_of(self, served):
        base = served(groups={'carol': []}, access__allowed_group='*')
        browser, state = self._start(base)
        browser.request(f'{base}/callback?code=carol&state={state}', headers=self._cookies(browser))
        assert 'Groups: none' in browser.request(base + '/', headers=self._cookies(browser)).body

    def test_a_program_with_a_token(self, served):
        pytest.importorskip('jwcrypto', reason='jwcrypto is on the lab machines, not here')
        base = served()
        token = oidc.sign_token({'iss': ISSUER, 'aud': 'shop', 'exp': FAR, **USER}, self._provider.private, 'k1')
        for headers, status in (({'Authorization': f'Bearer {token}'}, 200), ({'Authorization': 'Bearer x'}, 401),
                                ({'Authorization': f'Basic {token}'}, 401), ({}, 401)):
            assert oidc_probe.Browser().request(base + '/api/me', headers=headers).status == status, headers
        assert oidc_probe.bearer(served(access__allowed_group='legal') + '/api/me', token) == 403

    @pytest.fixture(autouse=True)
    def _known_provider(self, provider):
        self._provider = provider

    def test_an_error_of_the_provider(self, served, capsys):
        page = oidc_probe.Browser().request(served() + '/callback?error=access_denied')
        assert page.status == 502 and 'access_denied' in capsys.readouterr().err

    def test_a_wrong_setting_does_not_stop_the_service(self, served, capsys):
        base = served(token__check_state='perhaps')
        browser, state = self._start(base)
        assert browser.request(f'{base}/callback?code=c&state={state}', headers=self._cookies(browser)).status == 500
        assert 'ValueError' in capsys.readouterr().err
        assert browser.request(base + '/').status == 200 and browser.request(base + '/none').status == 404
