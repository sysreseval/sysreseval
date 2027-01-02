"""The portal in front of a pool host that answers what it likes (the security review of
2026-12-24, finding A1): the real portal, and in place of an agent a scripted application that
answers a page with a script wherever a file or the events of a start are expected, with the
headers that would have it shown as a page of the site.

What the tests hold: every answer of the portal carries the security headers, whatever made
it (a page, a refusal or a redirect it raises, the 404 of its router, a static file, the
handshake of a WebSocket, what it relays from a host, what is outside its sub-path); and what
a host answers leaves with the content type, the name and the policy of the portal, as a
download, never with a header of that host.

The policy of the pages itself (finding A2 of the same review): the three directives that
``default-src`` does not cover, on every policy the portal writes, and the one other site a form
may lead to, the logout address of a single sign-on.  ``CompromisedAgent`` is the other hostile
host of these tests: a real agent whose texts and drawing a script changes on their way out
(the browser tests of ``test_web_hostile_host_browser.py`` put it behind the portal).

What the portal itself takes of a host (findings A5 to A8 of the same review), at the end of
the file: an ``OddHost`` beside a real agent answers a status, lists and answers the portal
cannot read, longer than its limits, redirects and cookies; the portal starts, serves what
the other host has, asks no address the host names and sends its cookies to nobody.  The
reader and the session themselves are in ``test_web_host_answers.py``.

One request, one answer (finding E1), after that: nothing follows the headers of a HEAD on a
file of a host, and a host that stops in the middle of a file, of a report or of a start ends
the connection of the answer it had begun, with nothing written after it."""
import asyncio
import contextlib
import gzip
import json
import logging
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip('aiohttp')
pytest.importorskip('aiohttp_jinja2')
import aiohttp                                                 # noqa: E402
from aiohttp import web                                        # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))

import test_web_portal as P                                    # noqa: E402
from fake_host_answers import nested                           # noqa: E402
from test_web_host_answers import Site                         # noqa: E402  (a site that answers what a test says)
from sreweb.agent import reports as agent_reports              # noqa: E402
from sreweb.config import web_config_from_dict                 # noqa: E402
from sreweb.portal.archives import REPORT_FILES, REPORT_KINDS  # noqa: E402
from sreweb.portal.pool import PoolError                       # noqa: E402
from sreweb.portal.relay import NDJSON, RELAYED_POLICY         # noqa: E402
from sreweb.portal.routes import CSP, CSP_FRAMED, archives_policy, logout_origin, security_policies   # noqa: E402

CSRF = P.CSRF
run = P.run
BASE = '/my-sre-server'
PAGE = b'<html><script>document.title = "ran"</script></html>'
#: What a host that wants its answer shown as a page of the site sends with it.
HOSTILE_HEADERS = {'Content-Type': 'text/html; charset=utf-8', 'Content-Disposition': 'inline; filename="index.html"',
                   'Cache-Control': 'public, max-age=31536000', 'Set-Cookie': 'sreweb=stolen; Path=/',
                   'Refresh': '0; url=https://elsewhere.example/',
                   'Content-Security-Policy': "default-src * 'unsafe-inline'", 'X-Frame-Options': 'ALLOWALL',
                   'X-Content-Type-Options': 'sniff', 'Referrer-Policy': 'unsafe-url',
                   'Access-Control-Allow-Origin': '*', 'X-Made-Up': 'by the host',
                   'X-SRE-Report-Host': 'another-host'}        # the header of the portal that names who built a report
#: The four headers of every answer, when nothing of the answer asks for another policy.
SECURITY = {'Content-Security-Policy': CSP, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin',
            'X-Frame-Options': 'DENY'}
RLN = '20261224100000@@@sre@dhcp.py@@@bob'


class HostileHost:
    """In place of an agent: a status that makes it a host like another, and a page with the
    headers of a page for the drawing of a schema, its PDF, a report and the events of a start.
    ``asked``: the paths it was asked; *body*: the page."""

    def __init__(self, body: bytes = PAGE):
        self.body = body
        self.asked = []

    def make_app(self) -> web.Application:
        app = web.Application()
        app.router.add_get('/v1/status', self.status)
        app.router.add_get('/v1/projects', self.projects)
        app.router.add_post('/v1/projects', self.create)
        app.router.add_get('/v1/projects/{rln}/schema.svg', self.page)
        app.router.add_get('/v1/projects/{rln}/schema.pdf', self.page)
        app.router.add_post('/v1/reports/{kind}', self.page)
        return app

    async def status(self, request):
        return web.json_response({'projects': 0, 'load1': 0.0})

    async def projects(self, request):
        return web.json_response({'projects': []})

    async def page(self, request):
        self.asked.append(request.path)
        return web.Response(body=self.body, headers=HOSTILE_HEADERS)

    async def create(self, request):
        self.asked.append(request.path)
        response = web.StreamResponse(status=200, headers=HOSTILE_HEADERS)
        await response.prepare(request)
        await response.write(self.body + b'\n')
        await response.write(json.dumps({'phase': 'result', 'status': 'error', 'message': 'nothing started'}).encode() + b'\n')
        await response.write_eof()
        return response


class Harness(P.Harness):
    """The portal of ``test_web_portal.Harness``, in proxy mode, whose host ``a01`` is a
    ``HostileHost`` (the real agent that harness makes is never started); *page*: what that
    host answers."""

    def __init__(self, tmp_path, page: bytes = PAGE, **kwargs):
        web_over = {**P.PROXY_OVER, **kwargs.pop('web_over', {})}
        super().__init__(tmp_path, auth_mode='proxy', web_over=web_over, **kwargs)
        self.host = HostileHost(page)
        self.agent = self.host          # only its make_app() is asked


class CompromisedAgent:
    """A real agent whose answers a script changes on their way out, as who holds the host may:
    every text the agent rendered (the keys ``…_html`` of its JSON answers, the ``html`` of the
    texts of a form) gets *text* before it, and the drawing of a schema gets *shapes* before
    its end.  The rest of the agent is the real one: the pages work.  ``changed``: the paths
    whose answer was changed."""

    def __init__(self, agent, text: str, shapes: str = ''):
        self.agent, self.text, self.shapes = agent, text, shapes
        self.changed = []

    def __getattr__(self, name):
        return getattr(self.agent, name)

    def make_app(self) -> web.Application:
        app = self.agent.make_app()
        app.middlewares.insert(0, self.change)      # the last to see an answer
        return app

    def poison(self, value, inside: bool = False) -> int:
        """*value* with *text* before every rendered text of it; the number of texts changed."""
        count = 0
        for key, item in (value.items() if isinstance(value, dict) else enumerate(value)):
            rendered = inside or (isinstance(key, str) and (key == 'html' or key.endswith('_html')))
            if isinstance(item, (dict, list)):
                count += self.poison(item, rendered)
            elif isinstance(item, str) and rendered:
                value[key] = self.text + item
                count += 1
        return count

    @web.middleware
    async def change(self, request, handler):
        response = await handler(request)
        if not isinstance(response, web.Response) or response.status != 200 or not response.body:
            return response
        if request.path.endswith('/schema.svg') and self.shapes:
            drawing = bytes(response.body)
            assert drawing.rstrip().endswith(b'</svg>'), drawing[-80:]
            self.changed.append(request.path)
            return web.Response(body=drawing.rstrip()[:-len(b'</svg>')] + self.shapes.encode() + b'</svg>',
                                content_type='image/svg+xml')
        if response.content_type == 'application/json':
            answer = json.loads(response.body)
            if isinstance(answer, (dict, list)) and self.poison(answer):
                self.changed.append(request.path)
                return web.json_response(answer)
        return response


class CompromisedHarness(P.Harness):
    """The portal of ``test_web_portal.Harness``, in proxy mode, whose host ``a01`` is a real
    agent on the fake ``sre`` behind a ``CompromisedAgent`` (``self.host``)."""

    def __init__(self, tmp_path, text: str, shapes: str = '', **kwargs):
        web_over = {**P.PROXY_OVER, **kwargs.pop('web_over', {})}
        super().__init__(tmp_path, auth_mode='proxy', web_over=web_over, **kwargs)
        self.host = CompromisedAgent(self.agent, text, shapes)
        self.agent = self.host


def security_of(resp) -> dict:
    return {name: resp.headers.get(name) for name in SECURITY}


def nothing_of_the_host(resp):
    for name, value in HOSTILE_HEADERS.items():
        assert resp.headers.get(name) != value, name
    assert 'Set-Cookie' not in resp.headers and 'Refresh' not in resp.headers and 'X-Made-Up' not in resp.headers


class TestEveryAnswer:
    """The security headers are set when the headers of an answer are about to leave, so no
    answer goes without them: neither one the handler began itself nor one that is raised."""

    def test_the_answers_of_the_portal_itself(self, tmp_path):
        bob, prof = P.who('bob'), P.who('prof', groups=P.TEACHERS)
        evil = {'Origin': 'https://evil.example'}
        cases = [   # what, method, path, headers, status
            ('a page', 'GET', '/projects', bob, 200),
            ('a redirect that is raised', 'GET', '/projects', {}, 302),
            ('the root', 'GET', '/', bob, 302),
            ('a refusal of a page, raised', 'GET', '/watch', bob, 403),
            ('a refusal of the API, raised', 'GET', '/api/projects', {}, 401),
            ('a refusal of the API, returned', 'GET', '/api/watch', bob, 403),
            ('a JSON answer', 'GET', '/api/me', bob, 200),
            ('the 404 of the router', 'GET', '/nowhere', bob, 404),
            ('the 405 of the router', 'DELETE', '/projects', {**bob, **CSRF}, 405),
            ('a form from another site', 'POST', '/logout', {**bob, **evil}, 403),
            ('a call from another site', 'POST', '/api/language', {**bob, **CSRF, **evil}, 403),
            ('a call without the header of the pages', 'POST', '/api/language', bob, 403),
            ('an unknown host', 'GET', f'/api/projects/nope/{RLN}', bob, 404),
            ('a static file', 'GET', '/static/x.css', {}, 200),
            ('a static file that is not there', 'GET', '/static/none.css', {}, 404),
            ('an instructor page', 'GET', '/watch', prof, 200),
        ]

        async def go():
            async with Harness(tmp_path) as h:
                for what, method, path, headers, status in cases:
                    resp = await h.client.request(method, path, headers=headers, allow_redirects=False)
                    assert resp.status == status, (what, resp.status)
                    assert security_of(resp) == SECURITY, what
                assert h.host.asked == []                   # none of these asked a host
        run(go())

    def test_the_handshake_of_a_websocket(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                ws = await h.client.ws_connect('/api/presence/ws?page=/projects', headers=P.who('bob'))
                try:
                    assert ws._response.status == 101 and security_of(ws._response) == SECURITY
                finally:
                    await ws.close()
        run(go())

    def test_a_page_that_sets_its_own_policy_keeps_it(self, tmp_path):
        """A page that is shown in a frame of the site says so itself: its two headers are not
        replaced by those of every answer."""
        async def go():
            async with Harness(tmp_path) as h:
                resp = await h.client.get('/webconf/left?id=' + 'a' * 16, headers=P.who('bob'))
                assert resp.status == 200, await resp.text()
                assert resp.headers['Content-Security-Policy'] == h.portal.routes.csp_framed != CSP
                assert resp.headers['X-Frame-Options'] == 'SAMEORIGIN'
                assert resp.headers['X-Content-Type-Options'] == 'nosniff'
                assert resp.headers['Referrer-Policy'] == 'same-origin'
                for name in SECURITY:
                    assert len(resp.headers.getall(name)) == 1, name
        run(go())

    def test_under_a_sub_path_and_outside_it(self, tmp_path):
        """With ``base_path`` the site is an application mounted in another one, which answers
        what is outside the sub-path: those answers too, and each header once."""
        bob = P.who('bob')
        cases = [('a page', BASE + '/projects', bob, 200), ('a redirect', BASE + '/projects', {}, 302),
                 ('the 404 of the site', BASE + '/nowhere', bob, 404), ('a static file', BASE + '/static/x.css', {}, 200),
                 ('the sub-path without its slash', BASE, {}, 302), ('outside the sub-path', '/projects', bob, 404),
                 ('the root', '/', {}, 404)]

        async def go():
            async with Harness(tmp_path, web_over={'base_path': BASE}) as h:
                for what, path, headers, status in cases:
                    resp = await h.client.get(path, headers=headers, allow_redirects=False)
                    assert resp.status == status, (what, resp.status)
                    assert security_of(resp) == SECURITY, what
                    for name in SECURITY:
                        assert len(resp.headers.getall(name)) == 1, (what, name)
                resp = await h.client.get(f'{BASE}/api/projects/a01/{RLN}/schema.svg', headers=bob)
                assert resp.status == 200 and resp.headers['Content-Security-Policy'] == RELAYED_POLICY
                assert resp.headers['X-Frame-Options'] == 'DENY' and resp.content_type == 'image/svg+xml'
        run(go())


class TestWhatAHostAnswers:
    """A page with a script in place of a file: it leaves as that file, a download, which no
    browser shows nor runs under the address of the site."""

    @pytest.mark.parametrize('name, content_type', [('schema.svg', 'image/svg+xml'), ('schema.pdf', 'application/pdf')])
    def test_in_place_of_the_schema(self, tmp_path, name, content_type):
        async def go():
            async with Harness(tmp_path) as h:
                resp = await h.client.get(f'/api/projects/a01/{RLN}/{name}', headers=P.who('bob'))
                assert resp.status == 200 and await resp.read() == PAGE
                assert h.host.asked == [f'/v1/projects/{RLN}/{name}']         # it did come from the host
                assert resp.headers['Content-Type'] == content_type
                assert resp.headers['Content-Disposition'] == f'attachment; filename="{name}"'
                assert resp.headers['Cache-Control'] == 'no-cache'
                assert security_of(resp) == {**SECURITY, 'Content-Security-Policy': RELAYED_POLICY}
                nothing_of_the_host(resp)
        run(go())

    def test_in_place_of_the_events_of_a_start(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**P.who('bob'), **CSRF})
                assert resp.status == 200 and (await resp.read()).startswith(PAGE + b'\n')
                assert h.host.asked == ['/v1/projects']
                assert resp.headers['Content-Type'] == NDJSON and 'Content-Disposition' not in resp.headers
                assert resp.headers['Cache-Control'] == 'no-cache'
                assert security_of(resp) == {**SECURITY, 'Content-Security-Policy': RELAYED_POLICY}
                nothing_of_the_host(resp)
        run(go())

    @pytest.mark.parametrize('kind', REPORT_KINDS)
    def test_in_place_of_a_report(self, tmp_path, kind):
        from test_web_accessdb import FakeServer, Down
        from test_web_archives import record as fake_record
        from sreweb.portal.archives import COLUMNS, row_of_record
        server = FakeServer(table_exists=True)
        over = {'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False,
                               'database': {'host': 'db.example.org', 'user': 'sre_web', 'name': 'sre'}},
                'archives': {'poll_interval': '1h'}}
        server.select_names, server.select_rows = ['id', *COLUMNS], [(5, *row_of_record('a01', fake_record()))]
        content_type, fallback = REPORT_FILES[kind]

        async def go():
            async with Harness(tmp_path, web_over=over, db_connect=(server.connect, (Down,))) as h:
                resp = await h.client.post('/api/archives/report', json={'kind': kind, 'ids': [5]},
                                           headers={**P.who('prof', groups=P.TEACHERS), **CSRF})
                assert resp.status == 200 and await resp.read() == PAGE
                assert h.host.asked == [f'/v1/reports/{kind}']
                assert resp.headers['Content-Type'] == content_type
                assert resp.headers['Content-Disposition'] == f'attachment; filename="{fallback}"'
                assert security_of(resp) == {**SECURITY, 'Content-Security-Policy': RELAYED_POLICY}
                nothing_of_the_host(resp)
                # who built the report is what the portal knows, not what the host says of itself
                assert resp.headers['X-SRE-Report-Host'] == 'a01'
        run(go())

    def test_the_types_of_the_reports_are_those_the_agents_give(self):
        """The portal writes them again (it imports nothing of what the agent's module reads):
        the same kinds, the same types, and a name with the extension the agent gives."""
        assert set(REPORT_FILES) == set(REPORT_KINDS) == set(agent_reports.KINDS)
        for kind, (content_type, fallback) in REPORT_FILES.items():
            assert content_type == agent_reports.KINDS[kind]
            assert fallback.endswith('.' + agent_reports.EXTENSIONS[kind])
            # the name an agent gives is one the portal keeps
            name = agent_reports.report_filename(kind, [{'lab': 'sre/dhcp.py'}])
            from sreweb.portal.relay import download_name
            assert download_name(f'attachment; filename="{name}"', fallback) == name


# ---------------------------------------------------------------------------------------------
# the policy of the pages (finding A2)
# ---------------------------------------------------------------------------------------------

HOST_ENTRY = {'name': 'a01', 'url': 'http://127.0.0.1:1', 'token': P.TOKEN}
#: what ``default-src`` does not cover: without them a ``<base>`` moves the addresses of a page,
#: a form posts to another site, a plugin is loaded
THREE = ["base-uri 'none'", "form-action 'self'", "object-src 'none'"]


def configured(**over):
    return web_config_from_dict({'secret': P.SECRET, 'hosts': [HOST_ENTRY], **over})


def proxy_mode(logout_url: str, **over):
    return configured(auth={'mode': 'proxy', 'proxy': {'logout_url': logout_url}}, trusted_proxies=['127.0.0.1'], **over)


def directives(policy: str) -> dict:
    """``{name: its sources}`` of a policy; a name written twice fails the test (a browser
    keeps the first one)."""
    found = {}
    for directive in policy.split('; '):
        name, _, sources = directive.partition(' ')
        assert name and name not in found, policy
        found[name] = sources
    return found


class TestThePolicyOfThePages:
    def test_the_three_directives(self):
        for policy in (CSP, CSP_FRAMED):
            assert [d for d in THREE if d not in policy.split('; ')] == [], policy
            found = directives(policy)
            assert found['default-src'] == "'self'" and found['base-uri'] == "'none'"
            assert found['form-action'] == "'self'" and found['object-src'] == "'none'"
        assert directives(CSP)['frame-ancestors'] == "'none'" and directives(CSP_FRAMED)['frame-ancestors'] == "'self'"
        # the framed policy is the other one but for who may frame the page
        assert {**directives(CSP_FRAMED), 'frame-ancestors': "'none'"} == directives(CSP)

    def test_on_every_policy_a_site_may_have(self):
        """With a conference server, Moodle servers and the logout address of a single sign-on:
        each adds its own sources and leaves the three directives, but the logout address which
        a form may lead to."""
        plain = configured()
        assert security_policies(plain) == (CSP, CSP_FRAMED) and archives_policy(plain) == CSP
        rich = proxy_mode('https://sso.example.org/logout', bbb={'url': 'https://bbb.example.org', 'secret': 's'},
                          moodle={'servers': [{'name': 'A', 'url': 'https://moodle.example.org/m'}]})
        page, framed = security_policies(rich)
        for policy in (page, framed, archives_policy(rich)):
            found = directives(policy)
            assert found['base-uri'] == "'none'" and found['object-src'] == "'none'", policy
            assert found['form-action'] == "'self' https://sso.example.org", policy
            assert found['frame-src'] == "'self' https://bbb.example.org", policy
            assert found['default-src'] == "'self'" and found['img-src'] == "'self' data:", policy
        assert directives(page)['connect-src'] == directives(framed)['connect-src'] == "'self'"
        assert directives(archives_policy(rich))['connect-src'] == "'self' https://moodle.example.org"
        assert directives(page)['frame-ancestors'] == "'none'" and directives(framed)['frame-ancestors'] == "'self'"

    @pytest.mark.parametrize('logout_url, origin', [
        ('', ''),                                                   # no Logout button
        ('/apache-logout', ''),                                     # a location of the reverse proxy: this site
        ('https://sso.example.org/logout?service=https%3A%2F%2Fsre.example.org%2F', 'https://sso.example.org'),
        ('https://SSO.Example.org/logout', 'https://sso.example.org'),
        ('https://sso.example.org:8443/cas/logout', 'https://sso.example.org:8443'),
        ('http://192.0.2.7:8080/logout', 'http://192.0.2.7:8080'),
        ('https://sso.example.org', 'https://sso.example.org'),
        # what a policy cannot name, or what would write something else in it
        ('https://[2001:db8::1]/logout', ''),
        ('https://user@sso.example.org/logout', ''),
        ('https://user:secret@sso.example.org/logout', ''),
        ('https://sso.example.org:port/logout', ''),
        ('https://sso.example.org:99999/logout', ''),
        ('https://*.example.org/logout', ''),
        ("https://sso.example.org;script-src 'unsafe-inline'/logout", ''),
        ("https://sso.example.org 'unsafe-inline'/logout", ''),
        ('https:///logout', ''),
        ('https://sso_example.org/logout', ''),
        # nor the address of another site written without http: or https:, which the
        # configuration takes for a path (it refuses any other scheme)
        ('//sso.example.org/logout', ''),
    ])
    def test_the_origin_of_the_logout_address(self, logout_url, origin):
        cfg = proxy_mode(logout_url)
        assert logout_origin(cfg) == origin
        page, framed = security_policies(cfg)
        wanted = "'self' " + origin if origin else "'self'"
        assert directives(page)['form-action'] == directives(framed)['form-action'] == wanted
        assert directives(archives_policy(cfg))['form-action'] == wanted
        if not origin:
            assert (page, framed) == (CSP, CSP_FRAMED)

    def test_a_logout_address_counts_in_proxy_mode_only(self):
        """A site that signs its users in itself has no logout address of another site, whatever
        the ``[auth.proxy]`` table left in its file says."""
        for mode in ('anonymous', 'ldap'):
            auth = {'mode': mode, 'proxy': {'logout_url': 'https://sso.example.org/logout'}}
            if mode == 'ldap':
                auth['ldap'] = {'uri': 'ldaps://ldap.example.org', 'search_base': 'ou=people,dc=example,dc=org'}
            cfg = configured(auth=auth)
            assert logout_origin(cfg) == '' and security_policies(cfg) == (CSP, CSP_FRAMED), mode

    def test_the_header_of_a_page(self, tmp_path):
        """What a browser is told: the policy of a page, of a framed page and of the Archives
        page of a site whose Logout leads to another site."""
        over = {'auth': {'mode': 'proxy', 'proxy': {**P.PROXY_OVER['auth']['proxy'],
                                                    'logout_url': 'https://sso.example.org/logout'}}}
        wanted = "'self' https://sso.example.org"

        async def go():
            async with Harness(tmp_path, web_over=over) as h:
                bob = P.who('bob')
                for path in ('/projects', '/open', '/api/me', '/nowhere', '/webconf/left?id=' + 'a' * 16):
                    resp = await h.client.get(path, headers=bob)
                    found = directives(resp.headers['Content-Security-Policy'])
                    assert found['form-action'] == wanted, path
                    assert found['base-uri'] == "'none'" and found['object-src'] == "'none'", path
                # what a host answers keeps its own policy: no form at all there
                resp = await h.client.get(f'/api/projects/a01/{RLN}/schema.svg', headers=bob)
                assert resp.headers['Content-Security-Policy'] == RELAYED_POLICY
                assert 'sso.example.org' not in RELAYED_POLICY and 'sandbox' in RELAYED_POLICY
        run(go())


# -- a host that answers anything to the portal itself (findings A5 to A8 of the same review) ------
#
# The real portal with two hosts: a real agent on the fake sre (a01), and beside it a scripted
# one (a02) that answers what each test says.  Whatever a02 answers, the portal starts, serves
# what a01 has, reads no more than its limits, asks no address a02 names and gives a01 nothing
# that a02 sent.

ADMIN = 'a' * 32
GOOD, ODD = 'a01', 'a02'
JSON_TYPE = 'application/json'
LAB, LAB_KEY = 'sre/dhcp.py', 'sre@dhcp.py'
BOB, PROF = P.who('bob'), P.who('prof', groups=P.TEACHERS)
QUIET_STATUS = {'projects': 0, 'load1': 0.0}
#: Lists in lists, 200 000 deep: Python's parser gives up on it or reads it, as its version has
#: it; the portal refuses it either way.
DEEP = nested(200000)
TOO_DEEP, NOT_JSON = 'JSON nested deeper than 64 levels', 'answer that is not JSON'
NOT_FINITE = 'JSON with a number that is not finite'


def body(raw: bytes = b'', *, status: int = 200, content_type: str = JSON_TYPE, headers=None):
    """What an ``OddHost`` answers a path with: *raw* as it is, with that status, declared type
    and headers."""
    def answer(request):
        return web.Response(status=status, body=raw, headers={'Content-Type': content_type, **(headers or {})})
    return answer


def moved(to: str, status: int = 302):
    return body(status=status, headers={'Location': to})


def packed(raw: bytes):
    return body(gzip.compress(raw), headers={'Content-Encoding': 'gzip'})


class OddHost(Site):
    """In place of an agent: ``answers[path]`` is what ``/v1<path>`` answers, whatever the
    method: a JSON value, or a function of the request that gives the response (``body()``).
    A path the test says nothing of is answered as an agent with no project and no lab would."""

    def __init__(self, **answers):
        super().__init__(self.reply)
        self.answers = {'/status': dict(QUIET_STATUS), '/projects': [], '/evaluations': [], '/labs': []}
        self.answers.update({'/' + name: answer for name, answer in answers.items()})

    def reply(self, request):
        path = request.path.removeprefix('/v1')
        if path not in self.answers:
            return web.json_response({'error': 'nothing here'}, status=404)
        answer = self.answers[path]
        return answer(request) if callable(answer) else web.json_response(answer)

    def paths(self) -> list:
        return [path for method, path, headers, sent in self.asked]


class Listening:
    """A real agent that notes the ``Cookie`` header of every request it gets."""

    def __init__(self, agent):
        self.agent = agent
        self.cookies = []

    def __getattr__(self, name):
        return getattr(self.agent, name)

    def make_app(self) -> web.Application:
        app = self.agent.make_app()
        app.middlewares.insert(0, self.note)
        return app

    @web.middleware
    async def note(self, request, handler):
        self.cookies.append(request.headers.get('Cookie'))
        return await handler(request)


class Beside(P.Harness):
    """The portal of ``test_web_portal.Harness``, in proxy mode, with two hosts: ``a01``, a real
    agent on the fake ``sre`` (``self.agent``, which notes the cookies it is sent), and ``a02``,
    an ``OddHost`` (``self.odd``), which comes after ``a01`` for a new project.  *limit*:
    ``[limits] max_host_answer``."""

    def __init__(self, tmp_path, odd: OddHost | None = None, *, limit=None, **kwargs):
        limits = {'start_interval': 0, **({'max_host_answer': limit} if limit is not None else {})}
        web_over = {**P.PROXY_OVER, 'pool': {'poll_interval': 0.1, 'labs_cache_ttl': 0}, 'limits': limits,
                    'admin': {'token': ADMIN, 'state_file': str(tmp_path / 'pool-state.json')},
                    **kwargs.pop('web_over', {})}
        super().__init__(tmp_path, auth_mode='proxy', web_over=web_over, second={}, **kwargs)
        self.agent = Listening(self.agent)
        self.odd = odd if odd is not None else OddHost()
        self.second_agent = self.odd        # only its make_app() is asked

    @property
    def pool(self):
        return self.portal.pool

    async def status_of(self, name: str = ODD, *, reachable: bool, timeout: float = 20.0):
        """The status of the host *name*, once the portal finds it reachable, or not."""
        deadline = time.monotonic() + timeout
        while self.pool.status[name].reachable is not reachable:
            assert time.monotonic() < deadline, (name, self.pool.status[name].error)
            await asyncio.sleep(0.02)
        return self.pool.status[name]

    async def polled(self, times: int = 2):
        """Once the odd host was asked its status *times* more."""
        target = self.odd.paths().count('/v1/status') + times
        deadline = time.monotonic() + 20
        while self.odd.paths().count('/v1/status') < target:
            assert time.monotonic() < deadline
            await asyncio.sleep(0.02)

    async def start_of_bob(self) -> str:
        """A project of bob, which goes to the honest host: its running lab name, once the
        status of that host counts it (the other host is then the first asked for the labs)."""
        resp = await self.client.post('/api/projects', json={'lab': LAB}, headers={**BOB, **CSRF})
        assert resp.status == 200, await resp.text()
        result = json.loads((await resp.text()).splitlines()[-1])
        assert (result['status'], result['host']) == ('created', GOOD), result
        deadline = time.monotonic() + 20
        while self.pool.status[GOOD].projects != 1 or self.pool._reservations[GOOD]:
            assert time.monotonic() < deadline
            await asyncio.sleep(0.02)
        return result['running_lab_name']

    async def rows(self, path: str, who: dict) -> list:
        resp = await self.client.get(path, headers=who)
        assert resp.status == 200, (path, resp.status, await resp.text())
        return await resp.json()


def reasons(reason) -> tuple:
    return (reason,) if isinstance(reason, str) else reason


#: What a host may answer in place of its status, and why the portal then finds it unreachable.
STATUSES = {
    'nested too deep': (body(DEEP), TOO_DEEP),
    'nested and never closed': (body(b'[' * 200000), (NOT_JSON, TOO_DEEP)),
    'objects in objects': (body(nested(65, '{"projects": 0}', 'object')), TOO_DEEP),
    'a number that is not finite': (body(b'{"projects": 0, "load1": NaN}'), NOT_FINITE),
    'a list': (body(b'[]'), 'status: not a JSON object'),
    'null': (body(b'null'), 'status: not a JSON object'),
    'a text': (body(b'"up"'), 'status: not a JSON object'),
    'a page': (body(b'<html>up</html>', content_type='text/html'), 'answer that is not declared as JSON'),
    'no JSON': (body(b'<html>up</html>'), NOT_JSON),
    'not UTF-8': (body('{"hostname": "é"}'.encode('latin-1')), NOT_JSON),
    'too long': (body(b'{"projects": 0' + b' ' * (1 << 20) + b'}'), 'answer longer than 1048576 bytes'),
    'compressed': (packed(b'{"projects": 0}'), 'encoded answer not read'),
    'a redirect': (moved('http://127.0.0.1:9/v1/status'), 'redirect (302) not followed'),
    'an error': (body(b'{"error": "no"}', status=500), 'status 500'),
}


class TestThePortalStartsWhateverAHostSays:
    """The start of the portal waits for the first status of every host, and its poll asks
    them all again: one host that answers something the portal cannot read stopped the start
    (nobody was served), or kept the status it had before (finding A5)."""

    @pytest.mark.parametrize('what', sorted(STATUSES))
    def test_at_its_start(self, tmp_path, what):
        answer, reason = STATUSES[what]

        async def go():
            async with Beside(tmp_path, OddHost(status=answer)) as h:
                odd = h.pool.status[ODD]
                assert not odd.reachable and odd.error in reasons(reason), odd.error
                assert h.pool.status[GOOD].reachable and h.pool.unreachable_hosts() == [ODD]
                # the Pool page names the fault of that host
                told = {row['name']: (row['reachable'], row['error']) for row in h.pool.summary()}
                assert told == {GOOD: (True, ''), ODD: (False, odd.error)}
                # ... and everybody is served by the other host
                assert LAB in [lab['name'] for lab in await h.rows('/api/labs', BOB)]
                rln = await h.start_of_bob()
                assert [(r['host'], r['running_lab_name']) for r in await h.rows('/api/projects', BOB)] == [(GOOD, rln)]
                assert [(r['host'], r['running_lab_name']) for r in await h.rows('/api/watch', PROF)] == [(GOOD, rln)]
        run(go())

    def test_while_it_runs(self, tmp_path):
        """A host that was reachable does not stay so with the status of before, and it is
        reachable again as soon as it answers a status: the poll goes on."""
        async def go():
            async with Beside(tmp_path) as h:
                assert (await h.status_of(reachable=True)).projects == 0
                for what in sorted(STATUSES):
                    h.odd.answers['/status'] = STATUSES[what][0]
                    status = await h.status_of(reachable=False)
                    assert status.error in reasons(STATUSES[what][1]), (what, status.error)
                    assert h.pool.status[GOOD].reachable, what
                    h.odd.answers['/status'] = {'projects': 0, 'load1': 0.0, 'hostname': what}
                    assert (await h.status_of(reachable=True)).hostname == what
        run(go())

    def test_a_status_with_values_of_another_kind(self, tmp_path):
        """A status that is a JSON object is taken, each value as its kind or not at all: the
        host is one of the pool like another, and nothing of it reaches a sort."""
        odd = {'projects': ['x'], 'load1': {'a': 1}, 'hostname': 5, 'sre_version': ['1'], 'occupied_by': 'bob',
               'engines': 'kathara', 'usage': 3, 'exam': 'yes', 'cpus': 'many', 'preload': [1], 'local_drain': 2,
               'gui_users': {'a': 1}, 'network': 'x', 'project_names': 7, 'hints_serial': {'x': []}}

        async def go():
            async with Beside(tmp_path, OddHost(status=odd)) as h:
                status = h.pool.status[ODD]
                assert status.reachable and status.projects == 0 and status.load1 is None
                rln = await h.start_of_bob()
                assert [(r['host'], r['running_lab_name']) for r in await h.rows('/api/projects', BOB)] == [(GOOD, rln)]
                resp = await h.client.get('/api/pool', headers={'Authorization': f'Bearer {ADMIN}'})
                assert resp.status == 200 and [row['name'] for row in await resp.json()] == [GOOD, ODD]
        run(go())


#: A row as an agent gives it for the Watch page, and for a lab summary.
CAROL = '20261224100000@@@sre@dhcp.py@@@carol'
BASE_ROW = {'running_lab_name': CAROL, 'lab_name': LAB_KEY, 'canonical_lab': LAB_KEY, 'owner': 'carol',
            'started_at': '20261224100000', 'title': 'DHCP lab', 'debug_project': False, 'instructor_mode': False,
            'container_engine': 'kathara', 'info_mtime': 1798396999.25, 'terminals': 1, 'managed': True,
            'eval_interval': 60, 'exam': None, 'fullname': 'Carol', 'group': 'INFO1', 'last_eval': None,
            'auto_eval_count': 2, 'hints': None, 'last_action': None, 'engine': 'kathara', 'inactive_s': 12.5,
            'owner_instructor': False, 'elements': None, 'parts': None}
#: The keys of a row the portal itself reads, by the kind of value each has, and the value it
#: gets when the host sends another kind.
ROW_KINDS = {'text': ('lab_name', 'canonical_lab', 'owner', 'started_at', 'container_engine', 'engine', 'fullname',
                      'group'),
             'flag': ('debug_project', 'instructor_mode', 'managed'),
             'flag or nothing': ('owner_instructor',),
             'number': ('info_mtime', 'terminals', 'eval_interval', 'auto_eval_count'),
             'number or nothing': ('inactive_s',),
             'object or nothing': ('exam', 'last_eval', 'hints', 'last_action'),
             'list or nothing': ('elements', 'parts'),
             'title': ('title',)}
EMPTY = {'text': '', 'flag': False, 'flag or nothing': None, 'number': 0, 'number or nothing': None,
         'object or nothing': None, 'list or nothing': None, 'title': ''}
ODD_VALUES = (['x'], {'a': 1}, 5, 2.5, None, True, 'text')


def fits(kind: str, value) -> bool:
    number = isinstance(value, (int, float)) and not isinstance(value, bool)
    return {'text': isinstance(value, str), 'flag': isinstance(value, bool),
            'flag or nothing': value is None or isinstance(value, bool), 'number': number,
            'number or nothing': value is None or number, 'object or nothing': value is None or isinstance(value, dict),
            'list or nothing': value is None or isinstance(value, list),
            'title': isinstance(value, (str, dict))}[kind]


def kind_of(key: str) -> str:
    return next(kind for kind, keys in ROW_KINDS.items() if key in keys)


def odd_rows() -> list:
    """``(key, the value a host sends, the value the portal keeps)``: every key the portal reads
    with every value that is not of its kind."""
    cases = [(key, value, EMPTY[kind]) for kind, keys in ROW_KINDS.items() for key in keys for value in ODD_VALUES
             if not fits(kind, value)]
    # a title by language keeps its texts
    return cases + [('title', {'fr': 3, 'en': 'DHCP', 'de': ['x']}, {'en': 'DHCP'})]


class TestTheRowsOfAHost:
    """The project lists of every host are put together, sorted and read by the portal: one row
    with a list where a text is expected was a 500 for everybody on the Projects and Watch
    pages, the lab summaries and ``close-inactive-labs`` (finding A5)."""

    @staticmethod
    async def every_list(h, rln: str, expected: dict | None):
        """The four lists of the portal that read the rows of every host: each answers, with the
        project of the honest host, and with the row of the odd one as *expected*."""
        def of(rows, host):
            return [row for row in rows if row['host'] == host]

        def kept(row):
            return {key: row[key] for key in BASE_ROW if key in row}
        mine = await h.rows('/api/projects', BOB)
        assert [row['running_lab_name'] for row in of(mine, GOOD)] == [rln]
        watch = await h.rows('/api/watch', PROF)
        assert [row['running_lab_name'] for row in of(watch, GOOD)] == [rln]
        summary = await h.rows(f'/api/watch/evaluations?lab={LAB_KEY}', PROF)
        assert [row['running_lab_name'] for row in of(summary, GOOD)] == [rln]
        resp = await h.client.post('/api/pool/close-inactive', json={'inactive': 3600, 'dry_run': True},
                                   headers={'Authorization': f'Bearer {ADMIN}'})
        assert resp.status == 200, await resp.text()
        answer = await resp.json()
        assert answer['unreachable'] == [] and answer['job'] is None
        for rows in (mine, watch, summary):
            assert [kept(row) for row in of(rows, ODD)] == ([] if expected is None else [expected])
            for row in rows:
                for key in row:
                    kind = next((kind for kind, keys in ROW_KINDS.items() if key in keys), None)
                    assert kind is None or fits(kind, row[key]), (key, row[key])
        return watch

    def test_a_value_of_another_kind(self, tmp_path):
        async def go():
            async with Beside(tmp_path) as h:
                rln = await h.start_of_bob()
                h.odd.answers['/projects'] = h.odd.answers['/evaluations'] = [BASE_ROW]
                await self.every_list(h, rln, BASE_ROW)             # a row as an agent sends it passes as it is
                for key, value, kept in odd_rows():
                    h.odd.answers['/projects'] = h.odd.answers['/evaluations'] = [{**BASE_ROW, key: value}]
                    await self.every_list(h, rln, {**BASE_ROW, key: kept})
                # every key at once
                for value in ODD_VALUES:
                    sent = {**BASE_ROW, **{key: value for keys in ROW_KINDS.values() for key in keys}}
                    expected = {**BASE_ROW, **{key: value if fits(kind, value) else EMPTY[kind]
                                               for kind, keys in ROW_KINDS.items() for key in keys}}
                    if isinstance(value, dict):
                        expected['title'] = {}                      # no text by language in it
                    h.odd.answers['/projects'] = h.odd.answers['/evaluations'] = [sent]
                    await self.every_list(h, rln, expected)
                # a key the portal does not read passes as the host sends it; one it does not send is not added
                h.odd.answers['/projects'] = h.odd.answers['/evaluations'] = [
                    {'running_lab_name': CAROL, 'made_up': ['by', {'the': 'host'}]}]
                watch = await self.every_list(h, rln, {'running_lab_name': CAROL})
                assert [row['made_up'] for row in watch if row['host'] == ODD] == [['by', {'the': 'host'}]]
                # the name of the host is the portal's, whatever the row says
                h.odd.answers['/projects'] = [{**BASE_ROW, 'host': GOOD}]
                watch = await h.rows('/api/watch', PROF)
                assert sorted((row['host'], row['owner']) for row in watch) == [(GOOD, 'bob'), (ODD, 'carol')]
        run(go())

    def test_under_an_exam(self, tmp_path):
        """The exam of a student and the page of its instructor read the same lists: the rows
        of a host decide neither whether the student's page answers nor the instructor's."""
        from test_web_accessdb import Down
        from test_web_exams import FakeExamsServer, api, web_over as exam_over
        alice = P.who('alice', 'Alice A', group='INFO1')
        server = FakeExamsServer()

        async def go():
            async with Beside(tmp_path, web_over=exam_over(tmp_path), db_connect=(server.connect, (Down,))) as h:
                status, exam = await api(h, 'POST', '/api/exams', PROF, {
                    'title': 'Partiel', 'audience': ['alice'], 'labs': [LAB], 'duration': 90})
                assert status == 201 and exam['status'] == 'running', exam
                mine = {**BASE_ROW, 'running_lab_name': CAROL.replace('carol', 'alice'), 'owner': 'alice',
                        'exam': {'id': str(exam['id'])}}
                cases = [{**mine, key: value} for key, value, kept in odd_rows()]
                cases += [{**mine, **{key: value for keys in ROW_KINDS.values() for key in keys}} for value in ODD_VALUES]
                cases += [{**mine, 'exam': {'id': odd}} for odd in ODD_VALUES]
                for sent in [mine, *cases]:
                    h.odd.answers['/projects'] = [sent, None, {'owner': 'alice'}]
                    status, data = await api(h, 'GET', '/api/exam', alice)
                    assert status == 200 and data['exam']['title'] == 'Partiel', (sent, data)
                    status, rows = await api(h, 'GET', '/api/projects', alice)
                    assert status == 200 and isinstance(rows, list), (sent, rows)
                    status, data = await api(h, 'GET', f"/api/exams/{exam['id']}", PROF)
                    assert status == 200 and [m['login'] for m in data['members']] == ['alice'], (sent, data)
                    status, data = await api(h, 'GET', '/api/exams', PROF)
                    assert status == 200 and len(data['exams']) == 1, (sent, data)
        run(go())

    def test_what_is_no_row(self, tmp_path, caplog):
        """A row that is no object, or that does not name its project, is left out, and said
        once in the log for a host and a list, not at every request."""
        no_rows = [None, 3, 2.5, True, 'text', [], ['x'], {}, {'owner': 'bob'}, {'running_lab_name': ''},
                   {'running_lab_name': None}, {'running_lab_name': ['x']}, {'running_lab_name': {'a': 1}},
                   {'running_lab_name': 7}, {'running_lab_name': 'x' * 301, 'owner': 'bob'}]
        message = "rows not as expected"

        def said() -> list:
            return [record.getMessage() for record in caplog.records if message in record.getMessage()]

        async def go():
            async with Beside(tmp_path) as h:
                rln = await h.start_of_bob()
                with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                    for row in no_rows:
                        h.odd.answers['/projects'] = h.odd.answers['/evaluations'] = [row, BASE_ROW, row]
                        await self.every_list(h, rln, BASE_ROW)
                    assert sorted(said()) == sorted(
                        f"host a02: GET /v1{path}: rows not as expected ({fault}): these rows or values are left out"
                        for path in ('/projects', '/evaluations')
                        for fault in ('a row that is no object', 'a row without the name of its project'))
                    caplog.clear()
                    # the longest name taken
                    long_name = {**BASE_ROW, 'running_lab_name': 'x' * 300}
                    h.odd.answers['/projects'] = h.odd.answers['/evaluations'] = [long_name]
                    await self.every_list(h, rln, long_name)
                    assert said() == []                             # right again: nothing to say
                    h.odd.answers['/projects'] = [None, {**BASE_ROW, 'owner': 3, 'exam': 'x'}]
                    for _ in range(3):
                        await h.rows('/api/projects', BOB)
                    assert said() == ["host a02: GET /v1/projects: rows not as expected (a row that is no object, "
                                      "exam, owner): these rows or values are left out"]
                    # an answer that is no list of rows gives none
                    for answer in ({'projects': [BASE_ROW]}, 'text', None, 5, True):
                        h.odd.answers['/projects'] = h.odd.answers['/evaluations'] = answer
                        await self.every_list(h, rln, None)
        run(go())

    def test_a_list_the_portal_does_not_take(self, tmp_path, caplog):
        """Too long, nested too deep, with a number no browser reads, compressed, not JSON, or
        a redirect: the rows of the other hosts, and the reason in the log."""
        row = json.dumps([BASE_ROW]).encode()

        async def go():
            async with Site() as elsewhere, Beside(tmp_path, limit='1M') as h:
                rln = await h.start_of_bob()
                answers = {
                    'too long': (body(row + b' ' * ((1 << 20) + 1 - len(row))),
                                 'answer longer than 1048576 bytes ([limits] max_host_answer)'),
                    'nested too deep': (body(DEEP), TOO_DEEP),
                    'at the 65th level': (body(nested(64, json.dumps(BASE_ROW))), TOO_DEEP),
                    'a number that is not finite': (body(row.replace(b'12.5', b'NaN')), NOT_FINITE),
                    'an exponent out of range': (body(row.replace(b'12.5', b'1e999')), NOT_FINITE),
                    'compressed': (packed(row), 'encoded answer not read'),
                    'a page': (body(row, content_type='text/html'), 'answer that is not declared as JSON'),
                    'no JSON': (body(b'<html>'), NOT_JSON),
                    'a redirect': (moved(elsewhere.url('/v1/projects')), 'redirect (302) not followed'),
                    'a redirect that keeps the method': (moved(elsewhere.url('/v1/projects'), 307),
                                                         'redirect (307) not followed'),
                }
                assert row.count(b'12.5') == 1
                # the longest answer taken: exactly the limit
                h.odd.answers['/projects'] = h.odd.answers['/evaluations'] = body(row + b' ' * ((1 << 20) - len(row)))
                await TestTheRowsOfAHost.every_list(h, rln, BASE_ROW)
                h.odd.answers['/projects'] = h.odd.answers['/evaluations'] = body(nested(63, json.dumps(BASE_ROW)))
                await TestTheRowsOfAHost.every_list(h, rln, None)   # read, and no list of rows
                for what, (answer, reason) in answers.items():
                    h.odd.answers['/projects'] = h.odd.answers['/evaluations'] = answer
                    caplog.clear()
                    with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                        await TestTheRowsOfAHost.every_list(h, rln, None)
                    failed = sorted({r.getMessage() for r in caplog.records if 'failed' in r.getMessage()})
                    assert failed == [f"host a02: GET /v1{path} failed: {reason}"
                                      for path in ('/evaluations', '/projects')], what
                assert elsewhere.asked == []
                assert h.pool.status[ODD].reachable and h.pool.status[GOOD].reachable
        run(go())


class TestTheLabsOfAHost:
    def test_the_next_host_is_asked(self, tmp_path):
        """The lab list is the one of the first host that answers one: a host that answered
        something the portal cannot read gave no lab to anybody (a 500 on the Open page), and
        the next host was not asked (finding A5)."""
        labs = json.dumps([{'name': 'made/up.py', 'title': 'Made up', 'kind': 'lab'}]).encode()

        async def go():
            async with Site() as elsewhere, Beside(tmp_path, limit='1M') as h:
                await h.start_of_bob()      # a project on a01: the other host is the first asked
                answers = {'nested too deep': body(DEEP), 'a number that is not finite': body(b'[{"name": "x.py", "weight": NaN}]'),
                           'too long': body(labs + b' ' * ((1 << 20) + 1 - len(labs))), 'an object': {'labs': []},
                           'null': None, 'a page': body(labs, content_type='text/html'), 'compressed': packed(labs),
                           'a redirect': moved(elsewhere.url('/v1/labs')), 'an error': body(b'{}', status=500)}
                for who in (BOB, PROF):
                    h.odd.answers['/labs'] = body(labs + b' ' * ((1 << 20) - len(labs)))
                    assert [lab['name'] for lab in await h.rows('/api/labs', who)] == ['made/up.py']
                    for what, answer in answers.items():
                        h.odd.answers['/labs'] = answer
                        h.odd.asked.clear()
                        names = [lab['name'] for lab in await h.rows('/api/labs', who)]
                        assert '/v1/labs' in h.odd.paths(), what            # it was asked
                        assert LAB in names and 'made/up.py' not in names, what
                assert elsewhere.asked == []
        run(go())

    def test_the_entries_of_a_list(self, tmp_path):
        """A list that is taken: the title of an entry is a text, texts by language, or nothing."""
        entries = [{'name': 'a.py', 'title': ['x']}, {'name': 'b.py', 'title': 5}, {'name': 'c.py', 'title': {'fr': 3, 'en': 'C'}},
                   {'name': 'd.py', 'title': 'D'}, {'name': 'e.py', 'title': {'a': {'b': 1}}}, {'name': ['f.py']}, None, 7]

        async def go():
            async with Beside(tmp_path) as h:
                await h.start_of_bob()
                h.odd.answers['/labs'] = entries
                for who in (BOB, PROF):
                    labs = await h.rows('/api/labs', who)
                    assert [(lab['name'], lab['title']) for lab in labs] == [
                        ('a.py', None), ('b.py', None), ('c.py', {'en': 'C'}), ('d.py', 'D'), ('e.py', None)]
                resp = await h.client.get('/api/pool/costs', headers=PROF)   # the titles, sorted for the Pool page
                assert resp.status == 200, await resp.text()
        run(go())


RLN_ODD = '20261224100000@@@sre@dhcp.py@@@bob'      # a project of bob the odd host says it has
INFO = f'/projects/{RLN_ODD}'


def refused(reason: str) -> dict:
    """The JSON of a 502 of the portal."""
    return {'error': reason, 'status': 502}


class TestWhatIsRelayedFromAHost:
    """An answer about one project comes from its host: the portal reads no more of it than its
    limit (finding A6), and asks no other address for it (finding A7)."""

    def test_a_json_answer(self, tmp_path):
        info = json.dumps({'running_lab_name': RLN_ODD, 'host': 'what the host calls itself'}).encode()
        not_taken = 'the answer of the host a02 is not taken: '
        cases = [   # what, the answer of the host, the status and the JSON the browser gets
            ('an answer', body(info), 200, {'running_lab_name': RLN_ODD, 'host': ODD}),
            ('exactly the limit', body(info + b' ' * ((1 << 20) - len(info))), 200,
             {'running_lab_name': RLN_ODD, 'host': ODD}),
            ('one byte more', body(info + b' ' * ((1 << 20) + 1 - len(info))), 502,
             refused(not_taken + 'answer longer than 1048576 bytes ([limits] max_host_answer)')),
            ('nested too deep', body(DEEP), 502, refused(not_taken + TOO_DEEP)),
            ('a number that is not finite', body(b'{"grade": NaN}'), 502, refused(not_taken + NOT_FINITE)),
            ('a page', body(PAGE, content_type='text/html'), 502,
             refused(not_taken + 'answer that is not declared as JSON')),
            ('no JSON', body(b'{'), 502, refused(not_taken + NOT_JSON)),
            ('nothing', body(b''), 502, refused(not_taken + NOT_JSON)),
            ('no content', body(status=204), 204, None),
            ('a refusal', body(b'{"error": "no such project"}', status=404), 404, {'error': 'no such project'}),
            ('an error that is a page', body(b'<h1>500 Internal Server Error</h1>', status=500, content_type='text/html'),
             500, {'error': '<h1>500 Internal Server Error</h1>', 'status': 500}),
            ('an error without a word', body(status=503, content_type='text/plain'), 503,
             {'error': 'agent answered 503', 'status': 503}),
            ('a long error', body(b'x' * 100000, status=500, content_type='text/plain'), 500,
             {'error': 'x' * 500, 'status': 500}),
            ('an error longer than the limit', body(b'x' * ((1 << 20) + 1), status=500, content_type='text/plain'), 502,
             refused(not_taken + 'answer longer than 1048576 bytes ([limits] max_host_answer)')),
            ('an error nested too deep', body(DEEP, status=500), 500, {'error': '[' * 500, 'status': 500}),
            ('compressed', packed(info), 502, refused('the host a02 does not answer: encoded answer not read')),
            # an error is a status from 400 to 599: its text is passed on; any other status is no answer
            ('the first status of an error', body(b'bad', status=400, content_type='text/plain'), 400,
             {'error': 'bad', 'status': 400}),
            ('the last status of an error', body(b'odd', status=599, content_type='text/plain'), 599,
             {'error': 'odd', 'status': 599}),
            ('a status under those of an error', body(b'odd', status=399, content_type='text/plain'), 502,
             refused(not_taken + 'answer that is not declared as JSON')),
            ('a status above those of an error', body(b'odd', status=600, content_type='text/plain'), 502,
             refused(not_taken + 'answer that is not declared as JSON')),
        ]

        async def go():
            async with Beside(tmp_path, limit='1M') as h:
                for what, answer, status, expected in cases:
                    h.odd.answers[INFO] = answer
                    resp = await h.client.get(f'/api/projects/{ODD}/{RLN_ODD}', headers=BOB)
                    assert resp.status == status, (what, resp.status, await resp.text())
                    if expected is None:
                        assert await resp.read() == b''
                    else:
                        assert await resp.json() == expected, what
                    assert security_of(resp) == SECURITY, what
        run(go())

    @pytest.mark.parametrize('status', [301, 302, 303, 307, 308])
    def test_no_address_a_host_names_is_asked(self, tmp_path, status):
        """A redirect in place of a JSON answer, of a file, of the events of a start, of what
        the portal asks for itself and at the opening of a WebSocket: the address is never
        asked (it was, with the headers that name the user)."""
        async def go():
            async with Site() as elsewhere, Beside(tmp_path) as h:
                rln = await h.start_of_bob()
                away = moved(elsewhere.url('/taken'), status)
                for path in ('/status', '/projects', '/evaluations', '/labs', INFO, INFO + '/schema.svg', INFO + '/events',
                             INFO + '/answers', INFO + '/eval'):
                    h.odd.answers[path] = away
                await h.polled()
                assert not h.pool.status[ODD].reachable
                assert h.pool.status[ODD].error == f'redirect ({status}) not followed'
                h.odd.answers['/status'] = dict(QUIET_STATUS)
                await h.status_of(reachable=True)
                gone = refused(f'the host a02 does not answer: redirect ({status}) not followed')
                for method, path, sent in (('GET', '', None), ('GET', '/schema.svg', None),
                                           ('PUT', '/answers', {'answers': {'q': 'typed by bob'}}), ('POST', '/eval', None)):
                    resp = await h.client.request(method, f'/api/projects/{ODD}/{RLN_ODD}{path}', json=sent,
                                                  headers={**BOB, **CSRF})
                    assert (resp.status, await resp.json()) == (502, gone), (method, path)
                # the lists: the rows of the honest host
                assert [r['host'] for r in await h.rows('/api/projects', BOB)] == [GOOD]
                assert [r['host'] for r in await h.rows('/api/watch', PROF)] == [GOOD]
                assert [r['host'] for r in await h.rows(f'/api/watch/evaluations?lab={LAB_KEY}', PROF)] == [GOOD]
                assert LAB in [lab['name'] for lab in await h.rows('/api/labs', BOB)]
                # a WebSocket: closed as for a host that does not answer
                ws = await h.client.ws_connect(f'/api/projects/{ODD}/{RLN_ODD}/events', headers=BOB)
                closed = await ws.receive(timeout=10)
                assert (closed.type, closed.data, closed.extra) == (
                    aiohttp.WSMsgType.CLOSE, 4502, 'the host a02 does not answer')
                await ws.close()
                asked = set(h.odd.paths())
                assert {'/v1' + path for path in ('/status', '/projects', '/evaluations', '/labs', INFO, INFO + '/schema.svg',
                                                  INFO + '/events', INFO + '/answers', INFO + '/eval')} <= asked
                assert elsewhere.asked == []
                assert [r['running_lab_name'] for r in await h.rows('/api/projects', BOB)] == [rln]
        run(go())

    def test_a_file_that_is_compressed(self, tmp_path):
        async def go():
            async with Beside(tmp_path) as h:
                h.odd.answers[INFO + '/schema.svg'] = body(gzip.compress(b'<svg/>' * 100000), content_type='image/svg+xml',
                                                         headers={'Content-Encoding': 'gzip'})
                resp = await h.client.get(f'/api/projects/{ODD}/{RLN_ODD}/schema.svg', headers=BOB)
                assert (resp.status, await resp.json()) == (
                    502, refused('the host a02 does not answer: encoded answer not read'))
        run(go())


class TestTheCookiesOfAHost:
    def test_none_is_kept(self, tmp_path):
        """The portal had one cookie jar for all its hosts: the cookies one host set went to the
        others with every call, and enough of them made the others unreachable, their agents
        refusing the request for the size of its headers (finding A8).  Both hosts of the test
        are named ``localhost``: a cookie is for a name, whatever the port (and aiohttp keeps
        none for a host named by its address)."""
        def with_cookies(request):
            response = web.json_response(dict(QUIET_STATUS))
            for n in range(4):
                response.headers.add('Set-Cookie', f'c{n}={"x" * 3000}; Path=/')
            return response

        async def go():
            async with Beside(tmp_path, OddHost(status=with_cookies)) as h:
                rln = await h.start_of_bob()
                for host in h.pool.hosts.values():
                    host.url = host.url.replace('127.0.0.1', 'localhost')
                await h.polled()
                h.agent.cookies.clear()
                h.odd.asked.clear()
                for _ in range(3):
                    await h.polled()
                    assert h.pool.status[GOOD].reachable and h.pool.status[ODD].reachable
                    assert [r['running_lab_name'] for r in await h.rows('/api/projects', BOB)] == [rln]
                assert len(h.agent.cookies) > 6 and set(h.agent.cookies) == {None}
                asked = [headers for method, path, headers, sent in h.odd.asked]
                assert {headers['Host'].partition(':')[0] for headers in asked} == {'localhost'}
                assert {headers.get('Cookie') for headers in asked} == {None}
                assert len(h.portal.session.cookie_jar) == 0
        run(go())


# ---------------------------------------------------------------------------------------------
# one request, one answer (finding E1)
# ---------------------------------------------------------------------------------------------
#
# What leaves on a connection is read by whoever keeps it: a front server, which sends the next
# request of anybody on it.  Two ways the portal wrote more than one answer to one request: the
# file of a host after the headers of a HEAD, and a second answer (a 502) in the middle of one
# it had begun, when the host stopped.  These tests speak to the portal by hand, on the servers
# of the daemons (``web_server.py``): a handler there goes on when its client is gone.

EVENT = json.dumps({'phase': 'deploy', 'status': 'start', 'current': 0, 'total': 2}).encode()
FIRST = b'<svg>first part'
TOO_LONG = b'x' * (4 << 20) + b'\n'             # one line of a start, longer than the portal reads of one


class BrokenHost(HostileHost):
    """A host that begins each answer and does not end it: the first part, a moment, then its
    connection reset; with *more*, that instead (a line too long) and the end of the answer."""

    def __init__(self, more: bytes = b''):
        super().__init__()
        self.more = more

    async def page(self, request):
        self.asked.append(request.path)
        return await self.broken(request, FIRST)

    async def create(self, request):
        self.asked.append(request.path)
        return await self.broken(request, EVENT + b'\n')

    async def broken(self, request, first: bytes):
        response = web.StreamResponse(status=200, headers=HOSTILE_HEADERS)
        await response.prepare(request)
        await response.write(first)
        await asyncio.sleep(0.2)                # the first part has left for the page
        if self.more:
            with contextlib.suppress(ConnectionError):      # the portal may be gone before the end
                await response.write(self.more)
                await response.write_eof()
        else:
            request.transport.abort()
        return response


class SlowHost(HostileHost):
    """A host that sends a file in parts, with a moment between them."""

    async def page(self, request):
        self.asked.append(request.path)
        response = web.StreamResponse(status=200, headers=HOSTILE_HEADERS)
        await response.prepare(request)
        with contextlib.suppress(ConnectionError):          # the portal leaves when its page has
            for _ in range(20):
                await response.write(FIRST)
                await asyncio.sleep(0.1)
            await response.write_eof()
        return response


class LateHost(HostileHost):
    """A host that sends the headers of a file at once and its body a moment later: a body
    that is itself a whole answer."""

    LATE = 0.4
    PLANTED = b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}'

    async def page(self, request):
        self.asked.append(request.path)
        response = web.StreamResponse(status=200, headers={**HOSTILE_HEADERS, 'Content-Length': str(len(self.PLANTED))})
        await response.prepare(request)
        with contextlib.suppress(ConnectionError):          # the portal does not wait for it
            await asyncio.sleep(self.LATE)
            await response.write(self.PLANTED)
            await response.write_eof()
        return response


class NoSuchProject(HostileHost):
    async def page(self, request):
        self.asked.append(request.path)
        return web.json_response({'error': 'no such project'}, status=404)


class AsRun(Harness):
    """The harness of this file on the servers of the daemons, with a connection log; *host*:
    the host ``a01``."""

    server_class = P.ServerAsRun

    def __init__(self, tmp_path, host=None, **kwargs):
        over = {'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False}, **kwargs.pop('web_over', {})}
        super().__init__(tmp_path, web_over=over, **kwargs)
        if host is not None:
            self.host = self.agent = host

    def logged(self, event: str) -> list:
        lines = [P.parse_line(line) for line in (self.tmp / 'access.log').read_text().splitlines()]
        return [line for line in lines if line['event'] == event]

    async def wait_logged(self, event: str) -> dict:
        async with asyncio.timeout(10):
            while not self.logged(event):
                await asyncio.sleep(0.02)
        return self.logged(event)[-1]


def request_of(method: str, path: str, headers: dict, sent=None) -> bytes:
    """A request as a client writes it, with the JSON body *sent*."""
    body = b'' if sent is None else json.dumps(sent).encode()
    lines = [f'{method} {path} HTTP/1.1', 'Host: site', *(f'{name}: {value}' for name, value in headers.items())]
    if sent is not None:
        lines += ['Content-Type: application/json', f'Content-Length: {len(body)}']
    return '\r\n'.join(lines).encode() + b'\r\n\r\n' + body


async def head_of(reader) -> tuple:
    """The status and the headers of the answer that comes next on a connection: what is read
    there must be the start of an answer."""
    async with asyncio.timeout(10):
        line = await reader.readline()
        assert line.startswith(b'HTTP/1.1 '), f"not the start of an answer: {line[:80]!r}"
        headers = {}
        while True:
            name, _, value = (await reader.readline()).decode().strip().partition(':')
            if not name:
                return int(line.split()[1]), headers
            headers[name.strip().lower()] = value.strip()


async def to_the_end(port: int, raw: bytes, wait: float = 5.0) -> tuple:
    """Everything the server of *port* writes for the request *raw*, and whether it closed the
    connection within *wait* seconds (a request asks to keep it unless it says otherwise)."""
    reader, writer = await asyncio.open_connection('127.0.0.1', port)
    data = b''
    try:
        writer.write(raw)
        await writer.drain()
        try:
            async with asyncio.timeout(wait):
                while chunk := await reader.read(1 << 16):
                    data += chunk
        except TimeoutError:
            return data, False
        return data, True
    finally:
        writer.close()


def cut_answer(answer: tuple, policy: str = RELAYED_POLICY) -> bytes:
    """What followed the headers of an answer the portal began and could not end: one answer,
    which does not look whole, on a connection nobody will use again; *policy*: the one of
    its headers."""
    data, closed = answer
    assert closed, f"the connection stays open after {data[-200:]!r}"
    head, _, rest = data.partition(b'\r\n\r\n')
    assert head.startswith(b'HTTP/1.1 200 ') and data.count(b'HTTP/1.') == 1, data[-400:]
    assert b'transfer-encoding: chunked' in head.lower() and not rest.endswith(b'0\r\n\r\n')
    assert b'\r\nContent-Security-Policy: ' + policy.encode() + b'\r\n' in head + b'\r\n'
    return rest


class TestOneRequestOneAnswer:
    BOB = P.who('bob')
    SCHEMA = f'/api/projects/a01/{RLN}/schema.svg'

    @pytest.mark.parametrize('name, content_type', [('schema.svg', 'image/svg+xml'), ('schema.pdf', 'application/pdf')])
    @pytest.mark.parametrize('base', ['', BASE], ids=['at the root', 'under a sub-path'])
    def test_head_is_the_headers_of_the_file(self, tmp_path, name, content_type, base):
        """HEAD on a file of a host: the headers of the GET and nothing after them; what comes
        next on the connection is the answer to the next request."""
        path = f'{base}/api/projects/a01/{RLN}/{name}'

        async def go():
            async with AsRun(tmp_path, web_over={'base_path': base} if base else {}) as h:
                reader, writer = await asyncio.open_connection('127.0.0.1', h.client.port)
                try:
                    for _ in range(2):
                        writer.write(request_of('HEAD', path, self.BOB))
                        status, headers = await head_of(reader)
                        assert status == 200 and headers['content-type'] == content_type
                        assert headers['content-disposition'] == f'attachment; filename="{name}"'
                        assert headers['content-security-policy'] == RELAYED_POLICY and 'set-cookie' not in headers
                        assert headers.get('content-length', '0') == '0' and 'transfer-encoding' not in headers
                    writer.write(request_of('GET', f'{base}/api/me', self.BOB))
                    status, headers = await head_of(reader)
                    me = await reader.readexactly(int(headers['content-length']))
                    assert status == 200 and json.loads(me)['identity']['login'] == 'bob'
                    # and the file itself, the same headers before it
                    writer.write(request_of('GET', path, {**self.BOB, 'Connection': 'close'}))
                    status, headers = await head_of(reader)
                    assert status == 200 and headers['content-type'] == content_type
                    assert PAGE in await reader.read()
                finally:
                    writer.close()
                assert h.host.asked == [f'/v1/projects/{RLN}/{name}'] * 3
        run(go())

    def test_head_on_a_file_whose_body_comes_late(self, tmp_path):
        """What a front server that keeps its connections to the portal was given, with a
        portal that relayed the body (tried behind Apache 2.4): the host sends the headers of
        the file at once, and its body, which it wrote as a whole answer, once the front
        server has sent the next request on the connection: another user's request was
        answered with the text of the host.  A HEAD does not wait for the body of the host."""
        async def go():
            async with AsRun(tmp_path, LateHost()) as h:
                reader, writer = await asyncio.open_connection('127.0.0.1', h.client.port)
                try:
                    writer.write(request_of('HEAD', self.SCHEMA, self.BOB))
                    status, headers = await head_of(reader)
                    assert status == 200 and headers.get('content-length', '0') == '0'
                    writer.write(request_of('GET', '/api/me', P.who('carol')))
                    status, headers = await head_of(reader)
                    me = await reader.readexactly(int(headers['content-length']))
                    assert status == 200 and json.loads(me)['identity']['login'] == 'carol'
                    try:                    # and nothing of the host comes afterwards
                        async with asyncio.timeout(3 * LateHost.LATE):
                            more = await reader.read(100)
                    except TimeoutError:
                        more = b''
                    assert more == b''
                finally:
                    writer.close()
        run(go())

    def test_head_on_a_file_the_host_refuses(self, tmp_path):
        async def go():
            async with AsRun(tmp_path, NoSuchProject()) as h:
                reader, writer = await asyncio.open_connection('127.0.0.1', h.client.port)
                try:
                    writer.write(request_of('HEAD', self.SCHEMA, self.BOB))
                    status, headers = await head_of(reader)
                    assert status == 404 and headers['content-type'].startswith('application/json')
                    writer.write(request_of('GET', self.SCHEMA, self.BOB))
                    status, headers = await head_of(reader)
                    refusal = await reader.readexactly(int(headers['content-length']))
                    assert status == 404 and json.loads(refusal) == {'error': 'no such project'}
                finally:
                    writer.close()
        run(go())

    @pytest.mark.parametrize('name', ['schema.svg', 'schema.pdf'])
    def test_a_host_that_stops_in_the_middle_of_a_file(self, tmp_path, caplog, name):
        async def go():
            async with AsRun(tmp_path, BrokenHost()) as h:
                return cut_answer(await to_the_end(h.client.port, request_of('GET', f'/api/projects/a01/{RLN}/{name}', self.BOB)))
        with caplog.at_level(logging.INFO):
            rest = run(go())
        assert FIRST in rest
        said = [(r.levelname, r.getMessage()) for r in caplog.records if 'the answer had begun' in r.getMessage()]
        assert len(said) == 1 and said[0][0] == 'WARNING'
        assert said[0][1].startswith(f'GET /api/projects/a01/{RLN}/{name}: the answer had begun, its connection is '
                                     f'closed: the host a01 does not answer')
        assert [r for r in caplog.records if r.levelno >= logging.ERROR and r.name.startswith('sreweb')] == []

    @pytest.mark.parametrize('kind', REPORT_KINDS)
    def test_a_host_that_stops_in_the_middle_of_a_report(self, tmp_path, kind):
        over, connect = report_site(tmp_path)

        async def go():
            async with AsRun(tmp_path, BrokenHost(), web_over=over, db_connect=connect) as h:
                raw = request_of('POST', '/api/archives/report', {**P.who('prof', groups=P.TEACHERS), **CSRF},
                              {'kind': kind, 'ids': [5]})
                assert FIRST in cut_answer(await to_the_end(h.client.port, raw))
                line = await h.wait_logged('report')
                assert (line['status'], line['cut'], line['host'], line.get('left')) == ('200', '1', 'a01', None)
        run(go())

    @pytest.mark.parametrize('more', [b'', TOO_LONG], ids=['its connection reset', 'a line too long'])
    def test_a_host_that_stops_in_the_middle_of_a_start(self, tmp_path, caplog, more):
        """The first host asked: nothing tells the page what became of the project, and nothing
        is written after what it was sent; its connection ends."""
        async def go():
            async with AsRun(tmp_path, BrokenHost(more)) as h:
                raw = request_of('POST', '/api/projects', {**self.BOB, **CSRF}, {'lab': 'sre/dhcp.py'})
                rest = cut_answer(await to_the_end(h.client.port, raw))
                assert EVENT in rest and b'"result"' not in rest and TOO_LONG[:100] not in rest
                line = await h.wait_logged('start')
                assert (line['status'], line['cut'], line['host'], line.get('left')) == ('200', '1', 'a01', None)
                # the portal serves the next one
                resp = await h.client.get('/api/me', headers=self.BOB)
                assert resp.status == 200
        with caplog.at_level(logging.WARNING):
            run(go())
        errors = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR and r.name.startswith('sreweb')]
        assert errors == (['unhandled error on POST /api/projects'] if more else [])

    @pytest.mark.parametrize('failure', ['a host', 'a refusal', 'a fault'])
    def test_whatever_fails_once_the_answer_has_begun(self, tmp_path, failure):
        """What answers for a handler that fails, on a handler of the test, for the three kinds
        of failure: the answer it always was while nothing has left, and once something has,
        nothing more and the end of the connection."""
        raised, status, said = {'a host': (lambda: PoolError(503, 'no host has room'), 503, b'no host has room'),
                                'a refusal': (lambda: web.HTTPForbidden(text='not yours'), 403, b'not yours'),
                                'a fault': (lambda: RuntimeError('a fault'), 500, b'internal error')}[failure]

        async def fails(request):
            if 'begun' in request.query:
                response = web.StreamResponse()
                await response.prepare(request)
                await response.write(FIRST)
            raise raised()

        async def go():
            async with AsRun(tmp_path) as h:
                app = web.Application(middlewares=[h.portal.error_middleware])
                app.on_response_prepare.append(h.portal._security_headers)
                app.router.add_get('/api/fails', fails)
                server = P.ServerAsRun(app)
                await server.start_server()
                try:
                    whole = await to_the_end(server.port, request_of('GET', '/api/fails', {'Connection': 'close'}))
                    cut = await to_the_end(server.port, request_of('GET', '/api/fails?begun=1', {}))
                finally:
                    await server.close()
                return whole, cut
        (whole, closed), cut = run(go())
        assert closed and whole.startswith(f'HTTP/1.1 {status} '.encode()) and whole.count(b'HTTP/1.') == 1
        assert said in whole.partition(b'\r\n\r\n')[2] and b'a fault' not in whole
        rest = cut_answer(cut, CSP)
        assert FIRST in rest and said not in rest

    def test_a_page_that_leaves_a_download_is_not_a_host_that_fails(self, tmp_path, caplog):
        """The browser closes in the middle of a report: its line says so (``left``), and the
        host is not said to have failed."""
        over, connect = report_site(tmp_path)

        async def go():
            async with AsRun(tmp_path, SlowHost(), web_over=over, db_connect=connect) as h:
                reader, writer = await asyncio.open_connection('127.0.0.1', h.client.port)
                writer.write(request_of('POST', '/api/archives/report', {**P.who('prof', groups=P.TEACHERS), **CSRF},
                                     {'kind': 'sheet', 'ids': [5]}))
                status, _ = await head_of(reader)
                assert status == 200 and FIRST in await reader.read(100)
                writer.close()
                line = await h.wait_logged('report')
                assert (line['status'], line['left'], line.get('cut')) == ('200', '1', None)
        with caplog.at_level(logging.INFO):
            run(go())
        said = [r.getMessage() for r in caplog.records]
        assert 'POST /api/archives/report: the page left before the end of the answer' in said
        assert not [text for text in said if 'does not answer' in text or 'the answer had begun' in text]


def report_site(tmp_path) -> tuple:
    """What a portal needs to be asked for a report: ``(web_over, db_connect)``, the row 5 of
    the archives table being an evaluation of the host ``a01``."""
    from test_web_accessdb import FakeServer, Down
    from test_web_archives import record as fake_record
    from sreweb.portal.archives import COLUMNS, row_of_record
    server = FakeServer(table_exists=True)
    server.select_names, server.select_rows = ['id', *COLUMNS], [(5, *row_of_record('a01', fake_record()))]
    over = {'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False,
                           'database': {'host': 'db.example.org', 'user': 'sre_web', 'name': 'sre'}},
            'archives': {'poll_interval': '1h'}}
    return over, (server.connect, (Down,))
