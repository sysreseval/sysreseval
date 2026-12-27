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
(the browser tests of ``test_web_hostile_host_browser.py`` put it behind the portal)."""
import asyncio
import json
import sys
from pathlib import Path

import pytest

pytest.importorskip('aiohttp')
pytest.importorskip('aiohttp_jinja2')
from aiohttp import web                                        # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))

import test_web_portal as P                                    # noqa: E402
from sreweb.agent import reports as agent_reports              # noqa: E402
from sreweb.config import web_config_from_dict                 # noqa: E402
from sreweb.portal.archives import REPORT_FILES, REPORT_KINDS  # noqa: E402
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
