"""The portal in front of a pool host that answers what it likes (the security review of
2026-12-24, finding A1): the real portal, and in place of an agent a scripted application that
answers a page with a script wherever a file or the events of a start are expected, with the
headers that would have it shown as a page of the site.

What the tests hold: every answer of the portal carries the security headers, whatever made
it (a page, a refusal or a redirect it raises, the 404 of its router, a static file, the
handshake of a WebSocket, what it relays from a host, what is outside its sub-path); and what
a host answers leaves with the content type, the name and the policy of the portal, as a
download, never with a header of that host."""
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
from sreweb.portal.archives import REPORT_FILES, REPORT_KINDS  # noqa: E402
from sreweb.portal.relay import NDJSON, RELAYED_POLICY         # noqa: E402
from sreweb.portal.routes import CSP                           # noqa: E402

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
                   'Access-Control-Allow-Origin': '*', 'X-Made-Up': 'by the host'}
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
