"""The Moodle button of the Archives page, without a browser: ``[moodle]`` of web.toml, the
security policy and the markup of the one page that is told the servers, and the browser modules
run by a JavaScript runtime (``zip_model.js``: the stored zip of the reports; ``moodle_model.js``:
who each report goes to, the grade sent, the parameters and the answers of Moodle's web services;
``moodle_client.js``: its requests, on a scripted ``fetch``).  The dialog itself, in a browser on
a fake Moodle server: ``tests/test_web_moodle_browser.py``."""
import base64
import csv
import html.parser
import io
import json
import re
import zipfile

import pytest

pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import test_web_portal as P                                                      # noqa: E402
from test_web_accessdb import FakeServer, Down                                   # noqa: E402
from fake_moodle import FakeMoodle, MoodleFailure, WORDS, BOM                    # noqa: E402
from test_web_templates import JS, WEB, js, js_project, render                   # noqa: E402, F401  (js: a fixture)
from sreweb.config import ConfigError, web_config_from_dict                      # noqa: E402
from sreweb.portal.routes import CSP, archives_policy, security_policies         # noqa: E402

SECRET = 'x' * 32
HOST = {'name': 'a01', 'url': 'https://a01.example.org:8443', 'token': 't' * 32}
BASE = {'secret': SECRET, 'hosts': [HOST]}
DB = {'host': 'db.example.org', 'user': 'sre_web', 'name': 'sre'}
MOODLE_MODULES = ('zip_model.js', 'moodle_model.js', 'worksheet_model.js', 'moodle_client.js', 'moodle_dialog.js')


def config(servers, **over):
    return web_config_from_dict({**BASE, 'moodle': {'servers': servers}, **over})


class TestConfig:
    def test_off_by_default(self):
        cfg = web_config_from_dict(BASE)
        assert not cfg.moodle.enabled and cfg.moodle.servers == [] and cfg.moodle.origins == []
        assert not web_config_from_dict({**BASE, 'moodle': {}}).moodle.enabled
        assert not config([]).moodle.enabled

    def test_servers(self):
        """The servers as the page is given them: the name, the URL without its trailing slash,
        scheme and host in lower case; the origins, once each, are what the policy names."""
        cfg = config([{'name': ' Cours ', 'url': 'HTTPS://Cours.Example.ORG/'},
                      {'name': 'Under a path', 'url': 'https://www.example.org:8443/moodle/'},
                      {'name': 'Same host', 'url': 'https://www.example.org:8443/other'},
                      {'name': 'A test server', 'url': 'http://127.0.0.1:8081'},
                      {'name': 'Another', 'url': 'http://localhost/m'}])
        assert cfg.moodle.enabled
        assert cfg.moodle.servers == [
            {'name': 'Cours', 'url': 'https://cours.example.org'},
            {'name': 'Under a path', 'url': 'https://www.example.org:8443/moodle'},
            {'name': 'Same host', 'url': 'https://www.example.org:8443/other'},
            {'name': 'A test server', 'url': 'http://127.0.0.1:8081'},
            {'name': 'Another', 'url': 'http://localhost/m'}]
        assert cfg.moodle.origins == ['https://cours.example.org', 'https://www.example.org:8443',
                                      'http://127.0.0.1:8081', 'http://localhost']

    @pytest.mark.parametrize('moodle, fragment', [
        ({'servers': 'https://m.example.org'}, 'list of tables'),
        ({'servers': ['https://m.example.org']}, 'a table'),
        ({'servers': [{'name': 'M', 'url': 'https://m.example.org', 'token': 'x'}]}, 'token'),
        ({'servers': [{'url': 'https://m.example.org'}]}, 'name'),
        ({'servers': [{'name': '', 'url': 'https://m.example.org'}]}, 'name'),
        ({'servers': [{'name': 'x' * 81, 'url': 'https://m.example.org'}]}, 'name'),
        ({'servers': [{'name': 'a\nb', 'url': 'https://m.example.org'}]}, 'name'),
        ({'servers': [{'name': 'M'}]}, 'url'),
        ({'servers': [{'name': 'M', 'url': 3}]}, 'url'),
        ({'servers': [{'name': 'M', 'url': 'm.example.org'}]}, 'url'),
        ({'servers': [{'name': 'M', 'url': 'ftp://m.example.org'}]}, 'url'),
        ({'servers': [{'name': 'M', 'url': 'https://'}]}, 'url'),
        ({'servers': [{'name': 'M', 'url': 'https://m.example.org:port'}]}, 'url'),
        # the password of the instructor goes there: never in clear but to the portal's own host
        ({'servers': [{'name': 'M', 'url': 'http://m.example.org'}]}, 'https'),
        ({'servers': [{'name': 'M', 'url': 'http://127.0.0.2'}]}, 'https'),
        ({'servers': [{'name': 'M', 'url': 'https://prof:pw@m.example.org'}]}, 'user name'),
        ({'servers': [{'name': 'M', 'url': 'https://prof@m.example.org'}]}, 'user name'),
        ({'servers': [{'name': 'M', 'url': 'https://m.example.org/?a=1'}]}, 'query'),
        ({'servers': [{'name': 'M', 'url': 'https://m.example.org/?'}]}, 'query'),
        ({'servers': [{'name': 'M', 'url': 'https://m.example.org/#top'}]}, 'query'),
        # nothing a security policy would read as more than one host
        ({'servers': [{'name': 'M', 'url': "https://m.example.org;script-src *"}]}, 'url'),
        ({'servers': [{'name': 'M', 'url': 'https://m.example.org *'}]}, 'url'),
        ({'servers': [{'name': 'M', 'url': 'https://*.example.org'}]}, 'url'),
        ({'servers': [{'name': 'M', 'url': 'https://[::1]/'}]}, 'url'),
        ({'servers': [{'name': 'M', 'url': 'https://a.example.org'}, {'name': 'M', 'url': 'https://b.example.org'}]}, 'name'),
        ({'servers': [{'name': 'A', 'url': 'https://m.example.org'}, {'name': 'B', 'url': 'https://M.example.org/'}]}, 'url'),
        ({'typo': 1}, 'typo'),
    ])
    def test_refused(self, moodle, fragment):
        with pytest.raises(ConfigError, match=fragment):
            web_config_from_dict({**BASE, 'moodle': moodle})

    def test_the_files_mode(self):
        """``files``: the way without a connection, off unless asked; alone it turns the button on
        and names no server."""
        assert config([{'name': 'M', 'url': 'https://m.example.org'}]).moodle.files is False
        cfg = web_config_from_dict({**BASE, 'moodle': {'files': True}})
        assert cfg.moodle.files is True and cfg.moodle.enabled is True
        assert cfg.moodle.servers == [] and cfg.moodle.origins == []
        both = web_config_from_dict({**BASE, 'moodle': {'files': True, 'servers': [{'name': 'M', 'url': 'https://m.example.org'}]}})
        assert both.moodle.files is True and both.moodle.origins == ['https://m.example.org']
        assert web_config_from_dict({**BASE, 'moodle': {'files': False}}).moodle.enabled is False
        for value in ('yes', 1, 0, None, []):
            with pytest.raises(ConfigError, match='moodle.files must be true or false'):
                web_config_from_dict({**BASE, 'moodle': {'files': value}})

    def test_not_a_table(self):
        with pytest.raises(ConfigError, match='moodle'):
            web_config_from_dict({**BASE, 'moodle': ['https://m.example.org']})


class TestPolicy:
    """Only the policy of the Archives page names the Moodle servers."""

    def test_without_servers(self):
        cfg = web_config_from_dict(BASE)
        assert archives_policy(cfg) == security_policies(cfg)[0] == CSP

    def test_with_the_files_mode_alone(self):
        """No server to call: the Archives page keeps the policy of every page."""
        cfg = web_config_from_dict({**BASE, 'moodle': {'files': True}})
        assert archives_policy(cfg) == security_policies(cfg)[0] == CSP

    def test_with_servers(self):
        cfg = config([{'name': 'A', 'url': 'https://a.example.org/moodle'}, {'name': 'B', 'url': 'https://b.example.org:444'}])
        page, framed = security_policies(cfg)
        assert page == CSP and "connect-src 'self';" in page and 'example.org' not in page + framed
        assert archives_policy(cfg) == CSP.replace(
            "connect-src 'self'", "connect-src 'self' https://a.example.org https://b.example.org:444")
        # every other directive as it was
        assert [d for d in archives_policy(cfg).split('; ') if not d.startswith('connect-src')] == \
            [d for d in CSP.split('; ') if not d.startswith('connect-src')]

    def test_beside_a_conference_server(self):
        cfg = config([{'name': 'A', 'url': 'https://a.example.org'}], bbb={'url': 'https://bbb.example.org', 'secret': 's'})
        assert archives_policy(cfg) == security_policies(cfg)[0].replace(
            "connect-src 'self'", "connect-src 'self' https://a.example.org")
        assert "frame-src 'self' https://bbb.example.org" in archives_policy(cfg)


class _Attributes(html.parser.HTMLParser):
    """The attributes of the element of id *wanted* of a page."""

    def __init__(self, wanted: str):
        super().__init__()
        self.wanted, self.found = wanted, None

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if attributes.get('id') == self.wanted:
            self.found = attributes


def attributes_of(page: str, element_id: str) -> dict | None:
    parser = _Attributes(element_id)
    parser.feed(page)
    return parser.found


class TestTemplate:
    def test_no_button_without_servers(self):
        page = render('archives.html', instructor=True, archives_database=True)
        assert 'archives-moodle' not in page and 'data-moodle-servers' not in page and 'Moodle' not in page

    def test_button_and_servers(self):
        """The fourth button of the selection bar, and the servers in an attribute of the table:
        whatever their names hold, the page reads back what the portal wrote."""
        servers = [{'name': 'Cours "IUT" <d\'Orsay> & co', 'url': 'https://cours.example.org/m'},
                   {'name': 'Été', 'url': 'http://127.0.0.1:8081'}]
        page = render('archives.html', instructor=True, archives_database=True, moodle_servers=json.dumps(servers))
        button = attributes_of(page, 'archives-moodle')
        assert button is not None and 'disabled' in button and button['type'] == 'button' and '>Moodle…</button>' in page
        assert page.index('data-report="summary"') < page.index('id="archives-moodle"') < page.index('report-options')
        assert json.loads(attributes_of(page, 'archives')['data-moodle-servers']) == servers
        assert '<d\'Orsay>' not in page and '"IUT"' not in page          # escaped in the attribute

    def test_the_files_mode(self):
        """The button without any server, and the mode told to the page in an attribute of the
        table; nothing of it without the mode."""
        page = render('archives.html', instructor=True, archives_database=True, moodle_servers='[]', moodle_files=True)
        table = attributes_of(page, 'archives')
        assert attributes_of(page, 'archives-moodle') is not None
        assert table['data-moodle-files'] == 'true' and json.loads(table['data-moodle-servers']) == []
        servers = json.dumps([{'name': 'M', 'url': 'https://m.example.org'}])
        page = render('archives.html', instructor=True, archives_database=True, moodle_servers=servers)
        assert 'data-moodle-files' not in page
        page = render('archives.html', instructor=True, archives_database=True, moodle_files=True)
        assert 'data-moodle-files' not in page and 'archives-moodle' not in page

    def test_scripts(self):
        """What the modules promise in their sources: the page opens the dialog with the selection
        and the options of the bar; the client never goes through the helper of the portal's API
        and its requests carry no cookie nor Referer and follow no redirect; nothing of Moodle is
        kept in a storage or a cookie; the dialog asks the portal three things only: what the
        reports must say, the reports with the digest of that answer, and, to tell a zip it
        refused, the name of the host that built it with a count."""
        page = (JS / 'archives.js').read_text(encoding='utf-8')
        assert "import {createMoodleDialog} from './moodle_dialog.js';" in page
        assert 'moodleDialog.open({ids: Array.from(selected), options: readOptions()})' in page
        assert "JSON.parse(table.dataset.moodleServers || '[]')" in page
        assert "files: table.dataset.moodleFiles === 'true'" in page
        client = (JS / 'moodle_client.js').read_text(encoding='utf-8')
        assert re.findall(r"from '(\./[^']+)'", client) == ['./moodle_model.js']
        for option in ("credentials: 'omit'", "redirect: 'error'", "referrerPolicy: 'no-referrer'", "method: 'POST'"):
            assert option in client, option
        assert "moodlewssettingraw" in client and 'XMLHttpRequest' not in client
        # one place sends, to the server it was made for, at one of Moodle's three addresses
        assert re.findall(r'\bfetch\(', client) == ['fetch('] and '=> fetch(url, options)' in client
        assert re.findall(r'\bsend\(([^,]+),', client) == ['server.url + path']
        assert re.findall(r'\bpost\((\w+),', client) == ['path', 'TOKEN_PATH', 'REST_PATH', 'UPLOAD_PATH']
        assert 'WebSocket' not in client and 'sendBeacon' not in client and 'import(' not in client
        model = (JS / 'moodle_model.js').read_text(encoding='utf-8')
        assert not re.findall(r"^import ", model, flags=re.M)
        dialog = (JS / 'moodle_dialog.js').read_text(encoding='utf-8')
        assert re.findall(r"api\.\w+\('[^']*'(?:, '[^']*')?", dialog) == [
            "api.post('/api/archives/report/expected'", "api.fetchRaw('POST', '/api/archives/report'",
            "api.post('/api/archives/report/disagreement'"]
        assert len(re.findall(r"\bapi\.\w+\(", dialog)) == 3
        assert "api.fetchRaw('POST', '/api/archives/report', {json: {" in dialog
        # one report per student whatever the page's option says, the same options in both
        # requests, and the digest of the first answer in the second
        assert "const options = {...c.options, separate_instances: false};" in dialog
        assert "api.post('/api/archives/report/expected', {ids: c.ids, options})" in dialog
        assert "kind: 'outline', ids: c.ids, options: {...options, manifest: true}, expected: expected.digest}});" in dialog
        # what a zip says is kept only through the comparison with what the portal said; the
        # disagreement told to the portal is a host name and a count, nothing of a student
        assert dialog.count('model.parseManifest(') == 1 == dialog.count('model.reconcile(expected.reports, told)')
        assert "{host: got.host, count: got.differences.length}" in dialog
        assert re.findall(r'c\.reports = ([^;]+);', dialog) == ['null', 'got.reports']
        assert re.findall(r'c\.zip = ([^;]+);', dialog) == ['null', 'got.zip']
        # the worksheet of the files mode is read and written where it is: its module asks nobody
        sheet = (JS / 'worksheet_model.js').read_text(encoding='utf-8')
        assert re.findall(r"from '(\./[^']+)'", sheet) == ['./moodle_model.js']
        for name in ('worksheet_model.js', 'zip_model.js', 'moodle_model.js', 'moodle_dialog.js'):
            text = (JS / name).read_text(encoding='utf-8')
            for word in ('fetch(', 'XMLHttpRequest', 'WebSocket', 'sendBeacon', 'import('):
                assert word not in text, f'{name}: {word}'
        for name in MOODLE_MODULES:
            source = (JS / name).read_text(encoding='utf-8')
            for word in ('localStorage', 'sessionStorage', 'document.cookie', 'indexedDB', 'console.'):
                assert word not in source, f'{name}: {word}'


class _Rows(FakeServer):
    """The archives table as far as the Archives page needs it here: no row."""

    def __init__(self):
        super().__init__(table_exists=True)


def harness(tmp_path, servers, *, database=True, files=False) -> P.Harness:
    """The portal in proxy mode on the real pages of ``web/``, ``[moodle]`` naming *servers* (and
    the files mode with *files*), with the archives table (empty) unless *database* is false."""
    over = {**P.PROXY_OVER, 'moodle': {'servers': servers, 'files': files}}
    connect = None
    if database:
        over.update(access_log={'file': str(tmp_path / 'access.log'), 'journal': False, 'database': DB},
                    archives={'poll_interval': '1h'})
        connect = (_Rows().connect, (Down,))
    h = P.Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=connect)
    h.web_dir = WEB
    return h


def plain_policy(response) -> bool:
    """Whether an answer has the policy of every page, which an answer the portal raises (a
    refusal, a redirect) carries too: never one that names another host."""
    return response.headers.get('Content-Security-Policy') == CSP


class TestPages:
    """Through the portal: the servers and the policy that reaches them are an instructor's
    Archives page's alone."""

    SERVERS = [{'name': 'Cours', 'url': 'https://cours.example.org/moodle'}]
    ORIGIN = 'https://cours.example.org'
    PAGES = ('/projects', '/open', '/watch', '/pool', '/groups', '/exams')

    def test_only_the_archives_page_of_an_instructor(self, tmp_path):
        async def go():
            async with harness(tmp_path, self.SERVERS) as h:
                prof, bob = P.who('prof', 'Prof Essor', groups=P.TEACHERS), P.who('bob')
                resp = await h.client.get('/archives', headers=prof)
                page = await resp.text()
                assert resp.status == 200
                policy = resp.headers['Content-Security-Policy']
                assert policy == h.portal.routes.csp_archives and f"connect-src 'self' {self.ORIGIN};" in policy
                assert json.loads(attributes_of(page, 'archives')['data-moodle-servers']) == self.SERVERS
                assert attributes_of(page, 'archives-moodle') is not None
                # a student: refused, told nothing, and the plain policy
                resp = await h.client.get('/archives', headers=bob)
                assert resp.status == 403 and 'example.org' not in await resp.text()
                assert plain_policy(resp)
                # every other page, of the instructor as of the student: the plain policy, no server
                seen = []
                for identity in (prof, bob):
                    for path in self.PAGES:
                        resp = await h.client.get(path, headers=identity, allow_redirects=False)
                        assert plain_policy(resp), path
                        assert 'cours.example.org' not in await resp.text(), path
                        seen.append((identity is prof, path, resp.status, 'Content-Security-Policy' in resp.headers))
                # ... nor does the API
                for path in ('/api/me', '/api/archives', '/api/archives/options', '/api/pool'):
                    resp = await h.client.get(path, headers=prof)
                    assert resp.status == 200 and resp.headers['Content-Security-Policy'] == CSP, path
                    assert 'cours.example.org' not in await resp.text(), path
                # (the pages were really served: the instructor's all, the student's own ones)
                assert all(status == 200 and policy for is_prof, _, status, policy in seen if is_prof), seen
                assert [path for is_prof, path, status, _ in seen if not is_prof and status == 200] == ['/projects', '/open']
        P.run(go())

    def test_nothing_without_the_archives_database(self, tmp_path):
        """No selection to send without the table of the archives: the page of such a portal is
        not told the servers either."""
        async def go():
            async with harness(tmp_path, self.SERVERS, database=False) as h:
                resp = await h.client.get('/archives', headers=P.who('prof', groups=P.TEACHERS))
                page = await resp.text()
                assert resp.status == 200 and resp.headers['Content-Security-Policy'] == CSP
                assert 'example.org' not in page and 'archives-moodle' not in page
        P.run(go())

    def test_the_files_mode_alone(self, tmp_path):
        """``files`` without a server: the instructor's Archives page has the button and is told
        the mode, under the policy of every page; a student gets neither."""
        async def go():
            async with harness(tmp_path, [], files=True) as h:
                response = await h.client.get('/archives', headers=P.who('prof', groups=P.TEACHERS))
                page = await response.text()
                assert response.status == 200 and response.headers['Content-Security-Policy'] == CSP
                assert attributes_of(page, 'archives-moodle') is not None
                table = attributes_of(page, 'archives')
                assert table['data-moodle-files'] == 'true' and json.loads(table['data-moodle-servers']) == []
                assert (await h.client.get('/archives', headers=P.who('bob'))).status == 403
            # without the archives database: no button, nothing told
            async with harness(tmp_path / 'none', [], files=True, database=False) as h:
                page = await (await h.client.get('/archives', headers=P.who('prof', groups=P.TEACHERS))).text()
                assert 'archives-moodle' not in page and 'data-moodle' not in page
        P.run(go())

    def test_nothing_without_servers(self, tmp_path):
        async def go():
            async with harness(tmp_path, []) as h:
                resp = await h.client.get('/archives', headers=P.who('prof', groups=P.TEACHERS))
                page = await resp.text()
                assert resp.status == 200 and resp.headers['Content-Security-Policy'] == CSP
                assert 'archives-moodle' not in page and 'data-moodle-servers' not in page
        P.run(go())


# ---------------------------------------------------------------------------------------------
# zip_model.js
# ---------------------------------------------------------------------------------------------

ZIP_RUNNER = """\
import {readFileSync} from 'node:fs';
import {crc32, findMember, memberBytes, readStoredZip, ZipError} from './zip_model.js';

const out = [];
for (const path of JSON.parse(process.argv[2])) {
  try {
    const bytes = new Uint8Array(readFileSync(path));
    const members = readStoredZip(bytes);
    const contents = members.map((m) => {
      try {
        return Buffer.from(memberBytes(bytes, m)).toString('latin1');
      } catch (e) {
        return {error: e instanceof ZipError ? e.message : 'not a ZipError: ' + e};
      }
    });
    let missing;
    try {
      findMember(members, 'no-such-member');
    } catch (e) {
      missing = e instanceof ZipError;
    }
    out.push({names: members.map((m) => m.name), sizes: members.map((m) => m.size), contents, missing});
  } catch (e) {
    out.push({error: e instanceof ZipError ? e.message : 'not a ZipError: ' + e});
  }
}
process.stdout.write(JSON.stringify({out, crc: [crc32(new Uint8Array([])), crc32(new TextEncoder().encode('123456789'))],
                                     notBytes: (() => { try { readStoredZip('PK'); } catch (e) { return e instanceof ZipError; } })()}));
"""


def make_zip(path, members, *, method=zipfile.ZIP_STORED, comment=b'', **kwargs):
    with zipfile.ZipFile(path, 'w', method, **kwargs) as archive:
        for name, content in members:
            archive.writestr(name, content)
        archive.comment = comment
    return str(path)


class TestZipModel:
    """zip_model.js on zips written by Python: the members of a stored zip are slices of the
    bytes received; what it does not handle is refused, never guessed."""

    MEMBERS = [('alice__dhcp.pdf', b'%PDF-1.4 alice ' + bytes(range(256))), ('é t é.pdf', b'%PDF-1.4 accents'),
               ('outline.ods', b'PK\x03\x04 a zip in a zip'), ('manifest.json', b'{"version": 1}'), ('empty', b'')]

    def test_stored_zip(self, tmp_path, js):
        runner = js_project(tmp_path, ZIP_RUNNER, 'zip_model.js')
        # (a member written with the zip64 fields in its own header only is a plain one in the directory)
        local64 = tmp_path / 'local64.zip'
        with zipfile.ZipFile(local64, 'w', zipfile.ZIP_STORED) as archive:
            with archive.open('a.pdf', 'w', force_zip64=True) as member:
                member.write(b'zip64')
        paths = [make_zip(tmp_path / 'plain.zip', self.MEMBERS),
                 make_zip(tmp_path / 'comment.zip', self.MEMBERS, comment=b'a comment PK\x05\x06 with a false end in it'),
                 make_zip(tmp_path / 'none.zip', []), str(local64)]
        out = json.loads(js.run(tmp_path, runner, json.dumps(paths)))
        assert out['out'][3] == {'names': ['a.pdf'], 'sizes': [5], 'contents': ['zip64'], 'missing': True}
        for result in out['out'][:2]:
            assert result['names'] == [name for name, _ in self.MEMBERS]
            assert result['sizes'] == [len(content) for _, content in self.MEMBERS]
            assert result['contents'] == [content.decode('latin1') for _, content in self.MEMBERS]
            assert result['missing'] is True
        assert out['out'][2] == {'names': [], 'sizes': [], 'contents': [], 'missing': True}
        assert out['crc'] == [0, 0xCBF43926] and out['notBytes'] is True

    def test_what_is_refused(self, tmp_path, js):
        runner = js_project(tmp_path, ZIP_RUNNER, 'zip_model.js')
        plain = tmp_path / 'plain.zip'
        make_zip(plain, self.MEMBERS)
        data = plain.read_bytes()
        cut = tmp_path / 'cut.zip'
        cut.write_bytes(data[:-30])
        junk = tmp_path / 'junk.zip'
        junk.write_bytes(b'not a zip at all, but long enough to hold the end record of one')
        short = tmp_path / 'short.zip'
        short.write_bytes(b'PK')
        # a member changed after the zip was written: found when its bytes are taken
        damaged = tmp_path / 'damaged.zip'
        at = data.index(b'%PDF-1.4 alice')
        damaged.write_bytes(data[:at] + b'%PDF-1.4 ALICE' + data[at + 14:])
        twice = tmp_path / 'twice.zip'
        with pytest.warns(UserWarning):
            make_zip(twice, [('a.pdf', b'1'), ('a.pdf', b'2')])
        # the counts of the end record saying "see the zip64 record" (more than 65534 members)
        big = tmp_path / 'big.zip'
        big.write_bytes(data[:-14] + b'\xff\xff\xff\xff' + data[-10:])
        assert zipfile.ZipFile(plain).comment == b'' and data[-22:-18] == b'PK\x05\x06'
        paths = [make_zip(tmp_path / 'deflated.zip', self.MEMBERS, method=zipfile.ZIP_DEFLATED), str(cut), str(junk),
                 str(short), str(damaged), str(twice), str(big)]
        out = json.loads(js.run(tmp_path, runner, json.dumps(paths)))['out']
        assert out[0] == {'error': 'the member alice__dhcp.pdf is compressed'}
        assert out[1] == {'error': 'not a zip file'} and out[2] == {'error': 'not a zip file'}
        assert out[3] == {'error': 'not a zip file'}
        assert out[4]['contents'][0] == {'error': 'the member alice__dhcp.pdf is damaged'}
        assert out[4]['contents'][1:] == [content.decode('latin1') for _, content in self.MEMBERS[1:]]
        assert out[5] == {'error': 'the member a.pdf is there twice'}
        assert out[6] == {'error': 'a zip64 file is not handled'}

    def test_the_zip_of_the_reports(self, tmp_path, js):
        """What ``sre report outline --manifest`` writes is read whole: the manifest names the
        members, and the bytes of a PDF are those of the zip."""
        test_report = pytest.importorskip('test_report')
        from SRE.command import report
        test_report._fill(tmp_path / 'archives')
        data = report.generate_report('outline', test_report._records(tmp_path / 'archives'), lang='en', manifest=True)
        (tmp_path / 'reports.zip').write_bytes(data)
        runner = js_project(tmp_path, ZIP_RUNNER, 'zip_model.js')
        out = json.loads(js.run(tmp_path, runner, json.dumps([str(tmp_path / 'reports.zip')])))['out'][0]
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            assert out['names'] == archive.namelist() == ['alice__x.pdf', 'bob__x.pdf', 'outline.ods', 'manifest.json']
            assert out['contents'] == [archive.read(name).decode('latin1') for name in archive.namelist()]


# ---------------------------------------------------------------------------------------------
# moodle_model.js
# ---------------------------------------------------------------------------------------------

MODEL_RUNNER = """\
import * as m from './moodle_model.js';

const input = JSON.parse(process.argv[2]);
const tried = (f) => { try { return f(); } catch (e) { return {error: e instanceof m.ModelError ? e.message : 'not a ModelError: ' + e}; } };
const out = {};
if (input.manifests) {
  out.manifests = input.manifests.map(([text, names]) => tried(() => m.parseManifest(text, names)));
}
if (input.expected) {
  out.expected = input.expected.map((answer) => tried(() => m.parseExpected(answer)));
}
if (input.reconcile) {
  out.reconcile = input.reconcile.map(([reports, text, names]) => tried(() => m.reconcile(
    m.parseExpected({reports, digest: 'd'}).reports, m.parseManifest(text, names))));
}
if (input.labs) {
  out.labs = m.labsOf(input.labs);
}
if (input.flatten) {
  out.flatten = input.flatten.map((params) => m.flatten(params));
}
if (input.site) {
  out.missing = input.site.map((info) => m.missingFunctions(info));
}
if (input.courses) {
  out.courses = m.coursesOf(input.courses);
}
if (input.assignments) {
  out.assignments = m.assignmentsOf(input.assignments);
}
if (input.participants) {
  out.participants = m.participantsOf(input.participants);
}
if (input.grades) {
  out.grades = input.grades.map(([answer, id]) => Array.from(m.existingGrades(answer, id)));
}
if (input.status) {
  out.feedback = input.status.map((status) => m.feedbackOf(status));
  out.checks = input.checks.map(([i, sent]) => m.checkSent(m.feedbackOf(input.status[i]), sent));
}
if (input.save) {
  out.save = input.save.map((args) => m.flatten(m.saveGradeParams(args)));
}
if (input.proposed) {
  out.proposed = input.proposed.map(([report, max]) => m.proposedGrade(report, max));
  out.parsed = input.typed.map(([typed, max]) => m.parseGrade(typed, max));
  out.formatted = input.formatted.map((value) => m.formatGrade(value));
}
if (input.match) {
  out.match = input.match.map(([reports, participants]) => m.matchReports(reports, m.participantsOf(participants))
    .map((row) => [row.report.login, row.participant, row.how, row.proposed]));
}
if (input.chosen) {
  out.free = input.chosen.map(([participants, chosen, index]) => m.freeParticipants(participants, chosen, index).map((p) => p.id));
  out.twice = input.chosen.map(([, chosen]) => Array.from(m.givenTwice(chosen)));
}
if (input.urls) {
  out.urls = input.urls.map(([server, id]) => [m.createAssignmentUrl(server, id), m.gradingUrl(server, id)]);
}
out.names = [m.normalizeEmail('  Alice@Example.ORG '), m.normalizeName('  Élodie   DURAND-Müller '), m.normalizeName(null),
             m.MOBILE_SERVICE, m.MANIFEST_NAME, m.NO_GRADE];
process.stdout.write(JSON.stringify(out));
"""


def report(login, **over) -> dict:
    entry = {'file': f'{login}__dhcp.pdf', 'login': login, 'fullname': '', 'email': '', 'lab': 'dhcp', 'lab_name': 'sre/dhcp',
             'hostname': 'a01', 'instance_start': None, 'grade': 1.0, 'max_grade': 3.0, 'mark': 6.7, 'maximum_mark': 20.0,
             'eval_date': '2026-10-25T08:01:02+00:00'}
    entry.update(over)
    return entry


def expected(login, **over) -> dict:
    """A report as the portal expects it (sreweb.portal.archives.expected_reports)."""
    entry = {'login': login, 'fullname': '', 'email': '', 'lab_name': 'sre/dhcp', 'grade': 1.0, 'max_grade': 3.0,
             'mark': 6.7, 'maximum_mark': 20.0}
    entry.update(over)
    return entry


def manifest(*reports, version=1) -> str:
    return json.dumps({'version': version, 'reports': list(reports)})


def model(tmp_path, js, **inputs) -> dict:
    runner = js_project(tmp_path, MODEL_RUNNER, 'moodle_model.js')
    return json.loads(js.run(tmp_path, runner, json.dumps(inputs)))


class TestMoodleModel:
    def test_manifest(self, tmp_path, js):
        names = ['alice__dhcp.pdf', 'bob__dhcp.pdf', 'outline.ods', 'manifest.json']
        good = manifest(report('alice', fullname=' Alice A ', email='a@x.org'), report('bob', mark=None, maximum_mark=None))
        out = model(tmp_path, js, manifests=[
            [good, names], ['{not json', names], [manifest(report('alice'), version=2), names], ['[1]', names],
            [manifest(report('carol')), names],                             # a file the zip does not hold
            [manifest(report('alice'), report('alice')), names],            # the same file twice
            [manifest({**report('alice'), 'login': ''}), names], [manifest(report('alice', mark='12', grade=True)), names],
            [json.dumps({'version': 1, 'reports': [None]}), names]])['manifests']
        assert [r['login'] for r in out[0]] == ['alice', 'bob']
        assert out[0][0] == {'file': 'alice__dhcp.pdf', 'login': 'alice', 'fullname': 'Alice A', 'email': 'a@x.org',
                             'lab': 'dhcp', 'lab_name': 'sre/dhcp', 'hostname': 'a01', 'grade': 1, 'max_grade': 3, 'mark': 6.7,
                             'maximum_mark': 20, 'eval_date': '2026-10-25T08:01:02+00:00'}
        assert (out[0][1]['mark'], out[0][1]['maximum_mark']) == (None, None)
        assert out[1] == {'error': 'the manifest of the reports cannot be read'}
        assert out[2] == out[3] == {'error': 'the manifest of the reports is of another version'}
        assert out[4] == out[5] == out[6] == out[8] == {'error': 'the manifest of the reports does not match the files'}
        assert (out[7][0]['mark'], out[7][0]['grade']) == (None, None)       # what is no number is no mark

    def test_what_the_portal_expects(self, tmp_path, js):
        """The answer of the portal: the fields of a report cleaned as those of a manifest are,
        and the digest; anything else is refused whole."""
        digest = 'd' * 64
        unreadable = {'error': 'the expected reports cannot be read'}
        good = {'reports': [expected('alice', fullname=' Alice A ', email=' a@x.org'), expected('bob', mark=None, maximum_mark=None),
                            expected('alice', lab_name='sre/dns', mark='12', grade=True, more='ignored')], 'digest': digest}
        out = model(tmp_path, js, expected=[
            good, {'reports': [], 'digest': digest}, None, {}, [], 'text', {'reports': [expected('alice')]},
            {'reports': [expected('alice')], 'digest': ''}, {'reports': [expected('alice')], 'digest': 7},
            {'reports': {'0': expected('alice')}, 'digest': digest}, {'reports': [None], 'digest': digest},
            {'reports': [expected('')], 'digest': digest}, {'reports': [expected(7)], 'digest': digest},
            {'reports': [expected('alice'), expected(' alice ')], 'digest': digest}])['expected']
        assert out[0]['digest'] == digest and out[1] == {'reports': [], 'digest': digest}
        assert out[0]['reports'][0] == {'login': 'alice', 'fullname': 'Alice A', 'email': 'a@x.org', 'lab_name': 'sre/dhcp',
                                        'grade': 1, 'max_grade': 3, 'mark': 6.7, 'maximum_mark': 20}
        assert (out[0]['reports'][1]['mark'], out[0]['reports'][1]['maximum_mark']) == (None, None)
        # the same student in another lab is another report; what is no number is no mark
        assert (out[0]['reports'][2]['lab_name'], out[0]['reports'][2]['mark'], out[0]['reports'][2]['grade']) == ('sre/dns', None, None)
        assert set(out[0]['reports'][2]) == set(out[0]['reports'][0])
        assert out[2:] == [unreadable] * 12

    def test_the_reports_of_a_zip_against_what_the_portal_expects(self, tmp_path, js):
        """``reconcile``: the reports are the portal's values with the file the manifest gives
        the same lab and login; one difference, whatever it is, and there is no report at all."""
        names = ['alice__dhcp.pdf', 'bob__dhcp.pdf', 'carol__dhcp.pdf', 'alice__dhcp_2.pdf', 'outline.ods', 'manifest.json']
        alice, bob = expected('alice', fullname='Alice A', email='a@x.org'), expected('bob', mark=None, maximum_mark=None)
        told_alice, told_bob = report('alice', fullname='Alice A', email='a@x.org'), report('bob', mark=None, maximum_mark=None)

        def differs(**over) -> list:
            """The portal expects alice and bob; the manifest tells alice with *over*."""
            return [[alice, bob], manifest({**told_alice, **over}, told_bob), names]

        def difference(what, wanted='', found='', login='alice', lab_name='sre/dhcp') -> dict:
            return {'login': login, 'lab_name': lab_name, 'what': what, 'expected': wanted, 'found': found}

        out = model(tmp_path, js, reconcile=[
            [[alice, bob], manifest(told_bob, told_alice), names],                        # 0: the same, in another order
            differs(mark=20.0), differs(maximum_mark=10.0), differs(mark=None, maximum_mark=None),
            differs(grade=3.0), differs(max_grade=4.0), differs(email='mallory@x.org'), differs(email=''),
            differs(fullname='Bob B'), differs(mark=20.0, grade=3.0, email='m@x.org', fullname='M'),      # 9: the mark first
            [[alice, bob], manifest(told_alice), names],                                  # 10: bob has no file
            [[alice], manifest(told_alice, told_bob), names],                             # 11: a file nobody asked for
            [[alice, bob], manifest(told_alice, told_bob, report('alice', file='alice__dhcp_2.pdf')), names],   # 12: two files for alice
            differs(lab_name='sre/dns'),                                                  # 13: alice's file is of another lab
            [[alice, bob], manifest(report('carol')), names],                             # 14: nothing right
            differs(mark=6.7000000000001), differs(mark=6.71),                            # 15, 16
            differs(hostname='elsewhere', eval_date='2027-01-01T00:00:00+00:00', lab='other'),          # 17: not compared
            [[bob], manifest(report('bob', mark=0.0, maximum_mark=20.0)), names],         # 18: no mark is not a mark of 0
            [[], manifest(), names], [[], manifest(told_alice), names],                   # 19, 20
            [[expected('zoe', lab_name='tcp')], manifest(report('zoe', lab_name='tcp', file='carol__dhcp.pdf')), names],   # 21
            [[alice, {**alice, 'lab_name': 'sre/dns', 'mark': 1.0}],                      # 22: one student, two labs
             manifest(told_alice, report('alice', lab_name='sre/dns', mark=1.0, file='alice__dhcp_2.pdf', email='a@x.org',
                                         fullname='Alice A')), names],
        ])['reconcile']
        assert out[0] == {'differences': [], 'reports': [
            {**alice, 'file': 'alice__dhcp.pdf', 'lab': 'dhcp'}, {**bob, 'file': 'bob__dhcp.pdf', 'lab': 'dhcp'}]}
        assert out[1] == {'reports': [], 'differences': [difference('mark', '6.7 / 20', '20 / 20')]}
        assert out[2]['differences'] == [difference('mark', '6.7 / 20', '6.7 / 10')]
        assert out[3]['differences'] == [difference('mark', '6.7 / 20', '- / -')]
        assert out[4]['differences'] == [difference('grade', '1 / 3', '3 / 3')]
        assert out[5]['differences'] == [difference('grade', '1 / 3', '1 / 4')]
        assert out[6]['differences'] == [difference('email', 'a@x.org', 'mallory@x.org')]
        assert out[7]['differences'] == [difference('email', 'a@x.org', '-')]
        assert out[8]['differences'] == [difference('fullname', 'Alice A', 'Bob B')]
        assert out[9]['differences'] == [difference('mark', '6.7 / 20', '20 / 20')]
        assert out[10]['differences'] == [difference('missing', login='bob')]
        assert out[11]['differences'] == [difference('unexpected', login='bob')]
        assert out[12]['differences'] == [difference('unexpected')]
        assert out[13]['differences'] == [difference('missing'), difference('unexpected', lab_name='sre/dns')]
        assert out[14]['differences'] == [difference('missing'), difference('missing', login='bob'),
                                          difference('unexpected', login='carol')]
        assert all(o['reports'] == [] for o in out[1:15])
        # the values kept are the portal's, also where the manifest tells them a hair away
        assert out[15]['differences'] == [] and out[15]['reports'][0]['mark'] == 6.7
        assert out[16]['differences'] == [difference('mark', '6.7 / 20', '6.71 / 20')]
        assert out[17] == out[0]
        assert out[18]['differences'] == [difference('mark', '- / -', '0 / 20', login='bob')]
        assert out[19] == {'reports': [], 'differences': []}
        assert out[20] == {'reports': [], 'differences': [difference('unexpected')]}
        assert [(r['lab'], r['file']) for r in out[21]['reports']] == [('tcp', 'carol__dhcp.pdf')]
        assert [(r['lab'], r['file'], r['mark']) for r in out[22]['reports']] == [
            ('dhcp', 'alice__dhcp.pdf', 6.7), ('dns', 'alice__dhcp_2.pdf', 1)] and out[22]['differences'] == []

    def test_labs_and_names(self, tmp_path, js):
        out = model(tmp_path, js, labs=[report('a'), report('b', lab_name='sre/dns'), report('c', lab_name='sre/dns'),
                                        report('d', lab_name='sre/arp')])
        assert out['labs'] == [{'lab': 'sre/dns', 'count': 2}, {'lab': 'sre/arp', 'count': 1}, {'lab': 'sre/dhcp', 'count': 1}]
        assert out['names'] == ['alice@example.org', 'elodie durand-muller', '', 'moodle_mobile_app', 'manifest.json', -1]

    def test_the_parameters_of_a_function(self, tmp_path, js):
        """The form Moodle's REST server reads, and the parameters of a grade: the draft area of
        the PDF always, the comment only when the assignment has comments."""
        out = model(tmp_path, js, flatten=[
            {'courseids': [3, 4], 'includenotenrolledcourses': 1},
            {'assignid': 7, 'groupid': 0, 'filter': '', 'onlyids': False, 'skipped': None},
            {'a': {'b': [{'c': 'x y'}, {'c': True}]}}, {}],
            save=[{'assignId': 7, 'userId': 12, 'grade': 12.5, 'draftId': 99, 'comment': None},
                  {'assignId': 7, 'userId': 12, 'grade': -1, 'draftId': 99, 'comment': {'text': 'Vu & <b>ok</b>', 'format': 2}}])
        assert out['flatten'] == [
            [['courseids[0]', '3'], ['courseids[1]', '4'], ['includenotenrolledcourses', '1']],
            [['assignid', '7'], ['groupid', '0'], ['filter', ''], ['onlyids', '0']],
            [['a[b][0][c]', 'x y'], ['a[b][1][c]', '1']], []]
        common = [['attemptnumber', '-1'], ['addattempt', '0'], ['workflowstate', ''], ['applytoall', '0'],
                  ['plugindata[files_filemanager]', '99']]
        assert out['save'][0] == [['assignmentid', '7'], ['userid', '12'], ['grade', '12.5'], *common]
        assert out['save'][1] == [['assignmentid', '7'], ['userid', '12'], ['grade', '-1'], *common,
                                  ['plugindata[assignfeedbackcomments_editor][text]', 'Vu & <b>ok</b>'],
                                  ['plugindata[assignfeedbackcomments_editor][format]', '2']]

    def test_what_moodle_answers(self, tmp_path, js):
        every = ['core_enrol_get_users_courses', 'mod_assign_get_assignments', 'mod_assign_list_participants',
                 'mod_assign_save_grade', 'mod_assign_get_grades', 'mod_assign_get_submission_status']

        def configs(**plugins):
            return [{'plugin': name, 'subtype': 'assignfeedback', 'name': 'enabled', 'value': '1' if on else '0'}
                    for name, on in plugins.items()] + [{'plugin': 'file', 'subtype': 'assignsubmission', 'name': 'enabled',
                                                         'value': '1'}]

        out = model(
            tmp_path, js,
            site=[{'functions': [{'name': n} for n in every + ['other']]}, {'functions': [{'name': n} for n in every[:4]]}, {}, None],
            courses=[{'id': 5, 'fullname': 'Réseaux', 'shortname': 'R1'}, {'id': 4, 'fullname': '', 'shortname': 'Admin'},
                     {'id': 'x'}, None],
            assignments={'courses': [{'id': 5, 'assignments': [
                {'id': 1, 'cmid': 11, 'name': 'TP dhcp', 'grade': 20, 'configs': configs(file=True, comments=True)},
                {'id': 2, 'cmid': 12, 'name': 'Sans fichiers', 'grade': 10, 'configs': configs(file=False)},
                {'id': 3, 'cmid': 13, 'name': 'Anonyme', 'grade': 20, 'blindmarking': 1, 'teamsubmission': 1,
                 'markingworkflow': 1, 'configs': configs(file=True)},
                {'id': 4, 'cmid': 14, 'name': 'Barème', 'grade': -3, 'configs': configs(file=True)},
                {'id': 5, 'cmid': 15, 'name': 'Aucune note', 'grade': 0, 'configs': configs(file=True)},
                {'id': 6, 'cmid': 16, 'name': 'Rendu de fichiers', 'grade': 20,
                 'configs': [{'plugin': 'file', 'subtype': 'assignsubmission', 'name': 'enabled', 'value': '1'}]}]}]},
            participants=[{'id': 9, 'fullname': 'Zoé Z'}, {'id': 3, 'fullname': 'Alice A', 'email': 'a@x.org', 'username': 'alice',
                                                             'idnumber': '42'}, {'fullname': 'no id'}],
            grades=[[{'assignments': [{'assignmentid': 1, 'grades': [
                {'userid': 3, 'attemptnumber': 0, 'grade': '4.00000'}, {'userid': 3, 'attemptnumber': 1, 'grade': '12.50000'},
                {'userid': 9, 'attemptnumber': 0, 'grade': '-1.00000'}, {'userid': 8, 'attemptnumber': 0, 'grade': '0.00000'},
                {'userid': 7, 'attemptnumber': 0, 'grade': ''}]},
                {'assignmentid': 2, 'grades': [{'userid': 3, 'attemptnumber': 0, 'grade': '1.00000'}]}]}, 1],
                [{'assignments': [], 'warnings': []}, 1], [None, 1]])
        assert out['missing'] == [[], every[4:], every, every]
        assert out['courses'] == [{'id': 4, 'name': 'Admin', 'shortname': 'Admin'}, {'id': 5, 'name': 'Réseaux', 'shortname': 'R1'}]
        by_id = {a['id']: a for a in out['assignments']}
        assert by_id[1] == {'id': 1, 'cmid': 11, 'name': 'TP dhcp', 'max': 20, 'comments': True, 'problems': []}
        assert by_id[2]['problems'] == ['feedback_files'] and by_id[6]['problems'] == ['feedback_files']
        assert by_id[3]['problems'] == ['blind', 'team', 'workflow'] and not by_id[3]['comments']
        assert (by_id[4]['max'], by_id[5]['max'], by_id[4]['problems']) == (None, None, [])
        assert out['participants'] == [
            {'id': 3, 'fullname': 'Alice A', 'email': 'a@x.org', 'username': 'alice', 'idnumber': '42'},
            {'id': 9, 'fullname': 'Zoé Z', 'email': '', 'username': '', 'idnumber': ''}]
        assert out['grades'] == [[[3, 12.5], [8, 0]], [], []]

    def test_the_feedback_read_back(self, tmp_path, js):
        def status(grade=None, files=(), comment=None):
            plugins = [{'type': 'file', 'name': 'Feedback files', 'fileareas': [
                {'area': 'feedback_files', 'files': [{'filename': n, 'filesize': s} for n, s in files]}]}]
            if comment is not None:
                plugins.append({'type': 'comments', 'name': 'Feedback comments', 'editorfields': [
                    {'name': 'comments', 'text': comment[0], 'format': comment[1]}]})
            return {'feedback': {'grade': {'grade': grade}, 'plugins': plugins}}

        statuses = [status('12.50000', [('alice__dhcp.pdf', 300)], ('Vu', 2)), status('-1.00000', [('alice__dhcp.pdf', 300)]),
                    {'warnings': []}, status('12.50000', [('other.pdf', 300)])]
        sent = {'name': 'alice__dhcp.pdf', 'size': 300, 'grade': 12.5}
        out = model(tmp_path, js, status=statuses, checks=[
            [0, sent], [0, {**sent, 'grade': 12.504}], [0, {**sent, 'grade': 12}], [0, {**sent, 'size': 301}],
            [1, {**sent, 'grade': -1}], [1, sent], [2, sent], [3, sent]])
        assert out['feedback'][0] == {'grade': 12.5, 'files': [{'name': 'alice__dhcp.pdf', 'size': 300}],
                                      'comment': {'text': 'Vu', 'format': 2}}
        assert out['feedback'][1]['grade'] is None and out['feedback'][1]['comment'] == {'text': '', 'format': 1}
        assert out['feedback'][2] == {'grade': None, 'files': [], 'comment': {'text': '', 'format': 1}}
        assert out['checks'] == ['', '', 'grade', 'file', '', 'grade', 'file', 'file']

    def test_the_grade_sent(self, tmp_path, js):
        """The mark brought to the maximum of the assignment; none without a mark, nor for a mark
        out of its own range (Moodle drops a grade out of range without a word)."""
        out = model(tmp_path, js, proposed=[
            [report('a', mark=6.7, maximum_mark=20.0), 20], [report('a', mark=6.7, maximum_mark=20.0), 10],
            [report('a', mark=13.334, maximum_mark=20.0), 100], [report('a', mark=20.0, maximum_mark=20.0), 20],
            [report('a', mark=0, maximum_mark=20.0), 20], [report('a', mark=21.0, maximum_mark=20.0), 20],
            [report('a', mark=-1, maximum_mark=20.0), 20], [report('a', mark=None, maximum_mark=20.0), 20],
            [report('a', mark=5, maximum_mark=None), 20], [report('a', mark=5, maximum_mark=0), 20],
            [report('a', mark=6.7, maximum_mark=20.0), None]],
            typed=[['12,5', 20], [' 12.5 ', 20], ['20', 20], ['20.004', 20], ['20.01', 20], ['', 20], [None, 20], ['-1', 20],
                   ['abc', 20], ['1e1', 20], ['12', None], ['', None], ['0', 20], ['1.999', 20]],
            formatted=[12.5, 12, 6.666666, None, 0])
        assert out['proposed'] == [
            {'value': 6.7, 'reason': ''}, {'value': 3.35, 'reason': ''}, {'value': 66.67, 'reason': ''},
            {'value': 20, 'reason': ''}, {'value': 0, 'reason': ''}, {'value': None, 'reason': 'range'},
            {'value': None, 'reason': 'range'}, {'value': None, 'reason': 'no_mark'}, {'value': None, 'reason': 'no_mark'},
            {'value': None, 'reason': 'no_mark'}, {'value': None, 'reason': 'no_mark'}]
        assert out['parsed'] == [
            {'value': 12.5, 'valid': True}, {'value': 12.5, 'valid': True}, {'value': 20, 'valid': True},
            {'value': 20, 'valid': True}, {'value': None, 'valid': False}, {'value': None, 'valid': True},
            {'value': None, 'valid': True}, {'value': None, 'valid': False}, {'value': None, 'valid': False},
            {'value': None, 'valid': False}, {'value': None, 'valid': False}, {'value': None, 'valid': True},
            {'value': 0, 'valid': True}, {'value': 2, 'valid': True}]
        assert out['formatted'] == ['12.5', '12', '6.67', '', '0']

    def test_who_a_report_goes_to(self, tmp_path, js):
        """By itself only on the exact e-mail address or user name; the same name is proposed,
        never taken; a participant never gets two reports."""
        participants = [
            {'id': 1, 'fullname': 'Alice A', 'email': 'Alice@X.org', 'username': 'aalice'},
            {'id': 2, 'fullname': 'Bob B', 'username': 'bob'},
            {'id': 3, 'fullname': 'Élodie  Durand'},
            {'id': 4, 'fullname': 'Jean Martin', 'email': 'jm1@x.org'},
            {'id': 5, 'fullname': 'Jean Martin', 'email': 'jm2@x.org'},
            {'id': 6, 'fullname': 'Twin One', 'email': 'twin@x.org'},
            {'id': 7, 'fullname': 'Twin Two', 'email': 'twin@x.org'},
            {'id': 8, 'fullname': 'Zed Z', 'email': 'zed@x.org', 'username': 'zed'},
            {'id': 9, 'fullname': 'Yan Y', 'username': 'yan'}]
        reports = [
            report('alice', email='alice@x.ORG', fullname='Somebody Else'),      # the address, whatever the name
            report('BOB'),                                                       # the user name, whatever the case
            report('edurand', fullname='elodie durand'),                         # the name alone: proposed
            report('jmartin', fullname='Jean Martin'),                           # two of that name: nobody
            report('twin', email='twin@x.org', fullname='Twin One'),             # an address two participants have: the name
            report('zed', email='yan@x.org'),                                    # no such address: the user name
            report('yan', email='zed@x.org'),                                    # address and user name disagree: nobody
            report('nobody', fullname='Nobody N', email='n@x.org')]
        out = model(tmp_path, js, match=[
            [reports, participants],
            # two reports claim one participant (an address shared by two logins): neither gets it
            [[report('a1', email='alice@x.org'), report('aalice')], participants],
            # two reports of the same name: no proposal for either
            [[report('e1', fullname='Élodie Durand'), report('e2', fullname='ELODIE DURAND')], participants],
            # a participant taken by an address is not proposed to a namesake
            [[report('alice', email='alice@x.org'), report('other', fullname='Alice A')], participants],
            [[report('x')], []]])['match']
        assert out[0] == [['alice', 1, 'email', None], ['BOB', 2, 'username', None], ['edurand', None, 'name', 3],
                          ['jmartin', None, '', None], ['twin', None, 'name', 6], ['zed', 8, 'username', None],
                          ['yan', None, '', None], ['nobody', None, '', None]]
        assert out[1] == [['a1', None, '', None], ['aalice', None, '', None]]
        assert out[2] == [['e1', None, '', None], ['e2', None, '', None]]
        assert out[3] == [['alice', 1, 'email', None], ['other', None, '', None]]
        assert out[4] == [['x', None, '', None]]

    def test_one_report_per_participant(self, tmp_path, js):
        participants = [{'id': 1}, {'id': 2}, {'id': 3}]
        out = model(tmp_path, js, chosen=[[participants, [1, None, 3], 1], [participants, [1, None, 3], 0],
                                          [participants, [2, 2, None, 3, 3, 3], 5]],
                    urls=[[{'url': 'https://m.example.org/moodle/'}, 12], [{'url': 'http://127.0.0.1:8081'}, 7]])
        assert out['free'] == [[2], [1, 2], [1]] and out['twice'] == [[], [], [2, 3]]
        assert out['urls'] == [
            ['https://m.example.org/moodle/course/modedit.php?add=assign&course=12&section=0',
             'https://m.example.org/moodle/mod/assign/view.php?id=12&action=grading'],
            ['http://127.0.0.1:8081/course/modedit.php?add=assign&course=7&section=0',
             'http://127.0.0.1:8081/mod/assign/view.php?id=7&action=grading']]


# ---------------------------------------------------------------------------------------------
# moodle_client.js
# ---------------------------------------------------------------------------------------------

CLIENT_RUNNER = """\
import {createMoodleClient, MoodleError} from './moodle_client.js';

const script = JSON.parse(process.argv[2]);     // the answers of the server, in order
const requests = [];
const fetchFunction = async (url, options) => {
  const answer = script.shift();
  const body = [];
  for (const [key, value] of options.body.entries()) {
    body.push([key, typeof value === 'string' ? value : {name: value.name, size: value.size, text: await value.text()}]);
  }
  const {body: sent, ...rest} = options;
  requests.push({url, options: rest, kind: sent.constructor.name, body});
  if (answer.network) {
    throw new TypeError(answer.network);
  }
  return {status: answer.status || 200, text: async () => answer.text};
};
const client = createMoodleClient({name: 'M', url: 'https://m.example.org/moodle'}, {fetch: fetchFunction});
const steps = [];
const attempt = async (name, work) => {
  try {
    steps.push([name, await work(), client.connected()]);
  } catch (e) {
    steps.push([name, e instanceof MoodleError ? {message: e.message, code: e.code, unreachable: e.unreachable, token: e.token}
                                               : 'not a MoodleError: ' + e, client.connected()]);
  }
};
await attempt('call before login', () => client.call('f', {}));
await attempt('upload before login', () => client.upload(new Blob(['x']), 'x.pdf'));
await attempt('wrong password', () => client.login('prof', 'bad'));
await attempt('no answer', () => client.login('prof', 'bad'));
await attempt('not moodle', () => client.login('prof', 'bad'));
await attempt('login', () => client.login('prof', 'the pass&word'));
await attempt('call', () => client.call('mod_assign_get_grades', {assignmentids: [7]}));
await attempt('raw call', () => client.call('mod_assign_get_submission_status', {assignid: 7, userid: 3}, {raw: true}));
await attempt('null answer', () => client.call('mod_assign_save_grade', {assignmentid: 7}));
await attempt('an error', () => client.call('mod_assign_save_grade', {assignmentid: 7}));
await attempt('upload', () => client.upload(new Blob(['%PDF-1.4 x'], {type: 'application/pdf'}), 'alice__dhcp.pdf'));
await attempt('upload refused', () => client.upload(new Blob(['x']), 'x.pdf'));
await attempt('token refused', () => client.call('f', {}));
await attempt('after it', () => client.call('f', {}));
await attempt('login again', () => client.login('prof', 'p'));
await attempt('upload with a dead token', () => client.upload(new Blob(['x']), 'x.pdf'));
await attempt('login once more', () => client.login('prof', 'p'));
client.disconnect();
await attempt('disconnected', () => client.call('f', {}));
process.stdout.write(JSON.stringify({steps, requests, left: script.length}));
"""


class TestMoodleClient:
    def test_requests_and_answers(self, tmp_path, js):
        """moodle_client.js on a scripted ``fetch``: what it sends where, and what it makes of
        the answers.  Every request is a form POST to the configured server, without cookies nor
        Referer, never following a redirect; the token is in the body, never in the URL."""
        runner = js_project(tmp_path, CLIENT_RUNNER, 'moodle_client.js', 'moodle_model.js')
        script = [
            {'text': json.dumps({'error': 'Invalid login, please try again', 'errorcode': 'invalidlogin'})},
            {'network': 'Failed to fetch'},
            {'status': 502, 'text': '<html>Bad gateway</html>'},
            {'text': json.dumps({'token': 'tok-1', 'privatetoken': 'priv'})},
            {'text': json.dumps({'assignments': [], 'warnings': []})},
            {'text': json.dumps({'feedback': {}})},
            {'text': 'null'},
            {'text': json.dumps({'exception': 'dml_write_exception', 'errorcode': 'dmlwriteexception',
                                 'message': 'Error writing to database'})},
            {'text': json.dumps([{'itemid': 4321, 'filename': 'alice__dhcp.pdf'}])},
            {'text': json.dumps([{'filename': 'x.pdf', 'error': 'File too big', 'errortype': 'fileoversized'}])},
            {'text': json.dumps({'exception': 'moodle_exception', 'errorcode': 'invalidtoken',
                                 'message': 'Invalid token - token not found'})},
            {'text': json.dumps({'token': 'tok-2'})},
            {'text': json.dumps({'error': 'Invalid token - token expired', 'errorcode': 'accessexception'})},
            {'text': json.dumps({'token': 'tok-3'})},
        ]
        out = json.loads(js.run(tmp_path, runner, json.dumps(script)))
        assert out['left'] == 0
        steps = {name: (value, connected) for name, value, connected in out['steps']}
        not_connected = {'message': 'not connected', 'code': '', 'unreachable': False, 'token': True}
        assert steps['call before login'] == (not_connected, False) and steps['upload before login'] == (not_connected, False)
        assert steps['wrong password'] == ({'message': 'Invalid login, please try again', 'code': 'invalidlogin',
                                            'unreachable': False, 'token': False}, False)
        assert steps['no answer'] == ({'message': 'Failed to fetch', 'code': '', 'unreachable': True, 'token': False}, False)
        assert steps['not moodle'] == ({'message': 'HTTP 502', 'code': '', 'unreachable': True, 'token': False}, False)
        assert steps['login'] == (None, True)
        assert steps['call'] == ({'assignments': [], 'warnings': []}, True)
        assert steps['raw call'] == ({'feedback': {}}, True) and steps['null answer'] == (None, True)
        assert steps['an error'] == ({'message': 'Error writing to database', 'code': 'dmlwriteexception',
                                      'unreachable': False, 'token': False}, True)
        assert steps['upload'] == (4321, True)
        assert steps['upload refused'] == ({'message': 'File too big', 'code': '', 'unreachable': False, 'token': False}, True)
        # a token Moodle no longer accepts is forgotten at once: connect again
        assert steps['token refused'] == ({'message': 'Invalid token - token not found', 'code': 'invalidtoken',
                                           'unreachable': False, 'token': True}, False)
        assert steps['after it'] == (not_connected, False) and steps['login again'] == (None, True)
        assert steps['upload with a dead token'][0]['token'] is True and steps['upload with a dead token'][1] is False
        assert steps['login once more'] == (None, True) and steps['disconnected'] == (not_connected, False)

        requests = out['requests']
        assert len(requests) == len(script)
        for request in requests:
            assert request['options'] == {'method': 'POST', 'mode': 'cors', 'credentials': 'omit', 'redirect': 'error',
                                          'referrerPolicy': 'no-referrer', 'cache': 'no-store'}
            assert request['url'].startswith('https://m.example.org/moodle/') and '?' not in request['url']
            assert 'tok-' not in request['url'] and 'pass' not in request['url']
        login = requests[3]
        assert login['url'] == 'https://m.example.org/moodle/login/token.php' and login['kind'] == 'URLSearchParams'
        assert login['body'] == [['username', 'prof'], ['password', 'the pass&word'], ['service', 'moodle_mobile_app']]
        call = requests[4]
        assert call['url'] == 'https://m.example.org/moodle/webservice/rest/server.php' and call['kind'] == 'URLSearchParams'
        assert call['body'] == [['wstoken', 'tok-1'], ['wsfunction', 'mod_assign_get_grades'], ['moodlewsrestformat', 'json'],
                                ['assignmentids[0]', '7']]
        assert requests[5]['body'] == [['wstoken', 'tok-1'], ['wsfunction', 'mod_assign_get_submission_status'],
                                       ['moodlewsrestformat', 'json'], ['moodlewssettingraw', '1'],
                                       ['moodlewssettingfileurl', '0'], ['assignid', '7'], ['userid', '3']]
        upload = requests[8]
        assert upload['url'] == 'https://m.example.org/moodle/webservice/upload.php' and upload['kind'] == 'FormData'
        assert upload['body'] == [['token', 'tok-1'], ['itemid', '0'], ['filepath', '/'],
                                  ['file_1', {'name': 'alice__dhcp.pdf', 'size': 10, 'text': '%PDF-1.4 x'}]]
        # the token of each connection, never the one before
        assert requests[10]['body'][0] == ['wstoken', 'tok-1'] and requests[12]['body'][0] == ['token', 'tok-2']


# ---------------------------------------------------------------------------------------------
# the files mode: worksheet_model.js, the zip written by zip_model.js, and what Moodle makes of
# the two files (the rules of its source, as tests/fake_moodle.py applies them)
# ---------------------------------------------------------------------------------------------

WORKSHEET_RUNNER = """\
import * as w from './worksheet_model.js';
import {writeStoredZip, readStoredZip, memberBytes, ZipError} from './zip_model.js';

const input = JSON.parse(process.argv[2]);
const bytesOf = (text) => new Uint8Array(Buffer.from(text, 'base64'));
const b64 = (bytes) => Buffer.from(bytes).toString('base64');
const out = {};
out.sheets = (input.sheets || []).map((job) => {
  try {
    const sheet = w.readWorksheet(w.decodeWorksheet(bytesOf(job.data)));
    const columns = {...w.guessColumns(sheet), ...(job.columns || {})};
    return {delimiter: sheet.delimiter, header: sheet.header, id: sheet.id, numbers: sheet.numbers, columns,
            max: w.maximumOf(sheet, columns.grade), participants: w.participantsOf(sheet, columns),
            grades: Array.from(w.gradesOf(sheet, columns)),
            untouched: b64(w.encodeWorksheet(w.fillWorksheet(sheet, columns, new Map()))) === job.data,
            filled: b64(w.encodeWorksheet(w.fillWorksheet(sheet, columns, new Map(job.grades || []))))};
  } catch (e) {
    return {error: e instanceof w.WorksheetError ? [e.code, e.detail] : 'not a WorksheetError: ' + e};
  }
});
out.csv = (input.csv || []).map(([text, delimiter]) =>
  w.parseCsv(text, delimiter).map((row) => row.map((cell) => [cell.text, text.slice(cell.start, cell.end)])));
out.numbers = (input.numbers || []).map(w.parseNumber);
out.names = (input.names || []).map(([participant, file]) => w.feedbackFileName(participant, file));
out.zips = (input.zips || []).map((entries) => {
  try {
    const zip = writeStoredZip(entries.map(([name, data, crc]) => ({name, data: bytesOf(data), ...(crc === null ? {} : {crc})})),
                               new Date(2026, 11, 4, 10, 30, 14));
    const members = readStoredZip(zip);
    return {zip: b64(zip), names: members.map((m) => m.name),
            back: members.map((m) => { try { return b64(memberBytes(zip, m)); } catch (e) { return e.message; } })};
  } catch (e) {
    return {error: e instanceof ZipError ? e.message : 'not a ZipError: ' + e};
  }
});
process.stdout.write(JSON.stringify(out));
"""

FIXED_TIME = 1796378400.0
NO_COLUMN = -1


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


def worksheets(tmp_path, js, **inputs) -> dict:
    runner = js_project(tmp_path, WORKSHEET_RUNNER, 'worksheet_model.js', 'moodle_model.js', 'zip_model.js')
    return json.loads(js.run(tmp_path, runner, json.dumps(inputs)))


def classroom(*, identity=('email', 'username'), **assignment) -> tuple:
    """A fake Moodle with an assignment out of 20 and four participants, one of them graded with a
    comment that a CSV must quote: ``(moodle, assignment id, {login: user id})``."""
    moodle = FakeMoodle()
    moodle.clock = lambda: FIXED_TIME
    moodle.identity = list(identity)
    users = {'alice': moodle.add_user('Alice Martin', email='alice@example.org', username='alice'),
             'bob': moodle.add_user('Bob "le B" Durand, Jr', email='bob@example.org', username='bob'),
             'zoe': moodle.add_user('Zo\u00e9 M\u00fcller-O\u2019Neil', email='zoe@example.org', username='zmuller'),
             'li': moodle.add_user('Li', email='', username='li')}
    assign = moodle.add_assignment(moodle.add_course('Networks'), 'Lab report', users.values(),
                                   **{'grade': 20, 'comments': True, **assignment})
    moodle.set_feedback(assign, users['bob'], grade=12.5, comment='Bien, "vu" en s\u00e9ance\n- deux lignes; et un =2+3')
    return moodle, assign, users


def table_of(data: bytes) -> list:
    """The rows of a worksheet as a CSV reader of Python finds them."""
    return list(csv.reader(io.StringIO(data.decode('utf-8').removeprefix(BOM), newline=''), delimiter=','))


class TestWorksheetModel:
    """worksheet_model.js on the worksheets the fake Moodle writes as the real one does."""

    def test_csv(self, tmp_path, js):
        """The rows of a CSV text, each cell with its place in the text: quotes, doubled quotes,
        a separator and line ends inside a cell, every kind of line end, empty lines passed over."""
        texts = [
            ('a,b,c\n1,2,3\n', ','),
            ('\ufeffa,"b ""x"", y","l1\nl2"\r\n1,,3\r\n\r\n4,5,\r\n', ','),
            ('a;b\rc;"d;e"\r', ';'),
            ('a\tb\n"x\ty"\tz', '\t'),
            ('"ab"cd,e\n"never closed,x\ny', ','),
            ('', ','), ('\n\n', ','), ('""\n', ','),
        ]
        rows = worksheets(tmp_path, js, csv=texts)['csv']
        assert rows[0] == [[['a', 'a'], ['b', 'b'], ['c', 'c']], [['1', '1'], ['2', '2'], ['3', '3']]]
        assert rows[1] == [[['a', 'a'], ['b "x", y', '"b ""x"", y"'], ['l1\nl2', '"l1\nl2"']],
                           [['1', '1'], ['', ''], ['3', '3']], [['4', '4'], ['5', '5'], ['', '']]]
        assert rows[2] == [[['a', 'a'], ['b', 'b']], [['c', 'c'], ['d;e', '"d;e"']]]
        assert rows[3] == [[['a', 'a'], ['b', 'b']], [['x\ty', '"x\ty"'], ['z', 'z']]]
        assert rows[4] == [[['abcd', '"ab"cd'], ['e', 'e']], [['never closed,x\ny', '"never closed,x\ny']]]
        assert rows[5] == [] and rows[6] == [] and rows[7] == [[['', '""']]]
        # as a CSV reader of Python reads the regular ones
        for (text, delimiter), found in zip(texts[:4], rows[:4]):
            expected = [row for row in csv.reader(io.StringIO(text.removeprefix(BOM), newline=''), delimiter=delimiter) if row]
            assert [[cell for cell, _ in row] for row in found] == expected

    def test_numbers(self, tmp_path, js):
        values = ['20,00', '20.00', ' 7 ', '0', '12.5', '', '-', '1e3', '-1', '1 000', '1,2,3', 'A', '12,']
        assert worksheets(tmp_path, js, numbers=values)['numbers'] == [20, 20, 7, 0, 12.5, None, None, None, None, None,
                                                                      None, None, None]

    @pytest.mark.parametrize('lang', ['en', 'fr', 'de'])
    def test_the_worksheet_of_each_language(self, tmp_path, js, lang):
        """The worksheet Moodle writes in English, French and German: its columns found by their
        names, the participant numbers (not the user ids), the grade and the maximum read with
        either decimal sign; given back untouched, it is the same bytes."""
        moodle, assign, users = classroom()
        data = moodle.worksheet(assign, lang)
        words, header = WORDS[lang], table_of(data)[0]
        assert data.startswith(BOM.encode()) and words['decsep'] in table_of(data)[2][header.index(words['grade'])]
        sheet = worksheets(tmp_path, js, sheets=[{'data': b64(data)}])['sheets'][0]
        numbers = {login: moodle.unique_id(assign, user) for login, user in users.items()}
        assert sheet['delimiter'] == ',' and sheet['header'] == header and sheet['id'] == 0
        assert sheet['numbers'] == [numbers[login] for login in ('alice', 'bob', 'zoe', 'li')]
        assert not set(sheet['numbers']) & set(users.values())
        assert sheet['columns'] == {'fullname': 1, 'email': 2, 'username': 3, 'grade': header.index(words['grade'])}
        assert sheet['max'] == 20 and sheet['grades'] == [[numbers['bob'], 12.5]]
        assert sheet['participants'] == [
            {'id': numbers['alice'], 'fullname': 'Alice Martin', 'email': 'alice@example.org', 'username': 'alice', 'idnumber': ''},
            {'id': numbers['bob'], 'fullname': 'Bob "le B" Durand, Jr', 'email': 'bob@example.org', 'username': 'bob', 'idnumber': ''},
            {'id': numbers['li'], 'fullname': 'Li', 'email': '', 'username': 'li', 'idnumber': ''},
            {'id': numbers['zoe'], 'fullname': 'Zo\u00e9 M\u00fcller-O\u2019Neil', 'email': 'zoe@example.org', 'username': 'zmuller',
             'idnumber': ''}]
        assert sheet['untouched'] is True

    def test_a_worksheet_in_another_language(self, tmp_path, js):
        """Column names the module does not know: the identifiers, the names, the addresses and
        the grades are found by what the columns hold; the user names are not guessed."""
        moodle, assign, users = classroom()
        rows = table_of(moodle.worksheet(assign, 'fr'))
        rows[0] = ['Identificador', 'Nombre completo', 'Direcci\u00f3n de correo', 'Nombre de usuario', 'Estado',
                   'Calificaci\u00f3n', 'Calificaci\u00f3n m\u00e1xima', 'La calificaci\u00f3n puede ser cambiada',
                   '\u00daltima modificaci\u00f3n (calificaci\u00f3n)', 'Comentarios de retroalimentaci\u00f3n']
        out = io.StringIO(newline='')
        csv.writer(out, lineterminator='\n').writerows(rows)
        sheet = worksheets(tmp_path, js, sheets=[{'data': b64(out.getvalue().encode())}])['sheets'][0]
        assert sheet['id'] == 0 and sheet['columns'] == {'fullname': 1, 'email': 2, 'username': NO_COLUMN, 'grade': 5}
        assert sheet['max'] == 20 and [p['username'] for p in sheet['participants']] == ['', '', '', '']
        # ... until the instructor names the column
        named = worksheets(tmp_path, js, sheets=[{'data': b64(out.getvalue().encode()), 'columns': {'username': 3}}])
        assert [p['username'] for p in named['sheets'][0]['participants']] == ['alice', 'bob', 'li', 'zmuller']

    def test_without_addresses_nor_points(self, tmp_path, js):
        """A site that shows a teacher no identity field, an assignment graded with a scale: no
        address column, no maximum (the reports alone can go)."""
        moodle, assign, users = classroom(identity=(), grade=-3)
        sheet = worksheets(tmp_path, js, sheets=[{'data': b64(moodle.worksheet(assign, 'en'))}])['sheets'][0]
        header = table_of(moodle.worksheet(assign, 'en'))[0]
        assert sheet['columns'] == {'fullname': 1, 'email': NO_COLUMN, 'username': NO_COLUMN, 'grade': header.index('Grade')}
        assert sheet['max'] is None and sheet['grades'] == []
        assert [p['email'] for p in sheet['participants']] == ['', '', '', '']

    def test_separators_a_spreadsheet_writes(self, tmp_path, js):
        """The worksheet saved again with semicolons or tabs is still read, and given back with
        the separator it came with."""
        moodle, assign, users = classroom()
        rows = table_of(moodle.worksheet(assign, 'fr'))
        number = moodle.unique_id(assign, users['alice'])
        jobs = []
        for delimiter in (';', '\t'):
            out = io.StringIO(newline='')
            csv.writer(out, delimiter=delimiter, lineterminator='\r\n').writerows(rows)
            jobs.append({'data': b64(out.getvalue().encode()), 'grades': [[number, 15.25]]})
        for delimiter, sheet in zip((';', '\t'), worksheets(tmp_path, js, sheets=jobs)['sheets']):
            assert sheet['delimiter'] == delimiter and sheet['max'] == 20 and sheet['untouched'] is True
            filled = list(csv.reader(io.StringIO(base64.b64decode(sheet['filled']).decode(), newline=''), delimiter=delimiter))
            assert filled[1][5] == '15.25' and filled[2:] == rows[2:] and filled[0] == rows[0]

    def test_what_is_not_a_worksheet(self, tmp_path, js):
        moodle, assign, users = classroom()
        good = moodle.worksheet(assign, 'fr')
        lines = good.decode().split('\n')
        numbers_only = 'Student number,Name,Grade,Maximum grade\n2023001,Alice,,20\n2023002,Bob,,20\n'
        under_its_name = 'Identifier,Name,Grade,Maximum grade\n2023001,Alice,,20\n2023002,Bob,,20\n'
        twice = good.decode().replace(str(moodle.unique_id(assign, users['bob'])), str(moodle.unique_id(assign, users['alice'])))
        jobs = [b'%PDF-1.4 \xff\xfe not a text', good.decode().encode('latin-1', 'replace'), good.decode().encode('utf-16'),
                b'just a sentence, with a comma\n', (lines[0] + '\n').encode(), b'', b'\n\n',
                '\n'.join([lines[0], lines[1] + ',one more', *lines[2:]]).encode(), numbers_only.encode(), twice.encode(),
                b'a,b,c\nx,y,z\n', under_its_name.encode()]
        sheets = worksheets(tmp_path, js, sheets=[{'data': b64(job)} for job in jobs])['sheets']
        assert [sheet.get('error') for sheet in sheets[:11]] == [
            ['text', ''], ['text', ''], ['text', ''], ['worksheet', ''], ['worksheet', ''], ['worksheet', ''],
            ['worksheet', ''], ['irregular', '2'], ['worksheet', ''], ['worksheet', ''], ['worksheet', '']]
        # a column of plain numbers is the identifiers only under Moodle's own name
        assert sheets[11]['id'] == 0 and sheets[11]['numbers'] == [2023001, 2023002]

    @pytest.mark.parametrize('lang', ['en', 'fr', 'de'])
    def test_the_grades_written(self, tmp_path, js, lang):
        """Only the grade cells of the participants given a grade change, with a point as the
        decimal sign whatever the language; and Moodle, reading the file in that language by its
        own rules, records exactly these grades and touches no comment."""
        moodle, assign, users = classroom()
        data = moodle.worksheet(assign, lang)
        numbers = {login: moodle.unique_id(assign, user) for login, user in users.items()}
        grades = [[numbers['alice'], 12.5], [numbers['zoe'], 7], [numbers['li'], 0], [424242, 3]]
        sheet = worksheets(tmp_path, js, sheets=[{'data': b64(data), 'grades': grades}])['sheets'][0]
        filled = base64.b64decode(sheet['filled'])
        before, after = table_of(data), table_of(filled)
        at = before[0].index(WORDS[lang]['grade'])
        assert [row[at] for row in after[1:]] == ['12.5', before[2][at], '7', '0']
        for old, new in zip(before, after):
            assert old[:at] == new[:at] and old[at + 1:] == new[at + 1:]
        # the bytes: what is around the three cells is what was received
        text, parts = data.decode(), filled.decode()
        assert filled.startswith(BOM.encode()) and len(parts.split('\n')) == len(text.split('\n'))
        for old, new in zip(text.split('\n'), parts.split('\n')):
            assert old == new or (new.startswith(old.split(',')[0] + ',') and new.count('"') == old.count('"'))
        assert moodle.import_worksheet(assign, filled, lang) == {'grades': 3, 'comments': 0}
        assert {login: moodle.feedback(assign, user)['grade'] for login, user in users.items()} == \
            {'alice': 12.5, 'bob': 12.5, 'zoe': 7.0, 'li': 0.0}
        assert moodle.feedback(assign, users['bob'])['comment'] == 'Bien, "vu" en s\u00e9ance\n- deux lignes; et un =2+3'
        # the same file again: nothing to change
        assert moodle.import_worksheet(assign, filled, lang, ignore_modified=True) == {'grades': 0, 'comments': 0}

    def test_why_a_point(self):
        """The rule of Moodle this module writes for: a grade with a comma is cut where the
        language of the teacher has a point (12,5 read 12), a grade with a point is read whole in
        every language."""
        for lang, expected in (('en', 12.0), ('fr', 12.5), ('de', 12.5)):
            moodle, assign, users = classroom()
            rows = table_of(moodle.worksheet(assign, lang))
            at = rows[0].index(WORDS[lang]['grade'])
            for text, grade in (('12,5', expected), ('12.5', 12.5)):
                moodle.records.clear()
                rows[1][at] = text
                out = io.StringIO(newline='')
                csv.writer(out, lineterminator='\n').writerows(rows)
                moodle.import_worksheet(assign, out.getvalue().encode(), lang)
                assert moodle.feedback(assign, users['alice'])['grade'] == grade, (lang, text)

    def test_names_of_the_feedback_files(self, tmp_path, js):
        """``<name>_<participant number>_assignsubmission_file_<file>``: Moodle splits at the
        first four underscores, so the name has none, and starts with no point (a hidden file)."""
        cases = [({'id': 70001, 'fullname': 'Alice Martin'}, 'alice__dhcp.pdf'),
                 ({'id': 70014, 'fullname': 'Jean_Paul  O\u2019Neil/../x <b>'}, 'jp_oneil__dhcp_v2.pdf'),
                 ({'id': 70027, 'fullname': '.~_hidden'}, 'h__dhcp.pdf'),
                 ({'id': 70040, 'fullname': ''}, 'nobody__dhcp.pdf'),
                 ({'id': 70053, 'fullname': 'Zo\u00e9 M\u00fcller-Dupont 2'}, 'zmuller__dhcp.pdf')]
        names = worksheets(tmp_path, js, names=cases)['names']
        assert names == ['Alice Martin_70001_assignsubmission_file_alice__dhcp.pdf',
                         'Jean Paul O Neil .. x b_70014_assignsubmission_file_jp_oneil__dhcp_v2.pdf',
                         'hidden_70027_assignsubmission_file_h__dhcp.pdf',
                         'student_70040_assignsubmission_file_nobody__dhcp.pdf',
                         'Zo\u00e9 M\u00fcller-Dupont 2_70053_assignsubmission_file_zmuller__dhcp.pdf']
        for name, (participant, file) in zip(names, cases):
            assert name.split('_', 4)[1:] == [str(participant['id']), 'assignsubmission', 'file', file]
            assert name[0] not in '.~' and '/' not in name


class TestZipWriter:
    """writeStoredZip() of zip_model.js: a zip Python reads, and the module itself."""

    FILES = [('Alice Martin_70001_assignsubmission_file_alice__dhcp.pdf', b'%PDF-1.4 alice ' + bytes(range(256))),
             ('Zo\u00e9 M\u00fcller_70027_assignsubmission_file_z__dhcp.pdf', b'%PDF-1.4 zoe'), ('empty.pdf', b'')]

    def test_a_zip_python_reads(self, tmp_path, js):
        entries = [[name, b64(content), None] for name, content in self.FILES]
        out = worksheets(tmp_path, js, zips=[entries, []])['zips']
        data = base64.b64decode(out[0]['zip'])
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            assert archive.testzip() is None and archive.namelist() == [name for name, _ in self.FILES]
            for info, (name, content) in zip(archive.infolist(), self.FILES):
                assert archive.read(info) == content and info.compress_type == zipfile.ZIP_STORED
                assert info.flag_bits & 0x800 and info.date_time == (2026, 12, 4, 10, 30, 14)
                assert info.file_size == info.compress_size == len(content)
        assert out[0]['names'] == [name for name, _ in self.FILES]
        assert [base64.b64decode(item) for item in out[0]['back']] == [content for _, content in self.FILES]
        with zipfile.ZipFile(io.BytesIO(base64.b64decode(out[1]['zip']))) as archive:
            assert archive.namelist() == []

    def test_a_known_checksum_and_what_is_refused(self, tmp_path, js):
        """The checksum of a member already known is written as given (the one of the zip of the
        reports, checked when the member was taken); a name twice is refused."""
        import zlib
        name, content = self.FILES[0]
        out = worksheets(tmp_path, js, zips=[[[name, b64(content), zlib.crc32(content)]],
                                             [[name, b64(content), 12345]],
                                             [[name, b64(content), None], [name, b64(b'other'), None]]])['zips']
        with zipfile.ZipFile(io.BytesIO(base64.b64decode(out[0]['zip']))) as archive:
            assert archive.testzip() is None and archive.read(name) == content
        with zipfile.ZipFile(io.BytesIO(base64.b64decode(out[1]['zip']))) as archive:
            assert archive.testzip() == name
        assert out[1]['back'] == [f'the member {name} is damaged']
        assert out[2] == {'error': f'the member {name} is there twice'}


class TestTheFilesMoodleTakes:
    """The two files of the files mode read by the rules of Moodle's source."""

    def files(self, tmp_path, js, moodle, assign, users, lang, grades: dict, reports: dict) -> tuple:
        """The worksheet of *lang* filled with *grades* ``{login: points}`` and the zip of
        *reports* ``{login: content}``, both written by the modules of the page."""
        data = moodle.worksheet(assign, lang)
        sheet = worksheets(tmp_path, js, sheets=[{'data': b64(data)}])['sheets'][0]
        by_number = {moodle.unique_id(assign, user): login for login, user in users.items()}
        people = {by_number[p['id']]: p for p in sheet['participants']}
        made = worksheets(
            tmp_path, js,
            sheets=[{'data': b64(data), 'grades': [[people[login]['id'], value] for login, value in grades.items()]}],
            names=[[people[login], f'{login}__dhcp.pdf'] for login in reports])
        zipped = worksheets(tmp_path, js, zips=[[[name, b64(content), None]
                                                 for name, content in zip(made['names'], reports.values())]])['zips'][0]
        return base64.b64decode(made['sheets'][0]['filled']), base64.b64decode(zipped['zip'])

    @pytest.mark.parametrize('lang', ['en', 'fr', 'de'])
    def test_each_student_gets_their_grade_and_their_report(self, tmp_path, js, lang):
        moodle, assign, users = classroom()
        reports = {login: f'%PDF-1.4 the report of {login}'.encode() for login in ('alice', 'zoe', 'li')}
        sheet, archive = self.files(tmp_path, js, moodle, assign, users, lang, {'alice': 15.5, 'zoe': 8}, reports)
        assert moodle.import_worksheet(assign, sheet, lang) == {'grades': 2, 'comments': 0}
        assert moodle.import_feedback_zip(assign, archive) == {'users': 3, 'added': 3, 'updated': 0}
        found = {login: moodle.feedback(assign, user) for login, user in users.items()}
        assert {login: record['grade'] for login, record in found.items()} == {'alice': 15.5, 'bob': 12.5, 'zoe': 8.0, 'li': -1.0}
        for login, content in reports.items():
            assert found[login]['files'] == [{'filename': f'{login}__dhcp.pdf', 'content': content}]
        assert found['bob']['files'] == []
        # the zip again: the same names are replaced, nothing is added
        assert moodle.import_feedback_zip(assign, archive) == {'users': 3, 'added': 0, 'updated': 3}

    def test_the_worksheet_after_the_zip_needs_the_box(self, tmp_path, js):
        """What the dialog tells the instructor: once the feedback files are in, the grades of a
        worksheet downloaded before them are passed over, in every language, unless Moodle is
        told to take them; and in French the same holds for any student already graded, since the
        date of the worksheet cannot be read back."""
        for lang in ('en', 'fr'):
            moodle, assign, users = classroom()
            reports = {'alice': b'%PDF-1.4 alice'}
            sheet, archive = self.files(tmp_path, js, moodle, assign, users, lang, {'alice': 15.5, 'bob': 18}, reports)
            moodle.clock = lambda: FIXED_TIME + 3600          # the zip an hour after the download
            moodle.import_feedback_zip(assign, archive)
            expected = {'en': 1, 'fr': 0}[lang]                # bob: graded before the download
            assert moodle.import_worksheet(assign, sheet, lang) == {'grades': expected, 'comments': 0}, lang
            assert moodle.feedback(assign, users['alice'])['grade'] == -1.0
            assert moodle.import_worksheet(assign, sheet, lang, ignore_modified=True) == \
                {'grades': 2 - expected, 'comments': 0}
            assert moodle.feedback(assign, users['alice'])['grade'] == 15.5
            assert moodle.feedback(assign, users['bob'])['grade'] == 18.0

    def test_what_moodle_passes_over(self, tmp_path, js):
        """The rules the fake applies, on files this module did not write: a grade out of range
        and a worksheet of another language or with a row too long; a file named for nobody, a
        hidden one, an unknown plugin."""
        moodle, assign, users = classroom()
        rows = table_of(moodle.worksheet(assign, 'en'))
        rows[1][rows[0].index('Grade')] = '21'
        out = io.StringIO(newline='')
        csv.writer(out, lineterminator='\n').writerows(rows)
        assert moodle.import_worksheet(assign, out.getvalue().encode(), 'en') == {'grades': 0, 'comments': 0}
        with pytest.raises(MoodleFailure, match='could not read'):
            moodle.import_worksheet(assign, moodle.worksheet(assign, 'fr'), 'en')
        with pytest.raises(MoodleFailure, match='columns'):
            moodle.import_worksheet(assign, out.getvalue().replace('21', '21,x').encode(), 'en')
        number = moodle.unique_id(assign, users['alice'])
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, 'w') as z:
            z.writestr(f'Alice_{number}_assignsubmission_file_a.pdf', b'1')
            z.writestr(f'Alice_{users["alice"]}_assignsubmission_file_by-user-id.pdf', b'2')
            z.writestr(f'.Alice_{number}_assignsubmission_file_hidden.pdf', b'3')
            z.writestr(f'Alice_{number}_assignsubmission_nothing_x.pdf', b'4')
            z.writestr(f'Alice Martin {number}.pdf', b'5')
            z.writestr(f'Al_ice_{number}_assignsubmission_file_shifted.pdf', b'6')
        assert moodle.import_feedback_zip(assign, archive.getvalue()) == {'users': 1, 'added': 1, 'updated': 0}
        assert moodle.feedback(assign, users['alice'])['files'] == [{'filename': 'a.pdf', 'content': b'1'}]
