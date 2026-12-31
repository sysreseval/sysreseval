"""The helpers of the HTTP lab: lib/webprog.py (the plan, the commands, the verdicts), lib/webprog_probe.py, the partner
that the files of the students meet, and lib/webprog_server.py, the ``web.py`` they are given.

The files of tests/web_programs.py run for real against the partner, on this machine, without Docker: the solutions of
the lab, its skeletons, the classic mistakes and right files written in another way."""
import ast
import base64
import concurrent.futures
import contextlib
import http.client
import importlib.util
import inspect
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import time
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(_REPO / 'lib'), str(_REPO / 'tests')]

import netprog  # noqa: E402
import netprog_probe  # noqa: E402
import web_programs  # noqa: E402
import webprog  # noqa: E402
import webprog_probe  # noqa: E402

VERDICTS = {name for name, _ in inspect.getmembers(webprog.Report, inspect.isfunction) if not name.startswith('_')}
BY_HAND = {name for name in VERDICTS if name.startswith('api_')}        # read in the API, not in the files
MEASURED = VERDICTS - BY_HAND
DECIDED = {name: set(elements) for name, elements in web_programs.ELEMENTS.items()}
DECIDED.update({name: {f'repair_{name}'} for name in web_programs.REPAIRS})
RAW = set(web_programs.RAW)
needs_tools = pytest.mark.skipif(not (shutil.which('curl') and shutil.which('jq')), reason="curl and jq are needed")
needs_gnu = pytest.mark.skipif(sys.platform == 'darwin', reason="GNU tar and base64 are needed")


@pytest.fixture(scope='module')
def lab():
    path = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'http.py'
    spec = importlib.util.spec_from_file_location('http_lab_for_webprog', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def plan():
    return webprog.make_plan(address='127.0.0.1')


def _judged(lab, plan, directory, changed=None, only=None):
    """The verdicts that hold for these files."""
    web_programs.write_files(lab, plan, directory, changed)
    facts = json.loads(json.dumps(webprog_probe.Judge(plan, directory).run(only)))
    report = webprog.Report(facts, plan)
    return {name for name in MEASURED if getattr(report, name)()}, facts


# ---------------------------------------------------------------------------
# the plan
# ---------------------------------------------------------------------------


class TestPlan:
    def test_plain_data(self, plan):
        assert json.loads(webprog.plan_text(plan)) == json.loads(json.dumps(plan))

    def test_draws(self):
        faults = set()
        for _ in range(400):
            p = webprog.make_plan('10.0.0.4')
            api = p['api']
            codes = [item['code'] for item in api['items']]
            assert len(set(codes)) == 7 and len({api['put'][0], api['patch'][0], api['delete']}) == 3
            items = {item['code']: item for item in api['items']}
            assert items[api['patch'][0]]['state'] != 'broken' and items[api['patch'][0]]['place']
            names = [item['name'] for item in api['items']] + [api['put'][1]['name'], api['create']['name']]
            assert len(set(names)) == 9
            trail = p['trail']
            assert len({trail['start'], trail['door'], trail['room'], *trail['words']}) == 5
            logins = [account[0] for account in p['members']['accounts'] + p['gate']['accounts']]
            assert len(set(logins)) == 6
            assert ':' in p['gate']['accounts'][1][1] and ':' not in p['gate']['accounts'][0][1]
            assert len(set(p['cors']['allowed'])) == 2 and p['cors']['other'] not in p['cors']['allowed']
            assert 41 not in p['cors']['stock'].values() and 13 not in p['cors']['stock'].values()
            assert len(set(p['speak']['languages'])) == 3 == len(set(p['speak']['texts'].values()))
            assert '&' in p['page']['fields']['q'] and '+' in ''.join(p['form']['fields'].values())
            assert not p['page']['fields']['town'].isascii() and not p['form']['fields']['name'].isascii()
            assert p['harvest']['wait'] > 2 * webprog.FIRST_DELAY       # Retry-After is longer than the usual delay
            faults |= set(p['repair'].items())
        assert faults == {(name, kind) for name, kinds in webprog.FAULTS.items() for kind in kinds}

    def test_chosen_faults(self):
        chosen = {'guestbook': 'robot', 'files': 'head', 'notify': 'status'}
        assert webprog.make_plan(faults=chosen)['repair'] == chosen

    def test_two_plans_differ(self):
        assert webprog.make_plan() != webprog.make_plan()

    def test_the_lists_of_sync(self):
        """Something to create, to replace, to delete, to leave alone, in every draw; the students get another list."""
        for _ in range(100):
            p = webprog.make_plan()
            file, server = ({item['code']: item for item in items} for items in webprog_probe.sync_lists(p))
            both = set(file) & set(server)
            assert len(set(file) - set(server)) == 2 and len(set(server) - set(file)) == 1
            assert len([code for code in both if file[code] != server[code]]) == 2 and len(both) == 5
            assert json.loads(webprog.wanted_list(p)) != list(file.values())

    def test_the_order_of_the_keys_does_not_count(self, plan):
        """A plan read again from a file whose keys were sorted draws the same data."""
        again = json.loads(json.dumps(plan, sort_keys=True))
        assert webprog_probe.record_names(again) == webprog_probe.record_names(plan)
        assert webprog_probe.sync_lists(again) == webprog_probe.sync_lists(plan)
        assert again['members']['accounts'] == plan['members']['accounts']


# ---------------------------------------------------------------------------
# the commands
# ---------------------------------------------------------------------------


class TestCommands:
    def test_the_command_of_the_sockets_lab_did_not_change(self):
        """The archives of the other lab name their commands by their text."""
        assert "-name '*.py' -size" in netprog.programs_cmd() and '\\(' not in netprog.programs_cmd()

    @needs_gnu
    def test_the_files_are_read(self, tmp_path):
        for name in ('cors.py', 'sync.sh', 'raw/page.http', 'repair/files.py', 'given/cors.py', 'pages/index.html',
                     'wanted.json'):
            (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / name).write_text(name)
        command = netprog.programs_cmd(str(tmp_path), 2, webprog.PATTERNS)
        out = subprocess.run(['sh', '-c', command], capture_output=True, text=True)
        with tarfile.open(fileobj=io.BytesIO(base64.b64decode(webprog.programs_archive(out.stdout)))) as archive:
            assert sorted(archive.getnames()) == ['./cors.py', './raw/page.http', './repair/files.py', './sync.sh']

    def test_the_given_module_is_always_the_one_that_was_given(self):
        command = webprog.install_programs_cmd('QUJD')
        assert command.endswith(f'install -m 644 {webprog.WEB_PATH} {webprog.STUDENT}/web.py')
        with pytest.raises(ValueError):
            webprog.install_programs_cmd('$(reboot)')

    def test_try_server_refuses_what_it_does_not_know(self):
        script = webprog.try_server_script()
        for arguments in ([], ['members'], ['harvest', '9000'], ['members', '9000', 'x'], ['', '9000']):
            run = subprocess.run(['sh', '-c', script, 'try-server', *arguments], capture_output=True, text=True)
            assert run.returncode == 2 and 'usage' in run.stderr, arguments

    def test_standard_library_only(self):
        """The tools are copied alone on machines that have nothing else."""
        for module, beside in ((webprog_probe.__file__, {'netprog_probe'}),
                               (_REPO / 'lib' / 'webprog_server.py', set())):
            tree = ast.parse(Path(module).read_text())
            names = {alias.name.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                     for alias in node.names}
            names |= {node.module.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
            assert names - beside <= set(sys.stdlib_module_names)

    def test_no_module_of_lib_is_called_like_one_of_python(self):
        """``lib/`` is the first directory that Python searches: a module called ``http`` there would hide the package
        of the standard library, for ``sre`` itself too."""
        assert not {path.stem for path in (_REPO / 'lib').glob('*.py')} & set(sys.stdlib_module_names)


# ---------------------------------------------------------------------------
# reading a request as a strict server
# ---------------------------------------------------------------------------


class TestStrictReader:
    @pytest.mark.parametrize('data, problem', [
        (b'GET / HTTP/1.1\nHost: a\n\n', 'line 1 ends with LF alone'),
        (b'GET / HTTP/1.1\r\nHost: a\n\r\n', 'line 2 ends with LF alone'),
        (b'GET / HTTP/1.1\r\n\r\n', 'wants a header Host'),
        (b'GET / HTTP/1.1\r\nHost: a\r\n', 'the empty line that ends them is missing'),
        (b'GET / HTTP/1.1\r\nHost: a', 'stops in line 2'),
        (b'GET  / HTTP/1.1\r\nHost: a\r\n\r\n', 'line 1 must be'),
        (b'get / HTTP/1.1\r\nHost: a\r\n\r\n', 'line 1 must be'),
        ('GET /é HTTP/1.1\r\nHost: a\r\n\r\n'.encode(), 'percent-encoded'),
        (b'GET / HTTP/1.1\r\nHost : a\r\n\r\n', 'line 2 must be'),
        (b'POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nabc', 'only 3 came'),
        (b'POST / HTTP/1.1\r\nHost: a\r\nContent-Length: five\r\n\r\nabc', 'not a size'),
    ])
    def test_what_is_wrong_is_said(self, data, problem):
        request = webprog_probe.read_file(data)['requests'][0]
        assert problem in request['problem']

    def test_what_is_right(self):
        found = webprog_probe.read_file(b'\r\nPOST /a?b=c HTTP/1.1\r\nhost: a\r\nContent-Length: 3\r\n\r\nabc'
                                        b'GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\nx:2\r\n\r\n\r\n')
        assert [request['problem'] for request in found['requests']] == [None, None] and found['left'] == 0
        assert found['requests'][0]['body'] == 'abc'
        chunks = b'PUT / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n'
        assert webprog_probe.read_file(chunks)['requests'][0]['body'] == 'abcde'

    def test_what_follows_a_length_too_small_is_another_request(self):
        """Without any length there is no body: ``curl -X POST`` sends that."""
        for length in (b'Content-Length: 3\r\n', b''):
            data = b'POST / HTTP/1.1\r\nHost: a\r\n' + length + b'\r\nabcdef'
            found = webprog_probe.read_file(data)['requests']
            assert found[0]['problem'] is None and found[1]['problem']

    @pytest.mark.parametrize('name', web_programs.RAW)
    def test_requests_written_by_hand(self, lab, name):
        """Each wrong one is refused, in every draw; the right ones, however they are written, are accepted."""
        for _ in range(20):
            plan = webprog.make_plan()
            texts = {'as the solution': (True, lab.requests(plan)[f'{name}.http'])}
            texts |= {label: (right, change(texts['as the solution'][1]))
                      for label, (right, change) in web_programs.REQUESTS[name].items()}
            for label, (right, text) in texts.items():
                report = webprog.Report({name: webprog_probe.read_file(text.encode())}, plan)
                assert getattr(report, name)() is right, (label, text)


# ---------------------------------------------------------------------------
# the models: a cache, a browser
# ---------------------------------------------------------------------------


class TestCachePolicy:
    @pytest.mark.parametrize('control, private, shared, fresh, told', [
        ('no-cache', True, True, 0, True), ('no-store', False, False, 0, True), ('private', True, False, 0, False),
        ('public, max-age=31536000, immutable', True, True, 31536000, True), ('max-age=0', True, True, 0, True),
        ('private, max-age=60', True, False, 60, True), ('Private, No-Cache', True, False, 0, True),
        ('', True, True, 0, False), ('max-age="60"', True, True, 60, True),
        ('no-cache, max-age=60', True, True, 0, True),
    ])
    def test_directives(self, control, private, shared, fresh, told):
        found = webprog_probe.cache_policy({'cache-control': control} if control else {})
        assert (found['private'], found['shared'], found['fresh'], found['told']) == (private, shared, fresh, told)

    def test_expires(self):
        assert webprog_probe.cache_policy({'expires': '0'})['fresh'] == 0
        assert webprog_probe.cache_policy({'expires': 'Thu, 01 Jan 2099 00:00:00 GMT'})['fresh'] > 10 ** 9


@contextlib.contextmanager
def _server(handle):
    """A strict server that answers what *handle* returns; a target to it."""
    with netprog_probe.Listener(webprog_probe.WebServer(handle).talk) as listener:
        yield netprog_probe.Target('127.0.0.1', listener.port)


class TestBrowser:
    """The rules of the Fetch standard, one by one."""
    PAGE = 'http://shop.example:8000'

    def _fetch(self, reply, method='GET', headers=None, credentials=False, preflight=None):
        def handle(request):
            if request.method == 'OPTIONS':
                return preflight or (404, {}, 'no')
            return 200, {**reply, 'X-Total': '3'}, 'found'

        with _server(handle) as target:
            return webprog_probe.Browser(target, self.PAGE, 'a=b').fetch(method, '/', headers, None if method == 'GET'
                                                                         else 'body', credentials)

    @pytest.mark.parametrize('headers, credentials, read', [
        ({}, False, False),
        ({'Access-Control-Allow-Origin': PAGE}, False, True),
        ({'Access-Control-Allow-Origin': '*'}, False, True),
        ({'Access-Control-Allow-Origin': '*'}, True, False),
        ({'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Credentials': 'true'}, True, False),
        ({'Access-Control-Allow-Origin': PAGE}, True, False),
        ({'Access-Control-Allow-Origin': PAGE, 'Access-Control-Allow-Credentials': 'true'}, True, True),
        ({'Access-Control-Allow-Origin': PAGE, 'Access-Control-Allow-Credentials': 'True'}, True, False),
        ({'Access-Control-Allow-Origin': f'{PAGE}/'}, False, False),
        ({'Access-Control-Allow-Origin': f'{PAGE}, http://other.example'}, False, False),
        ({'Access-Control-Allow-Origin': 'null'}, False, False),
    ])
    def test_reading(self, headers, credentials, read):
        facts = self._fetch(headers, credentials=credentials)
        assert facts['read'] is read and facts['sent'] is True and facts['preflight'] is None

    def test_what_the_page_sees_of_the_headers(self):
        seen = self._fetch({'Access-Control-Allow-Origin': '*'})['names']
        assert 'content-type' in seen and 'x-total' not in seen and 'date' not in seen
        open_all = {'Access-Control-Allow-Origin': '*', 'Access-Control-Expose-Headers': '*'}
        assert 'x-total' in self._fetch(open_all)['names']
        mine = {'Access-Control-Allow-Origin': self.PAGE, 'Access-Control-Allow-Credentials': 'true'}
        assert 'x-total' not in self._fetch({**mine, 'Access-Control-Expose-Headers': '*'}, credentials=True)['names']
        mine['Access-Control-Expose-Headers'] = 'x-total'
        assert 'x-total' in self._fetch(mine, credentials=True)['names']

    @pytest.mark.parametrize('method, headers, asks', [
        ('POST', {'Content-Type': 'text/plain'}, False), ('POST', {'Content-Type': 'application/json'}, True),
        ('POST', {'Content-Type': 'multipart/form-data; boundary=x'}, False), ('POST', {'X-A': '1'}, True),
        ('POST', {'Accept-Language': 'fr'}, False), ('PUT', {}, True), ('DELETE', {}, True),
    ])
    def test_when_it_asks_first(self, method, headers, asks):
        facts = self._fetch({'Access-Control-Allow-Origin': '*'}, method, headers)
        assert (facts['preflight'] is not None) is asks and facts['sent'] is not asks

    @pytest.mark.parametrize('answer, credentials, sent', [
        ({'Allow-Methods': 'PUT', 'Allow-Headers': 'content-type'}, False, True),
        ({'Allow-Methods': 'GET, PUT', 'Allow-Headers': 'X, Content-Type'}, False, True),
        ({'Allow-Methods': 'PUT'}, False, False),
        ({'Allow-Headers': 'content-type'}, False, False),
        ({'Allow-Methods': '*', 'Allow-Headers': '*'}, False, True),
        ({'Allow-Methods': '*', 'Allow-Headers': '*', 'Allow-Credentials': 'true'}, True, False),
        ({'Allow-Methods': 'put', 'Allow-Headers': 'content-type'}, False, False),
    ])
    def test_the_question(self, answer, credentials, sent):
        headers = {f'Access-Control-{name}': value for name, value in answer.items()}
        headers['Access-Control-Allow-Origin'] = self.PAGE
        for status in (200, 204, 404):
            facts = self._fetch({}, 'PUT', {'Content-Type': 'application/json'}, credentials, (status, headers, b''))
            assert facts['sent'] is (sent and status != 404)


# ---------------------------------------------------------------------------
# web.py, as the students get it
# ---------------------------------------------------------------------------


@pytest.fixture(scope='module')
def web():
    spec = importlib.util.spec_from_file_location('web_given', _REPO / 'lib' / 'webprog_server.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestGivenServer:
    @contextlib.contextmanager
    def _run(self, web, answer):
        server = web.Server(('127.0.0.1', 0), web.Handler)
        server.answer = answer
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
        finally:
            server.shutdown()
            server.server_close()

    def test_the_request(self, web):
        seen = []
        with self._run(web, lambda request: seen.append(request) or web.Answer()) as client:
            client.request('POST', '/a%20b?q=x+%26%C3%A9&e=', 'name=Zo%C3%AB&m=1%2B1',
                           {'Cookie': 'a=1; b="c=d"', 'X-Thing': 'yes'})
            assert client.getresponse().status == 200
        request = seen[0]
        assert (request.method, request.path, request.query) == ('POST', '/a b', {'q': 'x &é', 'e': ''})
        assert request.form == {'name': 'Zoë', 'm': '1+1'} and request.body == b'name=Zo%C3%AB&m=1%2B1'
        assert request.cookies == {'a': '1', 'b': '"c=d"'}
        assert request.headers.get('x-thing') == 'yes' and request.headers.get('None') is None

    def test_only_what_the_program_says(self, web):
        """No header that a part asks for comes from here."""
        with self._run(web, lambda request: web.Answer(200, {'X': 1}, 'é')) as client:
            client.request('GET', '/')
            reply = client.getresponse()
            assert sorted(name for name, _ in reply.getheaders()) == ['Content-Length', 'Date', 'X']
            assert reply.read() == 'é'.encode() and reply.headers['Content-Length'] == '2'

    def test_a_header_twice_and_no_body_where_there_is_none(self, web):
        answers = {'/two': web.Answer(200, [('A', '1'), ('A', '2')], b'x'), '/304': web.Answer(304, {}, b'body'),
                   '/204': web.Answer(204, {}, b'body')}
        with self._run(web, lambda request: answers[request.path]) as client:
            for method, path, size in (('GET', '/two', 1), ('HEAD', '/two', 0), ('GET', '/304', 0), ('GET', '/204', 0),
                                       ('GET', '/two', 1)):           # the same connection: nothing was left on it
                client.request(method, path)
                reply = client.getresponse()
                assert len(reply.read()) == size
                assert path != '/two' or reply.headers.get_all('A') == ['1', '2']

    def test_a_program_that_fails(self, web, capsys):
        def answer(request):
            return None if request.path == '/none' else 1 / 0

        with self._run(web, answer) as client:
            for path in ('/none', '/zero', '/zero'):
                client.request('GET', path)
                reply = client.getresponse()
                assert reply.status == 500 and b'terminal' in reply.read()
        told = capsys.readouterr().err
        assert 'not an Answer' in told and 'ZeroDivisionError' in told

    def test_pieces_and_a_connection(self, web):
        def pieces():
            yield 'one'
            time.sleep(0.2)
            yield b'two'

        def answer(request):
            if request.path == '/pieces':
                return web.Answer(200, {}, pieces())
            return web.Answer(101, {}, lambda connection: connection.write(connection.read(3)[::-1]))

        with self._run(web, answer) as client:
            client.request('GET', '/pieces')
            reply = client.getresponse()
            assert reply.read1(100) == b'one' and reply.read() == b'two'
            with netprog_probe.Target('127.0.0.1', client.port).peer() as peer:
                peer.send(b'GET /talk HTTP/1.1\r\nHost: a\r\n\r\nabc')
                assert peer.everything()[0].endswith(b'\r\n\r\ncba')


# ---------------------------------------------------------------------------
# the API of part 2
# ---------------------------------------------------------------------------


class TestApi:
    def _play(self, plan, *requests, path=None):
        """The API after these requests: the statuses, and what the grader reads."""
        api = webprog_probe.Collection(plan['theme']['name'], plan['api']['items'], path)
        with _server(api.handle) as target:
            client = webprog_probe.Caller(target)
            replies = [client.ask(method, address, {'Content-Type': kind} if kind else {}, body and json.dumps(body))
                       for method, address, kind, body in requests]
        state = json.dumps({'items': api.items, 'writes': api.writes})
        report = webprog.Report({}, plan, state)
        return replies, {name for name in BY_HAND if getattr(report, name)()}

    def _work(self, plan):
        base, api = f"/{plan['theme']['name']}", plan['api']
        return {'create': ('POST', base, webprog_probe.JSON, api['create']),
                'put': ('PUT', f"{base}/{api['put'][0]}", webprog_probe.JSON, api['put'][1]),
                'patch': ('PATCH', f"{base}/{api['patch'][0]}", webprog_probe.PATCH, api['patch'][1]),
                'delete': ('DELETE', f"{base}/{api['delete']}", None, None)}

    def test_the_work(self):
        for _ in range(20):
            plan = webprog.make_plan()
            replies, got = self._play(plan, *self._work(plan).values())
            assert [reply.status for reply in replies] == [201, 200, 200, 204] and got == BY_HAND
            assert replies[0].get('Location').startswith(f"/{plan['theme']['name']}/")

    def test_nothing_for_nothing(self, plan):
        assert self._play(plan)[1] == set()
        assert webprog.Report({}, plan, 'cat: no such file').api_others() is False

    def test_one_by_one(self, plan):
        for work, element in (('create', 'api_created'), ('put', 'api_replaced'), ('patch', 'api_patched'),
                              ('delete', 'api_deleted')):
            assert self._play(plan, self._work(plan)[work])[1] == {element, 'api_others'}

    def test_mistakes(self, plan):
        work, base = self._work(plan), f"/{plan['theme']['name']}"
        other = next(item['code'] for item in plan['api']['items']
                     if item['code'] not in (plan['api']['put'][0], plan['api']['patch'][0], plan['api']['delete']))
        # another object is deleted as well
        assert 'api_others' not in self._play(plan, *work.values(), ('DELETE', f'{base}/{other}', None, None))[1]
        # twice the same POST: two objects
        assert not {'api_created', 'api_others'} & self._play(plan, *work.values(), work['create'])[1]
        # a PUT with the changed fields only throws the others away; a PATCH does not remove what it does not name
        code, changes = plan['api']['patch']
        put = ('PUT', f'{base}/{code}', webprog_probe.JSON, {'state': 'broken'})
        assert 'api_patched' not in self._play(plan, put)[1]
        patch = ('PATCH', f'{base}/{code}', webprog_probe.PATCH, {'state': 'broken'})
        assert 'api_patched' not in self._play(plan, patch)[1]

    def test_what_it_refuses(self, plan):
        base = f"/{plan['theme']['name']}"
        code = plan['api']['items'][0]['code']
        replies, _ = self._play(
            plan, ('POST', base, None, {'name': 'x'}), ('POST', base, webprog_probe.JSON, {'seats': '4'}),
            ('POST', base, webprog_probe.JSON, {'colour': 'red'}), ('PATCH', f'{base}/{code}', webprog_probe.JSON, {}),
            ('DELETE', base, None, None), ('GET', '/nothing', None, None), ('PATCH', f'{base}/none', None, {}),
            ('PUT', f'{base}/{code}', webprog_probe.JSON, {'code': 'other'}), ('GET', '/reset', None, None))
        assert [reply.status for reply in replies] == [415, 422, 422, 415, 405, 404, 404, 422, 405]
        assert replies[0].get('Accept') == webprog_probe.JSON and replies[4].get('Allow') == 'GET, HEAD, POST'

    def test_reset_and_a_file(self, plan, tmp_path):
        """What the API holds outlives its program (a save and a restore); reset forgets everything."""
        path = str(tmp_path / 'api.json')
        assert self._play(plan, *self._work(plan).values(), path=path)[1] == BY_HAND
        assert self._play(plan, path=path)[1] == BY_HAND
        report = webprog.Report({}, plan, Path(path).read_text())
        assert report.api_created() and report.api_others()
        assert self._play(plan, ('POST', '/reset', None, None), path=path)[1] == set()


# ---------------------------------------------------------------------------
# the files against the partner
# ---------------------------------------------------------------------------


@needs_tools
class TestFiles:
    def test_nothing_is_given_without_facts(self, plan):
        for document in ({}, None, [], {name: None for name in webprog_probe.Judge(plan, '/').checks()},
                         {name: {'error': 'no file'} for name in webprog_probe.Judge(plan, '/').checks()}):
            for state in (None, '', '[]', '{}', '{"items": {}, "writes": []}'):
                report = webprog.Report(document, plan, state)
                assert not [name for name in VERDICTS if getattr(report, name)()]

    def test_every_verdict_has_its_file(self):
        assert set().union(*DECIDED.values()) | RAW == MEASURED

    def test_the_solutions(self, lab, plan, tmp_path):
        got, facts = _judged(lab, plan, tmp_path)
        if got != MEASURED:                         # a loaded machine: a second and last try
            got, facts = _judged(lab, plan, tmp_path)
        assert got == MEASURED, {k: v for k, v in facts.items() if isinstance(v, dict) and (v.get('error')
                                                                                            or v.get('died'))}
        assert len(json.dumps(facts)) < 80000

    def test_the_skeletons(self, lab, plan, tmp_path):
        faults = {name: lab.broken(name, plan['repair'][name]) for name in web_programs.REPAIRS}
        got, _ = _judged(lab, plan, tmp_path, {**lab.SKELETONS, **faults, **{f'{name}.http': lab.EXAMPLE
                                                                             for name in web_programs.RAW}})
        assert got == set()

    def test_no_file_at_all(self, plan, tmp_path):
        facts = webprog_probe.Judge(plan, tmp_path).run()
        assert not [name for name in VERDICTS if getattr(webprog.Report(facts, plan), name)()]

    def test_mistakes_and_other_ways(self, lab, plan, tmp_path):
        """Each mistake loses its own elements, a right file written in another way loses nothing."""
        def judged(numbered):
            number, files = numbered
            wrong, only = {}, web_programs.checks_of(files, webprog_probe.Judge(plan, '').checks())
            for again in ('', '-again'):            # a loaded machine: a second and last try
                got, facts = _judged(lab, plan, tmp_path / f'{number}{again}',
                                     {name: text for name, (_, text, _) in files.items()}, only)
                wrong = {(name, label): (sorted(DECIDED[name] - got), sorted(lost))
                         for name, (label, _, lost) in files.items() if DECIDED[name] - got != lost}
                if not wrong:
                    break
            return wrong

        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            wrong = {key: value for some in pool.map(judged, enumerate(web_programs.rounds(lab)))
                     for key, value in some.items()}
        assert not wrong, "(file, case): (lost, expected)"

    def test_every_element_is_lost_by_a_mistake(self, lab):
        """Nothing in the grading that no mistake shows."""
        assert set().union(*(case[3] for case in web_programs.cases(lab))) == MEASURED - RAW


# ---------------------------------------------------------------------------
# the machine site
# ---------------------------------------------------------------------------


class TestSite:
    def _www(self, plan, method, path, headers=None, body=b''):
        request = webprog_probe.Request()
        request.method, request.target, request.version = method, path, 'HTTP/1.1'
        request.headers, request.body = [['Host', 'x'], *([k, v] for k, v in (headers or {}).items())], body
        return webprog_probe.Www(plan).handle(request)

    def test_the_trail(self, plan):
        """Each refusal says what is missing; the two words are at the end of the two last steps, and nowhere else."""
        trail, json_type = plan['trail'], {'Content-Type': 'application/json'}
        steps = [self._www(plan, 'GET', trail['start']), self._www(plan, 'GET', trail['door']),
                 self._www(plan, 'POST', trail['door']), self._www(plan, 'POST', trail['door'], json_type, b'[]'),
                 self._www(plan, 'GET', trail['room'], {'Accept': '*/*'})]
        assert [step[0] for step in steps] == [302, 405, 415, 415, 406]
        assert steps[0][1]['Location'] == trail['door'] and steps[1][1]['Allow'] == 'POST'
        assert not [word for word in trail['words'] if word in repr(steps)]
        opened = self._www(plan, 'POST', trail['door'], json_type, b'{}')
        assert opened[0] == 201 and opened[1][trail['header']] == trail['words'][0]
        found = self._www(plan, 'GET', opened[1]['Location'], {'Accept': f"{trail['type']}, */*;q=0.1"})
        assert found[0] == 200 and trail['words'][1].encode() in found[2]

    def test_the_words_are_nowhere_on_the_machine_of_the_students(self, lab, plan):
        texts = [webprog.try_server_script(), webprog.wanted_list(plan), webprog.source('webprog_server.py'),
                 *(lab.fill(plan, text) for text in (*lab.SKELETONS.values(), lab.PAGE, lab.EXAMPLE))]
        assert not [word for word in plan['trail']['words'] for text in texts if word in text]

    @needs_tools
    def test_the_sites_and_the_scenes(self, lab, plan, tmp_path):
        """``site`` as it runs in the lab: the clients of the students against ``news`` and ``depot``, the first page,
        ``try-server``, and a name that is not there."""
        web_programs.write_files(lab, plan, tmp_path)
        judge, ports = webprog_probe.Judge(plan, tmp_path), [netprog_probe.free_port() for _ in range(2)]
        threading.Thread(target=webprog_probe.site, args=(plan, *ports, str(tmp_path / 'state')), daemon=True).start()
        domain, target = plan['domain'], netprog_probe.Target('127.0.0.1', ports[0])
        for _ in range(100):
            if netprog_probe.listening(ports[0]):
                break
            time.sleep(0.05)

        def ask(name, path, method='GET', headers=None, body=None):
            return webprog_probe.Caller(target).ask(method, path, {'Host': f'{name}.{domain}', **(headers or {})}, body)

        assert ask('www', '/').status == 200 and ask('blog', '/').status == 421
        name = plan['theme']['name']
        assert len(json.loads(ask('api', f'/{name}').body)) == 7
        assert ask('api', f"/{name}?state=none").text.strip() == '[]'
        assert ask('news', '/report').get('ETag') and ask('news', '/records/gone').status == 404
        first = [ask('news', '/records').status for _ in range(3)]
        assert first == [200, 200, 200]
        link = re.search(r'<([^>]*)>; rel="next"', ask('news', '/records').get('Link'))[1]
        assert [ask('news', link).status for _ in range(2)] == [429, 200]
        assert ask('news', '/orders', 'POST', {'Content-Type': 'application/json'},
                   json.dumps({'item': plan['harvest']['items'][0]})).status is None        # the answer is lost
        script = webprog.try_server_script('127.0.0.1').replace(f':{webprog.CONTROL_PORT}/', f':{ports[1]}/')

        def try_server(kind, port):
            return subprocess.run(['sh', '-c', script, 'try-server', kind, str(port)], capture_output=True, text=True,
                                  timeout=60)

        nobody = try_server('members', netprog_probe.free_port()).stdout
        assert nobody.startswith('nothing listens on port') and nobody.count('\n') == 1
        with judge.server('members.py') as (_program, port):
            run = try_server('members', port)
        assert run.returncode == 0 and run.stdout.count('\n-- ') == 3
        assert re.search(r'POST /login\n(?: {6}.*\n)+ {3}\w+: -> 303 See Other\n {6}Location: /me', run.stdout)

    def test_a_long_page_is_told_by_its_beginning_and_its_end(self):
        assert webprog_probe._shown_body('  short\n') == "\n      'short'" and webprog_probe._shown_body(' \n') == ''
        told = webprog_probe._shown_body('BEGIN' + 'x' * 5000 + 'END')
        assert 'BEGIN' in told and told.endswith("END'") and len(told) < 320

    def test_every_kind_tells_its_scenes(self):
        assert all(play.__doc__ for plays in webprog_probe.SCENES.values() for play in plays)
