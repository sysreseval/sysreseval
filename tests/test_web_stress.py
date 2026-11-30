"""``scripts/web-stress.py`` (the load generator of the web front-end) and ``scripts/web-fake-pool.py``
(a portal + fake agents on the mock sre): the pure helpers, an end-to-end run of the generator on
the in-process harness of ``test_web_portal.py`` in proxy mode, and the fake pool launched for real
with the generator as its command."""
import asyncio
import csv
import importlib.util
import json
import os
import random
import re
import socket
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

pytest.importorskip('aiohttp')

from test_web_portal import Harness, run   # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
STRESS = ROOT / 'scripts' / 'web-stress.py'
FAKE_POOL = ROOT / 'scripts' / 'web-fake-pool.py'

# proxy mode with the production role header (web_over replaces the whole auth dict)
STRESS_OVER = {'auth': {'mode': 'proxy', 'proxy': {'instructor_header': 'X-Remote-Gid', 'instructor_values': ['2000'],
                                                   'header_group': 'X-Remote-Group'}},
               'trusted_proxies': ['127.0.0.1', '::1'],
               'limits': {'start_interval': 0, 'eval_interval': 0}}


def load_script(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module            # the dataclasses of the script resolve their annotations there
    spec.loader.exec_module(module)
    return module


stress = load_script(STRESS, 'web_stress')


#: Where the fake pool of the tests listens: below the ephemeral ports of Linux (32768) and macOS (49152).
PORT_RANGE = (20000, 32000)


def free_port_run(count: int) -> int:
    """The first of *count* consecutive loopback ports that can all be bound, drawn below the
    ephemeral ports: the fake pool gives the ports after the portal's to its agents, and on Linux
    an ephemeral port may be the one of a client connection, open or closed in the last minute
    (TIME_WAIT), which no server can bind (``bind(0)`` hands out odd ports there and ``connect()``
    even ones: the first agent of a portal on a ``bind(0)`` port was the one exposed)."""
    for _ in range(100):
        first = random.randrange(PORT_RANGE[0], PORT_RANGE[1] - count)
        held = []
        try:
            for port in range(first, first + count):
                s = socket.socket()
                held.append(s)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)      # as asyncio binds its servers
                s.bind(('127.0.0.1', port))
        except OSError:
            continue
        else:
            return first
        finally:
            for s in held:
                s.close()
    raise RuntimeError(f"no run of {count} free ports in {PORT_RANGE}")


# ---------------------------------------------------------------------------------------------
# pure helpers
# ---------------------------------------------------------------------------------------------

class TestHelpers:
    def test_percentile(self):
        assert stress.percentile([], 50) == 0.0
        assert stress.percentile([3.0], 95) == 3.0
        values = [float(i) for i in range(1, 101)]
        assert stress.percentile(values, 50) == 50.0
        assert stress.percentile(values, 95) == 95.0
        assert stress.percentile(values, 100) == 100.0

    def test_status_ok(self):
        assert stress.status_ok('200') and stress.status_ok('204') and stress.status_ok('ok')
        assert stress.status_ok('created') and stress.status_ok('ws:1000') and stress.status_ok('ws:1001')
        assert not stress.status_ok('503') and not stress.status_ok('error') and not stress.status_ok('ws:4502')
        assert not stress.status_ok('ws:None') and not stress.status_ok('timeout')

    def test_phase_stats(self):
        s = [stress.Sample(0, 'a', 'start', 'created', 2.0), stress.Sample(1, 'b', 'start', '503', 0.1),
             stress.Sample(2, 'a', 'page', '200', 0.01), stress.Sample(3, 'b', 'start', 'created', 4.0)]
        stats = stress.phase_stats(s)
        assert list(stats) == ['page', 'start']           # PHASE_ORDER
        start = stats['start']
        assert (start.count, start.ok, start.errors) == (3, 2, 1)
        assert start.by_status == {'created': 2, '503': 1}
        assert start.max == 4.0 and start.p50 == 2.0

    def test_pool_flips_and_hosts(self):
        rows = lambda a, b: [{'name': 'h1', 'reachable': a}, {'name': 'h2', 'reachable': b}]   # noqa: E731
        samples = [stress.PoolSample(0, rows(True, True)), stress.PoolSample(5, rows(False, True)),
                   stress.PoolSample(10, rows(True, True)), stress.PoolSample(15, rows(True, False))]
        assert stress.pool_flips(samples) == {'h1': 2, 'h2': 1}
        assert stress.pool_flips([]) == {}
        students = [stress.StudentResult('a', host='h1'), stress.StudentResult('b', host='h1'),
                    stress.StudentResult('c', host='h2'), stress.StudentResult('d')]
        assert stress.host_distribution(students) == {'h1': 2, 'h2': 1}

    def test_retry_delay(self):
        opts = stress.Options(portal='http://x', start_retries=2)
        assert stress.retry_delay('start', '503', 10, 1, opts) == 11          # the pool's retry_after
        assert stress.retry_delay('start', '503', 60, 1, opts) == 61
        assert stress.retry_delay('start', '503', 60, 2, opts) is None       # attempts exhausted
        assert stress.retry_delay('start', '429', 7, 1, opts) == 8
        # the host itself had no room: the result line says when to try again, as the page does
        assert stress.retry_delay('start', 'full', 30, 1, opts) == 31
        assert stress.retry_delay('start', 'full', 30, 2, opts) is None      # attempts exhausted
        assert stress.retry_delay('start', '502', None, 1, opts) == 5.0
        assert stress.retry_delay('start', 'error', None, 3, opts) is None
        assert stress.retry_delay('start', '404', None, 1, opts) is None
        assert stress.retry_delay('eval', '429', 3, 1, opts) == 4
        assert stress.retry_delay('eval', '409', None, 2, opts) == 5.0
        assert stress.retry_delay('eval', '409', None, 3, opts) is None
        assert stress.retry_delay('answers', '500', None, 1, opts) is None

    def test_login_and_headers(self):
        assert stress.login_of('stress', 7) == 'stress007'
        opts = stress.Options(portal='http://x/')
        assert opts.portal == 'http://x'
        headers = stress.identity_headers(opts, 'stress007')
        assert headers['X-Remote-User'] == 'stress007' and headers['X-Remote-Group'] == 'stress'
        assert 'X-Remote-Gid' not in headers and headers['X-Remote-Email'] == 'stress007@stress.invalid'
        teacher = stress.identity_headers(opts, 'stress-instructor', instructor=True)
        assert teacher['X-Remote-Gid'] == '2000' and 'X-Remote-Group' not in teacher
        with pytest.raises(ValueError):
            stress.Options(portal='http://x', login_prefix='bad prefix')

    def test_pick_terminal_device(self):
        project = {'terminal_devices': [{'name': 'lan', 'kind': 'switch', 'allow_connection': True},
                                        {'name': 'm2', 'kind': 'machine', 'allow_connection': False},
                                        {'name': 'm1', 'kind': 'machine', 'allow_connection': True}]}
        assert stress.pick_terminal_device(project) == 'm1'          # machines before switches
        project['terminal_devices'][2]['allow_connection'] = False
        assert stress.pick_terminal_device(project) == 'lan'
        assert stress.pick_terminal_device({'terminal_devices': []}) is None
        assert stress.pick_terminal_device({}) is None

    def test_answers_payload(self):
        project = {'questions': [
            {'question_hash': 'a' * 32, 'question_type': 1},
            {'question_hash': 'd' * 32, 'question_type': 0},            # display only: no answer
            {'question_hash': 'b' * 32, 'question_type': 2, 'chunks': [
                {'type': 'text', 'html': 'x'},
                {'type': 'field', 'name': 'ip', 'kind': 'line', 'regex': r'[0-9.]+'},
                {'type': 'field', 'name': 'ok', 'kind': 'checkbox'},
                {'type': 'field', 'name': 'mode', 'kind': 'select', 'options': ['easy', 'hard']},
                {'type': 'field', 'name': 'free', 'kind': 'multiline', 'default': 'given'},
                {'type': 'field', 'name': 'go', 'kind': 'submit'}]},
            {'question_type': 1}]
        }
        answers = stress.answers_payload(project, 'stress001', 2)
        assert answers == {'a' * 32: 'answer 2 by stress001',
                           'b' * 32: {'ip': '1', 'ok': True, 'mode': 'easy', 'free': 'given'}}

    def test_report_summary_and_json(self):
        samples = [stress.Sample(0, 'stress001', 'start', 'created', 2.0, 'h1'),
                   stress.Sample(1, 'stress002', 'start', '503', 0.1, 'no host'),
                   stress.Sample(2, 'stress001', 'eval', '200', 1.0), stress.Sample(3, 'stress001', 'me', '200', 0.01)]
        stats = stress.phase_stats(samples)
        probe = stats.pop('me')
        students = [stress.StudentResult('stress001', host='h1', rln='x', completed=True,
                                         checks={'terminal_echo': True}, start_seconds=2.0, start_attempts=1),
                    stress.StudentResult('stress002', failure='start: 503 no host', checks={'lab_listed': True,
                                                                                            'project_listed': False})]
        pool = [stress.PoolSample(0, [{'name': 'h1', 'reachable': True, 'projects': 3, 'load1': 1.5}]),
                stress.PoolSample(5, [{'name': 'h1', 'reachable': False, 'projects': 0, 'load1': None}])]
        report = stress.Report(options={'users': 2, 'lab': 'l', 'ramp': 0, 'hold': 1}, started_at='t', duration=9.5,
                               students=students, phases=stats, pool=pool, pool_flips=stress.pool_flips(pool),
                               hosts={'h1': 1}, probe=probe, instructor={'role_ok': True, 'watch_rows_max': 1,
                                                                          'watch_stress_max': 1, 'errors': 0})
        text = report.summary()
        assert 'students: 1/2 completed, 1 fully ok; failures: start: 503 no host (1)' in text
        assert 'checks failed: project_listed 1' in text
        assert 'start ' in text and 'created=1 503=1' in text
        assert 'hosts: h1=1' in text and 'reachable flips h1×1' in text and 'probe GET /api/me' in text
        assert 'instructor: role ok' in text
        assert report.exit_code == 1
        data = json.loads(json.dumps(report.to_json()))
        assert data['completed'] == 1 and data['ok'] == 1 and data['phases']['start']['by_status'] == {'created': 1,
                                                                                                        '503': 1}
        assert data['students'][1]['failure'] == 'start: 503 no host' and data['pool_flips'] == {'h1': 1}
        students[1].completed, students[1].checks['project_listed'] = True, True
        assert report.exit_code == 0


# ---------------------------------------------------------------------------------------------
# the generator on the in-process harness (a real agent on the fake sre, a real portal)
# ---------------------------------------------------------------------------------------------

def options(h: Harness, tmp_path, **over) -> 'stress.Options':
    base = dict(portal=str(h.client.make_url('')), users=4, ramp=0.0, hold=1.0, browse=0.2, type_pause=0.1,
                answers=1, evals=1, terminal=True, timeout=30.0, events=str(tmp_path / 'events.csv'))
    base.update(over)
    return stress.Options(**base)


class TestEndToEnd:
    def test_four_students(self, tmp_path):
        async def scenario():
            async with Harness(tmp_path, web_over=STRESS_OVER, host_over={'max_projects': 10},
                               agent_over={'max_concurrent_starts': 4}) as h:
                report = await stress.run(options(h, tmp_path, instructor=True, probe=True, watch_interval=0.3,
                                                  admin_token=h.portal.cfg.admin.token or ''))
                assert [s.login for s in report.students] == ['stress001', 'stress002', 'stress003', 'stress004']
                for s in report.students:
                    assert s.completed and not s.failure, s
                    assert s.host == 'a01' and s.rln.endswith('@@@' + s.login)
                    assert all(s.checks.values()), s.checks
                    assert set(s.checks) == {'identity_ok', 'lab_listed', 'own_projects_only', 'project_listed',
                                             'terminal_echo', 'eval_grades', 'events_stayed_open',
                                             'no_unexpected_removed', 'stopped'}
                    assert s.start_attempts == 1 and s.events_received.get('answers', 0) >= 0
                assert report.exit_code == 0
                assert report.phases['start'].by_status == {'created': 4}
                assert report.phases['eval'].by_status == {'200': 4}
                assert report.phases['answers'].by_status == {'200': 4}
                assert report.phases['stop'].by_status == {'200': 4}
                assert report.phases['terminal_cmd'].count == 4 * len(stress.DEFAULT_COMMANDS)
                assert report.hosts == {'a01': 4}
                assert report.probe is not None and report.probe.count >= 1 and 'me' not in report.phases
                assert report.instructor['role_ok'] and report.instructor['watch_stress_max'] >= 1
                assert report.instructor['errors'] == 0
                assert report.phases['watch'].by_status.get('200', 0) >= 1
                # no admin token in the harness: the pool sampler ran only if one was configured
                assert report.pool == [] or all(r['reachable'] for p in report.pool for r in p.rows)
                # nothing left on the pool, the report serialises
                resp = await h.client.get('/api/projects', headers={'X-Remote-User': 'stress001'})
                assert await resp.json() == []
                json.dumps(report.to_json())
                text = report.summary()
                assert 'students: 4/4 completed, 4 fully ok' in text and 'checks failed: none' in text
            with open(tmp_path / 'events.csv', newline='') as f:
                rows = list(csv.DictReader(f))
            starts = [r for r in rows if r['phase'] == 'start']
            assert sorted(r['login'] for r in starts) == ['stress001', 'stress002', 'stress003', 'stress004']
            assert all(r['status'] == 'created' and r['detail'] == 'a01' for r in starts)
        run(scenario())

    def test_keep_then_cleanup(self, tmp_path):
        async def scenario():
            async with Harness(tmp_path, web_over=STRESS_OVER, host_over={'max_projects': 10}) as h:
                report = await stress.run(options(h, tmp_path, users=2, keep=True, terminal=False, answers=0, evals=0))
                assert report.exit_code == 0 and all(s.completed for s in report.students)
                assert all('stopped' not in s.checks for s in report.students)
                instructor = {'X-Remote-User': 'stress-instructor', 'X-Remote-Gid': '2000'}
                rows = await (await h.client.get('/api/watch', headers=instructor)).json()
                assert sorted(r['owner'] for r in rows) == ['stress001', 'stress002']
                assert await stress.cleanup(options(h, tmp_path)) == 0
                assert await (await h.client.get('/api/watch', headers=instructor)).json() == []
        run(scenario())

    def test_untrusted_peer_is_a_setup_error(self, tmp_path):
        async def scenario():
            async with Harness(tmp_path) as h:          # anonymous mode: the headers mean nothing
                with pytest.raises(stress.SetupError):
                    await stress.run(options(h, tmp_path, users=1))
        run(scenario())


# ---------------------------------------------------------------------------------------------
# the fake pool, launched for real
# ---------------------------------------------------------------------------------------------

class TestFakePool:
    def test_two_hosts_and_the_generator(self, tmp_path):
        workdir = tmp_path / 'pool'
        port = free_port_run(3)            # the portal, then its two agents
        report_file = workdir / 'report.json'
        command = ['sh', '-c', f'"$0" "{STRESS}" --portal "$SRE_STRESS_PORTAL" --admin-token "$SRE_STRESS_ADMIN_TOKEN" '
                               f'--users 4 --hold 1 --browse 0.2 --type-pause 0.1 --report "$SRE_STRESS_WORKDIR/report.json"',
                   sys.executable]
        completed = subprocess.run([sys.executable, str(FAKE_POOL), '--hosts', '2', '--max-projects', '3',
                                    '--listen', f'127.0.0.1:{port}', '--start-delay', '0', '--start-interval', '0',
                                    '--eval-interval', '0', '--poll-interval', '0.5', '--workdir', str(workdir),
                                    '--keep-workdir', '--'] + command,
                                   capture_output=True, text=True, timeout=180, env={**os.environ, 'PYTHONPATH': ''})
        assert completed.returncode == 0, completed.stdout + completed.stderr
        assert f'portal=http://127.0.0.1:{port}' in completed.stdout
        assert 'students: 4/4 completed, 4 fully ok' in completed.stdout
        report = json.loads(report_file.read_text())
        assert report['ok'] == 4 and set(report['hosts']) <= {'fake01', 'fake02'} and sum(report['hosts'].values()) == 4
        assert report['hosts'] == {'fake01': 2, 'fake02': 2}       # the least loaded host each time
        assert report['pool'] and all(r['reachable'] for p in report['pool'] for r in p['rows'])
        assert (workdir / 'web.toml').is_file() and (workdir / 'fake01' / 'agent.toml').is_file()
        access = (workdir / 'access.log').read_text()
        assert access.count('event=start') == 4 and 'result=created' in access
        assert (workdir / 'fake01' / 'sre.log').is_file() and (workdir / 'portal.log').is_file()
        # the daemons are gone
        for host in ('fake01', 'fake02'):
            assert 'listening on' in (workdir / host / 'agent.log').read_text()
        assert not (workdir / 'fake01' / 'pub' / 'projects').is_dir() or \
            not any((workdir / 'fake01' / 'pub' / 'projects').iterdir())

    def test_usage_and_capacity(self, tmp_path):
        """``--usage --capacity resources``: every fake host has a fake Docker daemon whose
        projects use memory and processor time (``MOCK_USAGE``), measured by its agent; the
        portal counts the hosts by that load and knows the weight the labs declare
        (``MOCK_LAB_WEIGHTS``).  The directories of the fake daemons are gone at the end."""
        workdir = tmp_path / 'pool'
        port = free_port_run(2)            # the portal, then its agent
        probe = tmp_path / 'probe.py'
        probe.write_text(textwrap.dedent('''\
            import json, os, sys, time, urllib.request
            portal, token = os.environ['SRE_STRESS_PORTAL'], os.environ['SRE_STRESS_ADMIN_TOKEN']

            def call(method, path, user=None, body=None):
                headers = {'Content-Type': 'application/json'}
                headers.update({'X-Remote-User': user, 'X-Requested-With': 'sre-web'} if user
                               else {'Authorization': 'Bearer ' + token})
                data = json.dumps(body).encode() if body is not None else None
                request = urllib.request.Request(portal + path, data=data, method=method, headers=headers)
                with urllib.request.urlopen(request, timeout=60) as resp:
                    return resp.read().decode()

            labs = json.loads(call('GET', '/api/labs', user='alice'))
            before = json.loads(call('GET', '/api/pool'))[0]
            result = json.loads(call('POST', '/api/projects', user='alice', body={'lab': 'sre/dhcp.py'}).splitlines()[-1])
            row = {}
            for _ in range(100):           # the agent measures every 2 s
                row = json.loads(call('GET', '/api/pool'))[0]
                if row['mem_available_mb'] < before['mem_available_mb'] and row['projects'] == 1:
                    break
                time.sleep(0.2)
            json.dump({'weights': {e['name']: e.get('weight') for e in labs if e['kind'] == 'lab'},
                       'before': before, 'result': result, 'row': row,
                       'status': json.loads(call('GET', '/api/pool/status')),
                       'costs': json.loads(call('GET', '/api/pool/costs'))},
                      open(os.path.join(os.environ['SRE_STRESS_WORKDIR'], 'probe.json'), 'w'))
            '''))
        env = {**os.environ, 'PYTHONPATH': '', 'MOCK_USAGE': json.dumps({'sre/dhcp.py': [15, 300, 0.1]}),
               'MOCK_LAB_WEIGHTS': json.dumps({'sre/dhcp.py': 15})}
        completed = subprocess.run([sys.executable, str(FAKE_POOL), '--hosts', '1', '--usage', '--capacity', 'resources',
                                    '--host-memory-mb', '8000', '--listen', f'127.0.0.1:{port}', '--start-delay', '0',
                                    '--start-interval', '0', '--poll-interval', '0.5', '--workdir', str(workdir),
                                    '--keep-workdir', '--', sys.executable, str(probe)],
                                   capture_output=True, text=True, timeout=180, env=env)
        assert completed.returncode == 0, completed.stdout + completed.stderr
        seen = json.loads((workdir / 'probe.json').read_text())
        assert seen['weights']['sre/dhcp.py'] == 15 and seen['result']['status'] == 'created'
        # the fake host: 8000 MiB, 1500 used by nothing, then the 300 MiB of the project
        assert (seen['before']['mem_total_mb'], seen['before']['mem_available_mb']) == (8000, 6500)
        assert seen['row']['mem_available_mb'] == 6200 and seen['row']['cpus'] == os.cpu_count()
        assert seen['row']['cpu_capacity'] == round(os.cpu_count() * 0.7, 2)
        # the lab as it declares itself (15 x 0.001 core), or the 0.1 core its fake containers
        # burn once the agent has measured the host twice
        assert 0.01 <= seen['row']['cpu_used'] <= 0.11
        assert seen['status']['capacity'] == 'resources'
        assert seen['costs']['labs'] == [{'lab': 'sre/dhcp.py', 'title': {'en': 'DHCP lab', 'fr': 'TP DHCP'},
                                          'weight': 15.0, 'containers': None, 'mem_mb': 75.0, 'cpu': 0.015,
                                          'samples': 0, 'source': 'declared'}]
        agent_toml = (workdir / 'fake01' / 'agent.toml').read_text()
        assert '[usage]' in agent_toml and 'capacity = "resources"' in (workdir / 'web.toml').read_text()
        docker_dir = re.search(r'docker_socket = "(.+)/docker\.sock"', agent_toml).group(1)
        assert docker_dir.startswith('/tmp/sre-fd-') and not os.path.exists(docker_dir)
        assert (workdir / 'fake01' / 'docker.log').is_file()

    def test_under_a_sub_path(self, tmp_path):
        """``--base-path``: the portal run for real (``python -m sreweb.portal``) with a
        ``base_path``, the generator doing under it what the browser does (the pages, the start,
        the sockets, a terminal, the evaluations, the stop)."""
        workdir = tmp_path / 'pool'
        port = free_port_run(2)            # the portal, then its agent
        command = ['sh', '-c', f'"$0" "{STRESS}" --portal "$SRE_STRESS_PORTAL" --admin-token "$SRE_STRESS_ADMIN_TOKEN" '
                               '--users 2 --hold 1 --browse 0.2 --type-pause 0.1', sys.executable]
        completed = subprocess.run([sys.executable, str(FAKE_POOL), '--hosts', '1', '--max-projects', '3',
                                    '--listen', f'127.0.0.1:{port}', '--base-path', '/my-sre-server/',
                                    '--start-delay', '0', '--start-interval', '0', '--eval-interval', '0',
                                    '--poll-interval', '0.5', '--workdir', str(workdir), '--keep-workdir', '--'] + command,
                                   capture_output=True, text=True, timeout=180, env={**os.environ, 'PYTHONPATH': ''})
        assert completed.returncode == 0, completed.stdout + completed.stderr
        assert f'portal=http://127.0.0.1:{port}/my-sre-server ' in completed.stdout
        assert 'students: 2/2 completed, 2 fully ok' in completed.stdout
        assert 'base_path = "/my-sre-server"\n' in (workdir / 'web.toml').read_text()
        access = (workdir / 'access.log').read_text()
        assert access.count('event=start') == 2 and 'result=created' in access and 'my-sre-server' not in access

    def test_a_dead_agent_says_why(self, tmp_path):
        """The port of the first agent is taken: the failure carries the end of that agent's log
        (asserted on the words of asyncio: the errno text follows the locale of the host)."""
        workdir = (tmp_path / 'pool').resolve()
        port = free_port_run(3)
        with socket.socket() as taken:
            taken.bind(('127.0.0.1', port + 1))
            taken.listen(1)
            completed = subprocess.run([sys.executable, str(FAKE_POOL), '--hosts', '2', '--listen', f'127.0.0.1:{port}',
                                        '--start-delay', '0', '--workdir', str(workdir), '--', 'true'],
                                       capture_output=True, text=True, timeout=120, env={**os.environ, 'PYTHONPATH': ''})
        assert completed.returncode == 1, completed.stdout + completed.stderr
        assert 'portal=' not in completed.stdout
        assert 'fake01 exited with status 1' in completed.stderr and f'logs kept in {workdir}' in completed.stderr
        assert f"the end of {workdir / 'fake01' / 'agent.log'}" in completed.stderr
        assert 'error while attempting to bind' in completed.stderr
        assert (workdir / 'fake01' / 'agent.log').is_file()       # kept without --keep-workdir
