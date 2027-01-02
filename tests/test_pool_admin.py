"""The administration of the pool: the admin API of the portal (token, loopback, membership kept
in the state file across restarts) and the ``sre-web-tool`` command line on top of it."""
import asyncio
import json
import logging
import os
import re
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest

pytest.importorskip('aiohttp')
pytest.importorskip('aiohttp_jinja2')

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import shipped_examples   # noqa: E402  (the example files)
import test_web_portal as P   # noqa: E402  (the Harness: a real agent on the fake sre, a portal in front)

from sreweb.portal.accesslog import parse_line   # noqa: E402
from sreweb.identity import Identity   # noqa: E402
from sreweb.portal.costs import Usage   # noqa: E402
from sreweb.portal.grouppriority import parse_group_priority   # noqa: E402
from sreweb.portal.pool import PoolError   # noqa: E402

SRC = Path(__file__).resolve().parent.parent / 'src'
ADMIN = 'a' * 32
TOKEN = P.TOKEN
CSRF = P.CSRF
QUIET_POOL = {'poll_interval': 0.1, 'min_hosts_up': 0, 'spare_projects': 0}   # no automatic wake


def auth(token):
    return {'Authorization': f'Bearer {token}'}


def run(coro):
    return asyncio.run(coro)


async def pool_row(h, predicate, name='a01', timeout=10.0) -> dict:
    """The row of host *name* in ``GET /api/pool``, read until *predicate* holds."""
    async with asyncio.timeout(timeout):
        while True:
            rows = await (await h.client.get('/api/pool', headers=auth(ADMIN))).json()
            row = next(r for r in rows if r['name'] == name)
            if predicate(row):
                return row
            await asyncio.sleep(0.05)


async def reservations_consumed(h, name='a01', timeout=10.0):
    """Waits until a status asked after the end of the last start has consumed its reservation:
    until then the project counts twice (the agent lists it, the reservation holds), in the
    number of projects, in the load and in the spare capacity of host *name*."""
    async with asyncio.timeout(timeout):
        while h.portal.pool._reservations[name]:
            await asyncio.sleep(0.02)


class TestATokenThatIsNoText:
    """The administration token as a client may send it: with bytes that are no UTF-8 it is a
    wrong token, answered as one (the comparison raised: an error 500 and a traceback in the
    log for each such request, sent by anybody who reaches the portal)."""

    PATHS = ('/api/pool', '/api/pool/status', '/api/pool/costs', '/api/pool/group-priorities')

    @staticmethod
    async def ask(h, token=None, path='/api/pool'):
        head = f'GET {path} HTTP/1.1\nHost: site'.encode()
        if token is not None:
            head += b'\nAuthorization: Bearer ' + token
        status, headers, answer = await P.by_hand(h, head)
        return status, headers.get('content-type'), answer

    def test_it_is_a_wrong_token(self, tmp_path, caplog):
        async def go():
            async with P.Harness(tmp_path, web_over={'admin': {'token': ADMIN}, 'pool': QUIET_POOL}) as h:
                admin = ADMIN.encode()
                for path in self.PATHS:
                    wrong = await self.ask(h, b'x' * 32, path)
                    assert wrong[0] == 401 and json.loads(wrong[2])['error'] == 'bad administration token', path
                    assert (await self.ask(h, None, path))[0] == 401
                    for token in (b'\xff\xfe', admin + b'\xff', admin[:-1] + b'\xe9', admin[:-1] + 'é'.encode(),
                                  'é'.encode() * 16, b'\xc3', b'\xff' * 32):
                        assert await self.ask(h, token, path) == wrong, (path, token)
                    assert (await self.ask(h, admin, path))[0] == 200, path

        with caplog.at_level(logging.WARNING):
            run(go())
        assert [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR] == []

    def test_a_token_with_accents_is_a_token_like_another(self, tmp_path):
        accented = 'clé-de-l’administration-' + 'é' * 16

        async def go():
            async with P.Harness(tmp_path, web_over={'admin': {'token': accented}, 'pool': QUIET_POOL}) as h:
                assert (await self.ask(h, accented.encode()))[0] == 200
                assert (await h.client.get('/api/pool', headers={'Authorization': 'Bearer ' + accented})).status == 200
                # the same text in another encoding, and one that differs by an accent: wrong tokens
                for token in (accented.replace('’', "'").encode('latin-1'), accented.replace('é', 'e').encode(),
                              accented.encode()[:-1], accented.encode() + b'\xa9'):
                    assert (await self.ask(h, token))[0] == 401, token
        run(go())


class TestAdminApi:
    def test_token_membership_and_persistence(self, tmp_path):
        state = tmp_path / 'state' / 'pool.json'
        over = {'admin': {'token': ADMIN, 'state_file': str(state)}, 'pool': QUIET_POOL,
                'limits': {'start_interval': 0}}

        async def go():
            async with P.Harness(tmp_path, web_over=over) as h:
                sent = []
                h.portal.manager.wol = lambda mac, broadcast: sent.append((mac, broadcast))
                # nobody: 401; a wrong token: 401
                assert (await h.client.get('/api/pool')).status == 401
                assert (await h.client.get('/api/pool', headers=auth('x' * 32))).status == 401
                rows = await (await h.client.get('/api/pool', headers=auth(ADMIN))).json()
                assert [(r['name'], r['state'], r['source']) for r in rows] == [('a01', 'up', 'config')]
                assert 'token' not in rows[0] and rows[0]['projects'] == 0 and rows[0]['max_projects'] == 3
                status = await (await h.client.get('/api/pool/status', headers=auth(ADMIN))).json()
                assert status['awake'] == 1 and status['spare_projects'] == 3 and status['waking'] == []
                # a student: the listing and the actions are for the instructors (TestInstructorPage) and the token
                await h.login()
                assert (await h.client.get('/api/pool')).status == 403
                assert (await h.client.post('/api/pool/hosts/a01/disable', headers=CSRF)).status == 403
                # add a host (down, wakeable), replace it, refuse a config name and a bad entry
                body = {'name': 'b02', 'url': 'http://127.0.0.1:9', 'token': TOKEN, 'max_projects': 2,
                        'mac': 'AA-BB-CC-DD-EE-FF', 'power': True}
                resp = await h.client.post('/api/pool/hosts', json=body, headers=auth(ADMIN))
                assert resp.status == 201, await resp.text()
                row = await resp.json()
                assert row['source'] == 'added' and row['can_wake'] is True and row['power'] is True
                assert (await h.client.post('/api/pool/hosts', json=body, headers=auth(ADMIN))).status == 201
                assert (await h.client.post('/api/pool/hosts', json={**body, 'name': 'a01'},
                                            headers=auth(ADMIN))).status == 409
                assert (await h.client.post('/api/pool/hosts', json={'name': 'x'}, headers=auth(ADMIN))).status == 400
                assert (await h.client.post('/api/pool/hosts', data='nope', headers=auth(ADMIN))).status == 400
                # the token of the example files is public: no host is added with it
                resp = await h.client.post('/api/pool/hosts', headers=auth(ADMIN),
                                           json={**body, 'name': 'c03', 'token': 'change-me-to-a-long-random-string'})
                assert resp.status == 400 and (await resp.json())['error'] == (
                    "host: the token of the host c03 is the value of the example file, which everybody can read: "
                    "put a random one, for instance the output of: openssl rand -hex 32")
                saved = json.loads(state.read_text())
                assert [a['name'] for a in saved['added']] == ['b02'] and saved['added'][0]['mac'] == 'aa:bb:cc:dd:ee:ff'
                assert oct(state.stat().st_mode & 0o777) == '0o600'
                await asyncio.sleep(0.3)
                rows = {r['name']: r for r in await (await h.client.get('/api/pool', headers=auth(ADMIN))).json()}
                assert rows['b02']['state'] == 'off' and rows['b02']['reachable'] is False
                # disabled: no placement; nothing else to wake automatically (min_hosts_up = 0)
                resp = await h.client.post('/api/pool/hosts/a01/disable', headers=auth(ADMIN))
                assert resp.status == 200 and (await resp.json())['state'] == 'disabled'
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers=CSRF)
                assert resp.status == 503 and 'no host' in (await resp.json())['error']
                # a wake by hand: the host is starting, a start says so
                resp = await h.client.post('/api/pool/hosts/b02/wake', headers=auth(ADMIN))
                assert resp.status == 200 and (await resp.json())['state'] == 'waking'
                assert sent == [('aa:bb:cc:dd:ee:ff', '255.255.255.255')]
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers=CSRF)
                assert resp.status == 503 and (await resp.json())['retry_after'] == 30
                assert 'starting' in (await resp.json())['error']
                resp = await h.client.post('/api/pool/hosts/a01/wake', headers=auth(ADMIN))
                assert resp.status == 409                                # no mac, no wake_command
                # enabled again: the start lands there; remove refused while it holds a project
                assert (await h.client.post('/api/pool/hosts/a01/enable', headers=auth(ADMIN))).status == 200
                result = await h.start()
                assert result['host'] == 'a01'
                resp = await h.client.delete('/api/pool/hosts/a01', headers=auth(ADMIN))
                assert resp.status == 409 and 'drain' in (await resp.json())['error']
                resp = await h.client.post('/api/pool/hosts/a01/poweroff', headers=auth(ADMIN))
                assert resp.status == 403                                # the agent does not allow it
                resp = await h.client.post('/api/pool/hosts/a01/drain', headers=auth(ADMIN))
                assert resp.status == 200 and (await resp.json())['state'] == 'draining'
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers=CSRF)
                assert resp.status == 503
                assert (await h.client.post('/api/pool/hosts/a01/dance', headers=auth(ADMIN))).status == 404
                assert (await h.client.delete('/api/pool/hosts/nope', headers=auth(ADMIN))).status == 404
                # forced removal of a config host, then enable brings it back from the configuration
                resp = await h.client.delete('/api/pool/hosts/a01?force=1', headers=auth(ADMIN))
                assert resp.status == 200
                assert [r['name'] for r in await (await h.client.get('/api/pool', headers=auth(ADMIN))).json()] == ['b02']
                assert json.loads(state.read_text())['removed'] == ['a01']
                resp = await h.client.post('/api/pool/hosts/a01/enable', headers=auth(ADMIN))
                assert resp.status == 200 and (await resp.json())['source'] == 'config'
                assert (await h.client.post('/api/pool/hosts/b02/disable', headers=auth(ADMIN))).status == 200
                saved = json.loads(state.read_text())
                assert saved['removed'] == [] and saved['disabled'] == ['b02']
                # the loopback rule of the token
                routes = h.portal.routes
                fake = types.SimpleNamespace(headers=auth(ADMIN), remote='10.0.0.5', method='GET', path='/api/pool')
                assert routes._is_admin(fake) is False
                routes.cfg.admin.listen_any = True
                assert routes._is_admin(fake) is True
            # a new portal on the same state file: the host added, the one disabled
            async with P.Harness(tmp_path / 'again', web_over=over) as h:
                rows = {r['name']: r for r in await (await h.client.get('/api/pool', headers=auth(ADMIN))).json()}
                assert rows['a01']['state'] == 'up' and rows['a01']['source'] == 'config'
                assert rows['b02']['source'] == 'added' and rows['b02']['state'] == 'disabled'
        run(go())

    def test_restart(self, tmp_path):
        """``restart``: the agent runs its command, the row shows the restart sent, a second one
        and an unreachable host are refused."""
        flag = tmp_path / 'restarted'
        over = {'admin': {'token': ADMIN}, 'pool': QUIET_POOL}

        async def go():
            async with P.Harness(tmp_path, web_over=over, hosts=2,
                                 agent_over={'restart_command': f'sh -c "touch {flag}"'}) as h:
                resp = await h.client.post('/api/pool/hosts/a01/restart', headers=auth(ADMIN))
                assert resp.status == 200, await resp.text()
                row = await resp.json()
                assert row['restart_sent'] is True and row['restart_allowed'] is True and row['state'] == 'up'
                resp = await h.client.post('/api/pool/hosts/a01/restart', headers=auth(ADMIN))
                assert resp.status == 409 and 'sent' in (await resp.json())['error']
                resp = await h.client.post('/api/pool/hosts/down/restart', headers=auth(ADMIN))
                assert resp.status == 409 and 'not reachable' in (await resp.json())['error']
                for _ in range(40):
                    if flag.exists():
                        break
                    await asyncio.sleep(0.1)
                assert flag.exists()
                # the agent of the tests never restarts: the flag stays until the portal's hold
                rows = {r['name']: r for r in await (await h.client.get('/api/pool', headers=auth(ADMIN))).json()}
                assert rows['a01']['restart_sent'] is True and rows['a01']['restarting'] is True
        run(go())

    def test_preload(self, tmp_path):
        """``preload``: the agent is asked and waits (the row says so at once), the policy gives it
        its turn, it pulls the images; an unreachable host is refused."""
        over = {'admin': {'token': ADMIN}, 'pool': QUIET_POOL}
        log = tmp_path / 'mock.log'
        mock_env = {'MOCK_PRELOAD_IMAGES': json.dumps(['debian:12', 'sysreseval/base:1.0']),
                    'MOCK_PRELOAD_DELAY': '0.6', 'MOCK_SRE_LOG': str(log)}

        async def go():
            async with P.Harness(tmp_path, web_over=over, hosts=2, mock_env=mock_env,
                                 agent_over={'preload': {'paths': [str(tmp_path)]}}) as h:
                assert (await pool_row(h, lambda r: r['reachable']))['preload'] == 'idle'
                await asyncio.sleep(0.4)
                assert not log.exists()                             # nobody asked: nothing is pulled
                resp = await h.client.post('/api/pool/hosts/a01/preload', headers=auth(ADMIN))
                assert resp.status == 200, await resp.text()
                assert (await resp.json())['preload'] == 'pending'
                row = await pool_row(h, lambda r: r['preload'] == 'running' and r['preload_current'] == 2)
                assert (row['preload_total'], row['preload_image'], row['state']) == (2, 'sysreseval/base:1.0', 'up')
                status = await (await h.client.get('/api/pool/status', headers=auth(ADMIN))).json()
                assert (status['max_preloads'], status['preloading'], status['preload_queued']) == (2, ['a01'], 0)
                # asked again meanwhile: the preload in progress goes on, alone
                resp = await h.client.post('/api/pool/hosts/a01/preload', headers=auth(ADMIN))
                assert resp.status == 200 and (await resp.json())['preload'] == 'running'
                row = await pool_row(h, lambda r: r['preload'] != 'running')
                assert (row['preload'], row['preload_current'], row['preload_error']) == ('done', 2, '')
                calls = [json.loads(line) for line in log.read_text().splitlines()]
                assert [c['argv'] for c in calls] == [['preload-images', '--progress', f'--min-free-space={10 << 30}', '--',
                                                      str(tmp_path)]]
                assert calls[0]['user_mode'] is False and calls[0]['env']['LOGNAME'] == 'root'
                resp = await h.client.post('/api/pool/hosts/down/preload', headers=auth(ADMIN))
                assert resp.status == 409 and 'not reachable' in (await resp.json())['error']
                assert (await h.client.post('/api/pool/hosts/nope/preload', headers=auth(ADMIN))).status == 404
        run(go())

    def test_prune_images(self, tmp_path, monkeypatch):
        """``prune-images``: the agent removes its old images at once (the row says so), with
        the privileged `sre preload-images --prune-only`; the row then tells what the run did.
        An unreachable host is refused, and so is a host that preloads."""
        from SRE import params
        labs = tmp_path / 'labs'
        labs.mkdir()
        monkeypatch.setattr(params, 'lab_dir', str(labs))
        monkeypatch.setattr(params, 'shipped_lab_dir', str(labs))
        over = {'admin': {'token': ADMIN}, 'pool': {**QUIET_POOL, 'max_preloads': 0}}
        log = tmp_path / 'mock.log'
        mock_env = {'MOCK_PRUNE_IMAGES': json.dumps(['old:1', '+used:2', '!held:3', 'older:4']),
                    'MOCK_PRUNE_DELAY': '0.5', 'MOCK_PRELOAD_DELAY': '30', 'MOCK_SRE_LOG': str(log)}

        async def go():
            async with P.Harness(tmp_path, web_over=over, hosts=2, mock_env=mock_env) as h:
                row = await pool_row(h, lambda r: r['reachable'])
                assert (row['prune'], row['prune_removed'], row['prune_freed_mb']) == ('idle', 0, 0)
                await asyncio.sleep(0.4)
                assert not log.exists()                             # nobody asked: nothing is removed
                resp = await h.client.post('/api/pool/hosts/a01/prune-images', headers=auth(ADMIN))
                assert resp.status == 200, await resp.text()
                assert (await resp.json())['prune'] == 'running'
                row = await pool_row(h, lambda r: r['prune'] == 'running' and r['prune_image'])
                assert row['prune_image'] in ('old:1', 'held:3', 'older:4') and row['state'] == 'up'
                status = await (await h.client.get('/api/pool/status', headers=auth(ADMIN))).json()
                assert (status['pruning'], status['prune_failed']) == (['a01'], 0)
                # asked again meanwhile: the removal in progress goes on, alone
                resp = await h.client.post('/api/pool/hosts/a01/prune-images', headers=auth(ADMIN))
                assert resp.status == 200 and (await resp.json())['prune'] == 'running'
                row = await pool_row(h, lambda r: r['prune'] != 'running')
                assert (row['prune'], row['prune_removed'], row['prune_not_removed'], row['prune_freed_mb'],
                        row['prune_image'], row['prune_error']) == ('done', 2, 1, 2048, '', '')
                calls = [json.loads(line) for line in log.read_text().splitlines()]
                assert [c['argv'] for c in calls] == [['preload-images', '--progress', '--prune-only', '--', str(labs)]]
                assert calls[0]['user_mode'] is False and calls[0]['env']['LOGNAME'] == 'root'
                resp = await h.client.post('/api/pool/hosts/down/prune-images', headers=auth(ADMIN))
                assert resp.status == 409 and 'not reachable' in (await resp.json())['error']
                assert (await h.client.post('/api/pool/hosts/nope/prune-images', headers=auth(ADMIN))).status == 404
                # a host that preloads refuses, and the portal says why
                agent = h.agent
                agent.preloader.request()
                assert agent.preloader.start()
                resp = await h.client.post('/api/pool/hosts/a01/prune-images', headers=auth(ADMIN))
                assert resp.status == 409
                assert (await resp.json())['error'] == 'a01 refused: the images are being preloaded'
                assert (await pool_row(h, lambda r: True))['prune'] == 'done'
        run(go())

    def test_preload_at_the_start_of_the_agents(self, tmp_path):
        """An agent with ``[preload] at_start`` asks when it starts: the portal gives it its turn
        without anybody asking; with ``max_preloads = 0`` it gives none, and refuses a request."""
        agent_over = {'preload': {'at_start': True, 'paths': [str(tmp_path)]}}
        failing = {'MOCK_PRELOAD_IMAGES': json.dumps(['debian:12', '!gone:1'])}

        async def go():
            async with P.Harness(tmp_path, web_over={'admin': {'token': ADMIN}, 'pool': QUIET_POOL},
                                 mock_env=failing, agent_over=agent_over) as h:
                row = await pool_row(h, lambda r: r['preload'] in ('done', 'failed'))
                assert row['preload'] == 'failed' and row['preload_error'] == '1 of 2 image(s) failed to pull: gone:1'
                status = await (await h.client.get('/api/pool/status', headers=auth(ADMIN))).json()
                assert status['preload_failed'] == 1 and status['preloading'] == []
            async with P.Harness(tmp_path / 'none', agent_over=agent_over,
                                 web_over={'admin': {'token': ADMIN}, 'pool': {**QUIET_POOL, 'max_preloads': 0}}) as h:
                assert (await pool_row(h, lambda r: r['reachable']))['preload'] == 'pending'
                await asyncio.sleep(0.5)
                assert (await pool_row(h, lambda r: True))['preload'] == 'pending'
                resp = await h.client.post('/api/pool/hosts/a01/preload', headers=auth(ADMIN))
                assert resp.status == 409 and 'max_preloads' in (await resp.json())['error']
        run(go())

    def test_no_token_configured(self, tmp_path):
        async def go():
            async with P.Harness(tmp_path, web_over={'pool': QUIET_POOL}) as h:
                assert (await h.client.get('/api/pool', headers=auth(ADMIN))).status == 401
                assert (await h.client.post('/api/pool/hosts/a01/disable', headers=auth(ADMIN))).status == 401
        run(go())

    def test_instructors_only_host(self, tmp_path):
        """`add --instructors-only`: the flag in the answer, in the state file, back after a restart."""
        state = tmp_path / 'state' / 'pool.json'
        over = {'admin': {'token': ADMIN, 'state_file': str(state)}, 'pool': QUIET_POOL}

        async def go():
            async with P.Harness(tmp_path, web_over=over) as h:
                body = {'name': 'c03', 'url': 'http://127.0.0.1:9', 'token': TOKEN, 'max_projects': 2,
                        'instructors_only': True}
                resp = await h.client.post('/api/pool/hosts', json=body, headers=auth(ADMIN))
                assert resp.status == 201, await resp.text()
                assert (await resp.json())['instructors_only'] is True
                resp = await h.client.post('/api/pool/hosts', json={**body, 'instructors_only': 'yes'},
                                           headers=auth(ADMIN))
                assert resp.status == 400 and 'instructors_only' in (await resp.json())['error']
                assert json.loads(state.read_text())['added'][0]['instructors_only'] is True
                rows = {r['name']: r for r in await (await h.client.get('/api/pool', headers=auth(ADMIN))).json()}
                assert rows['a01']['instructors_only'] is False
            async with P.Harness(tmp_path / 'again', web_over=over) as h:
                rows = {r['name']: r for r in await (await h.client.get('/api/pool', headers=auth(ADMIN))).json()}
                assert rows['c03']['instructors_only'] is True and rows['c03']['source'] == 'added'
        run(go())


class TestInstructorPage:
    def test_page_and_actions(self, tmp_path):
        """The Pool page: the listing and the actions of the route for an instructor's session
        (the CSRF header, no token; ``restart`` too, though the page offers no button for it),
        add / remove for the token only."""
        over = {**P.PROXY_OVER, 'admin': {'token': ADMIN}, 'pool': QUIET_POOL, 'limits': {'start_interval': 0}}

        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=over,
                                 agent_over={'restart_command': 'sh -c true'}) as h:
                sent = []
                h.portal.manager.wol = lambda mac, broadcast: sent.append((mac, broadcast))
                bob, prof = P.who('bob'), P.who('prof', groups=P.TEACHERS)
                body = {'name': 'b02', 'url': 'http://127.0.0.1:9', 'token': TOKEN, 'mac': 'aa:bb:cc:dd:ee:ff'}
                assert (await h.client.post('/api/pool/hosts', json=body, headers=auth(ADMIN))).status == 201
                # the page and the status: instructors only
                assert (await h.client.get('/pool', allow_redirects=False)).status == 302
                assert (await h.client.get('/pool', headers=bob)).status == 403
                page = await h.client.get('/pool', headers=prof)
                assert page.status == 200 and 'prof True' in await page.text()
                assert (await h.client.get('/api/pool/status', headers=bob)).status == 403
                status = await (await h.client.get('/api/pool/status', headers=prof)).json()
                assert status['awake'] == 1 and status['waking'] == []
                # the actions: a student 403, the CSRF header required, then the commands of the tool
                a01 = '/api/pool/hosts/a01/'
                assert (await h.client.post(a01 + 'disable', headers={**bob, **CSRF})).status == 403
                resp = await h.client.post(a01 + 'disable', headers=prof)
                assert resp.status == 403 and 'X-Requested-With' in (await resp.json())['error']
                resp = await h.client.post(a01 + 'disable', headers={**prof, **CSRF})
                assert resp.status == 200 and (await resp.json())['state'] == 'disabled'
                resp = await h.client.post(a01 + 'enable', headers={**prof, **CSRF})
                assert resp.status == 200 and (await resp.json())['state'] == 'up'
                resp = await h.client.post(a01 + 'drain', headers={**prof, **CSRF})
                assert resp.status == 200 and (await resp.json())['state'] == 'draining'
                row = await (await h.client.post(a01 + 'enable', headers={**prof, **CSRF})).json()
                assert row['state'] == 'up' and row['drain'] is False
                resp = await h.client.post('/api/pool/hosts/b02/wake', headers={**prof, **CSRF})
                assert resp.status == 200 and (await resp.json())['state'] == 'waking'
                assert sent == [('aa:bb:cc:dd:ee:ff', '255.255.255.255')]
                assert (await h.client.post(a01 + 'wake', headers={**prof, **CSRF})).status == 409      # no mac
                assert (await h.client.post(a01 + 'poweroff', headers={**prof, **CSRF})).status == 403  # the agent refuses
                # the preload of the Docker images (the Preload images button of the bar)
                assert (await h.client.post(a01 + 'preload', headers={**bob, **CSRF})).status == 403
                resp = await h.client.post(a01 + 'preload', headers={**prof, **CSRF})
                assert resp.status == 200 and (await resp.json())['preload'] == 'pending'
                resp = await h.client.post('/api/pool/hosts/b02/preload', headers={**prof, **CSRF})
                assert resp.status == 409 and 'not reachable' in (await resp.json())['error']
                # the removal of the old images (the Prune old images button of the bar): the same people
                assert (await h.client.post(a01 + 'prune-images', headers={**bob, **CSRF})).status == 403
                assert (await h.client.post(a01 + 'prune-images', headers=prof)).status == 403      # no CSRF header
                assert (await h.client.post(a01 + 'prune-images')).status in (302, 401, 403)
                resp = await h.client.post(a01 + 'prune-images', headers={**prof, **CSRF})
                assert resp.status == 200 and (await resp.json())['prune'] in ('running', 'done')
                resp = await h.client.post('/api/pool/hosts/b02/prune-images', headers={**prof, **CSRF})
                assert resp.status == 409 and 'not reachable' in (await resp.json())['error']
                resp = await h.client.post(a01 + 'restart', headers={**prof, **CSRF})
                assert resp.status == 200 and (await resp.json())['restart_sent'] is True
                assert (await h.client.post(a01 + 'restart', headers={**prof, **CSRF})).status == 409   # sent already
                assert (await h.client.post(a01 + 'dance', headers={**prof, **CSRF})).status == 404
                assert (await h.client.post('/api/pool/hosts/nope/enable', headers={**prof, **CSRF})).status == 404
                # add and remove stay with the token
                assert (await h.client.post('/api/pool/hosts', json=body, headers={**prof, **CSRF})).status == 401
                assert (await h.client.delete('/api/pool/hosts/b02', headers={**prof, **CSRF})).status == 401
        run(go())

    def test_local_drain(self, tmp_path):
        """A drain asked on the host itself (`sre set-drain` there, here its request file): the
        host drains, Enable cancels it on the agent, and the two actions of the bar let the host
        ask for one or not."""
        from SRE import local_drain
        over = {**P.PROXY_OVER, 'admin': {'token': ADMIN}, 'pool': QUIET_POOL}

        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=over,
                                 agent_over={'allow_local_drain': True}) as h:
                bob, prof = P.who('bob'), {**P.who('prof', groups=P.TEACHERS), **CSRF}
                request, boot = local_drain.request_path(str(h.pub)), local_drain.boot_id()
                a01 = '/api/pool/hosts/a01/'

                def ask():
                    local_drain.write_request(request, boot, now=1795104130.0)

                row = await pool_row(h, lambda row: row['local_drain_allowed'] is True)
                assert (row['state'], row['drain'], row['local_drain'], row['local_drain_default']) == \
                    ('up', False, False, True)
                ask()
                row = await pool_row(h, lambda row: row['local_drain'])
                assert (row['state'], row['drain'], row['local_drain_since']) == ('draining', True, 1795104130.0)
                assert h.portal.pool.runtime['a01'].drain is False
                # Enable cancels it: on the agent, the request is gone
                assert (await h.client.post(a01 + 'enable', headers={**bob, **CSRF})).status == 403
                row = await (await h.client.post(a01 + 'enable', headers=prof)).json()
                assert (row['state'], row['drain'], row['local_drain']) == ('up', False, False)
                assert not os.path.exists(request)
                await asyncio.sleep(0.3)                                    # a few polls: it does not come back
                assert (await pool_row(h, lambda row: True))['drain'] is False
                # both drains at once: Enable cancels both
                ask()
                await pool_row(h, lambda row: row['local_drain'])
                assert (await h.client.post(a01 + 'drain', headers=prof)).status == 200
                row = await (await h.client.post(a01 + 'enable', headers=prof)).json()
                assert row['drain'] is False and not os.path.exists(request)
                assert h.portal.pool.runtime['a01'].drain is False
                # forbidden from the page: a request is dropped by the agent, the host stays up
                assert (await h.client.post(a01 + 'forbid-local-drain', headers={**bob, **CSRF})).status == 403
                row = await (await h.client.post(a01 + 'forbid-local-drain', headers=prof)).json()
                assert (row['local_drain_allowed'], row['local_drain_default']) == (False, True)
                ask()
                row = await pool_row(h, lambda row: not os.path.exists(request))
                assert row['drain'] is False and row['state'] == 'up'
                # allowed again (the token of sre-web-tool); forbidding cancels the drain asked
                row = await (await h.client.post(a01 + 'allow-local-drain', headers=auth(ADMIN))).json()
                assert row['local_drain_allowed'] is True
                ask()
                await pool_row(h, lambda row: row['local_drain'])
                row = await (await h.client.post(a01 + 'forbid-local-drain', headers=prof)).json()
                assert (row['state'], row['drain'], row['local_drain_allowed']) == ('up', False, False)
                assert not os.path.exists(request)
                assert (await h.client.post('/api/pool/hosts/nope/allow-local-drain', headers=prof)).status == 404
        run(go())

    def test_drain_of_a_disabled_host(self, tmp_path):
        """A host the portal has disabled (a room of DISABLED_ROOMS) is never powered off, so a
        drain there never ends, unless its agent says ``allow_power_off_when_disabled``: the
        drain asked on the host (`sre set-drain`) and the portal's then both end with the power
        off, the real agent running its command."""
        from SRE import local_drain
        over = {**P.PROXY_OVER, 'admin': {'token': ADMIN}, 'pool': QUIET_POOL}
        prof = {**P.who('prof', groups=P.TEACHERS), **CSRF}
        a01 = '/api/pool/hosts/a01/'

        class Off:      # the power off command of the agent, never run for real
            returncode = 0

            async def wait(self):
                return 0

        async def scenario(directory, says: bool, local: bool) -> tuple:
            """One disabled host that drains: its row once the power off was sent (or after a
            while without it), and what its agent ran."""
            agent = {'allow_local_drain': True, 'allow_power_off': True, 'power_off_command': '/usr/bin/true',
                     'allow_power_off_when_disabled': says}
            async with P.Harness(directory, auth_mode='proxy', web_over=over, agent_over=agent,
                                 host_over={'enabled': False, 'power': True}) as h:
                ran = []

                async def spawn(*argv):
                    ran.append(list(argv))
                    return Off()
                h.agent.spawn = spawn
                row = await pool_row(h, lambda row: row['reachable'])
                assert (row['state'], row['power_off_when_disabled_allowed'], row['drain']) == ('disabled', says, False)
                if local:
                    local_drain.write_request(local_drain.request_path(str(h.pub)), local_drain.boot_id())
                    row = await pool_row(h, lambda row: row['local_drain'])
                else:
                    row = await (await h.client.post(a01 + 'drain', headers=prof)).json()
                assert (row['state'], row['drain']) == ('disabled', True)
                if says:
                    row = await pool_row(h, lambda row: row['power_off_sent'])
                    async with asyncio.timeout(10):
                        while not ran:      # the agent runs its command one second after its answer
                            await asyncio.sleep(0.05)
                else:
                    await asyncio.sleep(1.5)        # fifteen polls of the policy
                    row = await pool_row(h, lambda row: True)
                return row, ran

        async def go():
            for local in (True, False):
                where = 'local' if local else 'portal'
                row, ran = await scenario(tmp_path / f'{where}-no', False, local)
                assert (row['state'], row['drain'], row['power_off_sent']) == ('disabled', True, False) and ran == []
                row, ran = await scenario(tmp_path / f'{where}-yes', True, local)
                assert (row['state'], row['drain'], row['power_off_sent']) == ('disabled', True, True)
                assert ran == [['/usr/bin/true']]
        run(go())

    def test_actions_are_kept_across_a_restart(self, tmp_path):
        """A host the configuration disables (the DISABLED_ROOMS of make-web-hosts.sh), enabled
        then drained by an instructor on the Pool page: a new portal on the same configuration
        and state file shows it as it was left (it came back disabled until 2026-11-10); once
        the configuration enables the host itself, the entry made by hand is gone."""
        state = tmp_path / 'state' / 'pool.json'
        over = {**P.PROXY_OVER, 'admin': {'token': ADMIN, 'state_file': str(state)}, 'pool': QUIET_POOL}
        prof = {**P.who('prof', groups=P.TEACHERS), **CSRF}

        async def row_of(h):
            return (await (await h.client.get('/api/pool', headers=prof)).json())[0]

        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=over, host_over={'enabled': False}) as h:
                assert (await row_of(h))['state'] == 'disabled'
                status = await (await h.client.get('/api/pool/status', headers=prof)).json()
                assert status['state_file'] == str(state) and status['state_error'] == ''
                resp = await h.client.post('/api/pool/hosts/a01/enable', headers=prof)
                assert resp.status == 200 and (await resp.json())['state'] == 'up'
                assert json.loads(state.read_text())['enabled'] == ['a01']
                resp = await h.client.post('/api/pool/hosts/a01/drain', headers=prof)
                assert resp.status == 200 and (await resp.json())['state'] == 'draining'
                assert list(json.loads(state.read_text())['drain']) == ['a01']
            async with P.Harness(tmp_path / 'again', auth_mode='proxy', web_over=over,
                                 host_over={'enabled': False}) as h:
                row = await row_of(h)
                assert row['state'] == 'draining' and row['enabled'] is True and row['drain'] is True
                resp = await h.client.post('/api/pool/hosts/a01/enable', headers=prof)       # cancels the drain
                assert resp.status == 200 and (await resp.json())['state'] == 'up'
            async with P.Harness(tmp_path / 'third', auth_mode='proxy', web_over=over,
                                 host_over={'enabled': False}) as h:
                assert (await row_of(h))['state'] == 'up'
                saved = json.loads(state.read_text())
                assert saved['enabled'] == ['a01'] and saved['drain'] == {}
            # the configuration enables the host now: nothing by hand is left in the file
            async with P.Harness(tmp_path / 'edited', auth_mode='proxy', web_over=over) as h:
                assert (await row_of(h))['state'] == 'up'
                assert json.loads(state.read_text())['enabled'] == []
            async with P.Harness(tmp_path / 'back', auth_mode='proxy', web_over=over,
                                 host_over={'enabled': False}) as h:
                assert (await row_of(h))['state'] == 'disabled'
        run(go())

    def test_priority(self, tmp_path):
        """The priority of a host, group:order: set by an instructor on the Pool page or with the
        token, told by the row (as it is written, and its two numbers), kept in the state file
        and across a restart, in the ``admin`` line of the connection log; what is no priority
        is refused; one integer is that order in group 0; an edit of the configuration wins."""
        state = tmp_path / 'state' / 'pool.json'
        over = {**P.PROXY_OVER, 'admin': {'token': ADMIN, 'state_file': str(state)}, 'pool': QUIET_POOL,
                'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False}}
        teacher = P.who('prof', groups=P.TEACHERS)
        bob, prof = {**P.who('bob'), **CSRF}, {**teacher, **CSRF}
        url = '/api/pool/hosts/a01/priority'

        async def priority_of(h):
            return (await (await h.client.get('/api/pool', headers=prof)).json())[0]['priority']

        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=over, host_over={'priority': '1:2'}) as h:
                assert await priority_of(h) == '1:2'                # the one of the configuration
                assert (await h.client.post(url, json={'priority': '1:1'}, headers=bob)).status == 403
                resp = await h.client.post(url, json={'priority': '1:1'}, headers=teacher)
                assert resp.status == 403 and 'X-Requested-With' in (await resp.json())['error']
                resp = await h.client.post(url, json={'priority': '-3:4'}, headers=prof)
                assert resp.status == 200, await resp.text()
                row = await resp.json()
                assert row['name'] == 'a01' and row['priority'] == '-3:4' and row['state'] == 'up'
                assert (row['group'], row['order']) == (-3, 4)
                assert json.loads(state.read_text())['priority'] == {'a01': {'value': '-3:4', 'configured': '1:2'}}
                for body in ({'priority': '1'}, {'priority': True}, {'priority': 1.5}, {'priority': 10000},
                             {'priority': '0:-10000'}, {'priority': '1:'}, {'priority': None}, {'group': 1, 'order': 2},
                             {}, [1], 4):
                    resp = await h.client.post(url, json=body, headers=prof)
                    assert resp.status == 400, body
                    assert 'priority must be "group:order", two integers from -9999 to 9999' \
                        in (await resp.json())['error'], body
                resp = await h.client.post(url, data=b'seven', headers=prof)
                assert resp.status == 400 and 'JSON body' in (await resp.json())['error']
                resp = await h.client.post('/api/pool/hosts/nope/priority', json={'priority': '1:1'}, headers=prof)
                assert resp.status == 404
                assert await priority_of(h) == '-3:4'               # the refused calls changed nothing
                # the token (sre-web-tool priority); the limits are priorities; one integer: that order in group 0
                resp = await h.client.post(url, json={'priority': '9999:-9999'}, headers=auth(ADMIN))
                assert resp.status == 200 and (await resp.json())['priority'] == '9999:-9999'
                resp = await h.client.post(url, json={'priority': 7}, headers=auth(ADMIN))
                assert resp.status == 200 and (await resp.json())['priority'] == '0:7'
            async with P.Harness(tmp_path / 'again', auth_mode='proxy', web_over=over,
                                 host_over={'priority': '1:2'}) as h:
                assert await priority_of(h) == '0:7'
                assert h.portal.pool.runtime['a01'].priority == (0, 7) and h.portal.pool.hosts['a01'].priority == (1, 2)
            # the configuration gives the host another priority: it is followed, nothing by hand is left
            async with P.Harness(tmp_path / 'edited', auth_mode='proxy', web_over=over,
                                 host_over={'priority': '1:4'}) as h:
                assert await priority_of(h) == '1:4'
                assert json.loads(state.read_text())['priority'] == {}
            lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
            asked = [(l['login'], l['priority'], l['status']) for l in lines
                     if l['event'] == 'admin' and 'priority' in l]
            assert asked == [('prof', '-3:4', '200'), ('', '9999:-9999', '200'), ('', '0:7', '200')]
            refused = [l for l in lines if l['event'] == 'admin' and l['path'] == url and l['status'] == '400']
            assert len(refused) == 12 and all('priority' not in l for l in refused)
        run(go())

    def test_usable_capacity(self, tmp_path):
        """The share of a host its projects may fill, a percentage: set with the token
        (``sre-web-tool usable-capacity``) or by an instructor, told by the row, kept in the
        state file and across a restart, in the ``admin`` line of the connection log; what is
        no percentage is refused; an edit of the configuration wins."""
        state = tmp_path / 'state' / 'pool.json'
        over = {**P.PROXY_OVER, 'admin': {'token': ADMIN, 'state_file': str(state)}, 'pool': QUIET_POOL,
                'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False}}
        bob, prof = {**P.who('bob'), **CSRF}, {**P.who('prof', groups=P.TEACHERS), **CSRF}
        url, key = '/api/pool/hosts/a01/usable-capacity', 'total_usable_capacity'

        async def share_of(h):
            return (await (await h.client.get('/api/pool', headers=prof)).json())[0][key]

        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=over, host_over={key: 80}) as h:
                assert await share_of(h) == 80                      # the one of the configuration
                assert (await h.client.post(url, json={key: 50}, headers=bob)).status == 403
                resp = await h.client.post(url, json={key: 50}, headers=prof)
                assert resp.status == 200, await resp.text()
                row = await resp.json()
                assert row['name'] == 'a01' and row[key] == 50 and row['state'] == 'up'
                assert json.loads(state.read_text())[key] == {'a01': {'value': 50, 'configured': 80}}
                for body in ({key: 0}, {key: 101}, {key: -5}, {key: True}, {key: 12.5}, {key: '50'}, {key: None},
                             {'percent': 50}, {}, [50], 50):
                    resp = await h.client.post(url, json=body, headers=prof)
                    assert resp.status == 400, body
                    assert 'total_usable_capacity must be a percentage, an integer from 1 to 100' \
                        in (await resp.json())['error'], body
                resp = await h.client.post(url, data=b'half', headers=prof)
                assert resp.status == 400 and 'JSON body' in (await resp.json())['error']
                resp = await h.client.post('/api/pool/hosts/nope/usable-capacity', json={key: 50}, headers=prof)
                assert resp.status == 404
                assert await share_of(h) == 50                      # the refused calls changed nothing
                # the token (sre-web-tool usable-capacity); the limits are percentages
                resp = await h.client.post(url, json={key: 1}, headers=auth(ADMIN))
                assert resp.status == 200 and (await resp.json())[key] == 1
                resp = await h.client.post(url, json={key: 100}, headers=auth(ADMIN))
                assert resp.status == 200 and (await resp.json())[key] == 100
            async with P.Harness(tmp_path / 'again', auth_mode='proxy', web_over=over, host_over={key: 80}) as h:
                assert await share_of(h) == 100
                pool = h.portal.pool
                assert pool.runtime['a01'].total_usable_capacity == 100 and pool.hosts['a01'].total_usable_capacity == 80
            # the configuration gives the host another share: it is followed, nothing by hand is left
            async with P.Harness(tmp_path / 'edited', auth_mode='proxy', web_over=over, host_over={key: 60}) as h:
                assert await share_of(h) == 60
                assert json.loads(state.read_text())[key] == {}
            lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
            asked = [(l['login'], l[key], l['status']) for l in lines if l['event'] == 'admin' and key in l]
            assert asked == [('prof', '50', '200'), ('', '1', '200'), ('', '100', '200')]
            refused = [l for l in lines if l['event'] == 'admin' and l['path'] == url and l['status'] == '400']
            assert len(refused) == 12 and all(key not in l for l in refused)
        run(go())

    def test_reset_settings(self, tmp_path):
        """``POST /api/pool/reset-settings``: the priority and the usable capacity of every
        host back to the values of the configuration, for an instructor (the button of the
        Pool page) or the token (``sre-web-tool reset-settings``).  The rows tell the
        configured values, the state file forgets what was set by hand, the ``admin`` line of
        the connection log counts the hosts."""
        state = tmp_path / 'state' / 'pool.json'
        over = {**P.PROXY_OVER, 'admin': {'token': ADMIN, 'state_file': str(state)}, 'pool': QUIET_POOL,
                'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False}}
        teacher = P.who('prof', groups=P.TEACHERS)
        bob, prof = {**P.who('bob'), **CSRF}, {**teacher, **CSRF}
        url = '/api/pool/reset-settings'

        async def rows(h):
            return {row['name']: row for row in await (await h.client.get('/api/pool', headers=prof)).json()}

        def settings(row):
            return row['priority'], row['total_usable_capacity']

        def configured(row):
            return row['priority_configured'], row['total_usable_capacity_configured']

        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=over,
                                 host_over={'priority': '1:2', 'total_usable_capacity': 80}) as h:
                added = {'name': 'b02', 'url': 'http://127.0.0.1:9', 'token': TOKEN, 'priority': '3:0',
                         'total_usable_capacity': 40}
                assert (await h.client.post('/api/pool/hosts', json=added, headers=auth(ADMIN))).status == 201
                seen = await rows(h)
                assert configured(seen['a01']) == settings(seen['a01']) == ('1:2', 80)
                assert configured(seen['b02']) == settings(seen['b02']) == ('3:0', 40)
                # nothing set by hand: nothing to reset
                resp = await h.client.post(url, headers=prof)
                assert resp.status == 200 and await resp.json() == {'reset': []}
                for name, action, body in (('a01', 'priority', {'priority': '0:9'}),
                                           ('a01', 'usable-capacity', {'total_usable_capacity': 10}),
                                           ('b02', 'usable-capacity', {'total_usable_capacity': 100})):
                    resp = await h.client.post(f'/api/pool/hosts/{name}/{action}', json=body, headers=prof)
                    assert resp.status == 200, await resp.text()
                seen = await rows(h)
                assert settings(seen['a01']) == ('0:9', 10) and settings(seen['b02']) == ('3:0', 100)
                assert configured(seen['a01']) == ('1:2', 80) and configured(seen['b02']) == ('3:0', 40)
                saved = json.loads(state.read_text())
                assert set(saved['priority']) == {'a01'} and set(saved['total_usable_capacity']) == {'a01', 'b02'}
                # a student, an instructor's call without the CSRF header: refused, nothing changes
                assert (await h.client.post(url, headers=bob)).status == 403
                resp = await h.client.post(url, headers=teacher)
                assert resp.status == 403 and 'X-Requested-With' in (await resp.json())['error']
                assert settings((await rows(h))['a01']) == ('0:9', 10)
                resp = await h.client.post(url, headers=prof)
                assert resp.status == 200 and await resp.json() == {'reset': ['a01', 'b02']}
                seen = await rows(h)
                assert settings(seen['a01']) == ('1:2', 80)
                assert settings(seen['b02']) == ('3:0', 40)         # the entry it was added with
                saved = json.loads(state.read_text())
                assert saved['priority'] == {} and saved['total_usable_capacity'] == {}
                assert [entry['name'] for entry in saved['added']] == ['b02']
                # the token (sre-web-tool reset-settings)
                resp = await h.client.post('/api/pool/hosts/a01/priority', json={'priority': '5:5'}, headers=auth(ADMIN))
                assert resp.status == 200
                resp = await h.client.post(url, headers=auth(ADMIN))
                assert resp.status == 200 and await resp.json() == {'reset': ['a01']}
                assert settings((await rows(h))['a01']) == ('1:2', 80)
            lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
            done = [(l['login'], l['hosts']) for l in lines
                    if l['event'] == 'admin' and l['path'] == url and l['status'] == '200']
            assert done == [('prof', '0'), ('prof', '2'), ('', '1')]
        run(go())

    def test_group_priorities(self, tmp_path):
        """The hosts associated with users and user groups (the *Group priority* button of the
        Pool page): listed, made, changed and removed by an instructor (with the CSRF header)
        or the token; a student gets nothing of them, whatever they ask; kept in the state
        file; each change is an ``admin`` line of the connection log."""
        state = tmp_path / 'state' / 'pool.json'
        over = {**P.PROXY_OVER, 'admin': {'token': ADMIN, 'state_file': str(state)}, 'pool': QUIET_POOL,
                'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False}}
        teacher = P.who('prof', groups=P.TEACHERS)
        bob, prof = {**P.who('bob', group='info1'), **CSRF}, {**teacher, **CSRF}
        url = '/api/pool/group-priorities'
        secret = {'logins': ['carol', 'bob'], 'groups': ['info1', 'custom:tp secret'], 'hosts': ['a02', 'a01']}

        async def listed(h, headers=prof):
            resp = await h.client.get(url, headers=headers)
            assert resp.status == 200, await resp.text()
            return (await resp.json())['group_priorities']

        async def refusal(resp, status):
            body = await resp.json()
            assert resp.status == status, body
            return body['error']

        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=over, second={}) as h:
                assert await listed(h) == [] and await listed(h, auth(ADMIN)) == []
                # made by an instructor: the groups as canonical keys, the lists in one order
                resp = await h.client.post(url, json=secret, headers=prof)
                made = await resp.json()
                assert resp.status == 201, made
                assert made == {'id': made['id'], 'logins': ['bob', 'carol'],
                                'groups': ['custom:tp secret', 'department:info1'], 'hosts': ['a01', 'a02'],
                                'restricted': False, 'created_by': 'prof', 'created_at': made['created_at']}
                assert abs(made['created_at'] - time.time()) < 60 and len(made['id']) == 8
                assert await listed(h) == [made]
                assert json.loads(state.read_text())['group_priority'] == [made]
                rows = {row['name']: row for row in await (await h.client.get('/api/pool', headers=prof)).json()}
                assert {n: (r['group_priority'], r['group_restricted']) for n, r in rows.items()} == {
                    'a01': ([made['id']], False), 'a02': ([made['id']], False)}
                # by the token (no author), reserved
                resp = await h.client.post(url, json={'groups': ['info2'], 'hosts': ['a02'], 'restricted': True},
                                           headers=auth(ADMIN))
                second = await resp.json()
                assert resp.status == 201 and second['created_by'] == '' and second['restricted'] is True
                assert [e['id'] for e in await listed(h)] == [made['id'], second['id']]
                rows = {row['name']: row for row in await (await h.client.get('/api/pool', headers=prof)).json()}
                assert rows['a02']['group_priority'] == [made['id'], second['id']] and rows['a02']['group_restricted']
                assert not rows['a01']['group_restricted']
                # a student learns nothing: every route refused, and nothing of the users in the answers
                one = f"{url}/{made['id']}"
                for method, path, body in (('GET', url, None), ('POST', url, secret), ('PUT', one, secret),
                                           ('DELETE', one, None), ('DELETE', url, None),
                                           ('GET', '/api/pool', None)):
                    resp = await h.client.request(method, path, json=body, headers=bob)
                    text = await resp.text()
                    assert resp.status == 403 and 'instructors only' in text, (method, path, text)
                    assert not any(word in text for word in ('carol', 'info1', 'tp secret', 'a02', made['id']))
                # ... an instructor without the CSRF header, a bad token: refused too
                resp = await h.client.post(url, json=secret, headers=teacher)
                assert 'X-Requested-With' in await refusal(resp, 403)
                assert 'X-Requested-With' in await refusal(await h.client.delete(url, headers=teacher), 403)
                assert await refusal(await h.client.get(url, headers=auth('b' * 32)), 401) == 'bad administration token'
                assert [e['id'] for e in await listed(h)] == [made['id'], second['id']]       # nothing changed
                # what a request may not say
                for body, message in (
                        ([1], 'a JSON object is expected'),
                        ({'hosts': ['a01']}, 'at least one user or one user group is needed'),
                        ({'logins': ['bob']}, 'hosts must be a list of host names'),
                        ({'logins': ['bob'], 'hosts': []}, 'at least one host is needed'),
                        ({'logins': ['bob'], 'hosts': ['nope']}, "unknown host 'nope'"),
                        ({'logins': ['a b'], 'hosts': ['a01']}, "invalid login 'a b'"),
                        ({'groups': ['custom:'], 'hosts': ['a01']}, "invalid group 'custom:'"),
                        ({'logins': ['bob'], 'hosts': ['a01'], 'restricted': 'yes'},
                         'restricted must be true or false')):
                    assert await refusal(await h.client.post(url, json=body, headers=prof), 400) == message
                    assert await refusal(await h.client.put(one, json=body, headers=prof), 400) == message
                resp = await h.client.post(url, data='not json', headers={**prof, 'Content-Type': 'application/json'})
                assert await refusal(resp, 400) == 'a JSON body is expected'
                # changed: the users, the hosts, the reservation; who made it and when stay
                change = {'logins': ['alice'], 'hosts': ['a01'], 'restricted': True}
                resp = await h.client.put(one, json=change, headers=prof)
                changed = await resp.json()
                assert resp.status == 200 and changed == {**made, 'logins': ['alice'], 'groups': [],
                                                          'hosts': ['a01'], 'restricted': True}
                assert await listed(h) == [changed, second]
                unknown = f"{url}/{'0' * 8}"
                assert await refusal(await h.client.put(unknown, json=change, headers=prof), 404) == \
                    'unknown group priority'
                assert await refusal(await h.client.delete(unknown, headers=prof), 404) == 'unknown group priority'
                # a host that left the pool stays in an association that had it, and enters no other
                assert (await h.client.delete('/api/pool/hosts/a01?force=1', headers=auth(ADMIN))).status == 200
                resp = await h.client.put(one, json={**change, 'hosts': ['a01', 'a02']}, headers=prof)
                assert resp.status == 200 and (await resp.json())['hosts'] == ['a01', 'a02']
                resp = await h.client.post(url, json={'logins': ['zoe'], 'hosts': ['a01']}, headers=prof)
                assert await refusal(resp, 400) == "unknown host 'a01'"
            # the portal restarted: the associations are there
            async with P.Harness(tmp_path / 'again', auth_mode='proxy', web_over=over, second={}) as h:
                kept = await listed(h)
                assert [(e['id'], e['hosts'], e['restricted']) for e in kept] == [
                    (made['id'], ['a01', 'a02'], True), (second['id'], ['a02'], True)]
                # removed: one, then all (nothing left: an empty list, not an error)
                resp = await h.client.delete(one, headers=prof)
                assert resp.status == 200 and await resp.json() == {'removed': [made['id']]}
                assert await refusal(await h.client.delete(one, headers=prof), 404) == 'unknown group priority'
                resp = await h.client.post(url, json=secret | {'hosts': ['a02']}, headers=prof)
                third = (await resp.json())['id']
                resp = await h.client.delete(url, headers=auth(ADMIN))
                assert resp.status == 200 and await resp.json() == {'removed': [second['id'], third]}
                resp = await h.client.delete(url, headers=prof)
                assert resp.status == 200 and await resp.json() == {'removed': []}
                assert await listed(h) == [] and json.loads(state.read_text())['group_priority'] == []
            lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
            done = [(l['login'], l['method'], l['action'], l.get('group_priority') or l.get('count'),
                     l.get('hosts'), l.get('restricted'))
                    for l in lines if l['event'] == 'admin' and l['path'].startswith(url) and l['status'] in ('200', '201')]
            assert done == [
                ('prof', 'POST', 'group_priority_add', made['id'], '2', '0'),
                ('', 'POST', 'group_priority_add', second['id'], '1', '1'),
                ('prof', 'PUT', 'group_priority_change', made['id'], '1', '1'),
                ('prof', 'PUT', 'group_priority_change', made['id'], '2', '1'),
                ('prof', 'DELETE', 'group_priority_remove', made['id'], None, None),
                ('prof', 'POST', 'group_priority_add', third, '1', '0'),
                ('', 'DELETE', 'group_priority_remove_all', '2', None, None),
                ('prof', 'DELETE', 'group_priority_remove_all', '0', None, None)]
            # the reads of the list are polls: no line of their own; the refusals are told
            assert {l['event'] for l in lines if l.get('path') == url and l.get('method') == 'GET'} == {'denied'}
            assert [(l['login'], l['status']) for l in lines if l['event'] == 'denied' and l['method'] == 'GET'
                    and l['path'] == url] == [('bob', '403'), ('', '401')]
            assert [l['status'] for l in lines if l['login'] == 'bob' and l.get('path', '').startswith(url)] == ['403'] * 5
        run(go())

    def test_no_group_priority_for_guests(self, tmp_path):
        """``auth.mode = "anonymous"``: the guests have neither a login known in advance nor a
        group, so an association could only close hosts to all of them: none is made."""
        over = {'admin': {'token': ADMIN, 'state_file': str(tmp_path / 'pool.json')}, 'pool': QUIET_POOL}
        url = '/api/pool/group-priorities'

        async def go():
            async with P.Harness(tmp_path, web_over=over) as h:
                resp = await h.client.get(url, headers=auth(ADMIN))
                assert resp.status == 200 and await resp.json() == {'group_priorities': []}
                resp = await h.client.post(url, json={'logins': ['bob'], 'hosts': ['a01']}, headers=auth(ADMIN))
                assert resp.status == 409 and (await resp.json())['error'] == 'group priorities need personal accounts'
                # one left in the state file by another mode can still be listed and removed
                entry = h.portal.pool.add_group_priority(
                    parse_group_priority({'logins': ['bob'], 'hosts': ['a01'], 'restricted': True}))
                resp = await h.client.put(f'{url}/{entry.id}', json={'logins': ['bob'], 'hosts': ['a01']},
                                          headers=auth(ADMIN))
                assert resp.status == 409
                resp = await h.client.delete(url, headers=auth(ADMIN))
                assert resp.status == 200 and await resp.json() == {'removed': [entry.id]}
                # a guest reaches none of the routes
                assert (await h.client.get(url)).status in (401, 403)
        run(go())

    def test_bulk_actions(self, tmp_path):
        """The bar of the Pool page sends one call per selected host, all at once: the per-host
        route serves them together, each answer being the row of its host, a failure (the wake
        of a host without MAC) leaving the others alone."""
        over = {**P.PROXY_OVER, 'admin': {'token': ADMIN}, 'pool': QUIET_POOL, 'limits': {'start_interval': 0}}

        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=over) as h:
                sent = []
                h.portal.manager.wol = lambda mac, broadcast: sent.append((mac, broadcast))
                prof = {**P.who('prof', groups=P.TEACHERS), **CSRF}
                for name in ('b02', 'b03'):
                    body = {'name': name, 'url': 'http://127.0.0.1:9', 'token': TOKEN, 'mac': f'aa:bb:cc:dd:ee:{name[-2:]}'}
                    assert (await h.client.post('/api/pool/hosts', json=body, headers=auth(ADMIN))).status == 201
                hosts = ['a01', 'b02', 'b03']
                responses = await asyncio.gather(*(h.client.post(f'/api/pool/hosts/{name}/disable', headers=prof)
                                                   for name in hosts))
                rows = [await r.json() for r in responses]
                assert [r.status for r in responses] == [200] * 3
                assert [row['name'] for row in rows] == hosts and all(row['state'] == 'disabled' for row in rows)
                responses = await asyncio.gather(*(h.client.post(f'/api/pool/hosts/{name}/enable', headers=prof)
                                                   for name in hosts))
                assert [(await r.json())['enabled'] for r in responses] == [True] * 3
                # a wake of the three: a01 has no MAC (409), the two others are woken
                responses = await asyncio.gather(*(h.client.post(f'/api/pool/hosts/{name}/wake', headers=prof)
                                                   for name in hosts))
                assert [r.status for r in responses] == [409, 200, 200]
                assert sorted(sent) == [('aa:bb:cc:dd:ee:02', '255.255.255.255'), ('aa:bb:cc:dd:ee:03', '255.255.255.255')]
                summary = {row['name']: row['state'] for row in await (await h.client.get('/api/pool', headers=prof)).json()}
                assert summary == {'a01': 'up', 'b02': 'waking', 'b03': 'waking'}
        run(go())


class FakeToolClient:
    """The portal as ``poolctl`` asks it: *polls*, the successive answers of ``GET /api/pool``
    (the last one again and again), and *refused*, the hosts whose request is."""

    def __init__(self, polls, refused=()):
        self.polls, self.refused, self.posts = list(polls), dict(refused), []

    def call(self, method, path, body=None):
        from sreweb.portal.poolctl import CallError
        if method == 'GET':
            return self.polls.pop(0) if len(self.polls) > 1 else self.polls[0]
        name, action = path.split('/')[-2:]
        self.posts.append((name, action))
        if name in self.refused:
            raise CallError(self.refused[name])
        return {'name': name, 'reachable': True, 'state': 'up', 'prune': 'running'}


def pruned(name, state, **over):
    """A row of the pool for a host whose agent knows the removal of the old images."""
    return {'name': name, 'reachable': True, 'state': 'up', 'prune': state, 'prune_removed': 0, 'prune_not_removed': 0,
            'prune_freed_mb': 0, 'prune_error': '', **over}


class TestPruneImagesOfTheTool:
    """``sre-web-tool prune-images``: the hosts asked, and with ``--wait`` what each removed."""

    @pytest.fixture(autouse=True)
    def no_wait(self, monkeypatch):
        from sreweb.portal import poolctl
        monkeypatch.setattr(poolctl, 'RESTART_POLL', 0.01)

    def test_the_hosts_whose_agent_knows_it(self, capsys):
        from sreweb.portal.poolctl import prune_hosts
        rows = [pruned('a', 'idle'), pruned('b', 'done'), {'name': 'old', 'reachable': True, 'prune': ''},
                {'name': 'down', 'reachable': False, 'prune': ''}]
        client = FakeToolClient([rows])
        assert prune_hosts(client, None, wait=False, timeout=5, as_json=False) == 0
        assert client.posts == [('a', 'prune-images'), ('b', 'prune-images')]
        out = capsys.readouterr()
        assert [line.split()[:3] for line in out.out.splitlines()[1:]] == [['a', 'up', '(pruning)'],
                                                                         ['b', 'up', '(pruning)']]
        client = FakeToolClient([rows[2:]])
        assert prune_hosts(client, None, wait=False, timeout=5, as_json=False) == 1 and client.posts == []
        assert capsys.readouterr().err.strip() == \
            'sre-web-tool: no reachable host whose agent knows the removal of the old images'
        # a host by its name is asked whatever the pool says of it: the portal answers
        client = FakeToolClient([rows], refused={'old': 'its agent does not know the removal (409)'})
        assert prune_hosts(client, ['old'], wait=True, timeout=5, as_json=False) == 1
        assert capsys.readouterr().err.strip() == 'sre-web-tool: old: its agent does not know the removal (409)'

    def test_waiting_tells_what_each_host_removed(self, capsys):
        from sreweb.portal.poolctl import prune_hosts
        first = [pruned('a', 'running'), pruned('b', 'running'), pruned('c', 'running'), pruned('d', 'idle')]
        then = [pruned('a', 'done', prune_removed=18, prune_freed_mb=12600), pruned('b', 'running'),
                pruned('c', 'failed', prune_error='the store is locked'), pruned('d', 'idle')]
        last = [then[0], pruned('b', 'done', prune_removed=1, prune_not_removed=2, prune_freed_mb=300), then[2], then[3]]
        client = FakeToolClient([first, first, then, last], refused={'d': 'd refused: the images are being preloaded (409)'})
        assert prune_hosts(client, None, wait=True, timeout=5, as_json=False) == 1
        out = capsys.readouterr()
        assert out.out.splitlines() == ['a: 18 image(s) removed, 12.3 GiB freed',
                                        'b: 1 image(s) removed, 300 MiB freed, 2 not removed']
        assert out.err.splitlines() == ['sre-web-tool: d: d refused: the images are being preloaded (409)',
                                        'sre-web-tool: c: the store is locked']
        # nothing to remove is no failure; the rows as JSON are the last ones read
        client = FakeToolClient([[pruned('a', 'running')], [pruned('a', 'done')]])
        assert prune_hosts(client, ['a'], wait=True, timeout=5, as_json=False) == 0
        assert capsys.readouterr().out.splitlines() == ['a: 0 image(s) removed']
        client = FakeToolClient([[pruned('a', 'running')], [pruned('a', 'done', prune_removed=4)]])
        assert prune_hosts(client, ['a'], wait=True, timeout=5, as_json=True) == 0
        assert [(row['prune'], row['prune_removed']) for row in json.loads(capsys.readouterr().out)] == [('done', 4)]

    def test_a_host_that_does_not_finish_or_goes_away(self, capsys):
        from sreweb.portal.poolctl import prune_hosts
        client = FakeToolClient([[pruned('a', 'running'), pruned('b', 'running')],
                                 [pruned('a', 'running'), {'name': 'b', 'reachable': False, 'prune': ''}]])
        started = time.monotonic()
        assert prune_hosts(client, ['a', 'b'], wait=True, timeout=0.3, as_json=False) == 1
        assert 0.3 <= time.monotonic() - started < 3
        out = capsys.readouterr()
        assert out.out == '' and out.err.splitlines() == [
            'sre-web-tool: a: the old images were not all removed within 0 s',
            'sre-web-tool: b: does not answer any more']

    def test_the_command_line(self, tmp_path, monkeypatch):
        """Against a portal and an agent: one host, every host, the wait, the usage.

        The first removal is held by a file until the tool has been run twice while it lasts: each
        run is a new process, and how long it takes to start must not decide what it is told."""
        from SRE import params
        labs = tmp_path / 'labs'
        labs.mkdir()
        monkeypatch.setattr(params, 'lab_dir', str(labs))
        monkeypatch.setattr(params, 'shipped_lab_dir', str(labs))
        over = {'admin': {'token': ADMIN}, 'pool': QUIET_POOL}
        hold = tmp_path / 'prune-hold'
        mock_env = {'MOCK_PRUNE_IMAGES': json.dumps(['old:1', '+used:2', 'older:4']), 'MOCK_PRUNE_DELAY': '0.3',
                    'MOCK_PRUNE_HOLD': str(hold)}

        async def go():
            async with P.Harness(tmp_path, web_over=over, mock_env=mock_env) as h:
                url = f"http://127.0.0.1:{h.client.port}"
                env = {**os.environ, 'PYTHONPATH': str(SRC)}

                def cli(*args):
                    return subprocess.run([sys.executable, '-m', 'sreweb.tool', '--url', url, '--token', ADMIN, *args],
                                          capture_output=True, text=True, env=env, timeout=120)
                loop = asyncio.get_running_loop()
                await pool_row(h, lambda row: row['reachable'])
                hold.touch()                                    # the removal that starts now lasts until it is gone
                r = await loop.run_in_executor(None, cli, 'prune-images', 'a01')
                assert r.returncode == 0, r.stderr
                assert r.stdout.splitlines()[1].split()[:3] == ['a01', 'up', '(pruning)']
                r = await loop.run_in_executor(None, cli, 'status')
                assert 'old images: being removed on 1 host(s) (a01), 0 failed' in r.stdout
                hold.unlink()
                await pool_row(h, lambda row: row['prune'] == 'done')
                r = await loop.run_in_executor(None, cli, 'status')
                assert 'old images' not in r.stdout             # nothing to say
                r = await loop.run_in_executor(None, lambda: cli('prune-images', '--all', '--wait', '--timeout', '30'))
                assert r.returncode == 0, r.stderr
                assert r.stdout.splitlines() == ['a01: 2 image(s) removed, 2.0 GiB freed']
                r = await loop.run_in_executor(None, cli, 'prune-images', 'nope')
                assert r.returncode == 1 and 'nope:' in r.stderr and '(404)' in r.stderr
                for args in (['prune-images'], ['prune-images', '--all', 'a01']):
                    r = await loop.run_in_executor(None, lambda: cli(*args))
                    assert r.returncode == 2 and 'give a host name or --all' in r.stderr, args
                r = await loop.run_in_executor(None, cli, 'prune-images', '--help')
                assert r.returncode == 0 and '--wait' in r.stdout and '--timeout' in r.stdout
        run(go())


class TestCli:
    def test_sre_web_tool(self, tmp_path):
        state = tmp_path / 'pool.json'
        over = {'admin': {'token': ADMIN, 'state_file': str(state)}, 'pool': QUIET_POOL}

        async def go():
            async with P.Harness(tmp_path, web_over=over, agent_over={'restart_command': 'sh -c true'}) as h:
                url = f"http://127.0.0.1:{h.client.port}"
                env = {**os.environ, 'PYTHONPATH': str(SRC)}

                def cli(*args, token=ADMIN):
                    return subprocess.run([sys.executable, '-m', 'sreweb.tool', '--url', url,
                                           '--token', token, *args], capture_output=True, text=True, env=env,
                                          timeout=120)
                loop = asyncio.get_running_loop()
                r = await loop.run_in_executor(None, cli, 'list')
                assert r.returncode == 0, r.stderr
                lines = r.stdout.splitlines()
                assert lines[0].split() == ['NAME', 'STATE', 'PROJECTS', 'LOAD', 'FREE', 'MEM', 'CPU', 'TERMINALS',
                                            'OCCUPIED', 'UPTIME', 'SOURCE', 'LAST', 'ERROR']
                assert lines[1].split()[:3] == ['a01', 'up', '0/3'] and lines[1].split()[-1] == 'config'
                r = await loop.run_in_executor(None, lambda: cli('add', 'b02', '--url', 'http://127.0.0.1:9',
                                                                 '--token', TOKEN, '--max-projects', '2', '--json',
                                                                 '--instructors-only'))
                assert r.returncode == 0, r.stderr
                assert json.loads(r.stdout)['state'] == 'off' and json.loads(r.stdout)['source'] == 'added'
                assert json.loads(r.stdout)['instructors_only'] is True
                r = await loop.run_in_executor(None, cli, 'status')
                assert r.returncode == 0 and r.stdout.startswith('spare capacity: 3 project slot(s)')
                assert 'waking: none' in r.stdout and r.stdout.splitlines()[-1] == f'pool state: {state}'
                assert 'image preloads: 0 running, 0 queued, 0 failed (at most 2 at a time)' in r.stdout
                assert 'memory per project: not checked\n' in r.stdout and 'placement' not in r.stdout
                # the state file cannot be written: said by the status, the pool goes on
                h.portal.pool.state_error = 'Read-only file system'
                r = await loop.run_in_executor(None, cli, 'status')
                assert r.returncode == 0
                assert r.stdout.splitlines()[-1] == f'pool state: NOT SAVED in {state}: Read-only file system'
                h.portal.pool.state_error = ''
                r = await loop.run_in_executor(None, cli, 'list')
                assert [l.split()[:2] for l in r.stdout.splitlines()[1:]] == [['a01', 'up'], ['b02', 'off']]
                assert 'Cannot connect' in r.stdout.splitlines()[2]     # the last error of the unreachable host
                assert '(instructors)' in r.stdout.splitlines()[2] and '(instructors)' not in r.stdout.splitlines()[1]
                # priority: group:order, a negative group too, shown by list for the hosts that have one;
                # one integer is that order in group 0; add --priority
                assert 'priority' not in r.stdout
                r = await loop.run_in_executor(None, cli, 'priority', 'a01', '-2:5')
                assert r.returncode == 0, r.stderr
                assert r.stdout.splitlines()[1].split()[:4] == ['a01', 'up', '(priority', '-2:5)']
                assert json.loads(state.read_text())['priority'] == {'a01': {'value': '-2:5', 'configured': '0:0'}}
                r = await loop.run_in_executor(None, lambda: cli('priority', 'b02', '5', '--json'))
                assert r.returncode == 0 and json.loads(r.stdout)['priority'] == '0:5'
                r = await loop.run_in_executor(None, cli, 'list')
                assert '(priority -2:5)' in r.stdout.splitlines()[1]
                assert '(instructors, priority 0:5)' in r.stdout.splitlines()[2]
                r = await loop.run_in_executor(None, cli, 'priority', 'a01', '-2')
                assert r.returncode == 0 and '(priority 0:-2)' in r.stdout.splitlines()[1], r.stderr
                r = await loop.run_in_executor(None, cli, 'priority', 'a01', '0:0')
                assert r.returncode == 0 and 'priority' not in r.stdout     # the default: not shown
                for bad in ('10000:0', 'high', '1:', '1:2:3'):              # refused by the tool, nothing sent
                    r = await loop.run_in_executor(None, cli, 'priority', 'a01', bad)
                    assert r.returncode == 2 and 'the priority must be "group:order"' in r.stderr, bad
                r = await loop.run_in_executor(None, cli, 'priority', 'nope', '1:1')
                assert r.returncode == 1 and '(404)' in r.stderr
                r = await loop.run_in_executor(None, lambda: cli('add', 'c03', '--url', 'http://127.0.0.1:9',
                                                                 '--token', TOKEN, '--priority', '-4:1', '--json'))
                assert r.returncode == 0 and json.loads(r.stdout)['priority'] == '-4:1', r.stderr
                assert [e['priority'] for e in json.loads(state.read_text())['added']] == ['0:0', '-4:1']
                # usable-capacity: a percentage, shown by list for the hosts that are not at 100; add
                # --total-usable-capacity
                r = await loop.run_in_executor(None, cli, 'list')
                assert 'capacity' not in r.stdout
                r = await loop.run_in_executor(None, cli, 'usable-capacity', 'a01', '50')
                assert r.returncode == 0, r.stderr
                assert r.stdout.splitlines()[1].split()[:4] == ['a01', 'up', '(capacity', '50%)']
                assert json.loads(state.read_text())['total_usable_capacity'] == {'a01': {'value': 50, 'configured': 100}}
                r = await loop.run_in_executor(None, lambda: cli('usable-capacity', 'b02', '25', '--json'))
                assert r.returncode == 0 and json.loads(r.stdout)['total_usable_capacity'] == 25
                r = await loop.run_in_executor(None, cli, 'list')
                assert '(capacity 50%)' in r.stdout.splitlines()[1]
                assert '(instructors, priority 0:5, capacity 25%)' in r.stdout.splitlines()[2]
                r = await loop.run_in_executor(None, cli, 'usable-capacity', 'a01', '100')
                assert r.returncode == 0 and 'capacity' not in r.stdout     # the whole host: not shown
                for bad in ('0', '101', '-5', '12.5', 'half', '50%'):       # refused by the tool, nothing sent
                    r = await loop.run_in_executor(None, cli, 'usable-capacity', 'a01', bad)
                    assert r.returncode == 2 and 'the usable capacity must be a percentage' in r.stderr, bad
                r = await loop.run_in_executor(None, cli, 'usable-capacity', 'nope', '50')
                assert r.returncode == 1 and '(404)' in r.stderr
                r = await loop.run_in_executor(None, lambda: cli('add', 'd04', '--url', 'http://127.0.0.1:9',
                                                                 '--token', TOKEN, '--total-usable-capacity', '40',
                                                                 '--json'))
                assert r.returncode == 0 and json.loads(r.stdout)['total_usable_capacity'] == 40, r.stderr
                assert [e['total_usable_capacity'] for e in json.loads(state.read_text())['added']] == [100, 100, 40]
                r = await loop.run_in_executor(None, cli, 'remove', 'd04')
                assert r.returncode == 0, r.stderr
                # reset-settings: the priority and the usable capacity of every host back to the
                # configuration (b02: 0:5 and 25 % set above, over the 0:0 and 100 it was added with)
                saved = json.loads(state.read_text())
                assert set(saved['priority']) == {'b02'} and set(saved['total_usable_capacity']) == {'b02'}
                r = await loop.run_in_executor(None, cli, 'reset-settings')
                assert r.returncode == 0 and r.stdout.strip() == 'settings reset on 1 host(s): b02', r.stderr
                saved = json.loads(state.read_text())
                assert saved['priority'] == {} and saved['total_usable_capacity'] == {}
                r = await loop.run_in_executor(None, cli, 'list')
                assert 'capacity' not in r.stdout and '(instructors)' in r.stdout.splitlines()[2]
                assert '(priority -4:1)' in r.stdout.splitlines()[3]       # c03: the priority it was added with
                r = await loop.run_in_executor(None, cli, 'reset-settings')
                assert r.returncode == 0 and r.stdout.strip() == 'nothing to reset'
                r = await loop.run_in_executor(None, lambda: cli('reset-settings', '--json'))
                assert r.returncode == 0 and json.loads(r.stdout) == {'reset': []}
                r = await loop.run_in_executor(None, cli, 'remove', 'c03')
                assert r.returncode == 0, r.stderr
                r = await loop.run_in_executor(None, cli, 'disable', 'b02')
                assert r.returncode == 0 and r.stdout.splitlines()[1].split()[:2] == ['b02', 'disabled']
                r = await loop.run_in_executor(None, cli, 'remove', 'b02')
                assert r.returncode == 0 and r.stdout.strip() == 'b02 removed'
                r = await loop.run_in_executor(None, cli, 'wake', 'a01')
                assert r.returncode == 1 and 'no mac' in r.stderr and '(409)' in r.stderr
                # preload: the host waits for its turn to pull the Docker images; every host; the usage
                r = await loop.run_in_executor(None, cli, 'preload', 'a01')
                assert r.returncode == 0, r.stderr
                assert r.stdout.splitlines()[1].split()[:4] == ['a01', 'up', '(preload', 'queued)']
                await pool_row(h, lambda row: row['preload'] == 'done')
                r = await loop.run_in_executor(None, lambda: cli('preload', '--all', '--json'))
                assert r.returncode == 0 and [row['name'] for row in json.loads(r.stdout)] == ['a01']
                await pool_row(h, lambda row: row['preload'] == 'done')
                r = await loop.run_in_executor(None, cli, 'preload', '--failed')
                assert r.returncode == 0 and r.stdout.strip() == 'no host whose preload failed'
                r = await loop.run_in_executor(None, cli, 'preload', 'nope')
                assert r.returncode == 1 and 'nope:' in r.stderr and '(404)' in r.stderr
                for args in (['preload'], ['preload', '--all', 'a01'], ['preload', '--all', '--failed']):
                    r = await loop.run_in_executor(None, lambda: cli(*args))
                    assert r.returncode == 2 and 'give a host name, --all or --failed' in r.stderr, args
                # restart: every reachable host, then the one already sent is refused; the usage
                r = await loop.run_in_executor(None, cli, 'restart', '--all')
                assert r.returncode == 0, r.stderr
                assert r.stdout.splitlines()[1].split()[:3] == ['a01', 'up', '(restart)']
                r = await loop.run_in_executor(None, cli, 'restart', 'a01')
                assert r.returncode == 1 and r.stdout == '' and 'a01: a01: a restart was sent' in r.stderr \
                    and '(409)' in r.stderr
                r = await loop.run_in_executor(None, lambda: cli('restart', '--all', '--json'))
                assert r.returncode == 1 and r.stdout == '' and 'a01:' in r.stderr
                r = await loop.run_in_executor(None, cli, 'restart')
                assert r.returncode == 2 and 'give a host name or --all' in r.stderr
                r = await loop.run_in_executor(None, cli, 'restart', '--all', 'a01')
                assert r.returncode == 2 and 'give a host name or --all' in r.stderr
                r = await loop.run_in_executor(None, lambda: cli('list', token='w' * 32))
                assert r.returncode == 1 and 'bad administration token (401)' in r.stderr
                r = await loop.run_in_executor(None, lambda: subprocess.run(
                    [sys.executable, '-m', 'sreweb.tool', '--url', 'http://127.0.0.1:9', '--token', ADMIN,
                     'list'], capture_output=True, text=True, env=env, timeout=120))
                assert r.returncode == 1 and 'cannot reach the portal' in r.stderr
                # the former `sre-web pool ...` points at the tool
                r = await loop.run_in_executor(None, lambda: subprocess.run(
                    [sys.executable, '-m', 'sreweb.portal', 'pool', 'list'], capture_output=True, text=True,
                    env=env, timeout=120))
                assert r.returncode == 2 and 'sre-web-tool' in r.stderr
        run(go())

    def test_the_tool_on_the_example_file(self, tmp_path, capsys, monkeypatch):
        """``sre-web-tool`` reads web.toml for the address of the portal and for its token: on
        the example file as it ships it stops as the portal does, before any request, and never
        sends the token everybody can read."""
        from sreweb.portal import poolctl
        asked = []
        monkeypatch.setattr(poolctl.urllib.request, 'urlopen', lambda *a, **kw: asked.append(a))
        f = tmp_path / 'web.toml'
        f.write_text(shipped_examples.shipped('web.toml'), encoding='utf-8')
        assert poolctl.main(['--config', str(f), 'list'], 'unused.toml') == 1
        assert capsys.readouterr().err == (f"sre-web-tool: {f}: admin.token is the value of the example file, which "
                                           "everybody can read: put a random one, for instance the output of: "
                                           "openssl rand -hex 32\n")
        assert asked == []

    def test_free_memory_and_memory_full(self, tmp_path, monkeypatch):
        """The MemAvailable the agent sends reaches the FREE MEM column; with project_memory_mb a
        host whose memory holds no more project is ``(memory full)`` in ``list`` and named by
        ``status``; ``placement``, the key of 0.18 that is no longer used, is read and not told."""
        from sreweb.agent import app as agent_app
        monkeypatch.setattr(agent_app, '_mem_available_mb', lambda path=None: 3000)
        over = {'admin': {'token': ADMIN}, 'pool': {**QUIET_POOL, 'placement': 'pack', 'project_memory_mb': 1000}}

        async def go():
            async with P.Harness(tmp_path, web_over=over) as h:
                url = f"http://127.0.0.1:{h.client.port}"
                env = {**os.environ, 'PYTHONPATH': str(SRC)}

                def cli(*args):
                    return subprocess.run([sys.executable, '-m', 'sreweb.tool', '--url', url, '--token', ADMIN,
                                           *args], capture_output=True, text=True, env=env, timeout=120)
                loop = asyncio.get_running_loop()
                row = await pool_row(h, lambda row: row['mem_available_mb'] == 3000)
                assert row['memory_room'] == 3
                r = await loop.run_in_executor(None, cli, 'list')
                assert r.returncode == 0, r.stderr
                cells = r.stdout.splitlines()[1].split()
                assert cells[:3] == ['a01', 'up', '0/3'] and cells[4] == '2.9G'    # cells[3]: the load of this machine
                r = await loop.run_in_executor(None, cli, 'status')
                assert r.returncode == 0 and 'memory per project: 1000 MiB (memory full: none)\n' in r.stdout
                assert 'placement' not in r.stdout
                h.portal.pool.project_memory_mb = 4000                 # 3000 MiB hold no project of 4000
                r = await loop.run_in_executor(None, cli, 'list')
                assert r.stdout.splitlines()[1].split()[:4] == ['a01', 'up', '(memory', 'full)']
                r = await loop.run_in_executor(None, cli, 'status')
                assert 'memory per project: 4000 MiB (memory full: a01)\n' in r.stdout
                assert 'spare capacity: 0 project slot(s)' in r.stdout   # the elastic pool counts the memory
                with pytest.raises(PoolError) as e:
                    h.portal.pool.pick()
                assert e.value.status == 503 and 'no host' in e.value.message
        run(go())

    def test_costs_of_the_labs(self, tmp_path, monkeypatch):
        """``GET /api/pool/costs`` and ``sre-web-tool costs``: what a project of each lab is
        counted for.  The weights come with the lab list of the agent (the fake sre gives them),
        the measures with its status; the file is beside the state file; ``list`` and ``status``
        show the processors."""
        from sreweb.agent import app as agent_app
        monkeypatch.setattr(agent_app, '_mem_available_mb', lambda path=None: 12000)
        monkeypatch.setattr(agent_app, '_mem_total_mb', lambda path=None: 16000)
        monkeypatch.setattr(agent_app.os, 'cpu_count', lambda: 8)
        state = tmp_path / 'state' / 'pool.json'
        over = {'admin': {'token': ADMIN, 'state_file': str(state)},
                'pool': {**QUIET_POOL, 'weight_memory_mb': 20, 'weight_cpu': 0.01, 'cpu_target': 0.5}}
        weights = {'MOCK_LAB_WEIGHTS': json.dumps({'sre/dhcp.py': 15, 's4/tp_ssh': 4})}

        async def go():
            async with P.Harness(tmp_path, web_over=over, mock_env=weights) as h:
                url = f"http://127.0.0.1:{h.client.port}"
                env = {**os.environ, 'PYTHONPATH': str(SRC)}

                def cli(*args):
                    return subprocess.run([sys.executable, '-m', 'sreweb.tool', '--url', url, '--token', ADMIN,
                                           *args], capture_output=True, text=True, env=env, timeout=120)
                loop = asyncio.get_running_loop()
                assert h.portal.pool.costs_file == str(state.parent / 'pool-costs.json')
                # nothing known yet: the header lines and an empty table
                costs = await (await h.client.get('/api/pool/costs', headers=auth(ADMIN))).json()
                assert costs['labs'] == [] and costs['default'] == {'mem_mb': 512.0, 'cpu': 0.2}
                assert costs['weight_unit'] == {'mem_mb': 20, 'cpu': 0.01} and costs['measured_unit'] is None
                assert (costs['file'], costs['error']) == (str(state.parent / 'pool-costs.json'), '')
                # the lab list of the Open page declares the weights
                await h.portal.pool.labs(Identity(login='alice'))
                costs = await (await h.client.get('/api/pool/costs', headers=auth(ADMIN))).json()
                assert {row['lab']: (row['weight'], row['mem_mb'], row['cpu'], row['source']) for row in costs['labs']} == {
                    's4/tp_ssh': (4, 80.0, 0.04, 'declared'), 'sre/dhcp.py': (15, 300.0, 0.15, 'declared')}
                # three projects of a lab measured on a host: their figures replace the weight
                h.portal.pool.costs.observe(
                    [Usage(name=f'p{i}', lab='sre/dhcp.py', containers=15, mem_mb=400.0 + i, cpu=0.3, settled=True)
                     for i in range(3)], time.time())
                r = await loop.run_in_executor(None, cli, 'costs')
                assert r.returncode == 0, r.stderr
                lines = r.stdout.splitlines()
                assert lines[0] == 'a lab never seen, without weight: 512 MiB, 0.2 core'
                assert lines[1] == 'one unit of weight: 20 MiB, 0.01 core (measured on this pool: 26.7 MiB, 0.02 core)'
                assert lines[2] == f"costs: {state.parent / 'pool-costs.json'}"
                assert lines[3].split() == ['LAB', 'WEIGHT', 'CONTAINERS', 'MEMORY', 'CPU', 'PROJECTS', 'SOURCE']
                assert [line.split() for line in lines[4:]] == [
                    ['s4/tp_ssh', '4', '-', '80M', '0.040', '0', 'declared'],
                    ['sre/dhcp.py', '15', '15', '402M', '0.300', '3', 'measured']]
                r = await loop.run_in_executor(None, cli, 'costs', '--json')
                assert r.returncode == 0 and [row['lab'] for row in json.loads(r.stdout)['labs']] == ['s4/tp_ssh', 'sre/dhcp.py']
                # the processors of the hosts: none counted on an empty host, half of its 8 cores usable
                row = await pool_row(h, lambda row: row['cpus'] == 8)
                assert (row['mem_total_mb'], row['cpu_used'], row['cpu_capacity']) == (16000, 0.0, 4.0)
                r = await loop.run_in_executor(None, cli, 'list')
                assert r.stdout.splitlines()[1].split()[4:6] == ['11.7G', '0.0/4.0']
                r = await loop.run_in_executor(None, cli, 'status')
                assert ('load of a host: 1024 MiB of memory kept free, 50 % of its processors for the projects; '
                        'one unit of weight: 20 MiB, 0.01 core\n') in r.stdout
            # the stop of the portal wrote the costs: a restart finds them again
            saved = json.loads((state.parent / 'pool-costs.json').read_text())
            assert saved['labs']['sre/dhcp.py']['weight'] == 15 and len(saved['labs']['sre/dhcp.py']['samples']) == 3
        run(go())

    def test_capacity_resources(self, tmp_path, monkeypatch):
        """``[pool] capacity = "resources"`` on a real portal and agent: a host whose processors
        hold no more project takes none (503), is ``(cpu full)`` in ``list`` and named by
        ``status``, and is no spare capacity; without the key the same host goes on by its
        number of projects."""
        from sreweb.agent import app as agent_app
        monkeypatch.setattr(agent_app, '_mem_available_mb', lambda path=None: 12000)
        monkeypatch.setattr(agent_app, '_mem_total_mb', lambda path=None: 16000)
        monkeypatch.setattr(agent_app.os, 'cpu_count', lambda: 1)       # 0.3 core for the projects
        pool = {**QUIET_POOL, 'cpu_target': 0.3}

        async def go(directory, capacity, expected):
            over = {'admin': {'token': ADMIN}, 'pool': {**pool, **capacity}}
            async with P.Harness(directory, web_over=over) as h:
                url = f"http://127.0.0.1:{h.client.port}"
                env = {**os.environ, 'PYTHONPATH': str(SRC)}

                def cli(*args):
                    return subprocess.run([sys.executable, '-m', 'sreweb.tool', '--url', url, '--token', ADMIN,
                                           *args], capture_output=True, text=True, env=env, timeout=120)
                loop = asyncio.get_running_loop()
                await h.login()
                await pool_row(h, lambda row: row['cpus'] == 1)
                # an empty host takes a project whatever it costs; a lab never seen: 512 MiB, 0.2 core
                assert (await h.start())['status'] == 'created'
                await reservations_consumed(h)      # else the row still counts the start
                row = await pool_row(h, lambda row: row['projects'] == 1)
                assert row['cpu_used'] == 0.2
                assert (row['cpu_capacity'], row['cpu_room'], row['memory_room']) == expected['rooms']
                h.portal.routes.limiter._last.clear()
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers=P.CSRF)
                assert resp.status == expected['second_start'], await resp.text()
                if resp.status == 200:
                    await resp.text()
                    await reservations_consumed(h)  # else the tool may count a third project: no spare slot
                r = await loop.run_in_executor(None, cli, 'status')
                assert r.returncode == 0, r.stderr
                assert expected['status_line'] in r.stdout.splitlines(), r.stdout
                assert f"spare capacity: {expected['spare']} project slot(s)" in r.stdout
                r = await loop.run_in_executor(None, cli, 'list')
                assert ('(cpu full)' in r.stdout.splitlines()[1]) is expected['flag'], r.stdout
        run(go(tmp_path / 'resources', {'capacity': 'resources'},
               {'rooms': (0.3, 0, 21), 'second_start': 503, 'flag': True, 'spare': 0,
                'status_line': 'capacity: resources (a slot: 512 MiB, 0.2 core; memory full: none; cpu full: a01)'}))
        # the default: the processors are shown, and decide nothing
        run(go(tmp_path / 'projects', {},
               {'rooms': (0.3, None, None), 'second_start': 200, 'flag': False, 'spare': 1,
                'status_line': 'capacity: projects (the number of projects of a host)'}))

    def test_the_virtual_machine_of_a_host(self, tmp_path, monkeypatch):
        """A host that runs some labs in a virtual machine (the kathara-kvm engine), on a real
        portal and agent with ``capacity = "resources"``: the lab of the machine is started in
        it, the rows tell what the machine may take, holds and has left, and a machine that is
        full takes no more — refused with the words of any host without room, ``(vm full)`` in
        ``list``, named by ``status`` — while a lab of the other engine still starts there.
        Without the key the machine is shown and decides nothing."""
        import shutil
        import tempfile
        from fake_docker import FakeVirtualMachine
        from sreweb.agent import app as agent_app
        monkeypatch.setattr(agent_app, '_mem_available_mb', lambda path=None: 12000)
        monkeypatch.setattr(agent_app, '_mem_total_mb', lambda path=None: 16000)
        monkeypatch.setattr(agent_app.os, 'cpu_count', lambda: 8)
        engines = {'MOCK_ENGINES': json.dumps(['podman', 'kathara-kvm']),
                   'MOCK_LAB_ENGINES': json.dumps({'s4/tp_ssh': ['kathara', 'kathara-kvm']})}

        async def go(directory, capacity, expected):
            short = tempfile.mkdtemp(prefix='sre-vm-', dir='/tmp')      # a unix socket path is limited
            # 1800 MiB at most, 1024 of them the guest's: one project of a lab never seen (512 MiB);
            # its guest gives back the file cache above 256 MiB
            vm = FakeVirtualMachine(short, memory_mb=1800, cache_mb=256)
            over = {'admin': {'token': ADMIN}, 'pool': {**QUIET_POOL, **capacity}}
            try:
                async with P.Harness(directory, web_over=over, mock_env=engines, host_over={'max_projects': 6},
                                     agent_over={'usage': vm.config(interval=0)}) as h:
                    url = f"http://127.0.0.1:{h.client.port}"
                    env = {**os.environ, 'PYTHONPATH': str(SRC)}

                    def cli(*args):
                        return subprocess.run([sys.executable, '-m', 'sreweb.tool', '--url', url, '--token', ADMIN,
                                               *args], capture_output=True, text=True, env=env, timeout=120)
                    loop = asyncio.get_running_loop()
                    await h.login()
                    await (await h.client.get('/api/labs')).json()      # the page asks the labs first: their engines
                    row = await pool_row(h, lambda row: row['cpus'] == 8)
                    assert (row['vm_mem_mb'], row['vm_used_mb'], row['vm_free_mb']) == (1800, None, 776)
                    assert row['vm_cache_mb'] == 256
                    assert row['vm_room'] == expected['empty_room']
                    started = await h.start(lab='s4/tp_ssh')
                    assert started['status'] == 'created'
                    record = h.pub / 'projects' / started['running_lab_name'] / '.private' / 'origin.json'
                    assert json.loads(record.read_text())['engine'] == 'kathara-kvm'
                    vm.holds(guest_mb=900, qemu_mb=40)                  # the machine runs
                    await reservations_consumed(h)
                    row = await pool_row(h, lambda row: row['projects'] == 1 and row['vm_used_mb'] is not None)
                    assert (row['vm_mem_mb'], row['vm_used_mb'], row['vm_free_mb']) == (1800, 940.0, 264)
                    assert row['vm_room'] == expected['room']
                    h.portal.routes.limiter._last.clear()
                    resp = await h.client.post('/api/projects', json={'lab': 's4/tp_ssh'}, headers=P.CSRF)
                    assert resp.status == expected['second_start'], await resp.text()
                    if resp.status == 503:      # nothing of a machine nor of engines is said to a student
                        assert (await resp.json())['error'] == 'no host available for a new project'
                    else:
                        await resp.text()
                        await reservations_consumed(h)
                    # a lab the host runs with its other engine still starts
                    h.portal.routes.limiter._last.clear()
                    assert (await h.start())['status'] == 'created'
                    await reservations_consumed(h)
                    r = await loop.run_in_executor(None, cli, 'list')
                    assert r.returncode == 0, r.stderr
                    assert ('(vm full)' in r.stdout.splitlines()[1]) is expected['flag'], r.stdout
                    r = await loop.run_in_executor(None, cli, 'status')
                    assert ('virtual machines: 1024 MiB of each for its guest; vm full: a01\n' in r.stdout) \
                        is expected['flag'], r.stdout
            finally:
                shutil.rmtree(short, ignore_errors=True)
        run(go(tmp_path / 'resources', {'capacity': 'resources'},
               {'empty_room': 1, 'room': 0, 'second_start': 503, 'flag': True}))
        run(go(tmp_path / 'projects', {}, {'empty_room': None, 'room': None, 'second_start': 200, 'flag': False}))

    def test_cost_cells(self):
        from sreweb.portal.poolctl import table, cost_rows, cost_lines, COSTS_COLUMNS
        rows = cost_rows([{'lab': 'a.py', 'weight': 2.5, 'containers': None, 'mem_mb': 40.04, 'cpu': 0.025,
                           'samples': 0, 'source': 'declared'},
                          {'lab': 'b.py', 'weight': None, 'containers': 6, 'mem_mb': 1234.5, 'cpu': 1.5,
                           'samples': 12, 'source': 'measured'}, 'junk', {'lab': 'c.py'}])
        out = table(rows, COSTS_COLUMNS).splitlines()
        assert out[1].split() == ['a.py', '2.5', '-', '40M', '0.025', '0', 'declared']
        assert out[2].split() == ['b.py', '-', '6', '1234M', '1.500', '12', 'measured']
        assert out[3].split() == ['c.py', '-', '-', '-', '-', '-']        # an older portal: nothing invented
        assert cost_lines({}) == ['a lab never seen, without weight: ?', 'one unit of weight: ? (nothing measured yet)',
                                  'costs: not kept (no state file)']
        # whatever the portal sends where a number is expected, nothing breaks the table
        assert table(cost_rows([{'lab': 'd.py', 'weight': 'x', 'containers': 15.0, 'mem_mb': None, 'cpu': True,
                                 'samples': 3.0, 'source': 'measured'}]), COSTS_COLUMNS).splitlines()[1].split() == \
            ['d.py', '-', '15', '-', '-', '3', 'measured']
        assert cost_lines({'file': '/x/pool-costs.json', 'error': 'Read-only file system'})[-1] == \
            'costs: NOT SAVED in /x/pool-costs.json: Read-only file system'

    def test_local_drain_commands(self, tmp_path):
        """``sre-web-tool allow-local-drain`` / ``forbid-local-drain``, and the drain a host asked
        for itself in ``list``; ``enable`` cancels it."""
        from SRE import local_drain
        over = {'admin': {'token': ADMIN}, 'pool': QUIET_POOL}

        async def go():
            async with P.Harness(tmp_path, web_over=over) as h:              # agent.toml: forbidden
                url = f"http://127.0.0.1:{h.client.port}"
                env = {**os.environ, 'PYTHONPATH': str(SRC)}
                loop = asyncio.get_running_loop()

                async def cli(*args):
                    return await loop.run_in_executor(None, lambda: subprocess.run(
                        [sys.executable, '-m', 'sreweb.tool', '--url', url, '--token', ADMIN, *args],
                        capture_output=True, text=True, env=env, timeout=120))
                await pool_row(h, lambda row: row['local_drain_allowed'] is False)
                r = await cli('allow-local-drain', 'a01', '--json')
                assert r.returncode == 0, r.stderr
                assert json.loads(r.stdout)['local_drain_allowed'] is True
                local_drain.write_request(local_drain.request_path(str(h.pub)), local_drain.boot_id())
                await pool_row(h, lambda row: row['local_drain'])
                r = await cli('list')
                assert r.returncode == 0 and r.stdout.splitlines()[1].split()[:4] == ['a01', 'draining', '(local', 'drain)']
                r = await cli('enable', 'a01')
                assert r.returncode == 0 and r.stdout.splitlines()[1].split()[:3] == ['a01', 'up', '0/3']
                r = await cli('forbid-local-drain', 'a01', '--json')
                assert r.returncode == 0 and json.loads(r.stdout)['local_drain_allowed'] is False
                r = await cli('forbid-local-drain', 'nope')
                assert r.returncode == 1 and '(404)' in r.stderr
                r = await cli('allow-local-drain')
                assert r.returncode == 2
        run(go())

    def test_group_priorities_commands(self, tmp_path):
        """``sre-web-tool group-priorities`` and ``remove-group-priorities``: the associations of
        the *Group priority* button of the Pool page listed with their ids, and removed by id,
        by user group, or all of them (the line of a nightly cron); ``list`` tells the hosts
        that have one."""
        state = tmp_path / 'pool.json'
        over = {**P.PROXY_OVER, 'admin': {'token': ADMIN, 'state_file': str(state)}, 'pool': QUIET_POOL,
                'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False}}
        prof = {**P.who('prof', groups=P.TEACHERS), **CSRF}
        api = '/api/pool/group-priorities'

        def since(entry) -> str:
            return time.strftime('%Y-%m-%d %H:%M', time.localtime(entry['created_at']))

        def cells(line) -> list:
            return re.split(r' {2,}', line)

        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=over, second={}) as h:
                url = f"http://127.0.0.1:{h.client.port}"
                env = {**os.environ, 'PYTHONPATH': str(SRC)}
                loop = asyncio.get_running_loop()

                async def cli(*args, token=ADMIN):
                    return await loop.run_in_executor(None, lambda: subprocess.run(
                        [sys.executable, '-m', 'sreweb.tool', '--url', url, '--token', token, *args],
                        capture_output=True, text=True, env=env, timeout=120))

                async def made(body, headers=prof) -> dict:
                    resp = await h.client.post(api, json=body, headers=headers)
                    assert resp.status == 201, await resp.text()
                    return await resp.json()

                async def ids() -> list:
                    r = await cli('group-priorities', '--json')
                    assert r.returncode == 0, r.stderr
                    return [entry['id'] for entry in json.loads(r.stdout)]

                # none yet: nothing to list, nothing to remove, and that is no failure (a cron)
                r = await cli('group-priorities')
                assert (r.returncode, r.stdout, r.stderr) == (0, 'no group priority\n', '')
                assert await ids() == []
                r = await cli('remove-group-priorities', '--all')
                assert (r.returncode, r.stdout, r.stderr) == (0, 'no group priority to remove\n', '')
                r = await cli('remove-group-priorities', '--all', '--json')
                assert r.returncode == 0 and json.loads(r.stdout) == {'removed': []}
                r = await cli('list')
                assert 'group' not in r.stdout
                # three made on the Pool page (the second one by the token: nobody's)
                first = await made({'groups': ['info1'], 'logins': ['carol'], 'hosts': ['a01', 'a02']})
                second = await made({'groups': ['custom:TP lundi', 'info1'], 'hosts': ['a02'], 'restricted': True},
                                    auth(ADMIN))
                third = await made({'logins': ['dave'], 'hosts': ['a01']})
                r = await cli('group-priorities')
                assert r.returncode == 0, r.stderr
                lines = r.stdout.splitlines()
                assert lines[0].split() == ['ID', 'USERS', 'HOSTS', 'RESERVED', 'BY', 'SINCE']
                assert [cells(line) for line in lines[1:]] == [
                    [first['id'], 'department:info1, carol', 'a01, a02', 'no', 'prof', since(first)],
                    [second['id'], 'custom:TP lundi, department:info1', 'a02', 'yes', since(second)],
                    [third['id'], 'dave', 'a01', 'no', 'prof', since(third)]]
                r = await cli('group-priorities', '--json')
                assert json.loads(r.stdout) == [first, second, third]
                # list: the hosts where their projects go first, those kept for them
                r = await cli('list')
                lines = r.stdout.splitlines()
                assert lines[1].split()[:4] == ['a01', 'up', '(group', 'priority)']
                assert lines[2].split()[:7] == ['a02', 'up', '(reserved', 'for', 'groups,', 'priority', '0:1)']
                # what the command line may not say
                for args, message in (
                        ((), 'give --all, ids, or --group'),
                        (('--all', first['id']), 'give --all, ids, or --group'),
                        (('--group', 'info1', first['id']), 'give --all, ids, or --group'),
                        (('nope',), "'nope' is not the id of a group priority"),
                        ((first['id'].upper() + 'x',), 'is not the id of a group priority'),
                        (('--group', 'custom:'), "'custom:' is not a user group")):
                    r = await cli('remove-group-priorities', *args)
                    assert r.returncode == 2 and message in r.stderr and r.stdout == '', (args, r.stderr)
                assert await ids() == [first['id'], second['id'], third['id']]
                r = await cli('group-priorities', token='b' * 32)
                assert r.returncode == 1 and r.stderr == 'sre-web-tool: bad administration token (401)\n'
                r = await cli('remove-group-priorities', '--all', token='b' * 32)
                assert r.returncode == 1 and 'bad administration token (401)' in r.stderr
                assert await ids() == [first['id'], second['id'], third['id']]
                # by user group: every association that names it, whatever else it names; a bare name is
                # a department; a group nothing names is no failure
                r = await cli('remove-group-priorities', '--group', 'info2', '--group', 'directory:info1')
                assert (r.returncode, r.stdout, r.stderr) == (0, 'no group priority to remove\n', '')
                r = await cli('remove-group-priorities', '--group', 'custom:TP lundi')
                assert (r.returncode, r.stdout, r.stderr) == (
                    0, f"1 group priority removed: {second['id']}\n", '')
                assert await ids() == [first['id'], third['id']]
                fourth = await made({'groups': ['info2', 'info1'], 'hosts': ['a02']})
                r = await cli('remove-group-priorities', '--group', 'info3', '--group', 'info1', '--json')
                assert r.returncode == 0 and json.loads(r.stdout) == {'removed': [first['id'], fourth['id']]}
                # by id: one that names nothing is told, the others are removed
                r = await cli('remove-group-priorities', '0' * 8, third['id'], third['id'])
                assert r.returncode == 1 and r.stdout == f"1 group priority removed: {third['id']}\n"
                assert r.stderr == f"sre-web-tool: {'0' * 8}: unknown group priority (404)\n"
                r = await cli('remove-group-priorities', second['id'])     # removed before: its id names nothing
                assert r.returncode == 1 and r.stdout == '' and 'unknown group priority (404)' in r.stderr
                assert await ids() == [] and json.loads(state.read_text())['group_priority'] == []
                # all of them
                fifth, sixth = await made({'logins': ['bob'], 'hosts': ['a01']}), await made(
                    {'groups': ['info1'], 'hosts': ['a02'], 'restricted': True})
                r = await cli('remove-group-priorities', '--all')
                assert (r.returncode, r.stdout, r.stderr) == (
                    0, f"2 group priorities removed: {fifth['id']}, {sixth['id']}\n", '')
                assert await ids() == [] and json.loads(state.read_text())['group_priority'] == []
                r = await cli('list')
                assert 'group' not in r.stdout
            # what the tool removed is in the connection log, without a login
            lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
            removed = [(l['action'], l.get('group_priority') or l.get('count')) for l in lines
                       if l['event'] == 'admin' and l['method'] == 'DELETE' and l['status'] == '200']
            assert removed == [('group_priority_remove_all', '0'), ('group_priority_remove_all', '0'),
                               ('group_priority_remove', second['id']), ('group_priority_remove', first['id']),
                               ('group_priority_remove', fourth['id']), ('group_priority_remove', third['id']),
                               ('group_priority_remove_all', '2')]
        run(go())

    def test_group_priority_rows(self):
        """What `group-priorities` prints of the answer of the portal, and the associations
        `remove-group-priorities --group` picks."""
        from sreweb.portal.poolctl import group_priority_rows, naming_a_group, table, GROUP_PRIORITY_COLUMNS
        entries = [{'id': 'aaaaaaaa', 'logins': ['zoe', 'bob'], 'groups': ['department:info1'], 'hosts': ['h2', 'h1'],
                    'restricted': True, 'created_by': 'prof', 'created_at': 0.0},
                   {'id': 'bbbbbbbb', 'logins': 'bob', 'groups': None, 'hosts': 3, 'created_at': True},
                   'not an association',
                   {'id': 'cccccccc', 'logins': [], 'groups': ['custom:TP', 'department:info1'], 'hosts': ['h1'],
                    'restricted': False, 'created_by': None, 'created_at': 1e30}]
        rows = group_priority_rows(entries)
        assert rows == [
            {'id': 'aaaaaaaa', 'users': 'department:info1, zoe, bob', 'hosts': 'h2, h1', 'reserved': 'yes', 'by': 'prof',
             'since': ''},
            {'id': 'bbbbbbbb', 'users': '', 'hosts': '', 'reserved': 'no', 'by': '', 'since': ''},
            {'id': 'cccccccc', 'users': 'custom:TP, department:info1', 'hosts': 'h1', 'reserved': 'no', 'by': '',
             'since': ''}]
        out = table(rows, GROUP_PRIORITY_COLUMNS).splitlines()
        assert out[0].split() == ['ID', 'USERS', 'HOSTS', 'RESERVED', 'BY', 'SINCE'] and len(out) == 4
        assert out[1].split() == ['aaaaaaaa', 'department:info1,', 'zoe,', 'bob', 'h2,', 'h1', 'yes', 'prof']
        real = [entry for entry in entries if isinstance(entry, dict)]
        assert [e['id'] for e in naming_a_group(real, ['department:info1'])] == ['aaaaaaaa', 'cccccccc']
        assert [e['id'] for e in naming_a_group(real, ['custom:TP', 'custom:other'])] == ['cccccccc']
        assert naming_a_group(real, ['info1']) == [] and naming_a_group(real, []) == []

    def test_table_cells(self):
        from sreweb.portal.poolctl import table
        rows = [{'name': 'a01', 'state': 'waking', 'waking_for': 12, 'wake_failures': 1, 'reachable': False,
                 'error': 'down', 'source': 'config', 'max_projects': 3},
                {'name': 'b02', 'state': 'up', 'drain': True, 'reachable': True, 'projects': 2, 'max_projects': 3,
                 'load1': 1.234, 'mem_available_mb': 12595, 'terminals': 4, 'occupied_by': ['session:bob'],
                 'uptime': 3725, 'source': 'added', 'cpu_used': 3.24, 'cpu_capacity': 11.2},
                {'name': 'c03', 'state': 'off', 'instructors_only': True, 'reachable': False, 'source': 'config',
                 'max_projects': 3, 'restart_sent': True}]
        out = table(rows).splitlines()
        assert out[1].split()[:2] == ['a01', 'waking'] and '(12s, 1 failed)' in out[1] and out[1].endswith('down')
        # CPU: the cores the projects of the host are counted for / those they may use
        assert out[2].split() == ['b02', 'up', '(drain)', '2/3', '1.23', '12.3G', '3.2/11.2', '4', 'session:bob',
                                  '1h02', 'added']
        assert out[3].split()[:4] == ['c03', 'off', '(restart,', 'instructors)']
        # the preload of the Docker images: pulling (image 2 of 5), waiting for its turn, failed
        from sreweb.portal.poolctl import _cell
        for preload, cell in (({'preload': 'running', 'preload_current': 2, 'preload_total': 5}, 'up (preload 2/5)'),
                              ({'preload': 'running', 'preload_total': 0}, 'up (preload)'),
                              ({'preload': 'pending'}, 'up (preload queued)'),
                              ({'preload': 'failed', 'preload_error': 'x'}, 'up (preload failed)'),
                              ({'preload': 'done'}, 'up'), ({'preload': 'idle'}, 'up'), ({'preload': ''}, 'up'), ({}, 'up')):
            assert _cell({'name': 'd04', 'state': 'up', 'reachable': True, **preload}, 'state') == cell, preload
        assert _cell({'state': 'up', 'drain': True, 'preload': 'pending', 'instructors_only': True}, 'state') == \
            'up (drain, preload queued, instructors)'
        # a drain the host asked for itself (sre set-drain there): told in every state
        assert _cell({'state': 'draining', 'drain': True, 'local_drain': True}, 'state') == 'draining (local drain)'
        assert _cell({'state': 'occupied', 'drain': True, 'local_drain': True}, 'state') == 'occupied (local drain)'
        assert _cell({'state': 'draining', 'drain': True, 'local_drain': False}, 'state') == 'draining'
        # the priority (group:order), when it is not the default; a portal of before the groups tells one integer
        assert _cell({'state': 'up', 'priority': '0:0'}, 'state') == 'up'
        assert _cell({'state': 'off', 'priority': '0:-3'}, 'state') == 'off (priority 0:-3)'
        assert _cell({'state': 'up', 'instructors_only': True, 'priority': '2:12'}, 'state') \
            == 'up (instructors, priority 2:12)'
        assert _cell({'state': 'up', 'priority': 0}, 'state') == 'up'
        assert _cell({'state': 'off', 'priority': -3}, 'state') == 'off (priority -3)'
        # the share of the host its projects may fill, when it is not the whole host (an older portal: nothing)
        assert _cell({'state': 'up', 'total_usable_capacity': 100}, 'state') == 'up'
        assert _cell({'state': 'up', 'total_usable_capacity': 50}, 'state') == 'up (capacity 50%)'
        assert _cell({'state': 'off', 'instructors_only': True, 'priority': '2:12', 'total_usable_capacity': 1},
                     'state') == 'off (instructors, priority 2:12, capacity 1%)'
        # the hosts associated with users and user groups (the Group priority button of the Pool page): where
        # their projects go first, or kept for them alone (an older portal: nothing)
        assert _cell({'state': 'up', 'group_priority': ['3f332635']}, 'state') == 'up (group priority)'
        assert _cell({'state': 'up', 'group_priority': ['3f332635', '0a1b2c3d'], 'group_restricted': True},
                     'state') == 'up (reserved for groups)'
        assert _cell({'state': 'up', 'group_priority': [], 'group_restricted': False}, 'state') == 'up'
        assert _cell({'state': 'off', 'instructors_only': True, 'group_priority': ['3f332635'], 'priority': '2:12'},
                     'state') == 'off (instructors, group priority, priority 2:12)'
        # the free memory (an older agent or portal: none) and a host whose memory takes no more project
        assert _cell({'reachable': True, 'mem_available_mb': 2048}, 'mem_available_mb') == '2.0G'
        assert _cell({'reachable': True}, 'mem_available_mb') == '-'
        assert _cell({'reachable': False, 'mem_available_mb': 2048}, 'mem_available_mb') == ''
        assert _cell({'state': 'up', 'reachable': True, 'memory_room': 0}, 'state') == 'up (memory full)'
        assert _cell({'state': 'up', 'reachable': True, 'memory_room': 1}, 'state') == 'up'
        assert _cell({'state': 'up', 'reachable': True, 'memory_room': None}, 'state') == 'up'
        assert _cell({'state': 'off', 'reachable': False, 'memory_room': 0}, 'state') == 'off'
        # a host whose virtual machine (the kathara-kvm engine) takes no more project
        assert _cell({'state': 'up', 'reachable': True, 'vm_room': 0}, 'state') == 'up (vm full)'
        assert _cell({'state': 'up', 'reachable': True, 'vm_room': 2}, 'state') == 'up'
        assert _cell({'state': 'up', 'reachable': True, 'vm_room': None}, 'state') == 'up'
        assert _cell({'state': 'off', 'reachable': False, 'vm_room': 0}, 'state') == 'off'
        assert _cell({'state': 'up', 'reachable': True, 'cpu_room': 0, 'vm_room': 0}, 'state') == 'up (cpu full, vm full)'

    def test_the_cables_of_a_host_in_the_table(self):
        """`list` says when the cables of a lab would be hubs with an engine of a host (no plugin of
        Kathara with the cable, no cable program of Podman) and when a plugin with the cable is
        not the build the sre of the host installs: in STATE, after the reasons of before."""
        from sreweb.portal.poolctl import _cell, network_problems
        row = {'name': 'x02', 'state': 'up', 'reachable': True, 'projects': 0, 'max_projects': 25}

        def state(**network):
            return _cell({**row, 'network': {engine: {'verdict': verdict} for engine, verdict in network.items()}},
                         'state')
        assert state(kathara='current', podman='cable', **{'kathara-kvm': 'newer'}) == 'up'
        assert state(kathara='no_cable') == 'up (no cable)'
        assert state(kathara='no_plugin') == 'up (no cable)'
        assert state(podman='no_cable', kathara='current') == 'up (no cable)'
        assert state(kathara='unversioned') == 'up (plugin outdated)'
        assert state(**{'kathara-kvm': 'older'}, podman='no_cable') == 'up (no cable, plugin outdated)'
        # a daemon not read, a machine never seen: nothing is said
        assert state(kathara='error', **{'kathara-kvm': 'unknown'}) == 'up'
        assert _cell({**row, 'x11': 1, 'display': False, 'display_configured': True,
                      'network': {'kathara': {'verdict': 'no_cable'}}}, 'state') == 'up (x11 unusable, no cable)'
        # nothing for an unreachable host, nor an agent or a portal older than the key
        assert network_problems({**row, 'reachable': False, 'network': {'kathara': {'verdict': 'no_cable'}}}) == []
        for odd in (None, [], 'no_cable', {'kathara': 'no_cable'}):
            assert network_problems({**row, 'network': odd}) == [], odd
        assert _cell({**row, 'state': 'off', 'reachable': False, 'network': {'kathara': {'verdict': 'no_cable'}}},
                     'state') == 'off'

    def test_x11_unusable_in_the_table(self):
        """A host whose agent.toml asks for the virtual X desktops and whose agent cannot run them
        (the account of the desktops missing: sre1 on 2026-12-08): told in the STATE cell, the
        agent's reason in LAST ERROR, after the one of the saves when both cannot be used."""
        from sreweb.portal.poolctl import table, _cell, x11_unusable, ERROR_WIDTH
        reason = 'display.user sreweb-x11 does not exist'
        unusable = {'name': 'sre1', 'state': 'up', 'reachable': True, 'projects': 1, 'max_projects': 30,
                    'display': False, 'display_configured': True, 'display_error': reason, 'error': ''}
        assert x11_unusable(unusable)
        assert _cell(unusable, 'state') == 'up (x11 unusable)'
        assert _cell(unusable, 'error') == f'x11: {reason}'
        for nothing in ('', None, 5):
            assert _cell({**unusable, 'display_error': nothing}, 'error') == 'x11 unusable', nothing
        line = table([unusable]).splitlines()[1]
        assert line.split()[:4] == ['sre1', 'up', '(x11', 'unusable)'] and line.endswith(f'x11: {reason}')
        # with the saves unusable too: both in STATE, both reasons in LAST ERROR, cut
        both = {**unusable, 'saves': False, 'saves_configured': True, 'saves_error': '/srv/saves/.sre-saves: not found'}
        assert _cell(both, 'state') == 'up (saves unusable, x11 unusable)'
        joined = f'saves: /srv/saves/.sre-saves: not found; x11: {reason}'
        assert _cell(both, 'error') == (joined if len(joined) <= ERROR_WIDTH else joined[:ERROR_WIDTH - 1] + '…')
        # nothing for a host whose desktops run, that does not ask for them, whose agent is
        # older than the keys, or that does not answer (its own error then)
        for row in ({**unusable, 'display': True}, {**unusable, 'display_configured': False},
                    {**unusable, 'display_configured': None},
                    {**unusable, 'reachable': False, 'state': 'off', 'error': 'timeout'}):
            assert not x11_unusable(row), row
            assert 'x11' not in _cell(row, 'state') and 'x11' not in _cell(row, 'error'), row
        assert _cell({**unusable, 'reachable': False, 'state': 'off', 'error': 'timeout'}, 'error') == 'timeout'

    def test_saves_unusable_in_the_table(self):
        """A host whose agent.toml has a directory of the saved projects it cannot use: told in
        the STATE cell, the agent's reason in LAST ERROR (free for a host that answers)."""
        from sreweb.portal.poolctl import table, _cell, saves_unusable, ERROR_WIDTH
        reason = '/srv/saves/.sre-saves: not found (the volume of the saved projects is not mounted, or its marker…)'
        unusable = {'name': 'x07', 'state': 'up', 'reachable': True, 'projects': 1, 'max_projects': 3,
                    'saves': False, 'saves_configured': True, 'saves_error': reason, 'error': ''}
        assert saves_unusable(unusable)
        assert _cell(unusable, 'state') == 'up (saves unusable)'
        cell = _cell(unusable, 'error')
        assert len(cell) == ERROR_WIDTH and cell == ('saves: ' + reason)[:ERROR_WIDTH - 1] + '…'
        assert _cell({**unusable, 'saves_error': 'no marker'}, 'error') == 'saves: no marker'
        # a reason the row lost (it never does: the agent always gives one) still says something
        for nothing in ('', None, 5):
            assert _cell({**unusable, 'saves_error': nothing}, 'error') == 'saves unusable', nothing
        assert _cell({**unusable, 'instructors_only': True, 'preload': 'failed'}, 'state') == \
            'up (preload failed, saves unusable, instructors)'
        line = table([unusable]).splitlines()[1]
        assert line.split()[:4] == ['x07', 'up', '(saves', 'unusable)'] and line.endswith('…')
        # nothing for a host that is not meant to save, that saves, that does not answer (its own
        # error stays), nor for the row of a portal or an agent older than the key
        for row in ({**unusable, 'saves_configured': False, 'saves_error': 'not configured'},
                    {**unusable, 'saves': True, 'saves_error': ''},
                    {k: v for k, v in unusable.items() if k != 'saves_configured'},
                    {**unusable, 'saves_configured': 'yes'}):
            assert not saves_unusable(row), row
            assert _cell(row, 'state') == 'up' and _cell(row, 'error') == '', row
        down = {**unusable, 'state': 'off', 'reachable': False, 'error': 'Cannot connect to host x07'}
        assert not saves_unusable(down)
        assert _cell(down, 'state') == 'off' and _cell(down, 'error') == 'Cannot connect to host x07'

    def test_add_sends_the_priority_only_when_one_is_given(self, capsys):
        """A portal still running older code (synced, not restarted yet) refuses a host entry it
        does not understand: ``add`` without ``--priority`` sends the body it always sent."""
        from sreweb.portal import poolctl
        bodies = []

        def call(method, path, body=None):
            bodies.append((method, path, body))
            return {'name': body['name'], 'state': 'off', 'reachable': False}
        client = types.SimpleNamespace(call=call)
        args = dict(command='add', name='b02', host_url='http://b02', host_token=TOKEN, max_projects=25, mac='',
                    wake_command='', power=False, instructors_only=False, json=False, total_usable_capacity=None)
        assert poolctl._dispatch(client, types.SimpleNamespace(**args, priority=None)) == 0
        assert poolctl._dispatch(client, types.SimpleNamespace(**args, priority=poolctl._priority('1:-3'))) == 0
        assert poolctl._dispatch(client, types.SimpleNamespace(**args, priority=poolctl._priority('0:0'))) == 0
        assert [(method, path) for method, path, _ in bodies] == [('POST', '/api/pool/hosts')] * 3
        assert 'priority' not in bodies[0][2] and bodies[1][2]['priority'] == '1:-3'
        assert bodies[2][2]['priority'] == '0:0'            # given, though the default: sent
        assert poolctl._priority('-7') == '0:-7'            # one integer: that order in group 0
        # the same for the share of the host: sent when given, the default too
        for share in (40, 100):
            assert poolctl._dispatch(client, types.SimpleNamespace(**{**args, 'total_usable_capacity': share},
                                                                 priority=None)) == 0
        assert [body['total_usable_capacity'] for _, _, body in bodies[3:]] == [40, 100]
        assert 'priority' not in bodies[3][2] and poolctl._usable_capacity('100') == 100
        assert set(bodies[0][2]) == {'name', 'url', 'token', 'max_projects', 'mac', 'wake_command', 'power',
                                     'instructors_only'}
        capsys.readouterr()

    def test_preload_hosts(self, capsys):
        """``preload --all``: every reachable host whose agent knows the preload; ``--failed``:
        those whose last preload failed; one POST each, the failures on stderr."""
        from sreweb.portal import poolctl
        rows = [{'name': 'a01', 'reachable': True, 'preload': 'done', 'state': 'up'},
                {'name': 'b02', 'reachable': True, 'preload': 'failed', 'state': 'up'},
                {'name': 'c03', 'reachable': True, 'preload': '', 'state': 'up'},          # an older agent
                {'name': 'd04', 'reachable': False, 'preload': '', 'state': 'off'},
                {'name': 'e05', 'reachable': True, 'preload': 'failed', 'state': 'occupied'}]
        client = types.SimpleNamespace(posts=[])

        def call(method, path):
            if method == 'GET':
                assert path == '/api/pool'
                return rows
            client.posts.append(path)
            name = path.split('/')[4]
            if name == 'e05':
                raise poolctl.CallError("e05 does not answer", 502)
            return {'name': name, 'state': 'up', 'reachable': True, 'preload': 'pending'}
        client.call = call
        assert poolctl.preload_hosts(client, None, failed_only=False, as_json=False) == 1
        assert client.posts == [f'/api/pool/hosts/{n}/preload' for n in ('a01', 'b02', 'e05')]
        captured = capsys.readouterr()
        assert [line.split()[0] for line in captured.out.splitlines()[1:]] == ['a01', 'b02']
        assert 'sre-web-tool: e05: e05 does not answer (502)' in captured.err
        client.posts.clear()
        assert poolctl.preload_hosts(client, None, failed_only=True, as_json=True) == 1
        assert client.posts == ['/api/pool/hosts/b02/preload', '/api/pool/hosts/e05/preload']
        assert [row['name'] for row in json.loads(capsys.readouterr().out)] == ['b02']
        client.posts.clear()
        assert poolctl.preload_hosts(client, ['c03'], failed_only=False, as_json=False) == 0
        assert client.posts == ['/api/pool/hosts/c03/preload']
        capsys.readouterr()
        rows[:] = [rows[2], rows[3]]                            # nobody knows the preload
        assert poolctl.preload_hosts(client, None, failed_only=False, as_json=False) == 1
        assert 'no reachable host whose agent knows the preload' in capsys.readouterr().err
        assert poolctl.preload_hosts(client, None, failed_only=True, as_json=False) == 0
        assert capsys.readouterr().out.strip() == 'no host whose preload failed'

    def test_wait_restarted(self, monkeypatch):
        """``--wait``: a host is back once its agent's uptime is younger than the request; the
        others are reported at the deadline, the rows refreshed."""
        from sreweb.portal import poolctl
        monkeypatch.setattr(poolctl, 'RESTART_POLL', 0.01)
        readings = [[{'name': 'a01', 'reachable': True, 'agent_uptime': 500}, {'name': 'b02', 'reachable': False},
                     {'name': 'c03', 'reachable': True, 'agent_uptime': 500}],
                    [{'name': 'a01', 'reachable': True, 'agent_uptime': 0}, {'name': 'b02', 'reachable': False},
                     {'name': 'c03', 'reachable': True, 'agent_uptime': 501}]]
        client = types.SimpleNamespace(calls=0)

        def call(method, path):
            assert (method, path) == ('GET', '/api/pool')
            client.calls += 1
            return readings[min(client.calls, len(readings)) - 1]
        client.call = call
        sent = time.monotonic() - 2.0      # requests two seconds old (the uptime is rounded to the second)
        rows = [{'name': 'a01', 'state': 'up'}, {'name': 'b02', 'state': 'up'}, {'name': 'c03', 'state': 'up'}]
        failures = poolctl._wait_restarted(client, {'a01': sent, 'b02': sent, 'c03': sent}, 0.2, rows)
        assert sorted(failures) == ['b02: did not come back within 0 s',
                                    'c03: did not restart within 0 s (agent up for 501 s)']
        assert rows[0]['agent_uptime'] == 0 and rows[2]['agent_uptime'] == 501 and client.calls >= 2


class TestCostsPerEngine:
    """`sre-web-tool costs` on a pool that measured projects with two container engines: an
    ENGINE column, empty on the row of the lab itself."""

    def test_the_rows_and_the_column(self):
        from sreweb.portal import poolctl
        labs = [{'lab': 'sre/dhcp.py', 'weight': 15, 'containers': 12, 'mem_mb': 301.0, 'cpu': 0.02, 'samples': 6,
                 'source': 'measured'},
                {'lab': 'sre/dhcp.py', 'engine': 'kathara', 'weight': 15, 'containers': 12, 'mem_mb': 106.0, 'cpu': 0.01,
                 'samples': 3, 'source': 'measured'},
                {'lab': 'sre/dhcp.py', 'engine': 'podman', 'weight': 15, 'containers': 12, 'mem_mb': 301.0, 'cpu': 0.02,
                 'samples': 3, 'source': 'lab'}]
        rows = poolctl.cost_rows(labs)
        assert [row['engine'] for row in rows] == ['', 'kathara', 'podman']
        columns = poolctl.cost_columns(rows)
        assert [title for _key, title in columns] == ['LAB', 'ENGINE', 'WEIGHT', 'CONTAINERS', 'MEMORY', 'CPU',
                                                      'PROJECTS', 'SOURCE']
        lines = poolctl.table(rows, columns).splitlines()
        assert lines[0].split() == ['LAB', 'ENGINE', 'WEIGHT', 'CONTAINERS', 'MEMORY', 'CPU', 'PROJECTS', 'SOURCE']
        assert lines[2].split() == ['sre/dhcp.py', 'kathara', '15', '12', '106M', '0.010', '3', 'measured']
        assert lines[3].split()[-1] == 'lab'

    def test_no_column_on_a_pool_with_one_engine(self):
        from sreweb.portal import poolctl
        rows = poolctl.cost_rows([{'lab': 'sre/dhcp.py', 'weight': 15, 'mem_mb': 75.0, 'cpu': 0.015, 'samples': 0,
                                   'source': 'declared'}])
        assert poolctl.cost_columns(rows) == poolctl.COSTS_COLUMNS


class TestCloseInactiveLabs:
    """``sre-web-tool close-inactive-labs TIME``: the web projects whose owner has not acted for
    TIME are closed through the portal (``POST /api/pool/close-inactive``, a close job in the
    background); the instructors' projects (an owner whose role is not known counting as one)
    and the exam ones only when asked, the Qt GUI's never; ``-n`` / ``--dry-run`` closes
    nothing."""

    DAY = 86400

    def test_close_inactive_labs(self, tmp_path):
        from test_agent_exam import start_by_hand, exam_body
        from sreweb.agent.exam import parse_exam
        from sreweb.portal.bulkclose import CloseJob
        log_file = tmp_path / 'access.log'
        over = {**P.PROXY_OVER, 'admin': {'token': ADMIN}, 'pool': QUIET_POOL, 'limits': {'start_interval': 0},
                'access_log': {'file': str(log_file), 'journal': False}}
        api = '/api/pool/close-inactive'

        def stops() -> list:
            calls = [json.loads(line)['argv'] for line in (tmp_path / 'sre.log').read_text().splitlines()]
            return sorted(argv[-1] for argv in calls if 'stop' in argv)

        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=over, host_over={'max_projects': 8}) as h:
                url = f"http://127.0.0.1:{h.client.port}"
                env = {**os.environ, 'PYTHONPATH': str(SRC)}
                loop = asyncio.get_running_loop()

                async def cli(*args, token=ADMIN):
                    return await loop.run_in_executor(None, lambda: subprocess.run(
                        [sys.executable, '-m', 'sreweb.tool', '--url', url, '--token', token, *args],
                        capture_output=True, text=True, env=env, timeout=120))

                async def start(login, groups='') -> str:
                    resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'},
                                               headers={**P.who(login, groups=groups), **CSRF})
                    assert resp.status == 200, await resp.text()
                    result = json.loads((await resp.text()).splitlines()[-1])
                    assert result['status'] == 'created', result
                    await reservations_consumed(h)
                    return result['running_lab_name']

                alice, bob, carol, eve = [await start(login) for login in ('alice', 'bob', 'carol', 'eve')]
                prof = await start('prof', groups=P.TEACHERS)
                dave = start_by_hand(h, login='dave')       # the Qt GUI of a student: not managed
                await h.agent.registry.tick()
                projects = h.agent.registry.projects
                assert projects[alice].owner_instructor is False and projects[prof].owner_instructor is True
                for rln in (alice, bob, eve, prof, dave):    # nobody acted for two days; carol is at work
                    projects[rln].created_at -= 2 * self.DAY
                projects[bob].exam, _ = parse_exam(exam_body())
                projects[eve].owner_instructor = None        # a project of an older agent

                # the dry run: what would be closed, what is kept and why; nothing stopped
                r = await cli('close-inactive-labs', '--dry-run', '24h')
                assert r.returncode == 0 and r.stderr == '', r.stderr
                lines = r.stdout.splitlines()
                assert lines[0] == 'would close 1 project(s) inactive for 1d00h00 or more:'
                assert lines[1].split() == ['HOST', 'OWNER', 'LAB', 'INACTIVE']
                assert lines[2].split()[:3] == ['a01', 'alice', 'sre@dhcp.py'] and lines[2].split()[3] >= '2d00h00'
                assert lines[3] == "kept: 4 (Qt GUI 1, instructor 1, owner's role unknown 1, exam 1)"
                assert lines[4].split() == ['HOST', 'OWNER', 'LAB', 'INACTIVE', 'REASON']
                assert [line.split()[1] for line in lines[5:9]] == ['dave', 'prof', 'eve', 'bob']
                assert lines[5].split()[3:] == ['-', 'Qt', 'GUI'] and lines[7].endswith("owner's role unknown")
                assert len(lines) == 9
                r = await cli('close-inactive-labs', '-n', '--json', '1d')
                assert r.returncode == 0, r.stderr
                answer = json.loads(r.stdout)
                assert [e['running_lab_name'] for e in answer['selected']] == [alice]
                assert {e['running_lab_name']: e['reason'] for e in answer['kept']} == {
                    dave: 'qt_gui', prof: 'instructor', eve: 'role_unknown', bob: 'exam'}
                assert answer['active'] == 1 and answer['unreachable'] == [] and answer['job'] is None
                assert stops() == [] and len(projects) == 6

                # the real run: the student's project closed, the others kept
                r = await cli('close-inactive-labs', '24h')
                assert r.returncode == 0, r.stderr
                lines = r.stdout.splitlines()
                assert lines[0] == 'closing 1 project(s) inactive for 1d00h00 or more:'
                assert lines[-1] == '1 closed, 0 failed'
                assert stops() == [alice] and alice not in projects
                # the instructors' projects, and the one whose owner's role is not known
                r = await cli('close-inactive-labs', '--instructors', '24h')
                assert r.returncode == 0 and r.stdout.splitlines()[-2:] == ['kept: 2 (Qt GUI 1, exam 1)',
                                                                            '2 closed, 0 failed'], r.stdout
                assert stops() == sorted([alice, eve, prof])
                # the exam project (the evaluation of its exam first, as the Close button does)
                r = await cli('close-inactive-labs', '--exams', '24h')
                assert r.returncode == 0 and r.stdout.splitlines()[-1] == '1 closed, 0 failed', r.stdout
                assert stops() == sorted([alice, bob, eve, prof])
                # nothing more: the project of the Qt GUI is never closed, the active one stays
                r = await cli('close-inactive-labs', '--instructors', '--exams', '1h')
                assert (r.returncode, r.stdout, r.stderr) == (
                    0, 'nothing to close (no project inactive for 1h00 or more that is not kept)\n'
                       'kept: 1 (Qt GUI 1)\n', '')
                assert set(projects) == {carol, dave}
                # carol's turn once she has not acted for long enough
                projects[carol].last_action_at = time.time() - 7200
                r = await cli('close-inactive-labs', '90m')
                assert r.returncode == 0 and r.stdout.splitlines()[-1] == '1 closed, 0 failed', r.stdout
                assert set(projects) == {dave}

                # the token only: nobody (403 without the CSRF header, 401 with it), a wrong
                # token, an instructor's session
                body = {'inactive': 60}
                assert (await h.client.post(api, json=body)).status == 403
                assert (await h.client.post(api, json=body, headers=CSRF)).status == 401
                assert (await h.client.post(api, json=body, headers=auth('x' * 32))).status == 401
                assert (await h.client.get(api)).status == 401
                teacher = {**P.who('prof', groups=P.TEACHERS), **CSRF}
                assert (await h.client.post(api, json=body, headers=teacher)).status == 401
                for bad in ({}, {'inactive': 0}, {'inactive': '24h'}, {'inactive': 60, 'exams': 'yes'},
                            {'inactive': 60, 'all': True}):
                    resp = await h.client.post(api, json=bad, headers=auth(ADMIN))
                    assert resp.status == 400, bad
                resp = await h.client.post(api, data='not json', headers=auth(ADMIN))
                assert resp.status == 400
                # while a close of the tool runs: refused, the dry run answered
                job = CloseJob('sre-web-tool', 1, time.time(), pending={('a01', 'x')})
                h.portal.routes.bulk_close._jobs['sre-web-tool'] = job
                resp = await h.client.post(api, json=body, headers=auth(ADMIN))
                assert resp.status == 409 and 'still running' in (await resp.json())['error']
                resp = await h.client.post(api, json={**body, 'dry_run': True}, headers=auth(ADMIN))
                assert resp.status == 200 and (await resp.json())['job'] is None
                r = await cli('close-inactive-labs', '1h')
                assert r.returncode == 1 and 'still running (409)' in r.stderr
                resp = await h.client.get(api, headers=auth(ADMIN))
                assert (await resp.json())['job']['running'] is True
                job.finished_at = time.time()
            # each call is an admin line of the connection log, with what was asked and its count
            lines = [parse_line(l) for l in log_file.read_text().splitlines()]
            asked = [(l['status'], l.get('count'), l.get('kept'), l.get('instructors'), l.get('exams'), l.get('dry_run'))
                     for l in lines if l['event'] == 'admin' and l['path'] == api]
            assert asked[:7] == [('200', '1', '4', '0', '0', '1'), ('200', '1', '4', '0', '0', '1'),
                                 ('202', '1', '4', '0', '0', '0'), ('202', '2', '2', '1', '0', '0'),
                                 ('202', '1', '1', '0', '1', '0'), ('200', '0', '1', '1', '1', '0'),
                                 ('202', '1', '1', '0', '0', '0')]
            assert not any(l['event'] == 'admin' and l['method'] == 'GET' for l in lines)
        run(go())


# -- what the terminal of the administrator is given ---------------------------------------------
#
# Much of what ``sre-web-tool`` prints was said by somebody else: the reason an agent gives for
# what it cannot do, the error of a host, a login, the name of a lab.  None of it reaches the
# terminal as it is (the security review of 2026-12-24, finding A15): every character that is
# not printable is written as its escape, so that a host neither clears the screen, nor writes
# over a line, nor adds one.

#: What a text may hold: a screen erased, the title of the window set, a bell, an 8-bit control
#: sequence, a line written over, line breaks of three kinds, a text turned right to left, DEL, NUL.
POISON = '\x1b[2J\x1b]0;owned\x07\x9b31m\rroot: ok\n\x85\u2028\u202e\x7f\x00'
#: The texts the tool decides on (which lines it prints, which host a row is): they are the
#: portal's own, and changing them would change what is printed, not how.
DECIDING = ('name', 'state', 'prune', 'preload', 'capacity')
GROUP_ID = '0123abcd'


def poisoned(document, but=()):
    """*document* with ``POISON`` at the end of each of its texts (the names of the hosts that
    are the keys of ``trimmed`` too), but those of the keys *but*."""
    if isinstance(document, str):
        return document + POISON
    if isinstance(document, list):
        return [poisoned(item, but) for item in document]
    if isinstance(document, dict):
        out = {}
        for key, value in document.items():
            if key == 'trimmed' and isinstance(value, dict):
                out[key] = {name + POISON: count for name, count in value.items()}
            else:
                out[key] = value if key in but else poisoned(value, but)
        return out
    return document


def tool_answers() -> dict:
    """What a portal answers the tool, with something for every line and every cell it prints:
    ``{(method, end of the path): answer}``, the first that matches."""
    from sreweb.portal import closeinactive as CI, hintstore as HS
    rows = [{'name': 'a01', 'state': 'up', 'reachable': True, 'projects': 2, 'max_projects': 10, 'load1': 0.5,
             'mem_available_mb': 2048, 'cpu_used': 1.0, 'cpu_capacity': 4.0, 'terminals': 3,
             'occupied_by': ['session:alice', 'bob'], 'uptime': 3700, 'agent_uptime': 100000, 'source': 'config',
             'saves_configured': True, 'saves': False, 'saves_error': 'the volume is not mounted',
             'display_configured': True, 'display': False, 'display_error': 'no account for the desktops',
             'priority': '1:2', 'preload': 'failed', 'prune': 'done', 'prune_removed': 3, 'prune_freed_mb': 2048,
             'prune_not_removed': 1, 'prune_error': ''},
            {'name': 'b02', 'state': 'up', 'reachable': True, 'projects': 0, 'max_projects': 10, 'terminals': 0,
             'agent_uptime': 100000, 'source': 'added', 'preload': 'failed', 'prune': 'failed',
             'prune_error': 'the store is locked'},
            {'name': 'c03', 'state': 'up', 'reachable': True, 'projects': 0, 'max_projects': 10, 'terminals': 0,
             'agent_uptime': 100000, 'source': 'added', 'preload': 'failed', 'prune': 'running'},
            {'name': 'd04', 'state': 'off', 'reachable': False, 'max_projects': 10, 'source': 'config',
             'occupied_by': ['carol'], 'error': 'Cannot connect to host d04', 'preload': '', 'prune': ''}]
    status = {'spare_projects': 12, 'wanted_spare': 10, 'awake': 3, 'min_hosts_up': 1, 'active_hours': '08:00-19:00',
              'active_now': True, 'waking': ['d04'], 'idle_host_timeout': '30m', 'project_memory_mb': 600,
              'memory_full': ['a01'], 'capacity': 'resources', 'reference': {'mem_mb': 600, 'cpu': 0.25},
              'cpu_full': ['a01'], 'vm_full': ['c03'], 'vm_memory_reserve_mb': 1024, 'cpu_target': 0.8,
              'weight_unit': {'mem_mb': 300, 'cpu': 0.1}, 'memory_reserve_mb': 2048, 'max_preloads': 2,
              'preloading': ['a01'], 'preload_queued': 1, 'preload_failed': 0, 'pruning': ['c03'], 'prune_failed': 1,
              HS.STATUS_KEY: {HS.STATUS_TRANSFER: True, HS.STATUS_DIRECTORY: '/var/lib/sre-web/hints',
                              HS.STATUS_ERROR: 'No space left on device', HS.STATUS_KEEP: 3600,
                              HS.STATUS_SILENT: ['b02'], HS.STATUS_TRIMMED: {'a01': 12}, HS.STATUS_CUT: ['a01'],
                              HS.STATUS_LEVELS: 5, HS.STATUS_STUDENTS: 2, HS.STATUS_GIVEN: 1},
              'state_error': 'Permission denied', 'state_file': '/var/lib/sre-web/pool.json'}
    pair = {'mem_mb': 600, 'cpu': 0.25}
    costs = {'default': pair, 'weight_unit': pair, 'measured_unit': pair, 'error': 'Read-only file system',
             'file': '/var/lib/sre-web/costs.json',
             'labs': [{'lab': 'sre/dhcp.py', 'engine': '', 'weight': 1, 'containers': 4, 'mem_mb': 512, 'cpu': 0.125,
                       'samples': 12, 'source': 'measured'},
                      {'lab': 'sre/dhcp.py', 'engine': 'podman', 'weight': 1, 'containers': 4, 'mem_mb': 400,
                       'cpu': 0.1, 'samples': 3, 'source': 'measured'}]}
    groups = {'group_priorities': [{'id': GROUP_ID, 'groups': ['custom:tp1'], 'logins': ['alice'], 'hosts': ['a01'],
                                    'restricted': True, 'created_by': 'prof', 'created_at': 1800000000}]}
    entry = {CI.KEY_HOST: 'a01', CI.KEY_OWNER: 'bob', CI.KEY_LAB: 'sre/dhcp.py', CI.KEY_INACTIVE: 90000}
    kept = [{**entry, CI.KEY_REASON: CI.REASON_INSTRUCTOR}, {**entry, CI.KEY_REASON: 'a reason of tomorrow'}]
    job = {'running': False, 'closed': 1, 'failed': 2, 'total': 3, 'done': 3,
           'errors': [{'host': 'a01', 'rln': '20261224100000@@@sre@dhcp.py@@@bob', 'error': 'sre stop: status 1'}]}

    def closing(method, path, body):
        return {CI.ANSWER_SELECTED: [entry], CI.ANSWER_KEPT: kept, CI.ANSWER_UNREACHABLE: ['d04'],
                CI.ANSWER_JOB: None if body[CI.BODY_DRY_RUN] else job}

    def row(method, path, body):
        """The row of the host a request names: the one added, else the one of the path."""
        name = body['name'] if path.endswith('/hosts') else path.split('/')[-2]
        return next((r for r in rows if r['name'].startswith(name)), {**rows[1], 'name': name})
    return {('GET', '/api/pool'): rows, ('GET', '/status'): status, ('GET', '/costs'): costs,
            ('POST', '/reset-settings'): {'reset': ['a01', 'b02']},
            ('GET', '/group-priorities'): groups, ('DELETE', '/group-priorities'): {'removed': [GROUP_ID]},
            ('DELETE', '/hints'): {'forgotten': 4}, ('POST', '/close-inactive'): closing,
            ('DELETE', ''): None, ('POST', ''): row}


class ScriptedPortal:
    """In place of the client of the tool: the answers of ``tool_answers()``, as they are or
    changed by *change*; a request of *refused* (the ends of paths) is, with *message*."""

    def __init__(self, change=lambda document: document, refused=(), message='refused'):
        self.answers, self.change, self.refused, self.message = tool_answers(), change, refused, message

    def call(self, method, path, body=None):
        from sreweb.portal.poolctl import CallError
        path = path.partition('?')[0]
        if path.endswith(tuple(self.refused)):
            raise CallError(self.message, 409)
        for (verb, end), answer in self.answers.items():
            if verb == method and path.endswith(end):
                return self.change(answer(method, path, body) if callable(answer) else answer)
        raise AssertionError(f"a request the tool was not expected to send: {method} {path}")


#: Every command of the tool, with the options that make it print the most.
TOOL_COMMANDS = [
    ['list'], ['status'], ['costs'], ['add', 'e05', '--url', 'http://e05:8451', '--token', TOKEN], ['remove', 'b02'],
    ['enable', 'a01'], ['disable', 'a01'], ['wake', 'd04'], ['poweroff', 'a01'], ['drain', 'a01'],
    ['allow-local-drain', 'a01'], ['forbid-local-drain', 'a01'], ['priority', 'a01', '1:2'],
    ['usable-capacity', 'a01', '50'], ['reset-settings'], ['group-priorities'], ['remove-group-priorities', '--all'],
    ['remove-group-priorities', GROUP_ID], ['remove-group-priorities', '--group', 'custom:tp1'],
    ['restart', 'a01'], ['restart', '--all', '--wait', '--timeout', '0.05'], ['preload', 'a01'], ['preload', '--all'],
    ['preload', '--failed'], ['prune-images', 'a01'], ['prune-images', '--all', '--wait', '--timeout', '0.05'],
    ['close-inactive-labs', '-n', '1d'], ['close-inactive-labs', '1d'], ['forget-hints', '--all'],
    ['forget-hints', '--user', 'bob', '--lab', 'sre/dhcp.py']]
#: Those that print nothing of an answer: what the command line named, or a count.
SAY_NOTHING_OF_AN_ANSWER = [['remove', 'b02'], ['remove-group-priorities', GROUP_ID],
                            ['remove-group-priorities', '--group', 'custom:tp1'], ['forget-hints', '--all'],
                            ['forget-hints', '--user', 'bob', '--lab', 'sre/dhcp.py']]
#: The commands whose every request is refused: what the portal says is printed too.
REFUSED_COMMANDS = [['list'], ['restart', '--all'], ['prune-images', 'a01', '--wait'], ['preload', 'a01'],
                    ['remove-group-priorities', GROUP_ID], ['close-inactive-labs', '1d'], ['forget-hints', '--all']]


class TestWhatTheTerminalIsGiven:
    @pytest.fixture(autouse=True)
    def no_wait(self, monkeypatch):
        from sreweb.portal import poolctl
        monkeypatch.setattr(poolctl, 'RESTART_POLL', 0.01)
        monkeypatch.setattr(poolctl, 'CLOSE_POLL', 0.01)

    @staticmethod
    def tool(monkeypatch, capsys, command: list, portal: ScriptedPortal, *more) -> tuple:
        """``sre-web-tool`` run on *portal*: its status, its lines on stdout, those on stderr."""
        from sreweb.portal import poolctl
        monkeypatch.setattr(poolctl, 'PoolClient', lambda url, token, cafile='': portal)
        capsys.readouterr()
        status = poolctl.main(['--url', 'http://portal', '--token', ADMIN, *command, *more], '/nowhere/web.toml')
        said = capsys.readouterr()
        return status, said.out.split('\n')[:-1], said.err.split('\n')[:-1]

    def test_shown(self):
        from sreweb.portal.poolctl import shown
        assert shown('a01 up (drain) 2/10 Émile 12.3G 日本 …') == 'a01 up (drain) 2/10 Émile 12.3G 日本 …'
        assert shown(POISON) == r'\x1b[2J\x1b]0;owned\x07\x9b31m\rroot: ok\n\x85\u2028\u202e\x7f\x00'
        assert shown('a\tb\x0b\x0c\x1c\xa0c\u200b\u2066\ufeff\ud800\U000e0001') == \
            r'a\tb\x0b\x0c\x1c\xa0c\u200b\u2066\ufeff\ud800\U000e0001'
        assert shown(12) == '12' and shown(None) == 'None' and shown('') == ''
        for text in (POISON, 'plain', r'a\nb', 'a\\\nb'):      # said twice: said once
            assert shown(shown(text)) == shown(text) and shown(text).isprintable()

    def test_say_and_the_tables(self, capsys):
        from sreweb.portal.poolctl import say, say_table, table, json_text
        say('one\ntwo', 'three\r', file=sys.stderr)
        say()
        assert capsys.readouterr() == ('', 'one\\ntwo\nthree\\r\n')
        rows = [{'name': 'a01\nb02  up', 'state': 'up', 'reachable': False, 'error': 'down\x1b[1A\x1b[2K', 'source': 'c'}]
        lines = table(rows).split('\n')
        assert len(lines) == 2 and lines[1].startswith('a01\\nb02  up  up ') and '\\x1b[1A\\x1b[2K' in lines[1]
        # the columns are as wide as what is printed
        state = lines[0].index('STATE')
        assert state == len('a01\\nb02  up') + 2 and lines[1][state:state + 3] == 'up '
        say_table(rows)
        assert capsys.readouterr().out.split('\n')[:-1] == lines
        # --json: ASCII alone, and the same document
        document = {'error': POISON, 'names': ['Émile', '\x7f']}
        assert json_text(document).isascii() and json.loads(json_text(document)) == document
        assert all(line.isprintable() for line in json_text(document).split('\n'))

    def test_nothing_of_the_tool_goes_around_it(self):
        """Every line the tool prints is one of ``say()`` or the JSON of ``say_json()``: the module
        calls ``print`` there and nowhere else, and writes to no stream by itself."""
        import ast
        source = (SRC / 'sreweb' / 'portal' / 'poolctl.py').read_text(encoding='utf-8')
        where = []
        for function in ast.walk(ast.parse(source)):
            if isinstance(function, ast.FunctionDef):
                where += [function.name for node in ast.walk(function)
                          if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'print']
        assert sorted(where) == ['say', 'say_json']
        calls = [node for node in ast.walk(ast.parse(source))
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'print']
        assert len(calls) == 2          # none outside a function either
        assert not re.search(r'std(out|err)\.(write|buffer)|os\.write', source)

    @pytest.mark.parametrize('command', TOOL_COMMANDS, ids=' '.join)
    def test_each_command(self, monkeypatch, capsys, command):
        """The texts of the answers with everything a terminal obeys: the same lines as without,
        in number, none with a character that is not printable, and what was sent is there to
        read.  Then the same with the texts the tool decides on."""
        status, out, err = self.tool(monkeypatch, capsys, command, ScriptedPortal())
        assert out + err and all(line.isprintable() for line in out + err), (out, err)
        portal = ScriptedPortal(lambda document: poisoned(document, DECIDING))
        odd_status, odd_out, odd_err = self.tool(monkeypatch, capsys, command, portal)
        assert (odd_status, len(odd_out), len(odd_err)) == (status, len(out), len(err)), (odd_out, odd_err)
        assert all(line.isprintable() for line in odd_out + odd_err), (odd_out, odd_err)
        if command not in SAY_NOTHING_OF_AN_ANSWER:
            assert '\\x1b[2J' in ''.join(odd_out + odd_err) and '\\u202e' in ''.join(odd_out + odd_err)
        _, all_out, all_err = self.tool(monkeypatch, capsys, command, ScriptedPortal(poisoned))
        assert all(line.isprintable() for line in all_out + all_err), (all_out, all_err)

    @pytest.mark.parametrize('command', [c for c in TOOL_COMMANDS if c[0] != 'remove'], ids=' '.join)
    def test_each_command_as_json(self, monkeypatch, capsys, command):
        """``--json``: a document in ASCII, which says what the portal answered as it did."""
        _, out, _ = self.tool(monkeypatch, capsys, command, ScriptedPortal(), '--json')
        plain = json.loads('\n'.join(out))
        _, out, err = self.tool(monkeypatch, capsys, command, ScriptedPortal(lambda d: poisoned(d, DECIDING)), '--json')
        assert all(line.isprintable() and line.isascii() for line in out + err), (out, err)
        if command[0] == 'remove-group-priorities' and '--all' not in command:
            json.loads('\n'.join(out))      # the ids of the command line, not an answer
        else:
            assert json.loads('\n'.join(out)) == poisoned(plain, DECIDING)

    @pytest.mark.parametrize('command', REFUSED_COMMANDS, ids=' '.join)
    def test_what_the_portal_refuses_with(self, monkeypatch, capsys, command):
        """The message of a refusal often holds what a host answered."""
        refused = ('/api/pool', '/restart', '/prune-images', '/preload', GROUP_ID, '/close-inactive', '/hints')
        status, out, err = self.tool(monkeypatch, capsys, command, ScriptedPortal(refused=refused))
        assert status == 1 and err and all(line.startswith('sre-web-tool: ') for line in err)
        portal = ScriptedPortal(refused=refused, message='a01 answered: ' + POISON)
        odd = self.tool(monkeypatch, capsys, command, portal)
        assert (odd[0], len(odd[1]), len(odd[2])) == (1, len(out), len(err))
        assert all(line.isprintable() for line in odd[1] + odd[2]) and '\\x1b[2J' in ''.join(odd[2])
