"""Tests of the portal (sreweb.portal): session cookie, anonymous login, the proxy mode (the
identity in the headers of a trusted reverse proxy), CSRF, ownership, pool placement, rate
limits, and the relay to a real agent running the fake sre of tests/mock_sre.py."""
import asyncio
import json
import logging
import re
import stat
import sys
import time
import types
import urllib.parse
from pathlib import Path

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv` (or pip install aiohttp jinja2 aiohttp-jinja2 ldap3 in the venv)")
pytest.importorskip('aiohttp_jinja2', reason="aiohttp_jinja2 is not installed: the web front-end needs it: run `make venv` (or pip install aiohttp jinja2 aiohttp-jinja2 ldap3 in the venv)")
from aiohttp.test_utils import TestServer, TestClient  # noqa: E402

from SRE import params
from sreweb import identity as ident
from sreweb.agent.app import Agent, TERMINAL_SUBPROTOCOL, DISPLAY_SUBPROTOCOL
from sreweb.config import agent_config_from_dict, web_config_from_dict
from sreweb.identity import Identity
from sreweb.portal import session as S
from sreweb.portal.accesslog import parse_line, ALL_EVENTS
from sreweb.portal.ratelimit import RateLimiter
from sreweb.portal.app import Portal
from sreweb.portal.pool import Pool, PoolError, HostStatus, NO_ROOM_FRESH
from sreweb.portal.relay import RELAYED_POLICY
from sreweb.portal import routes as routes_module
from sreweb.portal.routes import LOGIN_BODY_LIMIT, LOGIN_MAX_FIELDS, form_fields
from sreweb.config import HostConfig
from test_agent_api import FIRST_DISPLAY, display_user       # noqa: E402  (its display numbers, the [display] user as root)
from mock_sre import STUB_DATA, STUB_DATA_TYPE, STUB_DATA_SECRET, archives_suffix   # noqa: E402
from web_server import ServerAsRun                              # noqa: E402

MOCK = Path(__file__).parent / 'mock_sre.py'
MOCK_XVNC = Path(__file__).parent / 'mock_xvnc.py'
TOKEN = 't' * 32
SECRET = 's' * 32
CSRF = {S.CSRF_HEADER: S.CSRF_VALUE}
TEXT_HASH = 'f7fd58354131624a690845418e983a8dbd470b2140ae8565a094ae322bf11b45'
TEACHERS = 'cn=teachers,ou=groups,dc=example,dc=org'
# proxy mode: the test client is the trusted peer (TestServer binds 127.0.0.1); web_over replaces the whole auth dict
PROXY_OVER = {'auth': {'mode': 'proxy', 'proxy': {'instructor_groups': [TEACHERS], 'header_group': 'X-Remote-Group'}},
              'trusted_proxies': ['127.0.0.1', '::1']}

TEMPLATES = {
    'login.html': '<html lang="{{ language }}"><title>Login</title>{{ auth_mode }} {{ error }}'
                  '{% for code, name in languages %}<option>{{ code }}</option>{% endfor %}'
                  '{% if site.logo_url %}<img src="{{ site.logo_url }}">{% endif %}[{{ site.name }}]'
                  '<theme {{ theme }} {{ theme_media }}></html>',
    'projects.html': '<html><title>Projects</title>{{ identity.login }} webconf={{ webconf }} '
                     'private={{ webconf_private }}<theme {{ theme }} {{ theme_media }}></html>',
    'webconf_left.html': '<html><title>Left</title>{{ webconf_id }}</html>',
    'open.html': '<html><title>Open</title>{{ identity.login }}</html>',
    'project.html': '<html><title>Project</title>{{ host }} {{ rln }} {{ api_base }} {{ _("Schema") }}</html>',
    'watch.html': '<html><title>Watch</title>{{ identity.login }} {{ instructor }} {{ groups }}</html>',
    'pool.html': '<html><title>Pool</title>{{ identity.login }} {{ instructor }}</html>',
    'users.html': '<html><title>Users</title>{{ identity.login }} {{ instructor }} {{ administrator }} '
                  'directory={{ users_directory }} sessions={{ users_sessions }} '
                  'archives={{ users_archives }} {{ group_sources }}</html>',
    'history.html': '<html><title>History</title>{{ identity.login }} {{ administrator }} {{ history_database }} '
                    '{{ events | length }}</html>',
    'archives.html': '<html><title>Archives</title>{{ identity.login }} {{ instructor }} {{ archives_database }} '
                     '{{ groups }}</html>',
    'groups.html': '<html><title>Groups</title>{{ identity.login }} {{ instructor }} {{ groups_directory }} '
                   '{{ groups_database }} {{ group_sources }}</html>',
    'saves.html': '<html><title>Saved projects</title>{{ identity.login }} {{ instructor }} saves={{ saves }}</html>',
    'exams.html': '<html><title>Exams</title>{{ identity.login }} {{ instructor }} {{ exams_database }} '
                  '{{ exams_available }} {{ exam_defaults.lead }} {{ exam_defaults.pre_start }} '
                  '{{ exam_defaults.eval_interval }}</html>',
}


def run(coro):
    return asyncio.run(coro)


def who(login, fullname='', email='', groups='', group='') -> dict:
    """The identity headers Apache sets in proxy mode (the defaults of [auth.proxy], and the
    X-Remote-Group of PROXY_OVER)."""
    return {'X-Remote-User': login, 'X-Remote-Name': fullname, 'X-Remote-Email': email, 'X-Remote-Groups': groups,
            'X-Remote-Group': group}


def real_agent(directory, pub, mock_env, agent_over) -> Agent:
    """A real agent on a fake sre of its own, written in *directory*; *pub*: its public
    directory.  Every call of that fake sre is logged in ``<directory>/sre.log``."""
    (pub / 'projects').mkdir(parents=True)
    exe = directory / 'sre'
    exe.write_text(f'#!/bin/sh\nexec "{sys.executable}" -W ignore "{MOCK}" "$@"\n')
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    env = {'SRE_PUB_DIR': str(pub), 'MOCK_SRE_LOG': str(directory / 'sre.log'), **(mock_env or {})}
    cfg = agent_config_from_dict({'token': TOKEN, 'sre_exe': str(exe), 'poll_interval': 0.05,
                                  'state_dir': str(directory / 'web-agent'), 'occupied_check': 'never',
                                  **(agent_over or {})},
                                 sre_exe=str(exe), state_dir='')   # never: the sessions of the test host
    # the engines of the agent are those of its fake sre (MOCK_ENGINES; Kathara alone by default)
    agent = Agent(cfg, pub_dir=str(pub), projects_dir=str(pub / 'projects'), localedirs=[],
                  hostname='pool1', extra_env=env,
                  # with the suffixes the fake sre is told, as the agent of a host reads its params.py
                  archive_dirs=[str(pub / 'archives') + archives_suffix(env)],
                  engines=json.loads(env['MOCK_ENGINES']) if 'MOCK_ENGINES' in env else ['kathara'])
    # never the unit the test process may run in (a CI runner): a restart needs restart_command here
    agent.cgroup_file = str(directory / 'no-cgroup')
    return agent


def creations(directory) -> int:
    """The `sre start` / `sre restore` calls the agent written in *directory* made."""
    log = directory / 'sre.log'
    if not log.exists():
        return 0
    calls = [json.loads(line)['argv'] for line in log.read_text().splitlines()]
    return sum(1 for argv in calls if 'start' in argv or 'restore' in argv)


class Harness:
    """A real agent on the fake sre, and a portal whose only host is that agent (a01).
    *second*: the environment of the fake sre of a second real agent, the host a02, which
    comes after a01 among the hosts without project (priority 0:1)."""

    #: The server of the portal and of each agent; ``HarnessAsRun`` takes the one that keeps a
    #: handler whose client left, as the daemons do.
    server_class = TestServer

    def __init__(self, tmp_path, *, auth_mode='anonymous', mock_env=None, web_over=None, hosts=1, agent_over=None,
                 role_resolver=None, host_over=None, db_connect=None, directory_listing=None, second=None):
        self.tmp = tmp_path
        self.role_resolver = role_resolver
        self.db_connect = db_connect           # the (connect, transient) pair of a fake access database
        self.directory_listing = directory_listing   # a fake groups.DirectoryListing (the Groups page)
        self.host_over = host_over or {}       # merged into the [[hosts]] entry of the agent (a01)
        self.pub = tmp_path / 'pub'
        self.agent = real_agent(tmp_path, self.pub, mock_env, agent_over)
        self.second_dir = tmp_path / 'second'
        self.second_agent = None
        if second is not None:
            self.second_dir.mkdir()
            self.second_agent = real_agent(self.second_dir, self.second_dir / 'pub', second, agent_over)
        self.second_server = None
        self.web_dir = tmp_path / 'web'
        (self.web_dir / 'templates').mkdir(parents=True)
        (self.web_dir / 'static').mkdir()
        (self.web_dir / 'static' / 'x.css').write_text('body {}')
        for name, text in TEMPLATES.items():
            (self.web_dir / 'templates' / name).write_text(text)
        self.auth_mode = auth_mode
        self.web_over = web_over or {}
        self.hosts = hosts
        self.agent_server = None
        self.portal = None
        self.client = None

    async def __aenter__(self):
        self.agent_server = self.server_class(self.agent.make_app())
        await self.agent_server.start_server()
        url = f"http://127.0.0.1:{self.agent_server.port}"
        hosts = [{'name': 'a01', 'url': url, 'token': TOKEN, 'max_projects': 3, **self.host_over}]
        if self.second_agent is not None:
            self.second_server = self.server_class(self.second_agent.make_app())
            await self.second_server.start_server()
            hosts.append({'name': 'a02', 'url': f"http://127.0.0.1:{self.second_server.port}", 'token': TOKEN,
                          'max_projects': 3, 'priority': '0:1'})
        if self.hosts > 1:
            hosts.append({'name': 'down', 'url': 'http://127.0.0.1:9', 'token': TOKEN, 'max_projects': 3})
        cfg = web_config_from_dict({'secret': SECRET, 'auth': {'mode': self.auth_mode},
                                    'pool': {'poll_interval': 0.1}, 'hosts': hosts, **self.web_over})
        self.portal = Portal(cfg, web_dir=str(self.web_dir), localedirs=[], role_resolver=self.role_resolver,
                             db_connect=self.db_connect, directory_listing=self.directory_listing)
        self.client = TestClient(self.server_class(self.portal.make_app()))
        await self.client.start_server()
        return self

    async def __aexit__(self, *exc):
        await self.client.close()
        await self.agent_server.close()
        if self.second_server is not None:
            await self.second_server.close()

    async def login(self, display_name='Alice', language='fr'):
        resp = await self.client.post('/api/login', json={'display_name': display_name, 'language': language},
                                      headers=CSRF)
        assert resp.status == 200, await resp.text()
        return (await resp.json())['identity']

    async def start(self, lab='sre/dhcp.py', **body) -> dict:
        resp = await self.client.post('/api/projects', json={'lab': lab, **body}, headers=CSRF)
        assert resp.status == 200, await resp.text()
        lines = [json.loads(l) for l in (await resp.text()).splitlines()]
        return lines[-1]

    async def start_refused(self, lab='sre/dhcp.py', **body) -> tuple:
        """A start the portal refuses before the relay: (status, the JSON error)."""
        resp = await self.client.post('/api/projects', json={'lab': lab, **body}, headers=CSRF)
        assert resp.status != 200, await resp.text()
        return resp.status, await resp.json()


class HarnessAsRun(Harness):
    """The harness for a browser that leaves in the middle of an answer: neither the portal nor
    the agent has its handler cancelled then (``web_server.py``), as under ``web.run_app``."""

    server_class = ServerAsRun


class TestRateLimiter:
    def test_take_and_give_back(self):
        rl = RateLimiter()
        assert rl.take_every('start', 'a', 30, now=100) == (0.0, None)
        assert rl.take_every('start', 'a', 30, now=110) == (20.0, None)    # refused: nothing to give back
        rl.give_back('start', 'a', None)                                  # the take of 100, undone
        assert rl.allow_every('start', 'a', 30, now=110) == 0
        wait, previous = rl.take_every('start', 'a', 30, now=150)
        assert (wait, previous) == (0.0, 110)
        rl.give_back('start', 'a', previous)                              # back to the stamp of 110
        assert rl.allow_every('start', 'a', 30, now=130) == 10
        assert rl.allow_every('start', 'b', 30, now=130) == 0             # another key

    def test_a_slot_that_can_no_longer_refuse_is_forgotten(self):
        """Each key ever seen kept its entry for the life of the portal."""
        rl = RateLimiter()
        for n in range(50):
            assert rl.allow_every('eval', f'user{n}', 10, now=100) == 0
        assert rl.allow_every('start', 'a', 300, now=100) == 0
        assert len(rl._last) == 51
        # less than a minute after the last sweep nothing is looked at
        assert rl.allow_every('eval', 'late', 10, now=155) == 0 and len(rl._last) == 52
        # then every slot as old as the interval of its kind goes; those that still refuse stay
        assert rl.allow_every('eval', 'user0', 10, now=161) == 0
        assert set(rl._last) == {('eval', 'late'), ('eval', 'user0'), ('start', 'a')}
        assert rl.allow_every('eval', 'late', 10, now=161) == 4           # taken at 155
        assert rl.allow_every('start', 'a', 300, now=161) == 239          # taken at 100
        assert rl.allow_every('eval', 'x', 10, now=221) == 0
        assert set(rl._last) == {('eval', 'x'), ('start', 'a')}
        # a slot exactly as old as its interval allows, as an absent one does: it goes
        assert rl.allow_every('eval', 'y', 10, now=400) == 0              # the start slot of 100 is 300 s old
        assert set(rl._last) == {('eval', 'y')}
        assert rl.allow_every('start', 'a', 300, now=400) == 0
        # what a start gives back after a sweep took the slot it would have replaced
        wait, previous = rl.take_every('start', 'b', 300, now=401)
        assert (wait, previous) == (0.0, None)
        rl.give_back('start', 'b', previous)
        assert ('start', 'b') not in rl._last and rl.allow_every('start', 'b', 300, now=402) == 0

    def test_a_counter_without_a_recent_stamp_is_forgotten(self):
        rl = RateLimiter()
        for n in range(50):
            assert rl.allow_per_minute('login', f'10.0.0.{n}', 2, now=100)
        assert rl.allow_per_minute('login', '10.0.0.0', 2, now=130)
        assert not rl.allow_per_minute('login', '10.0.0.0', 2, now=131)   # two in the minute
        assert len(rl._counts) == 50
        assert rl.allow_per_minute('login', '192.0.2.1', 2, now=161)      # a sweep: the stamps of 100 are out
        assert set(rl._counts) == {('login', '10.0.0.0'), ('login', '192.0.2.1')}
        assert rl.allow_per_minute('login', '10.0.0.0', 2, now=162)       # the stamp of 130 still counts
        assert not rl.allow_per_minute('login', '10.0.0.0', 2, now=163)

    def test_forgetting_changes_no_answer(self):
        """The same calls on a limiter that never forgets give the same answers."""
        import random

        class Keeps(RateLimiter):
            def _sweep(self, now):
                pass
        intervals = {'eval': 10, 'start': 30, 'save': 120}
        for seed in range(20):
            rnd = random.Random(seed)
            real, kept, now, taken = RateLimiter(), Keeps(), 1000.0, []
            for _ in range(600):
                now += rnd.choice((0.0, 0.5, 3, 11, 29, 45, 70, 200))
                kind, key = rnd.choice(sorted(intervals)), f'u{rnd.randrange(6)}'
                what = rnd.randrange(5)
                if what == 0:
                    limit = 3
                    assert real.allow_per_minute('login', key, limit, now) == kept.allow_per_minute('login', key, limit, now)
                elif what == 1 and taken:
                    # a start that made nothing gives its slot back, in both
                    kind, key, mine, theirs = taken.pop()
                    real.give_back(kind, key, mine)
                    kept.give_back(kind, key, theirs)
                else:
                    (wait, mine), (expected, theirs) = (real.take_every(kind, key, intervals[kind], now),
                                                        kept.take_every(kind, key, intervals[kind], now))
                    assert wait == expected, (seed, kind, key, now)
                    if not wait and what == 2:
                        taken = [t for t in taken if t[:2] != (kind, key)] + [(kind, key, mine, theirs)]
            assert len(real._last) <= len(kept._last) and len(real._counts) <= len(kept._counts)
        assert len(real._last) < len(kept._last)

    def test_a_kind_asked_with_two_intervals_keeps_a_slot_for_the_longest(self):
        """The interval of a kind is the longest it was asked with, not the last: a sweep that
        comes with a request asking a short one leaves the slots a longer one still refuses."""
        rl = RateLimiter()
        assert rl.allow_every('save', 'x', 1, now=0) == 0                 # the tables are swept at 0
        assert rl.allow_every('eval', 'alice', 60, now=30) == 0
        assert rl.allow_every('eval', 'bob', 10, now=31) == 0
        assert rl.allow_every('eval', 'bob', 10, now=61) == 0             # a sweep: the slot of alice is 31 s old
        assert ('eval', 'alice') in rl._last
        assert rl.allow_every('eval', 'alice', 60, now=62) == 28

    def test_a_clock_that_goes_back_breaks_nothing(self):
        rl = RateLimiter()
        assert rl.allow_every('eval', 'a', 10, now=500) == 0
        assert rl.allow_every('eval', 'b', 10, now=100) == 0              # an earlier time: nothing lost
        assert rl.allow_every('eval', 'a', 10, now=505) == 5


class TestSessionCookie:
    def test_round_trip_and_forgery(self):
        me = Identity(login='alice', fullname='Alice', email='a@x', language='fr', anonymous=True, group='INFO1')
        value = S.encode(me, SECRET, now=1000)
        assert S.decode(value, SECRET, now=2000) == me
        assert S.decode(value, SECRET, now=2000).group == 'INFO1'
        assert S.decode(value, 'x' * 32, now=2000) is None          # another secret
        assert S.decode(value[:-2] + 'zz', SECRET, now=2000) is None  # tampered signature
        assert S.decode(value, SECRET, now=1000 + S.MAX_AGE + 1) is None   # expired
        assert S.decode('', SECRET) is None and S.decode('garbage', SECRET) is None
        body, _, sig = value.rpartition('.')
        assert S.decode('eyJ4IjoxfQ.' + sig, SECRET, now=2000) is None   # another payload, same signature

    def test_a_cookie_that_is_not_ascii_is_a_cookie_with_a_wrong_signature(self):
        """A character outside ASCII in the cookie, or bytes that are no UTF-8 (lone surrogates
        once the header is decoded): no session, and no exception — the comparison of the
        signatures raised (``hmac.compare_digest`` refuses such strings)."""
        me = Identity(login='alice', anonymous=True)
        value = S.encode(me, SECRET, now=1000)
        body, _, sig = value.rpartition('.')
        for forged in (body + '.é', body + '.' + sig[:-1] + 'é', body + '.' + sig + 'é', body + '.\udcff\udcfe',
                       body + '.' + sig + '\udc80', body + '.' + '€' * 64, 'é.' + sig, '\udcff.' + sig, 'é', '.é',
                       'é.é', '\udcff\udcfe', body + 'é.' + sig):
            assert S.decode_iat(forged, SECRET, now=2000) == (None, None), ascii(forged)
            assert S.decode(forged, SECRET, now=2000) is None, ascii(forged)
        assert S.decode(value, SECRET, now=2000) == me

    def test_two_secrets_are_the_same_when_their_strings_are(self):
        for given, expected, same in (
                ('abc', 'abc', True), ('abc', 'abd', False), ('abc', 'ab', False), ('ab', 'abc', False),
                ('', '', True), ('a', '', False), ('', 'a', False), ('a' * 64, 'a' * 64, True),
                ('é', 'é', True), ('é', 'e', False), ('e', 'é', False), ('clé d’école', 'clé d’école', True),
                ('é', 'Ã©', False),                                # its two bytes read as Latin-1
                ('\udcff\udcfe', '\udcff\udcfe', True), ('\udcff', '\udcfe', False), ('\udcff', 'ÿ', False),
                ('\udcc3\udca9', 'é', False),                      # the bytes of é, not decoded: another string
                ('日本', '日本', True), ('😀', '😀', True), ('😀', '\ud83d\ude00', False)):
            assert S.same_secret(given, expected) is same, (ascii(given), ascii(expected))

    def test_reissue_keeps_the_issue_date(self):
        """A session never slides (security review, third Low finding): the cookie set again at
        a language change carries the original iat and the time left, and expires with it."""
        class Response:
            def __init__(self):
                self.cookies = {}

            def set_cookie(self, name, value, **options):
                self.cookies[name] = (value, options)

        me = Identity(login='alice', language='fr', anonymous=True)
        value = S.encode(me, SECRET, now=1000)
        assert S.decode_iat(value, SECRET, now=2000) == (me, 1000)
        assert S.decode_iat('garbage', SECRET) == (None, None)
        assert S.decode_iat(value, SECRET, now=1000 + S.MAX_AGE + 1) == (None, None)
        again = Response()
        S.set_cookie(again, Identity(login='alice', language='en', anonymous=True), SECRET, secure=True,
                     issued_at=1000, now=1000 + 3600)
        value, options = again.cookies[S.COOKIE_NAME]
        identity, iat = S.decode_iat(value, SECRET, now=1000 + 3600)
        assert identity.language == 'en' and iat == 1000
        assert options['max_age'] == S.MAX_AGE - 3600 and options['httponly'] and options['samesite'] == 'Strict'
        assert S.decode(value, SECRET, now=1000 + S.MAX_AGE + 1) is None     # expires with the sign-in's cookie
        fresh = Response()
        S.set_cookie(fresh, me, SECRET, secure=True, now=5000)                # a sign-in: a new date
        value, options = fresh.cookies[S.COOKIE_NAME]
        assert S.decode_iat(value, SECRET, now=5000) == (me, 5000) and options['max_age'] == S.MAX_AGE
        late = Response()
        S.set_cookie(late, me, SECRET, secure=True, issued_at=1000, now=1000 + S.MAX_AGE + 50)
        assert late.cookies[S.COOKIE_NAME][1]['max_age'] == 1                # already over: dropped at once


class TestLoginAndPages:
    def test_language_change_keeps_the_session_date(self, tmp_path):
        """The cookie set again by /api/language carries the issue date of the sign-in, so a
        session never lives past MAX_AGE from it (security review, third Low finding)."""
        async def go():
            async with Harness(tmp_path) as h:
                await h.login('A')
                first = [c for c in h.client.session.cookie_jar if c.key == S.COOKIE_NAME][0].value
                me, issued = S.decode_iat(first, SECRET)
                assert me is not None and issued is not None
                resp = await h.client.post('/api/language', json={'language': 'en'}, headers=CSRF)
                assert resp.status == 200
                again = resp.cookies[S.COOKIE_NAME]
                identity, iat = S.decode_iat(again.value, SECRET)
                assert identity.login == me.login and identity.language == 'en' and iat == issued
                assert int(again['max-age']) <= S.MAX_AGE
        run(go())

    def test_anonymous_login_pages_and_logout(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                resp = await h.client.get('/', allow_redirects=False)
                assert resp.status == 302 and resp.headers['Location'] == '/login'
                resp = await h.client.get('/projects', allow_redirects=False)
                assert resp.status == 302
                resp = await h.client.get('/login')
                assert resp.status == 200 and 'anonymous' in await resp.text()
                assert 'default-src' in resp.headers['Content-Security-Policy']
                assert (await h.client.get('/api/me')).status == 200
                assert (await (await h.client.get('/api/me')).json())['identity'] is None
                assert (await h.client.get('/api/projects')).status == 401
                # the HTML form
                resp = await h.client.post('/login', data={'display_name': 'Émile', 'language': 'fr'},
                                           allow_redirects=False)
                assert resp.status == 302 and resp.headers['Location'] == '/projects'
                assert S.COOKIE_NAME in resp.cookies
                me = (await (await h.client.get('/api/me')).json())['identity']
                assert me['login'].startswith('guest-') and me['fullname'] == 'Émile' and me['anonymous']
                assert me['language'] == 'fr' and me['role'] == 'student'
                resp = await h.client.get('/projects')
                assert resp.status == 200 and me['login'] in await resp.text()
                assert (await h.client.get('/open')).status == 200
                resp = await h.client.get('/static/x.css')
                assert resp.status == 200 and resp.headers['Cache-Control'] == 'no-cache'   # revalidated on every load
                assert (await h.client.get('/i18n/fr.json')).status == 200
                assert (await h.client.get('/i18n/de.json')).status == 200     # German: in the default list
                assert (await h.client.get('/i18n/xx.json')).status == 404
                # language change
                resp = await h.client.post('/api/language', json={'language': 'en'}, headers=CSRF)
                assert (await resp.json())['identity']['language'] == 'en'
                resp = await h.client.post('/api/language', json={'language': 'xx'}, headers=CSRF)
                assert (await resp.json())['identity']['language'] == 'en'   # the first configured language
                # logout
                resp = await h.client.post('/api/logout', headers=CSRF)
                assert resp.status == 200
                assert (await (await h.client.get('/api/me')).json())['identity'] is None
        run(go())

    def test_site_logo_and_name(self, tmp_path):
        """[site] of web.toml: the logo is served at /site/logo without any session (the login
        page shows it), the name follows the language of the page; 404 and nothing without."""
        async def go():
            logo = tmp_path / 'logo.jpg'
            logo.write_bytes(b'\xff\xd8\xff\xe0 fake jpeg')
            over = {'languages': ['fr', 'en'],
                    'site': {'logo': str(logo), 'name': {'fr': 'IUT de Démo', 'en': 'Demo Institute'}, 'url': '/about'}}
            async with Harness(tmp_path / 'with', web_over=over) as h:
                resp = await h.client.get('/site/logo')
                assert resp.status == 200 and resp.headers['Content-Type'] == 'image/jpeg'
                assert await resp.read() == logo.read_bytes()
                text = await (await h.client.get('/login')).text()
                assert '<img src="/site/logo">' in text and '[IUT de Démo]' in text
                text = await (await h.client.get('/login?lang=en')).text()
                assert '[Demo Institute]' in text
            async with Harness(tmp_path / 'without') as h:
                assert (await h.client.get('/site/logo')).status == 404
                text = await (await h.client.get('/login')).text()
                assert '<img' not in text and '[]' in text
        run(go())

    def test_each_browser_gets_its_own_guest(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                a = await h.login('A')
                h.client.session.cookie_jar.clear()
                b = await h.login('B')
                assert a['login'] != b['login']
        run(go())

    def test_ldap_mode_without_directory(self, tmp_path):
        async def go():
            over = {'auth': {'mode': 'ldap', 'ldap': {'uri': 'ldaps://127.0.0.1:1', 'bind_dn_template': 'uid={login},dc=x',
                                                     'timeout': 1}}}
            async with Harness(tmp_path, auth_mode='ldap', web_over=over) as h:
                resp = await h.client.post('/api/login', json={'login': 'alice', 'password': 'x'}, headers=CSRF)
                assert resp.status in (502, 401)
                resp = await h.client.post('/api/login', json={'login': '../x', 'password': 'x'}, headers=CSRF)
                assert resp.status == 401
                resp = await h.client.post('/login', data={'login': 'alice', 'password': 'x'}, allow_redirects=False)
                assert resp.status == 302
                assert resp.headers['Location'] in ('/login?error=directory', '/login?error=password')
                # the page gets a known code (its own text for it: test_web_templates), never a
                # text put in the URL (the stub template of the harness prints the variable raw)
                page = await (await h.client.get('/login?error=password')).text()
                assert 'password' in page
                page = await (await h.client.get('/login?error=Your+account+is+locked%2C+call+0800')).text()
                assert 'account is locked' not in page
        run(go())


class TestCsrf:
    def test_header_and_origin(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                resp = await h.client.post('/api/login', json={'display_name': 'x'})
                assert resp.status == 403 and 'X-Requested-With' in (await resp.json())['error']
                resp = await h.client.post('/api/login', json={'display_name': 'x'},
                                           headers={**CSRF, 'Origin': 'https://evil.example'})
                assert resp.status == 403
                resp = await h.client.post('/api/login', json={'display_name': 'x'},
                                           headers={**CSRF, 'Origin': f'http://{h.client.host}:{h.client.port}'})
                assert resp.status == 200
                resp = await h.client.post('/login', data={'display_name': 'x'}, headers={'Origin': 'https://evil.example'},
                                           allow_redirects=False)
                assert resp.status == 403
        run(go())


class TestTheme:
    """The theme of the pages (light, dark, the colour scheme of the browser): a choice of the
    browser kept in the cookie ``sreweb_theme``, written by ``POST /api/theme`` with or without
    an identity; a page says it and the media of the dark style sheet."""

    def test_light_until_another_theme_is_chosen(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                assert '<theme light not all>' in await (await h.client.get('/login')).text()
                await h.login('A')
                assert '<theme light not all>' in await (await h.client.get('/projects')).text()
        run(go())

    def test_chosen_without_an_identity_and_kept(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                resp = await h.client.post('/api/theme', json={'theme': 'dark'}, headers=CSRF)
                assert resp.status == 200 and await resp.json() == {'theme': 'dark', 'media': 'all'}
                cookie = resp.cookies[S.THEME_COOKIE]
                assert cookie.value == 'dark' and cookie['path'] == '/' and cookie['httponly']
                assert cookie['samesite'] == 'Lax' and int(cookie['max-age']) == 365 * 24 * 3600
                assert S.COOKIE_NAME not in resp.cookies and S.LANG_COOKIE not in resp.cookies
                assert '<theme dark all>' in await (await h.client.get('/login')).text()
                # ... and after the sign-in, which leaves it alone; the session cookie is not written again
                await h.login('A')
                assert '<theme dark all>' in await (await h.client.get('/projects')).text()
                resp = await h.client.post('/api/theme', json={'theme': 'system'}, headers=CSRF)
                assert await resp.json() == {'theme': 'system', 'media': '(prefers-color-scheme: dark)'}
                assert S.COOKIE_NAME not in resp.cookies
                assert '<theme system (prefers-color-scheme: dark)>' in await (await h.client.get('/projects')).text()
                # the logout leaves the theme of the browser
                assert (await h.client.post('/api/logout', headers=CSRF)).status == 200
                assert '<theme system (prefers-color-scheme: dark)>' in await (await h.client.get('/login')).text()
                resp = await h.client.post('/api/theme', json={'theme': 'light'}, headers=CSRF)
                assert await resp.json() == {'theme': 'light', 'media': 'not all'}
                assert '<theme light not all>' in await (await h.client.get('/login')).text()
        run(go())

    def test_refusals(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                # the checks of every write of the API: the header, the origin
                resp = await h.client.post('/api/theme', json={'theme': 'dark'})
                assert resp.status == 403 and S.THEME_COOKIE not in resp.cookies
                resp = await h.client.post('/api/theme', json={'theme': 'dark'},
                                           headers={**CSRF, 'Origin': 'https://evil.example'})
                assert resp.status == 403 and S.THEME_COOKIE not in resp.cookies
                for body in ({'theme': 'blue'}, {'theme': ''}, {'theme': 1}, {'theme': None}, {'theme': ['dark']}, {},
                             ['dark'], 'dark'):
                    resp = await h.client.post('/api/theme', json=body, headers=CSRF)
                    assert resp.status == 400 and S.THEME_COOKIE not in resp.cookies, body
                    assert 'light, dark, system' in (await resp.json())['error']
                for data in (b'{', b''):
                    resp = await h.client.post('/api/theme', data=data, headers={**CSRF, 'Content-Type': 'application/json'})
                    assert resp.status == 400 and 'JSON' in (await resp.json())['error']
                    assert S.THEME_COOKIE not in resp.cookies
                assert (await h.client.get('/api/theme')).status == 405
                assert '<theme light not all>' in await (await h.client.get('/login')).text()
        run(go())

    def test_a_cookie_that_names_no_theme(self, tmp_path):
        """The cookie is the browser's: whatever it holds, the page names one of the three themes."""
        async def go():
            async with Harness(tmp_path) as h:
                for value in ('blue', '', 'DARK', 'all', 'dark x', '"><script>'):
                    resp = await h.client.get('/login', cookies={S.THEME_COOKIE: value})
                    assert '<theme light not all>' in await resp.text(), value
                assert S.choose_theme(None) == 'light' and S.choose_theme(['dark']) == 'light'
                assert [S.choose_theme(name) for name in S.THEMES] == ['light', 'dark', 'system']
                assert set(S.THEME_MEDIA) == set(S.THEMES) and S.DEFAULT_THEME == 'light'
        run(go())

    def test_proxy_mode(self, tmp_path):
        """No session cookie there: the theme is kept all the same, for a user of the proxy and
        for a request without one."""
        async def go():
            async with Harness(tmp_path, web_over=PROXY_OVER) as h:
                resp = await h.client.post('/api/theme', json={'theme': 'dark'}, headers={**who('alice'), **CSRF})
                assert resp.status == 200 and resp.cookies[S.THEME_COOKIE].value == 'dark'
                assert S.COOKIE_NAME not in resp.cookies
                assert '<theme dark all>' in await (await h.client.get('/projects', headers=who('alice'))).text()
                resp = await h.client.post('/api/theme', json={'theme': 'light'}, headers=CSRF)
                assert resp.status == 200
                assert '<theme light not all>' in await (await h.client.get('/login')).text()
        run(go())

    def test_not_an_event_of_the_connection_log(self, tmp_path):
        """Like the language: a display preference, no line of its own."""
        from sreweb.portal.accesslog import event_for, KEEPALIVE, IGNORED
        assert event_for('POST', '/api/theme') is None and event_for('POST', '/api/language') is None
        assert ('POST', '/api/theme') not in KEEPALIVE and '/api/theme' not in IGNORED


class TestProjectsThroughThePortal:
    def test_labs_carry_the_readmes_of_the_directories(self, tmp_path):
        """The README of a directory of the lab tree (README.md / README.<lang>.md, read by `sre
        list` on the host and rendered by its agent) reaches the Open page on the entry of the
        directory, the top directory as an entry without name; the labs are the same list."""
        readmes = {'': {'': '# Welcome', 'fr': '# Bienvenue'}, 'sre': {'': 'The *shipped* labs.'}}

        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_LAB_READMES': json.dumps(readmes)}) as h:
                await h.login()
                labs = await (await h.client.get('/api/labs')).json()
                assert [l['name'] for l in labs] == ['', 's4', 's4/tp_ssh', 'sre', 'sre/dhcp.py']
                assert labs[0] == {'name': '', 'title': None, 'kind': 'dir', 'sort': 'name',
                                   'readme_html': {'': '<h1>Welcome</h1>', 'fr': '<h1>Bienvenue</h1>'}}
                assert labs[3]['readme_html'] == {'': '<p>The <em>shipped</em> labs.</p>'}
                assert all('readme_html' not in labs[i] for i in (1, 2, 4))
                result = await h.start()
                assert result['status'] == 'created'
        run(go())

    def test_the_lab_tree_of_the_hosts_the_site_names(self, tmp_path):
        """``[pool] labs_hosts``: the lab tree and its READMEs are asked of the named hosts
        alone, whichever host a new project would go to; without it, of the first candidate."""
        def listed(directory) -> int:
            """The ``sre list`` calls of the agent written in *directory*."""
            log = directory / 'sre.log'
            lines = log.read_text().splitlines() if log.exists() else []
            return sum(1 for line in lines if 'list' in json.loads(line)['argv'])

        def envs(first: str, second: str) -> tuple:
            return tuple({'MOCK_LAB_READMES': json.dumps({'': {'': f'# {name}'}})} for name in (first, second))

        async def tree(h) -> tuple:
            labs = await (await h.client.get('/api/labs')).json()
            return (labs[0].get('readme_html') if labs else None), listed(h.tmp), listed(h.second_dir)

        async def go():
            first, second = envs('The first host', 'The second host')
            # as before: the host a project would go to, a01
            one = tmp_path / 'one'
            one.mkdir()
            async with Harness(one, mock_env=first, second=second) as h:
                await h.login()
                assert await tree(h) == ({'': '<h1>The first host</h1>'}, 1, 0)
            # the host the site names, and that one alone
            two = tmp_path / 'two'
            two.mkdir()
            named = {'pool': {'poll_interval': 0.1, 'labs_hosts': ['a02']}}
            async with Harness(two, mock_env=first, second=second, web_over=named) as h:
                await h.login()
                assert h.portal.pool.labs_hosts == ('a02',)
                assert await tree(h) == ({'': '<h1>The second host</h1>'}, 0, 1)
                # a project still goes where the pool places it
                assert (await h.start())['status'] == 'created' and creations(h.tmp) == 1 and creations(h.second_dir) == 0
            # the named host does not answer: no list, and the other host is not asked
            three = tmp_path / 'three'
            three.mkdir()
            async with Harness(three, mock_env=first, second={**second, 'MOCK_FAIL': 'list'}, web_over=named) as h:
                await h.login()
                assert await tree(h) == (None, 0, 1)
            # and without the setting, a host that does not answer is followed by the next one
            four = tmp_path / 'four'
            four.mkdir()
            async with Harness(four, mock_env={**first, 'MOCK_FAIL': 'list'}, second=second) as h:
                await h.login()
                assert await tree(h) == ({'': '<h1>The second host</h1>'}, 1, 1)
        run(go())

    def test_labs_carry_their_languages(self, tmp_path):
        """The languages a lab exists in (told by the titles.json of its directory, read by `sre
        list` on the host) reach the Open page of a student on the entry of the lab, in their
        order; a lab the host tells nothing for has no key."""
        languages = {'sre/dhcp.py': ['fr', 'de', 'en']}

        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_LAB_LANGUAGES': json.dumps(languages)}) as h:
                await h.login()
                labs = {l['name']: l for l in await (await h.client.get('/api/labs')).json()}
                assert labs['sre/dhcp.py']['languages'] == ['fr', 'de', 'en']
                assert all('languages' not in labs[name] for name in ('s4', 's4/tp_ssh', 'sre'))
        run(go())

    def test_labs_carry_their_save_mark_where_saving_works(self, tmp_path):
        """The labs whose projects may be saved and restored (told by the titles.json of their
        directory, read by `sre list` on the host) are marked on the Open page of a user the
        site lets save a project: a site with the saved projects, a personal account; a student
        as an instructor, the plain list as `?all=1`.  The other labs have no key."""
        env = {'MOCK_LAB_SAVE_RESTORE': json.dumps(['sre/dhcp.py'])}
        alice, prof = who('alice', group='1A'), who('prof', groups=TEACHERS)

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', mock_env=env,
                               web_over={**PROXY_OVER, 'saves': {'enabled': True}}) as h:
                for headers, path in ((alice, '/api/labs'), (prof, '/api/labs'), (prof, '/api/labs?all=1')):
                    labs = {l['name']: l for l in await (await h.client.get(path, headers=headers)).json()}
                    assert labs['sre/dhcp.py']['save_restore'] is True, path
                    assert all('save_restore' not in labs[name] for name in ('s4', 's4/tp_ssh', 'sre')), path
        run(go())

    def test_no_save_mark_on_a_site_without_the_saved_projects(self, tmp_path):
        """Without `[saves]` nobody has a Save button on the site: the mark would promise one.
        The rest of the entry is what the host told."""
        env = {'MOCK_LAB_SAVE_RESTORE': json.dumps(['sre/dhcp.py']),
               'MOCK_LAB_LANGUAGES': json.dumps({'sre/dhcp.py': ['fr', 'en']})}
        alice, prof = who('alice', group='1A'), who('prof', groups=TEACHERS)

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', mock_env=env, web_over=PROXY_OVER) as h:
                for headers, path in ((alice, '/api/labs'), (prof, '/api/labs'), (prof, '/api/labs?all=1')):
                    labs = await (await h.client.get(path, headers=headers)).json()
                    assert all('save_restore' not in lab for lab in labs), path
                    assert {l['name']: l for l in labs}['sre/dhcp.py']['languages'] == ['fr', 'en'], path
                # the list of the pool, shared by every user, still has what the host told
                cached = {l['name']: l for l in await h.portal.pool.labs(Identity(login='alice'))}
                assert cached['sre/dhcp.py']['save_restore'] is True
        run(go())

    def test_no_save_mark_for_an_anonymous_guest(self, tmp_path):
        """A pseudonym lasts as long as its cookie: it has no saved projects, hence no mark."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_LAB_SAVE_RESTORE': json.dumps(['sre/dhcp.py'])}) as h:
                me = await h.login()
                assert me['anonymous']
                labs = await (await h.client.get('/api/labs')).json()
                assert {l['name'] for l in labs} >= {'sre/dhcp.py'} and all('save_restore' not in lab for lab in labs)
        run(go())

    def test_start_open_use_and_close(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                me = await h.login()
                labs = await (await h.client.get('/api/labs')).json()
                assert {l['name'] for l in labs} == {'sre', 'sre/dhcp.py', 's4', 's4/tp_ssh'}
                result = await h.start()
                assert result['status'] == 'created' and result['host'] == 'a01'
                rln = result['running_lab_name']
                assert rln.endswith('@@@' + me['login'])
                projects = await (await h.client.get('/api/projects')).json()
                assert [(p['host'], p['running_lab_name']) for p in projects] == [('a01', rln)]
                base = f'/api/projects/a01/{rln}'
                data = await (await h.client.get(base)).json()
                assert data['project']['title'] == 'TP DHCP' and data['host'] == 'a01'
                resp = await h.client.get(f'/projects/a01/{rln}')
                assert resp.status == 200 and rln in await resp.text()
                # answers, eval, state, touch, log
                resp = await h.client.put(f'{base}/answers', json={'answers': {TEXT_HASH: 'gw'}}, headers=CSRF)
                assert resp.status == 200 and (await resp.json())['answers'][TEXT_HASH] == 'gw'
                resp = await h.client.post(f'{base}/eval', headers=CSRF)
                assert resp.status == 200 and (await resp.json())['rows']
                resp = await h.client.post(f'{base}/eval', headers=CSRF)
                assert resp.status == 429 and (await resp.json())['retry_after'] > 0
                resp = await h.client.post(f'{base}/states/final', headers=CSRF)
                assert resp.status == 200 and (await resp.json())['answers'][TEXT_HASH] == '42'
                assert (await h.client.post(f'{base}/states/nope', headers=CSRF)).status == 403
                assert (await h.client.post(f'{base}/touch', headers=CSRF)).status == 204
                assert (await h.client.get(f'{base}/log')).status == 403
                import shutil
                if shutil.which('neato'):
                    # the files of the agent leave with the headers of the portal (relay.relayed_headers:
                    # tests/test_web_relay.py, tests/test_web_hostile_host.py): its type for the route,
                    # a download, the policy of a relayed answer
                    resp = await h.client.get(f'{base}/schema.svg?curved=1')
                    assert resp.status == 200 and resp.content_type == 'image/svg+xml'
                    assert resp.headers['Content-Disposition'] == 'attachment; filename="schema.svg"'   # the agent names none
                    assert resp.headers['Content-Security-Policy'] == RELAYED_POLICY
                    assert (await resp.read()).lstrip().startswith(b'<')
                    resp = await h.client.get(f'{base}/schema.pdf?sep=2&order=reverse')
                    assert resp.status == 200 and resp.content_type == 'application/pdf'
                    assert (await resp.read()).startswith(b'%PDF')
                    assert resp.headers['Content-Disposition'] == 'attachment; filename="dhcp_schema.pdf"'   # the agent's name
                    assert resp.headers['Content-Security-Policy'] == RELAYED_POLICY
                    assert resp.headers['X-Content-Type-Options'] == 'nosniff' and resp.headers['X-Frame-Options'] == 'DENY'
                # a save is never downloaded (the saved projects stay on the hosts: tests/test_web_saves.py),
                # and they are off unless [saves] turns them on
                assert (await h.client.get(f'{base}/save')).status == 405
                assert (await h.client.post(f'{base}/save', json={}, headers=CSRF)).status == 404
                assert (await h.client.get(f'{base}/export')).status == 404   # the Kathara export neither
                # websockets through the relay
                ws = await h.client.ws_connect(f'{base}/events')
                await h.client.post(f'{base}/states/final', headers=CSRF)
                msg = await asyncio.wait_for(ws.receive_json(), 5)
                assert msg['t'] == 'answers'
                await ws.close()
                term = await h.client.ws_connect(f'{base}/terminals/m1?cols=90&rows=20', protocols=(TERMINAL_SUBPROTOCOL,))
                assert term.protocol == TERMINAL_SUBPROTOCOL
                assert (await asyncio.wait_for(term.receive_json(), 5))['t'] == 'ready'
                await term.send_bytes(b'echo hi\n')
                out = b''
                async with asyncio.timeout(10):
                    while b'hi' not in out.split(b'echo hi')[-1]:
                        msg = await term.receive()
                        assert msg.type == aiohttp.WSMsgType.BINARY, msg
                        out += msg.data
                await term.close()
                assert (await h.client.post('/api/projects/restore', data=b'x', headers=CSRF)).status == 404
                resp = await h.client.delete(base, headers=CSRF)
                assert resp.status == 200
                await asyncio.sleep(0.2)
                assert await (await h.client.get('/api/projects')).json() == []
        run(go())

    def test_ownership_at_the_portal(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                await h.login('A')
                rln = (await h.start())['running_lab_name']
                h.client.session.cookie_jar.clear()
                await h.login('B')
                assert (await h.client.get(f'/api/projects/a01/{rln}')).status == 403
                assert (await h.client.get(f'/projects/a01/{rln}')).status == 403
                assert (await h.client.get('/api/projects/a01/junk')).status == 404
                assert (await h.client.get(f'/api/projects/nohost/{rln}')).status == 404
                assert await (await h.client.get('/api/projects')).json() == []
                assert (await h.client.get('/api/pool')).status == 403
        run(go())

    def test_anonymous_budget_is_per_client_address(self, tmp_path):
        """A new pseudonym costs one POST /login: in anonymous mode the start and evaluation
        budgets count per client address, not per login (security review, fourth Low finding);
        an authenticated identity keeps its own budget."""
        async def go():
            async with Harness(tmp_path) as h:
                a = await h.login('A')
                result = await h.start()
                assert result['status'] == 'created'
                rln = result['running_lab_name']
                resp = await h.client.post(f'/api/projects/a01/{rln}/eval', headers=CSRF)
                assert resp.status == 200
                h.client.session.cookie_jar.clear()
                b = await h.login('B')                       # another guest from the same address
                assert b['login'] != a['login']
                status, error = await h.start_refused()      # A's start slot, taken seconds ago
                assert status == 429 and error['retry_after'] > 0
            # authenticated users: their own budget each, whatever the address
            async with Harness(tmp_path / 'proxy', web_over=PROXY_OVER) as h:
                for user in ('bob', 'carol'):
                    resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**who(user), **CSRF})
                    assert resp.status == 200, (user, await resp.text())
        run(go())

    def test_oversized_flavor_answers_are_refused_before_the_relay(self, tmp_path):
        """The flavor answers of a start become one argv element on the agent (128 KiB cap): the
        portal refuses them above MAX_FLAVOR_JSON with a 400 before the relay and gives the start
        slot back (security review, eighth Low finding)."""
        from sreweb.portal.routes import MAX_FLAVOR_JSON

        async def go():
            async with Harness(tmp_path) as h:
                await h.login()
                status, error = await h.start_refused(flavor={'nb': 'x' * (MAX_FLAVOR_JSON + 1)})
                assert status == 400 and 'too big' in error['error']
                assert not h.portal.routes.limiter._last                    # the slot given back
                result = await h.start(flavor={'nb': '2'})
                assert result['status'] == 'created'
        run(go())

    def test_flavor_form_round_trip(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_FLAVOR_FORM': 'N: @@{nb:[0-9]+}@@'}) as h:
                await h.login()
                result = await h.start()
                assert result['status'] == 'flavor_form' and result['chunks'][1]['name'] == 'nb'
                # the form fetch gave the start slot back: the start with the answers comes at once
                result = await h.start(flavor={'nb': '2'})
                assert result['status'] == 'created'
                status, error = await h.start_refused(flavor={'nb': '2'})   # a real start took the slot
                assert status == 429 and error['retry_after'] > 0
        run(go())

    def test_flavor_refused_gives_the_start_slot_back(self, tmp_path):
        async def go():
            env = {'MOCK_FLAVOR_FORM': 'N: @@{nb:[0-9]+}@@', 'MOCK_FLAVOR_REFUSE': 'too many'}
            async with Harness(tmp_path, mock_env=env) as h:
                await h.login()
                assert (await h.start())['status'] == 'flavor_form'
                assert (await h.start(flavor={'nb': '9'}))['status'] == 'flavor_error'
                assert (await h.start(flavor={'nb': '1'}))['status'] == 'flavor_error'   # corrected at once, not 429
                assert not h.portal.routes.limiter._last                                # no slot kept
        run(go())

    def test_a_host_without_room_gives_the_start_slot_back(self, tmp_path):
        """The host itself refuses the project (`sre start` exits 5): the page is told with the
        time after which it tries again, and that second start is not held by the start
        limit: nothing was started.  Nor is the host asked again within the minute: the pool
        answers that second start itself."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_HOST_FULL': '0'}) as h:
                await h.login()
                result = await h.start()
                assert (result['status'], result['retry_after']) == ('full', 30)
                assert result['message'].startswith('sre: this host has no room for this lab at the moment')
                assert not h.portal.routes.limiter._last                                # no slot kept
                status, error = await h.start_refused()                                 # at once, not 429
                assert (status, error['error'], error['retry_after']) == (
                    503, 'no host available for a new project', 30)
                assert not h.portal.routes.limiter._last and creations(tmp_path) == 1
                assert not list((h.pub / 'projects').iterdir())
        run(go())

    def test_pool_full_and_unreachable_host(self, tmp_path):
        async def go():
            async with Harness(tmp_path, hosts=2) as h:
                await h.login()
                await asyncio.sleep(0.3)
                status = h.portal.pool.status
                assert status['a01'].reachable and not status['down'].reachable
                for _ in range(3):
                    h.portal.routes.limiter._last.clear()
                    assert (await h.start())['status'] == 'created'
                    # a poll made after the release of the reservation (a poll started before it and
                    # answered after counts the project twice for one interval)
                    await asyncio.sleep(0.3)
                h.portal.routes.limiter._last.clear()
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers=CSRF)
                assert resp.status == 503
                # a refused placement gives the start slot back: the retry is refused by the pool again, not 429
                status, error = await h.start_refused()
                assert status == 503 and error['retry_after'] == 60
                assert len(await (await h.client.get('/api/projects')).json()) == 3
        run(go())


class TestTheNextHostWhenOneHasNoRoom:
    """A host answers a start with "no room" (`sre start` exits 5 there, nothing started): the
    portal asks the next host in the same request, and leaves the first one out for a minute.
    Two real agents: a01, asked first while it has no project, and a02."""

    FULL = {'MOCK_HOST_FULL': '0'}      # a host that takes no project at all

    @staticmethod
    async def polled(h):
        async with asyncio.timeout(5):
            while not all(h.portal.pool.status[name].reachable for name in ('a01', 'a02')):
                await asyncio.sleep(0.02)

    @staticmethod
    async def post(h, headers=None, **body) -> tuple:
        """A start: 200 and the lines of its stream, or the status and the JSON error."""
        resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py', **body},
                                   headers={**(headers or {}), **CSRF})
        if resp.status != 200:
            return resp.status, await resp.json()
        return 200, [json.loads(line) for line in (await resp.text()).splitlines()]

    @staticmethod
    def results(lines) -> list:
        return [line for line in lines if line.get('phase') == 'result']

    @staticmethod
    def asked(h) -> tuple:
        """The creations each of the two hosts was asked."""
        return creations(h.tmp), creations(h.second_dir)

    def test_the_project_starts_on_the_next_host(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=self.FULL, second={}, web_over=TestAccessLog.over(tmp_path)) as h:
                await h.login()
                await self.polled(h)
                status, lines = await self.post(h)
                # one stream, one result: nothing of what a01 answered reached the page
                assert status == 200 and [(r['status'], r['host']) for r in self.results(lines)] == [('created', 'a02')]
                assert not any('no room' in str(line.get('message', '')) for line in lines)
                assert self.asked(h) == (1, 1)
                pool = h.portal.pool
                assert pool.had_no_room('a01', 'kathara') and not pool.had_no_room('a02', 'kathara')
                assert len(h.portal.routes.limiter._last) == 1                  # a project was started: the slot is kept
                # within the minute a01 is not asked at all
                h.portal.routes.limiter._last.clear()
                status, lines = await self.post(h)
                assert [(r['status'], r['host']) for r in self.results(lines)] == [('created', 'a02')]
                assert self.asked(h) == (1, 2)
                projects = await (await h.client.get('/api/projects')).json()
                assert [p['host'] for p in projects] == ['a02', 'a02']
            first, second = [line for line in TestAccessLog.lines(tmp_path) if line['event'] == 'start']
            assert (first['host'], first['placement'], first['result'], first['no_room']) == (
                'a02', 'load', 'created', 'a01')
            assert second['host'] == 'a02' and 'no_room' not in second
        run(go())

    def test_no_host_has_room(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=self.FULL, second=self.FULL,
                               web_over=TestAccessLog.over(tmp_path)) as h:
                await h.login()
                await self.polled(h)
                status, lines = await self.post(h)
                (result,) = self.results(lines)                                 # one, though two hosts refused
                assert (result['status'], result['retry_after']) == ('full', 30)
                assert result['message'].startswith('sre: this host has no room for this lab at the moment')
                assert self.asked(h) == (1, 1)
                assert not h.portal.routes.limiter._last                        # nothing started: no slot kept
                # within the minute no host is asked: the answer of a pool that is full
                status, error = await self.post(h)
                assert (status, error['error'], error['retry_after']) == (
                    503, 'no host available for a new project', 30)
                assert self.asked(h) == (1, 1) and not h.portal.routes.limiter._last
            first, second = [line for line in TestAccessLog.lines(tmp_path) if line['event'] == 'start']
            assert (first['host'], first['result'], first['no_room'], first['status']) == ('a02', 'full', 'a01,a02', '200')
            assert second['status'] == '503' and 'host' not in second
        run(go())

    def test_asked_again_as_a_last_resort_once_its_answer_is_old(self, tmp_path):
        """A host that said it had no room is not asked while that answer is fresh; later in the
        minute it is asked again, after the others, before the page is told there is no room."""
        async def go():
            async with Harness(tmp_path, mock_env=self.FULL, second={'MOCK_HOST_FULL': '1'},
                               web_over=TestAccessLog.over(tmp_path)) as h:
                await h.login()
                await self.polled(h)
                pool, limiter = h.portal.pool, h.portal.routes.limiter
                assert (await h.start())['host'] == 'a02' and self.asked(h) == (1, 1)
                limiter._last.clear()
                # a02 now holds what it can; a01 said so a moment ago: it is not asked
                assert (await h.start())['status'] == 'full' and self.asked(h) == (1, 2)
                for name in ('a01', 'a02'):
                    pool._no_room[name]['kathara'] -= NO_ROOM_FRESH + 1
                # both answers are old: both hosts are asked again, a01 without project first
                assert (await h.start())['status'] == 'full' and self.asked(h) == (2, 3)
                assert (await h.start_refused())[0] == 503 and self.asked(h) == (2, 3)     # fresh again
            starts = [line for line in TestAccessLog.lines(tmp_path) if line['event'] == 'start']
            assert [line.get('no_room') for line in starts] == ['a01', 'a02', 'a01,a02', None]
        run(go())

    def test_a_named_host_is_the_only_one_asked(self, tmp_path):
        """An instructor names a01: its answer is the answer, a02 is not tried; and a01 is asked
        again when named again, whatever the pool remembers."""
        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=PROXY_OVER, mock_env=self.FULL, second={}) as h:
                prof = who('prof', groups=TEACHERS)
                await self.polled(h)
                status, lines = await self.post(h, prof, host='a01')
                (result,) = self.results(lines)
                assert (result['status'], result['retry_after']) == ('full', 30) and self.asked(h) == (1, 0)
                assert h.portal.pool.had_no_room('a01', 'kathara')              # what the automatic placements use
                status, lines = await self.post(h, prof, host='a01')
                assert self.results(lines)[0]['status'] == 'full' and self.asked(h) == (2, 0)
                status, lines = await self.post(h, prof)                        # not named: a02 at once
                assert [(r['status'], r['host']) for r in self.results(lines)] == [('created', 'a02')]
                assert self.asked(h) == (2, 1)
        run(go())

    def test_a_project_closed_and_the_host_is_asked_again(self, tmp_path):
        """The message tells the student to close a project: the start that follows the close
        reaches the host at once, without waiting for the minute."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_HOST_FULL': '1'}, second=self.FULL) as h:
                await h.login()
                await self.polled(h)
                limiter = h.portal.routes.limiter
                first = await h.start()
                assert (first['status'], first['host']) == ('created', 'a01')
                limiter._last.clear()
                assert (await h.start())['status'] == 'full' and self.asked(h) == (2, 1)       # a02, then a01
                assert (await h.start_refused())[0] == 503 and self.asked(h) == (2, 1)
                resp = await h.client.delete(f"/api/projects/a01/{first['running_lab_name']}", headers=CSRF)
                assert resp.status == 200, await resp.text()
                again = await h.start()
                assert (again['status'], again['host']) == ('created', 'a01') and self.asked(h) == (3, 1)
        run(go())


class TestGroupPriorityPlacement:
    """The hosts associated with users and user groups (the *Group priority* button of the Pool
    page), on a real portal in front of two real agents: a01, where a project goes while both
    are empty, and a02, associated with the students of the department info1."""

    URL = '/api/pool/group-priorities'
    NO_HOST = (503, 'no host available for a new project', 60)      # what a full pool answers

    @staticmethod
    def over(tmp_path) -> dict:
        return {**PROXY_OVER, 'limits': {'start_interval': 0}, **TestAccessLog.over(tmp_path)}

    @staticmethod
    async def settled(h):
        """Both hosts polled, and no start still counted twice (its reservation and the project)."""
        await TestTheNextHostWhenOneHasNoRoom.polled(h)
        async with asyncio.timeout(10):
            while any(h.portal.pool._reservations[name] for name in ('a01', 'a02')):
                await asyncio.sleep(0.02)

    async def start(self, h, headers, **body):
        """A start as the user of *headers*: the host of the project, or the refusal."""
        await self.settled(h)
        status, answer = await TestTheNextHostWhenOneHasNoRoom.post(h, headers, **body)
        if status != 200:
            return status, answer['error'], answer.get('retry_after')
        (result,) = TestTheNextHostWhenOneHasNoRoom.results(answer)
        assert result['status'] == 'created', result
        return result['host']

    def test_their_hosts_first_and_reserved_hosts_for_them_alone(self, tmp_path):
        bob, alice = who('bob', group='info1'), who('alice', group='info2')
        prof = who('prof', groups=TEACHERS)
        asked = TestTheNextHostWhenOneHasNoRoom.asked

        async def act(h, path, method='POST', **kw):
            resp = await h.client.request(method, path, headers={**prof, **CSRF}, **kw)
            assert resp.status in (200, 201), await resp.text()
            return await resp.json()

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=self.over(tmp_path), second={}) as h:
                # no association: everybody on a01, the first host of the pool
                assert await self.start(h, bob) == 'a01'
                entry = await act(h, self.URL, json={'groups': ['info1'], 'hosts': ['a02']})
                # the students of info1 on their host, the others as before
                assert await self.start(h, bob) == 'a02'
                assert await self.start(h, alice) == 'a01'
                assert asked(h) == (2, 1)
                # their host takes no project (drained): the pool, as for anybody
                await act(h, '/api/pool/hosts/a02/drain')
                assert await self.start(h, bob) == 'a01'
                await act(h, '/api/pool/hosts/a02/enable')
                # reserved: nobody else gets there, even when nothing else takes the project ...
                await act(h, f"{self.URL}/{entry['id']}", 'PUT',
                          json={'groups': ['info1'], 'hosts': ['a02'], 'restricted': True})
                await act(h, '/api/pool/hosts/a01/disable')
                assert await self.start(h, alice) == self.NO_HOST
                assert await self.start(h, prof) == self.NO_HOST
                assert asked(h) == (3, 1)                                   # a02 was not even asked
                # ... but an instructor naming the host, and its own students
                assert await self.start(h, prof, host='a02') == 'a02'
                assert await self.start(h, bob) == 'a02'
                assert asked(h) == (3, 3)
                # removed: the host is everybody's again (once it has room: one of its three projects closed)
                await act(h, self.URL, 'DELETE')
                assert await self.start(h, alice) == self.NO_HOST
                mine = await (await h.client.get('/api/projects', headers=bob)).json()
                rln = next(p['running_lab_name'] for p in mine if p['host'] == 'a02')
                resp = await h.client.delete(f'/api/projects/a02/{rln}', headers={**bob, **CSRF})
                assert resp.status == 200, await resp.text()
                async with asyncio.timeout(10):
                    while h.portal.pool.status['a02'].projects != 2:
                        await asyncio.sleep(0.02)
                assert await self.start(h, alice) == 'a02'
            starts = [(l['login'], l.get('host'), l.get('placement'), l['status'])
                      for l in TestAccessLog.lines(tmp_path) if l['event'] == 'start']
            assert starts == [('bob', 'a01', 'load', '200'), ('bob', 'a02', 'group', '200'),
                              ('alice', 'a01', 'load', '200'), ('bob', 'a01', 'load', '200'),
                              ('alice', None, None, '503'), ('prof', None, None, '503'),
                              ('prof', 'a02', 'named', '200'), ('bob', 'a02', 'group', '200'),
                              ('alice', None, None, '503'), ('alice', 'a02', 'load', '200')]
        run(go())

    def test_a_user_by_their_login(self, tmp_path):
        """An association may name users: one student, whatever their group."""
        carol = who('carol')

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=self.over(tmp_path), second={}) as h:
                resp = await h.client.post(self.URL, json={'logins': ['carol'], 'hosts': ['a02']},
                                           headers={**who('prof', groups=TEACHERS), **CSRF})
                assert resp.status == 201, await resp.text()
                assert await self.start(h, carol) == 'a02'
                assert await self.start(h, who('dave')) == 'a01'
        run(go())

    def test_the_groups_are_not_waited_for(self, tmp_path):
        """The user groups (the directory, the database of the custom groups) are read again by
        one task the starts share and wait a bounded time for: with a source that does not
        answer, the project is placed with the groups known at that moment — the department
        of the session needs no source — and nothing is asked while there is no association."""
        bob = who('bob', group='info1')

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=self.over(tmp_path), second={}) as h:
                routes, calls, release = h.portal.routes, [], asyncio.Event()

                class Slow:
                    """The memberships of the routes, whose read does not end until released
                    (the exams keep the real ones: their tick reads them too)."""
                    def __init__(self, real):
                        self.real = real

                    async def refresh(self, **kw):
                        calls.append(kw)
                        await release.wait()

                    def __getattr__(self, name):
                        return getattr(self.real, name)
                routes.memberships = Slow(routes.memberships)
                routes.placement_groups_wait = 0.2
                assert await self.start(h, bob) == 'a01' and calls == []         # no association: nothing read
                resp = await h.client.post(self.URL, json={'groups': ['info1'], 'hosts': ['a02']},
                                           headers={**who('prof', groups=TEACHERS), **CSRF})
                assert resp.status == 201, await resp.text()
                await self.settled(h)
                began = time.monotonic()
                first, second = await asyncio.gather(
                    TestTheNextHostWhenOneHasNoRoom.post(h, bob), TestTheNextHostWhenOneHasNoRoom.post(h, bob))
                assert time.monotonic() - began < 5
                hosts = [TestTheNextHostWhenOneHasNoRoom.results(lines)[0]['host'] for _, lines in (first, second)]
                assert hosts == ['a02', 'a02'] and len(calls) == 1                # one read for both starts
                release.set()
                await asyncio.sleep(0)
                assert await self.start(h, bob) == 'a02' and len(calls) == 2      # the next start reads again
                # a read still running when the portal stops is not left behind
                release.clear()
                await TestTheNextHostWhenOneHasNoRoom.post(h, bob)
                assert len(calls) == 3 and not routes._groups_refresh.done()
                await routes.stop()
                assert routes._groups_refresh is None
        run(go())


class TestAccessLog:
    """The connection log ([access_log]) of a real portal: the lines of a whole session."""

    @staticmethod
    def over(tmp_path, **more) -> dict:
        return {'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, **more}}

    @staticmethod
    def lines(tmp_path) -> list:
        return [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]

    async def wait_event(self, tmp_path, event: str) -> dict:
        """The WebSocket close lines are written when the server side of the socket ends, a
        moment after the client's close() returns."""
        async with asyncio.timeout(5):
            while True:
                for line in reversed(self.lines(tmp_path)):
                    if line['event'] == event:
                        return line
                await asyncio.sleep(0.02)

    def test_start_line_of_a_debug_project(self, tmp_path):
        """The ``debug`` field of the start line, next to ``instructor``: a student's refused
        start carries it too (the fields are logged before the checks)."""
        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over={**PROXY_OVER, **self.over(tmp_path)}) as h:
                bob, prof = who('bob'), who('prof', groups=TEACHERS)
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py', 'debug_project': True},
                                           headers={**bob, **CSRF})
                assert resp.status == 403
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py', 'debug_project': True},
                                           headers={**prof, **CSRF})
                assert resp.status == 200
                await resp.text()
        run(go())
        starts = [l for l in self.lines(tmp_path) if l['event'] == 'start']
        assert [(l['login'], l['instructor'], l['debug'], l['status']) for l in starts] == \
            [('bob', '0', '1', '403'), ('prof', '0', '1', '200')]
        assert starts[-1]['result'] == 'created' and '@@@sre@dhcp.py@@@prof' in starts[-1]['rln']

    def test_a_browser_name_that_is_no_text(self, tmp_path, capsys):
        """A ``User-Agent`` of bytes that are no UTF-8, which a client may send: the session it
        opens is in the log, with that name as the portal read it.  The file could not write
        the line, and the opening of the session was missing (the security review of
        2026-12-24, finding E3)."""
        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over={**PROXY_OVER, **self.over(tmp_path)}) as h:
                head = b'GET /api/me HTTP/1.1\nHost: site\nX-Remote-User: bob\nUser-Agent: Mozilla/5.0 \xff\xfe'
                status, _, answer = await by_hand(h, head)
                assert status == 200 and json.loads(answer)['identity']['login'] == 'bob'
        run(go())
        lines = self.lines(tmp_path)
        assert [(l['login'], l['ua']) for l in lines if l['event'] == 'session_open'] == [('bob', 'Mozilla/5.0 \udcff\udcfe')]
        assert [l['event'] for l in lines] == ['session_open', 'session_close']
        assert 'Logging error' not in capsys.readouterr().err

    def test_full_flow(self, tmp_path):
        async def go():
            async with Harness(tmp_path, web_over=self.over(tmp_path)) as h:
                me = await h.login('Alice Test')
                rln = (await h.start())['running_lab_name']
                base = f'/api/projects/a01/{rln}'
                assert (await h.client.get('/api/projects')).status == 200            # polls: not counted
                assert (await h.client.post(f'{base}/touch', headers=CSRF)).status == 204
                assert (await h.client.get(f'/projects/a01/{rln}')).status == 200   # counted, no event
                assert (await h.client.get('/static/x.css')).status == 200            # ignored
                ws = await h.client.ws_connect(f'{base}/events')
                await ws.close()
                await self.wait_event(tmp_path, 'project_close')
                term = await h.client.ws_connect(f'{base}/terminals/m1?cols=90&rows=20', protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await asyncio.wait_for(term.receive_json(), 5))['t'] == 'ready'
                await term.close()
                await self.wait_event(tmp_path, 'terminal_close')
                assert (await h.client.post(f'{base}/eval', headers=CSRF)).status == 200
                assert (await h.client.post(f'{base}/states/final', headers=CSRF)).status == 200
                assert (await h.client.post(f'{base}/states/nope', headers=CSRF)).status == 403
                assert (await h.client.get('/api/pool')).status == 403                # denied, no event
                assert (await h.client.delete(base, headers=CSRF)).status == 200
                assert (await h.client.post('/api/logout', headers=CSRF)).status == 200
                assert (await h.client.get('/api/projects')).status == 401            # denied, nobody
                return me['login'], rln
        login, rln = run(go())
        lines = self.lines(tmp_path)
        assert [l['event'] for l in lines] == [
            'login', 'session_open', 'start', 'project_open', 'project_close', 'terminal_open', 'terminal_close',
            'eval', 'state', 'state', 'denied', 'stop', 'logout', 'session_close', 'denied']
        for line in lines[:-1]:
            assert line['login'] == login and line['addr'] == '127.0.0.1', line
        assert lines[0]['mode'] == 'anonymous' and lines[0]['anon'] == '1' and lines[0]['name'] == 'Alice Test'
        assert lines[1]['role'] == 'student' and lines[1]['ua'].startswith('Python/')
        start = lines[2]
        assert (start['lab'], start['instructor'], start['debug'], start['host'], start['placement'], start['result'],
                start['rln'], start['status']) == ('sre/dhcp.py', '0', '0', 'a01', 'load', 'created', rln, '200')
        assert float(start['duration']) >= 0
        assert lines[3] == dict(ts=lines[3]['ts'], event='project_open', login=login, addr='127.0.0.1', host='a01', rln=rln)
        assert lines[4]['code'] == '1000' and float(lines[4]['duration']) >= 0
        assert (lines[5]['device'], lines[5]['join'], lines[5]['private']) == ('m1', '', '0')
        assert lines[6]['code'] == '1000' and lines[6]['device'] == 'm1'
        assert (lines[7]['status'], lines[8]['state'], lines[8]['status'], lines[9]['state'], lines[9]['status']) == \
               ('200', 'final', '200', 'nope', '403')
        assert lines[10] == dict(ts=lines[10]['ts'], event='denied', login=login, addr='127.0.0.1', method='GET',
                                 path='/api/pool', status='403')
        assert lines[11]['rln'] == rln and lines[11]['status'] == '200'
        assert lines[12]['status'] == '200'
        close = lines[13]
        # login, start, page, 2 sockets, eval, 2 states, stop, logout; not the polls (projects, pool), the
        # touch, the static file
        assert (close['reason'], close['requests'], close['projects']) == ('logout', '10', rln)
        assert close['since'][:2] == '20' and int(close['duration']) < 60
        assert lines[14] == dict(ts=lines[14]['ts'], event='denied', login='', addr='127.0.0.1', method='GET',
                                 path='/api/projects', status='401')

    def test_a_start_whose_page_left(self, tmp_path):
        """The browser is closed while the project starts (the case of 2026-12-13: the project
        ran on its host with no evaluation, and the host looked used locally).  The portal
        reads the start to its end, so the agent makes a web project like any other, and the
        start line says what happened: the project created, and the page gone (``left=1``) —
        not a host that does not answer (502, no result)."""
        async def go():
            async with HarnessAsRun(tmp_path, mock_env={'MOCK_START_DELAY': '0.1'},
                                    web_over=self.over(tmp_path)) as h:
                await h.login('Alice Test')
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers=CSRF)
                assert resp.status == 200
                assert json.loads(await resp.content.readline())['phase'] == 'pull'
                resp.close()
                start = await self.wait_event(tmp_path, 'start')
                (project,) = h.agent.registry.projects.values()
                assert project.managed                          # adopted: evaluated, reaped, counted as a web project
                # the page that comes back finds its project
                listed = await (await h.client.get('/api/projects')).json()
                assert [(p['host'], p['running_lab_name']) for p in listed] == [('a01', project.rln)]
                # the reservation of the start was given back, and the host is a host of the pool still
                await h.portal.pool.refresh()
                assert h.portal.pool.state_of('a01') == 'up'
                assert h.portal.pool.status['a01'].local_projects == 0
                return start, project.rln
        start, rln = run(go())
        assert (start['status'], start['result'], start['rln'], start['host'], start['left']) == \
            ('200', 'created', rln, 'a01', '1'), start
        # a start whose page stays says nothing of the kind
        assert [line for line in self.lines(tmp_path) if line['event'] == 'start'] == [start]

    def test_shutdown_closes_the_sessions(self, tmp_path):
        async def go():
            async with Harness(tmp_path, web_over=self.over(tmp_path)) as h:
                await h.login('A')
                h.client.session.cookie_jar.clear()
                await h.login('B')
        run(go())
        lines = self.lines(tmp_path)
        assert [l['event'] for l in lines] == ['login', 'session_open', 'login', 'session_open', 'session_close',
                                               'session_close']
        assert {l['reason'] for l in lines[4:]} == {'shutdown'} and {l['requests'] for l in lines[4:]} == {'1'}

    def test_idle_expiry(self, tmp_path):
        async def go():
            async with Harness(tmp_path, web_over=self.over(tmp_path, session_timeout='10m')) as h:
                access = h.portal.access
                assert access.period == 60.0 and access._task is not None
                await h.login('A')
                t0 = access.clock()
                access.clock = lambda: t0 + 700
                access.expire()
                assert [l['event'] for l in self.lines(tmp_path)][-1] == 'session_close'
                # a session with an open WebSocket (the project page) never expires
                h.client.session.cookie_jar.clear()      # else the login of B is a request of A's session
                await h.login('B')
                rln = (await h.start())['running_lab_name']
                ws = await h.client.ws_connect(f'/api/projects/a01/{rln}/events')
                access.clock = lambda: t0 + 1400
                access.expire()
                assert [l['event'] for l in self.lines(tmp_path)][-1] == 'project_open'
                await ws.close()
                await self.wait_event(tmp_path, 'project_close')
                access.expire()                      # active until the socket closed
                assert [l['event'] for l in self.lines(tmp_path)][-1] == 'project_close'
                access.clock = lambda: t0 + 2100
                access.expire()
                return rln
        rln = run(go())
        lines = self.lines(tmp_path)
        assert [l['event'] for l in lines] == ['login', 'session_open', 'session_close', 'login', 'session_open', 'start',
                                               'project_open', 'project_close', 'session_close']
        assert lines[2]['reason'] == 'idle' and int(lines[2]['duration']) < 5
        assert (lines[8]['reason'], lines[8]['duration'], lines[8]['projects'], lines[8]['requests']) == \
               ('idle', '700', rln, '3')

    def test_client_address_behind_a_trusted_proxy(self, tmp_path):
        async def go():
            async with Harness(tmp_path, web_over={**PROXY_OVER, **self.over(tmp_path)}) as h:
                headers = {**who('alice', 'Alice'), 'X-Forwarded-For': '1.2.3.4, 10.0.1.7'}
                assert (await h.client.get('/api/projects', headers=headers)).status == 200
                assert (await h.client.get('/api/projects', headers=who('alice'))).status == 200   # the peer itself
                resp = await h.client.post('/api/logout', headers={**headers, **CSRF})
                assert resp.status == 200
                assert (await h.client.get('/projects', headers=headers)).status == 200     # proxy mode: a new session
            lines = self.lines(tmp_path)
            assert [(l['event'], l['addr']) for l in lines] == [
                ('session_open', '10.0.1.7'), ('session_open', '127.0.0.1'), ('logout', '10.0.1.7'),
                ('session_close', '10.0.1.7'), ('session_open', '10.0.1.7'),
                ('session_close', '127.0.0.1'), ('session_close', '10.0.1.7')]
            assert lines[0]['name'] == 'Alice' and lines[0]['role'] == 'student' and lines[0]['anon'] == '0'
            assert lines[3]['reason'] == 'logout' and lines[3]['requests'] == '1' and lines[5]['reason'] == 'shutdown'
            # without trusted proxies the header is ignored
            async with Harness(tmp_path / 'anon', web_over=self.over(tmp_path / 'anon')) as h:
                resp = await h.client.post('/api/login', json={'display_name': 'x'},
                                           headers={**CSRF, 'X-Forwarded-For': '10.0.1.7'})
                assert resp.status == 200
            assert [l['addr'] for l in self.lines(tmp_path / 'anon')] == ['127.0.0.1'] * 3
        run(go())

    def test_login_failures(self, tmp_path):
        async def go():
            over = {'auth': {'mode': 'ldap', 'ldap': {'uri': 'ldaps://127.0.0.1:1', 'bind_dn_template': 'uid={login},dc=x',
                                                     'timeout': 1}}, **self.over(tmp_path)}
            async with Harness(tmp_path, auth_mode='ldap', web_over=over) as h:
                resp = await h.client.post('/api/login', json={'login': 'alice', 'password': 'x'}, headers=CSRF)
                assert resp.status in (502, 401)
                resp = await h.client.post('/login', data={'login': '../x', 'password': 'x'}, allow_redirects=False)
                assert resp.status == 302
                statuses = set()
                for _ in range(6):
                    resp = await h.client.post('/api/login', json={'login': 'bob', 'password': 'x'}, headers=CSRF)
                    statuses.add(resp.status)
                assert 429 in statuses
            lines = self.lines(tmp_path)
            assert {l['event'] for l in lines} == {'login_failed'}
            assert lines[0]['login'] == 'alice' and lines[0]['reason'] in ('directory', 'password')
            assert lines[1]['login'] == '../x' and lines[1]['reason'] in ('directory', 'password')
            assert lines[-1] == dict(ts=lines[-1]['ts'], event='login_failed', login='bob', addr='127.0.0.1',
                                     reason='rate_limited')
            async with Harness(tmp_path / 'proxy', web_over={**PROXY_OVER, **self.over(tmp_path / 'proxy')}) as h:
                resp = await h.client.post('/api/login', json={'login': 'alice', 'password': 'x'},
                                           headers={**who('alice'), **CSRF})
                assert resp.status == 403
            lines = self.lines(tmp_path / 'proxy')
            assert [(l['event'], l.get('reason'), l['login']) for l in lines] == [
                ('session_open', None, 'alice'), ('login_failed', 'proxy_mode', 'alice'), ('session_close', 'shutdown', 'alice')]
        run(go())


class TestProxyMode:
    def test_identity_from_the_headers(self, tmp_path):
        async def go():
            async with Harness(tmp_path, web_over=PROXY_OVER) as h:
                me = who('alice', 'Émile Dupont', 'alice@example.org', f'cn=students,ou=groups,dc=example,dc=org; {TEACHERS}',
                         group='INFO1')
                resp = await h.client.get('/api/me', headers=me)
                data = await resp.json()
                assert data['auth_mode'] == 'proxy' and S.COOKIE_NAME not in resp.cookies
                assert data['identity'] == {'login': 'alice', 'fullname': 'Émile Dupont', 'email': 'alice@example.org',
                                            'role': 'instructor', 'language': 'en', 'anonymous': False, 'group': 'INFO1',
                                            'administrator': False}
                student = (await (await h.client.get('/api/me', headers=who('bob'))).json())['identity']
                assert student['login'] == 'bob' and student['role'] == 'student' and student['fullname'] == ''
                for path in ('/', '/login'):
                    resp = await h.client.get(path, headers=me, allow_redirects=False)
                    assert resp.status == 302 and resp.headers['Location'] == '/projects'
                resp = await h.client.get('/projects', headers=me)
                assert resp.status == 200 and 'alice' in await resp.text() and not resp.cookies
        run(go())

    def test_without_headers_or_from_an_untrusted_peer(self, tmp_path):
        async def go():
            async with Harness(tmp_path, web_over=PROXY_OVER) as h:
                assert (await (await h.client.get('/api/me')).json())['identity'] is None
                assert (await h.client.get('/api/projects')).status == 401
                resp = await h.client.get('/', allow_redirects=False)
                assert resp.status == 302 and resp.headers['Location'] == '/login'
                resp = await h.client.get('/login')
                assert resp.status == 200 and 'proxy' in await resp.text()
                assert not h.portal._proxy_warned
            untrusted = dict(PROXY_OVER, trusted_proxies=['10.0.0.0/8'])
            async with Harness(tmp_path / 'untrusted', web_over=untrusted) as h:
                assert (await (await h.client.get('/api/me', headers=who('alice'))).json())['identity'] is None
                assert (await h.client.get('/api/projects', headers=who('alice'))).status == 401
                assert h.portal._proxy_warned == {('peer', '127.0.0.1')}
        run(go())

    def test_bad_login_and_no_login_endpoints(self, tmp_path):
        async def go():
            async with Harness(tmp_path, web_over=PROXY_OVER) as h:
                for _ in range(2):
                    assert (await h.client.get('/api/projects', headers=who('../x'))).status == 401
                assert len(h.portal._proxy_warned) == 1
                resp = await h.client.post('/api/login', json={'login': 'alice', 'password': 'x'},
                                           headers={**who('alice'), **CSRF})
                assert resp.status == 403 and 'reverse proxy' in await resp.text()
                resp = await h.client.post('/login', data={'display_name': 'x'}, allow_redirects=False)
                assert resp.status == 302 and resp.headers['Location'] == '/login?error=proxy_mode'
        run(go())

    def test_language_cookie(self, tmp_path):
        async def go():
            async with Harness(tmp_path, web_over=PROXY_OVER) as h:
                resp = await h.client.post('/api/language', json={'language': 'fr'}, headers={**who('alice'), **CSRF})
                assert resp.status == 200 and (await resp.json())['identity']['language'] == 'fr'
                assert S.LANG_COOKIE in resp.cookies and S.COOKIE_NAME not in resp.cookies
                me = await (await h.client.get('/api/me', headers=who('alice'))).json()
                assert me['identity']['language'] == 'fr'
                me = await (await h.client.get('/api/me?lang=en', headers=who('alice'))).json()
                assert me['identity']['language'] == 'en'
                resp = await h.client.get('/login')            # no identity: the page in the cookie's language
                assert '<html lang="fr">' in await resp.text()
        run(go())

    def test_logout(self, tmp_path):
        async def go():
            async with Harness(tmp_path, web_over=PROXY_OVER) as h:
                resp = await h.client.post('/logout', headers=who('alice'), allow_redirects=False)
                assert resp.status == 302 and resp.headers['Location'] == '/login'
                resp = await h.client.post('/api/logout', headers={**who('alice'), **CSRF})
                assert await resp.json() == {'ok': True, 'logout_url': ''}
            over = dict(PROXY_OVER, auth={'mode': 'proxy', 'proxy': {'logout_url': '/apache-logout'}})
            async with Harness(tmp_path / 'out', web_over=over) as h:
                resp = await h.client.post('/logout', headers=who('alice'), allow_redirects=False)
                assert resp.status == 302 and resp.headers['Location'] == '/apache-logout'
                resp = await h.client.post('/api/logout', headers={**who('alice'), **CSRF})
                assert (await resp.json())['logout_url'] == '/apache-logout'
        run(go())

    def test_instructors_only_host(self, tmp_path):
        """A host reserved for instructors: no student's project, no lab list for them; an
        instructor is placed there by the automatic rule or by naming it.  The host has room for
        the three starts in a burst: a project just created is counted twice, by the agent and by
        its reservation, until a status poll sent after the release (`Pool._consume`), so the
        third start found a host of three full two times in ten."""
        async def go():
            over = {**PROXY_OVER, 'limits': {'start_interval': 0}}
            async with Harness(tmp_path, web_over=over, hosts=2,
                               host_over={'instructors_only': True, 'max_projects': 6}) as h:
                bob, alice = who('bob'), who('alice', 'Alice', '', TEACHERS)
                assert await (await h.client.get('/api/labs', headers=bob)).json() == []
                labs = await (await h.client.get('/api/labs', headers=alice)).json()
                assert {l['name'] for l in labs} == {'sre', 'sre/dhcp.py', 's4', 's4/tp_ssh'}
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**bob, **CSRF})
                assert resp.status == 503 and 'no host' in (await resp.json())['error']
                assert (await resp.json())['retry_after'] == 60
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py', 'host': 'a01'},
                                           headers={**bob, **CSRF})
                assert resp.status == 403
                for host, status, fragment in ((5, 400, 'host name'), ('nope', 404, 'unknown host'),
                                               ('down', 503, 'not available')):
                    resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py', 'host': host},
                                               headers={**alice, **CSRF})
                    assert resp.status == status and fragment in (await resp.json())['error'], host
                for body in ({'lab': 'sre/dhcp.py'}, {'lab': 'sre/dhcp.py', 'host': 'a01'}, {'lab': 'sre/dhcp.py', 'host': ''}):
                    resp = await h.client.post('/api/projects', json=body, headers={**alice, **CSRF})
                    assert resp.status == 200, await resp.text()
                    result = json.loads((await resp.text()).splitlines()[-1])
                    assert result['status'] == 'created' and result['host'] == 'a01', body
                rows = {r['name']: r for r in await (await h.client.get('/api/pool', headers=alice)).json()}
                assert rows['a01']['instructors_only'] is True and rows['down']['instructors_only'] is False
                assert await (await h.client.get('/api/projects', headers=bob)).json() == []
                assert len(await (await h.client.get('/api/projects', headers=alice)).json()) == 3
        run(go())

    def test_stale_session_cookie_is_ignored(self, tmp_path):
        async def go():
            async with Harness(tmp_path, web_over=PROXY_OVER) as h:
                stale = {S.COOKIE_NAME: S.encode(Identity(login='ghost', anonymous=True), SECRET)}
                assert (await (await h.client.get('/api/me', cookies=stale)).json())['identity'] is None
                me = await (await h.client.get('/api/me', cookies=stale, headers=who('alice'))).json()
                assert me['identity']['login'] == 'alice'
        run(go())

    def test_projects_with_the_proxy_identity(self, tmp_path):
        async def go():
            async with Harness(tmp_path, web_over=PROXY_OVER) as h:
                alice = who('alice', 'Émile Dupont', 'alice@example.org', group='INFO1')
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**alice, **CSRF})
                assert resp.status == 200, await resp.text()
                result = json.loads((await resp.text()).splitlines()[-1])
                assert result['status'] == 'created'
                rln = result['running_lab_name']
                assert rln.endswith('@@@alice')
                base = f'/api/projects/a01/{rln}'
                assert (await h.client.get(base, headers=alice)).status == 200
                resp = await h.client.put(f'{base}/answers', json={'answers': {TEXT_HASH: 'gw'}}, headers={**alice, **CSRF})
                assert resp.status == 200
                on_disk = json.loads((h.pub / 'projects' / rln / 'answers' / 'answers.json').read_text())
                assert (on_disk['login'], on_disk['fullname'], on_disk['email'], on_disk['group']) == \
                    ('alice', 'Émile Dupont', 'alice@example.org', 'INFO1')
                ws = await h.client.ws_connect(f'{base}/events', headers=alice)
                await h.client.post(f'{base}/states/final', headers={**alice, **CSRF})
                assert (await asyncio.wait_for(ws.receive_json(), 5))['t'] == 'answers'
                await ws.close()
                # ownership and the instructor role, at the portal and at the agent
                bob, prof = who('bob'), who('prof', groups=TEACHERS)
                assert (await h.client.get(base, headers=bob)).status == 403
                assert (await h.client.get(f'/projects/a01/{rln}', headers=bob)).status == 403
                assert await (await h.client.get('/api/projects', headers=bob)).json() == []
                assert (await h.client.get('/api/pool', headers=bob)).status == 403
                assert (await h.client.get('/api/pool/costs', headers=bob)).status == 403
                assert (await h.client.get(base, headers=prof)).status == 200
                assert (await h.client.get('/api/pool', headers=prof)).status == 200
                costs = await h.client.get('/api/pool/costs', headers=prof)     # the lab costs of the Open page
                assert costs.status == 200 and 'labs' in await costs.json()
                assert (await h.client.delete(base, headers={**alice, **CSRF})).status == 200
        run(go())


FORM = {'Content-Type': 'application/x-www-form-urlencoded'}
LDAP_OVER = {'auth': {'mode': 'ldap', 'ldap': {'uri': 'ldaps://127.0.0.1:1', 'bind_dn_template': 'uid={login},dc=x',
                                                'timeout': 1}}}
PASSWORD = 'sésame, ouvre-toi & viens'


class Directory:
    """The directory of LDAP mode replaced by one account (``Routes.ldap``)."""

    def __init__(self):
        self.asked = []

    async def authenticate(self, login, password, language):
        self.asked.append((login, password))
        if (login, password) == ('alice', PASSWORD):
            return Identity(login='alice', fullname='Alice', language=language)
        return None


async def by_hand(h, head: str | bytes, body: bytes = b'', *, timeout: float = 5.0) -> tuple:
    """One request written by hand on a connection of its own: *head* (one header per line,
    without the empty line), then *body* as it is, then nothing more.  ``(status, headers,
    body)`` of the answer, which must come although the request may never end."""
    reader, writer = await asyncio.open_connection('127.0.0.1', h.client.port)
    try:
        # bytes: a header whose value is no text (a client sends what it likes)
        raw = head if isinstance(head, bytes) else head.encode()
        writer.write(raw.replace(b'\n', b'\r\n') + b'\r\n\r\n' + body)
        await writer.drain()
        async with asyncio.timeout(timeout):
            status = int((await reader.readline()).split()[1])
            headers = {}
            while True:
                line = (await reader.readline()).decode().strip()
                if not line:
                    break
                name, _, value = line.partition(':')
                headers[name.strip().lower()] = value.strip()
            answer = await reader.readexactly(int(headers.get('content-length', '0')))
        return status, headers, answer
    finally:
        writer.close()


class TestACookieThatIsNoText:
    """The session cookie as a client may send it: with a character outside ASCII, with bytes
    that are no UTF-8.  It is the cookie of nobody, on every kind of address; each was an error
    500 with a traceback in the log (the identity is read before anything else)."""

    PATHS = ('/', '/projects', '/login', '/api/me', '/api/projects', '/api/labs', '/api/pool', '/static/x.css',
             '/nowhere')

    def test_it_is_the_cookie_of_nobody(self, tmp_path, caplog):
        async def go():
            async with Harness(tmp_path) as h:
                await h.login('A')
                good = [c for c in h.client.session.cookie_jar if c.key == S.COOKIE_NAME][0].value.encode()
                body = good.rpartition(b'.')[0]

                async def ask(path, cookie=None):
                    head = f'GET {path} HTTP/1.1\nHost: site'.encode()
                    if cookie is not None:
                        head += b'\nCookie: ' + S.COOKIE_NAME.encode() + b'=' + cookie
                    status, headers, answer = await by_hand(h, head)
                    return status, headers.get('location'), headers.get('content-type'), answer

                cookies = (body + '.é'.encode(), body + b'.\xff\xfe', good[:-1] + b'\xe9', good + b'\x80',
                           good[:-1] + 'é'.encode(), 'é.é'.encode(), b'\xff', b'.\xff\xfe')
                for path in self.PATHS:
                    nobody = await ask(path)
                    assert nobody[0] in (200, 302, 401, 404), (path, nobody)
                    for cookie in cookies:
                        assert await ask(path, cookie) == nobody, (path, cookie)
                # the two ends: nobody without cookie, the guest with the one of the sign-in
                assert json.loads((await ask('/api/me'))[3])['identity'] is None
                assert json.loads((await ask('/api/me', good))[3])['identity']['login'].startswith('guest-')
                assert (await ask('/api/projects', good))[0] == 200 and (await ask('/api/projects'))[0] == 401

        with caplog.at_level(logging.WARNING):
            run(go())
        assert [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR] == []


class TestSignInRequests:
    """The form and the JSON request of a sign-in, which anybody may send: read by the portal
    itself, 8 KiB at most, by no parser of the HTTP library (its form parser took a time that
    grew with the square of the number of fields, and the portal served nobody meanwhile)."""

    def test_the_fields_of_a_form(self):
        assert (LOGIN_BODY_LIMIT, LOGIN_MAX_FIELDS) == (8 << 10, 16)
        assert form_fields(b'') == {}
        # the first value of a field sent twice, the empty values, the end of line of a client
        assert form_fields(b'login=alice&password=a+b%26c%3D%C3%A9&login=mallory&empty=&flag\r\n') == {
            'login': 'alice', 'password': 'a b&c=é', 'empty': '', 'flag': ''}
        assert form_fields(b'a=%ff&b=\xff') == {'a': '\ufffd', 'b': '\ufffd'}     # no UTF-8: no error

        def fields(count: int) -> bytes:
            return b'&'.join(b'f%d=1' % n for n in range(count))
        assert len(form_fields(fields(LOGIN_MAX_FIELDS))) == LOGIN_MAX_FIELDS
        with pytest.raises(ValueError):
            form_fields(fields(LOGIN_MAX_FIELDS + 1))
        with pytest.raises(ValueError):
            form_fields(b'a=1&' * LOGIN_MAX_FIELDS + b'a=1')       # one field sent seventeen times

    def test_a_sign_in_of_each_mode_is_what_it_was(self, tmp_path):
        async def me(h) -> dict:
            return (await (await h.client.get('/api/me')).json())['identity']

        async def go():
            # anonymous mode: a display name and a language
            async with Harness(tmp_path / 'anonymous') as h:
                resp = await h.client.post('/login', data=b'display_name=Zo%C3%A9+la+b%C3%AAte&language=fr&x=\n',
                                           headers={'Content-Type': FORM['Content-Type'] + '; charset=utf-8'},
                                           allow_redirects=False)
                assert resp.status == 302 and resp.headers['Location'] == '/projects'
                guest = await me(h)
                assert (guest['fullname'], guest['language'], guest['anonymous']) == ('Zoé la bête', 'fr', True)
                # a body that is no form holds no field, as before: a guest without a name
                h.client.session.cookie_jar.clear()
                resp = await h.client.post('/login', data=b'display_name=Nobody', headers={'Content-Type': 'text/plain'},
                                           allow_redirects=False)
                assert resp.status == 302 and resp.headers['Location'] == '/projects'
                assert (await me(h))['fullname'] == ''
                h.client.session.cookie_jar.clear()
                assert (await h.login('Bob', 'en'))['fullname'] == 'Bob'
                # a JSON document that is no object holds no field either
                h.client.session.cookie_jar.clear()
                resp = await h.client.post('/api/login', data=b'[1, 2]', headers=CSRF)
                assert resp.status == 200 and (await resp.json())['identity']['fullname'] == ''
            # LDAP mode: a login and a password, the first value of a field sent twice
            async with Harness(tmp_path / 'ldap', auth_mode='ldap', web_over=LDAP_OVER) as h:
                directory = h.portal.routes.ldap = Directory()
                sent = urllib.parse.urlencode([('login', 'alice'), ('password', PASSWORD), ('login', 'mallory'),
                                               ('language', 'fr')])
                resp = await h.client.post('/login', data=sent.encode(), headers=FORM, allow_redirects=False)
                assert resp.status == 302 and resp.headers['Location'] == '/projects'
                assert directory.asked == [('alice', PASSWORD)]
                user = await me(h)
                assert (user['login'], user['language'], user['anonymous']) == ('alice', 'fr', False)
                h.client.session.cookie_jar.clear()
                resp = await h.client.post('/login', data={'login': 'alice', 'password': 'wrong'}, allow_redirects=False)
                assert resp.status == 302 and resp.headers['Location'] == '/login?error=password'
                assert await me(h) is None
                resp = await h.client.post('/api/login', json={'login': 'alice', 'password': PASSWORD}, headers=CSRF)
                assert resp.status == 200 and (await resp.json())['identity']['login'] == 'alice'
                h.client.session.cookie_jar.clear()
                resp = await h.client.post('/api/login', json={'login': 'alice', 'password': 'wrong'}, headers=CSRF)
                assert resp.status == 401 and (await resp.json())['error'] == 'wrong login or password'
            # proxy mode: no sign-in here
            async with Harness(tmp_path / 'proxy', web_over=PROXY_OVER) as h:
                resp = await h.client.post('/login', data={'login': 'alice', 'password': 'x'}, allow_redirects=False)
                assert resp.status == 302 and resp.headers['Location'] == '/login?error=proxy_mode'
                resp = await h.client.post('/api/login', json={'login': 'alice', 'password': 'x'}, headers=CSRF)
                assert resp.status == 403
        run(go())

    def test_no_parser_of_the_library_reads_a_sign_in(self, tmp_path, monkeypatch):
        """``Request.post()`` is the parser that was slow; none of the body readers of the
        library is used for a sign-in, so its version does not matter here."""
        async def go():
            async with Harness(tmp_path) as h:
                with monkeypatch.context() as patched:
                    def never(self, *args, **kw):
                        raise AssertionError('a body reader of the library was called')
                    for name in ('post', 'json', 'text', 'read', 'multipart'):
                        patched.setattr(aiohttp.web.BaseRequest, name, never)
                    resp = await h.client.post('/login', data={'display_name': 'Alice'}, allow_redirects=False)
                    assert resp.status == 302 and resp.headers['Location'] == '/projects'
                    h.client.session.cookie_jar.clear()
                    resp = await h.client.post('/api/login', json={'display_name': 'Bob'}, headers=CSRF)
                    assert resp.status == 200 and (await resp.json())['identity']['fullname'] == 'Bob'
        run(go())

    def test_a_request_over_the_limit_is_refused_before_it_is_read(self, tmp_path):
        async def go():
            async with Harness(tmp_path, web_over=TestAccessLog.over(tmp_path)) as h:
                # the length it declares is enough: none of its megabyte is sent, and the answer comes
                status, headers, answer = await by_hand(
                    h, f"POST /login HTTP/1.1\nHost: site\nContent-Type: {FORM['Content-Type']}\nContent-Length: {1 << 20}")
                assert (status, answer) == (413, b'the sign-in request is too large')
                assert headers['connection'] == 'close'
                status, headers, answer = await by_hand(
                    h, "POST /api/login HTTP/1.1\nHost: site\nContent-Type: application/json\n"
                       f"{S.CSRF_HEADER}: {S.CSRF_VALUE}\nContent-Length: {LOGIN_BODY_LIMIT + 1}")
                assert status == 413 and headers['connection'] == 'close'
                assert json.loads(answer) == {'error': 'the sign-in request is too large', 'status': 413}
                # sent in chunks, without a length: refused once one byte too many has come, the
                # end of the body never asked for
                chunked = f"POST /login HTTP/1.1\nHost: site\nContent-Type: {FORM['Content-Type']}\nTransfer-Encoding: chunked"

                def chunk(size: int) -> bytes:
                    return b'%x\r\n' % size + b'display_name=' + b'n' * (size - 13) + b'\r\n'
                assert (await by_hand(h, chunked, chunk(LOGIN_BODY_LIMIT + 1)))[0] == 413
                # the limit itself is allowed, in chunks and with a length
                status, headers, _ = await by_hand(h, chunked, chunk(LOGIN_BODY_LIMIT) + b'0\r\n\r\n')
                assert status == 302 and headers['location'] == '/projects'
                name = 'n' * (LOGIN_BODY_LIMIT - 13)
                resp = await h.client.post('/login', data=f'display_name={name}'.encode(), headers=FORM,
                                           allow_redirects=False)
                assert resp.status == 302 and resp.headers['Location'] == '/projects'
                h.client.session.cookie_jar.clear()
                resp = await h.client.post('/login', data=f'display_name={name}n'.encode(), headers=FORM,
                                           allow_redirects=False)
                assert resp.status == 413
                resp = await h.client.post('/api/login', json={'display_name': name}, headers=CSRF)
                assert resp.status == 413 and (await resp.json())['status'] == 413
            failed = [(l['login'], l['reason']) for l in TestAccessLog.lines(tmp_path) if l['event'] == 'login_failed']
            assert failed == [('', 'too_large')] * 5          # no login: none was read
        run(go())

    def test_a_request_over_the_limit_is_no_sign_in_attempt(self, tmp_path):
        """It takes nothing of the logins per minute of its address, and the directory is not
        asked; an attempt refused for that limit still tells its login in the log."""
        async def go():
            over = {**LDAP_OVER, 'limits': {'login_per_minute': 2}, **TestAccessLog.over(tmp_path)}
            async with Harness(tmp_path, auth_mode='ldap', web_over=over) as h:
                directory = h.portal.routes.ldap = Directory()
                for _ in range(5):
                    resp = await h.client.post('/api/login', json={'login': 'alice', 'password': 'x' * LOGIN_BODY_LIMIT},
                                               headers=CSRF)
                    assert resp.status == 413
                assert directory.asked == []
                statuses = []
                for _ in range(3):
                    resp = await h.client.post('/api/login', json={'login': 'bob', 'password': 'x'}, headers=CSRF)
                    statuses.append(resp.status)
                assert statuses == [401, 401, 429] and directory.asked == [('bob', 'x')] * 2
            failed = [(l['login'], l['reason']) for l in TestAccessLog.lines(tmp_path) if l['event'] == 'login_failed']
            assert failed == [('', 'too_large')] * 5 + [('bob', 'password')] * 2 + [('bob', 'rate_limited')]
        run(go())

    def test_bodies_that_are_no_sign_in(self, tmp_path, monkeypatch):
        async def go():
            async with Harness(tmp_path) as h:
                async def form(data, content_type=FORM['Content-Type']) -> int:
                    h.client.session.cookie_jar.clear()
                    resp = await h.client.post('/login', data=data, headers={'Content-Type': content_type},
                                               allow_redirects=False)
                    return resp.status

                def fields(count: int) -> bytes:
                    return b'&'.join(b'f%d=1' % n for n in range(count))
                assert await form(fields(LOGIN_MAX_FIELDS)) == 302
                assert await form(fields(LOGIN_MAX_FIELDS + 1)) == 400
                # as many fields as the limit holds: what took the old parser its time
                assert await form(b'&'.join([b'a'] * (LOGIN_BODY_LIMIT // 2))) == 400
                # a multipart form was read before; no page of the site sends one
                multipart = aiohttp.FormData()
                multipart.add_field('display_name', 'Alice')
                multipart.add_field('file', b'data', filename='f.bin')
                h.client.session.cookie_jar.clear()
                assert (await h.client.post('/login', data=multipart, allow_redirects=False)).status == 415

                async def api(data: bytes) -> int:
                    h.client.session.cookie_jar.clear()
                    resp = await h.client.post('/api/login', data=data,
                                               headers={**CSRF, 'Content-Type': 'application/json'})
                    return resp.status
                for body in (b'', b'{', b'\xff\xfe', b'[' * 100):
                    assert await api(body) == 400, body[:20]
                assert await api(b'"a text"') == 200
                # nested as deep as the limit allows: read, or refused by a Python that will not
                # go that deep, never an error of the portal
                deep = LOGIN_BODY_LIMIT // 2 - 1
                assert await api(b'[' * deep + b']' * deep) in (200, 400)
                # ... and when the parser does refuse it for its depth (how deep depends on the Python)
                with monkeypatch.context() as patched:
                    def too_deep(text, **kw):
                        raise RecursionError('maximum recursion depth exceeded')
                    patched.setattr(routes_module, 'json', types.SimpleNamespace(
                        **{**{name: getattr(json, name) for name in json.__all__}, 'loads': too_deep}))
                    assert await api(b'[[1]]') == 400
                assert await api(b'[[1]]') == 200
        run(go())

    def test_the_venv_of_a_checkout_has_an_aiohttp_with_the_repaired_form_parser(self):
        """The portal reads no form with the library any more; `make venv` still asks for the
        version that repaired it (3.14.4), for whatever else may call it."""
        makefile = (Path(__file__).resolve().parent.parent / 'Makefile').read_text(encoding='utf-8')
        asked = re.findall(r"pip install '?aiohttp(?![-\w])([^'\s]*)", makefile)
        assert len(asked) == 1 and asked[0].startswith('>='), asked
        assert tuple(int(n) for n in asked[0][2:].split('.')) >= (3, 14, 4)


class TestPoolPlacement:
    def test_pick_least_loaded(self):
        hosts = [HostConfig('a', 'http://a', TOKEN, 10), HostConfig('b', 'http://b', TOKEN, 10),
                 HostConfig('c', 'http://c', TOKEN, 10)]
        pool = Pool(hosts, session=None)
        pool.status['a'] = HostStatus(reachable=True, projects=5, load1=1.0)
        pool.status['b'] = HostStatus(reachable=True, projects=2, load1=3.0)
        pool.status['c'] = HostStatus(reachable=True, projects=2, load1=1.0)
        host, reservation = pool.pick()
        assert host.name == 'c' and pool.status['c'].projects == 3
        assert pool.pick()[0].name == 'b'
        # a status polled before the release keeps the reservation, one polled after consumes it
        pool.release(reservation)
        assert pool._consume('c', reservation.released_at - 1) == 1
        assert pool._consume('c', reservation.released_at + 1) == 0
        pool.status['b'] = HostStatus(reachable=True, projects=10)
        pool.status['c'] = HostStatus(reachable=True, projects=10, exam_mode=False)
        pool.status['a'] = HostStatus(reachable=True, projects=1, exam_mode=True)
        with pytest.raises(PoolError) as e:
            pool.pick()
        assert e.value.status == 503


class TestDisplayThroughThePortal:
    """The virtual X desktop: the JSON routes relayed, the RFB WebSocket pumped as it is."""

    @staticmethod
    def display_over(runtime_dir) -> dict:
        script = runtime_dir / 'xvnc'
        script.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{MOCK_XVNC}" "$@"\n')
        script.chmod(0o755)
        return {'display': {'enabled': True, 'user': display_user(runtime_dir), 'xvnc_command': str(script),
                            'window_manager_command': '', 'runtime_dir': str(runtime_dir),
                            'first_display': FIRST_DISPLAY, 'last_display': FIRST_DISPLAY + 1}}

    def test_display_relayed(self, tmp_path):
        import shutil
        import tempfile
        runtime_dir = Path(tempfile.mkdtemp(prefix='sre-x11-', dir='/tmp'))   # short: an AF_UNIX path

        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_X11': '1'}, agent_over=self.display_over(runtime_dir)) as h:
                await h.login('A')
                rln = (await h.start())['running_lab_name']
                base = f'/api/projects/a01/{rln}'
                project = (await (await h.client.get(base)).json())['project']
                assert project['display'] == {'available': True} and 'display' in project['tabs']
                status = await (await h.client.get(f'{base}/display')).json()
                assert status['available'] is True and status['display'] == FIRST_DISPLAY
                resp = await h.client.post(f'{base}/display', headers=CSRF)
                assert resp.status == 200 and (await resp.json())['running'] is True
                ws = await h.client.ws_connect(f'{base}/display/ws', protocols=(DISPLAY_SUBPROTOCOL,))
                assert ws.protocol == DISPLAY_SUBPROTOCOL
                msg = await asyncio.wait_for(ws.receive(), 5)
                assert msg.type == aiohttp.WSMsgType.BINARY and msg.data == b'RFB 003.008\n'
                await ws.send_bytes(b'\x00\x01\x02')
                msg = await asyncio.wait_for(ws.receive(), 5)
                assert msg.type == aiohttp.WSMsgType.BINARY and msg.data == b'\x00\x01\x02'
                await ws.close()
                h.client.session.cookie_jar.clear()
                await h.login('B')
                assert (await h.client.get(f'{base}/display')).status == 403
                assert (await h.client.post(f'{base}/display', headers=CSRF)).status == 403
                with pytest.raises(aiohttp.WSServerHandshakeError):
                    await h.client.ws_connect(f'{base}/display/ws', protocols=(DISPLAY_SUBPROTOCOL,))
        try:
            run(go())
        finally:
            shutil.rmtree(runtime_dir, ignore_errors=True)


class FakeRoleResolver:
    """The directory of proxy mode's ldap_roles, answering from dicts (or failing)."""

    def __init__(self, roles, fail=False, groups=None, administrators=None, fullnames=None):
        self.roles, self.fail, self.calls, self.groups = roles, fail, [], groups or {}
        self.administrators = set(administrators or ())
        self.fullnames = fullnames or {}

    def resolve(self, login):
        from sreweb.portal.auth_ldap import DirectoryLookup, LdapError
        self.calls.append(login)
        if self.fail:
            raise LdapError("directory down")
        return DirectoryLookup(self.roles.get(login, 'student'), self.groups.get(login, ''), login in self.administrators,
                               self.fullnames.get(login, ''))


class TestInstructorThroughThePortal:
    def test_watch_evaluation_and_instructor_mode(self, tmp_path):
        async def go():
            # three projects on the host: a status poll landing during a start counts the project
            # and its reservation, so the default cap of 3 refused the third start under load
            async with Harness(tmp_path, auth_mode='proxy', web_over=PROXY_OVER, host_over={'max_projects': 6}) as h:
                alice, bob, prof = who('alice', 'Alice', group='INFO1'), who('bob'), who('prof', groups=TEACHERS)
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**alice, **CSRF})
                rln = [json.loads(l) for l in (await resp.text()).splitlines()][-1]['running_lab_name']
                # the watch page and its data: instructors only
                assert (await h.client.get('/watch', headers=bob)).status == 403
                assert (await h.client.get('/api/watch', headers=bob)).status == 403
                assert (await h.client.get('/watch', allow_redirects=False)).status == 302
                page = await h.client.get('/watch', headers=prof)
                assert page.status == 200 and 'prof True True' in await page.text()   # a group source is configured
                rows = await (await h.client.get('/api/watch', headers=prof)).json()
                assert len(rows) == 1 and (rows[0]['host'], rows[0]['owner'], rows[0]['last_eval'], rows[0]['auto_eval_count']) == \
                    ('a01', 'alice', None, 0)
                # the owner's name and group from the start, before any answer
                assert (rows[0]['fullname'], rows[0]['group']) == ('Alice', 'INFO1')
                # the last action of the owner (the Last action column): none yet; the page of an
                # instructor on her project reports nothing of hers, her own page does, on its
                # events socket, through the relay
                assert rows[0]['last_action'] is None
                base = f'/api/projects/a01/{rln}'

                async def last_action():
                    return (await (await h.client.get('/api/watch', headers=prof)).json())[0]['last_action']

                helping = await h.client.ws_connect(f'{base}/events', headers=prof)
                await helping.send_str(json.dumps({'t': 'activity', 'ago': 0}))
                await asyncio.sleep(0.3)
                assert await last_action() is None
                own = await h.client.ws_connect(f'{base}/events', headers=alice)
                await own.send_str(json.dumps({'t': 'activity', 'ago': 20}))
                async with asyncio.timeout(5):
                    while (action := await last_action()) is None:
                        await asyncio.sleep(0.02)
                assert 20 <= action['age_s'] <= 25 and action['at']
                await own.close()
                await helping.close()
                # the instructor's own list stays theirs; the student's list unchanged
                assert await (await h.client.get('/api/projects', headers=prof)).json() == []
                assert [p['running_lab_name'] for p in await (await h.client.get('/api/projects', headers=alice)).json()] == [rln]
                assert (await h.client.get(f'{base}/evaluation', headers=alice)).status == 403
                assert (await h.client.get(f'{base}/evaluation', headers=prof)).status == 404
                await h.client.put(f'{base}/answers', json={'answers': {TEXT_HASH: 'gw'}}, headers={**alice, **CSRF})
                assert (await h.client.post(f'{base}/eval', headers={**alice, **CSRF})).status == 200
                rows = await (await h.client.get('/api/watch', headers=prof)).json()
                assert rows[0]['last_eval']['grade'] == 4.5 and rows[0]['fullname'] == 'Alice'
                assert rows[0]['auto_eval_count'] == 1      # the student's self-evaluation, counted live
                assert rows[0]['last_action']['age_s'] <= 5    # her answer and her evaluation: seen by the agent itself
                data = await (await h.client.get(f'{base}/evaluation', headers=prof)).json()
                assert data['mark'] == 18.0 and data['rows'] and data['archive'].endswith('.zst')
                # the lab summary: every project of the lab on every host with its last elements
                assert (await h.client.get('/api/watch/evaluations?lab=sre@dhcp.py', headers=bob)).status == 403
                assert (await h.client.get('/api/watch/evaluations', headers=prof)).status == 400
                rows = await (await h.client.get('/api/watch/evaluations?lab=sre@dhcp.py', headers=prof)).json()
                assert [(r['host'], r['owner'], r['group'], r['last_eval']['grade'], len(r['elements'])) for r in rows] == \
                    [('a01', 'alice', 'INFO1', 4.5, 3)]
                assert await (await h.client.get('/api/watch/evaluations?lab=none/x.py', headers=prof)).json() == []
                # the instructor evaluates the student's project (privileged on the agent) and writes
                # her answers (her file, her metadata kept: the Watch page still names her)
                assert (await h.client.post(f'{base}/eval', headers={**prof, **CSRF})).status == 200
                assert (await h.client.put(f'{base}/answers', json={'answers': {TEXT_HASH: 'x'}},
                                           headers={**prof, **CSRF})).status == 200
                got = await (await h.client.get(base, headers=prof)).json()
                assert got['owner'] == 'alice' and got['answers'][TEXT_HASH] == 'x' and 'answers_readonly' not in got
                assert got['fullname'] == 'Alice'   # the student's name in the title of the instructor's page
                assert (await (await h.client.get(base, headers=alice)).json())['answers'][TEXT_HASH] == 'x'
                rows = await (await h.client.get('/api/watch', headers=prof)).json()
                assert (rows[0]['owner'], rows[0]['fullname']) == ('alice', 'Alice')
                assert rows[0]['auto_eval_count'] == 1      # the instructor's evaluation is no self-evaluation
                # an instructor-mode project of the instructor; refused to a student
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py', 'instructor_mode': True},
                                           headers={**bob, **CSRF})
                assert resp.status == 403
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py', 'instructor_mode': True},
                                           headers={**prof, **CSRF})
                result = [json.loads(l) for l in (await resp.text()).splitlines()][-1]
                assert result['status'] == 'created' and result['running_lab_name'].endswith('@@@prof')
                view = (await (await h.client.get(f"/api/projects/a01/{result['running_lab_name']}?view=instructor",
                                                  headers=prof)).json())['project']
                assert view['instructor_mode'] and view['instructor_view'] and 'Solution' in view['informations_html']
                # the rows of the Projects page carry the mode: the Mode line of the cards (projects.js)
                mine = {r['running_lab_name']: (r['instructor_mode'], r['debug_project'])
                        for r in await (await h.client.get('/api/projects', headers=prof)).json()}
                assert mine[result['running_lab_name']] == (True, False)
                hers = [(r['instructor_mode'], r['debug_project'])
                        for r in await (await h.client.get('/api/projects', headers=alice)).json()]
                assert hers and set(hers) == {(False, False)}
                # a debug project (sre start --debug-web-project, the lab by its catalog name): refused
                # to a student too; the exam-only labs are listed to the instructor for it (another
                # instructor: a user has one start per start_interval)
                prof2 = who('prof2', groups=TEACHERS)
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py', 'debug_project': True},
                                           headers={**bob, **CSRF})
                assert resp.status == 403
                assert (await h.client.get('/api/labs?all=1', headers=bob)).status == 403
                names = [l['name'] for l in await (await h.client.get('/api/labs?all=1', headers=prof2)).json()]
                assert 'sre/_EXAM_/exam1.py' in names
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py', 'debug_project': True},
                                           headers={**prof2, **CSRF})
                result = [json.loads(l) for l in (await resp.text()).splitlines()][-1]
                assert result['status'] == 'created', result
                assert '@@@sre@dhcp.py@@@prof2' in result['running_lab_name']
                view = (await (await h.client.get(f"/api/projects/a01/{result['running_lab_name']}",
                                                  headers=prof2)).json())['project']
                assert view['debug_project'] and 'full_schema' in view['tabs'] and 'log' in view['tabs']
                mine = {r['running_lab_name']: (r['instructor_mode'], r['debug_project'])
                        for r in await (await h.client.get('/api/projects', headers=prof2)).json()}
                assert mine[result['running_lab_name']] == (False, True)
        run(go())

    def test_the_data_of_a_debug_project_is_relayed_for_an_instructor_alone(self, tmp_path):
        """``GET /api/projects/{host}/{rln}/data``, the Data tab of a debug project (the secrets
        of the lab): relayed to the agent for an instructor, the answer not kept by the browser.
        A student is refused by the portal itself, on their own session, whatever the project
        and whatever they add to the request: no agent is asked."""
        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=PROXY_OVER, host_over={'max_projects': 6}) as h:
                alice, bob = who('alice'), who('bob')
                prof, prof2 = who('prof', groups=TEACHERS), who('prof2', groups=TEACHERS)
                asked, relayed = [], h.portal.relay.json

                async def spy(host, identity, method, path, **kwargs):
                    if path.endswith('/data'):
                        asked.append((identity.login, identity.role, identity.spectator, identity.participant))
                    return await relayed(host, identity, method, path, **kwargs)
                h.portal.relay.json = spy

                async def start(user, **body) -> str:
                    resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py', **body}, headers={**user, **CSRF})
                    result = [json.loads(l) for l in (await resp.text()).splitlines()][-1]
                    assert result['status'] == 'created', result
                    return result['running_lab_name']

                plain = await start(alice)
                debug = await start(prof, debug_project=True)
                view = (await (await h.client.get(f'/api/projects/a01/{debug}', headers=prof)).json())['project']
                assert view['tabs'][-1] == 'data'
                # an instructor, the owner or a colleague: the fields of data.json as the agent gives them
                for instructor in (prof, prof2):
                    resp = await h.client.get(f'/api/projects/a01/{debug}/data', headers=instructor)
                    assert resp.status == 200 and resp.headers['Cache-Control'] == 'no-store'
                    assert await resp.json() == {'type': STUB_DATA_TYPE, 'data': STUB_DATA}
                assert asked == [('prof', 'instructor', False, False), ('prof2', 'instructor', False, False)]
                # a student: refused here, on their own project as on the debug one, whatever the
                # request says of them (the identity the agent is given is the portal's alone)
                del asked[:]
                forged = {'X-SRE-Role': 'instructor', 'X-SRE-Login': 'prof', 'X-SRE-View': 'instructor'}
                for student in (alice, bob):
                    for rln in (plain, debug):
                        for query, extra in (('', {}), ('?view=instructor', {}), ('?presentation=x', {}), ('', forged)):
                            resp = await h.client.get(f'/api/projects/a01/{rln}/data{query}', headers={**student, **extra})
                            text = await resp.text()
                            assert resp.status == 403 and STUB_DATA_SECRET not in text, (rln, query)
                            assert json.loads(text)['error'] == 'instructors only'
                assert asked == []
                # an instructor on a project that is not a debug one: the agent is asked, and refuses
                resp = await h.client.get(f'/api/projects/a01/{plain}/data', headers=prof)
                assert resp.status == 403 and STUB_DATA_SECRET not in await resp.text()
                assert asked == [('prof', 'instructor', False, False)]
        run(go())

    def test_join_through_the_portal(self, tmp_path):
        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=PROXY_OVER) as h:
                alice, prof = who('alice'), who('prof', groups=TEACHERS)
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**alice, **CSRF})
                rln = [json.loads(l) for l in (await resp.text()).splitlines()][-1]['running_lab_name']
                base = f'/api/projects/a01/{rln}'
                term = await h.client.ws_connect(f'{base}/terminals/m1', headers=alice, protocols=(TERMINAL_SUBPROTOCOL,))
                ready = await asyncio.wait_for(term.receive_json(), 5)
                sid = ready['session']
                joined = await h.client.ws_connect(f'{base}/terminals/m1?join={sid}&cols=90&rows=20', headers=prof,
                                                   protocols=(TERMINAL_SUBPROTOCOL,))
                ready = await asyncio.wait_for(joined.receive_json(), 5)
                assert ready['t'] == 'ready' and ready['session'] == sid and ready['clients'] == 2 and ready['joined']
                private = await h.client.ws_connect(f'{base}/terminals/m2?private=1', headers=prof,
                                                    protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await asyncio.wait_for(private.receive_json(), 5))['t'] == 'ready'
                listed = (await (await h.client.get(base, headers=alice)).json())['terminals']
                assert [t['id'] for t in listed] == [sid]              # the private one is not hers to see
                for ws in (private, joined, term):
                    await ws.close()
        run(go())

    def test_ldap_roles_in_proxy_mode(self, tmp_path):
        over = {'auth': {'mode': 'proxy', 'proxy': {'ldap_roles': True, 'ldap_roles_ttl': '10m',
                                                     'instructor_header': 'X-Remote-Gid', 'instructor_values': ['2000']},
                         'ldap': {'uri': 'ldaps://ldap.example.org', 'search_base': 'ou=people,dc=example,dc=org'}},
                'trusted_proxies': ['127.0.0.1', '::1']}
        with_group = {**over, 'auth': {**over['auth'], 'ldap': {**over['auth']['ldap'], 'attr_group': 'departmentNumber'},
                                       'proxy': {**over['auth']['proxy'], 'header_group': 'X-Remote-Group'}}}

        async def go():
            resolver = FakeRoleResolver({'zoe': 'instructor'})
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, role_resolver=resolver) as h:
                me = await (await h.client.get('/api/me', headers=who('zoe'))).json()
                assert me['identity']['role'] == 'instructor'
                await h.client.get('/api/me', headers=who('zoe'))
                assert resolver.calls == ['zoe']                          # cached
                assert (await (await h.client.get('/api/me', headers=who('bob'))).json())['identity']['role'] == 'student'
                # the header test comes first: no lookup for a header-granted role
                me = await (await h.client.get('/api/me', headers={**who('ann'), 'X-Remote-Gid': '2000'})).json()
                assert me['identity']['role'] == 'instructor' and 'ann' not in resolver.calls
                assert (await h.client.get('/watch', headers=who('zoe'))).status == 200
                assert 'zoe True False' in await (await h.client.get('/watch', headers=who('zoe'))).text()   # no group source
            # the lookup also reads the group (attr_group): then it runs for a header-made instructor too
            resolver = FakeRoleResolver({'zoe': 'instructor'}, groups={'zoe': 'INFO2', 'ann': 'INFO3', 'bob': 'INFO1'})
            async with Harness(tmp_path / 'g', auth_mode='proxy', web_over=with_group, role_resolver=resolver) as h:
                me = (await (await h.client.get('/api/me', headers=who('zoe'))).json())['identity']
                assert (me['role'], me['group']) == ('instructor', 'INFO2')
                me = (await (await h.client.get('/api/me', headers={**who('ann'), 'X-Remote-Gid': '2000'})).json())['identity']
                assert (me['role'], me['group']) == ('instructor', 'INFO3') and 'ann' in resolver.calls
                me = (await (await h.client.get('/api/me', headers=who('bob', group='HDR'))).json())['identity']
                assert (me['role'], me['group']) == ('student', 'HDR')           # the header's value wins
                assert 'zoe True True' in await (await h.client.get('/watch', headers=who('zoe'))).text()
            resolver = FakeRoleResolver({'zoe': 'instructor'}, fail=True)
            async with Harness(tmp_path / 'b', auth_mode='proxy', web_over=with_group, role_resolver=resolver) as h:
                me = (await (await h.client.get('/api/me', headers=who('zoe'))).json())['identity']
                assert (me['role'], me['group']) == ('student', '')      # the site stays up without the directory
                assert (await h.client.get('/projects', headers=who('zoe'))).status == 200
                me = (await (await h.client.get('/api/me', headers={**who('ann'), 'X-Remote-Gid': '2000'})).json())['identity']
                assert (me['role'], me['group']) == ('instructor', '')   # never demoted by a directory failure
        run(go())

    def test_ldap_groups_in_proxy_mode(self, tmp_path):
        """ldap_groups alone: the directory gives the group (never the role) of a user whose header
        carries none, and the group of the owners the Watch rows lack (the Qt GUI projects)."""
        over = {'auth': {'mode': 'proxy', 'proxy': {'ldap_groups': True, 'header_group': 'X-Remote-Group',
                                                     'instructor_header': 'X-Remote-Gid', 'instructor_values': ['2000']},
                         'ldap': {'uri': 'ldaps://ldap.example.org', 'search_base': 'ou=people,dc=example,dc=org',
                                  'attr_group': 'departmentNumber'}},
                'trusted_proxies': ['127.0.0.1', '::1']}

        async def go():
            resolver = FakeRoleResolver({'zoe': 'instructor'}, groups={'zoe': 'INFO9', 'alice': 'INFO1'},
                                        fullnames={'alice': 'Alice Dupont'})
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, role_resolver=resolver) as h:
                me = (await (await h.client.get('/api/me', headers=who('zoe'))).json())['identity']
                assert (me['role'], me['group']) == ('student', 'INFO9')          # the group, never the role
                zoe = {**who('zoe'), 'X-Remote-Gid': '2000'}
                me = (await (await h.client.get('/api/me', headers=zoe)).json())['identity']
                assert (me['role'], me['group']) == ('instructor', 'INFO9') and resolver.calls == ['zoe']   # cached
                me = (await (await h.client.get('/api/me', headers=who('bob', group='HDR'))).json())['identity']
                assert (me['role'], me['group']) == ('student', 'HDR') and 'bob' not in resolver.calls   # no lookup
                assert 'zoe True True' in await (await h.client.get('/watch', headers=zoe)).text()   # a group source
                # a project of alice, whose header has no group: the directory's goes into the metadata
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**who('alice'), **CSRF})
                rln = [json.loads(l) for l in (await resp.text()).splitlines()][-1]['running_lab_name']
                rows = await (await h.client.get('/api/watch', headers=zoe)).json()
                assert (rows[0]['owner'], rows[0]['group']) == ('alice', 'INFO1')
                # the answers file of a Qt GUI project carries no group: the row gets the directory's
                answers_file = h.pub / 'projects' / rln / 'answers' / 'answers.json'
                answers_file.write_text(json.dumps({'login': 'alice', 'fullname': 'Alice', 'hostname': 'pc1'}))
                rows = await (await h.client.get('/api/watch', headers=zoe)).json()
                assert (rows[0]['fullname'], rows[0]['group']) == ('Alice', 'INFO1')   # a managed project keeps its name
                assert resolver.calls.count('alice') == 1                           # one lookup, cached
                rows = await (await h.client.get('/api/watch/evaluations?lab=sre@dhcp.py', headers=zoe)).json()
                assert (rows[0]['owner'], rows[0]['group'], rows[0]['elements']) == ('alice', 'INFO1', None)
                assert resolver.calls.count('alice') == 1
                # a project of the Qt GUI (not managed by the agent): the directory's full name, not the
                # GECOS one of the answers file, on the Watch rows and in the lab summary
                answers_file.write_text(json.dumps({'login': 'alice', 'fullname': 'alice dupont', 'hostname': 'pc1'}))
                (h.pub / 'web-agent' / f'{rln}.json').unlink(missing_ok=True)
                h.agent.registry.projects[rln].managed = False
                rows = await (await h.client.get('/api/watch', headers=zoe)).json()
                assert (rows[0]['fullname'], rows[0]['group'], rows[0]['managed']) == ('Alice Dupont', 'INFO1', False)
                rows = await (await h.client.get('/api/watch/evaluations?lab=sre@dhcp.py', headers=zoe)).json()
                assert (rows[0]['fullname'], rows[0]['group'], rows[0]['managed']) == ('Alice Dupont', 'INFO1', False)
                assert resolver.calls.count('alice') == 1                           # still the cached lookup
        run(go())

    def test_complete_owners(self):
        """The Watch rows without a group: the directory's group by owner login, one lookup per
        login, nothing for an unknown login, an invalid login or a row with a group.  The rows
        of the projects the agent does not manage (the Qt GUI, whose answers file carries the
        GECOS name): the directory's full name whatever the group; a managed row, a row without
        the key and the owner the directory names not keep theirs."""
        from sreweb.portal.roles import RoleCache, complete_owners
        resolver = FakeRoleResolver({}, groups={'alice': 'INFO1'}, fullnames={'alice': 'Alice Dupont', 'carl': 'Carl'})
        cache = RoleCache(resolver, ttl=600)
        rows = [{'owner': 'alice', 'group': ''}, {'owner': 'alice'}, {'owner': 'bob', 'group': ''},
                {'owner': 'carl', 'group': 'KEEP'}, {'owner': '../x', 'group': ''}, {}]
        assert run(complete_owners(rows, cache)) is rows
        assert [r.get('group') for r in rows] == ['INFO1', 'INFO1', '', 'KEEP', '', None]
        assert all('fullname' not in r for r in rows)                   # managed rows: no name added
        assert sorted(resolver.calls) == ['alice', 'bob']
        rows = [{'owner': 'alice', 'group': '', 'fullname': 'alice dupont', 'managed': False},
                {'owner': 'alice', 'group': 'INFO1', 'fullname': 'alice dupont', 'managed': False},
                {'owner': 'alice', 'group': 'INFO1', 'fullname': 'alice dupont', 'managed': True},
                {'owner': 'alice', 'group': 'INFO1', 'fullname': 'alice dupont'},
                {'owner': 'bob', 'group': '', 'fullname': 'bob', 'managed': False},
                {'owner': 'carl', 'group': 'KEEP', 'fullname': '', 'managed': False}]
        run(complete_owners(rows, cache))
        assert [r['fullname'] for r in rows] == ['Alice Dupont', 'Alice Dupont', 'alice dupont', 'alice dupont',
                                                 'bob', 'Carl']
        assert [r.get('group') for r in rows] == ['INFO1', 'INFO1', 'INFO1', 'INFO1', '', 'KEEP']
        assert sorted(resolver.calls) == ['alice', 'bob', 'carl']        # alice and bob cached, carl looked up once
        failing = RoleCache(FakeRoleResolver({}, fail=True), ttl=600)
        before = [{'owner': 'alice', 'group': ''}, {'owner': 'alice', 'group': 'G', 'fullname': 'alice', 'managed': False}]
        assert run(complete_owners([dict(r) for r in before], failing)) == before

    def test_a_client_left_on_a_project_that_is_gone(self, tmp_path):
        """A tab left open on a project says so for ever: the Clients view tells that the project
        is closed, then that its host is off, from the last status of the host, as the Projects
        view, which lists neither; the browser stays listed."""
        import urllib.parse

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=PROXY_OVER) as h:
                pool = h.portal.pool
                alice, prof = who('alice', 'Alice'), who('prof', 'Prof', groups=TEACHERS)

                async def page_of_alice():
                    rows = (await (await h.client.get('/api/watch/clients', headers=prof)).json())['web']
                    row, = [r for r in rows if r['login'] == 'alice']
                    page, = row['pages']
                    return page

                async def projects():
                    return [r['running_lab_name'] for r in await (await h.client.get('/api/watch', headers=prof)).json()]

                # the statuses asked by hand from here: the polls of the portal would come in between
                asked = pool.refresh_host
                host = pool.hosts['a01']

                async def kept(host):
                    return pool.status[host.name]
                pool.refresh_host = kept
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**alice, **CSRF})
                rln = [json.loads(l) for l in (await resp.text()).splitlines()][-1]['running_lab_name']
                page = {'path': f'/projects/a01/{urllib.parse.quote(rln, safe="")}', 'host': 'a01', 'rln': rln}
                ws = await h.client.ws_connect('/api/presence/ws', params={'page': page['path']}, headers=alice)
                while not h.portal.presence.sockets():
                    await asyncio.sleep(0.02)
                # just created: the last status does not name it, and was asked before the page was opened
                assert rln not in pool.status['a01'].project_names
                assert await page_of_alice() == page
                await asked(host)
                assert rln in pool.status['a01'].project_names
                assert await page_of_alice() == page and await projects() == [rln]
                # closed, its page still open in the browser
                resp = await h.client.delete(f'/api/projects/a01/{urllib.parse.quote(rln, safe="")}',
                                             headers={**alice, **CSRF})
                assert resp.status in (200, 204), await resp.text()
                await asked(host)
                assert await page_of_alice() == {**page, 'state': 'closed'} and await projects() == []
                # ... then the host goes off
                await h.agent_server.close()
                await asked(host)
                assert not pool.status['a01'].reachable
                assert await page_of_alice() == {**page, 'state': 'host_off'} and await projects() == []
                await ws.close()
        run(go())

    def test_clients_of_the_watch_page(self, tmp_path, monkeypatch):
        """The Clients view: one row per browser connected to the portal (the tabs of a browser
        are one row, told by the id it sends, else by its address and User-Agent), one per user
        in the Qt GUI of a pool host; the addresses for the administrators only; and the
        ``clients`` of the Watch rows: the browsers of the owner on the project's page and their
        Qt GUI on its host, nobody else."""
        import os
        import time
        import urllib.parse
        from sreweb.agent import localgui
        from test_agent_localgui import BOOT, GUI, fake_proc, users
        from test_web_useragent import CHROME_WINDOWS, FIREFOX_LINUX
        monkeypatch.setattr(localgui, 'SYSTEM_UID_MAX', -1)    # the fake processes belong to whoever runs the tests
        over = {**PROXY_OVER, 'auth': {**PROXY_OVER['auth'], 'administrators': ['admin']}}
        id_a, id_b = 'a' * 24, 'b' * 24

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over) as h:
                presence = h.portal.presence

                async def until(predicate):
                    deadline = time.monotonic() + 5
                    while not predicate():
                        assert time.monotonic() < deadline, "the portal did not get there"
                        await asyncio.sleep(0.02)

                async def socket(headers, page, client=None):
                    before = len(presence.sockets())
                    params = {'page': page, **({'client': client} if client else {})}
                    ws = await h.client.ws_connect('/api/presence/ws', params=params, headers=headers)
                    await until(lambda: len(presence.sockets()) == before + 1)
                    return ws

                async def clients_of(headers):
                    resp = await h.client.get('/api/watch/clients', headers=headers)
                    assert resp.status == 200, await resp.text()
                    return await resp.json()

                async def watch_row():
                    return (await (await h.client.get('/api/watch', headers=prof)).json())[0]

                admin, prof = who('admin', 'Ada', groups=TEACHERS), who('prof', 'Prof', groups=TEACHERS)
                alice, bob = who('alice', 'Alice', group='INFO1'), who('bob', 'Bob')
                assert (await h.client.get('/api/watch/clients', headers=alice)).status == 403
                assert (await h.client.get('/api/watch/clients')).status == 401
                assert await clients_of(prof) == {'local': [], 'web': []}
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**alice, **CSRF})
                rln = [json.loads(l) for l in (await resp.text()).splitlines()][-1]['running_lab_name']
                page = f'/projects/a01/{urllib.parse.quote(rln, safe="")}'
                row = await watch_row()
                assert (row['owner'], row['clients'], row['client_local']) == ('alice', 0, False)

                # alice in Firefox on one machine: two tabs, one of them on her project
                firefox = {**alice, 'User-Agent': FIREFOX_LINUX, 'X-Forwarded-For': '10.0.1.7'}
                assert (await h.client.get('/api/me', headers=firefox)).status == 200    # her session from there
                session_start = h.portal.access.visits.get(('alice', '10.0.1.7')).first_seen
                tab1 = await socket(firefox, '/projects', id_a)
                tab2 = await socket(firefox, page, id_a)
                # ... and in Chrome on another one, without an id (a blocked storage): two tabs too
                chrome = {**alice, 'User-Agent': CHROME_WINDOWS, 'X-Forwarded-For': '10.0.1.8'}
                tab3 = await socket(chrome, '/open')
                tab4 = await socket(chrome, '/open')
                # bob claims the page of her project, the instructor helps on it
                tab5 = await socket({**bob, 'User-Agent': FIREFOX_LINUX}, page, id_b)
                tab6 = await socket({**prof, 'User-Agent': FIREFOX_LINUX}, page, id_b)

                data = await clients_of(admin)
                assert data['local'] == []
                rows = {(r['login'], r['browser']): r for r in data['web']}
                assert sorted(rows) == [('alice', 'Chrome'), ('alice', 'Firefox'), ('bob', 'Firefox'), ('prof', 'Firefox')]
                ff = rows[('alice', 'Firefox')]
                assert (ff['version'], ff['system'], ff['mobile'], ff['tabs']) == ('131', 'Linux', False, 2)
                assert (ff['fullname'], ff['group'], ff['role']) == ('Alice', 'INFO1', 'student')
                assert ff['pages'] == [{'path': '/projects', 'host': None, 'rln': None},
                                       {'path': page, 'host': 'a01', 'rln': rln}]
                assert ff['addrs'] == ['10.0.1.7'] and ff['since'] == round(session_start, 3) and ff['ua'] == FIREFOX_LINUX
                assert 'department:INFO1' in ff['groups'] and 'client' not in ff
                cr = rows[('alice', 'Chrome')]
                assert (cr['system'], cr['tabs'], cr['addrs']) == ('Windows', 2, ['10.0.1.8'])
                assert [p['path'] for p in cr['pages']] == ['/open']
                assert rows[('prof', 'Firefox')]['role'] == 'instructor'
                # the addresses are for the administrators: another instructor's rows carry none
                plain = await clients_of(prof)
                assert len(plain['web']) == 4 and not any('addrs' in r for r in plain['web'])
                assert all('addrs' in r for r in data['web'])

                # the count of the Watch row: the owner's browser on the page, neither bob nor the instructor
                assert (await watch_row())['clients'] == 1
                tab7 = await socket(chrome, page)                 # her second browser comes to the project
                assert (await watch_row())['clients'] == 2
                # the first one leaves the page (kept in the back/forward cache with its socket open)
                await tab2.send_str('{"t": "away"}')
                await until(lambda: sum(s.away for s in presence.sockets()) == 1)
                assert (await watch_row())['clients'] == 1
                ff = next(r for r in (await clients_of(admin))['web'] if (r['login'], r['browser']) == ('alice', 'Firefox'))
                assert ff['tabs'] == 1 and [p['path'] for p in ff['pages']] == ['/projects']
                await tab2.send_str('not json')                   # anything else changes nothing
                await tab2.send_str('{"t": "back"}')
                await until(lambda: not any(s.away for s in presence.sockets()))
                assert (await watch_row())['clients'] == 2

                # a page that is no path of the site is not kept, a long project path is
                long_page = '/projects/a01/' + urllib.parse.quote('1@@@' + '@'.join(['dir'] * 60) + '@x.py@@@bob', safe='')
                tab8 = await socket(bob, '//evil.example/x', id_b)
                tab9 = await socket(bob, long_page, id_b)
                assert len(long_page) > 200
                bob_row = next(r for r in (await clients_of(prof))['web'] if r['login'] == 'bob')
                assert sorted(p['path'] for p in bob_row['pages']) == sorted([page, long_page]) and bob_row['tabs'] == 3

                # alice also sits in the Qt GUI of the host: a local row, one more client of her project
                h.agent.proc_dir = fake_proc(tmp_path / 'proc', {4242: {'argv': GUI, 'start': 0}})
                h.agent.user_of = localgui.Users(users({os.getuid(): ('alice', 'alice liddell')}))
                h.agent._gui_users = None
                await h.portal.pool.refresh()
                data = await clients_of(prof)
                assert data['local'] == [{'host': 'a01', 'login': 'alice', 'fullname': 'alice liddell', 'group': '',
                                          'since': BOOT, 'managed': False, 'groups': []}]
                row = await watch_row()
                assert (row['clients'], row['client_local']) == (3, True)
                assert all('gui_users' not in r for r in await (await h.client.get('/api/pool', headers=prof)).json())

                for ws in (tab1, tab2, tab3, tab4, tab5, tab6, tab7, tab8, tab9):
                    await ws.close()
                await until(lambda: not presence.sockets())
                assert (await clients_of(prof))['web'] == []
                assert (await watch_row())['clients'] == 1          # the GUI alone
        run(go())


class TestEvaluationBudget:
    """``[limits] eval_interval``, the pause of a user between two evaluations: taken once the
    portal knows the request is theirs to make."""

    OVER = {**PROXY_OVER, 'limits': {'start_interval': 0, 'eval_interval': 60}}

    @staticmethod
    async def start(h, user) -> str:
        resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**user, **CSRF})
        result = [json.loads(l) for l in (await resp.text()).splitlines()][-1]
        assert result['status'] == 'created', result
        return result['running_lab_name']

    @staticmethod
    async def evaluate(h, user, rln, host='a01') -> tuple:
        resp = await h.client.post(f'/api/projects/{host}/{rln}/eval', headers={**user, **CSRF})
        return resp.status, (await resp.json()).get('error')

    @staticmethod
    def slots(h) -> list:
        return sorted(key for kind, key in h.portal.routes.limiter._last if kind == 'eval')

    @staticmethod
    def evaluations(tmp_path) -> int:
        """The ``sre eval`` calls of the host."""
        log = tmp_path / 'sre.log'
        calls = [json.loads(line)['argv'] for line in log.read_text().splitlines()] if log.exists() else []
        return sum(1 for argv in calls if 'eval' in argv)

    def test_a_stranger_takes_nothing_of_the_budget_of_the_owner(self, tmp_path):
        """The finding: the address of an evaluation names the owner of the project, and the
        budget of that name was taken before the portal looked at who was asking.  Any user
        could keep another one from evaluating, with a project that need not exist."""
        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=self.OVER, host_over={'max_projects': 6}) as h:
                alice, mallory = who('alice'), who('mallory')
                rln = await self.start(h, alice)
                invented = '20260101000000@@@sre@dhcp.py@@@alice'
                for target in (rln, invented, rln, invented):
                    assert await self.evaluate(h, mallory, target) == (403, 'not your project')
                assert self.slots(h) == [] and self.evaluations(tmp_path) == 0
                # her evaluation is hers to ask
                assert (await self.evaluate(h, alice, rln))[0] == 200
                assert self.slots(h) == ['alice'] and self.evaluations(tmp_path) == 1
                # ... with her own pause, as before
                assert await self.evaluate(h, alice, rln) == (429, 'please wait before evaluating again')
                assert await self.evaluate(h, mallory, rln) == (403, 'not your project')
                # the refusals took nothing of mallory's either
                mine = await self.start(h, mallory)
                assert (await self.evaluate(h, mallory, mine))[0] == 200
                assert self.slots(h) == ['alice', 'mallory'] and self.evaluations(tmp_path) == 2
        run(go())

    def test_an_invented_owner_leaves_no_entry(self, tmp_path):
        """Each name put in the address left an entry in the limiter, never removed."""
        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=self.OVER) as h:
                mallory = who('mallory')
                for n in range(50):
                    assert await self.evaluate(h, mallory, f'20260101000000@@@sre@dhcp.py@@@user{n}') == \
                        (403, 'not your project')
                # an address that names no owner, a host that does not exist
                assert await self.evaluate(h, mallory, 'no-owner') == (404, 'unknown project')
                assert (await self.evaluate(h, mallory, '20260101000000@@@sre@dhcp.py@@@mallory', host='nowhere'))[0] == 404
                assert self.slots(h) == [] and self.evaluations(tmp_path) == 0
        run(go())

    def test_an_instructor_evaluates_on_their_own_budget(self, tmp_path):
        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=self.OVER) as h:
                alice, prof = who('alice'), who('prof', groups=TEACHERS)
                rln = await self.start(h, alice)
                assert (await self.evaluate(h, prof, rln))[0] == 200
                assert self.slots(h) == ['prof']
                assert (await self.evaluate(h, alice, rln))[0] == 200           # the owner's is untouched
                assert (await self.evaluate(h, prof, rln))[0] == 429
                assert self.slots(h) == ['alice', 'prof'] and self.evaluations(tmp_path) == 2
        run(go())

    def test_the_budget_of_a_guest_is_their_address(self, tmp_path):
        async def go():
            async with Harness(tmp_path, web_over={'limits': {'start_interval': 0, 'eval_interval': 60}}) as h:
                await h.login('A')
                rln = (await h.start())['running_lab_name']
                assert (await h.client.post(f'/api/projects/a01/{rln}/eval', headers=CSRF)).status == 200
                assert (await h.client.post(f'/api/projects/a01/{rln}/eval', headers=CSRF)).status == 429
                assert self.slots(h) == ['addr:127.0.0.1']
                # without a session: refused before anything is taken
                h.client.session.cookie_jar.clear()
                assert (await h.client.post(f'/api/projects/a01/{rln}/eval', headers=CSRF)).status == 401
                assert self.slots(h) == ['addr:127.0.0.1']
        run(go())


class TestArchives:
    """The Archives page of the instructors and the collection of the evaluation archives into
    the database: the guards, the collector driven by hand on the real agent (the archives the
    fake sre writes), the queries on the fake database (test_web_accessdb.FakeServer), the
    archives lines of the log."""
    DB = {'host': 'db.example.org', 'user': 'sre_web', 'name': 'sre'}

    def test_guards_without_database(self, tmp_path):
        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=PROXY_OVER) as h:
                bob, prof = who('bob'), who('prof', groups=TEACHERS)
                assert h.portal.archives is None
                assert (await h.client.get('/archives', allow_redirects=False)).status == 302
                assert (await h.client.get('/archives', headers=bob)).status == 403
                page = await h.client.get('/archives', headers=prof)         # an instructor, no administrator needed
                assert page.status == 200 and 'prof True False True' in await page.text()   # no database; a group source
                assert (await h.client.get('/api/archives')).status == 401
                assert (await h.client.get('/api/archives', headers=bob)).status == 403
                for path in ('/api/archives', '/api/archives/summary?lab=x', '/api/archives/options', '/api/archives/3',
                             '/api/archives/3/file', '/api/archives/3/file/raw', '/api/archives/3/file/saved?name=x'):
                    resp = await h.client.get(path, headers=prof)
                    assert resp.status == 409 and 'access_log.database' in (await resp.json())['error'], path
        run(go())

    def test_archive_files(self, tmp_path):
        """``[archives] directory``: the content of the archive file of a row for the instructors
        (what ``sre cat`` shows), the file looked up by its name wherever it was moved since, the
        file itself and a saved file downloaded; the ``archive_file`` lines of the log."""
        import msgpack
        import zstandard
        from test_web_accessdb import FakeServer, Down
        from SRE.archive_summary import archive_record, read_archive
        from sreweb.portal.archives import COLUMNS, row_of_record
        server = FakeServer(table_exists=True)
        pub = tmp_path / 'pub'              # the fake sre writes its archives in pub/archives: one level down
        over = {**PROXY_OVER, 'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, 'database': self.DB},
                'archives': {'poll_interval': '1h', 'directory': str(pub)}}
        full = ['id', *COLUMNS]

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(server.connect, (Down,))) as h:
                assert h.portal.archive_files is not None and h.portal.routes.archive_files is h.portal.archive_files
                prof, bob = who('prof', 'Prof Essor', groups=TEACHERS), who('bob', 'Bob Test', group='INFO2')
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**bob, **CSRF})
                rln = [json.loads(l) for l in (await resp.text()).splitlines()][-1]['running_lab_name']
                assert (await h.client.post(f'/api/projects/a01/{rln}/eval', headers={**bob, **CSRF})).status == 200
                path = next((pub / 'archives').glob('*.zst'))
                raw = read_archive(str(path))
                row = row_of_record('a01', archive_record(raw, str(path)))
                assert row[2] == path.name and row[3] == rln
                server.select_names, server.select_rows = full, [(5, *row)]
                # the content of the file, found one level down
                resp = await h.client.get('/api/archives/5/file', headers=prof)
                view = await resp.json()
                assert resp.status == 200 and (view['id'], view['archive'], view['directory']) == (5, path.name, 'archives')
                assert view['size'] == path.stat().st_size and view['mismatch'] is False
                assert view['tests'][0]['machine'] == 'm1' and view['tests'][0]['commands'][0]['command'] == 'cat /etc/hostname'
                assert view['answers']['login'] == 'bob' and view['grades']['running_lab_name'] == rln
                assert view['grades']['grade_list'][0]['title'] and view['files'] == [] and 'data' in view
                # the file itself
                resp = await h.client.get('/api/archives/5/file/raw', headers=prof)
                assert resp.status == 200 and await resp.read() == path.read_bytes()
                assert resp.content_type == 'application/zstd'
                assert resp.headers['Content-Disposition'].startswith(f'attachment; filename="{path.name}"')
                # moved by the site while the portal runs (a rotation): found again by its name
                moved = pub / 'archives' / '2026-11-22' / 'pool1' / path.name
                moved.parent.mkdir(parents=True)
                path.rename(moved)
                view = await (await h.client.get('/api/archives/5/file', headers=prof)).json()
                assert view['directory'] == 'archives/2026-11-22/pool1' and view['answers']['login'] == 'bob'
                # the row of another project under that name (a file of the same name written by
                # something else): said so
                server.select_rows = [(5, *row[:3], 'another@@@lab@@@eve', *row[4:])]
                assert (await (await h.client.get('/api/archives/5/file', headers=prof)).json())['mismatch'] is True
                # an archive with saved files, in a directory of its own
                saved_name = '20261122150000_' + rln + '.zst'
                packed = msgpack.packb({**raw, 'files': {'capture é.pcap': b'\xd4\xc3\x00\xff', 'notes.txt': b'hi\n'}},
                                       use_bin_type=True)
                (pub / 'elsewhere').mkdir()
                (pub / 'elsewhere' / saved_name).write_bytes(zstandard.ZstdCompressor().compress(packed))
                server.select_rows = [(6, *row[:2], saved_name, *row[3:])]
                view = await (await h.client.get('/api/archives/6/file', headers=prof)).json()
                assert view['directory'] == 'elsewhere'
                assert view['files'] == [{'name': 'capture é.pcap', 'size': 4}, {'name': 'notes.txt', 'size': 3}]
                resp = await h.client.get('/api/archives/6/file/saved', params={'name': 'capture é.pcap'}, headers=prof)
                assert resp.status == 200 and await resp.read() == b'\xd4\xc3\x00\xff'
                assert resp.content_type == 'application/octet-stream'
                assert resp.headers['Content-Disposition'] == \
                    "attachment; filename=\"capture__.pcap\"; filename*=UTF-8''capture%20%C3%A9.pcap"
                resp = await h.client.get('/api/archives/6/file/saved?name=nothing', headers=prof)
                assert resp.status == 404 and (await resp.json())['error'] == "no such file in the archive"
                assert (await h.client.get('/api/archives/6/file/saved', headers=prof)).status == 400
                assert (await h.client.get('/api/archives/6/file/saved?name=' + 'x' * 300, headers=prof)).status == 400
                # the guards: instructors only, a row of the table only
                for path_ in ('/api/archives/6/file', '/api/archives/6/file/raw', '/api/archives/6/file/saved?name=notes.txt'):
                    assert (await h.client.get(path_)).status == 401, path_
                    assert (await h.client.get(path_, headers=bob)).status == 403, path_
                for bad in ('x', '²', '-1', '6.0'):
                    assert (await h.client.get(f'/api/archives/{bad}/file', headers=prof)).status == 404, bad
                server.select_rows = []
                resp = await h.client.get('/api/archives/7/file', headers=prof)
                assert resp.status == 404 and (await resp.json())['error'] == "unknown archive"
                # a row whose file is not in the directory (purged, or never copied there)
                server.select_rows = [(8, *row[:2], '20200101000000_gone@@@lab@@@bob.zst', *row[3:])]
                resp = await h.client.get('/api/archives/8/file', headers=prof)
                assert resp.status == 404 and (await resp.json())['error'] == "the archive file is not in the archives directory"
                resp = await h.client.get('/api/archives/8/file/raw', headers=prof)
                assert resp.status == 404
                # a name that is no archive name never reaches the directory
                server.select_rows = [(9, *row[:2], '../../etc/passwd', *row[3:])]
                resp = await h.client.get('/api/archives/9/file/raw', headers=prof)
                assert resp.status == 404 and 'not the name of an archive' in (await resp.json())['error']
                server.down = True
                resp = await h.client.get('/api/archives/5/file', headers=prof)
                assert resp.status == 503 and 'does not answer' in (await resp.json())['error']
                server.down = False
            lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
            files = [l for l in lines if l['event'] == 'archive_file']
            first = files[0]
            assert (first['login'], first['archive_id'], first['part'], first['archive'], first['status']) == \
                ('prof', '5', 'view', path.name, '200')
            assert any(l['part'] == 'raw' and l['status'] == '200' for l in files)
            saved = next(l for l in files if l['part'] == 'saved' and l['status'] == '200')
            assert (saved['archive_id'], saved['archive'], saved['file']) == ('6', saved_name, 'capture é.pcap')
            assert any(l['login'] == 'bob' and l['status'] == '403' for l in files)
            assert any(l.get('archive') == '../../etc/passwd' and l['status'] == '404' for l in files)
            assert not any(l['path'].startswith('/api/archives') for l in lines if l['event'] == 'denied')
        run(go())

    @pytest.mark.parametrize('suffix, replace', [('', False), ('@@@day@@@start', False),
                                                 ('@@@day@@@start', True), ('@@@start', True)])
    def test_archive_files_of_a_packed_project(self, tmp_path, suffix, replace):
        """The archives of a project replaced by one file, its pack (sbin/sre-archives):
        the Archive file view of each evaluation is the same, the file sent is an archive of
        its own with the content it had, and the collector lists each archive once more.
        With *replace* the directory of the project is replaced by that pack
        (``--replace-directories``): the same, the pack one level above."""
        import zstandard
        from archive_helpers import run_packing_tool
        from test_web_accessdb import FakeServer, Down
        from SRE.archive_summary import archive_record, read_archive
        from sreweb.portal.archives import COLUMNS, row_of_record
        server = FakeServer(table_exists=True)
        pub = tmp_path / 'pub'
        entry = str(pub / 'archives') + suffix
        over = {**PROXY_OVER, 'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, 'database': self.DB},
                'archives': {'poll_interval': '1h', 'directory': entry}, 'limits': {'eval_interval': 0}}
        full = ['id', *COLUMNS]

        def unpacked(data: bytes) -> bytes:
            return zstandard.ZstdDecompressor().decompress(data, max_output_size=1 << 24)

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(server.connect, (Down,)),
                               mock_env={'MOCK_ARCHIVES_SUFFIX': suffix} if suffix else None) as h:
                prof, bob = who('prof', 'Prof Essor', groups=TEACHERS), who('bob', 'Bob Test', group='INFO2')
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**bob, **CSRF})
                rln = [json.loads(l) for l in (await resp.text()).splitlines()][-1]['running_lab_name']
                for again in range(3):
                    if again:
                        await asyncio.sleep(1.1)           # another archive name
                    assert (await h.client.post(f'/api/projects/a01/{rln}/eval', headers={**bob, **CSRF})).status == 200
                paths = sorted((pub / 'archives').rglob('*.zst'), key=lambda p: p.name)
                assert len(paths) == 3
                rows = {5 + i: row_of_record('a01', archive_record(read_archive(str(p)), str(p))) for i, p in enumerate(paths)}
                # the collector takes the three archives
                store = h.portal.archives
                server.select_names, server.select_rows = ['host', 'archive'], []
                await store.tick()
                assert store.sink.flush(5)
                collected = [r[COLUMNS.index('archive')] for r in server.committed if len(r) == len(COLUMNS)]
                assert collected == [p.name for p in paths] and store.collector.cursors['a01'] == paths[-1].name
                contents = {p.name: unpacked(p.read_bytes()) for p in paths}
                where = str(paths[0].parent.relative_to(pub / 'archives'))

                async def answers() -> dict:
                    found = {}
                    for number, row in rows.items():
                        server.select_names, server.select_rows = full, [(number, *row)]
                        resp = await h.client.get(f'/api/archives/{number}/file', headers=prof)
                        view = await resp.json()
                        assert resp.status == 200 and view['archive'] == row[2] and view['mismatch'] is False
                        resp = await h.client.get(f'/api/archives/{number}/file/raw', headers=prof)
                        assert resp.status == 200 and resp.content_type == 'application/zstd'
                        assert resp.headers['Content-Disposition'].startswith(f'attachment; filename="{row[2]}"')
                        found[row[2]] = ({k: v for k, v in view.items() if k not in ('directory', 'size')},
                                         unpacked(await resp.read()), view['directory'])
                    return found

                before = await answers()
                assert {name: found[1] for name, found in before.items()} == contents
                assert {found[2] for found in before.values()} == {where if where != '.' else ''}
                assert len({found[0]['grades']['eval_date'] for found in before.values()}) == 3

                assert run_packing_tool(*(['--replace-directories'] if replace else []), pub / 'archives') == 0
                (pack,) = (pub / 'archives').rglob('pack_*.tzst')
                assert not list((pub / 'archives').rglob('*.zst'))
                if replace:
                    assert paths[0].parent.name == rln and not paths[0].parent.exists()
                    assert pack.parent == paths[0].parent.parent
                else:
                    assert pack.parent == paths[0].parent
                after = await answers()
                assert {name: found[:2] for name, found in after.items()} == {name: found[:2] for name, found in before.items()}
                assert {found[2] for found in after.values()} == {str(pack.relative_to(pub / 'archives'))}
                assert h.portal.archive_files.files.stats['packs'] >= 3
                # the collector: nothing new from its cursor; from nothing (a new table), the three
                # archives again, with the rows they had
                first = [r for r in server.committed if len(r) == len(COLUMNS)]
                server.select_names, server.select_rows = ['host', 'archive'], []
                await store.tick()
                assert store.sink.flush(5)
                assert [r for r in server.committed if len(r) == len(COLUMNS)] == first
                store.collector.cursors['a01'] = ''
                await store.tick()
                assert store.sink.flush(5)
                again = [r for r in server.committed if len(r) == len(COLUMNS)][3:]
                assert again == first
                # an archive of that project that is in no pack
                server.select_names = full
                server.select_rows = [(9, *rows[5][:2], '20200101000000_' + rln + '.zst', *rows[5][3:])]
                resp = await h.client.get('/api/archives/9/file', headers=prof)
                assert resp.status == 404 and (await resp.json())['error'] == "the archive file is not in the archives directory"
            lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
            files = [l for l in lines if l['event'] == 'archive_file']
            assert [l['status'] for l in files].count('200') == 12 and files[-1]['status'] == '404'
        run(go())

    def test_archive_files_of_a_directory_by_day(self, tmp_path):
        """The hosts keep their archives with one subdirectory per day (an entry of archive_dirs
        ending with `@@@day`): the collector takes them from the agent as before, and the
        Archive file view finds each file in the directory of its day.  ``directory`` of web.toml
        may be that entry as it is written in params.py."""
        from test_web_accessdb import FakeServer, Down
        from sreweb.portal.archives import COLUMNS
        server = FakeServer(table_exists=True)
        pub = tmp_path / 'pub'
        entry = str(pub / 'archives') + params.archive_dir_by_day_suffix
        over = {**PROXY_OVER, 'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, 'database': self.DB},
                'archives': {'poll_interval': '1h', 'directory': entry}, 'limits': {'eval_interval': 0}}
        full = ['id', *COLUMNS]

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(server.connect, (Down,)),
                               mock_env={'MOCK_ARCHIVES_BY_DAY': '1'}) as h:
                store = h.portal.archives
                assert h.portal.archive_files is not None and h.portal.archive_files.files.root == str(pub / 'archives')
                prof, bob = who('prof', 'Prof Essor', groups=TEACHERS), who('bob', 'Bob Test', group='INFO2')
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**bob, **CSRF})
                rln = [json.loads(l) for l in (await resp.text()).splitlines()][-1]['running_lab_name']

                async def evaluated() -> Path:
                    """One more evaluation of the project: its archive, the newest by its name."""
                    assert (await h.client.post(f'/api/projects/a01/{rln}/eval', headers={**bob, **CSRF})).status == 200
                    path = sorted((pub / 'archives').glob('*/*.zst'), key=lambda p: p.name)[-1]
                    assert path.parent.name == params.archive_day_of_name(path.name)
                    return path

                first = await evaluated()
                assert not list((pub / 'archives').glob('*.zst'))
                # the collector: the cursors from the (empty) table, then the archive of the agent
                server.select_names, server.select_rows = ['host', 'archive'], []
                await store.tick()
                assert store.sink.flush(5)
                rows = [r for r in server.committed if len(r) == len(COLUMNS)]
                assert len(rows) == 1 and rows[0][COLUMNS.index('archive')] == first.name
                assert store.collector.cursors['a01'] == first.name
                # the file of that row, in the directory of its day
                server.select_names, server.select_rows = full, [(5, *rows[0])]
                resp = await h.client.get('/api/archives/5/file', headers=prof)
                view = await resp.json()
                assert resp.status == 200 and (view['archive'], view['directory']) == (first.name, first.parent.name)
                assert view['answers']['login'] == 'bob' and view['grades']['running_lab_name'] == rln
                resp = await h.client.get('/api/archives/5/file/raw', headers=prof)
                assert resp.status == 200 and await resp.read() == first.read_bytes()
                # a later evaluation: one more row from the cursor, its file found as well
                await asyncio.sleep(1.1)                       # another archive name (a name per second)
                second = await evaluated()
                assert second != first
                server.select_names, server.select_rows = ['host', 'archive'], []
                await store.tick()
                assert store.sink.flush(5)
                rows = [r for r in server.committed if len(r) == len(COLUMNS)]
                assert [r[COLUMNS.index('archive')] for r in rows] == [first.name, second.name]
                server.select_names, server.select_rows = full, [(6, *rows[1])]
                view = await (await h.client.get('/api/archives/6/file', headers=prof)).json()
                assert (view['archive'], view['directory']) == (second.name, second.parent.name)
                # and the first archive of a day the portal has not seen yet (a day directory made
                # after its last reading of the tree)
                tomorrow = pub / 'archives' / '2099-12-31' / ('20991231120000' + second.name[14:])
                tomorrow.parent.mkdir()
                tomorrow.write_bytes(second.read_bytes())
                server.select_rows = [(7, *rows[1][:COLUMNS.index('archive')], tomorrow.name,
                                       *rows[1][COLUMNS.index('archive') + 1:])]
                resp = await h.client.get('/api/archives/7/file', headers=prof)
                view = await resp.json()
                assert resp.status == 200 and (view['archive'], view['directory']) == (tomorrow.name, '2099-12-31')
        run(go())
    @pytest.mark.parametrize('suffix', ['@@@daystart', '@@@start', '@@@day@@@start', '@@@daystart@@@start'])
    def test_archive_files_of_a_directory_with_suffixes(self, tmp_path, suffix):
        """The hosts keep their archives in subdirectories (an entry of archive_dirs with the
        suffixes of params.archive_dir_suffixes: a day, a project, or a project in a day): the
        collector takes them from the agent as before, and the Archive file view finds each
        file where its evaluation wrote it, also the one of a project started after the portal
        read the tree.  ``directory`` of web.toml may be that entry as params.py writes it."""
        from test_web_accessdb import FakeServer, Down
        from sreweb.portal.archives import COLUMNS
        server = FakeServer(table_exists=True)
        pub = tmp_path / 'pub'
        base = pub / 'archives'
        entry = str(base) + suffix
        over = {**PROXY_OVER, 'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, 'database': self.DB},
                'archives': {'poll_interval': '1h', 'directory': entry}, 'limits': {'eval_interval': 0}}
        full = ['id', *COLUMNS]

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(server.connect, (Down,)),
                               mock_env={'MOCK_ARCHIVES_SUFFIX': suffix}, host_over={'max_projects': 6}) as h:
                store = h.portal.archives
                assert h.portal.archive_files is not None and h.portal.archive_files.files.root == str(base)
                prof = who('prof', 'Prof Essor', groups=TEACHERS)

                async def started(user) -> str:
                    resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**user, **CSRF})
                    return [json.loads(l) for l in (await resp.text()).splitlines()][-1]['running_lab_name']

                async def evaluated(user, rln) -> Path:
                    """One more evaluation of the project: its archive, the newest by its name."""
                    assert (await h.client.post(f'/api/projects/a01/{rln}/eval', headers={**user, **CSRF})).status == 200
                    path = sorted(base.rglob(f'*_{rln}.zst'), key=lambda p: p.name)[-1]
                    when = params.string_to_datetime(path.name[:14])
                    assert str(path.parent) == params.archive_write_dir(entry, when, rln) != str(base)
                    return path

                async def collected() -> list:
                    """A tick of the collector: the rows of the table so far."""
                    server.select_names, server.select_rows = ['host', 'archive'], []
                    await store.tick()
                    assert store.sink.flush(5)
                    return [r for r in server.committed if len(r) == len(COLUMNS)]

                async def shown(row_id, row, path, rln):
                    """The Archive file view of a row finds the file where it is."""
                    server.select_names, server.select_rows = full, [(row_id, *row)]
                    resp = await h.client.get(f'/api/archives/{row_id}/file', headers=prof)
                    view = await resp.json()
                    assert resp.status == 200, view
                    assert (view['archive'], view['directory']) == (path.name, str(path.parent.relative_to(base)))
                    assert view['grades']['running_lab_name'] == rln
                    resp = await h.client.get(f'/api/archives/{row_id}/file/raw', headers=prof)
                    assert resp.status == 200 and await resp.read() == path.read_bytes()

                bob = who('bob', 'Bob Test', group='INFO2')
                rln = await started(bob)
                first = await evaluated(bob, rln)
                assert not list(base.glob('*.zst'))
                rows = await collected()
                assert [r[COLUMNS.index('archive')] for r in rows] == [first.name]
                assert store.collector.cursors['a01'] == first.name
                await shown(5, rows[0], first, rln)
                files = h.portal.archive_files.files
                before = dict(files.stats)
                # a later evaluation of the project: one more row from the cursor, its file beside the first
                await asyncio.sleep(1.1)                       # another archive name (a name per second)
                second = await evaluated(bob, rln)
                assert second.name > first.name
                rows = await collected()
                assert [r[COLUMNS.index('archive')] for r in rows] == [first.name, second.name]
                await shown(6, rows[1], second, rln)
                # a project started since the portal read the tree: its own directory, or one more file of the day
                alice = who('alice', 'Alice A', group='INFO1')
                alice_rln = await started(alice)
                await asyncio.sleep(1.1)
                third = await evaluated(alice, alice_rln)
                rows = await collected()
                assert [r[COLUMNS.index('archive')] for r in rows] == [first.name, second.name, third.name]
                await shown(7, rows[2], third, alice_rln)
                # the tree was not read again for either: the directory of a project is reached by
                # its name (unless midnight passed and the new project is in the directory of another day)
                beside = third.parent.parent == first.parent.parent if '@@@start' in suffix else third.parent == first.parent
                spent = {key: files.stats[key] - before[key] for key in ('listings', 'refreshes')}
                assert spent == {'listings': 0, 'refreshes': 0} or not beside
                assert files.status()['projects'] == (1 if '@@@start' in suffix else 0) or not beside
        run(go())


    def test_collected_from_the_agent_and_queried(self, tmp_path):
        from test_web_accessdb import FakeServer, Down
        from sreweb.portal.archives import COLUMNS, row_to_dict
        server = FakeServer(table_exists=True)
        over = {**PROXY_OVER, 'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, 'database': self.DB},
                'archives': {'poll_interval': '1h'}}
        names, full = ['id', *COLUMNS[:-1]], ['id', *COLUMNS]

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(server.connect, (Down,))) as h:
                store = h.portal.archives
                assert store is not None and 'table archives' in store.describe() and store.collector is not None
                prof, bob = who('prof', 'Prof Essor', groups=TEACHERS), who('bob', 'Bob Test', group='INFO2')
                page = await h.client.get('/archives', headers=prof)
                assert page.status == 200 and 'prof True True True' in await page.text()
                # bob starts and evaluates a project through the portal: the fake sre writes an archive
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**bob, **CSRF})
                lines = [json.loads(l) for l in (await resp.text()).splitlines()]
                rln = lines[-1]['running_lab_name']
                assert (await h.client.post(f'/api/projects/a01/{rln}/eval', headers={**bob, **CSRF})).status == 200
                # the collector, driven by hand: the cursors from the (empty) table, then the agent's archives
                server.select_names, server.select_rows = ['host', 'archive'], []
                await store.tick()
                assert store.sink.flush(5)
                rows = [r for r in server.committed if len(r) == len(COLUMNS)]
                assert len(rows) == 1 and store.collector.cursors['a01'].endswith(f'_{rln}.zst')
                row = row_to_dict(full, (1, *rows[0]))
                assert (row['host'], row['rln'], row['lab'], row['canonical_lab'], row['login'], row['fullname'],
                        row['group'], row['hostname']) == \
                    ('a01', rln, 'sre/dhcp.py', 'sre/dhcp.py', 'bob', 'Bob Test', 'INFO2', 'pool1')
                assert (row['grade'], row['max_grade'], row['mark'], row['maximum_mark'], row['errors'], row['exam']) == \
                    (4.5, 5.0, 18.0, 20.0, 0, False)
                assert [e['title'] for e in row['details']['elements']] == ['Default route of m1', 'Address of m2',
                                                                            'IPv6 route of m1']
                assert row['details']['managed'] is True and row['details']['parts'][0]['title'] == 'Routing'
                kind, sql, args = server.statements_of('INSERT IGNORE INTO `archives`')[-1]
                assert kind == 'many' and len(args) == 1
                await store.tick()                                             # nothing new on the host
                assert len([r for r in server.committed if len(r) == len(COLUMNS)]) == 1
                # the reader answers what the fake server scripts
                server.select_names, server.select_rows = names, [(5, *rows[0][:-1])]
                page = await (await h.client.get('/api/archives?student=bo&group=INFO2&lab=dhcp&limit=2', headers=prof)).json()
                assert page['limit'] == 2 and page['more'] is False and len(page['rows']) == 1
                assert page['rows'][0]['id'] == 5 and page['rows'][0]['group'] == 'INFO2' and 'details' not in page['rows'][0]
                assert page['database']['connected'] is True and page['database']['collector']['collected'] == 1
                kind, sql, args = next(s for s in reversed(server.statements) if s[1].startswith('SELECT t.id'))
                assert 't.login LIKE %s' in sql and 't.grp = %s' in sql and 'NOT EXISTS' in sql
                assert args == ['bo%', '%bo%', 'INFO2', '%dhcp%', '%dhcp%', 3]       # the lab: path or file run
                assert (await h.client.get('/api/archives?show=best', headers=prof)).status == 400
                assert (await h.client.get('/api/archives', headers=bob)).status == 403
                # the detail, the summary, the options
                server.select_names, server.select_rows = full, [(5, *rows[0])]
                detail = await (await h.client.get('/api/archives/5', headers=prof)).json()
                assert detail['id'] == 5 and detail['details']['elements'][1]['grade'] == 1.5 and detail['login'] == 'bob'
                assert (await h.client.get('/api/archives/x', headers=prof)).status == 404
                server.select_rows = []
                assert (await h.client.get('/api/archives/6', headers=prof)).status == 404
                server.select_rows = [(5, *rows[0])]
                # the archive files themselves: [archives] directory is not set here
                assert h.portal.archive_files is None
                resp = await h.client.get('/api/archives/5/file', headers=prof)
                assert resp.status == 409 and '[archives] directory' in (await resp.json())['error']
                routes = h.portal.routes                                       # the two report slots busy: 503
                routes.heavy_wait = 0.2
                await routes._heavy.acquire()
                await routes._heavy.acquire()
                resp = await h.client.get('/api/archives/summary?lab=dhcp', headers=prof)
                assert resp.status == 503 and (await resp.json())['retry_after'] == 5
                routes._heavy.release()
                routes._heavy.release()
                summary = await (await h.client.get('/api/archives/summary?lab=dhcp', headers=prof)).json()
                assert summary['truncated'] is False and summary['limit'] == 500
                assert summary['rows'][0]['details']['parts'][0]['title'] == 'Routing'
                kind, sql, args = next(s for s in reversed(server.statements) if s[1].startswith('SELECT t.id'))
                assert 't2.login = t.login' in sql and 'ORDER BY t.login' in sql and args == ['%dhcp%', '%dhcp%', 501]
                assert (await h.client.get('/api/archives/summary', headers=prof)).status == 400
                server.select_names, server.select_rows = ['lab'], [('sre/dhcp.py',), ('other.py',)]
                options = await (await h.client.get('/api/archives/options', headers=prof)).json()
                assert options['labs'] == ['sre/dhcp.py', 'other.py']      # the fake answers the same rows to both queries
                server.down = True
                resp = await h.client.get('/api/archives', headers=prof)
                assert resp.status == 503 and 'does not answer' in (await resp.json())['error']
                server.down = False
            # the archives lines of the log: the filters, the view, the id; a student's call has a status, not denied
            lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
            archives = [l for l in lines if l['event'] == 'archives']
            assert archives[0]['login'] == 'prof' and archives[0]['student_filter'] == 'bo'
            assert archives[0]['show_filter'] == 'project' and archives[0]['status'] == '200'
            assert any(l.get('archive_id') == '5' for l in archives) and any(l.get('view') == 'summary' for l in archives)
            assert any(l['login'] == 'bob' and l['status'] == '403' for l in archives)
            assert not any(l['path'].startswith('/api/archives') for l in lines if l['event'] == 'denied')
        run(go())

    def test_re_evaluation_replaces_the_row(self, tmp_path):
        """`sre re-eval --update-web` on the pool host: the re-graded results it queued there
        (the spool of SRE.web_updates) reach the table at the next collection — the row of the
        archive written again under its id, with the host, the name and the group of the first
        collection — and leave the host; one whose evaluation the table does not hold waits."""
        from test_web_accessdb import Down
        from test_web_archives import TableServer
        from SRE import params, web_updates
        from SRE.archive_summary import archive_record, read_archive
        from sreweb.portal.archives import COLUMNS, KEPT_COLUMNS
        server = TableServer({})
        over = {**PROXY_OVER, 'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, 'database': self.DB},
                'archives': {'poll_interval': '1h'}}

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(server.connect, (Down,))) as h:
                store, bob = h.portal.archives, who('bob', 'Bob Test', group='INFO2')
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**bob, **CSRF})
                rln = [json.loads(l) for l in (await resp.text()).splitlines()][-1]['running_lab_name']
                assert (await h.client.post(f'/api/projects/a01/{rln}/eval', headers={**bob, **CSRF})).status == 200
                server.select_names, server.select_rows = ['host', 'archive'], []
                await store.tick()                                             # the first collection
                assert store.sink.flush(5)
                [collected] = [r for r in server.committed if len(r) == len(COLUMNS)]   # not the log's rows
                first = dict(zip(COLUMNS, collected))
                assert (first['grade'], first['fullname'], first['grp']) == (4.5, 'Bob Test', 'INFO2')
                # the table now holds that row, under the id 5
                [path] = (h.pub / 'archives').iterdir()
                server.rows[path.name] = (5, rln, *(first[c] for c in KEPT_COLUMNS), first['details'])
                # the instructor fixes the lab and re-evaluates the archive on the host, later
                again = archive_record(read_archive(str(path)), str(path))
                again.update(grade=5.0, mark=20.0, re_eval_date='2026-11-10T09:00:00', fullname='bob', group='')
                again['elements'][0]['grade'] = 2.5
                missing = dict(again, archive='20200101000000_' + rln + '.zst')    # an evaluation the table lacks
                spool = h.pub / params.web_updates_dir_name
                assert web_updates.prepare(spool) is None
                web_updates.queue_update(again, spool)
                web_updates.queue_update(missing, spool)
                await store.tick()
                [(kind, sql, args)] = server.statements_of('REPLACE INTO `archives`')
                row = dict(zip(('id',) + COLUMNS, args))
                assert kind == 'one' and tuple(args) in server.committed
                assert (row['id'], row['archive'], row['rln'], row['grade'], row['mark']) == (5, path.name, rln, 5.0, 20.0)
                assert all(row[c] == first[c] for c in KEPT_COLUMNS)           # ts, host, lab file, name, group
                details = json.loads(row['details'])
                assert details['managed'] is True and details['re_eval_date'] == '2026-11-10T09:00:00'
                assert details['elements'][0]['grade'] == 2.5
                assert store.collector.updated == 1 and store.status()['collector']['updated'] == 1
                assert len(server.statements_of('INSERT IGNORE INTO `archives`')) == 1      # the first collection's
                assert [p.name for p in spool.iterdir()] == [web_updates.entry_name(missing['archive'])]
                await store.tick()                                             # it waits: asked again, nothing written
                assert len(server.statements_of('REPLACE INTO')) == 1 and len(list(spool.iterdir())) == 1
        run(go())

    @pytest.mark.parametrize('named', [False, True])
    def test_re_evaluation_sent_by_another_host(self, tmp_path, caplog, named):
        """Two pool hosts.  An evaluation of a01 is in the table; a re-evaluation of that archive
        is queued on a02 (`sre re-eval --update-web` run there, or anything written in the spool
        of that host).  Unless `[archives] update_hosts` names a02, the row is not touched: the
        entry leaves the host, the portal warns and the Archives page is told; a01 itself goes on
        replacing its row.  When the site names a02, the row is replaced, still under the name
        of a01, and says where its results came from."""
        from test_web_accessdb import Down
        from test_web_archives import TableServer
        from SRE import params, web_updates
        from SRE.archive_summary import archive_record, read_archive
        from sreweb.portal.archives import COLUMNS, KEPT_COLUMNS
        server = TableServer({})
        over = {**PROXY_OVER, 'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, 'database': self.DB},
                'archives': {'poll_interval': '1h', **({'update_hosts': ['a02']} if named else {})}}
        dropped = ('archives: a02: 1 re-evaluation(s) dropped: another host reported their evaluations, '
                   'and [archives] update_hosts does not name a02')

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(server.connect, (Down,)),
                               second={}) as h:
                store, bob, prof = h.portal.archives, who('bob', 'Bob Test', group='INFO2'), who('prof', groups=TEACHERS)
                await TestTheNextHostWhenOneHasNoRoom.polled(h)
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**bob, **CSRF})
                last = [json.loads(l) for l in (await resp.text()).splitlines()][-1]
                rln = last['running_lab_name']
                assert (await h.client.post(f'/api/projects/a01/{rln}/eval', headers={**bob, **CSRF})).status == 200
                server.select_names, server.select_rows = ['host', 'archive'], []
                await store.tick()                                             # the first collection, from a01
                assert store.sink.flush(5)
                [collected] = [r for r in server.committed if len(r) == len(COLUMNS)]
                first = dict(zip(COLUMNS, collected))
                assert (first['host'], first['grade'], first['login']) == ('a01', 4.5, 'bob')
                [path] = (h.pub / 'archives').iterdir()
                server.rows[path.name] = (5, rln, *(first[c] for c in KEPT_COLUMNS), first['details'])
                # the spool of the second host: the same archive, other results, and what a record
                # may claim about where it comes from
                again = archive_record(read_archive(str(path)), str(path))
                again.update(grade=5.0, mark=20.0, re_eval_date='2026-11-10T09:00:00', hostname='a01',
                             host='a01', updated_from='a01', updated_at=1)
                theirs = h.second_dir / 'pub' / params.web_updates_dir_name
                assert web_updates.prepare(theirs) is None
                web_updates.queue_update(again, theirs)
                before = time.time()
                with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                    await store.tick()
                assert list(theirs.iterdir()) == []                            # settled either way: gone from the host
                replaced = server.statements_of('REPLACE INTO `archives`')
                page = await (await h.client.get('/api/archives', headers=prof)).json()
                refused = page['database']['collector']['refused']
                if not named:
                    assert replaced == [] and store.collector.updated == 0
                    assert not [r for r in server.committed if len(r) == len(COLUMNS) + 1]
                    assert [r.message for r in caplog.records if 'dropped' in r.message] == [dropped]
                    assert [(r['host'], r['count']) for r in refused] == [('a02', 1)] and 0 <= refused[0]['age_s'] < 60
                    # the host that reported the evaluation replaces it, as before
                    mine = h.pub / params.web_updates_dir_name
                    assert web_updates.prepare(mine) is None
                    web_updates.queue_update(again, mine)
                    await store.tick()
                    assert list(mine.iterdir()) == []
                    [(kind, sql, args)] = server.statements_of('REPLACE INTO `archives`')
                    sender = 'a01'
                else:
                    assert refused == [] and not [r for r in caplog.records if 'dropped' in r.message]
                    [(kind, sql, args)] = replaced
                    sender = 'a02'
                row = dict(zip(('id',) + COLUMNS, args))
                assert tuple(args) in server.committed and store.collector.updated == 1
                assert (row['id'], row['host'], row['archive'], row['grade'], row['mark']) == (5, 'a01', path.name, 5.0, 20.0)
                details = json.loads(row['details'])
                assert details['updated_from'] == sender and int(before) <= details['updated_at'] <= time.time()
                assert details['re_eval_date'] == '2026-11-10T09:00:00' and details['managed'] is True
        run(go())

    def test_report_download(self, tmp_path, monkeypatch):
        """POST /api/archives/report: the ticked rows, expanded to their projects by one SELECT,
        become the records one agent turns into the download through sre report (the fake sre
        answers a zip of what it received), relayed with its headers; the guards, the caps, the
        report lines of the log."""
        import io
        import zipfile
        from test_web_accessdb import FakeServer, Down
        from test_web_archives import record as fake_record
        from sreweb.portal import routes as routes_module
        from sreweb.portal.archives import COLUMNS, row_of_record, REPORT_MAX_LIGHT_ROWS, REPORT_MAX_ROWS
        server = FakeServer(table_exists=True)
        over = {**PROXY_OVER, 'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, 'database': self.DB},
                'archives': {'poll_interval': '1h'}}
        full = ['id', *COLUMNS]
        bob_rln = '20261025110000@@@sre@dhcp.py@@@bob'
        alice_row = (5, *row_of_record('a01', fake_record()))
        bob_row = (6, *row_of_record('a01', fake_record(archive=f'20261025110500_{bob_rln}.zst', running_lab_name=bob_rln,
                                                         login='bob', fullname='Bob B')))
        mock_log = tmp_path / 'mock.log'

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(server.connect, (Down,)),
                               mock_env={'MOCK_SRE_LOG': str(mock_log)}) as h:
                prof, bob = who('prof', 'Prof Essor', groups=TEACHERS), who('bob')

                def post(body, headers=prof):
                    return h.client.post('/api/archives/report', json=body, headers={**headers, **CSRF})

                # the guards
                assert (await h.client.post('/api/archives/report', json={}, headers=CSRF)).status == 401
                assert (await post({'kind': 'sheet', 'ids': [5]}, bob)).status == 403
                for bad in ({}, {'kind': 'pdf', 'ids': [5]}, {'kind': 'sheet', 'ids': []},
                            {'kind': 'sheet', 'ids': [5], 'options': {'no_parts': 1}}):
                    assert (await post(bad)).status == 400, bad
                # the download: every row of the project comes back as a record
                server.select_names, server.select_rows = full, [alice_row, bob_row]
                resp = await post({'kind': 'sheet', 'ids': [5], 'options': {'separate_instances': True}})
                assert resp.status == 200, await resp.text()
                assert resp.headers['Content-Type'] == 'application/vnd.oasis.opendocument.spreadsheet'
                # the name the agent gave, kept by the portal; the policy of a relayed answer
                assert re.fullmatch(r'attachment; filename="evaluations_dhcp_\d{8}-\d{4}\.ods"',
                                    resp.headers['Content-Disposition']), resp.headers['Content-Disposition']
                assert resp.headers['Content-Security-Policy'] == RELAYED_POLICY
                with zipfile.ZipFile(io.BytesIO(await resp.read())) as archive:
                    records = json.loads(archive.read('records.json'))
                    assert archive.read('flags.txt').decode().splitlines() == ['--separate-instances', '--lang en']
                assert [r['login'] for r in records] == ['alice', 'bob']
                assert records[0]['eval_date'] == '2026-10-25T08:01:02+00:00' and 'details' not in records[0]
                assert records[0]['elements'][0]['title'] == {'en': 'both', 'fr': 'les deux'}
                kind, sql, args = next(s for s in reversed(server.statements) if s[1].startswith('SELECT t.id'))
                assert 't.rln IN (SELECT s.rln FROM `archives` s WHERE s.id IN (%s))' in sql and args == [5, REPORT_MAX_ROWS + 1]
                entry = json.loads(mock_log.read_text().splitlines()[-1])
                assert entry['argv'] == ['report', '--lang', 'en', '--separate-instances', '--', 'sheet']
                assert entry['user_mode'] is False and entry['env']['LOGNAME'] == 'prof'
                # the ticked rows alone
                resp = await post({'kind': 'outline', 'ids': [5, 6], 'options': {'all_evaluations': False}})
                assert resp.status == 200 and resp.headers['Content-Type'] == 'application/zip'
                assert resp.headers['Content-Disposition'].startswith('attachment; filename="reports_dhcp_')
                kind, sql, args = next(s for s in reversed(server.statements) if s[1].startswith('SELECT t.id'))
                assert 'WHERE t.id IN (%s, %s)' in sql and args == [5, 6, REPORT_MAX_ROWS + 1]
                # the summary spreadsheet alone (what sre outline -o gives)
                resp = await post({'kind': 'summary', 'ids': [5]})
                assert resp.status == 200 and resp.headers['Content-Type'] == 'application/vnd.oasis.opendocument.spreadsheet'
                assert resp.headers['Content-Disposition'].startswith('attachment; filename="summary_dhcp_')
                assert json.loads(mock_log.read_text().splitlines()[-1])['argv'] == ['report', '--lang', 'en', '--', 'summary']
                # every evaluation of the projects for the PDF reports and their summary: the rows
                # without their details under a much higher cap, then the details of the best
                # evaluation of each project alone (the fake answers both rows to both statements)
                selects = [s for s in server.statements if s[1].startswith('SELECT t.id')][-2:]
                assert 'details' not in selects[0][1] and selects[0][2] == [5, REPORT_MAX_LIGHT_ROWS + 1]
                assert 't.rln IN (SELECT s.rln FROM `archives` s WHERE s.id IN (%s))' in selects[0][1]
                assert ', t.details FROM `archives` t WHERE t.id IN (%s, %s)' in selects[1][1] and selects[1][2] == [5, 6]
                later = (7, *row_of_record('a01', fake_record(archive='20261025100200_later.zst', grade=0.5,
                                                              eval_date='2026-10-25T10:02:00+02:00')))
                server.select_rows = [alice_row, later, bob_row]
                resp = await post({'kind': 'outline', 'ids': [5], 'options': {'remaining_time': True}})
                assert resp.status == 200
                with zipfile.ZipFile(io.BytesIO(await resp.read())) as archive:
                    records = json.loads(archive.read('records.json'))
                assert [(r['id'], 'elements' in r) for r in records] == [(5, True), (7, False), (6, True)]
                assert records[1]['email'] == 'a@x.org' and records[1]['grade'] == 0.5 and 'errors' not in records[1]
                selects = [s for s in server.statements if s[1].startswith('SELECT t.id')][-2:]
                assert 'JSON_VALUE' in selects[0][1] and selects[1][2] == [5, 6]
                monkeypatch.setattr(routes_module, 'REPORT_MAX_LIGHT_ROWS', 2)
                resp = await post({'kind': 'summary', 'ids': [5]})
                assert resp.status == 413 and 'more than 2 evaluations' in (await resp.json())['error']
                assert 'untick' not in (await resp.json())['error']
                monkeypatch.setattr(routes_module, 'REPORT_MAX_LIGHT_ROWS', REPORT_MAX_LIGHT_ROWS)
                # unknown rows, the cap, the database down
                server.select_rows = []
                assert (await post({'kind': 'sheet', 'ids': [77]})).status == 404
                server.select_rows = [alice_row, bob_row]
                monkeypatch.setattr(routes_module, 'REPORT_MAX_ROWS', 1)
                resp = await post({'kind': 'sheet', 'ids': [5]})
                assert resp.status == 413 and 'narrow the selection' in (await resp.json())['error']
                monkeypatch.setattr(routes_module, 'REPORT_MAX_ROWS', REPORT_MAX_ROWS)
                server.down = True
                assert (await post({'kind': 'sheet', 'ids': [5]})).status == 503
                server.down = False
            lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
            reports = [l for l in lines if l['event'] == 'report']
            ok = [l for l in reports if l['status'] == '200']
            assert (ok[0]['kind'], ok[0]['selected'], ok[0]['count'], ok[0]['projects'], ok[0]['host']) == \
                ('sheet', '1', '2', '2', 'a01')
            assert ok[0]['options'] == 'all_evaluations,separate_instances' and ok[1]['options'] == ''
            assert ok[0]['full'] == '2' and (ok[3]['kind'], ok[3]['count'], ok[3]['full']) == ('outline', '3', '2')
            assert any(l['status'] == '413' for l in reports) and any(l['login'] == 'bob' and l['status'] == '403' for l in reports)
        run(go())

    def test_report_agent_failure_is_relayed(self, tmp_path):
        """The agent's error (sre report failed: 502 JSON) reaches the browser with its status."""
        from test_web_accessdb import FakeServer, Down
        from test_web_archives import record as fake_record
        from sreweb.portal.archives import COLUMNS, row_of_record
        server = FakeServer(table_exists=True)
        server.select_names, server.select_rows = ['id', *COLUMNS], [(5, *row_of_record('a01', fake_record()))]
        over = {**PROXY_OVER, 'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, 'database': self.DB},
                'archives': {'poll_interval': '1h'}}

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(server.connect, (Down,)),
                               mock_env={'MOCK_FAIL': 'report'}) as h:
                prof = who('prof', groups=TEACHERS)
                resp = await h.client.post('/api/archives/report', json={'kind': 'sheet', 'ids': [5]}, headers={**prof, **CSRF})
                assert resp.status == 502 and 'mock failure' in (await resp.json())['error']
                # the error of the agent written again by the portal: JSON, no download, the policy of the pages
                assert resp.content_type == 'application/json' and 'Content-Disposition' not in resp.headers
                assert resp.headers['Content-Security-Policy'] != RELAYED_POLICY
                assert resp.headers['X-Content-Type-Options'] == 'nosniff'
            lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
            assert [l['status'] for l in lines if l['event'] == 'report'] == ['502']
        run(go())

    def test_report_with_a_manifest(self, tmp_path, caplog):
        """The zip of the Moodle dialog of the Archives page: ``manifest`` reaches ``sre report``
        and the zip names whose report each PDF is; a report that does not ask for it never names
        the option to the agent (an agent not restarted since refuses an option it does not know).
        The manifest is the host's: the portal first tells what the reports must say, from its
        own rows, and the zip is asked with the digest of that answer."""
        import io
        import zipfile
        from test_web_accessdb import FakeServer, Down
        from test_web_archives import record as fake_record
        from sreweb.portal.archives import (COLUMNS, EXPECTED_KEYS, REPORT_HOST_HEADER, expected_digest,
                                            expected_reports, row_of_record)
        server = FakeServer(table_exists=True)
        bob_rln = '20261025110000@@@sre@dhcp.py@@@bob'
        server.select_names = ['id', *COLUMNS]
        server.select_rows = [(5, *row_of_record('a01', fake_record())),
                              (6, *row_of_record('a01', fake_record(archive=f'20261025110500_{bob_rln}.zst',
                                                                    running_lab_name=bob_rln, login='bob', email='')))]
        over = {**PROXY_OVER, 'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, 'database': self.DB},
                'archives': {'poll_interval': '1h'}}
        mock_log = tmp_path / 'mock.log'

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(server.connect, (Down,)),
                               mock_env={'MOCK_SRE_LOG': str(mock_log)}) as h:
                prof = who('prof', groups=TEACHERS)
                sent = []
                forward = h.portal.relay.forward

                async def spy(*args, **kwargs):
                    sent.append(json.loads(kwargs['data']))
                    return await forward(*args, **kwargs)

                h.portal.relay.forward = spy

                def post(body, path='', headers=prof):
                    return h.client.post('/api/archives/report' + path, json=body, headers={**headers, **CSRF})

                # what the reports must say, asked first: the portal's own rows, nothing of a host
                selection = {'ids': [5, 6], 'options': {'all_evaluations': False}}
                resp = await post(selection, '/expected')
                assert resp.status == 200 and sent == [], await resp.text()
                expected = await resp.json()
                assert set(expected) == {'reports', 'digest'} and expected['digest'] == expected_digest(expected['reports'])
                assert expected['reports'] == expected_reports([fake_record(), fake_record(running_lab_name=bob_rln, login='bob', email='')])
                assert [(r['login'], r['email'], r['lab_name'], r['mark'], r['maximum_mark']) for r in expected['reports']] == [
                    ('alice', 'a@x.org', 'sre/dhcp', 6.7, 20.0), ('bob', '', 'sre/dhcp', 6.7, 20.0)]
                assert (await post(selection, '/expected', headers=who('bob'))).status == 403
                for bad in ({}, {'ids': []}, {'ids': [5], 'kind': 'outline'}, {'ids': [5], 'expected': 'a' * 64},
                            {'ids': [5], 'options': {'separate_instances': True}}, [5]):
                    assert (await post(bad, '/expected')).status == 400, bad
                # the zip is asked with the digest of that answer: not without, not with another
                manifest_options = {'manifest': True, 'all_evaluations': False}
                asked = {'kind': 'outline', 'ids': [5, 6], 'options': manifest_options, 'expected': expected['digest']}
                for body, status, word in (
                        ({key: value for key, value in asked.items() if key != 'expected'}, 400, 'is required with a manifest'),
                        ({**asked, 'expected': 'no digest'}, 400, 'is required with a manifest'),
                        ({**asked, 'options': {**manifest_options, 'separate_instances': True}}, 400, 'not with separate_instances'),
                        ({'kind': 'outline', 'ids': [5, 6], 'expected': expected['digest']}, 400, 'only with the PDF reports'),
                        ({**asked, 'expected': 'a' * 64}, 409, 'the evaluations changed')):
                    resp = await post(body)
                    assert resp.status == status and word in (await resp.json())['error'], body
                # an evaluation arrived since the page asked: what would be sent is no longer what
                # the page was told
                rows = list(server.select_rows)
                server.select_rows = rows + [(7, *row_of_record('a01', fake_record(
                    archive=f'20261025111500_{bob_rln}.zst', running_lab_name=bob_rln, login='bob', email='',
                    eval_date='2026-10-25T11:15:00+02:00', grade=3.0, mark=20.0)))]
                resp = await post(asked)
                assert resp.status == 409 and 'the evaluations changed' in (await resp.json())['error']
                server.select_rows = rows
                assert sent == []                                              # no host was asked
                resp = await post(asked)
                assert resp.status == 200, await resp.text()
                assert resp.headers[REPORT_HOST_HEADER] == 'a01'               # who built it: the portal's word
                with zipfile.ZipFile(io.BytesIO(await resp.read())) as archive:
                    assert {info.compress_type for info in archive.infolist()} == {zipfile.ZIP_STORED}
                    manifest = json.loads(archive.read('manifest.json'))
                    assert archive.read('flags.txt').decode().splitlines() == ['--manifest', '--lang en']
                    assert all(entry['file'] in archive.namelist() for entry in manifest['reports'])
                assert [(e['login'], e['email'], e['file']) for e in manifest['reports']] == [
                    ('alice', 'a@x.org', 'alice__dhcp.pdf'), ('bob', '', 'bob__dhcp.pdf')]
                # an honest host: its manifest says what the portal expected
                assert [{key: entry[key] for key in EXPECTED_KEYS} for entry in manifest['reports']] == expected['reports']
                assert sent[-1]['options']['manifest'] is True and 'expected' not in sent[-1]
                assert json.loads(mock_log.read_text().splitlines()[-1])['argv'] == ['report', '--lang', 'en', '--manifest', '--', 'outline']
                # without it: the option is not sent at all, false or left out, whatever the kind
                for body in ({'kind': 'outline', 'ids': [5]}, {'kind': 'outline', 'ids': [5], 'options': {'manifest': False}},
                             {'kind': 'sheet', 'ids': [5]}):
                    resp = await post(body)
                    assert resp.status == 200 and 'manifest' not in sent[-1]['options'], body
                    assert resp.headers[REPORT_HOST_HEADER] == 'a01'
                    with zipfile.ZipFile(io.BytesIO(await resp.read())) as archive:
                        assert 'manifest.json' not in archive.namelist()
                assert (await post({'kind': 'outline', 'ids': [5], 'options': {'manifest': 1}})).status == 400
                # a page that refused a zip tells the portal, which reads no zip itself: a line of
                # its log, in the words of that page, and nothing else
                asked_hosts = len(sent)
                with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                    resp = await post({'host': 'a01', 'count': 2}, '/disagreement')
                    assert resp.status == 200 and await resp.json() == {}
                    for bad in ({'host': 'nowhere', 'count': 2}, {'host': 'a01'}, {'host': 'a01', 'count': 0}, {'count': 2}, []):
                        assert (await post(bad, '/disagreement')).status == 400, bad
                    assert (await post({'host': 'a01', 'count': 2}, '/disagreement', headers=who('bob'))).status == 403
                assert [r.message for r in caplog.records if 'refused the PDF reports' in r.message] == [
                    'report: the page of prof refused the PDF reports built by a01: its manifest did not agree with '
                    'the evaluations of the archives table for 2 report(s)']
                assert len(sent) == asked_hosts and h.portal.pool.runtime['a01'].enabled
            lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
            reports = [l for l in lines if l['event'] == 'report' and l['status'] == '200']
            assert [l.get('kind') for l in reports] == ['expected', 'outline', 'outline', 'outline', 'sheet', 'disagreement']
            assert (reports[0]['selected'], reports[0]['count']) == ('2', '2') and 'host' not in reports[0]
            assert reports[1]['options'] == 'manifest' and 'manifest' not in reports[2]['options']
            assert reports[1]['host'] == 'a01' and (reports[-1]['host'], reports[-1]['count']) == ('a01', '2')
            changed = [l for l in lines if l['event'] == 'report' and l['status'] == '409']
            assert len(changed) == 2 and all('host' not in l for l in changed)
        run(go())

    @pytest.mark.parametrize('named', [False, True])
    def test_the_hosts_that_build_the_reports(self, tmp_path, caplog, named):
        """Two pool hosts, a01 with a project and a02 with none.  A report is asked of the most
        available host, a02, which so receives the results of the selected students.  With
        ``[archives] report_hosts`` naming a01, a01 builds every report, and when it cannot the
        report fails: a02 is never asked.  A name that is no host of the pool is told once."""
        from test_web_accessdb import FakeServer, Down
        from test_web_archives import record as fake_record
        from sreweb.portal.archives import COLUMNS, REPORT_HOST_HEADER, expected_digest, expected_reports, row_of_record
        server = FakeServer(table_exists=True)
        server.select_names = ['id', *COLUMNS]
        server.select_rows = [(5, *row_of_record('a01', fake_record()))]
        over = {**PROXY_OVER, 'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, 'database': self.DB},
                'archives': {'poll_interval': '1h', **({'report_hosts': ['a01', 'nowhere']} if named else {})}}
        builder = 'a01' if named else 'a02'

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(server.connect, (Down,)),
                               second={}) as h:
                bob, prof = who('bob'), who('prof', groups=TEACHERS)
                pool = h.portal.pool
                assert pool.report_hosts_named == (('a01', 'nowhere') if named else ())
                await TestTheNextHostWhenOneHasNoRoom.polled(h)
                status, lines = await TestTheNextHostWhenOneHasNoRoom.post(h, bob)
                assert status == 200 and lines[-1]['status'] == 'created'
                async with asyncio.timeout(10):
                    while (pool.status['a01'].projects, pool.status['a02'].projects) != (1, 0):
                        await asyncio.sleep(0.02)
                asked = []
                forward = h.portal.relay.forward

                async def spy(request, host, *args, **kwargs):
                    asked.append(host.name)
                    return await forward(request, host, *args, **kwargs)

                h.portal.relay.forward = spy

                def post(body):
                    return h.client.post('/api/archives/report', json=body, headers={**prof, **CSRF})

                digest = expected_digest(expected_reports([fake_record()]))
                bodies = [{'kind': 'sheet', 'ids': [5]}, {'kind': 'outline', 'ids': [5]}, {'kind': 'summary', 'ids': [5]},
                          {'kind': 'outline', 'ids': [5], 'options': {'manifest': True}, 'expected': digest}]
                with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                    for body in bodies:
                        resp = await post(body)
                        assert resp.status == 200, await resp.text()
                        assert resp.headers[REPORT_HOST_HEADER] == builder, body
                        await resp.read()
                    assert asked == [builder] * len(bodies)
                    assert [r.message for r in caplog.records if 'report_hosts' in r.message] == (
                        ['[archives] report_hosts names no host of the pool: nowhere'] if named else [])
                    # the host that builds them is put aside
                    pool.runtime[builder].enabled = False
                    resp = await post(bodies[0])
                    if named:
                        assert resp.status == 503, await resp.text()
                        assert (await resp.json())['error'] == 'no host named by [archives] report_hosts can build the report now'
                        assert asked == ['a01'] * len(bodies)                  # a02 was never asked, nor sent a record
                    else:
                        assert resp.status == 200 and resp.headers[REPORT_HOST_HEADER] == 'a01'
                        assert asked == ['a02'] * len(bodies) + ['a01']
                        pool.runtime['a01'].enabled = False
                        resp = await post(bodies[0])
                        assert resp.status == 503 and (await resp.json())['error'] == 'no host of the pool can build the report now'
        run(go())


class TestHistory:
    """The administrators (the instructors of [auth] administrators, of the administrator groups of the
    headers or of the directory) and their History page: the guards, the queries on a fake
    database (test_web_accessdb.FakeServer), the history and denied lines."""
    ADMINS = 'cn=sre-admins,ou=groups,dc=example,dc=org'
    DB = {'host': 'db.example.org', 'user': 'sre_web', 'name': 'sre'}

    def test_administrators_by_login_and_by_header_group(self, tmp_path):
        over = {**PROXY_OVER, 'auth': {**PROXY_OVER['auth'], 'administrators': ['root.prof'],
                                       'proxy': {**PROXY_OVER['auth']['proxy'], 'administrator_groups': [self.ADMINS]}}}

        async def me(h, headers) -> dict:
            return (await (await h.client.get('/api/me', headers=headers)).json())['identity']

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over) as h:
                bob, prof = who('bob'), who('prof', groups=TEACHERS)
                root = who('root.prof', groups=TEACHERS)
                by_group = who('ann', groups=f'{TEACHERS}; {self.ADMINS}')
                assert (await me(h, root))['administrator'] is True
                assert (await me(h, prof))['administrator'] is False
                assert (await me(h, by_group))['administrator'] is True
                student = await me(h, who('stu', groups=self.ADMINS))             # in the group, not an instructor
                assert student['role'] == 'student' and student['administrator'] is False
                listed = await me(h, who('root.prof'))                            # listed, not an instructor today
                assert listed['role'] == 'student' and listed['administrator'] is False
                # the page and its API: administrators only
                assert (await h.client.get('/history', allow_redirects=False)).status == 302
                assert (await h.client.get('/history', headers=bob)).status == 403
                assert (await h.client.get('/history', headers=prof)).status == 403
                assert (await h.client.get('/api/history', headers=prof)).status == 403
                assert (await h.client.get('/api/history')).status == 401
                page = await h.client.get('/history', headers=root)
                assert page.status == 200 and 'root.prof True False' in await page.text()   # no database configured
                # the event names of the select: without the login events, never logged in proxy mode
                assert f' {len(ALL_EVENTS) - 2}</html>' in await page.text()
                resp = await h.client.get('/api/history', headers=root)
                assert resp.status == 409 and 'access_log.database' in (await resp.json())['error']
                assert (await h.client.get('/watch', headers=by_group)).status == 200
                assert await (await h.client.get('/api/projects', headers=root)).json() == []  # relayed with the header
        run(go())

    def test_administrators_from_the_directory(self, tmp_path):
        """ldap_groups: the roles stay the headers', the administrator tests of [auth.ldap] run for
        the instructors (once per login, cached) and never make a student an administrator."""
        over = {'auth': {'mode': 'proxy', 'proxy': {'ldap_groups': True, 'header_group': 'X-Remote-Group',
                                                     'instructor_header': 'X-Remote-Gid', 'instructor_values': ['2000']},
                         'ldap': {'uri': 'ldaps://ldap.example.org', 'search_base': 'ou=people,dc=example,dc=org',
                                  'attr_group': 'departmentNumber', 'group_search_base': 'ou=groups,dc=example,dc=org',
                                  'administrator_group_filter': '(&(cn=sre-admins)(memberUid={login}))'}},
                'trusted_proxies': ['127.0.0.1', '::1']}

        async def go():
            resolver = FakeRoleResolver({}, groups={'zoe': 'INFO9'}, administrators={'zoe', 'stu'})
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, role_resolver=resolver) as h:
                zoe = {**who('zoe'), 'X-Remote-Gid': '2000'}
                me = (await (await h.client.get('/api/me', headers=zoe)).json())['identity']
                assert (me['role'], me['group'], me['administrator']) == ('instructor', 'INFO9', True)
                await h.client.get('/api/me', headers=zoe)
                assert resolver.calls == ['zoe']                                      # cached
                me = (await (await h.client.get('/api/me', headers=who('stu', group='HDR'))).json())['identity']
                assert (me['role'], me['administrator']) == ('student', False) and 'stu' not in resolver.calls
                prof = {**who('prof', group='HDR'), 'X-Remote-Gid': '2000'}
                me = (await (await h.client.get('/api/me', headers=prof)).json())['identity']
                assert (me['role'], me['administrator']) == ('instructor', False) and 'prof' in resolver.calls
                page = await h.client.get('/history', headers=zoe)
                assert page.status == 200 and 'zoe True False' in await page.text()
                assert (await h.client.get('/history', headers=prof)).status == 403
            resolver = FakeRoleResolver({}, fail=True, administrators={'zoe'})
            async with Harness(tmp_path / 'down', auth_mode='proxy', web_over=over, role_resolver=resolver) as h:
                me = (await (await h.client.get('/api/me', headers=zoe)).json())['identity']
                assert (me['role'], me['administrator']) == ('instructor', False)      # the directory is down
        run(go())

    def test_ldap_mode_keeps_the_login_events(self, tmp_path):
        """An administrator of LDAP mode (the flag in the cookie): every event in the select."""
        over = {'auth': {'mode': 'ldap', 'ldap': {'uri': 'ldaps://ldap.example.org',
                                                    'search_base': 'ou=people,dc=example,dc=org'}}}

        async def go():
            async with Harness(tmp_path, auth_mode='ldap', web_over=over) as h:
                h.client.session.cookie_jar.update_cookies(
                    {S.COOKIE_NAME: S.encode(Identity(login='prof', role='instructor', administrator=True), SECRET)})
                page = await h.client.get('/history')
                assert page.status == 200 and f'prof True False {len(ALL_EVENTS)}</html>' in await page.text()
                me = (await (await h.client.get('/api/me')).json())['identity']
                assert me['administrator'] is True
                h.client.session.cookie_jar.update_cookies(
                    {S.COOKIE_NAME: S.encode(Identity(login='prof', role='instructor'), SECRET)})
                assert (await h.client.get('/history')).status == 403
        run(go())

    def test_history_from_the_database(self, tmp_path):
        import time
        from test_web_accessdb import FakeServer, Down, NAMES
        from sreweb.portal.accessdb import utc_datetime
        server = FakeServer(table_exists=True)
        over = {**PROXY_OVER, 'auth': {**PROXY_OVER['auth'], 'administrators': ['prof']},
                'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, 'database': self.DB}}

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(server.connect, (Down,))) as h:
                access = h.portal.access
                assert access.db is not None and 'database sre on db.example.org' in access.describe()
                prof, bob = who('prof', groups=TEACHERS), who('bob')
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**bob, **CSRF})
                assert resp.status == 200 and (await resp.text())          # the start line comes after the stream
                assert (await h.client.get('/history', headers=bob)).status == 403
                assert access.db.flush(5)
                events = [row[1] for row in server.committed]
                assert events[:2] == ['session_open', 'start'] and 'denied' in events
                assert server.committed[1][2:5] == ('bob', '127.0.0.1', 'a01') and server.committed[1][6] == 'sre/dhcp.py'
                # the reader answers what the fake server scripts: the three newest rows, as ORDER BY id DESC
                rows = [(i + 1, *row) for i, row in enumerate(server.committed)]
                server.select_names = NAMES
                server.select_rows = rows[::-1][:3]
                page = await (await h.client.get('/api/history?login=bob&event=start,stop&limit=2', headers=prof)).json()
                assert page['limit'] == 2 and page['more'] is True and len(page['rows']) == 2
                assert page['rows'][0]['id'] == rows[-1][0] and isinstance(page['rows'][0]['ts'], float)
                assert page['rows'][0]['details'] and page['database']['connected'] is True
                kind, sql, args = next(s for s in reversed(server.statements) if s[1].startswith('SELECT id'))
                assert "login LIKE %s ESCAPE '!'" in sql and 'event IN (%s, %s)' in sql and args == ['bob%', 'start', 'stop', 3]
                assert (await h.client.get('/api/history?since=yesterday', headers=prof)).status == 400
                assert (await h.client.get('/api/history', headers=bob)).status == 403
                server.down = True                                       # the reader cannot connect
                resp = await h.client.get('/api/history', headers=prof)
                assert resp.status == 503 and 'does not answer' in (await resp.json())['error']
                server.down = False
            # after the cleanup: the shutdown lines reached the database, the history line names the filters
            events = [row[1] for row in server.committed]
            assert events[-1] == 'session_close' and events.count('session_close') == 2 and 'history' in events
            history_row = next(row for row in server.committed if row[1] == 'history')
            assert history_row[2] == 'prof' and json.loads(history_row[9])['login_filter'] == 'bob'
            lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
            history = [l for l in lines if l['event'] == 'history']
            assert history[0]['login'] == 'prof' and history[0]['login_filter'] == 'bob'
            assert history[0]['event_filter'] == 'start,stop' and history[0]['status'] == '200'
            assert history[1]['status'] == '400' and history[-1]['status'] == '503'
            assert any(l['path'] == '/history' and l['login'] == 'bob' for l in lines if l['event'] == 'denied')
            # a student's call of the API: a history line with its status (the route has an event), not denied
            assert any(l['login'] == 'bob' and l['status'] == '403' for l in history)
            assert not any(l['path'] == '/api/history' for l in lines if l['event'] == 'denied')
            assert server.committed[0][0] <= utc_datetime(time.time())          # UTC, not local time
        run(go())

    def test_sessions_from_the_database(self, tmp_path):
        """The Sessions view: the open sessions of the portal's memory on the first page, the
        closed ones from their session_close rows (the fake server scripts them), the login
        prefix and the cursor, the events-only filters ignored, the history line."""
        from datetime import datetime
        from test_web_accessdb import FakeServer, Down, NAMES
        from sreweb.portal.accessdb import epoch
        from sreweb.portal.accesshistory import parse_time
        server = FakeServer(table_exists=True)
        over = {**PROXY_OVER, 'auth': {**PROXY_OVER['auth'], 'administrators': ['prof']},
                'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, 'database': self.DB}}
        since = '2026-10-26T09:11:50+0100'
        closed_at = datetime(2026, 10, 26, 8, 42, 40, 500000)          # UTC in the table
        rows = [(9, closed_at, 'session_close', 'alice', '10.0.1.7', '', '', '', '', 1850.0,
                 json.dumps({'role': 'student', 'name': 'Alice Test', 'group': 'INFO1', 'reason': 'idle', 'since': since,
                             'requests': 14, 'projects': ['1761466323@@@dhcp@@@alice']})),
                (5, datetime(2026, 10, 26, 7, 0, 0), 'session_close', 'bob', '10.0.1.8', '', '', '', '', 60.0,
                 json.dumps({'reason': 'logout', 'since': '2026-10-26T07:59:00+0100', 'requests': 2, 'projects': []}))]

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(server.connect, (Down,))) as h:
                prof, bob = who('prof', 'Prof Essor', groups=TEACHERS), who('bob', 'Bob Test', group='INFO2')
                await h.client.get('/api/me', headers=bob)                  # bob's session is open
                assert h.portal.access.db.flush(5)          # its line written: the writer thread is connected
                server.select_names = NAMES
                server.select_rows = rows
                page = await (await h.client.get('/api/history/sessions', headers=prof)).json()
                assert page['limit'] == 100 and page['more'] is False and page['database']['connected'] is True
                start = parse_time(since)
                assert page['rows'][0] == {'id': 9, 'login': 'alice', 'name': 'Alice Test', 'role': 'student',
                                           'group': 'INFO1', 'addr': '10.0.1.7', 'start': start, 'end': start + 1850.0,
                                           'closed': epoch(closed_at), 'duration': 1850.0, 'requests': 14,
                                           'projects': ['1761466323@@@dhcp@@@alice'], 'reason': 'idle'}
                assert page['rows'][1]['name'] == '' and page['rows'][1]['group'] == ''     # logged before the fields
                assert page['rows'][1]['reason'] == 'logout'
                # the open sessions, newest first (prof's opened by this very call), the identity of the headers
                assert [(s['login'], s['name'], s['role'], s['group'], s['reason'], s['closed'], s['sockets'])
                        for s in page['open']] == \
                       [('prof', 'Prof Essor', 'instructor', '', None, None, 0),
                        ('bob', 'Bob Test', 'student', 'INFO2', None, None, 0)]
                assert page['open'][0]['requests'] == 1 and page['open'][0]['projects'] == []
                assert page['open'][0]['start'] <= page['open'][0]['end'] and page['open'][0]['id'] is None
                # the login prefix on both kinds, the limit and the cursor; the events-only filters are ignored
                page = await (await h.client.get('/api/history/sessions?login=b&limit=1&event=start&host=a01&lab=x',
                                                 headers=prof)).json()
                assert [s['login'] for s in page['open']] == ['bob'] and page['more'] is True and len(page['rows']) == 1
                kind, sql, args = next(s for s in reversed(server.statements) if s[1].startswith('SELECT id'))
                assert 'event IN (%s)' in sql and 'host = %s' not in sql and 'lab LIKE' not in sql
                assert args == ['b%', 'session_close', 2]
                page = await (await h.client.get('/api/history/sessions?before=9', headers=prof)).json()
                assert page['open'] == [] and len(page['rows']) == 2
                assert (await h.client.get('/api/history/sessions?since=yesterday', headers=prof)).status == 400
                assert (await h.client.get('/api/history/sessions', headers=bob)).status == 403
                server.down = True
                resp = await h.client.get('/api/history/sessions', headers=prof)
                assert resp.status == 503 and 'does not answer' in (await resp.json())['error']
                server.down = False
            # the history lines carry the view and the filters; the close lines the name, role and group
            history = [row for row in server.committed if row[1] == 'history']
            assert json.loads(history[0][9])['view'] == 'sessions' and 'login_filter' not in json.loads(history[0][9])
            assert json.loads(history[1][9])['login_filter'] == 'b' and 'event_filter' not in json.loads(history[1][9])
            closes = {row[2]: json.loads(row[9]) for row in server.committed if row[1] == 'session_close'}
            assert closes['bob']['name'] == 'Bob Test' and closes['bob']['role'] == 'student'
            assert closes['bob']['group'] == 'INFO2' and closes['prof']['group'] == ''
            assert closes['prof']['role'] == 'instructor' and closes['prof']['reason'] == 'shutdown'
            lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
            assert [l['view'] for l in lines if l['event'] == 'history'][:2] == ['sessions', 'sessions']
            assert any(l['event'] == 'session_close' and l['name'] == 'Bob Test' and l['role'] == 'student'
                       and l['group'] == 'INFO2' for l in lines)
            assert any(l['event'] == 'session_open' and l['login'] == 'bob' and l['group'] == 'INFO2' for l in lines)
        run(go())

    def test_heavy_reports_run_two_at_a_time(self, tmp_path):
        """The statistics and the lab summaries take a slot of HEAVY_QUERIES (security review,
        sixth Low finding): with none free within heavy_wait the route answers 503 with a
        retry_after instead of piling a 200 000-row read up in the thread executor."""
        from test_web_accessdb import FakeServer, Down, NAMES
        server = FakeServer(table_exists=True)
        over = {**PROXY_OVER, 'auth': {**PROXY_OVER['auth'], 'administrators': ['prof']},
                'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, 'database': self.DB}}

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(server.connect, (Down,))) as h:
                prof = who('prof', 'Prof Essor', groups=TEACHERS)
                server.select_names = NAMES
                server.select_rows = []
                routes = h.portal.routes
                resp = await h.client.get('/api/history/statistics', headers=prof)
                assert resp.status == 200 and not routes._heavy.locked()      # the slot given back
                routes.heavy_wait = 0.2
                await routes._heavy.acquire()
                await routes._heavy.acquire()                                  # both slots busy
                assert routes._heavy.locked()
                resp = await h.client.get('/api/history/statistics', headers=prof)
                assert resp.status == 503 and (await resp.json())['retry_after'] == 5
                routes._heavy.release()
                resp = await h.client.get('/api/history/statistics', headers=prof)
                assert resp.status == 200
                routes._heavy.release()
        run(go())

    def test_statistics_from_the_database(self, tmp_path):
        """The Statistics view: the rows of the four events (the fake server scripts them) and
        the open sessions aggregated over the window, the login prefix, the guards, the history
        line with the window resolved."""
        import time
        from test_web_accessdb import FakeServer, Down, NAMES
        from sreweb.portal.accessdb import utc_datetime
        from sreweb.portal.accesslog import iso_time
        from sreweb.portal.accessstats import MAX_ROWS, SLACK
        server = FakeServer(table_exists=True)
        over = {**PROXY_OVER, 'auth': {**PROXY_OVER['auth'], 'administrators': ['prof']},
                'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, 'database': self.DB}}
        now = float(int(time.time()))
        since, until = now - 7200, now + 60
        start = now - 3600                                   # alice's session: an hour ago, 1850 s
        rln = '20261101100000@@@sre@dhcp.py@@@alice'
        rows = [(9, utc_datetime(start + 1850 + 1), 'session_close', 'alice', '10.0.1.7', '', '', '', '', 1850.0,
                 json.dumps({'role': 'student', 'name': 'Alice Test', 'group': 'INFO1', 'reason': 'logout',
                             'since': iso_time(start), 'requests': 14, 'projects': [rln]})),
                (8, utc_datetime(now - 100), 'project_close', 'alice', '10.0.1.7', 'a01', rln, '', '', 600.0,
                 json.dumps({'code': 1001})),
                (7, utc_datetime(now - 200), 'eval', 'alice', '10.0.1.7', 'a01', rln, '', '200', 8.1, json.dumps({})),
                (6, utc_datetime(start + 10), 'start', 'alice', '10.0.1.7', 'a01', rln, 'sre/dhcp.py', '200', 12.4,
                 json.dumps({'instructor': False, 'placement': 'load', 'result': 'created'}))]

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(server.connect, (Down,))) as h:
                prof, bob = who('prof', 'Prof Essor', groups=TEACHERS), who('bob', 'Bob Test', group='INFO2')
                await h.client.get('/api/me', headers=bob)                  # bob's session is open
                assert h.portal.access.db.flush(5)          # its line written: the writer thread is connected
                server.select_names = NAMES
                server.select_rows = rows
                stats = await (await h.client.get(f'/api/history/statistics?since={since}&until={until}',
                                                  headers=prof)).json()
                assert stats['since'] == since and stats['until'] == until
                assert stats['truncated'] is False and stats['limit'] == MAX_ROWS and stats['database']['connected'] is True
                users = {u['login']: u for u in stats['users']}
                assert stats['users'][0]['login'] == 'alice' and set(users) == {'alice', 'bob', 'prof'}
                assert users['alice']['time'] == 1850.0 and users['alice']['page_time'] == 600.0
                assert users['alice']['group'] == 'INFO1' and users['alice']['evaluations'] == 1
                assert users['alice']['projects'] == 1 and users['alice']['requests'] == 14
                assert users['bob']['open'] == 1 and users['bob']['group'] == 'INFO2' and users['bob']['role'] == 'student'
                assert users['prof']['role'] == 'instructor' and users['prof']['open'] == 1 and users['prof']['name'] == 'Prof Essor'
                totals = stats['totals']
                assert totals['users'] == 3 and totals['students'] == 2 and totals['instructors'] == 1
                assert totals['groups'] == 2 and totals['sessions'] == 3 and totals['open'] == 2 and totals['addresses'] == 2
                assert totals['projects_started'] == 1 and totals['projects_used'] == 1 and totals['evaluations'] == 1
                assert totals['time'] == 1850.0 and totals['page_time'] == 600.0 and totals['longest'] == 1850.0
                assert [g['group'] for g in stats['groups']] == ['INFO1', 'INFO2']
                assert stats['labs'] == [{'lab': 'sre/dhcp.py', 'projects': 1, 'users': 1, 'students': 1, 'time': 600.0,
                                          'average': 600.0, 'starts': 1, 'evaluations': 1}]
                assert sum(r['users'] for r in stats['distribution']) == 2
                kind, sql, args = next(s for s in reversed(server.statements) if s[1].startswith('SELECT id'))
                assert 'event IN (%s, %s, %s, %s)' in sql and 'ORDER BY id DESC LIMIT %s' in sql
                assert args == ['session_close', 'project_close', 'start', 'eval', utc_datetime(since),
                                utc_datetime(until + SLACK), MAX_ROWS + 1]
                # the login prefix: the open sessions filtered here, the rows by the server
                stats = await (await h.client.get(f'/api/history/statistics?login=b&since={since}&until={until}',
                                                  headers=prof)).json()
                assert 'bob' in {u['login'] for u in stats['users']} and 'prof' not in {u['login'] for u in stats['users']}
                kind, sql, args = next(s for s in reversed(server.statements) if s[1].startswith('SELECT id'))
                assert args[0] == 'b%' and 'login LIKE' in sql
                # the default window: the last 24 hours
                stats = await (await h.client.get('/api/history/statistics', headers=prof)).json()
                assert stats['until'] - stats['since'] == 86400.0 and abs(stats['until'] - time.time()) < 5
                assert (await h.client.get('/api/history/statistics?since=yesterday', headers=prof)).status == 400
                assert (await h.client.get('/api/history/statistics?since=2000&until=1000', headers=prof)).status == 400
                assert (await h.client.get('/api/history/statistics', headers=bob)).status == 403
                assert (await h.client.get('/api/history/statistics')).status == 401
                server.down = True
                resp = await h.client.get('/api/history/statistics', headers=prof)
                assert resp.status == 503 and 'does not answer' in (await resp.json())['error']
                server.down = False
            history = [json.loads(row[9]) for row in server.committed if row[1] == 'history']
            assert history[0]['view'] == 'statistics' and history[0]['since_filter'] == since
            assert history[0]['until_filter'] == until and 'event_filter' not in history[0]
            assert history[1]['login_filter'] == 'b' and history[2]['until_filter'] - history[2]['since_filter'] == 86400.0
            lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
            assert [l['view'] for l in lines if l['event'] == 'history'][:3] == ['statistics'] * 3
            assert not any(l['event'] == 'denied' and l['path'] == '/api/history/statistics' for l in lines)
        run(go())

    def test_sessions_without_database(self, tmp_path):
        """No database: the Sessions view lists the open sessions alone (no 409: who is connected
        now needs none), the events and statistics views keep their 409."""
        over = {**PROXY_OVER, 'auth': {**PROXY_OVER['auth'], 'administrators': ['prof']}}

        async def go():
            async with Harness(tmp_path, auth_mode='proxy', web_over=over) as h:
                prof = who('prof', 'Prof Essor', groups=TEACHERS)
                assert (await h.client.get('/api/history', headers=prof)).status == 409
                assert (await h.client.get('/api/history/statistics', headers=prof)).status == 409
                page = await (await h.client.get('/api/history/sessions', headers=prof)).json()
                assert page['rows'] == [] and page['more'] is False and page['database'] is None and page['limit'] == 100
                assert [(s['login'], s['role'], s['name'], s['reason']) for s in page['open']] == \
                       [('prof', 'instructor', 'Prof Essor', None)]
                assert (await h.client.get('/api/history/sessions', headers=who('bob'))).status == 403
                assert (await h.client.get('/api/history/sessions')).status == 401
        run(go())


BOTH_ENGINES = {'MOCK_ENGINES': '["podman", "kathara"]', 'MOCK_LAB_ENGINES': '{"s4/tp_ssh": ["kathara"]}'}


class TestContainerEngines:
    """A host that runs projects with two container engines, and a lab that accepts one of them
    only: what the Pool and Open pages are given, and the start of an instructor who names the
    engine of a project."""

    def test_the_pool_rows_and_the_lab_lists(self, tmp_path):
        async def go():
            async with Harness(tmp_path, web_over=PROXY_OVER, mock_env=BOTH_ENGINES) as h:
                bob, prof = who('bob'), who('alice', 'Alice', '', TEACHERS)
                await h.portal.pool.refresh()
                rows = {row['name']: row for row in await (await h.client.get('/api/pool', headers=prof)).json()}
                assert (rows['a01']['engines'], rows['a01']['default_engine']) == (['podman', 'kathara'], 'podman')
                # the engines of a lab: for the instructors (the Open page), never for a student
                labs = {lab['name']: lab for lab in await (await h.client.get('/api/labs', headers=prof)).json()}
                assert labs['s4/tp_ssh']['engines'] == ['kathara'] and 'engines' not in labs['sre/dhcp.py']
                labs = await (await h.client.get('/api/labs', headers=bob)).json()
                assert {lab['name'] for lab in labs} >= {'s4/tp_ssh', 'sre/dhcp.py'}
                assert all('engines' not in lab for lab in labs)
        run(go())

    def test_an_instructor_starts_a_project_with_an_engine(self, tmp_path):
        async def go():
            over = {**PROXY_OVER, 'limits': {'start_interval': 0}}
            # six projects on the host, and room to spare: a status poll landing at the end of a
            # start counts the project (the agent has seen its info.json) and its reservation (not
            # released yet), so a cap of 6 refused a start, "no host available for a new project",
            # eleven times in sixty runs
            async with Harness(tmp_path, web_over=over, mock_env=BOTH_ENGINES, host_over={'max_projects': 7}) as h:
                prof = who('alice', 'Alice', '', TEACHERS)
                await h.portal.pool.refresh()

                async def start(**body):
                    resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py', **body},
                                               headers={**prof, **CSRF})
                    assert resp.status == 200, await resp.text()
                    result = json.loads((await resp.text()).splitlines()[-1])
                    assert result['status'] == 'created', result
                    record = h.pub / 'projects' / result['running_lab_name'] / '.private' / 'origin.json'
                    return json.loads(record.read_text())['engine']
                assert await start(engine='kathara') == 'kathara'
                assert await start(engine='kathara', host='a01') == 'kathara'
                assert await start(engine='podman', instructor_mode=True) == 'podman'
                assert await start() == 'podman' and await start(engine='') == 'podman'    # the host chooses
                # a lab that does not accept the default engine of the host: nobody chooses
                assert await start(lab='s4/tp_ssh') == 'kathara'
        run(go())

    def test_refused(self, tmp_path):
        async def go():
            over = {**PROXY_OVER, 'limits': {'start_interval': 0}}
            async with Harness(tmp_path, web_over=over, mock_env=BOTH_ENGINES) as h:
                bob, prof = who('bob'), who('alice', 'Alice', '', TEACHERS)
                await h.portal.pool.refresh()
                await h.client.get('/api/labs', headers=prof)      # the portal learns the engines of the labs

                async def refused(identity, **body):
                    resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py', **body},
                                               headers={**identity, **CSRF})
                    return resp.status, (await resp.json())['error']
                assert await refused(bob, engine='kathara') == (403, 'instructors only')
                for odd in ('lxc', ['kathara'], 5):
                    assert await refused(prof, engine=odd) == (400, 'engine must be the name of a container engine')
                assert await refused(prof, lab='s4/tp_ssh', engine='podman') == (
                    409, 'this lab does not accept the engine podman')
                assert await (await h.client.get('/api/projects', headers=prof)).json() == []     # nothing started
        run(go())

    def test_a_host_that_does_not_allow_the_engine(self, tmp_path):
        """The only host of the pool has Kathara alone."""
        async def go():
            async with Harness(tmp_path, web_over=PROXY_OVER) as h:
                prof = who('alice', 'Alice', '', TEACHERS)
                await h.portal.pool.refresh()
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py', 'engine': 'podman'},
                                           headers={**prof, **CSRF})
                assert (resp.status, (await resp.json())['error']) == (503, 'no host available with the engine podman')
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py', 'engine': 'podman', 'host': 'a01'},
                                           headers={**prof, **CSRF})
                assert (resp.status, (await resp.json())['error']) == (409, 'the host a01 does not allow the engine podman')
        run(go())

    def test_a_student_is_placed_where_the_lab_can_run_and_told_nothing(self, tmp_path):
        """The only host allows Podman alone and the lab accepts Kathara alone: no host for the
        lab, in the words of a pool without host for it."""
        async def go():
            env = {'MOCK_ENGINES': '["podman"]', 'MOCK_LAB_ENGINES': '{"sre/dhcp.py": ["kathara"]}'}
            async with Harness(tmp_path, web_over=PROXY_OVER, mock_env=env) as h:
                bob = who('bob')
                await h.portal.pool.refresh()
                await h.client.get('/api/labs', headers=bob)
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**bob, **CSRF})
                answer = await resp.json()
                assert (resp.status, answer['error'], answer['retry_after']) == (503, 'no host available for this lab', 60)
                assert 'kathara' not in json.dumps(answer) and 'podman' not in json.dumps(answer)
        run(go())

    def test_the_watch_page_tells_the_engine_of_every_project(self, tmp_path):
        """The Engine column: the rows of the Watch page carry the engine of each project (the
        portal passes on what the agents give the instructors); a student's own rows do not."""
        async def go():
            over = {**PROXY_OVER, 'limits': {'start_interval': 0}}
            # room to spare: see test_an_instructor_starts_a_project_with_an_engine
            async with Harness(tmp_path, web_over=over, mock_env=BOTH_ENGINES, host_over={'max_projects': 4}) as h:
                bob, prof = who('bob'), who('alice', 'Alice', '', TEACHERS)
                await h.portal.pool.refresh()
                for identity, body in ((bob, {}), (prof, {'engine': 'kathara'})):
                    resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py', **body},
                                               headers={**identity, **CSRF})
                    assert json.loads((await resp.text()).splitlines()[-1])['status'] == 'created'
                rows = await (await h.client.get('/api/watch', headers=prof)).json()
                assert sorted((row['owner'], row['engine']) for row in rows) == [('alice', 'kathara'), ('bob', 'podman')]
                mine = await (await h.client.get('/api/projects', headers=bob)).json()
                assert len(mine) == 1 and 'engine' not in mine[0] and mine[0]['container_engine'] == ''
                assert (await h.client.get('/api/watch', headers=bob)).status == 403
        run(go())
