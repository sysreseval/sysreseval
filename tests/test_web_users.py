"""The Users page of the instructors: ``sreweb.portal.users`` (who the site knows, the caches of
its two aggregates) and the routes of ``sreweb.portal.usersroutes`` on the real portal of
test_web_portal.py, with a real agent on the fake ``sre``, the model of the database of
fake_site_db.py and the fake directory of test_web_groups.py.

What the routes must never do is checked on their answers as a browser gets them: a student is
sent nothing (every route of the page, found in the router itself); the client addresses reach
an administrator alone, whatever the answer and wherever in it; a user is one login as it is
spelled (``bob`` is neither ``bobby`` nor ``Bob``, in the database and in the memory of the
portal); what somebody typed in the login field never becomes a user; each read of a user is a
line of the connection log that names them.
"""
import asyncio
import json
import logging
import time
from datetime import datetime
from types import SimpleNamespace as ns

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import test_web_exams as X                                    # noqa: E402
import test_web_groups as G                                   # noqa: E402
import test_web_portal as P                                   # noqa: E402  (the harness of the portal)
import test_web_presentation as T                             # noqa: E402  (start_project)
import test_web_saves as S                                    # noqa: E402
import test_web_sharing as SH                                 # noqa: E402
from fake_site_db import SiteServer, access_row, archive_row, session_row, split_and  # noqa: E402
from sreweb.portal import accesshistory as H                  # noqa: E402
from sreweb.portal import archives as R                       # noqa: E402
from sreweb.portal import users as U                          # noqa: E402
from sreweb.portal.accessdb import epoch                      # noqa: E402
from sreweb.portal.usersroutes import MAX_STATISTICS_PERIOD, without_addresses  # noqa: E402
from test_web_accessdb import Down                            # noqa: E402

run = P.run
DAY = 86400.0
#: Now, a whole second: the times of the rows are counted from it.
NOW = float(int(time.time()))
DHCP, DNS, VLAN = 'sre/dhcp.py', 'sre/dns.py', 'sre/vlan.py'


# ---------------------------------------------------------------------------------------------
# who the site knows (users.py)
# ---------------------------------------------------------------------------------------------

class TestWhatTheMemoryTells:
    def test_browsers_gui_sessions_and_projects_per_login(self):
        facts = U.live_facts(
            browsers=[{'login': 'alice', 'fullname': 'Alice A', 'group': '1A', 'role': 'student'},
                      {'login': 'alice', 'fullname': '', 'group': '', 'role': ''},
                      {'login': 'no login', 'fullname': 'x', 'group': '', 'role': 'student'}, {'login': None}],
            local=[{'login': 'bob', 'host': 'a02', 'fullname': 'Bob B'}, {'login': 'bob', 'host': 'a01'},
                   {'login': 'bob', 'host': 'a01'}, {'login': 'alice', 'host': '', 'fullname': 'Other name'}],
            visits=[ns(login='alice', first_seen=50.0, name='Alice Old', group='0Z', role='student'),
                    ns(login='alice', first_seen=20.0, name='', group='', role='instructor'),
                    ns(login='prof', first_seen=5.0, name='Pr', group='', role='instructor'),
                    ns(login='bad login', first_seen=1.0, name='', group='', role='')],
            statuses={'a01': ns(reachable=True, project_names=['1@@@sre@dhcp.py@@@alice', '2@@@sre@dns.py@@@alice',
                                                               '3@@@x@@@carol', 'junk', '4@@@x@@@not a login']),
                      'a02': ns(reachable=False, project_names=['5@@@x@@@alice']),        # nobody can ask it
                      'a03': ns(reachable=True, project_names=None)})                     # an agent that sends no list
        assert sorted(facts) == ['alice', 'bob', 'carol', 'prof']
        # the open sessions are counted and the oldest start kept; the name, the group and the role are
        # those of the browsers when they tell them (an empty value keeps what was known)
        assert facts['alice'] == {'web': 2, 'gui': [], 'projects': 2, 'open': 2, 'since': 20.0,
                                  'fullname': 'Alice A', 'group': '1A', 'role': 'student'}
        # the hosts of a Qt GUI once each, in order; its name only for who has no other
        assert facts['bob'] == {'web': 0, 'gui': ['a01', 'a02'], 'projects': 0, 'open': 0, 'since': None,
                                'fullname': 'Bob B', 'group': '', 'role': ''}
        assert facts['carol']['projects'] == 1 and facts['carol']['web'] == 0
        assert facts['prof'] == {'web': 0, 'gui': [], 'projects': 0, 'open': 1, 'since': 5.0,
                                 'fullname': 'Pr', 'group': '', 'role': 'instructor'}

    def test_nothing(self):
        assert U.live_facts() == {} and U.live_facts(statuses={}) == {}

    def test_role(self):
        assert [U.clean_role(v) for v in ('student', 'instructor', 'root', '', None, 3)] == \
            ['student', 'instructor', '', '', '', '']


class TestRows:
    PERSON = ns(fullname='Alice Directory', group='1A')

    def test_the_name_and_the_group_by_source(self):
        live = {'fullname': 'Alice Live', 'group': 'LIVE', 'role': 'instructor', 'web': 2, 'gui': ['a01'],
                'projects': 3, 'open': 1, 'since': 12.0}
        session = {'last': 100.0, 'name': 'Alice Session', 'group': 'SESSION', 'role': 'student'}
        evaluations = {'labs': 4, 'last': 90.0, 'fullname': 'Alice Archive', 'group': 'ARCHIVE'}
        row = U.user_row('alice', person=self.PERSON, live=live, session=session, evaluations=evaluations,
                         archives_known=True)
        assert row == {'login': 'alice', 'fullname': 'Alice Directory', 'group': '1A', 'role': 'instructor',
                       'directory': True, 'web': 2, 'gui': ['a01'], 'projects': 3, 'open': True, 'since': 12.0,
                       'last_session': 100.0, 'labs': 4, 'last_eval': 90.0}
        # the directory first, then the memory, the last session, the last evaluation
        names = [U.user_row('alice', live=a, session=b, evaluations=c)['fullname']
                 for a, b, c in ((live, session, evaluations), (None, session, evaluations), (None, None, evaluations),
                                 (None, None, None))]
        assert names == ['Alice Live', 'Alice Session', 'Alice Archive', '']
        groups = [U.user_row('alice', live=a, session=b, evaluations=c)['group']
                  for a, b, c in ((live, session, evaluations), (None, session, evaluations), (None, None, evaluations))]
        assert groups == ['LIVE', 'SESSION', 'ARCHIVE']

    def test_the_role_is_what_the_site_last_saw(self):
        assert U.user_row('a', live={'role': 'student'}, session={'role': 'instructor'})['role'] == 'student'
        assert U.user_row('a', live={'role': ''}, session={'role': 'instructor'})['role'] == 'instructor'
        assert U.user_row('a', session={'role': 'root'})['role'] == ''
        # an evaluation tells no role, the directory is not asked for each row: not known
        assert U.user_row('a', person=self.PERSON, evaluations={'labs': 1, 'last': 5.0})['role'] == ''

    def test_a_login_never_seen_and_a_site_without_the_archives(self):
        row = U.user_row('dave', person=ns(fullname='Dave D', group='2B'))
        assert row == {'login': 'dave', 'fullname': 'Dave D', 'group': '2B', 'role': '', 'directory': True, 'web': 0,
                       'gui': [], 'projects': 0, 'open': False, 'since': None, 'last_session': None, 'labs': None,
                       'last_eval': None}
        # the archives table read, and nothing of that login in it: no lab, where None hides the column
        assert U.user_row('dave', archives_known=True)['labs'] == 0
        assert U.user_row('dave', archives_known=True)['directory'] is False

    def test_one_row_per_login_of_the_four_sources(self):
        rows = U.merge_users({'alice': self.PERSON, 'dave': ns(fullname='Dave', group='')},
                             {'alice': {'last': 10.0, 'name': '', 'group': '', 'role': 'student'},
                              'bob': {'last': 20.0, 'name': 'Bob', 'group': '', 'role': 'student'},
                              'bad login': {'last': 30.0}},
                             {'Bob': {'labs': 1, 'last': 5.0, 'fullname': '', 'group': ''}, 7: {'labs': 1}},
                             {'carol': {'web': 1, 'role': 'student'}})
        assert sorted(row['login'] for row in rows) == ['Bob', 'alice', 'bob', 'carol', 'dave']
        by = {row['login']: row for row in rows}
        # bob and Bob are two users: nothing of one is given to the other
        assert (by['bob']['last_session'], by['bob']['labs'], by['bob']['last_eval']) == (20.0, 0, None)
        assert (by['Bob']['last_session'], by['Bob']['labs'], by['Bob']['last_eval']) == (None, 1, 5.0)
        assert by['alice']['last_session'] == 10.0 and by['carol']['web'] == 1
        # a table the site does not have: no column of it
        rows = U.merge_users(None, None, None, {'carol': {'web': 1}})
        assert [(row['login'], row['labs'], row['last_session'], row['directory']) for row in rows] == \
            [('carol', None, None, False)]

    def test_connected_and_seen(self):
        nothing = U.user_row('x')
        cases = {'web': ({'web': 1}, True, True), 'gui': ({'gui': ['a01']}, True, True),
                 'open': ({'open': True}, False, True), 'projects': ({'projects': 1}, False, True),
                 'last_session': ({'last_session': 5.0}, False, True), 'last_eval': ({'last_eval': 5.0}, False, True),
                 'an evaluation at the epoch': ({'last_eval': 0.0}, False, True),
                 'the directory alone': ({'directory': True, 'fullname': 'X', 'group': '1A', 'labs': 0}, False, False)}
        for name, (over, connected, seen) in cases.items():
            row = {**nothing, **over}
            assert (U.is_connected(row), U.is_seen(row)) == (connected, seen), name
        assert not U.is_seen(nothing)

    def test_filter(self):
        rows = [{**U.user_row('alice'), 'web': 1, 'group': '1A', 'groups': ['department:1A', 'custom:TP']},
                {**U.user_row('bob'), 'last_session': 9.0, 'group': '1A', 'groups': ['department:1A']},
                {**U.user_row('carol'), 'last_eval': 9.0, 'group': '', 'groups': ['custom:TP']},
                {**U.user_row('dave'), 'directory': True, 'group': '2B', 'groups': ['department:2B']},
                {**U.user_row('erin'), 'gui': ['a01'], 'group': '', 'groups': []}]

        def logins(**kw):
            return [row['login'] for row in U.filter_users(rows, **kw)]
        assert logins() == ['alice', 'bob', 'carol', 'erin'] == logins(show=U.SHOW_SEEN)
        assert logins(show=U.SHOW_CONNECTED) == ['alice', 'erin']
        assert logins(show=U.SHOW_ALL) == ['alice', 'bob', 'carol', 'dave', 'erin']
        assert logins(show=U.SHOW_ALL, group='department:1A') == ['alice', 'bob']
        assert logins(show=U.SHOW_ALL, group='custom:TP') == ['alice', 'carol']
        assert logins(show=U.SHOW_ALL, group='department:2B') == ['dave'] and logins(group='department:2B') == []
        # an empty group: the users without department; an unknown one: nobody
        assert logins(show=U.SHOW_ALL, group='') == ['carol', 'erin']
        assert logins(show=U.SHOW_ALL, group='custom:none') == []
        assert logins(show=U.SHOW_CONNECTED, group='custom:TP') == ['alice']

    def test_order(self):
        rows = [{**U.user_row('zoe'), 'last_session': 50.0, 'last_eval': 80.0},
                {**U.user_row('yan'), 'last_session': 90.0},
                {**U.user_row('bob'), 'web': 1}, {**U.user_row('alice'), 'gui': ['a01']},
                {**U.user_row('open'), 'open': True},
                {**U.user_row('never-b')}, {**U.user_row('never-a')}, {**U.user_row('carol'), 'last_eval': 80.0}]
        # the connected ones by login, then a session open (seen now), then the last seen first, the
        # logins breaking the ties; who was never seen last
        assert [row['login'] for row in U.sort_users(rows, 1000.0)] == \
            ['alice', 'bob', 'open', 'yan', 'carol', 'zoe', 'never-a', 'never-b']
        assert U.last_seen(rows[0], 1000.0) == 80.0 and U.last_seen(rows[2], 1000.0) == 1000.0
        assert U.last_seen(U.user_row('x'), 1000.0) == 0.0


class TestCached:
    def test_kept_shared_and_read_again(self):
        async def go():
            now, started, gate = [0.0], [], asyncio.Event()

            async def load():
                started.append(now[0])
                await gate.wait()
                return {'read': len(started)}
            cached = U.Cached(load, ttl=120, negative_ttl=30, refresh_interval=10, clock=lambda: now[0])
            assert cached.value is None and not cached.fresh()
            # five requests during the first read: one read, the same answer
            waiting = asyncio.gather(*(cached.get() for _ in range(5)))
            await asyncio.sleep(0.01)
            assert started == [0.0]
            gate.set()
            assert await waiting == [{'read': 1}] * 5 and cached.loads == 1 and cached.error is None
            now[0] = 119.9
            assert await cached.get() == {'read': 1} and cached.loads == 1
            now[0] = 120.0
            assert await cached.get() == {'read': 2} and cached.loads == 2
            # Refresh: not within refresh_interval of the last read, then again
            now[0] = 129.9
            assert await cached.get(refresh=True) == {'read': 2} and cached.loads == 2
            now[0] = 130.0
            assert await cached.get(refresh=True) == {'read': 3} and cached.loads == 3
            assert await cached.get() == {'read': 3} and cached.loads == 3
        run(go())

    def test_a_refresh_during_a_read_shares_it(self):
        async def go():
            now, gate, reads = [1000.0], asyncio.Event(), []

            async def load():
                reads.append(1)
                await gate.wait()
                now[0] += 50.0                  # a slow read
                return len(reads)
            cached = U.Cached(load, ttl=120, refresh_interval=10, clock=lambda: now[0])
            waiting = asyncio.gather(cached.get(refresh=True), cached.get(refresh=True), cached.get())
            await asyncio.sleep(0.01)
            gate.set()
            # the second Refresh arrived before the read ended: it does not start another one
            assert await waiting == [1, 1, 1] and cached.loads == 1
        run(go())

    def test_a_failed_read_keeps_the_answer_of_before(self, caplog):
        async def go():
            now, fail, reads = [0.0], [None], []

            async def load():
                reads.append(now[0])
                if fail[0] is not None:
                    raise fail[0]
                return f'answer {len(reads)}'
            cached = U.Cached(load, ttl=120, negative_ttl=30, refresh_interval=0, clock=lambda: now[0], label='the table')
            assert await cached.get() == 'answer 1'
            fail[0] = H.HistoryError('the server is down')
            now[0] = 200.0
            with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                assert await cached.get() == 'answer 1' and cached.error == 'the server is down' and cached.loads == 2
                # not tried again before negative_ttl, then tried; the same failure is logged once
                now[0] = 229.9
                assert await cached.get() == 'answer 1' and cached.loads == 2
                now[0] = 230.0
                assert await cached.get() == 'answer 1' and cached.loads == 3
            warnings = [r.getMessage() for r in caplog.records if 'could not be read' in r.getMessage()]
            assert len(warnings) == 1 and 'the table' in warnings[0] and 'the server is down' in warnings[0]
            fail[0] = None
            now[0] = 260.0
            assert await cached.get() == 'answer 4' and cached.error is None
            # an exception without a text is told by its name
            fail[0] = KeyError()
            now[0] = 400.0
            assert await cached.get() == 'answer 4' and cached.error == 'KeyError'
        run(go())

    def test_a_first_read_that_fails(self):
        async def go():
            async def load():
                raise H.HistoryError('down')
            cached = U.Cached(load, clock=lambda: 0.0)
            assert await cached.get() is None and cached.error == 'down'
        run(go())


class TestLastSessions:
    def test_the_whole_table_once_then_the_rows_written_since(self):
        async def go():
            calls, answers = [], []

            async def read(since, after):
                calls.append((since, after))
                answer = answers.pop(0)
                if isinstance(answer, Exception):
                    raise answer
                return answer
            last = U.LastSessions(read, period=100.0, wall=lambda: 1000.0)
            # a first read that fails: the whole table is asked again
            answers[:] = [H.HistoryError('down'), ({'alice': {'last': 950.0}, 'bob': {'last': 940.0}}, 7)]
            with pytest.raises(H.HistoryError):
                await last.load()
            assert not last.loaded and last.found == {}
            assert await last.load() == {'alice': {'last': 950.0}, 'bob': {'last': 940.0}}
            assert calls == [(900.0, 0), (900.0, 0)] and last.top == 7
            # then the rows above the greatest id read: what they tell replaces what was known
            answers[:] = [({'bob': {'last': 990.0}, 'carol': {'last': 980.0}}, 9), ({}, 9), H.HistoryError('down'),
                          ({'dave': {'last': 995.0}}, 12)]
            assert await last.load() == {'alice': {'last': 950.0}, 'bob': {'last': 990.0}, 'carol': {'last': 980.0}}
            assert await last.load() == {'alice': {'last': 950.0}, 'bob': {'last': 990.0}, 'carol': {'last': 980.0}}
            assert last.top == 9
            # a failed read changes nothing: the next one asks the same rows
            with pytest.raises(H.HistoryError):
                await last.load()
            assert sorted(await last.load()) == ['alice', 'bob', 'carol', 'dave'] and last.top == 12
            assert calls[2:] == [(900.0, 7), (900.0, 9), (900.0, 9), (900.0, 9)]
        run(go())


class TestUserIndex:
    def test_the_tables_the_site_has(self):
        async def go():
            reads, fail = [], [False]

            async def sessions():
                reads.append('sessions')
                if fail[0]:
                    raise H.HistoryError('no sessions')
                return {'alice': {'last': 5.0}}

            async def archives():
                reads.append('archives')
                return {'bob': {'labs': 1}}
            index = U.UserIndex(sessions=sessions, archives=archives, clock=lambda: 0.0)
            # neither table: nothing is read
            assert await index.read(sessions=False, archives=False) == (None, None) and reads == []
            assert await index.read(sessions=False) == (None, {'bob': {'labs': 1}}) and reads == ['archives']
            assert await index.read() == ({'alice': {'last': 5.0}}, {'bob': {'labs': 1}})
            assert sorted(reads) == ['archives', 'sessions']
            assert index.errors() == {'sessions': None, 'archives': None}
            # a table that never answered: no row of it, and the error told
            fail[0] = True
            failing = U.UserIndex(sessions=sessions, archives=archives, clock=lambda: 0.0)
            assert await failing.read() == ({}, {'bob': {'labs': 1}})
            assert failing.errors() == {'sessions': 'no sessions', 'archives': None}
            assert failing.errors(sessions=False) == {'sessions': None, 'archives': None}
        run(go())


def test_addresses_taken_out():
    rows = [{'login': 'alice', 'addr': '10.0.0.1', 'n': 1}, {'login': 'bob'}]
    assert without_addresses(rows, 'addr') == [{'login': 'alice', 'n': 1}, {'login': 'bob'}]


def test_the_predicates_of_a_statement_are_split_outside_the_parentheses():
    # the model of the database of these tests reads the statements of the page this way
    assert split_and('a = %s AND NOT EXISTS (SELECT 1 FROM t WHERE x = %s AND y > %s) AND b < %s') == \
        ['a = %s', 'NOT EXISTS (SELECT 1 FROM t WHERE x = %s AND y > %s)', 'b < %s']
    assert split_and('a = %s') == ['a = %s']


# ---------------------------------------------------------------------------------------------
# through the portal
# ---------------------------------------------------------------------------------------------

ADDRESS = '198.51.100.9'                 # where the browser of alice is, as the proxy tells it
OTHER_ADDRESSES = ('192.0.2.7', '203.0.113.5')      # those of her closed sessions
ALICE = {**P.who('alice', 'Alice A', group='1A'), 'X-Forwarded-For': ADDRESS}
BOB = P.who('bob', 'Bob B', group='1A')
BOBBY = P.who('bobby', 'Bobby T', group='2B')
PROF = P.who('prof', 'Pr. Of', groups=P.TEACHERS)           # an instructor who is no administrator
ADMIN = P.who('admin', 'Ada Min', groups=P.TEACHERS)
TYPED = 'hunter2-typed'                  # what somebody typed in the login field
RLN_OLD = '20261210100000@@@sre@dhcp.py@@@alice'
#: The routes of the page, as the router must hold them: none may be added without its checks.
ROUTES = ('/users', '/api/users', '/api/users/live', '/api/user/{login}', '/api/user/{login}/live',
          '/api/user/{login}/labs', '/api/user/{login}/sessions', '/api/user/{login}/statistics',
          '/api/user/{login}/saves')
API_OF_ALICE = tuple(path.replace('{login}', 'alice') for path in ROUTES[1:])


def people() -> dict:
    """A directory: four students (dave never came) and an instructor."""
    return {
        (G.PEOPLE, G.PEOPLE_FILTER): [
            G.person('alice.a', 'alice', 'Alice A', '1A'), G.person('bob.b', 'bob', 'Bob B', '1A'),
            G.person('carol.c', 'carol', 'Carol C', '2B'), G.person('dave.d', 'dave', 'Dave D', '2B'),
            G.person('prof.p', 'prof', 'Pr. Of'),
        ],
        (G.GROUPS, G.GROUPS_FILTER): [
            (f'cn=etudiants,{G.GROUPS}', {'cn': ['etudiants'], 'memberUid': ['alice.a', 'bob.b', 'carol.c', 'dave.d']}),
        ],
    }


def filled() -> SiteServer:
    """The database of a site: evaluations and sessions of alice, of bob, Bob and bobby (three
    users), of carol; lines that are no user (a text typed in the login field, a login that is
    none, a session too old); the custom group of alice."""
    server = SiteServer()
    server.archives = [
        archive_row(1, NOW - 9 * DAY, 'alice', DHCP, start='20261210100000', fullname='Alice A', group='1A', grade=0.0,
                    mark=0.0, email='old@example.org'),
        archive_row(2, NOW - 9 * DAY + 600, 'alice', DHCP, start='20261210100000', fullname='Alice A', group='1A',
                    grade=3.0, mark=20.0),
        archive_row(3, NOW - 8 * DAY, 'alice', DHCP, start='20261211100000', fullname='Alice A', group='1A', grade=2.0,
                    mark=13.3, hints=[{'question': 'q1', 'level': 1, 'at': '2026-12-11T10:05:00+01:00',
                                       'title': {'en': 'Gateway'}, 'levels': 2}]),
        archive_row(4, NOW - 7 * DAY, 'alice', DNS, start='20261212100000', fullname='Alice A', group='1A', grade=1.0,
                    mark=6.7, email='alice@example.org', exam=True),
        archive_row(5, NOW - 6 * DAY, 'bob', DHCP, start='20261213100000', fullname='Bob B', group='1A'),
        archive_row(6, NOW - 5 * DAY, 'Bob', DNS, start='20261214100000', fullname='', group=''),
        archive_row(7, NOW - 4 * DAY, 'bobby', DHCP, start='20261215100000', fullname='Bobby T', group='2B'),
        archive_row(8, NOW - 3 * DAY, 'carol', VLAN, start='20261216100000', fullname='Carol C', group='2B'),
        archive_row(9, NOW - 2 * DAY, 'not a login', DHCP, start='20261217100000', fullname='Nobody'),
    ]
    server.access = [
        session_row(1, NOW - 9 * DAY, 'alice', seconds=5400, name='Alice A', group='1A', requests=120,
                    addr=OTHER_ADDRESSES[0], projects=[RLN_OLD]),
        session_row(2, NOW - 3 * DAY, 'alice', seconds=3600, name='Alice A', group='1A', reason='idle', requests=80,
                    addr=OTHER_ADDRESSES[1]),
        session_row(3, NOW - 2 * DAY, 'bob', seconds=1200, name='Bob B', group='1A'),
        session_row(4, NOW - 2 * DAY + 5, 'Bob', seconds=60, name='Bob Majuscule'),
        session_row(5, NOW - 1 * DAY, 'bobby', seconds=900, name='Bobby T', group='2B'),
        session_row(6, NOW - 20 * DAY, 'prof', seconds=7200, name='Pr. Of', role='instructor'),
        access_row(7, NOW - 100, 'login_failed', TYPED, status='401'),
        session_row(8, NOW - 400 * DAY, 'old', seconds=60, name='Too Old'),
        session_row(9, NOW - 50, 'not a login', seconds=60, name='Nobody'),
        access_row(10, NOW - 9 * DAY - 3000, 'start', 'alice', host='a01', rln=RLN_OLD, lab=DHCP, status='200',
                   duration=8.0, result='created'),
        access_row(11, NOW - 9 * DAY - 1000, 'eval', 'alice', host='a01', rln=RLN_OLD, lab=DHCP, status='200',
                   duration=3.0),
        access_row(12, NOW - 9 * DAY - 10, 'project_close', 'alice', host='a01', rln=RLN_OLD, lab=DHCP, duration=2400.0),
        access_row(13, NOW - 2 * DAY - 100, 'eval', 'Bob', host='a01', rln='20261214100000@@@sre@dns.py@@@Bob',
                   lab=DNS, status='200', duration=3.0),
    ]
    server.groups[1] = ['TP lundi', 'The Monday group', 'prof', datetime(2026, 12, 1, 9, 0, 0)]
    server.members[(1, 'alice')] = ('prof', datetime(2026, 12, 2, 9, 0, 0))
    server.next_id = 2
    return server


def site(tmp_path, server=None, listing=None, *, web=None, **kw) -> P.Harness:
    """The portal with the model of the database (*server*) and a fake directory (*listing*);
    ``admin`` is an administrator."""
    over = G.web_over(tmp_path, database=server is not None, directory=listing is not None)
    over['auth'] = {**over['auth'], 'administrators': ['admin']}
    over['limits'] = {'start_interval': 0}
    over.update(web or {})
    return P.Harness(tmp_path, auth_mode='proxy', web_over=over, directory_listing=listing,
                     db_connect=(server.connect, (Down,)) if server is not None else None, **kw)


class WatchedSession:
    """The session the pool asks its hosts with, noting each address it is asked to GET."""

    def __init__(self, session, sent: list):
        self._session, self._sent = session, sent

    def get(self, url, **kw):
        self._sent.append(str(url))
        return self._session.get(url, **kw)

    def __getattr__(self, name):
        return getattr(self._session, name)


def full_site(tmp_path, **kw) -> tuple:
    server = filled()
    return server, site(tmp_path, server, G.FakeListing(answers=people()), **kw)


async def get(h, path, who=PROF, expect=200):
    resp = await h.client.get(path, headers=who)
    text = await resp.text()
    assert resp.status == expect, (path, resp.status, text)
    return json.loads(text)


def log_lines(tmp_path) -> list:
    return [P.parse_line(line) for line in (tmp_path / 'access.log').read_text().splitlines()]


def keys_of(value) -> set:
    """Every key of the objects of a JSON value, however deep."""
    if isinstance(value, dict):
        return set(value).union(*(keys_of(v) for v in value.values()))
    if isinstance(value, list):
        return set().union(*(keys_of(v) for v in value)) if value else set()
    return set()


def fake_clock(h, start=0.0) -> list:
    """The two aggregates of the list on a clock of the test: ``now[0]``."""
    now = [start]
    for cached in (h.portal.routes.users.index.sessions, h.portal.routes.users.index.archives):
        cached.clock = lambda: now[0]
    return now


class TestWhoMayAsk:
    def test_every_route_of_the_page_is_for_the_instructors(self, tmp_path):
        async def go():
            server, h = full_site(tmp_path)
            async with h:
                registered = sorted(r.resource.canonical for r in h.client.server.app.router.routes()
                                    if r.method == 'GET' and r.resource is not None
                                    and r.resource.canonical.startswith(('/users', '/api/users', '/api/user/')))
                assert registered == sorted(ROUTES)
                rln = await T.start_project(h, ALICE)
                for route in ROUTES:
                    for login in ('alice', 'bob', 'prof'):
                        path = route.replace('{login}', login)
                        # nobody: the page goes to the login page, the API answers 401
                        resp = await h.client.get(path, allow_redirects=False)
                        assert resp.status == (302 if route == '/users' else 401), path
                        # a student, about themselves or anybody else: nothing
                        for student in (ALICE, BOB):
                            resp = await h.client.get(path, headers=student)
                            text = await resp.text()
                            assert resp.status == 403, (path, text)
                            assert 'Alice' not in text and rln not in text and 'sre/dhcp.py' not in text, (path, text)
                        # an instructor
                        resp = await h.client.get(path, headers=PROF)
                        assert resp.status == 200, (path, await resp.text())
                # the statements of the page were asked for the instructor alone
                assert server.unknown == []
        run(go())

    def test_a_participant_of_a_shared_project_is_still_a_student(self, tmp_path):
        """Taking part in the project of another student opens that project, not the page."""
        async def go():
            async with SH.harness(tmp_path) as h:
                rln = await T.start_project(h, SH.A_ALICE)
                await SH.share(h, rln)
                await SH.join(h, rln, SH.A_BOB)
                for path in API_OF_ALICE + ('/users',):
                    assert (await h.client.get(path, headers=SH.A_BOB)).status == 403, path
                # and the instructor sees whom the project is shared with, from the side of bob
                live = await get(h, '/api/user/bob/live', SH.A_PROF)
                assert [(s['rln'], s['owner']['login'], bool(s['since'])) for s in live['shares']['joined']] == \
                    [(rln, 'alice', True)]
                assert live['shares']['requested'] == [] and live['projects'] == []
                assert (await get(h, '/api/user/alice/live', SH.A_PROF))['shares'] == {'joined': [], 'requested': []}
        run(go())

    def test_the_page(self, tmp_path):
        async def go():
            server, h = full_site(tmp_path)
            async with h:
                text = await (await h.client.get('/users', headers=PROF)).text()
                assert 'directory=True sessions=True archives=True' in text and 'prof True False' in text
                assert 'admin True True' in await (await h.client.get('/users', headers=ADMIN)).text()
            async with site(tmp_path / 'bare') as h:
                text = await (await h.client.get('/users', headers=PROF)).text()
                assert 'directory=False sessions=False archives=False' in text
        run(go())


class TestTheList:
    def test_who_is_listed(self, tmp_path):
        async def go():
            server, h = full_site(tmp_path)
            async with h:
                data = await get(h, '/api/users')
                by = {row['login']: row for row in data['users']}
                # the users the site has a trace of: neither dave (the directory alone), nor a session too
                # old, nor what is no login, nor what somebody typed in the login field
                assert sorted(by) == ['Bob', 'alice', 'bob', 'bobby', 'carol', 'prof']
                assert data['total'] == 6 and data['truncated'] is False and data['limit'] == U.MAX_USERS
                assert data['show'] == 'seen' and data['people'] == 5
                assert data['configured'] == {'directory': True, 'groups': True, 'sessions': True, 'archives': True,
                                              'saves': False, 'sharing': data['configured']['sharing']}
                assert data['errors'] == {'sessions': None, 'archives': None, 'directory': None}
                assert TYPED not in json.dumps(data)
                # alice: the directory for her name and her department, the role of her last session, her
                # two lab files, her last evaluation and the end of her last session
                assert by['alice'] == {
                    'login': 'alice', 'fullname': 'Alice A', 'group': '1A', 'role': 'student', 'directory': True, 'web': 0,
                    'gui': [], 'projects': 0, 'open': False, 'since': None, 'last_session': NOW - 3 * DAY, 'labs': 2,
                    'last_eval': NOW - 7 * DAY,
                    'groups': ['department:1A', 'directory:etudiants', 'custom:TP lundi']}
                # bob, Bob and bobby are three users
                assert [(by[l]['fullname'], by[l]['labs'], by[l]['last_eval'], by[l]['last_session'], by[l]['directory'])
                        for l in ('bob', 'Bob', 'bobby')] == \
                    [('Bob B', 1, NOW - 6 * DAY, NOW - 2 * DAY, True),
                     ('Bob Majuscule', 1, NOW - 5 * DAY, NOW - 2 * DAY + 5, False),
                     ('Bobby T', 1, NOW - 4 * DAY, NOW - 1 * DAY, False)]
                # carol was evaluated and never signed in on the site: no role is known
                assert (by['carol']['role'], by['carol']['last_session'], by['carol']['labs']) == ('', None, 1)
                # the instructor asking has a session open
                assert (by['prof']['role'], by['prof']['open'], by['prof']['labs']) == ('instructor', True, 0)
                assert by['prof']['since'] is not None and by['prof']['last_session'] == NOW - 20 * DAY
                # the order: who is there now, then the last seen first
                assert [row['login'] for row in data['users']] == ['prof', 'bobby', 'Bob', 'bob', 'alice', 'carol']
                # everybody the directory lists as well
                everybody = await get(h, '/api/users?show=all')
                assert sorted(row['login'] for row in everybody['users']) == \
                    ['Bob', 'alice', 'bob', 'bobby', 'carol', 'dave', 'prof']
                dave = next(row for row in everybody['users'] if row['login'] == 'dave')
                assert (dave['fullname'], dave['group'], dave['role'], dave['labs'], dave['last_eval']) == \
                    ('Dave D', '2B', '', 0, None)
                assert everybody['users'][-1]['login'] == 'dave'
                assert (await get(h, '/api/users?show=connected'))['users'] == []
                assert 'show' in (await get(h, '/api/users?show=everything', expect=400))['error']
                assert server.unknown == []
        run(go())

    def test_groups(self, tmp_path):
        async def go():
            server, h = full_site(tmp_path)
            async with h:
                async def logins(query):
                    return sorted(row['login'] for row in (await get(h, '/api/users?' + query))['users'])
                assert await logins('group=department:1A') == ['alice', 'bob']
                # a department told by a session alone (bobby is not in the directory)
                assert await logins('group=department:2B') == ['bobby', 'carol']
                assert await logins('group=department:2B&show=all') == ['bobby', 'carol', 'dave']
                assert await logins('group=directory:etudiants') == ['alice', 'bob', 'carol']
                assert await logins('group=custom:TP%20lundi') == ['alice']
                # a bare name is a department; an empty group: the users without department
                assert await logins('group=1A') == ['alice', 'bob']
                assert await logins('group=') == ['Bob', 'prof']
                assert await logins('group=custom:none') == []
        run(go())

    def test_the_cut(self, tmp_path, monkeypatch):
        async def go():
            server, h = full_site(tmp_path)
            monkeypatch.setattr(U, 'MAX_USERS', 2)
            async with h:
                data = await get(h, '/api/users?show=all')
                # the first rows of the order, and how many there are
                assert [row['login'] for row in data['users']] == ['prof', 'bobby']
                assert (data['total'], data['truncated'], data['limit']) == (7, True, 2)
                # a group is asked of the server: applied before the cut
                data = await get(h, '/api/users?show=all&group=department:2B')
                assert sorted(row['login'] for row in data['users']) == ['bobby', 'carol'] and data['total'] == 3
        run(go())

    def test_connected_now_and_the_live_columns(self, tmp_path):
        async def go():
            server, h = full_site(tmp_path)
            async with h:
                rln = await T.start_project(h, ALICE)
                await T.start_project(h, BOBBY)
                await h.portal.pool.refresh()
                ws = await h.client.ws_connect('/api/presence/ws', params={'page': f'/projects/a01/{rln}'}, headers=ALICE)
                before = list(server.reads)
                live = await get(h, '/api/users/live')
                by = {row['login']: row for row in live['users']}
                # the memory of the portal alone: neither table is read, and the logins that are there now
                assert server.reads == before
                assert sorted(by) == ['alice', 'bobby', 'prof']
                assert (by['alice']['web'], by['alice']['projects'], by['alice']['open']) == (1, 1, True)
                assert (by['bobby']['web'], by['bobby']['projects'], by['bobby']['open']) == (0, 1, True)
                # bob has nothing of the project of bobby
                assert 'bob' not in by
                assert by['alice']['groups'] == ['department:1A', 'directory:etudiants', 'custom:TP lundi']
                assert [row['login'] for row in (await get(h, '/api/users/live?group=department:2B'))['users']] == ['bobby']
                # the list: alice first (a browser of hers shows a page), and alone "connected"
                data = await get(h, '/api/users')
                assert data['users'][0]['login'] == 'alice' and data['users'][0]['web'] == 1
                assert [row['login'] for row in (await get(h, '/api/users?show=connected'))['users']] == ['alice']
                await ws.close()
        run(go())

    def test_the_two_tables_are_read_once_then_by_what_is_new(self, tmp_path):
        async def go():
            server, h = full_site(tmp_path)
            async with h:
                now = fake_clock(h)
                for _ in range(3):
                    await get(h, '/api/users')
                await get(h, '/api/user/alice')
                assert server.reads.count('sessions of every login') == 1
                assert server.reads.count('evaluations of every login') == 1
                first = [s for s in server.statements if s[1] == H.SESSIONS_BY_LOGIN.format(table='access_log')]
                assert first[0][2][0] == 'session_close' and first[0][2][2] == 0
                # only the closing lines of the sessions of the last 365 days are read
                assert abs(epoch(first[0][2][1]) - (time.time() - U.SESSIONS_PERIOD)) < 60
                # carol signs in and out: not seen before the answers are too old, then read from the
                # greatest id of the first read
                server.access.append(session_row(20, NOW - 10, 'carol', name='Carol C', group='2B'))
                carol = next(row for row in (await get(h, '/api/users'))['users'] if row['login'] == 'carol')
                assert carol['last_session'] is None
                # Refresh: not within the ten seconds after a read
                await get(h, '/api/users?refresh=1')
                assert server.reads.count('sessions of every login') == 1
                now[0] = U.INDEX_REFRESH_INTERVAL
                data = await get(h, '/api/users?refresh=1')
                carol = next(row for row in data['users'] if row['login'] == 'carol')
                assert (carol['last_session'], carol['role']) == (NOW - 10, 'student')
                again = [s for s in server.statements if s[1] == H.SESSIONS_BY_LOGIN.format(table='access_log')]
                assert len(again) == 2 and again[1][2][2] == 9      # the greatest id of a closing line
                assert server.reads.count('evaluations of every login') == 2
                # too old: read again, from the id of carol's line
                now[0] += U.INDEX_TTL
                await get(h, '/api/users')
                again = [s for s in server.statements if s[1] == H.SESSIONS_BY_LOGIN.format(table='access_log')]
                assert len(again) == 3 and again[2][2][2] == 20
        run(go())

    def test_a_database_that_stops_answering(self, tmp_path):
        async def go():
            server, h = full_site(tmp_path)
            async with h:
                now = fake_clock(h)
                assert len((await get(h, '/api/users'))['users']) == 6
                server.fail_next.append((lambda sql, args: sql == H.SESSIONS_BY_LOGIN.format(table='access_log'),
                                         Down(2013, 'Lost connection to MySQL server during query')))
                server.fail_next.append((lambda sql, args: sql == R.LOGINS_SUMMARY.format(table='archives'),
                                         Down(2013, 'Lost connection to MySQL server during query')))
                now[0] = U.INDEX_TTL
                data = await get(h, '/api/users')
                # what was read before is still listed, and the page is told
                assert sorted(row['login'] for row in data['users']) == ['Bob', 'alice', 'bob', 'bobby', 'carol', 'prof']
                assert data['errors']['sessions'] and data['errors']['archives'] and data['errors']['directory'] is None
                card = await get(h, '/api/user/alice')
                assert card['known'] and card['labs'] == 2 and card['errors']['sessions']
                # a login nobody knows cannot be told unknown while a table does not answer
                assert (await get(h, '/api/user/nobody'))['known'] is True
                now[0] += U.INDEX_NEGATIVE_TTL
                data = await get(h, '/api/users')
                assert data['errors'] == {'sessions': None, 'archives': None, 'directory': None}
                assert (await get(h, '/api/user/nobody'))['known'] is False
        run(go())

    def test_without_a_database(self, tmp_path):
        async def go():
            async with site(tmp_path, None, G.FakeListing(answers=people())) as h:
                await T.start_project(h, ALICE)
                await h.portal.pool.refresh()
                data = await get(h, '/api/users')
                assert data['configured']['sessions'] is False and data['configured']['archives'] is False
                assert data['configured']['groups'] is True and data['configured']['directory'] is True
                by = {row['login']: row for row in data['users']}
                # the users the memory of the portal knows; no column of a table
                assert sorted(by) == ['alice', 'prof']
                assert (by['alice']['projects'], by['alice']['labs'], by['alice']['last_session']) == (1, None, None)
                assert len((await get(h, '/api/users?show=all'))['users']) == 5
                # the labs and the statistics say what is missing; the sessions are the open ones
                for view in ('labs', 'statistics'):
                    answer = await get(h, f'/api/user/alice/{view}', expect=409)
                    assert 'access_log.database' in answer['error']
                sessions = await get(h, '/api/user/alice/sessions')
                assert sessions['database'] is False and sessions['rows'] == [] and len(sessions['open']) == 1
                assert sessions['open'][0]['login'] == 'alice' and 'addr' not in sessions['open'][0]
                card = await get(h, '/api/user/alice')
                assert card['known'] and card['custom'] is None and card['labs'] is None
        run(go())

    def test_without_a_directory(self, tmp_path):
        async def go():
            server = filled()
            async with site(tmp_path, server) as h:
                data = await get(h, '/api/users?show=all')
                assert data['configured']['directory'] is False and data['people'] is None
                by = {row['login']: row for row in data['users']}
                assert sorted(by) == ['Bob', 'alice', 'bob', 'bobby', 'carol', 'prof']
                # the name and the department of the last session, else of the last evaluation
                assert (by['alice']['fullname'], by['alice']['group'], by['alice']['directory']) == ('Alice A', '1A', False)
                assert (by['carol']['fullname'], by['carol']['group']) == ('Carol C', '2B')
                card = await get(h, '/api/user/carol')
                assert card['known'] and [g['key'] for g in card['groups']] == ['department:2B']
                assert server.unknown == []
        run(go())


class TestOneUser:
    def test_who_they_are(self, tmp_path):
        async def go():
            server, h = full_site(tmp_path, second={})       # a second pool host, a02
            async with h:
                card = await get(h, '/api/user/alice')
                assert (card['login'], card['fullname'], card['group'], card['role'], card['known']) == \
                    ('alice', 'Alice A', '1A', 'student', True)
                assert (card['labs'], card['last_eval'], card['last_session']) == (2, NOW - 7 * DAY, NOW - 3 * DAY)
                assert card['groups'] == [{'key': 'department:1A', 'kind': 'department', 'name': '1A'},
                                          {'key': 'directory:etudiants', 'kind': 'directory', 'name': 'etudiants'},
                                          {'key': 'custom:TP lundi', 'kind': 'custom', 'name': 'TP lundi'}]
                assert card['custom'] == [{'name': 'TP lundi', 'description': 'The Monday group', 'added_by': 'prof',
                                           'added_at': '2026-12-02T09:00:00+00:00'}]
                assert card['priorities'] == [] and card['exams'] == []
                assert card['configured']['archives'] and card['errors'] == {'sessions': None, 'archives': None,
                                                                             'directory': None}
                # a group priority that names one of her groups, another that names her, a third that does not
                for body in ({'groups': ['custom:TP lundi'], 'hosts': ['a02']}, {'logins': ['alice'], 'hosts': ['a01']},
                             {'logins': ['bob'], 'hosts': ['a01']}):
                    resp = await h.client.post('/api/pool/group-priorities', json=body, headers={**ADMIN, **P.CSRF})
                    assert resp.status == 201, await resp.text()
                card = await get(h, '/api/user/alice')
                assert sorted((p['hosts'], p['logins'], p['groups'], p['created_by']) for p in card['priorities']) == \
                    [(['a01'], ['alice'], [], 'admin'), (['a02'], [], ['custom:TP lundi'], 'admin')]
                assert [p['logins'] for p in (await get(h, '/api/user/bob'))['priorities']] == [['bob']]
                # the directory alone knows dave; nobody knows "nobody"; Bob is not bob
                dave = await get(h, '/api/user/dave')
                assert (dave['known'], dave['fullname'], dave['role'], dave['labs'], dave['custom']) == \
                    (True, 'Dave D', '', 0, [])
                nobody = await get(h, '/api/user/nobody')
                assert (nobody['known'], nobody['fullname'], nobody['groups'], nobody['labs']) == (False, '', [], 0)
                upper = await get(h, '/api/user/Bob')
                assert (upper['known'], upper['fullname'], upper['directory'], upper['labs'], upper['groups']) == \
                    (True, 'Bob Majuscule', False, 1, [])
                assert (await get(h, '/api/user/BOB'))['known'] is False
                # what somebody typed in the login field is nobody
                assert (await get(h, '/api/user/' + TYPED))['known'] is False
                assert server.unknown == []
        run(go())

    @pytest.mark.parametrize('login', ['a%20b', 'a%2Fb', '%C3%A9tu', 'x' * 65, 'a;b', '..%2F..'])
    def test_a_path_that_names_no_login(self, tmp_path, login):
        async def go():
            server, h = full_site(tmp_path)
            async with h:
                for view in ('', '/live', '/labs', '/sessions', '/statistics', '/saves'):
                    resp = await h.client.get(f'/api/user/{login}{view}', headers=PROF)
                    assert resp.status == 404, (view, resp.status)
                # and no statement was run for it
                assert not [s for s in server.statements if 'BINARY' in s[1]]
        run(go())

    def test_the_directory_asked_for_one_login(self, tmp_path):
        """A site whose directory is asked login by login (ldap_roles): it knows the instructors
        and people the list could not see."""
        async def go():
            resolver = P.FakeRoleResolver({'zoe': 'instructor'}, groups={'yan': '3C'}, fullnames={'zoe': 'Zoé Z', 'yan': 'Yan Y'})
            over = {'auth': {**P.PROXY_OVER['auth'], 'administrators': ['admin'], 'ldap': G.LDAP,
                             'proxy': {**P.PROXY_OVER['auth']['proxy'], 'ldap_roles': True}}}
            async with site(tmp_path, filled(), web=over, role_resolver=resolver) as h:
                zoe = await get(h, '/api/user/zoe')
                assert (zoe['known'], zoe['fullname'], zoe['role'], zoe['group']) == (True, 'Zoé Z', 'instructor', '')
                yan = await get(h, '/api/user/yan')
                assert (yan['known'], yan['fullname'], yan['role'], yan['group']) == (True, 'Yan Y', 'student', '3C')
                assert [g['key'] for g in yan['groups']] == ['department:3C']
                # a login the directory does not know either
                assert (await get(h, '/api/user/nobody'))['known'] is False
                # what the site saw comes first: the name of the last session, the role of the directory
                alice = await get(h, '/api/user/alice')
                assert (alice['fullname'], alice['role']) == ('Alice A', 'student')
        run(go())

    def test_what_they_do_now(self, tmp_path):
        async def go():
            server, h = full_site(tmp_path)
            async with h:
                rln = await T.start_project(h, ALICE)
                other = await T.start_project(h, BOBBY)
                resp = await h.client.post(f'/api/projects/a01/{rln}/eval', headers={**ALICE, **P.CSRF})
                assert resp.status == 200, await resp.text()
                await h.portal.pool.refresh()
                ws = await h.client.ws_connect('/api/presence/ws', params={'page': f'/projects/a01/{rln}'}, headers=ALICE)
                live = await get(h, '/api/user/alice/live')
                assert sorted(live) == ['browsers', 'gui', 'now', 'open', 'projects', 'shares', 'since', 'unreachable']
                assert [(b['login'], b['tabs'], [p.get('rln') for p in b['pages']]) for b in live['browsers']] == \
                    [('alice', 1, [rln])]
                assert live['gui'] == [] and live['open'] == 1 and live['since'] is not None and live['unreachable'] == []
                # her running project, as the Watch page tells it: its evaluation, her browser on it
                assert [row['running_lab_name'] for row in live['projects']] == [rln]
                project = live['projects'][0]
                assert (project['owner'], project['host'], project['clients'], project['managed']) == ('alice', 'a01', 1, True)
                assert project['last_eval']['grade'] is not None
                assert project['groups'] == ['department:1A', 'directory:etudiants', 'custom:TP lundi']
                # bob has nothing of bobby, and nobody anything of alice
                assert (await get(h, '/api/user/bob/live'))['projects'] == []
                assert [row['running_lab_name'] for row in (await get(h, '/api/user/bobby/live'))['projects']] == [other]
                nobody = await get(h, '/api/user/nobody/live')
                assert (nobody['browsers'], nobody['projects'], nobody['open'], nobody['since']) == ([], [], 0, None)
                await ws.close()
        run(go())

    def test_what_runs_now_is_theirs_alone(self, tmp_path):
        """The memory of the portal is searched by equality: ``bob``, ``Bob`` and ``bobby`` are
        there at once, each with a browser, an open session, the local GUI of the host and a
        running project, and each is told their own."""
        async def go():
            server, h = full_site(tmp_path, host_over={'max_projects': 9})
            async with h:
                users = {'bob': BOB, 'Bob': P.who('Bob', 'Bob Majuscule'), 'bobby': BOBBY}
                rlns, sockets = {}, []
                for login, identity in users.items():
                    # Bob in another lab than bob: two names that differ by more than the case of a letter
                    rlns[login] = await T.start_project(h, identity, lab='s4/tp_ssh' if login == 'Bob' else DHCP)
                    sockets.append(await h.client.ws_connect('/api/presence/ws', headers=identity,
                                                             params={'page': f'/projects/a01/{rlns[login]}'}))
                h.agent.proc_dir = str(tmp_path)
                h.agent._gui_users = (float('inf'), [{'login': login, 'fullname': f'local {login}', 'since': 5}
                                                     for login in sorted(users)])
                await h.portal.pool.refresh()
                assert sorted(u['login'] for u in h.portal.pool.gui_users()['a01']) == ['Bob', 'bob', 'bobby']
                for login in users:
                    live = await get(h, f'/api/user/{login}/live')
                    assert [b['login'] for b in live['browsers']] == [login], login
                    assert [(g['login'], g['fullname']) for g in live['gui']] == [(login, f'local {login}')], login
                    assert [(p['owner'], p['running_lab_name']) for p in live['projects']] == [(login, rlns[login])], login
                    assert live['open'] == 1, login
                    assert h.portal.pool.hosts_of_owner(login) == ['a01']
                # the beginning of a login, a login in another case, a longer one: nobody
                for login in ('bo', 'BOB', 'bobbyx', 'obby'):
                    live = await get(h, f'/api/user/{login}/live')
                    assert (live['browsers'], live['gui'], live['projects'], live['open']) == ([], [], [], 0), login
                    assert h.portal.pool.hosts_of_owner(login) == []
                # the list: a row each, with one browser, the host of their GUI and one project
                listed = {row['login']: row for row in (await get(h, '/api/users/live'))['users']}
                assert {login: (listed[login]['web'], listed[login]['gui'], listed[login]['projects']) for login in users} == \
                    {login: (1, ['a01'], 1) for login in users}
                for ws in sockets:
                    await ws.close()
        run(go())

    def test_only_the_hosts_that_run_a_project_of_theirs_are_asked(self, tmp_path):
        """The running projects of a user are asked of the hosts whose last status names one of
        theirs, and of no other: a host that runs somebody else's projects is left alone, and
        nobody is asked for a user without a project."""
        async def go():
            server, h = full_site(tmp_path, second={})
            async with h:
                rln = await T.start_project(h, ALICE)
                await h.portal.pool.refresh()
                pool = h.portal.pool
                there = [name for name in ('a01', 'a02') if rln in (pool.status[name].project_names or ())]
                assert len(there) == 1 and pool.hosts_of_owner('alice') == there
                assert pool.hosts_of_owner('bobby') == [] and pool.hosts_of_owner('alic') == []
                asked, gather = [], pool._gather

                async def spy(identity, path, params=None, **kw):
                    asked.append((path, sorted(kw.get('hosts') or ())))
                    return await gather(identity, path, params, **kw)
                pool._gather = spy
                sent, session = [], pool.session
                pool.session = WatchedSession(session, sent)
                assert [p['running_lab_name'] for p in (await get(h, '/api/user/alice/live'))['projects']] == [rln]
                assert asked == [('/projects', there)]
                # and the request left for that host alone
                assert [url for url in sent if url.endswith('/v1/projects')] == [f"{pool.hosts[there[0]].url}/v1/projects"]
                assert (await get(h, '/api/user/bobby/live'))['projects'] == [] and len(asked) == 1
                assert len([url for url in sent if url.endswith('/v1/projects')]) == 1
                pool._gather, pool.session = gather, session
        run(go())

    def test_their_labs(self, tmp_path):
        async def go():
            server, h = full_site(tmp_path)
            async with h:
                data = await get(h, '/api/user/alice/labs')
                assert (data['evaluations'], data['truncated'], data['limit']) == (4, False, R.MAX_LOGIN_ROWS)
                # the address her last evaluation told
                assert data['email'] == 'alice@example.org'
                assert [lab['canonical_lab'] for lab in data['labs']] == [DNS, DHCP]
                dhcp = data['labs'][1]
                assert (dhcp['lab'], dhcp['evaluations'], dhcp['projects'], dhcp['exam']) == (DHCP, 3, 2, False)
                assert dhcp['first'] == NOW - 9 * DAY
                # the last one with what its details tell, the best one (3 / 3) with its mark
                assert (dhcp['last']['id'], dhcp['last']['grade'], dhcp['last']['hints_taken']) == (3, 2.0, 1)
                assert (dhcp['best']['id'], dhcp['best']['grade'], dhcp['best']['mark']) == (2, 3.0, 20.0)
                assert data['labs'][0]['exam'] is True and data['labs'][0]['last']['id'] == 4
                # no details in the rows: the page asks the evaluation it opens
                assert 'details' not in keys_of(data) and 'elements' not in keys_of(data)
                # bob, Bob and bobby: each their own; BOB: nothing
                found = {}
                for login in ('bob', 'Bob', 'bobby', 'BOB', 'carol', 'nobody'):
                    labs = (await get(h, f'/api/user/{login}/labs'))['labs']
                    found[login] = [(lab['canonical_lab'], lab['last']['login'], lab['last']['id']) for lab in labs]
                assert found == {'bob': [(DHCP, 'bob', 5)], 'Bob': [(DNS, 'Bob', 6)], 'bobby': [(DHCP, 'bobby', 7)],
                                 'BOB': [], 'carol': [(VLAN, 'carol', 8)], 'nobody': []}
                assert server.unknown == []
        run(go())

    def test_their_evaluations_in_the_archives_table(self, tmp_path):
        """GET /api/archives with the filter of the page: exactly that login."""
        async def go():
            server, h = full_site(tmp_path)
            async with h:
                async def ids(query):
                    data = await get(h, '/api/archives?' + query)
                    assert all(isinstance(row['id'], int) for row in data['rows'])
                    return [row['id'] for row in data['rows']]
                assert await ids('login=alice&show=all') == [4, 3, 2, 1]
                # the last evaluation of each project, of each lab file
                assert await ids('login=alice') == [4, 3, 2] == await ids('login=alice&show=project')
                assert await ids('login=alice&show=student') == [4, 3]
                assert await ids(f'login=alice&show=all&canonical_lab={DHCP}') == [3, 2, 1]
                assert await ids(f'login=alice&show=all&canonical_lab={DHCP}&before=3&limit=1') == [2]
                assert await ids('login=alice&show=all&exam=1') == [4]
                assert await ids(f'login=alice&show=all&since={int(NOW - 8 * DAY)}') == [4, 3]
                # the lab file as it is spelled: no part of a name, no other case
                assert await ids('login=alice&show=all&canonical_lab=sre/dhcp') == []
                assert await ids('login=alice&show=all&canonical_lab=SRE/DHCP.PY') == []
                # one login as it is spelled, whatever is shown
                for show in ('all', 'project', 'student'):
                    assert [await ids(f'login={login}&show={show}') for login in ('bob', 'Bob', 'bobby', 'BOB', 'bo')] == \
                        [[5], [6], [7], [], []], show
                # a newer evaluation of Bob in the lab of bob hides nothing of bob
                server.archives.append(archive_row(30, NOW - DAY, 'Bob', DHCP, start='20261213100000'))
                server.archives.append(archive_row(31, NOW - DAY, 'Bob', DHCP, start='20261220100000'))
                for show in ('project', 'student'):
                    assert await ids(f'login=bob&show={show}') == [5], show
                assert (await get(h, '/api/archives?login=a%20b', expect=400))['error'].startswith('login')
                assert server.unknown == []
        run(go())

    def test_their_sessions(self, tmp_path):
        async def go():
            server, h = full_site(tmp_path)
            async with h:
                await T.start_project(h, ALICE)
                data = await get(h, '/api/user/alice/sessions', ADMIN)
                assert (data['database'], data['more'], data['limit']) == (True, False, 100)
                # the open one from the memory of the portal, the closed ones from the log, newest first
                assert [(s['login'], s['closed'], s['addr']) for s in data['open']] == [('alice', None, ADDRESS)]
                assert [(s['id'], s['login'], s['duration'], s['reason'], s['requests'], s['addr']) for s in data['rows']] == \
                    [(2, 'alice', 3600.0, 'idle', 80, OTHER_ADDRESSES[1]),
                     (1, 'alice', 5400.0, 'logout', 120, OTHER_ADDRESSES[0])]
                assert data['rows'][1]['projects'] == [RLN_OLD] and data['rows'][0]['end'] == NOW - 3 * DAY
                # a window on the closing time, and the older pages: the open sessions on the first one only
                page = await get(h, f'/api/user/alice/sessions?since={int(NOW - 5 * DAY)}', ADMIN)
                assert [s['id'] for s in page['rows']] == [2] and len(page['open']) == 1
                page = await get(h, '/api/user/alice/sessions?limit=1', ADMIN)
                assert [s['id'] for s in page['rows']] == [2] and page['more'] is True
                page = await get(h, '/api/user/alice/sessions?limit=1&before=2', ADMIN)
                assert [s['id'] for s in page['rows']] == [1] and page['more'] is False and page['open'] == []
                assert 'since' in (await get(h, '/api/user/alice/sessions?since=x', ADMIN, expect=400))['error']
                # bob, Bob, bobby
                found = {}
                for login in ('bob', 'Bob', 'bobby', 'BOB', 'nobody', TYPED):
                    rows = (await get(h, f'/api/user/{login}/sessions', ADMIN))['rows']
                    found[login] = [(s['id'], s['login']) for s in rows]
                assert found == {'bob': [(3, 'bob')], 'Bob': [(4, 'Bob')], 'bobby': [(5, 'bobby')], 'BOB': [], 'nobody': [],
                                 TYPED: []}
                # an open session of bobby is none of bob
                await T.start_project(h, BOBBY)
                assert (await get(h, '/api/user/bob/sessions', ADMIN))['open'] == []
                assert [s['login'] for s in (await get(h, '/api/user/bobby/sessions', ADMIN))['open']] == ['bobby']
                assert server.unknown == []
        run(go())

    def test_their_time(self, tmp_path):
        async def go():
            server, h = full_site(tmp_path)
            async with h:
                since = int(NOW - 30 * DAY)
                data = await get(h, f'/api/user/alice/statistics?since={since}', ADMIN)
                assert sorted(data) == ['labs', 'limit', 'projects_started', 'since', 'truncated', 'until', 'user']
                user = data['user']
                assert (user['login'], user['sessions'], user['time'], user['requests']) == ('alice', 2, 9000.0, 200)
                assert (user['first'], user['last'], user['addresses']) == (NOW - 9 * DAY - 5400, NOW - 3 * DAY, 2)
                assert (user['evaluations'], user['projects'], data['projects_started']) == (1, 1, 1)
                assert data['labs'] == [{'lab': 'sre/dhcp.py', 'projects': 1, 'time': 2400.0, 'starts': 1, 'evaluations': 1}]
                assert data['truncated'] is False and data['since'] == float(since)
                # the last five days: one session, no project
                data = await get(h, f'/api/user/alice/statistics?since={int(NOW - 5 * DAY)}', ADMIN)
                assert (data['user']['sessions'], data['user']['time'], data['labs'], data['projects_started']) == \
                    (1, 3600.0, [], 0)
                # bob, Bob (an evaluation asked), bobby; nobody
                found = {}
                for login in ('bob', 'Bob', 'bobby', 'BOB'):
                    user = (await get(h, f'/api/user/{login}/statistics?since={since}', ADMIN))['user']
                    found[login] = user and (user['login'], user['sessions'], user['time'], user['evaluations'])
                assert found == {'bob': ('bob', 1, 1200.0, 0), 'Bob': ('Bob', 1, 60.0, 1), 'bobby': ('bobby', 1, 900.0, 0),
                                 'BOB': None}
                # the default period is the last day; a period that is none, or too long
                assert (await get(h, '/api/user/alice/statistics', ADMIN))['user'] is None
                answer = await get(h, f'/api/user/alice/statistics?since={int(NOW)}&until={int(NOW - DAY)}', ADMIN, expect=400)
                assert 'since' in answer['error']
                too_long = int(NOW - MAX_STATISTICS_PERIOD - DAY)
                answer = await get(h, f'/api/user/alice/statistics?since={too_long}', ADMIN, expect=400)
                assert 'too long' in answer['error']
                assert server.unknown == []
        run(go())

    def test_their_saved_projects(self, tmp_path):
        async def go():
            async with S.harness(tmp_path) as h:
                await S.ready(h)
                alice, bob, prof = P.who('alice', 'Alice A'), P.who('bob', 'Bob B'), P.who('prof', groups=P.TEACHERS)
                rln = await S.start(h, alice)
                entry = await S.saved(h, alice, rln, comment='before the firewall')
                data = await get(h, '/api/user/alice/saves', prof)
                assert data['enabled'] is True and data['stale'] is False
                assert [(s['id'], s['owner'], s['comment'], s['lab']) for s in data['saves']] == \
                    [(entry['id'], 'alice', 'before the firewall', entry['lab'])]
                assert (await get(h, '/api/user/bob/saves', prof))['saves'] == []
                # the saves of bobby are not those of bob, nor of Bob
                bobby = P.who('bobby', 'Bobby T')
                other = await S.saved(h, bobby, await S.start(h, bobby), comment='of bobby')
                assert [s['id'] for s in (await get(h, '/api/user/bobby/saves', prof))['saves']] == [other['id']]
                for login in ('bob', 'Bob', 'bobb', 'BOBBY'):
                    assert (await get(h, f'/api/user/{login}/saves', prof))['saves'] == [], login
                assert [s['id'] for s in (await get(h, '/api/user/alice/saves', prof))['saves']] == [entry['id']]
                assert (await h.client.get('/api/user/alice/saves', headers=bob)).status == 403
                assert (await h.client.get('/api/user/alice/saves', headers=alice)).status == 403
            async with site(tmp_path / 'none') as h:
                assert await get(h, '/api/user/alice/saves') == {'enabled': False, 'saves': [], 'stale': False}
        run(go())

    def test_their_exams(self, tmp_path):
        async def go():
            over = X.web_over(tmp_path)
            over['auth'] = {**over['auth'], 'administrators': ['admin']}
            server = X.FakeExamsServer()
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(server.connect, (Down,))) as h:
                alice = {**P.who('alice', 'Alice A', group='INFO1'), 'X-Forwarded-For': ADDRESS}
                status, exam = await X.api(h, 'POST', '/api/exams', PROF, {
                    'title': 'Partiel', 'audience': {'groups': ['INFO1']}, 'labs': [X.DHCP], 'duration': 90})
                assert status == 201, exam
                status, other = await X.api(h, 'POST', '/api/exams', PROF, {
                    'title': 'Autre', 'audience': {'groups': ['INFO2']}, 'labs': [X.DHCP], 'duration': 60})
                assert status == 201, other
                # nothing tells her department yet: the audience of the exam is a group
                assert (await get(h, '/api/user/alice', ADMIN))['exams'] == []
                # she signs in: in the audience, no record of her before she opens the exam
                assert (await h.client.get('/api/me', headers=alice)).status == 200
                card = await get(h, '/api/user/alice', ADMIN)
                assert [(e['id'], e['title'], e['included'], e['member']) for e in card['exams']] == \
                    [(exam['id'], 'Partiel', True, None)]
                assert card['exams'][0]['labs'] == [{'lab': X.DHCP, 'flavor': None}] and card['exams'][0]['duration'] == 90
                # she comes and starts her lab
                assert (await X.api(h, 'GET', '/api/exam', alice))[0] == 200
                await T.start_project(h, alice, lab=X.DHCP)
                card = await get(h, '/api/user/alice', ADMIN)
                member = card['exams'][0]['member']
                assert member['address'] == ADDRESS and member['started_at'] is not None and member['projects'] == 1
                assert card['exams'][0]['phase'] == 'active' and card['exams'][0]['status'] == 'running'
                # the address of the record is the administrators'
                card = await get(h, '/api/user/alice', PROF)
                assert 'address' not in card['exams'][0]['member'] and ADDRESS not in json.dumps(card)
                assert card['exams'][0]['member']['started_at'] == member['started_at']
                # a student of no exam
                assert (await get(h, '/api/user/zoe', ADMIN))['exams'] == []
        run(go())


class TestTheAddresses:
    def test_an_instructor_who_is_no_administrator_is_sent_none(self, tmp_path):
        async def go():
            server, h = full_site(tmp_path)
            async with h:
                rln = await T.start_project(h, ALICE)
                await h.portal.pool.refresh()
                ws = await h.client.ws_connect('/api/presence/ws', params={'page': f'/projects/a01/{rln}'}, headers=ALICE)
                since = int(NOW - 30 * DAY)
                paths = [*API_OF_ALICE, f'/api/user/alice/statistics?since={since}',
                         f'/api/user/alice/sessions?since={since}&limit=1', '/api/users?show=all',
                         '/api/archives?login=alice&show=all']
                addresses = (ADDRESS, *OTHER_ADDRESSES, '127.0.0.1')
                for path in paths:
                    resp = await h.client.get(path, headers=PROF)
                    text = await resp.text()
                    assert resp.status == 200, (path, text)
                    assert not [a for a in addresses if a in text], path
                    assert not keys_of(json.loads(text)) & {'addr', 'addrs', 'address', 'addresses'}, path
                # an administrator: the address of each browser, of each session, how many over the period
                live = await get(h, '/api/user/alice/live', ADMIN)
                assert [b['addrs'] for b in live['browsers']] == [[ADDRESS]]
                sessions = await get(h, '/api/user/alice/sessions', ADMIN)
                assert [s['addr'] for s in sessions['open']] == [ADDRESS]
                assert [s['addr'] for s in sessions['rows']] == [OTHER_ADDRESSES[1], OTHER_ADDRESSES[0]]
                stats = await get(h, f'/api/user/alice/statistics?since={since}', ADMIN)
                assert stats['user']['addresses'] == 3
                # and the rows the two instructors get are the same otherwise
                for path in ('/api/user/alice/sessions', f'/api/user/alice/statistics?since={since}'):
                    mine, theirs = await get(h, path, PROF), await get(h, path, ADMIN)
                    for row in [*theirs['open'], *theirs['rows']] if 'rows' in theirs else [theirs['user']]:
                        row.pop('addr', None)
                        row.pop('addresses', None)
                    for answer in (mine, theirs):          # a session that is open goes on between the two calls
                        answer.pop('until', None)
                        for row in answer.get('open', []):
                            row.pop('duration'), row.pop('end'), row.pop('requests')
                        if answer.get('user'):
                            for key in ('time', 'last', 'requests'):
                                answer['user'].pop(key)
                    assert mine == theirs, path
                await ws.close()
        run(go())


class TestTheConnectionLog:
    def test_each_read_of_a_user_is_a_line_that_names_them(self, tmp_path):
        async def go():
            server, h = full_site(tmp_path)
            async with h:
                await get(h, '/api/users?show=all&group=department:1A')
                await get(h, '/api/users')
                for path in API_OF_ALICE[1:]:
                    await get(h, path)
                await get(h, '/api/users/live')
                await get(h, '/api/user/nobody')
                await get(h, '/api/users?group=')
                # refused: a student, a path that names no login, a wrong parameter
                assert (await h.client.get('/api/user/alice/sessions', headers=BOB)).status == 403
                assert (await h.client.get('/api/user/a%20b/labs', headers=PROF)).status == 404
                assert (await h.client.get('/api/users?show=everything', headers=PROF)).status == 400
                # a long one is not written whole
                assert (await h.client.get('/api/users?show=' + 'x' * 2000 + '&group=' + 'y' * 2000, headers=PROF)).status == 400
            lines = log_lines(tmp_path)
            users = [l for l in lines if l.get('event') == 'users']
            assert [(l['login'], l['status'], l.get('user'), l.get('view'), l.get('show'), l.get('group_filter'),
                     l.get('count')) for l in users] == [
                ('prof', '200', None, None, 'all', 'department:1A', '2'),
                ('prof', '200', None, None, 'seen', None, '6'),
                ('prof', '200', 'alice', None, None, None, None),
                ('prof', '200', 'alice', 'labs', None, None, None),
                ('prof', '200', 'alice', 'sessions', None, None, None),
                ('prof', '200', 'alice', 'statistics', None, None, None),
                ('prof', '200', 'alice', 'saves', None, None, None),
                ('prof', '200', 'nobody', None, None, None, None),
                # the users without department: a group was asked, the empty one
                ('prof', '200', None, None, 'seen', '', '2'),
                # the refused student leaves a line that tells whom they asked about
                ('bob', '403', 'alice', 'sessions', None, None, None),
                ('prof', '404', None, 'labs', None, None, None),
                ('prof', '400', None, None, 'everything', None, None),
                ('prof', '400', None, None, 'x' * H.MAX_TEXT, 'department:' + 'y' * H.MAX_TEXT, None),
            ]
            # the two routes the page polls leave no line: one line per read above, and no other
            assert len([l for l in lines if l.get('event') not in ('session_open', 'session_close')]) == len(users)
        run(go())
