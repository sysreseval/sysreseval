"""The group priorities of the pool (the *Group priority* button of the Pool page): hosts
associated with users and user groups.  The model (``grouppriority.py``), the placement of a
new project (``Pool.pick``: the hosts of the user first, a reserved host never for the others),
the rows of the pool, and the policy of the elastic pool on a reserved host."""
import json
import logging
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip('aiohttp')

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_pool_manager as M   # noqa: E402  (FakeSession: the agents of a pool, up(): a status, view(): a host of the policy)

from sreweb.config import HostConfig, PoolConfig   # noqa: E402
from sreweb.identity import Identity, ROLE_INSTRUCTOR   # noqa: E402
from sreweb.portal import grouppriority as G   # noqa: E402
from sreweb.portal import pool as pool_module   # noqa: E402
from sreweb.portal.manager import PoolManager, awake_count, poweroff_plan, spare_capacity, wake_plan   # noqa: E402
from sreweb.portal.pool import (Pool, HostStatus, PoolError, STATE_OFF, STATE_UP, STATE_WAKING,   # noqa: E402
                                STATE_DRAINING, PLACEMENT_LOAD, PLACEMENT_SESSION, PLACEMENT_NAMED,
                                PLACEMENT_GROUP)

TOKEN = M.TOKEN
view = M.view
INFO1, INFO2 = 'department:info1', 'department:info2'
BOB = Identity(login='bob', group='info1')
ALICE = Identity(login='alice', group='info2')
CAROL = Identity(login='carol')                              # a student without group
PROF = Identity(login='prof', role=ROLE_INSTRUCTOR)
NO_HOST = (503, 'no host available for a new project', 60)   # what a full pool answers


def spec(hosts, logins=(), groups=(), restricted=False, known=None) -> dict:
    return G.parse_group_priority({'logins': list(logins), 'groups': list(groups), 'hosts': list(hosts),
                                   'restricted': restricted}, known)


def keys(identity) -> list:
    """The group keys of an identity, as the routes give them to ``pick``."""
    return ['department:' + identity.group] if identity is not None and identity.group else []


def pool_of(names='abcd', max_projects=3, **priority) -> Pool:
    """Hosts up and empty, each taking *max_projects* projects; ``c='1:5'``: its priority."""
    hosts = [HostConfig(n, f'http://{n}', TOKEN, max_projects, priority=M.prio(priority.get(n, 0))) for n in names]
    pool = Pool(hosts, session=None, wake_timeout=100.0)
    for n in names:
        pool.status[n] = HostStatus(reachable=True, load1=1.0)
    return pool


def associate(pool, hosts, logins=(), groups=(), restricted=False):
    return pool.add_group_priority(spec(hosts, logins, groups, restricted, set(pool.hosts)), 'prof')


def placed(pool, identity=None, **kw) -> tuple:
    host, reservation = pool.pick(identity, groups=keys(identity), **kw)
    return host.name, reservation.placement


def refused(pool, identity=None, **kw) -> tuple:
    with pytest.raises(PoolError) as e:
        pool.pick(identity, groups=keys(identity), **kw)
    return e.value.status, e.value.message, e.value.retry_after


def full(pool, *names):
    for name in names:
        pool.status[name].projects = pool.hosts[name].max_projects


class TestModel:
    def test_what_a_request_says(self):
        got = G.parse_group_priority({'logins': ['bob', 'alice'], 'groups': ['info1', 'custom:tp 2', ' directory:net '],
                                      'hosts': ['b', ' a ', ''], 'restricted': True}, {'a', 'b'})
        assert got == {'logins': frozenset({'bob', 'alice'}),
                       'groups': frozenset({'department:info1', 'custom:tp 2', 'directory:net'}),   # canonical keys
                       'hosts': ('a', 'b'), 'restricted': True}
        # the reservation is off unless asked; users or groups alone are enough
        assert spec(['a'], logins=['bob'])['restricted'] is False
        assert spec(['a'], groups=['info1'])['logins'] == frozenset()

    @pytest.mark.parametrize('body, message', [
        (['a'], 'a JSON object is expected'),
        ({'logins': 'bob', 'hosts': ['a']}, 'logins and groups must be lists'),
        ({'groups': {'info1': 1}, 'hosts': ['a']}, 'logins and groups must be lists'),
        ({'logins': ['bob', 'a b'], 'hosts': ['a']}, "invalid login 'a b'"),
        ({'logins': [7], 'hosts': ['a']}, 'invalid login 7'),
        ({'groups': [''], 'hosts': ['a']}, "invalid group ''"),
        ({'groups': ['custom:'], 'hosts': ['a']}, "invalid group 'custom:'"),
        ({'groups': ['in\nfo'], 'hosts': ['a']}, "invalid group 'in\\nfo'"),
        ({'groups': [None], 'hosts': ['a']}, 'invalid group None'),
        ({'logins': [], 'groups': [], 'hosts': ['a']}, 'at least one user or one user group is needed'),
        ({'hosts': ['a']}, 'at least one user or one user group is needed'),
        ({'logins': ['bob']}, 'hosts must be a list of host names'),
        ({'logins': ['bob'], 'hosts': 'a'}, 'hosts must be a list of host names'),
        ({'logins': ['bob'], 'hosts': ['a', 3]}, 'hosts must be a list of host names'),
        ({'logins': ['bob'], 'hosts': []}, 'at least one host is needed'),
        ({'logins': ['bob'], 'hosts': [' ']}, 'at least one host is needed'),
        ({'logins': ['bob'], 'hosts': ['a', 'a']}, 'a host is listed twice'),
        ({'logins': ['bob'], 'hosts': ['a', 'z']}, "unknown host 'z'"),
        ({'logins': ['bob'], 'hosts': ['a\x00']}, "invalid host name 'a\\x00'"),
        ({'logins': ['bob'], 'hosts': ['a'], 'restricted': 'yes'}, 'restricted must be true or false'),
        ({'logins': ['bob'], 'hosts': ['a'], 'restricted': 1}, 'restricted must be true or false'),
    ])
    def test_what_a_request_may_not_say(self, body, message):
        with pytest.raises(ValueError) as e:
            G.parse_group_priority(body, {'a', 'b'})
        assert str(e.value) == message

    def test_the_sizes(self):
        many = [f'u{i}' for i in range(G.MAX_AUDIENCE + 1)]
        with pytest.raises(ValueError, match=f'at most {G.MAX_AUDIENCE} users and user groups'):
            spec(['a'], logins=many)
        assert len(spec(['a'], logins=many[:-1])['logins']) == G.MAX_AUDIENCE
        with pytest.raises(ValueError, match=f'at most {G.MAX_HOSTS} hosts'):
            spec([f'h{i}' for i in range(G.MAX_HOSTS + 1)], logins=['bob'])
        with pytest.raises(ValueError, match='invalid host name'):
            spec(['h' * (G.MAX_HOST_NAME + 1)], logins=['bob'])

    def test_a_host_gone_may_stay(self):
        """A host that left the pool is refused in a new association, kept in one that had it."""
        with pytest.raises(ValueError, match="unknown host 'gone'"):
            G.parse_group_priority({'logins': ['bob'], 'hosts': ['a', 'gone']}, {'a'})
        assert G.parse_group_priority({'logins': ['bob'], 'hosts': ['a', 'gone']}, {'a'}, kept=['gone'])['hosts'] == \
            ('a', 'gone')
        # without the hosts of a pool (an entry of the state file) any name is taken
        assert spec(['x', 'gone'], logins=['bob'])['hosts'] == ('gone', 'x')

    def test_who_is_in_an_association(self):
        entry = G.GroupPriorities().add(**spec(['a'], logins=['bob'], groups=['info2', 'custom:tp']))
        assert entry.includes('bob') and entry.includes('bob', [INFO1])        # by the login
        assert entry.includes('alice', [INFO2]) and entry.includes('eve', ['directory:x', 'custom:tp'])
        assert not entry.includes('alice') and not entry.includes('alice', [INFO1, 'directory:tp'])
        assert not entry.includes('', [])                                      # nobody

    def test_the_registry(self):
        registry = G.GroupPriorities()
        assert len(registry) == 0 and registry.to_list() == [] and list(registry) == []
        first = registry.add(**spec(['b', 'a'], groups=['info1']), created_by='prof', now=1795104130.12345)
        second = registry.add(**spec(['c'], logins=['bob'], restricted=True))
        assert G.ID_RE.match(first.id) and G.ID_RE.match(second.id) and first.id != second.id
        assert first.to_dict() == {'id': first.id, 'logins': [], 'groups': [INFO1], 'hosts': ['a', 'b'],
                                   'restricted': False, 'created_by': 'prof', 'created_at': 1795104130.123}
        assert second.created_by == '' and abs(second.created_at - time.time()) < 5
        assert [e.id for e in registry] == [first.id, second.id] and registry.get(second.id) is second
        # changed: other users, hosts and reservation; who made it and when stay
        changed = registry.update(first.id, **spec(['d'], logins=['alice'], restricted=True))
        assert changed.to_dict() == {'id': first.id, 'logins': ['alice'], 'groups': [], 'hosts': ['d'],
                                     'restricted': True, 'created_by': 'prof', 'created_at': 1795104130.123}
        assert [e.id for e in registry] == [first.id, second.id]               # still in its place
        assert registry.update('0' * 8, **spec(['d'], logins=['alice'])) is None
        # removed: the ones that were there are told, an unknown id is ignored
        assert registry.remove(['0' * 8]) == [] and len(registry) == 2
        assert registry.remove([second.id, 'nope', second.id]) == [second] and registry.get(second.id) is None
        third = registry.add(**spec(['a'], logins=['bob']))
        assert registry.clear() == [changed, third] and len(registry) == 0 and registry.clear() == []

    def test_an_id_is_never_given_twice(self, monkeypatch):
        """Not even the id of an association that was removed: a page left open, or a command
        typed from an old listing, cannot remove another one."""
        registry = G.GroupPriorities()
        draws = iter(['aaaaaaaa', 'aaaaaaaa', 'aaaaaaaa', 'bbbbbbbb', 'bbbbbbbb', 'cccccccc'])
        monkeypatch.setattr(G.secrets, 'token_hex', lambda n: next(draws))
        first = registry.add(**spec(['a'], logins=['bob']))
        assert first.id == 'aaaaaaaa'
        registry.remove([first.id])
        assert registry.add(**spec(['a'], logins=['bob'])).id == 'bbbbbbbb'     # a drawn twice more, refused
        # nor an id read from the state file
        registry.load([{'id': 'cccccccc', 'logins': ['bob'], 'hosts': ['a']}])
        draws = iter(['cccccccc', 'bbbbbbbb', 'dddddddd'])
        assert registry.add(**spec(['a'], logins=['bob'])).id == 'dddddddd'

    def test_the_registry_is_bounded(self, monkeypatch):
        monkeypatch.setattr(G, 'MAX_GROUP_PRIORITIES', 2)
        registry = G.GroupPriorities()
        registry.add(**spec(['a'], logins=['bob']))
        registry.add(**spec(['a'], logins=['bob']))
        with pytest.raises(ValueError, match='at most 2 group priorities'):
            registry.add(**spec(['a'], logins=['bob']))

    def test_written_and_read_back(self):
        """What the state file holds is what is read back from it: the lists in one order,
        nothing JSON cannot say."""
        registry = G.GroupPriorities()
        registry.add(**spec(['z2', 'a10', 'a9'], logins=['zoe', 'bob'], groups=['info2', 'custom:b', 'info1']),
                     created_by='prof', now=1795104130.987654)
        registry.add(**spec(['a9'], groups=['directory:net'], restricted=True), now=12)
        written = registry.to_list()
        assert written[0]['logins'] == ['bob', 'zoe'] and written[0]['hosts'] == ['a10', 'a9', 'z2']
        assert written[0]['groups'] == ['custom:b', INFO1, INFO2] and written[0]['created_at'] == 1795104130.988
        again = G.GroupPriorities()
        again.load(json.loads(json.dumps(written)))
        assert again.to_list() == written and [e.id for e in again] == [e.id for e in registry]
        again.load(written)                                    # in place of what it held, not after it
        assert again.to_list() == written

    def test_an_entry_that_is_no_association_is_skipped(self, caplog):
        good = {'id': '0123abcd', 'logins': ['bob'], 'groups': ['info1'], 'hosts': ['b', 'a'], 'restricted': True,
                'created_by': 'prof', 'created_at': 5}
        entries = ['text', {**good, 'id': 'XYZ'}, {**good, 'id': 7}, {**good, 'id': '11111111', 'logins': []
                                                                      , 'groups': []},
                   good, {**good, 'logins': ['eve']},                       # the id of the one before
                   {**good, 'id': '22222222', 'hosts': []}, {**good, 'id': '33333333', 'restricted': 'no'},
                   {**good, 'id': '44444444', 'created_by': 'a b'}, {**good, 'id': '55555555', 'created_at': -1},
                   {**good, 'id': '66666666', 'created_at': True}, {**good, 'id': '77777777', 'created_at': 'x'},
                   {'id': '88888888', 'logins': ['zoe'], 'hosts': ['c']}]   # the least an entry holds
        registry = G.GroupPriorities()
        with caplog.at_level(logging.ERROR, logger='sreweb.portal'):
            registry.load(entries, 'pool.json: group priorities')
        assert registry.to_list() == [
            {'id': '0123abcd', 'logins': ['bob'], 'groups': [INFO1], 'hosts': ['a', 'b'], 'restricted': True,
             'created_by': 'prof', 'created_at': 5.0},
            {'id': '88888888', 'logins': ['zoe'], 'groups': [], 'hosts': ['c'], 'restricted': False,
             'created_by': '', 'created_at': 0.0}]
        told = [r.getMessage() for r in caplog.records]
        assert len(told) == 11 and all(m.startswith('pool.json: group priorities: entry ') for m in told)
        assert 'entry 1 is ignored: a JSON object is expected' in told[0]
        assert "entry 2 is ignored: invalid id 'XYZ'" in told[1]
        assert 'entry 6 is ignored: the id 0123abcd is used twice' in told[4]
        # anything but a list (no key in a file of before, a hand edit) is no association at all
        for odd in (None, {}, 'x', 3):
            registry.load(odd)
            assert len(registry) == 0

    def test_no_more_read_than_kept(self, monkeypatch, caplog):
        monkeypatch.setattr(G, 'MAX_GROUP_PRIORITIES', 2)
        registry = G.GroupPriorities()
        with caplog.at_level(logging.ERROR, logger='sreweb.portal'):
            registry.load([{'id': f'{i}' * 8, 'logins': ['bob'], 'hosts': ['a']} for i in range(4)])
        assert [e.id for e in registry] == ['00000000', '11111111']
        assert caplog.text.count('at most 2 group priorities') == 2

    def test_the_hosts_of_a_user(self):
        registry = G.GroupPriorities()
        assert registry.preference('bob', [INFO1]) == (set(), set())
        mine = registry.add(**spec(['a', 'b'], groups=['info1']))
        registry.add(**spec(['c'], logins=['bob']))
        theirs = registry.add(**spec(['d', 'e'], groups=['info2'], restricted=True))
        both = registry.add(**spec(['e', 'f'], logins=['carol']))          # e: reserved, and carol's too
        registry.add(**spec(['g'], groups=['custom:tp']))                  # of others, not reserved: open
        assert registry.preference('bob', [INFO1]) == ({'a', 'b', 'c'}, {'d', 'e'})   # the hosts add up
        assert registry.preference('bob') == ({'c'}, {'d', 'e'})                      # by the login alone
        assert registry.preference('alice', [INFO2]) == ({'d', 'e'}, set())
        assert registry.preference('carol') == ({'e', 'f'}, {'d'})                    # e takes carol too
        assert registry.preference('eve', ['custom:other']) == (set(), {'d', 'e'})
        assert registry.preference('', ()) == (set(), {'d', 'e'})                     # nobody
        assert registry.restricted_hosts() == {'d', 'e'}
        assert registry.restricted('e') and registry.restricted('d') and not registry.restricted('f')
        assert registry.by_host() == {'a': [mine.id], 'b': [mine.id], 'c': [registry.to_list()[1]['id']],
                                      'd': [theirs.id], 'e': [theirs.id, both.id], 'f': [both.id],
                                      'g': [registry.to_list()[4]['id']]}
        assert registry.of_host('e') == [theirs.id, both.id] and registry.of_host('nope') == []


class TestPlacement:
    def test_without_any_association_nothing_changes(self):
        pool = pool_of()
        assert [placed(pool, BOB) for _ in range(4)] == [(n, PLACEMENT_LOAD) for n in 'abcd']
        assert placed(pool) == ('a', PLACEMENT_LOAD) and len(pool.group_priorities) == 0

    def test_the_hosts_of_the_user_first(self):
        """A project of a user of an association goes to its hosts, whatever the load and the
        priorities of the other hosts; the others are placed as before."""
        pool = pool_of()
        associate(pool, ['c', 'd'], groups=['info1'])
        assert [placed(pool, BOB) for _ in range(3)] == [('c', PLACEMENT_GROUP), ('d', PLACEMENT_GROUP),
                                                         ('c', PLACEMENT_GROUP)]
        # somebody else: the least loaded host of the pool, the hosts of the association included
        assert placed(pool, ALICE) == ('a', PLACEMENT_LOAD) and placed(pool, CAROL) == ('b', PLACEMENT_LOAD)
        assert placed(pool) == ('a', PLACEMENT_LOAD)                 # nobody
        pool.status['a'].projects = pool.status['b'].projects = 2
        assert placed(pool, ALICE) == ('d', PLACEMENT_LOAD)          # d (1 of 3): not reserved, so hers too
        # by the login: one user, whatever their groups
        associate(pool, ['b'], logins=['carol'])
        assert placed(pool, CAROL) == ('b', PLACEMENT_GROUP)
        # an instructor of an association is placed the same way
        associate(pool, ['a'], logins=['prof'])
        assert placed(pool, PROF) == ('a', PLACEMENT_GROUP)

    def test_the_hosts_of_several_associations_add_up(self):
        pool = pool_of()
        associate(pool, ['d'], groups=['info1'])
        associate(pool, ['b'], logins=['bob'])
        full(pool, 'a')
        pool.status['c'].load1 = 0.0                                 # the least loaded host of the pool
        assert [placed(pool, BOB) for _ in range(4)] == [(n, PLACEMENT_GROUP) for n in 'bdbd']

    def test_the_priorities_of_the_hosts_among_them(self):
        """Among the hosts of the user, the rule of the pool: the lowest group of the
        priorities that has room, there the lowest order among the hosts without project, then
        the least loaded.  The hosts of the others come after all of them."""
        pool = pool_of(a='-5:0', c='2:0', d='1:5')
        associate(pool, ['c', 'd'], groups=['info1'])
        assert [placed(pool, BOB)[0] for _ in range(6)] == ['d', 'd', 'd', 'c', 'c', 'c']   # group 1, then 2
        assert placed(pool, BOB) == ('a', PLACEMENT_LOAD)            # theirs are full: the pool, group -5 first
        pool = pool_of(c='1:7', d='1:2')
        associate(pool, ['c', 'd'], groups=['info1'])
        assert [placed(pool, BOB)[0] for _ in range(4)] == ['d', 'c', 'c', 'd']   # the order while both are empty
        pool = pool_of()
        associate(pool, ['c', 'd'], groups=['info1'])
        pool.status['c'].load1 = 9.0
        assert placed(pool, BOB)[0] == 'd'                           # the least loaded of the two

    def test_another_host_when_theirs_cannot_take_it(self):
        """As before the associations: the project goes where there is room."""
        def fresh():
            pool = pool_of()
            associate(pool, ['c', 'd'], groups=['info1'])
            return pool
        pool = fresh()
        full(pool, 'c', 'd')
        assert placed(pool, BOB) == ('a', PLACEMENT_LOAD)
        pool = fresh()
        pool.status['c'] = HostStatus()                              # down
        pool.runtime['d'].drain = True                               # draining
        assert placed(pool, BOB) == ('a', PLACEMENT_LOAD)
        pool.runtime['d'].drain = False
        pool.runtime['d'].enabled = False                            # disabled by hand
        assert placed(pool, BOB) == ('b', PLACEMENT_LOAD)
        pool.runtime['d'].enabled = True
        pool.status['d'].exam_mode = True                            # an exam of the Qt GUI on the host
        assert placed(pool, BOB) == ('a', PLACEMENT_LOAD)
        # a host that just refused this very project (a start going from host to host)
        pool = fresh()
        assert placed(pool, BOB, but=('c',)) == ('d', PLACEMENT_GROUP)
        assert placed(pool, BOB, but=('c', 'd')) == ('a', PLACEMENT_LOAD)
        # a host whose engines the lab does not accept
        pool = fresh()
        pool._note_lab_engines([{'name': 'sre/nfs.py', 'kind': 'lab', 'engines': ['kathara']}])
        for name in 'cd':
            pool.status[name].engines, pool.status[name].default_engine = ['podman'], 'podman'
        assert placed(pool, BOB, lab='sre/nfs.py') == ('a', PLACEMENT_LOAD)
        assert placed(pool, BOB, lab='sre/dhcp.py') == ('c', PLACEMENT_GROUP)
        # a host without the saved projects, for a restore
        pool = fresh()
        pool.status['a'].saves = pool.status['d'].saves = True
        assert placed(pool, BOB, need_saves=True) == ('d', PLACEMENT_GROUP)
        full(pool, 'd')
        assert placed(pool, BOB, need_saves=True) == ('a', PLACEMENT_LOAD)

    def test_a_host_that_said_it_had_no_room(self):
        """Not asked while its answer is fresh, then the last resort for the rest of the
        minute: after the hosts of the others too."""
        pool = pool_of()
        associate(pool, ['c'], groups=['info1'])
        pool.note_no_room('c')
        assert placed(pool, BOB) == ('a', PLACEMENT_LOAD)
        pool._no_room['c'][''] = time.monotonic() - 30
        assert placed(pool, BOB) == ('b', PLACEMENT_LOAD)
        full(pool, 'a', 'b', 'd')
        assert placed(pool, BOB) == ('c', PLACEMENT_GROUP)           # nothing else takes it: asked again
        pool.forget_no_room('c')
        full(pool, 'c')
        assert refused(pool, BOB) == NO_HOST

    def test_reserved_hosts_take_nobody_else(self):
        pool = pool_of()
        entry = associate(pool, ['c', 'd'], groups=['info1'], restricted=True)
        # the others never get there, students, instructors, nobody: the pool is a and b for them
        assert [placed(pool, who)[0] for who in (ALICE, CAROL, PROF, None, ALICE, PROF)] == list('ababab')
        assert all(st.projects == 0 for st in (pool.status['c'], pool.status['d']))
        for who in (ALICE, CAROL, PROF, None):
            assert refused(pool, who) == NO_HOST                     # what a full pool always answered
        # the users of the association, and only on their own hosts once the others are full
        assert [placed(pool, BOB) for _ in range(6)] == [(n, PLACEMENT_GROUP) for n in 'cdcdcd']
        assert refused(pool, BOB) == NO_HOST
        # an instructor may put a project there by naming the host; a student never names one
        pool.status['c'].projects = 0
        assert placed(pool, PROF, host='c') == ('c', PLACEMENT_NAMED)
        # the reservation lifted, or the association removed: everybody's again at once
        pool.status['c'].projects = 0
        pool.update_group_priority(entry.id, spec(['c', 'd'], groups=['info1']))
        assert placed(pool, ALICE) == ('c', PLACEMENT_LOAD)
        pool.update_group_priority(entry.id, spec(['c', 'd'], groups=['info1'], restricted=True))
        assert refused(pool, ALICE) == NO_HOST
        assert pool.remove_group_priorities() == [pool_module.GroupPriority(**{**vars(entry)})]
        assert placed(pool, ALICE) == ('c', PLACEMENT_LOAD)

    def test_a_reserved_host_that_starts_is_not_told_to_the_others(self):
        """`a host is starting, please retry` is about a host the user may get."""
        pool = pool_of('ac')
        entry = associate(pool, ['c'], groups=['info1'], restricted=True)
        full(pool, 'a')
        pool.status['c'] = HostStatus()
        pool.runtime['c'].woken_at = time.monotonic()
        assert pool.state_of('c') == STATE_WAKING
        assert refused(pool, ALICE) == NO_HOST and refused(pool, PROF) == NO_HOST and refused(pool) == NO_HOST
        assert refused(pool, BOB) == (503, 'a host is starting, please retry in a moment', 30)
        pool.update_group_priority(entry.id, spec(['c'], groups=['info1']))       # not reserved: everybody waits
        assert refused(pool, ALICE) == (503, 'a host is starting, please retry in a moment', 30)

    def test_the_workstation_of_the_user(self):
        """The host a user is logged in at still takes their project before any other, the
        hosts of their associations after it; a workstation reserved for others is closed to
        the one sitting at it like to anybody (as a host reserved for instructors)."""
        pool = pool_of()
        associate(pool, ['c', 'd'], groups=['info1'], restricted=True)
        associate(pool, ['b'], groups=['info2'])
        pool.status['a'] = HostStatus(reachable=True, projects=2, occupied=True, occupied_by=['session:bob'])
        assert placed(pool, BOB) == ('a', PLACEMENT_SESSION)
        assert placed(pool, BOB) == ('c', PLACEMENT_GROUP)           # the workstation full: their hosts
        # sitting at a host of their association: the session is what places them
        pool.status['d'] = HostStatus(reachable=True, projects=2, occupied=True, occupied_by=['session:bob'])
        assert placed(pool, BOB) == ('d', PLACEMENT_SESSION)
        # alice sits at c, reserved for others: her project goes to her own hosts
        pool.status['c'] = HostStatus(reachable=True, occupied=True, occupied_by=['session:alice'])
        assert placed(pool, ALICE) == ('b', PLACEMENT_GROUP)
        full(pool, 'b')
        assert refused(pool, ALICE) == NO_HOST
        # ... and at b, hers and not reserved: there
        pool.status['b'] = HostStatus(reachable=True, projects=2, occupied=True, occupied_by=['session:alice'])
        assert placed(pool, ALICE) == ('b', PLACEMENT_SESSION)
        # carol sits at b, a host of an association that reserves nothing: as before
        pool.status['b'] = HostStatus(reachable=True, projects=2, occupied=True, occupied_by=['session:carol'])
        assert placed(pool, CAROL) == ('b', PLACEMENT_SESSION)

    def test_a_host_of_two_associations(self):
        """Reserved by one of them, it takes the users of both and nobody else."""
        pool = pool_of()
        associate(pool, ['c'], groups=['info1'], restricted=True)
        associate(pool, ['c', 'd'], groups=['info2'])
        full(pool, 'a', 'b')
        assert placed(pool, BOB) == ('c', PLACEMENT_GROUP)
        assert [placed(pool, ALICE) for _ in range(2)] == [('d', PLACEMENT_GROUP), ('c', PLACEMENT_GROUP)]
        assert placed(pool, CAROL) == ('d', PLACEMENT_LOAD)          # d is not reserved; c is closed
        full(pool, 'd')
        assert refused(pool, CAROL) == NO_HOST and placed(pool, BOB) == ('c', PLACEMENT_GROUP)

    def test_a_host_reserved_for_instructors(self):
        """It stays theirs: an association gives it to no student."""
        hosts = [HostConfig('a', 'http://a', TOKEN, 3), HostConfig('r', 'http://r', TOKEN, 3, instructors_only=True)]
        pool = Pool(hosts, session=None)
        for name in 'ar':
            pool.status[name] = HostStatus(reachable=True, load1=1.0)
        associate(pool, ['r'], logins=['bob', 'prof'])
        assert placed(pool, BOB) == ('a', PLACEMENT_LOAD)
        assert placed(pool, PROF) == ('r', PLACEMENT_GROUP)
        with pytest.raises(PoolError) as e:
            pool.pick(BOB, host='r', groups=keys(BOB))
        assert e.value.status == 403

    def test_a_host_that_left_the_pool(self):
        """It stays named in its associations, without effect, and counts again when it is back."""
        pool = pool_of()
        entry = associate(pool, ['c', 'd'], groups=['info1'], restricted=True)
        pool.remove_host('c')
        assert pool.group_priorities.get(entry.id).hosts == ('c', 'd')
        assert [placed(pool, BOB) for _ in range(3)] == [('d', PLACEMENT_GROUP)] * 3
        assert placed(pool, BOB) == ('a', PLACEMENT_LOAD)
        pool.set_enabled('c', True)                                  # `enable` brings a removed host back
        pool.status['c'] = HostStatus(reachable=True, load1=1.0)
        assert placed(pool, BOB) == ('c', PLACEMENT_GROUP) and 'c' not in {placed(pool, ALICE)[0] for _ in range(4)}

    def test_the_rows_of_the_pool(self):
        pool = pool_of()
        assert {(row['group_priority'], row['group_restricted']) for row in
                [{**r, 'group_priority': tuple(r['group_priority'])} for r in pool.summary()]} == {((), False)}
        first = associate(pool, ['c', 'd'], groups=['info1'], restricted=True)
        second = associate(pool, ['b', 'c'], logins=['carol'])
        rows = {row['name']: row for row in pool.summary()}
        assert {name: row['group_priority'] for name, row in rows.items()} == {
            'a': [], 'b': [second.id], 'c': [first.id, second.id], 'd': [first.id]}
        assert {name: row['group_restricted'] for name, row in rows.items()} == {
            'a': False, 'b': False, 'c': True, 'd': True}
        json.dumps(pool.summary())                                    # what GET /api/pool sends
        # nothing of the users in the rows: the routes of the associations say who
        assert 'carol' not in json.dumps(pool.summary()) and 'info1' not in json.dumps(pool.summary())

    def test_the_changes(self, monkeypatch):
        pool = pool_of()
        first = associate(pool, ['c'], groups=['info1'])
        assert first.created_by == 'prof' and pool.group_priorities.get(first.id) is first
        with pytest.raises(PoolError) as e:
            pool.update_group_priority('0' * 8, spec(['c'], groups=['info1']))
        assert (e.value.status, e.value.message) == (404, 'unknown group priority')
        second = associate(pool, ['d'], logins=['bob'])
        assert pool.remove_group_priorities(['0' * 8]) == [] and len(pool.group_priorities) == 2
        assert pool.remove_group_priorities([second.id]) == [second]
        assert pool.remove_group_priorities() == [first] and pool.remove_group_priorities() == []
        monkeypatch.setattr(pool_module, 'MAX_GROUP_PRIORITIES', 1)
        associate(pool, ['c'], groups=['info1'])
        with pytest.raises(PoolError) as e:
            associate(pool, ['d'], groups=['info2'])
        assert (e.value.status, e.value.message) == (409, 'at most 1 group priorities')


class TestPolicy:
    """The elastic pool: a host reserved for the users of an association is no capacity for
    everybody, is not woken by the policy, and stays on while it is reserved."""

    def test_a_reserved_host_is_no_capacity_for_everybody(self):
        cfg = PoolConfig(spare_projects=5, min_hosts_up=0)
        hosts = [view('a', STATE_UP, projects=8), view('r', STATE_UP, restricted=True), view('b', STATE_OFF)]
        assert spare_capacity(hosts) == 2 and awake_count(hosts) == 1       # r's ten slots do not count
        assert wake_plan(hosts, cfg, 1000.0, False, 0.0) == ['b']           # so a shared host is woken
        hosts[1].restricted = False
        assert spare_capacity(hosts) == 12 and awake_count(hosts) == 2 and wake_plan(hosts, cfg, 1000.0, False, 0.0) == []
        assert spare_capacity([view('r', STATE_WAKING, restricted=True)]) == 0
        floor = PoolConfig(spare_projects=0, min_hosts_up=1)
        hosts = [view('r', STATE_UP, restricted=True), view('b', STATE_OFF)]
        assert wake_plan(hosts, floor, 1000.0, active=True, last_wake_at=0.0) == ['b']   # r is not the floor

    def test_a_reserved_host_is_not_woken_by_the_policy(self):
        cfg = PoolConfig(spare_projects=5, min_hosts_up=1)
        hosts = [view('r', STATE_OFF, restricted=True, priority='-1:0'), view('b', STATE_OFF)]
        assert wake_plan(hosts, cfg, 1000.0, True, 0.0) == ['b']            # though r has the lowest priority
        assert wake_plan(hosts[:1], cfg, 1000.0, True, 0.0) == []
        hosts[0].restricted = False
        assert wake_plan(hosts, cfg, 1000.0, True, 0.0) == ['r']

    def test_a_reserved_host_stays_on(self):
        cfg = PoolConfig(idle_host_timeout=600, spare_projects=0, min_hosts_up=0)
        a = view('a', STATE_UP, power=True, power_off_allowed=True, idle_for=700)
        r = view('r', STATE_UP, power=True, power_off_allowed=True, idle_for=800, restricted=True)
        assert poweroff_plan([a, r], cfg, active=False) == ['a']            # r, idle for longer, is left on
        assert poweroff_plan([r], cfg, active=False) == []
        r.restricted = False                                                # the association removed: it goes
        assert poweroff_plan([a, r], cfg, active=False) == ['r']
        # it is not the host the floor keeps up either: a, the only shared one awake, stays
        r.restricted = True
        floor = PoolConfig(idle_host_timeout=600, spare_projects=0, min_hosts_up=1)
        assert poweroff_plan([a, r], floor, active=True) == []
        # a drain asked by hand still powers it off
        drained = view('r', STATE_DRAINING, power=True, power_off_allowed=True, drain=True, restricted=True)
        assert poweroff_plan([a, drained], floor, active=True) == ['r']

    def test_the_manager_reads_the_reservations_of_the_pool(self):
        hosts = [HostConfig(n, f'http://{n}', TOKEN, 10) for n in 'ab']
        session = M.FakeSession()
        session.answers = {'http://a': M.up(), 'http://b': M.up()}
        pool = Pool(hosts, session, wake_timeout=100.0)
        mgr = PoolManager(pool, PoolConfig(spare_projects=0, min_hosts_up=0, active_hours=''))

        async def go():
            await pool.refresh()
            assert {v.name: v.restricted for v in mgr.views()} == {'a': False, 'b': False}
            assert (mgr.status()['awake'], mgr.status()['spare_projects']) == (2, 20)
            entry = associate(pool, ['b'], groups=['info1'])                # nothing reserved: nothing changes
            assert {v.name: v.restricted for v in mgr.views()} == {'a': False, 'b': False}
            pool.update_group_priority(entry.id, spec(['b'], groups=['info1'], restricted=True))
            assert {v.name: v.restricted for v in mgr.views()} == {'a': False, 'b': True}
            assert (mgr.status()['awake'], mgr.status()['spare_projects']) == (1, 10)
            pool.remove_group_priorities([entry.id])
            assert (mgr.status()['awake'], mgr.status()['spare_projects']) == (2, 20)
        M.run(go())
