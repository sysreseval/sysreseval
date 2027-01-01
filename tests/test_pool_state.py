"""The state file of the pool (``[admin] state_file``): what is changed by hand (the hosts added
and removed, the ``enabled`` flags, the priorities and the usable capacities differing from the
configuration, the drains) and the clocks
of the wakes, power offs and restarts are back when the portal restarts; an edit of the
configuration wins over an older change made by hand; a file that cannot be written is told."""
import json
import logging
import os
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip('aiohttp')

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_pool_manager as M   # noqa: E402  (FakeSession: the agents of a pool, up(): a status)

from sreweb.config import HostConfig, PoolConfig   # noqa: E402
from sreweb.portal.grouppriority import parse_group_priority   # noqa: E402
from sreweb.portal.manager import PoolManager   # noqa: E402
from sreweb.portal.pool import (Pool, PoolError, STATE_VERSION, MAX_HOLD, MAX_WAKE_FAILURES,   # noqa: E402
                                UNREADABLE_SUFFIX,
                                STATE_UP, STATE_OFF, STATE_WAKING, STATE_DRAINING, STATE_DISABLED)

TOKEN = M.TOKEN
run = M.run
up = M.up


def hosts(**enabled) -> list:
    """``hosts(s01=True, z01=False)``: the ``[[hosts]]`` of a configuration, with their ``enabled``."""
    return [HostConfig(name, f'http://{name}', TOKEN, 10, enabled=flag) for name, flag in enabled.items()]


def saved(path) -> dict:
    return json.loads(path.read_text())


def flags(pool) -> dict:
    return {name: rt.enabled for name, rt in pool.runtime.items()}


def ranked(**priority) -> list:
    """``ranked(s01=0, z01='1:3')``: the ``[[hosts]]`` of a configuration, with their ``priority``
    (``"group:order"``, or one integer: that order in group 0)."""
    return [HostConfig(name, f'http://{name}', TOKEN, 10, priority=M.prio(value)) for name, value in priority.items()]


def priorities(pool) -> dict:
    """host -> its priority as it is written, ``"group:order"``."""
    return {name: str(rt.priority) for name, rt in pool.runtime.items()}


def by_hand(value, configured) -> dict:
    """An entry of the ``priority`` table of the file: the value set by hand and the one of the
    configuration it was set over, both written ``"group:order"`` (given as ``ranked`` takes them)."""
    return {'value': str(M.prio(value)), 'configured': str(M.prio(configured))}


class TestEnabledFlags:
    def test_enabled_by_hand_is_kept(self, tmp_path):
        """The bug of 2026-11-10: a host the configuration disables, enabled by hand, came back
        disabled at every restart (the file only had a ``disabled`` list)."""
        state = tmp_path / 'pool.json'
        config = dict(s01=True, z01=False, z02=False)
        pool = Pool(hosts(**config), None, state_file=str(state))
        assert not state.exists() and pool.state_error == ''
        pool.set_enabled('z01', True)
        file = saved(state)
        assert file['version'] == STATE_VERSION and file['enabled'] == ['z01'] and file['disabled'] == []
        assert file['removed'] == [] and file['added'] == [] and file['drain'] == {} and file['clocks'] == {}
        assert file['priority'] == {}
        assert oct(state.stat().st_mode & 0o777) == '0o600'
        again = Pool(hosts(**config), None, state_file=str(state))
        assert flags(again) == {'s01': True, 'z01': True, 'z02': False}
        assert again.state_of('z01') == STATE_OFF and again.state_of('z02') == STATE_DISABLED
        assert saved(state) == file                       # nothing to normalise: not written again
        # disabled again by hand: as the configuration says, nothing left in the file
        again.set_enabled('z01', False)
        assert saved(state)['enabled'] == [] and saved(state)['disabled'] == []
        assert flags(Pool(hosts(**config), None, state_file=str(state)))['z01'] is False

    def test_disabled_by_hand_is_kept(self, tmp_path):
        state = tmp_path / 'pool.json'
        config = dict(s01=True, s02=True, z01=False)
        Pool(hosts(**config), None, state_file=str(state)).set_enabled('s02', False)
        assert saved(state)['disabled'] == ['s02'] and saved(state)['enabled'] == []   # not z01: the configuration's
        again = Pool(hosts(**config), None, state_file=str(state))
        assert flags(again) == {'s01': True, 's02': False, 'z01': False}

    def test_an_edit_of_the_configuration_wins(self, tmp_path, caplog):
        """A flag set by hand holds while the configuration says what it said then; once the
        configuration says the same, the entry is gone (the file written again at the start), so
        a second edit of the configuration is followed too."""
        state = tmp_path / 'pool.json'
        pool = Pool(hosts(s01=True, z01=False), None, state_file=str(state))
        pool.set_enabled('z01', True)
        pool.set_enabled('s01', False)
        assert saved(state)['enabled'] == ['z01'] and saved(state)['disabled'] == ['s01']
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            edited = Pool(hosts(s01=False, z01=True), None, state_file=str(state))
        assert flags(edited) == {'s01': False, 'z01': True}
        assert saved(state)['enabled'] == [] and saved(state)['disabled'] == []
        assert 'z01 was enabled by hand and the configuration says so now' in caplog.text
        assert 's01 was disabled by hand and the configuration says so now' in caplog.text
        back = Pool(hosts(s01=True, z01=False), None, state_file=str(state))
        assert flags(back) == {'s01': True, 'z01': False}

    def test_version_1_file(self, tmp_path):
        """The former file listed every disabled host, the ones the configuration disables too:
        it loads as it is, and only what differs from the configuration stays.  A host enabled
        in the configuration afterwards is no longer held by the old list."""
        state = tmp_path / 'pool.json'
        state.write_text(json.dumps({'removed': [], 'added': [], 'disabled': ['s02', 'z01', 'z02']}))
        pool = Pool(hosts(s01=True, s02=True, z01=False, z02=False), None, state_file=str(state))
        assert flags(pool) == {'s01': True, 's02': False, 'z01': False, 'z02': False}
        file = saved(state)
        assert file['version'] == STATE_VERSION and file['disabled'] == ['s02'] and file['enabled'] == []
        edited = Pool(hosts(s01=True, s02=True, z01=True, z02=False), None, state_file=str(state))
        assert flags(edited) == {'s01': True, 's02': False, 'z01': True, 'z02': False}

    def test_disabled_wins_and_hosts_gone_are_forgotten(self, tmp_path, caplog):
        state = tmp_path / 'pool.json'
        state.write_text(json.dumps({'version': STATE_VERSION, 'removed': ['gone'], 'added': [],
                                     'enabled': ['z01', 'z02', 'left'], 'disabled': ['z02', 's01'],
                                     'drain': {'left': 5.0}, 'clocks': {'left': {'woken_at': time.time()}}}))
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            pool = Pool(hosts(s01=True, z01=False, z02=False), None, state_file=str(state))
        assert flags(pool) == {'s01': False, 'z01': True, 'z02': False}
        assert 'left (enabled by hand) is not in the pool any more' in caplog.text
        file = saved(state)
        assert file['enabled'] == ['z01'] and file['disabled'] == ['s01'] and file['removed'] == []
        assert file['drain'] == {} and file['clocks'] == {}

    def test_removed_and_added_hosts(self, tmp_path, caplog):
        state = tmp_path / 'pool.json'
        config = dict(s01=True, z01=False)
        pool = Pool(hosts(**config), None, state_file=str(state))
        pool.remove_host('z01')
        pool.add_host(HostConfig('b02', 'http://b02', TOKEN, 2))
        pool.set_enabled('b02', False)
        file = saved(state)
        assert file['removed'] == ['z01'] and [h['name'] for h in file['added']] == ['b02']
        assert file['disabled'] == ['b02'] and file['enabled'] == []
        again = Pool(hosts(**config), None, state_file=str(state))
        assert flags(again) == {'s01': True, 'b02': False} and again.runtime['b02'].source == 'added'
        assert saved(state) == file
        # `enable` of a host removed by hand brings it back enabled, whatever the configuration says
        again.set_enabled('z01', True)
        assert again.runtime['z01'].enabled is True and again.runtime['z01'].source == 'config'
        assert saved(state)['removed'] == [] and saved(state)['enabled'] == ['z01']
        assert flags(Pool(hosts(**config), None, state_file=str(state))) == {'s01': True, 'z01': True, 'b02': False}
        # the added host is now in the configuration: its entry there is used, the flag set by hand kept
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            moved = Pool(hosts(b02=True, **config), None, state_file=str(state))
        assert moved.runtime['b02'].source == 'config' and moved.hosts['b02'].max_projects == 10
        assert flags(moved)['b02'] is False and 'b02, added by hand, is in the configuration now' in caplog.text
        assert saved(state)['added'] == [] and saved(state)['disabled'] == ['b02']

    def test_an_added_host_with_the_token_of_the_examples(self, tmp_path, caplog):
        """The token of the example files is public: an entry of the file that holds it is left
        out when the pool starts, with a line in the log that does not repeat it; the other
        entries are read."""
        state = tmp_path / 'pool.json'
        pool = Pool(hosts(s01=True), None, state_file=str(state))
        pool.add_host(HostConfig('b02', 'http://b02', TOKEN, 2))
        pool.add_host(HostConfig('c03', 'http://c03', TOKEN, 2))
        file = saved(state)
        assert [h['name'] for h in file['added']] == ['b02', 'c03']
        file['added'][0]['token'] = 'change-me-to-a-long-random-string'
        state.write_text(json.dumps(file))
        with caplog.at_level(logging.ERROR, logger='sreweb.portal'):
            again = Pool(hosts(s01=True), None, state_file=str(state))
        assert sorted(again.hosts) == ['c03', 's01'] and again.runtime['c03'].source == 'added'
        assert f"{state}: added host: the token of the host b02 is the value of the example file" in caplog.text
        assert 'change-me' not in caplog.text

    @pytest.mark.parametrize('content, readable', [
        ('{"removed": [[1]], "added": "x", "enabled": [5, ["a"], null], "disabled": "s01", "drain": 3, '
         '"priority": [1, 2], "clocks": ["x"]}', True),
        ('[1, 2]', False), ('not json', False), ('', False)])
    def test_odd_files_never_break_the_start(self, tmp_path, content, readable):
        """Whatever a hand edit left in the file, the pool starts from the configuration; a file
        that is not a state at all is kept under another name, not written over."""
        state = tmp_path / 'pool.json'
        state.write_text(content)
        pool = Pool(hosts(s01=True, z01=False), None, state_file=str(state))
        assert flags(pool) == {'s01': True, 'z01': False} and pool.state_error == ''
        kept = tmp_path / ('pool.json' + UNREADABLE_SUFFIX)
        assert kept.exists() is not readable and state.exists() is readable
        pool.set_enabled('z01', True)
        assert saved(state)['enabled'] == ['z01']
        if not readable:
            assert kept.read_text() == content

    @pytest.mark.skipif(os.geteuid() == 0, reason="root reads any file")
    def test_file_of_another_user_is_not_written_over(self, tmp_path, caplog):
        """The file edited as root came back unreadable for the portal: its content is kept
        (the portal stopping would otherwise write the state of the configuration over it)."""
        state = tmp_path / 'pool.json'
        state.write_text(json.dumps({'version': STATE_VERSION, 'enabled': ['z01']}))
        state.chmod(0)
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            pool = Pool(hosts(s01=True, z01=False), None, state_file=str(state))
        assert flags(pool) == {'s01': True, 'z01': False}
        assert 'cannot read' in caplog.text and 'is kept as' in caplog.text
        pool.save_state()                                         # what the portal does when it stops
        kept = tmp_path / ('pool.json' + UNREADABLE_SUFFIX)
        kept.chmod(0o600)
        assert json.loads(kept.read_text())['enabled'] == ['z01'] and saved(state)['enabled'] == []


class TestPriority:
    def test_set_by_hand_is_kept(self, tmp_path):
        state = tmp_path / 'pool.json'
        config = dict(s01=0, s02='1:0', z01='0:3')
        pool = Pool(ranked(**config), None, state_file=str(state))
        assert priorities(pool) == {'s01': '0:0', 's02': '1:0', 'z01': '0:3'} and not state.exists()
        pool.set_priority('s02', M.prio('2:-2'))
        pool.set_priority('z01', M.prio('0:0'))
        file = saved(state)
        # not s01: the configuration's; both values as they are written
        assert file['priority'] == {'s02': {'value': '2:-2', 'configured': '1:0'},
                                    'z01': {'value': '0:0', 'configured': '0:3'}}
        assert file['version'] == STATE_VERSION and file['enabled'] == [] and file['disabled'] == []
        again = Pool(ranked(**config), None, state_file=str(state))
        assert priorities(again) == {'s01': '0:0', 's02': '2:-2', 'z01': '0:0'}
        assert again.runtime['s02'].priority == (2, -2)
        assert {row['name']: row['priority'] for row in again.summary()} == priorities(again)
        assert saved(state) == file                       # nothing to normalise: not written again
        again.set_priority('s02', M.prio('1:0'))          # back to what the configuration says: no entry
        assert saved(state)['priority'] == {'z01': by_hand('0:0', '0:3')}
        assert priorities(Pool(ranked(**config), None, state_file=str(state))) == {'s01': '0:0', 's02': '1:0',
                                                                                  'z01': '0:0'}

    def test_an_edit_of_the_configuration_wins(self, tmp_path, caplog):
        """A priority set by hand holds while the configuration gives the host the priority it
        had then: once it gives another one (the group, the order or both), or the one set by
        hand, the entry is gone."""
        state = tmp_path / 'pool.json'
        pool = Pool(ranked(s01=0, s02=0, z01='0:3', z02='1:0'), None, state_file=str(state))
        for name, value in (('s01', '0:5'), ('s02', '2:5'), ('z01', '0:1'), ('z02', '1:4')):
            pool.set_priority(name, M.prio(value))
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            edited = Pool(ranked(s01='0:2', s02='2:5', z01='0:3', z02='3:0'), None, state_file=str(state))
        # s01: another priority in the configuration, followed; s02: the configuration says 2:5 too;
        # z01: untouched; z02: another group in the configuration, followed
        assert priorities(edited) == {'s01': '0:2', 's02': '2:5', 'z01': '0:1', 'z02': '3:0'}
        assert saved(state)['priority'] == {'z01': by_hand('0:1', '0:3')}
        assert 'the priority of s01 was set by hand to 0:5 over 0:0 and the configuration says 0:2 now' in caplog.text
        assert 'the priority of z02 was set by hand to 1:4 over 1:0 and the configuration says 3:0 now' in caplog.text
        assert '1 priorities set by hand' in caplog.text
        # the configuration back to what it was: the entries dropped do not come back
        back = Pool(ranked(s01=0, s02=0, z01='0:3', z02='1:0'), None, state_file=str(state))
        assert priorities(back) == {'s01': '0:0', 's02': '0:0', 'z01': '0:1', 'z02': '1:0'}

    def test_added_removed_and_gone_hosts(self, tmp_path, caplog):
        state = tmp_path / 'pool.json'
        config = dict(s01=0, z01=0)
        pool = Pool(ranked(**config), None, state_file=str(state))
        pool.add_host(HostConfig('b02', 'http://b02', TOKEN, 2, priority=M.prio('1:4')))
        assert priorities(pool)['b02'] == '1:4'           # the one it was added with
        pool.set_priority('b02', M.prio('1:9'))
        pool.set_priority('z01', M.prio('0:6'))
        file = saved(state)
        assert file['added'][0]['priority'] == '1:4'      # an entry of [[hosts]], as the configuration writes it
        assert file['priority'] == {'b02': by_hand('1:9', '1:4'), 'z01': by_hand('0:6', 0)}
        again = Pool(ranked(**config), None, state_file=str(state))
        assert priorities(again) == {'s01': '0:0', 'z01': '0:6', 'b02': '1:9'} and saved(state) == file
        assert again.hosts['b02'].priority == (1, 4)
        # a host removed by hand loses what was set on it: `enable` brings it back as the configuration has it
        again.remove_host('z01')
        assert saved(state)['priority'] == {'b02': by_hand('1:9', '1:4')}
        again.set_enabled('z01', True)
        assert priorities(again)['z01'] == '0:0'
        # a host that left the configuration is forgotten
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            fewer = Pool(ranked(s01=0, z01=0), None, state_file=str(state))
            fewer.remove_host('b02')
            state.write_text(json.dumps({**saved(state), 'priority': {'b02': by_hand('1:9', '1:4'),
                                                                      's01': by_hand('2:3', 0)}}))
            last = Pool(ranked(s01=0, z01=0), None, state_file=str(state))
        assert priorities(last) == {'s01': '2:3', 'z01': '0:0'}
        assert 'b02 (priority set by hand) is not in the pool any more' in caplog.text
        assert saved(state)['priority'] == {'s01': by_hand('2:3', 0)}

    def test_hand_written_and_odd_values(self, tmp_path, caplog):
        """A plain value written by hand holds (and is written back in full); a value that is
        no priority is told and skipped, as an entry whose configured value cannot be read;
        the others are read."""
        state = tmp_path / 'pool.json'
        state.write_text(json.dumps({'version': STATE_VERSION, 'priority': {
            's01': '2:7', 's02': 'first', 's03': True, 's04': '0:10000', 's05': {'value': 1.5, 'configured': '0:0'},
            's06': {'configured': '0:0'}, 's07': None, 's08': [1], 's09': {'value': '-1:-4', 'configured': '0:0'},
            's10': {'value': '0:2'}, 's11': {'value': '1:1', 'configured': 'what'}, 's12': '3'}}))
        names = [f's{i:02d}' for i in range(1, 13)]
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            pool = Pool(ranked(**{name: 0 for name in names}), None, state_file=str(state))
        assert pool.state_error == ''
        assert priorities(pool) == {**{name: '0:0' for name in names}, 's01': '2:7', 's09': '-1:-4', 's10': '0:2'}
        for name in names[1:8] + ['s12']:
            assert f'the priority of {name} must be "group:order", two integers from -9999 to 9999' in caplog.text, name
        assert 'the configured priority of s11 must be "group:order"' in caplog.text
        assert saved(state)['priority'] == {'s01': by_hand('2:7', 0), 's09': by_hand('-1:-4', 0),
                                            's10': by_hand('0:2', 0)}

    def test_a_file_of_before_the_groups(self, tmp_path):
        """A file written when a priority was one integer: each one is that order in group 0,
        holding over the configuration it was set over as before, a host added then comes
        back, and the file is written again once, in the new form."""
        state = tmp_path / 'pool.json'
        added = {'name': 'b02', 'url': 'http://b02', 'token': TOKEN, 'max_projects': 2, 'mac': '', 'wake_command': '',
                 'power': False, 'enabled': True, 'instructors_only': False, 'priority': 4}
        state.write_text(json.dumps({
            'version': STATE_VERSION, 'saved_at': 1.0, 'removed': [], 'added': [added], 'enabled': [], 'disabled': [],
            'drain': {}, 'clocks': {},
            'priority': {'s01': {'value': -3, 'configured': 2}, 's02': {'value': 5, 'configured': 0},
                         'z01': {'value': 1, 'configured': 7}, 'z02': 6}}))
        # the configuration of then, integers too; the one of z01 was edited since (7 then, 3 now)
        config = dict(s01=2, s02=0, z01=3, z02=0)
        pool = Pool(ranked(**config), None, state_file=str(state))
        assert priorities(pool) == {'s01': '0:-3', 's02': '0:5', 'z01': '0:3', 'z02': '0:6', 'b02': '0:4'}
        file = saved(state)
        assert file['priority'] == {'s01': by_hand('0:-3', '0:2'), 's02': by_hand('0:5', '0:0'),
                                    'z02': by_hand('0:6', '0:0')}
        assert file['added'][0]['priority'] == '0:4' and file['saved_at'] > 1.0
        again = Pool(ranked(**config), None, state_file=str(state))
        assert priorities(again) == priorities(pool) and saved(state) == file      # nothing more to normalise

    def test_a_file_written_before_the_priorities(self, tmp_path):
        """A version 2 file without the key (an older portal wrote it) is read as it is; the
        key is there afterwards."""
        state = tmp_path / 'pool.json'
        state.write_text(json.dumps({'version': STATE_VERSION, 'saved_at': 1.0, 'removed': [], 'added': [],
                                     'enabled': ['z01'], 'disabled': [], 'drain': {}, 'clocks': {}}))
        pool = Pool(hosts(s01=True, z01=False), None, state_file=str(state))
        assert flags(pool) == {'s01': True, 'z01': True} and priorities(pool) == {'s01': '0:0', 'z01': '0:0'}
        assert saved(state)['priority'] == {} and saved(state)['enabled'] == ['z01']

    def test_no_state_file(self):
        pool = Pool(ranked(s01=0, z01=2), None)
        pool.set_priority('s01', M.prio('1:3'))
        assert priorities(pool) == {'s01': '1:3', 'z01': '0:2'} and pool.state_error == ''


def shared(**capacity) -> list:
    """``shared(s01=100, z01=50)``: the ``[[hosts]]`` of a configuration, with their
    ``total_usable_capacity``."""
    return [HostConfig(name, f'http://{name}', TOKEN, 10, total_usable_capacity=value)
            for name, value in capacity.items()]


def shares(pool) -> dict:
    return {name: rt.total_usable_capacity for name, rt in pool.runtime.items()}


def share_by_hand(value, configured) -> dict:
    """An entry of the ``total_usable_capacity`` table of the file: the percentage set by hand
    and the one of the configuration it was set over."""
    return {'value': value, 'configured': configured}


class TestUsableCapacity:
    """``total_usable_capacity`` set by hand (``sre-web-tool usable-capacity``): kept as a
    priority is, with the value of the configuration it was set over."""

    def test_set_by_hand_is_kept(self, tmp_path):
        state = tmp_path / 'pool.json'
        config = dict(s01=100, s02=80, z01=50)
        pool = Pool(shared(**config), None, state_file=str(state))
        assert shares(pool) == config and not state.exists()
        pool.set_total_usable_capacity('s02', 60)
        pool.set_total_usable_capacity('z01', 100)
        file = saved(state)
        # not s01: the configuration's
        assert file['total_usable_capacity'] == {'s02': share_by_hand(60, 80), 'z01': share_by_hand(100, 50)}
        assert file['version'] == STATE_VERSION and file['priority'] == {}
        again = Pool(shared(**config), None, state_file=str(state))
        assert shares(again) == {'s01': 100, 's02': 60, 'z01': 100}
        assert {row['name']: row['total_usable_capacity'] for row in again.summary()} == shares(again)
        assert saved(state) == file                       # nothing to normalise: not written again
        again.set_total_usable_capacity('s02', 80)        # back to what the configuration says: no entry
        assert saved(state)['total_usable_capacity'] == {'z01': share_by_hand(100, 50)}
        assert shares(Pool(shared(**config), None, state_file=str(state))) == {'s01': 100, 's02': 80, 'z01': 100}
        with pytest.raises(PoolError) as e:
            again.set_total_usable_capacity('nope', 50)
        assert e.value.status == 404

    def test_an_edit_of_the_configuration_wins(self, tmp_path, caplog):
        """A share set by hand holds while the configuration gives the host the share it had
        then: once it gives another one, or the one set by hand, the entry is gone."""
        state = tmp_path / 'pool.json'
        pool = Pool(shared(s01=100, s02=100, z01=50), None, state_file=str(state))
        for name, value in (('s01', 70), ('s02', 40), ('z01', 20)):
            pool.set_total_usable_capacity(name, value)
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            edited = Pool(shared(s01=90, s02=40, z01=50), None, state_file=str(state))
        # s01: another share in the configuration, followed; s02: the configuration says 40 too; z01: untouched
        assert shares(edited) == {'s01': 90, 's02': 40, 'z01': 20}
        assert saved(state)['total_usable_capacity'] == {'z01': share_by_hand(20, 50)}
        assert ('the usable capacity of s01 was set by hand to 70 over 100 and the configuration says 90 now'
                in caplog.text)
        assert '1 usable capacities set by hand' in caplog.text
        # the configuration back to what it was: the entries dropped do not come back
        back = Pool(shared(s01=100, s02=100, z01=50), None, state_file=str(state))
        assert shares(back) == {'s01': 100, 's02': 100, 'z01': 20}

    def test_added_and_gone_hosts(self, tmp_path, caplog):
        state = tmp_path / 'pool.json'
        pool = Pool(shared(s01=100), None, state_file=str(state))
        pool.add_host(HostConfig('b02', 'http://b02', TOKEN, 2, total_usable_capacity=30))
        assert shares(pool)['b02'] == 30                  # the one it was added with
        pool.set_total_usable_capacity('b02', 45)
        file = saved(state)
        assert file['added'][0]['total_usable_capacity'] == 30    # an entry of [[hosts]]
        assert file['total_usable_capacity'] == {'b02': share_by_hand(45, 30)}
        again = Pool(shared(s01=100), None, state_file=str(state))
        assert shares(again) == {'s01': 100, 'b02': 45} and saved(state) == file
        assert again.hosts['b02'].total_usable_capacity == 30
        # a host that left the pool is forgotten
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            again.remove_host('b02')
            state.write_text(json.dumps({**saved(state), 'total_usable_capacity': {'b02': share_by_hand(45, 30),
                                                                                   's01': share_by_hand(15, 100)}}))
            last = Pool(shared(s01=100), None, state_file=str(state))
        assert shares(last) == {'s01': 15}
        assert 'b02 (usable capacity set by hand) is not in the pool any more' in caplog.text
        assert saved(state)['total_usable_capacity'] == {'s01': share_by_hand(15, 100)}

    def test_hand_written_and_odd_values(self, tmp_path, caplog):
        """A plain value written by hand holds (and is written back in full); a value that is
        no percentage is told and skipped, as an entry whose configured value cannot be read;
        the others are read."""
        state = tmp_path / 'pool.json'
        state.write_text(json.dumps({'version': STATE_VERSION, 'total_usable_capacity': {
            's01': 35, 's02': 'half', 's03': True, 's04': 101, 's05': {'value': 12.5, 'configured': 100},
            's06': {'configured': 100}, 's07': 0, 's08': {'value': 65, 'configured': 100}, 's09': {'value': 20},
            's10': {'value': 30, 'configured': 'what'}}}))
        names = [f's{i:02d}' for i in range(1, 11)]
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            pool = Pool(shared(**{name: 100 for name in names}), None, state_file=str(state))
        assert pool.state_error == ''
        assert shares(pool) == {**{name: 100 for name in names}, 's01': 35, 's08': 65, 's09': 20}
        for name in names[1:7]:
            assert f'the usable capacity of {name} must be a percentage, an integer from 1 to 100' in caplog.text, name
        assert 'the configured usable capacity of s10 must be a percentage' in caplog.text
        assert saved(state)['total_usable_capacity'] == {'s01': share_by_hand(35, 100), 's08': share_by_hand(65, 100),
                                                         's09': share_by_hand(20, 100)}

    def test_a_file_written_before_the_key(self, tmp_path):
        """A version 2 file without the key (an older portal wrote it), a host added then: read
        as it is, the whole host for everyone; the key is there afterwards."""
        state = tmp_path / 'pool.json'
        added = {'name': 'b02', 'url': 'http://b02', 'token': TOKEN, 'max_projects': 2, 'mac': '', 'wake_command': '',
                 'power': False, 'enabled': True, 'instructors_only': False, 'priority': '0:4'}
        state.write_text(json.dumps({'version': STATE_VERSION, 'saved_at': 1.0, 'removed': [], 'added': [added],
                                     'enabled': [], 'disabled': [], 'drain': {}, 'clocks': {},
                                     'priority': {'s01': by_hand('1:2', 0)}}))
        pool = Pool(shared(s01=100, z01=50), None, state_file=str(state))
        assert shares(pool) == {'s01': 100, 'z01': 50, 'b02': 100} and priorities(pool)['s01'] == '1:2'
        file = saved(state)
        assert file['total_usable_capacity'] == {} and file['added'][0]['total_usable_capacity'] == 100
        assert file['priority'] == {'s01': by_hand('1:2', 0)}

    def test_no_state_file(self):
        pool = Pool(shared(s01=100, z01=50), None)
        pool.set_total_usable_capacity('s01', 10)
        assert shares(pool) == {'s01': 10, 'z01': 50} and pool.state_error == ''


class TestResetSettings:
    """``Pool.reset_settings()``: the priority and the usable capacity of every host back to
    those of the configuration (``sre-web-tool reset-settings``, the button of the Pool page)."""

    @staticmethod
    def configured() -> list:
        return [HostConfig('s01', 'http://s01', TOKEN, 10),
                HostConfig('s02', 'http://s02', TOKEN, 10, priority=M.prio('1:0'), total_usable_capacity=80),
                HostConfig('z01', 'http://z01', TOKEN, 10, enabled=False)]

    def test_both_settings_back(self, tmp_path, caplog):
        state = tmp_path / 'pool.json'
        pool = Pool(self.configured(), None, state_file=str(state))
        assert pool.reset_settings() == [] and not state.exists()     # nothing set by hand: nothing written
        pool.add_host(HostConfig('b02', 'http://b02', TOKEN, 2, priority=M.prio('2:2'), total_usable_capacity=30))
        pool.set_priority('s01', M.prio('0:7'))
        pool.set_total_usable_capacity('s02', 10)
        pool.set_priority('b02', M.prio('0:0'))
        pool.set_total_usable_capacity('b02', 100)
        pool.set_enabled('z01', True)
        pool.set_drain('s01', True)
        assert set(saved(state)['priority']) == {'s01', 'b02'}
        assert set(saved(state)['total_usable_capacity']) == {'s02', 'b02'}
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            assert pool.reset_settings() == ['s01', 's02', 'b02']     # z01 had nothing of the two changed
        assert 'priority and total usable capacity of 3 host(s) back to the configuration: s01, s02, b02' in caplog.text
        # a host of the configuration: its [[hosts]] entry; a host added by hand: the entry it was added with
        assert priorities(pool) == {'s01': '0:0', 's02': '1:0', 'z01': '0:0', 'b02': '2:2'}
        assert shares(pool) == {'s01': 100, 's02': 80, 'z01': 100, 'b02': 30}
        file = saved(state)
        assert file['priority'] == {} and file['total_usable_capacity'] == {}
        # what else was changed by hand is kept: a host enabled, a drain, a host added
        assert file['enabled'] == ['z01'] and list(file['drain']) == ['s01'] and file['added'][0]['name'] == 'b02'
        assert pool.reset_settings() == [] and saved(state) == file   # nothing left: not written again
        again = Pool(self.configured(), None, state_file=str(state))
        assert priorities(again) == priorities(pool) and shares(again) == shares(pool)
        assert flags(again)['z01'] is True and again.runtime['s01'].drain

    def test_no_state_file(self):
        pool = Pool(self.configured(), None)
        pool.set_priority('s02', M.prio('0:0'))
        pool.set_total_usable_capacity('z01', 5)
        assert pool.reset_settings() == ['s02', 'z01'] and pool.state_error == ''
        assert priorities(pool)['s02'] == '1:0' and shares(pool)['z01'] == 100


class TestGroupPriorities:
    """The hosts associated with users and user groups (``Pool.group_priorities``, the *Group
    priority* button of the Pool page) are kept in the state file until they are removed."""

    @staticmethod
    def spec(hosts, logins=(), groups=(), restricted=False) -> dict:
        return parse_group_priority({'logins': list(logins), 'groups': list(groups), 'hosts': list(hosts),
                                     'restricted': restricted})

    def test_kept_across_a_restart(self, tmp_path, caplog):
        state = tmp_path / 'pool.json'
        config = dict(s01=True, s02=True, z01=True)
        pool = Pool(hosts(**config), None, state_file=str(state))
        assert not state.exists() and pool.state_error == ''
        first = pool.add_group_priority(self.spec(['s02', 's01'], logins=['bob'], groups=['info1', 'custom:tp']),
                                        'prof')
        file = saved(state)
        assert file['version'] == STATE_VERSION and oct(state.stat().st_mode & 0o777) == '0o600'
        assert file['group_priority'] == [{
            'id': first.id, 'logins': ['bob'], 'groups': ['custom:tp', 'department:info1'], 'hosts': ['s01', 's02'],
            'restricted': False, 'created_by': 'prof', 'created_at': first.created_at}]
        second = pool.add_group_priority(self.spec(['z01'], groups=['info2'], restricted=True))
        pool.update_group_priority(first.id, self.spec(['s01'], logins=['bob', 'alice']))
        file = saved(state)
        assert [(e['id'], e['hosts'], e['restricted'], e['created_by']) for e in file['group_priority']] == [
            (first.id, ['s01'], False, 'prof'), (second.id, ['z01'], True, '')]
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            again = Pool(hosts(**config), None, state_file=str(state))
        assert '0 usable capacities set by hand, 2 group priorities' in caplog.text
        assert again.group_priorities.to_list() == pool.group_priorities.to_list() == file['group_priority']
        assert saved(state) == file                       # nothing to normalise: not written again
        # the placement of the restarted portal follows them
        for name in config:
            again.status[name] = M.HostStatus(reachable=True, load1=1.0)
        assert again.pick(M.Identity(login='alice'))[0].name == 's01'
        assert again.pick(M.Identity(login='eve'), groups=['department:info2'])[0].name == 'z01'
        assert {again.pick(M.Identity(login='eve'))[0].name for _ in range(4)} == {'s01', 's02'}   # z01 is reserved
        # removed: gone from the file too
        assert again.remove_group_priorities([first.id]) and [e['id'] for e in saved(state)['group_priority']] == [
            second.id]
        again.remove_group_priorities()
        assert saved(state)['group_priority'] == []
        assert Pool(hosts(**config), None, state_file=str(state)).group_priorities.to_list() == []

    def test_a_file_written_before_them(self, tmp_path):
        """A version 2 file without the key (an older portal wrote it) is read as it is; the
        key is there afterwards."""
        state = tmp_path / 'pool.json'
        state.write_text(json.dumps({'version': STATE_VERSION, 'saved_at': 1.0, 'removed': [], 'added': [],
                                     'enabled': ['z01'], 'disabled': [], 'drain': {}, 'clocks': {},
                                     'priority': {}, 'total_usable_capacity': {}}))
        pool = Pool(hosts(s01=True, z01=False), None, state_file=str(state))
        assert flags(pool) == {'s01': True, 'z01': True} and len(pool.group_priorities) == 0
        assert saved(state)['group_priority'] == [] and saved(state)['enabled'] == ['z01']

    def test_entries_written_by_hand(self, tmp_path, caplog):
        """An entry that is no association is told and dropped; one written loosely (a bare
        department name, lists in any order, no author) is kept and written back in one form."""
        state = tmp_path / 'pool.json'
        state.write_text(json.dumps({'version': STATE_VERSION, 'group_priority': [
            {'id': 'abcdef01', 'logins': ['zoe', 'bob'], 'groups': ['info1'], 'hosts': ['z01', 's01']},
            {'id': 'nope', 'logins': ['bob'], 'hosts': ['s01']},
            {'id': 'abcdef02', 'logins': [], 'groups': [], 'hosts': ['s01']},
            'text']}))
        with caplog.at_level(logging.ERROR, logger='sreweb.portal'):
            pool = Pool(hosts(s01=True, z01=True), None, state_file=str(state))
        assert f"{state}: group priorities: entry 2 is ignored: invalid id 'nope'" in caplog.text
        assert 'entry 3 is ignored: at least one user or one user group is needed' in caplog.text
        assert 'entry 4 is ignored: a JSON object is expected' in caplog.text
        kept = [{'id': 'abcdef01', 'logins': ['bob', 'zoe'], 'groups': ['department:info1'], 'hosts': ['s01', 'z01'],
                 'restricted': False, 'created_by': '', 'created_at': 0.0}]
        assert pool.group_priorities.to_list() == kept and saved(state)['group_priority'] == kept
        # anything but a list: no association, and a list in the file afterwards
        state.write_text(json.dumps({'version': STATE_VERSION, 'group_priority': {'abcdef01': {}}}))
        assert len(Pool(hosts(s01=True), None, state_file=str(state)).group_priorities) == 0
        assert saved(state)['group_priority'] == []

    def test_a_host_gone_stays_named(self, tmp_path):
        """Removed by hand or taken out of the configuration, a host stays in its associations:
        it is theirs again when it comes back."""
        state = tmp_path / 'pool.json'
        pool = Pool(hosts(s01=True, s02=True, z01=True), None, state_file=str(state))
        entry = pool.add_group_priority(self.spec(['s02', 'z01'], groups=['info1'], restricted=True))
        pool.remove_host('z01')
        assert saved(state)['group_priority'][0]['hosts'] == ['s02', 'z01']
        again = Pool(hosts(s01=True, z01=True), None, state_file=str(state))      # s02 left the configuration
        assert again.group_priorities.get(entry.id).hosts == ('s02', 'z01') and 'z01' not in again.hosts
        assert saved(state)['group_priority'][0]['hosts'] == ['s02', 'z01']
        back = Pool(hosts(s01=True, s02=True, z01=True), None, state_file=str(state))
        back.set_enabled('z01', True)
        assert {row['name']: row['group_restricted'] for row in back.summary()} == {
            's01': False, 's02': True, 'z01': True}

    def test_the_reset_of_the_settings_leaves_them(self, tmp_path):
        state = tmp_path / 'pool.json'
        pool = Pool(ranked(s01=0, z01=2), None, state_file=str(state))
        entry = pool.add_group_priority(self.spec(['z01'], logins=['bob']))
        pool.set_priority('s01', M.prio('1:3'))
        assert pool.reset_settings() == ['s01']
        assert [e['id'] for e in saved(state)['group_priority']] == [entry.id] and saved(state)['priority'] == {}
        assert len(pool.group_priorities) == 1

    def test_no_state_file(self):
        pool = Pool(hosts(s01=True, z01=True), None)
        entry = pool.add_group_priority(self.spec(['z01'], logins=['bob']))
        assert pool.remove_group_priorities([entry.id]) == [entry] and pool.state_error == ''

    def test_a_file_that_cannot_be_written(self, tmp_path):
        """As for every change made by hand: the association counts, and the pool says it
        would be lost at the next restart."""
        directory = tmp_path / 'state'
        directory.mkdir()
        pool = Pool(hosts(s01=True, z01=True), None, state_file=str(directory / 'pool.json'))
        directory.chmod(0o500)
        try:
            if os.access(directory, os.W_OK):
                pytest.skip('the directory stays writable (root)')
            pool.add_group_priority(self.spec(['z01'], logins=['bob']))
            assert len(pool.group_priorities) == 1 and pool.state_error
        finally:
            directory.chmod(0o700)


class TestDrain:
    def test_kept_cancelled_and_over(self, tmp_path):
        state = tmp_path / 'pool.json'
        config = dict(s01=True, s02=True)
        session = M.FakeSession()
        session.answers = {'http://s01': up(projects=1, uptime=100000), 'http://s02': up()}
        pool = Pool(hosts(**config), session, state_file=str(state))

        async def go():
            await pool.refresh()
            before = time.time()
            pool.set_drain('s01')
            asked_at = saved(state)['drain']['s01']
            assert before - 1 <= asked_at <= time.time() + 1       # rounded to the millisecond
            assert pool.state_of('s01') == STATE_DRAINING
            pool.set_drain('s01')                                  # again: nothing changes
            assert saved(state)['drain'] == {'s01': asked_at}
            # a new portal: still draining, no project placed there
            again = Pool(hosts(**config), session, state_file=str(state))
            await again.refresh()
            assert again.state_of('s01') == STATE_DRAINING and again.runtime['s01'].drain_at == asked_at
            assert again.pick()[0].name == 's02'
            # the host goes down then comes back: the drain is over, in the file too
            session.answers['http://s01'] = None
            await again.refresh()
            assert again.runtime['s01'].drain is True and saved(state)['drain'] == {'s01': asked_at}
            session.answers['http://s01'] = up()
            await again.refresh()
            assert again.state_of('s01') == STATE_UP and saved(state)['drain'] == {}
            # `enable` cancels a drain
            again.set_drain('s02')
            assert list(saved(state)['drain']) == ['s02']
            again.set_enabled('s02', True)
            assert saved(state)['drain'] == {} and again.runtime['s02'].drain_at == 0.0
        run(go())

    def test_a_local_drain_is_not_in_the_file(self, tmp_path):
        """The drain a host asks for itself (`sre set-drain` there) lives on the host: its agent
        says it again to a portal that restarts, and the state file knows nothing of it."""
        state = tmp_path / 'pool.json'
        session = M.FakeSession()
        session.answers = {'http://s01': up(projects=1, local_drain=M.asking(True)), 'http://s02': up()}
        pool = Pool(hosts(s01=True, s02=True), session, state_file=str(state))

        async def go():
            await pool.refresh()
            assert pool.state_of('s01') == STATE_DRAINING
            pool.save_state()
            assert saved(state)['drain'] == {} and 'local_drain' not in json.dumps(saved(state))
            # `enable` in the pool cancels the drain of the portal alone (the route asks the agent)
            pool.set_drain('s01')
            pool.set_enabled('s01', True)
            assert saved(state)['drain'] == {} and pool.state_of('s01') == STATE_DRAINING
            again = Pool(hosts(s01=True, s02=True), session, state_file=str(state))
            await again.refresh()
            assert again.state_of('s01') == STATE_DRAINING and again.pick()[0].name == 's02'
        run(go())

    @pytest.mark.parametrize('asked_ago, uptime, kept', [
        (3600, 100, False),        # booted 100 s ago, the drain is one hour old: it went down and came back
        (3600, 7200, True),        # up since before the drain
        (3600, None, True),        # an agent without uptime: nothing known, kept
        (None, 100, True),         # a drain written by hand in the file, without its time
    ])
    def test_host_rebooted_while_the_portal_was_stopped(self, tmp_path, caplog, asked_ago, uptime, kept):
        """A drain read from the state file is over when its host booted after it was asked:
        without the test, the host would be powered off again as soon as it is empty."""
        state = tmp_path / 'pool.json'
        drain = ['s01'] if asked_ago is None else {'s01': time.time() - asked_ago}
        state.write_text(json.dumps({'version': STATE_VERSION, 'drain': drain}))
        session = M.FakeSession()
        session.answers = {'http://s01': up(uptime=uptime)}
        pool = Pool(hosts(s01=True), session, state_file=str(state))
        assert pool.runtime['s01'].drain is True

        async def go():
            with caplog.at_level(logging.INFO, logger='sreweb.portal'):
                await pool.refresh()
            assert pool.runtime['s01'].drain is kept
            assert pool.state_of('s01') == (STATE_DRAINING if kept else STATE_UP)
            assert ('booted since its drain was asked' in caplog.text) is not kept
            assert list(saved(state)['drain']) == (['s01'] if kept else [])
        run(go())

    def test_power_off_sent_then_the_portal_restarts(self, tmp_path):
        """The power off of a host is in the file at once: a portal restarted while the host
        goes down places nothing there, and sees the drain end when the host is gone."""
        state = tmp_path / 'pool.json'
        config = [HostConfig('s01', 'http://s01', TOKEN, 10, power=True), HostConfig('s02', 'http://s02', TOKEN, 10)]
        session = M.FakeSession()
        session.answers = {'http://s01': up(uptime=100000), 'http://s02': up(projects=3)}
        cfg = PoolConfig(spare_projects=0, min_hosts_up=0, active_hours='')
        pool = Pool(config, session, state_file=str(state), wake_timeout=100.0)

        async def go():
            await pool.refresh()
            await PoolManager(pool, cfg, wol=lambda mac, broadcast: None).power_off('s01')
            file = saved(state)
            assert list(file['drain']) == ['s01'] and set(file['clocks']['s01']) == {'power_off_sent', 'next_wake_at'}
            again = Pool(config, session, state_file=str(state), wake_timeout=100.0)
            mgr = PoolManager(again, cfg, wol=lambda mac, broadcast: None)
            await again.refresh()
            rt = again.runtime['s01']
            assert again.state_of('s01') == STATE_DRAINING and rt.power_off_sent is not None
            assert rt.next_wake_at > time.monotonic() + 500         # the hold after a power off
            assert again.pick()[0].name == 's02'                    # the least loaded host is going down
            await mgr.tick()
            assert session.posts == ['http://s01/v1/power/off']     # not sent a second time
            session.answers['http://s01'] = None
            await again.refresh()
            assert again.state_of('s01') == STATE_OFF and rt.drain is False and rt.power_off_sent is None
            assert saved(state)['drain'] == {} and set(saved(state)['clocks']['s01']) == {'next_wake_at'}
        run(go())


class TestClocks:
    def test_round_trip(self, tmp_path):
        state = tmp_path / 'pool.json'
        config = dict(a=True, b=True, c=True, d=True, e=True)
        pool = Pool(hosts(**config), None, state_file=str(state), wake_timeout=100.0, restart_hold=50.0)
        now = time.monotonic()
        pool.runtime['a'].woken_at = now - 10
        pool.runtime['b'].next_wake_at, pool.runtime['b'].wake_failures = now + 300, 2
        pool.runtime['c'].power_off_sent = now - 5
        pool.runtime['d'].restart_sent = now - 3
        pool.runtime['e'].wake_failures, pool.runtime['e'].next_wake_at = 4, now - 1   # a hold that is over
        pool.runtime['e'].idle_since = now - 1000                                     # never kept
        pool.save_state()
        clocks = saved(state)['clocks']
        assert set(clocks) == {'a', 'b', 'c', 'd'} and clocks['b']['wake_failures'] == 2
        assert abs(clocks['a']['woken_at'] - (time.time() - 10)) < 2
        again = Pool(hosts(**config), None, state_file=str(state), wake_timeout=100.0, restart_hold=50.0)
        now = time.monotonic()
        rt = again.runtime
        assert abs(rt['a'].woken_at - (now - 10)) < 2 and again.state_of('a') == STATE_WAKING
        assert abs(rt['b'].next_wake_at - (now + 300)) < 2 and rt['b'].wake_failures == 2
        assert abs(rt['c'].power_off_sent - (now - 5)) < 2
        assert abs(rt['d'].restart_sent - (now - 3)) < 2
        assert (rt['e'].next_wake_at, rt['e'].wake_failures, rt['e'].idle_since) == (0.0, 0, None)

    def test_stale_clocks_are_dropped(self, tmp_path):
        """The portal may have been stopped for long: a wake or a power off older than the wake
        timeout, a restart older than its hold and a hold that is over mean nothing any more;
        a hold absurdly far (the clock was set back) is capped."""
        state = tmp_path / 'pool.json'
        wall = time.time()
        state.write_text(json.dumps({'version': STATE_VERSION, 'clocks': {
            'a': {'woken_at': wall - 200, 'next_wake_at': wall - 1, 'wake_failures': 3,
                  'power_off_sent': wall - 200, 'restart_sent': wall - 60},
            'b': {'woken_at': wall + 500, 'next_wake_at': wall + 1e7, 'wake_failures': 10 ** 9,
                  'power_off_sent': 'x', 'restart_sent': None},
            'c': 'x', 'gone': {'woken_at': wall}}}))
        pool = Pool(hosts(a=True, b=True, c=True), None, state_file=str(state), wake_timeout=100.0, restart_hold=50.0)
        a, b = pool.runtime['a'], pool.runtime['b']
        assert (a.woken_at, a.next_wake_at, a.wake_failures, a.power_off_sent, a.restart_sent) == (None, 0.0, 0, None, None)
        assert b.woken_at is None and b.power_off_sent is None and b.restart_sent is None
        assert abs(b.next_wake_at - (time.monotonic() + MAX_HOLD)) < 2 and b.wake_failures == MAX_WAKE_FAILURES
        assert pool.state_of('a') == STATE_OFF

    def test_a_wake_is_saved_by_the_next_refresh(self, tmp_path):
        state = tmp_path / 'pool.json'
        config = [HostConfig('a', 'http://a', TOKEN, 10, mac='aa:bb:cc:dd:ee:ff')]
        session = M.FakeSession()
        pool = Pool(config, session, state_file=str(state), wake_timeout=100.0)
        mgr = PoolManager(pool, PoolConfig(spare_projects=0, min_hosts_up=0, active_hours=''),
                          wol=lambda mac, broadcast: None)

        async def go():
            await pool.refresh()
            assert not state.exists()                               # nothing changed: nothing written
            await mgr.wake('a')
            await pool.refresh()
            assert set(saved(state)['clocks']['a']) == {'woken_at'}
            again = Pool(config, session, state_file=str(state), wake_timeout=100.0)
            assert again.state_of('a') == STATE_WAKING              # "a host is starting", not "no host"
            written = state.stat().st_mtime_ns
            await pool.refresh()
            await pool.refresh()
            assert state.stat().st_mtime_ns == written              # written when something changes only
            session.answers['http://a'] = up()                      # up: the wake is over
            await pool.refresh()
            assert saved(state)['clocks'] == {}
        run(go())

    def test_the_preloads_are_not_kept(self, tmp_path):
        """Where the preload of the Docker images of a host is, its agent says at every poll: the
        turn given and the hold after a refusal are neither saved nor a reason to write the file."""
        state = tmp_path / 'pool.json'
        config = hosts(a=True, b=True)
        session = M.FakeSession()
        session.answers = {'http://a': up(preload=M.preloading('pending', 5)),
                           'http://b': up(preload=M.preloading('pending', 3))}
        session.post_answers['http://b/v1/preload/start'] = (409, {'error': 'no preload was asked on this host'})
        pool = Pool(config, session, state_file=str(state))
        mgr = PoolManager(pool, PoolConfig(spare_projects=0, min_hosts_up=0, active_hours='', max_preloads=2),
                          wol=lambda mac, broadcast: None)

        async def go():
            await pool.refresh()
            await mgr.tick()
            assert pool.runtime['a'].preload_granted is not None and pool.runtime['b'].next_preload_at > 0
            await pool.refresh()
            assert not state.exists()                               # nothing to write
            pool.save_state()
            assert 'preload' not in state.read_text()
            again = Pool(config, session, state_file=str(state))
            assert again.runtime['a'].preload_granted is None and again.runtime['b'].next_preload_at == 0.0
        run(go())


class TestNotSaved:
    def test_a_file_that_cannot_be_written_is_told(self, tmp_path, caplog):
        """The directory of the state file cannot be made (a file is in the way: true for root
        too): said at the start, in the status of the pool, and gone once the file is written."""
        blocker = tmp_path / 'state'
        blocker.write_text('')
        state = blocker / 'pool.json'
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            pool = Pool(hosts(s01=True, z01=False), None, state_file=str(state))
        assert pool.state_error and 'pool state NOT saved' in caplog.text
        mgr = PoolManager(pool, PoolConfig(), wol=lambda mac, broadcast: None)
        info = mgr.status()
        assert info['state_file'] == str(state) and info['state_error'] == pool.state_error
        pool.set_enabled('z01', True)                               # applied all the same
        assert pool.runtime['z01'].enabled is True and pool.state_error
        blocker.unlink()
        caplog.clear()
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            pool.set_enabled('s01', False)
        assert pool.state_error == '' and 'pool state saved again' in caplog.text
        assert saved(state)['enabled'] == ['z01'] and saved(state)['disabled'] == ['s01']
        assert mgr.status()['state_error'] == ''

    def test_no_state_file(self):
        pool = Pool(hosts(s01=True), None)
        pool.set_enabled('s01', False)
        pool.set_drain('s01')
        assert pool.state_info() == {'state_file': '', 'state_error': ''}
