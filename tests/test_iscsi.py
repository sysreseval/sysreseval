"""lib/iscsi_probe.py (the grader's own iSCSI initiator) against a small target of the tests, tests/iscsi_target.py, and lib/iscsi.py on what real
machines printed (tests/mock_data/iscsi/)."""
import dataclasses
import json
import shlex
import socket
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
MOCK = _REPO / 'tests' / 'mock_data' / 'iscsi'
sys.path.insert(0, str(_REPO / 'lib'))
sys.path.insert(0, str(_REPO / 'tests'))

import iscsi  # noqa: E402
import iscsi_probe  # noqa: E402
from iscsi_target import Disk, Server, Target  # noqa: E402
from sysadmin import parse_marked  # noqa: E402

APP, OTHER = 'iqn.2026-01.org.example:app', 'iqn.2026-01.org.example:other'
DOCS = 'iqn.2026-01.org.example:docs'
UUID = '8f0c3b52-6a55-4c0e-9d8b-0f7a5f1f6c11'


def ext4(name=UUID):
    return b'\0' * 1080 + b'\x53\xef' + b'\0' * 46 + uuid.UUID(name).bytes


def ask(server, **job):
    found = iscsi_probe.run({'name': 'x', 'address': '127.0.0.1', 'port': server.port, 'initiator': APP, 'target': DOCS, **job})
    assert server.problems == []
    return found


class TestLogin:
    def test_a_target_open_to_everybody(self):
        with Server([Target(DOCS, {0: Disk()})]) as server:
            found = ask(server)
        assert found['login'] and set(found['luns']) == {'0'} and 'proved' not in found

    @pytest.mark.parametrize('job, status, error', [
        ({'initiator': OTHER}, '0202', 'authorization failure'), ({'target': DOCS + 'x'}, '0203', 'target not found')])
    def test_a_refusal_has_a_status(self, job, status, error):
        with Server([Target(DOCS, {0: Disk()}, acl=[APP])]) as server:
            assert ask(server)['login']
            assert ask(server, **job) == {'login': False, 'status': status, 'error': error}

    def test_nobody_there_is_not_a_refusal(self):
        with socket.create_server(('127.0.0.1', 0)) as free:
            port = free.getsockname()[1]
        found = iscsi_probe.run({'name': 'x', 'address': '127.0.0.1', 'port': port, 'initiator': APP, 'target': DOCS})
        assert found == {'login': False, 'error': 'refused'}

    def test_a_server_that_says_nothing(self, monkeypatch):
        monkeypatch.setattr(iscsi_probe, 'ANSWER_SECONDS', 0.2)
        with socket.create_server(('127.0.0.1', 0)) as silent:
            found = iscsi_probe.run({'name': 'x', 'address': '127.0.0.1', 'port': silent.getsockname()[1], 'initiator': APP, 'target': DOCS})
        assert found == {'login': False, 'error': 'timeout'}

    def test_chap(self):
        with Server([Target(DOCS, {0: Disk()}, acl=[APP], chap=('app', 'a secret of 16 c'))]) as server:
            assert ask(server, chap=['app', 'a secret of 16 c'])['login']
            for job in ({}, {'chap': ['app', 'another password']}, {'chap': ['appli', 'a secret of 16 c']}):
                assert ask(server, **job)['status'] == '0201'

    @pytest.mark.parametrize('mutual, proved', [(['array', 'the other secret'], True), (['array', 'not that one'], False),
                                                (['vault', 'the other secret'], False)])
    def test_the_target_proves_who_it_is(self, mutual, proved):
        with Server([Target(DOCS, {0: Disk()}, chap=('app', 'a secret of 16 c'), mutual=('array', 'the other secret'))]) as server:
            found = ask(server, chap=['app', 'a secret of 16 c'], mutual=mutual)
        assert found['login'] and found['proved'] is proved

    def test_a_target_that_proves_nothing(self):
        with Server([Target(DOCS, {0: Disk()}, chap=('app', 'a secret of 16 c'))]) as server:
            assert ask(server, chap=['app', 'a secret of 16 c'], mutual=['array', 'the other secret'])['proved'] is False

    def test_chap_where_the_target_wants_none(self):
        with Server([Target(DOCS, {0: Disk()})]) as server:
            found = ask(server, chap=['app', 'a secret of 16 c'])
        assert not found['login'] and 'status' not in found and 'does not want CHAP' in found['error']

    def test_a_target_slow_to_leave_the_stage_of_security(self):
        with Server([Target(DOCS, {0: Disk()}, chap=('app', 'a secret of 16 c'))], stay=True) as server:
            assert ask(server, chap=['app', 'a secret of 16 c'])['login']

    def test_each_session_has_an_identifier_of_its_own(self):
        """That of open-iscsi begins with 00 02 3d: the session of the student's machine must not be ended by this one."""
        with Server([Target(DOCS, {0: Disk()})]) as server:
            for _ in range(3):
                ask(server)
            assert len(set(server.isids)) == 3 and all(isid[0] == 0x80 for isid in server.isids)


class TestDiscovery:
    @pytest.mark.parametrize('slow', [0, 10])
    def test_what_an_initiator_is_told(self, slow):
        names = [DOCS, DOCS + '2', DOCS + '3']
        with Server([Target(names[0]), Target(names[1], acl=[OTHER]), Target(names[2], acl=[APP])], slow_text=slow) as server:
            found = ask(server, discover=True)
            assert found == {'login': True, 'targets': {names[0]: [f'127.0.0.1:{server.port}'], names[2]: [f'127.0.0.1:{server.port}']}}

    def test_nothing_to_tell(self):
        with Server([Target(DOCS, acl=[OTHER])]) as server:
            assert ask(server, discover=True) == {'login': True, 'targets': {}}


class TestDisks:
    def disk(self, disk, **server):
        with Server([Target(DOCS, {3: disk})], **server) as server:
            return ask(server)['luns']['3']

    def test_what_is_read_of_a_disk(self):
        found = self.disk(Disk(ext4(), size=64 << 20, serial='5f3c', naa='60014055f3c000000000000000000001', model='orders'))
        assert found == {'model': 'orders', 'serial': '5f3c', 'wwid': '360014055f3c000000000000000000001', 'size': 64 << 20, 'block': 512,
                         'thin': False, 'read_only': False, 'content': 'ext4', 'uuid': UUID, 'keys': [], 'holder': None, 'type': None}

    def test_read_only_and_thin(self):
        found = self.disk(Disk(read_only=True, thin=True))
        assert (found['read_only'], found['thin'], found['content']) == (True, True, 'blank')

    @pytest.mark.parametrize('ways', [{'piece': 700}, {'ping': True}, {'piece': 512, 'ping': True}])
    def test_the_ways_of_a_target(self, ways):
        assert self.disk(Disk(ext4()), **ways)['uuid'] == UUID

    def test_what_the_target_tells_first(self):
        assert self.disk(Disk(ext4(), attention=True))['model'] == 'data'

    def test_a_reservation(self):
        disk = Disk(ext4(), keys=['00000000deadbeef'], holder='00000000deadbeef', kind=5, kept_out=[OTHER])
        with Server([Target(DOCS, {0: disk})]) as server:
            mine, theirs = (ask(server, initiator=name)['luns']['0'] for name in (APP, OTHER))
        assert (mine['holder'], mine['type'], mine['keys']) == ('00000000deadbeef', 5, ['00000000deadbeef'])
        assert theirs == mine

    def test_a_reservation_that_keeps_readers_out(self):
        disk = Disk(ext4(), keys=['0000000000000001'], holder='0000000000000001', kind=3, kept_out=[OTHER])
        with Server([Target(DOCS, {0: disk})]) as server:
            assert ask(server, initiator=OTHER)['luns']['0']['content'] == 'reserved'

    def test_nothing_is_written(self):
        with Server([Target(DOCS, {0: Disk(ext4()), 7: Disk()})]) as server:
            assert set(ask(server)['luns']) == {'0', '7'}
        assert {code for _, code in server.commands} == {0x12, 0xa0, 0x9e, 0x1a, 0x28, 0x5e}

    @pytest.mark.parametrize('data, content', [
        (b'', 'blank'), (b'\0' * 4000 + b'x', 'other'), (b'LUKS\xba\xbe\0\x02' + b'\0' * 160 + UUID.encode(), 'luks'),
        (b'XFSB' + b'\0' * 28 + uuid.UUID(UUID).bytes, 'xfs'), (b'\0' * 512 + b'EFI PART', 'gpt'), (b'\0' * 512 + b'LABELONE', 'lvm')])
    def test_what_a_disk_looks_like(self, data, content):
        found, name = iscsi_probe.look(data.ljust(iscsi_probe.HEAD, b'\0'))
        assert found == content and name == (UUID if content in ('luks', 'xfs') else None)


def test_the_program():
    with Server([Target(DOCS, {0: Disk()}, acl=[APP])]) as server:
        jobs = [{'name': name, 'address': '127.0.0.1', 'port': server.port, 'initiator': name, 'target': DOCS} for name in (APP, OTHER)]
        done = subprocess.run([sys.executable, str(_REPO / 'lib' / 'iscsi_probe.py'), json.dumps(jobs)], capture_output=True, text=True,
                              timeout=60)
    found = json.loads(done.stdout)
    assert done.returncode == 0 and found[APP]['login'] and found[OTHER]['status'] == '0202'
    assert subprocess.run([sys.executable, str(_REPO / 'lib' / 'iscsi_probe.py')], capture_output=True).returncode == 2


# ---------------------------------------------------------------------------
# lib/iscsi.py
# ---------------------------------------------------------------------------

NAMES = {'app': 'iqn.2019-05.lan.atlas:app', 'mail': 'iqn.2019-05.lan.atlas:mail'}
PLANS, PRESS = 'iqn.2019-05.lan.atlas:plans', 'iqn.2019-05.lan.atlas:press'
ONE, TWO = (iscsi.Disk(name, f'/dev/san/{name}', str(uuid.UUID(int=number))) for number, name in ((1, 'plans'), (2, 'press')))


class TestNames:
    def test_iqn(self):
        assert iscsi.iqn('atlas.lan', 'plans', '2019-05') == PLANS

    def test_the_number_of_a_disk(self):
        """Read on a client of a real target."""
        assert iscsi.wwid('11112222-3333-4444-8555-666677778888') == '360014051111222233334444855566667'
        assert iscsi.disk_path('11112222-3333-4444-8555-666677778888') == '/dev/disk/by-id/wwn-0x60014051111222233334444855566667'

    @pytest.mark.parametrize('source, stable', [
        ('UUID=1234', True), ('LABEL=plans', True), ('/dev/disk/by-id/wwn-0x6001405', True), ('/dev/mapper/plans', True), ('/dev/sda', False),
        ('/dev/dm-0', False), ('UUID=', False), ('', False)])
    def test_a_name_that_does_not_change(self, source, stable):
        assert iscsi.stable_name(source) is stable


class TestSessionScript:
    def test_the_disks_are_waited_for_by_their_names(self):
        """They come after the login: `udevadm settle` alone may end before their first event."""
        script = iscsi.session_script('iqn.2026-01.lan.san:plans', '192.0.2.10', disks=2)
        login, wait = script.splitlines()[-2:]
        assert login == 'iscsiadm -m node -T iqn.2026-01.lan.san:plans -p 192.0.2.10:3260 --login > /dev/null'
        assert wait.split()[:2] == ['udevadm', 'wait'] and wait.split()[-2:] == [iscsi.by_path('iqn.2026-01.lan.san:plans', '192.0.2.10', lun) for lun in (0, 1)]
        assert iscsi.by_path('iqn.2026-01.lan.san:plans', '192.0.2.10') == '/dev/disk/by-path/ip-192.0.2.10:3260-iscsi-iqn.2026-01.lan.san:plans-lun-0'

    def test_a_record_alone(self):
        script = iscsi.session_script('iqn.2026-01.lan.san:plans', '192.0.2.10', automatic=False, login=False)
        assert '--login' not in script and 'udevadm' not in script and "-n 'node.startup' -v 'manual'" in script


class TestConfig:
    def config(self, *targets):
        return iscsi.Config(iscsi.render_config(targets))

    def test_what_is_written_is_read(self):
        access = {NAMES['app']: iscsi.Access((0, 1), read_only=(1,), chap=('marie', 'one secret'), mutual=('store', 'the other')),
                  NAMES['mail']: iscsi.Access((1,))}
        info = self.config(iscsi.Target(PLANS, (ONE, TWO), ('10.1.0.10', '10.2.0.10'), access)).target(PLANS.upper())
        assert (info.enabled, info.is_open, info.authentication) == (True, False, True)
        assert info.portals == {('10.1.0.10', 3260), ('10.2.0.10', 3260)} and info.devices == {'/dev/san/plans', '/dev/san/press'}
        app = info.acl(NAMES['app'])
        assert dict(app.luns) == {0: iscsi.Lun('/dev/san/plans'), 1: iscsi.Lun('/dev/san/press', read_only=True)}
        assert (app.chap, app.mutual) == (('marie', 'one secret'), ('store', 'the other'))
        assert dict(info.acl(NAMES['mail']).luns) == {1: iscsi.Lun('/dev/san/press')} and info.acl('iqn.x:other') is None

    def test_a_target_open_to_everybody(self):
        info = self.config(iscsi.Target(PLANS, (ONE,), ('10.1.0.10',))).target(PLANS)
        assert info.is_open and not info.authentication and info.acls == ()

    def test_two_disks_of_one_name(self):
        other = iscsi.Disk('plans', '/dev/san/other', TWO.uuid)
        with pytest.raises(ValueError, match='two disks named plans'):
            self.config(iscsi.Target(PLANS, (ONE,), ()), iscsi.Target(PRESS, (other,), ()))
        assert len(self.config(iscsi.Target(PLANS, (ONE,), ()), iscsi.Target(PRESS, (ONE,), ())).disks) == 1

    @pytest.mark.parametrize('change', [
        dict(addresses=('10.1.0.11',)), dict(disks=(TWO,)), dict(access={NAMES['mail']: iscsi.Access()}),
        dict(access={NAMES['app']: iscsi.Access(read_only=(0,))}), dict(access={NAMES['app']: iscsi.Access(chap=('a', 'b'))}),
        dict(disks=(iscsi.Disk('plans', '/dev/san/plans', ONE.uuid, discard=True),))])
    def test_lasting(self, change):
        target = iscsi.Target(PLANS, (ONE,), ('10.1.0.10',), {NAMES['app']: iscsi.Access()})
        given, changed = self.config(target), self.config(dataclasses.replace(target, **change))
        assert iscsi.lasting(given, self.config(target, iscsi.Target(PRESS, (TWO,), ())), PLANS)
        assert not iscsi.lasting(changed, given, PLANS) and not iscsi.lasting(iscsi.Config(''), iscsi.Config(''), PLANS)

    @pytest.mark.parametrize('text', [None, '', 'cat: no such file', '[]', '{"targets": [{"fabric": "iscsi", "wwn": "x", "tpgs": []}]}', '{"targets": 3}'])
    def test_no_configuration(self, text):
        assert iscsi.Config(text).targets == {}

    def test_what_a_server_really_shows(self):
        """`running` and `saved` of the server of an untouched project of the lab, put side by side."""
        outputs = parse_marked((MOCK / 'shelf-running-saved.txt').read_text())
        running, saved = (iscsi.Config(outputs[key][0]) for key in ('running', 'saved'))
        assert len(running.targets) == 4 and all(iscsi.lasting(running, saved, name) for name in running.targets)
        assert all(info.is_open and info.enabled for info in running.targets.values())


class TestProbe:
    FOUND = iscsi.Probe(json.dumps({
        'in': {'login': True, 'proved': True, 'luns': {'0': {'serial': ONE.uuid, 'model': 'plans', 'size': 5}}},
        'acl': {'login': False, 'status': '0202', 'error': 'authorization failure'}, 'closed': {'login': False, 'error': 'closed by the target'},
        'nobody': {'login': False, 'error': 'refused'}, 'silent': {'login': False, 'error': 'timeout'},
        'list': {'login': True, 'targets': {PLANS: ['10.1.0.10:3260']}}}))

    def test_the_three_answers(self):
        assert [name for name in ('in', 'acl', 'closed', 'nobody', 'silent', 'missing') if self.FOUND.login(name)] == ['in']
        assert [name for name in ('in', 'acl', 'closed', 'nobody', 'silent', 'missing') if self.FOUND.refused(name)] == ['acl', 'closed']
        assert [name for name in ('in', 'acl', 'closed', 'nobody', 'silent', 'missing') if self.FOUND.absent(name)] == ['nobody']

    def test_the_disks(self):
        assert self.FOUND.disk('in', ONE.uuid.upper())['size'] == 5 and self.FOUND.disk('in', model='plans')['size'] == 5
        assert self.FOUND.disk('in', TWO.uuid) == self.FOUND.disk('in') == self.FOUND.disk('acl', ONE.uuid) == {}
        assert self.FOUND.proved('in') and not self.FOUND.proved('acl')

    def test_the_list(self):
        assert self.FOUND.targets('list') == {PLANS: {'10.1.0.10:3260'}} and self.FOUND.targets('in') == {}

    @pytest.mark.parametrize('text', [None, '', 'Traceback', '[]', '{"in": 3}'])
    def test_no_answer(self, text):
        found = iscsi.Probe(text)
        assert not found.login('in') and not found.refused('in') and found.luns('in') == {} == found.targets('in')

    def test_the_command_is_what_the_program_takes(self):
        jobs = [iscsi.job('a', '10.1.0.10', NAMES['app'], PLANS, ('marie', "it's"), ('store', 'x')), iscsi.job('b', '10.1.0.10', NAMES['app'])]
        words = shlex.split(iscsi.probe_cmd(jobs))
        assert words[0] == iscsi.PROBE_PATH and json.loads(words[1]) == jobs
        assert jobs[1] == {'name': 'b', 'address': '10.1.0.10', 'initiator': NAMES['app'], 'discover': True}


def client(name):
    """An initiator of a project of the lab, from what its machine printed."""
    return iscsi.Initiator({key: text for key, (text, _) in parse_marked((MOCK / f'{name}.txt').read_text()).items()})


class TestInitiator:
    def test_nothing(self):
        found = iscsi.Initiator({})
        assert (found.name, found.sessions, found.nodes, found.blocks, found.maps) == ('', [], [], {}, [])
        assert not found.logs_in_at_boot and found.mounted('/srv/x') is None and not found.stands_on('/srv/x', ONE.uuid) and not found.in_fstab('/srv/x')

    @pytest.mark.parametrize('line, good', [
        ('UUID=1 /srv/x ext4 _netdev 0 2', True), ('UUID=1 /srv/x/ ext4 defaults,_netdev', True), ('UUID=1 /srv/x ext4 defaults 0 2', False),
        ('/dev/sda /srv/x ext4 _netdev 0 2', False), ('UUID=1 /srv/x ext4 _netdev,noauto 0 2', False), ('#UUID=1 /srv/x ext4 _netdev 0 2', False),
        ('UUID=1 /srv/x ext4', False)])
    def test_a_line_of_fstab(self, line, good):
        assert iscsi.Initiator({'fstab': line + '\n'}).in_fstab('/srv/x') is good
