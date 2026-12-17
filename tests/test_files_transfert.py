"""Tests of `SRE.files_transfert`: the owner of a file a state writes, and the files of a state
pushed to every machine at once.  No engine: the machines are stand-ins that read the archive
they are given."""
import io
import tarfile
import threading
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from SRE import params
from SRE.files_transfert import copy_state_files, deploy_exetests, put_file_in_container
from SRE.lib_sre import _FileOp

EXETESTS = params.exetests_machines_path.lstrip('/')
WAIT = 5            # seconds a stand-in waits for the others before it gives up
ROOT = (0, 0, 'root', 'root')


def _file(owner, filename='/etc/app/app.conf'):
    return _FileOp(filename, b'content\n', 0o640, owner, 1700000000.7)


class TestOwnerOfAWrittenFile:
    """`put_archive` unpacks the entry with its numeric ids, 0 and 0: a file of root needs no
    chown, which is one command in the machine less per file."""

    @pytest.mark.parametrize('owner', ['root:root', '0:0', 'root:0', '0:root'])
    def test_no_chown_for_a_file_of_root(self, owner):
        api = MagicMock()
        put_file_in_container(api, _file(owner))
        api.put_archive.assert_called_once()
        api.exec_run.assert_not_called()

    @pytest.mark.parametrize('owner', ['frr:frr', 'www-data:adm', 'root:adm', 'www-data:root', '33:33', '0:4',
                                       # a user alone: chown leaves the group, which is not asked to be 0
                                       'www-data', 'root', '0', 'root:', ':root'])
    def test_chown_for_any_other_owner(self, owner):
        api = MagicMock()
        put_file_in_container(api, _file(owner))
        api.put_archive.assert_called_once()
        api.exec_run.assert_called_once_with(['chown', owner, '/etc/app/app.conf'], workdir='/')

    def test_the_entry_of_the_archive(self):
        seen = []
        api = MagicMock()
        api.put_archive.side_effect = lambda path, data: seen.append((path, data.read()))
        put_file_in_container(api, _file('root:root'))
        (path, archive), = seen
        assert path == '/'
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            (member,) = tar.getmembers()
            assert tar.extractfile(member).read() == b'content\n'
        assert (member.name, member.uid, member.gid, member.mode, member.mtime) == (
            'etc/app/app.conf', 0, 0, 0o640, 1700000000)

    @pytest.mark.parametrize('owner', ['root:root', 'bind:bind'])
    def test_a_file_written_in_place_is_always_given_to_its_owner(self, owner):
        """A file the engine mounts (/etc/hosts) cannot be replaced: its content is written in
        the file that is there, whose owner may be anybody."""
        api = MagicMock()
        api.put_archive.side_effect = RuntimeError('Device or resource busy')
        put_file_in_container(api, _file(owner, '/etc/hosts'))
        (call,) = api.exec_run.call_args_list
        argv = call.args[0]
        assert argv[:2] == ['sh', '-c']
        assert f' && chmod 640 /etc/hosts && chown {owner} /etc/hosts && ' in argv[2]
        assert call.kwargs == {'workdir': '/'}


class Machine:
    """A machine that reads the archive it is given while the archive is still open, then runs
    *during* (what the test wants to happen while this machine is being served)."""

    def __init__(self, during=None):
        self.archives = []      # the names of the entries of each archive, sorted
        self.owners = set()
        self._during = during
        self.api_object = MagicMock()
        self.api_object.put_archive.side_effect = self._put_archive

    def _put_archive(self, path, data):
        assert path == '/'
        with tarfile.open(fileobj=data, mode='r:') as tar:
            members = tar.getmembers()
        self.archives.append(sorted(m.name for m in members))
        self.owners |= {(m.uid, m.gid, m.uname, m.gname) for m in members}
        if self._during is not None:
            self._during()


def _lab(**machines):
    return SimpleNamespace(machines=machines)


def _copy_initial(lab, srelab_dir):
    return copy_state_files(lab=lab, state='initial', srelab_dir=str(srelab_dir))


def _deploy(lab, _srelab_dir):
    return deploy_exetests(lab)


BOTH = pytest.mark.parametrize('push', [_copy_initial, _deploy], ids=['copy_state_files', 'deploy_exetests'])


class TestEveryMachineAtOnce:

    @BOTH
    def test_the_machines_are_served_together(self, push, tmp_path, monkeypatch):
        """Each machine waits until all of them are being served: one after another they would
        never meet."""
        monkeypatch.setattr(params, 'max_docker_concurrency', 16)
        together = threading.Barrier(4, timeout=WAIT)
        machines = {f'm{i}': Machine(during=together.wait) for i in range(4)}
        push(_lab(**machines), tmp_path)
        assert [m.archives for m in machines.values()] == [[[EXETESTS]]] * 4
        assert not together.broken

    @BOTH
    def test_two_at_a_time_when_the_parameter_says_two(self, push, tmp_path, monkeypatch):
        monkeypatch.setattr(params, 'max_docker_concurrency', 2)
        lock, served = threading.Lock(), {'now': 0, 'most': 0}
        pair = threading.Barrier(2, timeout=WAIT)

        def during():
            with lock:
                served['now'] += 1
                served['most'] = max(served['most'], served['now'])
            try:
                pair.wait()     # two machines at once: each pair leaves together
            finally:
                with lock:
                    served['now'] -= 1

        machines = {f'm{i}': Machine(during=during) for i in range(6)}
        push(_lab(**machines), tmp_path)
        assert served['most'] == 2
        assert all(len(m.archives) == 1 for m in machines.values())

    @BOTH
    def test_one_after_another_when_the_parameter_says_one(self, push, tmp_path, monkeypatch):
        monkeypatch.setattr(params, 'max_docker_concurrency', 1)
        lock, served = threading.Lock(), {'now': 0, 'most': 0}

        def during():
            with lock:
                served['now'] += 1
                served['most'] = max(served['most'], served['now'])
            threading.Event().wait(0.02)
            with lock:
                served['now'] -= 1

        machines = {f'm{i}': Machine(during=during) for i in range(4)}
        push(_lab(**machines), tmp_path)
        assert served['most'] == 1
        assert all(len(m.archives) == 1 for m in machines.values())

    def test_the_result_is_in_the_order_of_the_lab(self, tmp_path, monkeypatch):
        """The first machine is the last one served: the result still begins with it."""
        monkeypatch.setattr(params, 'max_docker_concurrency', 16)
        (tmp_path / 'initial' / 'm2').mkdir(parents=True)
        last_was_served = threading.Event()
        order = []

        def first():
            assert last_was_served.wait(WAIT)
            order.append('m1')

        def last():
            order.append('m3')
            last_was_served.set()

        lab = _lab(m1=Machine(during=first), m2=Machine(), m3=Machine(during=last))
        pushed = _copy_initial(lab, tmp_path)
        assert order == ['m3', 'm1']
        assert list(pushed.items()) == [('m1', []), ('m2', [str((tmp_path / 'initial' / 'm2').resolve())]),
                                        ('m3', [])]

    @pytest.mark.parametrize('at_once', [1, 2, 16])
    @BOTH
    def test_an_error_is_raised_once_every_machine_was_served(self, push, at_once, tmp_path, monkeypatch):
        """The first machine fails at once, while others still wait for their turn."""
        monkeypatch.setattr(params, 'max_docker_concurrency', at_once)

        def refuse():
            raise RuntimeError('no such container')

        lab = _lab(m1=Machine(during=refuse), **{f'm{i}': Machine() for i in range(2, 10)})
        with pytest.raises(RuntimeError, match='no such container'):
            push(lab, tmp_path)
        assert [m.archives for m in lab.machines.values()] == [[[EXETESTS]]] * 9

    @BOTH
    def test_the_error_raised_is_the_one_of_the_first_machine_in_the_lab(self, push, tmp_path, monkeypatch):
        """... not the first one in time."""
        monkeypatch.setattr(params, 'max_docker_concurrency', 16)
        later_failed = threading.Event()

        def first():
            assert later_failed.wait(WAIT)
            raise RuntimeError('the first machine')

        def later():
            later_failed.set()
            raise RuntimeError('the last machine')

        with pytest.raises(RuntimeError, match='the first machine'):
            push(_lab(m1=Machine(during=first), m2=Machine(), m3=Machine(during=later)), tmp_path)

    def test_a_lab_without_machines(self, tmp_path):
        assert _copy_initial(_lab(), tmp_path) == {}
        assert deploy_exetests(_lab()) is None

    def test_what_each_machine_is_given(self, tmp_path, monkeypatch):
        """Its own files, those of every machine, and for the initial state the program that
        runs the commands; everything as root's."""
        monkeypatch.setattr(params, 'max_docker_concurrency', 16)
        (tmp_path / 'initial' / 'm1' / 'etc').mkdir(parents=True)
        (tmp_path / 'initial' / 'm1' / 'etc' / 'own').write_text('own')
        (tmp_path / 'initial' / 'all' / 'srv').mkdir(parents=True)
        (tmp_path / 'initial' / 'all' / 'srv' / 'shared').write_text('shared')
        lab = _lab(m1=Machine(), m2=Machine())
        m1_dir, all_dir = (tmp_path / 'initial' / 'm1').resolve(), (tmp_path / 'initial' / 'all').resolve()
        assert _copy_initial(lab, tmp_path) == {'m1': [str(m1_dir), str(all_dir)], 'm2': [str(all_dir)]}
        assert lab.machines['m1'].archives == [sorted(['etc', 'etc/own', 'srv', 'srv/shared', EXETESTS])]
        assert lab.machines['m2'].archives == [sorted(['srv', 'srv/shared', EXETESTS])]
        assert lab.machines['m1'].owners == lab.machines['m2'].owners == {ROOT}

    def test_another_state_serves_only_the_machines_that_have_files(self, tmp_path, monkeypatch):
        monkeypatch.setattr(params, 'max_docker_concurrency', 16)
        (tmp_path / 'final' / 'm2').mkdir(parents=True)
        (tmp_path / 'final' / 'm2' / 'f').write_text('f')
        lab = _lab(m1=Machine(), m2=Machine(), m3=Machine())
        assert copy_state_files(lab=lab, state='final', srelab_dir=str(tmp_path)) == {
            'm2': [str((tmp_path / 'final' / 'm2').resolve())]}
        assert [m.archives for m in lab.machines.values()] == [[], [['f']], []]
