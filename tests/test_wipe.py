"""
`sre wipe` (and `sre del-exam` through it) must remove every project dir and every user public
dir while still root: the containers run as host root and leave root-owned files in shared/
and in the volume dirs that the sre user cannot delete (`wipe` used to drop its privileges
first, die on the first PermissionError and skip the remaining projects).  The privilege
helpers and the forked Kathara wipe are simulated; every removal of the entries of a directory
(`project_files.remove_entries`) records the simulated euid in effect.

The two directories are the sre account's: what they hold is removed by descriptors, and on a
host where root is given up before the code of a lab an engine that needs no root is wiped
without it (`TestWhereRootIsGivenUpBeforeALab`).
"""
from pathlib import Path
from unittest.mock import MagicMock

import docker.errors
import pytest

from SRE import params, project_files
from SRE import wipe as wipe_mod
from SRE.engine import kathara_engine

SRE_UID = 1100

class _FakeProcess:
    """Stands in for the forked Kathara wipe: `alive` simulates a hang, `exitcode` a failure."""
    alive = False
    exitcode = 0

    wiped = []      # the engine each process was started for

    record = staticmethod(lambda name: None)   # told the engine of each process (the fixture's)

    def __init__(self, target=None, args=()):
        self.killed = False
        self.wiped.append(args[0] if args else None)
        self.record(args[0] if args else None)

    def start(self):
        pass

    def join(self, timeout=None):
        pass

    def is_alive(self):
        return self.alive and not self.killed

    def kill(self):
        self.killed = True


@pytest.fixture
def wipe_env(monkeypatch, tmp_path):
    """Initial state: after sre.py's temporary drop (ruid=0, euid=sre_uid).  `events` keeps the
    order of the gain, of the removals (with the euid in effect), of the docker fallback and
    of the drop."""
    base = tmp_path.resolve()
    state = {'uid': 0, 'euid': SRE_UID, 'events': [],
             'projects': base / 'pub' / 'projects', 'home_sre': base / 'home_sre'}
    state['projects'].mkdir(parents=True)
    state['home_sre'].mkdir()

    def fake_gain_privileges():
        if state['uid'] == 0:
            state['euid'] = 0
        state['events'].append(('gain',))

    def fake_drop_perm():
        state['uid'] = state['euid'] = SRE_UID
        state['events'].append(('drop', 'permanent'))

    def fake_drop_temp():
        if state['uid'] == 0:
            state['euid'] = SRE_UID
        state['events'].append(('lower',))

    real_remove_entries = project_files.remove_entries

    def recording_remove_entries(path, errors, keep=frozenset(), base=None):
        if Path(path).exists():
            state['events'].append(('remove', Path(path), state['euid']))
        return real_remove_entries(path, errors, keep=keep, base=base)

    monkeypatch.setattr(wipe_mod, 'gain_privileges', fake_gain_privileges)
    monkeypatch.setattr(wipe_mod, 'drop_privileges_permanently', fake_drop_perm)
    monkeypatch.setattr(wipe_mod, 'drop_privileges_temporarily', fake_drop_temp)
    monkeypatch.setattr(_FakeProcess, 'record',
                        staticmethod(lambda name: state['events'].append(('wipe', name, state['euid']))))
    monkeypatch.setattr(wipe_mod, '_docker_wipe', lambda name=None: state['events'].append(('docker_wipe',)))
    monkeypatch.setattr(_FakeProcess, 'wiped', [])
    monkeypatch.setattr(wipe_mod.multiprocessing, 'Process', _FakeProcess)
    monkeypatch.setattr(project_files, 'remove_entries', recording_remove_entries)
    monkeypatch.setattr(params, 'sre_pub_dir', str(base / 'pub'))
    monkeypatch.setattr(params, 'sre_projects_dir', str(state['projects']))
    monkeypatch.setattr(params, 'sre_user_public_dir', str(state['home_sre']))
    return state


def _populate(state):
    """Two projects (one with a private volume holding `rep_root/volume_f`), a stray file in the
    projects dir, two user public dirs (one with `shared/rep_root/shared_f`) and a symlink in
    /home/sre."""
    rln_a = '20260101000000@@@lab_a@@@em'
    rln_b = '20260101000001@@@lab_b@@@em'
    volume = state['projects'] / rln_a / params.private_dir_name / params.private_mount_dir_name / 'data' / 'rep_root'
    volume.mkdir(parents=True)
    (volume / 'volume_f').write_text('x')
    (state['projects'] / rln_a / params.info_json_name).write_text('{}')
    (state['projects'] / rln_b).mkdir()
    (state['projects'] / rln_b / params.info_json_name).write_text('{}')
    (state['projects'] / 'stray').write_text('')
    shared = state['home_sre'] / 'lab_a' / params.shared_dir_name / 'rep_root'
    shared.mkdir(parents=True)
    (shared / 'shared_f').write_text('x')
    (state['home_sre'] / 'lab_b').mkdir()
    (state['home_sre'] / 'link').symlink_to(state['home_sre'] / 'lab_b')
    return {'rln_a': rln_a, 'rln_b': rln_b, 'volume': volume, 'shared': shared}


class TestWipe:
    def test_removes_everything_as_root_then_drops(self, wipe_env):
        _populate(wipe_env)
        wipe_mod.wipe()
        assert list(wipe_env['projects'].iterdir()) == []
        assert list(wipe_env['home_sre'].iterdir()) == []
        assert wipe_env['events'] == [('gain',), ('wipe', 'kathara', 0),
                                      ('remove', wipe_env['projects'], 0), ('remove', wipe_env['home_sre'], 0),
                                      ('drop', 'permanent')]

    def test_a_link_is_removed_and_not_what_it_names(self, wipe_env, tmp_path):
        """The two directories are the account's: a link put there to a directory of the host
        goes, the directory stays as it is."""
        _populate(wipe_env)
        victim = tmp_path.resolve() / 'victim'
        (victim / 'sub').mkdir(parents=True)
        (victim / 'sub' / 'kept').write_text('kept')
        (wipe_env['projects'] / '20260101000002@@@lab_c@@@em').symlink_to(victim)
        (wipe_env['home_sre'] / 'lab_a' / 'shared' / 'planted').symlink_to(victim)
        wipe_mod.wipe()
        assert list(wipe_env['projects'].iterdir()) == [] and list(wipe_env['home_sre'].iterdir()) == []
        assert (victim / 'sub' / 'kept').read_text() == 'kept'

    def test_a_projects_directory_that_is_a_link_is_not_emptied_through(self, wipe_env, tmp_path, capsys):
        victim = tmp_path.resolve() / 'victim'
        victim.mkdir()
        (victim / 'kept').write_text('kept')
        wipe_env['projects'].rmdir()
        wipe_env['projects'].symlink_to(victim)
        with pytest.raises(SystemExit) as e:
            wipe_mod.wipe()
        assert e.value.code == 1 and str(wipe_env['projects']) in capsys.readouterr().err
        assert (victim / 'kept').exists()

    def test_keeps_lost_and_found_and_mount_points(self, wipe_env, other_filesystem):
        _populate(wipe_env)
        (wipe_env['home_sre'] / 'lost+found' / 'x').mkdir(parents=True)
        mounted = wipe_env['home_sre'] / 'mounted'
        (mounted / 'x').mkdir(parents=True)
        other_filesystem.append(str(mounted))
        wipe_mod.wipe()
        assert {p.name for p in wipe_env['home_sre'].iterdir()} == {'lost+found', 'mounted'}
        assert (mounted / 'x').is_dir()
        assert list(wipe_env['projects'].iterdir()) == []

    def test_missing_directories_are_fine(self, wipe_env):
        wipe_env['projects'].rmdir()
        wipe_env['home_sre'].rmdir()
        wipe_mod.wipe()
        assert wipe_env['events'] == [('gain',), ('wipe', 'kathara', 0), ('drop', 'permanent')]

    def test_failure_does_not_stop_the_removal(self, wipe_env, unremovable, capsys):
        layout = _populate(wipe_env)
        unremovable.add('volume_f')
        with pytest.raises(SystemExit) as e:
            wipe_mod.wipe()
        assert e.value.code == 1
        err = capsys.readouterr().err
        assert str(layout['volume'] / 'volume_f') in err, err
        # everything else is gone, the privileges were dropped before the report
        assert {p.name for p in wipe_env['projects'].iterdir()} == {layout['rln_a']}
        assert (layout['volume'] / 'volume_f').exists()
        assert list(wipe_env['home_sre'].iterdir()) == []
        assert wipe_env['events'][-1] == ('drop', 'permanent')
        assert wipe_env['uid'] == SRE_UID

    def test_hung_kathara_wipe_falls_back_to_docker(self, wipe_env, monkeypatch):
        _populate(wipe_env)
        monkeypatch.setattr(_FakeProcess, 'alive', True)
        wipe_mod.wipe()
        assert ('docker_wipe',) in wipe_env['events']
        assert wipe_env['events'].index(('docker_wipe',)) < wipe_env['events'].index(('drop', 'permanent'))
        assert list(wipe_env['projects'].iterdir()) == []

    @pytest.mark.parametrize('alive, exitcode', [(True, None), (False, 1)])
    def test_an_engine_that_cannot_force_its_wipe_does_not_keep_the_directories(self, wipe_env, monkeypatch, capsys,
                                                                                alive, exitcode):
        """At a shutdown what the engine needs may be gone before `sre wipe` runs: the projects
        must not be there at the next boot all the same."""
        _populate(wipe_env)
        monkeypatch.setattr(_FakeProcess, 'alive', alive)
        monkeypatch.setattr(_FakeProcess, 'exitcode', exitcode)

        def fails(name=None):
            wipe_env['events'].append(('docker_wipe',))
            raise RuntimeError("cannot run podman: no user manager")
        monkeypatch.setattr(wipe_mod, '_docker_wipe', fails)
        with pytest.raises(SystemExit) as exit_info:
            wipe_mod.wipe()
        assert exit_info.value.code == 1
        assert "the machines of the projects may still run: cannot run podman: no user manager" in capsys.readouterr().err
        kinds = [event[0] for event in wipe_env['events']]
        assert kinds.index('docker_wipe') < kinds.index('remove') < kinds.index('drop')
        assert not list(wipe_env['projects'].iterdir())

    def test_failed_kathara_wipe_falls_back_to_docker(self, wipe_env, monkeypatch):
        monkeypatch.setattr(_FakeProcess, 'exitcode', 1)
        wipe_mod.wipe()
        assert [event for event in wipe_env['events'] if event[0] != 'remove'] == [
            ('gain',), ('wipe', 'kathara', 0), ('docker_wipe',), ('drop', 'permanent')]


class _FakeDockerObject:
    """A docker SDK container/network: `remove()` is logged in the shared *log*, in call order."""

    def __init__(self, name, log, fail_with=None):
        self.name = name
        self._log = log
        self._fail_with = fail_with
        self.remove_calls = []

    def remove(self, **kwargs):
        self.remove_calls.append(kwargs)
        self._log.append(self.name)
        if self._fail_with is not None:
            raise self._fail_with


@pytest.fixture
def kathara_instance(monkeypatch):
    kathara = MagicMock()
    monkeypatch.setattr(kathara_engine, 'Kathara', kathara)
    return kathara.get_instance.return_value


class TestRemoveLabLeftovers:
    def test_removes_containers_then_networks_of_every_user(self, kathara_instance):
        log = []
        containers = [_FakeDockerObject('kathara_root-x_srv_h', log), _FakeDockerObject('kathara_root-x_client_h', log)]
        networks = [_FakeDockerObject('kathara_root-x_lan_h', log)]
        kathara_instance.get_machines_api_objects.return_value = containers
        kathara_instance.get_links_api_objects.return_value = networks
        errors = []
        removed = wipe_mod.remove_lab_leftovers('h', errors)
        kathara_instance.get_machines_api_objects.assert_called_once_with(lab_hash='h', all_users=True)
        kathara_instance.get_links_api_objects.assert_called_once_with(lab_hash='h', all_users=True)
        assert log == [c.name for c in containers] + [n.name for n in networks], "containers first"
        assert all(c.remove_calls == [{'v': True, 'force': True}] for c in containers)
        assert networks[0].remove_calls == [{}]
        assert removed == log
        assert errors == []
        # then the images a restore built for the lab, which the containers Kathara's undeploy
        # could not see were still using: the undeploy once more, now that they are gone
        kathara_instance.undeploy_lab.assert_called_once_with(lab_hash='h')

    def test_images_that_cannot_be_removed_are_reported(self, kathara_instance):
        kathara_instance.get_machines_api_objects.return_value = [_FakeDockerObject('srv', [])]
        kathara_instance.get_links_api_objects.return_value = []
        kathara_instance.undeploy_lab.side_effect = docker.errors.APIError('daemon gone')
        errors = []
        assert wipe_mod.remove_lab_leftovers('h', errors) == ['srv']
        assert len(errors) == 1 and errors[0].startswith('images of the lab h') and 'daemon gone' in errors[0]

    def test_already_gone_is_skipped_and_failures_are_collected(self, kathara_instance):
        log = []
        gone = _FakeDockerObject('gone', log, fail_with=docker.errors.NotFound('no such container'))
        broken = _FakeDockerObject('broken', log, fail_with=docker.errors.APIError('device busy'))
        fine = _FakeDockerObject('fine', log)
        kathara_instance.get_machines_api_objects.return_value = [gone, broken, fine]
        kathara_instance.get_links_api_objects.return_value = [_FakeDockerObject('lan', log, fail_with=RuntimeError('x'))]
        errors = []
        removed = wipe_mod.remove_lab_leftovers('h', errors)
        assert removed == ['fine']
        assert [e.split(':')[0] for e in errors] == ['container broken', 'network lan'], errors
        assert 'device busy' in errors[0]

    def test_nothing_left(self, kathara_instance):
        kathara_instance.get_machines_api_objects.return_value = []
        kathara_instance.get_links_api_objects.return_value = []
        errors = []
        assert wipe_mod.remove_lab_leftovers('h', errors) == []
        assert errors == []
        # Kathara's own undeploy saw every container: it has removed the images, nothing is asked again
        kathara_instance.undeploy_lab.assert_not_called()


class TestWipeOfEveryEngine:
    """A host may run projects with several engines: `sre wipe` wipes each of them, those the
    host allows and those the projects still there record."""

    def test_one_engine_by_default(self, wipe_env):
        _populate(wipe_env)
        wipe_mod.wipe()
        assert _FakeProcess.wiped == ['kathara']

    def test_the_engines_the_host_allows(self, wipe_env, monkeypatch):
        monkeypatch.setattr(params, 'container_engine', 'podman')
        monkeypatch.setattr(params, 'container_engines_allowed', ('kathara', 'podman'))
        _populate(wipe_env)
        wipe_mod.wipe()
        assert _FakeProcess.wiped == ['podman', 'kathara']      # the default engine first
        assert list(wipe_env['projects'].iterdir()) == []

    def test_the_engine_of_a_project_the_host_no_longer_allows(self, wipe_env):
        """The record is read before the directories go."""
        from SRE import origin
        layout = _populate(wipe_env)
        origin.write_origin(params.origin_filename(layout['rln_a']), params.origin_local, 'em', engine='podman')
        wipe_mod.wipe()
        assert _FakeProcess.wiped == ['kathara', 'podman']
        assert list(wipe_env['projects'].iterdir()) == []

    def test_an_engine_that_cannot_be_wiped_does_not_keep_the_other_from_it(self, wipe_env, monkeypatch, capsys):
        monkeypatch.setattr(params, 'container_engine', 'podman')
        monkeypatch.setattr(params, 'container_engines_allowed', ('podman', 'kathara'))
        monkeypatch.setattr(_FakeProcess, 'exitcode', 1)
        forced = []

        def forced_wipe(name=None):
            forced.append(name)
            if name == 'podman':
                raise RuntimeError("cannot run podman: no user manager")
        monkeypatch.setattr(wipe_mod, '_docker_wipe', forced_wipe)
        _populate(wipe_env)
        with pytest.raises(SystemExit) as exit_info:
            wipe_mod.wipe()
        assert exit_info.value.code == 1
        assert _FakeProcess.wiped == ['podman', 'kathara'] and forced == ['podman', 'kathara']
        assert ("the machines of the projects may still run: podman: cannot run podman: no user manager"
                in capsys.readouterr().err)
        assert list(wipe_env['projects'].iterdir()) == []        # the directories are removed all the same


class TestWhereRootIsGivenUpBeforeALab:
    """A host none of whose engines needs root (`root_only_at_entry`): its engines are wiped
    with the rights of the account, and root is raised for the directories alone."""

    @pytest.fixture(autouse=True)
    def _host(self, monkeypatch):
        monkeypatch.setattr(params, 'container_engine', 'podman')
        monkeypatch.setattr(params, 'container_engines_allowed', ('podman', 'kathara-kvm'))
        monkeypatch.setattr(wipe_mod, 'root_only_at_entry', lambda: True)

    def test_the_engines_without_root_the_directories_with(self, wipe_env):
        _populate(wipe_env)
        wipe_mod.wipe()
        assert wipe_env['events'] == [('lower',), ('wipe', 'podman', SRE_UID),
                                      ('lower',), ('wipe', 'kathara-kvm', SRE_UID),
                                      ('gain',),
                                      ('remove', wipe_env['projects'], 0), ('remove', wipe_env['home_sre'], 0),
                                      ('drop', 'permanent')]
        assert list(wipe_env['projects'].iterdir()) == [] and list(wipe_env['home_sre'].iterdir()) == []

    def test_the_forced_wipe_of_such_an_engine_has_no_root_either(self, wipe_env, monkeypatch):
        monkeypatch.setattr(_FakeProcess, 'exitcode', 1)
        monkeypatch.setattr(wipe_mod, '_docker_wipe',
                            lambda name=None: wipe_env['events'].append(('forced', name, wipe_env['euid'])))
        wipe_mod.wipe()
        assert [event for event in wipe_env['events'] if event[0] == 'forced'] == [
            ('forced', 'podman', SRE_UID), ('forced', 'kathara-kvm', SRE_UID)]

    def test_a_project_left_by_an_engine_that_needs_root_is_wiped_with_it(self, wipe_env):
        """The host ran Kathara before: what a project still there records is wiped by its
        engine, as root, and the engines of the host after it without."""
        from SRE import origin
        layout = _populate(wipe_env)
        origin.write_origin(params.origin_filename(layout['rln_a']), params.origin_local, 'em', engine='kathara')
        wipe_mod.wipe()
        assert [event for event in wipe_env['events'] if event[0] == 'wipe'] == [
            ('wipe', 'podman', SRE_UID), ('wipe', 'kathara-kvm', SRE_UID), ('wipe', 'kathara', 0)]
        assert wipe_env['events'][-3:] == [('remove', wipe_env['projects'], 0), ('remove', wipe_env['home_sre'], 0),
                                           ('drop', 'permanent')]

    def test_with_the_parameter_off_such_a_host_works_as_the_others(self, wipe_env, monkeypatch):
        monkeypatch.setattr(wipe_mod, 'root_only_at_entry', lambda: False)
        wipe_mod.wipe()
        assert wipe_env['events'] == [('gain',), ('wipe', 'podman', 0), ('wipe', 'kathara-kvm', 0),
                                      ('remove', wipe_env['projects'], 0), ('remove', wipe_env['home_sre'], 0),
                                      ('drop', 'permanent')]


class TestWipeOfOneEngine:
    """`sre wipe --engine`: the machines of the engines named, and of the directories only those
    of the projects they run, each as `sre stop` removes them; the projects of the other engines
    go on (what lets a test of one engine wipe on a host that runs others)."""

    @pytest.fixture
    def host(self, wipe_env, monkeypatch):
        """Podman by default, Kathara and kathara-kvm allowed: a project of each of the first two
        engines (each with its public directory, named by its link), one without a record (the
        default engine's), a stray entry in each directory.  Each removed tree is recorded."""
        from SRE import origin
        monkeypatch.setattr(params, 'container_engine', 'podman')
        monkeypatch.setattr(params, 'container_engines_allowed', ('podman', 'kathara', 'kathara-kvm'))
        real_remove_tree = project_files.remove_tree

        def recording_remove_tree(path, errors, base=None):
            if Path(path).exists():
                wipe_env['events'].append(('remove_tree', Path(path), wipe_env['euid']))
            return real_remove_tree(path, errors, base=base)
        monkeypatch.setattr(project_files, 'remove_tree', recording_remove_tree)
        projects = {}
        for name, engine in (('lab_k', 'kathara'), ('lab_p', 'podman'), ('lab_n', None)):
            running_lab_name = f'20260101000000@@@{name}@@@em'
            private = wipe_env['projects'] / running_lab_name / params.private_dir_name
            private.mkdir(parents=True)
            (wipe_env['projects'] / running_lab_name / params.info_json_name).write_text('{}')
            public = wipe_env['home_sre'] / name
            (public / params.shared_dir_name).mkdir(parents=True)
            (public / params.shared_dir_name / 'f').write_text('x')
            (private / params.user_public_dir_name).symlink_to(public)
            if engine:
                origin.write_origin(params.origin_filename(running_lab_name), params.origin_local, 'em', engine=engine)
            projects[name] = running_lab_name
        (wipe_env['projects'] / 'stray').write_text('')
        (wipe_env['home_sre'] / 'orphan').mkdir()
        return projects

    def _left(self, wipe_env):
        return (sorted(p.name for p in wipe_env['projects'].iterdir()),
                sorted(p.name for p in wipe_env['home_sre'].iterdir()))

    def test_only_the_engine_named_and_its_projects(self, wipe_env, host):
        wipe_mod.wipe(['kathara'])
        assert _FakeProcess.wiped == ['kathara']
        assert self._left(wipe_env) == (sorted([host['lab_p'], host['lab_n'], 'stray']),
                                        ['lab_n', 'lab_p', 'orphan'])

    def test_a_project_without_a_record_is_the_default_engines(self, wipe_env, host):
        wipe_mod.wipe(['podman'])
        assert _FakeProcess.wiped == ['podman']
        assert self._left(wipe_env) == (sorted([host['lab_k'], 'stray']), ['lab_k', 'orphan'])

    def test_several_engines_in_the_order_of_the_host(self, wipe_env, host):
        wipe_mod.wipe(['kathara-kvm', 'kathara', 'kathara'])
        assert _FakeProcess.wiped == ['kathara', 'kathara-kvm']
        assert self._left(wipe_env) == (sorted([host['lab_p'], host['lab_n'], 'stray']),
                                        ['lab_n', 'lab_p', 'orphan'])

    def test_the_directories_as_root_then_the_drop(self, wipe_env, host):
        """Each project as `sre stop` removes it: its public directory, then the project's."""
        wipe_mod.wipe(['kathara'])
        assert wipe_env['events'] == [('gain',), ('wipe', 'kathara', 0),
                                      ('remove_tree', wipe_env['home_sre'] / 'lab_k', 0),
                                      ('remove_tree', wipe_env['projects'] / host['lab_k'], 0),
                                      ('drop', 'permanent')]

    def test_an_engine_the_host_does_not_use_is_refused_before_anything(self, wipe_env, host, monkeypatch, capsys):
        monkeypatch.setattr(params, 'container_engines_allowed', ('podman', 'kathara'))
        before = self._left(wipe_env)
        with pytest.raises(SystemExit) as exit_info:
            wipe_mod.wipe(['kathara-kvm'])
        assert exit_info.value.code == 1
        assert "this host does not use the engine kathara-kvm (it uses: podman, kathara)" in capsys.readouterr().err
        assert _FakeProcess.wiped == [] and wipe_env['events'] == [] and self._left(wipe_env) == before

    def test_the_engine_of_a_project_the_host_no_longer_allows(self, wipe_env, host, monkeypatch):
        """A project still there records an engine the host gave up: that engine is in use."""
        monkeypatch.setattr(params, 'container_engines_allowed', ('podman',))
        wipe_mod.wipe(['kathara'])
        assert _FakeProcess.wiped == ['kathara']
        assert host['lab_k'] not in self._left(wipe_env)[0]

    def test_a_link_to_another_directory_is_not_followed(self, wipe_env, host, tmp_path):
        """The link of a project is the account's: one that names a directory outside the public
        directories is not believed (`project_files.public_directory_of`)."""
        victim = tmp_path.resolve() / 'victim'
        victim.mkdir()
        (victim / 'f').write_text('x')
        link = wipe_env['projects'] / host['lab_k'] / params.private_dir_name / params.user_public_dir_name
        link.unlink()
        link.symlink_to(victim)
        wipe_mod.wipe(['kathara'])
        assert (victim / 'f').read_text() == 'x'
        assert host['lab_k'] not in self._left(wipe_env)[0]

    def test_without_the_option_everything_as_before(self, wipe_env, host):
        wipe_mod.wipe(None)
        assert _FakeProcess.wiped == ['podman', 'kathara', 'kathara-kvm']
        assert self._left(wipe_env) == ([], [])
