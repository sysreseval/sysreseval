"""`sre restore` on a host where root is given up before the code of a lab
(`utils_privileges.root_only_at_entry`): everything that imports the lab or runs its code is a
child of the command that has no root, and the command, which keeps root for the files, takes
nothing that child says for granted.

- `TestWhatTheLabPartSays`: what the command accepts of a hand-over request.
- `TestTheDirectoriesTheCommandMakes`: the two directories of the new project, made and held
  by the command.
- `TestWhereRootIsGivenUpBeforeALab`: the restore itself, with a real child (only its change of
  uid is replaced) and the stand-in engine of the functional tests.  What a test records in a
  list of its own was done by the command: the child has its own memory.  What the child did
  is in a file it writes (`trace`).

The same restore in one process (a host that allows Docker) is tests/test_functional.py; the
hand-over itself, tests/test_restore_files.py.
"""
import datetime
import json
import os
import signal
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from SRE import params, project_files, save_archive, utils_privileges
from SRE.command import restore as restore_cmd
from SRE.command.restore import do_action_restore
from SRE.command.save import do_action_save
from SRE.command.start import do_action_start
from SRE.engine.base import MachineIds
from SRE.engine.kathara_engine import KatharaEngine

from test_functional import (  # noqa: F401  (functional_env, save_restore_env: fixtures)
    _data_value, _lab_copy, _project_dirs, _with_machines_archive, _write_machines_archive, functional_env,
    save_restore_env)

# the ids of the host that belong to the accounts that run machines, in the files of these tests
SUBORDINATE = "root:100000:65536\n{sre}:20000000:1000000\n{kvm}:196608:65536\nsomebody:300000:65536\n"
IN_THE_RANGE = MachineIds([(0, 20000001, 65536)], [(0, 20065537, 65536)])


@pytest.fixture
def subordinate_ids(tmp_path, monkeypatch):
    for name, attribute in (('subuid', '_SUBUID'), ('subgid', '_SUBGID')):
        path = tmp_path / name
        path.write_text(SUBORDINATE.format(sre=params.sre_user, kvm=params.kvm_user))
        monkeypatch.setattr(restore_cmd, attribute, str(path))


def _request(saved=None, uids=IN_THE_RANGE.uids, gids=IN_THE_RANGE.gids) -> dict:
    """A hand-over request as it arrives: what JSON carries."""
    return json.loads(json.dumps({'step': 'hand_over', 'saved': saved or {}, 'uids': uids, 'gids': gids}))


class TestWhatTheLabPartSays:
    def test_what_a_restore_sends(self, subordinate_ids):
        saved, ids = restore_cmd._what_the_lab_part_says(_request({
            'user_public/shared/key.pem': [0o600, [0, 0]], 'mnt/vol/log': [0o644, [33, 4]],
            'user_public/shared/notes.txt': [0o664, None]}), apart=True)
        assert saved == {'user_public/shared/key.pem': save_archive.SavedEntry(0o600, (0, 0)),
                         'mnt/vol/log': save_archive.SavedEntry(0o644, (33, 4)),
                         'user_public/shared/notes.txt': save_archive.SavedEntry(0o664, None)}
        assert ids.to_host(0, 0) == (20000001, 20065537) and ids.to_host(33, 4) == (20000034, 20065541)

    def test_the_ids_of_the_virtual_machine_account(self, subordinate_ids):
        _, ids = restore_cmd._what_the_lab_part_says(_request(uids=[[0, 196608, 65536]], gids=[[0, 196608, 65536]]),
                                                     apart=True)
        assert ids.to_host(1000, 1000) == (197608, 197608)

    @pytest.mark.parametrize('mode, kept', [(0o4755, 0o755), (0o2775, 0o775), (0o1777, 0o777), (0o7777, 0o777),
                                            (0o100644, 0o644)])
    def test_no_mode_but_permission_bits(self, subordinate_ids, mode, kept):
        saved, _ = restore_cmd._what_the_lab_part_says(_request({'user_public/shared/f': [mode, [0, 0]]}), apart=True)
        assert saved['user_public/shared/f'].mode == kept

    @pytest.mark.parametrize('uids, gids', [
        ([[0, 0, 2 ** 32]], [[0, 0, 2 ** 32]]),                         # the ids of the host: what Docker's are
        ([[0, 0, 1]], IN_THE_RANGE.gids),                               # root
        ([[0, 1000, 1]], IN_THE_RANGE.gids),                            # a user of the host
        ([[0, 300000, 65536]], IN_THE_RANGE.gids),                      # the range of another account
        ([[0, 100000, 65536]], IN_THE_RANGE.gids),                      # root's own range
        ([[0, 20999999, 65536]], IN_THE_RANGE.gids),                    # beyond the end of the range
        ([[0, 19999999, 65536]], IN_THE_RANGE.gids),                    # from before its start
        (IN_THE_RANGE.uids, [[0, 0, 65536]]),                           # the gids alone
        (IN_THE_RANGE.uids + [[65536, 0, 1]], IN_THE_RANGE.gids),       # a second segment
        ([[0, 20000001, 0]], IN_THE_RANGE.gids),                        # nothing at all
    ])
    def test_nobody_but_the_machines_is_given_a_file(self, subordinate_ids, uids, gids, capsys):
        with pytest.raises(SystemExit) as ended:
            restore_cmd._what_the_lab_part_says(_request({'user_public/shared/f': [0o644, [0, 0]]}, uids, gids),
                                                apart=True)
        assert ended.value.code == 1
        assert "what the part that runs the lab says of the restored files cannot be used" in capsys.readouterr().err

    def test_a_host_without_subordinate_ids_gives_nothing_away(self, monkeypatch, tmp_path):
        monkeypatch.setattr(restore_cmd, '_SUBUID', str(tmp_path / 'missing'))
        monkeypatch.setattr(restore_cmd, '_SUBGID', str(tmp_path / 'missing'))
        with pytest.raises(SystemExit):
            restore_cmd._what_the_lab_part_says(_request(), apart=True)

    @pytest.mark.parametrize('request_', [
        {}, {'saved': {}}, {'saved': {}, 'uids': [], 'gids': 'x'}, {'saved': [], 'uids': [], 'gids': []},
        {'saved': {'f': 0o644}, 'uids': [], 'gids': []}, {'saved': {'f': [0o644]}, 'uids': [], 'gids': []},
        {'saved': {'f': ['644', None]}, 'uids': [], 'gids': []}, {'saved': {'f': [-1, None]}, 'uids': [], 'gids': []},
        {'saved': {'f': [True, None]}, 'uids': [], 'gids': []}, {'saved': {'f': [1.5, None]}, 'uids': [], 'gids': []},
        {'saved': {'f': [0o644, [0]]}, 'uids': [], 'gids': []}, {'saved': {'f': [0o644, [0, -1]]}, 'uids': [], 'gids': []},
        {'saved': {'f': [0o644, [0, 2 ** 32]]}, 'uids': [], 'gids': []},
        {'saved': {'f': [0o644, 'root']}, 'uids': [], 'gids': []},
        {'saved': {}, 'uids': [[0, 20000001]], 'gids': []}, {'saved': {}, 'uids': [[0, '20000001', 1]], 'gids': []},
        {'saved': {}, 'uids': [[0, 20000001, 2 ** 32 + 1]], 'gids': []}, {'saved': {}, 'uids': 7, 'gids': 7},
        {'saved': {}, 'uids': [[0, 20000001, 1, 4]], 'gids': []}, {'saved': {}, 'uids': {'0': 1}, 'gids': []},
    ])
    def test_what_is_no_request_ends_the_command_in_one_line(self, subordinate_ids, request_, capsys):
        for apart in (True, False):
            with pytest.raises(SystemExit) as ended:
                restore_cmd._what_the_lab_part_says(request_, apart)
            assert ended.value.code == 1
            assert capsys.readouterr().err.count('\n') == 1

    def test_an_engine_that_cannot_tell(self, subordinate_ids):
        saved, ids = restore_cmd._what_the_lab_part_says(_request({'mnt/v/f': [0o600, [0, 0]]}, None, None), apart=True)
        assert ids is None and saved == {'mnt/v/f': save_archive.SavedEntry(0o600, (0, 0))}

    def test_in_one_process_the_ids_are_the_engines_own(self, subordinate_ids):
        """Where the lab part is the command itself (a host that allows Docker), nothing was
        said by another process: the ids of the host are what Kathara's machines have."""
        _, ids = restore_cmd._what_the_lab_part_says(_request(uids=[[0, 0, 2 ** 32]], gids=[[0, 0, 2 ** 32]]),
                                                     apart=False)
        assert ids.to_host(33, 4) == (33, 4)


@pytest.fixture
def account(tmp_path, monkeypatch):
    pub, home = tmp_path / 'pub', tmp_path / 'home_sre'
    monkeypatch.setattr(params, 'sre_pub_dir', str(pub))
    monkeypatch.setattr(params, 'sre_projects_dir', str(pub / 'projects'))
    monkeypatch.setattr(params, 'sre_user_public_dir', str(home))
    monkeypatch.setattr(params.SRE, 'username', 'testuser')
    monkeypatch.setattr(restore_cmd, 'gain_privileges', lambda: None)
    monkeypatch.setattr(restore_cmd, 'drop_privileges_temporarily', lambda: None)
    pub.mkdir()
    return SimpleNamespace(projects=pub / 'projects', home=home, outside=tmp_path / 'outside')


class TestTheDirectoriesTheCommandMakes:
    def test_named_as_a_start_names_them(self, account):
        made = restore_cmd._MadeDirectories()
        try:
            made.make('sre@lab.py')
            project = account.projects / made.running_lab_name
            assert params.get_lab_name_from_running_lab_name(made.running_lab_name) == 'sre@lab.py'
            assert params.get_username_from_running_lab_name(made.running_lab_name) == 'testuser'
            assert project.is_dir() and stat.S_IMODE(project.stat().st_mode) == 0o755
            public = Path(made.user_public_dir)
            assert public.parent == account.home and public.is_dir() and stat.S_IMODE(public.stat().st_mode) == 0o755
            assert public.name == params.get_abbreviated_lab_name_from_running_lab_name(made.running_lab_name)
            # held by their descriptors, whatever becomes of their names
            assert os.path.samestat(os.fstat(made.project), project.stat())
            assert os.path.samestat(os.fstat(made.public), public.stat())
        finally:
            made.close()

    def test_names_that_are_taken(self, account, monkeypatch):
        first, second = restore_cmd._MadeDirectories(), restore_cmd._MadeDirectories()
        try:
            first.make('sre@lab.py')
            second.make('sre@lab.py')       # in the same second, or the next: another name either way
            assert first.running_lab_name != second.running_lab_name
            assert first.user_public_dir != second.user_public_dir
            assert sorted(p.name for p in account.projects.iterdir()) == sorted([first.running_lab_name,
                                                                                second.running_lab_name])
        finally:
            first.close()
            second.close()

    def test_a_link_under_the_name_is_not_taken_for_the_directory(self, account):
        """The public directory of the lab named a directory of the host: another name is
        taken, nothing is made through the link."""
        account.home.mkdir()
        account.outside.mkdir()
        made = restore_cmd._MadeDirectories()
        try:
            name = params.get_abbreviated_lab_name_from_running_lab_name(
                params.get_running_lab_name(lab_name='sre@lab.py', instance_start_date=datetime.datetime.now()))
            (account.home / name).symlink_to(account.outside)
            made.make('sre@lab.py')
            assert Path(made.user_public_dir).name == f"{name}_1"
            assert list(account.outside.iterdir()) == []
        finally:
            made.close()

    def test_removed_with_what_was_put_in_them(self, account, capsys):
        made = restore_cmd._MadeDirectories()
        made.make('sre@lab.py')
        project, public = account.projects / made.running_lab_name, Path(made.user_public_dir)
        (project / '.private' / 'mnt' / 'vol').mkdir(parents=True)
        (project / '.private' / 'mnt' / 'vol' / 'f').write_text('x')
        (public / 'shared').mkdir()
        (public / 'shared' / 'f').write_text('x')
        made.remove()
        made.close()
        assert not project.exists() and not public.exists()
        assert capsys.readouterr().err == ''

    def test_what_took_their_names_is_not_removed(self, account):
        """The names are in directories of the account: a directory of the host linked there
        meanwhile, or another project put under the name, stays."""
        account.outside.mkdir()
        (account.outside / 'kept').write_text('kept')
        made = restore_cmd._MadeDirectories()
        made.make('sre@lab.py')
        project, public = account.projects / made.running_lab_name, Path(made.user_public_dir)
        (project / 'made').write_text('x')
        os.rename(project, account.projects / 'moved')
        project.symlink_to(account.outside)
        os.rename(public, account.home / 'moved')
        public.mkdir()
        (public / 'of another project').write_text('x')
        made.remove()
        made.close()
        assert (account.outside / 'kept').read_text() == 'kept' and project.is_symlink()
        assert (public / 'of another project').exists()
        # what the command made is emptied, wherever it was moved
        assert list((account.projects / 'moved').iterdir()) == []

    def test_gone_already(self, account, capsys):
        """The lab part removes what it can when it fails: nothing left to remove is no error."""
        import shutil
        made = restore_cmd._MadeDirectories()
        made.make('sre@lab.py')
        shutil.rmtree(account.projects / made.running_lab_name)
        shutil.rmtree(made.user_public_dir)
        made.remove()
        made.close()
        assert capsys.readouterr().err == ''


@pytest.fixture
def save_file(save_restore_env, tmp_path, monkeypatch):
    """A project of a lab with a shared directory, saved (in this process: the save of a host
    that allows Docker): `(its name, the save file)`."""
    lab = _lab_copy(tmp_path, 'shared.py', lambda text: text + '\nshared_path = True\n')
    monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_path)])
    do_action_start(lab_cli_arg=str(lab), lab_cli_arg_is_path=True)
    (running_lab_name,) = _project_dirs()
    project = Path(params.sre_projects_dir) / running_lab_name
    shared = (project / '.private' / 'user_public_dir').resolve() / params.shared_dir_name
    (shared / 'sub').mkdir()
    (shared / 'sub' / 'capture.pcap').write_bytes(b'pcap')
    os.chmod(shared / 'sub', 0o700)
    (project / 'answers' / 'answers.json').write_text('{"q1": "42"}')
    out = tmp_path / 'p.sre'
    do_action_save(running_lab_name, output=str(out))
    return running_lab_name, out


@pytest.fixture
def apart(save_file, subordinate_ids, tmp_path, monkeypatch):
    """The host where root is given up before the code of a lab: the lab part of the restore is
    a child (a real one; its change of uid alone is replaced by a line of its trace)."""
    from SRE.engine import kathara_engine
    command = os.getpid()
    trace = tmp_path / 'trace'
    running_lab_name, out = save_file

    def step(name):
        with open(trace, 'a') as f:
            f.write(f"{name}: {'the command' if os.getpid() == command else 'a child'}\n")

    here = SimpleNamespace(saved=running_lab_name, file=out, step=step, made=[], undeployed=[], heard=[],
                           home=Path(params.sre_user_public_dir), on_import=lambda: None, on_deploy=lambda: None,
                           steps=lambda: [line.split(':')[0] for line in trace.read_text().splitlines()],
                           trace=lambda: trace.read_text() if trace.exists() else '')
    here.home_before = sorted(p.name for p in here.home.iterdir())

    real_import, real_make = restore_cmd.set_lab_dir_and_import_module, project_files.make_directory

    def importing(**kwargs):
        step('import')
        here.on_import()
        return real_import(**kwargs)

    def making(parent_fd, name, mode):
        fd = real_make(parent_fd, name, mode)       # a name that is taken is not one it made
        here.made.append(name)
        return fd

    def deploying(archive_path, lab=None, **kwargs):
        step('deploy')
        here.on_deploy()
        return lab

    class EngineOfTheHost:
        """What the command asks an engine of such a host after a failure."""
        needs_root = False

        def lab_hash(self, name):
            return f'hash of {name}'

        def undeploy(self, lab_hash):
            here.undeployed.append(lab_hash)

        def remove_leftovers(self, lab_hash, errors):
            here.undeployed.append(('leftovers', lab_hash))
            return []

    monkeypatch.setattr(restore_cmd, 'lab_part_is_apart', lambda: True)
    monkeypatch.setattr(utils_privileges, 'lab_part_is_apart', lambda: True)
    monkeypatch.setattr(utils_privileges, '_drop_permanently', lambda: step('root given up for good'))
    monkeypatch.setattr(restore_cmd, 'set_lab_dir_and_import_module', importing)
    monkeypatch.setattr(project_files, 'make_directory', making)
    monkeypatch.setattr(KatharaEngine, 'reserve_machine_ids', lambda self: IN_THE_RANGE)
    real_get_engine = restore_cmd.get_engine
    monkeypatch.setattr(restore_cmd, 'allowed_engine_names', lambda: ('podman',))
    monkeypatch.setattr(restore_cmd, 'get_engine',
                        lambda name=None: EngineOfTheHost() if name == 'podman' else real_get_engine(name))
    kathara_engine.Kathara.get_instance().restore_lab.side_effect = deploying
    return here


def _nothing_is_left(here):
    assert _project_dirs() == [here.saved]
    assert sorted(p.name for p in here.home.iterdir()) == here.home_before
    assert list(Path(params.save_tmp_dir).iterdir()) == []


class TestWhereRootIsGivenUpBeforeALab:
    def restore(self, here, **kwargs):
        with open(here.file, 'rb') as f:
            return do_action_restore(f, **kwargs)

    def test_the_new_project(self, apart):
        new = self.restore(apart)
        assert _project_dirs() == sorted([apart.saved, new]) and new != apart.saved
        assert _data_value(new) == _data_value(apart.saved)
        project = Path(params.sre_projects_dir) / new
        answers = project / 'answers'
        assert (answers / 'answers.json').read_text() == '{"q1": "42"}'
        assert stat.S_IMODE(answers.stat().st_mode) == 0o777
        assert stat.S_IMODE((answers / 'answers.json').stat().st_mode) == 0o666
        shared = (project / '.private' / 'user_public_dir').resolve() / params.shared_dir_name
        assert stat.S_IMODE(shared.stat().st_mode) == 0o777
        assert (shared / 'sub' / 'capture.pcap').read_bytes() == b'pcap'
        assert stat.S_IMODE((shared / 'sub').stat().st_mode) == 0o700      # the mode of the save file
        assert json.loads((project / 'info.json').read_text())['allow_save_restore'] is True
        assert list(Path(params.save_tmp_dir).iterdir()) == []

    def test_everything_of_the_lab_runs_in_a_child_that_gave_root_up_first(self, apart):
        self.restore(apart)
        assert apart.trace().splitlines() == ['root given up for good: a child', 'import: a child', 'deploy: a child']

    def test_the_two_directories_are_made_by_the_command(self, apart):
        new = self.restore(apart)
        public = (Path(params.sre_projects_dir) / new / '.private' / 'user_public_dir').resolve()
        assert apart.made == [new, public.name]
        assert public.parent == apart.home.resolve()

    def test_the_name_of_the_project_is_the_one_the_command_gave(self, apart, monkeypatch):
        real = restore_cmd.lab_part
        monkeypatch.setattr(restore_cmd, 'lab_part', lambda steps, on_request, keep_fds=(): (
            real(steps, on_request, keep_fds=keep_fds), f'20200101000000@@@other@@@{params.sre_user}')[1])
        new = self.restore(apart)
        assert new == apart.made[0] and new in _project_dirs()

    def test_the_lab_part_keeps_what_asks_the_docker_store_of_the_host(self, apart, monkeypatch):
        """The images the new project lacks are copied where its machines are made, in the lab
        part: on a host that kept a Docker daemon the command started, at its entry, the
        process that reads that store, and the lab part keeps the channel to it."""
        from SRE.engine import docker_store
        real, kept = restore_cmd.lab_part, []
        monkeypatch.setattr(restore_cmd, 'lab_part', lambda steps, on_request, keep_fds=(): (
            kept.append(tuple(keep_fds)), real(steps, on_request, keep_fds=keep_fds))[1])
        self.restore(apart)
        monkeypatch.setattr(docker_store, 'descriptors', lambda: (4242,))
        self.restore(apart)
        assert 4242 not in kept[0] and kept[1][-1] == 4242 and kept[1][:-1] == kept[0][:len(kept[1]) - 1]

    def test_the_store_is_heard_by_the_command_before_anything_is_made(self, apart):
        class FromTheStore:
            def __init__(self, f):
                self.read, self.readline, self.fileno = f.read, f.readline, f.fileno

            def drain(self):
                apart.heard.append(list(apart.made))

        with open(apart.file, 'rb') as f:
            do_action_restore(FromTheStore(f))
        assert apart.heard == [[]]

    def test_a_save_the_store_found_damaged_starts_nothing(self, apart, capfd):
        from SRE.utils import error_quit

        class Damaged:
            def __init__(self, f):
                self.read, self.readline, self.fileno = f.read, f.readline, f.fileno

            def drain(self):
                error_quit("this saved project is damaged")

        with open(apart.file, 'rb') as f, pytest.raises(SystemExit) as ended:
            do_action_restore(Damaged(f))
        assert ended.value.code == 1 and "this saved project is damaged" in capfd.readouterr().err
        assert apart.made == [] and apart.steps() == ['root given up for good', 'import']
        _nothing_is_left(apart)

    def test_ids_that_are_not_the_machines_end_the_restore(self, apart, monkeypatch, capfd):
        """The lab part answers the ids of the host (what the machines of Docker have): root
        gives nothing to them on its word, and the project is not made."""
        monkeypatch.setattr(KatharaEngine, 'reserve_machine_ids',
                            lambda self: MachineIds([(0, 0, 2 ** 32)], [(0, 0, 2 ** 32)]))
        with pytest.raises(SystemExit) as ended:
            self.restore(apart)
        assert ended.value.code == 1
        assert "says of the restored files cannot be used" in capfd.readouterr().err
        assert len(apart.made) == 2 and 'deploy' not in apart.steps()
        _nothing_is_left(apart)

    def test_a_restore_that_fails_at_the_deploy_leaves_nothing(self, apart, capfd):
        def failing():
            raise RuntimeError('boom')
        apart.on_deploy = failing
        with pytest.raises(SystemExit) as ended:
            self.restore(apart)
        assert ended.value.code == 1 and 'boom' in capfd.readouterr().err
        assert len(apart.made) == 2
        _nothing_is_left(apart)

    def test_a_lab_part_that_is_killed_leaves_nothing(self, apart, capfd):
        """It could not undo its machines: the command asks the engines of the host, by the
        name it gave the project, then removes the directories it made."""
        apart.on_deploy = lambda: os.kill(os.getpid(), signal.SIGKILL)
        with pytest.raises(SystemExit) as ended:
            self.restore(apart)
        assert ended.value.code == 1
        assert "the part of the command that runs the lab was killed (signal 9)" in capfd.readouterr().err
        lab_hash = f'hash of {apart.made[0]}'
        assert apart.undeployed == [lab_hash, ('leftovers', lab_hash)]
        _nothing_is_left(apart)

    def test_a_lab_part_that_ends_before_it_asked_for_anything(self, apart):
        apart.on_import = lambda: os._exit(7)
        with pytest.raises(SystemExit) as ended:
            self.restore(apart)
        assert ended.value.code == 7
        assert apart.made == [] and apart.undeployed == []
        _nothing_is_left(apart)

    def test_a_lab_that_refuses_the_file_of_a_user(self, apart, monkeypatch, capfd):
        monkeypatch.setattr(restore_cmd, 'local_save_restore_allowed', lambda module: False)
        with pytest.raises(SystemExit) as ended:
            self.restore(apart, from_a_file_of_the_user=True)
        assert ended.value.code == 1 and restore_cmd.NO_LOCAL_RESTORE in capfd.readouterr().err
        assert apart.made == []
        _nothing_is_left(apart)

    # -- a hidden lab: for a student at the host, a lab that does not exist --

    def naming_a_hidden_lab(self, here, monkeypatch, mock_sre_args) -> str:
        """The save file, naming a twin of its lab that the lab directory hides, to restore in
        user mode; the name of that lab."""
        labs = here.file.parent / 'labs'
        (labs / '_HIDDEN_').mkdir()
        (labs / '_HIDDEN_' / 'shared.py').write_text((labs / 'shared.py').read_text())
        monkeypatch.setattr(params, 'lab_dir', str(labs))
        magic, header, payload = here.file.read_bytes().split(b'\n', 2)
        meta = {**json.loads(header), params.save_meta_lab_name: '_HIDDEN_@shared.py'}
        here.file.write_bytes(magic + b'\n' + json.dumps(meta).encode() + b'\n' + payload)
        mock_sre_args.user = True
        return '_HIDDEN_/shared.py'

    def test_a_hidden_lab_does_not_exist_for_a_student_at_the_host(self, apart, monkeypatch, mock_sre_args, capfd):
        """Said where the file of the lab would have been read, by the child that gave root up,
        and before the command made anything."""
        name = self.naming_a_hidden_lab(apart, monkeypatch, mock_sre_args)
        with pytest.raises(SystemExit) as ended:
            self.restore(apart, by_a_student_at_the_host=True)
        assert (ended.value.code, capfd.readouterr().err) == (1, f"sre: lab '{name}' does not exist\n")
        assert apart.trace().splitlines() == ['root given up for good: a child', 'import: a child']
        assert apart.made == [] and apart.undeployed == []
        _nothing_is_left(apart)

    def test_a_hidden_lab_is_restored_for_anybody_else(self, apart, monkeypatch, mock_sre_args):
        """In user mode too: the web agent, an instructor of the host."""
        self.naming_a_hidden_lab(apart, monkeypatch, mock_sre_args)
        new = self.restore(apart)
        assert params.get_lab_name_from_running_lab_name(new) == '_HIDDEN_@shared.py'
        assert _project_dirs() == sorted([apart.saved, new])
        assert apart.steps() == ['root given up for good', 'import', 'deploy']

    # -- the archive of the machines: read, and written again for the engine, where the lab runs --

    def noting(self, tmp_path):
        """Have the engine note, where it runs, the archive it is given; the file it writes."""
        from SRE.engine import kathara_engine
        engine = kathara_engine.Kathara.get_instance()
        deploying, noted, command = engine.restore_lab.side_effect, tmp_path / 'given', os.getpid()

        def restore_lab(archive_path, lab=None, **kwargs):
            import tarfile
            with tarfile.open(archive_path, 'r:') as tar:
                noted.write_text(json.dumps({
                    'name': os.path.basename(archive_path), 'names': tar.getnames(),
                    'machines': json.loads(tar.extractfile('manifest.json').read())['machines'],
                    'by': 'the command' if os.getpid() == command else 'a child',
                    'beside': sorted(os.listdir(os.path.dirname(archive_path)))}))
            return deploying(archive_path, lab=lab, **kwargs)
        engine.restore_lab.side_effect = restore_lab
        return noted

    def with_machines(self, here, monkeypatch, mock_sre_args, **archive):
        """The save file with another archive of its machines, to restore in user mode: its lab
        is then one of the lab directory (a student restores no other)."""
        import io
        inner = io.BytesIO()
        _write_machines_archive(inner, **archive)
        here.file.write_bytes(_with_machines_archive(here.file.read_bytes(), inner.getvalue()))
        monkeypatch.setattr(params, 'lab_dir', str(here.file.parent / 'labs'))
        mock_sre_args.user = True

    def test_the_engine_is_given_an_archive_written_by_the_lab_part(self, apart, tmp_path, monkeypatch, mock_sre_args):
        noted = self.noting(tmp_path)
        self.with_machines(apart, monkeypatch, mock_sre_args, more_members=[
            ('images/site.tar', b'an image to load'), ('lab/shared.startup', b'echo theirs')])
        self.restore(apart)
        given = json.loads(noted.read_text())
        assert given['by'] == 'a child'
        assert given['name'] == 'machines.checked.tar' and params.save_kathara_name not in given['beside']
        assert given['names'] == ['manifest.json', 'images/client.diff.tar', 'images/router.diff.tar']
        assert [(machine['name'], machine['original_image'], machine['meta']) for machine in given['machines']] == [
            (name, params.default_docker_image, {'image': f'kathara_save_fakelabhash1234:{name}'})
            for name in ('client', 'router')]
        assert list(Path(params.save_tmp_dir).iterdir()) == []

    @pytest.mark.parametrize('save_mode', ['full', None])
    def test_whole_images_end_the_restore_before_the_project_has_a_name(self, apart, tmp_path, monkeypatch,
                                                                        mock_sre_args, capfd, save_mode):
        noted = self.noting(tmp_path)
        self.with_machines(apart, monkeypatch, mock_sre_args, save_mode=save_mode,
                           more_members=[('images/router.tar', b'the image of the router')])
        with pytest.raises(SystemExit) as ended:
            self.restore(apart)
        assert ended.value.code == 1 and restore_cmd.WHOLE_IMAGES_NEED_PRIVILEGES in capfd.readouterr().err
        assert apart.made == [] and apart.steps() == ['root given up for good', 'import'] and not noted.exists()
        _nothing_is_left(apart)

    def test_whole_images_a_privileged_caller_did_not_ask_for(self, apart, tmp_path, monkeypatch, mock_sre_args,
                                                             capfd):
        noted = self.noting(tmp_path)
        self.with_machines(apart, monkeypatch, mock_sre_args, save_mode='full')
        mock_sre_args.user = False
        with pytest.raises(SystemExit) as ended:
            self.restore(apart)
        assert ended.value.code == 1 and restore_cmd.WHOLE_IMAGES_NEED_THE_OPTION in capfd.readouterr().err
        assert apart.made == [] and not noted.exists()
        _nothing_is_left(apart)
        self.restore(apart, full_images=True)
        assert json.loads(noted.read_text())['name'] == params.save_kathara_name

    def test_an_image_that_is_not_the_one_of_the_lab_ends_the_restore(self, apart, tmp_path, monkeypatch,
                                                                      mock_sre_args, capfd):
        """Known once the lab has built its machines, that is after the command made the two
        directories of the project: they are removed."""
        noted = self.noting(tmp_path)
        self.with_machines(apart, monkeypatch, mock_sre_args, machines={
            'router': ('debian:13', [], {'root/x': b'x'}), 'client': (params.default_docker_image, [], {})})
        with pytest.raises(SystemExit) as ended:
            self.restore(apart)
        said = capfd.readouterr().err
        assert ended.value.code == 1 and "another image than the one of the lab for machine 'router'" in said
        assert len(apart.made) == 2 and 'deploy' not in apart.steps() and not noted.exists()
        _nothing_is_left(apart)

    def test_an_archive_that_cannot_be_read_ends_the_restore(self, apart, tmp_path, monkeypatch, mock_sre_args, capfd):
        noted = self.noting(tmp_path)
        apart.file.write_bytes(_with_machines_archive(apart.file.read_bytes(), b'not a tar at all' * 100))
        with pytest.raises(SystemExit) as ended:
            self.restore(apart)
        assert ended.value.code == 1 and "not a valid save file" in capfd.readouterr().err
        assert apart.made == [] and not noted.exists()
        _nothing_is_left(apart)

    # -- a lab part that asks for what a restore never asks: the requests are sent by the test --

    def asking(self, here, monkeypatch, requests):
        """Run the restore with a lab part that sends *requests* (each a request, or a function
        of the answers so far giving one); the answers it got."""
        answers = []

        def lab_part(steps, on_request, keep_fds=()):
            for request in requests:
                answers.append(on_request(request(answers) if callable(request) else request))
            return 'whatever'
        monkeypatch.setattr(restore_cmd, 'lab_part', lab_part)
        with open(here.file, 'rb') as f:
            do_action_restore(f)
        return answers

    @pytest.mark.parametrize('requests', [
        [_request()],                                       # a hand-over before any project has a name
        [{'step': 'name'}, {'step': 'name'}],               # a second project
        [{'step': 'name'}, {'step': 'remove', 'path': '/'}],
        [{'step': 'name'}, 'hand_over'],
        [{'step': 'name'}, None],
        [['step', 'name']],
    ])
    def test_what_it_may_not_ask(self, apart, monkeypatch, requests, capsys):
        with pytest.raises(SystemExit) as ended:
            self.asking(apart, monkeypatch, requests)
        assert ended.value.code == 1
        assert "the part that runs the lab asks for what it may not" in capsys.readouterr().err
        _nothing_is_left(apart)

    def test_a_lab_part_that_ends_without_a_project(self, apart, monkeypatch, capsys):
        with pytest.raises(SystemExit):
            self.asking(apart, monkeypatch, [{'step': 'extracted'}])
        assert "ended without a project" in capsys.readouterr().err

    def test_no_special_bit_on_its_word(self, apart, monkeypatch):
        """It asks for a set-user-id mode on a file of shared/: permission bits are all it gets."""
        def filled(answers):
            project = Path(params.sre_projects_dir) / answers[0]['running_lab_name']
            shared = Path(answers[0]['user_public_dir']) / 'shared'
            (project / 'answers').mkdir()
            shared.mkdir()
            (shared / 'tool').write_text('#!/bin/sh')
            return _request({'user_public/shared/tool': [0o6777, [0, 0]]})
        answers = self.asking(apart, monkeypatch, [{'step': 'name'}, filled])
        tool = Path(answers[0]['user_public_dir']) / 'shared' / 'tool'
        assert stat.S_IMODE(tool.stat().st_mode) == 0o777

    def test_directories_it_swapped_for_links_stop_the_hand_over(self, apart, monkeypatch, tmp_path, capsys):
        """`answers` of the new project named a directory of the host when the hand-over was
        asked: nothing is done there, and the restore ends."""
        outside = tmp_path / 'outside'
        outside.mkdir()
        (outside / 'passwd').write_text('root')
        os.chmod(outside / 'passwd', 0o600)

        def filled(answers):
            (Path(params.sre_projects_dir) / answers[0]['running_lab_name'] / 'answers').symlink_to(outside)
            return _request()
        with pytest.raises(SystemExit) as ended:
            self.asking(apart, monkeypatch, [{'step': 'name'}, filled])
        assert ended.value.code == 1
        assert "cannot give the restored files to their owners" in capsys.readouterr().err
        assert stat.S_IMODE((outside / 'passwd').stat().st_mode) == 0o600
        assert stat.S_IMODE(outside.stat().st_mode) != 0o777
        _nothing_is_left(apart)
