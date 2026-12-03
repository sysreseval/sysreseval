"""
Tests that `sre save` reproduces the right uid / euid / SUDO_UID context — the
counterpart of tests/test_state_privileges.py for the save command.

`sre save` keeps the real uid at 0 for the whole capture (root must be able to read
the root-owned files the containers wrote into shared/ and mnt/) and relies on
SUDO_UID for Kathara's owner label instead of a permanent drop:
  - privileged lab:     SUDO_UID = lab owner  (containers labelled with the owner)
  - non-privileged lab: SUDO_UID = sre        (containers labelled with sre)
The effective uid is raised to 0 before the Kathara query and lowered back to sre
once the save file has been written.

On a host where root is given up before the code of a lab (`root_only_at_entry`), everything
that touches the lab runs in a child of the command that has no root at all, and the command
checks what that child says: `TestWhereRootIsGivenUpBeforeALab`.
"""
import io
import json
import os
import tarfile
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from SRE import params, save_archive, utils_privileges
from SRE.command import save as save_cmd
from SRE.engine import kathara_engine
from SRE.engine.base import MachineIds

RLN = '20260101000000@@@test_lab@@@em'


class _FakeNetScheme:
    def __init__(self, privileged, on_kathara_query):
        self._privileged = privileged
        self._on_kathara_query = on_kathara_query
        self.running_lab_name = RLN

    def has_privileged_machines(self):
        return self._privileged

    the_engine = None       # the engine of the project of a test; the stubbed Kathara one without it

    @property
    def engine(self):
        from SRE.engine import get_engine
        return self.the_engine or get_engine()

    def get_lab_from_kathara(self):
        self._on_kathara_query()
        return MagicMock(machines={'m1': MagicMock()})

    def get_lab_hash(self):
        return 'hash'


@pytest.fixture
def privilege_simulator(monkeypatch):
    """Fakes of the privilege helpers used by save.py, keeping a (uid, euid, sudo_uid)
    state machine and a snapshot log.  Initial state: after sre.py's temporary drop
    (ruid=0, euid=sre_uid, SUDO_UID=invoking user)."""
    SRE_UID = 1100
    state = {'uid': 0, 'euid': SRE_UID, 'sudo_uid': '1000', 'log': []}

    def snapshot(stage):
        state['log'].append((stage, dict(uid=state['uid'], euid=state['euid'], sudo_uid=state['sudo_uid'])))

    def fake_set_sudo_uid(username):
        if state['uid'] == 0 and username:
            state['sudo_uid'] = f'uid_of({username})'
        snapshot('set_sudo_uid')

    def fake_gain_privileges():
        if state['uid'] == 0:
            state['euid'] = 0
        snapshot('gain_privileges')

    def fake_drop_temp():
        if state['uid'] == 0:
            state['euid'] = SRE_UID
        snapshot('drop_temp')

    monkeypatch.setattr(save_cmd, 'set_sudo_uid_for_username', fake_set_sudo_uid)
    monkeypatch.setattr(save_cmd, 'gain_privileges', fake_gain_privileges)
    monkeypatch.setattr(save_cmd, 'drop_privileges_temporarily', fake_drop_temp)
    return state, snapshot


def _project(pub, data=b'{"data": 1}'):
    """The project of the tests on disk, as far as a save reads it: its data.json."""
    private = pub / 'projects' / RLN / params.private_dir_name
    private.mkdir(parents=True, exist_ok=True)
    (private / params.data_json_name).write_bytes(data)
    return private.parent


def _run_save(privileged, monkeypatch, snapshot, tmp_pub_dir):
    _project(tmp_pub_dir)
    net_scheme = _FakeNetScheme(privileged, lambda: snapshot('get_lab_from_kathara'))
    module_rvlab = MagicMock()
    module_rvlab.allow_save_restore = True
    module_rvlab.save_key = None
    module_rvlab.shared_path = False
    monkeypatch.setattr(save_cmd, 'set_all_variables_for_action',
                        lambda running_lab_name: (module_rvlab, net_scheme))
    monkeypatch.setattr(save_cmd, 'do_action_state',
                        lambda lab, state, net_scheme, project_has_directory: snapshot('do_action_state'))
    kathara = MagicMock()
    kathara.get_instance.return_value.save_lab.side_effect = \
        lambda archive_path, **kw: (snapshot('save_lab'), open(archive_path, 'wb').close())
    monkeypatch.setattr(kathara_engine, 'Kathara', kathara)
    monkeypatch.setattr(save_cmd, 'write_header', lambda out, meta: (snapshot('write_header'), 'hdr')[1])
    monkeypatch.setattr(save_cmd, 'write_payload', lambda *a, **kw: snapshot('write_payload'))

    save_cmd.do_action_save(net_scheme.running_lab_name, out_fileobj=io.BytesIO())


@pytest.mark.parametrize('privileged', [True, False])
class TestSaveWithAnEngineThatNeedsNoRoot:
    """The Podman engine: root is raised for the files only (to open the output, then to read
    the project into the payload).  The `save` state of the lab, which is code of the lab, and
    the engine run with the effective uid of the sre user, whatever the lab."""

    def run(self, privileged, monkeypatch, snapshot):
        engine = SimpleNamespace(
            needs_root=False, require_save_restore=lambda full_images=False: None,
            save=lambda path, lab_hash, filesystem_diff, temp_dir: (snapshot('engine_save'), open(path, 'wb').close()),
            machine_ids=lambda lab_hash: (snapshot('engine_machine_ids'), MachineIds([(0, 20000001, 65536)],
                                                                                    [(0, 20000001, 65536)]))[1])
        monkeypatch.setattr(_FakeNetScheme, 'the_engine', engine)
        opened = save_cmd._open_output
        monkeypatch.setattr(save_cmd, '_open_output', lambda *a: (snapshot('open_output'), opened(*a))[1])
        _run_save(privileged, monkeypatch, snapshot, self.pub)

    @pytest.fixture(autouse=True)
    def _pub(self, tmp_pub_dir):
        self.pub = tmp_pub_dir

    def test_the_lab_and_the_engine_never_run_as_root(self, privilege_simulator, monkeypatch, tmp_pub_dir, privileged):
        state, snap = privilege_simulator
        self.run(privileged, monkeypatch, snap)
        log = dict(state['log'])
        for stage in ('get_lab_from_kathara', 'do_action_state', 'engine_save', 'engine_machine_ids'):
            assert log[stage]['euid'] == 1100, f"euid is {log[stage]['euid']} at {stage}"

    def test_root_for_the_files(self, privilege_simulator, monkeypatch, tmp_pub_dir, privileged):
        state, snap = privilege_simulator
        self.run(privileged, monkeypatch, snap)
        log = dict(state['log'])
        for stage in ('open_output', 'write_header', 'write_payload'):
            assert log[stage]['euid'] == 0, f"euid is {log[stage]['euid']} at {stage}"

    def test_the_order(self, privilege_simulator, monkeypatch, tmp_pub_dir, privileged):
        state, snap = privilege_simulator
        self.run(privileged, monkeypatch, snap)
        stages = [name for name, _ in state['log']]
        assert stages == ['set_sudo_uid', 'gain_privileges', 'open_output', 'drop_temp', 'get_lab_from_kathara',
                          'do_action_state', 'engine_save', 'engine_machine_ids', 'gain_privileges', 'write_header',
                          'write_payload', 'drop_temp']
        assert all(s['uid'] == 0 for _, s in state['log']), "the real uid stays root's for the whole save"


@pytest.mark.parametrize('privileged', [True, False])
class TestSavePrivileges:

    def test_uid_never_drops(self, privilege_simulator, monkeypatch, tmp_pub_dir, privileged):
        state, snap = privilege_simulator
        _run_save(privileged, monkeypatch, snap, tmp_pub_dir)
        for stage, s in state['log']:
            assert s['uid'] == 0, f"uid dropped to {s['uid']} at {stage}"

    def test_sudo_uid_matches_container_owner(self, privilege_simulator, monkeypatch, tmp_pub_dir, privileged):
        state, snap = privilege_simulator
        _run_save(privileged, monkeypatch, snap, tmp_pub_dir)
        log = dict(state['log'])
        expected = 'uid_of(em)' if privileged else f'uid_of({params.sre_user})'
        assert log['get_lab_from_kathara']['sudo_uid'] == expected
        assert log['save_lab']['sudo_uid'] == expected

    def test_euid_root_during_capture(self, privilege_simulator, monkeypatch, tmp_pub_dir, privileged):
        state, snap = privilege_simulator
        _run_save(privileged, monkeypatch, snap, tmp_pub_dir)
        log = dict(state['log'])
        for stage in ('get_lab_from_kathara', 'do_action_state', 'save_lab', 'write_payload'):
            assert log[stage]['euid'] == 0, f"euid is {log[stage]['euid']} at {stage}"

    def test_euid_dropped_at_the_end(self, privilege_simulator, monkeypatch, tmp_pub_dir, privileged):
        state, snap = privilege_simulator
        _run_save(privileged, monkeypatch, snap, tmp_pub_dir)
        stages = [name for name, _ in state['log']]
        assert stages[-1] == 'drop_temp'
        assert state['log'][-1][1]['euid'] == 1100
        assert stages.index('set_sudo_uid') < stages.index('gain_privileges') < stages.index('get_lab_from_kathara')
        assert stages.index('write_payload') < stages.index('drop_temp')


class TestWhereRootIsGivenUpBeforeALab:
    """The lab part of the save is a child of the command (a real one here; only its change of
    uid is replaced).  The command never imports the lab, raises root for the files alone, and
    takes nothing the child says for granted."""

    @pytest.fixture
    def apart(self, monkeypatch, tmp_pub_dir, tmp_path, privilege_simulator):
        state, snapshot = privilege_simulator
        command = os.getpid()
        trace = tmp_path / 'trace'      # what the lab part did, one line per step, written by it
        project = _project(tmp_pub_dir)
        told = SimpleNamespace(state=state, trace=trace, project=project, pub=tmp_pub_dir, secret=tmp_path / 'secret',
                               needs_root=False, save_key=None, ids=MachineIds([(0, 20000001, 65536)],
                                                                               [(0, 20000001, 65536)]),
                               archive=lambda path: open(path, 'wb').write(b'the machines'))
        told.secret.write_text('a file of the host')

        def step(name):
            assert os.getpid() != command, f"{name} ran in the command itself"
            with open(trace, 'a') as f:
                f.write(name + '\n')

        def engine():
            return SimpleNamespace(
                needs_root=told.needs_root, require_save_restore=lambda full_images=False: step('require'),
                save=lambda path, lab_hash, filesystem_diff, temp_dir: (step('engine_save'), told.archive(path)),
                machine_ids=lambda lab_hash: (step('machine_ids'), told.ids)[1])

        def variables(running_lab_name):
            step('import')
            net_scheme = _FakeNetScheme(True, lambda: step('get_lab'))
            net_scheme.the_engine = engine()
            return SimpleNamespace(allow_save_restore=True, save_key=told.save_key, shared_path=True), net_scheme

        monkeypatch.setattr(save_cmd, 'lab_part_is_apart', lambda: True)
        monkeypatch.setattr(utils_privileges, 'lab_part_is_apart', lambda: True)
        monkeypatch.setattr(utils_privileges, '_drop_permanently', lambda: step('dropped for good'))
        monkeypatch.setattr(save_cmd, 'set_all_variables_for_action', variables)
        monkeypatch.setattr(save_cmd, 'do_action_state', lambda lab, state, net_scheme, project_has_directory: step(
            'save state'))
        real_header, real_payload, real_output = save_cmd.write_header, save_cmd.write_payload, save_cmd._open_output
        monkeypatch.setattr(save_cmd, '_open_output', lambda *a: (snapshot('open_output'), real_output(*a))[1])
        monkeypatch.setattr(save_cmd, 'write_header', lambda out, meta: (snapshot('write_header'),
                                                                         real_header(out, meta))[1])
        monkeypatch.setattr(save_cmd, 'write_payload', lambda *a, **kw: (snapshot('write_payload'),
                                                                         real_payload(*a, **kw))[1])
        return told

    def saved(self, **kwargs):
        out = io.BytesIO()
        save_cmd.do_action_save(RLN, out_fileobj=out, **kwargs)
        out.seek(0)
        meta, header = save_archive.read_header(out)
        return meta, out

    def test_the_lab_part_runs_in_a_child_that_gave_root_up_first(self, apart):
        self.saved()
        assert apart.trace.read_text().split('\n')[:-1] == ['dropped for good', 'import', 'require', 'get_lab',
                                                              'save state', 'engine_save', 'machine_ids']

    def test_the_command_is_root_for_the_files_alone(self, apart):
        self.saved()
        log = apart.state['log']
        assert [stage for stage, _ in log] == ['set_sudo_uid', 'gain_privileges', 'open_output', 'drop_temp',
                                               'gain_privileges', 'write_header', 'write_payload', 'drop_temp']
        assert [s['euid'] for _, s in log] == [1100, 0, 0, 1100, 0, 0, 0, 1100]

    def test_whatever_the_child_says_of_its_engine(self, apart):
        """A lab part that runs apart has no root: the command keeps none for it either."""
        apart.needs_root = True
        self.saved()
        stages = [stage for stage, _ in apart.state['log']]
        assert stages[2:5] == ['open_output', 'drop_temp', 'gain_privileges']

    def test_the_save_file_holds_what_the_child_made(self, apart, tmp_path):
        (apart.project / params.answer_dir_name).mkdir()
        (apart.project / params.answer_dir_name / 'answers.json').write_text('{"q": "a"}')
        meta, out = self.saved()
        assert (meta.running_lab_name, meta.shared_path, meta.encrypted) == (RLN, True, False)
        with tarfile.open(fileobj=out, mode='r|') as tar:
            members = {member.name: (tar.extractfile(member).read() if member.isfile() else None) for member in tar}
        assert members[params.data_json_name] == b'{"data": 1}'
        assert members[params.save_kathara_name] == b'the machines'
        assert members[f'{params.answer_dir_name}/answers.json'] == b'{"q": "a"}'

    def test_a_key_the_child_gives_encrypts_the_file(self, apart):
        apart.save_key = 'the key of the lab'
        meta, out = self.saved()
        assert meta.encrypted is True and len(bytes.fromhex(meta.kdf_salt)) == 16
        assert b'the machines' not in out.getvalue()

    @pytest.mark.parametrize('ids', [MachineIds([], []), None, 'ids', MachineIds([(0, 0, 4294967296)], [(0, 0, 1)])])
    def test_ids_of_any_shape_never_break_the_command(self, apart, ids, capsys):
        """What the child says of the ids of its machines only decides what the save file
        records of the owners: read as data, or refused in one line."""
        if isinstance(ids, MachineIds):
            apart.ids = ids
            self.saved()
            return
        apart.ids = SimpleNamespace(uids=ids, gids=ids)
        with pytest.raises(SystemExit) as ended:
            self.saved()
        assert ended.value.code == 1
        assert "what the lab says of itself cannot be read" in capsys.readouterr().err

    def test_the_archive_of_the_machines_is_never_a_link(self, apart, capsys):
        """The temporary directory is the child's to write in: a link put there in the place of
        the archive would have the command, as root, copy a file of the host into the save file
        of the student."""
        apart.archive = lambda path: os.symlink(apart.secret, path)
        out = io.BytesIO()
        with pytest.raises(SystemExit) as ended:
            save_cmd.do_action_save(RLN, out_fileobj=out)
        assert ended.value.code == 1 and "cannot read" in capsys.readouterr().err
        assert b'a file of the host' not in out.getvalue()
        assert all(s['euid'] == 1100 for stage, s in apart.state['log'] if stage == 'drop_temp')

    def test_nor_the_data_of_the_project(self, apart, capsys):
        data = apart.project / params.private_dir_name / params.data_json_name
        data.unlink()
        data.symlink_to(apart.secret)
        out = io.BytesIO()
        with pytest.raises(SystemExit):
            save_cmd.do_action_save(RLN, out_fileobj=out)
        assert "cannot read" in capsys.readouterr().err
        assert b'a file of the host' not in out.getvalue()

    def test_a_lab_that_may_not_be_saved_ends_the_command_with_its_message(self, apart, monkeypatch, capfd):
        monkeypatch.setattr(save_cmd, 'set_all_variables_for_action', lambda running_lab_name: (
            SimpleNamespace(allow_save_restore=False), _FakeNetScheme(False, lambda: None)))
        with pytest.raises(SystemExit) as ended:
            self.saved()
        assert ended.value.code == 1
        assert "save/restore is not allowed for this lab" in capfd.readouterr().err
        assert [stage for stage, _ in apart.state['log']] == ['drop_temp']      # the output was never opened

    def test_the_temporary_directory_goes_whatever_the_child_does(self, apart, monkeypatch):
        def died(running_lab_name):
            os._exit(9)
        monkeypatch.setattr(save_cmd, 'set_all_variables_for_action', died)
        with pytest.raises(SystemExit) as ended:
            self.saved()
        assert ended.value.code == 9
        assert list((apart.pub / 'tmp').iterdir()) == []

    def test_what_is_exchanged_is_json(self, apart):
        """(The names of the keys are those the command reads.)"""
        assert json.loads(json.dumps({save_cmd._SAVE_KEY: None, save_cmd._UIDS: apart.ids.uids})) == {
            'save_key': None, 'uids': [[0, 20000001, 65536]]}
