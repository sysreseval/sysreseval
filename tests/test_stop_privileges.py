"""
`sre stop` must undeploy with the (uid, euid, SUDO_UID) context that matches the `user`
label Kathara put on the containers at deploy time (see tests/test_state_privileges.py):
  - non-privileged lab: deployed after a permanent drop to sre   → label = sre
  - privileged lab:     deployed as root with SUDO_UID = owner    → label = owner
Kathara's undeploy filters on that label, so a mismatch silently leaves the containers
running (the project directory is removed anyway).  These tests simulate the privilege
state machine and assert on the SUDO_UID in effect at every `undeploy_lab` call.

The directories must then be removed while still root: the containers run as host root and
leave root-owned files in shared/ and in the volume dirs that the sre user cannot delete
(`sre stop` used to drop its privileges first, die with PermissionError and leave the project
dir behind).  Every removal of a directory (`project_files.remove_tree`) records the simulated
euid in effect.

The hash of the project is the one the engine gives its name, whatever a caller passes (the
`lab_hash` of `info.json`, a file the account of the engine writes).  And on a host where root is
given up before the code of a lab (`root_only_at_entry`), `sre stop` never imports the lab and
only raises root for the directories: `TestWhereRootIsGivenUpBeforeALab`.
"""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from SRE import params, project_files
from SRE.command import stop as stop_cmd
from SRE.engine import kathara_engine

RLN = '20260101000000@@@test_lab@@@em'
SRE_UID = 1100
HASH = f'hash of {RLN}'     # what the engine of these tests gives the name of the project

class _FakeNetScheme:
    def __init__(self, privileged):
        self._privileged = privileged

    def has_privileged_machines(self):
        return self._privileged

    def get_lab_hash(self):
        return pytest.fail("the hash is asked of the engine, with the name of the project")


@pytest.fixture
def privilege_simulator(monkeypatch, tmp_path):
    """Fake privilege helpers keeping a (uid, euid, sudo_uid) state machine; every
    `undeploy_lab` call records the state in effect.  Initial state: after sre.py's
    temporary drop (ruid=0, euid=sre_uid, SUDO_UID=invoking user).  `events` keeps the
    order of the removals of directories (with the euid in effect) and of the drops."""
    base = tmp_path.resolve()
    state = {'uid': 0, 'euid': SRE_UID, 'sudo_uid': '1000', 'undeploys': [], 'drops': [], 'events': [],
             'projects': base / 'pub' / 'projects', 'home_sre': base / 'home_sre'}
    state['projects'].mkdir(parents=True)
    state['home_sre'].mkdir()

    def fake_set_sudo_uid(username):
        if state['uid'] == 0 and username:
            state['sudo_uid'] = f'uid_of({username})'

    def fake_gain_privileges():
        if state['uid'] == 0:
            state['euid'] = 0

    def fake_drop_perm():
        state['uid'] = state['euid'] = SRE_UID
        state['drops'].append('permanent')
        state['events'].append(('drop', 'permanent'))

    def fake_drop_temp():
        if state['uid'] == 0:
            state['euid'] = SRE_UID
        state['drops'].append('temporary')
        state['events'].append(('drop', 'temporary'))

    real_remove_tree = project_files.remove_tree

    def recording_remove_tree(path, errors, base=None):
        if Path(path).exists():
            state['events'].append(('remove', Path(path), state['euid']))
        return real_remove_tree(path, errors, base)

    kathara = MagicMock()
    kathara.get_instance.return_value.undeploy_lab.side_effect = \
        lambda lab_hash: state['undeploys'].append((lab_hash, state['euid'], state['sudo_uid']))
    # nothing left behind by the undeploy unless a test says so (see `leftovers`)
    kathara.get_instance.return_value.get_machines_api_objects.return_value = []
    kathara.get_instance.return_value.get_links_api_objects.return_value = []
    state['kathara'] = kathara.get_instance.return_value

    monkeypatch.setattr(stop_cmd, 'set_sudo_uid_for_username', fake_set_sudo_uid)
    monkeypatch.setattr(stop_cmd, 'gain_privileges', fake_gain_privileges)
    monkeypatch.setattr(stop_cmd, 'drop_privileges_permanently', fake_drop_perm)
    monkeypatch.setattr(stop_cmd, 'drop_privileges_temporarily', fake_drop_temp)
    monkeypatch.setattr(kathara_engine, 'Kathara', kathara)
    monkeypatch.setattr(kathara_engine, 'Lab', lambda name: SimpleNamespace(hash=f'hash of {name}'))
    monkeypatch.setattr(project_files, 'remove_tree', recording_remove_tree)
    monkeypatch.setattr(params, 'sre_pub_dir', str(base / 'pub'))
    monkeypatch.setattr(params, 'sre_projects_dir', str(state['projects']))
    monkeypatch.setattr(params, 'sre_user_public_dir', str(state['home_sre']))
    return state


@pytest.fixture
def non_privileged_lab(monkeypatch):
    monkeypatch.setattr(stop_cmd, 'set_all_variables_for_action',
                        lambda running_lab_name, **_: (MagicMock(), _FakeNetScheme(privileged=False)))


def _make_project(state, rln=RLN):
    """Project dir whose `.private/user_public_dir` symlink points to a user public dir holding
    `shared/rep_root/f`, what a container leaves behind.  Returns (project dir, user public dir)."""
    proj = state['projects'] / rln
    private = proj / params.private_dir_name
    private.mkdir(parents=True)
    (proj / params.info_json_name).write_text('{}')
    user_public_dir = state['home_sre'] / params.get_abbreviated_lab_name_from_running_lab_name(rln)
    rep_root = user_public_dir / params.shared_dir_name / 'rep_root'
    rep_root.mkdir(parents=True)
    (rep_root / 'f').write_text('x')
    (private / params.user_public_dir_name).symlink_to(user_public_dir)
    return proj, user_public_dir


class TestUndeployUsers:
    def test_non_privileged_uses_sre(self):
        assert stop_cmd.undeploy_users(RLN, privileged=False) == [params.sre_user]

    def test_privileged_uses_owner(self):
        assert stop_cmd.undeploy_users(RLN, privileged=True) == ['em']

    def test_unknown_tries_both_without_duplicates(self):
        assert stop_cmd.undeploy_users(RLN, privileged=None) == [params.sre_user, 'em']
        assert stop_cmd.undeploy_users(f'20260101000000@@@lab@@@{params.sre_user}', None) == [params.sre_user]


class TestStopRunningLab:
    def test_non_privileged_lab_undeploys_as_sre(self, privilege_simulator, non_privileged_lab):
        stop_cmd.stop_running_lab(RLN)
        assert privilege_simulator['undeploys'] == [(HASH, 0, f'uid_of({params.sre_user})')]
        assert privilege_simulator['drops'] == ['permanent']

    def test_privileged_lab_undeploys_as_owner(self, privilege_simulator, monkeypatch):
        monkeypatch.setattr(stop_cmd, 'set_all_variables_for_action',
                            lambda running_lab_name, **_: (MagicMock(), _FakeNetScheme(privileged=True)))
        stop_cmd.stop_running_lab(RLN)
        assert privilege_simulator['undeploys'] == [(HASH, 0, 'uid_of(em)')]

    def test_lab_hash_only_tries_both_labels_and_keeps_privileges(self, privilege_simulator, monkeypatch):
        """pre-start-exam passes lab_hash without loading the lab: both labels are tried,
        and multi_project keeps the real uid for the next project."""
        monkeypatch.setattr(stop_cmd, 'set_all_variables_for_action',
                            lambda running_lab_name: pytest.fail("must not load the lab module"))
        stop_cmd.stop_running_lab(RLN, lab_hash=HASH, multi_project=True)
        assert privilege_simulator['undeploys'] == [(HASH, 0, f'uid_of({params.sre_user})'),
                                                    (HASH, 0, 'uid_of(em)')]
        assert privilege_simulator['drops'] == ['temporary']
        assert privilege_simulator['uid'] == 0

    @pytest.mark.parametrize('forged', ['given', '../../../etc', '', '*', 'x' * 300])
    def test_the_hash_is_the_engines_whatever_the_caller_read(self, privilege_simulator, monkeypatch, forged):
        """`stop-all`, `wipe-local` and `pre-start-exam` pass the `lab_hash` of `info.json`, a
        file the account of the engine writes, and an engine removes by its hash as root: what
        they pass only says "do not import the lab"."""
        monkeypatch.setattr(stop_cmd, 'set_all_variables_for_action',
                            lambda running_lab_name: pytest.fail("must not load the lab module"))
        state = privilege_simulator
        stop_cmd.stop_running_lab(RLN, lab_hash=forged, multi_project=True)
        assert [lab_hash for lab_hash, _, _ in state['undeploys']] == [HASH, HASH]
        state['kathara'].get_machines_api_objects.assert_called_once_with(lab_hash=HASH, all_users=True)

    def test_project_directory_removed(self, privilege_simulator, non_privileged_lab):
        proj = privilege_simulator['projects'] / RLN
        proj.mkdir(parents=True)
        assert stop_cmd.stop_running_lab(RLN) == []
        assert not proj.exists()

    def test_directories_removed_as_root_before_drop(self, privilege_simulator, non_privileged_lab):
        proj, user_public_dir = _make_project(privilege_simulator)
        assert stop_cmd.stop_running_lab(RLN) == []
        assert not proj.exists() and not user_public_dir.exists()
        assert privilege_simulator['events'] == [('remove', user_public_dir, 0),
                                                 ('remove', proj, 0),
                                                 ('drop', 'permanent')]

    def test_leftover_containers_removed_as_root_before_the_directories(self, privilege_simulator,
                                                                         non_privileged_lab):
        """A container the undeploy could not see (its `user` label does not match) is force-removed,
        still as root, after the undeploys and before the directories go; the undeploy is then
        asked once more, for the images a restore built that the container was still using."""
        state = privilege_simulator
        proj, user_public_dir = _make_project(state)
        leftover = MagicMock()
        leftover.name = 'kathara_root-x_router_hash'
        leftover.remove.side_effect = lambda **kw: state['events'].append(('leftover', leftover.name, state['euid'], kw))
        state['kathara'].get_machines_api_objects.return_value = [leftover]
        assert stop_cmd.stop_running_lab(RLN) == []
        assert len(state['undeploys']) == 2
        state['kathara'].get_machines_api_objects.assert_called_once_with(lab_hash=HASH, all_users=True)
        assert state['events'] == [('leftover', leftover.name, 0, {'v': True, 'force': True}),
                                   ('remove', user_public_dir, 0),
                                   ('remove', proj, 0),
                                   ('drop', 'permanent')]

    def test_user_public_dir_outside_home_sre_is_kept(self, privilege_simulator, non_privileged_lab, tmp_path):
        proj, user_public_dir = _make_project(privilege_simulator)
        elsewhere = tmp_path.resolve() / 'elsewhere'
        elsewhere.mkdir()
        link = proj / params.private_dir_name / params.user_public_dir_name
        link.unlink()
        link.symlink_to(elsewhere)
        assert stop_cmd.stop_running_lab(RLN) == []
        assert not proj.exists()
        assert elsewhere.is_dir() and user_public_dir.is_dir()

    @pytest.mark.parametrize('target', ['{home}/other_lab', '{home}', '{home}/test_lab/shared', '{home}/../victim',
                                        'test_lab'])
    def test_the_link_of_the_project_names_its_own_public_directory_or_nothing(self, privilege_simulator,
                                                                               non_privileged_lab, target):
        """The link is the account's to write and the removal is root's: only a directory
        `sre start` makes for this lab is removed through it."""
        state = privilege_simulator
        proj, user_public_dir = _make_project(state)
        for kept in (state['home_sre'] / 'other_lab' / 'shared', state['home_sre'].parent / 'victim'):
            kept.mkdir(parents=True)
            (kept / 'kept').write_text('kept')
        link = proj / params.private_dir_name / params.user_public_dir_name
        link.unlink()
        link.symlink_to(target.format(home=state['home_sre']))
        assert stop_cmd.stop_running_lab(RLN) == []
        assert not proj.exists()
        assert (state['home_sre'] / 'other_lab' / 'shared' / 'kept').exists()
        assert (state['home_sre'].parent / 'victim' / 'kept').exists()
        assert (user_public_dir / params.shared_dir_name / 'rep_root' / 'f').exists()

    def test_a_project_directory_that_is_a_link_is_not_followed(self, privilege_simulator, non_privileged_lab):
        """The account put a link to a directory of the host in the place of the directory of
        the project: the link goes, what it names stays."""
        state = privilege_simulator
        victim = state['home_sre'].parent / 'victim'
        (victim / params.private_dir_name).mkdir(parents=True)
        (victim / 'kept').write_text('kept')
        (state['projects'] / RLN).symlink_to(victim)
        assert stop_cmd.stop_running_lab(RLN) == []
        assert not (state['projects'] / RLN).is_symlink()
        assert (victim / 'kept').exists() and (victim / params.private_dir_name).is_dir()

    def test_removal_errors_reported_after_drop(self, privilege_simulator, non_privileged_lab, unremovable):
        proj, user_public_dir = _make_project(privilege_simulator)
        rep_root = user_public_dir / params.shared_dir_name / 'rep_root'
        unremovable.add('f')
        errors = stop_cmd.stop_running_lab(RLN)
        assert any(str(rep_root / 'f') in e for e in errors), errors
        assert (rep_root / 'f').exists()
        assert not proj.exists(), "the project dir is removed even when the user public dir cannot be"
        assert privilege_simulator['events'][-1] == ('drop', 'permanent')
        assert privilege_simulator['uid'] == SRE_UID

    def test_multi_project_keeps_root_after_error(self, privilege_simulator, monkeypatch, unremovable):
        monkeypatch.setattr(stop_cmd, 'set_all_variables_for_action',
                            lambda running_lab_name: pytest.fail("must not load the lab module"))
        proj, user_public_dir = _make_project(privilege_simulator)
        unremovable.add('f')
        errors = stop_cmd.stop_running_lab(RLN, lab_hash=HASH, multi_project=True)
        assert errors
        assert not proj.exists()
        assert privilege_simulator['drops'] == ['temporary']
        assert privilege_simulator['uid'] == 0


class TestWhereRootIsGivenUpBeforeALab:
    """A host none of whose engines needs root (`root_only_at_entry`): `sre stop` imports no
    lab, calls its engine with the rights of the account, and is root for the directories alone."""

    @pytest.fixture
    def engine(self, privilege_simulator, monkeypatch):
        state = privilege_simulator

        class Engine:
            needs_root = False

            def lab_hash(self, name):
                return f'hash of {name}'

            def undeploy(self, lab_hash):
                state['events'].append(('undeploy', lab_hash, state['euid']))

        engine = Engine()
        monkeypatch.setattr(stop_cmd, 'root_only_at_entry', lambda: True)
        monkeypatch.setattr(stop_cmd, 'engine_of_project', lambda running_lab_name: engine)
        monkeypatch.setattr(stop_cmd, 'remove_lab_leftovers', lambda lab_hash, errors, engine: state['events'].append(
            ('leftovers', lab_hash, state['euid'])))
        monkeypatch.setattr(stop_cmd, 'set_all_variables_for_action',
                            lambda running_lab_name: pytest.fail("the lab is not imported by a stop there"))
        return engine

    def test_the_engine_without_root_the_directories_with(self, privilege_simulator, engine):
        state = privilege_simulator
        proj, user_public_dir = _make_project(state)
        assert stop_cmd.stop_running_lab(RLN) == []
        assert not proj.exists() and not user_public_dir.exists()
        assert state['events'] == [('undeploy', HASH, SRE_UID), ('undeploy', HASH, SRE_UID),
                                   ('leftovers', HASH, SRE_UID),
                                   ('remove', user_public_dir, 0), ('remove', proj, 0),
                                   ('drop', 'permanent')]

    def test_a_project_whose_lab_no_longer_loads_is_stopped(self, privilege_simulator, engine):
        """(`set_all_variables_for_action` fails the test: nothing of the lab is needed.)"""
        proj, _ = _make_project(privilege_simulator)
        (proj / params.private_dir_name / 'srelab').symlink_to('/nonexistent/lab.py')
        assert stop_cmd.stop_running_lab(RLN) == []
        assert not proj.exists()

    def test_a_project_left_by_an_engine_that_needs_root_gets_root(self, privilege_simulator, engine):
        """A host that ran Kathara before: its projects are still stopped, by their engine and
        as root, without their lab being imported."""
        state = privilege_simulator
        engine.needs_root = True
        proj, user_public_dir = _make_project(state)
        assert stop_cmd.stop_running_lab(RLN) == []
        assert [event for event in state['events'] if event[0] in ('undeploy', 'leftovers')] == [
            ('undeploy', HASH, 0), ('undeploy', HASH, 0), ('leftovers', HASH, 0)]
        assert not proj.exists()

    def test_several_projects_in_one_command(self, privilege_simulator, engine):
        """`stop-all`: after the directories of a project, root is lowered again before the
        engine is asked for the next one."""
        state = privilege_simulator
        other = '20260101000001@@@test_lab@@@em'
        _make_project(state)
        (state['projects'] / other).mkdir()
        for running_lab_name in (RLN, other):
            assert stop_cmd.stop_running_lab(running_lab_name, lab_hash='read in info.json', multi_project=True) == []
        assert [event[2] for event in state['events'] if event[0] in ('undeploy', 'leftovers')] == [SRE_UID] * 6
        assert state['uid'] == 0 and state['drops'] == ['temporary', 'temporary']


class TestActionStop:
    @pytest.fixture(autouse=True)
    def _plain_stop(self, monkeypatch):
        monkeypatch.setattr(stop_cmd, 'user_not_allowed_in_exam_mode', lambda: None)
        monkeypatch.setattr(stop_cmd, 'resolve_running_lab_name', lambda partial: RLN)

    def test_exit_status_on_removal_error(self, monkeypatch, capsys):
        monkeypatch.setattr(stop_cmd, 'stop_running_lab',
                            lambda running_lab_name: ['/home/sre/x/shared/rep_root/f: Permission denied'])
        with pytest.raises(SystemExit) as e:
            stop_cmd.action_stop()
        assert e.value.code == 1
        assert 'rep_root/f: Permission denied' in capsys.readouterr().err

    def test_silent_on_success(self, monkeypatch, capsys):
        monkeypatch.setattr(stop_cmd, 'stop_running_lab', lambda running_lab_name: [])
        stop_cmd.action_stop()
        assert capsys.readouterr().err == ''
