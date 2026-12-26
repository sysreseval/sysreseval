"""
Functional tests for the full SRE lab lifecycle:
  do_action_start → verify files → do_eval (various outcomes) → action_stop → verify cleanup

The test lab (tests/labs/functional_test_lab.py) has:
  - 2 machines: router, client
  - 2 steps of tests: step 1 on both machines, step 2 on router only
  - Various outcomes: pass (code 0), fail (code 1), timeout (code -1)

Kathara and Docker are not needed: Grade0.run_tests_on_machine is patched to
return predetermined exetests-format output, and the Kathara manager is the
MagicMock stub already installed by conftest.py.
"""
import errno
import io
import json
import os
import shutil
import stat
import tarfile
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, call, patch

import msgpack
import pytest
import zstandard as zstd

from SRE import params
from SRE.lib_sre import Grade0
from SRE.command.start import do_action_start
from SRE.command.eval import do_eval
from SRE.command.stop import action_stop
from SRE.command.stop_all import action_stop_all
from SRE.command.save import do_action_save, action_save
from SRE.command.restore import do_action_restore, action_restore
from SRE import save_archive


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_LAB_PATH = Path(__file__).parent / 'labs' / 'functional_test_lab.py'


def _build_exetests_output(*commands):
    """Build fake exetests output bytes in the format produced by exetests.py.

    Each element of *commands* is a (timeout, cmd, result, exit_code) tuple.
    The separator is a fixed fake UUID string.
    """
    sep = "FAKE-EXETESTS-UUID-SEPARATOR"
    parts = []
    for timeout, cmd, result, code in commands:
        parts.append(f"{timeout}:{cmd}\n2024-01-01T00:00:00\n{result}")
        parts.append(f"2024-01-01T00:00:01\n{code}")
    return (sep + "\n" + ("\n" + sep + "\n").join(parts)).encode()


def _fake_run_tests_on_machine(machine_name, machine, exetests):
    """Fake exetests runner: returns predetermined results per machine/step."""
    if machine_name == 'router' and '10:ip route' in exetests:
        # Step 1 – router: ip route passes, cat /etc/hostname passes
        output = _build_exetests_output(
            (10, 'ip route', '192.168.1.0/24 dev eth0 proto kernel scope link\n', 0),
            (5, 'cat /etc/hostname', 'router\n', 0),
        )
        return machine_name, 0, output
    elif machine_name == 'client' and '15:ping' in exetests:
        # Step 1 – client: ping fails (code 1), sleep times out (code -1)
        output = _build_exetests_output(
            (15, 'ping -c1 192.168.1.1', '', 1),
            (2, 'sleep 100', '', -1),
        )
        return machine_name, 0, output
    elif machine_name == 'router' and '10:ip addr' in exetests:
        # Step 2 – router: ip addr passes
        output = _build_exetests_output(
            (10, 'ip addr', '1: lo: <LOOPBACK,UP,LOWER_UP>\n2: eth0: <BROADCAST,UP>\n', 0),
        )
        return machine_name, 0, output
    else:
        return machine_name, 0, b'UNKNOWN-MACHINE-STEP\n'


def _read_archive(path):
    """Decompress and unpack a zstd+msgpack SRE archive."""
    dctx = zstd.ZstdDecompressor()
    with open(path, 'rb') as f:
        with dctx.stream_reader(f) as reader:
            raw = reader.read()
    return msgpack.unpackb(raw, raw=False, use_list=False, strict_map_key=False)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def functional_env(tmp_path, monkeypatch):
    """Patch all paths and mocks needed for start/eval/stop in isolation."""
    # Redirect public lab storage
    pub = tmp_path / 'pub'
    pub.mkdir()
    monkeypatch.setattr(params, 'sre_pub_dir', str(pub))
    monkeypatch.setattr(params, 'sre_projects_dir', str(pub / 'projects'))
    monkeypatch.setattr(params, 'self_grade_timestamp_dir', str(pub / 'last_self_grades'))
    monkeypatch.setattr(params, 'archive_dirs', [str(pub / 'archives')])

    # Redirect /home/sre so user-public-dir creation doesn't touch real filesystem
    home_sre = tmp_path / 'home_sre'
    home_sre.mkdir()
    monkeypatch.setattr(params, 'sre_user_public_dir', str(home_sre))

    # Allow lab files from the test fixture labs directory
    monkeypatch.setattr(params, 'authorized_src_dir', [str(_LAB_PATH.parent), '/home/etudiant'])

    # Set a non-empty username so the running_lab_name regex '^(.+)@@@(.+)@@@(.+)$'
    # matches (empty username causes resolve_running_lab_name to filter it out)
    monkeypatch.setattr(params.SRE, 'username', 'testuser')

    # Neutralise privilege-dropping functions.  When run as root on the
    # production machine, os.setuid() would permanently drop to sre_uid for
    # the rest of the pytest process, causing cleanup to fail.  Patching at
    # the command-module level is sufficient because the functions are imported
    # by name there (e.g. `from ..utils_privileges import drop_privileges_permanently`).
    noop    = lambda: None
    noop_ns = lambda net_scheme: None
    noop_u  = lambda username: None
    import SRE.command.start as _start_cmd
    import SRE.command.eval  as _eval_cmd
    import SRE.command.stop  as _stop_cmd
    monkeypatch.setattr(_start_cmd, 'drop_privileges_permanently',            noop)
    monkeypatch.setattr(_start_cmd, 'drop_privileges_permanently_if_not_needed', noop_ns)
    monkeypatch.setattr(_start_cmd, 'gain_privileges_if_needed',              noop_ns)
    monkeypatch.setattr(_start_cmd, 'set_sudo_uid_for_username',              noop_u)
    monkeypatch.setattr(_start_cmd, 'gain_privileges',                        noop)
    monkeypatch.setattr(_start_cmd, 'drop_privileges_temporarily',            noop)
    monkeypatch.setattr(_eval_cmd,  'drop_privileges_permanently',            noop)
    monkeypatch.setattr(_eval_cmd,  'drop_privileges_permanently_if_not_needed', noop_ns)
    monkeypatch.setattr(_eval_cmd,  'drop_privileges_temporarily',            noop)
    monkeypatch.setattr(_eval_cmd,  'gain_privileges_if_needed',              noop_ns)
    monkeypatch.setattr(_eval_cmd,  'set_sudo_uid_for_username',              noop_u)
    monkeypatch.setattr(_stop_cmd,  'drop_privileges_permanently',            noop)
    monkeypatch.setattr(_stop_cmd,  'gain_privileges',                        noop)
    monkeypatch.setattr(_stop_cmd,  'set_sudo_uid_for_username',              noop_u)
    monkeypatch.setattr(_stop_cmd,  'drop_privileges_temporarily',            noop)
    import SRE.command.stop_all as _stop_all_cmd
    monkeypatch.setattr(_stop_all_cmd, 'drop_privileges_permanently',         noop)
    import SRE.command.save    as _save_cmd
    import SRE.command.restore as _restore_cmd
    monkeypatch.setattr(_save_cmd,    'gain_privileges',                          noop)
    monkeypatch.setattr(_save_cmd,    'drop_privileges_temporarily',              noop)
    monkeypatch.setattr(_save_cmd,    'set_sudo_uid_for_username',                noop_u)
    monkeypatch.setattr(_restore_cmd, 'drop_privileges_permanently_if_not_needed', noop_ns)
    monkeypatch.setattr(_restore_cmd, 'drop_privileges_temporarily',              noop)
    monkeypatch.setattr(_restore_cmd, 'gain_privileges',                          noop)
    monkeypatch.setattr(_restore_cmd, 'gain_privileges_if_needed',                noop_ns)
    monkeypatch.setattr(_restore_cmd, 'set_sudo_uid_for_username',                noop_u)
    monkeypatch.setattr(params, 'save_tmp_dir', str(pub / 'tmp'))

    # Set SRE.args attributes that do_action_start reads (MagicMock auto-attributes
    # are truthy, so we must explicitly set optional ones to None/False)
    args = params.SRE.args
    args.set_flavor_name = None
    args.data_version = None
    args.data = None
    args.flavor_json = None
    args.flavor = None
    args.output = None
    args.full_images = False

    # Lab and Kathara are taken from the namespace of the engine, the one module that names
    # them: the exact mock objects every command reaches — independent of test ordering.
    # (test_net_config.py replaces sys.modules stubs, creating new mocks;
    # the engine keeps its original imports, so sys.modules may diverge.)
    from SRE.engine import kathara_engine as _engine
    _engine.Lab.return_value.hash = "fake-lab-hash-1234"

    kathara_instance = _engine.Kathara.get_instance()
    kathara_instance.save_lab.reset_mock(side_effect=True)
    kathara_instance.restore_lab.reset_mock(side_effect=True)
    kathara_instance.undeploy_lab.reset_mock()
    # the leftover sweep of rollback_project / stop sees nothing unless a test says so
    kathara_instance.get_machines_api_objects.reset_mock(return_value=True, side_effect=True)
    kathara_instance.get_links_api_objects.reset_mock(return_value=True, side_effect=True)
    kathara_instance.get_machines_api_objects.return_value = []
    kathara_instance.get_links_api_objects.return_value = []

    # Kathara finds no container for a machine: the engine then says its status is None,
    # and it is "" in info.json (the engine knows Kathara's exception by its name)
    kathara_instance.get_machine_api_object.side_effect = type('MachineNotFoundError', (Exception,), {})

    fake_lab = MagicMock()
    fake_lab.machines = {
        'router': MagicMock(),
        'client': MagicMock(),
    }
    kathara_instance.get_lab_from_api.return_value = fake_lab

    return {'pub': pub, 'home_sre': home_sre}


@pytest.fixture
def started_lab(functional_env):
    """Call do_action_start and return the running lab name."""
    do_action_start(lab_cli_arg=str(_LAB_PATH), lab_cli_arg_is_path=True)
    projects_dir = Path(params.sre_projects_dir)
    running_labs = list(projects_dir.iterdir())
    assert len(running_labs) == 1, "Exactly one project should exist after start"
    return running_labs[0].name


@pytest.fixture
def evaled_lab(started_lab):
    """Run do_eval on the started lab, return the unpacked archive dict."""
    with patch.object(Grade0, 'run_tests_on_machine',
                      side_effect=_fake_run_tests_on_machine):
        do_eval(running_lab_name=started_lab, print_result=False)

    archives_dir = Path(params.archive_dirs[0])
    archives = list(archives_dir.iterdir())
    assert len(archives) == 1, "Exactly one archive should be written after eval"
    return _read_archive(archives[0])


# ---------------------------------------------------------------------------
# Tests: project structure after start
# ---------------------------------------------------------------------------

class TestProjectStructure:

    def test_project_directory_created(self, started_lab):
        proj_dir = Path(params.sre_projects_dir) / started_lab
        assert proj_dir.is_dir()

    def test_info_json_exists(self, started_lab):
        info_path = Path(params.sre_projects_dir) / started_lab / 'info.json'
        assert info_path.exists()

    def test_info_json_machines(self, started_lab):
        info_path = Path(params.sre_projects_dir) / started_lab / 'info.json'
        info = json.loads(info_path.read_text())
        machine_names = {m['name'] for m in info['machines']}
        assert machine_names == {'router', 'client'}

    def test_export_schema_pdf_defaults_to_true_in_info_json(self, started_lab):
        """The fixture lab sets no export_schema_pdf: File → Export Schema to PDF is on by default."""
        info = json.loads((Path(params.sre_projects_dir) / started_lab / 'info.json').read_text())
        assert info['export_schema_pdf'] is True

    def test_export_schema_pdf_false_from_the_lab(self, functional_env, tmp_path, monkeypatch):
        lab = _lab_copy(tmp_path, 'nopdf.py', lambda t: t + '\nexport_schema_pdf = False\n')
        monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_path)])
        do_action_start(lab_cli_arg=str(lab), lab_cli_arg_is_path=True)
        (rln,) = _project_dirs()
        info = json.loads((Path(params.sre_projects_dir) / rln / 'info.json').read_text())
        assert info['export_schema_pdf'] is False

    def test_private_dir_exists(self, started_lab):
        private_dir = Path(params.sre_projects_dir) / started_lab / '.private'
        assert private_dir.is_dir()

    def test_data_json_exists(self, started_lab):
        data_path = Path(params.sre_projects_dir) / started_lab / '.private' / 'data.json'
        assert data_path.exists()

    def test_data_json_value(self, started_lab):
        data_path = Path(params.sre_projects_dir) / started_lab / '.private' / 'data.json'
        outer = json.loads(data_path.read_text())
        # Data0.to_json() wraps as {"__type__": "...", "data": {...}}
        assert outer['data']['value'] == 42

    def test_srelab_symlink_exists(self, started_lab):
        symlink = Path(params.sre_projects_dir) / started_lab / '.private' / 'srelab'
        assert symlink.is_symlink()
        assert symlink.resolve() == _LAB_PATH.resolve()

    def test_files_dir_exists(self, started_lab):
        files_dir = Path(params.sre_projects_dir) / started_lab / '.private' / 'files'
        assert files_dir.is_dir()

    def test_answers_dir_exists(self, started_lab):
        answers_dir = Path(params.sre_projects_dir) / started_lab / 'answers'
        assert answers_dir.is_dir()

    def test_user_public_dir_created(self, started_lab, functional_env):
        # A user-public directory named after the abbreviated lab name should exist
        home_sre = functional_env['home_sre']
        subdirs = list(home_sre.iterdir())
        assert len(subdirs) == 1
        assert subdirs[0].is_dir()


# ---------------------------------------------------------------------------
# Tests: eval grades and errors
# ---------------------------------------------------------------------------

class TestEval:

    def test_archive_written(self, evaled_lab):
        # Fixture assertion already checks this; just ensure archive is non-empty
        assert evaled_lab is not None

    def test_routing_grade(self, evaled_lab):
        """ip route returned '192.168...', code 0 → full routing grade."""
        grades = {g['title']: g for g in evaled_lab['grade_list']}
        assert grades['routing']['grade'] == 2
        assert grades['routing']['max_grade'] == 2

    def test_connectivity_grade_partial(self, evaled_lab):
        """ping returned code 1 → partial connectivity grade."""
        grades = {g['title']: g for g in evaled_lab['grade_list']}
        assert grades['connectivity']['grade'] == 1
        assert grades['connectivity']['max_grade'] == 3

    def test_slow_test_grade(self, evaled_lab):
        """sleep 100 timed out (code -1) → slow_test grade awarded."""
        grades = {g['title']: g for g in evaled_lab['grade_list']}
        assert grades['slow_test']['grade'] == 1
        assert grades['slow_test']['max_grade'] == 1

    def test_step2_grade(self, evaled_lab):
        """ip addr on step 2 returned code 0 → step2_check grade awarded."""
        grades = {g['title']: g for g in evaled_lab['grade_list']}
        assert grades['step2_check']['grade'] == 1
        assert grades['step2_check']['max_grade'] == 1

    def test_total_grade(self, evaled_lab):
        assert evaled_lab['total_grade_exo_eval'] == 5   # 2 + 1 + 1 + 1
        assert evaled_lab['total_max_exo_eval'] == 7     # 2 + 3 + 1 + 1

    def test_ping_failure_recorded_as_error(self, evaled_lab):
        """Non-zero exit from ping (no allow_error) must be in errors list."""
        errors = evaled_lab['errors']
        assert any('ping' in (e[1] if isinstance(e, (list, tuple)) else e)
                   for e in errors), f"Expected ping error, got: {errors}"

    def test_sleep_timeout_not_an_error(self, evaled_lab):
        """Timed-out sleep (allow_error=True) must NOT appear in errors list."""
        errors = evaled_lab['errors']
        assert not any('sleep' in e for e in errors), f"Unexpected sleep error: {errors}"

    def test_archive_contains_data_json(self, evaled_lab):
        outer = json.loads(evaled_lab['data_json'])
        assert outer['data']['value'] == 42

    def test_archive_running_lab_name_matches(self, started_lab, evaled_lab):
        assert evaled_lab['running_lab_name'] == started_lab


# ---------------------------------------------------------------------------
# Tests: stop removes project
# ---------------------------------------------------------------------------

class TestEvalDropsRootBeforeTheCodeOfTheLab:
    """`sre eval` of a lab with privileged machines.  An engine that needs root for them
    (Kathara) keeps it through the tests.  One that needs none (Podman): root stays in reserve
    for the bookkeeping of the command only, and is dropped for good before the grade of the lab,
    which is code of the lab, is built and run."""
    FOR_GOOD, LOWERED, RAISED, LAB = 'for good unless needed', 'lowered', 'raised if needed', 'the code of the lab'

    def steps(self, started_lab, monkeypatch, privileged, needs_root, events=None):
        import SRE.command.eval as eval_cmd
        from SRE.lib_sre import NetScheme0
        events = [] if events is None else events
        monkeypatch.setattr(eval_cmd, 'drop_privileges_permanently_if_not_needed',
                            lambda net_scheme: events.append(self.FOR_GOOD))
        monkeypatch.setattr(eval_cmd, 'drop_privileges_temporarily', lambda: events.append(self.LOWERED))
        monkeypatch.setattr(eval_cmd, 'gain_privileges_if_needed', lambda net_scheme=None: events.append(self.RAISED))
        monkeypatch.setattr(eval_cmd, 'root_needed', lambda net_scheme: privileged and needs_root)
        monkeypatch.setattr(NetScheme0, 'has_privileged_machines', lambda self: privileged)
        load = eval_cmd.set_all_variables_for_action

        def loaded(**kwargs):
            module, net_scheme = load(**kwargs)
            lab_grade = module.Grade

            class Recorded(lab_grade):
                def __init__(self, *args, **kw):
                    events.append(TestEvalDropsRootBeforeTheCodeOfTheLab.LAB)
                    super().__init__(*args, **kw)
            module.Grade = Recorded
            return module, net_scheme
        monkeypatch.setattr(eval_cmd, 'set_all_variables_for_action', loaded)
        with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
            do_eval(running_lab_name=started_lab, print_result=False)
        return events

    def test_an_engine_that_needs_no_root(self, started_lab, monkeypatch):
        events = self.steps(started_lab, monkeypatch, privileged=True, needs_root=False)
        assert events[0] == self.LOWERED, "root is kept in reserve for the bookkeeping of the command"
        assert events.index(self.FOR_GOOD) < events.index(self.LAB), "root must be gone before the code of the lab"

    def test_an_engine_that_needs_root(self, started_lab, monkeypatch):
        """As before: the drop of the start does nothing for such a lab, root is raised for the tests."""
        events = self.steps(started_lab, monkeypatch, privileged=True, needs_root=True)
        assert events[0] == self.FOR_GOOD
        assert events.index(self.LAB) < events.index(self.RAISED)

    @pytest.mark.parametrize('needs_root', [True, False])
    def test_a_plain_lab_drops_at_once(self, started_lab, monkeypatch, needs_root):
        events = self.steps(started_lab, monkeypatch, privileged=False, needs_root=needs_root)
        assert events[0] == self.FOR_GOOD and events.index(self.FOR_GOOD) < events.index(self.LAB)

    @pytest.mark.parametrize('privileged', [True, False])
    def test_on_a_host_whose_engines_need_no_root_it_goes_before_the_file_of_the_lab(self, started_lab, monkeypatch,
                                                                                    privileged):
        """`params.root_only_at_entry`: the effective uid lowered is no boundary (the file of a
        lab and lib/ are the account's, and one call takes root back).  What the evaluation
        asked root for is done first, then root is given up for good where the file of the lab
        is imported; the calls that follow are those of before, and do nothing in a process
        that is no longer root."""
        import importlib.util

        import SRE.command.eval as eval_cmd
        from SRE import utils_privileges
        REPAIR, GIVEN_UP, FILE = 'the cooldown files', 'root given up for good', 'the file of the lab'
        events = []
        find = importlib.util.spec_from_file_location

        def found(name, location=None, **kwargs):
            if name == params.srelab_py_name.removesuffix('.py'):
                events.append(FILE)
            return find(name, location, **kwargs)
        monkeypatch.setattr(importlib.util, 'spec_from_file_location', found)
        monkeypatch.setattr(eval_cmd, 'root_only_at_entry', lambda: True)
        monkeypatch.setattr(eval_cmd, 'repair_cooldown_files', lambda running_lab_name: events.append(REPAIR))
        monkeypatch.setattr(utils_privileges, 'before_lab_code', lambda: events.append(GIVEN_UP))
        self.steps(started_lab, monkeypatch, privileged=privileged, needs_root=False, events=events)
        assert events[:3] == [REPAIR, GIVEN_UP, FILE]
        assert events.count(GIVEN_UP) == 1 and events.count(REPAIR) == 1 and events.index(FILE) < events.index(self.LAB)


class TestArchiveDirCreation:
    def test_dir_created_meanwhile_by_another_evaluation(self, started_lab, monkeypatch):
        """Evaluations running at once (`sre eval-all`) may all find the archive directory
        missing: the ones that lose the race to create it must still save their archive."""
        archives_dir = Path(params.archive_dirs[0]).resolve()
        assert not archives_dir.exists()
        real_exists = Path.exists

        def exists(self, *args, **kwargs):
            if self == archives_dir and not real_exists(self):
                os.mkdir(self, 0o700)  # another evaluation creates it right after our check
                return False
            return real_exists(self, *args, **kwargs)
        monkeypatch.setattr(Path, 'exists', exists)

        with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
            do_eval(running_lab_name=started_lab, print_result=False)
        assert len(list(archives_dir.iterdir())) == 1

    def test_dir_is_created_private(self, evaled_lab):
        archives_dir = Path(params.archive_dirs[0])
        assert stat.S_IMODE(archives_dir.stat().st_mode) == 0o700

    @pytest.mark.parametrize('suffix', ['', params.archive_dir_by_day_suffix])
    def test_missing_parent_is_an_error(self, started_lab, tmp_path, monkeypatch, capsys, suffix):
        """Only the archive directory itself is created: a wrong or unmounted path is reported,
        not silently created (its parents would get a mode that depends on the umask)."""
        monkeypatch.setattr(params, 'archive_dirs', [str(tmp_path / 'missing' / 'archives') + suffix])
        with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
            do_eval(running_lab_name=started_lab, print_result=False)
        assert not (tmp_path / 'missing').exists()
        assert "can't save archive" in capsys.readouterr().err


class TestArchiveDirByDay:
    """An entry of archive_dirs ending with `@@@day`: one subdirectory per day."""

    @staticmethod
    def evaluated(rln):
        with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
            do_eval(running_lab_name=rln, print_result=False)

    def test_the_archive_is_in_the_directory_of_its_day(self, started_lab, tmp_path, monkeypatch, capsys):
        """The archive goes to the directory of the day its name starts with, both made private;
        an entry without the suffix, beside it, gets the same file as before."""
        by_day, plain = tmp_path / 'by-day', tmp_path / 'plain'
        monkeypatch.setattr(params, 'archive_dirs', [str(by_day) + params.archive_dir_by_day_suffix, str(plain)])
        self.evaluated(started_lab)
        day, = by_day.iterdir()
        archive, = day.iterdir()
        assert day.is_dir() and day.name == params.archive_day_of_name(archive.name)
        assert archive.name == params.get_archive_name(started_lab, params.get_date_from_archive_name(archive.name))
        assert stat.S_IMODE(by_day.stat().st_mode) == 0o700 and stat.S_IMODE(day.stat().st_mode) == 0o700
        assert [p.name for p in plain.iterdir()] == [archive.name]
        assert (plain / archive.name).read_bytes() == archive.read_bytes()
        assert _read_archive(archive)[params.running_lab_name_keyword] == started_lab
        assert "can't save archive" not in capsys.readouterr().err

    def test_a_day_that_has_its_directory(self, started_lab, tmp_path, monkeypatch, capsys):
        """The second evaluation of a day, or two at once (`sre eval-all`): the directory of the
        day is there, the archive is written in it and what it holds is left."""
        from datetime import datetime, timedelta
        by_day = tmp_path / 'by-day'
        monkeypatch.setattr(params, 'archive_dirs', [str(by_day) + params.archive_dir_by_day_suffix])
        by_day.mkdir(mode=0o700)
        now = datetime.now()
        for date in (now, now + timedelta(minutes=5)):          # a run across midnight
            (by_day / params.archive_day(date)).mkdir(exist_ok=True)
            (by_day / params.archive_day(date) / 'earlier.zst').write_bytes(b'kept')
        self.evaluated(started_lab)
        archive, = by_day.glob(f'*/*_{started_lab}.zst')
        assert archive.parent.name == params.archive_day_of_name(archive.name)
        assert (archive.parent / 'earlier.zst').read_bytes() == b'kept'
        assert list(by_day.glob('*.zst')) == [] and "can't save archive" not in capsys.readouterr().err

    def test_a_day_directory_that_cannot_be_used(self, started_lab, tmp_path, monkeypatch, capsys):
        """Something that is no directory under the name of the day: said with the directory
        of the day, and the other entries still get their archive."""
        from datetime import datetime, timedelta
        by_day, plain = tmp_path / 'by-day', tmp_path / 'plain'
        monkeypatch.setattr(params, 'archive_dirs', [str(by_day) + params.archive_dir_by_day_suffix, str(plain)])
        by_day.mkdir(mode=0o700)
        now = datetime.now()
        days = {params.archive_day(date) for date in (now, now + timedelta(minutes=5))}
        for day in days:
            (by_day / day).write_text('a file')
        self.evaluated(started_lab)
        err = capsys.readouterr().err
        assert any(f"can't save archive to {by_day.resolve() / day}" in err for day in days)
        assert len(list(plain.iterdir())) == 1 and sorted(p.name for p in by_day.iterdir()) == sorted(days)

    def test_the_directories_of_a_lab(self, started_lab, tmp_path, monkeypatch):
        """`archive_dirs` of the lab file follows the same rule."""
        import SRE.command.eval as eval_cmd
        own = tmp_path / 'of-the-lab'
        real = eval_cmd.set_all_variables_for_action

        def with_its_directory(**kwargs):
            module, net_scheme = real(**kwargs)
            monkeypatch.setattr(module, 'archive_dirs', [str(own) + params.archive_dir_by_day_suffix], raising=False)
            return module, net_scheme
        monkeypatch.setattr(eval_cmd, 'set_all_variables_for_action', with_its_directory)
        self.evaluated(started_lab)
        flat, = Path(params.archive_dirs[0]).iterdir()             # the one of params.py, as before
        archive, = own.glob('*/*.zst')
        assert flat.is_file() and archive.name == flat.name
        assert archive.parent.name == params.archive_day_of_name(archive.name)


class TestArchiveDirSuffixes:
    """The suffixes of an entry of archive_dirs: `@@@day`, `@@@daystart` (the day the project
    started, in its place), `@@@start` (one subdirectory per running project), and both levels.
    A real evaluation, dated the day after the project started."""

    LAYOUTS = ('@@@day', '@@@daystart', '@@@start', '@@@day@@@start', '@@@daystart@@@start', '@@@start@@@daystart')

    @pytest.fixture
    def tomorrow(self, started_lab):
        """Noon of the day after the project started (read once: the tests add to it)."""
        from datetime import datetime, timedelta
        return (datetime.now() + timedelta(days=1)).replace(hour=12, minute=0, second=0, microsecond=0)

    @staticmethod
    def evaluated(rln, monkeypatch, when):
        """An evaluation of *rln* made at *when*: the date it is saved with."""
        from datetime import datetime
        from types import SimpleNamespace
        from SRE import lib_sre

        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return when
        monkeypatch.setattr(lib_sre, 'datetime', SimpleNamespace(datetime=Clock))
        with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
            do_eval(running_lab_name=rln, print_result=False)
        return when

    @staticmethod
    def expected(rln, when, suffix) -> str:
        """Where the archive of the evaluation is, under the directory of an entry."""
        name = params.get_archive_name(rln, when)
        started, evaluated = params.archive_day_of_name(rln), params.archive_day(when)
        assert started != evaluated
        return {'': name, '@@@day': f'{evaluated}/{name}', '@@@daystart': f'{started}/{name}',
                '@@@start': f'{rln}/{name}', '@@@day@@@start': f'{evaluated}/{rln}/{name}',
                '@@@daystart@@@start': f'{started}/{rln}/{name}',
                '@@@start@@@daystart': f'{started}/{rln}/{name}'}[suffix]

    @staticmethod
    def files(directory) -> list:
        return sorted(str(p.relative_to(directory)) for p in directory.rglob('*') if p.is_file())

    def test_each_entry_gets_the_archive_where_its_suffixes_say(self, started_lab, tmp_path, monkeypatch, capsys,
                                                                tomorrow):
        """One evaluation, an entry per layout and a plain one: the same archive in each, in the
        directory of the day of the evaluation or of the start of the project, of the project,
        or of both, every directory made private."""
        suffixes = ('',) + self.LAYOUTS
        where = {suffix: tmp_path / f'entry{i}' for i, suffix in enumerate(suffixes)}
        monkeypatch.setattr(params, 'archive_dirs', [str(d) + suffix for suffix, d in where.items()])
        when = self.evaluated(started_lab, monkeypatch, tomorrow)
        content = None
        for suffix, directory in where.items():
            archive = self.expected(started_lab, when, suffix)
            assert self.files(directory) == [archive], suffix
            content = content or (directory / archive).read_bytes()
            assert (directory / archive).read_bytes() == content
            for made in (directory, *(directory / archive).parents[:archive.count('/')]):
                assert made.is_dir() and stat.S_IMODE(made.stat().st_mode) == 0o700, (suffix, made)
        assert _read_archive(where[''] / self.expected(started_lab, when, ''))[params.running_lab_name_keyword] == started_lab
        assert "can't" not in capsys.readouterr().err

    @pytest.mark.parametrize('suffix', LAYOUTS)
    def test_the_next_evaluations_of_the_project(self, started_lab, tmp_path, monkeypatch, capsys, tomorrow, suffix):
        """Directories that are there: used as they are, what they hold is left.  With the day the
        project started, or the directory of the project alone, every evaluation of the project
        is in one directory, whatever the day."""
        base = tmp_path / 'archives'
        monkeypatch.setattr(params, 'archive_dirs', [str(base) + suffix])
        from datetime import timedelta
        first = self.evaluated(started_lab, monkeypatch, tomorrow)
        one = self.expected(started_lab, first, suffix)
        kept = (base / one).parent / 'earlier.zst'
        kept.write_bytes(b'kept')
        os.chmod(kept.parent, 0o750)                                    # the administrator's: left
        second = self.evaluated(started_lab, monkeypatch, tomorrow + timedelta(minutes=5))   # the same day
        third = self.evaluated(started_lab, monkeypatch, tomorrow + timedelta(days=1))       # another one
        names = [self.expected(started_lab, when, suffix) for when in (first, second, third)]
        assert self.files(base) == sorted([*names, str(kept.relative_to(base))])
        assert stat.S_IMODE(kept.parent.stat().st_mode) == 0o750 and kept.read_bytes() == b'kept'
        together = len({os.path.dirname(name) for name in names})
        assert together == (2 if suffix in ('@@@day', '@@@day@@@start') else 1)      # two days of evaluation
        assert "can't" not in capsys.readouterr().err

    def test_the_time_of_the_day_of_a_project_directory(self, started_lab, tmp_path, monkeypatch, capsys, tomorrow):
        """An archive written in the directory of a project changes the time of that directory
        alone: the directory of the day above it is given the time of the archive (what a reader
        of the archives written since some time goes by).  No other directory is touched."""
        suffixes = ('',) + self.LAYOUTS[:5]
        where = {suffix: tmp_path / f'entry{i}' for i, suffix in enumerate(suffixes)}
        monkeypatch.setattr(params, 'archive_dirs', [str(d) + suffix for suffix, d in where.items()])
        from datetime import timedelta
        self.evaluated(started_lab, monkeypatch, tomorrow)
        long_ago = time.time() - 30 * 86400
        directories = [p for d in where.values() for p in (d, *d.rglob('*')) if p.is_dir()]
        for directory in directories:
            os.utime(directory, (long_ago, long_ago))
        touched, utime = [], os.utime
        monkeypatch.setattr(os, 'utime', lambda path, *a, **kw: (touched.append(Path(path)), utime(path, *a, **kw))[1])
        before = time.time()
        second = self.evaluated(started_lab, monkeypatch, tomorrow + timedelta(minutes=5))
        monkeypatch.setattr(os, 'utime', utime)
        days = {suffix: (where[suffix] / self.expected(started_lab, second, suffix)).parents[1]
                for suffix in ('@@@day@@@start', '@@@daystart@@@start')}
        assert [p for p in touched if tmp_path in p.parents] == [days['@@@day@@@start'], days['@@@daystart@@@start']]
        assert all(d.name != started_lab for d in days.values())
        for day in days.values():
            assert day.stat().st_mtime >= before - 2                    # (the clock of a file system is coarse)
        # the directories nothing was made in keep their time: the base of the two entries
        for suffix in days:
            assert where[suffix].stat().st_mtime == pytest.approx(long_ago, abs=2)
        assert "can't" not in capsys.readouterr().err

    def test_a_time_that_cannot_be_set(self, started_lab, tmp_path, monkeypatch, capsys, tomorrow):
        """The archive is saved all the same, and the directory is named."""
        base, utime = tmp_path / 'archives', os.utime

        def refused(path, *args, **kwargs):
            if tmp_path in Path(path).parents:
                raise PermissionError(1, 'Operation not permitted', str(path))
            return utime(path, *args, **kwargs)
        monkeypatch.setattr(params, 'archive_dirs', [str(base) + '@@@daystart@@@start', str(tmp_path / 'plain')])
        monkeypatch.setattr(os, 'utime', refused)
        when = self.evaluated(started_lab, monkeypatch, tomorrow)
        monkeypatch.setattr(os, 'utime', utime)
        archive = self.expected(started_lab, when, '@@@daystart@@@start')
        assert self.files(base) == [archive] and len(self.files(tmp_path / 'plain')) == 1
        err = capsys.readouterr().err
        day = (base / archive).parents[1]
        assert f"can't set the time of {day.resolve()} (the archive {os.path.basename(archive)} is saved there" in err
        assert "can't save archive" not in err

    @pytest.mark.parametrize('suffix, level', [('@@@start', 0), ('@@@daystart@@@start', 0), ('@@@daystart@@@start', 1),
                                               ('@@@day@@@start', 1), ('@@@daystart', 0)])
    def test_a_directory_that_cannot_be_used(self, started_lab, tmp_path, monkeypatch, capsys, tomorrow, suffix, level):
        """Something that is no directory under the name of the day or of the project: said with
        the directory that could not be used, and the other entries still get their archive."""
        base, plain = tmp_path / 'archives', tmp_path / 'plain'
        monkeypatch.setattr(params, 'archive_dirs', [str(base) + suffix, str(plain)])
        wanted = base / self.expected(started_lab, tomorrow, suffix)
        blocked = wanted.parents[::-1][len(base.parents) + 1 + level]       # the day, or the project
        blocked.parent.mkdir(parents=True, mode=0o700)
        blocked.write_text('a file')
        self.evaluated(started_lab, monkeypatch, tomorrow)
        err = capsys.readouterr().err
        assert f"can't save archive to {blocked.resolve()}" in err and "can't set the time" not in err
        assert self.files(base) == [str(blocked.relative_to(base))] and len(self.files(plain)) == 1

    def test_the_directories_of_a_lab_with_suffixes(self, started_lab, tmp_path, monkeypatch, tomorrow):
        """`archive_dirs` of the lab file follows the same rule."""
        import SRE.command.eval as eval_cmd
        own = tmp_path / 'of-the-lab'
        real = eval_cmd.set_all_variables_for_action

        def with_its_directory(**kwargs):
            module, net_scheme = real(**kwargs)
            monkeypatch.setattr(module, 'archive_dirs', [str(own) + '@@@start@@@daystart'], raising=False)
            return module, net_scheme
        monkeypatch.setattr(eval_cmd, 'set_all_variables_for_action', with_its_directory)
        when = self.evaluated(started_lab, monkeypatch, tomorrow)
        flat, = Path(params.archive_dirs[0]).iterdir()             # the one of params.py, as before
        assert flat.is_file() and self.files(own) == [self.expected(started_lab, when, '@@@daystart@@@start')]


class TestStop:

    def test_stop_removes_project_directory(self, started_lab, mock_sre_args):
        params.SRE.args.running_lab = started_lab
        action_stop()

        proj_dir = Path(params.sre_projects_dir) / started_lab
        assert not proj_dir.exists(), "Project directory must be removed after stop"

    def test_stop_removes_user_public_dir(self, started_lab, mock_sre_args, functional_env):
        params.SRE.args.running_lab = started_lab
        home_sre = functional_env['home_sre']
        action_stop()

        assert list(home_sre.iterdir()) == [], "User public dir must be removed after stop"

    def test_no_projects_remain_after_stop(self, started_lab, mock_sre_args):
        params.SRE.args.running_lab = started_lab
        action_stop()

        projects_dir = Path(params.sre_projects_dir)
        # directory itself may not exist yet if it was never created — check it's empty or gone
        if projects_dir.exists():
            assert list(projects_dir.iterdir()) == []

    def test_user_mode_stop_of_another_users_project_is_refused(self, started_lab, mock_sre_args, monkeypatch,
                                                                capsys):
        mock_sre_args.user = True
        mock_sre_args.running_lab = started_lab          # owner is 'testuser'
        monkeypatch.setattr(params.SRE, 'username', 'other')
        with pytest.raises(SystemExit):
            action_stop()
        assert 'not allowed to access project' in capsys.readouterr().err
        assert (Path(params.sre_projects_dir) / started_lab).is_dir()

    def _start_as(self, monkeypatch, *usernames):
        for username in usernames:
            monkeypatch.setattr(params.SRE, 'username', username)
            do_action_start(lab_cli_arg=str(_LAB_PATH), lab_cli_arg_is_path=True)

    def test_stop_all_privileged_removes_every_project(self, functional_env, mock_sre_args, monkeypatch):
        self._start_as(monkeypatch, 'testuser', 'bob')
        assert len(_project_dirs()) == 2
        action_stop_all()
        assert _project_dirs() == [] and list(functional_env['home_sre'].iterdir()) == []

    def test_stop_all_user_mode_keeps_other_users_projects(self, functional_env, mock_sre_args, monkeypatch):
        self._start_as(monkeypatch, 'testuser', 'root', 'bob')
        mock_sre_args.user = True
        monkeypatch.setattr(params.SRE, 'username', 'testuser')
        action_stop_all()
        assert [params.get_username_from_running_lab_name(p) for p in _project_dirs()] == ['bob']

    def test_stop_all_with_the_check_off_removes_everything(self, functional_env, mock_sre_args, monkeypatch):
        self._start_as(monkeypatch, 'testuser', 'bob')
        mock_sre_args.user = True
        monkeypatch.setattr(params.SRE, 'username', 'testuser')
        monkeypatch.setattr(params, 'check_project_owner', False)
        action_stop_all()
        assert _project_dirs() == []


# ---------------------------------------------------------------------------
# Tests: start failure leaves no project behind
# ---------------------------------------------------------------------------

class TestStartFailure:

    def test_missing_grade_class_exits(self, functional_env, tmp_path):
        """do_action_start exits cleanly when Grade class is missing."""
        bad_lab = tmp_path / 'bad_lab.py'
        bad_lab.write_text("""\
from dataclasses import dataclass
from SRE.lib_sre import Data0, NetScheme0

@dataclass(slots=True)
class Data(Data0):
    @classmethod
    def generate(cls):
        return cls()

class NetScheme(NetScheme0):
    _machine_specs = {}
    _network_specs = {}
    _topology = {}
    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
""")
        old_auth = params.authorized_src_dir
        params.authorized_src_dir = [str(tmp_path)] + old_auth
        try:
            with pytest.raises(SystemExit):
                do_action_start(lab_cli_arg=str(bad_lab), lab_cli_arg_is_path=True)
        finally:
            params.authorized_src_dir = old_auth

        projects_dir = Path(params.sre_projects_dir)
        remaining = list(projects_dir.iterdir()) if projects_dir.exists() else []
        assert remaining == [], "No project directory should remain after failed start"

    def test_missing_grade_method_exits(self, functional_env, tmp_path):
        """do_action_start exits cleanly when grade() method is missing.

        A Grade class that does NOT inherit from Grade0 and has no grade()
        triggers the check: hasattr(module_rvlab.Grade, 'grade') is False.
        """
        bad_lab = tmp_path / 'bad_lab2.py'
        bad_lab.write_text("""\
from dataclasses import dataclass
from SRE.lib_sre import Data0, NetScheme0

@dataclass(slots=True)
class Data(Data0):
    @classmethod
    def generate(cls):
        return cls()

class NetScheme(NetScheme0):
    _machine_specs = {}
    _network_specs = {}
    _topology = {}
    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)

class Grade:
    pass  # does not inherit Grade0, has no grade() method
""")
        old_auth = params.authorized_src_dir
        params.authorized_src_dir = [str(tmp_path)] + old_auth
        try:
            with pytest.raises(SystemExit):
                do_action_start(lab_cli_arg=str(bad_lab), lab_cli_arg_is_path=True)
        finally:
            params.authorized_src_dir = old_auth

        projects_dir = Path(params.sre_projects_dir)
        remaining = list(projects_dir.iterdir()) if projects_dir.exists() else []
        assert remaining == [], "No project directory should remain after failed start"


# ---------------------------------------------------------------------------
# Tests: save / restore
# ---------------------------------------------------------------------------

    def test_failure_after_deploy_removes_leftover_containers(self, functional_env, monkeypatch):
        """A failure once the containers are up (here in the initial state) must undo the deploy:
        Kathara's undeploy, which cannot see a privileged lab's containers after the permanent
        drop, plus the force-removal of whatever still carries the lab hash."""
        import SRE.command.start as _start_cmd
        from SRE.engine import kathara_engine as _engine
        kathara_instance = _engine.Kathara.get_instance()
        container, network = MagicMock(), MagicMock()
        kathara_instance.get_machines_api_objects.return_value = [container]
        kathara_instance.get_links_api_objects.return_value = [network]

        def failing_state(**kwargs):
            raise RuntimeError('boom after deploy')

        monkeypatch.setattr(_start_cmd, 'do_action_state', failing_state)
        with pytest.raises(RuntimeError, match='boom after deploy'):
            do_action_start(lab_cli_arg=str(_LAB_PATH), lab_cli_arg_is_path=True)

        # the undeploy of the rollback, then once more for the images of the lab, which the
        # container it could not see was still using (wipe.remove_lab_leftovers)
        assert kathara_instance.undeploy_lab.call_args_list == [call('fake-lab-hash-1234'),
                                                                call(lab_hash='fake-lab-hash-1234')]
        kathara_instance.get_machines_api_objects.assert_called_once_with(lab_hash='fake-lab-hash-1234', all_users=True)
        kathara_instance.get_links_api_objects.assert_called_once_with(lab_hash='fake-lab-hash-1234', all_users=True)
        container.remove.assert_called_once_with(v=True, force=True)
        network.remove.assert_called_once_with()
        projects_dir = Path(params.sre_projects_dir)
        assert not projects_dir.exists() or list(projects_dir.iterdir()) == []
        assert list(functional_env['home_sre'].iterdir()) == []


def _write_fake_kathara_tar(archive_path, **_kwargs):
    """Stand-in for Kathara.save_lab(): the archive the fork writes for the two machines of the
    fixture lab, each saved from the image the lab gives it, with one file changed."""
    _write_machines_archive(archive_path)


def _diff_bytes(files):
    """The bytes of the diff of a machine: a tar of *files* (`{name from /: bytes}`)."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w') as tar:
        for name, content in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    return out.getvalue()


def _write_machines_archive(archive_path, machines=None, save_mode='diff', more_members=(), more_keys=None):
    """Write the archive of the machines of a save as the fork does, in the file *archive_path*
    (a path or an open file).  *machines*: `{name: (image
    it was saved from, deletions, {file: bytes} of its diff or None for no diff)}`, by default
    the two machines of the fixture lab; *save_mode* `None` leaves the key out; *more_members*:
    `(name, bytes)` members added after the others; *more_keys*: keys added to the manifest."""
    if machines is None:
        machines = {name: (params.default_docker_image, [], {f'root/{name}.txt': name.encode()})
                    for name in ('router', 'client')}
    manifest = {"save_format_version": 1, "lab": {"name": "reconstructed_lab", "hash": "h"},
                "machines": [{"name": name, "meta": {"image": f"kathara_save_h:{name}"}, "interfaces": [],
                              "original_image": image, "deletions": list(deletions)}
                             for name, (image, deletions, _) in sorted(machines.items())],
                "links": []}
    if save_mode is not None:
        manifest["save_mode"] = save_mode
    manifest.update(more_keys or {})
    members = [('manifest.json', json.dumps(manifest, indent=2).encode())]
    members += [(f'images/{name}.diff.tar', _diff_bytes(files))
                for name, (_, _, files) in sorted(machines.items()) if files is not None]
    where = {'fileobj': archive_path} if hasattr(archive_path, 'write') else {'name': archive_path}
    with tarfile.open(mode='w', **where) as tar:
        for name, payload in members + list(more_members):
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))


def _with_machines_archive(save_file: bytes, inner: bytes) -> bytes:
    """The save file *save_file* (not encrypted) with *inner* as the archive of its machines."""
    magic, header, payload = save_file.split(b'\n', 2)
    out = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(payload), mode='r|') as source, tarfile.open(fileobj=out, mode='w|') as target:
        for member in source:
            if member.name == params.save_kathara_name:
                member.size = len(inner)
                target.addfile(member, io.BytesIO(inner))
            else:
                target.addfile(member, source.extractfile(member) if member.isfile() else None)
    return magic + b'\n' + header + b'\n' + out.getvalue()


@pytest.fixture
def save_restore_env(functional_env):
    from SRE.engine import kathara_engine as _engine
    kathara_instance = _engine.Kathara.get_instance()
    kathara_instance.save_lab.side_effect = _write_fake_kathara_tar
    kathara_instance.restore_lab.side_effect = lambda archive_path, lab=None, **kw: lab
    return functional_env


def _project_dirs():
    return sorted(p.name for p in Path(params.sre_projects_dir).iterdir() if '@@@' in p.name)


def _data_value(running_lab_name):
    return json.loads((Path(params.sre_projects_dir) / running_lab_name / '.private' / 'data.json').read_text())


def _lab_copy(tmp_path, name, transform):
    """Copy the fixture lab under tmp_path (which functional_env must authorize) after transforming its text."""
    text = transform(_LAB_PATH.read_text())
    dst = tmp_path / 'labs' / name
    dst.parent.mkdir(exist_ok=True)
    dst.write_text(text)
    return dst
class TestSaveRestore:

    def test_save_to_file_layout(self, save_restore_env, started_lab, tmp_path):
        proj = Path(params.sre_projects_dir) / started_lab
        (proj / 'answers' / 'answers.json').write_text('{"q1": "42"}')
        user_public = (proj / '.private' / 'user_public_dir').resolve()
        (user_public / 'hello.txt').write_text('shared file')
        (proj / '.private' / 'files' / 'host.txt').write_text('host file')

        out = tmp_path / 'p.sre'
        do_action_save(started_lab, output=str(out))

        with open(out, 'rb') as f:
            meta, _ = save_archive.read_header(f)
            dest = tmp_path / 'extracted'
            dest.mkdir()
            save_archive.extract_payload(f, str(dest))
        assert meta.lab_name == params.get_lab_name_from_running_lab_name(started_lab)
        assert meta.running_lab_name == started_lab
        assert meta.username == 'testuser'
        assert meta.encrypted is False and meta.full_images is False
        assert meta.srelab_file == str(_LAB_PATH.resolve())
        assert json.loads((dest / 'data.json').read_text())['data']['value'] == 42
        assert tarfile.is_tarfile(dest / 'kathara.tar')
        assert (dest / 'answers' / 'answers.json').read_text() == '{"q1": "42"}'
        assert (dest / 'user_public' / 'hello.txt').read_text() == 'shared file'
        assert (dest / 'files' / 'host.txt').read_text() == 'host file'
        assert not (dest / 'mnt').exists()

    def test_save_lab_called_with_hash_and_diff_mode(self, save_restore_env, started_lab, tmp_path):
        from SRE.engine import kathara_engine as _engine
        do_action_save(started_lab, out_fileobj=io.BytesIO())
        kwargs = _engine.Kathara.get_instance().save_lab.call_args.kwargs
        assert kwargs['lab_hash'] == 'fake-lab-hash-1234'
        assert kwargs['filesystem_diff'] is True

    def test_save_to_stream_and_save_state_applied(self, save_restore_env, started_lab, monkeypatch):
        import SRE.command.save as _save_cmd
        states = []
        monkeypatch.setattr(_save_cmd, 'do_action_state',
                            lambda lab, state, net_scheme, project_has_directory: states.append(state))
        buf = io.BytesIO()
        do_action_save(started_lab, out_fileobj=buf)
        assert buf.getvalue().startswith(params.save_file_magic)
        assert states == [params.save_state_name]

    def test_save_refused_without_flag(self, save_restore_env, tmp_path, monkeypatch):
        lab = _lab_copy(tmp_path, 'noflag.py', lambda t: t.replace('allow_save_restore = True', ''))
        monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_path)])
        do_action_start(lab_cli_arg=str(lab), lab_cli_arg_is_path=True)
        (rln,) = _project_dirs()
        with pytest.raises(SystemExit):
            do_action_save(rln, out_fileobj=io.BytesIO())

    def test_user_mode_refusals(self, save_restore_env, started_lab, mock_sre_args, monkeypatch):
        mock_sre_args.user = True
        mock_sre_args.running_lab = started_lab
        mock_sre_args.output = '/tmp/x.sre'
        with pytest.raises(SystemExit):
            action_save()
        mock_sre_args.output = None
        mock_sre_args.full_images = True
        with pytest.raises(SystemExit):
            action_save()
        mock_sre_args.full_images = False
        mock_sre_args.save_file = '/tmp/x.sre'
        with pytest.raises(SystemExit):        # restore must read stdin in user mode
            action_restore()

    def test_user_cannot_save_another_users_project(self, save_restore_env, started_lab,
                                                   mock_sre_args, monkeypatch, capsysbinary):
        """The ownership check of user mode (`resolve_running_lab_name`, `params.check_project_owner`)."""
        mock_sre_args.user = True
        mock_sre_args.running_lab = started_lab          # owner is 'testuser'
        monkeypatch.setattr(params.SRE, 'username', 'someone_else')
        with pytest.raises(SystemExit):
            action_save()
        out, err = capsysbinary.readouterr()
        assert b'not allowed to access project' in err and not out.startswith(params.save_file_magic)

    def test_check_project_owner_off_restores_the_old_behaviour(self, save_restore_env, started_lab,
                                                               mock_sre_args, monkeypatch, capsysbinary):
        mock_sre_args.user = True
        mock_sre_args.running_lab = started_lab
        monkeypatch.setattr(params.SRE, 'username', 'someone_else')
        monkeypatch.setattr(params, 'check_project_owner', False)
        action_save()
        assert capsysbinary.readouterr().out.startswith(params.save_file_magic)

    def test_user_can_save_a_project_started_by_root(self, save_restore_env, mock_sre_args, monkeypatch,
                                                    capsysbinary):
        """A project started by root (`sre start -p ...`) stays savable from the GUI, which runs
        `sre-wrapper save` as the logged-in user: root's projects are everybody's."""
        monkeypatch.setattr(params.SRE, 'username', 'root')
        do_action_start(lab_cli_arg=str(_LAB_PATH), lab_cli_arg_is_path=True)
        (rln,) = _project_dirs()
        mock_sre_args.user = True
        mock_sre_args.running_lab = rln
        monkeypatch.setattr(params.SRE, 'username', 'someone_else')
        action_save()
        assert capsysbinary.readouterr().out.startswith(params.save_file_magic)

    def test_restore_of_path_lab_inside_lab_dir_allowed_in_user_mode(self, save_restore_env, tmp_lab_dir,
                                                                     tmp_path, mock_sre_args, monkeypatch):
        """`sre start -p /opt/sre/lab/x/lab.py` names the lab by its absolute path; a save of
        such a project is restored like the lab `x/lab.py`, so students can restore it too."""
        lab = tmp_lab_dir / 'x' / 'lab.py'
        lab.parent.mkdir()
        lab.write_text(_LAB_PATH.read_text())
        monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_lab_dir)])
        do_action_start(lab_cli_arg=str(lab), lab_cli_arg_is_path=True)
        (rln,) = _project_dirs()
        assert params.get_lab_name_from_running_lab_name(rln).startswith('@')
        out = tmp_path / 'p.sre'
        do_action_save(rln, output=str(out))

        mock_sre_args.user = True
        with open(out, 'rb') as f:
            new_rln = do_action_restore(f)
        assert _project_dirs() == sorted([rln, new_rln])
        assert params.get_lab_name_from_running_lab_name(new_rln) == 'x@lab.py'
        assert (Path(params.sre_projects_dir) / new_rln / '.private' / 'srelab').resolve() == lab.resolve()

    def test_restore_creates_new_project(self, save_restore_env, started_lab, tmp_path, monkeypatch):
        from SRE.engine import kathara_engine as _engine
        import SRE.command.start as _start_cmd
        proj = Path(params.sre_projects_dir) / started_lab
        (proj / 'answers' / 'answers.json').write_text('{"q1": "42"}')
        out = tmp_path / 'p.sre'
        do_action_save(started_lab, output=str(out))

        states = []
        real = _start_cmd.do_action_state
        monkeypatch.setattr(_start_cmd, 'do_action_state',
                            lambda **kw: (states.append(kw['state']), real(**kw)))
        with open(out, 'rb') as f:
            new_rln = do_action_restore(f)

        assert new_rln != started_lab
        assert _project_dirs() == sorted([started_lab, new_rln])
        assert params.get_username_from_running_lab_name(new_rln) == 'testuser'
        assert _data_value(new_rln) == _data_value(started_lab)
        new_proj = Path(params.sre_projects_dir) / new_rln
        answers = new_proj / 'answers' / 'answers.json'
        assert answers.read_text() == '{"q1": "42"}'
        assert stat.S_IMODE(answers.stat().st_mode) == 0o666
        assert stat.S_IMODE((new_proj / 'answers').stat().st_mode) == 0o777
        info = json.loads((new_proj / 'info.json').read_text())
        assert info['allow_save_restore'] is True
        assert (new_proj / '.private' / 'srelab').resolve() == _LAB_PATH.resolve()
        assert (new_proj / '.private' / 'user_public_dir').resolve().is_dir()
        call = _engine.Kathara.get_instance().restore_lab.call_args
        assert os.path.basename(call.args[0]) != params.save_kathara_name     # never the archive of the file
        assert call.kwargs['lab'] is not None
        assert states == [params.restore_state_name]

    def test_restore_keeps_the_new_project_closed_until_its_files_are_in_place(self, save_restore_env, tmp_path,
                                                                               monkeypatch):
        """answers/ and shared/ of a running project are open to everybody.  A restore made them
        so before it copied the saved files in (as the sre account) and changed their owners (as
        root): a link planted there meanwhile sent the copy, or the change of owner, somewhere
        else.  They are now closed from their creation until the files have their owners."""
        import SRE.command.restore as _restore_cmd
        lab = _lab_copy(tmp_path, 'shared.py', lambda t: t + '\nshared_path = True\n')
        monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_path)])
        do_action_start(lab_cli_arg=str(lab), lab_cli_arg_is_path=True)
        (rln,) = _project_dirs()
        proj = Path(params.sre_projects_dir) / rln
        shared = (proj / '.private' / 'user_public_dir').resolve() / params.shared_dir_name
        assert stat.S_IMODE(shared.stat().st_mode) == 0o777      # a started project: open at once
        (shared / 'sub').mkdir()
        (shared / 'sub' / 'capture.pcap').write_bytes(b'pcap')
        (proj / 'answers' / 'answers.json').write_text('{"q1": "42"}')
        out = tmp_path / 'p.sre'
        do_action_save(rln, output=str(out))

        seen = {}

        def modes(step, setup):
            seen[step] = (stat.S_IMODE(os.stat(params.answers_dir(setup.running_lab_name)).st_mode),
                          stat.S_IMODE(os.stat(setup.shared_dir).st_mode))
        real_copy, real_hand_over = _restore_cmd._copy_saved_project_files, _restore_cmd._hand_over_restored_files
        monkeypatch.setattr(_restore_cmd, '_copy_saved_project_files',
                            lambda tmp, setup: (modes('before the copy', setup), real_copy(tmp, setup),
                                                modes('after the copy', setup)))
        monkeypatch.setattr(_restore_cmd, '_hand_over_restored_files',
                            lambda project, public, saved, ids: (seen.__setitem__('ids', ids),
                                                                 real_hand_over(project, public, saved, ids)))
        with open(out, 'rb') as f:
            new_rln = do_action_restore(f)
        assert seen['before the copy'] == seen['after the copy'] == (0o700, 0o700)
        assert seen['ids'].to_host(33, 4) == (33, 4)     # Kathara: its machines have the ids of the host
        new_proj = Path(params.sre_projects_dir) / new_rln
        new_shared = (new_proj / '.private' / 'user_public_dir').resolve() / params.shared_dir_name
        assert stat.S_IMODE(new_shared.stat().st_mode) == 0o777
        assert stat.S_IMODE((new_proj / 'answers').stat().st_mode) == 0o777
        assert stat.S_IMODE((new_proj / 'answers' / 'answers.json').stat().st_mode) == 0o666
        assert (new_shared / 'sub' / 'capture.pcap').read_bytes() == b'pcap'

    def test_restore_rollback_on_failure(self, save_restore_env, started_lab, tmp_path):
        from SRE.engine import kathara_engine as _engine
        out = tmp_path / 'p.sre'
        do_action_save(started_lab, output=str(out))
        kathara_instance = _engine.Kathara.get_instance()
        kathara_instance.restore_lab.side_effect = RuntimeError('boom')
        home_before = sorted(p.name for p in Path(params.sre_user_public_dir).iterdir())
        with open(out, 'rb') as f, pytest.raises(RuntimeError):
            do_action_restore(f)
        assert _project_dirs() == [started_lab]
        assert sorted(p.name for p in Path(params.sre_user_public_dir).iterdir()) == home_before
        kathara_instance.undeploy_lab.assert_called_once()

    def test_restore_absolute_path_lab_refused_in_user_mode(self, save_restore_env, started_lab,
                                                            tmp_path, mock_sre_args):
        out = tmp_path / 'p.sre'
        do_action_save(started_lab, output=str(out))
        mock_sre_args.user = True
        with open(out, 'rb') as f, pytest.raises(SystemExit):
            do_action_restore(f)
        assert _project_dirs() == [started_lab]

    def test_encrypted_roundtrip(self, save_restore_env, tmp_path, monkeypatch):
        pytest.importorskip('cryptography')
        monkeypatch.setattr(params, 'save_kdf_iterations', 1000)
        lab = _lab_copy(tmp_path, 'keyed.py', lambda t: t + '\nsave_key = "s3cret"\n')
        monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_path)])
        do_action_start(lab_cli_arg=str(lab), lab_cli_arg_is_path=True)
        (rln,) = _project_dirs()
        out = tmp_path / 'p.sre'
        do_action_save(rln, output=str(out))

        blob = out.read_bytes()
        with open(out, 'rb') as f:
            meta, _ = save_archive.read_header(f)
        assert meta.encrypted is True and meta.kdf_salt
        assert b'data.json' not in blob.split(b'\n', 2)[2]

        with open(out, 'rb') as f:
            new_rln = do_action_restore(f)
        assert _project_dirs() == sorted([rln, new_rln])
        assert _data_value(new_rln) == _data_value(rln)

        # the lab's key changed → the file cannot be restored any more
        lab.write_text(lab.read_text().replace('"s3cret"', '"other"'))
        with open(out, 'rb') as f, pytest.raises(SystemExit):
            do_action_restore(f)
        assert _project_dirs() == sorted([rln, new_rln])

    def _keyed_lab_in_lab_dir(self, tmp_lab_dir, monkeypatch, key):
        """A lab inside params.lab_dir (so that user-mode restore reaches the key checks)."""
        lab = tmp_lab_dir / 'keyed' / 'lab.py'
        lab.parent.mkdir()
        lab.write_text(_LAB_PATH.read_text() + (f'\nsave_key = "{key}"\n' if key else ''))
        monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_lab_dir)])
        do_action_start(lab_cli_arg=str(lab), lab_cli_arg_is_path=True)
        (rln,) = _project_dirs()
        return lab, rln

    def test_cleartext_file_for_keyed_lab_accepted_by_privileged_with_warning(self, save_restore_env, tmp_lab_dir,
                                                                             tmp_path, monkeypatch, capsys):
        lab, rln = self._keyed_lab_in_lab_dir(tmp_lab_dir, monkeypatch, key=None)
        out = tmp_path / 'p.sre'
        do_action_save(rln, output=str(out))            # cleartext (no key yet)
        lab.write_text(lab.read_text() + '\nsave_key = "s3cret"\n')
        with open(out, 'rb') as f:
            do_action_restore(f)
        assert len(_project_dirs()) == 2
        assert 'warning: restoring a cleartext save file' in capsys.readouterr().err

    def test_cleartext_file_for_keyed_lab_refused_in_user_mode(self, save_restore_env, tmp_lab_dir, tmp_path,
                                                               monkeypatch, mock_sre_args, capsys):
        lab, rln = self._keyed_lab_in_lab_dir(tmp_lab_dir, monkeypatch, key=None)
        out = tmp_path / 'p.sre'
        do_action_save(rln, output=str(out))            # cleartext (no key yet)
        lab.write_text(lab.read_text() + '\nsave_key = "s3cret"\n')
        mock_sre_args.user = True
        with open(out, 'rb') as f, pytest.raises(SystemExit):
            do_action_restore(f)
        assert 'only accepts encrypted save files' in capsys.readouterr().err
        assert _project_dirs() == [rln]

    def test_encrypted_file_refused_when_lab_has_no_key(self, save_restore_env, tmp_lab_dir, tmp_path,
                                                         monkeypatch, capsys):
        pytest.importorskip('cryptography')
        monkeypatch.setattr(params, 'save_kdf_iterations', 1000)
        lab, rln = self._keyed_lab_in_lab_dir(tmp_lab_dir, monkeypatch, key='s3cret')
        out = tmp_path / 'p.sre'
        do_action_save(rln, output=str(out))            # encrypted
        lab.write_text(lab.read_text().replace('save_key = "s3cret"', ''))
        with open(out, 'rb') as f, pytest.raises(SystemExit):
            do_action_restore(f)
        assert 'encrypted but the lab defines no save_key' in capsys.readouterr().err
        assert _project_dirs() == [rln]

    def test_lifecycle_states_not_listed_in_debug_info(self, started_lab):
        info = json.loads((Path(params.sre_projects_dir) / started_lab / 'info.json').read_text())
        assert not set(params.lifecycle_state_names) & set(info['admin_only_states'])
        assert not set(params.lifecycle_state_names) & set(info['user_allowed_states'])


# ---------------------------------------------------------------------------
# Tests: instructor mode
# ---------------------------------------------------------------------------

_INSTRUCTOR_LAB_PATH = Path(__file__).parent / 'labs' / 'instructor_test_lab.py'


@pytest.fixture
def instructor_env(functional_env, mock_sre_args, monkeypatch):
    """functional_env for the instructor-mode commands.  The projects are not debug projects
    (an unset flag of the MagicMock args is truthy)."""
    import SRE.command.instructor_mode as _instructor_cmd
    import SRE.command.state as _state_cmd
    monkeypatch.setattr(_instructor_cmd, 'drop_privileges_permanently_if_not_needed', lambda net_scheme: None)
    monkeypatch.setattr(_instructor_cmd, 'set_sudo_uid_for_username', lambda username: None)
    monkeypatch.setattr(_state_cmd, 'drop_privileges_permanently_if_not_needed', lambda net_scheme: None)
    monkeypatch.setattr(_state_cmd, 'gain_privileges_if_needed', lambda net_scheme: None)
    monkeypatch.setattr(_state_cmd, 'set_sudo_uid_for_username', lambda username: None)
    monkeypatch.setattr(_state_cmd, 'drop_privileges_temporarily', lambda: None)
    mock_sre_args.debug_project = False
    return functional_env


def _start_instructor_lab(instructor_mode: bool, lab: Path = _INSTRUCTOR_LAB_PATH) -> str:
    before = set(_project_dirs()) if Path(params.sre_projects_dir).is_dir() else set()
    do_action_start(lab_cli_arg=str(lab), lab_cli_arg_is_path=True, instructor_mode=instructor_mode)
    (running_lab_name,) = set(_project_dirs()) - before
    return running_lab_name


def _instructor_lab_copy(tmp_path, monkeypatch, name: str, transform=lambda text: text) -> Path:
    """A copy of the instructor fixture lab under tmp_path (a lab of its own: another project
    name, a file the test may edit), its text passed through *transform*."""
    if str(tmp_path) not in params.authorized_src_dir:
        monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_path)])
    lab = tmp_path / 'labs' / name
    lab.parent.mkdir(exist_ok=True)
    lab.write_text(transform(_INSTRUCTOR_LAB_PATH.read_text()))
    return lab


def _replace_once(text: str, old: str, new: str) -> str:
    assert text.count(old) == 1, old
    return text.replace(old, new)


_LAB_IMPORT = "from SRE.lib_sre import Data0, NetScheme0, Grade0, instructor, make_tr\n"
_LAB_GRADE = "class Grade(Grade0):\n    def grade(self):\n        super().grade()\n"
# texts built while the lab module is imported: a title, and the description of a state
_MODULE_LEVEL_TEXTS = ("title = instructor('SECRET title ') + 'Lab'\n"
                       "allow_user_states = True\n")
_STATE_WITH_INSTRUCTOR_TEXT = ("    @sre_state(user_allowed=True, description=instructor('SECRET state ') + 'Apply')\n"
                               "    def fix(self):\n"
                               "        pass\n\n\n")


def _with_module_level_instructor_texts(text: str) -> str:
    text = _replace_once(text, _LAB_IMPORT,
                         _LAB_IMPORT.replace("make_tr", "make_tr, sre_state") + _MODULE_LEVEL_TEXTS)
    return _replace_once(text, _LAB_GRADE, _STATE_WITH_INSTRUCTOR_TEXT + _LAB_GRADE)


def _forcing_the_instructor_flag(text: str) -> str:
    """The lab made to produce instructor fragments whatever the mode of its project: it turns
    the flag on itself when it is imported, in NetScheme.__init__ and in grade()."""
    force = "set_instructor_context(True)\n"
    text = _replace_once(text, _LAB_IMPORT,
                         _LAB_IMPORT.replace("make_tr", "make_tr, sre_state")
                         + "from SRE.instructor_text import set_instructor_context\n" + force
                         + _MODULE_LEVEL_TEXTS)
    init = "        super().__init__(data=data, running_lab_name=running_lab_name)\n"
    text = _replace_once(text, init, init + "        " + force)
    return _replace_once(text, _LAB_GRADE, _STATE_WITH_INSTRUCTOR_TEXT + _LAB_GRADE + "        " + force)


_LAB_STATES = ("    @sre_state(user_allowed=True, description='Break the route')\n"
               "    def broken(self):\n"
               "        pass\n\n"
               "    @sre_state(description='Apply the solution')\n"
               "    def final(self):\n"
               "        pass\n\n\n")


def _with_states(allow_user_states: bool):
    """The lab with a user-allowed state (`broken`) and one reserved to privileged users (`final`)."""
    def transform(text: str) -> str:
        text = _replace_once(text, _LAB_IMPORT,
                             _LAB_IMPORT.replace("make_tr", "make_tr, sre_state")
                             + ("allow_user_states = True\n" if allow_user_states else ""))
        return _replace_once(text, _LAB_GRADE, _LAB_STATES + _LAB_GRADE)
    return transform


def _apply_state(running_lab_name: str, state: str):
    from SRE.command.state import action_state
    params.SRE.args.running_lab = running_lab_name
    params.SRE.args.state = state
    action_state()


def _raw_info(running_lab_name: str) -> str:
    return (Path(params.sre_projects_dir) / running_lab_name / 'info.json').read_text()


def _info(running_lab_name: str) -> dict:
    return json.loads((Path(params.sre_projects_dir) / running_lab_name / 'info.json').read_text())


def _info_texts(info: dict) -> list:
    """Every lab text of info.json a student can read."""
    texts = [info['title'], info['informations']]
    for question in info['questions']:
        texts += [question['title'], question['description']]
    return texts


def _instructor_marker(running_lab_name: str) -> Path:
    return Path(params.instructor_mode_marker_filename(running_lab_name))


class TestInstructorMode:

    def test_normal_project_holds_no_instructor_text(self, instructor_env):
        from SRE.instructor_text import has_instructor
        rln = _start_instructor_lab(False)
        info = _info(rln)
        assert info['instructor_mode'] is False
        assert not _instructor_marker(rln).exists()
        assert not any(has_instructor(text) for text in _info_texts(info))
        raw = (Path(params.sre_projects_dir) / rln / 'info.json').read_text()
        for secret in ('Solution', 'expected', 'attendu', 'Any notation', 'The mask is 24'):
            assert secret not in raw
        assert 'Configure the default route' in info['informations']['en']
        assert info['questions'][0]['title'] == {'en': 'Gateway', 'fr': 'Passerelle'}
        assert not Path(params.operations_log_filename(rln)).exists()

    def test_instructor_project_keeps_the_instructor_text(self, instructor_env):
        from SRE.instructor_text import has_instructor, strip_instructor, unwrap_instructor
        rln = _start_instructor_lab(True)
        info = _info(rln)
        assert info['instructor_mode'] is True and info['debug_project'] is False
        marker = _instructor_marker(rln)
        assert marker.exists() and stat.S_IMODE(marker.stat().st_mode) == 0o600
        assert has_instructor(info['informations'])
        assert '## Solution' in unwrap_instructor(info['informations']['en'])
        assert 'Solution' not in strip_instructor(info['informations']['en'])
        question = info['questions'][0]
        assert unwrap_instructor(question['title']) == {'en': 'Gateway (expected: 10.0.0.1)',
                                                        'fr': 'Passerelle (attendu : 10.0.0.1)'}
        assert strip_instructor(question['title']) == {'en': 'Gateway', 'fr': 'Passerelle'}
        assert has_instructor(info['questions'][1]['description'])

    def test_debug_project_keeps_the_instructor_text(self, instructor_env, mock_sre_args, tmp_path, monkeypatch):
        """A debug project is not in instructor mode but its info.json holds the instructor
        texts too (the GUI shows the "Instructor mode" button on it)."""
        from SRE.instructor_text import has_instructor, strip_instructor, unwrap_instructor
        normal = _start_instructor_lab(False, _instructor_lab_copy(tmp_path, monkeypatch, 'normal.py'))
        hashes = [q['question_hash'] for q in _info(normal)['questions']]
        mock_sre_args.debug_project = True
        rln = _start_instructor_lab(False)
        info = _info(rln)
        assert info['debug_project'] is True and info['instructor_mode'] is False
        assert not _instructor_marker(rln).exists()
        assert has_instructor(info['informations'])
        assert '## Solution' in unwrap_instructor(info['informations']['en'])
        assert 'Solution' not in strip_instructor(info['informations']['en'])
        question = info['questions'][0]
        assert unwrap_instructor(question['title']) == {'en': 'Gateway (expected: 10.0.0.1)',
                                                        'fr': 'Passerelle (attendu : 10.0.0.1)'}
        assert has_instructor(info['questions'][1]['description'])
        # same hashes as the normal project: the answers do not depend on the kind of project
        assert [q['question_hash'] for q in info['questions']] == hashes

    def test_numbered_course_is_resolved_in_both_modes(self, instructor_env, tmp_path, monkeypatch):
        """The SRE.informations markers of the course and of the questions are resolved in
        info.json (save_lab_info), with the same numbers in and out of the instructor mode: a
        section numbered inside an instructor() fragment is dropped."""
        from SRE.informations import has_markers
        from SRE.instructor_text import strip_instructor, unwrap_instructor

        def transform(text):
            text = _replace_once(text, 'from SRE.lib_sre import Data0, NetScheme0, Grade0, instructor, make_tr',
                                 'from SRE.lib_sre import Data0, NetScheme0, Grade0, instructor, make_tr, no_tr, info_subtitle, info_toc')
            text = _replace_once(text, '        self.informations = instructor(tr("""\n            ## Solution',
                                 '        self.informations = no_tr("## Lab\\n") + info_toc() + instructor(tr("""\n'
                                 '            ### @@sec@@ Solution (see @@ref:route@@)')
            text = _replace_once(text, '            ## Solution\n            Lancer',
                                 '            ### @@sec@@ Solution (see @@ref:route@@)\n            Lancer')
            text = _replace_once(text, '            """)) + tr("""\n            Configure the default route of the client.',
                                 '            """)) + info_subtitle(tr("Route", fr="Route"), tag="route") + tr("""\n'
                                 '            Configure the default route of the client (@@ref:route:title@@).')
            return _replace_once(text, 'description=tr("Which gateway does the client use?")',
                                 'description=tr("Which gateway does the client use (section @@ref:route@@)?")')

        # two copies: two projects started in the same second would share their name
        infos = [_info(_start_instructor_lab(mode, _instructor_lab_copy(tmp_path, monkeypatch, name, transform)))
                 for mode, name in ((False, 'numbered.py'), (True, 'numbered_instructor.py'))]
        for info in infos:
            assert not any(has_markers(unwrap_instructor(text)) for text in _info_texts(info))
            course = strip_instructor(info['informations']['en'])
            assert '- [1. Route](#route)\n' in course
            assert '## <a id="route"></a>1. Route' in course
            assert 'Configure the default route of the client ([1. Route](#route)).' in course
            assert '1.1' not in course
            assert strip_instructor(info['questions'][0]['description']['en']) == 'Which gateway does the client use (section 1)?'
        secret = unwrap_instructor(infos[1]['informations']['en'])
        assert '### Solution (see [1](#route))' in secret and '1.1' not in secret

    def test_instructor_project_logs_the_states_only(self, instructor_env):
        rln = _start_instructor_lab(True)
        log_path = Path(params.operations_log_filename(rln))
        assert log_path.read_text().rstrip('\n').endswith('  state initial')
        with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
            do_eval(running_lab_name=rln, print_result=False)
        assert 'evaluation' not in log_path.read_text()
        # a project that is also a debug project logs its evaluations
        Path(params.debug_project_marker_filename(rln)).touch()
        with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
            do_eval(running_lab_name=rln, print_result=False)
        assert '  evaluation\n' in log_path.read_text()

    def test_set_and_remove_on_a_running_project(self, instructor_env, mock_sre_args):
        from SRE.command.instructor_mode import action_remove_instructor_mode, action_set_instructor_mode
        from SRE.instructor_text import has_instructor
        rln = _start_instructor_lab(False)
        hashes = [q['question_hash'] for q in _info(rln)['questions']]
        mock_sre_args.running_lab = rln

        action_set_instructor_mode()
        info = _info(rln)
        assert _instructor_marker(rln).exists() and info['instructor_mode'] is True
        assert has_instructor(info['informations']) and has_instructor(info['questions'][0]['title'])
        # the answers stay attached: same hashes in both modes
        assert [q['question_hash'] for q in info['questions']] == hashes
        action_set_instructor_mode()   # idempotent
        assert _info(rln)['instructor_mode'] is True

        log_path = Path(params.operations_log_filename(rln))
        log_path.write_text('=== t  state final\n')
        action_remove_instructor_mode()
        info = _info(rln)
        assert not _instructor_marker(rln).exists() and info['instructor_mode'] is False
        assert not any(has_instructor(text) for text in _info_texts(info))
        assert [q['question_hash'] for q in info['questions']] == hashes
        assert not log_path.exists()
        action_remove_instructor_mode()   # idempotent
        assert _info(rln)['instructor_mode'] is False

    def test_remove_keeps_the_log_and_the_texts_of_a_debug_project(self, instructor_env, mock_sre_args):
        from SRE.command.instructor_mode import action_remove_instructor_mode
        from SRE.instructor_text import has_instructor
        rln = _start_instructor_lab(True)
        Path(params.debug_project_marker_filename(rln)).touch()
        mock_sre_args.running_lab = rln
        action_remove_instructor_mode()
        assert Path(params.operations_log_filename(rln)).exists()
        assert _info(rln)['instructor_mode'] is False and _info(rln)['debug_project'] is True
        assert has_instructor(_info(rln)['informations'])

    def test_restore_takes_the_mode_from_its_flag_only(self, instructor_env, save_restore_env, tmp_path):
        from SRE.instructor_text import has_instructor
        rln = _start_instructor_lab(True)
        out = tmp_path / 'p.sre'
        do_action_save(rln, output=str(out))
        with open(out, 'rb') as f:
            plain = do_action_restore(f)
        assert not _instructor_marker(plain).exists()
        assert _info(plain)['instructor_mode'] is False
        assert not any(has_instructor(text) for text in _info_texts(_info(plain)))
        with open(out, 'rb') as f:
            restored = do_action_restore(f, instructor_mode=True)
        assert restored not in (rln, plain)
        assert _instructor_marker(restored).exists()
        assert _info(restored)['instructor_mode'] is True and has_instructor(_info(restored)['informations'])

    def test_debug_web_project_is_a_debug_project(self, instructor_env, mock_sre_args, capsys):
        """--debug-web-project (what the web agent runs): the debug marker like --debug-project;
        refused with --path / --debug-project and in user mode."""
        from SRE.command.start import action_start
        mock_sre_args.debug_web_project = True
        rln = _start_instructor_lab(False)
        info = _info(rln)
        assert info['debug_project'] is True and info['instructor_mode'] is False
        assert Path(params.debug_project_marker_filename(rln)).exists() and not _instructor_marker(rln).exists()
        mock_sre_args.lab = str(_INSTRUCTOR_LAB_PATH)
        mock_sre_args.xauth_file = None
        mock_sre_args.path = False
        for flag in ('path', 'debug_project'):
            setattr(mock_sre_args, flag, True)
            with pytest.raises(SystemExit):
                action_start()
            assert '--debug-web-project and --path/--debug-project are mutually exclusive' in capsys.readouterr().err
            setattr(mock_sre_args, flag, False)
        mock_sre_args.user = True
        with pytest.raises(SystemExit):
            action_start()
        assert '--debug-web-project is not available in user mode' in capsys.readouterr().err
        assert _project_dirs() == [rln]

    def test_user_mode_refusals(self, instructor_env, mock_sre_args, capsys):
        from SRE.command.instructor_mode import action_remove_instructor_mode, action_set_instructor_mode
        from SRE.command.start import action_start
        rln = _start_instructor_lab(False)
        mock_sre_args.user = True
        mock_sre_args.running_lab = rln
        for action in (action_set_instructor_mode, action_remove_instructor_mode):
            with pytest.raises(SystemExit):
                action()
        assert not _instructor_marker(rln).exists()

        mock_sre_args.instructor_mode = True
        mock_sre_args.lab = str(_INSTRUCTOR_LAB_PATH)
        mock_sre_args.xauth_file = None
        with pytest.raises(SystemExit):
            action_start()
        assert '--instructor-mode is not available in user mode' in capsys.readouterr().err
        mock_sre_args.save_file = params.save_stdio_arg
        with pytest.raises(SystemExit):
            action_restore()
        assert '--instructor-mode is not available in user mode' in capsys.readouterr().err
        assert _project_dirs() == [rln]

    def test_info_json_is_stripped_whatever_instructor_returned(self, instructor_env, tmp_path, monkeypatch):
        """Safety net of save_lab_info(): the project of a lab that produces instructor fragments
        outside the instructor mode still gets none in its info.json (students read that file)."""
        from SRE.instructor_text import has_instructor
        # the lab does produce fragments everywhere, title and state description included:
        # seen in a project in instructor mode, where nothing is stripped
        lab = _instructor_lab_copy(tmp_path, monkeypatch, 'forced_shown.py', _forcing_the_instructor_flag)
        info = _info(_start_instructor_lab(True, lab))
        assert has_instructor(info['title']) and has_instructor(info['user_allowed_states']['fix'])
        assert has_instructor(info['informations'])
        assert has_instructor(info['questions'][0]['title']) and has_instructor(info['questions'][0]['description'])
        assert has_instructor(info['questions'][1]['description'])

        lab = _instructor_lab_copy(tmp_path, monkeypatch, 'forced_hidden.py', _forcing_the_instructor_flag)
        rln = _start_instructor_lab(False, lab)
        info = _info(rln)
        assert info['instructor_mode'] is False
        assert not any(has_instructor(text) for text in _info_texts(info))
        assert info['title'] == {'en': 'Lab'}
        assert info['user_allowed_states'] == {'fix': {'en': 'Apply'}}
        assert info['questions'][0]['title'] == {'en': 'Gateway', 'fr': 'Passerelle'}
        assert 'Configure the default route' in info['informations']['en']
        raw = _raw_info(rln)
        for secret in ('SECRET', 'Solution', 'expected', 'attendu', 'Any notation', 'The mask is 24'):
            assert secret not in raw
        assert not has_instructor(json.loads(raw))

    def test_module_level_instructor_calls_are_dropped(self, instructor_env, tmp_path, monkeypatch):
        """The mode of a project is not known while its lab module is imported: instructor() then
        gives nothing, even in a project in instructor mode and with the flag left on by a
        project the thread handled before."""
        from SRE.instructor_text import has_instructor, set_instructor_context
        lab = _instructor_lab_copy(tmp_path, monkeypatch, 'module_level.py', _with_module_level_instructor_texts)
        set_instructor_context(True)
        rln = _start_instructor_lab(True, lab)
        info = _info(rln)
        assert info['instructor_mode'] is True
        assert info['title'] == {'en': 'Lab'}
        assert info['user_allowed_states'] == {'fix': {'en': 'Apply'}}
        assert 'SECRET' not in _raw_info(rln)
        # the texts built in NetScheme.__init__ and in grade() are kept
        assert has_instructor(info['informations']) and has_instructor(info['questions'][0]['title'])

    def test_eval_rewrites_info_json_of_an_edited_lab(self, instructor_env, tmp_path, monkeypatch):
        """`sre eval` writes info.json again when the lab file is newer: the instructor texts of
        the edited lab reach the project in instructor mode, and only that one."""
        from SRE.instructor_text import has_instructor, strip_instructor, unwrap_instructor
        projects = {}
        for instructor_mode, name in ((True, 'edited_instructor.py'), (False, 'edited_normal.py')):
            lab = _instructor_lab_copy(tmp_path, monkeypatch, name)
            projects[instructor_mode] = _start_instructor_lab(instructor_mode, lab)
            lab.write_text(lab.read_text().replace('## Solution', '## New solution')
                           .replace('Configure the default route', 'Set the default route'))
            newer = time.time() + 60
            os.utime(lab, (newer, newer))
        assert 'New solution' not in _raw_info(projects[True]) + _raw_info(projects[False])

        with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
            for rln in projects.values():
                do_eval(running_lab_name=rln, print_result=False)

        info = _info(projects[True])
        assert info['instructor_mode'] is True and has_instructor(info['informations'])
        assert '## New solution' in unwrap_instructor(info['informations']['en'])
        assert 'Set the default route' in strip_instructor(info['informations']['en'])
        info = _info(projects[False])
        assert info['instructor_mode'] is False
        assert not any(has_instructor(text) for text in _info_texts(info))
        assert 'Set the default route' in info['informations']['en']
        assert 'solution' not in _raw_info(projects[False]).lower()

    def test_eval_leaves_info_json_alone_when_the_lab_is_not_newer(self, instructor_env):
        rln = _start_instructor_lab(True)
        info_path = Path(params.sre_projects_dir) / rln / 'info.json'
        newer = time.time() + 60
        os.utime(info_path, (newer, newer))
        with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
            do_eval(running_lab_name=rln, print_result=False)
        assert info_path.stat().st_mtime == newer

    def test_eval_puts_a_new_info_json_for_a_lab_edited_without_effect(self, instructor_env, tmp_path,
                                                                       monkeypatch):
        """A lab file that is newer and gives the same info.json: the file is replaced all the
        same.  The new one is newer than the lab file, so the evaluation after leaves it alone
        (kept as it was, it would be built again by every later evaluation), and who follows
        the file (the Qt GUI, the web agent) is told of each save by a file that is another."""
        lab = _instructor_lab_copy(tmp_path, monkeypatch, 'touched.py')
        rln = _start_instructor_lab(False, lab)
        info_path = Path(params.sre_projects_dir) / rln / 'info.json'
        now = time.time()
        os.utime(info_path, (now - 100, now - 100))
        os.utime(lab, (now - 50, now - 50))
        text, first = info_path.read_bytes(), info_path.stat()

        def evaluate():
            with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
                do_eval(running_lab_name=rln, print_result=False)
            return info_path.stat()
        second = evaluate()
        assert info_path.read_bytes() == text
        assert second.st_ino != first.st_ino and second.st_mtime > now - 50
        third = evaluate()
        assert (third.st_ino, third.st_mtime_ns) == (second.st_ino, second.st_mtime_ns)

    def test_eval_all_with_mixed_projects(self, instructor_env, mock_sre_args, tmp_path, monkeypatch):
        """`sre eval-all` evaluates the projects in one process, one thread each: an instructor
        project and a normal one evaluated at the same time each keep their own mode.  Both
        info.json files are older than their lab file, so both are written again."""
        import SRE.command.eval as _eval_cmd
        from SRE.command.eval_all import action_eval_all
        from SRE.instructor_text import has_instructor
        instructor_project = _start_instructor_lab(True)
        normal_project = _start_instructor_lab(False, _instructor_lab_copy(tmp_path, monkeypatch, 'other.py'))
        info_paths = {rln: Path(params.sre_projects_dir) / rln / 'info.json'
                      for rln in (instructor_project, normal_project)}
        for info_path in info_paths.values():
            os.utime(info_path, (1, 1))
        # Both evaluations have built their NetScheme (which sets the instructor flag of its
        # thread) before either goes on to Grade / save_lab_info(): they really overlap.
        both_started = threading.Barrier(2, timeout=20)
        threads = set()

        def wait_for_the_other_evaluation(username):
            threads.add(threading.get_ident())
            both_started.wait()
        monkeypatch.setattr(_eval_cmd, 'set_sudo_uid_for_username', wait_for_the_other_evaluation)
        mock_sre_args.display_grades = False

        with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
            action_eval_all()

        assert len(threads) == 2 and not both_started.broken
        assert all(info_path.stat().st_mtime != 1 for info_path in info_paths.values())
        assert len(list(Path(params.archive_dirs[0]).iterdir())) == 2
        info = _info(instructor_project)
        assert info['instructor_mode'] is True
        assert has_instructor(info['informations']) and has_instructor(info['questions'][0]['title'])
        info = _info(normal_project)
        assert info['instructor_mode'] is False
        assert not any(has_instructor(text) for text in _info_texts(info))
        for secret in ('Solution', 'expected', 'Any notation', 'The mask is 24'):
            assert secret not in _raw_info(normal_project)

    # -- states: every state can be applied to a project in instructor mode, as to a debug project

    BROKEN = {'broken': {'en': 'Break the route'}}
    FINAL = {'final': {'en': 'Apply the solution'}}

    def test_instructor_project_lists_every_state(self, instructor_env, tmp_path, monkeypatch):
        """info.json lists every state but the lifecycle ones; those a student could not apply
        are in admin_only_states (the GUI shows them only while the button is on)."""
        lab = _instructor_lab_copy(tmp_path, monkeypatch, 'states_normal.py', _with_states(True))
        info = _info(_start_instructor_lab(False, lab))
        assert info['user_allowed_states'] == self.BROKEN and info['admin_only_states'] == []

        lab = _instructor_lab_copy(tmp_path, monkeypatch, 'states_instructor.py', _with_states(True))
        info = _info(_start_instructor_lab(True, lab))
        assert info['user_allowed_states'] == {**self.BROKEN, **self.FINAL}
        assert info['admin_only_states'] == ['final']
        assert not set(params.lifecycle_state_names) & set(info['user_allowed_states'])

    def test_instructor_project_of_a_lab_without_user_states(self, instructor_env, tmp_path, monkeypatch):
        lab = _instructor_lab_copy(tmp_path, monkeypatch, 'no_user_states_normal.py', _with_states(False))
        info = _info(_start_instructor_lab(False, lab))
        assert info['user_allowed_states'] == {} and info['admin_only_states'] == []

        lab = _instructor_lab_copy(tmp_path, monkeypatch, 'no_user_states_instructor.py', _with_states(False))
        info = _info(_start_instructor_lab(True, lab))
        assert info['user_allowed_states'] == {**self.BROKEN, **self.FINAL}
        assert info['admin_only_states'] == ['broken', 'final']

    def test_set_and_remove_switch_the_listed_states(self, instructor_env, mock_sre_args, tmp_path, monkeypatch):
        from SRE.command.instructor_mode import action_remove_instructor_mode, action_set_instructor_mode
        rln = _start_instructor_lab(False, _instructor_lab_copy(tmp_path, monkeypatch, 'states.py', _with_states(True)))
        mock_sre_args.running_lab = rln
        action_set_instructor_mode()
        assert _info(rln)['user_allowed_states'] == {**self.BROKEN, **self.FINAL}
        assert _info(rln)['admin_only_states'] == ['final']
        action_remove_instructor_mode()
        assert _info(rln)['user_allowed_states'] == self.BROKEN and _info(rln)['admin_only_states'] == []

    def test_user_mode_applies_any_state_of_an_instructor_project(self, instructor_env, mock_sre_args,
                                                                  tmp_path, monkeypatch, capsys):
        """`sre --user state` (what the GUI runs): a state reserved to privileged users is refused
        on a normal project and applied on a project in instructor mode."""
        normal = _start_instructor_lab(False, _instructor_lab_copy(tmp_path, monkeypatch, 'a.py', _with_states(True)))
        instructor_project = _start_instructor_lab(
            True, _instructor_lab_copy(tmp_path, monkeypatch, 'b.py', _with_states(True)))
        mock_sre_args.user = True

        _apply_state(normal, 'broken')
        with pytest.raises(SystemExit):
            _apply_state(normal, 'final')
        assert "state 'final' is not allowed in user mode" in capsys.readouterr().err

        _apply_state(instructor_project, 'broken')
        _apply_state(instructor_project, 'final')
        log = Path(params.operations_log_filename(instructor_project)).read_text()
        assert '  state broken\n' in log and '  state final\n' in log
        with pytest.raises(SystemExit):
            _apply_state(instructor_project, 'nosuchstate')
        assert "unknown state 'nosuchstate'" in capsys.readouterr().err

    def test_user_mode_and_a_lab_without_user_states(self, instructor_env, mock_sre_args, tmp_path,
                                                     monkeypatch, capsys):
        from SRE.command.instructor_mode import action_remove_instructor_mode
        rln = _start_instructor_lab(True, _instructor_lab_copy(tmp_path, monkeypatch, 'c.py', _with_states(False)))
        mock_sre_args.user = True
        _apply_state(rln, 'final')
        _apply_state(rln, 'broken')

        mock_sre_args.user = False
        mock_sre_args.running_lab = rln
        action_remove_instructor_mode()
        mock_sre_args.user = True
        for state in ('broken', 'final'):
            with pytest.raises(SystemExit):
                _apply_state(rln, state)
            assert 'state changes are not allowed in user mode for this lab' in capsys.readouterr().err

    def test_state_writes_the_cheat_answers_under_the_hashes_of_info_json(self, instructor_env, tmp_path,
                                                                          monkeypatch):
        """A question hash comes from the text of the default language of the lab: `sre state`
        must compute it as `sre start` did, here in a lab in French whose texts are written
        in English first (the cheat file was keyed by the English text otherwise)."""
        from SRE.common import QuestionText, TranslatedText

        def transform(text: str) -> str:
            text = _with_states(True)(text)
            text = _replace_once(text, "tr = make_tr('en')\n", "default_language = 'fr'\ntr = make_tr('en')\n")
            return _replace_once(text, 'Any notation is fine.")))',
                                 'Any notation is fine.")), cheat_answers={"final": "10.0.0.1"})')

        rln = _start_instructor_lab(False, _instructor_lab_copy(tmp_path, monkeypatch, 'cheat.py', transform))
        info = _info(rln)
        gateway = info['questions'][0]
        assert info['default_language'] == 'fr' and list(gateway['title']) == ['en', 'fr']
        assert gateway['question_hash'] == QuestionText(TranslatedText({'fr': 'Passerelle'})).question_hash

        _apply_state(rln, 'final')
        cheat = json.loads(Path(params.cheat_filename(rln)).read_text())
        assert cheat == {gateway['question_hash']: '10.0.0.1'}

    def test_info_json_written_as_root_is_given_to_sre(self, instructor_env, mock_sre_args, monkeypatch):
        """For a lab with privileged machines root is only dropped temporarily, and the Kathara
        calls of save_lab_info() leave the effective uid at 0: `sre set-instructor-mode` then
        wrote an info.json owned by root (seen with real containers, test_docker_lifecycle.py)."""
        from SRE.command.instructor_mode import action_set_instructor_mode
        rln = _start_instructor_lab(False)
        mock_sre_args.running_lab = rln
        chowned = []
        monkeypatch.setattr(os, 'geteuid', lambda: 0)
        monkeypatch.setattr(os, 'fchown', lambda fd, uid, gid: chowned.append((os.fstat(fd).st_ino, uid, gid)))
        action_set_instructor_mode()
        # info.json, and the lock of the hints log that is held while it is written
        info_file = Path(params.info_filename(rln)).stat().st_ino
        lock_file = Path(params.hints_lock_filename(rln)).stat().st_ino
        assert sorted(chowned) == sorted([(info_file, params.sre_uid, -1), (lock_file, params.sre_uid, -1)])
        assert _info(rln)['instructor_mode'] is True

    # -- sbin/strip-instructor

    def test_stripped_lab_is_the_normal_project(self, instructor_env, tmp_path, monkeypatch):
        """sbin/strip-instructor: the lab file without its instructor() calls gives the info.json
        of the original lab started as a normal project, same texts and same question hashes."""
        import sys
        sys.path.insert(0, str(Path(__file__).parent.parent / 'src' / 'tools'))
        from strip_instructor import strip_source

        def stripped(text: str) -> str:
            result = strip_source(text.encode())
            assert result.calls == 4 and result.import_removed and not result.warnings
            return result.data.decode()

        original = _info(_start_instructor_lab(False))
        lab = _instructor_lab_copy(tmp_path, monkeypatch, 'stripped.py', stripped)
        # (the docstring of the fixture lab still names the function: comments are not touched)
        assert ' instructor, ' not in lab.read_text() and 'Solution' not in lab.read_text()
        info = _info(_start_instructor_lab(False, lab))
        for key in ('informations', 'questions', 'user_allowed_states', 'admin_only_states', 'instructor_mode'):
            assert info[key] == original[key], key

        # and it stays a normal project in instructor mode: there is nothing left to show
        from SRE.instructor_text import has_instructor
        in_mode = _info(_start_instructor_lab(True, _instructor_lab_copy(tmp_path, monkeypatch, 'stripped2.py', stripped)))
        assert in_mode['instructor_mode'] is True
        assert not any(has_instructor(text) for text in _info_texts(in_mode))
        assert in_mode['questions'] == original['questions']


# ---------------------------------------------------------------------------
# Types of switch of the networks (hub / switch / managed switch)
# ---------------------------------------------------------------------------

class TestInfoJsonThatCouldNotBeWritten:
    """info.json is written in a file beside the projects, which takes its place once it is whole.
    A save that fails on the way (a full disk, a command interrupted) leaves nothing of that
    file, no name in the directory of the projects and no descriptor in the process, and the
    info.json of before; the error is the one of the failure."""

    @staticmethod
    def _descriptors_on(identity) -> list:
        """The descriptors of this process that are on the file *identity* (device, inode)."""
        found = []
        for name in os.listdir('/dev/fd'):
            try:
                st = os.fstat(int(name))
            except (OSError, ValueError):       # the descriptor of this listing, closed by now
                continue
            if (st.st_dev, st.st_ino) == identity:
                found.append(int(name))
        return found

    @pytest.mark.parametrize('step, error, gone', [
        ('fsync', OSError(errno.ENOSPC, 'No space left on device'), False),
        ('fchmod', PermissionError(errno.EPERM, 'Operation not permitted'), False),
        ('fchown', PermissionError(errno.EPERM, 'Operation not permitted'), False),
        ('replace', OSError(errno.EIO, 'Input/output error'), False),
        # the file is no longer there when it is to be removed: the error stays the first one
        ('replace', OSError(errno.EIO, 'Input/output error'), True),
        # a command interrupted while it writes
        ('fsync', KeyboardInterrupt(), False),
    ], ids=['fsync', 'fchmod', 'fchown', 'replace', 'replace-file-gone', 'interrupted'])
    def test_nothing_is_left_of_a_save_that_failed(self, instructor_env, mock_sre_args, monkeypatch,
                                                   step, error, gone):
        from SRE.command.instructor_mode import action_set_instructor_mode
        rln = _start_instructor_lab(False)
        mock_sre_args.running_lab = rln
        projects = params.sre_projects_dir
        info_path = Path(params.info_filename(rln))
        text, inode = info_path.read_bytes(), info_path.stat().st_ino
        entries = sorted(os.listdir(projects))
        real, failed = getattr(os, step), []

        def failing(target, *args, **kwargs):
            """*step* fails for the file being written (the one new name beside the projects),
            given by its descriptor or, for the rename, by its name."""
            new = set(os.listdir(projects)) - set(entries)
            if len(new) == 1 and os.path.samestat(os.stat(target), os.stat(os.path.join(projects, *new))):
                st = os.stat(target)
                failed.append((st.st_dev, st.st_ino))
                if gone:
                    os.unlink(target)
                raise error
            if step != 'fchown':        # (root's fchown of another file: not for a plain user)
                return real(target, *args, **kwargs)

        with monkeypatch.context() as patched:
            patched.setattr(os, step, failing)
            if step == 'fchown':        # only root gives the file to the account
                patched.setattr(os, 'geteuid', lambda: 0)
            with pytest.raises(type(error)) as caught:
                action_set_instructor_mode()
            assert caught.value is error
            assert len(failed) == 1
            # nothing left: no name beside the projects, no descriptor (the frames of the
            # failure are still held here), and the info.json of before
            assert sorted(os.listdir(projects)) == entries
            assert self._descriptors_on(failed[0]) == []
            assert (info_path.read_bytes(), info_path.stat().st_ino) == (text, inode)

        # the next save is a whole one
        action_set_instructor_mode()
        assert sorted(os.listdir(projects)) == entries
        assert _info(rln)['instructor_mode'] is True and info_path.stat().st_ino != inode
        assert stat.S_IMODE(info_path.stat().st_mode) == 0o644


_SWITCH_LAB_PATH = Path(__file__).parent / 'labs' / 'switch_test_lab.py'

_SWITCH_PORTS = """Port 0001 untagged_vlan=0010 ACTIVE - NOT Unnamed Allocatable
  -- endpoint ID 0003 module unix prog   : kathara pc1:eth0 user=0 pid=1
Port 0002 untagged_vlan=0010 ACTIVE - NOT Unnamed Allocatable
  -- endpoint ID 0004 module unix prog   : kathara pc2:eth0 user=0 pid=1"""
_SWITCH_VLANS = """VLAN 0010
 -- Port 0001 tagged=0 active=1 status=Forwarding
 -- Port 0002 tagged=0 active=1 status=Forwarding"""


class _FakeSwitchKathara:
    """Kathara manager stand-in for the console of the managed switches; anything else is asked
    of *manager*, the mock the labs of these tests are started with."""

    def __init__(self, manager):
        self.commands = []
        self._manager = manager

    def get_instance(self):
        return self

    def __getattr__(self, name):
        return getattr(self._manager, name)

    def exec_link(self, link_name, command, lab_hash=None):
        self.commands.append((link_name, command))
        return {'port/allprint': _SWITCH_PORTS, 'vlan/allprint': _SWITCH_VLANS}.get(command, '')

    def get_link_ports(self, link_name, lab_hash=None):
        return {1: {'endpoints': ['pc1:eth0']}, 2: {'endpoints': ['pc2:eth0']}}


@pytest.fixture
def switch_console_kathara(monkeypatch):
    from SRE.engine import kathara_engine
    fake = _FakeSwitchKathara(kathara_engine.Kathara.get_instance())
    monkeypatch.setattr(kathara_engine, 'Kathara', fake)
    return fake


class TestSwitchTypes:
    def test_info_json_lists_the_networks_a_student_sees(self, instructor_env):
        info = _info(_start_instructor_lab(False, _SWITCH_LAB_PATH))
        assert info['switches'] == [
            {'name': 'lan', 'mode': 'managed', 'allow_connection': True},
            {'name': 'dmz', 'mode': 'switch', 'allow_connection': True},
            {'name': 'closed', 'mode': 'managed', 'allow_connection': False},
            {'name': 'old', 'mode': 'hub', 'allow_connection': True},
        ]

    def test_debug_project_lists_the_network_of_the_hidden_machine_too(self, instructor_env, mock_sre_args):
        mock_sre_args.debug_project = True
        info = _info(_start_instructor_lab(False, _SWITCH_LAB_PATH))
        assert {s['name'] for s in info['switches']} == {'lan', 'dmz', 'closed', 'old', 'hid'}

    def test_lab_without_network_mode_lists_hubs(self, instructor_env):
        info = _info(_start_instructor_lab(False))
        assert info['switches'] == [{'name': 'lan', 'mode': 'hub', 'allow_connection': True}]

    def test_lab_deployed_with_modes_and_vlans(self, instructor_env):
        from SRE.engine import kathara_engine as _engine
        lab = _engine.Lab.return_value
        lab.connect_machine_to_link.reset_mock()
        _start_instructor_lab(False, _SWITCH_LAB_PATH)
        connections = {(c.args[0], c.args[1]): c.kwargs for c in lab.connect_machine_to_link.call_args_list}
        assert connections[('pc1', 'lan')]['vlan'] == 10
        assert connections[('r1', 'lan')]['tagged_vlans'] == [10, 20]
        assert 'vlan' not in connections[('r1', 'dmz')] and 'tagged_vlans' not in connections[('srv', 'old')]

    def test_state_runs_its_switch_command(self, instructor_env, switch_console_kathara):
        rln = _start_instructor_lab(False, _SWITCH_LAB_PATH)
        _apply_state(rln, 'move')
        assert switch_console_kathara.commands == [('lan', 'port/setvlan 2 10')]

    def test_eval_reads_the_switch_and_archives_the_result(self, instructor_env, switch_console_kathara):
        rln = _start_instructor_lab(False, _SWITCH_LAB_PATH)
        with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
            do_eval(running_lab_name=rln, print_result=False)
        assert sorted(switch_console_kathara.commands) == [('lan', 'port/allprint'), ('lan', 'vlan/allprint')]
        (archive_path,) = Path(params.archive_dirs[0]).iterdir()
        archive = _read_archive(archive_path)
        assert archive['tests'][('lan', 1)][('port/allprint', 0)] == (_SWITCH_PORTS, 0)
        grades = {g['title']: g['grade'] for g in archive['grade_list']}
        assert grades['pc2 in the VLAN of pc1'] == 1


# ---------------------------------------------------------------------------
# A cable-hub: a hub for the engine, a line of the schema
# ---------------------------------------------------------------------------

_CABLE_LAB_PATH = Path(__file__).parent / 'labs' / 'cable_hub_test_lab.py'
_HUB = {'mode': 'hub', 'allow_connection': True}
_CABLE = {'mode': 'cable-hub', 'allow_connection': True}
_TOLD_CABLE = {'mode': 'cable', 'allow_connection': True}      # a cable-hub as a student is told of it


class TestCableHub:
    def test_info_json_of_a_student_lists_the_cable_hubs_as_cables(self, instructor_env):
        info = _info(_start_instructor_lab(False, _CABLE_LAB_PATH))
        assert info['switches'] == [{'name': 'wan', **_TOLD_CABLE}, {'name': 'back', **_TOLD_CABLE},
                                    {'name': 'lan1', **_HUB}, {'name': 'lan2', **_HUB}]
        assert info[params.info_cable_networks_keyword] == ['back', 'wan']
        assert [m['name'] for m in info['machines']] == ['pc1', 'r1', 'r2', 'pc2']
        r1 = next(m for m in info['machines'] if m['name'] == 'r1')
        assert [(i['network'], i['interface_name']) for i in r1['interfaces']] == [
            ('lan1', 'eth0'), ('wan', 'eth1'), ('back', 'eth2')]
        # nothing of the hidden probe, and the mode told nowhere (the name of the lab and the title
        # made of it are left out: they hold the path of this tree, which may be named after anything)
        told = json.dumps({key: value for key, value in info.items() if key not in ('lab_name', 'title')})
        assert 'probe' not in told and params.network_mode_cable_hub not in told

    def test_info_json_of_a_debug_project_lists_them_with_their_mode(self, instructor_env, mock_sre_args):
        mock_sre_args.debug_project = True
        info = _info(_start_instructor_lab(False, _CABLE_LAB_PATH))
        assert info['switches'] == [{'name': 'wan', **_CABLE}, {'name': 'back', **_CABLE},
                                    {'name': 'lan1', **_HUB}, {'name': 'lan2', **_HUB}]
        assert info[params.info_cable_networks_keyword] == ['back', 'wan']
        assert [m['name'] for m in info['machines']] == ['pc1', 'r1', 'r2', 'pc2', 'probe']

    @pytest.mark.parametrize('lab', [_SWITCH_LAB_PATH, _INSTRUCTOR_LAB_PATH], ids=['switches', 'a hub'])
    def test_a_lab_without_cable_hub_names_none(self, instructor_env, lab):
        assert _info(_start_instructor_lab(False, lab))[params.info_cable_networks_keyword] == []

    @staticmethod
    def _lines(info, **kwargs):
        """What each link of the schema drawn from *info* joins."""
        from SRE.schema_graph import build_graph, topology_from_info
        body = build_graph(topology_from_info(info), use_icons=False, **kwargs).body
        return [line.strip().split(' [')[0] for line in body if ' -- ' in line]

    _STUDENT_LINES = ['pc1 -- lan1', 'r1 -- lan1', 'r1 -- r2', 'r1 -- r2', 'r2 -- lan2', 'pc2 -- lan2']

    def test_the_schema_of_a_student_draws_a_line_for_each(self, instructor_env):
        info = _info(_start_instructor_lab(False, _CABLE_LAB_PATH))
        assert self._lines(info) == self._STUDENT_LINES
        assert self._lines(info, include_hidden=True) == self._STUDENT_LINES

    def test_the_full_schema_of_a_debug_project_draws_the_hub_of_the_probe(self, instructor_env, mock_sre_args):
        mock_sre_args.debug_project = True
        info = _info(_start_instructor_lab(False, _CABLE_LAB_PATH))
        assert self._lines(info) == self._STUDENT_LINES
        # the hub the probe is plugged into; the other cable-hub is still a line
        assert self._lines(info, include_hidden=True) == [
            'pc1 -- lan1', 'r1 -- lan1', 'r1 -- wan', 'r1 -- r2', 'r2 -- wan', 'r2 -- lan2', 'pc2 -- lan2',
            'probe -- wan']

    def test_deployed_as_hubs(self, instructor_env):
        from SRE.engine import kathara_engine as _engine
        lab = _engine.Lab.return_value
        lab.connect_machine_to_link.reset_mock()
        lab.get_or_new_link.reset_mock()
        _start_instructor_lab(False, _CABLE_LAB_PATH)
        lab.get_or_new_link.assert_not_called()
        connections = {(c.args[0], c.args[1]): c.kwargs for c in lab.connect_machine_to_link.call_args_list}
        assert set(connections) == {('pc1', 'lan1'), ('r1', 'lan1'), ('r1', 'wan'), ('r2', 'wan'), ('probe', 'wan'),
                                    ('r1', 'back'), ('r2', 'back'), ('r2', 'lan2'), ('pc2', 'lan2')}
        for kwargs in connections.values():
            assert set(kwargs) == {'machine_iface_number', 'mac_address'}

    def test_eval_archives_the_tests_of_the_hidden_probe(self, instructor_env):
        rln = _start_instructor_lab(False, _CABLE_LAB_PATH)
        with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
            do_eval(running_lab_name=rln, print_result=False)
        (archive_path,) = Path(params.archive_dirs[0]).iterdir()
        archive = _read_archive(archive_path)
        assert {machine for machine, _step in archive['tests']} == {'pc1', 'r1', 'r2', 'probe'}
        assert [g['title'] for g in archive['grade_list']] == [
            'r1 reaches r2 on wan', 'the hidden probe hears r1 talking to r2', 'r2 reaches r1 on back',
            'pc1 reaches r1']


class DockerPluginError(Exception):
    """Stand-in for Kathara's exception of the same name (recognised by its name)."""


_NO_SWITCH_MODES = ("Collision domain `lan` cannot be deployed in `managed` mode: the Kathara Network Plugin "
                    "`kathara/katharanp_vde:amd64` does not support it. Use an up-to-date VDE version of the plugin.")


class TestStartWithoutSwitchModes:
    """`sre start` on a host whose network plugin only knows hubs."""

    @pytest.fixture
    def failing_deploy(self, instructor_env):
        # Not monkeypatch.setattr() on the mock: since pytest 9.2 the undo deletes an attribute
        # the mock created on the fly (it was not in its __dict__), and a MagicMock remembers a
        # deleted attribute: every later `deploy_lab` would raise AttributeError.
        from SRE.engine import kathara_engine as _engine
        deploy_lab = _engine.Kathara.get_instance().deploy_lab

        def fail_with(error):
            deploy_lab.side_effect = error
        yield fail_with
        deploy_lab.reset_mock(side_effect=True)

    def test_switch_lab_quits_with_what_to_install(self, failing_deploy, capsys):
        failing_deploy(DockerPluginError(_NO_SWITCH_MODES))
        with pytest.raises(SystemExit) as exc:
            _start_instructor_lab(False, _SWITCH_LAB_PATH)
        assert exc.value.code == 1
        err = capsys.readouterr().err
        assert "does not support it" in err  # Kathara's own message is kept
        assert "networks that are not hubs (lan, dmz, closed, hid)" in err
        assert "make network-plugin" in err
        assert _project_dirs() == [], "the failed start is rolled back"

    def test_lab_with_hubs_only_keeps_the_original_error(self, failing_deploy):
        failing_deploy(DockerPluginError("Kathara Network Plugin not found on remote Docker connection."))
        with pytest.raises(DockerPluginError):
            _start_instructor_lab(False)

    def test_other_errors_are_not_touched(self, failing_deploy):
        failing_deploy(RuntimeError("boom"))
        with pytest.raises(RuntimeError, match="boom"):
            _start_instructor_lab(False, _SWITCH_LAB_PATH)
