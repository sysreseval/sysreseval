"""`sre eval --save-records`: an evaluation followed by the save of the recordings of the
terminals, as `sre eval-exam` and `sre end-exam` do for an exam of the host.  The web agent asks
for it with the evaluations of an exam of the web site.  A real project of the test lab, evaluated
by the real command on the stubbed engine."""
import stat
import tarfile
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from SRE import params
from SRE.command import eval as eval_cmd
from SRE.command import save_records
from SRE.lib_sre import Grade0
from SRE.params import SRE
from test_functional import _LAB_PATH, _fake_run_tests_on_machine, functional_env  # noqa: F401  (a fixture)
from test_project_engine import _start

IF_DUE, NOW = params.save_records_if_due, params.save_records_now


@pytest.fixture
def project(functional_env, mock_sre_args, monkeypatch):     # noqa: F811
    """A running project with one recording, and what `sre` says of who calls it."""
    monkeypatch.delenv(params.sre_origin_env_variable, raising=False)
    mock_sre_args.debug_project = False
    rln = _start()
    records = Path(params.records_dir(rln))
    records.mkdir(mode=0o700)
    (records / 'm1_20261216103000.cast').write_text('{"version": 2}\n')
    return rln


def evaluate(rln, save_records=None, user=False, fails=None):
    """Run the action of the command; *fails*: what the tests of the machines raise."""
    SRE.args = SimpleNamespace(running_lab=rln, user=user, debug=False, auto_eval=False, save_records=save_records)
    with patch.object(Grade0, 'run_tests_on_machine', side_effect=fails or _fake_run_tests_on_machine):
        eval_cmd.action_eval()


def saved(rln) -> list:
    directory = Path(params.archive_dirs[0])
    return sorted(p for p in directory.iterdir() if p.name.endswith(f'__{rln}__records.tar.gz')) \
        if directory.is_dir() else []


def evaluations(rln) -> list:
    directory = Path(params.archive_dirs[0])
    return [p for p in directory.iterdir() if p.name.endswith(f'_{rln}.zst')] if directory.is_dir() else []


def aged(path: Path, seconds: int) -> Path:
    """The same archive, saved *seconds* earlier (its name says when)."""
    then = params.string_to_datetime(path.name.split('__', 1)[0])
    from datetime import timedelta
    older = path.with_name(params.datetime_to_string(then - timedelta(seconds=seconds)) + path.name[14:])
    path.rename(older)
    return older


def test_the_recordings_are_saved_after_the_evaluation(project):
    evaluate(project, NOW)
    archive, = saved(project)
    with tarfile.open(archive) as tar:
        assert tar.getnames() == ['records', 'records/m1_20261216103000.cast']
    assert len(evaluations(project)) == 1


def test_an_evaluation_alone_saves_none(project):
    evaluate(project)
    assert saved(project) == [] and len(evaluations(project)) == 1


def test_when_the_last_save_is_old_enough_or_now(project):
    evaluate(project, IF_DUE)                       # none yet: due
    first, = saved(project)
    recent = aged(first, 30)
    evaluate(project, IF_DUE)
    assert saved(project) == [recent]
    old = aged(recent, params.default_save_record_interval_during_exams)
    evaluate(project, IF_DUE)
    newer, = saved(project)                         # the last one alone is kept
    assert newer != old
    recent = aged(newer, 30)
    evaluate(project, NOW)
    assert len(saved(project)) == 1 and saved(project) != [recent]


def test_the_interval_of_the_lab(project, monkeypatch):
    """`save_record_interval_during_exams = 0` in the lab file: nothing is saved, as for an exam
    of the host."""
    from SRE.command import save_records
    real = save_records.set_lab_dir_and_import_module

    def with_the_attribute(**kwargs):
        found = real(**kwargs)
        found[0].save_record_interval_during_exams = 0
        return found
    monkeypatch.setattr(save_records, 'set_lab_dir_and_import_module', with_the_attribute)
    evaluate(project, NOW)
    assert saved(project) == [] and len(evaluations(project)) == 1


def test_saved_even_when_the_evaluation_fails(project, monkeypatch):
    def broken(**kwargs):
        raise RuntimeError("the evaluation failed")
    monkeypatch.setattr(eval_cmd, 'do_eval', broken)
    with pytest.raises(RuntimeError, match="the evaluation failed"):
        evaluate(project, NOW)
    assert len(saved(project)) == 1


def test_the_rights_of_the_account_when_the_evaluation_fails_as_root(project, monkeypatch):
    """A lab with privileged machines is graded as root: what fails there must not leave the
    save to root."""
    order = []

    def broken(**kwargs):
        order.append('evaluation')
        raise RuntimeError
    monkeypatch.setattr(eval_cmd, 'do_eval', broken)
    monkeypatch.setattr(eval_cmd, 'drop_privileges_temporarily', lambda: order.append('dropped'))
    monkeypatch.setattr(eval_cmd, 'save_exam_records_for_project', lambda rln, force: order.append(('saved', force)))
    with pytest.raises(RuntimeError):
        evaluate(project, IF_DUE)
    assert order == ['evaluation', 'dropped', ('saved', False)]


def test_a_student_may_not_ask_for_it(project, monkeypatch, capsys):
    """In user mode the option is the web agent's: the archive directories are not the student's
    to fill."""
    with pytest.raises(SystemExit) as e:
        evaluate(project, NOW, user=True)
    assert e.value.code == 1 and '--save-records' in capsys.readouterr().err
    assert saved(project) == [] and evaluations(project) == []
    # the agent names itself in the environment it builds (what sudo builds cannot hold it)
    monkeypatch.setenv(params.sre_origin_env_variable, params.origin_web)
    evaluate(project, NOW, user=True)
    assert len(saved(project)) == 1 and len(evaluations(project)) == 1
    monkeypatch.setattr(eval_cmd, 'called_by_web_agent', lambda: False)
    with pytest.raises(SystemExit):
        evaluate(project, NOW, user=True)


class TestADirectoryByDay:
    """An entry of archive_dirs ending with `@@@day`: the recordings go to the subdirectory of
    the day too, beside the archives of the evaluations."""

    @pytest.fixture
    def base(self, project, monkeypatch):
        base = Path(params.archive_dirs[0])
        monkeypatch.setattr(params, 'archive_dirs', [str(base) + params.archive_dir_by_day_suffix])
        return base

    @staticmethod
    def saved(base, rln) -> list:
        return sorted(base.glob(f'*/*__{rln}__records.tar.gz'))

    def test_beside_the_evaluation_of_the_day(self, project, base):
        evaluate(project, NOW)
        archive, = self.saved(base, project)
        evaluation, = base.glob(f'*/*_{project}.zst')
        assert archive.parent.name == params.archive_day_of_name(archive.name)
        assert evaluation.parent.name == params.archive_day_of_name(evaluation.name)
        assert stat.S_IMODE(archive.parent.stat().st_mode) == 0o700
        assert all(p.is_dir() for p in base.iterdir())              # nothing in the directory itself
        with tarfile.open(archive) as tar:
            assert tar.getnames() == ['records', 'records/m1_20261216103000.cast']

    def test_when_the_last_save_is_old_enough_or_now(self, project, base):
        """The same rule as in a plain directory, read in the directory of the day."""
        evaluate(project, IF_DUE)
        first, = self.saved(base, project)
        recent = aged(first, 30)
        evaluate(project, IF_DUE)
        assert self.saved(base, project) == [recent]
        old = aged(recent, params.default_save_record_interval_during_exams)
        evaluate(project, IF_DUE)
        newer, = self.saved(base, project)                          # the last one alone is kept
        assert newer != old
        evaluate(project, NOW)
        assert len(self.saved(base, project)) == 1


class TestAProjectOverTwoDays:
    """A project that runs past midnight, with the dates fixed: its recordings are looked for in
    the directories of the days since it started."""
    RLN = '20261216230000@@@lab.py@@@alice'           # started on the 16th at 23:00
    OTHER = '20261216230500@@@lab.py@@@bob'

    @pytest.fixture
    def base(self, tmp_pub_dir, tmp_path):
        for rln in (self.RLN, self.OTHER):
            records = Path(params.records_dir(rln))
            records.mkdir(parents=True)
            (records / 'm1.cast').write_text('{"version": 2}\n')
        return tmp_path / 'archives'

    @staticmethod
    def at(monkeypatch, *when):
        """The clock of the command at *when* (year, month…)."""
        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return cls(*when)
        monkeypatch.setattr(save_records, 'datetime', Clock)

    @staticmethod
    def names(base) -> list:
        return sorted(str(p.relative_to(base)) for p in base.rglob('*') if p.is_file())

    def name(self, stamp, rln=None) -> str:
        return f'{params.archive_day_of_name(stamp)}/{stamp}__{rln or self.RLN}__records.tar.gz'

    def test_one_archive_kept_over_the_days(self, base):
        entry = [str(base) + params.archive_dir_by_day_suffix]
        (base / '2026-12-15').mkdir(parents=True)
        stray = base / self.name('20261215120000')                  # a day before the project started: not read
        stray.write_bytes(b'')
        flat = base / f'20261216231000__{self.RLN}__records.tar.gz'   # saved before the directory was by day: left
        flat.write_bytes(b'')
        assert save_records.save_records_for_project(self.RLN, entry, ts='20261216235000')
        assert save_records.save_records_for_project(self.OTHER, entry, ts='20261216235500')
        kept = [str(stray.relative_to(base)), flat.name, self.name('20261216235500', self.OTHER)]
        assert self.names(base) == sorted([*kept, self.name('20261216235000')])
        # after midnight: the archive of the day before is the one replaced
        assert save_records.save_records_for_project(self.RLN, entry, ts='20261217001000')
        assert self.names(base) == sorted([*kept, self.name('20261217001000')])
        assert stat.S_IMODE((base / '2026-12-17').stat().st_mode) == 0o700
        # every archive kept when asked so
        assert save_records.save_records_for_project(self.RLN, entry, ts='20261217002000', only_last_record=False)
        assert self.names(base) == sorted([*kept, self.name('20261217001000'), self.name('20261217002000')])

    def test_the_interval_is_counted_over_the_days(self, base, monkeypatch):
        entry = [str(base) + params.archive_dir_by_day_suffix]
        self.at(monkeypatch, 2026, 12, 17, 0, 0, 40)
        assert save_records._latest_archive_age_seconds(self.RLN, entry) is None       # no directory yet
        assert save_records.save_records_for_project(self.RLN, entry, ts='20261216235950')
        assert save_records._latest_archive_age_seconds(self.RLN, entry) == 50.0       # in the directory of the 16th
        assert save_records._latest_archive_age_seconds(self.OTHER, entry) is None
        assert save_records.save_records_for_project(self.RLN, entry, ts='20261217000010', only_last_record=False)
        assert save_records._latest_archive_age_seconds(self.RLN, entry) == 30.0
        # the days before the project started are not its own
        started_later = '20261217000005@@@lab.py@@@alice'
        (base / '2026-12-16' / f'20261216235950__{started_later}__records.tar.gz').write_bytes(b'')
        assert save_records._latest_archive_age_seconds(started_later, entry) is None

    def test_the_command_through_the_interval(self, base, monkeypatch):
        """`save_exam_records_for_project`, what an evaluation of an exam calls: nothing saved
        ten seconds after midnight when the last save was just before it."""
        monkeypatch.setattr(params, 'archive_dirs', [str(base) + params.archive_dir_by_day_suffix])
        monkeypatch.setattr(save_records, 'set_lab_dir_and_import_module',
                            lambda running_lab_name: (SimpleNamespace(), 'lab.py', running_lab_name, '/x'))
        self.at(monkeypatch, 2026, 12, 16, 23, 59, 50)
        save_records.save_exam_records_for_project(self.RLN)
        assert self.names(base) == [self.name('20261216235950')]
        self.at(monkeypatch, 2026, 12, 17, 0, 0, 10)
        save_records.save_exam_records_for_project(self.RLN)                 # 20 s later: not due
        assert self.names(base) == [self.name('20261216235950')]
        self.at(monkeypatch, 2026, 12, 17, 0, 1, 0)
        save_records.save_exam_records_for_project(self.RLN)                 # 70 s later: due, one kept
        assert self.names(base) == [self.name('20261217000100')]
        save_records.save_exam_records_for_project(self.RLN, force=True)
        assert self.names(base) == [self.name('20261217000100')]

    def test_a_directory_named_on_the_command_line_is_literal(self, base, tmp_path, monkeypatch):
        """`sre save-records <dir>`: the directory as it is named, whatever its name ends with."""
        named = tmp_path / ('out' + params.archive_dir_by_day_suffix)
        monkeypatch.setattr(save_records, 'user_not_allowed', lambda: None)
        for rln in (self.RLN, self.OTHER):
            (Path(params.sre_projects_dir) / rln / params.info_json_name).write_text('{}')
        SRE.args = SimpleNamespace(directory=str(named), only_last_record=True)
        save_records.action_save_records()
        assert sorted(p.name.split('__', 1)[1] for p in named.iterdir()) == \
            sorted(f'{rln}__records.tar.gz' for rln in (self.RLN, self.OTHER))
        assert all(p.is_file() for p in named.iterdir()) and not (tmp_path / 'out').exists()
