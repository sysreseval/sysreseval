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


LAYOUTS = ('@@@day', '@@@daystart', '@@@start', '@@@day@@@start', '@@@daystart@@@start')


def place(suffix, stamp, rln) -> str:
    """Where the recording of *rln* saved at *stamp* is, under the directory of an entry with
    *suffix*: the day of the save or the day the project started, the project, or both."""
    day, started = params.archive_day_of_name(stamp), params.archive_day_of_name(rln)
    levels = {'': [], '@@@day': [day], '@@@daystart': [started], '@@@start': [rln], '@@@day@@@start': [day, rln],
              '@@@daystart@@@start': [started, rln]}[suffix]
    return '/'.join([*levels, f'{stamp}__{rln}__records.tar.gz'])


class TestADirectoryWithSuffixes:
    """An entry of archive_dirs with any of its suffixes (the day of the evaluation or of the
    start of the project, the project, both): the recordings go where the archives of the
    evaluations go."""

    @pytest.fixture(params=LAYOUTS)
    def suffix(self, request):
        return request.param

    @pytest.fixture
    def base(self, suffix, project, monkeypatch):
        base = Path(params.archive_dirs[0])
        monkeypatch.setattr(params, 'archive_dirs', [str(base) + suffix])
        return base

    @staticmethod
    def saved(base, rln) -> list:
        return sorted(base.rglob(f'*__{rln}__records.tar.gz'))

    def test_beside_the_evaluation(self, project, base, suffix, capsys):
        evaluate(project, NOW)
        archive, = self.saved(base, project)
        evaluation, = base.rglob(f'*_{project}.zst')
        assert archive.parent == evaluation.parent != base
        stamp = archive.name.split('__', 1)[0]
        assert str(archive.relative_to(base)) == place(suffix, stamp, project)
        made = [p for p in base.rglob('*') if p.is_dir()]
        assert made and all(stat.S_IMODE(p.stat().st_mode) == 0o700 for p in made)
        assert all(p.is_dir() for p in base.iterdir())              # nothing in the directory itself
        with tarfile.open(archive) as tar:
            assert tar.getnames() == ['records', 'records/m1_20261216103000.cast']
        assert 'warning' not in capsys.readouterr().err

    def test_when_the_last_save_is_old_enough_or_now(self, project, base, capsys):
        """The same rule as in a plain directory, read where the recordings of the project are."""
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
        assert 'warning' not in capsys.readouterr().err


class TestAProjectOverTwoDaysInEachLayout:
    """A project that runs past midnight, with the dates fixed, in each layout: one recording
    kept, the save interval counted, whatever directory the layout gives each day."""
    RLN = '20261216230000@@@lab.py@@@alice'           # started on the 16th at 23:00
    OTHER = '20261216230500@@@lab.py@@@bob'
    LATE = '20261217000200@@@lab.py@@@carol'          # started on the 17th

    @pytest.fixture
    def base(self, tmp_pub_dir, tmp_path):
        for rln in (self.RLN, self.OTHER, self.LATE):
            records = Path(params.records_dir(rln))
            records.mkdir(parents=True)
            (records / 'm1.cast').write_text('{"version": 2}\n')
        return tmp_path / 'archives'

    at = staticmethod(TestAProjectOverTwoDays.at)
    names = staticmethod(TestAProjectOverTwoDays.names)

    @pytest.mark.parametrize('suffix', LAYOUTS)
    def test_one_recording_kept_over_the_days(self, base, capsys, suffix):
        entry = [str(base) + suffix]
        save = save_records.save_records_for_project
        assert save(self.RLN, entry, ts='20261216235000')
        assert save(self.OTHER, entry, ts='20261216235500')
        other = place(suffix, '20261216235500', self.OTHER)
        assert self.names(base) == sorted([other, place(suffix, '20261216235000', self.RLN)])
        # after midnight, another project started (its day has no directory of the first one)
        assert save(self.LATE, entry, ts='20261217000500')
        late = place(suffix, '20261217000500', self.LATE)
        # the recording of the day before is the one replaced, wherever the layout put it
        assert save(self.RLN, entry, ts='20261217001000')
        assert self.names(base) == sorted([other, late, place(suffix, '20261217001000', self.RLN)])
        assert save(self.RLN, entry, ts='20261217001500')
        assert self.names(base) == sorted([other, late, place(suffix, '20261217001500', self.RLN)])
        made = [p for p in base.rglob('*') if p.is_dir()]
        assert all(stat.S_IMODE(p.stat().st_mode) == 0o700 for p in made)
        # every recording kept when asked so
        assert save(self.RLN, entry, ts='20261217002000', only_last_record=False)
        assert self.names(base) == sorted([other, late, place(suffix, '20261217001500', self.RLN),
                                           place(suffix, '20261217002000', self.RLN)])
        assert capsys.readouterr().err == ''
        # the day the project started holds them all with that suffix, the project's own directory too
        days = {name.split('/')[0] for name in self.names(base) if self.RLN in name}
        assert days == {'@@@day': {'2026-12-17'}, '@@@day@@@start': {'2026-12-17'}, '@@@daystart': {'2026-12-16'},
                        '@@@daystart@@@start': {'2026-12-16'}, '@@@start': {self.RLN}}[suffix]

    @pytest.mark.parametrize('suffix', LAYOUTS)
    def test_the_interval_is_counted_over_the_days(self, base, monkeypatch, suffix):
        entry = [str(base) + suffix]
        age = save_records._latest_archive_age_seconds
        self.at(monkeypatch, 2026, 12, 17, 0, 0, 40)
        assert age(self.RLN, entry) is None                                             # no directory yet
        assert save_records.save_records_for_project(self.RLN, entry, ts='20261216235950')
        assert age(self.RLN, entry) == 50.0                                             # saved on the 16th
        assert age(self.OTHER, entry) is None and age(self.LATE, entry) is None
        assert save_records.save_records_for_project(self.RLN, entry, ts='20261217000010', only_last_record=False)
        assert age(self.RLN, entry) == 30.0
        assert age(self.OTHER, entry) is None

    @pytest.mark.parametrize('suffix', LAYOUTS)
    def test_the_command_through_the_interval(self, base, monkeypatch, suffix):
        """`save_exam_records_for_project`, what an evaluation of an exam calls: nothing saved
        ten seconds after midnight when the last save was just before it."""
        monkeypatch.setattr(params, 'archive_dirs', [str(base) + suffix])
        monkeypatch.setattr(save_records, 'set_lab_dir_and_import_module',
                            lambda running_lab_name: (SimpleNamespace(), 'lab.py', running_lab_name, '/x'))
        self.at(monkeypatch, 2026, 12, 16, 23, 59, 50)
        save_records.save_exam_records_for_project(self.RLN)
        assert self.names(base) == [place(suffix, '20261216235950', self.RLN)]
        self.at(monkeypatch, 2026, 12, 17, 0, 0, 10)
        save_records.save_exam_records_for_project(self.RLN)                 # 20 s later: not due
        assert self.names(base) == [place(suffix, '20261216235950', self.RLN)]
        self.at(monkeypatch, 2026, 12, 17, 0, 1, 0)
        save_records.save_exam_records_for_project(self.RLN)                 # 70 s later: due, one kept
        assert self.names(base) == [place(suffix, '20261217000100', self.RLN)]
        save_records.save_exam_records_for_project(self.RLN, force=True)
        assert self.names(base) == [place(suffix, '20261217000100', self.RLN)]

    def test_a_plain_directory_beside_each_layout(self, base, tmp_path):
        """Each destination by its own entry: the plain one keeps its one flat recording."""
        plain = tmp_path / 'plain'
        entries = [str(plain)] + [str(base / f'e{i}') + suffix for i, suffix in enumerate(LAYOUTS)]
        for ts in ('20261216235000', '20261217001000'):
            assert save_records.save_records_for_project(self.RLN, entries, ts=ts)
        assert self.names(plain) == [place('', '20261217001000', self.RLN)]
        assert self.names(base) == sorted(f'e{i}/' + place(suffix, '20261217001000', self.RLN)
                                          for i, suffix in enumerate(LAYOUTS))

    def test_a_project_whose_name_names_no_directory(self, base, tmp_path, capsys):
        """A project directory made by hand under another kind of name has no directory of its
        own in the archives: said, the other destinations still get the recording."""
        odd = 'by-hand'
        records = Path(params.records_dir(odd))
        records.mkdir(parents=True)
        (records / 'm1.cast').write_text('{"version": 2}\n')
        plain = tmp_path / 'plain'
        entries = [str(base) + '@@@start', str(plain), str(base) + '@@@daystart@@@start']
        assert save_records.save_records_for_project(odd, entries, ts='20261217001000')
        assert self.names(plain) == [place('', '20261217001000', odd)] and not base.exists()
        err = capsys.readouterr().err
        assert err.count('warning: cannot save the records in') == 2 and 'is not a running lab name' in err
        with pytest.raises(ValueError, match='is not a running lab name'):
            save_records.save_records_for_project(odd, entries, ts='20261217001000', strict=True)
        # by day alone the name of the project is not looked at
        assert save_records.save_records_for_project(odd, [str(base) + '@@@daystart'], ts='20261217001000')
        assert self.names(base) == [f'2026-12-17/20261217001000__{odd}__records.tar.gz']

    @pytest.mark.parametrize('suffix', LAYOUTS[1:])
    def test_a_directory_named_on_the_command_line_is_literal(self, base, tmp_path, monkeypatch, suffix):
        """`sre save-records <dir>`: the directory as it is named, whatever its name ends with."""
        named = tmp_path / ('out' + suffix)
        monkeypatch.setattr(save_records, 'user_not_allowed', lambda: None)
        for rln in (self.RLN, self.OTHER):
            (Path(params.sre_projects_dir) / rln / params.info_json_name).write_text('{}')
        SRE.args = SimpleNamespace(directory=str(named), only_last_record=True)
        save_records.action_save_records()
        assert sorted(p.name.split('__', 1)[1] for p in named.iterdir()) == \
            sorted(f'{rln}__records.tar.gz' for rln in (self.RLN, self.OTHER))
        assert all(p.is_file() for p in named.iterdir()) and not (tmp_path / 'out').exists()
