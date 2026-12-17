"""`sre eval --save-records`: an evaluation followed by the save of the recordings of the
terminals, as `sre eval-exam` and `sre end-exam` do for an exam of the host.  The web agent asks
for it with the evaluations of an exam of the web site.  A real project of the test lab, evaluated
by the real command on the stubbed engine."""
import tarfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from SRE import params
from SRE.command import eval as eval_cmd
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
