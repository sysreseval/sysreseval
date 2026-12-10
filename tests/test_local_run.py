"""A lab students start from the web site only: the lab attribute ``disable_local_run``.

``sre start`` and ``sre restore`` refuse such a lab to a student at the host itself (the Qt GUI
through ``sre-wrapper``), and to nobody else: a privileged caller, an instructor of the host
(``params.admin_uids`` / ``admin_gids``), the web agent for a browser user and the labs of an
exam go through.  The lab is the fixture lab of the functional tests, as a lab of the lab
directory, started for real on the stand-in engine."""
import io
import json
import os
from pathlib import Path

import pytest

from SRE import params, utils
from SRE.command import pre_start_exam
from SRE.command import restore as restore_cmd
from SRE.command import saves as saves_cmd
from SRE.command.restore import action_restore
from SRE.command.save import do_action_save
from SRE.command.start import action_start, do_action_start
from sreweb.agent import runner
from test_functional import (  # noqa: F401  (functional_env, save_restore_env: fixtures)
    _LAB_PATH, _project_dirs, functional_env, save_restore_env)
from test_save_store import (  # noqa: F401  (configure, store_dir: fixtures)
    LAB, ME, as_user, configure, listed, projects, refused, restore_from_store, save_to_store, store_dir)

WEB_ONLY = f'{params.disable_local_run_attribute} = True'
REFUSED = f"sre: {utils.NO_LOCAL_RUN}"


@pytest.fixture(autouse=True)
def plain_environment(monkeypatch):
    """Nothing in the environment of the tests says who runs the command."""
    for name in (params.sre_origin_env_variable, 'SUDO_COMMAND', 'SUDO_USER'):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def lab_file(save_restore_env, tmp_lab_dir, monkeypatch, mock_sre_args):
    """``lab_file(extra='')`` writes the fixture lab as the lab ``x/lab.py`` of the lab
    directory, *extra* being lines added to it; the arguments of ``sre start x/lab.py``."""
    path = tmp_lab_dir / 'x' / 'lab.py'
    path.parent.mkdir()
    monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_lab_dir)])
    mock_sre_args.lab, mock_sre_args.path, mock_sre_args.debug_project = LAB, None, False
    mock_sre_args.xauth_file = None

    def write(extra: str = ''):
        path.write_text(_LAB_PATH.read_text() + (f'\n{extra}\n' if extra else ''))
    return write


def as_a_student(args, monkeypatch):
    """A login the host does not know among its instructors, through ``sre-wrapper``."""
    as_user(args, monkeypatch)
    monkeypatch.setenv('SUDO_USER', 'testuser')
    monkeypatch.setenv('SUDO_COMMAND', f'{params.sre_exe} --user start {LAB}')


def as_an_instructor(args, monkeypatch, by='uid'):
    """The user running the tests, one of the instructors of the host, through ``sre-wrapper``."""
    as_user(args, monkeypatch, login=ME)
    monkeypatch.setattr(params, 'admin_uids', [os.getuid()] if by == 'uid' else [])
    monkeypatch.setattr(params, 'admin_gids', [os.getgid()] if by == 'gid' else [])
    monkeypatch.setenv('SUDO_USER', ME)
    monkeypatch.setenv('SUDO_COMMAND', f'{params.sre_exe} --user start {LAB}')


def as_the_web_agent(args, monkeypatch, login='testuser'):
    """``sre --user`` as the web agent runs it for a browser user: in the environment it builds."""
    as_user(args, monkeypatch, login=login)
    env = runner.build_env(login)
    assert 'SUDO_COMMAND' not in env
    for name in (params.sre_origin_env_variable, 'SUDO_USER', 'USER_USERNAME', 'LOGNAME'):
        monkeypatch.setenv(name, env[name])


def as_root(args, monkeypatch):
    args.user = False


CALLERS_LET_THROUGH = [as_root, as_an_instructor, as_the_web_agent]


# ---------------------------------------------------------------------------------------------
# who the option applies to
# ---------------------------------------------------------------------------------------------

class TestWhoIsAStudentAtTheHost:
    def test_a_student_through_the_wrapper(self, mock_sre_args, monkeypatch):
        as_a_student(mock_sre_args, monkeypatch)
        assert utils.student_at_the_host()

    def test_a_privileged_caller_is_not(self, mock_sre_args, monkeypatch):
        as_root(mock_sre_args, monkeypatch)
        assert not utils.student_at_the_host()

    @pytest.mark.parametrize('by', ['uid', 'gid'])
    def test_an_instructor_of_the_host_is_not(self, mock_sre_args, monkeypatch, by):
        as_an_instructor(mock_sre_args, monkeypatch, by=by)
        assert not utils.student_at_the_host()

    def test_a_user_who_is_in_no_instructor_group_is(self, mock_sre_args, monkeypatch):
        as_an_instructor(mock_sre_args, monkeypatch, by='nothing')
        assert utils.student_at_the_host()

    def test_a_browser_user_of_the_web_agent_is_not(self, mock_sre_args, monkeypatch):
        as_the_web_agent(mock_sre_args, monkeypatch)
        assert not utils.student_at_the_host()

    def test_a_student_cannot_claim_the_web(self, mock_sre_args, monkeypatch):
        """Through sudo the environment is the student's: what it says of the origin is ignored."""
        as_a_student(mock_sre_args, monkeypatch)
        monkeypatch.setenv(params.sre_origin_env_variable, params.origin_web)
        assert utils.student_at_the_host()

    @pytest.mark.parametrize('line, disabled', [('', False), (WEB_ONLY, True),
                                                (f'{params.disable_local_run_attribute} = False', False)])
    def test_what_the_lab_says(self, tmp_path, line, disabled):
        import importlib.util
        path = tmp_path / 'lab.py'
        path.write_text(line + '\n')
        spec = importlib.util.spec_from_file_location('a_lab_of_test_local_run', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        assert utils.local_run_disabled(module) is disabled


# ---------------------------------------------------------------------------------------------
# sre start
# ---------------------------------------------------------------------------------------------

class TestStart:
    def test_a_student_at_the_host_is_refused(self, lab_file, mock_sre_args, monkeypatch, capsys):
        lab_file(WEB_ONLY)
        as_a_student(mock_sre_args, monkeypatch)
        assert refused(action_start, capsys) == REFUSED
        # ... before anything is made
        assert projects() == []
        assert os.listdir(params.sre_user_public_dir) == []

    @pytest.mark.parametrize('caller', CALLERS_LET_THROUGH)
    def test_who_is_let_through(self, lab_file, mock_sre_args, monkeypatch, caller):
        lab_file(WEB_ONLY)
        caller(mock_sre_args, monkeypatch)
        action_start()
        (rln,) = projects()
        assert params.get_lab_name_from_running_lab_name(rln) == 'x@lab.py'

    @pytest.mark.parametrize('line', ['', f'{params.disable_local_run_attribute} = False'])
    def test_a_lab_that_does_not_say_so_starts_as_before(self, lab_file, mock_sre_args, monkeypatch, line):
        lab_file(line)
        as_a_student(mock_sre_args, monkeypatch)
        action_start()
        assert len(projects()) == 1

    def test_the_labs_of_an_exam_are_started(self, lab_file, mock_sre_args, monkeypatch):
        """``sre pre-start-exam``, which the GUI runs for the student: whoever set the exam
        chose its labs."""
        lab_file(WEB_ONLY)
        exam = Path(params.sre_pub_dir) / params.exam_json_name
        exam.write_text(json.dumps({params.exam_labs: [[LAB, None]]}))
        as_a_student(mock_sre_args, monkeypatch)
        pre_start_exam.action_pre_start_exam()
        (rln,) = projects()
        assert params.get_lab_name_from_running_lab_name(rln) == 'x@lab.py'
        assert params.exam_pre_start_date in json.loads(exam.read_text())


# ---------------------------------------------------------------------------------------------
# sre restore: the new project would be one started here
# ---------------------------------------------------------------------------------------------

@pytest.fixture
def saved(lab_file, mock_sre_args, tmp_path):
    """A project of the web-only lab, started by a privileged caller, and its save file."""
    lab_file(WEB_ONLY)
    do_action_start(lab_cli_arg=LAB)
    (rln,) = projects()
    out = tmp_path / 'p.sre'
    do_action_save(rln, output=str(out))
    return rln, out.read_bytes()


def from_stdin(args, monkeypatch, data: bytes):
    monkeypatch.setattr(restore_cmd.sys, 'stdin', type('In', (), {'buffer': io.BytesIO(data)})())
    args.save_file = params.save_stdio_arg


def marked_in_titles(tmp_lab_dir):
    """The ``titles.json`` of the directory of the lab as ``sre make-titles`` writes it."""
    (tmp_lab_dir / 'x' / params.titles_file_name).write_text(
        json.dumps({params.titles_disable_local_run_key: {'lab.py': True}}))


class TestRestore:
    def test_a_file_is_not_restored_by_a_student_at_the_host(self, saved, mock_sre_args, monkeypatch, capsys):
        rln, data = saved
        as_a_student(mock_sre_args, monkeypatch)
        from_stdin(mock_sre_args, monkeypatch, data)
        assert refused(action_restore, capsys) == REFUSED
        assert projects() == [rln]

    @pytest.mark.parametrize('caller', [as_an_instructor, as_the_web_agent])
    def test_who_is_let_through(self, saved, mock_sre_args, monkeypatch, caller):
        rln, data = saved
        caller(mock_sre_args, monkeypatch)
        from_stdin(mock_sre_args, monkeypatch, data)
        action_restore()
        assert len(projects()) == 2

    def test_a_saved_project_is_not_restored_by_a_student_at_the_host(self, saved, configure, mock_sre_args,
                                                                      monkeypatch, capsys):
        """`sre restore --store`, the Restore Project of the GUI: the lab itself is read, whatever
        the list says."""
        rln, _data = saved
        configure()
        as_a_student(mock_sre_args, monkeypatch)
        entry = save_to_store(mock_sre_args, capsys, rln)
        (row,) = listed(mock_sre_args, capsys)[params.saves_list_keyword]
        assert row[params.saves_restorable_keyword] is True       # no titles.json tells it here
        assert refused(lambda: restore_from_store(mock_sre_args, entry['id']), capsys) == REFUSED
        assert projects() == [rln]

    def test_the_list_of_saved_projects_says_why(self, saved, configure, mock_sre_args, monkeypatch, capsys,
                                                 tmp_lab_dir):
        rln, _data = saved
        configure()
        marked_in_titles(tmp_lab_dir)
        as_a_student(mock_sre_args, monkeypatch)
        entry = save_to_store(mock_sre_args, capsys, rln)
        (row,) = listed(mock_sre_args, capsys)[params.saves_list_keyword]
        assert (row[params.saves_restorable_keyword], row[params.saves_why_not_keyword]) == (False, saves_cmd.WEB_ONLY)
        line = refused(lambda: restore_from_store(mock_sre_args, entry['id']), capsys)
        assert line == f"sre: this saved project cannot be restored here: {saves_cmd.WEB_ONLY}"
        assert projects() == [rln]

    def test_an_instructor_restores_a_saved_project(self, lab_file, configure, mock_sre_args, monkeypatch, capsys,
                                                    tmp_lab_dir):
        """An instructor at the host, through the wrapper like a student: the project is started,
        saved and restored, and the list has nothing against it, whatever the titles.json says."""
        lab_file(WEB_ONLY)
        configure()
        marked_in_titles(tmp_lab_dir)
        as_an_instructor(mock_sre_args, monkeypatch)
        action_start()
        (rln,) = projects()
        save_to_store(mock_sre_args, capsys, rln)
        (row,) = listed(mock_sre_args, capsys)[params.saves_list_keyword]
        assert (row[params.saves_restorable_keyword], row[params.saves_why_not_keyword]) == (True, '')
        new = restore_from_store(mock_sre_args, row['id'])
        assert new != rln and params.get_lab_name_from_running_lab_name(new) == 'x@lab.py'

    def test_a_privileged_caller_restores_the_saved_project_of_a_student(self, saved, configure, mock_sre_args,
                                                                         monkeypatch, capsys, tmp_lab_dir):
        rln, _data = saved
        configure()
        marked_in_titles(tmp_lab_dir)
        as_a_student(mock_sre_args, monkeypatch)
        save_to_store(mock_sre_args, capsys, rln)
        as_root(mock_sre_args, monkeypatch)
        (row,) = listed(mock_sre_args, capsys)[params.saves_list_keyword]
        assert (row[params.saves_restorable_keyword], row[params.saves_why_not_keyword]) == (True, '')
        new = restore_from_store(mock_sre_args, row['id'])
        assert params.get_lab_name_from_running_lab_name(new) == 'x@lab.py'
