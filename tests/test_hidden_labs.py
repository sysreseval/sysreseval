"""A hidden lab is refused to a student at the host.

A lab is hidden when its file name, or the name of a directory above it, holds one of
``params.exam_only_affix``: ``sre list`` leaves it out.  ``sre start`` and ``sre restore`` then
refuse it to a student at the host itself (``utils.student_at_the_host``: through
``sre-wrapper``, not the web agent, not an instructor of the host), with the line of a name
that names nothing, so that a name cannot be tested.  A privileged caller, an instructor of the
host (``params.admin_uids`` / ``admin_gids``), the web agent (which checks the lab itself) and
the labs of an exam go through; so does every command on a project that runs.

The lab is the fixture lab of the functional tests, written in the lab directory under the
name of each case and started for real on the stand-in engine."""
import json
import os
from pathlib import Path

import pytest

from SRE import params, utils
from SRE.command import pre_start_exam
from SRE.command import saves as saves_cmd
from SRE.command.restore import action_restore
from SRE.command.save import do_action_save
from SRE.command.start import action_start, do_action_start
from test_functional import (  # noqa: F401  (functional_env, save_restore_env: fixtures)
    _LAB_PATH, functional_env, save_restore_env)
from test_local_run import (  # noqa: F401  (plain_environment: a fixture of every test here)
    as_a_student, as_an_instructor, as_root, as_the_web_agent, from_stdin, plain_environment)
from test_save_store import (  # noqa: F401  (configure, store_dir: fixtures)
    as_user, configure, listed, projects, restore_from_store, save_to_store, store_dir)

# where the word that hides a lab may be: '{}' is one of params.exam_only_affix
SHAPES = ['x/a{}b.py',          # in the name of the file
          'x/a{}b/lab.py',      # in the name of the directory of the lab
          'a{}b/x/lab.py',      # in the name of a directory further up
          'x/a{}b',             # in the name of a directory lab (it holds srelab.py)
          'x/{}.py']            # the whole name
HIDDEN = [shape.format(affix) for affix in params.exam_only_affix for shape in SHAPES]
ONE_OF_EACH_SHAPE = [shape.format('_HIDDEN_') for shape in SHAPES]
ONE_OF_EACH_WORD = [SHAPES[0].format(affix) for affix in params.exam_only_affix]
A_HIDDEN_LAB = 'x/_HIDDEN_y/lab.py'
# names that hold no such word: a part of one, another case, a word of the list cut short
NOT_HIDDEN = ['x/ssh_EXAM.py', 'x/EXAM_ssh.py', 'x/_hidden_/lab.py', 'x/_Draft_.py', 'x/HIDDEN/lab.py', 'x/lab.py']


def does_not_exist(name: str) -> tuple:
    """What a command that refuses the lab *name* ends with: its status and all it wrote on
    stderr, the line of a name that names nothing."""
    return 1, f"sre: lab '{name}' does not exist\n"


def ended(action, capsys) -> tuple:
    """The status of a command that ends refusing, and all it wrote on stderr."""
    capsys.readouterr()
    with pytest.raises(SystemExit) as e:
        action()
    return e.value.code, capsys.readouterr().err


def lab_name_of(running_lab_name: str) -> str:
    return params.get_lab_name_from_running_lab_name(running_lab_name).replace('@', '/')


@pytest.fixture
def lab(save_restore_env, tmp_lab_dir, tmp_path, monkeypatch, mock_sre_args):
    """``lab(name)`` writes the fixture lab as the lab *name* of the lab directory (a name
    without ``.py``: a directory lab); each import of it adds its name to ``lab.imported()``."""
    monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_lab_dir)])
    mock_sre_args.path, mock_sre_args.debug_project, mock_sre_args.xauth_file = None, False, None
    mark = tmp_path / 'imported'

    def write(name: str) -> Path:
        path = tmp_lab_dir / name
        if not name.endswith('.py'):
            path = path / params.srelab_py_name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_LAB_PATH.read_text() + f"\nopen({str(mark)!r}, 'a').write({name!r} + '\\n')\n")
        return path

    write.imported = lambda: mark.read_text().splitlines() if mark.exists() else []
    return write


def start(args, name: str):
    args.lab = name
    action_start()


def nothing_was_made():
    assert projects() == []
    assert os.listdir(params.sre_user_public_dir) == []


# ---------------------------------------------------------------------------------------------
# sre start
# ---------------------------------------------------------------------------------------------

class TestStart:
    @pytest.mark.parametrize('name', HIDDEN)
    def test_a_student_at_the_host_is_told_that_the_lab_does_not_exist(self, lab, mock_sre_args, monkeypatch,
                                                                       capsys, name):
        lab(name)
        assert name not in utils.get_lab_list() and name in utils.get_lab_list(include_exam_only_labs=True)
        as_a_student(mock_sre_args, monkeypatch)
        assert ended(lambda: start(mock_sre_args, name), capsys) == does_not_exist(name)
        # ... before the file of the lab is read, and before anything is made
        assert lab.imported() == []
        nothing_was_made()

    @pytest.mark.parametrize('name', ONE_OF_EACH_SHAPE)
    def test_the_line_is_the_one_of_a_name_that_names_nothing(self, lab, mock_sre_args, monkeypatch, capsys, name):
        """Nothing a student reads tells a hidden lab from a name they made up: the same words,
        the same status, for the lab that is there and for the one that is not."""
        missing = name.replace('_HIDDEN_', '_HIDDEN_no')
        lab(name)
        as_a_student(mock_sre_args, monkeypatch)
        there = ended(lambda: start(mock_sre_args, name), capsys)
        not_there = ended(lambda: start(mock_sre_args, missing), capsys)
        assert there == does_not_exist(name) and not_there == does_not_exist(missing)
        # and it is what a privileged caller reads for a name that names nothing
        as_root(mock_sre_args, monkeypatch)
        assert ended(lambda: start(mock_sre_args, missing), capsys) == not_there

    @pytest.mark.parametrize('name', ONE_OF_EACH_SHAPE + ONE_OF_EACH_WORD[:-1])
    def test_a_privileged_caller_starts_it(self, lab, mock_sre_args, monkeypatch, name):
        lab(name)
        as_root(mock_sre_args, monkeypatch)
        start(mock_sre_args, name)
        (rln,) = projects()
        assert lab_name_of(rln) == name and lab.imported() == [name]

    @pytest.mark.parametrize('caller', [as_root, as_an_instructor, as_the_web_agent])
    def test_who_is_let_through(self, lab, mock_sre_args, monkeypatch, caller):
        lab(A_HIDDEN_LAB)
        caller(mock_sre_args, monkeypatch)
        start(mock_sre_args, A_HIDDEN_LAB)
        (rln,) = projects()
        assert lab_name_of(rln) == A_HIDDEN_LAB

    def test_an_instructor_of_the_host_by_a_group(self, lab, mock_sre_args, monkeypatch):
        lab(A_HIDDEN_LAB)
        as_an_instructor(mock_sre_args, monkeypatch, by='gid')
        start(mock_sre_args, A_HIDDEN_LAB)
        assert [lab_name_of(rln) for rln in projects()] == [A_HIDDEN_LAB]

    def test_a_user_who_is_no_instructor_of_the_host_is_refused(self, lab, mock_sre_args, monkeypatch, capsys):
        """The user of the instructor tests, when neither their uid nor a group of theirs is in
        the lists of the host."""
        lab(A_HIDDEN_LAB)
        as_an_instructor(mock_sre_args, monkeypatch, by='nothing')
        assert ended(lambda: start(mock_sre_args, A_HIDDEN_LAB), capsys) == does_not_exist(A_HIDDEN_LAB)
        nothing_was_made()

    def test_a_student_cannot_claim_the_web(self, lab, mock_sre_args, monkeypatch, capsys):
        """Through sudo the environment is the student's: what it says of the origin is ignored."""
        lab(A_HIDDEN_LAB)
        as_a_student(mock_sre_args, monkeypatch)
        monkeypatch.setenv(params.sre_origin_env_variable, params.origin_web)
        assert ended(lambda: start(mock_sre_args, A_HIDDEN_LAB), capsys) == does_not_exist(A_HIDDEN_LAB)
        nothing_was_made()

    @pytest.mark.parametrize('name', NOT_HIDDEN)
    def test_a_lab_of_the_list_starts_as_before(self, lab, mock_sre_args, monkeypatch, name):
        lab(name)
        assert name in utils.get_lab_list()
        as_a_student(mock_sre_args, monkeypatch)
        start(mock_sre_args, name)
        assert [lab_name_of(rln) for rln in projects()] == [name]

    def test_a_listed_link_to_a_hidden_lab_starts_under_its_listed_name(self, lab, mock_sre_args, monkeypatch,
                                                                        capsys, tmp_lab_dir):
        """What a student starts is what their list holds: a link in a listed directory offers a
        hidden lab under the name of the link, and the hidden name stays refused."""
        lab(A_HIDDEN_LAB)
        (tmp_lab_dir / 'x' / 'offered.py').symlink_to(Path('_HIDDEN_y') / 'lab.py')
        assert 'x/offered.py' in utils.get_lab_list()
        as_a_student(mock_sre_args, monkeypatch)
        assert ended(lambda: start(mock_sre_args, A_HIDDEN_LAB), capsys) == does_not_exist(A_HIDDEN_LAB)
        start(mock_sre_args, 'x/offered.py')
        assert [lab_name_of(rln) for rln in projects()] == ['x/offered.py']

    def test_a_listed_link_to_a_hidden_directory(self, lab, mock_sre_args, monkeypatch, capsys, tmp_lab_dir):
        lab(A_HIDDEN_LAB)
        (tmp_lab_dir / 'x' / 'offered').symlink_to('_HIDDEN_y')
        assert 'x/offered/lab.py' in utils.get_lab_list()
        as_a_student(mock_sre_args, monkeypatch)
        assert ended(lambda: start(mock_sre_args, A_HIDDEN_LAB), capsys) == does_not_exist(A_HIDDEN_LAB)
        start(mock_sre_args, 'x/offered/lab.py')
        assert [lab_name_of(rln) for rln in projects()] == ['x/offered/lab.py']

    @pytest.mark.parametrize('caller', [as_root, as_an_instructor, as_the_web_agent])
    @pytest.mark.parametrize('name', ['x/offered/lab.py', A_HIDDEN_LAB])
    def test_who_starts_hidden_labs_starts_it_under_both_names(self, lab, mock_sre_args, monkeypatch, tmp_lab_dir,
                                                               caller, name):
        """A hidden directory with a listed link beside it is in the full list under both names,
        whichever the file system gives first: nobody is told that a lab of the list of a
        student does not exist."""
        lab(A_HIDDEN_LAB)
        (tmp_lab_dir / 'x' / 'offered').symlink_to('_HIDDEN_y')
        assert 'x/offered/lab.py' in utils.get_lab_list()
        caller(mock_sre_args, monkeypatch)
        start(mock_sre_args, name)
        assert [lab_name_of(rln) for rln in projects()] == [name]

    @pytest.mark.parametrize('name', ['x/offered', 'x/_HIDDEN_y'])
    def test_a_hidden_directory_lab_with_a_listed_link(self, lab, mock_sre_args, monkeypatch, capsys, tmp_lab_dir,
                                                       name):
        lab('x/_HIDDEN_y')
        (tmp_lab_dir / 'x' / 'offered').symlink_to('_HIDDEN_y')
        assert utils.get_lab_list() == ['x/offered']
        as_a_student(mock_sre_args, monkeypatch)
        assert ended(lambda: start(mock_sre_args, 'x/_HIDDEN_y'), capsys) == does_not_exist('x/_HIDDEN_y')
        as_root(mock_sre_args, monkeypatch)
        start(mock_sre_args, name)
        assert [lab_name_of(rln) for rln in projects()] == [name]

    def test_the_labs_of_an_exam_are_started(self, lab, mock_sre_args, monkeypatch):
        """``sre pre-start-exam``, which the GUI runs for the student: the labs of an exam are
        hidden ones, and whoever set the exam chose them."""
        lab(A_HIDDEN_LAB)
        exam = Path(params.sre_pub_dir) / params.exam_json_name
        exam.write_text(json.dumps({params.exam_labs: [[A_HIDDEN_LAB, None]]}))
        as_a_student(mock_sre_args, monkeypatch)
        pre_start_exam.action_pre_start_exam()
        (rln,) = projects()
        assert lab_name_of(rln) == A_HIDDEN_LAB
        assert params.exam_pre_start_date in json.loads(exam.read_text())

    def test_a_project_of_a_hidden_lab_that_runs_is_not_concerned(self, lab, mock_sre_args, monkeypatch):
        """What every command on a running project does first (``eval``, ``state``, ``connect``,
        ``hint``, ``save``): the lab of the project is read, whatever the list of the caller."""
        lab(A_HIDDEN_LAB)
        do_action_start(lab_cli_arg=A_HIDDEN_LAB)
        (rln,) = projects()
        as_a_student(mock_sre_args, monkeypatch)
        module, lab_name, running, srelab_file = utils.set_lab_dir_and_import_module(running_lab_name=rln)
        assert (lab_name.replace('@', '/'), running) == (A_HIDDEN_LAB, rln) and hasattr(module, 'NetScheme')
        assert Path(srelab_file).name == 'lab.py'


class TestTheListOfTheCaller:
    """The rule in ``utils.set_lab_dir_and_import_module``: the lab of a new project is one of
    the list of the caller."""

    def test_only_a_student_at_the_host_gets_the_short_list(self, lab, mock_sre_args, capsys):
        lab(A_HIDDEN_LAB)
        asked = lambda **kwargs: utils.set_lab_dir_and_import_module(      # noqa: E731
            start_projet=True, lab_cli_arg=A_HIDDEN_LAB, **kwargs)
        assert asked()[1].replace('@', '/') == A_HIDDEN_LAB
        assert asked(for_a_student_at_the_host=False)[1].replace('@', '/') == A_HIDDEN_LAB
        assert ended(lambda: asked(for_a_student_at_the_host=True), capsys) == does_not_exist(A_HIDDEN_LAB)

    def test_a_start_by_its_function_names_any_lab(self, lab, mock_sre_args, monkeypatch):
        """``do_action_start()`` as the exam commands call it, in user mode too: without the
        word of ``sre start`` that the caller is a student at the host."""
        lab(A_HIDDEN_LAB)
        as_a_student(mock_sre_args, monkeypatch)
        do_action_start(lab_cli_arg=A_HIDDEN_LAB)
        assert [lab_name_of(rln) for rln in projects()] == [A_HIDDEN_LAB]


# ---------------------------------------------------------------------------------------------
# sre restore: the new project would be one started here
# ---------------------------------------------------------------------------------------------

@pytest.fixture
def saved(lab, mock_sre_args, tmp_path):
    """A project of a hidden lab, started by a privileged caller, and its save file."""
    lab(A_HIDDEN_LAB)
    do_action_start(lab_cli_arg=A_HIDDEN_LAB)
    (rln,) = projects()
    out = tmp_path / 'p.sre'
    do_action_save(rln, output=str(out))
    return rln, out.read_bytes()


def nothing_is_left_of_a_restore(rln):
    assert projects() == [rln]
    assert os.listdir(params.save_tmp_dir) == []


class TestRestore:
    def test_a_file_is_not_restored_by_a_student_at_the_host(self, saved, lab, mock_sre_args, monkeypatch, capsys):
        rln, data = saved
        imports = lab.imported()
        as_a_student(mock_sre_args, monkeypatch)
        from_stdin(mock_sre_args, monkeypatch, data)
        assert ended(action_restore, capsys) == does_not_exist(A_HIDDEN_LAB)
        assert lab.imported() == imports        # the file of the lab was not read
        nothing_is_left_of_a_restore(rln)

    def test_the_line_is_the_one_of_a_lab_that_is_gone(self, saved, mock_sre_args, monkeypatch, capsys, tmp_lab_dir):
        """A save file that names a hidden lab and one that names a lab that is not there read
        the same to a student, and as the second reads to a privileged caller."""
        rln, data = saved
        as_a_student(mock_sre_args, monkeypatch)
        from_stdin(mock_sre_args, monkeypatch, data)
        there = ended(action_restore, capsys)
        (tmp_lab_dir / A_HIDDEN_LAB).unlink()
        from_stdin(mock_sre_args, monkeypatch, data)
        assert ended(action_restore, capsys) == there == does_not_exist(A_HIDDEN_LAB)
        as_root(mock_sre_args, monkeypatch)
        from_stdin(mock_sre_args, monkeypatch, data)
        assert ended(action_restore, capsys) == there

    @pytest.mark.parametrize('caller', [as_root, as_an_instructor, as_the_web_agent])
    def test_who_is_let_through(self, saved, mock_sre_args, monkeypatch, caller):
        rln, data = saved
        caller(mock_sre_args, monkeypatch)
        from_stdin(mock_sre_args, monkeypatch, data)
        action_restore()
        assert sorted(lab_name_of(name) for name in projects()) == [A_HIDDEN_LAB, A_HIDDEN_LAB]

    def test_a_lab_of_the_list_is_restored_as_before(self, lab, mock_sre_args, monkeypatch, tmp_path):
        lab('x/lab.py')
        do_action_start(lab_cli_arg='x/lab.py')
        (rln,) = projects()
        out = tmp_path / 'p.sre'
        do_action_save(rln, output=str(out))
        as_a_student(mock_sre_args, monkeypatch)
        from_stdin(mock_sre_args, monkeypatch, out.read_bytes())
        action_restore()
        assert [lab_name_of(name) for name in projects()] == ['x/lab.py', 'x/lab.py']

    def test_a_saved_project_of_the_web_site(self, saved, configure, mock_sre_args, monkeypatch, capsys):
        """``sre restore --store``, the Restore Project of the GUI: the list of the saved
        projects already says that the lab is not one the student starts, and the restore is
        refused there, before the save is read."""
        rln, _data = saved
        configure()
        as_root(mock_sre_args, monkeypatch)
        mock_sre_args.owner = 'testuser'
        entry = save_to_store(mock_sre_args, capsys, rln)
        mock_sre_args.owner = None
        as_a_student(mock_sre_args, monkeypatch)
        (row,) = listed(mock_sre_args, capsys)[params.saves_list_keyword]
        assert (row[params.saves_restorable_keyword], row[params.saves_why_not_keyword]) == (False, saves_cmd.NOT_LISTED)
        said = ended(lambda: restore_from_store(mock_sre_args, entry['id']), capsys)
        assert said == (1, f"sre: this saved project cannot be restored here: {saves_cmd.NOT_LISTED}\n")
        nothing_is_left_of_a_restore(rln)
