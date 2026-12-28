"""The flavor and the attributes a ``titles.json`` gives to the labs of its directory, in the
commands: ``sre start`` (which flavor a project gets, the form that is not asked), the
evaluation, ``sre hint``, the ``info.json`` of a running project when the file changes, an exam,
save and restore.

The real commands on real projects, with the stubbed engine.  The lab directory of these tests
has the two fixture labs in ``shipped/`` and a directory ``course/`` that links them: the
settings are those of the directory a lab is **named** in, so the two names of one file are two
labs here.  The pure reader of the options is tested in ``tests/test_titles_settings.py``."""
import datetime
import io
import json
import os
import time
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from SRE import hint_penalties, params, utils
from SRE.command import eval as eval_cmd
from SRE.command import hint as hint_cmd
from SRE.command import pre_start_exam
from SRE.command import start as start_cmd
from SRE.command.check_eval import action_check_eval
from SRE.command.re_eval import action_re_eval
from SRE.command.restore import do_action_restore
from SRE.command.save import do_action_save
from SRE.command.start import do_action_start
from SRE.command.stop import action_stop
from SRE.lib_sre import Grade0
from SRE.params import SRE
from test_functional import (_fake_run_tests_on_machine, _read_archive, functional_env,  # noqa: F401  (fixtures)
                             save_restore_env)

LAB = Path(__file__).parent / 'labs' / 'flavor_test_lab.py'
HINTS_LAB = Path(__file__).parent / 'labs' / 'hints_test_lab.py'
FREE_HINTS_LAB = Path(__file__).parent / 'labs' / 'free_hints_test_lab.py'

FLAVORS = params.titles_flavors_key
ATTRIBUTES = params.titles_attributes_key
ALL = params.titles_all_labs_key

# how old the lab files and the directories of the tree are, in seconds: older than an info.json
# a test makes `older`
LONG_AGO = 5000

# the machines of the fixture lab for each flavor
DEFAULT_MACHINES = ['client1', 'router']
BIG_MACHINES = ['client1', 'client2', 'client3', 'router', 'server']


@pytest.fixture
def env(functional_env, mock_sre_args, monkeypatch):    # noqa: F811
    """The environment of the functional tests, with `sre hint`; the projects are not debug
    projects (an unset flag of the MagicMock args is truthy)."""
    for name in ('drop_privileges_permanently_if_not_needed', 'set_sudo_uid_for_username'):
        monkeypatch.setattr(hint_cmd, name, lambda _: None)
    mock_sre_args.debug_project = False
    utils._titles_cache.clear()
    return functional_env


@pytest.fixture
def tree(env, tmp_lab_dir, monkeypatch):
    """The lab directory: ``shipped/flavors.py`` and ``shipped/hints.py`` (the fixture labs),
    and ``course/`` with a link to each."""
    monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_lab_dir)])
    shipped, course = tmp_lab_dir / 'shipped', tmp_lab_dir / 'course'
    shipped.mkdir()
    course.mkdir()
    for name, source in (('flavors.py', LAB), ('hints.py', HINTS_LAB)):
        (shipped / name).write_text(source.read_text())
        (course / name).symlink_to(shipped / name)
    # written some time ago: a project started now is newer than its lab file and its directory
    for path in (shipped / 'flavors.py', shipped / 'hints.py', shipped, course):
        older(path, LONG_AGO)
    return SimpleNamespace(root=tmp_lab_dir, shipped=shipped, course=course)


def _project_dirs() -> list:
    """The running projects (none before the first start: the directory is not there yet)."""
    directory = Path(params.sre_projects_dir)
    return sorted(p.name for p in directory.iterdir() if '@@@' in p.name) if directory.is_dir() else []


def settings(directory: Path, flavors=None, attributes=None, text=None) -> Path:
    """Write the ``titles.json`` of *directory* with the two options (or *text* as it is), as an
    editor does: a new file put in place of the one of before."""
    titles = {'flavors.py': 'Flavors', 'hints.py': 'Hints', '@sort': 'title'}
    if flavors is not None:
        titles[FLAVORS] = flavors
    if attributes is not None:
        titles[ATTRIBUTES] = attributes
    path = directory / params.titles_file_name
    fresh = directory / 'titles.json.new'
    fresh.write_text(json.dumps(titles) if text is None else text)
    os.replace(fresh, path)
    return path


def start(lab, *, user=False, path=False, **kwargs) -> str:
    """Start *lab* (its name in the lab directory, or its path with *path*) and return the name
    of the new project.  Two projects of one lab started in the same second would have one
    name: the clock of the name is moved."""
    before = set(_project_dirs())
    name_of = params.get_running_lab_name

    def later(lab_name, instance_start_date):
        return name_of(lab_name=lab_name,
                       instance_start_date=instance_start_date + datetime.timedelta(seconds=len(before)))
    SRE.args.user = user
    try:
        with patch.object(params, 'get_running_lab_name', later):
            do_action_start(lab_cli_arg=str(lab), lab_cli_arg_is_path=path, **kwargs)
    finally:
        SRE.args.user = False
    (name,) = set(_project_dirs()) - before
    return name


def not_started(capsys, lab, **kwargs) -> tuple:
    """The start must end the command and leave no project: ``(exit code, stderr)``."""
    before = _project_dirs()
    capsys.readouterr()
    with pytest.raises(SystemExit) as e:
        start(lab, **kwargs)
    assert _project_dirs() == before
    return e.value.code, capsys.readouterr().err


def project(rln) -> Path:
    return Path(params.sre_projects_dir) / rln


def info(rln) -> dict:
    return json.loads((project(rln) / 'info.json').read_text())


def data_of(rln) -> dict:
    """The fields of the Data of the project (its flavor under ``flavor``)."""
    return json.loads((project(rln) / '.private' / 'data.json').read_text())['data']


def flavor_of(rln) -> dict:
    return data_of(rln)['flavor']['data']


def machines(rln) -> list:
    return sorted(machine['name'] for machine in info(rln)['machines'])


def keys_about_hints(rln) -> list:
    """The keys of info.json, at any depth, that name the hints."""
    found = []

    def walk(value):
        if isinstance(value, dict):
            found.extend(key for key in value if 'hint' in key)
            for inner in value.values():
                walk(inner)
        elif isinstance(value, list):
            for inner in value:
                walk(inner)
    walk(info(rln))
    return sorted(found)


def evaluate(rln, *, user=False, auto_eval=False) -> dict | None:
    """Run `sre [--user] eval [--auto-eval]`: what it prints (None: nothing)."""
    args = SRE.args
    SRE.args = SimpleNamespace(running_lab=rln, user=user, debug=False, auto_eval=auto_eval, save_records=None)
    out = io.StringIO()
    try:
        with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine), \
                redirect_stdout(out):
            eval_cmd.action_eval()
    finally:
        SRE.args = args
    return json.loads(out.getvalue()) if out.getvalue() else None


def grades(result) -> dict:
    return {element['title']: element['grade'] for element in result['grades']}


def shown(result) -> list:
    """What a self-evaluation shows of each element: ``(grade, letter)``, one of them None."""
    return [(element['grade'], element['grade_letter']) for element in result['grades']]


def archives(rln, directory=None) -> list:
    directory = Path(directory if directory is not None else params.archive_dirs[0])
    return sorted(path for path in directory.iterdir() if rln in path.name) if directory.is_dir() else []


def take(rln, question, level) -> dict:
    """Run `sre --user hint`; what it prints."""
    args = SRE.args
    args.running_lab, args.question, args.level, args.user = rln, question, level, True
    out = io.StringIO()
    try:
        with redirect_stdout(out):
            hint_cmd.action_hint()
    finally:
        args.user = False
    return json.loads(out.getvalue())


def without_sources(err: str) -> str:
    """The stderr of `sre re-eval` less what it tells at its end of the sources of the archives
    (the lab file and the files of ``lib/``: `test_sources_commands.py`): one line, then the
    indented ones under it."""
    lines = err.splitlines(keepends=True)
    for at, line in enumerate(lines):
        if line.startswith('sources of this re-evaluation: '):
            end = at + 1
            while end < len(lines) and lines[end].startswith('  '):
                end += 1
            del lines[at:end]
            break
    return ''.join(lines)


def older(path: Path, seconds=100):
    """Give *path* a time in the past: what is written next is newer than it."""
    past = time.time() - seconds
    os.utime(path, (past, past))


# -- which flavor a start takes --------------------------------------------------------------------

class TestTheFlavorOfAStart:
    def test_the_lab_asks_its_form_without_a_flavor(self, tree, capsys):
        """The lab as it is shipped: nothing changes for it."""
        settings(tree.course, flavors={'flavors.py': {'size': 'large'}})
        code, err = not_started(capsys, 'shipped/flavors.py', user=True)
        assert code == params.exit_code_flavor_form_needed
        event = json.loads(err.strip().splitlines()[-1])
        assert (event['phase'], event['status']) == ('flavor_form', 'needed')

    def test_a_student_starts_without_the_form(self, tree):
        settings(tree.course, flavors={'flavors.py': {'size': 'large', 'clients': 2}})
        rln = start('course/flavors.py', user=True)
        assert flavor_of(rln) == {'size': 'large', 'clients': 2, 'hosts': True, 'label': 'plain'}
        assert machines(rln) == ['client1', 'client2', 'router', 'server']
        assert '__flavor_name' not in data_of(rln)

    def test_the_data_of_the_lab_are_generated_with_it(self, tree):
        settings(tree.course, flavors={'flavors.py': {'clients': 2, 'label': 'course', 'hosts': False}})
        data = data_of(start('course/flavors.py', user=True))
        assert (data['size'], data['clients'], data['label'], data['hosts']) == ('small', 2, 'course', False)

    def test_an_empty_table_is_the_default_flavor_without_the_form(self, tree):
        settings(tree.course, flavors={'flavors.py': {}})
        rln = start('course/flavors.py', user=True)
        assert flavor_of(rln) == {'size': 'small', 'clients': 1, 'hosts': True, 'label': 'plain'}
        assert machines(rln) == DEFAULT_MACHINES

    def test_a_preset_by_its_name(self, tree):
        """Its name is recorded with the project, as for a preset an instructor names."""
        settings(tree.course, flavors={'flavors.py': 'big'})
        rln = start('course/flavors.py', user=True)
        assert flavor_of(rln)['label'] == 'preset big' and machines(rln) == BIG_MACHINES
        assert data_of(rln)['__flavor_name'] == 'big'

    def test_values_a_student_may_not_choose(self, tree, capsys):
        """`allowed_by_user()` is for what a student types: the file is the instructor's."""
        settings(tree.course, flavors={'flavors.py': {'clients': 3}})
        assert flavor_of(start('course/flavors.py', user=True))['clients'] == 3
        # the same values typed by a student in the form of the shipped lab
        SRE.args.flavor_json = json.dumps({'clients': '3'})
        code, err = not_started(capsys, 'shipped/flavors.py', user=True)
        assert code == params.exit_code_flavor_not_allowed and 'at most two clients' in err

    def test_a_privileged_caller_gets_it_too(self, tree):
        settings(tree.course, flavors={'flavors.py': 'big'})
        assert machines(start('course/flavors.py')) == BIG_MACHINES
        assert machines(start('shipped/flavors.py')) == DEFAULT_MACHINES

    def test_a_lab_started_by_its_path(self, tree):
        """`sre start -p` (privileged) names the project by the path with its links resolved, as
        before: the lab is the one of the directory its file is in, whose settings it gets."""
        settings(tree.course, flavors={'flavors.py': 'big'})
        rln = start(tree.course / 'flavors.py', path=True)
        assert params.get_lab_name_from_running_lab_name(rln) == str(tree.shipped / 'flavors.py').replace('/', '@')
        assert machines(rln) == DEFAULT_MACHINES
        settings(tree.shipped, flavors={'flavors.py': 'big'})
        assert machines(start(tree.course / 'flavors.py', path=True)) == BIG_MACHINES
        assert machines(start(tree.shipped / 'flavors.py', path=True)) == BIG_MACHINES

    def test_a_lab_that_is_a_directory(self, tree):
        directory = tree.course / 'tp'
        directory.mkdir()
        (directory / params.srelab_py_name).write_text(LAB.read_text())
        settings(tree.course, flavors={'tp': 'big', 'flavors.py': {'clients': 2}})
        assert machines(start('course/tp', user=True)) == BIG_MACHINES
        assert machines(start(directory, path=True)) == BIG_MACHINES
        assert machines(start(directory / params.srelab_py_name, path=True)) == BIG_MACHINES

    def test_the_file_of_another_directory_says_nothing(self, tree):
        settings(tree.root, flavors={'flavors.py': 'big', 'course/flavors.py': 'big'})
        settings(tree.shipped, flavors={'flavors.py': 'big'})
        assert machines(start('course/flavors.py')) == DEFAULT_MACHINES

    # -- what wins over it

    def test_a_preset_named_by_the_caller_wins(self, tree):
        settings(tree.course, flavors={'flavors.py': 'big'})
        rln = start('course/flavors.py', flavor_name='tiny')
        assert flavor_of(rln)['label'] == 'preset tiny' and data_of(rln)['__flavor_name'] == 'tiny'

    def test_the_values_of_a_privileged_caller_win(self, tree):
        settings(tree.course, flavors={'flavors.py': 'big'})
        SRE.args.flavor_json = json.dumps({'clients': '2'})
        rln = start('course/flavors.py')
        assert flavor_of(rln) == {'size': 'small', 'clients': 2, 'hosts': True, 'label': 'plain'}
        assert '__flavor_name' not in data_of(rln)
        SRE.args.flavor_json, SRE.args.flavor = None, ['size:large']
        assert flavor_of(start('course/flavors.py'))['size'] == 'large'

    @pytest.mark.parametrize('given', [{'flavor_json': '{"clients": "2"}'}, {'flavor': ['clients:2']}])
    def test_the_values_of_a_student_are_refused(self, tree, capsys, given):
        """The form is not asked for such a lab: a student who gives values anyway (the command
        line of the wrapper) does not choose in place of the file."""
        settings(tree.course, flavors={'flavors.py': 'big'})
        for name, value in given.items():
            setattr(SRE.args, name, value)
        code, err = not_started(capsys, 'course/flavors.py', user=True)
        assert (code, err) == (1, f"sre: {start_cmd.FLAVOR_ALREADY_SET}\n")
        # the same values for the lab without a flavor in its directory: as before
        assert flavor_of(start('shipped/flavors.py', user=True))['clients'] == 2

    def test_a_data_version_does_not_take_the_flavor_of_the_entry(self, tree):
        """The Data are drawn from the version, as without the file: the flavor of the entry is
        not put on them."""
        text = LAB.read_text()
        before = "def generate(cls, flavor: Flavor = None):"
        assert before in text
        (tree.course / 'versions.py').write_text(
            text.replace(before, "def generate(cls, flavor: Flavor = None, data_version=None):"))
        settings(tree.course, flavors={'versions.py': 'big'})
        assert machines(start('course/versions.py')) == BIG_MACHINES
        SRE.args.data_version = '7'
        try:
            rln = start('course/versions.py')
        finally:
            SRE.args.data_version = None
        assert machines(rln) == DEFAULT_MACHINES
        assert flavor_of(rln)['label'] == 'plain' and '__flavor_name' not in data_of(rln)

    def test_the_form_is_asked_again_once_the_entry_is_gone(self, tree, capsys):
        settings(tree.course, flavors={'flavors.py': 'big'})
        start('course/flavors.py', user=True)
        settings(tree.course, flavors={'hints.py': None})
        code, _ = not_started(capsys, 'course/flavors.py', user=True)
        assert code == params.exit_code_flavor_form_needed

    def test_null_is_no_flavor(self, tree, capsys):
        settings(tree.course, flavors={'flavors.py': None})
        assert not_started(capsys, 'course/flavors.py', user=True)[0] == params.exit_code_flavor_form_needed

    # -- the form and the attribute that asks for it

    def test_a_lab_whose_form_is_turned_off(self, tree):
        """`flavor_form_at_startup` overwritten: the default flavor, no form."""
        settings(tree.course, attributes={'flavors.py': {'flavor_form_at_startup': False}})
        rln = start('course/flavors.py', user=True)
        assert flavor_of(rln) == {'size': 'small', 'clients': 1, 'hosts': True, 'label': 'plain'}

    def test_the_flavor_wins_over_the_form_turned_on(self, tree):
        settings(tree.course, flavors={'flavors.py': 'big'},
                 attributes={'flavors.py': {'flavor_form_at_startup': True}})
        assert machines(start('course/flavors.py', user=True)) == BIG_MACHINES

    # -- an exam

    def test_the_lab_of_an_exam_takes_it(self, tree):
        settings(tree.course, flavors={'flavors.py': 'big'})
        (Path(params.sre_pub_dir) / params.exam_json_name).write_text(
            json.dumps({params.exam_labs: [['course/flavors.py', None]]}))
        pre_start_exam.action_pre_start_exam()
        (rln,) = _project_dirs()
        assert machines(rln) == BIG_MACHINES and data_of(rln)['__flavor_name'] == 'big'

    def test_the_preset_of_an_exam_wins(self, tree):
        settings(tree.course, flavors={'flavors.py': 'big'})
        (Path(params.sre_pub_dir) / params.exam_json_name).write_text(
            json.dumps({params.exam_labs: [['course/flavors.py', 'tiny']]}))
        pre_start_exam.action_pre_start_exam()
        (rln,) = _project_dirs()
        assert flavor_of(rln)['label'] == 'preset tiny' and data_of(rln)['__flavor_name'] == 'tiny'

    def test_the_lab_of_an_exam_without_flavor_starts_without_form(self, tree):
        """As before: an exam never asks the form."""
        (Path(params.sre_pub_dir) / params.exam_json_name).write_text(
            json.dumps({params.exam_labs: [['course/flavors.py', None]]}))
        SRE.args.user = True
        try:
            pre_start_exam.action_pre_start_exam()
        finally:
            SRE.args.user = False
        (rln,) = _project_dirs()
        assert machines(rln) == DEFAULT_MACHINES


class TestAFaultyFlavor:
    FAULTS = [
        ('nothing', "the Flavor of the lab has no preset named 'nothing'"),
        ({'colour': 'red'}, "colour: not a field of the Flavor of the lab (its fields: size, clients, hosts, label)"),
        ({'size': 'medium'}, "size = 'medium': one of 'small', 'large' is expected"),
        ({'clients': '2'}, "clients = '2': a whole number is expected"),
        (3, "3 is neither the name of a preset nor a table of field values"),
    ]

    @pytest.mark.parametrize('value, fault', FAULTS)
    def test_a_privileged_caller_reads_which_file_and_what(self, tree, capsys, value, fault):
        path = settings(tree.course, flavors={'flavors.py': value})
        code, err = not_started(capsys, 'course/flavors.py')
        assert (code, err) == (1, f'sre: {path}: "@flavors", flavors.py: {fault}\n')

    @pytest.mark.parametrize('value, fault', FAULTS)
    def test_a_student_reads_that_the_lab_cannot_be_used(self, tree, capsys, value, fault):
        settings(tree.course, flavors={'flavors.py': value})
        code, err = not_started(capsys, 'course/flavors.py', user=True)
        assert (code, err) == (1, f"sre: {utils.BAD_LAB_SETTINGS}\n")

    def test_a_flavor_for_a_lab_that_has_none(self, tree, capsys):
        path = settings(tree.course, flavors={'hints.py': 'big'})
        code, err = not_started(capsys, 'course/hints.py')
        assert (code, err) == (1, f'sre: {path}: "@flavors", hints.py: the lab defines no Flavor class\n')

    def test_an_option_that_is_no_table(self, tree, capsys):
        path = settings(tree.course, flavors=['flavors.py'])
        code, err = not_started(capsys, 'course/flavors.py')
        assert (code, err) == (1, f'sre: {path}: "@flavors" is not a table ({{lab: value}} is expected)\n')

    def test_no_other_choice_starts_the_lab(self, tree, capsys):
        """The entry is read whatever decides in the end: a lab with a faulty one is not
        started with a preset either."""
        settings(tree.course, flavors={'flavors.py': 'nothing'})
        assert not_started(capsys, 'course/flavors.py', flavor_name='tiny')[0] == 1
        SRE.args.flavor_json = json.dumps({'clients': '2'})
        assert not_started(capsys, 'course/flavors.py')[0] == 1

    def test_the_fault_of_another_lab_stops_nobody_else(self, tree):
        settings(tree.course, flavors={'hints.py': 3, 'gone.py': 'big', 'flavors.py': 'big'})
        assert machines(start('course/flavors.py', user=True)) == BIG_MACHINES

    def test_the_lab_of_the_other_directory_is_not_concerned(self, tree, capsys):
        settings(tree.course, flavors={'flavors.py': 'nothing'})
        assert machines(start('shipped/flavors.py')) == DEFAULT_MACHINES

    def test_a_running_project_is_not_stopped_by_it(self, tree):
        """A flavor is read by a start alone: the project of before goes on."""
        settings(tree.course, flavors={'flavors.py': 'big'})
        rln = start('course/flavors.py', user=True)
        settings(tree.course, flavors={'flavors.py': 'nothing'})
        assert grades(evaluate(rln)) == {'router': 1, 'client1': 1, 'client2': 1, 'client3': 1, 'server': 0}

    @pytest.mark.parametrize('text', ['{"@flavors": {"flavors.py": "big"}', '[1, 2]', '', '"big"'])
    def test_a_file_that_cannot_be_read_gives_nothing(self, tree, capsys, text):
        """As it gives no title: the lab is the one of its file."""
        settings(tree.course, text=text)
        assert not_started(capsys, 'course/flavors.py', user=True)[0] == params.exit_code_flavor_form_needed
        assert machines(start('course/flavors.py')) == DEFAULT_MACHINES


# -- the attributes --------------------------------------------------------------------------------

class TestAttributes:
    def test_the_hints_of_a_lab_are_ignored(self, tree, capsys):
        settings(tree.course, attributes={'hints.py': {'no_hints': True}})
        rln = start('course/hints.py', user=True)
        assert keys_about_hints(rln) == []
        with pytest.raises(SystemExit):
            take(rln, 'gateway', 1)
        assert 'this question has no hint' in capsys.readouterr().err
        # the lab of the other directory offers them
        shipped = start('shipped/hints.py', user=True)
        assert keys_about_hints(shipped) == ['hints'] * 3 + ['hints_text'] + ['hints_used'] * 3
        assert take(shipped, 'gateway', 1)['revealed'] is True

    def test_the_hints_of_a_lab_that_ignores_them_are_offered(self, tree):
        """The other way: the file says `no_hints = True`, its directory says false."""
        (tree.shipped / 'hints.py').write_text(HINTS_LAB.read_text() + "\nno_hints = True\n")
        settings(tree.course, attributes={'hints.py': {'no_hints': False}})
        assert keys_about_hints(start('shipped/hints.py', user=True)) == []
        rln = start('course/hints.py', user=True)
        assert take(rln, 'gateway', 1)['revealed'] is True
        assert grades(evaluate(rln))['gateway'] == 3

    def test_the_hints_of_a_lab_cost_points(self, tree):
        """The two attributes of the penalties of the hints, for a lab file that declares none:
        each question costs on the grade elements that follow it."""
        settings(tree.course, attributes={'hints.py': {'hint_penalties': ['25%', '50%'],
                                                       'hint_penalties_by_order': True}})
        rln, shipped = start('course/hints.py', user=True), start('shipped/hints.py', user=True)
        assert 'hint_costs' in keys_about_hints(rln) and 'hint_costs' not in keys_about_hints(shipped)
        gateway = info(rln)['questions'][0]
        percent = hint_penalties.PERCENT
        assert gateway[params.info_hint_costs_keyword] == {
            'self': [[[percent, 25, 1]], [[percent, 50, 1]], [[percent, 50, 1]]],
            'exo': [[[percent, 25, 1]], [[percent, 50, 1]], [[percent, 50, 1]]]}
        for project_name in (rln, shipped):
            take(project_name, 'gateway', 1)
        # the lab removes a point itself (hints_used): 3 points, a quarter of which the hint costs
        elements = {element['title']: element for element in evaluate(rln)['grades']}
        entry = {'kind': percent, 'value': 25, 'points': 0.75}
        assert elements['gateway']['grade'] == 3
        assert elements['gateway'][params.hint_penalty_keyword] == {'self': entry, 'exo': entry}
        stored = {element['title']: element for element in _read_archive(archives(rln)[-1])['grade_list']}
        assert stored['gateway'][params.hint_penalty_keyword] == {'self': entry, 'exo': entry}
        archive = _read_archive(archives(rln)[-1])
        assert (archive['total_grade_self_eval'], archive['total_grade_exo_eval']) == (11.25, 11.25)     # 3 - 0.75 + 9
        # the lab of the other directory: no penalty of its own
        assert all(params.hint_penalty_keyword not in element for element in evaluate(shipped)['grades'])

    def test_the_penalties_of_each_evaluation_and_of_every_lab(self, tree):
        """A table per evaluation, for every lab of the directory; without the link by order
        no grade element names a question, so nothing is removed."""
        settings(tree.course, attributes={ALL: {'hint_penalties': {'self': ['10%'], 'exo': [1, 2]}},
                                          'hints.py': {'hint_penalties_by_order': True}})
        rln = start('course/hints.py', user=True)
        gateway = info(rln)['questions'][0]
        assert gateway[params.info_hint_costs_keyword] == {
            'self': [[[hint_penalties.PERCENT, 10, 1]]] * 3,
            'exo': [[[hint_penalties.POINTS, 1, 1]], [[hint_penalties.POINTS, 2, 1]], [[hint_penalties.POINTS, 2, 1]]]}
        take(rln, 'gateway', 1)
        take(rln, 'gateway', 2)
        elements = {element['title']: element for element in evaluate(rln)['grades']}
        assert elements['gateway']['grade'] == 2
        assert elements['gateway'][params.hint_penalty_keyword] == {
            'self': {'kind': hint_penalties.PERCENT, 'value': 10, 'points': 0.2},
            'exo': {'kind': hint_penalties.POINTS, 'value': 2, 'points': 2}}
        # the fixture of the flavors has no hint: the attribute changes nothing there
        plain = start('course/flavors.py', flavor_name='tiny')
        assert keys_about_hints(plain) == []
        assert all(params.hint_penalty_keyword not in element for element in evaluate(plain)['grades'])

    def test_every_lab_of_the_directory_and_the_table_of_one(self, tree):
        (tree.course / 'other.py').symlink_to(tree.shipped / 'hints.py')
        settings(tree.course, attributes={ALL: {'no_hints': True, 'delay_between_self_grade': 30},
                                          'hints.py': {'no_hints': False}})
        with_hints, without = start('course/hints.py'), start('course/other.py')
        assert keys_about_hints(with_hints) and keys_about_hints(without) == []
        assert info(with_hints)['delay_between_self_grade'] == info(without)['delay_between_self_grade'] == 30
        assert info(start('course/flavors.py', flavor_name='tiny'))['delay_between_self_grade'] == 30
        assert info(start('shipped/hints.py'))['delay_between_self_grade'] == 0

    def test_the_marks_of_a_self_evaluation_are_shown(self, tree):
        """The lab says `no_mark_on_self_grade = True`: letters; its directory says false."""
        settings(tree.course, flavors={'flavors.py': {}}, attributes={'flavors.py': {'no_mark_on_self_grade': False}})
        letters = evaluate(start('shipped/flavors.py', flavor_name='tiny'), user=True, auto_eval=True)
        numbers = evaluate(start('course/flavors.py', user=True), user=True, auto_eval=True)
        assert shown(letters) == [(None, 'MEH'), (None, 'OK')]
        assert shown(numbers) == [(1, None), (1, None)]

    def test_the_marks_of_a_self_evaluation_are_hidden(self, tree):
        """The other way, for a lab that says nothing."""
        settings(tree.course, attributes={'hints.py': {'no_mark_on_self_grade': True}})
        numbers = evaluate(start('shipped/hints.py', user=True), user=True, auto_eval=True)
        letters = evaluate(start('course/hints.py', user=True), user=True, auto_eval=True)
        assert shown(numbers) == [(4, None), (10, None)]
        assert shown(letters) == [(None, 'OK'), (None, 'OK')]

    @pytest.mark.parametrize('attribute, value, key, before', [
        ('allow_self_grade', False, 'allow_self_grade', True),
        ('delay_between_self_grade', 45, 'delay_between_self_grade', 0),
        ('eval_interval_without_exam_mode', 90, 'eval_interval_without_exam_mode',
         params.default_eval_interval_without_exam_mode),
        ('eval_interval_without_exam_mode', 0, 'eval_interval_without_exam_mode',
         params.default_eval_interval_without_exam_mode),
        ('eval_before_exit', True, 'eval_before_exit', False),
        ('export_kathara_project', True, 'export_kathara_project', False),
        ('export_schema_pdf', False, 'export_schema_pdf', True),
        ('max_self_grades_in_exam', 2, 'max_self_grades_in_exam', 0),
        ('show_link_states', False, 'show_link_states', True),
    ])
    def test_what_info_json_says_of_the_lab(self, tree, attribute, value, key, before):
        settings(tree.course, attributes={'hints.py': {attribute: value}})
        assert info(start('shipped/hints.py'))[key] == before
        assert info(start('course/hints.py'))[key] == value

    def test_the_maximum_mark(self, tree):
        settings(tree.course, attributes={'hints.py': {'maximum_mark': 10}})
        assert evaluate(start('shipped/hints.py'))['maximum_mark'] == params.default_maximum_mark
        result = evaluate(start('course/hints.py'))
        assert (result['maximum_mark'], result['mark']) == (10, 10)

    def test_the_archive_directories(self, tree, tmp_path):
        """They replace those of the lab file, and come after those of the host."""
        extra = tmp_path / 'extra'
        settings(tree.course, attributes={'hints.py': {'archive_dirs': [str(extra)]}})
        rln = start('course/hints.py')
        evaluate(rln)
        assert len(archives(rln)) == len(archives(rln, extra)) == 1
        other = start('shipped/hints.py')
        evaluate(other)
        assert len(archives(other)) == 1 and archives(other, extra) == []

    def test_a_lab_students_start_from_the_web_site_only(self, tree, capsys):
        settings(tree.course, flavors={'flavors.py': {}}, attributes={'flavors.py': {'disable_local_run': True}})
        code, err = not_started(capsys, 'course/flavors.py', user=True, by_a_student_at_the_host=True)
        assert (code, err) == (1, f"sre: {utils.NO_LOCAL_RUN}\n")
        assert start('course/flavors.py', user=True)                # anybody else: started

    def test_two_names_of_one_file_in_one_process(self, tree):
        """Each command imports the file again: what one directory overwrites does not stay for
        the lab of the other."""
        settings(tree.course, attributes={'hints.py': {'no_hints': True, 'delay_between_self_grade': 7}})
        first = start('course/hints.py')
        second = start('shipped/hints.py')
        third = start('course/hints.py')
        assert [info(rln)['delay_between_self_grade'] for rln in (first, second, third)] == [7, 0, 7]
        assert [bool(keys_about_hints(rln)) for rln in (first, second, third)] == [False, True, False]


class TestAFaultyAttribute:
    def test_a_privileged_caller_reads_which_file_and_what(self, tree, capsys):
        path = settings(tree.course, attributes={'hints.py': {'no_hints': 'yes'}})
        code, err = not_started(capsys, 'course/hints.py')
        assert (code, err) == (
            1, f'sre: {path}: "@attributes", hints.py: no_hints = \'yes\': true or false is expected\n')

    @pytest.mark.parametrize('value, fault', [
        (['20%', 1], "['20%', 1]: percentages and points in one list (a list holds one kind)"),
        (['35%', '20%'], "['35%', '20%']: the penalty of a level is the whole penalty once that level is taken; "
                         "it never decreases"),
        ({'both': ['20%']}, '\'both\': the scopes of a table of penalties are "self" and "exo"'),
        ('20%', '\'20%\': a list of penalties is expected, one per level of hints ("20%" or a number of points), '
                'or a table {"self": list, "exo": list}'),
        (['120%'], "'120%': a percentage is 100 at most"),
        ({'exo': [-1]}, '-1: a penalty is a percentage ("20%") or a number of points, 0 or more'),
    ])
    def test_penalties_that_cannot_be_read(self, tree, capsys, value, fault):
        """The words of the lab attribute itself (`SRE.hint_penalties`), after the file and the lab."""
        path = settings(tree.course, attributes={'hints.py': {'hint_penalties': value}})
        code, err = not_started(capsys, 'course/hints.py')
        assert (code, err) == (1, f'sre: {path}: "@attributes", hints.py: hint_penalties = {value!r}: {fault}\n')

    def test_the_link_by_order_is_true_or_false(self, tree, capsys):
        path = settings(tree.course, attributes={'hints.py': {'hint_penalties_by_order': 1}})
        code, err = not_started(capsys, 'course/hints.py')
        assert (code, err) == (
            1, f'sre: {path}: "@attributes", hints.py: hint_penalties_by_order = 1: true or false is expected\n')

    @pytest.mark.parametrize('value', ['four hours', True, -1])
    def test_a_period_that_cannot_be_read(self, tree, capsys, value):
        path = settings(tree.course, attributes={'hints.py': {'hint_transfer_period': value}})
        code, err = not_started(capsys, 'course/hints.py')
        assert (code, err) == (
            1, f'sre: {path}: "@attributes", hints.py: hint_transfer_period = {value!r}: a number of seconds, '
               f'"90s", "30m", "4h", "2d" or "infinity" is expected\n')

    def test_a_student_reads_that_the_lab_cannot_be_used(self, tree, capsys):
        settings(tree.course, attributes={ALL: {'allow_save_restore': True}})
        code, err = not_started(capsys, 'course/hints.py', user=True)
        assert (code, err) == (1, f"sre: {utils.BAD_LAB_SETTINGS}\n")

    def test_every_command_of_a_running_project_is_refused(self, tree, capsys):
        """Like a lab file that cannot be imported any more."""
        rln = start('course/hints.py', user=True)
        path = settings(tree.course, attributes={'hints.py': {'maximum_mark': 0}})
        capsys.readouterr()
        with pytest.raises(SystemExit) as e:
            evaluate(rln)
        assert e.value.code == 1
        assert capsys.readouterr().err == (
            f'sre: {path}: "@attributes", hints.py: maximum_mark = 0: a number above 0 is expected\n')
        with pytest.raises(SystemExit):
            take(rln, 'gateway', 1)
        assert capsys.readouterr().err == f"sre: {utils.BAD_LAB_SETTINGS}\n"
        # corrected: the project goes on
        settings(tree.course, attributes={'hints.py': {'maximum_mark': 10}})
        assert evaluate(rln)['maximum_mark'] == 10

    def test_the_lab_of_the_other_directory_is_not_concerned(self, tree):
        settings(tree.course, attributes={ALL: {'no_hints': 1}})
        assert keys_about_hints(start('shipped/hints.py'))

    @pytest.mark.parametrize('user', [False, True])
    def test_the_project_can_still_be_closed(self, tree, capsys, user):
        """`sre stop` imports the lab on a host that keeps root, and reads none of these
        attributes: the fault is not asked for."""
        rln = start('course/hints.py', user=True)
        settings(tree.course, attributes={'hints.py': {'no_hints': 'yes'}}, flavors={'hints.py': 3})
        with pytest.raises(SystemExit):
            evaluate(rln)
        capsys.readouterr()
        SRE.args.running_lab, SRE.args.user = rln, user
        try:
            action_stop()
        finally:
            SRE.args.user = False
        assert capsys.readouterr().err == '' and not project(rln).exists()


# -- a running project follows the file ------------------------------------------------------------

class TestARunningProject:
    def test_the_hints_follow_the_file(self, tree, capsys):
        rln = start('course/hints.py', user=True)
        take(rln, 'gateway', 1)
        assert grades(evaluate(rln))['gateway'] == 3 and 'FIRST-HINT' in json.dumps(info(rln))
        older(project(rln) / 'info.json')
        settings(tree.course, attributes={ALL: {'no_hints': True}})
        # the commands read the file at once; info.json is written again by the next evaluation
        with pytest.raises(SystemExit):
            take(rln, 'gateway', 2)
        assert 'FIRST-HINT' in json.dumps(info(rln))
        result = evaluate(rln)
        assert grades(result)['gateway'] == 4
        assert keys_about_hints(rln) == [] and 'FIRST-HINT' not in json.dumps(info(rln))
        assert params.archive_hints_keyword not in _read_archive(archives(rln)[-1])
        # the option removed: the hint taken before counts again
        older(project(rln) / 'info.json')
        settings(tree.course)
        assert grades(evaluate(rln))['gateway'] == 3
        assert info(rln)['questions'][0]['hints_used'] == 1 and 'FIRST-HINT' in json.dumps(info(rln))
        assert take(rln, 'gateway', 2)['revealed'] is True

    def test_the_cost_of_the_hints_follows_the_file(self, tree):
        """A project started when the hints were free: the next evaluation counts the penalties
        the file declares since, and tells their cost; the option removed, they are free again."""
        rln = start('course/hints.py', user=True)
        take(rln, 'gateway', 1)
        assert 'hint_costs' not in keys_about_hints(rln)
        assert all(params.hint_penalty_keyword not in element for element in evaluate(rln)['grades'])
        older(project(rln) / 'info.json')
        settings(tree.course, attributes={'hints.py': {'hint_penalties': [1], 'hint_penalties_by_order': True}})
        elements = {element['title']: element for element in evaluate(rln)['grades']}
        assert elements['gateway'][params.hint_penalty_keyword]['exo'] == {
            'kind': hint_penalties.POINTS, 'value': 1, 'points': 1}
        assert 'hint_costs' in keys_about_hints(rln)
        older(project(rln) / 'info.json')
        settings(tree.course)
        assert all(params.hint_penalty_keyword not in element for element in evaluate(rln)['grades'])
        assert 'hint_costs' not in keys_about_hints(rln)

    @staticmethod
    def giving(monkeypatch):
        """``give(rln, question, taken, level=1)``: `sre transfer-hints` run on a project with
        one hint on its input; how many lines it added."""
        import sys
        from SRE.command import transfer_hints as transfer_cmd
        for name in ('drop_privileges_permanently_if_not_needed', 'set_sudo_uid_for_username'):
            monkeypatch.setattr(transfer_cmd, name, lambda _: None)

        def give(rln, question, taken, level=1) -> int:
            said = json.dumps({'hints': [{'question': question, 'level': level, 'taken': taken, 'from': 'another'}]})
            SRE.args.running_lab, SRE.args.user = rln, False
            out = io.StringIO()
            with patch.object(sys, 'stdin', SimpleNamespace(buffer=io.BytesIO(said.encode()))), redirect_stdout(out):
                transfer_cmd.action_transfer_hints()
            return json.loads(out.getvalue())['added']
        return give

    def test_the_hints_taken_in_another_project_follow_the_file(self, tree, monkeypatch):
        """`hint_transfer_period` of the directory a lab is named in: how far back a project of
        it takes the hints of another project (`sre transfer-hints`), read at each run."""
        from SRE.command import transfer_hints as transfer_cmd
        give = self.giving(monkeypatch)
        settings(tree.course, attributes={ALL: {'hint_transfer_period': 0}})
        rln, shipped = start('course/hints.py', user=True), start('shipped/hints.py', user=True)
        began = transfer_cmd.started_at(rln)
        assert give(rln, 'gateway', began) == 0
        assert give(shipped, 'gateway', transfer_cmd.started_at(shipped)) == 1      # the other name of the file
        settings(tree.course, attributes={'hints.py': {'hint_transfer_period': '30m'}})
        assert give(rln, 'gateway', began - 1801) == 0
        assert give(rln, 'gateway', began - 1800) == 1
        settings(tree.course, attributes={ALL: {'hint_transfer_period': 'infinity'}})
        assert give(rln, 'mask', 0) == 1
        assert [q.get('hints_transferred') for q in info(rln)['questions']] == [1, 1, None, None]

    def test_one_lab_file_with_free_hints_under_one_name_and_penalties_under_another(self, tree, monkeypatch):
        """A lab whose hints are free where it is, and cost points in the directory that links
        to it and gives it penalties.  A project takes the hints of the other projects of its
        student only under the name where they cost: under the other one it starts like a new
        project, whatever was taken elsewhere.  Read at each run, like every attribute."""
        from SRE.command import transfer_hints as transfer_cmd
        give = self.giving(monkeypatch)
        (tree.shipped / 'free.py').write_text(FREE_HINTS_LAB.read_text())
        (tree.course / 'free.py').symlink_to(tree.shipped / 'free.py')
        for path in (tree.shipped / 'free.py', tree.shipped, tree.course):
            older(path, LONG_AGO)
        penalties = {'no_mark_on_self_grade': False, 'hint_penalties': ['20%', '30%', '40%'],
                     'hint_penalties_by_order': True}
        settings(tree.course, attributes={'free.py': penalties})
        free, costly = start('shipped/free.py', user=True), start('course/free.py', user=True)
        assert 'hint_costs' in keys_about_hints(costly) and 'hint_costs' not in keys_about_hints(free)
        # the free one takes nothing, and its student starts at the first level
        assert give(free, 'gateway', transfer_cmd.started_at(free), level=2) == 0
        assert [q.get('hints_used') for q in info(free)['questions']] == [0, 0, None]
        assert 'hints_transferred' not in keys_about_hints(free) and 'FREE-FIRST' not in json.dumps(info(free))
        assert take(free, 'gateway', 1)['revealed'] is True
        # what was taken there for nothing is taken where it costs
        assert give(costly, 'gateway', transfer_cmd.started_at(costly)) == 1
        assert [q.get('hints_transferred') for q in info(costly)['questions']] == [1, None, None]
        elements = {element['title']: element for element in evaluate(costly)['grades']}
        assert elements['gateway'][params.hint_penalty_keyword]['exo'] == {
            'kind': hint_penalties.PERCENT, 'value': 20, 'points': 0.8}
        # the directory stops giving penalties (numbers alone are not a cost): nothing more is taken
        settings(tree.course, attributes={'free.py': {'no_mark_on_self_grade': False}})
        assert give(costly, 'gateway', transfer_cmd.started_at(costly), level=2) == 0
        # ... and gives them to every lab again
        settings(tree.course, attributes={ALL: penalties})
        assert give(costly, 'gateway', transfer_cmd.started_at(costly), level=2) == 1
        assert give(free, 'mask', transfer_cmd.started_at(free)) == 0

    def test_the_file_removed(self, tree):
        """Its settings go with it: the directory changed, info.json is written again."""
        settings(tree.course, attributes={'hints.py': {'delay_between_self_grade': 50}})
        rln = start('course/hints.py')
        assert info(rln)['delay_between_self_grade'] == 50
        older(project(rln) / 'info.json')
        (tree.course / params.titles_file_name).unlink()
        evaluate(rln)
        assert info(rln)['delay_between_self_grade'] == 0

    def test_an_attribute_that_info_json_does_not_hold(self, tree):
        """Read from the lab at each command: nothing to wait for."""
        rln = start('course/flavors.py', flavor_name='tiny')
        assert shown(evaluate(rln, user=True, auto_eval=True)) == [(None, 'MEH'), (None, 'OK')]
        settings(tree.course, attributes={'flavors.py': {'no_mark_on_self_grade': False}})
        assert shown(evaluate(rln, user=True, auto_eval=True)) == [(1, None), (1, None)]

    def saves(self, rln, run):
        """How many times *run* builds the info.json of the project."""
        with patch.object(Grade0, 'save_lab_info', autospec=True, side_effect=Grade0.save_lab_info) as save:
            run()
        return save.call_count

    def test_the_file_changed_for_another_lab_is_looked_at_once(self, tree):
        """The first evaluation after the change builds info.json again, with the same content
        here; the file it writes is newer than the titles.json, so the next ones do not."""
        rln = start('course/hints.py')
        info_file = project(rln) / 'info.json'
        before = info_file.read_bytes()
        older(info_file)
        settings(tree.course, attributes={'flavors.py': {'delay_between_self_grade': 9}})
        assert self.saves(rln, lambda: evaluate(rln)) == 1
        assert info_file.read_bytes() == before
        assert self.saves(rln, lambda: evaluate(rln)) == 0

    def test_the_lab_file_still_counts(self, tree):
        """As before this file was looked at: a lab file newer than info.json, the titles.json
        of its directory being older."""
        older(settings(tree.course, attributes={'hints.py': {'delay_between_self_grade': 9}}), LONG_AGO)
        rln = start('course/hints.py')
        older(project(rln) / 'info.json')
        assert self.saves(rln, lambda: evaluate(rln)) == 0
        os.utime(tree.shipped / 'hints.py')
        assert self.saves(rln, lambda: evaluate(rln)) == 1
        assert self.saves(rln, lambda: evaluate(rln)) == 0

    def test_a_directory_without_file_that_did_not_change(self, tree):
        rln = start('course/hints.py')
        older(project(rln) / 'info.json')
        older(tree.course, LONG_AGO)        # the import of the lab may have written there
        assert self.saves(rln, lambda: evaluate(rln)) == 0

    def test_nothing_changed(self, tree):
        settings(tree.course, attributes={'hints.py': {'delay_between_self_grade': 9}})
        rln = start('course/hints.py')
        info_file = project(rln) / 'info.json'
        stamp = info_file.stat().st_mtime_ns
        assert self.saves(rln, lambda: evaluate(rln)) == 0
        assert info_file.stat().st_mtime_ns == stamp


# -- save and restore ------------------------------------------------------------------------------

class TestRestore:
    def restored(self, rln, tmp_path) -> str:
        out = tmp_path / 'p.sre'
        do_action_save(rln, output=str(out))
        with open(out, 'rb') as f:
            return do_action_restore(f)

    def test_the_flavor_of_the_project_comes_back(self, tree, save_restore_env, tmp_path):   # noqa: F811
        """It is in the Data of the project: the file of the day is not asked again."""
        settings(tree.course, flavors={'flavors.py': 'big'})
        rln = start('course/flavors.py', user=True)
        settings(tree.course, flavors={'flavors.py': 'tiny'})
        new = self.restored(rln, tmp_path)
        assert new != rln and machines(new) == BIG_MACHINES and data_of(new)['__flavor_name'] == 'big'

    def test_the_attributes_are_those_of_the_day(self, tree, save_restore_env, tmp_path):    # noqa: F811
        rln = start('course/hints.py', user=True)
        take(rln, 'gateway', 1)
        settings(tree.course, attributes={'hints.py': {'no_hints': True, 'delay_between_self_grade': 11}})
        new = self.restored(rln, tmp_path)
        assert params.get_lab_name_from_running_lab_name(new) == 'course@hints.py'
        assert keys_about_hints(new) == [] and info(new)['delay_between_self_grade'] == 11

    def test_a_lab_that_may_not_be_saved_stays_so(self, tree):
        """`allow_save_restore` is not an attribute a titles.json may set."""
        assert 'allow_save_restore' not in params.titles_attribute_kinds


# -- archives graded again -------------------------------------------------------------------------

class TestArchivesGradedAgain:
    """`sre re-eval -s <lab>` and `sre check-eval` grade with the lab as it is in the directory
    it is named in (the path given, or the one the archive recorded), and say what that
    directory overwrites."""

    @pytest.fixture
    def archive(self, tree):
        """The archive of a project of `course/hints.py` in which one hint was taken (the
        first question then gives 3 of 4), evaluated while the directory set nothing."""
        rln = start('course/hints.py', user=True)
        take(rln, 'gateway', 1)
        assert grades(evaluate(rln))['gateway'] == 3
        return archives(rln)[-1]

    def re_eval(self, archive, lab, tmp_path, capsys) -> tuple:
        """Grade *archive* again with *lab*: ``(grades, stderr)``."""
        out = tmp_path / f'out{len(list(tmp_path.glob("out*")))}'
        out.mkdir()
        args = SRE.args
        args.srelab, args.files, args.output_dir = str(lab), [str(archive)], str(out)
        args.prefix, args.recursive, args.update_web = 're_', False, False
        capsys.readouterr()
        action_re_eval()
        graded = _read_archive(out / f're_{archive.name}')
        return {e['title']: e['grade'] for e in graded['grade_list']}, without_sources(capsys.readouterr().err)

    def check_eval(self, archive, capsys, lab=None) -> tuple:
        """Compare *archive* with its new grading: ``(stdout, stderr)``."""
        SRE.args.srelab, SRE.args.files = (str(lab) if lab is not None else None), [str(archive)]
        capsys.readouterr()
        action_check_eval()
        captured = capsys.readouterr()
        return captured.out, captured.err

    def test_re_eval_with_the_lab_of_a_directory_that_sets_nothing(self, tree, archive, tmp_path, capsys):
        graded, err = self.re_eval(archive, tree.course / 'hints.py', tmp_path, capsys)
        assert graded['gateway'] == 3 and 'overwrites' not in err

    def test_re_eval_takes_what_the_directory_overwrites(self, tree, archive, tmp_path, capsys):
        path = settings(tree.course, attributes={ALL: {'no_hints': True, 'maximum_mark': 10}})
        graded, err = self.re_eval(archive, tree.course / 'hints.py', tmp_path, capsys)
        assert graded['gateway'] == 4
        assert err.splitlines() == [f"hints.py: graded with what {path} overwrites in the lab file: "
                                    f"no_hints = True, maximum_mark = 10"]
        # the same file named in the directory that sets nothing: the lab file alone
        graded, err = self.re_eval(archive, tree.shipped / 'hints.py', tmp_path, capsys)
        assert graded['gateway'] == 3 and err == ''

    def test_it_is_said_once_for_a_lab(self, tree, archive, tmp_path, capsys):
        settings(tree.course, attributes={'hints.py': {'no_hints': True}})
        assert self.re_eval(archive, tree.course / 'hints.py', tmp_path, capsys)[1].count('overwrites') == 1
        assert self.re_eval(archive, tree.course / 'hints.py', tmp_path, capsys)[1] == ''

    def test_check_eval_takes_the_lab_the_archive_names(self, tree, archive, capsys):
        """Without `-s`: the path recorded at the start, the one of the course directory."""
        out, err = self.check_eval(archive, capsys)
        assert 'identical' in out and err == ''
        path = settings(tree.course, attributes={'hints.py': {'no_hints': True}})
        out, err = self.check_eval(archive, capsys)
        assert 'DIFFERS' in out
        assert err == f"hints.py: graded with what {path} overwrites in the lab file: no_hints = True\n"

    def test_check_eval_with_a_lab_given(self, tree, archive, capsys):
        settings(tree.course, attributes={'hints.py': {'no_hints': True}})
        assert 'identical' in self.check_eval(archive, capsys, lab=tree.shipped / 'hints.py')[0]
        assert 'DIFFERS' in self.check_eval(archive, capsys, lab=tree.course / 'hints.py')[0]

    def test_an_archive_made_while_the_directory_ignored_the_hints(self, tree, capsys):
        settings(tree.course, attributes={'hints.py': {'no_hints': True}})
        rln = start('course/hints.py', user=True)
        assert grades(evaluate(rln))['gateway'] == 4
        archive = archives(rln)[-1]
        assert 'identical' in self.check_eval(archive, capsys)[0]
        assert 'identical' in self.check_eval(archive, capsys, lab=tree.shipped / 'hints.py')[0]   # no hint taken

    def test_a_lab_that_is_a_directory(self, tree, archive, tmp_path, capsys):
        directory = tree.course / 'tp'
        directory.mkdir()
        (directory / params.srelab_py_name).write_text(HINTS_LAB.read_text())
        path = settings(tree.course, attributes={'tp': {'no_hints': True}})
        graded, err = self.re_eval(archive, directory, tmp_path, capsys)
        assert graded['gateway'] == 4
        assert err == f"tp: graded with what {path} overwrites in the lab file: no_hints = True\n"

    def test_a_faulty_entry_ends_the_command(self, tree, archive, tmp_path, capsys):
        path = settings(tree.course, attributes={'hints.py': {'no_hints': 'x'}})
        for run in (lambda: self.re_eval(archive, tree.course / 'hints.py', tmp_path, capsys),
                    lambda: self.check_eval(archive, capsys)):
            with pytest.raises(SystemExit) as e:
                run()
            assert e.value.code == 1
            assert capsys.readouterr().err == (
                f'sre: {path}: "@attributes", hints.py: no_hints = \'x\': true or false is expected\n')


# -- the helpers of utils --------------------------------------------------------------------------

class TestTheSettingsOfALabName:
    def test_the_entry_of_a_lab_name(self, tree):
        path = settings(tree.course, flavors={'flavors.py': 'big'})
        titles, local_name, directory = utils.lab_entry('course@flavors.py')
        assert (local_name, directory) == ('flavors.py', str(tree.course))
        assert titles == json.loads(path.read_text())
        absolute = str(tree.course / 'flavors.py').replace('/', '@')
        assert utils.lab_entry(absolute)[1:] == ('flavors.py', str(tree.course))

    def test_a_directory_without_file(self, tree):
        assert utils.lab_entry('course@flavors.py')[0] == {}
        assert utils.lab_attributes('course@flavors.py') == {}

    def test_the_file_is_read_again_when_it_changes(self, tree):
        settings(tree.course, attributes={ALL: {'no_hints': True}})
        assert utils.lab_attributes('course@hints.py') == {'no_hints': True}
        settings(tree.course, attributes={ALL: {'no_hints': False}})
        assert utils.lab_attributes('course@hints.py') == {'no_hints': False}
        (tree.course / params.titles_file_name).unlink()
        assert utils.lab_attributes('course@hints.py') == {}

    def test_the_file_is_read_once_while_it_is_the_same(self, tree):
        settings(tree.course, attributes={ALL: {'no_hints': True}})
        utils.lab_attributes('course@hints.py')
        with patch.object(utils.json, 'load', side_effect=AssertionError("read again")):
            assert utils.lab_attributes('course@hints.py') == {'no_hints': True}
            assert utils.load_titles(str(tree.course))['hints.py'] == 'Hints'

    def test_when_the_settings_changed(self, tree):
        assert utils.lab_settings_mtime('course@hints.py') == os.path.getmtime(tree.course)
        path = settings(tree.course)
        stamp = time.time() - 500
        os.utime(path, (stamp, stamp))
        assert utils.lab_settings_mtime('course@hints.py') == pytest.approx(stamp, abs=1)
        assert utils.lab_settings_mtime('nowhere@hints.py') == 0.0

    def test_the_default_data_of_a_lab_with_a_flavor(self, tree):
        """What `sre check` and `sre make-titles` build the lab with."""
        module, *_ = utils.set_lab_dir_and_import_module(start_projet=True, lab_cli_arg='shipped/flavors.py')
        assert utils.generate_default_data(module).flavor == module.Flavor()
        assert len(module.Data.machine_specs) == 2
        data = utils.generate_default_data(module, module.Flavor.big)
        assert data.flavor is module.Flavor.big and (data.clients, data.label) == (3, 'preset big')
        assert sorted(module.Data.machine_specs) == BIG_MACHINES

    def test_the_default_data_of_a_lab_whose_data_take_no_flavor(self, tree):
        """As `sre start` does: the Data are generated without it, and carry it."""
        text = LAB.read_text()
        before = "def generate(cls, flavor: Flavor = None):\n"
        assert before in text
        (tree.shipped / 'plain.py').write_text(text.replace(before, "def generate(cls):\n        flavor = None\n"))
        module, *_ = utils.set_lab_dir_and_import_module(start_projet=True, lab_cli_arg='shipped/plain.py')
        data = utils.generate_default_data(module, module.Flavor.big)
        assert data.flavor is module.Flavor.big and data.label == 'plain'
        assert sorted(module.Data.machine_specs) == DEFAULT_MACHINES

    def test_the_default_data_of_a_lab_without_flavor(self, tree):
        module, *_ = utils.set_lab_dir_and_import_module(start_projet=True, lab_cli_arg='shipped/hints.py')
        assert utils.generate_default_data(module).flavor is None
        assert utils.generate_default_data(module, None).value == 42
