"""A host with two container engines: each project is created with one, records it, and every
later command asks the engine of its project.

The two engines of these tests are the stubbed Kathara engine of the unit tests under two
names (`Named`): what is checked is which one each command asks, not what an engine does.
"""
import datetime
import json
import os
import re
from pathlib import Path
from unittest.mock import patch

import pytest

from SRE import engine as engine_package
from SRE import origin, params
from SRE.command import eval as eval_cmd
from SRE.command import start as start_cmd
from SRE.command import status
from SRE.command.eval import do_eval
from SRE.command.eval_all import action_eval_all
from SRE.command.restore import do_action_restore
from SRE.command.save import do_action_save
from SRE.command.start import do_action_start
from SRE.command.stop import stop_running_lab
from SRE.command.stop_all import action_stop_all
from SRE.engine import EngineFull, save_format
from SRE.engine import kathara_engine
from SRE.engine.kathara_engine import KatharaEngine
from SRE.lib_sre import Grade0
from test_functional import (  # noqa: F401  (functional_env: a fixture)
    _LAB_PATH, _fake_run_tests_on_machine, _read_archive, functional_env)

KATHARA, PODMAN = params.container_engine_kathara, params.container_engine_podman


class Named(KatharaEngine):
    """The stubbed Kathara engine under the name of an engine: it notes what it is asked."""

    def __init__(self, name, calls, needs_root):
        super().__init__()
        self.name, self.calls, self._needs_root = name, calls, needs_root

    needs_root = property(lambda self: self._needs_root)

    def _noted(method):     # noqa: N805
        def call(self, *args, **kwargs):
            self.calls.append((self.name, method))
            return getattr(KatharaEngine, method)(self, *args, **kwargs)
        return call

    full = False        # no room for one more project
    asked_room = None   # what the last start asked room for

    def reserve_room(self, weight, machines):
        self.calls.append((self.name, 'reserve_room'))
        self.asked_room = (weight, machines)
        if self.full:
            raise EngineFull("this host has no room for this lab at the moment", "what is full")

    deploy = _noted('deploy')
    undeploy = _noted('undeploy')
    remove_leftovers = _noted('remove_leftovers')
    get_lab = _noted('get_lab')
    capture_root_privileges = _noted('capture_root_privileges')


@pytest.fixture
def engines(functional_env, monkeypatch, mock_sre_args):
    """A host whose default engine is Podman and which also allows Kathara; `engines.calls` is
    what each engine was asked, `engines.host(...)` changes the parameters of the host."""
    calls = []
    monkeypatch.setattr(engine_package, '_engines', {KATHARA: Named(KATHARA, calls, True),
                                                     PODMAN: Named(PODMAN, calls, False)})
    mock_sre_args.debug_project = False     # a child mock would make every project a debug one

    class Host:
        def host(self, default=PODMAN, allowed=(PODMAN, KATHARA)):
            monkeypatch.setattr(params, 'container_engine', default)
            monkeypatch.setattr(params, 'container_engines_allowed', allowed)

        def asked(self, method):
            return [name for name, asked in calls if asked == method]

    host = Host()
    host.calls = calls
    host.host()
    return host


def _start(**kwargs) -> str:
    """Start the test lab and return the name of the new project.  Two projects of one lab
    started in the same second would have one name: the clock of the name is moved."""
    before = set(os.listdir(params.sre_projects_dir)) if os.path.isdir(params.sre_projects_dir) else set()
    name_of = params.get_running_lab_name

    def later(lab_name, instance_start_date):
        return name_of(lab_name=lab_name,
                       instance_start_date=instance_start_date + datetime.timedelta(seconds=len(before)))
    with patch.object(params, 'get_running_lab_name', later):
        do_action_start(lab_cli_arg=str(kwargs.pop('lab', _LAB_PATH)), lab_cli_arg_is_path=True, **kwargs)
    (name,) = set(os.listdir(params.sre_projects_dir)) - before
    return name


def _recorded(running_lab_name):
    return origin.recorded_engine(params.origin_filename(running_lab_name))


def _info(running_lab_name) -> dict:
    return json.loads(Path(params.info_filename(running_lab_name)).read_text())


def _eval(running_lab_name) -> dict:
    """Evaluate the project and return the archive of that evaluation: the newest of those that
    name the project (their names start with the date).  Not the newest file of the directory
    by its time: two archives written within one tick of the kernel's clock (4 ms on Linux 6.12)
    have the same time, and the order of the directory then gives the one of another project."""
    with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
        do_eval(running_lab_name=running_lab_name, print_result=False)
    archives = sorted(path for path in Path(params.archive_dirs[0]).iterdir()
                      if (match := re.fullmatch(params.archive_name_match_pattern, path.name))
                      and match.group(2) == running_lab_name)
    return _read_archive(archives[-1])


def _lab_accepting(tmp_path, monkeypatch, engines_text: str) -> Path:
    """A copy of the test lab that says which engines it accepts."""
    lab = tmp_path / 'restricted_lab.py'
    lab.write_text(_LAB_PATH.read_text() + f"\ncontainer_engines = {engines_text}\n")
    monkeypatch.setattr(params, 'authorized_src_dir', [str(tmp_path)])
    return lab


class TestTheEngineOfANewProject:
    def test_the_default_engine_of_the_host(self, engines):
        project = _start()
        assert _recorded(project) == PODMAN and engines.asked('deploy') == [PODMAN]

    def test_the_engine_a_privileged_caller_asks_for(self, engines):
        project = _start(engine=KATHARA)
        assert _recorded(project) == KATHARA and engines.asked('deploy') == [KATHARA]

    def test_a_host_with_one_engine_records_it_too(self, engines):
        """So that the project keeps its engine if the host is given another default later."""
        engines.host(default=KATHARA, allowed=None)
        assert _recorded(_start()) == KATHARA

    def test_a_lab_that_does_not_accept_the_default_engine(self, engines, tmp_path, monkeypatch):
        project = _start(lab=_lab_accepting(tmp_path, monkeypatch, '("kathara",)'))
        assert _recorded(project) == KATHARA and engines.asked('deploy') == [KATHARA]

    def test_no_engine_for_the_lab_on_this_host(self, engines, tmp_path, monkeypatch, capsys):
        engines.host(default=PODMAN, allowed=None)
        lab = _lab_accepting(tmp_path, monkeypatch, '("kathara",)')
        with pytest.raises(SystemExit):
            _start(lab=lab)
        assert "this lab accepts only kathara; this host allows only podman" in capsys.readouterr().err
        assert engines.calls == [] and not os.path.exists(params.sre_projects_dir)

    def test_a_student_is_not_told_the_engines(self, engines, tmp_path, monkeypatch, capsys, mock_sre_args):
        engines.host(default=PODMAN, allowed=None)
        lab = _lab_accepting(tmp_path, monkeypatch, '("kathara",)')
        mock_sre_args.user = True
        with pytest.raises(SystemExit):
            start_cmd.engine_of_new_project(start_cmd.set_lab_dir_and_import_module(
                start_projet=True, lab_cli_arg=None, path=lab)[0])
        error = capsys.readouterr().err
        assert "this lab cannot be started on this host" in error
        assert 'kathara' not in error and 'podman' not in error

    def test_an_engine_the_host_does_not_allow(self, engines, capsys):
        engines.host(default=PODMAN, allowed=None)
        with pytest.raises(SystemExit):
            _start(engine=KATHARA)
        assert "this host does not allow the engine kathara (it allows: podman)" in capsys.readouterr().err
        assert engines.calls == []

    def test_an_engine_the_lab_does_not_accept(self, engines, tmp_path, monkeypatch, capsys):
        lab = _lab_accepting(tmp_path, monkeypatch, '["kathara"]')
        with pytest.raises(SystemExit):
            _start(lab=lab, engine=PODMAN)
        assert "this lab does not accept the engine podman (it accepts: kathara)" in capsys.readouterr().err

    def test_a_lab_whose_attribute_is_not_a_list_of_engines(self, engines, tmp_path, monkeypatch, capsys):
        lab = _lab_accepting(tmp_path, monkeypatch, '"kathara"')
        with pytest.raises(SystemExit):
            _start(lab=lab)
        assert "container_engines = 'kathara': a list of container engines is expected" in capsys.readouterr().err

    def test_the_option_is_for_privileged_callers(self, engines, mock_sre_args, capsys):
        mock_sre_args.engine = KATHARA
        assert start_cmd.requested_engine() == KATHARA
        mock_sre_args.user = True
        with pytest.raises(SystemExit):
            start_cmd.requested_engine()
        assert "--engine is not available in user mode" in capsys.readouterr().err

    def test_no_option_is_no_engine_asked(self, engines, mock_sre_args):
        mock_sre_args.user = True
        assert start_cmd.requested_engine() is None


class TestEveryCommandAsksTheEngineOfItsProject:
    def test_stop(self, engines):
        with_podman, with_kathara = _start(), _start(engine=KATHARA)
        del engines.calls[:]
        assert stop_running_lab(running_lab_name=with_kathara, multi_project=True) == []
        assert set(engines.asked('undeploy')) == {KATHARA} and set(engines.asked('remove_leftovers')) == {KATHARA}
        del engines.calls[:]
        assert stop_running_lab(running_lab_name=with_podman, multi_project=True) == []
        assert set(engines.asked('undeploy')) == {PODMAN} and set(engines.asked('remove_leftovers')) == {PODMAN}
        assert os.listdir(params.sre_projects_dir) == []

    def test_stop_all(self, engines):
        _start(), _start(engine=KATHARA)
        del engines.calls[:]
        action_stop_all()
        assert set(engines.asked('undeploy')) == {PODMAN, KATHARA}
        assert os.listdir(params.sre_projects_dir) == []

    def test_a_project_keeps_its_engine_when_the_host_changes_its_mind(self, engines):
        """The host no longer allows the engine of a running project, and has another default:
        the project is still evaluated and stopped by the engine that runs it."""
        project = _start()
        engines.host(default=KATHARA, allowed=None)
        del engines.calls[:]
        assert _eval(project)[params.archive_engine_keyword] == PODMAN
        assert set(engines.asked('get_lab')) == {PODMAN}
        stop_running_lab(running_lab_name=project, multi_project=True)
        assert set(engines.asked('undeploy')) == {PODMAN}

    def test_a_project_of_before_has_the_default_engine_of_the_host(self, engines):
        project = _start()
        record = Path(params.origin_filename(project))
        content = json.loads(record.read_text())
        del content[params.origin_engine_keyword]
        record.write_text(json.dumps(content))
        engines.host(default=KATHARA, allowed=None)
        del engines.calls[:]
        stop_running_lab(running_lab_name=project, multi_project=True)
        assert set(engines.asked('undeploy')) == {KATHARA}

    def test_status(self, engines):
        with_podman, with_kathara = _start(), _start(engine=KATHARA)
        assert status.project_rows() == [(params.origin_local, 'testuser', PODMAN, with_podman),
                                         (params.origin_local, 'testuser', KATHARA, with_kathara)]


class TestWhatIsToldOfTheEngine:
    def test_the_archive_of_an_evaluation(self, engines):
        assert _eval(_start())[params.archive_engine_keyword] == PODMAN
        assert _eval(_start(engine=KATHARA))[params.archive_engine_keyword] == KATHARA

    def test_the_archive_says_which_sre_evaluated(self, engines, monkeypatch):
        """The version of the sre that ran the evaluation; nothing of a re-evaluation."""
        monkeypatch.setattr(params, 'sre_version', '9.9.9')
        archive = _eval(_start())
        assert archive[params.archive_sre_version_keyword] == '9.9.9'
        assert params.archive_re_eval_sre_version_keyword not in archive

    def test_info_json_does_not_tell_a_student(self, engines):
        """info.json is what the interface of the student reads."""
        project = _start(engine=KATHARA)
        assert _info(project)['container_engine'] == ''
        _eval(project)
        assert _info(project)['container_engine'] == ''

    def test_info_json_of_a_debug_project_does(self, engines, mock_sre_args):
        mock_sre_args.debug_project = True
        project = _start(engine=KATHARA)
        assert _info(project)['debug_project'] is True and _info(project)['container_engine'] == KATHARA


    def test_the_log_of_a_debug_project_starts_with_it(self, engines, mock_sre_args):
        """The Log tab of both interfaces: the first lines of a debug project."""
        mock_sre_args.debug_project = True
        project = _start(engine=KATHARA)
        lines = Path(params.operations_log_filename(project)).read_text().splitlines()
        assert lines[0].endswith("state initial") and lines[1] == "container engine: kathara"
        _eval(project)
        assert Path(params.operations_log_filename(project)).read_text().count("container engine:") == 1

    def test_no_log_says_it_for_another_project(self, engines, mock_sre_args):
        """An instructor-mode project has a log too, and students may be shown it."""
        project = _start(engine=KATHARA, instructor_mode=True)
        log = Path(params.operations_log_filename(project))
        assert log.exists() and "container engine" not in log.read_text()


class TestSeveralProjectsEvaluatedInOneProcess:
    def test_the_projects_of_an_engine_that_needs_root_come_first(self, engines):
        first, second, third = _start(), _start(engine=KATHARA), _start()
        assert eval_cmd.evaluation_groups([first, second, third]) == [[second], [first, third]]

    def test_one_group_on_a_host_with_one_engine(self, engines):
        engines.host(default=KATHARA, allowed=None)
        first, second = _start(), _start()
        assert eval_cmd.evaluation_groups([first, second]) == [[first, second]]
        assert eval_cmd.evaluation_groups([]) == []

    def test_a_project_whose_engine_cannot_be_told_is_left_to_its_own_evaluation(self, engines, monkeypatch):
        project = _start()
        Path(params.origin_filename(project)).unlink()
        monkeypatch.setattr(params, 'container_engine', 'lxc')
        assert eval_cmd.evaluation_groups([project]) == [[project]]

    def test_eval_all_never_mixes_the_two_groups(self, engines, mock_sre_args, monkeypatch):
        """`eval-all` evaluates in threads and the uids are those of the process: no project of
        the engine that needs no root starts while one of the other engine is evaluated."""
        with_podman, with_kathara, other_podman = _start(), _start(engine=KATHARA), _start()
        running, order = set(), []

        def evaluation(running_lab_name, multiples_evals=False, print_result=False):
            engine = engine_package.engine_name_of_project(running_lab_name)
            assert not (engine == PODMAN and KATHARA in running), "a Podman project evaluated beside a Kathara one"
            running.add(engine)
            order.append(running_lab_name)
            running.discard(engine)

        from SRE.command import eval_all
        monkeypatch.setattr(eval_all, 'do_eval', evaluation)
        mock_sre_args.display_grades = False
        action_eval_all()
        assert order[0] == with_kathara and set(order[1:]) == {with_podman, other_podman}

    def test_eval_all_goes_on_after_an_evaluation_that_failed(self, engines, mock_sre_args, monkeypatch, capsys):
        """An evaluation that ends the command (`error_quit`) and one that raises: each is told,
        the other projects of its group and those of the next group are evaluated, and the
        command ends with status 1.  Before: the first one ended `eval-all` with the projects of
        the other engine not evaluated, and the second one was not told."""
        with_podman, with_kathara, other_kathara, other_podman = (
            _start(), _start(engine=KATHARA), _start(engine=KATHARA), _start())
        evaluated = []

        def evaluation(running_lab_name, multiples_evals=False, print_result=False):
            if running_lab_name == with_kathara:
                raise SystemExit(3)
            if running_lab_name == with_podman:
                raise RuntimeError("no machine answers")
            evaluated.append(running_lab_name)

        from SRE.command import eval_all
        monkeypatch.setattr(eval_all, 'do_eval', evaluation)
        mock_sre_args.display_grades = False
        capsys.readouterr()
        with pytest.raises(SystemExit) as ended:
            action_eval_all()
        assert ended.value.code == 1
        assert sorted(evaluated) == sorted([other_kathara, other_podman])
        assert capsys.readouterr().err.splitlines() == [
            f"{with_kathara}: evaluation failed: ended with status 3",
            f"{with_podman}: evaluation failed: RuntimeError: no machine answers"]

    @pytest.mark.parametrize('status', [0, None])
    def test_an_evaluation_that_ends_without_an_error_is_no_failure(self, engines, mock_sre_args, monkeypatch,
                                                                    capsys, status):
        first, second = _start(), _start()
        evaluated = []

        def evaluation(running_lab_name, multiples_evals=False, print_result=False):
            evaluated.append(running_lab_name)
            if running_lab_name == first:
                raise SystemExit(status)

        from SRE.command import eval_all
        monkeypatch.setattr(eval_all, 'do_eval', evaluation)
        mock_sre_args.display_grades = False
        capsys.readouterr()
        action_eval_all()
        assert sorted(evaluated) == sorted([first, second]) and capsys.readouterr().err == ''

    @pytest.mark.parametrize('command', ['eval_exam', 'end_exam'])
    def test_the_evaluations_of_an_exam_go_the_same_way(self, engines, monkeypatch, command):
        """`eval-exam` and `end-exam` evaluate every project of the exam in threads too: in the
        same groups, each project once, its records saved after it (at once at the end of the
        exam); `end-exam` has written the end of the exam before."""
        import importlib
        module = importlib.import_module(f'SRE.command.{command}')
        with_podman, with_kathara, other_podman = _start(), _start(engine=KATHARA), _start()
        exam_file = Path(params.sre_pub_dir, params.exam_json_name)
        exam_file.write_text(json.dumps({params.exam_labs: ['test/example1.py']}))
        running, order, saved = set(), [], []

        def evaluation(running_lab_name, multiples_evals=False, print_result=False):
            engine = engine_package.engine_name_of_project(running_lab_name)
            assert not (engine == PODMAN and KATHARA in running), "a Podman project evaluated beside a Kathara one"
            running.add(engine)
            order.append(running_lab_name)
            running.discard(engine)

        monkeypatch.setattr(module, 'do_eval', evaluation)
        monkeypatch.setattr(module, 'save_exam_records_for_project',
                            lambda running_lab_name, force=False: saved.append((running_lab_name, force)))
        getattr(module, f'action_{command}')()
        assert order[0] == with_kathara and set(order[1:]) == {with_podman, other_podman}
        at_once = command == 'end_exam'
        assert sorted(saved) == sorted((project, at_once) for project in order)
        assert (params.exam_ended_at in json.loads(exam_file.read_text())) is at_once

    @pytest.mark.parametrize('command', ['eval_exam', 'end_exam'])
    def test_an_exam_without_project(self, engines, command):
        import importlib
        module = importlib.import_module(f'SRE.command.{command}')
        Path(params.sre_pub_dir, params.exam_json_name).write_text(json.dumps({params.exam_labs: []}))
        getattr(module, f'action_{command}')()          # nothing to evaluate, and no error


class TestRoomAskedBeforeAStart:
    """The engine of a new project is asked whether it has room for it before any machine is
    made (`Engine.reserve_room`): the weight of the lab and the number of its machines."""

    def test_asked_before_the_machines_are_made(self, engines):
        _start()
        asked = [method for name, method in engines.calls if name == PODMAN and method in ("reserve_room", "deploy")]
        assert asked == ["reserve_room", "deploy"]
        # the test lab: two machines of the default image
        assert engine_package.get_engine(PODMAN).asked_room == (2 * params.default_machine_weight, 2)

    def test_the_weight_the_lab_declares_wins(self, engines, tmp_path, monkeypatch):
        lab = tmp_path / "weighty_lab.py"
        lab.write_text(_LAB_PATH.read_text() + "\nlab_weight = 13\n")
        monkeypatch.setattr(params, "authorized_src_dir", [str(tmp_path)])
        _start(lab=lab)
        assert engine_package.get_engine(PODMAN).asked_room == (13, 2)

    def test_the_engine_of_the_project_is_the_one_asked(self, engines):
        _start(engine=KATHARA)
        assert engines.asked("reserve_room") == [KATHARA]

    def test_no_room_starts_nothing_and_leaves_nothing(self, engines):
        engine_package.get_engine(PODMAN).full = True
        with pytest.raises(EngineFull, match="this host has no room"):
            do_action_start(lab_cli_arg=str(_LAB_PATH), lab_cli_arg_is_path=True)
        assert engines.asked("deploy") == []
        assert os.listdir(params.sre_projects_dir) == []
        # and the next one starts once there is room
        engine_package.get_engine(PODMAN).full = False
        assert _recorded(_start()) == PODMAN


PULL_START, PULL_END = {"phase": "pull", "status": "start"}, {"phase": "pull", "status": "end"}


def _search(image: str = params.default_docker_image) -> dict:
    return {"phase": "pull", "status": "search", "image": image}


def _events(text: str) -> list:
    """The progress events among the lines of what a command wrote on its error output."""
    return [json.loads(line) for line in text.splitlines() if line.startswith('{')]


def _other_lines(text: str) -> list:
    return [line for line in text.splitlines() if line and not line.startswith('{')]


class TestImagesTakenFromAnotherStoreOfTheHost:
    """`params.images_from_other_stores`: before the engine of a new project makes its machines,
    an image its store lacks is copied from the store of another engine of the host."""

    @pytest.fixture
    def stores(self, engines, monkeypatch):
        """The stores of the two engines (``stores.held[name]``: the images of one), and the
        copies made between them (``stores.copies``); what is asked of a store is noted with
        the calls of the engines."""
        held = {PODMAN: set(), KATHARA: {params.default_docker_image}}
        copies, failing = [], set()

        def has_image(self, image):
            engines.calls.append((self.name, 'has_image'))
            return image in held[self.name]

        def copy_image(image, source, target):
            engines.calls.append((target.name, 'copy'))
            copies.append((image, source.name, target.name))
            if source.name in failing:
                return False, 'Error: reading the archive'
            held[target.name].add(image)
            return True, 'Loaded image'
        monkeypatch.setattr(Named, 'has_image', has_image)
        monkeypatch.setattr(engine_package, 'copy_image', copy_image)
        # the third engine SRE knows is not installed on this host
        monkeypatch.setattr(engine_package, '_new_engine',
                            lambda name: (_ for _ in ()).throw(engine_package.EngineError(f"{name} is not installed")))
        monkeypatch.setattr(params, 'images_from_other_stores', True)

        class Stores:
            pass
        stores = Stores()
        stores.held, stores.copies, stores.failing = held, copies, failing
        return stores

    def test_without_the_parameter_no_store_is_asked(self, engines, stores, monkeypatch, capsys):
        """The start of before: the engine alone sees to its images."""
        monkeypatch.setattr(params, 'images_from_other_stores', False)
        assert _recorded(_start()) == PODMAN
        assert engines.asked('has_image') == [] and stores.copies == []
        assert engines.calls == [(PODMAN, 'reserve_room'), (PODMAN, 'deploy')]
        assert PULL_START not in _events(capsys.readouterr().err)

    def test_only_the_value_true_turns_it_on(self, engines, stores, monkeypatch):
        monkeypatch.setattr(params, 'images_from_other_stores', 'no')
        _start()
        assert engines.asked('has_image') == [] and stores.copies == []

    def test_an_image_the_other_store_has_is_copied_before_the_machines_are_made(self, engines, stores, capsys):
        assert _recorded(_start()) == PODMAN
        assert stores.copies == [(params.default_docker_image, KATHARA, PODMAN)]    # once for the two machines
        assert stores.held[PODMAN] == {params.default_docker_image}
        calls = engines.calls
        assert calls.index((PODMAN, 'reserve_room')) < calls.index((PODMAN, 'copy')) < calls.index((PODMAN, 'deploy'))
        # told as a download that says no progress, and nothing else: no engine is named
        err = capsys.readouterr().err
        events = _events(err)
        assert events[:3] == [_search(), PULL_START, PULL_END]
        assert _other_lines(err) == []

    def test_the_engine_a_privileged_caller_asks_for_is_the_one_served(self, engines, stores):
        stores.held[PODMAN], stores.held[KATHARA] = {params.default_docker_image}, set()
        assert _recorded(_start(engine=KATHARA)) == KATHARA
        assert stores.copies == [(params.default_docker_image, PODMAN, KATHARA)]

    def test_a_store_that_has_the_images_is_asked_and_nothing_is_told(self, engines, stores, capsys):
        stores.held[PODMAN].add(params.default_docker_image)
        _start()
        assert engines.asked('has_image') == [PODMAN] and stores.copies == []
        events = _events(capsys.readouterr().err)
        assert PULL_START not in events and _search() not in events

    def test_an_image_no_store_has_is_left_to_the_engine(self, engines, stores, capsys):
        stores.held[KATHARA].clear()
        assert _recorded(_start()) == PODMAN
        assert stores.copies == [] and engines.asked('deploy') == [PODMAN]
        events = _events(capsys.readouterr().err)       # who waits is told what the start does
        assert events[0] == _search() and events.count(_search()) == 1 and PULL_START not in events

    def test_a_copy_that_fails_does_not_stop_the_start(self, engines, stores, capsys):
        """The engine downloads the image when it deploys, as without the parameter."""
        stores.failing.add(KATHARA)
        assert _recorded(_start()) == PODMAN
        assert engines.asked('deploy') == [PODMAN] and stores.held[PODMAN] == set()
        err = capsys.readouterr().err
        assert _events(err)[:3] == [_search(), PULL_START, PULL_END] and _other_lines(err) == []

    def test_with_debug_a_privileged_caller_reads_each_copy(self, engines, stores, mock_sre_args, capsys):
        mock_sre_args.debug = True
        _start()
        image = params.default_docker_image
        not_asked = "the store of kathara-kvm was not looked into: kathara-kvm is not installed"
        assert _other_lines(capsys.readouterr().err) == [f"image {image}: copied from the store of kathara", not_asked]
        stores.held[PODMAN].clear()
        stores.failing.add(KATHARA)
        _start()
        assert _other_lines(capsys.readouterr().err) == [
            f"image {image}: not copied from the store of kathara: Error: reading the archive", not_asked]

    def test_a_store_the_site_never_copies_from(self, engines, stores, mock_sre_args, monkeypatch, capsys):
        """`images_never_copied_from`: the engine downloads the image, and a privileged caller
        reads with --debug why that store was not looked into."""
        monkeypatch.setattr(params, 'images_never_copied_from', (KATHARA,))
        mock_sre_args.debug = True
        assert _recorded(_start()) == PODMAN
        assert engines.asked('has_image') == [PODMAN] and stores.copies == []
        assert engines.asked('deploy') == [PODMAN]
        err = capsys.readouterr().err
        assert PULL_START not in _events(err)
        assert _other_lines(err) == [
            "the store of kathara was not looked into: images_never_copied_from of params.py names it",
            "the store of kathara-kvm was not looked into: kathara-kvm is not installed"]

    def test_a_student_is_not_told_the_engines(self, engines, stores, mock_sre_args, capsys):
        mock_sre_args.user = True
        mock_sre_args.debug = True
        _start()
        assert stores.copies == [(params.default_docker_image, KATHARA, PODMAN)]
        err = capsys.readouterr().err
        assert _other_lines(err) == [] and 'kathara' not in err and 'podman' not in err

    def test_no_room_copies_nothing(self, engines, stores):
        engine_package.get_engine(PODMAN).full = True
        with pytest.raises(EngineFull):
            do_action_start(lab_cli_arg=str(_LAB_PATH), lab_cli_arg_is_path=True)
        assert engines.asked('has_image') == [] and stores.copies == []

    def test_an_end_is_told_when_the_copy_is_interrupted(self, engines, stores, monkeypatch, capsys):
        def interrupted(image, source, target):
            raise KeyboardInterrupt
        monkeypatch.setattr(engine_package, 'copy_image', interrupted)
        with pytest.raises(KeyboardInterrupt):
            do_action_start(lab_cli_arg=str(_LAB_PATH), lab_cli_arg_is_path=True)
        assert _events(capsys.readouterr().err)[:3] == [_search(), PULL_START, PULL_END]
        assert os.listdir(params.sre_projects_dir) == []

    # ---- sre restore

    @pytest.fixture
    def save_file(self, engines, stores, tmp_path, monkeypatch):
        """The save file of a project whose router ran the image `debian:12`, with a machine the
        lab no longer has."""
        def save_lab(archive_path, **kwargs):
            save_format.write_archive(archive_path, save_format.manifest('h', [
                ('router', 'debian:12', []), ('gone', 'alpine:3', [])]), {})
        kathara = kathara_engine.Kathara.get_instance()
        kathara.save_lab.side_effect = save_lab
        kathara.restore_lab.side_effect = lambda archive_path, lab=None, **kwargs: lab
        monkeypatch.setattr(params, 'images_from_other_stores', False)
        running_lab_name = _start()
        path = tmp_path / 'project.sre'
        do_action_save(running_lab_name, output=str(path))
        monkeypatch.setattr(params, 'images_from_other_stores', True)
        engines.calls.clear()
        return path

    def test_a_restore_looks_for_the_image_each_machine_was_saved_from(self, engines, stores, save_file, monkeypatch):
        """Not the one the lab gives the machine today; a machine the lab no longer has needs none."""
        asked = []
        monkeypatch.setattr(start_cmd, 'take_from_other_stores',
                            lambda images, engine_name, **told: asked.append((images, engine_name)) or [])
        with open(save_file, 'rb') as f:
            do_action_restore(f)
        assert asked == [(['debian:12', params.default_docker_image], PODMAN)]

    def test_a_restore_copies_before_the_machines_are_restored(self, engines, stores, save_file, capsys):
        stores.held[KATHARA].add('debian:12')
        capsys.readouterr()
        with open(save_file, 'rb') as f:
            do_action_restore(f, register_progress=True)
        assert stores.copies == [('debian:12', KATHARA, PODMAN), (params.default_docker_image, KATHARA, PODMAN)]
        events = _events(capsys.readouterr().err)
        assert events[:4] == [_search('debian:12'), PULL_START, _search(), PULL_END]

    def test_a_restore_that_reports_nothing_tells_no_copy(self, engines, stores, save_file, capsys):
        capsys.readouterr()
        with open(save_file, 'rb') as f:
            do_action_restore(f)
        assert stores.copies == [(params.default_docker_image, KATHARA, PODMAN)]
        events = _events(capsys.readouterr().err)
        assert PULL_START not in events and not [event for event in events if event['status'] == 'search']

    def test_a_restore_without_the_parameter_asks_no_store(self, engines, stores, save_file, monkeypatch):
        monkeypatch.setattr(params, 'images_from_other_stores', False)
        with open(save_file, 'rb') as f:
            do_action_restore(f)
        assert engines.asked('has_image') == [] and stores.copies == []
