"""Several projects evaluated in the threads of one process (``sre eval-all``, ``eval-exam``,
``end-exam``): each evaluation works with the classes of the lab it imported itself, and
``eval-all`` tells an evaluation that failed.

Every lab file is imported under one module name, so the ``Data`` and ``Flavor`` classes of two
projects are registered under the same keys.  Read from one table for the whole process, the
``data.json`` of a project was decoded with the class of whichever thread imported last: an
error with two different labs (hidden by ``eval-all``), and, with two projects of one lab, what
the lab keeps on its class from the flavor shared by both evaluations.

The real commands on real projects, with the stubbed engine and the fixture labs of
``tests/test_titles_settings_commands.py``: ``flavors.py`` (a ``Data`` of four fields, a
``Flavor``, its machines set on the class from the flavor) and ``hints.py`` (a ``Data`` of one
field).  The tables themselves are tested in ``tests/test_data0.py``."""
import json
import os
import threading
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from SRE import params, utils
from SRE.command import end_exam, eval_all, eval_exam
from SRE.lib_sre import Data0, Grade0
from SRE.params import SRE
from test_functional import _fake_run_tests_on_machine, _read_archive, functional_env   # noqa: F401  (fixtures)
from test_titles_settings_commands import (BIG_MACHINES, DEFAULT_MACHINES, archives, env, machines,    # noqa: F401
                                           project, start, tree)

COMMANDS = {'eval-all': eval_all.action_eval_all, 'eval-exam': eval_exam.action_eval_exam,
            'end-exam': end_exam.action_end_exam}
BARRIER_TIMEOUT = 20


@contextmanager
def side_by_side(count=2):
    """The *count* evaluations of the block go side by side: none reads its ``data.json`` before
    every one has imported its lab, and none builds its ``NetScheme`` before every one has read
    its data.  With one table of classes for the whole process this order always shows the
    fault; left to themselves the threads show it now and then.  Gives the threads that
    evaluated and the two barriers."""
    imported, decoded = (threading.Barrier(count, timeout=BARRIER_TIMEOUT) for _ in range(2))
    threads = set()
    import_lab = utils.set_lab_dir_and_import_module
    load = Data0.__dict__['load_from_json_file'].__func__

    def then_wait(barrier, call, *args, **kwargs):
        try:
            result = call(*args, **kwargs)
        except BaseException:
            barrier.abort()             # (the other evaluations do not wait for this one)
            raise
        if threading.current_thread() is not threading.main_thread():
            threads.add(threading.get_ident())
            barrier.wait()
        return result

    with patch.object(utils, 'set_lab_dir_and_import_module',
                      lambda *args, **kwargs: then_wait(imported, import_lab, *args, **kwargs)), \
            patch.object(Data0, 'load_from_json_file',
                         classmethod(lambda cls, filename: then_wait(decoded, load, cls, filename))):
        yield SimpleNamespace(threads=threads, imported=imported, decoded=decoded)


def run(command: str) -> None:
    """Run *command*, whose evaluations reach no engine."""
    SRE.args.display_grades = False
    with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
        COMMANDS[command]()


def evaluated_together(command: str, count=2) -> None:
    with side_by_side(count) as together:
        run(command)
    assert len(together.threads) == count and not together.imported.broken and not together.decoded.broken


def last_archive(rln) -> dict:
    (path,) = archives(rln)
    return _read_archive(path)


def data_type(archive: dict) -> tuple:
    """The fields of the Data of an archive, and its flavor."""
    data = json.loads(archive['data_json'])['data']
    flavor = data.pop('flavor', None)
    return (sorted(key for key in data if not key.startswith('__') and key not in ('ips', 'nets', 'ips6', 'nets6',
                                                                                    'macs')),
            flavor and flavor['data'])


def titles(archive: dict) -> list:
    return [element['title'] for element in archive['grade_list']]


def grades(archive: dict) -> dict:
    return {element['title']: element['grade'] for element in archive['grade_list']}


def written_again(*projects) -> None:
    """Make the next evaluation of each project write its ``info.json`` again (it does when the
    file is older than the lab file): the machines of the project as that evaluation built them."""
    for rln in projects:
        os.utime(project(rln) / 'info.json', (1, 1))


@pytest.fixture
def exam(env):      # noqa: F811
    """An exam of the host: `eval-exam` and `end-exam` evaluate the running projects."""
    path = Path(params.sre_pub_dir) / params.exam_json_name
    path.write_text(json.dumps({params.exam_labs: [['shipped/flavors.py', None], ['shipped/hints.py', None]]}))
    return path


@pytest.mark.parametrize('command', sorted(COMMANDS))
class TestEachEvaluationHasTheClassesOfItsLab:
    def test_two_different_labs(self, tree, exam, command):        # noqa: F811
        """Before: the project whose lab was not imported last could not be read
        (``Data.__init__() got an unexpected keyword argument``), and had no archive."""
        with_flavor, with_hints = start('shipped/flavors.py'), start('shipped/hints.py')
        evaluated_together(command)
        first, second = last_archive(with_flavor), last_archive(with_hints)
        assert data_type(first) == (['clients', 'hosts', 'label', 'size'],
                                    {'size': 'small', 'clients': 1, 'hosts': True, 'label': 'plain'})
        assert data_type(second) == (['value'], None)
        assert grades(first) == {'router': 1, 'client1': 1} and grades(second) == {'gateway': 4, 'all': 10}

    def test_two_projects_of_one_lab_with_two_flavors(self, tree, exam, command):      # noqa: F811
        """What the lab keeps on its class from the flavor (here its machines) is the one of
        each project.  Before: both evaluations read the data with one class, which had the
        machines of whichever project was read last."""
        small, big = start('shipped/flavors.py'), start('shipped/flavors.py', flavor_name='big')
        assert (machines(small), machines(big)) == (DEFAULT_MACHINES, BIG_MACHINES)
        written_again(small, big)
        evaluated_together(command)
        assert all((project(rln) / 'info.json').stat().st_mtime != 1 for rln in (small, big))
        assert (machines(small), machines(big)) == (DEFAULT_MACHINES, BIG_MACHINES)
        assert titles(last_archive(small)) == ['router', 'client1']
        assert titles(last_archive(big)) == ['router', 'client1', 'client2', 'client3', 'server']
        assert data_type(last_archive(small))[1]['label'] == 'plain'
        assert data_type(last_archive(big))[1]['label'] == 'preset big'

    def test_three_projects_at_once(self, tree, exam, command):        # noqa: F811
        small, with_hints, big = (start('shipped/flavors.py'), start('shipped/hints.py'),
                                  start('shipped/flavors.py', flavor_name='big'))
        written_again(small, with_hints, big)
        evaluated_together(command, count=3)
        assert (machines(small), machines(with_hints), machines(big)) == (
            DEFAULT_MACHINES, ['client', 'router'], BIG_MACHINES)
        assert [len(titles(last_archive(rln))) for rln in (small, with_hints, big)] == [2, 2, 5]


class TestEvalAllTellsAnEvaluationThatFailed:
    def run(self, capsys) -> tuple:
        """Run `sre eval-all`: the status it ends with (None: it returned) and its stderr."""
        capsys.readouterr()
        try:
            run('eval-all')
            status = None
        except SystemExit as e:
            status = e.code
        return status, capsys.readouterr().err

    def test_nothing_is_told_when_every_evaluation_ends(self, tree, capsys):       # noqa: F811
        with_flavor, with_hints = start('shipped/flavors.py'), start('shipped/hints.py')
        assert self.run(capsys) == (None, '')
        assert len(archives(with_flavor)) == len(archives(with_hints)) == 1

    def test_an_evaluation_that_raises(self, tree, capsys):        # noqa: F811
        """The project is named with the error, the others are evaluated, and the command ends
        with status 1.  Before: nothing was said, and the status was 0."""
        broken, sound = start('shipped/flavors.py'), start('shipped/hints.py')
        (project(broken) / '.private' / params.data_json_name).write_text('{"__type__": ')
        status, err = self.run(capsys)
        assert status == 1
        assert err.splitlines() == [f"{broken}: evaluation failed: JSONDecodeError: "
                                    "Expecting value: line 1 column 14 (char 13)"]
        assert archives(broken) == [] and len(archives(sound)) == 1

    def test_an_evaluation_that_ends_the_command(self, tree, capsys):      # noqa: F811
        """`error_quit` in the thread of one project (here its lab file is gone): its own line,
        the project named, the others evaluated, status 1."""
        gone, sound = start('shipped/hints.py'), start('shipped/flavors.py')
        (tree.shipped / 'hints.py').unlink()
        status, err = self.run(capsys)
        assert status == 1
        assert sorted(err.splitlines()) == sorted(["sre: The project does not exist",
                                                   f"{gone}: evaluation failed: ended with status 1"])
        assert archives(gone) == [] and len(archives(sound)) == 1

    def test_every_failure_is_told(self, tree, capsys):        # noqa: F811
        first, second, sound = start('shipped/flavors.py'), start('shipped/hints.py'), start('shipped/hints.py')
        for rln in (first, second):
            (project(rln) / '.private' / params.data_json_name).write_text('[]')
        status, err = self.run(capsys)
        assert status == 1
        assert sorted(err.splitlines()) == sorted(
            f"{rln}: evaluation failed: TypeError: list indices must be integers or slices, not str"
            for rln in (first, second))
        assert len(archives(sound)) == 1
