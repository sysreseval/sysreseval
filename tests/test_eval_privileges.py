"""The evaluations on a host where root is given up before the code of a lab
(`utils_privileges.root_only_at_entry`).

An evaluation asked root for one thing after its lab was imported: a cooldown file of the
self-evaluations left by a time when they were written as root, which the sre account can
neither write nor remove.  Root is now gone by then, so that repair comes first
(`eval.repair_cooldown_files`), as root and by descriptors: the directory is under one of the
account.  And the commands that evaluate several projects in threads give root up once, in
their main thread, before any evaluation starts (`eval.evaluations_without_root`).
"""
import os
import threading
from pathlib import Path

import pytest

from SRE import origin, params
from SRE.command import eval as eval_cmd
from SRE.command import eval_all as eval_all_cmd

RLN = '20260101000000@@@sre@lab.py@@@alice'
ACCOUNT = (1100, 988)       # the sre account of these tests: nobody of the host


@pytest.fixture
def cooldowns(tmp_pub_dir, monkeypatch):
    """The directory of the cooldown files, with the file of the project of the tests, one of
    another student and one of another lab; the process believes it is root, and what it does
    as root is noted (`events`: root raised and lowered, the changes of owner)."""
    directory = Path(params.self_grade_timestamp_dir)
    directory.mkdir()
    mine = Path(params.self_grade_timestamp_file(lab_name='sre@lab.py', username='alice'))
    others = [Path(params.self_grade_timestamp_file(lab_name='sre@lab.py', username='bob')),
              Path(params.self_grade_timestamp_file(lab_name='sre@other.py', username='alice'))]
    for path in (mine, *others):
        path.write_text('')
    events = []
    monkeypatch.setattr(params, 'sre_uid', ACCOUNT[0])
    monkeypatch.setattr(params, 'docker_gid', ACCOUNT[1])
    monkeypatch.setattr(os, 'getuid', lambda: 0)
    monkeypatch.setattr(os, 'fchown', lambda fd, uid, gid: events.append(('owner', os.fstat(fd).st_ino, uid, gid)))
    monkeypatch.setattr(os, 'chown', lambda *a, **kw: pytest.fail("an owner set by a path"))
    monkeypatch.setattr(eval_cmd, 'gain_privileges', lambda: events.append('root'))
    monkeypatch.setattr(eval_cmd, 'drop_privileges_temporarily', lambda: events.append('lowered'))

    class Cooldowns:
        pass
    c = Cooldowns()
    c.directory, c.mine, c.others, c.events = directory, mine, others, events
    return c


class TestTheCooldownFiles:
    def test_what_root_left_is_given_back_and_removed(self, cooldowns):
        """(Everything here belongs to who runs the tests, who is not the account.)"""
        inode = cooldowns.directory.stat().st_ino
        eval_cmd.repair_cooldown_files(RLN)
        assert cooldowns.events == ['root', ('owner', inode, *ACCOUNT), 'lowered']
        assert not cooldowns.mine.exists()
        assert all(other.exists() for other in cooldowns.others)        # the evaluations of the others repair theirs

    def test_nothing_when_they_are_the_accounts(self, cooldowns, monkeypatch):
        monkeypatch.setattr(params, 'sre_uid', cooldowns.directory.stat().st_uid)
        eval_cmd.repair_cooldown_files(RLN)
        assert cooldowns.events == ['root', 'lowered'] and cooldowns.mine.exists()

    def test_no_file_yet(self, cooldowns):
        cooldowns.mine.unlink()
        eval_cmd.repair_cooldown_files(RLN)
        assert cooldowns.events[0] == 'root' and cooldowns.events[-1] == 'lowered'

    def test_no_directory_yet(self, cooldowns):
        """The evaluation makes it, as the account."""
        for path in (cooldowns.mine, *cooldowns.others):
            path.unlink()
        cooldowns.directory.rmdir()
        eval_cmd.repair_cooldown_files(RLN)
        assert cooldowns.events == ['root', 'lowered'] and not cooldowns.directory.exists()

    def test_a_process_that_is_not_root_does_nothing(self, cooldowns, monkeypatch):
        monkeypatch.setattr(os, 'getuid', lambda: ACCOUNT[0])
        eval_cmd.repair_cooldown_files(RLN)
        assert cooldowns.events == [] and cooldowns.mine.exists()

    def test_a_link_in_the_place_of_the_directory_is_not_followed(self, cooldowns, tmp_path):
        """The directory is under one of the account: a link there to a directory of the host
        would have had root give that directory to the account."""
        outside = tmp_path / 'outside'
        outside.mkdir()
        (outside / cooldowns.mine.name).write_text('of the host')
        os.rename(cooldowns.directory, cooldowns.directory.with_name('moved'))
        cooldowns.directory.symlink_to(outside)
        eval_cmd.repair_cooldown_files(RLN)
        assert cooldowns.events == ['root', 'lowered']
        assert (outside / cooldowns.mine.name).read_text() == 'of the host'

    def test_a_link_in_the_place_of_the_file_is_removed_and_not_its_target(self, cooldowns, tmp_path):
        target = tmp_path / 'target'
        target.write_text('of the host')
        cooldowns.mine.unlink()
        cooldowns.mine.symlink_to(target)
        eval_cmd.repair_cooldown_files(RLN)
        assert not cooldowns.mine.is_symlink() and target.read_text() == 'of the host'

    def test_root_is_lowered_again_whatever_happens(self, cooldowns, monkeypatch):
        def refused(fd, uid, gid):
            raise PermissionError(1, 'Operation not permitted')
        monkeypatch.setattr(os, 'fchown', refused)
        eval_cmd.repair_cooldown_files(RLN)
        assert cooldowns.events == ['root', 'lowered']


@pytest.fixture
def projects(tmp_pub_dir):
    """Three projects of a host that ran Kathara before: the engine each one records."""
    names = {'podman': '20260101000000@@@sre@lab.py@@@alice', 'kathara': '20260101000001@@@sre@lab.py@@@bob',
             None: '20260101000002@@@sre@lab.py@@@carol'}
    for engine, running_lab_name in names.items():
        project = tmp_pub_dir / 'projects' / running_lab_name
        (project / params.private_dir_name).mkdir(parents=True)
        (project / params.info_json_name).write_text('{}')
        if engine is not None:
            origin.write_origin(params.origin_filename(running_lab_name), params.origin_local, 'x', engine=engine)
    return names


@pytest.fixture
def concerned(monkeypatch):
    """A host whose engines need no root; what the command does before its evaluations."""
    done = []
    monkeypatch.setattr(params, 'container_engine', 'podman')
    monkeypatch.setattr(params, 'container_engines_allowed', ('podman', 'kathara-kvm'))
    monkeypatch.setattr(eval_cmd, 'repair_cooldown_files', lambda running_lab_name: done.append(('repair', running_lab_name)))
    monkeypatch.setattr(eval_cmd, 'before_lab_code',
                        lambda: done.append(('root given up', threading.current_thread() is threading.main_thread())))
    return done


class TestSeveralEvaluationsInOneCommand:
    def test_root_is_given_up_once_before_any_of_them(self, projects, concerned, capsys):
        kept = eval_cmd.evaluations_without_root(list(projects.values()))
        assert kept == [projects['podman'], projects[None]]
        assert concerned == [('repair', projects['podman']), ('repair', projects[None]), ('root given up', True)]

    def test_a_project_of_an_engine_given_up_is_named_and_left_out(self, projects, concerned, capsys):
        eval_cmd.evaluations_without_root(list(projects.values()))
        message = capsys.readouterr().err
        assert message.count('\n') == 1 and projects['kathara'] in message
        assert "it can only be closed" in message and 'kathara' not in message.replace(projects['kathara'], '')

    def test_root_is_given_up_even_with_nothing_to_evaluate(self, projects, concerned):
        assert eval_cmd.evaluations_without_root([projects['kathara']]) == []
        assert concerned == [('root given up', True)]

    @pytest.mark.parametrize('engines, only_at_entry', [(('kathara',), True), (('podman', 'kathara'), True),
                                                        (('podman',), False)])
    def test_nothing_on_the_other_hosts(self, projects, concerned, monkeypatch, engines, only_at_entry, capsys):
        monkeypatch.setattr(params, 'container_engine', engines[0])
        monkeypatch.setattr(params, 'container_engines_allowed', engines)
        monkeypatch.setattr(params, 'root_only_at_entry', only_at_entry)
        assert eval_cmd.evaluations_without_root(list(projects.values())) == list(projects.values())
        assert concerned == [] and capsys.readouterr().err == ''

    def test_eval_all_gives_root_up_in_its_main_thread_then_evaluates(self, projects, concerned, monkeypatch):
        """Each evaluation used to drop by itself, in its thread: the ids are those of the whole
        process, so the first to import a lab would have changed them under the others."""
        evaluated = []
        monkeypatch.setattr(eval_all_cmd, 'user_not_allowed', lambda: None)
        monkeypatch.setattr(eval_all_cmd, 'do_eval', lambda name, multiples_evals=False, print_result=False: (
            evaluated.append((name, ('root given up', True) in concerned,
                              threading.current_thread() is threading.main_thread()))))
        monkeypatch.setattr(eval_cmd, 'engine_of_project', lambda name: type('Engine', (), {'needs_root': False})())
        eval_all_cmd.action_eval_all()
        assert sorted(evaluated) == [(projects['podman'], True, False), (projects[None], True, False)]


class TestOneEvaluation:
    """`sre eval`: root goes when the lab is imported, the repair comes before."""

    def test_the_repair_then_the_import(self, monkeypatch):
        events = []

        class Imported(Exception):
            pass

        def importing(running_lab_name):
            events.append('import')
            raise Imported()
        monkeypatch.setattr(eval_cmd, 'root_only_at_entry', lambda: True)
        monkeypatch.setattr(eval_cmd, 'repair_cooldown_files', lambda running_lab_name: events.append('repair'))
        monkeypatch.setattr(eval_cmd, 'set_all_variables_for_action', importing)
        with pytest.raises(Imported):
            eval_cmd.do_eval(RLN)
        assert events == ['repair', 'import']

    def test_no_repair_ahead_on_the_other_hosts(self, monkeypatch):
        events = []

        class Imported(Exception):
            pass

        def importing(running_lab_name):
            events.append('import')
            raise Imported()
        monkeypatch.setattr(eval_cmd, 'root_only_at_entry', lambda: False)
        monkeypatch.setattr(eval_cmd, 'repair_cooldown_files', lambda running_lab_name: events.append('repair'))
        monkeypatch.setattr(eval_cmd, 'set_all_variables_for_action', importing)
        with pytest.raises(Imported):
            eval_cmd.do_eval(RLN)
        assert events == ['import']
