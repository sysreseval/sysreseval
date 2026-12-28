"""The hints a student took in another project of the same lab, given to a running project:
the lines the log lacks (``SRE/hints.py``) and `sre transfer-hints` (``SRE/command/transfer_hints.py``).

The real command on real projects of tests/labs/hints_test_lab.py, with the stubbed engine.  A
student who runs a lab twice must find in the second project the hints taken in the first: shown,
counted by the grading and written in the archives like the hints of the project itself.

That lab counts its hints itself (``hints_used()``), so they cost something.  A project in which
no hint costs anything takes none (tests/labs/free_hints_test_lab.py): there is nothing to escape
by reading a hint in one project and answering in another, and it starts like a new one."""
import datetime
import fcntl
import io
import json
import math
import os
import stat
import sys
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from SRE import hints as hints_log
from SRE import params
from SRE.command import cat
from SRE.command import hint as hint_cmd
from SRE.command import transfer_hints as transfer_cmd
from SRE.command.restore import do_action_restore
from SRE.command.save import do_action_save
from SRE.params import SRE
from test_functional import functional_env, save_restore_env    # noqa: F401  (fixtures)
from test_hint_command import (EVERY_SECRET, FIRST, LAB, SECOND, THIRD, archives, evaluate, grades, info,
                               keys_about_hints, log_of, questions, raw_info, start, take)
from test_hint_command import refused as hint_refused

PENALTIES_LAB = Path(__file__).parent / 'labs' / 'hint_penalties_test_lab.py'
FREE_LAB = Path(__file__).parent / 'labs' / 'free_hints_test_lab.py'
FREE_TEXTS = ('FREE-FIRST', 'FREE-SECOND', 'FREE-THIRD', 'FREE-FORM')
HOUR = 3600
OTHER = '20260101090000@@@some@lab.py@@@testuser'      # the project the hints were taken in


@pytest.fixture
def env(functional_env, mock_sre_args, monkeypatch):    # noqa: F811
    """The environment of the functional tests for `sre hint` and `sre transfer-hints`; the
    projects are not debug projects (an unset flag of the MagicMock args is truthy)."""
    for module in (hint_cmd, transfer_cmd):
        monkeypatch.setattr(module, 'drop_privileges_permanently_if_not_needed', lambda net_scheme: None)
        monkeypatch.setattr(module, 'set_sudo_uid_for_username', lambda username: None)
    mock_sre_args.debug_project = False
    return functional_env


@pytest.fixture
def lab_with(env, tmp_path, monkeypatch):
    """A copy of a fixture lab with more lines, in a directory of its own that may hold labs."""
    monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_path)])

    def write(lines: str, source: Path = LAB, name: str = 'period_lab.py') -> Path:
        lab = tmp_path / name
        lab.write_text(source.read_text() + f"\n{lines}\n")
        return lab
    return write


def given(question, level, taken, origin=OTHER) -> dict:
    return {'question': question, 'level': level, 'taken': taken, 'from': origin}


def give(rln, hints=None, *, user=False, raw=None) -> dict:
    """Run `sre transfer-hints` on *rln* with *hints* (or the bytes *raw*) on its input; what it prints."""
    payload = raw if raw is not None else json.dumps({'hints': hints}).encode()
    args = SRE.args
    args.running_lab, args.user = rln, user
    out = io.StringIO()
    try:
        with patch.object(sys, 'stdin', SimpleNamespace(buffer=io.BytesIO(payload))), redirect_stdout(out):
            transfer_cmd.action_transfer_hints()
    finally:
        args.user = False
    return json.loads(out.getvalue())


def state_of(rln) -> tuple:
    """What a refused or empty transfer must leave as it was: the log, and the very file info.json is."""
    status = os.stat(params.info_filename(rln))
    return (log_of(rln).read_bytes() if log_of(rln).is_file() else None, raw_info(rln),
            status.st_ino, status.st_mtime_ns)


def refused(rln, capsys, **kwargs) -> str:
    """The command must exit 1, print nothing on its output and leave the project as it was."""
    before = state_of(rln)
    capsys.readouterr()
    with pytest.raises(SystemExit) as e:
        give(rln, **kwargs)
    assert e.value.code == 1
    assert state_of(rln) == before
    said = capsys.readouterr()
    assert said.out == ''
    return said.err


def lines_of(rln) -> list:
    return [json.loads(line) for line in log_of(rln).read_text().splitlines()]


def local(taken: float) -> str:
    return datetime.datetime.fromtimestamp(taken).isoformat(timespec='seconds')


# -- the names -------------------------------------------------------------------------------------

class TestNames:
    def test_the_keys(self):
        assert (hints_log.FROM, hints_log.TAKEN) == (params.hint_from_keyword, params.hint_taken_keyword) == (
            'from', 'taken')
        assert params.transfer_hints_keyword == 'hints'
        assert params.transfer_hints_added_keyword == 'added'
        assert params.info_hints_transferred_keyword == 'hints_transferred'
        assert params.transfer_hints_max_size == 1 << 20


# -- the lines of the log --------------------------------------------------------------------------

class TestEntries:
    def test_an_entry_of_another_project(self):
        assert hints_log.entry('q', 2, 'T', 'P') == {'question': 'q', 'level': 2, 'at': 'T', 'from': 'P'}
        for nothing in (None, ''):
            assert hints_log.entry('q', 2, 'T', nothing) == {'question': 'q', 'level': 2, 'at': 'T'}

    def test_what_an_entry_keeps_of_it(self):
        assert hints_log.clean_entry({'question': 'q', 'level': 1, 'at': 'T', 'from': OTHER}) == {
            'question': 'q', 'level': 1, 'at': 'T', 'from': OTHER}
        kept = hints_log.clean_entry({'question': 'q', 'level': 1, 'at': 'T', 'from': OTHER, 'title': 'A', 'levels': 2})
        assert kept == {'question': 'q', 'level': 1, 'at': 'T', 'from': OTHER, 'title': 'A', 'levels': 2}

    @pytest.mark.parametrize('origin', [None, '', 7, True, ['P'], {'p': 1}, 'two\nlines', 'a\x00b', 'x' * 513])
    def test_a_project_that_is_no_name_is_left_out_and_the_entry_kept(self, origin):
        assert hints_log.clean_entry({'question': 'q', 'level': 1, 'at': 'T', 'from': origin}) == {
            'question': 'q', 'level': 1, 'at': 'T'}

    def test_the_longest_name_kept(self):
        assert hints_log.clean_entry({'question': 'q', 'level': 1, 'from': 'x' * 512})['from'] == 'x' * 512

    def test_the_log_keeps_it(self, tmp_path):
        log = tmp_path / 'hints.log'
        assert hints_log.append(log, 'q', 1, at='T1') == {'question': 'q', 'level': 1, 'at': 'T1'}
        assert hints_log.append(log, 'q', 2, at='T2', origin=OTHER) == {
            'question': 'q', 'level': 2, 'at': 'T2', 'from': OTHER}
        assert [json.loads(line) for line in log.read_text().splitlines()] == [
            {'question': 'q', 'level': 1, 'at': 'T1'}, {'question': 'q', 'level': 2, 'at': 'T2', 'from': OTHER}]
        assert hints_log.read_log(log) == [{'question': 'q', 'level': 1, 'at': 'T1'},
                                           {'question': 'q', 'level': 2, 'at': 'T2', 'from': OTHER}]

    def test_a_log_written_whole_keeps_it(self, tmp_path):
        """The log of a restored project: the hash, the level, the time and the project, nothing else."""
        log = tmp_path / 'hints.log'
        hints_log.write_log(log, [{'question': 'q', 'level': 1, 'at': 'T1', 'more': 1},
                                  {'question': 'q', 'level': 2, 'at': 'T2', 'from': OTHER, 'title': 'A'},
                                  {'question': 'q', 'level': 3, 'from': 'two\nlines'}])
        assert [json.loads(line) for line in log.read_text().splitlines()] == [
            {'question': 'q', 'level': 1, 'at': 'T1'}, {'question': 'q', 'level': 2, 'at': 'T2', 'from': OTHER},
            {'question': 'q', 'level': 3, 'at': ''}]

    def test_how_many_levels_of_a_question_come_from_another_project(self):
        entries = [hints_log.entry('a', 1, 'T'), hints_log.entry('a', 2, 'T', OTHER), hints_log.entry('a', 3, 'T', OTHER),
                   hints_log.entry('a', 3, 'T', 'P2'), hints_log.entry('b', 1, 'T'), hints_log.entry('c', 1, 'T', OTHER)]
        assert hints_log.transferred_levels(entries) == {'a': 2, 'c': 1}
        assert hints_log.transferred_levels([]) == {}


class TestGiven:
    def test_what_is_given(self):
        assert hints_log.clean_given([given('q', 2, 1700000000.5), given('r', 1, 0)]) == [
            {'question': 'q', 'level': 2, 'taken': 1700000000.5, 'from': OTHER},
            {'question': 'r', 'level': 1, 'taken': 0, 'from': OTHER}]

    def test_nothing_else_of_an_item_is_kept(self):
        item = dict(given('q', 1, 5), at='T', title='A', levels=3, more='x')
        assert hints_log.clean_given([item]) == [{'question': 'q', 'level': 1, 'taken': 5, 'from': OTHER}]

    @pytest.mark.parametrize('item', [
        None, 'x', 3, [], {}, {'question': 'q', 'level': 1, 'taken': 5},               # no project
        {'question': 'q', 'level': 1, 'from': OTHER},                                    # no time
        {'question': 'q', 'level': 1, 'taken': '5', 'from': OTHER},
        {'question': 'q', 'level': 1, 'taken': True, 'from': OTHER},
        {'question': 'q', 'level': 1, 'taken': -1, 'from': OTHER},
        {'question': 'q', 'level': 1, 'taken': math.nan, 'from': OTHER},
        {'question': 'q', 'level': 1, 'taken': math.inf, 'from': OTHER},
        {'question': 'q', 'level': 1, 'taken': None, 'from': OTHER},
        {'question': 'q', 'level': 0, 'taken': 5, 'from': OTHER},
        {'question': 'q', 'level': '1', 'taken': 5, 'from': OTHER},
        {'question': '', 'level': 1, 'taken': 5, 'from': OTHER},
        {'question': 'q', 'level': 1, 'taken': 5, 'from': ''},
        {'question': 'q', 'level': 1, 'taken': 5, 'from': 'two\nlines'},
    ])
    def test_what_is_no_hint_is_left_out(self, item):
        assert hints_log.clean_given([item, given('q', 1, 5)]) == [given('q', 1, 5)]

    @pytest.mark.parametrize('value', [None, 'x', 4, {'question': 'q'}, given('q', 1, 5)])
    def test_what_is_no_list(self, value):
        assert hints_log.clean_given(value) == []

    def test_the_last_time_a_hint_was_seen(self):
        assert hints_log.SEEN == params.hint_seen_keyword == 'seen'
        assert hints_log.clean_given([dict(given('q', 1, 5), seen=9.5)]) == [dict(given('q', 1, 5), seen=9.5)]

    @pytest.mark.parametrize('seen', [None, '9', True, -1, math.nan, math.inf, 5, 4, 0, [9], {'at': 9}])
    def test_a_time_seen_that_says_nothing_more_is_left_out(self, seen):
        """No time, or one that is not after the time the hint was taken: the hint is kept without it."""
        assert hints_log.clean_given([dict(given('q', 1, 5), seen=seen)]) == [given('q', 1, 5)]


class TestLines:
    """`to_transfer()`: the lines the log of a project lacks."""
    LEVELS = {'a': 3, 'b': 1, 'none': 0}
    HERE = '20260102100000@@@some@lab.py@@@testuser'

    def lines(self, given_hints, entries=(), since=-math.inf):
        return hints_log.to_transfer(list(entries), hints_log.clean_given(given_hints),
                                     lambda question: self.LEVELS.get(question, 0), since=since)

    def test_a_level_the_project_lacks(self):
        assert self.lines([given('a', 1, 100)]) == [('a', 1, 100, OTHER)]

    def test_the_levels_below_come_with_it(self):
        """A level shows the ones before it: they are taken with it, at its time."""
        assert self.lines([given('a', 3, 300)]) == [('a', 1, 300, OTHER), ('a', 2, 300, OTHER), ('a', 3, 300, OTHER)]

    def test_each_level_given_has_its_own_time_and_project(self):
        assert self.lines([given('a', 1, 100, 'P1'), given('a', 2, 200, 'P2'), given('a', 3, 300, 'P3')]) == [
            ('a', 1, 100, 'P1'), ('a', 2, 200, 'P2'), ('a', 3, 300, 'P3')]

    def test_a_level_not_given_has_those_of_the_nearest_one_above(self):
        assert self.lines([given('a', 3, 300, 'P3'), given('a', 1, 100, 'P1')]) == [
            ('a', 1, 100, 'P1'), ('a', 2, 300, 'P3'), ('a', 3, 300, 'P3')]

    def test_a_level_given_twice_has_the_earliest_time(self):
        assert self.lines([given('a', 1, 200, 'P2'), given('a', 1, 100, 'P1'), given('a', 1, 150, 'P3')]) == [
            ('a', 1, 100, 'P1')]

    def test_the_levels_the_project_has_are_not_added(self):
        own = [hints_log.entry('a', 1, 'T'), hints_log.entry('a', 2, 'T')]
        assert self.lines([given('a', 3, 300)], entries=own) == [('a', 3, 300, OTHER)]
        assert self.lines([given('a', 2, 300)], entries=own) == []
        assert self.lines([given('a', 1, 300), given('a', 2, 300), given('a', 3, 300)],
                          entries=own + [hints_log.entry('a', 3, 'T', OTHER)]) == []

    def test_a_level_is_never_above_those_of_the_question(self):
        assert self.lines([given('a', 7, 300)]) == [('a', 1, 300, OTHER), ('a', 2, 300, OTHER), ('a', 3, 300, OTHER)]
        assert self.lines([given('b', 99, 300)]) == [('b', 1, 300, OTHER)]
        # the level it is brought down to keeps the earliest time given for it
        assert self.lines([given('b', 5, 300, 'P5'), given('b', 1, 400, 'P1'), given('b', 2, 200, 'P2')]) == [
            ('b', 1, 200, 'P2')]

    def test_a_question_the_project_does_not_have_or_without_hints(self):
        assert self.lines([given('unknown', 1, 100), given('none', 1, 100)]) == []

    def test_a_project_of_the_same_name_is_another_project(self):
        """Two projects of a student and lab started in the same second on two hosts have one
        name: who gives the hints tells them apart, the name is not compared here."""
        assert self.lines([given('a', 2, 100, self.HERE)]) == [('a', 1, 100, self.HERE), ('a', 2, 100, self.HERE)]

    def test_a_hint_taken_before_the_time_is_not_counted(self):
        assert self.lines([given('a', 1, 99)], since=100) == []
        assert self.lines([given('a', 1, 100)], since=100) == [('a', 1, 100, OTHER)]
        assert self.lines([given('a', 1, 0)], since=-math.inf) == [('a', 1, 0, OTHER)]
        assert self.lines([given('a', 1, 10 ** 12)], since=math.inf) == []

    def test_a_level_taken_before_the_time_comes_with_a_later_one_above(self):
        """Level 2 was taken in time: it shows level 1, whenever that one was taken."""
        assert self.lines([given('a', 1, 50, 'P1'), given('a', 2, 150, 'P2')], since=100) == [
            ('a', 1, 150, 'P2'), ('a', 2, 150, 'P2')]

    def test_a_hint_still_seen_after_the_time_is_counted(self):
        """The project it was taken in went on showing it: it counts by the last time it was seen there,
        and the line keeps the time it was taken."""
        assert self.lines([dict(given('a', 1, 50), seen=100)], since=100) == [('a', 1, 50, OTHER)]
        assert self.lines([dict(given('a', 1, 50), seen=99)], since=100) == []
        assert self.lines([dict(given('a', 2, 50), seen=10 ** 10)], since=100) == [('a', 1, 50, OTHER), ('a', 2, 50, OTHER)]

    def test_the_earliest_time_among_the_hints_that_count(self):
        hints = [dict(given('a', 1, 10, 'P1'), seen=20),            # closed long ago: does not count
                 dict(given('a', 1, 40, 'P2'), seen=150), dict(given('a', 1, 30, 'P3'), seen=120)]
        assert self.lines(hints, since=100) == [('a', 1, 30, 'P3')]
        assert self.lines(hints, since=-math.inf) == [('a', 1, 10, 'P1')]

    def test_the_questions_in_the_order_given(self):
        assert self.lines([given('b', 1, 5), given('a', 1, 6), given('b', 1, 4)]) == [
            ('b', 1, 4, OTHER), ('a', 1, 6, OTHER)]

    def test_nothing_given(self):
        assert self.lines([]) == []


# -- the command -----------------------------------------------------------------------------------

class TestCommand:
    def test_the_hints_of_another_project_are_taken_here(self, env):
        first, second = start(), start()
        take(first, 'gateway', 1)
        take(first, 'gateway', 2)
        taken = transfer_cmd.started_at(second) + 60
        assert give(second, [given('gateway', 1, taken, first), given('gateway', 2, taken + 30, first)]) == {'added': 2}
        assert lines_of(second) == [{'question': 'gateway', 'level': 1, 'at': local(taken), 'from': first},
                                    {'question': 'gateway', 'level': 2, 'at': local(taken + 30), 'from': first}]
        assert stat.S_IMODE(log_of(second).stat().st_mode) == 0o600
        # shown and counted as the hints of the project itself
        raw = raw_info(second)
        assert all(text in raw for text in FIRST + SECOND) and not any(text in raw for text in THIRD)
        gateway = questions(second)['gateway']
        assert (gateway['hints'], gateway['hints_used'], gateway['hints_transferred']) == (3, 2, 2)
        # nothing moved in the project they come from, which has none of another project
        assert questions(first)['gateway']['hints_used'] == 2
        assert 'hints_transferred' not in keys_about_hints(first)
        assert all('from' not in line for line in lines_of(first))

    def test_a_time_is_written_to_the_second(self, env):
        """The portal counts in fractions of a second; a line of the log is to the second, like
        the hints the student takes in the project itself."""
        rln = start()
        taken = transfer_cmd.started_at(rln) + 60.75
        assert give(rln, [given('gateway', 1, taken)]) == {'added': 1}
        assert lines_of(rln)[0]['at'] == local(taken) and len(lines_of(rln)[0]['at']) == 19

    def test_the_log_is_read_and_written_under_its_lock(self, env, monkeypatch):
        """The lock of `sre hint`: a hint the student takes here meanwhile is neither lost nor
        written twice."""
        rln = start()
        held = []

        def locked_now() -> bool:
            try:
                fd = os.open(params.hints_lock_filename(rln), os.O_RDWR)
            except FileNotFoundError:
                return False
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)     # another open file: refused while it is held
            except BlockingIOError:
                return True
            finally:
                os.close(fd)
            return False

        for name in ('to_transfer', 'append'):
            def looking(*args, _real=getattr(hints_log, name), _name=name, **kwargs):
                held.append((_name, locked_now()))
                return _real(*args, **kwargs)
            monkeypatch.setattr(hints_log, name, looking)
        assert not locked_now()
        assert give(rln, [given('gateway', 2, transfer_cmd.started_at(rln))]) == {'added': 2}
        assert held == [('to_transfer', True), ('append', True), ('append', True)]
        assert not locked_now()

    def test_the_questions_of_a_lab_in_another_language(self, env, lab_with):
        """The hash of a question without a fixed one is made of its text in the language of the
        lab: the questions the command knows are those of info.json."""
        lab = lab_with("default_language = 'fr'")
        lab.write_text(lab.read_text().replace('hash="gateway")', ')'))
        rln = start(lab=lab)
        (gateway,) = [name for name, question in questions(rln).items() if question.get('hints') == 3]
        assert gateway != 'gateway'
        assert give(rln, [given(gateway, 1, transfer_cmd.started_at(rln))]) == {'added': 1}
        assert (questions(rln)[gateway]['hints_used'], questions(rln)[gateway]['hints_transferred']) == (1, 1)

    def test_never_more_than_the_levels_taken(self, env):
        """A log that names levels its question does not have (a lab that lost one since): no
        more come from another project than are taken."""
        rln = start()
        for level in (1, 2, 3, 4, 5):
            hints_log.append(log_of(rln), 'gateway', level, origin=OTHER)
        assert give(rln, [given('mask', 1, transfer_cmd.started_at(rln))]) == {'added': 1}     # info.json again
        gateway = questions(rln)['gateway']
        assert (gateway['hints'], gateway['hints_used'], gateway['hints_transferred']) == (3, 3, 3)

    def test_the_lab_is_run_as_for_a_hint(self, env, monkeypatch):
        """Root given up for good where no machine of the lab needs it, before the lab tells its
        questions, and the machines of the project asked for as its student (the engine of a
        lab with privileged machines)."""
        rln = start()
        calls = []
        monkeypatch.setattr(transfer_cmd, 'drop_privileges_permanently_if_not_needed',
                            lambda net_scheme: calls.append(('root given up', type(net_scheme).__name__)))
        monkeypatch.setattr(transfer_cmd, 'set_sudo_uid_for_username', lambda username: calls.append(('as', username)))
        settings = transfer_cmd.set_hint_settings
        monkeypatch.setattr(transfer_cmd, 'set_hint_settings',
                            lambda grade, module: [calls.append('the grade'), settings(grade, module)][1])
        assert give(rln, [given('gateway', 1, transfer_cmd.started_at(rln))]) == {'added': 1}
        assert calls == [('root given up', 'NetScheme'), ('as', params.get_username_from_running_lab_name(rln)),
                         'the grade']

    def test_the_key_is_written_for_those_questions_only(self, env):
        rln = start()
        take(rln, 'mask', 1)
        give(rln, [given('gateway', 1, transfer_cmd.started_at(rln))])
        found = questions(rln)
        assert found['gateway']['hints_transferred'] == 1
        assert 'hints_transferred' not in found['mask'] and found['mask']['hints_used'] == 1
        assert keys_about_hints(rln).count('hints_transferred') == 1

    def test_given_twice_they_are_taken_once(self, env):
        rln = start()
        hints = [given('gateway', 2, transfer_cmd.started_at(rln))]
        assert give(rln, hints) == {'added': 2}
        before = state_of(rln)
        assert give(rln, hints) == {'added': 0}
        assert give(rln, [given('gateway', 1, transfer_cmd.started_at(rln) + 500, 'another')]) == {'added': 0}
        assert state_of(rln) == before                  # not a line more, and info.json is the same file

    def test_only_the_levels_the_project_lacks(self, env):
        rln = start()
        take(rln, 'gateway', 1)
        own = lines_of(rln)
        assert give(rln, [given('gateway', 2, transfer_cmd.started_at(rln))]) == {'added': 1}
        assert lines_of(rln)[:1] == own and lines_of(rln)[1]['from'] == OTHER
        gateway = questions(rln)['gateway']
        assert (gateway['hints_used'], gateway['hints_transferred']) == (2, 1)

    def test_the_next_level_is_then_taken_here(self, env):
        rln = start()
        give(rln, [given('gateway', 2, transfer_cmd.started_at(rln))])
        assert take(rln, 'gateway', 2) == {'question': 'gateway', 'level': 2, 'levels': 3, 'revealed': False}
        assert take(rln, 'gateway', 3)['revealed'] is True
        assert [line.get('from') for line in lines_of(rln)] == [OTHER, OTHER, None]
        gateway = questions(rln)['gateway']
        assert (gateway['hints_used'], gateway['hints_transferred']) == (3, 2)
        assert all(text in raw_info(rln) for text in THIRD)

    def test_what_the_project_does_not_have_is_left_out(self, env):
        rln = start()
        at = transfer_cmd.started_at(rln)
        assert give(rln, [given('no-such-question', 1, at), given('remark', 1, at),          # no hint in it
                          given('mask', 4, at)]) == {'added': 1}                              # one level only
        assert lines_of(rln) == [{'question': 'mask', 'level': 1, 'at': local(at), 'from': OTHER}]

    def test_a_project_of_the_same_name_on_another_host(self, env):
        """Started in the same second by the same student: its hints are taken like any other's."""
        rln = start()
        at = transfer_cmd.started_at(rln)
        assert give(rln, [given('gateway', 1, at, rln)]) == {'added': 1}
        assert lines_of(rln) == [{'question': 'gateway', 'level': 1, 'at': local(at), 'from': rln}]
        assert questions(rln)['gateway']['hints_transferred'] == 1

    def test_what_is_no_hint_is_left_out(self, env):
        rln = start()
        at = transfer_cmd.started_at(rln)
        raw = json.dumps({'hints': ['junk', {'question': 'gateway', 'level': 1, 'from': OTHER},
                                    {'question': 'gateway', 'level': 1, 'taken': at},
                                    {'question': 'gateway', 'level': 1, 'taken': math.nan, 'from': OTHER},
                                    given('mask', 1, at)], 'more': 1}).encode()
        assert give(rln, raw=raw) == {'added': 1}
        assert [line['question'] for line in lines_of(rln)] == ['mask']

    def test_nothing_given(self, env):
        rln = start()
        before = state_of(rln)
        assert give(rln, []) == {'added': 0}
        assert state_of(rln) == before and not log_of(rln).exists()

    def test_a_time_that_is_none_here_gives_a_line_without_time(self, env, lab_with):
        rln = start(lab=lab_with('hint_transfer_period = "infinity"'))
        assert give(rln, [given('gateway', 1, 1e300)]) == {'added': 1}
        assert lines_of(rln) == [{'question': 'gateway', 'level': 1, 'at': '', 'from': OTHER}]
        assert questions(rln)['gateway']['hints_used'] == 1


class TestThePeriod:
    """Counted from the start of the project: the hints taken since that long before it."""

    def test_the_start_of_a_project(self, env):
        rln = start()
        digits = params.get_start_date_string_from_running_lab_name(rln)
        assert transfer_cmd.started_at(rln) == datetime.datetime.strptime(digits, '%Y%m%d%H%M%S').timestamp()
        for name in ('nothing', '12@@@lab@@@bob', '99999999999999@@@lab@@@bob'):
            with pytest.raises(transfer_cmd.TransferError) as e:
                transfer_cmd.started_at(name)
            assert 'does not tell when the project started' in str(e.value)

    def test_four_hours_when_nobody_says(self, env):
        rln = start()
        began = transfer_cmd.started_at(rln)
        assert give(rln, [given('gateway', 1, began - 4 * HOUR - 1)]) == {'added': 0}
        assert not log_of(rln).exists()
        assert give(rln, [given('gateway', 1, began - 4 * HOUR)]) == {'added': 1}

    def test_a_hint_taken_after_the_start_is_always_taken(self, env):
        rln = start()
        assert give(rln, [given('gateway', 1, transfer_cmd.started_at(rln) + 30 * 24 * HOUR)]) == {'added': 1}

    def test_a_hint_of_a_project_that_went_on_running(self, env):
        """Taken a day before, in a project that still showed it an hour before this one started: it is
        counted by that last time, and the line of the log keeps the time it was taken."""
        rln = start()
        began = transfer_cmd.started_at(rln)
        taken = began - 24 * HOUR
        assert give(rln, [dict(given('gateway', 1, taken), seen=began - 4 * HOUR - 1)]) == {'added': 0}
        assert give(rln, [dict(given('gateway', 1, taken), seen=began - HOUR)]) == {'added': 1}
        assert lines_of(rln) == [{'question': 'gateway', 'level': 1, 'at': local(taken), 'from': OTHER}]

    def test_the_one_of_the_site(self, env, monkeypatch):
        monkeypatch.setattr(params, 'default_hint_transfer_period', '30m')
        rln = start()
        began = transfer_cmd.started_at(rln)
        assert give(rln, [given('gateway', 1, began - 1801)]) == {'added': 0}
        assert give(rln, [given('gateway', 1, began - 1800)]) == {'added': 1}

    def test_the_one_of_the_lab_wins(self, env, lab_with, monkeypatch):
        monkeypatch.setattr(params, 'default_hint_transfer_period', '30m')
        rln = start(lab=lab_with('hint_transfer_period = "2d"'))
        began = transfer_cmd.started_at(rln)
        assert give(rln, [given('gateway', 1, began - 48 * HOUR - 1)]) == {'added': 0}
        assert give(rln, [given('gateway', 1, began - 48 * HOUR)]) == {'added': 1}

    def test_without_end(self, env, lab_with):
        rln = start(lab=lab_with('hint_transfer_period = "infinity"'))
        assert give(rln, [given('gateway', 2, 0)]) == {'added': 2}
        assert [line['at'] for line in lines_of(rln)] == [local(0)] * 2

    @pytest.mark.parametrize('line', ['hint_transfer_period = 0', 'hint_transfer_period = "0h"'])
    def test_none_at_all(self, env, lab_with, line):
        rln = start(lab=lab_with(line))
        before = state_of(rln)
        assert give(rln, [given('gateway', 2, transfer_cmd.started_at(rln) + 60)]) == {'added': 0}
        assert state_of(rln) == before

    def test_one_that_cannot_be_read_is_the_one_of_the_site_and_is_told(self, env, lab_with, capsys):
        rln = start(lab=lab_with('hint_transfer_period = "four hours"'))
        began = transfer_cmd.started_at(rln)
        capsys.readouterr()
        assert give(rln, [given('gateway', 1, began - 4 * HOUR - 1), given('mask', 1, began - 4 * HOUR)]) == {'added': 1}
        assert "hint_transfer_period = 'four hours' of the lab" in capsys.readouterr().err
        assert [line['question'] for line in lines_of(rln)] == ['mask']

    def test_the_period_is_read_at_each_run(self, env, lab_with):
        """A lab file changed while the project runs: the next hints given follow it."""
        lab = lab_with('hint_transfer_period = 0')
        rln = start(lab=lab)
        began = transfer_cmd.started_at(rln)
        assert give(rln, [given('gateway', 1, began)]) == {'added': 0}
        lab_with('hint_transfer_period = "1h"')
        assert give(rln, [given('gateway', 1, began)]) == {'added': 1}


class TestALabThatIgnoresItsHints:
    def test_takes_none(self, env, lab_with):
        rln = start(lab=lab_with('no_hints = True'))
        before = state_of(rln)
        assert give(rln, [given('gateway', 2, transfer_cmd.started_at(rln))]) == {'added': 0}
        assert state_of(rln) == before and not log_of(rln).exists()
        assert not any(secret in raw_info(rln) for secret in EVERY_SECRET)


class TestALabWhoseHintsAreFree:
    """A project takes the hints of the other projects of its student only where a hint costs
    points.  Where they are free, what the student read elsewhere is not shown: each hint waits
    for its button, as in a project of a lab started for the first time."""

    @pytest.fixture
    def free(self, lab_with):
        """A copy of the lab whose hints are free, with more lines."""
        def write(lines: str = '') -> Path:
            return lab_with(lines, source=FREE_LAB, name='free_lab.py')
        return write

    def everything(self, rln, origin=OTHER) -> list:
        at = transfer_cmd.started_at(rln) + 60
        return [given('gateway', 3, at, origin), given('mask', 1, at, origin)]

    def test_takes_none(self, env, free):
        lab = free()
        first, second = start(lab=lab), start(lab=lab)
        for level in (1, 2, 3):
            assert take(first, 'gateway', level)['revealed'] is True
        take(first, 'mask', 1)
        before = state_of(second)
        assert give(second, self.everything(second, first)) == {'added': 0}
        # nothing written: no log, and info.json is the very file of before
        assert state_of(second) == before and not log_of(second).exists()
        assert not any(text in raw_info(second) for text in FREE_TEXTS)
        assert 'hints_transferred' not in keys_about_hints(second)
        assert [(q['hints'], q['hints_used']) for q in (questions(second)[name] for name in ('gateway', 'mask'))] == [
            (3, 0), (1, 0)]
        # the project the hints were taken in keeps its own
        assert questions(first)['gateway']['hints_used'] == 3

    def test_the_student_starts_at_the_first_level(self, env, free, capsys):
        rln = start(lab=free())
        assert give(rln, self.everything(rln)) == {'added': 0}
        assert 'level 1' in hint_refused(rln, 'gateway', 2, capsys)        # the next level is the first
        assert take(rln, 'gateway', 1) == {'question': 'gateway', 'level': 1, 'levels': 3, 'revealed': True}
        assert lines_of(rln) == [{'question': 'gateway', 'level': 1, 'at': lines_of(rln)[0]['at']}]
        raw = raw_info(rln)
        assert 'FREE-FIRST' in raw and not any(text in raw for text in FREE_TEXTS[1:])
        assert 'hints_transferred' not in keys_about_hints(rln)

    def test_whatever_the_period(self, env, free):
        rln = start(lab=free('hint_transfer_period = "infinity"'))
        before = state_of(rln)
        assert give(rln, self.everything(rln)) == {'added': 0}
        assert state_of(rln) == before

    def test_its_archive_lists_its_own_hints_alone(self, env, free):
        rln = start(lab=free())
        assert list(evaluate(rln)['hints']) == []
        give(rln, self.everything(rln))
        take(rln, 'mask', 1)
        archive = evaluate(rln)
        assert [(line['question'], line['level'], 'from' in line) for line in archive['hints']] == [('mask', 1, False)]
        assert grades(archive) == {'gateway': 4, 'mask': 2}
        assert not any('hint_penalty' in element for element in archive['grade_list'])

    @pytest.mark.parametrize('lines', [
        'no_mark_on_self_grade = True',                            # letters in the self-evaluations, no penalty
        'no_mark_on_self_grade = False',                           # numbers, no penalty
        'hint_penalties = ["20%", "30%", "40%"]',                  # penalties that no grade element takes
        'hint_penalties = ["20%"]\nLINKED = ()',                   # ... nor by order
        'hint_penalties_by_order = True',                          # an order without penalties
        'LINKED = "gateway"',                                      # a link without penalties
        'LINKED = "gateway"\nhint_penalties = ["0%", "0%"]',       # penalties of nothing
        'LINKED = "gateway"\nOWN_PENALTIES = [0]',
        'LINKED = "remark"\nhint_penalties = ["20%"]',             # the question named has no hint
        'LINKED = "gateway"\nhint_penalties = ["20%"]\nno_hints = True',
        'LINKED = "gateway"\nhint_penalties = ["0%", "50%"]\nmax_hint_level = 1',     # the level that costs is not offered
        'HINTS_TEXT = "The hints are there to help you."',         # a text is not a cost
    ])
    def test_free(self, env, free, lines):
        rln = start(lab=free(lines))
        before = state_of(rln)
        assert give(rln, self.everything(rln)) == {'added': 0}
        assert state_of(rln) == before and not log_of(rln).exists()

    @pytest.mark.parametrize('lines, added', [
        ('LINKED = "gateway"\nhint_penalties = ["20%", "30%", "40%"]', 4),
        ('hint_penalties = ["20%"]\nhint_penalties_by_order = True', 4),
        ('LINKED = "gateway"\nOWN_PENALTIES = [1, 2]', 4),                         # the penalties of one element
        ('LINKED = "gateway"\nhint_penalties = {"exo": ["20%"]}', 4),              # the instructor's evaluation alone
        ('LINKED = "gateway"\nhint_penalties = {"self": [0.5]}', 4),               # the self-evaluations alone
        ('LINKED = "gateway"\nhint_penalties = ["20%"]\nno_mark_on_self_grade = True', 4),     # letters and a penalty
        ('LINKED = "gateway"\nhint_penalties = ["20%"]\nmax_hint_level = 1', 2),   # the levels the lab offers
        ('LINKED = "gateway"\nhint_penalties = ["0%", "50%"]', 4),                  # one level that costs is enough
    ])
    def test_a_hint_costs_points(self, env, free, lines, added):
        """As soon as one hint costs points in the project, it takes every hint given: those
        of the question whose hints are free too (the form)."""
        rln = start(lab=free(lines))
        assert give(rln, self.everything(rln)) == {'added': added}
        assert [(line['question'], line['level'], line['from']) for line in lines_of(rln)] == (
            [('gateway', level, OTHER) for level in range(1, added)] + [('mask', 1, OTHER)])
        assert questions(rln)['mask']['hints_transferred'] == 1
        assert 'FREE-FORM' in raw_info(rln)

    def test_the_rule_is_read_at_each_run(self, env, free):
        """Like the period: a project follows its lab file.  What it took while a hint cost
        points stays when the hints are free again."""
        lab = free()
        rln = start(lab=lab)
        at = transfer_cmd.started_at(rln) + 60
        assert give(rln, [given('gateway', 1, at)]) == {'added': 0}
        free('LINKED = "gateway"\nhint_penalties = ["20%"]')
        assert give(rln, [given('gateway', 1, at)]) == {'added': 1}
        free()
        before = state_of(rln)
        assert give(rln, [given('gateway', 2, at)]) == {'added': 0}
        assert state_of(rln) == before
        assert [(line['level'], line['from']) for line in lines_of(rln)] == [(1, OTHER)]
        assert (questions(rln)['gateway']['hints_used'], questions(rln)['gateway']['hints_transferred']) == (1, 1)
        # the student goes on from the level that is there
        assert take(rln, 'gateway', 2)['revealed'] is True

    def test_a_project_in_instructor_mode(self, env, free, mock_sre_args):
        rln = start(lab=free(), instructor_mode=True)
        assert give(rln, self.everything(rln)) == {'added': 0}
        assert not log_of(rln).exists() and 'hints_transferred' not in keys_about_hints(rln)

    def test_a_wrong_input_is_refused_all_the_same(self, env, free, capsys):
        rln = start(lab=free())
        assert 'is expected on the standard input' in refused(rln, capsys, raw=b'{}')
        assert "you're not allowed to run this command" in refused(rln, capsys, hints=self.everything(rln), user=True)

    def test_a_lab_that_counts_the_hints_itself_takes_them(self, env):
        """``hints_used()`` in grade() (tests/labs/hints_test_lab.py, the lab of the other
        classes of this file) is a cost: the grade follows the hints taken."""
        rln = start()
        assert give(rln, [given('gateway', 1, transfer_cmd.started_at(rln) + 60)]) == {'added': 1}

    def test_the_function_asks_the_grade(self, env, free):
        """``transfer()`` itself: nothing for a grade whose hints cost nothing, whatever the period."""
        rln = start(lab=free())
        questions_ = {'gateway': object()}
        grade = SimpleNamespace(_questions=questions_, _hint_levels_of=lambda q: 3, _hints_have_a_cost=lambda: False)
        hints = hints_log.clean_given([given('gateway', 2, transfer_cmd.started_at(rln) + 60)])
        assert transfer_cmd.transfer(grade, rln, hints, math.inf) == 0 and not log_of(rln).exists()
        grade._hints_have_a_cost = lambda: True
        assert transfer_cmd.transfer(grade, rln, hints, 0) == 0 and not log_of(rln).exists()
        assert transfer_cmd.transfer(grade, rln, hints, math.inf) == 2


class TestRefusals:
    def test_a_student_may_not_run_it(self, env, capsys):
        rln = start()
        assert "you're not allowed to run this command" in refused(
            rln, capsys, hints=[given('gateway', 1, transfer_cmd.started_at(rln))], user=True)

    @pytest.mark.parametrize('raw, said', [
        (b'', 'a JSON object is expected on the standard input'),
        (b'not json', 'a JSON object is expected on the standard input'),
        (b'\xff\xfe', 'a JSON object is expected on the standard input'),
        (b'[]', '{"hints": [...]} is expected on the standard input'),
        (b'{}', '{"hints": [...]} is expected on the standard input'),
        (b'{"hints": {"question": "gateway"}}', '{"hints": [...]} is expected on the standard input'),
        (b'{"hints": null}', '{"hints": [...]} is expected on the standard input'),
    ])
    def test_an_input_that_is_not_the_object(self, env, capsys, raw, said):
        rln = start()
        assert said in refused(rln, capsys, raw=raw)

    def test_an_input_that_is_too_long(self, env, capsys, monkeypatch):
        rln = start()
        raw = json.dumps({'hints': [given('gateway', 1, transfer_cmd.started_at(rln))]}).encode()
        monkeypatch.setattr(params, 'transfer_hints_max_size', len(raw) - 1)
        assert f"more than {len(raw) - 1} bytes of hints" in refused(rln, capsys, raw=raw)
        monkeypatch.setattr(params, 'transfer_hints_max_size', len(raw))
        assert give(rln, raw=raw) == {'added': 1}

    def test_nested_too_deep(self, env, capsys, monkeypatch):
        """Whatever depth the parser refuses at: its error is the answer of a wrong input."""
        def too_deep(text):
            raise RecursionError('nested')
        monkeypatch.setattr(transfer_cmd, 'json', SimpleNamespace(loads=too_deep, dumps=json.dumps))
        rln = start()
        assert 'a JSON object is expected' in refused(rln, capsys, raw=b'{"hints": []}')

    def test_a_wrong_input_ends_before_the_lab_is_loaded(self, env, capsys, monkeypatch):
        def never(**kwargs):
            raise AssertionError('the lab was loaded')
        rln = start()
        monkeypatch.setattr(transfer_cmd, 'set_all_variables_for_action', never)
        assert 'a JSON object is expected' in refused(rln, capsys, raw=b'x')

    def test_a_project_that_does_not_run(self, env, capsys):
        start()
        capsys.readouterr()
        with pytest.raises(SystemExit) as e:
            give('20260101000000@@@no@such.py@@@testuser', [])
        assert e.value.code == 1 and capsys.readouterr().out == ''

    def test_a_log_that_cannot_be_written(self, env, capsys, monkeypatch):
        """What was written before the failure is in the log: info.json tells it, and the command fails."""
        rln = start()
        append, calls = hints_log.append, []

        def failing(path, question, level, at=None, origin=None):
            calls.append(level)
            if len(calls) == 2:
                raise OSError(28, 'No space left on device')
            return append(path, question, level, at=at, origin=origin)
        monkeypatch.setattr(hints_log, 'append', failing)
        capsys.readouterr()
        with pytest.raises(SystemExit) as e:
            give(rln, [given('gateway', 3, transfer_cmd.started_at(rln))])
        assert e.value.code == 1
        said = capsys.readouterr()
        assert said.out == '' and 'the hints cannot be recorded (No space left on device)' in said.err
        assert [line['level'] for line in lines_of(rln)] == [1]
        assert questions(rln)['gateway']['hints_used'] == 1 and calls == [1, 2]

    def test_a_log_that_cannot_be_written_at_all(self, env, capsys, monkeypatch):
        rln = start()

        def failing(*args, **kwargs):
            raise OSError(13, 'Permission denied')
        monkeypatch.setattr(hints_log, 'append', failing)
        assert 'the hints cannot be recorded (Permission denied)' in refused(
            rln, capsys, hints=[given('gateway', 1, transfer_cmd.started_at(rln))])


# -- what follows from the log ---------------------------------------------------------------------

class TestGradingAndArchives:
    def test_they_count_in_the_grading(self, env):
        rln = start()
        assert grades(evaluate(rln)) == {'gateway': 4, 'all': 10}
        give(rln, [given('gateway', 2, transfer_cmd.started_at(rln)), given('mask', 1, transfer_cmd.started_at(rln))])
        assert grades(evaluate(rln)) == {'gateway': 2, 'all': 7}

    def test_the_archive_names_the_project_they_come_from(self, env):
        rln = start()
        at = transfer_cmd.started_at(rln)
        give(rln, [given('gateway', 1, at)])
        take(rln, 'gateway', 2)
        archive = evaluate(rln)
        first, second = archive['hints']
        assert first == {'question': 'gateway', 'level': 1, 'at': local(at), 'from': OTHER,
                         'title': {'en': 'Gateway', 'fr': 'Passerelle'}, 'levels': 3}
        assert 'from' not in second and second['level'] == 2

    def test_cat_shows_it(self, env, capsys):
        rln = start()
        give(rln, [given('gateway', 1, transfer_cmd.started_at(rln))])
        evaluate(rln)
        capsys.readouterr()
        SRE.args.files, SRE.args.json, SRE.args.hints = [str(archives(rln)[-1])], True, True
        for name in ('data', 'tests', 'errors', 'answers', 'grades', 'show_files', 'extract_files'):
            setattr(SRE.args, name, False)
        cat.action_cat()
        (shown,) = json.loads(capsys.readouterr().out.splitlines()[0])['hints']
        assert shown['from'] == OTHER and shown['level'] == 1

    def test_they_cost_what_the_lab_says(self, env, lab_with):
        """The penalties of a lab count a hint of another project like one taken here."""
        lab = lab_with('', source=PENALTIES_LAB, name='costly_lab.py')
        taken_here, given_here = start(lab=lab), start(lab=lab)
        take(taken_here, 'gateway', 1)
        take(taken_here, 'gateway', 2)
        give(given_here, [given('gateway', 2, transfer_cmd.started_at(given_here), taken_here)])
        here, there = evaluate(taken_here), evaluate(given_here)
        penalties = {element['title']: element.get('hint_penalty') for element in there['grade_list']}
        assert penalties == {element['title']: element.get('hint_penalty') for element in here['grade_list']}
        assert penalties['gateway']['exo'] == {'kind': 'percent', 'value': 35.0, 'points': 1.4}
        assert there['total_grade_exo_eval'] == here['total_grade_exo_eval'] < evaluate(start(lab=lab))[
            'total_grade_exo_eval']

    def test_a_restored_project_keeps_them(self, save_restore_env, env, tmp_path):
        rln = start()
        give(rln, [given('gateway', 2, transfer_cmd.started_at(rln))])
        take(rln, 'gateway', 3)
        out = tmp_path / 'p.sre'
        do_action_save(rln, output=str(out))
        with open(out, 'rb') as f:
            restored = do_action_restore(f)
        assert lines_of(restored) == lines_of(rln)
        assert [line.get('from') for line in lines_of(restored)] == [OTHER, OTHER, None]
        gateway = questions(restored)['gateway']
        assert (gateway['hints_used'], gateway['hints_transferred']) == (3, 2)


class TestProjectsOfInstructors:
    def test_a_project_in_instructor_mode_counts_them_too(self, env, mock_sre_args):
        """Every level is in its info.json already; the counts follow the log."""
        rln = start(instructor_mode=True)
        give(rln, [given('gateway', 1, transfer_cmd.started_at(rln))])
        gateway = questions(rln)['gateway']
        assert (gateway['hints_used'], gateway['hints_transferred']) == (1, 1)
        assert all(text in raw_info(rln) for text in FIRST + THIRD)
