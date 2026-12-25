"""
The directories ``Grade0.save_tests()`` makes for the archive of an evaluation have the mode its
code asks for, and a save that fails is told to the host.

With an archive directory by day (``@@@day``, ``@@@daystart``) or by project (``@@@start``), the
first evaluation of a day makes the directory every later evaluation of that day writes in.  It
was made with ``os.mkdir(d, 0o700)`` under the umask of the caller, which sudo lets through: a
student who ran ``umask 777`` before an evaluation left a directory of mode 000, in which no
evaluation of anybody could write an archive any more, and nothing said so (``log_error`` prints
nothing to a student): finding C6 of the security review of 2026-12-24.

Here the real method on a `Grade0` that writes a small file for an archive; the umask of this
process is changed and put back.  ``sre`` also takes a umask of its own on the student path
(``tests/test_access.py``, ``tests/test_sre_cli.py``).
"""
import errno
import os
import stat
import syslog
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from SRE import lib_sre, params
from SRE.lib_sre import Grade0

PROJECT = '20261221093000@@@sre@dhcp.py@@@alice'
OTHER = '20261221094500@@@sre@dhcp.py@@@bob'
SUFFIXES = ['@@@day', '@@@daystart', '@@@start', '@@@day@@@start', '@@@daystart@@@start']


def grade_of(running_lab_name, *entries) -> Grade0:
    """A `Grade0` whose evaluation of *running_lab_name* is saved in *entries*: the archive
    itself is seven bytes."""
    grade = Grade0.__new__(Grade0)
    grade.archive_dirs = [str(entry) for entry in entries]
    grade._exam_json = {}
    grade.net_scheme = SimpleNamespace(running_lab_name=running_lab_name)
    grade.save_tests_on_file = lambda filename: Path(filename).write_bytes(b'archive')
    return grade


def archives(base: Path) -> list:
    return sorted(str(p.relative_to(base)) for p in base.rglob('*.zst'))


def levels(base: Path) -> list:
    """The directories under *base*, with their modes."""
    return sorted((str(p.relative_to(base)), stat.S_IMODE(p.stat().st_mode)) for p in base.rglob('*') if p.is_dir())


def mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.fixture
def umask():
    """`umask(value)` for the rest of the test."""
    before = os.umask(0o022)

    def change(value: int):
        os.umask(value)
    yield change
    os.umask(before)


@pytest.fixture
def base(tmp_path):
    directory = tmp_path / 'archives'
    directory.mkdir(mode=0o700)
    os.chmod(directory, 0o700)
    yield directory
    for path in [directory, *directory.rglob('*')]:         # (what a test closed can be removed)
        if path.is_dir():
            os.chmod(path, 0o700)


class TestTheDirectoriesMade:
    @pytest.mark.parametrize('suffix', SUFFIXES)
    @pytest.mark.parametrize('mask', [0o777, 0o277, 0o077, 0o022, 0])
    def test_each_level_has_its_mode_whatever_the_umask(self, base, umask, suffix, mask):
        umask(mask)
        grade_of(PROJECT, str(base) + suffix).save_tests()
        made = levels(base)
        expected = len(params.archive_write_levels(str(base) + suffix, datetime.now(), PROJECT)[1])
        assert len(made) == expected >= 1 and all(m == 0o700 for _, m in made), made
        assert len(archives(base)) == 1

    @pytest.mark.parametrize('suffix', SUFFIXES)
    def test_the_evaluation_of_the_next_student_is_saved(self, base, umask, suffix):
        """The finding: one evaluation under ``umask 777``, then anybody's."""
        umask(0o777)
        grade_of(PROJECT, str(base) + suffix).save_tests()
        umask(0o022)
        grade_of(OTHER, str(base) + suffix).save_tests()
        saved = archives(base)
        assert len(saved) == 2 and any(PROJECT in name for name in saved) and any(OTHER in name for name in saved)

    @pytest.mark.parametrize('mask', [0o777, 0o022])
    def test_a_base_directory_that_is_made(self, tmp_path, umask, mask):
        base = tmp_path / 'new'
        umask(mask)
        grade_of(PROJECT, base).save_tests()
        assert mode(base) == 0o700 and len(archives(base)) == 1

    def test_no_parent_is_made(self, tmp_path, host_log):
        base = tmp_path / 'nowhere' / 'archives'
        grade_of(PROJECT, base).save_tests()
        assert not (tmp_path / 'nowhere').exists() and len(host_log) == 1


class TestADirectoryThatIsThere:
    @pytest.mark.parametrize('suffix', ['@@@day', '@@@day@@@start'])
    @pytest.mark.parametrize('closed, repaired', [(0o000, 0o700), (0o500, 0o700), (0o300, 0o700), (0o070, 0o770),
                                                  (0o055, 0o755)])
    def test_one_closed_by_an_evaluation_of_before_is_opened_again(self, base, suffix, closed, repaired):
        """What an evaluation under ``umask 777`` left before the fix heals at the next one."""
        day = base / datetime.now().strftime('%Y-%m-%d')
        day.mkdir()
        os.chmod(day, closed)
        grade_of(PROJECT, str(base) + suffix).save_tests()
        assert mode(day) == repaired and len(archives(base)) == 1

    @pytest.mark.parametrize('given', [0o700, 0o750, 0o755, 0o770, 0o1700])
    def test_a_mode_an_administrator_gave_is_left(self, base, monkeypatch, given):
        day = base / datetime.now().strftime('%Y-%m-%d')
        day.mkdir()
        os.chmod(day, given)
        changed = []
        real = os.chmod
        monkeypatch.setattr(lib_sre.os, 'chmod', lambda path, m: (changed.append(str(path)), real(path, m)))
        grade_of(PROJECT, str(base) + '@@@day').save_tests()
        assert mode(day) == given and changed == [] and len(archives(base)) == 1

    def test_the_directory_of_a_project(self, base):
        project = base / PROJECT
        project.mkdir()
        os.chmod(project, 0o000)
        grade_of(PROJECT, str(base) + '@@@start').save_tests()
        assert mode(project) == 0o700 and archives(base) and archives(base)[0].startswith(PROJECT + '/')

    @pytest.mark.parametrize('given', [0o750, 0o755, 0o000, 0o770])
    def test_the_base_directory_is_closed_to_the_others_as_before(self, base, given):
        os.chmod(base, given)
        grade_of(PROJECT, base).save_tests()
        assert mode(base) == 0o700 and len(archives(base)) == 1

    def test_a_base_directory_that_cannot_be_listed_is_opened_then_listed(self, base, monkeypatch):
        """What the account meets in a base directory made closed.  Root lists a closed directory
        all the same, so the refusal of the first listing is played here: the same test for
        both."""
        os.chmod(base, 0o000)
        real, met = os.listdir, []

        def listdir(path):
            if str(path) == str(base):
                met.append(mode(base))
                if len(met) == 1:
                    raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
            return real(path)
        monkeypatch.setattr(lib_sre.os, 'listdir', listdir)
        grade_of(PROJECT, base).save_tests()
        assert met[:2] == [0o000, 0o700] and mode(base) == 0o700 and len(archives(base)) == 1

    def test_a_base_directory_that_has_its_mode_is_not_touched(self, base, monkeypatch):
        """(The comparison was made with the whole ``st_mode``, type included: always different.)"""
        changed = []
        monkeypatch.setattr(lib_sre.os, 'chmod', lambda path, m: changed.append(str(path)))
        grade_of(PROJECT, base).save_tests()
        assert changed == [] and len(archives(base)) == 1


class TestASaveThatFails:
    """Nobody learnt of it in user mode: the student is told nothing, and the host was not."""

    @pytest.fixture
    def blocked(self, base):
        """An archive directory by day whose day is a file: nothing can be saved in it."""
        (base / datetime.now().strftime('%Y-%m-%d')).write_text('not a directory')
        return str(base) + '@@@day'

    @pytest.mark.parametrize('user_mode', [True, False])
    def test_the_host_is_told(self, blocked, base, host_log, mock_sre_args, capsys, user_mode):
        mock_sre_args.user = user_mode
        grade_of(PROJECT, blocked).save_tests()
        (line,) = host_log
        priority, message = line
        assert priority == syslog.LOG_ERR
        assert message.startswith(f"can't save archive to {base}") and message.endswith(f"(evaluation of {PROJECT})")
        err = capsys.readouterr().err
        assert (err == '') if user_mode else err.startswith("can't save archive to ")
        assert archives(base) == []

    def test_the_other_archive_directories_get_theirs(self, blocked, tmp_path, host_log):
        second = tmp_path / 'second'
        second.mkdir()
        grade_of(PROJECT, blocked, second).save_tests()
        assert len(archives(second)) == 1 and len(host_log) == 1

    def test_nothing_is_told_of_a_save_that_works(self, base, host_log, capsys):
        grade_of(PROJECT, str(base) + '@@@day').save_tests()
        assert host_log == [] and capsys.readouterr().err == ''

    def test_the_system_log_never_fails_a_command(self, monkeypatch):
        from SRE import utils

        def broken(*args):
            raise OSError("no log socket")
        monkeypatch.setattr(syslog, 'syslog', broken)
        utils.log_to_host("anything")

    def test_how_the_host_is_told(self, monkeypatch):
        """Under the name `sre`, with the pid, as an error."""
        from SRE import utils
        opened, lines = [], []
        monkeypatch.setattr(syslog, 'openlog', lambda *args: opened.append(args))
        monkeypatch.setattr(syslog, 'syslog', lambda *args: lines.append(args))
        utils.log_to_host("the message")
        assert opened == [('sre', syslog.LOG_PID, syslog.LOG_DAEMON)] and lines == [(syslog.LOG_ERR, "the message")]
