"""Tests of sreweb.portal.archivefiles: the archive files of ``[archives] directory`` looked up by
name wherever they are moved (one summary per directory, a probe, a reading of the tree on a
miss), read with a size cap, shown as ``sre cat`` shows them, and the asyncio side of the routes."""
import asyncio
import errno
import hashlib
import io
import json
import logging
import os
import random
import shutil
import subprocess
import sys
import tarfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import msgpack
import pytest
import zstandard

from sreweb.config import ConfigError
from sreweb.portal import archivefiles as F
from sreweb.portal.archivefiles import ArchiveFiles, ArchiveFileStore, ArchiveFileError, Location

from archive_helpers import pack_archives, run_packing_tool


def params_level() -> int:
    """The level the tool of SRE packs with."""
    from SRE import params
    return params.archive_pack_level

RLN = '20261122140000@@@sre@dhcp.py@@@bob'
NAME = f'20261122143015_{RLN}.zst'
LATER = f'20261122150000_{RLN}.zst'
OTHER = '20261122120000_20261122110000@@@sre@dns.py@@@eve.zst'
GONE = '20261122130000_20261122110000@@@sre@dns.py@@@zoe.zst'
OLD = '20250301100000_20250301090000@@@sre@dns.py@@@amy.zst'

not_root = pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")


def reason(code: int) -> str:
    """The text of an errno as this process words it, which is what the module reports
    (``OSError.strerror``): English, or the language of the host once the process has taken
    the locale of its environment for the messages.  On a French workstation that is from the
    start in a ssh session opened from a Mac (it sends ``LC_CTYPE=UTF-8``, no locale of Linux:
    the interpreter coerces the C locale and applies the whole environment), else from the
    first QApplication of the run (the GUI test files create one when they are imported)."""
    return os.strerror(code)


def archive(**over) -> dict:
    """An archive as ``Grade0.save_tests_on_file`` writes it (the keys ``sre cat`` reads)."""
    raw = {
        'running_lab_name': RLN, 'eval_date': '2026-11-22T14:30:15.123456', 're_eval_date': None,
        'container_engine': 'podman', 'sre_version': '0.26.2',
        'data_json': json.dumps({'__type__': 'Data', 'data': {'secret': 'x7', 'ips': {'r1': '10.0.1.1/24'}}}),
        'tests': {('r1', 1): {('ip -br addr show eth0', 10): ('eth0 UP 10.0.1.1/24\n', 0),
                              ('systemctl is-active isc-dhcp-server', 10): ('inactive\n', 3)},
                  ('pc1', 2): {('ping -c1 10.0.1.1', 5): ('', -1)},
                  ('lan', 1): {('vlan/print', 10): ('ok', 0)}},
        'errors': [('ERROR', 'pc1 unreachable'), ('WARNING', {'en': 'slow', 'fr': 'lent'}), 'an old entry'],
        'answers': {'login': 'bob', 'hostname': 'a12', 'fullname': 'Bob Test', 'client': 'web',
                    'cfc14058': '{"vlan": 10}', 'e8773696': 'a text'},
        'grade_list': [{'title': {'en': 'DHCP', 'fr': 'DHCP'}, 'max_grade': 2.0, 'grade': 1.0, 'grade_letter': None,
                        'description': '', 'scope': 3, 'grade_part': 'Part 1', 'bonus': False}],
        'grade_parts': [{'title': 'Part 1', 'description': ''}],
        'total_grade_self_eval': 1.0, 'total_max_self_eval': 2.0, 'mark_self_eval': 10.0,
        'total_grade_exo_eval': 1.0, 'total_max_exo_eval': 2.0, 'mark_exo_eval': 10.0, 'maximum_mark': 20.0,
        'files': {'capture.pcap': b'\xd4\xc3\xb2\xa1\x00\xff', 'notes.txt': b'hello\n'},
    }
    raw.update(over)
    return raw


def write(path: Path, raw=None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    packed = msgpack.packb(archive() if raw is None else raw, use_bin_type=True)
    path.write_bytes(zstandard.ZstdCompressor(level=3).compress(packed))
    return path


class Clock:
    """The monotonic clock of the tests: it moves when a test says so, or when the lookup sleeps."""

    def __init__(self):
        self.now = 1000.0
        self.slept = []

    def __call__(self):
        return self.now

    def advance(self, seconds: float):
        self.now += seconds

    def sleep(self, seconds: float):
        self.slept.append(seconds)
        self.now += seconds


def lookup(root: Path, **over):
    """``(ArchiveFiles of root, its clock)``."""
    clock = Clock()
    return ArchiveFiles(str(root), **{'clock': clock, 'sleep': clock.sleep, **over}), clock


def delta(files: ArchiveFiles, before: dict) -> dict:
    return {key: files.stats[key] - before.get(key, 0) for key in ('probes', 'checks', 'listings', 'refreshes')}


def settle(files: ArchiveFiles, clock: Clock):
    """Two readings some seconds apart: every listing is then trusted until its directory changes."""
    files.refresh()
    clock.advance(F.MTIME_SETTLE + 1)
    files.refresh()


class TestNames:
    @pytest.mark.parametrize('name', [NAME, '20261122143015_x.zst', '20261122143015_a b@@@é.zst'])
    def test_valid(self, name):
        assert F.valid_name(name)

    @pytest.mark.parametrize('name', [
        '', 'x.zst', '2026112214301_x.zst', '20261122143015_.zst', '20261122143015_x.zst.bak', '20261122143015x.zst',
        '../20261122143015_x.zst', '20261122143015_a/b.zst', '20261122143015_../../etc/x.zst', '20261122143015_a\0b.zst',
        '20261122143015_a\nb.zst', '٢٠٢٦١١٢٢١٤٣٠١٥_x.zst', '20261122143015_' + 'x' * 300 + '.zst', None, 3, b'x.zst'])
    def test_refused(self, name):
        assert not F.valid_name(name)

    def test_a_refused_name_costs_no_system_call(self, tmp_path):
        files, _clock = lookup(tmp_path / 'nowhere')
        location = files.locate('../../etc/passwd')
        assert (location.status, location.detail) == (F.MISSING, "not the name of an archive")
        assert not files.stats and files.status()['read'] is False


class TestLookup:
    @pytest.mark.parametrize('layout', ['', 'current/a12', '2026/11/22', 'labs/dhcp/2026-11/a12', '2026-11-22',
                                        'a12/2026-11-22'])
    def test_found_in_every_layout(self, tmp_path, layout):
        path = write(tmp_path / layout / NAME)
        write(tmp_path / 'elsewhere' / OTHER)
        files, _clock = lookup(tmp_path)
        location, fd = files.open(NAME)
        try:
            assert (location.status, location.directory, location.size) == (F.FOUND, layout, path.stat().st_size)
            assert os.read(fd, 4) == path.read_bytes()[:4] and location.mtime == pytest.approx(path.stat().st_mtime)
        finally:
            os.close(fd)

    def test_a_directory_with_one_subdirectory_per_day(self, tmp_path):
        """What an entry of archive_dirs ending with `@@@day` gives on the hosts: each archive in
        the directory of the day its name starts with, the files of before left in the directory
        itself.  The first archive of a new day, written after the tree was read, is found by one
        new listing of the directory; the later ones of that day by a probe."""
        days = {'2026-11-22': (NAME, OTHER), '2025-03-01': (OLD,)}
        for day, names in days.items():
            for name in names:
                write(tmp_path / day / name)
        write(tmp_path / GONE)                                         # from before the directory was by day
        files, _clock = lookup(tmp_path)
        assert files.refresh()['directories'] == 3
        for day, names in days.items():
            for name in names:
                assert files.locate(name).directory == day, name
        assert files.locate(GONE).directory == ''
        # the next day: its directory is made by the first evaluation of the day
        first = '20261123080000_20261123075500@@@sre@dhcp.py@@@bob.zst'
        second = '20261123090000_20261123075500@@@sre@dhcp.py@@@bob.zst'
        before = dict(files.stats)
        write(tmp_path / '2026-11-23' / first)
        location = files.locate(first)
        assert (location.status, location.directory) == (F.FOUND, '2026-11-23')
        assert delta(files, before)['refreshes'] == 1 and sorted(files._dirs) == ['', '2025-03-01', '2026-11-22', '2026-11-23']
        before = dict(files.stats)
        write(tmp_path / '2026-11-23' / second)
        location = files.locate(second)
        assert (location.status, location.directory) == (F.FOUND, '2026-11-23')
        spent = delta(files, before)
        assert (spent['listings'], spent['refreshes']) == (0, 0) and 1 <= spent['probes'] <= 4

    def test_summary_of_a_directory(self, tmp_path):
        for name in (NAME, OTHER):
            write(tmp_path / name)
        (tmp_path / 'tmpk3f9a2').write_bytes(b'')                       # an archive being written
        (tmp_path / 'x__records.tar.gz').write_bytes(b'')
        for directory in ('sub', '.snapshot', 'lost+found'):
            (tmp_path / directory).mkdir()
        files, _clock = lookup(tmp_path)
        assert files.refresh() == {'root': str(tmp_path), 'directories': 2, 'files': 2, 'projects': 0, 'packs': 0, 'unread': 0,
                                   'capped': False, 'error': '', 'read': True, 'duration': 0.0}
        root = files._dirs['']
        assert (root.lo, root.hi, root.files, root.subdirs, root.error) == (OTHER, NAME, 2, ('sub',), '')
        assert sorted(files._dirs) == ['', 'sub']

    def test_a_file_written_after_the_reading_is_found_without_reading_anything(self, tmp_path):
        """The usual request: an archive written seconds ago into a directory already known,
        above the range of its listing; the most recently modified directories are probed."""
        write(tmp_path / 'current' / 'a12' / NAME)
        write(tmp_path / 'current' / 'a13' / OTHER)
        files, _clock = lookup(tmp_path)
        files.refresh()
        before = dict(files.stats)
        write(tmp_path / 'current' / 'a12' / LATER)
        location = files.locate(LATER)
        assert (location.status, location.directory) == (F.FOUND, 'current/a12')
        spent = delta(files, before)
        assert (spent['checks'], spent['listings'], spent['refreshes']) == (0, 0, 0) and 1 <= spent['probes'] <= 4

    def test_the_nightly_rotation(self, tmp_path):
        """``current`` renamed to a dated directory and created again while the portal runs
        (scripts/misc/rotate-nfs-dirs.py): the files of the day before are found where they are
        now, the new ones in the new ``current``."""
        write(tmp_path / 'current' / 'a12' / NAME)
        write(tmp_path / 'current' / 'a13' / OTHER)
        files, _clock = lookup(tmp_path)
        assert files.locate(NAME).directory == 'current/a12'
        (tmp_path / 'current').rename(tmp_path / '2026-11-22')
        write(tmp_path / 'current' / 'a12' / LATER)
        assert (files.locate(NAME).status, files.locate(NAME).directory) == (F.FOUND, '2026-11-22/a12')
        assert files.locate(OTHER).directory == '2026-11-22/a13' and files.locate(LATER).directory == 'current/a12'
        assert sorted(files._dirs) == ['', '2026-11-22', '2026-11-22/a12', '2026-11-22/a13', 'current', 'current/a12']

    def test_a_file_moved_alone_to_an_old_directory(self, tmp_path):
        """Ranges alone here (no recently modified directory probed): the reading of the tree a
        miss asks for sees the time of the old directory changed and lists it again."""
        write(tmp_path / 'current' / NAME)
        write(tmp_path / 'current' / OTHER)
        write(tmp_path / '2025' / OLD)
        # an old directory has an old time.  Left as written an instant ago, the move below may
        # not change it: Linux stamps a directory with the clock of the last tick (4 ms), this
        # test fits in one, and the clock of settle() is not the one of the file system
        old = time.time() - 2 * F.OLD_MTIME
        os.utime(tmp_path / '2025', (old, old))
        files, clock = lookup(tmp_path, hot_dirs=0)
        settle(files, clock)
        assert files.locate(NAME).directory == 'current' and files._dirs['2025'].settled is True
        before = dict(files.stats)
        (tmp_path / 'current' / NAME).rename(tmp_path / '2025' / NAME)
        location = files.locate(NAME)
        assert (location.status, location.directory) == (F.FOUND, '2025')
        assert delta(files, before)['refreshes'] == 1 and files._dirs['2025'].hi == NAME

    def test_a_purged_file_and_the_cost_of_the_readings(self, tmp_path):
        """A row whose file is gone: one reading of the tree says so.  The next reading waits
        five times what the last one took: a miss before that is "not found so far" with the
        time left (never "not there" on old news: the file may have been moved since), a short
        wait is made in the lookup itself, and what is known is still found meanwhile."""
        write(tmp_path / 'current' / NAME)
        files, clock = lookup(tmp_path)
        location = files.locate(GONE)
        assert (location.status, location.retry_after, files.stats['refreshes']) == (F.MISSING, 0.0, 1)
        files._duration = 10.0                      # as if that reading had taken 10 s: the next in 50 s
        clock.advance(4)
        location = files.locate(GONE)
        assert (location.status, location.retry_after, location.checked_age) == (F.PENDING, 46.0, 4.0)
        assert files.stats['refreshes'] == 1 and not clock.slept
        assert files.locate(NAME).status == F.FOUND and files.stats['refreshes'] == 1
        write(tmp_path / 'current' / LATER)         # written meanwhile into a directory that is known
        assert files.locate(LATER).status == F.FOUND and files.stats['refreshes'] == 1
        clock.advance(44.5)                         # 1.5 s left: waited for, then read
        location = files.locate(GONE)
        assert (location.status, clock.slept, files.stats['refreshes']) == (F.MISSING, [1.5], 2)
        # a reading that long caps the wait
        files._duration = 1000.0
        assert files.locate(GONE).retry_after == F.REFRESH_MAX_INTERVAL

    def test_a_reading_started_after_the_lookup_serves_it(self, tmp_path):
        """Two lookups miss at once: the second waits for the reading of the first, which began
        after it did, and does not read the tree again."""
        write(tmp_path / NAME)
        files, clock = lookup(tmp_path)
        files.refresh()
        count = files.stats['refreshes']
        assert (files._seq, files._done) == (1, 1)
        # a lookup begun before that reading started (it noted 0 readings): served by it
        assert files._refresh_for(0) == 0.0 and files.stats['refreshes'] == count
        # a lookup begun after it: the tree is read again, even on a clock that did not move
        assert files._refresh_for(1) == 0.0 and (files.stats['refreshes'], files._done) == (count + 1, 2)

    def test_busy_while_the_tree_is_read(self, tmp_path):
        write(tmp_path / NAME)
        files, _clock = lookup(tmp_path, lock_wait=0.05)
        files.refresh()
        with files._refresh_lock:                   # another thread is reading the tree
            assert files.locate(NAME).status == F.FOUND         # what is known is served meanwhile
            assert files.locate(GONE).status == F.BUSY
        assert files.locate(GONE).status == F.MISSING

    def test_an_addition_in_the_second_of_the_listing(self, tmp_path):
        """Coarse directory times: a file added right after a listing may leave the time as it
        was.  A listing is trusted only when the time had been seen unchanged for some seconds
        (or was already old): until then the next reading lists the directory again."""
        write(tmp_path / 'd' / NAME)
        files, clock = lookup(tmp_path, hot_dirs=0)
        files.refresh()
        assert files._dirs['d'].settled is False
        stamp = os.stat(tmp_path / 'd')
        write(tmp_path / 'd' / LATER)
        os.utime(tmp_path / 'd', ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        assert files.locate(LATER).status == F.FOUND            # listed again: its time was not settled
        clock.advance(F.MTIME_SETTLE + 1)
        files.refresh()
        assert files._dirs['d'].settled is True
        before = dict(files.stats)
        files.refresh()
        assert delta(files, before) == {'probes': 0, 'checks': 2, 'listings': 0, 'refreshes': 1}

    def test_unchanged_directories_are_not_listed_again(self, tmp_path):
        """A reading costs one check per directory; a directory whose time is old when first
        seen is trusted at once (the bulk of a tree of dated directories)."""
        write(tmp_path / '2025' / 'a12' / OLD)
        write(tmp_path / 'current' / 'a12' / NAME)
        old = time.time() - 2 * F.OLD_MTIME
        for directory in ('2025/a12', '2025'):
            os.utime(tmp_path / directory, (old, old))
        files, _clock = lookup(tmp_path)
        files.refresh()
        assert {path: info.settled for path, info in files._dirs.items()} == \
            {'': False, '2025': True, '2025/a12': True, 'current': False, 'current/a12': False}
        before = dict(files.stats)
        files.refresh()
        assert delta(files, before) == {'probes': 0, 'checks': 5, 'listings': 3, 'refreshes': 1}

    def test_a_removed_directory_is_forgotten(self, tmp_path):
        write(tmp_path / 'a' / 'b' / NAME)
        write(tmp_path / 'c' / OTHER)
        files, _clock = lookup(tmp_path)
        files.refresh()
        shutil.rmtree(tmp_path / 'a')
        files.refresh()
        assert sorted(files._dirs) == ['', 'c'] and files.locate(NAME).status == F.MISSING

    def test_caps(self, tmp_path):
        """What is not read is never "not there": a tree deeper or larger than the caps answers
        that a part was left unread."""
        write(tmp_path / 'a' / OTHER)
        write(tmp_path / 'a' / 'b' / 'c' / NAME)
        files, _clock = lookup(tmp_path, max_depth=2)
        location = files.locate(NAME)
        assert location.status == F.UNSURE and 'more than 2 levels deep' in location.detail
        assert sorted(files._dirs) == ['', 'a', 'a/b'] and files.locate(OTHER).status == F.FOUND
        files, _clock = lookup(tmp_path, max_depth=3)
        assert files.locate(NAME).directory == 'a/b/c' and files.status()['capped'] is False
        files, _clock = lookup(tmp_path, max_dirs=2)
        location = files.locate(NAME)
        assert location.status == F.UNSURE and 'more than 2 directories' in location.detail
        assert files.status()['capped'] is True and len(files._dirs) == 2
def project(name: str) -> str:
    """The running lab name in the name of an archive: what the directory of its project is named."""
    return name[15:-4]


class TestDirectoriesOfProjects:
    """What an entry of archive_dirs with `@@@start` gives on the hosts: the archives of a project
    in a directory named as the project, directly in the archive directory or in the one of a day
    (of the evaluation with `@@@day`, of the start of the project with `@@@daystart`).  Such a
    directory is reached by its name: it is neither kept in the index nor read."""

    @pytest.mark.parametrize('above', ['', '2026-11-22', '2026-11-20', 'a12', 'a12/2026-11-22', 'current/a12'])
    def test_found_in_the_directory_of_its_project(self, tmp_path, above):
        path = write(tmp_path / above / RLN / NAME)
        write(tmp_path / 'elsewhere' / project(OTHER) / OTHER)
        files, _clock = lookup(tmp_path)
        location, fd = files.open(NAME)
        try:
            assert (location.status, location.directory, location.size) == \
                (F.FOUND, f'{above}/{RLN}'.lstrip('/'), path.stat().st_size)
            assert os.read(fd, 4) == path.read_bytes()[:4] and location.mtime == pytest.approx(path.stat().st_mtime)
        finally:
            os.close(fd)
        assert files.locate(OTHER).directory == f'elsewhere/{project(OTHER)}'
        assert files.locate(GONE).status == F.MISSING

    def test_they_are_counted_and_never_read(self, tmp_path):
        """Several hundred new ones a day on a site: the index keeps one entry for the day,
        whatever the number of projects, and one listing reads it."""
        names = [f'20261122{hour:02d}{minute:02d}30_20261122{hour:02d}{minute:02d}00@@@sre@dhcp.py@@@u{hour}x{minute}.zst'
                 for hour in range(8, 18) for minute in range(0, 60, 2)]
        for name in names:
            write(tmp_path / '2026-11-22' / project(name) / name)
        write(tmp_path / '2026-11-22' / OLD)                            # an archive beside them
        files, _clock = lookup(tmp_path)
        before = dict(files.stats)
        assert len(names) == 300
        assert files.refresh() == {'root': str(tmp_path), 'directories': 2, 'files': 1, 'projects': 300, 'packs': 0, 'unread': 0,
                                   'capped': False, 'error': '', 'read': True, 'duration': 0.0}
        assert sorted(files._dirs) == ['', '2026-11-22'] and delta(files, before)['listings'] == 2
        day, projects = files._dirs['2026-11-22'], sorted(project(name) for name in names)
        assert (day.plo, day.phi, day.projects, day.subdirs, day.files) == (projects[0], projects[-1], 300, (), 1)
        assert (day.lo, day.hi) == (OLD, OLD)
        root = files._dirs['']
        assert (root.plo, root.phi, root.projects, root.subdirs) == ('', '', 0, ('2026-11-22',))
        # each archive with one probe, nothing read
        before = dict(files.stats)
        for name in names[::7]:
            location = files.locate(name)
            assert (location.status, location.directory) == (F.FOUND, f'2026-11-22/{project(name)}'), name
        assert delta(files, before) == {'probes': len(names[::7]), 'checks': 0, 'listings': 0, 'refreshes': 0}
        assert files.locate(OLD).directory == '2026-11-22'

    def test_a_tree_of_them_alone_is_no_empty_mount_point(self, tmp_path):
        write(tmp_path / 'full' / RLN / NAME)
        files, _clock = lookup(tmp_path / 'full')
        location = files.locate(GONE)
        assert (location.status, location.detail) == (F.MISSING, '')
        (tmp_path / 'empty' / 'sub').mkdir(parents=True)
        files, _clock = lookup(tmp_path / 'empty')
        location = files.locate(GONE)
        assert location.status == F.UNAVAILABLE and 'no archive file' in location.detail

    def test_a_new_archive_of_a_known_project_costs_one_probe(self, tmp_path):
        write(tmp_path / '2026-11-22' / RLN / NAME)
        write(tmp_path / '2026-11-22' / project(OTHER) / OTHER)
        files, _clock = lookup(tmp_path)
        files.refresh()
        before = dict(files.stats)
        write(tmp_path / '2026-11-22' / RLN / LATER)
        location = files.locate(LATER)
        assert (location.status, location.directory) == (F.FOUND, f'2026-11-22/{RLN}')
        assert delta(files, before) == {'probes': 1, 'checks': 0, 'listings': 0, 'refreshes': 0}

    def test_a_project_started_after_the_reading(self, tmp_path):
        """Its name is above the projects the listing saw: its archive is looked for in the
        directory of the project inside the most recently modified directories that have such
        directories, and nothing is read.  The first one of a directory that had none (a new
        day) is found by one reading of the tree."""
        write(tmp_path / '2026-11-22' / project(OTHER) / OTHER)
        write(tmp_path / '2026-11-22' / project(GONE) / GONE)
        write(tmp_path / '2025-03-01' / project(OLD) / OLD)
        files, _clock = lookup(tmp_path)
        files.refresh()
        assert files._dirs['2026-11-22'].phi < RLN
        before = dict(files.stats)
        write(tmp_path / '2026-11-22' / RLN / NAME)
        location = files.locate(NAME)
        assert (location.status, location.directory) == (F.FOUND, f'2026-11-22/{RLN}')
        spent = delta(files, before)
        assert (spent['checks'], spent['listings'], spent['refreshes']) == (0, 0, 0) and 1 <= spent['probes'] <= 6
        # the next day
        first = '20261123080000_20261123075500@@@sre@dhcp.py@@@bob.zst'
        write(tmp_path / '2026-11-23' / project(first) / first)
        before = dict(files.stats)
        location = files.locate(first)
        assert (location.status, location.directory) == (F.FOUND, f'2026-11-23/{project(first)}')
        assert delta(files, before)['refreshes'] == 1
        assert (files._dirs['2026-11-23'].projects, files._dirs['2026-11-22'].projects) == (1, 3)
        assert sorted(files._dirs) == ['', '2025-03-01', '2026-11-22', '2026-11-23']

    def test_a_directory_that_gets_its_first_project(self, tmp_path):
        """A directory of flat archives whose host now writes one directory per project."""
        write(tmp_path / 'a12' / OTHER)
        files, _clock = lookup(tmp_path)
        files.refresh()
        before = dict(files.stats)
        write(tmp_path / 'a12' / RLN / NAME)
        location = files.locate(NAME)
        assert (location.status, location.directory) == (F.FOUND, f'a12/{RLN}')
        assert delta(files, before)['refreshes'] == 1 and files._dirs['a12'].projects == 1
        assert files.locate(OTHER).directory == 'a12'

    def test_a_project_over_several_days(self, tmp_path):
        """With `@@@day@@@start` a project has a directory in each day it was evaluated on: an
        archive is looked for first under the day its name tells.  With `@@@daystart@@@start`
        they are all under the day the project started, the first place looked at too.  The
        times of the directories of the days do not decide: they are given here, each time
        against the right answer (left alone they are equal or not, as the file system has it)."""
        days = {'2026-11-22': NAME, '2026-11-23': f'20261123093000_{RLN}.zst', '2026-11-24': f'20261124093000_{RLN}.zst'}
        for day, name in days.items():
            write(tmp_path / day / RLN / name)
            write(tmp_path / day / project(OTHER) / f'{day.replace("-", "")}120000_{project(OTHER)}.zst')

        def modified(*newest_last):
            for age, day in enumerate(reversed(newest_last)):
                when = time.time() - 100 * (age + 1)
                os.utime(tmp_path / day, (when, when))

        modified('2026-11-24', '2026-11-23', '2026-11-22')      # the day the project started: the newest
        files, _clock = lookup(tmp_path)
        files.refresh()
        for day, name in days.items():
            before = dict(files.stats)
            assert files.locate(name).directory == f'{day}/{RLN}'
            assert delta(files, before) == {'probes': 1, 'checks': 0, 'listings': 0, 'refreshes': 0}, day
        # an archive of the 25th in the directory of the day the project started, now the oldest
        late = f'20261125093000_{RLN}.zst'
        write(tmp_path / '2026-11-22' / RLN / late)
        modified('2026-11-22', '2026-11-23', '2026-11-24')
        files.refresh()
        before = dict(files.stats)
        assert files.locate(late).directory == f'2026-11-22/{RLN}'
        assert delta(files, before) == {'probes': 1, 'checks': 0, 'listings': 0, 'refreshes': 0}

    def test_the_directory_above_is_renamed(self, tmp_path):
        """The nightly rotation of a site: the directories of the projects move with it."""
        write(tmp_path / 'current' / RLN / NAME)
        write(tmp_path / 'current' / project(OTHER) / OTHER)
        files, _clock = lookup(tmp_path)
        assert files.locate(NAME).directory == f'current/{RLN}'
        (tmp_path / 'current').rename(tmp_path / '2026-11-22')
        write(tmp_path / 'current' / RLN / LATER)
        assert files.locate(NAME).directory == f'2026-11-22/{RLN}'
        assert files.locate(OTHER).directory == f'2026-11-22/{project(OTHER)}'
        assert files.locate(LATER).directory == f'current/{RLN}'
        assert sorted(files._dirs) == ['', '2026-11-22', 'current']

    def test_only_the_archives_of_the_project_are_looked_for_in_its_directory(self, tmp_path):
        """Nothing lists such a directory: an archive of another project, a subdirectory, the
        directory of another project put inside by hand are not found."""
        write(tmp_path / RLN / NAME)
        write(tmp_path / RLN / OTHER)
        write(tmp_path / RLN / 'sub' / LATER)
        write(tmp_path / RLN / project(GONE) / GONE)
        files, _clock = lookup(tmp_path)
        assert files.locate(NAME).status == F.FOUND
        for name in (OTHER, LATER, GONE):
            assert files.locate(name).status == F.MISSING, name
        assert sorted(files._dirs) == [''] and files.status()['projects'] == 1

    def test_a_link_named_as_a_project_is_not_followed(self, tmp_path):
        """Between two real directories of projects, so that its name is looked for: the probe
        goes by path, the file is then opened component by component without following a link."""
        write(tmp_path / 'outside' / NAME)
        root = tmp_path / 'root'
        write(root / project(OTHER) / OTHER)
        after = '20261122150000@@@sre@dhcp.py@@@zed'
        write(root / after / f'20261122151000_{after}.zst')
        (root / RLN).symlink_to(tmp_path / 'outside')
        files, _clock = lookup(root)
        assert files.refresh()['projects'] == 2
        assert files._dirs[''].plo < RLN < files._dirs[''].phi and (root / RLN / NAME).is_file()
        before = dict(files.stats)
        location, fd = files.open(NAME)
        assert fd is None and location.status == F.MISSING and delta(files, before)['probes'] >= 1
        assert files.locate(OTHER).status == F.FOUND

    def test_what_is_no_directory_of_a_project(self, tmp_path):
        """A file named as a project; a directory whose name is no running lab name is read as
        any other."""
        write(tmp_path / OTHER)
        (tmp_path / RLN).write_bytes(b'')
        write(tmp_path / 'notes@@@sre@dhcp.py@@@bob' / LATER)
        files, _clock = lookup(tmp_path)
        assert files.refresh()['projects'] == 0 and sorted(files._dirs) == ['', 'notes@@@sre@dhcp.py@@@bob']
        assert files.locate(NAME).status == F.MISSING
        assert files.locate(LATER).directory == 'notes@@@sre@dhcp.py@@@bob'

    @not_root
    def test_an_unreadable_directory_of_project(self, tmp_path):
        """Written 0700 for its owner: an archive that may be in it is not "not there"."""
        write(tmp_path / RLN / NAME)
        write(tmp_path / project(OTHER) / OTHER)
        (tmp_path / RLN).chmod(0)
        try:
            files, _clock = lookup(tmp_path)
            location = files.locate(NAME)
            assert location.status == F.UNSURE
            assert location.detail == f"1 directory cannot be read (e.g. {RLN}: {reason(errno.EACCES)})"
            assert files.locate(OTHER).status == F.FOUND and files.status()['unread'] == 0
        finally:
            (tmp_path / RLN).chmod(0o700)
        assert files.locate(NAME).status == F.FOUND

    @pytest.mark.parametrize('name, expected', [
        (NAME, RLN), (OTHER, '20261122110000@@@sre@dns.py@@@eve'), ('20261122143015_7@@@x.zst', '7@@@x'),
        ('20261122143015_x.zst', ''), ('20261122143015_notes@@@sre@@@bob.zst', ''), ('20261122143015_@@@a@@@b.zst', ''),
        ('20261122143015_2026@@@.zst', ''), ('20261122143015_٢٠٢٦@@@a@@@b.zst', ''),
    ])
    def test_the_project_in_the_name_of_an_archive(self, name, expected):
        assert F.valid_name(name) and F.project_of(name) == expected

    def test_the_names_are_those_of_sre(self):
        """The portal imports nothing of SRE: what it knows of the names is kept equal here."""
        from SRE import params
        assert F.PROJECT_DIR_RE.pattern == params.archive_project_dir_match_pattern
        when = params.string_to_datetime('20261122143015')
        assert params.get_archive_name(RLN, when) == NAME and F.project_of(NAME) == RLN
        assert F.ARCHIVE_PREFIX == len(params.datetime_to_string(when)) + 1 and NAME.endswith(F.ARCHIVE_SUFFIX)
        assert F._day_of(NAME) == params.archive_day_of_name(NAME) == params.archive_day(when)
        for running_lab_name in (RLN, '7@@@x', '20261122140000@@@sre@dhcp.py@@@bob et al'):
            assert params.archive_project_dir(running_lab_name) == running_lab_name
            assert F.project_of(params.get_archive_name(running_lab_name, when)) == running_lab_name
        for no_project in ('x', 'notes@@@sre@@@bob', '@@@a@@@b', '2026@@@'):
            with pytest.raises(ValueError):
                params.archive_project_dir(no_project)
            assert F.project_of(params.get_archive_name(no_project, when)) == ''


class TestPacks:
    """The archives of a closed project replaced by one file, its pack (`pack_<project>.tzst` in
    the directory they were in: sbin/sre-archives of SRE): an archive is still found by
    its name, in the pack, which is opened to see whether it lists it."""

    def packed(self, directory: Path, names=(NAME, LATER), *, keep=False) -> Path:
        """The archives *names* of one project written in *directory* and packed; the pack."""
        for i, name in enumerate(names):
            file = write(directory / name, archive(eval_date=name[:14]))
            os.utime(file, (1_700_000_000 + i, 1_700_000_000 + i))
        (pack,) = pack_archives(directory, keep=keep)
        return Path(pack)

    @pytest.mark.parametrize('above', ['', '2026-11-22', 'a12/2026-11-22', RLN, f'2026-11-22/{RLN}', f'current/a12/{RLN}'])
    def test_found_in_the_pack_of_its_project(self, tmp_path, above):
        pack = self.packed(tmp_path / above)
        write(tmp_path / 'elsewhere' / OTHER)
        files, _clock = lookup(tmp_path)
        for name, mtime in ((NAME, 1_700_000_000), (LATER, 1_700_000_001)):
            location, fd = files.open(name)
            try:
                assert (location.status, location.name, location.directory, location.pack, location.size) == \
                    (F.FOUND, name, above, pack.name, pack.stat().st_size)
                assert location.mtime == mtime                      # the time the file of the archive had
                assert os.read(fd, 4) == pack.read_bytes()[:4]      # the pack, open at its start
            finally:
                os.close(fd)
        assert files.locate(OTHER).pack == '' and files.locate(GONE).status == F.MISSING
        in_a_project = above.endswith(RLN)
        assert (files.status()['packs'], files.status()['projects']) == ((0, 1) if in_a_project else (1, 0))

    def test_a_file_is_taken_before_the_pack(self, tmp_path):
        """A run of the tool that was stopped leaves both, with the same content."""
        self.packed(tmp_path / 'a12', keep=True)
        files, _clock = lookup(tmp_path)
        location = files.locate(NAME)
        assert (location.status, location.directory, location.pack) == (F.FOUND, 'a12', '')
        assert location.size == (tmp_path / 'a12' / NAME).stat().st_size and files.stats['packs'] == 0

    def test_packed_after_the_reading_of_the_tree(self, tmp_path):
        """No reading of the tree: the pack is looked for where the directories were last changed."""
        for name in (NAME, LATER):
            write(tmp_path / 'a12' / name)
        write(tmp_path / 'a13' / OTHER)
        # a project that is packed was written long ago.  With the time of an instant ago, the
        # packing below may leave the time of the directory as it is (Linux stamps a directory with
        # the clock of the last tick, 4 ms, and this test fits in one): the reading that follows
        # would trust its listing of before
        old = time.time() - 2 * F.OLD_MTIME
        os.utime(tmp_path / 'a12', (old, old))
        files, clock = lookup(tmp_path)
        settle(files, clock)
        assert files.locate(NAME).pack == '' and files.status()['packs'] == 0
        (pack,) = pack_archives(tmp_path / 'a12')
        assert (tmp_path / 'a12').stat().st_mtime > old + F.OLD_MTIME
        before = dict(files.stats)
        location = files.locate(NAME)
        assert (location.status, location.directory, location.pack) == (F.FOUND, 'a12', os.path.basename(pack))
        assert delta(files, before)['refreshes'] == 0
        files.refresh()
        assert files.status()['packs'] == 1 and files.status()['files'] == 1
        before = dict(files.stats)
        assert files.locate(LATER).pack == os.path.basename(pack)
        # one probe: the listing of a12 tells that no file of that name is in it, and that a pack may hold it
        assert delta(files, before) == {'probes': 1, 'checks': 0, 'listings': 0, 'refreshes': 0}

    def test_a_tree_of_packs_alone_is_no_empty_mount_point(self, tmp_path):
        self.packed(tmp_path)
        files, _clock = lookup(tmp_path)
        assert files.locate(GONE).status == F.MISSING and files.status()['files'] == 0

    def test_the_packs_of_a_project_in_several_directories(self, tmp_path):
        """One pack per directory the project wrote in: each is opened until one lists the name."""
        first = f'20261122235959_{RLN}.zst'
        second = f'20261123000001_{RLN}.zst'
        self.packed(tmp_path / '2026-11-22', (NAME, first))
        self.packed(tmp_path / '2026-11-23', (second,))
        files, clock = lookup(tmp_path)
        settle(files, clock)
        for name, day, opened in ((NAME, '2026-11-22', 1), (first, '2026-11-22', 1), (second, '2026-11-23', 1)):
            before = files.stats['packs']
            location = files.locate(name)
            assert (location.status, location.directory) == (F.FOUND, day)
            assert files.stats['packs'] - before == opened          # the directory named as its day first
        # an archive of that project in neither: both are opened, then the tree is read again
        before = files.stats['packs']
        assert files.locate(f'20261122120000_{RLN}.zst').status == F.MISSING
        assert files.stats['packs'] - before >= 2

    def test_only_the_pack_of_the_project_is_opened(self, tmp_path):
        self.packed(tmp_path / 'a12')
        other = project(OTHER)
        write(tmp_path / 'a12' / OTHER)
        pack_archives(tmp_path / 'a12')
        assert sorted(p.name for p in (tmp_path / 'a12').iterdir()) == sorted([F.pack_name(RLN), F.pack_name(other)])
        files, clock = lookup(tmp_path)
        settle(files, clock)
        before = dict(files.stats)
        assert files.locate(OTHER).pack == F.pack_name(other)
        assert files.stats['packs'] - before.get('packs', 0) == 1 and delta(files, before)['probes'] == 1

    @pytest.mark.parametrize('reverse', [False, True])
    def test_the_range_of_the_packs_of_a_directory(self, tmp_path, monkeypatch, reverse):
        """The first and the last project that have a pack there, in whatever order the system
        lists the directory."""
        projects = [f'2026112{n}140000@@@sre@dhcp.py@@@u{n}' for n in (1, 2, 3)]
        for name in projects:
            (tmp_path / F.pack_name(name)).write_bytes(b'x')
        scandir = os.scandir

        class Ordered:
            def __init__(self, where):
                with scandir(where) as entries:
                    self.entries = sorted(entries, key=lambda entry: entry.name, reverse=reverse)

            def __enter__(self):
                return iter(self.entries)

            def __exit__(self, *error):
                return False
        monkeypatch.setattr(os, 'scandir', Ordered)
        files, _clock = lookup(tmp_path)
        files.refresh()
        root = files._dirs['']
        assert (root.klo, root.khi, root.packs) == (projects[0], projects[-1], 3)

    def test_the_pack_in_the_directory_of_its_project(self, tmp_path):
        """Looked for there by the name of the project, wherever that directory is: two probes (the
        file, then the pack) and nothing read, also in a directory nothing was written in for long."""
        pack = self.packed(tmp_path / '2026-11-22' / RLN)
        write(tmp_path / '2026-11-23' / OTHER)
        files, clock = lookup(tmp_path, hot_dirs=0)
        settle(files, clock)
        before = dict(files.stats)
        location = files.locate(NAME)
        assert (location.status, location.directory, location.pack) == (F.FOUND, f'2026-11-22/{RLN}', pack.name)
        assert delta(files, before) == {'probes': 2, 'checks': 0, 'listings': 0, 'refreshes': 0}

    def test_the_pack_of_a_project_started_after_the_reading(self, tmp_path):
        """Its directory is above the projects the listing saw, and holds a pack alone: found
        without reading the tree, in the directories that were last changed."""
        write(tmp_path / '2026-11-22' / project(OTHER) / OTHER)
        files, _clock = lookup(tmp_path)
        files.refresh()
        assert files._dirs['2026-11-22'].phi < RLN
        pack = self.packed(tmp_path / '2026-11-22' / RLN)
        before = dict(files.stats)
        location = files.locate(NAME)
        assert (location.status, location.directory, location.pack) == (F.FOUND, f'2026-11-22/{RLN}', pack.name)
        spent = delta(files, before)
        assert (spent['checks'], spent['listings'], spent['refreshes']) == (0, 0, 0) and 1 <= spent['probes'] <= 6

    @pytest.mark.parametrize('day', ['', '2026-11-22'])
    @pytest.mark.parametrize('hot_dirs', [F.HOT_DIRS, 0])
    def test_the_directory_of_a_project_replaced_by_its_pack(self, tmp_path, day, hot_dirs):
        """``sre-archives --replace-directories``: the pack is where the directory of its project
        was, one level above its archives.  A portal that read the tree before finds them there:
        at once in a directory among the last changed ones, else after one reading (the
        directory above changed when the one of the project was removed)."""
        above = tmp_path / day if day else tmp_path
        for i, name in enumerate((NAME, LATER)):
            file = write(above / RLN / name, archive(eval_date=name[:14]))
            os.utime(file, (1_700_000_000 + i, 1_700_000_000 + i))
        write(tmp_path / 'elsewhere' / OTHER)
        old = time.time() - 2 * F.OLD_MTIME                      # as in test_packed_after_the_reading_of_the_tree
        os.utime(above, (old, old))
        files, clock = lookup(tmp_path, hot_dirs=hot_dirs)
        settle(files, clock)
        inside = f'{day}/{RLN}' if day else RLN
        location = files.locate(NAME)
        assert (location.status, location.directory, location.pack) == (F.FOUND, inside, '')
        assert files._dirs[day].projects == 1 and files._dirs[day].packs == 0

        assert run_packing_tool('--replace-directories', tmp_path) == 0
        pack = above / F.pack_name(RLN)
        assert pack.is_file() and not (above / RLN).exists() and above.stat().st_mtime > old + F.OLD_MTIME
        before = dict(files.stats)
        for name, mtime in ((NAME, 1_700_000_000), (LATER, 1_700_000_001)):
            location, fd = files.open(name)
            try:
                assert (location.status, location.directory, location.pack, location.mtime) == \
                    (F.FOUND, day, pack.name, mtime)
                assert F.decode_archive(F.read_pack_member_fd(fd, name))['eval_date'] == name[:14]
            finally:
                os.close(fd)
        assert delta(files, before)['refreshes'] == (0 if hot_dirs else 1)
        files.refresh()
        info = files._dirs[day]
        assert (info.projects, info.packs, info.klo, info.khi) == (0, 1, RLN, RLN)
        before = dict(files.stats)
        assert files.locate(LATER).pack == pack.name
        assert delta(files, before) == {'probes': 1, 'checks': 0, 'listings': 0, 'refreshes': 0}
        assert files.locate(OTHER).status == F.FOUND and files.locate(GONE).status == F.MISSING

    def test_a_project_evaluated_again_after_its_directory_was_replaced(self, tmp_path):
        """The directory is made again by that evaluation, beside the pack of the earlier ones:
        each archive is found where it is, then all in the pack once the directory is replaced
        again."""
        day = tmp_path / '2026-11-22'
        write(day / RLN / NAME, archive(eval_date=NAME[:14]))
        assert run_packing_tool('--replace-directories', tmp_path) == 0
        pack = day / F.pack_name(RLN)
        assert sorted(p.name for p in day.iterdir()) == [pack.name]
        files, _clock = lookup(tmp_path)
        assert (files.locate(NAME).directory, files.locate(NAME).pack) == ('2026-11-22', pack.name)
        write(day / RLN / LATER, archive(eval_date=LATER[:14]))
        location = files.locate(LATER)
        assert (location.status, location.directory, location.pack) == (F.FOUND, f'2026-11-22/{RLN}', '')
        assert files.locate(NAME).pack == pack.name
        assert run_packing_tool('--replace-directories', tmp_path) == 0
        assert sorted(p.name for p in day.iterdir()) == [pack.name]
        for name in (NAME, LATER):
            location = files.locate(name)
            assert (location.status, location.directory, location.pack) == (F.FOUND, '2026-11-22', pack.name)

    def test_only_the_directories_whose_packs_may_be_the_one_of_the_project(self, tmp_path):
        """A directory whose packs are all of earlier projects is not asked: here the one named
        as the day of the archive, which would be asked first."""
        pack = self.packed(tmp_path / 'a12')
        write(tmp_path / '2026-11-22' / OTHER)
        pack_archives(tmp_path / '2026-11-22')
        files, clock = lookup(tmp_path, hot_dirs=0)
        settle(files, clock)
        assert files._dirs['2026-11-22'].khi < RLN == files._dirs['a12'].klo
        before = dict(files.stats)
        location = files.locate(NAME)
        assert (location.status, location.directory, location.pack) == (F.FOUND, 'a12', pack.name)
        assert delta(files, before) == {'probes': 1, 'checks': 0, 'listings': 0, 'refreshes': 0}

    def test_a_pack_that_cannot_be_read_is_not_a_missing_archive(self, tmp_path):
        """What it holds is unknown: never "not there"."""
        pack = self.packed(tmp_path / 'a12')
        pack.write_bytes(b'no pack at all')
        files, _clock = lookup(tmp_path)
        location = files.locate(NAME)
        assert location.status == F.UNSURE and f'a12/{pack.name}: a pack that cannot be read' in location.detail
        assert '1 directory cannot be read' in location.detail

    @not_root
    def test_a_pack_of_another_owner(self, tmp_path):
        pack = self.packed(tmp_path / 'a12')
        pack.chmod(0)
        try:
            files, _clock = lookup(tmp_path)
            location = files.locate(NAME)
            assert (location.status, location.name, location.directory, location.detail) == \
                (F.DENIED, pack.name, 'a12', reason(errno.EACCES))
        finally:
            pack.chmod(0o600)

    def test_what_is_no_pack(self, tmp_path):
        """A link, a directory, a FIFO named as the pack: not opened."""
        pack = self.packed(tmp_path / 'real')
        for kind in ('link', 'directory', 'fifo'):
            place = tmp_path / kind
            place.mkdir()
            write(place / OTHER)
            if kind == 'link':
                os.symlink(pack, place / pack.name)
            elif kind == 'directory':
                (place / pack.name).mkdir()
            else:
                os.mkfifo(place / pack.name)
        pack.rename(tmp_path / 'kept.tzst')
        files, _clock = lookup(tmp_path)
        assert files.locate(NAME).status == F.MISSING and files.stats['packs'] == 0

    def test_the_names_of_a_pack_are_those_of_sre(self):
        """The portal imports nothing of SRE: what it knows of a pack is kept equal here."""
        from SRE import archive_pack, params
        assert F.PACK_RE.pattern == params.archive_pack_name_match_pattern
        assert F.pack_name(RLN) == params.archive_pack_name(RLN) == archive_pack.pack_name(RLN)
        assert (F.PACK_PREFIX, F.PACK_SUFFIX, F.PACK_MEMBER_SUFFIX, F.PACK_MANIFEST) == \
            (params.archive_pack_prefix, params.archive_pack_suffix, params.archive_pack_member_suffix,
             params.archive_pack_manifest_name)
        assert (F.PACK_FORMAT, F.PACK_VERSION) == (params.archive_pack_format, params.archive_pack_version)
        assert (F.PACK_FORMAT_KEY, F.PACK_VERSION_KEY, F.PACK_PROJECT_KEY, F.PACK_ARCHIVES_KEY) == \
            (params.archive_pack_format_key, params.archive_pack_version_key, params.archive_pack_project_key,
             params.archive_pack_archives_key)
        assert (F.PACK_NAME_KEY, F.PACK_SIZE_KEY, F.PACK_SHA256_KEY, F.PACK_MTIME_KEY) == \
            (params.archive_pack_name_key, params.archive_pack_size_key, params.archive_pack_sha256_key,
             params.archive_pack_mtime_key)
        assert (F.PACK_MANIFEST_MAX, F.MAX_PACK_SIZE) == (params.archive_pack_manifest_max_size, params.archive_pack_max_size)
        assert F.ARCHIVE_LEVEL == archive_pack.ARCHIVE_LEVEL and F.ARCHIVE_SUFFIX == params.archive_suffix
        assert F.ZSTD_WINDOW_MAX >= 1 << params.archive_pack_window_log     # a pack is never refused for its window
        assert F.MAX_ARCHIVE_SIZE == params.archive_max_size
        for name in (F.pack_name(RLN), 'pack_7@@@x.tzst', 'pack_x.tzst', 'pack_.tzst', f'{RLN}.tzst', f'pack_{RLN}.zst'):
            portal = F.PACK_RE.fullmatch(name)
            assert (portal.group(1) if portal else None) == archive_pack.project_of_pack(name)


class TestUnavailable:
    def test_the_root_missing_then_mounted(self, tmp_path):
        """A directory mounted after the portal started: no restart needed."""
        root = tmp_path / 'archives'
        files, _clock = lookup(root)
        location = files.locate(NAME)
        assert location.status == F.UNAVAILABLE and location.detail == f"{root}: {reason(errno.ENOENT)}"
        root.mkdir()
        location = files.locate(NAME)               # the mount point alone: empty
        assert location.status == F.UNAVAILABLE and 'no archive file' in location.detail
        write(root / 'current' / NAME)
        assert files.locate(NAME).status == F.FOUND

    def test_the_root_is_a_file(self, tmp_path):
        (tmp_path / 'archives').write_text('x')
        files, _clock = lookup(tmp_path / 'archives')
        location = files.locate(NAME)
        assert location.status == F.UNAVAILABLE and reason(errno.ENOTDIR) in location.detail

    def test_the_root_may_be_a_symbolic_link(self, tmp_path):
        write(tmp_path / 'real' / 'current' / NAME)
        (tmp_path / 'link').symlink_to(tmp_path / 'real')
        files, _clock = lookup(tmp_path / 'link')
        assert files.locate(NAME).directory == 'current'

    @not_root
    def test_an_unreadable_directory(self, tmp_path):
        """The archive directories are written 0700 for their owner: a file that may be in a
        directory the portal cannot read is not "not there"."""
        write(tmp_path / 'current' / 'a12' / NAME)
        write(tmp_path / 'current' / 'a13' / OTHER)
        closed = tmp_path / 'current' / 'a13'
        closed.chmod(0)
        try:
            files, _clock = lookup(tmp_path)
            assert files.locate(NAME).status == F.FOUND
            location = files.locate(OTHER)
            assert location.status == F.UNSURE
            assert location.detail == f"1 directory cannot be read (e.g. current/a13: {reason(errno.EACCES)})"
            assert files.status()['unread'] == 1
        finally:
            closed.chmod(0o700)
        assert files.locate(OTHER).status == F.FOUND            # the rights given: found at the next request

    @not_root
    def test_a_directory_closed_after_its_listing(self, tmp_path):
        write(tmp_path / 'current' / NAME)
        files, _clock = lookup(tmp_path)
        files.refresh()
        (tmp_path / 'current').chmod(0)
        try:
            location = files.locate(NAME)
            assert location.status == F.UNSURE and f'current: {reason(errno.EACCES)}' in location.detail
        finally:
            (tmp_path / 'current').chmod(0o700)

    @not_root
    def test_an_unreadable_file(self, tmp_path):
        """The archives are written 0600: found, and said so with its place."""
        path = write(tmp_path / 'current' / 'a12' / NAME)
        path.chmod(0)
        files, _clock = lookup(tmp_path)
        location, fd = files.open(NAME)
        assert fd is None and (location.status, location.directory, location.detail) == \
            (F.DENIED, 'current/a12', reason(errno.EACCES))
        path.chmod(0o600)
        assert files.locate(NAME).status == F.FOUND


class TestSafety:
    def test_a_symbolic_link_to_a_directory_is_not_followed(self, tmp_path):
        write(tmp_path / 'outside' / NAME)
        write(tmp_path / 'root' / OTHER)
        (tmp_path / 'root' / 'link').symlink_to(tmp_path / 'outside')
        files, _clock = lookup(tmp_path / 'root')
        assert files.locate(NAME).status == F.MISSING and sorted(files._dirs) == ['']

    def test_a_symbolic_link_named_like_an_archive_is_not_followed(self, tmp_path):
        target = write(tmp_path / 'outside' / NAME)
        write(tmp_path / 'root' / OTHER)
        (tmp_path / 'root' / NAME).symlink_to(target)
        files, _clock = lookup(tmp_path / 'root')
        location, fd = files.open(NAME)
        assert fd is None and location.status == F.MISSING

    def test_a_directory_replaced_by_a_link_after_its_listing(self, tmp_path):
        """The probe goes by path; the file is then opened component by component from the
        root, no link followed."""
        write(tmp_path / 'root' / 'd' / NAME)
        write(tmp_path / 'root' / OTHER)
        files, _clock = lookup(tmp_path / 'root')
        assert files.locate(NAME).status == F.FOUND
        (tmp_path / 'root' / 'd').rename(tmp_path / 'outside')
        (tmp_path / 'root' / 'd').symlink_to(tmp_path / 'outside')
        assert (tmp_path / 'root' / 'd' / NAME).is_file()       # by path the file is still there
        location, fd = files.open(NAME)
        assert fd is None and location.status == F.MISSING and sorted(files._dirs) == ['']

    def test_not_a_regular_file(self, tmp_path):
        write(tmp_path / OTHER)
        os.mkfifo(tmp_path / NAME)                               # opening it for reading would block
        (tmp_path / LATER).mkdir()
        files, _clock = lookup(tmp_path)
        assert files.locate(NAME).status == F.MISSING and files.locate(LATER).status == F.MISSING


class TestReading:
    def fields_of_sre_cat(self, raw: dict) -> dict:
        from SRE.command import cat
        args = SimpleNamespace(data=False, tests=False, errors=False, answers=False, grades=False,
                               show_files=False, extract_files=False)
        return json.loads(json.dumps(cat._collect_fields(raw, args), default=str))

    @pytest.mark.parametrize('raw', [
        archive(),
        archive(exam_json={'labs': ['sre/dhcp.py'], 'duration': 60}, files={}),
        # the hints the student had taken, none taken in a lab that has hints, a key that is no list
        archive(hints=[{'question': 'cfc14058', 'level': 1, 'at': '2026-11-22T14:01:02',
                        'title': {'en': 'VLAN', 'fr': 'VLAN'}, 'levels': 2}, 'not an entry']),
        archive(hints=[]),
        archive(hints='broken'),
        # an archive of before the two totals, a data_json that is no JSON, no answers
        {'running_lab_name': RLN, 'eval_date': '20240101120000', 'data_json': 'not json', 'tests': {},
         'errors': [], 'answers': {}, 'grade_list': [], 'total_grade': 3, 'total_max': 5, 'mark': 12.0},
        {'running_lab_name': RLN},
        # what the evaluation would have given without any hint: both scopes, one, a letter, a total alone
        archive(total_grade_without_hints_self_eval=1.5, mark_without_hints_self_eval=15.0,
                total_grade_without_hints_exo_eval=2, mark_without_hints_exo_eval=20.0),
        archive(total_grade_without_hints_exo_eval=1.5, mark_without_hints_exo_eval=15.0),
        archive(total_grade_without_hints_self_eval=1.5, mark_without_hints_self_eval='B'),
        archive(total_grade_without_hints_exo_eval=1.5),
        archive(mark_without_hints_exo_eval=15.0),
        # what the script of the lab adjusted when the project started: a whole record, with the
        # arrays as tuples (an archive read back), nothing adjusted but a flavor, a key that is no table
        archive(adjusted_parameters={'attributes': {'hint_penalties': ('20%', '30%'), 'no_hints': False},
                                     'flavor': {'size': 'large'}, 'script': '/opt/sre/lab/course/adjust.py'}),
        archive(adjusted_parameters={'attributes': {}, 'flavor': 'big', 'script': '/opt/sre/lab/a.py'}),
        archive(adjusted_parameters='broken'),
        archive(adjusted_parameters=None),
    ], ids=['full', 'exam', 'hints', 'no hint taken', 'broken hints', 'old', 'bare', 'without hints',
            'without hints, the instructor alone', 'without hints, a letter', 'without hints, no mark',
            'a mark without hints alone', 'adjusted', 'adjusted, a flavor alone', 'adjusted, broken',
            'adjusted, null'])
    def test_the_view_is_what_sre_cat_prints(self, tmp_path, raw):
        """The sections of ``sre cat --json`` key for key (the portal cannot import the command:
        the fields are written again in archivefiles.py), the files with their size."""
        path = write(tmp_path / NAME, raw)
        fd = os.open(path, os.O_RDONLY)
        try:
            read = F.read_archive_fd(fd)
        finally:
            os.close(fd)
        assert read == raw or read['tests'] == raw['tests']         # tuple keys read back as tuples
        view = F.archive_view(read)
        json.dumps(view)                                            # what the route answers
        expected = self.fields_of_sre_cat(read)
        names = expected.pop('files')
        assert [f['name'] for f in view.pop('files')] == names
        # the text of an error with translations stays a dict for the page (sre cat prints its str())
        errors = [{'category': e['category'], 'text': str(e['text'])} for e in view.pop('errors')]
        assert errors == expected.pop('errors')
        assert view == expected
        from SRE import params
        assert ('hints' in view) is ('hints' in raw) and F.HINTS == params.archive_hints_keyword
        # the totals and marks without hints: among the grades of an archive that has the total
        told = [key for key in view['grades'] if 'without_hints' in key]
        assert told == [key for scope in ('self', 'exo') if f'total_grade_without_hints_{scope}_eval' in raw
                        for key in (f'total_grade_without_hints_{scope}_eval', f'mark_without_hints_{scope}_eval')]
        for key in told:
            assert view['grades'][key] == raw.get(key)
        # what the script of the lab adjusted: the last of the grades of an archive that has the key
        assert (F.ADJUSTED_PARAMETERS in view['grades']) is (F.ADJUSTED_PARAMETERS in raw)
        if F.ADJUSTED_PARAMETERS in raw:
            assert list(view['grades'])[-1] == F.ADJUSTED_PARAMETERS
            assert view['grades'][F.ADJUSTED_PARAMETERS] == json.loads(json.dumps(raw[F.ADJUSTED_PARAMETERS]))

    def test_the_name_of_the_adjusted_parameters_is_the_one_of_sre(self):
        from SRE import params
        assert F.ADJUSTED_PARAMETERS == params.archive_adjusted_parameters_keyword

    def test_the_names_of_the_totals_without_hints_are_those_of_sre(self):
        """The portal imports nothing from SRE: its four names are written again."""
        from SRE import params
        assert (F.TOTAL_WITHOUT_HINTS_SELF, F.MARK_WITHOUT_HINTS_SELF, F.TOTAL_WITHOUT_HINTS_EXO,
                F.MARK_WITHOUT_HINTS_EXO) == (
            params.archive_total_without_hints_self_keyword, params.archive_mark_without_hints_self_keyword,
            params.archive_total_without_hints_exo_keyword, params.archive_mark_without_hints_exo_keyword)

    def test_the_grades_of_the_view_in_the_order_of_sre_cat(self):
        view = F.archive_view(archive(total_grade_without_hints_self_eval=1.5, mark_without_hints_self_eval=15.0,
                                      total_grade_without_hints_exo_eval=2, mark_without_hints_exo_eval=20.0))
        names = list(view['grades'])
        assert names[names.index('mark_self_eval') + 1:][:3] == [
            'total_grade_without_hints_self_eval', 'mark_without_hints_self_eval', 'total_grade_exo_eval']
        assert names[names.index('mark_exo_eval') + 1:][:3] == [
            'total_grade_without_hints_exo_eval', 'mark_without_hints_exo_eval', 'maximum_mark']
        assert list(F.archive_view(archive())['grades']) == [name for name in names if 'without_hints' not in name]

    def test_tests_and_files_of_the_view(self):
        view = F.archive_view(archive())
        assert [(t['machine'], t['step'], len(t['commands'])) for t in view['tests']] == \
            [('lan', 1, 1), ('pc1', 2, 1), ('r1', 1, 2)]
        assert view['tests'][2]['commands'][1] == {'command': 'systemctl is-active isc-dhcp-server', 'timeout': 10,
                                                    'code': 3, 'output': 'inactive\n'}
        assert view['errors'] == [{'category': 'ERROR', 'text': 'pc1 unreachable'},
                                  {'category': 'WARNING', 'text': {'en': 'slow', 'fr': 'lent'}},
                                  {'category': 'ERROR', 'text': 'an old entry'}]
        assert view['files'] == [{'name': 'capture.pcap', 'size': 6}, {'name': 'notes.txt', 'size': 6}]
        assert view['data'] == {'secret': 'x7', 'ips': {'r1': '10.0.1.1/24'}}

    def test_long_outputs_are_cut(self):
        tests = {('m1', 1): {('a', 1): ('x' * 30, 0), ('b', 1): ('y' * 8, 0), ('c', 1): ('z' * 30, 0),
                             ('d', 1): ('w' * 5, 0)}}
        commands = F.archive_view(archive(tests=tests), max_output=10, max_outputs=25)['tests'][0]['commands']
        assert [(c['output'], c.get('truncated', False), c.get('length')) for c in commands] == \
            [('x' * 10, True, 30), ('y' * 8, False, None), ('z' * 7, True, 30), ('', True, 5)]

    def test_what_is_no_archive(self):
        for raw in ({'tests': 'x', 'errors': 3, 'answers': [1], 'files': 'x', 'grade_list': ['x']}, {}):
            view = F.archive_view(raw)
            assert view['tests'] == [] and view['errors'] == [] and view['answers'] == {} and view['files'] == []
            assert view['grades']['grade_list'] == [] and json.dumps(view)
        assert F._plain({('a', 1): b'\xff\x00', 2: {1, }}) == {"('a', 1)": '�\x00', '2': [1]}

    def test_saved_files(self):
        raw = archive(files={'capture.pcap': b'\x00\xff', 'text': 'as a string'})
        assert F.saved_file(raw, 'capture.pcap') == b'\x00\xff' and F.saved_file(raw, 'text') == b'as a string'
        assert F.saved_file(raw, 'other') is None and F.saved_file({'files': 3}, 'x') is None

    def test_attachment_header(self):
        assert F.attachment(NAME) == (f'attachment; filename="{NAME}"; filename*=UTF-8\'\''
                                      f'{NAME.replace("@", "%40")}')
        assert F.attachment('é "x"\r\n.txt') == "attachment; filename=\"___x___.txt\"; " \
                                               "filename*=UTF-8''%C3%A9%20%22x%22%0D%0A.txt"
        assert F.attachment('') == "attachment; filename=\"file\"; filename*=UTF-8''"

    def read(self, path: Path, **limits):
        fd = os.open(path, os.O_RDONLY)
        try:
            return F.read_archive_fd(fd, **limits)
        finally:
            os.close(fd)

    def test_a_zstd_bomb(self, tmp_path):
        path = tmp_path / NAME
        path.write_bytes(zstandard.ZstdCompressor().compress(b'\0' * (4 << 20)))
        assert path.stat().st_size < 1000
        with pytest.raises(F.ArchiveTooBig, match='once decompressed'):
            self.read(path, max_size=1 << 20)

    def test_garbage(self, tmp_path):
        path = tmp_path / NAME
        path.write_bytes(b'not zstd at all')
        with pytest.raises(Exception) as raised:
            self.read(path)
        assert not isinstance(raised.value, F.ArchiveTooBig)
        path.write_bytes(zstandard.ZstdCompressor().compress(msgpack.packb([1, 2, 3])))
        with pytest.raises(ValueError, match='not an archive'):
            self.read(path)

    # -- an archive in a pack ----------------------------------------------------------------

    def pack_of(self, tmp_path, members=None, **manifest) -> Path:
        """A pack of two archives of RLN made by hand: the *members* of its tar after the
        manifest (by default the two archives), the *manifest* keys changed."""
        data = {name: msgpack.packb(archive(eval_date=name[:14]), use_bin_type=True) for name in (NAME, LATER)}
        doc = {'format': 'sre-archives-pack', 'version': 1, 'running_lab_name': RLN,
               'archives': [{'name': name, 'size': len(content), 'sha256': hashlib.sha256(content).hexdigest(),
                             'mtime': 1_700_000_000.5} for name, content in data.items()]}
        doc.update(manifest)
        if members is None:
            members = [(name[:-4] + '.msgpack', content) for name, content in data.items()]
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode='w', format=tarfile.PAX_FORMAT) as tar:
            for member in [('MANIFEST.json', json.dumps(doc).encode()), *members]:
                if isinstance(member, tarfile.TarInfo):
                    tar.addfile(member)
                    continue
                name, content = member
                info = tarfile.TarInfo(name)
                info.size = len(content)
                tar.addfile(info, io.BytesIO(content))
        path = tmp_path / F.pack_name(RLN)
        path.write_bytes(zstandard.ZstdCompressor(level=3).compress(out.getvalue()))
        self.data = data
        return path

    def member(self, path: Path, name: str = NAME, **limits):
        fd = os.open(path, os.O_RDONLY)
        try:
            return F.read_pack_member_fd(fd, name, **limits)
        finally:
            os.close(fd)

    def entry(self, path: Path, name: str = NAME):
        fd = os.open(path, os.O_RDONLY)
        try:
            return F.pack_entry_fd(fd, name)
        finally:
            os.close(fd)

    def test_an_archive_of_a_pack(self, tmp_path):
        path = self.pack_of(tmp_path)
        for name in (NAME, LATER):
            assert self.member(path, name) == self.data[name]
            assert self.entry(path, name) == (len(self.data[name]), hashlib.sha256(self.data[name]).hexdigest(),
                                              1_700_000_000.5)
            assert F.decode_archive(self.member(path, name))['eval_date'] == name[:14]
        assert self.entry(path, GONE) is None
        with pytest.raises(ValueError, match='does not list this archive'):
            self.member(path, GONE)

    def test_a_pack_written_by_sre(self, tmp_path):
        """The two readers of a pack, the one of SRE and this one, give the same bytes, and the
        archive file made of them is what an evaluation writes."""
        from SRE import archive_pack, archive_summary
        files = [write(tmp_path / name, archive(eval_date=name[:14])) for name in (NAME, LATER)]
        originals = {file.name: zstandard.ZstdDecompressor().decompress(file.read_bytes(), max_output_size=1 << 20)
                     for file in files}
        (pack,) = pack_archives(tmp_path, level=params_level())
        for name, content in originals.items():
            assert self.member(Path(pack), name) == content == archive_pack.member(pack, name)
            again = tmp_path / 'again' / name
            again.parent.mkdir(exist_ok=True)
            again.write_bytes(F.archive_file_bytes(self.member(Path(pack), name)))
            assert archive_summary.read_archive(str(again)) == archive_summary.read_archive(str(tmp_path / name))
            assert again.read_bytes() == archive_pack.compress_archive(content)

    def test_a_pack_made_in_the_directory_of_its_project(self, tmp_path):
        """Its manifest says so with one more key (what ``sre-archives --unpack`` goes by to make
        the directory again), which this reader has no use for: the same answers as for the pack
        without it, made by hand or by the tool."""
        from SRE import archive_pack, params
        plain = self.pack_of(tmp_path)
        expected = {name: (self.member(plain, name), self.entry(plain, name)) for name in (NAME, LATER)}
        marked = self.pack_of(tmp_path, **{params.archive_pack_project_directory_key: True})
        assert {name: (self.member(marked, name), self.entry(marked, name)) for name in (NAME, LATER)} == expected
        assert self.entry(marked, GONE) is None

        files = [write(tmp_path / 'p' / RLN / name, archive(eval_date=name[:14])) for name in (NAME, LATER)]
        originals = {file.name: zstandard.ZstdDecompressor().decompress(file.read_bytes(), max_output_size=1 << 20)
                     for file in files}
        assert run_packing_tool(tmp_path / 'p') == 0
        pack = tmp_path / 'p' / RLN / F.pack_name(RLN)
        with open(pack, 'rb') as f:
            assert archive_pack.in_project_directory(f)
        for name, content in originals.items():
            assert self.member(pack, name) == content == archive_pack.member(str(pack), name)
            assert self.entry(pack, name)[:2] == (len(content), hashlib.sha256(content).hexdigest())

    @pytest.mark.parametrize('manifest, said', [
        ({'format': 'another'}, 'not the manifest of a pack'),
        ({'version': 2}, 'a format this portal does not read'),
        ({'version': True}, 'a format this portal does not read'),
        ({'running_lab_name': '20261122110000@@@sre@dns.py@@@eve'}, 'does not describe its archives'),
        ({'running_lab_name': 5}, 'without project or archives'),
        ({'archives': {}}, 'without project or archives'),
        ({'archives': [{'name': NAME, 'size': -1, 'sha256': '', 'mtime': 0}]}, 'does not describe its archives'),
        ({'archives': [{'name': NAME, 'size': 1, 'sha256': '', 'mtime': float('nan')}]}, 'does not describe its archives'),
        ({'archives': [{'name': '../' + NAME, 'size': 1, 'sha256': '', 'mtime': 0}]}, 'does not describe its archives'),
        ({'archives': [{'name': NAME, 'size': 1, 'sha256': '', 'mtime': 0}] * 2}, 'does not describe its archives'),
        ({'archives': ['x']}, 'does not describe its archives'),
    ])
    def test_a_manifest_that_is_none(self, tmp_path, manifest, said):
        path = self.pack_of(tmp_path, **manifest)
        for read in (self.member, self.entry):
            with pytest.raises(ValueError, match=said):
                read(path)

    def test_a_pack_that_does_not_hold_what_its_manifest_tells(self, tmp_path):
        self.pack_of(tmp_path)
        member = NAME[:-4] + '.msgpack'
        content = self.data[NAME]
        other = bytes([content[0] ^ 1]) + content[1:]
        for members in ([], [(member, other)], [(member, content[:-1])], [(member + 'x', content)],
                        [('sub/' + member, content)]):
            path = self.pack_of(tmp_path, members)
            assert self.entry(path) is not None                    # listed: the beginning alone is read
            with pytest.raises(ValueError, match='does not hold this archive as its manifest tells'):
                self.member(path)

    def test_only_a_regular_member_is_an_archive(self, tmp_path):
        """A directory or a link named as the archive, before it: passed."""
        self.pack_of(tmp_path)
        member = NAME[:-4] + '.msgpack'
        directory, link = tarfile.TarInfo(member), tarfile.TarInfo(member)
        directory.type = tarfile.DIRTYPE
        link.type, link.linkname = tarfile.SYMTYPE, '/etc/passwd'
        path = self.pack_of(tmp_path, [directory, link, (member, self.data[NAME])])
        assert self.member(path) == self.data[NAME]
        with pytest.raises(ValueError, match='does not hold this archive as its manifest tells'):
            self.member(self.pack_of(tmp_path, [directory, link]))

    def test_a_member_of_another_size_than_its_manifest_tells_is_not_read(self, tmp_path, monkeypatch):
        """Its header tells its size: no more than the size of the archive asked is in memory."""
        self.pack_of(tmp_path)
        content = self.data[NAME]
        listed = [{'name': NAME, 'size': len(content), 'sha256': hashlib.sha256(content).hexdigest(), 'mtime': 0},
                  {'name': LATER, 'size': 20_000_000, 'sha256': '', 'mtime': 0}]    # the manifest accounts for that many bytes
        path = self.pack_of(tmp_path, [(NAME[:-4] + '.msgpack', b'\0' * 10_000_000)], archives=listed)
        read, original = [], F._Bounded.read

        def counted(bounded, size=-1):
            data = original(bounded, size)
            read.append(len(data))
            return data
        monkeypatch.setattr(F._Bounded, 'read', counted)
        with pytest.raises(ValueError, match='does not hold this archive as its manifest tells'):
            self.member(path)
        assert 0 < sum(read) < 1_000_000

    def test_what_is_no_pack(self, tmp_path):
        path = tmp_path / F.pack_name(RLN)
        whole = self.pack_of(tmp_path).read_bytes()
        for content in (b'', b'not zstd at all', zstandard.ZstdCompressor().compress(b'no tar' * 400), whole[:20]):
            path.write_bytes(content)
            for read in (self.member, self.entry):
                with pytest.raises(ValueError, match='no pack of archives, or a damaged one'):
                    read(path)
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode='w') as tar:
            info = tarfile.TarInfo(NAME[:-4] + '.msgpack')
            info.size = 3
            tar.addfile(info, io.BytesIO(b'abc'))
        path.write_bytes(zstandard.ZstdCompressor().compress(out.getvalue()))
        with pytest.raises(ValueError, match='does not begin with a manifest'):
            self.member(path)

    def test_the_bounds_of_a_pack(self, tmp_path, monkeypatch):
        """A root-free portal still reads a directory another account writes in."""
        path = self.pack_of(tmp_path)
        size = len(self.data[NAME])
        with pytest.raises(F.ArchiveTooBig, match='once decompressed'):
            self.member(path, max_size=size - 1)
        assert self.member(path, max_size=size) == self.data[NAME]
        # a member the manifest does not list, however big, is not read through
        bomb = self.pack_of(tmp_path, [('filler', b'\0' * (8 << 20)), (NAME[:-4] + '.msgpack', self.data[NAME])])
        assert bomb.stat().st_size < 4096
        with pytest.raises(ValueError, match='more than its manifest tells'):
            self.member(bomb)
        assert self.entry(bomb) is not None
        # the archives of a pack, in all
        path = self.pack_of(tmp_path)
        monkeypatch.setattr(F, 'MAX_PACK_SIZE', 2 * size - 1)
        with pytest.raises(F.ArchiveTooBig, match='a pack of more than'):
            self.member(path)
        monkeypatch.setattr(F, 'MAX_PACK_SIZE', 100)
        monkeypatch.setattr(F, 'PACK_MANIFEST_MAX', 100)
        with pytest.raises(F.ArchiveTooBig, match='a pack bigger than'):
            self.entry(path)                                        # the file itself is too big to be one
        monkeypatch.setattr(F, 'MAX_PACK_SIZE', 256 << 20)
        with pytest.raises(F.ArchiveTooBig, match='manifest is too big'):
            self.entry(path)

    def test_the_two_libraries_are_asked_for_by_name(self, monkeypatch):
        """A portal host installed without them (the package only suggests them): a configuration
        error at the start, as for the database driver."""
        monkeypatch.setitem(sys.modules, 'zstandard', None)
        with pytest.raises(ConfigError, match='python3-zstandard and python3-msgpack'):
            F.import_codecs()
        with pytest.raises(ConfigError, match='archives.directory'):
            ArchiveFileStore('/srv/archives')

    def test_the_module_imports_nothing_of_sre(self, tmp_path):
        """The portal installs alone (sysreseval-web): neither SRE nor, before a directory is
        configured, the two libraries."""
        script = tmp_path / 'probe.py'
        script.write_text(
            "import sys\n"
            f"sys.path.insert(0, {str(Path(F.__file__).parents[2])!r})\n"
            "import sreweb.portal.archivefiles\n"
            "print(sorted(m for m in sys.modules if m.split('.')[0] in ('SRE', 'zstandard', 'msgpack')))\n")
        done = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, timeout=60)
        assert (done.returncode, done.stdout.strip()) == (0, '[]'), done.stderr


class Blocked:
    """Archive files whose directory does not answer until ``release`` is set (a hung mount)."""

    def __init__(self):
        self.release = threading.Event()
        self.calls = 0

    def open(self, name):
        self.calls += 1
        self.release.wait(10)
        return Location(F.MISSING, name), None

    def cancel(self):
        self.release.set()


class TestStore:
    def test_view_raw_and_saved(self, tmp_path):
        path = write(tmp_path / 'current' / 'a12' / NAME)

        async def go():
            store = ArchiveFileStore(str(tmp_path))
            view = await store.view(NAME, RLN)
            assert (view['archive'], view['directory'], view['size'], view['mismatch']) == \
                (NAME, 'current/a12', path.stat().st_size, False)
            assert view['mtime'] == pytest.approx(path.stat().st_mtime) and view['answers']['login'] == 'bob'
            assert set(view) == {'data', 'tests', 'errors', 'answers', 'grades', 'files',
                                 'archive', 'directory', 'size', 'mtime', 'mismatch'}
            assert (await store.view(NAME))['mismatch'] is False              # no row to compare with
            assert (await store.view(NAME, 'another@@@lab@@@eve'))['mismatch'] is True
            assert await store.raw(NAME) == path.read_bytes()
            assert await store.saved(NAME, 'capture.pcap') == b'\xd4\xc3\xb2\xa1\x00\xff'
            with pytest.raises(ArchiveFileError) as refused:
                await store.saved(NAME, 'nothing')
            assert (refused.value.status, refused.value.message) == (404, "no such file in the archive")
            # moved while the portal runs: found again by its name
            path.rename(tmp_path / NAME)
            assert (await store.view(NAME))['directory'] == ''
        asyncio.run(go())

    def test_view_raw_and_saved_of_a_packed_archive(self, tmp_path):
        """As when it was a file; the file sent is an archive of its own, the one of that evaluation."""
        from SRE import archive_summary
        root = tmp_path / 'root'
        files = [write(root / 'current' / 'a12' / name, archive(eval_date=name[:14])) for name in (NAME, LATER)]
        for file in files:
            os.utime(file, (1_700_000_000, 1_700_000_000))
        contents = {file.name: zstandard.ZstdDecompressor().decompress(file.read_bytes(), max_output_size=1 << 20)
                    for file in files}

        async def answers(store) -> dict:
            found = {}
            for name in (NAME, LATER):
                view = await store.view(NAME if name == NAME else LATER, RLN)
                found[name] = ({k: v for k, v in view.items() if k not in ('directory', 'size')},
                               zstandard.ZstdDecompressor().decompress(await store.raw(name), max_output_size=1 << 20),
                               await store.saved(name, 'capture.pcap'))
            return found

        async def go():
            store = ArchiveFileStore(str(root))
            before = await answers(store)
            assert before[NAME][0]['grades']['eval_date'] == NAME[:14] != before[LATER][0]['grades']['eval_date']
            (pack,) = pack_archives(root / 'current' / 'a12')
            assert not files[0].exists()
            assert await answers(store) == before
            view = await store.view(LATER, RLN)
            assert (view['directory'], view['size'], view['mtime'], view['mismatch']) == \
                (f'current/a12/{os.path.basename(pack)}', os.path.getsize(pack), 1_700_000_000, False)
            assert (await store.view(NAME, 'another@@@lab@@@eve'))['mismatch'] is True
            # what is sent is a file sre reads
            sent = tmp_path / 'sent' / NAME
            sent.parent.mkdir()
            sent.write_bytes(await store.raw(NAME))
            assert archive_summary.read_archive(str(sent))['eval_date'] == NAME[:14]
            assert before[NAME][1] == contents[NAME]
            with pytest.raises(ArchiveFileError) as refused:
                await store.saved(NAME, 'nothing')
            assert (refused.value.status, refused.value.message) == (404, "no such file in the archive")
            with pytest.raises(ArchiveFileError) as refused:
                await store.view(f'20261122120000_{RLN}.zst')       # of that project, in no pack
            assert refused.value.status == 404
            # the pack moved while the portal runs: found again
            os.rename(pack, root / os.path.basename(pack))
            assert (await store.view(NAME))['directory'] == os.path.basename(pack)
        asyncio.run(go())

    def test_a_packed_archive_that_cannot_be_read(self, tmp_path, caplog):
        noise = random.Random(7).randbytes(300_000)                 # more than one block of the compressor
        for name in (NAME, LATER):
            write(tmp_path / 'a12' / name, archive(files={'capture.pcap': noise}))
        (pack,) = pack_archives(tmp_path / 'a12')
        whole = Path(pack).read_bytes()
        Path(pack).write_bytes(whole[:len(whole) // 2])             # its manifest is whole, the archives are not

        async def status_of(call):
            with pytest.raises(ArchiveFileError) as refused:
                await call
            return refused.value.status, refused.value.message

        async def go():
            store = ArchiveFileStore(str(tmp_path))
            with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                assert await status_of(store.view(NAME)) == (422, "the archive file cannot be decoded")
                assert await status_of(store.saved(NAME, 'capture.pcap')) == (422, "the archive file cannot be decoded")
                status, _message = await status_of(store.raw(NAME))
                assert status == 422
            assert any(f'a12/{os.path.basename(pack)}' in record.getMessage() for record in caplog.records)
        asyncio.run(go())

    def test_what_cannot_be_read(self, tmp_path):
        write(tmp_path / OTHER)
        (tmp_path / NAME).write_bytes(b'garbage')
        bomb = tmp_path / LATER
        bomb.write_bytes(zstandard.ZstdCompressor().compress(b'\0' * (F.MAX_ARCHIVE_SIZE + 1)))

        async def status_of(call):
            with pytest.raises(ArchiveFileError) as refused:
                await call
            return refused.value.status, refused.value.message

        async def go():
            store = ArchiveFileStore(str(tmp_path))
            assert await status_of(store.view(GONE)) == (404, "the archive file is not in the archives directory")
            assert await status_of(store.raw(GONE)) == (404, "the archive file is not in the archives directory")
            assert await status_of(store.view('../x.zst')) == (404, "../x.zst: not the name of an archive")
            assert await status_of(store.view(NAME)) == (422, "the archive file cannot be decoded")
            assert await status_of(store.saved(NAME, 'x')) == (422, "the archive file cannot be decoded")
            status, message = await status_of(store.view(LATER))
            assert status == 413 and 'once decompressed' in message
            assert await store.raw(NAME) == b'garbage'               # the file itself, whatever it holds
        asyncio.run(go())

    @pytest.mark.parametrize('location, status, fragment, retry', [
        (Location(F.MISSING, NAME), 404, "not in the archives directory", None),
        (Location(F.PENDING, NAME, checked_age=12.4, retry_after=37.2), 503,
         "not found so far: the archives directory, read 12 s ago, is read again in 38 s", 38),
        (Location(F.DENIED, NAME, 'current/a12', detail='Permission denied'), 409,
         f"cannot read current/a12/{NAME}: Permission denied", None),
        (Location(F.DENIED, NAME, '', detail='Permission denied'), 409, f"cannot read {NAME}: Permission denied", None),
        (Location(F.UNSURE, NAME, detail='2 directories cannot be read (e.g. a: Permission denied)'), 409,
         "was not found, and 2 directories cannot be read", None),
        (Location(F.BUSY, NAME), 503, "is being read", F.RETRY_AFTER),
        (Location(F.UNAVAILABLE, NAME, detail='/srv/a: No such file or directory'), 503,
         "cannot be read: /srv/a: No such file or directory", F.RETRY_AFTER),
    ])
    def test_refusals(self, location, status, fragment, retry):
        error = ArchiveFileStore._refusal(location)
        assert (error.status, error.retry_after) == (status, retry) and fragment in error.message

    def test_a_mount_that_hangs_keeps_its_slots_and_nothing_else(self, tmp_path):
        """A request gives up after ``timeout``; its thread keeps its slot until the directory
        answers, so the next requests are refused at once instead of piling threads up."""
        blocked = Blocked()

        async def go():
            store = ArchiveFileStore(str(tmp_path), files=blocked, slots=2, wait=0.05, timeout=0.05)
            for _ in range(2):
                with pytest.raises(ArchiveFileError) as refused:
                    await store.view(NAME)
                assert (refused.value.status, refused.value.retry_after) == (503, F.RETRY_AFTER)
                assert "does not answer" in refused.value.message
            with pytest.raises(ArchiveFileError) as refused:
                await store.view(NAME)
            assert refused.value.status == 503 and "other archive files are being read" in refused.value.message
            assert blocked.calls == 2                               # the third request started no thread
            blocked.release.set()                                   # the mount answers again
            for _ in range(100):
                if not store._slots.locked():
                    break
                await asyncio.sleep(0.01)
            with pytest.raises(ArchiveFileError) as refused:
                await store.view(NAME)
            assert refused.value.status == 404 and blocked.calls == 3
            await store.stop()
        asyncio.run(go())

    def test_the_tree_is_read_at_the_start(self, tmp_path, caplog):
        write(tmp_path / 'current' / NAME)

        async def go(root):
            store = ArchiveFileStore(str(root))
            assert store.describe() == f"{root} (looked up by name at any depth)"
            store.start()
            for _ in range(200):
                if store.files.status()['read']:
                    break
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.05)       # the line of the log
            return store.files.status()
        with caplog.at_level('INFO', logger='sreweb.portal'):
            status = asyncio.run(go(tmp_path))
            assert (status['directories'], status['files'], status['error']) == (2, 1, '')
            assert any('1 archive(s) in 2 directories' in r.getMessage() for r in caplog.records)
            status = asyncio.run(go(tmp_path / 'missing'))
            assert status['error'] == f"{tmp_path / 'missing'}: {reason(errno.ENOENT)}"
            assert any(r.levelname == 'WARNING' and 'looked for again at each request' in r.getMessage()
                       for r in caplog.records)
