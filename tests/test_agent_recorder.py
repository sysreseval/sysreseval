"""Tests of sreweb.agent.recorder: the recording of a terminal of an exam project, in the format
``asciinema play`` reads, in the records directory of the project; its bounded rate; what the
``sre`` account may plant at the names the agent (root) writes."""
import contextlib
import errno
import json
import logging
import os
import re
import stat

import pytest

pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it")

from SRE import params  # noqa: E402
from sreweb.agent import recorder as REC  # noqa: E402
from sreweb.agent.projectfiles import ProjectFiles  # noqa: E402

RLN = '20260910100500@@@sre@dhcp.py@@@alice'


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def project(tmp_path):
    """The private directory of a project, under a directory of its own."""
    private = tmp_path / 'pub' / 'projects' / RLN / params.private_dir_name
    private.mkdir(parents=True, mode=0o700)
    return private


@pytest.fixture
def warnings():
    records = []
    handler = logging.Handler()
    handler.emit = lambda record: records.append(record.getMessage())
    logger = logging.getLogger('sreweb.agent')
    logger.addHandler(handler)
    yield records
    logger.removeHandler(handler)


def recorder(private, device='m1', *, login='alice', clock=None, **kw):
    files = ProjectFiles(str(private.parent.parent), RLN)
    return REC.SessionRecorder(files, device, login=login, project_owner='alice', cols=100, rows=30,
                               clock=clock or Clock(), **kw)


def read(private, name):
    """The header and the events of a recording; every line of the file is whole."""
    content = (private / params.records_dir_name / name).read_text(encoding='utf-8')
    assert content.endswith('\n')
    header, *events = [json.loads(line) for line in content.splitlines()]
    return header, events


def shown(events) -> str:
    return ''.join(text for _, kind, text in events if kind == 'o')


class TestFormat:
    def test_header_and_events(self, project):
        clock = Clock()
        r = recorder(project, clock=clock)
        r.marker('alice joined')
        clock.now += 1.5
        r.output(b'root@m1:~# \x1b[0m')
        r.resize(80, 24)
        clock.now += 0.25
        r.output('é\r\n'.encode())
        r.close()
        assert not r.active
        assert re.fullmatch(r'm1_\d{14}\.cast', r.name)
        header, events = read(project, r.name)
        assert header['version'] == 2 and (header['width'], header['height']) == (100, 30)
        assert header['idle_time_limit'] == params.recorder_idle_time_limit and header['title'] == 'm1 (alice)'
        assert isinstance(header['timestamp'], int)
        assert events == [[0.0, 'm', 'alice joined'], [1.5, 'o', 'root@m1:~# \x1b[0m'], [1.5, 'r', '80x24'],
                          [1.75, 'o', 'é\r\n']]

    def test_every_event_is_in_the_file_at_once(self, project):
        r = recorder(project)
        r.output(b'one')
        assert shown(read(project, r.name)[1]) == 'one'     # saved while the terminal is open
        r.output(b'two')
        assert shown(read(project, r.name)[1]) == 'onetwo'
        r.close()

    def test_a_character_cut_between_two_reads(self, project):
        r = recorder(project)
        data = '€uro'.encode()
        r.output(data[:1])
        r.output(data[1:2])
        r.output(data[2:])
        r.output(b'\xff!')
        r.close()
        events = read(project, r.name)[1]
        assert shown(events) == '€uro�!' and len(events) == 2      # no empty event

    def test_modes(self, project):
        before = os.umask(0)
        try:
            r = recorder(project)
        finally:
            os.umask(before)
        records = project / params.records_dir_name
        assert stat.S_IMODE(records.stat().st_mode) == 0o700
        assert stat.S_IMODE((records / r.name).stat().st_mode) == 0o600
        r.close()

    def test_closed_for_good(self, project):
        r = recorder(project)
        r.close()
        r.output(b'late')
        r.resize(1, 2)
        r.marker('late')
        r.close()
        assert read(project, r.name)[1] == []


class TestNames:
    def test_who_opened_the_terminal_and_names_taken(self, project, monkeypatch):
        class Now(REC.datetime):
            @classmethod
            def now(cls, tz=None):
                return cls(2026, 12, 16, 10, 30, 0)
        monkeypatch.setattr(REC, 'datetime', Now)
        made = [recorder(project), recorder(project), recorder(project, login='prof'), recorder(project, 'm2')]
        assert [r.name for r in made] == ['m1_20261216103000.cast', 'm1_20261216103000_2.cast',
                                          'm1_20261216103000_prof.cast', 'm2_20261216103000.cast']
        for r in made:
            r.close()
        assert read(project, 'm1_20261216103000_prof.cast')[0]['title'] == 'm1 (prof)'

    def test_no_name_leaves_the_directory(self, project):
        for device in ('../../answers/x', '/etc/cron.d/x', '..', 'a/b', 'a\nb'):
            r = recorder(project, device, login='../up')
            r.close()
            assert '/' not in r.name and (project / params.records_dir_name / r.name).is_file()
        assert sorted(p.name for p in project.iterdir()) == [params.records_dir_name]


class TestRate:
    def test_a_flood_is_bounded_and_the_work_after_it_recorded(self, project, monkeypatch):
        monkeypatch.setattr(REC, 'BURST', 20_000)
        clock = Clock()
        r = recorder(project, clock=clock)
        path = project / params.records_dir_name / r.name
        line = b'y\r\n' * 1000
        for _ in range(1000):                       # 3 MB in 10 s
            clock.now += 0.01
            r.output(line)
        # (the note of what was left out and the JSON around each piece are counted too)
        assert 20_000 < path.stat().st_size <= 20_000 + 10 * REC.RATE + 6 * REC.RESUME
        clock.now += 1.0                            # ^C, then the student works again
        r.output(b'root@m1:~# ')
        for c in b'id\r\n':
            clock.now += 0.1
            r.output(bytes([c]))
        r.close()
        events = read(project, r.name)[1]
        text = shown(events)
        assert text.endswith(' bytes not recorded]\r\nroot@m1:~# id\r\n')
        # what is written and what is said to be missing is what came out
        skipped = [int(n) for n in re.findall(r'\r\n\[… (\d+) bytes not recorded\]\r\n', text)]
        kept = re.sub(r'\r\n\[… \d+ bytes not recorded\]\r\n', '', text)
        assert len(kept) + sum(skipped) == 1000 * len(line) + len('root@m1:~# id\r\n')
        assert len(skipped) <= 11 * REC.RATE / REC.RESUME     # pieces that can be read, not a note per byte

    def test_a_character_cut_by_what_is_left_out(self, project, monkeypatch):
        monkeypatch.setattr(REC, 'BURST', 2000)
        for shift in range(3):                      # (the cut falls on each byte of the character)
            clock = Clock()
            r = recorder(project, clock=clock)
            r.output(b'a' * shift + '€'.encode() * 2000)
            clock.now += 1.0
            r.output(b'ok')
            r.close()
            text = shown(read(project, r.name)[1])
            assert text.endswith(' bytes not recorded]\r\nok') and '\ufffd' not in text

    def test_the_end_tells_what_was_left_out(self, project, monkeypatch):
        monkeypatch.setattr(REC, 'BURST', 2000)
        r = recorder(project)
        r.output(b'x' * 5000)
        r.resize(50, 20)                            # (nothing left to write it with: at the end)
        r.close()
        events = read(project, r.name)[1]
        assert re.search(r'\[… \d+ bytes not recorded\]\r\n$', shown(events)) and events[-1][1:] == ['r', '50x20']

    def test_sizes_are_bounded_too(self, project, monkeypatch):
        monkeypatch.setattr(REC, 'BURST', 2000)
        r = recorder(project)
        for n in range(5000):
            r.resize(100 + n, 30)
        assert (project / params.records_dir_name / r.name).stat().st_size < 2100
        r.close()
        assert read(project, r.name)[1][-1][2] == '5099x30'     # the last one is known

    def test_ordinary_work_is_whole(self, project):
        clock = Clock()
        r = recorder(project, clock=clock)
        expected = b''
        for n in range(3600):                       # an hour of a busy terminal
            clock.now += 1.0
            data = b'%04d some output of a command that a student reads\r\n' % n * 20
            expected += data
            r.output(data)
        r.close()
        assert shown(read(project, r.name)[1]).encode() == expected


class TestErrors:
    def test_a_full_disk_ends_the_recording_alone(self, project, warnings, monkeypatch):
        r = recorder(project)
        r.output(b'before')
        fd, real_write = r._fd, os.write

        def full(target, data):
            if target == fd:
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
            return real_write(target, data)
        monkeypatch.setattr(REC.os, 'write', full)
        for _ in range(3):
            r.output(b'lost')
        r.close()
        monkeypatch.undo()
        assert not r.active and shown(read(project, r.name)[1]) == 'before'
        assert len(warnings) == 1 and os.strerror(errno.ENOSPC) in warnings[0]
        with pytest.raises(OSError):
            os.fstat(fd)                            # closed

    def test_a_line_written_in_part_is_taken_back(self, project, warnings, monkeypatch):
        r = recorder(project)
        r.output(b'before')
        real_write = os.write
        monkeypatch.setattr(REC.os, 'write', lambda fd, data: real_write(fd, data[:5]))
        r.output(b'half')
        monkeypatch.undo()
        assert not r.active and len(warnings) == 1
        assert shown(read(project, r.name)[1]) == 'before'


class TestPlanted:
    """The names of the private directory are the account's: what it may put there."""

    def test_records_that_is_no_directory(self, project, tmp_path):
        elsewhere = tmp_path / 'elsewhere'
        elsewhere.mkdir()
        records = project / params.records_dir_name
        plantings = [lambda: records.symlink_to(elsewhere), lambda: records.symlink_to(tmp_path / 'missing'),
                     lambda: os.mkfifo(records), lambda: records.write_text('x')]
        for plant in plantings:
            plant()
            with pytest.raises(OSError):
                recorder(project)
            records.unlink()
        assert list(elsewhere.iterdir()) == [] and not (tmp_path / 'missing').exists()

    def test_a_private_directory_that_is_a_link(self, project, tmp_path):
        project.rename(tmp_path / 'moved')
        project.symlink_to(tmp_path / 'moved')
        with pytest.raises(OSError):
            recorder(project)
        assert list((tmp_path / 'moved').iterdir()) == []

    def test_a_link_at_the_name_of_the_file(self, project, tmp_path, monkeypatch):
        class Now(REC.datetime):
            @classmethod
            def now(cls, tz=None):
                return cls(2026, 12, 16, 10, 30, 0)
        monkeypatch.setattr(REC, 'datetime', Now)
        records = project / params.records_dir_name
        records.mkdir()
        victim = tmp_path / 'victim'
        victim.write_text('mine')
        (records / 'm1_20261216103000.cast').symlink_to(victim)
        (records / 'm1_20261216103000_2.cast').symlink_to(tmp_path / 'made')
        r = recorder(project)
        r.output(b'hello')
        r.close()
        assert r.name == 'm1_20261216103000_3.cast' and shown(read(project, r.name)[1]) == 'hello'
        assert victim.read_text() == 'mine' and not (tmp_path / 'made').exists()

    def test_no_descriptor_is_left_open(self, project):
        def descriptors():
            found = set()
            for fd in range(256):
                with contextlib.suppress(OSError):
                    os.fstat(fd)
                    found.add(fd)
            return found
        before = descriptors()
        recorder(project).close()                   # the directory made
        r = recorder(project)                       # the directory there
        assert len(descriptors() - before) == 1     # the file alone
        r.close()
        (project / params.records_dir_name).rename(project / 'old')
        (project / params.records_dir_name).write_text('x')
        with pytest.raises(OSError):
            recorder(project)
        assert descriptors() == before

    @pytest.mark.skipif(os.geteuid() != 0, reason="needs root")
    def test_given_to_the_account(self, project):
        r = recorder(project, owner=(4321, 4322))
        records = project / params.records_dir_name
        for path in records, records / r.name:
            assert (path.stat().st_uid, path.stat().st_gid) == (4321, 4322)
        r.close()
