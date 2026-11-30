"""`kvm_room.py`: whether the virtual machine of the kathara-kvm engine has room for one more
project.  The engine runs it in a container of the virtual machine; here its rule is tested on
a ledger and a meminfo file of the test."""
import json
import subprocess
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))

from SRE.engine import kvm_room  # noqa: E402

HOLD = 45.0
TOTAL = 3920        # a guest of 4096 MiB


def meminfo(tmp_path, available_mb, total_mb=TOTAL, name='meminfo'):
    path = tmp_path / name
    path.write_text(f"MemTotal:       {int(total_mb * 1024)} kB\nMemFree:          200000 kB\n"
                    f"MemAvailable:   {int(available_mb * 1024)} kB\nCached:  5 kB\n")
    return str(path)


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


class TestWhatIsNotTakenYet:
    def test_all_of_it_at_first_nothing_at_the_end(self):
        assert kvm_room.pending([[100.0, 300.0]], 100.0, HOLD) == 300.0
        assert kvm_room.pending([[100.0, 300.0]], 100.0 + HOLD / 3, HOLD) == pytest.approx(200.0)
        assert kvm_room.pending([[100.0, 300.0]], 100.0 + HOLD, HOLD) == 0.0
        assert kvm_room.pending([[100.0, 300.0]], 5000.0, HOLD) == 0.0

    def test_the_projects_add_up(self):
        entries = [[100.0, 300.0], [100.0 + HOLD / 2, 100.0]]
        assert kvm_room.pending(entries, 100.0 + HOLD / 2, HOLD) == pytest.approx(150.0 + 100.0)

    def test_a_note_of_the_future_counts_for_nothing(self):
        """The clock of the guest was set back: nothing is held for ever."""
        assert kvm_room.pending([[5000.0, 300.0]], 100.0, HOLD) == 0.0


class TestTheDecision:
    def test_a_project_that_holds_is_noted(self):
        ok, room, entries = kvm_room.decide([], 1000.0, 1000.0, 1000.0, 332.0, 256.0, 0.0, HOLD)
        assert (ok, room, entries) == (True, 744.0, [[1000.0, 332.0]])

    def test_a_project_that_does_not_hold_is_not(self):
        ok, room, entries = kvm_room.decide([], 1000.0, 500.0, 500.0, 332.0, 256.0, 0.0, HOLD)
        assert (ok, room, entries) == (False, 244.0, [])

    def test_exactly_the_room(self):
        assert kvm_room.decide([], 1000.0, 588.0, 588.0, 332.0, 256.0, 0.0, HOLD)[0] is True
        assert kvm_room.decide([], 1000.0, 587.9, 587.9, 332.0, 256.0, 0.0, HOLD)[0] is False

    def test_a_part_of_what_is_in_use_is_left_to_the_projects_that_run(self):
        """They hold less when nobody works in them than when they are evaluated.  The figures
        of a workstation: nine projects of an eight-machine lab in a guest of 4096 MiB (2853 MiB
        not available): the tenth is refused, where the memory alone would take it."""
        ok, room, _ = kvm_room.decide([], 1000.0, 3920.0, 1067.0, 332.0, 256.0, 0.2, HOLD)
        assert ok is False and room == pytest.approx(1067 - 256 - 0.2 * 2853)
        assert kvm_room.decide([], 1000.0, 3920.0, 1067.0, 332.0, 256.0, 0.0, HOLD)[0] is True
        # with eight of them (2572 MiB not available) the ninth holds
        ok, room, _ = kvm_room.decide([], 1000.0, 3920.0, 1348.0, 332.0, 256.0, 0.2, HOLD)
        assert ok is True and room == pytest.approx(1348 - 256 - 0.2 * 2572)

    def test_figures_that_do_not_agree_take_no_room_back(self):
        """More available than the guest has: nothing is in use, never less than nothing."""
        assert kvm_room.decide([], 1000.0, 500.0, 900.0, 10.0, 0.0, 0.5, HOLD)[1] == 900.0

    def test_the_projects_being_started_take_their_part(self):
        """Two projects noted a moment ago have taken nothing yet: the memory still looks
        available, and is theirs."""
        entries = [[999.0, 332.0], [1000.0, 332.0]]
        ok, room, kept = kvm_room.decide(entries, 1000.0, 1200.0, 1200.0, 332.0, 256.0, 0.0, HOLD)
        assert ok is False and room == pytest.approx(1200 - 256 - 332 * (1 - 1 / HOLD) - 332)
        assert kept == entries
        # half a minute later their memory shows in what is available, and counts no more here
        ok, room, kept = kvm_room.decide(entries, 1000.0 + HOLD, 600.0, 600.0, 332.0, 256.0, 0.0, HOLD)
        assert (ok, room, kept) == (True, 344.0, [[1000.0 + HOLD, 332.0]])

    def test_the_old_notes_are_dropped(self):
        entries = [[0.0, 100.0], [990.0, 100.0], [9999.0, 100.0]]
        assert kvm_room.decide(entries, 1000.0, 5000.0, 5000.0, 10.0, 0.0, 0.0, HOLD)[2] == [[990.0, 100.0],
                                                                                               [1000.0, 10.0]]


class TestOneRun:
    def test_reserve_reads_decides_and_notes(self, tmp_path):
        ledger, clock = str(tmp_path / 'ledger'), Clock()
        info = meminfo(tmp_path, 1000, total_mb=1000)
        assert kvm_room.reserve(332, 256, 0.0, HOLD, ledger=ledger, meminfo=info, clock=clock) == {
            'ok': True, 'room': 744, 'available': 1000, 'headroom': 0, 'pending': 0}
        assert json.loads(Path(ledger).read_text()) == [[1000.0, 332.0]]
        # the second one a second later: the first has taken nothing that shows yet
        clock.now += 1
        answer = kvm_room.reserve(332, 256, 0.0, HOLD, ledger=ledger, meminfo=info, clock=clock)
        assert answer == {'ok': True, 'room': 419, 'available': 1000, 'headroom': 0, 'pending': 325}
        clock.now += 1
        answer = kvm_room.reserve(332, 256, 0.0, HOLD, ledger=ledger, meminfo=info, clock=clock)
        assert answer['ok'] is False and answer['room'] == 102 and answer['pending'] == 642
        assert len(json.loads(Path(ledger).read_text())) == 2          # a refusal notes nothing

    def test_the_answer_tells_each_part(self, tmp_path):
        answer = kvm_room.reserve(332, 256, 0.2, HOLD, ledger=str(tmp_path / 'ledger'),
                                  meminfo=meminfo(tmp_path, 1067), clock=Clock())
        assert answer == {'ok': False, 'room': 240, 'available': 1067, 'headroom': 571, 'pending': 0}

    def test_the_ledger_is_private_to_the_helper(self, tmp_path):
        ledger = tmp_path / 'ledger'
        kvm_room.reserve(10, 0, 0.0, HOLD, ledger=str(ledger), meminfo=meminfo(tmp_path, 1000), clock=Clock())
        assert ledger.stat().st_mode & 0o777 == 0o600

    @pytest.mark.parametrize('content', ['', 'not json', '{"a": 1}', '[1, 2]', '[[1], ["a", 2], [true, 3], [1, 2, 3]]',
                                         '[[990.0, 100]]'])
    def test_a_ledger_that_cannot_be_read_notes_nothing(self, tmp_path, content):
        ledger = tmp_path / 'ledger'
        ledger.write_text(content)
        answer = kvm_room.reserve(100, 0, 0.0, HOLD, ledger=str(ledger), meminfo=meminfo(tmp_path, 1000, 1000),
                                  clock=Clock())
        kept = json.loads(ledger.read_text())
        if content == '[[990.0, 100]]':
            assert answer['pending'] == round(100 * (1 - 10 / HOLD)) and kept == [[990.0, 100.0], [1000.0, 100.0]]
        else:
            assert answer == {'ok': True, 'room': 1000, 'available': 1000, 'headroom': 0, 'pending': 0}
            assert kept == [[1000.0, 100.0]]

    @pytest.mark.parametrize('text', ["MemTotal: 5 kB\n", "MemAvailable: 5 kB\n", ""])
    def test_no_figure_of_the_memory_is_a_failure(self, tmp_path, text):
        info = tmp_path / 'meminfo'
        info.write_text(text)
        with pytest.raises(ValueError, match='MemTotal and MemAvailable'):
            kvm_room.reserve(10, 0, 0.0, HOLD, ledger=str(tmp_path / 'ledger'), meminfo=str(info))

    def test_two_at_the_same_moment_cannot_both_take_the_last_room(self, tmp_path):
        """Room for one: of many asked together, one is given it."""
        ledger, info, clock = str(tmp_path / 'ledger'), meminfo(tmp_path, 700, 700), Clock()
        answers = []

        def ask():
            answers.append(kvm_room.reserve(332, 256, 0.0, HOLD, ledger=ledger, meminfo=info, clock=clock)['ok'])
        threads = [threading.Thread(target=ask) for _ in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert sorted(answers) == [False] * 11 + [True]
        assert json.loads(Path(ledger).read_text()) == [[1000.0, 332.0]]


class TestTheProgram:
    """As the engine runs it: its text given to ``python3 -I -c``, the standard library alone."""
    TEXT = Path(kvm_room.__file__).read_text(encoding='utf-8')

    def run(self, *arguments):
        return subprocess.run([sys.executable, '-I', '-c', self.TEXT, *arguments], capture_output=True, text=True,
                              timeout=60)

    def test_the_arguments(self):
        for arguments in ((), ('reserve',), ('reserve', '1', '2', '0.2'), ('show', '1', '2', '0.2', '3')):
            done = self.run(*arguments)
            assert done.returncode == 2 and 'usage:' in done.stderr and done.stdout == ''
        for arguments in (('reserve', 'much', '2', '0.2', '3'), ('reserve', '-1', '2', '0.2', '3'),
                          ('reserve', '1', '-2', '0.2', '3'), ('reserve', '1', '2', '0.2', '0'),
                          ('reserve', '1', '2', '1', '3'), ('reserve', '1', '2', '-0.1', '3')):
            done = self.run(*arguments)
            assert done.returncode == 1 and done.stdout == '' and 'ValueError' in done.stderr

    def test_one_line_of_json(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(kvm_room.reserve, '__kwdefaults__', {'ledger': str(tmp_path / 'ledger'),
                                                                 'meminfo': meminfo(tmp_path, 1000, 1000),
                                                                 'clock': Clock()})
        assert kvm_room.main(['reserve', '332.0', '256', '0.2', '45']) == 0
        out = capsys.readouterr().out
        assert out.count('\n') == 1
        assert json.loads(out) == {'ok': True, 'room': 744, 'available': 1000, 'headroom': 0, 'pending': 0}

    def test_nothing_but_the_standard_library(self):
        imported = {line.split()[1].split('.')[0] for line in self.TEXT.splitlines()
                    if line.startswith(('import ', 'from '))}
        assert imported == {'fcntl', 'json', 'os', 'sys', 'time'}

    @pytest.mark.skipif(not Path('/proc/meminfo').exists(), reason="the memory of a Linux host is read")
    def test_on_this_host(self, tmp_path):
        """A real run, on a ledger of its own: the figures of this machine."""
        text = self.TEXT.replace("LEDGER = '/tmp/sre-kvm-room.json'", f"LEDGER = {str(tmp_path / 'ledger')!r}")
        done = subprocess.run([sys.executable, '-I', '-c', text, 'reserve', '1', '0', '0', '45'], capture_output=True,
                              text=True, timeout=60)
        assert done.returncode == 0, done.stderr
        answer = json.loads(done.stdout)
        assert answer['ok'] is True and answer['available'] > 0 and answer['pending'] == 0
