"""The program that keeps the memory of the guest of the kathara-kvm engine
(scripts/etc/kvm-guest/sre-kvm-memory): the limit of the machines of the labs and the file cache
given back to the host.  It runs in the virtual machine; its rules are tested here on a tree of
files like the ones the kernel of the guest shows."""
import importlib.machinery
import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GUEST = ROOT / 'scripts' / 'etc' / 'kvm-guest'
PROGRAM = GUEST / 'sre-kvm-memory'
MIB = 1 << 20


def load():
    loader = importlib.machinery.SourceFileLoader('sre_kvm_memory', str(PROGRAM))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    import sys
    dont_write = sys.dont_write_bytecode
    sys.dont_write_bytecode = True      # no __pycache__ beside the files put in the image
    try:
        loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = dont_write
    return module


memory = load()


class Tree:
    """/proc and the cgroup tree of a guest: `meminfo` in MiB, the slice of the machines of the
    labs once `labs()` has been called."""

    def __init__(self, directory):
        self.proc = directory / 'proc'
        self.cgroup = directory / 'cgroup'
        self.slice = self.cgroup / memory.SLICE
        self.proc.mkdir()
        self.cgroup.mkdir()
        (self.cgroup / 'memory.reclaim').write_text('')
        self.said = []
        self.now = 1000.0
        self.meminfo()

    def meminfo(self, total=3920, available=3375, active=200, inactive=100):
        (self.proc / 'meminfo').write_text(
            f"MemTotal:       {total * 1024} kB\nMemFree:        {available * 1024 // 2} kB\n"
            f"MemAvailable:   {available * 1024} kB\nCached:         {(active + inactive) * 1024} kB\n"
            f"Active(file):   {active * 1024} kB\nInactive(file): {inactive * 1024} kB\nHugePages_Total:       0\n")

    def labs(self, current=0, cache=0, limit='max', killed=0):
        self.slice.mkdir(exist_ok=True)
        (self.slice / 'memory.current').write_text(f"{current * MIB}\n")
        (self.slice / 'memory.stat').write_text(
            f"anon {(current - cache) * MIB}\nfile {cache * MIB}\nkernel 0\nshmem 0\n"
            f"inactive_file {cache * MIB // 2}\nactive_file {cache * MIB - cache * MIB // 2}\n")
        (self.slice / 'memory.max').write_text(f"{limit if limit == 'max' else limit * MIB}\n")
        (self.slice / 'memory.events').write_text(f"low 0\nhigh 0\nmax 12\noom 3\noom_kill {killed}\noom_group_kill 0\n")

    def limit(self):
        text = (self.slice / 'memory.max').read_text().strip()
        return text if text == 'max' else int(text) // MIB

    def guest(self, spare=256, cache=512):
        return memory.Guest(spare, cache, proc=str(self.proc), cgroup=str(self.cgroup), say=self.said.append,
                            clock=lambda: self.now)


@pytest.fixture
def tree(tmp_path):
    return Tree(tmp_path)


class TestFigures:
    def test_the_files_of_the_kernel(self):
        assert memory.figures("MemTotal:        4014820 kB\nActive(file):     214144 kB\nHugePages_Total:       0\n", 1024) \
            == {'MemTotal': 3920, 'Active(file)': 209, 'HugePages_Total': 0}
        assert memory.figures(f"anon {3 * MIB}\ninactive_file {MIB // 2}\n", MIB) == {'anon': 3, 'inactive_file': 0}
        assert memory.figures("low 0\nmax 708195\noom_kill 18\n") == {'low': 0, 'max': 708195, 'oom_kill': 18}

    def test_what_is_no_figure_is_left_out(self):
        assert memory.figures("\nname\nfull avg10=0.00 avg60=0.00\nsome text here\n") == {}


class TestTheLimit:
    """The memory of the guest less the spare and less what is in use outside the machines of
    the labs and cannot be given back: the figures are those of a workstation (a guest of
    4096 MiB, `quic.py` projects of 8 containers)."""

    def test_a_guest_without_machine(self):
        # 545 MiB not available, none of it in the slice
        assert memory.labs_limit(3920, 3375, 0, 0, 256) == 3920 - 256 - 545

    def test_what_docker_keeps_outside_grows_with_the_machines(self):
        """64 containers: 1131 MiB outside their group against 545 with none (the helper process
        of each), so the limit falls by as much."""
        assert memory.labs_limit(3920, 1330, 1786, 327, 256) == 3920 - 256 - 1131
        assert memory.labs_limit(3920, 3105, 225, 40, 256) == 3920 - 256 - 630     # 8 containers

    def test_the_cache_of_the_machines_is_theirs_to_give_back(self):
        """What is not available in the guest is counted without the file cache of the machines,
        which the kernel takes back when they reach the limit."""
        assert memory.labs_limit(4000, 1000, 2000, 500, 0) == 4000 - (3000 - 1500)
        assert memory.labs_limit(4000, 1000, 2000, 0, 0) == 4000 - (3000 - 2000)

    def test_never_under_the_least(self):
        assert memory.labs_limit(3920, 200, 300, 0, 256) == memory.LEAST == 256
        assert memory.labs_limit(1024, 100, 0, 0, 900) == memory.LEAST

    def test_figures_that_do_not_agree(self):
        """A reading between two others: more in the slice than is missing in the guest."""
        assert memory.labs_limit(3920, 3800, 500, 0, 256) == 3920 - 256

    def test_set_on_the_slice(self, tree):
        tree.meminfo(available=1330)
        tree.labs(current=1786, cache=327)
        assert tree.guest().limit() == 2533 and tree.limit() == 2533

    def test_left_alone_when_close(self, tree):
        tree.meminfo(available=1330)
        tree.labs(current=1786, cache=327, limit=2533 + memory.STEP - 1)
        assert tree.guest().limit() == 2533 and tree.limit() == 2533 + memory.STEP - 1
        tree.labs(current=1786, cache=327, limit=2533 - memory.STEP)
        assert tree.guest().limit() == 2533 and tree.limit() == 2533

    def test_a_slice_made_again_has_no_limit(self, tree):
        """The slice goes with its last machine: the limit in place is read each time."""
        guest = tree.guest()
        tree.labs(current=100)
        first = guest.limit()
        tree.labs(current=100)              # made again by Docker: no limit
        assert tree.limit() == 'max'
        assert guest.limit() == first and tree.limit() == first

    def test_no_machine_yet(self, tree):
        assert tree.guest().limit() is None and not tree.slice.exists()

    def test_the_rule_is_off(self, tree):
        tree.labs(current=100)
        assert tree.guest(spare=0).limit() is None and tree.limit() == 'max'


class TestProcessesKilled:
    def test_told_once_then_at_most_every_minute(self, tree):
        guest = tree.guest()
        tree.labs(current=2000, killed=4)
        guest.limit()                       # the first reading: what happened before is not news
        assert tree.said == []
        tree.labs(current=2000, killed=7, limit=tree.limit())
        guest.limit()
        assert len(tree.said) == 1 and '3 of their processes killed' in tree.said[0] and 'MiB' in tree.said[0]
        tree.labs(current=2000, killed=9, limit=tree.limit())
        tree.now += memory.SAY_EVERY - 1
        guest.limit()
        assert len(tree.said) == 1
        tree.now += 1
        guest.limit()
        assert len(tree.said) == 2 and '2 of their processes killed' in tree.said[1]

    def test_nothing_without_a_kill(self, tree):
        guest = tree.guest()
        tree.labs(current=2000, killed=4)
        for _ in range(3):
            guest.limit()
            tree.now += memory.SAY_EVERY
        assert tree.said == []

    def test_a_slice_made_again_counts_from_zero(self, tree):
        guest = tree.guest()
        tree.labs(current=2000, killed=40)
        guest.limit()
        tree.labs(current=100, killed=0)
        guest.limit()
        tree.labs(current=2000, killed=2, limit=tree.limit())
        guest.limit()
        assert len(tree.said) == 1 and '2 of their processes' in tree.said[0]


class TestTheCacheGivenBack:
    def test_what_is_above_the_cap(self):
        assert memory.trim_size(900, 512) == 388
        assert memory.trim_size(512 + memory.TRIM_LEAST, 512) == memory.TRIM_LEAST
        assert memory.trim_size(512 + memory.TRIM_LEAST - 1, 512) == 0
        assert memory.trim_size(100, 512) == 0
        assert memory.trim_size(9000, 0) == 0           # no cap: the guest keeps its cache

    def test_asked_to_the_kernel(self, tree):
        tree.meminfo(active=600, inactive=400)
        assert tree.guest().trim() == 488
        assert (tree.cgroup / 'memory.reclaim').read_text() == str(488 * MIB)

    def test_nothing_under_the_cap(self, tree):
        tree.meminfo(active=300, inactive=200)
        assert tree.guest().trim() == 0 and (tree.cgroup / 'memory.reclaim').read_text() == ''

    def test_the_rule_is_off(self, tree):
        tree.meminfo(active=3000, inactive=400)
        assert tree.guest(cache=0).trim() == 0 and (tree.cgroup / 'memory.reclaim').read_text() == ''

    def test_less_given_back_than_asked_is_no_failure(self, tree):
        """The kernel answers EAGAIN when pages in use kept it from the whole amount."""
        (tree.cgroup / 'memory.reclaim').unlink()
        (tree.cgroup / 'memory.reclaim').mkdir()        # the write fails with an OSError
        tree.meminfo(active=600, inactive=400)
        assert tree.guest().trim() == 488


class TestAWriteTheKernelKeeps:
    """A limit written under what the machines hold is in force at once, but the kernel keeps
    the writer while it takes the memory back: the program must not wait with it."""

    def test_given_up_after_its_time(self, tmp_path):
        """A named pipe nobody reads keeps its writer as the kernel does."""
        import os
        import signal
        import time
        pipe = tmp_path / 'pipe'
        os.mkfifo(pipe)
        before = time.monotonic()
        memory.write(str(pipe), '123', timeout=0.2)
        assert 0.15 < time.monotonic() - before < 2.0
        assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)      # the timer is not left running

    def test_a_write_that_ends_in_time(self, tmp_path):
        import signal
        memory.write(str(tmp_path / 'file'), '456')
        assert (tmp_path / 'file').read_text() == '456'
        assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)

    def test_a_failure_is_still_a_failure(self, tmp_path):
        import signal
        with pytest.raises(OSError):
            memory.write(str(tmp_path / 'no' / 'file'), '1')
        assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)

    def test_the_limit_is_written_that_way(self, tree, monkeypatch):
        written = []
        monkeypatch.setattr(memory, 'write', lambda path, text, timeout=None: written.append((path, text)))
        tree.meminfo(available=1330, active=600, inactive=400)
        tree.labs(current=1786, cache=327)
        guest = tree.guest()
        guest.limit()
        guest.trim()
        assert written == [(str(tree.slice / 'memory.max'), str(2533 * MIB)),
                           (str(tree.cgroup / 'memory.reclaim'), str(488 * MIB))]
        assert 0 < memory.WRITE_TIMEOUT < memory.TICK              # never a reading late

    def test_a_timer_that_fires_as_the_write_ends_stops_nothing(self, tree, monkeypatch):
        """The exception of the timer may come out of the write: the loop goes on."""
        calls = []

        class Enough(Exception):
            pass

        def limit(self):
            calls.append('limit')
            if len(calls) == 1:
                raise memory.TookTooLong
            if len(calls) == 3:
                raise Enough
        monkeypatch.setattr(memory.Guest, 'limit', limit)
        monkeypatch.setattr(memory.time, 'sleep', lambda seconds: None)
        monkeypatch.setattr(memory, 'REPORTING_ORDER_FILE', str(tree.cgroup / 'order'))
        with pytest.raises(Enough):
            memory.main(['--spare', '256'])
        assert len(calls) == 3


class TestTheProgram:
    def test_nothing_asked_ends_at_once(self, capsys):
        assert memory.main([]) == 0
        assert memory.main(['--spare', '0', '--cache', '0']) == 0
        assert 'nothing asked' in capsys.readouterr().out

    def test_one_reading_then_the_wait(self, tree, monkeypatch, capsys):
        """The loop: the limit at each reading, the cache every TRIM_EVERY readings; a file of
        the kernel that is missing is said once, and the program goes on."""
        tree.meminfo(available=1330, active=600, inactive=400)
        tree.labs(current=1786, cache=327)
        waits = []

        class Enough(Exception):
            pass

        def sleep(seconds):
            waits.append(seconds)
            if len(waits) == memory.TRIM_EVERY - 1:
                (tree.proc / 'meminfo').rename(tree.proc / 'gone')      # two readings fail
            if len(waits) == memory.TRIM_EVERY + 1:
                (tree.proc / 'gone').rename(tree.proc / 'meminfo')
            if len(waits) == 2 * memory.TRIM_EVERY:
                raise Enough
        monkeypatch.setattr(memory.time, 'sleep', sleep)
        monkeypatch.setattr(memory, 'REPORTING_ORDER_FILE', str(tree.cgroup / 'order'))
        real = memory.Guest
        monkeypatch.setattr(memory, 'Guest', lambda spare, cache: real(spare, cache, proc=str(tree.proc),
                                                                     cgroup=str(tree.cgroup)))
        with pytest.raises(Enough):
            memory.main(['--spare', '256', '--cache', '512'])
        assert set(waits) == {memory.TICK}
        assert tree.limit() == 2533
        assert (tree.cgroup / 'memory.reclaim').read_text() == str(488 * MIB)   # at the second round of readings
        assert (tree.cgroup / 'order').read_text() == str(memory.REPORTING_ORDER) == '0'
        out = capsys.readouterr().out
        assert out.count('FileNotFoundError') == 1
        assert 'leave 256 MiB to the guest' in out and 'above 512 MiB is given back' in out

    def test_the_free_pages_are_reported_only_with_the_cache_rule(self, tree, monkeypatch):
        class Enough(Exception):
            pass

        def sleep(seconds):
            raise Enough
        monkeypatch.setattr(memory.time, 'sleep', sleep)
        monkeypatch.setattr(memory, 'REPORTING_ORDER_FILE', str(tree.cgroup / 'order'))
        real = memory.Guest
        monkeypatch.setattr(memory, 'Guest', lambda spare, cache: real(spare, cache, proc=str(tree.proc),
                                                                     cgroup=str(tree.cgroup)))
        with pytest.raises(Enough):
            memory.main(['--spare', '256'])
        assert not (tree.cgroup / 'order').exists()


class TestTheFilesOfTheGuestAgree:
    """What the host asks reaches the program: params.py, the set-up, the configuration disk,
    the boot script, the unit."""
    BOOT = (GUEST / 'sre-kvm-boot').read_text()
    UNIT = (GUEST / 'sre-kvm-memory.service').read_text()
    SETUP = (ROOT / 'scripts' / 'kvm-setup.sh').read_text()

    def test_the_slice_docker_is_told(self):
        """One name for the parent of every container and for the slice the program limits."""
        assert f'"cgroup-parent": "{memory.SLICE}"' in self.BOOT
        assert memory.SLICE.endswith('.slice') and '-' not in memory.SLICE      # a dash would nest it in another slice

    def test_from_the_parameters_to_the_program(self):
        from SRE import params
        assert (params.kvm_spare_mb, params.kvm_cache_mb) == (256, 512)
        assert 'spare="$(param kvm_spare_mb)"; cache="$(param kvm_cache_mb)"' in self.SETUP
        # (among what the configuration disk holds: `configuration`, whose output the account of the machine writes)
        written = self.SETUP.split('\nconfiguration() {\n')[1].split('\n}\n')[0]
        assert "printf 'SRE_KVM_SPARE_MB=%s\\nSRE_KVM_CACHE_MB=%s\\n' \"$spare\" \"$cache\"\n" in written + '\n'
        assert 'configuration | as_account sh -c \'umask 077 && cat > "$1/config.env"\' sh "$staging"' in self.SETUP
        # the boot script: read from the disk (0 for a disk written before them), written for the unit
        assert 'spare="${SRE_KVM_SPARE_MB:-0}"' in self.BOOT and 'cache="${SRE_KVM_CACHE_MB:-0}"' in self.BOOT
        assert "printf 'SRE_KVM_SPARE_MB=%s\\nSRE_KVM_CACHE_MB=%s\\n' \"$spare\" \"$cache\" > /etc/sre-kvm/memory.env" in self.BOOT
        assert 'EnvironmentFile=/etc/sre-kvm/memory.env' in self.UNIT
        assert 'ConditionPathExists=/etc/sre-kvm/memory.env' in self.UNIT
        start = re.search(r'^ExecStart=(.*)$', self.UNIT, re.M).group(1)
        assert start == '/usr/bin/python3 -u /usr/local/sbin/sre-kvm-memory --spare ${SRE_KVM_SPARE_MB} --cache ${SRE_KVM_CACHE_MB}'

    def test_the_set_up_refuses_what_leaves_no_memory(self):
        assert '[ $((spare + cache)) -lt "$memory" ]' in self.SETUP

    def test_the_unit_survives_a_guest_short_of_memory(self):
        assert 'OOMScoreAdjust=-900' in self.UNIT and 'Restart=on-failure' in self.UNIT
        assert 'After=sre-kvm-boot.service' in self.UNIT

    def test_no_other_program_is_run(self):
        """It must go on when the guest cannot start a process."""
        source = PROGRAM.read_text()
        assert 'subprocess' not in source and 'os.system' not in source and 'os.popen' not in source
