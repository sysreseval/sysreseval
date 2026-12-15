"""The program that keeps the clock of the guest of the kathara-kvm engine at the one of its host
(scripts/etc/kvm-guest/sre-kvm-clock).  It runs in the virtual machine, whose kernel shows the
clock of the host as a device; here, clocks of the test."""
import importlib.machinery
import importlib.util
import sys
import types
from pathlib import Path

import pytest

PROGRAM = Path(__file__).resolve().parent.parent / 'scripts' / 'etc' / 'kvm-guest' / 'sre-kvm-clock'


def load():
    loader = importlib.machinery.SourceFileLoader('sre_kvm_clock', str(PROGRAM))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    dont_write = sys.dont_write_bytecode
    sys.dont_write_bytecode = True      # no __pycache__ beside the files put in the image
    try:
        loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = dont_write
    return module


clock = load()


class Guest:
    """A guest *late* seconds behind its host; each reading of the host takes the next of *took*."""

    def __init__(self, late, took=()):
        self.time = 1_797_000_000.0
        self.late = late
        self.ticks = 0.0
        self.took = list(took)
        self.set = []
        self.slewed = []
        self.said = []
        self.clock = clock.Clock(self.host, now=lambda: self.time, tick=lambda: self.ticks,
                                 step=self.step, slew=self.slewed.append, say=self.said.append)

    def host(self):
        took = self.took.pop(0) if self.took else 0.0
        self.ticks += took
        return self.time + self.late + took     # (a slow reading gives a later time)

    def step(self, seconds):
        self.set.append(seconds)
        self.late -= seconds - self.time
        self.time = seconds


class TestClock:
    @pytest.mark.parametrize('late, word', [(4560.0, 'late'), (0.59, 'late'), (-61.0, 'ahead')])
    def test_a_large_difference_is_corrected_at_once(self, late, word):
        guest = Guest(late)
        host = guest.time + late
        guest.clock.correct()
        assert guest.set == [pytest.approx(host, abs=1e-5)] and guest.slewed == []
        assert len(guest.said) == 1 and f"{abs(late):.1f} s {word}" in guest.said[0]
        guest.clock.correct()                   # right now: nothing more to do, nothing said
        assert len(guest.set) == 1 and guest.slewed == [] and len(guest.said) == 1

    @pytest.mark.parametrize('late', [0.02, -0.02])
    def test_a_small_one_little_by_little(self, late):
        """Time never goes back in the machines of the labs for a drift of some milliseconds."""
        guest = Guest(late)
        guest.clock.correct()
        assert guest.set == [] and guest.slewed == [pytest.approx(late, abs=1e-5)] and guest.said == []

    def test_a_clock_that_is_right_is_left_alone(self):
        guest = Guest(0.0002)
        guest.clock.correct()
        assert guest.set == [] and guest.slewed == []

    def test_a_reading_that_was_interrupted_does_not_count(self):
        guest = Guest(0.0, took=[0.8, 0.5, 0.00001, 0.4, 0.3])
        guest.clock.correct()
        assert guest.set == [] and guest.slewed == []


class TestDevice:
    def test_the_device_of_the_host_among_others(self, tmp_path):
        for name, label in (('ptp0', 'e1000e'), ('ptp1', 'KVM virtual PTP')):
            (tmp_path / name).mkdir()
            (tmp_path / name / 'clock_name').write_text(label + '\n')
        assert clock.host_device(str(tmp_path)) == '/dev/ptp1'
        (tmp_path / 'ptp1' / 'clock_name').unlink()
        assert clock.host_device(str(tmp_path)) is None

    def test_the_clock_of_a_descriptor(self):
        """FD_TO_CLOCKID of linux/posix-timers.h."""
        assert clock.clock_of(3) == -29 and clock.clock_of(0) == -5


class TestMain:
    @pytest.fixture
    def ran(self, monkeypatch):
        ran = types.SimpleNamespace(commands=[], corrections=0)

        def correct(self):
            ran.corrections += 1
            if ran.corrections == 3:
                raise KeyboardInterrupt
        monkeypatch.setattr(clock.Clock, 'correct', correct)
        monkeypatch.setattr(clock.subprocess, 'run', lambda argv, **kw: ran.commands.append(argv))
        monkeypatch.setattr(clock.time, 'sleep', lambda seconds: None)
        monkeypatch.setattr(clock.os, 'open', lambda path, flags: 3)
        monkeypatch.setattr(clock, 'host_device', lambda: '/dev/ptp0')
        return ran

    def test_a_host_that_does_not_give_its_clock(self, ran, monkeypatch, capsys):
        """The time servers stay the only source: they are not stopped."""
        monkeypatch.setattr(clock, 'host_device', lambda: None)
        assert clock.main([]) == 0
        assert ran.corrections == 0 and ran.commands == []
        assert 'the time servers alone' in capsys.readouterr().out

    def test_once(self, ran):
        assert clock.main(['--once']) == 0
        assert ran.corrections == 1 and ran.commands == []

    def test_again_and_again_without_the_time_servers(self, ran):
        with pytest.raises(KeyboardInterrupt):
            clock.main([])
        assert ran.corrections == 3 and ran.commands == [['systemctl', 'stop', 'systemd-timesyncd.service']]
