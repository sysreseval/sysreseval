"""lib/host_perf.py, lib/host_load.py and lib/sar_record.py: what the machines of the host performance lab are given, and what
its grader reads.  The outputs quoted here are those of a Debian 13 guest (systemd 257, sysstat 12.7.5)."""
import base64
import importlib.util
import json
import os
import re
import signal
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import host_perf as perf  # noqa: E402
import sar_record  # noqa: E402


def _bash_reads(script):
    done = subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def _file(script, path):
    """The text that the lines of uml.write_file() put in *path*."""
    return base64.b64decode(re.search(rf'echo (\S+) \| base64 -d > {re.escape(path)}\n', script)[1]).decode()


# ---------------------------------------------------------------------------
# what is given
# ---------------------------------------------------------------------------


class TestServices:
    def test_a_name_is_what_ps_shows_whole(self):
        assert perf.check_name('recommender') == 'recommender'
        for name in ('a-name-of-16-char', 'Upper', '1st', 'x y', ''):
            with pytest.raises(ValueError):
                perf.check_name(name)

    def test_the_script(self):
        plan = {'one': {'work': 'spin', 'processes': 2}, 'two': {'work': 'cache'}}
        units = {name: perf.service_unit(name, ['TasksMax=12']) for name in plan}
        script = perf.services_script(plan, units, {'two': 'cache_mb = 32\n'}, perf.load_command({'rush': ['one', 'two']}), ['two'])
        _bash_reads(script)
        assert 'TasksMax=12\n\n[Install]' in units['one'] and 'systemctl enable -q --now two\n' in script
        assert _file(script, '/etc/two.conf') == 'cache_mb = 32\n'
        # what each service does cannot be read at once by a student who opens the plan
        assert 'spin' not in _file(script, perf.SERVICE_DIR + '/plan')

    def test_nothing_is_forgotten(self):
        with pytest.raises(ValueError):
            perf.services_script({'one': {}}, {})
        with pytest.raises(ValueError):
            perf.services_script({'one': {}}, {'one': ''}, enabled=['two'])

    @pytest.fixture()
    def load(self, tmp_path):
        """The command `load` of two groups, its file in a directory and `systemctl` replaced."""
        (tmp_path / 'systemctl').write_text(f'#!/bin/sh\necho "$@" >> {tmp_path}/calls\n')
        # GNU date reads "-d @seconds"; the one of macOS does not
        (tmp_path / 'date').write_text('#!/bin/sh\n[ "$1" = -d ] && { echo 12:00:00; exit; }\nexec /bin/date "$@"\n')
        for name in ('systemctl', 'date'):
            (tmp_path / name).chmod(0o755)

        def _run(*words, start_units=False):
            text = perf.load_command({'case1': ['a', 'b'], 'case2': ['b', 'c']}, start_units).replace('/run/load', f'{tmp_path}/load')
            _bash_reads(text)
            return subprocess.run(['sh', '-c', text, 'load', *words], capture_output=True, text=True,
                                  env={**os.environ, 'PATH': f"{tmp_path}:{os.environ['PATH']}"})
        _run.directory = tmp_path
        return _run

    def test_load(self, load):
        assert 'Under load until 12:00:00' in load('case2').stdout
        until, *names = (load.directory / 'load').read_text().split()
        assert names == ['b', 'c'] and 590 <= int(until) - time.time() <= 601
        assert load('status').stdout.strip().endswith('b c')
        assert load('stop').returncode == 0 and not (load.directory / 'load').exists()
        assert load('status').stdout == 'No load.\n' and not (load.directory / 'calls').exists()

    @pytest.mark.parametrize('words', [(), ('case3',), ('case1', 'case2')])
    def test_load_says_what_it_takes(self, load, words):
        done = load(*words)
        assert done.returncode == 2 and 'case1|case2|stop|status' in done.stderr

    def test_a_case_ends_the_one_before(self, load):
        load('case2', start_units=True)
        calls = (load.directory / 'calls').read_text().splitlines()
        assert calls == ['stop a b c', 'reset-failed a b c', 'start b c']


class TestDisks:
    def test_the_script(self):
        script = perf.slow_disks_script({'attic': ('/dev/ubdb', 60), 'depot': ('/dev/ubdc', 0)}, {'attic': ('defaults,sync', 5)})
        _bash_reads(script)
        assert ('/dev/mapper/attic /srv/attic ext4 defaults,sync 0 0\n/srv/attic/swapfile none swap sw,pri=5 0 0\n'
                '/dev/mapper/depot /srv/depot ext4 defaults 0 0\n') in script
        assert 'Before=local-fs-pre.target swap.target' in _file(script, '/etc/systemd/system/disks.service')
        # mounted first, slow afterwards
        assert script.index('mount /srv/depot') < script.index('swapon -a') < script.index('--now slow-disks')

    def test_the_delays(self, tmp_path):
        """Fast when they are made, slow while the machine runs, fast again before a shutdown."""
        text = _file(perf.slow_disks_script({'attic': ('/dev/ubdb', 60), 'depot': ('/dev/ubdc', 0)}), '/usr/local/sbin/slow-disks')
        for name, body in (('dmsetup', f'echo "$@" >> {tmp_path}/calls'), ('blockdev', 'echo 2048'), ('modprobe', ':')):
            (tmp_path / name).write_text(f'#!/bin/sh\n{body}\n')
            (tmp_path / name).chmod(0o755)

        def tables(order):
            (tmp_path / 'calls').write_text('')
            subprocess.run(['sh', '-c', text, 'slow-disks', order], check=True, env={**os.environ, 'PATH': f"{tmp_path}:{os.environ['PATH']}"})
            return re.findall(r'^(?:create|load) (\w+) --table 0 2048 delay (\S+) 0 (\d+) \2 0 \3$', (tmp_path / 'calls').read_text(), re.M)
        assert tables('make') == [('attic', '/dev/ubdb', '0'), ('depot', '/dev/ubdc', '0')]
        assert tables('start') == [('attic', '/dev/ubdb', '60')] and tables('stop') == [('attic', '/dev/ubdb', '0')]

    def test_a_delay_that_would_keep_the_processor_busy(self):
        with pytest.raises(ValueError):
            perf.slow_disks_script({'attic': ('/dev/ubdb', 20)})

    def test_a_file_system(self):
        script = perf.format_script('/dev/ubdb', swap_mb=100)
        _bash_reads(script)
        assert 'mkswap' in script and 'swap' not in perf.format_script('/dev/ubdb')

    def test_the_names_of_a_disk(self):
        names = perf.disk_names('attic', '/dev/ubdb', 1)
        assert {'attic', '/srv/attic', '/dev/mapper/attic', 'ubdb', 'dm-1'} <= names and 'dm-0' not in names


# ---------------------------------------------------------------------------
# the program of the services
# ---------------------------------------------------------------------------


@pytest.fixture()
def service(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location('host_load_under_test', _REPO / 'lib' / 'host_load.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, 'NAME', 'indexer')
    monkeypatch.setattr(module, 'LOAD', str(tmp_path / 'load'))
    monkeypatch.setattr(module, 'PLAN', str(tmp_path / 'plan'))
    return module


class TestTheServiceProgram:
    def test_the_plan(self, service, tmp_path):
        (tmp_path / 'plan').write_text(perf.plan_text({'indexer': {'work': 'spin', 'processes': 3}, 'other': {'work': 'quiet'}}))
        assert service.plan() == {'work': 'spin', 'processes': 3}

    @pytest.mark.parametrize('text, loaded', [
        ('{later} crawler indexer', True), ('{later} crawler', False), ('{before} indexer', False), ('', False), ('x indexer', False)])
    def test_under_load(self, service, tmp_path, text, loaded):
        (tmp_path / 'load').write_text(text.format(later=int(time.time()) + 60, before=int(time.time()) - 1))
        assert bool(service.load_end()) == loaded

    def test_at_rest_without_a_file(self, service):
        assert service.load_end() == 0

    def test_a_setting_that_is_not_a_number(self, service, capsys):
        assert service.number('12', 3) == 12 and service.number('twelve', 3) == 3
        assert "'twelve' is not a number: 3 is used" in capsys.readouterr().out

    def test_every_work_of_the_lab_exists(self, service):
        text = (_REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'host-performance.py').read_text()
        assert set(re.findall(r'"work": "(\w+)"', text)) == set(service.WORKS)

    def test_children_end(self, service, tmp_path):
        service.in_children(3, lambda: (tmp_path / str(os.getpid())).write_text(''))
        assert len(list(tmp_path.iterdir())) == 3

    @pytest.mark.parametrize('work, spec', [
        ('spin', {'processes': 2, 'while_load': True}),
        ('read_disk', {'processes': 2, 'kb': 16, 'room_mb': 1, 'device': '{device}'})])
    def test_a_load_stopped_before_its_time(self, service, tmp_path, monkeypatch, work, spec):
        """`load stop` removes the file: the processes end then, not ten minutes later."""
        monkeypatch.setattr(os, 'O_DIRECT', 0, raising=False)
        (tmp_path / 'device').write_bytes(bytes(1 << 20))
        spec = {key: value.format(device=tmp_path / 'device') if isinstance(value, str) else value for key, value in spec.items()}
        (tmp_path / 'load').write_text(f'{int(time.time()) + 600} indexer')
        child = os.fork()
        if child == 0:
            os.setpgid(0, 0)
            getattr(service, work)(spec)
            os._exit(7)
        try:
            time.sleep(0.6)
            assert os.waitpid(child, os.WNOHANG) == (0, 0)          # at work
            (tmp_path / 'load').unlink()
            limit = time.time() + 10
            while (ended := os.waitpid(child, os.WNOHANG)) == (0, 0) and time.time() < limit:
                time.sleep(0.05)
            assert ended[0] == child and os.waitstatus_to_exitcode(ended[1]) == 7
            child = 0
        finally:
            if child:
                os.killpg(child, signal.SIGKILL)                # with the processes it started
                os.waitpid(child, 0)


# ---------------------------------------------------------------------------
# the records of the past
# ---------------------------------------------------------------------------


class TestRecords:
    SPEC = {'host': 'history', 'release': '6.12.0-sre', 'seed': 'x', 'interval': 600, 'memory_kb': 172536,
            'days': ['2026-12-31', '2027-01-01'], 'disks': [[98, 0], [98, 16]],
            'events': [{'day': 1, 'start': 600, 'minutes': 30, 'kind': 'disk', 'disk': 1, 'waiting': 6}]}

    @staticmethod
    def _records(data):
        """[(time, blocked processes, milliseconds each disk was busy)] of a file: a header, then records of one size."""
        head = 76 + 336 + 36 * 8
        size = (len(data) - head) // 144
        assert head + 144 * size == len(data)
        found = []
        for start in range(head, len(data), size):
            record = data[start:start + size]
            when = struct.unpack_from('<Q', record, 8)[0]
            queue = 24 + 4 + 160 + 16 + 16 + 80 + 56 + 136
            blocked = struct.unpack_from('<Q', record, queue + 8)[0]
            disks = queue + 40 + 4
            busy = [struct.unpack_from('<I', record, disks + n * 80 + 56)[0] for n in range(2)]
            found.append((when, blocked, busy))
        return found

    def test_the_files(self, tmp_path):
        names = sar_record.write_days(self.SPEC, str(tmp_path))
        assert [os.path.basename(name) for name in names] == ['sa31', 'sa01']
        records = self._records((tmp_path / 'sa01').read_bytes())
        assert [when for when, _, _ in records] == [1798761600 + 600 * n for n in range(144)]
        # a line is the mean of the ten minutes before: the incident of 10:00 to 10:30 is on three lines
        assert [when % 86400 // 60 for when, blocked, _ in records if blocked] == [610, 620, 630]
        busy = [(b[2][1] - a[2][1]) / 6000 for a, b in zip(records, records[1:])]
        assert all((share > 98) == (n in (60, 61, 62)) for n, share in enumerate(busy))
        assert not any(blocked for _, blocked, _ in self._records((tmp_path / 'sa31').read_bytes()))

    def test_the_same_description_gives_the_same_files(self):
        assert sar_record.day_record(self.SPEC, 1) == sar_record.day_record(self.SPEC, 1) != sar_record.day_record(self.SPEC, 0)

    def test_nothing_of_it_stays_on_the_machine(self):
        script = perf.records_script(self.SPEC)
        _bash_reads(script)
        assert json.loads(_file(script, '/run/sre-records.json')) == self.SPEC
        assert script.rstrip().endswith('rm -f /run/sre-records.py /run/sre-records.json')


# ---------------------------------------------------------------------------
# what the grader reads
# ---------------------------------------------------------------------------


def _unit(show='', files='', kernel=''):
    return perf.Unit.from_marked({'show.u': (show, 0), 'cat.u': (files, 0), 'kernel.u': (kernel, 0)}, 'u')


class TestUnits:
    @pytest.mark.parametrize('text, value', [
        ('200ms', 200_000), ('1s 500ms', 1_500_000), ('1s', 10 ** 6), ('5min', 300 * 10 ** 6), ('infinity', None), ('', None),
        ('2 weeks', None)])
    def test_times(self, text, value):
        assert perf.timespan_us(text) == value

    @pytest.mark.parametrize('text, base, value', [
        ('64M', 1024, 64 << 20), ('65536K', 1024, 64 << 20), ('67108864', 1024, 64 << 20), ('3M', 1000, 3_000_000),
        ('infinity', 1024, None), ('10%', 1024, None), ('', 1024, None)])
    def test_sizes(self, text, base, value):
        assert perf.size_bytes(text, base) == value

    def test_a_unit(self):
        unit = _unit('ActiveState=active\nUnitFileState=enabled\nCPUQuotaPerSecUSec=200ms\nMemoryMax=infinity\n'
                     'IOWriteBandwidthMax=/srv/data 3000000\n',
                     '# /etc/systemd/system/u.service\n[Service]\nExecStart=/bin/u\n\n# /etc/systemd/system/u.service.d/a.conf\n'
                     '[Service]\nCPUQuota = 20%\nIOWriteBandwidthMax=/srv/data 3M\n', 'cpu.max 20000 100000 \noom_score_adj -600\nmemory.max max \n'
                     'io.max 98:32 rbps=9 wbps=max riops=max wiops=max 98:16 rbps=max wbps=3000000 riops=max wiops=max ')
        assert unit.active and unit.enabled and [path for path, _ in unit.files][1].endswith('a.conf')
        assert unit.cpu_quota() == (20, 20) and unit.memory_max() == (None, None)
        assert unit.write_max() == ({'98:16': 3_000_000}, {'/srv/data': 3_000_000})
        assert unit.oom_adjust() == (-600, None) and unit.kernel['memory.max'] == 'max'

    def test_what_a_reboot_forgets(self):
        """`systemctl set-property --runtime` and `systemctl edit --runtime` write below /run."""
        unit = _unit('MemoryMax=41943040\n', '# /etc/systemd/system/u.service\n[Service]\n\n'
                     '# /run/systemd/system.control/u.service.d/50-MemoryMax.conf\n[Service]\nMemoryMax=41943040\n')
        assert unit.memory_max() == (40 << 20, None)

    def test_read_again_and_not_restarted(self):
        """systemd shows the limit of the file, the kernel applies none (measured), and the other way round for a limit taken away."""
        text = '# /etc/a\nCPUQuota=20%\nMemoryMax=40M\nIOWriteBandwidthMax=/srv/data 2M\n'
        unit = _unit('CPUQuotaPerSecUSec=200ms\nMemoryMax=41943040\nIOWriteBandwidthMax=/srv/data 2000000\n', text,
                     'cpu.max max 100000 \nmemory.max max \nio.max ')
        assert unit.cpu_quota() == (None, 20) and unit.memory_max() == (None, 40 << 20) and unit.write_max() == ({}, {'/srv/data': 2_000_000})
        assert _unit('CPUQuotaPerSecUSec=infinity\n', '# /etc/a\n', 'cpu.max 20000 100000 ').cpu_quota() == (20, None)

    def test_an_empty_line_forgets_what_comes_before(self):
        unit = _unit(files='# /etc/a\nCPUQuota=10%\n# /etc/b\nCPUQuota=\n')
        assert unit.cpu_quota() == (None, None)
        assert _unit(files='# /etc/a\nOnCalendar=\nOnCalendar=x\nOnCalendar=y\n').after_boot('OnCalendar') == ['x', 'y']

    def test_a_line_that_goes_on(self):
        unit = _unit(files='# /etc/a\n[Service]\nExecStart=/bin/a 20 \\\n  /proc/one \\\n  /proc/two\nType=oneshot\n')
        assert unit.after_boot('ExecStart')[0].split() == ['/bin/a', '20', '/proc/one', '/proc/two']

    def test_a_machine_that_did_not_answer(self):
        unit = perf.Unit.from_marked({}, 'u')
        assert not unit.active and not unit.enabled and unit.cpu_quota() == unit.memory_max() == unit.oom_adjust() == (None, None)

    def test_the_commands(self):
        for command in perf.unit_cmds('front.slice').values():
            _bash_reads(command)


class TestReaders:
    def test_settings(self):
        text = '# directory = /no\n directory=/srv/x # there\nflush =  3 \nalone\n'
        assert perf.parse_settings(text) == {'directory': '/srv/x', 'flush': '3'} and perf.parse_settings(None) == {}

    def test_swaps(self):
        text = ('Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/dev/ubdb                               partition\t307196\t\t256\t\t-2\n'
                '/dev/zram0                              partition\t65532\t\t0\t\t100\n')
        assert perf.parse_swaps(text) == [perf.Swap('/dev/ubdb', 307196, 256, -2), perf.Swap('/dev/zram0', 65532, 0, 100)]
        assert perf.parse_swaps('') == perf.parse_swaps(None) == []

    def test_fstab(self):
        _bash_reads(perf.fstab_cmd())
        assert perf.parse_fstab('/dev/ubdb none swap sw,pri=5\nbad line\n') == [('/dev/ubdb', 'none', 'swap', ['sw', 'pri=5'])]

    @pytest.mark.parametrize('text, value', [
        ('# /etc/sysctl.d/a.conf\nvm.swappiness = 10\n# /etc/sysctl.d/b.conf\nvm/swappiness=20\n', '20'),
        ('-vm.swappiness=15\n', '15'), ('# vm.swappiness = 10\n;vm.swappiness=3\nvm.swappiness2=3\n', None), ('', None)])
    def test_sysctl(self, text, value):
        assert perf.last_sysctl(text, 'vm.swappiness') == value

    @pytest.mark.parametrize('calendar, minutes', [
        ('*:0/5', 5), ('*-*-* *:00/5:00', 5), ('*:00/15', 15), ('*:0,15,30,45', 15), ('*:*', 1), ('*:*:00', 1), ('*:0/7', None),
        ('hourly', 60), ('*:30', 60), ('08:0/5', None), ('Mon *:0/5', None), ('daily', None), ('*:0/0', None), ('*:0/90', 60),
        ('*:0..20/5', None)])
    def test_the_period_of_a_timer(self, calendar, minutes):
        show = {'TimersCalendar': '{ OnCalendar=%s ; next_elapse=Tue 2026-12-29 02:15:00 UTC }' % calendar}
        assert perf.timer_period(show) == minutes

    def test_other_timers(self):
        two = '{ OnCalendar=*:00/10 ; next_elapse=n/a }\n{ OnCalendar=*:0/4 ; next_elapse=n/a }'
        assert perf.timer_period({'TimersCalendar': two}) is None                  # the times of the package add up
        assert perf.timer_period({'TimersMonotonic': '{ OnBootUSec=1min ; next_elapse=x }\n{ OnUnitActiveUSec=4min ; next_elapse=x }'}) == 4
        assert perf.timer_period({}) is None


# ---------------------------------------------------------------------------
# the alert on pressure
# ---------------------------------------------------------------------------


class TestAlert:
    @pytest.fixture()
    def run(self, tmp_path):
        """[whether each hidden case is passed] by a script, run here on the hidden files."""
        def _run(text, seed='s'):
            program = tmp_path / 'pressure-alert'
            program.write_text(text)
            program.chmod(0o755)
            files, cases = perf.alert_cases(str(program), seed)
            for name, content in files.items():
                (tmp_path / name).parent.mkdir(exist_ok=True)
                (tmp_path / name).write_text(content)
            passed = []
            for case in cases:
                done = subprocess.run(['sh', '-c', case.command], cwd=tmp_path, capture_output=True, text=True)
                passed.append(done.stdout == case.expected and done.returncode == case.status)
            return passed
        return _run

    @pytest.mark.parametrize('seed', range(8))
    def test_the_reference(self, run, seed):
        assert run(perf.alert_script(), seed) == [True] * 3

    @pytest.mark.parametrize('before, after', [
        ('part[2] + 0 > threshold + 0', 'part[2] "" > threshold ""'),           # texts and not numbers
        ('part[2] + 0 > threshold + 0', 'part[2] + 0 >= threshold + 0'),
        ('$1 == "some"', '1'), ('split($2,', 'split($3,'), ('exit found', 'exit 0'), ('exit found', 'exit !found'),
        ('sub(".*/", "", name)', ''), ('print name, part[2]', 'print name'), ('print name, part[2]', 'print name, int(part[2])')])
    def test_a_mistake_is_seen(self, run, before, after):
        text = perf.alert_script()
        assert before in text
        assert not all(run(text.replace(before, after)))
