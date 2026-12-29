"""lib/audit_rules.py: what a set of rules records (the matcher), the settings of auditd, and the logs written for the labs."""
import random
import re
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import audit_rules  # noqa: E402
from audit_rules import UNSET, AuditLog, Event, parse_auditd_conf, parse_rules, parse_status  # noqa: E402

CONF, TREE = '/etc/shop.conf', '/srv/pay'
READ = Event('openat', f'{TREE}/may.txt', 'r', auid=1003, uid=1003)
READ_BY_ROOT = Event('openat', f'{TREE}/may.txt', 'r', auid=1003, uid=0)
READ_BY_SERVICE = Event('openat', f'{TREE}/may.txt', 'r', auid=UNSET, uid=995)
WRITE = Event('openat', CONF, 'w', auid=1003, uid=0)
CHMOD = Event('fchmodat', CONF, 'a', auid=UNSET, uid=0)
AS_ROOT = Event('execve', '/usr/bin/id', 'x', auid=1003, uid=0, exe='/usr/bin/id')
SUDO = Event('execve', '/usr/bin/sudo', 'x', auid=1003, uid=1003, euid=0, exe='/usr/bin/sudo')
DAEMON = Event('execve', '/usr/bin/id', 'x', auid=UNSET, uid=0, exe='/usr/bin/id')


class TestRules:
    def test_a_watch(self):
        rules = parse_rules(f'-w {CONF} -p wa -k conf')
        assert rules.keys(WRITE) == rules.keys(CHMOD) == ('conf',)
        assert not rules.records(Event('openat', CONF, 'r', auid=1003, uid=1003))
        assert not rules.records(Event('openat', CONF + '.old', 'w', uid=0))

    def test_a_watch_without_p_is_every_access(self):
        assert all(parse_rules(f'-w {CONF} -k k').records(Event('openat', CONF, perm)) for perm in 'rwxa')

    def test_a_watch_of_a_directory_goes_down_and_path_does_not(self):
        below = Event('openat', f'{TREE}/2026/may.txt', 'r')
        assert parse_rules(f'-w {TREE}/ -p r -k k').records(below)
        assert parse_rules(f'-a always,exit -F dir={TREE} -F perm=r -k k').records(below)
        assert not parse_rules(f'-a always,exit -F path={TREE} -F perm=r -k k').records(below)
        assert not parse_rules(f'-w {TREE} -p r -k k').records(Event('openat', f'{TREE}2/may.txt', 'r'))

    @pytest.mark.parametrize('unset', ['unset', '-1', '4294967295'])
    def test_people_and_not_services(self, unset):
        rules = parse_rules(f'-a always,exit -F arch=b64 -F dir={TREE} -F perm=rwa -F auid>=1000 -F auid!={unset} -F key=pay')
        assert rules.keys(READ) == rules.keys(READ_BY_ROOT) == ('pay',) and not rules.records(READ_BY_SERVICE)

    def test_without_unset_the_services_are_people(self):
        """The largest number is above 1000: the usual mistake."""
        assert parse_rules(f'-a always,exit -F dir={TREE} -F perm=r -F auid>=1000 -k pay').records(READ_BY_SERVICE)

    def test_programs_run_as_root(self):
        rules = parse_rules('-a always,exit -F arch=b64 -S execve,execveat -F euid=0 -F auid>=1000 -F auid!=unset -k root')
        assert rules.keys(AS_ROOT) == rules.keys(SUDO) == ('root',) and not rules.records(DAEMON)
        # with uid, sudo itself is missed: it is the account that runs it
        assert not parse_rules('-a always,exit -S execve -F uid=0 -F auid>=1000 -k root').records(SUDO)

    def test_the_first_rule_that_matches_decides(self):
        never, always = '-a never,exit -F auid=unset', f'-w {TREE} -p r -k pay'
        assert not parse_rules(f'{never}\n{always}').records(READ_BY_SERVICE)
        assert parse_rules(f'{always}\n{never}').records(READ_BY_SERVICE)
        assert not parse_rules(f"{always}\n{never.replace('-a', '-A')}").records(READ_BY_SERVICE)
        assert parse_rules(f'{never}\n{always}').keys(READ) == ('pay',)

    def test_no_process_followed(self):
        assert not parse_rules(f'-a never,task\n-w {CONF} -p w -k k').records(WRITE)

    @pytest.mark.parametrize('call, matched', [('openat', True), ('open', False), ('all', True)])
    def test_system_calls(self, call, matched):
        assert parse_rules(f'-a always,exit -S {call} -F path={CONF} -k k').records(WRITE) is matched

    def test_the_other_architecture(self):
        assert not parse_rules(f'-a always,exit -F arch=b32 -F path={CONF} -k k').records(WRITE)

    @pytest.mark.parametrize('field, matched', [('exe=/usr/bin/id', True), ('exe!=/usr/bin/id', False), ('exe=/usr/bin/su', False),
                                                ('success=1', True), ('success=no', False), ('auid=alice', True), ('auid=bob', False),
                                                ('auid=nobody-knows', False), ('auid<1003', False), ('auid<=1003', True),
                                                ('inode=12', False)])
    def test_fields(self, field, matched):
        rules = parse_rules(f'-a always,exit -S execve -F {field} -k k', {'alice': 1003, 'bob': 1004})
        assert rules.records(AS_ROOT) is matched

    def test_two_fields_compared(self):
        rules = parse_rules('-a always,exit -S execve -C uid!=euid -F euid=0 -k k')
        assert rules.records(SUDO) and not rules.records(AS_ROOT)

    def test_a_field_that_is_not_known_is_never_taken_for_granted(self):
        assert not parse_rules(f'-a always,exit -F path={CONF} -F sessionid!=4 -k k').records(WRITE)

    @pytest.mark.parametrize('line', ['-a always', '-a sometimes,exit -k k', '-w', '-a always,exit -F uid', '-a always,exit -X 1',
                                      '-a always,exit -k "k', '-S execve -k k'])
    def test_a_line_that_auditctl_refuses(self, line):
        rules = parse_rules(line)
        assert rules.bad_lines == [line] and rules.rules == []

    def test_what_is_no_rule(self):
        rules = parse_rules('# comment\n\n-b 8192\n-f 1\n--backlog_wait_time 60000\nNo rules\n-e 2')
        assert (rules.rules, rules.bad_lines, rules.enabled) == ([], [], 2)
        assert parse_rules(None).rules == []

    def test_everything_erased(self):
        text = f'-w {CONF} -p wa -k conf\n-D\n-w {TREE} -p r -k pay\n'
        assert not parse_rules(text).records(WRITE) and parse_rules(text).records(READ)
        # augenrules puts -D first, whatever the file it is in: the names of the files do not matter
        assert parse_rules(text, merged=True).records(WRITE)

    def test_what_auditctl_prints(self):
        """The three rules of the lab, as the kernel gives them back (audit 4.0.2, kernel 6.12)."""
        rules = parse_rules(
            f'-w {CONF} -p wa -k conf\n'
            f'-a always,exit -F arch=b64 -S open,openat,truncate,rename,unlink,unlinkat,openat2 -F dir={TREE} -F perm=rwa '
            '-F auid>=1000 -F auid!=-1 -F key=pay\n'
            '-a always,exit -F arch=b64 -S execve,execveat -F euid=0 -F auid>=1000 -F auid!=-1 -F key=root\n')
        assert not rules.bad_lines
        assert [rules.keys(event) for event in (WRITE, READ, READ_BY_SERVICE, AS_ROOT, SUDO, DAEMON)] == [
            ('conf',), ('pay',), (), ('root',), ('root',), ()]


class TestSettings:
    def test_auditd_conf(self):
        conf = parse_auditd_conf('# num_logs = 3\nnum_logs = 5\nMax_Log_File = 8\nmax_log_file_action = ROTATE\nnum_logs = 9\n')
        assert conf == {'num_logs': '9', 'max_log_file': '8', 'max_log_file_action': 'rotate'}
        assert parse_auditd_conf(None) == {}

    def test_status(self):
        assert parse_status('enabled 2\nfailure 1\nloginuid_immutable 0 unlocked\n') == {
            'enabled': '2', 'failure': '1', 'loginuid_immutable': '0'}
        assert parse_status('audit version = 4.0.2\nmax log size = 8192 KB\n')['max log size'] == '8192'
        assert parse_status(None) == {}

    def test_the_commands(self):
        commands = audit_rules.rules_cmds()
        assert set(commands) == {'loaded', 'status', 'files', 'conf', 'live'}
        assert not any('\n' in command or '@@@' in command for command in commands.values())


class TestLog:
    @pytest.fixture()
    def log(self):
        return AuditLog({'alice': 1003, 'bob': 1004}, random.Random(4), serial=500)

    @staticmethod
    def _records(text, kind):
        return [line for line in text.splitlines() if line.startswith(f'type={kind} ')]

    def test_the_same_generator_gives_the_same_log(self):
        def story(seed):
            log = AuditLog({'alice': 1003}, random.Random(seed))
            when, session = log.login(1000, 'alice', '10.0.0.5')
            log.logout(log.run(when, session, '/usr/bin/id', ['id']), session)
            return log.text()
        assert story(1) == story(1) != story(2)

    def test_numbers_follow_the_times(self, log):
        when, session = log.login(2000, 'bob', '10.0.0.6')
        log.run(when, session, '/usr/bin/ls', ['ls'])
        log.failed_login(1500, 'alice', '10.0.0.7')                      # told later, happened before
        stamps = [re.search(r'audit\(([\d.]+):(\d+)\)', line).groups() for line in log.text().splitlines()]
        times, numbers = [float(t) for t, _ in stamps], [int(n) for _, n in stamps]
        assert times == sorted(times) and numbers == sorted(numbers) and numbers[0] == 500
        assert len({n: t for t, n in stamps}) == len(set(stamps))         # one event, one time

    def test_a_login(self, log):
        _, session = log.login(2000, 'alice', '10.0.0.5')
        text = log.text()
        assert f'old-auid={UNSET} auid=1003' in self._records(text, 'LOGIN')[0]
        opened = self._records(text, 'USER_LOGIN')[0]
        assert f'ses={session.number} ' in opened and 'addr=10.0.0.5' in opened and opened.endswith("res=success'")

    def test_a_failed_login_never_names_an_unknown_account(self, log):
        log.failed_login(2000, 'alice', '10.0.0.5')
        log.failed_login(3000, 'oracle', '10.0.0.5')
        known, unknown = self._records(log.text(), 'USER_LOGIN')
        assert 'acct="alice"' in known and 'oracle' not in unknown and '(invalid user)'.encode().hex().upper() in unknown
        assert all(f'auid={UNSET}' in line and "res=failed'" in line for line in (known, unknown))

    def test_a_program_and_what_it_writes(self, log):
        _, session = log.login(2000, 'alice', '10.0.0.5')
        log.run(2010, session, '/usr/bin/tee', ['tee', '-a', '/etc/x y'], root=True, writes=['/etc/x y'])
        text = log.text()
        start, opened = self._records(text, 'SYSCALL')
        assert 'syscall=59 ' in start and 'key="programs"' in start and 'auid=1003 uid=0' in start and 'euid=0' in start
        assert 'syscall=257 ' in opened and 'key="files"' in opened and ' a2=441 ' in opened      # tee -a adds to the file
        assert self._records(text, 'EXECVE')[0].endswith('argc=3 a0="tee" a1="-a" a2=' + '/etc/x y'.encode().hex().upper())
        assert any('nametype=CREATE' in line and '/etc/x y'.encode().hex().upper() in line for line in self._records(text, 'PATH'))

    def test_a_file_replaced(self, log):
        _, session = log.login(2000, 'alice', '10.0.0.5')
        log.run(2010, session, '/usr/bin/tee', ['tee', '/etc/x'], root=True, writes=['/etc/x'])
        assert ' a2=241 ' in self._records(log.text(), 'SYSCALL')[1]

    def test_sudo_and_setuid(self, log):
        _, session = log.login(2000, 'alice', '10.0.0.5')
        log.sudo(2010, session, '/usr/bin/env', ['env', '/bin/sh'])
        log.run(2020, session, '/usr/local/bin/seek', ['seek'], setuid=True)
        text = log.text()
        sudo, env, seek = self._records(text, 'SYSCALL')
        assert 'auid=1003 uid=1003 gid=1003 euid=0' in sudo and 'exe="/usr/bin/sudo"' in sudo
        assert 'auid=1003 uid=0 gid=0 euid=0' in env and 'exe="/usr/bin/env"' in env
        assert 'auid=1003 uid=1003 gid=1003 euid=0' in seek
        assert 'cmd=' + '/usr/bin/env /bin/sh'.encode().hex().upper() in self._records(text, 'USER_CMD')[0]
        assert {re.search(r' ses=(\d+)', line)[1] for line in (sudo, env, seek)} == {str(session.number)}

    def test_the_matcher_agrees_with_the_log(self, log):
        """The two halves use the same numbers for a program of root and for its account."""
        _, session = log.login(2000, 'alice', '10.0.0.5')
        log.run(2010, session, '/usr/bin/id', ['id'], root=True)
        line = self._records(log.text(), 'SYSCALL')[0]
        numbers = {name: int(re.search(rf'\b{name}=(\d+)', line)[1]) for name in ('auid', 'uid', 'euid')}
        event = Event('execve', '/usr/bin/id', 'x', exe='/usr/bin/id', **numbers)
        assert parse_rules('-a always,exit -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k k').records(event)
