"""Tests for SRE.access — the entry-point rules of the ``sre`` CLI.

Covers who may run which action, how the student login is resolved, when a
process counts as "launched by sudo" (student path) versus an admin working in
a ``sudo -i`` shell, the time zone of that path (the host's, never the caller's
``TZ``), and the sre-wrapper ancestry walk against a fake /proc.
"""
import os
import resource
import stat
import subprocess
import sys

import pytest

from SRE import access

SRE_UID = 1100
ADMIN_UIDS = [500]
ADMIN_GIDS = [2000]


def _allowed_user(uid, gids=()):
    return access.is_allowed_user(uid, gids, sre_uid=SRE_UID,
                                  admin_uids=ADMIN_UIDS, admin_gids=ADMIN_GIDS)


class TestIsAllowedUser:
    def test_root(self):
        assert _allowed_user(0)

    def test_sre_user(self):
        assert _allowed_user(SRE_UID)

    def test_admin_uid(self):
        assert _allowed_user(500, gids=[100])

    def test_admin_gid(self):
        assert _allowed_user(1001, gids=[100, 2000])

    def test_plain_user(self):
        assert not _allowed_user(1001, gids=[100, 1001])

    def test_plain_user_no_admins_configured(self):
        assert not access.is_allowed_user(1001, [1001], sre_uid=SRE_UID,
                                          admin_uids=[], admin_gids=[])


class TestIsAllowedAction:
    @pytest.mark.parametrize('action', ['start', 'stop', 'exec', 'eval-exam', 'watch'])
    def test_root_any_action(self, action):
        assert access.is_allowed_action(0, action, sre_uid=SRE_UID)

    @pytest.mark.parametrize('action', ['start', 'stop', 'exec', 'eval-exam', 'watch'])
    def test_sre_user_any_action(self, action):
        assert access.is_allowed_action(SRE_UID, action, sre_uid=SRE_UID)

    @pytest.mark.parametrize('action', sorted(access.ADMIN_ACTIONS))
    def test_admin_read_only_tools(self, action):
        assert access.is_allowed_action(1001, action, sre_uid=SRE_UID)

    def test_admin_watch(self):
        """Regression: watch is a read-only archive viewer like cat/sheet/outline."""
        assert 'watch' in access.ADMIN_ACTIONS

    def test_admin_report(self):
        """``report`` (the sheet / outline of the web front-end) is a read-only archive tool too."""
        assert 'report' in access.ADMIN_ACTIONS

    @pytest.mark.parametrize('action', ['start', 'stop', 'exec', 'eval', 'eval-all', 'state',
                                        'wipe', 'set-exam', 'eval-exam', 'end-exam',
                                        'preload-images', 'export', 'list', 'save', 'restore',
                                        'set-instructor-mode', 'remove-instructor-mode', 'update'])
    def test_admin_privileged_actions_refused(self, action):
        assert not access.is_allowed_action(1001, action, sre_uid=SRE_UID)


class TestResolveUsername:
    ENV = {'LOGNAME': 'root', 'USER_USERNAME': 'alice', 'SUDO_USER': 'bob'}

    def test_user_flag_reads_user_username(self):
        assert access.resolve_username(self.ENV, user_flag=True, use_sudo_user=False) == 'alice'

    def test_user_flag_with_sudo_user_option(self):
        assert access.resolve_username(self.ENV, user_flag=True, use_sudo_user=True) == 'bob'

    def test_no_user_flag_reads_logname(self):
        assert access.resolve_username(self.ENV, user_flag=False, use_sudo_user=False) == 'root'

    def test_missing_variables_give_empty_name(self):
        assert access.resolve_username({}, user_flag=True, use_sudo_user=False) == ''
        assert access.resolve_username({}, user_flag=False, use_sudo_user=False) == ''


class TestIsValidUsername:
    @pytest.mark.parametrize('name', ['alice', 'jean-pierre.d_1', 'A9'])
    def test_valid(self, name):
        assert access.is_valid_username(name)

    @pytest.mark.parametrize('name', ['', 'a b', 'a/b', '../x', 'é', 'a;rm'])
    def test_invalid(self, name):
        assert not access.is_valid_username(name)


class TestMayAccessProject:
    """The user-mode ownership rule: own projects, those of the shared owners (root, sre), or
    everything when the check is off."""
    SHARED = ('root', 'sre')

    def test_own_project(self):
        assert access.may_access_project('alice', 'alice', check_owner=True, shared_owners=self.SHARED)

    @pytest.mark.parametrize('owner', ['root', 'sre'])
    def test_shared_owners_are_everyones(self, owner):
        assert access.may_access_project(owner, 'alice', check_owner=True, shared_owners=self.SHARED)
        assert access.may_access_project(owner, None, check_owner=True, shared_owners=self.SHARED)

    def test_another_user_is_refused(self):
        assert not access.may_access_project('bob', 'alice', check_owner=True, shared_owners=self.SHARED)

    @pytest.mark.parametrize('username', [None, ''])
    def test_no_username_only_reaches_the_shared_owners(self, username):
        assert not access.may_access_project('alice', username, check_owner=True, shared_owners=self.SHARED)
        assert access.may_access_project('root', username, check_owner=True, shared_owners=self.SHARED)

    @pytest.mark.parametrize('username', [None, '', 'alice'])
    def test_empty_owner_is_never_anyones(self, username):
        assert not access.may_access_project('', username, check_owner=True, shared_owners=self.SHARED)

    @pytest.mark.parametrize('owner, username', [('bob', 'alice'), ('', 'alice'), ('alice', None), ('', '')])
    def test_check_off_accepts_everything(self, owner, username):
        assert access.may_access_project(owner, username, check_owner=False, shared_owners=self.SHARED)


@pytest.fixture
def install(tmp_path):
    """A fake /opt layout: ``opt/sre`` is a symlink to a versioned directory,
    as a real install may be.  Returns (sre_exe as params sees it, real dir)."""
    real = tmp_path / 'opt' / 'sre-1.2'
    (real / 'bin').mkdir(parents=True)
    (real / 'sbin').mkdir()
    (real / 'sbin' / 'sre').write_text('#!/bin/bash\n')
    (real / 'bin' / 'sre-wrapper').write_bytes(b'\x7fELF')
    os.symlink('sre-1.2', tmp_path / 'opt' / 'sre')
    return str(tmp_path / 'opt' / 'sre'), real


class TestLaunchedBySudo:
    """SUDO_COMMAND is what distinguishes "sudo ran sre" (student path) from
    "sre runs inside a shell that sudo started" (admin doing ``sudo -i``)."""

    def test_c_wrapper_resolved_path(self, install):
        sre_dir, real = install
        env = {'SUDO_USER': 'alice', 'SUDO_COMMAND': f'{real}/sbin/sre --user start lab1'}
        assert access.launched_by_sudo(env, f'{sre_dir}/sbin/sre')

    def test_shell_wrapper_dotdot_path(self, install):
        """bin/sre-wrapper runs ``sudo "$DIR/../sbin/sre"`` and sudo keeps the ``..``."""
        sre_dir, _ = install
        env = {'SUDO_USER': 'alice', 'SUDO_COMMAND': f'{sre_dir}/bin/../sbin/sre --user start lab1'}
        assert access.launched_by_sudo(env, f'{sre_dir}/sbin/sre')

    def test_symlinked_install_dir(self, install):
        sre_dir, real = install
        env = {'SUDO_USER': 'alice', 'SUDO_COMMAND': f'{sre_dir}/sbin/sre --user cat x.zst'}
        assert access.launched_by_sudo(env, f'{real}/sbin/sre')

    def test_no_arguments(self, install):
        sre_dir, _ = install
        env = {'SUDO_USER': 'alice', 'SUDO_COMMAND': f'{sre_dir}/sbin/sre'}
        assert access.launched_by_sudo(env, f'{sre_dir}/sbin/sre')

    def test_fhs_layout(self, tmp_path):
        """The Debian package: /usr/bin/sre-wrapper runs sudo /usr/sbin/sre (its ../sbin/sre)."""
        (tmp_path / 'usr' / 'sbin').mkdir(parents=True)
        (tmp_path / 'usr' / 'sbin' / 'sre').write_text('#!/bin/sh\n')
        env = {'SUDO_USER': 'alice', 'SUDO_COMMAND': f'{tmp_path}/usr/bin/../sbin/sre --user list'}
        assert access.launched_by_sudo(env, f'{tmp_path}/usr/sbin/sre')

    def test_sudo_i_login_shell(self, install):
        sre_dir, _ = install
        env = {'SUDO_USER': 'admin', 'SUDO_COMMAND': '/bin/bash'}
        assert not access.launched_by_sudo(env, f'{sre_dir}/sbin/sre')

    def test_sudo_s_shell(self, install):
        sre_dir, _ = install
        env = {'SUDO_USER': 'admin', 'SUDO_COMMAND': '/bin/zsh -c echo'}
        assert not access.launched_by_sudo(env, f'{sre_dir}/sbin/sre')

    def test_sudo_of_another_command_naming_sre(self, install):
        """Only the command sudo executed counts, not sre appearing in its arguments."""
        sre_dir, _ = install
        env = {'SUDO_USER': 'admin', 'SUDO_COMMAND': f'/usr/bin/env {sre_dir}/sbin/sre --user start x'}
        assert not access.launched_by_sudo(env, f'{sre_dir}/sbin/sre')

    def test_no_sudo_user(self, install):
        """Not started by sudo at all (su, root login, tests): SUDO_COMMAND is ignored."""
        sre_dir, _ = install
        env = {'SUDO_COMMAND': f'{sre_dir}/sbin/sre --user start lab1'}
        assert not access.launched_by_sudo(env, f'{sre_dir}/sbin/sre')

    def test_sudo_user_without_sudo_command(self, install):
        sre_dir, _ = install
        assert not access.launched_by_sudo({'SUDO_USER': 'alice'}, f'{sre_dir}/sbin/sre')
        assert not access.launched_by_sudo({'SUDO_USER': 'alice', 'SUDO_COMMAND': ''},
                                           f'{sre_dir}/sbin/sre')


class TestTheTimeZoneOfTheHost:
    """sudo keeps the ``TZ`` of the caller, and the times of an exam, the names of the archives
    and the count of the self-evaluations are local times: on the student path ``sre`` takes the
    zone of the host before it reads a time."""

    #: prints the offset of the local time (seconds east of UTC), as `time` and as `datetime` give
    #: it, before and after the call
    CHILD = (
        "import os, time\n"
        "from datetime import datetime\n"
        "from SRE import access\n"
        "def offsets():\n"
        "    return time.localtime().tm_gmtoff, int(datetime.now().astimezone().utcoffset().total_seconds())\n"
        "print(*offsets())\n"
        "access.use_host_time_zone(os.environ)\n"
        "print(*offsets())\n"
        "print('TZ' in os.environ)\n"
    )

    def test_the_zone_of_the_caller_is_dropped_then_the_zone_read_again(self):
        seen = []
        env = {'TZ': 'AAA-12', 'LANG': 'C'}
        access.use_host_time_zone(env, tzset=lambda: seen.append(dict(env)))
        assert env == {'LANG': 'C'} and seen == [{'LANG': 'C'}]

    def test_without_a_zone_of_the_caller(self):
        seen = []
        env = {'LANG': 'C'}
        access.use_host_time_zone(env, tzset=lambda: seen.append(dict(env)))
        assert env == {'LANG': 'C'} and seen == [{'LANG': 'C'}]

    def _child(self, tmp_path, zone):
        script = tmp_path / 'child.py'
        script.write_text(self.CHILD)
        env = {k: v for k, v in os.environ.items() if k != 'TZ'}
        env['PYTHONPATH'] = os.path.dirname(os.path.dirname(access.__file__))
        if zone is not None:
            env['TZ'] = zone
        out = subprocess.run([sys.executable, str(script)], env=env, capture_output=True, text=True, timeout=60)
        assert out.returncode == 0, out.stderr
        before, after, kept = out.stdout.splitlines()
        return [int(n) for n in before.split()], [int(n) for n in after.split()], kept

    @pytest.mark.parametrize('zone, offset', [('AAA-12', 12 * 3600), ('AAA+11', -11 * 3600),
                                              ('BBB-5:45', 5 * 3600 + 45 * 60)])
    def test_in_a_real_process(self, tmp_path, zone, offset):
        """A zone written as an offset, what sudo lets through: the clock of the process is moved
        by it, then is the one of the host again, for `time` and for `datetime`."""
        host, host_after, _ = self._child(tmp_path, None)
        assert host == host_after and host[0] == host[1]
        before, after, kept = self._child(tmp_path, zone)
        assert before == [offset, offset]
        assert after == host and kept == 'False'


def _run_child(tmp_path, body: str, *args, **popen) -> subprocess.CompletedProcess:
    """*body* run in a process of its own, which finds the modules of the tree."""
    script = tmp_path / 'child.py'
    script.write_text(body)
    env = dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(access.__file__)), PYTHONDONTWRITEBYTECODE='1')
    out = subprocess.run([sys.executable, str(script), *map(str, args)], env=env, capture_output=True, text=True,
                         timeout=60, **popen)
    assert out.returncode == 0, out.stderr
    return out


class TestTheFileModesOfTheHost:
    """sudo keeps the umask of the caller (joined with its own): on the student path ``sre``
    takes one of its own, so that the directories it makes for everybody (the archive directory
    of a day) have the mode its code asks for."""

    #: makes a directory and a file before and after the call, under the umask it was started with
    CHILD = (
        "import os, sys\n"
        "from SRE import access\n"
        "where = sys.argv[1]\n"
        "os.mkdir(where + '/before', 0o700)\n"
        "access.use_host_file_modes()\n"
        "os.mkdir(where + '/after', 0o700)\n"
        "os.mkdir(where + '/shared', 0o777)\n"
        "os.close(os.open(where + '/file', os.O_CREAT | os.O_WRONLY, 0o666))\n"
        "print(oct(os.umask(0)))\n"
    )

    def test_the_umask_it_takes(self):
        seen = []
        access.use_host_file_modes(umask=seen.append)
        assert seen == [0o022] == [access.HOST_UMASK]

    @pytest.mark.parametrize('mask', [0o777, 0o077, 0o000, 0o027])
    def test_in_a_real_process(self, tmp_path, mask):
        """A process started with the umask of a student: what it makes afterwards has the mode
        asked for, whatever that umask was."""
        where = tmp_path / 'made'
        where.mkdir()
        out = _run_child(tmp_path, self.CHILD, where, umask=mask)

        def mode(name):
            return stat.S_IMODE((where / name).stat().st_mode)
        assert mode('before') == 0o700 & ~mask              # the control: the umask of the caller was there
        assert (mode('after'), mode('shared'), mode('file')) == (0o700, 0o755, 0o644)
        assert out.stdout.strip() == '0o22'
        os.chmod(where / 'before', 0o700)                   # (so that the directory of the test can be removed)


INF = resource.RLIM_INFINITY


class _Limits:
    """The limits of a process that is not this one: what was read and what was set.  A hard
    limit is raised by root alone (*root*)."""

    def __init__(self, values, root=True):
        self.values, self.root, self.set = dict(values), root, []

    def getrlimit(self, which):
        return self.values[which]

    def setrlimit(self, which, limits):
        soft, hard = limits
        old_hard = self.values[which][1]

        def above(a, b):
            return b != INF and (a == INF or a > b)
        if above(soft, hard) or (above(hard, old_hard) and not self.root):
            raise ValueError("not allowed to raise maximum limit")
        self.values[which] = (soft, hard)
        self.set.append(which)


class TestTheLimitsOfTheHost:
    """sudo runs the command with the resource limits of the caller: ``ulimit -f 0`` before
    `sre-wrapper start-exam` cut the write of ``exam.json`` short.  On the student path ``sre``,
    still root, lifts the limits that stop a command in the middle of its work."""

    LIFTED = [resource.RLIMIT_FSIZE, resource.RLIMIT_CPU, resource.RLIMIT_AS, resource.RLIMIT_DATA]
    FREE = {which: (INF, INF) for which in LIFTED} | {resource.RLIMIT_NOFILE: (4096, 65536)}

    def test_which_limits(self):
        assert [getattr(resource, name) for name in access.LIMITS_LIFTED] == self.LIFTED
        assert access.MIN_OPEN_FILES == 1024

    def test_a_process_without_limit_is_left_alone(self):
        limits = _Limits(self.FREE)
        access.use_host_limits(limits.getrlimit, limits.setrlimit)
        assert limits.set == [] and limits.values == self.FREE

    @pytest.mark.parametrize('which', LIFTED)
    @pytest.mark.parametrize('before', [(0, 0), (0, INF), (5, 10), (10, 10), (INF - 1, INF)])
    def test_a_limit_of_the_caller_is_lifted(self, which, before):
        limits = _Limits(self.FREE | {which: before})
        access.use_host_limits(limits.getrlimit, limits.setrlimit)
        assert limits.values == self.FREE and limits.set == [which]

    @pytest.mark.parametrize('before, after', [
        ((64, 4096), (1024, 4096)), ((64, 256), (1024, 1024)), ((0, 0), (1024, 1024)), ((64, INF), (1024, INF)),
        ((1023, 1024), (1024, 1024)),
        # enough already: untouched
        ((1024, 1024), None), ((4096, 8192), None), ((INF, INF), None), ((2048, INF), None),
    ])
    def test_the_open_files(self, before, after):
        limits = _Limits(self.FREE | {resource.RLIMIT_NOFILE: before})
        access.use_host_limits(limits.getrlimit, limits.setrlimit)
        assert limits.values[resource.RLIMIT_NOFILE] == (after or before)
        assert limits.set == ([resource.RLIMIT_NOFILE] if after else [])

    @pytest.mark.parametrize('which, before, after', [
        (resource.RLIMIT_FSIZE, (0, 100), (100, 100)),        # as far as it goes
        (resource.RLIMIT_FSIZE, (0, 0), (0, 0)),
        (resource.RLIMIT_CPU, (5, 10), (10, 10)),
        (resource.RLIMIT_DATA, (5, INF), (INF, INF)),         # the soft limit alone was lowered
        (resource.RLIMIT_NOFILE, (64, 256), (256, 256)),
        (resource.RLIMIT_NOFILE, (64, 2048), (1024, 2048)),
    ])
    def test_who_is_not_root_lifts_what_it_may(self, which, before, after):
        """A limit that cannot be lifted is left, without an error: the command runs with it."""
        limits = _Limits(self.FREE | {which: before}, root=False)
        access.use_host_limits(limits.getrlimit, limits.setrlimit)
        assert limits.values[which] == after
        assert {w: v for w, v in limits.values.items() if w != which} == {w: v for w, v in self.FREE.items()
                                                                          if w != which}

    def test_a_limit_the_platform_does_not_have(self, monkeypatch):
        monkeypatch.delattr(resource, 'RLIMIT_AS')
        limits = _Limits({which: (0, 0) for which in self.FREE if which != self.LIFTED[2]})
        access.use_host_limits(limits.getrlimit, limits.setrlimit)
        assert all(limits.values[which] == (INF, INF) for which in (self.LIFTED[0], self.LIFTED[1], self.LIFTED[3]))

    def test_a_limit_that_cannot_be_read_or_set(self):
        def unreadable(which):
            raise OSError(22, 'Invalid argument')
        access.use_host_limits(unreadable, lambda which, limits: pytest.fail("set"))

        def refuse(which, limits):
            raise OSError(1, 'Operation not permitted')
        limits = _Limits({which: (0, 0) for which in self.FREE})
        access.use_host_limits(limits.getrlimit, refuse)
        assert limits.values == {which: (0, 0) for which in self.FREE}
        # nor as far as the hard limit goes, the second thing tried
        asked = []

        def refuse_and_note(which, wanted):
            asked.append((which, wanted))
            refuse(which, wanted)
        limits = _Limits({which: (0, 100) for which in self.FREE})
        access.use_host_limits(limits.getrlimit, refuse_and_note)
        assert limits.values == {which: (0, 100) for which in self.FREE}
        assert (resource.RLIMIT_FSIZE, (INF, INF)) in asked and (resource.RLIMIT_FSIZE, (100, 100)) in asked

    #: a process whose soft limits were lowered, as `ulimit -S` does: a write and the open files
    #: before and after the call
    CHILD = (
        "import os, resource, sys\n"
        "from SRE import access\n"
        "where = sys.argv[1]\n"
        "def write(name):\n"
        "    try:\n"
        "        with open(where + '/' + name, 'w') as f:\n"
        "            f.write('x' * 5000)\n"
        "        return 'written'\n"
        "    except OSError:\n"
        "        return 'cut'\n"
        "hard_files = resource.getrlimit(resource.RLIMIT_NOFILE)[1]\n"
        "resource.setrlimit(resource.RLIMIT_NOFILE, (64, hard_files))\n"
        "resource.setrlimit(resource.RLIMIT_FSIZE, (0, resource.getrlimit(resource.RLIMIT_FSIZE)[1]))\n"
        "print(write('before'), resource.getrlimit(resource.RLIMIT_NOFILE)[0])\n"
        "access.use_host_limits()\n"
        "soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]\n"
        "enough = soft == resource.RLIM_INFINITY or soft >= min(1024, hard_files) or hard_files == resource.RLIM_INFINITY\n"
        "print(write('after'), enough, soft)\n"
    )

    #: the same with the hard limit: root alone gets out of it
    CHILD_HARD = CHILD.replace("(0, resource.getrlimit(resource.RLIMIT_FSIZE)[1])", "(0, 0)")

    #: whether the kernel lets this user raise a hard limit, asked with a limit the call leaves alone
    MAY_RAISE = (
        "import resource\n"
        "resource.setrlimit(resource.RLIMIT_CORE, (0, 0))\n"
        "try:\n"
        "    resource.setrlimit(resource.RLIMIT_CORE, (0, 1))\n"
        "    print('yes')\n"
        "except (ValueError, OSError):\n"
        "    print('no')\n"
    )

    def test_in_a_real_process(self, tmp_path):
        where = tmp_path / 'made'
        where.mkdir()
        before, after = _run_child(tmp_path, self.CHILD, where).stdout.splitlines()
        assert before == 'cut 64'
        assert after.split()[:2] == ['written', 'True'], after
        assert (where / 'after').stat().st_size == 5000 and (where / 'before').stat().st_size == 0

    def test_a_hard_limit_in_a_real_process(self, tmp_path):
        """What `ulimit -f 0` sets is the hard limit too: root, which `sre` is on the student
        path, lifts it; anybody else keeps it, and nothing fails.  The kernel is asked, not the
        uid: root in a default container (the one that builds the Debian packages) has no
        CAP_SYS_RESOURCE, and keeps it too."""
        may_raise = _run_child(tmp_path, self.MAY_RAISE).stdout.strip()
        assert may_raise in ('yes', 'no')
        where = tmp_path / 'made'
        where.mkdir()
        before, after = _run_child(tmp_path, self.CHILD_HARD, where).stdout.splitlines()
        assert before == 'cut 64'
        assert after.split()[0] == ('written' if may_raise == 'yes' else 'cut'), after


def _fake_proc(root, procs):
    """Build a fake /proc tree.

    ``procs`` maps pid -> (exe, cmdline, ppid).  ``exe`` is the target of the
    ``exe`` symlink, or None to simulate a readlink refused by permissions.
    """
    root.mkdir()
    for pid, (exe, cmdline, ppid) in procs.items():
        d = root / str(pid)
        d.mkdir()
        if exe is not None:
            os.symlink(exe, d / 'exe')
        (d / 'cmdline').write_bytes(b''.join(a.encode() + b'\x00' for a in cmdline))
        (d / 'status').write_text(f'Name:\tx\nPid:\t{pid}\nPPid:\t{ppid}\n')
    return str(root)


class TestLaunchedFromWrapper:
    SUDO = '/usr/bin/sudo'
    BASH = '/usr/bin/bash'

    def test_c_wrapper(self, install, tmp_path):
        """C wrapper forks, then the child execs sudo which execs sre:
        sre (100) -> sudo (90) -> sre-wrapper (80) -> user shell (70)."""
        sre_dir, real = install
        wrapper = str(real / 'bin' / 'sre-wrapper')
        proc = _fake_proc(tmp_path / 'proc', {
            90: (self.SUDO, ['sudo', f'{real}/sbin/sre', '--user', 'start', 'lab1'], 80),
            80: (wrapper, [f'{sre_dir}/bin/sre-wrapper', 'start', 'lab1'], 70),
            70: (self.BASH, ['-bash'], 1),
        })
        assert access.launched_from_wrapper(f'{sre_dir}/bin/sre-wrapper', 90, proc=proc)

    def test_c_wrapper_behind_sudo_monitor(self, install, tmp_path):
        """With sudoers ``use_pty`` sudo forks a monitor, so the wrapper is one
        level further up: sre (100) -> sudo (90) -> sudo (85) -> sre-wrapper (80)."""
        sre_dir, real = install
        wrapper = str(real / 'bin' / 'sre-wrapper')
        proc = _fake_proc(tmp_path / 'proc', {
            90: (self.SUDO, ['sudo', f'{real}/sbin/sre', '--user', 'start', 'lab1'], 85),
            85: (self.SUDO, ['sudo', f'{real}/sbin/sre', '--user', 'start', 'lab1'], 80),
            80: (wrapper, [f'{sre_dir}/bin/sre-wrapper', 'start', 'lab1'], 70),
            70: (self.BASH, ['-bash'], 1),
        })
        assert access.launched_from_wrapper(f'{sre_dir}/bin/sre-wrapper', 90, proc=proc)

    def test_c_wrapper_exe_unreadable(self, install, tmp_path):
        """An unreadable /proc/<pid>/exe is a refusal: argv is not a fallback."""
        sre_dir, real = install
        proc = _fake_proc(tmp_path / 'proc', {
            90: (None, ['sudo', f'{real}/sbin/sre', '--user', 'start', 'lab1'], 80),
            80: (None, [f'{sre_dir}/bin/sre-wrapper', 'start', 'lab1'], 70),
            70: (None, ['-bash'], 1),
        })
        assert not access.launched_from_wrapper(f'{sre_dir}/bin/sre-wrapper', 90, proc=proc)

    def test_shell_script_wrapper_is_refused(self, install, tmp_path):
        """A bash-script wrapper has the interpreter as exe and the script only
        in argv, which is not trusted: only the compiled binary is accepted."""
        sre_dir, real = install
        proc = _fake_proc(tmp_path / 'proc', {
            90: (self.SUDO, ['sudo', f'{sre_dir}/bin/../sbin/sre', '--user', 'start', 'lab1'], 80),
            80: (self.BASH, ['/bin/bash', f'{sre_dir}/bin/sre-wrapper', 'start', 'lab1'], 70),
            70: (self.BASH, ['-bash'], 1),
        })
        assert not access.launched_from_wrapper(f'{sre_dir}/bin/sre-wrapper', 90, proc=proc)

    def test_direct_sudo_from_shell(self, install, tmp_path):
        """Student bypassing the wrapper: sre -> sudo -> bash -> sshd."""
        sre_dir, real = install
        proc = _fake_proc(tmp_path / 'proc', {
            90: (self.SUDO, ['sudo', f'{real}/sbin/sre', '--user', 'stop', 'lab1'], 80),
            80: (self.BASH, ['-bash'], 70),
            70: ('/usr/sbin/sshd', ['sshd: alice@pts/0'], 1),
        })
        assert not access.launched_from_wrapper(f'{sre_dir}/bin/sre-wrapper', 90, proc=proc)

    def test_wrapper_beyond_depth(self, install, tmp_path):
        """The walk stops after WRAPPER_ANCESTOR_DEPTH ancestors."""
        sre_dir, real = install
        depth = access.WRAPPER_ANCESTOR_DEPTH
        procs = {}
        pid = 90
        for _ in range(depth):
            procs[pid] = (self.BASH, ['bash'], pid - 1)
            pid -= 1
        procs[pid] = (str(real / 'bin' / 'sre-wrapper'), [f'{sre_dir}/bin/sre-wrapper'], 1)
        proc = _fake_proc(tmp_path / 'proc', procs)
        assert not access.launched_from_wrapper(f'{sre_dir}/bin/sre-wrapper', 90, proc=proc)
        assert access.launched_from_wrapper(f'{sre_dir}/bin/sre-wrapper', 90, proc=proc,
                                            depth=depth + 1)

    def test_stops_at_init(self, install, tmp_path):
        sre_dir, _ = install
        proc = _fake_proc(tmp_path / 'proc', {
            90: (self.BASH, ['bash'], 1),
            1: ('/sbin/init', ['/sbin/init'], 0),
        })
        assert not access.launched_from_wrapper(f'{sre_dir}/bin/sre-wrapper', 90, proc=proc)

    def test_missing_proc_entry(self, install, tmp_path):
        """A vanished ancestor (or unreadable /proc) is a refusal, not a crash."""
        sre_dir, _ = install
        proc = _fake_proc(tmp_path / 'proc', {90: (self.BASH, ['bash'], 80)})
        assert not access.launched_from_wrapper(f'{sre_dir}/bin/sre-wrapper', 90, proc=proc)
        assert not access.launched_from_wrapper(f'{sre_dir}/bin/sre-wrapper', 12345, proc=proc)

    @pytest.mark.parametrize('argv', [
        pytest.param(['{w}'], id='argv0-exec-a'),
        pytest.param(['/bin/bash', '{w}'], id='argv1-script-style'),
        pytest.param(['/bin/bash', '-c', '{w}'], id='argv2'),
    ])
    def test_argv_spoof_is_refused(self, install, tmp_path, argv):
        """argv is caller-controlled: ``exec -a /opt/sre/bin/sre-wrapper bash``
        followed by a direct ``sudo sre --user ...`` shows the wrapper path in
        argv while exe is bash.  Only /proc/<pid>/exe counts."""
        sre_dir, real = install
        w = f'{sre_dir}/bin/sre-wrapper'
        proc = _fake_proc(tmp_path / 'proc', {
            90: (self.SUDO, ['sudo', f'{real}/sbin/sre', '--user', 'stop', 'lab1'], 80),
            80: (self.BASH, [a.format(w=w) for a in argv], 70),
            70: (self.BASH, ['-bash'], 1),
        })
        assert not access.launched_from_wrapper(w, 90, proc=proc)
