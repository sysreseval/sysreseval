"""lib/sysadmin.py: the helpers of the Linux administration labs.  The outputs parsed here are real
ones, captured in a base13 1.38 test container on s12 (2026-11-29); the tree builder is run
for real in a temporary directory (as the current user: no owner, no group)."""
import json
import locale
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import sysadmin as s  # noqa: E402

TREE_OUTPUT = """\
d\t750\tstudent\tadmin\t44\t1792519016.2034528250\t5426730\t1\t\t./docs
f\t640\tstudent\tstudent\t6\t1795715816.2034528250\t5426731\t2\t\t./docs/a.txt
f\t644\troot\troot\t3145728\t1787335016.2034528250\t5426732\t1\t\t./docs/big.bin
l\t777\troot\troot\t4\t1795111016.2034528250\t5426735\t1\tdocs\t./current
f\t640\tstudent\tstudent\t6\t1795715816.2034528250\t5426731\t2\t\t./hard.txt
d\t2775\troot\tadmin\t0\t1795975016.1981180510\t5426736\t1\t\t./sg
f\t644\troot\troot\t1\t1795975016.1981180510\t5426737\t1\t\t./my file.txt
===SRE-SHA256
5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03  ./docs/a.txt
bbd05cf6097ac9b1f89ea29d2542c1b7b67ee46848393895f5a9e43fa1f621e5  ./docs/big.bin
5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03  ./hard.txt
2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881  ./my file.txt
"""

STAT_OUTPUT = """\
l\t777\troot\troot\t4\t1795111016.2034528250\t5426735\t1\tdocs\t/srv/t/current
f\t640\tstudent\tstudent\t6\t1795715816.2034528250\t5426731\t2\t\t/srv/t/docs/a.txt
===SRE-SHA256
5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03  /srv/t/docs/a.txt
"""


class TestLogin:
    def test_the_login_shell(self):
        words = shlex.split(s.LOGIN_SHELL)
        assert words == ['/usr/bin/env', '-u', 'HOME', '/sbin/agetty', '-o', r'-p -- \u', '--noclear', '-', 'linux']

    def test_the_password_of_root_and_not_its_account(self):
        class Scheme:
            sent = []

            def cmd(self, machine, command, step=1):
                self.sent.append((machine, command, step))
        s.lock_root_password(Scheme(), 'web')
        s.lock_root_password(Scheme(), 'db', step=3)
        assert Scheme.sent == [('web', 'passwd -l root', 1), ('db', 'passwd -l root', 3)]


class TestSnapshots:
    def test_tree(self):
        infos = s.parse_snapshot(TREE_OUTPUT)
        assert set(infos) == {'docs', 'docs/a.txt', 'docs/big.bin', 'current', 'hard.txt', 'sg', 'my file.txt'}
        docs = infos['docs']
        assert docs.is_dir and docs.mode == 0o750 and (docs.owner, docs.group) == ('student', 'admin')
        assert infos['sg'].mode == 0o2775
        assert infos['current'].is_link and infos['current'].target == 'docs' and infos['current'].sha256 is None
        assert infos['hard.txt'].inode == infos['docs/a.txt'].inode and infos['hard.txt'].links == 2
        assert infos['docs/big.bin'].size == 3 * 1024 * 1024
        assert infos['docs/a.txt'].sha256.startswith('5891b5b5')
        assert infos['my file.txt'].sha256.startswith('2d711642')

    def test_stat(self):
        infos = s.parse_snapshot(STAT_OUTPUT)
        assert set(infos) == {'/srv/t/current', '/srv/t/docs/a.txt'}
        assert infos['/srv/t/docs/a.txt'].mtime == pytest.approx(1795715816.2034528)

    def test_garbage_and_empty(self):
        assert s.parse_snapshot(None) == {}
        assert s.parse_snapshot("find: '/x': No such file or directory\nnot\ta\tline\n") == {}

    def test_commands(self):
        cmd = s.stat_cmd(['/srv/a b', '/srv/c'], hashes=True)
        assert "'/srv/a b'" in cmd and '-maxdepth 0' in cmd and s.SHA_MARK in cmd and cmd.endswith('; true')
        assert '\n' not in cmd
        tree = s.tree_cmd('/srv/work', max_depth=2)
        assert tree.startswith('cd /srv/work ') and '-maxdepth 2' in tree and tree.endswith('; true')
        with pytest.raises(ValueError):
            s.stat_cmd([])


class TestTreeBuilder:
    def test_entry_validation(self):
        with pytest.raises(ValueError):
            s.tree_entry('relative/path')
        with pytest.raises(ValueError):
            s.tree_entry('/x', 'symlink')
        with pytest.raises(ValueError):
            s.tree_entry('/x', 'fifo')
        e = s.tree_entry('/x', content='a', mode=0o600, age_days=2, gzip=True)
        assert e == {'path': '/x', 'kind': 'file', 'content': 'a', 'mode': 0o600, 'age_days': 2, 'gzip': True}

    def test_builder_runs(self, tmp_path):
        root = tmp_path / 'root'
        entries = [
            s.tree_entry(f'{root}/d', 'dir', mode=0o750, age_days=40),
            s.tree_entry(f'{root}/d/a.txt', content='hello\n', mode=0o640, age_days=3),
            s.tree_entry(f'{root}/d/big.bin', size=100000),
            s.tree_entry(f'{root}/d/sparse.bin', size=10 ** 6, sparse=True),
            s.tree_entry(f'{root}/z.txt', content='zipped\n', gzip=True),
            s.tree_entry(f'{root}/link', 'symlink', target='d'),
            s.tree_entry(f'{root}/hard', 'hardlink', target=f'{root}/d/a.txt'),
        ]
        spec = tmp_path / 'spec.json'
        spec.write_text(json.dumps(entries))
        builder = tmp_path / 'builder.py'
        builder.write_text(s.TREE_BUILDER)
        subprocess.run([sys.executable, str(builder), str(spec)], check=True)
        now = time.time()
        assert oct((root / 'd').stat().st_mode & 0o7777) == oct(0o750)
        assert (root / 'd').stat().st_mtime == pytest.approx(now - 40 * 86400, abs=60)
        assert (root / 'd' / 'a.txt').read_text() == 'hello\n'
        assert (root / 'd' / 'a.txt').stat().st_mtime == pytest.approx(now - 3 * 86400, abs=60)
        assert (root / 'd' / 'big.bin').stat().st_size == 100000
        assert (root / 'd' / 'sparse.bin').stat().st_size == 10 ** 6
        assert (root / 'z.txt').read_bytes()[:2] == b'\x1f\x8b'
        assert os.readlink(root / 'link') == 'd'
        assert (root / 'hard').stat().st_ino == (root / 'd' / 'a.txt').stat().st_ino

    def test_install_tree_ops(self):
        class NS:
            def __init__(self):
                self.ops = []

            def file(self, machine, filename, content, permissions=0o644, step=1, **kw):
                self.ops.append(('file', machine, filename, permissions, step))

            def cmd(self, machine, command, step=1, **kw):
                self.ops.append(('cmd', machine, command, step))

        ns = NS()
        s.install_tree(ns, 'm', [s.tree_entry('/a', content='x')], name='part1', step=2)
        assert ns.ops[0] == ('file', 'm', s.TREE_BUILDER_PATH, 0o755, 2)
        assert ns.ops[1] == ('file', 'm', f'{s.TREE_SPEC_DIR}/part1.json', 0o600, 2)
        assert ns.ops[2][2] == f'python3 {s.TREE_BUILDER_PATH} {s.TREE_SPEC_DIR}/part1.json && rm -f ' \
                              f'{s.TREE_SPEC_DIR}/part1.json'


class TestMarked:
    def test_round_trip(self):
        out = "===SRE-CMD one\na\nb\n===SRE-CMD-RC one 0\n===SRE-CMD two\n===SRE-CMD-RC two 1\n"
        assert s.parse_marked(out) == {'one': ('a\nb', 0), 'two': ('', 1)}

    def test_output_without_last_newline(self):
        out = "===SRE-CMD one\n/bin/bash /x ===SRE-CMD-RC one 0\n===SRE-CMD two\n===SRE-CMD-RC two 0\n"
        assert s.parse_marked(out) == {'one': ('/bin/bash /x ', 0), 'two': ('', 0)}

    def test_cut_output(self):
        assert s.parse_marked("===SRE-CMD one\na\n===SRE-CMD two\nb") == {'one': ('a', None), 'two': ('b', None)}

    def test_bad_key(self):
        with pytest.raises(ValueError):
            s.marked_cmd({'a b': 'true'})
        assert '\n' not in s.marked_cmd({'one': 'echo a', 'two': 'false'})


class TestAccounts:
    def test_passwd_group_shadow(self):
        p = s.parse_passwd("root:x:0:0:root:/root:/bin/bash\nstudent:x:1001:1001::/home/student:/bin/bash\nbad\n")
        assert p['student'] == s.PasswdEntry('student', 1001, 1001, '', '/home/student', '/bin/bash')
        g = s.parse_group("devs:x:2501:alice,bob\nempty:x:2502:\n")
        assert g['devs'].members == ('alice', 'bob') and g['empty'].members == () and g['devs'].gid == 2501
        sh = s.parse_shadow("alice:$y$j9T$abc$def:20421:0:90:7:::\nbob:!$y$j9T$x$y:0:0:99999:7::20800:\n"
                            "svc:!*:20421::::::\n")
        assert sh['alice'].scheme == 'y' and not sh['alice'].locked and sh['alice'].max_days == 90
        assert sh['bob'].locked and sh['bob'].last_change == 0 and sh['bob'].expire == 20800
        assert sh['svc'].scheme == '' and sh['svc'].min_days is None

    def test_groups(self):
        assert s.parse_groups("student: student\nnobodyx: \n") == {'student': {'student'}, 'nobodyx': set()}
        assert "id -nG student" in s.groups_cmd(['student'])

    def test_getent(self):
        assert s.getent_cmd('passwd', ['root', 'a b']) == "getent passwd root 'a b'; true"
        assert s.getent_cmd('group') == "getent group; true"
        with pytest.raises(ValueError):
            s.getent_cmd('hosts')


class TestAccess:
    def test_round_trip(self):
        cmd = s.access_cmd([('student', 'r', '/srv/t/a b'), ('etudiant', 'x', '/srv/t')])
        assert "runuser -u student -- sh -c 'test -r '\"'\"'/srv/t/a b'\"'\"''" in cmd
        out = "student r /srv/t/a b yes\netudiant x /srv/t no\n"
        assert s.parse_access(out) == {('student', 'r', '/srv/t/a b'): True, ('etudiant', 'x', '/srv/t'): False}
        with pytest.raises(ValueError):
            s.access_cmd([('u', 'z', '/p')])


class TestSystemdAndPs:
    def test_show(self):
        out = ("===SRE-UNIT nginx.service\nActiveState=active\nUnitFileState=enabled\n"
               "===SRE-UNIT nope.service\nActiveState=inactive\nLoadState=not-found\n")
        parsed = s.parse_systemctl_show(out)
        assert parsed['nginx.service'] == {'ActiveState': 'active', 'UnitFileState': 'enabled'}
        assert parsed['nope.service']['LoadState'] == 'not-found'
        cmd = s.systemctl_show_cmd(['nginx.service'], ['ActiveState', 'MainPID'])
        assert cmd == ("echo '===SRE-UNIT nginx.service'; systemctl show nginx.service -p ActiveState "
                       "-p MainPID 2>&1; true")

    def test_show_repeated_property(self):
        out = ("===SRE-UNIT cleanup.timer\nTimersMonotonic={ OnUnitActiveUSec=2min ; next_elapse=0 }\n"
               "TimersMonotonic={ OnActiveUSec=10s ; next_elapse=3d }\nUnitFileState=enabled\n")
        shown = s.parse_systemctl_show(out)['cleanup.timer']
        assert 'OnUnitActiveUSec=2min' in shown['TimersMonotonic'] and 'OnActiveUSec=10s' in shown['TimersMonotonic']

    def test_ps(self):
        out = ("      1       0 root                               0 Ss   sh                               sh -c x\n"
               "     46      45 www-data                           10 R    python3                          "
               "python3 /opt/app.py --port 8080\n")
        procs = s.parse_ps(out)
        assert procs[0] == s.Proc(1, 0, 'root', '0', 'Ss', 'sh', 'sh -c x')
        assert procs[1].nice == '10' and procs[1].args == 'python3 /opt/app.py --port 8080'


class TestAnswers:
    def test_same(self):
        assert s.same('  Trixie ', 'trixie')
        assert not s.same('Trixie', 'trixie', case=True)
        assert s.same('/srv/a/', '/srv/a', path=True) and s.same('/srv//a/./b', '/srv/a/b', path=True)
        assert not s.same('', '') and not s.same(None, 'x')
        assert s.norm(' a \n b ') == 'a b'


class TestCronAndAt:
    def test_crontab(self):
        text = ("# m h dom mon dow command\nMAILTO=root\n30 2 * * * /usr/local/bin/db-dump\n"
                "@daily /usr/local/bin/x\n@reboot /bin/true\n*/15 * * * * root /x\n")
        user = s.parse_crontab(text)
        assert user[0] == s.CronEntry('30', '2', '*', '*', '*', '', '/usr/local/bin/db-dump')
        assert user[1].minute == '0' and user[1].command == '/usr/local/bin/x'
        assert len(user) == 3   # @reboot skipped; the system line read as a 5-field one keeps 'root' in the command
        system = s.parse_crontab("*/15 * * * * root /usr/local/bin/cleanup-tmp\n# x\n", system=True)
        assert system == [s.CronEntry('*/15', '*', '*', '*', '*', 'root', '/usr/local/bin/cleanup-tmp')]

    def test_field_values(self):
        assert s.cron_field_values('*/15', 0) == {0, 15, 30, 45} == s.cron_field_values('0,15,30,45', 0)
        assert s.cron_field_values('0-59/15', 0) == {0, 15, 30, 45}
        assert s.cron_field_values('05', 0) == {5}
        assert s.cron_field_values('mon-fri', 4) == {1, 2, 3, 4, 5}
        assert s.cron_field_values('7', 4) == {0}
        assert s.cron_field_values('61', 0) is None and s.cron_field_values('*/0', 0) is None
        assert s.cron_field_values('x', 1) is None

    def test_atq(self):
        out = "1\tThu Dec  3 22:30:00 2026 a root\n12\tMon Nov 30 08:05:00 2026 b alice\n"
        jobs = s.parse_atq(out)
        assert jobs[0] == s.AtJob(1, s.datetime(2026, 12, 3, 22, 30), 'a', 'root')
        assert jobs[1].number == 12 and jobs[1].user == 'alice'
        # a line that is no date keeps its job, without a time
        assert s.parse_atq("4\tThu Xyz  3 22:30:00 2026 a root\n") == [s.AtJob(4, None, 'a', 'root')]
        assert s.parse_atq("5\tThu Feb 30 22:30:00 2026 a root\n") == [s.AtJob(5, None, 'a', 'root')]

    def test_atq_is_locale_independent(self):
        """atq runs in the machine and prints English names; the grading process may have a French
        LC_TIME (a Qt application, or Python's own C locale coercion, sets it from the environment),
        with which `strptime('%a %b')` reads `jeu. déc.` and nothing else."""
        previous = locale.setlocale(locale.LC_TIME)
        try:
            locale.setlocale(locale.LC_TIME, 'fr_FR.UTF-8')
        except locale.Error:
            pytest.skip('fr_FR.UTF-8 locale not installed')
        try:
            jobs = s.parse_atq("1\tThu Dec  3 22:30:00 2026 a root\n12\tMon Nov 30 08:05:00 2026 b alice\n")
        finally:
            locale.setlocale(locale.LC_TIME, previous)
        assert [j.when for j in jobs] == [s.datetime(2026, 12, 3, 22, 30), s.datetime(2026, 11, 30, 8, 5)]

    def test_at_jobs(self):
        out = ("1\tThu Dec  3 22:30:00 2026 a root\n===SRE-AT 1\n}\n/usr/local/bin/notify\n\n"
               "===SRE-AT 2\nrm -rf /srv/cache\n")
        jobs, scripts = s.parse_at_jobs(out)
        assert [j.number for j in jobs] == [1] and '/usr/local/bin/notify' in scripts[1] and 2 in scripts


class TestTar:
    def test_listing(self):
        out = ("drwxr-xr-x root/root         0 2026-11-29 18:26 www/\n"
               "-rw-r----- www-data/www-data 1234 2026-10-28 14:05 www/config.php\n"
               "-rwsr-xr-x root/root       512 2026-10-28 14:05:33 www/cgi-bin/tool\n"
               "drwxrwsr-T root/staff        0 2026-10-28 14:05 www/shared/\n"
               "lrwxrwxrwx root/root         0 2026-10-28 14:05 www/current -> releases/v2\n"
               "tar: Removing leading `/' from member names\n")
        members = s.parse_tar_listing(out)
        assert [m.name for m in members] == ['www', 'www/config.php', 'www/cgi-bin/tool', 'www/shared', 'www/current']
        assert members[0].kind == 'd' and members[0].mode == 0o755
        assert members[1] == s.TarMember('f', 0o640, 'www-data', 'www-data', 1234, '2026-10-28', '14:05',
                                         'www/config.php')
        assert members[2].mode == 0o4755 and members[3].mode == 0o3774 and members[4].target == 'releases/v2'
