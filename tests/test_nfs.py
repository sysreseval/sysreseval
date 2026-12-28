"""lib/nfs.py and lib/nfs_probe.py: the exports of a server and the mounts of a client as real machines write them (Debian 13,
nfs-utils 2.8.3), and the program of the hidden client, run here with stand-ins for what needs a kernel and root."""
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import nfs  # noqa: E402
import nfs_probe  # noqa: E402

RUNNING = """\
/srv/videos  pc1.meadow.lan(sync,wdelay,hide,no_subtree_check,sec=sys,rw,secure,root_squash,no_all_squash)
/srv/minutes  192.168.30.0/24(sync,wdelay,hide,no_subtree_check,sec=sys,rw,secure,root_squash,no_all_squash)
/srv/quotes  192.168.30.0/24(sync,wdelay,hide,no_subtree_check,sec=sys,ro,secure,root_squash,no_all_squash)
/srv/quotes  <world>(sync,wdelay,hide,no_subtree_check,sec=sys,rw,secure,root_squash,no_all_squash)
"""


class TestExports:
    def test_a_blank_before_the_parenthesis_opens_to_the_world(self):
        """The fault of a ticket of the lab, as the file has it and as the server understood it."""
        written = nfs.exports_of(nfs.parse_exports("/srv/quotes 192.168.30.0/24 (rw,no_subtree_check)\n"), '/srv/quotes')
        running = nfs.exports_of(nfs.parse_exports(RUNNING), '/srv/quotes')
        for clients in (written, running):
            assert clients.keys() == {'192.168.30.0/24', nfs.ANYBODY}
            assert not clients['192.168.30.0/24'].writable and clients[nfs.ANYBODY].writable

    @pytest.mark.parametrize('line, clients', [
        ('/srv/a', {'*': set()}),
        ('/srv/a *(rw)', {'*': {'rw'}}),
        ('/srv/a -rw,async 10.0.0.0/24 10.0.1.0/24(ro)', {'10.0.0.0/24': {'rw', 'async'}, '10.0.1.0/24': {'ro', 'async'}}),
        ('/srv/a 10.0.0.0/255.255.255.0(rw)', {'10.0.0.0/24': {'rw'}}),
        ('/srv/a 10.0.0.7/32(rw) PC1(ro)', {'10.0.0.7': {'rw'}, 'pc1': {'ro'}}),
        ('"/srv/a" 10.0.0.7(rw) # for the scanner', {'10.0.0.7': {'rw'}}),
        ('/srv/a \\\n   10.0.0.7(rw,mp)', {'10.0.0.7': {'rw', 'mountpoint'}}),
        ('/srv/a/ gss/krb5p(rw)', {'gss/krb5p': {'rw'}})])
    def test_the_ways_to_write_a_client(self, line, clients):
        found = nfs.exports_of(nfs.parse_exports(line), '/srv/a')
        assert {c: set(e.options) for c, e in found.items()} == clients

    @pytest.mark.parametrize('text', [None, '', '# /srv/a *(rw)\n', 'exportfs: /etc/exports:1: syntax error\n', '/srv/a "10.0.0.0/24(rw)\n'])
    def test_nothing_exported(self, text):
        assert nfs.parse_exports(text) == []

    def test_the_last_of_two_opposite_options(self):
        assert nfs.parse_options('ro,rw,sync,async,sec=krb5p') == {'rw': '', 'async': '', 'sec': 'krb5p'}

    def test_security_and_synchronous(self):
        plain, both = nfs.parse_exports('/a *(rw)\n/b *(async,sec=krb5p:sys)')
        assert (plain.security, plain.synchronous) == (('sys',), True)
        assert (both.security, both.synchronous) == (('krb5p', 'sys'), False)


class TestLasting:
    def test_the_short_name_of_a_machine(self):
        """The server shows the full name."""
        assert nfs.lasting(nfs.parse_exports(RUNNING), nfs.parse_exports('/srv/videos pc1(rw)'), '/srv/videos')

    @pytest.mark.parametrize('written, options, lasts', [
        ('/srv/minutes 192.168.30.0/24(rw)', (), True),
        ('/srv/minutes 192.168.30.0/255.255.255.0(rw)', (), True),
        ('/srv/minutes 192.168.30.0/24(ro)', (), False),
        ('/srv/minutes 192.168.31.0/24(rw)', (), False),
        ('/srv/minutes 192.168.30.0/24(rw) 10.0.0.1(rw)', (), False),
        ('', (), False),
        ('/srv/minutes 192.168.30.0/24(rw,async)', (), True),
        ('/srv/minutes 192.168.30.0/24(rw,async)', ('async',), False)])
    def test_a_file_that_says_the_same(self, written, options, lasts):
        assert nfs.lasting(nfs.parse_exports(RUNNING), nfs.parse_exports(written), '/srv/minutes', *options) is lasts

    def test_nothing_running(self):
        assert not nfs.lasting([], [], '/srv/a')

    def test_two_addresses_are_not_the_same_client(self):
        assert not nfs.lasting(nfs.parse_exports('/a 10.1.2.3(rw)'), nfs.parse_exports('/a 10.4.5.6(rw)'), '/a')


FSTAB = """\
# <device>   <mount point>  <type>  <options>  <dump>  <fsck>
/dev/ubda    /              ext4    defaults   0       1
nas:/srv/plans/ /mnt/plans/ nfs vers=4.2,nconnect=3,x-systemd.automount 0 0
#nas:/srv/plans /mnt/plans nfs vers=3 0 0
ledger:/srv/training /mnt/training nfs nfsvers=3,nolock 0 0
[fd00::1]:/srv/six /mnt/six nfs4 defaults 0 0
nas:/srv/old /mnt/old nfs v3
"""
MOUNTS = """\
nas:/srv/recipes /mnt/recipes nfs4 rw,relatime,vers=4.2,rsize=32768,hard,proto=tcp,timeo=600,retrans=2,sec=sys,local_lock=none 0 0
ledger:/srv/training /mnt/training nfs rw,relatime,vers=3,soft,nolock,proto=tcp,timeo=40,retrans=3,sec=sys,local_lock=all 0 0
/etc/auto.homes /homes autofs rw,relatime,fd=6,pgrp=1,timeout=65 0 0
"""


class TestMounts:
    def test_fstab(self):
        mounts = nfs.parse_mounts(FSTAB)
        assert [(m.host, m.path, m.directory, m.version) for m in mounts] == [
            ('nas', '/srv/plans', '/mnt/plans', '4.2'), ('ledger', '/srv/training', '/mnt/training', '3'),
            ('fd00::1', '/srv/six', '/mnt/six', '4'), ('nas', '/srv/old', '/mnt/old', '3')]
        assert mounts[0].options['nconnect'] == '3' and mounts[1].local_locks and mounts[1].patience is None

    def test_proc_mounts(self):
        hard, soft = nfs.parse_mounts(MOUNTS)
        assert (hard.version, hard.soft, hard.local_locks, hard.patience, hard.security) == ('4.2', False, False, 180.0, 'sys')
        assert (soft.version, soft.soft, soft.local_locks, soft.patience) == ('3', True, True, 16.0)

    def test_mounted_on(self):
        mounts = nfs.parse_mounts(FSTAB)
        assert nfs.mounted_on(mounts, '/mnt/plans', '/srv/plans', ('NAS', '10.0.0.1')).host == 'nas'
        assert nfs.mounted_on(mounts, '/mnt/plans', '/srv/other') is None
        assert nfs.mounted_on(mounts, '/mnt/plans', '/srv/plans', ('ledger',)) is None
        assert nfs.mounted_on(mounts, '/mnt/none') is None

    def test_the_last_mount_hides_the_others(self):
        mounts = nfs.parse_mounts('a:/x /mnt/x nfs vers=3 0 0\nb:/y /mnt/x nfs vers=4.2 0 0\n')
        assert nfs.mounted_on(mounts, '/mnt/x').host == 'b' and nfs.mounted_on(mounts, '/mnt/x', '/x') is None


def test_rpcinfo():
    text = """\
   program vers proto   port  service
    100000    4   tcp    111  portmapper
    100024    1   udp  25301  status
    100024    1   tcp  25301  status
    100005    1   udp  28652  mountd
    100005    3   tcp  28652  mountd
    100021    4   tcp  23470  nlockmgr
    100021    1   tcp  23471
"""
    found = nfs.parse_rpcinfo(text)
    assert found['status'] == {'udp': {25301}, 'tcp': {25301}} and found['mountd'] == {'udp': {28652}, 'tcp': {28652}}
    assert found['nlockmgr'] == {'tcp': {23470, 23471}}
    assert nfs.parse_rpcinfo("rpcinfo: can't contact portmapper: RPC: Remote system error") == nfs.parse_rpcinfo(None) == {}


def test_quota():
    text = """Disk quotas for user #2459 (uid 2459):
     Filesystem  blocks   quota   limit   grace   files   quota   limit   grace
10.38.224.128:/srv/sounds       0   20480   35840       0       0       0       0       0
/dev/ubdc   25600*  20480   35840   6days       1       0       0       0
"""
    assert nfs.parse_quota(text) == {'10.38.224.128:/srv/sounds': (0, 20480, 35840), '/dev/ubdc': (25600, 20480, 35840)}
    assert nfs.parse_quota('Disk quotas for user #1 (uid 1): none\n') == nfs.parse_quota(None) == {}


def test_klist():
    text = """Keytab name: FILE:/etc/krb5.keytab
KVNO Principal
---- --------------------------------------------------------------------------
   2 nfs/pc2.meadow.lan@MEADOW.LAN
   2 nfs/pc2.meadow.lan@MEADOW.LAN
"""
    assert nfs.parse_klist_keytab(text) == {'nfs/pc2.meadow.lan@MEADOW.LAN'}
    assert nfs.parse_klist_keytab("klist: Key table file '/etc/krb5.keytab' not found while starting keytab scan") == frozenset()


class TestKeytabScript:
    """Run by bash, `kadmin` and `klist` replaced."""

    @pytest.fixture()
    def run(self, tmp_path):
        def _run(klist, kadmin='echo "$*" >> $HOME/log; touch $HOME/key'):
            for name, body in {'klist': klist, 'kadmin': kadmin}.items():
                (tmp_path / name).write_text(f'#!/bin/sh\n{body}\n')
                (tmp_path / name).chmod(0o755)
            script = nfs.keytab_script('nfs/a.lan@A.LAN', 'admin/admin@A.LAN', "it's-7")
            done = subprocess.run(['bash', '-e'], input=script, text=True, capture_output=True,
                                  env={**os.environ, 'PATH': f"{tmp_path}:{os.environ['PATH']}", 'HOME': str(tmp_path)})
            log = tmp_path / 'log'
            return done.returncode, log.read_text().splitlines() if log.exists() else []
        return _run

    def test_a_key_that_is_missing(self, run):
        status, log = run('[ -e $HOME/key ] && echo "  2 nfs/a.lan@A.LAN"')
        assert status == 0 and log == ["-p admin/admin@A.LAN -w it's-7 -q addprinc -randkey nfs/a.lan@A.LAN",
                                       "-p admin/admin@A.LAN -w it's-7 -q ktadd nfs/a.lan@A.LAN"]

    def test_a_key_that_is_there_is_left_alone(self, run):
        assert run('echo "  2 nfs/a.lan@A.LAN"') == (0, [])

    def test_a_failure_is_told(self, run):
        assert run(':')[0] != 0


class TestAnswer:
    def test_what_the_probe_says(self):
        found = nfs.Probe('Warning: something\n' + json.dumps({
            'a': {'mounted': True, 'acts': {'read': {'ok': True, 'sha256': 'ab'}, 'write': {'ok': False, 'error': 'EROFS'},
                                            'root': {'ok': True, 'owner': [0, 0]}, 'quota': {'ok': True, 'text': 'x'}}},
            'b': {'mounted': False, 'error': 'mount.nfs: access denied'}, 'p': {'tcp': {'10.0.0.1:22': 'filtered'}}}) + '\n')
        assert found.mounted('a') and not found.refused('a') and found.refused('b') and 'denied' in found.error('b')
        assert (found.sha256('a', 'read'), found.sha256('a', 'write'), found.owner('a', 'root')) == ('ab', None, (0, 0))
        assert found.failed('a', 'write') and not found.failed('a', 'read') and found.text('a', 'quota') == 'x'
        assert found.port('p', '10.0.0.1', 22) == 'filtered' and found.port('p', '10.0.0.1', 80) == ''

    @pytest.mark.parametrize('text', [None, '', 'bash: nfs-probe: not found', '{"a": ', '{"a": null}', '{}'])
    def test_silence_is_neither_a_success_nor_a_refusal(self, text):
        found = nfs.Probe(text)
        assert not (found.mounted('a') or found.refused('a') or found.failed('a', 'x') or found.port('a', 'b', 1))
        assert found.sha256('a', 'x') is found.owner('a', 'x') is None and found.text('a', 'x') == found.error('a') == ''


class TestProgram:
    """The program itself: real processes, `mount` and the change of user replaced."""

    @pytest.fixture()
    def play(self, monkeypatch, tmp_path, capfd):
        """Runs jobs; an export is a directory of *tmp_path*, whose name starts with `no` when the server refuses it."""
        monkeypatch.setattr(nfs_probe, 'become', lambda uid, gid, groups: None)
        monkeypatch.setattr(nfs_probe, 'own_mounts', lambda: None)
        monkeypatch.setattr(nfs_probe, 'ACT_SECONDS', 2)
        monkeypatch.setattr(nfs_probe, 'JOB_SECONDS', 5)
        real = nfs_probe.run
        log = tmp_path / 'log'

        def run(command, seconds, text='', **who):
            with log.open('a') as f:
                f.write(json.dumps([*command, text, who.get('user')]) + '\n')
            if command[0] == 'mount':
                name = command[-2].partition(':')[2]
                return (32, f'mount.nfs: access denied by server while mounting {name}\n') if '/no' in name else (0, '')
            if command[0] in ('umount', 'kdestroy', 'ip'):
                return 0, ''
            if command[0] == 'kinit':
                return (0, '') if text == 'right\n' else (1, 'kinit: Password incorrect')
            return real(command, seconds, text)
        monkeypatch.setattr(nfs_probe, 'run', run)
        real_join = os.path.join
        monkeypatch.setattr(nfs_probe.os.path, 'join', lambda a, *b: real_join(str(tmp_path) if a == '/mnt' else a, *b))

        def _play(*jobs):
            nfs_probe.main(json.loads(shlex.split(nfs.probe_cmd(jobs))[1]))
            return nfs.Probe(capfd.readouterr().out), [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
        return _play

    def test_reads_and_writes(self, play, tmp_path):
        (tmp_path / 'about.txt').write_text('hello\n')
        found, log = play(nfs.job('open', 'files', '/srv/open', 'vers=3', nfs.read('read', 'about.txt'), nfs.read('gone', 'gone.txt'),
                                  nfs.write('write', 7), nfs.write('nowhere', directory='none')),
                          nfs.job('shut', 'files', '/srv/no', ''))
        assert found.sha256('open', 'read') == '5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03'
        assert found.failed('open', 'gone') and found._act('open', 'gone')['error'] == 'ENOENT' and found.failed('open', 'nowhere')
        assert found.owner('open', 'write') is not None and sorted(p.name for p in tmp_path.iterdir()) == ['about.txt', 'log']
        assert found.refused('shut') and 'access denied' in found.error('shut')
        mounts = [line for line in log if line[0] == 'mount']
        assert sorted(line[4] for line in mounts) == ['soft,timeo=20,retrans=1,retry=0', 'vers=3,soft,timeo=20,retrans=1,retry=0']
        assert sum(line[0] == 'umount' for line in log) == 1

    @pytest.mark.parametrize('failures, mounted, tries', [(0, True, 1), (1, True, 2), (2, True, 3), (3, False, 3)])
    def test_an_input_output_error_is_tried_again(self, play, monkeypatch, tmp_path, failures, mounted, tries):
        """The mount runs in a process of its own: its tries are counted in the log."""
        usual = nfs_probe.run

        def run(command, *args, **who):
            result = usual(command, *args, **who) if command[0] != 'dmesg' else (0, 'one\ntwo\n')
            count = sum(json.loads(x)[0] == 'mount' for x in (tmp_path / 'log').read_text().splitlines())
            return (32, 'mount.nfs: mount system call failed for /mnt\n') if command[0] == 'mount' and count <= failures else result
        monkeypatch.setattr(nfs_probe, 'run', run)
        monkeypatch.setattr(nfs_probe.time, 'sleep', lambda seconds: None)
        found, log = play(nfs.job('a', 'x', '/srv/a', ''))
        assert found.mounted('a') is mounted and sum(line[0] == 'mount' for line in log) == tries
        assert found.jobs['a'].get('kernel') == (['one', 'two'] if failures else None)

    def test_a_refusal_is_not_tried_again(self, play):
        found, log = play(nfs.job('a', 'x', '/srv/no', ''))
        assert found.refused('a') and sum(line[0] == 'mount' for line in log) == 1

    def test_an_act_that_never_ends(self, play, tmp_path):
        """A server that dies in the middle: the file never opens (a pipe without a writer)."""
        os.mkfifo(tmp_path / 'about.txt')
        start = time.monotonic()
        found, _ = play(nfs.job('a', 'files', '/srv/a', '', nfs.read('read', 'about.txt')), nfs.job('b', 'x', '/srv/b', '', nfs.write('w')))
        assert found.failed('a', 'read') and found.owner('b', 'w') is not None and time.monotonic() - start < 10

    def test_a_ticket_is_asked_for_and_forgotten(self, play, tmp_path):
        (tmp_path / 'f').write_text('x')
        found, log = play(nfs.job('k', 'v', '/srv/k', 'sec=krb5p', nfs.read('good', 'f', 7, ticket=('marie', 'right')),
                                  nfs.read('bad', 'f', 8, ticket=('marie', 'wrong')), nfs.read('none', 'f', 7), before='rm -f nothing'))
        assert found.sha256('k', 'good') and found.failed('k', 'bad') and 'kinit' in found._act('k', 'bad')['error']
        assert [line[0] for line in log] == ['sh', 'mount', 'kinit', 'kdestroy', 'kinit', 'umount']
        assert log[2] == ['kinit', '-c', 'FILE:/tmp/krb5cc_7', 'marie', 'right\n', 7]

    def test_the_jobs_of_a_lane_are_in_order(self, play):
        _, log = play(*(nfs.job(str(n), 'd', f'/srv/{n}', '', lane='one', via=('10.0.0.0/24', f'10.1.0.{n}', 'eth0')) for n in range(4)))
        assert [line[5] for line in log if line[0] == 'ip'] == [f'10.1.0.{n}' for n in range(4)]
        assert [line[0] for line in log] == ['ip', 'mount', 'umount'] * 4

    def test_ports(self, play):
        import socket
        with socket.socket() as closed:
            closed.bind(('127.0.0.1', 0))
            shut_port = closed.getsockname()[1]
        with socket.socket() as listening:
            listening.bind(('127.0.0.1', 0))
            listening.listen()
            open_port = listening.getsockname()[1]
            found, _ = play(nfs.ports('p', [('127.0.0.1', open_port), ('127.0.0.1', shut_port)]))
        assert found.port('p', '127.0.0.1', open_port) == 'open' and found.port('p', '127.0.0.1', shut_port) == 'refused'

    def test_a_job_that_raises_is_a_failure(self, play, monkeypatch):
        def broken():
            raise PermissionError(1, 'no namespace')
        monkeypatch.setattr(nfs_probe, 'own_mounts', broken)
        found, _ = play(nfs.job('a', 'x', '/srv/a', ''))
        assert not found.mounted('a') and 'no namespace' in found.error('a')

    def test_the_source_needs_nothing_else(self):
        """It is copied alone in a guest."""
        assert nfs.probe_source() == (_REPO / 'lib' / 'nfs_probe.py').read_text()
        done = subprocess.run([sys.executable, '-I', str(_REPO / 'lib' / 'nfs_probe.py'), '[]'], capture_output=True, text=True)
        assert (done.returncode, done.stdout) == (0, '{}\n'), done.stderr


def test_a_mount_in_a_namespace_of_its_own(tmp_path):
    """`mount_here_cmd()` with stand-ins: the command runs only once the export is mounted, its status is kept."""
    tries = tmp_path / 'tries'
    mount = (f'echo x >> {tries}; [ "$MOUNT" = yes ] && exit 0; [ "$MOUNT" = no ] && {{ echo access denied; exit 32; }}\n'
             f'[ $(grep -c x {tries}) -gt "$MOUNT" ] || {{ echo mount.nfs: mount system call failed for /mnt >&2; exit 32; }}')
    for name, body in {'mount': mount, 'umount': ':', 'sleep': ':', 'unshare': 'shift 3; exec "$@"', 'timeout': 'shift 3; exec "$@"'}.items():
        (tmp_path / name).write_text(f'#!/bin/sh\n{body}\n')
        (tmp_path / name).chmod(0o755)

    def run(command, mounted='yes'):
        tries.unlink(missing_ok=True)
        done = subprocess.run(['sh', '-c', nfs.mount_here_cmd('files', '/srv/a', 'vers=3', command)], capture_output=True, text=True,
                              env={**os.environ, 'PATH': f"{tmp_path}:{os.environ['PATH']}", 'MOUNT': mounted})
        return done.stdout.strip(), done.returncode
    assert run("echo 'it is there'") == ('it is there', 0) and run('exit_with() { return 3; }; exit_with') == ('', 3)
    assert run('echo x', mounted='no') == ('', 1) and tries.read_text() == 'x\n'
    # an input/output error is not a refusal: once more
    assert run('echo x', mounted='1') == ('x', 0) and run('echo x', mounted='2') == ('', 1) and tries.read_text() == 'x\nx\n'
