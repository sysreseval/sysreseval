"""
Podman integration tests of the lab lifecycle with REAL containers: the counterpart of
`test_docker_lifecycle.py` with the Podman engine.

Each test drives the CLI of the tree that provides the SRE package (`src/sre.py`, run with the
current interpreter as root, and as a student for the user-mode commands), then asks Podman and
the user manager of the sre account what is left: containers, units (the hubs and the plugs of
the interfaces), the directory of the networks.

Requirements — the module is skipped otherwise: run as root, the engine of the tests Podman
(`engine_of_the_tests.py`: `SRE_TEST_ENGINE=podman`, which `make podman-tests` sets, else the
default engine of the host), a host that allows it (`container_engines_allowed` of `params.py`)
and that `scripts/podman-setup.sh` prepared, with the switch program (`make vde-switch`), pasta, the
address `params.sre_host_ip` on the host (Docker's bridge has it), the images of the labs (pulled
by the first start) and a writable directory listed in `params.authorized_src_dir` (the temporary
labs are written there).  Excluded from `make tests`; run with `make podman-tests`.

On a host whose default engine is another one, a privileged start or restore names the engine
(`--engine podman`), and the labs a student starts or restores, which cannot name it, declare it
(`container_engines`): the trace lab of the scenarios of `who_runs_lab.py` and the lab of the
student's restore.  `sre wipe` is tested with `--engine podman`: the projects of the other engines
go on.
"""
import io
import ipaddress
import json
import os
import pty
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

import pytest

from SRE import params
from engine_of_the_tests import of_this_host
from net_config import REMOUNT_PROC_SYS_CMD

# Skipped as a whole (one line of the `-ra` summary).  The engine of the tests is read here,
# when the module is collected (the fixture of conftest.py gives every test the Kathara engine):
# `SRE_TEST_ENGINE`, else the default engine of the host.  Only the lab test imports this file,
# and only when that engine is Podman: a module-level skip is the right one here.
if os.geteuid() != 0:
    pytest.skip("Podman lifecycle tests must run as root", allow_module_level=True)
try:
    params.host_allowed_engines()
except ValueError as e:
    pytest.skip(str(e), allow_module_level=True)
DEFAULT_ENGINE, TEST_ENGINE, ENGINE_OPTIONS, _ENGINE_SKIP = of_this_host()
if TEST_ENGINE != params.container_engine_podman:
    pytest.skip(f"the Podman lifecycle tests run with podman, not {TEST_ENGINE}: make podman-tests "
                "(or SRE_TEST_ENGINE=podman)", allow_module_level=True)
if _ENGINE_SKIP:
    pytest.skip(_ENGINE_SKIP, allow_module_level=True)
# What a lab declares so that a start or a restore a student makes, which cannot name the engine,
# lands on Podman all the same: nothing where Podman is the default engine of the host.
DECLARED_ENGINES = (params.container_engine_podman,) if ENGINE_OPTIONS else ()

from SRE.engine.podman_engine import PodmanEngine, lab_hash_of, project_slices  # noqa: E402
from test_docker_lifecycle import (  # noqa: E402, F401  (no_exam: a fixture)
    CABLE_LAB, CHANGES_OF_THE_SAVED_ROUTER, DMZ_PC1, DMZ_R1, DMZ_SRV, FAILING_PRIVILEGED_LAB, FILES_LAB, HUB_LAB,
    INSTRUCTOR_LAB, IPV6_LAB, KEYED_LAB, NON_PRIVILEGED_LAB, OLD_PC3, OLD_SRV, PC1, PC2, PC3, PRIVILEGED_INSTRUCTOR_LAB, PRIVILEGED_LAB,
    PROJECTS, R1_VLAN10, ROOT_OWNED_DIRS_CMD, SAVED_WITH_DOCKER, SHARED_LAB, SRE_PY, STUDENT, SWITCH_LAB,
    VAR_WWW_KEPT, VAR_WWW_OPEN_TO_ALL, VAR_WWW_READ, VAR_WWW_SET,
    _archive_of_another_engine, _assert_instructor_project, _assert_normal_project, _assert_owned_by_sre,
    _assert_state_files, _info,
    _lab_hash, _operations_log, _project_dirs, _projects_of_engine, _sre, _sre_new, _sre_user, _user_public_dir,
    _with_inner_archive, OUTSIDE_THE_LAB_DIRECTORY, a_student_can_restore, no_exam)
import who_runs_lab  # noqa: E402

ENGINE = PodmanEngine()     # asked as root: its commands run as the sre account, like those of the CLI
START_TIMEOUT = 1800        # seconds: the first start pulls the image and copies it for the uid range

# its initial state writes files where an archive is not simply unpacked: in a tmpfs of a systemd
# machine (/run), on a file Podman mounts (/etc/hostname: written in place), in directories to make
FILES_SYSTEMD_LAB = PRIVILEGED_LAB.replace(
    'from SRE.lib_sre import Data0, NetScheme0, Grade0\n',
    'from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state\n').replace(
    "    _topology = {'lan': ['srv', 'client']}\n",
    "    _topology = {'lan': ['srv', 'client']}\n\n"
    "    @sre_state()\n"
    "    def initial(self):\n"
    "        for machine in ('srv', 'client'):\n"
    "            self.file(machine, '/run/sre-file', 'in /run\\n', permissions=0o600)\n"
    "            self.file(machine, '/etc/hostname', machine + '-renamed\\n')\n"
    "            self.file(machine, '/srv/new/dir/file', 'x\\n')\n")
assert 'def initial(self):' in FILES_SYSTEMD_LAB and 'sre_state\n' in FILES_SYSTEMD_LAB

# fails in its initial state, once the machines run
FAILING_LAB = NON_PRIVILEGED_LAB.replace(
    "        self.cmd('router', 'echo from-initial > /root/from_initial')",
    "        raise RuntimeError('deliberate failure after deploy')")
# its image does not exist: the deployment itself fails, after the hub is started
MISSING_IMAGE_LAB = NON_PRIVILEGED_LAB.replace(
    "_machine_specs = {'router': {}, 'client': {}}",
    "_machine_specs = {'router': {}, 'client': {'image': 'sysreseval/no-such-image-for-the-tests:0'}}")
# what a machine may be given: a start-up command, sysctls (one of an interface), variables, a limit
OPTIONS_LAB = NON_PRIVILEGED_LAB.replace(
    "_machine_specs = {'router': {}, 'client': {}}",
    """_machine_specs = {
        'router': {'exec_commands': ["echo 'started by the lab' > /root/exec_command"],
                   'sysctls': ('net.ipv4.ip_forward=0', 'net.ipv4.conf.eth0.rp_filter=2'),
                   'envs': {'LAB_VARIABLE=a value': True}, 'ulimits': {'nofile=1234:1234': True}},
        'client': {},
    }""")
# the lab with a systemd machine, which may be saved
SAVED_PRIVILEGED_LAB = PRIVILEGED_LAB.replace('title = "docker lifecycle test (privileged)"',
                                              'title = "podman lifecycle test (privileged, saved)"\n'
                                              'allow_save_restore = True')
assert 'deliberate failure' in FAILING_LAB and 'no-such-image' in MISSING_IMAGE_LAB and 'exec_commands' in OPTIONS_LAB

# A lab with a systemd machine whose own code tells who runs it: its states and its `save` hook
# write the ids of the `sre` process into a machine, its grade gives its point when the process
# is not root.  With this engine the code of a lab never runs with the rights of root.
WHO_RUNS_THE_LAB = PRIVILEGED_LAB.replace(
    'from SRE.lib_sre import Data0, NetScheme0, Grade0\n',
    'import os\nfrom SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state\n').replace(
    'title = "docker lifecycle test (privileged)"',
    'title = "podman lifecycle test (who runs the code of the lab)"\nallow_save_restore = True\n'
    'allow_user_states = True').replace(
    'class Grade(Grade0):',
    """    def _ids(self, name):
        self.cmd('client', f"echo '{os.getresuid()} {os.getresgid()}' > /root/ids_{name}")

    @sre_state()
    def initial(self):
        self._ids('initial')

    @sre_state(user_allowed=True)
    def broken(self):
        self._ids('broken')

    @sre_state(user_allowed=False)
    def save(self):
        self._ids('save')


class Grade(Grade0):""").replace(
    "        self.add_grade_element(title='dummy', grade=0, max_grade=1)",
    "        self.add_grade_element(title='not_root', grade=int(0 not in os.getresuid()), max_grade=1)\n"
    "        self.add_grade_element(title='effective', grade=int(os.geteuid() != 0), max_grade=1)")
assert 'def _ids' in WHO_RUNS_THE_LAB and "title='not_root'" in WHO_RUNS_THE_LAB and 'import os' in WHO_RUNS_THE_LAB
# its initial state fails after a machine wrote, in the shared directory and in a volume, into
# directories the sre account cannot enter
FAILING_SHARED_LAB = SHARED_LAB.replace(
    "        self.cmd('router', 'echo from-initial > /root/from_initial')",
    "        self.cmd('router', 'mkdir -p /shared/left/deep /data/left && echo x > /shared/left/deep/f && '\n"
    "                           'echo x > /data/left/f && chmod 700 /shared/left /shared/left/deep /data/left')\n"
    "        raise RuntimeError('deliberate failure after deploy')")
assert 'deliberate failure' in FAILING_SHARED_LAB and 'shared_path = True' in FAILING_SHARED_LAB
assert 'allow_save_restore = True' in SAVED_PRIVILEGED_LAB

# gw has one lab interface (eth0), so its outside interface is eth1, and a port published in a
# range of a hundred; pc1 reaches the outside through the NAT of gw
OUTSIDE_LAB = '''
from dataclasses import dataclass
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state

title = "podman lifecycle test (outside interface)"


@dataclass(slots=True)
class Data(Data0):
    @classmethod
    def generate(cls):
        return cls()


class NetScheme(NetScheme0):
    _machine_specs = {'gw': {'bridged': True, 'ports': ['184XX:80/tcp']}, 'pc1': {}}
    _topology = {'lan': ['gw', 'pc1']}

    @sre_state()
    def initial(self):
        self.cmd('gw', 'ip addr add 10.97.0.1/24 dev eth0')
        self.cmd('gw', 'iptables -t nat -A POSTROUTING -o eth1 -j MASQUERADE')
        self.cmd('pc1', 'ip addr add 10.97.0.2/24 dev eth0')
        self.cmd('pc1', 'ip route add default via 10.97.0.1')


class Grade(Grade0):
    def grade(self):
        super().grade()
        self.add_grade_element(title='dummy', grade=0, max_grade=1)
'''


# ---------------------------------------------------------------------------
# What Podman and the user manager have
# ---------------------------------------------------------------------------

def _containers(lab_hash=None):
    """`{machine: its row of podman ps}` for one project, or every container of the engine."""
    return {c['Labels'].get('name') if lab_hash else c['Names'][0]: c for c in ENGINE._containers(lab_hash)}


def _units(lab_hash=''):
    """The units of the engine (of one project) the user manager still knows, whatever their state."""
    result = ENGINE.run(['systemctl', '--user', 'list-units', '--all', '--plain', '--no-legend',
                         f'srelab-{lab_hash}*'])
    return sorted(line.split()[0] for line in result.stdout.decode().splitlines() if line.strip())


def _leftovers(lab_hash):
    """Everything that still belongs to a project: its containers, the units of its networks and
    of its interfaces, the slice of its machines, its directory."""
    directory = Path(ENGINE._network_dir(lab_hash))
    return sorted(c['Names'][0] for c in _containers(lab_hash).values()) + _units(lab_hash + '-') \
        + _units(lab_hash + '.slice') + ([str(directory)] if directory.exists() else [])


def _everything():
    directory = Path(ENGINE._network_dir())
    return (sorted(_containers()), _units(), sorted(p.name for p in directory.iterdir()) if directory.is_dir() else [])


def _archive_directories() -> list:
    """The archive directories of the host that exist; one whose entry has a suffix (`@@@day`,
    `@@@daystart`, `@@@start`) has its archives one or two levels down, which the callers read
    with ``rglob``."""
    directories = [params.split_archive_dir(entry).directory for entry in params.archive_dirs]
    return [d for d in directories if os.path.isdir(d)]


def _run(running_lab_name, machine, command):
    """`sre exec` of a shell command: ``(exit status, stdout)``."""
    r = _sre('exec', running_lab_name, machine, 'sh', '-c', command)
    return r.returncode, r.stdout


def _host_uid(lab_hash, machine):
    """The uid, on the host, of the first process of a machine (root inside it)."""
    result = ENGINE.podman(['top', ENGINE._container_name(lab_hash, machine), 'huser'])
    assert result.returncode == 0, result.stderr
    return int(result.stdout.split()[1])


def _wait_started(running_lab_name, machine):
    """The start-up work of a machine is done (it runs detached, as with Kathara)."""
    for _ in range(60):
        if _run(running_lab_name, machine, 'test -e /tmp/EOS')[0] == 0:
            return
        time.sleep(0.5)
    pytest.fail(f"{machine} never finished its start-up work")


@pytest.fixture(scope='module')
def labs_dir():
    base = next((d for d in params.authorized_src_dir if os.path.isdir(d) and os.access(d, os.W_OK)), None)
    if base is None:
        pytest.skip(f"no writable directory in params.authorized_src_dir {params.authorized_src_dir}")
    d = Path(tempfile.mkdtemp(prefix='sre-podman-tests-', dir=base))
    d.chmod(0o755)
    for name, text in (('non_privileged.py', NON_PRIVILEGED_LAB), ('privileged.py', PRIVILEGED_LAB),
                       ('shared.py', SHARED_LAB), ('ipv6.py', IPV6_LAB), ('hubs.py', HUB_LAB),
                       ('instructor.py', INSTRUCTOR_LAB), ('failing.py', FAILING_LAB),
                       ('missing_image.py', MISSING_IMAGE_LAB), ('options.py', OPTIONS_LAB),
                       ('outside.py', OUTSIDE_LAB), ('failing_privileged.py', FAILING_PRIVILEGED_LAB),
                       ('instructor_privileged.py', PRIVILEGED_INSTRUCTOR_LAB), ('keyed.py', KEYED_LAB),
                       ('privileged_saved.py', SAVED_PRIVILEGED_LAB), ('who_runs.py', WHO_RUNS_THE_LAB),
                       ('failing_shared.py', FAILING_SHARED_LAB), ('files.py', FILES_LAB),
                       ('files_systemd.py', FILES_SYSTEMD_LAB)):
        (d / name).write_text(text)
    shutil.copy(SWITCH_LAB, d / 'switch_modes.py')
    shutil.copy(CABLE_LAB, d / 'cables.py')
    for f in d.iterdir():
        f.chmod(0o644)
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def projects():
    """Registry of the projects a test creates; whatever is left is stopped and removed, so a
    failing test leaks nothing."""
    created = []
    yield created
    for running_lab_name, lab_hash in created:
        project_dir = PROJECTS / running_lab_name
        if project_dir.exists():
            user_public_dir = _user_public_dir(running_lab_name)
            _sre('stop', running_lab_name)
            shutil.rmtree(project_dir, ignore_errors=True)
            if user_public_dir is not None:
                shutil.rmtree(user_public_dir, ignore_errors=True)
        ENGINE.remove_leftovers(lab_hash, [])


def _start(projects, lab_path, *options):
    before = _project_dirs()
    r = _sre_new('start', *options, '-p', str(lab_path), timeout=START_TIMEOUT)
    assert r.returncode == 0, f"sre start failed:\n{r.stderr[-3000:]}"
    new = _project_dirs() - before
    assert len(new) == 1, f"expected exactly one new project, got {new}"
    running_lab_name = new.pop()
    lab_hash = _lab_hash(running_lab_name)
    projects.append((running_lab_name, lab_hash))
    return running_lab_name, lab_hash


def _declaring_the_engine(labs_dir, lab_file):
    """The lab *lab_file* of *labs_dir*, or where Podman is not the default engine of the host a
    copy of it that declares the engine (`container_engines`): what a start or a restore of a
    student, which cannot name it, then runs with."""
    if not DECLARED_ENGINES:
        return labs_dir / lab_file
    copy = labs_dir / f'podman_{lab_file}'
    copy.write_text((labs_dir / lab_file).read_text() + f'\n{params.lab_engines_attribute} = {DECLARED_ENGINES!r}\n')
    copy.chmod(0o644)
    return copy


def _stop(running_lab_name, lab_hash):
    r = _sre('stop', running_lab_name)
    assert r.returncode == 0, r.stderr
    assert _leftovers(lab_hash) == [], "left after sre stop"
    assert not (PROJECTS / running_lab_name).exists()


def _save(running_lab_name, save_file):
    r = _sre('save', running_lab_name, '-o', str(save_file))
    assert r.returncode == 0, r.stderr[-3000:]
    assert Path(save_file).read_bytes().startswith(params.save_file_magic)


def _restore(projects, save_file, *options):
    before = _project_dirs()
    r = _sre_new('restore', *options, str(save_file), timeout=START_TIMEOUT)
    assert r.returncode == 0, f"sre restore failed:\n{r.stderr[-3000:]}"
    new = _project_dirs() - before
    assert len(new) == 1, f"expected exactly one new project, got {new}"
    running_lab_name = new.pop()
    projects.append((running_lab_name, _lab_hash(running_lab_name)))
    return running_lab_name, _lab_hash(running_lab_name)


def _inner_archive(save_file) -> bytes:
    """The archive of the filesystems of the machines that a save file (not encrypted) holds."""
    with open(save_file, 'rb') as f:
        f.readline(), f.readline()
        with tarfile.open(fileobj=f, mode='r|') as payload:
            return next(payload.extractfile(m).read() for m in payload if m.name == params.save_kathara_name)


def _images():
    """The images of the store of the engine."""
    result = ENGINE.podman(['images', '--format', '{{.Repository}}:{{.Tag}} {{.ID}}'])
    assert result.returncode == 0, result.stderr
    return sorted(result.stdout.decode().splitlines())


# ---------------------------------------------------------------------------
# sre start / sre stop
# ---------------------------------------------------------------------------

class TestStartStop:

    def test_start_then_stop_leaves_nothing(self, labs_dir, projects):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        assert lab_hash == lab_hash_of(running_lab_name), "info.json holds the hash Kathara would give"

        containers = _containers(lab_hash)
        assert set(containers) == {'router', 'client'}
        assert all(c['State'] == 'running' for c in containers.values())
        # one hub, one plug per interface, all running; the directory of the network
        assert _units(lab_hash + '-') == [f'srelab-{lab_hash}-p-client-0.service', f'srelab-{lab_hash}-p-router-0.service',
                                          f'srelab-{lab_hash}-sw-0.service']
        assert Path(ENGINE._network_dir(lab_hash, 0), 'ctl').exists()
        # the `initial` state ran in the machine
        assert _run(running_lab_name, 'router', 'cat /root/from_initial') == (0, 'from-initial\n')

        _stop(running_lab_name, lab_hash)

    def test_the_progress_of_a_start(self, labs_dir, projects):
        """What the GUI and the web agent read on stderr."""
        r = _sre_new('start', '-p', str(labs_dir / 'non_privileged.py'), timeout=START_TIMEOUT)
        assert r.returncode == 0, r.stderr
        events = [json.loads(line) for line in r.stderr.splitlines() if line.startswith('{')]
        created = [e for e in events if e.get('phase') == 'project']
        assert len(created) == 1
        running_lab_name = created[0]['running_lab_name']
        projects.append((running_lab_name, _lab_hash(running_lab_name)))
        deploy = [e for e in events if e.get('phase') == 'deploy']
        assert deploy[0] == {'phase': 'deploy', 'status': 'start', 'total': 2}
        assert sorted(e['machine'] for e in deploy[1:-1]) == ['client', 'router']
        assert [e['current'] for e in deploy[1:-1]] == [1, 2] and deploy[-1]['status'] == 'end'

    def test_the_root_of_a_machine_is_nobody_on_the_host(self, labs_dir, projects):
        """Neither root nor the sre account: an id of the subordinate range of the account."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        assert _run(running_lab_name, 'router', 'id -u') == (0, '0\n')
        host_uid = _host_uid(lab_hash, 'router')
        assert host_uid not in (0, params.sre_uid) and host_uid > 65535, host_uid
        assert _host_uid(lab_hash, 'client') == host_uid, "one range for the machines of a project"

    def test_the_machines_of_a_project_are_in_its_slice(self, labs_dir, projects):
        """Where the web agent reads what a project uses: one cgroup per machine in the slice of
        the project, readable by root, with the files it reads; gone with the project."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        project_slice = Path(project_slices()) / f'srelab-{lab_hash}.slice'
        scopes = sorted(p.name for p in project_slice.iterdir() if p.name.startswith('libpod-')
                        and not p.name.startswith('libpod-conmon-'))
        ids = sorted(ENGINE.podman(['inspect', '--format', '{{.Id}}', ENGINE._container_name(lab_hash, machine)])
                     .stdout.decode().strip() for machine in ('router', 'client'))
        assert scopes == [f'libpod-{cid}.scope' for cid in ids]
        for scope in scopes:
            assert int((project_slice / scope / 'memory.current').read_text()) > 0
            assert 'inactive_file ' in (project_slice / scope / 'memory.stat').read_text()
            assert 'usage_usec ' in (project_slice / scope / 'cpu.stat').read_text()
        assert _units(lab_hash + '.slice') == [f'srelab-{lab_hash}.slice']
        _stop(running_lab_name, lab_hash)
        assert not project_slice.exists()

    def test_two_projects_have_two_uid_ranges(self, labs_dir, projects):
        first, first_hash = _start(projects, labs_dir / 'non_privileged.py')
        time.sleep(1)       # a running lab name holds the second of its start
        second, second_hash = _start(projects, labs_dir / 'non_privileged.py')
        ranges = {h: {c['Labels']['uid_range'] for c in _containers(h).values()} for h in (first_hash, second_hash)}
        assert all(len(r) == 1 for r in ranges.values()) and ranges[first_hash] != ranges[second_hash], ranges
        # never the first range, whose ids are those of the files of the images in the store
        assert '0' not in ranges[first_hash] | ranges[second_hash], ranges
        assert abs(_host_uid(first_hash, 'router') - _host_uid(second_hash, 'router')) >= 65536
        _stop(first, first_hash)
        # the second project is untouched by the stop of the first
        assert _run(second, 'router', 'cat /root/from_initial') == (0, 'from-initial\n')
        assert len(_units(second_hash + '-')) == 3


class TestUserNamespace:
    def test_the_first_start_after_a_boot_makes_it_again(self, labs_dir, projects):
        """The user namespace of Podman does not survive a boot, and the `sre` command cannot
        make it by itself when `docker_gid` is not the primary group of the account (`newuidmap`
        refuses): the engine has the user manager make it.  A boot is played by ending the
        pause process that holds the namespace, when no container of the engine uses it."""
        if _containers():
            pytest.skip("containers of the engine are running in the user namespace")
        assert ENGINE.podman(['info']).returncode == 0
        pid_file = Path(ENGINE._runtime_dir, 'libpod', 'tmp', 'pause.pid')
        pid = int(pid_file.read_text())
        os.kill(pid, signal.SIGKILL)
        for _ in range(50):
            if not os.path.exists(f'/proc/{pid}'):
                break
            time.sleep(0.1)
        assert not ENGINE._namespace_alive()

        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        assert ENGINE._namespace_alive() and int(pid_file.read_text()) != pid
        assert _run(running_lab_name, 'router', 'cat /root/from_initial') == (0, 'from-initial\n')
        _stop(running_lab_name, lab_hash)


class TestMachine:
    """A machine is what Kathara makes on Docker."""

    def test_as_kathara_starts_it(self, labs_dir, projects):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        _wait_started(running_lab_name, 'router')
        rc, out = _run(running_lab_name, 'router', '; '.join([
            'hostname', 'cat /etc/hosts', 'echo "resolv.conf: $(wc -c < /etc/resolv.conf) bytes"',
            'echo "ip_forward=$(cat /proc/sys/net/ipv4/ip_forward)"',
            'echo "rp_filter=$(cat /proc/sys/net/ipv4/conf/all/rp_filter)$(cat /proc/sys/net/ipv4/conf/eth0/rp_filter)"',
            'echo "icmp_ratelimit=$(cat /proc/sys/net/ipv4/icmp_ratelimit)"',
            'echo "disable_ipv6=$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6)$(cat /proc/sys/net/ipv6/conf/eth0/disable_ipv6)"',
            'echo "pids.max=$(cat /sys/fs/cgroup/pids.max)"',
            f'echo "lab=${params.sre_name_env_variable}"',
            'echo "eth0: $(cat /sys/class/net/eth0/operstate) $(cat /sys/class/net/eth0/mtu)"',
            'test -c /dev/net/tun && echo tun', 'test -d /shared && test -d /hosthome && echo image-volumes',
            'test -w /proc/sys/net/ipv4/ip_forward || echo "proc/sys read-only"',
        ]))
        assert rc == 0, out
        lines = out.splitlines()
        assert lines[0] == 'router'
        assert lines[1:4] == ['127.0.0.1 localhost', '::1 localhost', '127.0.1.1 router']
        assert lines[4:] == [
            'resolv.conf: 0 bytes', 'ip_forward=1', 'rp_filter=00', 'icmp_ratelimit=0', 'disable_ipv6=11',
            'pids.max=max', f'lab={params.get_abbreviated_lab_name_from_running_lab_name(running_lab_name)}',
            'eth0: up 1500', 'tun', 'image-volumes',
            'proc/sys read-only',       # as under Docker: the states remount it (REMOUNT_PROC_SYS_CMD)
        ], out

    def test_an_ordinary_user_pings_and_binds_port_80(self, labs_dir, projects):
        """Docker sets both sysctls by itself; the engine does it."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        rc, out = _run(running_lab_name, 'router', "setpriv --reuid 65534 --regid 65534 --clear-groups sh -c '"
                                                   "ping -c 1 -W 1 -q 127.0.0.1 >/dev/null && echo ping; "
                                                   "python3 -c \"import socket; socket.socket().bind((str(), 80))\" && echo bind'")
        assert (rc, out) == (0, 'ping\nbind\n')

    def test_the_options_of_a_machine(self, labs_dir, projects):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'options.py')
        _wait_started(running_lab_name, 'router')
        rc, out = _run(running_lab_name, 'router', '; '.join([
            'cat /root/exec_command', 'cat /var/log/startup.log', 'cat /proc/sys/net/ipv4/ip_forward',
            'cat /proc/sys/net/ipv4/conf/eth0/rp_filter', 'echo "$LAB_VARIABLE"', 'ulimit -n']))
        assert (rc, out.splitlines()) == (0, ['started by the lab', "++ echo 'started by the lab' > /root/exec_command",
                                              '0', '2', 'a value', '1234']), out
        # the other machine keeps the defaults
        assert _run(running_lab_name, 'client', 'cat /proc/sys/net/ipv4/ip_forward') == (0, '1\n')

    def test_sysctls_are_writable_after_the_remount_of_the_states(self, labs_dir, projects):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        rc, out = _run(running_lab_name, 'router', f'{REMOUNT_PROC_SYS_CMD} && sysctl -w net.ipv4.ip_forward=1 '
                                                   '&& sysctl -w net.ipv4.ip_forward=0 && cat /proc/sys/net/ipv4/ip_forward')
        assert rc == 0 and out.strip().endswith('0'), out

    def test_ipv6_follows_the_lab(self, labs_dir, projects):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'ipv6.py')
        flag = 'cat /proc/sys/net/ipv6/conf/all/disable_ipv6 /proc/sys/net/ipv6/conf/eth0/disable_ipv6'
        assert _run(running_lab_name, 'r', flag) == (0, '0\n0\n')
        assert _run(running_lab_name, 'h4', flag) == (0, '1\n1\n')
        assert _run(running_lab_name, 'r', 'cat /proc/sys/net/ipv6/conf/all/forwarding')[1] == '1\n'
        for _ in range(10):     # duplicate address detection
            rc, out = _run(running_lab_name, 'h', 'ping -6 -c 1 -W 1 fd00:1::1')
            if rc == 0:
                break
            time.sleep(1)
        assert rc == 0, out


# ---------------------------------------------------------------------------
# Networks
# ---------------------------------------------------------------------------

def _sees_traffic(running_lab_name, sniffer, interface, source, source_ip, dest_ip):
    """True when *sniffer* captures on *interface* an echo request *source* sends to *dest_ip*
    (tcpdump ends with status 0 at the first one, `timeout` with 124 when none came)."""
    assert _run(running_lab_name, source, f'ping -c 1 -W 2 {dest_ip}')[0] == 0, f"{source_ip} does not reach {dest_ip}"
    capture = subprocess.Popen(
        [sys.executable, '-W', 'ignore', str(SRE_PY), 'exec', running_lab_name, sniffer, 'sh', '-c',
         f"timeout 10 tcpdump -n -i {interface} -c 1 "
         f"'icmp[icmptype] == icmp-echo and src host {source_ip} and dst host {dest_ip}' >/dev/null 2>&1"],
        env=dict(os.environ, LOGNAME='root'), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(3)   # tcpdump is listening
    _run(running_lab_name, source, f'ping -c 8 -i 0.5 -w 5 {dest_ip}')
    code = capture.wait(timeout=60)
    assert code in (0, 124), f"capture on {interface} failed: status {code}"
    return code == 0


class TestHub:
    def test_a_third_machine_sees_the_traffic_of_two_others(self, labs_dir, projects):
        """Every network is a hub: two networks, two switches, the frames of each on its own."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'hubs.py')
        assert [u for u in _units(lab_hash + '-') if '-sw-' in u] == [f'srelab-{lab_hash}-sw-0.service',
                                                                      f'srelab-{lab_hash}-sw-1.service']
        assert _sees_traffic(running_lab_name, 'c', 'eth0', 'a', '10.98.1.1', '10.98.1.2')
        assert _sees_traffic(running_lab_name, 'c', 'eth1', 'a', '10.98.2.1', '10.98.2.2')
        # the two networks are apart: nothing of net2 on the interface of net1
        assert not _sees_traffic(running_lab_name, 'c', 'eth0', 'a', '10.98.2.1', '10.98.2.2')

    def test_a_hub_carries_large_frames(self, labs_dir, projects):
        """A lab may raise the MTU of its links (VXLAN, MPLS): frames of 9000 bytes cross a hub
        (`vde_switch` of Debian loses everything above 1500, which is why the hub is not one)."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'hubs.py')
        for machine in ('a', 'b'):
            assert _run(running_lab_name, machine, 'ip link set dev eth0 mtu 9000')[0] == 0
        for payload in (1472, 1473, 4000, 8972):    # 8972 + 28 = an IP packet of 9000 bytes
            rc, out = _run(running_lab_name, 'a', f'ping -c 2 -i 0.2 -W 2 -M do -s {payload} 10.98.1.2')
            assert rc == 0, f"payload {payload}:\n{out}"

    def test_the_mac_address_of_the_lab(self, labs_dir, projects):
        lab = labs_dir / 'mac.py'
        lab.write_text(NON_PRIVILEGED_LAB.replace(
            "    _topology = {'lan': ['router', 'client']}",
            "    _topology = {'lan': ['router', 'client']}\n\n"
            "    def __init__(self, data, running_lab_name):\n"
            "        super().__init__(data=data, running_lab_name=running_lab_name)\n"
            "        self.get_machine('router').net_adapters[self.get_network('lan')].mac = '02-00-5E-00-53-01'\n"))
        lab.chmod(0o644)
        running_lab_name, lab_hash = _start(projects, lab)
        assert _run(running_lab_name, 'router', 'cat /sys/class/net/eth0/address') == (0, '02:00:5e:00:53:01\n')


# ---------------------------------------------------------------------------
# Commands on a running project
# ---------------------------------------------------------------------------

class TestCommands:

    def test_exec_gives_the_outputs_and_the_status(self, labs_dir, projects):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        r = _sre('exec', running_lab_name, 'router', 'sh', '-c', 'echo out; echo err >&2; exit 3')
        assert (r.returncode, r.stdout, r.stderr) == (3, 'out\n', 'err\n')
        r = _sre('exec', running_lab_name, 'nobody', 'true')
        assert r.returncode == 1 and 'device nobody is unknown' in r.stderr

    def test_the_files_of_the_image_keep_their_owners(self, labs_dir, projects):
        """In the first uid range of the account the files of an image owned by the user or the
        group of id 1 (`daemon`: the at spool) were root's, and `at` failed for the first
        project of a host: no project is given that range."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        rc, out = _run(running_lab_name, 'router',
                       "stat -c '%U:%G %n' /var/spool/cron/atjobs /var/spool/cron/atspool /usr/bin/at /etc/at.deny"
                       " && atq && echo true | at now + 2 days 2>&1 && atq | wc -l")
        assert rc == 0, out
        assert out.splitlines()[:4] == ['daemon:daemon /var/spool/cron/atjobs', 'daemon:daemon /var/spool/cron/atspool',
                                        'daemon:daemon /usr/bin/at', 'root:daemon /etc/at.deny'], out
        assert out.splitlines()[-1] == '1', out

    def test_the_owner_of_the_files_a_state_writes(self, labs_dir, projects):
        """A file of root is not given to root by a command of its own (the archive it comes in
        says so, also where a file of another user was); any other owner is."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'files.py')
        _assert_state_files(running_lab_name)

    def test_a_terminal(self, labs_dir, projects):
        """`sre connect` in a pseudo-terminal: the shell of the machine, with a terminal type."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        master, slave = pty.openpty()
        process = subprocess.Popen([sys.executable, '-W', 'ignore', str(SRE_PY), 'connect', running_lab_name, 'router'],
                                   stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
                                   env=dict(os.environ, LOGNAME='root', TERM='vt100'))
        os.close(slave)
        output, sent, deadline = b'', False, time.monotonic() + 90
        try:
            while time.monotonic() < deadline:
                if not sent and (b'# ' in output or b'$ ' in output):
                    os.write(master, b'echo "tty=$(tty) term=$TERM host=$(hostname) sum=$((6*7))"; exit\r')
                    sent = True
                if select.select([master], [], [], 0.5)[0]:
                    try:
                        data = os.read(master, 4096)
                    except OSError:     # the terminal is closed: the session ended
                        break
                    if not data:
                        break
                    output += data
                elif process.poll() is not None:
                    break
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()
            os.close(master)
        text = output.decode(errors='replace')
        assert sent, f"no prompt:\n{text}"
        assert 'tty=/dev/pts/' in text and 'term=xterm host=router sum=42' in text, text
        assert process.returncode == 0, text

    def test_a_state_and_an_evaluation(self, labs_dir, projects, no_exam):
        """Commands, a file written by a state and the tests of an evaluation, as root and as a
        student (`sre --user`: the path of sre-wrapper)."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'instructor.py')
        r = _sre('state', running_lab_name, 'final')
        assert r.returncode == 0, r.stderr
        assert _run(running_lab_name, 'router', 'cat /root/state; cat /root/solution; stat -c "%U:%G %a" /root/solution') == (
            0, 'final\nthe solution\nroot:root 644\n')
        r = _sre('eval', running_lab_name)
        assert r.returncode == 0, r.stderr
        assert [e['max_grade'] for e in json.loads(r.stdout)['grades']] == [1]
        assert 'Traceback' not in r.stderr and 'ERROR' not in r.stderr.upper().replace('STDERR', ''), r.stderr

        r = _sre_user('state', running_lab_name, 'broken')
        assert r.returncode == 0, r.stderr
        assert _run(running_lab_name, 'router', 'cat /root/state') == (0, 'broken\n')
        r = _sre_user('eval', running_lab_name)
        assert r.returncode == 0, r.stderr

    def test_the_result_of_a_test_reaches_the_grade(self, labs_dir, projects):
        """A lab whose grade reads a file of the machine: the output and the status of the test."""
        lab = labs_dir / 'graded.py'
        lab.write_text(NON_PRIVILEGED_LAB.replace(
            "        self.add_grade_element(title='dummy', grade=0, max_grade=1)",
            "        out, code = self.test('router', 'cat /root/from_initial; exit 7', default_value='', default_code=0)\n"
            "        self.add_grade_element(title='file', grade=2 if (out.strip(), code) == ('from-initial', 7) else 0,\n"
            "                               max_grade=2)"))
        lab.chmod(0o644)
        running_lab_name, lab_hash = _start(projects, lab)
        r = _sre('eval', running_lab_name)
        assert r.returncode == 0, r.stderr
        assert [(e['grade'], e['max_grade']) for e in json.loads(r.stdout)['grades']] == [(2, 2)], r.stderr[-2000:]

    def test_eval_all(self, labs_dir, projects):
        """`sre eval-all` calls the engine with the effective uid lowered only."""
        if _project_dirs():
            pytest.skip("sre eval-all would evaluate projects that are not the test's")
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        r = _sre('eval-all', '--no-display-grades')
        assert r.returncode == 0, r.stderr
        assert 'Traceback' not in r.stderr, r.stderr
        archives = [p for d in _archive_directories() for p in Path(d).rglob(f'*{running_lab_name}*')]
        assert archives, f"no archive of the evaluation in {params.archive_dirs}:\n{r.stderr[-2000:]}"


# ---------------------------------------------------------------------------
# shared/ and volumes
# ---------------------------------------------------------------------------

class TestSharedDirectories:
    def test_files_of_a_machine_belong_to_nobody_and_stop_removes_them(self, labs_dir, projects):
        """Under Docker these files are root's.  Here a setuid file left in shared/ belongs to a
        subordinate uid: running it on the host gives neither root nor the sre account."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'shared.py')
        rc, out = _run(running_lab_name, 'router', ROOT_OWNED_DIRS_CMD + ' && cp /bin/true /shared/suid && chmod 4755 /shared/suid')
        assert rc == 0, out
        user_public_dir = _user_public_dir(running_lab_name)
        shared = user_public_dir / params.shared_dir_name
        volume = Path(params.private_mount_dir(running_lab_name)) / 'data'
        host_uid = _host_uid(lab_hash, 'router')
        for path in (shared / 'rep_root' / 'f', volume / 'rep_root' / 'f', shared / 'suid'):
            assert path.stat().st_uid == host_uid, path
        assert host_uid not in (0, params.sre_uid)
        # the other way: a file of the host in shared/ is readable in the machine
        (shared / 'from_host').write_text('hello\n')
        assert _run(running_lab_name, 'client', 'cat /shared/from_host') == (0, 'hello\n')

        _stop(running_lab_name, lab_hash)
        assert not user_public_dir.exists(), "user public dir left after sre stop"

    def test_a_failed_start_removes_what_a_machine_left(self, labs_dir):
        """The start has dropped root for good when its initial state fails.  What a machine
        wrote in shared/ and in a volume belongs to a uid of the machine, in directories the sre
        user may not enter: the engine removes it from inside the user namespace of the account."""
        before, projects_before = _everything(), _project_dirs()
        public_before = sorted(p.name for p in Path(params.sre_user_public_dir).iterdir())
        r = _sre_new('start', '-p', str(labs_dir / 'failing_shared.py'), timeout=START_TIMEOUT)
        assert r.returncode != 0 and 'deliberate failure after deploy' in r.stderr, r.stderr[-3000:]
        assert _everything() == before and _project_dirs() == projects_before
        assert sorted(p.name for p in Path(params.sre_user_public_dir).iterdir()) == public_before, \
            "the public directory of the failed project was left"

    def test_wipe(self, labs_dir, projects):
        """`sre wipe --engine podman` removes every project of Podman and every machine of its
        store: the test only runs when there is none but its own.  The projects of the other
        engines go on (`test_both_engines_lifecycle.py`)."""
        others = _projects_of_engine(params.container_engine_podman) | set(_containers())
        if others:
            pytest.skip(f"sre wipe would remove projects that are not the test's: {sorted(others)}")
        running_lab_name, lab_hash = _start(projects, labs_dir / 'shared.py')
        assert _run(running_lab_name, 'router', ROOT_OWNED_DIRS_CMD)[0] == 0
        user_public_dir = _user_public_dir(running_lab_name)
        r = _sre('wipe', '--engine', params.container_engine_podman)
        assert r.returncode == 0, r.stderr
        assert _everything() == ([], [], [])
        assert not (PROJECTS / running_lab_name).exists() and not user_public_dir.exists()


# ---------------------------------------------------------------------------
# Switches and managed switches
# ---------------------------------------------------------------------------

def _ping(running_lab_name, machine, address):
    return _run(running_lab_name, machine, f'ping -c 2 -w 4 {address}')[0] == 0


def _switches(lab_hash):
    """The networks of a project that are not hubs, with their mode, as the engine left them."""
    path = Path(ENGINE._network_dir(lab_hash), 'networks.json')
    return {name: entry['mode'] for name, entry in json.loads(path.read_text()).items()} if path.exists() else {}


class TestSwitchModes:
    """The Podman counterpart of `TestSwitchModes` of the Docker tests, on the same lab
    (`tests/labs/switch_test_lab.py`)."""

    def test_restore_keeps_the_declared_switch_configuration(self, labs_dir, projects, tmp_path, no_exam):
        """A save file gives back the types of switch and the declared VLANs; what was changed
        on the console afterwards is not saved."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'switch_modes.py')
        r = _sre('state', running_lab_name, 'move')
        assert r.returncode == 0, r.stderr
        assert _ping(running_lab_name, 'pc1', PC2)

        _save(running_lab_name, tmp_path / 'switches.sre')
        restored, restored_hash = _restore(projects, tmp_path / 'switches.sre')
        assert _switches(restored_hash) == _switches(lab_hash) != {}
        assert _ping(restored, 'pc1', PC3), "restore() configured the addresses again, pc3 is in VLAN 10"
        assert not _ping(restored, 'pc1', PC2), "pc2 is back in its declared VLAN 20"
        r = _sre('exec', restored, 'lan', 'vlan/print')
        assert r.returncode == 0 and 'VLAN 0020' in r.stdout, (r.stdout, r.stderr)
        _stop(restored, restored_hash)
        _stop(running_lab_name, lab_hash)

    def test_only_a_hub_shows_the_traffic_to_a_third_machine(self, labs_dir, projects):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'switch_modes.py')
        # hub: pc2 sees what srv sends to pc3
        assert _sees_traffic(running_lab_name, 'pc2', 'eth1', 'srv', OLD_SRV, OLD_PC3), "a hub floods every frame"
        # plain switch: pc1 captures what r1 sends to it (the capture works there), not what r1 sends to srv
        assert _sees_traffic(running_lab_name, 'pc1', 'eth1', 'r1', DMZ_R1, DMZ_PC1)
        assert not _sees_traffic(running_lab_name, 'pc1', 'eth1', 'r1', DMZ_R1, DMZ_SRV), \
            "a switch sends a frame to its destination only"
        # managed switch, the three PCs in VLAN 10: the same inside a VLAN
        r = _sre('state', running_lab_name, 'move')
        assert r.returncode == 0, r.stderr
        assert _sees_traffic(running_lab_name, 'pc3', 'eth0', 'pc1', PC1, PC3)
        assert not _sees_traffic(running_lab_name, 'pc3', 'eth0', 'pc1', PC1, PC2), \
            "a managed switch is a switch inside a VLAN"
        _stop(running_lab_name, lab_hash)

    def test_modes_vlans_console_and_states(self, labs_dir, projects, no_exam):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'switch_modes.py')
        assert _switches(lab_hash) == {'lan': 'managed', 'dmz': 'switch', 'closed': 'managed', 'hid': 'managed'}
        assert _info(running_lab_name)['switches'] == [
            {'name': 'lan', 'mode': 'managed', 'allow_connection': True},
            {'name': 'dmz', 'mode': 'switch', 'allow_connection': True},
            {'name': 'closed', 'mode': 'managed', 'allow_connection': False},
            {'name': 'old', 'mode': 'hub', 'allow_connection': True},
        ]
        # one IP subnet: only the VLANs separate pc2 (VLAN 20) from pc1 and pc3 (VLAN 10)
        assert _ping(running_lab_name, 'pc1', PC3), "pc1 and pc3 are both in VLAN 10"
        assert not _ping(running_lab_name, 'pc1', PC2), "pc2 is in VLAN 20"
        if _run(running_lab_name, 'r1', 'ip link show eth0.10')[0] == 0:    # the 8021q module of the host
            assert _ping(running_lab_name, 'pc1', R1_VLAN10), "r1 reaches VLAN 10 tagged on its trunk port"

        # the console, for a privileged user; the ports read as the grading code reads them
        r = _sre('exec', running_lab_name, 'lan', 'vlan/print')
        assert r.returncode == 0 and 'VLAN 0010' in r.stdout and 'VLAN 0020' in r.stdout, (r.stdout, r.stderr)
        r = _sre('exec', running_lab_name, 'lan', 'vlan/create', '10')
        assert r.returncode == 17 and 'error:' in r.stderr, (r.returncode, r.stderr)
        r = _sre('exec', running_lab_name, 'dmz', 'vlan/print')
        assert r.returncode == 1 and 'device dmz is a switch: it has no console' in r.stderr, r.stderr
        r = _sre('exec', running_lab_name, 'lan', 'port/allprint')
        assert r.returncode == 0 and 'kathara pc1:eth0' in r.stdout and 'kathara r1:eth0' in r.stdout, r.stdout
        ports = ENGINE.switch_ports(lab_hash, 'lan')
        by_endpoint = {port['endpoints'][0]: (number, port['vlan'], port['tagged_vlans'])
                       for number, port in ports.items() if port['endpoints']}
        assert by_endpoint == {'pc1:eth0': (1, 10, []), 'pc2:eth0': (2, 20, []), 'pc3:eth0': (3, 10, []),
                               'r1:eth0': (4, 0, [10, 20])}, ports

        # the console, for a student: the commands of the allow-list only
        r = _sre_user('connect', running_lab_name, 'lan', input='vlan/print\nport/remove 1\nshutdown\nexit\n')
        assert r.returncode == 0, r.stderr
        assert 'VLAN 0010' in r.stdout, r.stdout
        assert "command 'port/remove' is not allowed" in r.stderr, r.stderr
        assert "command 'shutdown' is not allowed" in r.stderr, r.stderr
        r = _sre('exec', running_lab_name, 'lan', 'port/print')
        assert r.returncode == 0 and 'pc1:eth0' in r.stdout, "the refused commands did not reach the switch"
        r = _sre_user('connect', running_lab_name, 'closed', input='vlan/print\n')
        assert r.returncode == 1 and 'connection to device closed is not allowed' in r.stderr, r.stderr
        r = _sre_user('connect', running_lab_name, 'hid', input='vlan/print\n')
        assert r.returncode == 1 and 'device hid is unknown' in r.stderr, r.stderr
        # what no user may send, whoever asks
        r = _sre('exec', running_lab_name, 'lan', 'shutdown')
        assert r.returncode == 1 and 'Operation not permitted' in r.stderr, (r.returncode, r.stderr)

        # a state runs a switch command: pc2 joins VLAN 10; the grade reads the switch
        def grades():
            r = _sre('eval', running_lab_name)
            assert r.returncode == 0, r.stderr
            return {g['title']: g['grade'] for g in json.loads(r.stdout)['grades']}

        assert grades() == {'pc2 in the VLAN of pc1': 0, 'pc1 reaches pc2': 0}
        r = _sre_user('state', running_lab_name, 'move')
        assert r.returncode == 0, r.stderr
        # asked twice: the evaluation has just looked for pc2 from pc1 and found nobody, and a
        # packet sent while that resolution is still pending fails with it (the Docker file does
        # the same; seen here once the states of this engine got faster)
        assert _ping(running_lab_name, 'pc1', PC2) or _ping(running_lab_name, 'pc1', PC2), \
            "the state moved the port of pc2 to VLAN 10"
        assert grades() == {'pc2 in the VLAN of pc1': 1, 'pc1 reaches pc2': 1}
        r = _sre('state', running_lab_name, 'back')
        assert r.returncode == 0, r.stderr
        assert not _ping(running_lab_name, 'pc1', PC2)
        _stop(running_lab_name, lab_hash)

    def test_switches_carry_large_frames(self, labs_dir, projects):
        """The switch program of SRE has the frame buffer of the Kathara network plugin: an MTU
        of 9000 crosses a plain switch and, inside a VLAN, a managed one."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'switch_modes.py')
        for machine, interface in (('r1', 'eth1'), ('srv', 'eth0'), ('pc1', 'eth0'), ('pc3', 'eth0')):
            assert _run(running_lab_name, machine, f'ip link set dev {interface} mtu 9000')[0] == 0
        for payload in (1472, 4000, 8972):
            rc, out = _run(running_lab_name, 'r1', f'ping -c 2 -i 0.2 -W 2 -M do -s {payload} {DMZ_SRV}')
            assert rc == 0, f"plain switch, payload {payload}:\n{out}"
            rc, out = _run(running_lab_name, 'pc1', f'ping -c 2 -i 0.2 -W 2 -M do -s {payload} {PC3}')
            assert rc == 0, f"managed switch, payload {payload}:\n{out}"


@pytest.mark.skipif(ENGINE.why_no_cable() is not None, reason=f"no cable on this host: {ENGINE.why_no_cable()}")
class TestCable:
    """The Podman counterpart of `TestCable` of the Docker tests, on the same lab
    (`tests/labs/cable_test_lab.py`)."""

    @staticmethod
    def _carriers(running_lab_name, *ends, expected, timeout=5):
        """Wait until the interfaces *ends*, `(machine, interface)`, have the *expected* carriers; the
        ones they have at the end."""
        deadline = time.monotonic() + timeout
        while True:
            seen = ['LOWER_UP' in _run(running_lab_name, machine, f'ip -o link show dev {interface}')[1]
                    for machine, interface in ends]
            if seen == expected or time.monotonic() > deadline:
                return seen
            time.sleep(0.1)

    def test_each_end_sees_the_other_one(self, labs_dir, projects):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'cables.py')
        assert _switches(lab_hash) == {'wan': 'cable'}
        assert [network['name'] for network in _info(running_lab_name)['switches']] == ['wan', 'back', 'lan1']
        ends = (('r1', 'eth1'), ('r2', 'eth0'), ('r1', 'eth2'))     # wan, wan, back
        assert self._carriers(running_lab_name, *ends, expected=[True, True, True]) == [True, True, True]
        r = _sre('eval', running_lab_name)
        assert r.returncode == 0 and [g['grade'] for g in json.loads(r.stdout)['grades']] == [1, 1, 1, 1], r.stdout

        r = _sre('state', running_lab_name, 'cut')                  # both interfaces of r2 down
        assert r.returncode == 0, r.stderr
        assert self._carriers(running_lab_name, *ends, expected=[False, False, True]) == [False, False, True]
        r = _sre('state', running_lab_name, 'mend')
        assert r.returncode == 0, r.stderr
        assert self._carriers(running_lab_name, *ends, expected=[True, True, True]) == [True, True, True]
        assert _ping(running_lab_name, 'r1', '10.97.0.2'), "the cable carries the frames again"

        assert _run(running_lab_name, 'r1', 'ip link set eth1 down')[0] == 0    # the other way
        assert self._carriers(running_lab_name, ('r2', 'eth0'), expected=[False]) == [False]
        assert _run(running_lab_name, 'r1', 'ip link set eth1 up')[0] == 0
        assert self._carriers(running_lab_name, ('r2', 'eth0'), expected=[True]) == [True]

        # a machine that is gone: the cable held its interface, and lets go of it
        assert ENGINE.run(['podman', 'kill', f'sre_{lab_hash}_r2']).returncode == 0
        rest = (('r1', 'eth1'), ('r1', 'eth2'))
        assert self._carriers(running_lab_name, *rest, expected=[False, True]) == [False, True]
        assert not _ping(running_lab_name, 'r1', '10.97.0.2')
        _stop(running_lab_name, lab_hash)

    def test_large_frames(self, labs_dir, projects):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'cables.py')
        assert _run(running_lab_name, 'r1', 'ip link set eth1 mtu 9000')[0] == 0
        assert _run(running_lab_name, 'r2', 'ip link set eth0 mtu 9000')[0] == 0
        for payload in (1472, 4000, 8972):
            rc, out = _run(running_lab_name, 'r1', f'ping -c 2 -i 0.2 -W 2 -M do -s {payload} 10.97.0.2')
            assert rc == 0, f"payload {payload}:\n{out}"
        _stop(running_lab_name, lab_hash)

    def test_a_restored_project_has_its_cable(self, labs_dir, projects, tmp_path, no_exam):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'cables.py')
        _save(running_lab_name, tmp_path / 'cables.sre')
        restored, restored_hash = _restore(projects, tmp_path / 'cables.sre')
        assert _switches(restored_hash) == _switches(lab_hash) == {'wan': 'cable'}
        assert _ping(restored, 'r1', '10.97.0.2')
        r = _sre('state', restored, 'cut')
        assert r.returncode == 0, r.stderr
        rest = (('r1', 'eth1'), ('r1', 'eth2'))
        assert self._carriers(restored, *rest, expected=[False, True]) == [False, True]
        # the cable of the project that was saved is another one
        assert self._carriers(running_lab_name, ('r1', 'eth1'), expected=[True]) == [True]
        _stop(restored, restored_hash)
        _stop(running_lab_name, lab_hash)


# ---------------------------------------------------------------------------
# The outside interface
# ---------------------------------------------------------------------------

class _Listener:
    """A TCP service of the host answering `hello`, on *address* and a port the system gives."""

    def __init__(self, address):
        self._socket = socket.socket()
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.bind((address, 0))
        self._socket.listen(8)
        self.port = self._socket.getsockname()[1]
        self.peers = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                connection, peer = self._socket.accept()
            except OSError:
                return
            self.peers.append(peer[0])
            with connection:
                connection.sendall(b'hello\n')

    def close(self):
        self._socket.close()


def _greeting(running_lab_name, machine, address, port):
    """What *machine* reads from *address*:*port* (`hello` from a listener above, '' when closed)."""
    return _run(running_lab_name, machine,
                f"timeout 4 bash -c 'exec 3<>/dev/tcp/{address}/{port} && head -c 5 <&3' 2>/dev/null")[1]


class TestOutsideInterface:
    @pytest.fixture
    def listeners(self):
        everywhere, loopback = _Listener('0.0.0.0'), _Listener('127.0.0.1')
        yield everywhere, loopback
        everywhere.close()
        loopback.close()

    def test_as_the_bridge_of_docker_from_inside(self, labs_dir, projects):
        """The interface after the lab interfaces, with the address and the default route a
        container gets on Docker's bridge; no IPv6, the MTU of a bridge; the files Kathara
        leaves plain are plain files."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'outside.py')
        _wait_started(running_lab_name, 'gw')
        host = params.sre_host_ip
        rc, out = _run(running_lab_name, 'gw', '; '.join([
            'ip -4 -o addr show dev eth1 | tr -s " " | cut -d" " -f2-4', 'ip route show default',
            'cat /sys/class/net/eth1/mtu', 'cat /proc/sys/net/ipv6/conf/eth1/disable_ipv6',
            # (a host whose kernel has the gre or bonding modules shows their own devices in every machine)
            'ls -d /sys/class/net/eth* | tr "\\n" " "; echo', 'echo "resolv.conf: $(wc -c < /etc/resolv.conf)"',
            'grep -c " /etc/resolv.conf \\| /etc/hosts " /proc/self/mountinfo', 'tail -1 /etc/hosts']))
        assert out.splitlines() == [
            # the address after the host's: Docker's bridge, or an interface of the host's own
            f'eth1 inet {ipaddress.IPv4Address(host) + 1}/16', f'default via {host} dev eth1 ', '1500', '1',
            '/sys/class/net/eth0 /sys/class/net/eth1 ',
            'resolv.conf: 0', '0', '127.0.1.1 gw'], out
        # what the labs do on a gateway: the route exists already, as under Docker
        rc, out = _run(running_lab_name, 'gw', f'ip route add 0.0.0.0/0 via {host} 2>&1')
        assert rc != 0 and 'File exists' in out
        _stop(running_lab_name, lab_hash)

    def test_the_host_and_beyond(self, labs_dir, projects, listeners):
        """The host answers at `sre_host_ip` (the X11 displays, a capture sent to the host), its
        services bound to its loopback only do not; a machine behind the gateway reaches the
        same through the gateway's NAT."""
        everywhere, loopback = listeners
        running_lab_name, lab_hash = _start(projects, labs_dir / 'outside.py')
        host = params.sre_host_ip
        assert _greeting(running_lab_name, 'gw', host, everywhere.port) == 'hello'
        assert _greeting(running_lab_name, 'gw', host, loopback.port) == '', "a loopback-only service of the host is open"
        assert _run(running_lab_name, 'gw', f'ping -c 1 -W 2 {host}')[0] == 0
        assert _ping(running_lab_name, 'pc1', '10.97.0.1')
        assert _greeting(running_lab_name, 'pc1', host, everywhere.port) == 'hello', "through the NAT of the gateway"
        assert _greeting(running_lab_name, 'pc1', host, loopback.port) == ''
        assert len(everywhere.peers) == 2 and loopback.peers == []
        _stop(running_lab_name, lab_hash)
        assert ENGINE.run(['pgrep', '-u', str(params.sre_uid), '-c', 'pasta']).stdout.strip() == b'0'

    def test_a_published_port(self, labs_dir, projects):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'outside.py')
        (published,) = next(m for m in _info(running_lab_name)['machines'] if m['name'] == 'gw')['ports']
        port = int(published.split(':')[0])
        assert 18400 <= port <= 18499 and published.endswith(':80/tcp'), published
        assert _run(running_lab_name, 'gw', 'cd /tmp && (nohup python3 -m http.server 80 >/dev/null 2>&1 &) ; sleep 1')[0] == 0
        with urllib.request.urlopen(f'http://127.0.0.1:{port}/', timeout=5) as answer:
            assert answer.status == 200
        _stop(running_lab_name, lab_hash)
        with pytest.raises(OSError):
            urllib.request.urlopen(f'http://127.0.0.1:{port}/', timeout=2)


# ---------------------------------------------------------------------------
# Privileged machines (systemd)
# ---------------------------------------------------------------------------

def _left_running():
    """The processes of the uids of the machines (the subordinate ids of the account)."""
    first = int(ENGINE.podman(['unshare', 'awk', '$1 == 1 {print $2}', '/proc/self/uid_map']).stdout.split()[0])
    listing = subprocess.run(['ps', '-eo', 'uid=,args='], capture_output=True, text=True).stdout
    return [line.strip()[:80] for line in listing.splitlines() if int(line.split()[0]) >= first]


class TestPrivilegedMachines:
    def test_a_systemd_machine(self, labs_dir, projects):
        """`privileged` is a rootless container too: systemd runs, its services answer as soon
        as `sre start` returns, and nothing of the host is given."""
        if not params.allow_privileged_machines:
            pytest.skip("params.allow_privileged_machines is False")
        running_lab_name, lab_hash = _start(projects, labs_dir / 'privileged.py')
        assert {name: c['State'] for name, c in _containers(lab_hash).items()} == {'srv': 'running', 'client': 'running'}
        # no wait here: the deployment returned once systemd answered; its boot may still go on,
        # as with Docker
        rc, out = _run(running_lab_name, 'srv', 'systemctl is-system-running')
        assert out.strip() in ('initializing', 'starting', 'running', 'degraded'), out
        rc, out = _run(running_lab_name, 'srv', 'systemctl is-system-running --wait; cat /proc/1/comm; ls /tmp/EOS')
        assert out.splitlines()[0] in ('running', 'degraded') and out.splitlines()[1:] == ['systemd', '/tmp/EOS'], out
        rc, out = _run(running_lab_name, 'srv', 'systemctl start ssh && systemctl is-active ssh && journalctl -q --no-pager -u ssh | wc -l')
        assert rc == 0 and out.splitlines()[0] == 'active' and int(out.splitlines()[1]) > 0, out
        # every capability inside, a writable /proc/sys without the remount of the plain machines...
        rc, out = _run(running_lab_name, 'srv', 'grep CapEff /proc/1/status | cut -f2; sysctl -w net.ipv4.ip_forward=0 && '
                                                'sysctl -w net.ipv4.conf.all.src_valid_mark=1 >/dev/null && cat /proc/sys/net/ipv4/ip_forward')
        assert rc == 0 and out.splitlines()[0].endswith('ffffffffff') and out.splitlines()[-1] == '0', out
        # ... and nothing of the host: its root is an ordinary uid, the kernel's own settings are out of reach
        host_uid = _host_uid(lab_hash, 'srv')
        assert host_uid not in (0, params.sre_uid) and host_uid > 65535
        assert _run(running_lab_name, 'srv', 'sysctl -w kernel.sysrq=1')[0] != 0
        assert _run(running_lab_name, 'srv', 'dmesg')[0] != 0
        _stop(running_lab_name, lab_hash)
        assert _left_running() == []

    def test_the_files_of_a_state_where_an_archive_is_not_simply_unpacked(self, labs_dir, projects):
        """The files of a state are unpacked by the tar of the machine in the namespaces of the
        machine: also in a tmpfs the machine mounted itself (/run of a systemd machine), with
        the directories to make on the way; a file Podman mounts cannot be replaced and is
        written in place."""
        if not params.allow_privileged_machines:
            pytest.skip("params.allow_privileged_machines is False")
        running_lab_name, lab_hash = _start(projects, labs_dir / 'files_systemd.py')
        assert _run(running_lab_name, 'srv', 'findmnt -n -o FSTYPE /run')[1].split() == ['tmpfs']
        for machine in ('srv', 'client'):
            rc, out = _run(running_lab_name, machine,
                           "stat -c '%n %u:%g %a' /run/sre-file /etc/hostname /srv/new /srv/new/dir /srv/new/dir/file "
                           "&& cat /run/sre-file /etc/hostname")
            assert rc == 0 and out.splitlines() == [
                '/run/sre-file 0:0 600', '/etc/hostname 0:0 644', '/srv/new 0:0 755', '/srv/new/dir 0:0 755',
                '/srv/new/dir/file 0:0 644', 'in /run', f'{machine}-renamed'], out

    def test_a_failed_start_leaves_nothing(self, labs_dir):
        """The lab fails in its `initial` state: the machines run, the command has dropped root."""
        if not params.allow_privileged_machines:
            pytest.skip("params.allow_privileged_machines is False")
        before, projects_before = _everything(), _project_dirs()
        r = _sre_new('start', '-p', str(labs_dir / 'failing_privileged.py'), timeout=START_TIMEOUT)
        assert r.returncode != 0 and 'deliberate failure after deploy' in r.stderr, r.stderr[-3000:]
        assert _everything() == before and _project_dirs() == projects_before
        assert _left_running() == []

    def test_states_and_evaluations_as_a_student(self, labs_dir, projects, no_exam):
        """The instructor lab with a systemd router: the commands keep root for such a lab and
        call the engine as root; a state and an evaluation from the student path."""
        if not params.allow_privileged_machines:
            pytest.skip("params.allow_privileged_machines is False")
        running_lab_name, lab_hash = _start(projects, labs_dir / 'instructor_privileged.py')
        assert _run(running_lab_name, 'router', 'cat /root/from_initial') == (0, 'from-initial\n')
        r = _sre_user('state', running_lab_name, 'broken')
        assert r.returncode == 0, r.stderr
        assert _run(running_lab_name, 'router', 'cat /root/state') == (0, 'broken\n')
        r = _sre('state', running_lab_name, 'final')
        assert r.returncode == 0, r.stderr
        assert _run(running_lab_name, 'router', 'cat /root/state; cat /root/solution') == (0, 'final\nthe solution\n')
        for evaluate in (_sre, _sre_user):
            r = evaluate('eval', running_lab_name)
            assert r.returncode == 0 and 'Traceback' not in r.stderr, r.stderr

    def test_the_code_of_a_lab_never_runs_as_root(self, labs_dir, projects, tmp_path, no_exam):
        """A lab with a privileged machine is handled like any other with this engine: its
        states and its grade run in a process that has dropped root for good, as the sre user
        with the group of the command.  The `save` state never runs as the effective uid of
        root; where root is given up before the code of a lab (`TestRootOnlyAtEntry`), it runs
        like the others in a process that has none of root left."""
        if not params.allow_privileged_machines:
            pytest.skip("params.allow_privileged_machines is False")
        gid = who_runs_lab.ACCOUNT_GID      # the group of the commands on this host
        dropped = f"({params.sre_uid}, {params.sre_uid}, {params.sre_uid}) ({gid}, {gid}, {gid})\n"
        running_lab_name, lab_hash = _start(projects, labs_dir / 'who_runs.py')
        assert _run(running_lab_name, 'client', 'cat /root/ids_initial') == (0, dropped)
        for state in (_sre, _sre_user):
            assert _run(running_lab_name, 'client', 'rm -f /root/ids_broken')[0] == 0
            r = state('state', running_lab_name, 'broken')
            assert r.returncode == 0, r.stderr
            assert _run(running_lab_name, 'client', 'cat /root/ids_broken') == (0, dropped)
        r = _sre('eval', running_lab_name)
        assert r.returncode == 0, r.stderr[-3000:]
        assert {g['title']: g['grade'] for g in json.loads(r.stdout)['grades']} == {'not_root': 1, 'effective': 1}
        # the machines are reached all the same: a terminal command and a save
        assert _run(running_lab_name, 'srv', 'systemctl is-system-running --wait')[1].strip() in ('running', 'degraded')
        _save(running_lab_name, tmp_path / 'p.sre')
        rc, out = _run(running_lab_name, 'client', 'cat /root/ids_save')
        real, effective, saved = (int(n) for n in re.findall(r'\d+', out)[:3])
        assert effective == params.sre_uid, out
        if who_runs_lab.ROOT_ONLY_AT_ENTRY:
            assert out == dropped
        _stop(running_lab_name, lab_hash)
        assert _left_running() == []

    def test_eval_all_with_two_privileged_projects(self, labs_dir, projects):
        """The evaluations of several projects run in threads, each raising and lowering the
        effective uid of the process around its engine calls."""
        if not params.allow_privileged_machines:
            pytest.skip("params.allow_privileged_machines is False")
        if _project_dirs():
            pytest.skip("sre eval-all would evaluate projects that are not the test's")
        first, _ = _start(projects, labs_dir / 'privileged.py')
        time.sleep(1)
        second, _ = _start(projects, labs_dir / 'privileged.py')
        for _ in range(3):
            r = _sre('eval-all', '--no-display-grades')
            assert r.returncode == 0 and 'Traceback' not in r.stderr and 'cannot run' not in r.stderr, r.stderr[-3000:]
            time.sleep(1.1)     # an archive is named after the second of its evaluation
        for running_lab_name in (first, second):
            archives = [p for d in _archive_directories() for p in Path(d).rglob(f'*{running_lab_name}*')]
            assert len(archives) >= 3, (running_lab_name, archives)


# ---------------------------------------------------------------------------
# Root only at entry
# ---------------------------------------------------------------------------

@pytest.fixture(scope='module')
def lab_that_tells(labs_dir):
    return who_runs_lab.Trace(labs_dir, engines=DECLARED_ENGINES)


@pytest.fixture
def trace(lab_that_tells):
    lab_that_tells.reset()
    yield lab_that_tells
    lab_that_tells.reset()


@pytest.fixture
def host(projects):
    return who_runs_lab.Host(projects, stop=_stop, left=_everything, start_timeout=START_TIMEOUT)


class TestRootOnlyAtEntry:
    """On a host whose engines need no root, the code of a lab never runs in a process that is
    root or can become root again, and the two commands that still need root once the lab has
    run (`save`, `restore`) run it in a process of its own.  The lab, which tells who runs it at
    each of its points, and the scenarios: `who_runs_lab.py`."""

    def test_every_command_that_runs_the_code_of_a_lab(self, host, trace, tmp_path, no_exam):
        who_runs_lab.the_commands_of_a_project(host, trace, tmp_path)

    def test_the_docker_daemon_of_the_host_is_out_of_reach(self, host, trace, no_exam):
        who_runs_lab.no_other_way_to_the_docker_daemon(host, trace, user_manager=True)

    def test_the_commands_of_an_exam(self, host, trace, no_exam):
        who_runs_lab.the_commands_of_an_exam(host, trace)

    def test_stop_of_a_project_whose_lab_no_longer_loads(self, host, trace):
        who_runs_lab.a_project_whose_lab_no_longer_loads(host, trace)

    def test_stop_removes_what_a_student_left_in_shared(self, host, trace, tmp_path):
        who_runs_lab.what_a_student_left_in_shared(host, trace, tmp_path)

    @pytest.mark.parametrize('point', ['adjust', 'scheme', 'restore'])
    def test_a_restore_that_fails_leaves_nothing(self, host, trace, tmp_path, point):
        who_runs_lab.a_restore_that_fails(host, trace, tmp_path, point)

    def test_a_start_whose_script_fails_leaves_nothing(self, host, trace):
        who_runs_lab.a_start_whose_script_fails(host, trace)

    def test_a_killed_save_leaves_no_process(self, host, trace, tmp_path):
        who_runs_lab.a_save_whose_command_is_killed(host, trace, tmp_path)


# ---------------------------------------------------------------------------
# sre save / sre restore
# ---------------------------------------------------------------------------

# Every kind of change a save carries, made in /root and in the image of a machine.
CHANGES = r'''
set -e
cd /root
echo added > added
echo changed >> /etc/issue
rm -f /etc/issue.net
rm -rf /usr/share/doc/tar
mkdir -p newdir/sub && echo inside > newdir/sub/file
mkdir emptydir && chmod 700 emptydir
chmod 711 /srv
ln -s /etc/issue symlink
ln added hardlink
mkfifo fifo
echo owned > owned && chown 1000:33 owned && chmod 640 owned
touch -d '2001-02-03 04:05:06' added
cp /bin/true capable && setcap cap_net_raw+ep capable
printf x > 'with space'
printf x > ./-dash
printf x > "$(printf 'new\nline')"
printf x > 'accent-é'
printf x > "$(printf 'bad-\377-name')"
long=$(printf 'n%.0s' $(seq 1 150)); mkdir "$long" && echo long > "$long/$long"
rm -rf /usr/share/doc/bash && echo 'now a file' > /usr/share/doc/bash
rm -f /etc/debian_version && mkdir /etc/debian_version && echo x > /etc/debian_version/x
rm -f /var/lock && mkdir /var/lock && echo x > /var/lock/x
rm -f /etc/motd && ln -s /etc/issue /etc/motd
echo not-saved > /tmp/in-tmp
echo not-saved > /run/in-run
'''
# What a machine holds of them, in a form that compares: the type, owner, mode, size, time and
# link count of what was saved as it is, the type, owner and mode of the directories that came
# back for their content, the names of /root byte by byte (the files the save() and restore() of
# the lab write there apart), the contents, what is gone.
STATE = r'''
cd /
for p in root/added root/hardlink root/newdir/sub/file root/emptydir srv root/symlink root/fifo root/owned \
         root/capable 'root/with space' root/-dash root/accent-é usr/share/doc/bash etc/debian_version/x \
         var/lock/x etc/motd etc/issue; do
    stat -c '%n %F %u:%g %a %s %Y %h' "./$p"
done
for p in root/newdir root/newdir/sub etc/debian_version var/lock; do stat -c '%n %F %u:%g %a' "./$p"; done
readlink root/symlink etc/motd
getcap root/capable
tail -1 etc/issue; cat usr/share/doc/bash root/n*/n*
ls root | grep -v '_hook$' | LC_ALL=C sort | od -An -c | tr -s ' \n' ' '; echo
ls -d etc/issue.net usr/share/doc/tar 2>&1 | wc -l
'''


class TestSaveRestore:
    """The counterparts of the Docker tests of the same name, and what is this engine's own."""

    def test_restore_then_stop_both_instances(self, labs_dir, projects, tmp_path):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        assert _run(running_lab_name, 'router', 'echo marker > /root/marker')[0] == 0
        images = _images()
        _save(running_lab_name, tmp_path / 'project.sre')
        # the lab's save() hook ran in the original instance before the capture
        rc, out = _run(running_lab_name, 'router', 'cat /root/save_hook; ls /root')
        assert rc == 0 and 'saved' in out and 'restore_hook' not in out, out
        assert _leftovers(lab_hash) != [] and _images() == images
        # nothing of the save is left where it worked
        assert list(Path(params.save_tmp_dir).iterdir()) == []

        restored, restored_hash = _restore(projects, tmp_path / 'project.sre')
        assert restored != running_lab_name and restored_hash != lab_hash
        containers = _containers(restored_hash)
        assert set(containers) == {'router', 'client'}
        assert all(c['State'] == 'running' for c in containers.values())
        # the restored machines run the images of the lab, and no image was made to hold their files
        assert {name: c['Image'] for name, c in containers.items()} == \
            {name: c['Image'] for name, c in _containers(lab_hash).items()}
        assert _images() == images
        rc, out = _run(restored, 'router', 'cat /root/marker /root/from_initial /root/save_hook /root/restore_hook')
        assert rc == 0 and out.split() == ['marker', 'from-initial', 'saved', 'restored'], out
        # another project: a range of ids of its own
        assert _host_uid(restored_hash, 'router') != _host_uid(lab_hash, 'router')
        _stop(restored, restored_hash)
        _stop(running_lab_name, lab_hash)

    def test_the_modes_below_var_www_are_kept(self, labs_dir, projects, tmp_path):
        """The start-up of a machine leaves /var/www alone (it made everything there 777, as
        Kathara's did): what the image has there keeps its modes at a start, and what was set
        there keeps them across a save and a restore, whose files are put back before the start."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        assert _run(running_lab_name, 'router', VAR_WWW_OPEN_TO_ALL) == (0, '')
        rc, out = _run(running_lab_name, 'router', f'{VAR_WWW_SET} && {VAR_WWW_READ}')
        assert rc == 0 and out.splitlines() == VAR_WWW_KEPT, out
        _save(running_lab_name, tmp_path / 'project.sre')
        restored, restored_hash = _restore(projects, tmp_path / 'project.sre')
        rc, out = _run(restored, 'router', f'{VAR_WWW_READ}; {VAR_WWW_OPEN_TO_ALL}')
        assert rc == 0 and out.splitlines() == VAR_WWW_KEPT, out
        _stop(restored, restored_hash)
        _stop(running_lab_name, lab_hash)

    def test_a_restored_project_saved_again_restores_with_both_sessions(self, labs_dir, projects, tmp_path):
        """Save, restore, work on, save again: the second file holds the changes of both
        sessions, those of the first being in the machine itself and not in an image of this host."""
        first, first_hash = _start(projects, labs_dir / 'non_privileged.py')
        images = _images()
        # a file added, a file of the image changed, a file of the image deleted
        assert _run(first, 'router', 'echo one > /root/first && echo changed > /etc/issue && rm /etc/issue.net')[0] == 0
        _save(first, tmp_path / 'a.sre')

        second, second_hash = _restore(projects, tmp_path / 'a.sre')
        rc, out = _run(second, 'router', 'cat /root/first /etc/issue; ls /etc/issue.net')
        assert out.split() == ['one', 'changed'], out
        # the second session: another file, the deleted one made again, another one deleted,
        # and the file of the first session removed
        assert _run(second, 'router', 'echo two > /root/second && echo again > /etc/issue.net && '
                                      'rm /etc/motd /root/first')[0] == 0
        _save(second, tmp_path / 'b.sre')
        _stop(second, second_hash)
        _stop(first, first_hash)

        third, third_hash = _restore(projects, tmp_path / 'b.sre')
        rc, out = _run(third, 'router', 'cat /root/second /etc/issue /etc/issue.net /root/from_initial; '
                                        'ls /root/first /etc/motd 2>&1 | grep -c "No such file"')
        assert out.split() == ['two', 'changed', 'again', 'from-initial', '2'], out
        _stop(third, third_hash)
        assert _images() == images

    def test_encrypted_round_trip(self, labs_dir, projects, tmp_path):
        pytest.importorskip('cryptography')
        lab_file = labs_dir / 'keyed.py'
        running_lab_name, lab_hash = _start(projects, lab_file)
        _save(running_lab_name, tmp_path / 'keyed.sre')
        magic, header, payload = (tmp_path / 'keyed.sre').read_bytes().split(b'\n', 2)
        assert json.loads(header)[params.save_meta_encrypted] is True
        assert b'data.json' not in payload, "encrypted payload must not expose tar member names"

        restored, restored_hash = _restore(projects, tmp_path / 'keyed.sre')
        rc, out = _run(restored, 'router', 'cat /root/from_initial /root/save_hook /root/restore_hook')
        assert rc == 0 and out.split() == ['from-initial', 'saved', 'restored'], out

        # a lab whose key changed cannot restore the file any more
        lab_file.write_text(KEYED_LAB.replace('docker-tests-key', 'another-key'))
        try:
            before, projects_before = _everything(), _project_dirs()
            r = _sre_new('restore', str(tmp_path / 'keyed.sre'))
            assert r.returncode != 0 and 'cannot decrypt' in r.stderr, (r.returncode, r.stderr[-500:])
            assert _project_dirs() == projects_before and _everything() == before
        finally:
            lab_file.write_text(KEYED_LAB)
        _stop(restored, restored_hash)
        _stop(running_lab_name, lab_hash)

    def test_every_kind_of_change_comes_back(self, labs_dir, projects, tmp_path):
        """Owners, modes, times, links, a pipe, file capabilities, names of every kind, and what
        changed its type: a directory that became a file, a file and a link that became
        directories (`podman diff` fails on such a machine).  A socket and what is in /tmp and
        /run are not saved, as with Docker."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        rc, out = _run(running_lab_name, 'router', CHANGES)
        assert rc == 0, out
        rc, state = _run(running_lab_name, 'router', STATE)
        assert rc == 0 and 'No such file' not in state, state
        assert 'cap_net_raw=ep' in state and state.rstrip().endswith('\n2'), state
        _save(running_lab_name, tmp_path / 'p.sre')
        # the machine goes on as it was
        assert _run(running_lab_name, 'router', STATE) == (0, state)

        restored, restored_hash = _restore(projects, tmp_path / 'p.sre')
        rc, restored_state = _run(restored, 'router', STATE)
        assert restored_state == state
        assert _run(restored, 'router', 'ls /tmp/in-tmp /run/in-run')[0] != 0
        # the changes of the restored machine are those of the saved one: a save of it would hold them
        _save(restored, tmp_path / 'again.sre')
        _stop(restored, restored_hash)
        again, again_hash = _restore(projects, tmp_path / 'again.sre')
        assert _run(again, 'router', STATE)[1] == state
        _stop(again, again_hash)
        _stop(running_lab_name, lab_hash)

    def test_a_systemd_machine_boots_with_its_saved_files(self, labs_dir, projects, tmp_path):
        """The files go back before the first process: a unit enabled in the saved machine runs
        at the boot of the restored one."""
        if not params.allow_privileged_machines:
            pytest.skip("params.allow_privileged_machines is False")
        running_lab_name, lab_hash = _start(projects, labs_dir / 'privileged_saved.py')
        unit = ('[Unit]\nDescription=saved marker\n[Service]\nType=oneshot\n'
                'ExecStart=/bin/sh -c "echo booted > /run/saved-marker"\n[Install]\nWantedBy=multi-user.target\n')
        rc, out = _run(running_lab_name, 'srv', f"printf '{unit}' > /etc/systemd/system/saved-marker.service && "
                                                   "systemctl enable saved-marker.service 2>&1 && ls /run/saved-marker 2>&1")
        assert rc != 0 and 'No such file' in out, "the unit is enabled and has not run in the saved machine"
        _save(running_lab_name, tmp_path / 'p.sre')

        restored, restored_hash = _restore(projects, tmp_path / 'p.sre')
        rc, out = _run(restored, 'srv', 'cat /proc/1/comm; systemctl is-enabled saved-marker.service; '
                                        'cat /run/saved-marker')
        assert out.split() == ['systemd', 'enabled', 'booted'], out
        _stop(restored, restored_hash)
        _stop(running_lab_name, lab_hash)
        assert _left_running() == []

    def test_restore_in_instructor_mode(self, labs_dir, projects, tmp_path):
        """A save file does not carry the mode: `sre restore` gives a normal project, whatever
        the saved one was, and `sre restore --instructor-mode` one in instructor mode."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'instructor.py', '--instructor-mode')
        save_file = tmp_path / 'project.sre'
        _save(running_lab_name, save_file)
        assert 'instructor_mode' not in json.loads(save_file.read_bytes().split(b'\n', 2)[1])

        plain, plain_hash = _restore(projects, save_file)
        _assert_normal_project(plain)
        assert not _operations_log(plain).exists()

        restored, restored_hash = _restore(projects, save_file, '--instructor-mode')
        _assert_instructor_project(restored)
        _assert_owned_by_sre(_operations_log(restored), 0o644)
        assert re.search(r'^=== .*  state restore$', _operations_log(restored).read_text(), re.MULTILINE)
        assert _run(restored, 'router', 'cat /root/from_initial') == (0, 'from-initial\n')

        # the student path cannot ask for the mode
        before = _project_dirs()
        with open(save_file, 'rb') as f:
            r = _sre_user('restore', '--instructor-mode', params.save_stdio_arg, stdin=f)
        assert r.returncode == 1 and '--instructor-mode is not available in user mode' in r.stderr, r.stderr
        assert _project_dirs() == before
        for name, h in ((restored, restored_hash), (plain, plain_hash), (running_lab_name, lab_hash)):
            _stop(name, h)

    def test_a_student_saves_and_restores(self, labs_dir, projects, tmp_path):
        """The student path: the save on the standard output, the restore from the standard
        input; the new project is the student's.  The restore of a student cannot name the
        engine: where Podman is not the default one, the lab declares it.  In a tree whose lab
        directory cannot be written the lab is outside it: the refusal is checked, the rest
        skipped."""
        running_lab_name, lab_hash = _start(projects, _declaring_the_engine(labs_dir, 'non_privileged.py'))
        assert _run(running_lab_name, 'router', 'echo marker > /root/marker')[0] == 0
        env = dict(os.environ, LOGNAME='root', SUDO_USER=STUDENT, USER_USERNAME=STUDENT)
        env.pop('SUDO_COMMAND', None)
        with open(tmp_path / 'p.sre', 'wb') as out:
            r = subprocess.run([sys.executable, '-W', 'ignore', str(SRE_PY), '--user', 'save', running_lab_name],
                               stdout=out, stderr=subprocess.PIPE, env=env, timeout=600)
        assert r.returncode == 0, r.stderr.decode()[-3000:]
        assert (tmp_path / 'p.sre').read_bytes().startswith(params.save_file_magic)

        before = _project_dirs()
        with open(tmp_path / 'p.sre', 'rb') as f:
            r = _sre_user('restore', params.save_stdio_arg, stdin=f, timeout=START_TIMEOUT)
        if not a_student_can_restore(running_lab_name):
            assert r.returncode == 1 and OUTSIDE_THE_LAB_DIRECTORY in r.stderr, r.stderr[-3000:]
            assert _project_dirs() == before
            _stop(running_lab_name, lab_hash)
            pytest.skip("the restore of a student not run: the labs of these tests are outside the lab "
                        f"directory {params.lab_dir}, which cannot be written (checked: the refusal)")
        assert r.returncode == 0, r.stderr[-3000:]
        (restored,) = _project_dirs() - before
        restored_hash = _lab_hash(restored)
        projects.append((restored, restored_hash))
        assert restored.endswith(f'@@@{STUDENT}')
        assert _run(restored, 'router', 'cat /root/marker /root/restore_hook') == (0, 'marker\nrestored\n')
        r = _sre_user('stop', restored)
        assert r.returncode == 0, r.stderr
        assert _leftovers(restored_hash) == [] and not (PROJECTS / restored).exists()
        _stop(running_lab_name, lab_hash)

    def test_a_save_made_with_docker_restores_here(self, labs_dir, projects, tmp_path):
        """A pool may have hosts of both engines, and a saved project restores on any of them:
        an archive the Kathara fork wrote on a Docker host."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        _save(running_lab_name, tmp_path / 'here.sre')
        image = _containers(lab_hash)['router']['Image']
        _with_inner_archive(tmp_path / 'here.sre',
                            _archive_of_another_engine(SAVED_WITH_DOCKER, image[len('docker.io/'):]),
                            tmp_path / 'docker.sre')
        restored, restored_hash = _restore(projects, tmp_path / 'docker.sre')
        assert _containers(restored_hash)['router']['Image'] == image
        rc, out = _run(restored, 'router', 'cat /root/first /etc/issue /root/from_initial /root/restore_hook; '
                                           'ls /etc/issue.net 2>&1 | grep -c "No such file"')
        assert out.split() == ['one', 'changed', 'from-initial', 'restored', '1'], out
        _stop(restored, restored_hash)
        _stop(running_lab_name, lab_hash)

    def test_a_lab_with_a_shared_directory_and_a_volume(self, labs_dir, projects, tmp_path, no_exam):
        """What a machine wrote in its shared directory and in a volume comes back with the
        project, apart from the files of the machine, whose archive holds nothing of them.  (The
        directory Podman makes to mount a volume was saved as a file of the machine: tar then
        could not set its time in the new one, and the restore failed.)"""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'shared.py')
        write = ' && '.join(f'echo in-{d} > /{d}/kept && mkdir -p /{d}/dir && echo deep > /{d}/dir/f'
                            for d in ('shared', 'data'))
        assert _run(running_lab_name, 'router', write + ' && echo mine > /root/mine')[0] == 0
        _save(running_lab_name, tmp_path / 'p.sre')
        inner = _inner_archive(tmp_path / 'p.sre')
        with tarfile.open(fileobj=io.BytesIO(inner)) as archive:
            diff = archive.extractfile('images/router.diff.tar').read()
        with tarfile.open(fileobj=io.BytesIO(diff)) as files:
            names = files.getnames()
        assert 'root/mine' in names
        assert not [name for name in names if name.split('/')[0] in ('data', 'shared')], names
        _stop(running_lab_name, lab_hash)
        read = 'cat /shared/kept /shared/dir/f /data/kept /data/dir/f /root/mine'
        expected = (0, 'in-shared\ndeep\nin-data\ndeep\nmine\n')
        restored, restored_hash = _restore(projects, tmp_path / 'p.sre')
        assert _run(restored, 'router', read) == expected
        # the machine still writes in both
        assert _run(restored, 'router', 'echo again > /shared/new && echo again > /data/new')[0] == 0
        _stop(restored, restored_hash)

        # a save file whose archive holds the mount point, as this engine wrote it before: the
        # directory `data` with the owner and the time it had in the machine
        with_mount_point = io.BytesIO()
        with tarfile.open(fileobj=io.BytesIO(inner)) as source, tarfile.open(fileobj=with_mount_point, mode='w') as target:
            for member in source.getmembers():
                content = source.extractfile(member).read()
                if member.name == 'images/router.diff.tar':
                    changed = io.BytesIO()
                    with tarfile.open(fileobj=io.BytesIO(content)) as old, tarfile.open(fileobj=changed, mode='w') as new:
                        directory = tarfile.TarInfo('data')
                        directory.type, directory.mode, directory.mtime = tarfile.DIRTYPE, 0o755, 1_700_000_000
                        new.addfile(directory)
                        for entry in old.getmembers():
                            new.addfile(entry, old.extractfile(entry) if entry.isfile() else None)
                    content = changed.getvalue()
                    member.size = len(content)
                target.addfile(member, io.BytesIO(content))
        _with_inner_archive(tmp_path / 'p.sre', with_mount_point.getvalue(), tmp_path / 'older.sre')
        restored, restored_hash = _restore(projects, tmp_path / 'older.sre')
        assert _run(restored, 'router', read) == expected
        _stop(restored, restored_hash)
        assert _left_running() == []

    def test_what_a_machine_owned_in_shared_is_its_own_again(self, labs_dir, projects, tmp_path, no_exam):
        """After a restore a machine could not read a mode-600 file it had itself written in its
        shared directory or in a volume, nor write in a directory it had made there: everything
        came back owned by the student, and the root of a machine is an ordinary uid of the
        host.  The save records the owner as the machines see it, the restore gives the file to
        the same user of the new machines (another uid range: other uids on the host)."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'shared.py')
        make = ' && '.join(
            f'echo secret-{d} > /{d}/key && chmod 600 /{d}/key && mkdir -m 700 /{d}/private && echo deep > /{d}/private/f'
            f' && echo log > /{d}/of-www && chown 33:4 /{d}/of-www && chmod 640 /{d}/of-www' for d in ('shared', 'data'))
        assert _run(running_lab_name, 'router', make) == (0, '')
        # somebody else's file in shared/, as the student writes one from the host
        shared = _user_public_dir(running_lab_name) / params.shared_dir_name
        (shared / 'notes').write_text('of the student\n')
        os.chown(shared / 'notes', 65534, 65534)
        os.chmod(shared / 'notes', 0o664)
        first_uid = _host_uid(lab_hash, 'router')
        assert (shared / 'key').stat().st_uid == first_uid
        _save(running_lab_name, tmp_path / 'p.sre')

        # restored while the first project runs: the new machines are in another uid range
        restored, restored_hash = _restore(projects, tmp_path / 'p.sre')
        new_uid = _host_uid(restored_hash, 'router')
        assert new_uid not in (first_uid, 0, params.sre_uid)
        seen = 'for d in shared data; do cat /$d/key /$d/private/f && stat -c "%u:%g %a" /$d/key /$d/private /$d/of-www; done'
        expected = ''.join(f'secret-{d}\ndeep\n0:0 600\n0:0 700\n33:4 640\n' for d in ('shared', 'data'))
        assert _run(restored, 'router', seen) == (0, expected)
        # the machine writes again in the directory it had made, and the other machine reads /shared/of-www as before
        assert _run(restored, 'router', 'echo more > /shared/private/new && echo more > /data/private/new') == (0, '')
        assert _run(restored, 'client', 'su -s /bin/sh www-data -c "cat /shared/of-www"') == (0, 'log\n')
        new_shared = _user_public_dir(restored) / params.shared_dir_name
        new_volume = Path(params.private_mount_dir(restored)) / 'data'
        for path in (new_shared / 'key', new_shared / 'private', new_shared / 'private' / 'f', new_volume / 'key'):
            assert path.stat().st_uid == new_uid, path
        assert (new_shared / 'of-www').stat().st_uid == new_uid + 33
        # the file that was nobody of the machines': to whoever restores (root here), mode kept
        notes = (new_shared / 'notes').stat()
        assert notes.st_uid == 0 and stat.S_IMODE(notes.st_mode) == 0o664
        assert stat.S_IMODE(new_shared.stat().st_mode) == 0o777
        _stop(restored, restored_hash)
        assert not new_shared.exists()
        _stop(running_lab_name, lab_hash)
        assert _left_running() == []

    def test_the_archive_the_docker_tests_restore(self, labs_dir, projects, tmp_path):
        """`tests/data/kathara_save_podman.tar.gz`, which the Docker tests restore, is what this
        engine writes for the same changes: the same manifest, machines, images, deletions and changed files."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        assert _run(running_lab_name, 'router', CHANGES_OF_THE_SAVED_ROUTER)[0] == 0
        _save(running_lab_name, tmp_path / 'p.sre')
        _stop(running_lab_name, lab_hash)

        def content(inner):
            with tarfile.open(fileobj=io.BytesIO(inner)) as tar:
                manifest = json.loads(tar.extractfile('manifest.json').read())
                machines = {m['name']: (m['original_image'].split(':')[0], m['deletions']) for m in manifest['machines']}
                with tarfile.open(fileobj=tar.extractfile('images/router.diff.tar')) as diff:
                    router = {member.name: diff.extractfile(member).read() for member in diff if member.isfile()}
                # the rest of a diff is what the start of a machine writes: it follows the image
                return (manifest['save_mode'], list(manifest), machines,
                        {name: router.get(name) for name in ('root/first', 'etc/issue', 'etc/issue.net')})

        with open(tmp_path / 'p.sre', 'rb') as f:
            f.readline(), f.readline()
            with tarfile.open(fileobj=f, mode='r|') as payload:
                written = next(payload.extractfile(m).read() for m in payload if m.name == params.save_kathara_name)
        kept = _archive_of_another_engine('kathara_save_podman.tar.gz', 'sysreseval/base13:0')
        assert content(written) == content(kept)


# ---------------------------------------------------------------------------
# Failures and refusals
# ---------------------------------------------------------------------------

class TestFailures:
    """Nothing is left of a project that could not be created, and the error is one line."""

    @pytest.mark.parametrize('lab_file, said', [
        ('missing_image.py', 'sre: podman pull: '),
        ('failing.py', 'deliberate failure after deploy'),
    ])
    def test_a_failed_start_leaves_nothing(self, labs_dir, lab_file, said):
        before, projects_before = _everything(), _project_dirs()
        r = _sre_new('start', '-p', str(labs_dir / lab_file), timeout=START_TIMEOUT)
        assert r.returncode != 0 and said in r.stderr, r.stderr[-3000:]
        if lab_file == 'missing_image.py':
            assert 'Traceback' not in r.stderr, r.stderr[-3000:]
        assert _everything() == before
        assert _project_dirs() == projects_before

    def test_a_save_of_whole_images_is_refused_and_the_project_goes_on(self, labs_dir, projects, tmp_path):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        r = _sre('save', '--full-images', '-o', str(tmp_path / 'p.sre'), running_lab_name)
        assert r.returncode == 1 and 'Traceback' not in r.stderr
        assert r.stderr.strip().endswith("sre: a save of whole images (--full-images) is not available with the "
                                         "Podman engine"), r.stderr
        assert not (tmp_path / 'p.sre').exists()
        assert _run(running_lab_name, 'router', 'cat /root/from_initial') == (0, 'from-initial\n')
        assert _run(running_lab_name, 'router', 'test -e /root/save_hook')[0] == 1, "the save state was applied"

    def test_a_save_file_with_whole_images_starts_nothing(self, labs_dir, projects, tmp_path):
        """Refused by the command before a project is made: to a student, to a privileged caller
        who does not ask for whole images, and by the engine to one who does."""
        running_lab_name, lab_hash = _start(projects, _declaring_the_engine(labs_dir, 'non_privileged.py'))
        _save(running_lab_name, tmp_path / 'p.sre')
        inner = io.BytesIO()
        with tarfile.open(fileobj=inner, mode='w') as tar:
            for name, data in (('manifest.json', json.dumps({'save_mode': 'full', 'machines': [
                    {'name': 'router', 'meta': {'image': 'sre-test-save-file/marker:1'}}]}).encode()),
                    ('images/router.tar', b'what would be an image' * 100)):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        _with_inner_archive(tmp_path / 'p.sre', inner.getvalue(), tmp_path / 'whole.sre')
        before, projects_before, images_before = _everything(), _project_dirs(), _images()

        def as_a_student():
            with open(tmp_path / 'whole.sre', 'rb') as f:
                return _sre_user('restore', params.save_stdio_arg, stdin=f, timeout=START_TIMEOUT)
        callers = [
            (lambda: _sre_new('restore', str(tmp_path / 'whole.sre'), timeout=START_TIMEOUT), 'add --full-images'),
            (lambda: _sre_new('restore', '--full-images', str(tmp_path / 'whole.sre'), timeout=START_TIMEOUT),
             'it cannot be restored with the Podman engine')]
        if a_student_can_restore(running_lab_name):
            callers.append((as_a_student, 'restoring it requires privileges'))
        for restore, said in callers:
            r = restore()
            assert r.returncode == 1 and 'Traceback' not in r.stderr, r.stderr[-3000:]
            assert 'this save file holds whole images' in r.stderr and said in r.stderr, r.stderr[-3000:]
            assert _everything() == before and _project_dirs() == projects_before and _images() == images_before
        _stop(running_lab_name, lab_hash)

    def test_a_student_restores_on_an_image_of_the_lab_only(self, labs_dir, projects, tmp_path):
        """A file that names, for a machine, an image of another repository than the lab's is
        refused to a student before anything is fetched or made; the file as it was saved, and
        one that names another version of the image of the lab spelled as Docker does, are not."""
        running_lab_name, lab_hash = _start(projects, _declaring_the_engine(labs_dir, 'non_privileged.py'))
        assert _run(running_lab_name, 'router', 'echo marker > /root/marker')[0] == 0
        _save(running_lab_name, tmp_path / 'p.sre')
        if not a_student_can_restore(running_lab_name):
            _stop(running_lab_name, lab_hash)
            pytest.skip("the restore of a student not run: the labs of these tests are outside the lab "
                        f"directory {params.lab_dir}, which cannot be written")
        image = _containers(lab_hash)['router']['Image']

        def file_naming(name):
            manifest = {'save_mode': 'diff', 'machines': [{'name': 'router', 'original_image': name, 'deletions': []}]}
            inner = io.BytesIO()
            with tarfile.open(fileobj=inner, mode='w') as tar:
                data = json.dumps(manifest).encode()
                info = tarfile.TarInfo('manifest.json')
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            out = tmp_path / 'named.sre'
            _with_inner_archive(tmp_path / 'p.sre', inner.getvalue(), out)
            return out

        def as_a_student(save_file):
            with open(save_file, 'rb') as f:
                return _sre_user('restore', params.save_stdio_arg, stdin=f, timeout=START_TIMEOUT)

        before, projects_before, images_before = _everything(), _project_dirs(), _images()
        r = as_a_student(file_naming('docker.io/sre-test-save-file/marker:1'))
        assert r.returncode == 1 and 'Traceback' not in r.stderr, r.stderr[-3000:]
        assert "another image than the one of the lab for machine 'router'" in r.stderr, r.stderr[-3000:]
        assert _everything() == before and _project_dirs() == projects_before and _images() == images_before

        for save_file in (tmp_path / 'p.sre', file_naming(image[len('docker.io/'):])):
            r = as_a_student(save_file)
            assert r.returncode == 0, r.stderr[-3000:]
            (restored,) = _project_dirs() - projects_before
            restored_hash = _lab_hash(restored)
            projects.append((restored, restored_hash))
            assert _containers(restored_hash)['router']['Image'] == image
            _stop(restored, restored_hash)
        _stop(running_lab_name, lab_hash)

    def test_a_project_with_a_stopped_machine_is_not_saved(self, labs_dir, projects, tmp_path):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        assert ENGINE.podman(['stop', '--time', '0', ENGINE._container_name(lab_hash, 'client')]).returncode == 0
        r = _sre('save', '-o', str(tmp_path / 'p.sre'), running_lab_name)
        assert r.returncode == 1 and 'Traceback' not in r.stderr
        assert r.stderr.strip().endswith("sre: machine 'client' is not running: a project with a stopped machine "
                                         "cannot be saved with the Podman engine"), r.stderr
        assert _run(running_lab_name, 'router', 'cat /root/from_initial') == (0, 'from-initial\n')
        _stop(running_lab_name, lab_hash)

    def test_a_restore_that_cannot_put_the_files_back_leaves_nothing(self, labs_dir, projects, tmp_path):
        """A device node, which a machine of this engine cannot make: the restore says which
        machine and why, and nothing of the new project is left."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        _save(running_lab_name, tmp_path / 'p.sre')
        diff = io.BytesIO()
        with tarfile.open(fileobj=diff, mode='w') as tar:
            node = tarfile.TarInfo('srv/null')
            node.type, node.devmajor, node.devminor = tarfile.CHRTYPE, 1, 3
            tar.addfile(node)
        inner = io.BytesIO()
        with tarfile.open(fileobj=inner, mode='w') as tar:
            for name, data in (('manifest.json', json.dumps({'save_mode': 'diff', 'machines': [
                    {'name': 'router', 'original_image': _containers(lab_hash)['router']['Image'],
                     'deletions': []}]}).encode()), ('images/router.diff.tar', diff.getvalue())):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        _with_inner_archive(tmp_path / 'p.sre', inner.getvalue(), tmp_path / 'node.sre')
        before, projects_before = _everything(), _project_dirs()
        r = _sre_new('restore', str(tmp_path / 'node.sre'), timeout=START_TIMEOUT)
        assert r.returncode == 1 and 'Traceback' not in r.stderr, r.stderr[-3000:]
        assert "machine 'router': its saved files could not be put back: tar: srv/null: Cannot mknod" in r.stderr
        assert _everything() == before and _project_dirs() == projects_before
        _stop(running_lab_name, lab_hash)

    def test_a_stopped_machine_is_not_running(self, labs_dir, projects):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        assert ENGINE.podman(['stop', '--time', '0', ENGINE._container_name(lab_hash, 'client')]).returncode == 0
        r = _sre('exec', running_lab_name, 'client', 'true')
        assert r.returncode == 1 and 'Machine not running' in r.stderr
        _stop(running_lab_name, lab_hash)
