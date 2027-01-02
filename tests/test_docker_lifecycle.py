"""
Docker integration tests of the lab lifecycle with REAL containers:
`sre start` / `sre stop`, `sre save` / `sre restore`, and the instructor mode
(`--instructor-mode`, `sre set-instructor-mode` / `sre remove-instructor-mode`).

Why: `sre stop` once removed the project directory while leaving the containers running,
because Kathara only undeploys the containers whose `user` label matches the caller and
the label differs between the two kinds of labs (non-privileged labs are deployed as sre,
privileged ones as their owner).  The unit tests (test_stop_privileges.py) check the
SUDO_UID alignment with Kathara mocked; these tests check the outcome on Docker itself.

Each test drives the CLI of the tree that provides the SRE package (`src/sre.py`, run with
the current interpreter as root) and then asks the Docker API whether any container or
network still carries the lab hash.

Requirements — the tests are skipped otherwise: run as root, a reachable Docker daemon
(python `docker` package), the SRE images, and a writable directory listed in
`params.authorized_src_dir` (the temporary labs are written there).  Excluded from
`make tests`; run with `make docker-tests`.

The engine of the projects (`engine_of_the_tests.py`): the one `SRE_TEST_ENGINE` names
(`make docker-tests` sets kathara, `make kvm-tests` kathara-kvm), else the default engine of the
host; a privileged start or restore names it when it is not the default one.  The tests are
skipped when the host does not allow it or it is not set up there, and with Podman (its own
lifecycle file, `make podman-tests`).  Other test files import the helpers and fixtures of this
one: none of these skips is a module-level one.
"""
import gzip
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

import pytest

from SRE import params
from engine_of_the_tests import of_this_host
from net_config import REMOUNT_PROC_SYS_CMD

# Skipped as a whole, like the Linux-only GUI tests: one line of the `-ra` summary of
# `make docker-tests` (a skipif mark, or a skip raised in a fixture, is reported once per test).
# Run alone as a normal user, the file collects nothing and pytest exits 5.
if os.geteuid() != 0:
    pytest.skip("Docker lifecycle tests must run as root", allow_module_level=True)

SRE_PY = Path(params.__file__).resolve().parents[2] / 'src' / 'sre.py'
# hub / switch / managed switch networks, VLANs, states and a grade using the switch console
SWITCH_LAB = Path(__file__).parent / 'labs' / 'switch_test_lab.py'
CABLE_LAB = Path(__file__).parent / 'labs' / 'cable_test_lab.py'
PROJECTS = Path(params.sre_projects_dir)

# The engine of the projects, read when the module is collected (the fixture of conftest.py
# gives every test the Kathara one): `SRE_TEST_ENGINE`, else the default engine of the host.
# ENGINE_OPTIONS go after the command of every privileged start and restore (`_sre_new`).
DEFAULT_ENGINE, ENGINE, ENGINE_OPTIONS, ENGINE_SKIP = of_this_host()
if ENGINE == params.container_engine_podman:
    _NOT_HERE = ("the Docker lifecycle tests run with kathara or kathara-kvm, not podman: make docker-tests "
                 "(or SRE_TEST_ENGINE=kathara), and make podman-tests for Podman")
else:
    _NOT_HERE = ENGINE_SKIP
# A mark, not a module-level skip: the files that import this one (the lab test, the lifecycle
# files of the other engines) decide for themselves.
pytestmark = pytest.mark.skipif(bool(_NOT_HERE), reason=_NOT_HERE or 'runs')

# With kathara-kvm the daemon of these tests is the one of the virtual machine of the host: the
# same Kathara and the same Docker, somewhere else.  What differs there: the root of a machine is
# not root on the host (a privileged lab is deployed without root, and a file a machine writes in
# a directory of the host belongs to a subordinate id of the account of the virtual machine), and
# the machines only see the public directory of a project (no private volume).
KVM = ENGINE == params.container_engine_kathara_kvm


def _host_id(machine_id: int) -> int:
    """The uid (or gid) on the host of the user *machine_id* of a machine."""
    if not KVM:
        return machine_id
    with open('/etc/subuid', encoding='utf-8') as f:
        first = next(int(fields[1]) for fields in (line.strip().split(':') for line in f)
                     if fields[0] == params.kvm_user)
    return first + machine_id


NON_PRIVILEGED_LAB = '''
from dataclasses import dataclass
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state

title = "docker lifecycle test (non-privileged)"
allow_save_restore = True


@dataclass(slots=True)
class Data(Data0):
    value: int = 0

    @classmethod
    def generate(cls):
        return cls(value=1)


class NetScheme(NetScheme0):
    _machine_specs = {'router': {}, 'client': {}}
    _topology = {'lan': ['router', 'client']}

    @sre_state()
    def initial(self):
        self.cmd('router', 'echo from-initial > /root/from_initial')

    @sre_state()
    def save(self):
        # runs in the running instance just before its filesystem is captured
        self.cmd('router', 'echo saved > /root/save_hook')

    @sre_state()
    def restore(self):
        # runs in the restored instance right after its containers are redeployed
        self.cmd('router', 'echo restored > /root/restore_hook')


class Grade(Grade0):
    def grade(self):
        super().grade()
        self.add_grade_element(title='dummy', grade=0, max_grade=1)
'''

KEYED_LAB = NON_PRIVILEGED_LAB.replace(
    'allow_save_restore = True', 'allow_save_restore = True\nsave_key = "docker-tests-key"')

# shared/ (bind-mounted as /shared) plus a private volume (.private/mnt/data, mounted as /data):
# the containers run as host root and leave root-owned files in both
SHARED_LAB = NON_PRIVILEGED_LAB.replace(
    'allow_save_restore = True', 'allow_save_restore = True\nshared_path = True').replace(
    "_machine_specs = {'router': {}, 'client': {}}",
    "_machine_specs = {'router': {'volumes': [['data', '/data', 'rw', 'private']]}, 'client': {}}")
assert 'shared_path = True' in SHARED_LAB and "'volumes'" in SHARED_LAB
if KVM:     # a volume of the public directory of the project: the private ones are refused there
    SHARED_LAB = SHARED_LAB.replace("'rw', 'private'", "'rw'")
    assert "'private'" not in SHARED_LAB

ROOT_OWNED_DIRS_CMD = 'mkdir -p /shared/rep_root /data/rep_root && echo x > /shared/rep_root/f && echo x > /data/rep_root/f'

# its initial state writes files: over the file of another user of the machine, for another owner
# than root, and where the engine may have mounted a file of its own (written in place then)
FILES_LAB = NON_PRIVILEGED_LAB.replace(
    "        self.cmd('router', 'echo from-initial > /root/from_initial')",
    "        self.cmd('router', 'echo old > /srv/f && chown 33:33 /srv/f && chmod 600 /srv/f')\n"
    "        self.file('router', '/srv/f', 'new\\n')\n"
    "        self.file('router', '/srv/g', 'g\\n', owner='www-data:adm', permissions=0o640)\n"
    "        self.file('router', '/etc/hosts', '127.0.0.1 localhost\\n')")
assert "self.file('router', '/srv/f'" in FILES_LAB

PRIVILEGED_LAB = '''
from dataclasses import dataclass
from SRE.lib_sre import Data0, NetScheme0, Grade0
from SRE.params import sre_docker_image

title = "docker lifecycle test (privileged)"


@dataclass(slots=True)
class Data(Data0):
    value: int = 0

    @classmethod
    def generate(cls):
        return cls(value=1)


class NetScheme(NetScheme0):
    # one systemd machine (privileged) next to a plain one: the whole lab is deployed as root
    _machine_specs = {
        'srv': {"privileged": True, "entrypoint": "/sbin/init", "image": sre_docker_image("init13")},
        'client': {},
    }
    _topology = {'lan': ['srv', 'client']}


class Grade(Grade0):
    def grade(self):
        super().grade()
        self.add_grade_element(title='dummy', grade=0, max_grade=1)
'''

# fails in its initial state, i.e. once the containers are up and (single-project mode) the
# privileges permanently dropped: Kathara's undeploy then no longer sees the owner-labelled containers
FAILING_PRIVILEGED_LAB = PRIVILEGED_LAB.replace(
    'from SRE.lib_sre import Data0, NetScheme0, Grade0\n',
    'from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state\n').replace(
    'class Grade(Grade0):',
    """    @sre_state()
    def initial(self):
        raise RuntimeError("deliberate failure after deploy")


class Grade(Grade0):""")
assert 'sre_state' in FAILING_PRIVILEGED_LAB and 'deliberate failure' in FAILING_PRIVILEGED_LAB


# IPv6: the module-level `ipv6 = True` enables IPv6 in every container, `'ipv6': False` on a
# machine opts it out; `r` and `h` get static addresses in the initial state.
IPV6_LAB = '''
from dataclasses import dataclass
from ipaddress import IPv6Interface
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state

title = "docker lifecycle test (ipv6)"
ipv6 = True


@dataclass(slots=True)
class Data(Data0):
    @classmethod
    def generate(cls):
        d = cls()
        d.ips6.r = IPv6Interface('fd00:1::1/64')
        d.ips6.h = IPv6Interface('fd00:1::2/64')
        return d


class NetScheme(NetScheme0):
    _machine_specs = {'r': {}, 'h': {}, 'h4': {'ipv6': False}}
    _topology = {'lan': ['r', 'h', 'h4']}

    @sre_state()
    def initial(self):
        self.cmd('r', f'ip addr add {self.data.ips6.r} dev eth0')
        self.cmd('h', f'ip addr add {self.data.ips6.h} dev eth0')


class Grade(Grade0):
    def grade(self):
        super().grade()
        self.add_grade_element(title='dummy', grade=0, max_grade=1)
'''


# Instructor mode: an instructor() text in the informations and in a question title, a state the
# students may apply (`broken`) and one reserved to privileged users (`final`).
INSTRUCTOR_LAB = '''
from dataclasses import dataclass
from SRE.lib_sre import Data0, NetScheme0, Grade0, instructor, sre_state

title = "docker lifecycle test (instructor mode)"
allow_save_restore = True
allow_user_states = True


@dataclass(slots=True)
class Data(Data0):
    value: int = 0

    @classmethod
    def generate(cls):
        return cls(value=1)


class NetScheme(NetScheme0):
    _machine_specs = {'router': {}, 'client': {}}
    _topology = {'lan': ['router', 'client']}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = instructor("INSTRUCTOR-NOTE apply the final state.\\n\\n") + "Public text."

    @sre_state()
    def initial(self):
        self.cmd('router', 'echo from-initial > /root/from_initial')

    @sre_state(user_allowed=True, description='Break it')
    def broken(self):
        self.cmd('router', 'echo broken > /root/state')

    @sre_state(description='Fix it')
    def final(self):
        self.cmd('router', 'echo final > /root/state')
        self.file('router', '/root/solution', 'the solution\\n')


class Grade(Grade0):
    def grade(self):
        super().grade()
        self.add_grade_element(title='dummy', grade=0, max_grade=1)
        self.question_text(title="Question" + instructor(" INSTRUCTOR-ANSWER"), description="Describe.")
        self.test('router', 'cat /root/from_initial')
'''

# the same lab deployed as root: its router is a systemd machine
PRIVILEGED_INSTRUCTOR_LAB = INSTRUCTOR_LAB.replace(
    "import Data0, NetScheme0, Grade0, instructor, sre_state\n",
    "import Data0, NetScheme0, Grade0, instructor, sre_state\nfrom SRE.params import sre_docker_image\n").replace(
    "_machine_specs = {'router': {}, 'client': {}}",
    """_machine_specs = {
        'router': {"privileged": True, "entrypoint": "/sbin/init", "image": sre_docker_image("init13")},
        'client': {},
    }""").replace('allow_save_restore = True\n', '')
assert 'sre_docker_image("init13")' in PRIVILEGED_INSTRUCTOR_LAB and '"privileged": True' in PRIVILEGED_INSTRUCTOR_LAB


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------

def _client_of_the_virtual_machine(docker):
    """A client of the Docker daemon of the virtual machine, once it answers: the first
    connection to its socket starts the machine."""
    deadline = time.monotonic() + params.kvm_start_timeout
    while True:
        try:    # the client asks the daemon its version when it is made
            client = docker.DockerClient(base_url=f"unix://{params.kvm_docker_socket}")
            client.ping()
            return client
        except Exception:  # noqa: BLE001 - not there yet
            if time.monotonic() > deadline:
                raise
            time.sleep(0.5)


@pytest.fixture(scope='module')
def docker_client():
    docker = pytest.importorskip('docker')
    try:
        client = _client_of_the_virtual_machine(docker) if KVM else docker.from_env()
        client.ping()
    except Exception as e:  # noqa: BLE001 - any failure means "no usable daemon"
        pytest.skip(f"Docker daemon not reachable: {e}")
    return client


@pytest.fixture(scope='module')
def labs_dir():
    """Temporary lab files in an authorized source dir, readable by the sre user
    (sre.py drops its privileges before importing the lab module)."""
    base = next((d for d in params.authorized_src_dir if os.path.isdir(d) and os.access(d, os.W_OK)), None)
    if base is None:
        pytest.skip(f"no writable directory in params.authorized_src_dir {params.authorized_src_dir}")
    d = Path(tempfile.mkdtemp(prefix='sre-docker-tests-', dir=base))
    d.chmod(0o755)
    (d / 'non_privileged.py').write_text(NON_PRIVILEGED_LAB)
    (d / 'privileged.py').write_text(PRIVILEGED_LAB)
    (d / 'keyed.py').write_text(KEYED_LAB)
    (d / 'shared.py').write_text(SHARED_LAB)
    (d / 'files.py').write_text(FILES_LAB)
    (d / 'failing_privileged.py').write_text(FAILING_PRIVILEGED_LAB)
    (d / 'ipv6.py').write_text(IPV6_LAB)
    (d / 'instructor.py').write_text(INSTRUCTOR_LAB)
    (d / 'instructor_privileged.py').write_text(PRIVILEGED_INSTRUCTOR_LAB)
    shutil.copy(SWITCH_LAB, d / 'switch_modes.py')
    shutil.copy(CABLE_LAB, d / 'cables.py')
    (d / 'hubs.py').write_text(HUB_LAB)
    for f in d.iterdir():
        f.chmod(0o644)
    yield d
    shutil.rmtree(d, ignore_errors=True)


def _sre(*args, timeout=600, input=None):
    """A privileged `sre`; *input* is what it reads on its standard input (its own otherwise)."""
    env = dict(os.environ, LOGNAME='root')
    feed = {'input': input} if input is not None else {}
    return subprocess.run([sys.executable, '-W', 'ignore', str(SRE_PY), *args],
                          capture_output=True, text=True, timeout=timeout, env=env, **feed)


def _sre_new(command, *args, timeout=600):
    """A privileged `sre start` or `sre restore` (*command*) of the engine of these tests:
    ENGINE_OPTIONS right after the command (nothing when it is the default engine of the host)."""
    return _sre(command, *ENGINE_OPTIONS, *args, timeout=timeout)


def _project_dirs():
    if not PROJECTS.exists():
        return set()
    return {p.name for p in PROJECTS.iterdir() if '@@@' in p.name}


def _lab_hash(running_lab_name):
    info = json.loads((PROJECTS / running_lab_name / params.info_json_name).read_text())
    return info['lab_hash']


def _user_public_dir(running_lab_name):
    """Target of the project's `.private/user_public_dir` symlink (under /home/sre), or None."""
    link = PROJECTS / running_lab_name / params.private_dir_name / params.user_public_dir_name
    if not link.is_symlink():
        return None
    target = link.resolve()
    return target if str(target).startswith(params.sre_user_public_dir + '/') else None


def _leave_root_owned_dirs(running_lab_name):
    """Make the router leave a non-empty root-owned directory in /shared and in its
    volume, and return the two host-side directories (checked to be the ones of the root of a
    machine: root on the host with Docker)."""
    r = _sre('exec', running_lab_name, 'router', 'sh', '-c', ROOT_OWNED_DIRS_CMD)
    assert r.returncode == 0, r.stderr
    user_public_dir = _user_public_dir(running_lab_name)
    assert user_public_dir is not None
    volume = user_public_dir / 'data' if KVM else Path(params.private_mount_dir(running_lab_name)) / 'data'
    dirs = (user_public_dir / params.shared_dir_name / 'rep_root', volume / 'rep_root')
    for d in dirs:
        assert (d / 'f').is_file(), d
        assert d.stat().st_uid == _host_id(0), f"precondition: {d} should have been created by root"
    return dirs


def _containers(client, lab_hash):
    return client.containers.list(all=True, filters={'label': [f'lab_hash={lab_hash}']})


def _networks(client, lab_hash):
    return [n for n in client.networks.list() if (n.attrs.get('Labels') or {}).get('lab_hash') == lab_hash]


def _save_repository(lab_hash):
    """The repository of the images a restore builds for the lab *lab_hash* (Kathara's naming)."""
    return 'kathara_save_' + re.sub(r'[^a-z0-9]', '', lab_hash.lower())


# Saves of the non-privileged lab made with each engine, kept as their inner archive: in the
# router a file was added (/root/first: "one"), one changed (/etc/issue: "changed") and one
# deleted (/etc/issue.net).  Each engine restores the one of the other.
SAVED_WITH_DOCKER = 'kathara_save_docker.tar.gz'
SAVED_WITH_PODMAN = 'kathara_save_podman.tar.gz'
CHANGES_OF_THE_SAVED_ROUTER = 'echo one > /root/first && echo changed > /etc/issue && rm /etc/issue.net'

# The modes below /var/www are nobody's but the image's, the lab's and the student's.  The start-up
# of a machine made everything there 777 (Kathara's `chmod -R 777 /var/www/*`, copied by the
# Podman engine), at the start of a restored machine too, once its saved files were back.  What a
# student sets there (a file in a directory, an empty directory, a file at the top), how it is
# read back, and what is 777 below /var/www (nothing: a link aside).
VAR_WWW_SET = ('mkdir -p /var/www/site /var/www/private && echo page > /var/www/site/page && echo key > /var/www/key'
               ' && chmod 640 /var/www/site/page && chmod 750 /var/www/private && chmod 600 /var/www/key')
VAR_WWW_READ = "stat -c '%a %n' /var/www/site/page /var/www/private /var/www/key"
VAR_WWW_KEPT = ['640 /var/www/site/page', '750 /var/www/private', '600 /var/www/key']
VAR_WWW_OPEN_TO_ALL = 'find /var/www ! -type l -perm 0777'
VAR_WWW_HINT = ("the start-up of a machine changed the modes below /var/www: with the Kathara engines, the venv "
                "has a fork of Kathara older than its commit a05e3a0 (make venv)")


def _archive_of_another_engine(name, image):
    """The inner archive `tests/data/<name>`, its machines on *image* (the image of the lab
    today: the one of the day it was made may be gone)."""
    with gzip.open(Path(__file__).parent / 'data' / name) as f:
        data = f.read()
    out = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(data)) as source, tarfile.open(fileobj=out, mode='w') as target:
        for member in source.getmembers():
            content = source.extractfile(member).read()
            if member.name == 'manifest.json':
                manifest = json.loads(content)
                for machine in manifest['machines']:
                    machine['original_image'] = image
                content = json.dumps(manifest).encode()
                member.size = len(content)
            target.addfile(member, io.BytesIO(content))
    return out.getvalue()


def _with_inner_archive(save_file, inner, out_file):
    """Write *out_file*: the save file *save_file* (not encrypted) with *inner* as the archive
    of the filesystems of its machines."""
    magic, header, payload = Path(save_file).read_bytes().split(b'\n', 2)
    out = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(payload), mode='r|') as source, tarfile.open(fileobj=out, mode='w|') as target:
        for member in source:
            if member.name == params.save_kathara_name:
                member.size = len(inner)
                target.addfile(member, io.BytesIO(inner))
            else:
                target.addfile(member, source.extractfile(member) if member.isfile() else None)
    Path(out_file).write_bytes(magic + b'\n' + header + b'\n' + out.getvalue())


@pytest.fixture
def projects(docker_client):
    """Registry of the projects a test creates; whatever is left is stopped, and any container,
    network or saved image still carrying their hash is removed, so a failing test leaks nothing."""
    created = []
    yield created
    for running_lab_name, lab_hash in created:
        project_dir = PROJECTS / running_lab_name
        if project_dir.exists():
            user_public_dir = _user_public_dir(running_lab_name)
            _sre('stop', running_lab_name)
            # whatever a failing stop left behind (we are root)
            shutil.rmtree(project_dir, ignore_errors=True)
            if user_public_dir is not None:
                shutil.rmtree(user_public_dir, ignore_errors=True)
        for c in _containers(docker_client, lab_hash):
            c.remove(force=True)
        for n in _networks(docker_client, lab_hash):
            try:
                n.remove()
            except Exception:  # noqa: BLE001
                pass
        safe_hash = re.sub(r'[^a-z0-9]', '', lab_hash.lower())
        for image in docker_client.images.list(name=f'kathara_save_{safe_hash}'):
            docker_client.images.remove(image.id, force=True)


def _start(projects, lab_path, *options):
    before = _project_dirs()
    r = _sre_new('start', *options, '-p', str(lab_path))
    assert r.returncode == 0, f"sre start failed:\n{r.stderr[-3000:]}"
    new = _project_dirs() - before
    assert len(new) == 1, f"expected exactly one new project, got {new}"
    running_lab_name = new.pop()
    lab_hash = _lab_hash(running_lab_name)
    projects.append((running_lab_name, lab_hash))
    return running_lab_name, lab_hash


# ---------------------------------------------------------------------------
# sre stop
# ---------------------------------------------------------------------------

class TestStop:

    @pytest.mark.parametrize('lab_file, machines, label_owner', [
        ('non_privileged.py', {'router', 'client'}, params.sre_user),
        ('privileged.py', {'srv', 'client'}, 'owner'),
    ])
    def test_stop_removes_containers_and_networks(self, docker_client, labs_dir, projects,
                                                  lab_file, machines, label_owner):
        if lab_file == 'privileged.py' and not params.allow_privileged_machines:
            pytest.skip("params.allow_privileged_machines is False")

        running_lab_name, lab_hash = _start(projects, labs_dir / lab_file)

        containers = _containers(docker_client, lab_hash)
        assert {c.labels['name'] for c in containers} == machines
        assert all(c.status == 'running' for c in containers)
        # The label convention `stop` has to match: sre for non-privileged labs, the owner
        # (here the caller, root) for privileged ones.  In the virtual machine of kathara-kvm
        # nothing is deployed as root: sre for every lab.
        owner = (params.get_username_from_running_lab_name(running_lab_name) if label_owner == 'owner' and not KVM
                 else params.sre_user)
        assert all(c.labels['user'].startswith(f'{owner}-') for c in containers), \
            [c.labels['user'] for c in containers]
        assert _networks(docker_client, lab_hash), "the lab network should exist while the lab runs"

        r = _sre('stop', running_lab_name)
        assert r.returncode == 0, r.stderr

        assert _containers(docker_client, lab_hash) == [], "containers left running after sre stop"
        assert _networks(docker_client, lab_hash) == [], "networks left after sre stop"
        assert not (PROJECTS / running_lab_name).exists()

    def test_stop_removes_root_owned_dirs_in_shared_and_volume(self, docker_client, labs_dir, projects):
        """The containers run as host root: a non-empty directory they leave in /shared or in a
        volume used to make `sre stop` die with PermissionError (the privileges were dropped
        before the removal) and leave the project dir behind."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'shared.py')
        _leave_root_owned_dirs(running_lab_name)
        user_public_dir = _user_public_dir(running_lab_name)

        r = _sre('stop', running_lab_name)
        assert r.returncode == 0, r.stderr

        assert _containers(docker_client, lab_hash) == []
        assert _networks(docker_client, lab_hash) == []
        assert not (PROJECTS / running_lab_name).exists()
        assert not user_public_dir.exists(), "user public dir left after sre stop"


# ---------------------------------------------------------------------------
# failed sre start
# ---------------------------------------------------------------------------

def _kathara_containers(client):
    return {c.id: c for c in client.containers.list(all=True, filters={'label': ['app=kathara']})}


def _kathara_networks(client):
    return {n.id: n for n in client.networks.list() if (n.attrs.get('Labels') or {}).get('app') == 'kathara'}


def _user_public_entries():
    home = Path(params.sre_user_public_dir)
    return {p.name for p in home.iterdir()} if home.exists() else set()


class TestStartFailure:

    def test_failed_privileged_start_leaves_nothing(self, docker_client, labs_dir):
        """A privileged lab failing in its initial state, after finalize_project's permanent drop:
        Kathara's undeploy no longer sees its containers (labelled with the owner, filtered on sre),
        the rollback must force-remove whatever still carries the lab hash.  The lab hash is derived
        from the timestamped running lab name, unknown from outside: compare before/after."""
        if not params.allow_privileged_machines:
            pytest.skip("params.allow_privileged_machines is False")
        before_containers = _kathara_containers(docker_client)
        before_networks = _kathara_networks(docker_client)
        before_projects, before_home = _project_dirs(), _user_public_entries()
        try:
            r = _sre_new('start', '-p', str(labs_dir / 'failing_privileged.py'))
            assert r.returncode != 0, "the lab is meant to fail once deployed"
            assert 'deliberate failure after deploy' in r.stderr, r.stderr[-2000:]
            assert _project_dirs() == before_projects
            assert _user_public_entries() == before_home
            assert set(_kathara_containers(docker_client)) == set(before_containers), \
                "containers left after a failed start"
            assert set(_kathara_networks(docker_client)) == set(before_networks), \
                "networks left after a failed start"
        finally:
            # leak of a failing test only: remove what this lab created (never anything older)
            for cid, c in _kathara_containers(docker_client).items():
                if cid not in before_containers and c.labels.get('name') in ('srv', 'client'):
                    c.remove(force=True)
            for nid, n in _kathara_networks(docker_client).items():
                if nid not in before_networks and (n.attrs.get('Labels') or {}).get('name') == 'lan':
                    try:
                        n.remove()
                    except Exception:  # noqa: BLE001
                        pass


# ---------------------------------------------------------------------------
# sre save / sre restore
# ---------------------------------------------------------------------------

class TestSaveRestore:

    def test_restore_then_stop_both_instances(self, docker_client, labs_dir, projects, tmp_path):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        r = _sre('exec', running_lab_name, 'router', 'sh', '-c', 'echo marker > /root/marker')
        assert r.returncode == 0, r.stderr

        save_file = tmp_path / 'project.sre'
        r = _sre('save', running_lab_name, '-o', str(save_file))
        assert r.returncode == 0, r.stderr
        assert save_file.read_bytes().startswith(params.save_file_magic)
        # the lab's save() hook ran in the original instance before the capture
        r = _sre('exec', running_lab_name, 'router', 'sh', '-c', 'cat /root/save_hook; ls /root')
        assert r.returncode == 0 and 'saved' in r.stdout, (r.stdout, r.stderr)
        assert 'restore_hook' not in r.stdout, "restore() must not run in the saved instance"

        before = _project_dirs()
        r = _sre_new('restore', str(save_file))
        assert r.returncode == 0, r.stderr[-3000:]
        new = _project_dirs() - before
        assert len(new) == 1, new
        restored = new.pop()
        restored_hash = _lab_hash(restored)
        projects.append((restored, restored_hash))
        assert restored != running_lab_name and restored_hash != lab_hash

        containers = _containers(docker_client, restored_hash)
        assert {c.labels['name'] for c in containers} == {'router', 'client'}
        # the restored machines run the images of the lab: their saved files were copied into
        # their containers, no image was built to hold them (nothing was deleted here)
        saved_images = {c.labels['name']: c.attrs['Config']['Image'] for c in _containers(docker_client, lab_hash)}
        assert {c.labels['name']: c.attrs['Config']['Image'] for c in containers} == saved_images
        assert not any(image.startswith('kathara_save_') for image in saved_images.values()), saved_images
        assert docker_client.images.list(name=_save_repository(restored_hash)) == []
        r = _sre('exec', restored, 'router', 'sh', '-c',
                 'cat /root/marker /root/from_initial /root/save_hook /root/restore_hook')
        assert r.returncode == 0, (r.stdout, r.stderr)
        assert 'marker' in r.stdout and 'from-initial' in r.stdout, r.stdout
        assert 'saved' in r.stdout, "the file written by save() must travel with the saved filesystem"
        assert 'restored' in r.stdout, "the lab's restore() hook must run in the restored instance"

        for name, h in ((restored, restored_hash), (running_lab_name, lab_hash)):
            r = _sre('stop', name)
            assert r.returncode == 0, r.stderr
            assert _containers(docker_client, h) == [], f"containers of {name} left after sre stop"
            assert _networks(docker_client, h) == []
            assert not (PROJECTS / name).exists()

    def test_the_modes_below_var_www_are_kept(self, docker_client, labs_dir, projects, tmp_path):
        """The start-up of a machine leaves /var/www alone: what the image has there keeps its
        modes at a start, and what was set there keeps them across a save and a restore (the
        saved files are put back before the machine starts)."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        r = _sre('exec', running_lab_name, 'router', 'sh', '-c', VAR_WWW_OPEN_TO_ALL)
        assert r.returncode == 0 and r.stdout.split() == [], (VAR_WWW_HINT, r.stdout, r.stderr)
        r = _sre('exec', running_lab_name, 'router', 'sh', '-c', f'{VAR_WWW_SET} && {VAR_WWW_READ}')
        assert r.returncode == 0 and r.stdout.splitlines() == VAR_WWW_KEPT, (r.stdout, r.stderr)

        save_file = tmp_path / 'project.sre'
        r = _sre('save', running_lab_name, '-o', str(save_file))
        assert r.returncode == 0, r.stderr
        before = _project_dirs()
        r = _sre_new('restore', str(save_file))
        assert r.returncode == 0, r.stderr[-3000:]
        (restored,) = _project_dirs() - before
        restored_hash = _lab_hash(restored)
        projects.append((restored, restored_hash))

        r = _sre('exec', restored, 'router', 'sh', '-c', f'{VAR_WWW_READ}; {VAR_WWW_OPEN_TO_ALL}')
        assert r.returncode == 0 and r.stdout.splitlines() == VAR_WWW_KEPT, (VAR_WWW_HINT, r.stdout, r.stderr)

        for name, h in ((restored, restored_hash), (running_lab_name, lab_hash)):
            r = _sre('stop', name)
            assert r.returncode == 0, r.stderr
            assert _containers(docker_client, h) == [], f"containers of {name} left after sre stop"

    def test_a_restored_project_saved_again_restores_on_another_host(self, docker_client, labs_dir, projects,
                                                                     tmp_path):
        """Save, restore, work on, save again: the second file must restore where nothing of the
        first restore is left (another host of a pool, or this one after its images were
        cleaned), with the changes of both sessions.  A save is a diff against the images of the
        lab, never against an image a restore built here."""
        def restore(save_file):
            before = _project_dirs()
            r = _sre_new('restore', str(save_file))
            assert r.returncode == 0, r.stderr[-3000:]
            name = (_project_dirs() - before).pop()
            projects.append((name, _lab_hash(name)))
            return name, _lab_hash(name)

        def run(name, command):
            return _sre('exec', name, 'router', 'sh', '-c', command)

        first, first_hash = _start(projects, labs_dir / 'non_privileged.py')
        # a file added, a file of the image changed, a file of the image deleted
        r = run(first, 'echo one > /root/first && echo changed > /etc/issue && rm /etc/issue.net')
        assert r.returncode == 0, r.stderr
        save_a = tmp_path / 'a.sre'
        r = _sre('save', first, '-o', str(save_a))
        assert r.returncode == 0, r.stderr

        second, second_hash = restore(save_a)
        r = run(second, 'cat /root/first /etc/issue; ls /etc/issue.net')
        assert 'one' in r.stdout and 'changed' in r.stdout and 'issue.net' not in r.stdout, (r.stdout, r.stderr)
        # the second session: another file, the deleted one made again, another one deleted,
        # and the file of the first session removed
        r = run(second, 'echo two > /root/second && echo again > /etc/issue.net && rm /etc/motd /root/first')
        assert r.returncode == 0, r.stderr
        save_b = tmp_path / 'b.sre'
        r = _sre('save', second, '-o', str(save_b))
        assert r.returncode == 0, r.stderr

        for name, h in ((second, second_hash), (first, first_hash)):
            r = _sre('stop', name)
            assert r.returncode == 0, r.stderr
            assert _containers(docker_client, h) == []
        # another host: no image of the two projects; what a stop left behind is noted, and removed
        left = []
        for h in (first_hash, second_hash):
            for image in docker_client.images.list(name=_save_repository(h)):
                left.extend(image.tags)
                docker_client.images.remove(image.id, force=True)

        third, third_hash = restore(save_b)
        r = run(third, 'cat /root/second /etc/issue /etc/issue.net /root/from_initial; ls /root/first /etc/motd')
        assert 'two' in r.stdout and 'changed' in r.stdout and 'again' in r.stdout and 'from-initial' in r.stdout, \
            (r.stdout, r.stderr)
        assert '/root/first' not in r.stdout, "a file removed in the second session came back"
        assert '/etc/motd' not in r.stdout, "a file of the image deleted in the second session came back"
        # a machine nothing was deleted on runs the image of the lab itself
        images = {c.labels['name']: c.attrs['Config']['Image'] for c in _containers(docker_client, third_hash)}
        assert not images['client'].startswith('kathara_save_'), images

        r = _sre('stop', third)
        assert r.returncode == 0, r.stderr
        assert _containers(docker_client, third_hash) == []
        assert docker_client.images.list(name=_save_repository(third_hash)) == [], "images of a restore left by sre stop"
        assert left == [], f"images of a restore left by sre stop: {left}"

    def test_what_a_user_of_a_machine_owned_in_shared_is_that_users_again(self, docker_client, labs_dir, projects,
                                                                          tmp_path):
        """A restore gave everything of shared/ to the student and left the files of the volumes
        to the sre account.  The root of a machine, root on the host, read them all the same;
        another user of a machine could no longer read its own file (www-data and its 640 file:
        Permission denied), and the modes of the directories were lost.  A save records who owned
        what in the machines and the restore gives it back: with Docker, the same uid and gid."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'shared.py')
        make = ' && '.join(
            f'echo secret-{d} > /{d}/key && chmod 600 /{d}/key && mkdir -m 700 /{d}/private && echo deep > /{d}/private/f'
            f' && echo log > /{d}/of-www && chown 33:4 /{d}/of-www && chmod 640 /{d}/of-www' for d in ('shared', 'data'))
        r = _sre('exec', running_lab_name, 'router', 'sh', '-c', make)
        assert r.returncode == 0, r.stderr
        # a file that is nobody's in the machines: the sre account's, as SRE itself leaves some
        shared = _user_public_dir(running_lab_name) / params.shared_dir_name
        (shared / 'notes').write_text('from the host\n')
        os.chown(shared / 'notes', params.sre_uid, params.sre_uid)
        os.chmod(shared / 'notes', 0o664)
        save_file = tmp_path / 'project.sre'
        r = _sre('save', running_lab_name, '-o', str(save_file))
        assert r.returncode == 0, r.stderr

        before = _project_dirs()
        r = _sre_new('restore', str(save_file))
        assert r.returncode == 0, r.stderr[-3000:]
        (restored,) = _project_dirs() - before
        restored_hash = _lab_hash(restored)
        projects.append((restored, restored_hash))
        seen = ('for d in shared data; do cat /$d/key /$d/private/f && stat -c "%u:%g %a" /$d/key /$d/private /$d/of-www; '
                'done; su -s /bin/sh www-data -c "cat /shared/of-www /data/of-www"')
        r = _sre('exec', restored, 'router', 'sh', '-c', seen)
        expected = ''.join(f'secret-{d}\ndeep\n0:0 600\n0:0 700\n33:4 640\n' for d in ('shared', 'data')) + 'log\nlog\n'
        assert (r.returncode, r.stdout) == (0, expected), r.stderr
        new_shared = _user_public_dir(restored) / params.shared_dir_name
        of_www = (new_shared / 'of-www').stat()
        assert (of_www.st_uid, of_www.st_gid) == (_host_id(33), _host_id(4))
        # the file that was nobody's in the machines: to whoever restores (root here), its mode kept
        notes = (new_shared / 'notes').stat()
        assert notes.st_uid == 0 and stat.S_IMODE(notes.st_mode) == 0o664
        assert stat.S_IMODE(new_shared.stat().st_mode) == 0o777
        for name, project_hash in ((restored, restored_hash), (running_lab_name, lab_hash)):
            r = _sre('stop', name)
            assert r.returncode == 0, r.stderr
            assert _containers(docker_client, project_hash) == [] and not (PROJECTS / name).exists()
        assert not new_shared.exists()

    def test_a_save_made_with_the_podman_engine_restores_here(self, docker_client, labs_dir, projects, tmp_path):
        """A pool may have hosts of both engines, and a saved project restores on any of them."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        here = tmp_path / 'here.sre'
        r = _sre('save', running_lab_name, '-o', str(here))
        assert r.returncode == 0, r.stderr
        image = _machine(docker_client, lab_hash, 'router').attrs['Config']['Image']
        foreign = tmp_path / 'podman.sre'
        _with_inner_archive(here, _archive_of_another_engine(SAVED_WITH_PODMAN, image), foreign)

        before = _project_dirs()
        r = _sre_new('restore', str(foreign))
        assert r.returncode == 0, r.stderr[-3000:]
        restored = (_project_dirs() - before).pop()
        restored_hash = _lab_hash(restored)
        projects.append((restored, restored_hash))
        r = _sre('exec', restored, 'router', 'sh', '-c',
                 'cat /root/first /etc/issue /root/from_initial /root/restore_hook; ls /etc/issue.net')
        assert r.stdout.split() == ['one', 'changed', 'from-initial', 'restored'], (r.stdout, r.stderr)
        assert 'issue.net' in r.stderr, "the file deleted in the saved machine is back"

        for name, h in ((restored, restored_hash), (running_lab_name, lab_hash)):
            r = _sre('stop', name)
            assert r.returncode == 0, r.stderr
            assert _containers(docker_client, h) == []
        assert docker_client.images.list(name=_save_repository(restored_hash)) == []

    def test_encrypted_round_trip(self, docker_client, labs_dir, projects, tmp_path):
        pytest.importorskip('cryptography')
        lab_file = labs_dir / 'keyed.py'
        running_lab_name, lab_hash = _start(projects, lab_file)

        save_file = tmp_path / 'keyed.sre'
        r = _sre('save', running_lab_name, '-o', str(save_file))
        assert r.returncode == 0, r.stderr
        magic, header, payload = save_file.read_bytes().split(b'\n', 2)
        assert magic + b'\n' == params.save_file_magic
        assert json.loads(header)[params.save_meta_encrypted] is True
        assert b'data.json' not in payload, "encrypted payload must not expose tar member names"

        before = _project_dirs()
        r = _sre_new('restore', str(save_file))
        assert r.returncode == 0, r.stderr[-3000:]
        restored = (_project_dirs() - before).pop()
        restored_hash = _lab_hash(restored)
        projects.append((restored, restored_hash))
        assert {c.labels['name'] for c in _containers(docker_client, restored_hash)} == {'router', 'client'}
        r = _sre('exec', restored, 'router', 'sh', '-c', 'cat /root/from_initial /root/save_hook /root/restore_hook')
        assert r.returncode == 0 and 'from-initial' in r.stdout and 'saved' in r.stdout and 'restored' in r.stdout, \
            (r.stdout, r.stderr)

        # a lab whose key changed cannot restore the file any more
        lab_file.write_text(KEYED_LAB.replace('docker-tests-key', 'another-key'))
        try:
            before = _project_dirs()
            r = _sre_new('restore', str(save_file))
            assert r.returncode != 0 and 'cannot decrypt' in r.stderr, (r.returncode, r.stderr[-500:])
            assert _project_dirs() == before
        finally:
            lab_file.write_text(KEYED_LAB)

        for name, h in ((restored, restored_hash), (running_lab_name, lab_hash)):
            r = _sre('stop', name)
            assert r.returncode == 0, r.stderr
            assert _containers(docker_client, h) == []
            assert not (PROJECTS / name).exists()


# ---------------------------------------------------------------------------
# sre wipe
# ---------------------------------------------------------------------------

# A repository no site uses: the images these tests put in the store are under it, and removed.
SCRATCH_REPOSITORY = 'sre-test-save-file/marker'


def _archive_of_whole_images(images: dict) -> bytes:
    """The archive of the machines of a save of whole images: *images* is `{machine: (the name
    of its image, the bytes of that image as `docker save` writes them)}`."""
    out = io.BytesIO()
    manifest = {'save_mode': 'full', 'machines': [{'name': machine, 'meta': {'image': name}}
                                                  for machine, (name, _) in sorted(images.items())]}
    with tarfile.open(fileobj=out, mode='w') as tar:
        for member, data in [('manifest.json', json.dumps(manifest).encode())] + [
                (f'images/{machine}.tar', data) for machine, (_, data) in sorted(images.items())]:
            info = tarfile.TarInfo(member)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


class TestTheMachinesOfASaveFile:
    """A save file may be a student's.  What it says of the machines is read by `sre restore`
    itself: the engine, which loads into the store of the host any image an archive holds, under
    the name it has there, is never given the archive of a save file."""

    def saved(self, projects, labs_dir, tmp_path):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        r = _sre('exec', running_lab_name, 'router', 'sh', '-c', 'echo marker > /root/marker')
        assert r.returncode == 0, r.stderr
        save_file = tmp_path / 'here.sre'
        r = _sre('save', running_lab_name, '-o', str(save_file))
        assert r.returncode == 0, r.stderr
        return running_lab_name, lab_hash, save_file

    def stop(self, docker_client, *names):
        for name in names:
            lab_hash = _lab_hash(name)
            r = _sre('stop', name)
            assert r.returncode == 0, r.stderr
            assert _containers(docker_client, lab_hash) == [], f"containers of {name} left after sre stop"

    def test_a_save_file_brings_no_image_into_the_store(self, docker_client, labs_dir, projects, tmp_path):
        """A file whose archive holds a whole image: refused to a student, and to a privileged
        caller who does not ask for it; the store has no image under the name of the file."""
        running_lab_name, lab_hash, save_file = self.saved(projects, labs_dir, tmp_path)
        name = f'{SCRATCH_REPOSITORY}:1'
        rootfs = io.BytesIO()
        with tarfile.open(fileobj=rootfs, mode='w') as tar:
            info = tarfile.TarInfo('marker')
            info.size = 6
            tar.addfile(info, io.BytesIO(b'marker'))
        assert docker_client.images.list(name=SCRATCH_REPOSITORY) == [], "left by another run"
        docker_client.api.import_image_from_data(rootfs.getvalue(), repository=SCRATCH_REPOSITORY, tag='1')
        try:
            image = b''.join(docker_client.images.get(name).save(named=True))
        finally:
            docker_client.images.remove(name, force=True)
        assert docker_client.images.list(name=SCRATCH_REPOSITORY) == []
        forged = tmp_path / 'forged.sre'
        _with_inner_archive(save_file, _archive_of_whole_images({'router': (name, image)}), forged)

        def as_a_student():
            with open(forged, 'rb') as f:
                return _sre_user('restore', params.save_stdio_arg, stdin=f)
        callers = [('a privileged caller', lambda: _sre_new('restore', str(forged)), '--full-images')]
        if a_student_can_restore(running_lab_name):
            callers.append(('a student', as_a_student, 'restoring it requires privileges'))
        before = _project_dirs()
        try:
            for who, restore, said in callers:
                r = restore()
                assert r.returncode == 1 and 'Traceback' not in r.stderr, (who, r.stderr[-3000:])
                assert 'this save file holds whole images' in r.stderr and said in r.stderr, (who, r.stderr[-3000:])
                assert docker_client.images.list(name=SCRATCH_REPOSITORY) == [], f"{who} loaded the image of a save file"
                assert _project_dirs() == before
        finally:
            for loaded in docker_client.images.list(name=SCRATCH_REPOSITORY):
                docker_client.images.remove(loaded.id, force=True)
        self.stop(docker_client, running_lab_name)

    def test_whole_images_are_restored_when_a_privileged_caller_asks(self, docker_client, labs_dir, projects):
        """`sre save --full-images`, then `sre restore --full-images`: the images of the file are
        loaded under the names it gives them, which is what the option says.  A lab of one
        machine; the save file, which holds a whole image, is written in /var/tmp (the temporary
        directory of pytest is often a small tmpfs, and is kept after a run) and removed."""
        lab = labs_dir / 'one_machine.py'
        lab.write_text(NON_PRIVILEGED_LAB.replace("_machine_specs = {'router': {}, 'client': {}}",
                                                  "_machine_specs = {'router': {}}")
                       .replace("_topology = {'lan': ['router', 'client']}", "_topology = {'lan': ['router']}"))
        lab.chmod(0o644)
        assert "'client'" not in lab.read_text()
        running_lab_name, lab_hash = _start(projects, lab)
        image = _machine(docker_client, lab_hash, 'router').attrs['Image']
        size = docker_client.images.get(image).attrs['Size']
        for place in ('/var/tmp', params.sre_pub_dir):
            free = shutil.disk_usage(place).free
            if free < 3 * size + 1024 ** 3:
                pytest.skip(f"not run: {free >> 20} MiB free in {place}, and a save of whole images holds the "
                            f"image of its machine ({size >> 20} MiB), written there more than once")
        r = _sre('exec', running_lab_name, 'router', 'sh', '-c', 'echo marker > /root/marker')
        assert r.returncode == 0, r.stderr
        directory = Path(tempfile.mkdtemp(prefix='sre-docker-tests-', dir='/var/tmp'))
        try:
            save_file = directory / 'whole.sre'
            r = _sre('save', '--full-images', running_lab_name, '-o', str(save_file), timeout=1800)
            assert r.returncode == 0, r.stderr[-3000:]
            with open(save_file, 'rb') as f:
                f.readline()
                assert json.loads(f.readline())[params.save_meta_full_images] is True

            before = _project_dirs()
            r = _sre_new('restore', str(save_file), timeout=1800)
            assert r.returncode == 1 and 'Traceback' not in r.stderr, r.stderr[-3000:]
            assert 'this save file holds whole images' in r.stderr and '--full-images' in r.stderr, r.stderr[-3000:]
            assert _project_dirs() == before
            assert docker_client.images.list(name=_save_repository(lab_hash)) == []

            r = _sre_new('restore', '--full-images', str(save_file), timeout=1800)
            assert r.returncode == 0, r.stderr[-3000:]
        finally:
            shutil.rmtree(directory, ignore_errors=True)
        (restored,) = _project_dirs() - before
        restored_hash = _lab_hash(restored)
        projects.append((restored, restored_hash))
        r = _sre('exec', restored, 'router', 'sh', '-c', 'cat /root/marker /root/from_initial /root/restore_hook')
        assert r.stdout.split() == ['marker', 'from-initial', 'restored'], (r.stdout, r.stderr)
        loaded = {tag for image in docker_client.images.list(name=_save_repository(lab_hash)) for tag in image.tags}
        assert loaded == {f'{_save_repository(lab_hash)}:router'}
        assert _machine(docker_client, restored_hash, 'router').attrs['Config']['Image'] == \
            f'{_save_repository(lab_hash)}:router'
        self.stop(docker_client, restored, running_lab_name)
        # (the image loaded is the one of the hash of the saved project: the fixture removes it)

    def test_a_student_restores_on_an_image_of_the_lab_only(self, docker_client, labs_dir, projects, tmp_path):
        """A file that names, for a machine, an image of another repository than the lab's: a
        student is refused, a privileged caller gets the machine on that image, as before."""
        running_lab_name, lab_hash, save_file = self.saved(projects, labs_dir, tmp_path)
        image = _machine(docker_client, lab_hash, 'router').attrs['Config']['Image']
        other = f'{SCRATCH_REPOSITORY}:lab'
        assert docker_client.images.list(name=SCRATCH_REPOSITORY) == [], "left by another run"
        docker_client.images.get(image).tag(SCRATCH_REPOSITORY, 'lab')      # the image of the lab, under another name
        try:
            foreign = tmp_path / 'foreign.sre'
            _with_inner_archive(save_file, _archive_of_another_engine(SAVED_WITH_PODMAN, other), foreign)
            before = _project_dirs()
            if a_student_can_restore(running_lab_name):
                with open(foreign, 'rb') as f:
                    r = _sre_user('restore', params.save_stdio_arg, stdin=f)
                assert r.returncode == 1 and 'Traceback' not in r.stderr, r.stderr[-3000:]
                assert "another image than the one of the lab for machine" in r.stderr and other in r.stderr, r.stderr
                assert _project_dirs() == before
                with open(save_file, 'rb') as f:     # and the file as it was saved is restored
                    r = _sre_user('restore', params.save_stdio_arg, stdin=f)
                assert r.returncode == 0, r.stderr[-3000:]
                (of_the_student,) = _project_dirs() - before
                projects.append((of_the_student, _lab_hash(of_the_student)))
                r = _sre('exec', of_the_student, 'router', 'sh', '-c', 'cat /root/marker')
                assert r.stdout.split() == ['marker'], (r.stdout, r.stderr)
                self.stop(docker_client, of_the_student)
            r = _sre_new('restore', str(foreign))
            assert r.returncode == 0, r.stderr[-3000:]
            (restored,) = _project_dirs() - before
            restored_hash = _lab_hash(restored)
            projects.append((restored, restored_hash))
            # the client deleted nothing: it runs the image the file names (for the router, which
            # did, an image is built from it)
            assert _machine(docker_client, restored_hash, 'client').attrs['Config']['Image'] == other
            r = _sre('exec', restored, 'router', 'sh', '-c', 'cat /root/first /etc/issue')
            assert r.stdout.split() == ['one', 'changed'], (r.stdout, r.stderr)
            self.stop(docker_client, restored, running_lab_name)
        finally:
            for container in _containers(docker_client, lab_hash):
                container.remove(force=True)
            docker_client.images.remove(other)      # the name alone: the image is the lab's


def _projects_of_engine(engine):
    """The projects of this tree that *engine* may run: those whose record names it, and those
    without a record (the default engine's, which a test cannot tell: the fixture of conftest.py
    replaces the engines of the host)."""
    from SRE.origin import recorded_engine
    return {name for name in _project_dirs() if recorded_engine(params.origin_filename(name)) in (engine, None)}


class TestWipe:
    """`sre wipe --engine <the engine of these tests>` removes every project of that engine and
    its machines on the whole host: the test only runs when there is none but its own.  The
    projects of the other engines go on (`test_both_engines_lifecycle.py`)."""

    def test_wipe_removes_root_owned_dirs(self, docker_client, labs_dir, projects):
        others = (_projects_of_engine(ENGINE)
                  | {c.name for c in docker_client.containers.list(all=True, filters={'name': 'kathara_'})})
        if others:
            pytest.skip(f"sre wipe would remove projects that are not the test's: {sorted(others)}")
        running_lab_name, lab_hash = _start(projects, labs_dir / 'shared.py')
        _leave_root_owned_dirs(running_lab_name)
        user_public_dir = _user_public_dir(running_lab_name)

        r = _sre('wipe', '--engine', ENGINE)
        assert r.returncode == 0, r.stderr

        assert _containers(docker_client, lab_hash) == []
        assert _networks(docker_client, lab_hash) == []
        assert not (PROJECTS / running_lab_name).exists()
        assert not user_public_dir.exists(), "user public dir left after sre wipe"


# ---------------------------------------------------------------------------
# IPv6 option
# ---------------------------------------------------------------------------

def _exec(container, command):
    rc, out = container.exec_run(['sh', '-c', command])
    return rc, out.decode(errors='replace')


class TestIpv6:

    def test_ipv6_option_per_machine(self, docker_client, labs_dir, projects):
        """`ipv6 = True` reaches Kathara (IPv6 enabled, addresses usable), `'ipv6': False`
        keeps a machine IPv4-only, and `sre export` writes both in lab.conf."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'ipv6.py')
        by_name = {c.labels['name']: c for c in _containers(docker_client, lab_hash)}
        assert set(by_name) == {'r', 'h', 'h4'}

        for name, expected in (('r', '0'), ('h', '0'), ('h4', '1')):
            rc, out = _exec(by_name[name], 'cat /proc/sys/net/ipv6/conf/all/disable_ipv6')
            assert rc == 0 and out.strip() == expected, (name, rc, out)

        rc, out = _exec(by_name['r'], 'ip -6 addr show dev eth0')
        assert rc == 0 and 'fd00:1::1/64' in out, out
        rc, out = _exec(by_name['h4'], 'ip -6 addr show dev eth0')
        assert 'inet6' not in out, out
        rc, out = _exec(by_name['h'], 'ping -c 1 -w 3 fd00:1::1')
        assert rc == 0 and 'bytes from' in out, out

        r = _sre('export', running_lab_name)
        assert r.returncode == 0, r.stderr
        import base64
        import io
        import zipfile
        with zipfile.ZipFile(io.BytesIO(base64.b64decode(r.stdout))) as z:
            lab_conf = next(z.read(n).decode() for n in z.namelist() if n.endswith('lab.conf'))
        assert 'r[ipv6]="true"' in lab_conf and 'h[ipv6]="true"' in lab_conf and 'h4[ipv6]="false"' in lab_conf, lab_conf


# ---------------------------------------------------------------------------
# Instructor mode
# ---------------------------------------------------------------------------

STUDENT = 'student'


def _sre_user(*args, stdin=None, input=None, timeout=600, extra_env=None):
    """The student path: what sre-wrapper runs through sudo (`sre --user ...`), without sudo.
    The process is the same one, with the user-mode checks of the actions.  *input* is typed
    on its standard input (the lines of a switch console session)."""
    env = dict(os.environ, LOGNAME='root', SUDO_USER=STUDENT, USER_USERNAME=STUDENT, **(extra_env or {}))
    env.pop('SUDO_COMMAND', None)
    feed = {'input': input} if input is not None else {'stdin': stdin}
    return subprocess.run([sys.executable, '-W', 'ignore', str(SRE_PY), '--user', *args],
                          capture_output=True, text=True, timeout=timeout, env=env, **feed)


# what `sre restore` says when a student restores a save of a lab outside the lab directory
OUTSIDE_THE_LAB_DIRECTORY = 'refers to a lab outside the lab directory'


def a_student_can_restore(running_lab_name) -> bool:
    """Whether a student may restore a save of the project *running_lab_name*: only when its lab
    is a lab of the lab directory (`sre restore` refuses the others in user mode, before the lab
    is imported).  The labs of these tests are written in the first writable directory of
    `params.authorized_src_dir`: outside the lab directory when it cannot be written, as in a
    tree on a read-only mount (the `/opt/sre` of the site), where the labs go to `/home`."""
    from SRE.save_archive import lab_cli_arg_from_lab_name
    lab_name = params.get_lab_name_from_running_lab_name(running_lab_name)
    return not lab_cli_arg_from_lab_name(lab_name)[1]


def _info(running_lab_name):
    return json.loads((PROJECTS / running_lab_name / params.info_json_name).read_text())


def _instructor_marker(running_lab_name):
    return Path(params.instructor_mode_marker_filename(running_lab_name))


def _operations_log(running_lab_name):
    return Path(params.operations_log_filename(running_lab_name))


def _machine(client, lab_hash, name):
    return next(c for c in _containers(client, lab_hash) if c.labels['name'] == name)


def _assert_owned_by_sre(path, mode):
    st = path.stat()
    assert st.st_uid == params.sre_uid, f"{path} is owned by uid {st.st_uid}"
    assert st.st_mode & 0o777 == mode, f"{path} has mode {st.st_mode & 0o777:o}"


def _assert_instructor_project(running_lab_name):
    """Marker and info.json of a project in instructor mode: the instructor() texts are kept
    and every state is listed, the one a student could not apply being flagged."""
    from SRE.instructor_text import has_instructor, strip_instructor, unwrap_instructor
    _assert_owned_by_sre(_instructor_marker(running_lab_name), 0o600)
    _assert_owned_by_sre(PROJECTS / running_lab_name / params.info_json_name, 0o644)
    info = _info(running_lab_name)
    assert info['instructor_mode'] is True and info['debug_project'] is False
    assert has_instructor(info['informations'])
    assert 'INSTRUCTOR-NOTE' in unwrap_instructor(info['informations'])['en']
    assert strip_instructor(info['informations'])['en'] == 'Public text.'
    assert unwrap_instructor(info['questions'][0]['title'])['en'].endswith('Question INSTRUCTOR-ANSWER')
    assert set(info['user_allowed_states']) == {'broken', 'final'}
    assert info['admin_only_states'] == ['final']
    return info


def _assert_normal_project(running_lab_name):
    """What students can read of a project that is not in instructor mode: no instructor text,
    only the user-allowed state."""
    assert not _instructor_marker(running_lab_name).exists()
    _assert_owned_by_sre(PROJECTS / running_lab_name / params.info_json_name, 0o644)
    raw = (PROJECTS / running_lab_name / params.info_json_name).read_text()
    info = json.loads(raw)
    assert info['instructor_mode'] is False
    assert 'INSTRUCTOR' not in raw
    for mark in (params.instructor_begin_mark, params.instructor_args_end_mark, params.instructor_end_mark):
        assert mark not in raw and json.dumps(mark).strip('"') not in raw
    assert info['informations']['en'] == 'Public text.'
    assert info['questions'][0]['title']['en'].endswith('Question')
    assert set(info['user_allowed_states']) == {'broken'} and info['admin_only_states'] == []
    return info


def _machines(info):
    return sorted((m['name'], m['status']) for m in info['machines'])


RUNNING_MACHINES = [('client', 'running'), ('router', 'running')]


@pytest.fixture
def no_exam():
    if (Path(params.sre_pub_dir) / params.exam_json_name).exists():
        pytest.skip("an exam is configured on this host: the user-mode commands are refused")


INSTRUCTOR_LABS = ['instructor.py', 'instructor_privileged.py']


def _skip_unless_allowed(lab_file):
    if lab_file == 'instructor_privileged.py' and not params.allow_privileged_machines:
        pytest.skip("params.allow_privileged_machines is False")


class TestInstructorMode:

    @pytest.mark.parametrize('lab_file', INSTRUCTOR_LABS)
    def test_start_in_instructor_mode(self, docker_client, labs_dir, projects, lab_file):
        """`sre start --instructor-mode`: marker, instructor texts and all the states in
        info.json, and the journal of the initial state, readable by the GUI."""
        _skip_unless_allowed(lab_file)
        running_lab_name, lab_hash = _start(projects, labs_dir / lab_file, '--instructor-mode')
        info = _assert_instructor_project(running_lab_name)
        assert [name for name, _ in _machines(info)] == ['client', 'router']

        log = _operations_log(running_lab_name)
        _assert_owned_by_sre(log, 0o644)
        text = log.read_text()
        assert re.search(r'^=== .*  state initial$', text, re.MULTILINE), text
        assert 'step1 - on router : echo from-initial > /root/from_initial\n    exit code 0\n' in text, text
        rc, out = _exec(_machine(docker_client, lab_hash, 'router'), 'cat /root/from_initial')
        assert rc == 0 and out.strip() == 'from-initial'

        r = _sre('stop', running_lab_name)
        assert r.returncode == 0, r.stderr
        assert _containers(docker_client, lab_hash) == [] and _networks(docker_client, lab_hash) == []
        assert not (PROJECTS / running_lab_name).exists()

    @pytest.mark.parametrize('lab_file', INSTRUCTOR_LABS)
    def test_switch_on_a_running_project(self, docker_client, labs_dir, projects, no_exam, lab_file):
        """`sre set-instructor-mode` / `sre remove-instructor-mode` on a running project, for a
        lab deployed as sre and for one deployed as root: info.json is written again without
        touching the containers, the reserved state becomes applicable from the student path
        (what the GUI runs) and is logged, an evaluation is not logged, and everything is
        undone when the mode is removed."""
        _skip_unless_allowed(lab_file)
        running_lab_name, lab_hash = _start(projects, labs_dir / lab_file)
        started = _assert_normal_project(running_lab_name)
        container_ids = {c.id for c in _containers(docker_client, lab_hash)}
        router = _machine(docker_client, lab_hash, 'router')
        log = _operations_log(running_lab_name)
        assert not log.exists()

        # a normal project: the reserved state is refused, and so are the two commands
        r = _sre_user('state', running_lab_name, 'final')
        assert r.returncode == 1 and "state 'final' is not allowed in user mode" in r.stderr, r.stderr
        for command in ('set-instructor-mode', 'remove-instructor-mode'):
            r = _sre_user(command, running_lab_name)
            assert r.returncode == 1 and "you're not allowed to run this command" in r.stderr, r.stderr
        _assert_normal_project(running_lab_name)

        r = _sre('set-instructor-mode', running_lab_name)
        assert r.returncode == 0, r.stderr
        info = _assert_instructor_project(running_lab_name)
        # the command asked Kathara as the owner of the containers (sre, or root for the
        # privileged lab): it found them
        assert _machines(info) == RUNNING_MACHINES
        assert [q['question_hash'] for q in info['questions']] == [q['question_hash'] for q in started['questions']]
        assert not log.exists(), "nothing was applied yet"

        r = _sre_user('state', running_lab_name, 'final')
        assert r.returncode == 0, r.stderr
        rc, out = _exec(router, 'cat /root/state /root/solution')
        assert rc == 0 and out.split('\n')[:2] == ['final', 'the solution'], out
        _assert_owned_by_sre(log, 0o644)
        text = log.read_text()
        assert re.search(r'^=== .*  state final$', text, re.MULTILINE), text
        assert 'step1 - on router : echo final > /root/state\n    exit code 0\n' in text, text
        assert 'step1 - on router : file /root/solution (0o644 root:root, 13 B)\n    the solution\n' in text, text

        r = _sre('eval', running_lab_name)
        assert r.returncode == 0, r.stderr
        assert 'evaluation' not in log.read_text(), "an instructor-mode project logs its states only"

        r = _sre('remove-instructor-mode', running_lab_name)
        assert r.returncode == 0, r.stderr
        info = _assert_normal_project(running_lab_name)
        assert _machines(info) == RUNNING_MACHINES
        assert not log.exists(), "the journal of the states is not for the students"

        r = _sre_user('state', running_lab_name, 'final')
        assert r.returncode == 1 and "state 'final' is not allowed in user mode" in r.stderr, r.stderr
        r = _sre_user('state', running_lab_name, 'broken')
        assert r.returncode == 0, r.stderr
        rc, out = _exec(router, 'cat /root/state')
        assert rc == 0 and out.strip() == 'broken'
        assert not log.exists()

        assert {c.id for c in _containers(docker_client, lab_hash)} == container_ids, \
            "switching the mode must not redeploy the containers"
        r = _sre('stop', running_lab_name)
        assert r.returncode == 0, r.stderr
        assert _containers(docker_client, lab_hash) == [] and _networks(docker_client, lab_hash) == []
        assert not (PROJECTS / running_lab_name).exists()

    def test_restore_in_instructor_mode(self, docker_client, labs_dir, projects, tmp_path):
        """A save file does not carry the mode: `sre restore` gives a normal project, whatever
        the saved one was, and `sre restore --instructor-mode` one in instructor mode."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'instructor.py', '--instructor-mode')
        save_file = tmp_path / 'project.sre'
        r = _sre('save', running_lab_name, '-o', str(save_file))
        assert r.returncode == 0, r.stderr
        assert 'instructor_mode' not in json.loads(save_file.read_bytes().split(b'\n', 2)[1])

        def restore(*options):
            before = _project_dirs()
            r = _sre_new('restore', *options, str(save_file))
            assert r.returncode == 0, r.stderr[-3000:]
            (restored,) = _project_dirs() - before
            projects.append((restored, _lab_hash(restored)))
            return restored

        plain = restore()
        _assert_normal_project(plain)
        assert not _operations_log(plain).exists()

        restored = restore('--instructor-mode')
        _assert_instructor_project(restored)
        _assert_owned_by_sre(_operations_log(restored), 0o644)
        assert re.search(r'^=== .*  state restore$', _operations_log(restored).read_text(), re.MULTILINE)
        rc, out = _exec(_machine(docker_client, _lab_hash(restored), 'router'), 'cat /root/from_initial')
        assert rc == 0 and out.strip() == 'from-initial'

        # the student path cannot ask for the mode
        before = _project_dirs()
        with open(save_file, 'rb') as f:
            r = _sre_user('restore', '--instructor-mode', params.save_stdio_arg, stdin=f)
        assert r.returncode == 1 and '--instructor-mode is not available in user mode' in r.stderr, r.stderr
        assert _project_dirs() == before

        for name in (restored, plain, running_lab_name):
            h = _lab_hash(name)
            r = _sre('stop', name)
            assert r.returncode == 0, r.stderr
            assert _containers(docker_client, h) == [], f"containers of {name} left after sre stop"
            assert not (PROJECTS / name).exists()

    def test_student_path_cannot_start_in_instructor_mode(self, docker_client, labs_dir):
        before = _project_dirs()
        r = _sre_user('start', '--instructor-mode', 'no/such/lab')
        assert r.returncode == 1 and '--instructor-mode is not available in user mode' in r.stderr, r.stderr
        assert _project_dirs() == before


# ---------------------------------------------------------------------------
# Types of switch: hub / switch / managed switch with VLANs and a console
# ---------------------------------------------------------------------------

SWITCH_MODE_OPTION = 'kathara.switch.mode'
PC1, PC2, PC3, R1_VLAN10 = '10.99.0.1', '10.99.0.2', '10.99.0.3', '10.99.0.254'
DMZ_R1, DMZ_SRV, DMZ_PC1 = '10.99.1.1', '10.99.1.2', '10.99.1.3'  # the plain switch of the switch lab
OLD_SRV, OLD_PC3 = '10.99.2.1', '10.99.2.2'                       # its hub (pc2 is the third machine)

# Hubs only: `net1` is a hub because the lab says nothing (every lab written before the switch
# types), `net2` because it says so.  Three machines on each: `c` watches what `a` sends to `b`.
HUB_LAB = '''
from dataclasses import dataclass
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state

title = "docker lifecycle test (hubs)"


@dataclass(slots=True)
class Data(Data0):
    @classmethod
    def generate(cls):
        return cls()


class NetScheme(NetScheme0):
    _machine_specs = {'a': {}, 'b': {}, 'c': {}}
    _network_specs = {'net2': {'mode': 'hub'}}
    _topology = {'net1': ['a', 'b', 'c'], 'net2': ['a', 'b', 'c']}

    @sre_state()
    def initial(self):
        for host, name in enumerate(('a', 'b', 'c'), start=1):
            self.cmd(name, f'ip addr add 10.98.1.{host}/24 dev eth0')
            self.cmd(name, f'ip addr add 10.98.2.{host}/24 dev eth1')


class Grade(Grade0):
    def grade(self):
        super().grade()
        self.add_grade_element(title='dummy', grade=0, max_grade=1)
'''


def _start_switch_lab(projects, labs_dir):
    """Start the switch lab, or skip when this host cannot run it: Kathara or its network plugin
    without switch modes (a lab with hubs only does not need them)."""
    before = _project_dirs()
    r = _sre_new('start', '-p', str(labs_dir / 'switch_modes.py'))
    if r.returncode != 0 and ('does not support it' in r.stderr or 'needs a Kathara with switch modes' in r.stderr):
        pytest.skip(f"no switch modes on this host: {r.stderr.strip().splitlines()[-1]}")
    assert r.returncode == 0, f"sre start failed:\n{r.stderr[-3000:]}"
    (running_lab_name,) = _project_dirs() - before
    lab_hash = _lab_hash(running_lab_name)
    projects.append((running_lab_name, lab_hash))
    return running_lab_name, lab_hash


def _ping(container, address):
    rc, _out = _exec(container, f'ping -c 2 -w 4 {address}')
    return rc == 0


def _switch_modes(docker_client, lab_hash):
    return {n.attrs['Labels']['name']: (n.attrs.get('Options') or {}).get(SWITCH_MODE_OPTION, 'hub')
            for n in _networks(docker_client, lab_hash)}


def _sees_traffic(sniffer, interface, source, source_ip, dest_ip):
    """True when *sniffer* captures on *interface* an echo request that *source* (*source_ip*)
    sends to *dest_ip*.  tcpdump (promiscuous) waits for one such packet while *source* pings:
    it ends at once with status 0 when it gets one, after a timeout (status 124) otherwise."""
    # a first exchange: ARP caches filled, and a switch has learnt where both machines are
    assert _ping(source, dest_ip), f"{source_ip} does not reach {dest_ip}"
    capture = (f"rm -f /tmp/sniff.code; timeout 8 tcpdump -n -i {interface} -c 1 "
               f"'icmp[icmptype] == icmp-echo and src host {source_ip} and dst host {dest_ip}' >/dev/null 2>&1; "
               f"echo $? > /tmp/sniff.code")
    sniffer.exec_run(['sh', '-c', capture], detach=True)
    time.sleep(1.5)  # tcpdump is listening
    _exec(source, f'ping -c 8 -i 0.5 -w 5 {dest_ip}')
    code = ''
    for _ in range(40):
        _rc, code = _exec(sniffer, 'cat /tmp/sniff.code 2>/dev/null')
        if code.strip():
            break
        time.sleep(0.25)
    assert code.strip() in ('0', '124'), f"capture on {interface} failed: status {code.strip()!r}"
    return code.strip() == '0'


class TestHub:

    def test_third_machine_sees_the_traffic_of_a_hub(self, docker_client, labs_dir, projects):
        """A network is a hub when the lab says nothing about it, and with an explicit
        `'mode': 'hub'`: every frame reaches every machine, as before the switch types existed.
        Runs with any network plugin (nothing is asked from it for a hub)."""
        running_lab_name, lab_hash = _start(projects, labs_dir / 'hubs.py')
        assert _switch_modes(docker_client, lab_hash) == {'net1': 'hub', 'net2': 'hub'}
        assert _info(running_lab_name)['switches'] == [
            {'name': 'net2', 'mode': 'hub', 'allow_connection': True},
            {'name': 'net1', 'mode': 'hub', 'allow_connection': True},
        ]
        a, c = _machine(docker_client, lab_hash, 'a'), _machine(docker_client, lab_hash, 'c')
        for interface, subnet in (('eth0', '10.98.1'), ('eth1', '10.98.2')):
            assert _sees_traffic(c, interface, a, f'{subnet}.1', f'{subnet}.2'), \
                f"on a hub, c sees on {interface} what a sends to b"
        r = _sre('exec', running_lab_name, 'net1', 'vlan/print')
        assert r.returncode == 1 and 'device net1 is a hub: it has no console' in r.stderr, r.stderr

        r = _sre('stop', running_lab_name)
        assert r.returncode == 0, r.stderr
        assert _containers(docker_client, lab_hash) == [] and _networks(docker_client, lab_hash) == []


class TestSwitchModes:

    def test_only_a_hub_shows_the_traffic_to_a_third_machine(self, docker_client, labs_dir, projects):
        """What tells a hub from a switch: on the hub `old` a third machine captures the packets
        two others exchange; on the plain switch `dmz`, and inside one VLAN of the managed switch
        `lan`, it only captures the packets sent to itself."""
        running_lab_name, lab_hash = _start_switch_lab(projects, labs_dir)
        srv, r1, pc1, pc2, pc3 = (_machine(docker_client, lab_hash, name)
                                  for name in ('srv', 'r1', 'pc1', 'pc2', 'pc3'))

        # hub: pc2 sees what srv sends to pc3
        assert _sees_traffic(pc2, 'eth1', srv, OLD_SRV, OLD_PC3), "a hub floods every frame"

        # plain switch: pc1 captures what r1 sends to it (the capture works there), not what r1 sends to srv
        assert _sees_traffic(pc1, 'eth1', r1, DMZ_R1, DMZ_PC1)
        assert not _sees_traffic(pc1, 'eth1', r1, DMZ_R1, DMZ_SRV), "a switch sends a frame to its destination only"

        # managed switch, the three PCs in VLAN 10: the same inside a VLAN
        r = _sre('state', running_lab_name, 'move')
        assert r.returncode == 0, r.stderr
        assert _sees_traffic(pc3, 'eth0', pc1, PC1, PC3)
        assert not _sees_traffic(pc3, 'eth0', pc1, PC1, PC2), "a managed switch is a switch inside a VLAN"

        r = _sre('stop', running_lab_name)
        assert r.returncode == 0, r.stderr
        assert _containers(docker_client, lab_hash) == [] and _networks(docker_client, lab_hash) == []

    def test_modes_vlans_console_and_states(self, docker_client, labs_dir, projects, no_exam):
        """The types of switch reach Kathara, the declared VLANs separate the machines of a
        managed switch, its console answers `sre exec` and the student path (allow-list,
        closed and hidden switches refused), a state moves a port and the grade reads it."""
        running_lab_name, lab_hash = _start_switch_lab(projects, labs_dir)
        assert _switch_modes(docker_client, lab_hash) == {
            'lan': 'managed', 'dmz': 'switch', 'old': 'hub', 'closed': 'managed', 'hid': 'managed'}
        assert _info(running_lab_name)['switches'] == [
            {'name': 'lan', 'mode': 'managed', 'allow_connection': True},
            {'name': 'dmz', 'mode': 'switch', 'allow_connection': True},
            {'name': 'closed', 'mode': 'managed', 'allow_connection': False},
            {'name': 'old', 'mode': 'hub', 'allow_connection': True},
        ]

        # one IP subnet: only the VLANs separate pc2 (VLAN 20) from pc1 and pc3 (VLAN 10)
        pc1 = _machine(docker_client, lab_hash, 'pc1')
        assert _ping(pc1, PC3), "pc1 and pc3 are both in VLAN 10"
        assert not _ping(pc1, PC2), "pc2 is in VLAN 20"
        rc, _out = _exec(_machine(docker_client, lab_hash, 'r1'), 'ip link show eth0.10')
        if rc == 0:  # the 8021q module of the host is available
            assert _ping(pc1, R1_VLAN10), "r1 reaches VLAN 10 tagged on its trunk port"

        # the console, for a privileged user
        r = _sre('exec', running_lab_name, 'lan', 'vlan/print')
        assert r.returncode == 0 and 'VLAN 0010' in r.stdout and 'VLAN 0020' in r.stdout, (r.stdout, r.stderr)
        r = _sre('exec', running_lab_name, 'lan', 'vlan/create', '10')
        assert r.returncode == 17 and 'error:' in r.stderr, (r.returncode, r.stderr)
        r = _sre('exec', running_lab_name, 'dmz', 'vlan/print')
        assert r.returncode == 1 and 'device dmz is a switch: it has no console' in r.stderr, r.stderr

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

        # a state runs a switch command: pc2 joins VLAN 10; the grade reads the switch
        def grades():
            r = _sre('eval', running_lab_name)
            assert r.returncode == 0, r.stderr
            return {g['title']: g['grade'] for g in json.loads(r.stdout)['grades']}

        assert grades() == {'pc2 in the VLAN of pc1': 0, 'pc1 reaches pc2': 0}
        r = _sre_user('state', running_lab_name, 'move')
        assert r.returncode == 0, r.stderr
        # asked twice: the evaluation has just looked for pc2 from pc1 and found nobody, and a
        # packet sent while that resolution is still pending fails with it (seen when the state
        # takes about as long as the resolution, 3 s)
        assert _ping(pc1, PC2) or _ping(pc1, PC2), "the state moved the port of pc2 to VLAN 10"
        assert grades() == {'pc2 in the VLAN of pc1': 1, 'pc1 reaches pc2': 1}
        r = _sre('state', running_lab_name, 'back')
        assert r.returncode == 0, r.stderr
        assert not _ping(pc1, PC2)

        r = _sre('export', running_lab_name)
        assert r.returncode == 0, r.stderr
        import base64
        import io
        import zipfile
        with zipfile.ZipFile(io.BytesIO(base64.b64decode(r.stdout))) as z:
            lab_conf = next(z.read(n).decode() for n in z.namelist() if n.endswith('lab.conf'))
        assert 'pc1[0]="lan/vlan=10"' in lab_conf and 'r1[0]="lan/trunk=10,20"' in lab_conf, lab_conf
        assert 'CD_MODE[lan]="managed"' in lab_conf and 'CD_MODE[dmz]="switch"' in lab_conf, lab_conf
        assert 'CD_MODE[old]' not in lab_conf, lab_conf

        r = _sre('stop', running_lab_name)
        assert r.returncode == 0, r.stderr
        assert _containers(docker_client, lab_hash) == [] and _networks(docker_client, lab_hash) == []

    def test_restore_keeps_the_declared_switch_configuration(self, docker_client, labs_dir, projects, tmp_path,
                                                             no_exam):
        """A save file gives back the types of switch and the declared VLANs; what was changed
        on the console afterwards is not saved."""
        running_lab_name, lab_hash = _start_switch_lab(projects, labs_dir)
        r = _sre('state', running_lab_name, 'move')
        assert r.returncode == 0, r.stderr
        assert _ping(_machine(docker_client, lab_hash, 'pc1'), PC2)

        save_file = tmp_path / 'switches.sre'
        r = _sre('save', running_lab_name, '-o', str(save_file))
        assert r.returncode == 0, r.stderr
        before = _project_dirs()
        r = _sre_new('restore', str(save_file))
        assert r.returncode == 0, r.stderr[-3000:]
        (restored,) = _project_dirs() - before
        restored_hash = _lab_hash(restored)
        projects.append((restored, restored_hash))

        assert _switch_modes(docker_client, restored_hash) == _switch_modes(docker_client, lab_hash)
        pc1 = _machine(docker_client, restored_hash, 'pc1')
        assert _ping(pc1, PC3), "restore() configured the addresses again, pc3 is in VLAN 10"
        assert not _ping(pc1, PC2), "pc2 is back in its declared VLAN 20"
        r = _sre('exec', restored, 'lan', 'vlan/print')
        assert r.returncode == 0 and 'VLAN 0020' in r.stdout, (r.stdout, r.stderr)

        for name, h in ((restored, restored_hash), (running_lab_name, lab_hash)):
            r = _sre('stop', name)
            assert r.returncode == 0, r.stderr
            assert _containers(docker_client, h) == [] and _networks(docker_client, h) == []


class TestCable:
    """Two machines joined by a cable (`wan`) and by a cable-hub (`back`): what one end does is seen
    at the other end of the cable, never at the other end of the cable-hub."""

    @staticmethod
    def _start(projects, labs_dir):
        before = _project_dirs()
        r = _sre_new('start', '-p', str(labs_dir / 'cables.py'))
        assert r.returncode == 0, f"sre start failed:\n{r.stderr[-3000:]}"
        (running_lab_name,) = _project_dirs() - before
        lab_hash = _lab_hash(running_lab_name)
        projects.append((running_lab_name, lab_hash))
        if 'This host makes no cable' in r.stderr:
            pytest.skip(f"no cable on this host: {r.stderr.strip().splitlines()[-1]}")
        return running_lab_name, lab_hash

    @staticmethod
    def _carriers(*ends, expected, timeout=5):
        """Wait until the interfaces *ends*, `(container, interface)`, have the *expected* carriers;
        the ones they have at the end."""
        deadline = time.monotonic() + timeout
        while True:
            seen = ['LOWER_UP' in _exec(container, f'ip -o link show dev {interface}')[1]
                    for container, interface in ends]
            if seen == expected or time.monotonic() > deadline:
                return seen
            time.sleep(0.1)

    def test_each_end_sees_the_other_one(self, docker_client, labs_dir, projects):
        running_lab_name, lab_hash = self._start(projects, labs_dir)
        assert _switch_modes(docker_client, lab_hash) == {'wan': 'cable', 'back': 'hub', 'lan1': 'hub'}
        assert [network['name'] for network in _info(running_lab_name)['switches']] == ['wan', 'back', 'lan1']
        r1, r2 = _machine(docker_client, lab_hash, 'r1'), _machine(docker_client, lab_hash, 'r2')
        ends = ((r1, 'eth1'), (r2, 'eth0'), (r1, 'eth2'))       # wan, wan, back
        assert self._carriers(*ends, expected=[True, True, True]) == [True, True, True]
        r = _sre('eval', running_lab_name)
        assert r.returncode == 0 and [g['grade'] for g in json.loads(r.stdout)['grades']] == [1, 1, 1, 1], r.stdout

        r = _sre('state', running_lab_name, 'cut')              # both interfaces of r2 down
        assert r.returncode == 0, r.stderr
        assert self._carriers(*ends, expected=[False, False, True]) == [False, False, True]
        r = _sre('state', running_lab_name, 'mend')
        assert r.returncode == 0, r.stderr
        assert self._carriers(*ends, expected=[True, True, True]) == [True, True, True]
        assert _ping(r1, '10.97.0.2'), "the cable carries the frames again"

        assert _exec(r1, 'ip link set eth1 down')[0] == 0        # the other way
        assert self._carriers((r2, 'eth0'), expected=[False]) == [False]
        assert _exec(r1, 'ip link set eth1 up')[0] == 0
        assert self._carriers((r2, 'eth0'), expected=[True]) == [True]

        r2.kill()                                               # a machine that is gone
        assert self._carriers((r1, 'eth1'), (r1, 'eth2'), expected=[False, True]) == [False, True]

        r = _sre('stop', running_lab_name)
        assert r.returncode == 0, r.stderr
        assert _containers(docker_client, lab_hash) == [] and _networks(docker_client, lab_hash) == []

    def test_large_frames(self, docker_client, labs_dir, projects):
        _running_lab_name, lab_hash = self._start(projects, labs_dir)
        r1, r2 = _machine(docker_client, lab_hash, 'r1'), _machine(docker_client, lab_hash, 'r2')
        assert _exec(r1, 'ip link set eth1 mtu 9000')[0] == 0 and _exec(r2, 'ip link set eth0 mtu 9000')[0] == 0
        for payload in (1472, 4000, 8972):
            rc, out = _exec(r1, f'ping -c 2 -i 0.2 -W 2 -M do -s {payload} 10.97.0.2')
            assert rc == 0, f"payload {payload}:\n{out}"

    def test_a_restored_project_has_its_cable(self, docker_client, labs_dir, projects, tmp_path, no_exam):
        running_lab_name, lab_hash = self._start(projects, labs_dir)
        save_file = tmp_path / 'cables.sre'
        r = _sre('save', running_lab_name, '-o', str(save_file))
        assert r.returncode == 0, r.stderr
        before = _project_dirs()
        r = _sre_new('restore', str(save_file))
        assert r.returncode == 0, r.stderr[-3000:]
        (restored,) = _project_dirs() - before
        restored_hash = _lab_hash(restored)
        projects.append((restored, restored_hash))
        assert _switch_modes(docker_client, restored_hash) == _switch_modes(docker_client, lab_hash)
        r1 = _machine(docker_client, restored_hash, 'r1')
        assert _ping(r1, '10.97.0.2')
        r = _sre('state', restored, 'cut')
        assert r.returncode == 0, r.stderr
        assert self._carriers((r1, 'eth1'), (r1, 'eth2'), expected=[False, True]) == [False, True]
        # the cable of the project that was saved is another one
        of_the_first = _machine(docker_client, lab_hash, 'r1')
        assert self._carriers((of_the_first, 'eth1'), expected=[True]) == [True]


# ---------------------------------------------------------------------------
# sysctl writes in a non-privileged machine
# ---------------------------------------------------------------------------

def _assert_state_files(running_lab_name):
    """What the initial state of `FILES_LAB` leaves in its machines, read through `sre exec`
    (the Podman tests use it too)."""
    r = _sre('exec', running_lab_name, 'router', 'sh', '-c',
             "stat -c '%n %u:%g %a' /srv/f /srv/g /etc/hosts && cat /srv/f /srv/g /etc/hosts")
    assert r.returncode == 0, r.stderr
    assert r.stdout.splitlines() == ['/srv/f 0:0 644', '/srv/g 33:4 640', '/etc/hosts 0:0 644',
                                     'new', 'g', '127.0.0.1 localhost']
    for machine in ('router', 'client'):
        r = _sre('exec', running_lab_name, machine, 'test', '-x', params.exetests_machines_path)
        assert r.returncode == 0, f"{machine}: no {params.exetests_machines_path}"


class TestMachineStatus:
    """Whether a machine runs is what Docker says of its container: `sre exec` and `sre connect`
    ask it before anything, and `info.json` keeps it for each machine."""

    def test_the_status_of_the_machines(self, docker_client, labs_dir, projects):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        assert {m['name']: m['status'] for m in _info(running_lab_name)['machines']} == {
            'router': 'running', 'client': 'running'}
        r = _sre('exec', running_lab_name, 'client', 'true')
        assert r.returncode == 0, r.stderr
        _machine(docker_client, lab_hash, 'client').stop(timeout=0)
        r = _sre('exec', running_lab_name, 'client', 'true')
        assert r.returncode == 1 and 'Machine not running' in r.stderr, (r.returncode, r.stderr)
        r = _sre('exec', running_lab_name, 'router', 'true')     # the other machine still answers
        assert r.returncode == 0, r.stderr


class TestStateFiles:
    """The files a state writes (`NetScheme0.file()`) belong to who the lab says.  A file of
    root is not given to root by a command of its own: the archive it comes in says so, with
    every engine, also where a file of another user was."""

    def test_the_owner_of_the_files_a_state_writes(self, docker_client, labs_dir, projects):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'files.py')
        _assert_state_files(running_lab_name)


class TestSysctlWritable:
    """The states (`lib/net_config.py`: `REMOUNT_PROC_SYS_CMD`, then `sysctl -w`) and the students
    write `net.*` sysctls in non-privileged machines.  Docker's `docker-default` AppArmor profile
    (enforced on a stock Debian / Ubuntu host) denies the remount of /proc/sys and every write
    under /proc/sys/net/ without any audit line; the Kathara fork therefore runs the non-privileged
    devices with `apparmor=unconfined`.  Without it, `initial` left `ip_forward=1` on every machine
    and the first evaluation of the static routing lab credited the routers (2026-10-19)."""

    def test_non_privileged_machine_can_write_net_sysctl(self, docker_client, labs_dir, projects):
        running_lab_name, lab_hash = _start(projects, labs_dir / 'non_privileged.py')
        router = _machine(docker_client, lab_hash, 'router')
        assert not router.attrs['HostConfig']['Privileged']
        rc, out = _exec(router, f'{REMOUNT_PROC_SYS_CMD} && sysctl -w net.ipv4.ip_forward=1 '
                                '&& sysctl -w net.ipv4.ip_forward=0 && cat /proc/sys/net/ipv4/ip_forward')
        profile = router.attrs.get('AppArmorProfile') or 'none'
        assert rc == 0 and out.strip().endswith('0'), \
            f"sysctl writes refused in a non-privileged machine (AppArmor profile: {profile}):\n{out}"
