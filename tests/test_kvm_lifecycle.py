"""
Integration tests of the kathara-kvm engine with its REAL virtual machine: what is its own.

The life of a project with this engine (start, stop, save and restore, switches, privileged
machines, the student path) is checked by `tests/test_docker_lifecycle.py`, which asks the Docker
daemon of the virtual machine on a host whose default engine is kathara-kvm, and the labs by
`tests/test_docker_labs.py`.  Here, on any host that allows the engine: a project started in the
virtual machine while another engine is the default one, the code of a lab with privileged
machines run without root, what the engine refuses, a user of the host who may not reach its
daemon, the displays of the host reached by a machine (and nothing else of its loopback),
its clock kept at the one of the host, and the virtual machine stopped once idle and started again by the next project.

Requirements — the file is skipped otherwise: run as root, the engine among those the host
allows (`container_engines_allowed` / `container_engines_allowed_by_host` of params.py, or its
default engine), its socket there (`make kvm-setup`, `make kvm-image`), the SRE images in the
virtual machine or a way to download them, and a writable directory of
`params.authorized_src_dir`.  Excluded from `make tests`; run by `make kvm-tests`.

Not checked here (it needs a VirtualBox machine): a lab refused while VirtualBox runs one.
"""
import asyncio
import json
import os
import shutil
import socket
import stat
import subprocess
import threading
import time
from pathlib import Path

import pytest

from SRE import params

# Skipped as a whole (one line of the `-ra` summary), like the other lifecycle files.
if os.geteuid() != 0:
    pytest.skip("the tests of the kathara-kvm engine must run as root", allow_module_level=True)
ENGINE = params.container_engine_kathara_kvm
try:
    _ALLOWED = params.host_allowed_engines()
except ValueError as e:
    pytest.skip(str(e), allow_module_level=True)
if ENGINE not in _ALLOWED:
    pytest.skip("this host does not allow the kathara-kvm engine (container_engines_allowed / "
                "container_engines_allowed_by_host)", allow_module_level=True)
try:
    if not stat.S_ISSOCK(os.stat(params.kvm_docker_socket).st_mode):
        raise OSError("not a socket")
except OSError:
    pytest.skip(f"the kathara-kvm engine is not set up on this host (no socket {params.kvm_docker_socket})",
                allow_module_level=True)

from SRE.engine import kvm_relay  # noqa: E402
from SRE.origin import recorded_engine  # noqa: E402
from test_docker_lifecycle import (  # noqa: E402, F401  (labs_dir, no_exam: fixtures)
    NON_PRIVILEGED_LAB, PRIVILEGED_LAB, PROJECTS, _client_of_the_virtual_machine, _containers, _exec, _lab_hash,
    _machine, _networks, _project_dirs, _sre, _sre_user, _user_public_dir, labs_dir, no_exam)
import who_runs_lab  # noqa: E402

DEFAULT = _ALLOWED[0]
CHOSEN = ('--engine', ENGINE)       # a privileged caller names the engine: the default one may be another
HOST_ENV = '/etc/sre-kvm/host.env'  # what the set-up wrote for the units of the virtual machine
API_PORT = 2375                     # the vsock port of the daemon in the guest (scripts/kvm-setup.sh)
STATE_WAIT = 90                     # seconds, beyond the idle delay, given to the units to stop the machine

# a lab only the virtual machine runs, whatever the default engine of the host
ONLY_HERE_LAB = NON_PRIVILEGED_LAB.replace(
    'title = "docker lifecycle test (non-privileged)"',
    f'title = "kvm lifecycle test (this engine alone)"\ncontainer_engines = ("{ENGINE}",)')
# its own code tells who runs it: a state writes the ids of the `sre` process into a machine,
# the grade gives its points when the process is not root
WHO_RUNS_THE_LAB = PRIVILEGED_LAB.replace(
    'from SRE.lib_sre import Data0, NetScheme0, Grade0\n',
    'import os\nfrom SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state\n').replace(
    'title = "docker lifecycle test (privileged)"',
    'title = "kvm lifecycle test (who runs the code of the lab)"\nallow_user_states = True').replace(
    'class Grade(Grade0):',
    """    @sre_state()
    def initial(self):
        self.who()

    @sre_state(user_allowed=True)
    def who(self):
        self.cmd('client', f"echo '{os.getresuid()} {os.getresgid()}' > /root/ids")


class Grade(Grade0):""").replace(
    "        self.add_grade_element(title='dummy', grade=0, max_grade=1)",
    "        self.add_grade_element(title='not_root', grade=int(0 not in os.getresuid()), max_grade=1)")
PRIVATE_VOLUME_LAB = NON_PRIVILEGED_LAB.replace(
    "_machine_specs = {'router': {}, 'client': {}}",
    "_machine_specs = {'router': {'volumes': [['data', '/data', 'rw', 'private']]}, 'client': {}}")
PUBLISHED_PORT_LAB = NON_PRIVILEGED_LAB.replace(
    "_machine_specs = {'router': {}, 'client': {}}",
    "_machine_specs = {'router': {'bridged': True, 'ports': ['184XX:80/tcp', '185XX:53/udp']}, 'client': {}}")
OUTSIDE_LAB = NON_PRIVILEGED_LAB.replace(
    "_machine_specs = {'router': {}, 'client': {}}",
    "_machine_specs = {'router': {'bridged': True}, 'client': {}}")
for _text, _mark in ((ONLY_HERE_LAB, 'container_engines'), (WHO_RUNS_THE_LAB, 'def who'), (WHO_RUNS_THE_LAB, 'not_root'),
                     (PRIVATE_VOLUME_LAB, "'private'"), (PUBLISHED_PORT_LAB, "'ports'"), (OUTSIDE_LAB, "'bridged'")):
    assert _mark in _text


@pytest.fixture(scope='module')
def vm_client():
    """A client of the Docker daemon of the virtual machine (the first connection starts it)."""
    docker = pytest.importorskip('docker')
    try:
        return _client_of_the_virtual_machine(docker)
    except Exception as e:  # noqa: BLE001 - the state file says why
        pytest.skip(f"the virtual machine of this host does not start: {e} (state: {_state()})")


@pytest.fixture(scope='module')
def kvm_labs(labs_dir):
    for name, text in (('only_here.py', ONLY_HERE_LAB), ('who_runs.py', WHO_RUNS_THE_LAB),
                       ('private_volume.py', PRIVATE_VOLUME_LAB), ('published_port.py', PUBLISHED_PORT_LAB),
                       ('outside.py', OUTSIDE_LAB)):
        (labs_dir / name).write_text(text)
        (labs_dir / name).chmod(0o644)
    return labs_dir


@pytest.fixture
def projects(vm_client):
    """Registry of the projects a test creates; whatever is left is stopped, and any container
    or network of the virtual machine still carrying their hash is removed."""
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
        for container in _containers(vm_client, lab_hash):
            container.remove(force=True)
        for network in _networks(vm_client, lab_hash):
            try:
                network.remove()
            except Exception:  # noqa: BLE001
                pass


def _start(projects, lab_path, *options):
    before = _project_dirs()
    r = _sre('start', *options, '-p', str(lab_path))
    assert r.returncode == 0, f"sre start failed:\n{r.stderr[-3000:]}"
    (running_lab_name,) = _project_dirs() - before
    lab_hash = _lab_hash(running_lab_name)
    projects.append((running_lab_name, lab_hash))
    return running_lab_name, lab_hash


def _stop(vm_client, running_lab_name, lab_hash):
    r = _sre('stop', running_lab_name)
    assert r.returncode == 0, r.stderr
    assert _containers(vm_client, lab_hash) == [] and _networks(vm_client, lab_hash) == []
    assert not (PROJECTS / running_lab_name).exists()


def _state() -> str:
    try:
        return Path(params.kvm_state_file).read_text().strip()
    except OSError:
        return ''


def _host_setting(name: str) -> str:
    for line in Path(HOST_ENV).read_text().splitlines():
        if line.startswith(name + '='):
            return line.split('=', 1)[1]
    raise KeyError(name)


def _of_the_host_docker(lab_hash):
    """The names of the containers of the Docker daemon of the HOST with that hash; None on a
    host without Docker (what this engine is for)."""
    try:
        import docker
        client = docker.from_env()
        client.ping()
    except Exception:  # noqa: BLE001
        return None
    return [c.name for c in client.containers.list(all=True, filters={'label': [f'lab_hash={lab_hash}']})]


class TestAProjectInTheVirtualMachine:
    def test_started_stopped_and_nothing_left(self, vm_client, kvm_labs, projects):
        running_lab_name, lab_hash = _start(projects, kvm_labs / 'non_privileged.py', *CHOSEN)
        assert recorded_engine(params.origin_filename(running_lab_name)) == ENGINE
        containers = _containers(vm_client, lab_hash)
        assert {c.labels['name'] for c in containers} == {'router', 'client'}
        assert all(c.status == 'running' and c.labels['user'].startswith(f'{params.sre_user}-') for c in containers)
        assert _of_the_host_docker(lab_hash) in (None, []), "nothing of the project is in the Docker of the host"
        assert _state() == 'running'
        r = _sre('status', '--json')
        assert r.returncode == 0, r.stderr
        engines = {project[params.running_lab_name_keyword]: project[params.origin_engine_keyword]
                   for project in json.loads(r.stdout)[params.status_projects_keyword]}
        assert engines.get(running_lab_name) == ENGINE
        r = _sre('exec', running_lab_name, 'router', 'cat', '/root/from_initial')
        assert (r.returncode, r.stdout.strip()) == (0, 'from-initial'), r.stderr
        r = _sre('eval', running_lab_name)
        assert r.returncode == 0 and 'grades' in json.loads(r.stdout), r.stderr[-2000:]
        _stop(vm_client, running_lab_name, lab_hash)

    def test_a_lab_no_other_engine_runs_needs_no_option(self, vm_client, kvm_labs, projects):
        """On a host whose default engine is another one (Podman for every lab it can run), a
        lab that does not accept it is started here without anyone choosing."""
        running_lab_name, lab_hash = _start(projects, kvm_labs / 'only_here.py')
        assert recorded_engine(params.origin_filename(running_lab_name)) == ENGINE
        assert len(_containers(vm_client, lab_hash)) == 2
        _stop(vm_client, running_lab_name, lab_hash)

    def test_the_code_of_a_lab_with_privileged_machines_never_runs_as_root(self, vm_client, kvm_labs, projects, no_exam):
        """The root of a machine is root in the virtual machine, not on the host: such a lab
        is handled like any other, its states and its grade run after root is dropped for good."""
        if not params.allow_privileged_machines:
            pytest.skip("params.allow_privileged_machines is False")
        gid = who_runs_lab.ACCOUNT_GID      # the group of the commands on this host
        dropped = f"({params.sre_uid}, {params.sre_uid}, {params.sre_uid}) ({gid}, {gid}, {gid})\n"
        running_lab_name, lab_hash = _start(projects, kvm_labs / 'who_runs.py', *CHOSEN)
        client = _machine(vm_client, lab_hash, 'client')
        assert _exec(client, 'cat /root/ids') == (0, dropped)
        for state in (_sre, _sre_user):
            assert _exec(client, 'rm -f /root/ids')[0] == 0
            r = state('state', running_lab_name, 'who')
            assert r.returncode == 0, r.stderr
            assert _exec(client, 'cat /root/ids') == (0, dropped)
        r = _sre('eval', running_lab_name)
        assert r.returncode == 0, r.stderr[-3000:]
        assert {g['title']: g['grade'] for g in json.loads(r.stdout)['grades']} == {'not_root': 1}
        srv = _machine(vm_client, lab_hash, 'srv')
        assert srv.attrs['HostConfig']['Privileged'] is True
        assert _exec(srv, 'systemctl is-system-running')[1].strip() in ('running', 'degraded', 'starting')
        _stop(vm_client, running_lab_name, lab_hash)


# ---------------------------------------------------------------------------
# Root only at entry
# ---------------------------------------------------------------------------

@pytest.fixture(scope='module')
def lab_that_tells(labs_dir):
    return who_runs_lab.Trace(labs_dir, engines=(ENGINE,))


@pytest.fixture
def trace(lab_that_tells):
    lab_that_tells.reset()
    yield lab_that_tells
    lab_that_tells.reset()


def _of_the_labs(vm_client):
    """The machines and the networks of the labs in the virtual machine."""
    return (sorted(c.name for c in vm_client.containers.list(all=True, filters={'label': ['app=kathara']})),
            sorted(n.name for n in vm_client.networks.list() if 'lab_hash' in (n.attrs.get('Labels') or {})))


@pytest.fixture
def host(vm_client, projects):
    return who_runs_lab.Host(projects, stop=lambda running_lab_name, lab_hash: _stop(vm_client, running_lab_name, lab_hash),
                             left=lambda: _of_the_labs(vm_client))


class TestRootOnlyAtEntry:
    """On a host whose engines need no root, the code of a lab never runs in a process that is
    root or can become root again, and the two commands that still need root once the lab has
    run (`save`, `restore`) run it in a process of its own.  The lab, which tells who runs it at
    each of its points, and the scenarios: `who_runs_lab.py`."""

    def test_every_command_that_runs_the_code_of_a_lab(self, host, trace, tmp_path, no_exam):
        who_runs_lab.the_commands_of_a_project(host, trace, tmp_path)

    def test_the_docker_daemon_of_the_host_is_out_of_reach(self, host, trace, no_exam):
        who_runs_lab.no_other_way_to_the_docker_daemon(host, trace, user_manager=False)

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


class TestWhatTheEngineRefuses:
    """The virtual machine sees the public directory of the projects only: a private volume is
    refused at the start, which then leaves nothing."""

    @pytest.mark.parametrize('lab, said', [
        ('private_volume.py', "is not available with the engine of this project"),
    ])
    def test_refused_and_nothing_left(self, vm_client, kvm_labs, lab, said):
        before = _project_dirs()
        machines = {c.id for c in vm_client.containers.list(all=True, filters={'label': ['app=kathara']})}
        public = set(os.listdir(params.sre_user_public_dir))
        r = _sre('start', *CHOSEN, '-p', str(kvm_labs / lab))
        assert r.returncode == 1 and said in r.stderr and 'Traceback' not in r.stderr, r.stderr[-2000:]
        assert "machine 'router': " in r.stderr
        assert _project_dirs() == before and set(os.listdir(params.sre_user_public_dir)) == public
        assert {c.id for c in vm_client.containers.list(all=True, filters={'label': ['app=kathara']})} == machines


# what the machine of the lab answers on the ports it publishes (its own Python)
TCP_SERVICE = '''
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("", 80)); s.listen(8)
while True:
    c, _ = s.accept(); data = c.recv(100); c.sendall(b"from-router:" + data); c.close()
'''
UDP_SERVICE = '''
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("", 53))
while True:
    data, peer = s.recvfrom(100); s.sendto(b"from-router:" + data, peer)
'''


def _served_ports(lab_hash) -> dict:
    """``{protocol: (port, error)}`` of what the relay of the host serves for *lab_hash*."""
    try:
        status = json.loads(Path(params.kvm_ports_file).read_text())
    except (OSError, ValueError):
        return {}
    return {entry['protocol']: (entry['port'], entry['error']) for entry in status['ports'] if entry['lab_hash'] == lab_hash}


def _tcp_ask(port, sent=b'hello'):
    """The answer of the service, read to its end: the service closes first, so does the relay,
    and its side of the connection then keeps the port for a minute (TIME-WAIT).  Nothing at
    all is the answer of a port whose service does not listen yet."""
    with socket.create_connection(('127.0.0.1', port), timeout=5) as connection:
        connection.sendall(sent)
        answer = b''
        while chunk := connection.recv(100):
            answer += chunk
        return answer


def _udp_ask(port, sent=b'query'):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(2)
        client.sendto(sent, ('127.0.0.1', port))
        return client.recv(100)


def _until(ask, wanted, seconds=20):
    """What *ask()* answers once the service is up (it is started in the machine by the test):
    *wanted*, or its last answer (None for an error) when the time is over."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            answer = ask()
        except OSError:
            answer = None
        if answer == wanted or time.monotonic() > deadline:
            return answer
        time.sleep(0.25)


def _free(protocol, port) -> bool:
    """Whether nobody listens on the TCP port, or has the UDP port.  The connections a listener
    that is gone closed first still keep a TCP port for a minute: not somebody listening."""
    kind = socket.SOCK_DGRAM if protocol == 'udp' else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, kind) as probe:
        if protocol != 'udp':
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(('', port))
        except OSError:
            return False
    return True


class TestThePublishedPorts:
    """The ports a machine with an outside interface publishes, published on the host by the
    relay of the host (TCP and UDP), as with Docker and Podman."""

    def test_a_published_port_reaches_its_machine(self, vm_client, kvm_labs, projects):
        running_lab_name, lab_hash = _start(projects, kvm_labs / 'published_port.py', *CHOSEN)
        served = _served_ports(lab_hash)
        (tcp, tcp_error), (udp, udp_error) = served['tcp'], served['udp']
        assert tcp in range(18400, 18500) and udp in range(18500, 18600) and tcp_error is udp_error is None, served
        router = _machine(vm_client, lab_hash, 'router')
        for service in (TCP_SERVICE, UDP_SERVICE):
            router.exec_run(['python3', '-c', service], detach=True)
        assert _until(lambda: _tcp_ask(tcp), b'from-router:hello') == b'from-router:hello'
        assert _until(lambda: _udp_ask(udp), b'from-router:query') == b'from-router:query'
        assert _tcp_ask(tcp, b'again') == b'from-router:again'
        # the same port asked by another project: refused before anything is made
        (kvm_labs / 'same_port.py').write_text(PUBLISHED_PORT_LAB.replace("'184XX:80/tcp'", f"'{tcp}:80/tcp'"))
        (kvm_labs / 'same_port.py').chmod(0o644)
        before, machines = _project_dirs(), {c.id for c in vm_client.containers.list(all=True)}
        r = _sre('start', *CHOSEN, '-p', str(kvm_labs / 'same_port.py'))
        assert r.returncode == 1 and f"the port {tcp}/tcp of this host is taken" in r.stderr, r.stderr[-2000:]
        assert _project_dirs() == before and {c.id for c in vm_client.containers.list(all=True)} == machines
        _stop(vm_client, running_lab_name, lab_hash)
        # the ports are closed with the project
        assert _served_ports(lab_hash) == {}
        assert _free('tcp', tcp) and _free('udp', udp)
        # and a project may ask the same port at once, though the connections the relay closed
        # keep it for a minute
        again, again_hash = _start(projects, kvm_labs / 'same_port.py', *CHOSEN)
        assert _served_ports(again_hash)['tcp'] == (tcp, None)
        _stop(vm_client, again, again_hash)


AS_ANOTHER_USER = r'''
import socket, sys
path, cid, port = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
try:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(path)
    print("socket: connected")
except PermissionError:
    print("socket: permission denied")
request = b"GET /version HTTP/1.0\r\nHost: docker\r\n\r\n"
try:
    with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as s:
        s.settimeout(20)
        s.connect((cid, port))
        s.sendall(request)
        answer = b""
        while chunk := s.recv(4096):
            answer += chunk
    print("vsock:", len(answer), "bytes")
except OSError as e:
    print("vsock:", type(e).__name__)
'''


class TestTheHost:
    def test_a_user_of_the_host_does_not_reach_the_daemon(self, vm_client):
        """The daemon of the virtual machine is root there.  Its socket on the host belongs to
        the account of the commands of SRE, which reach it by their uid whatever their group;
        and vsock, which any user of the host may open to the guest, gives nothing to whoever
        does not have the secret of the relay."""
        mode = os.stat(params.kvm_docker_socket)
        assert stat.S_IMODE(mode.st_mode) == 0o600 and mode.st_uid == params.sre_uid
        assert stat.S_IMODE(os.stat(Path(params.kvm_dir) / 'token').st_mode) == 0o600
        assert stat.S_IMODE(os.stat(params.kvm_dir).st_mode) == 0o700
        # the program on its command line: that user reads no file of the test
        r = subprocess.run(['/usr/bin/python3', '-I', '-c', AS_ANOTHER_USER, params.kvm_docker_socket,
                            _host_setting('KVM_CID'), str(API_PORT)], capture_output=True, text=True, timeout=60,
                           user='nobody', group='nogroup', extra_groups=[], cwd='/')
        assert r.returncode == 0, r.stderr
        answers = r.stdout.splitlines()
        assert answers[0] == "socket: permission denied", r.stdout
        # the guest closes without a word (or resets) a connection that does not start with the secret
        assert answers[1] in ("vsock: 0 bytes", "vsock: ConnectionResetError"), r.stdout
        assert vm_client.ping(), "the daemon still answers the host"

    def test_a_machine_reaches_the_displays_of_the_host_and_nothing_else_of_its_loopback(self, vm_client, kvm_labs,
                                                                                         projects):
        """A machine with an outside interface names the host `params.sre_host_ip`: in the
        virtual machine that address is the guest, where a relay carries the ports of the X
        displays (6000 to 6099) to the same ports of the loopback of the host, and no other."""
        def listener(ports):
            """A listener of this test on the loopback of the host, on the first free port."""
            for port in ports:
                server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    server.bind(('127.0.0.1', port))
                except OSError:
                    server.close()
                    continue
                server.listen(4)
                server.settimeout(1)
                return server, port
            pytest.skip("no free port for the test on the loopback of this host")

        display, display_port = listener(range(6090, 6100))
        other, other_port = listener(range(47123, 47200))
        received, done = [], threading.Event()

        def accept(server, name):
            while not done.is_set():
                try:
                    connection, peer = server.accept()
                except OSError:
                    continue
                with connection:
                    connection.settimeout(5)
                    try:
                        received.append((name, peer[0], connection.recv(100)))
                        connection.sendall(b'welcome\n')
                    except OSError:
                        pass
        threads = [threading.Thread(target=accept, args=pair, daemon=True)
                   for pair in ((display, 'display'), (other, 'other'))]
        for thread in threads:
            thread.start()
        try:
            running_lab_name, lab_hash = _start(projects, kvm_labs / 'outside.py', *CHOSEN)
            router = _machine(vm_client, lab_hash, 'router')

            def ask(address, port):
                return _exec(router, f"timeout 8 bash -c 'exec 3<>/dev/tcp/{address}/{port} && echo hello >&3 && "
                                     f"head -n 1 <&3'")
            assert ask(params.sre_host_ip, display_port) == (0, 'welcome\n')
            assert received == [('display', '127.0.0.1', b'hello\n')]
            # a port that is no display, by the address of the host and by the gateway of the guest
            for address in (params.sre_host_ip, _host_setting('KVM_GUEST_GATEWAY')):
                rc, out = ask(address, other_port)
                assert rc != 0 and 'welcome' not in out, (address, out)
            assert [name for name, _, _ in received] == ['display']
            _stop(vm_client, running_lab_name, lab_hash)
        finally:
            done.set()
            for server in (display, other):
                server.close()


def _late(container) -> float:
    """How late the clock of a machine is, in seconds (negative: ahead of the host)."""
    best = None
    for _ in range(5):
        before = time.time()
        rc, out = _exec(container, 'date +%s.%N')
        after = time.time()
        assert rc == 0, out
        if best is None or after - before < best[0]:
            best = (after - before, (before + after) / 2 - float(out))
    return best[1]


class TestTheClockOfTheVirtualMachine:
    """The files SRE puts in a machine carry the time of the host: a machine that is late has
    them in its future (a service then seems older than its configuration)."""

    def test_right_at_the_start_and_after_a_pause(self, vm_client, kvm_labs, projects):
        running_lab_name, lab_hash = _start(projects, kvm_labs / 'non_privileged.py', *CHOSEN)
        router = next(c for c in _containers(vm_client, lab_hash) if c.labels['name'] == 'router')
        assert abs(_late(router)) < 0.15
        # what QEMU does when the disk of the host is full, for some seconds
        qemu = f"unix:{Path(params.kvm_state_file).parent / 'vm' / 'qmp.sock'}"
        assert asyncio.run(kvm_relay.qmp(qemu, 'stop')) is not None
        try:
            time.sleep(8)
        finally:
            assert asyncio.run(kvm_relay.qmp(qemu, 'cont')) is not None
        deadline = time.monotonic() + 10
        while abs(_late(router)) >= 0.15 and time.monotonic() < deadline:
            time.sleep(0.5)
        assert abs(_late(router)) < 0.15
        _stop(vm_client, running_lab_name, lab_hash)


class TestTheVirtualMachineOnDemand:
    def test_stopped_when_idle_and_started_by_the_next_project(self, vm_client, kvm_labs, projects):
        """Nothing of the virtual machine is left on the host while no project needs it: the
        relay ends `kvm_idle_seconds` after the last project, systemd stops the machine, and
        the first project that comes starts it again."""
        idle = params.kvm_idle_seconds
        if not 0 < idle <= 60:
            pytest.skip(f"kvm_idle_seconds is {idle}: the stop of an idle virtual machine is not waited for "
                        f"(60 s at most for this test)")
        if vm_client.containers.list(filters={'label': ['app=kathara']}):
            pytest.skip("the virtual machine runs projects that are not the test's")
        vm_client.close()       # an open connection keeps the relay
        deadline = time.monotonic() + idle + STATE_WAIT
        while _state() != 'stopped' and time.monotonic() < deadline:
            time.sleep(1)
        assert _state() == 'stopped', "the virtual machine was not stopped once idle"
        user = params.kvm_user
        processes = subprocess.run(['ps', '-u', user, '-o', 'comm='], capture_output=True, text=True).stdout.split()
        assert processes == [], f"processes of {user} left: {processes}"
        assert not os.path.exists(os.path.join(os.path.dirname(params.kvm_state_file), 'vm'))
        assert stat.S_ISSOCK(os.stat(params.kvm_docker_socket).st_mode), "the socket stays: it starts the machine"

        started = time.monotonic()
        running_lab_name, lab_hash = _start(projects, kvm_labs / 'non_privileged.py', *CHOSEN)
        took = time.monotonic() - started
        assert _state() == 'running' and took < params.kvm_start_timeout, took
        assert len(_containers(vm_client, lab_hash)) == 2
        _stop(vm_client, running_lab_name, lab_hash)

    def test_a_project_whose_machines_all_ended(self, vm_client, kvm_labs, projects):
        """The machines of a project all ended (halted by the student, killed) and the project
        is still there.  The virtual machine stops once idle all the same — while something
        goes on asking its daemon where a web agent measures the projects (a socket that is no
        use of the machine) —, and then neither an evaluation of that project nor its stop
        start the machine again: what they would learn is known.  The next project starts it,
        and nothing of the dead one is left in it."""
        idle = params.kvm_idle_seconds
        if not 0 < idle <= 60:
            pytest.skip(f"kvm_idle_seconds is {idle}: the stop of an idle virtual machine is not waited for "
                        f"(60 s at most for this test)")
        dead, dead_hash = _start(projects, kvm_labs / 'non_privileged.py', *CHOSEN)
        machines = _containers(vm_client, dead_hash)
        for container in machines:
            container.kill()
        for container in machines:
            container.wait(timeout=60)      # the daemon lists a killed machine as running for a moment
        if vm_client.containers.list(filters={'label': ['app=kathara']}):
            pytest.skip("the virtual machine runs projects that are not the test's")
        assert len(_containers(vm_client, dead_hash)) == 2, "the machines that ended are still listed by the daemon"
        vm_client.close()       # an open connection keeps the relay
        observed = 0
        deadline = time.monotonic() + idle + STATE_WAIT
        while _state() != 'stopped' and time.monotonic() < deadline:
            observed += _observe()
            time.sleep(2)
        assert _state() == 'stopped', "machines that ended, or the questions of who observes, kept the virtual machine"
        assert observed >= 2, "the daemon was not asked where the web agent asks it"
        assert not os.path.exists(params.kvm_observe_socket), "that socket outlived the machine: it would start it"

        evaluation = _sre('eval', dead)
        assert evaluation.returncode != 0
        assert "the machines of this project no longer run" in evaluation.stderr + evaluation.stdout
        assert _sre('exec', dead, 'router', 'true').returncode != 0
        assert _state() == 'stopped', "a command about a project whose machines are gone started the virtual machine"
        stopped = _sre('stop', dead)
        assert stopped.returncode == 0, stopped.stderr
        assert not (PROJECTS / dead).exists() and _state() == 'stopped'
        projects.remove((dead, dead_hash))      # nothing to look for in a machine that is down

        running_lab_name, lab_hash = _start(projects, kvm_labs / 'non_privileged.py', *CHOSEN)
        assert _state() == 'running'
        assert _containers(vm_client, dead_hash) == [], "the guest keeps what an earlier run left"
        _stop(vm_client, running_lab_name, lab_hash)


def _observe() -> int:
    """One question to the daemon of the virtual machine where the web agent measures the
    projects; 1 when it was answered, 0 when the socket is not there (the machine is down) or
    does not answer."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(10)
            connection.connect(params.kvm_observe_socket)
            connection.sendall(b"GET /containers/json HTTP/1.0\r\nHost: docker\r\n\r\n")
            answer = b""
            while chunk := connection.recv(65536):
                answer += chunk
    except OSError:
        return 0
    return int(answer.startswith(b"HTTP/1.") and b" 200 " in answer.split(b"\r\n", 1)[0])
