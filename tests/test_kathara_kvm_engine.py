"""
The kathara-kvm engine (`src/SRE/engine/kathara_kvm_engine.py`): the Kathara engine with the
Docker daemon of a virtual machine.  Nothing here needs a virtual machine nor a Docker daemon:
Kathara's manager of that daemon is a stand-in, and its socket a file of the test.
(The real thing: `tests/test_docker_lifecycle.py` and `tests/test_kvm_lifecycle.py` on a host
whose engine is kathara-kvm, `make kvm-tests`.)
"""
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import types
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import docker.errors
import pytest

from SRE import params
from SRE.engine import Engine, EngineError, get_engine, kathara_engine, kathara_kvm_engine, save_format, vde_console
from SRE.engine import kvm_console, kvm_relay, kvm_room
from SRE.engine.base import EngineFull, StoredImage, SwitchCommandError
from SRE.engine.kathara_kvm_engine import KatharaKvmEngine
from fake_plugins import OLD_DOCKER

KVM = params.container_engine_kathara_kvm
FIRST_ID = 196608


def a_lab(lab_hash='h', **machines):
    """What stands for a lab of Kathara: its hash and its machines, each given by its meta."""
    return SimpleNamespace(hash=lab_hash, shared_path=None,
                           machines={name: SimpleNamespace(meta=meta) for name, meta in machines.items()})


@pytest.fixture
def short_dir():
    """A directory with a short path: the path of a unix socket is limited to about 100 bytes."""
    path = tempfile.mkdtemp(prefix='srekv-', dir='/tmp')
    yield Path(path)
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def host(monkeypatch, tmp_path, short_dir):
    """The parameters of a host set up for the engine, all under directories of the test."""
    public, projects = tmp_path / 'home', tmp_path / 'projects'
    public.mkdir()
    projects.mkdir()
    monkeypatch.setattr(params, 'sre_user_public_dir', str(public))
    monkeypatch.setattr(params, 'sre_projects_dir', str(projects))
    monkeypatch.setattr(params, 'kvm_docker_socket', str(short_dir / 'docker.sock'))
    monkeypatch.setattr(params, 'kvm_state_file', str(short_dir / 'state'))
    monkeypatch.setattr(params, 'kvm_start_timeout', 2)
    monkeypatch.setattr(params, 'kvm_user', 'sre-kvm')
    monkeypatch.setattr(kathara_kvm_engine, '_POLL', 0.05)
    monkeypatch.setattr(kathara_kvm_engine, '_PING_TIMEOUT', 1.0)
    subuid = tmp_path / 'subuid'
    subuid.write_text(f"user1:100000:65536\nsre-kvm:{FIRST_ID}:65536\n")
    monkeypatch.setattr(kathara_kvm_engine, '_SUBUID', str(subuid))
    monkeypatch.setattr(kathara_kvm_engine, '_SUBGID', str(subuid))
    return SimpleNamespace(public=public, projects=projects, state=short_dir / 'state', socket=short_dir / 'docker.sock',
                           subuid=subuid)


class MachineNotFoundError(Exception):
    """Stands for Kathara's exception of that name (the engine knows it by its name)."""


class Manager:
    """What stands for Kathara's manager of the daemon of the virtual machine: it notes each
    call with the number of calls of the engine in progress when it was made."""

    def __init__(self):
        self.calls = []
        self.client = MagicMock()
        self.docker_link = MagicMock()
        self.docker_link.docker_plugin.plugin_host_store_path.return_value = '/tmp/katharanp'
        self.docker_link.get_link_mode.return_value = SimpleNamespace(value='managed')
        self.docker_link._get_bridge_name.side_effect = lambda link: f"kt-{link.id[:12]}"
        self.stats = [SimpleNamespace(status='running')]
        self.lab = SimpleNamespace(machines={})

    def _note(self, name, *args, **kwargs):
        self.calls.append((name, args, kwargs, kathara_kvm_engine._calls))

    def deploy_lab(self, lab):
        self._note('deploy_lab', lab)

    def undeploy_lab(self, *args, **kwargs):
        self._note('undeploy_lab', *args, **kwargs)

    def wipe(self, **kwargs):
        self._note('wipe', **kwargs)

    def get_lab_from_api(self, **kwargs):
        self._note('get_lab_from_api', **kwargs)
        return self.lab

    def get_machine_stats(self, **kwargs):
        self._note('get_machine_stats', **kwargs)       # Kathara: nothing is done before the first item is read
        for item in self.stats:
            self._note('get_machine_stats: an item')
            yield item

    def get_machine_api_object(self, **kwargs):
        self._note('get_machine_api_object', **kwargs)
        if not self.stats:
            raise MachineNotFoundError(f"Device `{kwargs.get('machine_name')}` not found.")
        return self.stats[0]

    def exec(self, machine, command, **kwargs):
        self._note('exec', machine, command, **kwargs)
        return iter([(b'out', b'')])

    def connect_tty(self, machine, **kwargs):
        self._note('connect_tty', machine, **kwargs)

    def get_machines_api_objects(self, **kwargs):
        self._note('get_machines_api_objects', **kwargs)
        return []

    def get_links_api_objects(self, **kwargs):
        self._note('get_links_api_objects', **kwargs)
        return []

    def get_link_api_object(self, network, **kwargs):
        self._note('get_link_api_object', network, **kwargs)
        return SimpleNamespace(id='0123456789abcdef0123', name=network)

    def save_lab(self, path, **kwargs):
        self._note('save_lab', path, **kwargs)

    def restore_lab(self, path, **kwargs):
        self._note('restore_lab', path, **kwargs)
        self.restored = Path(path).read_bytes() if os.path.exists(path) else None

    def names(self):
        return [call[0] for call in self.calls]


@pytest.fixture
def engine(host, monkeypatch):
    """The engine of a host whose virtual machine runs, with the stand-in for its manager:
    `engine.manager`, and `engine.built` the number of times one was built."""
    engine = KatharaKvmEngine()
    engine.manager = Manager()
    engine.built = 0

    def new_manager():
        engine.built += 1
        return engine.manager
    monkeypatch.setattr(engine, '_new_manager', new_manager)
    monkeypatch.setattr(engine, '_wait_for_the_daemon', lambda: None)
    host.state.write_text('running\n')
    assert kathara_kvm_engine._calls == 0
    yield engine
    assert kathara_kvm_engine._calls == 0, "a call of the engine was left open"


@pytest.fixture
def no_other_kathara(monkeypatch):
    """The Kathara of the process (the daemon of the host) must never be asked."""
    cls = MagicMock()
    cls.get_instance.side_effect = AssertionError("the Kathara of the host was asked")
    monkeypatch.setattr(kathara_engine, 'Kathara', cls)
    return cls


class TestTheEngine:
    def test_it_is_the_engine_of_that_name(self, monkeypatch):
        from SRE import engine as engine_package
        monkeypatch.setattr(engine_package, '_engines', {})
        kvm = get_engine(KVM)
        assert type(kvm) is KatharaKvmEngine and isinstance(kvm, Engine) and get_engine(KVM) is kvm
        assert KVM in params.container_engines
        assert not getattr(KatharaKvmEngine, '__abstractmethods__', None)

    def test_without_kathara_on_the_host(self, monkeypatch):
        """The engine needs Kathara and the Docker SDK on the host (not Docker)."""
        from SRE import engine as engine_package
        monkeypatch.setattr(engine_package, '_engines', {})
        monkeypatch.setitem(sys.modules, 'SRE.engine.kathara_kvm_engine', None)     # the import fails
        with pytest.raises(EngineError, match="the kathara-kvm engine is asked for on this host .* and Kathara is not "
                                              "installed"):
            get_engine(KVM)

    def test_the_root_of_a_machine_is_not_root_on_the_host(self, engine):
        assert engine.needs_root is False

    def test_nothing_is_asked_of_the_daemon_to_describe_a_project(self, engine, no_other_kathara, monkeypatch):
        """`sre check`, and the hash of a project asked before the privileges of a command are
        set up: the virtual machine is not started for them."""
        lab_class = MagicMock()
        monkeypatch.setattr(kathara_engine, 'Lab', lab_class)
        lab = engine.new_lab('p')
        engine.lab_hash('p')
        engine.set_network_mode(lab, 'lan', 'managed')
        engine.add_machine(lab, 'pc1', image='i', volumes=[], ports=None)
        engine.connect_machine(lab, 'pc1', 'lan', 0, None)
        engine.require_switch_console()
        engine.reserve_machine_ids()
        engine.require_save_restore()
        assert engine.built == 0 and engine.manager.calls == []


class TestItsOwnKathara:
    """Every method of the Kathara engine acts on the daemon of the virtual machine: through the
    manager of this engine, never the Kathara of the process, each one a call of this engine."""

    def test_the_life_of_a_project(self, engine, no_other_kathara, tmp_path):
        lab = a_lab()
        engine.deploy(lab)
        engine.undeploy('h')
        engine.remove_leftovers('h', [])
        engine.wipe_all()
        assert engine.get_lab('h') is engine.manager.lab
        engine.exec('h', 'pc1', ['ls'])
        engine.connect_tty('h', 'pc1', None)
        engine.save(str(tmp_path / 'a.tar'), 'h', True, str(tmp_path))
        assert engine.manager.calls == [
            ('deploy_lab', (lab,), {}, 1),
            ('undeploy_lab', ('h',), {}, 1),
            ('get_machines_api_objects', (), {'lab_hash': 'h', 'all_users': True}, 1),
            ('get_links_api_objects', (), {'lab_hash': 'h', 'all_users': True}, 1),
            ('wipe', (), {'all_users': True}, 1),
            ('get_lab_from_api', (), {'lab_hash': 'h'}, 1),
            ('exec', ('pc1', ['ls']), {'lab_hash': 'h', 'wait': True, 'stream': False}, 1),
            ('connect_tty', ('pc1',), {'lab_hash': 'h', 'wait': True, 'shell': None}, 1),
            ('save_lab', (str(tmp_path / 'a.tar'),), {'lab_hash': 'h', 'filesystem_diff': True}, 1),
        ]
        assert engine.built == 1, "one manager for the engine, built at the first need"
        no_other_kathara.get_instance.assert_not_called()

    def test_the_status_of_a_machine_is_a_call(self, engine):
        """Kathara looks for the container of the machine (of the user it takes the caller
        for) in the daemon of the virtual machine."""
        assert engine.machine_status('h', 'pc1') == 'running'
        assert engine.manager.calls == [('get_machine_api_object', (), {'machine_name': 'pc1', 'lab_hash': 'h'}, 1)]
        engine.manager.stats = []
        assert engine.machine_status('h', 'nobody') is None

    def test_what_kathara_does_when_its_result_is_read_is_a_call_too(self, engine):
        """A generator of Kathara does its work when its items are asked, after the method
        that made it has returned: each step is then a call of the engine."""
        items = list(engine._kathara().get_machine_stats(lab_hash='h', machine_name='pc1'))
        assert [item.status for item in items] == ['running']
        assert engine.manager.calls == [('get_machine_stats', (), {'lab_hash': 'h', 'machine_name': 'pc1'}, 1),
                                        ('get_machine_stats: an item', (), {}, 1)]

    def test_a_failure_closes_the_call(self, engine):
        engine.manager.deploy_lab = MagicMock(side_effect=RuntimeError('no'))
        with pytest.raises(RuntimeError):
            engine.deploy(a_lab())
        assert kathara_kvm_engine._calls == 0

    def test_calls_in_several_threads(self, engine):
        """Kathara deploys in threads of its own: the answers are those of the process while
        any call of the engine runs."""
        seen, inside, leave = [], threading.Event(), threading.Event()

        def deploy_lab(lab):
            inside.set()
            leave.wait(5)
        engine.manager.deploy_lab = deploy_lab
        thread = threading.Thread(target=engine.deploy, args=(a_lab(),))
        thread.start()
        assert inside.wait(5)
        seen.append(kathara_kvm_engine._calls)          # from another thread: a call is in progress
        engine.undeploy('h')
        seen.append(engine.manager.calls[-1][3])        # two at once
        leave.set()
        thread.join(5)
        assert seen == [1, 2] and kathara_kvm_engine._calls == 0

    def test_the_manager_is_built_against_the_socket_of_the_virtual_machine(self, host, monkeypatch):
        """Kathara's manager takes its daemon from the environment when it is built: the
        variable names the socket of the virtual machine for that time only."""
        seen = {}

        class DockerManager:
            def __init__(self):
                seen['docker_host'] = os.environ.get('DOCKER_HOST')
                seen['calls'] = kathara_kvm_engine._calls
        monkeypatch.setitem(sys.modules, 'Kathara.manager.docker', MagicMock())
        monkeypatch.setitem(sys.modules, 'Kathara.manager.docker.DockerManager', SimpleNamespace(DockerManager=DockerManager))
        monkeypatch.setattr(kathara_kvm_engine, '_install_scoped_answers', lambda: seen.setdefault('installed', True))
        monkeypatch.setenv('DOCKER_HOST', 'tcp://elsewhere:2375')
        engine = KatharaKvmEngine()
        monkeypatch.setattr(engine, '_wait_for_the_daemon', lambda: seen.setdefault('waited', True))
        assert isinstance(engine._the_manager(), DockerManager) and engine._the_manager() is engine._the_manager()
        assert seen == {'waited': True, 'installed': True, 'docker_host': f"unix://{host.socket}", 'calls': 1}
        assert os.environ['DOCKER_HOST'] == 'tcp://elsewhere:2375'
        monkeypatch.delenv('DOCKER_HOST')
        with kathara_kvm_engine._docker_host('unix:///x'):
            assert os.environ['DOCKER_HOST'] == 'unix:///x'
        assert 'DOCKER_HOST' not in os.environ


class TestCables:
    """Whether the networks can be cables is asked of the plugin of the virtual machine, never of
    the one of the host."""

    @pytest.fixture(autouse=True)
    def kathara_types(self, monkeypatch, no_other_kathara):
        module = types.ModuleType('Kathara.types')
        module.LinkMode = [SimpleNamespace(value=mode) for mode in ('hub', 'switch', 'managed', 'cable')]
        monkeypatch.setitem(sys.modules, 'Kathara.types', module)
        monkeypatch.setattr(sys.modules['Kathara'], 'types', module, raising=False)

    def test_the_plugin_of_the_virtual_machine(self, engine, monkeypatch):
        monkeypatch.setattr(params, 'kvm_setup_hint', 'prepare this host with `make kvm-image`')
        plugin = engine.manager.docker_link.docker_plugin
        plugin.supported_link_modes.return_value = {'hub', 'switch', 'managed'}
        assert engine.why_no_cable() == ("The network plugin of Kathara has no cable. "
                                         "Prepare this host with `make kvm-image`.")
        plugin.supported_link_modes.return_value = {'hub', 'switch', 'managed', 'cable'}
        assert engine.why_no_cable() is None and engine.built == 1

    def test_the_docker_of_the_virtual_machine(self, engine, monkeypatch):
        """It is in the image, like the plugin: the image is built again."""
        monkeypatch.setattr(params, 'kvm_setup_hint', 'prepare this host with `make kvm-image`')
        plugin = engine.manager.docker_link.docker_plugin
        plugin.supported_link_modes.return_value = {'hub', 'switch', 'managed', 'cable'}
        plugin.client.version.return_value = OLD_DOCKER
        assert engine.why_no_cable() == ("Docker 26.1.5+dfsg1 is too old for the cables of the network plugin, which need "
                                         "Docker 28 or later. Prepare this host with `make kvm-image`.")


class TestTheAnswersGivenToKathara:
    """While a call of this engine runs, Kathara is told that the caller is root (in the virtual
    machine it is), that the caller is the sre account (whoever runs the command), and does not
    touch the uids of the process.  Otherwise it asks the process, as before."""

    @pytest.fixture
    def kathara_modules(self, monkeypatch):
        calls = []

        class PrivilegeHandler:
            def raise_privileges(self):
                calls.append('raise')

            def drop_privileges(self):
                calls.append('drop')
        utils = types.ModuleType('Kathara.utils')
        utils.is_admin = lambda: False
        utils.get_current_user_info = lambda: 'the user of the process'
        monkeypatch.setitem(sys.modules, 'Kathara.utils', utils)
        monkeypatch.setitem(sys.modules, 'Kathara.auth', MagicMock())
        monkeypatch.setitem(sys.modules, 'Kathara.auth.PrivilegeHandler', SimpleNamespace(PrivilegeHandler=PrivilegeHandler))
        monkeypatch.setattr(params, 'sre_user', 'sre')
        import pwd
        monkeypatch.setattr(pwd, 'getpwnam', lambda name: f"the passwd entry of {name}")
        return SimpleNamespace(utils=utils, handler=PrivilegeHandler(), calls=calls)

    def test_outside_a_call_and_inside(self, kathara_modules):
        utils, handler, calls = kathara_modules.utils, kathara_modules.handler, kathara_modules.calls
        kathara_kvm_engine._install_scoped_answers()
        assert utils.is_admin() is False and utils.get_current_user_info() == 'the user of the process'
        handler.raise_privileges()
        handler.drop_privileges()
        assert calls == ['raise', 'drop']
        with kathara_kvm_engine._a_call():
            assert utils.is_admin() is True and utils.get_current_user_info() == 'the passwd entry of sre'
            handler.raise_privileges()
            handler.drop_privileges()
            with kathara_kvm_engine._a_call():
                assert utils.is_admin() is True
            assert utils.is_admin() is True
        assert calls == ['raise', 'drop']
        assert utils.is_admin() is False and utils.get_current_user_info() == 'the user of the process'

    def test_installed_once(self, kathara_modules):
        kathara_kvm_engine._install_scoped_answers()
        first = (kathara_modules.utils.is_admin, kathara_modules.utils.get_current_user_info)
        kathara_kvm_engine._install_scoped_answers()
        assert (kathara_modules.utils.is_admin, kathara_modules.utils.get_current_user_info) == first
        kathara_modules.handler.raise_privileges()
        assert kathara_modules.calls == ['raise']

    def test_each_step_of_a_generator_is_a_call(self):
        def steps():
            yield kathara_kvm_engine._calls
            yield kathara_kvm_engine._calls
        assert list(kathara_kvm_engine._each_step_a_call(steps())) == [1, 1] and kathara_kvm_engine._calls == 0

        def failing():
            yield 1
            raise RuntimeError('no')
        with pytest.raises(RuntimeError):
            list(kathara_kvm_engine._each_step_a_call(failing()))
        assert kathara_kvm_engine._calls == 0

    def test_what_is_not_a_method_is_given_as_it_is(self):
        manager = SimpleNamespace(client='the client', deploy_lab=lambda lab: kathara_kvm_engine._calls)
        proxy = kathara_kvm_engine._InTheMachine(manager)
        assert proxy.client == 'the client' and proxy.deploy_lab(None) == 1
        assert not hasattr(proxy, 'exec_link')


def serve(path, answers):
    """A unix socket at *path* answering each connection with the next of *answers* (bytes; None:
    closed without a word); the thread and what each connection sent."""
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen(8)
    received = []

    def run():
        for answer in answers:
            connection, _ = server.accept()
            with connection:
                received.append(connection.recv(4096))
                if answer is not None:
                    connection.sendall(answer)
        server.close()
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, received


OK = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nOK"
# what the relay answers while the machine waits for space (kvm_relay.say_no_space)
NO_SPACE = (b"HTTP/1.1 %d Insufficient Storage\r\nConnection: close\r\n\r\n" % kvm_relay.NO_SPACE_CODE
            + json.dumps({'message': kvm_relay.NO_SPACE_TEXT}).encode())


class TestWaitingForTheDaemon:
    """The first connection to the socket starts the virtual machine: the engine asks until the
    daemon answers, and says why when the units of the machine refused to start it."""

    @pytest.fixture
    def waiting(self, host):
        return KatharaKvmEngine()

    def test_a_daemon_that_answers(self, waiting, host):
        thread, received = serve(host.socket, [OK])
        waiting._wait_for_the_daemon()
        thread.join(5)
        assert received == [b"GET /_ping HTTP/1.0\r\nHost: docker\r\n\r\n"]

    def test_a_machine_that_is_starting_is_asked_again(self, waiting, host):
        host.state.write_text('starting\n')
        thread, received = serve(host.socket, [None, None, b"HTTP/1.0 500 Internal Server Error\r\n\r\n", OK])
        waiting._wait_for_the_daemon()
        thread.join(5)
        assert len(received) == 4

    def test_a_host_that_is_not_set_up(self, waiting, host, monkeypatch):
        monkeypatch.setattr(params, 'kvm_setup_hint', 'run the set-up')
        with pytest.raises(EngineError) as error:
            waiting._wait_for_the_daemon()
        assert str(error.value) == (f"the kathara-kvm engine is not set up on this host (no socket {host.socket}): "
                                    f"run the set-up")
        host.socket.write_text('a file, not a socket')
        with pytest.raises(EngineError, match="is not set up on this host"):
            waiting._wait_for_the_daemon()

    def test_a_virtualbox_machine_runs(self, waiting, host):
        """KVM cannot take the processor's virtualization meanwhile: the units refuse, and the
        text names no engine (a student reads it)."""
        host.state.write_text('refused virtualbox a VirtualBox machine runs on this host\n')
        thread, received = serve(host.socket, [None, None])
        with pytest.raises(EngineError) as error:
            waiting._wait_for_the_daemon()
        assert str(error.value) == "this lab cannot be started while a VirtualBox machine runs on this host"
        thread.join(5)
        assert len(received) == 2, "believed the second time only"

    def test_a_refusal_of_an_earlier_start_is_not_believed(self, waiting, host):
        """The state read right after the first question may be the one of an earlier attempt,
        which that question has just replaced by a new start."""
        host.state.write_text('refused virtualbox a VirtualBox machine runs on this host\n')
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(host.socket))
        server.listen(8)

        def run():
            connection, _ = server.accept()     # the relay of the earlier attempt, on its way out
            connection.close()
            host.state.write_text('starting\n')  # the units start the machine again
            connection, _ = server.accept()
            connection.close()
            host.state.write_text('running\n')
            connection, _ = server.accept()
            connection.recv(4096)
            connection.sendall(OK)
            connection.close()
            server.close()
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        waiting._wait_for_the_daemon()
        thread.join(5)

    @pytest.mark.parametrize('state, said', [
        ('refused image the image of the virtual machine is not built',
         "the virtual machine of this host could not be started: the image of the virtual machine is not built (build it)"),
        ('refused kvm the kvm_intel module cannot be loaded (virtualization disabled in the firmware?)',
         "the virtual machine of this host could not be started: the kvm_intel module cannot be loaded "
         "(virtualization disabled in the firmware?)"),
        ('failed qemu-system-x86_64: failed to initialize kvm: Input/output error',
         "the virtual machine of this host could not be started: qemu-system-x86_64: failed to initialize kvm: "
         "Input/output error"),
        ('failed', "the virtual machine of this host could not be started: no reason given"),
    ])
    def test_a_machine_that_could_not_be_started(self, waiting, host, monkeypatch, state, said):
        monkeypatch.setattr(params, 'kvm_setup_hint', 'build it')
        host.state.write_text(state + '\n')
        thread, _ = serve(host.socket, [None, None])
        with pytest.raises(EngineError) as error:
            waiting._wait_for_the_daemon()
        assert str(error.value) == said

    def test_the_reason_is_read_after_the_units_had_time_to_write_it(self, waiting, host):
        """A question that is refused comes back before the units of the machine have written
        why: read at once, the state would still say "starting" each time, and each question
        starts the machine again (seen: a command waited its whole delay for a reason that was
        written half a second after each refusal)."""
        host.state.write_text('starting\n')
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(host.socket))
        server.listen(8)

        asked = []

        def run():
            while True:
                try:
                    connection, _ = server.accept()
                except OSError:
                    return
                asked.append(1)
                host.state.write_text('starting\n')     # the question starts the machine...
                connection.close()                      # ...which refuses it at once...
                threading.Timer(0.005, host.state.write_text,
                                ['failed its network (passt) could not be started\n']).start()   # ...and says why
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        with pytest.raises(EngineError) as error:
            waiting._wait_for_the_daemon()
        server.close()
        assert str(error.value) == ("the virtual machine of this host could not be started: its network (passt) "
                                    "could not be started")
        assert len(asked) == 2, "said at the second question, not after the whole delay"

    def test_a_daemon_that_never_answers(self, waiting, host, monkeypatch):
        monkeypatch.setattr(params, 'kvm_start_timeout', 0.3)
        host.state.write_text('running\n')
        thread, received = serve(host.socket, [None] * 200)
        with pytest.raises(EngineError) as error:
            waiting._wait_for_the_daemon()
        assert str(error.value) == ("the virtual machine of this host could not be started: its Docker daemon did not "
                                    "answer in 0.3 s")
        assert 2 <= len(received) < 200

    def test_the_whole_delay_is_waited_for_once(self, waiting, host, monkeypatch):
        """The next calls of the command ask one time: a preload does not wait for each image."""
        serve(host.socket, [])      # (the socket is there)
        monkeypatch.setattr(params, 'kvm_start_timeout', 0.3)
        host.state.write_text('running\n')
        monkeypatch.setattr(waiting, '_daemon_answers', MagicMock(return_value=False))
        for _ in range(2):
            with pytest.raises(EngineError, match="its Docker daemon did not answer in 0.3 s"):
                waiting._wait_for_the_daemon()
        asked = waiting._daemon_answers.call_count
        with pytest.raises(EngineError, match="did not answer in 0.3 s"):
            waiting._wait_for_the_daemon()
        assert waiting._daemon_answers.call_count == asked + 1
        waiting._daemon_answers.return_value = True     # it answers in the end
        waiting._wait_for_the_daemon()
        waiting._daemon_answers.return_value = False    # ... and is waited for again
        with pytest.raises(EngineError):
            waiting._wait_for_the_daemon()
        assert waiting._daemon_answers.call_count > asked + 3

    def test_a_machine_paused_by_a_full_disk_is_not_waited_for(self, waiting, host):
        host.state.write_text('running\n')
        thread, received = serve(host.socket, [NO_SPACE])
        started = time.monotonic()
        with pytest.raises(EngineError) as error:
            waiting._wait_for_the_daemon()
        thread.join(5)
        assert len(received) == 1 and time.monotonic() - started < 1
        assert str(error.value) == "the virtual machine of this host is stopped: no space left on the disk of the host"
        # the same words whether the command meets it at its first question or in the middle of
        # its work, as an error of the Docker API
        assert kathara_kvm_engine._NO_SPACE == kvm_relay.NO_SPACE_TEXT
        assert int(kathara_kvm_engine._NO_SPACE_CODE) == kvm_relay.NO_SPACE_CODE

    def test_a_socket_the_caller_may_not_use(self, waiting, host, monkeypatch):
        thread, _ = serve(host.socket, [])

        def refused(self, address):
            raise PermissionError(13, 'Permission denied')
        monkeypatch.setattr(socket.socket, 'connect', refused)
        with pytest.raises(EngineError, match="cannot be asked .*: permission denied") as refused_:
            waiting._wait_for_the_daemon()
        # (a host set up before the socket was given to the account: its set-up is to run again)
        assert f"gives that socket to {params.sre_user}: {params.kvm_setup_hint}" in str(refused_.value)

    def test_the_first_need_of_the_daemon_waits_for_it(self, waiting, host, monkeypatch):
        order = []
        monkeypatch.setattr(waiting, '_wait_for_the_daemon', lambda: order.append('wait'))
        monkeypatch.setattr(waiting, '_new_manager', lambda: order.append('build') or Manager())
        waiting.deploy(a_lab())
        host.state.write_text('running\n')      # what the units of the machine wrote meanwhile
        waiting.exec('h', 'pc1', ['ls'])
        assert order == ['wait', 'build']

    def test_a_machine_that_cannot_be_started_is_an_error_of_the_command(self, waiting, host, monkeypatch):
        host.state.write_text('refused virtualbox a VirtualBox machine runs on this host\n')
        thread, _ = serve(host.socket, [None, None])
        with pytest.raises(EngineError, match="while a VirtualBox machine runs"):
            waiting.deploy(a_lab())
        assert waiting._manager is None


class TestAMachineThatIsDown:
    """A virtual machine that does not run holds no machine of a project (the guest removes at
    its boot what an earlier run left): nothing to stop or to wipe, and it is not started for that."""

    @pytest.mark.parametrize('state', ['stopped\n', 'refused virtualbox x\n', 'failed x\n', '', None])
    def test_nothing_is_asked(self, engine, host, state):
        if state is None:
            host.state.unlink()
        else:
            host.state.write_text(state)
        engine.undeploy('h')
        assert engine.remove_leftovers('h', []) == []
        engine.wipe_all()
        engine.force_wipe()
        engine.remove_files_of_machines([str(host.public / 'p')])
        assert engine.built == 0 and engine.manager.calls == []

    @pytest.mark.parametrize('state', ['starting\n', 'running\n'])
    def test_a_machine_that_runs_or_starts_is_asked(self, engine, host, state):
        host.state.write_text(state)
        engine.undeploy('h')
        assert engine.manager.names() == ['undeploy_lab']

    @pytest.mark.parametrize('state', ['stopped\n', 'refused virtualbox x\n', 'failed x\n', '', None])
    def test_a_project_that_exists_has_no_machine_left_and_does_not_start_it(self, engine, host, state, tmp_path):
        """A command about a project whose virtual machine is down: the answer is known (its
        machines are gone), so the machine is not started to give it.  Seen with a web agent:
        each evaluation of such a project, and its close, started the machine for nothing.  The
        message names no engine: a student reads it."""
        if state is None:
            host.state.unlink()
        else:
            host.state.write_text(state)
        gone = "the machines of this project no longer run: close it and start the lab again"
        for command in (lambda: engine.get_lab('h'), lambda: engine.exec('h', 'pc1', ['ls']),
                        lambda: engine.connect_tty('h', 'pc1', None),
                        lambda: engine.save(str(tmp_path / 'x.tar'), 'h', True, str(tmp_path)),
                        lambda: engine.switch_exec('h', 'lan', 'port/print'), lambda: engine.switch_ports('h', 'lan')):
            with pytest.raises(EngineError) as error:
                command()
            assert str(error.value) == gone
        # what a machine that is not there is: `sre connect` and `sre exec` say "Machine not running"
        assert engine.machine_status('h', 'pc1') is None
        assert engine.built == 0 and engine.manager.calls == []
        assert 'kvm' not in gone and 'virtual' not in gone and 'kathara' not in gone.lower()

    @pytest.mark.parametrize('state', ['starting\n', 'running\n'])
    def test_a_project_of_a_machine_that_runs_or_starts_is_asked_about(self, engine, host, state):
        host.state.write_text(state)
        engine.get_lab('h')
        engine.exec('h', 'pc1', ['ls'])
        assert engine.manager.names() == ['get_lab_from_api', 'exec']

    def test_a_new_project_starts_the_machine(self, engine, host):
        """What is refused above is a project that exists: deploying one, or restoring one, is
        what starts the machine."""
        host.state.write_text('stopped\n')
        engine.deploy(a_lab())
        assert engine.built == 1 and engine.manager.names() == ['deploy_lab']


class TestWipe:
    def test_wipe_all_removes_the_helper_too(self, engine):
        engine.wipe_all()
        assert engine.manager.names() == ['wipe']
        engine.manager.client.containers.get.assert_called_once_with('sre-kvm-helper')
        engine.manager.client.containers.get.return_value.remove.assert_called_once_with(v=True, force=True)

    def test_force_wipe_through_the_client(self, engine, monkeypatch):
        """Never the `docker` command: a host of this engine has none."""
        monkeypatch.setattr(subprocess, 'run', MagicMock(side_effect=AssertionError("a command was run")))
        client = engine.manager.client
        machines = [MagicMock(), MagicMock()]
        machines[0].remove.side_effect = docker.errors.APIError('gone meanwhile')
        client.containers.list.return_value = machines
        engine.force_wipe()
        client.containers.list.assert_called_once_with(all=True, filters={'name': 'kathara_'})
        for machine in machines:
            machine.remove.assert_called_once_with(v=True, force=True)
        client.networks.prune.assert_called_once_with()
        client.containers.get.assert_called_once_with('sre-kvm-helper')

    def test_no_helper_to_remove(self, engine):
        engine.manager.client.containers.get.side_effect = docker.errors.NotFound('no such container')
        engine.wipe_all()
        engine.force_wipe()


class TestTheLinksOfTheMachines:
    """Processes of the virtual machine: the command is run in each, less often when there are
    more of them, and nothing is started to be asked."""

    def test_a_command_run_in_the_machine(self, engine, no_other_kathara):
        run = MagicMock(return_value=(0, b'2: eth0: <UP,LOWER_UP>'))
        engine.manager.lab.machines = {'pc1': SimpleNamespace(api_object=SimpleNamespace(exec_run=run))}
        reader = engine.link_reader('h')
        assert engine.manager.names() == ['get_lab_from_api']
        assert reader.read(['pc1', 'ghost']) == {'pc1': '2: eth0: <UP,LOWER_UP>', 'ghost': None}
        run.assert_called_once_with(['ip', '-o', 'link', 'show'], stderr=False)
        assert reader.seconds_per_machine == 0.8

    def test_the_virtual_machine_gone(self, engine, host, monkeypatch):
        run = MagicMock(return_value=(0, b'2: eth0: <UP,LOWER_UP>'))
        engine.manager.lab.machines = {'pc1': SimpleNamespace(api_object=SimpleNamespace(exec_run=run))}
        reader = engine.link_reader('h')
        monkeypatch.setattr(engine, '_down', lambda: True)
        assert reader.read(['pc1']) == {'pc1': None}
        run.assert_not_called()


class TestWhatAMachineMayMount:
    """The virtual machine sees the public directory of the projects and nothing else of the host."""

    @pytest.fixture
    def lab_class(self, monkeypatch):
        cls = MagicMock()
        monkeypatch.setattr(kathara_engine, 'Lab', cls)
        return cls

    def test_a_volume_of_the_public_directory(self, engine, host, lab_class):
        lab = engine.new_lab('p')
        engine.add_machine(lab, 'pc1', image='i', volumes=[f"{host.public}/p/data|/data|rw"], ports=None)
        lab.new_machine.assert_called_once_with('pc1', image='i', volumes=[f"{host.public}/p/data|/data|rw"], ports=None)

    @pytest.mark.parametrize('where', ['projects/p/.private/mnt/data', 'elsewhere', 'home/../projects/x', 'home-old/x'])
    def test_a_private_volume_and_a_directory_elsewhere(self, engine, host, lab_class, tmp_path, where):
        lab = engine.new_lab('p')
        with pytest.raises(EngineError) as error:
            engine.add_machine(lab, 'pc1', image='i', volumes=[f"{tmp_path}/{where}|/data|rw"])
        assert str(error.value) == (
            f"the volume {tmp_path}/{where} is not available with the engine of this project: its machines see the "
            f"public directory of a project only (no private volume, no other directory of the host)")
        lab.new_machine.assert_not_called()

    def test_a_link_that_leaves_the_public_directory(self, engine, host, lab_class, tmp_path):
        (tmp_path / 'secret').mkdir()
        os.symlink(tmp_path / 'secret', host.public / 'link')
        with pytest.raises(EngineError, match="is not available with the engine of this project"):
            engine.add_machine(engine.new_lab('p'), 'pc1', volumes=[f"{host.public}/link|/data|rw"])

    def test_published_ports(self, engine, lab_class, monkeypatch, tmp_path):
        """TCP and UDP ports from the first port an account may listen on: the relay of the
        host that publishes them has no capability."""
        first = tmp_path / 'ip_unprivileged_port_start'
        first.write_text('1024\n')
        monkeypatch.setattr(kathara_kvm_engine, '_UNPRIVILEGED_PORT_START', str(first))
        lab = engine.new_lab('p')
        engine.add_machine(lab, 'pc1', image='i', bridged=True, ports=['8080:80/tcp', '5300:53/udp', '1024:22', '3000'])
        engine.add_machine(lab, 'pc2', image='i', ports=[])
        engine.add_machine(lab, 'pc3', image='i', ports=None)
        engine.add_machine(lab, 'pc4', image='i', ports=['x:80/tcp'])     # Kathara refuses it itself
        assert lab.new_machine.call_count == 4
        for ports, said in ((['8080:80/tcp', '80:80/tcp'], "the port 80/tcp is below 1024: it cannot be published on this host"),
                            (['1023:53/UDP'], "the port 1023/udp is below 1024: it cannot be published on this host"),
                            (['9000:9000/sctp'], "the port 9000/sctp cannot be published on this host: only tcp and udp ports can")):
            with pytest.raises(EngineError) as error:
                engine.add_machine(lab, 'pc5', image='i', ports=ports)
            assert str(error.value) == said
        assert lab.new_machine.call_count == 4
        first.write_text('80\n')                       # a host that lets every account listen from 80 on
        engine.add_machine(lab, 'pc6', image='i', ports=['80:80/tcp'])
        first.unlink()                                  # unreadable: the usual 1024
        with pytest.raises(EngineError, match="below 1024"):
            engine.add_machine(lab, 'pc7', image='i', ports=['80:80/tcp'])

    def test_the_texts_name_no_engine(self, engine, lab_class, monkeypatch, tmp_path):
        """A student may read them."""
        # the first port of the host is fixed: a Docker container (the build of the Debian
        # packages) lets every account listen from 0 on, where port 80 would be accepted
        first = tmp_path / 'ip_unprivileged_port_start'
        first.write_text('1024\n')
        monkeypatch.setattr(kathara_kvm_engine, '_UNPRIVILEGED_PORT_START', str(first))
        for options in ({'ports': ['80:80']}, {'ports': ['9000:9000/sctp']}, {'volumes': [f"{tmp_path}/x|/data|rw"]}):
            with pytest.raises(EngineError) as error:
                engine.add_machine(engine.new_lab('p'), 'pc1', **options)
            assert not any(word in str(error.value).lower() for word in ('kvm', 'kathara', 'docker', 'virtual'))


class TestThePublishedPorts:
    """A relay of the host publishes the ports the machines publish in the virtual machine, and
    writes what it serves to `params.kvm_ports_file`: a start waits for the ports of its
    project, a taken port or one the relay cannot publish stops it, and a project removed waits
    for its ports to be closed."""

    @pytest.fixture
    def ports(self, engine, monkeypatch, tmp_path):
        status = tmp_path / 'ports.json'
        monkeypatch.setattr(params, 'kvm_ports_file', str(status))
        monkeypatch.setattr(params, 'kvm_ports_timeout', 1)
        monkeypatch.setattr(params, 'kvm_setup_hint', 'run the set-up')
        monkeypatch.setattr(kathara_kvm_engine, '_PORTS_POLL', 0.01)
        monkeypatch.setattr(kathara_kvm_engine, '_PORTS_GONE_WAIT', 0.5)
        taken = set()
        monkeypatch.setattr(kathara_kvm_engine, '_port_is_free', lambda protocol, number: (protocol, number) not in taken)

        def write(*entries):
            # As the relay writes it (`write_status` of kvm_relay.py): a file of its own, then a
            # rename, so that who reads never finds half a file.  A plain `write_text` empties
            # the file first: written by a timer thread, the engine could read it empty, take
            # that for "no relay" and return, and the next write of the test then crossed the
            # late one of the thread (a second wait that returned at once, now and then).
            temporary = status.with_name(f'{status.name}.{threading.get_ident()}.tmp')
            temporary.write_text(json.dumps({'ports': [{'protocol': p, 'port': n, 'lab_hash': h, 'error': e}
                                                       for p, n, h, e in entries]}))
            os.replace(temporary, status)
        return SimpleNamespace(status=status, write=write, taken=taken)

    @staticmethod
    def later(seconds, action):
        thread = threading.Timer(seconds, action)
        thread.start()
        return thread

    LAB = dict(gw={'bridged': True, 'ports': {(8000, 'tcp'): 80, (5300, 'udp'): 53}},
               pc={'bridged': False, 'ports': {(9000, 'tcp'): 80}},          # not published: no outside interface
               r1={})

    def test_a_start_waits_for_the_ports_of_its_project(self, engine, ports):
        # what the relay served of a project of before, on the same port
        ports.write(('tcp', 8000, 'old', None))
        self.later(0.15, lambda: ports.write(('tcp', 8000, 'h', None), ('udp', 5300, 'h', None)))
        started = time.monotonic()
        engine.deploy(a_lab(**self.LAB))
        assert 0.1 < time.monotonic() - started < 1
        assert engine.manager.names() == ['deploy_lab']

    def test_a_lab_without_published_ports_does_not_wait(self, engine, ports):
        engine.deploy(a_lab(pc=self.LAB['pc'], r1={}))       # no file at all: nothing asked of the relay
        assert engine.manager.names() == ['deploy_lab'] and not ports.status.exists()

    def test_a_port_the_relay_cannot_publish(self, engine, ports):
        """The relay says why (something took the port meanwhile): the machines are removed and
        the start says it."""
        ports.write(('tcp', 8000, 'h', None), ('udp', 5300, 'h', 'the port 5300/udp of this host cannot be published: in use'))
        with pytest.raises(EngineError) as error:
            engine.deploy(a_lab(**self.LAB))
        assert str(error.value) == 'the port 5300/udp of this host cannot be published: in use'
        assert engine.manager.names()[:2] == ['deploy_lab', 'undeploy_lab']

    def test_a_relay_that_does_not_run(self, engine, ports):
        with pytest.raises(EngineError) as error:
            engine.deploy(a_lab(**self.LAB))
        assert str(error.value) == (
            "the port 8000/tcp, 5300/udp of this project was not published on this host within 1 s: the relay of the "
            "published ports does not run (systemctl status sre-kvm-ports.service; run the set-up)")
        assert engine.manager.names()[:2] == ['deploy_lab', 'undeploy_lab']

    def test_a_relay_that_does_not_publish_them(self, engine, ports):
        ports.write(('tcp', 8000, 'h', None))
        with pytest.raises(EngineError, match=r"^the port 5300/udp of this project was not published on this host "
                                              r"within 1 s: the relay of the published ports did not publish it"):
            engine.deploy(a_lab(**self.LAB))

    def test_a_port_of_the_host_that_is_taken(self, engine, ports):
        """Before anything is made, as with the other engines."""
        ports.taken.add(('udp', 5300))
        with pytest.raises(EngineError) as error:
            engine.deploy(a_lab(**self.LAB))
        assert str(error.value) == "the port 5300/udp of this host is taken: it cannot be published"
        assert engine.manager.calls == [] and engine.built == 0
        ports.taken.clear()
        ports.taken.add(('tcp', 9000))           # the port of a machine without outside interface: not published
        ports.write(('tcp', 8000, 'h', None), ('udp', 5300, 'h', None))
        engine.deploy(a_lab(**self.LAB))

    def test_a_project_removed_waits_for_its_ports_to_go(self, engine, ports):
        ports.write(('tcp', 8000, 'h', None), ('tcp', 8001, 'other', None))
        self.later(0.15, lambda: ports.write(('tcp', 8001, 'other', None)))
        started = time.monotonic()
        engine.undeploy('h')
        assert 0.1 < time.monotonic() - started < 0.5
        # a relay that keeps them: not for ever, and no error
        ports.write(('tcp', 8000, 'h', None))
        started = time.monotonic()
        engine.undeploy('h')
        assert 0.45 < time.monotonic() - started < 1.5
        # nothing of that project, or no relay: at once
        for write in (lambda: ports.write(('tcp', 8001, 'other', None)), ports.status.unlink):
            write()
            started = time.monotonic()
            engine.undeploy('h')
            assert time.monotonic() - started < 0.1

    def test_a_port_is_taken_while_somebody_listens_on_it(self):
        """The question asked before a start is whether the relay can publish the port.  A
        listener refuses it; a listener that is gone does not, even while a connection it
        closed first still keeps the port (TIME-WAIT, a minute on Linux): the relay binds
        with SO_REUSEADDR, and so does the question.  Else a lab asking the port of a project
        that was just stopped is refused."""
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(('', 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            assert not kathara_kvm_engine._port_is_free('tcp', port)
            with socket.create_connection(('127.0.0.1', port), timeout=5) as client:
                served, _ = listener.accept()
                served.close()                      # the side of the listener closes first
                assert client.recv(1) == b''
        assert kathara_kvm_engine._port_is_free('tcp', port)

    def test_a_udp_port_is_taken_while_a_socket_has_it(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
            other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)     # whatever the other asked
            other.bind(('', 0))
            port = other.getsockname()[1]
            assert not kathara_kvm_engine._port_is_free('udp', port)
        assert kathara_kvm_engine._port_is_free('udp', port)

    def test_what_the_relay_writes_that_is_not_an_entry(self, engine, ports):
        for content in ('', '[]', '{"ports": 3}', '{"ports": [{"protocol": "tcp"}, {"port": "x"}, 5]}'):
            ports.status.write_text(content)
            assert engine._ports_status() in (None, {})

    def test_a_restore_waits_for_them_too(self, engine, ports, monkeypatch, tmp_path):
        restored = []
        monkeypatch.setattr(engine, '_restore', lambda path, lab, temp: restored.append(path))
        self.later(0.1, lambda: ports.write(('tcp', 8000, 'h', None), ('udp', 5300, 'h', None)))
        engine.restore('save.tar', a_lab(**self.LAB), str(tmp_path))
        assert restored == ['save.tar']
        ports.taken.add(('tcp', 8000))
        with pytest.raises(EngineError, match="is taken"):
            engine.restore('save.tar', a_lab(**self.LAB), str(tmp_path))
        assert restored == ['save.tar']


class TestIdsOfTheMachines:
    def test_the_users_of_a_machine_are_the_subordinate_ids_of_the_account(self, engine):
        ids = engine.machine_ids('h')
        assert ids.uids == [(0, FIRST_ID, 65536)] and ids.gids == [(0, FIRST_ID, 65536)]
        assert ids.to_host(0, 0) == (FIRST_ID, FIRST_ID) and ids.to_host(33, 4) == (FIRST_ID + 33, FIRST_ID + 4)
        assert ids.to_machine(FIRST_ID + 1000, FIRST_ID) == (1000, 0) and ids.to_machine(1100, 1100) is None
        again = engine.reserve_machine_ids()
        assert (again.uids, again.gids) == (ids.uids, ids.gids)
        assert engine.built == 0, "nothing is asked of the daemon"

    @pytest.mark.parametrize('content', ['', 'user1:100000:65536\n', 'sre-kvm:196608:1000\n', 'sre-kvm:x:65536\n'])
    def test_an_account_without_its_range(self, engine, host, monkeypatch, content):
        monkeypatch.setattr(params, 'kvm_setup_hint', 'run the set-up')
        host.subuid.write_text(content)
        with pytest.raises(EngineError, match="the account sre-kvm has no range of 65536 ids in .*: run the set-up"):
            engine.machine_ids('h')

    def test_no_file(self, engine, host):
        host.subuid.unlink()
        with pytest.raises(EngineError, match="has no range of 65536 ids"):
            engine.reserve_machine_ids()


class TestTheHelper:
    """What is in the virtual machine alone is reached through a container kept there."""

    def test_made_at_the_first_need(self, engine, host, monkeypatch):
        monkeypatch.setattr(params, 'default_docker_image', 'sysreseval/base13:1.36')
        client = engine.manager.client
        client.containers.get.side_effect = docker.errors.NotFound('no such container')
        helper = engine._helper()
        assert helper is client.containers.run.return_value
        client.images.get.assert_called_once_with('sysreseval/base13:1.36')
        client.containers.run.assert_called_once_with(
            'sysreseval/base13:1.36', entrypoint=['sleep', 'infinity'], name='sre-kvm-helper', detach=True,
            network_mode='none', labels={'app': 'sre-kvm-helper'},
            # not with the machines of the labs, whose memory the guest limits as a whole: it
            # must answer when they are at their limit
            cgroup_parent='system.slice',
            volumes={'/tmp/katharanp': {'bind': '/tmp/katharanp', 'mode': 'rw'},
                     str(host.public): {'bind': str(host.public), 'mode': 'rw'}})

    def test_kept(self, engine):
        client = engine.manager.client
        client.containers.get.return_value.status = 'running'
        assert engine._helper() is client.containers.get.return_value
        client.containers.run.assert_not_called()
        client.containers.get.return_value.start.assert_not_called()

    def test_started_again_when_it_is_stopped(self, engine):
        client = engine.manager.client
        client.containers.get.return_value.status = 'exited'
        engine._helper()
        client.containers.get.return_value.start.assert_called_once_with()

    def test_from_another_image_when_the_default_one_is_not_there(self, engine):
        client = engine.manager.client
        client.containers.get.side_effect = docker.errors.NotFound('no such container')
        client.images.get.side_effect = docker.errors.ImageNotFound('no such image')
        client.images.list.return_value = [SimpleNamespace(tags=[]), SimpleNamespace(tags=['sysreseval/init13:1.36'])]
        engine._helper()
        assert client.containers.run.call_args.args == ('sysreseval/init13:1.36',)
        client.images.list.return_value = []
        with pytest.raises(EngineError, match="the virtual machine holds no image yet"):
            engine._helper()

    def test_another_command_made_it_meanwhile(self, engine):
        client = engine.manager.client
        made = MagicMock(status='running')
        client.containers.get.side_effect = [docker.errors.NotFound('no'), made]
        conflict = docker.errors.APIError('conflict', response=SimpleNamespace(status_code=409, reason='Conflict'))
        client.containers.run.side_effect = conflict
        assert engine._helper() is made

    def test_a_daemon_that_refuses(self, engine):
        client = engine.manager.client
        client.containers.get.side_effect = docker.errors.NotFound('no')
        client.containers.run.side_effect = docker.errors.APIError(
            'no', response=SimpleNamespace(status_code=500, reason='Server Error'), explanation='no space left on device')
        with pytest.raises(EngineError, match="the helper container of the virtual machine cannot be made: no space left"):
            engine._helper()


class TestRoomForOneMoreProject:
    """A project that does not fit in the virtual machine is not started: the machine is asked,
    in its helper container, in one step that also notes the project."""

    @staticmethod
    def answering(engine, status=0, output=None, **answer):
        helper = engine.manager.client.containers.get.return_value
        helper.status = 'running'
        if output is None:
            output = json.dumps({'ok': True, 'room': 900, 'available': 1500, 'headroom': 300, 'pending': 0,
                                 **answer}).encode() + b'\n'
        helper.exec_run.return_value = (status, output)
        return helper

    def test_what_is_asked(self, engine, monkeypatch):
        """The weight of the lab by the memory of a unit, and what Docker keeps per machine
        outside it; the figures of the parameters; the program by its text."""
        monkeypatch.setattr(params, 'kvm_spare_mb', 256)
        helper = self.answering(engine)
        engine.reserve_room(52, 8)
        command = helper.exec_run.call_args.args[0]
        assert command[:3] == ['python3', '-I', '-c']
        assert command[3] == Path(kvm_room.__file__).read_text(encoding='utf-8')
        assert command[4:] == ['reserve', '332.0', '256', '0.2', '45']
        assert (params.kvm_weight_mb, params.kvm_container_overhead_mb, params.kvm_room_headroom,
                params.kvm_room_hold_seconds) == (5.0, 9.0, 0.2, 45)

    def test_room(self, engine):
        self.answering(engine)
        assert engine.reserve_room(52, 8) is None

    def test_no_room(self, engine):
        """The message a student reads says nothing of the engine nor of a virtual machine;
        the detail, for who may be told, says what is full and by how much."""
        self.answering(engine, ok=False, room=244, available=1071, headroom=570, pending=0)
        with pytest.raises(EngineFull) as e:
            engine.reserve_room(52, 8)
        assert str(e.value) == ("this host has no room for this lab at the moment: close a project, "
                                "or try again later")
        assert 'virtual' not in str(e.value) and 'engine' not in str(e.value) and 'kvm' not in str(e.value)
        assert e.value.detail == ("the virtual machine has 244 MiB left for labs (1071 available, 256 kept for "
                                  "its system, 570 for the projects that run, 0 for those being started); "
                                  "this lab needs about 332 (8 machines, weight 52)")
        assert isinstance(e.value, EngineError)

    def test_not_asked_when_the_check_is_off(self, engine, monkeypatch):
        monkeypatch.setattr(params, 'kvm_room_check', False)
        helper = self.answering(engine, ok=False)
        engine.reserve_room(52, 8)
        helper.exec_run.assert_not_called()

    def test_a_machine_without_image_is_empty(self, engine):
        """No image to make the helper from: nothing was ever started there."""
        client = engine.manager.client
        client.containers.get.side_effect = docker.errors.NotFound('no such container')
        client.images.get.side_effect = docker.errors.ImageNotFound('no such image')
        client.images.list.return_value = []
        assert engine.reserve_room(52, 8) is None

    @pytest.mark.parametrize('status, output', [
        (1, b'ValueError: no MemTotal and MemAvailable in /proc/meminfo\n'),
        (0, b''), (0, b'not json\n'), (0, b'[1, 2]\n'), (0, b'{"room": 5}\n'), (0, b'{"ok": "no"}\n'),
        (127, b'python3: not found\n'), (0, None),
    ])
    def test_an_answer_that_cannot_be_read_refuses_nothing(self, engine, status, output):
        """The check must never be what keeps every lab from starting."""
        helper = self.answering(engine, status=status, output=output if output is not None else b'')
        assert engine.reserve_room(52, 8) is None
        helper.exec_run.assert_called_once()

    def test_a_daemon_that_refuses_the_question_refuses_nothing(self, engine):
        helper = self.answering(engine)
        helper.exec_run.side_effect = docker.errors.APIError('no exec')
        assert engine.reserve_room(52, 8) is None

    def test_a_machine_that_does_not_answer_is_full(self, engine, monkeypatch):
        """Its daemon answers and one small program does not run in time: the guest is too
        short of memory.  The command does not wait for the client of the daemon to give up."""
        monkeypatch.setattr(params, 'kvm_room_timeout', 0.2)
        helper = self.answering(engine)
        released = threading.Event()
        helper.exec_run.side_effect = lambda command: released.wait(30) and (0, b'{"ok": true}')
        before = time.monotonic()
        try:
            with pytest.raises(EngineFull) as e:
                engine.reserve_room(52, 8)
        finally:
            released.set()
        assert time.monotonic() - before < 5
        assert str(e.value).startswith("this host has no room for this lab at the moment")
        assert "did not say what room it has within 0.2 s" in e.value.detail

    def test_the_figures_are_those_of_the_web_site(self):
        """What a machine costs the guest outside itself, and the memory of a unit of weight:
        the agent and the portal count a project of the virtual machine with the same."""
        from sreweb.agent.usage import VM_CONTAINER_OVERHEAD_MB
        from sreweb.config import PoolConfig
        assert params.kvm_container_overhead_mb == VM_CONTAINER_OVERHEAD_MB
        assert params.kvm_weight_mb == PoolConfig().weight_memory_mb

    def test_the_other_engines_are_not_judged(self):
        """Their machines run on the host itself."""
        from SRE.engine.base import Engine
        from SRE.engine.kathara_engine import KatharaEngine
        assert KatharaEngine.reserve_room is Engine.reserve_room
        assert Engine.reserve_room(object(), 500, 40) is None


class TestFilesOfTheMachines:
    """What a machine wrote in the shared tree belongs to an id the engine account is not: the
    root of the virtual machine removes it."""

    @pytest.fixture
    def helper(self, engine, monkeypatch):
        helper = MagicMock()
        helper.exec_run.return_value = (0, b'')
        monkeypatch.setattr(engine, '_helper', lambda: helper)
        engine._the_manager()       # a process that reached the daemon
        return helper

    def test_the_public_directory_of_a_project(self, engine, host, helper):
        (host.public / 'p').mkdir()
        (host.projects / 'q').mkdir()
        engine.remove_files_of_machines([str(host.public / 'p'), str(host.projects / 'q'), str(host.public / 'gone')])
        helper.exec_run.assert_called_once_with(['rm', '-rf', '--', os.path.realpath(host.public / 'p')])

    def test_a_directory_that_is_not_one_of_a_project(self, engine, host, helper, tmp_path):
        (host.public / 'p').mkdir()
        os.symlink('/etc', host.public / 'link')
        for path in ('/etc', str(tmp_path), str(host.public / 'link'), str(host.public)):
            with pytest.raises(EngineError, match="not a directory of a project"):
                engine.remove_files_of_machines([str(host.public / 'p'), path])
        helper.exec_run.assert_not_called()

    def test_a_process_that_never_reached_the_daemon_has_nothing_to_remove(self, engine, host, monkeypatch):
        """A start refused because the virtual machine cannot run undoes itself without asking again."""
        monkeypatch.setattr(engine, '_helper', MagicMock(side_effect=AssertionError("the helper was asked")))
        (host.public / 'p').mkdir()
        engine.remove_files_of_machines([str(host.public / 'p')])
        assert engine.built == 0

    def test_what_cannot_be_removed_is_left_to_the_caller(self, engine, host, helper, monkeypatch):
        (host.public / 'p').mkdir()
        helper.exec_run.side_effect = docker.errors.APIError('no')
        engine.remove_files_of_machines([str(host.public / 'p')])
        monkeypatch.setattr(engine, '_helper', MagicMock(side_effect=EngineError('no image')))
        engine.remove_files_of_machines([str(host.public / 'p')])


class FakeSwitch:
    """The replies of a switch to the commands the helper is given."""

    def __init__(self, replies):
        self.replies, self.asked = replies, []

    def exec_run(self, command):
        self.asked.append(command)
        answer = self.replies.pop(0)
        return answer if isinstance(answer, tuple) else (0, json.dumps(answer).encode())


OK_REPLY = "1000 Success\n"
PORTS = ("0000 DATA END WITH '.'\nPort 0001 untagged_vlan=0010 ACTIVE - NOT Unnamed Allocatable\n"
         " Current User: root Access Control: (User: NONE - Group: NONE)\n"
         "  -- endpoint ID 0003 module unix prog   : kathara pc1:eth0 user=0 pid=682\n.\n1000 Success\n")
VLANS = "0000 DATA END WITH '.'\nVLAN 0010\n -- Port 0001 tagged=0 active=1 status=Forwarding\n.\n1000 Success\n"


class TestManagedSwitches:
    """The management socket of a switch is a file of the virtual machine: the console client
    runs in the helper, which has the directory of the network plugin."""

    @pytest.fixture
    def switch(self, engine, monkeypatch):
        switch = FakeSwitch([])
        monkeypatch.setattr(engine, '_helper', lambda: switch)
        return switch

    def test_a_command(self, engine, switch):
        switch.replies = [["0000 DATA END WITH '.'\nVLAN 0010\n.\n1000 Success\n"]]
        assert engine.switch_exec('h', 'lan', ' vlan/print ') == 'VLAN 0010'
        (command,) = switch.asked
        assert command[:3] == ['python3', '-I', '-c'] and command[4:] == ['/tmp/katharanp/kt-0123456789ab/mgmt', 'vlan/print']
        assert command[3] == Path(kvm_console.__file__).read_text(encoding='utf-8')
        assert engine.manager.calls[0] == ('get_link_api_object', ('lan',), {'lab_hash': 'h'}, 1)

    def test_a_command_the_switch_refuses(self, engine, switch):
        switch.replies = [["1017 File exists\n"]]
        with pytest.raises(SwitchCommandError) as error:
            engine.switch_exec('h', 'lan', 'vlan/create 10')
        assert (error.value.code, error.value.message) == (1017, 'File exists')

    @pytest.mark.parametrize('command, code', [('shutdown', 1001), ('load /etc/x', 1001), ('', 1022), ('a\nb', 1022)])
    def test_a_command_that_is_never_sent(self, engine, switch, command, code):
        with pytest.raises(SwitchCommandError) as error:
            engine.switch_exec('h', 'lan', command)
        assert error.value.code == code and switch.asked == [] and engine.manager.calls == []

    def test_the_ports(self, engine, switch):
        switch.replies = [[PORTS, VLANS]]
        assert engine.switch_ports('h', 'lan') == {1: {'vlan': 10, 'tagged_vlans': [], 'active': True,
                                                       'endpoints': ['pc1:eth0']}}
        assert switch.asked[0][5:] == ['port/allprint', 'vlan/allprint'], "both tables through one connection"

    def test_a_network_that_is_not_a_managed_switch(self, engine, switch):
        engine.manager.docker_link.get_link_mode.return_value = SimpleNamespace(value='switch')
        with pytest.raises(EngineError) as error:
            engine.switch_exec('h', 'dmz', 'vlan/print')
        assert str(error.value) == "network 'dmz' is not a managed switch of this project" and switch.asked == []

    @pytest.mark.parametrize('answer, said', [
        ((3, b"/tmp/katharanp/kt-0123456789ab/mgmt: No such file or directory\n"),
         "the console of the switch cannot be reached: /tmp/katharanp/kt-0123456789ab/mgmt: No such file or directory"),
        ((127, b"sh: python3: not found\n"), "the console of the switch could not be asked: sh: python3: not found"),
        ((0, b"not json"), "the console of the switch gave no answer that can be read"),
        ((0, b'["one", "two"]'), "the console of the switch gave no answer that can be read"),
        ((0, b''), "the console of the switch gave no answer that can be read"),
    ])
    def test_a_console_that_is_not_reached(self, engine, switch, answer, said):
        switch.replies = [answer]
        with pytest.raises(EngineError) as error:
            engine.switch_exec('h', 'lan', 'vlan/print')
        assert str(error.value) == said and not isinstance(error.value, SwitchCommandError)

    def test_nothing_to_require(self, engine):
        engine.require_switch_console()
        assert engine.built == 0


class Switch:
    """A management socket that speaks like a `vde_switch`, for the client program."""

    def __init__(self, path, replies):
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(path))
        self.server.listen(1)
        self.received = []
        self.thread = threading.Thread(target=self.run, args=(replies,), daemon=True)
        self.thread.start()

    def run(self, replies):
        connection, _ = self.server.accept()
        with connection:
            connection.sendall(b"VDE switch V.2.3.3\n(C) Virtual Square Team\n\nvde$ ")
            reader = connection.makefile('rb')
            for reply in replies:
                self.received.append(reader.readline())
                connection.sendall(reply.encode() + b"\nvde$ " if reply is not None else b"")
                if reply is None:
                    return
        self.server.close()


class TestTheConsoleProgram:
    """`kvm_console.py`, run in the helper by its text: standard library only, the replies of
    the switch printed as they came."""

    def run(self, *arguments):
        return subprocess.run([sys.executable, '-I', '-c', Path(kvm_console.__file__).read_text(encoding='utf-8'),
                               *arguments], capture_output=True, text=True, timeout=30)

    def test_the_replies_as_they_came(self, short_dir):
        switch = Switch(short_dir / 'mgmt', [PORTS.rstrip('\n'), "1017 File exists"])
        done = self.run(str(short_dir / 'mgmt'), 'port/allprint', 'vlan/create 10')
        assert done.returncode == 0, done.stderr
        replies = json.loads(done.stdout)
        assert switch.received == [b"port/allprint\n", b"vlan/create 10\n"]
        assert vde_console.output_of(replies[0]).startswith('Port 0001 untagged_vlan=0010')
        with pytest.raises(SwitchCommandError):
            vde_console.output_of(replies[1])

    def test_no_switch_there(self, short_dir):
        done = self.run(str(short_dir / 'nothing'), 'vlan/print')
        assert done.returncode == kvm_console.UNREACHED == kathara_kvm_engine._CONSOLE_UNREACHED
        assert done.stderr.strip() == f"{short_dir / 'nothing'}: No such file or directory" and done.stdout == ''

    def test_a_switch_that_closes_its_console(self, short_dir):
        Switch(short_dir / 'mgmt', [None])
        done = self.run(str(short_dir / 'mgmt'), 'vlan/print')
        assert done.returncode == kvm_console.UNREACHED and 'closed its console' in done.stderr

    def test_without_a_command(self, short_dir):
        assert self.run(str(short_dir / 'mgmt')).returncode == 2

    def test_it_speaks_the_protocol_of_the_other_client(self):
        assert kvm_console.PROMPT == vde_console._PROMPT and kvm_console.TIMEOUT == vde_console._TIMEOUT


def diff(members):
    """The bytes of a diff tar holding the *members* (names of files; a name ending with `/` is
    a directory)."""
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as tar:
        for name in members:
            info = tarfile.TarInfo(name.rstrip('/'))
            if name.endswith('/'):
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.size = 1
                tar.addfile(info, io.BytesIO(b'x'))
    return data.getvalue()


class TestRestore:
    """Kathara hands the saved files of a machine to the daemon as they are; what a save holds
    at the mount points of a machine is not the machine's to own in the virtual machine."""

    @pytest.fixture
    def saved(self, tmp_path):
        path = tmp_path / 'kathara.tar'
        with tarfile.open(path, 'w') as tar:
            manifest = save_format.manifest('h', [('client', 'i', []), ('router', 'i', [])])
            members = [('manifest.json', json.dumps(manifest).encode()),
                       ('images/client.diff.tar', diff(['data/', 'root/notes'])),
                       ('images/router.diff.tar', diff(['data/', 'data/rep/f', 'shared/x', 'etc/issue', 'srv/']))]
            for name, data in members:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        return str(path)

    @staticmethod
    def lab(shared, **volumes_of):
        return SimpleNamespace(shared_path=shared, machines={
            name: SimpleNamespace(meta={'volumes': {f"/host/{guest.strip('/')}": {'guest_path': guest, 'mode': 'rw'}
                                                    for guest in guests}})
            for name, guests in volumes_of.items()})

    @staticmethod
    def names(data, machine):
        with tarfile.open(fileobj=io.BytesIO(data)) as outer:
            with tarfile.open(fileobj=outer.extractfile(f'images/{machine}.diff.tar')) as inner:
                return inner.getnames()

    def test_a_lab_without_any_mount_gets_the_save_as_it_is(self, engine, saved, tmp_path):
        lab = self.lab(None, router=[], client=[])
        engine.restore(saved, lab, str(tmp_path))
        assert engine.manager.calls == [('restore_lab', (saved,), {'lab': lab}, 1)]

    def test_what_is_at_the_mount_points_is_left_out(self, engine, saved, tmp_path):
        work = tmp_path / 'work'
        work.mkdir()
        lab = self.lab('/host/shared', router=['/data'], client=[])
        engine.restore(saved, lab, str(work))
        (name, (given,), keywords, calls), = engine.manager.calls
        assert (name, keywords, calls) == ('restore_lab', {'lab': lab}, 1) and given != saved
        assert os.path.dirname(given) == str(work) and not os.path.exists(given), "the copy is removed afterwards"
        assert self.names(engine.manager.restored, 'router') == ['etc/issue', 'srv']
        # the shared directory is a mount point of every machine; the volume, of the router alone
        assert self.names(engine.manager.restored, 'client') == ['data', 'root/notes']
        assert list(work.iterdir()) == []

    def test_the_copy_is_removed_after_a_failure(self, engine, saved, tmp_path):
        engine.manager.restore_lab = MagicMock(side_effect=RuntimeError('no'))
        work = tmp_path / 'work'
        work.mkdir()
        with pytest.raises(RuntimeError):
            engine.restore(saved, self.lab(None, router=['/data']), str(work))
        engine.manager.restore_lab.assert_called_once()
        assert list(work.iterdir()) == []

    def test_a_save_that_cannot_be_read(self, engine, tmp_path):
        (tmp_path / 'bad.tar').write_bytes(b'x' * 2000)
        with pytest.raises(EngineError, match="not a valid save file"):
            engine.restore(str(tmp_path / 'bad.tar'), self.lab(None, router=['/data']), str(tmp_path))
        assert engine.manager.calls == []


class TestImages:
    """Through the client of the daemon: a host of this engine has no `docker` command."""

    @pytest.fixture(autouse=True)
    def no_command(self, monkeypatch):
        monkeypatch.setattr(subprocess, 'run', MagicMock(side_effect=AssertionError("a command was run")))
        monkeypatch.setattr(subprocess, 'Popen', MagicMock(side_effect=AssertionError("a command was started")))

    def test_pull(self, engine):
        api = engine.manager.client.api
        api.pull.return_value = iter([{'status': 'Pulling from sysreseval/base13', 'id': '1.36'},
                                      {'status': 'Downloading', 'id': 'ab12', 'progress': '[=> ]'},
                                      {'status': 'Digest: sha256:00'}, {'status': 'Status: Downloaded newer image'}])
        assert engine.pull_image('sysreseval/base13:1.36') == (True, "Digest: sha256:00\nStatus: Downloaded newer image")
        api.pull.assert_called_once_with('sysreseval/base13:1.36', stream=True, decode=True)

    def test_a_pull_that_fails(self, engine):
        api = engine.manager.client.api
        api.pull.return_value = iter([{'status': 'Pulling'}, {'error': 'manifest unknown'}])
        assert engine.pull_image('x/y:1') == (False, "Pulling\nmanifest unknown")
        api.pull.side_effect = docker.errors.APIError('500', explanation='no route to the registry')
        assert engine.pull_image('x/y:1') == (False, "no route to the registry")

    def test_a_pull_while_the_machine_cannot_run(self, host):
        engine = KatharaKvmEngine()
        engine._wait_for_the_daemon = MagicMock(side_effect=EngineError("this lab cannot be started while a VirtualBox "
                                                                        "machine runs on this host"))
        assert engine.pull_image('x/y:1') == (False, "this lab cannot be started while a VirtualBox machine runs on this host")
        with pytest.raises(EngineError, match="while a VirtualBox machine runs"):
            engine.has_image('x/y:1')

    def test_has_image(self, engine):
        images = engine.manager.client.images
        assert engine.has_image('sysreseval/base13:1.36') is True
        images.get.assert_called_once_with('sysreseval/base13:1.36')
        images.get.side_effect = docker.errors.ImageNotFound('no such image')
        assert engine.has_image('x/y:1') is False

    def test_a_store_that_does_not_answer_is_not_one_without_the_image(self, engine, host):
        """Said, so that the caller does not ask it again for the next image."""
        images = engine.manager.client.images
        images.get.side_effect = docker.errors.APIError('500', explanation='the daemon is in trouble')
        with pytest.raises(EngineError, match="^the daemon is in trouble$"):
            engine.has_image('x/y:1')
        host.state.write_text('stopped\n')
        images.get.side_effect = ConnectionError('the machine stopped')
        with pytest.raises(EngineError, match="^the machine stopped$"):
            engine.has_image('x/y:1')

    def test_a_machine_that_is_down_is_not_asked_why(self, engine, host):
        """One question more to the socket would start it again."""
        host.state.write_text('stopped\n')
        thread, received = serve(host.socket, [NO_SPACE])
        assert engine._what_failed(ConnectionError('the machine stopped')) == 'the machine stopped'
        assert received == []
        host.state.write_text('running\n')
        assert engine._what_failed(ConnectionError('the machine stopped')) == kathara_kvm_engine._NO_SPACE
        thread.join(5)

    @pytest.mark.parametrize('state', ['starting\n', 'stopped\n', 'refused virtualbox x\n', 'failed x\n', '', None])
    def test_the_store_of_a_machine_that_does_not_run_is_not_up(self, engine, host, state, monkeypatch):
        """What a start asks before it looks for an image in this store.  The state the units of
        the machine wrote says no: its daemon is not asked (a question starts a machine that is
        down), nor waited for (one that starts)."""
        if state is None:
            host.state.unlink()
        else:
            host.state.write_text(state)
        monkeypatch.setattr(engine, '_daemon_answers', MagicMock(side_effect=AssertionError("the daemon was asked")))
        assert engine.store_is_up() is False
        assert engine.built == 0 and engine.manager.calls == []

    def test_the_store_of_a_machine_that_runs_is_up_when_it_answers(self, engine, host, monkeypatch):
        monkeypatch.setattr(kathara_kvm_engine, '_STORE_PING_TIMEOUT', 0.3)
        host.state.write_text('running\n')
        thread, received = serve(host.socket, [OK, None])
        assert engine.store_is_up() is True
        assert engine.store_is_up() is False        # the guest is not reached
        thread.join(5)
        assert len(received) == 2, "one question each time"
        assert engine.built == 0 and engine.manager.calls == []

    def test_a_machine_that_says_nothing_is_not_waited_for(self, engine, host, monkeypatch):
        """(The state goes on saying "running": seen with a machine a full disk had paused, where
        each image a start lacked waited for the 90 seconds a machine may take to start.)"""
        monkeypatch.setattr(kathara_kvm_engine, '_STORE_PING_TIMEOUT', 0.3)
        host.state.write_text('running\n')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as silent:
            silent.bind(str(host.socket))
            silent.listen(8)
            started = time.monotonic()
            assert engine.store_is_up() is False
            assert time.monotonic() - started < 1.5

    def test_a_machine_paused_by_a_full_disk_says_why(self, engine, host):
        host.state.write_text('running\n')
        thread, _ = serve(host.socket, [NO_SPACE] * 2)
        with pytest.raises(EngineError, match="no space left on the disk of the host"):
            engine.store_is_up()
        # a download it cut in the middle
        engine.manager.client.api.pull.side_effect = ConnectionError('Connection aborted.')
        assert engine.pull_image('x/y:1') == (False, kathara_kvm_engine._NO_SPACE)
        thread.join(5)

    def test_where_the_store_is(self, engine, monkeypatch):
        monkeypatch.setattr(params, 'kvm_dir', '/the/machine')
        assert engine.store_directory() == '/the/machine'
        assert engine.built == 0

    # ---- the images of the store, and their removal -----------------------------------------

    IMAGES = [
        {'Id': 'sha256:' + 'a' * 64, 'RepoTags': ['sysreseval/base13:1.55'], 'Containers': -1,
         'RepoDigests': ['sysreseval/base13@sha256:' + '1' * 64]},
        {'Id': 'sha256:' + 'b' * 64, 'RepoTags': ['sysreseval/base13:1.38', 'sysreseval/base13:old'], 'RepoDigests': []},
        {'Id': 'sha256:' + 'c' * 64, 'RepoTags': None, 'RepoDigests': None},
        {'Id': 'sha256:' + 'd' * 64, 'RepoTags': ['<none>:<none>'], 'RepoDigests': ['<none>@<none>']},   # an older daemon
        {'Id': 'sha256:' + 'e' * 64, 'RepoTags': [], 'RepoDigests': ['debian@sha256:' + '3' * 64]},
    ]

    def test_stored_images(self, engine):
        api = engine.manager.client.api
        order = []
        api.images.side_effect = lambda: order.append('images') or self.IMAGES
        api.containers.side_effect = lambda **options: order.append('containers') or [
            {'Id': '1' * 64, 'Image': 'sysreseval/base13:1.38', 'ImageID': 'sha256:' + 'b' * 64, 'State': 'exited'},
            {'Id': '2' * 64, 'Image': 'sha256:' + 'c' * 64, 'ImageID': 'sha256:' + 'c' * 64, 'State': 'running'}]
        assert engine.stored_images() == [
            StoredImage('sha256:' + 'a' * 64, ['sysreseval/base13:1.55'], False, ('sysreseval/base13@sha256:' + '1' * 64,)),
            StoredImage('sha256:' + 'b' * 64, ['sysreseval/base13:1.38', 'sysreseval/base13:old'], True, ()),
            StoredImage('sha256:' + 'c' * 64, [], True, ()),
            StoredImage('sha256:' + 'd' * 64, [], False, ()),
            StoredImage('sha256:' + 'e' * 64, [], False, ('debian@sha256:' + '3' * 64,)),
        ]
        api.images.assert_called_once_with()
        api.containers.assert_called_once_with(all=True)       # those that do not run too
        assert order == ['images', 'containers']

    @pytest.mark.parametrize('images, containers, message', [
        ([{'RepoTags': ['x:1']}], [], 'lists an image without an id'),
        (['x:1'], [], 'lists an image without an id'),
        # which image a container was made from is what keeps it: never guessed
        ([{'Id': 'sha256:aa'}], [{'Id': '11', 'Image': 'x:1'}], 'does not say which image a container was made from'),
        ([{'Id': 'sha256:aa'}], [{'Id': '11', 'ImageID': ''}], 'does not say which image a container was made from'),
        ([{'Id': 'sha256:aa'}], ['11'], 'does not say which image a container was made from'),
    ])
    def test_an_answer_that_is_not_understood(self, engine, images, containers, message):
        api = engine.manager.client.api
        api.images.return_value, api.containers.return_value = images, containers
        with pytest.raises(EngineError, match=message):
            engine.stored_images()

    def test_a_store_that_cannot_be_read(self, engine, host):
        api = engine.manager.client.api
        api.images.return_value = self.IMAGES
        api.containers.side_effect = docker.errors.APIError('500', explanation='the daemon is in trouble')
        with pytest.raises(EngineError, match="^the daemon is in trouble$"):
            engine.stored_images()
        host.state.write_text('stopped\n')
        api.images.side_effect = ConnectionError('the machine stopped')
        with pytest.raises(EngineError, match="^the machine stopped$"):
            engine.stored_images()

    def test_the_images_while_the_machine_cannot_run(self, host):
        engine = KatharaKvmEngine()
        engine._wait_for_the_daemon = MagicMock(side_effect=EngineError("this lab cannot be started while a VirtualBox "
                                                                        "machine runs on this host"))
        with pytest.raises(EngineError, match="while a VirtualBox machine runs"):
            engine.stored_images()
        assert engine.remove_image('x/y:1') == (False, "this lab cannot be started while a VirtualBox machine runs "
                                                       "on this host")

    def test_remove_image(self, engine):
        api = engine.manager.client.api
        api.remove_image.return_value = [{'Untagged': 'sysreseval/base13:1.38'}, {'Deleted': 'sha256:bb'}]
        assert engine.remove_image('sysreseval/base13:1.38') == (True, 'Deleted: sha256:bb')
        # never forced: the daemon keeps what a container was made from
        api.remove_image.assert_called_once_with('sysreseval/base13:1.38', force=False)
        api.remove_image.return_value = None
        assert engine.remove_image('sha256:cc') == (True, '')

    def test_an_image_the_daemon_keeps(self, engine):
        api = engine.manager.client.api
        api.remove_image.side_effect = docker.errors.APIError(
            '409', explanation='conflict: unable to remove repository reference "x/y:1" (must force) - container '
                               '0123 is using its referenced image aa')
        assert engine.remove_image('x/y:1') == (False, 'conflict: unable to remove repository reference "x/y:1" '
                                                       '(must force) - container 0123 is using its referenced image aa')
        api.remove_image.side_effect = docker.errors.ImageNotFound('404', explanation='No such image: x/y:1')
        assert engine.remove_image('x/y:1') == (False, 'No such image: x/y:1')
        api.remove_image.side_effect = ConnectionError('Connection aborted.')
        assert engine.remove_image('x/y:1') == (False, 'Connection aborted.')

    def test_a_host_that_is_not_set_up_for_the_engine_has_no_store_up(self, host):
        host.state.unlink(missing_ok=True)
        engine = KatharaKvmEngine()
        engine._wait_for_the_daemon = MagicMock(side_effect=AssertionError("the machine was asked"))
        assert engine.store_is_up() is False

    def test_an_image_written_out(self, engine, tmp_path):
        """What the copy of an image between two stores reads: a pipe with a descriptor, and the
        status of the writer once it is closed."""
        engine.manager.client.api.get_image.return_value = iter([b'tar ' * 1000, b'end'])
        with open(tmp_path / 'errors', 'w+b') as errors:
            writing = engine.open_image_archive('sysreseval/base13:1.36', errors)
            assert isinstance(writing.stdout.fileno(), int)
            data = writing.stdout.read()
            writing.stdout.close()
            assert writing.wait() == 0 and data == b'tar ' * 1000 + b'end'
            assert errors.tell() == 0
        engine.manager.client.api.get_image.assert_called_once_with('sysreseval/base13:1.36')

    def test_an_image_that_is_not_there(self, engine, tmp_path):
        def chunks():
            raise docker.errors.ImageNotFound('No such image: x/y:1')
            yield b''
        engine.manager.client.api.get_image.return_value = chunks()
        with open(tmp_path / 'errors', 'w+b') as errors:
            writing = engine.open_image_archive('x/y:1', errors)
            assert writing.stdout.read() == b''
            writing.stdout.close()
            assert writing.wait() == 1
            errors.seek(0)
            assert b'No such image' in errors.read()

    def test_a_reader_that_stops_early(self, engine, tmp_path):
        engine.manager.client.api.get_image.return_value = iter([b'x' * 65536] * 200)
        with open(tmp_path / 'errors', 'w+b') as errors:
            writing = engine.open_image_archive('big:1', errors)
            writing.stdout.read(10)
            writing.stdout.close()
            assert writing.wait() == 1

    def test_load(self, engine, tmp_path):
        """The archive is sent as it is read, never by its length: a pipe has none."""
        api = engine.manager.client.api
        sent = []

        def load_image(chunks):
            sent.extend(chunks)
            return iter([{'stream': 'Loaded image: sysreseval/base13:1.36\n'}])
        api.load_image.side_effect = load_image
        read_end, write_end = os.pipe()
        with os.fdopen(write_end, 'wb') as pipe:
            pipe.write(b'archive')
        with os.fdopen(read_end, 'rb') as stream:
            assert engine.load_image_archive(stream) == (True, "Loaded image: sysreseval/base13:1.36")
        assert b''.join(sent) == b'archive'
        assert not hasattr(api.load_image.call_args.args[0], 'fileno')

    def test_a_load_that_fails(self, engine):
        api = engine.manager.client.api
        api.load_image.side_effect = None
        api.load_image.return_value = iter([{'error': 'no space left on device'}])
        assert engine.load_image_archive(io.BytesIO(b'x')) == (False, "no space left on device")
        api.load_image.side_effect = docker.errors.APIError('500', explanation='invalid archive')
        assert engine.load_image_archive(io.BytesIO(b'x')) == (False, "invalid archive")

    def test_a_copy_from_the_store_of_another_engine(self, engine, tmp_path):
        """`sre preload-images --from-other-stores`: the archive another engine writes is
        loaded as it comes."""
        from SRE.engine import copy_image
        api = engine.manager.client.api
        received = []
        api.load_image.side_effect = lambda chunks: received.extend(chunks) or iter([{'stream': 'Loaded image: i\n'}])
        read_end, write_end = os.pipe()
        with os.fdopen(write_end, 'wb') as pipe:
            pipe.write(b'the archive of the other engine')
        source = SimpleNamespace(open_image_archive=lambda image, errors: SimpleNamespace(
            stdout=os.fdopen(read_end, 'rb'), wait=lambda: 0))
        assert copy_image('i', source, engine) == (True, "Loaded image: i")
        assert b''.join(received) == b'the archive of the other engine'
