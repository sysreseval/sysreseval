"""The Kathara engine: the machines of a project are Docker containers deployed by Kathara.

This is the only module of SRE that names Kathara, the Docker SDK or the ``docker`` command.

Two rules its methods follow:

* they read the names ``Kathara`` and ``Lab`` of this module when they are called, never
  earlier (the tests replace them, and the engine outlives each test);
* the methods describing a project (``new_lab()`` to ``connect_machine()``) never call
  ``Kathara.get_instance()``: its first call connects to the Docker daemon and resets the
  effective uid, and ``lab_hash()`` is needed before the privileges of a command are set up,
  and where no daemon runs (``sre check``).
"""
import contextlib
import logging
import subprocess
import tempfile
import time

import docker.errors
from Kathara.manager.Kathara import Kathara
from Kathara.model.Lab import Lab

from .. import params
from .base import Engine, EngineError, LinkReader, MachineIds, StoredImage, SwitchModesUnsupported, cgroup_of
from .network_plugin import docker_too_old

# Kathara's exception when its network plugin cannot do what a lab asks, recognised by its name
_NETWORK_PLUGIN_ERROR = 'DockerPluginError'
# Kathara's exception for a machine no container of the lab has, recognised by its name too
_MACHINE_NOT_FOUND = 'MachineNotFoundError'
# One line per name of an image: its id, and the repository, tag and digest of that name
_IMAGE_LIST_FORMAT = '{{.ID}}\t{{.Repository}}\t{{.Tag}}\t{{.Digest}}'
# What Docker writes where an image has no repository, tag or digest
_NO_VALUE = '<none>'


def _last_line(output: bytes | None) -> str:
    """The last line of what a command wrote that is not empty."""
    lines = [line.strip() for line in (output or b'').decode(errors='replace').splitlines() if line.strip()]
    return lines[-1] if lines else ''


def named(values) -> list:
    """The names among *values* (the tags or the digests the daemon gives for an image): what
    it writes for an image without one is left out."""
    return [value for value in (values or ()) if isinstance(value, str) and value and _NO_VALUE not in value]


def images_of_listing(lines: list, used: set) -> list:
    """The images of the lines ``docker image ls --no-trunc --format`` printed with
    ``_IMAGE_LIST_FORMAT``, one line per name; *used*: the ids of the images of the containers.
    An :class:`EngineError` for a line that is not one of that format: an image the listing
    does not tell is one nothing may be decided about."""
    images = {}     # id -> (names, digests), in the order of the listing
    for line in lines:
        fields = line.rstrip('\r\n').split('\t')
        if len(fields) != 4 or not fields[0].strip():
            raise EngineError(f"docker image ls: a line that is not understood: {line.strip()[:200]!r}")
        image_id, repository, tag, digest = (field.strip() for field in fields)
        names, digests = images.setdefault(image_id, ([], []))
        if not named([repository]):
            continue
        if named([tag]) and f'{repository}:{tag}' not in names:
            names.append(f'{repository}:{tag}')
        if named([digest]) and f'{repository}@{digest}' not in digests:
            digests.append(f'{repository}@{digest}')
    return [StoredImage(image_id, names, image_id in used, tuple(digests)) for image_id, (names, digests) in images.items()]


def _install_privileged_cgroupns_patch():
    """Force a private cgroup namespace for privileged containers.

    The SRE init images (init12, init13) run `/sbin/init` (systemd PID 1) for privileged
    machines. Docker's recommended setting for systemd-in-container is
    `--cgroupns=private` so systemd sees only its own cgroup subtree
    instead of the host's full tree (smaller inotify footprint, no risk
    of accidentally managing host cgroups). Kathara doesn't pass this
    through, so we inject it at the Docker SDK level.
    """
    from docker.models.containers import ContainerCollection
    if getattr(ContainerCollection.create, '_sre_cgroupns_patched', False):
        return
    _orig_create = ContainerCollection.create

    def _patched_create(self, image, command=None, **kwargs):
        if kwargs.get('privileged'):
            kwargs.setdefault('cgroupns', 'private')
        return _orig_create(self, image, command=command, **kwargs)

    _patched_create._sre_cgroupns_patched = True
    ContainerCollection.create = _patched_create


@contextlib.contextmanager
def _temp_dir(directory: str):
    """Meanwhile the temporary files of this process go to *directory*: Kathara writes the
    filesystem diffs of the devices where ``tempfile`` says, /tmp by default, which is a tmpfs
    on Debian 13 (the memory of the host) and not ``params.save_tmp_dir``."""
    previous = tempfile.tempdir
    tempfile.tempdir = directory
    try:
        yield
    finally:
        tempfile.tempdir = previous


class DockerLinkReader(LinkReader):
    """*machines*: the containers of a project by machine name.  The program is the host's, run
    by root in the network namespace of the machine: 1 ms where an exec session of Docker costs
    40 of a processor, and no process appears in the machine."""

    _ENVIRONMENT = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
    # a machine that does not run is asked about again after so many seconds
    _ASKED_AGAIN_AFTER = 10.0

    def __init__(self, machines):
        super().__init__(machines)
        self._stopped = {}      # container id -> when it was found stopped

    @staticmethod
    def _process(container) -> int | None:
        """The first process of the container as the description read last gives it, when it is,
        now, a process of this very container: its cgroup names it.  A pid the host gave to
        another process since is never entered."""
        pid = container.attrs.get("State", {}).get("Pid")
        return pid if pid and container.id in cgroup_of(pid) else None

    def _read(self, container):
        pid = self._process(container)
        if pid is None:
            stopped = self._stopped.get(container.id)
            if stopped is not None and time.monotonic() - stopped < self._ASKED_AGAIN_AFTER:
                return None
            container.reload()      # started again since?
            pid = self._process(container)
            if pid is None:
                self._stopped[container.id] = time.monotonic()
                return None
        result = subprocess.run(["nsenter", f"--net=/proc/{pid}/ns/net"] + list(self.COMMAND),
                                env=self._ENVIRONMENT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=10)
        return result.stdout.decode(errors="replace") if result.returncode == 0 else None


class KatharaEngine(Engine):
    # Kathara refuses a privileged machine unless the real uid is 0, and the root of a machine is
    # root on the host
    needs_root = True

    def __init__(self):
        # Kathara sets Docker connection pool size = cpu_count(), but SRE runs up to
        # max_docker_concurrency concurrent operations — suppress the harmless overflow warning.
        logging.getLogger("urllib3.connectionpool").setLevel(logging.ERROR)
        _install_privileged_cgroupns_patch()

    def _kathara(self):
        """The Kathara the methods below act with: the one of this process, which talks to the
        Docker daemon of the host.  (Read when called, like the names of this module; an engine
        whose daemon is elsewhere gives its own.)"""
        return Kathara.get_instance()

    def capture_root_privileges(self):
        # Kathara's PrivilegeHandler is a singleton that captures os.geteuid() on first
        # instantiation. If it initialises after the effective uid is lowered to sre_uid,
        # raise_privileges() will only ever restore to sre_uid — never to root.
        from Kathara.auth.PrivilegeHandler import PrivilegeHandler

        PrivilegeHandler.get_instance()

    # ---- description of a project -------------------------------------------------------

    def new_lab(self, name):
        return Lab(name=name)

    def lab_hash(self, name):
        return Lab(name=name).hash

    def set_network_mode(self, lab, network, mode):
        try:
            lab.get_or_new_link(network).mode = mode
        except AttributeError:
            raise SwitchModesUnsupported(
                f"mode '{mode}' needs a Kathara with switch modes ({params.kathara_hint})") from None

    def add_machine(self, lab, name, **options):
        lab.new_machine(name, **options)

    def connect_machine(self, lab, machine, network, interface, mac, vlan=None, tagged_vlans=None):
        # VLANs of a port of a managed switch: only passed when the lab declared some, so that
        # a lab without any makes the calls a Kathara without switch modes knows
        vlan_kwargs = {}
        if vlan is not None:
            vlan_kwargs['vlan'] = vlan
        if tagged_vlans:
            vlan_kwargs['tagged_vlans'] = list(tagged_vlans)
        lab.connect_machine_to_link(machine, network, machine_iface_number=interface, mac_address=mac,
                                    **vlan_kwargs)

    # ---- life of a project --------------------------------------------------------------

    def _network_plugin(self):
        """What Kathara knows of the network plugin of the daemon it talks to."""
        return self._kathara().manager.docker_link.docker_plugin

    def _network_plugin_hint(self) -> str:
        """How to get a network plugin that has every mode."""
        return params.network_plugin_hint

    def _docker_hint(self) -> str:
        """How to get a Docker recent enough for the cables of the network plugin."""
        return params.cable_docker_hint

    def why_no_cable(self):
        from Kathara import types

        if params.network_mode_cable not in {mode.value for mode in getattr(types, 'LinkMode', ())}:
            return f"This Kathara has no cable ({params.kathara_hint})."
        plugin = self._network_plugin()
        if params.network_mode_cable not in plugin.supported_link_modes():
            return f"The network plugin of Kathara has no cable. {self._network_plugin_hint()}"
        old_docker = docker_too_old(plugin.client.version())
        if old_docker:
            return (f"Docker {old_docker} is too old for the cables of the network plugin, which need Docker "
                    f"{params.cable_docker_version} or later. {self._docker_hint()}")
        return None

    def deploy(self, lab):
        self._kathara().deploy_lab(lab)

    def undeploy(self, lab_hash):
        # Kathara only sees the containers labelled with the calling user (`SUDO_UID` when the
        # real uid is 0): the callers set it first (utils_privileges.set_sudo_uid_for_username)
        self._kathara().undeploy_lab(lab_hash)

    def remove_leftovers(self, lab_hash, errors):
        """Kathara's undeploy only sees the containers labelled with the calling user: after a
        permanent drop to sre, the containers of a privileged lab (labelled with the lab owner)
        are invisible to it and would stay running, with their networks.  This is the last
        resort for what that undeploy could not see, so the shutdown hooks are not run.

        The images a restore built for the devices of the lab (a device that had deleted files
        of its image runs the image without them, see `sre restore`) are removed by Kathara's
        undeploy, but not while a container it could not see was still using them: when such a
        container was removed here, the undeploy is asked again, for the images alone."""
        kathara = self._kathara()
        removed: list[str] = []
        for container in kathara.get_machines_api_objects(lab_hash=lab_hash, all_users=True):
            try:
                container.remove(v=True, force=True)
                removed.append(container.name)
            except docker.errors.NotFound:
                pass
            except Exception as e:
                errors.append(f"container {container.name}: {e}")
        for network in kathara.get_links_api_objects(lab_hash=lab_hash, all_users=True):
            try:
                network.remove()
                removed.append(network.name)
            except docker.errors.NotFound:
                pass
            except Exception as e:
                errors.append(f"network {network.name}: {e}")
        if removed:
            try:
                # nothing is left to undeploy: only the images of the lab are removed
                kathara.undeploy_lab(lab_hash=lab_hash)
            except Exception as e:
                errors.append(f"images of the lab {lab_hash}: {e}")
        return removed

    def wipe_all(self):
        self._kathara().wipe(all_users=True)

    def force_wipe(self):
        r = subprocess.run(
            ["docker", "ps", "-aq", "--filter", "name=kathara_"],
            capture_output=True, text=True, timeout=10,
        )
        ids = r.stdout.split()
        if ids:
            subprocess.run(["docker", "rm", "-f"] + ids, capture_output=True, timeout=60)

        subprocess.run(["docker", "network", "prune", "-f"], capture_output=True, timeout=60)

    # ---- a running project --------------------------------------------------------------

    def get_lab(self, lab_hash):
        return self._kathara().get_lab_from_api(lab_hash=lab_hash)

    def link_reader(self, lab_hash):
        # whoever the machines are labelled with (the account or, for a lab with privileged
        # machines, the owner of the project): the hash names one project
        containers = self._kathara().get_machines_api_objects(lab_hash=lab_hash, all_users=True)
        return DockerLinkReader({container.labels['name']: container for container in containers})

    def machine_status(self, lab_hash, machine):
        # The container Kathara finds for the machine, as Docker describes it now (running or
        # not).  Not Kathara's statistics of the machine, which were asked until 2026-12-04:
        # they are built from Docker's stream of statistics, whose first frame comes after
        # one second and the next one a second later, for a status the description already has.
        try:
            container = self._kathara().get_machine_api_object(machine_name=machine, lab_hash=lab_hash)
        except Exception as e:
            if type(e).__name__ == _MACHINE_NOT_FOUND:
                return None
            raise
        return container.status

    def exec(self, lab_hash, machine, command):
        return self._kathara().exec(machine, command, lab_hash=lab_hash, wait=True, stream=False)

    def connect_tty(self, lab_hash, machine, shell):
        # a ValueError raised when an HTTP response of the Docker SDK is closed is ignored from
        # here on (the socket of the terminal, at the end of the session)
        import urllib3.response as _ur
        _orig_close = _ur.HTTPResponse.close

        def _close_no_valueerror(self):
            try:
                _orig_close(self)
            except ValueError:
                pass

        _ur.HTTPResponse.close = _close_no_valueerror
        self._kathara().connect_tty(machine, lab_hash=lab_hash, wait=True, shell=shell)

    # ---- managed switches ---------------------------------------------------------------

    def require_switch_console(self):
        if not hasattr(self._kathara(), 'exec_link'):
            raise RuntimeError(f"this Kathara has no switch console ({params.kathara_hint})")

    def switch_exec(self, lab_hash, network, command):
        return self._kathara().exec_link(network, command, lab_hash=lab_hash)

    def switch_ports(self, lab_hash, network):
        return self._kathara().get_link_ports(network, lab_hash=lab_hash)

    def is_network_plugin_error(self, error):
        return type(error).__name__ == _NETWORK_PLUGIN_ERROR

    # ---- save and restore ---------------------------------------------------------------

    def remove_files_of_machines(self, paths):
        pass    # root's files: removed by the commands, as root

    def machine_ids(self, lab_hash):
        every_id = [(0, 0, 2 ** 32)]    # a machine of Docker has the uids and gids of the host
        return MachineIds(every_id, every_id)

    def reserve_machine_ids(self):
        return self.machine_ids(None)   # the same for every project: nothing to reserve

    def require_save_restore(self, full_images=False):
        pass

    def save(self, archive_path, lab_hash, filesystem_diff, temp_dir):
        with _temp_dir(temp_dir):
            self._kathara().save_lab(archive_path, lab_hash=lab_hash, filesystem_diff=filesystem_diff)

    def restore(self, archive_path, lab, temp_dir):
        with _temp_dir(temp_dir):
            self._kathara().restore_lab(archive_path, lab=lab)

    # ---- images and progress ------------------------------------------------------------

    def pull_image(self, image):
        try:
            result = subprocess.run(
                ['docker', 'pull', image],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
        except OSError as e:    # no docker command on this host: an image that could not be pulled, like any other
            return False, f"docker cannot be run: {e}"
        return result.returncode == 0, result.stdout.decode(errors='replace')

    def has_image(self, image):
        try:
            result = subprocess.run(['docker', 'image', 'inspect', '--format', '{{.Id}}', image],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:     # no docker command on this host
            return False
        return result.returncode == 0

    def store_directory(self):
        try:
            result = subprocess.run(['docker', 'info', '--format', '{{.DockerRootDir}}'],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except OSError:     # no docker command on this host
            return None
        path = result.stdout.decode(errors='replace').strip()
        return path if result.returncode == 0 and path.startswith('/') else None

    def open_image_archive(self, image, errors):
        return subprocess.Popen(['docker', 'save', image],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors)

    def load_image_archive(self, stream):
        result = subprocess.run(['docker', 'load'], stdin=stream, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return result.returncode == 0, result.stdout.decode(errors='replace')

    def _docker_listing(self, arguments: list) -> subprocess.CompletedProcess:
        """A ``docker`` command that only reads, both outputs kept; an :class:`EngineError`
        when there is no such command on this host."""
        try:
            return subprocess.run(['docker'] + arguments,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except OSError as e:
            raise EngineError(f"docker cannot be run: {e}") from None

    def _docker_lines(self, arguments: list) -> list:
        """The lines such a command printed; an :class:`EngineError` when it failed."""
        result = self._docker_listing(arguments)
        if result.returncode != 0:
            raise EngineError(f"docker {' '.join(arguments[:2])}: "
                              f"{_last_line(result.stderr) or f'exit status {result.returncode}'}")
        return [line for line in result.stdout.decode(errors='replace').splitlines() if line.strip()]

    def stored_images(self):
        # the images before the containers: a container made in between is seen, and the image
        # of a container made after both is one the daemon refuses to remove
        listed = self._docker_lines(['image', 'ls', '--no-trunc', '--format', _IMAGE_LIST_FORMAT])
        containers = [line.strip() for line in self._docker_lines(['container', 'ls', '--all', '--quiet', '--no-trunc'])]
        used = set()
        if containers:
            result = self._docker_listing(['container', 'inspect', '--format', '{{.Image}}'] + containers)
            used = set(result.stdout.decode(errors='replace').split())
            if result.returncode != 0:
                # a container removed since it was listed is an error that names it, and the
                # others are told all the same; anything else is a store that was not read
                said = result.stderr.decode(errors='replace')
                told = len(result.stdout.decode(errors='replace').split())
                if told + sum(1 for container in containers if container in said) != len(containers):
                    raise EngineError("docker container inspect: "
                                      f"{_last_line(result.stderr) or f'exit status {result.returncode}'}")
        return images_of_listing(listed, used)

    def remove_image(self, reference):
        try:
            # (never --force: the daemon keeps an image a container was made from)
            result = subprocess.run(['docker', 'image', 'rm', '--', reference], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        except OSError as e:    # no docker command on this host
            return False, f"docker cannot be run: {e}"
        return result.returncode == 0, _last_line(result.stdout)

    def register_progress_handlers(self, pull, deploy):
        from Kathara.event.EventDispatcher import EventDispatcher
        dispatcher = EventDispatcher.get_instance()

        dispatcher.register("docker_pull_started",   pull,   "started")
        dispatcher.register("docker_pull_progress",  pull,   "progress")
        dispatcher.register("docker_pull_ended",     pull,   "ended")
        dispatcher.register("machines_deploy_started", deploy, "started")
        dispatcher.register("machine_deployed",        deploy, "update")
        dispatcher.register("machines_deploy_ended",   deploy, "ended")
