"""What the engines of a host need for the cables of a lab, as ``sre status`` and the web agent
tell it: the network plugin of Kathara of a Docker daemon (the kathara engine: the daemon of the
host; kathara-kvm: the daemon of its virtual machine) and the cable program of Podman.

The plugin is the one Kathara uses, ``kathara/katharanp_vde:<arch>``, read in the answer of the
daemon to ``GET /plugins`` (one request on its unix socket: the ``docker`` command and Kathara are
not needed, and the socket of the virtual machine is the one the web agent observes it with,
which neither starts it nor keeps it running).  Its environment says what it can do: the modes of
``KATHARA_SWITCH_MODES`` (none: the stock plugin, hubs alone) and the version of the build,
``KATHARA_PLUGIN_VERSION`` (an integer raised at each published build; the builds before 3 carry
none).  ``params.network_plugin_version`` is the build the scripts of this tree install.

An entry is a dict with the keys ``params.network_check_*_keyword``; its verdict
(``params.network_check_verdicts``) is decided here alone, for the command and for the agent: the
portal and the Pool page only show it.

Standard library and ``params`` only (the rule of the engine package).
"""
import http.client
import json
import os
import platform
import socket

from .. import params

#: The network plugin Kathara uses (its ``VDE_PLUGIN_NAME``, the name `scripts/network-plugin.sh`
#: installs the plugin of SRE under), without the architecture.
PLUGIN_NAME = "kathara/katharanp_vde"
#: The environment of the plugin: the modes it can make, the version of its build.
MODES_ENV = "KATHARA_SWITCH_MODES"
VERSION_ENV = "KATHARA_PLUGIN_VERSION"
#: The modes of a plugin that declares none (the stock plugin of Kathara).
STOCK_MODES = (params.network_mode_hub,)
#: What is read of the answer of a daemon (a few kB for a handful of plugins).
ANSWER_LIMIT = 4 << 20
#: Seconds for the daemon to answer.
TIMEOUT = 5.0
#: What is kept of a text of the plugin, and of its modes.
TEXT_LIMIT = 200
MAX_MODES = 8
_ARCHITECTURES = {'x86_64': 'amd64', 'amd64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64'}


def architecture(machine: str | None = None) -> str:
    """The architecture in the name of the plugin, as Kathara and `scripts/network-plugin.sh` name
    it: ``amd64``, ``arm64``, else what the machine says in lower case."""
    machine = (platform.machine() if machine is None else machine).lower()
    return _ARCHITECTURES.get(machine, machine)


def plugin_name(machine: str | None = None) -> str:
    return f"{PLUGIN_NAME}:{architecture(machine)}"


class _UnixConnection(http.client.HTTPConnection):
    """HTTP on a unix socket (the API of a Docker daemon)."""

    def __init__(self, path: str, timeout: float):
        super().__init__('localhost', timeout=timeout)
        self._path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._path)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


def ask_plugins(socket_path: str, timeout: float = TIMEOUT) -> list:
    """The plugins of the Docker daemon of *socket_path*, as ``GET /plugins`` gives them.
    ``OSError`` when the daemon is not reached or does not answer 200, ``ValueError`` when its
    answer is not a JSON list (or is larger than ``ANSWER_LIMIT``)."""
    connection = _UnixConnection(socket_path, timeout)
    try:
        try:
            connection.request('GET', '/plugins', headers={'Host': 'docker', 'Connection': 'close'})
            response = connection.getresponse()
            body = response.read(ANSWER_LIMIT + 1)
        except http.client.HTTPException as e:
            raise OSError(f"no answer of the daemon ({type(e).__name__})") from e
    finally:
        connection.close()
    if response.status != 200:
        raise OSError(f"the daemon answered {response.status} {response.reason}")
    if len(body) > ANSWER_LIMIT:
        raise ValueError("the answer of the daemon is too large")
    try:
        plugins = json.loads(body.decode('utf-8'))
    except (UnicodeDecodeError, RecursionError) as e:
        raise ValueError(f"the answer of the daemon is not JSON ({type(e).__name__})") from None
    if not isinstance(plugins, list):
        raise ValueError("the answer of the daemon is not a list")
    return plugins


def _environment(entry: dict) -> dict:
    settings = entry.get('Settings')
    values = settings.get('Env') if isinstance(settings, dict) else None
    environment = {}
    for value in values if isinstance(values, list) else ():
        if isinstance(value, str):
            name, _, text = value.partition('=')
            environment.setdefault(name, text)
    return environment


def _version(text) -> int | None:
    """The version of the environment of a plugin: an integer written in at most 9 digits."""
    return int(text) if isinstance(text, str) and text.isascii() and text.isdigit() and len(text) <= 9 else None


def plugin_facts(plugins, name: str) -> dict | None:
    """What the entry named *name* of *plugins* (the answer of ``GET /plugins``) says: ``None``
    without one, else ``{enabled, version, modes, reference}``: the version of its build (``None``
    for a build before the number), the modes it declares (the stock modes when it declares
    none), what it was installed by (a digest, a tag; ``''`` when it does not say)."""
    for entry in plugins if isinstance(plugins, list) else ():
        if isinstance(entry, dict) and entry.get('Name') == name:
            break
    else:
        return None
    environment = _environment(entry)
    modes = environment.get(MODES_ENV)
    if modes is None:
        modes = list(STOCK_MODES)
    else:
        modes = list(dict.fromkeys(mode.strip() for mode in modes.split(',') if mode.strip()))
    reference = entry.get('PluginReference')
    return {params.network_check_enabled_keyword: entry.get('Enabled') is True,
            params.network_check_version_keyword: _version(environment.get(VERSION_ENV)),
            params.network_check_modes_keyword: [mode[:TEXT_LIMIT] for mode in modes[:MAX_MODES]],
            params.network_check_reference_keyword: reference[:TEXT_LIMIT] if isinstance(reference, str) else ''}


def verdict(facts: dict | None, expected: int) -> str:
    """The verdict of a plugin (*facts* of :func:`plugin_facts`) against the version this tree
    installs: without the cable mode the cables of a lab would be hubs (``no_cable``), whatever
    its version; an enabled plugin is not asked for (Kathara enables it at its first deploy)."""
    if facts is None:
        return params.network_check_no_plugin
    if params.network_mode_cable not in facts[params.network_check_modes_keyword]:
        return params.network_check_no_cable
    version = facts[params.network_check_version_keyword]
    if version is None:
        return params.network_check_unversioned
    if version == expected:
        return params.network_check_current
    return params.network_check_newer if version > expected else params.network_check_older


def docker_entry(socket_path: str, expected: int | None = None, *, machine: str | None = None,
                 timeout: float = TIMEOUT) -> dict:
    """The entry of the Docker daemon of *socket_path*: its verdict, the version this tree
    installs, and the facts of the plugin when it has one; ``error`` with its text when the
    daemon was not read."""
    expected = params.network_plugin_version if expected is None else expected
    entry = {params.network_check_expected_keyword: expected}
    try:
        plugins = ask_plugins(socket_path, timeout)
    except (OSError, ValueError) as e:
        return {params.network_check_verdict_keyword: params.network_check_error,
                params.network_check_error_keyword: (str(e) or type(e).__name__)[:TEXT_LIMIT], **entry}
    facts = plugin_facts(plugins, plugin_name(machine))
    return {params.network_check_verdict_keyword: verdict(facts, expected), **entry, **(facts or {})}


def unknown_entry(expected: int | None = None) -> dict:
    """The entry of a daemon that cannot be asked now (the virtual machine does not run)."""
    return {params.network_check_verdict_keyword: params.network_check_unknown,
            params.network_check_expected_keyword: params.network_plugin_version if expected is None else expected}


def is_a_program(path: str) -> bool:
    return bool(path) and os.path.isfile(path) and os.access(path, os.X_OK)


def cable_entry(program: str | None = None) -> dict:
    """The entry of the Podman engine: whether its cable program is there."""
    program = params.cable_program if program is None else program
    return {params.network_check_verdict_keyword: (params.network_check_cable if is_a_program(program)
                                                   else params.network_check_no_cable),
            params.network_check_path_keyword: program}
