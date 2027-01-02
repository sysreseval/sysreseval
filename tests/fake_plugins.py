"""The network plugin of Kathara as a Docker daemon tells it (``GET /plugins``), for the tests of
what the cables of a lab need on a host (``SRE/engine/network_plugin.py``, the agent's
``network.py``): an entry of the answer, and a daemon in a thread for the code that asks without
an event loop.  Standard library only: the tests of the command run without aiohttp."""
import asyncio
import json
import os
import shutil
import socket
import tempfile
import threading
import time


def plugin_entry(name: str, *, version: str | None = None, modes: str | None = 'hub,switch,managed,cable',
                 reference: str = 'docker.io/sysreseval/katharanp_vde@sha256:' + 'c8' * 32,
                 enabled: bool = True) -> dict:
    """A plugin as ``GET /plugins`` of a Docker daemon gives it: *version* / *modes* are the
    ``KATHARA_PLUGIN_VERSION`` / ``KATHARA_SWITCH_MODES`` of its environment (``None``: not there,
    as on the stock plugin and the builds before the number)."""
    env = [f'KATHARA_SWITCH_MODES={modes}'] if modes is not None else []
    env += [f'KATHARA_PLUGIN_VERSION={version}'] if version is not None else []
    return {'Id': 'f' * 64, 'Name': name, 'Enabled': enabled, 'PluginReference': reference,
            'Settings': {'Env': env, 'Mounts': [], 'Args': [], 'Devices': []},
            'Config': {'Description': 'Kathara Network Plugin (VDE Switch)'}}


def docker_version(version: str = '29.10.2', api: str | None = '1.57') -> dict:
    """What ``GET /version`` of a Docker daemon gives, cut to what is read of it (*api* ``None``: it
    does not say)."""
    return {'Platform': {'Name': ''}, 'Version': version, **({'ApiVersion': api} if api is not None else {}),
            'MinAPIVersion': '1.24', 'Os': 'linux', 'Arch': 'amd64'}


#: Debian 13's own Docker (docker.io), too old for the cables of the network plugin.
OLD_DOCKER = docker_version('26.1.5+dfsg1', '1.45')


async def first_check_over(network, seconds: float = 10.0):
    """Wait for the round an agent (its ``NetworkCheck``) makes by itself when it starts, in a thread: one
    still on its way would ask the daemons, and replace the entries, after the round a test asks for."""
    end = time.monotonic() + seconds
    while not network.status():
        assert time.monotonic() < end, "the agent did not check the network at its start"
        await asyncio.sleep(0.01)


class PluginDaemon:
    """A Docker daemon answering any request with *body* (bytes, or a JSON value: what
    ``GET /plugins`` gives) and *status*, in a thread: for the code that asks it without a loop
    (`sre status`, the thread of the agent).  ``GET /version`` gets *version* (``None``: a 404).
    *silent*: it reads the request and never answers.
    The socket is in a short directory of /tmp (a socket path is short); ``close()`` removes it."""

    def __init__(self, body=None, status=200, silent=False, version=None):
        self.directory = tempfile.mkdtemp(prefix='np', dir='/tmp')      # a socket path is short
        self.path = os.path.join(self.directory, 'docker.sock')
        self.body, self.status, self.silent, self.version = body, status, silent, version
        self.requests = []
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.path)
        self.listener.listen(4)
        self.closing = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.closing.is_set():
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            with connection:
                request = b''
                while b'\r\n\r\n' not in request:
                    chunk = connection.recv(4096)
                    if not chunk:
                        break
                    request += chunk
                self.requests.append(request.decode('latin-1'))
                if self.silent:
                    self.closing.wait(5)
                    continue
                body, status = self.body, self.status
                if request.startswith(b'GET /version '):
                    body, status = (self.version, 200) if self.version is not None else ({'message': 'no'}, 404)
                body = body if isinstance(body, bytes) else json.dumps(body).encode()
                connection.sendall(b'HTTP/1.1 %d X\r\nContent-Type: application/json\r\nContent-Length: %d\r\n'
                                   b'Connection: close\r\n\r\n' % (status, len(body)) + body)

    def close(self):
        self.closing.set()
        self.listener.close()
        self.thread.join(5)
        shutil.rmtree(self.directory, ignore_errors=True)
