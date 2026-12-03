"""sre-podman (src/tools/sre_podman.py): podman on the store of the Podman engine, for root."""

import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE import engine as engine_package
from SRE.engine import EngineError
from SRE.engine import podman_engine

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'src' / 'tools'))

import sre_podman  # noqa: E402


class FakeEngine:
    def __init__(self, returncode=0, error=None):
        self.returncode, self.error, self.calls = returncode, error, []

    def podman(self, arguments, **kwargs):
        self.calls.append((arguments, kwargs, signal.getsignal(signal.SIGINT)))
        if self.error:
            raise EngineError(self.error)
        return subprocess.CompletedProcess(["podman"] + arguments, self.returncode)


@pytest.fixture
def host(monkeypatch, tmp_path):
    """A host whose store of the Podman engine is tmp_path/podman and whose account runs the test."""
    (tmp_path / "podman").mkdir()
    monkeypatch.setattr(params, "podman_dir", str(tmp_path / "podman"))
    monkeypatch.setattr(params, "sre_uid", os.getuid())
    monkeypatch.setenv("TERM", "xterm-256color")

    def use(engine):
        names = []
        monkeypatch.setattr(engine_package, "get_engine", lambda name=None: names.append(name) or engine)
        return names
    return use


def test_without_arguments_it_says_what_it_does(capsys):
    assert sre_podman.main([]) == 2
    err = capsys.readouterr().err
    assert err.startswith("sre-podman — podman on the image store") and "    sre-podman PODMAN-ARGUMENTS...\n" in err


def test_the_arguments_go_to_the_podman_of_the_engine(host):
    engine = FakeEngine(returncode=3)
    names = host(engine)
    before = signal.getsignal(signal.SIGINT)
    assert sre_podman.main(["image", "prune", "-a"]) == 3
    assert names == [params.container_engine_podman]
    [(arguments, kwargs, during)] = engine.calls
    assert arguments == ["image", "prune", "-a"]
    # the terminal of the caller, its type, and nothing captured
    assert kwargs == {"environment": {"TERM": "xterm-256color"}, "stdin": None, "stdout": None, "stderr": None}
    # Ctrl-C goes to podman alone while it runs, and is back as it was afterwards
    assert during not in (before, signal.SIG_IGN, signal.SIG_DFL) and callable(during)
    assert signal.getsignal(signal.SIGINT) is before


def test_without_terminal_type(host, monkeypatch):
    engine = FakeEngine()
    host(engine)
    monkeypatch.delenv("TERM")
    assert sre_podman.main(["images"]) == 0
    assert engine.calls[0][1]["environment"] is None


def test_a_podman_ended_by_a_signal(host):
    host(FakeEngine(returncode=-signal.SIGTERM))
    assert sre_podman.main(["pull", "x"]) == 128 + signal.SIGTERM


def test_an_engine_error(host, capsys):
    host(FakeEngine(error="cannot make the user namespace of Podman for sre"))
    before = signal.getsignal(signal.SIGINT)
    assert sre_podman.main(["images"]) == 2
    assert capsys.readouterr().err == "sre-podman: cannot make the user namespace of Podman for sre\n"
    assert signal.getsignal(signal.SIGINT) is before


def test_another_user(host, monkeypatch, capsys):
    engine = FakeEngine()
    host(engine)
    monkeypatch.setattr(params, "sre_uid", os.getuid() + 1)
    if os.getuid() == 0:
        monkeypatch.setattr(sre_podman.os, "getuid", lambda: 4242)
    assert sre_podman.main(["images"]) == 2
    assert f"run by root or by {params.sre_user}" in capsys.readouterr().err
    assert engine.calls == []


def test_a_host_without_store(host, monkeypatch, tmp_path, capsys):
    engine = FakeEngine()
    host(engine)
    monkeypatch.setattr(params, "podman_dir", str(tmp_path / "none"))
    assert sre_podman.main(["images"]) == 2
    err = capsys.readouterr().err
    assert f"({tmp_path / 'none'} does not exist)" in err and params.podman_setup_hint in err
    assert engine.calls == []


def test_the_real_engine_runs_podman_as_the_account_on_the_terminal(host, monkeypatch, tmp_path):
    """What the engine makes of the call: the store and the identity of the engine, the
    terminal of the caller (not the empty stdin and the captured outputs of its own calls)."""
    engine = podman_engine.PodmanEngine()
    host(engine)
    monkeypatch.setattr(engine, "_ensure_namespace", lambda: None)
    monkeypatch.setattr(params, "host_account_gid", lambda hostname=None: os.getgid())
    seen = []
    monkeypatch.setattr(podman_engine.subprocess, "run",
                        lambda argv, **kwargs: seen.append((argv, kwargs)) or subprocess.CompletedProcess(argv, 0))
    assert sre_podman.main(["rmi", "docker.io/sysreseval/base13:1.37"]) == 0
    [(argv, kwargs)] = seen
    assert argv == ["podman", "rmi", "docker.io/sysreseval/base13:1.37"]
    assert kwargs["stdin"] is None and kwargs["stdout"] is None and kwargs["stderr"] is None
    assert kwargs["cwd"] == str(tmp_path / "podman")
    env = kwargs["env"]
    assert env["HOME"] == str(tmp_path / "podman") and env["XDG_CONFIG_HOME"] == str(tmp_path / "podman" / "config")
    assert env["XDG_DATA_HOME"] == str(tmp_path / "podman" / "data") and env["TERM"] == "xterm-256color"
    if os.getuid() == 0:
        assert (kwargs["user"], kwargs["group"]) == (os.getuid(), os.getgid())


def test_the_command_of_a_checkout():
    text = (ROOT / "sbin" / "sre-podman").read_text()
    assert '"$DIR/../src/tools/sre_podman.py"' in text
    assert os.access(ROOT / "sbin" / "sre-podman", os.X_OK)
