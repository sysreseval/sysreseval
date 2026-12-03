"""`sre set-drain` / `sre remove-drain` (SRE/command/drain.py): the drain of the pool host asked
on the host itself, left for its web agent."""
import os
import stat

import pytest

from SRE import local_drain, params
from SRE.command import drain

import drain_owner

BOOT = '3f2c1a9e-5b7d-4c0a-9e1f-6d8b2a4c7e10'


@pytest.fixture
def host(tmp_pub_dir, monkeypatch):
    """A pool host: the agent runs and allows the local drains; ``host(allowed=..., boot=...)``
    publishes another state."""
    monkeypatch.setattr(local_drain, 'boot_id', lambda: BOOT)
    monkeypatch.setattr(drain, 'agent_pids', lambda: [812])

    def publish(allowed=True, default=True, boot=BOOT):
        local_drain.write_agent_state(local_drain.agent_state_path(), boot, allowed=allowed, default=default)

    publish()
    return publish


def refused(action, capsys) -> str:
    with pytest.raises(SystemExit) as exit_info:
        action()
    captured = capsys.readouterr()
    assert exit_info.value.code == 1 and captured.out == ''
    return captured.err


def asked() -> bool:
    return local_drain.read_request(local_drain.request_path(), BOOT)[0] is not None


class TestSetDrain:
    def test_asked(self, host, capsys):
        drain.action_set_drain()
        assert capsys.readouterr().out == "drain asked: no new web project on this host, powered off once it is empty\n"
        assert asked()

    def test_asked_twice(self, host, capsys):
        drain.action_set_drain()
        drain.action_set_drain()
        assert asked()

    def test_without_proc_the_state_of_the_agent_decides(self, host, monkeypatch, capsys):
        monkeypatch.setattr(drain, 'agent_pids', lambda: None)
        drain.action_set_drain()
        assert asked()

    def test_no_agent_running(self, host, monkeypatch, capsys):
        """Nothing would honour the request: the script calling sre falls back on its shutdown."""
        monkeypatch.setattr(drain, 'agent_pids', lambda: [])
        assert "sre-agent is not running on this host" in refused(drain.action_set_drain, capsys)
        assert not asked()

    def test_an_agent_that_says_nothing(self, host, capsys):
        import os
        os.unlink(local_drain.agent_state_path())
        assert "does not handle local drains" in refused(drain.action_set_drain, capsys)
        assert not asked()

    def test_the_state_of_a_previous_boot(self, host, capsys):
        host(boot='another-boot')
        assert "does not handle local drains" in refused(drain.action_set_drain, capsys)
        assert not asked()

    def test_forbidden(self, host, capsys):
        host(allowed=False)
        assert "local drains are forbidden on this host" in refused(drain.action_set_drain, capsys)
        assert not asked()

    def test_allowed_by_the_portal(self, host, capsys):
        """The default of agent.toml says no, the portal said yes since."""
        host(allowed=True, default=False)
        drain.action_set_drain()
        assert asked()

    def test_privileged_only(self, host, capsys, mock_sre_args):
        mock_sre_args.user = True
        assert "not allowed to run this command" in refused(drain.action_set_drain, capsys)
        assert not asked()

    def test_cannot_write(self, host, capsys, monkeypatch):
        def fail(path, boot, now=None):
            raise PermissionError(13, 'Permission denied')
        monkeypatch.setattr(local_drain, 'write_request', fail)
        error = refused(drain.action_set_drain, capsys)
        assert f"cannot write {local_drain.request_path()}: Permission denied" in error


@pytest.fixture
def steps(monkeypatch):
    """What the command does, in order: root raised, the state of the agent read, the request
    written, root given up."""
    done = []
    read, write = local_drain.read_agent_state, local_drain.write_request
    monkeypatch.setattr(drain, 'gain_privileges', lambda: done.append('root'))
    monkeypatch.setattr(drain, 'drop_privileges_permanently', lambda: done.append('root given up'))
    monkeypatch.setattr(local_drain, 'read_agent_state', lambda *a, **k: (done.append('state'), read(*a, **k))[1])
    monkeypatch.setattr(local_drain, 'write_request', lambda *a, **k: (done.append('write'), write(*a, **k))[1])
    return done


class TestTheRequestIsRoots:
    """A request is the power off of the host.  The command writes it while it is root, so
    that the file is root's: where root is given up before the code of a lab, which runs as
    the sre account, the agent takes no other."""

    def test_written_while_root_then_root_is_given_up(self, host, steps, capsys):
        drain.action_set_drain()
        assert steps == ['root', 'state', 'write', 'root given up'] and asked()

    @pytest.mark.parametrize('published', [{'allowed': False}, {'boot': 'another-boot'}])
    def test_root_is_given_up_after_a_refusal(self, host, steps, capsys, published):
        host(**published)
        refused(drain.action_set_drain, capsys)
        assert steps == ['root', 'state', 'root given up'] and not asked()

    def test_root_is_given_up_when_the_write_fails(self, host, steps, capsys, monkeypatch):
        def fail(path, boot, now=None):
            steps.append('write')
            raise PermissionError(13, 'Permission denied')
        monkeypatch.setattr(local_drain, 'write_request', fail)
        assert "cannot write" in refused(drain.action_set_drain, capsys)
        assert steps == ['root', 'state', 'write', 'root given up']

    def test_root_is_not_raised_without_an_agent(self, host, steps, capsys, monkeypatch):
        monkeypatch.setattr(drain, 'agent_pids', lambda: [])
        refused(drain.action_set_drain, capsys)
        assert steps == []

    @pytest.mark.skipif(os.geteuid() != 0, reason="needs root: the owner of the file written")
    def test_the_file_is_roots(self, host, capsys):
        """With the real privilege functions."""
        drain.action_set_drain()
        written = os.stat(local_drain.request_path())
        assert (written.st_uid, written.st_gid) == (0, 0) and stat.S_IMODE(written.st_mode) == 0o644

    def test_the_account_is_refused_on_a_host_that_gives_root_up(self, host, steps, capsys, monkeypatch):
        """Rather than leave a request the agent would drop: one line, nothing written."""
        drain_owner.host(monkeypatch, gives_root_up=True)
        monkeypatch.setattr(drain, 'os', drain_owner.os_with(getuid=lambda: params.sre_uid))
        assert drain.ASKED_BY_ROOT in refused(drain.action_set_drain, capsys)
        assert steps == [] and not asked()

    def test_root_asks_on_a_host_that_gives_root_up(self, host, steps, capsys, monkeypatch):
        drain_owner.host(monkeypatch, gives_root_up=True)
        monkeypatch.setattr(drain, 'os', drain_owner.os_with(getuid=lambda: 0))
        drain.action_set_drain()
        assert steps == ['root', 'state', 'write', 'root given up'] and asked()

    def test_the_account_still_asks_on_a_host_that_keeps_root(self, host, steps, capsys, monkeypatch):
        drain_owner.host(monkeypatch, gives_root_up=False)
        monkeypatch.setattr(drain, 'os', drain_owner.os_with(getuid=lambda: params.sre_uid))
        drain.action_set_drain()
        assert asked()

    def test_a_state_of_the_agent_the_account_wrote_is_not_believed_by_root(self, host, steps, capsys, monkeypatch):
        """The state is read while the command is root: the agent's is a file of root's.  Read
        as the account, as before, a file the account wrote said that local drains are allowed."""
        drain_owner.of_the_account(monkeypatch, local_drain.agent_state_path())
        assert "does not handle local drains" in refused(drain.action_set_drain, capsys)
        assert steps == ['root', 'state', 'root given up']
        assert not os.path.exists(local_drain.request_path())


class TestRemoveDrain:
    def test_removed(self, host, capsys):
        drain.action_set_drain()
        capsys.readouterr()
        drain.action_remove_drain()
        assert capsys.readouterr().out == "local drain removed\n"
        assert not asked()

    def test_nothing_asked(self, host, capsys):
        drain.action_remove_drain()
        assert capsys.readouterr().out == "no local drain was asked on this host\n"

    def test_needs_no_agent(self, host, capsys, monkeypatch):
        """A request left behind is removed whatever the agent does or says."""
        local_drain.write_request(local_drain.request_path(), BOOT)
        monkeypatch.setattr(drain, 'agent_pids', lambda: [])
        host(allowed=False)
        drain.action_remove_drain()
        assert capsys.readouterr().out == "local drain removed\n"

    def test_privileged_only(self, host, capsys, mock_sre_args):
        local_drain.write_request(local_drain.request_path(), BOOT)
        mock_sre_args.user = True
        assert "not allowed to run this command" in refused(drain.action_remove_drain, capsys)
        assert asked()
