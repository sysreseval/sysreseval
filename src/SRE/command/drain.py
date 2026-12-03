"""``sre set-drain`` / ``sre remove-drain``: the drain of this pool host, asked on the host itself
(privileged only).

A drain is what the Pool page of the web site calls *Drain*: the portal places no new web
project on the host and powers it off once it is empty (nobody logged in, no project left).
``sre set-drain`` asks for it from the workstation, for instance from the script of a session-end
button, in place of a shutdown that would stop the web projects other users run there::

    # sre set-drain
    drain asked: no new web project on this host, powered off once it is empty

The request is left for the web agent of the host (``local_drain.py``), which tells the portal
in its status.  It is refused, with an exit status of 1, when nothing would honour it: no
``sre-agent`` running, an agent that does not know local drains, or local drains forbidden on
this host (``allow_local_drain`` of agent.toml, then the Pool page).  A script can thus fall
back on what it did before.

The request is written while the command is root (``sre.py`` lowers root for this command
instead of giving it up; it is given up for good here, right after the write): the file is
root's.  On a host where root is given up before the code of a lab runs
(``params.host_gives_root_up()``) the agent takes no other, since that code runs as the ``sre``
account and a request is the power off of the host; the command run as that account is refused
there in one line, rather than leave a request the agent would drop.  Read as root, the state
of the agent is believed only when it is root's.

``sre remove-drain`` removes that request, and only it: a drain an instructor set from the
portal stays, and is cancelled there.
"""
import os

from .. import local_drain, params
from ..utils import error_quit, user_not_allowed
from ..utils_privileges import drop_privileges_permanently, gain_privileges
from .status import agent_pids

#: what the command answers the sre account on a host whose agent takes the requests of root alone
ASKED_BY_ROOT = "on this host the drain is asked by root: run sre set-drain as root"


def action_set_drain():
    user_not_allowed()
    if os.getuid() != 0 and params.host_gives_root_up():
        error_quit(ASKED_BY_ROOT)
    if agent_pids() == []:      # None: no /proc to tell
        error_quit("sre-agent is not running on this host: nothing would drain it")
    boot = local_drain.boot_id()
    path = local_drain.request_path()
    gain_privileges()           # the request is root's, and so is the state of the agent that is believed
    try:
        state = local_drain.read_agent_state(local_drain.agent_state_path(), boot)
        if state is None:
            error_quit("the sre-agent of this host does not handle local drains (an older version?)")
        if not state[params.local_drain_allowed_keyword]:
            error_quit("local drains are forbidden on this host (allow_local_drain of agent.toml, or the portal)")
        try:
            local_drain.write_request(path, boot)
        except OSError as e:
            error_quit(f"cannot write {path}: {e.strerror or type(e).__name__}")
    finally:
        drop_privileges_permanently()
    print("drain asked: no new web project on this host, powered off once it is empty")


def action_remove_drain():
    user_not_allowed()
    path = local_drain.request_path()
    try:
        removed = local_drain.remove_request(path)
    except OSError as e:
        error_quit(f"cannot remove {path}: {e.strerror or type(e).__name__}")
    print("local drain removed" if removed else "no local drain was asked on this host")
