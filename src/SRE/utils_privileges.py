import os
import pwd
import sys

from . import params
from . import lib_sre


def set_sudo_uid_for_username(username: str) -> None:
    """Ensure SUDO_UID matches the given username so Kathara labels/filters containers correctly.

    When running as real root (uid 0), Kathara reads SUDO_UID to determine which user owns
    containers. We set it explicitly so that the username used at deploy time and connect time
    are always consistent, regardless of how sre was invoked (via sre-wrapper, directly as root,
    or via pre-start-exam for a different user).
    """
    if os.getuid() != 0 or not username:
        return
    try:
        uid = pwd.getpwnam(username).pw_uid
        os.environ['SUDO_UID'] = str(uid)
    except KeyError:
        pass


def _drop_permanently():
    """Permanently drop root (real + effective + saved uid/gid, and the supplementary groups).
    Exits on failure."""
    # sre.py may have already lowered the effective uid; restore it briefly so
    # setgroups() and setgid() have CAP_SETGID, then drop everything permanently via setuid().
    os.seteuid(0)
    # The supplementary groups survive setgid() and setuid(): without this the process, and the
    # code of a lab it then runs, kept the groups of root (group 0 under sudo) and what they
    # may read or write.  None is kept: the account works with docker_gid alone, as the
    # commands of the Podman engine and of the web agent do (extra_groups=[]).
    try:
        os.setgroups([])
    except OSError as e:
        sys.exit(f"sre: fatal: cannot drop the supplementary groups: {e}")
    try:
        os.setgid(params.docker_gid)
    except OSError as e:
        sys.exit(f"sre: fatal: cannot drop gid to {params.docker_gid}: {e}")
    try:
        os.setuid(params.sre_uid)
    except OSError as e:
        sys.exit(f"sre: fatal: cannot drop uid to {params.sre_uid}: {e}")


def root_needed(net_scheme: lib_sre.NetScheme0) -> bool:
    """Whether the commands keep root for this project: its lab has privileged machines, and
    the engine of the project needs root for them (Kathara does; the Podman engine becomes its
    account by itself, so that with it every lab is handled like one without privileged machine
    and the code of a lab never runs with the rights of root)."""
    return net_scheme.has_privileged_machines() and net_scheme.engine.needs_root


def drop_privileges_permanently_if_not_needed(net_scheme: lib_sre.NetScheme0):
    if not root_needed(net_scheme) and os.getuid() == 0:
        _drop_permanently()


def drop_privileges_permanently():
    if os.getuid() == 0:
        _drop_permanently()


def gain_privileges_if_needed(net_scheme: lib_sre.NetScheme0):
    if root_needed(net_scheme) and os.getuid() == 0:
        os.seteuid(0)
        os.setegid(0)


def drop_privileges_temporarily():
    if os.getuid() == 0:
        os.setegid(params.docker_gid)
        os.seteuid(params.sre_uid)


def gain_privileges():
    if os.getuid() == 0:
        os.seteuid(0)
        os.setegid(0)


def preexec_drop_to_sre():
    """preexec_fn for subprocess.run: drop to sre uid/gid in the child process.

    Called after fork() but before exec(), so it only affects the child.
    Guarantees host commands never run as root even in privileged projects, nor with a group
    of root: the supplementary groups are dropped as in `_drop_permanently()`.

    The parent may have lowered its effective uid (the evaluations of `sre eval-all` do): the
    child raises its own first, since the three calls below need the rights of root.  Without
    that, setgid() was refused there and the command was not run at all.
    """
    if os.getuid() == 0:
        os.seteuid(0)
        os.setgroups([])
        os.setgid(params.docker_gid)
        os.setuid(params.sre_uid)
