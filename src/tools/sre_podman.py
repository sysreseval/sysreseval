#!/usr/bin/env python3
"""sre-podman — podman on the image store of the Podman engine of SRE, for root.

Usage:
    sre-podman PODMAN-ARGUMENTS...

The machines of the Podman engine are rootless containers of the account sre_user of params.py,
and their images are in the store of that account (<podman_dir>/data/containers/storage).  The
podman of root has a store of its own (/var/lib/containers/storage) and does not see those
images; a podman run by root on the account's store would leave files of root in it.  This
command runs podman the way the sre commands do: as the account, with the group of the sre
commands on this host and no other, the environment of the engine (HOME = podman_dir, its
configuration in podman_dir/config, its data in podman_dir/data), in podman_dir.  When the user
namespace of the account is missing (after a boot), it is made first, by a unit of the user
manager of the account, as the engine makes it.

    sre-podman images
    sre-podman system df
    sre-podman rmi docker.io/sysreseval/base13:1.37
    sre-podman image prune -a           every image that no machine uses
    sre-podman pull docker.io/sysreseval/base13:1.38

`sre-podman system reset` removes the machines of the running projects with the images: stop
the projects first.  A registry mirror is <podman_dir>/.config/containers/registries.conf (Podman
reads that file under HOME, not under XDG_CONFIG_HOME).

Run by root, or by the account itself with the group of the sre commands on this host (its own
group where no engine of the host needs root, else docker_gid: `sg docker -c 'sre-podman …'`).
The exit status is podman's (128 + the number of the signal that ended it); 2 when SRE cannot run
it: no store of the Podman engine on this host, another user, SRE not found.
"""

import os
import signal
import sys
from pathlib import Path

# Where the SRE package is: src/ of a checkout, /usr/lib/sysreseval of the Debian package
SRC_DIR = Path(__file__).resolve().parent.parent
COMMAND = "sre-podman"
SETUP_FAILED = 2


def _fail(message: str) -> int:
    print(f"{COMMAND}: {message}", file=sys.stderr)
    return SETUP_FAILED


def _sre():
    """`params` and the engine functions of SRE."""
    try:
        import SRE  # noqa: F401            (the tests, a Python that already finds it)
    except ImportError:
        sys.path.insert(0, str(SRC_DIR))
    from SRE import params
    from SRE.engine import EngineError, get_engine
    return params, EngineError, get_engine


def _exit_status(returncode: int) -> int:
    return 128 - returncode if returncode < 0 else returncode


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    if not arguments:
        print(__doc__.strip(), file=sys.stderr)
        return SETUP_FAILED
    try:
        params, EngineError, get_engine = _sre()
    except ImportError as e:
        return _fail(f"cannot import SRE ({e}): run the command {COMMAND} of SRE "
                     f"({SRC_DIR.parent / 'sbin' / COMMAND} of a checkout), which uses its Python")
    if os.getuid() not in (0, params.sre_uid):
        return _fail(f"run by root or by {params.sre_user}, the account of the Podman engine")
    if not os.path.isdir(params.podman_dir):
        return _fail(f"no store of the Podman engine on this host ({params.podman_dir} does not exist): "
                     f"{params.podman_setup_hint}")
    environment = {"TERM": os.environ["TERM"]} if os.environ.get("TERM") else None
    # The keys of the terminal reach podman, which ends as it chooses; this process waits for
    # it.  A handler, not SIG_IGN: an ignored signal would stay ignored in podman.
    previous = {number: signal.signal(number, lambda *_: None) for number in (signal.SIGINT, signal.SIGQUIT)}
    try:
        engine = get_engine(params.container_engine_podman)
        result = engine.podman(arguments, environment=environment, stdin=None, stdout=None, stderr=None)
    except EngineError as e:
        return _fail(str(e))
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)
    return _exit_status(result.returncode)


if __name__ == "__main__":
    sys.exit(main())
