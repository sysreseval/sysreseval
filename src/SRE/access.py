"""Entry-point access rules for the ``sre`` CLI.

``src/sre.py`` evaluates these at startup and turns every refusal into
``error_quit()``.  Nothing here exits, translates messages, reads the real
process state or imports ``params``: every rule takes plain values so it can be
unit-tested (see ``tests/test_access.py``).

Who reaches ``sre`` and how
---------------------------
* root and the ``sre`` user (``params.sre_uid``) may run any action.
* Members of ``params.admin_uids`` / ``params.admin_gids`` may run only the
  read-only archive tools in :data:`ADMIN_ACTIONS`.
* Students never run ``sre`` themselves.  They go through ``sre-wrapper``, which
  execs ``sudo /opt/sre/sbin/sre --user ...`` under the sudoers rule
  ``ALL ALL= NOPASSWD: /opt/sre/sbin/sre --user *``.  In that path ``sre`` is
  therefore *also* uid 0, which is why uid alone cannot tell a student apart from
  an admin working in a ``sudo -i`` shell.
* ``sre-wrapper`` must be the compiled binary from ``make sre-wrapper``: it is
  recognised through ``/proc/<pid>/exe``, which the kernel sets and a caller
  cannot forge.  A shell script has no such identity (its ``exe`` is the
  interpreter) and is never accepted.
* In user mode a caller only acts on the projects they own (the username of the
  running lab name) and on those of a shared owner, root or the sre user: a
  project started by ``sudo sre start ...`` stays usable by every local user
  (:func:`may_access_project`, switched by ``params.check_project_owner``).
  Privileged callers are never checked.
"""
import os
import re
import resource
import time

#: Read-only archive tools an admin may run without being root or the sre user (``report``: the
#: sheet / outline of the web front-end, fed with JSON records on stdin).
ADMIN_ACTIONS = frozenset({'cat', 'check-eval', 're-eval', 'sheet', 'outline', 'report', 'watch'})

#: How many ancestors to inspect when looking for sre-wrapper.
WRAPPER_ANCESTOR_DEPTH = 6

_VALID_USERNAME = re.compile(r'^[a-zA-Z0-9._-]+$')


def is_allowed_user(uid, gids, *, sre_uid, admin_uids, admin_gids):
    """Who may run ``sre`` at all: root, the sre user, or an admin (by uid or group)."""
    if uid in (0, sre_uid):
        return True
    return uid in admin_uids or not set(gids).isdisjoint(admin_gids)


def is_allowed_action(uid, action, *, sre_uid):
    """Root and the sre user may run any action; anyone else only :data:`ADMIN_ACTIONS`."""
    return uid in (0, sre_uid) or action in ADMIN_ACTIONS


def resolve_username(env, *, user_flag, use_sudo_user):
    """Student login for ``--user`` runs, else the caller's ``LOGNAME``.

    With ``--user`` the name comes from ``USER_USERNAME`` (set by sre-wrapper and
    kept by sudoers ``env_keep``) or, when ``use_sudo_user`` is on, from
    ``SUDO_USER`` (set by sudo itself, so the caller cannot forge it).
    """
    if user_flag:
        return env.get('SUDO_USER' if use_sudo_user else 'USER_USERNAME', '')
    return env.get('LOGNAME', '')


def is_valid_username(name):
    return bool(_VALID_USERNAME.match(name))


def may_access_project(owner, username, *, check_owner, shared_owners):
    """User-mode rule: the caller *username* may act on the project of *owner* iff it is theirs
    or belongs to a shared owner (root, the sre user: the projects started by ``sudo sre start``
    stay usable by every local user).  *check_owner* off = every project (the old behaviour).
    An empty *owner* (a name outside ``params.running_lab_name_match_pattern``) is never
    anyone's."""
    if not check_owner:
        return True
    return bool(owner) and (owner == username or owner in shared_owners)


def launched_by_sudo(env, sre_exe):
    """True when sudo launched *this* ``sre`` process (the student path via sre-wrapper).

    ``SUDO_USER`` alone is not enough: it is inherited by every command run from
    a root shell obtained with ``sudo -i`` / ``sudo -s``, so an admin running
    ``sre`` from such a shell would be mistaken for a student.  ``SUDO_COMMAND``
    is set by sudo to the exact command it ran and cannot be forged by the
    caller: it names the sre executable only when sudo ran ``sre`` itself.  The
    shell wrapper passes ``<dir>/../sbin/sre`` and sudo keeps that verbatim, so
    both sides are compared through ``realpath``.
    """
    if not env.get('SUDO_USER'):
        return False
    cmd = env.get('SUDO_COMMAND', '').split(' ', 1)[0]
    return bool(cmd) and os.path.realpath(cmd) == os.path.realpath(sre_exe)


def use_host_time_zone(env, tzset=time.tzset):
    """Student path: the local time of the process becomes the host's, whatever the caller's
    ``TZ`` says.

    sudo keeps ``TZ`` (it only refuses a value that is a path outside the zone files, or one
    with ``..``, blanks or too many characters): a zone written as an offset, ``TZ=AAA-12``,
    reaches ``sre``.  The times of an exam (``start_after``, ``started_at``, the time left),
    the names and dates of the archives and the count of the self-evaluations of an exam are
    local times: with a zone of their own a student would move every one of them.  ``sre``
    calls this first thing when sudo ran it; *env* is its environment, *tzset* what makes the
    C library read the zone again (``time.tzset``: without it the zone read when the
    interpreter started would stay)."""
    env.pop('TZ', None)
    tzset()


#: the umask of a command a student runs: what its code asks for is what its files get
HOST_UMASK = 0o022
#: the limits of the caller that would cut a command short while it writes, lifted for it
#: (names of the ``resource`` module; one a platform does not have is skipped)
LIMITS_LIFTED = ('RLIMIT_FSIZE', 'RLIMIT_CPU', 'RLIMIT_AS', 'RLIMIT_DATA')
#: and the number of open files a command has at least
MIN_OPEN_FILES = 1024


def use_host_file_modes(umask=os.umask):
    """Student path: the files and the directories the command makes get the modes its code
    asks for, whatever the umask of the caller.

    sudo keeps the umask of the caller, joined with its own (022): with ``umask 777`` a
    directory made as ``os.mkdir(d, 0o700)`` has mode 000, and the archive directory of a day,
    which the first evaluation of the day makes for everybody, stayed closed to the evaluations
    of every other student.  No command a student may run writes a file where the caller
    chooses: the files made are those of the sre account."""
    umask(HOST_UMASK)


def _lift(which: int, wanted: int, getrlimit, setrlimit):
    """The limit *which* of this process raised to *wanted* where it is lower; one that cannot
    be raised (the hard limit, for who is not root) is raised as far as it goes."""
    unlimited = resource.RLIM_INFINITY

    def raised(value: int) -> int:
        if value == unlimited or wanted == unlimited:
            return unlimited
        return max(value, wanted)

    try:
        soft, hard = getrlimit(which)
    except (ValueError, OSError):
        return
    new_soft, new_hard = raised(soft), raised(hard)
    if (new_soft, new_hard) == (soft, hard):
        return
    try:
        setrlimit(which, (new_soft, new_hard))
    except (ValueError, OSError):
        if hard != unlimited and (new_soft == unlimited or new_soft > hard):
            new_soft = hard
        if new_soft != soft:
            try:
                setrlimit(which, (new_soft, hard))
            except (ValueError, OSError):
                pass


def use_host_limits(getrlimit=None, setrlimit=None):
    """Student path: the resource limits a caller can lower to stop the command in the middle
    of its work are lifted (:data:`LIMITS_LIFTED`), and it has :data:`MIN_OPEN_FILES` open files.

    sudo runs the command with the limits of the caller.  With ``ulimit -f 0`` a write of the
    command fails where it stands: ``exam.json`` rewritten in place was left empty, and an
    archive or the count of the evaluations of an exam could be cut the same way; a limit on the
    processor time ends the command wherever it is.  ``sre`` calls this when sudo ran it, while
    it is root; a limit that cannot be lifted is left as it is."""
    getrlimit = getrlimit or resource.getrlimit
    setrlimit = setrlimit or resource.setrlimit
    for name in LIMITS_LIFTED:
        which = getattr(resource, name, None)
        if which is not None:
            _lift(which, resource.RLIM_INFINITY, getrlimit, setrlimit)
    _lift(resource.RLIMIT_NOFILE, MIN_OPEN_FILES, getrlimit, setrlimit)


def _parent_pid(status_path):
    with open(status_path) as f:
        for line in f:
            if line.startswith('PPid:'):
                return int(line.split()[1])
    return None


def launched_from_wrapper(wrapper, ppid, *, proc='/proc', depth=WRAPPER_ANCESTOR_DEPTH):
    """Walk up the process tree from ``ppid`` looking for the sre-wrapper binary.

    Only ``/proc/<pid>/exe`` is trusted: the kernel sets it to the executed
    file.  argv is never consulted because the caller controls it
    (``exec -a /opt/sre/bin/sre-wrapper bash``); for the same reason a
    shell-script wrapper can never be recognised, its ``exe`` being the
    interpreter.  ``wrapper`` must be the compiled binary.

    A few ancestors are inspected rather than a fixed grandparent because sudo
    may insert a monitor process (``use_pty``): the chain is then
    sre -> sudo -> sudo -> sre-wrapper.  ``proc`` lets tests point at a fake
    ``/proc`` tree.
    """
    wrapper_real = os.path.realpath(wrapper)
    pid = ppid
    for _ in range(depth):
        try:
            # A failed readlink (vanished process, denied access) is simply
            # "not the wrapper"; there is deliberately no fallback.
            try:
                if os.readlink(f'{proc}/{pid}/exe') == wrapper_real:
                    return True
            except OSError:
                pass
            parent = _parent_pid(f'{proc}/{pid}/status')
            if parent in (None, 0, 1, pid):
                break
            pid = parent
        except OSError:
            break
    return False
