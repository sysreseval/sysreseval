"""Is the machine used locally?  A pool host is a classroom workstation: when a student sits at
it (a local login session) or runs projects with the Qt GUI (projects not started by the agent),
the web must not land new projects on it.  The agent reports it in its status (``occupied``,
``occupied_by`` = ``session:<login>`` / ``projects:<n>``); the portal then places nothing there
but the new projects of its local users (``follow_local_sessions`` of ``web.toml``) and never
powers it off.

The sessions come from ``loginctl`` (systemd-logind: a session of class ``user`` on a seat or a
tty, not remote), with ``who`` as a fallback (a tty or an X display); both run through *run*
(``subprocess.run`` by default, a fake in the tests)."""
import subprocess

SYSTEM_UID_MAX = 999
#: The entries of ``occupied_by``: a local login session, the projects of the Qt GUI.
SESSION_PREFIX = 'session:'
PROJECTS_PREFIX = 'projects:'


def _run(run, argv) -> str:
    try:
        result = run(argv, capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return ''
    return result.stdout if result.returncode == 0 else ''


def loginctl_sessions(run=subprocess.run) -> list | None:
    """The user names of the local login sessions seen by logind; ``None`` when ``loginctl``
    is not usable (then :func:`who_sessions` is the fallback)."""
    listing = _run(run, ['loginctl', 'list-sessions', '--no-legend'])
    if not listing:
        return None
    users = []
    for line in listing.splitlines():
        fields = line.split()
        if not fields:
            continue
        details = _run(run, ['loginctl', 'show-session', fields[0], '-p', 'Name', '-p', 'Seat', '-p', 'TTY',
                             '-p', 'Class', '-p', 'Remote', '-p', 'User'])
        props = dict(item.split('=', 1) for item in details.splitlines() if '=' in item)
        if props.get('Remote', 'no') == 'yes' or props.get('Class', 'user') != 'user':
            continue
        if not (props.get('Seat') or props.get('TTY')):
            continue
        try:
            if int(props.get('User', '0') or 0) <= SYSTEM_UID_MAX:
                continue
        except ValueError:
            pass
        name = props.get('Name', '')
        if name and name not in users:
            users.append(name)
    return users


def who_sessions(run=subprocess.run) -> list:
    """The user names of the local sessions of ``who``: a tty, or an X display in the comment."""
    users = []
    for line in _run(run, ['who']).splitlines():
        fields = line.split()
        if len(fields) < 2:
            continue
        name, line_name = fields[0], fields[1]
        comment = fields[-1] if fields[-1].startswith('(') else ''
        if line_name.startswith('tty') or line_name.startswith(':') or comment.startswith('(:'):
            if name not in users:
                users.append(name)
    return users


def local_sessions(run=subprocess.run) -> list:
    sessions = loginctl_sessions(run)
    return who_sessions(run) if sessions is None else sessions


#: The session classes of logind that are nobody at the machine: the greeter and the lock
#: screen of the display manager, and the session of a user's own service manager (systemd
#: 256 and later; it stays for ever with ``loginctl enable-linger``).  Every other class counts
#: for :func:`session_users`, one this code does not know included: the safe side there.
NO_USER_CLASSES = ('greeter', 'lock-screen', 'manager', 'manager-early')
#: The state of a session whose user logged out while some of its processes live on.
STATE_CLOSING = 'closing'


class _Unknown(Exception):
    """logind could not be asked, or its answer cannot be relied on."""


def _ask(run, argv) -> str | None:
    """The output of a command; ``None`` when it ends with another status than 0 (a session
    gone since it was listed), :class:`_Unknown` when it could not be run to its end.  Unlike
    :func:`_run`, an empty answer is told from no answer."""
    try:
        result = run(argv, capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError) as e:
        raise _Unknown(str(e))
    return result.stdout if result.returncode == 0 else None


def _session_users(run) -> tuple:
    listing = _ask(run, ['loginctl', 'list-sessions', '--no-legend'])
    if listing is None:
        raise _Unknown("loginctl list-sessions failed")
    uids, names = set(), set()
    for line in listing.splitlines():
        fields = line.split()
        if not fields:
            continue
        details = _ask(run, ['loginctl', 'show-session', fields[0], '-p', 'Name', '-p', 'User', '-p', 'Class',
                             '-p', 'State'])
        if details is None:
            # gone since the listing, or logind did not answer this once: the caller reads again
            raise LookupError(fields[0])
        props = dict(item.split('=', 1) for item in details.splitlines() if '=' in item)
        if props.get('Class', '') in NO_USER_CLASSES or props.get('State', '') == STATE_CLOSING:
            continue
        try:
            uids.add(int(props['User']))
        except (KeyError, ValueError):
            raise _Unknown(f"session {fields[0]} has no user")
        if props.get('Name'):
            names.add(props['Name'])
    return uids, names


def session_users(run=subprocess.run) -> tuple | None:
    """Who has a login session on the machine: ``(uids, names)``, two sets, of the sessions
    logind knows — local **or remote** (a desktop, a console, ssh), of every class but
    :data:`NO_USER_CLASSES`, and not ``closing`` (the user logged out, processes of the session
    are left).  ``None`` when it cannot be told: ``loginctl`` missing, failing or not answering
    in time, a session without user, or a session that could not be read at two readings in a
    row (once is a session that ended between the listing and its reading).  Two empty sets
    are an answer: nobody.

    What closes the local projects of a user who logged out goes by it (``locallogout.py``), so
    it never guesses: there is no ``who`` fallback (utmp knows neither every graphical session
    nor the ``closing`` state, and what it misses would read as a user gone), and an answer
    that cannot be relied on is ``None``, never "nobody"."""
    for _ in range(2):
        try:
            return _session_users(run)
        except LookupError:
            continue
        except _Unknown:
            return None
    return None


def occupancy(check: str, local_projects: int, run=subprocess.run) -> tuple:
    """``(occupied, reasons)`` for the ``occupied_check`` setting of the agent."""
    reasons = []
    if check in ('sessions', 'both'):
        reasons += [SESSION_PREFIX + user for user in local_sessions(run)]
    if check in ('projects', 'both') and local_projects > 0:
        reasons.append(f'{PROJECTS_PREFIX}{local_projects}')
    return bool(reasons), reasons
