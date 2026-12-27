"""The Users page of the instructors (``usersroutes.py``): who the site knows, one row per login.

A user is a login the site has a trace of.  Four sources, each of which may be missing:

- the **directory** (``groups.DirectorySnapshot.people``, the read the Groups page already
  keeps): the login, the full name and the department of everybody the site could see;
- the **portal's memory** (:func:`live_facts`): the browsers connected now (the presence
  sockets, ``clients.web_clients``), the Qt GUI of the pool hosts (``clients.local_clients``),
  the sessions still open (``accesslog.Visits``) and the running projects, counted from the
  names the last status of each host listed (the owner is the end of a running lab name): no
  host is asked;
- the **connection log** (``accesshistory.AccessDatabase.sessions_by_login``): the last session
  each login closed over ``SESSIONS_PERIOD``, read from the ``session_close`` lines alone.  A
  ``login_failed`` line carries what somebody typed in the login field, which may be anything,
  a password included: such a text never becomes a user.  No index of the table gives the
  sessions per login, so the table is read whole once (:class:`LastSessions`) and then by the
  rows written since;
- the **archives table** (``archives.ArchiveDatabase.logins_summary``): the labs each login was
  evaluated in and their last evaluation.

The two database reads are aggregates over a whole table: :class:`UserIndex` keeps each
``INDEX_TTL`` seconds, the requests arriving meanwhile sharing one read; when the database does
not answer, the answer of before stays and the error is told.

Pure functions but the cache: the routes hand them what the portal holds.
"""
import asyncio
import logging
import time
from typing import Awaitable, Callable

from ..identity import ROLE_INSTRUCTOR, ROLE_STUDENT, is_valid_login, running_lab_name_owner

log = logging.getLogger('sreweb.portal')

#: What the list shows: the users the site has a trace of (connected, with a running project, a
#: session or an evaluation), those connected now, or everybody the directory lists as well.
SHOW_SEEN, SHOW_CONNECTED, SHOW_ALL = 'seen', 'connected', 'all'
SHOW_MODES = (SHOW_SEEN, SHOW_CONNECTED, SHOW_ALL)
#: The rows of one answer at most (``truncated`` beyond: the page says to choose a group).
MAX_USERS = 5000
#: How far back the sessions of the connection log are read for the list.
SESSIONS_PERIOD = 365 * 86400.0
#: How long an aggregate of a database is kept, how long a failed read is not tried again, and
#: the least time between two reads forced by the Refresh button.
INDEX_TTL = 120.0
INDEX_NEGATIVE_TTL = 30.0
INDEX_REFRESH_INTERVAL = 10.0
ROLES = (ROLE_STUDENT, ROLE_INSTRUCTOR)


def clean_role(value) -> str:
    """A role as the pages tell it: ``student``, ``instructor`` or ``''`` (not known)."""
    return value if value in ROLES else ''


def _first(*values) -> str:
    """The first of *values* that is a non-empty text."""
    for value in values:
        if isinstance(value, str) and value:
            return value
    return ''


def live_facts(*, browsers=(), local=(), visits=(), statuses=None) -> dict:
    """What the portal's memory tells of each login now: ``{login: {web, gui, projects, open,
    since, fullname, group, role}}``.  *browsers*: the rows of ``clients.web_clients`` (``web``
    = how many browsers of the login show a page); *local*: the rows of ``clients.local_clients``
    (``gui`` = the pool hosts their Qt GUI runs on); *visits*: the open sessions
    (``accesslog.Visit``: ``open`` = how many, ``since`` = the start of the oldest); *statuses*:
    ``{host name: pool.HostStatus}`` (``projects`` = the running lab names of the reachable hosts
    that end with the login; a host whose agent sends no list counts for nothing).  The name, the
    department and the role are those of the open sessions, then of the browsers (the newest
    identity wins), then the name of the account of a Qt GUI."""
    facts: dict = {}

    def of(login) -> dict | None:
        if not isinstance(login, str) or not is_valid_login(login):
            return None
        entry = facts.get(login)
        if entry is None:
            entry = facts[login] = {'web': 0, 'gui': [], 'projects': 0, 'open': 0, 'since': None,
                                    'fullname': '', 'group': '', 'role': ''}
        return entry

    def identity(entry: dict, fullname, group, role):
        entry['fullname'] = _first(fullname, entry['fullname'])
        entry['group'] = _first(group, entry['group'])
        entry['role'] = clean_role(role) or entry['role']

    for visit in visits:
        entry = of(visit.login)
        if entry is None:
            continue
        entry['open'] += 1
        entry['since'] = visit.first_seen if entry['since'] is None else min(entry['since'], visit.first_seen)
        identity(entry, visit.name, visit.group, visit.role)
    for row in browsers:
        entry = of(row.get('login'))
        if entry is None:
            continue
        entry['web'] += 1
        identity(entry, row.get('fullname'), row.get('group'), row.get('role'))
    for row in local:
        entry = of(row.get('login'))
        if entry is None:
            continue
        if row.get('host') and row['host'] not in entry['gui']:
            entry['gui'].append(row['host'])
        entry['fullname'] = _first(entry['fullname'], row.get('fullname'))
    for status in (statuses or {}).values():
        if not getattr(status, 'reachable', False):
            continue
        for rln in getattr(status, 'project_names', None) or ():
            entry = of(running_lab_name_owner(rln))
            if entry is not None:
                entry['projects'] += 1
    for entry in facts.values():
        entry['gui'].sort()
    return facts


def user_row(login: str, *, person=None, live: dict | None = None, session: dict | None = None,
             evaluations: dict | None = None, archives_known: bool = False) -> dict:
    """The row of *login* in the list.  *person*: its ``groups.Person`` of the directory;
    *live*: its entry of :func:`live_facts`; *session*: its entry of the connection log
    (``{last, name, group, role}``); *evaluations*: its entry of the archives table
    (``{labs, last, fullname, group}``).  The name and the department are the directory's, else
    those of the portal's memory, of the last session, of the last evaluation; the role is what
    the site last saw (a connected identity or an open session, else the last closed session),
    ``''`` for a login it never saw.  ``labs`` is ``None`` when the archives table is not read
    at all (*archives_known*: the page then hides the column)."""
    live, session, evaluations = live or {}, session or {}, evaluations or {}
    return {
        'login': login,
        'fullname': _first(getattr(person, 'fullname', ''), live.get('fullname'), session.get('name'),
                           evaluations.get('fullname')),
        'group': _first(getattr(person, 'group', ''), live.get('group'), session.get('group'),
                        evaluations.get('group')),
        'role': clean_role(live.get('role')) or clean_role(session.get('role')),
        'directory': person is not None,
        'web': int(live.get('web') or 0), 'gui': list(live.get('gui') or ()),
        'projects': int(live.get('projects') or 0),
        'open': bool(live.get('open')), 'since': live.get('since'),
        'last_session': session.get('last'),
        'labs': int(evaluations.get('labs') or 0) if archives_known else None,
        'last_eval': evaluations.get('last'),
    }


def merge_users(directory: dict | None, sessions: dict | None, archives: dict | None, live: dict) -> list:
    """One :func:`user_row` per login of the four sources (*directory*: ``{login: Person}``;
    *sessions* / *archives*: the aggregates of the two tables, ``None`` when the table is not
    read; *live*: :func:`live_facts`), in no order.  A key that is no valid login is skipped:
    the tables hold what was written there."""
    directory = directory or {}
    logins = set(directory) | set(live) | set(sessions or ()) | set(archives or ())
    return [user_row(login, person=directory.get(login), live=live.get(login),
                     session=(sessions or {}).get(login), evaluations=(archives or {}).get(login),
                     archives_known=archives is not None)
            for login in logins if isinstance(login, str) and is_valid_login(login)]


def is_connected(row: dict) -> bool:
    """A browser of theirs shows a page of the site, or their Qt GUI runs on a pool host."""
    return bool(row.get('web') or row.get('gui'))


def is_seen(row: dict) -> bool:
    """The site has a trace of the user: connected, a session open, a running project, a
    session in the connection log or an evaluation in the archives."""
    return bool(is_connected(row) or row.get('open') or row.get('projects')
                or row.get('last_session') is not None or row.get('last_eval') is not None)


def last_seen(row: dict, now: float) -> float:
    """When the user was last seen, for the order of the list: *now* for a user who is there,
    else the latest of their last session and their last evaluation (0 for neither)."""
    if is_connected(row) or row.get('open'):
        return float(now)
    return max(float(row.get('last_session') or 0), float(row.get('last_eval') or 0))


def filter_users(rows: list, *, show: str = SHOW_SEEN, group=None) -> list:
    """The rows of *show* (``SHOW_MODES``) that belong to *group*: ``None`` = whatever their
    groups, ``''`` = the users without department, else the canonical key of a group, looked up
    in the ``groups`` of each row (``groups.Memberships.annotate``)."""
    kept = []
    for row in rows:
        if show == SHOW_CONNECTED and not is_connected(row):
            continue
        if show == SHOW_SEEN and not is_seen(row):
            continue
        if group == '' and row.get('group'):
            continue
        if group and group not in (row.get('groups') or ()):
            continue
        kept.append(row)
    return kept


def sort_users(rows: list, now: float) -> list:
    """The order the server gives the list in, which is also what a cut keeps: the connected
    users first, then the last seen first, then by login."""
    return sorted(rows, key=lambda row: (not is_connected(row), -last_seen(row, now), row['login']))


class Cached:
    """The answer of *load* (a coroutine function) kept *ttl* seconds; the requests arriving
    during a read share it.  When *load* raises, the answer of before stays (``None`` before the
    first one), ``error`` holds the message and the read is tried again after *negative_ttl*
    seconds.  ``get(refresh=True)`` reads again whatever the age, unless a read ended since the
    request arrived or less than *refresh_interval* seconds ago (the Refresh button of the page
    cannot run an aggregate at every click).  *clock* is monotonic."""

    def __init__(self, load: Callable[[], Awaitable], *, ttl: float = INDEX_TTL,
                 negative_ttl: float = INDEX_NEGATIVE_TTL, refresh_interval: float = INDEX_REFRESH_INTERVAL,
                 clock: Callable[[], float] = time.monotonic, label: str = ''):
        self.load = load
        self.ttl = ttl
        self.negative_ttl = negative_ttl
        self.refresh_interval = max(0.0, float(refresh_interval))
        self.clock = clock
        self.label = label
        self.value = None
        self.error: str | None = None
        self.loads = 0
        self._expires: float | None = None
        self._last_read: float | None = None
        self._lock = asyncio.Lock()
        self._warned: set = set()

    def fresh(self) -> bool:
        return self._expires is not None and self._expires > self.clock()

    def _read_recently(self, arrived: float) -> bool:
        return self._last_read is not None and (self._last_read > arrived
                                                or self.clock() - self._last_read < self.refresh_interval)

    async def get(self, *, refresh: bool = False):
        if not refresh and self.fresh():
            return self.value
        arrived = self.clock()
        async with self._lock:
            if not refresh and self.fresh():
                return self.value
            if refresh and self._read_recently(arrived):
                return self.value
            self.loads += 1
            try:
                self.value = await self.load()
            except Exception as e:
                message = str(e) or type(e).__name__
                self.error = message
                self._expires = self.clock() + self.negative_ttl
                if message not in self._warned:
                    self._warned.add(message)
                    log.warning("users: %s could not be read (tried again in %gs): %s", self.label or 'an index',
                                self.negative_ttl, message)
            else:
                self.error = None
                self._warned.clear()
                self._expires = self.clock() + self.ttl
            self._last_read = self.clock()
            return self.value


class LastSessions:
    """The last session of each login, as the connection log tells it: *read* (a coroutine
    function ``(since, after) -> (found, top)``, ``AccessDatabase.sessions_by_login``) is asked
    for the whole table the first time, then for the rows written since the greatest id it
    read; what it finds replaces what was known of those logins.  A session older than *period*
    seconds at the first read is not listed; one that gets older afterwards stays (it is still
    the last one), until the portal starts again.  A failed read changes nothing: the next one
    asks the same rows.  *wall* is ``time.time``."""

    def __init__(self, read: Callable, *, period: float = SESSIONS_PERIOD, wall: Callable[[], float] = time.time):
        self.read = read
        self.period = period
        self.wall = wall
        self.found: dict = {}
        self.top = 0
        self.loaded = False

    async def load(self) -> dict:
        found, top = await self.read(self.wall() - self.period, self.top if self.loaded else 0)
        self.found = {**self.found, **found} if self.loaded else dict(found)
        self.top = max(self.top, int(top)) if self.loaded else int(top)
        self.loaded = True
        return self.found


class UserIndex:
    """The two aggregates of the list, each in its :class:`Cached`: *sessions* and *archives*
    are coroutine functions giving ``{login: {...}}``.  A site may have neither table: each read
    says which ones it has now."""

    def __init__(self, *, sessions: Callable[[], Awaitable], archives: Callable[[], Awaitable],
                 clock: Callable[[], float] = time.monotonic, ttl: float = INDEX_TTL):
        self.sessions = Cached(sessions, ttl=ttl, clock=clock, label='the sessions of the connection log')
        self.archives = Cached(archives, ttl=ttl, clock=clock, label='the evaluations of the archives')

    async def read(self, *, sessions: bool = True, archives: bool = True, refresh: bool = False) -> tuple:
        """``(sessions, archives)``: each the kept aggregate, ``{}`` when its table never
        answered, ``None`` when the site does not have it (*sessions*, *archives* false).  The
        two are read at once."""
        async def one(cached: Cached, configured: bool):
            if not configured:
                return None
            value = await cached.get(refresh=refresh)
            return value if value is not None else {}
        return tuple(await asyncio.gather(one(self.sessions, sessions), one(self.archives, archives)))

    def errors(self, *, sessions: bool = True, archives: bool = True) -> dict:
        """What could not be read last time: ``{'sessions': message | None, 'archives': ...}``."""
        return {'sessions': self.sessions.error if sessions else None,
                'archives': self.archives.error if archives else None}
