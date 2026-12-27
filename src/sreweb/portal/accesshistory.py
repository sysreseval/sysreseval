"""The read side of the database of the connection log (``accessdb.py``): the queries of the
History page of the administrators (``GET /api/history``), newest first, with the filters of
the page and a cursor (``before`` = the id of the oldest row shown) for the older pages.  Pure
functions build the SQL; a query runs on a fresh connection in a worker thread (an occasional
request of an administrator: no pool, no state, no stale connection to handle).

The filters: ``login`` and ``addr`` are prefixes (``10.0.1.`` = a subnet; a prefix uses the
``(login, ts)`` / ``(addr, ts)`` indexes), ``event`` a list of names, ``host`` exact, ``rln``
and ``lab`` substrings (``lab`` is only on the ``start`` lines), ``since`` / ``until`` seconds
since the epoch, ``group`` the key of a user group of any kind (``groups.py``: ``kind:name``, a
bare name being a department), which the route resolves into ``logins``, the current members
of the group (``resolve_group``), an ``IN`` list on the ``login`` column (the same index; a
group without member matches no row).  No count of the matching rows: ``limit + 1`` rows are
asked and ``more`` says whether older ones exist (a ``COUNT(*)`` would scan the table of a
year at every page).

The Sessions view of the page (``GET /api/history/sessions``) is built on the same query: one
row per session from its ``session_close`` line (``session_filters`` keeps the login / address
prefixes, the time window and the cursor, and selects that event), turned into a session by
``session_of_row``; the sessions still open come from the portal's memory (``session_of_visit``,
``visit_matches``).

The Users page of the instructors (``usersroutes.py``) reads here too: the sessions of one user
by the internal filter ``user`` (``USER_FILTER``: that login exactly, which no query string can
set), and the last session of every login in one statement (``sessions_by_login``: the whole
table once, then its new rows)."""
import asyncio
import json
import math
from datetime import datetime

from .accessdb import SELECT, HistoryError, epoch, utc_datetime   # noqa: F401  (HistoryError: re-exported)
from .groups import group_key, parse_group_key
from ..config import AccessDatabaseConfig
from ..identity import is_valid_login

FILTER_KEYS = ('login', 'addr', 'event', 'host', 'rln', 'lab', 'group', 'since', 'until', 'before', 'limit')
TEXT_FILTERS = ('login', 'addr', 'host', 'rln', 'lab')
#: The filter of the routes of one user (the Users page): the rows of exactly that login.  No
#: query string gives it (``parse_filters`` does not read it): the route sets it.
USER_FILTER = 'user'
#: The filters of the Sessions view (``since`` / ``until`` bound the time the session was closed).
SESSION_FILTER_KEYS = ('login', 'addr', 'group', 'logins', USER_FILTER, 'since', 'until', 'before', 'limit')
#: The keys of a filters dict not logged as ``<key>_filter`` on the ``history`` line: the page
#: size, and the logins resolved from the group (``group_filter`` names it).
UNLOGGED_FILTERS = ('limit', 'logins')
SESSION_CLOSE_EVENT = 'session_close'
#: The rows of exactly one login, on a column whose collation takes ``Bob`` and ``bob`` for one
#: text: the first comparison finds the rows by the index of the column, the second keeps those
#: spelled as asked (a binary string compared with a text is compared byte by byte).
EXACT_TEXT = "{column} = %s AND CAST({column} AS BINARY) = %s"
EXACT_LOGIN = EXACT_TEXT
#: The last session each login closed since a time, among the rows after an id: the newest
#: ``session_close`` row of each login (the logins grouped as they are spelled) and the columns
#: of that row.  Only the closing lines of the sessions are read: the ``login`` column of a
#: ``login_failed`` line holds what somebody typed in the login field.  No index gives the
#: sessions per login: asked from the id 0 the statement reads the whole table (0.5 s for 1.2
#: million rows on MariaDB 11.8), so the Users page asks it once and then for the rows written
#: since (the primary key: a few rows).
SESSIONS_BY_LOGIN = ("SELECT t.id, t.login, t.ts, t.details FROM "
                     "(SELECT MAX(id) AS id FROM `{table}` WHERE event = %s AND ts >= %s AND id > %s "
                     "GROUP BY CAST(login AS BINARY)) s STRAIGHT_JOIN `{table}` t ON t.id = s.id")
#: The format of the ``since`` of a ``session_close`` line (``accesslog.iso_time``: the local
#: time of the portal with its UTC offset, ``2026-10-26T09:11:50+0100``).
TIME_FORMAT = '%Y-%m-%dT%H:%M:%S%z'
DEFAULT_LIMIT = 100
MAX_LIMIT = 1000
MAX_TEXT = 255
LIKE_ESCAPE = '!'      # the ESCAPE of the LIKE patterns: independent of the backslash handling of sql_mode


def escape_like(text: str, esc: str = LIKE_ESCAPE) -> str:
    """*text* as a literal inside a ``LIKE`` pattern (``%``, ``_`` and the escape itself)."""
    return text.replace(esc, esc + esc).replace('%', esc + '%').replace('_', esc + '_')


def _values(query, key: str) -> list:
    getall = getattr(query, 'getall', None)
    if getall is not None:
        return list(getall(key, []))
    value = query.get(key)
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


#: The last second a time filter may name (9999-12-31T23:59:59Z, what a datetime holds).
MAX_EPOCH = 253402300799.0


def parse_epoch(key: str, text: str) -> float:
    """A time filter (*key*: ``since`` / ``until``) as seconds since the epoch: a finite number
    from 0 to ``MAX_EPOCH``, else ``ValueError`` naming the parameter (a 400).  ``float()``
    alone takes ``nan``, ``inf`` and huge values, which ``utc_datetime()`` could not turn into
    a datetime: an exception in the worker thread, a 500."""
    try:
        value = float(text)
    except ValueError:
        raise ValueError(f"{key}: seconds since the epoch are expected") from None
    if not math.isfinite(value) or not 0 <= value <= MAX_EPOCH:
        raise ValueError(f"{key}: seconds since the epoch are expected")
    return value


def parse_filters(query) -> dict:
    """The filters of a request from its query string (aiohttp's ``MultiDictProxy``, or a plain
    dict), typed: the text filters stripped (an empty one dropped), ``event`` as a list (the
    parameter repeated or comma-separated), ``group`` as a canonical group key (``kind:name``,
    a bare name being a department), ``since`` / ``until`` as floats, ``before`` as an int,
    ``limit`` 1..``MAX_LIMIT`` (``DEFAULT_LIMIT`` without).  ``ValueError`` names the bad
    parameter (a 400)."""
    filters = {}
    for key in TEXT_FILTERS:
        value = str(query.get(key, '') or '').strip()
        if value:
            filters[key] = value[:MAX_TEXT]
    group = str(query.get('group', '') or '').strip()
    if group:
        filters['group'] = group_key(*parse_group_key(group[:MAX_TEXT]))
    events = []
    for value in _values(query, 'event'):
        for name in str(value).split(','):
            name = name.strip()
            if name and name not in events:
                events.append(name)
    if events:
        filters['event'] = events
    for key in ('since', 'until'):
        value = str(query.get(key, '') or '').strip()
        if value:
            filters[key] = parse_epoch(key, value)
    before = str(query.get('before', '') or '').strip()
    if before:
        if not before.isdigit():
            raise ValueError("before: the id of a row is expected")
        filters['before'] = int(before)
    limit = str(query.get('limit', '') or '').strip()
    if limit:
        if not limit.isdigit() or int(limit) < 1:
            raise ValueError("limit: a positive number of rows is expected")
        filters['limit'] = min(int(limit), MAX_LIMIT)
    else:
        filters['limit'] = DEFAULT_LIMIT
    return filters


def resolve_group(filters: dict, memberships) -> dict:
    """*filters* with ``logins`` = the current members of the group ``filters['group']`` names,
    sorted, from a ``groups.Memberships`` whose caches are fresh (the route refreshed them);
    nothing added without a group filter.  An unknown group, or one nobody belongs to, gives
    ``[]``: no row."""
    key = filters.get('group')
    if key:
        filters['logins'] = sorted(memberships.members_of([key]))
    return filters


def build_where(filters: dict) -> tuple:
    """``(fragments, params)`` of the ``WHERE`` clause of *filters* (joined with ``AND``)."""
    parts, params = [], []
    like = f"LIKE %s ESCAPE '{LIKE_ESCAPE}'"
    if filters.get('login'):
        parts.append(f"login {like}")
        params.append(escape_like(filters['login']) + '%')
    if filters.get(USER_FILTER):
        parts.append(EXACT_LOGIN.format(column='login'))
        params.extend([str(filters[USER_FILTER])] * 2)
    if filters.get('logins') is not None:
        logins = [str(login) for login in filters['logins']]
        if logins:
            parts.append("login IN (" + ', '.join(['%s'] * len(logins)) + ")")
            params.extend(logins)
        else:
            parts.append("1 = 0")           # a group without member: no row
    if filters.get('addr'):
        parts.append(f"addr {like}")
        params.append(escape_like(filters['addr']) + '%')
    if filters.get('event'):
        events = list(filters['event'])
        parts.append("event IN (" + ', '.join(['%s'] * len(events)) + ")")
        params.extend(events)
    if filters.get('host'):
        parts.append("host = %s")
        params.append(filters['host'])
    for key in ('rln', 'lab'):
        if filters.get(key):
            parts.append(f"{key} {like}")
            params.append('%' + escape_like(filters[key]) + '%')
    if filters.get('since') is not None:
        parts.append("ts >= %s")
        params.append(utc_datetime(float(filters['since'])))
    if filters.get('until') is not None:
        parts.append("ts < %s")
        params.append(utc_datetime(float(filters['until'])))
    if filters.get('before') is not None:
        parts.append("id < %s")
        params.append(int(filters['before']))
    return parts, params


def build_select(table: str, filters: dict) -> tuple:
    """``(sql, params)`` of a page: the rows of *filters*, newest first, ``limit + 1`` of them
    (the extra one tells there are older rows)."""
    parts, params = build_where(filters)
    sql = SELECT.format(table=table)
    if parts:
        sql += " WHERE " + " AND ".join(parts)
    sql += " ORDER BY id DESC LIMIT %s"
    params.append(int(filters.get('limit', DEFAULT_LIMIT)) + 1)
    return sql, params


def session_filters(filters: dict) -> dict:
    """The filters of the Sessions view from a ``parse_filters()`` result: the login / address
    prefixes, the group (and its logins when resolved already), the time window (on the time
    the sessions were closed), the cursor and the limit; the rows asked are the
    ``session_close`` lines.  The event, host, project and lab filters of the events view are
    left out."""
    kept = {key: filters[key] for key in SESSION_FILTER_KEYS if key in filters}
    kept['event'] = [SESSION_CLOSE_EVENT]
    return kept


def parse_time(text) -> float | None:
    """Seconds since the epoch of the ``since`` of a line (``TIME_FORMAT``); ``None`` when
    missing or malformed (the browser's ``Date.parse`` does not take the ``+0100`` offset, so the
    server does it)."""
    if not text:
        return None
    try:
        return datetime.strptime(str(text), TIME_FORMAT).timestamp()
    except ValueError:
        return None


def _int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def session_of_row(row: dict) -> dict:
    """The session of a ``session_close`` row (a ``row_to_dict`` result): ``start`` / ``end`` in
    seconds since the epoch (the start from the ``since`` of the line, else the row's time minus
    the duration; the end is the last request of the session, ``duration`` after the start),
    ``closed`` the time of the line itself (``session_timeout`` after the end for an idle
    session), the request count, the projects (running lab names), ``reason`` (``logout``,
    ``idle``, ``shutdown``), and the name, role and student group of the user (``''`` on the
    lines written before they were logged there)."""
    details = row.get('details') or {}
    duration = row.get('duration')
    duration = float(duration) if duration is not None else 0.0
    ts = row.get('ts')
    start = parse_time(details.get('since'))
    if start is None and ts is not None:
        start = float(ts) - duration
    projects = details.get('projects')
    if isinstance(projects, str):
        projects = [projects] if projects else []
    elif not isinstance(projects, list):
        projects = []
    reason = details.get('reason')
    return {'id': row.get('id'), 'login': row.get('login') or '', 'name': str(details.get('name') or ''),
            'role': str(details.get('role') or ''), 'group': str(details.get('group') or ''),
            'addr': row.get('addr') or '', 'start': start, 'end': start + duration if start is not None else None, 'closed': ts,
            'duration': duration, 'requests': _int(details.get('requests')), 'projects': [str(p) for p in projects],
            'reason': str(reason) if reason else None}


def session_of_visit(visit) -> dict:
    """The same keys for a session still open (an ``accesslog.Visit``): no id, no closing time
    nor reason, the end is the last request, plus ``sockets``, the WebSockets open (a project
    page, a terminal, a desktop)."""
    return {'id': None, 'login': visit.login, 'name': visit.name, 'role': visit.role, 'group': visit.group,
            'addr': visit.addr, 'start': visit.first_seen, 'end': visit.last_seen, 'closed': None, 'duration': visit.duration,
            'requests': visit.requests, 'projects': list(visit.projects), 'reason': None, 'sockets': visit.sockets}


def visit_matches(visit, filters: dict) -> bool:
    """Whether an open session passes the login / address prefixes of *filters*, is the one of
    its ``user`` (that login exactly), belongs to one of its ``logins`` (the members of the group
    asked, when resolved) and overlaps its time window (active after ``since``, started before
    ``until``)."""
    if filters.get('login') and not visit.login.startswith(filters['login']):
        return False
    if filters.get(USER_FILTER) and visit.login != filters[USER_FILTER]:
        return False
    logins = filters.get('logins')
    if logins is not None and visit.login not in logins:
        return False
    if filters.get('addr') and not visit.addr.startswith(filters['addr']):
        return False
    if filters.get('since') is not None and visit.last_seen < float(filters['since']):
        return False
    if filters.get('until') is not None and visit.first_seen >= float(filters['until']):
        return False
    return True


def row_to_dict(names: list, row: tuple) -> dict:
    """A JSON-able row: ``ts`` as seconds since the epoch, ``details`` as a dict (``{}`` when
    unreadable), ``duration`` a float or ``None``."""
    data = dict(zip(names, row))
    ts = data.get('ts')
    if isinstance(ts, datetime):
        data['ts'] = epoch(ts)
    details = data.get('details')
    if isinstance(details, (bytes, bytearray)):
        details = details.decode('utf-8', 'replace')
    try:
        parsed = json.loads(details) if details else {}
    except ValueError:
        parsed = {}
    data['details'] = parsed if isinstance(parsed, dict) else {}
    if data.get('duration') is not None:
        data['duration'] = float(data['duration'])
    return data


def fetch(connect, sql: str, params=()) -> tuple[list, list]:
    """``(column names, rows)`` of one statement run on a fresh connection of *connect* (the
    ``connector()`` of ``accessdb.py``, or a fake), closed afterwards; ``HistoryError`` when the
    server cannot be used.  Meant for a worker thread (the readers of the History and Archives
    pages)."""
    try:
        conn = connect()
    except Exception as e:
        raise HistoryError(str(e) or type(e).__name__) from e
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            names = [d[0] for d in cur.description or ()]
            rows = cur.fetchall()
    except Exception as e:
        raise HistoryError(str(e) or type(e).__name__) from e
    finally:
        try:
            conn.close()
        except Exception:
            pass
    return names, list(rows or ())


class AccessDatabase:
    """The queries of the History page, each on a fresh connection of *connect* (the
    ``connector()`` of ``accessdb.py``, or a fake) in a worker thread."""

    def __init__(self, cfg: AccessDatabaseConfig, *, connect):
        self.cfg = cfg
        self.connect = connect
        self.table = cfg.table

    def query_sync(self, filters: dict) -> dict:
        """``{'rows': [...], 'more': bool}`` of *filters* (``parse_filters``); ``HistoryError``
        when the server cannot be used."""
        sql, params = build_select(self.table, filters)
        limit = int(filters.get('limit', DEFAULT_LIMIT))
        names, rows = fetch(self.connect, sql, params)
        rows = [row_to_dict(names, row) for row in rows]
        return {'rows': rows[:limit], 'more': len(rows) > limit}

    async def query(self, filters: dict) -> dict:
        return await asyncio.to_thread(self.query_sync, filters)

    def sessions_by_login_sync(self, since: float, after: int = 0) -> tuple:
        """``(found, top)``: ``{login: {'last', 'name', 'role', 'group'}}`` of the sessions
        closed since *since* (seconds since the epoch) among the rows whose id is above *after*:
        when the last one of each login was closed, and the name, role and student group it
        told (``SESSIONS_BY_LOGIN``; the Users page); *top* is the greatest id read (*after*
        when there is no row): the next call asks from it.  A row whose login is no login is
        left out."""
        names, rows = fetch(self.connect, SESSIONS_BY_LOGIN.format(table=self.table),
                            [SESSION_CLOSE_EVENT, utc_datetime(float(since)), int(after)])
        found, top = {}, int(after)
        for row in rows:
            data = row_to_dict(names, row)
            top = max(top, _int(data.get('id')))
            login = data.get('login')
            if not isinstance(login, str) or not is_valid_login(login):
                continue
            session = session_of_row(data)
            found[login] = {'last': data.get('ts'), 'name': session['name'], 'role': session['role'],
                            'group': session['group']}
        return found, top

    async def sessions_by_login(self, since: float, after: int = 0) -> tuple:
        return await asyncio.to_thread(self.sessions_by_login_sync, since, after)
