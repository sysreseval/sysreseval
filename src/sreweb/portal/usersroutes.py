"""The Users page of the instructors and its API: the list of the users the site knows
(``users.py``), and, for one of them, what the other pages tell of them, in one place — who
they are and their groups, what they do now (their browsers, their Qt GUI, their running
projects: the rows of the Watch page), the labs they were evaluated in (the archives table),
their sessions and the time they spent (the connection log), their saved projects, the exams
they are in.  Nothing is changed from here: the page links to the pages where one acts.

**Who may ask.**  Every route starts with the instructor check on the caller's own session
(``Routes._require_instructor``: 401 without a session, 403 for a student); none is among the
routes a spectator of a presentation or a participant of a shared project is let through.

**What is never sent.**  The client addresses stay the administrators': they are taken out here,
before the answer is built, of the browsers (``addrs``), of the sessions (``addr``), of the
statistics (``addresses``) and of the record of an exam (``address``) for any other instructor.
The lines of the connection log themselves are not served here at all: the History page, the
administrators', keeps them.  What a non-administrator instructor learns here and not on the
other pages: when any user, another instructor included, was connected and for how long.

**One user is one login, as it is spelled.**  The path names it; the statements compare it byte
by byte (``accesshistory.EXACT_LOGIN``), so ``bob`` never shows ``bobby`` nor ``Bob``.

**What the connection log keeps.**  Each read of the list, and of a user (the login consulted as
``user``, and ``view`` = labs / sessions / statistics / saves), is a ``users`` line; the two
routes the page polls (``…/live``) are polls like those of the Watch page: no line.
"""
import asyncio
import logging
import time

import aiohttp_jinja2
from aiohttp import web

from . import users as U
from .accesshistory import (parse_filters, session_filters, session_of_row, session_of_visit, visit_matches,
                            HistoryError, USER_FILTER, MAX_TEXT)
from .accesslog import ACCESS_KEY
from .accessstats import statistics_window, statistics_query, compute_statistics, MAX_ROWS
from .archives import MAX_LOGIN_ROWS
from .clients import annotate_projects, local_clients, page_state, web_clients
from .groups import group_key, parse_group_key
from .pool import PoolError
from .roles import complete_owners
from .. import savestore
from ..identity import IDENTITY_KEY, ROLE_INSTRUCTOR, ROLE_STUDENT, is_valid_login

log = logging.getLogger('sreweb.portal')

#: The longest period the statistics of one user are computed over, in seconds.
MAX_STATISTICS_PERIOD = 366 * 86400.0
NO_ARCHIVES = "the evaluations are not stored in a database ([access_log.database] of web.toml)"
NO_HISTORY = "the connection log has no database ([access_log.database] of web.toml)"


def _error(status: int, message: str, **extra) -> web.Response:
    return web.json_response({'error': message, 'status': status, **extra}, status=status)


def without_addresses(rows: list, key: str) -> list:
    """*rows* without their *key* (the client addresses of a browser, of a session): what an
    instructor who is no administrator is sent."""
    for row in rows:
        row.pop(key, None)
    return rows


class UserRoutes:
    """*routes* is the ``Routes`` of the portal, for what every route shares (the identity, the
    pool, the connection log, the archives, the memberships, the exams, the shared and the saved
    projects)."""

    def __init__(self, routes):
        self.r = routes
        self.last_sessions = U.LastSessions(self._read_sessions, wall=lambda: self.r.access.clock())
        self.index = U.UserIndex(sessions=self.last_sessions.load, archives=self._read_archives)

    def register(self, router):
        router.add_get('/users', self.page)
        router.add_get('/api/users', self.api_users)
        router.add_get('/api/users/live', self.api_users_live)
        # the routes of one user are under /api/user/: no login can be taken for a word of the API
        router.add_get('/api/user/{login}', self.api_user)
        router.add_get('/api/user/{login}/live', self.api_user_live)
        router.add_get('/api/user/{login}/labs', self.api_user_labs)
        router.add_get('/api/user/{login}/sessions', self.api_user_sessions)
        router.add_get('/api/user/{login}/statistics', self.api_user_statistics)
        router.add_get('/api/user/{login}/saves', self.api_user_saves)

    # -- what the portal holds --------------------------------------------------------------------

    async def _read_sessions(self, since: float, after: int) -> tuple:
        return await self.r.access.history.sessions_by_login(since, after)

    async def _read_archives(self) -> dict:
        return await self.r.archives.reader.logins_summary()

    def _configured(self) -> dict:
        """What the site has, for the page: each missing piece hides its columns or says what to
        set."""
        memberships = self.r.memberships
        return {'directory': memberships.directory is not None, 'groups': memberships.available,
                'sessions': self.r.access.history is not None, 'archives': self.r.archives is not None,
                'saves': bool(self.r.cfg.saves.enabled), 'sharing': bool(self.r.cfg.sharing_available)}

    async def _index(self, *, refresh: bool = False) -> tuple:
        """``(sessions, archives)`` of the two aggregates of the list (``None``: not configured)."""
        configured = self._configured()
        return await self.index.read(sessions=configured['sessions'], archives=configured['archives'], refresh=refresh)

    def _errors(self) -> dict:
        configured = self._configured()
        directory = self.r.memberships.directory
        return {**self.index.errors(sessions=configured['sessions'], archives=configured['archives']),
                'directory': directory.error if directory is not None else None}

    def _browsers(self, *, states: bool = False) -> list:
        """The browsers connected to the portal (``clients.web_clients``); with *states*, each
        project page compared with what its host last told, as on the Watch page."""
        if not states:
            return web_clients(self.r.presence.sockets(), visit_of=self.r.access.visits.get)
        # the sockets are dated by the clock of the presence, the statuses by the monotonic one
        behind = self.r.presence.clock() - time.monotonic()
        return web_clients(self.r.presence.sockets(), visit_of=self.r.access.visits.get,
                           state_of=lambda host, rln, since: page_state(self.r.pool.status.get(host), rln,
                                                                        since - behind))

    def _live(self) -> dict:
        return U.live_facts(browsers=self._browsers(), local=local_clients(self.r.pool.gui_users()),
                            visits=self.r.access.visits.all(), statuses=self.r.pool.status)

    def _people(self) -> dict | None:
        snapshot = self.r.memberships.snapshot()
        return snapshot.people if snapshot is not None else None

    @staticmethod
    def _group(request):
        """The group asked: ``None`` without the parameter (every user), ``''`` for an empty one
        (the users without department), else the canonical key of a group of any kind."""
        if 'group' not in request.query:
            return None
        raw = str(request.query['group']).strip()
        return group_key(*parse_group_key(raw[:MAX_TEXT])) if raw else ''

    @staticmethod
    def _log(request, **fields):
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(fields)

    def _consulted(self, request, **fields) -> str:
        """The login a route of one user is asked for, written on its line of the connection log
        before anything is checked (a refused call tells whom it was about); ``''`` when the
        path holds no login."""
        login = request.match_info.get('login', '')
        if not is_valid_login(login):
            login = ''
        self._log(request, **({'user': login} if login else {}), **fields)
        return login

    def _user(self, request, **fields) -> tuple:
        """``(the instructor asking, the login asked)`` of a route of one user: the line of the
        log first, then the instructor check, then 404 for a path that names no login."""
        login = self._consulted(request, **fields)
        identity = self.r._require_instructor(request)
        if not login:
            raise PoolError(404, "unknown user")
        return identity, login

    # -- the page and the list --------------------------------------------------------------------

    async def page(self, request):
        """Instructors: the users the site knows, and everything about one of them."""
        identity = request.get(IDENTITY_KEY)
        if not identity:
            raise web.HTTPFound(self.r._url('/login'))
        if identity.role != ROLE_INSTRUCTOR:
            raise web.HTTPForbidden(text="instructors only")
        configured = self._configured()
        return aiohttp_jinja2.render_template('users.html', request, self.r._page_context(
            request, users_directory=configured['directory'], users_sessions=configured['sessions'],
            users_archives=configured['archives'],
            archive_files=self.r.archives is not None and self.r.archive_files is not None))

    async def api_users(self, request):
        """Instructors: the list.  ``show`` = ``seen`` (the default: the users the site has a
        trace of), ``connected`` or ``all`` (everybody the directory lists as well); ``group``
        = the key of a group of any kind (empty: the users without department); ``refresh=1``
        reads the two tables again (not more often than ``users.INDEX_REFRESH_INTERVAL``).  The
        rows of ``users.user_row`` with the ``groups`` of each user, the connected ones first
        then the last seen, at most ``users.MAX_USERS`` (``truncated``, ``total``);
        ``configured`` and ``errors`` tell what is missing or did not answer.  A ``users`` line
        with ``show``, the group asked (``group_filter``, when one is) and the ``count`` of rows."""
        show = str(request.query.get('show', '') or '').strip()[:MAX_TEXT] or U.SHOW_SEEN
        group = self._group(request)
        self._log(request, show=show, **({} if group is None else {'group_filter': group}))
        self.r._require_instructor(request)
        if show not in U.SHOW_MODES:
            return _error(400, "show: " + ', '.join(U.SHOW_MODES[:-1]) + f" or {U.SHOW_MODES[-1]} is expected")
        await self.r.memberships.refresh()
        sessions, archives = await self._index(refresh=request.query.get('refresh') == '1')
        rows = U.merge_users(self._people(), sessions, archives, self._live())
        self.r.memberships.annotate(rows, login_key='login')
        rows = U.filter_users(rows, show=show, group=group)
        now = self.r.access.clock()
        shown = U.sort_users(rows, now)[:U.MAX_USERS]
        self._log(request, count=len(shown))
        people = self._people()
        return web.json_response({'users': shown, 'total': len(rows), 'truncated': len(rows) > len(shown),
                                  'limit': U.MAX_USERS, 'show': show, 'now': now,
                                  'people': len(people) if people is not None else None,
                                  'configured': self._configured(), 'errors': self._errors()})

    async def api_users_live(self, request):
        """Instructors: what the portal's memory tells now, for the two live columns of the
        list (a poll: no line of the log): one row per login that is connected, has a session
        open or a running project, of the group asked (``group`` as for the list).  No database
        and no host is asked."""
        self.r._require_instructor(request)
        group = self._group(request)
        people = self._people() or {}
        rows = [U.user_row(login, person=people.get(login), live=facts) for login, facts in self._live().items()]
        self.r.memberships.annotate(rows, login_key='login')
        return web.json_response({'users': U.filter_users(rows, show=U.SHOW_SEEN, group=group),
                                  'now': self.r.access.clock()})

    # -- one user ---------------------------------------------------------------------------------

    async def _custom_groups(self, login: str) -> list | None:
        """The custom groups *login* is in, with who added them and when; ``None`` without the
        database of the groups, or when it does not answer."""
        store = self.r.memberships.store
        if store is None:
            return None
        try:
            return await store.memberships_of(login)
        except HistoryError as e:
            log.warning("groups database: the groups of a user could not be read: %s", e)
            return None

    def _exams(self, login: str, department: str, *, addresses: bool) -> list:
        """The exams *login* is in the audience of, or has a record in: what the Exams page
        tells of the exam and of them.  ``address`` (the last client address the exam saw them
        from) with *addresses* only."""
        exams = self.r.exams
        now = exams.clock()
        rows = []
        for exam in exams.listing():
            member = exam.members.get(login)
            included = exam.includes(login, department)
            if member is None and not included:
                continue
            row = {'id': exam.id, 'title': exam.title, 'status': exam.status(now), 'included': included,
                   'labs': [lab.to_dict() for lab in exam.labs_of(login)],
                   'duration': exam.duration / 60 if exam.duration is not None else None,
                   'start_after': exam.start_after, 'end_before': exam.end_before, 'ended_at': exam.ended_at,
                   'hosts': sorted(exam.hosts), 'phase': exam.phase(member, now), 'member': None}
            if member is not None:
                row['member'] = {'first_seen': member.first_seen, 'started_at': member.started_at,
                                 'end_at': exam.end_at(member), 'ended_at': member.ended_at,
                                 'extra_minutes': member.extra_minutes, 'local': member.local,
                                 'projects': len(member.projects) + len(member.extras)}
                if addresses:
                    row['member']['address'] = member.address
            rows.append(row)
        return rows

    def _shares(self, login: str) -> dict | None:
        """The projects of other students *login* takes part in (``joined``, each with ``since``)
        or asked to join (``requested``); ``None`` on a site without the shared projects."""
        if not self.r.cfg.sharing_available:
            return None
        found = {'joined': [], 'requested': []}
        for share in self.r.sharing.listing():
            participant = share.participants.get(login)
            if participant is not None:
                view = self.r.sharing.describe(share)
                found['joined'].append({**view, 'since': next((p['since'] for p in view['participants']
                                                               if p['login'] == login), None)})
            elif share.request_of(login) is not None:
                found['requested'].append(self.r.sharing.describe(share))
        return found

    async def api_user(self, request):
        """Instructors: who a user is.  The row of the list for that login (``users.user_row``),
        ``known`` (a source lists the login, or one of them could not be read), the role, name
        and department the directory gives when it is asked login by login, ``groups`` (every
        group of the user, by kind), ``custom`` (the custom ones with who added the user and
        when), ``priorities`` (the group priorities of the pool that name them or one of their
        groups) and ``exams``.  A ``users`` line with ``user``."""
        identity, login = self._user(request)
        await self.r.memberships.refresh()
        sessions, archives = await self._index()
        people = self._people() or {}
        live = self._live().get(login)
        row = U.user_row(login, person=people.get(login), live=live, session=(sessions or {}).get(login),
                         evaluations=(archives or {}).get(login), archives_known=archives is not None)
        errors = self._errors()
        known = bool(login in people or live is not None or login in (sessions or {}) or login in (archives or {})
                     or errors['sessions'] or errors['archives'])
        if self.r.roles is not None:
            # the directory asked for that one login (cached): it knows the instructors
            lookup = await self.r.roles.get(login)
            told = bool(lookup.fullname or lookup.group or lookup.role == ROLE_INSTRUCTOR)
            row['fullname'] = row['fullname'] or lookup.fullname
            row['group'] = row['group'] or lookup.group
            if lookup.role == ROLE_INSTRUCTOR:
                row['role'] = ROLE_INSTRUCTOR
            elif told and not row['role']:
                row['role'] = ROLE_STUDENT
            known = known or told
        keys = self.r.memberships.groups_of(login, row['group'])
        groups = [{'key': key, 'kind': kind, 'name': name} for key, (kind, name) in ((k, parse_group_key(k)) for k in keys)]
        priorities = [entry.to_dict() for entry in self.r.pool.group_priorities if entry.includes(login, keys)]
        return web.json_response({**row, 'known': known, 'groups': groups, 'custom': await self._custom_groups(login),
                                  'priorities': priorities,
                                  'exams': self._exams(login, row['group'], addresses=identity.administrator),
                                  'now': self.r.access.clock(), 'configured': self._configured(), 'errors': errors})

    async def api_user_live(self, request):
        """Instructors: what a user does now (a poll: no line of the log).  ``browsers``: their
        browsers connected to the portal, as the Clients view of the Watch page lists them
        (``addrs`` for an administrator only); ``gui``: their Qt GUI on the pool hosts;
        ``projects``: their running projects, the rows of the Watch page, asked of the hosts
        whose last status names one of theirs (``Pool.projects_of_owner``); ``open`` and
        ``since``: their open sessions; ``shares``: the projects of others they take part in;
        ``unreachable``: the hosts nobody can ask."""
        login = request.match_info.get('login', '')
        identity = self.r._require_instructor(request)
        if not is_valid_login(login):
            raise PoolError(404, "unknown user")
        browsers = [row for row in self._browsers(states=True) if row['login'] == login]
        if not identity.administrator:
            without_addresses(browsers, 'addrs')
        gui_users = self.r.pool.gui_users()
        local = [row for row in local_clients(gui_users) if row['login'] == login]
        rows = await self.r.pool.projects_of_owner(identity, login)
        if self.r.roles is not None:
            await complete_owners(rows, self.r.roles)
        annotate_projects(rows, self.r.presence.sockets(), gui_users)
        self.r.shares.annotate(rows)
        await self.r.memberships.refresh()
        self.r.memberships.annotate(rows)
        starts = [visit.first_seen for visit in self.r.access.visits.all() if visit.login == login]
        return web.json_response({'browsers': browsers, 'gui': local, 'projects': rows, 'open': len(starts),
                                  'since': min(starts) if starts else None, 'shares': self._shares(login),
                                  'unreachable': self.r.pool.unreachable_hosts(), 'now': self.r.access.clock()})

    async def api_user_labs(self, request):
        """Instructors: the labs a user was evaluated in, one entry per lab file
        (``ArchiveDatabase.labs_of_login``): how many evaluations and projects, the first
        evaluation, the last one and the best one as rows of the archives table (the page opens
        them), whether an exam; ``email``: the address their last evaluation tells.  409 without
        the archives table.  A ``users`` line with ``view=labs``."""
        _, login = self._user(request, view='labs')
        if self.r.archives is None:
            return _error(409, NO_ARCHIVES)
        try:
            found = await self.r.archives.reader.labs_of_login(login)
        except HistoryError as e:
            log.warning("archives database: a query failed: %s", e)
            return _error(503, "the database of the archives does not answer")
        return web.json_response({**found, 'limit': MAX_LOGIN_ROWS})

    @staticmethod
    def _window(request, keys: tuple) -> dict:
        """The filters of *keys* a route of one user takes from its query (``parse_filters``)."""
        return parse_filters({key: request.query[key] for key in keys if key in request.query})

    async def api_user_sessions(self, request):
        """Instructors: the sessions of a user.  ``open``: those still open, from the portal's
        memory (the first page only); ``rows``: the closed ones from the connection log, newest
        first, ``since`` / ``until`` on the closing time, ``before`` / ``limit`` for the older
        pages.  ``addr`` (the client address of each session) for an administrator only.
        Without a database the open sessions alone (``database`` false).  A ``users`` line with
        ``view=sessions``."""
        identity, login = self._user(request, view='sessions')
        try:
            filters = session_filters({**self._window(request, ('since', 'until', 'before', 'limit')), USER_FILTER: login})
        except ValueError as e:
            return _error(400, str(e))
        open_sessions = []
        if filters.get('before') is None:
            open_sessions = sorted((session_of_visit(v) for v in self.r.access.visits.all() if visit_matches(v, filters)),
                                   key=lambda s: s['start'], reverse=True)
        page = {'rows': [], 'more': False}
        history = self.r.access.history
        if history is not None:
            try:
                page = await history.query(filters)
            except HistoryError as e:
                log.warning("access database: a history query failed: %s", e)
                return _error(503, "the database of the connection log does not answer")
            page['rows'] = [session_of_row(row) for row in page['rows']]
        if not identity.administrator:
            without_addresses(open_sessions, 'addr')
            without_addresses(page['rows'], 'addr')
        return web.json_response({**page, 'open': open_sessions, 'limit': filters['limit'],
                                  'database': history is not None})

    async def api_user_statistics(self, request):
        """Instructors: the time a user spent over the period ``since`` / ``until`` (the last 24
        hours by default, ``MAX_STATISTICS_PERIOD`` at most): ``user`` = their row of the
        statistics of the History page (connected time, sessions, first and last time seen,
        projects, evaluations asked; ``addresses``, the number of client addresses, for an
        administrator only; ``None`` for nobody seen), ``labs`` = the time per lab,
        ``projects_started``.  409 without a database.  A ``users`` line with
        ``view=statistics``."""
        identity, login = self._user(request, view='statistics')
        history = self.r.access.history
        if history is None:
            return _error(409, NO_HISTORY)
        try:
            window = statistics_window({**self._window(request, ('since', 'until')), USER_FILTER: login},
                                       self.r.access.clock())
        except ValueError as e:
            return _error(400, str(e))
        if window['until'] - window['since'] > MAX_STATISTICS_PERIOD:
            return _error(400, "since: the period is too long")
        open_sessions = [session_of_visit(v) for v in self.r.access.visits.all() if visit_matches(v, window)]
        try:
            page = await history.query(statistics_query(window))
        except HistoryError as e:
            log.warning("access database: a history query failed: %s", e)
            return _error(503, "the database of the connection log does not answer")
        stats = await asyncio.to_thread(compute_statistics, page['rows'], open_sessions, window['since'], window['until'])
        user = next((row for row in stats['users'] if row['login'] == login), None)
        if user is not None and not identity.administrator:
            user.pop('addresses', None)
        labs = [{key: row[key] for key in ('lab', 'projects', 'time', 'starts', 'evaluations')} for row in stats['labs']]
        return web.json_response({'since': stats['since'], 'until': stats['until'], 'user': user, 'labs': labs,
                                  'projects_started': stats['totals']['projects_started'],
                                  'truncated': page['more'], 'limit': MAX_ROWS})

    async def api_user_saves(self, request):
        """Instructors: the saved projects of a user, as the Saved projects page lists them
        (``enabled`` false on a site without them).  A ``users`` line with ``view=saves``."""
        identity, login = self._user(request, view='saves')
        if not self.r.cfg.saves.enabled:
            return web.json_response({'enabled': False, 'saves': [], 'stale': False})
        listing = await self.r.saves.catalog.load()
        mine = [entry for entry in listing['saves'] if entry[savestore.KEY_OWNER] == login]
        return web.json_response({'enabled': True, 'saves': await self.r.saves._rows(mine, identity, ()),
                                  'stale': listing['stale']})
