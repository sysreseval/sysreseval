"""The aiohttp application of the portal: middlewares (session, connection log, CSRF, the sockets
of one user, errors, security headers), Jinja2 templates, static files, the pool refresh task."""
import asyncio
import contextlib
import logging
import ssl
import urllib.parse
from dataclasses import replace
from pathlib import Path

import aiohttp
import aiohttp_jinja2
import jinja2
from aiohttp import web

from . import session as S
from .accessdb import connector
from .accesslog import AccessLog, ACCESS_KEY, WS_KEY, event_for
from .basepath import route_pattern, strip_base
from .defaults import costs_file_beside
from .archives import ArchiveStore
from .archivefiles import ArchiveFileStore
from .auth_ldap import LdapRoleResolver
from .auth_proxy import identity_from_headers
from .groups import DirectoryCache, DirectoryListing, GroupStore, Memberships
from .exams import Exams
from .examstore import ExamStore
from .examprojects import ExamProjects
from .examhosts import ExamHosts
from .roles import RoleCache
from .manager import PoolManager
from .pool import Pool, PoolError
from .presentation import Presence, Presentations
from .focus import Focuses
from .sharing import Sharing, state_file_beside as sharing_file_beside
from .hintstore import HintStore, state_dir_beside as hints_dir_beside
from .hinttransfer import HintTransfer
from .hostanswers import agent_session
from .bbb import BbbClient
from .webconf import Webconfs
from .relay import Relay
from .routes import Routes, json_error
from .socketlimits import SocketLimits, TOO_MANY_TEXT, WS_TOO_MANY
from ..identity import IDENTITY_KEY, IdentityError, ROLE_INSTRUCTOR, ROLE_STUDENT, request_key
from ..config import WebConfig, AUTH_PROXY, client_allowed

log = logging.getLogger('sreweb.portal')
AGENT_CONNECTION_LIMIT = 0        # 0 = unlimited: a relayed WebSocket holds a connection while the page is open

#: The socket routes whose page shows why a socket closed and waits for its Reconnect button: a
#: socket refused for the limit of its user is accepted and closed with a code there; the other
#: sockets, which their page opens again by itself, are refused before the upgrade.
SHOWN_SOCKETS = frozenset({'terminal', 'display'})

PORTAL_KEY = web.AppKey('portal', object)
#: Set on the request when the headers of an answer to it are about to leave (``_security_headers``,
#: run for every answer): the answer that has begun.  Nothing else is answered to that request
#: from then on (``Portal._cut``).
BEGUN_KEY = request_key('begun')
#: Proxy mode: how many distinct peers / bad logins are warned about once (then every time).
PROXY_WARNINGS_MAX = 100


class Portal:
    def __init__(self, cfg: WebConfig, *, web_dir: str, localedirs, role_resolver=None, db_connect=None,
                 directory_listing=None):
        """*role_resolver*: an object with ``resolve(login) -> DirectoryLookup`` (the
        ``LdapRoleResolver`` of ``[auth.ldap]`` by default; the tests inject a fake), used when
        ``cfg.directory_lookups`` (proxy mode with ``ldap_roles`` / ``ldap_groups``, LDAP mode with
        ``attr_group``: the groups of the Watch rows).  *db_connect*: the ``(connect, transient)``
        pair of the connection log's database (``accessdb.connector`` by default; the tests
        inject a fake connection).  *directory_listing*: an object with ``load(now) ->
        DirectorySnapshot`` (``groups.DirectoryListing`` of ``[auth.ldap]`` by default; a fake in
        the tests), used when ``cfg.group_directory``: the people and groups of the Groups page."""
        self.cfg = cfg
        self.web_dir = Path(web_dir)
        self.localedirs = list(localedirs)
        self.session: aiohttp.ClientSession | None = None
        self.pool: Pool | None = None
        self.manager: PoolManager | None = None
        self.relay: Relay | None = None
        self.routes: Routes | None = None
        self.presence: Presence | None = None
        self.presentations: Presentations | None = None
        self.focuses: Focuses | None = None
        self.bbb: BbbClient | None = None               # the BigBlueButton server of [bbb] (None: no web conferences)
        self.webconfs: Webconfs | None = None
        self._proxy_warned: set = set()
        # the (connect, transient) pair of the database, shared by the connection log and the
        # archives of the evaluations (a ConfigError without the driver, like a bad log file)
        connect = db_connect
        if connect is None and cfg.access_log.database.enabled:
            connect = connector(cfg.access_log.database)
        self.access = AccessLog(cfg.access_log, cfg.trusted_proxies, connect=connect, base_path=cfg.base_path)
        # the WebSockets each user keeps open, held to [limits] max_sockets_per_* (socket_middleware)
        self.sockets = SocketLimits(per_user=cfg.limits.max_sockets_per_user,
                                    per_instructor=cfg.limits.max_sockets_per_instructor,
                                    per_address=cfg.limits.max_sockets_per_address)
        self.archives: ArchiveStore | None = None       # the evaluation archives ([archives], same database)
        if connect is not None and cfg.access_log.database.enabled:
            self.archives = ArchiveStore(cfg.access_log.database, cfg.archives, connect=connect[0], transient=connect[1])
        # the archive files themselves ([archives] directory), for the rows of that table: a
        # ConfigError without the two libraries that read them, like the database driver
        self.archive_files: ArchiveFileStore | None = None
        if cfg.archives.directory and self.archives is not None:
            self.archive_files = ArchiveFileStore(cfg.archives.directory)
        self._administrators = set(cfg.auth.administrators)    # [auth] administrators: logins (instructors only)
        self.roles: RoleCache | None = None
        if cfg.directory_lookups:
            self.roles = RoleCache(role_resolver or LdapRoleResolver(cfg.auth.ldap), ttl=cfg.auth.proxy.ldap_roles_ttl)
        # the user groups of the Groups page: the custom groups in the database, the departments
        # and groups of the directory when [auth.ldap] can be listed
        self.groups: GroupStore | None = None
        if connect is not None and cfg.access_log.database.enabled:
            self.groups = GroupStore(cfg.access_log.database, cfg.groups, connect=connect[0])
        self.directory: DirectoryCache | None = None
        if cfg.group_directory:
            self.directory = DirectoryCache(directory_listing or DirectoryListing(cfg.auth.ldap),
                                            ttl=cfg.groups.directory_ttl, refresh_interval=cfg.groups.refresh_interval)
        self.memberships = Memberships(directory=self.directory, store=self.groups)
        # the exams of the web front-end: in the same database (none = they cannot be created)
        self.exam_store: ExamStore | None = None
        if connect is not None and cfg.access_log.database.enabled:
            self.exam_store = ExamStore(cfg.access_log.database, cfg.exams, connect=connect[0])
        self.exams: Exams | None = None
        self.exam_projects: ExamProjects | None = None
        self.exam_hosts: ExamHosts | None = None
        self._warmup: asyncio.Task | None = None

    def make_app(self) -> web.Application:
        self.access.open()     # the log file: a bad path fails here, before the server starts
        if self.archives is not None:
            self.archives.open()
        client_max_size = max(1 << 20, self.cfg.limits.max_answer_bytes)
        app = web.Application(middlewares=[self.identity_middleware, self.access.middleware, self.csrf_middleware,
                                           self.socket_middleware, self.error_middleware],
                              client_max_size=client_max_size)
        app[PORTAL_KEY] = self
        aiohttp_jinja2.setup(app, loader=jinja2.FileSystemLoader(str(self.web_dir / 'templates')), autoescape=True)
        # the client session is created at startup, inside the running loop (aiohttp requires it)
        self.pool = Pool(self.cfg.hosts, None, poll_interval=self.cfg.pool.poll_interval,
                         wake_timeout=self.cfg.pool.wake_timeout, state_file=self.cfg.admin.state_file,
                         follow_local_sessions=self.cfg.pool.follow_local_sessions,
                         labs_cache_ttl=self.cfg.pool.labs_cache_ttl, labs_hosts=self.cfg.pool.labs_hosts,
                         report_hosts=self.cfg.archives.report_hosts,
                         project_memory_mb=self.cfg.pool.project_memory_mb,
                         memory_reserve_mb=self.cfg.pool.memory_reserve_mb, cpu_target=self.cfg.pool.cpu_target,
                         weight_memory_mb=self.cfg.pool.weight_memory_mb, weight_cpu=self.cfg.pool.weight_cpu,
                         costs_file=costs_file_beside(self.cfg.admin.state_file),
                         capacity=self.cfg.pool.capacity,
                         vm_memory_reserve_mb=self.cfg.pool.vm_memory_reserve_mb,
                         host_answer_limit=self.cfg.limits.max_host_answer)
        self.manager = PoolManager(self.pool, self.cfg.pool)
        self.relay = Relay(self.pool, None)
        self.presence = Presence()
        self.presentations = Presentations(self.presence, memberships=self.memberships)
        self.focuses = Focuses(self.presence)
        # the web conferences: the BigBlueButton server of [bbb] (none: the routes answer 404, no button)
        if self.cfg.bbb.enabled:
            self.bbb = BbbClient(self.cfg.bbb.api_url, self.cfg.bbb.secret, self.cfg.bbb.checksum)
        self.webconfs = Webconfs(self.presence, self.bbb, memberships=self.memberships, cfg=self.cfg.bbb,
                                 public_url=self.cfg.public_base, languages=self.cfg.languages)
        self.exams = Exams(self.presence, self.exam_store, memberships=self.memberships, cfg=self.cfg.exams)
        self.exam_projects = ExamProjects(self.exams, self.pool, self.relay)
        self.exams.on_tick.append(self.exam_projects.reconcile)
        # the machines of the pool an exam is taken at (the exam mode of the Qt GUI): their agents
        # write exam.json for the portal; such a machine takes no new web project meanwhile
        self.exam_hosts = ExamHosts(self.exams, self.pool, self.relay, exam_projects=self.exam_projects,
                                    origin=self.exam_store.origin() if self.exam_store is not None else '')
        self.exams.on_tick.append(self.exam_hosts.reconcile)
        self.pool.exam_hold = self.exam_hosts.held
        # the shared projects: who shares what with whom, kept beside the state file of the pool;
        # the statuses of the hosts tell it which projects still run, the exams whom they bind
        self.sharing = Sharing(self.presence, default=self.cfg.sharing.allowed,
                               bound=lambda login, group: self.exams.for_login(login, group) is not None,
                               statuses=lambda: self.pool.status,
                               state_file=sharing_file_beside(self.cfg.admin.state_file),
                               request_timeout=self.cfg.sharing.request_timeout,
                               max_participants=self.cfg.sharing.max_participants)
        if self.cfg.sharing_available and not self.sharing.state_file:
            log.info("shared projects: not kept across a restart ([admin] state_file is not set)")
        # the hints a student took in a project, passed on to their other projects of the same
        # lab: what the hosts tell, remembered in a directory beside the state file of the pool
        self.hints = HintTransfer(self.pool, HintStore(hints_dir_beside(self.cfg.admin.state_file)
                                                       if self.cfg.hints.transfer else '', keep=self.cfg.hints.keep,
                                                       max_levels=self.cfg.hints.max_levels_per_host,
                                                       max_students=self.cfg.hints.max_students_per_host),
                                  enabled=self.cfg.hints.transfer)
        if self.cfg.hints.transfer and not self.hints.store.directory:
            log.info("hints taken in another project: not remembered across a restart ([admin] state_file is not set)")
        self.routes = Routes(self.cfg, self.pool, self.relay, localedirs=self.localedirs, manager=self.manager,
                             access=self.access, presentations=self.presentations, roles=self.roles,
                             focuses=self.focuses, archives=self.archives, archive_files=self.archive_files,
                             memberships=self.memberships,
                             exams=self.exams, exam_projects=self.exam_projects, exam_hosts=self.exam_hosts,
                             webconfs=self.webconfs, sharing=self.sharing, hints=self.hints)
        self.routes.register(app)
        static = self.web_dir / 'static'
        if static.is_dir():
            app.router.add_static('/static/', str(static), name='static')
            app.on_response_prepare.append(self._static_no_cache)
        app.on_response_prepare.append(self._security_headers)
        app.on_startup.append(self._on_startup)
        app.on_shutdown.append(self._on_shutdown)
        app.on_cleanup.append(self._on_cleanup)
        return self._under_base_path(app, client_max_size) if self.cfg.base_path else app

    def _under_base_path(self, app: web.Application, client_max_size: int) -> web.Application:
        """The application the server runs when the site lives in a sub-path (``base_path``):
        *app* mounted under it, so that every route, the static files included, answers there and
        nowhere else (a path outside is a plain 404).  The requests are built by this outer
        application: it takes the body limit of the inner one.  The sub-path without its slash
        goes to the site (its route comes first: the resources of one path are tried in the order
        they were registered)."""
        base = self.cfg.base_path
        outer = web.Application(client_max_size=client_max_size)
        # what this application answers by itself (the redirect below, the 404 of a path outside)
        # carries the security headers too
        outer.on_response_prepare.append(self._security_headers)

        async def to_site(request):
            raise web.HTTPFound(base + '/')

        outer.router.add_get(base, to_site)
        outer.add_subapp(base, app)
        return outer

    def _path(self, request) -> str:
        """The path of *request* in the application (without ``base_path``)."""
        return strip_base(request.path, self.cfg.base_path)

    def client_ssl_context(self):
        """The TLS context of the calls to the agents: their certificates verified against
        ``[pool] ca`` (the system store without it), the portal's client certificate presented
        when ``[pool] client_cert`` is set.  ``None`` keeps aiohttp's defaults."""
        pool = self.cfg.pool
        if not pool.ca and not pool.client_cert:
            return None
        context = ssl.create_default_context(cafile=pool.ca or None)
        if pool.client_cert:
            context.load_cert_chain(pool.client_cert, pool.client_key)
        return context

    async def _on_startup(self, app):
        context = self.client_ssl_context()
        # one session to the agents for the status polls, the project lists and every relayed
        # socket or stream: no connection limit (aiohttp's default is 100), since each open events
        # or terminal socket of a browser holds one connection for as long as the page is open and
        # a full pool starved the 5 s status polls (hosts reported unreachable, starts refused)
        connector = aiohttp.TCPConnector(limit=AGENT_CONNECTION_LIMIT, ssl=context if context is not None else True)
        # no cookie, no redirect followed, nothing inflated: what a host answers leads nowhere
        # else and is not held against the other hosts (hostanswers.py)
        self.session = agent_session(connector)
        if context is not None:
            log.info("TLS to the agents: CA %s, client certificate %s", self.cfg.pool.ca or '(system store)',
                     self.cfg.pool.client_cert or '(none)')
        self.pool.session = self.session
        self.relay.session = self.session
        await self.pool.refresh()
        self.pool.start()
        self.manager.start()
        if self.archives is not None:
            self.archives.start(self.pool, self.roles)     # the collector of the evaluation archives
        if self.archive_files is not None:
            self.archive_files.start()                     # the directory read once, in a thread
        self.access.start()
        self.presentations.start_loop()
        self.focuses.start_loop()
        if self.bbb is not None:
            self.bbb.open()      # its own plain session: the one above presents the client certificate of [pool]
        self.webconfs.start_loop()
        self.sharing.start_loop()
        self.hints.start_loop()
        await self.exams.load()          # the exams of the database (tried again by the tick when it fails)
        self.exams.start_loop()
        self.routes.exam_sockets.start_loop()     # the open sockets of the students held to their exam
        if self.memberships.available:
            # the directory and the custom groups read now rather than by the first request
            self._warmup = asyncio.ensure_future(self.memberships.refresh())

    def describe_groups(self) -> str:
        """The sources of the user groups, for the startup log."""
        ldap = self.cfg.auth.ldap
        if self.directory is not None:
            groups = f", groups of {ldap.group_search_base}" if ldap.group_search_base else ", no group base"
            directory = f"directory {ldap.uri} (people of {ldap.search_base}{groups})"
        else:
            directory = f"no directory listing ({self.cfg.group_directory_reason})"
        database = self.groups.describe() if self.groups is not None else "no database for the custom groups"
        return f"{directory}; {database}"

    async def _on_shutdown(self, app):
        # before the connections are torn down: the spectators' browsers get the end of the
        # presentations (their sockets closed, the overlays removed), the students' pages the
        # end of the focuses and of the web conferences (their meetings ended on the server)
        await self.webconfs.stop_loop()
        await self.webconfs.shutdown()
        await self.presentations.stop_loop()
        await self.presentations.shutdown()
        await self.focuses.stop_loop()
        await self.focuses.shutdown()
        # the shared projects stay as they are (their state file): the pages of the participants
        # reconnect to the next portal; the bulk closes in flight are cancelled (the stops sent go on)
        await self.sharing.stop_loop()
        # what the students took is in its files; a project that was being given hints is given
        # them by the next portal, which reads the reports of the hosts again
        await self.hints.stop_loop()
        await self.routes.bulk_close.shutdown()
        if self.exam_projects is not None:
            await self.exam_projects.shutdown()   # the running close jobs cancelled (the stops sent go on)
        if self.exam_hosts is not None:
            await self.exam_hosts.shutdown()      # ... and the calls to the machines of the exams
        await self.routes.exam_sockets.stop_loop()
        await self.exams.stop_loop()        # the exams themselves persist (the database)

    async def _on_cleanup(self, app):
        # after the in-flight handlers (the WebSockets) are done: their close lines come first
        if self._warmup is not None and not self._warmup.done():
            self._warmup.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._warmup
        await self.routes.stop()
        if self.archives is not None:
            await self.archives.stop()      # no fetch in flight when the session closes
        if self.archive_files is not None:
            await self.archive_files.stop()
        await self.access.stop()
        self.access.close_all('shutdown')
        self.access.close()
        if self.archives is not None:
            self.archives.close()           # the queued rows written, like the log's
        await self.manager.stop()
        await self.pool.stop()
        self.pool.save_state()              # the clocks of the hosts as they are now (the wakes, the holds)
        self.pool.save_costs(force=True)    # the costs of the labs learned since the last write
        if self.bbb is not None:
            await self.bbb.close()
        await self.session.close()

    async def _static_no_cache(self, request, response):
        """The scripts and style sheets are revalidated on every page load (aiohttp sends an
        ``ETag``, so an unchanged file costs a 304): without it a browser keeps a script for hours
        after ``web/`` is updated and runs it on a page it no longer matches."""
        if self._path(request).startswith('/static/'):
            response.headers['Cache-Control'] = 'no-cache'

    async def _security_headers(self, request, response):
        """The security headers of every answer, set when its headers are about to leave: a
        middleware sets them once the handler has returned, which is too late for an answer the
        handler began itself (what the relay streams from a host: the drawing of the schema, its
        PDF, a report, the events of a start) and never happens for one that is raised (a
        redirect, a refusal, the 404 of the router).  A handler that set one keeps it (the
        policy of the Archives page, of a framed page, of a relayed answer).  It is also where
        the answer of a request is known to have begun (``BEGUN_KEY``)."""
        response.headers.setdefault('Content-Security-Policy', self.routes.csp)
        response.headers.setdefault('X-Content-Type-Options', 'nosniff')
        response.headers.setdefault('Referrer-Policy', 'same-origin')
        response.headers.setdefault('X-Frame-Options', 'DENY')
        request[BEGUN_KEY] = response

    # -- middlewares ----------------------------------------------------------------------------

    @web.middleware
    async def identity_middleware(self, request, handler):
        if self.cfg.auth.mode == AUTH_PROXY:
            identity = self._proxy_identity(request)
            if identity is not None and self.roles is not None:
                # the directory after the header tests (cached per login): the role of ldap_roles
                # for a user the headers did not make an instructor, the group of attr_group
                # (ldap_roles or ldap_groups) for a user whose header gives none, the administrator
                # tests of [auth.ldap] for an instructor nothing made an administrator yet; the
                # headers win
                proxy, ldap = self.cfg.auth.proxy, self.cfg.auth.ldap
                want_role = proxy.ldap_roles and not identity.is_instructor
                want_group = bool(ldap.attr_group) and not identity.group
                want_admin = (ldap.administrator_tests and identity.is_instructor and not identity.administrator
                              and identity.login not in self._administrators)
                if want_role or want_group or want_admin:
                    found = await self.roles.get(identity.login)
                    instructor = identity.is_instructor or (proxy.ldap_roles and found.role == ROLE_INSTRUCTOR)
                    administrator = identity.administrator or (ldap.administrator_tests and found.administrator)
                    identity = replace(identity, role=ROLE_INSTRUCTOR if instructor else ROLE_STUDENT,
                                       group=identity.group or found.group, administrator=False)
                    identity = identity.with_administrator(administrator)
            request[IDENTITY_KEY] = self._administrator(identity)
        else:
            identity, issued_at = S.decode_iat(request.cookies.get(S.COOKIE_NAME, ''), self.cfg.secret)
            request[IDENTITY_KEY] = self._administrator(identity)
            request[S.SESSION_IAT_KEY] = issued_at      # kept by a re-issue: the session never slides
        return await handler(request)       # the security headers: _security_headers, for every answer

    def _administrator(self, identity):
        """The identity with the administrator flag when its login is one of ``[auth]
        administrators`` (an instructor only: ``with_administrator`` keeps a student out)."""
        if identity is None or identity.administrator or identity.login not in self._administrators:
            return identity
        return identity.with_administrator(True)

    def _proxy_identity(self, request):
        """Proxy mode: the identity of the request headers, from a peer of ``trusted_proxies``
        only; the session cookie is not consulted.  ``None`` (no identity) when the peer is not
        trusted, sends no login header or a bad one, warned once per peer / per message."""
        proxy = self.cfg.auth.proxy
        if not client_allowed(request.remote, self.cfg.trusted_proxies):
            if request.headers.get(proxy.header_login):
                self._warn_once(('peer', request.remote),
                                "proxy mode: identity headers from %s ignored (not in trusted_proxies)", request.remote)
            return None
        language = S.choose_language((request.query.get('lang'), request.cookies.get(S.LANG_COOKIE)),
                                     self.cfg.languages)
        try:
            identity = identity_from_headers(proxy, request.headers, language)
        except IdentityError as e:
            self._warn_once(('login', str(e)), "proxy mode: %s (from %s)", e, request.remote)
            return None
        if identity is None:
            log.debug("proxy mode: no %s header from %s", proxy.header_login, request.remote)
        return identity

    def _warn_once(self, key, message, *args):
        if key in self._proxy_warned:
            return
        if len(self._proxy_warned) < PROXY_WARNINGS_MAX:
            self._proxy_warned.add(key)
        log.warning(message, *args)

    def _same_origin(self, request) -> bool:
        origin = request.headers.get('Origin')
        if not origin:
            return True
        allowed = {request.host}
        if self.cfg.public_url:
            allowed.add(urllib.parse.urlsplit(self.cfg.public_url).netloc)
        return urllib.parse.urlsplit(origin).netloc in allowed

    @web.middleware
    async def csrf_middleware(self, request, handler):
        path = self._path(request)
        if path.startswith('/api/pool') and request.headers.get('Authorization', '').lower().startswith('bearer '):
            return await handler(request)   # sre-web-tool: the admin token, checked by the handler
        if path.startswith('/api/'):
            upgrade = request.headers.get('Upgrade', '').lower() == 'websocket'
            if request.method not in ('GET', 'HEAD', 'OPTIONS') or upgrade:
                if not self._same_origin(request):
                    return json_error(403, "bad origin")
                if not upgrade and request.headers.get(S.CSRF_HEADER) != S.CSRF_VALUE:
                    return json_error(403, f"missing {S.CSRF_HEADER} header")
        elif request.method == 'POST' and not self._same_origin(request):
            raise web.HTTPForbidden(text="bad origin")
        return await handler(request)

    @web.middleware
    async def socket_middleware(self, request, handler):
        """After the origin check: a request that asks for a WebSocket in the name of somebody
        holds a slot of ``SocketLimits`` for as long as its handler runs, which is as long as
        the socket lasts; when its user is at the limit, it is refused here and its handler is
        not called.  Every route that upgrades goes through here, the six of today and a later
        one: none has to ask.  (A request without an identity is refused by its handler.)"""
        identity = request.get(IDENTITY_KEY)
        if identity is None or request.headers.get('Upgrade', '').lower() != 'websocket':
            return await handler(request)
        with self.sockets.hold(identity, self.access.address(request)) as slot:
            if slot is None:
                return await self._too_many_sockets(request)
            return await handler(request)

    async def _too_many_sockets(self, request):
        """The answer to a socket over the limit of its user.  A terminal and the display show
        the reason of a close and wait for their Reconnect button: the upgrade is accepted and
        closed at once with ``WS_TOO_MANY`` (the subprotocol the page asked for is taken, a
        browser drops a handshake without it).  The other sockets are opened again by their
        page, later and later while they fail but one second after each one that opened: they
        get a 429 before the upgrade."""
        if event_for(request.method, route_pattern(request, self.cfg.base_path)) not in SHOWN_SOCKETS:
            return json_error(429, TOO_MANY_TEXT)
        offered = [name.strip() for name in request.headers.get('Sec-WebSocket-Protocol', '').split(',')]
        ws = web.WebSocketResponse(protocols=[name for name in offered if name])
        await ws.prepare(request)
        request[WS_KEY] = ws
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged['too_many'] = 1      # the code of the close line is the one the client answered with
        await ws.close(code=WS_TOO_MANY, message=TOO_MANY_TEXT.encode())
        return ws

    @web.middleware
    async def error_middleware(self, request, handler):
        """The errors of a handler made an answer.  Unless the handler had begun one itself (a
        file or the events of a start relayed from a host that then failed, a socket): that
        answer is then ended where it is (``_cut``), for each of the three cases."""
        try:
            return await handler(request)
        except PoolError as e:
            begun = self._cut(request, e.message)
            if begun is not None:
                return begun
            if self._path(request).startswith('/api/'):
                extra = {'retry_after': e.retry_after} if e.retry_after else {}
                return json_error(e.status, e.message, **extra)
            return web.Response(status=e.status, text=e.message)
        except web.HTTPException as e:
            begun = self._cut(request, f"{e.status} {e.reason}")
            if begun is not None:
                return begun
            raise
        except Exception:
            log.exception("unhandled error on %s %s", request.method, request.path)
            begun = self._cut(request, "internal error")
            if begun is not None:
                return begun
            if self._path(request).startswith('/api/'):
                return json_error(500, "internal error")
            raise

    def _cut(self, request, why: str):
        """What a failure becomes once the answer of *request* has begun: that answer, with its
        connection closed, or ``None`` when nothing was sent yet (the failure is then answered
        as an error).  A second answer cannot follow the first: its status line and headers
        would be written after the headers, or in the middle of the body, of the one that
        began, and whoever keeps the connection (a front server) would take what follows for
        the next answer.  With the connection closed aiohttp writes nothing more (neither the
        end of a chunked body: the file that was cut is not given as a whole one), and the
        reader sees an answer that did not end.  The line of the connection log says ``cut=1``,
        or ``left=1`` when the browser had gone first, which is what made the write fail."""
        begun = request.get(BEGUN_KEY)
        if begun is None:
            return None
        logged = request.get(ACCESS_KEY)
        transport = request.transport
        if transport is None or transport.is_closing():
            log.info("%s %s: the page left before the end of the answer", request.method, request.path)
            if logged is not None:
                logged['left'] = 1
        else:
            log.warning("%s %s: the answer had begun, its connection is closed: %s", request.method, request.path, why)
            transport.close()
            if logged is not None:
                logged['cut'] = 1
        return begun
