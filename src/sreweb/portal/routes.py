"""The handlers of the portal: the pages (Jinja2) and the ``/api/...`` endpoints relayed to the
agents (``relay.py``).  Every ``/api`` call needs the session cookie (in proxy mode, the identity
headers of the reverse proxy); the non-GET ones and the WebSockets need the
``X-Requested-With: sre-web`` header (CSRF)."""
import asyncio
import contextlib
import json
import logging
import re
import time
import urllib.parse
from dataclasses import replace

import aiohttp_jinja2
from aiohttp import web, WSMsgType

from . import auth_anon, session as S
from .accesslog import AccessLog, ACCESS_KEY, ALL_EVENTS, LOGIN_EVENTS, MAX_USER_AGENT
from .basepath import route_pattern, strip_base
from .clients import annotate_projects, local_clients, page_state, web_clients
from .accesshistory import (parse_filters, session_filters, session_of_row, session_of_visit, visit_matches, resolve_group,
                            UNLOGGED_FILTERS, HistoryError)
from .accessstats import statistics_window, statistics_query, compute_statistics, MAX_ROWS
from .archives import (ArchiveStore, parse_archive_filters, SHOW_STUDENT, MAX_SUMMARY_ROWS, parse_report_request,
                       record_of_row, report_body, report_flags, REPORT_EXPAND_OPTION, REPORT_FILES,
                       REPORT_LIGHT_KINDS, REPORT_MAX_BODY, REPORT_MAX_LIGHT_ROWS, REPORT_MAX_ROWS,
                       report_expected, parse_expected_request, parse_disagreement, expected_reports,
                       expected_digest, REPORT_HOST_HEADER, REPORT_KIND_DISAGREEMENT, REPORT_KIND_EXPECTED,
                       REPORT_MANIFEST_KIND)
from .archivefiles import ArchiveFileStore, ArchiveFileError, attachment, MAX_SAVED_NAME
from .auth_ldap import LdapAuthenticator, LdapError
from .groups import (Memberships, GroupError, KINDS, KIND_CUSTOM, MAX_BATCH, MAX_DESCRIPTION, check_group_name,
                     group_dict, group_key, parse_group_key, sort_key as group_sort_key)
from .pool import Pool, PoolError
from .presentation import (Presence, Presentation, Presentations, Watcher, SPECTATOR_KEY, WS_PRESENTATION_ENDED,
                           PRESENTATION_ENDED_TEXT, MAX_VIEW_BYTES, MAX_EVALUATION_BYTES, parse_audience,
                           audience_size, clean_page, clean_client, away_after)
from .focus import Focus, Focuses, WS_FOCUS_ENDED, FOCUS_MAX_FRAME
from .bbb import BbbError, BbbUnavailable
from .webconf import (Webconfs, Room, RoomGone, Refused, InvitationGone, ROOM_ID_RE, ROLE_NAMES, MAX_REQUEST_TEXT,
                      check_tab)
from .exams import (Exams, Exam, Member, NotAMember, PHASE_STARTING, START_PHASES, REASON_ADDRESS, lab_of_rln,
                    normal_lab, parse_exam, parse_labs, parse_selection, parse_extra_minutes, host_conflict,
                    PLACE_MACHINE, PLACE_WEB)
from .examprojects import ExamProjects, exam_payload, instructor_identity
from .examhosts import ExamHosts
from .examsockets import ExamSockets, WATCHED_KEY
from .grouppriority import parse_group_priority
from .pool import LAB_KIND_LAB, LAB_SAVE_RESTORE_KEY, LAB_SORT_NAME
from .ratelimit import RateLimiter
from .relay import Relay, RELAYED_KEY, LEFT_KEY
from .saves import SaveRoutes, keys_of
from .sharing import Sharing, PARTICIPANT_KEY
from .sharingroutes import SharingRoutes
from .usersroutes import UserRoutes
from .bulkclose import BulkClose
from . import closeinactive as CI
from . import hintstore as HS
from .hinttransfer import HintTransfer
from .roles import complete_owners
from ..agent.runner import RESULT_FLAVOR_FORM, RESULT_FLAVOR_ERROR, RESULT_CREATED, RESULT_FULL
from ..config import (WebConfig, AUTH_LDAP, AUTH_ANONYMOUS, AUTH_PROXY, host_config_from_dict, check_priority,
                      check_usable_capacity, ConfigError, USABLE_CAPACITY_KEY)
from ..identity import (Identity, IdentityError, ROLE_INSTRUCTOR, running_lab_name_owner, VIEW_INSTRUCTOR, IDENTITY_KEY,
                        is_valid_login, CONTAINER_ENGINES, START_ENGINE_KEY)

#: Where the institution's logo of ``[site] logo`` is served.
SITE_LOGO_PATH = '/site/logo'
from ..i18n import translator, catalog

log = logging.getLogger('sreweb.portal')

TERMINAL_SUBPROTOCOL = 'sre-term.v1'
DISPLAY_SUBPROTOCOL = 'sre-display.v1'   # the RFB stream of the virtual X desktop (binary frames only)
LANGUAGE_NAMES = {'en': 'English', 'fr': 'Français', 'de': 'Deutsch'}
#: The security policy of every page; the page of a presentation (``/present/{id}``) is shown in
#: an iframe of the student's current page, so it alone allows a same-origin frame ancestor.
#: The last three directives are not covered by ``default-src``: without them a ``<base>`` moves
#: every relative address of a page, a form posts where it likes, and a plugin is loaded.  The
#: pages show texts written on the pool hosts (the README of a lab directory, the course, the
#: questions): the pages rebuild them from a list of what is kept (``web/static/js/lab_html.js``),
#: and these directives are the second barrier.
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
CSP_FRAMED = CSP.replace("frame-ancestors 'none'", "frame-ancestors 'self'")
#: a host name (or an IPv4 address) as a source of a policy may be written
_POLICY_HOST = re.compile(r'[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*')


def logout_origin(cfg: WebConfig) -> str:
    """``scheme://host[:port]`` of ``[auth.proxy] logout_url`` when the Logout button sends the
    browser to another site (the logout address of a single sign-on); ``''`` for a path of this
    host name, when the portal signs the users in itself, and for an address a policy cannot
    name (an IPv6 address, a login in the address)."""
    url = cfg.auth.proxy.logout_url if cfg.auth.mode == AUTH_PROXY else ''
    if not url.startswith(('http://', 'https://')):
        return ''
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = parts.hostname or '', parts.port
    except ValueError:
        return ''
    if parts.username is not None or not _POLICY_HOST.fullmatch(host):
        return ''
    return f"{parts.scheme}://{host}" + (f":{port}" if port else '')


def security_policies(cfg: WebConfig) -> tuple:
    """``(csp, csp_framed)`` of the pages: the defaults above, plus ``frame-src 'self' <BBB
    origin>`` when ``[bbb]`` is set (the iframe of a web conference loads a same-origin URL that
    answers a 302 to the server, and a redirect target is checked against frame-src too), and
    the origin of the logout address of another site in ``form-action`` (:func:`logout_origin`):
    the Logout button is a form whose answer redirects there, and a browser checks that redirect
    against ``form-action`` too (Chrome, every hop of it; the page of the button asks by script
    and goes there itself, ``logout.js``, so the form is only what is left when that fails)."""
    csp = CSP
    if cfg.bbb.enabled:
        csp = csp.replace("connect-src 'self'", f"connect-src 'self'; frame-src 'self' {cfg.bbb.origin}")
    origin = logout_origin(cfg)
    if origin:
        csp = csp.replace("form-action 'self'", f"form-action 'self' {origin}")
    return csp, csp.replace("frame-ancestors 'none'", "frame-ancestors 'self'")


def archives_policy(cfg: WebConfig) -> str:
    """The security policy of the Archives page: the one of every page, where ``connect-src``
    also names the Moodle servers of ``[moodle]``, which the browser of an instructor calls itself
    (their password and token never come to the portal).  No other page may reach them, and the
    Archives page is the instructors' alone.  Without a server (the files mode alone, which calls
    nobody) it is the policy of every page."""
    csp = security_policies(cfg)[0]
    if not cfg.moodle.origins:
        return csp
    return csp.replace("connect-src 'self'", "connect-src 'self' " + ' '.join(cfg.moodle.origins))


#: What is answered (404) about an exam that does not exist, and to who is none of its students.
NO_SUCH_EXAM = "no such exam"

#: ``(method, canonical route)`` of the project calls a spectator of a presentation may make: they
#: are relayed with the presenter's identity (``Routes._target``), read-only by construction (the
#: terminal socket must join a session and gets ``readonly=1``, the display socket ``readonly=1``).
#: The last archived evaluation is not among them: the spectators show the table of the
#: presenter's page, which their presentation socket carries (``Presentations.set_evaluation``).
#: Nor is the Data of a debug project (``api_data``), which only an instructor is ever sent.
SPECTATOR_ROUTES = frozenset({
    ('GET', '/api/projects/{host}/{rln}'),
    ('GET', '/api/projects/{host}/{rln}/events'),
    ('GET', '/api/projects/{host}/{rln}/schema.svg'),
    ('GET', '/api/projects/{host}/{rln}/log'),
    ('GET', '/api/projects/{host}/{rln}/terminals/{device}'),
    ('GET', '/api/projects/{host}/{rln}/display'),
    ('GET', '/api/projects/{host}/{rln}/display/ws'),
    ('POST', '/api/projects/{host}/{rln}/touch'),
})


#: ``(method, canonical route)`` of what a participant of a shared project may do (``sharing.py``):
#: everything its owner does on it but what stays the owner's — the close and the save are not
#: here, nor the log (debug projects, never shared) and the last archived evaluation (the
#: instructors').  The hints are here (the students of a shared project take them together, and
#: they are the project's), and in no table of a spectator: watching a presentation takes none.  A participant is relayed under their own identity, flagged ``participant``;
#: the agent keeps its own list of what it opens to them.
PARTICIPANT_ROUTES = frozenset({
    ('GET', '/projects/{host}/{rln}'),
    ('GET', '/api/projects/{host}/{rln}'),
    ('GET', '/api/projects/{host}/{rln}/events'),
    ('GET', '/api/projects/{host}/{rln}/schema.svg'),
    ('GET', '/api/projects/{host}/{rln}/schema.pdf'),
    ('PUT', '/api/projects/{host}/{rln}/answers'),
    ('POST', '/api/projects/{host}/{rln}/eval'),
    ('POST', '/api/projects/{host}/{rln}/states/{state}'),
    ('POST', '/api/projects/{host}/{rln}/hints'),
    ('GET', '/api/projects/{host}/{rln}/terminals/{device}'),
    ('GET', '/api/projects/{host}/{rln}/display'),
    ('POST', '/api/projects/{host}/{rln}/display'),
    ('GET', '/api/projects/{host}/{rln}/display/ws'),
    ('POST', '/api/projects/{host}/{rln}/touch'),
})


#: ``POST …/hints``: the longest question hash relayed (a hash is 64 characters, one given by
#: a lab is a short word) and the highest level of a hint (the bound of ``hint()`` in ``SRE``,
#: which the portal does not import).
MAX_HINT_QUESTION = 128
MAX_HINT_LEVEL = 99


def json_error(status: int, message: str, **extra) -> web.Response:
    return web.json_response({'error': message, 'status': status, **extra}, status=status)


def _groups_refreshed(task: asyncio.Task):
    """The end of a read of the user groups started by a start (``Routes._placement_groups``):
    ``Memberships.refresh`` tells its own failures; anything else is told here once."""
    if not task.cancelled() and task.exception() is not None:
        log.warning("the user groups could not be read again: %s", task.exception())


class ExamRefusal(PoolError):
    """A project call of a student refused by the rules of their exam (403; the pages redirect
    to the Projects page, where the exam bar says why)."""

    def __init__(self, reason: str):
        super().__init__(403, reason)


#: The reports reading thousands of rows (the statistics of the History page, the lab summary of
#: the Archives page): HEAVY_QUERIES at a time, a request waiting HEAVY_WAIT seconds at most for
#: a slot, else a 503 asking to retry after HEAVY_RETRY_AFTER (the clicks of the administrators
#: and instructors cannot pile such reads up in the thread executor every query shares).
HEAVY_QUERIES = 2
HEAVY_WAIT = 10.0
HEAVY_RETRY_AFTER = 5
#: The longest a start waits for the user groups to be read again (the directory, the database
#: of the custom groups) when the pool has group priorities: past it the project is placed with
#: the groups known at that moment, so a slow or dead source delays the starts by this at most.
PLACEMENT_GROUPS_WAIT = 2.0
#: Who closes the projects of ``sre-web-tool close-inactive-labs`` (the admin token has no
#: identity): an instructor of no project, in whose name the agents list and close them.
TOOL_IDENTITY = Identity(login='sre-web-tool', role=ROLE_INSTRUCTOR)
#: How many hosts a report of the Archives page is tried on when the first ones do not answer.
REPORT_HOSTS_TRIED = 3


def report_host_header(name: str) -> dict:
    """The header of the answer of a report naming the host that built it (``REPORT_HOST_HEADER``:
    the page tells it when it refuses the reports); none for a name that is no header value."""
    return {REPORT_HOST_HEADER: name} if name.isascii() and name.isprintable() else {}

#: The flavor answers of a start, as the agent passes them in one argv element of ``sre start``
#: (Linux caps one at 128 KiB): refused here with a 400, before the relay, above this.
MAX_FLAVOR_JSON = 64 << 10

#: The most a sign-in request may carry, in bytes: a login, a password, a display name and a
#: language fit many times.  Anybody may send one, so its body is read and parsed here, bounded,
#: by nothing of the HTTP library: its form parser took a time that grew with the square of the
#: number of fields (up to ``client_max_size``, 1 MiB), during which the portal served nobody.
LOGIN_BODY_LIMIT = 8 << 10
#: The fields a sign-in form may hold: more is no form of the site.
LOGIN_MAX_FIELDS = 16
FORM_TYPE = 'application/x-www-form-urlencoded'
MULTIPART_TYPE = 'multipart/form-data'
#: The ``reason`` of the ``login_failed`` line of a sign-in request over ``LOGIN_BODY_LIMIT``.
LOGIN_TOO_LARGE = 'too_large'


def form_fields(body: bytes) -> dict:
    """The fields of a URL-encoded form: the first value of a field sent several times, empty
    values kept.  ``ValueError`` for more than ``LOGIN_MAX_FIELDS`` fields."""
    fields: dict = {}
    for name, value in urllib.parse.parse_qsl(body.rstrip().decode('utf-8', 'replace'), keep_blank_values=True,
                                              max_num_fields=LOGIN_MAX_FIELDS):
        fields.setdefault(name, value)
    return fields


#: Why a sign-in fails, by code (the ``reason`` of the ``login_failed`` lines of the connection
#: log too): the status and message of the JSON API.  The form redirects to ``/login?error=<code>``
#: and ``login.html`` shows its own text for the code, never a text taken from the URL (a link
#: ``?error=Your+account+is+locked…`` would otherwise show inside the real sign-in box).
LOGIN_ERRORS = {
    'password': (401, "wrong login or password"),
    'rate_limited': (429, "too many login attempts, try again in a minute"),
    'directory': (502, "the directory does not answer"),
    'proxy_mode': (403, "the authentication is done by the reverse proxy"),
}


class LoginRefused(PoolError):
    """A sign-in that failed for one of the ``LOGIN_ERRORS`` codes."""

    def __init__(self, code: str):
        status, message = LOGIN_ERRORS[code]
        super().__init__(status, message)
        self.code = code


class Routes:
    def __init__(self, cfg: WebConfig, pool: Pool, relay: Relay, *, localedirs, manager=None, access: AccessLog,
                 presentations: Presentations | None = None, roles=None, focuses: Focuses | None = None,
                 archives: ArchiveStore | None = None, memberships: Memberships | None = None,
                 exams: Exams | None = None, exam_projects: ExamProjects | None = None,
                 exam_hosts: ExamHosts | None = None, webconfs: Webconfs | None = None,
                 archive_files: ArchiveFileStore | None = None, sharing: Sharing | None = None,
                 hints: HintTransfer | None = None):
        self.cfg = cfg
        self.csp, self.csp_framed = security_policies(cfg)
        self.csp_archives = archives_policy(cfg)
        self.pool = pool
        self.roles = roles       # the directory lookups (roles.RoleCache) completing the Watch rows' groups
        self.manager = manager
        self.relay = relay
        self.access = access
        self.archives = archives     # the evaluation archives in the database (None without one)
        self.archive_files = archive_files      # the archive files themselves ([archives] directory; None: not set)
        # the user groups (groups.Memberships: the directory and the custom groups, either may be missing)
        self.memberships = memberships if memberships is not None else Memberships()
        self.presentations = presentations if presentations is not None else Presentations(Presence())
        self.presence = self.presentations.presence
        self.focuses = focuses if focuses is not None else Focuses(self.presence)
        # the exams (exams.Exams: in memory, the database behind when there is one) and their
        # projects on the agents (examprojects.ExamProjects, None = the agents are not told)
        self.exams = exams if exams is not None else Exams(self.presence, memberships=self.memberships, cfg=cfg.exams)
        self.exam_projects = exam_projects
        # ... and their machines (examhosts.ExamHosts: exam.json on the pool hosts an exam lists;
        # None = no machine is ever told)
        self.exam_hosts = exam_hosts
        # the web conferences (webconf.Webconfs: the BigBlueButton rooms; disabled without [bbb])
        self.webconfs = webconfs if webconfs is not None else Webconfs(self.presence, None)
        self.localedirs = localedirs
        self.limiter = RateLimiter()
        self._heavy = asyncio.Semaphore(HEAVY_QUERIES)     # the slots of the heavy reports (_heavy_acquire)
        self.heavy_wait = HEAVY_WAIT
        self.ldap = LdapAuthenticator(cfg.auth.ldap) if cfg.auth.mode == AUTH_LDAP else None
        # the saved projects ([saves]: their page and API, saves.SaveRoutes; every route 404 when off)
        self.saves = SaveRoutes(self)
        # the shared projects (sharing.Sharing: who shares what with whom; their API, and the bulk
        # close of the Watch page that came with them)
        self.sharing = sharing if sharing is not None else Sharing(
            self.presence, default=cfg.sharing.allowed, request_timeout=cfg.sharing.request_timeout,
            max_participants=cfg.sharing.max_participants,
            bound=lambda login, group: self.exams.for_login(login, group) is not None)
        self.bulk_close = BulkClose(pool, relay, on_closed=self.sharing.project_closed)
        self.shares = SharingRoutes(self)
        self.users = UserRoutes(self)
        # the hints a student took, passed on to their other projects of the same lab
        # (hinttransfer.HintTransfer: its rounds are the portal's; here it is told at once of a
        # hint taken on a page and of a project created, and asked by sre-web-tool)
        self.hints = hints if hints is not None else HintTransfer(pool, enabled=cfg.hints.transfer)
        # the read of the user groups the starts wait for (_placement_groups): one for all of them
        self._groups_refresh: asyncio.Task | None = None
        #: The (login, lab) of the exam projects being started: a second start of one is refused
        #: until the first has ended (a project is listed by its host once its start is over).
        self._exam_starts: set = set()
        # the open sockets of the students, held to the rule of their exam for as long as they
        # last (examsockets.ExamSockets: its rounds are started and stopped by the portal)
        self.exam_sockets = ExamSockets(self.exams)
        self.placement_groups_wait = PLACEMENT_GROUPS_WAIT

    def register(self, app: web.Application):
        r = app.router
        r.add_get('/', self.index)
        r.add_get('/login', self.login_page)
        r.add_post('/login', self.login_form)
        r.add_post('/logout', self.logout)
        r.add_get('/projects', self.projects_page)
        r.add_get('/open', self.open_page)
        r.add_get('/watch', self.watch_page)
        r.add_get('/pool', self.pool_page)
        r.add_get('/history', self.history_page)
        r.add_get('/archives', self.archives_page)
        r.add_get('/groups', self.groups_page)
        r.add_get('/exams', self.exams_page)
        r.add_get('/projects/{host}/{rln}', self.project_page)
        r.add_get('/i18n/{lang}.json', self.i18n_catalog)
        r.add_get(SITE_LOGO_PATH, self.site_logo)
        r.add_get('/api/me', self.api_me)
        r.add_post('/api/login', self.api_login)
        r.add_post('/api/logout', self.logout)
        r.add_post('/api/language', self.api_language)
        r.add_post('/api/theme', self.api_theme)
        r.add_get('/api/labs', self.api_labs)
        r.add_get('/api/pool', self.api_pool)
        r.add_get('/api/pool/status', self.api_pool_status)
        r.add_get('/api/pool/costs', self.api_pool_costs)
        r.add_post('/api/pool/hosts', self.api_pool_add)
        r.add_post('/api/pool/reset-settings', self.api_pool_reset_settings)
        r.add_post('/api/pool/close-inactive', self.api_pool_close_inactive)
        r.add_get('/api/pool/close-inactive', self.api_pool_close_inactive_status)
        r.add_delete(HS.HINTS_PATH, self.api_pool_forget_hints)
        r.add_get('/api/pool/group-priorities', self.api_group_priorities)
        r.add_post('/api/pool/group-priorities', self.api_group_priority_create)
        r.add_delete('/api/pool/group-priorities', self.api_group_priorities_clear)
        r.add_put('/api/pool/group-priorities/{id}', self.api_group_priority_update)
        r.add_delete('/api/pool/group-priorities/{id}', self.api_group_priority_delete)
        r.add_delete('/api/pool/hosts/{name}', self.api_pool_remove)
        r.add_post('/api/pool/hosts/{name}/{action}', self.api_pool_action)
        r.add_get('/api/projects', self.api_projects)
        r.add_get('/api/watch', self.api_watch)
        r.add_get('/api/watch/clients', self.api_watch_clients)
        r.add_get('/api/watch/evaluations', self.api_watch_evaluations)
        r.add_get('/api/history', self.api_history)
        r.add_get('/api/history/sessions', self.api_history_sessions)
        r.add_get('/api/history/statistics', self.api_history_statistics)
        # the archives of the evaluations (the fixed paths before the id one)
        r.add_get('/api/archives', self.api_archives)
        r.add_get('/api/archives/summary', self.api_archives_summary)
        r.add_get('/api/archives/options', self.api_archives_options)
        r.add_post('/api/archives/report', self.api_archives_report)
        r.add_post('/api/archives/report/expected', self.api_archives_report_expected)
        r.add_post('/api/archives/report/disagreement', self.api_archives_report_disagreement)
        r.add_get('/api/archives/{id}', self.api_archive)
        r.add_get('/api/archives/{id}/file', self.api_archive_file)
        r.add_get('/api/archives/{id}/file/raw', self.api_archive_file_raw)
        r.add_get('/api/archives/{id}/file/saved', self.api_archive_file_saved)
        # the user groups (the fixed paths before the parametrised ones)
        r.add_get('/api/groups', self.api_groups)
        r.add_post('/api/groups', self.api_group_create)
        r.add_get('/api/groups/people', self.api_groups_people)
        r.add_get('/api/groups/{kind}/{name}', self.api_group)
        r.add_put('/api/groups/custom/{name}', self.api_group_update)
        r.add_delete('/api/groups/custom/{name}', self.api_group_delete)
        r.add_post('/api/groups/custom/{name}/members', self.api_group_members_add)
        r.add_delete('/api/groups/custom/{name}/members', self.api_group_members_remove)
        r.add_delete('/api/groups/custom/{name}/members/{login}', self.api_group_member_remove)
        # the exams: the student's own (the exam binding them), then the instructors' (the fixed
        # paths before the id one)
        r.add_get('/api/exam', self.api_exam)
        r.add_post('/api/exam/{id}/dismiss', self.api_exam_dismiss)
        r.add_get('/api/exams', self.api_exams)
        r.add_post('/api/exams', self.api_exam_create)
        r.add_get('/api/exams/{id}', self.api_exam_get)
        r.add_put('/api/exams/{id}', self.api_exam_update)
        r.add_delete('/api/exams/{id}', self.api_exam_delete)
        r.add_post('/api/exams/{id}/end', self.api_exam_end)
        r.add_post('/api/exams/{id}/adjust', self.api_exam_adjust)
        r.add_post('/api/exams/{id}/place', self.api_exam_place)
        r.add_post('/api/exams/{id}/labs', self.api_exam_labs)
        r.add_post('/api/exams/{id}/close-projects', self.api_exam_close_projects)
        r.add_post('/api/projects', self.api_projects_create)
        r.add_get('/api/projects/{host}/{rln}', self.api_project_get)
        r.add_delete('/api/projects/{host}/{rln}', self.api_project_close)
        r.add_get('/api/projects/{host}/{rln}/events', self.api_events)
        r.add_get('/api/projects/{host}/{rln}/schema.svg', self.api_schema)
        r.add_get('/api/projects/{host}/{rln}/schema.pdf', self.api_schema_pdf)
        r.add_put('/api/projects/{host}/{rln}/answers', self.api_answers)
        r.add_post('/api/projects/{host}/{rln}/eval', self.api_eval)
        r.add_get('/api/projects/{host}/{rln}/evaluation', self.api_evaluation)
        r.add_post('/api/projects/{host}/{rln}/states/{state}', self.api_state)
        r.add_post('/api/projects/{host}/{rln}/hints', self.api_hints)
        r.add_get('/api/projects/{host}/{rln}/terminals/{device}', self.api_terminal)
        r.add_get('/api/projects/{host}/{rln}/display', self.api_display)
        r.add_post('/api/projects/{host}/{rln}/display', self.api_display_start)
        r.add_get('/api/projects/{host}/{rln}/display/ws', self.api_display_ws)
        r.add_get('/api/projects/{host}/{rln}/log', self.api_log)
        r.add_get('/api/projects/{host}/{rln}/data', self.api_data)
        r.add_post('/api/projects/{host}/{rln}/touch', self.api_touch)
        self.saves.register(r)
        self.shares.register(r)
        self.users.register(r)
        # presentations: an instructor's project shown read-only on the students' browsers
        r.add_get('/present/{id}', self.present_page)
        r.add_get('/api/presence/ws', self.api_presence_ws)
        r.add_get('/api/presence', self.api_presence)
        r.add_get('/api/presentations', self.api_presentations)
        r.add_post('/api/presentations', self.api_presentation_create)
        r.add_get('/api/presentations/{id}', self.api_presentation_get)
        r.add_put('/api/presentations/{id}/audience', self.api_presentation_audience)
        r.add_put('/api/presentations/{id}/view', self.api_presentation_view)
        r.add_put('/api/presentations/{id}/evaluation', self.api_presentation_evaluation)
        r.add_delete('/api/presentations/{id}', self.api_presentation_delete)
        r.add_get('/api/presentations/{id}/ws', self.api_presentation_ws)
        # focus: an instructor helping a student keeps the student's browser on the project
        r.add_get('/api/focus', self.api_focus_list)
        r.add_post('/api/focus', self.api_focus_create)
        r.add_get('/api/focus/{id}', self.api_focus_get)
        r.add_put('/api/focus/{id}/view', self.api_focus_view)
        r.add_delete('/api/focus/{id}', self.api_focus_delete)
        r.add_get('/api/focus/{id}/ws', self.api_focus_ws)
        # web conferences (BigBlueButton): the rooms of the instructors, the join redirect of every participant
        r.add_get('/webconf/left', self.webconf_left_page)
        r.add_get('/api/webconfs', self.api_webconfs)
        r.add_post('/api/webconfs', self.api_webconf_create)
        r.add_get('/api/webconfs/{id}', self.api_webconf_get)
        r.add_put('/api/webconfs/{id}/audience', self.api_webconf_audience)
        r.add_post('/api/webconfs/{id}/attend', self.api_webconf_attend)
        r.add_delete('/api/webconfs/{id}', self.api_webconf_delete)
        r.add_get('/api/webconfs/{id}/join', self.api_webconf_join)
        # ... and the private conversations: an instructor invites a student, who answers
        r.add_post('/api/webconfs/invitations', self.api_webconf_invite)
        r.add_post('/api/webconfs/invitations/{id}/accept', self.api_webconf_accept)
        r.add_post('/api/webconfs/invitations/{id}/decline', self.api_webconf_decline)
        r.add_delete('/api/webconfs/invitations/{id}', self.api_webconf_cancel)
        r.add_post('/api/webconfs/{id}/leave', self.api_webconf_leave)

    # -- helpers --------------------------------------------------------------------------------

    @property
    def proxy_mode(self) -> bool:
        """The reverse proxy authenticates and passes the identity in headers (no login page)."""
        return self.cfg.auth.mode == AUTH_PROXY

    def _secure(self, request) -> bool:
        return self.cfg.public_url.lower().startswith('https://') or request.scheme == 'https'

    def _url(self, path: str) -> str:
        """The URL of a page of the site for the browser (a redirect): the application *path*
        under ``base_path``."""
        return self.cfg.base_path + path

    def _language(self, request) -> str:
        identity = request.get(IDENTITY_KEY)
        if identity is not None:
            return identity.language
        return S.choose_language((request.query.get('lang'), request.cookies.get(S.LANG_COOKIE)), self.cfg.languages)

    def _translate(self, request):
        return translator(self._language(request), self.localedirs)

    def _page_context(self, request, **extra) -> dict:
        identity = request.get(IDENTITY_KEY)
        language = self._language(request)
        theme = S.choose_theme(request.cookies.get(S.THEME_COOKIE))
        return {
            # the theme of the pages of this browser (its cookie) and the media of the <link> of
            # the dark sheet that draws it (templates/_styles.html)
            'theme': theme,
            'theme_media': S.THEME_MEDIA[theme],
            '_': self._translate(request),
            'identity': identity.to_dict() if identity else None,
            'auth_mode': self.cfg.auth.mode,
            'languages': [(code, LANGUAGE_NAMES.get(code, code)) for code in self.cfg.languages],
            'language': language,
            'instructor': bool(identity and identity.role == ROLE_INSTRUCTOR),
            'administrator': bool(identity and identity.administrator),   # the History link
            'groups': self.cfg.groups_configured,     # the Watch page shows the student groups (its Group column)
            'group_sources': self.cfg.group_sources,  # any user groups: the group select, the Present audience
            'webconf': self.cfg.webconf_available,    # the Webconf button of the instructors ([bbb])
            'webconf_private': self.cfg.webconf_private,   # ... and Talk privately on a student's project
            'saves': self.saves.shown_to(identity),        # the Saved projects link, the Save button of a project
            'sharing': self.cfg.sharing_available,         # the shared projects: their buttons, the Watch column
            'logout_url': self.cfg.auth.proxy.logout_url if self.proxy_mode else '',
            'site': self._site(language),
            # the sub-path of the site ('' at the root): before every href / src / action of the
            # templates, and in <body data-base-path> for base_path.js; the other paths given to
            # the pages (api_base, the logo) are those of the application
            'base_path': self.cfg.base_path,
            **extra,
        }

    def _site(self, language: str) -> dict:
        """``[site]`` for the header of the pages: the institution's name in *language*, its
        link, and the URL of its logo ('' without one)."""
        site = self.cfg.site
        return {'name': site.name_for(language, self.cfg.languages), 'url': site.url,
                'logo_url': SITE_LOGO_PATH if site.logo else ''}

    def _require_identity(self, request) -> Identity:
        identity = request.get(IDENTITY_KEY)
        if identity is None:
            raise web.HTTPUnauthorized(text=json.dumps({'error': 'not logged in', 'status': 401}),
                                       content_type='application/json')
        return identity

    def _require_instructor(self, request) -> Identity:
        identity = self._require_identity(request)
        if identity.role != ROLE_INSTRUCTOR:
            raise PoolError(403, "instructors only")
        return identity

    def _require_administrator(self, request) -> Identity:
        identity = self._require_identity(request)
        if not identity.administrator:
            raise PoolError(403, "administrators only")
        return identity

    def _target(self, request) -> tuple:
        """The host and running lab name of a project URL, after the ownership check.  A
        participant of the project, which its owner shares with them (``sharing.py``), is let
        through under their own identity flagged ``participant`` on ``PARTICIPANT_ROUTES``;
        ``request[PARTICIPANT_KEY]`` then holds their grant.  A
        spectator of a presentation of that project gets the presenter's identity (their own
        language) flagged ``spectator`` on the read-only routes of ``SPECTATOR_ROUTES``, the
        instructor view following the presenter's; ``request[SPECTATOR_KEY]`` then holds the
        presentation (a socket opened by the request lives by it: ``_grant``).  The flag tells
        the agent a student is watching: it keeps from them the
        hidden machines of a debug project, which the presenter is shown.  The page of a
        presentation says which it is (``?presentation=<id>`` on its calls): a participant who is
        also in the audience of a presentation of the same project is a spectator there, and a
        participant on their own page."""
        identity = self._require_identity(request)
        host = self.pool.host(request.match_info['host'])
        rln = request.match_info['rln']
        owner = running_lab_name_owner(rln)
        if owner is None:
            raise PoolError(404, "unknown project")
        if owner != identity.login and identity.role != ROLE_INSTRUCTOR:
            canonical = route_pattern(request, self.cfg.base_path)
            method = 'GET' if request.method == 'HEAD' else request.method
            if (method, canonical) in PARTICIPANT_ROUTES and not request.query.get('presentation'):
                grant = self.sharing.grant(identity, host.name, rln)
                if grant is not None:
                    request[PARTICIPANT_KEY] = grant
                    logged = request.get(ACCESS_KEY)
                    if logged is not None:
                        logged['participant'] = True
                    return host, rln, identity.as_participant()
            presentation = self.presentations.spectator_of(identity, host.name, rln)
            if presentation is None or (method, canonical) not in SPECTATOR_ROUTES:
                raise PoolError(403, "not your project")
            request[SPECTATOR_KEY] = presentation
            logged = request.get(ACCESS_KEY)
            if logged is not None:
                logged['spectator'] = True
            presenter = replace(presentation.presenter, language=identity.language)
            if presentation.view.get('instructorView') is True:
                presenter = presenter.with_view(VIEW_INSTRUCTOR)
            # the presenter's identity, marked: the agent keeps from a student what an instructor
            # alone is shown (the hidden machines of a debug project, its Full Schema and its log)
            return host, rln, presenter.as_spectator()
        if identity.role != ROLE_INSTRUCTOR:
            self._exam_check(request, identity, rln=rln)     # a student in an exam: its projects only
            request[WATCHED_KEY] = True     # a socket opened by this request is held to that rule (_exam_watch)
        if owner == identity.login:
            self.sharing.seen_owner(identity, host.name, rln)
        view = request.query.get('view', '')
        if view == VIEW_INSTRUCTOR and identity.role == ROLE_INSTRUCTOR:
            identity = identity.with_view(VIEW_INSTRUCTOR)
        return host, rln, identity

    def _grant(self, request):
        """What a relayed socket of this request (after ``_target``) lives by, when who asks is
        neither the owner of the project nor an instructor: the grant of a participant of a
        shared project, or of a spectator of a presentation of it — made with the student's own
        identity, the one a new request of theirs would be checked with.  ``None`` otherwise."""
        grant = request.get(PARTICIPANT_KEY)
        presentation = request.get(SPECTATOR_KEY)
        if grant is None and presentation is not None:
            grant = self.presentations.grant(presentation, self._require_identity(request))
        return grant

    # -- the exam of a student (the rules of exams.Exams on the project routes) -------------------

    def _exam_binding(self, identity: Identity) -> tuple | None:
        """``(exam, member, phase)`` of the exam binding a student now; an instructor is never
        bound."""
        if identity.is_instructor:
            return None
        return self.exams.for_login(identity.login, identity.group)

    def _exam_check(self, request, identity: Identity, *, rln: str | None = None, lab: str | None = None):
        """``ExamRefusal`` (403) when the exam rules forbid a student's call: a browser outside
        the networks of their exam, a project that is not of the exam (*rln*) or a start of a
        lab that is not of the exam or too early (*lab*)."""
        if rln is not None:
            # one rule for a request and for the sockets already open (examsockets.ExamSockets)
            allowed, reason = self.exams.request_access(identity.login, identity.group, self.access.address(request), rln)
            if not allowed:
                raise ExamRefusal(reason)
            return
        binding = self._exam_binding(identity)
        if binding is not None:
            address = self.access.address(request)
            if not self.exams.address_allowed(binding[0], address):
                raise ExamRefusal(REASON_ADDRESS.format(address=address))
        if lab is None:
            return
        allowed, reason = self.exams.start_access(identity.login, identity.group, lab)
        if not allowed:
            raise ExamRefusal(reason)

    @contextlib.contextmanager
    def _exam_watch(self, request, identity: Identity, host, rln: str):
        """The watch of the socket a request is about to open, as a context manager: the socket
        of a student on a project of theirs, which ``_target()`` asked the exam rule for, is
        known to ``ExamSockets`` for as long as the block lasts and closed when the rule
        refuses it; ``None`` for anybody else (an instructor, a participant, a spectator).  The
        block is entered right after ``_target()``, before anything is asked of the host: the
        socket is held to the rule from the first round on.  A socket that was refused says so on its
        close line of the connection log (``exam_closed=1``): the code of that line is the one
        the client answered the close with, which only a browser makes the same."""
        if not request.get(WATCHED_KEY):
            yield None
            return
        with self.exam_sockets.watch(identity.login, identity.group, self.access.address(request), host.name,
                                     rln) as watch:
            try:
                yield watch
            finally:
                logged = request.get(ACCESS_KEY)
                if watch.refused.is_set() and logged is not None:
                    logged['exam_closed'] = 1

    async def _note_local(self, request, identity: Identity):
        """A student logged in at the keyboard of a machine of an exam of theirs takes it there
        (``Member.local``) when this request of theirs comes from that machine: seen here,
        before the automatic starts of their Projects page.  A session a machine reports for a
        student whose requests come from elsewhere changes nothing (``ExamHosts.claims``)."""
        if self.exam_hosts is not None and not identity.is_instructor:
            await self.exam_hosts.note_request(identity, self.access.address(request))

    async def _kick_hosts(self):
        """After a change of an exam: its machines told now (``ExamHosts.kick``)."""
        if self.exam_hosts is not None:
            await self.exam_hosts.kick()

    async def _sync_exam_member(self, exam: Exam, member: Member):
        """The agents of a student's exam projects told their exam object (best effort: the
        reconcile pass of ``ExamProjects`` tries again)."""
        if self.exam_projects is None:
            return
        try:
            await self.exam_projects.sync_member(exam, member)
        except Exception:
            log.exception("exam %d: syncing the projects of %s failed", exam.id, member.login)

    async def _lab_titles(self, exam: Exam) -> dict:
        """The titles of the labs, the exam-only ones included (the list of the instructors,
        fetched in the name of the exam's creator; cached by the pool)."""
        try:
            await self.pool.labs(instructor_identity(exam), all_labs=True)
        except Exception:
            log.exception("exam %d: the lab list could not be fetched", exam.id)
        return self.pool.lab_titles()

    def _check_language(self, language: str) -> str:
        return language if language in self.cfg.languages else self.cfg.languages[0]

    # -- pages ----------------------------------------------------------------------------------

    async def index(self, request):
        raise web.HTTPFound(self._url('/projects' if request.get(IDENTITY_KEY) else '/login'))

    async def login_page(self, request):
        if request.get(IDENTITY_KEY):
            raise web.HTTPFound(self._url('/projects'))
        code = request.query.get('error', '')       # a LOGIN_ERRORS code: the page has its own text for it
        return aiohttp_jinja2.render_template('login.html', request,
                                              self._page_context(request, error=code if code in LOGIN_ERRORS else ''))

    async def _authenticate(self, request, data: dict) -> Identity:
        """The identity of a login request; the outcome goes to the connection log (the
        request carries no identity, so the log's middleware cannot see it)."""
        login = str(data.get('login', '')).strip()
        if self.proxy_mode:
            self.access.login_failed(request, login, 'proxy_mode')
            raise LoginRefused('proxy_mode')
        language = self._check_language(str(data.get('language', '') or self._language(request)))
        if self.cfg.auth.mode == AUTH_ANONYMOUS:
            identity = auth_anon.new_guest(str(data.get('display_name', '')), language)
            self.access.login(request, identity, self.cfg.auth.mode)
            return identity
        # per client address: the one the proxy forwards, else every user shares the proxy's budget
        if not self.limiter.allow_per_minute('login', self.access.address(request), self.cfg.limits.login_per_minute):
            self.access.login_failed(request, login, 'rate_limited')
            raise LoginRefused('rate_limited')
        password = str(data.get('password', ''))
        try:
            identity = await self.ldap.authenticate(login, password, language)
        except LdapError as e:
            log.error("LDAP error: %s", e)
            self.access.login_failed(request, login, 'directory')
            raise LoginRefused('directory')
        if identity is None:
            self.access.login_failed(request, login, 'password')
            raise LoginRefused('password')
        self.access.login(request, identity, self.cfg.auth.mode)
        return identity

    async def _small_body(self, request, limit: int) -> bytes | None:
        """The body of *request* when it holds at most *limit* bytes, else ``None``: told by the
        length the request declares, before anything of it is read, and otherwise (a body sent
        in chunks) once ``limit + 1`` bytes have come."""
        declared = request.content_length
        if declared is not None and declared > limit:
            return None
        body = bytearray()
        while len(body) <= limit:
            chunk = await request.content.read(limit + 1 - len(body))
            if not chunk:
                return bytes(body)
            body += chunk
        return None

    def _login_too_large(self, request):
        """The answer to a sign-in request over ``LOGIN_BODY_LIMIT``: 413, noted in the
        connection log; it is no sign-in attempt (nothing of it was read as a login), and the
        connection is closed after the answer, with what was not read."""
        self.access.login_failed(request, '-', LOGIN_TOO_LARGE)
        message = "the sign-in request is too large"
        if strip_base(request.path, self.cfg.base_path).startswith('/api/'):
            response = json_error(413, message)
        else:
            response = web.Response(status=413, text=message)
        response.force_close()
        return response

    async def login_form(self, request):
        if request.content_type == MULTIPART_TYPE:
            return web.Response(status=415, text="the sign-in form is sent URL-encoded")
        body = await self._small_body(request, LOGIN_BODY_LIMIT)
        if body is None:
            return self._login_too_large(request)
        try:
            # a body of another type holds no field, as before
            data = form_fields(body) if request.content_type in ('', FORM_TYPE) else {}
        except ValueError:
            return web.Response(status=400, text="too many fields in the sign-in form")
        try:
            identity = await self._authenticate(request, data)
        except LoginRefused as e:
            raise web.HTTPFound(self._url('/login?' + urllib.parse.urlencode({'error': e.code})))
        except PoolError:
            raise web.HTTPFound(self._url('/login'))
        response = web.HTTPFound(self._url('/projects'))
        S.set_cookie(response, identity, self.cfg.secret, secure=self._secure(request), path=self.cfg.cookie_path)
        raise response

    async def logout(self, request):
        """Clears the session cookie (a stale cookie of a previous mode too); in proxy mode the
        browser is sent to ``logout_url`` (the logout location or handler of the proxy, followed
        as it is written: it is not a page of this site) when there is one."""
        target = self.cfg.auth.proxy.logout_url if self.proxy_mode else ''
        if strip_base(request.path, self.cfg.base_path).startswith('/api/'):
            response = web.json_response({'ok': True, 'logout_url': target})
        else:
            response = web.HTTPFound(target or self._url('/login'))
        S.clear_cookie(response, path=self.cfg.cookie_path)
        if isinstance(response, web.HTTPException):
            raise response
        return response

    async def projects_page(self, request):
        if not request.get(IDENTITY_KEY):
            raise web.HTTPFound(self._url('/login'))
        return aiohttp_jinja2.render_template('projects.html', request, self._page_context(request))

    async def open_page(self, request):
        if not request.get(IDENTITY_KEY):
            raise web.HTTPFound(self._url('/login'))
        if self._exam_binding(request[IDENTITY_KEY]) is not None:
            raise web.HTTPFound(self._url('/projects'))      # a student in an exam: the exam projects start by themselves
        return aiohttp_jinja2.render_template('open.html', request, self._page_context(request))

    async def watch_page(self, request):
        """Instructors: every running project of the pool with its last evaluation."""
        if not request.get(IDENTITY_KEY):
            raise web.HTTPFound(self._url('/login'))
        if request[IDENTITY_KEY].role != ROLE_INSTRUCTOR:
            raise web.HTTPForbidden(text="instructors only")
        return aiohttp_jinja2.render_template('watch.html', request, self._page_context(request))

    async def pool_page(self, request):
        """Instructors: the hosts of the pool with their state, and the actions of sre-web-tool
        (but add / remove)."""
        if not request.get(IDENTITY_KEY):
            raise web.HTTPFound(self._url('/login'))
        if request[IDENTITY_KEY].role != ROLE_INSTRUCTOR:
            raise web.HTTPForbidden(text="instructors only")
        return aiohttp_jinja2.render_template('pool.html', request, self._page_context(request))

    async def history_page(self, request):
        """Administrators: the connection log, read from its database (``[access_log.database]``;
        the page says so when none is configured), in three views: the sessions, the events, the
        statistics of a period.  The event select lists every event but, in proxy mode, those of
        the login page (never logged there)."""
        if not request.get(IDENTITY_KEY):
            raise web.HTTPFound(self._url('/login'))
        if not request[IDENTITY_KEY].administrator:
            raise web.HTTPForbidden(text="administrators only")
        events = [e for e in ALL_EVENTS if not (self.proxy_mode and e in LOGIN_EVENTS)]
        return aiohttp_jinja2.render_template('history.html', request, self._page_context(
            request, history_database=self.access.history is not None, events=events))

    async def archives_page(self, request):
        """Instructors: the archives of the evaluations of the pool, read from the database
        (``[archives]`` + ``[access_log.database]``; the page says so when none is configured):
        the evaluations found by the filters, the detail of one, the lab summary."""
        if not request.get(IDENTITY_KEY):
            raise web.HTTPFound(self._url('/login'))
        if request[IDENTITY_KEY].role != ROLE_INSTRUCTOR:
            raise web.HTTPForbidden(text="instructors only")
        # the Moodle servers ([moodle]) are named to an instructor's Archives page only, with the
        # one policy that lets a page reach them: both after the two refusals above
        moodle = self.archives is not None and self.cfg.moodle.enabled
        response = aiohttp_jinja2.render_template('archives.html', request, self._page_context(
            request, archives_database=self.archives is not None,
            archive_files=self.archives is not None and self.archive_files is not None,
            moodle_servers=json.dumps(self.cfg.moodle.servers) if moodle else '',
            moodle_files=moodle and self.cfg.moodle.files))
        if moodle:
            response.headers['Content-Security-Policy'] = self.csp_archives
        return response

    async def groups_page(self, request):
        """Instructors: the user groups (the departments and the groups of the directory, the
        custom groups of the database), the members of each, the editing of the custom ones; the
        page says what is not configured."""
        if not request.get(IDENTITY_KEY):
            raise web.HTTPFound(self._url('/login'))
        if request[IDENTITY_KEY].role != ROLE_INSTRUCTOR:
            raise web.HTTPForbidden(text="instructors only")
        return aiohttp_jinja2.render_template('groups.html', request, self._page_context(
            request, groups_directory=self.memberships.directory is not None,
            groups_database=self.memberships.store is not None))

    async def exams_page(self, request):
        """Instructors: the exams (scheduled, running, past), the form of a new one, the detail
        of one with its students and the actions during the exam; the page says what is not
        configured (the database holding the exams, a mode without stable logins)."""
        if not request.get(IDENTITY_KEY):
            raise web.HTTPFound(self._url('/login'))
        if request[IDENTITY_KEY].role != ROLE_INSTRUCTOR:
            raise web.HTTPForbidden(text="instructors only")
        exams = self.cfg.exams
        return aiohttp_jinja2.render_template('exams.html', request, self._page_context(
            request, exams_database=self.exams.store is not None,
            exams_available=self.cfg.auth.mode != AUTH_ANONYMOUS,
            exam_defaults={'lead': exams.lead / 60, 'pre_start': exams.pre_start / 60,
                           'eval_interval': exams.eval_interval, 'host_lead': exams.host_lead / 60,
                           'host_release': exams.host_release / 60}))

    async def project_page(self, request):
        if not request.get(IDENTITY_KEY):
            raise web.HTTPFound(self._url('/login'))
        try:
            host, rln, identity = self._target(request)
        except ExamRefusal:
            raise web.HTTPFound(self._url('/projects'))      # the exam bar of the Projects page says why
        except PoolError as e:
            # a student who took part in the project until a moment ago (removed, the sharing
            # stopped): back to their projects rather than "not your project"
            match = request.match_info
            if e.status == 403 and self.sharing.recently_out(request[IDENTITY_KEY].login, match['host'], match['rln']):
                raise web.HTTPFound(self._url('/projects'))
            raise
        return aiohttp_jinja2.render_template('project.html', request, self._page_context(
            request, host=host.name, rln=rln, api_base=f"/api/projects/{host.name}/{urllib.parse.quote(rln)}"))

    async def i18n_catalog(self, request):
        lang = request.match_info['lang']
        if lang not in self.cfg.languages:
            raise web.HTTPNotFound()
        return web.json_response(catalog(lang, self.localedirs), headers={'Cache-Control': 'max-age=3600'})

    async def site_logo(self, request):
        """The institution's logo (``[site] logo``), next to the SRE logo on every page, the
        login page included: no session needed."""
        if not self.cfg.site.logo:
            raise web.HTTPNotFound()
        return web.FileResponse(self.cfg.site.logo, headers={'Cache-Control': 'max-age=3600'})

    # -- session API ----------------------------------------------------------------------------

    async def api_me(self, request):
        identity = request.get(IDENTITY_KEY)
        return web.json_response({'identity': identity.to_dict() if identity else None, 'auth_mode': self.cfg.auth.mode,
                                  'languages': self.cfg.languages})

    async def api_login(self, request):
        body = await self._small_body(request, LOGIN_BODY_LIMIT)
        if body is None:
            return self._login_too_large(request)
        try:
            data = json.loads(body.decode('utf-8'))
        except (ValueError, RecursionError):        # no JSON, not UTF-8, nested too deep
            return json_error(400, "a JSON body is expected")
        identity = await self._authenticate(request, data if isinstance(data, dict) else {})
        response = web.json_response({'identity': identity.to_dict()})
        S.set_cookie(response, identity, self.cfg.secret, secure=self._secure(request), path=self.cfg.cookie_path)
        return response

    async def api_language(self, request):
        identity = self._require_identity(request)
        try:
            data = await request.json()
        except ValueError:
            return json_error(400, "a JSON body is expected")
        language = self._check_language(str((data or {}).get('language', '')))
        identity = replace(identity, language=language)
        response = web.json_response({'identity': identity.to_dict()})
        S.set_language_cookie(response, language, secure=self._secure(request), path=self.cfg.cookie_path)
        if not self.proxy_mode:       # the session cookie carries the language; proxy mode has none
            S.set_cookie(response, identity, self.cfg.secret, secure=self._secure(request), path=self.cfg.cookie_path,
                         issued_at=request.get(S.SESSION_IAT_KEY))     # the session keeps its date: it never slides
        return response

    async def api_theme(self, request):
        """The theme of the pages of this browser (the select of the top bar, ``theme.js``): kept
        in a cookie as the language is, and asked of no identity (the sign-in page offers the
        choice too; the cookie says nothing of anybody)."""
        try:
            data = await request.json()
        except ValueError:
            return json_error(400, "a JSON body is expected")
        theme = data.get('theme') if isinstance(data, dict) else None
        if not isinstance(theme, str) or theme not in S.THEMES:
            return json_error(400, f"theme must be one of {', '.join(S.THEMES)}")
        response = web.json_response({'theme': theme, 'media': S.THEME_MEDIA[theme]})
        S.set_theme_cookie(response, theme, secure=self._secure(request), path=self.cfg.cookie_path)
        return response

    # -- labs, pool, projects -------------------------------------------------------------------

    async def api_labs(self, request):
        """The lab tree; ``?all=1`` (instructors) the exam-only labs too; a student in an exam
        gets its labs alone (nothing from a browser outside its networks, nothing once over)."""
        identity = self._require_identity(request)
        if request.query.get('all', '') in ('1', 'true'):
            self._require_instructor(request)
            return web.json_response(self._savable_marks(identity, await self.pool.labs(identity, all_labs=True)))
        binding = self._exam_binding(identity)
        if binding is not None:
            exam, member, phase = binding
            if phase not in START_PHASES or not self.exams.address_allowed(exam, self.access.address(request)):
                return web.json_response([])
            titles = await self._lab_titles(exam)
            return web.json_response([{'name': l.lab, 'title': titles.get(l.lab), 'kind': LAB_KIND_LAB,
                                       'sort': LAB_SORT_NAME} for l in exam.labs_of(identity.login)])
        return web.json_response(self._savable_marks(identity, await self.pool.labs(identity)))

    def _savable_marks(self, identity: Identity, labs: list) -> list:
        """The lab list *labs* as *identity* gets it: the mark of the labs whose projects may be
        saved and restored (``LAB_SAVE_RESTORE_KEY``) is kept for a user the site lets save a
        project (``SaveRoutes.shown_to``: a site with the saved projects, a personal account),
        and left out for the others: there the mark promises a Save button they do not have.
        The list of the pool is shared and cached: never changed, copied."""
        if self.saves.shown_to(identity):
            return labs
        return [{key: value for key, value in entry.items() if key != LAB_SAVE_RESTORE_KEY} for entry in labs]

    # -- the pool: sre-web-tool with the admin token; the listing and the actions (not add /
    # remove) for the instructors too (the Pool page) ---------------------------------------

    def _is_admin(self, request) -> bool:
        """The administration token (``[admin] token`` of web.toml), from the loopback unless
        ``listen_any``; every admin call is logged with its source."""
        token = self.cfg.admin.token
        scheme, _, given = request.headers.get('Authorization', '').partition(' ')
        if not token or scheme.lower() != 'bearer' or not S.same_secret(given.strip(), token):
            return False
        if not self.cfg.admin.listen_any and request.remote not in ('127.0.0.1', '::1'):
            log.warning("admin call from %s refused (admin.listen_any is false)", request.remote)
            return False
        log.info("admin %s %s from %s", request.method, request.path, request.remote)
        return True

    def _require_pool_access(self, request) -> Identity | None:
        """The admin token (sre-web-tool) or an instructor's session (the Pool page): ``None``
        for the token, the identity otherwise."""
        if self._is_admin(request):
            return None
        if request.headers.get('Authorization'):
            raise PoolError(401, "bad administration token")
        identity = self._require_identity(request)
        if identity.role != ROLE_INSTRUCTOR:
            raise PoolError(403, "instructors only")
        return identity

    def _require_admin(self, request):
        if not self._is_admin(request):
            raise PoolError(401, "bad administration token" if request.headers.get('Authorization')
                            else "the administration token is required")

    async def api_pool(self, request):
        self._require_pool_access(request)
        return web.json_response(self.pool.summary())

    async def api_pool_status(self, request):
        self._require_pool_access(request)
        if not self.manager:
            return web.json_response({})
        # ... and how many hints of the students are remembered (hinttransfer.py): numbers, where
        # they are kept and whether they could be written, never a login, a lab nor a question
        return web.json_response({**self.manager.status(), HS.STATUS_KEY: self.hints.status()})

    async def api_pool_forget_hints(self, request):
        """``sre-web-tool forget-hints``: the hints the students took, which the portal remembers
        to pass them on to their other projects of the same lab, are forgotten: all of them
        (``{"all": true}``), or those of the students ``logins`` and / or of the lab files
        ``labs``.  The admin token only.  The answer counts the levels forgotten; their number
        alone goes into the connection log.  What a project that still runs holds is learnt
        again at once: this is for the hints of the projects that are closed."""
        self._require_admin(request)
        try:
            body = await request.json()
        except ValueError:
            return json_error(400, "a JSON body is expected")
        try:
            logins, labs = HS.parse_forget(body)
        except ValueError as e:
            return json_error(400, str(e))
        forgotten = await self.hints.forget(logins=logins, labs=labs)
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(action='forget_hints', count=forgotten, logins=len(logins), labs=len(labs))
        log.info("hints: %d level(s) forgotten (%s)", forgotten,
                 f"{len(logins)} student(s), {len(labs)} lab(s)" if logins or labs else "everything")
        return web.json_response({HS.ANSWER_FORGOTTEN: forgotten})

    async def api_pool_costs(self, request):
        """What a project of each lab costs a host, as the pool learned it (``Pool.costs_view``):
        the lab costs of the Open page (the columns beside the labs, the costs table),
        ``sre-web-tool costs``."""
        self._require_pool_access(request)
        return web.json_response(self.pool.costs_view())

    async def api_pool_add(self, request):
        self._require_admin(request)
        try:
            body = await request.json()
        except ValueError:
            return json_error(400, "a JSON body is expected")
        try:
            host = host_config_from_dict(body if isinstance(body, dict) else {}, "host")
        except ConfigError as e:
            return json_error(400, str(e))
        self.pool.add_host(host)
        return web.json_response(self._host_row(host.name), status=201)

    async def api_pool_remove(self, request):
        self._require_admin(request)
        name = request.match_info['name']
        self.pool.remove_host(name, force=request.query.get('force', '') in ('1', 'true'))
        return web.json_response({'ok': True, 'removed': name})

    async def api_pool_action(self, request):
        """``enable`` / ``disable`` / ``wake`` / ``poweroff`` / ``drain`` / ``restart`` a host, or
        ask for a ``preload`` of the Docker images on it (it then waits for its turn: the portal
        lets a few hosts preload at a time), or have it remove now the images no lab uses any
        more (``prune-images``: nothing is downloaded, no turn), or set its ``priority`` (a JSON body
        ``{"priority": "group:order"}``; ``Pool.set_priority``: the lowest one is used first), or the share
        of it the projects may fill (``usable-capacity``, a JSON body ``{"total_usable_capacity": N}``,
        a percentage, the key being ``USABLE_CAPACITY_KEY``; ``Pool.set_total_usable_capacity``), or let it ask
        for its own drain or not (``allow-local-drain`` / ``forbid-local-drain``: ``sre set-drain``
        on the host; ``enable`` cancels that drain too): the commands
        of sre-web-tool and the buttons of the Pool page (which has no Restart button: the tool
        alone offers it); the answer is the updated row."""
        identity = self._require_pool_access(request)
        name, action = request.match_info['name'], request.match_info['action']
        if action == 'priority':
            try:
                body = await request.json()
            except ValueError:
                return json_error(400, "a JSON body is expected")
            try:
                priority = check_priority(body.get('priority') if isinstance(body, dict) else None, "priority")
            except ConfigError as e:
                return json_error(400, str(e))
            self.pool.set_priority(name, priority)
            logged = request.get(ACCESS_KEY)      # the admin line of the connection log: the value asked
            if logged is not None:
                logged['priority'] = str(priority)
        elif action == 'usable-capacity':
            try:
                body = await request.json()
            except ValueError:
                return json_error(400, "a JSON body is expected")
            try:
                percent = check_usable_capacity(body.get(USABLE_CAPACITY_KEY) if isinstance(body, dict) else None,
                                                USABLE_CAPACITY_KEY)
            except ConfigError as e:
                return json_error(400, str(e))
            self.pool.set_total_usable_capacity(name, percent)
            logged = request.get(ACCESS_KEY)
            if logged is not None:
                logged[USABLE_CAPACITY_KEY] = percent
        elif action == 'enable':
            self.pool.set_enabled(name, True)
            if self.manager is not None:
                # the drain the host asked for itself (`sre set-drain` there) is cancelled on its agent
                await self.manager.cancel_local_drain(name)
        elif action == 'disable':
            self.pool.set_enabled(name, False)
        elif action == 'wake':
            await self.manager.wake(name, "requested")
        elif action == 'poweroff':
            await self.manager.power_off(name, "requested")
        elif action == 'restart':
            await self.manager.restart(name, "requested")
        elif action == 'preload':
            await self.manager.request_preload(name, "requested")
        elif action == 'prune-images':
            await self.manager.request_prune(name, "requested")
        elif action == 'drain':
            self.pool.set_drain(name, True)
            log.info("host %s draining: no new project, power off when empty", name)
        elif action in ('allow-local-drain', 'forbid-local-drain'):
            await self.manager.set_local_drain_allowed(name, action == 'allow-local-drain')
        else:
            return json_error(404, f"unknown action {action}")
        log.info("pool: %s %s by %s", action, name, identity.login if identity else "the admin token")
        return web.json_response(self._host_row(name))

    async def api_pool_reset_settings(self, request):
        """The priority and the ``total_usable_capacity`` of every host back to the values of
        the configuration (``Pool.reset_settings``): the *Reset to initial settings* button of
        the Pool page, ``sre-web-tool reset-settings``.  The answer names the hosts that
        changed; their number is in the ``admin`` line of the connection log."""
        identity = self._require_pool_access(request)
        changed = self.pool.reset_settings()
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged['hosts'] = len(changed)
        log.info("pool: settings reset by %s", identity.login if identity else "the admin token")
        return web.json_response({'reset': changed})

    def _host_row(self, name: str) -> dict:
        return next((row for row in self.pool.summary() if row['name'] == name), {'name': name})

    async def api_pool_close_inactive(self, request):
        """``sre-web-tool close-inactive-labs``: the web projects of every reachable host whose
        owner has not acted for ``inactive`` seconds (``closeinactive.select``: neither the
        instructors' projects nor the exam ones unless ``instructors`` / ``exams``) are closed
        by a job in the background, as the Watch page closes a selection (``BulkClose``, in the
        name of ``TOOL_IDENTITY``: the evaluation the lab asks for, then the stop); 202 with the
        job, which ``GET`` reads back.  ``dry_run``: nothing closed, 200.  The answer lists the
        projects selected, those kept with their reason, the number of the active ones and the
        hosts not asked (unreachable).  The admin token only; 409 while the previous job runs."""
        self._require_admin(request)
        try:
            body = await request.json()
        except ValueError:
            return json_error(400, "a JSON body is expected")
        try:
            inactive, instructors, exams, dry_run = CI.parse_body(body)
        except ValueError as e:
            return json_error(400, str(e))
        running = self.bulk_close.job_of(TOOL_IDENTITY.login)
        if not dry_run and running is not None and running.running:
            raise PoolError(409, "the previous close of inactive projects is still running")
        rows = await self.pool.projects_of(TOOL_IDENTITY, all_projects=True)
        selected, kept, active = CI.select(rows, inactive_s=inactive, instructors=instructors, exams=exams,
                                           exam_hosts=self.pool.exam_hosts(), closing=self.bulk_close.closing())
        job = None
        if not dry_run and selected:
            job = self.bulk_close.start(TOOL_IDENTITY, [(e[CI.KEY_HOST], e[CI.KEY_RLN]) for e in selected])
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(count=len(selected), kept=len(kept), inactive=int(inactive), instructors=int(instructors),
                          exams=int(exams), dry_run=int(dry_run))
        log.info("pool: %d inactive project(s) %s, %d kept (%s s, instructors %s, exams %s)", len(selected),
                 "selected (dry run)" if dry_run else "to close", len(kept), int(inactive), instructors, exams)
        return web.json_response({CI.ANSWER_SELECTED: selected, CI.ANSWER_KEPT: kept, CI.ANSWER_ACTIVE: active,
                                  CI.ANSWER_UNREACHABLE: self.pool.unreachable_hosts(),
                                  CI.ANSWER_JOB: job.to_dict() if job is not None else None},
                                 status=202 if job is not None else 200)

    async def api_pool_close_inactive_status(self, request):
        """The job of the last ``POST /api/pool/close-inactive`` (null when none, or kept longer
        than ``bulkclose.CLOSE_KEEP``): what ``sre-web-tool close-inactive-labs`` waits on."""
        self._require_admin(request)
        job = self.bulk_close.job_of(TOOL_IDENTITY.login)
        return web.json_response({CI.ANSWER_JOB: job.to_dict() if job is not None else None})

    # -- the group priorities: hosts associated with users and user groups (the *Group priority*
    # button of the Pool page, ``sre-web-tool group-priorities`` / ``remove-group-priorities``).
    # They name logins and groups: every route is for the instructors and the admin token ------

    async def api_group_priorities(self, request):
        """The associations of the pool (``Pool.group_priorities``), in the order they were made."""
        self._require_pool_access(request)
        return web.json_response({'group_priorities': self.pool.group_priorities.to_list()})

    async def _group_priority_spec(self, request, kept=()) -> dict:
        """What the body of a request says of an association (``parse_group_priority``: 400);
        *kept*: the hosts it already lists, accepted even when they left the pool.  Never with
        ``auth.mode = "anonymous"`` (409): the guests have neither a login known in advance
        nor a group, so an association could only close hosts to all of them."""
        if self.cfg.auth.mode == AUTH_ANONYMOUS:
            raise PoolError(409, "group priorities need personal accounts")
        try:
            body = await request.json()
        except ValueError:
            raise PoolError(400, "a JSON body is expected")
        try:
            return parse_group_priority(body, set(self.pool.hosts), kept)
        except ValueError as e:
            raise PoolError(400, str(e))

    def _group_priority(self, request):
        entry = self.pool.group_priorities.get(request.match_info['id'])
        if entry is None:
            raise PoolError(404, "unknown group priority")
        return entry

    @staticmethod
    def _log_group_priority(request, action: str, **fields):
        logged = request.get(ACCESS_KEY)      # the admin line of the connection log
        if logged is not None:
            logged.update(action=action, **fields)

    async def api_group_priority_create(self, request):
        """A new association: ``{"logins": [...], "groups": [...], "hosts": [...], "restricted":
        bool}`` (the groups as keys ``kind:name``; ``restricted``: the hosts take nobody else)."""
        identity = self._require_pool_access(request)
        spec = await self._group_priority_spec(request)
        entry = self.pool.add_group_priority(spec, identity.login if identity else '')
        self._log_group_priority(request, 'group_priority_add', group_priority=entry.id, hosts=len(entry.hosts),
                                 restricted=entry.restricted)
        return web.json_response(entry.to_dict(), status=201)

    async def api_group_priority_update(self, request):
        """The users, the hosts and the reservation of an association replaced by those of
        the body (the same as for a new one)."""
        self._require_pool_access(request)
        current = self._group_priority(request)
        spec = await self._group_priority_spec(request, kept=current.hosts)
        entry = self.pool.update_group_priority(current.id, spec)
        self._log_group_priority(request, 'group_priority_change', group_priority=entry.id, hosts=len(entry.hosts),
                                 restricted=entry.restricted)
        return web.json_response(entry.to_dict())

    async def api_group_priority_delete(self, request):
        self._require_pool_access(request)
        entry = self._group_priority(request)
        self.pool.remove_group_priorities([entry.id])
        self._log_group_priority(request, 'group_priority_remove', group_priority=entry.id)
        return web.json_response({'removed': [entry.id]})

    async def api_group_priorities_clear(self, request):
        """Every association removed (``sre-web-tool remove-group-priorities --all``, the
        *Remove all* button): the ids of those that were there."""
        self._require_pool_access(request)
        removed = self.pool.remove_group_priorities()
        self._log_group_priority(request, 'group_priority_remove_all', count=len(removed))
        return web.json_response({'removed': [entry.id for entry in removed]})

    async def _placement_groups(self, identity: Identity) -> list:
        """The canonical keys of the user groups of *identity*, for the placement of their new
        project among the hosts associated with users and groups (``Pool.pick(groups=)``).
        Nothing is asked while the pool has no association.  The groups are read again when
        stale by one task the starts share, each waiting ``placement_groups_wait`` seconds at
        most for it: with a source that is slow or down the project is placed with the groups
        known at that moment (a member may then be placed as anybody else — never the reverse),
        the login and the department of the identity needing no source."""
        if not len(self.pool.group_priorities):
            return []
        task = self._groups_refresh
        if task is None or task.done():
            task = self._groups_refresh = asyncio.ensure_future(self.memberships.refresh())
            task.add_done_callback(_groups_refreshed)
        await asyncio.wait({task}, timeout=self.placement_groups_wait)
        return keys_of(identity, self.memberships)

    async def stop(self):
        """At shutdown: the read of the user groups a start may have left running."""
        task, self._groups_refresh = self._groups_refresh, None
        if task is not None and not task.done():
            task.cancel()
            await asyncio.wait({task})

    async def api_projects(self, request):
        """The caller's running projects on the pool.  A student in an exam sees the exam
        projects alone (nothing from a browser outside its networks); their rows are how the
        portal learns that their exam projects are created (``Exams.observe``: their clock
        starts); the exam projects of an exam over for them stay hidden until closed."""
        identity = self._require_identity(request)
        rows = await self.pool.projects_of(identity)
        if identity.is_instructor:
            return web.json_response(rows)
        await self._note_local(request, identity)
        binding = self._exam_binding(identity)
        if binding is not None:
            exam, member, phase = binding
            address = self.access.address(request)
            if not self.exams.address_allowed(exam, address):
                await self.exams.note_seen(exam, identity.login, address)
                return web.json_response([])
            if await self.exams.observe(exam, identity.login, rows, address=address):
                await self._sync_exam_member(exam, exam.members[identity.login])
        return web.json_response(self.exams.visible_rows(identity.login, identity.group, rows))

    async def api_watch(self, request):
        """Instructors: every project of every reachable host, with its owner and the summary of
        its last archived evaluation (the agents read their archives); from the directory when
        it is readable, the group of the owners the agents know none for and the full name of
        the owners of the Qt GUI projects (``roles.complete_owners``); ``clients`` = the clients
        of the owner on the project, their browsers showing its page and their Qt GUI on its
        host (``clients.annotate_projects``); ``sharing`` = whether it may be shared, is, and
        with how many students, and ``closing`` while a bulk close stops it
        (``SharingRoutes.annotate``)."""
        identity = self._require_instructor(request)
        rows = await self.pool.projects_of(identity, all_projects=True)
        if self.roles is not None:
            await complete_owners(rows, self.roles)
        annotate_projects(rows, self.presence.sockets(), self.pool.gui_users())
        self.shares.annotate(rows)
        await self.memberships.refresh()
        return web.json_response(self.memberships.annotate(rows))

    async def api_watch_clients(self, request):
        """Instructors: who is connected (the Clients view of the Watch page).  ``local``: the
        users in the Qt GUI of a pool host, as the agents report them; ``web``: the browsers
        connected to the portal, one row per browser with its kind and the pages it shows
        (``clients.py``), a project page that leads nowhere any more told by its ``state``
        (the project closed, its host off: a tab may stay open for days on one), from the last
        status of the hosts.  The names and the groups are completed from the directory as for
        ``/api/watch``.  The client addresses (``addrs``) go to the administrators only, as
        those of the History page: the rows of another instructor do not carry the key."""
        identity = self._require_instructor(request)
        local = local_clients(self.pool.gui_users())
        # the sockets are dated by the clock of the presence, the statuses by the monotonic one
        behind = self.presence.clock() - time.monotonic()
        browsers = web_clients(self.presence.sockets(), visit_of=self.access.visits.get,
                               state_of=lambda host, rln, since: page_state(self.pool.status.get(host), rln,
                                                                            since - behind))
        if not identity.administrator:
            for row in browsers:
                del row['addrs']
        if self.roles is not None:
            await complete_owners(local, self.roles, login_key='login')
            await complete_owners(browsers, self.roles, login_key='login')
        await self.memberships.refresh()
        return web.json_response({'local': self.memberships.annotate(local, login_key='login'),
                                  'web': self.memberships.annotate(browsers, login_key='login')})

    async def api_watch_evaluations(self, request):
        """Instructors: the lab summary of the Watch page, every running project of the lab
        ``?lab=`` on every reachable host with the elements of its last archived evaluation (the
        agents read their archives), the groups and the names completed as for ``/api/watch``."""
        identity = self._require_instructor(request)
        lab = request.query.get('lab', '')
        if not lab:
            return json_error(400, "a lab is expected")
        rows = await self.pool.evaluations_of(identity, lab)
        if self.roles is not None:
            await complete_owners(rows, self.roles)
        await self.memberships.refresh()
        return web.json_response(self.memberships.annotate(rows))

    async def _resolve_group(self, filters: dict) -> dict:
        """The ``group`` filter of a History query turned into the ``logins`` of the members of
        that group, of any kind (``accesshistory.resolve_group`` on the fresh memberships);
        ``ValueError`` (a 400) without any source of user groups: the select of the page is
        hidden then."""
        if filters.get('group'):
            if not self.memberships.available:
                raise ValueError("group: no source of user groups is configured")
            await self.memberships.refresh()
            resolve_group(filters, self.memberships)
        return filters

    @staticmethod
    def _group_fields(filters: dict) -> dict:
        """For the answer of a History query filtered by group: the key asked and the number of
        members found (0: the page says the table is empty for that reason)."""
        if not filters.get('group'):
            return {}
        return {'group': filters['group'], 'group_members': len(filters.get('logins') or ())}

    @staticmethod
    def _log_history_filters(logged, filters: dict, *skipped: str):
        """The filters asked on the ``history`` line (``<key>_filter``), but ``UNLOGGED_FILTERS``
        and *skipped*."""
        if logged is not None:
            logged.update({f'{key}_filter': value for key, value in filters.items()
                           if key not in UNLOGGED_FILTERS and key not in skipped})

    async def api_history(self, request):
        """Administrators: a page of the connection log from its database, newest first, with
        the filters of ``accesshistory.parse_filters`` (the group resolved into its members) and
        a cursor for the older pages; the call is a ``history`` line of the log carrying the
        filters asked (``<key>_filter``)."""
        self._require_administrator(request)
        if self.access.history is None:
            return json_error(409, "the connection log has no database ([access_log.database] of web.toml)")
        try:
            filters = await self._resolve_group(parse_filters(request.query))
        except ValueError as e:
            return json_error(400, str(e))
        self._log_history_filters(request.get(ACCESS_KEY), filters)
        try:
            page = await self.access.history.query(filters)
        except HistoryError as e:
            log.warning("access database: a history query failed: %s", e)
            return json_error(503, "the database of the connection log does not answer")
        return web.json_response({**page, 'limit': filters['limit'], **self._group_fields(filters),
                                  'database': self.access.db.status() if self.access.db is not None else None})

    async def api_history_sessions(self, request):
        """Administrators: the Sessions view of the History page.  ``open``: the sessions still
        open, from the portal's memory (the first page only, newest first); ``rows``: the closed
        ones from the database, one per ``session_close`` line, newest first, with the login /
        address prefixes, the group (its members, open sessions included), the time window (on
        the closing time) and the cursor of ``accesshistory.session_filters``.  Without a
        database the open sessions alone (no 409: who is connected now needs none).  A
        ``history`` line with ``view=sessions`` (whatever the answer) and the filters."""
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged['view'] = 'sessions'
        self._require_administrator(request)
        try:
            filters = await self._resolve_group(session_filters(parse_filters(request.query)))
        except ValueError as e:
            return json_error(400, str(e))
        self._log_history_filters(logged, filters, 'event')
        open_sessions = []
        if filters.get('before') is None:
            open_sessions = sorted((session_of_visit(v) for v in self.access.visits.all() if visit_matches(v, filters)),
                                   key=lambda s: s['start'], reverse=True)
        page = {'rows': [], 'more': False}
        if self.access.history is not None:
            try:
                page = await self.access.history.query(filters)
            except HistoryError as e:
                log.warning("access database: a history query failed: %s", e)
                return json_error(503, "the database of the connection log does not answer")
            page['rows'] = [session_of_row(row) for row in page['rows']]
        return web.json_response({**page, 'open': open_sessions, 'limit': filters['limit'], **self._group_fields(filters),
                                  'database': self.access.db.status() if self.access.db is not None else None})

    # -- the archives of the evaluations ---------------------------------------------------------

    def _archives_reader(self):
        """The reader of the archives table, or 409 when the evaluations are not stored."""
        if self.archives is None:
            raise PoolError(409, "the evaluations are not stored in a database ([access_log.database] of web.toml)")
        return self.archives.reader

    @staticmethod
    def _log_archive_filters(request, filters: dict, **extra):
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update({f'{key}_filter': value for key, value in filters.items() if key != 'limit'})
            logged.update(extra)

    async def api_archives(self, request):
        """Instructors: a page of the archives of the evaluations, newest first, with the
        filters of ``archives.parse_archive_filters`` (the newest evaluation of each project by
        default) and a cursor for the older pages; an ``archives`` line of the log with the
        filters asked (``<key>_filter``)."""
        self._require_instructor(request)
        reader = self._archives_reader()
        try:
            filters = parse_archive_filters(request.query)
        except ValueError as e:
            return json_error(400, str(e))
        self._log_archive_filters(request, filters)
        try:
            page = await reader.query(filters)
        except HistoryError as e:
            log.warning("archives database: a query failed: %s", e)
            return json_error(503, "the database of the archives does not answer")
        return web.json_response({**page, 'limit': filters['limit'], 'database': self.archives.status()})

    async def api_archives_summary(self, request):
        """Instructors: the lab summary of the Archives page: the rows of the filters (the
        newest evaluation of each student by default) with their elements, for one lab
        (``lab`` required), at most ``MAX_SUMMARY_ROWS`` (``truncated``); an ``archives`` line
        with ``view=summary``."""
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged['view'] = 'summary'
        self._require_instructor(request)
        reader = self._archives_reader()
        try:
            filters = parse_archive_filters(request.query, default_show=SHOW_STUDENT)
        except ValueError as e:
            return json_error(400, str(e))
        if not filters.get('lab'):
            return json_error(400, "a lab is expected")
        self._log_archive_filters(request, filters)
        if not await self._heavy_acquire():
            return json_error(503, "other reports are being computed, try again in a moment",
                              retry_after=HEAVY_RETRY_AFTER)
        try:
            page = await reader.summary(filters)
        except HistoryError as e:
            log.warning("archives database: a query failed: %s", e)
            return json_error(503, "the database of the archives does not answer")
        finally:
            self._heavy.release()
        return web.json_response({**page, 'limit': MAX_SUMMARY_ROWS, 'database': self.archives.status()})

    async def api_archive(self, request):
        """Instructors: one archived evaluation with its details (the elements with their raw
        titles, the parts, the errors); 404 when unknown."""
        self._require_instructor(request)
        reader = self._archives_reader()
        row_id = request.match_info['id']
        if not row_id.isdigit():
            return json_error(404, "unknown archive")
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged['archive_id'] = int(row_id)
        try:
            row = await reader.get(int(row_id))
        except HistoryError as e:
            log.warning("archives database: a query failed: %s", e)
            return json_error(503, "the database of the archives does not answer")
        if row is None:
            return json_error(404, "unknown archive")
        return web.json_response(row)

    # the archive files themselves ([archives] directory of web.toml: archivefiles.py)

    async def _archive_row(self, request, part: str) -> tuple:
        """``(the archive files, the row)`` for a request of an instructor about the file of one
        row of the archives table: the file name is the row's, never the request's.  409
        without database or directory, 404 for an unknown row; the fields of the
        ``archive_file`` line of the log (``archive_id``, ``part``, ``archive``)."""
        self._require_instructor(request)
        reader = self._archives_reader()
        if self.archive_files is None:
            raise PoolError(409, "the archive files are not available ([archives] directory of web.toml)")
        row_id = request.match_info['id']
        if not (row_id.isascii() and row_id.isdigit()):
            raise PoolError(404, "unknown archive")
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(archive_id=int(row_id), part=part)
        try:
            row = await reader.get(int(row_id))
        except HistoryError as e:
            log.warning("archives database: a query failed: %s", e)
            raise PoolError(503, "the database of the archives does not answer") from None
        if row is None:
            raise PoolError(404, "unknown archive")
        if logged is not None:
            logged['archive'] = row['archive']
        return self.archive_files, row

    async def api_archive_file(self, request):
        """Instructors: the content of the archive file of one row, as ``sre cat`` shows it (the
        data of the lab, the commands run and their outputs, the errors, the answers, the
        grades, the names of the saved files), with where the file was found; an
        ``archive_file`` line of the log.  The file is looked up by its name in ``[archives]
        directory`` at each request: 404 when it is not there, 409 when the portal may not read
        it, 503 while the directory cannot be read."""
        files, row = await self._archive_row(request, 'view')
        try:
            view = await files.view(row['archive'], row.get('rln') or '')
        except ArchiveFileError as e:
            raise PoolError(e.status, e.message, e.retry_after) from None
        return web.json_response({'id': row['id'], **view})

    async def api_archive_file_raw(self, request):
        """Instructors: the archive file of one row itself (``part=raw`` in the log)."""
        files, row = await self._archive_row(request, 'raw')
        try:
            body = await files.raw(row['archive'])
        except ArchiveFileError as e:
            raise PoolError(e.status, e.message, e.retry_after) from None
        return web.Response(body=body, content_type='application/zstd',
                            headers={'Content-Disposition': attachment(row['archive'])})

    async def api_archive_file_saved(self, request):
        """Instructors: one of the files saved in the archive of a row (``?name=``; ``part=saved``
        and ``file`` in the log): what ``sre cat --extract-files`` writes."""
        files, row = await self._archive_row(request, 'saved')
        name = request.query.get('name', '')
        if not name or len(name) > MAX_SAVED_NAME:
            return json_error(400, "the name of a saved file is expected")
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged['file'] = name
        try:
            body = await files.saved(row['archive'], name)
        except ArchiveFileError as e:
            raise PoolError(e.status, e.message, e.retry_after) from None
        return web.Response(body=body, content_type='application/octet-stream',
                            headers={'Content-Disposition': attachment(name)})

    async def api_archives_options(self, request):
        """Instructors: the labs and student groups the table knows (the suggestions of the
        filters of the Archives page)."""
        self._require_instructor(request)
        reader = self._archives_reader()
        try:
            options = await reader.options()
        except HistoryError as e:
            log.warning("archives database: a query failed: %s", e)
            return json_error(503, "the database of the archives does not answer")
        return web.json_response(options)

    async def api_archives_report(self, request):
        """Instructors: the spreadsheet (``sheet``, what ``sre sheet`` gives), the PDF reports
        (``outline``, what ``sre outline`` gives: a zip of the PDFs and their summary) or that
        summary spreadsheet alone (``summary``, what ``sre outline -o`` gives) of the
        evaluations the instructor ticked on the Archives page, built by one agent of the pool
        (``POST /v1/reports/{kind}`` with the rows turned back into records, ``record_of_row``)
        and streamed back as a download whose content type is the portal's (``REPORT_FILES``),
        not that host's.  The body is ``{kind, ids: [row ids], options}``
        (``parse_report_request``); the ticked rows stand for their projects: every evaluation
        of the same projects is taken unless ``all_evaluations`` is false, at most
        ``REPORT_MAX_ROWS`` (413 beyond: narrow the selection).  The PDF reports and their
        summary read the elements of the best evaluation of each student only: with
        ``all_evaluations`` the other evaluations are sent as light records (the columns alone,
        ``ArchiveDatabase.light_report``) and the cap is ``REPORT_MAX_LIGHT_ROWS``.  A ``report``
        line of the log with ``kind``, ``selected``, ``options``, ``count``, ``projects``,
        ``full`` (the records sent with their details) and ``host``, the status being the
        agent's when it answered.

        The host is one of ``Pool.report_hosts``: with ``[archives] report_hosts`` one of the
        hosts the site named, and no other.  Its name goes back in ``REPORT_HOST_HEADER``.  The
        PDF reports asked with their ``manifest`` (the Moodle dialog: the zip then tells whose
        report each PDF is, in the host's words) must give back the digest of
        ``POST /api/archives/report/expected`` (``report_expected``): 409 when the reports
        expected of the records about to be sent are no longer those, and no host is asked."""
        self._require_instructor(request)
        reader = self._archives_reader()
        try:
            data = await request.json()
            kind, ids, options = parse_report_request(data)
            digest = report_expected(data, kind, options)
        except ValueError as e:
            return json_error(400, str(e))
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update({'kind': kind, 'selected': len(ids),
                           'options': ','.join(key for key, value in options.items() if value)})
        if not await self._heavy_acquire():
            return json_error(503, "other reports are being computed, try again in a moment",
                              retry_after=HEAVY_RETRY_AFTER)
        flags = report_flags(options)
        try:
            page = await self._report_page(reader, kind, ids, options)
            changed = (digest is not None and not page['truncated']
                       and await asyncio.to_thread(self._expected, page['records']) != digest)
            body = b'' if page['truncated'] or changed else await asyncio.to_thread(report_body, page['records'], flags)
        except HistoryError as e:
            log.warning("archives database: a query failed: %s", e)
            return json_error(503, "the database of the archives does not answer")
        finally:
            self._heavy.release()
        refusal = self._report_refusal(page)
        if refusal is not None:
            return refusal
        if changed:
            return json_error(409, "the evaluations changed since the reports were described: ask again")
        if len(body) > REPORT_MAX_BODY:
            return json_error(413, "the report is too big: narrow the selection")
        if logged is not None:
            logged.update({'count': page['count'], 'projects': page['projects'], 'full': page['full']})
        identity = request[IDENTITY_KEY]
        content_type, filename = REPORT_FILES[kind]     # the portal's, whatever the host answers
        for host in self.pool.report_hosts(identity)[:REPORT_HOSTS_TRIED]:
            if logged is not None:
                logged['host'] = host.name
            try:
                return await self.relay.forward(request, host, identity, 'POST', f'/reports/{kind}', data=body,
                                                headers={'Content-Type': 'application/json'},
                                                content_type=content_type, filename=filename,
                                                extra=report_host_header(host.name))
            except PoolError as e:
                if request.get(RELAYED_KEY):
                    raise
                log.warning("report %s: the host %s did not answer: %s", kind, host.name, e)
        if self.pool.report_hosts_named:
            raise PoolError(503, "no host named by [archives] report_hosts can build the report now")
        raise PoolError(503, "no host of the pool can build the report now")

    async def _report_page(self, reader, kind: str, ids: list, options: dict) -> dict:
        """The rows of a report of *kind* read and turned back into the records a host is sent:
        ``{records, count, full, projects, truncated, cap, light}`` (*light*: the PDF reports
        and their summary with every evaluation of the projects, whose records other than the
        best ones go without their details; *cap*: the rows the request may expand to).  Under
        the heavy semaphore of the caller; ``HistoryError`` when the database does not answer."""
        light = kind in REPORT_LIGHT_KINDS and options[REPORT_EXPAND_OPTION]
        cap = REPORT_MAX_LIGHT_ROWS if light else REPORT_MAX_ROWS
        if light:
            remaining = kind == 'outline' and options['remaining_time'] and not options['no_timeline']
            page = await reader.light_report(ids, limit=cap, remaining_time=remaining)
        else:
            page = await reader.report_rows(ids, all_evaluations=options[REPORT_EXPAND_OPTION], limit=cap)
            rows = page['rows']
            page = {'records': [record_of_row(row) for row in rows], 'count': len(rows), 'full': len(rows),
                    'projects': len({row.get('rln') for row in rows}), 'truncated': page['truncated']}
        return {**page, 'cap': cap, 'light': light}

    @staticmethod
    def _report_refusal(page: dict):
        """The answer for a selection no report is built of (too many evaluations, none), else
        ``None``."""
        if page['truncated']:
            hint = "" if page['light'] else ", or untick \"every evaluation of the selected projects\""
            return json_error(413, f"more than {page['cap']} evaluations: narrow the selection{hint}")
        if not page['records']:
            return json_error(404, "unknown evaluations")
        return None

    @staticmethod
    def _expected(records: list) -> str:
        return expected_digest(expected_reports(records))

    async def api_archives_report_expected(self, request):
        """Instructors: what the PDF reports of a selection must say, ``{reports, digest}``: per
        student and lab the login, the full name, the e-mail and the result of the best
        evaluation (``expected_reports``), computed by the portal from its own rows, the very
        records a host would be sent for these ``{ids, options}`` (``parse_expected_request``).
        The Moodle dialog takes whom each report is for and the grade from here, and compares
        the manifest of the zip, which is the host's, with it; the ``digest`` goes back with the
        request of the zip.  The refusals of a report (400, 404, 409 without database, 413, 503);
        a ``report`` line of the log with ``kind`` = expected and the ``count`` of reports."""
        self._require_instructor(request)
        reader = self._archives_reader()
        try:
            ids, options = parse_expected_request(await request.json())
        except ValueError as e:
            return json_error(400, str(e))
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update({'kind': REPORT_KIND_EXPECTED, 'selected': len(ids)})
        if not await self._heavy_acquire():
            return json_error(503, "other reports are being computed, try again in a moment",
                              retry_after=HEAVY_RETRY_AFTER)
        try:
            page = await self._report_page(reader, REPORT_MANIFEST_KIND, ids, options)
            reports = [] if page['truncated'] else await asyncio.to_thread(expected_reports, page['records'])
        except HistoryError as e:
            log.warning("archives database: a query failed: %s", e)
            return json_error(503, "the database of the archives does not answer")
        finally:
            self._heavy.release()
        refusal = self._report_refusal(page)
        if refusal is not None:
            return refusal
        if logged is not None:
            logged['count'] = len(reports)
        return web.json_response({'reports': reports, 'digest': expected_digest(reports)})

    async def api_archives_report_disagreement(self, request):
        """Instructors: the page tells that it refused a zip of PDF reports, because the
        manifest written by the host that built it did not agree with what the portal expected
        (``{host, count}``, ``parse_disagreement``; the host as the answer of the report named
        it, a host of the pool).  The portal never reads the zip: this is how the refusal
        reaches its log, as the word of that page (a warning; a ``report`` line with ``kind``
        = disagreement, ``host`` and ``count``).  Nothing else is done: no host is put aside on
        the word of a page."""
        self._require_instructor(request)
        self._archives_reader()
        try:
            host, count = parse_disagreement(await request.json())
            if host not in self.pool.hosts:
                raise ValueError("host: no host of the pool has this name")
        except ValueError as e:
            return json_error(400, str(e))
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update({'kind': REPORT_KIND_DISAGREEMENT, 'host': host, 'count': count})
        log.warning("report: the page of %s refused the PDF reports built by %s: its manifest did not agree with "
                    "the evaluations of the archives table for %d report(s)", request[IDENTITY_KEY].login, host, count)
        return web.json_response({})

    # -- the user groups ----------------------------------------------------------------------------

    def _group_store(self):
        """The store of the custom groups, or 409 when the database is not configured."""
        store = self.memberships.store
        if store is None:
            raise PoolError(409, "the groups are not stored in a database ([access_log.database] of web.toml)")
        return store

    def _directory_status(self) -> dict:
        if self.memberships.directory is not None:
            return self.memberships.directory.status()
        return {'configured': False, 'loaded_at': None, 'error': self.cfg.group_directory_reason, 'people': 0}

    @staticmethod
    def _log_group(request, **fields):
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(fields)

    @staticmethod
    def _groups_db_error(e) -> web.Response:
        log.warning("groups database: %s", e)
        return json_error(503, "the database of the groups does not answer")

    async def _group_body(self, request) -> dict:
        try:
            body = await request.json()
        except ValueError:
            raise PoolError(400, "a JSON body is expected")
        if not isinstance(body, dict):
            raise PoolError(400, "a JSON object is expected")
        return body

    def _check_group_name(self, value) -> str:
        """A name for a custom group: 400 when malformed, 409 when a department or a directory
        group has it (the filters would be ambiguous)."""
        try:
            name = check_group_name(value)
        except ValueError as e:
            raise PoolError(400, str(e))
        if name in self.memberships.names_in_use():
            raise PoolError(409, f"a department or a directory group is named {name!r}")
        return name

    @staticmethod
    def _check_description(value) -> str:
        if value is None:
            return ''
        if not isinstance(value, str):
            raise PoolError(400, "the description must be a string")
        text = value.strip()
        if len(text) > MAX_DESCRIPTION:
            raise PoolError(400, f"the description is limited to {MAX_DESCRIPTION} characters")
        return text

    async def _resync_presentations(self):
        """After a change of the memberships: the connected users get the presentations their
        groups now include them in, or no longer."""
        with contextlib.suppress(Exception):
            await self.presentations.resync(self.presence.logins())

    async def api_groups(self, request):
        """Instructors: every group of every kind (the departments and the directory groups of
        the snapshot, the custom groups of the database) with its size, sorted by kind then name,
        plus the state of the directory read (``?refresh=1`` reads it again) and of the database
        (``null`` without one; the custom groups are missing when it does not answer, said by
        ``database.last_error``)."""
        self._require_instructor(request)
        refresh = request.query.get('refresh', '') in ('1', 'true')
        await self.memberships.refresh(force=refresh)
        groups = self.memberships.directory_groups()
        database = None
        store = self.memberships.store
        if store is not None:
            try:
                groups.extend(g.to_dict() for g in await store.list())
            except HistoryError as e:
                log.warning("groups database: a query failed: %s", e)
            database = store.status()
        groups.sort(key=group_sort_key)
        return web.json_response({'groups': groups, 'directory': self._directory_status(), 'database': database})

    async def api_groups_people(self, request):
        """Instructors: the people of the directory whose login or name contains ``?q=`` (at most
        ``MAX_PEOPLE``, ``more`` when cut), for the Add row of the Groups page; none without a
        directory."""
        self._require_instructor(request)
        await self.memberships.refresh()
        snapshot = self.memberships.snapshot()
        if snapshot is None:
            return web.json_response({'people': [], 'more': False})
        people, more = snapshot.search(request.query.get('q', '').strip())
        return web.json_response({'people': [{'login': p.login, 'fullname': p.fullname, 'group': p.group} for p in people],
                                  'more': more})

    async def api_group(self, request):
        """Instructors: one group with its members (login, full name and department from the
        directory; who added a member of a custom group and when); 404 when unknown."""
        self._require_instructor(request)
        kind, name = request.match_info['kind'], request.match_info['name']
        self._log_group(request, kind=kind, group=name)
        if kind not in KINDS:
            return json_error(404, "unknown group")
        await self.memberships.refresh()
        if kind == KIND_CUSTOM:
            store = self._group_store()
            try:
                group, members = await store.get(name)
            except GroupError as e:
                return json_error(e.status, str(e))
            except HistoryError as e:
                return self._groups_db_error(e)
            rows = [{**self.memberships.person_row(m['login']), 'added_by': m['added_by'], 'added_at': m['added_at']}
                    for m in members]
            return web.json_response({'group': group.to_dict(), 'members': rows})
        snapshot = self.memberships.snapshot()
        logins = snapshot.members_of(kind, name) if snapshot is not None else None
        if logins is None:
            return json_error(404, "unknown group")
        rows = [{**self.memberships.person_row(login), 'added_by': None, 'added_at': None} for login in sorted(logins)]
        return web.json_response({'group': group_dict(kind, name, len(logins)), 'members': rows})

    async def api_group_create(self, request):
        """Instructors: a new custom group (``name``, ``description``); 400 on a bad name, 409 when
        the name is taken (a custom group, a department or a directory group)."""
        identity = self._require_instructor(request)
        store = self._group_store()
        body = await self._group_body(request)
        wanted = body.get('name')
        self._log_group(request, action='create', group=wanted if isinstance(wanted, str) else None)
        await self.memberships.refresh()
        name = self._check_group_name(wanted)
        description = self._check_description(body.get('description'))
        self._log_group(request, group=name)
        try:
            group = await store.create(name, description, identity.login)
        except GroupError as e:
            return json_error(e.status, str(e))
        except HistoryError as e:
            return self._groups_db_error(e)
        await self.memberships.refresh()
        return web.json_response({'group': group.to_dict()}, status=201)

    async def api_group_update(self, request):
        """Instructors: rename a custom group and / or change its description (the keys given)."""
        self._require_instructor(request)
        store = self._group_store()
        name = request.match_info['name']
        body = await self._group_body(request)
        self._log_group(request, action='update', group=name)
        await self.memberships.refresh()
        new_name = None
        if body.get('name') is not None and body.get('name') != name:
            if isinstance(body.get('name'), str):
                self._log_group(request, new_name=body.get('name'))
            new_name = self._check_group_name(body.get('name'))
            self._log_group(request, new_name=new_name)
        description = self._check_description(body['description']) if 'description' in body else None
        try:
            group = await store.update(name, new_name=new_name, description=description)
        except GroupError as e:
            return json_error(e.status, str(e))
        except HistoryError as e:
            return self._groups_db_error(e)
        await self.memberships.refresh()
        await self._resync_presentations()
        return web.json_response({'group': group.to_dict()})

    async def api_group_delete(self, request):
        """Instructors: delete a custom group and its memberships."""
        self._require_instructor(request)
        store = self._group_store()
        name = request.match_info['name']
        self._log_group(request, action='delete', group=name)
        try:
            await store.delete(name)
        except GroupError as e:
            return json_error(e.status, str(e))
        except HistoryError as e:
            return self._groups_db_error(e)
        await self.memberships.refresh()
        await self._resync_presentations()
        return web.Response(status=204)

    async def _source_logins(self, store, source) -> tuple:
        """``(key, logins)`` of the group *source* (a key of any kind) named by an add or a removal
        of members: 400 when not a key, 404 when unknown; a ``HistoryError`` of the database
        propagates."""
        if not isinstance(source, str) or not source.strip():
            raise PoolError(400, "from must be a group key")
        kind, source_name = parse_group_key(source.strip())
        if kind == KIND_CUSTOM:
            try:
                _source_group, members = await store.get(source_name)
            except GroupError:
                raise PoolError(404, "unknown source group")
            return group_key(kind, source_name), sorted(m['login'] for m in members)
        snapshot = self.memberships.snapshot()
        found = snapshot.members_of(kind, source_name) if snapshot is not None else None
        if found is None:
            raise PoolError(404, "unknown source group")
        return group_key(kind, source_name), sorted(found)

    async def api_group_members_add(self, request):
        """Instructors: add ``logins`` to a custom group, or every member of the group ``from``
        (a key); the logins the directory does not know are refused as a whole (400 with
        ``unknown``) when the directory is loaded; ``added`` = the newcomers, ``members`` = the
        size afterwards."""
        identity = self._require_instructor(request)
        store = self._group_store()
        name = request.match_info['name']
        body = await self._group_body(request)
        self._log_group(request, action='add', group=name)
        await self.memberships.refresh()
        if 'from' in body:
            try:
                source, logins = await self._source_logins(store, body['from'])
            except HistoryError as e:
                return self._groups_db_error(e)
            self._log_group(request, source=source)
        else:
            logins = body.get('logins')
            if not isinstance(logins, list) or not all(isinstance(login, str) for login in logins):
                return json_error(400, "logins must be a list of logins")
            logins = [login.strip() for login in logins]
            if len(logins) > MAX_BATCH:
                return json_error(400, f"at most {MAX_BATCH} logins per call")
            bad = [login for login in logins if not is_valid_login(login)]
            if bad:
                return json_error(400, f"invalid login {bad[0]!r}")
            if self.memberships.knows_people():
                known = self.memberships.snapshot().people
                unknown = sorted({login for login in logins if login not in known})
                if unknown:
                    return json_error(400, "unknown logins", unknown=unknown)
        self._log_group(request, count=len(logins))
        try:
            added, members = await store.add_members(name, logins, identity.login)
        except GroupError as e:
            return json_error(e.status, str(e))
        except HistoryError as e:
            return self._groups_db_error(e)
        await self.memberships.refresh()
        await self._resync_presentations()
        return web.json_response({'added': added, 'members': members, 'unknown': []})

    async def api_group_members_remove(self, request):
        """Instructors: remove from a custom group every member who also belongs to the group
        ``?from=`` (a key of any kind; 400 without one, 404 when unknown); ``removed`` = the
        members taken out, ``members`` = the size afterwards."""
        self._require_instructor(request)
        store = self._group_store()
        name = request.match_info['name']
        self._log_group(request, action='remove', group=name)
        await self.memberships.refresh()
        try:
            source, logins = await self._source_logins(store, request.query.get('from'))
            self._log_group(request, source=source)
            removed, members = await store.remove_members(name, logins)
        except GroupError as e:
            return json_error(e.status, str(e))
        except HistoryError as e:
            return self._groups_db_error(e)
        self._log_group(request, count=removed)
        await self.memberships.refresh()
        await self._resync_presentations()
        return web.json_response({'removed': removed, 'members': members})

    async def api_group_member_remove(self, request):
        """Instructors: remove a member from a custom group (404 when not a member)."""
        self._require_instructor(request)
        store = self._group_store()
        name, login = request.match_info['name'], request.match_info['login']
        self._log_group(request, action='remove', group=name, member=login)
        if not is_valid_login(login):
            return json_error(404, f"{login!r} is not a member of {name!r}")
        try:
            await store.remove_member(name, login)
        except GroupError as e:
            return json_error(e.status, str(e))
        except HistoryError as e:
            return self._groups_db_error(e)
        await self.memberships.refresh()
        await self._resync_presentations()
        return web.Response(status=204)

    async def _heavy_acquire(self) -> bool:
        """A slot of the heavy reports (``HEAVY_QUERIES``), waited for ``heavy_wait`` seconds at
        most: ``False`` when none came free (the route answers 503); ``self._heavy.release()``
        once the report is done."""
        try:
            await asyncio.wait_for(self._heavy.acquire(), self.heavy_wait)
        except TimeoutError:
            return False
        return True

    async def api_history_statistics(self, request):
        """Administrators: the Statistics view of the History page (``accessstats``): who
        connected over the period of ``since`` / ``until`` (the last 24 hours by default; the
        login / address prefixes and the group apply) and for how long, per user, student group
        and lab, with the totals, from the rows of the database and the sessions still open.
        409 without a database like the events view.  A ``history`` line with
        ``view=statistics`` and the window resolved (``since_filter`` / ``until_filter``)."""
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged['view'] = 'statistics'
        self._require_administrator(request)
        if self.access.history is None:
            return json_error(409, "the connection log has no database ([access_log.database] of web.toml)")
        try:
            window = statistics_window(await self._resolve_group(parse_filters(request.query)), self.access.clock())
        except ValueError as e:
            return json_error(400, str(e))
        self._log_history_filters(logged, window)
        open_sessions = [session_of_visit(v) for v in self.access.visits.all() if visit_matches(v, window)]
        if not await self._heavy_acquire():
            return json_error(503, "other reports are being computed, try again in a moment",
                              retry_after=HEAVY_RETRY_AFTER)
        try:
            try:
                page = await self.access.history.query(statistics_query(window))
            except HistoryError as e:
                log.warning("access database: a history query failed: %s", e)
                return json_error(503, "the database of the connection log does not answer")
            stats = await asyncio.to_thread(compute_statistics, page['rows'], open_sessions, window['since'],
                                            window['until'])
        finally:
            self._heavy.release()
        return web.json_response({**stats, 'truncated': page['more'], 'limit': MAX_ROWS, **self._group_fields(window),
                                  'database': self.access.db.status() if self.access.db is not None else None})

    def _idle_timeout(self, identity: Identity) -> float:
        return self.cfg.pool.idle_timeout_anonymous if identity.anonymous else self.cfg.pool.idle_timeout_authenticated

    async def api_projects_create(self, request):
        identity = self._require_identity(request)
        try:
            body = await request.json()
        except ValueError:
            return json_error(400, "a JSON body is expected")
        if not isinstance(body, dict) or not isinstance(body.get('lab'), str):
            return json_error(400, "lab is required")
        wanted = body.get('host')             # an instructor's choice ('' = the automatic placement)
        if wanted is not None and not isinstance(wanted, str):
            return json_error(400, "host must be a host name")
        wanted = wanted or None
        # the container engine of the project, an instructor's choice too ('' = the host chooses)
        engine = body.get(START_ENGINE_KEY) or None
        if engine is not None and (not isinstance(engine, str) or engine not in CONTAINER_ENGINES):
            return json_error(400, "engine must be the name of a container engine")
        logged = request.get(ACCESS_KEY)      # the line of the connection log: the lab, the host, the outcome
        if logged is not None:
            logged.update(lab=str(body['lab'])[:256], instructor=bool(body.get('instructor_mode')),
                          debug=bool(body.get('debug_project')))   # not validated yet
            if engine is not None:
                logged.update(engine=engine)
        if (body.get('instructor_mode') or body.get('debug_project')) and identity.role != ROLE_INSTRUCTOR:
            return json_error(403, "instructors only")
        if (wanted or engine) and identity.role != ROLE_INSTRUCTOR:
            return json_error(403, "instructors only")
        # a student in an exam: its labs only, from the pre-start on, one project per lab (two
        # browsers of the student start the same lab); the agent gets the exam object
        binding = None
        if identity.role != ROLE_INSTRUCTOR:
            await self._note_local(request, identity)
            binding = self._exam_binding(identity)
            if binding is not None and logged is not None:
                logged.update(exam=binding[0].id)      # a refused start names the exam too
                if body.get('flavor') is not None:
                    # never taken (below): what a student sent with the start of an exam
                    # project is told to who reads the log
                    logged.update(flavor_ignored=1)
            self._exam_check(request, identity, lab=body['lab'])
        if binding is None:
            return await self._create_project(request, identity, body, wanted, engine, logged, None)
        # One start of an exam lab at a time for a student.  The host lists a project once its
        # start is over, so until then nothing tells a second request (the page loaded again,
        # another browser) that the lab is being started; the start slot of the user only
        # covers `start_interval`, less than a start takes when a class starts at once.  The
        # key is taken before the projects are listed, with nothing awaited in between, and
        # given back when the start has ended: a request that gets the key lists the project
        # of every start that had it before.
        key = (identity.login, body['lab'])
        if key in self._exam_starts:
            return json_error(409, "a project of this lab is being started")
        self._exam_starts.add(key)
        try:
            exam = binding[0]
            running = await self.pool.projects_of(identity)
            # an exam project of this exam: a project of the lab that is none (started before
            # the exam) does not count, the exam starts its own
            if any(normal_lab(row.get('lab_name')) == body['lab']
                   for row in self.exams.exam_rows(exam, identity.login, running)):
                return json_error(409, "a project of this lab is already running")
            member = await self.exams.note_seen(exam, identity.login, self.access.address(request))
            return await self._create_project(request, identity, body, wanted, engine, logged, (exam, member))
        finally:
            self._exam_starts.discard(key)

    async def _create_project(self, request, identity: Identity, body: dict, wanted, engine, logged, exam_member):
        """The start of ``api_projects_create`` once its body and the exam rules are checked:
        the start slot, the payload, the relay.  *exam_member*: ``(exam, member)`` for the exam
        project of a student bound by an exam, else ``None``."""
        # The start slot of the user is taken now (two simultaneous starts of one user are refused)
        # and given back unless a start reached the agent and went past the flavor form: the form
        # of a lab with flavor_form_at_startup is fetched by a start that ends on it, and the
        # student's real start, seconds later, must not be refused; hosts that had no room for
        # the project started nothing (the next one is asked, and when none took it the page
        # tries again by itself); a placement refused by the pool, an agent not answering or a
        # relay broken before the result line cost nothing either (the agent's start lock per
        # user and max_projects still bound that user).
        limit_key = self._limit_key(request, identity)
        wait, previous = self.limiter.take_every('start', limit_key, self.cfg.limits.start_interval)
        if wait:
            return json_error(429, "please wait before starting another project", retry_after=round(wait))
        started = False
        asked = []          # the hosts asked, the last one being the one whose result the page gets
        try:
            payload = {'lab': body['lab'], 'idle_timeout': self._idle_timeout(identity)}
            if engine is not None:
                payload[START_ENGINE_KEY] = engine    # a privileged start on the agent, like the two modes below
            # The answers of the Flavor form of the lab.  Never for an exam project: its flavor
            # is the preset the exam names, else the one the directory of the lab gives it, else
            # the default of the lab.  The start of an exam project is privileged on the agent,
            # where the values a caller gives win over all of those: a student who sent some
            # with the start (no page does, an exam start never asks the form) chose the subject.
            if exam_member is None and isinstance(body.get('flavor'), dict):
                if len(json.dumps(body['flavor']).encode('utf-8')) > MAX_FLAVOR_JSON:
                    return json_error(400, f"the flavor answers are too big (at most {MAX_FLAVOR_JSON} bytes)")
                payload['flavor_json'] = body['flavor']
            if body.get('instructor_mode'):
                payload['instructor_mode'] = True     # an instructor's own project in instructor mode
            if body.get('debug_project'):
                payload['debug_project'] = True       # ... or in debug mode (sre start --debug-web-project)
            if exam_member is not None:
                exam, member = exam_member
                payload['exam'] = exam_payload(exam, member, self.exams.clock())
                preset = exam.flavor_of(identity.login, body['lab'])
                if preset is not None:
                    payload['flavor'] = preset
                payload['idle_timeout'] = self.cfg.exams.close_after    # counted from the end of the exam

            def on_result(obj: dict):
                nonlocal started
                started = obj.get('status') not in (RESULT_FLAVOR_FORM, RESULT_FLAVOR_ERROR, RESULT_FULL)
                if logged is not None:
                    logged.update(result=obj.get('status'), rln=obj.get('running_lab_name'))
                if exam_member is not None and obj.get('status') == RESULT_CREATED and asked \
                        and isinstance(obj.get('running_lab_name'), str):
                    # recorded now, before the page is told of its project (it may ask for it
                    # at once); the clock, the store and the agents follow
                    self.exams.record_started(exam_member[0], identity.login, body['lab'], asked[-1].name,
                                              obj['running_lab_name'])
                    asyncio.ensure_future(self._exam_project_created(exam_member[0], identity))
                if obj.get('status') == RESULT_CREATED and asked:
                    # the hints its student took in other projects of the lab: given now, not at
                    # the next status of the host
                    self.hints.poke(asked[-1].name)

            # the hosts associated with the user or one of their groups first (an instructor
            # naming a host is not placed)
            groups = await self._placement_groups(identity) if wanted is None else ()

            def pick(but: tuple):
                return self.pool.pick(identity, wanted, lab=body['lab'], engine=engine, but=but, groups=groups)

            async def on_host(host, reservation):
                asked.append(host)
                if logged is not None:
                    logged.update(host=host.name, placement=reservation.placement)
                if exam_member is not None:
                    # kept before the start leaves: a project it makes there is the student's
                    # exam project even when its result never reaches the portal
                    await self.exams.note_asked(exam_member[0], identity.login, body['lab'], host.name)

            # a host that has no room for the project says so before it starts anything: the
            # next one is asked in the same answer, unless the instructor named the host
            response, refused = await self.relay.forward_creation(
                request, identity, pick, '/projects', data=json.dumps(payload).encode('utf-8'),
                headers={'Content-Type': 'application/json'}, on_host=on_host, on_result=on_result,
                failover=wanted is None)
            if refused and logged is not None:
                logged.update(no_room=','.join(refused))
            if refused and exam_member is not None:      # they started nothing
                await self.exams.forget_asked(exam_member[0], identity.login, body['lab'], refused)
            if request.get(LEFT_KEY) and logged is not None:
                logged.update(left=1)       # the page left before the end: why nobody is on the project
            return response
        finally:
            if not started:
                self.limiter.give_back('start', limit_key, previous)

    # -- one project -----------------------------------------------------------------------------

    def _path(self, rln: str, suffix: str = '') -> str:
        return f"/projects/{urllib.parse.quote(rln, safe='')}{suffix}"

    async def _relay_json(self, request, method: str, suffix: str = '', *, json_body=None, params=None, timeout=60.0,
                          target: tuple | None = None):
        """Relay a call about the project of the request to the agent of its host; *target* is
        what ``_target(request)`` gave to a handler that checked who asks before reading what
        is asked."""
        host, rln, identity = target if target is not None else self._target(request)
        status, body = await self.relay.json(host, identity, method, self._path(rln, suffix), json=json_body,
                                             params=params, timeout=timeout)
        if status == 204:
            return web.Response(status=204)
        if isinstance(body, dict) and 'host' in body:
            body['host'] = host.name   # as the browser names it, not as the agent calls itself
        return web.json_response(body, status=status)

    async def _exam_project_created(self, exam: Exam, identity: Identity):
        """A start of an exam project ended and was recorded (``Exams.record_started``): the
        student's clock may start with it, the agents are told."""
        try:
            await self.exams.started(exam, identity.login)
            await self._sync_exam_member(exam, exam.members[identity.login])
        except Exception:
            log.exception("exam %d: recording the new project of %s failed", exam.id, identity.login)

    async def api_project_get(self, request):
        return await self._relay_json(request, 'GET')

    async def api_project_close(self, request):
        identity = self._require_identity(request)
        if identity.role != ROLE_INSTRUCTOR:
            binding = self._exam_binding(identity)
            if binding is not None and lab_of_rln(request.match_info['rln']) in binding[0].lab_names(identity.login):
                raise ExamRefusal("an exam project cannot be closed during the exam")
        response = await self._relay_json(request, 'DELETE', timeout=900)
        if response.status < 300:
            # one project less on that host: a start it refused for want of room may pass now
            self.pool.forget_no_room(request.match_info['host'])
            # closed: its sharing ends now (the participants are told), what an instructor
            # decided about it is forgotten
            await self.sharing.project_closed(request.match_info['host'], request.match_info['rln'])
        return response

    async def api_touch(self, request):
        return await self._relay_json(request, 'POST', '/touch')

    async def api_log(self, request):
        return await self._relay_json(request, 'GET', '/log', params={'offset': request.query.get('offset', '0')})

    async def api_data(self, request):
        """The Data of a debug project (the Data tab of its page): the secrets of the lab, for
        the instructors alone.  Refused here on the caller's own session, before anything is
        asked of an agent: a student watching a presentation is relayed under the presenter's
        identity on the routes of ``SPECTATOR_ROUTES``, of which this one is not; the agent
        decides again (the role, the flags, the kind of project).  Never kept by a browser."""
        self._require_instructor(request)
        response = await self._relay_json(request, 'GET', '/data')
        response.headers['Cache-Control'] = 'no-store'
        return response

    async def api_schema(self, request):
        """The drawing of the schema, which the Schema tab reads and draws in the page.  Like
        every file a host answers, it is an SVG download whatever that host says: opened as a
        document, the address shows nothing (``Relay.forward``)."""
        host, rln, identity = self._target(request)
        return await self.relay.forward(request, host, identity, 'GET', self._path(rln, '/schema.svg'),
                                        params=dict(request.query),
                                        content_type='image/svg+xml', filename='schema.svg')

    async def api_schema_pdf(self, request):
        host, rln, identity = self._target(request)
        return await self.relay.forward(request, host, identity, 'GET', self._path(rln, '/schema.pdf'),
                                        params=dict(request.query),
                                        content_type='application/pdf', filename='schema.pdf')

    async def api_answers(self, request):
        if request.content_length and request.content_length > self.cfg.limits.max_answer_bytes:
            return json_error(413, "answers too large")
        try:
            body = await request.json()
        except ValueError:
            return json_error(400, "a JSON body is expected")
        return await self._relay_json(request, 'PUT', '/answers', json_body=body)

    async def api_evaluation(self, request):
        return await self._relay_json(request, 'GET', '/evaluation')

    def _limit_key(self, request, identity: Identity) -> str:
        """The key of the start / evaluation budget of a user: the login, or in anonymous mode
        the client address, since a new pseudonym costs one ``POST /login`` and would otherwise
        come with a fresh budget (the address is the one the login limit counts too)."""
        return identity.login if not identity.anonymous else 'addr:' + self.access.address(request)

    async def api_eval(self, request):
        # who asks, before any budget is touched: the URL names the owner of the project, and
        # that name alone must not let a stranger take the owner's budget (nor leave an entry
        # in the limiter for every name they invent)
        target = self._target(request)
        identity = target[2]
        key = self._limit_key(request, identity)
        owner = running_lab_name_owner(request.match_info['rln'])
        if owner and owner != identity.login and not identity.is_instructor:
            key = owner      # a participant of a shared project evaluates on the owner's budget, as the owner would
        wait = self.limiter.allow_every('eval', key, self.cfg.limits.eval_interval)
        if wait:
            return json_error(429, "please wait before evaluating again", retry_after=round(wait))
        return await self._relay_json(request, 'POST', '/eval', timeout=900, target=target)

    async def api_state(self, request):
        state = request.match_info['state']
        return await self._relay_json(request, 'POST', f"/states/{urllib.parse.quote(state, safe='')}", timeout=900)

    async def api_hints(self, request):
        """One more level of the hints of a question, taken by the student of the project (its
        owner, or a participant of the shared project): body ``{question: <hash>, level: <n>}``,
        relayed as it is.  The agent decides everything (who may, which question, which level,
        the order of the levels) and has ``sre`` write the level; until then no answer of the
        agent, hence none of the portal, holds the text of that level.  The question and the
        level go into the access log.  Who asks is checked before what is asked: somebody who
        is not on the project is answered 403 whatever the body."""
        target = self._target(request)
        try:
            body = await request.json()
        except ValueError:
            return json_error(400, "a JSON body is expected")
        if not isinstance(body, dict):
            return json_error(400, "a JSON object is expected")
        question, level = body.get('question'), body.get('level')
        if not isinstance(question, str) or not question or len(question) > MAX_HINT_QUESTION:
            return json_error(400, "a question is expected")
        if isinstance(level, bool) or not isinstance(level, int) or not 1 <= level <= MAX_HINT_LEVEL:
            return json_error(400, "a level is expected")
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(question=question, level=level)
        response = await self._relay_json(request, 'POST', '/hints', json_body={'question': question, 'level': level},
                                          timeout=120, target=target)
        if response.status == 200:
            # the other projects of this lab of the student take it too (hinttransfer.py): now,
            # not at the next status of the host
            self.hints.poke(target[0].name)
        return response

    async def api_events(self, request):
        host, rln, identity = self._target(request)
        with self._exam_watch(request, identity, host, rln) as watch:
            return await self.relay.websocket(request, host, identity, self._path(rln, '/events'),
                                              upstream=request.get(SPECTATOR_KEY) is None,
                                              grant=self._grant(request), watch=watch)

    async def api_display(self, request):
        return await self._relay_json(request, 'GET', '/display')

    async def api_display_start(self, request):
        return await self._relay_json(request, 'POST', '/display', timeout=60)

    async def api_display_ws(self, request):
        host, rln, identity = self._target(request)
        with self._exam_watch(request, identity, host, rln) as watch:
            # a spectator: the agent filters the RFB client messages (the handshake and the update
            # requests must still reach it, so the frames of the browser are forwarded)
            params = {'readonly': '1'} if request.get(SPECTATOR_KEY) is not None else None
            return await self.relay.websocket(request, host, identity, self._path(rln, '/display/ws'),
                                              protocols=(DISPLAY_SUBPROTOCOL,), params=params,
                                              grant=self._grant(request), watch=watch)

    async def api_terminal(self, request):
        host, rln, identity = self._target(request)
        with self._exam_watch(request, identity, host, rln) as watch:
            device = request.match_info['device']
            params = {k: request.query[k] for k in ('cols', 'rows', 'join', 'private') if k in request.query}
            spectator = request.get(SPECTATOR_KEY) is not None
            if spectator:
                # a spectator only watches a live terminal of the presenter: the agent attaches a
                # read-only client, and nothing typed in the browser is relayed anyway
                if not params.get('join'):
                    raise PoolError(403, "a spectator may only join a terminal")
                params.pop('private', None)
                params['readonly'] = '1'
            return await self.relay.websocket(request, host, identity,
                                              self._path(rln, f"/terminals/{urllib.parse.quote(device, safe='')}"),
                                              protocols=(TERMINAL_SUBPROTOCOL,), params=params, upstream=not spectator,
                                              grant=self._grant(request), watch=watch)

    # -- exams ------------------------------------------------------------------------------------
    # The state lives in ``exams.py`` (the database behind it in ``examstore.py``, the agents
    # told by ``examprojects.py``); here the student's own exam (what their browser shows) and
    # the API of the Exams page of the instructors.

    async def api_exam(self, request):
        """The exam binding the caller now (``null`` for an instructor or a student in none):
        the phase, the instants of the countdowns, the labs, whether their address is allowed;
        ``now`` is the portal's time (the browser computes its offset).  While the student's
        projects are being started, their rows are read here too (the clock starts once every
        lab has one)."""
        identity = self._require_identity(request)
        await self._note_local(request, identity)
        binding = self._exam_binding(identity)
        if binding is None:
            return web.json_response({'now': self.exams.clock(), 'exam': None})
        exam, member, phase = binding
        address = self.access.address(request)
        allowed = self.exams.address_allowed(exam, address)
        member = await self.exams.note_seen(exam, identity.login, address)
        if allowed and phase == PHASE_STARTING:
            rows = await self.pool.projects_of(identity)
            if await self.exams.observe(exam, identity.login, rows, address=address):
                await self._sync_exam_member(exam, member)
            phase = exam.phase(member, self.exams.clock())
        titles = await self._lab_titles(exam) if allowed else {}
        return web.json_response({'now': self.exams.clock(),
                                  'exam': self.exams.student_view(exam, member, phase, address=address, allowed=allowed,
                                                                  titles=titles)})

    async def api_exam_dismiss(self, request):
        """The student has seen the end banner of their exam: the usual pages come back.  Who
        has no record in the exam is answered as for an exam that does not exist."""
        identity = self._require_identity(request)
        exam = self._exam(request)
        try:
            phase = await self.exams.dismiss(exam.id, identity.login)
        except NotAMember:
            raise PoolError(404, NO_SUCH_EXAM)
        except ValueError as e:
            raise PoolError(409, str(e))
        self._log_exam(request, exam=exam.id)
        return web.json_response({'ok': True, 'phase': phase})

    def _exam(self, request) -> Exam:
        exam = self.exams.get(request.match_info['id'])
        if exam is None:
            raise PoolError(404, NO_SUCH_EXAM)
        return exam

    def _exam_store_required(self):
        if self.exams.store is None:
            raise PoolError(409, "the exams are not stored in a database ([access_log.database] of web.toml)")

    @staticmethod
    def _log_exam(request, **fields):
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(fields)

    @staticmethod
    def _exams_db_error(e) -> web.Response:
        log.warning("exams database: %s", e)
        return json_error(503, "the database of the exams does not answer")

    async def _known_labs(self, identity: Identity) -> set | None:
        """The names of the labs of the pool (the exam-only ones included) to check an exam
        against; ``None`` when no host answers (the exam is taken as it is, with a warning)."""
        labs = await self.pool.labs(identity, all_labs=True)
        if not labs:
            log.warning("exams: no host answers the lab list: the labs of the exam are not checked")
            return None
        return {e['name'] for e in labs if e.get('kind') == LAB_KIND_LAB}

    def _exam_summary(self, exam: Exam, now: float | None = None) -> dict:
        now = self.exams.clock() if now is None else now
        return exam.to_dict(now, len(self.exams.members_of(exam)))

    async def _exam_selection(self, exam: Exam, body: dict) -> tuple:
        """``(logins, hosts)`` an action applies to: ``(None, None)`` for everybody, else the
        logins resolved now and the machines named (400 when the selection is malformed, names
        somebody outside the audience, a machine that is not the exam's or one it is closed
        on)."""
        try:
            everybody, logins, groups, hosts = parse_selection(body)
            if everybody:
                return None, None
            chosen = set()
            if logins or groups:
                await self.memberships.refresh()
                chosen = self.exams.resolve(exam, logins, groups)
            self.exams.open_hosts(exam, hosts)
            return chosen, hosts
        except ValueError as e:
            raise PoolError(400, str(e))

    def _host_conflict(self, spec: dict, skip: Exam | None = None):
        """409 when a machine of the definition is held by another exam at that time."""
        conflict = host_conflict(spec, self.exams.listing(), self.exams.clock(), skip=skip)
        if conflict is not None:
            raise PoolError(409, conflict)

    async def _sync_exam(self, exam: Exam, logins: set | None = None):
        """The agents of the exam projects of everybody, or of the students given, told their
        exam object: all at the same time, with one bounded wait (they were told one after
        the other, each awaited)."""
        if self.exam_projects is None:
            return
        members = [exam.members[login] for login in sorted(exam.members if logins is None else logins)
                   if login in exam.members]
        try:
            await self.exam_projects.sync_members(exam, members)
        except Exception:
            log.exception("exam %d: syncing the projects of %d student(s) failed", exam.id, len(members))

    async def api_exams(self, request):
        """Instructors: every exam with its status and the size of its audience."""
        self._require_instructor(request)
        await self.memberships.refresh()
        now = self.exams.clock()
        store = self.exams.store
        return web.json_response({'exams': [self._exam_summary(e, now) for e in self.exams.listing()], 'now': now,
                                  'database': store.status() if store is not None else None})

    async def api_exam_create(self, request):
        identity = self._require_instructor(request)
        self._exam_store_required()
        self._log_exam(request, action='create')
        body = await self._group_body(request)
        try:
            spec = parse_exam(body, cfg=self.cfg.exams, now=self.exams.clock(),
                              known_labs=await self._known_labs(identity), known_hosts=set(self.pool.hosts))
        except ValueError as e:
            raise PoolError(400, str(e))
        self._host_conflict(spec)
        await self.memberships.refresh()
        try:
            exam = await self.exams.create(identity, spec)
        except HistoryError as e:
            return self._exams_db_error(e)
        await self._kick_hosts()
        self._log_exam(request, action='create', exam=exam.id, count=len(self.exams.members_of(exam)),
                       hosts=len(exam.hosts))
        return web.json_response(self._exam_summary(exam), status=201)

    async def api_exam_get(self, request):
        """Instructors: an exam and its students: the ones the portal can name (the explicit
        logins, the members of its groups, those it has seen), each with their phase, their
        clock, their adjustments and their running exam projects."""
        identity = self._require_instructor(request)
        exam = self._exam(request)
        await self.memberships.refresh()
        now = self.exams.clock()
        # one listing of the pool for the two tables: the students' exam projects and those of
        # the Qt GUI on the machines of the exam
        listing = await self.pool.projects_of(identity, all_projects=True) \
            if self.exam_projects is not None or (self.exam_hosts is not None and exam.hosts) else []
        rows = await self.exam_projects.rows_of(exam, identity, listing) if self.exam_projects is not None else {}
        hosts = self.exam_hosts.rows_of(exam, listing, now) if self.exam_hosts is not None else []
        for row in hosts:
            row['sessions'] = [{'login': login, 'fullname': self.memberships.person_row(login).get('fullname', '')}
                               for login in row['sessions']]
        # the sessions the machines report that nothing confirmed: an instructor decides
        claims = self.exam_hosts.claims(exam, now) if self.exam_hosts is not None and exam.hosts else {}
        members = []
        for login in sorted(self.exams.members_of(exam)):
            m = exam.members.get(login)
            connected = self.presence.identity_of(login)
            person = self.memberships.person_row(login)
            group = connected.group if connected is not None else person.get('group', '')
            members.append({'login': login,
                            'fullname': connected.fullname if connected is not None else person.get('fullname', ''),
                            # the keys of every group of the student: Select group… of the page
                            'group': group, 'groups': self.memberships.groups_of(login, group),
                            'connected': connected is not None, 'address': m.address if m is not None else '',
                            'phase': exam.phase(m, now), 'first_seen': m.first_seen if m is not None else None,
                            'started_at': m.started_at if m is not None else None, 'end_at': exam.end_at(m),
                            'allotted': exam.allotted(m), 'elapsed': exam.elapsed(m, now),
                            'ended_at': m.ended_at if m is not None else None,
                            'dismissed_at': m.dismissed_at if m is not None else None,
                            'extra_minutes': m.extra_minutes if m is not None else 0,
                            'local': m.local if m is not None else '',
                            'claims': claims.get(login, []), 'web': bool(m is not None and m.web),
                            'labs': [l.to_dict() for l in exam.labs_of(login)], 'projects': rows.get(login, [])})
        job = self.exam_projects.closing_of(exam) if self.exam_projects is not None else None
        return web.json_response({**self._exam_summary(exam, now), 'members': members, 'now': now,
                                  'closing': job.to_dict() if job is not None else None, 'machines': hosts})

    async def api_exam_update(self, request):
        """Instructors: the definition edited (the keys given replace the current ones; the
        students keep their clocks and adjustments)."""
        identity = self._require_instructor(request)
        self._exam_store_required()
        exam = self._exam(request)
        self._log_exam(request, action='update', exam=exam.id)
        body = await self._group_body(request)
        try:
            known = await self._known_labs(identity) if 'labs' in body else None
            spec = parse_exam(body, cfg=self.cfg.exams, now=self.exams.clock(), known_labs=known, current=exam,
                              known_hosts=set(self.pool.hosts))
        except ValueError as e:
            raise PoolError(400, str(e))
        self._host_conflict(spec, skip=exam)
        await self.memberships.refresh()
        exam = await self.exams.update(exam.id, spec, resume='end_before' in body or 'duration' in body)
        await self._sync_exam(exam)
        await self._kick_hosts()
        self._log_exam(request, action='update', exam=exam.id, count=len(self.exams.members_of(exam)),
                       hosts=len(exam.hosts))
        return web.json_response(self._exam_summary(exam))

    async def api_exam_delete(self, request):
        """Instructors: the exam deleted; its projects become normal projects, or are closed
        with ``?close=1``; its file is taken off its machines either way (their exam projects
        left as plain ones, or stopped)."""
        self._require_instructor(request)
        exam = self._exam(request)
        self._log_exam(request, action='delete', exam=exam.id)
        closed, closing, count = 0, None, 0
        close = request.query.get('close', '') in ('1', 'true')
        if self.exam_projects is not None:
            if close:
                job = await self.exam_projects.close(exam, set(exam.members))   # goes on after the deletion
                closed, closing, count = job.closed, job.to_dict(), job.total
            else:
                await self.exam_projects.release(exam)
        if self.exam_hosts is not None:
            await self.exam_hosts.release(exam, close)      # in the background too
        await self.exams.delete(exam.id)
        self._log_exam(request, action='delete', exam=exam.id, count=count, hosts=len(exam.hosts))
        return web.json_response({'ok': True, 'closed': closed, 'closing': closing})

    async def api_exam_end(self, request):
        """Instructors: the exam over now, for everybody (no selection) or for the students and
        the machines selected."""
        self._require_instructor(request)
        exam = self._exam(request)
        self._log_exam(request, action='end', exam=exam.id)
        body = await self._group_body(request)
        logins, hosts = (None, None) if not body else await self._exam_selection(exam, body)
        exam = await self.exams.end_now(exam.id, logins, hosts)
        await self._sync_exam(exam, logins)
        await self._kick_hosts()
        self._log_exam(request, action='end', exam=exam.id, count=len(logins) if logins is not None else 0,
                       hosts=len(hosts) if hosts is not None else 0)
        return web.json_response(self._exam_summary(exam))

    async def api_exam_adjust(self, request):
        """Instructors: minutes added (or taken) to everybody or to the students and the
        machines selected (a machine follows while the exam is on it: minutes granted before
        its release resume the exam there)."""
        self._require_instructor(request)
        exam = self._exam(request)
        self._log_exam(request, action='adjust', exam=exam.id)
        body = await self._group_body(request)
        try:
            minutes = parse_extra_minutes(body.get('extra_minutes'))
        except ValueError as e:
            raise PoolError(400, str(e))
        logins, hosts = await self._exam_selection(exam, body)
        exam = await self.exams.adjust(exam.id, logins, minutes, hosts)
        await self._sync_exam(exam, logins)
        await self._kick_hosts()
        self._log_exam(request, action='adjust', exam=exam.id, minutes=minutes,
                       count=len(logins) if logins is not None else 0, hosts=len(hosts) if hosts is not None else 0)
        return web.json_response(self._exam_summary(exam))

    async def api_exam_place(self, request):
        """Instructors: where the students selected take the exam, when a machine of the exam
        reports a session of theirs that nothing confirmed (``ExamHosts.claims``).  ``place`` =
        ``machine``: each of them that exactly one machine claims takes it there, and their web
        exam projects are closed; ``web``: they take it on the web site, whatever a machine says
        of them from now on.  The answer names those moved (``placed``) and those left where
        they were (``skipped``: no machine claims them, or several do); the log names nobody."""
        self._require_instructor(request)
        exam = self._exam(request)
        self._log_exam(request, action='place', exam=exam.id)
        body = await self._group_body(request)
        place = body.get('place')
        if place not in (PLACE_MACHINE, PLACE_WEB):
            raise PoolError(400, f'place must be "{PLACE_MACHINE}" or "{PLACE_WEB}"')
        logins, hosts = await self._exam_selection(exam, body)
        if not logins or hosts:
            raise PoolError(400, "students are placed: select them by their logins or their groups")
        if self.exam_hosts is None or not exam.hosts:
            raise PoolError(400, "this exam is on no machine")
        if place == PLACE_MACHINE:
            placed, skipped = await self.exam_hosts.place_at_machine(exam, logins)
        else:
            placed, skipped = await self.exam_hosts.place_on_web(exam, logins), []
        self._log_exam(request, action='place', exam=exam.id, place=place, count=len(placed), skipped=len(skipped))
        return web.json_response({**self._exam_summary(exam), 'placed': placed, 'skipped': skipped})

    async def api_exam_labs(self, request):
        """Instructors: the labs changed for everybody or for the students selected (their
        browsers start the new ones; the projects of the labs dropped stay, as plain projects)."""
        identity = self._require_instructor(request)
        exam = self._exam(request)
        self._log_exam(request, action='labs', exam=exam.id)
        body = await self._group_body(request)
        try:
            labs = parse_labs(body.get('labs'), await self._known_labs(identity))
        except ValueError as e:
            raise PoolError(400, str(e))
        logins, hosts = await self._exam_selection(exam, body)
        if hosts:
            # the labs of a machine are those of the exam: one file for whoever sits there
            raise PoolError(400, "the labs are changed for students or for everybody, not for a machine")
        exam = await self.exams.set_labs(exam.id, logins, labs)
        await self._sync_exam(exam, logins)
        await self._kick_hosts()
        self._log_exam(request, action='labs', exam=exam.id, count=len(logins) if logins is not None else 0)
        return web.json_response(self._exam_summary(exam))

    async def api_exam_close_projects(self, request):
        """Instructors: the exam projects of everybody or of the students selected closed; the
        exam closed on its machines (all of them, or those selected): their agents stop the
        exam projects of the Qt GUI and remove ``exam.json`` (``machines``: the names closed
        now; the machines table tells when each is done)."""
        self._require_instructor(request)
        exam = self._exam(request)
        self._log_exam(request, action='close', exam=exam.id)
        body = await self._group_body(request)
        logins, hosts = await self._exam_selection(exam, body)
        job = None
        if self.exam_projects is not None and (logins is None or logins):
            job = await self.exam_projects.close(exam, set(exam.members) if logins is None else logins)
        try:
            machines = await self.exams.close_hosts(exam.id, hosts)
        except ValueError as e:
            raise PoolError(400, str(e))
        if machines:
            await self._kick_hosts()
        # 202: the stops run in the background (the detail the page polls carries the progress)
        self._log_exam(request, action='close', exam=exam.id, count=job.total if job is not None else 0,
                       hosts=len(machines))
        return web.json_response({'closed': job.closed if job is not None else 0,
                                  'closing': job.to_dict() if job is not None else None, 'machines': machines},
                                 status=202 if job is not None and job.running else 200)

    # -- presentations ----------------------------------------------------------------------------
    # An instructor's project shown read-only on the browsers of the chosen students: the state
    # lives in ``presentation.py``; here the page of a spectator, the presence sockets of every
    # page, and the API of the presenter's page.

    @staticmethod
    def _watcher(ws: web.WebSocketResponse) -> Watcher:
        async def close(code: int, reason: str):
            await ws.close(code=code, message=reason.encode('utf-8'))
        return Watcher(ws.send_json, close)

    def _presentation(self, request) -> Presentation:
        p = self.presentations.get(request.match_info['id'])
        if p is None:
            raise PoolError(404, "no such presentation")
        return p

    def _presenter_of(self, request) -> tuple:
        """``(identity, presentation)`` of a call reserved to the presenter."""
        identity = self._require_identity(request)
        p = self._presentation(request)
        if identity.login != p.presenter.login:
            raise PoolError(403, "the presenter only")
        return identity, p

    async def present_page(self, request):
        """The project page of a spectator: the same template as ``project_page`` with the
        ``presentation`` context (the browser hides every control and follows the presenter's
        view), shown in an iframe of the student's own page, hence the framing headers."""
        identity = request.get(IDENTITY_KEY)
        if not identity:
            raise web.HTTPFound(self._url('/login'))
        p = self._presentation(request)
        await self.memberships.refresh()
        if not p.includes(identity):
            raise PoolError(403, "not in the audience")
        host = self.pool.host(p.host)
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(host=host.name, rln=p.rln, presenter=p.presenter.login)
        response = aiohttp_jinja2.render_template('project.html', request, self._page_context(
            request, host=host.name, rln=p.rln, api_base=f"/api/projects/{host.name}/{urllib.parse.quote(p.rln)}",
            presentation={'id': p.id, 'presenter': p.presenter.fullname or p.presenter.login}))
        response.headers['Content-Security-Policy'] = self.csp_framed
        response.headers['X-Frame-Options'] = 'SAMEORIGIN'
        return response

    async def api_presence_ws(self, request):
        """The socket every page of a logged-in user keeps open: the portal pushes the start and
        the end of the presentations the user is in.  It also says which browser shows which
        page (the Clients view of the Watch page, ``clients.py``): the page (``?page=``), the
        id the browser keeps (``?client=``), its address and ``User-Agent``; of the frames of
        the browser only ``{"t": "away"}`` / ``{"t": "back"}`` are read (the page is being
        left, it is shown again from the back/forward cache), the others are ignored."""
        identity = self._require_identity(request)
        page = clean_page(request.query.get('page', ''))
        await self.memberships.refresh()        # the groups of the user, for the presentations including them
        ws = web.WebSocketResponse(heartbeat=30.0, max_msg_size=4096)
        await ws.prepare(request)
        watcher = self._watcher(ws)
        socket = self.presence.add(identity, page, watcher, addr=self.access.address(request),
                                   ua=request.headers.get('User-Agent', '')[:MAX_USER_AGENT],
                                   client=clean_client(request.query.get('client', '')))
        try:
            # tell() before resync(): a socket gets what the other pages of the login know, or what
            # none of them was told yet, never both (the first push of a focus is not like the next)
            await self.presentations.tell(identity, watcher)     # the presentation their other pages show
            await self.presentations.resync({identity.login})    # ... or one they were not told of yet
            await self.focuses.tell(identity.login, watcher)     # the focus on them their other pages know of
            await self.focuses.resync({identity.login})          # ... or one they were not told of yet
            await self.exams.resync({identity.login})            # an exam binding them already
            await self.webconfs.tell(identity.login, watcher)    # the web conference their other pages show
            await self.webconfs.resync({identity.login})         # ... or one they were not told of yet
            await self.sharing.tell(identity, watcher)           # the students waiting to join a project of theirs
            async for msg in ws:
                if msg.type in (WSMsgType.ERROR, WSMsgType.CLOSE):
                    break
                if msg.type == WSMsgType.TEXT:
                    socket.away = away_after(msg.data, socket.away)
        finally:
            self.presence.remove(socket)
            with contextlib.suppress(Exception):
                await self.presentations.resync({identity.login})
            with contextlib.suppress(Exception):
                await self.focuses.resync({identity.login})
            with contextlib.suppress(Exception):
                await self.exams.resync({identity.login})
            with contextlib.suppress(Exception):
                await self.webconfs.resync({identity.login})
        return ws

    async def api_presence(self, request):
        """Instructors: the connected users (the audience to choose from), with the keys of
        their groups."""
        identity = self._require_instructor(request)
        await self.memberships.refresh()
        return web.json_response(self.presence.connected(exclude_login=identity.login,
                                                         presentation_of=self.presentations.presentation_id_of,
                                                         groups_of=self.memberships.groups_of_identity,
                                                         webconf_of=self.webconfs.webconf_id_of))

    async def api_presentations(self, request):
        self._require_instructor(request)
        return web.json_response([p.to_dict(self.presence) for p in self.presentations.listing()])

    async def api_presentation_create(self, request):
        identity = self._require_instructor(request)
        try:
            body = await request.json()
        except ValueError:
            return json_error(400, "a JSON body is expected")
        if not isinstance(body, dict):
            return json_error(400, "a JSON object is expected")
        host = self.pool.host(str(body.get('host', '')))
        rln = body.get('rln')
        if not isinstance(rln, str) or running_lab_name_owner(rln) is None:
            return json_error(400, "bad running lab name")
        try:
            audience = parse_audience(body.get('audience'), identity.login)
        except ValueError as e:
            return json_error(400, str(e))
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(host=host.name, rln=rln, audience=audience_size(audience))
        await self.memberships.refresh()
        p = await self.presentations.start(identity, host.name, rln, audience)
        return web.json_response(p.to_dict(self.presence), status=201)

    async def api_presentation_get(self, request):
        identity = self._require_identity(request)
        p = self._presentation(request)
        await self.memberships.refresh()
        if identity.login != p.presenter.login and not p.includes(identity):
            raise PoolError(403, "not in the audience")
        return web.json_response(p.to_dict(self.presence))

    async def api_presentation_audience(self, request):
        identity, p = self._presenter_of(request)
        try:
            body = await request.json()
        except ValueError:
            return json_error(400, "a JSON body is expected")
        try:
            audience = parse_audience((body or {}).get('audience') if isinstance(body, dict) else None, identity.login)
        except ValueError as e:
            return json_error(400, str(e))
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(host=p.host, rln=p.rln, audience=audience_size(audience))
        await self.memberships.refresh()
        p = await self.presentations.set_audience(p.id, audience)
        return web.json_response(p.to_dict(self.presence))

    async def api_presentation_view(self, request):
        """The presenter's view (the active tab, the open terminals...), pushed to the spectators."""
        identity, p = self._presenter_of(request)
        if request.content_length and request.content_length > MAX_VIEW_BYTES + 64:
            return json_error(413, "view too large")
        try:
            body = await request.json()
        except ValueError:
            return json_error(400, "a JSON body is expected")
        view = body.get('view') if isinstance(body, dict) and 'view' in body else body
        try:
            await self.presentations.set_view(p.id, view)
        except ValueError as e:
            return json_error(400, str(e))
        except KeyError:
            return json_error(404, "no such presentation")
        return web.Response(status=204)

    async def api_presentation_evaluation(self, request):
        """The table of the presenter's Evaluation tab (header, rows, caption), pushed to the
        spectators as it is and sent to those attaching later."""
        identity, p = self._presenter_of(request)
        if request.content_length and request.content_length > MAX_EVALUATION_BYTES + 64:
            return json_error(413, "evaluation too large")
        try:
            body = await request.json()
        except ValueError:
            return json_error(400, "a JSON body is expected")
        evaluation = body.get('evaluation') if isinstance(body, dict) and 'evaluation' in body else body
        try:
            await self.presentations.set_evaluation(p.id, evaluation)
        except ValueError as e:
            return json_error(400, str(e))
        except KeyError:
            return json_error(404, "no such presentation")
        return web.Response(status=204)

    async def api_presentation_delete(self, request):
        identity = self._require_identity(request)
        p = self._presentation(request)
        if identity.login != p.presenter.login and identity.role != ROLE_INSTRUCTOR:
            raise PoolError(403, "the presenter or an instructor only")
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(host=p.host, rln=p.rln, presenter=p.presenter.login)
        await self.presentations.end(p.id)
        return web.json_response({'ok': True})

    async def api_presentation_ws(self, request):
        """The socket of the presenter's page (the audience counts; the page sends the presenter's
        mouse pointer on it, text frames ``{"t": "pointer", "pointer": ...}`` relayed to the
        spectators, every other frame ignored) and of a spectator's page (the view, at once and
        on every change, the presenter's evaluation table and pointer; its frames are ignored);
        closed with ``WS_PRESENTATION_ENDED`` when the presentation is over, at once when it
        already is."""
        identity = self._require_identity(request)
        p = self.presentations.get(request.match_info['id'])
        ws = web.WebSocketResponse(heartbeat=30.0, max_msg_size=4096)
        if p is None:
            await ws.prepare(request)
            await ws.close(code=WS_PRESENTATION_ENDED, message=PRESENTATION_ENDED_TEXT.encode())
            return ws
        presenter = identity.login == p.presenter.login
        if not presenter:
            await self.memberships.refresh()
            if not p.includes(identity):
                raise PoolError(403, "not in the audience")
        await ws.prepare(request)
        watcher = self._watcher(ws)
        if presenter:
            attached = await self.presentations.attach_presenter(p.id, watcher)
        else:
            attached = await self.presentations.attach_spectator(p.id, identity, watcher)
        if not attached:
            await ws.close(code=WS_PRESENTATION_ENDED, message=PRESENTATION_ENDED_TEXT.encode())
            return ws
        try:
            async for msg in ws:
                if msg.type in (WSMsgType.ERROR, WSMsgType.CLOSE):
                    break
                if presenter and msg.type == WSMsgType.TEXT:
                    # the presenter's mouse pointer, relayed to the spectators (anything else ignored)
                    try:
                        frame = msg.json()
                    except ValueError:
                        continue
                    if isinstance(frame, dict) and frame.get('t') == 'pointer':
                        with contextlib.suppress(ValueError, KeyError):
                            await self.presentations.set_pointer(p.id, frame.get('pointer'))
        finally:
            if presenter:
                with contextlib.suppress(Exception):
                    await self.presentations.presenter_left(p.id, watcher)
            else:
                with contextlib.suppress(Exception):
                    await self.presentations.detach_spectator(p.id, identity.login, watcher)
        return ws

    # -- focus: an instructor on a student's project keeps the student's browser on it ---------
    # The registry is ``focus.Focuses``; the student's pages learn of a focus through the
    # presence socket (above), both pages share the view through the focus socket.

    def _focus(self, request) -> Focus:
        f = self.focuses.get(request.match_info['id'])
        if f is None:
            raise PoolError(404, "no such focus")
        return f

    def _focus_participant(self, request) -> tuple:
        """``(identity, focus)`` of a call reserved to the instructor or the student of it."""
        identity = self._require_identity(request)
        f = self._focus(request)
        if not f.participant(identity):
            raise PoolError(403, "the instructor or the student of this focus only")
        return identity, f

    async def api_focus_list(self, request):
        """The focuses of the caller: those they lead (an instructor's project pages resume
        theirs) and the one on them (a student's page)."""
        identity = self._require_identity(request)
        following = self.focuses.of_student(identity.login)
        return web.json_response({'leading': [f.to_dict() for f in self.focuses.for_instructor(identity.login)],
                                  'following': following.to_dict() if following is not None else None})

    async def api_focus_create(self, request):
        identity = self._require_instructor(request)
        try:
            body = await request.json()
        except ValueError:
            return json_error(400, "a JSON body is expected")
        if not isinstance(body, dict):
            return json_error(400, "a JSON object is expected")
        host = self.pool.host(str(body.get('host', '')))
        rln = body.get('rln')
        if not isinstance(rln, str) or running_lab_name_owner(rln) is None:
            return json_error(400, "bad running lab name")
        try:
            f = await self.focuses.start(identity, host.name, rln, body.get('view'))
        except ValueError as e:
            return json_error(400, str(e))
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(host=host.name, rln=rln, student=f.student)
        return web.json_response(f.to_dict(), status=201)

    async def api_focus_get(self, request):
        _, f = self._focus_participant(request)
        return web.json_response(f.to_dict())

    async def api_focus_view(self, request):
        """The shared view (the active tab, the terminal shown, the question), from either
        page, pushed to both."""
        _, f = self._focus_participant(request)
        if request.content_length and request.content_length > MAX_VIEW_BYTES + 64:
            return json_error(413, "view too large")
        try:
            body = await request.json()
        except ValueError:
            return json_error(400, "a JSON body is expected")
        view = body.get('view') if isinstance(body, dict) and 'view' in body else body
        try:
            await self.focuses.set_view(f.id, view)
        except ValueError as e:
            return json_error(400, str(e))
        except KeyError:
            return json_error(404, "no such focus")
        return web.Response(status=204)

    async def api_focus_delete(self, request):
        identity = self._require_identity(request)
        f = self._focus(request)
        if identity.login != f.instructor.login and identity.role != ROLE_INSTRUCTOR:
            raise PoolError(403, "the instructor of this focus or an instructor only")
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(host=f.host, rln=f.rln, instructor=f.instructor.login, student=f.student)
        await self.focuses.end(f.id)
        return web.json_response({'ok': True})

    async def api_focus_ws(self, request):
        """The socket of the instructor's page (the status of the student's page, the view; the
        page sends the instructor's mouse pointer and selection on it, text frames ``{"t":
        "pointer", "pointer": ...}`` / ``{"t": "selection", "selection": ...}`` relayed to the
        student's pages, every other frame ignored) and of the student's page (the view, at once
        and on every change, the instructor's selection and pointer; its frames are ignored);
        closed with ``WS_FOCUS_ENDED`` when the focus is over, at once when it already is."""
        identity = self._require_identity(request)
        f = self.focuses.get(request.match_info['id'])
        ws = web.WebSocketResponse(heartbeat=30.0, max_msg_size=FOCUS_MAX_FRAME)
        if f is None:
            await ws.prepare(request)
            await ws.close(code=WS_FOCUS_ENDED, message=b"the focus has ended")
            return ws
        if not f.participant(identity):
            raise PoolError(403, "the instructor or the student of this focus only")
        leader = identity.login == f.instructor.login
        await ws.prepare(request)
        watcher = self._watcher(ws)
        if leader:
            attached = await self.focuses.attach_instructor(f.id, watcher)
        else:
            attached = await self.focuses.attach_student(f.id, identity, watcher)
        if not attached:
            await ws.close(code=WS_FOCUS_ENDED, message=b"the focus has ended")
            return ws
        try:
            async for msg in ws:
                if msg.type in (WSMsgType.ERROR, WSMsgType.CLOSE):
                    break
                if leader and msg.type == WSMsgType.TEXT:
                    # the instructor's pointer and selection, relayed to the student (anything else ignored)
                    try:
                        frame = msg.json()
                    except ValueError:
                        continue
                    kind = frame.get('t') if isinstance(frame, dict) else None
                    with contextlib.suppress(ValueError, KeyError):
                        if kind == 'pointer':
                            await self.focuses.set_pointer(f.id, frame.get('pointer'))
                        elif kind == 'selection':
                            await self.focuses.set_selection(f.id, frame.get('selection'))
        finally:
            if leader:
                with contextlib.suppress(Exception):
                    await self.focuses.instructor_left(f.id, watcher)
            else:
                with contextlib.suppress(Exception):
                    await self.focuses.detach_student(f.id, watcher)
        return ws

    # -- web conferences (BigBlueButton) ---------------------------------------------------------
    # The rooms live in ``webconf.Webconfs``; every participant's browser learns of its room
    # through the presence socket (above) and shows the client in an iframe whose src is the
    # join redirect below (``webconf.js``); the instructors manage the rooms from the Webconf
    # dialog (``webconf_dialog.js``).  Nothing here without ``[bbb]``: 404.

    def _origin(self, request) -> str:
        """The URL of the portal as the browsers reach it (``public_url``, else this request's;
        with its ``base_path``): the ``logoutURL`` of a meeting."""
        return self.cfg.public_base or f"{request.scheme}://{request.host}{self.cfg.base_path}"

    def _webconf(self, request) -> Room:
        if not self.webconfs.enabled:
            raise PoolError(404, "web conferences are not configured")
        room = self.webconfs.get(request.match_info['id'])
        if room is None:
            raise PoolError(404, "no such web conference")
        return room

    async def api_webconfs(self, request):
        """Instructors: every room of the portal, with who is connected and who is in."""
        self._require_instructor(request)
        if not self.webconfs.enabled:
            raise PoolError(404, "web conferences are not configured")
        await self.memberships.refresh()
        return web.json_response([room.to_dict(self.presence) for room in self.webconfs.listing()])

    async def api_webconf_create(self, request):
        """Instructors: a new room, ``{"name", "audience": {"logins", "groups"}}``; the meeting is
        created on the server first (502 when it refuses, 503 when it does not answer)."""
        identity = self._require_instructor(request)
        if not self.webconfs.enabled:
            raise PoolError(404, "web conferences are not configured")
        try:
            body = await request.json()
        except ValueError:
            return json_error(400, "a JSON body is expected")
        if not isinstance(body, dict):
            return json_error(400, "a JSON object is expected")
        try:
            audience = parse_audience(body.get('audience', {}), identity.login)
        except ValueError as e:
            return json_error(400, str(e))
        await self.memberships.refresh()
        try:
            room = await self.webconfs.start(identity, body.get('name'), audience, request_origin=self._origin(request))
        except ValueError as e:
            return json_error(400, str(e))
        except BbbError as e:
            return json_error(502, f"BigBlueButton refused the meeting: {e.message or e.message_key}")
        except BbbUnavailable:
            return json_error(503, "the BigBlueButton server does not answer")
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(webconf=room.id, name=room.name, audience=audience_size(audience))
        return web.json_response(room.to_dict(self.presence), status=201)

    async def api_webconf_get(self, request):
        identity = self._require_identity(request)
        room = self._webconf(request)
        await self.memberships.refresh()
        if not identity.is_instructor and not room.includes(identity):
            raise PoolError(403, "not in the audience")
        return web.json_response(room.to_dict(self.presence))

    async def api_webconf_audience(self, request):
        """Any instructor: the audience of a room, ``{"audience": {"logins", "groups"}}``."""
        identity = self._require_instructor(request)
        room = self._webconf(request)
        try:
            body = await request.json()
        except ValueError:
            return json_error(400, "a JSON body is expected")
        try:
            audience = parse_audience(body.get('audience') if isinstance(body, dict) else body, room.owner.login)
        except ValueError as e:
            return json_error(400, str(e))
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(webconf=room.id, audience=audience_size(audience), owner=room.owner.login)
        await self.memberships.refresh()
        try:
            await self.webconfs.set_audience(room.id, audience)
        except Refused as e:
            return json_error(409, str(e))
        return web.json_response(room.to_dict(self.presence))

    async def api_webconf_attend(self, request):
        """An instructor joins a room: the one their browser shows from now on (never a private
        conversation: 409)."""
        identity = self._require_instructor(request)
        room = self._webconf(request)
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(webconf=room.id, owner=room.owner.login)
        await self.memberships.refresh()
        try:
            await self.webconfs.attend(room.id, identity)
        except Refused as e:
            return json_error(409, str(e))
        return web.json_response(room.to_dict(self.presence))

    async def api_webconf_delete(self, request):
        """Any instructor ends a room."""
        self._require_instructor(request)
        room = self._webconf(request)
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(webconf=room.id, name=room.name, owner=room.owner.login)
        await self.webconfs.end(room.id)
        return web.json_response({'ok': True})

    async def api_webconf_join(self, request):
        """The ``src`` of the iframe: a 302 to the signed join URL of the caller on the server (a
        moderator for an instructor, a viewer otherwise); 410 when the room ended meanwhile.  A
        private conversation is joined by its two only, instructors included."""
        identity = self._require_identity(request)
        room = self._webconf(request)
        await self.memberships.refresh()
        if room.private and not room.includes(identity):
            raise PoolError(403, "a private conversation")
        if not identity.is_instructor and not room.includes(identity):
            raise PoolError(403, "not in the audience")
        try:
            url = await self.webconfs.join_url_for(identity, room)
        except RoomGone:
            raise PoolError(410, "the web conference has ended") from None
        except BbbUnavailable:
            raise PoolError(503, "the BigBlueButton server does not answer") from None
        except BbbError as e:
            raise PoolError(502, f"BigBlueButton refused the join: {e.message or e.message_key}") from None
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(webconf=room.id, role=ROLE_NAMES[self.webconfs.role_of(identity)])
        return web.Response(status=302, headers={'Location': url, 'Cache-Control': 'no-store'})

    # -- private conversations ------------------------------------------------------------------
    # An instructor on a student's project (the Talk privately button of the helper view,
    # ``talk.js``) invites the student; the student's pages show a banner (``webconf_invite.js``)
    # and answer; a yes makes a two-person room both browsers switch to.  404 unless
    # ``[bbb] private_rooms``.

    def _invitation_id(self, request) -> str:
        if not self.webconfs.private_enabled:
            raise PoolError(404, "private conversations are not configured")
        return request.match_info['id']

    @staticmethod
    async def _tab_of(request) -> str:
        """The browser tab of the caller (``{"tab"}`` of an optional JSON body): the one that
        will show the room."""
        try:
            body = await request.json()
        except ValueError:
            return ''
        return check_tab(body.get('tab')) if isinstance(body, dict) else ''

    async def api_webconf_invite(self, request):
        """Instructors: ``{"login", "tab", "host"?, "rln"?}`` invites *login* to a private
        conversation; 409 when they are not connected or busy."""
        identity = self._require_instructor(request)
        if not self.webconfs.private_enabled:
            raise PoolError(404, "private conversations are not configured")
        body = await self._group_body(request)
        login = body.get('login')
        if not isinstance(login, str) or not 0 < len(login) <= MAX_REQUEST_TEXT:
            return json_error(400, "a login is expected")
        host, rln = body.get('host'), body.get('rln')
        if not (isinstance(host, str) and isinstance(rln, str) and len(host) <= MAX_REQUEST_TEXT
                and len(rln) <= MAX_REQUEST_TEXT and running_lab_name_owner(rln) is not None):
            host, rln = '', ''                  # only the log reads them
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(student=login, host=host, rln=rln)
        try:
            inv = await self.webconfs.invite(identity, login, tab=check_tab(body.get('tab')),
                                             request_origin=self._origin(request), host=host, rln=rln)
        except ValueError as e:
            return json_error(400, str(e))
        except Refused as e:
            return json_error(409, str(e))
        if logged is not None:
            logged.update(invitation=inv.id)
        return web.json_response(inv.to_dict(), status=201)

    async def api_webconf_accept(self, request):
        """The invited student says yes (``{"tab"}``): the room is created (502 / 503 as the
        server answers) and both browsers are told; 410 when the invitation is over."""
        identity = self._require_identity(request)
        invitation_id = self._invitation_id(request)
        inv = self.webconfs.invitation(invitation_id)
        logged = request.get(ACCESS_KEY)
        if logged is not None and inv is not None:
            logged.update(invitation=inv.id, instructor=inv.instructor.login)
        try:
            room = await self.webconfs.accept(invitation_id, identity, tab=await self._tab_of(request))
        except InvitationGone:
            return json_error(410, "the invitation is over")
        except PermissionError as e:
            raise PoolError(403, str(e)) from None
        except BbbError as e:
            return json_error(502, f"BigBlueButton refused the meeting: {e.message or e.message_key}")
        except BbbUnavailable:
            return json_error(503, "the BigBlueButton server does not answer")
        if logged is not None:
            logged.update(webconf=room.id)
        return web.json_response(room.to_dict(self.presence))

    async def api_webconf_decline(self, request):
        identity = self._require_identity(request)
        invitation_id = self._invitation_id(request)
        inv = self.webconfs.invitation(invitation_id)
        logged = request.get(ACCESS_KEY)
        if logged is not None and inv is not None:
            logged.update(invitation=inv.id, instructor=inv.instructor.login)
        try:
            await self.webconfs.decline(invitation_id, identity)
        except InvitationGone:
            return json_error(410, "the invitation is over")
        except PermissionError as e:
            raise PoolError(403, str(e)) from None
        return web.json_response({'ok': True})

    async def api_webconf_cancel(self, request):
        """The instructor who invited (or any instructor) takes the invitation back."""
        identity = self._require_instructor(request)
        invitation_id = self._invitation_id(request)
        inv = self.webconfs.invitation(invitation_id)
        logged = request.get(ACCESS_KEY)
        if logged is not None and inv is not None:
            logged.update(invitation=inv.id, student=inv.student.login)
        try:
            await self.webconfs.cancel(invitation_id, identity)
        except InvitationGone:
            return json_error(410, "the invitation is over")
        return web.json_response({'ok': True})

    async def api_webconf_leave(self, request):
        """One of the two of a private conversation ends it (the ✕ of its window, the client's
        own Leave): both browsers go back to their class conference.  409 for another room: a
        participant leaves those in their browser only."""
        identity = self._require_identity(request)
        room = self._webconf(request)
        logged = request.get(ACCESS_KEY)
        if logged is not None:
            logged.update(webconf=room.id, owner=room.owner.login)
        try:
            await self.webconfs.leave(room.id, identity)
        except Refused as e:
            return json_error(409, str(e))
        except PermissionError as e:
            raise PoolError(403, str(e)) from None
        return web.json_response({'ok': True})

    async def webconf_left_page(self, request):
        """What the client shows after *Leave meeting* (the ``logoutURL`` of the meetings), inside
        the iframe of a page of the site or in a popped-out window: the page tells the one that
        holds it (``webconf_left.js``).  Framed by the portal itself, hence the headers."""
        room_id = request.query.get('id', '')
        if not ROOM_ID_RE.match(room_id):
            raise web.HTTPBadRequest(text="bad id")
        response = aiohttp_jinja2.render_template('webconf_left.html', request,
                                                  self._page_context(request, webconf_id=room_id))
        response.headers['Content-Security-Policy'] = self.csp_framed
        response.headers['X-Frame-Options'] = 'SAMEORIGIN'
        return response
