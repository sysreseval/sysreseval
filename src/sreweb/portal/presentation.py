"""Presentations: an instructor shows a project, read-only, on the browsers of chosen students.

Two in-memory registries, both pure (no aiohttp: the routes hand them ``Watcher`` objects
wrapping the WebSockets, the tests hand them fakes):

- ``Presence``: who has a page of the site open.  Every page of a logged-in user keeps one
  WebSocket (``GET /api/presence/ws``) through which the portal pushes the start and the end of
  a presentation; the instructors read it as the list of connected users (``GET /api/presence``).
- ``Presentations``: the running presentations.  One holds the presenter (the identity relayed
  for the spectators, see ``routes.Routes._target``), the host and running lab name of the
  project, the audience (explicit logins and groups, as ``groups.py`` keys them: a student of a
  listed group who connects later is included; a department by the group string of the identity,
  a directory or custom group by the memberships the portal knows, ``Presentations(memberships=)``),
  the ``view`` the presenter's page publishes (the active tab, the open terminals, the
  selection...: opaque here but for ``instructorView``), the presenter's mouse ``pointer``
  (the text frames of their socket, relayed to the spectators as they come, kept for a
  spectator attaching later, dropped when the presenter's page has no socket left), and the
  sockets of the presenter's page and of the spectators' pages (``GET /api/presentations/{id}/ws``).

A login is in at most one presentation at a time: the newest one that includes them wins, and
``resync()`` recomputes it after every change and pushes the delta to the browsers (so a student
falls back to an older presentation still running when a newer one ends); ``tell()`` repeats it
to a presence socket opened while the others knew.  The push to an instructor of the audience
says ``"free": true``: their browser lets them leave the presentation.  A presentation ends
when the presenter asks, when the presenter's page has kept no socket open for
``PRESENTER_GRACE`` seconds (a reload survives), or when the portal shuts down.

What a spectator is relayed of the project (its events, a terminal, the display: sockets of the
project, not of the presentation) lasts as long as their place in the audience: each such socket
holds a ``SpectatorGrant``, revoked as soon as a new request of that student for that project
would no longer be let through as a spectator of that presentation (``check_grants()``).
"""
import asyncio
import contextlib
import json
import logging
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Iterable

from .accesslog import iso_time
from .groups import KIND_DEPARTMENT, department_member, group_key, parse_group_key
from ..identity import Identity, clean_group, is_valid_login, request_key

log = logging.getLogger('sreweb.portal')

#: Seconds without a presentation socket of the presenter before the presentation ends.
PRESENTER_GRACE = 60.0
TICK = 10.0                   # period of the grace check
MAX_VIEW_BYTES = 8 * 1024     # the serialized view dict
MAX_EVALUATION_BYTES = 256 * 1024   # the serialized evaluation table of the presenter's page
MAX_POINTER_BYTES = 1024      # the serialized locator of the presenter's mouse pointer (a frame of their socket)
MAX_POINTER_RATE = 60         # pointer frames taken per clock second and presentation (the excess dropped)
MAX_AUDIENCE = 1000           # logins + groups of one presentation
MAX_PAGE_LENGTH = 1024        # the ``?page=`` of a presence socket (a project page names its lab path)
#: The ``?client=`` of a presence socket: the random id a browser keeps (``base.js``).
CLIENT_ID = re.compile(r'^[A-Za-z0-9_-]{8,64}$')
#: The text frames a page sends on its presence socket: it is being left (it may stay in the
#: back/forward cache of the browser with its socket open), it is shown again from that cache.
FRAME_AWAY = 'away'
FRAME_BACK = 'back'
#: Close code of a presentation socket when the presentation is over, and of what a spectator
#: was relayed of its project (events, terminal, display) when it is no longer shown to them.
WS_PRESENTATION_ENDED = 4411
PRESENTATION_ENDED_TEXT = "the presentation has ended"
#: ``request[SPECTATOR_KEY]``: the ``Presentation`` a project call is relayed for (a spectator).
SPECTATOR_KEY = request_key('spectator')


def take_pointer(holder, pointer, now: float) -> bool:
    """The mouse pointer of a page as it locates it (a JSON object the other pages resolve on
    their own layout, ``None`` when the mouse left the page) stored as ``holder.pointer`` (a
    ``Presentation``, a ``focus.Focus``).  ``ValueError`` when it is not an object or exceeds
    ``MAX_POINTER_BYTES``; at most ``MAX_POINTER_RATE`` locators are taken per clock second
    (``False``: this one was dropped, nothing stored); a ``None`` always is."""
    if pointer is not None and not isinstance(pointer, dict):
        raise ValueError("the pointer must be a JSON object or null")
    if len(json.dumps(pointer, separators=(',', ':')).encode('utf-8')) > MAX_POINTER_BYTES:
        raise ValueError("pointer too large")
    if pointer is not None:
        second = int(now)
        if second != holder.pointer_second:
            holder.pointer_second = second
            holder.pointer_count = 0
        if holder.pointer_count >= MAX_POINTER_RATE:
            return False
        holder.pointer_count += 1
    holder.pointer = pointer
    return True


@dataclass(eq=False)
class Watcher:
    """One WebSocket as the registries see it: how to send a JSON message and how to close it."""
    send: Callable[[dict], Awaitable[None]]
    close: Callable[[int, str], Awaitable[None]]

    async def send_quietly(self, message: dict) -> bool:
        try:
            await self.send(message)
            return True
        except Exception:
            return False

    async def close_quietly(self, code: int, reason: str):
        with contextlib.suppress(Exception):
            await self.close(code, reason)


# -- presence ----------------------------------------------------------------------------------

def clean_page(value) -> str:
    """The ``?page=`` of a presence socket as it is kept: a path of the site (it starts with one
    ``/``, never ``//`` — that would be another site in a link —, holds no backslash, is
    printable and at most ``MAX_PAGE_LENGTH`` long), else ``''``."""
    if not isinstance(value, str) or not value.startswith('/') or value.startswith('//') or '\\' in value:
        return ''
    return value if len(value) <= MAX_PAGE_LENGTH and value.isprintable() else ''


def clean_client(value) -> str:
    """The ``?client=`` of a presence socket when it has the form of a browser id, else ``''``."""
    return value if isinstance(value, str) and CLIENT_ID.match(value) else ''


def away_after(frame, away: bool) -> bool:
    """Whether a page is away after the text *frame* of its presence socket: ``{"t": "away"}``
    and ``{"t": "back"}`` set it, anything else leaves it as it was."""
    try:
        message = json.loads(frame)
    except (TypeError, ValueError):
        return away
    kind = message.get('t') if isinstance(message, dict) else None
    if kind == FRAME_AWAY:
        return True
    if kind == FRAME_BACK:
        return False
    return away


@dataclass(eq=False)
class PresenceSocket:
    """One open page.  *addr*, *ua* and *client* say which browser holds it (the client
    address, the ``User-Agent`` header, the id the browser keeps: ``clients.py``); *away*: the
    page said it is being left (it does not count as a page shown, the pushes still reach it)."""
    identity: Identity
    page: str
    watcher: Watcher
    since: float
    addr: str = ''
    ua: str = ''
    client: str = ''
    away: bool = False


class Presence:
    """The presence sockets, by login."""

    def __init__(self, *, clock=time.time):
        self.clock = clock
        self._sockets: dict[str, list[PresenceSocket]] = {}

    def add(self, identity: Identity, page: str, watcher: Watcher, *, addr: str = '', ua: str = '',
            client: str = '') -> PresenceSocket:
        socket = PresenceSocket(identity, page, watcher, self.clock(), addr=addr, ua=ua, client=client)
        self._sockets.setdefault(identity.login, []).append(socket)
        return socket

    def sockets(self) -> list:
        """Every presence socket (a snapshot), by login then age."""
        return [socket for login in sorted(self._sockets) for socket in self._sockets[login]]

    def remove(self, socket: PresenceSocket):
        sockets = self._sockets.get(socket.identity.login)
        if sockets is None:
            return
        with contextlib.suppress(ValueError):
            sockets.remove(socket)
        if not sockets:
            del self._sockets[socket.identity.login]

    def logins(self) -> set:
        return set(self._sockets)

    def identity_of(self, login: str) -> Identity | None:
        """The identity of a connected login as its newest socket gives it (the group may
        change between logins), ``None`` when not connected."""
        sockets = self._sockets.get(login)
        if not sockets:
            return None
        return max(sockets, key=lambda s: s.since).identity

    def logins_of_group(self, group: str) -> set:
        if not group:
            return set()
        return {login for login in self._sockets if (self.identity_of(login) or Identity(login)).group == group}

    def connected(self, exclude_login: str | None = None, *, presentation_of=lambda identity: None,
                  groups_of=None, webconf_of=lambda identity: None) -> list:
        """One row per connected login, sorted: identity fields, the keys of their groups
        (*groups_of(identity)*, ``groups.Memberships.groups_of_identity``; the department alone
        without it), the distinct pages open (those being left apart), the time of the oldest socket and, through
        *presentation_of(identity)* / *webconf_of(identity)*, the presentation shown to them and
        the web conference they are in (``None`` when none)."""
        rows = []
        for login in sorted(self._sockets):
            sockets = self._sockets[login]
            if login == exclude_login or not sockets:
                continue
            identity = self.identity_of(login)
            if groups_of is not None:
                groups = groups_of(identity)
            else:
                groups = [group_key(KIND_DEPARTMENT, identity.group)] if identity.group else []
            rows.append({'login': login, 'fullname': identity.fullname, 'group': identity.group, 'role': identity.role,
                         'groups': groups, 'pages': sorted({s.page for s in sockets if s.page and not s.away}),
                         'since': iso_time(min(s.since for s in sockets)),
                         'presentation': presentation_of(identity), 'webconf': webconf_of(identity)})
        return rows

    async def push(self, login: str, message: dict):
        """*message* to every socket of *login* (nothing when not connected); a socket that
        cannot be written is forgotten."""
        for socket in list(self._sockets.get(login, ())):
            if not await socket.watcher.send_quietly(message):
                self.remove(socket)


# -- presentations -----------------------------------------------------------------------------

@dataclass(eq=False)
class Presentation:
    id: str
    presenter: Identity              # as at creation (student view): the identity relayed for the spectators
    host: str
    rln: str
    logins: set
    groups: set
    started_at: float
    view: dict = field(default_factory=dict)
    evaluation: dict | None = None   # the table of the presenter's Evaluation tab, as their page shows it
    pointer: dict | None = None      # the presenter's mouse pointer as their page locates it (opaque); None: out
    pointer_second: int = 0          # the clock second the pointer frames are counted in, and their count
    pointer_count: int = 0
    presenter_sockets: set = field(default_factory=set)
    spectator_sockets: dict = field(default_factory=dict)     # login -> set[Watcher]
    presenter_absent_since: float | None = None               # None while a presenter socket is open
    last_audience: dict | None = None                         # the last counts sent to the presenter
    memberships: object = field(default=None, repr=False)     # groups.Memberships: the directory / custom groups

    def includes(self, identity: Identity | None) -> bool:
        """Whether *identity* belongs to the audience (by login or by group; never the presenter):
        a department by the group of the identity, the other kinds by the memberships."""
        if identity is None or identity.login == self.presenter.login:
            return False
        if identity.login in self.logins:
            return True
        if self.memberships is not None:
            return self.memberships.is_member(identity.login, self.groups, department=identity.group)
        return department_member(identity.group, self.groups)

    def members(self, presence: Presence) -> set:
        """The explicit logins and the connected members of the groups."""
        members = set(self.logins)
        connected = presence.logins()
        for key in self.groups:
            kind, name = parse_group_key(key)
            if kind == KIND_DEPARTMENT:
                members |= presence.logins_of_group(name)
            if self.memberships is not None:
                members |= self.memberships.members_of([key]) & connected
        members.discard(self.presenter.login)
        return members

    def connected_count(self) -> int:
        return sum(1 for sockets in self.spectator_sockets.values() if sockets)

    def to_dict(self, presence: Presence | None = None) -> dict:
        members = self.members(presence) if presence is not None else set(self.logins)
        return {'id': self.id, 'host': self.host, 'rln': self.rln,
                'presenter': {'login': self.presenter.login, 'fullname': self.presenter.fullname},
                'audience': {'logins': sorted(self.logins), 'groups': sorted(self.groups)},
                'view': self.view, 'started_at': iso_time(self.started_at),
                'count': len(members), 'connected': self.connected_count()}


def parse_audience(value, presenter_login: str) -> tuple:
    """``(logins, groups)`` from the ``audience`` of a request: ``{"logins": [...], "groups": [...]}``
    (a bare list = logins); valid logins, the groups as canonical keys (``kind:name``, a bare
    name being a department) with non-empty names, the presenter dropped; ``ValueError``
    otherwise."""
    if isinstance(value, list):
        value = {'logins': value}
    if not isinstance(value, dict):
        raise ValueError("audience must be an object with logins and groups")
    logins = value.get('logins', [])
    groups = value.get('groups', [])
    if not isinstance(logins, list) or not isinstance(groups, list):
        raise ValueError("logins and groups must be lists")
    if len(logins) + len(groups) > MAX_AUDIENCE:
        raise ValueError("audience too large")
    for login in logins:
        if not isinstance(login, str) or not is_valid_login(login):
            raise ValueError(f"invalid login {login!r}")
    keys = set()
    for group in groups:
        if not isinstance(group, str):
            raise ValueError(f"invalid group {group!r}")
        kind, name = parse_group_key(group.strip())
        if not name or clean_group(name) != name:
            raise ValueError(f"invalid group {group!r}")
        keys.add(group_key(kind, name))
    return set(logins) - {presenter_login}, keys


def audience_size(audience: tuple) -> int:
    return len(audience[0]) + len(audience[1])


@dataclass(eq=False)
class SpectatorGrant:
    """The access of a spectator to the project of the presentation shown to them: what a relayed
    WebSocket of that project (its events, a terminal, the display) holds while it is open, as a
    participant of a shared project holds a ``sharing.Grant``.  ``revoked`` is set when a new
    request of *identity* for the project would no longer be relayed as a spectator of
    *presentation* (it ended, the student left its audience, a newer presentation took them):
    the relay then closes the socket with ``closing``.  Before, such a socket stayed open for as
    long as its client kept it: a student went on reading the presenter's terminal after the end."""
    presentations: 'Presentations'
    presentation: Presentation
    identity: Identity               # the student's own, as their request gave it
    revoked: asyncio.Event = field(default_factory=asyncio.Event)

    #: The close code of the browser's side and its text.
    closing = (WS_PRESENTATION_ENDED, PRESENTATION_ENDED_TEXT)

    def valid(self) -> bool:
        """Whether a request of the student would be let through now (``Routes._target``)."""
        p = self.presentation
        return self.presentations.spectator_of(self.identity, p.host, p.rln) is p

    def hold(self) -> bool:
        """The grant kept for an open socket; ``False`` when the access ended since the request
        was checked (the socket must be closed): nothing is awaited in between."""
        if self.revoked.is_set() or not self.valid():
            self.revoked.set()
            return False
        self.presentations.grants.add(self)
        return True

    def release(self):
        self.presentations.grants.discard(self)

    def revoke(self):
        self.revoked.set()


class Presentations:
    """The running presentations and what the browsers were told (``shown``: login -> the id
    of the presentation pushed to its pages).  *clock* (``time.time``) dates the starts and
    the presenter's absence (the tests move it)."""

    def __init__(self, presence: Presence, *, clock=time.time, grace: float = PRESENTER_GRACE, memberships=None):
        """*memberships* (``groups.Memberships``): who belongs to the directory and custom groups
        of an audience; without it a group is a department matched by the identity's group."""
        self.presence = presence
        self.clock = clock
        self.grace = grace
        self.memberships = memberships
        self._presentations: dict[str, Presentation] = {}
        self.shown: dict[str, str] = {}
        self.grants: set = set()         # the SpectatorGrant of each relayed socket a spectator has open
        self._task: asyncio.Task | None = None

    # -- queries --------------------------------------------------------------------------------

    def get(self, presentation_id: str) -> Presentation | None:
        return self._presentations.get(presentation_id)

    def listing(self) -> list:
        return sorted(self._presentations.values(), key=lambda p: (p.started_at, p.id))

    def of_spectator(self, identity: Identity | None) -> Presentation | None:
        """The presentation shown to *identity*: the newest one that includes them."""
        candidates = [p for p in self._presentations.values() if p.includes(identity)]
        return max(candidates, key=lambda p: (p.started_at, p.id), default=None)

    def spectator_of(self, identity: Identity | None, host: str, rln: str) -> Presentation | None:
        p = self.of_spectator(identity)
        return p if p is not None and p.host == host and p.rln == rln else None

    def for_presenter(self, login: str) -> list:
        return [p for p in self.listing() if p.presenter.login == login]

    def presentation_id_of(self, identity: Identity | None) -> str | None:
        p = self.of_spectator(identity)
        return p.id if p is not None else None

    # -- what a spectator is relayed of the project ---------------------------------------------

    def grant(self, presentation: Presentation, identity: Identity) -> SpectatorGrant:
        """The grant of a request of *identity* let through as a spectator of *presentation*,
        for the socket it opens (held only once the socket is open: ``SpectatorGrant.hold``)."""
        return SpectatorGrant(self, presentation, identity)

    def check_grants(self):
        """Revokes the grants that no longer hold: the relayed sockets of a student to whom
        their presentation is no longer shown are closed.  Nothing is awaited, and it does not
        depend on the pages of the student (their own client may keep no presence socket):
        called where a presentation ends, by every ``resync()`` (a start, a change of an
        audience or of the groups) and by the tick (the memberships of a directory)."""
        for grant in [g for g in self.grants if not g.valid()]:
            self.grants.discard(grant)
            grant.revoke()

    def _require(self, presentation_id: str) -> Presentation:
        p = self._presentations.get(presentation_id)
        if p is None:
            raise KeyError(presentation_id)
        return p

    # -- life cycle -----------------------------------------------------------------------------

    def _new_id(self) -> str:
        while True:
            new = secrets.token_urlsafe(16)
            if new not in self._presentations:
                return new

    async def start(self, presenter: Identity, host: str, rln: str, audience: tuple) -> Presentation:
        """A new presentation; an earlier one of the same presenter on the same project is
        replaced; the connected members are told."""
        for old in [p for p in self._presentations.values()
                    if p.presenter.login == presenter.login and (p.host, p.rln) == (host, rln)]:
            await self.end(old.id, 'replaced')
        now = self.clock()
        logins, groups = audience
        p = Presentation(self._new_id(), presenter, host, rln, set(logins) - {presenter.login},
                         self._keys(groups), now, presenter_absent_since=now, memberships=self.memberships)
        self._presentations[p.id] = p
        log.info("presentation %s: %s presents %s on %s to %d login(s) and %d group(s)", p.id, presenter.login, rln, host,
                 len(p.logins), len(p.groups))
        await self.resync(p.members(self.presence))
        return p

    async def set_audience(self, presentation_id: str, audience: tuple) -> Presentation:
        p = self._require(presentation_id)
        before = p.members(self.presence)
        logins, groups = audience
        p.logins = set(logins) - {p.presenter.login}
        p.groups = self._keys(groups)
        await self.resync(before | p.members(self.presence))
        await self._notify_presenter(p)
        return p

    @staticmethod
    def _keys(groups) -> set:
        """The groups of an audience as canonical keys (``parse_audience`` gives keys; the tests
        and older callers may give bare department names)."""
        return {group_key(*parse_group_key(g)) for g in groups}

    async def set_view(self, presentation_id: str, view) -> Presentation:
        """The presenter's view: a JSON object of at most ``MAX_VIEW_BYTES``, pushed to every
        spectator socket."""
        p = self._require(presentation_id)
        if not isinstance(view, dict):
            raise ValueError("the view must be a JSON object")
        if len(json.dumps(view, separators=(',', ':')).encode('utf-8')) > MAX_VIEW_BYTES:
            raise ValueError("view too large")
        p.view = view
        await self._push_spectators(p, {'t': 'view', 'view': view})
        return p

    async def set_evaluation(self, presentation_id: str, evaluation) -> Presentation:
        """The table of the presenter's Evaluation tab as their page shows it (the ``header`` and
        ``rows`` lists the agent laid out, the caption), of at most ``MAX_EVALUATION_BYTES``,
        pushed to every spectator socket and sent to the spectators attaching later: they show it
        as it is, whatever its language.  The archive of the project holds numbers only, while
        the presenter's own self-evaluation may be letters (``no_mark_on_self_grade``)."""
        p = self._require(presentation_id)
        if not isinstance(evaluation, dict) or not isinstance(evaluation.get('header'), list) \
                or not isinstance(evaluation.get('rows'), list):
            raise ValueError("the evaluation must be a JSON object with header and rows lists")
        if len(json.dumps(evaluation, separators=(',', ':')).encode('utf-8')) > MAX_EVALUATION_BYTES:
            raise ValueError("evaluation too large")
        p.evaluation = evaluation
        await self._push_spectators(p, {'t': 'evaluation', 'evaluation': evaluation})
        return p

    async def set_pointer(self, presentation_id: str, pointer) -> bool:
        """The presenter's mouse pointer as their page locates it (a text frame of their socket:
        a JSON object the spectators' pages resolve on their own layout, ``None`` when the mouse
        left the page), of at most ``MAX_POINTER_BYTES``, pushed to every spectator socket and
        kept for the spectators attaching later.  At most ``MAX_POINTER_RATE`` locators are taken
        per second (``False``: this one was dropped); a ``None`` always is."""
        p = self._require(presentation_id)
        if not take_pointer(p, pointer, self.clock()):
            return False
        await self._push_spectators(p, {'t': 'pointer', 'pointer': pointer})
        return True

    async def _push_spectators(self, p: Presentation, message: dict):
        """*message* to every spectator socket; a socket that cannot be written is forgotten."""
        for login, watchers in list(p.spectator_sockets.items()):
            for watcher in list(watchers):
                if not await watcher.send_quietly(message):
                    watchers.discard(watcher)

    async def end(self, presentation_id: str, reason: str = 'requested') -> Presentation | None:
        """Over: every socket closed with ``WS_PRESENTATION_ENDED`` (those of the presentation
        here, those of its project relayed for the spectators by their grants), the browsers
        told (``resync``); idempotent."""
        p = self._presentations.pop(presentation_id, None)
        if p is None:
            return None
        log.info("presentation %s of %s on %s ended (%s)", p.id, p.presenter.login, p.rln, reason)
        self.check_grants()      # first: what the spectators were relayed of the project waits for no socket
        affected = set(p.spectator_sockets) | {login for login, shown in self.shown.items() if shown == p.id}
        for watchers in list(p.spectator_sockets.values()):
            for watcher in list(watchers):
                await watcher.close_quietly(WS_PRESENTATION_ENDED, PRESENTATION_ENDED_TEXT)
        p.spectator_sockets.clear()
        for watcher in list(p.presenter_sockets):
            await watcher.close_quietly(WS_PRESENTATION_ENDED, PRESENTATION_ENDED_TEXT)
        p.presenter_sockets.clear()
        await self.resync(affected)
        return p

    async def resync(self, logins: Iterable[str]):
        """For each login, the presentation its browser must show now (``of_spectator`` of
        its connected identity) compared with the one it was told about (``shown``): the
        ``ended`` and ``started`` pushes of the difference, the spectator sockets of a
        presentation no longer shown closed.  Before anything is awaited, the grants of every
        student are checked (not those of *logins* alone: the members of a group who have no
        page open are not among them)."""
        self.check_grants()
        for login in set(logins):
            identity = self.presence.identity_of(login)
            current = self.of_spectator(identity) if identity is not None else None
            shown = self.shown.get(login)
            if current is not None and current.id == shown:
                continue
            if shown is not None:
                old = self._presentations.get(shown)
                if old is not None:
                    for watcher in list(old.spectator_sockets.pop(login, ())):
                        await watcher.close_quietly(WS_PRESENTATION_ENDED, PRESENTATION_ENDED_TEXT)
                    await self._notify_presenter(old)
                del self.shown[login]
                await self.presence.push(login, {'t': 'presentation', 'id': shown, 'ended': True})
            if current is not None:
                self.shown[login] = current.id
                await self.presence.push(login, self._started_message(current, identity))
                await self._notify_presenter(current)    # a member of a group connected: the count grew

    @staticmethod
    def _started_message(p: Presentation, identity: Identity | None = None) -> dict:
        """What the pages of a spectator (*identity*) are told.  An instructor of the audience is
        ``free``: their browser shows the presentation like a student's, but lets them leave it
        and come back."""
        message = {'t': 'presentation', 'id': p.id, 'url': f"/present/{p.id}",
                   'presenter': p.presenter.fullname or p.presenter.login}
        if identity is not None and identity.is_instructor:
            message['free'] = True
        return message

    async def tell(self, identity: Identity, watcher: Watcher):
        """The presentation shown to *identity* now, to one new presence socket of theirs when
        their other pages were told already (``resync`` pushes the changes only): a page opened
        during the presentation shows it like the others."""
        p = self.of_spectator(identity)
        if p is not None and self.shown.get(identity.login) == p.id:
            await watcher.send_quietly(self._started_message(p, identity))

    # -- the sockets of the presentation page -----------------------------------------------------

    def _audience_message(self, p: Presentation) -> dict:
        return {'t': 'audience', 'count': len(p.members(self.presence)), 'connected': p.connected_count()}

    async def _notify_presenter(self, p: Presentation):
        """The audience counts to the presenter's page, when they changed since the last time."""
        message = self._audience_message(p)
        if message == p.last_audience:
            return
        p.last_audience = message
        for watcher in list(p.presenter_sockets):
            if not await watcher.send_quietly(message):
                p.presenter_sockets.discard(watcher)

    async def attach_presenter(self, presentation_id: str, watcher: Watcher) -> bool:
        """The presenter's page is there: the absence clock stops; the audience counts are
        sent at once.  ``False`` when the presentation is over."""
        p = self._presentations.get(presentation_id)
        if p is None:
            return False
        p.presenter_sockets.add(watcher)
        p.presenter_absent_since = None
        p.last_audience = self._audience_message(p)
        await watcher.send_quietly(p.last_audience)
        return True

    def detach_presenter(self, presentation_id: str, watcher: Watcher):
        p = self._presentations.get(presentation_id)
        if p is None:
            return
        p.presenter_sockets.discard(watcher)
        if not p.presenter_sockets:
            p.presenter_absent_since = self.clock()

    async def presenter_left(self, presentation_id: str, watcher: Watcher):
        """A socket of the presenter's page closed (``detach_presenter``); when it was the last
        one, the spectators lose the pointer: it is not followed while the page is away (a page
        connecting again sends it again)."""
        self.detach_presenter(presentation_id, watcher)
        p = self._presentations.get(presentation_id)
        if p is None or p.presenter_sockets or p.pointer is None:
            return
        p.pointer = None
        await self._push_spectators(p, {'t': 'pointer', 'pointer': None})

    async def attach_spectator(self, presentation_id: str, identity: Identity, watcher: Watcher) -> bool:
        """A spectator's page: it gets the view at once, then the presenter's evaluation table
        when there is one, then the presenter's pointer when it is on the page.  ``False`` when
        the presentation is over or *identity* is not in the audience."""
        p = self._presentations.get(presentation_id)
        if p is None or not p.includes(identity):
            return False
        p.spectator_sockets.setdefault(identity.login, set()).add(watcher)
        await watcher.send_quietly({'t': 'view', 'view': p.view})
        if p.evaluation is not None:
            await watcher.send_quietly({'t': 'evaluation', 'evaluation': p.evaluation})
        if p.pointer is not None:
            await watcher.send_quietly({'t': 'pointer', 'pointer': p.pointer})
        await self._notify_presenter(p)
        return True

    async def detach_spectator(self, presentation_id: str, login: str, watcher: Watcher):
        p = self._presentations.get(presentation_id)
        if p is None:
            return
        watchers = p.spectator_sockets.get(login)
        if watchers is not None:
            watchers.discard(watcher)
            if not watchers:
                del p.spectator_sockets[login]
        await self._notify_presenter(p)

    # -- the grace of an absent presenter ---------------------------------------------------------

    async def tick(self, now: float | None = None):
        """End the presentations whose presenter has been away for the grace period, and what
        the students who left an audience by a change nobody told (the groups of a directory)
        were still relayed."""
        now = self.clock() if now is None else now
        for p in list(self._presentations.values()):
            if p.presenter_absent_since is not None and now - p.presenter_absent_since >= self.grace:
                await self.end(p.id, 'presenter gone')
        self.check_grants()

    async def shutdown(self):
        for p in list(self._presentations.values()):
            await self.end(p.id, 'shutdown')

    async def _loop(self):
        while True:
            await asyncio.sleep(TICK)
            try:
                await self.tick()
            except Exception:
                log.exception("presentations: tick failed")

    def start_loop(self):
        self._task = asyncio.ensure_future(self._loop())

    async def stop_loop(self):
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
