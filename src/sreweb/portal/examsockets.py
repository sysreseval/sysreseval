"""The open sockets of the students, held to the rule of their exam.

The exam rule of a project is asked when a request comes (``Routes._exam_check``).  A WebSocket
relayed to a host (the events of a project page, a terminal, a display) is one request that
lasts: opened on another project before an exam took the student, it would stay usable during
the whole exam.  So each such socket of a student on a project of theirs is watched here from
the moment it was allowed, and every ``TICK`` the rule of a new request
(``Exams.request_access``) is asked again for it: when the answer has become no, its ``Watch``
is refused and the relay closes the browser side with ``WS_EXAM_REFUSED``
(``relay.Relay.websocket``).  The answer changes when the exam takes the student, when a lab
leaves the exam, when its networks are edited, when the student sits at a machine of the exam,
when their time is over.

Nothing is asked of the host: for it the browser left (a terminal lingers there as for a page
that was closed).  When the rule allows again nothing is done either: the page opens its
sockets again as after any drop.  The connection log marks the close line of such a socket
(``exam_closed=1``, set by ``Routes._exam_watch``).

Instructors are never bound and never watched; a participant of a shared project is cut by the
sharing registry when an exam binds them or the owner (``sharing.Sharing.tick``); a spectator
sees what an instructor presents.

The rounds have a loop of their own, which awaits nothing: the tick of the exams waits for the
database, for the memberships and, in its hooks, for the agents, and none of them may delay the
close of a socket.
"""
import asyncio
import contextlib
import logging

from .exams import Exams
from ..identity import request_key

log = logging.getLogger('sreweb.portal')

#: Set on a request whose project was asked the exam rule (a student on a project of theirs): a
#: socket it opens is watched.
WATCHED_KEY = request_key('exam_watched')

#: Close code of a relayed socket that the exam of its user no longer allows.
WS_EXAM_REFUSED = 4414
#: Seconds between two rounds: the longest a socket outlives the rule that refuses it.
TICK = 1.0
#: The longest text of a close frame, in bytes: the 125 of a control frame less the code.
CLOSE_TEXT_LIMIT = 123


def close_text(reason: str) -> bytes:
    """*reason* as the text of a close frame: cut to what the frame holds, between two
    characters."""
    data = reason.encode('utf-8')
    if len(data) <= CLOSE_TEXT_LIMIT:
        return data
    return data[:CLOSE_TEXT_LIMIT].decode('utf-8', 'ignore').encode('utf-8')


class Watch:
    """One open socket of a student on a project of theirs.  ``refused`` is set, once, when the
    rule of their exam no longer allows it; ``reason`` is then the text of the refusal."""

    __slots__ = ('login', 'group', 'address', 'host', 'rln', 'refused', 'reason')

    def __init__(self, login: str, group: str, address: str, host: str, rln: str):
        self.login = login
        self.group = group
        self.address = address      # of the browser when the socket opened: what the networks of an exam are asked
        self.host = host
        self.rln = rln
        self.refused = asyncio.Event()
        self.reason = ''

    def refuse(self, reason: str) -> bool:
        """Refuse the socket; false when it already was (the first reason stays)."""
        if self.refused.is_set():
            return False
        self.reason = reason
        self.refused.set()
        return True


class ExamSockets:
    def __init__(self, exams: Exams):
        self.exams = exams
        self._watches: set = set()
        self._task: asyncio.Task | None = None

    def __len__(self) -> int:
        return len(self._watches)

    @contextlib.contextmanager
    def watch(self, login: str, group: str, address: str, host: str, rln: str):
        """The ``Watch`` of a socket that was just allowed, for as long as the block lasts.  It
        is known to the rounds from this call on, and a round asks the rule for every socket,
        not for those something happened to: whatever changed since the check of the request
        is seen by the next one."""
        watch = Watch(login, group, address, host, rln)
        self._watches.add(watch)
        try:
            yield watch
        finally:
            self._watches.discard(watch)

    def check(self, now: float | None = None) -> int:
        """One round: every open socket is asked the rule of a new request, and refused when
        the answer is no.  The sockets of one user on one project from one address share one
        answer.  Returns how many this round refused."""
        answers: dict = {}
        cut: dict = {}
        for watch in list(self._watches):
            if watch.refused.is_set():
                continue
            key = (watch.login, watch.group, watch.address, watch.rln)
            answer = answers.get(key)
            if answer is None:
                answer = answers[key] = self.exams.request_access(watch.login, watch.group, watch.address,
                                                                  watch.rln, now)
            allowed, reason = answer
            if not allowed and watch.refuse(reason):
                cut.setdefault((watch.login, reason), []).append(watch)
        for (login, reason), watches in cut.items():
            log.info("exam: %d open socket(s) of %s closed (%s): %s", len(watches), login, reason,
                     ', '.join(sorted({f"{w.host}/{w.rln}" for w in watches})))
        return sum(len(watches) for watches in cut.values())

    async def _loop(self):
        while True:
            await asyncio.sleep(TICK)
            try:
                self.check()
            except Exception:
                log.exception("exam sockets: a round failed")

    def start_loop(self):
        self._task = asyncio.ensure_future(self._loop())

    async def stop_loop(self):
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
