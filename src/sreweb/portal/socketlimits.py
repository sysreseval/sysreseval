"""The sockets one user keeps open, counted, and the file descriptors of the portal.

Every page of the site keeps WebSockets open: the presence of the page, the events of a
project, each terminal, the display, a presentation, a focus.  Each costs the portal one file
descriptor for as long as it lasts, two when it is relayed to a host.  With no count, one
session that opens sockets until the process has no descriptor left makes the portal accept
nobody.  So every socket of an identified user holds a slot here (``Portal.socket_middleware``:
one place for every route that upgrades), and a new one is refused while its user is at the
limit of ``[limits]``:

- a student: per login, ``max_sockets_per_user``;
- an instructor: per login, ``max_sockets_per_instructor``;
- an anonymous guest: per client address, ``max_sockets_per_address`` (a pseudonym costs one
  request, so a count per login would limit nothing there; the guests behind one address share
  the count).

0 is no limit.  A participant of a shared project and a spectator of a presentation count as
themselves.

The other half is how many descriptors the process may hold: ``raise_descriptor_limit()``, at
the start of ``sre-web``, for a unit of before or a start by hand (the shipped units set
``LimitNOFILE``).
"""
import contextlib
import logging
import time

from ..identity import Identity

log = logging.getLogger('sreweb.portal')

#: Close code of a terminal or display socket refused because its user has too many sockets open.
WS_TOO_MANY = 4429
#: The text of that refusal: of the 429 of the other sockets, and of the close frame.
TOO_MANY_TEXT = 'too many connections are open'
#: Seconds between two warnings of the log about one user at the limit.
WARN_EVERY = 60.0

KIND_STUDENT = 'student'
KIND_INSTRUCTOR = 'instructor'
KIND_ADDRESS = 'address'

#: The descriptors the process asks for: the ``LimitNOFILE`` of the shipped units.
DESCRIPTORS_WANTED = 65536
#: Under this many, the log of the portal warns at start.
DESCRIPTORS_LOW = 4096


class SocketLimits:
    def __init__(self, per_user: int = 0, per_instructor: int = 0, per_address: int = 0, clock=time.monotonic):
        self.limits = {KIND_STUDENT: per_user, KIND_INSTRUCTOR: per_instructor, KIND_ADDRESS: per_address}
        self.clock = clock
        # key -> the slots of its open sockets: the count of a key is the size of its set, so
        # nothing that is added and taken away can drift
        self._slots: dict[tuple, set] = {}
        self._warned: dict[tuple, float] = {}

    @staticmethod
    def key_of(identity: Identity, address: str) -> tuple:
        """``(kind, name)``: whose count a socket of *identity*, asked from *address*, goes to."""
        if identity.anonymous:
            return KIND_ADDRESS, address
        return (KIND_INSTRUCTOR if identity.is_instructor else KIND_STUDENT), identity.login

    def count(self, key: tuple) -> int:
        return len(self._slots.get(key, ()))

    def __len__(self) -> int:
        return sum(len(slots) for slots in self._slots.values())

    @contextlib.contextmanager
    def hold(self, identity: Identity, address: str):
        """A slot for one socket of *identity*, held for as long as the block lasts; ``None``,
        and nothing held, when its user is at the limit: the caller refuses the socket."""
        key = self.key_of(identity, address)
        limit = self.limits[key[0]]
        if limit and self.count(key) >= limit:
            self._refused(key, limit)
            yield None
            return
        slot = object()
        self._slots.setdefault(key, set()).add(slot)
        try:
            yield slot
        finally:
            slots = self._slots[key]
            slots.discard(slot)
            if not slots:
                del self._slots[key]
                self._warned.pop(key, None)

    def _refused(self, key: tuple, limit: int):
        """One line of the log per user at the limit and ``WARN_EVERY`` seconds: a client that
        tries again and again writes no more."""
        now = self.clock()
        last = self._warned.get(key)
        if last is not None and now - last < WARN_EVERY:
            return
        self._warned[key] = now
        kind, name = key
        log.warning("sockets: %s %s has %d open, the limit ([limits] %s): a new one is refused",
                    'the address' if kind == KIND_ADDRESS else f'the {kind}', name, self.count(key),
                    {KIND_STUDENT: 'max_sockets_per_user', KIND_INSTRUCTOR: 'max_sockets_per_instructor',
                     KIND_ADDRESS: 'max_sockets_per_address'}[kind])


def raise_descriptor_limit(wanted: int = DESCRIPTORS_WANTED) -> tuple:
    """Raise the soft limit of open files of this process to *wanted*, or to its hard limit when
    that is lower; a limit already as high is left as it is.  ``(before, after)``, the soft
    limit before and now: ``None`` is no limit (also a system that knows none)."""
    try:
        import resource
    except ImportError:
        return None, None
    unlimited = resource.RLIM_INFINITY

    def known(value):
        return None if value == unlimited else value
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = wanted if hard == unlimited else min(wanted, hard)
    if soft != unlimited and soft < target:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
        except (ValueError, OSError):
            pass        # refused by the system (a ceiling of its own): the limit stays
    return known(soft), known(resource.getrlimit(resource.RLIMIT_NOFILE)[0])


def describe_descriptors(before, after) -> tuple:
    """``(text, low)``: the line of the log at start, and whether the limit is a low one."""
    if after is None:
        return "file descriptors: no limit", False
    text = f"file descriptors: at most {after}"
    if before != after:
        text += f" (raised from {before})"
    low = after < DESCRIPTORS_LOW
    if low:
        text += (": a socket relayed to a host (the events of a project page, a terminal, the display) takes two, "
                 "set LimitNOFILE in the unit of the portal")
    return text, low
