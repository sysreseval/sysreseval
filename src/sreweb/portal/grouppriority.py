"""The group priorities of the pool (the *Group priority* button of the Pool page): hosts
associated with users and user groups.

An association names users (logins and group keys ``kind:name`` of ``groups.py``) and hosts.  A
new project of one of these users goes to these hosts first: among them as among the hosts of
the pool (their priorities, then their load), and on any other host when none of them takes it.
With ``restricted`` the hosts are reserved: the automatic placement gives them to nobody else.
A user may be in several associations (their hosts add up); a host may be in several: reserved
by one of them, it takes the users of every association that lists it and nobody else.

Pure: no clock but the one given, no network, nothing of the pool (which keeps the registry in
its state file and asks it at each placement: ``pool.Pool.pick``)."""
import logging
import re
import secrets
import time
from dataclasses import dataclass
from typing import Iterable

from ..identity import clean_group, is_valid_login
from .groups import group_key, parse_group_key

log = logging.getLogger('sreweb.portal')

#: The most associations the pool keeps, users and groups one association names, hosts it lists.
MAX_GROUP_PRIORITIES = 200
MAX_AUDIENCE = 1000
MAX_HOSTS = 500
MAX_HOST_NAME = 200
#: The id of an association: eight random hexadecimal digits, never given twice (the id of a
#: removed association names nothing afterwards: a page left open or a command typed from an
#: old listing cannot remove another one).
ID_RE = re.compile(r'^[0-9a-f]{8}$')
#: The keys of an association, in the state file of the pool, in the answers of the routes and
#: (the first four after the id) in the body of a request.
KEY_ID = 'id'
KEY_LOGINS = 'logins'
KEY_GROUPS = 'groups'
KEY_HOSTS = 'hosts'
KEY_RESTRICTED = 'restricted'
KEY_CREATED_BY = 'created_by'
KEY_CREATED_AT = 'created_at'


@dataclass(frozen=True)
class GroupPriority:
    """One association: the users (*logins*, and the members of *groups*, canonical keys) whose
    projects go to *hosts* first; *restricted*: these hosts take nobody else's."""
    id: str
    logins: frozenset
    groups: frozenset
    hosts: tuple
    restricted: bool = False
    created_by: str = ''
    created_at: float = 0.0

    def includes(self, login: str, keys: Iterable[str] = ()) -> bool:
        """Whether the user *login*, member of the groups *keys* (canonical), is one of its users."""
        return login in self.logins or not self.groups.isdisjoint(keys)

    def to_dict(self) -> dict:
        """As the state file and the routes give it: lists in one order, so that what is read
        back from the file is what was written."""
        return {KEY_ID: self.id, KEY_LOGINS: sorted(self.logins), KEY_GROUPS: sorted(self.groups),
                KEY_HOSTS: list(self.hosts), KEY_RESTRICTED: self.restricted,
                KEY_CREATED_BY: self.created_by, KEY_CREATED_AT: self.created_at}


def checked_audience(logins, groups) -> tuple:
    """``(logins, groups)`` of an association as two frozensets: valid logins, and the groups as
    canonical keys (``kind:name``, a bare name being a department) with non-empty names, the
    rules of the audience of a presentation; at least one of either.  ``ValueError`` otherwise."""
    if not isinstance(logins, list) or not isinstance(groups, list):
        raise ValueError("logins and groups must be lists")
    if len(logins) + len(groups) > MAX_AUDIENCE:
        raise ValueError(f"at most {MAX_AUDIENCE} users and user groups")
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
    if not logins and not keys:
        raise ValueError("at least one user or one user group is needed")
    return frozenset(logins), frozenset(keys)


def checked_hosts(value, known_hosts=None, kept: Iterable[str] = ()) -> tuple:
    """The hosts of an association, sorted: distinct names of the pool (*known_hosts* when
    given; a name of *kept*, the hosts the association already lists, is accepted even when the
    pool no longer has it), at least one.  ``ValueError`` otherwise."""
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError("hosts must be a list of host names")
    names = [v.strip() for v in value if v.strip()]
    if not names:
        raise ValueError("at least one host is needed")
    if len(names) > MAX_HOSTS:
        raise ValueError(f"at most {MAX_HOSTS} hosts")
    if len(set(names)) != len(names):
        raise ValueError("a host is listed twice")
    kept = set(kept)
    for name in names:
        if len(name) > MAX_HOST_NAME or not name.isprintable():
            raise ValueError(f"invalid host name {name!r}")
        if known_hosts is not None and name not in known_hosts and name not in kept:
            raise ValueError(f"unknown host {name!r}")
    return tuple(sorted(names))


def parse_group_priority(body, known_hosts=None, kept: Iterable[str] = ()) -> dict:
    """What a request, or an entry of the state file, says of an association: ``{logins, groups,
    hosts, restricted}`` checked (``checked_audience``, ``checked_hosts``), as the keyword
    arguments of ``GroupPriorities.add`` / ``update``.  ``ValueError`` otherwise."""
    if not isinstance(body, dict):
        raise ValueError("a JSON object is expected")
    logins, groups = checked_audience(body.get(KEY_LOGINS, []), body.get(KEY_GROUPS, []))
    hosts = checked_hosts(body.get(KEY_HOSTS), known_hosts, kept)
    restricted = body.get(KEY_RESTRICTED, False)
    if not isinstance(restricted, bool):
        raise ValueError("restricted must be true or false")
    return {KEY_LOGINS: logins, KEY_GROUPS: groups, KEY_HOSTS: hosts, KEY_RESTRICTED: restricted}


class GroupPriorities:
    """The associations of the pool, in the order they were made."""

    def __init__(self):
        self._entries: dict[str, GroupPriority] = {}
        # the ids given since the start, removed ones included: none is given twice
        self._given: set = set()

    def __len__(self) -> int:
        return len(self._entries)

    def __iter__(self):
        return iter(self._entries.values())

    def get(self, id_) -> GroupPriority | None:
        return self._entries.get(id_)

    def _new_id(self) -> str:
        while True:
            id_ = secrets.token_hex(4)
            if id_ not in self._given:
                return id_

    def _keep(self, entry: GroupPriority) -> GroupPriority:
        self._entries[entry.id] = entry
        self._given.add(entry.id)
        return entry

    def add(self, *, logins, groups, hosts, restricted: bool = False, created_by: str = '',
            now: float | None = None) -> GroupPriority:
        """A new association (the arguments as ``parse_group_priority`` gives them);
        ``ValueError`` when the registry is full."""
        if len(self._entries) >= MAX_GROUP_PRIORITIES:
            raise ValueError(f"at most {MAX_GROUP_PRIORITIES} group priorities")
        return self._keep(GroupPriority(
            id=self._new_id(), logins=frozenset(logins), groups=frozenset(groups), hosts=tuple(hosts),
            restricted=restricted, created_by=created_by,
            created_at=round(time.time() if now is None else now, 3)))

    def update(self, id_, *, logins, groups, hosts, restricted: bool = False) -> GroupPriority | None:
        """The association *id_* with other users, hosts or reservation (who made it and when
        are kept); ``None`` when there is none."""
        entry = self._entries.get(id_)
        if entry is None:
            return None
        return self._keep(GroupPriority(
            id=entry.id, logins=frozenset(logins), groups=frozenset(groups), hosts=tuple(hosts),
            restricted=restricted, created_by=entry.created_by, created_at=entry.created_at))

    def remove(self, ids: Iterable[str]) -> list:
        """The associations of *ids* removed (unknown ids ignored): those that were there."""
        return [entry for entry in (self._entries.pop(id_, None) for id_ in list(ids)) if entry is not None]

    def clear(self) -> list:
        return self.remove(list(self._entries))

    def to_list(self) -> list:
        return [entry.to_dict() for entry in self._entries.values()]

    def load(self, entries, where: str = 'group priorities'):
        """The associations of the state file (*entries*, what ``to_list`` wrote) in place of the
        ones held.  An entry that is not an association (edited by hand into something else) is
        told in the journal and skipped, as is one beyond ``MAX_GROUP_PRIORITIES``."""
        self._entries = {}
        for number, raw in enumerate(entries if isinstance(entries, list) else [], 1):
            try:
                entry = _from_dict(raw)
                if entry.id in self._entries:
                    raise ValueError(f"the id {entry.id} is used twice")
                if len(self._entries) >= MAX_GROUP_PRIORITIES:
                    raise ValueError(f"at most {MAX_GROUP_PRIORITIES} group priorities")
            except ValueError as e:
                log.error("%s: entry %d is ignored: %s", where, number, e)
                continue
            self._keep(entry)

    # -- what the placement and the displays ask ------------------------------------------------

    def restricted_hosts(self) -> set:
        """The hosts an association reserves for its users."""
        return {host for entry in self._entries.values() if entry.restricted for host in entry.hosts}

    def restricted(self, host: str) -> bool:
        return any(entry.restricted and host in entry.hosts for entry in self._entries.values())

    def by_host(self) -> dict:
        """host -> the ids of the associations that list it, in the order they were made."""
        found: dict[str, list] = {}
        for entry in self._entries.values():
            for host in entry.hosts:
                found.setdefault(host, []).append(entry.id)
        return found

    def of_host(self, host: str) -> list:
        return self.by_host().get(host, [])

    def preference(self, login: str, keys: Iterable[str] = ()) -> tuple:
        """``(preferred, closed)`` for the user *login*, member of the groups *keys* (canonical):
        the hosts their projects go to first (those of every association they are in), and the
        hosts the automatic placement never gives them (reserved by an association, and none of
        those that list the host has them)."""
        keys = set(keys)
        preferred, closed = set(), set()
        for entry in self._entries.values():
            if entry.includes(login, keys):
                preferred.update(entry.hosts)
            elif entry.restricted:
                closed.update(entry.hosts)
        return preferred, closed - preferred


def _from_dict(raw) -> GroupPriority:
    """An entry of the state file as an association; ``ValueError`` when it is not one."""
    spec = parse_group_priority(raw)
    id_ = raw.get(KEY_ID)
    if not isinstance(id_, str) or not ID_RE.match(id_):
        raise ValueError(f"invalid id {id_!r}")
    created_by = raw.get(KEY_CREATED_BY, '')
    if not isinstance(created_by, str) or (created_by and not is_valid_login(created_by)):
        raise ValueError(f"invalid login {created_by!r}")
    created_at = raw.get(KEY_CREATED_AT, 0.0)
    if isinstance(created_at, bool) or not isinstance(created_at, (int, float)) \
            or not 0 <= created_at < float('inf'):
        raise ValueError(f"invalid time {created_at!r}")
    return GroupPriority(id=id_, logins=spec[KEY_LOGINS], groups=spec[KEY_GROUPS], hosts=spec[KEY_HOSTS],
                         restricted=spec[KEY_RESTRICTED], created_by=created_by,
                         created_at=round(float(created_at), 3))
