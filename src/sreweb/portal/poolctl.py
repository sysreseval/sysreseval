"""``sre-web-tool ...``: manage the pool of the running portal from the command line,
through its administration API (``[admin] token`` of web.toml; stdlib ``urllib`` only).

  sre-web-tool list                 the hosts, their state, projects, load, terminals...
  sre-web-tool status               the spare capacity, the floor, the active hours, who is waking, the state file
  sre-web-tool add NAME --url URL --token TOKEN [--mac MAC | --wake-command CMD] [--max-projects N] [--power] [--instructors-only] [--priority GROUP:ORDER] [--total-usable-capacity PERCENT]
  sre-web-tool remove NAME [--force]
  sre-web-tool enable | disable | wake | poweroff | drain NAME
  sre-web-tool allow-local-drain | forbid-local-drain NAME   whether the host may ask for its own drain (sre set-drain)
  sre-web-tool priority NAME GROUP:ORDER   a new project goes to the lowest group that has an available host, and
                                    in it to the lowest order among the hosts without project (0:0 by default)
  sre-web-tool usable-capacity NAME PERCENT   the share of the memory and processors of the host its projects
                                    may fill (100 by default; with [pool] capacity = "resources")
  sre-web-tool reset-settings       the priority and the usable capacity of every host back to the values of
                                    the configuration
  sre-web-tool group-priorities     the hosts associated with users and user groups (the Group priority button
                                    of the Pool page), with their ids
  sre-web-tool remove-group-priorities --all | ID... | --group KEY [--group KEY...]
                                    remove these associations: all of them (a nightly cron), those of the ids,
                                    or every one that names one of the user groups
  sre-web-tool restart NAME | --all [--wait] [--timeout S]   the agents restart themselves (new code after an update)
  sre-web-tool preload NAME | --all | --failed   the hosts pull the Docker images of the labs, a few at a time
  sre-web-tool prune-images NAME | --all [--wait] [--timeout S]
                                    the hosts remove now the images no lab of theirs uses any more (the old
                                    versions); nothing is downloaded
  sre-web-tool close-inactive-labs [--instructors] [--exams] [-n | --dry-run] [--timeout S] TIME
                                    close the web projects whose owner has not acted for TIME (24h, 90m,
                                    1d...): neither the instructors' projects nor the exam ones unless asked
  sre-web-tool forget-hints --all | [--user LOGIN]... [--lab LAB]...
                                    forget the hints the students took, which the portal remembers to pass
                                    them on to their other projects of the same lab: all of them (a cron
                                    before a session), those of these students, those of these labs
"""
import argparse
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.request

from ..agent.runner import PRELOAD_PENDING, PRELOAD_RUNNING, PRELOAD_FAILED, PRUNE_RUNNING, PRUNE_DONE, PRUNE_FAILED
from ..config import (load_web_config, check_priority, check_usable_capacity, parse_duration, Priority, ConfigError,
                      DEFAULT_USABLE_CAPACITY, USABLE_CAPACITY_KEY)
from . import closeinactive as CI
from . import hintstore as HS
from .grouppriority import (ID_RE, KEY_ID, KEY_LOGINS, KEY_GROUPS, KEY_HOSTS, KEY_RESTRICTED, KEY_CREATED_BY,
                            KEY_CREATED_AT)
from .groups import group_key, parse_group_key
from ..identity import NETWORK_VERDICT, NETWORK_HUBS, NETWORK_OUTDATED, is_valid_login

PROG = 'sre-web-tool'
ERROR_WIDTH = 60
RESTART_WAIT_TIMEOUT = 180.0    # --wait: seconds for the agents to be back (the portal's hold is 120 s)
RESTART_POLL = 2.0              # --wait: seconds between two readings of the pool
PRUNE_WAIT_TIMEOUT = 1800.0     # prune-images --wait: seconds for the hosts to have removed their old images
_INTEGER_RE = re.compile(r'^-?\d+$')
# what argparse takes for a value and not for an option: a negative number and, added here for
# the sub-commands taking a priority, a "group:order" whose group is negative ("-1:5")
_NEGATIVE_VALUE_RE = re.compile(r'^-\d+(:-?\d+)?$|^-\d*\.\d+$')
COLUMNS = [('name', 'NAME'), ('state', 'STATE'), ('projects', 'PROJECTS'), ('load1', 'LOAD'),
           ('mem_available_mb', 'FREE MEM'), ('cpu_used', 'CPU'), ('terminals', 'TERMINALS'), ('occupied_by', 'OCCUPIED'),
           ('uptime', 'UPTIME'), ('source', 'SOURCE'), ('error', 'LAST ERROR')]
# `costs`: what a project of each lab costs a host (the rows are formatted by cost_rows())
COSTS_COLUMNS = [('lab', 'LAB'), ('weight', 'WEIGHT'), ('containers', 'CONTAINERS'), ('memory', 'MEMORY'),
                 ('cpu', 'CPU'), ('samples', 'PROJECTS'), ('source', 'SOURCE')]
# the column added after LAB on a pool that measured projects with two container engines
COSTS_ENGINE_COLUMN = ('engine', 'ENGINE')
# `group-priorities`: the hosts associated with users and user groups (the rows are formatted by
# group_priority_rows())
GROUP_PRIORITY_COLUMNS = [('id', 'ID'), ('users', 'USERS'), ('hosts', 'HOSTS'), ('reserved', 'RESERVED'),
                          ('by', 'BY'), ('since', 'SINCE')]
GROUP_PRIORITIES_PATH = '/api/pool/group-priorities'
#: The keys of the rows of the pool and of the answers of the group priority routes.
ROW_GROUP_PRIORITY = 'group_priority'
ROW_GROUP_RESTRICTED = 'group_restricted'
ANSWER_GROUP_PRIORITIES = 'group_priorities'
ANSWER_REMOVED = 'removed'
# `close-inactive-labs`: the projects whose owner has not acted for a time (closeinactive.py)
CLOSE_INACTIVE_PATH = '/api/pool/close-inactive'
CLOSE_WAIT_TIMEOUT = 3600.0     # seconds the closes are waited for (each evaluates first when its lab asks)
CLOSE_POLL = 2.0                # seconds between two readings of the job
INACTIVE_COLUMNS = [('host', 'HOST'), ('owner', 'OWNER'), ('lab', 'LAB'), ('inactive', 'INACTIVE')]
KEPT_COLUMNS = [*INACTIVE_COLUMNS, ('reason', 'REASON')]
REASON_TEXTS = {CI.REASON_NOT_WEB: 'Qt GUI', CI.REASON_OLD_AGENT: 'agent too old', CI.REASON_INSTRUCTOR: 'instructor',
                CI.REASON_ROLE_UNKNOWN: "owner's role unknown", CI.REASON_EXAM: 'exam',
                CI.REASON_CLOSING: 'being closed'}


class CallError(Exception):
    """A failed call of the portal: *code* is the HTTP status, None when it could not be reached."""

    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.message = message
        self.code = code

    def __str__(self):
        return f"{self.message} ({self.code})" if self.code is not None else self.message


class PoolClient:
    def __init__(self, url: str, token: str, cafile: str = ''):
        self.url = url.rstrip('/')
        self.token = token
        self.context = None
        if cafile:   # the portal's own certificate, reached on the loopback: pinned, whatever its names
            self.context = ssl.create_default_context(cafile=cafile)
            self.context.check_hostname = False

    def call(self, method: str, path: str, body=None):
        data = json.dumps(body).encode('utf-8') if body is not None else None
        request = urllib.request.Request(self.url + path, data=data, method=method,
                                         headers={'Authorization': f'Bearer {self.token}',
                                                  'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(request, timeout=60, context=self.context) as resp:
                text = resp.read().decode('utf-8')
        except urllib.error.HTTPError as e:
            text = e.read().decode('utf-8', 'replace')
            try:
                message = json.loads(text).get('error', text)
            except ValueError:
                message = text
            raise CallError(message, e.code)
        except (urllib.error.URLError, OSError) as e:
            raise CallError(f"cannot reach the portal at {self.url}: {e.reason if hasattr(e, 'reason') else e}")
        return json.loads(text) if text else None


# -- what the terminal is given -------------------------------------------------------------------
#
# Much of what this tool prints was said by somebody else: the reason an agent gives for what it
# cannot do, the error of a host, a login, a lab name, the name of a group.  A terminal obeys
# what it is sent (colours, the cursor moved over a line already printed, its title, a text
# written right to left), so none of it is printed as it is: everything goes through say(),
# which nothing of this file goes around (no print() but the two below).

def shown(text) -> str:
    """*text* as the terminal is given it: every character that is not printable (the control
    characters, ESC and the 8-bit controls among them, the line breaks, the marks that change
    the direction of the writing, a space that is not the space) written as its escape
    (``\\x1b``, ``\\n``, ``\\u202e``).  A printable text is returned as it is, and so is a text
    that went through here already."""
    text = str(text)
    if text.isprintable():
        return text
    return ''.join(c if c.isprintable() else c.encode('unicode_escape').decode('ascii') for c in text)


def say(*lines, file=None):
    """Print each of *lines* as one line of the terminal (``shown``): a line break inside one
    makes no other line.  *file*: ``sys.stderr`` for a failure."""
    for line in lines:
        print(shown(line), file=file)


def json_text(document) -> str:
    """*document* as the JSON of ``--json``: ASCII alone, ``json.dumps`` writing every other
    character and every control character as an escape."""
    return json.dumps(document, indent=2)


def say_json(document):
    print(json_text(document))


def say_table(rows: list, columns=COLUMNS):
    """Print the table of *rows* (``table``, whose cells hold no line break)."""
    say(*table(rows, columns).split('\n'))


def say_hosts(answer, as_json: bool):
    """Print the rows of hosts of an answer (one row, or a list of them): its JSON, or the
    table of `list`."""
    if as_json:
        say_json(answer)
    else:
        say_table(answer if isinstance(answer, list) else [answer])


def saves_unusable(row: dict) -> bool:
    """The host is meant to save and restore projects (``[saves] dir`` of its agent.toml) and
    cannot: its volume is not mounted, the marker of the store was never created…  The reason
    is the ``saves_error`` of the row.  Never an unreachable host, nor one whose agent or portal
    is older than the key."""
    return bool(row.get('reachable') and row.get('saves_configured') is True and not row.get('saves'))


def x11_unusable(row: dict) -> bool:
    """The host is meant to run the virtual X desktops of the projects (``[display] enabled`` of
    its agent.toml) and cannot: the account of the desktops does not exist, Xvnc or the window
    manager is not installed…  The reason is the ``display_error`` of the row, what the agent
    found at its start (a restart of the agent looks again).  Never an unreachable host, nor
    one whose agent or portal is older than the key (the X11 column of the Pool page)."""
    return bool(row.get('reachable') and row.get('display_configured') is True and not row.get('display'))


def network_problems(row: dict) -> list:
    """What `list` says of the cables of a reachable host (the Network column of the Pool page):
    ``no cable`` when the cables of a lab would be hubs with one of its engines (no network plugin
    of Kathara with the cable on its daemon, a Docker too old for it, no cable program of Podman), ``plugin outdated`` when
    a plugin that has the cable is not the build the sre of the host installs.  Nothing for an
    unreachable host, an agent or a portal older than the key, a daemon that was not read."""
    network = row.get('network')
    if not row.get('reachable') or not isinstance(network, dict):
        return []
    verdicts = {entry.get(NETWORK_VERDICT) for entry in network.values() if isinstance(entry, dict)}
    return [text for text, kinds in (('no cable', NETWORK_HUBS), ('plugin outdated', NETWORK_OUTDATED))
            if verdicts.intersection(kinds)]


def error_reasons(row: dict) -> str:
    """What the agent of a reachable host found that keeps it from doing what its agent.toml
    asks: the saves, then the desktops, joined; '' when there is nothing to say."""
    reasons = []
    if saves_unusable(row):
        reason = row.get('saves_error')
        reasons.append(f"saves: {reason}" if reason and isinstance(reason, str) else 'saves unusable')
    if x11_unusable(row):
        reason = row.get('display_error')
        reasons.append(f"x11: {reason}" if reason and isinstance(reason, str) else 'x11 unusable')
    return '; '.join(reasons)


def _cut(text: str) -> str:
    return text if len(text) <= ERROR_WIDTH else text[:ERROR_WIDTH - 1] + '…'


def _cell(row: dict, key: str) -> str:
    value = row.get(key)
    if key == 'projects':
        return f"{row.get('projects', 0)}/{row.get('max_projects', '?')}" if row.get('reachable') else '-'
    if key == 'load1':
        return f"{value:.2f}" if isinstance(value, (int, float)) else '-'
    if key == 'mem_available_mb':       # MemAvailable of the host (an older agent or portal says nothing)
        if isinstance(value, (int, float)) and row.get('reachable'):
            return f"{value / 1024:.1f}G"
        return '-' if row.get('reachable') else ''
    if key == 'cpu_used':       # the cores the projects of the host are counted for / those they may use
        capacity = row.get('cpu_capacity')
        if isinstance(value, (int, float)) and isinstance(capacity, (int, float)) and row.get('reachable'):
            return f"{value:.1f}/{capacity:.1f}"
        return '-' if row.get('reachable') else ''
    if key == 'terminals':
        return str(value) if row.get('reachable') else '-'
    if key == 'occupied_by':
        return ','.join(value) if value else ('-' if row.get('reachable') else '')
    if key == 'uptime':
        if not isinstance(value, (int, float)):
            return '-' if row.get('reachable') else ''
        hours, minutes = divmod(int(value) // 60, 60)
        return f"{hours}h{minutes:02d}"
    if key == 'state':
        extra = []
        if row.get('waking_for') is not None:
            extra.append(f"{row['waking_for']}s")
        if row.get('wake_failures'):
            extra.append(f"{row['wake_failures']} failed")
        if row.get('local_drain'):      # asked on the host itself (sre set-drain)
            extra.append('local drain')
        elif row.get('drain') and value != 'draining':
            extra.append('drain')
        if row.get('restart_sent'):
            extra.append('restart')
        if row.get('exam_hold') and value != 'exam':    # about to be locked by an exam of the Exams page
            extra.append('kept for an exam')
        if row.get('memory_room') == 0 and row.get('reachable'):    # [pool] project_memory_mb: no new project
            extra.append('memory full')
        if row.get('cpu_room') == 0 and row.get('reachable'):       # [pool] capacity = "resources": no new project
            extra.append('cpu full')
        if row.get('vm_room') == 0 and row.get('reachable'):        # ... nor in its virtual machine (kathara-kvm)
            extra.append('vm full')
        if row.get('preload') == PRELOAD_RUNNING:       # the Docker images: pulling (image 2 of 5), waiting, failed
            total = row.get('preload_total')
            extra.append(f"preload {row.get('preload_current', 0)}/{total}" if total else 'preload')
        elif row.get('preload') == PRELOAD_PENDING:
            extra.append('preload queued')
        elif row.get('preload') == PRELOAD_FAILED:
            extra.append('preload failed')
        if row.get('prune') == PRUNE_RUNNING:           # the images no lab uses: being removed, or it failed
            extra.append('pruning')
        elif row.get('prune') == PRUNE_FAILED:
            extra.append('prune failed')
        if saves_unusable(row):         # [saves] of its agent.toml: the reason is in LAST ERROR
            extra.append('saves unusable')
        if x11_unusable(row):           # [display] of its agent.toml: the reason is in LAST ERROR
            extra.append('x11 unusable')
        extra += network_problems(row)  # the network plugin of Kathara, the cable program of Podman
        if row.get('instructors_only'):
            extra.append('instructors')
        if row.get(ROW_GROUP_RESTRICTED):       # the Group priority button of the Pool page: for its users alone
            extra.append('reserved for groups')
        elif row.get(ROW_GROUP_PRIORITY):       # ... or where their projects go first
            extra.append('group priority')
        if row.get('priority') not in (None, 0, str(Priority())):    # group:order, not the default: the lowest is used first
            extra.append(f"priority {row['priority']}")
        if row.get(USABLE_CAPACITY_KEY) not in (None, DEFAULT_USABLE_CAPACITY):     # not the whole host
            extra.append(f"capacity {row[USABLE_CAPACITY_KEY]}%")
        return value + (f" ({', '.join(extra)})" if extra else '')
    if key == 'error':
        if row.get('reachable'):        # a reachable host: the cell is free for what its agent found
            return _cut(error_reasons(row))
        return _cut(value or '')
    return '' if value is None else str(value)


def _figure(value, form: str) -> str:
    return form.format(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else '-'


def cost_rows(labs: list) -> list:
    """The rows of ``GET /api/pool/costs`` as `costs` prints them (``COSTS_COLUMNS``): the weight
    the lab declares, the containers its projects had, the memory and the cores one more project
    is counted for, the projects that were measured, and where the cost comes from; ``engine``
    is empty for the row of the lab itself and names the engine of a row that follows it."""
    return [{'lab': str(row.get('lab', '')), 'engine': str(row.get('engine') or ''),
             'weight': _figure(row.get('weight'), '{:g}'),
             'containers': _figure(row.get('containers'), '{:.0f}'), 'memory': _figure(row.get('mem_mb'), '{:.0f}M'),
             'cpu': _figure(row.get('cpu'), '{:.3f}'), 'samples': _figure(row.get('samples'), '{:.0f}'),
             'source': str(row.get('source', ''))} for row in labs if isinstance(row, dict)]


def cost_columns(rows: list) -> list:
    """The columns of the table of `costs`: with ENGINE after LAB when a row names an engine."""
    if any(row.get('engine') for row in rows):
        return [COSTS_COLUMNS[0], COSTS_ENGINE_COLUMN, *COSTS_COLUMNS[1:]]
    return COSTS_COLUMNS


def cost_lines(costs: dict) -> list:
    """What `costs` prints above its table: the cost of a lab the pool knows nothing of, what a
    unit of weight stands for and what the measures of the pool say it is, the file."""
    def pair(value) -> str:
        if not isinstance(value, dict):
            return '?'
        return f"{_figure(value.get('mem_mb'), '{:g}')} MiB, {_figure(value.get('cpu'), '{:g}')} core"
    lines = [f"a lab never seen, without weight: {pair(costs.get('default'))}"]
    measured = costs.get('measured_unit')
    lines.append(f"one unit of weight: {pair(costs.get('weight_unit'))}"
                 + (f" (measured on this pool: {pair(measured)})" if measured else " (nothing measured yet)"))
    if costs.get('error'):
        lines.append(f"costs: NOT SAVED in {costs.get('file') or '?'}: {costs['error']}")
    else:
        lines.append(f"costs: {costs.get('file') or 'not kept (no state file)'}")
    return lines


def group_priority_rows(entries: list) -> list:
    """The associations of ``GET /api/pool/group-priorities`` as `group-priorities` prints them
    (``GROUP_PRIORITY_COLUMNS``): the user groups (their keys) then the logins, the hosts, whether
    the hosts are reserved for these users, who made it (empty: the tool) and when."""
    def names(entry, key) -> list:
        value = entry.get(key)
        return [str(v) for v in value] if isinstance(value, list) else []

    def since(entry) -> str:
        at = entry.get(KEY_CREATED_AT)
        if isinstance(at, bool) or not isinstance(at, (int, float)) or at <= 0:
            return ''
        try:
            return time.strftime('%Y-%m-%d %H:%M', time.localtime(at))
        except (OverflowError, OSError, ValueError):
            return ''
    return [{'id': str(entry.get(KEY_ID, '')), 'users': ', '.join(names(entry, KEY_GROUPS) + names(entry, KEY_LOGINS)),
             'hosts': ', '.join(names(entry, KEY_HOSTS)), 'reserved': 'yes' if entry.get(KEY_RESTRICTED) else 'no',
             'by': str(entry.get(KEY_CREATED_BY) or ''), 'since': since(entry)}
            for entry in entries if isinstance(entry, dict)]


def group_priorities(client: PoolClient) -> list:
    answer = client.call('GET', GROUP_PRIORITIES_PATH)
    entries = (answer or {}).get(ANSWER_GROUP_PRIORITIES)
    return [entry for entry in entries if isinstance(entry, dict)] if isinstance(entries, list) else []


def naming_a_group(entries: list, keys: list) -> list:
    """The associations of *entries* that name one of the user groups *keys* (canonical)."""
    wanted = set(keys)
    return [entry for entry in entries
            if isinstance(entry.get(KEY_GROUPS), list) and wanted.intersection(entry[KEY_GROUPS])]


def remove_group_priorities(client: PoolClient, *, everything: bool, ids: list, groups: list, as_json: bool) -> int:
    """``remove-group-priorities --all`` (one request: whatever is there when it arrives),
    ``... ID...`` (an id that names nothing is a failure: 1 at the end, the others removed) or
    ``... --group KEY`` (every association that names one of these user groups, whatever else it
    names; none is not a failure).  The ids removed are printed, the failures on stderr."""
    failures = []
    if everything:
        removed = (client.call('DELETE', GROUP_PRIORITIES_PATH) or {}).get(ANSWER_REMOVED) or []
    else:
        if groups:
            ids = [entry[KEY_ID] for entry in naming_a_group(group_priorities(client), groups)
                   if isinstance(entry.get(KEY_ID), str) and ID_RE.match(entry[KEY_ID])]
        removed = []
        for id_ in dict.fromkeys(ids):
            try:
                client.call('DELETE', f"{GROUP_PRIORITIES_PATH}/{id_}")
                removed.append(id_)
            except CallError as e:
                if groups and e.code == 404:    # removed by somebody else since the list was read
                    continue
                failures.append(f"{id_}: {e}")
    if as_json:
        say_json({ANSWER_REMOVED: removed})
    elif removed:
        say(f"{len(removed)} group {'priority' if len(removed) == 1 else 'priorities'} removed: {', '.join(removed)}")
    elif not failures:
        say("no group priority to remove")
    for failure in failures:
        say(f"{PROG}: {failure}", file=sys.stderr)
    return 1 if failures else 0


def hints_line(hints) -> str:
    """The line of ``status`` about the hints the students took, which the portal passes on to
    their other projects of the same lab (the key ``hints`` of the pool status); ``''`` for a
    portal older than that."""
    if not isinstance(hints, dict):
        return ''
    if not hints.get(HS.STATUS_TRANSFER):
        return "hints: not passed on to the other projects of a lab ([hints] transfer = false)"
    directory = hints.get(HS.STATUS_DIRECTORY) or ''
    if hints.get(HS.STATUS_ERROR):
        where = f"NOT SAVED in {directory or '?'}: {hints[HS.STATUS_ERROR]}"
    else:
        where = f"kept in {directory}" if directory else "not kept across a restart (no state file)"
    keep = hints.get(HS.STATUS_KEEP) or 0
    silent = hints.get(HS.STATUS_SILENT) or []
    older = f"; agents that do not tell their hints: {', '.join(map(str, silent))}" if silent else ''
    # a host that tells more than the portal keeps of one: a bound to raise, or a host to look at
    trimmed, cut = hints.get(HS.STATUS_TRIMMED), hints.get(HS.STATUS_CUT)
    if isinstance(trimmed, dict) and trimmed:
        older += ("; over the bounds of one host ([hints] max_levels_per_host, max_students_per_host), their oldest "
                  f"levels forgotten: {', '.join(f'{name} ({count})' for name, count in sorted(trimmed.items()))}")
    if isinstance(cut, list) and cut:
        older += f"; reports read in part (more than one report may hold): {', '.join(map(str, cut))}"
    return (f"hints: {hints.get(HS.STATUS_LEVELS, 0)} level(s) taken by {hints.get(HS.STATUS_STUDENTS, 0)} student(s) "
            f"remembered {'for ' + duration_text(keep) if keep else 'for ever'}, {where}; "
            f"{hints.get(HS.STATUS_GIVEN, 0)} given to other projects since the portal started{older}")


def forget_hints(client: PoolClient, *, everything: bool, logins: list, labs: list, as_json: bool) -> int:
    """``forget-hints --all`` or ``... --user LOGIN --lab LAB``: the levels the portal no longer
    remembers are counted (none is not a failure: the line of a cron stays quiet about nothing
    but that)."""
    body = {HS.KEY_ALL: True} if everything else {HS.KEY_LOGINS: logins, HS.KEY_LABS: labs}
    answer = client.call('DELETE', HS.HINTS_PATH, body) or {}
    if as_json:
        say_json(answer)
    else:
        forgotten = answer.get(HS.ANSWER_FORGOTTEN) or 0
        say(f"{forgotten} hint level(s) forgotten" if forgotten else "no hint to forget")
    return 0


def duration_text(seconds) -> str:
    """``2d03h05`` (a day or more), ``5h07``, ``0h12``; ``-`` for what is no number."""
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or seconds < 0:
        return '-'
    hours, minutes = divmod(int(seconds) // 60, 60)
    days, hours = divmod(hours, 24)
    return f"{days}d{hours:02d}h{minutes:02d}" if days else f"{hours}h{minutes:02d}"


def inactive_rows(entries: list) -> list:
    """The entries of ``POST /api/pool/close-inactive`` as `close-inactive-labs` prints them
    (``INACTIVE_COLUMNS`` / ``KEPT_COLUMNS``)."""
    return [{'host': str(e.get(CI.KEY_HOST, '')), 'owner': str(e.get(CI.KEY_OWNER, '')),
             'lab': str(e.get(CI.KEY_LAB, '')), 'inactive': duration_text(e.get(CI.KEY_INACTIVE)),
             'reason': REASON_TEXTS.get(e.get(CI.KEY_REASON), str(e.get(CI.KEY_REASON, '')))}
            for e in entries if isinstance(e, dict)]


def kept_line(kept: list) -> str:
    """``kept: 4 (instructor 2, exam 1, Qt GUI 1)``: the projects inactive for the time that
    stay, counted by reason in the order of ``closeinactive.REASONS``."""
    counts = {}
    for e in kept:
        if isinstance(e, dict):
            counts[e.get(CI.KEY_REASON)] = counts.get(e.get(CI.KEY_REASON), 0) + 1
    order = [r for r in CI.REASONS if r in counts] + [r for r in counts if r not in CI.REASONS]
    return f"kept: {sum(counts.values())} (" + ', '.join(f"{REASON_TEXTS.get(r, r)} {counts[r]}" for r in order) + ")"


def close_inactive(client: PoolClient, *, inactive: float, instructors: bool, exams: bool, dry_run: bool,
                   timeout: float, as_json: bool) -> int:
    """``close-inactive-labs``: the portal selects the web projects whose owner has not acted
    for *inactive* seconds and closes them in the background (the evaluation their lab asks
    for, then the stop); the job is read every CLOSE_POLL seconds until it ends, at most
    *timeout* seconds.  With *dry_run* nothing is closed: what would be, and what is kept with
    its reason.  1 when a close failed or the job did not end in time."""
    answer = client.call('POST', CLOSE_INACTIVE_PATH, {CI.BODY_INACTIVE: inactive, CI.BODY_INSTRUCTORS: instructors,
                                                       CI.BODY_EXAMS: exams, CI.BODY_DRY_RUN: dry_run}) or {}
    selected = [e for e in answer.get(CI.ANSWER_SELECTED) or [] if isinstance(e, dict)]
    kept = [e for e in answer.get(CI.ANSWER_KEPT) or [] if isinstance(e, dict)]
    job = answer.get(CI.ANSWER_JOB)
    if not as_json:
        if selected:
            say(f"{'would close' if dry_run else 'closing'} {len(selected)} project(s) inactive for "
                f"{duration_text(inactive)} or more:")
            say_table(inactive_rows(selected), INACTIVE_COLUMNS)
        else:
            say(f"nothing to close (no project inactive for {duration_text(inactive)} or more"
                f"{' that is not kept' if kept else ''})")
        if kept:
            say(kept_line(kept))
            if dry_run:
                say_table(inactive_rows(kept), KEPT_COLUMNS)
        if dry_run and answer.get(CI.ANSWER_UNREACHABLE):
            say(f"not asked (unreachable): {', '.join(map(str, answer[CI.ANSWER_UNREACHABLE]))}")
    failures = []
    if isinstance(job, dict) and job.get('running'):
        deadline = time.monotonic() + timeout
        while job.get('running') and time.monotonic() < deadline:
            time.sleep(min(CLOSE_POLL, max(0.0, deadline - time.monotonic())))
            latest = (client.call('GET', CLOSE_INACTIVE_PATH) or {}).get(CI.ANSWER_JOB)
            if not isinstance(latest, dict):
                break
            job = latest
        if job.get('running'):
            failures.append(f"the closes go on: {job.get('done', 0)} of {job.get('total', '?')} done after "
                            f"{timeout:.0f} s")
    if isinstance(job, dict):
        for error in job.get('errors') or []:
            if isinstance(error, dict):
                failures.append(f"{error.get('host', '?')} {error.get('rln', '?')}: {error.get('error', '')}")
        if job.get('failed', 0) > len(job.get('errors') or []):
            failures.append(f"{job['failed'] - len(job.get('errors') or [])} more close(s) failed")
    if as_json:
        say_json({**answer, CI.ANSWER_JOB: job})
    elif isinstance(job, dict) and not job.get('running'):
        say(f"{job.get('closed', 0)} closed, {job.get('failed', 0)} failed")
    for failure in failures:
        say(f"{PROG}: {failure}", file=sys.stderr)
    return 1 if failures else 0


def table(rows: list, columns=COLUMNS) -> str:
    """The lines of a table, joined: the titles, then a line per row.  Each cell is what the
    terminal may be given (``shown``): a value with a line break stays in its cell."""
    cells = [[shown(_cell(row, key)) for key, _ in columns] for row in rows]
    widths = [max(len(title), *(len(c[i]) for c in cells)) if cells else len(title) for i, (_, title) in enumerate(columns)]
    lines = ['  '.join(title.ljust(widths[i]) for i, (_, title) in enumerate(columns)).rstrip()]
    for c in cells:
        lines.append('  '.join(c[i].ljust(widths[i]) for i in range(len(columns))).rstrip())
    return '\n'.join(lines)


def _portal_url(cfg) -> str:
    """The URL of the running portal for this command: its listening port (never the reverse
    proxy), under its ``base_path`` when the site lives in a sub-path."""
    host, port = cfg.listen
    if host in ('0.0.0.0', '', '::'):
        host = '127.0.0.1'
    scheme = 'https' if cfg.tls_cert else 'http'
    return f"{scheme}://{host}:{port}{cfg.base_path}"


def restart_hosts(client: PoolClient, names: list | None, *, wait: bool, timeout: float, as_json: bool) -> int:
    """``restart NAME`` / ``restart --all`` (*names* None: every reachable host of the pool,
    whatever its state: the point is the code of the agent): one POST per host, answered at
    once (the agents restart concurrently, once their sre commands are over).  With *wait*, the
    pool is read every RESTART_POLL seconds until each agent is back with an uptime younger
    than its request, at most *timeout* seconds.  The rows of the hosts restarted are printed,
    the failures on stderr; 1 when any failed."""
    if names is None:
        names = [row['name'] for row in client.call('GET', '/api/pool') if row.get('reachable')]
        if not names:
            say(f"{PROG}: no reachable host in the pool", file=sys.stderr)
            return 1
    rows, sent, failures = _post_each(client, names, 'restart')
    if wait and sent:
        failures.extend(_wait_restarted(client, sent, timeout, rows))
    return _report(rows, failures, as_json)


def _post_each(client: PoolClient, names: list, action: str) -> tuple:
    """One ``POST /api/pool/hosts/<name>/<action>`` per host: the rows answered, when each
    request was accepted (``{name: monotonic time}``) and the texts of the failures."""
    rows, sent, failures = [], {}, []
    for name in names:
        try:
            rows.append(client.call('POST', f"/api/pool/hosts/{name}/{action}"))
            sent[name] = time.monotonic()
        except CallError as e:
            failures.append(f"{name}: {e}")
    return rows, sent, failures


def _report(rows: list, failures: list, as_json: bool) -> int:
    """The rows on stdout, the failures on stderr; 1 when any failed."""
    if rows:
        say_hosts(rows, as_json)
    for failure in failures:
        say(f"{PROG}: {failure}", file=sys.stderr)
    return 1 if failures else 0


def preload_hosts(client: PoolClient, names: list | None, *, failed_only: bool, as_json: bool) -> int:
    """``preload NAME`` / ``preload --all`` (*names* None: every reachable host whose agent
    knows the preload) / ``preload --failed`` (those whose last preload failed): the hosts are
    asked to pull the Docker images of the labs, each waits for its turn (``preload queued`` in
    ``list``) and the portal lets ``[pool] max_preloads`` of them download at the same time.  The
    rows of the hosts asked are printed, the failures on stderr; 1 when any failed."""
    if names is None:
        rows = [row for row in client.call('GET', '/api/pool') if row.get('reachable') and row.get('preload')]
        names = [row['name'] for row in rows if not failed_only or row['preload'] == PRELOAD_FAILED]
        if not names:
            if failed_only:
                say("no host whose preload failed")
                return 0
            say(f"{PROG}: no reachable host whose agent knows the preload", file=sys.stderr)
            return 1
    rows, _, failures = _post_each(client, names, 'preload')
    return _report(rows, failures, as_json)


def megabytes_text(mb) -> str:
    """A size the portal gives in MiB, as a person reads it: 512 MiB, 12.3 GiB."""
    return f"{mb / 1024:.1f} GiB" if mb >= 1024 else f"{mb} MiB"


def prune_result(row: dict) -> str:
    """What the last removal of the old images did on the host of *row*: one line."""
    said = f"{row.get('name')}: {row.get('prune_removed', 0)} image(s) removed"
    if row.get('prune_freed_mb'):
        said += f", {megabytes_text(row['prune_freed_mb'])} freed"
    if row.get('prune_not_removed'):
        said += f", {row['prune_not_removed']} not removed"
    return said


def prune_hosts(client: PoolClient, names: list | None, *, wait: bool, timeout: float, as_json: bool) -> int:
    """``prune-images NAME`` / ``prune-images --all`` (*names* None: every reachable host whose
    agent knows it): the hosts remove now, from the image stores their preloads fill, the images
    that no lab of theirs names and no container was made from (the old versions); nothing is
    downloaded and no turn is waited for.  The rows of the hosts asked are printed (``pruning``
    in their state), the failures on stderr; with *wait* the pool is read every RESTART_POLL
    seconds until each host has finished, and one line per host tells what it removed.  1 when
    a host refused, failed or did not finish within *timeout* seconds."""
    if names is None:
        names = [row['name'] for row in client.call('GET', '/api/pool') if row.get('reachable') and row.get('prune')]
        if not names:
            say(f"{PROG}: no reachable host whose agent knows the removal of the old images", file=sys.stderr)
            return 1
    rows, sent, failures = _post_each(client, names, 'prune-images')
    if not (wait and sent):
        return _report(rows, failures, as_json)
    failures.extend(_wait_pruned(client, sent, timeout, rows))
    if as_json:
        return _report(rows, failures, as_json)
    for row in rows:
        if row.get('prune') == PRUNE_DONE:
            say(prune_result(row))
    return _report([], failures, as_json)


def _wait_pruned(client: PoolClient, sent: dict, timeout: float, rows: list) -> list:
    """Read the pool until no host of *sent* is removing its old images any more; *rows* are
    replaced by the last ones read.  The texts of the hosts whose removal failed, and of those
    that did not finish (or do not answer any more) after *timeout* seconds."""
    deadline = time.monotonic() + timeout
    pending = set(sent)
    latest = {row.get('name'): row for row in rows}
    while pending:
        pending = {name for name in pending
                   if not latest.get(name, {}).get('reachable') or latest[name].get('prune') == PRUNE_RUNNING}
        if not pending or time.monotonic() >= deadline:
            break
        time.sleep(min(RESTART_POLL, max(0.0, deadline - time.monotonic())))
        for row in client.call('GET', '/api/pool'):
            latest[row['name']] = row
    rows[:] = [latest.get(row.get('name'), row) for row in rows]
    failures = []
    for row in rows:
        name = row.get('name')
        if name in pending:
            failures.append(f"{name}: the old images were not all removed within {timeout:.0f} s" if row.get('reachable')
                            else f"{name}: does not answer any more")
        elif row.get('prune') == PRUNE_FAILED:
            failures.append(f"{name}: {row.get('prune_error') or 'the removal of the old images failed'}")
    return failures


def _wait_restarted(client: PoolClient, sent: dict, timeout: float, rows: list) -> list:
    """Read the pool until every host of *sent* (``{name: monotonic time of its request}``) is
    reachable with an agent uptime younger than the request (the value of the portal's last
    poll, a few seconds old at most); *rows* are replaced by the last ones read.  The texts of
    the hosts not back after *timeout* seconds."""
    deadline = time.monotonic() + timeout
    pending = dict(sent)
    latest = {}
    while pending:
        time.sleep(min(RESTART_POLL, max(0.0, deadline - time.monotonic())))
        now = time.monotonic()
        for row in client.call('GET', '/api/pool'):
            latest[row['name']] = row
            when = pending.get(row['name'])
            if when is not None and row.get('reachable') and isinstance(row.get('agent_uptime'), (int, float)) \
                    and row['agent_uptime'] + 0.5 < now - when:      # rounded to the second by the agent
                del pending[row['name']]
        if now >= deadline:
            break
    rows[:] = [latest.get(row.get('name'), row) for row in rows]
    failures = []
    for name in pending:
        row = latest.get(name, {})
        if row.get('reachable'):
            failures.append(f"{name}: did not restart within {timeout:.0f} s (agent up for {row.get('agent_uptime')} s)")
        else:
            failures.append(f"{name}: did not come back within {timeout:.0f} s")
    return failures


def _priority(text: str) -> str:
    """A priority given on the command line, as the portal reads it: "group:order", or one
    integer, that order in group 0 (the argparse type of ``priority`` and ``add --priority``)."""
    try:
        return str(check_priority(int(text) if _INTEGER_RE.match(text) else text, "the priority"))
    except ConfigError as e:
        raise argparse.ArgumentTypeError(str(e))


def _usable_capacity(text: str) -> int:
    """A share of a host given on the command line, as the portal reads it: a percentage, an
    integer from 1 to 100 (the argparse type of ``usable-capacity`` and ``add
    --total-usable-capacity``)."""
    try:
        return check_usable_capacity(int(text) if _INTEGER_RE.match(text) else text, "the usable capacity")
    except ConfigError as e:
        raise argparse.ArgumentTypeError(str(e))


def _inactive_time(text: str) -> float:
    """The time of `close-inactive-labs`: ``24h``, ``90m``, ``1d``, ``3600`` (seconds), above
    zero (an argparse type)."""
    try:
        seconds = parse_duration(text.strip(), "the time")
    except ConfigError as e:
        raise argparse.ArgumentTypeError(str(e))
    if seconds <= 0:
        raise argparse.ArgumentTypeError("the time must be above zero")
    return seconds


def _group_priority_id(text: str) -> str:
    """The id of an association, as `group-priorities` lists it (an argparse type)."""
    if not ID_RE.match(text):
        raise argparse.ArgumentTypeError(f"{text!r} is not the id of a group priority (eight hexadecimal digits: "
                                         f"see `{PROG} group-priorities`)")
    return text


def _login(text: str) -> str:
    """The login of a user (an argparse type)."""
    if not is_valid_login(text):
        raise argparse.ArgumentTypeError(f"{text!r} is not a login")
    return text


def _lab_file(text: str) -> str:
    """A lab as the lab list or a project names it, ``sre/dhcp.py`` or ``sre@dhcp.py`` (an
    argparse type)."""
    if not text.strip() or len(text) > HS.MAX_LAB or not text.isprintable():
        raise argparse.ArgumentTypeError(f"{text!r} is not the name of a lab")
    return text.strip()


def _user_group(text: str) -> str:
    """A user group given on the command line, as the portal keeps it: its key ``kind:name``, a
    bare name being a department (an argparse type)."""
    kind, name = parse_group_key(text.strip())
    if not name:
        raise argparse.ArgumentTypeError(f"{text!r} is not a user group (department:NAME, directory:NAME, "
                                         f"custom:NAME, or the name of a department)")
    return group_key(kind, name)


def main(argv, default_config: str) -> int:
    parser = argparse.ArgumentParser(prog=PROG, description="manage the pool of the running portal")
    parser.add_argument('--config', default=default_config, help="web.toml (the portal address and the admin token)")
    parser.add_argument('--url', default=None, help="the portal (default: from the configuration)")
    parser.add_argument('--token', default=None, help="the admin token (default: [admin] token of the configuration)")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument('--json', action='store_true', help="JSON output")
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('list', help="the hosts of the pool", parents=[common])
    sub.add_parser('status', help="spare capacity, floor, active hours, hosts waking, the state file",
                   parents=[common])
    sub.add_parser('costs', help="what a project of each lab costs a host (memory, processors): measured on "
                                 "the running projects, else from the weight the lab declares", parents=[common])
    add = sub.add_parser('add', help="add a host", parents=[common])
    add.add_argument('name')
    add.add_argument('--url', required=True, dest='host_url', help="the agent, e.g. https://10.0.0.11:8451")
    add.add_argument('--token', required=True, dest='host_token', help="the token of agent.toml")
    add.add_argument('--mac', default='', help="Wake-on-LAN address")
    add.add_argument('--wake-command', default='', help="command waking the host ({name}, {mac})")
    add.add_argument('--max-projects', type=int, default=25)
    add.add_argument('--power', action='store_true', help="the portal may power it off")
    add.add_argument('--instructors-only', action='store_true', help="only the instructors' projects are placed there")
    add.add_argument('--priority', type=_priority, default=None, metavar='GROUP:ORDER',
                     help="the lowest group is used first, then the lowest order in it (default: 0:0)")
    add.add_argument('--total-usable-capacity', type=_usable_capacity, default=None, metavar='PERCENT',
                     help="the share of the memory and processors of the host its projects may fill, 1 to 100 "
                          "(100)")
    remove = sub.add_parser('remove', help="remove a host", parents=[common])
    remove.add_argument('name')
    remove.add_argument('--force', action='store_true', help="even with projects (they stay on the host)")
    for action, text in (('enable', "place projects on the host again"), ('disable', "no new project (the running ones go on, the host is never powered off)"),
                         ('wake', "wake the host now"), ('poweroff', "power the host off now (refused with projects)"),
                         ('drain', "no new project, power off when empty"),
                         ('allow-local-drain', "the host may ask for its own drain (sre set-drain there), until its next boot"),
                         ('forbid-local-drain', "the host may not ask for its own drain, until its next boot; "
                                                "cancels the one it asked for")):
        sub.add_parser(action, help=text, parents=[common]).add_argument('name')
    priority = sub.add_parser('priority', help="set the priority of the host, group:order: a new project goes to the "
                                               "lowest group that has an available host and, in it, to the lowest "
                                               "order among the hosts without project; the hosts are woken in that "
                                               "order and powered off in the reverse one", parents=[common])
    priority.add_argument('name')
    priority.add_argument('value', type=_priority, metavar='GROUP:ORDER',
                          help="two integers, 0:0 by default (negative ones: before the others; one integer: "
                               "that order in group 0)")
    usable = sub.add_parser('usable-capacity', help="set the share of the memory and of the processors of the host "
                                                    "its projects may fill, in percent (100: the whole host); "
                                                    "it counts with [pool] capacity = \"resources\"",
                            parents=[common])
    usable.add_argument('name')
    usable.add_argument('value', type=_usable_capacity, metavar='PERCENT', help="an integer from 1 to 100")
    sub.add_parser('reset-settings', help="the priority and the usable capacity of every host back to the values "
                                          "of the configuration (web.toml; the entry it was added with for a "
                                          "host added by hand)", parents=[common])
    sub.add_parser('group-priorities', help="the hosts associated with users and user groups (the Group priority "
                                            "button of the Pool page): their projects go to these hosts first",
                   parents=[common])
    ungroup = sub.add_parser('remove-group-priorities',
                             help="remove associations of hosts with users and user groups: all of them (--all, "
                                  "e.g. from a nightly cron), those of the ids `group-priorities` lists, or "
                                  "every one that names a user group (--group)", parents=[common])
    ungroup.add_argument('ids', nargs='*', type=_group_priority_id, metavar='ID',
                         help="the id of an association (see `group-priorities`)")
    ungroup.add_argument('--all', action='store_true', help="every association")
    ungroup.add_argument('--group', action='append', default=[], type=_user_group, metavar='KEY', dest='groups',
                         help="every association that names this user group: department:NAME, directory:NAME, "
                              "custom:NAME, or the name of a department (may be given several times)")
    for parser_with_priority in (add, priority):      # "-1:5" is a value there, as "-2" is everywhere
        parser_with_priority._negative_number_matcher = _NEGATIVE_VALUE_RE
    restart = sub.add_parser('restart', help="the agent of a host restarts itself (new code after an update; "
                                             "the projects stay, the open terminals are lost)", parents=[common])
    restart.add_argument('name', nargs='?', help="the host (or --all)")
    restart.add_argument('--all', action='store_true', help="every reachable host of the pool")
    restart.add_argument('--wait', action='store_true', help="wait until the agents are back")
    restart.add_argument('--timeout', type=float, default=RESTART_WAIT_TIMEOUT,
                         help="seconds to wait with --wait (default: %(default)s)")
    preload = sub.add_parser('preload', help="the host pulls the Docker images of the labs when its turn comes "
                                             "(the portal lets a few hosts download at a time)", parents=[common])
    preload.add_argument('name', nargs='?', help="the host (or --all, --failed)")
    preload.add_argument('--all', action='store_true', help="every reachable host of the pool")
    preload.add_argument('--failed', action='store_true', help="the hosts whose last preload failed")
    prune = sub.add_parser('prune-images', help="the host removes now, from its image stores, the images that no "
                                                "lab of it names and no container was made from: the old versions "
                                                "(nothing is downloaded; images_kept_by_prune of its params.py are "
                                                "kept)", parents=[common])
    prune.add_argument('name', nargs='?', help="the host (or --all)")
    prune.add_argument('--all', action='store_true', help="every reachable host of the pool")
    prune.add_argument('--wait', action='store_true', help="wait until the hosts have finished, and tell what "
                                                           "each removed")
    prune.add_argument('--timeout', type=float, default=PRUNE_WAIT_TIMEOUT,
                       help="seconds to wait with --wait (default: %(default)s)")
    inactive = sub.add_parser('close-inactive-labs',
                              help="close the projects started from the web site whose owner has not acted for "
                                   "TIME (typed in a terminal, answered, evaluated, applied a state, used the "
                                   "project page; an open page alone is no activity): each is evaluated first "
                                   "when its lab asks, then stopped; the projects of the Qt GUI are never closed",
                              parents=[common])
    inactive.add_argument('time', type=_inactive_time, metavar='TIME',
                          help="24h, 90m, 1d, or a number of seconds")
    inactive.add_argument('--instructors', action='store_true',
                          help="the projects of instructors too (and those whose owner's role is not known)")
    inactive.add_argument('--exams', action='store_true',
                          help="the exam projects too, and the projects of a host in exam mode")
    inactive.add_argument('-n', '--dry-run', action='store_true',
                          help="close nothing: list what would be closed and what is kept, with the reason")
    inactive.add_argument('--timeout', type=float, default=CLOSE_WAIT_TIMEOUT,
                          help="seconds to wait for the closes (default: %(default)s)")
    forget = sub.add_parser('forget-hints',
                            help="forget the hints the students took, which the portal remembers to pass them on "
                                 "to their other projects of the same lab: all of them (--all, e.g. from a cron "
                                 "before a session), those of some students (--user), those of some labs (--lab), "
                                 "or those of these students in these labs (both); the hints of a project that "
                                 "still runs are learnt again at once", parents=[common])
    forget.add_argument('--all', action='store_true', help="everything")
    forget.add_argument('--user', action='append', default=[], type=_login, metavar='LOGIN', dest='logins',
                        help="what this student took (may be given several times)")
    forget.add_argument('--lab', action='append', default=[], type=_lab_file, metavar='LAB', dest='labs',
                        help="what was taken in this lab, named as the lab list does: sre/dhcp.py (may be given "
                             "several times)")
    args = parser.parse_args(argv)
    if args.command == 'restart' and bool(args.name) == args.all:
        restart.error("give a host name or --all")
    if args.command == 'preload' and (bool(args.name), args.all, args.failed).count(True) != 1:
        preload.error("give a host name, --all or --failed")
    if args.command == 'prune-images' and bool(args.name) == args.all:
        prune.error("give a host name or --all")
    if args.command == 'remove-group-priorities' and (bool(args.ids), args.all, bool(args.groups)).count(True) != 1:
        ungroup.error("give --all, ids, or --group")
    if args.command == 'forget-hints' and args.all == bool(args.logins or args.labs):
        forget.error("give --all, or --user and / or --lab")

    url, token, cafile = args.url, args.token, ''
    if url is None or token is None:
        try:
            cfg = load_web_config(args.config)
        except ConfigError as e:
            say(f"{PROG}: {e}", file=sys.stderr)
            return 1
        if url is None:
            url, cafile = _portal_url(cfg), cfg.tls_cert
        token = token or cfg.admin.token
    if not token:
        say(f"{PROG}: no administration token ([admin] token in web.toml, or --token)", file=sys.stderr)
        return 1
    client = PoolClient(url, token, cafile)
    try:
        return _dispatch(client, args)
    except CallError as e:
        say(f"{PROG}: {e}", file=sys.stderr)
        return 1


def _dispatch(client: PoolClient, args) -> int:
    if args.command == 'list':
        rows = client.call('GET', '/api/pool')
        say_hosts(rows, args.json)
    elif args.command == 'status':
        status = client.call('GET', '/api/pool/status')
        if args.json:
            say_json(status)
        else:
            say(f"spare capacity: {status['spare_projects']} project slot(s) (wanted: {status['wanted_spare']})")
            say(f"hosts awake: {status['awake']} (floor: {status['min_hosts_up']} during {status['active_hours']}, "
                f"{'active' if status['active_now'] else 'inactive'} now)")
            say(f"waking: {', '.join(status['waking']) or 'none'}")
            say(f"idle host timeout: {status['idle_host_timeout'] or 'never (the nightly cron)'}")
            if 'project_memory_mb' in status:   # an older portal says nothing
                memory = status.get('project_memory_mb') or 0
                if memory:
                    full = ', '.join(status.get('memory_full') or []) or 'none'
                    say(f"memory per project: {memory} MiB (memory full: {full})")
                else:
                    say("memory per project: not checked")
            if status.get('capacity') == 'resources':   # the hosts hold what their memory and processors hold
                reference = status.get('reference') or {}
                full = ', '.join(status.get('cpu_full') or []) or 'none'
                memory_full = ', '.join(status.get('memory_full') or []) or 'none'
                say(f"capacity: resources (a slot: {_figure(reference.get('mem_mb'), '{:g}')} MiB, "
                    f"{_figure(reference.get('cpu'), '{:g}')} core; memory full: {memory_full}; cpu full: {full})")
                if status.get('vm_full'):       # the hosts whose virtual machine (kathara-kvm) holds no more project
                    say(f"virtual machines: {_figure(status.get('vm_memory_reserve_mb'), '{:g}')} MiB of each for "
                        f"its guest; vm full: {', '.join(status['vm_full'])}")
            elif 'capacity' in status:
                say("capacity: projects (the number of projects of a host)")
            if 'cpu_target' in status:          # the load of a host in memory and processors (an older portal says nothing)
                unit = status.get('weight_unit') or {}
                share = status['cpu_target'] * 100 if isinstance(status['cpu_target'], (int, float)) else None
                say(f"load of a host: {_figure(status.get('memory_reserve_mb'), '{:g}')} MiB of memory kept free, "
                    f"{_figure(share, '{:.0f}')} % of its processors for the projects; "
                    f"one unit of weight: {_figure(unit.get('mem_mb'), '{:g}')} MiB, "
                    f"{_figure(unit.get('cpu'), '{:g}')} core")
            if 'max_preloads' in status:        # the preloads of the Docker images (an older portal says nothing)
                running = status.get('preloading') or []
                names = f" ({', '.join(running)})" if running else ''
                say(f"image preloads: {len(running)} running{names}, {status.get('preload_queued', 0)} queued, "
                    f"{status.get('preload_failed', 0)} failed (at most {status['max_preloads']} at a time)")
            # the removal of the images no lab uses, when there is something to say
            if status.get('pruning') or status.get('prune_failed'):
                pruning = status.get('pruning') or []
                names = f" ({', '.join(pruning)})" if pruning else ''
                say(f"old images: being removed on {len(pruning)} host(s){names}, "
                    f"{status.get('prune_failed', 0)} failed")
            # the hints the students took, passed on to their other projects of the same lab (an
            # older portal says nothing); the state of the pool stays the last line
            if hints_line(status.get(HS.STATUS_KEY)):
                say(hints_line(status.get(HS.STATUS_KEY)))
            # what is changed by hand, kept across the restarts of the portal (an older portal says nothing)
            if status.get('state_error'):
                say(f"pool state: NOT SAVED in {status.get('state_file') or '?'}: {status['state_error']}")
            elif 'state_file' in status:
                say(f"pool state: {status['state_file'] or 'not kept (no state file)'}")
    elif args.command == 'costs':
        costs = client.call('GET', '/api/pool/costs')
        if args.json:
            say_json(costs)
        else:
            say(*cost_lines(costs))
            rows = cost_rows(costs.get('labs') or [])
            say_table(rows, cost_columns(rows))
    elif args.command == 'add':
        body = {'name': args.name, 'url': args.host_url, 'token': args.host_token, 'max_projects': args.max_projects,
                'mac': args.mac, 'wake_command': args.wake_command, 'power': args.power,
                'instructors_only': args.instructors_only}
        if args.priority is not None:   # left out unless given: a portal not restarted yet refuses what it does not know
            body['priority'] = args.priority
        if args.total_usable_capacity is not None:      # the same
            body[USABLE_CAPACITY_KEY] = args.total_usable_capacity
        row = client.call('POST', '/api/pool/hosts', body)
        say_hosts(row, args.json)
    elif args.command == 'priority':
        row = client.call('POST', f"/api/pool/hosts/{args.name}/priority", {'priority': args.value})
        say_hosts(row, args.json)
    elif args.command == 'usable-capacity':
        row = client.call('POST', f"/api/pool/hosts/{args.name}/usable-capacity",
                          {USABLE_CAPACITY_KEY: args.value})
        say_hosts(row, args.json)
    elif args.command == 'reset-settings':
        answer = client.call('POST', '/api/pool/reset-settings')
        names = (answer or {}).get('reset') or []
        if args.json:
            say_json(answer)
        else:
            say(f"settings reset on {len(names)} host(s): {', '.join(names)}" if names else "nothing to reset")
    elif args.command == 'group-priorities':
        entries = group_priorities(client)
        if args.json:
            say_json(entries)
        else:
            if entries:
                say_table(group_priority_rows(entries), GROUP_PRIORITY_COLUMNS)
            else:
                say("no group priority")
    elif args.command == 'remove-group-priorities':
        return remove_group_priorities(client, everything=args.all, ids=args.ids, groups=args.groups,
                                       as_json=args.json)
    elif args.command == 'remove':
        client.call('DELETE', f"/api/pool/hosts/{args.name}" + ('?force=1' if args.force else ''))
        say(f"{args.name} removed")
    elif args.command == 'restart':
        return restart_hosts(client, None if args.all else [args.name], wait=args.wait, timeout=args.timeout,
                             as_json=args.json)
    elif args.command == 'preload':
        return preload_hosts(client, [args.name] if args.name else None, failed_only=args.failed, as_json=args.json)
    elif args.command == 'prune-images':
        return prune_hosts(client, None if args.all else [args.name], wait=args.wait, timeout=args.timeout,
                           as_json=args.json)
    elif args.command == 'close-inactive-labs':
        return close_inactive(client, inactive=args.time, instructors=args.instructors, exams=args.exams,
                              dry_run=args.dry_run, timeout=args.timeout, as_json=args.json)
    elif args.command == 'forget-hints':
        return forget_hints(client, everything=args.all, logins=args.logins, labs=args.labs, as_json=args.json)
    else:
        row = client.call('POST', f"/api/pool/hosts/{args.name}/{args.command}")
        say_hosts(row, args.json)
    return 0
