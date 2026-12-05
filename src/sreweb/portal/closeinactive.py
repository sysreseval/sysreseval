"""The projects ``sre-web-tool close-inactive-labs TIME`` closes: those nobody acted on for TIME.

The activity of a project is the last action of its owner (``inactive_s`` of the rows of the
agents, ``Project.inactive_seconds()``: typing in a terminal, answering, evaluating, applying a
state, a gesture on the project page, by the owner or a participant of a shared project; since
the project was created when none was seen), the Last action column of the Watch page.  It is
not the idle clock of the agent's own reaper, which an open page resets: a tab left open keeps
a project alive for ever there.

Kept whatever the time: the projects of the Qt GUI (the agent knows nothing of their activity),
those of an agent older than ``inactive_s``, and those a close job is already stopping; kept
unless asked, the projects of an instructor (an owner whose role is not known counting as one)
and the exam projects (an exam of the web site, or a host in exam mode).

Pure: the rows are those of ``GET /v1/projects?all=1`` as ``Pool.projects_of`` gathers them."""

#: Why a project inactive for the time is kept (the ``reason`` of its entry).
REASON_NOT_WEB = 'qt_gui'               # not started from the web site (not managed by the agent)
REASON_OLD_AGENT = 'old_agent'          # its agent does not tell the activity (older than the key)
REASON_INSTRUCTOR = 'instructor'        # its owner is an instructor (without --instructors)
REASON_ROLE_UNKNOWN = 'role_unknown'    # its owner's role is not known (without --instructors)
REASON_EXAM = 'exam'                    # an exam project, or on a host in exam mode (without --exams)
REASON_CLOSING = 'closing'              # a close job is stopping it already
REASONS = (REASON_NOT_WEB, REASON_OLD_AGENT, REASON_INSTRUCTOR, REASON_ROLE_UNKNOWN, REASON_EXAM,
           REASON_CLOSING)

#: The keys of an entry, and of the answer of ``POST /api/pool/close-inactive``.
KEY_HOST = 'host'
KEY_RLN = 'running_lab_name'
KEY_OWNER = 'owner'
KEY_LAB = 'lab_name'
KEY_TITLE = 'title'
KEY_INACTIVE = 'inactive_s'
KEY_REASON = 'reason'
ANSWER_SELECTED = 'selected'
ANSWER_KEPT = 'kept'
ANSWER_ACTIVE = 'active'
ANSWER_UNREACHABLE = 'unreachable'
ANSWER_JOB = 'job'
#: The keys of the body of the request.
BODY_INACTIVE = 'inactive'
BODY_INSTRUCTORS = 'instructors'
BODY_EXAMS = 'exams'
BODY_DRY_RUN = 'dry_run'

#: The agents' row keys read here.
ROW_INACTIVE = 'inactive_s'
ROW_OWNER_INSTRUCTOR = 'owner_instructor'


def _seconds(value) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        return None
    return int(value)


def entry(row: dict, inactive: int | None, reason: str = '') -> dict:
    out = {KEY_HOST: str(row.get('host', '')), KEY_RLN: str(row.get('running_lab_name', '')),
           KEY_OWNER: str(row.get('owner', '')), KEY_LAB: str(row.get('lab_name', '')),
           KEY_TITLE: str(row.get('title', '') or ''), KEY_INACTIVE: inactive}
    if reason:
        out[KEY_REASON] = reason
    return out


def select(rows: list, *, inactive_s: float, instructors: bool = False, exams: bool = False,
           exam_hosts=(), closing=()) -> tuple[list, list, int]:
    """``(selected, kept, active)``: the entries of the projects to close, those inactive for
    *inactive_s* seconds at least that are kept with their reason, and the number of the
    projects acted on more recently (whatever else they are).  *exam_hosts*: the names of the
    hosts in exam mode; *closing*: the ``(host, running lab name)`` a close job is stopping."""
    exam_hosts, closing = set(exam_hosts), set(closing)
    selected, kept, active = [], [], 0
    for row in rows:
        if not isinstance(row, dict) or not row.get('running_lab_name'):
            continue
        if row.get('managed') is not True:      # a project of the Qt GUI: never
            kept.append(entry(row, None, REASON_NOT_WEB))
            continue
        if ROW_INACTIVE not in row:
            kept.append(entry(row, None, REASON_OLD_AGENT))
            continue
        inactive = _seconds(row.get(ROW_INACTIVE))
        if inactive is None:
            kept.append(entry(row, None, REASON_OLD_AGENT))
            continue
        if inactive < inactive_s:
            active += 1
            continue
        role = row.get(ROW_OWNER_INSTRUCTOR)
        if (row.get('host'), row.get('running_lab_name')) in closing:
            reason = REASON_CLOSING
        elif not exams and (row.get('exam') is not None or row.get('host') in exam_hosts):
            reason = REASON_EXAM
        elif not instructors and role is True:
            reason = REASON_INSTRUCTOR
        elif not instructors and role is not False:
            reason = REASON_ROLE_UNKNOWN
        else:
            reason = ''
        (kept if reason else selected).append(entry(row, inactive, reason))
    selected.sort(key=lambda e: (-e[KEY_INACTIVE], e[KEY_HOST], e[KEY_RLN]))
    kept.sort(key=lambda e: (REASONS.index(e[KEY_REASON]), e[KEY_HOST], e[KEY_RLN]))
    return selected, kept, active


def parse_body(body) -> tuple[float, bool, bool, bool]:
    """``(inactive_s, instructors, exams, dry_run)`` of the body of the request; ``ValueError``
    (the text of the 400) for anything else: a time that is no positive number of seconds, a
    flag that is no boolean, an unknown key."""
    if not isinstance(body, dict):
        raise ValueError("a JSON object is expected")
    unknown = set(body) - {BODY_INACTIVE, BODY_INSTRUCTORS, BODY_EXAMS, BODY_DRY_RUN}
    if unknown:
        raise ValueError(f"unknown key {sorted(unknown)[0]!r}")
    inactive = body.get(BODY_INACTIVE)
    if isinstance(inactive, bool) or not isinstance(inactive, (int, float)) or not 0 < inactive < float('inf'):
        raise ValueError(f"{BODY_INACTIVE}: a positive number of seconds is expected")
    flags = []
    for key in (BODY_INSTRUCTORS, BODY_EXAMS, BODY_DRY_RUN):
        value = body.get(key, False)
        if not isinstance(value, bool):
            raise ValueError(f"{key}: true or false is expected")
        flags.append(value)
    return float(inactive), flags[0], flags[1], flags[2]
