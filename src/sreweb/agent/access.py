"""The access rules of the agent, as pure functions (``AccessError`` carries the HTTP status).

The ``sre`` CLI only checks, in user mode, that the project belongs to the caller or to root
(``params.check_project_owner``; ``resolve_running_lab_name`` still accepts a substring among
those), and ``allow_connection``, ``allow_self_grade`` or the user-allowed states are enforced by
the Qt GUI only.  The agent therefore checks, before spawning anything: the exact running lab
name, its owner (an instructor is served by a privileged call, which the CLI never checks), the
visibility of a device, the state, and the flags of the lab (``allow_save_restore`` for the
saved projects: ``sre save`` checks it too, the agent says so before spawning anything).
"""
import os
import re

from SRE import hints as hints_log, link_states, params
from ..config import client_allowed   # noqa: F401  (re-exported: the peer check of ``allowed_clients``)
from ..identity import Identity, ROLE_INSTRUCTOR, CONTAINER_ENGINES

_RLN = re.compile(params.running_lab_name_match_pattern)
#: The kinds of a device of the Terminals tab.
DEVICE_MACHINE = 'machine'
DEVICE_SWITCH = 'switch'


class AccessError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def check_running_lab_name(rln: str) -> str:
    """The running lab name of a request: exactly ``<timestamp>@@@<lab>@@@<owner>``, no path
    component.  Existence is checked by the registry (404)."""
    if not rln or '/' in rln or '\\' in rln or '\0' in rln or rln in ('.', '..') or not _RLN.match(rln):
        raise AccessError(404, "unknown project")
    return rln


def owner_of(rln: str) -> str:
    return params.get_username_from_running_lab_name(rln)


def check_owner(rln: str, identity: Identity, *, participants: bool = False):
    """The project belongs to the user, or the user is an instructor; with *participants*, a
    student the portal says the owner shares the project with is let in too (the routes that
    stay the owner's — the close, the save — never pass it)."""
    if owner_of(rln) == identity.login or identity.role == ROLE_INSTRUCTOR:
        return
    if participants and identity.participant:
        return
    raise AccessError(403, "not your project")


def is_participant(rln: str, identity: Identity) -> bool:
    """A student on a project somebody else shares with them (the portal's word: the
    ``participant`` flag of the identity); never the owner, never an instructor."""
    return identity.participant and identity.role != ROLE_INSTRUCTOR and owner_of(rln) != identity.login


def check_shareable(info: dict, *, managed: bool, exam: bool):
    """What a participant is never let into, whatever the portal says: an exam project, a
    project the agent did not start (the Qt GUI's), and a debug or instructor-mode project
    (they open every device and every state, and hold the instructor texts)."""
    if exam:
        raise AccessError(403, "an exam project is never shared")
    if not managed:
        raise AccessError(403, "this project was not started from the web site")
    if info.get('debug_project') or info.get('instructor_mode'):
        raise AccessError(403, "a debug or instructor-mode project is never shared")


def is_privileged_caller(rln: str, identity: Identity) -> bool:
    """An instructor acting on a project that is not theirs: the agent runs ``sre`` privileged
    for them (no ``--user``, their own login), never as the student, so a student's cooldown,
    counters and answers are untouched by the help they get.  The owner, instructor or not,
    follows the student path."""
    return identity.role == ROLE_INSTRUCTOR and owner_of(rln) != identity.login


def check_hint(info: dict, question, level) -> tuple:
    """The hint a page asks for, ``(question hash, level)``: a question of ``info.json`` that
    has hints, and one of its levels.  400 for what is no question hash or no whole number, 404
    for a question the project does not have or that has no such hint.  Whether the level is
    the next one of the student is not decided here (``sre hint`` does, under its lock)."""
    if not isinstance(question, str) or not question:
        raise AccessError(400, "a question is expected")
    if isinstance(level, bool) or not isinstance(level, int):
        raise AccessError(400, "a level is expected")
    for q in info.get('questions', []) or []:
        if isinstance(q, dict) and q.get('question_hash') == question:
            levels, _ = hints_log.of_question(q)
            if not 1 <= level <= levels:
                raise AccessError(404, "this question has no such hint")
            return question, level
    raise AccessError(404, "unknown question")


def engine_of_info(info) -> str:
    """The container engine an ``info.json`` tells: the one of a debug project, ``''`` for every
    other project.  ``sre`` writes it for debug projects only (a student is not told which
    engine runs a project); it is checked again here, so that nothing else reaches a browser."""
    if not isinstance(info, dict) or info.get('debug_project') is not True:
        return ''
    engine = info.get('container_engine')
    return engine if isinstance(engine, str) and engine in CONTAINER_ENGINES else ''


def instructor_view_allowed(info: dict, identity: Identity) -> bool:
    """The instructor view shows the instructor() texts and every state: instructors only, on
    the projects that hold those texts (instructor mode or debug project), like the "Instructor
    mode" button of the Qt GUI."""
    return (identity.role == ROLE_INSTRUCTOR and identity.instructor_view
            and bool(info.get('instructor_mode') or info.get('debug_project')))


def sees_hidden(identity: Identity) -> bool:
    """Who is shown the hidden machines of a project whose info.json lists them (a debug
    project): an instructor, but not a student watching a presentation, whom the portal relays
    under the presenter's identity with the spectator flag."""
    return identity.role == ROLE_INSTRUCTOR and not identity.spectator


def told_of_evaluation(identity: Identity, *, privileged: bool) -> bool:
    """Who is told that an evaluation started from a page runs on a project (the
    ``evaluation_running`` event, the ``evaluation`` key of the project).  A self-evaluation
    (the owner's, a participant's): everybody on the project, since it holds the project and
    its wait is everybody's.  An instructor's evaluation of somebody else's project
    (*privileged*): the instructors only, never a student watching a presentation, whom the
    portal relays under the presenter's identity with the spectator flag; the student is shown
    neither that evaluation nor its result."""
    return not privileged or (identity.role == ROLE_INSTRUCTOR and not identity.spectator)


def full_schema_allowed(info: dict, identity: Identity) -> bool:
    """The Full Schema tab draws the hidden machines: instructors only (never the spectators of
    a presentation), on a debug project (the only one whose info.json lists them), whatever the
    "Instructor mode" button, which only switches the instructor texts there, like in the Qt GUI."""
    return sees_hidden(identity) and bool(info.get('debug_project'))


def log_allowed(info: dict, identity: Identity, *, debug: bool | None = None) -> bool:
    """The operations log of a project: a debug project, or the instructor view of an
    instructor-mode one.  Never for the spectators of a presented debug project: the log names
    its hidden machines and what was run in them.  *debug*: whether the project is a debug one
    when the caller knows it from another source than info.json (the marker file)."""
    is_debug = bool(info.get('debug_project')) if debug is None else bool(debug)
    if identity.spectator and (is_debug or info.get('debug_project')):
        return False
    return is_debug or instructor_view_allowed(info, identity)


def data_allowed(info: dict, identity: Identity, *, debug: bool | None = None) -> bool:
    """The Data of a project (its ``data.json``: the values the lab drew, its secrets among
    them): an instructor on a debug project, and nobody else.  Never a student, whatever the
    project; never the spectators of a presentation, whom the portal relays under the
    presenter's identity with the spectator flag; never a participant of a shared project.
    *debug*: what the marker file of the project says, when the caller knows it: the project
    must then be a debug one for both, info.json and the marker (what decides that the file is
    read and sent); without it info.json alone (what lists the tab, which sends nothing)."""
    if identity.role != ROLE_INSTRUCTOR or identity.spectator or identity.participant:
        return False
    if not isinstance(info, dict) or info.get('debug_project') is not True:
        return False
    return debug is None or debug is True


def visible_machines(info: dict, identity: Identity) -> list:
    """The machines a user may see: never the hidden ones for a student (info.json lists them
    only for debug projects, which an instructor may inspect), nor for the spectators of a
    presentation."""
    machines = info.get('machines', []) or []
    if sees_hidden(identity):
        return list(machines)
    return [m for m in machines if not m.get('hidden', False)]


def hidden_networks(info: dict) -> set:
    """The names of the networks only hidden machines use (the info.json of a debug project
    lists them with the others): unknown to the students like those machines, and left out of
    the Schema tab by the same rule (``schema_graph.build_graph``)."""
    of_hidden, of_visible = set(), set()
    for m in info.get('machines', []) or []:
        networks = {i.get('network') for i in m.get('interfaces', []) or []}
        if m.get('hidden', False):
            of_hidden |= networks
        else:
            of_visible |= networks
    return of_hidden - of_visible


def as_students_see(switch: dict) -> dict:
    """A network of info.json as a student is told of it: a cable-hub is a cable (the hub the hidden
    machines of the grading listen on is not told; only a debug project's info.json names it)."""
    if switch.get('mode') == params.network_mode_cable_hub:
        return {**switch, 'mode': params.network_mode_cable}
    return switch


def visible_switches(info: dict, identity: Identity) -> list:
    """The networks a user may see: every one of info.json but, for who does not see the hidden
    machines, those only hidden machines use (:func:`hidden_networks`), and a cable-hub told as a
    cable (:func:`as_students_see`)."""
    switches = list(info.get('switches', []) or [])
    if sees_hidden(identity):
        return switches
    unseen = hidden_networks(info)
    return [as_students_see(s) for s in switches if s.get('name') not in unseen]


def links_shown(info: dict, identity: Identity) -> bool:
    """Whether a user is shown the state of the links in the Networks tab: an instructor always,
    a student (a participant and a spectator of a presentation as well) unless the lab says
    otherwise (``show_link_states = False``); nobody on a host that turned it off."""
    return params.link_states_interval > 0 and (sees_hidden(identity) or link_states.told_to_students(info))


def visible_links(info: dict, states: dict, identity: Identity) -> dict:
    """*states* (``sre links``, every machine) cut to what a user may be told: an instructor every
    machine they see, a student the machines they may open themself, never a hidden one.  A
    machine left out is not in the answer at all."""
    if not links_shown(info, identity):
        return {}
    told = {m.get('name') for m in link_states.machines_told(info, student=not sees_hidden(identity))}
    return {name: states[name] for name in (m.get('name') for m in visible_machines(info, identity))
            if name in told and name in states}


def device_shown(info: dict, device: str, identity: Identity) -> bool:
    """Whether *device* is one the user may know of: a machine or a network they see.  A
    terminal on any other device (a hidden machine, for a spectator) is neither listed to them
    nor joined by them."""
    return (any(m.get('name') == device for m in visible_machines(info, identity))
            or any(s.get('name') == device for s in visible_switches(info, identity)))


def check_device(info: dict, device: str, identity: Identity, *, connect_all: bool = False) -> str:
    """A device of the Terminals tab: a visible machine with ``allow_connection``, or a managed
    switch with ``allow_connection``; a debug project opens every device (the Qt GUI does the
    same), and so does *connect_all* (an instructor on a student's project: privileged
    ``sre connect`` lets them in).  Returns :data:`DEVICE_MACHINE` or :data:`DEVICE_SWITCH`."""
    debug = bool(info.get('debug_project', False)) or bool(connect_all)
    for m in visible_machines(info, identity):
        if m.get('name') == device:
            if not (m.get('allow_connection', False) or debug):
                raise AccessError(403, f"connection to {device} is not allowed")
            return DEVICE_MACHINE
    for s in visible_switches(info, identity):
        if s.get('name') == device:
            if s.get('mode') != params.network_mode_managed:
                raise AccessError(403, f"{device} has no console")
            if not (s.get('allow_connection', False) or debug):
                raise AccessError(403, f"connection to {device} is not allowed")
            return DEVICE_SWITCH
    raise AccessError(404, f"unknown device {device}")


#: A student-path probe: what the owner of a project may do (the role decides, not the login).
_STUDENT_PATH = Identity(login='student')


def device_open_to_students(info: dict, device: str) -> bool:
    """Whether a student may open a terminal on *device* themself: what :func:`check_device`
    grants without *connect_all* (a visible machine or a managed switch with
    ``allow_connection``, every listed device of a debug project but the hidden machines,
    which a student never sees).  A session an instructor opens on any other device exists
    thanks to the privileged call only: the agent makes it private whatever the page asked,
    since a shared session is joined without the device check."""
    try:
        check_device(info, device, _STUDENT_PATH, connect_all=False)
    except AccessError:
        return False
    return True


def display_available(info: dict, identity: Identity) -> bool:
    """The lab has a machine the user sees that draws on the X server of the host
    (``x11_host``): the project gets a virtual desktop (the Display tab)."""
    return any(m.get('x11_host', False) and not m.get('hidden', False) for m in visible_machines(info, identity))


def check_display(info: dict, identity: Identity):
    if not display_available(info, identity):
        raise AccessError(404, "no display for this project")


def allowed_states(info: dict, identity: Identity) -> dict:
    """The states the user may apply: ``user_allowed_states`` of info.json without the
    admin-only ones, unless the project is a debug one or the instructor view is on."""
    states = dict(info.get('user_allowed_states', {}) or {})
    if info.get('debug_project') or instructor_view_allowed(info, identity):
        return states
    admin_only = set(info.get('admin_only_states', []) or [])
    return {name: desc for name, desc in states.items() if name not in admin_only}


def check_state(info: dict, state: str, identity: Identity):
    if not state or state not in allowed_states(info, identity):
        raise AccessError(403, f"state {state!r} is not allowed")


def check_self_grade(info: dict):
    if not info.get('allow_self_grade', True):
        raise AccessError(403, "self-evaluation is not allowed for this lab")


def check_save(info: dict):
    """The lab's ``allow_save_restore`` flag (the Save Project menu of the GUI)."""
    if not info.get('allow_save_restore', False):
        raise AccessError(403, "this lab cannot be saved")


def check_schema_pdf(info: dict):
    """The lab's ``export_schema_pdf`` flag (File → Export Schema to PDF of the GUI), for
    everybody: it is a property of the lab, not a permission."""
    if not info.get('export_schema_pdf', True):
        raise AccessError(403, "the schema of this lab cannot be exported to PDF")


def exam_mode_on(pub_dir: str = None) -> bool:
    return os.path.exists(os.path.join(pub_dir or params.sre_pub_dir, params.exam_json_name))


def exam_file_there(pub_dir: str = None) -> bool:
    """Whether the host has an exam file, for what must never act during an exam (the close of
    the local projects of a user who logged out, ``locallogout.py``): false only when the
    system says there is no such file.  A link that leads nowhere, a file that cannot be looked
    at: an exam, where :func:`exam_mode_on` (``os.path.exists``) answers that there is none."""
    try:
        os.lstat(os.path.join(pub_dir or params.sre_pub_dir, params.exam_json_name))
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


def check_not_exam(pub_dir: str = None):
    """``sre`` refuses every user-mode command while ``exam.json`` exists: say so before
    spawning (409)."""
    if exam_mode_on(pub_dir):
        raise AccessError(409, "this host is in exam mode")


def check_exam_action(exam: dict | None, *, privileged: bool, during: bool = False):
    """The owner of an exam project (``exam.py``: the exam the portal programmed for it): 409
    "the exam is over" once it ended and, with *during*, 409 "exam in progress" while it runs
    (the self-evaluation, the states and the close: what the Qt GUI hides in exam mode).  An
    instructor on somebody else's project (*privileged*) is never refused, a plain project
    neither."""
    if exam is None or privileged:
        return
    if exam.get(params.exam_ended_at):
        raise AccessError(409, "the exam is over")
    if during:
        raise AccessError(409, "exam in progress")
