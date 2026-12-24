"""The hints of the projects of this host told to the portal, and the hints a student took in
their other projects of a lab given to one of them.

A student who starts a lab twice could read every hint in one copy and answer in the other.
The portal therefore remembers the levels each student took, per lab file, and passes them on
(``portal/hinttransfer.py``).  This module is the agent's part of it, and it is pure: what the
agent tells (``GET /v1/hints``: the levels taken in each project of the host whose lab has
hints, a project of the Qt GUI as well as one of the web site) and what it accepts
(``POST /v1/hints``: the hints given to one project, which ``sre transfer-hints`` then writes in
the log of that project, keeping those the period of its lab allows).

Nothing here is a secret of the lab: a report holds hashes of questions and numbers of levels,
never a text.  Both routes are the portal's own (the token, no user behind them).
"""
import hashlib
import json

from SRE import hints as hints_log

from ..identity import HINTS_RLN, HINTS_LAB, HINTS_LEVELS

#: The most hints given to one project in one request (a lab has some tens of questions with a
#: few levels each, and a hint is given once per project it was taken in).
MAX_GIVEN = 4096

#: Why a project was given nothing (the ``skipped`` of the answer): it is no longer on this
#: host, it is being closed, its exam is over.
SKIPPED_GONE, SKIPPED_CLOSING, SKIPPED_EXAM_OVER = 'gone', 'closing', 'exam_over'


def levels_taken(info) -> dict | None:
    """``{question hash: levels taken}`` of an ``info.json``, for its questions that have hints
    (0 for one whose hints are all still to take); ``None`` for a lab without hints, or one that
    ignores them (``no_hints``): such a project is neither told nor given hints."""
    questions = info.get('questions') if isinstance(info, dict) else None
    taken = {}
    for question in questions if isinstance(questions, list) else ():
        levels, used = hints_log.of_question(question)
        name = question.get('question_hash') if levels else None
        if isinstance(name, str) and name:
            taken[name] = used
    return taken or None


def report(projects) -> list:
    """What the portal is told: one row per project whose lab has hints, in the order of the
    running lab names, with the lab file the project really runs (the name two copies of a lab
    share, whatever link each was started through)."""
    rows = []
    for project in sorted(projects, key=lambda p: p.rln):
        taken = levels_taken(project.info)
        if taken is not None:
            rows.append({HINTS_RLN: project.rln, HINTS_LAB: project.canonical_lab or project.lab_name,
                         HINTS_LEVELS: taken})
    return rows


def serial_of(rows: list) -> str:
    """A short word that changes whenever the report does: a project more or less, a level
    more.  The portal compares it with the one of the report it last read."""
    text = json.dumps(rows, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    return hashlib.sha256(text.encode('ascii')).hexdigest()[:16]


def given_of(value) -> list:
    """The hints of a request, as ``sre transfer-hints`` reads them; ``ValueError`` (the text
    of a 400) for what is no list, or a list too long.  An entry that is no hint is left out,
    as ``sre`` would leave it."""
    if not isinstance(value, list):
        raise ValueError("hints must be a list")
    if len(value) > MAX_GIVEN:
        raise ValueError(f"too many hints (at most {MAX_GIVEN})")
    return hints_log.clean_given(value)
