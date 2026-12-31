"""The portal's part of the hints that follow a student from one project of a lab to the others:
what it remembers (``sreweb/portal/hintstore.py``: the levels each host tells, per student and
lab file, with the time each was first seen and the time its project was last seen running
with somebody using it: a project its host tells idle is not seen again),
the rounds that ask the hosts and give each project what the others hold
(``sreweb/portal/hinttransfer.py``), ``[hints]`` of web.toml, and ``sre-web-tool forget-hints``.
And the bounds of what one host tells: what is read of a report, what is remembered of a host,
the file of a student that is always read back, the files written beside the loop.

Three layers: the store alone; the rounds on scripted hosts (``FakeHost``) with the clocks of
the test; the real portal in front of two real agents on the fake sre of tests/mock_sre.py
(``MOCK_HINTS``), whose ``transfer-hints`` runs the real function of ``sre``.  Their hints cost
points (``MOCK_HINT_PENALTIES``) unless a test says otherwise: a project takes the hints of
another one only where they do (``TestCopiesWhoseHintsAreFree``)."""
import argparse
import asyncio
import hashlib
import json
import os
import stat
import subprocess
import random
import sys
import threading
import time
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")
pytest.importorskip('aiohttp_jinja2')

from aiohttp import web                                             # noqa: E402
from aiohttp.test_utils import TestServer, unused_port              # noqa: E402

import mock_sre                                                     # noqa: E402
import test_web_portal as P                                         # noqa: E402  (the harness of the portal)
from SRE import hints as hints_log, params                          # noqa: E402
from sreweb import identity as ident                                # noqa: E402
from sreweb.config import (ConfigError, web_config_from_dict,       # noqa: E402
                           HINTS_HOST_LEVELS_DEFAULT, HINTS_HOST_LEVELS_MIN, HINTS_HOST_STUDENTS_DEFAULT,
                           HINTS_HOST_STUDENTS_MIN)
from sreweb.portal import hintstore as HS, hinttransfer as HT       # noqa: E402
from sreweb.portal import pool as PL, poolctl                       # noqa: E402
from sreweb.portal.accesslog import parse_line                      # noqa: E402
from test_agent_api import TEXT_HASH, FORM_HASH, receive_event      # noqa: E402

run = P.run
MOCK = Path(__file__).parent / 'mock_sre.py'
SRC = Path(__file__).resolve().parent.parent / 'src'
TOKEN = P.TOKEN
ADMIN = 'a' * 32
LAB = 'sre@dhcp.py'
OTHER_LAB = 'sre@ospf.py'
A = '20260102100000@@@sre@dhcp.py@@@alice'          # three projects of alice on the lab
B = '20260102110000@@@sre@dhcp.py@@@alice'
C = '20260102120000@@@sre@dhcp.py@@@alice'
ELSE = '20260102100100@@@sre@ospf.py@@@alice'       # her project of another lab
BOB = '20260102100500@@@sre@dhcp.py@@@bob'          # somebody else's project of the lab
PERIOD = 2                                          # seconds: a short hint_transfer_period for the real sre


def row(rln, levels, lab=LAB, host='h1', idle=False) -> HS.ProjectHints:
    return HS.ProjectHints(host, rln, ident.running_lab_name_owner(rln), lab, dict(levels), idle)


def reported(rln, levels, lab=LAB, idle=False) -> dict:
    """A project as the agent of its host tells it; *idle*: a project of the web site nobody uses."""
    return {ident.HINTS_RLN: rln, ident.HINTS_LAB: lab, ident.HINTS_LEVELS: levels,
            **({ident.HINTS_IDLE: True} if idle else {})}


def hint(question, level, taken, seen, origin=A) -> dict:
    """A hint as a host is given it."""
    return {ident.HINT_QUESTION: question, ident.HINT_LEVEL: level, ident.HINT_TAKEN: taken, ident.HINT_SEEN: seen,
            ident.HINT_FROM: origin}


CAROL = '20260102100700@@@sre@dhcp.py@@@carol'


def a_project(number, login='alice', lab=LAB) -> str:
    """The running lab name of a project of *login* on *lab*: another one for each *number*."""
    return f'2026010310{number:04d}@@@{lab}@@@{login}'


def sightings(store, login='alice', lab=LAB) -> list:
    """What *store* remembers for a student and a lab: ``(question, level, host, project)``, sorted."""
    return sorted((question, level, host, rln)
                  for question, levels in store._logins.get(login, {}).get(lab, {}).items()
                  for level, origins in levels.items() for host, rln in origins)


def told_by(store) -> dict:
    """``{host: {login: levels}}`` of what *store* remembers, counted anew."""
    found = {}
    for login, labs in store._logins.items():
        for questions in labs.values():
            for levels in questions.values():
                for origins in levels.values():
                    for host, _ in origins:
                        students = found.setdefault(host, {})
                        students[login] = students.get(login, 0) + 1
    return found


def counts_are_right(store):
    """What *store* counts of each host is what it remembers of it, and it keeps a revision
    for nobody it remembers nothing of."""
    found = told_by(store)
    assert store._held == found
    assert store._totals == {host: sum(students.values()) for host, students in found.items()}
    assert all(store.held(host) == (sum(students.values()), len(students)) for host, students in found.items())
    assert set(store._revisions) <= {(login, lab) for login, labs in store._logins.items() for lab in labs}


def hold_the_first_write(store) -> tuple:
    """The next write of the files of *store* waits in its thread until ``release`` is set (the
    following ones do not wait): ``(started, release, threads)``, *started* set once it waits,
    *threads* the threads the writes ran in."""
    started, release, threads, write_files = threading.Event(), threading.Event(), [], store.write_files

    def held(states):
        threads.append(threading.get_ident())
        if len(threads) == 1:
            started.set()
            assert release.wait(30)
        return write_files(states)
    store.write_files = held
    return started, release, threads


# -- what the hosts tell ---------------------------------------------------------------------------

class TestTheReportOfAHost:
    def test_the_projects_of_a_report(self):
        report = HS.report_rows('h1', {ident.HINTS_SERIAL: 'abc123',
                                       ident.HINTS_PROJECTS: [reported(A, {'q': 2, 'r': 0}), reported(BOB, {'q': 1})]})
        serial, rows, cut = report
        assert serial == 'abc123' and cut is False
        assert (report.serial, report.rows, report.cut) == (serial, rows, cut)
        assert rows == [row(A, {'q': 2, 'r': 0}), row(BOB, {'q': 1})]
        assert (rows[0].login, rows[1].login) == ('alice', 'bob')

    @pytest.mark.parametrize('entry', [
        None, 'text', 7, [], {},
        {ident.HINTS_RLN: A, ident.HINTS_LAB: LAB},                                     # no levels
        {ident.HINTS_RLN: A, ident.HINTS_LAB: LAB, ident.HINTS_LEVELS: []},
        {ident.HINTS_RLN: A, ident.HINTS_LAB: LAB, ident.HINTS_LEVELS: {}},             # a lab without hints
        {ident.HINTS_RLN: A, ident.HINTS_LEVELS: {'q': 1}},                             # no lab
        {ident.HINTS_RLN: A, ident.HINTS_LAB: '', ident.HINTS_LEVELS: {'q': 1}},
        {ident.HINTS_RLN: A, ident.HINTS_LAB: 7, ident.HINTS_LEVELS: {'q': 1}},
        {ident.HINTS_RLN: A, ident.HINTS_LAB: 'two\nlines', ident.HINTS_LEVELS: {'q': 1}},
        {ident.HINTS_RLN: A, ident.HINTS_LAB: 'x' * (HS.MAX_LAB + 1), ident.HINTS_LEVELS: {'q': 1}},
        {ident.HINTS_LAB: LAB, ident.HINTS_LEVELS: {'q': 1}},                           # no project
        {ident.HINTS_RLN: 7, ident.HINTS_LAB: LAB, ident.HINTS_LEVELS: {'q': 1}},
        {ident.HINTS_RLN: 'no-project', ident.HINTS_LAB: LAB, ident.HINTS_LEVELS: {'q': 1}},
        {ident.HINTS_RLN: '../' + A, ident.HINTS_LAB: LAB, ident.HINTS_LEVELS: {'q': 1}},
        {ident.HINTS_RLN: '20260102100000@@@sre@dhcp.py@@@' + 'x' * 200, ident.HINTS_LAB: LAB,
         ident.HINTS_LEVELS: {'q': 1}},                                                 # the owner is no login
        {ident.HINTS_RLN: '20260102100000@@@' + 'x' * HS.MAX_RLN + '@@@alice', ident.HINTS_LAB: LAB,
         ident.HINTS_LEVELS: {'q': 1}},                                                 # a name too long
        {ident.HINTS_RLN: '20260102100000@@@sre@dh\x07cp.py@@@alice', ident.HINTS_LAB: LAB,
         ident.HINTS_LEVELS: {'q': 1}},                                                 # that cannot be printed
    ])
    def test_what_is_no_project_with_hints_is_left_out(self, entry):
        assert HS.report_rows('h1', {ident.HINTS_PROJECTS: [entry, reported(B, {'q': 1})]}) == ('', [row(B, {'q': 1})], False)

    @pytest.mark.parametrize('levels', [
        {'bad': True}, {'bad': -1}, {'bad': ident.HINT_MAX_LEVEL + 1}, {'bad': '1'}, {'bad': 1.0}, {'bad': None},
        {'': 1}, {'x' * (ident.HINT_MAX_QUESTION + 1): 1}, {'two\nlines': 1},
    ])
    def test_what_is_no_count_of_levels_is_left_out(self, levels):
        rows = HS.report_rows('h1', {ident.HINTS_PROJECTS: [reported(A, {**levels, 'q': ident.HINT_MAX_LEVEL})]}).rows
        assert rows == [row(A, {'q': ident.HINT_MAX_LEVEL})]

    def test_a_project_is_kept_once(self):
        rows = HS.report_rows('h1', {ident.HINTS_PROJECTS: [reported(A, {'q': 1}), reported(A, {'q': 9})]}).rows
        assert rows == [row(A, {'q': 1})]

    def test_a_project_its_host_tells_idle(self):
        rows = HS.report_rows('h1', {ident.HINTS_PROJECTS: [reported(A, {'q': 1}, idle=True),
                                                      reported(B, {'q': 1})]}).rows
        assert [(project.rln, project.idle) for project in rows] == [(A, True), (B, False)]
        assert rows == [row(A, {'q': 1}, idle=True), row(B, {'q': 1})] and rows[0] != row(A, {'q': 1})
        assert row(A, {'q': 1}).idle is False               # what an older agent tells: no key

    @pytest.mark.parametrize('value', [False, None, 1, 0, 'true', 'yes', [True], {'idle': True}])
    def test_only_true_is_idle(self, value):
        rows = HS.report_rows('h1', {ident.HINTS_PROJECTS: [{**reported(A, {'q': 1}), ident.HINTS_IDLE: value}]}).rows
        assert rows == [row(A, {'q': 1})] and rows[0].idle is False

    def test_no_more_projects_nor_questions_than_the_bounds(self, monkeypatch):
        monkeypatch.setattr(HS, 'MAX_PROJECTS', 2)
        monkeypatch.setattr(HS, 'MAX_QUESTIONS', 3)
        _, rows, cut = HS.report_rows('h1', {ident.HINTS_PROJECTS: [reported(A, {str(i): 1 for i in range(9)}),
                                                              reported(B, {'q': 1}), reported(C, {'q': 1})]})
        assert rows == [row(A, {'0': 1, '1': 1, '2': 1}), row(B, {'q': 1})]
        assert cut is True                                  # a project was left out
        assert HS.report_rows('h1', {ident.HINTS_PROJECTS: [reported(A, {'q': 1}), reported(B, {'q': 1})]}).cut is False

    def test_no_more_levels_than_a_report_may_hold(self, monkeypatch):
        """A level of a question taken in a project is one: a host sends a number a question,
        and the portal keeps a record a level."""
        monkeypatch.setattr(HS, 'MAX_REPORT_LEVELS', 10)
        projects = [reported(A, {'a': 4, 'none': 0}), reported(BOB, {'b': 3, 'c': 5, 'none': 0, 'd': 2}),
                    reported(CAROL, {'e': 1})]
        _, rows, cut = HS.report_rows('h1', {ident.HINTS_PROJECTS: projects})
        # in the order of the report: the question that does not fit is told with the levels that do (fewer
        # is still true), what follows is left out; a question without a level costs nothing
        assert rows == [row(A, {'a': 4, 'none': 0}), row(BOB, {'b': 3, 'c': 3, 'none': 0})] and cut is True
        assert sum(sum(project.levels.values()) for project in rows) == 10
        # a report that holds exactly as much is whole ...
        monkeypatch.setattr(HS, 'MAX_REPORT_LEVELS', 15)
        _, rows, cut = HS.report_rows('h1', {ident.HINTS_PROJECTS: projects})
        assert [sum(project.levels.values()) for project in rows] == [4, 10, 1] and cut is False
        # ... and what comes after it is not read
        _, rows, cut = HS.report_rows('h1', {ident.HINTS_PROJECTS: projects + [reported(B, {'q': 0})]})
        assert len(rows) == 3 and cut is True

    def test_no_more_levels_of_one_student_than_the_bound(self, monkeypatch):
        monkeypatch.setattr(HS, 'MAX_STUDENT_LEVELS', 5)
        _, rows, cut = HS.report_rows('h1', {ident.HINTS_PROJECTS: [
            reported(A, {'q': 3}), reported(BOB, {'q': 4}), reported(B, {'q': 4, 'r': 1}),
            reported(C, {'q': 1, 'none': 0}), reported(ELSE, {'q': 1}, OTHER_LAB), reported(CAROL, {'q': 5})]})
        # the projects of alice together, whatever their lab; those of the others whole
        assert rows == [row(A, {'q': 3}), row(BOB, {'q': 4}), row(B, {'q': 2}), row(C, {'none': 0}),
                        row(CAROL, {'q': 5})]
        assert cut is True

    def test_the_largest_report_a_host_may_send(self):
        """512 projects of 256 questions with 99 levels each, in some megabytes: 13 million
        records if each level were kept."""
        levels = {f'{j:064x}': ident.HINT_MAX_LEVEL for j in range(HS.MAX_QUESTIONS)}
        projects = [reported(a_project(i, f'user{i // 2}'), levels) for i in range(HS.MAX_PROJECTS)]
        report = HS.report_rows('h1', {ident.HINTS_PROJECTS: projects})
        told = {}
        for project in report.rows:
            told[project.login] = told.get(project.login, 0) + sum(project.levels.values())
        assert report.cut is True
        assert sum(told.values()) == HS.MAX_REPORT_LEVELS and set(told.values()) == {HS.MAX_STUDENT_LEVELS}
        store = HS.HintStore()
        for project in report.rows:
            store.record(project, 100)
        assert store.held('h1') == (HS.MAX_REPORT_LEVELS, HS.MAX_REPORT_LEVELS // HS.MAX_STUDENT_LEVELS)
        assert store.trim() == {}                           # a report alone passes no bound of a host
        counts_are_right(store)

    def test_a_name_is_counted_in_the_bytes_a_file_holds_it_in(self):
        """Not in characters: what a host may make of the file of a student is known in bytes."""
        def kept(rln=A, lab=LAB, question='q') -> bool:
            return HS.report_rows('h1', {ident.HINTS_PROJECTS: [reported(rln, {question: 1}, lab)]}).rows != []
        assert kept()
        for wide, size in (('\u00e9', 2), ('\u20ac', 3), ('\U0001f600', 4), ('"', 2), ('\\', 2)):
            fill = HS.MAX_LAB // size
            lab, longer = wide * fill, wide * fill + 'x' * (HS.MAX_LAB - fill * size + 1)
            assert len(json.dumps(lab, ensure_ascii=False).encode()) - 2 == fill * size <= HS.MAX_LAB
            assert kept(lab=lab) and not kept(lab=longer), wide
            assert len(longer) < HS.MAX_LAB                 # ... which has fewer characters than a name may
        for wide in ('\u00e9', '"'):
            fill = (HS.MAX_RLN - len(A) + len(LAB)) // 2
            assert kept(rln=A.replace(LAB, wide * fill)) and not kept(rln=A.replace(LAB, wide * (fill + 1))), wide
        assert kept(question='\u20ac' * 42 + 'qq') and not kept(question='\u20ac' * 43)
        assert ident.HINT_MAX_QUESTION == 128

    @pytest.mark.parametrize('serial', [None, 7, '', 'x' * (HS.MAX_SERIAL + 1), 'two\nlines', ['a']])
    def test_a_serial_that_is_none(self, serial):
        assert HS.report_rows('h1', {ident.HINTS_SERIAL: serial, ident.HINTS_PROJECTS: []}) == ('', [], False)

    @pytest.mark.parametrize('value', [None, [], 'x', 7, {}, {ident.HINTS_PROJECTS: {}}, {ident.HINTS_PROJECTS: 'x'},
                                       {ident.HINTS_SERIAL: 'abc'}])
    def test_what_is_no_report(self, value):
        assert HS.report_rows('h1', value) is None

    def test_whether_a_project_lacks_a_level(self):
        project = row(B, {'q': 1, 'full': 3})
        assert HS.needed(project, [hint('q', 2, 5, 5)]) is True
        assert HS.needed(project, [hint('q', 1, 5, 5), hint('full', 3, 5, 5)]) is False
        assert HS.needed(project, [hint('not-there', 9, 5, 5)]) is False      # a question the project does not have
        assert HS.needed(project, []) is False


# -- what is remembered ----------------------------------------------------------------------------

class TestWhatIsRemembered:
    def test_the_levels_of_a_project_are_taken_when_first_seen(self):
        store = HS.HintStore()
        assert store.record(row(A, {'q': 2, 'none': 0}), 100) == 2
        assert store.counts() == (1, 2)
        assert store.given_to(row(B, {'q': 0})) == [hint('q', 1, 100, 100), hint('q', 2, 100, 100)]

    def test_a_project_seen_again_keeps_the_time_its_levels_were_taken(self):
        store = HS.HintStore()
        store.record(row(A, {'q': 1}), 100)
        assert store.record(row(A, {'q': 1}), 160) == 0
        assert store.given_to(row(B, {'q': 0})) == [hint('q', 1, 100, 160)]
        # a level more: taken then, the first one as before
        assert store.record(row(A, {'q': 2}), 200) == 1
        assert store.given_to(row(B, {'q': 0})) == [hint('q', 1, 100, 200), hint('q', 2, 200, 200)]
        # a time that goes back (the clock of the portal set again) never moves the last sight back
        store.record(row(A, {'q': 2}), 50)
        assert store.given_to(row(B, {'q': 0})) == [hint('q', 1, 100, 200), hint('q', 2, 200, 200)]

    def test_an_idle_project_is_not_seen_again(self):
        """It still runs, but nobody has its hints before them: the time they were last seen stays."""
        store = HS.HintStore()
        store.record(row(A, {'q': 1}), 100)
        store.record(row(A, {'q': 1}), 160)
        store.touched.clear()
        assert store.record(row(A, {'q': 1}, idle=True), 500) == 0
        assert store.given_to(row(B, {'q': 0})) == [hint('q', 1, 100, 160)]
        assert store.touched == set()                       # no time to write either
        # used again: seen again
        assert store.record(row(A, {'q': 1}), 900) == 0
        assert store.given_to(row(B, {'q': 0})) == [hint('q', 1, 100, 900)]
        assert store.touched == {'alice'}

    def test_a_level_first_seen_in_an_idle_project_is_taken_then(self):
        """It was just given to it, or the portal knew nothing of it: it is remembered all the same."""
        store = HS.HintStore()
        assert store.record(row(A, {'q': 1}, idle=True), 100) == 1
        assert store.record(row(A, {'q': 2}, idle=True), 400) == 1
        assert store.given_to(row(B, {'q': 0})) == [hint('q', 1, 100, 100), hint('q', 2, 400, 400)]

    def test_a_project_used_again_changes_the_revision_alone(self):
        store = HS.HintStore()
        store.record(row(A, {'q': 1}), 100)
        first, given = store.revision('alice', LAB), store.given_to(row(B, {'q': 0}))
        store.dirty.clear()
        store.renew('alice', LAB)
        second = store.revision('alice', LAB)
        assert second != first and store.revision('bob', LAB) == 0 and store.revision('alice', OTHER_LAB) == 0
        assert store.given_to(row(B, {'q': 0})) == given and store.counts() == (1, 1)
        assert store.dirty == set() and store.touched == set()      # nothing to write
        store.renew('alice', LAB)
        assert store.revision('alice', LAB) not in (first, second)
        store.renew('carol', LAB)                           # a student nothing is remembered of
        assert store.counts() == (1, 1)

    def test_a_project_is_not_given_its_own_hints(self):
        store = HS.HintStore()
        store.record(row(A, {'q': 1}), 100)
        assert store.given_to(row(A, {'q': 1})) == []

    def test_each_project_a_level_was_seen_in(self):
        store = HS.HintStore()
        store.record(row(A, {'q': 1}), 100)
        store.record(row(B, {'q': 2}), 300)
        assert store.counts() == (1, 2)                 # a level once, in however many projects
        assert store.given_to(row(C, {'q': 0})) == [hint('q', 1, 100, 100, A), hint('q', 1, 300, 300, B),
                                                    hint('q', 2, 300, 300, B)]
        assert store.given_to(row(A, {'q': 1})) == [hint('q', 1, 300, 300, B), hint('q', 2, 300, 300, B)]

    def test_a_project_is_a_host_and_a_name(self):
        """Two projects of a student and lab started in the same second on two hosts have one
        name: each holds what the other took, and a third one what both did."""
        store = HS.HintStore()
        store.record(row(A, {'q': 1}, host='h1'), 100)
        assert store.given_to(row(A, {'q': 0}, host='h2')) == [hint('q', 1, 100, 100, A)]
        assert store.given_to(row(A, {'q': 1}, host='h1')) == []
        first = store.revision('alice', LAB)
        assert store.record(row(A, {'q': 2}, host='h2'), 200) == 2
        assert store.revision('alice', LAB) != first and store.counts() == (1, 2)
        assert store.given_to(row(A, {'q': 1}, host='h1')) == [hint('q', 1, 200, 200, A), hint('q', 2, 200, 200, A)]
        assert store.given_to(row(B, {'q': 0}, host='h1')) == [hint('q', 1, 100, 100, A), hint('q', 1, 200, 200, A),
                                                               hint('q', 2, 200, 200, A)]
        # each is seen on its own
        store.record(row(A, {'q': 1}, host='h1'), 900)
        assert store.given_to(row(B, {'q': 0}, host='h3')) == [hint('q', 1, 100, 900, A), hint('q', 1, 200, 200, A),
                                                               hint('q', 2, 200, 200, A)]

    def test_per_student_and_per_lab_file(self):
        store = HS.HintStore()
        store.record(row(A, {'q': 2}), 100)
        assert store.given_to(row(BOB, {'q': 0})) == []                     # another student
        assert store.given_to(row(ELSE, {'q': 0}, OTHER_LAB)) == []         # another lab of hers
        assert store.given_to(row(B, {'q': 0}, 'course@dhcp.py')) == []     # a lab is the file the agent names

    def test_the_questions_and_levels_in_order(self):
        store = HS.HintStore()
        store.record(row(A, {'z': 1, 'a': 2}), 100)
        assert [(h[ident.HINT_QUESTION], h[ident.HINT_LEVEL]) for h in store.given_to(row(B, {}))] == [
            ('a', 1), ('a', 2), ('z', 1)]

    def test_the_revision_changes_with_a_level_only(self):
        store = HS.HintStore()
        assert store.revision('alice', LAB) == 0
        store.record(row(A, {'q': 0}), 100)
        assert store.revision('alice', LAB) == 0 and store.counts() == (0, 0)       # nothing taken: nothing kept
        store.record(row(A, {'q': 1}), 100)
        first = store.revision('alice', LAB)
        assert first != 0 and store.revision('bob', LAB) == 0 and store.revision('alice', OTHER_LAB) == 0
        store.record(row(A, {'q': 1}), 500)
        assert store.revision('alice', LAB) == first
        store.record(row(B, {'q': 1}), 600)                 # the same level in another project: more is given
        second = store.revision('alice', LAB)
        assert second != first
        store.record(row(A, {'q': 2}), 700)
        assert store.revision('alice', LAB) not in (first, second)

    def test_the_bounds(self, monkeypatch):
        monkeypatch.setattr(HS, 'MAX_ORIGINS', 2)
        monkeypatch.setattr(HS, 'MAX_QUESTIONS', 2)
        monkeypatch.setattr(HS, 'MAX_LABS', 2)
        store = HS.HintStore()
        store.record(row(A, {'q': 1}), 100)
        store.record(row(B, {'q': 1}), 200)
        store.record(row(A, {'q': 1}), 300)         # A seen last: B is the one seen longest ago
        store.record(row(C, {'q': 1}), 400)
        assert [h[ident.HINT_FROM] for h in store.given_to(row(ELSE, {}, LAB))] == [A, C]
        store.record(row(A, {'q': 1, 'r': 1, 's': 1}), 500)
        assert sorted({h[ident.HINT_QUESTION] for h in store.given_to(row(B, {}))}) == ['q', 'r']
        store.record(row(ELSE, {'q': 1}, OTHER_LAB), 600)
        assert store.record(row(ELSE, {'q': 1}, 'third@lab.py'), 700) == 0
        assert store.given_to(row(B, {}, 'third@lab.py')) == []

    def test_an_idle_project_takes_the_place_of_no_other(self, monkeypatch):
        """A level is remembered in so many projects, the one seen longest ago leaving first: an
        idle one that left is not put back at the next round as a project seen then."""
        monkeypatch.setattr(HS, 'MAX_ORIGINS', 2)
        store = HS.HintStore()
        store.record(row(A, {'q': 1}), 100)
        store.record(row(B, {'q': 1}), 200)
        store.record(row(A, {'q': 1}, idle=True), 250)
        store.record(row(C, {'q': 1}), 300)                 # A, seen longest ago, leaves
        given = [hint('q', 1, 200, 200, B), hint('q', 1, 300, 300, C)]
        assert store.given_to(row(ELSE, {}, LAB)) == given
        revision = store.revision('alice', LAB)
        store.dirty.clear()
        assert store.record(row(A, {'q': 1}, idle=True), 400) == 0
        assert store.given_to(row(ELSE, {}, LAB)) == given
        assert store.revision('alice', LAB) == revision and store.dirty == set()
        # a level of its own, remembered in fewer projects, is taken as usual
        assert store.record(row(A, {'q': 1, 'r': 1}, idle=True), 450) == 1
        assert [h for h in store.given_to(row(ELSE, {}, LAB)) if h[ident.HINT_QUESTION] == 'r'] == [
            hint('r', 1, 450, 450, A)]
        # used again: seen then, in the place of the one seen longest ago
        assert store.record(row(A, {'q': 1, 'r': 1}), 500) == 1
        assert [h for h in store.given_to(row(ELSE, {}, LAB)) if h[ident.HINT_QUESTION] == 'q'] == [
            hint('q', 1, 500, 500, A), hint('q', 1, 300, 300, C)]

    def test_no_more_hints_given_than_the_bound(self, monkeypatch):
        monkeypatch.setattr(HS, 'MAX_GIVEN', 2)
        store = HS.HintStore()
        store.record(row(A, {'a': 1}), 100)
        store.record(row(C, {'b': 1, 'c': 1}), 300)
        assert store.given_to(row(B, {})) == [hint('b', 1, 300, 300, C), hint('c', 1, 300, 300, C)]    # those seen last


class TestForgetting:
    def store(self):
        store = HS.HintStore()
        store.record(row(A, {'q': 2}), 100)
        store.record(row(ELSE, {'r': 1}, OTHER_LAB), 100)
        store.record(row(BOB, {'q': 1}), 100)
        return store

    def test_everything(self):
        store = self.store()
        before = store.revision('alice', LAB)
        assert store.forget() == 4
        assert store.counts() == (0, 0) and store.given_to(row(B, {})) == []
        assert store.revision('alice', LAB) != before
        assert store.forget() == 0

    def test_a_student(self):
        store = self.store()
        assert store.forget(logins=['alice']) == 3
        assert store.counts() == (1, 1) and store.given_to(row(B, {})) == []
        assert [h[ident.HINT_FROM] for h in store.given_to(row('20260103@@@sre@dhcp.py@@@bob', {}))] == [BOB]

    @pytest.mark.parametrize('lab', ['sre@dhcp.py', 'sre/dhcp.py'])
    def test_a_lab_named_as_a_project_or_as_the_lab_list_does(self, lab):
        store = self.store()
        assert store.forget(labs=[lab]) == 3
        assert store.counts() == (1, 1)
        assert store.given_to(row(B, {})) == [] and len(store.given_to(row(B, {}, OTHER_LAB))) == 1

    def test_a_lab_of_a_student(self):
        store = self.store()
        assert store.forget(logins=['alice'], labs=['sre/dhcp.py']) == 2
        assert store.counts() == (2, 2)
        assert store.forget(logins=['carol'], labs=['sre/dhcp.py']) == 0

    def test_what_was_not_seen_for_too_long(self):
        store = HS.HintStore(keep=1000)
        store.record(row(A, {'q': 2}), 100)
        store.record(row(B, {'q': 1}), 100)
        store.record(row(B, {'q': 1}), 900)             # B still runs
        assert store.prune(1100) == 0                   # exactly that long ago: kept
        assert store.prune(1101) == 1                   # level 2 was only in A
        assert store.given_to(row(C, {})) == [hint('q', 1, 100, 900, B)]
        assert store.prune(1901) == 1 and store.counts() == (0, 0)

    def test_what_a_running_project_holds_is_kept_whatever_its_age(self):
        """An idle project is not seen again: what it holds is not forgotten for that, which
        would have it learnt anew, as taken at that moment, at the next round."""
        store = HS.HintStore(keep=1000)
        store.record(row(A, {'q': 2}), 100)
        store.record(row(B, {'q': 1, 'r': 1}), 100)
        assert store.prune(5000, running=[('h1', A)]) == 1          # r was in B alone, q in both
        assert store.given_to(row(C, {})) == [hint('q', 1, 100, 100), hint('q', 2, 100, 100)]
        assert store.prune(5000, running={('h2', A), ('h1', B)}) == 2       # a project is a host and a name
        assert store.counts() == (0, 0)

    def test_for_ever_by_default(self):
        store = HS.HintStore()
        store.record(row(A, {'q': 1}), 100)
        assert store.prune(10 ** 12) == 0 and store.counts() == (1, 1)


class TestWhatOneHostMayFill:
    """What one host told is counted, and what is remembered of it is bounded whatever it
    tells: a pool host is a machine students work on."""

    def test_what_a_host_told_is_counted(self, monkeypatch, tmp_path):
        monkeypatch.setattr(HS, 'MAX_ORIGINS', 2)
        store = HS.HintStore(str(tmp_path / 'hints'))
        assert store.held('h1') == (0, 0)
        store.record(row(A, {'q': 2, 'r': 1}), 100)
        store.record(row(BOB, {'q': 1}), 100)
        store.record(row(B, {'q': 1}, host='h2'), 200)
        assert (store.held('h1'), store.held('h2')) == ((4, 2), (1, 1))
        counts_are_right(store)
        store.record(row(A, {'q': 2, 'r': 1}), 300)         # seen again: nothing more
        assert store.held('h1') == (4, 2)
        # a level remembered in as many projects as may be: the one seen longest ago leaves, whatever its host
        store.record(row(C, {'q': 1}), 400)
        assert (store.held('h1'), store.held('h2')) == ((5, 2), (0, 0))
        counts_are_right(store)
        store.write()
        again = HS.HintStore(str(tmp_path / 'hints'))       # read back by the next portal
        assert again.held('h1') == (5, 2)
        counts_are_right(again)
        assert store.forget(logins=['bob']) == 1 and store.held('h1') == (4, 1)
        store.keep = 1000
        assert store.prune(1350) == 2 and store.held('h1') == (1, 1)        # what was seen at 300 leaves
        counts_are_right(store)
        assert store.forget() == 1 and store.held('h1') == (0, 0) and store._held == {} == store._totals

    def test_too_many_levels_of_one_student(self, monkeypatch):
        monkeypatch.setattr(HS, 'MAX_STUDENT_LEVELS', 4)
        store = HS.HintStore()
        first, second, third = a_project(1), a_project(2), a_project(3)
        store.record(row(first, {'q': 2}), 100)
        store.record(row(second, {'q': 2}), 200)
        store.record(row(first, {'q': 2}, host='h2'), 50)   # another host told the same, earlier
        store.record(row(BOB, {'q': 1}), 10)                # and h1 something older of somebody else
        assert store.trim() == {}                           # at the bound, not over it
        store.dirty.clear()
        before = store.revision('alice', LAB), store.revision('bob', LAB)
        store.record(row(third, {'q': 2}), 300)
        assert store.held('h1') == (7, 2)
        # of what h1 told of alice, what was seen longest ago; nothing of h2, nothing of bob
        assert store.trim() == {'h1': 2}
        assert sightings(store) == [('q', 1, 'h1', second), ('q', 1, 'h1', third), ('q', 1, 'h2', first),
                                    ('q', 2, 'h1', second), ('q', 2, 'h1', third), ('q', 2, 'h2', first)]
        assert sightings(store, 'bob') == [('q', 1, 'h1', BOB)]
        assert store.held('h1') == (5, 2) and store.held('h2') == (2, 1)
        assert store.dirty == {'alice'}
        assert store.revision('alice', LAB) != before[0] and store.revision('bob', LAB) == before[1]
        counts_are_right(store)
        assert store.trim() == {}

    def test_of_what_was_seen_at_the_same_time_the_lower_levels_leave_first(self, monkeypatch):
        """A level says the ones below it (``sre`` takes them with it): the highest stays the last."""
        monkeypatch.setattr(HS, 'MAX_STUDENT_LEVELS', 4)
        store = HS.HintStore()
        store.record(row(A, {'q': 3, 'r': 3}), 100)
        assert store.trim() == {'h1': 2}
        assert sightings(store) == [('q', 2, 'h1', A), ('q', 3, 'h1', A), ('r', 2, 'h1', A), ('r', 3, 'h1', A)]
        assert [(h[ident.HINT_QUESTION], h[ident.HINT_LEVEL]) for h in store.given_to(row(B, {}))] == [
            ('q', 2), ('q', 3), ('r', 2), ('r', 3)]

    def test_what_a_running_project_holds_is_never_forgotten(self, monkeypatch):
        """Forgotten, it would be learnt anew at the next round, as taken then."""
        monkeypatch.setattr(HS, 'MAX_STUDENT_LEVELS', 4)
        store = HS.HintStore()
        store.record(row(A, {'q': 2}), 100)
        store.record(row(B, {'q': 2}), 200)
        store.record(row(C, {'q': 2}), 300)
        # a project is a host and a name: B on another host is another project
        assert store.trim([row(A, {'q': 2}), row(B, {'q': 2}, host='h2')]) == {'h1': 2}
        assert sightings(store) == [('q', 1, 'h1', A), ('q', 1, 'h1', C), ('q', 2, 'h1', A), ('q', 2, 'h1', C)]
        # every project of the host runs, and tells all of it: nothing may leave
        store.record(row(B, {'q': 2}), 400)
        assert store.trim([row(A, {'q': 2}), row(B, {'q': 2}), row(C, {'q': 2})]) == {}
        assert store.held('h1') == (6, 1)
        # ... until the next level it tells
        store.record(row(a_project(4), {'q': 1}), 500)
        assert store.trim([row(B, {'q': 2}), row(a_project(4), {'q': 1})]) == {'h1': 3}
        assert sightings(store) == [('q', 1, 'h1', B), ('q', 1, 'h1', a_project(4)), ('q', 2, 'h1', B),
                                    ('q', 2, 'h1', C)]
        counts_are_right(store)

    def test_a_running_project_holds_what_it_tells_now_and_nothing_else(self, monkeypatch):
        """A host shelters nothing under the names of its running projects: what it told of one
        and no longer tells (other questions, another lab, more levels) leaves like the rest."""
        monkeypatch.setattr(HS, 'MAX_STUDENT_LEVELS', 6)
        store = HS.HintStore()
        for report in range(60):
            rows = [row(A, {f'q{report}': 3}), row(B, {'q': 3}, f'lab{report}@x.py')]
            for project in rows:
                store.record(project, 100 + report)
            store.trim(rows)
            assert store.held('h1') == (6, 1), report
            assert len(store._logins['alice']) == 2 and len(store._revisions) == 2, report
        counts_are_right(store)
        # fewer levels than it told before: those above are no longer its own
        store = HS.HintStore()
        store.record(row(A, {'q': 6}), 100)
        store.record(row(B, {'q': 2}), 200)
        assert store.trim([row(A, {'q': 4}), row(B, {'q': 2})]) == {'h1': 2}
        assert sightings(store) == sorted([('q', level, 'h1', A) for level in (1, 2, 3, 4)]
                                          + [('q', 1, 'h1', B), ('q', 2, 'h1', B)])
        # the same question in another lab is another question
        store = HS.HintStore()
        store.record(row(A, {'q': 4}), 100)
        store.record(row(B, {'q': 4}), 200)
        assert store.trim([row(A, {'q': 4}, OTHER_LAB), row(B, {'q': 4})]) == {'h1': 2}
        assert sightings(store) == [('q', 1, 'h1', B), ('q', 2, 'h1', B), ('q', 3, 'h1', A), ('q', 3, 'h1', B),
                                    ('q', 4, 'h1', A), ('q', 4, 'h1', B)]

    def test_too_many_students_of_one_host(self, monkeypatch):
        monkeypatch.setattr(HS, 'TRIM_SLACK', 4)
        store = HS.HintStore(max_students=4)
        for i, login in enumerate(('u1', 'u2', 'u3', 'u4')):
            store.record(row(a_project(i, login), {'q': 2}), 100 + i)
        store.record(row(a_project(7, 'u1', OTHER_LAB), {'q': 1}, OTHER_LAB), 500)      # u1 was seen again since
        store.record(row(a_project(8, 'u2'), {'q': 1}, host='h2'), 50)      # what another host told of u2
        assert store.held('h1') == (9, 4) and store.trim() == {}
        store.record(row(a_project(4, 'u5'), {'q': 1}), 600)
        # one student too many: the one seen longest ago leaves whole, and one more (a part in four), so
        # that the next student does not have the host looked through again
        assert store.trim() == {'h1': 4}
        assert sorted(store._held['h1']) == ['u1', 'u4', 'u5'] and store.held('h1') == (6, 3)
        assert sightings(store, 'u2') == [('q', 1, 'h2', a_project(8, 'u2'))]      # what h2 told stays
        assert 'u3' not in store._logins and store.dirty >= {'u2', 'u3'}
        counts_are_right(store)
        # a student who has a project running on the host does not leave
        store.record(row(a_project(5, 'u6'), {'q': 1}), 700)
        store.record(row(a_project(6, 'u7'), {'q': 1}), 800)
        assert store.trim([row(a_project(3, 'u4'), {'q': 2})]) == {'h1': 4}
        assert sorted(store._held['h1']) == ['u4', 'u6', 'u7']
        counts_are_right(store)

    def test_too_many_levels_of_one_host(self, monkeypatch):
        monkeypatch.setattr(HS, 'TRIM_SLACK', 4)
        store = HS.HintStore(max_levels=8)
        store.record(row(a_project(1, 'u1'), {'q': 3}), 100)
        store.record(row(a_project(2, 'u2'), {'q': 3}), 200)
        store.record(row(a_project(3, 'u3'), {'q': 2}), 300)
        store.record(row(a_project(1, 'u1'), {'q': 3}, host='h2'), 10)      # older, and of another host
        assert store.held('h1') == (8, 3) and store.trim() == {}            # at the bound, not over it
        store.record(row(a_project(4, 'u4'), {'q': 1}), 400)
        assert store.trim() == {'h1': 3}                    # one too many, and a part in four of the bound
        assert sightings(store, 'u1') == [('q', level, 'h2', a_project(1, 'u1')) for level in (1, 2, 3)]
        assert store.held('h1') == (6, 3) and store.held('h2') == (3, 1)
        # what runs stays, whatever its age
        store.record(row(a_project(5, 'u5'), {'q': 3}), 500)
        assert store.trim([row(a_project(2, 'u2'), {'q': 3})]) == {'h1': 3}
        assert sorted(store._held['h1']) == ['u2', 'u5'] and store.held('h1') == (6, 2)
        counts_are_right(store)

    def test_a_host_within_its_bounds_is_not_looked_through(self, monkeypatch):
        store = HS.HintStore(max_levels=8, max_students=4)
        for i in range(4):
            store.record(row(a_project(i, f'u{i}'), {'q': 2}), 100 + i)
        told_by = store._told_by
        monkeypatch.setattr(store, '_told_by', lambda host, login: pytest.fail('looked through'))
        assert store.trim() == {} and store.held('h1') == (8, 4)
        store.record(row(a_project(0, 'u0'), {'q': 2}), 200)        # seen again: no level more
        assert store.trim() == {}
        # ... nor one that was brought back within them, until it passes one again
        monkeypatch.setattr(store, '_told_by', told_by)
        store.record(row(a_project(4, 'u4'), {'q': 1}), 300)
        assert store.trim() == {'h1': 2} and store.held('h1') == (7, 4)     # a student too many: u1 leaves
        monkeypatch.setattr(store, '_told_by', lambda host, login: pytest.fail('looked through again'))
        assert store.trim() == {}
        store.record(row(a_project(5, 'u2'), {'q': 1}), 400)        # a level more, within the bounds
        assert store.trim() == {} and store.held('h1') == (8, 4)

    def test_a_host_whose_running_projects_are_not_known_waits(self, monkeypatch):
        monkeypatch.setattr(HS, 'MAX_STUDENT_LEVELS', 2)
        store = HS.HintStore()
        store.record(row(A, {'q': 3}), 100)
        store.record(row(B, {'q': 3}, host='h2'), 100)
        assert store.trim(hosts=()) == {}
        assert store.trim(hosts={'h2', 'h3'}) == {'h2': 1} and store.held('h1') == (3, 1)
        assert store.trim(hosts={'h1'}) == {'h1': 1} and store.trim() == {}

    def test_a_store_read_over_the_bounds_of_today(self, tmp_path):
        store = HS.HintStore(str(tmp_path / 'hints'))
        for i in range(6):
            store.record(row(a_project(i, f'u{i}'), {'q': 2}), 100 + i)
        store.write()
        again = HS.HintStore(str(tmp_path / 'hints'), max_levels=8, max_students=4)
        assert again.held('h1') == (12, 6)
        assert again.trim([row(a_project(0, 'u0'), {'q': 2})]) == {'h1': 4}
        assert again.held('h1') == (8, 4) and again.write() is True
        assert sorted(os.listdir(tmp_path / 'hints')) == ['u0.json', 'u3.json', 'u4.json', 'u5.json']

    def test_a_revision_is_never_given_twice_and_leaves_with_what_is_remembered(self):
        store = HS.HintStore()
        store.record(row(A, {'q': 1}), 100)
        first = store.revision('alice', LAB)
        assert store.forget() == 1 and store.revision('alice', LAB) == 0 and store._revisions == {}
        store.record(row(A, {'q': 1}), 200)                 # the same level, learnt again
        second = store.revision('alice', LAB)
        assert second not in (0, first)                     # what a project was given before says nothing of it
        store.record(row(BOB, {'q': 1}), 200)
        assert store.revision('bob', LAB) not in (0, first, second)
        store.renew('carol', LAB)                           # nothing remembered for them: nothing kept
        store.renew('alice', OTHER_LAB)
        assert set(store._revisions) == {('alice', LAB), ('bob', LAB)}
        store.keep = 10
        assert store.prune(1000) == 2 and store._revisions == {}

    def test_a_host_that_names_other_students_at_each_report_leaves_nothing_behind(self, monkeypatch):
        monkeypatch.setattr(HS, 'TRIM_SLACK', 4)
        store = HS.HintStore(max_levels=64, max_students=16)
        store.record(row(A, {'q': 2}, host='good'), 50)     # older than everything the other host tells
        forgotten = 0
        for report in range(200):
            rows = [row(a_project(i, f'u{report}x{i}', f'lab{report}@{i}.py'), {'q': 2, 'r': 1}, f'lab{report}@{i}.py')
                    for i in range(8)]
            for project in rows:
                store.record(project, 100 + report)
            forgotten += store.trim(rows).get('h1', 0)
            levels, students = store.held('h1')
            assert levels <= 64 and students <= 16
            assert len(store._logins) <= 17 and len(store._revisions) <= 17 and len(store.dirty) <= 200 * 8 + 1
        assert forgotten == 200 * 24 - store.held('h1')[0]
        assert sightings(store) == [('q', 1, 'good', A), ('q', 2, 'good', A)]
        counts_are_right(store)

    def test_whatever_happens_the_counts_are_right_and_the_bounds_hold(self, monkeypatch, tmp_path):
        """Reports within what a report may hold, forgettings, writes and readings in any order."""
        for name, value in (('MAX_REPORT_LEVELS', 40), ('MAX_STUDENT_LEVELS', 12), ('MAX_PROJECTS', 5),
                            ('MAX_ORIGINS', 3), ('MAX_LABS', 2), ('MAX_QUESTIONS', 3), ('TRIM_SLACK', 4)):
            monkeypatch.setattr(HS, name, value)
        bounds = {'max_levels': 40, 'max_students': 5}
        store = HS.HintStore(str(tmp_path / 'hints'), keep=30, **bounds)
        hosts, logins, labs = ('h1', 'h2', 'h3'), [f'u{i}' for i in range(9)], (LAB, OTHER_LAB, 'sre@third.py')
        reports, now, trimmed = {host: [] for host in hosts}, 1000.0, 0
        for step in range(600):
            now += random.choice((0, 1, 7))
            draw = random.random()
            if draw < 0.65:
                host = random.choice(hosts)
                told = []
                for _ in range(random.randrange(8)):
                    lab = random.choice(labs)
                    told.append(reported(a_project(random.randrange(40), random.choice(logins), lab),
                                         {question: random.randrange(7) for question in random.sample('abcde', 3)},
                                         lab, random.random() < 0.2))
                reports[host] = HS.report_rows(host, {ident.HINTS_PROJECTS: told}).rows
                for project in reports[host]:
                    store.record(project, now)
            elif draw < 0.75:
                store.forget(logins=[random.choice(logins)])
            elif draw < 0.8:
                store.forget(labs=[random.choice(labs)])
            elif draw < 0.9:
                assert store.write(times=random.random() < 0.5) is True
            else:
                assert store.write(times=True) is True and store.unsaved == {}
                store, before = HS.HintStore(str(tmp_path / 'hints'), keep=30, **bounds), told_by(store)
                assert told_by(store) == before                 # the next portal reads the same
            running = [project for rows in reports.values() for project in rows]
            store.prune(now, running={project.origin for project in running})
            trimmed += sum(store.trim(running).values())
            counts_are_right(store)
            for host in hosts:
                levels, students = store.held(host)
                assert levels <= 40 and students <= 5, (step, host)
                assert max(store._held.get(host, {'': 0}).values()) <= 12, (step, host)
        assert trimmed > 0                                      # ... and the bounds were met


class TestTheFiles:
    def filled(self, directory, **more):
        store = HS.HintStore(str(directory), **more)
        store.record(row(A, {'q': 2}), 100.5)
        store.record(row(BOB, {'q': 1}), 200)
        return store

    def test_beside_the_state_file_of_the_pool(self, tmp_path):
        assert HS.state_dir_beside('') == ''
        assert HS.state_dir_beside(str(tmp_path / 'pool.json')) == str(tmp_path / 'hints')

    def test_one_file_per_student(self, tmp_path):
        directory = tmp_path / 'hints'
        store = self.filled(directory)
        assert not directory.exists()
        assert store.write() is True
        assert sorted(os.listdir(directory)) == ['alice.json', 'bob.json']
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        assert stat.S_IMODE((directory / 'alice.json').stat().st_mode) == 0o600
        assert json.loads((directory / 'alice.json').read_text()) == {
            'version': HS.STATE_VERSION, 'login': 'alice',
            'labs': {LAB: {'q': {'1': [{'host': 'h1', 'from': A, 'taken': 100.5, 'seen': 100.5}],
                                 '2': [{'host': 'h1', 'from': A, 'taken': 100.5, 'seen': 100.5}]}}}}

    def test_read_back_by_the_next_portal(self, tmp_path):
        store = self.filled(tmp_path / 'hints')
        store.record(row(A, {'q': 2}), 300)
        store.record(row(A, {'q': 1}, host='h2'), 400)      # a project of the same name on another host
        store.write(times=True)
        again = HS.HintStore(str(tmp_path / 'hints'))
        assert again.counts() == (2, 3)
        assert again.given_to(row(B, {})) == store.given_to(row(B, {})) == [
            hint('q', 1, 100.5, 300), hint('q', 1, 400, 400), hint('q', 2, 100.5, 300)]
        assert again.given_to(row(A, {}, host='h2')) == [hint('q', 1, 100.5, 300), hint('q', 2, 100.5, 300)]
        assert again.given_to(row(A, {}, host='h1')) == [hint('q', 1, 400, 400)]
        assert again.dirty == set() and again.write() is True

    def test_a_new_level_is_written_at_once_and_the_times_when_asked(self, tmp_path):
        directory = tmp_path / 'hints'
        store = self.filled(directory)
        store.write()
        before = (directory / 'alice.json').read_bytes()
        store.record(row(A, {'q': 2}), 900)                 # seen again, nothing new
        store.write()
        assert (directory / 'alice.json').read_bytes() == before
        store.write(times=True)
        assert json.loads((directory / 'alice.json').read_text())['labs'][LAB]['q']['1'][0]['seen'] == 900
        store.record(row(A, {'q': 3}), 950)
        store.write()
        assert '3' in json.loads((directory / 'alice.json').read_text())['labs'][LAB]['q']

    def test_a_student_nothing_is_remembered_of_has_no_file(self, tmp_path):
        directory = tmp_path / 'hints'
        store = self.filled(directory)
        store.write()
        store.forget(logins=['alice'])
        store.write()
        assert os.listdir(directory) == ['bob.json']
        store.forget(logins=['alice'])                      # nothing to forget, nothing to remove
        assert store.write() is True

    def test_nothing_is_written_without_a_directory(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        store = self.filled('')
        assert store.write(times=True) is True and store.dirty == set() and store.touched == set()
        assert os.listdir(tmp_path) == []

    @pytest.mark.parametrize('content', [
        b'{not json', b'[]', b'"text"', b'\xff\xfe', b'',
        json.dumps({'version': HS.STATE_VERSION + 1, 'login': 'alice', 'labs': {}}).encode(),
        json.dumps({'version': HS.STATE_VERSION, 'login': 'bob', 'labs': {}}).encode(),         # another student's
        json.dumps({'version': HS.STATE_VERSION, 'login': 'alice', 'labs': []}).encode(),
        json.dumps({'version': HS.STATE_VERSION, 'login': 'alice'}).encode(),
    ])
    def test_a_file_that_cannot_be_read_is_set_aside(self, tmp_path, content):
        directory = tmp_path / 'hints'
        directory.mkdir()
        (directory / 'alice.json').write_bytes(content)
        store = HS.HintStore(str(directory))
        assert store.counts() == (0, 0)
        assert sorted(os.listdir(directory)) == ['alice.json.unreadable']
        assert (directory / 'alice.json.unreadable').read_bytes() == content
        # ... and what is learnt afterwards is written beside it
        store.record(row(A, {'q': 1}), 100)
        assert store.write() is True
        assert sorted(os.listdir(directory)) == ['alice.json', 'alice.json.unreadable']

    def test_a_file_too_large_or_nested_too_deep(self, tmp_path, monkeypatch):
        directory = tmp_path / 'hints'
        store = self.filled(directory)
        store.write()
        monkeypatch.setattr(HS, 'STATE_FILE_LIMIT', (directory / 'alice.json').stat().st_size - 1)
        assert HS.HintStore(str(directory)).counts() == (1, 1)           # bob's is read
        assert sorted(os.listdir(directory)) == ['alice.json.unreadable', 'bob.json']
        monkeypatch.setattr(HS, 'STATE_FILE_LIMIT', (directory / 'bob.json').stat().st_size)    # the size itself: read

        def too_deep(text):
            raise RecursionError
        assert HS.HintStore(str(directory)).counts() == (1, 1)
        monkeypatch.setattr(HS, 'json', SimpleNamespace(loads=too_deep, dumps=json.dumps))
        assert HS.HintStore(str(directory)).counts() == (0, 0)
        assert sorted(os.listdir(directory)) == ['alice.json.unreadable', 'bob.json.unreadable']

    def test_a_name_that_is_no_login_and_the_other_files_of_the_directory(self, tmp_path):
        directory = tmp_path / 'hints'
        self.filled(directory).write()
        good = (directory / 'alice.json').read_text()
        (directory / '.json').write_text(good)
        (directory / 'notes.txt').write_text('mine')
        (directory / 'carol.json.tmp').write_text(good)
        (directory / 'dave.json.unreadable').write_text(good)
        assert HS.HintStore(str(directory)).counts() == (2, 3)
        assert sorted(os.listdir(directory)) == ['.json.unreadable', 'alice.json', 'bob.json', 'carol.json.tmp',
                                                 'dave.json.unreadable', 'notes.txt']

    def test_what_is_no_sighting_in_a_file_is_skipped(self, tmp_path):
        directory = tmp_path / 'hints'
        directory.mkdir()
        good = {'host': 'h1', 'from': A, 'taken': 100, 'seen': 300}

        def bad(**over):
            return {'host': 'h1', 'from': B, 'taken': 1, 'seen': 2, **over}
        (directory / 'alice.json').write_text(json.dumps({'version': HS.STATE_VERSION, 'login': 'alice', 'labs': {
            LAB: {'q': {'1': [good, 'junk', bad(**{'from': BOB}),                           # another student's project
                              bad(taken=-1), bad(seen='x'), bad(taken=True), bad(**{'from': 'no-project'}),
                              bad(host=''), bad(host=7), bad(host='two\nlines'), bad(host='x' * (HS.MAX_HOST + 1)),
                              {'from': B, 'taken': 1, 'seen': 2},                           # on no host
                              {'host': 'h2', 'from': C, 'taken': 500, 'seen': 400}],        # seen before taken
                        # levels that are none: also digits of another script, which int() reads or refuses
                        '0': [good], '100': [good], 'x': [good], '\u00b2': [good], '\u0663': [good],
                        '2': 'junk', '3': []},
                  'empty': {}, 'junk': 7, '': {'1': [good]}},
            '': {'q': {'1': [good]}}, 'junk@lab.py': 7}}))
        # a file that holds nothing of its student: nobody is remembered for it
        (directory / 'bob.json').write_text(json.dumps({'version': HS.STATE_VERSION, 'login': 'bob', 'labs': {
            LAB: {'q': {'1': [good]}}}}))
        store = HS.HintStore(str(directory))
        assert store.counts() == (1, 1)
        assert store.given_to(row('20260109100000@@@sre@dhcp.py@@@alice', {})) == [
            hint('q', 1, 100, 300, A), hint('q', 1, 500, 500, C)]
        assert sorted(os.listdir(directory)) == ['alice.json', 'bob.json']

    def test_no_more_projects_of_a_level_than_the_bound_are_read(self, tmp_path, monkeypatch):
        directory = tmp_path / 'hints'
        directory.mkdir()
        monkeypatch.setattr(HS, 'MAX_ORIGINS', 2)
        sightings = [{'host': 'h1', 'from': rln, 'taken': 100 + i, 'seen': 200 + i} for i, rln in enumerate((A, B, C))]
        (directory / 'alice.json').write_text(json.dumps({'version': HS.STATE_VERSION, 'login': 'alice',
                                                           'labs': {LAB: {'q': {'1': sightings}}}}))
        assert HS.HintStore(str(directory)).given_to(row('20260109100000@@@sre@dhcp.py@@@alice', {})) == [
            hint('q', 1, 100, 200, A), hint('q', 1, 101, 201, B)]

    def test_a_write_that_is_cut_leaves_the_file_of_before(self, tmp_path, monkeypatch):
        directory = tmp_path / 'hints'
        store = self.filled(directory)
        store.write()
        before = (directory / 'alice.json').read_bytes()
        store.record(row(A, {'q': 3}), 950)

        fdopen = os.fdopen

        def cut(fd, *args, **kwargs):
            with fdopen(fd, *args, **kwargs) as f:
                f.write(b'{"version"')
            raise OSError('no room left')
        monkeypatch.setattr(HS.os, 'fdopen', cut)
        assert store.write() is False and store.dirty == {'alice'}
        assert (directory / 'alice.json').read_bytes() == before
        assert (directory / 'alice.json.tmp').read_bytes() == b'{"version"'
        assert HS.HintStore(str(directory)).counts() == (2, 3)          # what a portal started now reads
        monkeypatch.setattr(HS.os, 'fdopen', fdopen)
        assert store.write() is True
        assert '3' in json.loads((directory / 'alice.json').read_text())['labs'][LAB]['q']
        assert sorted(os.listdir(directory)) == ['alice.json', 'bob.json']      # and no half file is left

    def test_the_times_of_a_student_are_written_once(self, tmp_path, monkeypatch):
        directory = tmp_path / 'hints'
        store = self.filled(directory)
        store.write()
        written, replace = [], os.replace

        def noted(tmp, path):
            written.append(os.path.basename(path))
            replace(tmp, path)
        monkeypatch.setattr(HS.os, 'replace', noted)
        store.record(row(A, {'q': 2}), 900)                 # the project of alice seen again
        assert store.write(times=True) is True and written == ['alice.json']
        assert store.touched == set()
        assert store.write(times=True) is True and written == ['alice.json']     # nothing seen since

    def test_a_write_that_fails_is_told_once_and_tried_again(self, tmp_path, caplog):
        blocker = tmp_path / 'not-a-directory'
        blocker.write_text('')
        store = self.filled(blocker / 'hints')
        with caplog.at_level('ERROR', logger='sreweb.portal.hints'):
            assert store.write() is False and store.write() is False
        assert store.state_error and store.dirty == {'alice', 'bob'}
        assert len([r for r in caplog.records if 'cannot be saved' in r.getMessage()]) == 1
        blocker.unlink()
        assert store.write() is True
        assert store.state_error == '' and store.dirty == set()
        assert sorted(os.listdir(blocker / 'hints')) == ['alice.json', 'bob.json']

    def test_a_file_that_would_not_be_read_back_is_not_written(self, tmp_path, monkeypatch, caplog):
        """The next portal would set it aside, and remember nothing of its student."""
        directory = tmp_path / 'hints'
        store = self.filled(directory)
        store.write()
        before = (directory / 'alice.json').read_bytes()
        monkeypatch.setattr(HS, 'STATE_FILE_LIMIT', len(before))            # as large as a file may be
        os.unlink(directory / 'alice.json')
        store.dirty.add('alice')
        assert store.write() is True and store.unsaved == {}                # ... and such a file is written,
        assert (directory / 'alice.json').read_bytes() == before
        assert HS.HintStore(str(directory)).counts() == store.counts()      # and read back
        store.record(row(B, {'q': 1}), 300)                                 # a level more for alice
        store.record(row(BOB, {'q': 2}), 300)                               # ... and one for bob
        with caplog.at_level('INFO', logger='sreweb.portal.hints'):
            assert store.write() is True                                    # the directory did not fail
            assert (directory / 'alice.json').read_bytes() == before        # the file of before
            assert '2' in json.loads((directory / 'bob.json').read_text())['labs'][LAB]['q']    # the others are written
            assert list(store.unsaved) == ['alice'] and store.unsaved['alice'] > len(before)
            assert 'too large' in store.state_error and store.dirty == set()
            assert sorted(os.listdir(directory)) == ['alice.json', 'bob.json']
            # what the next portal reads: all that was saved, nothing set aside
            assert HS.HintStore(str(directory)).counts() == (2, 4)
            assert sorted(os.listdir(directory)) == ['alice.json', 'bob.json']
            # not tried again for nothing, tried again at the next change, told once
            assert store.write() is True and store.write(times=True) is True
            store.record(row(C, {'q': 1}), 400)
            assert store.write() is True and (directory / 'alice.json').read_bytes() == before
            assert len([r for r in caplog.records if 'are not saved' in r.getMessage()]) == 1
            assert store.counts() == (2, 4) and len(store.given_to(row(ELSE, {}, LAB))) == 4    # all is still remembered
            # once it fits, it is saved again
            monkeypatch.setattr(HS, 'STATE_FILE_LIMIT', 4 << 20)
            assert store.forget(logins=['alice'], labs=['none@lab.py']) == 0 and store.write() is True
            assert (directory / 'alice.json').read_bytes() == before        # nothing changed: nothing written
            store.record(row(C, {'q': 2}), 500)
            assert store.write() is True and store.unsaved == {} and store.state_error == ''
            assert len([r for r in caplog.records if 'are saved again' in r.getMessage()]) == 1
        levels = json.loads((directory / 'alice.json').read_text())['labs'][LAB]['q']
        assert sorted(sighting['from'] for sighting in levels['1']) == [A, B, C]

    def test_the_names_of_a_file_are_kept_once(self, tmp_path):
        """A name is written with each level of a project: read back, what a host told takes
        the memory it took when it was told."""
        directory = tmp_path / 'hints'
        store = HS.HintStore(str(directory))
        store.record(row(A, {'q': 3, 'r': 2}), 100)
        store.record(row(B, {'q': 1}, host='h2'), 200)
        store.write()
        again = HS.HintStore(str(directory))
        origins = [origin for questions in again._logins['alice'].values() for levels in questions.values()
                   for found in levels.values() for origin in found]
        assert sorted(origins) == [('h1', A)] * 5 + [('h2', B)]
        assert len({id(host) for host, _ in origins}) == 2 and len({id(rln) for _, rln in origins}) == 2

    def test_a_directory_that_fails_is_told_before_a_file_too_large(self, tmp_path, monkeypatch):
        directory = tmp_path / 'hints'
        store = self.filled(directory)
        store.write()
        monkeypatch.setattr(HS, 'STATE_FILE_LIMIT', (directory / 'alice.json').stat().st_size)
        store.record(row(B, {'q': 1}), 300)
        store.record(row(BOB, {'q': 2}), 300)
        replace = os.replace

        def refused(tmp, path):
            raise OSError('no room left')
        monkeypatch.setattr(HS.os, 'replace', refused)
        assert store.write() is False and store.state_error == 'no room left'
        assert store.dirty == {'bob'} and list(store.unsaved) == ['alice']
        monkeypatch.setattr(HS.os, 'replace', replace)
        assert store.write() is True and 'too large' in store.state_error and store.dirty == set()

    def test_one_host_cannot_make_the_file_of_a_student_too_large(self, tmp_path):
        """The levels one host may tell of one student, with the longest names a report may hold
        and what takes the most bytes a level (a question a level, as many labs as a student may
        have): the file is written, and read back."""
        host, login, wide = 'h' * HS.MAX_HOST, 'a' * ident.MAX_LOGIN_LENGTH, '\u00e9'
        projects = []
        for i in range(HS.MAX_LABS):
            stamp = f'{i:014d}'
            rln = f"{stamp}@@@{wide * ((HS.MAX_RLN - len(stamp) - 6 - len(login)) // 2)}@@@{login}"
            questions = {'\u20ac' * ((ident.HINT_MAX_QUESTION - 5) // 3) + f'{j:05d}': 1
                         for j in range(HS.MAX_STUDENT_LEVELS // HS.MAX_LABS)}
            projects.append(reported(rln, questions, wide * ((HS.MAX_LAB - 6) // 2) + f'{i:06d}'))
        report = HS.report_rows(host, {ident.HINTS_PROJECTS: projects})
        assert report.cut is False and len(report.rows) == HS.MAX_LABS
        directory = tmp_path / 'hints'
        store = HS.HintStore(str(directory))
        for project in report.rows:
            store.record(project, 1767225600.1234567)
        assert store.held(host) == (HS.MAX_STUDENT_LEVELS, 1)
        assert store.write() is True and store.unsaved == {}
        size = (directory / f'{login}.json').stat().st_size
        assert HS.STATE_FILE_LIMIT // 2 < size < HS.STATE_FILE_LIMIT * 3 // 5       # room is left for the other hosts
        again = HS.HintStore(str(directory))
        assert again.held(host) == (HS.MAX_STUDENT_LEVELS, 1) and os.listdir(directory) == [f'{login}.json']


class TestForgetRequest:
    def test_what_is_asked(self):
        assert HS.parse_forget({HS.KEY_ALL: True}) == ([], [])
        assert HS.parse_forget({HS.KEY_LOGINS: ['alice', 'bob', 'alice']}) == (['alice', 'bob'], [])
        assert HS.parse_forget({HS.KEY_LABS: ['sre/dhcp.py']}) == ([], ['sre/dhcp.py'])
        assert HS.parse_forget({HS.KEY_ALL: False, HS.KEY_LOGINS: ['alice'], HS.KEY_LABS: ['sre@dhcp.py']}) == (
            ['alice'], ['sre@dhcp.py'])

    @pytest.mark.parametrize('body, message', [
        (None, "a JSON object is expected"), ([], "a JSON object is expected"), ('all', "a JSON object is expected"),
        ({}, "give either all, or logins and / or labs"),
        ({'all': False}, "give either all, or logins and / or labs"),
        ({'logins': [], 'labs': []}, "give either all, or logins and / or labs"),
        ({'all': True, 'logins': ['alice']}, "give either all, or logins and / or labs"),
        ({'all': True, 'labs': ['sre/dhcp.py']}, "give either all, or logins and / or labs"),
        ({'all': 1}, "all must be true or false"), ({'all': 'yes'}, "all must be true or false"),
        ({'logins': 'alice'}, "logins must be a list of logins"),
        ({'logins': ['alice', 7]}, "logins must be a list of logins"),
        ({'logins': ['two words']}, "logins must be a list of logins"),
        ({'logins': ['']}, "logins must be a list of logins"),
        ({'labs': 'sre/dhcp.py'}, "labs must be a list of lab files"),
        ({'labs': ['']}, "labs must be a list of lab files"),
        ({'labs': ['x' * (HS.MAX_LAB + 1)]}, "labs must be a list of lab files"),
        ({'labs': [7]}, "labs must be a list of lab files"),
        ({'all': True, 'users': ['alice']}, "unknown key: users"),
        ({'logins': ['a%d' % i for i in range(HS.MAX_FORGET + 1)]}, "at most 1000 logins and 1000 labs"),
        ({'labs': ['lab%d' % i for i in range(HS.MAX_FORGET + 1)]}, "at most 1000 logins and 1000 labs"),
    ])
    def test_what_is_refused(self, body, message):
        with pytest.raises(ValueError) as e:
            HS.parse_forget(body)
        assert str(e.value) == message


# -- the rounds, on scripted hosts -----------------------------------------------------------------

#: A ``report_answer``: the report of the host as it is, with a mebibyte of spaces in it.
TOO_LONG = 'the report, too long'


class FakeHost:
    """The agent of a pool host as the portal asks it about the hints: ``projects`` are its
    projects with the levels taken, a hint given raises them as ``sre transfer-hints`` does."""

    def __init__(self):
        self.projects = {}          # rln -> {question: levels taken}
        self.labs = {}              # rln -> its lab, when not LAB
        self.idle = set()           # the projects told idle (those of the web site nobody uses)
        self.since = None           # a hint last seen before this time is not taken (the period of the lab)
        self.reports = 0            # GET /v1/hints answered
        self.given = []             # (rln, hints) of each POST /v1/hints
        self.tokens = set()
        self.report_answer = None   # (status, text): in place of the report
        self.give_answer = None     # (status, text): in place of the answer to a POST
        self.held = None            # an asyncio.Event: a POST is answered once it is set (sre runs)
        self.server = None

    def serial(self) -> str:
        told = [self.projects, self.labs, sorted(self.idle & set(self.projects))]
        return hashlib.sha256(json.dumps(told, sort_keys=True).encode()).hexdigest()[:16]

    @staticmethod
    def _scripted(answer):
        return web.Response(status=answer[0], text=answer[1], content_type='application/json')

    async def report(self, request):
        self.tokens.add(request.headers.get('Authorization'))
        self.reports += 1
        report = {ident.HINTS_SERIAL: self.serial(), ident.HINTS_PROJECTS: [
            reported(rln, levels, self.labs.get(rln, LAB), rln in self.idle) for rln, levels in self.projects.items()]}
        if self.report_answer == TOO_LONG:      # the report itself, right but for its length
            return self._scripted((200, json.dumps(report)[:-1] + ' ' * (1 << 20) + '}'))
        if self.report_answer is not None:
            return self._scripted(self.report_answer)
        return web.json_response(report)

    async def give(self, request):
        self.tokens.add(request.headers.get('Authorization'))
        body = await request.json()
        rln, hints = body[ident.HINTS_RLN], body[ident.HINTS_GIVEN]
        self.given.append((rln, hints))
        if self.held is not None:
            await self.held.wait()
        if self.give_answer is not None:
            return self._scripted(self.give_answer)
        levels = self.projects.get(rln)
        if levels is None:
            return web.json_response({ident.HINTS_SKIPPED: 'gone'})
        added = 0
        for given in hints:
            question, level = given[ident.HINT_QUESTION], given[ident.HINT_LEVEL]
            if self.since is not None and given[ident.HINT_SEEN] < self.since:
                continue
            if question in levels and level > levels[question]:
                added += level - levels[question]
                levels[question] = level
        return web.json_response({ident.HINTS_ADDED: added})

    async def start(self):
        app = web.Application()
        app.router.add_get('/v1/hints', self.report)
        app.router.add_post('/v1/hints', self.give)
        self.server = TestServer(app)
        await self.server.start_server()
        return f"http://127.0.0.1:{self.server.port}"


class StubPool:
    """What the rounds read of the pool: the hosts, their last status, the session and the
    headers of a call to an agent."""

    host_answer_limit = PL.HOST_ANSWER_DEFAULT
    read_answer = PL.Pool.read_answer

    def __init__(self, session):
        self.hosts, self.status, self.session = {}, {}, session

    @staticmethod
    def headers(host) -> dict:
        return {'Authorization': f'Bearer {host.token}'}


class Rig:
    """Scripted hosts behind a ``HintTransfer`` whose clocks are the test's: ``now`` dates what
    is remembered, ``mono`` the retries and the writes."""

    def __init__(self, *names, directory='', keep=0.0, enabled=True, **bounds):
        self.names, self.directory, self.keep, self.enabled = names, directory, keep, enabled
        self.bounds = bounds        # max_levels, max_students: what is remembered of one host
        self.hosts = {name: FakeHost() for name in names}
        self.older = set()          # the hosts whose agent tells no serial
        self.now, self.mono = 1000.0, 0.0

    async def __aenter__(self):
        self.session = aiohttp.ClientSession()
        self.pool = StubPool(self.session)
        for name, host in self.hosts.items():
            self.pool.hosts[name] = SimpleNamespace(name=name, url=await host.start(), token=TOKEN)
            self.pool.status[name] = SimpleNamespace(reachable=True, hints_serial=None)
        self.transfer = HT.HintTransfer(self.pool, HS.HintStore(str(self.directory) if self.directory else '',
                                                                keep=self.keep, **self.bounds),
                                        enabled=self.enabled, clock=lambda: self.now, monotonic=lambda: self.mono)
        return self

    async def __aexit__(self, *exc):
        await self.transfer.stop_loop()
        await self.session.close()
        for host in self.hosts.values():
            await host.server.close()

    def told(self):
        """The status of every host polled now: a new object each time, as the pool does."""
        for name, host in self.hosts.items():
            if name in self.pool.status:
                serial = None if name in self.older else host.serial()
                self.pool.status[name] = SimpleNamespace(**{**vars(self.pool.status[name]), 'hints_serial': serial})

    async def round(self, poll=True):
        """One round (after a poll of the statuses unless told otherwise), its calls awaited."""
        if poll:
            self.told()
        await self.transfer.tick()
        await self.transfer.settled()

    async def rounds(self, count=4):
        for _ in range(count):
            await self.round()

    def posts(self) -> list:
        """The projects given hints, in order: ``(host, rln)``."""
        return [(name, rln) for name, host in self.hosts.items() for rln, _ in host.given]


class TestTheRounds:
    def test_a_level_taken_in_a_project_is_given_to_the_copy_on_another_host(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 0, 'r': 0}
                h2.projects[B] = {'q': 0, 'r': 0}
                await rig.rounds(2)
                assert rig.posts() == [] and rig.transfer.given == 0        # nothing taken: nobody is asked anything
                h1.projects[A]['q'] = 2
                rig.now = 1500.0
                await rig.round()
                assert h2.given == [(B, [hint('q', 1, 1500.0, 1500.0), hint('q', 2, 1500.0, 1500.0)])]
                assert h1.given == [] and h2.projects[B] == {'q': 2, 'r': 0}
                assert rig.transfer.given == 2
                # the copy now holds them too: neither project is asked anything more
                await rig.rounds()
                assert rig.posts() == [('h2', B)]
                assert h1.tokens == h2.tokens == {f'Bearer {TOKEN}'}        # the portal itself, no user
        run(go())

    def test_two_copies_on_one_host(self):
        async def go():
            async with Rig('h1') as rig:
                rig.hosts['h1'].projects.update({A: {'q': 1}, B: {'q': 0}})
                await rig.rounds()
                assert rig.posts() == [('h1', B)] and rig.hosts['h1'].projects[B] == {'q': 1}
        run(go())

    def test_two_copies_started_in_the_same_second_on_two_hosts_have_one_name(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 2, 'r': 0}
                h2.projects[A] = {'q': 0, 'r': 1}
                await rig.rounds()
                assert h1.projects[A] == h2.projects[A] == {'q': 2, 'r': 1}
                assert sorted(rig.posts()) == [('h1', A), ('h2', A)]
                assert h2.given == [(A, [hint('q', 1, 1000.0, 1000.0), hint('q', 2, 1000.0, 1000.0)])]
                assert h1.given == [(A, [hint('r', 1, 1000.0, 1000.0)])]
        run(go())

    def test_each_copy_gets_what_the_other_took(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1, 'r': 0}
                h2.projects[B] = {'q': 0, 'r': 1}
                await rig.rounds()
                assert h1.projects[A] == h2.projects[B] == {'q': 1, 'r': 1}
                assert sorted(rig.posts()) == [('h1', A), ('h2', B)]
        run(go())

    def test_three_copies_are_each_given_once(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects.update({A: {'q': 0}, B: {'q': 0}})
                h2.projects[C] = {'q': 0}
                await rig.round()
                h1.projects[A]['q'] = 3
                await rig.rounds(6)
                assert h1.projects[B] == h2.projects[C] == {'q': 3}
                assert sorted(rig.posts()) == [('h1', B), ('h2', C)]
        run(go())

    def test_another_student_and_another_lab_are_given_nothing(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 2}
                h2.projects.update({BOB: {'q': 0}, ELSE: {'q': 0}})
                h2.labs[ELSE] = OTHER_LAB
                await rig.rounds()
                assert rig.posts() == [] and h2.projects == {BOB: {'q': 0}, ELSE: {'q': 0}}
        run(go())

    def test_a_question_the_copy_does_not_have(self):
        """Another draw of the lab may have other questions: nothing is asked for them alone."""
        async def go():
            async with Rig('h1', 'h2') as rig:
                rig.hosts['h1'].projects[A] = {'only-in-a': 2}
                rig.hosts['h2'].projects[B] = {'q': 0}
                await rig.rounds()
                assert rig.posts() == []
        run(go())

    def test_a_copy_started_after_the_first_one_was_closed(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1}
                await rig.round()                   # taken at 1000
                rig.now = 1300.0
                await rig.round()                   # still running at 1300
                del h1.projects[A]
                rig.now = 2000.0
                await rig.round()                   # closed
                rig.now = 9000.0
                h2.projects[B] = {'q': 0}
                await rig.rounds()
                assert h2.given == [(B, [hint('q', 1, 1000.0, 1300.0)])]
                assert h2.projects[B] == {'q': 1}
        run(go())

    def test_a_project_that_runs_is_seen_at_each_round(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                rig.hosts['h1'].projects[A] = {'q': 1}
                await rig.round()
                for rig.now in (1100.0, 1200.0, 5000.0):
                    await rig.round()
                rig.hosts['h2'].projects[B] = {'q': 0}
                rig.now = 5001.0
                await rig.round()
                assert rig.hosts['h2'].given == [(B, [hint('q', 1, 1000.0, 5001.0)])]
        run(go())

    def test_an_idle_project_is_no_longer_seen(self):
        """A project of the web site its owner left: it runs, and its hints are last seen when
        the student was there, however long it goes on running."""
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1}
                await rig.round()                   # taken at 1000
                rig.now = 1300.0
                await rig.round()                   # the student still there at 1300
                h1.idle.add(A)
                for rig.now in (2000.0, 5000.0, 90000.0):
                    await rig.round()
                assert h1.reports == 2              # read again once, when it was told idle
                h2.projects[B] = {'q': 0}
                rig.now = 90001.0
                await rig.rounds()
                assert h2.given == [(B, [hint('q', 1, 1000.0, 1300.0)])]
        run(go())

    def test_an_idle_project_closed_later_was_last_seen_when_its_student_was_there(self):
        """What a site saw: a copy left running a whole day, closed for its idleness, and the
        lab started again soon after.  The close is not the last time the hints were seen."""
        async def go():
            async with Rig('h1') as rig:
                h1 = rig.hosts['h1']
                h1.projects[A] = {'q': 1}
                await rig.round()
                h1.idle.add(A)
                rig.now = 1400.0
                await rig.round()
                rig.now = 87000.0
                await rig.round()
                del h1.projects[A]                  # closed a day later
                rig.now = 87400.0
                await rig.round()
                h1.projects[B] = {'q': 0}
                h1.since = 87500.0 - 4 * 3600       # the period of the lab, before the start of the new copy
                rig.now = 87500.0
                await rig.rounds()
                assert h1.given == [(B, [hint('q', 1, 1000.0, 1000.0)])]
                assert h1.projects[B] == {'q': 0}   # too old: not taken
        run(go())

    def test_a_project_idle_when_the_portal_first_hears_of_it(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1}
                h1.idle.add(A)
                await rig.round()                   # learnt at 1000, as taken then
                rig.now = 7000.0
                await rig.round()
                h2.projects[B] = {'q': 0}
                await rig.rounds()
                assert h2.given == [(B, [hint('q', 1, 1000.0, 1000.0)])]
        run(go())

    def test_a_project_used_again_is_seen_again_and_its_hints_given_once_more(self):
        """A copy started while the first one was idle was refused its hints (too old for the
        period of the lab) and is asked nothing more.  The student goes back to the first copy:
        they have its hints before them again, so the second one is given them again."""
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1}
                await rig.round()
                h1.idle.add(A)
                rig.now = 1100.0
                await rig.round()
                rig.now = 9000.0
                h2.projects[B] = {'q': 0}
                h2.since = 9000.0 - 3600
                await rig.rounds()
                assert h2.given == [(B, [hint('q', 1, 1000.0, 1000.0)])] and h2.projects[B] == {'q': 0}
                rig.now = 9400.0
                await rig.rounds()
                assert len(h2.given) == 1           # nothing changed: not asked again
                h1.idle.discard(A)
                rig.now = 9500.0
                await rig.round()
                assert h2.given[1:] == [(B, [hint('q', 1, 1000.0, 9500.0)])] and h2.projects[B] == {'q': 1}
                assert rig.transfer.given == 1
                rig.now = 9600.0
                await rig.rounds()
                assert len(h2.given) == 2 and h1.given == []
        run(go())

    def test_a_project_used_again_asks_nothing_of_a_copy_that_lacks_nothing(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1}
                h2.projects[B] = {'q': 0}
                await rig.rounds()
                assert rig.posts() == [('h2', B)] and h2.projects[B] == {'q': 1}
                for idle in (True, False, True, False):
                    (h1.idle.add if idle else h1.idle.discard)(A)
                    rig.now += 500.0
                    await rig.rounds()
                assert rig.posts() == [('h2', B)]
                assert h1.reports == 1 + 4          # read when it went idle and when it was used again
        run(go())

    def test_a_project_used_again_on_one_host_renews_nothing_for_another_student(self):
        async def go():
            async with Rig('h1') as rig:
                h1 = rig.hosts['h1']
                h1.projects.update({A: {'q': 1}, BOB: {'q': 1}})
                h1.labs[ELSE] = OTHER_LAB
                h1.projects[ELSE] = {'q': 1}
                await rig.round()
                store = rig.transfer.store
                before = {key: store.revision(*key) for key in (('alice', LAB), ('alice', OTHER_LAB), ('bob', LAB))}
                h1.idle.add(A)
                await rig.round()
                assert {key: store.revision(*key) for key in before} == before      # going idle renews nothing
                h1.projects[ELSE]['q'] = 2          # the report is read again with her project still idle
                await rig.round()
                assert h1.reports == 3
                assert store.revision('alice', LAB) == before[('alice', LAB)]       # ... and staying so neither
                before[('alice', OTHER_LAB)] = store.revision('alice', OTHER_LAB)
                h1.idle.discard(A)
                await rig.round()
                after = {key: store.revision(*key) for key in before}
                assert after[('alice', LAB)] != before[('alice', LAB)]
                assert {key: after[key] for key in after if key != ('alice', LAB)} == {
                    key: before[key] for key in before if key != ('alice', LAB)}
                await rig.rounds()                  # used at each round since: renewed once
                assert {key: store.revision(*key) for key in before} == after
        run(go())

    def test_a_host_is_asked_when_its_status_tells_another_serial(self):
        async def go():
            async with Rig('h1') as rig:
                h1 = rig.hosts['h1']
                h1.projects[A] = {'q': 0}
                await rig.rounds(3)
                assert h1.reports == 1
                h1.projects[A]['q'] = 1
                await rig.round(poll=False)         # its status was not asked since: nothing is known
                assert h1.reports == 1 and rig.transfer.store.counts() == (0, 0)
                await rig.rounds(3)
                assert h1.reports == 2 and rig.transfer.store.counts() == (1, 1)
        run(go())

    def test_a_poke_asks_at_once_and_the_status_of_before_asks_nothing_more(self):
        async def go():
            async with Rig('h1') as rig:
                h1 = rig.hosts['h1']
                h1.projects[A] = {'q': 0}
                await rig.round()
                h1.projects[A]['q'] = 1             # a hint taken on a page: the route pokes
                rig.transfer.poke('h1')
                await rig.round(poll=False)
                assert h1.reports == 2 and rig.transfer.store.counts() == (1, 1)
                await rig.round(poll=False)         # the status still tells the serial of before the hint
                await rig.round(poll=False)
                assert h1.reports == 2
                await rig.rounds(2)                 # ... and then the one of the report
                assert h1.reports == 2
        run(go())

    def test_a_project_started_and_closed_between_two_statuses_is_no_longer_seen(self):
        """The host then tells the serial it told before the project: its report is read again
        all the same, and the hints of the project are not seen running for ever."""
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                await rig.round()
                before = h1.serial()
                h1.projects[A] = {'q': 1}           # started, and a hint taken on its page: the routes poke
                rig.transfer.poke('h1')
                await rig.round(poll=False)
                assert h1.reports == 2 and rig.transfer.store.counts() == (1, 1)
                del h1.projects[A]                  # closed before the next status of the host
                assert h1.serial() == before
                rig.now = 2000.0
                await rig.rounds(3)
                assert h1.reports == 3              # once: the report then tells what the status does
                rig.now = 9000.0
                h2.projects[B] = {'q': 0}           # a copy started later: seen last while the first one ran
                await rig.rounds()
                assert h2.given == [(B, [hint('q', 1, 1000.0, 1000.0)])]
        run(go())

    def test_an_older_agent_is_left_alone(self):
        async def go():
            async with Rig('h1', 'old') as rig:
                rig.older.add('old')
                rig.hosts['h1'].projects[A] = {'q': 2}
                rig.hosts['old'].projects[B] = {'q': 0}
                rig.transfer.poke('old')
                await rig.rounds()
                assert rig.hosts['old'].reports == 0 and rig.posts() == []
                assert rig.transfer.status()[HS.STATUS_SILENT] == ['old']
        run(go())

    def test_a_host_that_does_not_answer_is_neither_asked_nor_given(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h2.projects[B] = {'q': 0}
                await rig.round()
                rig.pool.status['h2'].reachable = False
                h1.projects[A] = {'q': 1}
                rig.transfer.poke('h2')
                await rig.rounds()
                assert h2.reports == 1 and rig.posts() == []
                # the status of a host that does not answer tells no serial: it is not an older agent
                rig.pool.status['h2'].hints_serial = None
                assert rig.transfer.status()[HS.STATUS_SILENT] == []
                rig.pool.status['h2'].reachable = True
                await rig.rounds()
                assert rig.posts() == [('h2', B)]
        run(go())

    def test_the_projects_of_a_host_that_does_not_answer_are_not_seen(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                rig.hosts['h1'].projects[A] = {'q': 1}
                await rig.round()
                rig.pool.status['h1'].reachable = False
                rig.now = 7000.0
                rig.hosts['h2'].projects[B] = {'q': 0}
                await rig.rounds()
                assert rig.hosts['h2'].given == [(B, [hint('q', 1, 1000.0, 1000.0)])]
        run(go())

    @pytest.mark.parametrize('answer', [
        (500, '{"error": "sre: mock failure"}'), (404, '{}'), (200, 'not json'), (200, '[]'), (200, '{}'),
        (200, '{"added": -1}'), (200, '{"added": true}'), (200, '{"added": "1"}'), (200, '{"added": 1.5}'),
        (200, '{"skipped": 7}'),
        # what the portal does not take as an answer: longer than an acknowledgement, nested too
        # deep, with a number that is not finite
        (200, '{"added": 1' + ' ' * 65536 + '}'), (200, '[' * 65 + ']' * 65), (200, '{"added": 1, "x": NaN}'),
    ])
    def test_a_call_that_failed_is_tried_again_later(self, answer):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1}
                h2.projects[B] = {'q': 0}
                h2.give_answer = answer
                await rig.rounds()
                assert rig.posts() == [('h2', B)] and rig.transfer.given == 0       # not again at each round
                rig.mono = HT.RETRY_AFTER - 1
                await rig.rounds()
                assert rig.posts() == [('h2', B)]
                rig.mono = HT.RETRY_AFTER
                await rig.round()
                assert rig.posts() == [('h2', B)] * 2                               # still failing: once more
                h2.give_answer = None
                rig.mono = 2 * HT.RETRY_AFTER
                await rig.rounds()
                assert rig.posts() == [('h2', B)] * 3 and h2.projects[B] == {'q': 1}
                rig.mono = 9 * HT.RETRY_AFTER
                await rig.rounds()
                assert rig.posts() == [('h2', B)] * 3
        run(go())

    def test_a_host_that_cannot_be_reached_for_the_call(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                rig.hosts['h1'].projects[A] = {'q': 0}
                rig.hosts['h2'].projects[B] = {'q': 0}
                await rig.round()
                real = rig.pool.hosts['h2'].url
                rig.pool.hosts['h2'].url = f'http://127.0.0.1:{unused_port()}'      # nobody listens there
                rig.hosts['h1'].projects[A]['q'] = 1
                await rig.rounds()
                assert rig.posts() == [] and rig.transfer.given == 0
                rig.pool.hosts['h2'].url = real
                rig.mono = HT.RETRY_AFTER
                await rig.rounds()
                assert rig.posts() == [('h2', B)] and rig.hosts['h2'].projects[B] == {'q': 1}
        run(go())

    def test_a_project_its_host_gives_nothing_to_is_not_asked_again(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1}
                h2.projects[B] = {'q': 0}
                h2.give_answer = (200, '{"skipped": "exam_over"}')
                await rig.rounds()
                rig.mono = 9 * HT.RETRY_AFTER
                await rig.rounds()
                assert rig.posts() == [('h2', B)] and rig.transfer.given == 0
                # ... until its student takes something more elsewhere
                h1.projects[A]['q'] = 2
                h2.give_answer = None
                await rig.rounds()
                assert rig.posts() == [('h2', B)] * 2 and h2.projects[B] == {'q': 2}
        run(go())

    @pytest.mark.parametrize('answer', [
        (500, '{}'), (200, 'not json'), (200, '[]'), (200, '{"projects": 7}'),
        # what the portal does not take as an answer: longer than its limit, nested too deep,
        # with a number that is not finite
        TOO_LONG, (200, '{"projects": ' + '[' * 65 + ']' * 65 + '}'),
        (200, '{"serial": NaN, "projects": {}}'),
    ])
    def test_a_report_that_cannot_be_read_keeps_the_one_of_before(self, answer):
        async def go():
            async with Rig('h1', 'h2') as rig:
                rig.pool.host_answer_limit = 1 << 20
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1}
                await rig.round()
                h1.report_answer = answer
                h1.projects[A]['q'] = 2                 # its status tells another serial: asked, in vain
                h2.projects[B] = {'q': 0}
                await rig.round()
                await rig.round()
                assert h1.reports == 3                  # asked again at each round
                assert h2.given == [(B, [hint('q', 1, 1000.0, 1000.0)])]
                h1.report_answer = None
                await rig.rounds()
                assert h1.reports == 4 and h2.projects[B] == {'q': 2}
        run(go())

    def test_a_host_taken_out_of_the_pool(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                rig.hosts['h1'].projects[A] = {'q': 1}
                await rig.round()
                del rig.pool.hosts['h1'], rig.pool.status['h1']
                rig.now = 3000.0
                rig.hosts['h2'].projects[B] = {'q': 0}
                await rig.rounds()
                assert rig.hosts['h2'].given == [(B, [hint('q', 1, 1000.0, 1000.0)])]    # remembered, no longer seen
                assert rig.hosts['h1'].reports == 1
        run(go())

    def test_a_host_back_in_the_pool_is_asked_and_given_as_a_new_one(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1}
                h2.projects[B] = {'q': 0}
                h2.give_answer = (500, '{}')
                await rig.rounds()
                assert rig.posts() == [('h2', B)] and h2.reports == 1       # to be tried again later
                host, status = rig.pool.hosts.pop('h2'), rig.pool.status.pop('h2')
                await rig.round()
                rig.pool.hosts['h2'], rig.pool.status['h2'] = host, status   # the same agent, which tells the same serial
                h2.give_answer = None
                await rig.round()
                assert h2.reports == 2                                      # its report is read again,
                assert rig.posts() == [('h2', B)] * 2 and h2.projects[B] == {'q': 1}    # its project given at once
        run(go())

    def test_what_is_known_of_a_project_goes_with_it(self):
        """Nothing is kept of the projects that are gone (the rounds would otherwise hold every
        project there ever was): a project seen later under that name is given what it lacks."""
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1}
                h2.projects[B] = {'q': 0}
                await rig.rounds()
                assert rig.posts() == [('h2', B)]
                del h2.projects[B]
                await rig.round()
                h2.projects[B] = {'q': 0}
                await rig.rounds()
                assert rig.posts() == [('h2', B)] * 2 and h2.projects[B] == {'q': 1}
        run(go())

    def test_a_host_that_cannot_be_reached_for_its_report(self, caplog):
        async def go():
            async with Rig('h1', 'h2', 'h3') as rig:
                h1, h2, h3 = (rig.hosts[name] for name in ('h1', 'h2', 'h3'))
                h1.projects[A] = {'q': 1}
                h2.projects[B] = {'q': 0}
                h3.projects[C] = {'q': 0}
                real = rig.pool.hosts['h2'].url
                rig.pool.hosts['h2'].url = f'http://127.0.0.1:{unused_port()}'      # nobody listens there
                with caplog.at_level('WARNING', logger='sreweb.portal.hints'):
                    await rig.rounds(2)
                # the round goes on for the others, and one warning tells it
                assert h3.projects[C] == {'q': 1} and h2.reports == 0
                warnings = [r.getMessage() for r in caplog.records if r.levelname == 'WARNING']
                assert len(warnings) == 1 and warnings[0].startswith('hints: h2: GET /v1/hints failed: ')
                rig.pool.hosts['h2'].url = real
                await rig.round()
                assert h2.reports == 1 and h2.projects[B] == {'q': 1}       # asked as soon as it answers
        run(go())

    def test_a_project_is_given_once_while_its_host_still_answers(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1}
                h2.projects[B] = {'q': 0}
                h2.held = asyncio.Event()
                post, calls = rig.transfer._post, []

                async def counted(name, rln, given):
                    calls.append((name, rln))
                    return await post(name, rln, given)
                rig.transfer._post = counted
                for _ in range(4):                      # rounds while the sre of the host runs
                    rig.told()
                    await rig.transfer.tick()
                    await asyncio.sleep(0.02)           # (what a round started has run until its call)
                assert calls == [('h2', B)]
                h2.held.set()
                await rig.rounds()
                assert calls == [('h2', B)] and rig.posts() == [('h2', B)] and h2.projects[B] == {'q': 1}
        run(go())

    def test_a_call_that_breaks_is_told_and_tried_again_later(self, caplog):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1}
                h2.projects[B] = {'q': 0}
                post, calls = rig.transfer._post, []

                async def broken(name, rln, given):
                    calls.append((name, rln))
                    raise RuntimeError('a defect')
                rig.transfer._post = broken
                with caplog.at_level('ERROR', logger='sreweb.portal.hints'):
                    await rig.rounds()
                assert calls == [('h2', B)]             # not again at each round
                assert [r.getMessage() for r in caplog.records if r.levelname == 'ERROR'] == [
                    f"hints: giving {B} (h2) its hints failed"]
                rig.transfer._post = post
                rig.mono = HT.RETRY_AFTER
                await rig.rounds()
                assert rig.posts() == [('h2', B)] and h2.projects[B] == {'q': 1}
        run(go())

    def test_nothing_when_turned_off(self):
        async def go():
            async with Rig('h1', 'h2', enabled=False) as rig:
                rig.hosts['h1'].projects[A] = {'q': 1}
                rig.hosts['h2'].projects[B] = {'q': 0}
                rig.transfer.poke('h1')
                await rig.rounds()
                rig.transfer.start_loop()
                assert rig.transfer._task is None       # no loop that would wake for nothing
                await asyncio.sleep(0.1)
                assert rig.hosts['h1'].reports == rig.hosts['h2'].reports == 0 and rig.posts() == []
                assert rig.transfer.store.counts() == (0, 0)
                assert rig.transfer.status()[HS.STATUS_TRANSFER] is False
        run(go())

    def test_a_project_that_was_given_levels_is_read_again_at_once(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1}
                h2.projects[B] = {'q': 0}
                await rig.round()
                assert rig.posts() == [('h2', B)] and h2.reports == 1
                await rig.round(poll=False)             # before any status of the host tells it
                assert h2.reports == 2 and h1.reports == 1
        run(go())

    def test_a_project_that_fails_again_after_it_was_given_is_told_again(self, caplog):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1}
                h2.projects[B] = {'q': 0}
                h2.give_answer = (500, '{}')
                with caplog.at_level('WARNING', logger='sreweb.portal.hints'):
                    await rig.round()
                    h2.give_answer = None
                    rig.mono = HT.RETRY_AFTER
                    await rig.rounds()
                    assert h2.projects[B] == {'q': 1}   # given this time
                    h1.projects[A]['q'] = 2
                    h2.give_answer = (500, '{}')
                    await rig.rounds()
                assert [r.getMessage() for r in caplog.records if r.levelname == 'WARNING'] == [
                    f'hints: {B} (h2): POST /v1/hints answered 500: {{}}'] * 2
        run(go())

    def test_a_portal_that_stops_ends_the_calls_in_flight(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1}
                h2.projects[B] = {'q': 0}
                h2.held = asyncio.Event()               # the sre of the host does not end
                post, calls = rig.transfer._post, []

                async def noted(name, rln, given):
                    calls.append(asyncio.current_task())
                    return await post(name, rln, given)
                rig.transfer._post = noted
                rig.told()
                await rig.transfer.tick()

                async def asked():
                    return bool(calls and h2.given)
                try:
                    await until(asked)
                    await rig.transfer.stop_loop()
                    assert calls[0].done()
                finally:
                    h2.held.set()
        run(go())

    def test_what_is_forgotten_and_what_is_learnt_again(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1 = rig.hosts['h1']
                h1.projects.update({A: {'q': 1}, BOB: {'q': 1}})
                await rig.round()
                del h1.projects[BOB]                # bob's project is closed, alice's still runs
                await rig.round()
                assert rig.transfer.store.counts() == (2, 2)
                assert await rig.transfer.forget() == 2
                assert rig.transfer.store.counts() == (0, 0)
                rig.now = 4000.0
                await rig.round()
                assert rig.transfer.store.counts() == (1, 1)
                rig.hosts['h2'].projects[B] = {'q': 0}
                await rig.rounds()
                assert rig.hosts['h2'].given == [(B, [hint('q', 1, 4000.0, 4000.0)])]    # taken when learnt again
        run(go())

    def test_what_is_forgotten_is_out_of_the_files_at_once(self, tmp_path):
        async def go():
            async with Rig('h1', directory=tmp_path / 'hints') as rig:
                rig.hosts['h1'].projects.update({A: {'q': 1}, BOB: {'q': 1}})
                await rig.round()
                assert sorted(os.listdir(tmp_path / 'hints')) == ['alice.json', 'bob.json']
                assert await rig.transfer.forget(logins=['alice']) == 1
                assert os.listdir(tmp_path / 'hints') == ['bob.json']           # before any round
        run(go())

    def test_what_is_kept_for_a_time_only(self):
        async def go():
            async with Rig('h1', keep=3600.0) as rig:
                h1 = rig.hosts['h1']
                h1.projects.update({A: {'q': 1}, BOB: {'q': 1}})
                await rig.round()
                del h1.projects[BOB]
                rig.now = 1000.0 + 3601
                await rig.round()
                assert rig.transfer.store.counts() == (1, 1)            # alice's project still runs
                assert rig.transfer.store.given_to(row('20260109100000@@@sre@dhcp.py@@@bob', {})) == []
                assert rig.transfer.status()[HS.STATUS_KEEP] == 3600.0
        run(go())

    def test_what_an_idle_project_holds_is_kept_as_long_as_it_runs(self):
        """It is not seen again, and yet not forgotten for its age: forgotten, it would be learnt
        anew at the next round, as taken then."""
        async def go():
            async with Rig('h1', keep=3600.0) as rig:
                h1 = rig.hosts['h1']
                h1.projects[A] = {'q': 1}
                await rig.round()
                h1.idle.add(A)
                rig.now = 1000.0 + 3601
                await rig.rounds(3)
                assert rig.transfer.store.given_to(row(B, {})) == [hint('q', 1, 1000.0, 1000.0)]
                del h1.projects[A]                  # closed: forgotten once its time is over
                rig.now += 10.0
                await rig.round()
                assert rig.transfer.store.counts() == (0, 0)
        run(go())

    def test_the_levels_are_written_at_once_and_the_times_now_and_then(self, tmp_path):
        async def go():
            directory = tmp_path / 'hints'
            async with Rig('h1', directory=directory) as rig:
                rig.hosts['h1'].projects[A] = {'q': 1}
                await rig.round()

                def seen():
                    return json.loads((directory / 'alice.json').read_text())['labs'][LAB]['q']['1'][0]['seen']
                assert seen() == 1000.0
                rig.now, rig.mono = 1040.0, HT.SAVE_INTERVAL - 1
                await rig.round()
                assert seen() == 1000.0
                rig.now, rig.mono = 1070.0, HT.SAVE_INTERVAL
                await rig.round()
                assert seen() == 1070.0
                rig.now, rig.mono = 1080.0, HT.SAVE_INTERVAL + 1        # counted from the last write
                await rig.round()
                assert seen() == 1070.0
                assert rig.transfer.status()[HS.STATUS_DIRECTORY] == str(directory)
            # the portal stops: the last times are written
            assert json.loads((directory / 'alice.json').read_text())['labs'][LAB]['q']['1'][0]['seen'] == 1080.0
        run(go())

    def test_the_loop_runs_a_round_at_a_poke_without_waiting_for_its_turn(self):
        async def go():
            async with Rig('h1', 'h2') as rig:
                rig.hosts['h1'].projects[A] = {'q': 1}
                rig.hosts['h2'].projects[B] = {'q': 0}
                rig.told()
                rig.transfer.start_loop()
                loop = rig.transfer._task
                rig.transfer.start_loop()               # once
                assert rig.transfer._task is loop and not loop.done()
                rig.transfer.poke('h1')
                async with asyncio.timeout(HT.TICK / 2):
                    while rig.hosts['h2'].projects[B] != {'q': 1}:
                        await asyncio.sleep(0.01)
                await rig.transfer.stop_loop()
                await rig.transfer.stop_loop()
        run(go())

    def test_a_round_that_fails_does_not_end_the_loop(self, monkeypatch, caplog):
        async def go():
            monkeypatch.setattr(HT, 'TICK', 0.02)
            async with Rig('h1') as rig:
                rig.hosts['h1'].projects[A] = {'q': 1}
                rig.told()
                rounds, real = [], rig.transfer.tick

                async def tick():
                    rounds.append(1)
                    if len(rounds) == 1:
                        raise RuntimeError("a round that fails")
                    await real()
                rig.transfer.tick = tick
                with caplog.at_level('ERROR', logger='sreweb.portal.hints'):
                    rig.transfer.start_loop()
                    async with asyncio.timeout(2):
                        while rig.transfer.store.counts() != (1, 1):
                            await asyncio.sleep(0.01)
                assert any('hints tick failed' in r.getMessage() for r in caplog.records)
        run(go())

    def test_a_warning_once_per_host_and_reason(self, caplog):
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1}
                h2.projects[B] = {'q': 0}
                h2.give_answer = (500, '{"error": "no"}')
                with caplog.at_level('WARNING', logger='sreweb.portal.hints'):
                    await rig.round()
                    h1.report_answer = (503, '{}')
                    h1.projects[A]['q'] = 2             # asked at every round from now on, in vain
                    for rig.mono in (0.0, HT.RETRY_AFTER, 2 * HT.RETRY_AFTER):
                        await rig.rounds(2)
                assert h1.reports == 7 and rig.posts() == [('h2', B)] * 3
                warnings = [r.getMessage() for r in caplog.records if r.levelname == 'WARNING']
                assert warnings == [f'hints: {B} (h2): POST /v1/hints answered 500: {{"error": "no"}}',
                                    "hints: h1: GET /v1/hints answered 503"]
                # a host that answers again and then fails again is told again
                h1.report_answer = None
                await rig.round()
                h1.report_answer = (503, '{}')
                h1.projects[A]['q'] = 3
                with caplog.at_level('WARNING', logger='sreweb.portal.hints'):
                    await rig.rounds(2)
                assert [r.getMessage() for r in caplog.records if r.levelname == 'WARNING'][2:] == [
                    "hints: h1: GET /v1/hints answered 503"]
        run(go())


class TestAHostThatTellsTooMuch:
    """A pool host is a machine students work on: what its agent tells may be anything, and it
    fills neither the memory nor the directory of the portal, nor does it cost the other
    students what they took."""

    def test_the_largest_report_beside_the_other_hosts(self, caplog):
        async def go():
            async with Rig('bad', 'h1', 'h2') as rig:
                bad, h1, h2 = (rig.hosts[name] for name in ('bad', 'h1', 'h2'))
                levels = {f'{j:064x}': ident.HINT_MAX_LEVEL for j in range(64)}
                bad.projects = {a_project(i, 'alice' if i < 2 else f'user{i}'): dict(levels)
                                for i in range(HS.MAX_PROJECTS)}
                h1.projects[A] = {'q': 2}
                h2.projects[B] = {'q': 0}
                with caplog.at_level('WARNING', logger='sreweb.portal.hints'):
                    await rig.rounds(3)
                    store = rig.transfer.store
                    assert store.held('bad') == (HS.MAX_REPORT_LEVELS, HS.MAX_REPORT_LEVELS // HS.MAX_STUDENT_LEVELS)
                    assert h2.projects[B] == {'q': 2}               # what alice took still follows her
                    assert rig.transfer.cut == {'bad'} and rig.transfer.trimmed == {}
                    status = rig.transfer.status()
                    assert status[HS.STATUS_CUT] == ['bad'] and status[HS.STATUS_TRIMMED] == {}
                    assert poolctl.hints_line(status).endswith(
                        "; reports read in part (more than one report may hold): bad")
                    assert len([r for r in caplog.records if 'more than is read of one' in r.getMessage()]) == 1
                    # read again, the same: told once
                    reports = bad.reports
                    rig.transfer.poke('bad')
                    await rig.round()
                    assert bad.reports == reports + 1 and rig.transfer.cut == {'bad'}
                    assert len([r for r in caplog.records if 'more than is read of one' in r.getMessage()]) == 1
                    # a report that is whole again: the host is no longer named, and told again the next time
                    kept, bad.projects = bad.projects, {a_project(1, 'user1'): {'q': 1}}
                    await rig.round()
                    assert rig.transfer.cut == set() and rig.transfer.status()[HS.STATUS_CUT] == []
                    bad.projects = kept
                    await rig.round()
                    assert len([r for r in caplog.records if 'more than is read of one' in r.getMessage()]) == 2
                counts_are_right(store)
        run(go())

    def test_a_host_that_names_other_students_at_each_report(self, tmp_path, monkeypatch, caplog):
        monkeypatch.setattr(HS, 'TRIM_SLACK', 4)

        async def go():
            directory = tmp_path / 'hints'
            async with Rig('bad', 'h1', 'h2', directory=directory, max_levels=64, max_students=16) as rig:
                bad, h1, h2 = (rig.hosts[name] for name in ('bad', 'h1', 'h2'))
                store = rig.transfer.store
                h1.projects[A] = {'q': 2}
                await rig.round()
                del h1.projects[A]                          # alice closed her project: nothing of hers runs
                with caplog.at_level('WARNING', logger='sreweb.portal.hints'):
                    for n in range(30):
                        rig.now += 10.0
                        bad.projects = {a_project(i, f'u{n}x{i}'): {'q': 2, 'r': 1} for i in range(8)}
                        await rig.round()
                        levels, students = store.held('bad')
                        assert levels <= 64 and students <= 16, n
                        assert len(os.listdir(directory)) <= 17 and len(store._revisions) <= 17, n
                        assert len(rig.transfer._delivered) <= 8, n
                assert rig.transfer.trimmed == {'bad': 30 * 24 - store.held('bad')[0]}
                status = rig.transfer.status()
                assert status[HS.STATUS_TRIMMED] == rig.transfer.trimmed and status[HS.STATUS_CUT] == []
                assert f"their oldest levels forgotten: bad ({rig.transfer.trimmed['bad']})" in poolctl.hints_line(status)
                assert len([r for r in caplog.records if 'told more than is remembered' in r.getMessage()]) == 1
                counts_are_right(store)
                # what another host told of alice, long before all of it, is there: her copy is given it
                h2.projects[B] = {'q': 0}
                await rig.rounds()
                assert h2.projects[B] == {'q': 2}
            # ... and the next portal reads it
            again = HS.HintStore(str(directory), max_levels=64, max_students=16)
            assert sightings(again) == [('q', 1, 'h1', A), ('q', 1, 'h2', B), ('q', 2, 'h1', A), ('q', 2, 'h2', B)]
            assert again.held('bad') == store.held('bad') and len(os.listdir(directory)) <= 17
        run(go())

    def test_a_host_cannot_have_the_file_of_a_student_set_aside(self, tmp_path):
        """Two forged projects of a student with every level of every question: their file would
        pass the size a portal reads, and the next portal would remember nothing of them."""
        async def go():
            directory = tmp_path / 'hints'
            async with Rig('bad', 'h1', directory=directory) as rig:
                rig.hosts['h1'].projects[A] = {'q': 2}
                levels = {f'{j:064x}': ident.HINT_MAX_LEVEL for j in range(HS.MAX_QUESTIONS)}
                rig.hosts['bad'].projects = {a_project(1): dict(levels), a_project(2): dict(levels)}
                await rig.rounds(2)
                store = rig.transfer.store
                assert store.held('bad') == (HS.MAX_STUDENT_LEVELS, 1)
                assert store.unsaved == {} and rig.transfer.status()[HS.STATUS_ERROR] == ''
                assert (directory / 'alice.json').stat().st_size < HS.STATE_FILE_LIMIT
            again = HS.HintStore(str(directory))
            assert os.listdir(directory) == ['alice.json']                  # nothing set aside
            assert [found for found in sightings(again) if found[2] == 'h1'] == [('q', 1, 'h1', A), ('q', 2, 'h1', A)]
        run(go())

    def test_a_host_over_a_bound_when_the_portal_starts_waits_for_its_report(self, tmp_path, monkeypatch):
        """What its running projects hold must be known first: forgotten, it would be learnt
        anew, as taken at that moment."""
        directory = tmp_path / 'hints'
        before = HS.HintStore(str(directory))
        before.record(row(A, {'q': 3}), 100)                # the oldest, and it still runs
        before.record(row(B, {'q': 3}), 200)
        before.write()
        monkeypatch.setattr(HS, 'MAX_STUDENT_LEVELS', 4)    # the bound of today

        async def go():
            async with Rig('h1', directory=directory) as rig:
                store = rig.transfer.store
                rig.hosts['h1'].projects[A] = {'q': 3}
                rig.hosts['h1'].idle.add(A)                 # nobody uses it: it is not seen again, and stays the oldest
                await rig.transfer.tick()                   # its agent has not told its hints yet
                assert store.held('h1') == (6, 1) and rig.transfer.trimmed == {}
                await rig.round()
                assert store.held('h1') == (4, 1) and rig.transfer.trimmed == {'h1': 2}
                assert sightings(store) == [('q', 1, 'h1', A), ('q', 2, 'h1', A), ('q', 3, 'h1', A), ('q', 3, 'h1', B)]
                assert [h[ident.HINT_TAKEN] for h in store.given_to(row(C, {}))] == [100, 100, 100, 200]
        run(go())

    def test_what_is_learnt_again_after_it_was_forgotten_is_given_again(self):
        """What a project was given before says nothing of what is remembered since."""
        async def go():
            async with Rig('h1', 'h2') as rig:
                h1, h2 = rig.hosts['h1'], rig.hosts['h2']
                h1.projects[A] = {'q': 1}
                h2.projects[B] = {'q': 0}
                h2.since = 5000.0                           # too old for the lab of B: its sre takes nothing
                await rig.rounds()
                assert h2.projects[B] == {'q': 0} and len(h2.given) == 1
                assert await rig.transfer.forget() == 1
                rig.now = 6000.0
                await rig.rounds()
                assert h2.projects[B] == {'q': 1}           # taken anew at 6000: it counts now
        run(go())

    def test_a_host_that_left_the_pool_is_no_longer_named(self, monkeypatch):
        monkeypatch.setattr(HS, 'MAX_STUDENT_LEVELS', 2)

        async def go():
            async with Rig('bad', 'h1') as rig:
                rig.hosts['bad'].projects = {a_project(1): {'q': 3}}
                await rig.round()
                rig.hosts['bad'].projects = {a_project(2): {'q': 3}}
                await rig.round()
                assert rig.transfer.trimmed == {'bad': 2} and rig.transfer.cut == {'bad'}
                del rig.pool.hosts['bad'], rig.pool.status['bad']
                await rig.round()
                assert rig.transfer.trimmed == {} and rig.transfer.cut == set()
        run(go())


class TestTheFilesAreWrittenBesideTheLoop:
    """In a thread, one write at a time: the loop of the portal does not wait for the disk."""

    def test_a_round_does_not_hold_the_loop_while_its_files_are_written(self, tmp_path):
        async def go():
            directory = tmp_path / 'hints'
            async with Rig('h1', directory=directory) as rig:
                store = rig.transfer.store
                started, release, threads = hold_the_first_write(store)
                rig.hosts['h1'].projects[A] = {'q': 1}
                rig.told()
                going = asyncio.ensure_future(rig.transfer.tick())
                try:
                    assert await asyncio.to_thread(started.wait, 30)
                    # the write waits in its thread and the loop goes on: it answers, it learns a level more
                    assert not going.done() and not (directory / 'alice.json').exists()
                    assert rig.transfer.status()[HS.STATUS_LEVELS] == 1 and store.dirty == set()
                    store.record(row(A, {'q': 2}), 1001.0)
                finally:
                    release.set()
                await going
                assert threads[0] != threading.get_ident()
                # what the write had taken; the level of meanwhile is still to write
                assert list(json.loads((directory / 'alice.json').read_text())['labs'][LAB]['q']) == ['1']
                assert store.dirty == {'alice'}
                await rig.round()
                assert list(json.loads((directory / 'alice.json').read_text())['labs'][LAB]['q']) == ['1', '2']
        run(go())

    def test_what_is_forgotten_while_a_write_goes_on_is_not_written_back(self, tmp_path):
        async def go():
            directory = tmp_path / 'hints'
            async with Rig('h1', directory=directory) as rig:
                rig.hosts['h1'].projects.update({A: {'q': 1}, BOB: {'q': 1}})
                await rig.round()
                started, release, threads = hold_the_first_write(rig.transfer.store)
                rig.hosts['h1'].projects[A]['q'] = 2
                rig.told()
                going = asyncio.ensure_future(rig.transfer.tick())
                try:
                    assert await asyncio.to_thread(started.wait, 30)       # the file of alice is being written
                    forgetting = asyncio.ensure_future(rig.transfer.forget(logins=['alice']))
                    await asyncio.sleep(0.1)
                    assert not forgetting.done() and len(threads) == 1      # one write at a time
                finally:
                    release.set()
                assert await forgetting == 2
                await going
                assert os.listdir(directory) == ['bob.json'] and len(threads) == 2
        run(go())

    def test_a_write_goes_to_its_end_when_its_round_is_cancelled(self, tmp_path):
        """No other write starts while its thread still runs, and what it wrote is noted."""
        async def go():
            directory = tmp_path / 'hints'
            async with Rig('h1', directory=directory) as rig:
                store = rig.transfer.store
                started, release, threads = hold_the_first_write(store)
                rig.hosts['h1'].projects.update({A: {'q': 1}, BOB: {'q': 1}})
                rig.told()
                going = asyncio.ensure_future(rig.transfer.tick())
                try:
                    assert await asyncio.to_thread(started.wait, 30)
                    going.cancel()
                    with pytest.raises(asyncio.CancelledError):
                        await going
                    forgetting = asyncio.ensure_future(rig.transfer.forget(logins=['alice']))
                    await asyncio.sleep(0.1)
                    assert not forgetting.done() and len(threads) == 1
                finally:
                    release.set()
                assert await forgetting == 1
                assert os.listdir(directory) == ['bob.json'] and store.dirty == set() and store.state_error == ''
        run(go())

    def test_a_portal_that_stops_lets_the_write_going_on_end(self, tmp_path):
        async def go():
            directory = tmp_path / 'hints'
            async with Rig('h1', directory=directory) as rig:
                started, release, threads = hold_the_first_write(rig.transfer.store)
                rig.hosts['h1'].projects[A] = {'q': 1}
                rig.told()
                rig.transfer.start_loop()
                rig.transfer.poke('h1')
                try:
                    assert await asyncio.to_thread(started.wait, 30)
                    stopping = asyncio.ensure_future(rig.transfer.stop_loop())
                    await asyncio.sleep(0.1)
                    assert not stopping.done() and not (directory / 'alice.json').exists()
                finally:
                    release.set()
                await stopping
                assert rig.transfer.store.dirty == set()
                assert list(json.loads((directory / 'alice.json').read_text())['labs'][LAB]['q']) == ['1']
        run(go())

    def test_a_write_that_fails_in_a_way_nobody_expected_is_tried_again(self, tmp_path, caplog):
        async def go():
            directory = tmp_path / 'hints'
            async with Rig('h1', directory=directory) as rig:
                store = rig.transfer.store
                write_files = store.write_files

                def broken(states):
                    raise RuntimeError('no such thing')
                store.write_files = broken
                rig.hosts['h1'].projects[A] = {'q': 1}
                with caplog.at_level('ERROR', logger='sreweb.portal.hints'):
                    await rig.rounds(2)
                assert store.dirty == {'alice'} and store.state_error == 'RuntimeError: no such thing'
                assert rig.transfer.status()[HS.STATUS_ERROR] == store.state_error
                assert len([r for r in caplog.records if 'cannot be saved' in r.getMessage()]) == 1
                store.write_files = write_files
                await rig.round()
                assert store.dirty == set() and store.state_error == '' and os.listdir(directory) == ['alice.json']
        run(go())


# -- the status of a host --------------------------------------------------------------------------

class TestTheSerialOfAStatus:
    @pytest.mark.parametrize('value', ['0', 'abc123', 'A' * PL.MAX_HINTS_SERIAL, '5d41402abc4b2a76'])
    def test_a_short_word_is_kept(self, value):
        assert PL.hints_serial_field(value) == value

    @pytest.mark.parametrize('value', [None, '', 7, True, ['a'], {'a': 1}, 'a' * (PL.MAX_HINTS_SERIAL + 1), 'two words',
                                       'a\nb', 'a-b', '../x', 'é', '१२३', b'abc'])
    def test_anything_else_is_an_agent_that_tells_none(self, value):
        assert PL.hints_serial_field(value) is None

    def test_the_serial_of_a_status_is_read_that_way(self):
        told = {'hostname': 'a01', 'projects': 0, ident.STATUS_HINTS_SERIAL: 'abc123'}
        assert PL.status_from_json(told).hints_serial == 'abc123'
        for value in (7, ['a'], 'two words', 'a' * (PL.MAX_HINTS_SERIAL + 1)):
            assert PL.status_from_json({**told, ident.STATUS_HINTS_SERIAL: value}).hints_serial is None, value
        assert PL.status_from_json({'hostname': 'a01', 'projects': 0}).hints_serial is None

    def test_the_status_of_a_real_agent_and_what_the_pool_lists(self, tmp_path):
        async def go():
            async with harness(tmp_path, second=False) as h:
                await h.portal.pool.refresh()
                serial = h.portal.pool.status['a01'].hints_serial
                assert serial and PL.hints_serial_field(serial) == serial
                # the word is the agent's and the portal's business: not in the rows of the Pool page
                rows = await (await h.client.get('/api/pool', headers={'Authorization': f'Bearer {ADMIN}'})).json()
                assert [r['name'] for r in rows] == ['a01'] and 'hints_serial' not in rows[0]
                assert serial not in json.dumps(rows)
                await start(h, ALICE)

                async def moved():
                    return h.portal.pool.status['a01'].hints_serial != serial
                await until(moved)
        run(go())

    def test_the_example_configuration_has_the_section(self):
        text = (Path(__file__).resolve().parent.parent / 'scripts' / 'etc' / 'web.toml').read_text()
        section = tomllib.loads(text)['hints']
        assert section == {'transfer': True}
        assert '# keep = "0"' in text
        # the bounds of one host, as they are by default
        assert f'# max_levels_per_host = {HS.MAX_HOST_LEVELS}\n' in text
        assert f'# max_students_per_host = {HS.MAX_HOST_STUDENTS}\n' in text


# -- [hints] of web.toml ---------------------------------------------------------------------------

class TestConfiguration:
    BASE = {'secret': 's' * 32, 'hosts': []}

    def test_on_and_for_ever_by_default(self):
        cfg = web_config_from_dict(dict(self.BASE))
        assert cfg.hints.transfer is True and cfg.hints.keep == 0.0

    def test_what_a_site_sets(self):
        cfg = web_config_from_dict({**self.BASE, 'hints': {'transfer': False, 'keep': '30d'}})
        assert cfg.hints.transfer is False and cfg.hints.keep == 30 * 86400.0
        assert web_config_from_dict({**self.BASE, 'hints': {'keep': 3600}}).hints.keep == 3600.0

    @pytest.mark.parametrize('section, word', [
        ({'transfer': 'yes'}, 'hints.transfer must be true or false'), ({'transfer': 1}, 'hints.transfer'),
        ({'keep': -1}, 'hints.keep'), ({'keep': 'soon'}, 'hints.keep'), ({'keep': True}, 'hints.keep'),
        ({'period': '4h'}, 'period'), ('on', 'hints'),
    ])
    def test_what_is_refused(self, section, word):
        with pytest.raises(ConfigError) as e:
            web_config_from_dict({**self.BASE, 'hints': section})
        assert word in str(e.value)

    def test_the_bounds_of_one_host(self):
        hints = web_config_from_dict(dict(self.BASE)).hints
        assert (hints.max_levels_per_host, hints.max_students_per_host) == (HS.MAX_HOST_LEVELS, HS.MAX_HOST_STUDENTS)
        assert (HINTS_HOST_LEVELS_DEFAULT, HINTS_HOST_STUDENTS_DEFAULT) == (HS.MAX_HOST_LEVELS, HS.MAX_HOST_STUDENTS)
        # the least they may be is what the portal reads of one report: the projects of a host always fit
        assert (HINTS_HOST_LEVELS_MIN, HINTS_HOST_STUDENTS_MIN) == (HS.MAX_REPORT_LEVELS, HS.MAX_PROJECTS)
        assert HS.MAX_STUDENT_LEVELS <= HS.MAX_REPORT_LEVELS <= HS.MAX_HOST_LEVELS
        assert HS.MAX_PROJECTS <= HS.MAX_HOST_STUDENTS
        hints = web_config_from_dict({**self.BASE, 'hints': {'max_levels_per_host': HS.MAX_REPORT_LEVELS,
                                                             'max_students_per_host': 100000}}).hints
        assert (hints.max_levels_per_host, hints.max_students_per_host) == (HS.MAX_REPORT_LEVELS, 100000)
        assert web_config_from_dict({**self.BASE, 'hints': {'max_students_per_host': HS.MAX_PROJECTS}}
                                    ).hints.max_students_per_host == HS.MAX_PROJECTS

    @pytest.mark.parametrize('name, least', [('max_levels_per_host', HS.MAX_REPORT_LEVELS),
                                             ('max_students_per_host', HS.MAX_PROJECTS)])
    @pytest.mark.parametrize('value', ['least - 1', 0, -1, True, 1e6, '100000', None, [100000]])
    def test_a_bound_that_is_refused(self, name, least, value):
        with pytest.raises(ConfigError) as e:
            web_config_from_dict({**self.BASE, 'hints': {name: least - 1 if value == 'least - 1' else value}})
        assert str(e.value).endswith(f"hints.{name} must be an integer, {least} or more (what one report of a host "
                                     f"may hold)")


# -- the real portal in front of real agents -------------------------------------------------------

HINTS = {'MOCK_HINTS': '1'}                                 # a stub lab with hints, which are free
COSTLY = {**HINTS, 'MOCK_HINT_PENALTIES': '1'}              # the same, its hints cost points
ALICE = P.who('alice', 'Alice A', group='INFO1')
BOB_ = P.who('bob', 'Bob B', group='INFO1')
PROF = P.who('prof', 'Pr. Of', groups=P.TEACHERS)
SECRET = mock_sre.HINT_SECRET


def harness(tmp_path, second=True, web=None, free=(), **mock_env):
    """The portal in proxy mode in front of a01 and, with *second*, a02: two real agents, each
    on a fake sre of its own whose stub lab has hints that cost points.  *free*: the hosts
    (``'a01'``, ``'a02'``) whose stub lab has free hints instead."""
    web_over = {**P.PROXY_OVER, 'limits': {'start_interval': 0, 'eval_interval': 0},
                'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False},
                'admin': {'state_file': str(tmp_path / 'pool.json'), 'token': ADMIN}, **(web or {})}
    def env(host) -> dict:
        return {**(HINTS if host in free else COSTLY), **mock_env}
    return P.Harness(tmp_path, auth_mode='proxy', web_over=web_over, host_over={'max_projects': 9},
                     mock_env=env('a01'), second=env('a02') if second else None)


async def start(h, user, lab='sre/dhcp.py') -> tuple:
    """A project started by *user* through the portal: ``(host, running lab name)``."""
    resp = await h.client.post('/api/projects', json={'lab': lab}, headers={**user, **P.CSRF})
    assert resp.status == 200, await resp.text()
    result = [json.loads(line) for line in (await resp.text()).splitlines()][-1]
    assert result['status'] == 'created', result
    return result['host'], result['running_lab_name']


async def another_second(rln):
    """Wait until the clock has left the second the project *rln* was started in (its name
    holds that second): a project started later has another name, on any host."""
    while time.strftime('%Y%m%d%H%M%S') <= rln.split('@@@')[0]:
        await asyncio.sleep(0.05)


def base_of(project: tuple) -> str:
    return f'/api/projects/{project[0]}/{project[1]}'


async def call(h, method, path, user, **kwargs) -> tuple:
    resp = await h.client.request(method, path, headers={**user, **P.CSRF}, **kwargs)
    if resp.content_type == 'application/json':
        return resp.status, await resp.json()
    return resp.status, await resp.read()


async def nothing_runs(h):
    """Wait until the portal has read, from every host, a report without any project."""
    async def none():
        reports = h.portal.hints._reports
        return len(reports) == len(h.portal.pool.hosts) and not any(reports.values())
    await until(none)


async def take(h, project, user, level=1, question=TEXT_HASH) -> tuple:
    return await call(h, 'POST', base_of(project) + '/hints', user, json={'question': question, 'level': level})


async def view(h, project, user) -> dict:
    status, answer = await call(h, 'GET', base_of(project), user)
    assert status == 200, answer
    return answer


def question_of(answer: dict, question=TEXT_HASH) -> dict:
    return next(q for q in answer['project']['questions'] if q['question_hash'] == question)


def taken_in(answer: dict, question=TEXT_HASH) -> tuple:
    """``(levels taken, of which in another project)`` of a question in a project view."""
    q = question_of(answer, question)
    return q.get(params.info_hints_used_keyword, 0), q.get(params.info_hints_transferred_keyword, 0)


async def until(condition, timeout=8.0):
    async with asyncio.timeout(timeout):
        while True:
            found = await condition()
            if found:
                return found
            await asyncio.sleep(0.03)


async def has(h, project, user, count, question=TEXT_HASH) -> dict:
    """Wait until the project holds *count* levels of the question; its view then."""
    async def look():
        answer = await view(h, project, user)
        return answer if taken_in(answer, question)[0] == count else None
    return await until(look)


def pub_of(h, host: str) -> Path:
    return h.pub if host == 'a01' else h.second_dir / 'pub'


def log_of(h, project: tuple) -> list:
    return hints_log.read_log(str(pub_of(h, project[0]) / 'projects' / project[1] / '.private' / params.hints_log_name))


def by_hand(h, host, *args, login='alice', hints=COSTLY) -> subprocess.CompletedProcess:
    """The fake sre of *host* run outside its agent, as the Qt GUI of the host runs sre for *login*
    (*hints*: the stub lab of that call, as the agent of the host has it)."""
    env = {'PATH': '/usr/bin:/bin', 'SRE_PUB_DIR': str(pub_of(h, host)), 'LOGNAME': 'root', 'SUDO_USER': login,
           'USER_USERNAME': login, **hints}
    done = subprocess.run([sys.executable, '-W', 'ignore', str(MOCK), '--user', *args], capture_output=True, env=env,
                          timeout=60)
    assert done.returncode == 0, done.stderr.decode()
    return done


def transfers(h, host: str) -> list:
    """The projects the fake sre of *host* was asked to give hints to."""
    log = (h.tmp if host == 'a01' else h.second_dir) / 'sre.log'
    calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    return [entry['argv'][-1] for entry in calls if 'transfer-hints' in entry['argv']]


async def idle_for_the_portal(h, project: tuple) -> float:
    """Wait until the portal has read, from the host of *project*, that nobody uses it; the time
    then (its hints were last seen before it)."""
    async def told():
        return any(row.rln == project[1] and row.idle for row in h.portal.hints._reports.get(project[0], ()))
    await until(told)
    return time.time()


async def given_nothing(h, project: tuple, user):
    """Wait until the sre of the host of *project* was asked to give it hints, and check that it
    kept none."""
    async def asked():
        return project[1] in transfers(h, project[0])
    await until(asked)
    await h.portal.hints.settled()
    assert log_of(h, project) == [] and taken_in(await view(h, project, user)) == (0, 0)


@pytest.fixture
def quick_rounds(monkeypatch):
    """A round of the portal every 50 ms: what no page tells it is seen at the next status."""
    monkeypatch.setattr(HT, 'TICK', 0.05)


@pytest.fixture
def slow_rounds(monkeypatch):
    """A round of the portal every minute: within a test, only what a page tells it starts one."""
    monkeypatch.setattr(HT, 'TICK', 60.0)


class TestThroughThePortal:
    def test_a_hint_taken_in_a_copy_is_taken_in_the_one_on_another_host(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                first, second = await start(h, ALICE), await start(h, ALICE)
                assert (first[0], second[0]) == ('a01', 'a02')
                ws = await h.client.ws_connect(base_of(second) + '/events', headers=ALICE)
                before = await view(h, second, ALICE)
                assert taken_in(before) == (0, 0) and mock_sre.HINT_FIRST not in json.dumps(before)
                status, answer = await take(h, first, ALICE)
                assert status == 200 and answer['revealed'] is True
                # the open page of the other copy is told: the level is taken there, with its text
                async with asyncio.timeout(8):
                    while True:
                        event = await receive_event(ws, 'info', timeout=8)
                        if taken_in(event) == (1, 1):
                            break
                assert mock_sre.HINT_FIRST in question_of(event)['description_html']
                assert SECRET not in json.dumps(event)                  # the level nobody took is sent to nobody
                after = await has(h, second, ALICE, 1)
                assert taken_in(after) == (1, 1) and SECRET not in json.dumps(after)
                assert taken_in(await view(h, first, ALICE)) == (1, 0)  # taken there, not given
                entry, = log_of(h, second)
                assert (entry[hints_log.QUESTION], entry[hints_log.LEVEL], entry[hints_log.FROM]) == (
                    TEXT_HASH, 1, first[1])
                assert transfers(h, 'a02') == [second[1]] and transfers(h, 'a01') == []
                # the next level follows, and the copy takes one of its own, which goes back
                await take(h, first, ALICE, level=2)
                assert taken_in(await has(h, second, ALICE, 2)) == (2, 2)
                status, _ = await take(h, second, ALICE, question=FORM_HASH)
                assert status == 200
                assert taken_in(await has(h, first, ALICE, 1, FORM_HASH), FORM_HASH) == (1, 1)
                assert taken_in(await view(h, second, ALICE), FORM_HASH) == (1, 0)
                await ws.close()
        run(go())

    def test_two_copies_on_one_host(self, tmp_path):
        async def go():
            async with harness(tmp_path, second=False) as h:
                first, second = await start(h, ALICE), await start(h, ALICE)
                assert first[0] == second[0] == 'a01' and first[1] != second[1]
                await take(h, second, ALICE)
                assert taken_in(await has(h, first, ALICE, 1)) == (1, 1)
                assert transfers(h, 'a01') == [first[1]]
        run(go())

    def test_a_copy_its_owner_left_gives_nothing_until_they_come_back(self, tmp_path, quick_rounds):
        """The hints of a copy nobody uses are seen no more: a copy started later than the period
        of the lab after the student left the first one starts without them.  The student goes
        back to the first copy: its hints are before them again, and the second one takes them."""
        async def go():
            async with harness(tmp_path, MOCK_HINT_TRANSFER_PERIOD=f'{PERIOD}s') as h:
                first = await start(h, ALICE)
                assert first[0] == 'a01' and (await take(h, first, ALICE))[0] == 200
                project = h.agent.registry.get(first[1])
                assert project.managed
                project.last_action_at = time.time() - 400              # the student left it some minutes ago
                left = await idle_for_the_portal(h, first)
                await asyncio.sleep(max(0.0, left + PERIOD + 1.1 - time.time()))
                second = await start(h, ALICE)
                assert second[0] == 'a02'
                await given_nothing(h, second, ALICE)
                # still idle a moment later: the second copy is asked nothing more
                await asyncio.sleep(0.5)
                assert transfers(h, 'a02') == [second[1]]
                # back in the first copy: an answer
                status, answer = await call(h, 'PUT', base_of(first) + '/answers', ALICE,
                                            json={'answers': {TEXT_HASH: 'gw'}})
                assert status == 200, answer
                after = await has(h, second, ALICE, 1)
                assert taken_in(after) == (1, 1)
                assert [entry[hints_log.FROM] for entry in log_of(h, second)] == [first[1]]
                assert transfers(h, 'a02') == [second[1]] * 2 and transfers(h, 'a01') == []
        run(go())

    def test_a_copy_left_running_gives_nothing_by_the_time_of_its_close(self, tmp_path, quick_rounds):
        """What a site saw: a copy its owner had left, closed long after, and the lab started
        again right after that close.  The period of the lab runs from the last time the student
        used the copy, not from its close."""
        async def go():
            async with harness(tmp_path, second=False, MOCK_HINT_TRANSFER_PERIOD=f'{PERIOD}s') as h:
                first = await start(h, ALICE)
                assert (await take(h, first, ALICE))[0] == 200
                h.agent.registry.get(first[1]).last_action_at = time.time() - 400
                left = await idle_for_the_portal(h, first)
                await asyncio.sleep(max(0.0, left + PERIOD + 1.1 - time.time()))
                status, _ = await call(h, 'DELETE', base_of(first), ALICE)
                assert status == 200
                second = await start(h, ALICE)
                assert second[1] != first[1]
                await given_nothing(h, second, ALICE)
        run(go())

    def test_a_copy_in_use_closed_and_started_again_at_once_has_its_hints(self, tmp_path, quick_rounds):
        """The same with a student who was there until the close: the hints follow.  (A longer
        period than in the tests above: here the new copy must start within it, on a busy host too.)"""
        async def go():
            period = 3 * PERIOD
            async with harness(tmp_path, second=False, MOCK_HINT_TRANSFER_PERIOD=f'{period}s') as h:
                first = await start(h, ALICE)
                assert (await take(h, first, ALICE))[0] == 200
                await asyncio.sleep(period + 0.6)                       # longer than the period after the hint
                status, _ = await call(h, 'DELETE', base_of(first), ALICE)
                assert status == 200
                await another_second(first[1])
                second = await start(h, ALICE)
                assert taken_in(await has(h, second, ALICE, 1)) == (1, 1)
        run(go())

    def test_a_copy_started_after_the_hints_were_taken_and_the_project_closed(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                first = await start(h, ALICE)
                await take(h, first, ALICE)
                await take(h, first, ALICE, level=2)

                async def remembered():
                    return h.portal.hints.store.counts() == (1, 2)
                await until(remembered)
                status, _ = await call(h, 'DELETE', base_of(first), ALICE)
                assert status == 200
                # (the fake sre starts a project in a fifth of a second: started in the second of the
                # one just closed, on its host, the copy would have its name and be that project)
                await another_second(first[1])
                second = await start(h, ALICE)
                assert second[1] != first[1]
                after = await has(h, second, ALICE, 2)
                assert taken_in(after) == (2, 2) and SECRET in question_of(after)['description_html']
                assert [entry[hints_log.FROM] for entry in log_of(h, second)] == [first[1]] * 2
        run(go())

    def test_a_page_tells_the_portal_at_once(self, tmp_path, slow_rounds):
        """A hint taken on a page and a project started from one are passed on now, not at the
        next round of the portal (a minute away here)."""
        async def go():
            async with harness(tmp_path) as h:
                first, second = await start(h, ALICE), await start(h, ALICE)
                await take(h, first, ALICE)
                assert taken_in(await has(h, second, ALICE, 1)) == (1, 1)
                await another_second(second[1])
                third = await start(h, ALICE)
                assert taken_in(await has(h, third, ALICE, 1)) == (1, 1)
        run(go())

    def test_a_start_that_made_no_project_tells_the_portal_nothing(self, tmp_path):
        async def go():
            async with harness(tmp_path, second=False, MOCK_FAIL='start') as h:
                told = []
                h.portal.hints.poke = told.append
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**ALICE, **P.CSRF})
                result = [json.loads(line) for line in (await resp.text()).splitlines()][-1]
                assert result['status'] == 'error', result
                assert told == []
        run(go())

    def test_a_hint_taken_in_the_qt_gui_of_a_host(self, tmp_path, quick_rounds):
        """No page tells the portal: the status of the host does, at its next poll."""
        async def go():
            async with harness(tmp_path) as h:
                first, second = await start(h, ALICE), await start(h, ALICE)
                by_hand(h, first[0], 'hint', '--', first[1], TEXT_HASH, '1')
                assert taken_in(await has(h, second, ALICE, 1)) == (1, 1)
        run(go())

    def test_a_project_of_the_qt_gui_and_a_copy_on_the_web_site(self, tmp_path, quick_rounds):
        async def go():
            async with harness(tmp_path) as h:
                started = by_hand(h, 'a01', 'start', 'sre/dhcp.py').stderr.decode().splitlines()
                local = ('a01', next(event['running_lab_name'] for event in map(json.loads, started)
                                     if event.get('phase') == 'project'))
                by_hand(h, 'a01', 'hint', '--', local[1], TEXT_HASH, '1')
                copy = await start(h, ALICE)
                assert taken_in(await has(h, copy, ALICE, 1)) == (1, 1)
                # ... and the other way: what she takes on the site is taken in the project of the GUI
                await take(h, copy, ALICE, question=FORM_HASH)

                async def given():
                    return [entry for entry in log_of(h, local) if entry[hints_log.QUESTION] == FORM_HASH]
                entry, = await until(given)
                assert entry[hints_log.FROM] == copy[1]
        run(go())

    def test_another_student_and_a_student_alone_get_nothing(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                first, second = await start(h, ALICE), await start(h, ALICE)
                bobs = await start(h, BOB_)
                await take(h, first, ALICE)
                await has(h, second, ALICE, 1)
                await h.portal.hints.settled()
                assert taken_in(await view(h, bobs, BOB_)) == (0, 0) and log_of(h, bobs) == []
                assert bobs[1] not in transfers(h, 'a01') + transfers(h, 'a02')
                assert mock_sre.HINT_FIRST not in json.dumps(await view(h, bobs, BOB_))
        run(go())

    def test_turned_off_nothing_is_passed_on(self, tmp_path, quick_rounds):
        async def go():
            async with harness(tmp_path, web={'hints': {'transfer': False}}) as h:
                first, second = await start(h, ALICE), await start(h, ALICE)
                before = h.portal.pool.status[first[0]].hints_serial
                assert before is not None
                await take(h, first, ALICE)

                async def told():           # the portal has what a round would go by: the status of after the hint
                    return h.portal.pool.status[first[0]].hints_serial != before
                await until(told)
                for _ in range(3):
                    await h.portal.hints.tick()
                    await h.portal.hints.settled()
                assert taken_in(await view(h, second, ALICE)) == (0, 0)
                assert transfers(h, 'a01') == transfers(h, 'a02') == []
                assert h.portal.hints.store.counts() == (0, 0)
            assert not (tmp_path / 'hints').exists()
        run(go())

    def test_turned_off_the_files_of_before_are_neither_read_nor_changed(self, tmp_path):
        before = HS.HintStore(str(tmp_path / 'hints'))          # a portal that passed the hints on
        assert before.record(row(A, {'q': 2}), 1000.0) == 2
        before.write()
        kept = (tmp_path / 'hints' / 'alice.json').read_bytes()

        async def go():
            async with harness(tmp_path, second=False, web={'hints': {'transfer': False}}) as h:
                status = h.portal.hints.status()
                assert (status[HS.STATUS_STUDENTS], status[HS.STATUS_LEVELS], status[HS.STATUS_DIRECTORY]) == (0, 0, '')
                resp = await h.client.delete(HS.HINTS_PATH, json={'all': True},
                                             headers={'Authorization': f'Bearer {ADMIN}'})
                assert resp.status == 200 and (await resp.json())['forgotten'] == 0, await resp.text()
        run(go())
        assert (tmp_path / 'hints' / 'alice.json').read_bytes() == kept
        assert sorted(os.listdir(tmp_path / 'hints')) == ['alice.json']

    def test_the_rounds_end_with_the_portal(self, tmp_path):
        async def go():
            async with harness(tmp_path, second=False) as h:
                rounds = h.portal.hints._task
                assert rounds is not None and not rounds.done()
            assert rounds.done() and h.portal.hints._task is None
        run(go())

    def test_what_the_portal_remembers_is_in_its_files(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                first = await start(h, ALICE)
                await take(h, first, ALICE)

                async def written():
                    return (tmp_path / 'hints' / 'alice.json').exists()
                await until(written)
                return first
        first = run(go())
        store = HS.HintStore(str(tmp_path / 'hints'))           # the next portal
        assert store.counts() == (1, 1)
        given, = store.given_to(row('20270101000000@@@sre@dhcp.py@@@alice', {}))
        assert (given[ident.HINT_QUESTION], given[ident.HINT_LEVEL], given[ident.HINT_FROM]) == (TEXT_HASH, 1, first[1])
        assert given[ident.HINT_SEEN] >= given[ident.HINT_TAKEN] > 0
        assert sorted(os.listdir(tmp_path / 'hints')) == ['alice.json']

    def test_without_a_state_file_nothing_is_written(self, tmp_path, monkeypatch):
        async def go():
            monkeypatch.chdir(tmp_path)
            async with harness(tmp_path, web={'admin': {'token': ADMIN}}) as h:
                first, second = await start(h, ALICE), await start(h, ALICE)
                await take(h, first, ALICE)
                await has(h, second, ALICE, 1)
                assert h.portal.hints.store.directory == ''
            assert not (tmp_path / 'hints').exists()
        run(go())


    def test_a_host_that_tells_too_much_beside_the_others(self, tmp_path):
        """The real portal and its real reader of what a host answers."""
        async def go():
            async with harness(tmp_path) as h:
                first = await start(h, ALICE)
                await take(h, first, ALICE)

                async def remembered():
                    return h.portal.hints.store.counts() == (1, 1)
                await until(remembered)
                # the agent of a02 now tells whatever beside its projects: 512 projects with every level of 64
                # questions, two of them alice's
                levels = {f'{j:064x}': ident.HINT_MAX_LEVEL for j in range(64)}
                forged = [reported(a_project(i, 'alice' if i < 2 else f'user{i}'), levels)
                          for i in range(HS.MAX_PROJECTS)]
                real = h.second_agent._hints_report
                h.second_agent._hints_report = lambda: real() + forged

                async def cut():
                    return 'a02' in h.portal.hints.cut
                await until(cut)
                store = h.portal.hints.store
                assert store.held('a02')[0] <= HS.MAX_REPORT_LEVELS
                assert store.held('a02')[1] <= HS.MAX_REPORT_LEVELS // HS.MAX_STUDENT_LEVELS
                resp = await h.client.get('/api/pool/status', headers={'Authorization': f'Bearer {ADMIN}'})
                status = (await resp.json())[HS.STATUS_KEY]
                assert status[HS.STATUS_CUT] == ['a02'] and status[HS.STATUS_TRIMMED] == {}
                assert status[HS.STATUS_ERROR] == ''
                # what alice took still follows her
                second = await start(h, ALICE)
                await has(h, second, ALICE, 1)
                return first
        first = run(go())
        again = HS.HintStore(str(tmp_path / 'hints'))           # the next portal: nothing was set aside
        assert all(name.endswith('.json') for name in os.listdir(tmp_path / 'hints'))
        assert (TEXT_HASH, 1, first[0], first[1]) in sightings(again)

    def test_the_bounds_of_a_site(self, tmp_path):
        async def go():
            web = {'hints': {'max_levels_per_host': 40000, 'max_students_per_host': 600}}
            async with harness(tmp_path, second=False, web=web) as h:
                store = h.portal.hints.store
                assert (store.max_levels, store.max_students) == (40000, 600)
            async with harness(tmp_path / 'other', second=False) as h:
                store = h.portal.hints.store
                assert (store.max_levels, store.max_students) == (HS.MAX_HOST_LEVELS, HS.MAX_HOST_STUDENTS)
        (tmp_path / 'other').mkdir()
        run(go())

class TestCopiesWhoseHintsAreFree:
    """A project takes the hints of the other copies only where a hint costs points: the portal
    gives it the list all the same, and the ``sre`` of its host keeps none."""

    def test_a_hint_taken_in_a_copy_is_not_shown_in_the_other(self, tmp_path):
        async def go():
            async with harness(tmp_path, free=('a01', 'a02')) as h:
                first, second = await start(h, ALICE), await start(h, ALICE)
                assert (first[0], second[0]) == ('a01', 'a02')
                for level in (1, 2):
                    status, answer = await take(h, first, ALICE, level=level)
                    assert status == 200 and answer['revealed'] is True

                async def asked():
                    return second[1] in transfers(h, 'a02')
                await until(asked)                      # the portal gave the copy what the student took
                await h.portal.hints.settled()
                after = await view(h, second, ALICE)
                assert taken_in(after) == (0, 0) and log_of(h, second) == []
                assert mock_sre.HINT_FIRST not in json.dumps(after) and SECRET not in json.dumps(after)
                # like a new project: its student takes the first level there
                status, answer = await take(h, second, ALICE, level=2)
                assert status == 409
                status, answer = await take(h, second, ALICE)
                assert status == 200 and answer['revealed'] is True
                assert taken_in(await view(h, second, ALICE)) == (1, 0)
                await h.portal.hints.settled()
                # ... and nothing of it goes to the first one either
                assert [hints_log.FROM in entry for entry in log_of(h, first)] == [False, False]
                assert taken_in(await view(h, first, ALICE)) == (2, 0)
        run(go())

    def test_two_copies_on_one_host(self, tmp_path):
        async def go():
            async with harness(tmp_path, second=False, free=('a01',)) as h:
                first, second = await start(h, ALICE), await start(h, ALICE)
                await take(h, second, ALICE)

                async def asked():
                    return first[1] in transfers(h, 'a01')
                await until(asked)
                await h.portal.hints.settled()
                assert taken_in(await view(h, first, ALICE)) == (0, 0) and log_of(h, first) == []
        run(go())

    def test_a_copy_started_after_the_hints_were_taken_starts_like_a_new_project(self, tmp_path):
        async def go():
            async with harness(tmp_path, free=('a01', 'a02')) as h:
                first = await start(h, ALICE)
                await take(h, first, ALICE)

                async def remembered():
                    return h.portal.hints.store.counts() == (1, 1)
                await until(remembered)                 # the portal remembers the hints of a free copy too
                later = await start(h, ALICE)

                async def asked():
                    return later[1] in transfers(h, later[0])
                await until(asked)
                await h.portal.hints.settled()
                shown = await view(h, later, ALICE)
                assert taken_in(shown) == (0, 0) and mock_sre.HINT_FIRST not in json.dumps(shown)
        run(go())

    def test_a_hint_taken_where_it_is_free_follows_where_it_costs(self, tmp_path):
        """The same lab file free on one host and costly on the other (two directory names of
        the real site): reading a hint for nothing in one copy does not spare its cost in the
        other, and what is taken where it costs is not shown where it is free."""
        async def go():
            async with harness(tmp_path, free=('a01',)) as h:
                free, costly = await start(h, ALICE), await start(h, ALICE)
                assert (free[0], costly[0]) == ('a01', 'a02')
                await take(h, free, ALICE)
                assert taken_in(await has(h, costly, ALICE, 1)) == (1, 1)
                entry, = log_of(h, costly)
                assert entry[hints_log.FROM] == free[1]
                # the other way: nothing
                await take(h, costly, ALICE, question=FORM_HASH)

                async def asked():
                    return free[1] in transfers(h, 'a01')
                await until(asked)
                await h.portal.hints.settled()
                assert taken_in(await view(h, free, ALICE), FORM_HASH) == (0, 0)
                assert [entry[hints_log.QUESTION] for entry in log_of(h, free)] == [TEXT_HASH]
        run(go())

    def test_a_free_copy_is_asked_once_per_change_of_the_list(self, tmp_path):
        """An answer of 0 is an answer: the portal does not give the same list again at every
        round, only when what the student took changes."""
        async def go():
            async with harness(tmp_path, free=('a01', 'a02')) as h:
                first, second = await start(h, ALICE), await start(h, ALICE)
                await take(h, first, ALICE)

                async def asked():
                    return transfers(h, 'a02') == [second[1]]
                await until(asked)
                await h.portal.hints.settled()
                for _ in range(3):
                    await h.portal.hints.tick()
                assert transfers(h, 'a02') == [second[1]]
                await take(h, first, ALICE, level=2)

                async def asked_again():
                    return transfers(h, 'a02') == [second[1]] * 2
                await until(asked_again)
        run(go())


class TestForgetHints:
    def test_the_route(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                first = await start(h, ALICE)
                bobs = await start(h, BOB_)
                await take(h, first, ALICE)
                await take(h, first, ALICE, level=2)
                await take(h, bobs, BOB_)

                async def remembered():
                    return h.portal.hints.store.counts() == (2, 3)
                await until(remembered)
                for project, user in ((first, ALICE), (bobs, BOB_)):
                    assert (await call(h, 'DELETE', base_of(project), user))[0] == 200
                await nothing_runs(h)
                admin = {'Authorization': f'Bearer {ADMIN}'}

                async def forget(body, headers=admin):
                    resp = await h.client.delete(HS.HINTS_PATH, json=body, headers=headers)
                    return resp.status, await resp.json()
                # the administration token alone
                assert (await forget({'all': True}, {**PROF, **P.CSRF}))[0] == 401
                assert (await forget({'all': True}, {**ALICE, **P.CSRF}))[0] == 401
                assert (await forget({'all': True}, {'Authorization': 'Bearer ' + 'x' * 32}))[0] == 401
                status, answer = await forget({})
                assert (status, answer['error']) == (400, "give either all, or logins and / or labs")
                assert (await h.client.delete(HS.HINTS_PATH, data=b'{no', headers=admin)).status == 400
                assert h.portal.hints.store.counts() == (2, 3)
                assert await forget({'logins': ['alice'], 'labs': ['sre/ospf.py']}) == (200, {'forgotten': 0})
                assert await forget({'logins': ['alice']}) == (200, {'forgotten': 2})
                assert h.portal.hints.store.counts() == (1, 1)
                assert sorted(os.listdir(tmp_path / 'hints')) == ['bob.json']
                assert await forget({'all': True}) == (200, {'forgotten': 1})
                assert os.listdir(tmp_path / 'hints') == []
                # a copy started now takes nothing
                copy = await start(h, ALICE)

                async def reported():
                    return any(row.rln == copy[1] for rows in h.portal.hints._reports.values() for row in rows)
                await until(reported)
                await h.portal.hints.settled()
                assert taken_in(await view(h, copy, ALICE)) == (0, 0) and log_of(h, copy) == []
                assert transfers(h, copy[0]) == []
                # the connection log counts, and names nobody
                lines = [parse_line(line) for line in (tmp_path / 'access.log').read_text().splitlines()]
                admin_lines = [line for line in lines if line['event'] == 'admin' and line.get('action') == 'forget_hints']
                assert [(line['count'], line['logins'], line['labs']) for line in admin_lines] == [
                    ('0', '1', '1'), ('2', '1', '0'), ('1', '0', '0')]
                assert all('alice' not in json.dumps(line) for line in admin_lines)
        run(go())

    def test_the_status_of_the_pool_tells_the_hints(self, tmp_path):
        async def go():
            async with harness(tmp_path, web={'hints': {'keep': '30d'}}) as h:
                first, second = await start(h, ALICE), await start(h, ALICE)
                await take(h, first, ALICE)
                await has(h, second, ALICE, 1)

                async def counted():
                    return h.portal.hints.given == 1
                await until(counted)
                resp = await h.client.get('/api/pool/status', headers={'Authorization': f'Bearer {ADMIN}'})
                status = (await resp.json())[HS.STATUS_KEY]
                assert status == {HS.STATUS_TRANSFER: True, HS.STATUS_STUDENTS: 1, HS.STATUS_LEVELS: 1,
                                  HS.STATUS_GIVEN: 1, HS.STATUS_DIRECTORY: str(tmp_path / 'hints'),
                                  HS.STATUS_KEEP: 30 * 86400.0, HS.STATUS_ERROR: '', HS.STATUS_SILENT: [],
                                  HS.STATUS_TRIMMED: {}, HS.STATUS_CUT: []}
                assert 'alice' not in json.dumps(status) and TEXT_HASH not in json.dumps(status)
                assert (await h.client.get('/api/pool/status', headers={**ALICE, **P.CSRF})).status == 403
        run(go())

    def test_the_tool(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                url = f"http://127.0.0.1:{h.client.port}"
                env = {**os.environ, 'PYTHONPATH': str(SRC)}

                def cli(*args):
                    return subprocess.run([sys.executable, '-m', 'sreweb.tool', '--url', url, '--token', ADMIN, *args],
                                          capture_output=True, text=True, env=env, timeout=120)
                loop = asyncio.get_running_loop()

                async def tool(*args):
                    return await loop.run_in_executor(None, lambda: cli(*args))
                first = await start(h, ALICE)
                await take(h, first, ALICE)

                async def remembered():
                    return h.portal.hints.store.counts() == (1, 1)
                await until(remembered)
                assert (await call(h, 'DELETE', base_of(first), ALICE))[0] == 200
                await nothing_runs(h)
                r = await tool('status')
                assert r.returncode == 0, r.stderr
                assert (f"hints: 1 level(s) taken by 1 student(s) remembered for ever, kept in {tmp_path / 'hints'}; "
                        f"0 given to other projects since the portal started\n") in r.stdout
                assert r.stdout.splitlines()[-1].startswith('pool state: ')
                r = await tool('status', '--json')
                assert json.loads(r.stdout)[HS.STATUS_KEY][HS.STATUS_LEVELS] == 1
                for args in (['forget-hints'], ['forget-hints', '--all', '--user', 'alice'],
                             ['forget-hints', '--all', '--lab', 'sre/dhcp.py'], ['forget-hints', '--user', 'two words'],
                             ['forget-hints', '--lab', '']):
                    r = await tool(*args)
                    assert r.returncode == 2, (args, r.stdout, r.stderr)
                assert h.portal.hints.store.counts() == (1, 1)
                r = await tool('forget-hints', '--user', 'bob', '--user', 'carol')
                assert (r.returncode, r.stdout) == (0, "no hint to forget\n")
                r = await tool('forget-hints', '--user', 'alice', '--lab', 'sre/ospf.py')
                assert (r.returncode, r.stdout) == (0, "no hint to forget\n")
                r = await tool('forget-hints', '--lab', 'sre/dhcp.py', '--json')
                assert r.returncode == 0 and json.loads(r.stdout) == {'forgotten': 1}
                assert h.portal.hints.store.counts() == (0, 0)
                r = await tool('forget-hints', '--all')
                assert (r.returncode, r.stdout, r.stderr) == (0, "no hint to forget\n", '')
        run(go())

    @pytest.mark.parametrize('hints, line', [
        (None, ''), ('text', ''), ([], ''),
        ({HS.STATUS_TRANSFER: False},
         "hints: not passed on to the other projects of a lab ([hints] transfer = false)"),
        ({HS.STATUS_TRANSFER: True, HS.STATUS_STUDENTS: 3, HS.STATUS_LEVELS: 12, HS.STATUS_GIVEN: 5,
          HS.STATUS_DIRECTORY: '', HS.STATUS_KEEP: 0, HS.STATUS_ERROR: '', HS.STATUS_SILENT: []},
         "hints: 12 level(s) taken by 3 student(s) remembered for ever, not kept across a restart (no state file); "
         "5 given to other projects since the portal started"),
        ({HS.STATUS_TRANSFER: True, HS.STATUS_STUDENTS: 1, HS.STATUS_LEVELS: 2, HS.STATUS_GIVEN: 0,
          HS.STATUS_DIRECTORY: '/var/lib/sre-web/hints', HS.STATUS_KEEP: 30 * 86400.0,
          HS.STATUS_ERROR: 'Read-only file system', HS.STATUS_SILENT: ['a02', 'a05']},
         "hints: 2 level(s) taken by 1 student(s) remembered for 30d00h00, NOT SAVED in /var/lib/sre-web/hints: "
         "Read-only file system; 0 given to other projects since the portal started; agents that do not tell "
         "their hints: a02, a05"),
        # a host that tells more than is kept of one: a bound to raise, or a host to look at
        ({HS.STATUS_TRANSFER: True, HS.STATUS_STUDENTS: 9, HS.STATUS_LEVELS: 40, HS.STATUS_GIVEN: 3,
          HS.STATUS_DIRECTORY: '/var/lib/sre-web/hints', HS.STATUS_KEEP: 0, HS.STATUS_ERROR: '', HS.STATUS_SILENT: [],
          HS.STATUS_TRIMMED: {'a05': 1200, 'a02': 3}, HS.STATUS_CUT: ['a05']},
         "hints: 40 level(s) taken by 9 student(s) remembered for ever, kept in /var/lib/sre-web/hints; 3 given to "
         "other projects since the portal started; over the bounds of one host ([hints] max_levels_per_host, "
         "max_students_per_host), their oldest levels forgotten: a02 (3), a05 (1200); reports read in part (more "
         "than one report may hold): a05"),
        ({HS.STATUS_TRANSFER: True, HS.STATUS_STUDENTS: 0, HS.STATUS_LEVELS: 0, HS.STATUS_GIVEN: 0,
          HS.STATUS_DIRECTORY: '', HS.STATUS_KEEP: 0, HS.STATUS_ERROR: '', HS.STATUS_SILENT: [],
          HS.STATUS_TRIMMED: {}, HS.STATUS_CUT: []},
         "hints: 0 level(s) taken by 0 student(s) remembered for ever, not kept across a restart (no state file); "
         "0 given to other projects since the portal started"),
        ({HS.STATUS_TRANSFER: True, HS.STATUS_STUDENTS: 0, HS.STATUS_LEVELS: 0, HS.STATUS_GIVEN: 0,
          HS.STATUS_DIRECTORY: '', HS.STATUS_KEEP: 0, HS.STATUS_ERROR: '', HS.STATUS_SILENT: [],
          HS.STATUS_TRIMMED: 'a05', HS.STATUS_CUT: 'a05'},                 # what is no answer of a portal
         "hints: 0 level(s) taken by 0 student(s) remembered for ever, not kept across a restart (no state file); "
         "0 given to other projects since the portal started"),
    ])
    def test_the_line_of_the_status(self, hints, line):
        assert poolctl.hints_line(hints) == line

    def test_a_lab_named_to_the_tool(self):
        assert poolctl._lab_file('sre/dhcp.py') == 'sre/dhcp.py'
        assert poolctl._lab_file('  sre@dhcp.py ') == 'sre@dhcp.py'
        assert poolctl._lab_file('x' * HS.MAX_LAB) == 'x' * HS.MAX_LAB
        for text in ('', '   ', 'x' * (HS.MAX_LAB + 1), 'sre/dh\x07cp.py', 'sre/dhcp.py\n'):
            with pytest.raises(argparse.ArgumentTypeError):
                poolctl._lab_file(text)
