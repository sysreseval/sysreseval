"""The agent's part of the hints that follow a student from one project of a lab to the others
(``sreweb/agent/hinttransfer.py`` and the two routes of ``sreweb.agent.app``): what it tells the
portal (``hints_serial`` of ``/v1/status``, ``GET /v1/hints``: the levels taken in each project
of the host whose lab has hints, never a text) and what it accepts (``POST /v1/hints``: the
hints of the student's other projects given to one, by a privileged ``sre transfer-hints``).
Both routes are the portal's own: the token, no user.  The fake sre of tests/mock_sre.py behind
the API, its stub lab given hints by ``MOCK_HINTS``; its ``transfer-hints`` runs the real
``transfer()`` of ``SRE/command/transfer_hints.py``."""
import asyncio
import json
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv` (or pip install aiohttp jinja2 aiohttp-jinja2 ldap3 in the venv)")

import mock_sre                                                     # noqa: E402
from SRE import hints as hints_log, params                          # noqa: E402
from sreweb import identity as ident                                # noqa: E402
from sreweb.agent import hinttransfer                               # noqa: E402
from sreweb.agent.registry import EVENT_INFO, EVENT_EXAM            # noqa: E402
from sreweb.projectview import sanitise                             # noqa: E402

from test_agent_api import (Harness, headers, ALICE, BOB, PROF, PROF_NOVIEW, TEXT_HASH, FORM_HASH,   # noqa: E402
                            TOKEN, receive_event, run, command_of, MOCK)
from test_agent_exam import exam_body                               # noqa: E402
from test_agent_hints import (HINTS, COSTLY, EVERY_HINT, FIRST, SECRET, answer_of, view_of, question, counts,  # noqa: E402
                              take, taken_outside_the_agent, log_of)

#: The portal itself: the token, no user behind the call.
PORTAL = {'Authorization': f'Bearer {TOKEN}'}
ELSEWHERE = '20260101120000@@@sre@dhcp.py@@@alice'       # a project of alice on another host
HOUR = 3600.0


def hint_of(question_hash=TEXT_HASH, level=1, *, taken=None, origin=ELSEWHERE) -> dict:
    """One hint as the portal gives it; taken now unless told."""
    return {ident.HINT_QUESTION: question_hash, ident.HINT_LEVEL: level,
            ident.HINT_TAKEN: time.time() if taken is None else taken, ident.HINT_FROM: origin}


async def report(h, **over) -> dict:
    resp = await h.client.get('/v1/hints', headers={**PORTAL, **over})
    assert resp.status == 200, await resp.text()
    return await resp.json()


async def rows_of(h) -> dict:
    """``{rln: (lab, levels taken)}`` of the report."""
    return {row[ident.HINTS_RLN]: (row[ident.HINTS_LAB], row[ident.HINTS_LEVELS])
            for row in (await report(h))[ident.HINTS_PROJECTS]}


async def serial_of_status(h) -> str:
    return (await (await h.client.get('/v1/status', headers=PORTAL)).json())[ident.STATUS_HINTS_SERIAL]


async def give(h, rln, hints, **over) -> tuple:
    """``POST /v1/hints``: ``(status, answer)``."""
    resp = await h.client.post('/v1/hints', json={ident.HINTS_RLN: rln, ident.HINTS_GIVEN: hints, **over},
                               headers=PORTAL)
    return resp.status, await resp.json()


def transfer_calls(h) -> list:
    """The ``transfer-hints`` calls of the fake sre: ``(argv, username, user mode)``."""
    return [(e['argv'], e['username'], e['user_mode']) for e in h.entries()
            if command_of(e['argv']) == 'transfer-hints']


def started_by_hand(h, login='alice', lab='sre/dhcp.py', hints=HINTS) -> str:
    """A project of the lab with hints started outside the agent (the Qt GUI): not managed.
    *hints*: the stub lab of that start (``COSTLY``: its hints cost points)."""
    env = {'PATH': '/usr/bin:/bin', 'SRE_PUB_DIR': str(h.pub), 'LOGNAME': 'root', 'SUDO_USER': login,
           'USER_USERNAME': login, **hints}
    done = subprocess.run([sys.executable, '-W', 'ignore', str(MOCK), '--user', 'start', lab],
                          capture_output=True, env=env, timeout=60)
    assert done.returncode == 0, done.stderr.decode()
    return next(event['running_lab_name'] for event in map(json.loads, done.stderr.decode().splitlines())
                if event.get('phase') == 'project')


async def until(condition, timeout=5.0):
    """Wait for *condition* (an async callable) to give something true, and give it back."""
    async with asyncio.timeout(timeout):
        while True:
            found = await condition()
            if found:
                return found
            await asyncio.sleep(0.02)


def project(rln, questions, *, lab='sre@dhcp.py', canonical='', managed=False, inactive=0) -> SimpleNamespace:
    """A project as the report reads it; *managed*: one of the web site, whose owner did nothing
    for *inactive* seconds."""
    return SimpleNamespace(rln=rln, lab_name=lab, canonical_lab=canonical, info={'questions': questions},
                           managed=managed, inactive_seconds=lambda: inactive)


def with_hints(name, levels, taken=0, **more) -> dict:
    return {'question_hash': name, params.info_hints_keyword: levels, params.info_hints_used_keyword: taken, **more}


class TestTheNames:
    """The portal imports nothing of SRE: the names both sides use are written twice."""

    def test_the_names_of_a_hint_are_those_of_sre(self):
        assert ident.HINT_QUESTION == params.hint_question_keyword == hints_log.QUESTION
        assert ident.HINT_LEVEL == params.hint_level_keyword == hints_log.LEVEL
        assert ident.HINT_TAKEN == params.hint_taken_keyword == hints_log.TAKEN
        assert ident.HINT_SEEN == params.hint_seen_keyword == hints_log.SEEN
        assert ident.HINT_FROM == params.hint_from_keyword == hints_log.FROM
        assert ident.HINTS_GIVEN == params.transfer_hints_keyword
        assert ident.HINTS_ADDED == params.transfer_hints_added_keyword

    def test_the_bounds_are_those_of_sre(self):
        from SRE.instructor_text import MAX_HINT_LEVEL
        from sreweb.portal import routes
        assert ident.HINT_MAX_LEVEL == MAX_HINT_LEVEL == routes.MAX_HINT_LEVEL
        assert ident.HINT_MAX_QUESTION == routes.MAX_HINT_QUESTION


class TestTheLevelsOfAProject:
    def test_the_questions_with_hints(self):
        info = {'questions': [with_hints('q1', 3, 2), with_hints('q2', 1), {'question_hash': 'q3'}, 'junk', None]}
        assert hinttransfer.levels_taken(info) == {'q1': 2, 'q2': 0}

    def test_never_more_than_the_question_has(self):
        assert hinttransfer.levels_taken({'questions': [with_hints('q1', 2, 7)]}) == {'q1': 2}

    @pytest.mark.parametrize('info', [
        None, [], 'info', {}, {'questions': None}, {'questions': {}}, {'questions': []},
        {'questions': [{'question_hash': 'q1'}]},                                   # no hints
        {'questions': [{'question_hash': 'q1', params.info_hints_used_keyword: 2}]},   # none to take
        {'questions': [with_hints('q1', 0, 1)]},
        {'questions': [with_hints('q1', True, 1)]},                                 # no number
        {'questions': [with_hints('q1', '2', 1)]},
        {'questions': [with_hints('', 2, 1)]},                                      # no hash
        {'questions': [with_hints(None, 2, 1)]},
        {'questions': [with_hints(12, 2, 1)]},
    ])
    def test_a_project_without_hints(self, info):
        assert hinttransfer.levels_taken(info) is None

    def test_a_question_that_cannot_be_read_hides_no_other(self):
        info = {'questions': [with_hints(12, 2, 1), with_hints('q2', 2, 1), with_hints('q3', 'x')]}
        assert hinttransfer.levels_taken(info) == {'q2': 1}

    def test_the_view_of_a_project_reads_the_count_taken_elsewhere_as_it_is_worth(self):
        """info.json is the account's file: a page is never told more levels taken in another
        project than levels taken, and a value that is no count tells nothing."""
        def told(transferred, used=2):
            info = {'questions': [{'question_hash': 'q', 'title': 't', 'description': 'd',
                                   params.info_hints_keyword: 3, params.info_hints_used_keyword: used,
                                   params.info_hints_transferred_keyword: transferred}]}
            return sanitise(info, ALICE)['questions'][0].get(params.info_hints_transferred_keyword)
        assert (told(1), told(2), told(7)) == (1, 2, 2)
        assert [told(value) for value in (0, -1, None, '2', True, 1.0, [1])] == [None] * 7
        assert told(1, used=0) is None


class TestTheReport:
    def test_one_row_per_project_with_hints(self):
        projects = [project('2@@@l@@@bob', [with_hints('q1', 2, 1)], canonical='real@lab.py'),
                    project('1@@@l@@@alice', [with_hints('q1', 2)]),
                    project('3@@@l@@@carol', [{'question_hash': 'q1'}])]
        assert hinttransfer.report(projects) == [
            {ident.HINTS_RLN: '1@@@l@@@alice', ident.HINTS_LAB: 'sre@dhcp.py', ident.HINTS_LEVELS: {'q1': 0}},
            {ident.HINTS_RLN: '2@@@l@@@bob', ident.HINTS_LAB: 'real@lab.py', ident.HINTS_LEVELS: {'q1': 1}}]

    def test_no_project(self):
        assert hinttransfer.report([]) == []
        assert hinttransfer.report(iter([project('1@@@l@@@alice', [])])) == []

    def test_the_serial_follows_the_report(self):
        one = [project('1@@@l@@@alice', [with_hints('q1', 2)])]
        serial = hinttransfer.serial_of(hinttransfer.report(one))
        assert serial == hinttransfer.serial_of(hinttransfer.report(list(one)))
        assert len(serial) == 16 and serial.isalnum() and serial.isascii()
        others = {
            'a level more': [project('1@@@l@@@alice', [with_hints('q1', 2, 1)])],
            'a question more': [project('1@@@l@@@alice', [with_hints('q1', 2), with_hints('q2', 1)])],
            'another question': [project('1@@@l@@@alice', [with_hints('q2', 2)])],
            'another project': [project('2@@@l@@@alice', [with_hints('q1', 2)])],
            'a project more': one + [project('2@@@l@@@alice', [with_hints('q1', 2)])],
            'another lab': [project('1@@@l@@@alice', [with_hints('q1', 2)], canonical='other@lab.py')],
            'no project': [],
        }
        serials = {what: hinttransfer.serial_of(hinttransfer.report(projects)) for what, projects in others.items()}
        assert serial not in serials.values(), serials
        assert len(set(serials.values())) == len(serials), serials

    def test_the_serial_does_not_depend_on_the_order(self):
        first = project('1@@@l@@@alice', [with_hints('q1', 2), with_hints('q2', 1)])
        second = project('2@@@l@@@alice', [with_hints('q1', 2)])
        swapped = project('1@@@l@@@alice', [with_hints('q2', 1), with_hints('q1', 2)])
        assert (hinttransfer.serial_of(hinttransfer.report([first, second]))
                == hinttransfer.serial_of(hinttransfer.report([second, swapped])))

    def test_a_web_project_nobody_uses_is_told_idle(self):
        """Its owner did nothing in it for ``SHOWN_FOR`` seconds: nobody has its hints before
        them.  The row of a project in use is the one of before, without the key."""
        def rows(**project_of):
            return hinttransfer.report([project('1@@@l@@@alice', [with_hints('q1', 2, 1)], **project_of)])
        used = [{ident.HINTS_RLN: '1@@@l@@@alice', ident.HINTS_LAB: 'sre@dhcp.py', ident.HINTS_LEVELS: {'q1': 1}}]
        idle = [{**used[0], ident.HINTS_IDLE: True}]
        assert hinttransfer.SHOWN_FOR == 300
        assert rows(managed=True, inactive=299) == used
        assert rows(managed=True, inactive=300) == rows(managed=True, inactive=10 ** 6) == idle
        assert rows(managed=True) == used
        # the time is the caller's to give
        assert hinttransfer.report([project('1@@@l@@@alice', [with_hints('q1', 2, 1)], managed=True, inactive=60)],
                                   shown_for=60) == idle
        assert hinttransfer.report([project('1@@@l@@@alice', [with_hints('q1', 2, 1)], managed=True, inactive=59)],
                                   shown_for=60) == used

    def test_a_project_of_the_qt_gui_is_never_told_idle(self):
        """The agent sees no action there: such a project shows its hints as long as it runs."""
        rows = hinttransfer.report([project('1@@@l@@@alice', [with_hints('q1', 2, 1)], inactive=10 ** 6)])
        assert rows == [{ident.HINTS_RLN: '1@@@l@@@alice', ident.HINTS_LAB: 'sre@dhcp.py',
                         ident.HINTS_LEVELS: {'q1': 1}}]

    def test_a_project_without_hints_is_not_told_when_idle_either(self):
        assert hinttransfer.report([project('1@@@l@@@alice', [{'question_hash': 'q1'}], managed=True,
                                            inactive=10 ** 6)]) == []

    def test_the_serial_changes_when_a_project_is_idle_and_when_it_is_used_again(self):
        """How the portal learns of both: it reads the report again when the serial moved."""
        def serial(inactive):
            return hinttransfer.serial_of(hinttransfer.report(
                [project('1@@@l@@@alice', [with_hints('q1', 2, 1)], managed=True, inactive=inactive),
                 project('2@@@l@@@bob', [with_hints('q1', 2)], managed=True)]))
        assert serial(0) == serial(299) != serial(300) == serial(5000)

    def test_a_name_that_is_not_ascii(self):
        rows = hinttransfer.report([project('1@@@é@@@alice', [with_hints('q1', 1)], lab='é')])
        assert hinttransfer.serial_of(rows) != hinttransfer.serial_of([])


class TestTheHintsOfARequest:
    def test_the_hints_as_sre_reads_them(self):
        good = hint_of(level=2, taken=12.5)
        assert hinttransfer.given_of([good, 'junk', {}, hint_of(level=0), hint_of(taken=-1),
                                      {**hint_of(), ident.HINT_FROM: ''}]) == [good]

    def test_nothing_given(self):
        assert hinttransfer.given_of([]) == []

    @pytest.mark.parametrize('value', [None, {}, 'hints', 3, (hint_of(),)])
    def test_no_list(self, value):
        with pytest.raises(ValueError, match="hints must be a list"):
            hinttransfer.given_of(value)

    def test_too_many(self):
        assert len(hinttransfer.given_of([hint_of()] * hinttransfer.MAX_GIVEN)) == hinttransfer.MAX_GIVEN
        with pytest.raises(ValueError, match=f"too many hints \\(at most {hinttransfer.MAX_GIVEN}\\)"):
            hinttransfer.given_of([hint_of()] * (hinttransfer.MAX_GIVEN + 1))


class TestWhatTheAgentTells:
    def test_a_lab_without_hints(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                empty = await report(h)
                assert empty == {ident.HINTS_SERIAL: hinttransfer.serial_of([]), ident.HINTS_PROJECTS: []}
                await h.started()
                # a project whose lab has no hint is not told: nothing to give it, nothing to take
                assert await report(h) == empty
                assert await serial_of_status(h) == empty[ident.HINTS_SERIAL]
        run(go())

    def test_the_levels_taken_in_each_project(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                before = await serial_of_status(h)
                first = await h.started()
                started = await serial_of_status(h)
                assert started != before
                assert await rows_of(h) == {first: ('sre@dhcp.py', {TEXT_HASH: 0, FORM_HASH: 0})}
                assert (await take(h, first))[0] == 200
                one_level = await serial_of_status(h)
                assert one_level != started
                second = await h.started(BOB)
                assert await rows_of(h) == {first: ('sre@dhcp.py', {TEXT_HASH: 1, FORM_HASH: 0}),
                                            second: ('sre@dhcp.py', {TEXT_HASH: 0, FORM_HASH: 0})}
                said = await report(h)
                # the serial of the status is the one of the report, and nothing moves by itself
                assert said[ident.HINTS_SERIAL] == await serial_of_status(h) != one_level
                assert await report(h) == said
                assert [row[ident.HINTS_RLN] for row in said[ident.HINTS_PROJECTS]] == sorted([first, second])
        run(go())

    def test_never_a_text(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                for level in (1, 2):
                    assert (await take(h, rln, level=level))[0] == 200
                shown = await answer_of(h, rln)
                assert FIRST in shown and SECRET in shown
                text =await (await h.client.get('/v1/hints', headers=PORTAL)).text()
                assert not any(hint in text for hint in EVERY_HINT)
                assert set(json.loads(text)) == {ident.HINTS_SERIAL, ident.HINTS_PROJECTS}
                assert all(set(row) == {ident.HINTS_RLN, ident.HINTS_LAB, ident.HINTS_LEVELS}
                           for row in json.loads(text)[ident.HINTS_PROJECTS])
        run(go())

    def test_a_project_of_the_qt_gui_and_a_hint_taken_there(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = started_by_hand(h)

                async def told():
                    return (await rows_of(h)).get(rln)
                assert await until(told) == ('sre@dhcp.py', {TEXT_HASH: 0, FORM_HASH: 0})
                assert not h.agent.registry.projects[rln].managed
                before = await serial_of_status(h)
                taken_outside_the_agent(h, rln)

                async def followed():
                    return (await told())[1][TEXT_HASH] == 1
                await until(followed)
                assert await serial_of_status(h) != before
        run(go())

    def test_a_web_project_its_owner_no_longer_uses(self, tmp_path):
        """Told idle once its owner has done nothing in it for five minutes, and no longer as
        soon as they do something: an answer, a hint, a gesture their page reports.  What an
        instructor does there is not the student's action."""
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                project = h.agent.registry.get(rln)

                async def idle():
                    row, = (await report(h))[ident.HINTS_PROJECTS]
                    assert set(row) - {ident.HINTS_IDLE} == {ident.HINTS_RLN, ident.HINTS_LAB, ident.HINTS_LEVELS}
                    assert row.get(ident.HINTS_IDLE, False) in (True, False)
                    return row.get(ident.HINTS_IDLE, False)

                def left(seconds=301):
                    """The owner's last action was that long ago."""
                    project.last_action_at = time.time() - seconds

                # just started, nothing done yet: the student is there
                assert project.managed and project.last_action_at is None and await idle() is False
                used = await serial_of_status(h)
                # started long ago and nothing done since
                project.created_at -= 301
                assert await idle() is True
                unused = await serial_of_status(h)
                assert unused != used and unused == (await report(h))[ident.HINTS_SERIAL]
                # a hint taken: an action, and a level more
                assert (await take(h, rln))[0] == 200
                assert await idle() is False
                used = await serial_of_status(h)
                left(299)
                assert await idle() is False and await serial_of_status(h) == used
                left()
                assert await idle() is True and await serial_of_status(h) not in (used, unused)
                # an answer of the owner
                resp = await h.client.put(f'/v1/projects/{rln}/answers', json={'answers': {TEXT_HASH: 'gw'}},
                                          headers=headers())
                assert resp.status == 200, await resp.text()
                assert await idle() is False and await serial_of_status(h) == used
                # an instructor who helps on the project is not the student
                left()
                resp = await h.client.put(f'/v1/projects/{rln}/answers', json={'answers': {TEXT_HASH: 'gw2'}},
                                          headers=headers(PROF))
                assert resp.status == 200, await resp.text()
                helper = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers(PROF))
                await helper.send_str(json.dumps({'t': 'activity', 'ago': 0}))
                await asyncio.sleep(0.2)
                assert await idle() is True
                # a page load and the keep-alive of an open page are no action
                assert (await h.client.get(f'/v1/projects/{rln}', headers=headers())).status == 200
                assert (await h.client.post(f'/v1/projects/{rln}/touch', headers=headers())).status == 204
                assert await idle() is True
                # a gesture on the page of the owner, told late: six minutes ago is still idle
                own = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                left(1000)
                await own.send_str(json.dumps({'t': 'activity', 'ago': 360}))

                async def told(least, most):
                    return least <= project.inactive_seconds() <= most
                await until(lambda: told(360, 400))
                assert await idle() is True
                await own.send_str(json.dumps({'t': 'activity', 'ago': 0}))
                await until(lambda: told(0, 5))
                assert await idle() is False and await serial_of_status(h) == used
                await own.close()
                await helper.close()
        run(go())

    def test_the_time_a_web_project_shows_its_hints_is_the_agents(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                assert h.agent.hints_shown_for == hinttransfer.SHOWN_FOR
                h.agent.registry.get(rln).last_action_at = time.time() - 400
                row, = (await report(h))[ident.HINTS_PROJECTS]
                assert row[ident.HINTS_IDLE] is True
                idle = await serial_of_status(h)
                h.agent.hints_shown_for = 1000
                row, = (await report(h))[ident.HINTS_PROJECTS]
                assert ident.HINTS_IDLE not in row
                assert await serial_of_status(h) != idle
        run(go())

    def test_a_project_of_the_qt_gui_shows_its_hints_as_long_as_it_runs(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = started_by_hand(h)

                async def told():
                    return [row for row in (await report(h))[ident.HINTS_PROJECTS] if row[ident.HINTS_RLN] == rln]
                row, = await until(told)
                project = h.agent.registry.get(rln)
                assert not project.managed
                project.created_at -= 10 * 24 * HOUR
                project.last_action_at = time.time() - 24 * HOUR
                assert await told() == [row] and ident.HINTS_IDLE not in row
        run(go())

    def test_the_lab_file_really_run(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                h.agent.registry.projects[rln].canonical_lab = 'courses@net@dhcp.py'
                assert (await rows_of(h))[rln][0] == 'courses@net@dhcp.py'
        run(go())

    def test_a_project_of_an_instructor_tells_what_was_taken(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                # its info.json holds every level: the report counts those taken, as for any project
                rln = await h.started(PROF_NOVIEW, debug_project=True)
                assert (await rows_of(h))[rln][1] == {TEXT_HASH: 0, FORM_HASH: 0}
        run(go())

    def test_the_portal_alone(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                for sent in ({}, {'Authorization': 'Bearer wrong'}, headers(ALICE, token='wrong')):
                    assert (await h.client.get('/v1/hints', headers=sent)).status == 401
                    answer = await h.client.post('/v1/hints', json={ident.HINTS_RLN: rln, ident.HINTS_GIVEN: [hint_of()]},
                                                 headers=sent)
                    assert answer.status == 401
                assert transfer_calls(h) == [] and log_of(h, rln) == []
                # no identity is asked, and one that comes is not looked at
                assert (await h.client.get('/v1/hints', headers=PORTAL)).status == 200
                assert (await h.client.get('/v1/hints', headers={**PORTAL, 'X-SRE-User': 'not a login'})).status == 200
        run(go())


class TestHintsGivenToAProject:
    """The stub lab is the one whose hints cost points (``COSTLY``): a project takes the hints
    of another one only where they do (``TestAProjectWhoseHintsAreFree``)."""

    def test_the_hints_of_another_project(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                first = await h.started()
                second = await h.started()
                assert first != second
                for level in (1, 2):
                    assert (await take(h, first, level=level))[0] == 200
                assert counts(await view_of(h, second)) == {TEXT_HASH: (2, 0), FORM_HASH: (1, 0)}
                untouched = await answer_of(h, second)
                assert not any(hint in untouched for hint in EVERY_HINT)
                ws = await h.client.ws_connect(f'/v1/projects/{second}/events', headers=headers())
                at = time.time() - 60
                status, answer = await give(h, second, [hint_of(level=2, taken=at, origin=first)])
                assert (status, answer) == (200, {ident.HINTS_ADDED: 2})
                assert transfer_calls(h) == [(['transfer-hints', '--', second], 'root', False)]
                # the open pages of the project follow at once
                event = await receive_event(ws, EVENT_INFO)
                assert counts(event['project']) == {TEXT_HASH: (2, 2), FORM_HASH: (1, 0)}
                await ws.close()
                view = await view_of(h, second)
                assert counts(view) == {TEXT_HASH: (2, 2), FORM_HASH: (1, 0)}
                assert question(view)[params.info_hints_transferred_keyword] == 2
                assert params.info_hints_transferred_keyword not in question(view, FORM_HASH)
                shown = question(view)['description_html']
                assert FIRST in shown and SECRET in shown
                # the lines of the log say where each level comes from, and when it was taken
                assert [(e[hints_log.QUESTION], e[hints_log.LEVEL], e[hints_log.FROM]) for e in log_of(h, second)] == [
                    (TEXT_HASH, 1, first), (TEXT_HASH, 2, first)]
                assert {e[hints_log.AT] for e in log_of(h, second)} == {
                    time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(at))}
                # the project they were taken in is as it was
                assert all(hints_log.FROM not in e for e in log_of(h, first))
                assert params.info_hints_transferred_keyword not in question(await view_of(h, first))
                # and the report tells them as taken in both
                assert {rln: levels[TEXT_HASH] for rln, (_, levels) in (await rows_of(h)).items()} == {
                    first: 2, second: 2}
        run(go())

    def test_the_evaluation_of_the_project_names_where_a_hint_was_taken(self, tmp_path):
        """The list of the hints of an evaluation, as the dialog of the Watch page gets it: a
        hint the project was given names the project it was taken in, the student's own none."""
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                assert (await give(h, rln, [hint_of(level=1)]))[1] == {ident.HINTS_ADDED: 1}
                assert (await take(h, rln, level=2))[0] == 200
                assert (await take(h, rln, question_hash=FORM_HASH))[0] == 200
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                data = await (await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF))).json()
                assert [(e['question'], e['level'], e.get(hints_log.FROM)) for e in data['hints']] == [
                    (TEXT_HASH, 1, ELSEWHERE), (TEXT_HASH, 2, None), (FORM_HASH, 1, None)]
                # a hint of the student's own has no such key at all
                assert [hints_log.FROM in e for e in data['hints']] == [True, False, False]
        run(go())

    def test_given_twice_is_given_once(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                hints = [hint_of(), hint_of(FORM_HASH)]
                assert await give(h, rln, hints) == (200, {ident.HINTS_ADDED: 2})
                log = log_of(h, rln)
                serial = await serial_of_status(h)
                assert await give(h, rln, hints) == (200, {ident.HINTS_ADDED: 0})
                assert await give(h, rln, hints + [hint_of(origin='20260101120000@@@sre@dhcp.py@@@other')]) == (
                    200, {ident.HINTS_ADDED: 0})
                assert log_of(h, rln) == log and await serial_of_status(h) == serial
                assert len(transfer_calls(h)) == 3
        run(go())

    def test_a_level_the_student_took_here_is_not_given_again(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                assert (await take(h, rln))[0] == 200
                assert await give(h, rln, [hint_of(level=2)]) == (200, {ident.HINTS_ADDED: 1})
                assert [(e[hints_log.LEVEL], e.get(hints_log.FROM)) for e in log_of(h, rln)] == [(1, None), (2, ELSEWHERE)]
                view = await view_of(h, rln)
                assert counts(view)[TEXT_HASH] == (2, 2)
                assert question(view)[params.info_hints_transferred_keyword] == 1
        run(go())

    def test_the_student_goes_on_from_there(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                assert await give(h, rln, [hint_of()]) == (200, {ident.HINTS_ADDED: 1})
                # level 1 is taken: the next one of the student is level 2
                status, answer = await take(h, rln, level=1)
                assert status == 200 and answer['revealed'] is False
                status, answer = await take(h, rln, level=2)
                assert status == 200 and answer['revealed'] is True
                assert [(e[hints_log.LEVEL], e.get(hints_log.FROM)) for e in log_of(h, rln)] == [(1, ELSEWHERE), (2, None)]
        run(go())

    def test_nothing_given_runs_nothing(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                assert await give(h, rln, []) == (200, {ident.HINTS_ADDED: 0})
                # what is no hint is left out before sre is asked
                assert await give(h, rln, ['junk', {}, hint_of(level=0)]) == (200, {ident.HINTS_ADDED: 0})
                assert transfer_calls(h) == [] and log_of(h, rln) == []
        run(go())

    def test_what_the_project_does_not_have(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                # an unknown question, a level beyond the last one (capped)
                assert await give(h, rln, [hint_of('no-such-question'),
                                           hint_of(FORM_HASH, 9)]) == (200, {ident.HINTS_ADDED: 1})
                assert [(e[hints_log.QUESTION], e[hints_log.LEVEL]) for e in log_of(h, rln)] == [(FORM_HASH, 1)]
        run(go())

    def test_a_project_of_the_same_name_on_another_host(self, tmp_path):
        """Two projects of a student and lab started in the same second on two hosts have one
        name: the portal tells them apart, the host takes the hints of the other like any."""
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                assert await give(h, rln, [hint_of(origin=rln)]) == (200, {ident.HINTS_ADDED: 1})
                entry, = log_of(h, rln)
                assert (entry[hints_log.QUESTION], entry[hints_log.LEVEL], entry[hints_log.FROM]) == (TEXT_HASH, 1, rln)
        run(go())

    def test_a_lab_without_hints_takes_none(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                assert await give(h, rln, [hint_of()]) == (200, {ident.HINTS_ADDED: 0})
                assert log_of(h, rln) == []
        run(go())

    def test_a_project_of_the_qt_gui(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = started_by_hand(h, hints=COSTLY)

                async def found():
                    return rln in h.agent.registry.projects
                await until(found)
                assert await give(h, rln, [hint_of()]) == (200, {ident.HINTS_ADDED: 1})
                assert (await rows_of(h))[rln][1][TEXT_HASH] == 1
        run(go())

    def test_one_at_a_time_with_the_hints_of_the_student(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                lock = h.agent.registry.projects[rln].hints_lock
                await lock.acquire()
                try:
                    giving = asyncio.ensure_future(give(h, rln, [hint_of()]))
                    await asyncio.sleep(0.4)
                    assert not giving.done() and transfer_calls(h) == []
                finally:
                    lock.release()
                assert await giving == (200, {ident.HINTS_ADDED: 1})
        run(go())


class TestAProjectWhoseHintsAreFree:
    """Where no hint costs points there is no penalty to escape: the agent gives the project
    what the portal sends, ``sre`` keeps none, and the project is like a new one."""

    def test_takes_none_of_another_project(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                first = await h.started()
                second = await h.started()
                for level in (1, 2):
                    assert (await take(h, first, level=level))[0] == 200
                before = await view_of(h, second)
                serial = await serial_of_status(h)
                status, answer = await give(h, second, [hint_of(level=2, origin=first), hint_of(FORM_HASH, origin=first)])
                assert (status, answer) == (200, {ident.HINTS_ADDED: 0})
                # sre was asked: the rule is its own, the agent decides nothing
                assert transfer_calls(h) == [(['transfer-hints', '--', second], 'root', False)]
                assert log_of(h, second) == []
                view = await view_of(h, second)
                assert view == before and counts(view) == {TEXT_HASH: (2, 0), FORM_HASH: (1, 0)}
                assert params.info_hints_transferred_keyword not in question(view)
                shown = await answer_of(h, second)
                assert not any(hint in shown for hint in EVERY_HINT)
                # nothing changed for the portal either: the levels of each project as they were
                assert await serial_of_status(h) == serial
                assert {rln: levels[TEXT_HASH] for rln, (_, levels) in (await rows_of(h)).items()} == {
                    first: 2, second: 0}
        run(go())

    def test_the_student_starts_at_the_first_level(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                assert await give(h, rln, [hint_of(level=2)]) == (200, {ident.HINTS_ADDED: 0})
                status, answer = await take(h, rln, level=2)
                assert status == 409                                    # level 1 was not taken here
                status, answer = await take(h, rln, level=1)
                assert status == 200 and answer['revealed'] is True
                assert [(e[hints_log.LEVEL], e.get(hints_log.FROM)) for e in log_of(h, rln)] == [(1, None)]
                # and what it takes itself is told to the portal like any hint
                assert (await rows_of(h))[rln][1] == {TEXT_HASH: 1, FORM_HASH: 0}
        run(go())

    def test_its_evaluation_lists_its_own_hints_alone(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                assert await give(h, rln, [hint_of(level=2)]) == (200, {ident.HINTS_ADDED: 0})
                assert (await take(h, rln, question_hash=FORM_HASH))[0] == 200
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                data = await (await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF))).json()
                assert [(e['question'], e['level'], hints_log.FROM in e) for e in data['hints']] == [(FORM_HASH, 1, False)]
        run(go())

    @pytest.mark.parametrize('period', ['30m', 'infinity'])
    def test_whatever_the_period(self, tmp_path, period):
        async def go():
            async with Harness(tmp_path, mock_env={**HINTS, 'MOCK_HINT_TRANSFER_PERIOD': period}) as h:
                rln = await h.started()
                assert await give(h, rln, [hint_of()]) == (200, {ident.HINTS_ADDED: 0})
                assert log_of(h, rln) == []
        run(go())

    def test_a_project_of_the_qt_gui(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = started_by_hand(h)

                async def found():
                    return rln in h.agent.registry.projects
                await until(found)
                assert await give(h, rln, [hint_of()]) == (200, {ident.HINTS_ADDED: 0})
                assert (await rows_of(h))[rln][1] == {TEXT_HASH: 0, FORM_HASH: 0}
        run(go())


class TestThePeriodOfTheLab:
    """``sre`` keeps what the period of the lab allows: the agent gives it everything."""

    @pytest.mark.parametrize('period, ago, added', [
        (None, HOUR, 1), (None, 5 * HOUR, 0),                     # the default of the parameters: 4 h
        ('30m', 600, 1), ('30m', HOUR, 0),
        ('infinity', 400 * 24 * HOUR, 1), ('0', 0, 0),
    ])
    def test_a_hint_taken_before_the_project_started(self, tmp_path, period, ago, added):
        async def go():
            env = {**COSTLY, **({'MOCK_HINT_TRANSFER_PERIOD': period} if period is not None else {})}
            async with Harness(tmp_path, mock_env=env) as h:
                rln = await h.started()
                assert await give(h, rln, [hint_of(taken=time.time() - ago)]) == (200, {ident.HINTS_ADDED: added})
                assert len(log_of(h, rln)) == added
        run(go())

    def test_the_default_is_four_hours(self):
        assert params.default_hint_transfer_period == '4h'

    def test_a_hint_of_a_project_that_went_on_running(self, tmp_path):
        """Taken a day ago in a project that still showed it a moment ago: the time it was last seen
        there reaches sre, which counts the hint by it."""
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                day_ago = time.time() - 24 * HOUR
                assert await give(h, rln, [hint_of(taken=day_ago)]) == (200, {ident.HINTS_ADDED: 0})
                still_there = {**hint_of(taken=day_ago), ident.HINT_SEEN: time.time()}
                assert await give(h, rln, [still_there]) == (200, {ident.HINTS_ADDED: 1})
                assert [e[hints_log.AT] for e in log_of(h, rln)] == [
                    time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(day_ago))]
        run(go())


class TestProjectsThatAreGivenNothing:
    def test_a_project_that_is_not_here(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                await h.started()
                assert await give(h, ELSEWHERE, [hint_of()]) == (200, {ident.HINTS_SKIPPED: hinttransfer.SKIPPED_GONE})
                assert await give(h, '../../etc', [hint_of()]) == (200, {ident.HINTS_SKIPPED: hinttransfer.SKIPPED_GONE})
                assert transfer_calls(h) == []
        run(go())

    def test_a_project_being_closed(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                h.agent.registry.projects[rln].closing = True
                assert await give(h, rln, [hint_of()]) == (200, {ident.HINTS_SKIPPED: hinttransfer.SKIPPED_CLOSING})
                assert transfer_calls(h) == [] and log_of(h, rln) == []
        run(go())

    def test_during_an_exam_and_not_after_it(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started(ALICE, exam=exam_body(start=-10, end=3, eval_interval=0))
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                assert await give(h, rln, [hint_of()]) == (200, {ident.HINTS_ADDED: 1})
                event = await receive_event(ws, EVENT_EXAM, timeout=10)
                assert event['ended'] is True
                # what the student did during the exam stays as it was
                assert await give(h, rln, [hint_of(level=2)]) == (
                    200, {ident.HINTS_SKIPPED: hinttransfer.SKIPPED_EXAM_OVER})
                assert [e[hints_log.LEVEL] for e in log_of(h, rln)] == [1]
                assert len(transfer_calls(h)) == 1
                await ws.close()
        run(go())


class TestRefusals:
    @pytest.mark.parametrize('body, error', [
        ({ident.HINTS_GIVEN: []}, "rln must be a running lab name"),
        ({ident.HINTS_RLN: '', ident.HINTS_GIVEN: []}, "rln must be a running lab name"),
        ({ident.HINTS_RLN: 12, ident.HINTS_GIVEN: []}, "rln must be a running lab name"),
        ({ident.HINTS_RLN: ['x'], ident.HINTS_GIVEN: []}, "rln must be a running lab name"),
        ({ident.HINTS_RLN: 'RLN'}, "hints must be a list"),
        ({ident.HINTS_RLN: 'RLN', ident.HINTS_GIVEN: None}, "hints must be a list"),
        ({ident.HINTS_RLN: 'RLN', ident.HINTS_GIVEN: {}}, "hints must be a list"),
        ({ident.HINTS_RLN: 'RLN', ident.HINTS_GIVEN: 'all'}, "hints must be a list"),
    ])
    def test_a_body_that_is_not_one(self, tmp_path, body, error):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                sent = {key: (rln if value == 'RLN' else value) for key, value in body.items()}
                resp = await h.client.post('/v1/hints', json=sent, headers=PORTAL)
                assert (resp.status, (await resp.json())['error']) == (400, error)
                assert transfer_calls(h) == [] and log_of(h, rln) == []
        run(go())

    def test_too_many_hints(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                status, answer = await give(h, rln, [hint_of()] * (hinttransfer.MAX_GIVEN + 1))
                assert status == 400 and answer['error'] == f"too many hints (at most {hinttransfer.MAX_GIVEN})"
                assert transfer_calls(h) == []
        run(go())

    @pytest.mark.parametrize('data', [b'', b'not json', b'[]', b'"text"', b'null'])
    def test_no_json_object(self, tmp_path, data):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                await h.started()
                resp = await h.client.post('/v1/hints', data=data,
                                           headers={**PORTAL, 'Content-Type': 'application/json'})
                assert resp.status == 400
                assert transfer_calls(h) == []
        run(go())

    def test_a_command_that_fails(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env={**COSTLY, 'MOCK_FAIL': 'transfer-hints'}) as h:
                rln = await h.started()
                status, answer = await give(h, rln, [hint_of()])
                assert status == 502 and answer["error"] == f"sre: {mock_sre.MOCK_FAILURE_MESSAGE}"
                assert log_of(h, rln) == [] and counts(await view_of(h, rln))[TEXT_HASH] == (2, 0)
                # the lock of the hints is free again: the student takes theirs
                assert (await take(h, rln))[0] == 200
        run(go())

    def test_a_command_that_says_nothing_readable(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                for said in (b'', b'done', b'[]', b'{}', json.dumps({ident.HINTS_ADDED: '1'}).encode(),
                             json.dumps({ident.HINTS_ADDED: True}).encode(),
                             json.dumps({ident.HINTS_ADDED: -1}).encode()):
                    async def answering(*args, said=said, **kwargs):
                        return SimpleNamespace(stdout=said, stderr='')
                    h.agent.runner.run = answering
                    status, answer = await give(h, rln, [hint_of()])
                    assert status == 502 and answer['error'] == "sre transfer-hints gave no JSON", said
        run(go())

    def test_the_command_is_given_the_hints_and_the_time_of_a_hint(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                seen = {}
                real = h.agent.runner.run

                async def spy(user, args, **kwargs):
                    seen.update(user=user, args=list(args), **kwargs)
                    return await real(user, args, **kwargs)
                h.agent.runner.run = spy
                hints = [hint_of(taken=1000000000.5), hint_of(FORM_HASH, taken=12)]
                assert await give(h, rln, hints + ['junk']) == (200, {ident.HINTS_ADDED: 0})   # long ago
                assert seen['user'] == 'root' and seen['privileged'] is True
                assert seen['args'] == ['transfer-hints', '--', rln]
                assert json.loads(seen['stdin']) == {ident.HINTS_GIVEN: hints}
                assert seen['timeout'] == h.agent.cfg.timeouts['hint'] == 60.0
        run(go())
