"""The hints of a lab on the agent (``sreweb.agent``): the view of a project tells how many levels
of hints each question has and how many its student took, and holds the text of the levels taken
and of no other; ``POST /v1/projects/{rln}/hints`` takes the next level (``sre --user hint`` as
the owner), for the students of the project alone; the Watch rows and the last archived
evaluation tell the instructors what was taken.  The fake sre of tests/mock_sre.py behind the
API, its stub lab given hints by ``MOCK_HINTS`` (two levels on the text question, the second
being ``HINT_SECRET``, one on the form).

TestTheCostOfAHint: a lab whose hints cost points (``MOCK_HINT_PENALTIES``): the text beside the
button of a question, made by the agent in the language of who reads, and the two columns of the
evaluation table (four in a debug project).

TestTheGradeWithoutHints: what the last evaluation of such a lab would have given without any
hint, told to the instructors with the summary of that evaluation, and to no student."""
import asyncio
import json
import subprocess
import sys
from pathlib import Path

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv` (or pip install aiohttp jinja2 aiohttp-jinja2 ldap3 in the venv)")

import mock_sre                                                     # noqa: E402
from SRE import hints as hints_log, params                          # noqa: E402
from SRE.instructor_text import HINT_CLASS                          # noqa: E402
from sreweb.agent import access                                     # noqa: E402
from sreweb.agent.access import AccessError                         # noqa: E402
from sreweb.agent.registry import EVENT_INFO, EVENT_EXAM            # noqa: E402
from sreweb.config import DEFAULT_TIMEOUTS                          # noqa: E402
from sreweb.projectview import sanitise                             # noqa: E402

from test_agent_api import (Harness, headers, ALICE, BOB, PROF, PROF_NOVIEW, TEXT_HASH, FORM_HASH,   # noqa: E402
                            receive_event, events_of, run, command_of, recently_active, MOCK)
from test_agent_exam import exam_body                               # noqa: E402

HINTS = {'MOCK_HINTS': '1'}
HINTS_AND_TEXT = {'MOCK_HINTS': '1', 'MOCK_HINTS_TEXT': '1'}
PARTNER = BOB.as_participant()
# alice reads French: the first hint of the text question in her language; the second is the
# same word in both
FIRST = mock_sre.HINT_FIRST_FR
SECRET = mock_sre.HINT_SECRET
EVERY_HINT = (mock_sre.HINT_FIRST, mock_sre.HINT_FIRST_FR, mock_sre.HINT_SECRET, mock_sre.HINT_FORM,
              mock_sre.HINT_FORM_FR)


async def answer_of(h, rln, identity=ALICE) -> str:
    """The whole answer of ``GET /v1/projects/{rln}``, as text."""
    resp = await h.client.get(f'/v1/projects/{rln}', headers=headers(identity))
    assert resp.status == 200, await resp.text()
    return await resp.text()


async def view_of(h, rln, identity=ALICE) -> dict:
    return json.loads(await answer_of(h, rln, identity))['project']


def question(view: dict, question_hash: str = TEXT_HASH) -> dict:
    return next(q for q in view['questions'] if q['question_hash'] == question_hash)


def counts(view: dict) -> dict:
    """``{question hash: (levels, taken)}`` of the questions of a view that tell their hints."""
    return {q['question_hash']: (q['hints'], q['hints_used']) for q in view['questions'] if 'hints' in q}


async def take(h, rln, level=1, question_hash=TEXT_HASH, identity=ALICE) -> tuple:
    """``POST …/hints``: ``(status, answer)``."""
    resp = await h.client.post(f'/v1/projects/{rln}/hints', json={'question': question_hash, 'level': level},
                               headers=headers(identity))
    return resp.status, await resp.json()


def hint_calls(h) -> list:
    """The ``hint`` calls of the fake sre: ``(argv, username, user mode)``."""
    return [(e['argv'], e['username'], e['user_mode']) for e in h.entries() if command_of(e['argv']) == 'hint']


def taken_outside_the_agent(h, rln, level=1, question_hash=TEXT_HASH, login='alice'):
    """A level taken by the student in the Qt GUI of the host, which runs the same ``sre``."""
    env = {'PATH': '/usr/bin:/bin', 'SRE_PUB_DIR': str(h.pub), 'LOGNAME': 'root', 'SUDO_USER': login,
           'USER_USERNAME': login, **HINTS}
    done = subprocess.run([sys.executable, '-W', 'ignore', str(MOCK), '--user', 'hint', '--', rln, question_hash,
                           str(level)], capture_output=True, env=env, timeout=60)
    assert done.returncode == 0, done.stderr.decode()
    assert json.loads(done.stdout)['revealed'] is True


def log_of(h, rln) -> list:
    return hints_log.read_log(str(h.pub / 'projects' / rln / '.private' / params.hints_log_name))


class TestTheRule:
    INFO = {'questions': [{'question_hash': 'q1', params.info_hints_keyword: 2, params.info_hints_used_keyword: 1},
                          {'question_hash': 'q2'}, 'junk']}

    def test_a_hint_of_the_project(self):
        assert access.check_hint(self.INFO, 'q1', 1) == ('q1', 1)
        assert access.check_hint(self.INFO, 'q1', 2) == ('q1', 2)

    @pytest.mark.parametrize('question_hash, level, status', [
        (None, 1, 400), ('', 1, 400), (12, 1, 400), (['q1'], 1, 400),
        ('q1', '1', 400), ('q1', None, 400), ('q1', 1.0, 400), ('q1', True, 400),
        ('q1', 0, 404), ('q1', -1, 404), ('q1', 3, 404),          # not a level of the question
        ('q2', 1, 404),                                           # a question without hint
        ('q3', 1, 404), ('junk', 1, 404),                         # no such question
    ])
    def test_refusals(self, question_hash, level, status):
        with pytest.raises(AccessError) as refused:
            access.check_hint(self.INFO, question_hash, level)
        assert refused.value.status == status

    def test_an_info_without_questions(self):
        for info in ({}, {'questions': None}, {'questions': []}):
            with pytest.raises(AccessError) as refused:
                access.check_hint(info, 'q1', 1)
            assert refused.value.status == 404

    def test_the_timeout_of_the_command(self):
        assert DEFAULT_TIMEOUTS['hint'] == 60.0


class TestTheView:
    def test_a_lab_without_hints_says_nothing(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                view = await view_of(h, rln)
                assert counts(view) == {} and view['hints_text_html'] == ''
                assert not any('hints' in q or 'hints_used' in q for q in view['questions'])
                status, answer = await take(h, rln)
                assert status == 404 and answer['error'] == "this question has no such hint"
                assert hint_calls(h) == []
                rows = await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json()
                assert rows[0]['hints'] is None
        run(go())

    def test_the_levels_are_counted_and_their_text_is_not_sent(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                text = await answer_of(h, rln)
                view = json.loads(text)['project']
                assert counts(view) == {TEXT_HASH: (2, 0), FORM_HASH: (1, 0)}
                assert view['hints_text_html'] == ''          # this lab says nothing of its hints
                # no hint in the answer, in any language, nor the class of one
                assert not any(hint in text for hint in EVERY_HINT) and HINT_CLASS not in text
                # nor in what the students read on the disk, nor in the list of the projects
                info = (h.pub / 'projects' / rln / params.info_json_name).read_text()
                assert not any(hint in info for hint in EVERY_HINT)
                listed = await (await h.client.get('/v1/projects', headers=headers())).text()
                assert not any(hint in listed for hint in EVERY_HINT)
                await ws.close()
        run(go())

    def test_the_text_of_the_lab_about_its_hints(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS_AND_TEXT) as h:
                rln = await h.started()
                view = await view_of(h, rln)
                assert 'Indices pris : <strong>0</strong>' in view['hints_text_html']
                assert (await take(h, rln))[0] == 200
                assert 'Indices pris : <strong>1</strong>' in (await view_of(h, rln))['hints_text_html']
                # in the language of who reads
                assert 'Hints taken: <strong>1</strong>' in (await view_of(h, rln, PROF))['hints_text_html']
        run(go())

    def test_the_text_of_a_lab_whose_questions_have_no_hint_is_not_shown(self):
        info = {'questions': [{'question_hash': 'q', 'title': 't', 'description': 'd'}],
                params.info_hints_text_keyword: 'Each hint costs a point.'}
        assert sanitise(info, ALICE)['hints_text_html'] == ''
        info['questions'][0][params.info_hints_keyword] = 1
        assert 'Each hint costs a point.' in sanitise(info, ALICE)['hints_text_html']

    def test_counts_that_are_no_counts(self):
        """info.json is read as it is: a number of hints that is none gives a question without
        hints, and never more levels taken than the question has."""
        def told(hints, used):
            info = {'questions': [{'question_hash': 'q', 'title': 't', 'description': 'd',
                                   params.info_hints_keyword: hints, params.info_hints_used_keyword: used}]}
            return counts(sanitise(info, ALICE))
        assert told(2, 1) == {'q': (2, 1)}
        assert told(2, 7) == {'q': (2, 2)}
        assert told(2, -1) == told(2, None) == told(2, 'x') == told(2, True) == {'q': (2, 0)}
        assert told(0, 1) == told(None, 1) == told('2', 1) == told(True, 1) == told(-2, 1) == {}


class TestTakingAHint:
    def test_the_levels_in_order(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                # the second level before the first: refused by the agent, sre is not run
                status, answer = await take(h, rln, level=2)
                assert status == 409 and answer['error'] == "the hints of a question are taken in order"
                assert hint_calls(h) == [] and log_of(h, rln) == []
                # the first
                status, answer = await take(h, rln, level=1)
                assert status == 200, answer
                assert {k: answer[k] for k in ('ok', 'question', 'level', 'levels', 'revealed')} == {
                    'ok': True, 'question': TEXT_HASH, 'level': 1, 'levels': 2, 'revealed': True}
                assert hint_calls(h) == [(['--user', 'hint', '--', rln, TEXT_HASH, '1'], 'alice', True)]
                # the project of the answer has its text, in the colours of a hint, and not the next one
                asked = question(answer['project'])
                assert (asked['hints'], asked['hints_used']) == (2, 1)
                assert f'class="{HINT_CLASS}"' in asked['description_html'] and FIRST in asked['description_html']
                assert SECRET not in json.dumps(answer)
                assert counts(answer['project'])[FORM_HASH] == (1, 0)
                # and so has every later answer
                text = await answer_of(h, rln)
                assert FIRST in text and SECRET not in text
                # the same level again: nothing is taken (a second click)
                status, answer = await take(h, rln, level=1)
                assert status == 200 and answer['revealed'] is False and answer['level'] == 1
                assert [e[hints_log.LEVEL] for e in log_of(h, rln)] == [1]
                # the second
                status, answer = await take(h, rln, level=2)
                assert status == 200 and answer['revealed'] is True
                assert SECRET in question(answer['project'])['description_html']
                assert counts(await view_of(h, rln)) == {TEXT_HASH: (2, 2), FORM_HASH: (1, 0)}
                assert [(e[hints_log.QUESTION], e[hints_log.LEVEL]) for e in log_of(h, rln)] == [
                    (TEXT_HASH, 1), (TEXT_HASH, 2)]
                # there is no third
                status, answer = await take(h, rln, level=3)
                assert status == 404 and len(hint_calls(h)) == 3
        run(go())

    def test_the_hint_of_a_form(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                before = json.dumps(question(await view_of(h, rln), FORM_HASH))
                assert mock_sre.HINT_FORM_FR not in before
                status, answer = await take(h, rln, question_hash=FORM_HASH)
                assert status == 200 and answer['levels'] == 1
                form = question(answer['project'], FORM_HASH)
                texts = ''.join(chunk.get('html', '') for chunk in form['chunks'])
                assert mock_sre.HINT_FORM_FR in texts and HINT_CLASS in texts
                assert [chunk['name'] for chunk in form['chunks'] if chunk['type'] == 'field'] == ['ip', 'ok']
                assert counts(answer['project']) == {TEXT_HASH: (2, 0), FORM_HASH: (1, 1)}
        run(go())

    @pytest.mark.parametrize('body, status', [
        (None, 400), ([], 400), ({}, 400), ({'question': TEXT_HASH}, 400), ({'level': 1}, 400),
        ({'question': TEXT_HASH, 'level': '1'}, 400), ({'question': TEXT_HASH, 'level': True}, 400),
        ({'question': 7, 'level': 1}, 400), ({'question': TEXT_HASH, 'level': 0}, 404),
        ({'question': 'x' * 64, 'level': 1}, 404),
    ])
    def test_requests_that_name_no_hint(self, tmp_path, body, status):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                kwargs = {'data': b'not json'} if body is None else {'json': body}
                resp = await h.client.post(f'/v1/projects/{rln}/hints', headers=headers(), **kwargs)
                assert resp.status == status, await resp.text()
                assert hint_calls(h) == [] and log_of(h, rln) == []
        run(go())

    def test_the_pages_of_the_project_are_told_at_once(self, tmp_path):
        async def go():
            # a tick every 30 s: the event of the hint is not the one of a tick
            async with Harness(tmp_path, mock_env=HINTS, poll_interval=30) as h:
                rln = await h.started()
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                other = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers(PROF_NOVIEW))
                assert (await take(h, rln))[0] == 200
                event = await receive_event(ws, EVENT_INFO, timeout=5)
                assert counts(event['project'])[TEXT_HASH] == (2, 1)
                assert FIRST in question(event['project'])['description_html']
                # the instructor looking at the project reads it in their language
                told = await receive_event(other, EVENT_INFO, timeout=5)
                assert mock_sre.HINT_FIRST in question(told['project'])['description_html']
                assert SECRET not in json.dumps(event) + json.dumps(told)
                await ws.close()
                await other.close()
        run(go())

    def test_two_requests_at_once_take_one_level(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                answers = await asyncio.gather(take(h, rln), take(h, rln))
                assert [status for status, _ in answers] == [200, 200]
                assert sorted(answer['revealed'] for _, answer in answers) == [False, True]
                assert [e[hints_log.LEVEL] for e in log_of(h, rln)] == [1]
                # two levels asked at once: the second waits for the first, then is the next one
                answers = await asyncio.gather(take(h, rln, question_hash=FORM_HASH), take(h, rln, level=2))
                assert [status for status, _ in answers] == [200, 200]
                assert counts(await view_of(h, rln)) == {TEXT_HASH: (2, 2), FORM_HASH: (1, 1)}
        run(go())

    def test_the_next_level_asked_while_a_level_is_being_taken(self, tmp_path):
        """Two pages of the project, a click in each: the second request waits for the first one,
        then takes the level after it.  Looked at before the first one ended it would be a level
        beyond the next one, which is refused."""
        async def go():
            async with Harness(tmp_path, mock_env=HINTS, poll_interval=30) as h:
                rln = await h.started()
                project = h.agent.registry.require(rln)
                first = asyncio.ensure_future(take(h, rln))
                for _ in range(1000):                   # until the first one runs its `sre hint`
                    if project.hints_lock.locked():
                        break
                    await asyncio.sleep(0.005)
                assert project.hints_lock.locked() and not first.done()
                status, answer = await take(h, rln, level=2)
                assert (await first)[0] == 200
                assert status == 200 and answer['revealed'] is True, answer
                assert [e[hints_log.LEVEL] for e in log_of(h, rln)] == [1, 2]
        run(go())

    def test_a_level_taken_outside_the_agent_a_moment_ago(self, tmp_path):
        """The student took the first level in the Qt GUI of the host; their page of the web site
        asks for the second one before the agent has looked at the project again (a tick every
        30 s here): what the project holds is read when the hint is asked for."""
        async def go():
            async with Harness(tmp_path, mock_env=HINTS, poll_interval=30) as h:
                rln = await h.started()
                project = h.agent.registry.require(rln)
                taken_outside_the_agent(h, rln)
                assert hints_log.of_info(project.info) == (3, 0)        # what the agent knew
                status, answer = await take(h, rln, level=2)
                assert status == 200 and answer['revealed'] is True, answer
                assert SECRET in question(answer['project'])['description_html']
                status, answer = await take(h, rln, level=1)
                assert status == 200 and answer['revealed'] is False
                assert [e[hints_log.LEVEL] for e in log_of(h, rln)] == [1, 2]
        run(go())

    def test_a_command_that_fails(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env={**HINTS, 'MOCK_FAIL': 'hint'}) as h:
                rln = await h.started()
                status, answer = await take(h, rln)
                assert status == 502 and mock_sre.MOCK_FAILURE_MESSAGE in answer['error']
                assert counts(await view_of(h, rln))[TEXT_HASH] == (2, 0) and log_of(h, rln) == []
        run(go())

    def test_a_hint_is_an_action_of_the_student(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                project = h.agent.registry.require(rln)
                project.last_action_at = None
                # an instructor who tries is not the student acting
                assert (await take(h, rln, identity=PROF))[0] == 403 and project.last_action_at is None
                assert (await take(h, rln))[0] == 200
                assert project.last_action_at is not None
        run(go())


class TestWhoTakesAHint:
    def test_the_students_of_the_project(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                # another student
                status, answer = await take(h, rln, identity=BOB)
                assert status == 403
                # an instructor looking at the project of a student, whatever their view
                for prof in (PROF, PROF_NOVIEW):
                    status, answer = await take(h, rln, identity=prof)
                    assert status == 403 and answer['error'] == "the hints of a project are taken by its student"
                # who watches a presentation of it (relayed under the presenter's identity)
                status, answer = await take(h, rln, identity=ALICE.as_spectator())
                assert status == 403 and answer['error'] == "the hints of a project are taken by its student"
                assert hint_calls(h) == [] and log_of(h, rln) == []
                # a student the owner shares the project with: as the owner would
                status, answer = await take(h, rln, identity=PARTNER)
                assert status == 200 and answer['revealed'] is True
                assert hint_calls(h) == [(['--user', 'hint', '--', rln, TEXT_HASH, '1'], 'alice', True)]
                # the partner reads it, and the owner too
                assert mock_sre.HINT_FIRST in question(answer['project'])['description_html']
                assert counts(await view_of(h, rln))[TEXT_HASH] == (2, 1)
        run(go())

    def test_an_instructor_in_a_project_of_their_own(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started(PROF_NOVIEW)
                status, answer = await take(h, rln, identity=PROF_NOVIEW)
                assert status == 200 and answer['revealed'] is True
                assert hint_calls(h) == [(['--user', 'hint', '--', rln, TEXT_HASH, '1'], 'prof', True)]
        run(go())

    def test_during_an_exam_and_not_after_it(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started(ALICE, exam=exam_body(start=-10, end=3, eval_interval=0))
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                # while the exam runs: whether its lab has hints is the choice of the lab
                status, answer = await take(h, rln)
                assert status == 200 and answer['revealed'] is True
                event = await receive_event(ws, EVENT_EXAM, timeout=10)
                assert event['ended'] is True
                status, answer = await take(h, rln, level=2)
                assert status == 409 and answer['error'] == "the exam is over"
                assert [e[hints_log.LEVEL] for e in log_of(h, rln)] == [1]
                await ws.close()
        run(go())


class TestTheInstructorView:
    """A debug or instructor-mode project holds every level in its info.json, as it holds the
    instructor texts: they are drawn for who is shown the instructor texts, and for nobody else."""

    @pytest.mark.parametrize('mode', ['debug_project', 'instructor_mode'])
    def test_every_level_with_the_view_and_none_without(self, tmp_path, mode):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started(PROF_NOVIEW, **{mode: True})
                shown = await answer_of(h, rln, PROF)
                assert mock_sre.HINT_FIRST in shown and SECRET in shown and mock_sre.HINT_FORM in shown
                # the counts are still those of the project: nothing was taken
                assert counts(json.loads(shown)['project']) == {TEXT_HASH: (2, 0), FORM_HASH: (1, 0)}
                hidden = await answer_of(h, rln, PROF_NOVIEW)
                assert not any(hint in hidden for hint in EVERY_HINT)
                # the audience of a presentation reads what the presenter's page shows
                assert SECRET in await answer_of(h, rln, PROF.as_spectator())
                watched = await answer_of(h, rln, PROF_NOVIEW.as_spectator())
                assert not any(hint in watched for hint in EVERY_HINT)
                # the owner takes a level: the page without the view shows that one
                assert (await take(h, rln, identity=PROF_NOVIEW))[0] == 200
                hidden = await answer_of(h, rln, PROF_NOVIEW)
                assert mock_sre.HINT_FIRST in hidden and SECRET not in hidden
        run(go())

    def test_the_view_shows_nothing_more_of_a_student_project(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                # (a student with the instructor view is no identity: Identity refuses it)
                for identity in (PROF, PROF_NOVIEW, ALICE.as_spectator()):
                    text = await answer_of(h, rln, identity)
                    assert not any(hint in text for hint in EVERY_HINT), identity
        run(go())

    def test_a_student_is_never_shown_the_levels_a_file_holds(self):
        """Whatever info.json holds: the text of a level above those taken is rendered for the
        instructor view alone."""
        from SRE.instructor_text import hint
        info = {'debug_project': True, 'questions': [{
            'question_hash': 'q', 'title': 't', 'question_type': 1,
            'description': 'Statement.' + hint('\n\nFIRST-LEVEL') + hint('\n\nSECOND-LEVEL', level=2),
            params.info_hints_keyword: 2, params.info_hints_used_keyword: 1}]}
        for identity in (ALICE, BOB.as_participant(), PROF_NOVIEW, PROF_NOVIEW.as_spectator()):
            html = sanitise(info, identity)['questions'][0]['description_html']
            assert 'FIRST-LEVEL' in html and 'SECOND-LEVEL' not in html, identity
        assert 'SECOND-LEVEL' in sanitise(info, PROF)['questions'][0]['description_html']
        # a file that is no debug project gives its levels to nobody
        info['debug_project'] = False
        assert 'SECOND-LEVEL' not in sanitise(info, PROF)['questions'][0]['description_html']

    def test_a_lab_that_ignores_its_hints(self):
        """`no_hints = True`: the info.json of an instructor's project keeps the texts in the
        descriptions and tells no count.  Nothing is offered and nothing can be asked; the texts
        are rendered for the instructor view alone."""
        from SRE.instructor_text import hint
        info = {'debug_project': True, 'questions': [{
            'question_hash': 'q', 'title': 't', 'question_type': 1,
            'description': 'Statement.' + hint('\n\nFIRST-LEVEL') + hint('\n\nSECOND-LEVEL', level=2)}]}
        shown = sanitise(info, PROF)
        assert 'FIRST-LEVEL' in shown['questions'][0]['description_html']
        assert 'SECOND-LEVEL' in shown['questions'][0]['description_html']
        for identity in (PROF, PROF_NOVIEW, PROF.as_spectator(), PROF_NOVIEW.as_spectator()):
            view = sanitise(info, identity)
            assert params.info_hints_keyword not in view['questions'][0], identity
            assert params.info_hints_used_keyword not in view['questions'][0], identity
            assert view['hints_text_html'] == '', identity
        for identity in (PROF_NOVIEW, PROF_NOVIEW.as_spectator()):
            html = sanitise(info, identity)['questions'][0]['description_html']
            assert 'Statement.' in html and 'FIRST-LEVEL' not in html and 'SECOND-LEVEL' not in html, identity
        with pytest.raises(AccessError) as refused:
            access.check_hint(info, 'q', 1)
        assert refused.value.status == 404


class TestWhatTheInstructorsAreTold:
    def test_the_rows_of_the_watch_page(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()

                async def row() -> dict:
                    rows = await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json()
                    return next(r for r in rows if r['running_lab_name'] == rln)
                assert (await row())['hints'] == {'used': 0, 'levels': 3}
                project = h.agent.registry.require(rln)
                project.last_activity = stamp = recently_active()
                for level, question_hash in ((1, TEXT_HASH), (2, TEXT_HASH), (1, FORM_HASH)):
                    assert (await take(h, rln, level=level, question_hash=question_hash))[0] == 200
                assert (await row())['hints'] == {'used': 3, 'levels': 3}
                assert project.last_activity > stamp
                # the student's own list does not carry the key
                own = await (await h.client.get('/v1/projects', headers=headers())).json()
                assert own and 'hints' not in own[0]
        run(go())

    def test_the_last_archived_evaluation(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                assert (await take(h, rln))[0] == 200
                assert (await take(h, rln, question_hash=FORM_HASH))[0] == 200
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                data = await (await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF))).json()
                taken = data['hints']
                assert [(e['question'], e['title'], e['level'], e['levels']) for e in taken] == [
                    (TEXT_HASH, 'Gateway of m1', 1, 2), (FORM_HASH, 'Addressing plan', 1, 1)]
                assert all(e['at'] for e in taken)
                # the titles in the language of who asks
                french = PROF.__class__(login='prof', role='instructor', language='fr')
                data = await (await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(french))).json()
                assert [e['title'] for e in data['hints']] == ['Passerelle de m1', "Plan d'adressage"]
                # the records the portal collects carry the list of the archive
                records = (await (await h.client.get('/v1/archives', headers=headers(None))).json())['archives']
                assert [(e['question'], e['level']) for e in records[-1]['hints']] == [(TEXT_HASH, 1), (FORM_HASH, 1)]
        run(go())

    def test_an_evaluation_without_hint_taken_and_a_lab_without_hints(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                data = await (await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF))).json()
                assert data['hints'] == []
            async with Harness(tmp_path / 'plain') as h:
                rln = await h.started()
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                data = await (await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF))).json()
                assert data['hints'] is None
                records = (await (await h.client.get('/v1/archives', headers=headers(None))).json())['archives']
                assert 'hints' not in records[-1]
        run(go())


# -- a lab whose hints cost points -----------------------------------------------------------------

COSTLY = {'MOCK_HINTS': '1', 'MOCK_HINT_PENALTIES': '1'}
NBSP = '\u00a0'
LOCALE = str(Path(__file__).parent.parent / 'locale')


def with_catalogs(h) -> None:
    """The agent of the harness has no catalog (its fixed texts are the English ones): give it
    those of the tree, as a real agent has."""
    h.agent.localedirs = [LOCALE]


def texts_of(rows: list, kind: str = 'element') -> list:
    return [[c['text'] for c in r['cells']] for r in rows if r['kind'] == kind]


class TestTheCostOfAHint:
    """The stub lab with ``MOCK_HINT_PENALTIES``: the hints of the text question remove 10 then
    20 % of *Default route of m1* (2 points) in a self-evaluation, 20 then 50 % in an evaluation
    by the instructor; the hint of the form half a point of *Address of m2* (1.5 of 3)."""

    def test_the_cost_beside_the_button_in_the_language_of_who_reads(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                with_catalogs(h)
                view = await view_of(h, rln)
                assert question(view)['hint_cost'] == (
                    f"Pénalité avec cet indice : -10{NBSP}% des points de cette question en auto-évaluation, "
                    f"-20{NBSP}% des points de cette question lors d'une évaluation par l'enseignant")
                assert question(view, FORM_HASH)['hint_cost'] == (
                    "Pénalité avec cet indice : -0.5 sur les points de cette question")
                # the costs themselves are not sent: the text is made here
                assert not any(params.info_hint_costs_keyword in q for q in view['questions'])
                english = await view_of(h, rln, PROF)
                assert question(english)['hint_cost'] == (
                    "Penalty with this hint: -10% of the points of this question in a self-evaluation, "
                    "-20% of the points of this question in an evaluation by the instructor")
                german = PROF.__class__(login='prof', role='instructor', language='de')
                assert question(await view_of(h, rln, german), FORM_HASH)['hint_cost'] == (
                    "Abzug mit diesem Hinweis: -0.5 auf die Punkte dieser Frage")
        run(go())

    def test_the_cost_follows_the_levels_taken(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                with_catalogs(h)
                status, answer = await take(h, rln, level=1)
                assert status == 200
                assert question(answer['project'])['hint_cost'] == (
                    f"Pénalité avec cet indice : -20{NBSP}% des points de cette question en auto-évaluation, "
                    f"-50{NBSP}% des points de cette question lors d'une évaluation par l'enseignant "
                    f"(actuellement : -10{NBSP}% des points de cette question en auto-évaluation, "
                    f"-20{NBSP}% des points de cette question lors d'une évaluation par l'enseignant)")
                status, answer = await take(h, rln, level=2)
                assert status == 200
                assert question(answer['project'])['hint_cost'] == (
                    f"Pénalité des indices pris : -20{NBSP}% des points de cette question en auto-évaluation, "
                    f"-50{NBSP}% des points de cette question lors d'une évaluation par l'enseignant")
                # the other question is where it was
                assert question(await view_of(h, rln), FORM_HASH)['hint_cost'] == (
                    "Pénalité avec cet indice : -0.5 sur les points de cette question")
        run(go())

    def test_a_lab_whose_hints_are_free_says_nothing(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                assert (await take(h, rln))[0] == 200
                view = await view_of(h, rln)
                assert counts(view) == {TEXT_HASH: (2, 1), FORM_HASH: (1, 0)}
                assert not any('hint_cost' in q for q in view['questions'])
        run(go())

    @pytest.mark.parametrize('costs', [None, 'x', {}, {'self': 'x'}, {'self': [[['percent', 10, 1]]]},
                                       {'self': [[['other', 10, 1]], []]}])
    def test_costs_that_cannot_be_read_give_no_text(self, costs):
        info = {'questions': [{'question_hash': 'q', 'question_type': 1, 'title': 'Q', 'description': 'q',
                               params.info_hints_keyword: 2, params.info_hints_used_keyword: 0,
                               params.info_hint_costs_keyword: costs}]}
        (found,) = sanitise(info, ALICE)['questions']
        assert 'hint_cost' not in found and found['hints'] == 2

    def test_the_text_without_a_translator_is_english(self):
        info = {'questions': [{'question_hash': 'q', 'question_type': 1, 'title': 'Q', 'description': 'q',
                               params.info_hints_keyword: 1, params.info_hints_used_keyword: 0,
                               params.info_hint_costs_keyword: {'exo': [[['points', 1, 2]]]}}]}
        (found,) = sanitise(info, ALICE)['questions']
        assert found['hint_cost'] == (
            "Penalty with this hint: nothing in a self-evaluation, -1 on each of the 2 graded elements of this "
            "question in an evaluation by the instructor")
        # a question without hints never has one, whatever the file says
        info['questions'][0][params.info_hints_keyword] = 0
        assert 'hint_cost' not in sanitise(info, ALICE)['questions'][0]

    def test_the_self_evaluation_shows_the_penalties_of_its_scope(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                with_catalogs(h)
                # no hint taken: the columns are there, the final grades are the grades
                data = await (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).json()
                assert data['header'] == ['Élément', 'Points', 'Indices', 'Points finaux', 'Points max']
                assert texts_of(data['rows']) == [
                    ['Default route of m1', '2', '', '2', '2'], ['Address of m2', '1.5', '', '1.5', '3'],
                    ['IPv6 route of m1', '1', '', '1', '1 (Bonus)']]
                for level, question_hash in ((1, TEXT_HASH), (2, TEXT_HASH), (1, FORM_HASH)):
                    assert (await take(h, rln, level=level, question_hash=question_hash))[0] == 200
                data = await (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).json()
                assert texts_of(data['rows']) == [
                    ['Default route of m1', '2', '-20%', '1.6', '2'], ['Address of m2', '1.5', '-0.5', '1', '3'],
                    ['IPv6 route of m1', '1', '', '1', '1 (Bonus)']]
                assert texts_of(data['rows'], 'part_total') == [
                    ['Total pour Routage entre lan et dmz', '3.5', '-0.9', '2.6', '5']]
                assert texts_of(data['rows'], 'total') == [['Total', '4.5', '-0.9', '3.6', '5']]
                assert texts_of(data['rows'], 'mark') == [['Note', '', '', '14.4 / 20', '']]
                assert data['result']['mark'] == 14.4
        run(go())

    def test_the_evaluation_of_an_instructor_shows_those_of_theirs(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                for level, question_hash in ((1, TEXT_HASH), (2, TEXT_HASH), (1, FORM_HASH)):
                    assert (await take(h, rln, level=level, question_hash=question_hash))[0] == 200
                data = await (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers(PROF))).json()
                assert data['header'] == ['Element', 'Grade', 'Hints', 'Final grade', 'Max grade']
                assert texts_of(data['rows']) == [
                    ['Default route of m1', '2', '-50%', '1', '2'], ['Address of m2', '1.5', '-0.5', '1', '3'],
                    ['IPv6 route of m1', '1', '', '1', '1 (Bonus)']]
                assert texts_of(data['rows'], 'total') == [['Total', '4.5', '-1.5', '3', '5']]
                assert texts_of(data['rows'], 'mark') == [['Mark', '', '', '12.0 / 20', '']]
        run(go())

    def test_the_last_archived_evaluation(self, tmp_path):
        """What an instructor reads of the project of a student: the archive, hence the
        penalties of an evaluation by the instructor, whoever ran the evaluation."""
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                assert (await take(h, rln))[0] == 200
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                data = await (await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF))).json()
                assert data['header'] == ['Element', 'Grade', 'Hints', 'Final grade', 'Max grade']
                assert texts_of(data['rows']) == [
                    ['Default route of m1', '2', '-20%', '1.6', '2'], ['Address of m2', '1.5', '', '1.5', '3'],
                    ['IPv6 route of m1', '1', '', '1', '1 (Bonus)']]
                assert texts_of(data['rows'], 'total') == [['Total', '4.5', '-0.4', '4.1', '5']]
                assert (data['grade'], data['max_grade'], data['mark']) == (4.1, 5, 16.4)
                # the records the portal collects keep the penalty of each element
                records = (await (await h.client.get('/v1/archives', headers=headers(None))).json())['archives']
                found = {e['title']: e.get(params.hint_penalty_keyword) for e in records[-1]['elements']}
                assert found['Default route of m1'] == {
                    'self': {'kind': 'percent', 'value': 10, 'points': 0.2},
                    'exo': {'kind': 'percent', 'value': 20, 'points': 0.4}}
                assert found['Address of m2'] == {'self': {'kind': 'points', 'value': 0, 'points': 0},
                                                  'exo': {'kind': 'points', 'value': 0, 'points': 0}}
                assert found['IPv6 route of m1'] is None
                assert records[-1]['grade'] == 4.1
        run(go())

    def test_the_nine_columns_of_a_debug_project(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started(PROF_NOVIEW, debug_project=True)
                for level in (1, 2):
                    assert (await take(h, rln, level=level, identity=PROF_NOVIEW))[0] == 200
                data = await (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers(PROF_NOVIEW))).json()
                assert data['header'] == ['Element', 'Scope', 'self Grade', 'self Hints', 'self Final', 'exo Grade',
                                          'exo Hints', 'exo Final', 'Max grade']
                assert texts_of(data['rows'])[0] == ['Default route of m1', 'both', '2', '-20%', '1.6', '2', '-50%',
                                                     '1', '2']
                assert texts_of(data['rows'], 'total_self') == [['Total (self)', '', '4.5', '-0.4', '4.1', '', '', '', '5']]
                assert texts_of(data['rows'], 'total_exo') == [['Total (exo)', '', '', '', '', '4.5', '-1', '3.5', '5']]
                with_catalogs(h)
                german = PROF_NOVIEW.__class__(login='prof', role='instructor', language='de')
                data = await (await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(german))).json()
                assert data['header'] == ['Element', 'Bereich', 'Punkte (selbst)', 'Hinweise (selbst)',
                                          'Endpunkte (selbst)', 'Punkte (exo)', 'Hinweise (exo)', 'Endpunkte (exo)',
                                          'Max. Punkte']
        run(go())

    def test_a_lab_whose_hints_are_free_has_the_table_of_before(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=HINTS) as h:
                rln = await h.started()
                assert (await take(h, rln))[0] == 200
                data = await (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).json()
                assert data['header'] == ['Element', 'Grade', 'Max grade']
                assert texts_of(data['rows'])[0] == ['Default route of m1', '2', '2']
                assert not any(params.hint_penalty_keyword in e for e in data['result']['grades'])
                data = await (await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF))).json()
                assert data['header'] == ['Element', 'Grade', 'Max grade']
        run(go())


# -- a lab that wrote the text shown beside the button of its hints --------------------------------

WORDED = {**COSTLY, 'MOCK_HINT_MESSAGES': '1'}


def one_question(messages, costs=None, levels=2, taken=0) -> dict:
    """An info.json with one question that has hints, and what it tells of their text."""
    q = {'question_hash': 'q', 'question_type': 1, 'title': 'Q', 'description': 'q',
         params.info_hints_keyword: levels, params.info_hints_used_keyword: taken,
         params.info_hint_messages_keyword: messages}
    if costs is not None:
        q[params.info_hint_costs_keyword] = costs
    return {'questions': [q]}


TWENTY_THEN_FORTY = {'self': [[['percent', 20, 1]], [['percent', 40, 1]]],
                     'exo': [[['percent', 20, 1]], [['percent', 40, 1]]]}


class TestTheMessageOfALab:
    """The stub lab with ``MOCK_HINT_MESSAGES``: its two messages for the hints of the text
    question (the words of the cost: another percentage in a self-evaluation than in the
    instructor's) and the one its form question gives itself (the amount alone, in points)."""

    def test_the_message_beside_the_button_in_the_language_of_who_reads(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=WORDED) as h:
                rln = await h.started()
                with_catalogs(h)
                view = await view_of(h, rln)
                assert question(view)['hint_cost'] == (
                    f"Avant de prendre cet indice : -10{NBSP}% des points de cette question en auto-évaluation, "
                    f"-20{NBSP}% des points de cette question lors d'une évaluation par l'enseignant.")
                assert question(view, FORM_HASH)['hint_cost'] == "Pénalité de cet indice, en points : 0.5."
                english = await view_of(h, rln, PROF)
                assert question(english)['hint_cost'] == (
                    "Before you take this hint: -10% of the points of this question in a self-evaluation, "
                    "-20% of the points of this question in an evaluation by the instructor.")
                assert question(english, FORM_HASH)['hint_cost'] == "Penalty of this hint, in points: 0.5."
                # a language the lab did not write: its words, the fixed ones as the site writes them
                german = PROF.__class__(login='prof', role='instructor', language='de')
                assert question(await view_of(h, rln, german))['hint_cost'] == (
                    f"Before you take this hint: -10{NBSP}% der Punkte dieser Frage bei einer Selbstbewertung, "
                    f"-20{NBSP}% der Punkte dieser Frage bei einer Bewertung durch die Lehrkraft.")
        run(go())

    def test_the_message_follows_the_levels_taken(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=WORDED) as h:
                rln = await h.started()
                with_catalogs(h)
                status, answer = await take(h, rln, level=1)
                assert status == 200
                assert question(answer['project'])['hint_cost'] == (
                    f"Indice 2 sur 2 : -20{NBSP}% des points de cette question en auto-évaluation, "
                    f"-50{NBSP}% des points de cette question lors d'une évaluation par l'enseignant. "
                    f"Jusqu'ici : -10{NBSP}% des points de cette question en auto-évaluation, "
                    f"-20{NBSP}% des points de cette question lors d'une évaluation par l'enseignant.")
                # every level taken: the sentence of a lab without messages
                status, answer = await take(h, rln, level=2)
                assert status == 200
                assert question(answer['project'])['hint_cost'] == (
                    f"Pénalité des indices pris : -20{NBSP}% des points de cette question en auto-évaluation, "
                    f"-50{NBSP}% des points de cette question lors d'une évaluation par l'enseignant")
                assert question(await view_of(h, rln), FORM_HASH)['hint_cost'] == (
                    "Pénalité de cet indice, en points : 0.5.")
        run(go())

    def test_the_messages_themselves_are_not_sent(self, tmp_path):
        """A browser is sent the finished sentence: neither the messages of info.json, with
        their placeholders and their other languages, nor the costs."""
        async def go():
            async with Harness(tmp_path, mock_env=WORDED) as h:
                rln = await h.started()
                for identity in (ALICE, PROF):
                    sent = await answer_of(h, rln, identity)
                    assert params.info_hint_messages_keyword not in sent
                    assert params.info_hint_costs_keyword not in sent
                    for placeholder in ('{cost}', '{now}', '{penalty}', '{level}', '{levels}'):
                        assert placeholder not in sent
                # the reader of English is sent no French message
                assert 'Avant de prendre' not in await answer_of(h, rln, PROF)
        run(go())

    def test_the_view_of_a_lab_without_messages_is_the_one_of_before(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                plain = await view_of(h, await h.started())
            async with Harness(tmp_path / 'worded', mock_env=WORDED) as h:
                worded = await view_of(h, await h.started())
            assert [sorted(q) for q in plain['questions']] == [sorted(q) for q in worded['questions']]
            assert question(plain)['hint_cost'].startswith("Penalty with this hint: -10% of the points")
            assert question(plain, FORM_HASH)['hint_cost'] == (
                "Penalty with this hint: -0.5 on the grade of this question")
        run(go())

    def test_a_message_for_hints_that_are_free(self):
        (found,) = sanitise(one_question([{'en': "This hint is free."}], levels=1), ALICE)['questions']
        assert found['hint_cost'] == "This hint is free."
        # ... and nothing once it is taken
        (found,) = sanitise(one_question([{'en': "This hint is free."}], levels=1, taken=1), ALICE)['questions']
        assert 'hint_cost' not in found

    def test_the_amount_alone(self):
        info = one_question([{'en': "From {penalty_now} to {penalty} ({level}/{levels})."}] * 2, TWENTY_THEN_FORTY,
                            taken=1)
        assert sanitise(info, ALICE)['questions'][0]['hint_cost'] == "From 20% to 40% (2/2)."

    def test_a_level_without_message_reads_the_usual_sentence(self):
        info = one_question([None, {'en': "Then {penalty}."}], TWENTY_THEN_FORTY)
        assert sanitise(info, ALICE)['questions'][0]['hint_cost'] == (
            "Penalty with this hint: -20% of the points of this question")

    @pytest.mark.parametrize('messages', [None, 'x', 3, {}, [], [3], ['text'], [{'en': 3}], [{3: 'a'}],
                                          [{'en': 'x' * 401}]])
    def test_messages_that_cannot_be_read_give_the_usual_sentence(self, messages):
        (found,) = sanitise(one_question(messages, TWENTY_THEN_FORTY), ALICE)['questions']
        assert found['hint_cost'] == "Penalty with this hint: -20% of the points of this question"
        (found,) = sanitise(one_question(messages), ALICE)['questions']
        assert 'hint_cost' not in found and found['hints'] == 2

    def test_a_message_is_sent_as_the_text_it_is(self):
        """No markup of a lab is turned into a page: the text is sent as it is written, and the
        pages put it in a text node."""
        written = "<img src=x onerror=alert(1)> **{penalty}** & more"
        (found,) = sanitise(one_question([{'en': written}] * 2, TWENTY_THEN_FORTY), ALICE)['questions']
        assert found['hint_cost'] == "<img src=x onerror=alert(1)> **20%** & more"

    def test_a_question_without_hints_never_has_one(self):
        info = one_question([{'en': "A message."}], levels=0)
        assert 'hint_cost' not in sanitise(info, ALICE)['questions'][0]

    def test_an_instructor_reads_the_message_without_any_fragment(self):
        """A fragment left in a file (the grading object strips them) is shown to nobody, the
        reader of a debug project included."""
        from SRE.instructor_text import hint as hint_text
        info = one_question([{'en': "Cost: {penalty}." + hint_text(" SECRET-IN-A-MESSAGE")}] * 2, TWENTY_THEN_FORTY)
        info['debug_project'] = True
        for identity in (ALICE, PROF):
            (found,) = sanitise(info, identity)['questions']
            assert found['hint_cost'] == "Cost: 20%."


# -- what the last evaluation would have given without any hint ------------------------------------

#: the two keys of the summary of an evaluation (the instructor's scope)
WITHOUT_HINTS = {'grade_without_hints': 4.5, 'mark_without_hints': 18.0}
#: ... and the four of the record the portal collects
RECORD_WITHOUT_HINTS = {**WITHOUT_HINTS, 'self_grade_without_hints': 4.5, 'self_mark_without_hints': 18.0}
LAB_OF_THE_STUB = 'sre@dhcp.py'


def without(mapping) -> dict:
    return {key: value for key, value in (mapping or {}).items() if 'without_hints' in key}


async def text_of(response) -> str:
    return f"{response.status} {await response.text()}"


class TestTheGradeWithoutHints:
    """The stub lab with ``MOCK_HINT_PENALTIES``: 4.5 of 5 obtained, of which the hints remove
    points.  The archive of an evaluation tells the total and the mark without any hint (4.5,
    18 of 20); the agent passes them on with the summary of the evaluation, which it sends to
    instructors alone."""

    async def watch_row(self, h, rln) -> dict:
        rows = await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json()
        return next(r for r in rows if r['running_lab_name'] == rln)

    def test_the_three_answers_the_instructors_get(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                # no evaluation yet: no summary, nothing to tell
                assert (await self.watch_row(h, rln))['last_eval'] is None
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                # no hint taken: told all the same (the lab has hints that cost), equal to the grade
                last = (await self.watch_row(h, rln))['last_eval']
                assert without(last) == WITHOUT_HINTS and (last['grade'], last['mark']) == (4.5, 18.0)
                for level, question_hash in ((1, TEXT_HASH), (2, TEXT_HASH), (1, FORM_HASH)):
                    assert (await take(h, rln, level=level, question_hash=question_hash))[0] == 200
                await asyncio.sleep(1.1)                    # another second: another archive name
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                # the rows of the Watch page: the grade after the hints, and the one without them
                last = (await self.watch_row(h, rln))['last_eval']
                assert (last['grade'], last['max_grade'], last['mark'], last['maximum_mark']) == (3.0, 5.0, 12.0, 20.0)
                assert without(last) == WITHOUT_HINTS
                # the last archived evaluation of the project
                data = await (await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF))).json()
                assert without(data) == WITHOUT_HINTS and (data['grade'], data['mark']) == (3.0, 12.0)
                assert texts_of(data['rows'], 'total') == [['Total', '4.5', '-1.5', '3', '5']]
                # the evaluations of the lab (the lab summary)
                rows = await (await h.client.get(f'/v1/evaluations?lab={LAB_OF_THE_STUB}', headers=headers(PROF))).json()
                (row,) = [r for r in rows if r['running_lab_name'] == rln]
                assert without(row['last_eval']) == WITHOUT_HINTS and row['last_eval']['grade'] == 3.0
                assert without(row) == {} and not any(without(e) for e in row['elements'])
        run(go())

    def test_the_record_the_portal_collects(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started()
                assert (await take(h, rln))[0] == 200
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                records = (await (await h.client.get('/v1/archives', headers=headers(None))).json())['archives']
                assert without(records[-1]) == RECORD_WITHOUT_HINTS
                assert (records[-1]['grade'], records[-1]['self_grade']) == (4.1, 4.3)
        run(go())

    def test_a_lab_whose_hints_are_free_tells_nothing(self, tmp_path):
        """Free hints, and no hints at all: the answers of before, without any of the keys."""
        async def go():
            for name, env in (('free', HINTS), ('plain', None)):
                async with Harness(tmp_path / name, mock_env=env) as h:
                    rln = await h.started()
                    if env:
                        assert (await take(h, rln))[0] == 200
                    assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                    last = (await self.watch_row(h, rln))['last_eval']
                    assert last['grade'] == 4.5 and without(last) == {}
                    assert list(last) == ['eval_date', 'age_s', 'grade', 'max_grade', 'mark', 'maximum_mark',
                                          'errors', 'warnings', 'auto_eval_count', 'answers_updated_at', 'archive']
                    seen = [await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF)),
                            await h.client.get(f'/v1/evaluations?lab={LAB_OF_THE_STUB}', headers=headers(PROF)),
                            await h.client.get('/v1/archives', headers=headers(None))]
                    for response in seen:
                        assert response.status == 200 and 'without_hints' not in await response.text()
        run(go())

    def test_nothing_a_student_is_sent_tells_it(self, tmp_path):
        """The owner of the project: its list, its page, the answer of its self-evaluations and
        every event of its socket hold none of the keys nor their names; the answers that hold
        them are refused."""
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY, poll_interval=0.05) as h:
                rln = await h.started()
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                sent = []
                for level, question_hash in ((1, TEXT_HASH), (2, TEXT_HASH), (1, FORM_HASH)):
                    response = await h.client.post(f'/v1/projects/{rln}/hints', headers=headers(),
                                                   json={'question': question_hash, 'level': level})
                    sent.append(await text_of(response))
                response = await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())
                assert response.status == 200
                sent.append(await text_of(response))
                # the archive of that evaluation does tell it: the instructors' row has the keys
                assert without((await self.watch_row(h, rln))['last_eval']) == WITHOUT_HINTS
                for path in ('/v1/projects', f'/v1/projects/{rln}', f'/v1/projects/{rln}/answers'):
                    response = await h.client.get(path, headers=headers())
                    assert response.status in (200, 404, 405), path
                    sent.append(await text_of(response))
                sent.extend(json.dumps(event) for event in await events_of(ws, 1.0))
                await ws.close()
                assert len(sent) > 8 and any('"evaluated"' in text for text in sent)
                for text in sent:
                    assert 'without_hints' not in text and 'without hints' not in text.lower(), text[:300]
                # what holds them is the instructors'
                for path in (f'/v1/projects/{rln}/evaluation', '/v1/projects?all=1',
                             f'/v1/evaluations?lab={LAB_OF_THE_STUB}'):
                    response = await h.client.get(path, headers=headers())
                    assert response.status == 403, path
                    assert 'without_hints' not in await response.text()
                # ... and the collector's, which goes by the token of the portal alone: a browser
                # has none, and the portal relays that route to nobody
                response = await h.client.get('/v1/archives')
                assert response.status == 401 and 'without_hints' not in await response.text()
        run(go())

    def test_a_participant_of_a_shared_project_is_sent_none_either(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY, poll_interval=0.05) as h:
                rln = await h.started()
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers(PARTNER))
                assert (await take(h, rln, identity=PARTNER))[0] == 200
                response = await h.client.post(f'/v1/projects/{rln}/eval', headers=headers(PARTNER))
                assert response.status == 200
                sent = [await text_of(response), await text_of(await h.client.get(f'/v1/projects/{rln}',
                                                                                 headers=headers(PARTNER)))]
                sent.extend(json.dumps(event) for event in await events_of(ws, 1.0))
                await ws.close()
                assert all('without_hints' not in text for text in sent) and len(sent) > 3
                assert (await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PARTNER))).status == 403
        run(go())

    def test_the_self_evaluation_of_an_instructor_in_their_own_project(self, tmp_path):
        """The answer of an evaluation is the result `sre eval` prints and the table: it never
        holds the keys, for an instructor either (they read them on the Watch page)."""
        async def go():
            async with Harness(tmp_path, mock_env=COSTLY) as h:
                rln = await h.started(PROF_NOVIEW)
                assert (await take(h, rln, identity=PROF_NOVIEW))[0] == 200
                response = await h.client.post(f'/v1/projects/{rln}/eval', headers=headers(PROF_NOVIEW))
                assert response.status == 200 and 'without_hints' not in await response.text()
                assert without((await self.watch_row(h, rln))['last_eval']) == WITHOUT_HINTS
        run(go())
