"""The hints of a lab through the portal (``sreweb.portal``): ``POST /api/projects/{host}/{rln}/hints``
relayed to the agent for the students of a project — its owner, a student it is shared with —
and for nobody else; who asks is checked before what is asked; the question and the level in the
access log; the text of a level in no answer of the portal before it is taken, whoever asks.
The real portal in front of a real agent on the fake sre of tests/mock_sre.py (``MOCK_HINTS``)."""
import json

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import mock_sre                                                 # noqa: E402
import test_web_portal as P                                     # noqa: E402  (the harness of the portal)
import test_web_presentation as T                               # noqa: E402
import test_web_sharing as S                                    # noqa: E402
from test_agent_api import FORM_HASH, TEXT_HASH, receive_event  # noqa: E402
from sreweb.portal import routes as RT                          # noqa: E402
from sreweb.portal.accesslog import parse_line, EVENTS, PROJECT_EVENTS   # noqa: E402

run = T.run
ALICE, BOB, CAROL, PROF = S.A_ALICE, S.A_BOB, S.A_CAROL, S.A_PROF
SECRET = mock_sre.HINT_SECRET
EVERY_HINT = (mock_sre.HINT_FIRST, mock_sre.HINT_FIRST_FR, mock_sre.HINT_SECRET, mock_sre.HINT_FORM,
              mock_sre.HINT_FORM_FR)


def harness(tmp_path, **mock_env):
    web_over = {**P.PROXY_OVER, 'sharing': {'allowed': 'yes-by-default'},
                'limits': {'start_interval': 0, 'eval_interval': 0},
                'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False},
                'admin': {'state_file': str(tmp_path / 'pool.json')}}
    return P.Harness(tmp_path, auth_mode='proxy', web_over=web_over, host_over={'max_projects': 9},
                     mock_env={'MOCK_SRE_LOG': str(tmp_path / 'mock.log'), 'MOCK_HINTS': '1', **mock_env})


async def take(h, rln, user, level=1, question=TEXT_HASH, **kwargs) -> tuple:
    return await S.call(h, 'POST', S.base_of(rln) + '/hints', user, json={'question': question, 'level': level},
                        **kwargs)


def hint_calls(tmp_path) -> list:
    return [(entry['argv'], entry['username']) for entry in S.calls(tmp_path) if 'hint' in entry['argv'][:2]]


def description(answer: dict, question: str = TEXT_HASH) -> str:
    return next(q for q in answer['project']['questions'] if q['question_hash'] == question)['description_html']


class TestTheRoute:
    def test_the_owner_takes_the_levels(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                rln = await T.start_project(h, ALICE)
                base = S.base_of(rln)
                ws = await h.client.ws_connect(base + '/events', headers=ALICE)
                status, before = await S.call(h, 'GET', base, ALICE)
                assert status == 200 and not any(hint in json.dumps(before) for hint in EVERY_HINT)
                status, answer = await take(h, rln, ALICE)
                assert status == 200, answer
                assert (answer['ok'], answer['question'], answer['level'], answer['levels'], answer['revealed']) == \
                    (True, TEXT_HASH, 1, 2, True)
                assert mock_sre.HINT_FIRST in description(answer) and SECRET not in json.dumps(answer)
                event = await receive_event(ws, 'info')
                assert mock_sre.HINT_FIRST in description(event) and SECRET not in json.dumps(event)
                # the levels in order, each once
                assert (await take(h, rln, ALICE, level=1))[1]['revealed'] is False
                status, answer = await take(h, rln, ALICE, level=2)
                assert status == 200 and SECRET in description(answer)
                status, answer = await take(h, rln, ALICE, level=3)
                assert status == 404 and answer['error'] == "this question has no such hint"
                status, answer = await take(h, rln, ALICE, question=FORM_HASH, level=2)
                assert status == 404
                assert [argv[-2:] for argv, _ in hint_calls(tmp_path)] == [[TEXT_HASH, '1'], [TEXT_HASH, '1'],
                                                                           [TEXT_HASH, '2']]
                await ws.close()
        run(go())

    def test_a_level_out_of_order_is_refused(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                rln = await T.start_project(h, ALICE)
                status, answer = await take(h, rln, ALICE, level=2)
                assert status == 409 and answer['error'] == "the hints of a question are taken in order"
                assert hint_calls(tmp_path) == []
        run(go())

    @pytest.mark.parametrize('body', [
        None, [], 'text', {}, {'question': TEXT_HASH}, {'level': 1}, {'question': '', 'level': 1},
        {'question': 7, 'level': 1}, {'question': 'x' * (RT.MAX_HINT_QUESTION + 1), 'level': 1},
        {'question': TEXT_HASH, 'level': '1'}, {'question': TEXT_HASH, 'level': 1.5},
        {'question': TEXT_HASH, 'level': True}, {'question': TEXT_HASH, 'level': 0},
        {'question': TEXT_HASH, 'level': -1}, {'question': TEXT_HASH, 'level': RT.MAX_HINT_LEVEL + 1},
    ])
    def test_a_body_that_names_no_hint_is_not_relayed(self, tmp_path, body):
        async def go():
            async with harness(tmp_path) as h:
                rln = await T.start_project(h, ALICE)
                asked, relayed = [], h.portal.relay.json

                async def spy(host, identity, method, path, **kwargs):
                    asked.append(path)
                    return await relayed(host, identity, method, path, **kwargs)
                h.portal.relay.json = spy
                kwargs = {'data': b'{not json'} if body is None else {'json': body}
                status, answer = await S.call(h, 'POST', S.base_of(rln) + '/hints', ALICE, **kwargs)
                assert status == 400, answer
                assert asked == [] and hint_calls(tmp_path) == []
                # somebody who is not on the project is told so, whatever the body
                status, answer = await S.call(h, 'POST', S.base_of(rln) + '/hints', CAROL, **kwargs)
                assert status == 403 and answer['error'] == "not your project"
        run(go())

    def test_the_largest_question_and_level_are_relayed(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                rln = await T.start_project(h, ALICE)
                status, answer = await take(h, rln, ALICE, question='x' * RT.MAX_HINT_QUESTION, level=RT.MAX_HINT_LEVEL)
                assert status == 404 and answer['error'] == "unknown question"      # the agent's word
        run(go())

    def test_the_question_and_the_level_are_all_that_is_relayed(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                rln = await T.start_project(h, ALICE)
                sent, relayed = [], h.portal.relay.json

                async def spy(host, identity, method, path, **kwargs):
                    if path.endswith('/hints'):
                        sent.append(kwargs.get('json'))
                    return await relayed(host, identity, method, path, **kwargs)
                h.portal.relay.json = spy
                body = {'question': TEXT_HASH, 'level': 1, 'owner': 'bob', 'view': 'instructor', 'levels': [1, 2]}
                status, answer = await S.call(h, 'POST', S.base_of(rln) + '/hints', ALICE, json=body)
                assert status == 200 and answer['revealed'] is True
                assert sent == [{'question': TEXT_HASH, 'level': 1}]
        run(go())

    def test_the_request_needs_the_header_of_the_pages(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                rln = await T.start_project(h, ALICE)
                resp = await h.client.post(S.base_of(rln) + '/hints', json={'question': TEXT_HASH, 'level': 1},
                                           headers=ALICE)
                assert resp.status == 403
                resp = await h.client.post(S.base_of(rln) + '/hints', json={'question': TEXT_HASH, 'level': 1})
                assert resp.status in (401, 403)
                assert hint_calls(tmp_path) == []
        run(go())

    def test_the_route_is_one_of_the_students_of_a_project(self):
        route = ('POST', '/api/projects/{host}/{rln}/hints')
        assert route in RT.PARTICIPANT_ROUTES and route not in RT.SPECTATOR_ROUTES
        assert RT.MAX_HINT_LEVEL == 99 and RT.MAX_HINT_QUESTION == 128


class TestWho:
    def test_a_participant_takes_a_hint_as_the_owner_would(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                rln = await T.start_project(h, ALICE)
                assert (await take(h, rln, BOB))[0] == 403
                await S.share(h, rln)
                await S.join(h, rln, BOB)
                status, answer = await take(h, rln, BOB)
                assert status == 200 and answer['revealed'] is True
                assert mock_sre.HINT_FIRST in description(answer) and SECRET not in json.dumps(answer)
                assert [username for _, username in hint_calls(tmp_path)] == ['alice']
                # the owner reads it too
                status, view = await S.call(h, 'GET', S.base_of(rln), ALICE)
                assert mock_sre.HINT_FIRST in description(view)
                # a student who is not on the project: nothing
                assert (await take(h, rln, CAROL, level=2))[0] == 403
                assert len(hint_calls(tmp_path)) == 1
        run(go())

    def test_an_instructor_reads_the_levels_taken_and_takes_none(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                rln = await T.start_project(h, ALICE)
                for query in ('', '?view=instructor'):
                    status, answer = await S.call(h, 'POST', S.base_of(rln) + '/hints' + query, PROF,
                                                  json={'question': TEXT_HASH, 'level': 1})
                    assert status == 403 and answer['error'] == "the hints of a project are taken by its student"
                    status, view = await S.call(h, 'GET', S.base_of(rln) + query, PROF)
                    assert status == 200 and not any(hint in json.dumps(view) for hint in EVERY_HINT)
                assert hint_calls(tmp_path) == []
                assert (await take(h, rln, ALICE))[0] == 200
                status, view = await S.call(h, 'GET', S.base_of(rln) + '?view=instructor', PROF)
                assert mock_sre.HINT_FIRST in description(view) and SECRET not in json.dumps(view)
                # the Watch page counts them
                status, watch = await S.call(h, 'GET', '/api/watch', PROF)
                row = next(r for r in watch if r['running_lab_name'] == rln)
                assert row['hints'] == {'used': 1, 'levels': 3}
                assert SECRET not in json.dumps(watch)
        run(go())

    def test_the_audience_of_a_presentation_takes_none(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                rln = await T.start_project(h, PROF)          # a project of the instructor's own, presented
                pid = (await T.present(h, PROF, rln, ['bob']))['id']
                for button in (False, True):                  # a plain project: the button shows nothing more
                    resp = await h.client.put(f'/api/presentations/{pid}/view', json={'view': {'instructorView': button}},
                                              headers={**PROF, **P.CSRF})
                    assert resp.status == 204
                    # bob watches: the page of the project, not its hints
                    status, view = await S.call(h, 'GET', S.base_of(rln), BOB)
                    assert status == 200 and not any(hint in json.dumps(view) for hint in EVERY_HINT)
                    status, answer = await take(h, rln, BOB)
                    assert status == 403 and answer['error'] == "not your project"
                assert hint_calls(tmp_path) == []
                # what the presenter takes in their own project, the audience reads
                status, answer = await take(h, rln, PROF)
                assert status == 200 and answer['revealed'] is True
                status, view = await S.call(h, 'GET', S.base_of(rln), BOB)
                assert mock_sre.HINT_FIRST in description(view) and SECRET not in json.dumps(view)
                assert (await take(h, rln, BOB, level=2))[0] == 403
                assert [username for _, username in hint_calls(tmp_path)] == ['prof']
        run(go())

    def test_a_debug_project_shows_its_levels_to_the_instructor_view_alone(self, tmp_path):
        """info.json of a debug project holds every level, as it holds the instructor texts: the
        instructor view shows them, to the audience of a presentation too while the presenter's
        *Instructor mode* button is on, and to nobody otherwise."""
        async def go():
            async with harness(tmp_path) as h:
                rln = await T.start_project(h, PROF, debug_project=True)
                base = S.base_of(rln)
                pid = (await T.present(h, PROF, rln, ['bob']))['id']
                status, plain = await S.call(h, 'GET', base, PROF)
                assert not any(hint in json.dumps(plain) for hint in EVERY_HINT)
                status, shown = await S.call(h, 'GET', base + '?view=instructor', PROF)
                assert SECRET in description(shown) and mock_sre.HINT_FORM in json.dumps(shown)
                for button in (False, True):
                    resp = await h.client.put(f'/api/presentations/{pid}/view', json={'view': {'instructorView': button}},
                                              headers={**PROF, **P.CSRF})
                    assert resp.status == 204
                    status, theirs = await S.call(h, 'GET', base, BOB)
                    assert status == 200 and (SECRET in json.dumps(theirs)) is button
                    # bob's own word for the view changes nothing
                    status, theirs = await S.call(h, 'GET', base + '?view=instructor', BOB)
                    assert (SECRET in json.dumps(theirs)) is button
                    assert (await take(h, rln, BOB))[0] == 403
        run(go())


class TestTheAccessLog:
    def test_the_event_and_its_fields(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                rln = await T.start_project(h, ALICE)
                await take(h, rln, ALICE)
                await take(h, rln, ALICE, level=3)
                await take(h, rln, PROF)
                await S.call(h, 'POST', S.base_of(rln) + '/hints', ALICE, json={'level': 1})
                return rln

        rln = run(go())
        lines = [parse_line(line) for line in (tmp_path / 'access.log').read_text().splitlines()]
        hints = [line for line in lines if line['event'] == 'hint']
        assert [(l['login'], l['host'], l['rln'], l.get('question'), l.get('level'), l['status']) for l in hints] == [
            ('alice', 'a01', rln, TEXT_HASH, '1', '200'),
            ('alice', 'a01', rln, TEXT_HASH, '3', '404'),
            ('prof', 'a01', rln, TEXT_HASH, '1', '403'),
            ('alice', 'a01', rln, None, None, '400'),
        ]

    def test_it_is_an_event_of_a_project(self):
        assert EVENTS[('POST', '/api/projects/{host}/{rln}/hints')] == 'hint'
        assert 'hint' in PROJECT_EVENTS


class TestTheArchives:
    def test_the_hints_taken_are_in_the_last_evaluation_and_in_the_collected_record(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                rln = await T.start_project(h, ALICE)
                base = S.base_of(rln)
                assert (await take(h, rln, ALICE))[0] == 200
                assert (await take(h, rln, ALICE, question=FORM_HASH))[0] == 200
                status, _ = await S.call(h, 'POST', base + '/eval', ALICE)
                assert status == 200
                # the student is not served the archive, the instructor is
                assert (await S.call(h, 'GET', base + '/evaluation', ALICE))[0] == 403
                status, data = await S.call(h, 'GET', base + '/evaluation', PROF)
                assert status == 200
                assert [(e['question'], e['title'], e['level'], e['levels']) for e in data['hints']] == [
                    (TEXT_HASH, 'Gateway of m1', 1, 2), (FORM_HASH, 'Addressing plan', 1, 1)]
        run(go())


# -- what an evaluation would have given without any hint ------------------------------------------

COSTLY = {'MOCK_HINT_PENALTIES': '1'}
WITHOUT_HINTS = {'grade_without_hints': 4.5, 'mark_without_hints': 18.0}


def without(mapping) -> dict:
    return {key: value for key, value in (mapping or {}).items() if 'without_hints' in key}


class TestTheGradeWithoutHints:
    """A lab whose hints cost points: the portal passes on, to the instructors, what the last
    evaluation of a project would have given without any hint (the Watch rows, the last
    archived evaluation, the evaluations of a lab); a student is sent none of it."""

    def test_the_instructors_are_told_and_the_students_are_not(self, tmp_path):
        async def go():
            async with harness(tmp_path, **COSTLY) as h:
                rln = await T.start_project(h, ALICE)
                base = S.base_of(rln)
                for level, question in ((1, TEXT_HASH), (2, TEXT_HASH), (1, FORM_HASH)):
                    assert (await take(h, rln, ALICE, level=level, question=question))[0] == 200
                status, result = await S.call(h, 'POST', base + '/eval', ALICE)
                assert status == 200 and 'without_hints' not in json.dumps(result)
                # the instructors: the row of the Watch page ...
                status, watch = await S.call(h, 'GET', '/api/watch', PROF)
                row = next(r for r in watch if r['running_lab_name'] == rln)
                assert status == 200 and without(row['last_eval']) == WITHOUT_HINTS
                assert (row['last_eval']['grade'], row['last_eval']['mark']) == (3.0, 12.0)
                # ... the last archived evaluation of the project and the evaluations of its lab
                status, data = await S.call(h, 'GET', base + '/evaluation', PROF)
                assert status == 200 and without(data) == WITHOUT_HINTS
                status, rows = await S.call(h, 'GET', f"/api/watch/evaluations?lab={row['canonical_lab']}", PROF)
                assert status == 200 and [without(r['last_eval']) for r in rows] == [WITHOUT_HINTS]
                # the student, owner of the project: what their pages ask holds none
                for path in ('/api/projects', base, '/api/me', '/api/labs'):
                    status, answer = await S.call(h, 'GET', path, ALICE)
                    assert status == 200 and 'without_hints' not in json.dumps(answer), path
                # ... and what holds them is refused
                for path in ('/api/watch', base + '/evaluation',
                             f"/api/watch/evaluations?lab={row['canonical_lab']}", '/api/archives'):
                    status, answer = await S.call(h, 'GET', path, ALICE)
                    assert status == 403 and 'without_hints' not in json.dumps(answer), path
                # another student, a stranger to the project
                for path in (base, base + '/evaluation', '/api/watch'):
                    status, answer = await S.call(h, 'GET', path, BOB)
                    assert status == 403 and 'without_hints' not in json.dumps(answer), path
        run(go())

    def test_the_events_of_the_project_tell_none(self, tmp_path):
        async def go():
            async with harness(tmp_path, **COSTLY) as h:
                rln = await T.start_project(h, ALICE)
                base = S.base_of(rln)
                ws = await h.client.ws_connect(base + '/events', headers=ALICE)
                assert (await take(h, rln, ALICE))[0] == 200
                assert (await S.call(h, 'POST', base + '/eval', ALICE))[0] == 200
                event = await receive_event(ws, 'evaluated', timeout=5)
                assert event == {'t': 'evaluated'}
                await ws.close()
        run(go())

    def test_a_student_watching_a_presentation_is_sent_none(self, tmp_path):
        """The audience shows the table of the presenter's page; the last archived evaluation,
        which holds the two figures, is not among what the portal relays for a spectator."""
        async def go():
            async with harness(tmp_path, **COSTLY) as h:
                rln = await T.start_project(h, PROF)          # a project of the instructor's own, presented
                base = S.base_of(rln)
                assert (await take(h, rln, PROF))[0] == 200
                assert (await S.call(h, 'POST', base + '/eval', PROF))[0] == 200
                status, data = await S.call(h, 'GET', base + '/evaluation', PROF)
                assert status == 200 and without(data) == WITHOUT_HINTS
                await T.present(h, PROF, rln, ['bob'])
                status, view = await S.call(h, 'GET', base, BOB)
                assert status == 200 and 'without_hints' not in json.dumps(view)
                status, answer = await S.call(h, 'GET', base + '/evaluation', BOB)
                assert status == 403 and answer['error'] == "not your project"
                assert ('GET', '/api/projects/{host}/{rln}/evaluation') not in RT.SPECTATOR_ROUTES
                assert ('GET', '/api/projects/{host}/{rln}/evaluation') not in RT.PARTICIPANT_ROUTES
        run(go())

    def test_a_lab_whose_hints_are_free_tells_nothing(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                rln = await T.start_project(h, ALICE)
                assert (await take(h, rln, ALICE))[0] == 200
                assert (await S.call(h, 'POST', S.base_of(rln) + '/eval', ALICE))[0] == 200
                status, watch = await S.call(h, 'GET', '/api/watch', PROF)
                assert status == 200 and 'without_hints' not in json.dumps(watch)
                assert next(r for r in watch if r['running_lab_name'] == rln)['last_eval']['grade'] == 4.5
                status, data = await S.call(h, 'GET', S.base_of(rln) + '/evaluation', PROF)
                assert status == 200 and 'without_hints' not in json.dumps(data)
        run(go())
