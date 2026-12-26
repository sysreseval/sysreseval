"""The parameters the script of a lab adjusted when a project started (`adjust_parameters`), on the
web site: the record each archive of such a project holds is passed on to the instructors with
the summary of an evaluation (the rows of the Watch page, the last archived evaluation of a
project, the evaluations of a lab) and to the collector of the portal; nothing a student is sent
holds it, nor its name, whatever they ask and whoever they are in the project.

The fake sre of tests/mock_sre.py behind a real agent (the first class) and behind the real
portal in front of that agent (the second), its stub lab given such a script by
``MOCK_ADJUSTED_PARAMETERS``: every project then keeps ``STUB_ADJUSTED`` and each of its archives
has it, so the record is there during the whole session of the student."""
import asyncio
import json

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import mock_sre                                                 # noqa: E402
import test_web_portal as P                                     # noqa: E402  (the harness of the portal)
import test_web_presentation as T                               # noqa: E402
import test_web_sharing as S                                    # noqa: E402
from SRE import params                                          # noqa: E402
from sreweb.portal import routes as RT                          # noqa: E402
from test_agent_api import (Harness, headers, ALICE, BOB, PROF, PROF_NOVIEW, TEXT_HASH, FORM_HASH,   # noqa: E402
                            events_of, run)

KEY = 'adjusted_parameters'
ADJUSTED = mock_sre.STUB_ADJUSTED
#: the stub lab with the script, and with hints besides (a student then has one more route)
ADJUSTING = {'MOCK_ADJUSTED_PARAMETERS': '1', 'MOCK_HINTS': '1'}
PARTNER = BOB.as_participant()
LAB_OF_THE_STUB = 'sre@dhcp.py'
#: what only the record holds: its name, the names of what it adjusts, its flavor, its script
ITS_WORDS = (KEY, 'max_hint_level', 'no_mark_on_self_grade', mock_sre.STUB_ADJUSTED_SECRET,
             mock_sre.STUB_ADJUSTED_SCRIPT, 'adjust')


def told_in(text: str) -> list:
    """The words of the record found in *text* (what was sent to somebody)."""
    return [word for word in ITS_WORDS if word in text]


async def text_of(response) -> str:
    return f"{response.status} {await response.text()}"


def test_the_names():
    assert KEY == params.archive_adjusted_parameters_keyword
    assert set(ADJUSTED) == {'attributes', 'flavor', 'script'}


class TestTheAgent:
    async def watch_row(self, h, rln) -> dict:
        rows = await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json()
        return next(r for r in rows if r['running_lab_name'] == rln)

    def test_the_three_answers_the_instructors_get(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=ADJUSTING) as h:
                rln = await h.started()
                # no evaluation yet: no summary, hence nothing told (the record is in the archives)
                row = await self.watch_row(h, rln)
                assert row['last_eval'] is None and not told_in(json.dumps(row))
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                # the rows of the Watch page
                last = (await self.watch_row(h, rln))['last_eval']
                assert last[KEY] == ADJUSTED and last['grade'] == 4.5
                # the last archived evaluation of the project
                data = await (await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF))).json()
                assert data[KEY] == ADJUSTED and data['grade'] == 4.5 and data['rows']
                # the evaluations of the lab (the lab summary)
                rows = await (await h.client.get(f'/v1/evaluations?lab={LAB_OF_THE_STUB}', headers=headers(PROF))).json()
                (row,) = [r for r in rows if r['running_lab_name'] == rln]
                assert row['last_eval'][KEY] == ADJUSTED
                assert KEY not in row and not any(KEY in element for element in row['elements'])
        run(go())

    def test_the_record_the_portal_collects(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=ADJUSTING) as h:
                rln = await h.started()
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                records = (await (await h.client.get('/v1/archives', headers=headers(None))).json())['archives']
                assert records[-1][KEY] == ADJUSTED and records[-1]['running_lab_name'] == rln
        run(go())

    def test_a_project_the_script_adjusted_nothing_for(self, tmp_path):
        """No script, or one that returned nothing: the answers of before, without the key."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_HINTS': '1'}) as h:
                rln = await h.started()
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                last = (await self.watch_row(h, rln))['last_eval']
                assert list(last) == ['eval_date', 'age_s', 'grade', 'max_grade', 'mark', 'maximum_mark',
                                      'errors', 'warnings', 'auto_eval_count', 'answers_updated_at', 'archive']
                seen = [await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF)),
                        await h.client.get(f'/v1/evaluations?lab={LAB_OF_THE_STUB}', headers=headers(PROF)),
                        await h.client.get('/v1/archives', headers=headers(None))]
                for response in seen:
                    assert response.status == 200 and KEY not in await response.text()
        run(go())

    def test_nothing_a_student_is_sent_tells_it(self, tmp_path):
        """The owner of the project: its list, its page, its hints, the answer of its
        self-evaluations and every event of its socket hold nothing of the record nor its
        name; the answers that hold it are refused."""
        async def go():
            async with Harness(tmp_path, mock_env=ADJUSTING, poll_interval=0.05) as h:
                rln = await h.started()
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                sent = []
                for level, question_hash in ((1, TEXT_HASH), (2, TEXT_HASH), (1, FORM_HASH)):
                    response = await h.client.post(f'/v1/projects/{rln}/hints', headers=headers(),
                                                   json={'question': question_hash, 'level': level})
                    sent.append(await text_of(response))
                response = await h.client.put(f'/v1/projects/{rln}/answers', headers=headers(),
                                              json={'answers': {TEXT_HASH: '10.0.0.254'}})
                sent.append(await text_of(response))
                response = await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())
                assert response.status == 200
                sent.append(await text_of(response))
                # the archive of that evaluation does tell it: the instructors' row has the record
                assert (await self.watch_row(h, rln))['last_eval'][KEY] == ADJUSTED
                for path in ('/v1/projects', f'/v1/projects/{rln}', f'/v1/projects/{rln}/schema.svg', '/v1/labs',
                             '/v1/status'):
                    response = await h.client.get(path, headers=headers())
                    assert response.status == 200, path
                    sent.append(await text_of(response))
                response = await h.client.post(f'/v1/projects/{rln}/states/final', headers=headers())
                sent.append(await text_of(response))
                sent.extend(json.dumps(event) for event in await events_of(ws, 1.0))
                await ws.close()
                assert len(sent) > 12 and any('"evaluated"' in text for text in sent)
                for text in sent:
                    assert not told_in(text), text[:300]
                # what holds it is the instructors' ...
                for path in (f'/v1/projects/{rln}/evaluation', '/v1/projects?all=1',
                             f'/v1/evaluations?lab={LAB_OF_THE_STUB}', f'/v1/projects/{rln}/data',
                             f'/v1/projects/{rln}/log'):
                    response = await h.client.get(path, headers=headers())
                    assert response.status == 403, path
                    assert not told_in(await response.text())
                # ... and the collector's, which goes by the token of the portal alone
                response = await h.client.get('/v1/archives')
                assert response.status == 401 and not told_in(await response.text())
        run(go())

    def test_a_participant_of_a_shared_project_is_sent_none_either(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=ADJUSTING, poll_interval=0.05) as h:
                rln = await h.started()
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers(PARTNER))
                response = await h.client.post(f'/v1/projects/{rln}/eval', headers=headers(PARTNER))
                assert response.status == 200
                sent = [await text_of(response),
                        await text_of(await h.client.get(f'/v1/projects/{rln}', headers=headers(PARTNER)))]
                sent.extend(json.dumps(event) for event in await events_of(ws, 1.0))
                await ws.close()
                assert len(sent) > 3 and not [text[:300] for text in sent if told_in(text)]
                assert (await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PARTNER))).status == 403
        run(go())

    def test_another_student_is_refused_everything_of_the_project(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env=ADJUSTING) as h:
                rln = await h.started()
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                for path in (f'/v1/projects/{rln}', f'/v1/projects/{rln}/evaluation'):
                    response = await h.client.get(path, headers=headers(BOB))
                    assert response.status == 403 and not told_in(await response.text()), path
                listed = await h.client.get('/v1/projects', headers=headers(BOB))
                assert listed.status == 200 and await listed.json() == []
        run(go())

    def test_the_page_of_a_project_tells_it_to_nobody(self, tmp_path):
        """The view of a project is made of info.json, where nothing of the record is written:
        an instructor reads it with an evaluation, on the Watch and Archives pages; a debug
        project (every hint, every solution, the Data of the lab) tells it in no tab either."""
        async def go():
            async with Harness(tmp_path, mock_env=ADJUSTING) as h:
                rln = await h.started()
                for identity in (PROF, PROF_NOVIEW):
                    response = await h.client.get(f'/v1/projects/{rln}', headers=headers(identity))
                    assert response.status == 200 and not told_in(await response.text())
                debug = await h.started(PROF, debug_project=True)
                for path in (f'/v1/projects/{debug}', f'/v1/projects/{debug}/data', f'/v1/projects/{debug}/log'):
                    response = await h.client.get(path, headers=headers(PROF))
                    assert response.status == 200, path
                    assert not told_in(await response.text()), path
                # the answer of an evaluation is the result `sre eval` prints and the table
                response = await h.client.post(f'/v1/projects/{debug}/eval', headers=headers(PROF))
                assert response.status == 200 and not told_in(await response.text())
                assert (await self.watch_row(h, debug))['last_eval'][KEY] == ADJUSTED
        run(go())


def harness(tmp_path, **mock_env):
    web_over = {**P.PROXY_OVER, 'sharing': {'allowed': 'yes-by-default'},
                'limits': {'start_interval': 0, 'eval_interval': 0},
                'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False},
                'admin': {'state_file': str(tmp_path / 'pool.json')}}
    return P.Harness(tmp_path, auth_mode='proxy', web_over=web_over, host_over={'max_projects': 9},
                     mock_env={'MOCK_SRE_LOG': str(tmp_path / 'mock.log'), **ADJUSTING, **mock_env})


A_ALICE, A_BOB, A_PROF = S.A_ALICE, S.A_BOB, S.A_PROF


class TestThePortal:
    def test_the_instructors_are_told_and_the_students_are_not(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                rln = await T.start_project(h, A_ALICE)
                base = S.base_of(rln)
                status, result = await S.call(h, 'POST', base + '/eval', A_ALICE)
                assert status == 200 and not told_in(json.dumps(result))
                # the instructors: the row of the Watch page ...
                status, watch = await S.call(h, 'GET', '/api/watch', A_PROF)
                row = next(r for r in watch if r['running_lab_name'] == rln)
                assert status == 200 and row['last_eval'][KEY] == ADJUSTED
                # ... the last archived evaluation of the project and the evaluations of its lab
                status, data = await S.call(h, 'GET', base + '/evaluation', A_PROF)
                assert status == 200 and data[KEY] == ADJUSTED
                status, rows = await S.call(h, 'GET', f"/api/watch/evaluations?lab={row['canonical_lab']}", A_PROF)
                assert status == 200 and [r['last_eval'][KEY] for r in rows] == [ADJUSTED]
                # the student, owner of the project: what their pages ask holds nothing of it
                for path in ('/api/projects', base, '/api/me', '/api/labs'):
                    status, answer = await S.call(h, 'GET', path, A_ALICE)
                    assert status == 200 and not told_in(json.dumps(answer)), path
                # ... and what holds it is refused
                for path in ('/api/watch', base + '/evaluation',
                             f"/api/watch/evaluations?lab={row['canonical_lab']}", '/api/archives', base + '/data'):
                    status, answer = await S.call(h, 'GET', path, A_ALICE)
                    assert status == 403 and not told_in(json.dumps(answer)), path
                # another student, a stranger to the project
                for path in (base, base + '/evaluation', '/api/watch'):
                    status, answer = await S.call(h, 'GET', path, A_BOB)
                    assert status == 403 and not told_in(json.dumps(answer)), path
        run(go())

    def test_the_events_of_the_project_tell_none(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                rln = await T.start_project(h, A_ALICE)
                base = S.base_of(rln)
                ws = await h.client.ws_connect(base + '/events', headers=A_ALICE)
                assert (await S.call(h, 'POST', base + '/hints', A_ALICE,
                                     json={'question': TEXT_HASH, 'level': 1}))[0] == 200
                assert (await S.call(h, 'POST', base + '/eval', A_ALICE))[0] == 200
                await asyncio.sleep(0.5)
                events = [json.dumps(event) for event in await events_of(ws, 1.0)]
                await ws.close()
                assert any('"evaluated"' in text for text in events)
                assert not [text[:300] for text in events if told_in(text)]
        run(go())

    def test_a_student_watching_a_presentation_is_sent_none(self, tmp_path):
        """The audience shows the table of the presenter's page; the last archived evaluation,
        which holds the record, is not among what the portal relays for a spectator."""
        async def go():
            async with harness(tmp_path) as h:
                rln = await T.start_project(h, A_PROF)        # a project of the instructor's own, presented
                base = S.base_of(rln)
                assert (await S.call(h, 'POST', base + '/eval', A_PROF))[0] == 200
                status, data = await S.call(h, 'GET', base + '/evaluation', A_PROF)
                assert status == 200 and data[KEY] == ADJUSTED
                await T.present(h, A_PROF, rln, ['bob'])
                status, view = await S.call(h, 'GET', base, A_BOB)
                assert status == 200 and not told_in(json.dumps(view))
                status, answer = await S.call(h, 'GET', base + '/evaluation', A_BOB)
                assert status == 403 and answer['error'] == "not your project"
                assert ('GET', '/api/projects/{host}/{rln}/evaluation') not in RT.SPECTATOR_ROUTES
                assert ('GET', '/api/projects/{host}/{rln}/evaluation') not in RT.PARTICIPANT_ROUTES
        run(go())

    def test_a_student_a_project_is_shared_with_is_sent_none(self, tmp_path):
        async def go():
            async with harness(tmp_path) as h:
                rln = await T.start_project(h, A_ALICE)
                base = S.base_of(rln)
                await S.share(h, rln)
                await S.join(h, rln, A_BOB)
                status, result = await S.call(h, 'POST', base + '/eval', A_BOB)
                assert status == 200 and not told_in(json.dumps(result))
                status, view = await S.call(h, 'GET', base, A_BOB)
                assert status == 200 and not told_in(json.dumps(view))
                status, answer = await S.call(h, 'GET', base + '/evaluation', A_BOB)
                assert status == 403 and not told_in(json.dumps(answer))
        run(go())
