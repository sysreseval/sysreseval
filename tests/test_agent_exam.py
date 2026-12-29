"""Tests of the exam projects of the agent: the per-project exam the portal programs
(``sreweb.agent.exam``), what the schedulers do with it (the periodic evaluation at its interval,
the cut and the final evaluation at its end, no reaping before), the exam fields of the answers
metadata, and the API (the privileged start with a preset and an exam-only lab, the owner's
refusals, ``PUT`` / ``DELETE …/exam``, the restart of the agent).  Hand-made projects for the
schedulers and the answers (no sre), the fake sre of tests/mock_sre.py behind the API."""
import asyncio
import json
import logging
import os
import subprocess
import sys
import tarfile
import time
from datetime import datetime, timedelta, timezone

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv` (or pip install aiohttp jinja2 aiohttp-jinja2 ldap3 in the venv)")

from SRE import params
from SRE.answers import exam_fields
from sreweb.agent import exam as X
from sreweb.agent.access import AccessError
from sreweb.agent.answers import AnswersStore
from sreweb.agent.registry import Registry, EVENT_EXAM, EVENT_INFO
from sreweb.agent.schedulers import Schedulers, FINAL_EVAL_RETRY
from sreweb.identity import Identity

import test_agent_api as A
import test_agent_registry as R
from test_agent_api import Harness, headers, ALICE, BOB, PROF, receive_event, run, TERMINAL_SUBPROTOCOL

EXAM_LAB = 'sre/_EXAM_/exam1.py'
EXAM_ID = 'exam-7'


def saving(rln: str, when: str) -> list:
    """The evaluation the agent runs on its own for an exam project that is recorded: the
    recordings are saved with it (*when*: ``if-due`` while the exam runs, ``now`` at its end)."""
    return ['eval', '--save-records', when, '--', rln]


def iso(seconds: float, origin: datetime | None = None) -> str:
    """An aware UTC instant *seconds* from now (or from *origin*), whole seconds."""
    base = origin or datetime.now(timezone.utc)
    return (base.replace(microsecond=0) + timedelta(seconds=seconds)).isoformat(timespec='seconds')


def exam_body(start: float = -60, end: float | None = 3600, **over) -> dict:
    # both instants from one reading of the clock: the duration is counted in minutes rounded up,
    # and a second passing between two readings would make it a minute longer
    now = datetime.now(timezone.utc)
    body = {'id': EXAM_ID, 'title': 'Partiel', 'started_at': iso(start, now) if start is not None else None,
            'end_at': iso(end, now) if end is not None else None, 'eval_interval': 60}
    body.update(over)
    return body


def exam_project(pub, exam: dict, **over):
    """A hand-made managed project whose state file carries *exam*."""
    path = R.make_project(pub, **over)
    (pub / 'web-agent' / f'{R.RLN}.json').write_text(json.dumps({'idle_timeout': None, 'exam': exam}))
    return path


class RecordingRunner(R.FakeRunner):
    """A fake runner noting its calls in a shared *order* list too."""

    def __init__(self, order: list, fail=()):
        super().__init__(fail)
        self.order = order

    async def run(self, user, args, **kw):
        self.order.append(args[0])
        return await super().run(user, args, **kw)


class FakeTerminal:
    def __init__(self, order: list):
        self.order = order
        self.closing = False

    async def close(self):
        self.closing = True
        self.order.append('closed')


# ---------------------------------------------------------------------------------------------
# the module
# ---------------------------------------------------------------------------------------------

class TestExamModule:
    def test_parse_normalises_and_validates(self):
        exam, skew = X.parse_exam({'id': 'e1', 'title': 'T', 'started_at': '2026-11-04T09:00:00Z',
                                   'end_at': '2026-11-04T11:30:00+01:00', 'eval_interval': 60})
        assert exam == {'id': 'e1', 'title': 'T', 'started_at': '2026-11-04T09:00:00+00:00',
                        'end_at': '2026-11-04T10:30:00+00:00', 'eval_interval': 60, 'record_sessions': True}
        assert skew is None
        # the clock has not started: no times; a title missing or null is ''
        exam, _ = X.parse_exam({'id': 'e1', 'title': None, 'started_at': None, 'end_at': None})
        assert exam == {'id': 'e1', 'title': '', 'started_at': None, 'end_at': None, 'eval_interval': 0,
                        'record_sessions': True}
        # the skew of the portal's clock
        _, skew = X.parse_exam({'id': 'e1', 'now': iso(10)})
        assert 9 <= skew <= 11
        for bad in [{'id': 'e1', 'started_at': '2026-11-04T09:00:00'},                  # naive
                    {'id': 'e1', 'started_at': 'yesterday'},
                    {'id': 'e1', 'started_at': '2026-11-04T09:00:00Z', 'end_at': '2026-11-04T08:00:00Z'},
                    {'id': 'e1', 'end_at': '2026-11-04T09:00:00Z'},                     # an end alone
                    {'id': 'e1', 'eval_interval': -1}, {'id': 'e1', 'eval_interval': 'x'},
                    {'id': 'e1', 'eval_interval': X.MAX_EVAL_INTERVAL + 1}, {'id': 'e1', 'eval_interval': True},
                    {'id': 'e1', 'record_sessions': 'no'}, {'id': 'e1', 'record_sessions': 0},
                    {'id': 'a b'}, {'id': ''}, {'id': 12}, {'id': 'e1', 'title': 'x' * 201},
                    {'id': 'e1', 'now': '2026-11-04T09:00:00'}, [], 'e1']:
            with pytest.raises(AccessError) as e:
                X.parse_exam(bad)
            assert e.value.status == 400, bad

    def test_when_a_self_evaluation_is_allowed(self):
        now = datetime(2026, 11, 4, 10, tzinfo=timezone.utc).timestamp()
        count = {'max': 2, 'used': 0, 'left': 2}

        def refusal(exam, self_evals=count):
            try:
                X.check_self_eval(exam, self_evals, now)
            except AccessError as e:
                assert e.status == 409
                return e.message
        running = {'started_at': '2026-11-04T09:00:00+00:00', 'end_at': '2026-11-04T10:30:00+00:00'}
        assert refusal(running) is None
        assert refusal(running, None) == "exam in progress"            # the lab allows none
        assert refusal({**running, 'ended_at': '2026-11-04T09:30:00+00:00'}) == "the exam is over"
        # the end is reached, the scheduler has not cut the owner off yet
        assert refusal({**running, 'end_at': '2026-11-04T10:00:00+00:00'}) == "the exam is over"
        assert refusal({'started_at': None, 'end_at': None}) == "the exam has not started"
        # the portal's clock ahead of the host's: what is run now would be counted as before the exam
        assert refusal({**running, 'started_at': '2026-11-04T10:00:05+00:00'}) == "the exam has not started"

    def test_exam_json_data_matches_the_cli(self):
        """The exam fields of the answers (SRE.answers.exam_fields on an exam.json-shaped dict)
        give the remaining time of the exam to the second, whatever the length of the exam."""
        now = datetime.now().replace(microsecond=0)
        origin = now.astimezone(timezone.utc)
        for length in (3600, 90 * 60 + 30, 179):
            exam, _ = X.parse_exam({'id': 'e1', 'started_at': iso(-120, origin), 'end_at': iso(length - 120, origin)})
            data = X.exam_json_data(exam)
            fields = exam_fields(data, now)
            assert fields[params.sysreseval_exam_mode] is True
            assert fields[params.sysreseval_exam_started_at] == exam['started_at']
            assert fields[params.sysreseval_exam_duration] == -(-length // 60)
            assert fields[params.sysreseval_exam_time_remaining] == length - 120 == X.remaining(exam, now.timestamp())
        unstarted, _ = X.parse_exam({'id': 'e1'})
        assert X.exam_json_data(unstarted) == {} and exam_fields({}, now) == {params.sysreseval_exam_mode: True}
        assert X.remaining(unstarted) is None

    def test_load_exam_is_lenient(self):
        stored = {'id': 'e1', 'title': 'T', 'started_at': '2026-11-04T09:00:00+00:00',
                  'end_at': '2026-11-04T10:00:00+00:00', 'eval_interval': 30, 'record_sessions': False,
                  'ended_at': '2026-11-04T10:00:01+00:00', 'final_eval_at': '2026-11-04T10:00:40+00:00'}
        assert X.load_exam(stored) == stored
        assert X.load_exam({**stored, 'ended_at': 'junk', 'final_eval_at': None}) == {
            k: v for k, v in stored.items() if k not in ('ended_at', 'final_eval_at')}
        # the state file of an agent older than the recordings: recorded, as without the key
        older = {k: v for k, v in stored.items() if k != 'record_sessions'}
        assert X.load_exam(older) == {**stored, 'record_sessions': True}
        assert X.load_exam({'id': 'bad id'}) is None and X.load_exam('x') is None and X.load_exam(None) is None

    def test_view_and_predicates(self):
        exam, _ = X.parse_exam(exam_body(start=-60, end=600))
        assert X.view(None) is None
        view = X.view(exam)
        assert view['id'] == EXAM_ID and view['ended'] is False and view['ended_at'] is None
        assert view['final_eval_at'] is None and 598 <= view['remaining'] <= 600
        assert X.is_running(exam) and not X.is_over(exam)
        exam['ended_at'] = X.now_iso()
        assert X.is_over(exam) and X.view(exam)['ended'] is True and X.view(exam)['remaining'] == 0
        assert not X.is_running(exam) and not X.is_running(None)

    def test_recorded(self):
        for over, expected in ({}, True), ({'record_sessions': False}, False), ({'start': None, 'end': None}, True):
            exam, _ = X.parse_exam(exam_body(**over))
            assert X.is_recorded(exam) is expected, over
            assert X.view(exam)['record_sessions'] is exam['record_sessions']
        assert not X.is_recorded(None)
        exam['ended_at'] = X.now_iso()
        assert not X.is_recorded(exam)

    def test_flavor_preset(self):
        assert X.check_flavor_preset('hard_2') == 'hard_2'
        for bad in ('2hard', 'a-b', '', None, 3, 'x y'):
            with pytest.raises(AccessError) as e:
                X.check_flavor_preset(bad)
            assert e.value.status == 400


# ---------------------------------------------------------------------------------------------
# the schedulers
# ---------------------------------------------------------------------------------------------

class TestExamSchedulers:
    def test_exam_interval_wins(self, tmp_pub_dir):
        exam_project(tmp_pub_dir, exam_body(eval_interval=1), eval_interval_without_exam_mode=0)
        reg = R.registry()
        runner = R.FakeRunner()
        sched = Schedulers(reg, runner, exam_mode=lambda: False)

        async def go():
            await reg.tick()
            p = reg.get(R.RLN)
            assert p.exam['id'] == EXAM_ID and p.exam_running and p.next_eval_at is not None
            assert p.to_dict()['exam']['id'] == EXAM_ID
            p.next_eval_at = time.monotonic() - 1
            await reg.tick()
            await asyncio.sleep(0.05)
            assert runner.calls == [('alice', saving(R.RLN, 'if-due'))]
            # the clock of the student not started: no periodic evaluation yet
            p.exam['started_at'] = p.exam['end_at'] = None
            sched.arm(p)
            assert p.next_eval_at is None and Schedulers.eval_interval(p) == 0
        run(go())

    def test_exam_end_cuts_then_evaluates(self, tmp_pub_dir):
        exam_project(tmp_pub_dir, exam_body(end=-1, eval_interval=0))
        reg = R.registry()
        order = []
        runner = RecordingRunner(order)
        evaluated = []

        async def on_exam_ended(project):
            order.append('exam_ended')

        async def on_evaluated(project):
            evaluated.append(project.rln)

        Schedulers(reg, runner, exam_mode=lambda: False, on_evaluated=on_evaluated, on_exam_ended=on_exam_ended)

        async def go():
            await reg.tick()
            p = reg.get(R.RLN)
            p.terminals['t1'] = FakeTerminal(order)
            p.last_activity = time.monotonic() - 1000
            await reg.tick()
            await asyncio.sleep(0.1)
            assert order == ['closed', 'exam_ended', 'eval'] and evaluated == [R.RLN]
            assert p.exam_over and p.exam['final_eval_at'] and p.terminals == {}
            assert p.idle_seconds() < 5                     # the idle clock counts from the end
            state = json.loads((tmp_pub_dir / 'web-agent' / f'{R.RLN}.json').read_text())
            assert state['exam']['ended_at'] == p.exam['ended_at'] and state['exam']['final_eval_at']
            await reg.tick()
            await asyncio.sleep(0.05)
            assert order == ['closed', 'exam_ended', 'eval']   # once
        run(go())

    def test_exam_end_waits_for_the_lock(self, tmp_pub_dir):
        exam_project(tmp_pub_dir, exam_body(end=-1, eval_interval=0))
        reg = R.registry()
        runner = R.FakeRunner()
        Schedulers(reg, runner, exam_mode=lambda: False)

        async def go():
            await reg.tick()
            p = reg.get(R.RLN)
            async with p.lock:                     # an evaluation of the student in flight
                await reg.tick()
                await asyncio.sleep(0.05)
                assert p.exam_over and runner.calls == [] and 'final_eval_at' not in p.exam
            await asyncio.sleep(0.05)
            assert runner.calls == [('alice', saving(R.RLN, 'now'))] and p.exam['final_eval_at']
        run(go())

    def test_failed_final_eval_is_retried(self, tmp_pub_dir):
        exam_project(tmp_pub_dir, exam_body(end=-1, eval_interval=0))
        reg = R.registry()
        runner = R.FakeRunner(fail={'eval'})
        Schedulers(reg, runner, exam_mode=lambda: False)

        async def go():
            await reg.tick()
            p = reg.get(R.RLN)
            await reg.tick()
            await asyncio.sleep(0.05)
            assert p.exam_over and 'final_eval_at' not in p.exam and len(runner.calls) == 1
            assert p.exam_retry_at is not None and p.exam_retry_at - time.monotonic() <= FINAL_EVAL_RETRY
            await reg.tick()
            await asyncio.sleep(0.05)
            assert len(runner.calls) == 1                   # not before the retry delay
            runner.fail.clear()
            p.exam_retry_at = time.monotonic() - 1
            await reg.tick()
            await asyncio.sleep(0.05)
            assert len(runner.calls) == 2 and p.exam['final_eval_at'] and p.exam_retry_at is None
        run(go())

    def test_an_exam_that_is_not_recorded_saves_no_recording(self, tmp_pub_dir):
        exam_project(tmp_pub_dir, exam_body(eval_interval=1, record_sessions=False))
        reg = R.registry()
        runner = R.FakeRunner()
        Schedulers(reg, runner, exam_mode=lambda: False)

        async def go():
            await reg.tick()
            p = reg.get(R.RLN)
            p.next_eval_at = time.monotonic() - 1
            await reg.tick()                                # a periodic evaluation...
            await asyncio.sleep(0.05)
            p.exam['end_at'] = iso(-1)
            await reg.tick()                                # ... and the final one
            await asyncio.sleep(0.05)
            assert p.exam['final_eval_at'] and runner.calls == [('alice', ['eval', '--', R.RLN])] * 2
        run(go())

    def test_never_reaped_before_the_end_and_reaped_after(self, tmp_pub_dir):
        exam_project(tmp_pub_dir, exam_body(end=3600, eval_interval=0))
        reg = R.registry()
        runner = R.FakeRunner()
        Schedulers(reg, runner, exam_mode=lambda: False, default_idle_timeout=10)

        async def go():
            await reg.tick()
            p = reg.get(R.RLN)
            p.last_activity = time.monotonic() - 100
            await reg.tick()
            await asyncio.sleep(0.05)
            assert runner.calls == []                       # running: never
            p.exam['ended_at'] = p.exam['final_eval_at'] = X.now_iso()
            p.last_activity = time.monotonic() - 100
            reg.subscribe(p, lambda e: None, ALICE)        # the owner's page keeps nothing alive now
            await reg.tick()
            await asyncio.sleep(0.05)
            assert runner.calls == [('alice', ['stop', '--', R.RLN])]
        run(go())

    def test_instructor_page_keeps_an_ended_exam_project(self, tmp_pub_dir):
        exam_project(tmp_pub_dir, {**exam_body(end=3600, eval_interval=0), 'ended_at': iso(-100),
                                   'final_eval_at': iso(-90)})
        reg = R.registry()
        runner = R.FakeRunner()
        Schedulers(reg, runner, exam_mode=lambda: False, default_idle_timeout=10)

        async def go():
            await reg.tick()
            p = reg.get(R.RLN)
            p.last_activity = time.monotonic() - 100
            reg.subscribe(p, lambda e: None, PROF)
            await reg.tick()
            await asyncio.sleep(0.05)
            assert runner.calls == []
        run(go())

    def test_close_project_of_an_exam(self, tmp_pub_dir):
        exam_project(tmp_pub_dir, exam_body(end=3600), eval_before_exit=False)
        reg = R.registry()
        runner = R.FakeRunner()
        sched = Schedulers(reg, runner, exam_mode=lambda: False)
        run(reg.tick())
        run(sched.close_project(reg.get(R.RLN)))
        assert runner.calls == [('alice', saving(R.RLN, 'now')), ('alice', ['stop', '--', R.RLN])]   # in progress: evaluated
        import shutil
        shutil.rmtree(tmp_pub_dir / 'projects' / R.RLN)
        exam_project(tmp_pub_dir, {**exam_body(end=-10), 'ended_at': iso(-9), 'final_eval_at': iso(-5)},
                     eval_before_exit=True)
        reg = R.registry()
        runner = R.FakeRunner()
        sched = Schedulers(reg, runner, exam_mode=lambda: False)
        run(reg.tick())
        run(sched.close_project(reg.get(R.RLN)))
        assert runner.calls == [('alice', ['stop', '--', R.RLN])]                                # over: stop only

    def test_restart_after_the_end_evaluates_late(self, tmp_pub_dir):
        """The agent restarted between the end and the final evaluation (the state file holds
        ended_at without final_eval_at): the evaluation runs at the first tick, nothing is cut
        again."""
        exam_project(tmp_pub_dir, {**exam_body(start=-200, end=-100), 'ended_at': iso(-99)})
        reg = R.registry()
        runner = R.FakeRunner()
        ended = []

        async def on_exam_ended(project):
            ended.append(project.rln)

        Schedulers(reg, runner, exam_mode=lambda: False, on_exam_ended=on_exam_ended)

        async def go():
            await reg.tick()
            await asyncio.sleep(0.05)
            p = reg.get(R.RLN)
            assert runner.calls == [('alice', saving(R.RLN, 'now'))] and p.exam['final_eval_at'] and ended == []
        run(go())

    def test_state_file_keeps_the_exam(self, tmp_pub_dir):
        exam = exam_body()
        exam_project(tmp_pub_dir, exam)
        reg = R.registry()
        run(reg.tick())
        p = reg.get(R.RLN)
        p.exam['title'] = 'Changed'
        reg.write_state(p, force=True)
        again = R.registry()
        run(again.tick())
        assert again.get(R.RLN).exam == {**exam, 'title': 'Changed', 'record_sessions': True}
        # an unusable exam in the file: ignored, the project is a plain one
        (tmp_pub_dir / 'web-agent' / f'{R.RLN}.json').write_text(json.dumps({'idle_timeout': None, 'exam': {'id': 'x y'}}))
        third = R.registry()
        run(third.tick())
        assert third.get(R.RLN).exam is None and third.get(R.RLN).managed


# ---------------------------------------------------------------------------------------------
# the answers metadata
# ---------------------------------------------------------------------------------------------

class TestExamAnswers:
    def test_exam_fields_of_an_exam_project(self, tmp_pub_dir):
        exam_project(tmp_pub_dir, exam_body(start=-120, end=3480))
        reg = R.registry()
        store = AnswersStore(reg, hostname='pool1', pub_dir=str(tmp_pub_dir))
        run(reg.tick())
        p = reg.get(R.RLN)
        data = run(store.rewrite(p, ALICE))
        assert data[params.sysreseval_exam_mode] is True and data[params.sysreseval_exam_started_at] == p.exam['started_at']
        assert data[params.sysreseval_exam_duration] == 60 and 3470 <= data[params.sysreseval_exam_time_remaining] <= 3480
        assert data[params.login_keyword] == 'alice' and data[params.fullname_keyword] == 'Alice A'
        # the end moved, to two hours after the start (counted from the start itself: counted
        # from the clock again it was 7201 s after it, hence 121 minutes, whenever a second had
        # passed since the start was written); rewrite_kept keeps the identity and refreshes
        # the exam fields
        p.exam['end_at'] = iso(7200, datetime.fromisoformat(p.exam['started_at']))
        data = run(store.rewrite_kept(p))
        assert data[params.sysreseval_exam_duration] == 120 and data[params.fullname_keyword] == 'Alice A'
        assert data[params.language_keyword] == 'fr'
        # over: nothing remains
        p.exam['ended_at'] = X.now_iso()
        data = run(store.rewrite_kept(p))
        assert data[params.sysreseval_exam_mode] is True and data[params.sysreseval_exam_time_remaining] >= 0
        # the host-wide exam.json wins
        (tmp_pub_dir / params.exam_json_name).write_text(json.dumps({'duration': 5, 'started_at': p.exam['started_at']}))
        assert run(store.rewrite(p, ALICE))[params.sysreseval_exam_duration] == 5

    def test_unstarted_exam_and_plain_project(self, tmp_pub_dir):
        exam_project(tmp_pub_dir, exam_body(start=None, end=None))
        reg = R.registry()
        store = AnswersStore(reg, hostname='pool1', pub_dir=str(tmp_pub_dir))
        run(reg.tick())
        p = reg.get(R.RLN)
        data = run(store.rewrite(p, ALICE))
        assert data[params.sysreseval_exam_mode] is True and params.sysreseval_exam_started_at not in data
        p.exam = None
        assert run(store.rewrite_kept(p))[params.sysreseval_exam_mode] is False


# ---------------------------------------------------------------------------------------------
# the API
# ---------------------------------------------------------------------------------------------

async def terminal_gone(ws, timeout=5.0):
    """Whether a terminal WebSocket got the exit of its session (or a close)."""
    async with asyncio.timeout(timeout):
        while True:
            msg = await ws.receive()
            if msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSING, aiohttp.WSMsgType.CLOSED):
                return True
            if msg.type == aiohttp.WSMsgType.TEXT and json.loads(msg.data).get('t') == 'exit':
                return True


def start_by_hand(h: Harness, lab: str = 'sre/dhcp.py', login: str = 'alice') -> str:
    """A project started outside the agent (the Qt GUI of the student): not managed.  A hidden
    lab (an exam-only one) is not started by a student by its name: its project is the one
    `sre pre-start-exam` makes for them, which the fake sre does not know, so it is started
    by a privileged call in the name of the student (their project, a local one)."""
    hidden = any(affix in part for part in lab.split('/') for affix in params.exam_only_affix)
    env = {'PATH': '/usr/bin:/bin', 'SRE_PUB_DIR': str(h.pub)}
    env.update({'LOGNAME': login} if hidden else {'LOGNAME': 'root', 'SUDO_USER': login, 'USER_USERNAME': login})
    completed = subprocess.run([sys.executable, '-W', 'ignore', str(A.MOCK)] + ([] if hidden else ['--user'])
                               + ['start', lab], capture_output=True, env=env, timeout=60)
    assert completed.returncode == 0, completed.stderr.decode()
    for line in completed.stderr.decode().splitlines():
        event = json.loads(line)
        if event.get('phase') == 'project':
            return event['running_lab_name']
    raise AssertionError("no project created")


class TestOrigin:
    """The origin file of a project (SRE/origin.py, shown by `sre status`): the agent names itself
    in the environment of the sre it runs, a project started outside it is a local one."""

    def test_agent_starts_are_web_and_the_others_local(self, tmp_path):
        def origin_of(h, rln):
            return json.loads((h.pub / 'projects' / rln / params.private_dir_name / params.origin_json_name).read_text())

        async def go():
            async with Harness(tmp_path) as h:
                student = await h.started(ALICE)
                instructor = await h.started(A.PROF_NOVIEW, instructor_mode=True)      # a privileged call
                local = start_by_hand(h, lab='s4/tp_ssh', login='bob')
                assert origin_of(h, student) == {'origin': 'web', 'user': 'alice', 'engine': 'kathara'}
                assert origin_of(h, instructor) == {'origin': 'web', 'user': 'prof', 'engine': 'kathara'}
                assert origin_of(h, local) == {'origin': 'local', 'user': 'bob', 'engine': 'kathara'}
                starts = [entry['env'] for entry in h.entries() if 'start' in entry['argv']]
                assert [env['SRE_ORIGIN'] for env in starts] == ['web', 'web']
        run(go())


class TestExamApi:
    def test_exam_start_is_privileged_with_preset_and_exam_only_lab(self, tmp_path):
        async def go():
            async with Harness(tmp_path, {'MOCK_FLAVOR_FORM': 'x', 'MOCK_FLAVOR_PRESETS': '["hard"]'}) as h:
                lines, result = await h.start(ALICE, lab=EXAM_LAB, exam=exam_body(), flavor='hard', idle_timeout=600)
                assert result['status'] == 'created', result
                rln = result['running_lab_name']
                assert rln.endswith('@@@sre@_EXAM_@exam1.py@@@alice')
                A.privileged_call(h.entries()[-1], ['start', '--set-flavor-name', 'hard', '--', EXAM_LAB], 'alice')
                deploys = [l for l in lines if l.get('phase') == 'deploy' and l.get('status') == 'progress']
                assert len(deploys) == 3 and all('machine' not in l for l in deploys)   # the hidden machines stay hidden
                flavor = json.loads((h.pub / 'projects' / rln / '.private' / 'flavor.json').read_text())
                assert flavor == {'@preset': 'hard'}
                state = json.loads((tmp_path / 'web-agent' / f'{rln}.json').read_text())
                assert state['exam']['id'] == EXAM_ID and state['exam']['started_at'].endswith('+00:00')
                assert state['idle_timeout'] == 600.0
                rows = await (await h.client.get('/v1/projects', headers=headers())).json()
                assert rows[0]['exam']['id'] == EXAM_ID and 3500 < rows[0]['exam']['remaining'] <= 3660
                assert (await (await h.client.get('/v1/status', headers=headers())).json())['exam_projects'] == 1
                # the owner gets the exam-mode tabs, an instructor keeps the Evaluation tab
                view = (await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json())['project']
                assert 'evaluation' not in view['tabs'] and 'apply_config' not in view['tabs']
                assert view['exam']['id'] == EXAM_ID and view['exam']['ended'] is False
                view = (await (await h.client.get(f'/v1/projects/{rln}', headers=headers(PROF))).json())['project']
                assert 'evaluation' in view['tabs'] and 'apply_config' in view['tabs']
                answers = json.loads((h.pub / 'projects' / rln / 'answers' / 'answers.json').read_text())
                assert answers[params.sysreseval_exam_mode] is True and answers[params.sysreseval_exam_duration] == 61
                assert answers[params.login_keyword] == 'alice' and answers[params.fullname_keyword] == 'Alice A'
                # an exam project of a plain lab, without preset, the clock not started yet
                rln2 = await h.started(BOB, exam=exam_body(start=None, end=None))
                A.privileged_call(h.entries()[-1], ['start', '--', 'sre/dhcp.py'], 'bob')
                row = (await (await h.client.get('/v1/projects', headers=headers(BOB))).json())[0]
                assert row['running_lab_name'] == rln2 and row['exam']['remaining'] is None
        run(go())

    def test_only_the_start_of_an_exam_project_says_it_is_one(self, tmp_path):
        """`sre start` of an exam project is a privileged call made for the student: the agent
        tells it so in the environment (the script a lab names to adjust its parameters is then
        told of an exam, and of a start that is no instructor's).  No other start, privileged or
        not, and no later command of the exam project carries the word."""
        name = params.sre_exam_start_env_variable

        def said(entry) -> bool:
            return name in entry['env']

        async def go():
            async with Harness(tmp_path, {'MOCK_FLAVOR_PRESETS': '["hard"]'}) as h:
                rln = await h.started(ALICE, lab=EXAM_LAB, exam=exam_body(), flavor='hard')
                (start,) = [e for e in h.entries() if A.command_of(e['argv']) == 'start']
                assert start['env'][name] == params.sre_exam_start_env_value
                assert start['env']['LOGNAME'] == 'alice' and '--user' not in start['argv']
                assert start['env'][params.sre_origin_env_variable] == params.origin_web
                # the later commands of that project, and the lists: nothing
                resp = await h.client.post(f'/v1/projects/{rln}/eval', headers=headers(PROF))
                assert resp.status == 200, await resp.text()
                others = [e for e in h.entries() if A.command_of(e['argv']) != 'start']
                assert others and not any(said(e) for e in others)
                # a student's own start, an instructor's privileged starts: nothing
                before = len(h.entries())
                await h.started(BOB)
                await h.started(PROF, instructor_mode=True)
                await h.started(PROF, debug_project=True)
                starts = [e for e in h.entries()[before:] if A.command_of(e['argv']) == 'start']
                assert len(starts) == 3 and not any(said(e) for e in starts)
        run(go())

    def test_flavor_answers_are_for_the_starts_that_are_no_exam(self, tmp_path):
        """What the refusal of flavor answers with an exam must leave alone: the form of a lab
        filled by its student, the values an instructor gives with a privileged start of
        their own, and an exam project without any."""
        async def go():
            async with Harness(tmp_path, {'MOCK_FLAVOR_FORM': 'x'}) as h:
                answers = {'nb': '2'}
                rln = await h.started(ALICE, flavor_json=answers)
                call = h.entries()[-1]
                assert call['user_mode'] is True and call['argv'][-4:] == ['--flavor-json', json.dumps(answers), '--',
                                                                         'sre/dhcp.py']
                assert json.loads((h.pub / 'projects' / rln / '.private' / 'flavor.json').read_text()) == answers
                rln = await h.started(PROF, flavor_json=answers, instructor_mode=True)
                A.privileged_call(h.entries()[-1], ['start', '--instructor-mode', '--flavor-json', json.dumps(answers),
                                                    '--', 'sre/dhcp.py'], 'prof')
                assert json.loads((h.pub / 'projects' / rln / '.private' / 'flavor.json').read_text()) == answers
                rln = await h.started(BOB, exam=exam_body())
                A.privileged_call(h.entries()[-1], ['start', '--', 'sre/dhcp.py'], 'bob')
                assert not (h.pub / 'projects' / rln / '.private' / 'flavor.json').exists()
        run(go())

    def test_start_refusals(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                async def refused(status, **body):
                    resp = await h.client.post('/v1/projects', json={'lab': 'sre/dhcp.py', **body}, headers=headers())
                    assert resp.status == status, (body, await resp.text())
                    return (await resp.json())['error']
                assert 'unknown lab' in await refused(404, lab=EXAM_LAB)                   # exam-only: with an exam only
                assert 'preset' in await refused(400, flavor='hard')
                assert 'exclusive' in await refused(400, flavor='hard', flavor_json={'a': 1}, exam=exam_body())
                assert 'preset' in await refused(400, flavor='2x', exam=exam_body())
                # an exam project takes no flavor answers: its start is privileged, and `sre start`
                # lets the values of a privileged caller win over the flavor the directory of the
                # lab gives it (the portal passes none: these are a student's).  Refused before
                # anything is asked of sre
                asked = len(h.entries())
                for answers in ({'a': 1}, {}, 'hard', ['a'], 0, False):
                    for lab in ('sre/dhcp.py', EXAM_LAB):
                        error = await refused(400, lab=lab, flavor_json=answers, exam=exam_body())
                        assert error == 'an exam project takes no flavor answers', (answers, lab)
                assert len(h.entries()) == asked and not list((h.pub / 'projects').iterdir())
                assert 'timezone' in await refused(400, exam=exam_body(started_at='2026-11-04T09:00:00'))
                assert 'object' in await refused(400, exam='e1')
                assert 'bad id' in await refused(400, exam={'id': ''})
        run(go())

    def test_one_exam_project_of_a_lab_for_a_student(self, tmp_path):
        """A second start of an exam project of the same lab, exam and student is refused while
        the first is being started and while its project runs.  The portal refuses it first;
        this is for a portal that was restarted during the start, or an older one: the second
        start waited behind the first (the start lock of the user) and made a second project,
        which the exam did not know."""
        async def go():
            async with Harness(tmp_path, {'MOCK_START_DELAY': '0.15'}) as h:
                async def ask(identity=ALICE, lab='sre/dhcp.py', delay=0.0, **exam):
                    if delay:
                        await asyncio.sleep(delay)
                    resp = await h.client.post('/v1/projects', json={'lab': lab, 'exam': exam_body(**exam)},
                                               headers=headers(identity))
                    text = await resp.text()
                    if resp.status != 200:
                        return resp.status, json.loads(text)['error']
                    return resp.status, json.loads(text.splitlines()[-1])

                def starts() -> int:
                    return sum(1 for argv in h.calls() if A.command_of(argv) == 'start')
                # two at once and one while the project is deployed: one start
                results = await asyncio.gather(ask(), ask(), ask(delay=0.4))
                assert sorted(r[0] for r in results) == [200, 409, 409]
                assert [r[1] for r in results if r[0] == 409] == ['an exam project of this lab is being started'] * 2
                (created,) = [r[1] for r in results if r[0] == 200]
                assert created['status'] == 'created' and starts() == 1 and h.agent._exam_starts == set()
                rln = created['running_lab_name']
                # it runs: refused, nothing asked of sre (not even the list of the labs, which the
                # agent is made to forget here)
                h.agent._all_labs_cache = None
                asked = len(h.entries())
                assert await ask() == (409, 'an exam project of this lab is already running')
                assert len(h.entries()) == asked and len(h.agent.registry.projects) == 1
                # another exam, another lab, another student: other projects
                for other in (ask(id='exam-8'), ask(lab=EXAM_LAB), ask(BOB)):
                    status, result = await other
                    assert status == 200 and result['status'] == 'created', result
                assert starts() == 4
                assert await ask(id='exam-8') == (409, 'an exam project of this lab is already running')
                assert await ask(lab=EXAM_LAB) == (409, 'an exam project of this lab is already running')
                assert await ask(BOB) == (409, 'an exam project of this lab is already running')
                # two exams asked at once are two starts (one after the other: the lock of the user)
                both = await asyncio.gather(ask(id='exam-10'), ask(id='exam-11'))
                assert [(status, result['status']) for status, result in both] == [(200, 'created')] * 2
                # a project that is being closed no longer counts, nor one that left the exam
                project = h.agent.registry.projects[rln]
                project.closing = True
                status, result = await ask()
                assert status == 200 and result['status'] == 'created'
                project.closing = False
                again = result['running_lab_name']
                resp = await h.client.delete(f'/v1/projects/{again}/exam', headers=headers(PROF))
                assert resp.status == 200, await resp.text()
                resp = await h.client.delete(f'/v1/projects/{rln}', headers=headers(PROF))
                assert resp.status == 200, await resp.text()
                status, result = await ask()
                assert status == 200 and result['status'] == 'created'
                # ... and one that became an exam project of this exam does
                resp = await h.client.put(f'/v1/projects/{again}/exam', json=exam_body(id='exam-9'), headers=headers(PROF))
                assert resp.status == 200, await resp.text()
                assert await ask(id='exam-9') == (409, 'an exam project of this lab is already running')
        run(go())

    def test_an_exam_start_beside_the_projects_that_are_no_exam_projects(self, tmp_path):
        """A project of the lab the student started themself (before the exam), one of the Qt
        GUI, a project of the lab in another exam: the exam starts its own."""
        async def go():
            async with Harness(tmp_path) as h:
                plain = await h.started()
                by_hand = start_by_hand(h)
                other = await h.started(exam=exam_body(id='exam-8'))
                rln = await h.started(exam=exam_body())
                assert len({plain, by_hand, other, rln}) == 4
                assert h.agent.registry.projects[plain].exam is None
                assert h.agent.registry.projects[rln].exam['id'] == EXAM_ID
                # a start that ends without a project gives the lab back: an unknown lab, twice
                for _ in range(2):
                    resp = await h.client.post('/v1/projects', json={'lab': 'sre/nope.py', 'exam': exam_body()},
                                               headers=headers())
                    assert resp.status == 404 and 'unknown lab' in (await resp.json())['error']
                assert h.agent._exam_starts == set()
            # ... and a start that sre refuses, twice
            async with Harness(tmp_path / 'refused', {'MOCK_FAIL': 'start'}) as h:
                for _ in range(2):
                    _, result = await h.start(exam=exam_body())
                    assert result['status'] == 'error', result
                assert h.agent._exam_starts == set() and not h.agent.registry.projects
        run(go())

    def test_an_exam_start_whose_caller_left_keeps_the_lab(self, tmp_path):
        """The portal was restarted, or the network cut, while an exam project started: `sre
        start` goes on, and the lab stays taken until it has ended."""
        async def go():
            async with A.HarnessAsRun(tmp_path, {'MOCK_START_DELAY': '0.3'}) as h:
                body = {'lab': 'sre/dhcp.py', 'exam': exam_body()}
                first = await A.leave_after_a_line(h, '/v1/projects', body)
                assert first['phase'] == 'pull'
                for _ in range(3):
                    resp = await h.client.post('/v1/projects', json=body, headers=headers())
                    assert resp.status == 409, await resp.text()
                    assert (await resp.json())['error'] == 'an exam project of this lab is being started'
                    await asyncio.sleep(0.3)
                await until(lambda: not h.agent._exam_starts, timeout=15)
                resp = await h.client.post('/v1/projects', json=body, headers=headers())
                assert resp.status == 409 and (await resp.json())['error'] == 'an exam project of this lab is already running'
                (project,) = h.agent.registry.projects.values()
                assert project.managed and project.exam['id'] == EXAM_ID
                assert sum(1 for argv in h.calls() if A.command_of(argv) == 'start') == 1
        run(go())

    def test_labs_all(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                resp = await h.client.get('/v1/labs?all=1', headers=headers(PROF))
                names = [lab['name'] for lab in await resp.json()]
                assert resp.status == 200 and 'sre/_EXAM_' in names and EXAM_LAB in names and 'sre/dhcp.py' in names
                A.privileged_call(h.entries()[-1], ['list', '--with-titles', '--with-readmes', '--include-exam-only'],
                                  'prof')
                assert (await h.client.get('/v1/labs?all=1', headers=headers())).status == 403
                names = [lab['name'] for lab in await (await h.client.get('/v1/labs', headers=headers())).json()]
                assert EXAM_LAB not in names and 'sre/dhcp.py' in names
                await h.client.get('/v1/labs?all=1', headers=headers(PROF))
                await h.client.get('/v1/labs', headers=headers(BOB))
                assert sum(1 for c in h.calls() if 'list' in c) == 2   # one call per list, cached
        run(go())

    def test_owner_refusals_during_the_exam(self, tmp_path):
        async def go():
            async with Harness(tmp_path, {'MOCK_COOLDOWN': '60'}) as h:
                rln = await h.started(ALICE, exam=exam_body())
                for suffix in ('/eval', '/states/final'):
                    resp = await h.client.post(f'/v1/projects/{rln}{suffix}', headers=headers())
                    assert resp.status == 409 and (await resp.json())['error'] == "exam in progress", suffix
                resp = await h.client.delete(f'/v1/projects/{rln}', headers=headers())
                assert resp.status == 409 and (h.pub / 'projects' / rln).exists()
                resp = await h.client.put(f'/v1/projects/{rln}/answers', json={'answers': {A.TEXT_HASH: 'gw'}},
                                          headers=headers())
                assert resp.status == 200
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(),
                                               protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await ws.receive_json())['t'] == 'ready'
                await ws.close()
                # an instructor on it: the privileged evaluation and the states still run
                resp = await h.client.post(f'/v1/projects/{rln}/eval', headers=headers(PROF))
                assert resp.status == 200 and (await resp.json())['result']['grades']
                # (not the last line of the log: the `connect` of the terminal above may come after it)
                A.privileged_call(h.entries(terminals=False)[-1], ['eval', '--', rln], 'prof')
                assert (await h.client.post(f'/v1/projects/{rln}/states/final', headers=headers(PROF))).status == 200
        run(go())

    def test_a_limited_number_of_self_evaluations(self, tmp_path):
        """`max_self_grades_in_exam` of the lab: the owner runs that many while the exam runs, and
        the agent tells the pages how many are left; nothing else opens to them."""
        async def go():
            async with Harness(tmp_path, {'MOCK_MAX_SELF_GRADES_IN_EXAM': '2'}) as h:
                rln = await h.started(ALICE, exam=exam_body(eval_interval=0))
                log = h.pub / 'projects' / rln / params.private_dir_name / params.auto_eval_log_name
                log.write_text(datetime.fromtimestamp(time.time() - 3600).isoformat() + '\n')   # before the exam
                view = (await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json())['project']
                assert 'evaluation' in view['tabs'] and 'apply_config' not in view['tabs']
                assert view['exam_self_evals'] == {'max': 2, 'used': 0, 'left': 2}
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                for used in (1, 2):
                    resp = await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())
                    answer = await resp.json()
                    assert resp.status == 200 and answer['result']['grades']
                    assert answer['exam_self_evals'] == {'max': 2, 'used': used, 'left': 2 - used}
                    # the other pages of the student: told at the start and at the end
                    for count in (used - 1, used):
                        event = await receive_event(ws, 'evaluation_running')
                        assert event['exam_self_evals']['used'] == count and bool(event['evaluation']) is (count < used)
                calls = [c for c in h.calls() if 'eval' in c]
                assert calls == [['--user', 'eval', '--auto-eval', '--', rln]] * 2
                # an instructor's evaluation is not counted, nor is the count told to them
                resp = await h.client.post(f'/v1/projects/{rln}/eval', headers=headers(PROF))
                assert resp.status == 200 and (await resp.json())['exam_self_evals'] is None
                view = (await (await h.client.get(f'/v1/projects/{rln}', headers=headers(PROF))).json())['project']
                assert view['exam_self_evals'] is None and 'evaluation' in view['tabs']
                # none left: an answer without grades, and sre is not run
                resp = await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())
                answer = await resp.json()
                assert resp.status == 200 and answer['result'] == {'grades': None} and answer['rows'] == []
                assert answer['exam_self_evals'] == {'max': 2, 'used': 2, 'left': 0}
                assert answer['delay_before_self_grade'] == 0
                assert len([c for c in h.calls() if 'eval' in c]) == 3 and len(log.read_text().splitlines()) == 3
                # more time gives none back
                resp = await h.client.put(f'/v1/projects/{rln}/exam', headers=headers(PROF),
                                          json=exam_body(end=7200, eval_interval=0))
                assert resp.status == 200, await resp.text()
                assert (await (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).json()
                        )['result'] == {'grades': None}
                # the states and the close stay refused
                assert (await h.client.post(f'/v1/projects/{rln}/states/final', headers=headers())).status == 409
                assert (await h.client.delete(f'/v1/projects/{rln}', headers=headers())).status == 409
                await ws.close()
        run(go())

    def test_two_at_once_for_the_last_self_evaluation(self, tmp_path):
        async def go():
            async with Harness(tmp_path, {'MOCK_MAX_SELF_GRADES_IN_EXAM': '1', 'MOCK_EVAL_DELAY': '0.5'}) as h:
                rln = await h.started(ALICE, exam=exam_body(eval_interval=0))
                answers = await asyncio.gather(*(h.client.post(f'/v1/projects/{rln}/eval', headers=headers())
                                                 for _ in range(4)))
                assert sorted(resp.status for resp in answers) == [200, 409, 409, 409]      # busy
                assert len([c for c in h.calls() if 'eval' in c]) == 1
                resp = await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())
                assert (await resp.json())['result'] == {'grades': None}
        run(go())

    def test_self_evaluations_only_while_the_exam_runs(self, tmp_path):
        async def go():
            async with Harness(tmp_path, {'MOCK_MAX_SELF_GRADES_IN_EXAM': '2'}) as h:
                # pre-started: the clock of the student has not started
                rln = await h.started(ALICE, exam=exam_body(start=None, end=None))
                resp = await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())
                assert resp.status == 409 and (await resp.json())['error'] == "the exam has not started"
                assert not [c for c in h.calls() if 'eval' in c]
        run(go())

    def test_a_failed_self_evaluation_is_not_used(self, tmp_path):
        async def go():
            async with Harness(tmp_path, {'MOCK_MAX_SELF_GRADES_IN_EXAM': '1', 'MOCK_FAIL': 'eval'}) as h:
                rln = await h.started(ALICE, exam=exam_body(eval_interval=0))
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status >= 500
                view = (await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json())['project']
                assert view['exam_self_evals'] == {'max': 1, 'used': 0, 'left': 1}
        run(go())

    def test_periodic_evaluation_every_exam_interval(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started(ALICE, exam=exam_body(eval_interval=1))
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers(PROF))
                await receive_event(ws, 'evaluated', timeout=5)
                entry = h.entries()[-1]
                assert (entry['argv'], entry['user_mode'], entry['username']) == (['--user', *saving(rln, 'if-due')], True, 'alice')
                await receive_event(ws, 'evaluated', timeout=5)
                await ws.close()
        run(go())

    def test_end_of_the_exam(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started(ALICE, exam=exam_body(start=-10, end=2, eval_interval=0))
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                term = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(),
                                                 protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await term.receive_json())['t'] == 'ready'
                event = await receive_event(ws, EVENT_EXAM, timeout=10)
                assert event['ended'] is True and event['exam']['ended_at'] and event['exam']['remaining'] == 0
                info = await receive_event(ws, EVENT_INFO, timeout=5)
                assert info['project']['exam']['ended'] is True
                assert await terminal_gone(term)
                await receive_event(ws, 'evaluated', timeout=10)      # the final evaluation
                assert ['--user', *saving(rln, 'now')] in h.calls()
                row = (await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json())[0]
                assert row['exam']['ended'] is True and row['exam']['final_eval_at'] and row['last_eval'] is not None
                records = (await (await h.client.get('/v1/archives', headers=headers(None))).json())['archives']
                assert records and records[-1]['exam'] is True
                state = json.loads((tmp_path / 'web-agent' / f'{rln}.json').read_text())
                assert state['exam']['ended_at'] and state['exam']['final_eval_at']
                # the owner is cut off, an instructor is not
                resp = await h.client.put(f'/v1/projects/{rln}/answers', json={'answers': {A.TEXT_HASH: 'late'}},
                                          headers=headers())
                assert resp.status == 409 and (await resp.json())['error'] == "the exam is over"
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 409
                assert (await h.client.post(f'/v1/projects/{rln}/touch', headers=headers())).status == 204
                term = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(),
                                                 protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await term.receive_json())['t'] == 'error'
                closing = await term.receive()
                assert closing.type == aiohttp.WSMsgType.CLOSE and closing.data == 4403 and b'over' in closing.extra.encode()
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers(PROF))).status == 200
                term = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(PROF),
                                                 protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await term.receive_json())['t'] == 'ready'
                await term.close()
                assert (await h.client.delete(f'/v1/projects/{rln}', headers=headers())).status == 409
                assert (await h.client.delete(f'/v1/projects/{rln}', headers=headers(PROF))).status == 200
                calls = h.calls(terminals=False)        # the `connect` of the instructor's terminal may come late
                assert calls[-1] == ['--user', 'stop', '--', rln] and not (calls[-2][0] == '--user' and 'eval' in calls[-2])
                assert not (h.pub / 'projects' / rln).exists()
                await ws.close()
        run(go())

    def test_extend_resume_and_cancel(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started(ALICE, exam=exam_body(start=-60, end=600, eval_interval=0))
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                assert (await h.client.put(f'/v1/projects/{rln}/exam', json=exam_body(end=1200), headers=headers())).status == 403
                later = exam_body(start=-60, end=7200, eval_interval=0)
                resp = await h.client.put(f'/v1/projects/{rln}/exam', json=later, headers=headers(PROF))
                assert resp.status == 200 and (await resp.json())['exam']['end_at'] == later['end_at']
                event = await receive_event(ws, EVENT_EXAM, timeout=5)
                assert event['ended'] is False and event['exam']['end_at'] == later['end_at']
                assert (await receive_event(ws, EVENT_INFO, timeout=5))['project']['exam']['end_at'] == later['end_at']
                state = json.loads((tmp_path / 'web-agent' / f'{rln}.json').read_text())
                assert state['exam']['end_at'] == later['end_at']
                answers = json.loads((h.pub / 'projects' / rln / 'answers' / 'answers.json').read_text())
                assert answers[params.sysreseval_exam_duration] == 121
                # a project this agent does not manage (the Qt GUI's) cannot carry an exam
                other = start_by_hand(h)
                await asyncio.sleep(0.2)
                resp = await h.client.put(f'/v1/projects/{other}/exam', json=later, headers=headers(PROF))
                assert resp.status == 409 and 'managed' in (await resp.json())['error']
                # ended by the instructor (the end moved to the past), then resumed
                resp = await h.client.put(f'/v1/projects/{rln}/exam', json=exam_body(start=-60, end=-1, eval_interval=0),
                                          headers=headers(PROF))
                assert resp.status == 200
                event = await receive_event(ws, EVENT_EXAM, timeout=5)   # the change itself
                assert event['ended'] is False
                event = await receive_event(ws, EVENT_EXAM, timeout=5)   # the end, at the next tick
                assert event['ended'] is True
                await receive_event(ws, 'evaluated', timeout=10)
                resp = await h.client.put(f'/v1/projects/{rln}/answers', json={'answers': {A.TEXT_HASH: 'x'}},
                                          headers=headers())
                assert resp.status == 409
                resp = await h.client.put(f'/v1/projects/{rln}/exam', json=exam_body(start=-60, end=3600, eval_interval=0),
                                          headers=headers(PROF))
                data = await resp.json()
                assert resp.status == 200 and data['exam']['ended'] is False and data['exam']['ended_at'] is None
                assert (await receive_event(ws, EVENT_EXAM, timeout=5))['ended'] is False
                resp = await h.client.put(f'/v1/projects/{rln}/answers', json={'answers': {A.TEXT_HASH: 'x'}},
                                          headers=headers())
                assert resp.status == 200
                # the exam removed: a plain project again
                resp = await h.client.delete(f'/v1/projects/{rln}/exam', headers=headers(PROF))
                assert resp.status == 200 and (await resp.json()) == {'ok': True, 'exam': None}
                assert (await receive_event(ws, EVENT_EXAM, timeout=5))['exam'] is None
                assert 'evaluation' in (await receive_event(ws, EVENT_INFO, timeout=5))['project']['tabs']
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                assert h.calls()[-1] == ['--user', 'eval', '--auto-eval', '--', rln]
                assert 'exam' not in json.loads((tmp_path / 'web-agent' / f'{rln}.json').read_text())
                assert (await h.client.delete(f'/v1/projects/{rln}/exam', headers=headers(PROF))).status == 200   # idempotent
                assert (await h.client.delete(f'/v1/projects/{rln}/exam', headers=headers())).status == 403
                await ws.close()
        run(go())

    def test_agent_restart_resumes_the_exam(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started(ALICE, exam=exam_body(start=-60, end=1.5, eval_interval=0))
                assert ['--user', *saving(rln, 'now')] not in h.calls()
            await asyncio.sleep(1.6)
            async with Harness(tmp_path) as h:
                async with asyncio.timeout(10):
                    while ['--user', *saving(rln, 'now')] not in h.calls():
                        await asyncio.sleep(0.1)
                row = (await (await h.client.get('/v1/projects', headers=headers())).json())[0]
                assert row['managed'] is True and row['exam']['ended'] is True
                async with asyncio.timeout(5):
                    while not row['exam']['final_eval_at']:
                        await asyncio.sleep(0.1)
                        row = (await (await h.client.get('/v1/projects', headers=headers())).json())[0]
        run(go())

    def test_restart_of_the_agent_keeps_the_exam_projects(self, tmp_path):
        async def go():
            async with Harness(tmp_path, close_projects_on_stop='always') as h:
                exam_rln = await h.started(ALICE, exam=exam_body(end=3600))
                plain_rln = await h.started(BOB)
                h.agent.system_stopping = lambda: False
                await h.agent.close_managed_projects()
                assert (h.pub / 'projects' / exam_rln).exists() and not (h.pub / 'projects' / plain_rln).exists()
                h.agent.system_stopping = lambda: True
                await h.agent.close_managed_projects()
                assert not (h.pub / 'projects' / exam_rln).exists()
                assert h.calls()[-2:] == [['--user', *saving(exam_rln, 'now')], ['--user', 'stop', '--', exam_rln]]
        run(go())

    def test_skew_warning(self, tmp_path):
        records = []
        handler = logging.Handler()
        handler.emit = records.append
        logger = logging.getLogger('sreweb.agent')
        logger.addHandler(handler)
        try:
            async def go():
                async with Harness(tmp_path) as h:
                    await h.started(ALICE, exam=exam_body(now=iso(30)))
                    await h.started(BOB, exam=exam_body(now=iso(1)))
            run(go())
        finally:
            logger.removeHandler(handler)
        warnings = [r.getMessage() for r in records if 'clock' in r.getMessage()]
        assert len(warnings) == 1 and 'off this host' in warnings[0]

    def test_no_preload_of_the_images_during_an_exam(self, tmp_path):
        """A host with a running exam project of the web site does not take its turn to pull
        the Docker images: the preload stays wanted, and starts once the exam is over there."""
        async def go():
            async with Harness(tmp_path, preload={'at_start': True, 'paths': [str(tmp_path)]}) as h:
                rln = await h.started(ALICE, exam=exam_body())
                portal = headers(identity=None)
                status = await (await h.client.get('/v1/status', headers=portal)).json()
                assert status['exam_projects'] == 1 and status['preload']['state'] == 'pending'
                resp = await h.client.post('/v1/preload/start', headers=portal)
                assert resp.status == 409 and 'exam project' in (await resp.json())['error']
                assert (await A.preload_of(h))['state'] == 'pending' and ['preload-images'] not in \
                    [argv[:1] for argv in h.calls()]
                resp = await h.client.delete(f'/v1/projects/{rln}/exam', headers=headers(PROF))
                assert resp.status == 200, await resp.text()
                assert (await h.client.post('/v1/preload/start', headers=portal)).status == 200
                assert (await A.preload_until(h, lambda p: p['state'] != 'running'))['state'] == 'done'
        run(go())

    def test_no_removal_of_the_old_images_during_an_exam(self, tmp_path):
        """Nor does it remove images while an exam project of the web site runs there: the
        request is refused (nothing waits), and accepted once the exam is over."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRUNE_IMAGES': '["old:1"]'},
                               preload={'paths': [str(tmp_path)]}) as h:
                rln = await h.started(ALICE, exam=exam_body())
                portal = headers(identity=None)
                resp = await h.client.post('/v1/preload/prune', headers=portal)
                assert resp.status == 409 and (await resp.json())['error'] == '1 exam project(s) running'
                assert (await A.prune_of(h))['state'] == 'idle' and ['preload-images'] not in \
                    [argv[:1] for argv in h.calls()]
                resp = await h.client.delete(f'/v1/projects/{rln}/exam', headers=headers(PROF))
                assert resp.status == 200, await resp.text()
                assert (await h.client.post('/v1/preload/prune', headers=portal)).status == 200
                done = await A.prune_until(h, lambda p: p['state'] != 'running')
                assert done['state'] == 'done' and done['removed'] == 1
        run(go())


# ---------------------------------------------------------------------------------------------
# the recordings of the terminals
# ---------------------------------------------------------------------------------------------

class Terminal:
    """A terminal of the agent as a page opens it: what is typed, what comes back."""

    def __init__(self, ws, ready: dict):
        self.ws, self.session = ws, ready['session']
        self.out = ''

    @classmethod
    async def open(cls, h: Harness, rln: str, identity=ALICE, device='m1', query=''):
        ws = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/{device}{query}', headers=headers(identity),
                                       protocols=(TERMINAL_SUBPROTOCOL,))
        ready = await ws.receive_json()
        assert ready['t'] == 'ready', ready
        return cls(ws, ready)

    async def run(self, word: str, timeout=10.0):
        """Run an ``echo`` whose output is not in the line typed; returns once it is there."""
        await self.ws.send_bytes(f"echo {word}''-done\n".encode())
        async with asyncio.timeout(timeout):
            while f"{word}-done" not in self.out:
                msg = await self.ws.receive()
                assert msg.type in (aiohttp.WSMsgType.BINARY, aiohttp.WSMsgType.TEXT), msg
                if msg.type == aiohttp.WSMsgType.BINARY:
                    self.out += msg.data.decode('utf-8', 'replace')


def recordings(h: Harness, rln: str) -> dict:
    """The recordings of a project: ``{name: (header, events)}``."""
    directory = h.pub / 'projects' / rln / params.private_dir_name / params.records_dir_name
    found = {}
    for path in sorted(directory.iterdir()) if directory.is_dir() else []:
        header, *events = [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines()]
        found[path.name] = (header, events)
    return found


def output_of(recording) -> str:
    return ''.join(text for _, kind, text in recording[1] if kind == 'o')


def saved(h: Harness, rln: str) -> list:
    """The archives of the recordings of a project, the oldest first."""
    directory = h.pub / 'archives'
    return sorted(p for p in directory.iterdir() if p.name.endswith(f'__{rln}__records.tar.gz')) \
        if directory.is_dir() else []


async def until(condition, timeout=10.0):
    async with asyncio.timeout(timeout):
        while not condition():
            await asyncio.sleep(0.05)


class TestRecordings:
    def test_the_terminals_of_an_exam_are_recorded_and_saved(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                # the pre-started project: its terminals too are recorded
                rln = await h.started(ALICE, exam=exam_body(start=None, end=None))
                student = await Terminal.open(h, rln)
                await student.run('first')
                helper = await Terminal.open(h, rln, PROF, query=f'?join={student.session}')
                await helper.run('helped')
                private = await Terminal.open(h, rln, PROF, query='?private=1')
                await private.run('hidden')
                names = list(recordings(h, rln))
                assert len(names) == 2 and all(n.startswith('m1_') and n.endswith('.cast') for n in names)
                own, = [n for n in names if 'prof' not in n]
                header, events = recordings(h, rln)[own]
                assert header['version'] == 2 and header['title'] == 'm1 (alice)'
                assert [label for _, kind, label in events if kind == 'm'] == ['alice joined', 'prof joined']
                assert 'first-done' in output_of((header, events)) and 'helped-done' in output_of((header, events))
                other, = [n for n in names if n.endswith('_prof.cast')]
                assert 'hidden-done' in output_of(recordings(h, rln)[other])
                # sre connect records nothing on its own, whatever the lab says
                assert [e['env'].get('SRE_IN_RECORDER') for e in h.entries() if 'connect' in e['argv']] == ['1', '1']
                assert saved(h, rln) == []                      # no evaluation yet: the clock has not started
                # the clock starts; the end comes while the terminal is open
                resp = await h.client.put(f'/v1/projects/{rln}/exam', headers=headers(PROF),
                                          json=exam_body(start=-5, end=3600, eval_interval=1))
                assert resp.status == 200
                await until(lambda: saved(h, rln))              # by a periodic evaluation
                during, = saved(h, rln)
                await student.run('later')
                await asyncio.sleep(1.2)                        # (another second: another name)
                assert saved(h, rln) == [during]                # not at every evaluation
                resp = await h.client.put(f'/v1/projects/{rln}/exam', headers=headers(PROF),
                                          json=exam_body(start=-5, end=-1, eval_interval=1))
                assert resp.status == 200
                await until(lambda: saved(h, rln) not in ([during], []) and len(saved(h, rln)) == 1)
                with tarfile.open(saved(h, rln)[0]) as tar:
                    assert sorted(tar.getnames()) == ['records', *(f'records/{n}' for n in names)]
                    content = tar.extractfile(f'records/{own}').read().decode()
                assert 'later-done' in content and content.endswith('\n')
                # over: what an instructor does next is not the exam's
                again = await Terminal.open(h, rln, PROF)
                await again.run('after')
                assert list(recordings(h, rln)) == names
                for t in student, helper, private, again:
                    await t.ws.close()
        run(go())

    def test_an_exam_that_does_not_record(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started(ALICE, exam=exam_body(eval_interval=1, record_sessions=False))
                view = (await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json())['project']
                assert view['exam']['record_sessions'] is False
                t = await Terminal.open(h, rln)
                await t.run('quiet')
                await until(lambda: ['--user', 'eval', '--', rln] in h.calls())
                assert recordings(h, rln) == {} and saved(h, rln) == []
                assert [e['env'].get('SRE_IN_RECORDER') for e in h.entries() if 'connect' in e['argv']] == ['1']
                # asked for during the exam: from now on, the terminal already open included
                resp = await h.client.put(f'/v1/projects/{rln}/exam', headers=headers(PROF), json=exam_body())
                assert resp.status == 200 and (await resp.json())['exam']['record_sessions'] is True
                await t.run('loud')
                (name, recording), = recordings(h, rln).items()
                assert 'loud-done' in output_of(recording)
                # no longer: what was recorded stays, nothing is added
                resp = await h.client.put(f'/v1/projects/{rln}/exam', headers=headers(PROF),
                                          json=exam_body(record_sessions=False))
                assert resp.status == 200
                await t.run('hushed')
                assert list(recordings(h, rln)) == [name] and 'hushed' not in output_of(recordings(h, rln)[name])
                await t.ws.close()
        run(go())

    def test_a_project_that_becomes_an_exam_project_and_back(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started(ALICE)
                t = await Terminal.open(h, rln)
                await t.run('before')
                assert recordings(h, rln) == {}                 # a plain project: never
                assert [e['env'].get('SRE_IN_RECORDER') for e in h.entries() if 'connect' in e['argv']] == [None]
                resp = await h.client.put(f'/v1/projects/{rln}/exam', headers=headers(PROF), json=exam_body())
                assert resp.status == 200
                await t.run('during')
                resp = await h.client.put(f'/v1/projects/{rln}/exam', headers=headers(PROF), json=exam_body(end=7200))
                assert resp.status == 200                       # the same recording goes on
                await t.run('longer')
                resp = await h.client.delete(f'/v1/projects/{rln}/exam', headers=headers(PROF))
                assert resp.status == 200
                await t.run('plain')
                recording, = recordings(h, rln).values()
                text = output_of(recording)
                assert 'during-done' in text and 'longer-done' in text and 'plain' not in text
                await t.ws.close()
        run(go())

    def test_a_terminal_that_cannot_be_recorded_works(self, tmp_path):
        """The names of the project are the account's: a link at ``records`` gets nothing, and the
        student keeps the terminal.  The recording begins at the next occasion."""
        records = []
        handler = logging.Handler()
        handler.emit = lambda record: records.append(record.getMessage())
        logger = logging.getLogger('sreweb.agent')

        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started(ALICE, exam=exam_body())
                elsewhere = tmp_path / 'elsewhere'
                elsewhere.mkdir()
                link = h.pub / 'projects' / rln / params.private_dir_name / params.records_dir_name
                link.symlink_to(elsewhere)
                t = await Terminal.open(h, rln)
                await t.run('alone')
                assert list(elsewhere.iterdir()) == []
                assert len([r for r in records if 'is not recorded' in r]) == 1
                os.unlink(link)
                second = await Terminal.open(h, rln, PROF, device='m2')    # (closed to students)
                await second.run('two')
                assert sorted(n.split('_')[0] for n in recordings(h, rln)) == ['m1', 'm2']
                for terminal in t, second:
                    await terminal.ws.close()
        logger.addHandler(handler)
        try:
            run(go())
        finally:
            logger.removeHandler(handler)

    def test_recordings_are_saved_when_the_project_is_closed_during_the_exam(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started(ALICE, exam=exam_body(eval_interval=0))
                t = await Terminal.open(h, rln)
                await t.run('work')
                resp = await h.client.delete(f'/v1/projects/{rln}', headers=headers(PROF))
                assert resp.status == 200, await resp.text()
                assert not (h.pub / 'projects' / rln).exists()
                archive, = saved(h, rln)
                with tarfile.open(archive) as tar:
                    name, = [n for n in tar.getnames() if n.endswith('.cast')]
                    assert b'work-done' in tar.extractfile(name).read()
                await t.ws.close()
        run(go())
