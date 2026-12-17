"""Tests of sreweb.agent.registry, answers store, schedulers and projectview on hand-made project
directories (no sre, no Docker)."""
import asyncio
import json
import logging
import os
import stat
import time
from datetime import datetime, timezone

import pytest
from pathlib import Path

from SRE import params
from SRE.common import InfoLab, InfoMachine, InfoSwitch, InfoInterface, QuestionText, QuestionForm
from sreweb.agent.answers import AnswersStore
from sreweb.agent.registry import Registry, EVENT_LOG, EVENT_REMOVED, EVENT_ANSWERS, EVENT_INFO
from sreweb.agent.schedulers import Schedulers
from sreweb.agent.access import AccessError
from sreweb.identity import Identity
from sreweb import projectview

ALICE = Identity(login='alice', fullname='Alice A', email='a@example.org', language='fr', group='INFO1')
BOB = Identity(login='bob')
PROF = Identity(login='prof', role='instructor', view='instructor')
RLN = '20260910100000@@@sre@dhcp.py@@@alice'


def make_info(**over) -> dict:
    questions = [QuestionText(title={'en': 'Why?', 'fr': 'Pourquoi ?'}, order=1),
                 QuestionForm(title='Form', description='IP: @@{ip:[0-9.]+}@@ ok @@{ok:?}@@', order=2)]
    lab = InfoLab(
        lab_name='sre/dhcp.py', lab_hash='abc', title={'en': 'DHCP', 'fr': 'Le DHCP'},
        informations={'en': '# Hello\n\n' + params.instructor_begin_mark + ';' + params.instructor_args_end_mark
                      + 'secret' + params.instructor_end_mark, 'fr': '# Bonjour'},
        machines=[InfoMachine(name='pc1', status='running', allow_connection=True, hidden=False,
                              interfaces=[InfoInterface(network='lan', interface_name='eth0')], ports=['8080:80/tcp'],
                              bridged=True),
                  InfoMachine(name='srv', status='running', allow_connection=False, hidden=False,
                              interfaces=[InfoInterface(network='lan', interface_name='eth0')], ports=[], bridged=False),
                  InfoMachine(name='probe', status='running', allow_connection=True, hidden=True,
                              interfaces=[InfoInterface(network='secret', interface_name='eth0')], ports=[],
                              bridged=False)],
        switches=[InfoSwitch(name='lan', mode='managed', allow_connection=True)],
        questions=questions, user_allowed_states={'final': {'en': 'Solution', 'fr': 'La solution'}, 'fault': ''},
        admin_only_states=['fault'], allow_self_grade=True, default_language='fr',
        export_kathara_project=True, delay_between_self_grade=5, eval_interval_without_exam_mode=0,
        eval_before_exit=False,
    )
    d = json.loads(lab.to_json())
    d.update(over)
    return d


DROPDOWN_FORM = {'fr': "Routeur : @@{router:>r1|r2}@@ N : @@{n:[0-9]+}@@",
                 'en': "Router: @@{router:>r1|r2}@@ N: @@{n:[0-9]+}@@"}


def dropdown_info() -> dict:
    """make_info() whose form question holds a dropdown, in French and English."""
    form = QuestionForm(title='Form', description=DROPDOWN_FORM, order=2)
    return make_info(questions=[json.loads(form.to_json())])


def make_project(pub, rln=RLN, managed=True, **over):
    """A project directory; *managed*: with the state file the agent writes for the projects it
    created (the schedulers act on those only)."""
    path = pub / 'projects' / rln
    (path / params.answer_dir_name).mkdir(parents=True)
    (path / params.private_dir_name).mkdir()
    (path / params.info_json_name).write_text(json.dumps(make_info(**over)))
    if managed:
        (pub / 'web-agent').mkdir(exist_ok=True)
        (pub / 'web-agent' / f'{rln}.json').write_text(json.dumps({'idle_timeout': None}))
    return path


def registry(**kw):
    return Registry(params.sre_projects_dir, state_dir=str(Path(params.sre_pub_dir) / 'web-agent'), **kw)


def run(coro):
    return asyncio.run(coro)


class TestRegistry:
    def test_origin_of_a_project(self, tmp_pub_dir):
        """``Project.origin``: what the origin file says, ``''`` when it says nothing usable
        (what closes the local projects of a logged-out user goes by ``local`` exactly)."""
        origin = params.origin_json_name
        private = params.private_dir_name

        def named(n):
            return f'2026091010000{n}@@@sre@dhcp.py@@@alice'
        paths = [make_project(tmp_pub_dir, named(n), managed=False) for n in range(7)]
        (paths[0] / private / origin).write_text(json.dumps({'origin': 'local', 'user': 'alice', 'engine': 'podman'}))
        (paths[1] / private / origin).write_text(json.dumps({'origin': 'web', 'user': 'alice'}))
        (paths[3] / private / origin).write_text(json.dumps({'origin': 'LOCAL'}))
        (paths[4] / private / origin).write_text('["local"]')
        (paths[5] / private / origin).write_text('{"origin": "loc')
        (tmp_pub_dir / 'elsewhere.json').write_text(json.dumps({'origin': 'local', 'user': 'alice'}))
        (paths[6] / private / origin).symlink_to(tmp_pub_dir / 'elsewhere.json')     # never followed
        reg = registry()
        run(reg.tick())
        assert [reg.get(named(n)).origin for n in range(7)] == ['local', 'web', '', '', '', '', '']
        assert reg.get(named(0)).engine == 'podman' and reg.get(named(1)).engine == ''
        # read again with info.json, like the markers
        (paths[2] / private / origin).write_text(json.dumps({'origin': 'local', 'user': 'alice'}))
        info = paths[2] / params.info_json_name
        os.utime(info, (info.stat().st_atime, info.stat().st_mtime + 5))
        run(reg.tick())
        assert reg.get(named(2)).origin == 'local'

    def test_discovery_and_removal(self, tmp_pub_dir):
        path = make_project(tmp_pub_dir)
        reg = registry()
        added = []
        reg.on_added.append(added.append)
        run(reg.tick())
        assert [p.rln for p in added] == [RLN]
        p = reg.get(RLN)
        assert p.owner == 'alice' and p.lab_name == 'sre/dhcp.py' and p.started == '20260910100000'
        assert reg.require(RLN) is p and p.managed and (tmp_pub_dir / 'web-agent' / f'{RLN}.json').exists()
        assert [q.rln for q in reg.visible_to(ALICE)] == [RLN] and reg.visible_to(BOB) == []
        # an instructor lists their own projects too; every one of the host with all_projects
        assert reg.visible_to(PROF) == []
        assert [q.rln for q in reg.visible_to(PROF, all_projects=True)] == [RLN]
        assert [q.rln for q in reg.visible_to(BOB, all_projects=True)] == [RLN]
        assert p.to_dict()['managed'] is True and p.to_dict()['eval_interval'] == 0 and p.to_dict()['terminals'] == 0
        events = []
        reg.subscribe(p, lambda e: _collect(events, e), ALICE)
        import shutil
        shutil.rmtree(path)
        run(reg.tick())
        assert reg.get(RLN) is None and events == [{'t': EVENT_REMOVED}]
        assert not (tmp_pub_dir / 'web-agent' / f'{RLN}.json').exists()
        with pytest.raises(AccessError):
            reg.require(RLN)

    def test_ignores_junk_directories(self, tmp_pub_dir):
        (tmp_pub_dir / 'projects' / 'no-marker').mkdir(parents=True)
        (tmp_pub_dir / 'projects' / '20260910100000@@@x@@@u').mkdir()   # no info.json yet
        reg = registry()
        run(reg.tick())
        assert reg.count() == 0

    def test_info_reload_and_event(self, tmp_pub_dir):
        path = make_project(tmp_pub_dir)
        reg = registry()
        reg.info_event = lambda project, identity: {'t': EVENT_INFO, 'login': identity.login,
                                                    'title': project.info['title']}
        run(reg.tick())
        p = reg.get(RLN)
        events = []
        reg.subscribe(p, lambda e: _collect(events, e), ALICE)
        info = make_info(title='Changed')
        (path / params.info_json_name).write_text(json.dumps(info))
        os.utime(path / params.info_json_name, (time.time() + 5, time.time() + 5))
        run(reg.tick())
        assert p.info['title'] == 'Changed' and events == [{'t': EVENT_INFO, 'login': 'alice', 'title': 'Changed'}]

    def test_log_tail_for_debug_projects_only(self, tmp_pub_dir):
        path = make_project(tmp_pub_dir)
        reg = registry()
        run(reg.tick())
        p = reg.get(RLN)
        events = []
        reg.subscribe(p, lambda e: _collect(events, e), ALICE)
        (path / params.operations_log_name).write_text('=== state final\n')
        run(reg.tick())
        assert events == []          # not a debug project: no tail
        (path / params.private_dir_name / 'debug_project').write_text('')
        p.debug = True
        run(reg.tick())
        assert events == [{'t': EVENT_LOG, 'data': '=== state final\n', 'reset': False}]
        with open(path / params.operations_log_name, 'a') as f:
            f.write('step1 - on pc1 : ls\n')
        run(reg.tick())
        assert events[-1] == {'t': EVENT_LOG, 'data': 'step1 - on pc1 : ls\n', 'reset': False}
        (path / params.operations_log_name).write_text('new\n')   # truncated: starts again
        run(reg.tick())
        assert events[-1] == {'t': EVENT_LOG, 'data': 'new\n', 'reset': True}

    def test_log_goes_to_the_allowed_subscribers_only(self, tmp_pub_dir):
        """With log_allowed set by the app, the tail reaches the subscribers it accepts (the
        instructor view of an instructor-mode project), not the others."""
        path = make_project(tmp_pub_dir, instructor_mode=True)
        (path / params.private_dir_name / params.instructor_mode_marker_name).write_text('')
        reg = registry()
        reg.log_allowed = lambda project, identity: project.debug or identity.instructor_view
        run(reg.tick())
        p = reg.get(RLN)
        assert p.instructor and p.holds_instructor_texts
        seen, hidden = [], []
        reg.subscribe(p, lambda e: _collect(seen, e), PROF)
        reg.subscribe(p, lambda e: _collect(hidden, e), Identity(login='prof', role='instructor'))
        (path / params.operations_log_name).write_text('=== state final\n')
        run(reg.tick())
        assert seen == [{'t': EVENT_LOG, 'data': '=== state final\n', 'reset': False}] and hidden == []
        # nobody allowed: the file is not even read (the offset stays)
        reg.unsubscribe(p, p.subscribers[0])
        with open(path / params.operations_log_name, 'a') as f:
            f.write('more\n')
        run(reg.tick())
        assert hidden == [] and p.log_offset == len('=== state final\n')

    def test_dead_subscriber_is_dropped(self, tmp_pub_dir):
        make_project(tmp_pub_dir)
        reg = registry()
        run(reg.tick())
        p = reg.get(RLN)

        async def dead(event):
            raise ConnectionResetError()
        reg.subscribe(p, dead, ALICE)
        run(reg.broadcast(p, {'t': 'x'}))
        assert p.subscribers == []

    def test_state_file_keeps_the_idle_clock(self, tmp_pub_dir):
        make_project(tmp_pub_dir)
        state_dir = tmp_pub_dir / 'web-agent'
        reg = registry()
        run(reg.tick())
        p = reg.get(RLN)
        p.idle_timeout = 120.0
        p.last_activity = time.monotonic() - 50
        reg.write_state(p, force=True)
        reg2 = registry()
        run(reg2.tick())
        p2 = reg2.get(RLN)
        assert p2.idle_timeout == 120.0 and 49 < p2.idle_seconds() < 55

    def test_last_action_of_the_owner(self, tmp_pub_dir):
        """The last action of the owner (the Last action column of the Watch page): the newest
        one is kept, an older report never replaces it, the state file carries it across a
        restart of the agent; the idle clock is another clock."""
        make_project(tmp_pub_dir)
        reg = registry()
        run(reg.tick())
        p = reg.get(RLN)
        assert p.last_action_at is None and p.last_action() is None
        p.touch()                                   # the idle clock of any open page: no action
        assert p.last_action() is None
        p.acted(40)
        action = p.last_action()
        assert 40 <= action['age_s'] <= 42
        at = datetime.fromisoformat(action['at'])
        assert at.tzinfo is not None and abs(time.time() - 40 - at.timestamp()) < 2
        p.acted(100)                                # a late report of an older gesture
        assert 40 <= p.last_action()['age_s'] <= 42
        p.acted(-5)                                 # never in the future
        assert p.last_action()['age_s'] == 0
        p.last_action_at = time.time() - 300
        reg.write_state(p, force=True)
        reg2 = registry()
        run(reg2.tick())
        assert 300 <= reg2.get(RLN).last_action()['age_s'] <= 302
        # a state file without the key (an older agent's), or with a time that cannot be
        state_file = tmp_pub_dir / 'web-agent' / f'{RLN}.json'
        state = json.loads(state_file.read_text())
        for value in (None, 'yesterday', True, -1, time.time() + 3600):
            state_file.write_text(json.dumps(dict(state, last_action_at=value)))
            reg3 = registry()
            run(reg3.tick())
            assert reg3.get(RLN).managed and reg3.get(RLN).last_action() is None, value
        del state['last_action_at']
        state_file.write_text(json.dumps(state))
        reg4 = registry()
        run(reg4.tick())
        assert reg4.get(RLN).last_action() is None

    def test_inactivity_for_close_inactive_labs(self, tmp_pub_dir):
        """``sre-web-tool close-inactive-labs``: the seconds since the last action of the owner,
        since the creation of the project when none was seen (the idle clock is another clock);
        the creation time read back from the state file after a restart of the agent."""
        make_project(tmp_pub_dir)
        reg = registry()
        run(reg.tick())
        p = reg.get(RLN)
        p.created_at = time.time() - 7200
        p.touch()                                   # an open page: no action
        assert 7199 <= p.inactive_seconds() <= 7201
        p.acted(600)
        assert 600 <= p.inactive_seconds() <= 602
        p.last_action_at = time.time() + 30         # never negative
        assert p.inactive_seconds() == 0
        p.last_action_at = None
        reg.write_state(p, force=True)
        reg2 = registry()
        run(reg2.tick())
        assert 7199 <= reg2.get(RLN).inactive_seconds() <= 7202

    def test_role_of_the_owner(self, tmp_pub_dir):
        """Whether the owner is an instructor: learnt from the identity of the owner's own
        requests (never a spectator nor a participant, whose identity is not theirs to give,
        nor somebody else), kept in the state file, true for a debug or instructor-mode project
        whatever it says, unknown (None) until then."""
        make_project(tmp_pub_dir)
        reg = registry()
        run(reg.tick())
        p = reg.get(RLN)
        assert p.owner_instructor is None and p.owner_is_instructor() is None
        assert not p.note_owner_role(PROF) and not p.note_owner_role(BOB)
        assert not p.note_owner_role(Identity(login='alice', role='instructor', spectator=True))
        assert not p.note_owner_role(Identity(login='alice', participant=True))
        assert p.owner_instructor is None
        assert p.note_owner_role(ALICE) and p.owner_instructor is False
        assert not p.note_owner_role(ALICE)          # unchanged: nothing to write
        assert p.note_owner_role(Identity(login='alice', role='instructor'))
        assert p.owner_is_instructor() is True
        reg.write_state(p, force=True)
        state_file = tmp_pub_dir / 'web-agent' / f'{RLN}.json'
        assert json.loads(state_file.read_text())['owner_instructor'] is True
        reg2 = registry()
        run(reg2.tick())
        assert reg2.get(RLN).owner_instructor is True
        # an older agent's file, or a value that is no boolean: not known
        state = json.loads(state_file.read_text())
        for value in ('yes', 1, None):
            state_file.write_text(json.dumps(dict(state, owner_instructor=value)))
            reg3 = registry()
            run(reg3.tick())
            assert reg3.get(RLN).managed and reg3.get(RLN).owner_instructor is None, value
        # a debug or an instructor-mode project: an instructor's, whatever was stored
        for marker in (params.debug_project_marker_name, params.instructor_mode_marker_name):
            marker_file = tmp_pub_dir / 'projects' / RLN / params.private_dir_name / marker
            marker_file.write_text('')
            reg4 = registry()
            run(reg4.tick())
            assert reg4.get(RLN).owner_instructor is None and reg4.get(RLN).owner_is_instructor() is True
            marker_file.unlink()

    def test_adopt(self, tmp_pub_dir):
        reg = registry()
        run(reg.tick())
        make_project(tmp_pub_dir, managed=False)
        p = run(reg.adopt(RLN))
        assert p.rln == RLN and p.managed and (tmp_pub_dir / 'web-agent' / f'{RLN}.json').exists()
        assert run(reg.adopt('nope')) is None

    def test_self_eval_count(self, tmp_pub_dir):
        """The self-evaluations of the student: the lines of .private/auto_eval.log (one per
        `sre --user eval --auto-eval`), counted again only when the file changed."""
        path = make_project(tmp_pub_dir)
        reg = registry()
        run(reg.tick())
        p = reg.get(RLN)
        log = path / params.private_dir_name / params.auto_eval_log_name
        assert p.auto_eval_log_path == log and p.self_eval_count() == 0
        log.write_text('2026-11-09T10:00:00\n2026-11-09T10:05:00\n')
        assert p.self_eval_count() == 2
        with open(log, 'a') as f:
            f.write('2026-11-09T10:10:00\n')
        assert p.self_eval_count() == 3
        p._self_eval_count = 42          # an unchanged file is not read again
        assert p.self_eval_count() == 42
        log.unlink()
        assert p.self_eval_count() == 0
        log.write_text('2026-11-09T10:20:00\n')
        assert p.self_eval_count() == 1

    def test_exam_self_evals(self, tmp_pub_dir):
        """The self-evaluations of the owner during an exam: those since its start, and none left
        when the log cannot be read."""
        path = make_project(tmp_pub_dir, max_self_grades_in_exam=2)
        reg = registry()
        run(reg.tick())
        p = reg.get(RLN)
        log = path / params.private_dir_name / params.auto_eval_log_name
        assert p.exam_self_evals() is None                              # not an exam project
        p.exam = {'id': 'e', 'started_at': None, 'end_at': None}
        log.write_text('2026-11-09T10:00:00\n')
        assert p.exam_self_evals() == {'max': 2, 'used': 0, 'left': 2}  # its clock has not started
        started = datetime(2026, 11, 9, 10, 5).astimezone(timezone.utc)
        p.exam['started_at'] = started.isoformat()
        assert p.exam_self_evals() == {'max': 2, 'used': 0, 'left': 2}
        with open(log, 'a') as f:
            f.write('2026-11-09T10:05:00\n2026-11-09T10:06:00\n2026-11-09T10:07:00\n')
        assert p.exam_self_evals() == {'max': 2, 'used': 3, 'left': 0} and p.self_eval_count() == 4
        log.unlink()
        assert p.exam_self_evals() == {'max': 2, 'used': 0, 'left': 2}  # none was run
        log.mkdir()
        assert p.exam_self_evals() == {'max': 2, 'used': 2, 'left': 0} and p.self_eval_count() == 0
        p.info['max_self_grades_in_exam'] = 0
        assert p.exam_self_evals() is None

    def test_foreign_project_is_listed_but_not_managed(self, tmp_pub_dir):
        """A project started by the Qt GUI on the same host: visible to its owner, never scheduled."""
        make_project(tmp_pub_dir, managed=False, eval_interval_without_exam_mode=1)
        reg = registry()
        runner = FakeRunner()
        Schedulers(reg, runner, exam_mode=lambda: False, default_idle_timeout=1)

        async def go():
            await reg.tick()
            p = reg.get(RLN)
            assert not p.managed and p.next_eval_at is None
            assert [q.rln for q in reg.visible_to(ALICE)] == [RLN]
            p.last_activity = time.monotonic() - 100
            await reg.tick()
            await asyncio.sleep(0.05)
            assert runner.calls == []
            assert not (tmp_pub_dir / 'web-agent' / f'{RLN}.json').exists()
        run(go())


async def _collect(events, e):
    events.append(e)


class FakeRunner:
    def __init__(self, fail=()):
        self.calls = []
        self.fail = set(fail)

    async def run(self, user, args, **kw):
        self.calls.append((user, list(args)))
        if args[0] in self.fail:
            from sreweb.agent.runner import CommandError
            raise CommandError(1, f"sre: {args[0]} failed")
        await asyncio.sleep(0)


class TestAnswersStore:
    def test_put_merges_and_writes_metadata(self, tmp_pub_dir):
        path = make_project(tmp_pub_dir)
        reg = registry()
        store = AnswersStore(reg, hostname='pool1', pub_dir=str(tmp_pub_dir), owner=None)
        run(reg.tick())
        p = reg.get(RLN)
        text_hash, form_hash = [q['question_hash'] for q in p.info['questions']]
        data = run(store.put(p, {text_hash: 'because'}, ALICE))
        assert data[text_hash] == 'because' and data[params.login_keyword] == 'alice'
        assert data[params.hostname_keyword] == 'pool1' and data[params.fullname_keyword] == 'Alice A'
        assert data[params.email_keyword] == 'a@example.org' and data[params.language_keyword] == 'fr'
        assert data[params.group_keyword] == 'INFO1'
        assert data[params.sysreseval_exam_mode] is False and len(data[params.sysreseval_answers_updated_at]) == 14
        on_disk = json.loads((path / params.answer_dir_name / params.answers_filename(RLN).rsplit('/', 1)[1]).read_text())
        assert on_disk[text_hash] == 'because'
        data = run(store.put(p, {form_hash: {'ip': '10.0.0.1', 'ok': True, 'junk': 1}}, ALICE))
        assert json.loads(data[form_hash]) == {'ip': '10.0.0.1', 'ok': True} and data[text_hash] == 'because'
        data = run(store.put(p, {form_hash: json.dumps({'ip': '1.2.3.4'})}, ALICE))   # a string form is fine too
        assert json.loads(data[form_hash]) == {'ip': '1.2.3.4', 'ok': False}
        public = AnswersStore.public(data, p)
        assert set(public) == {text_hash, form_hash}

    def test_an_untouched_dropdown_stays_on_its_placeholder(self, tmp_pub_dir):
        """The page sends '' for a dropdown left on its placeholder: stored as it is, never turned
        into the first answer; an unknown value becomes '' too."""
        make_project(tmp_pub_dir, questions=dropdown_info()['questions'])
        reg = registry()
        store = AnswersStore(reg, hostname='pool1', pub_dir=str(tmp_pub_dir), owner=None)
        run(reg.tick())
        p = reg.get(RLN)
        form_hash, = [q['question_hash'] for q in p.info['questions']]
        data = run(store.put(p, {form_hash: {'router': '', 'n': '4'}}, ALICE))
        assert json.loads(data[form_hash]) == {'router': '', 'n': '4'}
        data = run(store.put(p, {form_hash: {'router': 'r9'}}, ALICE))
        assert json.loads(data[form_hash]) == {'router': '', 'n': ''}
        data = run(store.put(p, {form_hash: {'router': 'r2', 'n': '4'}}, ALICE))
        assert json.loads(data[form_hash]) == {'router': 'r2', 'n': '4'}

    def test_rewrite_creates_the_metadata_only_file(self, tmp_pub_dir):
        """At the creation of a project: the metadata alone, no question entry."""
        path = make_project(tmp_pub_dir)
        reg = registry()
        store = AnswersStore(reg, hostname='pool1', pub_dir=str(tmp_pub_dir), owner=None)
        run(reg.tick())
        p = reg.get(RLN)
        assert not p.answers_path.exists()
        data = run(store.rewrite(p, ALICE))
        on_disk = json.loads(p.answers_path.read_text())
        assert on_disk == data
        assert (data[params.login_keyword], data[params.fullname_keyword], data[params.group_keyword]) == ('alice', 'Alice A', 'INFO1')
        assert AnswersStore.public(data, p) == {}
        # an identity without a full name or a group (a header the proxy did not set) keeps the
        # stored values; a non-empty new value wins
        data = run(store.rewrite(p, BOB))
        assert (data[params.login_keyword], data[params.fullname_keyword], data[params.group_keyword]) == \
            ('bob', 'Alice A', 'INFO1')
        assert run(store.rewrite(p, Identity(login='bob', fullname='Bob B', group='INFO2')))[params.group_keyword] == 'INFO2'
        # metadata_stale: no metadata, or the file of the Qt GUI (no group key), or other values
        assert store.metadata_stale({}, ALICE) and store.metadata_stale({}, BOB)
        gui_file = {params.login_keyword: 'alice', params.fullname_keyword: 'Alice A', params.hostname_keyword: 'pc1'}
        assert store.metadata_stale(gui_file, ALICE)
        data = run(store.rewrite(p, ALICE))
        assert not store.metadata_stale(data, ALICE) and not store.metadata_stale(data, BOB)
        assert store.metadata_stale(data, Identity(login='alice', group='INFO3'))
        assert store.metadata_stale(data, Identity(login='alice', fullname='Alice B'))
        assert run(store.refresh(p, ALICE)) == data                     # nothing to write
        assert run(store.refresh(p, Identity(login='alice', group='INFO3')))[params.group_keyword] == 'INFO3'

    def test_client_names_the_writer(self, tmp_pub_dir):
        """The ``client`` key of the answers file (hence of the archives): ``web`` for what the
        agent writes for the owner; a non-owner's write keeps the stored one, the student's."""
        make_project(tmp_pub_dir)
        reg = registry()
        store = AnswersStore(reg, hostname='pool1', pub_dir=str(tmp_pub_dir), owner=None)
        run(reg.tick())
        p = reg.get(RLN)
        text_hash = p.info['questions'][0]['question_hash']
        # the owner: at the creation of the project, then at every answer
        assert run(store.rewrite(p, ALICE))[params.client_keyword] == params.client_web == 'web'
        assert run(store.put(p, {text_hash: 'mine'}, ALICE))[params.client_keyword] == 'web'
        assert json.loads(p.answers_path.read_text())[params.client_keyword] == 'web'
        # an instructor helping, the exam of the project changed: the stored client stays
        assert run(store.put(p, {text_hash: 'helped'}, PROF))[params.client_keyword] == 'web'
        assert run(store.rewrite_kept(p))[params.client_keyword] == 'web'
        # the file of the student's Qt GUI: still the GUI's after the instructor wrote in it
        gui_file = {params.login_keyword: 'alice', params.fullname_keyword: 'Alice A', params.hostname_keyword: 'pc1',
                    params.client_keyword: params.client_local, text_hash: 'typed in the GUI'}
        p.answers_path.write_text(json.dumps(gui_file))
        data = run(store.put(p, {text_hash: 'helped'}, PROF))
        assert (data[text_hash], data[params.login_keyword], data[params.client_keyword]) == ('helped', 'alice', 'local')
        assert run(store.rewrite_kept(p))[params.client_keyword] == 'local'
        # the owner opens it in a browser and answers there: the agent is the last writer
        assert run(store.put(p, {text_hash: 'on the web'}, ALICE))[params.client_keyword] == 'web'
        # a file without the key (an older GUI or agent): a non-owner's write invents none,
        # the owner's next one adds it
        del gui_file[params.client_keyword]
        p.answers_path.write_text(json.dumps(gui_file))
        assert params.client_keyword not in run(store.put(p, {text_hash: 'helped'}, PROF))
        assert params.client_keyword not in run(store.rewrite_kept(p))
        assert params.client_keyword not in json.loads(p.answers_path.read_text())
        assert run(store.put(p, {text_hash: 'mine'}, ALICE))[params.client_keyword] == 'web'

    def test_put_refuses_unknown_questions(self, tmp_pub_dir):
        make_project(tmp_pub_dir)
        reg = registry()
        store = AnswersStore(reg, hostname='pool1', pub_dir=str(tmp_pub_dir), owner=None)
        run(reg.tick())
        p = reg.get(RLN)
        text_hash = p.info['questions'][0]['question_hash']
        for patch in ({'x' * 64: 'a'}, {text_hash: 5}, {p.info['questions'][1]['question_hash']: 'not json'}):
            with pytest.raises(AccessError) as e:
                run(store.put(p, patch, ALICE))
            assert e.value.status == 400

    def test_put_accepts_a_hash_given_by_the_lab(self, tmp_pub_dir):
        """A question keeps the ``hash=`` of its lab, of any length (the 16 characters written by
        ``sbin/pin-question-hashes --hash random``): only an unknown hash is refused."""
        path = make_project(tmp_pub_dir)
        info = json.loads((path / params.info_json_name).read_text())
        short_hash = 'a1b2c3d4e5f60718'
        info['questions'][0]['question_hash'] = short_hash
        (path / params.info_json_name).write_text(json.dumps(info))
        reg = registry()
        store = AnswersStore(reg, hostname='pool1', pub_dir=str(tmp_pub_dir), owner=None)
        run(reg.tick())
        p = reg.get(RLN)
        assert run(store.put(p, {short_hash: 'because'}, ALICE))[short_hash] == 'because'
        assert json.loads(p.answers_path.read_text())[short_hash] == 'because'
        with pytest.raises(AccessError) as e:
            run(store.put(p, {'0' * 16: 'a'}, ALICE))
        assert e.value.status == 400

    def test_cheat_is_consumed_at_the_tick(self, tmp_pub_dir):
        path = make_project(tmp_pub_dir)
        reg = registry()
        store = AnswersStore(reg, hostname='pool1', pub_dir=str(tmp_pub_dir), owner=None)
        run(reg.tick())
        p = reg.get(RLN)
        text_hash = p.info['questions'][0]['question_hash']
        run(store.put(p, {text_hash: 'mine'}, ALICE))
        events = []
        reg.subscribe(p, lambda e: _collect(events, e), ALICE)
        cheat = path / params.answer_dir_name / 'cheat.json'
        cheat.write_text(json.dumps({text_hash: '42'}))
        run(reg.tick())
        assert not cheat.exists()
        assert events == [{'t': EVENT_ANSWERS, 'answers': {text_hash: '42'}}]
        assert store.read(p)[text_hash] == '42' and store.read(p)[params.login_keyword] == 'alice'

    def test_planted_symlink_removed_at_the_tick_not_read(self, tmp_pub_dir, caplog):
        """The agent reads the cheat file as root in the 0777 answers/ directory: a symbolic
        link planted there is removed without being followed, the answers stay as they are."""
        path = make_project(tmp_pub_dir)
        reg = registry()
        store = AnswersStore(reg, hostname='pool1', pub_dir=str(tmp_pub_dir), owner=None)
        run(reg.tick())
        p = reg.get(RLN)
        text_hash = p.info['questions'][0]['question_hash']
        run(store.put(p, {text_hash: 'mine'}, ALICE))
        events = []
        reg.subscribe(p, lambda e: _collect(events, e), ALICE)
        secret = tmp_pub_dir / 'secret.json'
        secret.write_text(json.dumps({text_hash: 'root-readable'}))
        cheat = path / params.answer_dir_name / params.cheat_file_name
        cheat.symlink_to(secret)
        with caplog.at_level(logging.WARNING, logger='sreweb.agent'):
            run(reg.tick())
        assert not cheat.is_symlink() and secret.exists()
        assert events == []
        assert store.read(p)[text_hash] == 'mine'
        assert [r.message for r in caplog.records] == [f"cheat file refused: {cheat}: a symbolic link"]
        assert p.cheat_warning.startswith('cheat file refused')
        cheat.write_text(json.dumps({text_hash: '42'}))    # a real cheat file afterwards
        run(reg.tick())
        assert store.read(p)[text_hash] == '42' and p.cheat_warning == ''

    def test_planted_directory_warned_once(self, tmp_pub_dir, caplog):
        path = make_project(tmp_pub_dir)
        reg = registry()
        AnswersStore(reg, hostname='pool1', pub_dir=str(tmp_pub_dir), owner=None)
        cheat = path / params.answer_dir_name / params.cheat_file_name
        cheat.mkdir()
        (cheat / 'x').write_text('')
        with caplog.at_level(logging.WARNING, logger='sreweb.agent'):
            run(reg.tick())
            run(reg.tick())
            run(reg.tick())
        assert cheat.is_dir()
        assert [r.message for r in caplog.records] == [f"cheat file refused: {cheat}: a directory (not removed)"]


class TestSchedulers:
    def test_odd_eval_interval_does_not_abort_the_tick(self, tmp_pub_dir):
        """A lab's eval_interval_without_exam_mode = inf made int() raise OverflowError from
        arm() inside on_added, which aborted every tick (security review, thirteenth Low
        finding): nan, the infinities, negative and non-numeric values mean no periodic
        evaluation, in the scheduler and in the project rows alike."""
        from sreweb.agent.registry import interval_seconds
        assert [interval_seconds(v) for v in (60, '60', 59.9, 0, None, '', 'soon', -5, float('nan'),
                                              float('inf'), float('-inf'))] == [60, 60, 59, 0, 0, 0, 0, 0, 0, 0, 0]
        assert interval_seconds(1e300) == int(1e300)
        make_project(tmp_pub_dir, eval_interval_without_exam_mode=float('inf'))
        reg = registry()
        sched = Schedulers(reg, FakeRunner(), exam_mode=lambda: False)

        async def go():
            await reg.tick()
            p = reg.get(RLN)
            assert p is not None and p.next_eval_at is None and p.to_dict()['eval_interval'] == 0
            assert Schedulers.eval_interval(p) == 0
            p.info['eval_interval_without_exam_mode'] = float('nan')
            sched.arm(p)
            assert p.next_eval_at is None
            p.info['eval_interval_without_exam_mode'] = 30
            sched.arm(p)
            assert p.next_eval_at is not None
        run(go())

    def test_periodic_eval(self, tmp_pub_dir):
        make_project(tmp_pub_dir, eval_interval_without_exam_mode=1)
        reg = registry()
        runner = FakeRunner()
        evaluated = []

        async def on_evaluated(project):
            evaluated.append(project.rln)

        sched = Schedulers(reg, runner, exam_mode=lambda: False, on_evaluated=on_evaluated)

        async def go():
            await reg.tick()
            p = reg.get(RLN)
            assert p.next_eval_at is not None
            p.next_eval_at = time.monotonic() - 1
            await reg.tick()
            await asyncio.sleep(0.05)
            assert runner.calls == [('alice', ['eval', '--', RLN])] and evaluated == [RLN]
            # a locked project is skipped, not queued
            p.next_eval_at = time.monotonic() - 1
            async with p.lock:
                await reg.tick()
            await asyncio.sleep(0.05)
            assert len(runner.calls) == 1
            # a failed evaluation: logged, nothing to tell
            runner.fail.add('eval')
            p.next_eval_at = time.monotonic() - 1
            await reg.tick()
            await asyncio.sleep(0.05)
            assert len(runner.calls) == 2 and evaluated == [RLN]
            # interval set to 0: disarmed
            p.info['eval_interval_without_exam_mode'] = 0
            sched.arm(p)
            assert p.next_eval_at is None
        run(go())

    def test_adopt_arms_periodic_eval(self, tmp_pub_dir):
        """A project this agent creates: the tick finds its directory (as a project of somebody
        else: nothing planned) before sre start ends, then the app adopts it; the adoption must
        arm the periodic evaluation.  It did not: a web project was never evaluated in the
        background until the agent restarted (its state file then made it managed at discovery)."""
        reg = registry()
        runner = FakeRunner()
        evaluated = []

        async def on_evaluated(project):
            evaluated.append(project.rln)

        Schedulers(reg, runner, exam_mode=lambda: False, on_evaluated=on_evaluated)

        async def go():
            await reg.tick()
            make_project(tmp_pub_dir, managed=False, eval_interval_without_exam_mode=1)
            await reg.tick()                       # found before the creation ends
            p = reg.get(RLN)
            assert not p.managed and p.next_eval_at is None
            assert await reg.adopt(RLN) is p and p.managed and p.next_eval_at is not None
            p.next_eval_at = time.monotonic() - 1
            await reg.tick()
            await asyncio.sleep(0.05)
            assert runner.calls == [('alice', ['eval', '--', RLN])] and evaluated == [RLN]
            # adopted before any tick saw it (a quick start): armed as well
            other = RLN.replace('alice', 'bob')
            make_project(tmp_pub_dir, rln=other, managed=False, eval_interval_without_exam_mode=1)
            q = await reg.adopt(other)
            assert q.managed and q.next_eval_at is not None
        run(go())

    def test_no_eval_in_exam_mode(self, tmp_pub_dir):
        make_project(tmp_pub_dir, eval_interval_without_exam_mode=1)
        reg = registry()
        runner = FakeRunner()
        Schedulers(reg, runner, exam_mode=lambda: True)

        async def go():
            await reg.tick()
            reg.get(RLN).next_eval_at = time.monotonic() - 1
            await reg.tick()
            await asyncio.sleep(0.05)
        run(go())
        assert runner.calls == []

    def test_close_project_evaluates_first(self, tmp_pub_dir):
        make_project(tmp_pub_dir, eval_before_exit=True)
        reg = registry()
        runner = FakeRunner()
        sched = Schedulers(reg, runner, exam_mode=lambda: False)
        run(reg.tick())
        run(sched.close_project(reg.get(RLN)))
        assert runner.calls == [('alice', ['eval', '--', RLN]), ('alice', ['stop', '--', RLN])]

    def test_close_project_failed_stop(self, tmp_pub_dir):
        make_project(tmp_pub_dir)
        reg = registry()
        runner = FakeRunner(fail={'stop'})
        sched = Schedulers(reg, runner, exam_mode=lambda: False)
        run(reg.tick())
        from sreweb.agent.runner import CommandError
        with pytest.raises(CommandError):
            run(sched.close_project(reg.get(RLN)))
        assert reg.get(RLN).closing is False

    def test_close_project_tells_whether_it_stopped(self, tmp_pub_dir):
        make_project(tmp_pub_dir)
        reg = registry()
        runner = FakeRunner()
        sched = Schedulers(reg, runner, exam_mode=lambda: False)
        run(reg.tick())
        p = reg.get(RLN)
        p.closing = True                                    # somebody else closes it
        assert run(sched.close_project(p)) is False and runner.calls == []
        p.closing = False
        assert run(sched.close_project(p)) is True and p.closing is True
        assert runner.calls == [('alice', ['stop', '--', RLN])]

    def test_close_project_evaluate_true_whatever_the_lab_and_the_exam_say(self, tmp_pub_dir):
        """``evaluate=True`` (the close of a logged-out user's project): the evaluation runs
        though the lab says eval_before_exit = False."""
        make_project(tmp_pub_dir, eval_before_exit=False)
        reg = registry()
        runner = FakeRunner()
        sched = Schedulers(reg, runner, exam_mode=lambda: True)
        run(reg.tick())
        assert run(sched.close_project(reg.get(RLN), evaluate=True)) is True
        assert runner.calls == [('alice', ['eval', '--', RLN]), ('alice', ['stop', '--', RLN])]

    def test_close_project_before_stop(self, tmp_pub_dir):
        """*before_stop* is asked after the evaluation, under the lock of the project; a false
        answer gives the stop up and leaves the project open to another close."""
        make_project(tmp_pub_dir)
        reg = registry()
        runner = FakeRunner()
        sched = Schedulers(reg, runner, exam_mode=lambda: False)
        run(reg.tick())
        p = reg.get(RLN)
        seen = []

        def asked(answer):
            async def before_stop(project):
                seen.append((project.rln, [call[1][0] for call in runner.calls], project.lock.locked(),
                             project.closing))
                if isinstance(answer, Exception):
                    raise answer
                return answer
            return before_stop

        assert run(sched.close_project(p, evaluate=True, before_stop=asked(False))) is False
        assert seen == [(RLN, ['eval'], True, True)] and p.closing is False and not p.lock.locked()
        assert runner.calls == [('alice', ['eval', '--', RLN])]
        # a check that raises stops nothing either, and the project is not left "closing"
        with pytest.raises(RuntimeError):
            run(sched.close_project(p, evaluate=False, before_stop=asked(RuntimeError('no answer'))))
        assert p.closing is False and len(runner.calls) == 1
        assert run(sched.close_project(p, evaluate=False, before_stop=asked(True))) is True
        assert runner.calls[1:] == [('alice', ['stop', '--', RLN])] and p.closing is True

    def test_close_project_that_could_not_run_sre_leaves_the_project_open(self, tmp_pub_dir):
        """Until the before_stop work only a CommandError of the stop put ``closing`` back: a
        sre that could not be run at all left the project closed to every later close."""
        make_project(tmp_pub_dir, eval_before_exit=True)
        reg = registry()

        class NoSre:
            async def run(self, user, args, **kw):
                raise FileNotFoundError(2, 'No such file or directory', '/opt/sre/sbin/sre')
        sched = Schedulers(reg, NoSre(), exam_mode=lambda: False)
        run(reg.tick())
        with pytest.raises(FileNotFoundError):
            run(sched.close_project(reg.get(RLN)))
        assert reg.get(RLN).closing is False

    def test_close_project_cancelled_stays_closing(self, tmp_pub_dir):
        """The agent is stopping and gave the close up: `close_managed_projects` counts the
        projects it could not close by that flag."""
        make_project(tmp_pub_dir)
        reg = registry()

        class Slow:
            async def run(self, user, args, **kw):
                await asyncio.sleep(60)
        sched = Schedulers(reg, Slow(), exam_mode=lambda: False)

        async def go():
            await reg.tick()
            task = asyncio.ensure_future(sched.close_project(reg.get(RLN)))
            await asyncio.sleep(0.01)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert reg.get(RLN).closing is True
        run(go())

    def test_idle_reaper(self, tmp_pub_dir):
        make_project(tmp_pub_dir)
        reg = registry()
        runner = FakeRunner()
        Schedulers(reg, runner, exam_mode=lambda: False, default_idle_timeout=10)

        async def go():
            await reg.tick()
            p = reg.get(RLN)
            p.last_activity = time.monotonic() - 20
            p.terminals['pc1'] = [object()]      # an open terminal keeps it alive
            await reg.tick()
            await asyncio.sleep(0.05)
            assert runner.calls == []
            p.terminals.clear()
            p.idle_timeout = 0                    # never, for this project
            await reg.tick()
            await asyncio.sleep(0.05)
            assert runner.calls == []
            p.idle_timeout = None
            await reg.tick()
            await asyncio.sleep(0.05)
            assert runner.calls == [('alice', ['stop', '--', RLN])]
        run(go())


class TestProjectView:
    def test_student_view(self):
        view = projectview.sanitise(make_info(), ALICE)
        assert view['title'] == 'Le DHCP' and view['lab_name'] == 'sre/dhcp.py'
        assert [m['name'] for m in view['machines']] == ['pc1', 'srv']
        assert view['machines'][0]['x11_host'] is False and 'lab_hash' not in view
        assert view['display'] == {'available': False} and 'display' not in view['tabs']
        assert view['machines'][0]['ports_text'] == '8080 -> 80 (tcp)'
        assert view['terminal_devices'] == [
            {'name': 'pc1', 'kind': 'machine', 'allow_connection': True, 'hidden': False},
            {'name': 'srv', 'kind': 'machine', 'allow_connection': False, 'hidden': False},
            {'name': 'lan', 'kind': 'switch', 'allow_connection': True, 'hidden': False}]
        assert '<h1>Bonjour</h1>' in view['informations_html'] and 'secret' not in view['informations_html']
        assert [q['title'] for q in view['questions']] == ['Pourquoi ?', 'Form']
        assert view['questions'][1]['chunks'][1] == {'type': 'field', 'name': 'ip', 'kind': 'line', 'options': [],
                                                     'lines': None, 'regex': '[0-9.]+', 'default': False, 'label': ''}
        assert view['states'] == [{'name': 'final', 'label': 'La solution', 'admin_only': False}]
        assert view['tabs'] == ['schema', 'informations', 'machines', 'networks', 'questions', 'evaluation',
                                'terminals', 'apply_config']
        assert view['instructor_view'] is False and view['has_instructor_texts'] is False
        assert view['languages'] == ['en', 'fr']

    def test_a_dropdown_starts_on_its_placeholder(self):
        """In the language the form is shown in; a German user reads the English text of this
        French lab, and its English placeholder."""
        for identity, language in ((ALICE, 'fr'), (Identity(login='alice', language='de'), 'en')):
            view = projectview.sanitise(dropdown_info(), identity)
            field, = [c for c in view['questions'][0]['chunks'] if c.get('kind') == 'select']
            assert field['options'] == [[params.form_choice_placeholder[language], ''], ['r1', 'r1'], ['r2', 'r2']]

    def test_english_fallback_and_exam(self):
        view = projectview.sanitise(make_info(), Identity(login='alice', language='de'), exam_mode=True)
        assert view['title'] == 'DHCP'             # English before the default language of the lab (fr)
        assert view['states'][0]['label'] == 'Solution' and view['questions'][0]['title'] == 'Why?'
        assert projectview.lang_priority(Identity(login='alice', language='de'), make_info()) == ['de', 'en', 'fr']
        assert projectview.lang_priority(ALICE, make_info()) == ['fr', 'en']        # her language is the lab's
        assert 'evaluation' not in view['tabs'] and 'apply_config' not in view['tabs']

    def test_instructor_view_of_an_instructor_project(self):
        info = make_info(instructor_mode=True)
        view = projectview.sanitise(info, Identity(login='prof', role='instructor', view='instructor', language='en'))
        assert 'secret' in view['informations_html'] and view['instructor_view'] is True
        assert [s['name'] for s in view['states']] == ['final', 'fault'] and view['states'][1]['admin_only']
        assert 'log' in view['tabs']
        # the view is refused on a plain project, even for an instructor
        plain = projectview.sanitise(make_info(), Identity(login='prof', role='instructor', view='instructor'))
        assert 'secret' not in plain['informations_html'] and plain['instructor_view'] is False
        # hidden machines: shown to instructors, never to students
        assert [m['name'] for m in projectview.sanitise(info, PROF)['machines']] == ['pc1', 'srv', 'probe']

    def test_instructor_on_a_student_project(self):
        prof = Identity(login='prof', role='instructor')
        view = projectview.sanitise(make_info(allow_self_grade=False), prof, privileged=True)
        # every device opens for them (privileged sre connect), as in a debug project
        assert [(d['name'], d['allow_connection']) for d in view['terminal_devices']] == \
            [('pc1', True), ('srv', True), ('probe', True), ('lan', True)]
        assert all(m['allow_connection'] for m in view['machines'])
        # the Evaluation tab of every project of somebody else (the last archived evaluation)
        assert 'evaluation' in view['tabs']
        assert 'evaluation' not in projectview.sanitise(make_info(allow_self_grade=False), ALICE)['tabs']
        # not privileged: the student's rules apply to the owner-instructor, the devices and the
        # Evaluation tab alike (their own evaluation is a self-evaluation)
        own = projectview.sanitise(make_info(), prof)
        assert [(d['name'], d['allow_connection']) for d in own['terminal_devices']] == \
            [('pc1', True), ('srv', False), ('probe', True), ('lan', True)]
        assert 'evaluation' in own['tabs']
        assert 'evaluation' not in projectview.sanitise(make_info(allow_self_grade=False), prof)['tabs']

    def test_schema_svg(self):
        import shutil
        if not shutil.which('neato'):
            pytest.skip('graphviz not installed')
        info = make_info(debug_project=True)
        svg = projectview.schema_svg(info, ALICE, {'curved': '1', 'sep': '4', 'icons': '0'})
        assert '<svg' in svg and 'pc1' in svg and 'probe' not in svg
        full = projectview.schema_svg(info, PROF, {'hidden': '1'})
        assert 'probe' in full
        # the Full Schema tab of a debug project, the "Instructor mode" button off (the state of
        # the page when it opens): the hidden machine all the same, as in the Qt GUI; the Schema
        # tab leaves it out
        no_view = Identity(login='prof', role='instructor')
        assert 'probe' in projectview.schema_svg(info, no_view, {'hidden': '1'})
        assert 'probe' not in projectview.schema_svg(info, no_view, {})
        # never for a student, and never on a project that is not a debug one
        assert 'probe' not in projectview.schema_svg(info, ALICE, {'hidden': '1'})
        assert 'probe' not in projectview.schema_svg(make_info(), PROF, {'hidden': '1'})
        # nor for a student watching the presentation of the debug project (the presenter's identity, flagged)
        assert 'probe' not in projectview.schema_svg(info, PROF.as_spectator(), {'hidden': '1'})
        with pytest.raises(ValueError):
            projectview.schema_svg(info, ALICE, {'order': 'random'})

    @staticmethod
    def _cable_info(**over) -> dict:
        """pc1 and srv joined by the cable-hub `wan` the hidden probe listens on, and by `back`."""
        info = make_info(**over)
        by_name = {m['name']: m for m in info['machines']}
        by_name['pc1']['interfaces'] += [{'network': 'wan', 'interface_name': 'eth1'},
                                         {'network': 'back', 'interface_name': 'eth2'}]
        by_name['srv']['interfaces'] += [{'network': 'wan', 'interface_name': 'eth1'},
                                         {'network': 'back', 'interface_name': 'eth2'}]
        by_name['probe']['interfaces'] = [{'network': 'wan', 'interface_name': 'eth0'}]
        info[params.info_cable_networks_keyword] = ['back', 'wan']
        # a cable-hub is a cable in a student's info.json, a cable-hub in a debug project's
        mode = params.network_mode_cable_hub if info['debug_project'] else params.network_mode_cable
        info['switches'] += [{'name': 'wan', 'mode': mode, 'allow_connection': True},
                             {'name': 'back', 'mode': mode, 'allow_connection': True}]
        return info

    def test_cable_hubs_of_a_debug_project(self):
        """Listed with their real mode for the instructor, not hidden (the students have the same
        rows); a Cable for a student watching the presentation, never told the hub."""
        info = self._cable_info(debug_project=True)
        prof = projectview.sanitise(info, PROF)
        assert [(s['name'], s['mode'], s['hidden']) for s in prof['switches']] == [
            ('lan', 'managed', False), ('wan', 'cable-hub', False), ('back', 'cable-hub', False)]
        # no console: not a device of the Terminals tab
        assert [d['name'] for d in prof['terminal_devices']] == ['pc1', 'srv', 'probe', 'lan']
        for identity in (PROF.as_spectator(), ALICE):
            view = projectview.sanitise(info, identity)
            assert [(s['name'], s['mode'], s['hidden']) for s in view['switches']] == [
                ('lan', 'managed', False), ('wan', 'cable', False), ('back', 'cable', False)]
            assert 'cable-hub' not in json.dumps(view)

    def test_cable_hubs_of_a_student_project(self):
        info = self._cable_info()
        for identity in (ALICE, PROF, PROF.as_spectator()):
            view = projectview.sanitise(info, identity)
            assert [(s['name'], s['mode'], s['hidden']) for s in view['switches']] == [
                ('lan', 'managed', False), ('wan', 'cable', False), ('back', 'cable', False)]
            assert not {'wan', 'back'} & {d['name'] for d in view['terminal_devices']}      # no console
        assert [(i['network'], i['interface_name']) for i in view['machines'][0]['interfaces']] == [
            ('lan', 'eth0'), ('wan', 'eth1'), ('back', 'eth2')]

    def test_schema_svg_draws_a_cable_hub_as_a_line(self):
        import shutil
        if not shutil.which('neato'):
            pytest.skip('graphviz not installed')
        line = '<title>pc1&#45;&#45;srv</title>'
        for info in (self._cable_info(), self._cable_info(debug_project=True)):
            for identity in (ALICE, PROF, PROF.as_spectator()):
                svg = projectview.schema_svg(info, identity, {'icons': '0'})
                assert svg.count(line) == 2 and '<title>wan</title>' not in svg and '<title>back</title>' not in svg
        # the Full Schema of the debug project: the hub the hidden probe is on, `back` still a line
        debug = self._cable_info(debug_project=True)
        full = projectview.schema_svg(debug, PROF, {'icons': '0', 'hidden': '1'})
        assert '<title>wan</title>' in full and '<title>probe&#45;&#45;wan</title>' in full
        assert full.count(line) == 1 and '<title>back</title>' not in full
        # never for a student, whatever they ask
        for identity in (ALICE, PROF.as_spectator()):
            assert '<title>wan</title>' not in projectview.schema_svg(debug, identity, {'icons': '0', 'hidden': '1'})
        # the PDF is the drawing of the Schema tab
        assert projectview.schema_pdf(debug, PROF, {'icons': '0', 'hidden': '1'}).startswith(b'%PDF')
        # without the key (an info.json of before): the hubs
        del debug[params.info_cable_networks_keyword]
        assert '<title>wan</title>' in projectview.schema_svg(debug, ALICE, {'icons': '0'})

    def test_spectator_of_a_debug_project(self):
        """A student watching the presentation of a debug project is served under the presenter's
        identity, flagged by the portal: nothing of the hidden machines (their entries, the
        network only they use, the Full Schema tab) nor the Log tab, which names them; the rest
        is the presenter's page (the instructor texts, every state)."""
        switches = [{'name': 'lan', 'mode': 'managed', 'allow_connection': True},
                    {'name': 'secret', 'mode': 'managed', 'allow_connection': False}]
        info = make_info(debug_project=True, switches=switches,       # probe, hidden, is alone on `secret`
                         container_engine='podman')
        prof = projectview.sanitise(info, PROF)
        assert [m['name'] for m in prof['machines']] == ['pc1', 'srv', 'probe']
        assert prof['container_engine'] == 'podman'
        assert [(s['name'], s['hidden']) for s in prof['switches']] == [('lan', False), ('secret', True)]
        assert [(d['name'], d['hidden']) for d in prof['terminal_devices']] == \
            [('pc1', False), ('srv', False), ('probe', True), ('lan', False), ('secret', True)]
        assert 'full_schema' in prof['tabs'] and 'log' in prof['tabs'] and prof['tabs'][-1] == 'data'
        watched = projectview.sanitise(info, PROF.as_spectator())
        assert [m['name'] for m in watched['machines']] == ['pc1', 'srv']
        assert [(s['name'], s['hidden']) for s in watched['switches']] == [('lan', False)]
        assert [d['name'] for d in watched['terminal_devices']] == ['pc1', 'srv', 'lan']
        assert watched['tabs'] == [t for t in prof['tabs'] if t not in ('full_schema', 'log', 'data')]
        assert 'probe' not in json.dumps(watched)
        # nor the engine running the project, which a debug project tells its instructor only
        assert watched['container_engine'] == '' and 'podman' not in json.dumps(watched)
        for key in ('informations_html', 'states', 'questions', 'instructor_view', 'debug_project'):
            assert watched[key] == prof[key], key
        assert watched['instructor_view'] is True and len(watched['states']) == 2
        # the presenter's button off: the same, without the instructor texts
        quiet = projectview.sanitise(info, Identity(login='prof', role='instructor').as_spectator())
        assert [m['name'] for m in quiet['machines']] == ['pc1', 'srv'] and quiet['instructor_view'] is False
        assert 'full_schema' not in quiet['tabs'] and 'log' not in quiet['tabs'] and 'data' not in quiet['tabs']

    def test_data_tab_of_a_debug_project_for_an_instructor_alone(self):
        """The Data tab (the secrets of the lab): the last tab of a debug project for an
        instructor, with or without the instructor view; listed for nobody else, and for no
        other project.  (The tab sends nothing: the route decides again, with the marker file.)"""
        debug = make_info(debug_project=True)
        for identity in (PROF, Identity(login='prof', role='instructor'), Identity(login='colleague', role='instructor')):
            tabs = projectview.sanitise(debug, identity)['tabs']
            assert tabs[-2:] == ['log', 'data']
            assert 'data' not in projectview.sanitise(debug, identity.as_spectator())['tabs']
        for student in (ALICE, Identity(login='bob'), Identity(login='bob').as_participant()):
            assert 'data' not in projectview.sanitise(debug, student)['tabs']
        for other in (make_info(), make_info(instructor_mode=True)):
            for identity in (PROF, Identity(login='prof', role='instructor'), ALICE):
                for privileged in (False, True):
                    assert 'data' not in projectview.sanitise(other, identity, privileged=privileged)['tabs']

    def test_spectator_of_a_project_without_hidden_machine_gets_the_presenters_view(self):
        """The flag changes nothing on the other projects: an instructor-mode project keeps its
        Log tab with the presenter's instructor view, a standard one is as before."""
        for over in ({'instructor_mode': True}, {}):
            info = make_info(**over)
            info['machines'] = info['machines'][:2]        # a real info.json lists no hidden machine there
            for identity in (PROF, Identity(login='prof', role='instructor')):
                assert projectview.sanitise(info, identity.as_spectator()) == projectview.sanitise(info, identity)
        assert 'log' in projectview.sanitise(make_info(instructor_mode=True), PROF.as_spectator())['tabs']


class TestDisplayView:
    def test_display_needs_the_host_and_a_visible_x11_machine(self):
        info = make_info()
        info['machines'][0]['x11_host'] = True
        view = projectview.sanitise(info, ALICE, display_enabled=True)
        assert view['display'] == {'available': True} and view['machines'][0]['x11_host'] is True
        assert view['tabs'].index('display') == view['tabs'].index('terminals') + 1
        # the host runs no display, or the lab has no x11 machine, or only a hidden one
        assert projectview.sanitise(info, ALICE)['display'] == {'available': False}
        assert projectview.sanitise(make_info(), ALICE, display_enabled=True)['display'] == {'available': False}
        hidden = make_info()
        hidden['machines'][2]['x11_host'] = True
        for identity in (ALICE, PROF):
            view = projectview.sanitise(hidden, identity, display_enabled=True)
            assert view['display'] == {'available': False} and 'display' not in view['tabs']

    def test_state_file_keeps_the_display(self, tmp_pub_dir):
        make_project(tmp_pub_dir)
        reg = registry()
        run(reg.tick())
        p = reg.get(RLN)
        assert p.display is None and p.display_clients == []
        p.display = {'number': 12, 'cookie': 'ab' * 16}
        reg.write_state(p, force=True)
        state = json.loads((tmp_pub_dir / 'web-agent' / f'{RLN}.json').read_text())
        assert state['display'] == {'number': 12, 'cookie': 'ab' * 16}
        reg2 = registry()
        run(reg2.tick())
        assert reg2.get(RLN).display == {'number': 12, 'cookie': 'ab' * 16}
        # a malformed entry is ignored
        for bad in ({'number': '12', 'cookie': 'ab' * 16}, {'number': 12, 'cookie': 'xyz'}, {'number': True, 'cookie': 'ab'}, 12):
            state['display'] = bad
            (tmp_pub_dir / 'web-agent' / f'{RLN}.json').write_text(json.dumps(state))
            reg3 = registry()
            run(reg3.tick())
            assert reg3.get(RLN).display is None, bad

    def test_removed_hooks(self, tmp_pub_dir):
        async def go():
            path = make_project(tmp_pub_dir)
            reg = registry()
            seen = []

            async def hook(project):
                seen.append(project.rln)

            reg.on_removed.append(hook)
            await reg.tick()
            assert seen == []
            import shutil
            shutil.rmtree(path)
            await reg.tick()
            assert seen == [RLN]
            make_project(tmp_pub_dir)
            await reg.tick()
            await reg.stop()
            assert seen == [RLN, RLN]
        run(go())


class TestCanonicalLab:
    """The lab file a project really runs (symlinks resolved through the lab tree), next to the
    lab name the student picked: the key the Watch summaries group the projects by."""

    def test_symlinked_lab_resolves_to_the_file(self, tmp_pub_dir, tmp_lab_dir, monkeypatch):
        monkeypatch.setattr(params, 'shipped_lab_dir', str(tmp_lab_dir))
        (tmp_lab_dir / 'sre').mkdir()
        (tmp_lab_dir / 'sre' / 'dns1.py').write_text('')
        (tmp_lab_dir / 's3' / 'r306').mkdir(parents=True)
        (tmp_lab_dir / 's3' / 'r306' / 'dns1.py').symlink_to('../../sre/dns1.py')
        linked = '20261109104225@@@s3@r306@dns1.py@@@wbouzga'
        make_project(tmp_pub_dir, rln=linked, managed=False, lab_name='s3@r306@dns1.py')
        make_project(tmp_pub_dir, rln='20261109104230@@@sre@dns1.py@@@alice', lab_name='sre@dns1.py')
        make_project(tmp_pub_dir, rln='20261109104240@@@gone@x.py@@@bob', lab_name='gone@x.py')
        reg = registry()
        run(reg.tick())
        by_owner = {p.owner: p for p in reg.projects.values()}
        assert (by_owner['wbouzga'].lab_name, by_owner['wbouzga'].canonical_lab) == ('s3@r306@dns1.py', 'sre@dns1.py')
        assert (by_owner['alice'].lab_name, by_owner['alice'].canonical_lab) == ('sre@dns1.py', 'sre@dns1.py')
        assert by_owner['bob'].canonical_lab == 'gone@x.py'                  # a lab no longer on disk: its name
        rows = {p.owner: p.to_dict() for p in reg.projects.values()}
        assert rows['wbouzga']['canonical_lab'] == 'sre@dns1.py' and rows['wbouzga']['lab_name'] == 's3@r306@dns1.py'
        run(reg.stop())


class TestTheStateFileReadBack:
    @pytest.mark.parametrize('number, kept', [(0, True), (90, True), (999, True), (1000, False), (-1, False),
                                              (10 ** 12, False), (True, False), ('90', False), (90.0, False)])
    def test_a_display_number_is_one_a_display_may_have(self, tmp_pub_dir, number, kept):
        """It goes into paths and into the arguments of the X server of the project."""
        make_project(tmp_pub_dir)
        (tmp_pub_dir / 'web-agent' / f'{RLN}.json').write_text(
            json.dumps({'idle_timeout': None, 'display': {'number': number, 'cookie': 'c0ffee'}}))
        reg = registry()
        run(reg.tick())
        assert reg.get(RLN).display == ({'number': number, 'cookie': 'c0ffee'} if kept else None)

    def test_a_state_file_is_the_agents_alone(self, tmp_pub_dir):
        """Whatever the mode of its directory, which a site may have made: the file holds the
        cookie of the display of its project."""
        make_project(tmp_pub_dir)
        state_dir = tmp_pub_dir / 'web-agent'
        state_dir.chmod(0o755)
        (state_dir / f'{RLN}.json').chmod(0o644)
        reg = registry()
        run(reg.tick())
        reg.write_state(reg.get(RLN), force=True)
        written = state_dir / f'{RLN}.json'
        assert stat.S_IMODE(written.stat().st_mode) == 0o600
        assert json.loads(written.read_text())['owner'] == 'alice'
        # a temporary file an agent that was killed left, with the mode of before
        left = state_dir / f'.{RLN}.json.tmp'
        left.write_text('{"cut sho')
        left.chmod(0o644)
        reg.write_state(reg.get(RLN), force=True)
        assert stat.S_IMODE(written.stat().st_mode) == 0o600 and not left.exists()
        assert json.loads(written.read_text())['owner'] == 'alice'

    def test_the_state_is_never_written_through_a_link(self, tmp_pub_dir, caplog):
        make_project(tmp_pub_dir)
        state_dir = tmp_pub_dir / 'web-agent'
        reg = registry()
        run(reg.tick())
        before = (state_dir / f'{RLN}.json').read_text()
        elsewhere = tmp_pub_dir / 'a file elsewhere'
        elsewhere.write_text('as it was')
        (state_dir / f'.{RLN}.json.tmp').symlink_to(elsewhere)
        with caplog.at_level(logging.WARNING, logger='sreweb.agent'):
            reg.write_state(reg.get(RLN), force=True)
        assert elsewhere.read_text() == 'as it was'
        assert (state_dir / f'{RLN}.json').read_text() == before and not (state_dir / f'{RLN}.json').is_symlink()
        assert 'cannot write the state' in caplog.text
