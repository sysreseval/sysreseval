"""The exams of the web front-end (``src/sreweb/portal/exams.py``, ``examstore.py``,
``examprojects.py``, the ``/api/exam`` and ``/api/exams`` routes): the model and the registry
alone with fake sockets and a fixed clock, the store on a fake database, then the whole thing
through the portal of test_web_portal.py (proxy mode, a real agent on the fake ``sre``)."""
import asyncio
import collections
import contextlib
import ipaddress
import json
import logging
import time
import urllib.parse
from datetime import datetime
from pathlib import Path

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

from aiohttp import web                                       # noqa: E402
import test_web_portal as P                                   # noqa: E402  (the harness of the portal)
import test_agent_api as A                                    # noqa: E402  (the calls of the fake sre)
import test_web_presentation as T                             # noqa: E402  (the fakes and the identities)
from test_web_accessdb import FakeServer, Down, Broken, config as db_config   # noqa: E402
from sreweb.agent.runner import RESULT_FULL                   # noqa: E402
from sreweb.config import ExamsConfig                         # noqa: E402
from sreweb.identity import Identity                          # noqa: E402
from sreweb.portal import exams as X                          # noqa: E402
from sreweb.portal import examstore as XS                     # noqa: E402
from sreweb.portal import examprojects as XP                  # noqa: E402
from sreweb.portal import examsockets as XK                   # noqa: E402
from sreweb.portal import presentation as PR                  # noqa: E402
from sreweb.portal.accessdb import HistoryError               # noqa: E402
from sreweb.portal.accesslog import parse_line                # noqa: E402
from sreweb.portal.routes import MAX_FLAVOR_JSON              # noqa: E402

ALICE, BOB, CAROL, PROF = T.ALICE, T.BOB, T.CAROL, T.PROF      # alice, bob: INFO1; carol: INFO2
run = T.run
FakeWatcher = T.FakeWatcher
Clock = T.Clock
NOW = 1_700_000_000.0           # 2023-11-14T22:13:20+00:00
DHCP, SSH, EXAM1 = 'sre/dhcp.py', 's4/tp_ssh', 'sre/_EXAM_/exam1.py'
CFG = ExamsConfig()             # lead 10 min, pre-start 5 min, evaluation 60 s, close after 1 h


class FakeMemberships:
    """``groups.Memberships`` as the registry uses it: custom groups by key."""

    def __init__(self, groups=None, people=None):
        self.groups = groups or {}
        self.people = people or {}
        self.refreshed = 0

    async def refresh(self, *, force=False):
        self.refreshed += 1

    def members_of(self, keys):
        found = set()
        for key in keys:
            found |= set(self.groups.get(key, ()))
        return found

    def is_member(self, login, keys, department=''):
        keys = set(keys)
        if department and f'department:{department}' in keys:
            return True
        return login in self.members_of(keys)

    def person_row(self, login):
        return self.people.get(login, {'login': login, 'fullname': '', 'group': ''})


def spec(**over) -> dict:
    """A parsed definition (``parse_exam``) of an exam on the DHCP lab for INFO1, 90 minutes."""
    body = {'title': 'Partiel', 'audience': {'groups': ['department:INFO1']}, 'labs': [DHCP], 'duration': 90}
    body.update(over)
    return X.parse_exam(body, cfg=CFG, now=NOW)


def registry(now=NOW, memberships=None, store=None):
    clock = Clock(now)
    presence = PR.Presence(clock=clock)
    return clock, presence, X.Exams(presence, store, memberships=memberships, clock=clock, cfg=CFG)


def pushed(exam_id, phase) -> dict:
    return {'t': 'exam', 'id': exam_id, 'phase': phase}


def row(lab, rln, host='a01', owner='alice', exam=1) -> dict:
    """A project row as ``GET /api/projects`` gives it (the lab in the @ form): a project
    started for the exam *exam* (what its agent tells: the id of the exam object it carries;
    the first exam of a registry is 1), or with ``exam=None`` a plain project."""
    return {'lab_name': lab.replace('/', '@'), 'running_lab_name': rln, 'host': host, 'owner': owner,
            'started_at': '20261104100000', 'exam': None if exam is None else {'id': str(exam), 'title': 'Partiel'}}


async def listed(reg, exam, login, rows, **kw) -> bool:
    """``Exams.observe()`` of a listing whose exam projects the portal started: the host of each
    row of *login* that carries the exam was sent the start of its lab for them first
    (``Exams.note_asked``, what the start route does before a start leaves).  The tests about a
    host that was asked nothing call ``observe()`` itself."""
    for r in rows:
        if r.get('owner', login) == login and X.exam_id_of_row(r) == str(exam.id):
            await reg.note_asked(exam, login, X.normal_lab(r.get('lab_name')), r.get('host'))
    return await reg.observe(exam, login, rows, **kw)


# ---------------------------------------------------------------------------------------------
# the model
# ---------------------------------------------------------------------------------------------

class TestNames:
    def test_lab_forms(self):
        assert X.normal_lab('sre@dhcp.py') == DHCP and X.normal_lab(DHCP) == DHCP and X.normal_lab(None) == ''
        assert X.lab_of_rln('20261104100000@@@sre@dhcp.py@@@alice') == DHCP
        assert X.lab_of_rln('bad') is None and X.lab_of_rln('') is None

    def test_exam_lab(self):
        assert X.ExamLab.parse(DHCP) == X.ExamLab(DHCP, None)
        assert X.ExamLab.parse({'lab': EXAM1, 'flavor': ' hard '}) == X.ExamLab(EXAM1, 'hard')
        assert X.ExamLab.parse({'lab': DHCP, 'flavor': ''}).flavor is None
        for bad in ('', 'sre@dhcp.py', '/abs', 'a/../b', {'lab': DHCP, 'flavor': 'h-1'}, 3, {'lab': DHCP, 'flavor': 2}):
            with pytest.raises(ValueError):
                X.ExamLab.parse(bad)


class TestParseExam:
    def test_minimal_and_defaults(self):
        s = spec()
        assert s['title'] == 'Partiel' and s['logins'] == set() and s['groups'] == {'department:INFO1'}
        assert s['labs'] == [X.ExamLab(DHCP)] and s['duration'] == 5400
        assert (s['start_after'], s['end_before'], s['ended_at'] if 'ended_at' in s else None) == (None, None, None)
        assert (s['lead'], s['pre_start'], s['eval_interval'], s['networks']) == (600, 300, 60, [])

    def test_every_field(self):
        s = spec(title='  Partiel   réseau ', audience={'logins': ['alice'], 'groups': ['INFO1', 'custom:tp1']},
                 labs=[{'lab': EXAM1, 'flavor': 'hard'}, SSH], duration=None, start_after=NOW + 3600,
                 end_before=datetime.fromtimestamp(NOW + 7200).astimezone().isoformat(), lead=15, pre_start=2,
                 networks=['10.0.0.0/8', '192.0.2.1'], eval_interval=120)
        assert s['title'] == 'Partiel réseau' and s['logins'] == {'alice'}
        assert s['groups'] == {'department:INFO1', 'custom:tp1'}
        assert s['labs'] == [X.ExamLab(EXAM1, 'hard'), X.ExamLab(SSH)]
        assert (s['duration'], s['start_after'], s['end_before']) == (None, NOW + 3600, NOW + 7200)
        assert (s['lead'], s['pre_start'], s['eval_interval']) == (900, 120, 120)
        assert s['networks'] == [ipaddress.ip_network('10.0.0.0/8'), ipaddress.ip_network('192.0.2.1/32')]

    def test_known_labs(self):
        assert X.parse_exam({'title': 't', 'audience': ['alice'], 'labs': [DHCP], 'duration': 1}, cfg=CFG, now=NOW,
                            known_labs={DHCP, SSH})['labs'] == [X.ExamLab(DHCP)]
        with pytest.raises(ValueError, match="unknown lab 'x.py'"):
            X.parse_exam({'title': 't', 'audience': ['alice'], 'labs': ['x.py'], 'duration': 1}, cfg=CFG, now=NOW,
                         known_labs={DHCP})

    @pytest.mark.parametrize('over, fragment', [
        ({'title': ''}, 'title'),
        ({'title': 'x' * 201}, 'title'),
        ({'audience': {}}, 'audience is empty'),
        ({'audience': {'logins': ['bad login']}}, 'invalid login'),
        ({'labs': []}, 'at least one lab'),
        ({'labs': [DHCP, DHCP]}, 'twice'),
        ({'labs': [f'l{i}.py' for i in range(21)]}, 'at most'),
        ({'duration': None}, 'duration or an end'),
        ({'duration': 0}, 'duration'),
        ({'duration': 'long'}, 'duration'),
        ({'start_after': 'yesterday'}, 'start_after'),
        ({'start_after': NOW + 10, 'end_before': NOW + 5}, 'end must come after'),
        ({'end_before': NOW - 5}, 'in the past'),
        ({'lead': -1}, 'lead'),
        ({'pre_start': 'x'}, 'pre_start'),
        ({'networks': ['10.0.0.300']}, 'networks'),
        ({'networks': 'all'}, 'networks'),
        ({'networks': [f'10.{i}.0.0/16' for i in range(51)]}, 'at most'),
        ({'eval_interval': 0}, 'eval_interval'),
        ({'eval_interval': 'fast'}, 'eval_interval'),
        ({'record_sessions': 'yes'}, 'record_sessions'),
        ({'record_sessions': 1}, 'record_sessions'),
    ])
    def test_refused(self, over, fragment):
        with pytest.raises(ValueError, match=fragment):
            spec(**over)

    def test_the_terminals_are_recorded_unless_told_otherwise(self):
        assert spec()['record_sessions'] is True and spec(record_sessions=None)['record_sessions'] is True
        clock, presence, reg = registry()
        exam = run(reg.create(PROF, spec(record_sessions=False)))
        assert exam.record_sessions is False and exam.to_dict(NOW)['record_sessions'] is False
        edited = X.parse_exam({'title': 'New'}, cfg=CFG, now=NOW, current=exam)
        assert edited['record_sessions'] is False                   # an edit that does not say: kept
        edited = X.parse_exam({'record_sessions': True}, cfg=CFG, now=NOW, current=exam)
        run(reg.update(exam.id, edited))
        assert exam.record_sessions is True

    def test_edit_keeps_the_rest(self):
        clock, presence, reg = registry()
        exam = run(reg.create(PROF, spec(start_after=NOW + 3600, end_before=NOW + 7200)))
        edited = X.parse_exam({'title': 'New', 'lead': 20}, cfg=CFG, now=NOW, current=exam)
        assert edited['title'] == 'New' and edited['lead'] == 1200 and edited['duration'] == 5400
        assert edited['start_after'] == NOW + 3600 and edited['groups'] == {'department:INFO1'}
        with pytest.raises(ValueError, match="end must come after"):
            X.parse_exam({'end_before': NOW + 60}, cfg=CFG, now=NOW, current=exam)
        with pytest.raises(ValueError, match="in the past"):
            X.parse_exam({'end_before': NOW - 60}, cfg=CFG, now=NOW, current=exam)
        # an edit that leaves end_before alone is not refused because it is past meanwhile
        assert X.parse_exam({'title': 'Late'}, cfg=CFG, now=NOW + 8000, current=exam)['end_before'] == NOW + 7200

    def test_selection_and_minutes(self):
        assert X.parse_selection({'all': True}) == (True, set(), set(), set())
        assert X.parse_selection({'logins': ['alice'], 'groups': ['INFO1']}) == (False, {'alice'}, {'department:INFO1'},
                                                                                 set())
        # the machines of the exam are selected like its students, alone or with them
        assert X.parse_selection({'hosts': ['z01', ' z02 ']}) == (False, set(), set(), {'z01', 'z02'})
        assert X.parse_selection({'logins': ['bob'], 'hosts': ['z01']}) == (False, {'bob'}, set(), {'z01'})
        for bad in ({}, {'all': False}, {'logins': 'alice'}, [], {'logins': ['bad login']}, {'hosts': 'z01'},
                    {'hosts': []}, {'hosts': [3]}, {'hosts': ['z01', 'z01']}):
            with pytest.raises(ValueError):
                X.parse_selection(bad)
        assert X.parse_extra_minutes(10) == 10 and X.parse_extra_minutes(-5.0) == -5
        for bad in (0, 1.5, 'ten', True, 10 ** 6):
            with pytest.raises(ValueError):
                X.parse_extra_minutes(bad)


class TestPhases:
    """The clock of one student, by the exam alone."""

    def exam(self, **over) -> X.Exam:
        _, _, reg = registry()
        return run(reg.create(PROF, spec(**over)))

    def test_without_start_time(self):
        exam = self.exam()
        assert exam.phase(None, NOW) == X.PHASE_STARTING and exam.status(NOW) == X.STATUS_RUNNING
        m = exam.member('alice', create=True)
        assert exam.phase(m, NOW) == X.PHASE_STARTING and exam.end_at(m) is None and not exam.may_start(m, NOW)
        m.projects[DHCP] = {'host': 'a01', 'rln': 'r1', 'synced': None}
        assert exam.may_start(m, NOW)
        m.started_at = NOW + 30
        assert exam.phase(m, NOW + 30) == X.PHASE_ACTIVE and exam.end_at(m) == NOW + 30 + 5400
        assert exam.phase(m, NOW + 30 + 5399) == X.PHASE_ACTIVE
        assert exam.phase(m, NOW + 30 + 5400) == X.PHASE_ENDED
        m.dismissed_at = NOW + 30 + 5401
        assert exam.phase(m, NOW + 30 + 5401) == X.PHASE_DONE
        assert exam.status(NOW + 9000) == X.STATUS_RUNNING      # no end time, no End now: it runs

    def test_with_a_window(self):
        start = NOW + 3600
        exam = self.exam(start_after=start, end_before=start + 3000, duration=90)    # the window is shorter
        assert exam.hide_at() == start - 600 and exam.prestart_at() == start - 300
        m = exam.member('alice', create=True)
        assert exam.phase(m, start - 601) == X.PHASE_SCHEDULED and exam.status(start - 601) == X.STATUS_SCHEDULED
        assert exam.phase(m, start - 600) == X.PHASE_WAITING
        m.projects[DHCP] = {'host': 'a01', 'rln': 'r1', 'synced': None}
        assert not exam.may_start(m, start - 1) and exam.may_start(m, start)
        m.started_at = start
        assert exam.end_at(m) == start + 3000                    # end_before wins over the duration
        assert exam.phase(m, start + 2999) == X.PHASE_ACTIVE and exam.phase(m, start + 3000) == X.PHASE_ENDED
        # a late starter ends at end_before whatever the duration
        late = exam.member('bob', create=True)
        late.started_at = start + 2000
        assert exam.end_at(late) == start + 3000
        # somebody who never started: past once the window closed
        assert exam.phase(exam.member('carol', create=True), start + 3000) == X.PHASE_PAST
        assert exam.phase(None, start + 3000) == X.PHASE_PAST
        assert exam.status(start + 3000) == X.STATUS_PAST

    def test_extra_minutes_and_end_now(self):
        exam = self.exam()
        m = exam.member('alice', create=True)
        m.started_at = NOW
        m.extra_minutes = 10
        assert exam.end_at(m) == NOW + 5400 + 600
        m.ended_at = NOW + 100
        assert exam.end_at(m) == NOW + 100 and exam.phase(m, NOW + 100) == X.PHASE_ENDED
        m.ended_at = None
        exam.ended_at = NOW + 50
        assert exam.end_at(m) == NOW + 50 and exam.status(NOW + 50) == X.STATUS_PAST
        # minutes taken beyond the time left: the end is the start, never before (the agents refuse it)
        exam.ended_at = None
        m.extra_minutes = -200
        assert exam.end_at(m) == NOW and exam.phase(m, NOW + 1) == X.PHASE_ENDED
        # the extra minutes push past end_before too (an explicit decision of the instructor)
        exam = self.exam(start_after=NOW + 60, end_before=NOW + 1000)
        m = exam.member('alice', create=True)
        m.started_at = NOW + 60
        m.extra_minutes = 5
        assert exam.end_at(m) == NOW + 1000 + 300

    def test_allotted_and_elapsed(self):
        """The time allotted to a student (the length of their clock) and the time they spent."""
        exam = self.exam()
        # before their start: the duration of the exam and their extra minutes, nothing elapsed
        assert exam.allotted(None) == 5400 and exam.elapsed(None, NOW) is None
        m = exam.member('alice', create=True)
        m.extra_minutes = 10
        assert exam.allotted(m) == 6000 and exam.elapsed(m, NOW) is None
        m.extra_minutes = -200
        assert exam.allotted(m) == 0
        # started: from their start to their end, the time spent stopping at that end
        m.extra_minutes = 10
        m.started_at = NOW
        assert exam.allotted(m) == 6000
        assert (exam.elapsed(m, NOW), exam.elapsed(m, NOW + 90), exam.elapsed(m, NOW + 9000)) == (0, 90, 6000)
        assert exam.elapsed(m, NOW - 5) == 0
        # an End now cuts both
        m.ended_at = NOW + 100
        assert exam.allotted(m) == 100 and exam.elapsed(m, NOW + 500) == 100
        m.ended_at = None
        # minutes taken beyond the time left: nothing allotted
        m.extra_minutes = -200
        assert exam.allotted(m) == 0 and exam.elapsed(m, NOW + 500) == 0
        # the end-before time cuts the duration, the extra minutes go past it
        exam = self.exam(start_after=NOW + 60, end_before=NOW + 1000)
        m = exam.member('alice', create=True)
        m.started_at = NOW + 60
        assert exam.allotted(m) == 940
        m.extra_minutes = 5
        assert exam.allotted(m) == 1240
        # no duration: the window alone, unknown until they start
        exam = self.exam(duration=None, start_after=NOW, end_before=NOW + 1000)
        m = exam.member('alice', create=True)
        assert exam.allotted(m) is None and exam.allotted(None) is None
        m.started_at = NOW + 400
        assert exam.allotted(m) == 600 and exam.elapsed(m, NOW + 500) == 100

    def test_audience(self):
        memberships = FakeMemberships({'custom:tp1': {'carol'}})
        _, _, reg = registry(memberships=memberships)
        exam = run(reg.create(PROF, spec(audience={'logins': ['dave'], 'groups': ['INFO1', 'custom:tp1']})))
        assert exam.includes('dave') and exam.includes('alice', 'INFO1') and exam.includes('carol', 'INFO2')
        assert not exam.includes('bob', 'INFO2') and not exam.includes('bob')
        assert reg.members_of(exam) == {'dave', 'carol'}        # alice connects: she is counted
        presence = reg.presence
        presence.add(ALICE, '/projects', FakeWatcher())
        assert reg.members_of(exam) == {'dave', 'carol', 'alice'}
        assert reg.resolve(exam, {'dave'}, {'department:INFO1'}) == {'dave', 'alice'}
        assert reg.resolve(exam, set(), {'custom:tp1'}) == {'carol'}
        with pytest.raises(ValueError, match="not in the audience"):
            reg.resolve(exam, {'bob'}, set())
        # without memberships only the department string of the identity tells
        _, _, reg2 = registry()
        exam2 = run(reg2.create(PROF, spec(audience={'groups': ['INFO1', 'custom:tp1']})))
        assert exam2.includes('alice', 'INFO1') and not exam2.includes('carol', 'INFO2')

    def test_summary(self):
        exam = self.exam(start_after=NOW + 3600, networks=['10.0.0.0/8'])
        d = exam.to_dict(NOW, 3)
        assert d['id'] == 1 and d['status'] == 'scheduled' and d['members'] == 3
        assert d['audience'] == {'logins': [], 'groups': ['department:INFO1']}
        assert d['labs'] == [{'lab': DHCP, 'flavor': None}] and d['duration'] == 90
        assert (d['lead'], d['pre_start'], d['eval_interval'], d['networks']) == (10, 5, 60, ['10.0.0.0/8'])
        assert (d['start_at'], d['prestart_at'], d['hide_at']) == (NOW + 3600, NOW + 3300, NOW + 3000)


# ---------------------------------------------------------------------------------------------
# the registry
# ---------------------------------------------------------------------------------------------

class TestRegistry:
    def test_create_binds_and_tells_the_connected_students(self):
        clock, presence, reg = registry()
        wa, wb, wp = FakeWatcher(), FakeWatcher(), FakeWatcher()
        presence.add(ALICE, '/projects', wa)
        presence.add(CAROL, '/projects', wb)
        presence.add(PROF, '/exams', wp)
        exam = run(reg.create(PROF, spec()))
        assert exam.id == 1 and reg.get(1) is exam and reg.get('1') is exam and reg.get('x') is None
        assert wa.sent == [pushed(1, 'starting')] and wb.sent == [] and wp.sent == []
        assert set(reg.shown) == {'alice'} and reg.shown['alice'][:2] == (1, 'starting')
        assert reg.for_login('alice', 'INFO1') == (exam, None, 'starting')
        assert reg.for_login('carol', 'INFO2') is None and reg.for_login('prof') is None
        # a second page of alice: nothing new for her login (the browser asks GET /api/exam)
        wa2 = FakeWatcher()
        presence.add(ALICE, '/open', wa2)
        run(reg.resync({'alice'}))
        assert wa2.sent == [] and len(wa.sent) == 1
        # she leaves: forgotten; back: told again
        presence.remove(presence._sockets['alice'][0])
        presence.remove(presence._sockets['alice'][0])
        run(reg.resync({'alice'}))
        assert reg.shown == {}
        wa3 = FakeWatcher()
        presence.add(ALICE, '/projects', wa3)
        run(reg.resync({'alice'}))
        assert wa3.sent == [pushed(1, 'starting')]

    def test_earliest_exam_wins(self):
        clock, presence, reg = registry()
        later = run(reg.create(PROF, spec(title='Later', start_after=NOW + 1200)))
        sooner = run(reg.create(PROF, spec(title='Sooner', start_after=NOW + 900, labs=[SSH])))
        assert [e.title for e in reg.listing()] == ['Sooner', 'Later']
        assert reg.for_login('alice', 'INFO1', NOW) is None                  # both before their lead
        assert reg.for_login('alice', 'INFO1', NOW + 300)[0] is sooner         # Sooner's lead window
        assert reg.for_login('alice', 'INFO1', NOW + 700)[0] is sooner         # both waiting: the earliest
        run(reg.end_now(sooner.id, None, now=NOW + 1000))
        assert reg.for_login('alice', 'INFO1', NOW + 1000)[0] is later         # Sooner past for the never-started

    def test_project_and_start_access(self):
        clock, presence, reg = registry()
        rln_dhcp, rln_ssh = '20261104100000@@@sre@dhcp.py@@@alice', '20261104090000@@@s4@tp_ssh@@@alice'
        assert reg.project_access('alice', 'INFO1', rln_ssh) == (True, '')
        assert reg.start_access('alice', 'INFO1', SSH) == (True, '')
        start = NOW + 3600
        exam = run(reg.create(PROF, spec(start_after=start)))
        assert reg.project_access('alice', 'INFO1', rln_ssh, NOW) == (True, '')          # scheduled: free
        clock.now = start - 600                                                           # waiting
        assert reg.project_access('alice', 'INFO1', rln_ssh) == (False, X.REASON_OTHER_LAB)
        # a project of the exam lab that the exam has not recorded is none of its projects
        assert reg.project_access('alice', 'INFO1', rln_dhcp) == (False, X.REASON_OTHER_PROJECT)
        assert reg.start_access('alice', 'INFO1', SSH) == (False, X.REASON_OTHER_LAB)
        assert reg.start_access('alice', 'INFO1', DHCP) == (False, f"the exam projects start at {X.iso_utc(start - 300)}")
        clock.now = start - 300                                                           # the pre-start
        assert reg.start_access('alice', 'INFO1', DHCP) == (True, '')
        assert reg.project_access('alice', 'INFO1', rln_dhcp) == (False, X.REASON_OTHER_PROJECT)
        assert run(listed(reg, exam, 'alice', [row(DHCP, rln_dhcp)]))                      # recorded, clock not started
        m = exam.members['alice']
        assert m.projects == {DHCP: {'host': 'a01', 'rln': rln_dhcp, 'synced': None}} and m.started_at is None
        assert m.extras == [] and reg.project_access('alice', 'INFO1', rln_dhcp) == (False, X.REASON_NOT_STARTED)
        assert reg.exam_project('alice', rln_dhcp) == (exam, m) and reg.exam_project('alice', rln_ssh) is None
        clock.now = start                                                                 # the tick starts her clock
        run(reg.tick())
        assert m.started_at == start and exam.phase(m, start) == X.PHASE_ACTIVE
        assert reg.project_access('alice', 'INFO1', rln_dhcp) == (True, '')
        assert reg.project_access('alice', 'INFO1', rln_ssh) == (False, X.REASON_OTHER_LAB)
        assert reg.start_access('alice', 'INFO1', DHCP) == (True, '')                     # another one: the route refuses
        clock.now = start + 5400                                                          # ended
        assert reg.project_access('alice', 'INFO1', rln_dhcp) == (False, X.REASON_OVER)
        assert reg.start_access('alice', 'INFO1', DHCP) == (False, X.REASON_OVER)
        assert run(reg.dismiss(exam.id, 'alice')) == X.PHASE_DONE
        assert reg.for_login('alice', 'INFO1') is None
        assert reg.project_access('alice', 'INFO1', rln_ssh) == (True, '')                # the usual pages
        assert reg.project_access('alice', 'INFO1', rln_dhcp) == (False, X.REASON_OVER)   # the exam project stays closed
        assert reg.start_access('alice', 'INFO1', DHCP) == (True, '')                     # a new project of the lab: fine
        with pytest.raises(ValueError, match="nothing to dismiss"):
            run(reg.dismiss(exam.id, 'alice'))
        # bob, of whom the exam has no record: it is not his to dismiss, as an exam that does not exist
        with pytest.raises(X.NotAMember):
            run(reg.dismiss(exam.id, 'bob'))
        with pytest.raises(KeyError):
            run(reg.dismiss(999, 'bob'))
        assert issubclass(X.NotAMember, KeyError) and not issubclass(X.NotAMember, ValueError)
        assert set(exam.members) == {'alice'}

    def test_visible_rows(self):
        clock, presence, reg = registry()
        rln_dhcp, rln_ssh = '20261104100000@@@sre@dhcp.py@@@alice', '20261104090000@@@s4@tp_ssh@@@alice'
        rows = [row(SSH, rln_ssh, exam=None), row(DHCP, rln_dhcp)]
        assert reg.visible_rows('alice', 'INFO1', rows) == rows
        exam = run(reg.create(PROF, spec()))
        assert reg.visible_rows('alice', 'INFO1', rows) == []       # the portal sent a01 no start of hers
        assert run(reg.note_asked(exam, 'alice', DHCP, 'a01'))
        assert reg.visible_rows('alice', 'INFO1', rows) == [dict(rows[1], exam={'id': 1, 'title': 'Partiel'})]
        assert reg.visible_rows('carol', 'INFO2', rows) == rows
        run(listed(reg, exam, 'alice', rows))
        m = exam.members['alice']
        assert m.started_at == NOW and set(m.projects) == {DHCP}
        run(reg.end_now(exam.id, None))
        assert reg.visible_rows('alice', 'INFO1', rows) == []                             # ended: the banner
        run(reg.dismiss(exam.id, 'alice'))
        assert reg.visible_rows('alice', 'INFO1', rows) == [rows[0]]                      # done: the exam project hidden
        later = row(DHCP, '20261105100000@@@sre@dhcp.py@@@alice', exam=None)
        assert reg.visible_rows('alice', 'INFO1', rows + [later]) == [rows[0], later]      # a new project of the lab shows

    def test_observe_starts_the_clock_once_every_lab_has_a_project(self):
        clock, presence, reg = registry()
        wa = FakeWatcher()
        presence.add(ALICE, '/projects', wa)
        exam = run(reg.create(PROF, spec(labs=[DHCP, SSH])))
        assert wa.sent == [pushed(1, 'starting')]
        assert run(listed(reg, exam, 'alice', [row(DHCP, 'r1')], address='10.0.0.5'))
        m = exam.members['alice']
        assert (m.first_seen, m.started_at, m.address) == (NOW, None, '10.0.0.5')
        assert not run(listed(reg, exam, 'alice', [row(DHCP, 'r1')]))                      # nothing new
        clock.now = NOW + 40
        assert run(listed(reg, exam, 'alice', [row(DHCP, 'r1'), row(SSH, 'r2'), row(DHCP, 'r9', owner='bob')]))
        assert m.started_at == NOW + 40 and set(m.projects) == {DHCP, SSH}
        assert wa.sent == [pushed(1, 'starting'), pushed(1, 'active')]
        # a project replaced (closed by an instructor, started again): the new one recorded as
        # the project of its lab; the former one is kept beside it until its agent says it is gone
        assert run(listed(reg, exam, 'alice', [row(DHCP, 'r3'), row(SSH, 'r2')]))
        assert m.projects[DHCP] == {'host': 'a01', 'rln': 'r3', 'synced': None}
        assert m.extras == [{'host': 'a01', 'rln': 'r1', 'lab': DHCP, 'synced': None}]

    def test_a_project_that_was_not_started_for_the_exam_is_none_of_its_projects(self):
        """A project of a lab of the exam that the student started before it (with the form of
        the lab, with work done): never taken as their exam project, hidden and refused during
        the exam like the projects of the other labs, back afterwards."""
        clock, presence, reg = registry()
        older, mine = '20261104090000@@@sre@dhcp.py@@@alice', '20261104100000@@@sre@dhcp.py@@@alice'
        exam = run(reg.create(PROF, spec()))
        assert run(listed(reg, exam, 'alice', []))                                         # seen: her record
        m = exam.members['alice']
        plain = row(DHCP, older, exam=None)
        others = [plain, row(DHCP, older, exam=2), dict(plain, exam='1'), dict(plain, exam={'id': ''}),
                  dict(plain, exam={'id': None}), dict(plain, exam={'title': 'Partiel'}), dict(plain, exam=1),
                  {k: v for k, v in plain.items() if k != 'exam'}]
        for other in others:
            assert not run(listed(reg, exam, 'alice', [other])), other
            assert m.projects == {} and m.extras == [] and m.started_at is None, other
            assert reg.exam_rows(exam, 'alice', [other]) == [] and reg.visible_rows('alice', 'INFO1', [other]) == []
            assert not reg.is_exam_project(exam, m, other) and not reg.is_exam_project(exam, None, other)
        assert reg.project_access('alice', 'INFO1', older) == (False, X.REASON_OTHER_PROJECT)
        # the id as an agent writes it, and as a number: on a host the portal sent that start to
        for marker in ({'id': '1'}, {'id': 1}):
            assert not reg.is_exam_project(exam, m, dict(plain, exam=marker)), marker
        assert run(reg.note_asked(exam, 'alice', DHCP, 'a01'))
        for marker in ({'id': '1'}, {'id': 1}):
            assert reg.is_exam_project(exam, m, dict(plain, exam=marker)), marker
            assert not reg.is_exam_project(exam, None, dict(plain, exam=marker)), marker
            assert not reg.is_exam_project(exam, m, dict(plain, exam=marker, host='a02')), marker
        assert [X.exam_id_of_row(r) for r in (plain, row(DHCP, 'r', exam=7), {'exam': {'id': 3}}, {}, None)] \
            == ['', '7', '3', '', '']
        # the project started for the exam is the exam project, the older one stays out
        marked = row(DHCP, mine)
        assert run(listed(reg, exam, 'alice', [plain, marked]))
        assert m.projects == {DHCP: {'host': 'a01', 'rln': mine, 'synced': None}} and m.extras == []
        assert m.started_at == NOW
        assert reg.visible_rows('alice', 'INFO1', [plain, marked]) == [dict(marked, exam={'id': 1, 'title': 'Partiel'})]
        assert reg.project_access('alice', 'INFO1', mine) == (True, '')
        assert reg.project_access('alice', 'INFO1', older) == (False, X.REASON_OTHER_PROJECT)
        assert reg.exam_project('alice', mine) == (exam, m) and reg.exam_project('alice', older) is None
        # after the exam: the older one is back, the exam project hidden and refused
        run(reg.end_now(exam.id, None))
        assert reg.project_access('alice', 'INFO1', older) == (False, X.REASON_OTHER_PROJECT)
        run(reg.dismiss(exam.id, 'alice'))
        assert reg.visible_rows('alice', 'INFO1', [plain, marked]) == [plain]
        assert reg.project_access('alice', 'INFO1', older) == (True, '')
        assert reg.project_access('alice', 'INFO1', mine) == (False, X.REASON_OVER)

    def test_two_projects_of_one_lab_are_both_exam_projects(self, caplog):
        """A second exam project of a lab that no refusal stopped: recorded beside the first,
        with it in everything the exam does to a project; the log tells it once."""
        clock, presence, reg = registry()
        exam = run(reg.create(PROF, spec(labs=[DHCP, SSH])))
        first, second = '20261104100000@@@sre@dhcp.py@@@alice', '20261104100031@@@sre@dhcp.py@@@alice'
        rows = [row(DHCP, second, host='a02'), row(DHCP, first)]
        with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
            assert run(listed(reg, exam, 'bob', [row(DHCP, 'b1', owner='bob')]))      # one project: nothing to tell
            assert [r for r in caplog.records if 'projects of' in r.getMessage()] == []
            assert run(listed(reg, exam, 'alice', rows))
            assert not run(listed(reg, exam, 'alice', rows))
        told = [r.getMessage() for r in caplog.records if 'projects of' in r.getMessage()]
        assert told == [f"exam 1: alice has 2 projects of {DHCP} running ({first} on a01, {second} on a02): "
                        "each is an exam project"]
        m = exam.members['alice']
        # the oldest is the project of the lab whatever the order of the rows, the other an extra
        assert m.projects == {DHCP: {'host': 'a01', 'rln': first, 'synced': None}}
        assert m.extras == [{'host': 'a02', 'rln': second, 'lab': DHCP, 'synced': None}]
        assert [p['rln'] for p in m.recorded()] == [first, second]
        assert m.lab_of(m.projects[DHCP]) == DHCP == m.lab_of(m.extras[0])
        assert reg.exam_project('alice', first) == (exam, m) == reg.exam_project('alice', second)
        assert m.started_at is None                        # an extra is no project of the other lab
        assert not run(listed(reg, exam, 'alice', rows)) and not run(listed(reg, exam, 'alice', rows[::-1]))
        shown = reg.visible_rows('alice', 'INFO1', rows)
        assert [r['running_lab_name'] for r in shown] == [second, first] and all(r['exam']['id'] == 1 for r in shown)
        # two starts in one second on two hosts have one name: two projects all the same
        twin = row(DHCP, first, host='a02')
        assert run(listed(reg, exam, 'alice', rows + [twin]))
        assert [(p['host'], p['rln']) for p in m.extras] == [('a02', second), ('a02', first)]
        assert m.record_of(first, 'a02') is m.extras[1] and m.record_of(first, 'a01') is m.projects[DHCP]
        assert m.record_of(first, 'zz') is None and m.record_of('other') is None
        # the clock starts with the project of the other lab; both are usable, then both closed to her
        assert run(listed(reg, exam, 'alice', rows + [row(SSH, 'r2')])) and m.started_at == NOW
        assert reg.project_access('alice', 'INFO1', first) == (True, '') == reg.project_access('alice', 'INFO1', second)
        run(reg.end_now(exam.id, None))
        run(reg.dismiss(exam.id, 'alice'))
        plain = row(DHCP, '20261105100000@@@sre@dhcp.py@@@alice', exam=None)
        assert reg.visible_rows('alice', 'INFO1', rows + [plain]) == [plain]
        for rln in (first, second):
            assert reg.project_access('alice', 'INFO1', rln) == (False, X.REASON_OVER)

    def test_the_project_of_a_lab_that_is_not_listed_gives_its_place(self):
        """Its host may only be out of reach: it stays recorded, as an extra, and is asked
        again (an agent that no longer knows it has it forgotten)."""
        clock, presence, reg = registry()
        exam = run(reg.create(PROF, spec()))
        first, second = '20261104100000@@@sre@dhcp.py@@@alice', '20261104100500@@@sre@dhcp.py@@@alice'
        run(listed(reg, exam, 'alice', [row(DHCP, first)]))
        m = exam.members['alice']
        entry = m.projects[DHCP]
        entry['synced'] = ['told']
        assert not run(listed(reg, exam, 'alice', []))                                     # nothing listed: nothing forgotten
        assert m.projects == {DHCP: entry} and m.extras == []
        assert run(listed(reg, exam, 'alice', [row(DHCP, second, host='a02')]))
        assert m.projects == {DHCP: {'host': 'a02', 'rln': second, 'synced': None}}
        assert m.extras == [{'host': 'a01', 'rln': first, 'lab': DHCP, 'synced': None}] and m.extras[0] is entry
        assert not run(listed(reg, exam, 'alice', [row(DHCP, second, host='a02'), row(DHCP, first)]))   # both known
        taken = m.projects[DHCP]
        taken['synced'] = ['told']
        assert run(listed(reg, exam, 'alice', [row(DHCP, first)]))                         # the other way round
        assert m.projects == {DHCP: entry} and m.extras == [taken]
        assert taken == {'host': 'a02', 'rln': second, 'lab': DHCP, 'synced': None}
        # an entry forgotten: the oldest extra of its lab takes the place of the project of a lab
        third = {'host': 'a03', 'rln': '20261104100200@@@sre@dhcp.py@@@alice', 'lab': DHCP, 'synced': None}
        m.extras.append(third)
        assert m.forget(entry) and m.projects == {DHCP: third} and m.extras == [taken]
        assert m.forget(taken) and m.forget(third) and not m.forget(third)
        assert m.projects == {} and m.extras == [] and m.recorded() == []

    def test_a_start_that_ended_is_recorded_at_once(self):
        clock, presence, reg = registry()
        wa = FakeWatcher()
        presence.add(ALICE, '/projects', wa)
        exam = run(reg.create(PROF, spec(labs=[DHCP, SSH])))
        assert reg.record_started(exam, 'alice', DHCP, 'a01', 'r1')                          # nothing awaited
        m = exam.members['alice']
        assert m.projects == {DHCP: {'host': 'a01', 'rln': 'r1', 'synced': None}} and m.first_seen is None
        assert not reg.record_started(exam, 'alice', DHCP, 'a01', 'r1')                      # known
        assert not reg.record_started(exam, 'alice', 's9/other', 'a01', 'r7')                # no lab of hers
        assert 'bob' not in exam.members and not reg.record_started(exam, 'bob', 's9/other', 'a01', 'r8')
        # ... nor a project on a machine of the exam (the Qt GUI's are there)
        run(reg.update(exam.id, X.parse_exam({'hosts': ['z01'], 'end_before': NOW + 9000}, cfg=CFG, now=clock.now,
                                             current=exam)))
        assert not reg.record_started(exam, 'alice', DHCP, 'z01', 'r5') and m.record_of('r5') is None
        assert reg.record_started(exam, 'alice', DHCP, 'a02', 'r1')                          # a second one: an extra
        assert m.extras == [{'host': 'a02', 'rln': 'r1', 'lab': DHCP, 'synced': None}]
        run(reg.started(exam, 'alice'))
        assert (m.first_seen, m.started_at) == (NOW, None)
        clock.now = NOW + 7
        assert reg.record_started(exam, 'alice', SSH, 'a01', 'r2')
        run(reg.started(exam, 'alice'))
        assert (m.first_seen, m.started_at) == (NOW, NOW + 7)                                # every lab has its project
        assert wa.sent == [pushed(1, 'starting'), pushed(1, 'active')]

    def test_a_lab_removed_then_put_back_takes_its_project_again(self):
        """The project of a lab taken out of the exam is a plain project once its agent is told;
        it is remembered, so the lab put back does not start another one."""
        clock, presence, reg = registry()
        relay = FakeRelay()
        xp = XP.ExamProjects(reg, FakePool(hosts=('a01', 'a02')), relay, clock=clock)
        exam = run(reg.create(PROF, spec(labs=[DHCP, SSH])))
        run(listed(reg, exam, 'alice', [row(DHCP, 'r1'), row(SSH, 'r2'), row(SSH, 'r3', host='a02')]))
        m = exam.members['alice']
        assert [p['rln'] for p in m.recorded()] == ['r1', 'r2', 'r3']
        run(reg.set_labs(exam.id, None, [X.ExamLab(DHCP)]))
        assert [p['rln'] for p in m.recorded()] == ['r1']                                  # the extra goes with its lab
        assert m.orphans == [{'host': 'a02', 'rln': 'r3'}, {'host': 'a01', 'rln': 'r2'}]
        # put back before the agents were told: recorded again, no longer orphans (never told to drop)
        run(reg.set_labs(exam.id, None, [X.ExamLab(DHCP), X.ExamLab(SSH)]))
        assert run(listed(reg, exam, 'alice', [row(DHCP, 'r1'), row(SSH, 'r2'), row(SSH, 'r3', host='a02')]))
        assert [p['rln'] for p in m.recorded()] == ['r1', 'r2', 'r3'] and m.orphans == []
        run(xp.sync_member(exam, m))
        assert [c[3] for c in relay.calls] == ['PUT', 'PUT', 'PUT']
        # removed again and the agents told: plain projects, remembered
        run(reg.set_labs(exam.id, None, [X.ExamLab(DHCP)]))
        run(xp.sync_member(exam, m))
        assert [c[3:5] for c in relay.calls[3:]] == [('DELETE', '/projects/r3/exam'), ('DELETE', '/projects/r2/exam')]
        assert m.orphans == [{'host': 'a02', 'rln': 'r3', 'told': True}, {'host': 'a01', 'rln': 'r2', 'told': True}]
        run(xp.sync_member(exam, m))
        assert len(relay.calls) == 5                                                       # told once
        plain = [row(SSH, 'r2', exam=None), row(SSH, 'r3', host='a02', exam=None)]
        assert reg.exam_rows(exam, 'alice', plain) == []                                   # no lab of the exam now
        # put back: the plain projects they became are the exam projects of the lab again
        run(reg.set_labs(exam.id, None, [X.ExamLab(DHCP), X.ExamLab(SSH)]))
        assert reg.exam_rows(exam, 'alice', plain) == plain
        assert reg.exam_rows(exam, 'alice', [row(SSH, 'r9', exam=None)]) == []             # another one is not
        assert run(listed(reg, exam, 'alice', [row(DHCP, 'r1')] + plain))
        assert m.projects[SSH] == {'host': 'a01', 'rln': 'r2', 'synced': None} and m.orphans == []
        assert m.extras == [{'host': 'a02', 'rln': 'r3', 'lab': SSH, 'synced': None}]
        run(xp.sync_member(exam, m))
        assert [c[3:5] for c in relay.calls[5:]] == [('PUT', '/projects/r2/exam'), ('PUT', '/projects/r3/exam')]
        # an orphan again is told again
        run(reg.set_labs(exam.id, None, [X.ExamLab(DHCP)]))
        assert m.orphans == [{'host': 'a02', 'rln': 'r3'}, {'host': 'a01', 'rln': 'r2'}]
        # a record of a portal of before may hold a project both as the one of a lab and as a
        # released one (it recorded a project again without taking it out of the released
        # ones): released again, it is there once, to be told
        run(reg.set_labs(exam.id, None, [X.ExamLab(DHCP), X.ExamLab(SSH)]))
        m.projects[SSH] = {'host': 'a01', 'rln': 'r2', 'synced': None}
        m.extras = []
        m.orphans = [{'host': 'a01', 'rln': 'r2', 'told': True}]
        run(reg.set_labs(exam.id, None, [X.ExamLab(DHCP)]))
        assert m.orphans == [{'host': 'a01', 'rln': 'r2'}]

    def test_adjust_end_and_labs(self):
        memberships = FakeMemberships({'custom:tp1': {'alice', 'bob'}})
        clock, presence, reg = registry(memberships=memberships)
        wa, wb = FakeWatcher(), FakeWatcher()
        presence.add(ALICE, '/projects', wa)
        presence.add(BOB, '/projects', wb)
        exam = run(reg.create(PROF, spec(audience={'groups': ['custom:tp1']}, end_before=NOW + 7200)))
        for login, rln in (('alice', 'ra'), ('bob', 'rb')):
            run(listed(reg, exam, login, [row(DHCP, rln, owner=login)]))
        a, b = exam.members['alice'], exam.members['bob']
        assert exam.end_at(a) == exam.end_at(b) == NOW + 5400
        assert wa.sent[-1] == wb.sent[-1] == pushed(1, 'active')
        told = len(wa.sent), len(wb.sent)
        # everybody: the duration and the end time shift together; the pages are told (the phase
        # is the same, the end is not: the countdown follows at once)
        run(reg.adjust(exam.id, None, 10))
        assert (exam.duration, exam.end_before) == (6000, NOW + 7800) and exam.end_at(a) == NOW + 6000
        assert (len(wa.sent), len(wb.sent)) == (told[0] + 1, told[1] + 1) and wa.sent[-1] == pushed(1, 'active')
        run(reg.adjust(exam.id, None, -20))
        assert (exam.duration, exam.end_before) == (4800, NOW + 6600)
        # a selection: their extra minutes, cumulative; only their pages are told
        run(reg.adjust(exam.id, {'alice'}, 5))
        run(reg.adjust(exam.id, {'alice'}, 5))
        assert (a.extra_minutes, exam.end_at(a), exam.end_at(b)) == (10, NOW + 5400, NOW + 4800)
        assert (len(wa.sent), len(wb.sent)) == (told[0] + 4, told[1] + 2)
        run(reg.tick())                                       # nothing changed: nothing pushed
        assert (len(wa.sent), len(wb.sent)) == (told[0] + 4, told[1] + 2)
        # End now for bob, then 5 more minutes for him: ended lifted, the extra counts from the base
        clock.now = NOW + 1000
        run(reg.end_now(exam.id, {'bob'}))
        assert exam.end_at(b) == NOW + 1000 and exam.phase(b, clock.now) == X.PHASE_ENDED
        assert wb.sent[-1] == pushed(1, 'ended') and wa.sent[-1] == pushed(1, 'active')
        run(reg.adjust(exam.id, {'bob'}, 5))
        assert b.ended_at is None and exam.end_at(b) == NOW + 4800 + 300 and wb.sent[-1] == pushed(1, 'active')
        # a dismissed student extended is active again, and ended again at the new end
        run(reg.end_now(exam.id, {'bob'}))
        run(reg.dismiss(exam.id, 'bob'))
        assert wb.sent[-1] == pushed(1, None) and 'bob' not in reg.shown
        run(reg.adjust(exam.id, {'bob'}, 1))
        assert exam.phase(b, clock.now) == X.PHASE_ACTIVE and wb.sent[-1] == pushed(1, 'active')
        clock.now = exam.end_at(b)
        run(reg.tick())
        assert wb.sent[-1] == pushed(1, 'ended')
        # End now for everybody, then +N for everybody: it runs again
        run(reg.end_now(exam.id, None))
        assert exam.ended_at == clock.now and wa.sent[-1] == pushed(1, 'ended')
        run(reg.adjust(exam.id, None, 30))
        assert exam.ended_at is None and wa.sent[-1] == pushed(1, 'active')
        # the labs: of a selection (the DHCP project of alice becomes an orphan; her pages are
        # told, so that they start the new lab at once), of everybody
        told = len(wa.sent)
        run(reg.set_labs(exam.id, {'alice'}, [X.ExamLab(SSH)]))
        assert exam.labs_of('alice') == [X.ExamLab(SSH)] and exam.labs_of('bob') == [X.ExamLab(DHCP)]
        assert len(wa.sent) == told + 1 and wa.sent[-1] == pushed(1, 'active')
        assert a.projects == {} and a.orphans == [{'host': 'a01', 'rln': 'ra'}] and a.started_at is not None
        run(reg.set_labs(exam.id, None, [X.ExamLab(SSH), X.ExamLab(DHCP, 'hard')]))
        assert a.labs is None and b.labs is None and exam.flavor_of('bob', DHCP) == 'hard'
        assert b.projects == {DHCP: {'host': 'a01', 'rln': 'rb', 'synced': None}}

    def test_update_and_delete(self):
        clock, presence, reg = registry()
        wa, wc = FakeWatcher(), FakeWatcher()
        presence.add(ALICE, '/projects', wa)
        presence.add(CAROL, '/projects', wc)
        exam = run(reg.create(PROF, spec(start_after=NOW + 3600)))
        assert wa.sent == [] and reg.for_login('alice', 'INFO1') is None
        edited = X.parse_exam({'audience': {'groups': ['INFO1', 'INFO2']}, 'start_after': NOW + 60}, cfg=CFG, now=NOW,
                              current=exam)
        run(reg.update(exam.id, edited))
        assert exam.groups == {'department:INFO1', 'department:INFO2'} and exam.start_after == NOW + 60
        assert wa.sent == [pushed(1, 'waiting')] and wc.sent == [pushed(1, 'waiting')]
        run(reg.end_now(exam.id, None))
        assert wa.sent[-1] == pushed(1, None)
        run(reg.update(exam.id, X.parse_exam({'title': 'Renamed'}, cfg=CFG, now=NOW, current=exam)))
        assert exam.ended_at is not None                   # a rename does not lift the End now
        run(reg.update(exam.id, X.parse_exam({'duration': 120}, cfg=CFG, now=NOW, current=exam), resume=True))
        assert exam.ended_at is None and wa.sent[-1] == pushed(1, 'waiting')
        told = len(wa.sent)
        run(reg.update(exam.id, X.parse_exam({'record_sessions': False}, cfg=CFG, now=NOW, current=exam)))
        assert wa.sent[told:] == [pushed(1, 'waiting')]    # the bar says whether the terminals are recorded
        gone = run(reg.delete(exam.id))
        assert gone is exam and reg.listing() == [] and reg.shown == {}
        assert wa.sent[-1] == pushed(1, None) and wc.sent[-1] == pushed(1, None)
        with pytest.raises(KeyError):
            run(reg.delete(exam.id))

    def test_dismissing_makes_nobody_a_member(self):
        """Who has no record in an exam dismisses nothing and gets none: before, the call made a
        record of anybody who asked, a stranger was listed with the students of the exam and
        written in the database, and the two refusals told an exam that exists from one that
        does not."""
        server = FakeExamsServer()
        clock, presence, reg = registry(store=make_store(server))
        exam = run(reg.create(PROF, spec(end_before=NOW + 7200)))
        run(listed(reg, exam, 'alice', [row(DHCP, rln_of(DHCP))]))
        assert set(exam.members) == {'alice'} and set(server.members) == {(exam.id, 'alice')}
        for when in (NOW + 60, NOW + 5400, NOW + 7200, NOW + 86400):  # while it runs, at her end, at its end, a day later
            clock.now = when
            for login in ('mallory', 'bob', 'prof', ''):             # a stranger, a student who never came, an instructor
                with pytest.raises(X.NotAMember):
                    run(reg.dismiss(exam.id, login))
                assert reg.for_login(login, 'INFO2') is None
            assert set(exam.members) == {'alice'} and set(server.members) == {(exam.id, 'alice')}
            assert reg.members_of(exam) == {'alice'}                 # whom the Exams page lists
        # the member herself: refused while her exam runs, done once it ended, as before
        clock.now = NOW + 60
        with pytest.raises(ValueError, match="nothing to dismiss"):
            run(reg.dismiss(exam.id, 'alice'))
        clock.now = NOW + 5400
        assert run(reg.dismiss(exam.id, 'alice')) == X.PHASE_DONE
        assert exam.members['alice'].dismissed_at == NOW + 5400 and server.members[(exam.id, 'alice')][3] is not None
        assert reg.members_of(exam) == {'alice'}
        # nobody loses anything: an exam is never ``ended`` for who has no record (their clock
        # never started), so the record the call made was dismissed by nobody
        assert all(exam.phase(None, when) != X.PHASE_ENDED for when in (NOW, NOW + 5400, NOW + 7200, NOW + 86400))

    def test_a_student_gets_their_record_while_the_others_are_written(self):
        """The loops over the students of an exam that write each of them — the tick that
        starts the clocks, the labs of everybody changed — go on when the first request of
        another student makes their record during a write (they stopped with "dictionary
        changed size during iteration", and the tick with them)."""
        clock, presence, reg = registry()
        start = NOW + 3600
        exam = run(reg.create(PROF, spec(start_after=start)))
        clock.now = start - 300                                      # the pre-start: their projects are ready
        for login in ('alice', 'bob'):
            run(listed(reg, exam, login, [row(DHCP, rln_of(DHCP, login), owner=login)]))
        written, late, write = [], iter(range(1, 99)), reg._persist_member

        async def persist(exam, m):
            written.append(m.login)
            exam.member(f'late{next(late)}', create=True)            # what note_seen() does at a first request
            await write(exam, m)

        reg._persist_member = persist
        clock.now = start
        run(reg.tick())
        assert written == ['alice', 'bob']
        assert exam.members['alice'].started_at == exam.members['bob'].started_at == start
        assert list(exam.members) == ['alice', 'bob', 'late1', 'late2']
        del written[:]
        run(reg.set_labs(exam.id, None, [X.ExamLab(SSH)]))
        assert written == ['alice', 'bob', 'late1', 'late2']         # those who were there when it began
        assert len(exam.members) == 8 and exam.labs == [X.ExamLab(SSH)]

    def test_tick_runs_the_hooks_and_refreshes(self):
        memberships = FakeMemberships()
        clock, presence, reg = registry(memberships=memberships)
        seen = []

        async def hook(now):
            seen.append(now)

        reg.on_tick.append(hook)
        run(reg.tick())
        assert seen == [NOW] and memberships.refreshed == 1
        clock.now = NOW + 5
        run(reg.tick())
        assert memberships.refreshed == 1                  # at most every MEMBERSHIPS_REFRESH seconds
        clock.now = NOW + 11
        run(reg.tick())
        assert memberships.refreshed == 2 and seen == [NOW, NOW + 5, NOW + 11]

    def test_student_view(self):
        clock, presence, reg = registry()
        exam = run(reg.create(PROF, spec(start_after=NOW + 3600, labs=[{'lab': EXAM1, 'flavor': 'hard'}])))
        view = reg.student_view(exam, None, 'waiting', address='10.0.0.5', allowed=True,
                                titles={EXAM1: {'fr': 'Examen 1'}})
        assert view == {'id': 1, 'title': 'Partiel', 'phase': 'waiting', 'start_at': NOW + 3600,
                        'prestart_at': NOW + 3300, 'hide_at': NOW + 3000, 'started_at': None, 'end_at': None,
                        'lead': 600, 'labs': [{'lab': EXAM1, 'lab_name': 'sre@_EXAM_@exam1.py',
                                               'title': {'fr': 'Examen 1'}, 'flavor': 'hard'}],
                        'address_allowed': True, 'address': '10.0.0.5', 'dismissable': False, 'recorded': True,
                        'local_host': None}
        exam.record_sessions = False
        assert reg.student_view(exam, None, 'waiting', address='', allowed=True)['recorded'] is False
        assert reg.address_allowed(exam, '10.0.0.5')
        exam.networks = [ipaddress.ip_network('10.0.0.0/8')]
        assert reg.address_allowed(exam, '10.1.2.3') and not reg.address_allowed(exam, '192.0.2.1')
        assert not reg.address_allowed(exam, '-')


# ---------------------------------------------------------------------------------------------
# the open sockets
# ---------------------------------------------------------------------------------------------

class TestAnExamProjectIsOneThePortalStarted:
    """Which project is an exam project (security review of 2026-12-31, finding A9): a row that
    carried the id of the exam was one, and a row is the word of its host.  A host that listed
    a project with that id for a student who had started nothing started their clock, and their
    own start was refused ("a project of this lab is already running")."""

    OLDER, REAL = '20261104095959@@@sre@dhcp.py@@@alice', '20261104100000@@@sre@dhcp.py@@@alice'

    def test_a_project_listed_by_a_host_that_was_asked_nothing(self, caplog):
        """The scene of the review: the portal started nothing on ``bad``, which lists an exam
        project of alice.  No record, no clock (at the listing, at the tick, at a later
        listing), nothing shown to her, her start not refused; the instructors are told."""
        clock, presence, reg = registry()
        exam = run(reg.create(PROF, spec(duration=60)))
        forged = row(DHCP, self.OLDER, host='bad')
        with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
            for again in range(3):
                run(reg.observe(exam, 'alice', [forged]))
                clock.now += 5
                run(reg.tick())
        m = exam.members['alice']
        assert m.recorded() == [] and m.orphans == [] and m.asked == [] and m.started_at is None
        assert exam.phase(m, clock.now) == X.PHASE_STARTING
        assert reg.exam_rows(exam, 'alice', [forged]) == []           # what refuses a second start of the lab
        assert reg.visible_rows('alice', 'INFO1', [forged]) == []
        assert reg.start_access('alice', 'INFO1', DHCP) == (True, '')
        assert reg.project_access('alice', 'INFO1', self.OLDER) == (False, X.REASON_OTHER_PROJECT)
        assert reg.exam_project('alice', self.OLDER) is None
        assert reg.untaken(exam, m, forged) and not reg.is_exam_project(exam, m, forged)
        # told once for the student and the host, whatever the name the host gives next
        renamed = row(DHCP, '20261104095958@@@sre@dhcp.py@@@alice', host='bad')
        with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
            run(reg.observe(exam, 'alice', [renamed]))
            reg.visible_rows('alice', 'INFO1', [forged, renamed])
        told = [r.getMessage() for r in caplog.records if 'not taken' in r.getMessage()]
        assert told == [f"exam 1: the host bad lists {self.OLDER} as an exam project of alice; the portal sent no "
                        "such start there: not taken"]
        # her own start, on the host the portal chose: recorded, and the clock starts with it
        assert run(reg.note_asked(exam, 'alice', DHCP, 'a01'))
        assert reg.record_started(exam, 'alice', DHCP, 'a01', self.REAL)
        run(reg.started(exam, 'alice'))
        real = row(DHCP, self.REAL)
        assert m.started_at == clock.now and m.projects == {DHCP: {'host': 'a01', 'rln': self.REAL, 'synced': None}}
        # listed together, the older forged one first: it takes no place, not even beside hers
        assert not run(reg.observe(exam, 'alice', [forged, real]))
        assert m.projects[DHCP]['host'] == 'a01' and m.extras == []
        assert reg.visible_rows('alice', 'INFO1', [forged, real]) == [dict(real, exam={'id': 1, 'title': 'Partiel'})]
        # the same name from the other host is another project: not hers either
        twin = row(DHCP, self.REAL, host='bad')
        assert not run(reg.observe(exam, 'alice', [twin, real])) and m.extras == []
        assert reg.untaken(exam, m, twin) and not reg.untaken(exam, m, real)

    def test_the_rule(self):
        """Recorded, or carrying the exam on a host that was sent that start: nothing else."""
        clock, presence, reg = registry()
        exam = run(reg.create(PROF, spec(labs=[DHCP, SSH])))
        assert run(reg.note_asked(exam, 'alice', DHCP, 'a01'))
        m = exam.members['alice']
        assert m.asked == [{'lab': DHCP, 'host': 'a01'}] and m.was_asked(DHCP, 'a01')
        assert not m.was_asked(DHCP, 'a02') and not m.was_asked(SSH, 'a01') and not m.was_asked(None, None)
        taken = row(DHCP, 'r1')
        for other in (row(DHCP, 'r1', host='a02'),              # another host
                      row(SSH, 'r2'),                           # another lab, on the host asked
                      row(DHCP, 'r1', exam=None),               # no exam
                      row(DHCP, 'r1', exam=2),                  # another exam
                      dict(taken, host=None), dict(taken, lab_name=None)):
            assert not reg.is_exam_project(exam, m, other), other
        assert reg.is_exam_project(exam, m, taken) and not reg.untaken(exam, m, taken)
        assert not reg.is_exam_project(exam, None, taken) and reg.untaken(exam, None, taken)
        assert not reg.untaken(exam, m, row(DHCP, 'r1', exam=None)) and not reg.untaken(exam, m, row(DHCP, 'r1', exam=2))
        # the host asked for bob is not asked for alice
        assert run(reg.note_asked(exam, 'bob', DHCP, 'a02'))
        assert not reg.is_exam_project(exam, m, row(DHCP, 'r1', host='a02'))
        assert reg.is_exam_project(exam, exam.members['bob'], row(DHCP, 'b1', host='a02', owner='bob'))
        # a project recorded is hers whatever its row says now, and once its lab left the exam
        assert reg.record_started(exam, 'alice', SSH, 'a03', 'r3')
        assert reg.is_exam_project(exam, m, row(SSH, 'r3', host='a03', exam=None))
        m.orphans.append({'host': 'a04', 'rln': 'r4'})
        assert reg.is_exam_project(exam, m, row(SSH, 'r4', host='a04', exam=None))

    def test_what_is_noted(self):
        """``note_asked``: the rules of ``record_started`` (a lab of theirs, no machine of the
        exam), once per lab and host, written before it returns; ``forget_asked`` for the hosts
        that had no room."""
        server = FakeExamsServer()
        clock, presence, reg = registry(store=make_store(server))
        exam = run(reg.create(PROF, spec(labs=[DHCP, SSH], hosts=['z01'], end_before=NOW + 9000)))

        def stored() -> list:
            return json.loads(server.members[(1, 'alice')][6]).get('asked')

        assert not run(reg.note_asked(exam, 'alice', EXAM1, 'a01'))       # no lab of hers
        assert not run(reg.note_asked(exam, 'alice', DHCP, 'z01'))        # a machine of the exam
        assert 'alice' not in exam.members and (1, 'alice') not in server.members
        assert run(reg.note_asked(exam, 'alice', DHCP, 'a01'))
        assert stored() == [{'lab': DHCP, 'host': 'a01'}]                 # in the database when it returns
        written = server.members[(1, 'alice')]
        assert not run(reg.note_asked(exam, 'alice', DHCP, 'a01'))        # once: nothing is written again
        assert server.members[(1, 'alice')] is written
        assert run(reg.note_asked(exam, 'alice', DHCP, 'a02')) and run(reg.note_asked(exam, 'alice', SSH, 'a02'))
        m = exam.members['alice']
        assert m.asked == stored() == [{'lab': DHCP, 'host': 'a01'}, {'lab': DHCP, 'host': 'a02'},
                                       {'lab': SSH, 'host': 'a02'}]
        assert m.first_seen is None and m.started_at is None              # noting is not seeing her
        # a02 had no room for the DHCP project: nothing it lists of that lab is hers
        assert run(reg.forget_asked(exam, 'alice', DHCP, ['a02', 'a09']))
        assert m.asked == stored() == [{'lab': DHCP, 'host': 'a01'}, {'lab': SSH, 'host': 'a02'}]
        assert not run(reg.forget_asked(exam, 'alice', DHCP, ['a02']))
        assert not run(reg.forget_asked(exam, 'bob', DHCP, ['a01'])) and 'bob' not in exam.members
        assert not reg.is_exam_project(exam, m, row(DHCP, 'r1', host='a02'))
        assert reg.is_exam_project(exam, m, row(SSH, 'r2', host='a02'))
        # noted before it is written: a listing read during the write finds the host asked
        seen = []

        async def persist(of_exam, member):
            seen.append([dict(a) for a in member.asked])
        reg._persist_member = persist
        assert run(reg.note_asked(exam, 'alice', SSH, 'a05')) and run(reg.forget_asked(exam, 'alice', SSH, ['a02']))
        assert seen == [[{'lab': DHCP, 'host': 'a01'}, {'lab': SSH, 'host': 'a02'}, {'lab': SSH, 'host': 'a05'}],
                        [{'lab': DHCP, 'host': 'a01'}, {'lab': SSH, 'host': 'a05'}]]

    def test_a_start_whose_result_the_portal_never_read(self):
        """The portal sent the start to a01 and was restarted before the result: the registry
        read from the database takes the project a01 lists (and the one of another lab it
        was asked too), and starts the clock; the same row from a host it asked nothing is
        not taken there either."""
        server = FakeExamsServer()
        clock, presence, reg = registry(store=make_store(server))
        exam = run(reg.create(PROF, spec(labs=[DHCP, SSH])))
        assert run(reg.note_asked(exam, 'alice', DHCP, 'a01')) and run(reg.note_asked(exam, 'alice', SSH, 'a02'))
        # ... the portal stops here
        clock2, presence2, again = registry(store=make_store(server))
        assert run(again.load()) == 1
        loaded = again.get(1)
        m = loaded.members['alice']
        assert m.asked == [{'lab': DHCP, 'host': 'a01'}, {'lab': SSH, 'host': 'a02'}] and m.recorded() == []
        rows = [row(DHCP, 'r1'), row(SSH, 'r2', host='bad'), row(DHCP, 'r0', host='bad')]
        assert run(again.observe(loaded, 'alice', rows))
        assert m.projects == {DHCP: {'host': 'a01', 'rln': 'r1', 'synced': None}} and m.started_at is None
        assert run(again.observe(loaded, 'alice', rows + [row(SSH, 'r3', host='a02')]))
        assert set(m.projects) == {DHCP, SSH} and m.projects[SSH]['rln'] == 'r3' and m.extras == []
        assert m.started_at == NOW

    def test_the_exam_deleted_forgets_what_it_told(self, caplog):
        """The line of the log is told once per exam, student and host: another exam tells it
        again, and a deleted exam leaves nothing behind."""
        clock, presence, reg = registry()
        with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
            for number in (1, 2):
                exam = run(reg.create(PROF, spec()))
                forged = row(DHCP, 'r1', host='bad', exam=exam.id)
                run(reg.observe(exam, 'alice', [forged]))
                run(reg.observe(exam, 'alice', [forged]))
                assert reg._untaken == {(exam.id, 'bad', 'alice')}
                run(reg.delete(exam.id))
                assert reg._untaken == set()
        assert [r.getMessage()[:7] for r in caplog.records if 'not taken' in r.getMessage()] == ['exam 1:', 'exam 2:']


    def test_through_the_portal(self, tmp_path, caplog):
        """The real portal with a real agent (a01) and a scripted host (a02).  a02 lists an
        exam project of alice, who started nothing: her clock does not start, she sees no
        project, her own start is accepted and goes to a01, and the instructors read which
        project the portal did not start.  The portal sends bob's start to a02, which cuts the
        stream before the result: the project a02 then lists is his.  a02 answers dave's start
        that it has no room: what it lists for him afterwards is not his."""
        from test_web_hostile_host import Beside, OddHost, BASE_ROW, GOOD, ODD, LAB_KEY
        server = FakeExamsServer()
        prof = P.who('prof', groups=P.TEACHERS)
        alice, bob, dave = (P.who(login, group='INFO1') for login in ('alice', 'bob', 'dave'))
        forged, cut, late = (f'2026122410000{i}@@@sre@dhcp.py@@@{login}' for i, login in enumerate(('alice', 'bob', 'dave')))
        progress = json.dumps({'phase': 'deploy', 'status': 'start', 'current': 0, 'total': 2}).encode() + b'\n'
        full = json.dumps({'phase': 'result', 'status': RESULT_FULL, 'message': 'no room'}).encode() + b'\n'

        class Scripted(OddHost):
            """An ``OddHost`` that answers a start with the next stream of ``starts``; ``stored``:
            what the database said it was asked, for each student, when each start reached it."""
            starts: list = []
            stored: list = []

            def reply(self, request):
                if request.method == 'POST' and request.path == '/v1/projects':
                    self.stored.append({login: json.loads(row[6]).get('asked')
                                        for (_, login), row in server.members.items()})
                    return web.Response(body=self.starts.pop(0), content_type='application/x-ndjson')
                return super().reply(request)

        def listed_by(odd, xid, **rlns):
            odd.answers['/projects'] = [{**BASE_ROW, 'running_lab_name': rln, 'lab_name': LAB_KEY, 'owner': login,
                                         'exam': {'id': str(xid)}} for login, rln in rlns.items()]

        async def projects_of(h, who) -> list:
            status, rows = await api(h, 'GET', '/api/projects', who)
            assert status == 200, rows
            return sorted((r['host'], r['running_lab_name']) for r in rows)

        async def members(h, xid) -> dict:
            status, detail = await api(h, 'GET', f'/api/exams/{xid}', prof)
            assert status == 200, detail
            return {m['login']: m for m in detail['members']}

        async def go():
            odd = Scripted()
            async with Beside(tmp_path, odd, web_over=web_over(tmp_path), db_connect=(server.connect, (Down,))) as h:
                status, created = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Partiel', 'audience': ['alice', 'bob', 'dave'], 'labs': [DHCP], 'duration': 90})
                assert status == 201 and created['status'] == 'running', created
                xid = created['id']
                exam = h.portal.exams.get(xid)
                # -- a02 lists an exam project of alice, who started nothing
                listed_by(odd, xid, alice=forged)
                for again in range(3):                      # her page asks, the tick passes
                    assert await projects_of(h, alice) == []
                    await asyncio.sleep(0.5)
                m = exam.members['alice']
                assert m.recorded() == [] and m.started_at is None
                status, data = await api(h, 'GET', '/api/exam', alice)
                assert status == 200 and data['exam']['phase'] == 'starting', data
                told = (await members(h, xid))['alice']
                assert [(p['host'], p['rln'], p.get('taken')) for p in told['projects']] == [(ODD, forged, False)]
                assert told['started_at'] is None and told['phase'] == 'starting'
                # the project is not hers to open either
                status, data = await api(h, 'GET', f'/api/projects/{ODD}/{urllib.parse.quote(forged)}', alice)
                assert status == 403, (status, data)
                # her own start is accepted (it was refused: "a project of this lab is already running")
                status, result = await ask_start(h, alice)
                assert status == 200 and result.get('status') == 'created' and result.get('host') == GOOD, result
                real = result['running_lab_name']
                await until(lambda: m.started_at is not None)
                assert m.projects == {DHCP: {'host': GOOD, 'rln': real, 'synced': m.projects[DHCP]['synced']}}
                assert m.extras == [] and m.asked == [{'lab': DHCP, 'host': GOOD}]
                assert await projects_of(h, alice) == [(GOOD, real)]
                told = (await members(h, xid))['alice']
                assert sorted((p['host'], p['rln'], p.get('taken')) for p in told['projects']) \
                    == [(GOOD, real, None), (ODD, forged, False)]
                assert await ask_start(h, alice) == (409, 'a project of this lab is already running')
                # -- the start of bob goes to a02 (a01 takes no new project), which cuts the stream
                status, data = await api(h, 'POST', f'/api/pool/hosts/{GOOD}/disable', prof)
                assert status == 200, data
                odd.starts = [progress]
                write = h.portal.exams._persist_member

                async def slow_write(exam_, member):           # the database takes its time for bob
                    if member.login == 'bob':
                        await asyncio.sleep(0.3)
                    await write(exam_, member)
                h.portal.exams._persist_member = slow_write
                status, last = await ask_start(h, bob)
                assert status == 200 and last == json.loads(progress), last       # no result line
                # the start left once his record said that a02 was asked: a portal stopped right
                # after it would still take the project
                assert odd.stored[-1].get('bob') == [{'lab': DHCP, 'host': ODD}], odd.stored
                b = exam.members['bob']
                assert b.asked == [{'lab': DHCP, 'host': ODD}] and b.recorded() == [] and b.started_at is None
                assert json.loads(server.members[(xid, 'bob')][6])['asked'] == b.asked      # kept
                assert await projects_of(h, bob) == []
                listed_by(odd, xid, alice=forged, bob=cut)                         # the project it made
                assert await projects_of(h, bob) == [(ODD, cut)]                   # his page lists it: his
                assert (b.projects[DHCP]['host'], b.projects[DHCP]['rln']) == (ODD, cut) and b.extras == []
                assert b.started_at is not None
                told = (await members(h, xid))['bob']
                assert [(p['host'], p['rln'], p.get('taken')) for p in told['projects']] == [(ODD, cut, None)]
                # -- the start of dave: a02 has no room, and no other host takes it
                odd.starts = [full]
                status, last = await ask_start(h, dave)
                assert status == 200 and last['status'] == RESULT_FULL, last
                d = exam.members['dave']
                # (written once the page has its answer: the host is forgotten a moment later)
                await until(lambda: d.asked == [] and json.loads(server.members[(xid, 'dave')][6])['asked'] == [])
                listed_by(odd, xid, alice=forged, bob=cut, dave=late)
                for again in range(3):
                    assert await projects_of(h, dave) == []
                    await asyncio.sleep(0.5)
                assert d.recorded() == [] and d.started_at is None
                told = (await members(h, xid))['dave']
                assert [(p['host'], p['rln'], p.get('taken')) for p in told['projects']] == [(ODD, late, False)]
                assert odd.starts == []
        with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
            run(go())
        lines = [r.getMessage() for r in caplog.records if 'not taken' in r.getMessage()]
        assert lines == [f"exam 1: the host a02 lists {forged} as an exam project of alice; the portal sent no such "
                         "start there: not taken",
                         f"exam 1: the host a02 lists {late} as an exam project of dave; the portal sent no such "
                         "start there: not taken"]


def rln_of(lab, owner='alice', at='20261104100000') -> str:
    """The running lab name of a project of *lab* that *owner* started at *at*."""
    return f"{at}@@@{lab.replace('/', '@')}@@@{owner}"


class TestExamSockets:
    """``examsockets.ExamSockets`` on the real registry of the exams, with its clock: the
    sockets a student has open are held to the rule of a new request."""

    @staticmethod
    def sockets(**kw):
        clock, presence, reg = registry(**kw)
        return clock, reg, XK.ExamSockets(reg)

    @staticmethod
    def opener(stack, sockets):
        def opened(login, rln, group='INFO1', address='10.0.0.5', host='a01'):
            return stack.enter_context(sockets.watch(login, group, address, host, rln))
        return opened

    def test_nothing_is_refused_while_no_exam_binds(self):
        clock, reg, sockets = self.sockets()
        assert len(sockets) == 0 and sockets.check() == 0
        with sockets.watch('alice', 'INFO1', '10.0.0.5', 'a01', rln_of(SSH)) as mine:
            assert (mine.login, mine.group, mine.address, mine.host, mine.rln) == \
                ('alice', 'INFO1', '10.0.0.5', 'a01', rln_of(SSH))
            assert len(sockets) == 1 and sockets.check() == 0 and not mine.refused.is_set()
            exam = run(reg.create(PROF, spec(start_after=NOW + 3600)))
            assert sockets.check() == 0                                # scheduled: nobody is bound yet
            clock.now = NOW + 3600 - 601                               # a second before the lead window
            assert sockets.check() == 0 and not mine.refused.is_set()
            run(reg.delete(exam.id))
            clock.now = NOW + 3600
            assert sockets.check() == 0 and not mine.refused.is_set() and mine.reason == ''
        assert len(sockets) == 0                                       # the socket closed: forgotten

    def test_a_socket_that_ends_on_an_error_is_forgotten_too(self):
        clock, reg, sockets = self.sockets()
        with pytest.raises(RuntimeError):
            with sockets.watch('alice', 'INFO1', '10.0.0.5', 'a01', rln_of(SSH)):
                assert len(sockets) == 1
                raise RuntimeError('the relay failed')
        assert len(sockets) == 0

    def test_the_exam_takes_the_student(self, caplog):
        """The finding: what a student opened on their other projects before the exam took
        them stayed usable during the whole exam."""
        clock, reg, sockets = self.sockets()
        start = NOW + 3600
        run(reg.create(PROF, spec(start_after=start)))
        older = rln_of(DHCP, at='20261104080000')          # a project of the lab of the exam, older than it
        with contextlib.ExitStack() as stack:
            opened = self.opener(stack, sockets)
            events, term, display = opened('alice', rln_of(SSH)), opened('alice', rln_of(SSH)), opened('alice', rln_of(SSH))
            mine = opened('alice', older)
            bobs = opened('bob', rln_of(SSH, 'bob'))
            carols = opened('carol', rln_of(SSH, 'carol'), 'INFO2')    # outside the audience
            assert len(sockets) == 6 and sockets.check() == 0
            clock.now = start - 600                                    # the lead window: alice and bob are bound
            with caplog.at_level(logging.INFO, logger='sreweb.portal'):
                assert sockets.check() == 5
            assert [w.reason for w in (events, term, display)] == [X.REASON_OTHER_LAB] * 3
            assert mine.reason == X.REASON_OTHER_PROJECT and bobs.reason == X.REASON_OTHER_LAB
            assert all(w.refused.is_set() for w in (events, term, display, mine, bobs))
            assert not carols.refused.is_set() and carols.reason == ''
            # one line per student and reason, with the projects
            told = sorted(r.getMessage() for r in caplog.records if 'open socket' in r.getMessage())
            assert told == sorted([
                f"exam: 3 open socket(s) of alice closed ({X.REASON_OTHER_LAB}): a01/{rln_of(SSH)}",
                f"exam: 1 open socket(s) of alice closed ({X.REASON_OTHER_PROJECT}): a01/{older}",
                f"exam: 1 open socket(s) of bob closed ({X.REASON_OTHER_LAB}): a01/{rln_of(SSH, 'bob')}"])
            # refused once: the relay closes it, nothing more is said nor counted
            caplog.clear()
            with caplog.at_level(logging.INFO, logger='sreweb.portal'):
                assert sockets.check() == 0
            assert not caplog.records and len(sockets) == 6
            assert not mine.refuse('another reason') and mine.reason == X.REASON_OTHER_PROJECT
            # a socket that a page opens again while the exam holds her is refused at the next round
            again = opened('alice', rln_of(SSH))
            assert sockets.check() == 1 and again.reason == X.REASON_OTHER_LAB
        assert len(sockets) == 0

    def test_the_exam_project_is_cut_when_the_time_of_the_student_is_over(self):
        clock, reg, sockets = self.sockets()
        exam = run(reg.create(PROF, spec(end_before=NOW + 7200)))
        for login in ('alice', 'bob'):
            run(listed(reg, exam, login, [row(DHCP, rln_of(DHCP, login), owner=login)]))
        with contextlib.ExitStack() as stack:
            opened = self.opener(stack, sockets)
            alices, bobs = opened('alice', rln_of(DHCP)), opened('bob', rln_of(DHCP, 'bob'))
            assert sockets.check() == 0                                # active: their exam projects are theirs
            clock.now = NOW + 1000
            run(reg.end_now(exam.id, {'bob'}))
            assert sockets.check() == 1 and bobs.reason == X.REASON_OVER and not alices.refused.is_set()
            # time added: a socket he opens is allowed again; the one that was refused stays so
            # (the relay has closed it: the page opens another)
            run(reg.adjust(exam.id, {'bob'}, 5))
            later = opened('bob', rln_of(DHCP, 'bob'))
            assert sockets.check() == 0 and not later.refused.is_set() and bobs.refused.is_set()
            # the clock of alice: the last second, then the end
            end = exam.end_at(exam.members['alice'])
            clock.now = end - 1
            assert sockets.check() == 0
            clock.now = end
            assert sockets.check() == 1 and alices.reason == X.REASON_OVER and not later.refused.is_set()
            # after Continue her other projects are hers again, the exam project stays closed
            run(reg.dismiss(exam.id, 'alice'))
            other, late = opened('alice', rln_of(SSH)), opened('alice', rln_of(DHCP))
            assert sockets.check() == 1 and late.reason == X.REASON_OVER and not other.refused.is_set()

    def test_a_lab_that_leaves_the_exam(self):
        clock, reg, sockets = self.sockets()
        exam = run(reg.create(PROF, spec(labs=[DHCP, SSH])))
        for login in ('alice', 'bob'):
            run(listed(reg, exam, login, [row(DHCP, rln_of(DHCP, login), owner=login),
                                          row(SSH, rln_of(SSH, login), owner=login)]))
        with contextlib.ExitStack() as stack:
            opened = self.opener(stack, sockets)
            a_dhcp, a_ssh = opened('alice', rln_of(DHCP)), opened('alice', rln_of(SSH))
            b_dhcp, b_ssh = opened('bob', rln_of(DHCP, 'bob')), opened('bob', rln_of(SSH, 'bob'))
            assert sockets.check() == 0
            run(reg.set_labs(exam.id, {'bob'}, [X.ExamLab(DHCP)]))     # for one student
            assert sockets.check() == 1 and b_ssh.reason == X.REASON_OTHER_LAB
            run(reg.set_labs(exam.id, None, [X.ExamLab(SSH)]))         # for everybody
            assert sockets.check() == 2 and a_dhcp.reason == b_dhcp.reason == X.REASON_OTHER_LAB
            assert not a_ssh.refused.is_set()

    def test_the_networks_of_the_exam_are_edited(self):
        clock, reg, sockets = self.sockets()
        exam = run(reg.create(PROF, spec()))
        run(listed(reg, exam, 'alice', [row(DHCP, rln_of(DHCP))]))
        with contextlib.ExitStack() as stack:
            opened = self.opener(stack, sockets)
            inside = opened('alice', rln_of(DHCP), address='10.0.0.5')
            outside = opened('alice', rln_of(DHCP), address='192.0.2.7')
            unknown = opened('alice', rln_of(DHCP), address='-')
            others = opened('carol', rln_of(DHCP, 'carol'), 'INFO2', address='192.0.2.7')
            assert sockets.check() == 0                                # no network named: every address
            run(reg.update(exam.id, X.parse_exam({'networks': ['10.0.0.0/8']}, cfg=CFG, now=clock.now, current=exam)))
            assert sockets.check() == 2
            assert outside.reason == X.REASON_ADDRESS.format(address='192.0.2.7')
            assert unknown.reason == X.REASON_ADDRESS.format(address='-')
            assert not inside.refused.is_set() and not others.refused.is_set()

    def test_a_student_who_takes_the_exam_at_a_machine(self):
        """Seen logged in at a machine of the exam before the lead window: their web projects
        are refused when the exam binds them, with the name of the machine."""
        clock, reg, sockets = self.sockets()
        start = NOW + 3600
        exam = run(reg.create(PROF, X.parse_exam({
            'title': 'Partiel', 'audience': {'groups': ['department:INFO1']}, 'labs': [DHCP], 'duration': 90,
            'start_after': start, 'end_before': start + 7200, 'hosts': ['z01'], 'host_lead': 30},
            cfg=CFG, now=NOW, known_hosts={'z01'})))
        with sockets.watch('alice', 'INFO1', '10.0.0.5', 'a01', rln_of(SSH)) as mine:
            clock.now = start - 1200
            assert run(reg.set_local(exam, 'alice', 'z01')) is not None
            assert sockets.check() == 0                                # the exam is still only scheduled
            clock.now = start - 600
            assert sockets.check() == 1 and mine.reason == X.REASON_LOCAL.format(host='z01')

    def test_one_answer_for_the_sockets_of_a_project(self):
        """A project page holds several sockets (its events, each terminal, the display): the
        rule is asked once for them."""
        clock, reg, sockets = self.sockets()
        run(reg.create(PROF, spec(start_after=NOW + 3600)))
        asked = []
        rule = reg.request_access

        def counted(login, group, address, rln, now=None):
            asked.append((login, group, address, rln))
            return rule(login, group, address, rln, now)
        reg.request_access = counted
        with contextlib.ExitStack() as stack:
            opened = self.opener(stack, sockets)
            for _ in range(4):
                opened('alice', rln_of(SSH))
            opened('alice', rln_of(SSH), address='10.0.0.6')
            opened('alice', rln_of(DHCP))
            opened('bob', rln_of(SSH, 'bob'))
            assert sockets.check(NOW + 5) == 0
            assert sorted(asked) == sorted([('alice', 'INFO1', '10.0.0.5', rln_of(SSH)),
                                            ('alice', 'INFO1', '10.0.0.6', rln_of(SSH)),
                                            ('alice', 'INFO1', '10.0.0.5', rln_of(DHCP)),
                                            ('bob', 'INFO1', '10.0.0.5', rln_of(SSH, 'bob'))])
            # the clock given to a round is the one the rule is asked at; a refused socket is not asked again
            del asked[:]
            assert sockets.check(NOW + 3600) == 7 and len(asked) == 4
            del asked[:]
            assert sockets.check(NOW + 3600) == 0 and asked == []

    def test_a_round_on_a_thousand_sockets_and_twenty_exams(self):
        """A round runs every second in the loop of the portal: a class room of sockets and a
        term of exams must take a small part of that second."""
        clock, reg, sockets = self.sockets()
        for n in range(20):
            run(reg.create(PROF, spec(audience={'groups': [f'department:G{n}']}, start_after=NOW + 3600 + n)))
        with contextlib.ExitStack() as stack:
            opened = self.opener(stack, sockets)
            for n in range(20):
                for k in range(50):
                    login = f's{n}x{k}'
                    opened(login, rln_of(SSH, login), group=f'G{n}', address=f'10.{n}.0.{k}')
            assert len(sockets) == 1000
            began = time.perf_counter()
            assert sockets.check() == 0                                # scheduled: every socket asked, none refused
            quiet = time.perf_counter() - began
            clock.now = NOW + 3600
            began = time.perf_counter()
            assert sockets.check() == 1000                             # every student is bound: all refused and told
            busy = time.perf_counter() - began
            assert quiet < XK.TICK / 2 and busy < XK.TICK / 2, (quiet, busy)

    def test_the_text_of_a_close_frame(self):
        assert XK.close_text(X.REASON_OTHER_LAB) == X.REASON_OTHER_LAB.encode()
        assert XK.close_text('') == b''
        assert XK.close_text('a' * 123) == b'a' * 123 and XK.close_text('a' * 124) == b'a' * 123
        # cut between two characters: a frame text that is no UTF-8 closes the socket as an error
        long = 'é' * 100
        assert XK.close_text(long) == ('é' * 61).encode() and len(XK.close_text('a' + long)) == 123
        assert XK.close_text('a' + long).decode() == 'a' + 'é' * 61
        # every refusal of a request fits (an address may be a long IPv6 one)
        for reason in (X.REASON_NOT_STARTED, X.REASON_OVER, X.REASON_OTHER_LAB, X.REASON_OTHER_PROJECT,
                       X.REASON_ADDRESS.format(address='2001:0db8:85a3:0000:0000:8a2e:0370:7334'),
                       X.REASON_LOCAL.format(host='h' * 40)):
            assert XK.close_text(reason) == reason.encode(), reason
        assert XK.WS_EXAM_REFUSED == 4414 and XK.TICK == 1.0

    def test_the_rounds_run_by_themselves(self, monkeypatch, caplog):
        """The loop: a round every TICK, whatever the tick of the exams does; a round that
        fails is told and the next one runs."""
        monkeypatch.setattr(XK, 'TICK', 0.02)

        async def go():
            clock, reg, sockets = self.sockets()
            rule, failures = reg.request_access, []

            def failing(*args):
                if not failures:
                    failures.append(args)
                    raise RuntimeError('the rule failed')
                return rule(*args)
            sockets.start_loop()
            try:
                with sockets.watch('alice', 'INFO1', '10.0.0.5', 'a01', rln_of(SSH)) as mine:
                    await asyncio.sleep(0.1)                           # rounds ran: nothing to refuse
                    assert not mine.refused.is_set()
                    reg.request_access = failing
                    await reg.create(PROF, spec())
                    async with asyncio.timeout(5):
                        await mine.refused.wait()
                    assert mine.reason == X.REASON_OTHER_LAB and len(failures) == 1
            finally:
                await sockets.stop_loop()
            # stopped: no round any more, and stopping twice is nothing
            with sockets.watch('alice', 'INFO1', '10.0.0.5', 'a01', rln_of(SSH)) as late:
                await asyncio.sleep(0.1)
                assert not late.refused.is_set()
            await sockets.stop_loop()
        with caplog.at_level(logging.ERROR, logger='sreweb.portal'):
            run(go())
        assert [r.getMessage() for r in caplog.records] == ["exam sockets: a round failed"]


# ---------------------------------------------------------------------------------------------
# the store on a fake database
# ---------------------------------------------------------------------------------------------

class FakeExamsServer(FakeServer):
    """The two tables of the exams behind the FakeServer: the exams by id, the members by
    (exam id, login); the statements of examstore.py answered from them."""

    def __init__(self, *, tables_exist=True, table='exams'):
        super().__init__(table_exists=True)
        self.table = table
        self.members_table = table + '_members'
        self.tables = {table, self.members_table} if tables_exist else set()
        self.exams = {}         # id -> [title, created_by, created_at, updated_at, start_after, end_before, duration, ended_at, details]
        self.members = {}       # (exam id, login) -> [first_seen, started_at, ended_at, dismissed_at, extra, address, details, updated_at]
        self.next_id = 1

    def dispatch(self, cursor, sql, args) -> bool:
        table = sql.split('`')[1] if '`' in sql else ''
        if table not in (self.table, self.members_table):
            return False
        if sql.startswith('SELECT 1 FROM'):
            if table not in self.tables:
                raise Broken(1146, f"Table 'sre.{table}' doesn't exist")
        elif sql.startswith('CREATE TABLE'):
            self.tables.add(table)
            self.created += 1
        elif sql.startswith('SELECT id, title'):
            cursor._rows = [(eid, *fields) for eid, fields in sorted(self.exams.items())]
        elif sql.startswith('SELECT exam_id, login'):
            cursor._rows = [(eid, login, *fields[:7]) for (eid, login), fields in sorted(self.members.items())]
        elif sql.startswith('INSERT INTO'):
            eid, self.next_id = self.next_id, self.next_id + 1
            self.exams[eid] = list(args)
            cursor.lastrowid, cursor.rowcount = eid, 1
        elif sql.startswith('UPDATE'):
            title, updated, start, end, duration, ended, details, eid = args
            fields = self.exams[eid]
            fields[0], fields[3], fields[4], fields[5], fields[6], fields[7], fields[8] = \
                title, updated, start, end, duration, ended, details
            cursor.rowcount = 1
        elif sql.startswith('REPLACE'):
            eid, login, *rest = args
            self.members[(eid, login)] = list(rest)
            cursor.rowcount = 1
        elif sql.startswith('DELETE FROM') and table == self.members_table:
            gone = [k for k in self.members if k[0] == args[0]]
            for k in gone:
                del self.members[k]
            cursor.rowcount = len(gone)
        elif sql.startswith('DELETE FROM') and 'updated_at <' in sql:
            before = args[0]
            gone = [eid for eid, f in self.exams.items()
                    if f[3] < before and (f[7] is not None or (f[5] is not None and f[5] < before))]
            for eid in gone:
                del self.exams[eid]
            cursor.rowcount = len(gone)
        elif sql.startswith('DELETE FROM'):
            cursor.rowcount = 1 if self.exams.pop(args[0], None) is not None else 0
        elif sql.startswith('DELETE m FROM'):
            orphans = [k for k in self.members if k[0] not in self.exams]
            for k in orphans:
                del self.members[k]
            cursor.rowcount = len(orphans)
        else:
            return False
        return True


def make_store(server, **over) -> XS.ExamStore:
    return XS.ExamStore(db_config(), ExamsConfig(**over), connect=server.connect, clock=lambda: NOW)


class TestStore:
    def test_round_trip(self):
        server = FakeExamsServer(tables_exist=False)
        store = make_store(server)
        clock, presence, reg = registry(store=store)
        exam = run(reg.create(PROF, spec(audience={'logins': ['dave'], 'groups': ['INFO1']}, start_after=NOW + 3600,
                                         end_before=NOW + 9000, labs=[{'lab': EXAM1, 'flavor': 'hard'}, SSH],
                                         networks=['10.0.0.0/8'], lead=12, eval_interval=30, record_sessions=False)))
        assert exam.id == 1 and server.created == 2 and store.connected
        run(listed(reg, exam, 'alice', [row(EXAM1, 'r1'), row(EXAM1, 'r1b', host='a02')], address='10.0.0.5'))
        # a project of a lab she no longer has, whose agent was told
        exam.members['alice'].orphans.append({'host': 'a01', 'rln': 'r0', 'told': True})
        run(reg.adjust(exam.id, {'alice'}, 5))
        run(reg.set_labs(exam.id, {'bob'}, [X.ExamLab(SSH)]))
        run(reg.end_now(exam.id, None, now=NOW + 100))
        assert set(server.members) == {(1, 'alice'), (1, 'bob')}
        # another registry on the same store: the same exam, the same members
        _, _, reg2 = registry(store=make_store(server), memberships=FakeMemberships())
        assert run(reg2.load()) == 1 and reg2.loaded
        loaded = reg2.get(1)
        assert loaded is not exam and loaded.memberships is reg2.memberships
        assert loaded.to_dict(NOW, 0) == exam.to_dict(NOW, 0) and loaded.record_sessions is False
        assert loaded.labs == exam.labs and loaded.networks == exam.networks and loaded.ended_at == NOW + 100
        a, b = loaded.members['alice'], loaded.members['bob']
        assert (a.first_seen, a.started_at, a.extra_minutes, a.address) == (NOW, None, 5, '10.0.0.5')
        assert a.projects == {EXAM1: {'host': 'a01', 'rln': 'r1', 'synced': None}} and a.labs is None
        # the other exam project of the lab and the project released, as they were
        assert a.extras == [{'host': 'a02', 'rln': 'r1b', 'lab': EXAM1, 'synced': None}]
        assert a.orphans == [{'host': 'a01', 'rln': 'r0', 'told': True}]
        assert a.to_dict() == exam.members['alice'].to_dict()
        assert a.to_dict()['extras'] == a.extras and a.to_dict()['extras'][0] is not a.extras[0]
        # the hosts the portal sent her starts to, as they were
        assert a.asked == [{'lab': EXAM1, 'host': 'a01'}, {'lab': EXAM1, 'host': 'a02'}]
        assert a.to_dict()['asked'] == a.asked and a.to_dict()['asked'][0] is not a.asked[0]
        # a record written before the extras were kept: none; an entry that names no lab is not one
        stored = server.members[(1, 'alice')]
        details = json.loads(stored[6])
        assert details['extras'] == a.extras

        def read(details):
            return XS.member_of_row((1, 'alice', *stored[:6], json.dumps(details)))[1]
        assert read(details).to_dict() == a.to_dict()
        details['extras'] = [{'host': 'a02', 'rln': 'x'}, 'r1b', {'host': 'a02', 'rln': 'r1b', 'lab': EXAM1}]
        assert read(details).extras == [{'host': 'a02', 'rln': 'r1b', 'lab': EXAM1}]
        del details['extras']
        assert read(details).extras == [] and read(details).projects == a.projects
        # a record written before the hosts asked were kept: none; what is no such entry is not one
        assert details['asked'] == a.asked
        details['asked'] = [{'lab': EXAM1}, 'a01', {'lab': EXAM1, 'host': 7}, {'lab': EXAM1, 'host': 'a02', 'x': 1}]
        assert read(details).asked == [{'lab': EXAM1, 'host': 'a02'}]
        for nothing in ({}, 'a01', None):
            details['asked'] = nothing
            assert read(details).asked == []
        del details['asked']
        assert read(details).asked == [] and read(details).projects == a.projects
        assert b.labs == [X.ExamLab(SSH)] and b.extra_minutes == 0
        # a row written before the recordings: recorded
        details = json.loads(server.exams[1][8])
        assert details.pop('record_sessions') is False
        server.exams[1][8] = json.dumps(details)
        _, _, older = registry(store=make_store(server))
        run(older.load())
        assert older.get(1).record_sessions is True
        run(reg2.load())                                   # loading again changes nothing
        assert len(reg2.listing()) == 1
        # deletion
        run(reg2.delete(1))
        assert server.exams == {} and server.members == {}

    def test_dirty_writes_and_load_retried(self):
        server = FakeExamsServer()
        store = make_store(server)
        clock, presence, reg = registry(store=store)
        exam = run(reg.create(PROF, spec()))
        server.down = True
        with pytest.raises(HistoryError):
            run(reg.create(PROF, spec(title='Second')))
        assert len(reg.listing()) == 1                     # a refused creation is not kept
        run(listed(reg, exam, 'alice', [row(DHCP, 'r1')]))   # kept in memory, written later
        assert reg._dirty == {(1, 'alice')} and exam.members['alice'].started_at == NOW
        assert (1, 'alice') not in server.members
        clock.now = NOW + X.DIRTY_RETRY
        run(reg.tick())
        assert reg._dirty == {(1, 'alice')}                # still down
        server.down = False
        clock.now = NOW + 2 * X.DIRTY_RETRY
        run(reg.tick())
        assert reg._dirty == set() and (1, 'alice') in server.members
        # a registry started while the database is down loads later
        server.down = True
        _, _, reg2 = registry(store=make_store(server))
        assert run(reg2.load()) == -1 and not reg2.loaded and reg2.listing() == []
        server.down = False
        reg2.clock.now = NOW + X.DIRTY_RETRY
        run(reg2.tick())
        assert reg2.loaded and [e.id for e in reg2.listing()] == [1]

    def test_purge(self):
        server = FakeExamsServer()
        store = make_store(server, keep=30)
        clock, presence, reg = registry(store=store)
        old = run(reg.create(PROF, spec(title='Old')))
        run(reg.end_now(old.id, None))
        run(reg.create(PROF, spec(title='Current')))
        clock.now = NOW + 31 * 86400
        assert store.purge(clock.now - 30 * 86400) == 1
        assert list(server.exams) == [2]
        assert 'tables exams, exams_members' in store.describe()
        assert store.status() == {'connected': True, 'last_error': None}


# ---------------------------------------------------------------------------------------------
# the agents' side
# ---------------------------------------------------------------------------------------------

class FakeRelay:
    def __init__(self, answers=None):
        self.calls = []
        self.answers = answers or {}          # (method, suffix) -> status

    async def json(self, host, identity, method, path, *, json=None, params=None, timeout=60.0):
        self.calls.append((host.name, identity.login, identity.role, method, path, json))
        suffix = path.rsplit('/', 1)[1] if path.endswith('/exam') else ''
        return self.answers.get((method, suffix), 200), {'ok': True}


class SlowRelay(FakeRelay):
    """A relay whose calls take a moment (and wait for ``gate`` when set): the concurrency of a
    close job is observable."""

    def __init__(self, answers=None, delay=0.01):
        super().__init__(answers)
        self.delay = delay
        self.in_flight = 0
        self.max_in_flight = 0
        self.gate: asyncio.Event | None = None

    async def json(self, host, identity, method, path, *, json=None, params=None, timeout=60.0):
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            if self.gate is not None:
                await self.gate.wait()
            await asyncio.sleep(self.delay)
            return await super().json(host, identity, method, path, json=json, params=params, timeout=timeout)
        finally:
            self.in_flight -= 1


class HostRelay(FakeRelay):
    """A relay with hosts that do not answer: a call to a host of ``silent`` waits for ``gate``
    (an ``asyncio.Event`` the test makes in its loop), then fails as a call that reached its
    time limit does.  ``waiting``: those calls in flight, per host, ``most`` the most there
    were at once; ``timeouts``: the limit each call was given."""

    def __init__(self, silent=(), answers=None):
        super().__init__(answers)
        self.silent = set(silent)
        self.gate = None
        self.waiting, self.most = collections.Counter(), collections.Counter()
        self.timeouts = []

    def to(self, name) -> list:
        """The calls a host got: ``(method, path, exam object)``."""
        return [c[3:6] for c in self.calls if c[0] == name]

    async def json(self, host, identity, method, path, *, json=None, params=None, timeout=60.0):
        self.timeouts.append(timeout)
        if host.name not in self.silent:
            return await super().json(host, identity, method, path, json=json, params=params, timeout=timeout)
        self.calls.append((host.name, identity.login, identity.role, method, path, json))
        self.waiting[host.name] += 1
        self.most[host.name] = max(self.most[host.name], self.waiting[host.name])
        try:
            await self.gate.wait()
        finally:
            self.waiting[host.name] -= 1
        raise P.PoolError(502, f"the host {host.name} does not answer: TimeoutError")


class FakePool:
    def __init__(self, hosts=('a01',), rows=None):
        self._hosts = {name: P.HostConfig(name=name, url=f'http://{name}', token=P.TOKEN) for name in hosts}
        self.rows = rows or []
        self.listed = 0

    def host(self, name):
        if name not in self._hosts:
            raise P.PoolError(404, "unknown host")
        return self._hosts[name]

    async def projects_of(self, identity, *, all_projects=False):
        self.listed += 1
        return list(self.rows)


async def passed(xp, now=None):
    """A pass of the reconciler and the calls it started, to their end: the tick of the portal
    waits for none of them (``ExamProjects.reconcile``)."""
    await xp.reconcile(now)
    await xp.idle()


class TestExamProjects:
    def test_payload(self):
        clock, presence, reg = registry()
        exam = run(reg.create(PROF, spec()))
        assert XP.exam_payload(exam, None, NOW) == {'id': '1', 'title': 'Partiel', 'started_at': None, 'end_at': None,
                                                     'eval_interval': 60, 'record_sessions': True,
                                                     'now': '2023-11-14T22:13:20+00:00'}
        m = exam.member('alice', create=True)
        m.started_at = NOW
        assert XP.exam_payload(exam, m, NOW + 1)['started_at'] == '2023-11-14T22:13:20+00:00'
        assert XP.exam_payload(exam, m, NOW + 1)['end_at'] == '2023-11-14T23:43:20+00:00'
        assert XP.instructor_identity(exam) == Identity(login='prof', role='instructor')

    def test_close_job(self):
        """The close runs in the background, CLOSE_CONCURRENCY stops at a time, its progress
        readable on the job; a failed stop keeps the project; a second close meanwhile gets the
        same job; a finished job is forgotten CLOSE_KEEP after its end; shutdown cancels a
        running one (security review: the close ran sequentially inside the request)."""
        clock, presence, reg = registry()
        relay, pool = SlowRelay(), FakePool()
        xp = XP.ExamProjects(reg, pool, relay, clock=clock)
        exam = run(reg.create(PROF, spec(labs=[DHCP, SSH])))

        async def go():
            for i in range(20):
                login = f'user{i:02d}'
                await listed(reg, exam, login, [row(DHCP, f'd{i}', owner=login), row(SSH, f's{i}', owner=login)])
            # nothing to close: a job finished at once, no task
            empty = await xp.close(exam, {'nobody'})
            assert empty.total == 0 and not empty.running and empty.task is None
            # 40 stops, at most CLOSE_CONCURRENCY in flight; a second close meanwhile: the same job
            relay.gate = asyncio.Event()
            job = await xp.close(exam, set(exam.members))
            assert job.total == 40 and job.running and xp.closing_of(exam) is job
            await asyncio.sleep(0.02)
            assert relay.in_flight == XP.CLOSE_CONCURRENCY and job.done == 0
            assert await xp.close(exam, {'user00'}) is job
            relay.gate.set()
            await job.task
            assert (job.done, job.closed, job.failed, job.running) == (40, 40, 0, False)
            assert relay.max_in_flight == XP.CLOSE_CONCURRENCY
            assert all(m.projects == {} for m in exam.members.values())
            assert job.to_dict()['running'] is False and job.to_dict()['finished_at'] is not None
            assert [c[3] for c in relay.calls[-40:]] == ['DELETE'] * 40
            # forgotten CLOSE_KEEP after its end
            assert xp.closing_of(exam) is job
            clock.now += XP.CLOSE_KEEP + 1
            assert xp.closing_of(exam) is None
            # a failed stop keeps the project
            await listed(reg, exam, 'user00', [row(DHCP, 'd0b', owner='user00')])
            relay.answers[('DELETE', '')] = 500
            job = await xp.close(exam, {'user00'})
            await job.task
            assert (job.total, job.closed, job.failed) == (1, 0, 1) and DHCP in exam.members['user00'].projects
            # shutdown cancels a running job
            relay.answers[('DELETE', '')] = 200
            relay.gate = asyncio.Event()
            job = await xp.close(exam, {'user00'})
            assert job.running
            await xp.shutdown()
            assert not job.running and xp.closing_of(exam) is None
        run(go())

    def test_release_while_a_student_gets_their_record(self):
        """An exam deleted: each of its projects is told, also when a student gets their record
        while an agent answers (the loop stopped there, the projects of the students after it
        kept their exam object)."""
        clock, presence, reg = registry()
        relay, pool = FakeRelay(), FakePool()
        xp = XP.ExamProjects(reg, pool, relay, clock=clock)
        exam = run(reg.create(PROF, spec()))
        for login, rln in (('alice', 'ra'), ('bob', 'rb')):
            run(listed(reg, exam, login, [row(DHCP, rln, owner=login)]))
        answer = relay.json

        async def json(*args, **kwargs):
            exam.member(f'late{len(relay.calls)}', create=True)      # a first request of another student
            return await answer(*args, **kwargs)

        relay.json = json
        run(xp.release(exam))
        assert [c[3:5] for c in relay.calls] == [('DELETE', '/projects/ra/exam'), ('DELETE', '/projects/rb/exam')]
        assert list(exam.members) == ['alice', 'bob', 'late0', 'late1']

    def test_sync_release_and_close(self):
        clock, presence, reg = registry()
        relay, pool = FakeRelay(), FakePool()
        xp = XP.ExamProjects(reg, pool, relay, clock=clock)
        exam = run(reg.create(PROF, spec(labs=[DHCP, SSH])))
        run(listed(reg, exam, 'alice', [row(DHCP, 'r1'), row(SSH, 'r2')]))
        m = exam.members['alice']
        run(passed(xp))
        assert [c[3:5] for c in relay.calls] == [('PUT', '/projects/r1/exam'), ('PUT', '/projects/r2/exam')]
        assert relay.calls[0][1:3] == ('prof', 'instructor')
        assert relay.calls[0][5]['started_at'] == X.iso_utc(NOW) and relay.calls[0][5]['end_at'] == X.iso_utc(NOW + 5400)
        wanted = [X.iso_utc(NOW), X.iso_utc(NOW + 5400), 60, 'Partiel', True]
        assert m.projects[DHCP]['synced'] == wanted and m.projects[SSH]['synced'] == wanted
        run(passed(xp))
        assert len(relay.calls) == 2                       # nothing changed: not asked again
        run(reg.adjust(exam.id, {'alice'}, 5))
        clock.now = NOW + XP.RECONCILE_INTERVAL
        run(passed(xp))
        assert len(relay.calls) == 4 and relay.calls[-1][5]['end_at'] == X.iso_utc(NOW + 5700)
        # a lab dropped: its project told to drop its exam object (an orphan), then forgotten
        run(reg.set_labs(exam.id, {'alice'}, [X.ExamLab(SSH)]))
        run(xp.sync_member(exam, m))
        assert relay.calls[-1][3:5] == ('DELETE', '/projects/r1/exam')
        assert m.orphans == [{'host': 'a01', 'rln': 'r1', 'told': True}]      # told, and remembered
        told = len(relay.calls)
        run(xp.sync_member(exam, m))
        assert len(relay.calls) == told                                        # once
        # an agent down: what it got stays recorded, tried again after RETRY_DELAY only
        relay.answers[('PUT', 'exam')] = 503
        run(reg.adjust(exam.id, {'alice'}, 1))
        run(xp.sync_member(exam, m))
        assert m.projects[SSH]['synced'] == wanted[:1] + [X.iso_utc(NOW + 5700)] + wanted[2:]
        assert relay.calls[-1][3:5] == ('PUT', '/projects/r2/exam')
        run(xp.sync_member(exam, m))
        assert len([c for c in relay.calls if c[4] == '/projects/r2/exam']) == 3
        relay.answers[('PUT', 'exam')] = 200
        clock.now += XP.RETRY_DELAY
        run(xp.sync_member(exam, m))
        assert m.projects[SSH]['synced'][1] == X.iso_utc(NOW + 5760)
        # an older agent (404): told once, the project runs without an exam object
        relay.answers[('PUT', 'exam')] = 404
        run(reg.adjust(exam.id, {'alice'}, 1))
        run(xp.sync_member(exam, m))
        assert m.projects[SSH]['synced'][1] == X.iso_utc(NOW + 5820)
        # close (a background job, awaited here in the same loop) and release
        async def close_alice():
            job = await xp.close(exam, {'alice', 'nobody'})
            await job.task
            return job
        job = run(close_alice())
        assert (job.total, job.closed, job.failed, job.running) == (1, 1, 0, False) and m.projects == {}
        assert relay.calls[-1][3:5] == ('DELETE', '/projects/r2')
        run(listed(reg, exam, 'alice', [row(SSH, 'r5')]))
        # an unknown host: logged, no call; the project of before, not listed, is asked again
        run(listed(reg, exam, 'alice', [row(SSH, 'r6', host='zz')]))
        before = len(relay.calls)
        run(xp.sync_member(exam, m))
        assert [c[0:1] + c[3:5] for c in relay.calls[before:]] == [('a01', 'PUT', '/projects/r5/exam')]
        assert m.projects[SSH]['synced'] is None and m.extras == []            # an older agent's 404: gone
        # release: the projects recorded; the orphan that was told is not told again, the unknown host not called
        run(listed(reg, exam, 'alice', [row(SSH, 'r7')]))
        before = len(relay.calls)
        run(xp.release(exam))
        assert [c[3:5] for c in relay.calls[before:]] == [('DELETE', '/projects/r7/exam')]
        # ... and nothing more is told of the exam: its deletion follows
        del relay.answers[('PUT', 'exam')]
        run(reg.adjust(exam.id, {'alice'}, 1))
        clock.now += XP.RECONCILE_INTERVAL + XP.RETRY_DELAY
        run(xp.sync_member(exam, m))
        run(passed(xp))
        assert len(relay.calls) == before + 1

    def test_every_exam_project_of_a_lab_is_kept_in_step_and_closed(self):
        """A second exam project of a lab is told the clock and the end like the first, is
        closed with it, released with it; one its agent no longer knows is forgotten."""
        clock, presence, reg = registry()
        relay, pool = FakeRelay(), FakePool(hosts=('a01', 'a02'))
        xp = XP.ExamProjects(reg, pool, relay, clock=clock)
        exam = run(reg.create(PROF, spec()))
        run(listed(reg, exam, 'alice', [row(DHCP, 'r1'), row(DHCP, 'r2', host='a02')]))
        m = exam.members['alice']
        run(passed(xp))
        assert [(c[0], c[3], c[4]) for c in relay.calls] == [('a01', 'PUT', '/projects/r1/exam'),
                                                             ('a02', 'PUT', '/projects/r2/exam')]
        assert relay.calls[0][5] == relay.calls[1][5] and relay.calls[1][5]['end_at'] == X.iso_utc(NOW + 5400)
        wanted = [X.iso_utc(NOW), X.iso_utc(NOW + 5400), 60, 'Partiel', True]
        assert [p['synced'] for p in m.recorded()] == [wanted, wanted]
        run(xp.sync_member(exam, m))
        assert len(relay.calls) == 2                                           # not asked again
        run(reg.adjust(exam.id, {'alice'}, 5))                                 # five minutes more: both told
        run(xp.sync_member(exam, m))
        assert [(c[0], c[5]['end_at']) for c in relay.calls[2:]] == [('a01', X.iso_utc(NOW + 5700)),
                                                                     ('a02', X.iso_utc(NOW + 5700))]
        # an agent down: its project stays as it was told, the other one is told
        run(reg.adjust(exam.id, {'alice'}, 1))
        relay.answers[('PUT', 'exam')] = 503
        run(xp.sync_member(exam, m))
        assert [p['synced'][1] for p in m.recorded()] == [X.iso_utc(NOW + 5700)] * 2 and len(m.extras) == 1
        # the extra one is gone (404): forgotten; the project of the lab is not (an older agent answers that)
        relay.answers[('PUT', 'exam')] = 404
        clock.now += XP.RETRY_DELAY
        run(xp.sync_member(exam, m))
        assert m.extras == [] and m.projects[DHCP]['rln'] == 'r1'
        assert m.projects[DHCP]['synced'][1] == X.iso_utc(NOW + 5760)
        del relay.answers[('PUT', 'exam')]
        # one close job for both, each forgotten once closed; a second project that fails stays
        run(listed(reg, exam, 'alice', [row(DHCP, 'r1'), row(DHCP, 'r3', host='a02')]))
        assert [p['rln'] for p in m.recorded()] == ['r1', 'r3']

        async def close(expected):
            job = await xp.close(exam, {'alice'})
            assert job.total == expected
            if job.task is not None:
                await job.task
            return job
        calls = len(relay.calls)
        job = run(close(2))
        assert (job.closed, job.failed) == (2, 0) and m.recorded() == []
        assert sorted((c[0], c[3], c[4]) for c in relay.calls[calls:]) == [('a01', 'DELETE', '/projects/r1'),
                                                                           ('a02', 'DELETE', '/projects/r3')]
        # the project of the lab closed alone: the other one takes its place, and stays recorded
        run(listed(reg, exam, 'alice', [row(DHCP, 'r4'), row(DHCP, 'r5', host='zz')]))
        clock.now += XP.CLOSE_KEEP + 1
        job = run(close(2))                                                    # the host zz is unknown: failed
        assert (job.closed, job.failed) == (1, 1)
        assert m.projects == {DHCP: {'host': 'zz', 'rln': 'r5', 'lab': DHCP, 'synced': None}} and m.extras == []
        # a student at a machine of the exam: every project closed; an exam deleted: every one released
        run(listed(reg, exam, 'alice', [row(DHCP, 'r6'), row(DHCP, 'r7', host='a02')]))
        assert [p['rln'] for p in m.recorded()] == ['r6', 'r5', 'r7']          # r5 is not listed: beside them
        calls = len(relay.calls)
        run(xp.release(exam))
        assert [(c[3], c[4]) for c in relay.calls[calls:]] == [('DELETE', '/projects/r6/exam'),
                                                               ('DELETE', '/projects/r7/exam')]
        calls = len(relay.calls)
        run(xp.close_member(exam, m))
        assert [(c[3], c[4]) for c in relay.calls[calls:]] == [('DELETE', '/projects/r6'), ('DELETE', '/projects/r7')]
        assert [p['rln'] for p in m.recorded()] == ['r5']

    def test_a_change_of_the_recordings_reaches_the_agents(self):
        clock, presence, reg = registry()
        relay = FakeRelay()
        xp = XP.ExamProjects(reg, FakePool(), relay, clock=clock)
        exam = run(reg.create(PROF, spec()))
        run(listed(reg, exam, 'alice', [row(DHCP, 'r1')]))
        run(passed(xp))
        assert [c[5]['record_sessions'] for c in relay.calls] == [True]
        run(reg.update(exam.id, X.parse_exam({'record_sessions': False}, cfg=CFG, now=NOW, current=exam)))
        clock.now += XP.RECONCILE_INTERVAL
        run(passed(xp))
        assert [c[5]['record_sessions'] for c in relay.calls] == [True, False]

    def test_rows_of(self):
        clock, presence, reg = registry()
        rows = [row(DHCP, 'r1'), row(DHCP, 'r2', owner='carol'), row(SSH, 'r3'),
                dict(row(DHCP, 'r4', owner='bob'), exam={'id': '9'}),
                row(DHCP, 'r5', exam=None), row(DHCP, 'r6', host='a02'), row(DHCP, 'r7', owner='dave', exam=None),
                {k: v for k, v in row(DHCP, 'r8', owner='erin').items() if k != 'owner'},
                row(DHCP, 'r9', host='a03'), row(DHCP, 'r10', host='a03', owner='frank'), row(SSH, 'r11', host='a03')]
        xp = XP.ExamProjects(reg, FakePool(rows=rows), FakeRelay(), clock=clock)
        exam = run(reg.create(PROF, spec()))
        # dave's project is recorded for him (an agent that tells no exam object: by the record)
        assert reg.record_started(exam, 'dave', DHCP, 'a01', 'r7')
        # the portal sent alice's start to a01 and to a02, carol's to a01; it asked a03 nothing
        for login, host in (('alice', 'a01'), ('alice', 'a02'), ('carol', 'a01')):
            assert run(reg.note_asked(exam, login, DHCP, host))
        found = run(xp.rows_of(exam, PROF))
        # bob's row belongs to another exam; the project of the lab alice started before the exam
        # (r5: no exam object) is none of its projects; both projects started for it are; the
        # ones a03 lists with the exam are told as not taken (of a lab of the exam only)
        assert set(found) == {'alice', 'carol', 'dave', 'frank'}
        marker = {'id': '1', 'title': 'Partiel'}
        assert found['alice'] == [{'host': 'a01', 'rln': 'r1', 'lab': DHCP, 'started_at': '20261104100000',
                                   'managed': None, 'exam': marker},
                                  {'host': 'a02', 'rln': 'r6', 'lab': DHCP, 'started_at': '20261104100000',
                                   'managed': None, 'exam': marker},
                                  {'host': 'a03', 'rln': 'r9', 'lab': DHCP, 'started_at': '20261104100000',
                                   'managed': None, 'exam': marker, 'taken': False}]
        assert [(p['rln'], p.get('taken')) for p in found['frank']] == [('r10', False)]
        assert [p['rln'] for p in found['dave']] == ['r7'] and found['dave'][0]['exam'] is None
        assert all('taken' not in p for login in ('carol', 'dave') for p in found[login])
        assert exam.members['alice'].recorded() == [] and 'frank' not in exam.members     # the table records nothing
        # on a machine of the exam: the project of the Qt GUI there, which no agent marks and the
        # portal never records, is listed as before; one that carries another exam is not
        run(reg.update(exam.id, X.parse_exam({'hosts': ['z01'], 'end_before': NOW + 9000}, cfg=CFG, now=clock.now,
                                             current=exam)))
        rows += [row(DHCP, 'g1', host='z01', exam=None), dict(row(DHCP, 'g2', host='z01', owner='carol'), exam={'id': '9'}),
                 row(SSH, 'g3', host='z01', exam=None)]
        rows += [dict(row(DHCP, 'g4', host='z01', owner='frank'))]     # ... nor told as not taken: the GUI's
        found = run(xp.rows_of(exam, PROF))
        assert [(p['rln'], p.get('taken')) for p in found['alice']] == [('r1', None), ('r6', None), ('r9', False),
                                                                       ('g1', None)]
        assert [p['rln'] for p in found['carol']] == ['r2']
        assert [(p['rln'], p.get('taken')) for p in found['frank']] == [('r10', False), ('g4', None)]


class TestNoAgentHoldsThePortal:
    """A host that does not answer the calls about its exam projects (security review of
    2026-12-31, finding A11): the agents were told one after the other, each awaited 60 s, by
    the tick of the exams and by the requests of the instructors; 25 exam projects on one silent
    host held the clocks and the phases of every student for 25 minutes.  Each test fails on
    that code by its time limit."""

    @staticmethod
    def rig(silent=('a02',), relay=None, **over):
        clock, presence, reg = registry()
        relay = relay if relay is not None else HostRelay(silent=silent)
        xp = XP.ExamProjects(reg, FakePool(hosts=('a01', 'a02')), relay, clock=clock)
        return clock, reg, relay, xp, run(reg.create(PROF, spec(**over)))

    @staticmethod
    def bounded(coro, seconds=10.0):
        """The scene of a test, within a time limit of its own (what it waits for never comes
        with the code of before)."""
        async def limited():
            async with asyncio.timeout(seconds):
                await coro
        run(limited())

    def test_the_tick_waits_for_no_agent(self):
        """25 exam projects on a host that does not answer: the tick returns at once, the
        clocks of everybody start at the start of the exam, and the agent of another host is
        told the clock of its student by that very tick.  The silent host has
        HOST_CONCURRENCY calls in flight, each with a time limit; once it is given up, the
        calls that waited for it are not sent."""
        start = NOW + 3600
        clock, reg, relay, xp, exam = self.rig(start_after=start)
        reg.on_tick.append(xp.reconcile)

        async def tick():
            async with asyncio.timeout(2):
                await reg.tick()

        async def go():
            relay.gate = asyncio.Event()
            clock.now = start - 300                       # the pre-start: the projects of everybody are there
            for i in range(25):
                login = f'user{i:02d}'
                assert await listed(reg, exam, login, [row(DHCP, f's{i}', host='a02', owner=login)])
            assert await listed(reg, exam, 'zoe', [row(DHCP, 'z1', owner='zoe')])
            await tick()
            await until(lambda: relay.to('a01') and relay.waiting['a02'] == XP.HOST_CONCURRENCY)
            assert [(c[0], c[2]['started_at']) for c in relay.to('a01')] == [('PUT', None)]
            clock.now = start                             # the start
            await tick()
            assert len(exam.members) == 26 and all(m.started_at == start for m in exam.members.values())
            await until(lambda: len(relay.to('a01')) == 2)
            assert relay.to('a01')[1][2]['started_at'] == X.iso_utc(start)
            assert exam.members['zoe'].projects[DHCP]['synced'][0] == X.iso_utc(start)
            for _ in range(3):                            # the later ticks start nothing more for that host
                clock.now += XP.RECONCILE_INTERVAL
                await tick()
                await asyncio.sleep(0.01)
            assert relay.waiting['a02'] == relay.most['a02'] == len(relay.to('a02')) == XP.HOST_CONCURRENCY
            assert set(relay.timeouts) == {XP.CALL_TIMEOUT}
            relay.gate.set()                              # ... which is given up: 17 calls never leave
            await xp.idle()
            assert len(relay.to('a02')) == relay.most['a02'] == XP.HOST_CONCURRENCY
            assert all(m.projects[DHCP]['synced'] is None for login, m in exam.members.items() if login != 'zoe')
        self.bounded(go())

    def test_a_host_that_did_not_answer_is_left_alone_from_its_failure(self):
        """The delay before a host that did not answer is asked again runs from the failure:
        it ran from the start of the pass, so a call that failed at its time limit was due at
        once again.  Left alone, the host is asked nothing of its other projects either; asked
        again, its first failure leaves the call that waited behind it unsent."""
        clock, reg, relay, xp, exam = self.rig(labs=[DHCP, SSH])

        async def go():
            relay.gate = asyncio.Event()
            await listed(reg, exam, 'alice', [row(DHCP, 'r1', host='a02')])
            m = exam.members['alice']
            await xp.reconcile()
            await until(lambda: relay.waiting['a02'] == 1)
            clock.now += XP.CALL_TIMEOUT                  # the call reaches its time limit
            relay.gate.set()
            await xp.idle()
            failed = clock.now
            await listed(reg, exam, 'alice', [row(DHCP, 'r1', host='a02'), row(SSH, 'r2', host='a02')])
            for later, calls in ((0, 1), (XP.RETRY_DELAY - 1, 1), (XP.RETRY_DELAY, 2), (XP.RETRY_DELAY + 1, 2)):
                clock.now = failed + later
                await xp.sync_member(exam, m)
                await xp.idle()
                assert len(relay.to('a02')) == calls, later
        self.bounded(go())

    def test_an_agent_that_answers_an_error_is_asked_again_alone(self):
        """An agent that answers an error about one project is asked again about that project
        RETRY_DELAY later; its other projects are told meanwhile (the host answers)."""
        clock, reg, relay, xp, exam = self.rig(silent=(), labs=[DHCP, SSH])

        async def go():
            await listed(reg, exam, 'alice', [row(DHCP, 'r1')])
            m = exam.members['alice']
            relay.answers[('PUT', 'exam')] = 503
            await xp.sync_member(exam, m)
            assert [c[1] for c in relay.to('a01')] == ['/projects/r1/exam'] and m.projects[DHCP]['synced'] is None
            del relay.answers[('PUT', 'exam')]
            await listed(reg, exam, 'alice', [row(DHCP, 'r1'), row(SSH, 'r2')])
            await xp.sync_member(exam, m)
            assert [c[1] for c in relay.to('a01')] == ['/projects/r1/exam', '/projects/r2/exam']
            assert m.projects[DHCP]['synced'] is None and m.projects[SSH]['synced'] is not None
            clock.now += XP.RETRY_DELAY
            await xp.sync_member(exam, m)
            assert [c[1] for c in relay.to('a01')][2:] == ['/projects/r1/exam'] and m.projects[DHCP]['synced'] is not None
        self.bounded(go())

    def test_one_call_at_a_time_for_a_project_and_the_last_value(self):
        """While an agent answers about a project nobody sends it a second exam object: what
        changed meanwhile is told when the answer comes, so the agent ends with the last value.
        The time of the portal that goes with each is the time when it leaves (an agent
        compares it with its own clock, and warns of a difference)."""
        clock, reg, relay, xp, exam = self.rig(relay=SlowRelay())

        async def go():
            relay.gate = asyncio.Event()
            await listed(reg, exam, 'alice', [row(DHCP, 'r1')])
            m = exam.members['alice']
            first = asyncio.ensure_future(xp.sync_member(exam, m))
            await until(lambda: relay.in_flight == 1)
            await reg.adjust(exam.id, {'alice'}, 5)       # five minutes more while the agent answers
            second = asyncio.ensure_future(xp.sync_member(exam, m))
            await xp.reconcile()
            await asyncio.sleep(0.05)
            assert relay.in_flight == 1 and not relay.calls
            clock.now = NOW + 2                           # ... which took it two seconds
            relay.gate.set()
            await asyncio.gather(first, second)
            await xp.idle()
            assert [c[5]['end_at'] for c in relay.calls] == [X.iso_utc(NOW + 5400), X.iso_utc(NOW + 5700)]
            assert [c[5]['now'] for c in relay.calls] == [X.iso_utc(NOW), X.iso_utc(NOW + 2)]
            assert m.projects[DHCP]['synced'][1] == X.iso_utc(NOW + 5700) and relay.max_in_flight == 1
        self.bounded(go())

    def test_a_request_waits_a_bounded_time(self, monkeypatch):
        """``sync_member`` and ``sync_members`` (what a request awaits) return SYNC_WAIT after
        they told the agents, answered or not; the agents that answer were told, and the
        calls to the other host go on."""
        monkeypatch.setattr(XP, 'SYNC_WAIT', 0.05, raising=False)
        clock, reg, relay, xp, exam = self.rig(labs=[DHCP, SSH])

        async def go():
            relay.gate = asyncio.Event()
            await listed(reg, exam, 'alice', [row(DHCP, 'r1', host='a02'), row(SSH, 'r2')])
            await listed(reg, exam, 'bob', [row(DHCP, 'r3', host='a02', owner='bob'), row(SSH, 'r4', owner='bob')])
            alice, bob = exam.members['alice'], exam.members['bob']
            started = time.monotonic()
            await xp.sync_member(exam, alice)
            assert [c[1] for c in relay.to('a01')] == ['/projects/r2/exam'] and alice.projects[SSH]['synced']
            await xp.sync_members(exam, [alice, bob])
            assert time.monotonic() - started < 2
            assert [c[1] for c in relay.to('a01')] == ['/projects/r2/exam', '/projects/r4/exam']
            assert relay.waiting['a02'] == 2 and alice.projects[DHCP]['synced'] is None
            await xp.shutdown()                           # the portal stops: the calls in flight are dropped
            assert relay.waiting['a02'] == 0
            await xp.idle()
        self.bounded(go())

    def test_a_change_made_while_the_record_is_written_is_told(self, monkeypatch):
        """The task of a student ends only when nothing is due: minutes given while it writes
        the record (the agent has answered) are told by that task, not five seconds later."""
        monkeypatch.setattr(XP, 'SYNC_WAIT', 0.05, raising=False)
        clock, reg, relay, xp, exam = self.rig(silent=())

        async def go():
            await listed(reg, exam, 'alice', [row(DHCP, 'r1')])
            m = exam.members['alice']
            writing, holds = asyncio.Event(), [asyncio.Event()]

            async def persist(of_exam, member):           # the first write waits for the test
                if holds:
                    hold = holds.pop()
                    writing.set()
                    await hold.wait()

            hold, reg._persist_member = holds[0], persist
            first = asyncio.ensure_future(xp.sync_member(exam, m))
            await writing.wait()
            assert [c[2]['end_at'] for c in relay.to('a01')] == [X.iso_utc(NOW + 5400)]
            await reg.adjust(exam.id, {'alice'}, 5)
            await xp.sync_member(exam, m)
            hold.set()
            await first
            await xp.idle()
            assert [c[2]['end_at'] for c in relay.to('a01')] == [X.iso_utc(NOW + 5400), X.iso_utc(NOW + 5700)]
        self.bounded(go())

    def test_a_project_closed_while_its_call_waits_is_not_told(self):
        """An exam object that waited for a slot of its host is not sent for a project closed
        meanwhile (its agent would answer that it knows no such project, as an older agent does)."""
        clock, reg, relay, xp, exam = self.rig(relay=SlowRelay())

        async def go():
            relay.gate = asyncio.Event()
            logins = [f'user{i}' for i in range(XP.HOST_CONCURRENCY + 1)]
            for login in logins:
                await listed(reg, exam, login, [row(DHCP, f'p-{login}', owner=login)])
            await xp.reconcile()
            await until(lambda: relay.in_flight == XP.HOST_CONCURRENCY)
            last = exam.members[logins[-1]]
            assert last.forget(last.projects[DHCP])       # closed while its call waits for a slot
            relay.gate.set()
            await xp.idle()
            assert sorted(c[4] for c in relay.calls) == sorted(f'/projects/p-{login}/exam' for login in logins[:-1])
        self.bounded(go())

    def test_an_exam_released_while_an_agent_is_told(self, monkeypatch):
        """An exam deleted while an agent is being told its object: the request waits a bounded
        time, the object in flight lands first and its removal after it, and nothing more is
        told of the exam (an object put after its removal would stay on the project)."""
        monkeypatch.setattr(XP, 'SYNC_WAIT', 0.05, raising=False)
        clock, reg, relay, xp, exam = self.rig(relay=SlowRelay())

        async def go():
            relay.gate = asyncio.Event()
            await listed(reg, exam, 'alice', [row(DHCP, 'r1')])
            m = exam.members['alice']
            await xp.sync_member(exam, m)                 # returns: the agent has not answered yet
            assert relay.in_flight == 1
            await xp.release(exam)
            await reg.adjust(exam.id, {'alice'}, 5)
            await xp.sync_member(exam, m)
            clock.now += XP.RECONCILE_INTERVAL
            await xp.reconcile()
            assert relay.in_flight == 1 and not relay.calls
            relay.gate.set()
            await xp.idle()
            assert [c[3:5] for c in relay.calls] == [('PUT', '/projects/r1/exam'), ('DELETE', '/projects/r1/exam')]
            assert relay.calls[0][5]['end_at'] == X.iso_utc(NOW + 5400)
        self.bounded(go())

    def test_an_exam_released_with_a_host_that_does_not_answer(self, monkeypatch):
        """The release of an exam tells every agent at the same time: the projects of the
        hosts that answer are released while the silent one is waited for, which is asked
        HOST_CONCURRENCY removals and no more once it has failed."""
        monkeypatch.setattr(XP, 'SYNC_WAIT', 0.05, raising=False)
        clock, reg, relay, xp, exam = self.rig()

        async def go():
            relay.gate = asyncio.Event()
            for i in range(12):
                login = f'user{i:02d}'
                await listed(reg, exam, login, [row(DHCP, f's{i}', host='a02', owner=login)])
            await listed(reg, exam, 'zoe', [row(DHCP, 'z1', owner='zoe')])
            for m in exam.members.values():               # every agent has the object of the exam
                told = XP.exam_payload(exam, m, clock.now)
                m.projects[DHCP]['synced'] = [told['started_at'], told['end_at'], told['eval_interval'], exam.title,
                                              told['record_sessions']]
            await xp.release(exam)
            assert relay.to('a01') == [('DELETE', '/projects/z1/exam', None)]
            assert relay.waiting['a02'] == XP.HOST_CONCURRENCY
            relay.gate.set()
            await xp.idle()
            assert len(relay.to('a02')) == XP.HOST_CONCURRENCY
        self.bounded(go())

    def test_a_close_job_with_a_host_that_does_not_answer(self):
        """The stops of a close job wait for a slot of their own host: the projects of the
        other hosts are closed while a silent host holds its CLOSE_CONCURRENCY stops (one set
        of slots for all hosts let it hold every one of them); once it has failed, the stops
        that waited for it are not sent and their projects stay recorded."""
        clock, reg, relay, xp, exam = self.rig()

        async def go():
            relay.gate = asyncio.Event()
            for i in range(20):
                login = f'user{i:02d}'
                await listed(reg, exam, login, [row(DHCP, f'p{i}', host='a02' if i < 10 else 'a01', owner=login)])
            job = await xp.close(exam, set(exam.members))
            await until(lambda: job.closed == 10, timeout=3)
            assert (job.done, job.failed, job.running) == (10, 0, True)
            assert relay.waiting['a02'] == relay.most['a02'] == XP.CLOSE_CONCURRENCY
            assert set(relay.timeouts) == {XP.CLOSE_TIMEOUT}
            relay.gate.set()
            await job.task
            assert (job.done, job.closed, job.failed, job.running) == (20, 10, 10, False)
            assert len(relay.to('a02')) == XP.CLOSE_CONCURRENCY
            assert [login for login, m in sorted(exam.members.items()) if m.projects] == [f'user{i:02d}' for i in range(10)]
        self.bounded(go())

    def test_the_projects_of_one_student_closed_with_a_host_that_does_not_answer(self):
        """``close_member`` (a student who sat down at a machine of the exam): the project on
        the host that answers is closed and forgotten while the other one waits."""
        clock, reg, relay, xp, exam = self.rig(labs=[DHCP, SSH])

        async def go():
            relay.gate = asyncio.Event()
            await listed(reg, exam, 'alice', [row(DHCP, 'r1', host='a02'), row(SSH, 'r2')])
            m = exam.members['alice']
            closing = asyncio.ensure_future(xp.close_member(exam, m))
            await until(lambda: list(m.projects) == [DHCP], timeout=3)
            assert relay.to('a01') == [('DELETE', '/projects/r2', None)] and relay.waiting['a02'] == 1
            relay.gate.set()
            await closing
            assert list(m.projects) == [DHCP]             # not closed: kept for a later close
        self.bounded(go())

    def test_the_slots_of_a_host(self):
        """``HostSlots``: *limit* holders per host, the others wait their turn; a host nobody
        uses is forgotten (a set of slots never outlives the loop that waited on it)."""
        slots = XP.HostSlots(2)

        async def go():
            inside, gate = collections.Counter(), asyncio.Event()

            async def use(host):
                async with slots.of(host):
                    inside[host] += 1
                    try:
                        await gate.wait()
                    finally:
                        inside[host] -= 1

            tasks = [asyncio.ensure_future(use(host)) for host in ('a', 'a', 'a', 'b')]
            await asyncio.sleep(0.02)
            assert inside == {'a': 2, 'b': 1} and set(slots._slots) == {'a', 'b'}
            tasks[0].cancel()                             # a holder that leaves gives its slot
            await asyncio.sleep(0.02)
            assert inside == {'a': 2, 'b': 1} and tasks[0].cancelled()
            gate.set()
            await asyncio.gather(*tasks, return_exceptions=True)
            assert slots._slots == {} and slots._users == {} and not +inside
        run(go())
        run(go())                                         # ... and again in another loop

    def test_through_the_portal(self, tmp_path, monkeypatch):
        """The real portal between a real agent and a host that never answers about an exam
        object, where ten students have their exam project: an *End now*, minutes given and
        the deletion of the exam answer at once, and the real agent is told within a second
        (the students of the silent host come first in every pass: each request waited 60 s for
        each of them, then the tick did)."""
        from test_web_hostile_host import Beside, OddHost, BASE_ROW, GOOD, ODD, LAB_KEY
        monkeypatch.setattr(XP, 'SYNC_WAIT', 0.3, raising=False)
        server = FakeExamsServer()
        alice, prof = P.who('alice', 'Alice A', group='INFO1'), P.who('prof', groups=P.TEACHERS)
        others = [f'aaron{i}' for i in range(10)]           # before alice in every pass

        class SilentHost(OddHost):
            """An ``OddHost`` that never answers a call about an exam object."""
            hanging = 0

            def reply(self, request):
                if not request.path.endswith('/exam'):
                    return super().reply(request)
                return self.hang()

            async def hang(self):
                self.hanging += 1
                await asyncio.Event().wait()

        async def timed(h, method, path, who, body=None):
            started = time.monotonic()
            async with asyncio.timeout(10):
                status, data = await api(h, method, path, who, body)
            return status, data, time.monotonic() - started

        async def go():
            odd = SilentHost()
            async with Beside(tmp_path, odd, web_over=web_over(tmp_path), db_connect=(server.connect, (Down,))) as h:
                spy = Spy(h.portal.relay)
                status, created = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Partiel', 'audience': [*others, 'alice'], 'labs': [DHCP], 'duration': 90})
                assert status == 201 and created['status'] == 'running', created
                xid = created['id']
                exam = h.portal.exams.get(xid)
                # the exam projects of the ten others run on the host that does not answer
                rlns = {login: f'20261224100000@@@sre@dhcp.py@@@{login}' for login in others}
                odd.answers['/projects'] = [{**BASE_ROW, 'running_lab_name': rlns[login], 'lab_name': LAB_KEY,
                                             'owner': login, 'exam': {'id': str(xid)}} for login in others]
                for login in others:
                    assert h.portal.exams.record_started(exam, login, DHCP, ODD, rlns[login])
                await until(lambda: odd.hanging >= 1)
                # alice starts hers meanwhile, on the other host: its agent is told her clock
                rln = await T.start_project(h, alice, lab=DHCP)
                assert exam.members['alice'].projects[DHCP]['host'] == GOOD and list(exam.members)[-1] == 'alice'
                await until(lambda: exam.members['alice'].projects[DHCP]['synced'], timeout=2)
                # End now: answered at once, the agent of alice told within a second
                status, data, took = await timed(h, 'POST', f'/api/exams/{xid}/end', prof, {})
                assert status == 200 and took < 2, (status, data, took)
                ended = X.iso_utc(exam.ended_at)

                def told():
                    return [c for c in spy.calls if c[1] == 'PUT' and urllib.parse.unquote(c[2]) == f'/projects/{rln}/exam'
                            and c[3]['end_at'] == ended and c[4] == 200]
                await until(told, timeout=1)
                status, data = await api(h, 'GET', '/api/exam', alice)
                assert status == 200 and data['exam']['phase'] == 'ended', data
                # the tick of the exams goes on: minutes given back reach the agent of alice by a pass
                status, data, took = await timed(h, 'POST', f'/api/exams/{xid}/adjust', prof,
                                                 {'extra_minutes': 5, 'all': True})
                assert status == 200 and took < 2, (status, data, took)
                longer = X.iso_utc(exam.end_at(exam.members['alice']))
                await until(lambda: [c for c in spy.calls if urllib.parse.unquote(c[2]) == f'/projects/{rln}/exam'
                                     and c[1] == 'PUT' and c[3]['end_at'] == longer != ended], timeout=1)
                # the exam deleted: answered at once too, the project of alice a plain one again
                status, data, took = await timed(h, 'DELETE', f'/api/exams/{xid}', prof)
                assert status == 200 and took < 2, (status, data, took)
                await until(lambda: [c for c in spy.calls if c[1] == 'DELETE'
                                     and urllib.parse.unquote(c[2]) == f'/projects/{rln}/exam'], timeout=2)
                assert odd.hanging == XP.HOST_CONCURRENCY     # the host was asked nothing more meanwhile
        run(go())


# ---------------------------------------------------------------------------------------------
# through the portal
# ---------------------------------------------------------------------------------------------

DB = {'host': 'db.example.org', 'user': 'sre_web', 'name': 'sre'}


def web_over(tmp_path, *, database=True, **more) -> dict:
    access_log = {'file': str(tmp_path / 'access.log'), 'journal': False, **({'database': DB} if database else {})}
    # no start slot: the browsers of the tests start a student's projects seconds apart
    return {**P.PROXY_OVER, 'access_log': access_log, 'archives': {'poll_interval': '1h'},
            'limits': {'start_interval': 0}, **more}


def harness(tmp_path, server=None, *, as_run=False, **kw):
    """*as_run*: the servers keep a handler whose client left, as the daemons do (a page that
    leaves in the middle of a start)."""
    cls = P.HarnessAsRun if as_run else P.Harness
    return cls(tmp_path, auth_mode='proxy', web_over=web_over(tmp_path, database=server is not None),
               db_connect=(server.connect, (Down,)) if server is not None else None, **kw)


async def ask_start(h, headers, lab=DHCP, delay=0.0) -> tuple:
    """A start asked as the Projects page does, *delay* seconds from now: ``(status, the
    result line)``, or ``(status, the error)`` when the portal refused it."""
    if delay:
        await asyncio.sleep(delay)
    resp = await h.client.post('/api/projects', json={'lab': lab}, headers={**headers, **P.CSRF})
    text = await resp.text()
    if resp.status != 200:
        return resp.status, json.loads(text)['error']
    return resp.status, json.loads(text.splitlines()[-1])


async def until(condition, timeout=10.0):
    async with asyncio.timeout(timeout):
        while not condition():
            await asyncio.sleep(0.05)


def start_lines(tmp_path) -> list:
    """The starts of the connection log: ``(login, lab, exam, status, result)``."""
    lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
    return [(l['login'], l['lab'], l.get('exam'), l['status'], l.get('result')) for l in lines if l['event'] == 'start']


async def api(h, method, path, headers, json_body=None, **kw):
    resp = await h.client.request(method, path, json=json_body, headers={**headers, **P.CSRF}, **kw)
    text = await resp.text()
    try:
        data = json.loads(text) if text else None
    except ValueError:
        data = text
    return resp.status, data


async def close_job_over(h, xid, headers, timeout=10.0) -> dict:
    """The close job of the exam *xid* once it is over, as the detail of the exam tells it.  The
    portal counts a project when the answer of its agent has come back, which is later than the
    moment that agent forgot the project: the counters of a job are read from here, never
    right after the agents were seen without the project."""
    async with asyncio.timeout(timeout):
        while True:
            closing = (await api(h, 'GET', f'/api/exams/{xid}', headers))[1]['closing']
            if closing and not closing['running']:
                return closing
            await asyncio.sleep(0.05)


async def receive(ws, timeout=5.0) -> dict:
    async with asyncio.timeout(timeout):
        msg = await ws.receive()
    assert msg.type == aiohttp.WSMsgType.TEXT, msg
    return json.loads(msg.data)


async def nothing(ws, timeout=0.3) -> bool:
    try:
        async with asyncio.timeout(timeout):
            msg = await ws.receive()
    except TimeoutError:
        return True
    raise AssertionError(f"unexpected frame {msg}")


class Spy:
    """The relay calls of the portal to the agent recorded (the bodies of the starts, the exam
    objects put)."""

    def __init__(self, relay):
        self.relay = relay
        self.starts = []
        self.calls = []
        self._creation = relay.forward_creation
        self._json = relay.json
        relay.forward_creation = self.forward_creation
        relay.json = self.json

    async def forward_creation(self, request, identity, pick, path, *, data=None, **kw):
        self.starts.append((identity.login, json.loads(data)))
        return await self._creation(request, identity, pick, path, data=data, **kw)

    async def json(self, host, identity, method, path, *, json=None, **kw):
        status, body = await self._json(host, identity, method, path, json=json, **kw)
        self.calls.append((identity.login, method, path, json, status))
        return status, body


class TestThroughThePortal:
    def test_pages_and_guards(self, tmp_path):
        async def go():
            bob, prof = P.who('bob'), P.who('prof', groups=P.TEACHERS)
            async with harness(tmp_path, FakeExamsServer()) as h:
                assert (await h.client.get('/exams', allow_redirects=False)).status == 302
                assert (await h.client.get('/exams', headers=bob)).status == 403
                page = await h.client.get('/exams', headers=prof)
                assert page.status == 200 and 'prof True True True 10.0 5.0 60.0' in await page.text()
                assert (await h.client.get('/api/exams')).status == 401
                assert (await h.client.get('/api/exams', headers=bob)).status == 403
                assert (await h.client.get('/api/labs?all=1', headers=bob)).status == 403
                assert (await h.client.post('/api/exams', json={}, headers=prof)).status == 403    # no CSRF header
                status, data = await api(h, 'GET', '/api/exams', prof)
                assert status == 200 and data['exams'] == [] and data['database'] == {'connected': True, 'last_error': None}
                status, data = await api(h, 'GET', '/api/exam', bob)
                assert status == 200 and data['exam'] is None and abs(data['now'] - time.time()) < 5
                assert (await api(h, 'GET', '/api/exam', prof))[1]['exam'] is None
                status, data = await api(h, 'POST', '/api/exams', prof, {'title': 'x', 'audience': ['bob'],
                                                                        'labs': ['nope.py'], 'duration': 10})
                assert status == 400 and 'unknown lab' in data['error']
                assert (await api(h, 'GET', '/api/exams/7', prof))[0] == 404
                assert (await api(h, 'POST', '/api/exam/7/dismiss', bob))[0] == 404
            # without a database the page says so and the exams cannot be created
            async with harness(tmp_path / 'nodb') as h:
                page = await h.client.get('/exams', headers=prof)
                assert 'prof True False True' in await page.text()
                status, data = await api(h, 'POST', '/api/exams', prof, {'title': 'x', 'audience': ['bob'],
                                                                        'labs': [DHCP], 'duration': 10})
                assert status == 409 and 'access_log.database' in data['error']
                assert (await api(h, 'GET', '/api/exams', prof))[1]['database'] is None
        run(go())

    def test_dismissing_an_exam_one_is_no_student_of(self, tmp_path):
        """``POST /api/exam/{id}/dismiss`` by somebody the exam has no record of — a student of
        another group, one of its audience who never came, an instructor — is answered as for an
        exam that does not exist, whatever the state of the exam, and adds nobody to its
        students (it answered 409 for an exam that exists, and the caller was one of its
        students afterwards, in the list of the Exams page and in the database)."""
        async def go():
            alice, bob, carol, prof = (P.who('alice', 'Alice A', group='INFO1'), P.who('bob', group='INFO1'),
                                       P.who('carol', group='INFO2'), P.who('prof', groups=P.TEACHERS))
            server = FakeExamsServer()
            async with harness(tmp_path, server) as h:
                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Partiel', 'audience': {'groups': ['INFO1']}, 'labs': [DHCP], 'duration': 90})
                assert status == 201, exam
                xid = exam['id']
                members = h.portal.exams.get(xid).members
                unknown = await api(h, 'POST', f'/api/exam/{xid + 1}/dismiss', carol)
                assert unknown == (404, {'error': 'no such exam', 'status': 404})

                async def strangers(*students):
                    for who in (carol, bob, prof):
                        assert await api(h, 'POST', f'/api/exam/{xid}/dismiss', who) == unknown
                    assert sorted(members) == sorted(students)
                    assert sorted(login for _, login in server.members) == sorted(students)
                    detail = (await api(h, 'GET', f'/api/exams/{xid}', prof))[1]
                    assert [m['login'] for m in detail['members']] == sorted(students)

                await strangers()                                    # before anybody took it
                assert (await api(h, 'GET', '/api/exam', alice))[1]['exam']['phase'] == 'starting'
                await T.start_project(h, alice, lab=DHCP)
                await until(lambda: members['alice'].started_at is not None)
                await strangers('alice')                             # while it runs
                assert await api(h, 'POST', f'/api/exam/{xid}/dismiss', alice) == \
                    (409, {'error': 'nothing to dismiss', 'status': 409})
                assert (await api(h, 'POST', f'/api/exams/{xid}/end', prof, {'all': True}))[0] == 200
                await strangers('alice')                             # once it is over
                assert await api(h, 'POST', f'/api/exam/{xid}/dismiss', alice) == (200, {'ok': True, 'phase': 'done'})
                assert (await api(h, 'POST', f'/api/exam/{xid}/dismiss', alice))[0] == 409
                await strangers('alice')
                lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
                told = [(l['login'], l['status']) for l in lines if l['event'] == 'exam_dismiss']
                assert told == [('carol', '404')] + [('carol', '404'), ('bob', '404'), ('prof', '404')] * 2 \
                    + [('alice', '409')] + [('carol', '404'), ('bob', '404'), ('prof', '404')] \
                    + [('alice', '200'), ('alice', '409')] + [('carol', '404'), ('bob', '404'), ('prof', '404')]
        run(go())

    def test_lifecycle(self, tmp_path):
        async def go():
            alice, carol, prof = P.who('alice', 'Alice A', group='INFO1'), P.who('carol', group='INFO2'), \
                P.who('prof', groups=P.TEACHERS)
            server = FakeExamsServer()
            async with harness(tmp_path, server) as h:
                clock = Clock(float(int(time.time())))      # whole seconds: the instants of the test are exact
                h.portal.exams.clock = clock
                h.portal.exam_projects.clock = clock
                spy = Spy(h.portal.relay)
                ws = await h.client.ws_connect('/api/presence/ws?page=/projects', headers=alice)
                assert await nothing(ws)
                # before the exam alice works on tp_ssh
                rln_ssh = await T.start_project(h, alice, lab=SSH)
                # prof programs an exam on the DHCP lab for INFO1, 90 minutes, now
                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Partiel', 'audience': {'groups': ['INFO1']}, 'labs': [DHCP], 'duration': 90,
                    'pre_start': 2, 'eval_interval': 30})
                assert status == 201, exam
                assert exam['status'] == 'running' and exam['start_after'] is None and exam['members'] == 1
                assert exam['labs'] == [{'lab': DHCP, 'flavor': None}] and exam['created_by'] == 'prof'
                xid = exam['id']
                assert await receive(ws) == {'t': 'exam', 'id': xid, 'phase': 'starting'}
                # alice is bound: the exam alone, her tp_ssh hidden and refused, the Open page gone
                status, data = await api(h, 'GET', '/api/exam', alice)
                assert data['exam']['phase'] == 'starting' and data['exam']['title'] == 'Partiel'
                assert data['exam']['labs'][0]['lab_name'] == 'sre@dhcp.py' and data['exam']['address_allowed']
                assert data['exam']['started_at'] is None and data['exam']['end_at'] is None
                assert (await api(h, 'GET', '/api/projects', alice))[1] == []
                assert [l['name'] for l in (await api(h, 'GET', '/api/labs', alice))[1]] == [DHCP]
                status, data = await api(h, 'GET', f'/api/projects/a01/{rln_ssh}', alice)
                assert status == 403 and data['error'] == X.REASON_OTHER_LAB
                assert (await h.client.get(f'/projects/a01/{rln_ssh}', headers=alice, allow_redirects=False)).status == 302
                assert (await h.client.get('/open', headers=alice, allow_redirects=False)).status == 302
                status, data = await api(h, 'POST', '/api/projects', alice, {'lab': SSH})
                assert status == 403 and data['error'] == X.REASON_OTHER_LAB
                # carol (INFO2) is not concerned
                assert (await api(h, 'GET', '/api/exam', carol))[1]['exam'] is None
                assert (await api(h, 'GET', '/api/projects/a01/' + rln_ssh, carol))[0] == 403    # not hers anyway
                # her browser starts the exam lab: the relayed body carries the exam object
                rln = await T.start_project(h, alice, lab=DHCP)
                body = spy.starts[-1][1]
                assert body['exam']['id'] == str(xid) and body['exam']['started_at'] is None
                assert body['exam']['eval_interval'] == 30 and body['idle_timeout'] == 3600
                assert body['exam']['record_sessions'] is True
                await asyncio.sleep(0.2)                           # the creation recorded after the stream
                assert await receive(ws) == {'t': 'exam', 'id': xid, 'phase': 'active'}
                status, data = await api(h, 'GET', '/api/exam', alice)
                assert data['exam']['phase'] == 'active' and data['exam']['end_at'] == data['exam']['started_at'] + 5400
                m = h.portal.exams.get(xid).members['alice']
                assert m.projects == {DHCP: {'host': 'a01', 'rln': rln, 'synced': m.projects[DHCP]['synced']}}
                put = [c for c in spy.calls if c[1] == 'PUT' and c[2].endswith('/exam')]
                assert put and put[-1][0] == 'prof' and put[-1][3]['started_at'] is not None
                # her projects: the exam one alone, marked; it opens; it cannot be closed; no second one
                rows = (await api(h, 'GET', '/api/projects', alice))[1]
                assert [r['running_lab_name'] for r in rows] == [rln] and rows[0]['exam'] == {'id': xid, 'title': 'Partiel'}
                assert (await api(h, 'GET', f'/api/projects/a01/{rln}', alice))[0] == 200
                assert (await h.client.get(f'/projects/a01/{rln}', headers=alice, allow_redirects=False)).status == 200
                status, data = await api(h, 'DELETE', f'/api/projects/a01/{rln}', alice)
                assert status == 403 and 'cannot be closed' in data['error']
                status, data = await api(h, 'POST', '/api/projects', alice, {'lab': DHCP})
                assert status == 409
                # prof sees her in the detail, with her project
                status, detail = await api(h, 'GET', f'/api/exams/{xid}', prof)
                member = next(mm for mm in detail['members'] if mm['login'] == 'alice')
                assert member['phase'] == 'active' and member['connected'] and member['fullname'] == 'Alice A'
                assert member['group'] == 'INFO1' and member['groups'] == ['department:INFO1']   # Select group…
                assert member['projects'][0]['rln'] == rln and member['end_at'] == member['started_at'] + 5400
                # the time allotted to her and the time she spent (the portal's clock at the answer)
                assert member['allotted'] == 5400 and member['elapsed'] == detail['now'] - member['started_at']
                assert 0 <= member['elapsed'] < 5400
                # +5 minutes for her: her end moves, the agent is told
                status, data = await api(h, 'POST', f'/api/exams/{xid}/adjust', prof, {'logins': ['alice'],
                                                                                        'extra_minutes': 5})
                assert status == 200, data
                assert (await api(h, 'GET', '/api/exam', alice))[1]['exam']['end_at'] == member['end_at'] + 300
                longer = next(mm for mm in (await api(h, 'GET', f'/api/exams/{xid}', prof))[1]['members']
                              if mm['login'] == 'alice')
                assert longer['allotted'] == 5700 and longer['extra_minutes'] == 5
                assert spy.calls[-1][1:3] == ('PUT', f"/projects/{urllib.parse.quote(rln, safe='')}/exam")
                assert await receive(ws) == {'t': 'exam', 'id': xid, 'phase': 'active'}     # her end moved: told
                assert (await api(h, 'POST', f'/api/exams/{xid}/adjust', prof, {'logins': ['carol'],
                                                                                 'extra_minutes': 5}))[0] == 400
                # the end for everybody: the banner, the project refused, then dismissed
                status, data = await api(h, 'POST', f'/api/exams/{xid}/end', prof, {'all': True})
                assert status == 200 and data['status'] == 'past'
                assert await receive(ws) == {'t': 'exam', 'id': xid, 'phase': 'ended'}
                status, data = await api(h, 'GET', '/api/exam', alice)
                assert data['exam']['phase'] == 'ended' and data['exam']['dismissable']
                assert (await api(h, 'GET', '/api/projects', alice))[1] == []
                status, data = await api(h, 'GET', f'/api/projects/a01/{rln}', alice)
                assert status == 403 and data['error'] == X.REASON_OVER
                status, data = await api(h, 'POST', f'/api/exam/{xid}/dismiss', alice)
                assert status == 200 and data == {'ok': True, 'phase': 'done'}
                assert await receive(ws) == {'t': 'exam', 'id': xid, 'phase': None}
                assert (await api(h, 'POST', f'/api/exam/{xid}/dismiss', alice))[0] == 409
                assert (await api(h, 'GET', '/api/exam', alice))[1]['exam'] is None
                rows = (await api(h, 'GET', '/api/projects', alice))[1]
                assert [r['running_lab_name'] for r in rows] == [rln_ssh]       # the usual pages, the exam project hidden
                assert (await api(h, 'GET', f'/api/projects/a01/{rln}', alice))[0] == 403
                assert (await api(h, 'GET', f'/api/projects/a01/{rln_ssh}', alice))[0] == 200
                # prof closes her exam project, then deletes the exam
                status, data = await api(h, 'POST', f'/api/exams/{xid}/close-projects', prof, {'all': True})
                assert status == 202 and data['closed'] == 0                 # the stops run in the background
                assert data['closing']['total'] == 1 and data['closing']['running'] is True
                detail = None
                for _ in range(50):
                    await asyncio.sleep(0.1)
                    detail = (await api(h, 'GET', f'/api/exams/{xid}', prof))[1]
                    if detail['closing'] and not detail['closing']['running']:
                        break
                assert detail['closing']['closed'] == 1 and detail['closing']['failed'] == 0
                rows = (await api(h, 'GET', '/api/projects', prof))[1]
                assert rln not in [r['running_lab_name'] for r in rows]
                status, data = await api(h, 'POST', f'/api/exams/{xid}/close-projects', prof, {'all': True})
                assert status == 200 and data['closing']['total'] == 0       # nothing left to close
                status, data = await api(h, 'DELETE', f'/api/exams/{xid}', prof)
                assert status == 200 and data == {'ok': True, 'closed': 0, 'closing': None}
                assert (await api(h, 'GET', '/api/exams', prof))[1]['exams'] == []
                await ws.close()
                # the log: the start of the exam project carries the exam, the edits their action
                lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
                starts = [l for l in lines if l['event'] == 'start' and l.get('login') == 'alice']
                assert [l.get('exam') for l in starts] == [None, str(xid), str(xid), str(xid)]
                assert [l['status'] for l in starts] == ['200', '403', '200', '409']
                edits = [(l['action'], l['status']) for l in lines if l['event'] == 'exam_edit']
                assert edits == [('create', '201'), ('adjust', '200'), ('adjust', '400'), ('end', '200'),
                                 ('close', '202'), ('close', '200'), ('delete', '200')]
                assert [l['status'] for l in lines if l['event'] == 'exam_dismiss'] == ['200', '409']
                denied = [l for l in lines if l['event'] == 'denied' and l['login'] == 'alice']
                assert len(denied) >= 3
        run(go())

    def test_the_flavor_of_an_exam_project_is_never_the_browsers(self, tmp_path):
        """A student of an exam sends a flavor with the start of an exam project (no page does:
        the start of an exam project never asks the form of the lab).  That start is privileged
        on the agent, where ``sre start`` lets the values a caller gives win over the flavor the
        directory of the lab gives it and over its default: the portal passes none of them, the
        project starts with what the exam says, and the line of the connection log tells it."""
        async def go():
            alice, bob, dave = (P.who(login, group='INFO1') for login in ('alice', 'bob', 'dave'))
            carol, prof = P.who('carol', group='INFO2'), P.who('prof', groups=P.TEACHERS, group='INFO1')
            chosen = {'marker': 'chosen-by-the-student'}
            env = {'MOCK_FLAVOR_FORM': 'x', 'MOCK_FLAVOR_PRESETS': '["hard"]'}
            # ten projects: the starts follow each other (a spare slot, web-tests notes)
            async with harness(tmp_path, FakeExamsServer(), mock_env=env, host_over={'max_projects': 12}) as h:
                spy = Spy(h.portal.relay)

                def last_start() -> dict:
                    """The last `sre start` of the fake sre: every start is awaited to its end."""
                    calls = [json.loads(line) for line in (tmp_path / 'sre.log').read_text().splitlines()]
                    return [call for call in calls if 'start' in call['argv']][-1]

                def flavor_of(rln: str):
                    """What the fake sre was given as the flavor of the project (None: nothing)."""
                    file = h.pub / 'projects' / rln / '.private' / 'flavor.json'
                    return json.loads(file.read_text()) if file.exists() else None

                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Partiel', 'audience': {'groups': ['INFO1']}, 'duration': 90,
                    'labs': [DHCP, {'lab': EXAM1, 'flavor': 'hard'}]})
                assert status == 201, exam
                xid = str(exam['id'])
                for student in (alice, bob, dave):
                    assert (await api(h, 'GET', '/api/exam', student))[1]['exam']['phase'] == 'starting'
                # the lab the exam lists without a preset: nothing of the values reaches the agent
                rln = await T.start_project(h, alice, lab=DHCP, flavor=chosen)
                login, body = spy.starts[-1]
                assert login == 'alice' and body['exam']['id'] == xid
                assert 'flavor_json' not in body and 'flavor' not in body
                A.privileged_call(last_start(), ['start', '--', DHCP], 'alice')
                assert flavor_of(rln) is None
                # the lab the exam lists with a preset: the preset, and nothing else
                rln = await T.start_project(h, alice, lab=EXAM1, flavor=chosen)
                body = spy.starts[-1][1]
                assert body['flavor'] == 'hard' and 'flavor_json' not in body and body['exam']['id'] == xid
                A.privileged_call(last_start(), ['start', '--set-flavor-name', 'hard', '--', EXAM1], 'alice')
                assert flavor_of(rln) == {'@preset': 'hard'}
                # the name of a preset in place of values: a student names none
                rln = await T.start_project(h, bob, lab=DHCP, flavor='hard')
                body = spy.starts[-1][1]
                assert 'flavor_json' not in body and 'flavor' not in body
                A.privileged_call(last_start(), ['start', '--', DHCP], 'bob')
                assert flavor_of(rln) is None
                # values too big for a start are not even measured: the exam project starts
                rln = await T.start_project(h, bob, lab=EXAM1, flavor={'nb': 'x' * (MAX_FLAVOR_JSON + 1)})
                body = spy.starts[-1][1]
                assert body['flavor'] == 'hard' and 'flavor_json' not in body
                assert flavor_of(rln) == {'@preset': 'hard'}
                # the page of a student sends the lab alone (and a null is no flavor)
                await T.start_project(h, dave, lab=DHCP)
                assert 'flavor_json' not in spy.starts[-1][1] and 'flavor' not in spy.starts[-1][1]
                await T.start_project(h, dave, lab=EXAM1, flavor=None)
                assert spy.starts[-1][1]['flavor'] == 'hard' and 'flavor_json' not in spy.starts[-1][1]
                # who the exam does not bind keeps the form of the lab: a student outside the
                # audience, and an instructor, who is never bound, even listed in it
                for headers, login in ((carol, 'carol'), (prof, 'prof')):
                    assert (await api(h, 'GET', '/api/exam', headers))[1]['exam'] is None
                    resp = await h.client.post('/api/projects', json={'lab': DHCP}, headers={**headers, **P.CSRF})
                    assert json.loads((await resp.text()).splitlines()[-1])['status'] == 'flavor_form'
                    # a name in place of values is no flavor for them either, as before: the
                    # start goes on without one and ends on the form
                    resp = await h.client.post('/api/projects', json={'lab': DHCP, 'flavor': 'hard'},
                                               headers={**headers, **P.CSRF})
                    assert resp.status == 200
                    assert json.loads((await resp.text()).splitlines()[-1])['status'] == 'flavor_form'
                    assert 'flavor_json' not in spy.starts[-1][1] and 'flavor' not in spy.starts[-1][1]
                    rln = await T.start_project(h, headers, lab=DHCP, flavor=chosen)
                    body = spy.starts[-1][1]
                    assert body['flavor_json'] == chosen and 'exam' not in body and 'flavor' not in body
                    call = last_start()
                    assert call['user_mode'] is True and call['username'] == login
                    assert call['argv'][-4:] == ['start', '--flavor-json', json.dumps(chosen), '--', DHCP][-4:]
                    assert flavor_of(rln) == chosen
                    # and the size of the values is still checked for them
                    resp = await h.client.post('/api/projects', headers={**headers, **P.CSRF}, json={
                        'lab': DHCP, 'flavor': {'nb': 'x' * (MAX_FLAVOR_JSON + 1)}})
                    assert resp.status == 400 and 'too big' in (await resp.json())['error']
                # the connection log: a flavor that was not taken is told, and only that
                lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
                starts = [(l['login'], l['lab'], l.get('exam'), l.get('flavor_ignored'), l.get('result'), l['status'])
                          for l in lines if l['event'] == 'start']
                assert starts == [
                    ('alice', DHCP, xid, '1', 'created', '200'), ('alice', EXAM1, xid, '1', 'created', '200'),
                    ('bob', DHCP, xid, '1', 'created', '200'), ('bob', EXAM1, xid, '1', 'created', '200'),
                    ('dave', DHCP, xid, None, 'created', '200'), ('dave', EXAM1, xid, None, 'created', '200'),
                    ('carol', DHCP, None, None, 'flavor_form', '200'), ('carol', DHCP, None, None, 'flavor_form', '200'),
                    ('carol', DHCP, None, None, 'created', '200'), ('carol', DHCP, None, None, None, '400'),
                    ('prof', DHCP, None, None, 'flavor_form', '200'), ('prof', DHCP, None, None, 'flavor_form', '200'),
                    ('prof', DHCP, None, None, 'created', '200'), ('prof', DHCP, None, None, None, '400')]
        run(go())

    def test_one_start_of_an_exam_lab_at_a_time(self, tmp_path):
        """A host lists a project once its start is over.  Until then nothing told a second
        request for the same lab (the Projects page loaded again, another browser of the
        student) that the lab was being started, but the start slot of the user: 30 s by
        default (none in this harness), less than a start takes when a class starts at once.
        The second start made a second project of the lab, which the exam did not know."""
        async def go():
            alice, bob, prof = P.who('alice', group='INFO1'), P.who('bob', group='INFO1'), P.who('prof', groups=P.TEACHERS)
            env = {'MOCK_START_DELAY': '0.15'}            # a start takes a second: seven waits
            # five projects: a spare slot for the starts that follow each other (web-tests notes)
            async with harness(tmp_path, FakeExamsServer(), mock_env=env, host_over={'max_projects': 8}) as h:
                spy = Spy(h.portal.relay)
                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Partiel', 'audience': {'groups': ['INFO1']}, 'labs': [DHCP, EXAM1], 'duration': 90})
                assert status == 201, exam
                xid = str(exam['id'])
                # two requests at once and a third while the project is deployed: one start.
                # Meanwhile the other lab of the exam and the same lab of another student start
                first, second, third, other_lab, other_student = await asyncio.gather(
                    ask_start(h, alice), ask_start(h, alice), ask_start(h, alice, delay=0.4),
                    ask_start(h, alice, EXAM1, delay=0.2), ask_start(h, bob, delay=0.2))
                assert sorted([first[0], second[0]]) == [200, 409] and third[0] == 409
                refused = [r[1] for r in (first, second, third) if r[0] == 409]
                assert refused == ['a project of this lab is being started'] * 2
                (created,) = [r[1] for r in (first, second) if r[0] == 200]
                assert created['status'] == 'created' and other_lab[1]['status'] == 'created'
                assert other_student[1]['status'] == 'created'
                # the refused requests never reached a host
                assert sorted((login, body['lab']) for login, body in spy.starts) \
                    == [('alice', EXAM1), ('alice', DHCP), ('bob', DHCP)]
                assert P.creations(tmp_path) == 3 and h.portal.routes._exam_starts == set()
                # once started the project is listed: refused because it runs
                assert await ask_start(h, alice) == (409, 'a project of this lab is already running')
                assert await ask_start(h, alice, EXAM1) == (409, 'a project of this lab is already running')
                rows = (await api(h, 'GET', '/api/projects', alice))[1]
                assert sorted(r['lab_name'] for r in rows) == sorted(lab.replace('/', '@') for lab in (DHCP, EXAM1))
                m = h.portal.exams.get(xid).members['alice']
                assert m.projects[DHCP]['rln'] == created['running_lab_name'] and m.extras == []
                assert m.projects[EXAM1]['rln'] == other_lab[1]['running_lab_name'] and m.started_at is not None
                # a start that ends without a project gives the lab back: bob's second lab is
                # refused by his start slot (30 s as on a site), then started
                h.portal.cfg.limits.start_interval = 30
                status, error = await ask_start(h, bob, EXAM1)
                assert status == 429 and 'wait' in error and h.portal.routes._exam_starts == set()
                h.portal.cfg.limits.start_interval = 0
                assert (await ask_start(h, bob, EXAM1))[1]['status'] == 'created'
                assert P.creations(tmp_path) == 4
                # ... and so does one that fails on its way: the relay breaks once
                assert (await api(h, 'POST', f'/api/exams/{xid}/close-projects', prof, {'logins': ['bob']}))[0] == 202
                await until(lambda: not [p for p in h.agent.registry.projects.values() if p.owner == 'bob'])
                relayed = h.portal.relay.forward_creation

                async def broken(*args, **kw):
                    h.portal.relay.forward_creation = relayed
                    raise RuntimeError("the relay broke")
                h.portal.relay.forward_creation = broken
                assert (await ask_start(h, bob))[0] == 500 and h.portal.routes._exam_starts == set()
                assert (await ask_start(h, bob))[1]['status'] == 'created'
                # the log tells each of them
                assert sorted(start_lines(tmp_path)[:5]) == sorted([
                    ('alice', DHCP, xid, '200', 'created'), ('alice', DHCP, xid, '409', None),
                    ('alice', DHCP, xid, '409', None), ('alice', EXAM1, xid, '200', 'created'),
                    ('bob', DHCP, xid, '200', 'created')])
                assert start_lines(tmp_path)[5:] == [
                    ('alice', DHCP, xid, '409', None), ('alice', EXAM1, xid, '409', None),
                    ('bob', EXAM1, xid, '429', None), ('bob', EXAM1, xid, '200', 'created'),
                    ('bob', DHCP, xid, '500', None), ('bob', DHCP, xid, '200', 'created')]
        run(go())

    def test_the_lab_is_taken_before_the_projects_are_listed(self, tmp_path):
        """The second request must not go by a listing of the pool made while the first start
        ran (the project was not listed yet) and looked at once that start has ended; and the
        project of a start that ended is the student's exam project before any listing shows it."""
        async def go():
            alice, prof = P.who('alice', group='INFO1'), P.who('prof', groups=P.TEACHERS)
            env = {'MOCK_START_DELAY': '0.15'}            # a start takes a second
            server = FakeExamsServer()
            async with harness(tmp_path, server, mock_env=env, host_over={'max_projects': 6}) as h:
                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Partiel', 'audience': {'groups': ['INFO1']}, 'labs': [DHCP], 'duration': 90})
                assert status == 201, exam
                # the host answers nothing about the exam object of a project, in this test
                relayed = h.portal.relay.json

                async def no_exam_object(host, identity, method, path, **kw):
                    if path.endswith('/exam'):
                        raise P.PoolError(502, "the host does not answer")
                    return await relayed(host, identity, method, path, **kw)
                h.portal.relay.json = no_exam_object
                listing = h.portal.pool.projects_of
                ended = asyncio.Event()
                hold = {'next': False, 'held': 0}
                given = []                  # the logins whose listing has come back

                async def old_listing(identity, **kw):
                    """The listing asked next for alice is given once the first start has ended."""
                    rows = await listing(identity, **kw)
                    if hold['next'] and identity.login == 'alice':
                        hold['next'] = False
                        hold['held'] += 1
                        await ended.wait()
                    given.append(identity.login)
                    return rows
                h.portal.pool.projects_of = old_listing
                first = asyncio.ensure_future(ask_start(h, alice))
                # the first start has the lab, and the listing it asks right after taking it has
                # come back: armed before that, the hold would keep that listing, not the next
                await until(lambda: h.portal.routes._exam_starts and 'alice' in given)
                hold['next'] = True
                second = asyncio.ensure_future(ask_start(h, alice))
                status, created = await first
                ended.set()
                assert status == 200 and created['status'] == 'created'
                # refused while the first start had the lab, without a listing
                assert await second == (409, 'a project of this lab is being started')
                assert hold == {'next': True, 'held': 0} and P.creations(tmp_path) == 1
                h.portal.pool.projects_of = listing
                # no listing since the start: the start itself made the project theirs, and
                # their clock started with it
                m = h.portal.exams.get(str(exam['id'])).members['alice']
                await until(lambda: m.started_at is not None)
                rln = created['running_lab_name']
                assert m.projects == {DHCP: {'host': 'a01', 'rln': rln, 'synced': m.projects[DHCP]['synced']}}
                status, project = await api(h, 'GET', f'/api/projects/a01/{rln}', alice)
                assert status == 200 and project['running_lab_name'] == rln
                # ... and it is in the database, with their clock, before its host took the exam
                # object: a portal started again knows it

                def kept() -> dict:
                    stored = server.members.get((exam['id'], 'alice'))
                    return json.loads(stored[6]).get('projects', {}).get(DHCP, {}) if stored else {}
                await until(lambda: (kept().get('host'), kept().get('rln')) == ('a01', rln))
                assert kept()['synced'] is None and server.members[(exam['id'], 'alice')][1] is not None
        run(go())

    def test_an_exam_project_is_recorded_on_the_host_that_started_it(self, tmp_path):
        """The first host asked has no room left when the start reaches it, and the start goes
        on to the next one: the exam project is the one of that host."""
        async def go():
            alice, prof = P.who('alice', group='INFO1'), P.who('prof', groups=P.TEACHERS)
            async with harness(tmp_path, FakeExamsServer(), mock_env={'MOCK_HOST_FULL': '0'}, second={}) as h:
                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Partiel', 'audience': {'groups': ['INFO1']}, 'labs': [DHCP], 'duration': 90})
                assert status == 201, exam
                status, created = await ask_start(h, alice)
                assert status == 200 and created['status'] == 'created'
                rln = created['running_lab_name']
                assert rln in h.second_agent.registry.projects and not h.agent.registry.projects
                # no listing since the start: recorded on the second host, whose agent is told
                # of the clock of the student
                m = h.portal.exams.get(str(exam['id'])).members['alice']
                await until(lambda: m.started_at is not None)
                assert (m.projects[DHCP]['host'], m.projects[DHCP]['rln'], m.extras) == ('a02', rln, [])
                await until(lambda: (h.second_agent.registry.projects[rln].exam or {}).get('end_at') is not None)
                assert (await api(h, 'GET', f'/api/projects/a02/{rln}', alice))[0] == 200
        run(go())

    def test_a_page_that_left_during_the_start_cannot_start_the_lab_again(self, tmp_path):
        """The page is closed or loaded again while its exam project is deployed: the start goes
        on on its host, and the lab stays taken until it has ended."""
        async def go():
            alice, prof = P.who('alice', group='INFO1'), P.who('prof', groups=P.TEACHERS)
            env = {'MOCK_START_DELAY': '0.3'}             # a start of two seconds
            async with harness(tmp_path, FakeExamsServer(), as_run=True, mock_env=env,
                               host_over={'max_projects': 6}) as h:
                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Partiel', 'audience': {'groups': ['INFO1']}, 'labs': [DHCP], 'duration': 90})
                assert status == 201, exam
                resp = await h.client.post('/api/projects', json={'lab': DHCP}, headers={**alice, **P.CSRF})
                assert resp.status == 200 and json.loads(await resp.content.readline())['phase'] == 'pull'
                resp.close()                              # the page left
                for _ in range(3):
                    assert await ask_start(h, alice) == (409, 'a project of this lab is being started')
                    await asyncio.sleep(0.3)
                await until(lambda: not h.portal.routes._exam_starts)
                assert await ask_start(h, alice) == (409, 'a project of this lab is already running')
                assert P.creations(tmp_path) == 1
                # the project nobody waited for is the exam project all the same, its clock started
                (project,) = h.agent.registry.projects.values()
                m = h.portal.exams.get(exam['id']).members['alice']
                await until(lambda: m.started_at is not None)
                assert m.projects == {DHCP: {'host': 'a01', 'rln': project.rln, 'synced': m.projects[DHCP]['synced']}}
                await until(lambda: project.exam['end_at'] is not None)
        run(go())

    def test_a_project_older_than_the_exam_is_not_the_exam_project(self, tmp_path):
        """A student has a project of the lab of the exam before it (a lab that is not
        exam-only), started with the form of the lab and worked in: it was taken as their exam
        project, its flavor and its work with it.  The exam starts its own; the older one is
        hidden and refused during the exam like the projects of the other labs, and back
        afterwards."""
        async def go():
            alice, prof = P.who('alice', group='INFO1'), P.who('prof', groups=P.TEACHERS)
            chosen = {'marker': 'chosen-before-the-exam'}
            env = {'MOCK_FLAVOR_FORM': 'x'}
            async with harness(tmp_path, FakeExamsServer(), mock_env=env, host_over={'max_projects': 6}) as h:
                spy = Spy(h.portal.relay)

                def flavor_of(rln: str):
                    file = h.pub / 'projects' / rln / '.private' / 'flavor.json'
                    return json.loads(file.read_text()) if file.exists() else None

                def exam_of(rln: str):
                    return h.agent.registry.projects[rln].exam

                older = await T.start_project(h, alice, lab=DHCP, flavor=chosen)
                assert flavor_of(older) == chosen
                await asyncio.sleep(1.1)                  # the exam project gets a later name
                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Partiel', 'audience': {'groups': ['INFO1']}, 'labs': [DHCP], 'duration': 90})
                assert status == 201, exam
                xid = exam['id']
                # hidden and refused, like a project of another lab; the exam has no project yet
                assert (await api(h, 'GET', '/api/projects', alice))[1] == []
                assert (await api(h, 'GET', '/api/exam', alice))[1]['exam']['phase'] == 'starting'
                status, data = await api(h, 'GET', f'/api/projects/a01/{older}', alice)
                assert status == 403 and data['error'] == X.REASON_OTHER_PROJECT
                assert (await h.client.get(f'/projects/a01/{older}', headers=alice, allow_redirects=False)).status == 302
                m = h.portal.exams.get(xid).members['alice']
                assert m.recorded() == [] and m.started_at is None
                detail = (await api(h, 'GET', f'/api/exams/{xid}', prof))[1]
                assert next(mm for mm in detail['members'] if mm['login'] == 'alice')['projects'] == []
                # the page starts the exam project: not refused by the older one, without its flavor
                mine = await T.start_project(h, alice, lab=DHCP)
                assert mine != older and flavor_of(mine) is None and spy.starts[-1][1]['exam']['id'] == str(xid)
                await until(lambda: m.started_at is not None)
                assert m.projects == {DHCP: {'host': 'a01', 'rln': mine, 'synced': m.projects[DHCP]['synced']}}
                assert m.extras == []
                rows = (await api(h, 'GET', '/api/projects', alice))[1]
                assert [r['running_lab_name'] for r in rows] == [mine] and rows[0]['exam'] == {'id': xid, 'title': 'Partiel'}
                assert (await api(h, 'GET', f'/api/projects/a01/{mine}', alice))[0] == 200
                status, data = await api(h, 'GET', f'/api/projects/a01/{older}', alice)
                assert status == 403 and data['error'] == X.REASON_OTHER_PROJECT
                status, data = await api(h, 'PUT', f'/api/projects/a01/{older}/answers', alice, {'answers': {}})
                assert status == 403 and data['error'] == X.REASON_OTHER_PROJECT
                assert (await api(h, 'DELETE', f'/api/projects/a01/{older}', alice))[0] == 403
                detail = (await api(h, 'GET', f'/api/exams/{xid}', prof))[1]
                member = next(mm for mm in detail['members'] if mm['login'] == 'alice')
                assert [p['rln'] for p in member['projects']] == [mine]
                # the agent was told one exam project: the older one stays a plain project
                await until(lambda: exam_of(mine)['end_at'] is not None)
                assert exam_of(older) is None
                assert not [c for c in spy.calls if older in urllib.parse.unquote(c[2]) and c[2].endswith('/exam')]
                # after the exam it is back, as it was, and the exam project is the hidden one
                assert (await api(h, 'POST', f'/api/exams/{xid}/end', prof, {'all': True}))[0] == 200
                assert (await api(h, 'GET', '/api/projects', alice))[1] == []
                status, data = await api(h, 'GET', f'/api/projects/a01/{older}', alice)
                assert status == 403 and data['error'] == X.REASON_OTHER_PROJECT
                assert (await api(h, 'POST', f'/api/exam/{xid}/dismiss', alice))[0] == 200
                rows = (await api(h, 'GET', '/api/projects', alice))[1]
                assert [r['running_lab_name'] for r in rows] == [older] and rows[0].get('exam') is None
                assert (await api(h, 'GET', f'/api/projects/a01/{older}', alice))[0] == 200
                status, data = await api(h, 'GET', f'/api/projects/a01/{mine}', alice)
                assert status == 403 and data['error'] == X.REASON_OVER
                # Close projects closes the exam project alone
                status, data = await api(h, 'POST', f'/api/exams/{xid}/close-projects', prof, {'all': True})
                assert status == 202 and data['closing']['total'] == 1
                await until(lambda: mine not in h.agent.registry.projects)
                assert older in h.agent.registry.projects and flavor_of(older) == chosen
                assert start_lines(tmp_path) == [('alice', DHCP, None, '200', 'created'),
                                                 ('alice', DHCP, str(xid), '200', 'created')]
        run(go())

    def test_two_exam_projects_of_one_lab_are_both_ended_hidden_and_closed(self, tmp_path):
        """A second exam project of a lab that no refusal stopped (here: a start the portal
        sent to the other host too, whose result it never read; the project is made at that
        agent directly).  The exam recorded one project per lab, the last it saw: the other
        one was told no clock and no end by its agent, stayed usable after the exam and was
        not closed with the others."""
        async def go():
            alice, prof = P.who('alice', group='INFO1'), P.who('prof', groups=P.TEACHERS)
            async with harness(tmp_path, FakeExamsServer(), host_over={'max_projects': 6}, second={}) as h:
                spy = Spy(h.portal.relay)
                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Partiel', 'audience': {'groups': ['INFO1']}, 'labs': [DHCP], 'duration': 90,
                    'eval_interval': 30})
                assert status == 201, exam
                xid = exam['id']
                first = await T.start_project(h, alice, lab=DHCP)
                assert first in h.agent.registry.projects
                await asyncio.sleep(1.1)                  # two names
                assert await h.portal.exams.note_asked(h.portal.exams.get(xid), 'alice', DHCP, 'a02')
                async with aiohttp.ClientSession() as session:
                    body = {'lab': DHCP, 'exam': {'id': str(xid), 'title': 'Partiel', 'started_at': None,
                                                  'end_at': None, 'eval_interval': 30}}
                    resp = await session.post(f'http://127.0.0.1:{h.second_server.port}/v1/projects', json=body,
                                              headers=A.headers(A.ALICE))
                    assert resp.status == 200, await resp.text()
                    second = json.loads((await resp.text()).splitlines()[-1])['running_lab_name']
                assert second != first and second in h.second_agent.registry.projects

                def exams():
                    return (h.agent.registry.projects[first].exam, h.second_agent.registry.projects[second].exam)
                assert exams()[1]['end_at'] is None
                # her listing shows both; both are recorded, the oldest as the project of the lab
                rows = (await api(h, 'GET', '/api/projects', alice))[1]
                assert sorted((r['host'], r['running_lab_name']) for r in rows) == [('a01', first), ('a02', second)]
                assert all(r['exam'] == {'id': xid, 'title': 'Partiel'} for r in rows)
                m = h.portal.exams.get(xid).members['alice']
                assert (m.projects[DHCP]['host'], m.projects[DHCP]['rln']) == ('a01', first)
                assert [(p['host'], p['rln'], p['lab']) for p in m.extras] == [('a02', second, DHCP)]
                # both agents hold the same clock and the same end
                await until(lambda: exams()[1]['end_at'] is not None)
                assert exams()[0] == exams()[1] and exams()[0]['started_at'] is not None
                end = exams()[0]['end_at']
                for host, rln in (('a01', first), ('a02', second)):
                    assert (await api(h, 'GET', f'/api/projects/{host}/{rln}', alice))[0] == 200
                detail = (await api(h, 'GET', f'/api/exams/{xid}', prof))[1]
                member = next(mm for mm in detail['members'] if mm['login'] == 'alice')
                assert sorted((p['host'], p['rln']) for p in member['projects']) == [('a01', first), ('a02', second)]
                # no third one; five minutes more reach both
                assert await ask_start(h, alice) == (409, 'a project of this lab is already running')
                status, data = await api(h, 'POST', f'/api/exams/{xid}/adjust', prof, {'logins': ['alice'],
                                                                                        'extra_minutes': 5})
                assert status == 200, data
                await until(lambda: exams()[0]['end_at'] != end and exams()[1]['end_at'] != end)
                assert exams()[0] == exams()[1]
                # the end: both refused, both hidden after the banner
                assert (await api(h, 'POST', f'/api/exams/{xid}/end', prof, {'all': True}))[0] == 200
                assert (await api(h, 'POST', f'/api/exam/{xid}/dismiss', alice))[0] == 200
                assert (await api(h, 'GET', '/api/projects', alice))[1] == []
                for host, rln in (('a01', first), ('a02', second)):
                    status, data = await api(h, 'GET', f'/api/projects/{host}/{rln}', alice)
                    assert status == 403 and data['error'] == X.REASON_OVER, host
                    status, data = await api(h, 'PUT', f'/api/projects/{host}/{rln}/answers', alice, {'answers': {}})
                    assert status == 403 and data['error'] == X.REASON_OVER, host
                await until(lambda: all(e.get('ended_at') for e in exams()))        # each agent ended its own
                # one job closes both
                status, data = await api(h, 'POST', f'/api/exams/{xid}/close-projects', prof, {'all': True})
                assert status == 202 and data['closing']['total'] == 2
                await until(lambda: not h.agent.registry.projects and not h.second_agent.registry.projects)
                closing = await close_job_over(h, xid, prof)
                assert (closing['closed'], closing['failed']) == (2, 0)
                assert m.recorded() == []
                assert P.creations(tmp_path) == 1 and P.creations(h.second_dir) == 1
        run(go())

    def test_lead_window_and_countdown(self, tmp_path):
        async def go():
            alice, prof = P.who('alice', group='INFO1'), P.who('prof', groups=P.TEACHERS)
            async with harness(tmp_path, FakeExamsServer()) as h:
                clock = Clock(float(int(time.time())))      # whole seconds: the instants of the test are exact
                exams = h.portal.exams
                exams.clock = clock
                h.portal.exam_projects.clock = clock
                start = clock.now + 900
                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Later', 'audience': {'logins': ['alice']}, 'labs': [DHCP], 'duration': 60,
                    'start_after': start, 'end_before': start + 7200})
                assert status == 201, exam
                xid = exam['id']
                assert exam['status'] == 'scheduled' and exam['prestart_at'] == start - 300 and exam['hide_at'] == start - 600
                ws = await h.client.ws_connect('/api/presence/ws?page=/projects', headers=alice)
                assert await nothing(ws) and (await api(h, 'GET', '/api/exam', alice))[1]['exam'] is None
                rln_ssh = await T.start_project(h, alice, lab=SSH)         # free before the lead window
                clock.now = start - 600                                     # the lead window: hidden, countdown
                await exams.tick()
                assert await receive(ws) == {'t': 'exam', 'id': xid, 'phase': 'waiting'}
                status, data = await api(h, 'GET', '/api/exam', alice)
                assert data['exam']['phase'] == 'waiting' and data['exam']['start_at'] == start
                assert data['exam']['prestart_at'] == start - 300 and abs(data['now'] - clock.now) < 1
                assert (await api(h, 'GET', '/api/projects', alice))[1] == []
                status, data = await api(h, 'POST', '/api/projects', alice, {'lab': DHCP})
                assert status == 403 and data['error'].startswith('the exam projects start at')
                clock.now = start - 300                                     # the pre-start: the browser starts it
                rln = await T.start_project(h, alice, lab=DHCP)
                await asyncio.sleep(0.2)
                rows = (await api(h, 'GET', '/api/projects', alice))[1]
                assert [r['running_lab_name'] for r in rows] == [rln] and rows[0]['exam']['id'] == xid
                status, data = await api(h, 'GET', f'/api/projects/a01/{rln}', alice)
                assert status == 403 and data['error'] == X.REASON_NOT_STARTED
                assert (await api(h, 'GET', '/api/exam', alice))[1]['exam']['started_at'] is None
                assert await nothing(ws)
                clock.now = start                                           # the start: her clock starts
                await exams.tick()
                assert await receive(ws) == {'t': 'exam', 'id': xid, 'phase': 'active'}
                status, data = await api(h, 'GET', '/api/exam', alice)
                assert data['exam']['started_at'] == start and data['exam']['end_at'] == start + 3600
                assert (await api(h, 'GET', f'/api/projects/a01/{rln}', alice))[0] == 200
                assert (await api(h, 'GET', f'/api/projects/a01/{rln_ssh}', alice))[0] == 403
                # the instructor extends everybody by 30 minutes: the duration and the end time move
                status, data = await api(h, 'POST', f'/api/exams/{xid}/adjust', prof, {'all': True, 'extra_minutes': 30})
                assert status == 200 and data['duration'] == 90 and data['end_before'] == start + 9000
                assert (await api(h, 'GET', '/api/exam', alice))[1]['exam']['end_at'] == start + 5400
                assert await receive(ws) == {'t': 'exam', 'id': xid, 'phase': 'active'}     # the end moved: told
                # Start now = the start time edited to now, End now by a PUT of end_before
                status, data = await api(h, 'PUT', f'/api/exams/{xid}', prof, {'title': 'Renamed'})
                assert status == 200 and data['title'] == 'Renamed' and data['duration'] == 90
                assert await receive(ws) == {'t': 'exam', 'id': xid, 'phase': 'active'}     # the title changed: told
                clock.now = start + 5400
                await exams.tick()
                assert await receive(ws) == {'t': 'exam', 'id': xid, 'phase': 'ended'}
                await ws.close()
        run(go())

    def test_networks(self, tmp_path):
        async def go():
            alice, prof = P.who('alice', group='INFO1'), P.who('prof', groups=P.TEACHERS)
            inside = {**alice, 'X-Forwarded-For': '10.0.0.5'}
            async with harness(tmp_path, FakeExamsServer()) as h:
                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Room', 'audience': {'groups': ['INFO1']}, 'labs': [DHCP], 'duration': 60,
                    'networks': ['10.0.0.0/8']})
                assert status == 201 and exam['networks'] == ['10.0.0.0/8']
                xid = exam['id']
                # from the room: everything as usual
                status, data = await api(h, 'GET', '/api/exam', inside)
                assert data['exam']['address_allowed'] and data['exam']['address'] == '10.0.0.5'
                assert [l['name'] for l in (await api(h, 'GET', '/api/labs', inside))[1]] == [DHCP]
                # from elsewhere: a message, no project at all
                status, data = await api(h, 'GET', '/api/exam', alice)
                assert not data['exam']['address_allowed'] and data['exam']['address'] == '127.0.0.1'
                assert (await api(h, 'GET', '/api/projects', alice))[1] == []
                assert (await api(h, 'GET', '/api/labs', alice))[1] == []
                status, data = await api(h, 'POST', '/api/projects', alice, {'lab': DHCP})
                assert status == 403 and data['error'] == X.REASON_ADDRESS.format(address='127.0.0.1')
                rln = await T.start_project(h, inside, lab=DHCP)
                await asyncio.sleep(0.2)
                status, data = await api(h, 'GET', f'/api/projects/a01/{rln}', alice)
                assert status == 403 and 'not allowed' in data['error']
                assert (await api(h, 'GET', f'/api/projects/a01/{rln}', inside))[0] == 200
                member = (await api(h, 'GET', f'/api/exams/{xid}', prof))[1]['members'][0]
                assert member['login'] == 'alice' and member['address'] in ('10.0.0.5', '127.0.0.1')
        run(go())

    def test_restart_of_the_portal_keeps_the_exam(self, tmp_path):
        async def go():
            alice, prof = P.who('alice', group='INFO1'), P.who('prof', groups=P.TEACHERS)
            server = FakeExamsServer()
            async with harness(tmp_path, server) as h:
                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Kept', 'audience': {'groups': ['INFO1']}, 'labs': [DHCP], 'duration': 60})
                assert status == 201
                rln = await T.start_project(h, alice, lab=DHCP)
                await asyncio.sleep(0.2)
                before = (await api(h, 'GET', '/api/exam', alice))[1]['exam']
                assert before['phase'] == 'active'
            async with harness(tmp_path / 'again', server) as h:
                exams = (await api(h, 'GET', '/api/exams', prof))[1]['exams']
                assert [e['title'] for e in exams] == ['Kept']
                after = (await api(h, 'GET', '/api/exam', alice))[1]['exam']
                assert after['phase'] == 'active' and after['started_at'] == before['started_at']
                assert after['end_at'] == before['end_at']
                rows = (await api(h, 'GET', '/api/projects', alice))[1]
                assert rows == []                       # the project lived on the first harness's agent
                assert 'exams' in h.portal.exams.describe()
        run(go())


# ---------------------------------------------------------------------------------------------
# the open sockets, through the portal: a client that keeps what it opened
# ---------------------------------------------------------------------------------------------

TERM = P.TERMINAL_SUBPROTOCOL


def waiting_tasks() -> int:
    """The tasks of the loop that wait for an event: the relay keeps one per watched socket
    (and per socket of a participant of a shared project), for as long as the socket lasts."""
    return sum(1 for task in asyncio.all_tasks() if getattr(task.get_coro(), '__qualname__', '') == 'Event.wait')


async def close_of(ws, timeout=5.0) -> tuple:
    """The CLOSE frame of a socket, the frames before it skipped: ``(code, text)``, what a
    browser gets as the code and the reason of its close event."""
    async with asyncio.timeout(timeout):
        while True:
            msg = await ws.receive()
            if msg.type == aiohttp.WSMsgType.CLOSE:
                return msg.data, msg.extra
            assert msg.type in (aiohttp.WSMsgType.BINARY, aiohttp.WSMsgType.TEXT), msg


async def shell_says(ws, command: bytes, expected: bytes, timeout=5.0) -> bytes:
    """Type *command* in a terminal and read what its shell prints until *expected* is there
    (to be a text the typed line does not hold: the terminal echoes what is typed)."""
    assert expected not in command
    await ws.send_bytes(command)
    out = b''
    async with asyncio.timeout(timeout):
        while expected not in out:
            msg = await ws.receive()
            assert msg.type in (aiohttp.WSMsgType.BINARY, aiohttp.WSMsgType.TEXT), msg
            if msg.type == aiohttp.WSMsgType.BINARY:
                out += msg.data
    return out


async def refused_socket(h, path: str, headers: dict, **kw) -> int:
    with pytest.raises(aiohttp.WSServerHandshakeError) as refused:
        await h.client.ws_connect(path, headers=headers, **kw)
    return refused.value.status


def socket_lines(tmp_path, login: str) -> list:
    """The sockets of *login* that the connection log saw open and end: ``(event, whether the
    exam closed it)``.  A socket that was refused before it opened has a status and no code,
    and is left out; the code itself is what the client answered the close with (a browser
    echoes the one it got, the test client says 1000)."""
    lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
    return sorted((l['event'], l.get('exam_closed', '')) for l in lines
                  if l['event'] in ('project_close', 'terminal_close', 'display_close') and l['login'] == login
                  and l.get('code'))


async def still_open(ws, timeout=0.4) -> bool:
    """No CLOSE frame comes on a socket within *timeout*; what else it carries is read and
    dropped."""
    try:
        async with asyncio.timeout(timeout):
            while True:
                msg = await ws.receive()
                assert msg.type in (aiohttp.WSMsgType.BINARY, aiohttp.WSMsgType.TEXT), msg
    except TimeoutError:
        return True


class TestOpenSocketsThroughThePortal:
    """The real portal and a real agent on the fake ``sre``; the client keeps its sockets open
    whatever the exam says, as a student who does not use the page would."""

    def test_the_sockets_of_the_other_projects_are_closed_when_the_exam_takes_the_student(self, tmp_path):
        """The finding.  alice has a project of another lab, with its events socket and a
        terminal she works in, and a project of the lab of the exam that is older than it; the
        exam takes her: all of it is closed within a round, with the code and the reason, and
        cannot be opened again; nobody else loses anything, and her shell is still there after
        the exam."""
        async def go():
            alice, bob = P.who('alice', group='INFO1'), P.who('bob', group='INFO2')
            prof = P.who('prof', groups=P.TEACHERS)
            async with harness(tmp_path, FakeExamsServer(), host_over={'max_projects': 8}) as h:
                other = await T.start_project(h, alice, lab=SSH)
                older = await T.start_project(h, alice, lab=DHCP)
                bobs = await T.start_project(h, bob, lab=SSH)
                base, base_older, base_bob = (f'/api/projects/a01/{rln}' for rln in (other, older, bobs))
                idle = waiting_tasks()
                events = await h.client.ws_connect(base + '/events', headers=alice)
                term = await h.client.ws_connect(base + '/terminals/m1', headers=alice, protocols=(TERM,))
                session = (await T.receive_text(term, 'ready'))['session']
                await shell_says(term, b'V=4711; echo $((40+2))x\n', b'42x')
                older_events = await h.client.ws_connect(base_older + '/events', headers=alice)
                helper = await h.client.ws_connect(f'{base}/terminals/m1?join={session}', headers=prof,
                                                   protocols=(TERM,))
                assert (await T.receive_text(helper, 'ready'))['joined'] is True
                bob_events = await h.client.ws_connect(base_bob + '/events', headers=bob)
                bob_term = await h.client.ws_connect(base_bob + '/terminals/m1', headers=bob, protocols=(TERM,))
                await T.receive_text(bob_term, 'ready')
                sockets = h.portal.routes.exam_sockets
                assert len(sockets) == 5                    # hers and bob's; never the instructor's
                await until(lambda: waiting_tasks() == idle + 5)
                await asyncio.sleep(XK.TICK + 0.3)          # a round went by: nothing to refuse
                await shell_says(term, b'echo $((V+1))a\n', b'4712a')
                assert len(sockets) == 5
                # the exam takes alice (no start time: at once)
                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Partiel', 'audience': {'groups': ['INFO1']}, 'labs': [DHCP], 'duration': 90})
                assert status == 201, exam
                xid = exam['id']
                assert await close_of(events) == (XK.WS_EXAM_REFUSED, X.REASON_OTHER_LAB)
                assert await close_of(term) == (XK.WS_EXAM_REFUSED, X.REASON_OTHER_LAB)
                assert await close_of(older_events) == (XK.WS_EXAM_REFUSED, X.REASON_OTHER_PROJECT)
                # nothing typed reaches the shell any more, and nothing opens again
                for path, kw in ((base + '/events', {}), (base_older + '/events', {}),
                                 (base + '/terminals/m1', {'protocols': (TERM,)}),
                                 (f'{base}/terminals/m1?join={session}', {'protocols': (TERM,)})):
                    assert await refused_socket(h, path, alice, **kw) == 403, path
                status, data = await api(h, 'GET', base, alice)
                assert status == 403 and data['error'] == X.REASON_OTHER_LAB
                await until(lambda: len(sockets) == 2)      # bob's two are all that is watched
                # the others: bob (outside the audience) and the instructor on alice's project
                await shell_says(bob_term, b'echo $((50+5))b\n', b'55b')
                assert await still_open(bob_events)
                await shell_says(helper, b'echo $((V+2))c\n', b'4713c')     # the same shell: it goes on
                # the host was asked nothing: her terminal session is still there
                project = (await api(h, 'GET', base, prof))[1]
                assert [t['id'] for t in project['terminals']] == [session]
                # the connection log says of each that the exam closed it
                await until(lambda: len(socket_lines(tmp_path, 'alice')) == 3)
                assert socket_lines(tmp_path, 'alice') == [('project_close', '1'), ('project_close', '1'),
                                                           ('terminal_close', '1')]
                assert socket_lines(tmp_path, 'bob') == []
                # the exam over (she never started it): her projects are hers again, the shell too
                assert (await api(h, 'POST', f'/api/exams/{xid}/end', prof, {'all': True}))[0] == 200
                again = await h.client.ws_connect(f'{base}/terminals/m1?join={session}', headers=alice,
                                                  protocols=(TERM,))
                ready = await T.receive_text(again, 'ready')
                assert ready['joined'] is True and ready['session'] == session
                await shell_says(again, b'echo $((V+3))d\n', b'4714d')
                page = await h.client.ws_connect(base + '/events', headers=alice)
                assert await still_open(page, XK.TICK + 0.3)
                for ws in (again, page, helper, bob_events, bob_term):
                    await ws.close()
                await until(lambda: len(sockets) == 0)
                # ... and a socket that ended by itself is not marked
                await until(lambda: len(socket_lines(tmp_path, 'alice')) == 5 and len(socket_lines(tmp_path, 'bob')) == 2)
                assert socket_lines(tmp_path, 'alice')[:2] == [('project_close', ''), ('project_close', '1')]
                assert socket_lines(tmp_path, 'bob') == [('project_close', ''), ('terminal_close', '')]
                # nothing of a socket that ended is left waiting in the portal
                await until(lambda: waiting_tasks() == idle)
        run(go())

    def test_the_exam_project_is_closed_at_the_end_by_the_portal_alone(self, tmp_path):
        """The sockets of the exam project live through the exam and are closed when the time
        of the student is over, although the host is told nothing (it does not answer about its
        exam objects) and the tick of the exams does not come back: the rounds wait for
        neither."""
        async def go():
            alice, prof = P.who('alice', group='INFO1'), P.who('prof', groups=P.TEACHERS)
            async with harness(tmp_path, FakeExamsServer(), host_over={'max_projects': 6}) as h:
                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Partiel', 'audience': {'groups': ['INFO1']}, 'labs': [DHCP], 'duration': 90})
                assert status == 201, exam
                xid = exam['id']
                rln = await T.start_project(h, alice, lab=DHCP)
                base = f'/api/projects/a01/{rln}'
                m = h.portal.exams.get(xid).members['alice']
                await until(lambda: m.started_at is not None)
                project = h.agent.registry.projects[rln]
                await until(lambda: project.exam is not None and project.exam.get('end_at') is not None)
                told_end = project.exam['end_at']
                events = await h.client.ws_connect(base + '/events', headers=alice)
                term = await h.client.ws_connect(base + '/terminals/m1', headers=alice, protocols=(TERM,))
                await T.receive_text(term, 'ready')
                await shell_says(term, b'echo $((40+2))x\n', b'42x')
                await asyncio.sleep(2 * XK.TICK + 0.3)      # rounds went by: the exam project is hers
                await shell_says(term, b'echo $((40+3))y\n', b'43y')
                sockets = h.portal.routes.exam_sockets
                assert len(sockets) == 2
                # from now on the host answers nothing about an exam object, and a tick of the
                # exams never ends
                relayed = h.portal.relay.json

                async def no_exam_object(host, identity, method, path, **kw):
                    if path.endswith('/exam'):
                        raise P.PoolError(502, "the host does not answer")
                    return await relayed(host, identity, method, path, **kw)
                h.portal.relay.json = no_exam_object
                stuck = asyncio.Event()
                ticks = []

                async def tick_that_never_ends(now=None):
                    ticks.append(now)
                    await stuck.wait()
                h.portal.exams.tick = tick_that_never_ends
                await until(lambda: ticks)
                assert (await api(h, 'POST', f'/api/exams/{xid}/end', prof, {'logins': ['alice']}))[0] == 200
                assert await close_of(events) == (XK.WS_EXAM_REFUSED, X.REASON_OVER)
                assert await close_of(term) == (XK.WS_EXAM_REFUSED, X.REASON_OVER)
                assert len(ticks) == 1                      # still in that tick
                assert project.exam['end_at'] == told_end   # the host was never told the end
                assert await refused_socket(h, base + '/events', alice) == 403
                assert await refused_socket(h, base + '/terminals/m1', alice, protocols=(TERM,)) == 403
                await until(lambda: len(sockets) == 0)
        run(go())

    def test_a_lab_removed_and_the_networks_edited(self, tmp_path):
        async def go():
            alice, prof = P.who('alice', group='INFO1'), P.who('prof', groups=P.TEACHERS)
            async with harness(tmp_path, FakeExamsServer(), host_over={'max_projects': 6}) as h:
                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Partiel', 'audience': {'groups': ['INFO1']}, 'labs': [DHCP, SSH], 'duration': 90})
                assert status == 201, exam
                xid = exam['id']
                dhcp = await T.start_project(h, alice, lab=DHCP)
                ssh = await T.start_project(h, alice, lab=SSH)
                m = h.portal.exams.get(xid).members['alice']
                await until(lambda: m.started_at is not None)
                base_dhcp, base_ssh = f'/api/projects/a01/{dhcp}', f'/api/projects/a01/{ssh}'
                dhcp_events = await h.client.ws_connect(base_dhcp + '/events', headers=alice)
                ssh_events = await h.client.ws_connect(base_ssh + '/events', headers=alice)
                ssh_term = await h.client.ws_connect(base_ssh + '/terminals/m1', headers=alice, protocols=(TERM,))
                await T.receive_text(ssh_term, 'ready')
                await shell_says(ssh_term, b'echo $((40+2))x\n', b'42x')
                # a lab leaves the exam: what is open on its project is closed, the other stays
                status, data = await api(h, 'POST', f'/api/exams/{xid}/labs', prof, {'all': True, 'labs': [DHCP]})
                assert status == 200, data
                assert await close_of(ssh_events) == (XK.WS_EXAM_REFUSED, X.REASON_OTHER_LAB)
                assert await close_of(ssh_term) == (XK.WS_EXAM_REFUSED, X.REASON_OTHER_LAB)
                assert await refused_socket(h, base_ssh + '/events', alice) == 403
                assert await still_open(dhcp_events, XK.TICK + 0.3)
                # the networks of the exam are edited and her browser is outside: the exam project too
                status, data = await api(h, 'PUT', f'/api/exams/{xid}', prof, {'networks': ['192.0.2.0/24']})
                assert status == 200, data
                reason = X.REASON_ADDRESS.format(address='127.0.0.1')
                assert await close_of(dhcp_events) == (XK.WS_EXAM_REFUSED, reason)
                assert await refused_socket(h, base_dhcp + '/events', alice) == 403
                # ... and inside again: the page opens its socket as after any drop, and keeps it
                status, data = await api(h, 'PUT', f'/api/exams/{xid}', prof, {'networks': []})
                assert status == 200, data
                back = await h.client.ws_connect(base_dhcp + '/events', headers=alice)
                assert await still_open(back, XK.TICK + 0.3)
                await back.close()
        run(go())

    def test_the_display_of_another_project_is_closed_too(self, tmp_path):
        import shutil
        import tempfile
        runtime_dir = Path(tempfile.mkdtemp(prefix='sre-x11-', dir='/tmp'))   # short: an AF_UNIX path

        async def go():
            alice, prof = P.who('alice', group='INFO1'), P.who('prof', groups=P.TEACHERS)
            async with harness(tmp_path, FakeExamsServer(), mock_env={'MOCK_X11': '1'},
                               agent_over=P.TestDisplayThroughThePortal.display_over(runtime_dir)) as h:
                rln = await T.start_project(h, alice, lab=SSH)
                base = f'/api/projects/a01/{rln}'
                status, data = await api(h, 'POST', base + '/display', alice)
                assert status == 200 and data['running'] is True
                screen = await h.client.ws_connect(base + '/display/ws', headers=alice,
                                                   protocols=(P.DISPLAY_SUBPROTOCOL,))
                msg = await asyncio.wait_for(screen.receive(), 5)
                assert msg.type == aiohttp.WSMsgType.BINARY and msg.data == b'RFB 003.008\n'
                assert len(h.portal.routes.exam_sockets) == 1
                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Partiel', 'audience': {'groups': ['INFO1']}, 'labs': [DHCP], 'duration': 90})
                assert status == 201, exam
                assert await close_of(screen) == (XK.WS_EXAM_REFUSED, X.REASON_OTHER_LAB)
                assert await refused_socket(h, base + '/display/ws', alice,
                                            protocols=(P.DISPLAY_SUBPROTOCOL,)) == 403
                await until(lambda: socket_lines(tmp_path, 'alice') == [('display_close', '1')])
        try:
            run(go())
        finally:
            shutil.rmtree(runtime_dir, ignore_errors=True)

    def test_who_is_watched(self, tmp_path):
        """Each of the three socket routes gives the relay the watch of a student on a project
        of theirs, known to the rounds before anything is asked of the host and forgotten when
        the socket ends; an instructor has none."""
        async def go():
            alice, prof = P.who('alice', group='INFO1'), P.who('prof', groups=P.TEACHERS)
            async with harness(tmp_path, FakeExamsServer()) as h:
                rln = await T.start_project(h, alice, lab=SSH)
                base = f'/api/projects/a01/{rln}'
                sockets = h.portal.routes.exam_sockets
                seen = []

                async def relay(request, host, identity, path, **kw):
                    watch = kw['watch']
                    seen.append((identity.login, path.rsplit('/', 1)[-1], len(sockets), watch is not None and
                                 (watch.login, watch.group, watch.address, watch.host, watch.rln,
                                  watch.refused.is_set())))
                    return web.json_response({'error': 'not relayed in this test'}, status=418)
                h.portal.relay.websocket = relay
                paths = {'events': {}, 'terminals/m1': {'protocols': (TERM,)},
                         'display/ws': {'protocols': (P.DISPLAY_SUBPROTOCOL,)}}
                # the address is the browser's, as the reverse proxy of the site gives it: the
                # one the networks of an exam are asked
                behind = {**alice, 'X-Forwarded-For': '10.1.2.3'}
                for path, kw in paths.items():
                    assert await refused_socket(h, f'{base}/{path}', behind, **kw) == 418
                    assert len(sockets) == 0, path
                mine = ('alice', 'INFO1', '10.1.2.3', 'a01', rln, False)
                assert seen == [('alice', 'events', 1, mine), ('alice', 'm1', 1, mine), ('alice', 'ws', 1, mine)]
                del seen[:]
                for path, kw in paths.items():
                    assert await refused_socket(h, f'{base}/{path}', prof, **kw) == 418
                assert seen == [('prof', 'events', 0, False), ('prof', 'm1', 0, False), ('prof', 'ws', 0, False)]
                assert sockets._task is not None and not sockets._task.done()        # the rounds run
            assert sockets._task is None                    # ... and end with the portal
        run(go())

    def test_a_socket_refused_while_it_was_being_opened_carries_nothing(self, tmp_path):
        """The exam takes the student between the check of the request and the end of the two
        handshakes (the host took its time): the browser gets the close and not one frame of
        the host."""
        async def go():
            alice, prof = P.who('alice', group='INFO1'), P.who('prof', groups=P.TEACHERS)
            async with harness(tmp_path, FakeExamsServer()) as h:
                rln = await T.start_project(h, alice, lab=SSH)
                base = f'/api/projects/a01/{rln}'
                sockets = h.portal.routes.exam_sockets
                session = h.portal.relay.session
                connect = session.ws_connect
                asked, go_on, answered, release = (asyncio.Event() for _ in range(4))

                async def slow_host(url, **kw):
                    asked.set()
                    await go_on.wait()
                    upstream = await connect(url, **kw)
                    await asyncio.sleep(0.3)                # the first frame of the host has come
                    answered.set()
                    await release.wait()
                    return upstream
                session.ws_connect = slow_host
                opening = asyncio.ensure_future(h.client.ws_connect(base + '/terminals/m1', headers=alice,
                                                                    protocols=(TERM,)))
                await asyncio.wait_for(asked.wait(), 5)
                assert len(sockets) == 1                    # watched already: the host is not yet asked
                go_on.set()
                await asyncio.wait_for(answered.wait(), 5)
                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Partiel', 'audience': {'groups': ['INFO1']}, 'labs': [DHCP], 'duration': 90})
                assert status == 201, exam
                watch = next(iter(sockets._watches))
                await asyncio.wait_for(watch.refused.wait(), 5)       # a round saw it
                release.set()
                term = await opening
                msg = await asyncio.wait_for(term.receive(), 5)
                assert (msg.type, msg.data, msg.extra) == (aiohttp.WSMsgType.CLOSE, XK.WS_EXAM_REFUSED,
                                                           X.REASON_OTHER_LAB)
                await until(lambda: len(sockets) == 0)
        run(go())

    def test_a_refused_evaluation_takes_no_budget(self, tmp_path):
        """A student bound by an exam asks for the evaluation of a project the exam refuses: 403,
        and the evaluation budget of nobody is touched."""
        async def go():
            alice, prof = P.who('alice', group='INFO1'), P.who('prof', groups=P.TEACHERS)
            async with harness(tmp_path, FakeExamsServer()) as h:
                rln = await T.start_project(h, alice, lab=SSH)
                base = f'/api/projects/a01/{rln}'
                status, exam = await api(h, 'POST', '/api/exams', prof, {
                    'title': 'Partiel', 'audience': {'groups': ['INFO1']}, 'labs': [DHCP], 'duration': 90})
                assert status == 201, exam
                limiter = h.portal.routes.limiter
                for _ in range(3):
                    status, data = await api(h, 'POST', base + '/eval', alice)
                    assert status == 403 and data['error'] == X.REASON_OTHER_LAB
                assert not [key for key in limiter._last if key[0] == 'eval']
                assert (await api(h, 'POST', f"/api/exams/{exam['id']}/end", prof, {'all': True}))[0] == 200
                status, data = await api(h, 'POST', base + '/eval', alice)
                assert status == 200, data
                assert [key for key in limiter._last if key[0] == 'eval'] == [('eval', 'alice')]
        run(go())
