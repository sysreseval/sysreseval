"""The machines of the exams of the web front-end: an exam taken at pool hosts with the Qt GUI,
whose agents write ``exam.json`` for the portal (``src/sreweb/portal/exams.py``: ``ExamHost``,
the lock and release delays, the phase ``local``; ``examhosts.py``: the reconciler;
``examstore.py``; the pool and its policy; the routes).  The model and the registry alone, the
store on the fake database, the reconciler on fake machines behind a real ``Pool``, then the
whole thing through the portal with a real agent on the fake ``sre``.  The sessions a machine
reports: believed for a student whose own request comes from that machine (the addresses of a
host as the portal resolves them), told to the instructors otherwise, who decide."""
import asyncio
import ipaddress
import json
import logging
import subprocess
import threading
import time
from dataclasses import replace
from datetime import datetime

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

from test_agent_exam import start_by_hand                     # noqa: E402  (a project of the Qt GUI)
import test_pool_manager as M                                 # noqa: E402  (the fake session of the agents)
import test_web_exams as E                                    # noqa: E402  (the fakes of the exams)
import test_web_portal as P                                   # noqa: E402
from SRE import params                                        # noqa: E402
from sreweb.config import HostConfig, PoolConfig              # noqa: E402
from sreweb.portal import exams as X                          # noqa: E402
from sreweb.portal import examhosts as XH                     # noqa: E402
from sreweb.portal import examstore as XS                     # noqa: E402
from sreweb.portal import pool as POOL                        # noqa: E402
from sreweb.portal.accesslog import parse_line                # noqa: E402
from sreweb.portal.manager import HostView, poweroff_plan, spare_capacity, awake_count   # noqa: E402
from sreweb.portal.pool import Pool, PoolError, host_exam_fields, status_from_json     # noqa: E402

ALICE, BOB, CAROL, PROF = E.ALICE, E.BOB, E.CAROL, E.PROF     # alice, bob: INFO1; carol: INFO2
run = E.run
NOW = E.NOW
CFG = E.CFG
DHCP, SSH, EXAM1 = E.DHCP, E.SSH, E.EXAM1
ORIGIN = 'portal-a'
START, END = NOW + 3600, NOW + 9000        # a window of 90 minutes, in an hour
Z01, Z02 = '10.0.0.1', '10.0.0.2'          # what the names of the machines z01 and z02 resolve to
ELSEWHERE = '10.9.9.9'
DAVE, ERIN = replace(ALICE, login='dave', fullname='Dave D'), replace(ALICE, login='erin', fullname='Erin E')
ip = ipaddress.ip_address


def spec(**over) -> dict:
    """A parsed definition of an exam for INFO1 on the machines z01 and z02."""
    body = {'title': 'Partiel', 'audience': {'groups': ['department:INFO1']}, 'labs': [DHCP], 'duration': 60,
            'start_after': START, 'end_before': END, 'hosts': ['z01', 'z02']}
    body.update(over)
    return X.parse_exam(body, cfg=CFG, now=NOW)


# ---------------------------------------------------------------------------------------------
# the model
# ---------------------------------------------------------------------------------------------

class TestParse:
    def test_machines_and_delays(self):
        s = spec()
        assert s['hosts'] == ['z01', 'z02'] and (s['host_lead'], s['host_release']) == (600, 600)
        s = spec(hosts=[' z02 ', 'z01'], host_lead=30, host_release=0)
        assert s['hosts'] == ['z02', 'z01'] and (s['host_lead'], s['host_release']) == (1800, 0)
        assert spec(host_lead=None)['host_lead'] == 600
        # web only: no machine, as before
        web = E.spec()
        assert web['hosts'] == [] and (web['host_lead'], web['host_release']) == (600, 600)
        # machines only: no audience
        s = spec(audience={})
        assert s['logins'] == set() and s['groups'] == set() and s['hosts'] == ['z01', 'z02']
        s = X.parse_exam({'title': 't', 'labs': [DHCP], 'end_before': END, 'hosts': ['z01']}, cfg=CFG, now=NOW)
        assert s['hosts'] == ['z01'] and s['duration'] is None

    @pytest.mark.parametrize('over, fragment', [
        ({'hosts': 'z01'}, 'list of machine names'),
        ({'hosts': ['z01', 3]}, 'list of machine names'),
        ({'hosts': ['z01', 'z01']}, 'twice'),
        ({'hosts': [f'h{i}' for i in range(501)]}, 'at most'),
        ({'hosts': ['a\nb']}, 'invalid machine name'),
        ({'end_before': None}, 'end time is required when machines'),
        ({'audience': {}, 'hosts': []}, 'audience is empty'),
        ({'host_lead': -1}, 'host_lead'),
        ({'host_release': 'x'}, 'host_release'),
    ])
    def test_refused(self, over, fragment):
        with pytest.raises(ValueError, match=fragment):
            spec(**over)

    def test_known_machines(self):
        body = {'title': 't', 'labs': [DHCP], 'end_before': END, 'hosts': ['z01', 'z09']}
        with pytest.raises(ValueError, match="unknown machine 'z09'"):
            X.parse_exam(body, cfg=CFG, now=NOW, known_hosts={'z01', 'z02'})
        assert X.parse_exam(body, cfg=CFG, now=NOW, known_hosts={'z01', 'z09'})['hosts'] == ['z01', 'z09']
        # an edit keeps a machine the pool lost meanwhile, and the machines when it does not name them
        clock, presence, reg = E.registry()
        exam = run(reg.create(PROF, spec()))
        edited = X.parse_exam({'hosts': ['z02', 'z01']}, cfg=CFG, now=NOW, current=exam, known_hosts={'z01'})
        assert edited['hosts'] == ['z02', 'z01']
        with pytest.raises(ValueError, match="unknown machine 'z03'"):
            X.parse_exam({'hosts': ['z03']}, cfg=CFG, now=NOW, current=exam, known_hosts={'z01'})
        kept = X.parse_exam({'title': 'New'}, cfg=CFG, now=NOW, current=exam)
        assert kept['hosts'] == ['z01', 'z02'] and kept['host_lead'] == 600 and kept['host_release'] == 600
        with pytest.raises(ValueError, match="end time is required"):
            X.parse_exam({'end_before': None}, cfg=CFG, now=NOW, current=exam)
        # the audience may go once the exam has machines, not both
        assert X.parse_exam({'audience': {}}, cfg=CFG, now=NOW, current=exam)['groups'] == set()
        with pytest.raises(ValueError, match="audience is empty"):
            X.parse_exam({'audience': {}, 'hosts': []}, cfg=CFG, now=NOW, current=exam)


class TestClock:
    def exam(self, **over):
        clock, presence, reg = E.registry()
        return reg, run(reg.create(PROF, spec(**over)))

    def test_lock_hold_and_release(self):
        reg, exam = self.exam(host_lead=20, host_release=15)
        host = exam.hosts['z01']
        assert exam.lock_at() == START - 1200 and exam.hold_at() == START - 1200
        assert exam.host_end_before(host) == END and exam.release_at(host) == END + 900
        assert not exam.host_wanted(host, START - 1201) and exam.host_wanted(host, START - 1200)
        assert exam.host_wanted(host, END + 899) and not exam.host_wanted(host, END + 900)
        assert not exam.host_held(host, START - 1201) and exam.host_held(host, END)
        # the web exam projects start before the lock: no placement on the machines from then
        reg, exam = self.exam(host_lead=2, pre_start=5)
        assert exam.lock_at() == START - 120 and exam.hold_at() == START - 300
        assert exam.host_held(exam.hosts['z01'], START - 200) and not exam.host_wanted(exam.hosts['z01'], START - 200)
        # no start time: locked from the creation
        reg, exam = self.exam(start_after=None)
        assert exam.lock_at() is None and exam.hold_at() is None and exam.host_wanted(exam.hosts['z01'], NOW)
        assert exam.to_dict(NOW)['hosts'] == ['z01', 'z02'] and exam.to_dict(NOW)['lock_at'] is None
        summary = self.exam()[1].to_dict(NOW)
        assert (summary['host_lead'], summary['host_release'], summary['lock_at']) == (10, 10, START - 600)

    def test_minutes_and_end_now_of_a_machine(self):
        reg, exam = self.exam()
        z01, z02 = exam.hosts['z01'], exam.hosts['z02']
        run(reg.adjust(exam.id, None, 5, {'z01'}))
        assert (z01.extra_minutes, z02.extra_minutes) == (5, 0)
        assert exam.host_end_before(z01) == END + 300 and exam.release_at(z01) == END + 900
        assert exam.host_end_before(z02) == END
        run(reg.end_now(exam.id, None, {'z02'}, now=START + 60))
        assert exam.host_end_before(z02) == START + 60 and exam.release_at(z02) == START + 660
        assert exam.ended_at is None and exam.host_end_before(z01) == END + 300
        # minutes lift the End now of the machine
        run(reg.adjust(exam.id, None, -2, {'z02'}))
        assert z02.ended_at is None and exam.host_end_before(z02) == END - 120
        # an End now of everybody caps every machine; minutes for everybody lift it and shift the window
        run(reg.end_now(exam.id, None, now=START + 120))
        assert exam.host_end_before(z01) == START + 120
        run(reg.adjust(exam.id, None, 10))
        assert exam.ended_at is None and exam.end_before == END + 600 and exam.host_end_before(z01) == END + 900
        with pytest.raises(ValueError, match="not a machine of this exam"):
            run(reg.adjust(exam.id, None, 5, {'z09'}))

    def test_phases_of_a_machine(self):
        reg, exam = self.exam()
        host = exam.hosts['z01']
        assert exam.host_phase(host, START - 601) == 'scheduled'
        assert exam.host_phase(host, START - 600) == 'waiting'
        assert exam.host_phase(host, START) == 'starting'
        assert exam.host_phase(host, START + 30, started_at=START + 20) == 'active'
        # its own clock: an hour from its start, before the end of the window
        assert exam.host_end_at(host, START + 20) == START + 3620 and exam.host_end_at(host) == END
        assert exam.host_phase(host, START + 3620, started_at=START + 20) == 'ended'
        assert exam.host_phase(host, END) == 'ended'
        host.extra_minutes = 10
        assert exam.host_end_at(host, START + 20) == START + 4220
        host.closed_at = END
        assert exam.host_phase(host, START) == 'closed' and not exam.host_wanted(host, START)

    def test_status_follows_the_machines(self):
        reg, exam = self.exam(audience={})
        assert exam.status(START - 1) == 'scheduled' and exam.status(END - 1) == 'running'
        assert exam.status(END) == 'past'
        run(reg.adjust(exam.id, None, 5, {'z02'}))
        assert exam.status(END) == 'running' and exam.status(END + 300) == 'past'
        exam.hosts['z02'].closed_at = END
        assert exam.status(END) == 'past'


class TestConflict:
    def test_a_machine_serves_one_exam_at_a_time(self):
        clock, presence, reg = E.registry()
        first = run(reg.create(PROF, spec(title='First')))             # locked START-600 … END+600
        assert X.host_conflict(spec(), reg.listing(), NOW) == "the machine z01 is taken by the exam «First» at that time"
        assert X.host_conflict(spec(hosts=['z03']), reg.listing(), NOW) is None
        assert X.host_conflict(E.spec(), reg.listing(), NOW) is None                      # no machine
        # right after its release, right before its lock
        after = spec(start_after=END + 1200, end_before=END + 5000)
        assert X.host_conflict(after, reg.listing(), NOW) is None
        assert X.host_conflict(spec(start_after=END + 1199, end_before=END + 5000), reg.listing(), NOW) is not None
        before = spec(start_after=NOW + 700, end_before=START - 1200)
        assert X.host_conflict(before, reg.listing(), NOW) is None
        assert X.host_conflict(spec(start_after=NOW + 700, end_before=START - 1199), reg.listing(), NOW) is not None
        # the exam being edited is not its own rival; a machine it is closed on is free again
        assert X.host_conflict(spec(), reg.listing(), NOW, skip=first) is None
        run(reg.close_hosts(first.id, ['z01']))
        assert X.host_conflict(spec(hosts=['z01']), reg.listing(), NOW) is None
        assert X.host_conflict(spec(hosts=['z02']), reg.listing(), NOW) is not None
        # an exam without start time holds its machines from now
        run(reg.delete(first.id))
        run(reg.create(PROF, spec(title='Open', start_after=None, end_before=NOW + 600)))
        assert X.host_conflict(spec(start_after=None, end_before=NOW + 300), reg.listing(), NOW) is not None
        assert X.host_conflict(spec(), reg.listing(), NOW + 1201) is None


class TestRegistry:
    def test_edit_keeps_the_records_of_the_machines(self):
        clock, presence, reg = E.registry()
        exam = run(reg.create(PROF, spec()))
        run(reg.adjust(exam.id, None, 5, {'z01'}))
        z01 = exam.hosts['z01']
        edited = X.parse_exam({'hosts': ['z01', 'z03'], 'host_release': 0}, cfg=CFG, now=NOW, current=exam)
        run(reg.update(exam.id, edited))
        assert list(exam.hosts) == ['z01', 'z03'] and exam.hosts['z01'] is z01 and z01.extra_minutes == 5
        assert exam.hosts['z03'].extra_minutes == 0 and exam.host_release == 0

    def test_close_is_for_good(self):
        clock, presence, reg = E.registry()
        exam = run(reg.create(PROF, spec()))
        assert run(reg.close_hosts(exam.id, ['z01'], now=START)) == ['z01']
        z01 = exam.hosts['z01']
        assert z01.closed_at == START and z01.close_pending is True
        for action in (reg.adjust(exam.id, None, 5, {'z01'}), reg.end_now(exam.id, None, {'z01'}),
                       reg.close_hosts(exam.id, ['z01'])):
            with pytest.raises(ValueError, match="the exam is closed on the machine z01"):
                run(action)
        assert z01.extra_minutes == 0
        # every machine still open; the agent's answer ends the wait
        assert run(reg.close_hosts(exam.id)) == ['z02'] and run(reg.close_hosts(exam.id)) == []
        run(reg.host_closed(exam, 'z01'))
        assert z01.close_pending is False and z01.closed_at == START
        # unselected then selected again: a fresh record
        run(reg.update(exam.id, X.parse_exam({'hosts': ['z02']}, cfg=CFG, now=NOW, current=exam)))
        run(reg.update(exam.id, X.parse_exam({'hosts': ['z02', 'z01']}, cfg=CFG, now=NOW, current=exam)))
        assert exam.hosts['z01'].closed_at is None and exam.hosts['z02'].closed_at is not None

    def test_a_student_at_a_machine_takes_the_exam_there(self):
        clock, presence, reg = E.registry(now=START - 300)          # the lead window
        wa = E.FakeWatcher()
        presence.add(ALICE, '/projects', wa)
        exam = run(reg.create(PROF, spec()))
        assert wa.sent == [E.pushed(1, 'waiting')]
        m = run(reg.set_local(exam, 'alice', 'z01'))
        assert m.local == 'z01' and m.first_seen == START - 300 and wa.sent[-1] == E.pushed(1, 'local')
        assert run(reg.set_local(exam, 'alice', 'z01')) is None      # nothing new
        assert reg.for_login('alice', 'INFO1') == (exam, m, 'local')
        assert reg.start_access('alice', 'INFO1', DHCP) == (False, "you take this exam on the workstation z01")
        assert reg.project_access('alice', 'INFO1', '20261104100000@@@sre@dhcp.py@@@alice')[0] is False
        assert reg.visible_rows('alice', 'INFO1', [E.row(DHCP, 'r1'), E.row(SSH, 'r2')]) == []
        view = reg.student_view(exam, m, 'local', address='10.0.0.5', allowed=True)
        assert view['local_host'] == 'z01' and view['phase'] == 'local' and view['dismissable'] is False
        # no web clock for them, whatever projects their browser had started
        clock.now = START + 10
        assert run(E.listed(reg, exam, 'alice', [E.row(DHCP, 'r1')])) is True and m.started_at is None
        run(reg.tick())
        assert m.started_at is None and reg.for_login('alice', 'INFO1')[2] == 'local'
        # the phase before the lead: not bound yet, as anybody
        assert exam.phase(m, START - 601) == 'scheduled'
        # bob, on the web: the usual phases, his clock starts
        run(E.listed(reg, exam, 'bob', [E.row(DHCP, 'r9', owner='bob')]))
        assert exam.members['bob'].started_at == START + 10
        assert run(reg.set_local(exam, 'bob', 'z02')) is None and exam.members['bob'].local == ''
        # the machine closed: the exam is over for her on the web site too, the usual pages are back
        run(reg.close_hosts(exam.id, ['z01']))
        assert reg.for_login('alice', 'INFO1') is None and exam.phase(m, clock.now) == 'past'
        assert wa.sent[-1] == {'t': 'exam', 'id': 1, 'phase': None}
        assert run(reg.set_local(exam, 'carol', 'z01')) is None      # nobody takes it at a closed machine
        assert run(reg.set_local(exam, 'carol', 'z09')) is None

    def test_an_instructor_says_where_a_student_takes_the_exam(self):
        clock, presence, reg = E.registry(now=START - 300)
        wa = E.FakeWatcher()
        presence.add(ALICE, '/projects', wa)
        exam = run(reg.create(PROF, spec()))
        m = run(reg.set_local(exam, 'alice', 'z01'))
        assert (m.local, m.web) == ('z01', False) and wa.sent[-1] == E.pushed(1, 'local')
        # on the web site: she leaves the machine, her pages are told, and it is kept
        assert run(reg.set_web(exam, 'alice')) is m
        assert (m.local, m.web) == ('', True) and wa.sent[-1] == E.pushed(1, 'waiting')
        assert reg.start_access('alice', 'INFO1', DHCP)[0] is True
        told = len(wa.sent)
        assert run(reg.set_web(exam, 'alice')) is None and len(wa.sent) == told       # said already
        # a machine does not move her any more; an instructor does
        assert run(reg.set_local(exam, 'alice', 'z01')) is None and (m.local, m.web) == ('', True)
        assert run(reg.set_local(exam, 'alice', 'z01', decided=True)) is m
        assert (m.local, m.web) == ('z01', False) and wa.sent[-1] == E.pushed(1, 'local')
        assert run(reg.set_local(exam, 'alice', 'z01', decided=True)) is None          # she is there
        # somebody the exam never saw is kept on the web site too
        kept = run(reg.set_web(exam, 'bob'))
        assert (kept.login, kept.local, kept.web) == ('bob', '', True)
        # a clock that runs on the web site: the word of an instructor alone moves them
        clock.now = START + 10
        run(E.listed(reg, exam, 'carol', [E.row(DHCP, 'r9', owner='carol')]))
        c = exam.members['carol']
        assert c.started_at == START + 10
        assert run(reg.set_local(exam, 'carol', 'z02')) is None and c.local == ''
        assert run(reg.set_local(exam, 'carol', 'z02', decided=True)) is c and c.local == 'z02'
        assert exam.phase(c, clock.now) == 'local'
        # never at a machine that is not one of the exam, or where it is closed
        run(reg.close_hosts(exam.id, ['z01']))
        assert run(reg.set_local(exam, 'bob', 'z01', decided=True)) is None
        assert run(reg.set_local(exam, 'bob', 'z09', decided=True)) is None and exam.members['bob'].local == ''

    def test_another_machine_and_a_machine_unselected(self):
        clock, presence, reg = E.registry(now=START)
        exam = run(reg.create(PROF, spec()))
        m = run(reg.set_local(exam, 'alice', 'z01'))
        assert run(reg.set_local(exam, 'alice', 'z02')) is m and m.local == 'z02'     # she moved
        run(reg.update(exam.id, X.parse_exam({'hosts': ['z01']}, cfg=CFG, now=START, current=exam)))
        assert m.local == '' and reg.for_login('alice', 'INFO1')[2] == 'starting'     # back to the web exam

    def test_projects_on_the_machines_are_never_web_exam_projects(self):
        """The project the Qt GUI started at a machine of the exam is listed by the agent of
        that machine as the student's: neither recorded as their web exam project (their clock
        would start) nor shown on their Projects page."""
        clock, presence, reg = E.registry(now=START + 5)
        exam = run(reg.create(PROF, spec()))
        rows = [E.row(DHCP, 'local1', host='z01'), E.row(DHCP, 'web1', host='a01')]
        run(E.listed(reg, exam, 'alice', rows[:1]))
        m = exam.members['alice']
        assert m.projects == {} and m.started_at is None
        run(E.listed(reg, exam, 'alice', rows))
        assert m.projects == {DHCP: {'host': 'a01', 'rln': 'web1', 'synced': None}} and m.started_at == START + 5
        assert [r['running_lab_name'] for r in reg.visible_rows('alice', 'INFO1', rows)] == ['web1']


class TestStore:
    def test_round_trip(self):
        server = E.FakeExamsServer()
        store = E.make_store(server)
        clock, presence, reg = E.registry(store=store)
        exam = run(reg.create(PROF, spec(host_lead=20, host_release=0)))
        run(reg.adjust(exam.id, None, 7, {'z01'}))
        run(reg.end_now(exam.id, None, {'z02'}, now=NOW + 50))
        run(reg.close_hosts(exam.id, ['z02'], now=NOW + 60))
        run(reg.set_local(exam, 'alice', 'z01'))
        run(reg.set_web(exam, 'bob'))
        details = json.loads(server.exams[1][8])
        assert details['host_lead'] == 1200 and details['host_release'] == 0
        assert details['hosts'][0] == {'name': 'z01', 'extra_minutes': 7, 'ended_at': None, 'closed_at': None,
                                       'close_pending': False}
        _, _, reg2 = E.registry(store=E.make_store(server))
        assert run(reg2.load()) == 1
        loaded = reg2.get(1)
        assert loaded.to_dict(NOW, 0) == exam.to_dict(NOW, 0)
        assert {n: h.to_dict() for n, h in loaded.hosts.items()} == {n: h.to_dict() for n, h in exam.hosts.items()}
        assert loaded.hosts['z02'].closed_at == NOW + 60 and loaded.hosts['z02'].close_pending is True
        assert loaded.members['alice'].local == 'z01' and loaded.members['alice'].to_dict()['local'] == 'z01'
        # what an instructor said of bob is kept; a record written before it was has nothing
        assert loaded.members['bob'].web is True and loaded.members['bob'].to_dict()['web'] is True
        assert loaded.members['alice'].web is False
        for details, web in (({}, False), ({'web': True}, True), ({'web': 1}, False), ({'web': 'yes'}, False)):
            assert XS.member_of_row((1, 'zoe', None, None, None, None, 0, '', json.dumps(details)))[1].web is web

    def test_rows_written_before_the_machines(self):
        """An exam stored by an earlier portal: no machine, the delays of the configuration;
        a damaged record is skipped."""
        server = E.FakeExamsServer()
        clock, presence, reg = E.registry(store=E.make_store(server))
        run(reg.create(PROF, E.spec()))
        details = json.loads(server.exams[1][8])
        for key in ('hosts', 'host_lead', 'host_release'):
            del details[key]
        server.exams[1][8] = json.dumps(details)
        _, _, reg2 = E.registry(store=E.make_store(server, host_lead=120.0, host_release=30.0))
        run(reg2.load())
        loaded = reg2.get(1)
        assert loaded.hosts == {} and (loaded.host_lead, loaded.host_release) == (120, 30)
        details['hosts'] = [{'name': 'z01', 'extra_minutes': 'x', 'ended_at': True}, {'name': ''}, 'z02', None]
        details['host_lead'] = 'soon'
        server.exams[1][8] = json.dumps(details)
        _, _, reg3 = E.registry(store=E.make_store(server))
        run(reg3.load())
        loaded = reg3.get(1)
        assert list(loaded.hosts) == ['z01'] and loaded.hosts['z01'].to_dict() == X.ExamHost('z01').to_dict()
        assert loaded.host_lead == 600

    def test_origin(self):
        a, b = E.make_store(E.FakeExamsServer()), E.make_store(E.FakeExamsServer())
        assert a.origin() == b.origin() and len(a.origin()) == 16 and XH.revision({'rev': 'x'}) != a.origin()
        assert E.make_store(E.FakeExamsServer(), table='exams2').origin() != a.origin()


# ---------------------------------------------------------------------------------------------
# what a machine is told
# ---------------------------------------------------------------------------------------------

class TestPayload:
    def exam(self, **over):
        clock, presence, reg = E.registry()
        return reg, run(reg.create(PROF, spec(**over)))

    def test_the_definition_of_a_machine(self):
        reg, exam = self.exam(labs=[{'lab': EXAM1, 'flavor': 'hard'}, DHCP], eval_interval=30)
        payload = XH.host_payload(exam, exam.hosts['z01'], ORIGIN)
        rev = payload.pop('rev')
        assert payload == {'id': '1', 'title': 'Partiel', 'origin': ORIGIN,
                           'labs': [{'lab': EXAM1, 'flavor': 'hard'}, {'lab': DHCP, 'flavor': None}],
                           'start_after': X.iso_utc(START), 'end_before': X.iso_utc(END), 'duration': 60,
                           'eval_interval': 30, 'record_sessions': True}
        assert rev == XH.revision(payload) == XH.revision({**payload, 'rev': 'x', 'now': 'y'}) and len(rev) == 16
        assert XH.host_payload(exam, exam.hosts['z02'], ORIGIN)['rev'] == rev        # the same file on every machine
        assert XH.host_payload(exam, exam.hosts['z01'], 'portal-b')['rev'] != rev
        exam.record_sessions = False                        # the file written again on the machines
        other = XH.host_payload(exam, exam.hosts['z01'], ORIGIN)
        assert other['record_sessions'] is False and other['rev'] != rev

    def test_minutes_and_end_now_change_the_revision(self):
        reg, exam = self.exam()
        before = XH.host_payload(exam, exam.hosts['z01'], ORIGIN)
        run(reg.adjust(exam.id, None, 5, {'z01'}))
        after = XH.host_payload(exam, exam.hosts['z01'], ORIGIN)
        assert (after['duration'], after['end_before']) == (65, X.iso_utc(END + 300)) and after['rev'] != before['rev']
        assert XH.host_payload(exam, exam.hosts['z02'], ORIGIN) == before
        run(reg.end_now(exam.id, None, {'z02'}, now=START + 90))
        ended = XH.host_payload(exam, exam.hosts['z02'], ORIGIN)
        assert ended['end_before'] == X.iso_utc(START + 90) and ended['duration'] == 60

    def test_a_window_alone_gives_its_length_as_duration(self):
        """The GUI takes 90 minutes when the file has no duration: the window is sent, which
        the end-before time always beats."""
        reg, exam = self.exam(duration=None, start_after=START, end_before=START + 7230)
        assert XH.host_payload(exam, exam.hosts['z01'], ORIGIN)['duration'] == 121
        reg, exam = self.exam(duration=None, start_after=None, end_before=NOW + 600)
        payload = XH.host_payload(exam, exam.hosts['z01'], ORIGIN)
        assert payload['duration'] == 10 and payload['start_after'] is None
        exam.title = 'Par\x00tiel'
        assert XH.host_payload(exam, exam.hosts['z01'], ORIGIN)['title'] == 'Partiel'

    def test_file_running(self):
        assert not XH.file_running({'started_at': None, 'end_before': END, 'duration': 60}, START)
        started = {'started_at': START, 'end_before': END, 'duration': 60}
        assert XH.file_running(started, START + 3599) and not XH.file_running(started, START + 3600)
        assert not XH.file_running({**started, 'end_before': START + 60}, START + 60)
        assert XH.file_running({'started_at': START, 'end_before': None, 'duration': None}, END * 2)


# ---------------------------------------------------------------------------------------------
# the reconciler on fake machines
# ---------------------------------------------------------------------------------------------

def view_of(payload: dict, previous: dict | None = None) -> dict:
    """The ``exam`` of a status for a machine that took *payload* (what the agent answers)."""
    previous = previous or {}
    return {'id': payload['id'], 'title': payload['title'], 'rev': payload['rev'], 'origin': payload['origin'],
            'labs': [[l['lab'], l['flavor']] for l in payload['labs']], 'start_after': payload['start_after'],
            'end_before': payload['end_before'], 'duration': payload['duration'],
            'eval_interval': payload['eval_interval'], 'pre_started': previous.get('pre_started', False),
            'started_at': previous.get('started_at'), 'ended_at': previous.get('ended_at')}


class Room:
    """The agents of a few machines: the exam file each one holds, the sessions at its
    keyboard; a relay answering ``PUT`` / ``DELETE /v1/exam`` as the agent does, a real ``Pool``
    polling their status (``poll``)."""

    def __init__(self, names=('z01', 'z02')):
        self.session = M.FakeSession()
        #: what the resolver of the portal answers for the name of each machine (10.0.0.1, ...)
        self.addresses = {n: [f'10.0.0.{i + 1}'] for i, n in enumerate(names)}
        self.asked = []
        self.pool = Pool([HostConfig(name=n, url=f'http://{n}', token=P.TOKEN, max_projects=5) for n in names],
                         self.session, resolver=self.resolve)
        self.files = {n: None for n in names}
        self.logged_in = {n: [] for n in names}
        self.off: set = set()
        self.old: set = set()               # agents that know no exam of the host
        self.refusals: dict = {}            # name -> (status, body) answered to a PUT or a DELETE
        self.calls = []

    async def resolve(self, hostname):
        self.asked.append(hostname)
        return list(self.addresses.get(hostname, ()))

    def answer(self, name):
        if name in self.off:
            return None
        sessions = [f'session:{login}' for login in self.logged_in[name]]
        status = M.up(exam_mode=self.files[name] is not None, occupied=bool(sessions), occupied_by=sessions)
        if name not in self.old:
            status['exam'] = self.files[name]
        return status

    async def poll(self):
        for name in self.files:
            self.session.answers[f'http://{name}'] = self.answer(name)
        await self.pool.refresh()

    async def json(self, host, identity, method, path, *, json=None, params=None, timeout=60.0):
        name = host.name
        assert path == '/exam' and identity.role == 'instructor'
        self.calls.append((name, method, dict(json if json is not None else params or {}), identity.login))
        if name in self.off:
            raise PoolError(502, "the agent does not answer")
        if name in self.old:
            return 404, {'error': 'not found'}
        if name in self.refusals:
            return self.refusals[name]
        current = self.files[name]
        if method == 'PUT':
            if current is not None and (current['id'] != json['id'] or current['origin'] != json['origin']):
                return 409, {'error': "an exam set with sre set-exam is on this host" if current['id'] is None
                             else f"the exam {current['id']} is on this host"}
            self.files[name] = view_of(json, current)
            return 200, {'ok': True, 'exam': self.files[name]}
        if current is not None and current['id'] != params['id']:
            return 409, {'error': f"the exam {current['id']} is on this host"}
        self.files[name] = None
        return 200, {'ok': True, 'exam': None, 'closed': 1 if params.get('close') and current else 0, 'failed': 0}

    def made(self, since=0) -> list:
        return [(name, method) for name, method, _, _ in self.calls[since:]]


class FakeProjects:
    """``ExamProjects`` as the reconciler uses it."""

    def __init__(self):
        self.closed = []

    async def close_member(self, exam, member):
        self.closed.append((exam.id, member.login, sorted(member.projects)))
        member.projects.clear()


def setup(now=START - 700, names=('z01', 'z02'), **over):
    clock, presence, reg = E.registry(now=now)
    room = Room(names)
    projects = FakeProjects()
    hosts = XH.ExamHosts(reg, room.pool, room, origin=ORIGIN, exam_projects=projects, clock=clock)
    run(room.poll())
    run(room.pool.resolve_addresses(names))     # known long before a student comes: each pass asks for them
    exam = run(reg.create(PROF, spec(**over)))
    return clock, presence, reg, room, hosts, exam, projects


async def settle(hosts):
    """The background tasks of the reconciler (the removals with close) run to their end."""
    for _ in range(5):
        tasks = [t for t in list(hosts._closing.values()) + list(hosts._tasks) if not t.done()]
        if not tasks:
            return
        await asyncio.gather(*tasks, return_exceptions=True)


class TestExamHosts:
    def test_the_file_goes_to_the_machines_at_the_lock(self):
        clock, presence, reg, room, hosts, exam, _ = setup()

        async def go():
            await hosts.sync()
            assert room.calls == []                                  # 100 s before the lock
            clock.now = START - 600
            await hosts.sync()
            assert room.made() == [('z01', 'PUT'), ('z02', 'PUT')]
            name, method, body, login = room.calls[0]
            assert login == 'prof' and body['now'] == X.iso_utc(START - 600)
            assert {k: v for k, v in body.items() if k != 'now'} == XH.host_payload(exam, exam.hosts['z01'], ORIGIN)
            assert room.files['z01']['id'] == '1' and room.pool.state_of('z01') == 'exam'
            # nothing more while the machines hold that revision: told by the answer, then by the polls
            await hosts.sync()
            await room.poll()
            await hosts.sync()
            assert len(room.calls) == 2 and hosts.errors == {}
            assert hosts.on_machine(exam, 'z01')['rev'] == body['rev']
        run(go())

    def test_the_tick_hook_is_paced(self):
        clock, presence, reg, room, hosts, exam, _ = setup(now=START)

        async def go():
            await hosts.reconcile()
            assert len(room.calls) == 2
            room.files['z01'] = None                                 # sre del-exam by hand on the machine
            await room.poll()
            clock.now = START + XH.RECONCILE_INTERVAL - 1
            await hosts.reconcile()
            assert len(room.calls) == 2
            clock.now = START + XH.RECONCILE_INTERVAL
            await hosts.reconcile()
            assert room.made(2) == [('z01', 'PUT')]                  # the portal says what a machine holds
        run(go())

    def test_minutes_reach_the_machine_they_are_for(self):
        clock, presence, reg, room, hosts, exam, _ = setup(now=START)

        async def go():
            await hosts.sync()
            await reg.adjust(exam.id, None, 5, {'z02'})
            await hosts.sync()
            assert room.made(2) == [('z02', 'PUT')]
            assert room.calls[2][2]['end_before'] == X.iso_utc(END + 300) and room.calls[2][2]['duration'] == 65
            await reg.adjust(exam.id, None, 10)                      # everybody
            await hosts.sync()
            assert room.made(3) == [('z01', 'PUT'), ('z02', 'PUT')]
            assert room.files['z02']['end_before'] == X.iso_utc(END + 900)
        run(go())

    def test_a_refusal_is_kept_and_tried_again_later(self):
        clock, presence, reg, room, hosts, exam, _ = setup(now=START)
        room.files['z01'] = view_of({**XH.host_payload(exam, exam.hosts['z01'], ORIGIN), 'id': None, 'rev': None,
                                     'origin': None})                # sre set-exam by hand

        async def go():
            await room.poll()
            await hosts.sync()
            assert room.made() == [('z01', 'PUT'), ('z02', 'PUT')]
            assert hosts.errors == {(1, 'z01'): (409, "an exam set with sre set-exam is on this host")}
            rows = {r['name']: r for r in hosts.rows_of(exam, [])}
            assert rows['z01']['phase'] == 'conflict' and rows['z01']['error'].startswith('an exam set')
            assert rows['z01']['locked'] is False and rows['z02']['phase'] == 'starting' and rows['z02']['locked']
            await hosts.sync()
            assert len(room.calls) == 2                              # not before RETRY_DELAY
            clock.now = START + XH.RETRY_DELAY
            await hosts.sync()
            assert room.made(2) == [('z01', 'PUT')] and (1, 'z01') in hosts.errors
            room.files['z01'] = None                                 # del-exam there
            await room.poll()
            clock.now += XH.RETRY_DELAY
            await hosts.sync()
            assert room.files['z01']['id'] == '1' and hosts.errors == {}
        run(go())

    def test_machines_away_or_too_old(self):
        clock, presence, reg, room, hosts, exam, _ = setup(now=START)
        room.off.add('z01')
        room.old.add('z02')

        async def go():
            await room.poll()
            await hosts.sync()
            assert room.calls == []                                  # one does not answer, the other cannot take it
            assert hosts.errors[(1, 'z02')][0] == 404 and 'too old' in hosts.errors[(1, 'z02')][1]
            rows = {r['name']: r for r in hosts.rows_of(exam, [])}
            assert rows['z01']['reachable'] is False and rows['z01']['phase'] == 'pending' and rows['z01']['state'] == 'off'
            assert rows['z02']['phase'] == 'pending' and 'too old' in rows['z02']['error']
            # switched on by a student: the file comes at the next pass
            room.off.clear()
            await room.poll()
            await hosts.sync()
            assert room.made() == [('z01', 'PUT')]
        run(go())

    def test_the_release_closes_the_machines(self):
        """At end-before + ``host_release`` the exam leaves the machines by itself: closed,
        like the ones an instructor closes; until then the file stays (the end screen)."""
        clock, presence, reg, room, hosts, exam, _ = setup(now=START)

        async def go():
            await hosts.sync()
            clock.now = END + 599
            await hosts.sync()
            assert len(room.calls) == 2 and exam.hosts['z01'].closed_at is None
            clock.now = END + 600
            await hosts.sync()
            await settle(hosts)
            assert sorted(room.made(2)) == [('z01', 'DELETE'), ('z02', 'DELETE')]
            assert room.calls[2][2] == {'id': '1', 'origin': ORIGIN, 'close': '1'}
            assert room.files == {'z01': None, 'z02': None}
            z01 = exam.hosts['z01']
            assert z01.closed_at == END + 600 and z01.close_pending is False
            assert exam.host_phase(z01, clock.now) == 'closed' and room.pool.status['z01'].exam is None
            await hosts.sync()
            await settle(hosts)
            assert len(room.calls) == 4                              # for good
        run(go())

    def test_minutes_granted_during_the_delay_resume_the_exam(self):
        clock, presence, reg, room, hosts, exam, _ = setup(now=START)

        async def go():
            await hosts.sync()
            clock.now = END + 300                                    # the end screen, half the delay gone
            await reg.adjust(exam.id, None, 10, {'z01'})
            await hosts.sync()
            assert room.made(2) == [('z01', 'PUT')] and room.files['z01']['end_before'] == X.iso_utc(END + 600)
            clock.now = END + 600                                    # z02 is released, z01 runs again
            await hosts.sync()
            await settle(hosts)
            assert room.made(3) == [('z02', 'DELETE')]
            assert exam.hosts['z01'].closed_at is None and room.files['z01'] is not None
            clock.now = END + 1200
            await hosts.sync()
            await settle(hosts)
            assert room.made(4) == [('z01', 'DELETE')]
        run(go())

    def test_no_delay_releases_at_the_end(self):
        clock, presence, reg, room, hosts, exam, _ = setup(now=START, host_release=0)

        async def go():
            await hosts.sync()
            clock.now = END - 1
            await hosts.sync()
            assert len(room.calls) == 2
            clock.now = END
            await hosts.sync()
            await settle(hosts)
            assert sorted(room.made(2)) == [('z01', 'DELETE'), ('z02', 'DELETE')]
        run(go())

    def test_close_by_an_instructor_and_a_close_that_fails(self):
        clock, presence, reg, room, hosts, exam, _ = setup(now=START + 60)

        async def go():
            await hosts.sync()
            room.refusals['z01'] = (502, {'error': "1 project(s) of the exam could not be stopped"})
            await reg.close_hosts(exam.id, ['z01'])
            await hosts.sync()
            await settle(hosts)
            assert room.made(2) == [('z01', 'DELETE')] and room.files['z01'] is not None
            z01 = exam.hosts['z01']
            assert z01.close_pending is True and hosts.errors[(1, 'z01')][0] == 502
            row = hosts.rows_of(exam, [])[0]
            assert row['phase'] == 'closed' and row['closing'] is True and 'could not be stopped' in row['error']
            await hosts.sync()
            await settle(hosts)
            assert len(room.calls) == 3                              # after RETRY_DELAY only
            del room.refusals['z01']
            clock.now += XH.RETRY_DELAY
            await hosts.sync()
            await settle(hosts)
            assert room.files['z01'] is None and z01.close_pending is False and hosts.errors == {}
            assert room.files['z02'] is not None                     # the other machine goes on
        run(go())

    def test_a_close_of_a_machine_that_holds_nothing_is_done(self):
        clock, presence, reg, room, hosts, exam, _ = setup(now=START - 700)

        async def go():
            await reg.close_hosts(exam.id, ['z01'])                  # before the lock: no file there
            await hosts.sync()
            assert room.calls == [] and exam.hosts['z01'].close_pending is False
            room.off.add('z02')
            await room.poll()
            await reg.close_hosts(exam.id, ['z02'])
            await hosts.sync()
            assert exam.hosts['z02'].close_pending is True           # away: asked when it is back
        run(go())

    def test_a_machine_no_longer_wanted_loses_the_file_without_a_close(self):
        clock, presence, reg, room, hosts, exam, _ = setup(now=START)

        async def go():
            await hosts.sync()
            # unselected: the projects of the GUI there stay, as plain ones
            await reg.update(exam.id, X.parse_exam({'hosts': ['z02']}, cfg=CFG, now=START, current=exam))
            await hosts.sync()
            assert room.made(2) == [('z01', 'DELETE')] and room.calls[2][2] == {'id': '1', 'origin': ORIGIN}
            # the start postponed beyond the lock: the machine is given back until then
            await reg.update(exam.id, X.parse_exam({'start_after': START + 7200, 'end_before': END + 7200},
                                                   cfg=CFG, now=START, current=exam))
            await hosts.sync()
            assert room.made(3) == [('z02', 'DELETE')] and room.files == {'z01': None, 'z02': None}
            clock.now = START + 6600
            await hosts.sync()
            assert room.made(4) == [('z02', 'PUT')]
        run(go())

    def test_files_of_nobody(self):
        """An exam deleted while a machine was away: its file is removed when it does not run
        there, left (with one warning) when students are at work; the file of another portal
        and one set by hand are not the portal's."""
        clock, presence, reg, room, hosts, exam, _ = setup(now=START)
        payload = XH.host_payload(exam, exam.hosts['z01'], ORIGIN)

        async def go():
            await reg.delete(exam.id)
            room.files['z01'] = view_of({**payload, 'id': '7'})
            room.files['z02'] = {**view_of({**payload, 'id': '8'}), 'started_at': X.iso_utc(START - 60)}
            await room.poll()
            await hosts.sync()
            assert room.made() == [('z01', 'DELETE')] and room.calls[0][2] == {'id': '7', 'origin': ORIGIN}
            assert room.calls[0][3] == 'sre-web' and room.files['z02'] is not None
            await hosts.sync()
            assert len(room.calls) == 1
            clock.now = END + 1                                      # over: nobody works there any more
            await hosts.sync()
            assert room.made(1) == [('z02', 'DELETE')]
            room.files['z01'] = view_of({**payload, 'id': '9', 'origin': 'portal-b'})
            room.files['z02'] = view_of({**payload, 'id': None, 'rev': None, 'origin': None})
            await room.poll()
            await hosts.sync()
            assert len(room.calls) == 2
        run(go())

    def test_nothing_before_the_exams_are_loaded(self):
        """A portal starting while its database is down knows no exam: the machines must not
        look like they hold the exams of nobody."""
        clock, presence, reg, room, hosts, exam, _ = setup(now=START)
        payload = XH.host_payload(exam, exam.hosts['z01'], ORIGIN)

        async def go():
            room.files['z01'] = view_of({**payload, 'id': '7'})
            await room.poll()
            reg.loaded = False
            await hosts.sync()
            await hosts.note_request(ALICE)
            assert room.calls == [] and not hosts.ready()
            reg.loaded = True
            unstored = XH.ExamHosts(reg, room.pool, room, origin='', clock=clock)
            await unstored.sync()
            assert room.calls == [] and not unstored.ready()
        run(go())

    def test_the_exam_deleted(self):
        clock, presence, reg, room, hosts, exam, _ = setup(now=START)

        async def go():
            await hosts.sync()
            room.off.add('z02')
            await room.poll()
            await hosts.release(exam, close=True)
            await reg.delete(exam.id)
            await settle(hosts)
            assert room.made(2) == [('z01', 'DELETE')] and room.calls[2][2]['close'] == '1'
            # the machine that was away is cleaned when it is back (its exam did not start)
            room.off.clear()
            await room.poll()
            await hosts.sync()
            assert room.made(3) == [('z02', 'DELETE')] and 'close' not in room.calls[3][2]
        run(go())

    def test_students_logged_in_at_the_machines(self):
        """What a machine says of the sessions at its keyboard is believed for a student whose
        own request comes from that machine, and never by itself."""
        clock, presence, reg, room, hosts, exam, projects = setup(now=START - 100, audience={
            'logins': ['dave', 'prof'], 'groups': ['department:INFO1']})     # prof: an instructor the audience names
        presence.add(ALICE, '/projects', E.FakeWatcher())
        presence.add(CAROL, '/projects', E.FakeWatcher())
        presence.add(PROF, '/exams', E.FakeWatcher())

        async def go():
            # bob pre-started a web exam project, then sat down at z02
            await E.listed(reg, exam, 'bob', [E.row(DHCP, 'web1', owner='bob')])
            room.logged_in['z01'] = ['alice', 'carol', 'prof']       # INFO1, INFO2, an instructor
            room.logged_in['z02'] = ['dave', 'bob', 'erin']          # a login of the audience, INFO1 not connected, unknown
            await room.poll()
            await hosts.sync()
            await settle(hosts)
            # the pass believes no machine: nobody takes the exam there, nothing is closed
            assert {m.login: m.local for m in exam.members.values()} == {'bob': ''} and projects.closed == []
            assert hosts.sessions('z01') == ['alice', 'carol', 'prof']
            # what the machines claim: the students of the audience the portal can name, and no
            # instructor
            assert hosts.claims(exam) == {'alice': ['z01'], 'bob': ['z02'], 'dave': ['z02']}
            # a request of alice from elsewhere, from nowhere, from the other machine: nothing
            for address in (ELSEWHERE, '', None, 'z01', Z02):
                assert hosts.session_host(exam, 'alice', address) is None, address
                await hosts.note_request(ALICE, address)
            assert 'alice' not in exam.members
            assert hosts.session_host(exam, 'zoe', Z01) is None      # z01 reports no session of hers
            # her request from z01 itself: she takes the exam there
            assert hosts.session_host(exam, 'alice', Z01) == 'z01'
            await hosts.note_request(ALICE, Z01)
            assert exam.members['alice'].local == 'z01'
            # bob from z02 (its IPv4 address as an IPv6 socket tells it): his web project is closed
            await hosts.note_request(BOB, f'::ffff:{Z02}')
            await settle(hosts)
            assert exam.members['bob'].local == 'z02' and projects.closed == [(1, 'bob', [DHCP])]
            await hosts.note_request(PROF, Z01)
            await hosts.note_request(CAROL, Z01)
            assert 'prof' not in exam.members and 'carol' not in exam.members
            assert hosts.claims(exam) == {'dave': ['z02']}
            rows = {r['name']: r for r in hosts.rows_of(exam, [])}
            assert rows['z02']['sessions'] == ['bob', 'dave', 'erin']
        run(go())

    def test_a_machine_that_names_every_student_moves_nobody(self, caplog):
        """One machine of an exam that reports a session of every student took them all off the
        web site and closed their exam projects (finding A10 of the review of 2026-12-31)."""
        audience = ['alice', 'bob', 'dave', 'erin']
        people = dict(zip(audience, (ALICE, BOB, DAVE, ERIN)))
        clock, presence, reg, room, hosts, exam, projects = setup(now=START - 100, audience={'logins': audience})

        async def go():
            for n, login in enumerate(audience):        # each pre-started their exam project on the web site
                await E.listed(reg, exam, login, [E.row(DHCP, f'web{n}', owner=login)], address=f'10.1.0.{n + 1}')
            room.logged_in['z02'] = audience + ['prof']
            for again in range(3):
                await room.poll()
                clock.now += XH.RECONCILE_INTERVAL
                await hosts.sync()
                for n, login in enumerate(audience):    # their pages go on asking, from where they are
                    await hosts.note_request(people[login], f'10.1.0.{n + 1}')
            await settle(hosts)
            assert [(m.login, m.local, len(m.recorded())) for m in exam.members.values()] \
                == [(login, '', 1) for login in audience]
            assert projects.closed == []
            assert {exam.phase(m, clock.now) for m in exam.members.values()} == {X.PHASE_WAITING}    # as before
            assert hosts.claims(exam) == {login: ['z02'] for login in audience}
            # a student an instructor keeps on the web site: what a machine says of them is
            # shown, and written no more
            assert await hosts.place_on_web(exam, ['erin']) == ['erin']
            room.logged_in['z01'] = ['erin', 'alice']
            await room.poll()
            clock.now += XH.RECONCILE_INTERVAL
            await hosts.sync()
            assert hosts.claims(exam)['erin'] == ['z01', 'z02']
            # the exam deleted: what was said of it is forgotten
            assert any(key[0] == 'claim' for key in hosts._warned)
            await hosts.release(exam, False)
            assert not any(key[0] == 'claim' for key in hosts._warned)
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            run(go())
        lines = [r.getMessage() for r in caplog.records if 'reports a session' in r.getMessage()]
        assert lines == [f"exam 1: the machine z02 reports a session of {login}; no request of theirs came from it "
                         f"(the machine: 10.0.0.2; their last address: 10.1.0.{n + 1}): nothing changes until an "
                         "instructor says where they take the exam" for n, login in enumerate(audience)] + [
            "exam 1: the machine z01 reports a session of alice; no request of theirs came from it (the machine: "
            "10.0.0.1; their last address: 10.1.0.1): nothing changes until an instructor says where they take "
            "the exam"]                                             # once each, and none for erin at z01

    def test_an_instructor_says_where_a_student_takes_the_exam(self):
        clock, presence, reg, room, hosts, exam, projects = setup(now=START - 100, audience={
            'logins': ['alice', 'bob', 'dave', 'erin', 'zoe']})

        async def go():
            web1 = [E.row(DHCP, 'web1', owner='alice')]
            await E.listed(reg, exam, 'alice', web1)
            room.logged_in['z01'] = ['alice', 'bob', 'dave']
            room.logged_in['z02'] = ['bob', 'erin']
            await room.poll()
            await hosts.sync()
            await hosts.note_request(DAVE, Z01)                     # the browser of dave is at z01
            assert exam.members['dave'].local == 'z01'
            clock.now = START + 10                                  # the clock of alice runs on the web site
            await E.listed(reg, exam, 'alice', web1)
            a = exam.members['alice']
            assert a.started_at == START + 10
            await hosts.note_request(ALICE, Z01)                    # by itself, that never moves her
            assert a.local == '' and projects.closed == []
            assert hosts.claims(exam) == {'alice': ['z01'], 'bob': ['z01', 'z02'], 'erin': ['z02']}
            # at the machine: the one machine that claims them, whatever their clock; bob has two,
            # zoe none; dave is at his already
            assert await hosts.place_at_machine(exam, {'alice', 'bob', 'dave', 'zoe'}) == (['alice'], ['bob', 'zoe'])
            await settle(hosts)
            assert (a.local, a.web, exam.phase(a, clock.now)) == ('z01', False, X.PHASE_LOCAL)
            assert projects.closed == [(1, 'alice', [DHCP])]        # her web exam project is closed
            assert 'bob' not in exam.members and 'zoe' not in exam.members
            assert exam.members['dave'].local == 'z01'
            # on the web site: erin, whom z02 claims, and alice back from z01
            assert await hosts.place_on_web(exam, ['erin', 'alice']) == ['alice', 'erin']
            assert await hosts.place_on_web(exam, ['erin']) == []   # said already
            e = exam.members['erin']
            assert (a.local, a.web, e.local, e.web) == ('', True, '', True)
            assert exam.phase(a, clock.now) == X.PHASE_ACTIVE and exam.phase(e, clock.now) == X.PHASE_STARTING
            # their own requests from the machines no longer move them, and no pass does
            await hosts.note_request(ERIN, Z02)
            await hosts.note_request(ALICE, Z01)
            clock.now += XH.RECONCILE_INTERVAL
            await hosts.sync()
            assert (a.local, e.local) == ('', '')
            assert hosts.claims(exam) == {'alice': ['z01'], 'bob': ['z01', 'z02'], 'erin': ['z02']}     # still told
            # until an instructor says the machine
            assert await hosts.place_at_machine(exam, ['erin']) == (['erin'], [])
            assert (e.local, e.web) == ('z02', False)
            # a machine the exam is closed on claims nobody
            await reg.close_hosts(exam.id, ['z02'], now=clock.now)
            assert hosts.claims(exam) == {'alice': ['z01'], 'bob': ['z01']}
            assert await hosts.place_at_machine(exam, ['bob']) == (['bob'], [])
            assert exam.members['bob'].local == 'z01'
        run(go())

    def test_a_student_at_a_machine_whom_other_machines_claim(self):
        """An instructor's word moves a student from their machine to the one other machine that
        claims them; one that two other machines claim stays where they are, and is named."""
        clock, presence, reg, room, hosts, exam, projects = setup(
            now=START - 100, names=('z01', 'z02', 'z03'), hosts=['z01', 'z02', 'z03'], audience={'logins': ['dave', 'erin']})

        async def go():
            room.logged_in['z01'] = ['dave', 'erin']
            await room.poll()
            await hosts.sync()
            await hosts.note_request(DAVE, Z01)
            await hosts.note_request(ERIN, Z01)
            assert (exam.members['dave'].local, exam.members['erin'].local) == ('z01', 'z01')
            # at their machine, claimed by no other: nothing to do, nobody to name
            assert hosts.claims(exam) == {} and await hosts.place_at_machine(exam, ['dave', 'erin']) == ([], [])
            room.logged_in['z02'] = ['dave', 'erin']
            room.logged_in['z03'] = ['dave']
            await room.poll()
            assert hosts.claims(exam) == {'dave': ['z02', 'z03'], 'erin': ['z02']}
            assert await hosts.place_at_machine(exam, ['dave', 'erin']) == (['erin'], ['dave'])
            assert (exam.members['dave'].local, exam.members['erin'].local) == ('z01', 'z02')
            assert projects.closed == []                            # they had no project on the web site
        run(go())

    def test_a_student_who_moved_while_an_instructor_decided(self, monkeypatch):
        """Between the claims read and the student placed, other requests are served: a student
        who got to the machine by a request of their own is neither moved nor named; one whose
        machine was closed meanwhile is named."""
        clock, presence, reg, room, hosts, exam, projects = setup(now=START - 100, audience={
            'logins': ['alice', 'bob']})
        placing = hosts.mark_local

        async def go():
            room.logged_in['z01'] = ['alice']
            room.logged_in['z02'] = ['bob']
            await room.poll()
            await hosts.sync()

            async def meanwhile(exam, login, host, now=None, *, decided=False):
                if login == 'alice':
                    await placing(exam, login, host, now)           # her own request from z01 got there first
                else:
                    await reg.close_hosts(exam.id, [host], now=clock.now)
                return await placing(exam, login, host, now, decided=decided)
            monkeypatch.setattr(hosts, 'mark_local', meanwhile)
            assert await hosts.place_at_machine(exam, ['alice', 'bob']) == ([], ['bob'])
            assert exam.members['alice'].local == 'z01' and 'bob' not in exam.members
        run(go())

    def test_the_pass_asks_for_the_addresses_of_the_machines(self):
        """The names of the machines of the exams are resolved beside the passes, and no other."""
        clock, presence, reg = E.registry(now=START - 700)
        room = Room(('z01', 'z02', 'z03'))
        hosts = XH.ExamHosts(reg, room.pool, room, origin=ORIGIN, exam_projects=FakeProjects(), clock=clock)

        async def go():
            await room.poll()
            await hosts.sync()
            assert room.asked == [] and room.pool._resolving is None         # no exam: no name is asked
            exam = await reg.create(PROF, spec())                            # on z01 and z02
            assert room.pool.addresses_of('z01') == frozenset() and not room.pool.at_host('z01', Z01)
            await hosts.sync()
            await room.pool._resolving
            assert sorted(room.asked) == ['z01', 'z02']                      # z03 is the machine of no exam
            assert room.pool.addresses_of('z01') == {ip(Z01)} and room.pool.at_host('z02', Z02)
            clock.now += XH.RECONCILE_INTERVAL
            await hosts.sync()
            assert len(room.asked) == 2                                      # known for five minutes
            # a machine the exam is closed on is asked no more
            await reg.close_hosts(exam.id, ['z02'], now=clock.now)
            room.pool._resolve_at.clear()
            clock.now += XH.RECONCILE_INTERVAL
            await hosts.sync()
            await room.pool._resolving
            assert room.asked[2:] == ['z01']
        run(go())

    def test_no_student_is_local_before_the_lock(self):
        clock, presence, reg, room, hosts, exam, _ = setup(now=START - 700, audience={'logins': ['alice']})

        async def go():
            room.logged_in['z01'] = ['alice']
            await room.poll()
            await hosts.sync()
            await hosts.note_request(ALICE, Z01)
            assert exam.members == {} and hosts.claims(exam) == {}
        run(go())

    def test_rows_of_the_machines_table(self):
        clock, presence, reg, room, hosts, exam, _ = setup(now=START + 30)

        async def go():
            await hosts.sync()
            room.files['z01'] = {**room.files['z01'], 'pre_started': True, 'started_at': X.iso_utc(START + 20)}
            room.logged_in['z01'] = ['alice']
            await room.poll()
            await reg.adjust(exam.id, None, 5, {'z01'})
            listing = [dict(E.row(DHCP, 'local1', host='z01'), managed=False),
                       dict(E.row(DHCP, 'web1', host='z01', owner='bob'), managed=True),
                       dict(E.row(SSH, 'other', host='z01'), managed=False),
                       dict(E.row(DHCP, 'local2', host='a01'), managed=False)]
            rows = hosts.rows_of(exam, listing)
            assert [r['name'] for r in rows] == ['z01', 'z02']
            assert rows[0] == {'name': 'z01', 'state': 'exam', 'reachable': True, 'sessions': ['alice'],
                               'phase': 'active', 'locked': True, 'pre_started': True, 'started_at': START + 20,
                               'end_at': START + 20 + 3900, 'release_at': END + 900, 'extra_minutes': 5,
                               'ended_at': None, 'closed_at': None, 'closing': False, 'error': '',
                               'projects': [{'host': 'z01', 'rln': 'local1', 'lab': DHCP, 'owner': 'alice',
                                             'started_at': '20261104100000'}], 'web_projects': 0}
            assert rows[1]['phase'] == 'starting' and rows[1]['projects'] == [] and rows[1]['end_at'] == END
            # a machine the pool no longer has
            await reg.update(exam.id, X.parse_exam({'hosts': ['z01', 'gone']}, cfg=CFG, now=clock.now, current=exam))
            gone = hosts.rows_of(exam, [])[0]
            assert gone['name'] == 'gone' and gone['state'] is None and gone['phase'] == 'pending'
        run(go())


class TestAddressesOfAHost:
    """``Pool.addresses_of``: the addresses of a host are those the portal itself finds for the
    host name of its URL, never what the host says."""

    @staticmethod
    def pool(answers=None, **urls):
        asked = []

        async def resolver(hostname):
            asked.append(hostname)
            answer = (answers or {}).get(hostname, [])
            if isinstance(answer, Exception):
                raise answer
            return list(answer)
        return Pool([HostConfig(name=n, url=u, token=P.TOKEN) for n, u in urls.items()], M.FakeSession(),
                    resolver=resolver), asked

    @staticmethod
    async def want(pool, names, now):
        pool.want_addresses(names, now=now)
        if pool._resolving is not None:
            await pool._resolving

    def test_the_host_of_a_url(self):
        for url, host in (('https://z01.example:8451/x', 'z01.example'), ('http://Z01', 'z01'),
                          ('http://[2001:db8::7]:8451', '2001:db8::7'), ('http://192.0.2.7', '192.0.2.7'),
                          ('', ''), (None, ''), ('z01', ''), ('http://[bad', '')):
            assert POOL.url_host(url) == host, url
        for value, address in (('192.0.2.7', '192.0.2.7'), (' 192.0.2.7 ', '192.0.2.7'), ('::ffff:192.0.2.7', '192.0.2.7'),
                               ('2001:db8:0:0::7', '2001:db8::7'), ('fe80::1%eth0', 'fe80::1')):
            assert POOL.as_address(value) == ip(address), value
        for value in ('', None, 'z01', '192.0.2.7:8451', '192.0.2.300', 7):
            assert POOL.as_address(value) is None, value

    def test_an_address_written_in_the_url(self):
        pool, asked = self.pool(a01='https://192.0.2.7:8451', a02='http://[2001:db8::7]:8451',
                                a03='https://a03.example:8451')

        async def go():
            assert pool.addresses_of('a01') == {ip('192.0.2.7')} and pool.addresses_of('a02') == {ip('2001:db8::7')}
            assert pool.addresses_of('a03') == frozenset() and pool.addresses_of('nobody') == frozenset()
            for address, there in (('192.0.2.7', True), ('::ffff:192.0.2.7', True), ('::ffff:c000:207', True),
                                   ('192.0.2.8', False), ('2001:db8::7', False), ('', False), (None, False),
                                   ('a01', False), ('192.0.2.7:8451', False)):
                assert pool.at_host('a01', address) is there, address
            assert pool.at_host('a02', '2001:db8:0:0::7') and pool.at_host('a02', '2001:db8::7%eth0')
            assert not pool.at_host('a02', '192.0.2.7') and not pool.at_host('nobody', '192.0.2.7')
            await self.want(pool, ['a01', 'a02'], 0.0)
            await self.want(pool, ['a01', 'a02'], 10 * POOL.ADDRESS_TTL)
            assert asked == [] and pool._resolving is None          # an address is asked of nobody
        run(go())

    def test_a_name_is_asked_when_somebody_needs_it(self, caplog):
        pool, asked = self.pool({'z01.example': ['192.0.2.1', '2001:db8::1', 'nonsense', '::ffff:192.0.2.2']},
                                z01='https://z01.example:8451', z02='https://z02.example:8451')

        async def go():
            assert asked == [] and pool.addresses_of('z01') == frozenset() and not pool.at_host('z01', '192.0.2.1')
            pool.want_addresses(['z01', 'nobody'], now=1000.0)
            pool.want_addresses(['z01', 'z02'], now=1000.0)         # one round at a time
            await pool._resolving
            assert asked == ['z01.example']
            assert pool.addresses_of('z01') == {ip('192.0.2.1'), ip('2001:db8::1'), ip('192.0.2.2')}
            assert pool.at_host('z01', '192.0.2.2') and pool.at_host('z01', '2001:db8::1')
            assert not pool.at_host('z02', '192.0.2.1')
            await self.want(pool, ['z01'], 1000.0 + POOL.ADDRESS_TTL - 1)
            assert asked == ['z01.example']                         # known for five minutes
            await self.want(pool, ['z01'], 1000.0 + POOL.ADDRESS_TTL)
            assert asked == ['z01.example'] * 2
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            run(go())
        # what was found is written when it changes: once here, though the name was asked twice
        assert [r.getMessage() for r in caplog.records if ' is ' in r.getMessage()] == [
            'host z01: z01.example is 192.0.2.1, 192.0.2.2, 2001:db8::1']

    def test_two_names_at_a_time(self):
        """A round asks ``ADDRESS_THREADS`` names at a time: a room of machines whose resolver
        is slow does not start a call for each of them at once."""
        names = [f'z{n:02d}' for n in range(1, 8)]
        pool, _ = self.pool(**{n: f'https://{n}.example' for n in names})
        at_once, most, calls = 0, 0, []

        async def slow(hostname):
            nonlocal at_once, most
            calls.append(hostname)
            at_once += 1
            most = max(most, at_once)
            await asyncio.sleep(0.01)
            at_once -= 1
            return ['192.0.2.1']
        pool.resolver = slow

        async def go():
            await pool.resolve_addresses(names + names)             # a name given twice is asked once
            assert most == POOL.ADDRESS_THREADS == 2 and sorted(calls) == [f'{n}.example' for n in names]
            assert all(pool.at_host(n, '192.0.2.1') for n in names)
        run(go())

    def test_a_resolver_that_fails_keeps_what_it_knew(self, caplog):
        answers = {'z01.example': ['192.0.2.1']}
        pool, asked = self.pool(answers, z01='https://z01.example:8451', z02='https://z02.example')
        retry, ttl = POOL.ADDRESS_RETRY, POOL.ADDRESS_TTL

        async def go():
            await pool.resolve_addresses(['z01', 'z02'], now=0.0)   # z02 has no address
            assert pool.addresses_of('z01') == {ip('192.0.2.1')} and pool.addresses_of('z02') == frozenset()
            answers['z01.example'] = OSError('the resolver does not answer')
            counts = []
            for now in (retry - 1, retry, ttl, ttl + retry - 1, ttl + retry):
                await self.want(pool, ['z01', 'z02'], now)
                counts.append((asked.count('z01.example'), asked.count('z02.example')))
            # a name without address is asked again 30 s later, the others five minutes later
            assert counts == [(1, 1), (1, 2), (2, 3), (2, 3), (3, 4)]
            assert pool.addresses_of('z01') == {ip('192.0.2.1')} and pool.at_host('z01', '192.0.2.1')
            answers['z01.example'] = ['192.0.2.9']
            await self.want(pool, ['z01'], ttl + 2 * retry)
            assert pool.addresses_of('z01') == {ip('192.0.2.9')} and not pool.at_host('z01', '192.0.2.1')
            # a name that answered and fails again later is told again
            answers['z01.example'] = []
            await self.want(pool, ['z01'], 2 * ttl + 2 * retry)
            await self.want(pool, ['z01'], 2 * ttl + 3 * retry)
            assert pool.addresses_of('z01') == {ip('192.0.2.9')}
        with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
            run(go())
        assert [r.getMessage() for r in caplog.records if 'gives no address' in r.getMessage()] == [
            "host z02: the name 'z02.example' of its URL gives no address (no address)",
            "host z01: the name 'z01.example' of its URL gives no address (the resolver does not answer): "
            "its addresses of before are kept",
            "host z01: the name 'z01.example' of its URL gives no address (no address): its addresses of before "
            "are kept"]                                             # once per failure that lasts

    def test_a_host_registered_again_forgets_its_addresses(self):
        pool, asked = self.pool({'b02.example': ['192.0.2.2'], 'b02.other': ['192.0.2.3']})
        pool.add_host(HostConfig(name='b02', url='https://b02.example', token=P.TOKEN))

        async def go():
            await pool.resolve_addresses(['b02', 'nobody'])
            assert pool.at_host('b02', '192.0.2.2')
            pool.add_host(HostConfig(name='b02', url='https://b02.other', token=P.TOKEN))     # the name, another URL
            assert pool.addresses_of('b02') == frozenset()
            # a round that ends once the host was replaced says nothing of the new one
            asking, gate = asyncio.Event(), asyncio.Event()

            async def slow(hostname):
                asking.set()
                await gate.wait()
                return ['192.0.2.99']
            pool.resolver = slow
            task = asyncio.ensure_future(pool.resolve_addresses(['b02']))
            await asking.wait()
            pool.add_host(HostConfig(name='b02', url='https://192.0.2.50', token=P.TOKEN))
            gate.set()
            await task
            assert pool.addresses_of('b02') == {ip('192.0.2.50')}
            pool.remove_host('b02')
            assert pool.addresses_of('b02') == frozenset() and not pool.at_host('b02', '192.0.2.50')
        run(go())

    def test_the_resolver_of_the_machine(self, monkeypatch):
        threads = []

        def answers(hostname):
            threads.append(threading.current_thread().name)
            return {'z01.example': ['192.0.2.1']}.get(hostname, [])
        monkeypatch.setattr(POOL, 'system_addresses', answers)
        pool = Pool([HostConfig(name='z01', url='https://z01.example:8451', token=P.TOKEN)], M.FakeSession())

        async def go():
            await pool.resolve_addresses(['z01'])
            assert pool.at_host('z01', '192.0.2.1')
            # in threads of its own: a resolver that does not answer holds nothing else of the portal
            assert threads and all(name.startswith('sre-web-resolve') for name in threads)
            await pool.stop()
            assert pool._resolve_threads is None
        run(go())
        monkeypatch.undo()
        found = POOL.system_addresses('localhost')                  # the real one, on a name every machine knows
        assert found and all(POOL.as_address(a).is_loopback for a in found)


class TestPool:
    def test_the_exam_file_of_a_status_is_coerced(self):
        assert host_exam_fields(None) is None and host_exam_fields('x') is None
        fields = host_exam_fields({'id': '12', 'title': 'Partiel', 'rev': 'r1', 'origin': 'o',
                                   'start_after': '2023-11-14T23:13:20+00:00', 'end_before': 'x', 'duration': 90,
                                   'pre_started': 1, 'started_at': '2023-11-14T23:13:25+00:00', 'ended_at': None,
                                   'labs': [['a', None]]})
        assert fields == {'id': '12', 'title': 'Partiel', 'rev': 'r1', 'origin': 'o', 'start_after': START,
                          'end_before': None, 'duration': 90, 'pre_started': False, 'started_at': START + 5,
                          'ended_at': None}
        hand_set = host_exam_fields({'id': None, 'start_after': '2023-11-14T23:13:20', 'duration': 'x'})
        assert hand_set['id'] is None and hand_set['start_after'] is None and hand_set['duration'] is None
        assert status_from_json(M.up()).exam is None and status_from_json(M.up()).exam_known is False
        st = status_from_json(M.up(exam=None))
        assert st.exam is None and st.exam_known is True
        assert status_from_json(M.up(exam={'id': 3})).exam['id'] is None

    def test_a_machine_kept_for_an_exam_takes_no_project(self):
        room = Room()

        async def go():
            await room.poll()
            assert room.pool.pick(ALICE)[0].name == 'z01'
            room.pool.exam_hold = lambda name: name == 'z01'
            assert room.pool.pick(ALICE)[0].name == 'z02'
            with pytest.raises(PoolError) as e:
                room.pool.pick(PROF, 'z01')
            assert e.value.status == 503
            rows = {r['name']: r for r in room.pool.summary()}
            assert rows['z01']['exam_hold'] is True and rows['z02']['exam_hold'] is False
            assert 'polled_at' not in rows['z01'] and rows['z01']['exam'] is None
            # the session of a user at that machine does not override it either
            room.logged_in['z01'] = ['alice']
            await room.poll()
            assert room.pool.pick(ALICE)[0].name == 'z02'
            room.pool.exam_hold = lambda name: True
            with pytest.raises(PoolError):
                room.pool.pick(ALICE)
        run(go())

    def test_the_answer_of_the_agent_beats_an_older_status(self):
        room = Room()
        view = view_of(XH.host_payload(run_exam(), X.ExamHost('z01'), ORIGIN))

        async def go():
            await room.poll()
            room.pool.note_exam('z01', view)
            status = room.pool.status['z01']
            assert status.exam['id'] == '1' and status.exam_mode is True and room.pool.state_of('z01') == 'exam'
            # a status asked before the answer (still on its way) says "no exam": not believed
            room.pool.runtime['z01'].exam_told = time.monotonic() + 60
            await room.poll()
            assert room.pool.status['z01'].exam['id'] == '1' and room.pool.state_of('z01') == 'exam'
            # one asked after it tells
            room.pool.runtime['z01'].exam_told = time.monotonic() - 1
            await room.poll()
            assert room.pool.status['z01'].exam is None and room.pool.runtime['z01'].exam_told is None
            room.pool.note_exam('nope', view)                        # a host removed meanwhile
        run(go())

    def test_the_policy_leaves_a_kept_machine_on_and_out_of_the_capacity(self):
        def host(name, **over):
            base = dict(name=name, state='up', projects=0, max_projects=5, can_wake=True, enabled=True, power=True,
                        power_off_allowed=True, next_wake_at=0, idle_for=10_000, drain=False, power_off_pending=False)
            return HostView(**{**base, **over})

        cfg = PoolConfig(idle_host_timeout=600, spare_projects=0, min_hosts_up=0)
        assert poweroff_plan([host('z01'), host('z02', held=True)], cfg, active=False) == ['z01']
        assert poweroff_plan([host('z02', held=True)], cfg, active=False) == []
        assert poweroff_plan([host('z02', held=True, drain=True)], cfg, active=False) == ['z02']   # asked by hand
        hosts = [host('z01'), host('z02', held=True), host('z03', state='waking', held=True)]
        assert spare_capacity(hosts) == 5 and awake_count(hosts) == 1


def run_exam():
    clock, presence, reg = E.registry()
    return run(reg.create(PROF, spec()))


# ---------------------------------------------------------------------------------------------
# through the portal, a real agent behind
# ---------------------------------------------------------------------------------------------

PROF_H = P.who('prof', groups=P.TEACHERS)
ALICE_H = P.who('alice', group='INFO1')
BOB_H = P.who('bob', group='INFO1')


def exam_file(h):
    return h.pub / params.exam_json_name


def stored(h) -> dict:
    return json.loads(exam_file(h).read_text())


def body(**over) -> dict:
    data = {'title': 'Partiel', 'audience': {'groups': ['INFO1']}, 'labs': [DHCP], 'duration': 60,
            'end_before': time.time() + 7200, 'hosts': ['a01']}
    data.update(over)
    return data


async def until(condition, timeout=10.0):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "condition not met in time"
        await asyncio.sleep(0.05)


async def machines(h, exam_id) -> dict:
    status, detail = await E.api(h, 'GET', f'/api/exams/{exam_id}', PROF_H)
    assert status == 200, detail
    return {row['name']: row for row in detail['machines']}


def local_session(login):
    """``loginctl`` as the agent runs it: one local session of *login*."""
    return lambda argv, **kw: subprocess.CompletedProcess(
        argv, 0, f"     2 1000 {login} seat0 tty2\n" if argv[1] == 'list-sessions'
        else f"Name={login}\nSeat=seat0\nTTY=tty2\nClass=user\nRemote=no\nUser=1000\n", '')


class TestThroughThePortal:
    def test_an_exam_on_a_machine(self, tmp_path):
        """Created without a start time: the agent writes ``exam.json`` at once, the host
        leaves the pool; minutes, End now and Close per machine change the file, then remove
        it."""
        async def go():
            async with E.harness(tmp_path, E.FakeExamsServer()) as h:
                local = start_by_hand(h, lab=DHCP, login='carol')    # the project of the Qt GUI of a student there
                end = time.time() + 7200
                status, exam = await E.api(h, 'POST', '/api/exams', PROF_H, body(end_before=end))
                assert status == 201 and exam['hosts'] == ['a01'] and exam['host_release'] == 10
                data = stored(h)
                marker = data[params.exam_web]
                assert marker[params.exam_web_id] == str(exam['id']) and marker[params.exam_web_title] == 'Partiel'
                assert marker[params.exam_web_origin] == h.portal.exam_store.origin()
                assert data[params.exam_labs] == [[DHCP, None]] and data[params.exam_duration] == 60
                assert params.exam_start_after not in data and data[params.exam_record_sessions] is True
                await h.portal.pool.refresh()
                assert h.portal.pool.state_of('a01') == 'exam' and h.portal.pool.held_for_exam('a01')
                rows = await machines(h, exam['id'])
                assert rows['a01']['locked'] is True and rows['a01']['phase'] == 'starting'
                assert rows['a01']['state'] == 'exam' and abs(rows['a01']['release_at'] - (end + 600)) < 1
                assert (await E.api(h, 'GET', '/api/exams', PROF_H))[1]['exams'][0]['hosts'] == ['a01']
                # five more minutes for that machine: its file follows
                before = data[params.exam_end_before]
                status, _ = await E.api(h, 'POST', f"/api/exams/{exam['id']}/adjust", PROF_H,
                                        {'hosts': ['a01'], 'extra_minutes': 5})
                assert status == 200
                data = stored(h)
                assert data[params.exam_duration] == 65 and data[params.exam_end_before] > before
                assert (await machines(h, exam['id']))['a01']['extra_minutes'] == 5
                # the GUI started the exam there (sre start-exam stamps the file in place): the
                # machine is active, its clock and its project shown
                started = time.time()
                data[params.exam_started_at] = datetime.fromtimestamp(started).isoformat()
                exam_file(h).write_text(json.dumps(data, indent=4))
                await h.portal.pool.refresh()
                row = (await machines(h, exam['id']))['a01']
                assert row['phase'] == 'active' and abs(row['started_at'] - started) < 2
                assert abs(row['end_at'] - (started + 65 * 60)) < 2
                assert [(p['rln'], p['owner'], p['lab']) for p in row['projects']] == [(local, 'carol', DHCP)]
                # End now for the machine: the end-before time of its file is now, its clock kept
                status, _ = await E.api(h, 'POST', f"/api/exams/{exam['id']}/end", PROF_H, {'hosts': ['a01']})
                assert status == 200
                ended = stored(h)
                assert ended[params.exam_end_before] < before and ended[params.exam_started_at] == data[params.exam_started_at]
                assert (await machines(h, exam['id']))['a01']['phase'] == 'ended'
                assert exam_file(h).exists() and (h.pub / 'projects' / local).is_dir()    # the end screen stays
                # closed: the file goes, for good
                status, answer = await E.api(h, 'POST', f"/api/exams/{exam['id']}/close-projects", PROF_H,
                                             {'hosts': ['a01']})
                assert status == 200 and answer['machines'] == ['a01'] and answer['closing'] is None
                await until(lambda: not exam_file(h).exists())
                await until(lambda: not h.portal.exams.get(exam['id']).hosts['a01'].close_pending)
                assert not (h.pub / 'projects' / local).exists()             # stopped by the agent, then the file
                row = (await machines(h, exam['id']))['a01']
                assert row['phase'] == 'closed' and row['closing'] is False and row['locked'] is False
                status, answer = await E.api(h, 'POST', f"/api/exams/{exam['id']}/adjust", PROF_H,
                                             {'hosts': ['a01'], 'extra_minutes': 5})
                assert status == 400 and 'closed on the machine a01' in answer['error']
                await h.portal.exam_hosts.sync()
                assert not exam_file(h).exists() and not h.portal.pool.held_for_exam('a01')
                lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
                edits = [(l.get('action'), l.get('hosts')) for l in lines if l.get('event') == 'exam_edit']
                assert edits == [('create', '1'), ('adjust', '1'), ('end', '1'), ('close', '1'), ('adjust', None)]
        run(go())

    def test_refusals(self, tmp_path):
        async def go():
            async with E.harness(tmp_path, E.FakeExamsServer()) as h:
                status, answer = await E.api(h, 'POST', '/api/exams', PROF_H, body(hosts=['a09']))
                assert status == 400 and "unknown machine 'a09'" in answer['error']
                status, answer = await E.api(h, 'POST', '/api/exams', PROF_H, body(end_before=None))
                assert status == 400 and 'end time is required when machines' in answer['error']
                start = time.time() + 3600
                status, first = await E.api(h, 'POST', '/api/exams', PROF_H,
                                            body(title='First', start_after=start, end_before=start + 3600))
                assert status == 201 and not exam_file(h).exists()          # an hour before its start
                # the same machine in the same hours
                status, answer = await E.api(h, 'POST', '/api/exams', PROF_H,
                                             body(start_after=start + 600, end_before=start + 1800))
                assert status == 409 and 'the machine a01 is taken by the exam «First»' in answer['error']
                status, second = await E.api(h, 'POST', '/api/exams', PROF_H,
                                             body(title='Second', hosts=[], start_after=start, end_before=start + 3600))
                assert status == 201
                status, answer = await E.api(h, 'PUT', f"/api/exams/{second['id']}", PROF_H, {'hosts': ['a01']})
                assert status == 409
                status, answer = await E.api(h, 'PUT', f"/api/exams/{first['id']}", PROF_H, {'title': 'Renamed'})
                assert status == 200 and answer['hosts'] == ['a01']         # not its own rival
                # the selections
                for selection, fragment in (({'hosts': ['a09']}, 'not a machine of this exam'),
                                            ({'hosts': 'a01'}, 'machine names'), ({}, 'select')):
                    status, answer = await E.api(h, 'POST', f"/api/exams/{first['id']}/end", PROF_H,
                                                 {**selection, 'x': 1})
                    assert status == 400 and fragment in answer['error'], answer
                status, answer = await E.api(h, 'POST', f"/api/exams/{first['id']}/labs", PROF_H,
                                             {'hosts': ['a01'], 'labs': [SSH]})
                assert status == 400 and 'not for a machine' in answer['error']
                assert (await E.api(h, 'POST', f"/api/exams/{first['id']}/end", BOB_H, {'hosts': ['a01']}))[0] == 403
        run(go())

    def test_start_now_edit_and_delete(self, tmp_path):
        async def go():
            async with E.harness(tmp_path, E.FakeExamsServer()) as h:
                start = time.time() + 3600
                status, exam = await E.api(h, 'POST', '/api/exams', PROF_H,
                                           body(start_after=start, end_before=start + 3600, host_lead=5))
                assert status == 201 and exam['lock_at'] == pytest.approx(start - 300) and not exam_file(h).exists()
                assert not h.portal.pool.held_for_exam('a01')       # an hour ahead: still a host of the pool
                # Start now: locked at once
                status, _ = await E.api(h, 'PUT', f"/api/exams/{exam['id']}", PROF_H, {'start_after': time.time()})
                assert status == 200 and params.exam_start_after in stored(h)
                assert h.portal.pool.held_for_exam('a01')
                # a lab added for everybody: the file of the machine too
                status, _ = await E.api(h, 'POST', f"/api/exams/{exam['id']}/labs", PROF_H,
                                        {'all': True, 'labs': [DHCP, SSH]})
                assert status == 200 and stored(h)[params.exam_labs] == [[DHCP, None], [SSH, None]]
                # the machine unselected: given back
                status, _ = await E.api(h, 'PUT', f"/api/exams/{exam['id']}", PROF_H, {'hosts': []})
                assert status == 200
                await until(lambda: not exam_file(h).exists())
                status, _ = await E.api(h, 'PUT', f"/api/exams/{exam['id']}", PROF_H, {'hosts': ['a01']})
                assert status == 200 and exam_file(h).exists()
                # deleted with its projects closed: the file goes with it
                status, answer = await E.api(h, 'DELETE', f"/api/exams/{exam['id']}?close=1", PROF_H)
                assert status == 200
                await until(lambda: not exam_file(h).exists())
                assert not h.portal.pool.held_for_exam('a01')
        run(go())

    def test_the_release_removes_the_file_by_itself(self, tmp_path):
        async def go():
            async with E.harness(tmp_path, E.FakeExamsServer()) as h:
                status, exam = await E.api(h, 'POST', '/api/exams', PROF_H,
                                           body(end_before=time.time() + 2, host_release=0.05, audience={}))
                assert status == 201 and exam_file(h).exists() and exam['members'] == 0
                await asyncio.sleep(2.1)
                await h.portal.exam_hosts.sync()
                assert exam_file(h).exists()                         # over, the end screen: 3 s of delay
                await asyncio.sleep(3.1)
                await h.portal.exam_hosts.sync()
                await until(lambda: not exam_file(h).exists())
                record = h.portal.exams.get(exam['id']).hosts['a01']
                assert record.closed_at is not None
                assert (await E.api(h, 'GET', '/api/exams', PROF_H))[1]['exams'][0]['status'] == 'past'
        run(go())

    def test_a_student_at_the_machine_takes_the_exam_there(self, tmp_path):
        async def go():
            async with E.harness(tmp_path, E.FakeExamsServer(), agent_over={'occupied_check': 'sessions'}) as h:
                h.agent.run_command = local_session('alice')
                h.agent._occupancy = None
                status, exam = await E.api(h, 'POST', '/api/exams', PROF_H, body())
                assert status == 201
                await h.portal.pool.refresh()
                assert h.portal.pool.status['a01'].occupied_by == ['session:alice']
                status, data = await E.api(h, 'GET', '/api/exam', ALICE_H)
                assert status == 200 and data['exam']['phase'] == 'local' and data['exam']['local_host'] == 'a01'
                assert (await E.api(h, 'GET', '/api/projects', ALICE_H))[1] == []
                resp = await h.client.post('/api/projects', json={'lab': DHCP}, headers={**ALICE_H, **P.CSRF})
                assert resp.status == 403
                assert (await resp.json())['error'] == "you take this exam on the workstation a01"
                # bob, elsewhere, takes it on the web site: the usual phase, no project on that machine
                status, data = await E.api(h, 'GET', '/api/exam', BOB_H)
                assert data['exam']['phase'] == 'starting' and data['exam']['local_host'] is None
                resp = await h.client.post('/api/projects', json={'lab': DHCP}, headers={**BOB_H, **P.CSRF})
                assert resp.status == 503                           # the only host is the exam's machine
                status, detail = await E.api(h, 'GET', f"/api/exams/{exam['id']}", PROF_H)
                members = {m['login']: m for m in detail['members']}
                assert members['alice']['phase'] == 'local' and members['alice']['local'] == 'a01'
                assert detail['machines'][0]['sessions'] == [{'login': 'alice', 'fullname': ''}]
                # the machine closed: her usual pages are back
                status, _ = await E.api(h, 'POST', f"/api/exams/{exam['id']}/close-projects", PROF_H, {'hosts': ['a01']})
                assert (await E.api(h, 'GET', '/api/exam', ALICE_H))[1]['exam'] is None
        run(go())

    def test_a_session_the_machine_reports_for_a_student_elsewhere(self, tmp_path):
        """The machine says that alice is at its keyboard, and her browser is elsewhere: nothing
        changes for her, the Exams page is told, and an instructor says where she takes the exam
        (the requests of the test come from the address of the agent, as those of a browser at
        the machine do: ``X-Forwarded-For`` of the trusted proxy gives the others theirs)."""
        elsewhere = {'X-Forwarded-For': ELSEWHERE}
        server = E.FakeExamsServer()

        async def go():
            async with E.harness(tmp_path, server, agent_over={'occupied_check': 'sessions'}) as h:
                h.agent.run_command = local_session('alice')
                h.agent._occupancy = None
                status, exam = await E.api(h, 'POST', '/api/exams', PROF_H, body())
                assert status == 201
                xid = exam['id']
                await h.portal.pool.refresh()
                assert h.portal.pool.status['a01'].occupied_by == ['session:alice']
                assert h.portal.pool.at_host('a01', '127.0.0.1') and not h.portal.pool.at_host('a01', ELSEWHERE)

                async def member(login) -> dict:
                    status, detail = await E.api(h, 'GET', f'/api/exams/{xid}', PROF_H)
                    assert status == 200, detail
                    return {m['login']: m for m in detail['members']}[login]

                async def place(payload, who=PROF_H, exam_id=None) -> tuple:
                    return await E.api(h, 'POST', f'/api/exams/{exam_id or xid}/place', who, payload)

                # her pages, from another address: the usual phase, and no refusal that names the machine
                status, data = await E.api(h, 'GET', '/api/exam', {**ALICE_H, **elsewhere})
                assert status == 200 and data['exam']['phase'] == 'starting' and data['exam']['local_host'] is None
                assert (await E.api(h, 'GET', '/api/projects', {**ALICE_H, **elsewhere})) == (200, [])
                status, answer = await E.api(h, 'POST', '/api/projects', {**ALICE_H, **elsewhere}, {'lab': DHCP})
                assert status == 503, answer                        # the only host is the machine of the exam
                assert (await E.api(h, 'GET', '/api/exam', {**BOB_H, **elsewhere}))[0] == 200
                told = await member('alice')
                assert (told['phase'], told['local'], told['claims'], told['web'], told['address']) \
                    == ('starting', '', ['a01'], False, ELSEWHERE)
                assert (await member('bob'))['claims'] == []
                # the route: instructors, a place, students named
                for payload, who, expected in (
                        ({'place': 'machine', 'logins': ['alice']}, ALICE_H, 403),
                        ({'logins': ['alice']}, PROF_H, 400), ({'place': 'moon', 'logins': ['alice']}, PROF_H, 400),
                        ({'place': ['web'], 'logins': ['alice']}, PROF_H, 400),
                        ({'place': 'web'}, PROF_H, 400), ({'place': 'web', 'all': True}, PROF_H, 400),
                        ({'place': 'web', 'hosts': ['a01']}, PROF_H, 400),
                        ({'place': 'web', 'logins': ['alice'], 'hosts': ['a01']}, PROF_H, 400),
                        ({'place': 'web', 'logins': ['zoe']}, PROF_H, 400)):
                    status, answer = await place(payload, who)
                    assert status == expected, (payload, status, answer)
                assert (await place({'place': 'web', 'logins': ['alice']}, exam_id=999))[0] == 404
                told = await member('alice')
                assert (told['web'], told['local']) == (False, '')
                # on the web site: said and kept; her own request from the machine no longer moves her
                status, answer = await place({'place': 'web', 'logins': ['alice', 'bob']})
                assert status == 200 and (answer['placed'], answer['skipped'], answer['id']) == (['alice', 'bob'], [], xid)
                told = await member('alice')
                assert (told['web'], told['local'], told['claims'], told['phase']) == (True, '', ['a01'], 'starting')
                assert json.loads(server.members[(xid, 'alice')][6])['web'] is True
                status, data = await E.api(h, 'GET', '/api/exam', ALICE_H)      # from the address of the machine
                assert data['exam']['phase'] == 'starting' and data['exam']['local_host'] is None
                # at the machine: alice, whom a01 claims; bob, whom no machine claims, stays where he is
                status, answer = await place({'place': 'machine', 'logins': ['alice', 'bob']})
                assert status == 200 and (answer['placed'], answer['skipped']) == (['alice'], ['bob'])
                told = await member('alice')
                assert (told['phase'], told['local'], told['claims'], told['web']) == ('local', 'a01', [], False)
                assert (await member('bob'))['web'] is True
                status, data = await E.api(h, 'GET', '/api/exam', {**ALICE_H, **elsewhere})
                assert data['exam']['phase'] == 'local' and data['exam']['local_host'] == 'a01'
                details = json.loads(server.members[(xid, 'alice')][6])
                assert (details['local'], details['web']) == ('a01', False)
                # an exam on no machine has nobody to place
                status, other = await E.api(h, 'POST', '/api/exams', PROF_H, body(hosts=[], audience={'logins': ['zoe']}))
                assert status == 201, other
                status, answer = await place({'place': 'web', 'logins': ['zoe']}, exam_id=other['id'])
                assert status == 400 and answer['error'] == "this exam is on no machine"
            text = (tmp_path / 'access.log').read_text()
            places = [l for l in map(parse_line, text.splitlines())
                      if l.get('event') == 'exam_edit' and l.get('action') == 'place']
            # every call of an instructor on an exam there is, the refused ones too; what was done;
            # never the login of a student
            done = [(l.get('place'), l.get('count'), l.get('skipped')) for l in places if l.get('status') == '200']
            assert done == [('web', '2', '0'), ('machine', '1', '1')]
            assert len(places) == 11 and {l.get('login') for l in places} == {'prof'}
            for line in text.splitlines():
                if 'action=place' in line:
                    assert 'alice' not in line and 'bob' not in line and 'zoe' not in line, line
        run(go())
