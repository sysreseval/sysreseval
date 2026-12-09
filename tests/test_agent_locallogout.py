"""Tests of sreweb.agent.locallogout: the local projects of a user who logged out of the host,
closed after a delay.  Hand-made project directories, the real registry and schedulers, a fake
runner, and fakes of what the module asks: the sessions, the exam, the clock (no sre, no
Docker, no logind).  The agent around it is tested in test_agent_api.py (TestLocalLogout)."""
import asyncio
import logging
import os
import shutil
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from SRE import params
from SRE.origin import write_origin
from sreweb.agent import access
from sreweb.agent import locallogout as L
from sreweb.agent.locallogout import LocalLogout, Presence
from sreweb.agent.runner import CommandError
from sreweb.agent.schedulers import Schedulers

import test_agent_api as A
import test_agent_hostexam as HE
from test_agent_exam import exam_body, start_by_hand
from test_agent_registry import make_project, registry, run

ALICE = '20260910100000@@@sre@dhcp.py@@@alice'
BOB = '20260910100100@@@sre@dhcp.py@@@bob'
#: The accounts of the fake host: two students, a system account, root and the engine's.
UIDS = {'alice': 1500, 'bob': 1501, 'backup': 34, 'root': 0, params.sre_user: 1100}
NOBODY = Presence(frozenset(), frozenset())
DELAY = 300.0
STEP = 10.0
#: The sweeps between the one that starts a countdown and the one that closes the project.
SWEEPS = int(DELAY / STEP)
#: The real seconds one sweep of the fake host may take (it takes none): a sweep that waits,
#: for the lock of a project somebody holds say, fails its test instead of hanging the run.
SWEEP_LIMIT = 20.0


def owner_of(rln: str) -> str:
    return rln.rsplit('@@@', 1)[1]


def local_project(pub, rln=ALICE, *, origin=params.origin_local, **over):
    """A project of the Qt GUI: no state file of the agent, an origin file saying *origin*
    (``None``: no origin file, a project of an older sre)."""
    path = make_project(pub, rln, managed=False, **over)
    if origin is not None:
        write_origin(str(path / params.private_dir_name / params.origin_json_name), origin, owner_of(rln))
    return path


class Runner:
    """The sre of the agent: records ``(user, command, privileged)``, removes the directory of
    a project it stops, fails the commands of *fail*, and awaits ``during[command]`` while a
    command runs (what happens on the host meanwhile)."""

    def __init__(self, projects_dir, fail=()):
        self.projects_dir = projects_dir
        self.calls = []
        self.fail = set(fail)
        self.during = {}

    async def run(self, user, args, *, privileged=False, **kw):
        self.calls.append((user, args[0], privileged))
        assert list(args[1:2]) == ['--'] and len(args) == 3
        hook = self.during.get(args[0])
        if hook is not None:
            await hook()
        if args[0] in self.fail:
            raise CommandError(1, f"sre: {args[0]} failed")
        if args[0] == 'stop':
            shutil.rmtree(os.path.join(self.projects_dir, args[2]))
        await asyncio.sleep(0)

    def commands(self) -> list:
        return [command for _, command, _ in self.calls]


class Host:
    """A host with its agent: the registry, the schedulers, the module, and what it asks."""

    def __init__(self, pub, *, delay=DELAY, fail=(), known=None):
        self.pub = pub
        self.now = 5000.0
        self.exam = False
        self.halting = False
        self.present: Presence | None = NOBODY
        self.presence_calls = 0
        self.waited = []
        self.while_waiting = None
        #: *known*: a registry that already looked at the projects directory
        self.registry = known or registry()
        self.runner = Runner(params.sre_projects_dir, fail)
        self.schedulers = Schedulers(self.registry, self.runner, exam_mode=lambda: self.exam)
        self.logout = LocalLogout(self.registry, self.schedulers, delay=delay, exam=lambda: self.exam,
                                  presence=self._presence, evaluation_over=self._evaluation_over,
                                  halting=lambda: self.halting, uid_of=UIDS.get, interval=STEP,
                                  clock=lambda: self.now)

    async def _presence(self):
        self.presence_calls += 1
        return self.present

    async def _evaluation_over(self, project):
        self.waited.append(project.rln)
        if self.while_waiting is not None:
            self.while_waiting()

    async def boot(self):
        """The agent starts: the first scan, then the first sweep (what is there is noted)."""
        await self.registry.tick()
        await self.logout.sweep()

    async def sweeps(self, count=1, step=STEP):
        for _ in range(count):
            await self.registry.tick()
            self.now += step
            await asyncio.wait_for(self.logout.sweep(), SWEEP_LIMIT)

    def project(self, rln=ALICE):
        return self.registry.projects.get(rln)

    def logged_in(self, *logins):
        self.present = Presence(frozenset(UIDS[login] for login in logins), frozenset(logins))


AS_ALICE = [('alice', 'eval', False), ('alice', 'stop', False)]


def unlistable(monkeypatch) -> dict:
    """The projects directory cannot be listed by the module while ``['fails']`` is true."""
    names = L.project_names
    listing = {'fails': True}

    def project_names(directory):
        if listing['fails']:
            raise PermissionError(13, 'Permission denied')
        return names(directory)
    monkeypatch.setattr(L, 'project_names', project_names)
    return listing


class TestTheDelay:
    def test_closed_once_the_owner_has_been_gone_for_the_delay(self, tmp_pub_dir):
        """The last evaluation then the stop, both as the owner, never privileged; the lab says
        eval_before_exit = False and is evaluated all the same."""
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            path = local_project(tmp_pub_dir, eval_before_exit=False)
            await h.sweeps(1)                       # the first reading without alice
            assert ALICE in h.logout.countdowns and h.runner.calls == []
            await h.sweeps(SWEEPS - 1)              # 290 s
            assert h.runner.calls == [] and path.exists()
            await h.sweeps(1)                       # 300 s
            assert h.runner.calls == AS_ALICE and not path.exists()
            assert h.waited == [ALICE]              # an evaluation of the GUI was waited for first
            assert h.logout.countdowns == {}
            await h.sweeps(3)
            assert h.registry.projects == {} and h.runner.calls == AS_ALICE
        run(go())

    def test_never_on_one_reading(self, tmp_pub_dir):
        """A delay shorter than the readings (the configuration refuses it): three readings in
        a row still have to miss the owner."""
        async def go():
            h = Host(tmp_pub_dir, delay=STEP)
            await h.boot()
            local_project(tmp_pub_dir)
            await h.sweeps(2)
            assert h.logout.countdowns[ALICE].readings == 2 and h.runner.calls == []
            await h.sweeps(1)
            assert h.runner.calls == AS_ALICE
        run(go())

    def test_a_gap_in_the_readings_starts_the_countdown_again(self, tmp_pub_dir):
        """Nobody looked for more than three intervals (a long evaluation of another project,
        a machine that slept): the owner may have come back and gone meanwhile."""
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            local_project(tmp_pub_dir)
            await h.sweeps(SWEEPS - 5)
            since = h.logout.countdowns[ALICE].since
            await h.sweeps(1, step=3 * STEP)        # three intervals: still the same countdown
            assert h.logout.countdowns[ALICE].since == since
            await h.sweeps(1, step=3 * STEP + 1)    # more: a new one, although the delay has passed
            assert h.runner.calls == []
            assert h.logout.countdowns[ALICE].since == h.now and h.logout.countdowns[ALICE].readings == 1
            await h.sweeps(SWEEPS - 1)
            assert h.runner.calls == []
            await h.sweeps(1)
            assert h.runner.calls == AS_ALICE
        run(go())

    def test_one_close_at_a_time(self, tmp_pub_dir):
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            local_project(tmp_pub_dir)
            local_project(tmp_pub_dir, BOB)
            await h.sweeps(SWEEPS + 1)
            assert h.runner.calls == AS_ALICE + [('bob', 'eval', False), ('bob', 'stop', False)]
        run(go())

    def test_a_failed_evaluation_is_logged_and_the_project_stopped(self, tmp_pub_dir, caplog):
        async def go():
            h = Host(tmp_pub_dir, fail={'eval'})
            await h.boot()
            path = local_project(tmp_pub_dir)
            with caplog.at_level(logging.WARNING, logger='sreweb.agent'):
                await h.sweeps(SWEEPS + 1)
            assert h.runner.calls == AS_ALICE and not path.exists()
            assert any('final evaluation' in r.getMessage() for r in caplog.records)
        run(go())

    def test_a_failed_stop_leaves_the_project_to_a_new_countdown(self, tmp_pub_dir):
        async def go():
            h = Host(tmp_pub_dir, fail={'stop'})
            await h.boot()
            path = local_project(tmp_pub_dir)
            await h.sweeps(SWEEPS + 1)
            assert h.runner.calls == AS_ALICE and path.exists()
            assert h.project().closing is False and h.logout.countdowns == {}
            h.runner.fail.clear()
            await h.sweeps(SWEEPS)
            assert h.runner.calls == AS_ALICE
            await h.sweeps(1)
            assert h.runner.calls == AS_ALICE * 2 and not path.exists()
        run(go())

    def test_a_project_somebody_else_closes_is_left_to_them(self, tmp_pub_dir):
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            local_project(tmp_pub_dir)
            await h.sweeps(5)
            h.project().closing = True
            await h.sweeps(SWEEPS)
            assert h.runner.calls == [] and h.logout.countdowns == {}
        run(go())


class TestTheOwnerIsThere:
    def test_a_session_keeps_the_projects(self, tmp_pub_dir):
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            local_project(tmp_pub_dir)
            h.logged_in('alice')
            await h.sweeps(2 * SWEEPS)
            assert h.runner.calls == [] and h.logout.countdowns == {} and h.presence_calls == 2 * SWEEPS
        run(go())

    @pytest.mark.parametrize('presence', [
        Presence(frozenset({1500}), frozenset()),           # a Qt GUI of alice without session, or a session by uid
        Presence(frozenset(), frozenset({'alice'})),        # a session whose user has another uid in the directory
    ], ids=['uid', 'name'])
    def test_by_uid_or_by_name(self, tmp_pub_dir, presence):
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            local_project(tmp_pub_dir)
            local_project(tmp_pub_dir, BOB)
            h.present = presence
            await h.sweeps(SWEEPS + 1)
            assert h.runner.calls == [('bob', 'eval', False), ('bob', 'stop', False)]     # bob is gone, alice is not
        run(go())

    def test_the_owner_back_before_the_end_keeps_the_project(self, tmp_pub_dir, caplog):
        """Logged out by mistake, back within the delay; gone again later, the whole delay
        runs again."""
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            local_project(tmp_pub_dir)
            with caplog.at_level(logging.INFO, logger='sreweb.agent'):
                await h.sweeps(SWEEPS)              # one reading before the close
                h.logged_in('alice')
                await h.sweeps(1)
                assert h.logout.countdowns == {} and h.runner.calls == []
                assert any('alice is logged in' in r.getMessage() for r in caplog.records)
                h.present = NOBODY
                await h.sweeps(SWEEPS)
                assert h.runner.calls == []
                await h.sweeps(1)
                assert h.runner.calls == AS_ALICE
        run(go())

    def test_the_owner_back_while_the_gui_evaluation_is_waited_for(self, tmp_pub_dir):
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            local_project(tmp_pub_dir)
            h.while_waiting = lambda: h.logged_in('alice')
            await h.sweeps(SWEEPS + 1)
            assert h.waited == [ALICE] and h.runner.calls == [] and h.project().closing is False
        run(go())

    def test_the_owner_back_during_the_last_evaluation_keeps_the_project(self, tmp_pub_dir, caplog):
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            path = local_project(tmp_pub_dir)

            async def back():
                h.logged_in('alice')
            h.runner.during['eval'] = back
            with caplog.at_level(logging.INFO, logger='sreweb.agent'):
                await h.sweeps(SWEEPS + 1)
            assert h.runner.calls == [('alice', 'eval', False)] and path.exists()
            assert h.project().closing is False and h.logout.countdowns == {}
            assert any('evaluated and kept: alice is logged in' in r.getMessage() for r in caplog.records)
        run(go())

    def test_an_unknown_reading_is_never_nobody(self, tmp_pub_dir, caplog):
        """logind does not answer: the countdowns are forgotten, said once, and start again
        when it answers."""
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            local_project(tmp_pub_dir)
            await h.sweeps(SWEEPS)
            h.present = None
            with caplog.at_level(logging.INFO, logger='sreweb.agent'):
                await h.sweeps(SWEEPS)
                assert h.runner.calls == [] and h.logout.countdowns == {}
                assert [r.getMessage() for r in caplog.records].count(
                    "local logout: cannot tell who is logged in on this host; no local project is closed "
                    "until it can be told") == 1
                h.present = NOBODY
                await h.sweeps(SWEEPS)
                assert h.runner.calls == []
                assert any('known again' in r.getMessage() for r in caplog.records)
            await h.sweeps(1)
            assert h.runner.calls == AS_ALICE
        run(go())

    def test_an_unknown_reading_before_the_stop_keeps_the_project(self, tmp_pub_dir):
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            local_project(tmp_pub_dir)

            async def lost():
                h.present = None
            h.runner.during['eval'] = lost
            await h.sweeps(SWEEPS + 1)
            assert h.runner.commands() == ['eval'] and h.project().closing is False
        run(go())


class TestInUseThroughTheWebSite:
    def test_an_open_page_a_terminal_a_display_or_a_command_keeps_the_project(self, tmp_pub_dir):
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            local_project(tmp_pub_dir)
            await h.sweeps(1)
            p = h.project()
            p.subscribers.append(object())                      # an instructor has the page open
            await h.sweeps(SWEEPS + 1)
            assert h.runner.calls == [] and h.logout.countdowns == {}
            p.subscribers.clear()
            p.terminals['t1'] = SimpleNamespace(lingering=False)
            await h.sweeps(SWEEPS + 1)
            assert h.runner.calls == []
            p.terminals.clear()
            p.display_clients.append(object())
            await h.sweeps(SWEEPS + 1)
            assert h.runner.calls == []
            p.display_clients.clear()
            async with p.lock:                                  # a command of the agent on it
                await h.sweeps(SWEEPS + 1)
            assert h.runner.calls == []
            # a terminal nobody types in any more (its browser left, the agent keeps it) is no use
            p.terminals['t2'] = SimpleNamespace(lingering=True)
            await h.sweeps(SWEEPS)
            assert h.runner.calls == []
            await h.sweeps(1)
            assert h.runner.calls == AS_ALICE
        run(go())

    def test_a_page_opened_during_the_last_evaluation_keeps_the_project(self, tmp_pub_dir):
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            local_project(tmp_pub_dir)

            async def opened():
                h.project().subscribers.append(object())
            h.runner.during['eval'] = opened
            await h.sweeps(SWEEPS + 1)
            assert h.runner.commands() == ['eval'] and h.project().closing is False
        run(go())


class TestNeverACandidate:
    """What is never closed, however long its owner has been gone; and with nothing to close,
    the system is not asked who is logged in."""

    @staticmethod
    def never_closed(pub, make, rln=ALICE):
        async def go():
            h = Host(pub)
            await h.boot()
            make(pub)
            await h.sweeps(2 * SWEEPS)
            assert h.project(rln) is not None
            assert h.runner.calls == [] and h.logout.countdowns == {} and h.presence_calls == 0
        run(go())

    def test_a_project_of_the_agent(self, tmp_pub_dir):
        def make(pub):
            path = make_project(pub, ALICE, managed=True)
            write_origin(str(path / params.private_dir_name / params.origin_json_name), params.origin_local, 'alice')
        self.never_closed(tmp_pub_dir, make)

    def test_a_web_project_not_adopted_yet(self, tmp_pub_dir):
        """`sre start` of the agent writes the origin file before info.json: the registry finds
        the project, not managed yet, long before the agent adopts it."""
        self.never_closed(tmp_pub_dir, lambda pub: local_project(pub, origin=params.origin_web))

    def test_a_project_without_origin_file(self, tmp_pub_dir):
        self.never_closed(tmp_pub_dir, lambda pub: local_project(pub, origin=None))

    def test_an_origin_file_that_says_nothing_known(self, tmp_pub_dir):
        def make(pub):
            path = local_project(pub, origin=None)
            (path / params.private_dir_name / params.origin_json_name).write_text('{"origin": "elsewhere"}')
        self.never_closed(tmp_pub_dir, make)

    @pytest.mark.parametrize('marker', [params.debug_project_marker_name, params.instructor_mode_marker_name])
    def test_a_debug_or_an_instructor_mode_project(self, tmp_pub_dir, marker):
        def make(pub):
            (local_project(pub) / params.private_dir_name / marker).touch()
        self.never_closed(tmp_pub_dir, make)

    @pytest.mark.parametrize('login', ['root', params.sre_user, 'backup', 'ghost'])
    def test_an_owner_that_is_no_regular_account(self, tmp_pub_dir, login):
        """root, the account of the engine (whose uid is above the system ones), a system
        account, an account the system does not know."""
        rln = f'20260910100000@@@sre@dhcp.py@@@{login}'
        self.never_closed(tmp_pub_dir, lambda pub: local_project(pub, rln), rln)

    def test_no_project_at_all(self, tmp_pub_dir):
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            await h.sweeps(5)
            assert h.presence_calls == 0 and h.runner.calls == []
        run(go())

    def test_an_account_known_later_is_asked_again(self, tmp_pub_dir, monkeypatch):
        """The directory did not answer for the owner: not closed; once it does, the countdown
        starts."""
        async def go():
            known = {}
            h = Host(tmp_pub_dir)
            h.logout.uid_of = known.get
            await h.boot()
            local_project(tmp_pub_dir)
            await h.sweeps(SWEEPS + 1)
            assert h.runner.calls == [] and h.presence_calls == 0
            known['alice'] = 1500
            await h.sweeps(SWEEPS)
            assert h.runner.calls == []
            await h.sweeps(1)
            assert h.runner.calls == AS_ALICE
        run(go())


class TestTheProjectsOfBeforeTheAgent:
    """What the agent knew of an exam does not outlive it, and an exam taken off a host leaves
    its projects running as plain ones: a project already there when the agent starts is never
    closed by it."""

    def test_a_project_there_at_the_start(self, tmp_pub_dir):
        async def go():
            local_project(tmp_pub_dir)
            h = Host(tmp_pub_dir)
            await h.boot()
            assert h.logout.left_alone == {ALICE}
            await h.sweeps(2 * SWEEPS)
            assert h.runner.calls == [] and h.presence_calls == 0
            # one started afterwards is closed like any other
            local_project(tmp_pub_dir, BOB)
            await h.sweeps(SWEEPS + 1)
            assert h.runner.calls == [('bob', 'eval', False), ('bob', 'stop', False)]
        run(go())

    def test_a_project_the_registry_could_not_read_at_the_start(self, tmp_pub_dir):
        """Its info.json was being rewritten when the agent started: the registry finds the
        project later, as a new one; it was there all the same."""
        async def go():
            path = local_project(tmp_pub_dir)
            info = (path / params.info_json_name).read_text()
            (path / params.info_json_name).write_text(info[:40])
            h = Host(tmp_pub_dir)
            await h.boot()
            assert h.project() is None and ALICE in h.logout.left_alone
            (path / params.info_json_name).write_text(info)
            await h.sweeps(2 * SWEEPS)
            assert h.project() is not None and h.runner.calls == [] and h.presence_calls == 0
        run(go())

    def test_nothing_is_closed_until_the_projects_of_the_start_are_known(self, tmp_pub_dir, monkeypatch):
        """The projects directory cannot be listed when the agent starts: every project found
        meanwhile is left alone."""
        async def go():
            listing = unlistable(monkeypatch)
            h = Host(tmp_pub_dir)
            await h.boot()
            local_project(tmp_pub_dir)
            await h.sweeps(SWEEPS + 1)
            assert h.runner.calls == [] and ALICE in h.logout.left_alone and h.presence_calls == 0
            listing['fails'] = False
            await h.sweeps(SWEEPS + 1)
            assert h.runner.calls == []
            local_project(tmp_pub_dir, BOB)
            await h.sweeps(SWEEPS + 1)
            assert h.runner.calls == [('bob', 'eval', False), ('bob', 'stop', False)]
        run(go())

    def test_nor_a_project_the_registry_held_before_the_module_was_made(self, tmp_pub_dir, monkeypatch):
        """The hook of the module saw nothing of a project the registry already held, and the
        projects directory cannot be listed: the sweep itself closes nothing while the start
        is not noted, and what is noted then includes what the registry holds."""
        async def go():
            listing = unlistable(monkeypatch)
            local_project(tmp_pub_dir)
            before = registry()
            await before.tick()
            h = Host(tmp_pub_dir, known=before)
            assert h.project() is not None and h.logout.left_alone == set()
            await h.sweeps(SWEEPS + 2)
            assert h.runner.calls == [] and h.presence_calls == 0
            listing['fails'] = False
            await h.sweeps(SWEEPS + 2)
            assert h.runner.calls == [] and h.logout.left_alone == {ALICE} and h.presence_calls == 0
        run(go())

    def test_the_real_start_notes_them_before_the_first_sweep(self, tmp_pub_dir, caplog):
        async def go():
            local_project(tmp_pub_dir)
            h = Host(tmp_pub_dir)
            await h.registry.tick()
            with caplog.at_level(logging.INFO, logger='sreweb.agent'):
                h.logout.start()
            assert h.logout.left_alone == {ALICE}
            assert any('1 project(s) already running are left alone' in r.getMessage() for r in caplog.records)
            await h.logout.stop()
        run(go())


class TestNeverDuringAnExam:
    def test_nothing_while_the_host_has_an_exam_nor_afterwards(self, tmp_pub_dir):
        """The projects seen during an exam are left alone once it is over too: an exam removed
        without closing leaves them running as plain projects."""
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            h.exam = True
            local_project(tmp_pub_dir)
            await h.sweeps(2 * SWEEPS)
            assert h.runner.calls == [] and h.presence_calls == 0 and h.logout.countdowns == {}
            h.exam = False
            await h.sweeps(2 * SWEEPS)
            assert h.runner.calls == [] and h.presence_calls == 0 and h.project() is not None
            # a project started after the exam is closed like any other
            local_project(tmp_pub_dir, BOB)
            await h.sweeps(SWEEPS + 1)
            assert h.runner.calls == [('bob', 'eval', False), ('bob', 'stop', False)] and h.project() is not None
        run(go())

    def test_an_exam_set_during_the_countdown(self, tmp_pub_dir, caplog):
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            local_project(tmp_pub_dir)
            await h.sweeps(SWEEPS)                  # one reading before the close
            h.exam = True
            with caplog.at_level(logging.INFO, logger='sreweb.agent'):
                await h.sweeps(1)
            assert h.runner.calls == [] and h.logout.countdowns == {} and ALICE in h.logout.left_alone
            assert any('the host has an exam, 1 countdown(s) forgotten' in r.getMessage() for r in caplog.records)
            h.exam = False
            await h.sweeps(2 * SWEEPS)
            assert h.runner.calls == []
        run(go())

    def test_an_exam_set_and_removed_between_two_sweeps(self, tmp_pub_dir):
        """The registry looks every second, the sweep every ten: a project found while the
        exam file was there is marked at once."""
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            h.exam = True
            local_project(tmp_pub_dir)
            await h.registry.tick()
            h.exam = False
            await h.sweeps(2 * SWEEPS)
            assert h.runner.calls == [] and h.presence_calls == 0
        run(go())

    def test_an_exam_set_while_the_gui_evaluation_is_waited_for(self, tmp_pub_dir):
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            local_project(tmp_pub_dir)
            h.while_waiting = lambda: setattr(h, 'exam', True)
            await h.sweeps(SWEEPS + 1)
            assert h.waited == [ALICE] and h.runner.calls == [] and ALICE in h.logout.left_alone
        run(go())

    def test_an_exam_set_during_the_last_evaluation_no_stop(self, tmp_pub_dir, caplog):
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            path = local_project(tmp_pub_dir)
            asked = []

            async def exam_set():
                h.exam = True
                asked.append(h.presence_calls)
            h.runner.during['eval'] = exam_set
            with caplog.at_level(logging.INFO, logger='sreweb.agent'):
                await h.sweeps(SWEEPS + 1)
            assert h.runner.calls == [('alice', 'eval', False)] and path.exists()
            assert h.project().closing is False and ALICE in h.logout.left_alone
            # the exam answers first: who is logged in is not even asked any more
            assert [h.presence_calls] == asked
            assert any('evaluated and kept: the host has an exam' in r.getMessage() for r in caplog.records)
            h.exam = False
            await h.sweeps(2 * SWEEPS)
            assert h.runner.calls == [('alice', 'eval', False)]
        run(go())

    def test_an_exam_set_while_the_sessions_are_read_before_the_stop(self, tmp_pub_dir):
        """The exam is asked once more after what was asked of the system."""
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            local_project(tmp_pub_dir)
            asked = h._presence
            evaluated = []

            async def presence():
                if evaluated:
                    h.exam = True       # while logind is asked, after the evaluation
                return await asked()

            async def note():
                evaluated.append(True)
            h.logout.presence = presence
            h.runner.during['eval'] = note
            await h.sweeps(SWEEPS + 1)
            assert h.runner.commands() == ['eval'] and ALICE in h.logout.left_alone
        run(go())

    def test_no_privileged_call_ever(self, tmp_pub_dir):
        """The stop of a user is refused by sre while the exam file exists; a privileged one is
        not, so none is ever made here."""
        async def go():
            h = Host(tmp_pub_dir, fail={'stop'})
            await h.boot()
            local_project(tmp_pub_dir)
            local_project(tmp_pub_dir, BOB)
            await h.sweeps(3 * SWEEPS + 3)
            assert h.runner.calls and all(not privileged and user in ('alice', 'bob')
                                          for user, _, privileged in h.runner.calls)
        run(go())


class TestTheExamFile:
    """access.exam_file_there: only "no such file" means no exam."""

    def test_no_file_a_file_a_directory(self, tmp_path):
        assert access.exam_file_there(str(tmp_path)) is False
        assert access.exam_file_there(str(tmp_path / 'not-there')) is False
        (tmp_path / params.exam_json_name).mkdir()
        assert access.exam_file_there(str(tmp_path)) is True
        (tmp_path / params.exam_json_name).rmdir()
        (tmp_path / params.exam_json_name).write_text('')
        assert access.exam_file_there(str(tmp_path)) is True

    def test_a_link_that_leads_nowhere_is_an_exam(self, tmp_path):
        (tmp_path / params.exam_json_name).symlink_to(tmp_path / 'gone')
        assert access.exam_mode_on(str(tmp_path)) is False         # what the rest of the agent goes by
        assert access.exam_file_there(str(tmp_path)) is True

    def test_what_cannot_be_looked_at_is_an_exam(self, tmp_path, monkeypatch):
        (tmp_path / 'file').write_text('')
        assert access.exam_file_there(str(tmp_path / 'file')) is True      # ENOTDIR

        def lstat(path, **kw):
            raise PermissionError(13, 'Permission denied')
        monkeypatch.setattr(access.os, 'lstat', lstat)
        assert access.exam_file_there(str(tmp_path)) is True

    def test_the_default_directory_is_the_one_of_the_parameters(self, tmp_pub_dir):
        assert access.exam_file_there() is False
        (tmp_pub_dir / params.exam_json_name).write_text('{}')
        assert access.exam_file_there() is True


class TestTheAgentStops:
    def test_nothing_is_started_while_the_agent_stops_or_restarts(self, tmp_pub_dir):
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            local_project(tmp_pub_dir)
            await h.sweeps(SWEEPS)
            h.halting = True
            await h.sweeps(SWEEPS)
            assert h.runner.calls == [] and h.waited == []
        run(go())

    def test_a_restart_asked_during_the_last_evaluation_no_stop(self, tmp_pub_dir):
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            local_project(tmp_pub_dir)
            asked = []

            async def restart():
                h.halting = True
                asked.append(h.presence_calls)
            h.runner.during['eval'] = restart
            await h.sweeps(SWEEPS + 1)
            assert h.runner.commands() == ['eval'] and h.project().closing is False
            # nothing more is asked of the host by an agent that stops
            assert [h.presence_calls] == asked
        run(go())

    def test_a_project_gone_during_the_last_evaluation(self, tmp_pub_dir):
        async def go():
            h = Host(tmp_pub_dir)
            await h.boot()
            path = local_project(tmp_pub_dir)

            async def gone():
                shutil.rmtree(path)
                await h.registry.tick()
            h.runner.during['eval'] = gone
            await h.sweeps(SWEEPS + 1)
            assert h.runner.commands() == ['eval'] and h.logout.countdowns == {}
        run(go())

    def test_stop_lets_the_command_in_flight_end_and_starts_no_other(self, tmp_pub_dir):
        """The real loop: the agent stops during the last evaluation; the evaluation ends, the
        project is not stopped, and the loop is over."""
        async def go():
            h = Host(tmp_pub_dir, delay=0.0)
            h.logout.interval = 0.01
            h.logout.clock = asyncio.get_running_loop().time
            await h.registry.tick()
            h.logout.start()
            path = local_project(tmp_pub_dir)
            running, release = asyncio.Event(), asyncio.Event()

            async def evaluation():
                running.set()
                await release.wait()
            h.runner.during['eval'] = evaluation

            async def ticks():
                while not running.is_set():
                    await h.registry.tick()
                    await asyncio.sleep(0.01)
            await asyncio.wait_for(ticks(), 10)
            task = h.logout._task
            stopping = asyncio.ensure_future(h.logout.stop(timeout=10))
            await asyncio.sleep(0.05)
            assert not stopping.done() and not task.done()      # the evaluation is left to end
            release.set()
            await asyncio.wait_for(stopping, 10)
            assert task.done() and h.runner.commands() == ['eval'] and path.exists()
            assert h.project().closing is False
        run(go())

    def test_stop_gives_up_a_close_that_does_not_end_in_time(self, tmp_pub_dir):
        async def go():
            h = Host(tmp_pub_dir, delay=0.0)
            h.logout.interval = 0.01
            h.logout.clock = asyncio.get_running_loop().time
            await h.registry.tick()
            h.logout.start()
            local_project(tmp_pub_dir)
            running = asyncio.Event()

            async def evaluation():
                running.set()
                await asyncio.Event().wait()
            h.runner.during['eval'] = evaluation

            async def ticks():
                while not running.is_set():
                    await h.registry.tick()
                    await asyncio.sleep(0.01)
            await asyncio.wait_for(ticks(), 10)
            task = h.logout._task
            await asyncio.wait_for(h.logout.stop(timeout=0.05), 10)
            assert task.done() and h.runner.commands() == ['eval']
        run(go())

    def test_stop_between_two_sweeps_and_no_start_after_it(self, tmp_pub_dir):
        async def go():
            h = Host(tmp_pub_dir)
            await h.registry.tick()
            h.logout.start()
            task = h.logout._task
            await asyncio.sleep(0)
            await asyncio.wait_for(h.logout.stop(), 10)
            assert task.done()
            h.logout.start()
            assert h.logout._task is None
            local_project(tmp_pub_dir)
            await h.sweeps(SWEEPS + 1)
            assert h.runner.calls == []
        run(go())


def test_presence_and_account_uid():
    presence = Presence(frozenset({1500}), frozenset({'carol'}))
    assert presence.has('alice', 1500) and presence.has('carol', 4242) and not presence.has('bob', 1501)
    assert L.account_uid('root') == 0
    assert L.account_uid('no-such-account-of-the-sre-tests') is None
    assert L.NEVER_OWNERS == ('root', params.sre_user)
    assert L.ABSENT_READINGS >= 3 and L.SWEEP_INTERVAL * L.MAX_GAP_INTERVALS < 60


# -- the agent around it: the real agent on the fake sre, a fake loginctl, a real exam file -----

#: What the module of a harness agent goes by: far below the least delay of the configuration.
FAST_DELAY = 0.3
FAST_INTERVAL = 0.1
#: How long a test waits to see that nothing happens: five delays.
QUIET = 5 * FAST_DELAY


class Sessions:
    """``loginctl`` as the agent runs it: one session per login of *logins* (its id is the uid
    of the login); *fails*: logind does not answer."""

    def __init__(self, *logins):
        self.logins = set(logins)
        self.fails = False
        self.calls = 0

    def __call__(self, argv, **kw):
        assert argv[0] == 'loginctl', argv
        self.calls += 1
        if self.fails:
            return subprocess.CompletedProcess(argv, 1, '', 'Failed to connect to bus')
        logins = {str(UIDS[login]): login for login in sorted(self.logins)}
        if argv[1] == 'list-sessions':
            return subprocess.CompletedProcess(
                argv, 0, ''.join(f"{sid} {sid} {login} seat0 tty2\n" for sid, login in logins.items()), '')
        login = logins.get(argv[2])
        if login is None:
            return subprocess.CompletedProcess(argv, 1, '', 'No session known')
        return subprocess.CompletedProcess(argv, 0, f"Name={login}\nUser={argv[2]}\nClass=user\nState=active\n", '')


def agent(tmp_path, mock_env=None, **cfg) -> A.Harness:
    """A harness whose agent closes the local projects of the users who logged out; nobody is
    logged in until ``h.sessions.logins`` says so."""
    h = A.Harness(tmp_path, mock_env, close_local_projects_on_logout=True, **cfg)
    logout = h.agent.local_logout
    logout.delay, logout.interval, logout.uid_of = FAST_DELAY, FAST_INTERVAL, UIDS.get
    h.sessions = h.agent.run_command = Sessions()
    return h


def closes(h) -> list:
    """The evaluations and stops the agent asked of its sre."""
    return [entry for entry in h.entries() if A.command_of(entry['argv']) in ('eval', 'stop')]


def user_call(entry: dict, argv: list, login: str):
    """A call of the fake sre made as the student *login*, the way sre-wrapper and sudo do."""
    assert entry['argv'] == ['--user'] + argv, entry
    assert entry['user_mode'] is True and entry['username'] == login
    assert (entry['env']['LOGNAME'], entry['env']['SUDO_USER'], entry['env']['USER_USERNAME']) == ('root', login, login)


async def until(condition, timeout: float = 30.0):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "never happened"
        await asyncio.sleep(0.02)


async def found(h, rln):
    await until(lambda: rln in h.agent.registry.projects)


async def gone(h, rln):
    await until(lambda: rln not in h.agent.registry.projects and not (h.pub / 'projects' / rln).exists())


def exam_file(h) -> Path:
    return h.pub / params.exam_json_name


class TestTheAgent:
    def test_off_by_default_nothing_changes(self, tmp_path):
        async def go():
            async with A.Harness(tmp_path) as h:
                assert h.agent.cfg.close_local_projects_on_logout is False and h.agent.local_logout is None
                sessions = h.agent.run_command = Sessions()
                hooks = len(h.agent.registry.on_added)
                rln = start_by_hand(h, login='alice')
                await found(h, rln)
                await asyncio.sleep(QUIET)
                assert sessions.calls == 0 and closes(h) == [] and (h.pub / 'projects' / rln).is_dir()
            async with agent(tmp_path) as h:        # the option adds one hook of the registry, and only it
                assert len(h.agent.registry.on_added) == hooks + 1
        run(go())

    def test_a_session_keeps_the_project_and_its_end_closes_it(self, tmp_path):
        """The student is logged in: nothing.  Logged out: the last evaluation and the stop, by
        sre as the student, an archive, the project gone; their web project is not touched."""
        async def go():
            async with agent(tmp_path) as h:
                h.sessions.logins = {'alice'}
                rln = start_by_hand(h, login='alice')
                web = await h.started(A.ALICE)
                await found(h, rln)
                await asyncio.sleep(QUIET)
                assert closes(h) == [] and h.sessions.calls > 0
                h.sessions.logins = set()
                await gone(h, rln)
                made = closes(h)
                user_call(made[0], ['eval', '--', rln], 'alice')
                user_call(made[1], ['stop', '--', rln], 'alice')
                assert len(made) == 2
                assert [a.name.split('_', 1)[1] for a in (h.pub / 'archives').iterdir()] == [f'{rln}.zst']
                await asyncio.sleep(QUIET)
                assert len(closes(h)) == 2 and (h.pub / 'projects' / web).is_dir()
                assert h.agent.registry.projects[web].closing is False
            assert h.agent.stopping is True and h.agent.local_logout._task is None
        run(go())

    def test_logged_in_again_within_the_delay(self, tmp_path):
        async def go():
            async with agent(tmp_path) as h:
                h.agent.local_logout.delay = 3.0
                rln = start_by_hand(h, login='alice')
                await found(h, rln)
                await until(lambda: rln in h.agent.local_logout.countdowns)
                h.sessions.logins = {'alice'}       # a logout by mistake
                await until(lambda: rln not in h.agent.local_logout.countdowns)
                await asyncio.sleep(3.5)
                assert closes(h) == [] and (h.pub / 'projects' / rln).is_dir()
        run(go())

    def test_logind_not_answering_closes_nothing(self, tmp_path):
        async def go():
            async with agent(tmp_path) as h:
                h.sessions.fails = True
                rln = start_by_hand(h, login='alice')
                await found(h, rln)
                await asyncio.sleep(QUIET)
                assert closes(h) == [] and h.sessions.calls > 0 and h.agent.local_logout.countdowns == {}
                h.sessions.fails = False
                await gone(h, rln)
        run(go())

    def test_the_qt_gui_alone_keeps_the_projects(self, tmp_path, monkeypatch):
        """No session (a GUI left running by a logout, or started through su): the projects
        stay until the GUI ends.  A /proc that cannot be listed is not "no GUI"."""
        from test_agent_localgui import GUI, fake_proc
        monkeypatch.setattr(L, 'SYSTEM_UID_MAX', -1)    # the fake processes belong to whoever runs the tests
        monkeypatch.setitem(UIDS, 'alice', os.getuid())

        async def go():
            async with agent(tmp_path) as h:
                assert h.agent.proc_dir is None         # an agent given its directories looks at no process
                h.agent.proc_dir = fake_proc(tmp_path / 'proc', {7: {'argv': ['sshd'], 'start': 1},
                                                                 4242: {'argv': GUI, 'start': 0}})
                rln = start_by_hand(h, login='alice')
                await found(h, rln)
                await asyncio.sleep(QUIET)
                assert closes(h) == [] and h.sessions.calls > 0
                h.agent.proc_dir = str(tmp_path / 'no-proc')
                await asyncio.sleep(QUIET)
                assert closes(h) == []
                h.agent.proc_dir = str(tmp_path / 'proc')
                (tmp_path / 'proc' / '4242' / 'cmdline').unlink()       # the GUI ended
                await gone(h, rln)
        run(go())

    def test_a_failed_stop_leaves_the_project_listed_and_is_tried_again(self, tmp_path):
        async def go():
            async with agent(tmp_path, {'MOCK_FAIL': 'stop'}) as h:
                rln = start_by_hand(h, login='alice')
                await found(h, rln)
                await until(lambda: [A.command_of(e['argv']) for e in closes(h)].count('stop') >= 2)
                project = h.agent.registry.projects[rln]
                assert (h.pub / 'projects' / rln).is_dir()
                # the student is back: the project is theirs again, listed like any other
                h.sessions.logins = {'alice'}
                await until(lambda: not project.closing and rln not in h.agent.local_logout.countdowns)
                rows = await (await h.client.get('/v1/projects?all=1', headers=A.headers(A.PROF))).json()
                assert [row['running_lab_name'] for row in rows] == [rln]
                tried = len(closes(h))
                await asyncio.sleep(QUIET)
                assert len(closes(h)) == tried
        run(go())

    def test_nothing_while_the_agent_restarts(self, tmp_path):
        async def go():
            async with agent(tmp_path) as h:
                h.agent.restarting = time.monotonic()
                rln = start_by_hand(h, login='alice')
                await found(h, rln)
                await asyncio.sleep(QUIET)
                assert closes(h) == [] and h.sessions.calls == 0
                h.agent.restarting = None           # the restart was given up
                await gone(h, rln)
        run(go())


class TestTheAgentDuringAnExam:
    """Very important: never in exam mode, and never a project an exam may have left."""

    def test_an_exam_file_set_by_hand(self, tmp_path):
        """`sre set-exam` on the host: no call of sre at all for the local projects, however
        long their owner has been gone; the system is not even asked who is logged in.  The
        file removed without closing the projects (they run on as plain ones): still none; and
        still none from the agent started again, which knows nothing of the exam."""
        async def go():
            async with agent(tmp_path) as h:
                rln = start_by_hand(h, login='alice')
                exam_file(h).write_text('{}')
                await found(h, rln)
                await asyncio.sleep(QUIET)
                assert closes(h) == [] and h.sessions.calls == 0 and h.agent.local_logout.countdowns == {}
                assert rln in h.agent.local_logout.left_alone
                exam_file(h).unlink()
                await asyncio.sleep(QUIET)
                assert closes(h) == [] and h.sessions.calls == 0
                # a project started after the exam is closed like any other
                later = start_by_hand(h, lab='s4/tp_ssh', login='bob')
                await gone(h, later)
                assert (h.pub / 'projects' / rln).is_dir() and len(closes(h)) == 2
            async with agent(tmp_path) as h:
                await found(h, rln)
                assert rln in h.agent.local_logout.left_alone
                await asyncio.sleep(QUIET)
                assert len(closes(h)) == 2 and h.sessions.calls == 0 and (h.pub / 'projects' / rln).is_dir()
        run(go())

    def test_an_exam_of_the_web_site_on_the_host(self, tmp_path):
        """``PUT /v1/exam`` writes the exam file; ``DELETE`` without close leaves the local
        projects of the exam running as plain ones."""
        async def go():
            async with agent(tmp_path) as h:
                h.sessions.logins = {'alice'}       # at the machine until the exam is set
                rln = start_by_hand(h, lab=HE.EXAM_LAB, login='alice')
                assert (await HE.put(h, HE.body(start=-600, labs=[HE.EXAM_LAB]))).status == 200
                assert exam_file(h).exists()
                await found(h, rln)
                h.sessions.logins = set()
                await asyncio.sleep(3 * FAST_INTERVAL)      # a reading that was in flight is over
                asked = h.sessions.calls
                await asyncio.sleep(QUIET)
                assert closes(h) == [] and h.sessions.calls == asked
                resp = await HE.delete(h)
                assert resp.status == 200 and (await resp.json())['closed'] == 0 and not exam_file(h).exists()
                await asyncio.sleep(QUIET)
                assert closes(h) == [] and h.sessions.calls == asked and (h.pub / 'projects' / rln).is_dir()
        run(go())

    def test_an_exam_project_of_the_web_site_running_on_the_host(self, tmp_path):
        """The exam of a student of the web site placed here (no exam file): the local projects
        there then are left alone, during it and afterwards."""
        async def go():
            async with agent(tmp_path) as h:
                h.sessions.logins = {'bob'}
                local = start_by_hand(h, lab='s4/tp_ssh', login='bob')
                await found(h, local)
                web = await h.started(A.ALICE, exam=exam_body())
                assert h.agent._exam_projects() == 1 and not exam_file(h).exists()
                h.sessions.logins = set()
                await asyncio.sleep(QUIET)
                assert closes(h) == [] and local in h.agent.local_logout.left_alone
                assert h.agent.registry.projects[web].exam_running
        run(go())

    def test_an_exam_set_during_the_last_evaluation_no_stop(self, tmp_path):
        async def go():
            async with agent(tmp_path, {'MOCK_EVAL_DELAY': '1.5'}) as h:
                rln = start_by_hand(h, login='alice')
                await found(h, rln)
                lock = h.pub / 'projects' / rln / params.private_dir_name / params.eval_in_progress_name
                await until(lock.exists)
                exam_file(h).write_text('{}')       # `sre set-exam` while the evaluation runs
                await until(lambda: not lock.exists())
                await asyncio.sleep(QUIET)
                assert [A.command_of(e['argv']) for e in closes(h)] == ['eval']
                assert (h.pub / 'projects' / rln).is_dir() and h.agent.registry.projects[rln].closing is False
                exam_file(h).unlink()
                await asyncio.sleep(QUIET)
                assert len(closes(h)) == 1
        run(go())

    def test_sre_itself_refuses_when_every_check_of_the_agent_is_blind(self, tmp_path):
        """The last layer: the checks of the agent taken away, the evaluation and the stop of a
        user are refused by sre while the exam file exists, and the module makes no privileged
        call: the project stays."""
        async def go():
            async with agent(tmp_path) as h:
                h.agent.local_logout.exam = lambda: False
                rln = start_by_hand(h, login='alice')
                exam_file(h).write_text('{}')
                await found(h, rln)
                await until(lambda: [A.command_of(e['argv']) for e in closes(h)].count('stop') >= 1)
                made = closes(h)
                user_call(made[0], ['eval', '--', rln], 'alice')
                user_call(made[1], ['stop', '--', rln], 'alice')
                await asyncio.sleep(QUIET)
                assert all(entry['user_mode'] is True for entry in closes(h))
                assert (h.pub / 'projects' / rln).is_dir() and not (h.pub / 'archives').exists()
        run(go())
