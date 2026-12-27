"""The state of the links on the web site, agent side (`sreweb/agent/links.py`): who is told what,
and the one `sre links --follow` of a project that runs while a page shows its Networks tab."""
import asyncio
import json

import pytest

pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

from SRE import params  # noqa: E402
from sreweb.agent import access as A, links  # noqa: E402
from sreweb.agent.links import LINKS_FRAME_MAX, links_frame  # noqa: E402
from sreweb.identity import Identity  # noqa: E402
from sreweb.projectview import sanitise  # noqa: E402

from test_agent_api import ALICE, BOB, PROF, Harness, headers  # noqa: E402

STUDENT = Identity(login='alice')
PARTICIPANT = Identity(login='bob', participant=True)
AUDIENCE = Identity(login='prof', role='instructor', spectator=True)   # a student watching an instructor's presentation
ON, OFF = {'t': 'links', 'on': True}, {'t': 'links', 'on': False}


def _machine(name, **over):
    return {'name': name, 'allow_connection': True, 'hidden': False,
            'interfaces': [{'network': 'lan', 'interface_name': 'eth0'}], **over}


def info(**over):
    return {'machines': [_machine('pc1'), _machine('srv', allow_connection=False), _machine('probe', hidden=True)],
            'switches': [{'name': 'lan', 'mode': 'hub', 'allow_connection': True}], **over}


STATES = {'pc1': {'eth0': 'up'}, 'srv': {'eth0': 'down'}, 'probe': {'eth0': 'up'}}


class TestWhoIsToldWhat:
    @pytest.mark.parametrize('identity', [STUDENT, PARTICIPANT, AUDIENCE])
    def test_a_student_is_told_the_machines_they_may_open(self, identity):
        assert A.links_shown(info(), identity)
        assert A.visible_links(info(), STATES, identity) == {'pc1': {'eth0': 'up'}}, "no closed machine, no hidden one"

    def test_an_instructor_every_machine(self):
        assert A.visible_links(info(), STATES, PROF) == STATES

    @pytest.mark.parametrize('identity', [STUDENT, AUDIENCE])
    def test_a_debug_project_opens_the_closed_ones_never_the_hidden(self, identity):
        assert set(A.visible_links(info(debug_project=True), STATES, identity)) == {'pc1', 'srv'}

    @pytest.mark.parametrize('identity, shown', [(STUDENT, False), (PARTICIPANT, False), (AUDIENCE, False), (PROF, True)])
    def test_a_lab_that_does_not_show_them(self, identity, shown):
        quiet = info(show_link_states=False)
        assert A.links_shown(quiet, identity) is shown
        assert A.visible_links(quiet, STATES, identity) == (STATES if shown else {})
        assert sanitise(quiet, identity)['link_states'] is shown

    def test_a_host_that_turned_them_off(self, monkeypatch):
        monkeypatch.setattr(params, 'link_states_interval', 0)
        assert not A.links_shown(info(), PROF) and not A.links_shown(info(), STUDENT)

    def test_a_machine_that_does_not_run(self):
        assert A.visible_links(info(), {'pc1': None}, STUDENT) == {'pc1': None}

    def test_the_page_is_told(self):
        assert sanitise(info(), STUDENT)['link_states'] is True


class TestFrame:
    def test_the_two_frames(self):
        assert links_frame(json.dumps(ON)) is True and links_frame(json.dumps(OFF)) is False

    @pytest.mark.parametrize('text', ['', 'x', '[]', '{"t": "links"}', '{"t": "links", "on": 1}', '{"on": true}',
                                      '{"t": "activity", "on": true}', '[' * 200,
                                      '{"t": "links", "on": true, "pad": "%s"}' % ('x' * LINKS_FRAME_MAX)])
    def test_any_other(self, text):
        assert links_frame(text) is None


class Page:
    """An events socket; ``states`` the answer of each `links` event it received, in order."""

    def __init__(self, harness, rln, identity=ALICE):
        self.harness, self.rln, self.identity = harness, rln, identity
        self.states, self.raw = [], ''

    async def __aenter__(self):
        self.ws = await self.harness.client.ws_connect(f'/v1/projects/{self.rln}/events', headers=headers(self.identity))
        self.reader = asyncio.ensure_future(self._read())
        return self

    async def _read(self):
        async for msg in self.ws:
            event = json.loads(msg.data)
            if event['t'] == 'links':
                self.raw += msg.data
                self.states.append(event['states'])

    async def __aexit__(self, *exc):
        await self.ws.close()
        await self.reader

    async def send(self, frame):
        await self.ws.send_str(json.dumps(frame))

    async def until(self, condition):
        async with asyncio.timeout(10):
            while not condition(self.states):
                await asyncio.sleep(0.01)


def followers(h) -> list:
    return [entry for entry in h.entries() if 'links' in entry['argv']]


def ended(h) -> int:
    try:
        return len((h.pub / 'links_ended').read_text().splitlines())
    except FileNotFoundError:
        return 0


async def wait(condition, seconds=10):
    async with asyncio.timeout(seconds):
        while not condition():
            await asyncio.sleep(0.01)


def set_states(h, rln, states):
    (h.pub / 'projects' / rln / '.private' / 'links.json').write_text(json.dumps(states))


UP = {'m1': {'eth0': 'up', 'eth1': 'up'}, 'm2': {'eth0': 'up'}}
CUT = {'m1': {'eth0': 'down', 'eth1': 'up'}, 'm2': {'eth0': 'no-carrier'}}


class TestFollowing:
    @pytest.fixture(autouse=True)
    def short_grace(self, monkeypatch):
        monkeypatch.setattr(links, 'GRACE', 0.3)
        monkeypatch.setattr(links, 'RETRY', 0.2)

    def test_one_command_for_every_page_each_told_its_own(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                async with Page(h, rln) as student, Page(h, rln, PROF) as prof:
                    await asyncio.sleep(0.3)
                    assert followers(h) == [], "no page shows the tab"
                    await student.send(ON)
                    await prof.send(ON)
                    await student.until(lambda states: states[-1:] == [{'m1': UP['m1']}])
                    await prof.until(lambda states: states[-1:] == [UP])
                    set_states(h, rln, CUT)
                    await student.until(lambda states: states[-1] == {'m1': CUT['m1']})
                    await prof.until(lambda states: states[-1] == CUT)
                    assert 'm2' not in student.raw, "a closed machine is never sent to a student"
                    (follower,) = followers(h)
                    assert follower['argv'] == ['links', '--follow', '--json', '--', rln], "privileged"
                    # a page that stays keeps the command of the one that leaves
                    await student.send(OFF)
                    await asyncio.sleep(0.6)
                    assert ended(h) == 0
                    await prof.send(OFF)
                    await wait(lambda: ended(h) == 1)
                    await prof.until(lambda states: states[-1] is None)
                    assert h.agent.runner.in_flight == 0
        asyncio.run(go())

    def test_back_in_time_the_same_command(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                async with Page(h, rln) as page:
                    await page.send(ON)
                    await page.until(lambda states: states)
                    await page.send(OFF)
                    await asyncio.sleep(0.15)
                    assert ended(h) == 0 and page.states == [{'m1': UP['m1']}], "some time is left to come back"
                    await page.send(ON)
                    await page.until(lambda states: len(states) == 2)    # what is known, at once
                    await asyncio.sleep(0.6)
                    assert ended(h) == 0 and len(followers(h)) == 1
        asyncio.run(go())

    def test_a_page_closed_is_a_page_that_left(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                async with Page(h, rln) as page:
                    await page.send(ON)
                    await page.until(lambda states: states)
                await wait(lambda: ended(h) == 1)
                async with Page(h, rln) as page:
                    await page.send(ON)
                    # the states of a second command: while the first one ends, a page that has not
                    # asked yet may be told `None` (no longer followed) first
                    await page.until(lambda states: states[-1:] == [{'m1': UP['m1']}])
                    assert len(followers(h)) == 2
        asyncio.run(go())

    def test_the_audience_of_a_presentation_is_told_without_asking(self, tmp_path):
        """The portal drops the frames of a spectator: the page of the presenter asks."""
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                async with Page(h, rln, PROF) as prof, Page(h, rln, AUDIENCE) as early:
                    await prof.send(ON)
                    await prof.until(lambda states: states[-1:] == [UP])
                    await early.until(lambda states: states[-1:] == [{'m1': UP['m1']}])
                    async with Page(h, rln, AUDIENCE) as late:
                        await late.until(lambda states: states == [{'m1': UP['m1']}])
                    assert 'm2' not in early.raw + late.raw
                    assert len(followers(h)) == 1
        asyncio.run(go())

    def test_a_lab_that_does_not_show_them(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                h.agent.registry.get(rln).info['show_link_states'] = False
                async with Page(h, rln) as student, Page(h, rln, PROF) as prof:
                    await student.send(ON)
                    await asyncio.sleep(0.3)
                    assert followers(h) == [], "a student's page cannot start it"
                    await prof.send(ON)
                    await prof.until(lambda states: states[-1:] == [UP])
                    set_states(h, rln, CUT)
                    await prof.until(lambda states: states[-1] == CUT)
                    assert student.states == []
        asyncio.run(go())

    def test_nobody_elses_project(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                refused = await h.client.get(f'/v1/projects/{rln}/events', headers=headers(BOB))
                assert refused.status == 403
        asyncio.run(go())

    def test_a_command_that_ends_is_run_again(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                async with Page(h, rln) as page:
                    await page.send(ON)
                    await page.until(lambda states: states)
                    watch = h.agent.links._watches[rln]
                    set_states(h, rln, 'quit')
                    await page.until(lambda states: states[-1] is None)
                    set_states(h, rln, CUT)
                    await page.until(lambda states: states[-1] == {'m1': CUT['m1']})
                    assert len(followers(h)) >= 2 and watch is h.agent.links._watches[rln]
        asyncio.run(go())

    def test_the_project_closed(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                async with Page(h, rln) as page:
                    await page.send(ON)
                    await page.until(lambda states: states)
                    resp = await h.client.delete(f'/v1/projects/{rln}', headers=headers())
                    assert resp.status in (200, 204), await resp.text()
                    await wait(lambda: not h.agent.links._watches and not h.agent.links._ending)
                    assert len(followers(h)) == 1
        asyncio.run(go())

    def test_the_agent_stopped(self, tmp_path, monkeypatch):
        monkeypatch.setattr(links, 'GRACE', 60)

        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                async with Page(h, rln) as page:
                    await page.send(ON)
                    await page.until(lambda states: states)
                    await h.agent.links.stop_all()
                    assert ended(h) == 1 and not h.agent.links._watches
                    await page.send(OFF)
                    await page.send(ON)
                    await asyncio.sleep(0.3)
                    assert len(followers(h)) == 1, "nothing starts while it stops"
        asyncio.run(go())

    def test_the_stop_of_the_agent_ends_it(self, tmp_path, monkeypatch):
        monkeypatch.setattr(links, 'GRACE', 60)

        async def go():
            async with Harness(tmp_path, close_projects_on_stop='never') as h:
                rln = await h.started()
                async with Page(h, rln) as page:
                    await page.send(ON)
                    await page.until(lambda states: states)
                    await h.client.close()
                    assert ended(h) == 1
                    assert h.agent.links._stopped, "all at once, not with the projects one after the other"
        asyncio.run(go())
