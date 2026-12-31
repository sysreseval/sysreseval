"""Tests of the presentations of the web front-end: an instructor shows a project, read-only, on
the browsers of chosen students.  The registries of ``sreweb.portal.presentation`` alone (fake
sockets, a fixed clock), then a real portal in front of a real agent on the fake ``sre``
(``test_web_portal.Harness`` in proxy mode: the identity is in the headers of every request)."""
import asyncio
import json
import shutil
import struct
import tempfile
from pathlib import Path

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import test_web_portal as P                                   # noqa: E402  (the harness of the portal)
from test_agent_api import read_until, receive_event          # noqa: E402
from mock_sre import STUB_DATA, STUB_DATA_TYPE, STUB_DATA_SECRET   # noqa: E402
from sreweb.identity import Identity                          # noqa: E402
from sreweb.portal import presentation as PR                  # noqa: E402
from sreweb.portal.accesslog import iso_time, parse_line      # noqa: E402
from sreweb.portal.routes import TERMINAL_SUBPROTOCOL, DISPLAY_SUBPROTOCOL   # noqa: E402

RLN = '20261026100000@@@sre/dhcp.py@@@alice'
RLN2 = '20261026100100@@@sre/dhcp.py@@@bob'
ALICE = Identity(login='alice', fullname='Alice A', group='INFO1')
BOB = Identity(login='bob', fullname='Bob B', group='INFO1')
CAROL = Identity(login='carol', group='INFO2')
DAVE = Identity(login='dave', group='INFO1')
PROF = Identity(login='prof', fullname='Pr. Of', role='instructor')
PROF2 = Identity(login='prof2', role='instructor')


def run(coro):
    return asyncio.run(coro)


class FakeWatcher(PR.Watcher):
    """A socket as the registries see it: what was sent, how it was closed."""

    def __init__(self, fail=False):
        self.sent = []
        self.closed = None
        self.fail = fail
        super().__init__(self._send, self._close)

    async def _send(self, message):
        if self.fail:
            raise ConnectionError("gone")
        self.sent.append(message)

    async def _close(self, code, reason):
        self.closed = (code, reason)


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


def registries(now=1000.0):
    clock = Clock(now)
    presence = PR.Presence(clock=clock)
    return clock, presence, PR.Presentations(presence, clock=clock)


def started(p: PR.Presentation) -> dict:
    return {'t': 'presentation', 'id': p.id, 'url': f'/present/{p.id}', 'presenter': p.presenter.fullname or p.presenter.login}


def ended(p: PR.Presentation) -> dict:
    return {'t': 'presentation', 'id': p.id, 'ended': True}


class FakeMemberships:
    """``groups.Memberships`` as a presentation reads it: who is in a custom group, by key."""

    def __init__(self, groups):
        self.groups = groups

    def members_of(self, keys):
        return set().union(*(self.groups.get(key, ()) for key in keys))

    def is_member(self, login, keys, department=''):
        keys = set(keys)
        return (bool(department) and f'department:{department}' in keys) or login in self.members_of(keys)


# ---------------------------------------------------------------------------------------------
# the registries
# ---------------------------------------------------------------------------------------------

class TestPresence:
    def test_rows_pages_since_exclude_and_groups(self):
        clock, presence, _ = registries()
        s1 = presence.add(ALICE, '/projects', FakeWatcher())
        clock.now = 1005
        s2 = presence.add(ALICE, '/open', FakeWatcher())
        presence.add(PROF, '/watch', FakeWatcher())
        rows = presence.connected()
        assert [r['login'] for r in rows] == ['alice', 'prof']
        alice = rows[0]
        assert (alice['fullname'], alice['group'], alice['role'], alice['pages'], alice['presentation']) == \
            ('Alice A', 'INFO1', 'student', ['/open', '/projects'], None)
        assert alice['since'] == iso_time(1000)
        assert [r['login'] for r in presence.connected(exclude_login='prof')] == ['alice']
        assert presence.connected(presentation_of=lambda identity: identity.login)[1]['presentation'] == 'prof'
        assert presence.logins() == {'alice', 'prof'}
        assert presence.logins_of_group('INFO1') == {'alice'} and presence.logins_of_group('') == set()
        assert presence.identity_of('alice') == ALICE and presence.identity_of('nobody') is None
        presence.remove(s1)
        presence.remove(s2)
        presence.remove(s2)                                      # twice: harmless
        assert presence.identity_of('alice') is None and presence.logins() == {'prof'}

    def test_push_forgets_a_dead_socket(self):
        _, presence, _ = registries()
        dead, live = FakeWatcher(fail=True), FakeWatcher()
        presence.add(ALICE, '/a', dead)
        presence.add(ALICE, '/b', live)
        run(presence.push('alice', {'t': 'x'}))
        run(presence.push('nobody', {'t': 'x'}))
        assert live.sent == [{'t': 'x'}]
        assert presence.connected()[0]['pages'] == ['/b']


class TestPresentationsRegistry:
    def test_start_tells_the_connected_members_and_strips_the_presenter(self):
        _, presence, pres = registries()
        wa, wp = FakeWatcher(), FakeWatcher()
        presence.add(ALICE, '/projects', wa)
        presence.add(PROF, f'/projects/a01/{RLN}', wp)
        p = run(pres.start(PROF, 'a01', RLN, ({'alice', 'bob', 'prof'}, set())))
        assert p.logins == {'alice', 'bob'} and p.groups == set() and p.presenter_absent_since == 1000
        assert wa.sent == [started(p)] and wp.sent == []
        assert pres.of_spectator(ALICE) is p and pres.of_spectator(BOB) is p and pres.of_spectator(PROF) is None
        assert pres.spectator_of(ALICE, 'a01', RLN) is p and pres.spectator_of(ALICE, 'a02', RLN) is None
        assert pres.presentation_id_of(ALICE) == p.id and pres.presentation_id_of(CAROL) is None
        assert pres.for_presenter('prof') == [p] and pres.listing() == [p] and pres.get('nope') is None
        d = p.to_dict(presence)
        assert d['audience'] == {'logins': ['alice', 'bob'], 'groups': []}
        assert d['presenter'] == {'login': 'prof', 'fullname': 'Pr. Of'} and (d['count'], d['connected']) == (2, 0)
        assert d['started_at'] == iso_time(1000) and d['view'] == {}
        # bob connects later: the route calls resync for him
        wb = FakeWatcher()
        presence.add(BOB, '/open', wb)
        run(pres.resync({'bob'}))
        assert wb.sent == [started(p)]
        run(pres.resync({'bob'}))
        assert wb.sent == [started(p)]                           # told once

    def test_an_instructor_of_the_audience_is_free_and_a_new_page_is_told(self):
        _, presence, pres = registries()
        wa, w2 = FakeWatcher(), FakeWatcher()
        presence.add(ALICE, '/projects', wa)
        presence.add(PROF2, '/watch', w2)
        p = run(pres.start(PROF, 'a01', RLN, ({'alice', 'prof2', 'dave'}, set())))
        free = {**started(p), 'free': True}
        # a student is kept under the presentation; an instructor may leave it (base.js)
        assert wa.sent == [started(p)] and w2.sent == [free]
        # a page opened meanwhile: resync has nothing new for the login, tell() informs that page
        wa2, w22 = FakeWatcher(), FakeWatcher()
        presence.add(ALICE, '/open', wa2)
        presence.add(PROF2, '/projects', w22)
        run(pres.tell(ALICE, wa2))
        run(pres.tell(PROF2, w22))
        run(pres.resync({'alice', 'prof2'}))
        assert wa2.sent == [started(p)] and w22.sent == [free]
        assert wa.sent == [started(p)] and w2.sent == [free]     # the pages that knew: not again
        # nothing for who is not in it; the first page of a login is told by resync, once
        wb, wd = FakeWatcher(), FakeWatcher()
        presence.add(BOB, '/open', wb)
        presence.add(DAVE, '/open', wd)
        run(pres.tell(BOB, wb))
        run(pres.tell(DAVE, wd))
        assert wb.sent == [] and wd.sent == []
        run(pres.resync({'bob', 'dave'}))
        assert wb.sent == [] and wd.sent == [started(p)]
        # over: nothing to tell
        run(pres.end(p.id))
        w23 = FakeWatcher()
        presence.add(PROF2, '/open', w23)
        run(pres.tell(PROF2, w23))
        assert w23.sent == [] and w2.sent == [free, ended(p)]

    def test_groups_and_the_newest_presentation_wins(self):
        clock, presence, pres = registries()
        wa, wb, wc = FakeWatcher(), FakeWatcher(), FakeWatcher()
        presence.add(ALICE, '/', wa)
        presence.add(BOB, '/', wb)
        presence.add(CAROL, '/', wc)
        p1 = run(pres.start(PROF, 'a01', RLN, (set(), {'INFO1'})))
        assert wa.sent == [started(p1)] and wb.sent == [started(p1)] and wc.sent == []
        assert p1.to_dict(presence)['count'] == 2                 # the connected members of the group
        # a second presentation naming bob: bob moves to it, alice stays
        clock.now = 1010
        p2 = run(pres.start(PROF2, 'a01', RLN2, ({'bob'}, set())))
        assert wb.sent[1:] == [ended(p1), started(p2)] and wa.sent == [started(p1)]
        assert pres.of_spectator(BOB) is p2 and pres.of_spectator(ALICE) is p1
        # a member of the group connecting later gets p1
        wd = FakeWatcher()
        presence.add(DAVE, '/', wd)
        run(pres.resync({'dave'}))
        assert wd.sent == [started(p1)]
        # p2 ends: bob falls back to p1, which still runs
        run(pres.end(p2.id))
        assert wb.sent[3:] == [ended(p2), started(p1)]
        # the same presenter on the same project again: the first one is replaced
        clock.now = 1020
        p3 = run(pres.start(PROF, 'a01', RLN, ({'alice'}, set())))
        assert pres.get(p1.id) is None and pres.listing() == [p3]
        assert wa.sent[1:] == [ended(p1), started(p3)]
        assert wb.sent[5:] == [ended(p1)] and wd.sent[1:] == [ended(p1)]

    def test_audience_view_sockets_and_end(self):
        _, presence, pres = registries()
        wa, wb = FakeWatcher(), FakeWatcher()
        presence.add(ALICE, '/', wa)
        presence.add(BOB, '/', wb)
        p = run(pres.start(PROF, 'a01', RLN, ({'alice'}, set())))
        presenter = FakeWatcher()
        assert run(pres.attach_presenter(p.id, presenter)) is True
        assert presenter.sent == [{'t': 'audience', 'count': 1, 'connected': 0}] and p.presenter_absent_since is None
        spectator = FakeWatcher()
        assert run(pres.attach_spectator(p.id, ALICE, spectator)) is True
        assert spectator.sent == [{'t': 'view', 'view': {}}]
        assert presenter.sent[-1] == {'t': 'audience', 'count': 1, 'connected': 1}
        assert run(pres.attach_spectator(p.id, BOB, FakeWatcher())) is False     # not in the audience
        # the view: validated, stored, pushed; a new spectator gets it at once
        with pytest.raises(ValueError):
            run(pres.set_view(p.id, [1]))
        with pytest.raises(ValueError):
            run(pres.set_view(p.id, {'x': 'y' * PR.MAX_VIEW_BYTES}))
        with pytest.raises(KeyError):
            run(pres.set_view('nope', {}))
        run(pres.set_view(p.id, {'tab': 'schema'}))
        assert spectator.sent[-1] == {'t': 'view', 'view': {'tab': 'schema'}}
        again = FakeWatcher()
        run(pres.attach_spectator(p.id, ALICE, again))
        assert again.sent == [{'t': 'view', 'view': {'tab': 'schema'}}]
        # the table of the presenter's Evaluation tab: validated, stored, pushed; a spectator
        # attaching later gets it right after the view; a dead socket is forgotten
        with pytest.raises(ValueError):
            run(pres.set_evaluation(p.id, {'rows': []}))                   # no header
        with pytest.raises(ValueError):
            run(pres.set_evaluation(p.id, {'header': [], 'rows': 'x'}))
        with pytest.raises(ValueError):
            run(pres.set_evaluation(p.id, {'header': [], 'rows': [], 'caption': 'y' * PR.MAX_EVALUATION_BYTES}))
        with pytest.raises(KeyError):
            run(pres.set_evaluation('nope', {'header': [], 'rows': []}))
        table = {'header': ['Element', 'Grade', 'Max grade'], 'rows': [{'kind': 'element', 'cells': []}],
                 'caption': '', 'title': ''}
        dead = FakeWatcher(fail=True)
        run(pres.attach_spectator(p.id, ALICE, dead))
        run(pres.set_evaluation(p.id, table))
        assert spectator.sent[-1] == {'t': 'evaluation', 'evaluation': table}
        assert again.sent[-1] == {'t': 'evaluation', 'evaluation': table}
        assert dead not in p.spectator_sockets['alice'] and p.evaluation == table
        late = FakeWatcher()
        run(pres.attach_spectator(p.id, ALICE, late))
        assert late.sent == [{'t': 'view', 'view': {'tab': 'schema'}}, {'t': 'evaluation', 'evaluation': table}]
        run(pres.detach_spectator(p.id, 'alice', late))
        run(pres.detach_spectator(p.id, 'alice', again))
        assert presenter.sent[-1] == {'t': 'audience', 'count': 1, 'connected': 1}
        # the audience changed: alice out (her socket closed, her browser told), bob in
        run(pres.set_audience(p.id, ({'bob'}, set())))
        assert spectator.closed == (PR.WS_PRESENTATION_ENDED, "the presentation has ended")
        assert wa.sent[1:] == [ended(p)] and wb.sent == [started(p)]
        assert presenter.sent[-1] == {'t': 'audience', 'count': 1, 'connected': 0}
        assert run(pres.attach_spectator(p.id, ALICE, FakeWatcher())) is False
        with pytest.raises(KeyError):
            run(pres.set_audience('nope', (set(), set())))
        # the end: every socket closed once, the browsers told, idempotent
        viewer = FakeWatcher()
        run(pres.attach_spectator(p.id, BOB, viewer))
        assert run(pres.end(p.id)) is p and run(pres.end(p.id)) is None
        assert viewer.closed == (PR.WS_PRESENTATION_ENDED, "the presentation has ended")
        assert presenter.closed == (PR.WS_PRESENTATION_ENDED, "the presentation has ended")
        assert wb.sent[-1] == ended(p) and pres.listing() == [] and pres.shown == {}
        assert run(pres.attach_presenter(p.id, FakeWatcher())) is False
        pres.detach_presenter(p.id, presenter)                   # gone: harmless

    def test_grace_of_an_absent_presenter(self):
        clock, presence, pres = registries()
        p = run(pres.start(PROF, 'a01', RLN, ({'alice'}, set())))
        run(pres.tick(1059))
        assert pres.get(p.id) is p
        run(pres.tick(1060))
        assert pres.get(p.id) is None
        p = run(pres.start(PROF, 'a01', RLN, ({'alice'}, set())))
        w = FakeWatcher()
        run(pres.attach_presenter(p.id, w))
        run(pres.tick(5000))
        assert pres.get(p.id) is p                                # present: never ends
        clock.now = 5000
        pres.detach_presenter(p.id, w)
        assert p.presenter_absent_since == 5000
        run(pres.tick(5059))
        assert pres.get(p.id) is p
        run(pres.tick(5060))
        assert pres.get(p.id) is None
        p = run(pres.start(PROF, 'a01', RLN, ({'alice'}, set())))
        run(pres.shutdown())
        assert pres.listing() == []

    def test_pointer_of_the_presenter(self):
        """The presenter's mouse pointer (set_pointer: a text frame of their socket): validated,
        pushed to the spectators at once, kept for those attaching later (after the view and the
        evaluation table), null when the mouse left the page; at most MAX_POINTER_RATE locators a
        second (a null always passes); dropped, the spectators told, when the presenter's last
        socket closes (presenter_left)."""
        clock, presence, pres = registries()
        presence.add(ALICE, '/', FakeWatcher())
        p = run(pres.start(PROF, 'a01', RLN, ({'alice'}, set())))
        presenter = FakeWatcher()
        run(pres.attach_presenter(p.id, presenter))
        spectator = FakeWatcher()
        run(pres.attach_spectator(p.id, ALICE, spectator))
        locator = {'tab': 'informations', 'path': [0, 1], 'fx': 0.5, 'fy': 0.25}
        assert run(pres.set_pointer(p.id, locator)) is True
        assert spectator.sent[-1] == {'t': 'pointer', 'pointer': locator} and p.pointer == locator
        late = FakeWatcher()
        run(pres.attach_spectator(p.id, ALICE, late))
        assert late.sent == [{'t': 'view', 'view': {}}, {'t': 'pointer', 'pointer': locator}]
        table = {'header': ['Element'], 'rows': [], 'caption': '', 'title': ''}
        run(pres.set_evaluation(p.id, table))
        later = FakeWatcher()
        run(pres.attach_spectator(p.id, ALICE, later))
        assert later.sent == [{'t': 'view', 'view': {}}, {'t': 'evaluation', 'evaluation': table},
                              {'t': 'pointer', 'pointer': locator}]
        assert 'pointer' not in p.to_dict(presence)                  # ephemeral: not in the JSON of the API
        for bad in ([1], 'x', {'x': 'y' * PR.MAX_POINTER_BYTES}):
            with pytest.raises(ValueError):
                run(pres.set_pointer(p.id, bad))
        with pytest.raises(KeyError):
            run(pres.set_pointer('nope', None))
        # the rate: MAX_POINTER_RATE locators a second, the next dropped (nothing pushed), a null passes
        clock.now = 2000.0
        assert all(run(pres.set_pointer(p.id, {'tab': 't', 'path': [i], 'fx': 0, 'fy': 0})) for i in range(PR.MAX_POINTER_RATE))
        sent = len(spectator.sent)
        assert run(pres.set_pointer(p.id, locator)) is False
        assert len(spectator.sent) == sent and p.pointer == {'tab': 't', 'path': [PR.MAX_POINTER_RATE - 1], 'fx': 0, 'fy': 0}
        assert run(pres.set_pointer(p.id, None)) is True
        assert spectator.sent[-1] == {'t': 'pointer', 'pointer': None} and p.pointer is None
        clock.now = 2001.0
        assert run(pres.set_pointer(p.id, locator)) is True
        # a spectator attaching while the mouse is out of the page gets no pointer message
        run(pres.set_pointer(p.id, None))
        out = FakeWatcher()
        run(pres.attach_spectator(p.id, ALICE, out))
        assert out.sent == [{'t': 'view', 'view': {}}, {'t': 'evaluation', 'evaluation': table}]
        # the presenter's last socket closed: the pointer dropped, the spectators told, once
        run(pres.set_pointer(p.id, locator))
        second = FakeWatcher()
        run(pres.attach_presenter(p.id, second))
        run(pres.presenter_left(p.id, second))
        assert p.pointer == locator and spectator.sent[-1] == {'t': 'pointer', 'pointer': locator}   # one socket left
        run(pres.presenter_left(p.id, presenter))
        assert p.pointer is None and spectator.sent[-1] == {'t': 'pointer', 'pointer': None}
        assert p.presenter_absent_since == clock.now
        sent = len(spectator.sent)
        run(pres.presenter_left(p.id, presenter))
        assert len(spectator.sent) == sent
        run(pres.presenter_left('nope', presenter))                  # gone: harmless

    def test_parse_audience(self):
        assert PR.parse_audience(['alice', 'prof'], 'prof') == ({'alice'}, set())
        assert PR.parse_audience({'logins': ['bob'], 'groups': [' INFO1 ']}, 'prof') == ({'bob'}, {'department:INFO1'})
        # the keys of groups.py: a bare name is a department, the other kinds keep their prefix
        assert PR.parse_audience({'groups': ['custom:TP lundi', 'directory:etudiants', 'department:INFO2']}, 'prof') \
            == (set(), {'custom:TP lundi', 'directory:etudiants', 'department:INFO2'})
        assert PR.parse_audience({}, 'prof') == (set(), set())
        assert PR.audience_size(({'a', 'b'}, {'g'})) == 3
        for bad in ('x', None, {'logins': 'alice'}, ['bad login!'], [1], {'groups': ['']}, {'groups': ['a\x00b']},
                    {'groups': [3]}):
            with pytest.raises(ValueError):
                PR.parse_audience(bad, 'prof')
        with pytest.raises(ValueError):
            PR.parse_audience([f'u{i}' for i in range(PR.MAX_AUDIENCE + 1)], 'prof')


class TestSpectatorGrants:
    """What a spectator is relayed of the project (its events, a terminal, the display) lives by
    a grant, which holds while a new request of that student for that project would be let
    through as a spectator of that presentation.  Before, such a socket lasted as long as its
    client kept it: after the end, a student went on reading what the presenter typed."""

    def test_held_by_a_socket_and_revoked_at_the_end(self):
        clock, presence, pres = registries()
        p = run(pres.start(PROF, 'a01', RLN, ({'bob'}, {'INFO2'})))
        # bob (named) and carol (her group) have no page open: nothing depends on a presence socket
        assert presence.logins() == set()
        bob, carol = pres.grant(p, BOB), pres.grant(p, CAROL)
        assert pres.grants == set()                                # made by a request, held by an open socket
        assert bob.hold() and carol.hold() and pres.grants == {bob, carol}
        assert bob.closing == (4411, "the presentation has ended") == (PR.WS_PRESENTATION_ENDED, PR.PRESENTATION_ENDED_TEXT)
        second = pres.grant(p, BOB)
        assert second.hold() and len(pres.grants) == 3             # one per socket
        second.release()
        second.release()                                           # the socket closed by itself; twice is harmless
        assert pres.grants == {bob, carol} and not second.revoked.is_set()
        # who is not in the audience, the presenter, the same student for another project
        for identity in (ALICE, DAVE, PROF, PROF2):
            stranger = pres.grant(p, identity)
            assert not stranger.hold() and stranger.revoked.is_set()
        elsewhere = PR.Presentation('other', PROF, 'a01', RLN2, {'bob'}, set(), 1000.0)
        assert not pres.grant(elsewhere, BOB).hold() and pres.grants == {bob, carol}
        run(pres.tick(1010))                                       # nothing changed: nothing cut
        assert pres.grants == {bob, carol} and not bob.revoked.is_set() and not carol.revoked.is_set()
        # the end
        assert run(pres.end(p.id)) is p
        assert bob.revoked.is_set() and carol.revoked.is_set() and pres.grants == set()
        # a socket whose handshakes finish after the end (the request was checked before): not held
        late = pres.grant(p, BOB)
        assert not late.hold() and late.revoked.is_set() and not bob.hold() and pres.grants == set()

    def test_out_of_the_audience_and_taken_by_a_newer_presentation(self):
        clock, presence, pres = registries()
        p1 = run(pres.start(PROF, 'a01', RLN, ({'carol'}, {'INFO1'})))      # alice, bob and dave by their group
        a, b, c = (pres.grant(p1, who) for who in (ALICE, BOB, CAROL))
        assert a.hold() and b.hold() and c.hold()
        # carol taken out of the audience
        run(pres.set_audience(p1.id, (set(), {'INFO1'})))
        assert c.revoked.is_set() and pres.grants == {a, b}
        # a newer presentation, of another project, takes bob: p1 goes on, no longer for him
        clock.now = 1010
        p2 = run(pres.start(PROF2, 'a01', RLN2, ({'bob'}, set())))
        assert b.revoked.is_set() and not a.revoked.is_set() and pres.grants == {a}
        assert not pres.grant(p1, BOB).hold()
        b2 = pres.grant(p2, BOB)
        assert b2.hold() and pres.grants == {a, b2}
        # it ends: bob is shown p1 again; what was cut stays cut, a new request of his passes
        run(pres.end(p2.id))
        b3 = pres.grant(p1, BOB)
        assert b2.revoked.is_set() and b.revoked.is_set() and b3.hold() and pres.grants == {a, b3}
        # another instructor presents the same project to alice: p1 goes on for the others, but
        # what alice had open carried what the first presenter is shown
        clock.now = 1020
        p3 = run(pres.start(PROF2, 'a01', RLN, ({'alice'}, set())))
        assert a.revoked.is_set() and pres.get(p1.id) is p1 and pres.grants == {b3}
        a3 = pres.grant(p3, ALICE)
        assert a3.hold()
        # the same presenter on the same project again, with the same audience: the first one is replaced
        clock.now = 1030
        p4 = run(pres.start(PROF, 'a01', RLN, (set(), {'INFO1'})))
        assert pres.get(p1.id) is None and b3.revoked.is_set() and a3.revoked.is_set() and pres.grants == set()
        assert pres.grant(p4, BOB).hold() and pres.grant(p4, ALICE).hold() and not pres.grant(p3, ALICE).hold()

    def test_a_group_that_changed_the_presenter_gone_and_the_shutdown(self):
        clock = Clock()
        presence = PR.Presence(clock=clock)
        members = FakeMemberships({'custom:TP': {'bob', 'dave'}})
        pres = PR.Presentations(presence, clock=clock, memberships=members)
        p = run(pres.start(PROF, 'a01', RLN, (set(), {'custom:TP'})))
        b, d = pres.grant(p, BOB), pres.grant(p, DAVE)
        assert b.hold() and d.hold() and not pres.grant(p, ALICE).hold()
        w = FakeWatcher()
        run(pres.attach_presenter(p.id, w))                        # the presenter is there: the tick ends nothing
        run(pres.tick(1500))
        assert pres.grants == {b, d}
        # bob leaves the group: nobody tells the presentations, the next tick finds out
        members.groups['custom:TP'] = {'dave'}
        assert not b.revoked.is_set()
        run(pres.tick(1510))
        assert b.revoked.is_set() and not d.revoked.is_set() and pres.grants == {d}
        # the presenter away for the grace period
        clock.now = 2000
        pres.detach_presenter(p.id, w)
        run(pres.tick(2059))
        assert not d.revoked.is_set()
        run(pres.tick(2060))
        assert d.revoked.is_set() and pres.grants == set() and pres.get(p.id) is None
        # the portal stops
        p = run(pres.start(PROF, 'a01', RLN, ({'bob'}, set())))
        b = pres.grant(p, BOB)
        assert b.hold()
        run(pres.shutdown())
        assert b.revoked.is_set() and pres.grants == set()

    def test_the_cut_waits_for_no_socket_of_the_presentation(self):
        """The sockets of the presentation are closed one after the other at its end, each
        awaited: a page that does not answer must not keep the others reading meanwhile."""
        async def go():
            clock, presence, pres = registries()
            p = await pres.start(PROF, 'a01', RLN, ({'bob', 'dave'}, set()))
            gate = asyncio.Event()

            class Slow(FakeWatcher):
                async def _close(self, code, reason):
                    await gate.wait()
                    await super()._close(code, reason)

            slow = Slow()
            await pres.attach_spectator(p.id, DAVE, slow)
            b, d = pres.grant(p, BOB), pres.grant(p, DAVE)
            assert b.hold() and d.hold()
            ending = asyncio.ensure_future(pres.end(p.id))
            for _ in range(20):
                await asyncio.sleep(0)
            assert not ending.done() and slow.closed is None       # still closing dave's page
            assert b.revoked.is_set() and d.revoked.is_set() and pres.grants == set()
            gate.set()
            assert await asyncio.wait_for(ending, 5) is p
            assert slow.closed == (PR.WS_PRESENTATION_ENDED, "the presentation has ended")
            # the same for a student taken out of an audience while another page is being closed
            gate.clear()
            p = await pres.start(PROF, 'a01', RLN, ({'bob', 'dave'}, set()))
            presence.add(DAVE, '/', FakeWatcher())
            await pres.resync({'dave'})
            slow = Slow()
            await pres.attach_spectator(p.id, DAVE, slow)
            b, d = pres.grant(p, BOB), pres.grant(p, DAVE)
            assert b.hold() and d.hold()
            changing = asyncio.ensure_future(pres.set_audience(p.id, (set(), set())))
            for _ in range(20):
                await asyncio.sleep(0)
            assert not changing.done() and b.revoked.is_set() and d.revoked.is_set()
            gate.set()
            await asyncio.wait_for(changing, 5)
        run(go())


# ---------------------------------------------------------------------------------------------
# through the portal
# ---------------------------------------------------------------------------------------------

async def start_project(h, headers, **body) -> str:
    resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py', **body}, headers={**headers, **P.CSRF})
    assert resp.status == 200, await resp.text()
    return [json.loads(l) for l in (await resp.text()).splitlines()][-1]['running_lab_name']


async def present(h, headers, rln, audience) -> dict:
    resp = await h.client.post('/api/presentations', json={'host': 'a01', 'rln': rln, 'audience': audience},
                               headers={**headers, **P.CSRF})
    assert resp.status == 201, await resp.text()
    return await resp.json()


async def nothing(ws, timeout=0.3):
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(ws.receive_json(), timeout)


async def receive_text(ws, kind, timeout=5.0) -> dict:
    """The next text frame of *kind* on a terminal WebSocket (the binary frames are skipped)."""
    async with asyncio.timeout(timeout):
        while True:
            msg = await ws.receive()
            assert msg.type in (aiohttp.WSMsgType.BINARY, aiohttp.WSMsgType.TEXT), msg
            if msg.type == aiohttp.WSMsgType.TEXT and json.loads(msg.data).get('t') == kind:
                return json.loads(msg.data)


async def receive_close(ws, timeout=5.0):
    """The close frame of a socket (the text frames before it are skipped); its code is the
    frame's data: what a browser gets as the close event's code."""
    async with asyncio.timeout(timeout):
        while True:
            msg = await ws.receive()
            if msg.type == aiohttp.WSMsgType.CLOSE:
                return msg
            assert msg.type == aiohttp.WSMsgType.TEXT, msg


async def collect_bytes(ws, n: int, timeout=5.0) -> bytes:
    out = b''
    async with asyncio.timeout(timeout):
        while len(out) < n:
            msg = await ws.receive()
            assert msg.type == aiohttp.WSMsgType.BINARY, msg
            out += msg.data
    return out


async def receive_closing(ws, timeout=5.0):
    """The close frame of a socket, whatever came before it: ``(code, text)``, what a browser
    gets as the code and the reason of the close event."""
    async with asyncio.timeout(timeout):
        while True:
            msg = await ws.receive()
            if msg.type == aiohttp.WSMsgType.CLOSE:
                return msg.data, msg.extra
            assert msg.type in (aiohttp.WSMsgType.TEXT, aiohttp.WSMsgType.BINARY), msg


async def held(h, n: int, timeout=5.0):
    """The portal holds *n* grants of spectators: one per socket relayed for them that is open."""
    async with asyncio.timeout(timeout):
        while len(h.portal.presentations.grants) != n:
            await asyncio.sleep(0.02)


ENDED = (PR.WS_PRESENTATION_ENDED, "the presentation has ended")


class TestWhatASpectatorIsRelayedEndsWithTheirPlace:
    """A real portal and a real agent: the sockets of the project a student opened as a
    spectator are closed by the portal when the presentation is no longer shown to them, with
    the code of the presentation sockets (4411).  A page closes them itself when it is told;
    a client that does not was relayed the presenter's terminal for as long as it liked."""

    @staticmethod
    async def a_terminal_of(h, base, who):
        term = await h.client.ws_connect(f'{base}/terminals/m1?cols=100&rows=30', headers=who,
                                         protocols=(TERMINAL_SUBPROTOCOL,))
        sid = (await asyncio.wait_for(term.receive_json(), 5))['session']
        await read_until(term, b'mock$')
        return term, sid

    @staticmethod
    async def watching(h, base, sid, who):
        term = await h.client.ws_connect(f'{base}/terminals/m1?join={sid}&private=1', headers=who,
                                         protocols=(TERMINAL_SUBPROTOCOL,))
        assert (await asyncio.wait_for(term.receive_json(), 5))['readonly'] is True
        await read_until(term, b'mock$')
        return term

    @staticmethod
    async def viewers(h, base, who, n: int):
        """The agent counts *n* read-only clients on the terminal: the agent's side of a socket
        the portal cut is closed too."""
        async with asyncio.timeout(5):
            while [t['viewers'] for t in (await (await h.client.get(base, headers=who)).json())['terminals']] != [n]:
                await asyncio.sleep(0.05)

    def test_out_of_the_audience_then_the_end(self, tmp_path):
        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER) as h:
                alice, bob, dave = P.who('alice', 'Alice'), P.who('bob', 'Bob'), P.who('dave')
                prof = P.who('prof', 'Pr. Of', groups=P.TEACHERS)
                rln = await start_project(h, alice)
                base = f'/api/projects/a01/{rln}'
                pid = (await present(h, prof, rln, ['bob', 'dave']))['id']
                grants = h.portal.presentations.grants
                prof_term, sid = await self.a_terminal_of(h, base, prof)
                bob_events = await h.client.ws_connect(f'{base}/events', headers=bob)
                bob_term, dave_term = await self.watching(h, base, sid, bob), await self.watching(h, base, sid, dave)
                await held(h, 3)
                assert sorted(g.identity.login for g in grants) == ['bob', 'bob', 'dave']
                assert {g.presentation.id for g in grants} == {pid}
                await self.viewers(h, base, prof, 2)
                # a socket its client closes gives its grant back
                extra = await h.client.ws_connect(f'{base}/events', headers=dave)
                await held(h, 4)
                await extra.close()
                await held(h, 3)
                # the owner and the presenter hold none: their sockets are their own
                alice_events = await h.client.ws_connect(f'{base}/events', headers=alice)
                prof_events = await h.client.ws_connect(f'{base}/events', headers=prof)
                await asyncio.sleep(0.2)
                assert len(grants) == 3
                # bob taken out of the audience: what he kept open is closed, on both sides
                resp = await h.client.put(f'/api/presentations/{pid}/audience', json={'audience': ['dave']},
                                          headers={**prof, **P.CSRF})
                assert resp.status == 200, await resp.text()
                assert await receive_closing(bob_events) == ENDED and await receive_closing(bob_term) == ENDED
                await held(h, 1)
                await self.viewers(h, base, prof, 1)
                # what the presenter types now is for dave alone
                await prof_term.send_bytes(b'echo AFTER\n')
                await read_until(prof_term, b'AFTER', after=b'echo AFTER')
                await read_until(dave_term, b'AFTER', after=b'echo AFTER')
                assert bob_term.closed and bob_events.closed
                assert (await bob_term.receive()).type == aiohttp.WSMsgType.CLOSED
                for path, protocols in ((f'{base}/events', ()), (f'{base}/terminals/m1?join={sid}&private=1',
                                                                 (TERMINAL_SUBPROTOCOL,))):
                    with pytest.raises(aiohttp.WSServerHandshakeError) as refused:
                        await h.client.ws_connect(path, headers=bob, protocols=protocols)
                    assert refused.value.status == 403
                # the presentation over: dave's too; the presenter's terminal and the events of
                # the owner and of the presenter, which are no spectator's, go on
                assert (await h.client.delete(f'/api/presentations/{pid}', headers={**prof, **P.CSRF})).status == 200
                assert await receive_closing(dave_term) == ENDED
                await held(h, 0)
                await self.viewers(h, base, prof, 0)
                await prof_term.send_bytes(b'echo ALIVE\n')
                await read_until(prof_term, b'ALIVE', after=b'echo ALIVE')
                assert not alice_events.closed and not prof_events.closed and not prof_term.closed
                assert (await receive_event(alice_events, 'terminals'))['terminals'][0]['id'] == sid
                for ws in (prof_term, alice_events, prof_events):
                    await ws.close()
        P.run(go())

    def test_a_newer_presentation_and_a_presenter_who_left(self, tmp_path):
        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER) as h:
                alice, bob, carol, dave = P.who('alice'), P.who('bob'), P.who('carol'), P.who('dave')
                prof, prof2 = P.who('prof', groups=P.TEACHERS), P.who('prof2', groups=P.TEACHERS)
                rln, other = await start_project(h, alice), await start_project(h, carol)
                base = f'/api/projects/a01/{rln}'
                p1 = (await present(h, prof, rln, ['bob', 'dave']))['id']
                bob_events = await h.client.ws_connect(f'{base}/events', headers=bob)
                dave_events = await h.client.ws_connect(f'{base}/events', headers=dave)
                await held(h, 2)
                # another instructor shows bob another project: he is no spectator of the first any more
                p2 = (await present(h, prof2, other, ['bob']))['id']
                assert await receive_closing(bob_events) == ENDED and not dave_events.closed
                await held(h, 1)
                assert (await h.client.get(base, headers=bob)).status == 403
                assert (await h.client.get(f'/api/projects/a01/{other}', headers=bob)).status == 200
                assert (await h.client.delete(f'/api/presentations/{p2}', headers={**prof2, **P.CSRF})).status == 200
                assert (await h.client.get(base, headers=bob)).status == 200       # shown the first one again
                # the presenter's page gone for the grace period: the tick ends the presentation
                p = h.portal.presentations.get(p1)
                await h.portal.presentations.tick(p.presenter_absent_since + PR.PRESENTER_GRACE)
                assert await receive_closing(dave_events) == ENDED
                await held(h, 0)
                assert h.portal.presentations.listing() == []
        P.run(go())

    def test_a_socket_being_opened_while_the_presentation_ends(self, tmp_path):
        """The request is checked, then the socket to the agent is opened (awaits), then the
        browser's is accepted: an end in between must not leave a live socket behind, and
        nothing of the project is piped through it: the close frame is all its client gets (the
        agent sends the text of a terminal as soon as its socket is open)."""
        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER) as h:
                alice, bob, prof = P.who('alice'), P.who('bob'), P.who('prof', groups=P.TEACHERS)
                rln = await start_project(h, alice)
                base = f'/api/projects/a01/{rln}'
                prof_term, sid = await self.a_terminal_of(h, base, prof)
                await prof_term.send_bytes(b'echo SHOWN\n')
                await read_until(prof_term, b'SHOWN', after=b'echo SHOWN')
                session = h.portal.relay.session
                real = session.ws_connect
                for path, protocols in ((f'{base}/terminals/m1?join={sid}&private=1', (TERMINAL_SUBPROTOCOL,)),
                                        (f'{base}/events', ())):
                    pid = (await present(h, prof, rln, ['bob']))['id']
                    entered, release = asyncio.Event(), asyncio.Event()

                    async def slow(*args, **kwargs):
                        entered.set()
                        await release.wait()
                        agent_ws = await real(*args, **kwargs)
                        await asyncio.sleep(0.3)        # what the agent sends first has arrived
                        return agent_ws

                    session.ws_connect = slow
                    try:
                        opening = asyncio.ensure_future(h.client.ws_connect(path, headers=bob, protocols=protocols))
                        await asyncio.wait_for(entered.wait(), 5)
                        resp = await h.client.delete(f'/api/presentations/{pid}', headers={**prof, **P.CSRF})
                        assert resp.status == 200
                        release.set()
                        ws = await asyncio.wait_for(opening, 5)
                    finally:
                        session.ws_connect = real
                    first = await asyncio.wait_for(ws.receive(), 5)
                    assert (first.type, first.data, first.extra) == (aiohttp.WSMsgType.CLOSE, *ENDED), (path, first)
                    assert h.portal.presentations.grants == set()
                # the same socket of a spectator whose presentation goes on starts with the terminal's text
                await present(h, prof, rln, ['bob'])
                term = await h.client.ws_connect(f'{base}/terminals/m1?join={sid}&private=1', headers=bob,
                                                 protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await asyncio.wait_for(term.receive_json(), 5))['readonly'] is True
                await read_until(term, b'SHOWN')
                await term.close()
                await prof_term.close()
        P.run(go())

    def test_no_task_is_left_waiting(self, tmp_path):
        """Each relayed socket of a spectator waits for the end of its grant in a task of its
        own: gone with the socket, whoever closed it."""
        async def go():
            def waiting():
                return sum(1 for t in asyncio.all_tasks() if getattr(t.get_coro(), '__qualname__', '') == 'Event.wait')

            async with P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER) as h:
                alice, bob, prof = P.who('alice'), P.who('bob'), P.who('prof', groups=P.TEACHERS)
                rln = await start_project(h, alice)
                base = f'/api/projects/a01/{rln}'
                pid = (await present(h, prof, rln, ['bob']))['id']
                before = waiting()
                sockets = [await h.client.ws_connect(f'{base}/events', headers=bob) for _ in range(4)]
                await held(h, 4)
                assert waiting() == before + 4
                await sockets[0].close()                           # by the client
                await held(h, 3)
                assert (await h.client.delete(f'/api/presentations/{pid}', headers={**prof, **P.CSRF})).status == 200
                for ws in sockets[1:]:                             # by the portal
                    assert await receive_closing(ws) == ENDED
                async with asyncio.timeout(5):
                    while waiting() != before:
                        await asyncio.sleep(0.02)
                assert h.portal.presentations.grants == set()
        P.run(go())


class TestPresentationThroughThePortal:
    def test_lifecycle(self, tmp_path):
        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER) as h:
                alice, bob = P.who('alice', 'Alice', group='INFO1'), P.who('bob', 'Bob', group='INFO1')
                carol, prof = P.who('carol', group='INFO2'), P.who('prof', 'Pr. Of', groups=P.TEACHERS)
                rln = await start_project(h, alice)
                # the presence sockets and the list of the connected users
                bob_ws = await h.client.ws_connect('/api/presence/ws?page=/projects', headers=bob)
                carol_ws = await h.client.ws_connect('/api/presence/ws', headers=carol)
                assert (await h.client.get('/api/presence', headers=bob)).status == 403
                rows = await (await h.client.get('/api/presence', headers=prof)).json()
                assert [(r['login'], r['group'], r['pages'], r['presentation']) for r in rows] == \
                    [('bob', 'INFO1', ['/projects'], None), ('carol', 'INFO2', [], None)]
                # the start: bob by login, carol by her group; both told at once
                assert (await h.client.post('/api/presentations', json={'host': 'a01', 'rln': rln, 'audience': ['bob']},
                                            headers={**bob, **P.CSRF})).status == 403
                assert (await h.client.post('/api/presentations', json={'host': 'nope', 'rln': rln, 'audience': []},
                                            headers={**prof, **P.CSRF})).status == 404
                assert (await h.client.post('/api/presentations', json={'host': 'a01', 'rln': 'x', 'audience': []},
                                            headers={**prof, **P.CSRF})).status == 400
                assert (await h.client.post('/api/presentations', json={'host': 'a01', 'rln': rln, 'audience': 'bob'},
                                            headers={**prof, **P.CSRF})).status == 400
                p = await present(h, prof, rln, {'logins': ['bob'], 'groups': ['INFO2']})
                pid = p['id']
                assert (p['host'], p['rln'], p['presenter']) == ('a01', rln, {'login': 'prof', 'fullname': 'Pr. Of'})
                assert p['audience'] == {'logins': ['bob'], 'groups': ['department:INFO2']} \
                    and (p['count'], p['connected']) == (2, 0)
                told = {'t': 'presentation', 'id': pid, 'url': f'/present/{pid}', 'presenter': 'Pr. Of'}
                assert await asyncio.wait_for(bob_ws.receive_json(), 5) == told
                assert await asyncio.wait_for(carol_ws.receive_json(), 5) == told
                # a student of the group connecting later is told at once
                dave_ws = await h.client.ws_connect('/api/presence/ws', headers=P.who('dave', group='INFO2'))
                assert await asyncio.wait_for(dave_ws.receive_json(), 5) == told
                rows = await (await h.client.get('/api/presence', headers=prof)).json()
                assert {r['login']: r['presentation'] for r in rows} == {'bob': pid, 'carol': pid, 'dave': pid}
                # the page of a spectator, framed; the other pages keep the strict policy
                page = await h.client.get(f'/present/{pid}', headers=bob)
                assert page.status == 200 and rln in await page.text()
                assert "frame-ancestors 'self'" in page.headers['Content-Security-Policy']
                assert page.headers['X-Frame-Options'] == 'SAMEORIGIN'
                assert (await h.client.get(f'/present/{pid}', headers=alice)).status == 403     # the owner is not in it
                assert (await h.client.get(f'/present/{pid}', headers=prof)).status == 403      # nor the presenter
                assert (await h.client.get('/present/nope', headers=bob)).status == 404
                assert (await h.client.get(f'/present/{pid}', allow_redirects=False)).status == 302
                other = await h.client.get('/projects', headers=bob)
                assert "frame-ancestors 'none'" in other.headers['Content-Security-Policy']
                assert other.headers['X-Frame-Options'] == 'DENY'
                # the API of a presentation
                assert (await h.client.get('/api/presentations', headers=bob)).status == 403
                assert [x['id'] for x in await (await h.client.get('/api/presentations', headers=prof)).json()] == [pid]
                assert (await h.client.get(f'/api/presentations/{pid}', headers=bob)).status == 200
                assert (await h.client.get(f'/api/presentations/{pid}', headers=prof)).status == 200
                assert (await h.client.get(f'/api/presentations/{pid}', headers=alice)).status == 403
                assert (await h.client.put(f'/api/presentations/{pid}/view', json={'view': {}},
                                           headers={**bob, **P.CSRF})).status == 403
                assert (await h.client.put(f'/api/presentations/{pid}/audience', json={'audience': []},
                                           headers={**bob, **P.CSRF})).status == 403
                assert (await h.client.put(f'/api/presentations/{pid}/view', json={'view': {}},
                                           headers=prof)).status == 403                        # no CSRF header
                # the sockets: the presenter's counts, a spectator's view
                prof_ws = await h.client.ws_connect(f'/api/presentations/{pid}/ws', headers=prof)
                assert await asyncio.wait_for(prof_ws.receive_json(), 5) == {'t': 'audience', 'count': 3, 'connected': 0}
                bob_pws = await h.client.ws_connect(f'/api/presentations/{pid}/ws', headers=bob)
                assert await asyncio.wait_for(bob_pws.receive_json(), 5) == {'t': 'view', 'view': {}}
                assert await asyncio.wait_for(prof_ws.receive_json(), 5) == {'t': 'audience', 'count': 3, 'connected': 1}
                with pytest.raises(aiohttp.WSServerHandshakeError):
                    await h.client.ws_connect(f'/api/presentations/{pid}/ws', headers=alice)
                view = {'tab': 'terminals', 'instructorView': False, 'terminals': {'open': [], 'active': None}}
                resp = await h.client.put(f'/api/presentations/{pid}/view', json={'view': view}, headers={**prof, **P.CSRF})
                assert resp.status == 204
                assert await asyncio.wait_for(bob_pws.receive_json(), 5) == {'t': 'view', 'view': view}
                assert (await h.client.put(f'/api/presentations/{pid}/view', json={'view': [1]},
                                           headers={**prof, **P.CSRF})).status == 400
                assert (await (await h.client.get(f'/api/presentations/{pid}', headers=bob)).json())['view'] == view
                # the audience edited: carol by login now, her group dropped: dave leaves
                resp = await h.client.put(f'/api/presentations/{pid}/audience',
                                          json={'audience': {'logins': ['bob', 'carol'], 'groups': []}},
                                          headers={**prof, **P.CSRF})
                assert resp.status == 200 and (await resp.json())['count'] == 2
                assert await asyncio.wait_for(dave_ws.receive_json(), 5) == {'t': 'presentation', 'id': pid, 'ended': True}
                assert await asyncio.wait_for(prof_ws.receive_json(), 5) == {'t': 'audience', 'count': 2, 'connected': 1}
                # the end: the presenter or an instructor; every socket closed, the browsers told
                assert (await h.client.delete(f'/api/presentations/{pid}', headers={**bob, **P.CSRF})).status == 403
                assert (await h.client.delete(f'/api/presentations/{pid}', headers={**prof, **P.CSRF})).status == 200
                assert (await receive_close(bob_pws)).data == 4411     # the frame: what a browser sees
                assert (await receive_close(prof_ws)).data == 4411
                over = {'t': 'presentation', 'id': pid, 'ended': True}
                assert await asyncio.wait_for(bob_ws.receive_json(), 5) == over
                assert await asyncio.wait_for(carol_ws.receive_json(), 5) == over
                gone = await h.client.ws_connect(f'/api/presentations/{pid}/ws', headers=bob)
                assert (await receive_close(gone)).data == 4411
                assert (await h.client.get(f'/present/{pid}', headers=bob)).status == 404
                assert (await h.client.delete(f'/api/presentations/{pid}', headers={**prof, **P.CSRF})).status == 404
                for ws in (bob_ws, carol_ws, dave_ws):
                    await ws.close()
        P.run(go())

    def test_pointer_over_the_socket(self, tmp_path):
        """The presenter's page sends its mouse pointer as text frames of its presentation socket,
        relayed to the spectators' sockets as they come (a frame that is not JSON, not a pointer or
        refused changes nothing, and so does a spectator's frame); a spectator attaching later gets
        the view then the pointer; the presenter's socket closing drops it; the `selection` of the
        view is opaque to the portal."""
        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER) as h:
                alice, bob, carol = P.who('alice'), P.who('bob'), P.who('carol')
                prof = P.who('prof', 'Pr. Of', groups=P.TEACHERS)
                rln = await start_project(h, alice)
                pid = (await present(h, prof, rln, ['bob', 'carol']))['id']
                prof_ws = await h.client.ws_connect(f'/api/presentations/{pid}/ws', headers=prof)
                assert (await asyncio.wait_for(prof_ws.receive_json(), 5))['t'] == 'audience'
                bob_ws = await h.client.ws_connect(f'/api/presentations/{pid}/ws', headers=bob)
                assert await asyncio.wait_for(bob_ws.receive_json(), 5) == {'t': 'view', 'view': {}}
                carol_ws = await h.client.ws_connect(f'/api/presentations/{pid}/ws', headers=carol)
                assert await asyncio.wait_for(carol_ws.receive_json(), 5) == {'t': 'view', 'view': {}}
                locator = {'tab': 'informations', 'path': [0, 3, 0], 'offset': 12, 'len': 40, 'fy': 0.5}
                await prof_ws.send_str('not json')
                await prof_ws.send_json({'t': 'other', 'pointer': locator})
                await prof_ws.send_json({'t': 'pointer', 'pointer': [1]})            # refused, ignored
                await prof_ws.send_json({'t': 'pointer', 'pointer': locator})
                assert await asyncio.wait_for(bob_ws.receive_json(), 5) == {'t': 'pointer', 'pointer': locator}
                assert await asyncio.wait_for(carol_ws.receive_json(), 5) == {'t': 'pointer', 'pointer': locator}
                # a spectator's frame changes nothing
                await bob_ws.send_json({'t': 'pointer', 'pointer': {'tab': 'x', 'path': [], 'fx': 0, 'fy': 0}})
                with pytest.raises(TimeoutError):
                    await asyncio.wait_for(carol_ws.receive_json(), 0.5)
                # a spectator attaching later: the view, then the pointer
                late = await h.client.ws_connect(f'/api/presentations/{pid}/ws', headers=bob)
                assert await asyncio.wait_for(late.receive_json(), 5) == {'t': 'view', 'view': {}}
                assert await asyncio.wait_for(late.receive_json(), 5) == {'t': 'pointer', 'pointer': locator}
                # the selection travels with the view, opaque; the pointer is not in the JSON of the API
                view = {'tab': 'informations', 'selection': {'tab': 'informations', 'start': {'path': [0, 3, 0], 'offset': 2, 'len': 40},
                                                             'end': {'path': [0, 3, 0], 'offset': 9, 'len': 40}}}
                resp = await h.client.put(f'/api/presentations/{pid}/view', json={'view': view}, headers={**prof, **P.CSRF})
                assert resp.status == 204
                assert await asyncio.wait_for(bob_ws.receive_json(), 5) == {'t': 'view', 'view': view}
                assert await asyncio.wait_for(carol_ws.receive_json(), 5) == {'t': 'view', 'view': view}
                assert 'pointer' not in await (await h.client.get(f'/api/presentations/{pid}', headers=prof)).json()
                # the presenter's socket closes: the spectators lose the pointer
                await prof_ws.close()
                assert await asyncio.wait_for(carol_ws.receive_json(), 5) == {'t': 'pointer', 'pointer': None}
                for ws in (bob_ws, carol_ws, late):
                    await ws.close()
        P.run(go())

    def test_evaluation_table_of_the_presenter(self, tmp_path):
        """The spectators show the table of the presenter's Evaluation tab as their page sends it
        (PUT .../evaluation: the presenter's own self-evaluation may be letters no archive holds),
        at attach and on every change; they no longer read the last archived evaluation."""
        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER) as h:
                bob, prof = P.who('bob', 'Bob'), P.who('prof', 'Pr. Of', groups=P.TEACHERS)
                rln = await start_project(h, prof)                 # the instructor's own project
                pid = (await present(h, prof, rln, ['bob']))['id']
                table = {'header': ['Element', 'Grade', 'Max grade'],
                         'rows': [{'kind': 'element', 'bold': False, 'span': False,
                                   'cells': [{'text': 'Default route of m1', 'color': None, 'align': 'left'},
                                             {'text': 'OK', 'color': '#c8e6c9', 'align': 'center'},
                                             {'text': '', 'color': None, 'align': 'center'}]}],
                         'caption': '', 'title': ''}
                assert (await h.client.put(f'/api/presentations/{pid}/evaluation', json={'evaluation': table},
                                           headers={**bob, **P.CSRF})).status == 403          # the presenter only
                assert (await h.client.put(f'/api/presentations/{pid}/evaluation', json={'evaluation': table},
                                           headers=prof)).status == 403                        # no CSRF header
                assert (await h.client.put(f'/api/presentations/{pid}/evaluation', json={'evaluation': [1]},
                                           headers={**prof, **P.CSRF})).status == 400
                big = {**table, 'caption': 'x' * PR.MAX_EVALUATION_BYTES}
                assert (await h.client.put(f'/api/presentations/{pid}/evaluation', json={'evaluation': big},
                                           headers={**prof, **P.CSRF})).status == 413
                bob_ws = await h.client.ws_connect(f'/api/presentations/{pid}/ws', headers=bob)
                assert await asyncio.wait_for(bob_ws.receive_json(), 5) == {'t': 'view', 'view': {}}
                resp = await h.client.put(f'/api/presentations/{pid}/evaluation', json={'evaluation': table},
                                          headers={**prof, **P.CSRF})
                assert resp.status == 204
                assert await asyncio.wait_for(bob_ws.receive_json(), 5) == {'t': 'evaluation', 'evaluation': table}
                # a page of bob's opened now: the view, then the table; the listing stays small
                late = await h.client.ws_connect(f'/api/presentations/{pid}/ws', headers=bob)
                assert await asyncio.wait_for(late.receive_json(), 5) == {'t': 'view', 'view': {}}
                assert await asyncio.wait_for(late.receive_json(), 5) == {'t': 'evaluation', 'evaluation': table}
                assert 'evaluation' not in await (await h.client.get(f'/api/presentations/{pid}', headers=bob)).json()
                # the last archived evaluation is no longer relayed to a spectator
                assert (await h.client.get(f'/api/projects/a01/{rln}/evaluation', headers=bob)).status == 403
                await late.close()
                await bob_ws.close()
        P.run(go())

    def test_spectator_relays(self, tmp_path):
        async def go():
            log = tmp_path / 'mock.log'
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER,
                                 mock_env={'MOCK_SRE_LOG': str(log)}) as h:
                alice, bob, prof = P.who('alice', 'Alice'), P.who('bob', 'Bob'), P.who('prof', 'Pr. Of', groups=P.TEACHERS)
                rln = await start_project(h, alice)
                base = f'/api/projects/a01/{rln}'
                assert (await h.client.get(base, headers=bob)).status == 403                   # before the presentation
                pid = (await present(h, prof, rln, ['bob']))['id']
                data = await (await h.client.get(base, headers=bob)).json()
                assert data['owner'] == 'alice' and data['running_lab_name'] == rln and data['host'] == 'a01'
                assert 'answers_readonly' not in data      # no flag: the portal refuses a spectator's PUT (below)
                assert (await h.client.get(f'{base}/evaluation', headers=bob)).status == 403   # the presenter's table comes by the presentation socket
                assert (await h.client.get(f'{base}/schema.svg?curved=1', headers=bob)).status in (200, 500)
                assert (await h.client.post(f'{base}/touch', headers={**bob, **P.CSRF})).status == 204
                # everything that acts on the project, and the project page itself
                assert (await h.client.put(f'{base}/answers', json={'answers': {}}, headers={**bob, **P.CSRF})).status == 403
                assert (await h.client.post(f'{base}/eval', headers={**bob, **P.CSRF})).status == 403
                assert (await h.client.post(f'{base}/states/final', headers={**bob, **P.CSRF})).status == 403
                assert (await h.client.get(f'{base}/schema.pdf', headers=bob)).status == 403
                assert (await h.client.post(f'{base}/display', headers={**bob, **P.CSRF})).status == 403
                assert (await h.client.delete(base, headers={**bob, **P.CSRF})).status == 403
                assert (await h.client.get(f'/projects/a01/{rln}', headers=bob)).status == 403
                # another student is still refused
                assert (await h.client.get(base, headers=P.who('carol'))).status == 403
                # the events socket (quiet until something happens: the presenter's terminal below)
                events = await h.client.ws_connect(f'{base}/events', headers=bob)
                # the terminals: a spectator only joins what the presenter opened, read-only
                with pytest.raises(aiohttp.WSServerHandshakeError):
                    await h.client.ws_connect(f'{base}/terminals/m1', headers=bob, protocols=(TERMINAL_SUBPROTOCOL,))
                prof_term = await h.client.ws_connect(f'{base}/terminals/m1?cols=100&rows=30', headers=prof,
                                                      protocols=(TERMINAL_SUBPROTOCOL,))
                ready = await asyncio.wait_for(prof_term.receive_json(), 5)
                sid = ready['session']
                assert ready['readonly'] is False and (ready['cols'], ready['rows']) == (100, 30)
                await read_until(prof_term, b'mock$')
                assert (await receive_event(events, 'terminals'))['terminals'][0]['id'] == sid
                bob_term = await h.client.ws_connect(f'{base}/terminals/m1?join={sid}&cols=20&rows=5&private=1',
                                                     headers=bob, protocols=(TERMINAL_SUBPROTOCOL,))
                ready = await asyncio.wait_for(bob_term.receive_json(), 5)
                assert ready['readonly'] is True and ready['joined'] and (ready['clients'], ready['viewers']) == (1, 1)
                assert (ready['cols'], ready['rows']) == (100, 30)
                await read_until(bob_term, b'mock$')                       # the replay
                await bob_term.send_bytes(b'echo NOPE\n')                 # dropped by the portal
                await bob_term.send_str(json.dumps({'t': 'resize', 'cols': 10, 'rows': 3}))
                await prof_term.send_str(json.dumps({'t': 'resize', 'cols': 90, 'rows': 25}))
                size = await receive_text(bob_term, 'size')
                assert (size['cols'], size['rows']) == (90, 25)
                await prof_term.send_bytes(b'echo STILL\n')
                out = await read_until(prof_term, b'STILL', after=b'echo STILL')
                assert b'NOPE' not in out
                await read_until(bob_term, b'STILL', after=b'echo STILL')  # the spectator sees it
                connects = [json.loads(l) for l in log.read_text().splitlines() if '"connect"' in l]
                assert len(connects) == 1 and connects[0]['username'] == 'prof'   # the presenter's shell, nothing of bob's
                await bob_term.close()
                await prof_term.close()
                await events.close()
                # the presentation over: the spectator is a stranger again
                assert (await h.client.delete(f'/api/presentations/{pid}', headers={**prof, **P.CSRF})).status == 200
                assert (await h.client.get(base, headers=bob)).status == 403
        P.run(go())

    def test_spectator_gestures_are_not_the_owners(self, tmp_path):
        """An instructor presents their own project: the requests of the spectators carry the
        identity of the presenter, here the owner, but nothing a spectator's page sends on the
        events socket reaches the agent, and its keep-alive is no action: the last action of
        the project (the Last action column of the Watch page) stays the owner's."""
        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER) as h:
                bob, prof = P.who('bob', 'Bob'), P.who('prof', 'Pr. Of', groups=P.TEACHERS)
                rln = await start_project(h, prof)
                base = f'/api/projects/a01/{rln}'
                await present(h, prof, rln, ['bob'])

                async def last_action():
                    return (await (await h.client.get('/api/watch', headers=prof)).json())[0]['last_action']

                spectator = await h.client.ws_connect(f'{base}/events', headers=bob)
                await spectator.send_str(json.dumps({'t': 'activity', 'ago': 0}))
                assert (await h.client.post(f'{base}/touch', headers={**bob, **P.CSRF})).status == 204
                await asyncio.sleep(0.3)
                assert await last_action() is None
                own = await h.client.ws_connect(f'{base}/events', headers=prof)
                await own.send_str(json.dumps({'t': 'activity', 'ago': 0}))
                async with asyncio.timeout(5):
                    while await last_action() is None:
                        await asyncio.sleep(0.02)
                await own.close()
                await spectator.close()
        P.run(go())

    def test_instructor_view_follows_the_presenter(self, tmp_path):
        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER) as h:
                bob, prof = P.who('bob'), P.who('prof', 'Pr. Of', groups=P.TEACHERS)
                rln = await start_project(h, prof, instructor_mode=True)
                base = f'/api/projects/a01/{rln}'
                pid = (await present(h, prof, rln, ['bob']))['id']
                view = (await (await h.client.get(base, headers=bob)).json())['project']
                assert view['instructor_mode'] and view['has_instructor_texts'] and not view['instructor_view']
                assert 'Solution' not in view['informations_html'] and 'log' not in view['tabs']
                # the spectator's own ?view= is ignored
                view = (await (await h.client.get(f'{base}?view=instructor', headers=bob)).json())['project']
                assert not view['instructor_view']
                # the presenter turns the instructor texts on: the spectators get them
                resp = await h.client.put(f'/api/presentations/{pid}/view', json={'view': {'instructorView': True}},
                                          headers={**prof, **P.CSRF})
                assert resp.status == 204
                view = (await (await h.client.get(base, headers=bob)).json())['project']
                assert view['instructor_view'] and 'Solution' in view['informations_html'] and 'log' in view['tabs']
                resp = await h.client.put(f'/api/presentations/{pid}/view', json={'view': {'instructorView': 'yes'}},
                                          headers={**prof, **P.CSRF})
                assert resp.status == 204                                 # not a bool: the student view
                view = (await (await h.client.get(base, headers=bob)).json())['project']
                assert not view['instructor_view']
        P.run(go())

    def test_students_watching_a_debug_project_get_no_hidden_machine(self, tmp_path):
        """A debug project shows its instructor the hidden machines of the lab; the students it is
        presented to are relayed under the presenter's identity, flagged ``spectator`` for the
        agent, and get none of them: no entry in the machine list, no Full Schema (tab and
        drawing), no log (tab and file), whatever the presenter's Instructor mode button, which
        still gives them the instructor texts.  An instructor is served under their own identity."""
        import shutil

        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER) as h:
                bob, prof = P.who('bob'), P.who('prof', 'Pr. Of', groups=P.TEACHERS)
                colleague = P.who('prof2', groups=P.TEACHERS)
                rln = await start_project(h, prof, debug_project=True)
                base = f'/api/projects/a01/{rln}'
                pid = (await present(h, prof, rln, ['bob']))['id']
                mine = (await (await h.client.get(base, headers=prof)).json())['project']
                assert [(m['name'], m['hidden']) for m in mine['machines']] == [('m1', False), ('m2', False), ('probe', True)]
                assert {'full_schema', 'log', 'data'} <= set(mine['tabs'])
                assert mine['container_engine'] == 'kathara'          # a debug project tells its instructor the engine
                # what the agents are asked about the Data of the lab, and for whom
                asked, relayed = [], h.portal.relay.json

                async def spy(host, identity, method, path, **kwargs):
                    if path.endswith('/data'):
                        asked.append((identity.login, identity.spectator))
                    return await relayed(host, identity, method, path, **kwargs)
                h.portal.relay.json = spy
                for button in (False, True):
                    resp = await h.client.put(f'/api/presentations/{pid}/view', json={'view': {'instructorView': button}},
                                              headers={**prof, **P.CSRF})
                    assert resp.status == 204
                    data = await (await h.client.get(base, headers=bob)).json()
                    theirs = data['project']
                    assert [m['name'] for m in theirs['machines']] == ['m1', 'm2']
                    assert [d['name'] for d in theirs['terminal_devices'] if d['kind'] == 'machine'] == ['m1', 'm2']
                    assert theirs['tabs'] == [t for t in mine['tabs'] if t not in ('full_schema', 'log', 'data')]
                    assert theirs['instructor_view'] is button and theirs['debug_project']
                    assert 'probe' not in json.dumps(data)
                    assert theirs['container_engine'] == ''           # a student is not told the engine
                    assert (await h.client.get(f'{base}/log', headers=bob)).status == 403
                    # the Data of the lab (its secrets): refused by the portal itself, as the page
                    # of the presentation asks and as a student may write the request; no agent asked
                    for query in ('', f'?presentation={pid}', '?view=instructor', f'?presentation={pid}&view=instructor'):
                        resp = await h.client.get(f'{base}/data{query}', headers=bob)
                        assert resp.status == 403 and STUB_DATA_SECRET not in await resp.text(), query
                    assert asked == [] and STUB_DATA_SECRET not in json.dumps(data)
                    if shutil.which('neato'):
                        for query in ('', '?hidden=1'):
                            resp = await h.client.get(f'{base}/schema.svg{query}', headers=bob)
                            assert resp.status == 200 and 'probe' not in await resp.text()
                # the presenter, and any other instructor, still have it all
                for instructor in (prof, colleague):
                    view = (await (await h.client.get(base, headers=instructor)).json())['project']
                    assert 'probe' in [m['name'] for m in view['machines']] and {'full_schema', 'log'} <= set(view['tabs'])
                    assert view['tabs'][-1] == 'data'
                    assert (await h.client.get(f'{base}/log', headers=instructor)).status == 200
                    # an instructor of the audience asks from the page of the presentation as well
                    for query in ('', f'?presentation={pid}'):
                        resp = await h.client.get(f'{base}/data{query}', headers=instructor)
                        assert resp.status == 200 and await resp.json() == {'type': STUB_DATA_TYPE, 'data': STUB_DATA}
                    if shutil.which('neato'):
                        resp = await h.client.get(f'{base}/schema.svg?hidden=1', headers=instructor)
                        assert 'probe' in await resp.text()
                assert asked == [('prof', False)] * 2 + [('prof2', False)] * 2
        P.run(go())

    def test_an_instructor_of_the_audience_is_free_and_new_pages_are_told(self, tmp_path):
        """What the presence sockets are told: ``free`` for an instructor of the audience (their
        browser lets them leave the presentation), and every page opened while it runs, once."""
        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER) as h:
                alice, bob, carol = P.who('alice'), P.who('bob'), P.who('carol')
                prof, prof2 = P.who('prof', 'Pr. Of', groups=P.TEACHERS), P.who('prof2', groups=P.TEACHERS)
                rln = await start_project(h, alice)
                bob_ws = await h.client.ws_connect('/api/presence/ws?page=/projects', headers=bob)
                prof2_ws = await h.client.ws_connect('/api/presence/ws?page=/watch', headers=prof2)
                pid = (await present(h, prof, rln, ['bob', 'carol', 'prof2']))['id']
                told = {'t': 'presentation', 'id': pid, 'url': f'/present/{pid}', 'presenter': 'Pr. Of'}
                assert await asyncio.wait_for(bob_ws.receive_json(), 5) == told
                assert await asyncio.wait_for(prof2_ws.receive_json(), 5) == {**told, 'free': True}
                # a page opened meanwhile is told at once; the pages that knew are not told again
                bob_ws2 = await h.client.ws_connect('/api/presence/ws?page=/open', headers=bob)
                prof2_ws2 = await h.client.ws_connect('/api/presence/ws?page=/projects', headers=prof2)
                assert await asyncio.wait_for(bob_ws2.receive_json(), 5) == told
                assert await asyncio.wait_for(prof2_ws2.receive_json(), 5) == {**told, 'free': True}
                # the first page of a login connecting during the presentation: told, once
                carol_ws = await h.client.ws_connect('/api/presence/ws?page=/projects', headers=carol)
                assert await asyncio.wait_for(carol_ws.receive_json(), 5) == told
                for ws in (bob_ws, bob_ws2, prof2_ws, prof2_ws2, carol_ws):
                    await nothing(ws)
                # an instructor who left it in their browser is still in the audience: the page
                # of the presentation is theirs to come back to
                assert (await h.client.get(f'/present/{pid}', headers=prof2)).status == 200
                for ws in (bob_ws, bob_ws2, prof2_ws, prof2_ws2, carol_ws):
                    await ws.close()
        P.run(go())

    def test_presenter_grace_through_the_portal(self, tmp_path):
        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER) as h:
                alice, bob, prof = P.who('alice'), P.who('bob'), P.who('prof', groups=P.TEACHERS)
                rln = await start_project(h, alice)
                pid = (await present(h, prof, rln, ['bob']))['id']
                bob_pws = await h.client.ws_connect(f'/api/presentations/{pid}/ws', headers=bob)
                await asyncio.wait_for(bob_pws.receive_json(), 5)
                pres = h.portal.presentations
                now = pres.clock()
                await pres.tick(now + PR.PRESENTER_GRACE - 1)
                assert pres.get(pid) is not None
                await pres.tick(now + PR.PRESENTER_GRACE)
                assert pres.listing() == []
                assert (await receive_close(bob_pws)).data == 4411
        P.run(go())

    def test_access_log_lines(self, tmp_path):
        over = {**P.PROXY_OVER, 'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False}}

        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=over) as h:
                alice, bob, prof = P.who('alice'), P.who('bob'), P.who('prof', groups=P.TEACHERS)
                rln = await start_project(h, alice)
                bob_ws = await h.client.ws_connect('/api/presence/ws?page=/projects', headers=bob)
                pid = (await present(h, prof, rln, {'logins': ['bob'], 'groups': ['INFO9']}))['id']
                await asyncio.wait_for(bob_ws.receive_json(), 5)
                assert (await h.client.get(f'/present/{pid}', headers=bob)).status == 200
                events = await h.client.ws_connect(f'/api/projects/a01/{rln}/events', headers=bob)
                await events.close()
                await h.client.put(f'/api/presentations/{pid}/audience', json={'audience': ['bob']},
                                   headers={**prof, **P.CSRF})
                await h.client.put(f'/api/presentations/{pid}/view', json={'view': {'tab': 'schema'}},
                                   headers={**prof, **P.CSRF})
                await h.client.delete(f'/api/presentations/{pid}', headers={**prof, **P.CSRF})
                await bob_ws.close()
                return rln, pid

        rln, pid = P.run(go())
        lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
        by_event = {}
        for line in lines:
            by_event.setdefault(line['event'], []).append(line)
        start = by_event['present_start'][0]
        assert (start['login'], start['host'], start['rln'], start['audience'], start['status']) == ('prof', 'a01', rln, '2', '201')
        opened = by_event['present_open'][0]
        assert (opened['login'], opened['host'], opened['rln'], opened['presenter'], opened['id']) == ('bob', 'a01', rln, 'prof', pid)
        assert by_event['present_audience'][0]['audience'] == '1' and by_event['present_stop'][0]['login'] == 'prof'
        close = [l for l in by_event['project_close'] if l['login'] == 'bob'][0]
        assert close['spectator'] == '1' and close['rln'] == rln
        assert 'spectator' not in by_event['project_open'][0]                     # not known when the socket opens
        text = (tmp_path / 'access.log').read_text()
        assert 'presence' not in text and '/view' not in text         # neither the presence socket nor the view
        assert 'pointer' not in text                                   # nor the pointer frames of the presenter
        bob_session = [l for l in by_event['session_close'] if l['login'] == 'bob'][0]
        assert bob_session['requests'] == '2' and bob_session['projects'] == rln    # the page and the events socket


class TestSpectatorDisplay:
    def test_view_only_stream(self, tmp_path):
        runtime_dir = Path(tempfile.mkdtemp(prefix='sre-x11-', dir='/tmp'))    # short: an AF_UNIX path

        async def go():
            display = P.TestDisplayThroughThePortal.display_over(runtime_dir)
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER, mock_env={'MOCK_X11': '1'},
                                 agent_over=display) as h:
                alice, bob, prof = P.who('alice'), P.who('bob'), P.who('prof', groups=P.TEACHERS)
                rln = await start_project(h, alice)
                base = f'/api/projects/a01/{rln}'
                await present(h, prof, rln, ['bob'])
                status = await (await h.client.get(f'{base}/display', headers=bob)).json()
                assert status['available'] is True
                assert (await h.client.post(f'{base}/display', headers={**bob, **P.CSRF})).status == 403
                ws = await h.client.ws_connect(f'{base}/display/ws', headers=bob, protocols=(DISPLAY_SUBPROTOCOL,))
                assert (await asyncio.wait_for(ws.receive(), 5)).data == b'RFB 003.008\n'
                handshake = b'RFB 003.008\n\x01\x01'
                await ws.send_bytes(handshake)
                assert await collect_bytes(ws, len(handshake)) == handshake   # the handshake passes (echoed back)
                key = b'\x04\x01\x00\x00\x00\x00\x00\x61'
                request = b'\x03\x00' + struct.pack('>HHHH', 0, 0, 10, 10)
                pointer = b'\x05\x01\x00\x0a\x00\x14'
                await ws.send_bytes(key + request + pointer)
                assert await collect_bytes(ws, len(request)) == request       # the input never reached the server
                await ws.send_bytes(b'\x07')
                closing = await asyncio.wait_for(ws.receive(), 5)
                assert closing.type == aiohttp.WSMsgType.CLOSE and closing.data == 4403
        try:
            P.run(go())
        finally:
            shutil.rmtree(runtime_dir, ignore_errors=True)

    def test_the_stream_ends_with_the_presentation(self, tmp_path):
        """The display of the presenter's project, which a spectator is relayed view-only: closed
        by the portal when the presentation ends (it went on for as long as its client kept it)."""
        runtime_dir = Path(tempfile.mkdtemp(prefix='sre-x11-', dir='/tmp'))    # short: an AF_UNIX path

        async def go():
            display = P.TestDisplayThroughThePortal.display_over(runtime_dir)
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER, mock_env={'MOCK_X11': '1'},
                                 agent_over=display) as h:
                alice, bob, prof = P.who('alice'), P.who('bob'), P.who('prof', groups=P.TEACHERS)
                rln = await start_project(h, alice)
                base = f'/api/projects/a01/{rln}'
                pid = (await present(h, prof, rln, ['bob']))['id']
                ws = await h.client.ws_connect(f'{base}/display/ws', headers=bob, protocols=(DISPLAY_SUBPROTOCOL,))
                assert (await asyncio.wait_for(ws.receive(), 5)).data == b'RFB 003.008\n'
                handshake = b'RFB 003.008\n\x01\x01'
                await ws.send_bytes(handshake)
                assert await collect_bytes(ws, len(handshake)) == handshake
                await held(h, 1)
                assert (await h.client.delete(f'/api/presentations/{pid}', headers={**prof, **P.CSRF})).status == 200
                assert await receive_closing(ws) == ENDED
                await held(h, 0)
                with pytest.raises(aiohttp.WSServerHandshakeError) as refused:
                    await h.client.ws_connect(f'{base}/display/ws', headers=bob, protocols=(DISPLAY_SUBPROTOCOL,))
                assert refused.value.status == 403
        try:
            P.run(go())
        finally:
            shutil.rmtree(runtime_dir, ignore_errors=True)
