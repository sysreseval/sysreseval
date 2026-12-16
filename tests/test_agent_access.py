"""Tests of sreweb.agent.access: what the agent refuses before spawning sre."""
import json

import pytest

from SRE import params
from sreweb.agent import access as A
from sreweb.agent.access import AccessError
from sreweb.identity import Identity

STUDENT = Identity(login='alice')
OTHER = Identity(login='bob')
PROF = Identity(login='prof', role='instructor')
PROF_VIEW = Identity(login='prof', role='instructor', view='instructor')
RLN = '20260910100000@@@sre@dhcp.py@@@alice'


def info(**over):
    d = {
        'machines': [{'name': 'pc1', 'allow_connection': True}, {'name': 'srv', 'allow_connection': False},
                     {'name': 'probe', 'allow_connection': True, 'hidden': True}],
        'switches': [{'name': 'lan', 'mode': 'managed', 'allow_connection': True},
                     {'name': 'closed', 'mode': 'managed', 'allow_connection': False},
                     {'name': 'dmz', 'mode': 'switch', 'allow_connection': True}],
        'user_allowed_states': {'final': 'Solution', 'fault': 'Fault'}, 'admin_only_states': ['fault'],
        'allow_self_grade': True, 'allow_save_restore': False, 'export_kathara_project': True,
        'debug_project': False, 'instructor_mode': False,
    }
    d.update(over)
    return d


class TestRunningLabName:
    def test_exact_form_only(self):
        assert A.check_running_lab_name(RLN) == RLN
        for bad in ('', 'dhcp', '../x', 'a/b', RLN + '/..', '20260910100000@@@lab', '.', '..', 'x@@@y@@@z/'):
            with pytest.raises(AccessError) as e:
                A.check_running_lab_name(bad)
            assert e.value.status == 404

    def test_owner(self):
        assert A.owner_of(RLN) == 'alice'
        A.check_owner(RLN, STUDENT)
        A.check_owner(RLN, PROF)
        with pytest.raises(AccessError) as e:
            A.check_owner(RLN, OTHER)
        assert e.value.status == 403

    def test_privileged_caller(self):
        # an instructor on somebody else's project runs sre privileged; the owner never does
        assert A.is_privileged_caller(RLN, PROF) and A.is_privileged_caller(RLN, PROF_VIEW)
        assert not A.is_privileged_caller(RLN, STUDENT) and not A.is_privileged_caller(RLN, OTHER)
        assert not A.is_privileged_caller('20260910100000@@@sre@dhcp.py@@@prof', PROF)


class TestDevices:
    def test_student_sees_no_hidden_machine(self):
        assert [m['name'] for m in A.visible_machines(info(), STUDENT)] == ['pc1', 'srv']
        assert [m['name'] for m in A.visible_machines(info(), PROF)] == ['pc1', 'srv', 'probe']

    def test_machine(self):
        assert A.check_device(info(), 'pc1', STUDENT) == A.DEVICE_MACHINE
        with pytest.raises(AccessError) as e:
            A.check_device(info(), 'srv', STUDENT)
        assert e.value.status == 403
        with pytest.raises(AccessError) as e:
            A.check_device(info(), 'probe', STUDENT)   # hidden: unknown
        assert e.value.status == 404
        assert A.check_device(info(), 'probe', PROF) == A.DEVICE_MACHINE
        with pytest.raises(AccessError) as e:
            A.check_device(info(), 'nope', PROF)
        assert e.value.status == 404

    def test_device_open_to_students(self):
        """What the student may open themself: an instructor's terminal elsewhere (opened by the
        privileged call) is made private by the agent, since a join skips the device check."""
        assert A.device_open_to_students(info(), 'pc1')
        assert not A.device_open_to_students(info(), 'srv')         # allow_connection false
        assert not A.device_open_to_students(info(), 'probe')       # hidden: unknown to a student
        assert A.device_open_to_students(info(), 'lan')
        assert not A.device_open_to_students(info(), 'closed')      # a closed managed switch
        assert not A.device_open_to_students(info(), 'dmz')         # no console on a plain switch
        assert not A.device_open_to_students(info(), 'nope')
        # a debug project opens every listed device to its owner, but the hidden machines they never see
        assert A.device_open_to_students(info(debug_project=True), 'srv')
        assert A.device_open_to_students(info(debug_project=True), 'closed')
        assert not A.device_open_to_students(info(debug_project=True), 'probe')

    def test_switch(self):
        assert A.check_device(info(), 'lan', STUDENT) == A.DEVICE_SWITCH
        for name in ('closed', 'dmz'):
            with pytest.raises(AccessError) as e:
                A.check_device(info(), name, STUDENT)
            assert e.value.status == 403

    def test_connect_all_opens_every_listed_device(self):
        assert A.check_device(info(), 'srv', PROF, connect_all=True) == A.DEVICE_MACHINE
        assert A.check_device(info(), 'closed', PROF, connect_all=True) == A.DEVICE_SWITCH
        assert A.check_device(info(), 'probe', PROF, connect_all=True) == A.DEVICE_MACHINE
        with pytest.raises(AccessError) as e:
            A.check_device(info(), 'dmz', PROF, connect_all=True)    # a plain switch still has no console
        assert e.value.status == 403
        with pytest.raises(AccessError) as e:
            A.check_device(info(), 'nope', PROF, connect_all=True)
        assert e.value.status == 404
        with pytest.raises(AccessError):
            A.check_device(info(), 'srv', PROF)                      # the flag is the caller's decision

    def test_debug_project_opens_everything(self):
        d = info(debug_project=True)
        assert A.check_device(d, 'srv', STUDENT) == A.DEVICE_MACHINE
        assert A.check_device(d, 'closed', STUDENT) == A.DEVICE_SWITCH
        with pytest.raises(AccessError):
            A.check_device(d, 'dmz', STUDENT)   # a plain switch still has no console


def debug_info():
    """A debug project whose info.json lists a hidden machine and the network only it uses
    (``secret``, a manageable switch); ``lan`` is used by a visible machine and by the hidden one."""
    return info(debug_project=True,
                machines=[{'name': 'pc1', 'allow_connection': True, 'interfaces': [{'network': 'lan'}]},
                          {'name': 'srv', 'allow_connection': False, 'interfaces': [{'network': 'lan'}]},
                          {'name': 'probe', 'allow_connection': True, 'hidden': True,
                           'interfaces': [{'network': 'lan'}, {'network': 'secret'}]}],
                switches=[{'name': 'lan', 'mode': 'managed', 'allow_connection': True},
                          {'name': 'secret', 'mode': 'managed', 'allow_connection': True}])


def cable_info(debug_project=True):
    """A project with a cable-hub and a cable: ``wan`` joins pc1 and srv with the hidden probe on it,
    ``back`` joins them alone.  A debug project's info.json gives their real modes; a student's says
    cable for both and lists no hidden machine."""
    machines = [{'name': 'pc1', 'allow_connection': True,
                 'interfaces': [{'network': 'lan'}, {'network': 'wan'}, {'network': 'back'}]},
                {'name': 'srv', 'allow_connection': False,
                 'interfaces': [{'network': 'wan'}, {'network': 'back'}]}]
    switches = [{'name': 'lan', 'mode': 'managed', 'allow_connection': True},
                {'name': 'wan', 'mode': params.network_mode_cable_hub, 'allow_connection': True},
                {'name': 'back', 'mode': params.network_mode_cable, 'allow_connection': True}]
    if debug_project:
        machines.append({'name': 'probe', 'allow_connection': True, 'hidden': True,
                         'interfaces': [{'network': 'wan'}, {'network': 'secret'}]})
        switches.append({'name': 'secret', 'mode': 'hub', 'allow_connection': True})
    else:
        switches[1] = {**switches[1], 'mode': params.network_mode_cable}
    return info(debug_project=debug_project, machines=machines, switches=switches,
                **{params.info_cable_networks_keyword: ['back', 'wan']})


class TestCableHub:
    """A cable or a cable-hub is a network a student is shown, with the mode cable: who does not see
    the hidden machines (a student watching the presentation of a debug project) is never told that
    a cable-hub is a hub."""
    WATCHED = PROF.as_spectator()

    @staticmethod
    def _modes(switches) -> list:
        return [(s['name'], s['mode']) for s in switches]

    def test_a_cable_is_no_network_students_do_not_see(self):
        assert A.hidden_networks(cable_info()) == {'secret'}
        assert A.hidden_networks(cable_info(debug_project=False)) == set()

    def test_listed_with_its_mode_to_who_sees_the_hidden_machines(self):
        d = cable_info()
        for identity in (PROF, PROF_VIEW):
            assert self._modes(A.visible_switches(d, identity)) == [
                ('lan', 'managed'), ('wan', 'cable-hub'), ('back', 'cable'), ('secret', 'hub')]

    def test_listed_as_a_cable_to_the_others(self):
        d = cable_info()
        for identity in (self.WATCHED, PROF_VIEW.as_spectator(), STUDENT, OTHER):
            switches = A.visible_switches(d, identity)
            assert self._modes(switches) == [('lan', 'managed'), ('wan', 'cable'), ('back', 'cable')]
            assert 'cable-hub' not in json.dumps(switches)
        # info.json itself is left as it is
        assert d['switches'][1]['mode'] == 'cable-hub'

    def test_a_students_project(self):
        d = cable_info(debug_project=False)
        for identity in (PROF, STUDENT, self.WATCHED):
            assert self._modes(A.visible_switches(d, identity)) == [('lan', 'managed'), ('wan', 'cable'),
                                                                    ('back', 'cable')]

    def test_as_students_see(self):
        row = {'name': 'wan', 'mode': 'cable-hub', 'allow_connection': True}
        assert A.as_students_see(row) == {'name': 'wan', 'mode': 'cable', 'allow_connection': True}
        assert row['mode'] == 'cable-hub'
        for mode in ('hub', 'switch', 'managed', 'cable'):
            other = {'name': 'x', 'mode': mode}
            assert A.as_students_see(other) is other

    def test_not_a_device(self):
        for d in (cable_info(), cable_info(debug_project=False)):
            for name in ('wan', 'back'):
                assert A.device_shown(d, name, PROF) and A.device_shown(d, name, self.WATCHED)
                assert A.device_shown(d, name, STUDENT)
                assert not A.device_open_to_students(d, name)
                # no console, for anybody
                for identity in (PROF, STUDENT):
                    with pytest.raises(AccessError):
                        A.check_device(d, name, identity, connect_all=True)


class TestSpectator:
    """A student watching a presentation is relayed under the presenter's identity, flagged
    ``spectator`` by the portal: an instructor's rights but for what a student must not be
    shown, the hidden machines of a debug project, the networks only they use, and its log."""
    WATCHED = PROF.as_spectator()
    WATCHED_VIEW = PROF_VIEW.as_spectator()

    def test_no_hidden_machine(self):
        d = debug_info()
        assert A.sees_hidden(PROF) and A.sees_hidden(PROF_VIEW)
        assert not A.sees_hidden(self.WATCHED) and not A.sees_hidden(self.WATCHED_VIEW) and not A.sees_hidden(STUDENT)
        assert [m['name'] for m in A.visible_machines(d, PROF)] == ['pc1', 'srv', 'probe']
        for watched in (self.WATCHED, self.WATCHED_VIEW):
            assert [m['name'] for m in A.visible_machines(d, watched)] == ['pc1', 'srv']
            assert not A.full_schema_allowed(d, watched)
        assert A.full_schema_allowed(d, PROF)

    def test_no_network_of_the_hidden_machines_alone(self):
        d = debug_info()
        assert A.hidden_networks(d) == {'secret'}
        assert [s['name'] for s in A.visible_switches(d, PROF)] == ['lan', 'secret']
        assert [s['name'] for s in A.visible_switches(d, self.WATCHED)] == ['lan']
        assert [s['name'] for s in A.visible_switches(d, STUDENT)] == ['lan']
        # a project without hidden machine, or whose machines tell no interface: every network
        assert A.hidden_networks(info()) == set()
        assert [s['name'] for s in A.visible_switches(info(), STUDENT)] == ['lan', 'closed', 'dmz']
        assert [s['name'] for s in A.visible_switches(info(), self.WATCHED)] == ['lan', 'closed', 'dmz']

    def test_devices(self):
        d = debug_info()
        for device in ('pc1', 'srv', 'lan'):
            assert A.device_shown(d, device, self.WATCHED) and A.device_shown(d, device, PROF)
        for device in ('probe', 'secret'):
            assert A.device_shown(d, device, PROF) and not A.device_shown(d, device, self.WATCHED)
        assert not A.device_shown(d, 'nope', PROF)
        # the console of a network of the hidden machines alone: the instructor's, never a student's
        assert A.check_device(d, 'secret', PROF) == A.DEVICE_SWITCH
        with pytest.raises(AccessError) as e:
            A.check_device(d, 'secret', self.WATCHED)
        assert e.value.status == 404
        assert A.device_open_to_students(d, 'lan') and not A.device_open_to_students(d, 'secret')

    def test_log(self):
        d = debug_info()
        assert A.log_allowed(d, PROF) and A.log_allowed(d, PROF_VIEW)
        assert not A.log_allowed(d, self.WATCHED) and not A.log_allowed(d, self.WATCHED_VIEW)
        # the caller's own word on the debug marker counts as much as info.json
        plain = info()
        assert A.log_allowed(plain, PROF, debug=True) and not A.log_allowed(plain, self.WATCHED, debug=True)
        assert not A.log_allowed(dict(d, debug_project=False), self.WATCHED, debug=True)
        assert not A.log_allowed(d, self.WATCHED, debug=False)
        # an instructor-mode project is as before: the log with the instructor view, spectators too
        mode = info(instructor_mode=True)
        assert A.log_allowed(mode, PROF_VIEW) and A.log_allowed(mode, self.WATCHED_VIEW)
        assert not A.log_allowed(mode, PROF) and not A.log_allowed(mode, self.WATCHED)
        assert not A.log_allowed(plain, PROF_VIEW) and not A.log_allowed(plain, STUDENT)


class TestData:
    """The Data of a project (its ``data.json``, the secrets of the lab): an instructor on a
    debug project and nobody else, whatever is asked."""
    WATCHED = PROF.as_spectator()
    WATCHED_VIEW = PROF_VIEW.as_spectator()

    def test_an_instructor_on_a_debug_project(self):
        d = debug_info()
        for identity in (PROF, PROF_VIEW, Identity(login='colleague', role='instructor')):
            assert A.data_allowed(d, identity)                    # the tab: info.json alone
            assert A.data_allowed(d, identity, debug=True)        # the file: the marker too

    def test_never_a_student(self):
        d = debug_info()
        participant = OTHER.as_participant()
        # (a student with the instructor view, or an administrator, is no identity: Identity refuses it)
        for identity in (STUDENT, OTHER, participant, Identity(login='guest-0a1b2c3d', anonymous=True)):
            assert not A.data_allowed(d, identity)
            assert not A.data_allowed(d, identity, debug=True)

    def test_never_a_student_watching_a_presentation(self):
        # relayed under the presenter's identity, an instructor's: the flag alone tells them apart
        d = debug_info()
        for watched in (self.WATCHED, self.WATCHED_VIEW):
            assert watched.role == 'instructor'
            assert not A.data_allowed(d, watched) and not A.data_allowed(d, watched, debug=True)

    def test_never_a_project_that_is_not_a_debug_one(self):
        for other in (info(), info(instructor_mode=True), {}, None, [],
                      info(debug_project='yes'), info(debug_project=1), info(debug_project=None)):
            for identity in (PROF, PROF_VIEW):
                assert not A.data_allowed(other, identity)
                # the marker file alone does not make one
                assert not A.data_allowed(other, identity, debug=True)

    def test_the_marker_file_must_agree(self):
        d = debug_info()
        for marker in (False, 0, '', 1, 'yes'):
            assert not A.data_allowed(d, PROF, debug=marker)
        assert A.data_allowed(d, PROF, debug=True)


class TestStates:
    def test_student(self):
        assert A.allowed_states(info(), STUDENT) == {'final': 'Solution'}
        A.check_state(info(), 'final', STUDENT)
        for s in ('fault', 'initial', '', 'nope'):
            with pytest.raises(AccessError) as e:
                A.check_state(info(), s, STUDENT)
            assert e.value.status == 403

    def test_instructor_view_on_an_instructor_project(self):
        assert A.allowed_states(info(), PROF_VIEW) == {'final': 'Solution'}   # not an instructor-mode project
        assert A.allowed_states(info(instructor_mode=True), PROF_VIEW) == {'final': 'Solution', 'fault': 'Fault'}
        assert A.allowed_states(info(instructor_mode=True), PROF) == {'final': 'Solution'}   # view off
        assert A.allowed_states(info(debug_project=True), STUDENT) == {'final': 'Solution', 'fault': 'Fault'}

    def test_instructor_view_allowed(self):
        assert not A.instructor_view_allowed(info(), PROF_VIEW)
        assert A.instructor_view_allowed(info(instructor_mode=True), PROF_VIEW)
        assert A.instructor_view_allowed(info(debug_project=True), PROF_VIEW)
        assert not A.instructor_view_allowed(info(instructor_mode=True), PROF)


class TestFlags:
    def test_self_grade_and_schema_pdf(self):
        A.check_self_grade(info())
        with pytest.raises(AccessError):
            A.check_self_grade(info(allow_self_grade=False))
        A.check_schema_pdf(info())
        with pytest.raises(AccessError):
            A.check_schema_pdf(info(export_schema_pdf=False))

    def test_client_allowed(self):
        import ipaddress
        nets = [ipaddress.ip_network('10.0.0.5/32'), ipaddress.ip_network('10.0.1.0/24'), ipaddress.ip_network('::1/128')]
        assert A.client_allowed('10.0.0.5', nets) and A.client_allowed('10.0.1.77', nets) and A.client_allowed('::1', nets)
        assert A.client_allowed('::ffff:10.0.0.5', nets)       # IPv4-mapped
        assert not A.client_allowed('10.0.0.6', nets) and not A.client_allowed('10.0.2.1', nets)
        assert not A.client_allowed('garbage', nets) and not A.client_allowed(None, nets) and not A.client_allowed('', nets)
        assert A.client_allowed('203.0.113.9', []) and A.client_allowed(None, [])

    def test_exam_mode(self, tmp_path):
        A.check_not_exam(str(tmp_path))
        (tmp_path / params.exam_json_name).write_text('{}')
        assert A.exam_mode_on(str(tmp_path))
        with pytest.raises(AccessError) as e:
            A.check_not_exam(str(tmp_path))
        assert e.value.status == 409

    def test_exam_action(self):
        """The owner of an exam project (the exam the portal programmed): nothing once it ended,
        and with *during* nothing while it runs either; an instructor on it (privileged) and a
        plain project are never refused."""
        running = {'id': 'e1', 'end_at': '2026-11-04T10:00:00+00:00'}
        over = {**running, params.exam_ended_at: '2026-11-04T10:00:01+00:00'}
        A.check_exam_action(None, privileged=False, during=True)
        A.check_exam_action(running, privileged=False)
        with pytest.raises(AccessError) as e:
            A.check_exam_action(running, privileged=False, during=True)
        assert (e.value.status, e.value.message) == (409, "exam in progress")
        for during in (False, True):
            with pytest.raises(AccessError) as e:
                A.check_exam_action(over, privileged=False, during=during)
            assert (e.value.status, e.value.message) == (409, "the exam is over")
            A.check_exam_action(over, privileged=True, during=during)
            A.check_exam_action(running, privileged=True, during=during)


class TestDisplay:
    def test_available_with_a_visible_x11_machine(self):
        assert A.display_available(info(), OTHER) is False
        with pytest.raises(AccessError) as e:
            A.check_display(info(), OTHER)
        assert e.value.status == 404
        x11 = info(machines=[{'name': 'pc1', 'allow_connection': True, 'x11_host': True},
                             {'name': 'srv', 'allow_connection': False}])
        assert A.display_available(x11, OTHER) is True
        A.check_display(x11, OTHER)

    def test_hidden_x11_machine_counts_for_nobody(self):
        hidden = info(machines=[{'name': 'pc1', 'allow_connection': True},
                                {'name': 'probe', 'allow_connection': True, 'hidden': True, 'x11_host': True}])
        assert A.display_available(hidden, OTHER) is False
        assert A.display_available(hidden, PROF) is False
