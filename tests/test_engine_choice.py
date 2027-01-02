"""The engines of a host and of a lab, and the engine of a project.

A host allows some engines, its default first (``params.host_allowed_engines``); a lab may
accept only some (its ``container_engines`` attribute, ``engine/choice.py``); the engine of a
project is chosen when it is created (``choose_engine``), recorded in its origin file and asked
by every later command (``engine_of_project``).
"""
import contextlib
import fcntl
import json
import os
import re
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest

from SRE import engine as engine_package
from SRE import origin, params
from SRE.engine import EngineError, save_format
from SRE.engine.choice import EngineChoiceError, choose_engine, lab_engines
from SRE.engine.kathara_engine import KatharaEngine
from SRE.engine.podman_engine import PodmanEngine

KATHARA, PODMAN = params.container_engine_kathara, params.container_engine_podman
KVM = params.container_engine_kathara_kvm
ALICE = '20261118091203@@@sre@dhcp.py@@@alice'
BOB = '20261118091540@@@sre@nfs.py@@@bob'


@pytest.fixture
def host(monkeypatch):
    """The parameters of a host named s17: ``host(default=..., allowed=..., by_host=...)``."""
    monkeypatch.setattr(params.socket, 'gethostname', lambda: 's17.example.org')

    def configure(default=KATHARA, allowed=None, default_by_host=None, allowed_by_host=None):
        monkeypatch.setattr(params, 'container_engine', default)
        monkeypatch.setattr(params, 'container_engines_allowed', allowed)
        monkeypatch.setattr(params, 'container_engine_by_host', default_by_host or {})
        monkeypatch.setattr(params, 'container_engines_allowed_by_host', allowed_by_host or {})
    return configure


@pytest.fixture
def projects(monkeypatch, tmp_path):
    """A projects directory; ``projects(name, engine)`` creates a project with its origin file
    (without the engine key when *engine* is ``None``, without any file when it is ``False``)."""
    monkeypatch.setattr(params, 'sre_projects_dir', str(tmp_path))

    def create(running_lab_name, engine=None):
        private = tmp_path / running_lab_name / params.private_dir_name
        private.mkdir(parents=True)
        if engine is not False:
            origin.write_origin(params.origin_filename(running_lab_name), params.origin_local, 'alice', engine=engine)
        return running_lab_name
    return create


class TestTheEnginesOfAHost:
    def test_one_engine_when_nothing_is_said(self, host):
        """The parameters of before: a host has its default engine, and only that one."""
        host()
        assert params.host_allowed_engines() == (KATHARA,)
        host(default=PODMAN)
        assert params.host_allowed_engines() == (PODMAN,)

    def test_the_engines_of_the_site(self, host):
        host(default=PODMAN, allowed=(KATHARA, PODMAN))
        assert params.host_allowed_engines() == (PODMAN, KATHARA)      # the default one first

    def test_the_engines_of_this_host(self, host):
        host(allowed_by_host={'s17': [KATHARA, PODMAN]})
        assert params.host_allowed_engines() == (KATHARA, PODMAN)
        assert params.host_allowed_engines('s18') == (KATHARA,)

    def test_the_full_name_of_the_host_comes_first(self, host):
        host(allowed_by_host={'s17': (KATHARA,), 's17.example.org': (KATHARA, PODMAN)})
        assert params.host_allowed_engines() == (KATHARA, PODMAN)

    def test_the_entry_of_a_host_replaces_the_engines_of_the_site(self, host):
        host(default=PODMAN, allowed=(PODMAN, KATHARA), allowed_by_host={'s17': (PODMAN,)})
        assert params.host_allowed_engines() == (PODMAN,)
        assert params.host_allowed_engines('z01') == (PODMAN, KATHARA)

    def test_the_default_engine_of_a_host_with_the_engines_of_the_site(self, host):
        host(default=KATHARA, allowed=(KATHARA, PODMAN), default_by_host={'s17': PODMAN})
        assert params.host_allowed_engines() == (PODMAN, KATHARA)
        assert params.host_allowed_engines('z01') == (KATHARA, PODMAN)

    def test_an_engine_named_twice_counts_once(self, host):
        host(allowed=(KATHARA, PODMAN, KATHARA, PODMAN))
        assert params.host_allowed_engines() == (KATHARA, PODMAN)

    @pytest.mark.parametrize('allowed, message', [
        ((KATHARA, 'lxc'), "container_engines_allowed = ('kathara', 'lxc') in params.py: 'lxc' is not a container engine "
                           "(kathara, podman, kathara-kvm)"),
        ('podman', "container_engines_allowed = 'podman' in params.py: a list of container engines is expected "
                   "(kathara, podman, kathara-kvm)"),
        ((), "container_engines_allowed = () in params.py: a list of container engines is expected (kathara, podman, kathara-kvm)"),
        ((PODMAN,), "container_engines_allowed = ('podman',) in params.py: the default engine of this host, "
                    "'kathara', is not among them"),
    ])
    def test_a_bad_value_names_the_parameter(self, host, allowed, message):
        host(allowed=allowed)
        with pytest.raises(ValueError) as error:
            params.host_allowed_engines()
        assert str(error.value) == message

    def test_a_bad_entry_of_a_host_names_it(self, host):
        host(allowed_by_host={'s17': (PODMAN,)})
        with pytest.raises(ValueError, match=r"container_engines_allowed_by_host\['s17'\] = \('podman',\) in params.py: "
                                             r"the default engine of this host, 'kathara', is not among them"):
            params.host_allowed_engines()
        assert params.host_allowed_engines('z01') == (KATHARA,)       # the other hosts are not concerned

    def test_a_bad_default_engine_is_said_first(self, host):
        host(default='lxc', allowed=(KATHARA, PODMAN))
        with pytest.raises(ValueError, match="container_engine = 'lxc'"):
            params.host_allowed_engines()

    def test_the_engine_package_says_it_as_an_engine_error(self, host):
        host(allowed=(PODMAN,))
        with pytest.raises(EngineError, match="the default engine of this host"):
            engine_package.allowed_engine_names()
        host(allowed=(PODMAN, KATHARA))
        assert engine_package.allowed_engine_names() == (KATHARA, PODMAN)


class TestTheEnginesTheAgentPreloads:
    """`agent_preload_engines` and `agent_preload_engines_by_host`, as `host_preload_engines()`
    gives them to the web agent of the host."""

    @pytest.fixture
    def preload(self, host, monkeypatch):
        """``preload(site, by_host, allowed=...)``: the two parameters, on a host (s17) whose
        default engine is the first of *allowed*."""
        def configure(site=None, by_host=None, allowed=(KATHARA, PODMAN, KVM)):
            host(default=allowed[0], allowed=allowed)
            monkeypatch.setattr(params, 'agent_preload_engines', site)
            monkeypatch.setattr(params, 'agent_preload_engines_by_host', by_host or {})
        return configure

    def test_nothing_said(self, preload):
        preload()
        assert params.host_preload_engines() is None        # `sre preload-images` without --engine

    @pytest.mark.parametrize('value, expected', [
        (PODMAN, (PODMAN,)),
        ((PODMAN,), (PODMAN,)),
        ([KVM, KATHARA], (KVM, KATHARA)),                   # in the order given, not the one of the host
        ((PODMAN, KATHARA, PODMAN), (PODMAN, KATHARA)),
    ])
    def test_the_engines_of_the_site_or_of_the_host(self, preload, value, expected):
        preload(value)
        assert params.host_preload_engines() == expected
        preload(KATHARA, {'s17': value})
        assert params.host_preload_engines() == expected

    def test_the_entry_of_a_host_replaces_the_engines_of_the_site(self, preload):
        preload(PODMAN, {'s17': (KATHARA, KVM), 's18': None})
        assert params.host_preload_engines() == (KATHARA, KVM)
        assert params.host_preload_engines('s18') is None   # every engine it allows again
        assert params.host_preload_engines('z01') == (PODMAN,)

    def test_the_full_name_of_the_host_comes_first(self, preload):
        preload(None, {'s17': KATHARA, 's17.example.org': PODMAN})
        assert params.host_preload_engines() == (PODMAN,)
        assert params.host_preload_engines('s17.other.org') == (KATHARA,)

    def test_an_engine_of_the_site_the_host_does_not_allow_is_left_out(self, preload):
        """One params.py serves hosts whose engines differ."""
        preload((KATHARA, PODMAN), allowed=(PODMAN, KVM))
        assert params.host_preload_engines() == (PODMAN,)

    @pytest.mark.parametrize('site, by_host, message', [
        (KATHARA, None, "agent_preload_engines = 'kathara' in params.py: this host allows none of these engines "
                        "(it allows: podman, kathara-kvm)"),
        (None, {'s17': (PODMAN, KATHARA)}, "agent_preload_engines_by_host['s17'] = ('podman', 'kathara') in params.py: "
                                           "this host does not allow the engine 'kathara' (it allows: podman, kathara-kvm)"),
        ('lxc', None, "agent_preload_engines = 'lxc' in params.py: 'lxc' is not a container engine "
                      "(kathara, podman, kathara-kvm)"),
        ((PODMAN, 'lxc'), None, "agent_preload_engines = ('podman', 'lxc') in params.py: 'lxc' is not a container engine "
                                "(kathara, podman, kathara-kvm)"),
        ((), None, "agent_preload_engines = () in params.py: a list of container engines is expected "
                   "(kathara, podman, kathara-kvm)"),
        (None, {'s17': True}, "agent_preload_engines_by_host['s17'] = True in params.py: a list of container engines is "
                              "expected (kathara, podman, kathara-kvm)"),
    ])
    def test_a_bad_value_names_the_parameter(self, preload, site, by_host, message):
        preload(site, by_host, allowed=(PODMAN, KVM))
        with pytest.raises(ValueError) as error:
            params.host_preload_engines()
        assert str(error.value) == message

    def test_bad_engines_of_the_host_are_said(self, preload, monkeypatch):
        preload(PODMAN)
        monkeypatch.setattr(params, 'container_engine', 'lxc')
        with pytest.raises(ValueError, match="^container_engine = 'lxc' in params.py"):
            params.host_preload_engines()


def _room_s_on_podman(hostname):
    """A function of a site: the hosts s<n> on Podman, the others as the parameters say."""
    if re.fullmatch(r"s\d+(\..*)?", hostname):
        return PODMAN
    entry = params._of_this_host(params.container_engine_by_host, hostname)
    return params.container_engine if entry is None else entry[1]


class TestTheFunctionsOfASite:
    """`container_engine_of_host()` and `container_engines_allowed_of_host()`: what a host is
    given, from its name, by default from the four parameters, else as the site writes it."""

    def test_the_functions_of_the_distribution_read_the_parameters(self, host):
        host()
        assert params.container_engine_of_host('s17.example.org') == KATHARA
        assert params.container_engines_allowed_of_host('s17.example.org') is None      # the raw value
        host(default=PODMAN, allowed=[PODMAN, KATHARA],
             default_by_host={'s17': KATHARA, 's17.example.org': KVM}, allowed_by_host={'s17': (KVM,)})
        assert params.container_engine_of_host('s17.example.org') == KVM        # the full name first
        assert params.container_engine_of_host('s17.other.org') == KATHARA      # then the name cut at its dot
        assert params.container_engine_of_host('z01') == PODMAN
        assert params.container_engines_allowed_of_host('s17') == (KVM,)
        assert params.container_engines_allowed_of_host('z01') == [PODMAN, KATHARA]

    def test_a_regular_expression_of_the_site(self, host, monkeypatch):
        host(allowed=(KATHARA, PODMAN))
        monkeypatch.setattr(params, 'container_engine_of_host', _room_s_on_podman)
        assert params.host_container_engine() == PODMAN                  # s17.example.org
        assert params.host_allowed_engines() == (PODMAN, KATHARA)
        assert params.host_container_engine('s4') == PODMAN
        assert params.host_container_engine('z01') == KATHARA
        assert params.host_allowed_engines('z01') == (KATHARA, PODMAN)
        monkeypatch.setattr(params, 'container_engines_allowed_of_host',
                            lambda hostname: (PODMAN, KVM) if hostname.startswith('s') else None)
        assert params.host_allowed_engines() == (PODMAN, KVM)
        assert params.host_needs_no_root() is True
        assert params.host_allowed_engines('z01') == (KATHARA,)
        assert params.host_needs_no_root('z01') is False

    def test_the_function_is_given_the_whole_name_of_the_host(self, host, monkeypatch):
        host()
        asked = []
        monkeypatch.setattr(params, 'container_engine_of_host', lambda hostname: asked.append(hostname) or KATHARA)
        monkeypatch.setattr(params, 'container_engines_allowed_of_host', lambda hostname: asked.append(hostname))
        assert params.host_allowed_engines() == (KATHARA,)
        assert asked == ['s17.example.org', 's17.example.org']

    def test_a_bad_value_of_a_function_names_the_call(self, host, monkeypatch):
        host()
        monkeypatch.setattr(params, 'container_engine_of_host', lambda hostname: 'lxc')
        with pytest.raises(ValueError) as error:
            params.host_container_engine()
        assert str(error.value) == ("container_engine_of_host('s17.example.org') = 'lxc' in params.py: "
                                    "not a container engine (kathara, podman, kathara-kvm)")
        monkeypatch.setattr(params, 'container_engine_of_host', _room_s_on_podman)
        monkeypatch.setattr(params, 'container_engines_allowed_of_host', lambda hostname: (KATHARA,))
        with pytest.raises(ValueError) as error:
            params.host_allowed_engines()
        assert str(error.value) == ("container_engines_allowed_of_host('s17.example.org') = ('kathara',) in "
                                    "params.py: the default engine of this host, 'podman', is not among them")

    @pytest.mark.parametrize('own', [KATHARA, PODMAN])
    def test_a_function_that_names_no_engine_leaves_it_to_the_host(self, host, monkeypatch, own):
        """`None`, as the `container_engine = None` of the repository, which a function of the site
        returns for the hosts it does not know."""
        host(default=None)
        monkeypatch.setattr(params, 'default_container_engine', lambda: own)
        monkeypatch.setattr(params, 'container_engine_of_host', _room_s_on_podman)
        assert params.host_container_engine() == PODMAN and params.host_engine_is_chosen() is True
        assert params.host_container_engine('z01') == own and params.host_engine_is_chosen('z01') is False
        assert params.host_allowed_engines('z01') == (own,)
        assert params.host_needs_no_root('z01') is (own == PODMAN)

    def test_the_engine_of_the_host_is_among_those_it_allows(self, host, monkeypatch):
        host(default=None, allowed=(KATHARA, PODMAN))
        monkeypatch.setattr(params, 'default_container_engine', lambda: PODMAN)
        assert params.host_allowed_engines() == (PODMAN, KATHARA)
        assert params.host_engine_is_chosen() is False

    @pytest.mark.parametrize('own', [KATHARA, PODMAN])
    @pytest.mark.parametrize('allowed, engines', [
        ((KATHARA,), (KATHARA,)),
        ((KATHARA, KVM), (KATHARA, KVM)),           # a site of Docker: Podman set up there once changes nothing
        ((PODMAN, KVM), (PODMAN, KVM)),             # no fallback to a Docker the site does not allow
        ([KVM, PODMAN], (PODMAN, KVM)),
        ((KVM,), (KVM,)),
    ])
    def test_the_allowed_engines_may_leave_the_host_no_choice(self, host, monkeypatch, allowed, engines, own):
        """A list without Podman or without Kathara was written by the site: an update to
        `container_engine = None` must not end every command on an engine the list does not have."""
        monkeypatch.setattr(params, 'default_container_engine', lambda: own)
        host(default=None, allowed=allowed)
        assert params.host_allowed_engines() == engines and params.host_engine_is_chosen() is True
        host(default=None, allowed_by_host={'s17': allowed})
        assert params.host_allowed_engines() == engines
        assert params.host_allowed_engines('z01') == (own,) and params.host_engine_is_chosen('z01') is False

    @pytest.mark.parametrize('allowed', [(), ('lxc',), 'kathara', (KATHARA, 'lxc')])
    def test_a_bad_list_is_still_an_error_when_no_engine_is_named(self, host, allowed):
        host(default=None, allowed=allowed)
        with pytest.raises(ValueError, match='^container_engines_allowed = '):
            params.host_allowed_engines()

    def test_a_function_that_falls_back_on_a_parameter_names_the_parameter(self, host, monkeypatch):
        """The value is that of the parameter: the parameter is what is to be corrected."""
        host(default='lxc')
        monkeypatch.setattr(params, 'container_engine_of_host', _room_s_on_podman)
        assert params.host_container_engine() == PODMAN
        with pytest.raises(ValueError, match=r"^container_engine = 'lxc' in params.py: not a container engine"):
            params.host_container_engine('z01')

    def test_a_function_that_fails_names_the_call(self, host, monkeypatch):
        host()
        monkeypatch.setattr(params, 'container_engine_of_host', lambda hostname: {}[hostname])
        with pytest.raises(ValueError) as error:
            params.host_container_engine()
        assert str(error.value) == "container_engine_of_host('s17.example.org') in params.py: KeyError: 's17.example.org'"
        assert params.host_needs_no_root() is False and params.host_gives_root_up() is False
        with pytest.raises(EngineError, match=r"container_engine_of_host\('s17.example.org'\) in params.py: KeyError"):
            engine_package.allowed_engine_names()

    def test_a_function_of_the_site_parameters_file_wins(self, host, monkeypatch, tmp_path):
        host(allowed=(KATHARA, PODMAN))
        for name in params.update_params_functions:                         # restored after the test
            monkeypatch.setattr(params, name, getattr(params, name))
        site = tmp_path / 'site-params.py'
        site.write_text('def container_engine_of_host(hostname):\n'
                        '    if re.fullmatch(r"s\\d+(\\..*)?", hostname):\n'
                        '        return "podman"\n'
                        '    return container_engine\n')
        site.chmod(0o644)
        params._load_site_params(str(site), vars(params))
        assert params.host_allowed_engines() == (PODMAN, KATHARA)
        assert params.host_allowed_engines('z01') == (KATHARA, PODMAN)


class TestTheEnginesOfALab:
    def test_every_engine_when_the_lab_says_nothing(self):
        assert lab_engines(SimpleNamespace()) is None
        assert lab_engines(SimpleNamespace(container_engines=None)) is None

    @pytest.mark.parametrize('value, expected', [((KATHARA,), (KATHARA,)), ([PODMAN, KATHARA], (PODMAN, KATHARA)),
                                                 ((KATHARA, KATHARA), (KATHARA,))])
    def test_the_attribute(self, value, expected):
        assert lab_engines(SimpleNamespace(container_engines=value)) == expected

    @pytest.mark.parametrize('value, message', [
        ('kathara', "container_engines = 'kathara': a list of container engines is expected (kathara, podman, kathara-kvm)"),
        ((), "container_engines = (): a list of container engines is expected (kathara, podman, kathara-kvm)"),
        (('docker',), "container_engines = ('docker',): 'docker' is not a container engine (kathara, podman, kathara-kvm)"),
        (True, "container_engines = True: a list of container engines is expected (kathara, podman, kathara-kvm)"),
    ])
    def test_a_bad_attribute(self, value, message):
        with pytest.raises(ValueError) as error:
            lab_engines(SimpleNamespace(container_engines=value))
        assert str(error.value) == message


class TestTheChoice:
    def test_the_default_engine_of_the_host(self):
        assert choose_engine(None, (PODMAN, KATHARA)) == PODMAN
        assert choose_engine(None, (KATHARA,), None) == KATHARA
        assert choose_engine(None, (PODMAN, KATHARA), (PODMAN, KATHARA)) == PODMAN

    def test_a_lab_that_does_not_accept_the_default_engine_gets_another_allowed_one(self):
        """What lets a host whose default is Podman run the labs that need the root engine."""
        assert choose_engine(None, (PODMAN, KATHARA), (KATHARA,)) == KATHARA

    def test_the_order_of_the_host_decides_not_the_order_of_the_lab(self):
        assert choose_engine(None, (PODMAN, KATHARA), (KATHARA, PODMAN)) == PODMAN

    def test_no_engine_in_common(self):
        with pytest.raises(EngineChoiceError) as error:
            choose_engine(None, (PODMAN,), (KATHARA,))
        assert str(error.value) == "this lab accepts only kathara; this host allows only podman"

    def test_the_engine_asked_for(self):
        assert choose_engine(KATHARA, (PODMAN, KATHARA)) == KATHARA
        assert choose_engine(KATHARA, (PODMAN, KATHARA), (KATHARA,)) == KATHARA

    def test_an_engine_the_host_does_not_allow(self):
        with pytest.raises(EngineChoiceError) as error:
            choose_engine(PODMAN, (KATHARA,))
        assert str(error.value) == "this host does not allow the engine podman (it allows: kathara)"

    def test_an_engine_the_lab_does_not_accept(self):
        with pytest.raises(EngineChoiceError) as error:
            choose_engine(PODMAN, (PODMAN, KATHARA), (KATHARA,))
        assert str(error.value) == "this lab does not accept the engine podman (it accepts: kathara)"

    def test_the_host_is_named_before_the_lab(self):
        with pytest.raises(EngineChoiceError, match="this host does not allow"):
            choose_engine(PODMAN, (KATHARA,), (KATHARA,))

    def test_a_name_that_is_no_engine(self):
        with pytest.raises(EngineChoiceError) as error:
            choose_engine('lxc', (PODMAN, KATHARA))
        assert str(error.value) == "'lxc' is not a container engine (kathara, podman, kathara-kvm)"


class TestOneEnginePerName:
    @pytest.fixture(autouse=True)
    def no_engine_yet(self, monkeypatch):
        monkeypatch.setattr(engine_package, '_engines', {})

    def test_each_name_has_its_engine(self):
        kathara, podman = engine_package.get_engine(KATHARA), engine_package.get_engine(PODMAN)
        assert isinstance(kathara, KatharaEngine) and isinstance(podman, PodmanEngine)
        assert engine_package.get_engine(KATHARA) is kathara and engine_package.get_engine(PODMAN) is podman

    def test_without_a_name_the_default_engine_of_the_host(self, host):
        host(default=PODMAN, allowed=(PODMAN, KATHARA))
        assert engine_package.get_engine() is engine_package.get_engine(PODMAN)

    def test_an_engine_the_host_does_not_allow_is_still_given(self, host):
        """A project is always evaluated and stopped by the engine that runs it; only the
        creation of a project looks at the engines the host allows."""
        host(default=KATHARA)
        assert isinstance(engine_package.get_engine(PODMAN), PodmanEngine)

    def test_a_name_that_is_no_engine(self):
        with pytest.raises(EngineError, match="'lxc' is not a container engine"):
            engine_package.get_engine('lxc')


class TestTheEngineOfAProject:
    def test_written_and_read(self, tmp_path):
        path = tmp_path / 'origin.json'
        origin.write_origin(path, params.origin_web, 'alice', engine=PODMAN)
        assert json.loads(path.read_text()) == {'origin': 'web', 'user': 'alice', 'engine': 'podman'}
        assert origin.recorded_engine(path) == PODMAN
        assert origin.read_origin(path) == {'origin': 'web', 'user': 'alice'}      # what `sre status` reads

    def test_no_key_without_an_engine(self, tmp_path):
        path = tmp_path / 'origin.json'
        origin.write_origin(path, params.origin_local, 'bob')
        assert json.loads(path.read_text()) == {'origin': 'local', 'user': 'bob'}
        assert origin.recorded_engine(path) is None

    @pytest.mark.parametrize('content', ['', '[]', '{"origin": "web", "user": "a", "engine": "lxc"}',
                                         '{"origin": "web", "user": "a", "engine": ["podman"]}',
                                         '{"origin": "web", "user": "a", "engine": null}'])
    def test_what_is_not_an_engine_is_no_record(self, tmp_path, content):
        path = tmp_path / 'origin.json'
        path.write_text(content)
        assert origin.recorded_engine(path) is None
        assert origin.recorded_engine(tmp_path / 'missing.json') is None

    def test_the_engine_is_read_even_when_the_rest_is_not_an_origin(self, tmp_path):
        """A record is a record: the engine does not depend on the two other keys."""
        path = tmp_path / 'origin.json'
        path.write_text('{"origin": "elsewhere", "engine": "podman"}')
        assert origin.read_origin(path) is None and origin.recorded_engine(path) == PODMAN

    def test_the_engine_a_project_records(self, host, projects):
        host(default=KATHARA)
        projects(ALICE, PODMAN)
        assert engine_package.engine_name_of_project(ALICE) == PODMAN
        assert isinstance(engine_package.engine_of_project(ALICE), PodmanEngine)

    def test_a_project_of_before_has_the_default_engine_of_the_host(self, host, projects):
        host(default=PODMAN, allowed=(PODMAN, KATHARA))
        projects(ALICE, None)       # an origin file without the key
        projects(BOB, False)        # no origin file at all
        assert engine_package.engine_name_of_project(ALICE) == PODMAN
        assert engine_package.engine_name_of_project(BOB) == PODMAN
        assert engine_package.engine_name_of_project('20260101000000@@@gone@@@x') == PODMAN

    def test_a_recorded_engine_does_not_need_good_parameters(self, host, projects):
        host(default='lxc')
        projects(ALICE, KATHARA)
        projects(BOB, None)
        assert engine_package.engine_name_of_project(ALICE) == KATHARA
        with pytest.raises(EngineError, match="container_engine = 'lxc'"):
            engine_package.engine_name_of_project(BOB)


class TestTheEnginesAHostWideCommandGoesOver:
    def test_the_engines_the_host_allows(self, host, projects):
        host(default=PODMAN, allowed=(PODMAN, KATHARA))
        assert engine_package.engine_names_in_use() == (PODMAN, KATHARA)

    def test_and_those_the_projects_still_there_record(self, host, projects):
        """A host that allowed Podman when a project was started, and no longer does."""
        host(default=KATHARA)
        projects(ALICE, PODMAN)
        projects(BOB, KATHARA)
        assert engine_package.engine_names_in_use() == (KATHARA, PODMAN)

    def test_nothing_more_for_the_projects_of_before(self, host, projects):
        host(default=KATHARA)
        projects(ALICE, None)
        projects(BOB, False)
        assert engine_package.engine_names_in_use() == (KATHARA,)

    def test_no_projects_directory(self, host, monkeypatch, tmp_path):
        host(default=PODMAN)
        monkeypatch.setattr(params, 'sre_projects_dir', str(tmp_path / 'missing'))
        assert engine_package.engine_names_in_use() == (PODMAN,)


class TestWhetherAnEngineIsSetUpOnTheHost:
    """``missing_on_this_host``: the path an engine needs and that is not there (what `sre
    update` and `sre status` ask), not whether the engine runs."""

    @pytest.fixture
    def needs(self, tmp_path, monkeypatch):
        paths = {KATHARA: tmp_path / 'docker.sock', PODMAN: tmp_path / 'podman', KVM: tmp_path / 'kvm.sock'}
        monkeypatch.setattr(params, 'docker_socket_path', str(paths[KATHARA]))
        monkeypatch.setattr(params, 'podman_dir', str(paths[PODMAN]))
        monkeypatch.setattr(params, 'kvm_docker_socket', str(paths[KVM]))
        return paths

    @pytest.mark.parametrize('name', [KATHARA, PODMAN, KVM])
    def test_missing(self, needs, name):
        assert engine_package.missing_on_this_host(name) == str(needs[name])

    @pytest.mark.parametrize('name', [KATHARA, PODMAN, KVM])
    def test_there(self, needs, name):
        needs[PODMAN].mkdir()
        needs[KATHARA].write_text('')
        needs[KVM].write_text('')
        assert engine_package.missing_on_this_host(name) == ''

    def test_the_store_of_podman_is_a_directory(self, needs):
        needs[PODMAN].write_text('')
        assert engine_package.missing_on_this_host(PODMAN) == str(needs[PODMAN])


class TestTheEnginesNeverCopiedFrom:
    """`images_never_copied_from`, as `engines_never_copied_from()` gives it."""

    @pytest.mark.parametrize('value, expected', [
        ((), ()), ([], ()), (None, ()),
        (KVM, (KVM,)),
        ((KVM,), (KVM,)),
        ([KVM, KATHARA, KVM], (KVM, KATHARA)),
    ])
    def test_the_engines_named(self, monkeypatch, value, expected):
        monkeypatch.setattr(params, 'images_never_copied_from', value)
        assert params.engines_never_copied_from() == expected

    @pytest.mark.parametrize('value, said', [
        ('kvm', "'kvm' is not a container engine"),
        ('', "'' is not a container engine"),
        ((KVM, 'lxc'), "'lxc' is not a container engine"),
        (True, 'a list of container engines is expected'),
        (False, 'a list of container engines is expected'),
        ({KVM: True}, 'a list of container engines is expected'),
    ])
    def test_a_bad_value_names_the_parameter(self, monkeypatch, value, said):
        monkeypatch.setattr(params, 'images_never_copied_from', value)
        with pytest.raises(ValueError) as error:
            params.engines_never_copied_from()
        assert str(error.value) == (f"images_never_copied_from = {value!r} in params.py: {said} "
                                    f"(kathara, podman, kathara-kvm)")


class _Store:
    """An engine as the copy of an image sees it: a store that writes an image out as the
    output of a real command, and one that loads what it is given."""

    def __init__(self, program='import sys; sys.stdout.buffer.write(b"archive of " + sys.argv[1].encode())',
                 loads=True, reads=True, cannot_start=None):
        self.program, self.loads, self.reads, self.cannot_start = program, loads, reads, cannot_start
        self.loaded = None

    def open_image_archive(self, image, errors):
        if self.cannot_start is not None:
            raise self.cannot_start
        return subprocess.Popen([sys.executable, '-c', self.program, image], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=errors)

    def load_image_archive(self, stream):
        if self.reads:
            self.loaded = stream.read()
        return self.loads, 'what the load said'


class TestCopyOfAnImage:
    """`copy_image()`: the archive one engine writes is read by the other as it comes."""

    def test_the_archive_goes_from_one_store_to_the_other(self):
        target = _Store()
        assert engine_package.copy_image('debian:13', _Store(), target) == (True, 'what the load said')
        assert target.loaded == b'archive of debian:13'

    def test_a_writer_that_fails(self):
        """An archive cut short may have been loaded all the same: the copy failed."""
        source = _Store('import sys; sys.stderr.write("Error: no such image\\n"); sys.exit(3)')
        assert engine_package.copy_image('debian:13', source, _Store()) == (False, 'Error: no such image')
        silent = _Store('import sys; sys.exit(4)')
        assert engine_package.copy_image('debian:13', silent, _Store()) == (False, 'exit status 4')

    def test_a_load_that_fails(self):
        assert engine_package.copy_image('debian:13', _Store(), _Store(loads=False)) == (False, 'what the load said')

    def test_a_load_that_stops_before_the_end_does_not_wait_for_the_writer(self):
        """More than a pipe holds: the writer ends on its closed pipe, the copy returns."""
        source = _Store('import sys; sys.stdout.buffer.write(b"x" * (4 << 20))')
        assert engine_package.copy_image('debian:13', source, _Store(loads=False, reads=False)) == (
            False, 'what the load said')

    @pytest.mark.parametrize('error', [EngineError('cannot run podman: not set up'),
                                       FileNotFoundError(2, 'No such file or directory', 'docker')])
    def test_a_writer_that_cannot_be_started(self, error):
        target = _Store()
        ok, said = engine_package.copy_image('debian:13', _Store(cannot_start=error), target)
        assert ok is False and said == str(error) and target.loaded is None

    def test_a_load_that_raises(self):
        class Broken(_Store):
            def load_image_archive(self, stream):
                raise EngineError('cannot run podman: not set up')
        assert engine_package.copy_image('debian:13', _Store(), Broken()) == (False, 'cannot run podman: not set up')


class TestTheStoresThatHaveAnImage:
    """`image_sources()`: the other engines of the host whose store holds an image, allowed
    there or not."""

    @pytest.fixture
    def stores(self, monkeypatch):
        """``stores[name]`` = the images of the store of that engine, or an `EngineError` for
        an engine that is not installed; ``stores.asked`` = the engines asked, in order."""
        held = {KATHARA: {'debian:13'}, PODMAN: {'debian:13', 'alpine:3'}, KVM: set()}
        asked, down, looked_into = [], set(), []

        def get_engine(name=None):
            asked.append(name)
            if isinstance(held[name], Exception):
                raise held[name]
            return SimpleNamespace(has_image=lambda image: (looked_into.append(name), image in held[name])[1],
                                   store_is_up=lambda: name not in down)
        monkeypatch.setattr(engine_package, 'get_engine', get_engine)
        return SimpleNamespace(held=held, asked=asked, down=down, looked_into=looked_into)

    def test_the_other_engines_that_have_it(self, host, stores):
        host(default=PODMAN, allowed=(PODMAN, KATHARA))
        assert engine_package.image_sources('debian:13', PODMAN) == [KATHARA]
        assert engine_package.image_sources('debian:13', KATHARA) == [PODMAN]
        assert engine_package.image_sources('alpine:3', PODMAN) == []
        assert engine_package.image_sources('never:1', KATHARA) == []

    def test_without_a_name_the_default_engine_is_the_one_served(self, host, stores):
        host(default=PODMAN, allowed=(PODMAN, KATHARA))
        assert engine_package.image_sources('debian:13') == [KATHARA]
        assert stores.asked == [KATHARA, KVM]       # the allowed engines first, then the others SRE knows

    def test_an_engine_the_host_does_not_allow_is_a_source(self, host, stores):
        """A host switched from Docker to Podman: its Docker store still has the images."""
        host(default=PODMAN)
        assert params.host_allowed_engines() == (PODMAN,)
        assert engine_package.image_sources('debian:13', PODMAN) == [KATHARA]

    def test_an_engine_that_is_not_installed_holds_nothing_and_is_asked_once(self, host, stores):
        host(default=PODMAN, allowed=(PODMAN, KATHARA))
        stores.held[KATHARA] = EngineError('the Kathara engine is asked for on this host and it is not installed')
        unreachable = {}
        assert engine_package.image_sources('debian:13', PODMAN, unreachable) == []
        assert unreachable == {KATHARA: 'the Kathara engine is asked for on this host and it is not installed'}
        assert stores.asked == [KATHARA, KVM]
        assert engine_package.image_sources('alpine:3', PODMAN, unreachable) == []
        assert stores.asked == [KATHARA, KVM, KVM]  # the one that did not answer is not asked again
        assert engine_package.image_sources('debian:13', PODMAN) == []      # nothing to keep: asked each time

    def test_parameters_that_name_no_engine(self, host, stores):
        host(default='lxc')
        with pytest.raises(EngineError, match='not a container engine'):
            engine_package.image_sources('debian:13')

    def test_a_store_that_is_not_up_is_not_asked_when_only_those_that_are_count(self, host, stores):
        """The virtual machine of an engine, stopped: a question would start it."""
        host(default=PODMAN, allowed=(PODMAN, KATHARA))
        stores.held[KVM] = {'debian:13'}
        stores.down.add(KVM)
        assert engine_package.image_sources('debian:13', PODMAN, up_only=True) == [KATHARA]
        assert stores.looked_into == [KATHARA]
        stores.down.clear()
        assert engine_package.image_sources('debian:13', PODMAN, up_only=True) == [KATHARA, KVM]

    def test_a_store_that_is_not_up_is_asked_once(self, host, stores):
        """Whether it is may take seconds to know: not once per image."""
        host(default=PODMAN, allowed=(PODMAN, KATHARA))
        stores.down.add(KVM)
        unreachable = {}
        for image in ('debian:13', 'alpine:3', 'never:1'):
            engine_package.image_sources(image, PODMAN, unreachable, up_only=True)
        assert unreachable == {KVM: engine_package.STORE_NOT_UP}
        assert stores.asked.count(KVM) == 1 and stores.looked_into == [KATHARA] * 3

    def test_every_store_is_asked_otherwise(self, host, stores):
        """What `sre preload-images --from-other-stores` asks: unchanged."""
        host(default=PODMAN, allowed=(PODMAN, KATHARA))
        stores.held[KVM] = {'debian:13'}
        stores.down.add(KVM)
        assert engine_package.image_sources('debian:13', PODMAN) == [KATHARA, KVM]

    @pytest.mark.parametrize('up_only', [False, True])
    @pytest.mark.parametrize('allowed', [(PODMAN, KATHARA, KVM), (PODMAN,)])
    def test_an_engine_the_site_never_copies_from_is_asked_nothing(self, host, stores, monkeypatch, allowed, up_only):
        """Neither loaded nor asked whether it is up: the virtual machine of the engine is not
        started by the question of a preload.  The other stores are asked as before."""
        host(default=PODMAN, allowed=allowed)
        monkeypatch.setattr(params, 'images_never_copied_from', (KVM,))
        stores.held[KVM] = {'debian:13', 'never:1'}
        unreachable = {}
        assert engine_package.image_sources('debian:13', PODMAN, unreachable, up_only=up_only) == [KATHARA]
        assert engine_package.image_sources('never:1', PODMAN, unreachable, up_only=up_only) == []
        assert unreachable == {KVM: engine_package.STORE_NEVER_A_SOURCE}
        assert stores.asked == [KATHARA, KATHARA] and KVM not in stores.looked_into
        assert engine_package.image_sources('never:1', PODMAN, up_only=up_only) == []      # nothing to keep
        assert KVM not in stores.asked

    def test_a_wrong_list_of_the_engines_never_copied_from(self, host, stores, monkeypatch):
        host(default=PODMAN)
        monkeypatch.setattr(params, 'images_never_copied_from', ('kvm',))
        with pytest.raises(EngineError, match="^images_never_copied_from = .*'kvm' is not a container engine"):
            engine_package.image_sources('debian:13', PODMAN)
        assert stores.asked == []


class _Stores:
    """The stores of the engines of a host, for what is done before a project is deployed:
    ``held[name]`` = the images of the store of that engine.  ``down``: the engines whose
    store is not up; ``missing``: those that are not installed; ``failing``: the stores no
    image can be copied from; ``done``: everything asked, in order."""

    def __init__(self, monkeypatch, tmp_path, held):
        self.held = {name: set(held.get(name, ())) for name in params.container_engines}
        self.down, self.missing, self.failing, self.copies_nothing = set(), set(), set(), False
        self.done = []
        monkeypatch.setattr(engine_package, 'get_engine', self.engine)
        monkeypatch.setattr(engine_package, 'copy_image', self.copy)
        monkeypatch.setattr(params, 'sre_pub_dir', str(tmp_path))

    def engine(self, name=None):
        name = name or params.host_container_engine()
        if name in self.missing:
            raise EngineError(f"the engine {name} is not installed")
        host = self

        class Engine:
            def has_image(self, image):
                host.done.append(('has', name, image))
                return image in host.held[name]

            def store_is_up(self):
                host.done.append(('up', name))
                return name not in host.down
        Engine.name = name
        return Engine()

    def copy(self, image, source, target):
        self.done.append(('copy', source.name, target.name, image))
        if source.name in self.failing:
            return False, 'Error: reading the archive'
        if not self.copies_nothing:
            self.held[target.name].add(image)
        return True, 'Loaded image'

    def of(self, *kinds):
        return [step for step in self.done if step[0] in kinds]


class TestImagesTakenFromOtherStores:
    """`take_from_other_stores()`: before the machines of a project are made, an image the
    store of its engine lacks is copied from another store of the host that has it."""

    ONE, OTHER = 'debian:13', 'alpine:3'

    @pytest.fixture
    def both(self, host):
        host(default=PODMAN, allowed=(PODMAN, KATHARA))

    def test_a_store_that_has_them_all_is_asked_once_per_image_and_nothing_else(self, both, monkeypatch, tmp_path):
        stores = _Stores(monkeypatch, tmp_path, {PODMAN: [self.ONE, self.OTHER], KATHARA: [self.ONE]})
        told = []
        assert engine_package.take_from_other_stores([self.ONE, self.OTHER], PODMAN, lambda: told.append(1)) == []
        assert stores.done == [('has', PODMAN, self.ONE), ('has', PODMAN, self.OTHER)]
        assert told == []

    def test_an_image_another_store_has_is_copied(self, both, monkeypatch, tmp_path):
        stores = _Stores(monkeypatch, tmp_path, {KATHARA: [self.ONE, self.OTHER]})
        told = []
        assert engine_package.take_from_other_stores([self.ONE, self.OTHER], PODMAN, lambda: told.append(1)) == [
            (self.ONE, KATHARA, ''), (self.OTHER, KATHARA, '')]
        assert stores.of('copy') == [('copy', KATHARA, PODMAN, self.ONE), ('copy', KATHARA, PODMAN, self.OTHER)]
        assert stores.held[PODMAN] == {self.ONE, self.OTHER}
        assert told == [1]      # once, before the first copy

    def test_the_other_way(self, both, monkeypatch, tmp_path):
        stores = _Stores(monkeypatch, tmp_path, {PODMAN: [self.ONE]})
        assert engine_package.take_from_other_stores([self.ONE], KATHARA) == [(self.ONE, PODMAN, '')]
        assert stores.held[KATHARA] == {self.ONE}

    def test_without_a_name_the_default_engine_of_the_host_is_served(self, both, monkeypatch, tmp_path):
        stores = _Stores(monkeypatch, tmp_path, {KATHARA: [self.ONE]})
        assert engine_package.take_from_other_stores([self.ONE]) == [(self.ONE, KATHARA, '')]
        assert stores.held[PODMAN] == {self.ONE}

    def test_an_image_no_store_has_is_left_to_the_engine(self, both, monkeypatch, tmp_path):
        stores = _Stores(monkeypatch, tmp_path, {KATHARA: [self.OTHER]})
        told = []
        assert engine_package.take_from_other_stores([self.ONE], PODMAN, lambda: told.append(1)) == []
        assert stores.of('copy') == [] and told == [] and stores.held[PODMAN] == set()

    def test_each_image_once(self, both, monkeypatch, tmp_path):
        stores = _Stores(monkeypatch, tmp_path, {KATHARA: [self.ONE]})
        assert engine_package.take_from_other_stores([self.ONE, self.OTHER, self.ONE, self.ONE], PODMAN) == [
            (self.ONE, KATHARA, '')]
        assert stores.of('copy') == [('copy', KATHARA, PODMAN, self.ONE)]
        assert [step for step in stores.done if step == ('has', PODMAN, self.OTHER)] == [('has', PODMAN, self.OTHER)]

    def test_a_copy_that_fails_goes_on_with_the_next_store(self, both, monkeypatch, tmp_path):
        stores = _Stores(monkeypatch, tmp_path, {KATHARA: [self.ONE], KVM: [self.ONE]})
        stores.failing.add(KATHARA)
        assert engine_package.take_from_other_stores([self.ONE], PODMAN) == [
            (self.ONE, KATHARA, 'Error: reading the archive'), (self.ONE, KVM, '')]
        assert stores.held[PODMAN] == {self.ONE}

    def test_no_copy_that_works_leaves_the_image_to_the_engine(self, both, monkeypatch, tmp_path):
        stores = _Stores(monkeypatch, tmp_path, {KATHARA: [self.ONE]})
        stores.failing.add(KATHARA)
        assert engine_package.take_from_other_stores([self.ONE, self.OTHER], PODMAN) == [
            (self.ONE, KATHARA, 'Error: reading the archive')]
        assert stores.held[PODMAN] == set()

    def test_a_copy_that_leaves_nothing_in_the_store_is_a_failed_copy(self, both, monkeypatch, tmp_path):
        """An archive loaded under another name."""
        stores = _Stores(monkeypatch, tmp_path, {KATHARA: [self.ONE]})
        stores.copies_nothing = True
        assert engine_package.take_from_other_stores([self.ONE], PODMAN) == [
            (self.ONE, KATHARA, 'the store does not hold the image after the copy')]

    def test_a_store_that_is_not_up_is_neither_asked_nor_copied_from(self, both, monkeypatch, tmp_path):
        """A stopped virtual machine is not started to see what its store holds."""
        stores = _Stores(monkeypatch, tmp_path, {KVM: [self.ONE]})
        stores.down.add(KVM)
        assert engine_package.take_from_other_stores([self.ONE], PODMAN) == []
        assert ('has', KVM, self.ONE) not in stores.done and stores.of('copy') == []
        stores.down.clear()
        assert engine_package.take_from_other_stores([self.ONE], PODMAN) == [(self.ONE, KVM, '')]

    def test_a_store_never_copied_from(self, both, monkeypatch, tmp_path):
        """An image it alone holds is left to the engine of the project; the next one is copied
        from another store."""
        monkeypatch.setattr(params, 'images_never_copied_from', (KVM,))
        stores = _Stores(monkeypatch, tmp_path, {KVM: [self.ONE, self.OTHER], KATHARA: [self.OTHER]})
        assert engine_package.take_from_other_stores([self.ONE, self.OTHER], PODMAN) == [(self.OTHER, KATHARA, '')]
        assert stores.held[PODMAN] == {self.OTHER}
        assert not [step for step in stores.done if step[1] == KVM]

    def test_a_store_never_copied_from_still_gets_copies(self, both, monkeypatch, tmp_path):
        monkeypatch.setattr(params, 'images_never_copied_from', (KVM,))
        stores = _Stores(monkeypatch, tmp_path, {PODMAN: [self.ONE]})
        assert engine_package.take_from_other_stores([self.ONE], KVM) == [(self.ONE, PODMAN, '')]
        assert stores.held[KVM] == {self.ONE}

    def test_a_wrong_list_of_the_engines_never_copied_from(self, both, monkeypatch, tmp_path):
        """Nothing is copied, and the start goes on: the engine downloads what it lacks."""
        monkeypatch.setattr(params, 'images_never_copied_from', 'kvm')
        stores = _Stores(monkeypatch, tmp_path, {KATHARA: [self.ONE]})
        (image, source, said), = engine_package.take_from_other_stores([self.ONE], PODMAN)
        assert (image, source) == (self.ONE, None) and said.startswith("images_never_copied_from = 'kvm' in params.py")
        assert stores.of('copy') == []

    def test_a_store_that_is_not_up_is_asked_once_for_all_the_images(self, both, monkeypatch, tmp_path):
        stores = _Stores(monkeypatch, tmp_path, {KATHARA: [self.OTHER]})
        stores.down.add(KVM)
        unreachable = {}
        assert engine_package.take_from_other_stores([self.ONE, self.OTHER], PODMAN, unreachable=unreachable) == [
            (self.OTHER, KATHARA, '')]
        assert stores.done.count(('up', KVM)) == 1 and unreachable == {KVM: engine_package.STORE_NOT_UP}

    def test_each_image_looked_for_is_told(self, both, monkeypatch, tmp_path):
        """Before the other stores are asked, which may take a while; not an image the store has."""
        stores = _Stores(monkeypatch, tmp_path, {PODMAN: ['here:1'], KATHARA: [self.OTHER]})
        tell = lambda image: stores.done.append(('search', image))
        engine_package.take_from_other_stores(['here:1', self.ONE, self.OTHER], PODMAN, before_search=tell)
        assert stores.of('search') == [('search', self.ONE), ('search', self.OTHER)]
        assert stores.done.index(('search', self.ONE)) < stores.done.index(('up', KATHARA))

    def test_an_engine_that_is_not_installed_is_no_source(self, both, monkeypatch, tmp_path):
        stores = _Stores(monkeypatch, tmp_path, {KATHARA: [self.ONE], KVM: [self.OTHER]})
        stores.missing.add(KATHARA)
        assert engine_package.take_from_other_stores([self.ONE, self.OTHER], PODMAN) == [(self.OTHER, KVM, '')]

    def test_the_engine_of_the_project_cannot_be_loaded(self, both, monkeypatch, tmp_path):
        """Nothing is raised here: the start says what is wrong with its engine."""
        stores = _Stores(monkeypatch, tmp_path, {KATHARA: [self.ONE]})
        stores.missing.add(PODMAN)
        assert engine_package.take_from_other_stores([self.ONE], PODMAN) == []
        assert stores.done == []

    def test_a_copy_that_raises_is_told_and_the_next_image_is_tried(self, both, monkeypatch, tmp_path):
        stores = _Stores(monkeypatch, tmp_path, {KATHARA: [self.ONE, self.OTHER]})
        copy = stores.copy

        def breaking(image, source, target):
            if image == self.ONE:
                raise OSError(28, 'No space left on device')
            return copy(image, source, target)
        monkeypatch.setattr(engine_package, 'copy_image', breaking)
        assert engine_package.take_from_other_stores([self.ONE, self.OTHER], PODMAN) == [
            (self.ONE, None, '[Errno 28] No space left on device'), (self.OTHER, KATHARA, '')]

    def test_another_command_gave_the_image_while_this_one_waited(self, both, monkeypatch, tmp_path):
        """Several projects started together: one copy, the others find the image there."""
        stores = _Stores(monkeypatch, tmp_path, {KATHARA: [self.ONE]})

        @contextlib.contextmanager
        def waited():
            stores.held[PODMAN].add(self.ONE)   # what the command that held the lock did
            yield
        monkeypatch.setattr(engine_package, '_one_copy_at_a_time', waited)
        told = []
        assert engine_package.take_from_other_stores([self.ONE], PODMAN, lambda: told.append(1)) == []
        assert stores.of('copy') == [] and told == [1]      # told before the wait


class TestOneCopyAtATime:
    """The lock of the copies between stores: the public directory of SRE itself."""

    def test_a_copy_waits_for_the_one_another_command_makes(self, monkeypatch, tmp_path):
        monkeypatch.setattr(params, 'sre_pub_dir', str(tmp_path))
        entered, done = threading.Event(), threading.Event()

        def copy():
            with engine_package._one_copy_at_a_time():
                entered.set()
            done.set()
        other = os.open(tmp_path, os.O_RDONLY)      # another command, making its copy
        try:
            fcntl.flock(other, fcntl.LOCK_EX)
            thread = threading.Thread(target=copy, daemon=True)
            thread.start()
            assert not entered.wait(0.3)
        finally:
            os.close(other)
        assert entered.wait(10) and done.wait(10)
        thread.join(10)

    def test_the_lock_is_given_back(self, monkeypatch, tmp_path):
        monkeypatch.setattr(params, 'sre_pub_dir', str(tmp_path))
        with pytest.raises(RuntimeError):
            with engine_package._one_copy_at_a_time():
                raise RuntimeError('a copy that fails')
        other = os.open(tmp_path, os.O_RDONLY)
        try:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)   # not held any more
        finally:
            os.close(other)

    def test_without_the_directory_the_copy_is_made_all_the_same(self, monkeypatch, tmp_path):
        monkeypatch.setattr(params, 'sre_pub_dir', str(tmp_path / 'missing'))
        with engine_package._one_copy_at_a_time():
            pass


class TestTheImagesOfASaveFile:
    """`images_of_save()`: the image each saved machine is restored with."""

    def test_the_image_each_machine_was_saved_from(self, tmp_path):
        path = str(tmp_path / 'kathara.tar')
        save_format.write_archive(path, save_format.manifest('h', [('router', 'sysreseval/netdev13:1.38', []),
                                                                   ('pc1', 'debian:13', ['/etc/motd'])]), {})
        assert engine_package.images_of_save(path) == {'router': 'sysreseval/netdev13:1.38', 'pc1': 'debian:13'}

    def test_a_file_that_holds_whole_images_names_none(self, tmp_path):
        path = str(tmp_path / 'kathara.tar')
        manifest = save_format.manifest('h', [('router', 'debian:13', [])])
        manifest['save_mode'] = save_format.MODE_FULL
        save_format.write_archive(path, manifest, {})
        assert engine_package.images_of_save(path) == {}

    def test_a_file_that_cannot_be_read_names_none(self, tmp_path):
        """The engine that restores it says what is wrong with it."""
        (tmp_path / 'kathara.tar').write_bytes(b'not a tar archive')
        assert engine_package.images_of_save(str(tmp_path / 'kathara.tar')) == {}
        assert engine_package.images_of_save(str(tmp_path / 'missing.tar')) == {}
