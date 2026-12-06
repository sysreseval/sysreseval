"""The engine the tests with real containers run their projects with (`engine_of_the_tests.py`):
`SRE_TEST_ENGINE` of the three engine targets of the Makefile, else the default engine of the
host, the `--engine` option only when it is not the default one, and why it cannot run here."""
import re
from pathlib import Path

import pytest

from SRE import params
from engine_of_the_tests import VARIABLE, engine_of_the_tests, of_this_host

KATHARA, PODMAN, KVM = params.container_engine_kathara, params.container_engine_podman, params.container_engine_kathara_kvm
ALL = (PODMAN, KATHARA, KVM)        # x02: Podman by default, the two others allowed


def set_up(*missing_engines):
    """``missing(name)`` of a host where the engines *missing_engines* are not set up."""
    return lambda name: f'/where/{name}' if name in missing_engines else ''


def test_without_the_variable_the_default_engine_of_the_host():
    assert engine_of_the_tests({}, PODMAN, ALL, set_up()) == (PODMAN, (), '')


def test_an_empty_variable_is_no_variable():
    assert engine_of_the_tests({VARIABLE: ' '}, KATHARA, (KATHARA,), set_up()) == (KATHARA, (), '')


def test_the_default_engine_named_needs_no_option():
    """The command lines of a host whose default engine is the one of the target are those of
    before the variable."""
    assert engine_of_the_tests({VARIABLE: KATHARA}, KATHARA, (KATHARA,), set_up()) == (KATHARA, (), '')


def test_another_engine_of_the_host_is_named_at_each_start():
    assert engine_of_the_tests({VARIABLE: KATHARA}, PODMAN, ALL, set_up()) == (KATHARA, ('--engine', KATHARA), '')
    assert engine_of_the_tests({VARIABLE: KVM}, PODMAN, ALL, set_up()) == (KVM, ('--engine', KVM), '')


def test_an_engine_the_host_does_not_allow():
    engine, options, reason = engine_of_the_tests({VARIABLE: KATHARA}, PODMAN, (PODMAN, KVM), set_up())
    assert (engine, options) == (KATHARA, ())
    assert reason == f"this host does not allow the engine kathara ({VARIABLE}, container_engines_allowed)"


def test_an_engine_that_is_not_set_up_here():
    """x02 after a boot: Podman by default and not set up, Docker there."""
    assert engine_of_the_tests({VARIABLE: KATHARA}, PODMAN, ALL, set_up(PODMAN)) == (KATHARA, ('--engine', KATHARA), '')
    engine, options, reason = engine_of_the_tests({}, PODMAN, ALL, set_up(PODMAN))
    assert (engine, options) == (PODMAN, ())
    assert reason == "the podman engine is not set up on this host: /where/podman is missing"


def test_a_word_that_is_no_engine():
    with pytest.raises(pytest.UsageError, match=re.escape(f"{VARIABLE}='docker': one of kathara, podman, kathara-kvm")):
        engine_of_the_tests({VARIABLE: 'docker'}, KATHARA, (KATHARA,), set_up())


def test_parameters_that_name_no_engine():
    """`sre start` says what is wrong with them: no option and no reason here."""
    assert engine_of_the_tests({}, None, (), set_up()) == (None, (), '')


def test_of_this_host(monkeypatch):
    monkeypatch.setattr(params, 'container_engine', PODMAN)
    monkeypatch.setattr(params, 'container_engines_allowed', (PODMAN, KATHARA))
    monkeypatch.setattr(params, 'podman_dir', '/no/such/podman/dir')
    monkeypatch.setenv(VARIABLE, PODMAN)
    assert of_this_host() == (PODMAN, PODMAN, (), "the podman engine is not set up on this host: "
                                                  "/no/such/podman/dir is missing")
    monkeypatch.setattr(params, 'container_engine', 'lxc')
    assert of_this_host() == (None, None, (), '')


def test_each_engine_target_of_the_makefile_names_its_engine():
    makefile = (Path(__file__).resolve().parents[1] / 'Makefile').read_text()
    for target, engine in (('docker-tests', KATHARA), ('podman-tests', PODMAN), ('kvm-tests', KVM)):
        recipe = re.search(rf'^{target}:\n\t(.*)$', makefile, re.MULTILINE).group(1)
        assert recipe.startswith(f'{VARIABLE}={engine} $(PYTEST) '), recipe
