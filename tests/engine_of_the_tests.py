"""The container engine the tests with real containers run their projects with.

`make docker-tests`, `make podman-tests` and `make kvm-tests` each name the engine they test in
the variable ``SRE_TEST_ENGINE`` (kathara, podman, kathara-kvm), so that a target tests its own
engine on any host that allows it, whatever the default engine of the host: on a workstation
whose default engine is Podman and that also allows Kathara, `make docker-tests` tests Docker.
Without the variable (a file run alone), the engine is the default one of the host, as before
the variable existed.

A privileged `sre start` / `sre restore` of the tests names the engine (``--engine``) only when it
is not the default one of the host: elsewhere the command lines are those of before.

Not a test file: `tests/test_docker_lifecycle.py` reads the values below when it is collected,
and `tests/test_docker_labs.py` takes them from it.
"""
import os

import pytest

from SRE import params

VARIABLE = 'SRE_TEST_ENGINE'


def engine_of_the_tests(environ, default: str | None, allowed: tuple, missing) -> tuple[str | None, tuple, str]:
    """``(engine, options, skip reason)`` of the tests: the engine *environ* names in
    ``SRE_TEST_ENGINE``, else *default* (the default engine of the host); the options of a
    privileged start or restore (``--engine <engine>`` when it is not *default*, else nothing);
    why the tests cannot run with it here, ``''`` when they can.  *allowed* are the engines of the
    host, *missing(name)* the path an engine needs and does not find here (``''`` when it is set
    up: ``SRE.engine.missing_on_this_host``).  *default* ``None`` (parameters that name no engine
    properly): no option and no reason, `sre start` will say what is wrong.  A variable that names
    no engine is a ``pytest.UsageError``."""
    asked = environ.get(VARIABLE, '').strip()
    if asked and asked not in params.container_engines:
        raise pytest.UsageError(f"{VARIABLE}={asked!r}: one of {', '.join(params.container_engines)} is expected")
    engine = asked or default
    if engine is None:
        return None, (), ''
    if engine not in allowed:
        return engine, (), f"this host does not allow the engine {engine} ({VARIABLE}, container_engines_allowed)"
    path = missing(engine)
    if path:
        return engine, (), f"the {engine} engine is not set up on this host: {path} is missing"
    return engine, (('--engine', engine) if engine != default else ()), ''


def of_this_host() -> tuple[str | None, str | None, tuple, str]:
    """``(default engine of the host, engine, options, skip reason)`` for this process: the
    function above on the real environment and parameters."""
    from SRE.engine import missing_on_this_host

    try:
        default = params.host_container_engine()
        allowed = tuple(params.host_allowed_engines())
    except ValueError:      # `sre start` will say it
        return None, None, (), ''
    return (default, *engine_of_the_tests(os.environ, default, allowed, missing_on_this_host))
