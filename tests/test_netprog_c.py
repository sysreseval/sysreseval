"""The helpers of the lab of sockets in C: lib/netprog_c.py (the plan, the commands, the verdicts) and
lib/netprog_c_probe.py, which builds the programs of the students and plays their partner.

The programs of tests/socket_c_programs.py are built and run for real on this machine, without Docker: the solutions of
the lab, its skeletons, the classic mistakes and right programs written in another way.  What needs OpenSSL is measured
where its headers are (not on a Mac), the rest wherever there is a compiler."""
import ast
import concurrent.futures
import importlib.util
import inspect
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(_REPO / 'lib'), str(_REPO / 'tests')]

import netprog  # noqa: E402
import netprog_c  # noqa: E402
import netprog_c_probe  # noqa: E402
import netprog_probe  # noqa: E402
import socket_c_programs  # noqa: E402


def _builds(source, *flags):
    """This machine has what this source needs."""
    if shutil.which(netprog_c_probe.COMPILER) is None:
        return False
    return subprocess.run([netprog_c_probe.COMPILER, '-x', 'c', '-', '-o', '/dev/null', *flags], input=source, text=True,
                          capture_output=True).returncode == 0


COMPILES = _builds('int main(void) { return 0; }')
OPENSSL = _builds('#include <openssl/ssl.h>\nint main(void) { return !SSL_CTX_new(TLS_client_method()); }',
                  *netprog_c_probe.LIBRARIES)
VERDICTS = {name for name, _ in inspect.getmembers(netprog_c.Report, inspect.isfunction)
            if not name.startswith('_') and name not in ('said', 'udp_memory')}         # udp_memory: two of the others
ON_PROD = {name for name in VERDICTS if re.match(r'service_(active|account|journal|crash)|activation', name)}
DECIDED = {name: set(elements) for name, elements in socket_c_programs.ELEMENTS.items()}
DECIDED.update({name: {name} for name in socket_c_programs.REPAIRS})
WITH_OPENSSL = {'digest.c', 'tls_server.c', 'tls_client.c'}
MEASURED = VERDICTS - ON_PROD - socket_c_programs.NOT_ON_MACOS
if not OPENSSL:
    MEASURED = MEASURED - set().union(*(DECIDED[name] for name in WITH_OPENSSL))
needs_compiler = pytest.mark.skipif(not COMPILES, reason="a C compiler (gcc) is needed")


@pytest.fixture(scope='module')
def lab():
    path = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'sockets-c.py'
    spec = importlib.util.spec_from_file_location('sockets_c_lab_for_netprog_c', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def plan():
    """A project whose *judge* has a second address of this machine, where there is one."""
    made = netprog_c.make_plan(address='' if sys.platform == 'darwin' else '127.0.0.2')
    made['tls'].update(netprog.make_tls())
    return json.loads(json.dumps(made))


@pytest.fixture(scope='module', autouse=True)
def _libraries():
    """Without OpenSSL, the programs that do not use it are built all the same."""
    kept = netprog_c_probe.LIBRARIES
    if not OPENSSL:
        netprog_c_probe.LIBRARIES = ()
    yield
    netprog_c_probe.LIBRARIES = kept


def _judged(lab, plan, directory, changed=None, programs=None):
    """The verdicts that hold for these programs; *programs*: only the checks of these ones."""
    socket_c_programs.write_programs(lab, plan, directory, changed)
    judge = netprog_c_probe.Judge(plan, directory)
    only = socket_c_programs.checks_of(programs, judge.checks()) if programs else None
    names = socket_c_programs.built_of(plan, programs) if programs else None
    facts = json.loads(json.dumps(judge.run(only, names=names)))
    report = netprog_c.Report(facts, plan)
    return {name for name in MEASURED if getattr(report, name)()}, facts


# ---------------------------------------------------------------------------
# the plan, the commands
# ---------------------------------------------------------------------------


class TestPlan:
    def test_the_faults_are_those_of_c(self):
        faults = set()
        for _ in range(200):
            faults |= set(netprog_c.make_plan('10.0.0.4', '10.0.0.3')['repair'].items())
        assert faults == {(name, kind) for name, kinds in netprog_c.FAULTS.items() for kind in kinds}

    def test_chosen_faults(self):
        chosen = {'upload': 'end', 'status': 'order', 'sensors': 'old'}
        assert netprog_c.make_plan(faults=chosen)['repair'] == chosen

    def test_the_awkward_payloads_are_allowed(self):
        """The largest one is of the size of the limit: refusing it is a mistake."""
        for _ in range(100):
            p = netprog_c.make_plan()
            sizes = [len(payload) for payload in netprog_c_probe.awkward_payloads(p)]
            assert min(sizes) == 0 and max(sizes) == p['digest']['limit']


class TestCommands:
    def test_the_two_files_of_the_tool(self):
        files = netprog_c.probe_files()
        assert set(files) == {netprog.PROBE_PATH, netprog_c.PROBE_PATH}
        assert Path(netprog.PROBE_PATH).parent == Path(netprog_c.PROBE_PATH).parent     # the second imports the first
        assert files[netprog_c.PROBE_PATH] == Path(netprog_c_probe.__file__).read_text()
        for command in (netprog_c.JUDGE_CMD, netprog_c.START_HUB_CMD):
            assert netprog_c.PROBE_PATH in command and netprog.PLAN_PATH in command

    def test_only_sources_are_read(self):
        """Neither the programs the students built, nor their notes."""
        command = netprog_c.sources_cmd()
        assert "'*.c'" in command and "'*.h'" in command and '*.py' not in command
        assert netprog_c.DIRECTORY in command
        assert "'*.py'" in netprog.programs_cmd() and '*.c' not in netprog.programs_cmd()

    def test_standard_library_only(self):
        """The tool is copied with netprog_probe.py on machines that have nothing else."""
        tree = ast.parse(Path(netprog_c_probe.__file__).read_text())
        names = {alias.name.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                 for alias in node.names}
        names |= {node.module.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        assert names <= set(sys.stdlib_module_names) | {'netprog_probe'}


# ---------------------------------------------------------------------------
# the programs against the partner
# ---------------------------------------------------------------------------


class TestVerdicts:
    def test_nothing_is_given_without_facts(self, plan):
        checks = netprog_c_probe.Judge(plan, '/').checks()
        for document in ({}, None, [], {name: None for name in checks}, {name: {} for name in checks},
                         {name: {'error': 'no file'} for name in checks}):
            report = netprog_c.Report(document, plan)
            assert not [name for name in VERDICTS if getattr(report, name)()]
            assert report.said('fetch') == ''

    def test_every_verdict_has_its_program(self):
        assert set().union(*DECIDED.values()) == VERDICTS - ON_PROD


@needs_compiler
class TestPrograms:
    def test_the_solutions(self, lab, plan, tmp_path):
        got, facts = _judged(lab, plan, tmp_path)
        if got != MEASURED:                         # a loaded machine: a second and last try
            got, facts = _judged(lab, plan, tmp_path)
        assert got == MEASURED, {k: v for k, v in facts.items()
                                 if isinstance(v, dict) and (v.get('error') or v.get('died') or v.get('report'))}
        assert len(json.dumps(facts)) < 80000

    def test_the_skeletons(self, lab, plan, tmp_path):
        """They are built, they run, and they give nothing: no point for a program that makes no mistake."""
        faults = {name: lab.broken(name, plan['repair'][name]) for name in socket_c_programs.REPAIRS}
        got, facts = _judged(lab, plan, tmp_path, {**lab.SKELETONS, **faults, 'service': lab.SERVICE})
        assert got == set()
        unbuilt = {name for name, some in facts['build']['programs'].items() if not some['built']}
        assert unbuilt == (set() if OPENSSL else {name.removesuffix('.c') for name in WITH_OPENSSL})

    def test_no_program_at_all(self, plan, tmp_path):
        facts = netprog_c_probe.Judge(plan, tmp_path).run()
        assert not [name for name in VERDICTS if getattr(netprog_c.Report(facts, plan), name)()]

    def test_a_program_that_is_not_c(self, lab, plan, tmp_path):
        """It loses its own elements, and the report says what the compiler said, without the names of the machine."""
        changed = {'ask.c': 'int main(void) { retur 0; }\n'}
        got, facts = _judged(lab, plan, tmp_path, changed, {'ask.c', 'stock.c'})
        assert got & (DECIDED['ask.c'] | DECIDED['stock.c']) == DECIDED['stock.c']
        report = netprog_c.Report(facts, plan)
        assert 'retur' in report.said('ask') and report.said('stock') == ''

    def test_without_the_checkers_the_machine_costs_nothing(self, lab, plan, tmp_path, monkeypatch):
        """A machine where they cannot start: the ordinary build takes the checks of the memory."""
        monkeypatch.setattr(netprog_c_probe, 'CONTROL', 'int main(void) { return 1; }\n')
        got, facts = _judged(lab, plan, tmp_path, None, {'calc.c'})
        assert facts['build']['checkers'] is False and got >= DECIDED['calc.c'] & MEASURED

    @pytest.mark.parametrize('third', range(3))
    def test_mistakes_and_other_ways(self, lab, plan, tmp_path, third):
        """Each mistake loses its own elements, a right program written in another way loses nothing."""
        def judged(numbered):
            number, programs = numbered
            programs = {name: case for name, case in programs.items() if OPENSSL or name not in WITH_OPENSSL}
            wrong = {}
            for again in ('', '-again') if programs else ():        # a loaded machine: a second and last try
                got, facts = _judged(lab, plan, tmp_path / f'{number}{again}',
                                     {name: text for name, (_, text, _) in programs.items()}, programs)
                wrong = {(name, label): (sorted(DECIDED[name] & MEASURED - got), sorted(lost & MEASURED),
                                         [some['said'][:300] for some in facts['build']['programs'].values()
                                          if not some['built']])
                         for name, (label, _, lost) in programs.items()
                         if DECIDED[name] & MEASURED - got != lost & MEASURED}
                if not wrong:
                    break
            return wrong

        rounds = socket_c_programs.rounds(lab)[third::3]
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            wrong = {key: value for some in pool.map(judged, enumerate(rounds)) for key, value in some.items()}
        assert not wrong, "(program, case): (lost, expected, the compiler)"

    def test_every_element_is_lost_by_a_mistake(self, lab):
        """Nothing in the grading that no mistake shows."""
        lost = set().union(*(case[3] for case in socket_c_programs.cases(lab)))
        assert VERDICTS - ON_PROD - lost <= NOT_LOST


NOT_LOST = {'calc_next', 'digest_one', 'stock_answers', 'ask_answer', 'tls_server'}     # those of any program at all


@needs_compiler
@pytest.mark.skipif(shutil.which('curl') is None, reason="curl is needed")
class TestHub:
    def test_the_servers_and_the_scenes(self, lab, plan, tmp_path):
        """``hub`` as it runs in the lab: a program of the students is served, ``try-server`` tells a scene of C."""
        ports = [netprog_probe.free_port() for _ in netprog.HUB_SERVERS]
        here = plan | {'hub': dict(zip(netprog.HUB_SERVERS, ports))}
        (tmp_path / 'plan.json').write_text(netprog.plan_text(here))
        for name in ('fetch', 'calc'):
            source = tmp_path / f'{name}.c'
            source.write_text(socket_c_programs.filled(lab, here, lab.SOLUTIONS[source.name]))
            subprocess.run([netprog_c_probe.COMPILER, *netprog_c_probe.FLAGS, source, '-o', tmp_path / name], check=True)
        hub = subprocess.Popen([sys.executable, netprog_c_probe.__file__, 'hub', str(tmp_path / 'plan.json')],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        port = netprog_probe.free_port()
        server = subprocess.Popen([tmp_path / 'calc', str(port)], stderr=subprocess.DEVNULL)
        try:
            fetch = [tmp_path / 'fetch', '127.0.0.1', str(here['hub']['documents'])]
            for _ in range(100):                    # a program in C gives up at once: 10 s for the server to be there
                if subprocess.run(fetch, capture_output=True).returncode == 0:
                    break
                time.sleep(0.1)
            text = subprocess.run([*fetch, 'tides.txt'], capture_output=True)
            assert text.returncode == 0 and len(text.stdout) > 1000
            for name, status in (('endless.txt', 4), ('negative.txt', 4), ('huge.txt', 4), ('extra.txt', 0)):
                assert subprocess.run([*fetch, name], capture_output=True).returncode == status, name
            script = netprog.try_server_script(here).replace('//hub:', '//127.0.0.1:')
            run = subprocess.run(['sh', '-c', script, 'try-server', 'calc', str(port)], capture_output=True, text=True,
                                 timeout=60)
            assert run.returncode == 0 and re.search(r"client: sent '.*\n   client: received '", run.stdout), run.stdout
            assert '60 clients came one after the other' in run.stdout      # a scene of the C lab only
        finally:
            for process in (hub, server):
                process.kill()
                process.wait()
