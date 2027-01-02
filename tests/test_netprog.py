"""The helpers of the sockets lab: lib/netprog.py (the plan, the commands, the verdicts) and lib/netprog_probe.py, the
partner that the programs of the students meet.

The programs of tests/socket_programs.py run for real against the partner, on this machine, without Docker: the solutions
of the lab, its skeletons, the classic mistakes and right programs written in another way."""
import ast
import base64
import concurrent.futures
import importlib.util
import inspect
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import threading
import time
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(_REPO / 'lib'), str(_REPO / 'tests')]

import netprog  # noqa: E402
import netprog_probe  # noqa: E402
import socket_programs  # noqa: E402
from sysadmin import MARK, UNIT_MARK  # noqa: E402

VERDICTS = {name for name, _ in inspect.getmembers(netprog.Report, inspect.isfunction) if not name.startswith('_')}
ON_PROD = {name for name in VERDICTS if re.match(r'service_(active|account|journal|crash)|activation', name)}
DECIDED = {name: set(elements) for name, elements in socket_programs.ELEMENTS.items()}
DECIDED.update({name: {name} for name in socket_programs.REPAIRS})
MEASURED = VERDICTS - ON_PROD - socket_programs.NOT_ON_MACOS
needs_gnu = pytest.mark.skipif(sys.platform == 'darwin', reason="GNU tar and base64 are needed")


@pytest.fixture(scope='module')
def lab():
    path = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'sockets.py'
    spec = importlib.util.spec_from_file_location('sockets_lab_for_netprog', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def plan():
    """A project whose *judge* has a second address of this machine, where there is one."""
    made = netprog.make_plan(address='' if sys.platform == 'darwin' else '127.0.0.2')
    made['tls'].update(netprog.make_tls())
    return made


def _judged(lab, plan, directory, changed=None, only=None):
    """The verdicts that hold for these programs."""
    socket_programs.write_programs(lab, plan, directory, changed)
    facts = json.loads(json.dumps(netprog_probe.Judge(plan, directory).run(only)))
    report = netprog.Report(facts, plan)
    return {name for name in MEASURED if getattr(report, name)()}, facts


def _unexpected(programs, got):
    """``{(program, case): (lost, expected)}``: the programs of a round that do not lose what their case says, *got*
    being the verdicts that hold.  An element that this system leaves to the moment the program reads
    (``socket_programs.EITHER_WAY_ON_MACOS``) may be lost or kept."""
    wrong = {}
    for name, (label, _, lost) in programs.items():
        either = socket_programs.EITHER_WAY_ON_MACOS.get((name, label), set())
        lost_now, expected = DECIDED[name] & MEASURED - got, lost & MEASURED
        if lost_now - either != expected - either:
            wrong[name, label] = sorted(lost_now), sorted(expected)
    return wrong


# ---------------------------------------------------------------------------
# the plan
# ---------------------------------------------------------------------------


class TestPlan:
    def test_plain_data(self, plan):
        assert json.loads(netprog.plan_text(plan)) == json.loads(json.dumps(plan))

    def test_draws(self):
        faults = set()
        for _ in range(400):
            p = netprog.make_plan('10.0.0.4', '10.0.0.3')
            kinds = [p['digest'][key] for key in ('ask', 'answer', 'error')]
            assert len(set(kinds)) == 3 and all(16 <= kind < 256 for kind in kinds)     # one byte, for every layout
            assert len(p['calc']['words']) == 3 == len(set(p['calc']['words'].values()))
            fetch = p['fetch']
            assert len({fetch[key] for key in ('get', 'list', 'ok', 'no')}) == 4
            # longer than the largest message the partner sends, so that the limit is only met on purpose
            largest = max(len(some) for payloads in netprog_probe.digest_payloads(p).values() for some in payloads)
            assert largest <= p['digest']['limit']
            ports = [*p['hub'].values(), p['service']['port'], p['activation']['port']]
            assert len(set(ports)) == len(netprog.HUB_SERVERS) + 2
            assert all(5006 <= port < 9000 for port in ports)       # neither the examples of the course nor 9000
            assert p['service']['name'] != p['activation']['name']
            assert len(p['service']['account']) <= 32 and p['service']['account'] != p['service']['name']
            assert p['udp']['delay'] * p['udp']['tries'] < 5
            assert len(p['udp']['stock']) == 4 and min(p['udp']['stock'].values()) > 10
            faults |= set(p['repair'].items())
        assert faults == {(name, kind) for name, kinds in netprog.FAULTS.items() for kind in kinds}

    def test_chosen_faults(self):
        chosen = {'upload': 'end', 'status': 'wait', 'sensors': 'port'}
        assert netprog.make_plan(faults=chosen)['repair'] == chosen

    def test_two_plans_differ(self):
        assert netprog.make_plan() != netprog.make_plan()

    def test_certificates(self, plan):
        certificates = plan['tls']['certificates']
        assert set(certificates) == {f'{name}{key}' for name in ('dev', 'hub', 'localhost') for key in ('', '_key')}
        assert all('PRIVATE KEY' in certificates[f'{name}_key'] for name in ('dev', 'hub', 'localhost'))
        assert plan['tls']['authorities']['lab'] != plan['tls']['authorities']['judge']


# ---------------------------------------------------------------------------
# the commands
# ---------------------------------------------------------------------------


class TestCommands:
    def _archive(self, *names):
        made = io.BytesIO()
        with tarfile.open(fileobj=made, mode='w:gz') as archive:
            for name in names:
                archive.addfile(tarfile.TarInfo(name))
        return base64.b64encode(made.getvalue()).decode()

    @needs_gnu
    def test_the_programs_are_read(self, tmp_path):
        for name in ('fetch.py', 'repair/upload.py', 'given/fetch.py', 'tls/dev.key', 'a/b/deep.py', "it's odd.py"):
            (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / name).write_text(name)
        (tmp_path / 'large.py').write_text('x' * 70000)
        out = subprocess.run(['sh', '-c', netprog.programs_cmd(str(tmp_path))], capture_output=True, text=True)
        with tarfile.open(fileobj=io.BytesIO(base64.b64decode(netprog.programs_archive(out.stdout)))) as archive:
            assert sorted(archive.getnames()) == ['./fetch.py', "./it's odd.py", './repair/upload.py']

    @needs_gnu
    def test_a_directory_that_is_gone_is_an_empty_archive(self, tmp_path):
        out = subprocess.run(['sh', '-c', netprog.programs_cmd(str(tmp_path / 'gone'))], capture_output=True, text=True)
        with tarfile.open(fileobj=io.BytesIO(base64.b64decode(netprog.programs_archive(out.stdout)))) as archive:
            assert archive.getnames() == []

    def test_an_archive_that_cannot_be_given_to_a_command(self):
        assert netprog.programs_archive(self._archive('a.py') + '\n') == self._archive('a.py')
        for out in (None, '', 'sh: 1: tar: not found', 'QUJD; rm -rf /', 'A' * (netprog.MAX_PROGRAMS + 1)):
            assert netprog.programs_archive(out) == ''
            with pytest.raises(ValueError):
                netprog.install_programs_cmd(out)

    def test_the_programs_replace_those_of_the_last_evaluation(self, tmp_path, monkeypatch):
        monkeypatch.setattr(netprog, 'STUDENT', str(tmp_path / 'student'))
        for names, sub in ((['old.py'], ''), (['new.py'], ''), (['tides.py'], 'service')):
            subprocess.run(['sh', '-c', netprog.install_programs_cmd(self._archive(*names), sub)], check=True)
        found = {str(p.relative_to(tmp_path / 'student')) for p in (tmp_path / 'student').rglob('*.py')}
        assert found == {'new.py', 'service/tides.py'}

    def test_try_server_holds_nothing_of_the_partner(self, plan, tmp_path):
        script = netprog.try_server_script(plan)
        assert len(script.splitlines()) < 15 and str(plan['hub']['control']) in script
        (tmp_path / 'try-server').write_text(script)
        for arguments in ([], ['calc'], ['nothing', '9000'], ['calc', '9000', 'more']):
            run = subprocess.run(['sh', str(tmp_path / 'try-server'), *arguments], capture_output=True, text=True)
            assert run.returncode == 2 and 'usage: try-server KIND PORT' in run.stderr, arguments

    def test_the_document_of_the_tool(self):
        assert netprog.parse_judge('a warning {\n{"a": {"b": 1}}\n') == {'a': {'b': 1}}
        for out in (None, '', 'Killed', '{"a": ', '[1]'):
            assert netprog.parse_judge(out) == {}

    def test_at(self):
        assert netprog.at({'a': {'b': 0}}, 'a', 'b') == 0
        assert netprog.at({'a': [1]}, 'a', 'b', default='no') == 'no' == netprog.at(None, 'a', default='no')


# ---------------------------------------------------------------------------
# the verdicts on the machine of the services
# ---------------------------------------------------------------------------


def _units(plan, account=None, **changes):
    """What ``units_cmd()`` prints for services as they must be; *changes*: ``{unit kind: {property: value}}``."""
    service, activated = plan['service']['name'], plan['activation']['name']
    units = {'service': (f'{service}.service', {'ActiveState': 'active', 'SubState': 'running', 'Restart': 'always',
                                                'UnitFileState': 'enabled'}),
             'socket': (f'{activated}.socket', {'ActiveState': 'active', 'UnitFileState': 'enabled',
                                                'Listen': f"[::]:{plan['activation']['port']} (Stream)",
                                                'Triggers': f'{activated}.service'}),
             'activated': (f'{activated}.service', {'ActiveState': 'inactive', 'UnitFileState': 'static'})}
    text = ''.join(f'{UNIT_MARK} {name}\n' + ''.join(f'{k}={v}\n' for k, v in (found | changes.get(kind, {})).items())
                   for kind, (name, found) in units.items())
    return (f"{MARK} units\n{text}{MARK}-RC units 0\n{MARK} account\n{account or plan['service']['account']}\n"
            f"{MARK}-RC account 0\n")


class TestServices:
    def _lost(self, plan, journal=None, document=None, **changes):
        facts = {'service': {'closed': True, 'text': netprog_probe.report_text(plan), 'address': '10.0.0.4',
                             'port': 4242},
                 'activation': {'got': netprog.activation_text(plan)}, **(document or {})}
        journal = 'report sent to 10.0.0.4 4242\n' if journal is None else journal
        report = netprog.Report(facts, plan, _units(plan, **changes), journal)
        return {name for name in ON_PROD if not getattr(report, name)()}

    def test_right(self, plan):
        assert self._lost(plan) == set()
        assert self._lost(plan, service={'Restart': 'on-failure'}, activated={'UnitFileState': 'disabled'}) == set()

    @pytest.mark.parametrize('changes, lost', [
        ({'service': {'UnitFileState': 'disabled'}}, {'service_active'}),
        ({'service': {'ActiveState': 'activating', 'SubState': 'auto-restart'}}, {'service_active', 'service_account'}),
        ({'service': {'Restart': 'no'}}, {'service_crash'}),
        ({'account': 'root'}, {'service_account'}),
        ({'account': 'www-data'}, {'service_account'}),
        ({'journal': ''}, {'service_journal'}),
        ({'journal': 'report sent to 10.0.0.4 4243\n'}, {'service_journal'}),
        ({'journal': 'report sent to 10.0.0.4 14242\n'}, {'service_journal'}),
        ({'document': {'service': {}}}, {'service_active', 'service_journal'}),
        ({'document': {'activation': {}}}, {'activation_reply'}),
        ({'socket': {'ActiveState': 'inactive'}}, {'activation_socket', 'activation_reply'}),
        ({'socket': {'UnitFileState': 'disabled'}}, {'activation_socket'}),
        ({'socket': {'Listen': '[::]:7 (Stream)'}}, {'activation_socket'}),
        ({'socket': {'Triggers': ''}}, {'activation_socket'}),
        ({'activated': {'UnitFileState': 'enabled'}}, {'activation_socket'}),
    ])
    def test_wrong(self, plan, changes, lost):
        assert self._lost(plan, **changes) == lost

    def test_the_commands_name_the_units_of_the_project(self, plan):
        command = netprog.units_cmd(plan)
        for unit in (f"{plan['service']['name']}.service", f"{plan['activation']['name']}.socket"):
            assert unit in command
        assert netprog.journal_cmd(plan).startswith(f"journalctl -u {plan['service']['name']}.service ")

    def test_the_report_and_its_client(self, lab, plan, tmp_path):
        """The tool as a client of a service that runs: its text, its end, the address the journal must show."""
        port = netprog_probe.free_port()
        here = json.loads(json.dumps(plan)) | {'prod': '127.0.0.1'}
        here['service']['port'] = port
        socket_programs.write_programs(lab, here, tmp_path)
        judge = netprog_probe.Judge(here, tmp_path)
        with judge.server(here['service']['file'], port=port) as (program, _):
            facts = judge.run(only={'service'})
            printed = program.printed()['out']
        report = netprog.Report(facts, here, _units(here), printed)
        assert report.service_active() and report.service_journal(), (facts, printed)


# ---------------------------------------------------------------------------
# who listens: the tool asks the system, it does not take the port
# ---------------------------------------------------------------------------

LISTED = """\
p702
f11
PTCP
n*:49152
TST=LISTEN
TQR=0
TQS=0
f12
PTCP
n[::1]:2631
TST=LISTEN
f13
PTCP
n127.0.0.1:26310
TST=LISTEN
f14
PTCP
n127.0.0.1:26311->127.0.0.1:50012
TST=ESTABLISHED
p900
f3
PTCP
n*:26312
TST=CLOSED
f4
PUDP
n*:26313
f5
PUDP
n192.0.2.7:50013->192.0.2.9:26314
f6
PUDP
n*:*
p901
f7
PTCP
n*:263
TST=LISTEN
"""


def _asks():
    """Whether the tool can ask this system who listens: where it cannot, it tries the port."""
    return os.path.isdir('/proc/net') or netprog_probe._lookup.read() is not None


class TestListening:
    def test_what_the_system_lists(self):
        """Kept: what listens.  Not kept: a connection, a TCP socket that is bound and does not listen yet, a UDP
        socket with a peer, one without a port.  ``263`` is not ``2631`` nor ``26310``."""
        assert netprog_probe.listed(LISTED) == {('tcp', 49152), ('tcp', 2631), ('tcp', 26310), ('udp', 26313),
                                                ('tcp', 263)}
        assert netprog_probe.listed('') == set()
        assert netprog_probe.listed('p1\nf3\nn*:80\n') == set()           # neither a protocol nor a state

    def test_a_reading_begun_after_the_question(self):
        """A scene that asks while a reading is under way waits for the next one: what was read before its question
        may be the server that was just stopped."""
        under_way, go = threading.Event(), threading.Event()

        class Slow(netprog_probe.Lookup):
            def __init__(self):
                super().__init__()
                self.works, self.readings = True, 0         # the command was tried already

            def ask(self):
                self.readings += 1
                if self.readings == 1:
                    under_way.set()
                    go.wait(30)
                return {('tcp', self.readings)}

        lookup = Slow()
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            first = pool.submit(lookup.read)
            assert under_way.wait(30)
            second = pool.submit(lookup.read)
            go.set()
            assert first.result() == {('tcp', 1)} and second.result() == {('tcp', 2)}
        lookup.begun = time.monotonic() + 3600  # a reading begun after the question serves it: no other one
        assert lookup.read() == {('tcp', 2)} and lookup.readings == 2

    def test_a_command_that_does_not_see_the_tool(self):
        """Where the command tells nothing of a socket of the tool itself, or is not there, it is not believed."""
        class Blind(netprog_probe.Lookup):
            asked = 0

            def ask(self):
                self.asked += 1
                return set()

        class Absent(Blind):
            def ask(self):
                self.asked += 1
                raise FileNotFoundError('lsof')

        for lookup in (Blind(), Absent()):
            assert lookup.read() is None and lookup.read() is None and lookup.asked == 1

    def test_the_sockets_of_this_machine(self):
        with socket.socket() as bound, socket.socket() as server, socket.socket(type=socket.SOCK_DGRAM) as udp:
            for one in (bound, server, udp):
                one.bind(('', netprog_probe.free_port()))
            server.listen()
            bound_port, port, udp_port = (one.getsockname()[1] for one in (bound, server, udp))
            assert netprog_probe.listening(port) and not netprog_probe.listening(port, udp=True)
            assert netprog_probe.listening(udp_port, udp=True) and not netprog_probe.listening(udp_port)
            assert not netprog_probe.listening(netprog_probe.free_port())
            if _asks():                         # a trial cannot tell a port that is bound from one that listens
                assert not netprog_probe.listening(bound_port)

    def test_a_port_that_is_waited_for_is_never_taken(self):
        """A program binds its port again and again while eight scenes wait for it: it is never refused."""
        if not _asks():
            pytest.skip("nothing tells who listens on this system: the tool tries the port")
        port, over, refused = netprog_probe.free_port(), threading.Event(), []

        def wait():
            while not over.is_set():
                netprog_probe.listening(port)

        scenes = [threading.Thread(target=wait) for _ in range(8)]
        for scene in scenes:
            scene.start()
        try:
            for _ in range(200):
                with socket.socket() as program:            # as a program that does not set SO_REUSEADDR
                    try:
                        program.bind(('', port))
                    except OSError as error:
                        refused.append(error.errno)
                time.sleep(0.001)
        finally:
            over.set()
            for scene in scenes:
                scene.join()
        assert not refused


# ---------------------------------------------------------------------------
# the programs against the partner
# ---------------------------------------------------------------------------


class TestPrograms:
    def test_nothing_is_given_without_facts(self, plan):
        for document in ({}, None, [], {name: None for name in netprog_probe.Judge(plan, '/').checks()},
                         {name: {'error': 'no file'} for name in netprog_probe.Judge(plan, '/').checks()}):
            report = netprog.Report(document, plan)
            assert not [name for name in VERDICTS if getattr(report, name)()]

    def test_every_verdict_has_its_program(self):
        assert set().union(*DECIDED.values()) == VERDICTS - ON_PROD

    def test_the_solutions(self, lab, plan, tmp_path):
        got, facts = _judged(lab, plan, tmp_path)
        if got != MEASURED:                         # a loaded machine: a second and last try
            got, facts = _judged(lab, plan, tmp_path)
        assert got == MEASURED, {k: v for k, v in facts.items() if v.get('error') or v.get('died')}
        assert len(json.dumps(facts)) < 60000

    def test_the_skeletons(self, lab, plan, tmp_path):
        faults = {name: lab.broken(name, plan['repair'][name]) for name in socket_programs.REPAIRS
                  if plan['repair'][name] not in socket_programs.NOT_ON_MACOS_LABELS}
        got, _ = _judged(lab, plan, tmp_path, {**lab.SKELETONS, **faults, 'service': lab.SERVICE})
        assert got <= set(socket_programs.REPAIRS) - set(faults)

    def test_no_program_at_all(self, plan, tmp_path):
        facts = netprog_probe.Judge(plan, tmp_path).run()
        assert not [name for name in VERDICTS if getattr(netprog.Report(facts, plan), name)()]

    def test_mistakes_and_other_ways(self, lab, plan, tmp_path):
        """Each mistake loses its own elements, a right program written in another way loses nothing."""
        def judged(numbered):
            number, programs = numbered
            wrong, only = {}, socket_programs.checks_of(programs, netprog_probe.Judge(plan, '').checks())
            for again in ('', '-again'):            # a loaded machine: a second and last try
                got, facts = _judged(lab, plan, tmp_path / f'{number}{again}',
                                     {name: text for name, (_, text, _) in programs.items()}, only)
                wrong = _unexpected(programs, got)
                if not wrong:
                    break
            return wrong

        rounds = socket_programs.rounds(lab)
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            wrong = {key: value for some in pool.map(judged, enumerate(rounds)) for key, value in some.items()}
        assert not wrong, "(program, case): (lost, expected)"

    def test_every_element_is_lost_by_a_mistake(self, lab):
        """Nothing in the grading that no mistake shows, whatever the moment its program reads."""
        lost = set().union(*(case[3] - socket_programs.EITHER_WAY_ON_MACOS.get((case[0], case[1]), set())
                             for case in socket_programs.cases(lab)))
        assert lost >= MEASURED - {'calc_next', 'digest_one', 'stock_answers', 'ask_answer', 'tls_server'}

    ONE_RECV = {'digest.py': ('one recv', '', {'digest_cut', 'digest_left', 'digest_sizes'})}
    SIZES_BY_THE_MOMENT = {('digest.py', 'one recv'): {'digest_sizes'}}

    @pytest.mark.parametrize('either, kept, also_lost, wrong', [
        (SIZES_BY_THE_MOMENT, set(), set(), False),
        (SIZES_BY_THE_MOMENT, {'digest_sizes'}, set(), False),              # the large message came whole
        (SIZES_BY_THE_MOMENT, {'digest_left'}, set(), True),                # the other elements of the case are lost...
        (SIZES_BY_THE_MOMENT, {'digest_cut', 'digest_sizes'}, set(), True),
        (SIZES_BY_THE_MOMENT, set(), {'digest_one'}, True),                 # ... and no other one of the program
        (SIZES_BY_THE_MOMENT, {'digest_sizes'}, {'digest_limit'}, True),
        ({}, set(), set(), False),
        ({}, {'digest_sizes'}, set(), True),                                # where the moment decides nothing
        ({('digest.py', 'no limit'): {'digest_sizes'}}, {'digest_sizes'}, set(), True),     # another case
        ({('calc.py', 'one recv'): {'digest_sizes'}}, {'digest_sizes'}, set(), True),       # another program
    ])
    def test_an_element_left_to_the_moment(self, monkeypatch, either, kept, also_lost, wrong):
        """Such an element may be lost or kept, for its case alone; whatever else the case says is still required."""
        monkeypatch.setattr(socket_programs, 'EITHER_WAY_ON_MACOS', either)
        lost = self.ONE_RECV['digest.py'][2] - kept | also_lost
        expected = {('digest.py', 'one recv'): (sorted(lost), ['digest_cut', 'digest_left', 'digest_sizes'])}
        assert _unexpected(self.ONE_RECV, MEASURED - lost) == (expected if wrong else {})

    def test_what_is_left_to_the_moment_on_this_system(self, lab):
        """On macOS alone, for cases that exist, and each of them still loses an element whatever the moment."""
        either = socket_programs.EITHER_WAY_ON_MACOS
        assert set(either) == ({('digest.py', 'one recv')} if sys.platform == 'darwin' else set())
        lost = {(name, label): lost for name, label, _, lost in socket_programs.cases(lab)}
        assert all(either[case] and either[case] < lost[case] for case in either)


# ---------------------------------------------------------------------------
# the partner on hub
# ---------------------------------------------------------------------------


class TestHub:
    def test_standard_library_only(self):
        """The tool is copied alone on machines that have nothing else."""
        tree = ast.parse(Path(netprog_probe.__file__).read_text())
        names = {alias.name.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                 for alias in node.names}
        names |= {node.module.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        assert names <= set(sys.stdlib_module_names)

    @pytest.mark.skipif(shutil.which('curl') is None, reason="curl is needed")
    def test_the_servers_and_the_scenes(self, lab, plan, tmp_path):
        """``hub`` as it runs in the lab: the clients of the students are served, and ``try-server`` tells a scene."""
        base = netprog_probe.free_port()
        ports = [netprog_probe.free_port() for _ in netprog.HUB_SERVERS]
        here = json.loads(json.dumps(plan)) | {'hub': dict(zip(netprog.HUB_SERVERS, ports))}
        (tmp_path / 'plan.json').write_text(netprog.plan_text(here))
        socket_programs.write_programs(lab, here, tmp_path)
        judge = netprog_probe.Judge(here, tmp_path)
        hub = subprocess.Popen([sys.executable, netprog_probe.__file__, 'hub', str(tmp_path / 'plan.json')],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if judge.client('fetch.py', '127.0.0.1', here['hub']['documents'])['status'] == 0:
                    break
            text = judge.client('fetch.py', '127.0.0.1', here['hub']['documents'], 'tides.txt')
            assert text['status'] == 0 and len(text['out']) > 1000
            asked = judge.client('ask.py', '127.0.0.1', here['hub']['stock'], next(iter(here['udp']['stock'])))
            assert asked['status'] == 0 and asked['out'].strip().isdigit()
            with judge.server('calc.py', port=base):
                script = netprog.try_server_script(here).replace('//hub:', '//127.0.0.1:')
                run = subprocess.run(['sh', '-c', script, 'try-server', 'calc', str(base)], capture_output=True,
                                     text=True, timeout=60)
            assert run.returncode == 0
            assert re.search(r"client: sent '.*\n   client: received '", run.stdout), run.stdout
        finally:
            hub.kill()
            hub.wait()
