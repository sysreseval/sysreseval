"""The state of the links: what is read in a machine (`SRE/link_states.py`), who is told what, and
the command `sre links` both front-ends follow.  The readers of the engines are in their own files;
the Qt column in `test_gui_link_states.py`, the web one in `test_agent_links.py` and
`test_web_links_browser.py`."""
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from SRE import link_states as L, params
from SRE.command import links
from SRE.common import InfoLab
from SRE.params import SRE
from SRE.utils import link_states_shown

RLN = '20260101000000@@@sre@dhcp.py@@@alice'

# `ip -o link show` in a machine of a hub (veth), of a cable whose other end is down, with an
# interface that is down and one given another name; a VLAN interface and a bonding one
PRINTED = (
    "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\\    "
    "link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
    "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default qlen 1000\\    "
    "link/ether aa:33:33:33:33:33 brd ff:ff:ff:ff:ff:ff\n"
    "3: eth1: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc fq_codel state DOWN mode DEFAULT group default qlen 1000\\    "
    "link/ether aa:33:33:33:33:34 brd ff:ff:ff:ff:ff:ff\n"
    "7: eth2@if12: <BROADCAST,MULTICAST> mtu 1500 qdisc noqueue state DOWN mode DEFAULT group default qlen 1000\\    "
    "link/ether aa:33:33:33:33:35 brd ff:ff:ff:ff:ff:ff link-netnsid 0\n"
    "8: eth0.10@eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default\n"
    "9: wan: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default\n")


def machine(name, *interfaces, **over):
    return {'name': name, 'allow_connection': True, 'hidden': False,
            'interfaces': [{'network': network, 'interface_name': interface} for network, interface in interfaces], **over}


PC1 = machine('pc1', ('lan', 'eth0'), ('wire', 'eth1'))
CLOSED = machine('srv', ('lan', 'eth0'), allow_connection=False)
PROBE = machine('probe', ('lan', 'eth0'), hidden=True)


class TestWhatAMachineSays:
    def test_the_states(self):
        assert L.parse_ip_link(PRINTED) == {'lo': 'up', 'eth0': 'up', 'eth1': 'no-carrier', 'eth2': 'down',
                                            'eth0.10': 'up', 'wan': 'up'}

    @pytest.mark.parametrize('text', ['', None, 'ip: command not found', '2: eth0'])
    def test_nothing_to_read(self, text):
        assert L.parse_ip_link(text) == {}

    def test_the_interfaces_of_the_lab_and_no_other(self):
        pc = machine('pc1', ('lan', 'eth0'), ('wire', 'eth1'), ('dmz', 'eth2'), ('out', 'eth3'))
        assert L.states_of([pc], {'pc1': PRINTED}) == {
            'pc1': {'eth0': 'up', 'eth1': 'no-carrier', 'eth2': 'down', 'eth3': 'missing'}}

    def test_a_machine_that_does_not_run(self):
        assert L.states_of([PC1, CLOSED], {'pc1': None}) == {'pc1': None, 'srv': None}
        assert L.states_of([machine('alone')], {}) == {'alone': None}

    def test_the_words_are_those_of_the_parameters(self):
        assert set(params.link_states) == {'up', 'no-carrier', 'down', 'missing'}


class TestTheLinesOfACell:
    def test_the_machines_of_the_network_in_their_order(self):
        states = {'pc1': {'eth0': 'up', 'eth1': 'down'}, 'srv': None}
        assert L.link_rows([PC1, CLOSED], 'lan', states) == [('pc1', 'eth0', 'up'), ('srv', 'eth0', '')]
        assert L.link_rows([PC1, CLOSED], 'wire', states) == [('pc1', 'eth1', 'down')]
        assert L.link_rows([PC1, CLOSED], 'lan', None) == [('pc1', 'eth0', ''), ('srv', 'eth0', '')]
        assert L.link_rows([PC1], 'nowhere', states) == []

    def test_a_machine_twice_on_a_network(self):
        twice = machine('r', ('lan', 'eth0'), ('lan', 'eth1'))
        assert L.link_rows([twice], 'lan', {'r': {'eth0': 'up', 'eth1': 'down'}}) == [('r', 'eth0', 'up'), ('r', 'eth1', 'down')]


class TestWhoIsTold:
    MACHINES = [PC1, CLOSED, PROBE]

    def told(self, student, **info):
        return [m['name'] for m in L.machines_told({'machines': self.MACHINES, **info}, student=student)]

    def test_a_student(self):
        assert self.told(True) == ['pc1'], "neither the closed machine nor the hidden one"

    def test_an_instructor(self):
        assert self.told(False) == ['pc1', 'srv', 'probe']

    def test_a_lab_that_does_not_show_them(self):
        assert self.told(True, show_link_states=False) == []
        assert self.told(False, show_link_states=False) == ['pc1', 'srv', 'probe']

    def test_a_debug_project(self):
        assert self.told(True, show_link_states=False, debug_project=True) == ['pc1', 'srv', 'probe']

    def test_the_attribute_of_the_lab(self):
        assert link_states_shown(SimpleNamespace()) is True
        assert link_states_shown(SimpleNamespace(show_link_states=False)) is False

    def test_an_info_file_written_before(self):
        """No key: a project started by an older version shows them."""
        assert L.told_to_students({}) and InfoLab.__dataclass_fields__['show_link_states'].default is True


# ---------------------------------------------------------------------------
# sre links
# ---------------------------------------------------------------------------

class FakeReader:
    """*texts*: what each machine prints; the names asked, reading by reading."""

    def __init__(self):
        self.texts = {'pc1': PRINTED, 'srv': PRINTED.replace(',UP,LOWER_UP', ''), 'probe': PRINTED}
        self.asked = []
        self.seconds_per_machine = 0.0

    def read(self, names):
        self.asked.append(list(names))
        return {name: self.texts.get(name) for name in names}


@pytest.fixture
def project(monkeypatch, tmp_pub_dir):
    """A running project, its engine's reader a stand-in; `run(user=…, **args)` the command."""
    reader = FakeReader()
    engine = SimpleNamespace(needs_root=False, link_reader=lambda lab_hash: reader, lab_hash=lambda rln: 'h')
    monkeypatch.setattr(links, 'engine_of_project', lambda rln: engine)
    for name in ('drop_privileges_permanently', 'drop_privileges_temporarily', 'gain_privileges'):
        monkeypatch.setattr(links, name, lambda: None)
    monkeypatch.setattr(params, 'link_states_interval', 0.02)
    directory = Path(params.public_lab_dir(RLN))
    (directory / '.private').mkdir(parents=True)

    def info(**over):
        (directory / 'info.json').write_text(json.dumps({'machines': [PC1, CLOSED, PROBE], **over}))

    def run(user=False, follow=False, as_json=True, username='alice', name=RLN):
        monkeypatch.setattr(SRE, 'args', SimpleNamespace(user=user, running_lab=name, follow=follow, json=as_json))
        monkeypatch.setattr(SRE, 'username', username)
        links.action_links()
    info()
    return SimpleNamespace(run=run, info=info, reader=reader, engine=engine, directory=directory)


@pytest.fixture
def stdin(monkeypatch):
    """The standard input of the command, a pipe; its other end closed ends the command."""
    read, write = os.pipe()
    stream = os.fdopen(read)
    monkeypatch.setattr(sys, 'stdin', stream)
    closed = []

    def close():
        if not closed:
            closed.append(True)
            os.close(write)
    yield SimpleNamespace(close=close, write=lambda data: os.write(write, data))
    close()
    stream.close()


def states_printed(capsys) -> list:
    return [json.loads(line)['states'] for line in capsys.readouterr().out.splitlines()]


def refused(capsys, action) -> str:
    with pytest.raises(SystemExit) as error:
        action()
    assert error.value.code != 0
    captured = capsys.readouterr()
    assert captured.out == ''
    return captured.err


class TestTheCommand:
    def test_a_student(self, project, capsys):
        project.run(user=True)
        assert states_printed(capsys) == [{'pc1': {'eth0': 'up', 'eth1': 'no-carrier'}}]
        assert project.reader.asked == [['pc1']], "the other machines are not even read"

    def test_root(self, project, capsys):
        project.run()
        (states,) = states_printed(capsys)
        assert set(states) == {'pc1', 'srv', 'probe'} and states['srv'] == {'eth0': 'down'}

    def test_a_debug_project_by_its_mark(self, project, capsys):
        """Told by the mark root put in the project, not by the file the pages read."""
        project.info(debug_project=True)
        project.run(user=True)
        assert set(states_printed(capsys)[0]) == {'pc1'}
        Path(params.debug_project_marker_filename(RLN)).touch()
        project.info()
        project.run(user=True)
        assert set(states_printed(capsys)[0]) == {'pc1', 'srv', 'probe'}

    def test_a_lab_that_does_not_show_them(self, project, capsys):
        project.info(show_link_states=False)
        assert "does not show the state of the links" in refused(capsys, lambda: project.run(user=True))
        assert "does not show the state of the links" in refused(capsys, lambda: project.run(user=True, follow=True))
        assert project.reader.asked == []
        project.run()
        assert set(states_printed(capsys)[0]) == {'pc1', 'srv', 'probe'}

    def test_the_project_of_somebody_else(self, project, capsys):
        assert "not allowed" in refused(capsys, lambda: project.run(user=True, username='bob'))
        assert project.reader.asked == []

    def test_a_host_that_turned_them_off(self, project, capsys, monkeypatch):
        monkeypatch.setattr(params, 'link_states_interval', 0)
        assert "link_states_interval" in refused(capsys, lambda: project.run(user=True))
        assert "link_states_interval" in refused(capsys, lambda: project.run(follow=True))
        project.run()       # an administrator may still look
        assert len(states_printed(capsys)) == 1

    def test_the_table(self, project, capsys):
        project.reader.texts['srv'] = None
        project.run(as_json=False)
        assert capsys.readouterr().out.splitlines() == [
            'pc1    eth0  lan   up', 'pc1    eth1  wire  no-carrier', 'srv    eth0  lan   -', 'probe  eth0  lan   up']

    def test_no_code_of_the_lab_is_run(self, project, capsys):
        """The command keeps root with the Kathara engine: the lab file is not even looked for
        (this project has none)."""
        assert not (project.directory / '.private' / 'srelab').exists()
        project.run(user=True)
        assert len(states_printed(capsys)) == 1

    @pytest.mark.parametrize('content', [None, '', '[]'])
    def test_a_project_without_description(self, project, capsys, content):
        path = project.directory / 'info.json'
        path.unlink()
        if content is not None:
            path.write_text(content)
        assert "cannot read the description of the project" in refused(capsys, project.run)

    @pytest.mark.parametrize('needs_root, calls', [(True, ['gain', 'reader', 'lower', 'gain', 'read', 'lower']),
                                                   (False, ['drop', 'reader', 'read'])])
    def test_the_privileges(self, project, capsys, monkeypatch, needs_root, calls):
        done = []
        project.engine.needs_root = needs_root
        monkeypatch.setattr(links, 'gain_privileges', lambda: done.append('gain'))
        monkeypatch.setattr(links, 'drop_privileges_temporarily', lambda: done.append('lower'))
        monkeypatch.setattr(links, 'drop_privileges_permanently', lambda: done.append('drop'))
        project.engine.link_reader = lambda lab_hash: done.append('reader') or project.reader
        read = project.reader.read
        project.reader.read = lambda names: done.append('read') or read(names)
        project.run(user=True)
        assert done == calls


class TestFollowing:
    def after(self, project, readings, action):
        """*action* once the command has read so many times."""
        def wait():
            end = time.monotonic() + 10
            while len(project.reader.asked) < readings and time.monotonic() < end:
                time.sleep(0.005)
            action()
        thread = threading.Thread(target=wait)
        thread.start()
        return thread

    def test_a_line_at_each_change(self, project, stdin, capsys):
        def cut():
            project.reader.texts['pc1'] = PRINTED.replace('eth0: <BROADCAST,MULTICAST,UP,LOWER_UP>', 'eth0: <BROADCAST,MULTICAST>')
            self.after(project, len(project.reader.asked) + 3, stdin.close).join()
        thread = self.after(project, 3, cut)
        project.run(user=True, follow=True)
        thread.join()
        assert states_printed(capsys) == [{'pc1': {'eth0': 'up', 'eth1': 'no-carrier'}},
                                          {'pc1': {'eth0': 'down', 'eth1': 'no-carrier'}}]

    def test_the_input_closed_ends_it_at_once(self, project, stdin, capsys, monkeypatch):
        monkeypatch.setattr(params, 'link_states_interval', 60)
        thread = self.after(project, 1, stdin.close)
        start = time.monotonic()
        project.run(user=True, follow=True)
        thread.join()
        assert time.monotonic() - start < 5 and len(project.reader.asked) == 1

    def test_what_is_written_there_is_ignored(self, project, stdin, capsys):
        stdin.write(b'anything\n')
        thread = self.after(project, 4, stdin.close)
        project.run(user=True, follow=True)
        thread.join()
        assert len(project.reader.asked) >= 4

    def test_the_project_closed_ends_it(self, project, stdin, capsys):
        import shutil
        thread = self.after(project, 2, lambda: shutil.rmtree(project.directory))
        project.run(user=True, follow=True)
        thread.join()
        assert len(states_printed(capsys)) == 1

    def test_the_pace_of_an_engine_that_costs_more(self, project, stdin, monkeypatch):
        """kathara-kvm: the time between two readings grows with the machines read."""
        pauses = []
        monkeypatch.setattr(links, '_input_closed', lambda seconds: pauses.append(seconds) or len(pauses) % 2 == 0)
        project.reader.seconds_per_machine = 0.8
        project.run(follow=True)
        project.run(user=True, follow=True)
        assert pauses == [pytest.approx(2.4)] * 2 + [pytest.approx(0.8)] * 2
        pauses.clear()
        project.reader.seconds_per_machine = 0.0
        project.run(follow=True)
        assert pauses == [0.02] * 2

    def test_who_read_it_is_gone(self, tmp_path):
        """No trace of a broken pipe: the command ends, in silence."""
        script = tmp_path / 'follow.py'
        script.write_text(f"""import json, os, sys
sys.path.insert(0, {str(Path(params.__file__).resolve().parents[1])!r})
from types import SimpleNamespace
from SRE import params
from SRE.command import links
params.link_states_interval = 0.02
links.resolve_running_lab_name = lambda name: name
links.in_user_mode = lambda: False
links._read_info = lambda name: {{'machines': [{{'name': 'm', 'interfaces': [{{'network': 'n', 'interface_name': 'eth0'}}]}}]}}
links.drop_privileges_permanently = lambda: None
params.public_lab_dir = lambda name: '/'
count = iter(range(10 ** 9))
class Reader:
    seconds_per_machine = 0
    def read(self, names):
        return {{'m': '1: eth0: <UP,LOWER_UP>' if next(count) % 2 else '1: eth0: <X>'}}
links.engine_of_project = lambda name: SimpleNamespace(needs_root=False, lab_hash=str, link_reader=lambda h: Reader())
links.SRE.args = SimpleNamespace(running_lab='x', follow=True, json=True)
links.action_links()
""")
        process = subprocess.Popen([sys.executable, '-W', 'ignore', str(script)], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert json.loads(process.stdout.readline()) == {'states': {'m': {'eth0': 'down'}}}
        process.stdout.close()
        assert process.wait(timeout=20) == 0
        assert process.stderr.read() == b''
        process.stdin.close()
        process.stderr.close()
