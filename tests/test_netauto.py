"""The helpers of the network automation lab without a router: lib/netauto.py (inventories, configurations, the plan and
the verdicts), the module given to the students (lib/netauto_fleet.py) and the logic of the grader's tool
(lib/netauto_probe.py), with a stand-in for ssh and vtysh where one is needed.

The recorded documents of real runs are read by tests/lab/test_network_automation_lab.py."""
import importlib.util
import ipaddress
import json
import os
import random
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import netauto  # noqa: E402
from frr import parse_frr_config  # noqa: E402

BLOCK = ipaddress.IPv4Network('10.77.0.0/16')
NAMES = ('a1', 'a2', 'a3')
LINKS = (('a1', 'a2'), ('a1', 'a3'))

# (the container that builds the Debian packages has no git)
needs_git = pytest.mark.skipif(shutil.which('git') is None, reason="git is needed")


def _plan(**changes):
    values = dict(block=ipaddress.IPv4Network('10.9.0.0/16'), asn=64900, password='secret88',
                  names=netauto.CITIES[:26], secrets=('one', 'two'), limits=(30, 40))
    return netauto.make_plan(**{**values, **changes})


@pytest.fixture(scope='module')
def plan():
    return _plan()


@pytest.fixture()
def commands(tmp_path, monkeypatch):
    """``commands(name, script)``: a stand-in for a command, first in the PATH."""
    directory = tmp_path / 'bin'
    directory.mkdir()
    monkeypatch.setenv('PATH', f"{directory}{os.pathsep}{os.environ['PATH']}")

    def write(name, script):
        (directory / name).write_text('#!/bin/sh\n' + script)
        (directory / name).chmod(0o755)
    return write


def _load(name):
    spec = importlib.util.spec_from_file_location(f'{name}_under_test', _REPO / 'lib' / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------
# inventories and configurations
# ---------------------------------------------------------------------------


class TestInventory:
    def test_a_site(self):
        site = netauto.make_inventory(NAMES, LINKS, BLOCK, 65000, first=4, link=2)
        assert [r['name'] for r in site['routers']] == list(NAMES)
        one, two, three = site['routers']
        assert (one['address'], one['asn'], one['router_id']) == ('10.77.0.14', 65004, '10.77.1.4')
        assert one['networks'] == ['10.77.1.4/32', '10.77.20.0/24'] and three['networks'][1] == '10.77.22.0/24'
        assert one['interfaces'] == {'eth1': {'address': '10.77.2.4/31', 'description': 'to a2'},
                                     'eth2': {'address': '10.77.2.6/31', 'description': 'to a3'}}
        assert one['neighbors'] == [{'address': '10.77.2.5', 'asn': 65005, 'description': 'a2'},
                                    {'address': '10.77.2.7', 'asn': 65006, 'description': 'a3'}]
        assert two['neighbors'] == [{'address': '10.77.2.4', 'asn': 65004, 'description': 'a1'}]
        assert (site['keepalive'], site['hold'], site['connect'], site['settle']) == (3, 9, 2, 12)

    def test_two_sites_of_a_block_share_nothing(self):
        a = netauto.make_inventory(NAMES, LINKS, BLOCK, 65000)
        b = netauto.make_inventory(NAMES, LINKS, BLOCK, 65000, first=4, link=2)

        def values(site):
            return {v for r in site['routers'] for v in (r['address'], r['asn'], r['router_id'], *r['networks'],
                                                         *(i['address'] for i in r['interfaces'].values()))}
        assert not values(a) & values(b)

    def test_the_yaml_text_gives_the_same_dictionary(self):
        yaml = pytest.importorskip('yaml')
        site = netauto.make_inventory(NAMES, LINKS, BLOCK, 65000)
        site['monitor'] = {'user': 'monitor', 'password': '123456'}             # not a number once read
        site['routers'][0]['neighbors'][0].update(password='a: b#c', prefix_limit=25)
        site['routers'][1]['neighbors'][0]['password'] = 'yes!'
        site = {'confirm': 20, **site}
        text = netauto.to_yaml(site, "A site")
        assert yaml.safe_load(text) == site and text.startswith('# A site\n')
        assert text.count('BGP timers') == 1 and max(map(len, text.splitlines())) < 120


class TestConfiguration:
    @pytest.fixture()
    def site(self):
        site = netauto.make_inventory(NAMES, LINKS, BLOCK, 65000)
        netauto.neighbor_of(netauto.router_of(site, 'a1'), 'a2')['password'] = 'word'
        netauto.neighbor_of(netauto.router_of(site, 'a1'), 'a3')['prefix_limit'] = 25
        return site

    def test_the_meaning(self, site):
        router = site['routers'][0]
        config = parse_frr_config(netauto.render_router(router, site))
        bgp = config['router_bgp']
        assert config['hostname'] == 'a1' and bgp['as'] == 65001 and bgp['networks'] == router['networks']
        assert bgp['neighbors']['10.77.2.1']['password'] == 'word'
        assert bgp['neighbors']['10.77.2.3']['maximum_prefix']['limit'] == 25
        assert set(config['interfaces']) == {'eth0', 'lo', 'eth1', 'eth2'}

    @pytest.mark.parametrize('options', [{}, {'tidy': False}, {'given': False}, {'extra': ['ip route 192.0.2.0/24 blackhole']}])
    def test_every_form_is_right(self, site, options):
        for router in site['routers']:
            text = netauto.render_router(router, site, **options)
            assert netauto.check_configuration(text, router, site) == {'base': True, 'options': True}

    def test_a_router_whose_link_is_eth0(self, site):
        router = site['routers'][1]
        router['interfaces'] = {'eth0': router['interfaces']['eth1']}
        assert netauto.render_router(router, site).count('interface eth0') == 1

    @pytest.mark.parametrize('old, new, wrong', [
        ('hostname a1', 'hostname a2', 'base'), ('router bgp 65001', 'router bgp 65009', 'base'),
        (' bgp router-id 10.77.1.1', ' bgp router-id 10.77.1.9', 'base'),
        (' ip address 10.77.1.1/32', ' ip address 10.77.1.1/24', 'base'),
        (' ip address 10.77.2.2/31', ' ip address 10.77.2.3/31', 'base'),
        ('  network 10.77.17.0/24\n', '', 'base'), ('  network 10.77.17.0/24', '  network 10.77.18.0/24', 'base'),
        (' no bgp ebgp-requires-policy\n', '', 'base'),
        (' neighbor 10.77.2.1 remote-as 65002', ' neighbor 10.77.2.1 remote-as 65003', 'base'),
        (' neighbor 10.77.2.3 timers 3 9\n', '', 'base'),
        (' neighbor 10.77.2.1 password word\n', '', 'options'), ('password word', 'password words', 'options'),
        ('  neighbor 10.77.2.3 maximum-prefix 25\n', '', 'options'), ('maximum-prefix 25', 'maximum-prefix 26', 'options'),
        ('neighbor 10.77.2.3 description a3', 'neighbor 10.77.2.3 password None', 'options'),
    ])
    def test_one_wrong_line(self, site, old, new, wrong):
        router = site['routers'][0]
        text = netauto.render_router(router, site)
        assert text.count(old) == 1
        checks = netauto.check_configuration(text.replace(old, new), router, site)
        assert checks == {'base': wrong != 'base', 'options': wrong != 'options'}

    def test_a_neighbour_too_many_and_nothing_at_all(self, site):
        router = site['routers'][0]
        text = netauto.render_router(router, site).replace(
            ' !\n address-family', ' neighbor 10.77.2.99 remote-as 65002\n !\n address-family')
        assert netauto.check_configuration(text, router, site) == {'base': False, 'options': False}
        for nothing in ('', None, 'rubbish'):
            assert netauto.check_configuration(nothing, router, site) == {'base': False, 'options': False}


# ---------------------------------------------------------------------------
# the plan of the grader's tool
# ---------------------------------------------------------------------------


class TestPlan:
    def test_plain_json(self, plan):
        assert json.loads(netauto.plan_text(plan)) == plan and netauto.plan_text(plan).count('\n') == 1

    def test_the_names(self, plan):
        assert [r['name'] for group in ('readers', 'changed', 'rolled') for r in plan[group]] == list(netauto.CITIES[:9])
        with pytest.raises(ValueError):
            _plan(names=netauto.CITIES[:25])
        with pytest.raises(ValueError):
            _plan(names=[netauto.CITIES[0]] * 30)

    def test_the_silent_router_has_an_address_of_nobody(self, plan):
        real = {r['address'] for group in ('readers', 'changed', 'rolled') for r in plan[group]}
        for site in (plan['neighbors']['inventory'], plan['drift']['inventory'], plan['rollout']['silent'],
                     plan['survey']['inventory'], plan['backup']['silent']):
            assert len([r for r in site['routers'] if r['address'] not in real]) == 1

    def test_the_expected_faults(self, plan):
        """What the inventory of part 1 and the state of the routers give, computed again."""
        p, real = plan['neighbors'], {r['name']: r for r in plan['readers']}
        expected = []
        for router in p['inventory']['routers']:
            if router['name'] not in real:
                expected.append(f"{router['name']} unreachable")
                continue
            configured = {n['address']: n['description'] for n in real[router['name']]['neighbors']}
            for neighbor in router['neighbors']:
                if neighbor['address'] not in configured:
                    expected.append(f"{router['name']} {neighbor['address']} missing")
                elif {router['name'], configured[neighbor['address']]} == {p['shut']['router'], 'athens'}:
                    expected.append(f"{router['name']} {neighbor['address']} down")
        assert sorted(expected) == p['expected'] and [e.split()[-1] for e in expected].count('down') == 2
        # a missing neighbour on each side of the silent router: a program that stops there shows the first one
        order = [r['name'] for r in p['inventory']['routers']]
        silent = next(i for i, name in enumerate(order) if name not in real)
        places = [order.index(e.split()[0]) for e in expected if e.endswith('missing')]
        assert len(places) == 2 and min(places) < silent < max(places)
        # without the closed session and without them, nothing to say
        for router in p['clean']['routers']:
            for neighbor in router['neighbors']:
                assert neighbor in real[router['name']]['neighbors']
                assert {router['name'], neighbor['description']} != {p['shut']['router'], 'athens'}

    def test_the_files_of_part_4(self, plan):
        p = plan['change']
        target = next(r for r in plan['changed'] if r['name'] == p['router'])
        baseline = set(target['baseline'].splitlines())
        assert p['order'] == ['good', 'same', 'lost', 'late', 'refused'] and p['files']['good'] == p['files']['same']
        for name, text in p['files'].items():
            for mark in p['marks'][name]:
                assert mark in text and mark not in target['baseline']
            # the marks of a file that must be put back are in no other file
            others = [x for n, x in p['files'].items() if n not in (name, 'same', 'good')]
            if name in ('lost', 'late', 'refused'):
                assert all(p['marks'][name][-1] not in x for x in others)
            assert set(text.splitlines()) - baseline
        assert not [line for text in p['files'].values() for line in p['unsaved'] if line in text]
        # one of its neighbours is down before the program starts
        assert [r['sessions'] for r in plan['changed']] == [1, 1, 0]
        assert plan['changed'][2]['baseline'].count(' shutdown\n') == 1

    def test_the_files_of_part_6(self, plan):
        p, names = plan['rollout'], [r['name'] for r in plan['rolled']]
        assert {n for n in p['wrong'] if p['good'][n] != p['wrong'][n]} == {names[1]}
        for router in plan['rolled']:
            mark = p['marks'][router['name']]
            assert mark in p['good'][router['name']] and mark in p['wrong'][router['name']]
            assert mark not in router['baseline']
        assert [r['name'] for r in p['silent']['routers']][:3] == names and set(p['good']) - set(names)

    def test_the_configurations_of_part_5(self, plan):
        p, real = plan['drift'], {r['name']: r for r in plan['readers']}
        assert set(p['intended']) == {r['name'] for r in p['inventory']['routers']} == set(p['expected'])
        for name, router in real.items():
            assert netauto.check_configuration(p['intended'][name], router, plan['backup']['inventory'])['base']
            assert p['intended'][name] != router['baseline']                    # the same, but not the same text
        assert {name for name, word in p['expected'].items() if word == 'drift'} == set(p['by_hand'])
        # the silent router is neither the first nor the last
        order = [r['name'] for r in p['inventory']['routers']]
        assert 0 < order.index(next(n for n, w in p['expected'].items() if w == 'unreachable')) < len(order) - 1

    def test_part_2(self, plan):
        full, broken = plan['render']['full'], plan['render']['broken']
        assert (full['keepalive'], full['hold'], full['connect']) == (5, 17, 9)
        neighbors = [n for r in full['routers'] for n in r['neighbors']]
        assert {('password' in n, 'prefix_limit' in n) for n in neighbors} == {
            (True, False), (False, True), (True, True), (False, False)}
        missing = [r['name'] for r in broken['routers'] for n in r['neighbors'] if 'asn' not in n]
        assert missing == [full['routers'][3]['name']]                          # the last one: three files would be written

    def test_the_survey(self, plan):
        p = plan['survey']
        assert len(p['expected']) == len(p['inventory']['routers']) == 12
        assert [line.split()[0] for line in p['expected']] == [r['name'] for r in p['inventory']['routers']]
        # one after the other, the logins alone take longer than the limit
        assert 11 * p['pause'] > p['limit'] and p['expected'][5].endswith(' unreachable')


# ---------------------------------------------------------------------------
# the files and commands of the machines
# ---------------------------------------------------------------------------


class TestCommands:
    def test_the_accounts(self):
        command = netauto.accounts_cmd('pa$$ w', 'ssh-ed25519 AAAA deploy\n')
        assert '\n' not in command                              # a command of a state is cut at its newlines
        assert "echo 'monitor:pa$$ w' | chpasswd" in command
        for text, path in ((netauto.SUDOERS, '/etc/sudoers.d/deploy'), (netauto.SSHD_CONF, '/etc/ssh/sshd_config.d/lab.conf'),
                           ('ssh-ed25519 AAAA deploy\n', '/home/deploy/.ssh/authorized_keys')):
            [write] = re.findall(rf"(printf %b '[^']*') > {re.escape(path)};", command)
            assert subprocess.run(['sh', '-c', write], capture_output=True, text=True).stdout == text

    def test_the_archive_of_the_programs(self):
        assert netauto.programs_archive('H4sIAAAA+/==\n') == 'H4sIAAAA+/=='
        for bad in ('', None, 'tar: error', 'abc; rm', 'A' * (netauto.MAX_PROGRAMS + 1)):
            assert netauto.programs_archive(bad) == ''
            with pytest.raises(ValueError):
                netauto.install_programs_cmd(bad)

    @pytest.mark.skipif(sys.platform == 'darwin', reason="GNU find and tar")
    def test_the_programs_travel(self, tmp_path):
        source, target = tmp_path / 'automation', tmp_path / 'student'
        (source / 'templates').mkdir(parents=True)
        (source / 'configs').mkdir()
        for name in ('change.py', 'my module.py', 'templates/router.conf.j2', 'fabric.yml', 'configs/spine1.conf'):
            (source / name).write_text(name)

        def run(command):
            command = command.replace(netauto.DIRECTORY, str(source)).replace(netauto.STUDENT, str(target))
            return subprocess.run(['sh', '-c', command], capture_output=True, text=True, check=True, timeout=30).stdout
        archive = netauto.programs_archive(run(netauto.PROGRAMS_CMD))
        for _ in range(2):                                      # the programs of the last evaluation are replaced
            run(netauto.install_programs_cmd(archive))
            assert {str(p.relative_to(target)) for p in target.rglob('*') if p.is_file()} == {
                'change.py', 'my module.py', 'templates/router.conf.j2'}
            (target / 'old.py').write_text('')
        assert run(netauto.PROGRAMS_CMD) == archive             # the same files, the same command to register

    def test_the_reload(self):
        assert netauto.reload_is_empty('\n', 0) and netauto.reload_is_empty(None, 0)
        assert not netauto.reload_is_empty('', 1) and not netauto.reload_is_empty('Lines To Add\n', 0)


VTYSH = """case "$2" in
*summary*) echo '{}' ;;
*neighbors*) echo '{"10.0.0.1": {"bgpTimerUpEstablishedEpoch": UP}}' ;;
*) echo '{"paths": [{"lastUpdate": {"epoch": ADDED}, "peer": {"peerId": "10.0.0.1"}}]}' ;;
esac
"""


class TestSessionsKept:
    @pytest.mark.parametrize('up, added, age', [(1000, 1040, 40), (1000, 1001, 1), (1000, 999, -1)])
    def test_the_age_of_the_session(self, commands, tmp_path, up, added, age):
        commands('vtysh', VTYSH.replace('UP', str(up)).replace('ADDED', str(added)))
        out = subprocess.run(['sh', '-c', netauto.session_and_route_cmd('10.0.0.1', '10.5.0.0/24')], capture_output=True,
                             text=True, timeout=20).stdout
        assert netauto.announced_since(out, '10.0.0.1') == age
        assert netauto.announced_since(out, '10.0.0.2') is None
        # the same, noted by the other side for a save; a note of before does not stay
        note = tmp_path / 'kept'
        note.write_text('')
        subprocess.run(['sh', '-c', netauto.note_kept_cmd(['10.0.0.1'], '10.5.0.0/24', 5, str(note))], timeout=20)
        assert note.exists() is (age > 5)

    @pytest.mark.parametrize('out', ['', None, '[]', '[{}, {}]', '[{"10.0.0.1": {}}, {"paths": []}]', 'vtysh: error',
                                     '[{"10.0.0.1": {"bgpTimerUpEstablishedEpoch": 1}}, {"paths": []}]'])
    def test_nothing_to_read(self, out):
        assert netauto.announced_since(out, '10.0.0.1') is None

    def test_a_router_that_answers_nothing(self, commands, tmp_path):
        commands('vtysh', 'exit 1\n')
        subprocess.run(['sh', '-c', netauto.note_kept_cmd(['10.0.0.1'], '10.5.0.0/24', 5, str(tmp_path / 'kept'))], timeout=20)
        assert not (tmp_path / 'kept').exists()


class TestDocument:
    def test_parse(self):
        assert netauto.parse_probe('a warning\n{"render": {"full": 1}}\n') == {'render': {'full': 1}}
        assert netauto.parse_probe('{broken\n{"a": 1}') == {'a': 1}
        for bad in ('', None, '[1]', '{', 'x {"a": 1}'):
            assert netauto.parse_probe(bad) == {}

    def test_words(self):
        assert netauto.words('  Leaf1:  CHANGED. ') == ['leaf1', 'changed'] and netauto.words(' : ') == []

    def test_every_verdict_is_false_without_facts(self, plan):
        verdicts = [n for n in vars(netauto.Report) if not n.startswith('_')]
        assert len(verdicts) == 28
        for document in ({}, None, [], {'change': {'errors': ['x']}, 'drift': None, 'render': [], 'rollout': {'wrong': 3}}):
            for some in (plan, {}):
                assert not [n for n in verdicts if getattr(netauto.Report(document, some), n)()]


# ---------------------------------------------------------------------------
# the module given to the students
# ---------------------------------------------------------------------------


ROUTER = {'name': 'leaf1', 'address': '192.0.2.7'}


class TestFleet:
    @pytest.fixture()
    def fleet(self):
        pytest.importorskip('yaml')
        return _load('netauto_fleet')

    def test_a_command(self, fleet, commands):
        commands('ssh', 'for last; do :; done; echo "$last"; echo noise >&2\n')
        assert fleet.run(ROUTER, "vtysh -c 'show version'") == """sudo sh -c 'vtysh -c '"'"'show version'"'"''\n"""

    def test_the_failures(self, fleet, commands):
        commands('ssh', 'echo printed; echo why >&2; exit 3\n')
        with pytest.raises(fleet.CommandFailed) as failed:
            fleet.run(ROUTER, 'false')
        assert failed.value.status == 3 and failed.value.output == 'printed\nwhy\n' and 'leaf1' in str(failed.value)
        commands('ssh', 'echo "no route to host" >&2; exit 255\n')
        with pytest.raises(fleet.Unreachable, match='leaf1: no route to host'):
            fleet.run(ROUTER, 'true')
        commands('ssh', 'exec sleep 20\n')
        started = time.monotonic()
        with pytest.raises(fleet.Unreachable, match='leaf1: no end after 0.3 s'):
            fleet.run(ROUTER, 'true', timeout=0.3)
        assert time.monotonic() - started < 10

    def test_put(self, fleet, commands, tmp_path):
        commands('ssh', f'for last; do :; done; echo "$last" > {tmp_path}/command; cat > {tmp_path}/text\n')
        fleet.put(ROUTER, '/root/new conf', 'line 1\nline 2\n')
        assert (tmp_path / 'text').read_text() == 'line 1\nline 2\n'
        assert '/root/new conf' in (tmp_path / 'command').read_text()

    def test_the_inventory(self, fleet, tmp_path):
        (tmp_path / 'site.yml').write_text(netauto.to_yaml(netauto.make_inventory(NAMES, LINKS, BLOCK, 65000)))
        assert [r['name'] for r in fleet.inventory(tmp_path / 'site.yml')['routers']] == list(NAMES)


# ---------------------------------------------------------------------------
# the logic of the grader's tool
# ---------------------------------------------------------------------------


@pytest.fixture()
def probe(monkeypatch, tmp_path):
    pytest.importorskip('yaml')
    module = _load('netauto_probe')
    monkeypatch.setattr(module, 'STUDENT', str(tmp_path / 'student'))
    monkeypatch.setitem(module.program.__kwdefaults__, 'directory', str(tmp_path / 'student'))
    monkeypatch.setattr(module, 'RUNS', str(tmp_path / 'runs'))
    (tmp_path / 'student').mkdir()
    (tmp_path / 'runs').mkdir()
    return module


class TestRouter:
    """One router behind a stand-in of ssh that runs nothing: it answers by the command."""

    @pytest.fixture()
    def router(self, probe):
        return probe.Router({'name': 'oslo', 'address': '192.0.2.9', 'sessions': 1})

    def test_the_running_configuration(self, router, commands):
        commands('ssh', "printf 'Building configuration...\\n\\nCurrent configuration:\\n!\\nhostname oslo \\n'\n")
        assert router.running() == ['!', 'hostname oslo']
        commands('ssh', 'exit 255\n')
        assert router.running() is None and router.peers() == {} and router.sh('true') == (None, '')
        assert router.differences('x') is None and router.log_size() == 0

    def test_the_sessions(self, router, commands):
        commands('ssh', """echo '{"peers": {"10.0.0.2": {"state": "Established"}, "10.0.0.4": {"state": "Active"}}}'\n""")
        assert router.up() == ['10.0.0.2'] and set(router.peers()) == {'10.0.0.2', '10.0.0.4'}

    def test_the_differences(self, router, commands):
        commands('ssh', 'cat >/dev/null; echo; exit 0\n')
        assert router.differences('x') == []
        commands('ssh', 'cat >/dev/null; echo "Lines To Add"; exit 0\n')
        assert router.differences('x') == ['Lines To Add']
        commands('ssh', 'cat >/dev/null; exit 1\n')
        assert router.differences('x') == ['error']

    def test_the_events(self, router, commands):
        # as FRR 10.3 writes them
        commands('ssh', """cat <<'END'
2026/12/29 12:13:32.541 BGP: [M59KS-A3ZXZ] bgp_update_receive: rcvd End-of-RIB for IPv4 Unicast from 10.0.0.2
2026/12/29 12:13:32.541 BGP: [PXVXG-TFNNT] %ADJCHANGE: neighbor 10.0.0.2(lima) in vrf default Down Peer closed the session
2026/12/29 12:13:34.553 BGP: [PXVXG-TFNNT] %ADJCHANGE: neighbor 10.0.0.2(lima) in vrf default Up
END
""")
        assert router.events(0) == [['12:13:32.541', '10.0.0.2', 'Down'], ['12:13:34.553', '10.0.0.2', 'Up']]


class TestProgram:
    def _write(self, probe, name, text):
        Path(probe.STUDENT, name).write_text(text)

    def test_how_it_ended(self, probe):
        self._write(probe, 'a.py', 'import sys\nprint(*sys.argv[1:])\nsys.exit("why")\n')
        result = probe.program('a.py', 'x', 'y')
        assert (result['status'], result['out'], result['err']) == (1, 'x y\n', 'why\n') and probe.go_on(result)

    def test_what_stops_the_runs(self, probe):
        self._write(probe, 'a.py', 'raise NotImplementedError("step 1")\n')
        assert not probe.go_on(probe.program('a.py')) and not probe.go_on(probe.program('gone.py'))

    def test_a_program_that_hangs_ends_with_its_children(self, probe, tmp_path):
        self._write(probe, 'a.py', f"import subprocess, time\nprint('begun', flush=True)\n"
                                   f"subprocess.Popen(['sh', '-c', 'sleep 3; touch {tmp_path}/late'])\ntime.sleep(60)\n")
        started = time.monotonic()
        result = probe.program('a.py', limit=1)
        assert result['status'] is None and result['out'] == 'begun\n' and time.monotonic() - started < 3
        assert not probe.go_on(result)
        time.sleep(max(0.0, started + 4.5 - time.monotonic()))
        assert not (tmp_path / 'late').exists()

    def test_a_long_output_is_cut(self, probe):
        self._write(probe, 'a.py', 'import sys\nprint("x" * 9000)\nsys.stderr.write("y" * 9000 + "end")\n')
        result = probe.program('a.py')
        assert len(result['out']) == len(result['err']) == probe.KEPT and result['err'].endswith('end')

    def test_a_failure_of_the_tool_costs_one_program(self, probe):
        def fails():
            raise OSError('gone')
        assert probe.together({'a': fails, 'b': lambda: 3}) == {'a': {'errors': ['OSError: gone']}, 'b': 3}


class TestRender:
    def test_the_files_and_the_refusal(self, probe, plan, commands):
        commands('vtysh', '[ "$1 $2" = "-C -f" ] && grep -q hostname "$3"\n')
        Path(probe.STUDENT, 'render.py').write_text(
            "import sys, yaml\nfor r in yaml.safe_load(open(sys.argv[1]))['routers']:\n"
            "    [n['asn'] for n in r['neighbors']]\n"
            "    open(f\"{sys.argv[2]}/{r['name']}.conf\", 'w').write('hostname ' + r['name'])\n")
        facts = probe.run_render(plan['render'])
        names = [f"{r['name']}.conf" for r in plan['render']['full']['routers']]
        assert facts['full']['run']['status'] == 0 and set(facts['full']['files']) == set(names)
        assert facts['full']['syntax'] == {name: 0 for name in names}
        # it wrote three files before the missing value
        assert facts['broken']['run']['status'] == 1 and set(facts['broken']['files']) == set(names[:3])
        report = netauto.Report({'render': facts}, plan)
        assert not (report.render_files() or report.render_options() or report.render_refused())

    def test_a_skeleton_runs_once(self, probe, plan):
        Path(probe.STUDENT, 'render.py').write_text('raise NotImplementedError\n')
        assert set(probe.run_render(plan['render'])) == {'full'}


class FakeRouter:
    """A hidden router in memory, for the programs that only read: its configuration, and whether it answers."""
    texts = {}

    def __init__(self, entry):
        self.entry, self.name = entry, entry['name']
        self.texts[self.name] = f"hostname {self.name}\nrouter bgp {entry['asn']}\n"

    def reset(self):
        return 0

    def up(self):
        return ['x'] * self.entry['sessions']

    def configure(self, *lines):
        self.texts[self.name] += '\n'.join(lines) + '\n'


class TestBackup:
    """The three runs of ``backup.py`` on a real Git repository."""
    PROGRAM = """import json, os, subprocess, sys, yaml
site, repository = yaml.safe_load(open(sys.argv[1])), sys.argv[2]
texts, silent = json.load(open(os.environ['TEXTS'])), 0
def git(*a): return subprocess.run(['git', '-c', 'user.name=a', '-c', 'user.email=a@b', '-C', repository, *a],
                                   check=True, capture_output=True, text=True).stdout
for r in site['routers']:
    if r['address'] == site_ghost(site):
        silent = 1
        continue
    open(f"{repository}/{r['name']}.conf", 'w').write(texts[r['name']])
git('add', '--all')
if git('status', '--porcelain') or ALWAYS: git('commit', '--allow-empty', '-m', 'x')
sys.exit(silent)
"""

    @needs_git
    @pytest.mark.parametrize('always, verdicts', [(False, (True, True, True)), (True, (True, False, True))])
    def test_the_commits(self, probe, plan, monkeypatch, tmp_path, always, verdicts):
        ghost = next(r['address'] for r in plan['backup']['silent']['routers'] if r['address'].endswith(f'.{netauto.GHOST}'))
        text = self.PROGRAM.replace('site_ghost(site)', repr(ghost)).replace('ALWAYS', str(always))
        Path(probe.STUDENT, 'backup.py').write_text(text)
        monkeypatch.setenv('TEXTS', str(tmp_path / 'texts.json'))
        monkeypatch.setattr(FakeRouter, 'texts', {})
        real = probe.program

        def program(*arguments, **options):
            (tmp_path / 'texts.json').write_text(json.dumps(FakeRouter.texts))
            return real(*arguments, **options)
        monkeypatch.setattr(probe, 'program', program)
        facts = probe.run_backup(plan['backup'], {e['name']: FakeRouter(e) for e in plan['readers']})
        report = netauto.Report({'backup': facts}, plan)
        assert (report.backup_saved(), report.backup_quiet(), report.backup_change()) == verdicts, facts
        assert facts['after_third']['last'] == [f"{plan['backup']['changed']}.conf"]


def test_the_draws_of_the_plan_do_not_depend_on_chance():
    """The plan is stored with the project: the same arguments give the same one."""
    state = random.getstate()
    assert _plan() == _plan() and random.getstate() == state
