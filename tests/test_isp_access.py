"""Unit tests of lib/isp_access.py and lib/pppoe_probe.py (the ISP access lab), and of what the lab
added to the DHCPv6 probe (a delegated prefix asked in a SOLICIT: lib/ipv6_probe.py, lib/ipv6.py).

The renderers are read back, the shell commands and scripts run under ``sh`` against stand-ins of
the programs they call, the parsers fed outputs recorded on a test host (ppp 2.5.2, Kea 2.6.3).
"""
import base64
import hashlib
import json
import os
import random
import shutil
import socket
import struct
import subprocess
import sys
from ipaddress import IPv4Address, IPv4Network, IPv6Network
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import ipv6  # noqa: E402
import ipv6_probe  # noqa: E402
import isp_access as isp  # noqa: E402
import pppoe_probe as probe  # noqa: E402
import radius  # noqa: E402

# `ip -j addr show` of a box with its session up, as recorded (the loopback and eth1 left out)
IP_ADDR = json.dumps([
    {"ifindex": 2, "ifname": "ppp0", "flags": ["POINTOPOINT", "MULTICAST", "NOARP", "UP", "LOWER_UP"], "mtu": 1492,
     "qdisc": "noqueue", "operstate": "UNKNOWN", "link_type": "ppp",
     "addr_info": [{"family": "inet", "local": "192.168.22.10", "address": "192.168.22.1", "prefixlen": 32,
                    "scope": "global", "label": "ppp0"}]},
    {"ifindex": 906, "ifname": "eth0", "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"], "mtu": 1500,
     "link_type": "ether", "address": "5a:3e:19:60:b1:2e", "addr_info": []}])

# the document of one probe run, as recorded: a good dial, a wrong password, PAP against a CHAP-only server
PROBE = json.dumps({"dials": {
    "badpw": {"auth_failed": True, "checks": {}, "connected": True, "interface": "ppp41", "local": None,
              "log": ["Plugin pppoe.so loaded.", "PPP session is 2", "Connect: ppp41 <--> eth0",
                      "CHAP authentication failed: Access denied", "CHAP authentication failed"],
              "mtu": None, "peer": None, "rc": 19, "up": False},
    "good": {"auth_failed": False, "connected": True, "interface": "ppp40", "local": "192.168.22.13",
             "checks": {"echo": {"ok": True, "client_ip": "192.168.22.13", "client_port": "40112"},
                        "down": {"error": None, "kbit": 11884.0, "lost_percent": None, "ok": True}},
             "log": ["PPP session is 4", "CHAP authentication succeeded", "local  IP address 192.168.22.13"],
             "mtu": 1492, "peer": "192.168.22.1", "rc": 0, "up": True},
    "pap": {"auth_failed": False, "checks": {}, "connected": True, "interface": "ppp42", "local": None,
            "log": ["PPP session is 3", "LCP terminated by peer (peer refused to authenticate)", "Modem hangup"],
            "mtu": None, "peer": None, "rc": 16, "up": False}},
    "ended": 1798135934.458, "errors": [], "started": 1798135930.828})

KEA_HEADER = ("address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,iaid,prefix_len,fqdn_fwd,"
              "fqdn_rev,hostname,hwaddr,state,user_context,hwtype,hwaddr_source,pool_id")
KEA_ROW = ("391e:7418:d601:6100::,00:03:00:01:02:40:94:4b:b2:b3,4000,1798139925,1,3000,2,0,56,0,0,,"
           "02:40:94:4b:b2:b3,0,,1,2,0")


class FakeGrade:
    """A Grade0 stand-in: ``test`` records its call and answers what the test gave."""

    def __init__(self, answer=('', 1)):
        self.answer, self.calls = answer, []

    def test(self, machine, command, step=1, timeout=None, allow_error=False, **kw):
        self.calls.append({'machine': machine, 'command': command, 'step': step, 'timeout': timeout,
                           'allow_error': allow_error})
        return self.answer


class FakeScheme:
    """A NetScheme0 stand-in that keeps the files it is given."""

    def __init__(self):
        self.files = {}

    def file(self, machine, filename, content, permissions=0o644, step=1, **kw):
        self.files[(machine, filename)] = (content, permissions, step)


def sh(script, cwd=None, env=None, check=True):
    done = subprocess.run(['sh', '-c', script], cwd=cwd, env=env, capture_output=True, text=True)
    if check:
        assert done.returncode == 0, done.stderr
    return done


def syntax_ok(script):
    done = subprocess.run(['sh', '-n', '-c', script], capture_output=True, text=True)
    return done.returncode == 0


def stand_in(directory, name, body='echo "$0 $*" >> "$LOG"'):
    """A program *name* in *directory* that logs how it was called."""
    path = Path(directory) / name
    path.write_text(f'#!/bin/sh\n{body}\n')
    path.chmod(0o755)
    return path


# ---------------------------------------------------------------------------
# PPPoE: the files and commands of a server and of a client
# ---------------------------------------------------------------------------


class TestPppoeFiles:
    def test_server_options(self):
        text = isp.render_pppoe_server_options()
        assert text.splitlines() == ['require-chap', 'lcp-echo-interval 10', 'lcp-echo-failure 3', 'mtu 1492',
                                     'mru 1492', 'noipv6']
        assert isp.render_pppoe_server_options(radius=True).splitlines()[-1] == 'plugin radius.so'
        both = isp.render_pppoe_server_options(radius=True, radattr=True).splitlines()
        assert both[-2:] == ['plugin radius.so', 'plugin radattr.so']          # radattr needs radius before it
        assert 'mtu 1400' in isp.render_pppoe_server_options(mtu=1400)
        assert isp.PPP_MTU == 1492 and isp.PPP_MSS == 1452

    def test_server_command(self):
        command = isp.pppoe_server_cmd('eth1', '10.60.231.1/24', IPv4Address('10.60.231.10'), 20, 'bng1')
        assert command == 'pppoe-server -I eth1 -L 10.60.231.1 -R 10.60.231.10 -N 20 -C bng1 -k'
        again = isp.pppoe_server_restart_cmd('eth1', '10.60.231.1', '10.60.231.10', 20, 'bng1')
        assert again.endswith(command) and again.startswith('pkill -x pppoe-server; pkill -x pppd;')
        assert syntax_ok(again)

    def test_secrets(self):
        assert isp.render_secrets([('alice', 'pw1'), ('bob', 'pw2')]) == '"alice"\t*\t"pw1"\t*\n"bob"\t*\t"pw2"\t*\n'
        assert isp.render_secrets([]) == ''

    def test_peer(self):
        lines = isp.render_peer('eth0', 'alice').splitlines()
        assert lines[:3] == ['plugin pppoe.so', 'eth0', 'user "alice"']        # the line follows the plugin
        for option in ('noauth', 'defaultroute', 'persist', 'maxfail 0', 'mtu 1492', 'mru 1492', 'noipv6'):
            assert option in lines
        pap = isp.render_peer('eth0', 'alice', extra=isp.PAP_ONLY_OPTIONS).splitlines()
        assert pap[-4:] == list(isp.PAP_ONLY_OPTIONS) and 'refuse-pap' not in pap

    def test_the_redial_and_wait_commands(self, tmp_path):
        assert syntax_ok(isp.redial_cmd()) and syntax_ok(isp.wait_ppp_cmd())
        assert isp.redial_cmd('isp').endswith('pon isp') and 'poff isp' in isp.redial_cmd('isp')
        # the wait ends at once when the interface has its address, and with status 0 when it never has
        stand_in(tmp_path, 'ip', 'echo "2: ppp0    inet 192.0.2.7 peer 192.0.2.1/32 scope global ppp0"')
        env = {'PATH': f"{tmp_path}:{os.environ['PATH']}"}
        assert sh(isp.wait_ppp_cmd('ppp0', 15), env=env).returncode == 0
        stand_in(tmp_path, 'ip', 'true')
        stand_in(tmp_path, 'sleep', 'true')
        assert sh(isp.wait_ppp_cmd('ppp0', 2), env=env).returncode == 0


class TestPppLinks:
    def test_a_session(self):
        links = isp.parse_ppp_links(IP_ADDR)
        assert links == [isp.PppLink(name='ppp0', mtu=1492, local=IPv4Address('192.168.22.10'),
                                     peer=IPv4Address('192.168.22.1'), up=True)]

    def test_a_link_that_is_down_or_without_address(self):
        entries = json.loads(IP_ADDR)
        entries[0]['flags'] = ['POINTOPOINT', 'MULTICAST', 'NOARP']
        entries[0]['addr_info'] = []
        link = isp.parse_ppp_links(json.dumps(entries))[0]
        assert not link.up and link.local is None and link.peer is None

    def test_an_ipv6_only_link(self):
        entries = json.loads(IP_ADDR)
        entries[0]['addr_info'] = [{'family': 'inet6', 'local': 'fe80::1', 'prefixlen': 64}]
        assert isp.parse_ppp_links(json.dumps(entries))[0].local is None

    @pytest.mark.parametrize('text', ['', 'Device "ppp0" does not exist.', '{"a": 1}', '[1, "x", null]', None])
    def test_anything_else(self, text):
        assert isp.parse_ppp_links(text) == []

    def test_the_command(self):
        grade = FakeGrade((IP_ADDR, 0))
        assert [link.name for link in isp.get_ppp_links(grade, 'cpe1', step=2)] == ['ppp0']
        assert grade.calls == [{'machine': 'cpe1', 'command': 'ip -j addr show', 'step': 2, 'timeout': None,
                                'allow_error': True}]


# ---------------------------------------------------------------------------
# the subscriber probe: its spec, its command, its result
# ---------------------------------------------------------------------------


class TestProbeSpec:
    def test_the_checks(self):
        echo = isp.echo_check('e', '192.0.2.80/24')
        assert echo == {'id': 'e', 'type': 'http_echo', 'host': '192.0.2.80', 'port': 80}
        assert isp.download_check('d', 'http://192.0.2.80:8000/big.bin')['timeout'] == 8
        assert isp.ping_check('p', IPv4Address('192.0.2.80')) == {'id': 'p', 'type': 'ping', 'host': '192.0.2.80'}
        up = isp.iperf3_check('u', '192.0.2.80', 5202, kbit=6000)
        assert up == {'id': 'u', 'type': 'iperf3', 'host': '192.0.2.80', 'port': 5202, 'kbit': 6000,
                      'reverse': False, 'seconds': 3, 'omit': 1, 'udp': True}
        down = isp.iperf3_check('d', '192.0.2.80', 5202, reverse=True, udp=False)
        assert down['reverse'] and not down['udp'] and down['kbit'] == 0
        with pytest.raises(ValueError):
            isp.iperf3_check('u', '192.0.2.80', 5202)                       # a UDP run offers a rate

    def test_a_dial(self):
        dial = isp.pppoe_dial('good', 'alice', 'secret', checks=[isp.ping_check('p', '192.0.2.80')])
        assert dial == {'id': 'good', 'user': 'alice', 'password': 'secret', 'auth': 'chap',
                        'checks': [{'id': 'p', 'type': 'ping', 'host': '192.0.2.80'}]}
        assert isp.pppoe_dial('pap', 'alice', 'secret', auth='pap')['auth'] == 'pap'
        with pytest.raises(ValueError):
            isp.pppoe_dial('x', 'alice', 'secret', auth='mschap')

    def test_the_command_carries_the_spec(self):
        spec = isp.pppoe_probe_spec([isp.pppoe_dial('good', 'alice', 'se"cret $x')], interface='eth1', timeout=9)
        command = isp.pppoe_probe_command(spec)
        program, path, encoded = command.split(' ')
        assert (program, path) == ('python3', isp.PPPOE_PROBE_PATH)
        assert json.loads(base64.urlsafe_b64decode(encoded)) == spec
        assert spec['interface'] == 'eth1' and spec['timeout'] == 9 and spec['settle'] == 1.5
        # the same spec, the same command: the result of a first pass is found again at the next
        assert command == isp.pppoe_probe_command(json.loads(json.dumps(spec)))
        assert not set(encoded) & set('"\'$` ;|&<>')

    def test_running_it(self):
        grade = FakeGrade((PROBE + '\n', 0))
        spec = isp.pppoe_probe_spec([isp.pppoe_dial('good', 'alice', 'secret')])
        run = isp.pppoe_probe(grade, 'sub1', spec, step=1, timeout=90)
        assert run.dial('good').up
        assert grade.calls == [{'machine': 'sub1', 'command': isp.pppoe_probe_command(spec), 'step': 1,
                                'timeout': 90, 'allow_error': True}]

    def test_the_probe_and_the_dial_tool_are_installed(self):
        scheme = FakeScheme()
        isp.install_pppoe_probe(scheme, 'sub1')
        isp.install_pppoe_probe(scheme, 'test2', dial_tool=True, step=2)
        script = (_REPO / 'lib' / 'pppoe_probe.py').read_text()
        assert scheme.files[('sub1', isp.PPPOE_PROBE_PATH)] == (script, 0o755, 1)
        assert ('sub1', isp.PPPOE_DIAL_PATH) not in scheme.files
        tool, mode, step = scheme.files[('test2', isp.PPPOE_DIAL_PATH)]
        assert tool == f'#!/bin/sh\nexec python3 {isp.PPPOE_PROBE_PATH} --dial "$@"\n' and (mode, step) == (0o755, 2)


class TestProbeResult:
    def test_the_three_dials(self):
        run = isp.parse_pppoe_probe(PROBE)
        good, badpw, pap = run.dial('good'), run.dial('badpw'), run.dial('pap')
        assert good.up and good.connected and not good.refused and not good.auth_failed
        assert (good.local, good.peer, good.mtu, good.interface) == (
            IPv4Address('192.168.22.13'), IPv4Address('192.168.22.1'), 1492, 'ppp40')
        assert badpw.refused and badpw.auth_failed and badpw.rc == 19 and badpw.local is None
        assert pap.refused and not pap.auth_failed and pap.rc == 16
        assert 'LCP terminated by peer (peer refused to authenticate)' in pap.log
        assert run.errors == () and run.started == 1798135930.828 and run.ended == 1798135934.458

    def test_the_checks(self):
        good = isp.parse_pppoe_probe(PROBE).dial('good')
        assert good.ok('echo') and good.check('echo')['client_ip'] == '192.168.22.13'
        assert good.check('down')['kbit'] == 11884.0
        assert good.check('missing') == {} and not good.ok('missing')

    def test_a_dial_that_was_not_run(self):
        missing = isp.parse_pppoe_probe(PROBE).dial('nobody')
        assert missing == isp.Dial() and not missing.up and not missing.refused and not missing.connected

    def test_the_last_line_is_the_document(self):
        run = isp.parse_pppoe_probe('a warning of python\n' + PROBE + '\n')
        assert set(run.dials) == {'good', 'badpw', 'pap'}

    @pytest.mark.parametrize('output', ['', None, 'Traceback (most recent call last):', '[1, 2]', '"text"',
                                        '{"dials": [1, 2]}'.replace('[1, 2]', '{"a": 3}')])
    def test_anything_else_is_an_empty_run(self, output):
        run = isp.parse_pppoe_probe(output)
        assert run.dials == {} and run.started is None and not run.dial('good').up

    def test_a_document_of_errors(self):
        run = isp.parse_pppoe_probe('{"errors": ["ValueError: bad spec"], "started": null, "ended": null, "dials": {}}')
        assert run.errors == ('ValueError: bad spec',) and run.started is None


# ---------------------------------------------------------------------------
# the probe itself (lib/pppoe_probe.py)
# ---------------------------------------------------------------------------


class TestProbeScript:
    def test_the_command_of_a_dial(self):
        chap = probe.pppd_command('eth0', 'alice', 'secret', 40)
        assert chap[:8] == ['pppd', 'plugin', 'pppoe.so', 'eth0', 'user', 'alice', 'password', 'secret']
        assert chap[-1] == 'refuse-pap' and 'refuse-chap' not in chap
        for words in (['unit', '40'], ['linkname', 'sreprobe40'], ['maxfail', '1']):
            assert words[0] in chap and chap[chap.index(words[0]) + 1] == words[1]
        # the session of the grader never becomes the default route of its machine
        assert 'nodefaultroute' in chap and 'defaultroute' not in chap and 'updetach' in chap and 'noipv6' in chap
        pap = probe.pppd_command('eth0', 'alice', 'secret', 41, auth='pap')
        assert pap[-4:] == ['refuse-chap', 'refuse-mschap', 'refuse-mschap-v2', 'refuse-eap']
        assert 'refuse-pap' not in pap

    def test_the_command_of_a_test_line(self):
        command = probe.dial_command('eth1', 'alice', 'secret')
        assert 'defaultroute' in command and 'nodetach' in command and 'hide-password' in command
        assert command[3] == 'eth1' and 'refuse-pap' not in command and 'refuse-chap' not in command
        assert probe.dial_command('eth0', 'alice', 'secret', pap=True)[-4:] == probe.PAP_ONLY

    @pytest.mark.parametrize('rc, output, expected', [
        (0, 'PPP session is 4\nlocal  IP address 192.0.2.7\n', (True, True, False)),
        (19, 'PPP session is 2\nCHAP authentication failed\n', (True, False, True)),
        (16, 'Connect: ppp42 <--> eth0\nLCP terminated by peer (peer refused to authenticate)\n', (True, False, False)),
        (16, 'Connected to BE:11:1A:4C:3E:60 via interface eth0\nModem hangup\n', (True, False, False)),
        (10, 'Timeout waiting for PADO packets\nUnable to complete PPPoE Discovery\n', (False, False, False)),
        (None, '', (False, False, False)),
        (0, '', (True, True, False))])
    def test_what_one_pppd_said(self, rc, output, expected):
        result = probe.classify(rc, output)
        assert (result['connected'], result['up'], result['auth_failed']) == expected and result['rc'] == rc

    def test_the_echo_page(self):
        page = "SERVER=www\nSERVER_PORT=80\nCLIENT_IP=198.18.4.9\nCLIENT_PORT=1030\nnot a field\nlower=case\n"
        assert probe.parse_echo(page) == {'server': 'www', 'server_port': '80', 'client_ip': '198.18.4.9',
                                          'client_port': '1030'}
        assert probe.parse_echo('') == {} and probe.parse_echo(None) == {}

    def test_an_iperf3_report(self):
        tcp = json.dumps({'end': {'sum_sent': {'bits_per_second': 20e6},
                                  'sum_received': {'bits_per_second': 11884000.4}}})
        assert probe.parse_iperf3(tcp) == {'kbit': 11884.0, 'lost_percent': None, 'error': None}
        udp = json.dumps({'end': {'sum': {'bits_per_second': 978800.0, 'lost_percent': 67.2249}}})
        assert probe.parse_iperf3(udp) == {'kbit': 978.8, 'lost_percent': 67.22, 'error': None}
        refused = probe.parse_iperf3(json.dumps({'error': 'unable to connect to server', 'end': {}}))
        assert refused == {'kbit': None, 'lost_percent': None, 'error': 'unable to connect to server'}
        assert probe.parse_iperf3('iperf3: error')['error'] == 'no JSON'
        assert probe.parse_iperf3('[1]')['error'] == 'no JSON object'

    def _checks(self, monkeypatch, answers):
        """run_check() with the programs replaced: {program: (status, output)}; the calls made."""
        calls = []

        def run(command, timeout):
            calls.append(command)
            return answers.get(command[0], (0, ''))
        monkeypatch.setattr(probe, '_run', run)
        return calls

    def test_a_check_goes_through_its_own_session(self, monkeypatch):
        calls = self._checks(monkeypatch, {'curl': (0, 'CLIENT_IP=192.0.2.7\nCLIENT_PORT=40000\n')})
        result = probe.run_check({'type': 'http_echo', 'host': '192.0.2.80', 'port': 80}, 'ppp41', 41)
        assert result == {'ok': True, 'client_ip': '192.0.2.7', 'client_port': '40000'}
        assert calls[0] == ['ip', 'route', 'replace', '192.0.2.80/32', 'dev', 'ppp41', 'metric', '4041']
        assert calls[1][:6] == ['curl', '-s', '-m', '4', '--interface', 'ppp41']
        assert calls[1][-1] == 'http://192.0.2.80:80/'

    def test_an_echo_that_did_not_answer(self, monkeypatch):
        self._checks(monkeypatch, {'curl': (28, '')})
        assert probe.run_check({'type': 'http_echo', 'host': '192.0.2.80'}, 'ppp40', 40) == {'ok': False}

    def test_a_download(self, monkeypatch):
        calls = self._checks(monkeypatch, {'curl': (0, '400000 200')})
        check = {'type': 'download', 'url': 'http://192.0.2.80:8000/big.bin', 'timeout': 8}
        assert probe.run_check(check, 'ppp40', 40) == {'ok': True, 'size': 400000, 'code': '200'}
        assert calls[0][3] == '192.0.2.80/32' and calls[1][-1] == 'http://192.0.2.80:8000/big.bin'
        self._checks(monkeypatch, {'curl': (28, '0 000')})
        assert probe.run_check(check, 'ppp40', 40) == {'ok': False, 'size': 0, 'code': '000'}

    def test_a_ping(self, monkeypatch):
        calls = self._checks(monkeypatch, {'ping': (1, '')})
        assert probe.run_check({'type': 'ping', 'host': '192.0.2.80'}, 'ppp40', 40) == {'ok': False}
        assert calls[1] == ['ping', '-n', '-c', '2', '-W', '1', '-I', 'ppp40', '192.0.2.80']

    def test_the_two_iperf3_runs(self, monkeypatch):
        report = json.dumps({'end': {'sum_received': {'bits_per_second': 5.9e6}}})
        calls = self._checks(monkeypatch, {'iperf3': (0, report)})
        down = probe.run_check({'type': 'iperf3', 'host': '192.0.2.80', 'port': 5202, 'udp': False, 'reverse': True},
                               'ppp40', 40)
        assert down['ok'] and down['kbit'] == 5900.0
        assert calls[1] == ['iperf3', '-c', '192.0.2.80', '-p', '5202', '--bind-dev', 'ppp40', '-t', '3', '-O', '1',
                            '-J', '-R']
        up = probe.run_check({'type': 'iperf3', 'host': '192.0.2.80', 'port': 5202, 'kbit': 3000}, 'ppp40', 40)
        assert up['ok'] and calls[3][-3:] == ['-u', '-b', '3000k']
        self._checks(monkeypatch, {'iperf3': (1, json.dumps({'error': 'the server is busy'}))})
        busy = probe.run_check({'type': 'iperf3', 'host': '192.0.2.80', 'kbit': 3000}, 'ppp40', 40)
        assert not busy['ok'] and busy['error'] == 'the server is busy'

    def test_an_unknown_check(self):
        assert probe.run_check({'type': 'telnet'}, 'ppp40', 40) == {'ok': False, 'error': "unknown check 'telnet'"}

    def test_a_whole_run(self, monkeypatch):
        """Two dials at once, the checks of the one that is up, every session hung up at the end."""
        hung_up = []
        monkeypatch.setattr(probe, 'hang_up', lambda wait=probe.HANGUP_WAIT: hung_up.append(1) or True)
        monkeypatch.setattr(probe.time, 'sleep', lambda seconds: None)

        def run(command, timeout):
            if command[0] == 'pppd':
                good = command[command.index('password') + 1] == 'secret'
                return (0, 'PPP session is 1\nlocal  IP address 192.0.2.7\n') if good else (19, 'PPP session is 2\n')
            if command[:3] == ['ip', '-j', 'addr']:
                return 0, json.dumps([{'mtu': 1492, 'addr_info': [{'family': 'inet', 'local': '192.0.2.7',
                                                                    'address': '192.0.2.1'}]}])
            if command[0] == 'ping':
                return 0, ''
            return 0, ''
        monkeypatch.setattr(probe, '_run', run)
        document = probe.run_spec({'interface': 'eth0', 'dials': [
            {'id': 'good', 'user': 'alice', 'password': 'secret', 'checks': [
                {'id': 'p', 'type': 'ping', 'host': '192.0.2.80'}, {'id': 'x', 'type': 'download'}]},
            {'id': 'bad', 'user': 'alice', 'password': 'wrong', 'checks': [
                {'id': 'p', 'type': 'ping', 'host': '192.0.2.80'}]}]})
        good, bad = document['dials']['good'], document['dials']['bad']
        assert (good['interface'], bad['interface']) == ('ppp40', 'ppp41')
        assert good['up'] and good['local'] == '192.0.2.7' and good['peer'] == '192.0.2.1' and good['mtu'] == 1492
        assert good['checks']['p'] == {'ok': True}
        assert good['checks']['x']['ok'] is False and 'KeyError' in good['checks']['x']['error']   # the others kept
        assert not bad['up'] and bad['auth_failed'] and bad['checks'] == {} and bad['local'] is None
        assert document['errors'] == [] and len(hung_up) == 2 and document['started'] <= document['ended']
        run = isp.parse_pppoe_probe(json.dumps(document))
        assert run.dial('good').ok('p') and run.dial('bad').refused

    def test_a_pppd_left_by_an_earlier_run(self, monkeypatch):
        monkeypatch.setattr(probe, 'hang_up', lambda wait=probe.HANGUP_WAIT: False)
        document = probe.run_spec({'dials': []})
        assert document['errors'] == ['a pppd of an earlier run did not end', 'a pppd did not end']

    def test_main_always_prints_a_document(self, capsys, monkeypatch):
        assert probe.main(['pppoe_probe.py', 'not base64 at all!']) == 0
        document = json.loads(capsys.readouterr().out)
        assert document['dials'] == {} and len(document['errors']) == 1
        monkeypatch.setattr(probe, 'run_spec', lambda spec: {'errors': [], 'dials': {}, 'spec': spec})
        encoded = base64.urlsafe_b64encode(b'{"dials": []}').decode()
        assert probe.main(['pppoe_probe.py', encoded]) == 0
        assert json.loads(capsys.readouterr().out)['spec'] == {'dials': []}

    def test_the_dial_tool(self, capsys, monkeypatch):
        started = []
        monkeypatch.setattr(probe.os, 'execvp', lambda program, command: started.append((program, command)))
        probe.main(['pppoe-dial', '--dial', 'alice', 'secret', '--interface', 'eth1', '--pap'])
        assert started == [('pppd', probe.dial_command('eth1', 'alice', 'secret', pap=True))]
        assert 'Ctrl-C to hang up' in capsys.readouterr().out
        for arguments in (['alice'], ['alice', 'secret', 'more'], ['alice', '--secret']):
            assert probe.main(['pppoe-dial', '--dial', *arguments]) == 2
        assert 'usage: dial LOGIN PASSWORD' in capsys.readouterr().err and len(started) == 1


# ---------------------------------------------------------------------------
# the RADIUS client of pppd, the plans, the accounting
# ---------------------------------------------------------------------------

RADIUSCLIENT = """# the configuration of the RADIUS client of pppd
auth_order\tradius
authserver \tlocalhost:1812
acctserver \tlocalhost:1813
servers\t\t/etc/radiusclient/servers
"""


class TestRadiusClient:
    def test_the_servers_are_set_in_place(self, tmp_path):
        conf = tmp_path / 'radiusclient.conf'
        conf.write_text(RADIUSCLIENT)
        command = isp.radiusclient_server_cmd('10.1.2.2/24').replace(isp.RADIUSCLIENT_CONF, str(conf))
        if not sh(f"sed --version >/dev/null 2>&1 && echo gnu", check=False).stdout.strip():
            command = command.replace('sed -i', "sed -i ''")                    # the sed of BSD
        sh(command)
        lines = conf.read_text().splitlines()
        assert lines[2:4] == ['authserver 10.1.2.2:1812', 'acctserver 10.1.2.2:1813']
        assert lines[:2] == RADIUSCLIENT.splitlines()[:2] and lines[4] == RADIUSCLIENT.splitlines()[4]

    def test_the_secret(self):
        assert isp.render_radiusclient_servers('10.1.2.2/24', 'S3cret') == '10.1.2.2\tS3cret\n'

    def test_a_plan(self):
        assert isp.plan_text(12000, 2000) == '12000/2000'

    @pytest.mark.parametrize('measured, expected', [(5880.0, True), (4201, True), (4199, False), (6899.0, True),
                                                    (6901.0, False), (45000.0, False), (0, False), (None, False),
                                                    ('6000', False), (True, False)])
    def test_a_rate_within_its_plan(self, measured, expected):
        assert isp.rate_within(measured, 6000) is expected

    def test_the_bounds_of_a_rate(self):
        assert isp.rate_within(1000, 2000, low=0.5) and not isp.rate_within(1000, 2000, low=0.6)
        assert isp.rate_within(2600, 2000, high=1.3) and not isp.rate_within(2600, 2000, high=1.2)


def _shaping(tmp_path, radattr, interface='ppp3'):
    """The shaping script run with a stand-in tc and the attribute file *radattr* (None: no file)."""
    log = tmp_path / 'tc.log'
    stand_in(tmp_path, 'tc')
    script = isp.render_shaping_script().replace('/var/run/radattr.', f'{tmp_path}/radattr.')
    if radattr is not None:
        (tmp_path / f'radattr.{interface}').write_text(radattr)
    (tmp_path / 'shaping').write_text(script)
    env = {'PATH': f"{tmp_path}:{os.environ['PATH']}", 'LOG': str(log), 'PPP_IFACE': interface}
    done = subprocess.run(['sh', str(tmp_path / 'shaping')], env=env, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    return [line.split(' ', 1)[1] for line in log.read_text().splitlines()] if log.exists() else []


class TestShapingScript:
    def test_the_plan_of_the_session(self, tmp_path):
        calls = _shaping(tmp_path, 'Framed-IP-Address 192.168.39.136\nFilter-Id 12000/2000\nService-Type Framed-User\n')
        assert calls == [
            'qdisc replace dev ppp3 root tbf rate 12000kbit burst 32kb latency 50ms',
            'qdisc replace dev ppp3 handle ffff: ingress',
            'filter replace dev ppp3 parent ffff: protocol ip prio 1 u32 match u32 0 0 '
            'police rate 2000kbit burst 64kb drop flowid :1']

    @pytest.mark.parametrize('radattr', [None, 'Framed-IP-Address 192.168.39.136\n', 'Filter-Id gold\n', ''])
    def test_a_session_without_a_plan_is_left_alone(self, tmp_path, radattr):
        assert _shaping(tmp_path, radattr) == []

    def test_the_file_of_another_session_is_not_read(self, tmp_path):
        (tmp_path / 'radattr.ppp0').write_text('Filter-Id 6000/1000\n')
        assert _shaping(tmp_path, None, interface='ppp1') == []

    def test_the_name_has_no_dot(self):
        """run-parts skips a name with a dot: the path the lab writes the script to must have none."""
        assert isp.render_shaping_script().startswith('#!/bin/sh\n')
        assert '.' not in isp.QUARANTINE_SCRIPT.rsplit('/', 1)[1]


DETAIL = """Thu Dec 24 18:12:13 2026
\tUser-Name = "rdurand"
\tAcct-Status-Type = Start
\tFramed-IP-Address = 192.168.200.158
\tTimestamp = 1798135933

Thu Dec 24 18:12:14 2026
\tUser-Name = "jroussel"
\tAcct-Status-Type = Start
\tFramed-IP-Address = 192.168.200.164
\tTimestamp = 1798135934

Thu Dec 24 18:12:17 2026
\tUser-Name = "jroussel"
\tAcct-Status-Type = Stop
\tAcct-Session-Time = 4
\tFramed-IP-Address = 192.168.200.164
\tTimestamp = 1798135937
"""


class TestAccounting:
    @pytest.fixture()
    def records(self):
        return radius.parse_detail(DETAIL)

    def test_the_record_of_a_session(self, records):
        assert len(records) == 3
        start = isp.accounting_record(records, 'Start', 'jroussel', '192.168.200.164')
        assert start['timestamp'] == '1798135934'
        stop = isp.accounting_record(records, 'stop', 'jroussel', IPv4Address('192.168.200.164'), since=1798135930)
        assert stop['acct-session-time'] == '4'

    def test_another_login_address_or_time(self, records):
        assert isp.accounting_record(records, 'Stop', 'rdurand') is None
        assert isp.accounting_record(records, 'Start', 'jroussel', '192.168.200.158') is None
        assert isp.accounting_record(records, 'Start', 'jroussel', since=1798135935) is None
        assert isp.accounting_record(records, 'Start', 'jroussel', since=1798135934) is not None
        assert isp.accounting_record([], 'Start', 'jroussel') is None

    def test_a_record_without_time(self):
        records = [{'acct-status-type': 'Start', 'user-name': 'a'}]
        assert isp.accounting_record(records, 'Start', 'a') is records[0]
        assert isp.accounting_record(records, 'Start', 'a', since=1) is None

    def test_the_last_one(self, records):
        again = records + [dict(records[1], timestamp='1798139999')]
        assert isp.accounting_record(again, 'Start', 'jroussel')['timestamp'] == '1798139999'


# ---------------------------------------------------------------------------
# prefix delegation
# ---------------------------------------------------------------------------


class TestKea:
    def test_the_configuration(self):
        text = isp.render_kea_dhcp6('eth1', '2001:db8:0:1::/64', '2001:db8:1::/48',
                                    reservations=[('00:03:00:01:02:aa:bb:cc:dd:ee', '2001:db8:1:2600::/56')])
        document = json.loads(text)['Dhcp6']
        assert document['interfaces-config'] == {'interfaces': ['eth1']}
        subnet, = document['subnet6']
        assert subnet['subnet'] == '2001:db8:0:1::/64' and subnet['interface'] == 'eth1' and subnet['id'] == 1
        assert subnet['pd-pools'] == [{'prefix': '2001:db8:1::', 'prefix-len': 48, 'delegated-len': 56}]
        assert subnet['reservations'] == [{'duid': '00:03:00:01:02:aa:bb:cc:dd:ee',
                                           'prefixes': ['2001:db8:1:2600::/56']}]
        assert 'pools' not in subnet                                           # no address is given: prefixes only
        assert document['lease-database'] == {'type': 'memfile'}

    def test_without_a_reservation(self):
        text = isp.render_kea_dhcp6('eth1', '2001:db8:0:1::/64', '2001:db8:1::/48', 60)
        subnet, = json.loads(text)['Dhcp6']['subnet6']
        assert 'reservations' not in subnet and subnet['pd-pools'][0]['delegated-len'] == 60

    def test_a_lease_file(self):
        leases = isp.parse_kea_leases(f"{KEA_HEADER}\n{KEA_ROW}\n")
        assert len(leases) == 1 and leases[0]['prefix_len'] == '56' and leases[0]['lease_type'] == '2'
        assert isp.kea_prefix_holder(leases, '391e:7418:d601:6100::/56') == '00:03:00:01:02:40:94:4b:b2:b3'
        assert isp.kea_prefix_holder(leases, '391e:7418:d601:6200::/56') is None
        assert isp.kea_prefix_holder(leases, '391e:7418:d601:6100::/60') is None

    def _row(self, **changes):
        names = KEA_HEADER.split(',')
        row = dict(zip(names, KEA_ROW.split(',')))
        row.update({k: str(v) for k, v in changes.items()})
        return ','.join(row[name] for name in names)

    def test_the_file_is_a_journal(self):
        """A lease written again replaces its row: renewed by another router, then released."""
        other = self._row(duid='00:03:00:01:02:11:22:33:44:55')
        leases = isp.parse_kea_leases(f"{KEA_HEADER}\n{KEA_ROW}\n{other}\n")
        assert len(leases) == 1
        assert isp.kea_prefix_holder(leases, '391e:7418:d601:6100::/56') == '00:03:00:01:02:11:22:33:44:55'
        released = isp.parse_kea_leases(f"{KEA_HEADER}\n{KEA_ROW}\n{self._row(valid_lifetime=0)}\n")
        assert isp.kea_prefix_holder(released, '391e:7418:d601:6100::/56') is None

    def test_what_is_no_delegated_prefix(self):
        for changes in ({'lease_type': 0, 'prefix_len': 128}, {'state': 1}, {'state': 2}, {'valid_lifetime': 0},
                        {'address': 'zzz'}, {'prefix_len': 'x'}):
            leases = isp.parse_kea_leases(f"{KEA_HEADER}\n{self._row(**changes)}\n")
            assert isp.kea_prefix_holder(leases, '391e:7418:d601:6100::/56') is None, changes

    @pytest.mark.parametrize('text', ['', None, 'cat: /var/lib/kea/kea-leases6.csv: No such file\n', KEA_ROW + '\n',
                                      KEA_HEADER + '\n'])
    def test_no_lease(self, text):
        assert isp.parse_kea_leases(text) == []

    def test_the_command_reads_the_header_and_the_last_rows(self, tmp_path):
        leases = tmp_path / 'kea-leases6.csv'
        rows = [self._row(address=f'2001:db8:1:{n:x}00::') for n in range(1, 9)]
        leases.write_text(''.join(f"{line}\n" for line in [KEA_HEADER, *rows]))
        command = isp.kea_leases_cmd(3).replace(isp.KEA_LEASES, str(leases))
        out = sh(command).stdout
        assert out.splitlines()[0] == KEA_HEADER and len(out.splitlines()) == 4
        assert [row['address'] for row in isp.parse_kea_leases(out)] == ['2001:db8:1:600::', '2001:db8:1:700::',
                                                                         '2001:db8:1:800::']
        # the whole of a short file: its header once
        assert sh(isp.kea_leases_cmd(300).replace(isp.KEA_LEASES, str(leases))).stdout.count('address,') == 1
        assert sh(isp.kea_leases_cmd().replace(isp.KEA_LEASES, str(tmp_path / 'missing'))).stdout == ''


class TestRouterOfASubscriber:
    def test_dhcp6c(self):
        text = isp.render_dhcp6c_conf('eth0', 'eth1', 38)
        assert text == ("interface eth0 {\n    send ia-pd 0;\n};\n\n"
                        "id-assoc pd 0 {\n    prefix-interface eth1 {\n        sla-id 38;\n"
                        "        sla-len 8;\n    };\n};\n")
        assert 'sla-len 4;' in isp.render_dhcp6c_conf('eth0', 'eth1', 3, sla_len=4)

    def test_the_interface_of_the_client(self, tmp_path):
        default = tmp_path / 'wide-dhcpv6-client'
        default.write_text('# Defaults for dhcpv6 client\nINTERFACES=""\n')
        command = isp.dhcp6c_interface_cmd('eth0').replace(isp.DHCP6C_DEFAULT, str(default))
        if not sh("sed --version >/dev/null 2>&1 && echo gnu", check=False).stdout.strip():
            command = command.replace('sed -i', "sed -i ''")
        sh(command)
        assert default.read_text() == '# Defaults for dhcpv6 client\nINTERFACES="eth0"\n'

    def test_a_duid(self):
        assert isp.duid_bytes('00:03:00:01:02:f2:7d:d5:d5:8c') == bytes.fromhex('0003000102f27dd5d58c')
        assert isp.duid_bytes('0:3:0:1:2:f2:7d:d5:d5:8c') == bytes.fromhex('0003000102f27dd5d58c')
        for wrong in ('', 'zz:01', '0003000102', '00:03:100'):
            with pytest.raises(ValueError):
                isp.duid_bytes(wrong)

    def test_the_duid_file(self, tmp_path):
        """dhcp6c reads the length on 16 bits in the byte order of the host, then the DUID."""
        path = tmp_path / 'dhcpv6' / 'dhcp6c_duid'
        duid = '00:03:00:01:02:f2:7d:d5:d5:8c'
        assert isp.duid_file_cmd(duid).endswith(f"> {isp.DHCP6C_DUID_FILE}")
        sh(isp.duid_file_cmd(duid, str(path)))
        assert path.read_bytes() == b'\x0a\x00' + isp.duid_bytes(duid)

    def test_the_subnet_of_the_lan(self):
        assert isp.delegated_subnet('2001:db8:1:2600::/56', 0x26) == IPv6Network('2001:db8:1:2626::/64')
        assert isp.delegated_subnet(IPv6Network('2001:db8:1:2600::/56'), 0) == IPv6Network('2001:db8:1:2600::/64')
        assert isp.delegated_subnet('2001:db8:1:2600::/56', 255) == IPv6Network('2001:db8:1:26ff::/64')
        assert isp.delegated_subnet('2001:db8:1:2600::/64', 0) == IPv6Network('2001:db8:1:2600::/64')
        for prefix, number in (('2001:db8:1:2600::/56', 256), ('2001:db8:1:2600::/56', -1),
                               ('2001:db8:1:2600::/64', 1), ('2001:db8:1:2600::/72', 0)):
            with pytest.raises(ValueError):
                isp.delegated_subnet(prefix, number)

    def test_radvd_announces_whatever_prefix_the_interface_holds(self):
        text = isp.render_radvd_delegated('eth1')
        assert text.startswith('interface eth1 {\n    AdvSendAdvert on;') and 'prefix ::/64 {' in text
        assert text.count('{') == text.count('}') == 2


# what the lab added to the DHCPv6 probe: a delegated prefix asked in a SOLICIT

DUID = bytes.fromhex('0003000102535200000001')


def _options(data):
    return list(ipv6_probe._iter_options(data))


def _advertise_pd(prefixes=(('2001:db8:1:2600::', 56, 3000, 4000),), status=None, iaid=1):
    message = bytes([2]) + (0x123456).to_bytes(3, 'big')
    message += ipv6_probe._option(1, DUID) + ipv6_probe._option(2, bytes.fromhex('000100012e4f0000020000000001'))
    ia = struct.pack('!III', iaid, 1000, 2000)
    for prefix, length, preferred, valid in prefixes:
        ia += ipv6_probe._option(26, struct.pack('!IIB', preferred, valid, length)
                                 + socket.inet_pton(socket.AF_INET6, prefix))
    if status is not None:
        ia += ipv6_probe._option(13, struct.pack('!H', status) + b'no prefix available')
    return message + ipv6_probe._option(25, ia)


class TestDelegatedPrefixProbe:
    def test_a_solicit_for_a_prefix(self):
        both = _options(ipv6_probe.build_dhcp6(1, 7, DUID, ia_pd=True, iaid=5)[4:])
        assert [code for code, _ in both].count(3) == 1 and [code for code, _ in both].count(25) == 1
        assert dict(both)[25] == struct.pack('!III', 5, 0, 0)
        alone = [code for code, _ in _options(ipv6_probe.build_dhcp6(1, 7, DUID, ia_na=False, ia_pd=True)[4:])]
        assert 25 in alone and 3 not in alone

    def test_the_solicit_of_before_is_unchanged(self):
        """A lab that asks for no prefix sends the packet it always sent."""
        assert 25 not in [code for code, _ in _options(ipv6_probe.build_dhcp6(1, 7, DUID)[4:])]
        assert ipv6_probe.build_dhcp6(1, 7, DUID) == ipv6_probe.build_dhcp6(1, 7, DUID, ia_na=True, iaid=1, ia_pd=False)

    def test_an_advertise_with_a_prefix(self):
        reply = ipv6_probe.parse_dhcp6(_advertise_pd(), 'fe80::1')
        assert reply['msg_type'] == 'ADVERTISE' and reply['addresses'] == []
        assert reply['prefixes'] == [{'prefix': '2001:db8:1:2600::/56', 'preferred': 3000, 'valid': 4000}]
        assert reply['ia_pd'] == [{'iaid': 1, 't1': 1000, 't2': 2000, 'prefixes': reply['prefixes'],
                                   'status_code': None, 'status_message': None}]

    def test_no_prefix_available(self):
        reply = ipv6_probe.parse_dhcp6(_advertise_pd(prefixes=(), status=6))
        assert reply['prefixes'] == [] and reply['ia_pd'][0]['status_code'] == 6
        assert reply['ia_pd'][0]['status_message'] == 'no prefix available'

    def test_two_prefixes_and_a_short_option(self):
        reply = ipv6_probe.parse_dhcp6(_advertise_pd(prefixes=(('2001:db8:1:2600::', 56, 1, 2),
                                                               ('2001:db8:1:2700::', 56, 3, 4))))
        assert [p['prefix'] for p in reply['prefixes']] == ['2001:db8:1:2600::/56', '2001:db8:1:2700::/56']
        short = bytes([2, 0, 0, 1]) + ipv6_probe._option(25, struct.pack('!II', 1, 2))
        assert ipv6_probe.parse_dhcp6(short)['ia_pd'] == []

    def test_the_query_of_a_spec(self):
        duid = '00:03:00:01:02:53:52:00:00:01'
        assert ipv6.dhcp6_query('dyn', duid=duid) == {'id': 'dyn', 'type': 'solicit', 'duid': duid, 'iaid': 1}
        assert ipv6.dhcp6_query('pd', duid=duid, ia_pd=True, ia_na=False) == {
            'id': 'pd', 'type': 'solicit', 'duid': duid, 'iaid': 1, 'ia_pd': True, 'ia_na': False}
        assert ipv6.dhcp6_query('both', duid=duid, ia_pd=True) == {
            'id': 'both', 'type': 'solicit', 'duid': duid, 'iaid': 1, 'ia_pd': True}
        for options in ({'ia_pd': True}, {'ia_na': False}):
            with pytest.raises(ValueError):
                ipv6.dhcp6_query('info', 'information-request', duid=duid, **options)

    def test_the_prefixes_of_a_reply(self):
        document = {'ra': [], 'dhcp6': {'pd': [
            {'msg_type': 'ADVERTISE', 'src': 'fe80::1', 'addresses': [],
             'prefixes': [{'prefix': '391e:7418:d601::/56', 'preferred': 3000, 'valid': 4000},
                          {'prefix': 'not a prefix'}, 'text', {'prefix': None}]}]}}
        _, replies = ipv6.parse_ipv6_probe(json.dumps(document))
        reply, = replies['pd']
        assert reply.prefixes == [ipv6.Dhcp6Prefix(prefix=IPv6Network('391e:7418:d601::/56'), preferred=3000,
                                                   valid=4000)]
        assert reply.addresses == [] and ipv6.advertised(replies['pd']) == [reply]
        # a reply of a probe without the key (an older probe, a lab that asks for addresses)
        _, replies = ipv6.parse_ipv6_probe(json.dumps({'ra': [], 'dhcp6': {'dyn': [{'msg_type': 'ADVERTISE'}]}}))
        assert replies['dyn'][0].prefixes == []


# ---------------------------------------------------------------------------
# CGNAT: the port blocks
# ---------------------------------------------------------------------------


class TestPortBlocks:
    @pytest.mark.parametrize('block, capacity', [(64, 1008), (128, 504), (256, 252), (512, 126), (1000, 64)])
    def test_the_capacity_of_an_address(self, block, capacity):
        assert isp.cgn_capacity(block) == capacity
        assert isp.cgn_block(capacity, block)[1] <= 65535
        with pytest.raises(ValueError):
            isp.cgn_block(capacity + 1, block)

    def test_a_block(self):
        assert isp.cgn_block(1, 256) == (1024, 1279) and isp.cgn_block(2, 256) == (1280, 1535)
        assert isp.cgn_block(252, 256) == (65280, 65535)
        with pytest.raises(ValueError):
            isp.cgn_block(0, 256)

    @pytest.mark.parametrize('block', [64, 128, 256, 512, 1000])
    def test_every_port_has_one_subscriber(self, block):
        for index in (1, 2, 17, isp.cgn_capacity(block)):
            first, last = isp.cgn_block(index, block)
            assert last - first + 1 == block
            assert isp.cgn_index(first, block) == isp.cgn_index(last, block) == index
            assert isp.cgn_index(first - 1, block) != index and isp.cgn_index(last + 1, block) != index
        assert isp.cgn_index(1023, block) is None and isp.cgn_index(80, block) is None
        assert isp.cgn_index(65536, block) is None

    def test_the_ports_no_block_holds(self):
        assert isp.cgn_capacity(1000) == 64 and isp.cgn_block(64, 1000) == (64024, 65023)
        assert isp.cgn_index(65023, 1000) == 64 and isp.cgn_index(65024, 1000) is None

    def test_the_address_of_a_subscriber(self):
        assert isp.cgn_subscriber('100.64.7.0/24', 31) == IPv4Address('100.64.7.31')
        assert isp.cgn_subscriber(IPv4Network('100.70.0.0/16'), 300) == IPv4Address('100.70.1.44')

    def test_the_ruleset(self):
        text = isp.render_cgnat('100.64.7.0/24', '198.18.4.9/32', 256, 3, 'eth0')
        assert text.startswith('table ip cgnat\ndelete table ip cgnat\ntable ip cgnat {\n')
        assert 'type nat hook postrouting priority srcnat; policy accept;' in text
        assert ('            100.64.7.1 : 198.18.4.9 . 1024-1279,\n'
                '            100.64.7.2 : 198.18.4.9 . 1280-1535,\n'
                '            100.64.7.3 : 198.18.4.9 . 1536-1791\n        }\n') in text
        assert 'oifname "eth0" meta l4proto { tcp, udp } snat ip to ip saddr map {' in text
        # the protocols without ports, after the map
        others = 'oifname "eth0" ip saddr 100.64.7.0/24 snat to 198.18.4.9'
        assert text.index('snat ip to ip saddr map') < text.index(others)
        assert text.count('{') == text.count('}')

    @pytest.mark.parametrize('block, count', [(64, 100), (256, 100), (512, 126), (128, 1)])
    def test_the_generator_writes_the_same_ruleset(self, tmp_path, block, count):
        """The script an operator runs gives, byte for byte, the table the lab renders."""
        out = tmp_path / 'etc' / 'cgnat.nft'
        stand_in(tmp_path, 'nft')
        script = isp.cgnat_generator_script('100.64.7.0/24', '198.18.4.9', block, count, 'eth0', path=str(out))
        (tmp_path / 'plan').write_text(script)
        env = {'PATH': f"{tmp_path}:{os.environ['PATH']}", 'LOG': str(tmp_path / 'nft.log')}
        done = subprocess.run(['sh', str(tmp_path / 'plan')], env=env, capture_output=True, text=True)
        assert done.returncode == 0 and done.stderr == ''
        assert out.read_text() == isp.render_cgnat('100.64.7.0/24', '198.18.4.9', block, count, 'eth0')
        assert (tmp_path / 'nft.log').read_text().split(' ', 1)[1] == f"-f {out}\n"


# ---------------------------------------------------------------------------
# the session log and the abuse reports
# ---------------------------------------------------------------------------

DAY = 1773014400            # 2026-03-09T00:00:00Z


class TestSessionLog:
    def test_a_stamp(self):
        assert isp.stamp(DAY) == '2026-03-09T00:00:00Z'
        assert isp.stamp(DAY + 14 * 3600 + 2 * 60 + 10) == '2026-03-09T14:02:10Z'

    def test_the_stamp_does_not_follow_the_time_zone(self, monkeypatch):
        import time
        monkeypatch.setenv('TZ', 'Asia/Tokyo')
        time.tzset()
        try:
            assert isp.stamp(DAY) == '2026-03-09T00:00:00Z'
        finally:
            monkeypatch.undo()
            time.tzset()

    @pytest.fixture()
    def sessions(self):
        return isp.line_sessions([['kmartin', 31, DAY + 100, DAY + 30000], ['pdubois', 31, DAY + 30300, DAY + 80000],
                                  ['tpetit', 40, DAY + 200, DAY + 86000]])

    def test_the_log(self, sessions):
        lines = isp.render_line_sessions(sessions, '100.64.7.0/24').splitlines()
        assert lines == [
            '2026-03-09T00:01:40Z START login=kmartin ip=100.64.7.31',
            '2026-03-09T00:03:20Z START login=tpetit ip=100.64.7.40',
            '2026-03-09T08:20:00Z STOP  login=kmartin ip=100.64.7.31',
            '2026-03-09T08:25:00Z START login=pdubois ip=100.64.7.31',
            '2026-03-09T22:13:20Z STOP  login=pdubois ip=100.64.7.31',
            '2026-03-09T23:53:20Z STOP  login=tpetit ip=100.64.7.40']

    def test_a_start_and_a_stop_of_the_same_second(self):
        sessions = isp.line_sessions([['b', 5, DAY + 10, DAY + 20], ['a', 5, DAY, DAY + 10]])
        lines = isp.render_line_sessions(sessions, '100.64.7.0/24').splitlines()
        assert [line.split()[1] for line in lines] == ['START', 'START', 'STOP', 'STOP']
        assert 'login=b' in lines[1] and 'login=a' in lines[2]

    def test_who_held_an_address(self, sessions):
        assert isp.session_holder(sessions, 31, DAY + 100) == 'kmartin'
        assert isp.session_holder(sessions, 31, DAY + 29999) == 'kmartin'
        assert isp.session_holder(sessions, 31, DAY + 30000) is None           # between two sessions
        assert isp.session_holder(sessions, 31, DAY + 30300) == 'pdubois'
        assert isp.session_holder(sessions, 31, DAY + 99) is None
        assert isp.session_holder(sessions, 32, DAY + 500) is None

    def test_an_abuse_report(self, sessions):
        first, last = isp.cgn_block(31, 256)
        assert isp.abuse_login(sessions, 256, first, DAY + 5000) == 'kmartin'
        assert isp.abuse_login(sessions, 256, last, DAY + 50000) == 'pdubois'
        assert isp.abuse_login(sessions, 256, last + 1, DAY + 50000) is None   # the block of number 32
        assert isp.abuse_login(sessions, 256, 443, DAY + 5000) is None
        # another block size, another subscriber for the same port
        assert isp.abuse_login(sessions, 128, first, DAY + 5000) is None

    def test_the_draw_of_a_day(self):
        rng = random.Random(7)
        for _ in range(200):
            indexes = sorted(rng.sample(range(2, 101), 10))
            shared = rng.sample(indexes, 3)
            logins = isp.draw_logins(rng, 16)
            rows = isp.draw_line_sessions(rng, logins, indexes, DAY, shared)
            assert rows == sorted(rows, key=lambda r: (r[2], r[1]))
            assert sorted(r[0] for r in rows) == sorted(logins)                # every login once
            for index in indexes:
                held = sorted((r for r in rows if r[1] == index), key=lambda r: r[2])
                assert len(held) == (3 if index in shared else 1)
                assert held[0][2] >= DAY + 60 and held[-1][3] <= DAY + 86400 - 60
                for before, after in zip(held, held[1:]):
                    assert 120 <= after[2] - before[3] < 900                   # a few minutes with nobody
                assert all(stop - start > 3600 for _, _, start, stop in held)

    def test_not_enough_logins(self):
        rng = random.Random(1)
        with pytest.raises(ValueError):
            isp.draw_line_sessions(rng, ['a', 'b', 'c'], [5, 6], DAY, [5])
        with pytest.raises(ValueError):
            isp.draw_line_sessions(rng, ['a', 'a', 'b', 'c'], [5, 6], DAY, [5])

    def test_logins(self):
        rng = random.Random(3)
        for count in (1, 28, 40, 55):
            logins = isp.draw_logins(rng, count)
            assert len(logins) == len(set(logins)) == count
            assert all(name[0] in isp.LOGIN_INITIALS and name[1:] in isp.LOGIN_SURNAMES for name in logins)
        assert len({name[1:] for name in isp.draw_logins(rng, 28)}) == 28      # different surnames while there are


# ---------------------------------------------------------------------------
# the MSS clamp, the server behind a path MTU black hole
# ---------------------------------------------------------------------------


class TestMss:
    def test_the_clamp(self):
        text = isp.render_mss_clamp()
        assert text == ('table inet mss\ndelete table inet mss\ntable inet mss {\n    chain forward {\n'
                        '        type filter hook forward priority mangle; policy accept;\n'
                        '        oifname "ppp0" tcp flags syn tcp option maxseg size set rt mtu\n    }\n}\n')
        assert 'maxseg size set 1452' in isp.render_mss_clamp(mss=1452)
        assert 'oifname "ppp1"' in isp.render_mss_clamp(oif='ppp1')

    @pytest.mark.parametrize('fault, expected', [
        ('clamp_too_high', 'oifname "ppp0" tcp flags syn tcp option maxseg size set 1460'),
        ('wrong_interface', 'oifname "eth0" tcp flags syn tcp option maxseg size set rt mtu'),
        ('wrong_hook', 'type filter hook output priority mangle'),
        ('one_port', 'oifname "ppp0" tcp dport 8000 tcp flags syn tcp option maxseg size set rt mtu')])
    def test_a_clamp_with_a_fault(self, fault, expected):
        text = isp.render_mss_fault(fault)
        assert expected in text and text != isp.render_mss_clamp()
        # one thing differs from the clamp that works
        wrong, right = text.splitlines(), isp.render_mss_clamp().splitlines()
        assert len(wrong) == len(right) and sum(a != b for a, b in zip(wrong, right)) in (1, 2)

    def test_no_clamp_at_all(self):
        assert isp.render_mss_fault('no_clamp') == ''
        assert set(isp.MSS_FAULTS) == {'no_clamp', 'clamp_too_high', 'wrong_interface', 'wrong_hook', 'one_port'}
        with pytest.raises(ValueError):
            isp.render_mss_fault('other')

    def test_the_server(self):
        conf = isp.render_www_nginx()
        assert 'listen 8000; listen [::]:8000; listen 8001; listen [::]:8001;' in conf and 'root /srv/www;' in conf
        hole = isp.render_pmtu_blackhole()
        assert 'icmp type destination-unreachable icmp code frag-needed counter drop' in hole
        assert 'icmpv6 type packet-too-big counter drop' in hole and hole.count('{') == hole.count('}')
        start = isp.www_start_cmd()
        assert syntax_ok(start) and 'head -c 400000 /dev/urandom' in start
        assert 'iperf3 -s -D -p 5201; iperf3 -s -D -p 5202' in start

    def test_the_download(self):
        assert isp.download_cmd('192.0.2.80/24') == ("curl -s -m 8 -o /dev/null -w '%{size_download} %{http_code}' "
                                                     "http://192.0.2.80:8000/big.bin")
        assert isp.download_cmd('2001:db8::50', 8001, ipv6=True).endswith('http://[2001:db8::50]:8001/big.bin')
        assert isp.downloaded('400000 200')
        for output in ('0 000', '399999 200', '400000 404', '400000', '', None, '400000 200 extra'):
            assert not isp.downloaded(output), output
        assert isp.downloaded('1000 200', size=1000)


# ---------------------------------------------------------------------------
# the faults of the troubleshooting part
# ---------------------------------------------------------------------------


class TestFaults:
    def test_a_typo(self):
        assert isp.typo('kmartin') == 'kmartni' and isp.typo('abb') == 'abbb' and isp.typo('a') == 'aa'
        for login in isp.draw_logins(random.Random(5), 40):
            assert isp.typo(login) != login

    def test_the_box(self):
        good = (isp.render_peer('eth0', 'kmartin'), isp.render_secrets([('kmartin', 'right')]))
        assert isp.cpe_fault_files(None, 'eth0', 'eth1', 'kmartin', 'right', 'wrong') == good
        peer, secrets = isp.cpe_fault_files('wrong_password', 'eth0', 'eth1', 'kmartin', 'right', 'wrong')
        assert peer == good[0] and secrets == isp.render_secrets([('kmartin', 'wrong')])
        peer, secrets = isp.cpe_fault_files('wrong_interface', 'eth0', 'eth1', 'kmartin', 'right', 'wrong')
        assert peer.splitlines()[1] == 'eth1' and secrets == good[1]
        peer, secrets = isp.cpe_fault_files('pap_only', 'eth0', 'eth1', 'kmartin', 'right', 'wrong')
        assert peer.splitlines()[-4:] == list(isp.PAP_ONLY_OPTIONS) and secrets == good[1]
        # a login the secrets file has no line for: pppd has no password to answer the challenge with
        peer, secrets = isp.cpe_fault_files('wrong_login', 'eth0', 'eth1', 'kmartin', 'right', 'wrong')
        assert 'user "kmartni"' in peer and secrets == good[1]
        with pytest.raises(ValueError):
            isp.cpe_fault_files('other', 'eth0', 'eth1', 'kmartin', 'right', 'wrong')

    def test_the_entry_of_a_subscriber(self):
        good = isp.radius_fault_entry(None, 'pdubois', 'right', '10.0.0.150/24', 'wrong')
        assert good == 'pdubois\tCleartext-Password := "right"\n\tFramed-IP-Address = 10.0.0.150\n\n'
        entry = isp.radius_fault_entry('wrong_password', 'pdubois', 'right', '10.0.0.150', 'wrong')
        assert 'Cleartext-Password := "wrong"' in entry
        entry = isp.radius_fault_entry('suspended', 'pdubois', 'right', '10.0.0.150', 'wrong')
        assert entry.splitlines()[0] == 'pdubois\tCleartext-Password := "right", Auth-Type := Reject'
        entry = isp.radius_fault_entry('login_typo', 'pdubois', 'right', '10.0.0.150', 'wrong')
        assert entry.startswith('pdubosi\t') and 'Cleartext-Password := "right"' in entry
        entry = isp.radius_fault_entry('hashed_password', 'pdubois', 'right', '10.0.0.150', 'wrong')
        assert f'SHA1-Password := "{hashlib.sha1(b"right").hexdigest()}"' in entry and 'Cleartext' not in entry
        entry = isp.radius_fault_entry('compare_operator', 'pdubois', 'right', '10.0.0.150', 'wrong')
        assert 'Cleartext-Password == "right"' in entry
        with pytest.raises(ValueError):
            isp.radius_fault_entry('other', 'pdubois', 'right', '10.0.0.150', 'wrong')

    def test_an_entry_with_a_plan_or_without_address(self):
        entry = isp.radius_fault_entry(None, 'pdubois', 'right', '10.0.0.150', '', plan='12000/2000')
        assert entry.splitlines()[1:3] == ['\tFramed-IP-Address = 10.0.0.150,', '\tFilter-Id = "12000/2000"']
        bare = isp.radius_fault_entry(None, 'pdubois', 'right', None, '')
        assert bare == 'pdubois\tCleartext-Password := "right"\n\n'

    def test_every_faulty_entry_differs_from_the_right_one(self):
        good = isp.radius_fault_entry(None, 'pdubois', 'right', '10.0.0.150', 'wrong')
        entries = {isp.radius_fault_entry(fault, 'pdubois', 'right', '10.0.0.150', 'wrong')
                   for fault in isp.RADIUS_FAULTS}
        assert len(entries) == len(isp.RADIUS_FAULTS) and good not in entries

    def test_the_cut_of_a_subscriber(self):
        assert isp.bng_fault(None, '10.0.0.151') == ([], {}) == isp.bng_fault('wrong_address', '10.0.0.151')
        commands, files = isp.bng_fault('nft_drop', '10.0.0.151/24')
        assert files == {} and commands[-1] == 'nft add rule inet quarantine forward ip saddr 10.0.0.151 counter drop'
        assert all(syntax_ok(command) for command in commands)
        rule = 'ip rule add from 10.0.0.151/32 prohibit priority 100'
        assert isp.bng_fault('policy_rule', '10.0.0.151') == ([rule], {})
        commands, files = isp.bng_fault('ip_up_script', '10.0.0.151')
        assert commands == [] and list(files) == ['/etc/ppp/ip-up.d/90-suspended']
        with pytest.raises(ValueError):
            isp.bng_fault('other', '10.0.0.151')

    def test_the_script_cuts_one_address(self, tmp_path):
        script = tmp_path / 'suspended'
        script.write_text(isp.render_quarantine_script('10.0.0.151'))
        stand_in(tmp_path, 'tc')
        log = tmp_path / 'tc.log'
        env = {'PATH': f"{tmp_path}:{os.environ['PATH']}", 'LOG': str(log), 'PPP_IFACE': 'ppp4'}
        for remote in ('10.0.0.150', '10.0.0.15'):
            assert subprocess.run(['sh', str(script)], env={**env, 'PPP_REMOTE': remote}).returncode == 0
        assert not log.exists()                                    # the others are served, and the status is 0
        assert subprocess.run(['sh', str(script)], env={**env, 'PPP_REMOTE': '10.0.0.151'}).returncode == 0
        assert log.read_text().split(' ', 1)[1] == 'qdisc replace dev ppp4 root netem loss 100%\n'

    def test_the_repair_undoes_every_cut(self, tmp_path):
        """One command for the three faults a BNG can hold; it never fails."""
        log = tmp_path / 'calls.log'
        for name in ('nft', 'ip', 'rm'):
            stand_in(tmp_path, name, 'echo "$(basename "$0") $*" >> "$LOG"; exit 1')
        env = {'PATH': f"{tmp_path}:{os.environ['PATH']}", 'LOG': str(log)}
        assert sh(isp.bng_fault_clear_cmd('10.0.0.151/24'), env=env).returncode == 0
        assert log.read_text().splitlines() == ['nft delete table inet quarantine',
                                                'ip rule del from 10.0.0.151/32 prohibit priority 100',
                                                'rm -f /etc/ppp/ip-up.d/90-suspended']


# ---------------------------------------------------------------------------
# IPoE: option 82
# ---------------------------------------------------------------------------


class TestOption82:
    def test_the_server(self):
        text = isp.render_dhcpd_option82('10.9.0.0/24', '10.7.0.0/24', '10.7.0.1/32',
                                         [('line-a', 'eth0', '10.7.0.17', IPv4Address('10.7.0.30')),
                                          ('line-b', 'eth1', '10.7.0.33', '10.7.0.46')])
        assert text.splitlines() == [
            'authoritative;', 'default-lease-time 600;', 'max-lease-time 600;',
            'class "line-a" { match if option agent.circuit-id = "eth0"; }',
            'class "line-b" { match if option agent.circuit-id = "eth1"; }',
            'subnet 10.9.0.0 netmask 255.255.255.0 { }',
            'subnet 10.7.0.0 netmask 255.255.255.0 {',
            '    option routers 10.7.0.1;',
            '    pool { allow members of "line-a"; range 10.7.0.17 10.7.0.30; }',
            '    pool { allow members of "line-b"; range 10.7.0.33 10.7.0.46; }',
            '}']

    def test_the_relay(self):
        command = isp.dhcrelay_option82_cmd('10.9.0.1/24', ['eth0', 'eth1'], 'eth2')
        assert command == 'dhcrelay -a -i eth0 -i eth1 -i eth2 10.9.0.1'


def test_the_shell_of_the_tests_is_there():
    assert shutil.which('sh')
