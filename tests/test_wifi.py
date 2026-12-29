"""lib/wifi.py: the files of an access point and of a client, their readers, what the hidden clients say.  The documents of
the probe are those of a real run (tests/mock_data/wifi/clients.json, profiles.json)."""
import base64
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import wifi  # noqa: E402
import wifi_probe  # noqa: E402

MOCK = _REPO / 'tests' / 'mock_data' / 'wifi'
MAC = '02:5a:10:20:30:40'


class TestTheRadios:
    def test_a_radio(self):
        assert wifi.radio('wlan0', MAC, 'eth0') == {'name': 'wlan0', 'mac': MAC, 'air': 'eth0'}
        assert wifi.radio('wlan0', MAC, 'eth0', power=-70, hears={MAC[:-1] + '1': -72}) == {
            'name': 'wlan0', 'mac': MAC, 'air': 'eth0', 'power': -70, 'hears': {MAC[:-1] + '1': -72}}

    @pytest.mark.parametrize('mac', ['', '00:5a:10:20:30:40', '02:5A:10:20:30:40', '02:5a:10:20:30', MAC + ':50'])
    def test_an_address_the_driver_would_not_keep(self, mac):
        with pytest.raises(ValueError):
            wifi.radio('wlan0', mac, 'eth0')

    def test_the_script_holds_the_program_and_its_radios(self):
        script = wifi.air_script([wifi.radio('wlan0', MAC, 'eth0')])
        written = [base64.b64decode(word).decode() for word in re.findall(r'^echo (\S+) \| base64 -d', script, re.M)]
        assert wifi.air_source() in written
        assert any(json.loads(text)['radios'][0]['mac'] == MAC for text in written if text.startswith('{'))

    @pytest.mark.parametrize('channel, frequency', [(1, 2412), (6, 2437), (11, 2462), (13, 2472)])
    def test_the_frequency_of_a_channel(self, channel, frequency):
        assert wifi.channel_frequency(channel) == frequency

    @pytest.mark.parametrize('channel', [0, 14, 36])
    def test_a_channel_of_another_band(self, channel):
        with pytest.raises(ValueError):
            wifi.channel_frequency(channel)


class TestTheFiles:
    def test_an_access_point_with_two_networks(self):
        text = wifi.render_hostapd('wlan0', 6, [[('ssid', 'cafe'), ('wpa', 2)], [('ssid', 'visitors'), ('ap_isolate', 1)]])
        assert text.index('ssid=cafe') < text.index('bss=wlan0_1') < text.index('ssid=visitors')
        first, second = wifi.parse_hostapd(text)
        assert (first['channel'], first['country_code'], first['ieee80211d'], first['ssid'], first['wpa']) == ('6', 'FR', '1', 'cafe', '2')
        assert second == {'interface': 'wlan0_1', 'ssid': 'visitors', 'ap_isolate': '1'}

    def test_an_access_point_without_network(self):
        assert 'ssid' not in wifi.parse_hostapd(wifi.render_hostapd('wlan0', 6, []))[0]

    def test_a_file_written_by_hand(self):
        networks = wifi.parse_hostapd('# mine\n\n  interface=wlan0\nssid=a\nssid=b = c # d\nnonsense\nbss=other\nssid=second\n')
        assert networks == [{'interface': 'wlan0', 'ssid': 'b = c # d'}, {'interface': 'other', 'ssid': 'second'}]
        assert wifi.network_named(networks, 'second')['interface'] == 'other'
        assert wifi.network_named(networks, 'b') == {}

    @pytest.mark.parametrize('text', ['', None, '# nothing\n'])
    def test_no_access_point(self, text):
        assert wifi.parse_hostapd(text) == []

    def test_a_client(self):
        network = [('ssid', 'cafe'), ('key_mgmt', 'SAE'), ('sae_password', 'four little words'), ('ieee80211w', 2)]
        text = wifi.render_supplicant([network])
        assert '\tssid="cafe"\n' in text and '\tkey_mgmt=SAE\n' in text and '\tieee80211w=2\n' in text
        assert wifi.parse_supplicant(text) == [{'ssid': 'cafe', 'key_mgmt': 'SAE', 'sae_password': 'four little words', 'ieee80211w': '2'}]

    def test_a_client_file_written_by_hand(self):
        text = '''ctrl_interface=DIR=/run/wpa_supplicant
network = {
  ssid = "a#b"   # the hall
  key_mgmt=WPA-PSK FT-PSK # both
  #psk="old"
}
network={
ssid="off"
disabled=1
}
network={
ssid="never closed"
'''
        assert wifi.parse_supplicant(text) == [{'ssid': 'a#b', 'key_mgmt': 'WPA-PSK FT-PSK'}]
        assert wifi.key_management(wifi.parse_supplicant(text)[0]) == {'WPA-PSK', 'FT-PSK'}

    def test_a_client_in_its_network(self):
        status = {'wpa_state': 'COMPLETED', 'ssid': 'cafe', 'key_mgmt': 'SAE'}
        assert wifi.associated(status, 'cafe') and wifi.associated(status, 'cafe', 'SAE') and wifi.associated(status, 'cafe', ['SAE', 'WPA2-PSK'])
        assert not wifi.associated(status, 'cafe', 'WPA2-PSK')
        assert not wifi.associated(status, 'campus') and not wifi.associated({**status, 'wpa_state': 'SCANNING'}, 'cafe')
        assert not wifi.associated({}, 'cafe')


class TestTheHiddenClients:
    NETWORK = [('ssid', 'cafe'), ('key_mgmt', 'WPA-PSK'), ('psk', "it's four words")]

    def test_the_command(self):
        one = wifi.client('one', 'wlan1', self.NETWORK, ['10.1.0.9/24'], {'ap': '10.1.0.1'}, wait=6, roam=MAC)
        program, action, spec = shlex.split(wifi.clients_cmd([one], wait=9))
        assert (program, action) == (wifi.PROBE_PATH, 'clients')
        assert json.loads(base64.b64decode(spec)) == {'wait': 9, 'clients': [{
            'name': 'one', 'radio': 'wlan1', 'ssid': 'cafe', 'conf': wifi.render_network(self.NETWORK), 'addresses': ['10.1.0.9/24'],
            'ping': {'ap': '10.1.0.1'}, 'wait': 6, 'roam': MAC}]}

    def test_two_clients_on_one_radio(self):
        with pytest.raises(ValueError):
            wifi.clients_cmd([wifi.client('one', 'wlan1', self.NETWORK), wifi.client('two', 'wlan1', self.NETWORK)])

    @pytest.mark.parametrize('text', ['', None, 'Traceback', '{', '[]', '{"error": "x"}', '{"clients": null}'])
    def test_a_machine_that_did_not_answer(self, text):
        found = wifi.Clients(text)
        assert not (found.got_in('one') or found.refused('one') or found.reaches('one', 'ap') or found.silent('one', 'ap') or found.moved('one'))
        assert found.announced('one', 'cafe') == set() and found.status('one') == {}

    @staticmethod
    def clients(**clients):
        return wifi.Clients('noise\n' + json.dumps({'clients': clients}) + '\n')

    def test_a_client_that_moved(self):
        there = {'in': True, 'roam': {'there': True, 'fast': False}, 'ping_after': {'door': 5}}
        found = self.clients(slow=there, fast={**there, 'roam': {'there': True, 'fast': True}}, stuck={**there, 'ping_after': {'door': 0}},
                             stayed={**there, 'roam': {'there': False, 'fast': True}}, none={'in': True})
        assert [found.moved(name) for name in ('slow', 'fast', 'stuck', 'stayed', 'none')] == [True, True, False, False, False]
        assert [found.moved(name, fast=True) for name in ('slow', 'fast')] == [False, True]

    def test_silence_is_not_absence(self):
        found = self.clients(inside={'in': True, 'ping': {'other': 0, 'gw': 5, 'far': 2}}, outside={'in': False, 'ping': {}})
        assert found.silent('inside', 'other') and found.reaches('inside', 'gw')
        assert not found.silent('inside', 'far') and not found.reaches('inside', 'far')         # neither one nor the other
        assert not found.silent('inside', 'unknown') and not found.silent('outside', 'other')

    def test_a_real_run(self):
        """Six access points and eleven clients (User Mode Linux guests, 2026-12-29)."""
        found = wifi.Clients(json.dumps(json.loads((MOCK / 'clients.json').read_text())))
        assert found.got_in('sae', 'SAE') and found.status('sae')['pmf'] == '2' and found.reaches('sae', 'gw')
        assert found.got_in('wpa2 legacy', 'WPA2-PSK') and found.got_in('sae legacy', 'SAE') and found.status('sae legacy')['pmf'] == '1'
        assert found.got_in('corp ok', 'WPA2/IEEE 802.1X/EAP') and found.refused('corp name')
        assert found['nowhere']['reason'] == 'NOT_HEARD' and not found.refused('nowhere')
        assert not found.got_in('wpa2 on main') and not found.got_in('rsn on old') and not found.got_in('sae wrong')
        assert found.announced('tkip', 'old') == {'WPA-PSK-TKIP', 'ESS'}
        assert found.announced('tkip', 'legacy') == {'WPA2-PSK+SAE-CCMP', 'ESS'} and found.announced('tkip', 'open') == {'ESS'}


class TestAClientThatWaits:
    """wifi_probe.Client.get_in, with a clock and a radio of its own: *scans* = what each scan hears, one every 2 s."""

    @pytest.fixture
    def waits(self, monkeypatch):
        def run(scans, wait=20, own=None, log=(), completed=None):
            clock = {'now': 0.0}
            monkeypatch.setattr(wifi_probe.time, 'monotonic', lambda: clock['now'])
            monkeypatch.setattr(wifi_probe.time, 'sleep', lambda nap: clock.update(now=clock['now'] + nap))
            one = wifi_probe.Client({'name': 'one', 'radio': 'wlan1', 'ssid': 'corp', 'conf': '', **({} if own is None else {'wait': own})})
            one.process = SimpleNamespace(poll=lambda: None)
            asked = []

            def done():
                return min(int(clock['now'] / 2), len(scans))

            def cli(*args):
                asked.append(args)
                if args == ('status',):
                    return 'wpa_state=COMPLETED\n' if completed is not None and clock['now'] >= completed else 'wpa_state=SCANNING\n'
                heard = scans[done() - 1] if args == ('scan_results',) and done() else []
                return 'bssid / frequency\n' + ''.join(f'02:00:00:00:00:0{i}\t2412\t-42\t[ESS]\t{ssid}\n' for i, ssid in enumerate(heard))
            monkeypatch.setattr(one, 'cli', cli)
            monkeypatch.setattr(one, 'lines', lambda: ['Scan completed in 1.9 seconds'] * done() + [line for at, line in log if clock['now'] >= at])
            one.get_in(wait)
            one.look()
            return one, clock['now'], asked
        return run

    def test_a_scan_that_misses_the_network_is_not_the_end(self, waits):
        one, now, asked = waits([[], ['other'], ['corp']] + [['corp']] * 9, completed=6.5)
        assert one.result['in'] and one.result['reason'] == '' and now < 7 and ('scan_interval', '1') in asked

    def test_a_network_that_is_not_there(self, waits):
        one, now, _ = waits([['other']] * 10)
        assert not one.result['in'] and one.result['reason'] == 'NOT_HEARD' and now == pytest.approx(2 * wifi_probe.SCANS, abs=0.3)

    def test_the_short_wait_begins_when_the_network_is_heard(self, waits):
        one, now, _ = waits([[], [], ['corp']] + [['corp']] * 9, own=6)
        assert one.result['reason'] == 'NOT_IN' and now == pytest.approx(12, abs=0.4)

    def test_a_radio_without_any_scan(self, waits):
        one, now, _ = waits([])
        assert one.result['reason'] == 'NOT_HEARD' and now == pytest.approx(20, abs=0.3)

    def test_a_refusal_ends_it(self, waits):
        one, now, _ = waits([['corp']] * 10, log=[(3, 'wlan1: CTRL-EVENT-SSID-TEMP-DISABLED id=0 reason=WRONG_KEY')])
        assert one.result['reason'] == 'WRONG_KEY' and now < 3.3

    def test_what_one_scan_missed_is_kept(self, waits):
        one, _now, _ = waits([['corp'], []], own=6)
        assert [row[4] for row in one.result['scan']] == ['corp']


class TestTheProfileOfAClient:
    def command(self):
        return wifi.profile_cmd('/etc/wpa_supplicant/x.conf', 'corp', 'ada', 'pw', {'right': ('CA', 'CERT', 'KEY')})

    def test_the_program_comes_with_its_command(self):
        python, isolated, option, start, action, spec = shlex.split(self.command())
        assert (python, isolated, option, action) == ('python3', '-I', '-c', 'profile')
        assert base64.b64decode(re.search(r"b64decode\('(\S+?)'\)", start).group(1)).decode() == wifi.probe_source()
        assert json.loads(base64.b64decode(spec))['servers'] == [{'name': 'right', 'ca': 'CA', 'cert': 'CERT', 'key': 'KEY'}]

    def test_it_starts(self):
        """Here there is neither radio nor hostapd: the program says so in its document, or with its usage."""
        python, *rest = shlex.split(self.command())
        done = subprocess.run([sys.executable, *rest[:3], 'nothing'], capture_output=True, text=True, timeout=30)
        assert done.returncode != 0 and 'SyntaxError' not in done.stderr and 'NameError' not in done.stderr

    def test_real_runs(self):
        good, loose = (wifi.Profile(json.dumps(run)) for run in json.loads((MOCK / 'profiles.json').read_text()))
        assert good.accepts('right') and good.refuses('stranger') and good.refuses('other name')
        assert all(loose.accepts(name) and not loose.refuses(name) for name in ('right', 'stranger', 'other name'))

    @pytest.mark.parametrize('text', ['', None, '{"servers": {}}'])
    def test_no_answer_is_no_refusal(self, text):
        assert not wifi.Profile(text).refuses('stranger') and not wifi.Profile(text).accepts('right')


class TestTheTrunk:
    def test_the_names(self):
        command = wifi.trunk_cmd('eth1')
        assert subprocess.run(['bash', '-n', '-c', command]).returncode == 0
        assert command.startswith('[ -e /sys/class/net/t-eth1 ] ||')            # a second time does nothing

    @pytest.mark.parametrize('interface', ['wlan0', 'eth4', 'eth1; true', ''])
    def test_another_interface(self, interface):
        with pytest.raises(ValueError):
            wifi.trunk_cmd(interface)
