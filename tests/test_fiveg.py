"""lib/fiveg.py and lib/fiveg_probe.py: the values an instance draws, the Open5GS and UERANSIM files (read back
with a YAML parser), the subscriber documents, the shell commands (checked by ``sh -n`` and run against
stand-ins of ``nr-cli``, ``ping`` and ``curl``), the parsers on the outputs captured live with Open5GS 2.8.0
and UERANSIM 3.4.0 (tests/mock_data/5g-core/: an untouched project, one after ``final``, one per solve
state), and the probe's own helpers (the route tables of its phones, its report)."""
import json
import os
import random
import subprocess
import sys
import threading
from ipaddress import IPv4Interface
from pathlib import Path

import pytest
import yaml

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import fiveg  # noqa: E402
import fiveg_probe  # noqa: E402

MOCK = _REPO / 'tests' / 'mock_data' / '5g-core'


def _captured(kind):
    return json.loads((MOCK / f'{kind}.json').read_text())


def _output(kind, machine, start, step=1):
    """``(stdout, exit code)`` of the first command of *machine* that starts with (or contains) *start*."""
    for command, (out, code) in _captured(kind)['outputs'][f"{machine} {step}"].items():
        if command.startswith(start) or start in command:
            return out, code
    raise KeyError(start)


def _data(kind):
    return json.loads(_captured(kind)['data'])['data']


def _ip(data, name):
    return data['ips'][name].split('/')[0]


def _sh_syntax_ok(command):
    return subprocess.run(['sh', '-n', '-c', command], capture_output=True).returncode == 0


def _stub(tmp_path, name, script):
    """An executable stand-in of a program, first in the PATH of ``_run()``."""
    directory = tmp_path / 'bin'
    directory.mkdir(exist_ok=True)
    path = directory / name
    path.write_text("#!/bin/sh\n" + script)
    path.chmod(0o755)
    return path


def _run(tmp_path, command, timeout=30):
    env = dict(os.environ, PATH=f"{tmp_path / 'bin'}:{os.environ['PATH']}")
    return subprocess.run(['sh', '-c', command], capture_output=True, text=True, timeout=timeout, env=env,
                          cwd=tmp_path)


# ---------------------------------------------------------------------------
# values an instance draws
# ---------------------------------------------------------------------------


class TestDraws:
    def test_a_plmn_is_a_test_network_and_never_the_shipped_one(self):
        random.seed(1)
        used = []
        for _ in range(150):
            plmn = fiveg.random_plmn(used)
            assert plmn[0] in ('001', '999') and len(plmn[1]) == 2 and plmn[1].isdigit()
            assert plmn != fiveg.DEFAULT_PLMN and plmn not in used
            used.append(plmn)

    def test_an_imsi_has_fifteen_digits_and_starts_with_its_plmn(self):
        random.seed(2)
        used = set()
        for _ in range(200):
            imsi = fiveg.random_imsi('001', '07', used)
            assert len(imsi) == 15 and imsi.isdigit() and imsi.startswith('00107') and imsi not in used
            used.add(imsi)

    def test_a_slice_differentiator_avoids_the_values_with_a_meaning(self):
        random.seed(3)
        used = []
        for _ in range(300):
            sd = fiveg.random_sd(used)
            assert len(sd) == 6 and sd == sd.lower() and int(sd, 16) >= 0
            assert sd not in ('ffffff', '000000', '000001', '000002') and sd not in used
            used.append(sd)

    def test_a_cell_identity_gives_its_gnb_id_and_its_name(self):
        random.seed(4)
        used = []
        for _ in range(200):
            nci = fiveg.random_nci(used)
            assert nci.startswith('0x') and len(nci) == 11 and int(nci, 16) < 1 << 36
            gnb = fiveg.gnb_id(nci)
            assert 0x1000 <= gnb <= 0xFFFF and gnb not in used
            assert int(nci, 16) & 0xF, "the cell of the gNB is never the cell 0"
            used.append(gnb)
        # the names measured live: nci 0x0000acad1 of the PLMN 999/56 is the gNB 44205
        assert fiveg.gnb_id('0x0000acad1') == 44205
        assert fiveg.gnb_name('999', '56', '0x0000acad1') == 'UERANSIM-gnb-999-56-44205'
        assert fiveg.gnb_name('001', '07', '0x0000acad1') == 'UERANSIM-gnb-1-7-44205'
        assert fiveg.ue_name('999700000000001') == 'imsi-999700000000001'

    def test_opc_of_the_3gpp_test_set(self):
        # TS 35.207, test set 1
        assert fiveg.opc_from_op('465B5CE8B199B49FAA5F0A2EE238A6BC',
                                 'CDC202D5123E20F62B6D676AC72CB318') == 'CD63CB71954A9F4E48A5994E37A02BAF'

    def test_home_network_key_of_the_rfc(self):
        # RFC 7748, section 6.1
        private = '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'
        pem, public = fiveg.home_network_key(private)
        assert public == '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a'
        assert pem.startswith('-----BEGIN PRIVATE KEY-----') and pem.endswith('-----END PRIVATE KEY-----\n')
        from cryptography.hazmat.primitives import serialization
        key = serialization.load_pem_private_key(pem.encode(), None)
        raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
        assert raw.hex() == private

    def test_names_of_units_and_files(self):
        assert fiveg.unit('smf') == 'open5gs-smfd' and fiveg.unit('smf', 'smf') == 'open5gs-smfd'
        assert fiveg.unit('smf', 'smf4') == 'open5gs-smfd-smf4'
        assert fiveg.config_path('upf') == '/etc/open5gs/upf.yaml'
        assert fiveg.log_path('smf4') == '/var/log/open5gs/smf4.log'


# ---------------------------------------------------------------------------
# the YAML writer
# ---------------------------------------------------------------------------


class TestYaml:
    DOC = {'logger': {'file': {'path': '/var/log/open5gs/amf.log'}}, 'empty': {}, 'none': [],
           'amf': {'ngap': {'server': [{'address': '127.0.0.5'}, {'address': '10.0.0.1', 'port': 38412}]},
                   'tai': [{'plmn_id': {'mcc': '999', 'mnc': '70'}, 'tac': [1, 2]}],
                   'name': 'a name', 'flag': True, 'nothing': None, 'order': ['NIA2', 'NIA1']}}

    def test_a_document_reads_back(self):
        back = yaml.safe_load(fiveg.to_yaml(self.DOC, quote=True))
        assert back == self.DOC

    def test_open5gs_style_leaves_digits_bare(self):
        text = fiveg.to_yaml({'plmn_id': {'mcc': '001', 'mnc': '07'}, 'sd': '00a1b2', 'uri': 'http://10.0.0.1:7777',
                              'text': 'two words', 'word': 'true', 'hash': 'a#b'})
        assert 'mcc: 001\n' in text and 'mnc: 07\n' in text and 'sd: 00a1b2\n' in text
        assert 'uri: http://10.0.0.1:7777\n' in text
        assert "text: 'two words'\n" in text and "word: 'true'\n" in text and "hash: 'a#b'\n" in text

    def test_ueransim_style_quotes_every_string(self):
        text = fiveg.to_yaml({'mcc': '001', 'tac': 7, 'list': ['a', 'b']}, quote=True)
        assert text == "mcc: '001'\ntac: 7\nlist:\n  - 'a'\n  - 'b'\n"

    def test_a_quote_inside_a_string(self):
        assert yaml.safe_load(fiveg.to_yaml({'k': "it's"}, quote=True)) == {'k': "it's"}

    def test_lists_of_dicts_are_indented_under_their_dash(self):
        text = fiveg.to_yaml({'server': [{'address': '10.0.0.1', 'port': 7777}]})
        assert text == "server:\n  - address: 10.0.0.1\n    port: 7777\n"


# ---------------------------------------------------------------------------
# the Open5GS files
# ---------------------------------------------------------------------------


def _load(doc):
    """An Open5GS document as Open5GS reads it: every scalar a text."""
    return yaml.load(fiveg.to_yaml(doc), Loader=yaml.BaseLoader)


class TestOpen5gsFiles:
    def test_the_pools_of_every_function_are_small(self):
        """1024 as shipped: with it a core of the lab takes several times the memory."""
        files = fiveg.core_files('999', '11', [7], ['10.0.0.5'], [(1, None)],
                                 [dict(sessions=[('10.9.0.0/24', '10.9.0.1', 'web')], upfs=[('127.0.0.7', ())])],
                                 upf=dict(sessions=[('10.9.0.0/24', '10.9.0.1', 'web')], gtpu_address='10.0.1.7'))
        documents = {path: yaml.safe_load(text) for path, text in files.items()
                     if path.startswith(fiveg.OPEN5GS_DIR) and path.endswith('.yaml')}
        assert len(documents) == 11
        assert {document['global']['max']['ue'] for document in documents.values()} == {64} and fiveg.MAX_UE == 64

    def test_amf(self):
        doc = _load(fiveg.amf_config('001', '07', [5, 9], ['10.1.0.5'], [(1, None), (1, 'A61DEE')],
                                     amf_name='amf-lyon'))['amf']
        assert doc['ngap']['server'] == [{'address': '10.1.0.5'}]
        assert doc['guami'][0]['plmn_id'] == {'mcc': '001', 'mnc': '07'}
        assert doc['tai'] == [{'plmn_id': {'mcc': '001', 'mnc': '07'}, 'tac': ['5', '9']}]
        assert doc['plmn_support'][0]['s_nssai'] == [{'sst': '1'}, {'sst': '1', 'sd': 'a61dee'}]
        assert doc['amf_name'] == 'amf-lyon'
        assert doc['sbi']['client'] == {'scp': [{'uri': 'http://127.0.0.200:7777'}]}
        assert doc['metrics']['server'] == [{'address': '127.0.0.5', 'port': '9090'}]

    def test_amf_with_one_tac_writes_a_number(self):
        assert fiveg.amf_config('001', '07', [5], ['10.1.0.5'])['amf']['tai'][0]['tac'] == 5

    def test_smf(self):
        doc = _load(fiveg.smf_config([('10.46.0.0/24', '10.46.0.1', 'cameras')], [('10.2.0.7', [])],
                                     info=[(1, '00A1B2', ['cameras'])], sbi_address='10.3.0.4',
                                     pfcp_address='10.2.0.4', scp_uri='http://10.3.0.200:7777',
                                     dns=['192.0.2.53'], max_ue=1024))
        assert doc['global'] == {'max': {'ue': '1024'}}
        smf = doc['smf']
        assert smf['sbi'] == {'server': [{'address': '10.3.0.4', 'port': '7777'}],
                              'client': {'scp': [{'uri': 'http://10.3.0.200:7777'}]}}
        assert smf['pfcp'] == {'server': [{'address': '10.2.0.4'}], 'client': {'upf': [{'address': '10.2.0.7'}]}}
        assert smf['gtpu'] == {'server': [{'address': '127.0.0.4'}]}
        assert smf['session'] == [{'subnet': '10.46.0.0/24', 'gateway': '10.46.0.1', 'dnn': 'cameras'}]
        assert smf['info'] == [{'s_nssai': [{'sst': '1', 'sd': '00a1b2', 'dnn': ['cameras']}]}]
        assert smf['dns'] == ['192.0.2.53'] and smf['mtu'] == '1400'

    def test_smf_without_info_and_with_a_upf_per_dnn(self):
        smf = fiveg.smf_config([('10.46.0.0/24', '10.46.0.1', '')], [('10.2.0.7', ['web', 'voice'])])['smf']
        assert 'info' not in smf
        assert smf['pfcp']['client']['upf'] == [{'address': '10.2.0.7', 'dnn': ['web', 'voice']}]
        assert smf['session'] == [{'subnet': '10.46.0.0/24', 'gateway': '10.46.0.1'}]
        assert smf['sbi']['server'] == [{'address': '127.0.0.4', 'port': 7777}]

    def test_a_pool_with_a_range_for_what_the_smf_hands_out(self):
        entries = fiveg.session_entries([('10.46.0.0/24', '10.46.0.1', 'web', '10.46.0.2-10.46.0.99'),
                                         ('10.47.0.0/24', '10.47.0.1', 'voice')])
        assert entries == [{'subnet': '10.46.0.0/24', 'gateway': '10.46.0.1', 'dnn': 'web',
                            'range': ['10.46.0.2-10.46.0.99']},
                           {'subnet': '10.47.0.0/24', 'gateway': '10.47.0.1', 'dnn': 'voice'}]

    def test_upf(self):
        upf = fiveg.upf_config([('10.46.0.0/24', '10.46.0.1', 'web')], '10.4.0.7', pfcp_address='10.2.0.7')['upf']
        assert upf['pfcp'] == {'server': [{'address': '10.2.0.7'}]}
        assert upf['gtpu'] == {'server': [{'address': '10.4.0.7'}]}
        assert upf['session'] == [{'subnet': '10.46.0.0/24', 'gateway': '10.46.0.1', 'dnn': 'web'}]

    def test_udm_and_nssf(self):
        udm = fiveg.udm_config([(4, 1, '/etc/open5gs/hnet/a.key')])['udm']
        assert udm['hnet'] == [{'id': 4, 'scheme': 1, 'key': '/etc/open5gs/hnet/a.key'}]
        nsi = fiveg.nssf_config([(1, None), (1, '00a1b2')])['nssf']['sbi']['client']['nsi']
        assert [entry['s_nssai'] for entry in nsi] == [{'sst': 1}, {'sst': 1, 'sd': '00a1b2'}]

    def test_the_tun_device_belongs_to_the_user_of_the_upf(self):
        assert fiveg.tun_netdev() == "[NetDev]\nName=ogstun\nKind=tun\n\n[Tun]\nUser=open5gs\nGroup=open5gs\n"
        network = fiveg.tun_network(['10.46.0.1/24', '10.47.0.1/24'])
        assert '[Match]\nName=ogstun\n' in network
        assert 'Address=10.46.0.1/24\nAddress=10.47.0.1/24\n' in network
        assert fiveg.gateway_interface('10.46.0.0/24', '10.46.0.1') == '10.46.0.1/24'

    def test_a_whole_core(self):
        pools = [('10.46.0.0/24', '10.46.0.1', 'web')]
        smfs = [dict(sessions=[(*pools[0], '10.46.0.2-10.46.0.99')], upfs=[('127.0.0.7', [])]),
                dict(name='smf4', address='127.0.0.24', sessions=[('10.48.0.0/24', '10.48.0.1', 'iot')],
                     upfs=[('10.2.0.7', ['iot'])], pfcp_address='10.2.0.4')]
        files = fiveg.core_files('999', '07', [5], ['10.1.0.5'], [(1, None)], smfs=smfs,
                                 upf=dict(sessions=pools, gtpu_address='10.1.0.5'), database='10.9.0.2',
                                 scp_addresses=['10.3.0.200'])
        for function in ('nrf', 'scp', 'amf', 'ausf', 'udm', 'udr', 'pcf', 'nssf', 'bsf', 'smf', 'smf4', 'upf'):
            doc = yaml.load(files[f'/etc/open5gs/{function}.yaml'], Loader=yaml.BaseLoader)
            assert doc['logger']['file']['path'] == f'/var/log/open5gs/{function}.log'
        loaded = {name: yaml.load(text, Loader=yaml.BaseLoader) for name, text in files.items()
                  if name.endswith('.yaml')}
        assert loaded['/etc/open5gs/udr.yaml']['db_uri'] == 'mongodb://10.9.0.2/open5gs'
        assert loaded['/etc/open5gs/pcf.yaml']['db_uri'] == 'mongodb://10.9.0.2/open5gs'
        assert [s['address'] for s in loaded['/etc/open5gs/scp.yaml']['scp']['sbi']['server']] == [
            '127.0.0.200', '10.3.0.200']
        assert [s['address'] for s in loaded['/etc/open5gs/amf.yaml']['amf']['ngap']['server']] == [
            '127.0.0.5', '10.1.0.5']
        assert loaded['/etc/open5gs/smf.yaml']['smf']['session'][0]['range'] == ['10.46.0.2-10.46.0.99']
        assert loaded['/etc/open5gs/smf4.yaml']['smf']['metrics']['server'][0]['address'] == '127.0.0.24'
        unit = files['/etc/systemd/system/open5gs-smfd-smf4.service']
        assert 'ExecStart=/usr/bin/open5gs-smfd -c /etc/open5gs/smf4.yaml\n' in unit and 'User=open5gs\n' in unit
        assert '/etc/systemd/system/open5gs-smfd.service' not in files
        assert 'Address=10.46.0.1/24\n' in files[fiveg.TUN_NETWORK] and fiveg.TUN_NETDEV in files
        assert fiveg.core_units(smfs, upf=True, database=False) == [
            'open5gs-nrfd', 'open5gs-scpd', 'open5gs-upfd', 'open5gs-udrd', 'open5gs-udmd', 'open5gs-ausfd',
            'open5gs-pcfd', 'open5gs-nssfd', 'open5gs-bsfd', 'open5gs-smfd', 'open5gs-smfd-smf4', 'open5gs-amfd']

    def test_a_core_without_user_plane(self):
        files = fiveg.core_files('999', '07', [5], ['10.1.0.5'], [(1, None)],
                                 smfs=[dict(sessions=[('10.46.0.0/24', '10.46.0.1', 'web')],
                                            upfs=[('10.2.0.7', [])])])
        assert '/etc/open5gs/upf.yaml' not in files and fiveg.TUN_NETDEV not in files
        assert fiveg.core_units([{}], upf=False, database=True)[:3] == ['mongod', 'open5gs-nrfd', 'open5gs-scpd']

    def test_mongod_listens_where_it_is_told(self):
        conf = yaml.safe_load(fiveg.mongod_conf(['127.0.0.1', '10.9.0.2']))
        assert conf['net'] == {'port': 27017, 'bindIp': '127.0.0.1,10.9.0.2'}
        assert conf['storage']['wiredTiger']['engineConfig']['cacheSizeGB'] == 0.25


# ---------------------------------------------------------------------------
# the UERANSIM files
# ---------------------------------------------------------------------------


class TestUeransimFiles:
    def test_gnb(self):
        text = fiveg.gnb_config('001', '07', '0x0000acad1', 1291, '10.5.0.2', '10.1.0.2', '10.4.0.2', ['10.1.0.5'],
                                [(1, None), (1, 'a61dee')])
        doc = yaml.safe_load(text)
        assert doc['mcc'] == '001' and doc['mnc'] == '07' and doc['tac'] == 1291
        assert (doc['linkIp'], doc['ngapIp'], doc['gtpIp']) == ('10.5.0.2', '10.1.0.2', '10.4.0.2')
        assert doc['amfConfigs'] == [{'address': '10.1.0.5', 'port': 38412}]
        assert doc['slices'] == [{'sst': 1}, {'sst': 1, 'sd': 0xa61dee}]
        assert "nci: '0x0000acad1'" in text and 'linkIp: 10.5.0.2\n' in text and 'sd: 0xa61dee\n' in text

    def test_ue(self):
        text = fiveg.ue_config('001070000000001', '001', '07', 'A' * 32, 'B' * 32, ['10.5.0.2'],
                               [('web', 1, None), ('voice', 1, 'A61DEE')], op_type='OP')
        doc = yaml.safe_load(text)
        assert doc['supi'] == 'imsi-001070000000001' and doc['key'] == 'A' * 32 and doc['op'] == 'B' * 32
        assert doc['opType'] == 'OP' and doc['gnbSearchList'] == ['10.5.0.2']
        assert doc['sessions'] == [{'type': 'IPv4', 'apn': 'web', 'slice': {'sst': 1}},
                                   {'type': 'IPv4', 'apn': 'voice', 'slice': {'sst': 1, 'sd': 0xa61dee}}]
        assert doc['configured-nssai'] == doc['default-nssai'] == [{'sst': 1}, {'sst': 1, 'sd': 0xa61dee}]
        assert doc['protectionScheme'] == 0 and doc['routingIndicator'] == '0000'

    def test_ue_with_a_concealed_identity(self):
        doc = yaml.safe_load(fiveg.ue_config('001070000000001', '001', '07', 'A' * 32, 'B' * 32, ['10.5.0.2'],
                                             protection_scheme=1, home_public_key='ab' * 32, home_key_id=5))
        assert doc['protectionScheme'] == 1 and doc['homeNetworkPublicKeyId'] == 5
        assert doc['homeNetworkPublicKey'] == 'ab' * 32
        assert doc['sessions'] == [{'type': 'IPv4', 'apn': 'internet', 'slice': {'sst': 1}}]

    def test_ue_with_its_own_nssai(self):
        doc = yaml.safe_load(fiveg.ue_config('001070000000001', '001', '07', 'A' * 32, 'B' * 32, ['10.5.0.2'],
                                             [('web', 1, 'a61dee')], nssai=[(1, None)]))
        assert doc['configured-nssai'] == [{'sst': 1}]
        assert doc['sessions'][0]['slice'] == {'sst': 1, 'sd': 0xa61dee}


# ---------------------------------------------------------------------------
# the subscribers
# ---------------------------------------------------------------------------


class TestSubscribers:
    def test_the_document_open5gs_dbctl_writes(self):
        # `open5gs-dbctl add <imsi> <k> <opc>` read back with mongosh (measured live)
        doc = fiveg.subscriber('999700000000001', 'K' * 32, opc='C' * 32, sessions=[{'dnn': 'internet'}])
        assert doc == {
            'schema_version': 1, 'imsi': '999700000000001', 'msisdn': [], 'imeisv': [], 'mme_host': [],
            'mm_realm': [], 'purge_flag': [],
            'slice': [{'sst': 1, 'default_indicator': True, 'session': [{
                'name': 'internet', 'type': 3,
                'qos': {'index': 9, 'arp': {'priority_level': 8, 'pre_emption_capability': 1,
                                            'pre_emption_vulnerability': 2}},
                'ambr': {'downlink': {'value': 1, 'unit': 3}, 'uplink': {'value': 1, 'unit': 3}},
                'pcc_rule': []}]}],
            'security': {'k': 'K' * 32, 'op': None, 'opc': 'C' * 32, 'amf': '8000'},
            'ambr': {'downlink': {'value': 1, 'unit': 3}, 'uplink': {'value': 1, 'unit': 3}},
            'access_restriction_data': 32, 'network_access_mode': 0, 'subscriber_status': 0,
            'operator_determined_barring': 0, 'subscribed_rau_tau_timer': 12, '__v': 0}

    def test_sessions_are_grouped_by_slice_and_the_first_slice_is_the_default(self):
        doc = fiveg.subscriber('999700000000001', 'K' * 32, op='D' * 32, sessions=[
            {'dnn': 'web', 'ipv4': '10.46.0.150', 'ambr': ((80, 'Mbps'), (10, 'Mbps'))},
            {'dnn': 'fleet', 'sst': 1, 'sd': 'a61dee'}, {'dnn': 'voice'}])
        assert doc['security'] == {'k': 'K' * 32, 'op': 'D' * 32, 'opc': None, 'amf': '8000'}
        first, second = doc['slice']
        assert first['sst'] == 1 and 'sd' not in first and first['default_indicator'] is True
        assert [s['name'] for s in first['session']] == ['web', 'voice']
        assert first['session'][0]['ue'] == {'ipv4': '10.46.0.150'} and 'ue' not in first['session'][1]
        assert first['session'][0]['ambr'] == {'downlink': {'value': 80, 'unit': 2}, 'uplink': {'value': 10, 'unit': 2}}
        assert second['sd'] == 'a61dee' and second['default_indicator'] is False
        assert [s['name'] for s in second['session']] == ['fleet']

    def test_rates(self):
        assert fiveg.ambr_kbps(1, 'Gbps') == 1000000 and fiveg.ambr_kbps(80, 'Mbps') == 80000
        assert fiveg.ambr_kbps(64, 'Kbps') == 64

    def test_the_script_that_loads_them(self):
        documents = [fiveg.subscriber('999700000000001', 'K' * 32, opc='C' * 32, sessions=[{'dnn': 'web'}])]
        script = fiveg.subscribers_js(documents)
        lines = script.splitlines()
        assert lines[0] == 'db.subscribers.deleteMany({});' and lines[2].startswith("print('subscribers ' + ")
        assert json.loads(lines[1][len('db.subscribers.insertMany('):-2]) == documents

    def test_dbctl_quotes_its_arguments(self):
        assert fiveg.dbctl('static_ip', '999700000000001', '10.46.0.150') == (
            'open5gs-dbctl static_ip 999700000000001 10.46.0.150')
        assert fiveg.dbctl('add', "a b") == "open5gs-dbctl add 'a b'"


# ---------------------------------------------------------------------------
# the commands
# ---------------------------------------------------------------------------


class TestCommands:
    def test_every_command_is_one_line_of_valid_shell(self):
        commands = [
            fiveg.sections_cmd({'a': 'echo 1', 'b': 'cat /nothing'}),
            fiveg.nr_cli_cmd(('status', 'ps-list')), fiveg.nr_cli_cmd(('info',), amf_info=True),
            fiveg.info_cmd('gnb-info'), fiveg.info_cmd('pdu-info', '127.0.0.4'), fiveg.nrf_cmd('SMF'),
            fiveg.units_cmd(['open5gs-amfd', 'mongod']), fiveg.load_subscribers_cmd(),
            fiveg.wait_log_cmd('/var/log/open5gs/upf.log', 'PFCP associated', 'systemctl restart open5gs-upfd'),
            fiveg.wait_registered_cmd(), fiveg.wait_ue_routes_cmd(2), fiveg.wait_gnbs_cmd(2),
            fiveg.ping_through_cmd('$D', '10.45.0.1'), fiveg.probe_cmd('attach', '/etc/sre-5g/phones.json'),
            fiveg.dbctl('remove', '999700000000001')]
        for command in commands:
            assert '\n' not in command, command
            assert _sh_syntax_ok(command), command

    def test_sections_keep_the_errors_of_each_command(self, tmp_path):
        done = _run(tmp_path, fiveg.sections_cmd({'one': 'echo a; echo b', 'two': 'cat /nothing/here',
                                                  'three': 'printf x'}))
        sections = fiveg.split_sections(done.stdout)
        assert list(sections) == ['one', 'two', 'three']
        # the message of cat is in the language of the host ("No such file", "Aucun fichier"): the name is not
        assert sections['one'] == 'a\nb' and '/nothing/here' in sections['two'] and sections['three'] == 'x'
        assert fiveg.split_sections(None) == {} and fiveg.split_sections('no section\n') == {}

    def test_nr_cli_asks_every_node(self, tmp_path):
        _stub(tmp_path, 'nr-cli', 'if [ "$1" = --dump ]; then echo UERANSIM-gnb-1-7-5; echo imsi-001070000000001; '
                                  'exit 0; fi\n'
                                  'case "$3" in amf-list) echo "- id: 2";; "amf-info 2") echo "state: CONNECTED";; '
                                  '*) echo "asked: $1 $3";; esac\n')
        sections = fiveg.split_sections(_run(tmp_path, fiveg.nr_cli_cmd(('status', 'ps-list'))).stdout)
        assert sections['nodes'].split() == ['UERANSIM-gnb-1-7-5', 'imsi-001070000000001']
        assert sections['imsi-001070000000001 ps-list'] == 'asked: imsi-001070000000001 ps-list'
        assert fiveg.nodes(sections, 'imsi-') == ['imsi-001070000000001']
        assert fiveg.nodes(sections, 'UERANSIM-gnb-') == ['UERANSIM-gnb-1-7-5']
        with_amf = fiveg.split_sections(_run(tmp_path, fiveg.nr_cli_cmd(('info',), amf_info=True)).stdout)
        assert with_amf['UERANSIM-gnb-1-7-5 amf-info'] == 'state: CONNECTED'
        assert fiveg.gnb_amf(with_amf, 'UERANSIM-gnb-1-7-5') == {'state': 'CONNECTED'}

    def test_nr_cli_without_any_node(self, tmp_path):
        _stub(tmp_path, 'nr-cli', 'exit 1\n')
        sections = fiveg.split_sections(_run(tmp_path, fiveg.nr_cli_cmd()).stdout)
        assert sections == {'nodes': ''} and fiveg.nodes(sections) == []

    def test_a_ping_through_a_session_needs_one_answer(self, tmp_path):
        count = tmp_path / 'count'
        _stub(tmp_path, 'ping', f'echo x >> {count}; [ $(wc -l < {count}) -ge 3 ]\n')
        assert _run(tmp_path, 'D=tun0; ' + fiveg.ping_through_cmd('$D', '10.45.0.1')).returncode == 0
        assert len(count.read_text().split()) == 3, "it stops at the first answer"
        _stub(tmp_path, 'ping', f'echo x >> {count}; exit 1\n')
        count.write_text('')
        assert _run(tmp_path, fiveg.ping_through_cmd('tun0', '10.45.0.1', tries=3)).returncode != 0
        assert len(count.read_text().split()) == 3

    def test_the_ping_is_bound_to_the_device(self, tmp_path):
        seen = tmp_path / 'seen'
        _stub(tmp_path, 'ping', f'echo "$@" > {seen}\n')
        _run(tmp_path, 'D=uesimtun1; ' + fiveg.ping_through_cmd('$D', '10.45.0.1'))
        assert seen.read_text().split() == ['-c', '1', '-W', '1', '-I', 'uesimtun1', '10.45.0.1']

    def test_waiting_for_a_new_line_of_a_log(self, tmp_path):
        log = tmp_path / 'upf.log'
        log.write_text('old: PFCP associated\n')
        late = fiveg.wait_log_cmd(str(log), 'PFCP associated',
                                  f'{{ (sleep 0.7; echo new: PFCP associated >> {log}) & }}', tries=20)
        done = _run(tmp_path, late + '; echo waited $i')
        assert done.returncode == 0
        waited = int(done.stdout.split()[-1])
        assert 2 <= waited < 20, "the line of before the restart does not count, the new one ends the wait"
        never = fiveg.wait_log_cmd(str(log), 'no such line', 'true', tries=2)
        assert _run(tmp_path, never + '; echo waited $i').stdout.split()[-1] == '2'

    def test_waiting_for_a_log_that_is_not_there_yet(self, tmp_path):
        log = tmp_path / 'new.log'
        command = fiveg.wait_log_cmd(str(log), 'NF registered', f'echo NF registered > {log}', tries=4)
        assert _run(tmp_path, command + '; echo waited $i').stdout.split()[-1] == '1'

    def test_waiting_for_the_gnbs_of_an_amf(self, tmp_path):
        _stub(tmp_path, 'curl', 'echo \'{"items":[{"gnb_id":1},{"gnb_id":2}]}\'\n')
        _stub(tmp_path, 'sleep', 'exit 0\n')
        assert _run(tmp_path, fiveg.wait_gnbs_cmd(2, tries=3) + '; echo waited $i').stdout.split()[-1] == '1'
        assert _run(tmp_path, fiveg.wait_gnbs_cmd(3, tries=3) + '; echo waited $i').stdout.split()[-1] == '3'

    def test_waiting_for_the_routes_of_a_ue(self, tmp_path):
        _stub(tmp_path, 'ip', 'echo "default dev uesimtun0 table rt_uesimtun0 scope link"; '
                              'echo "default dev uesimtun1 table rt_uesimtun1 scope link"; '
                              'echo "10.0.0.0/24 dev eth0 proto kernel"\n')
        _stub(tmp_path, 'sleep', 'exit 0\n')
        assert _run(tmp_path, fiveg.wait_ue_routes_cmd(2, tries=3) + '; echo waited $i').stdout.split()[-1] == '1'
        assert _run(tmp_path, fiveg.wait_ue_routes_cmd(3, tries=3) + '; echo waited $i').stdout.split()[-1] == '3'

    def test_units(self, tmp_path):
        _stub(tmp_path, 'systemctl', 'case "$1 $2" in "is-active open5gs-amfd") echo active;; '
                                     '"is-enabled open5gs-amfd") echo enabled;; "is-active mongod") echo inactive;; '
                                     '"is-enabled mongod") echo disabled;; *) exit 4;; esac\n')
        units = ['open5gs-amfd', 'mongod', 'nothing']
        out = _run(tmp_path, fiveg.units_cmd(units)).stdout
        assert fiveg.parse_units(out, units) == {'open5gs-amfd': ('active', 'enabled'),
                                                 'mongod': ('inactive', 'disabled'), 'nothing': ('', '')}
        assert fiveg.parse_units('', units)['mongod'] == ('', '')


# ---------------------------------------------------------------------------
# the parsers, on outputs captured live
# ---------------------------------------------------------------------------


class TestNrCli:
    def test_a_gnb_connected_to_its_amf(self):
        out, _ = _output('final', 'gnb2', "echo '##### nodes'")
        sections = fiveg.split_sections(out)
        p2 = _data('final')['p2']
        node = fiveg.gnb_name(p2['mcc'], p2['mnc'], p2['nci'])
        assert fiveg.nodes(sections, 'UERANSIM-gnb-') == [node]
        info = fiveg.node_answer(sections, node, 'info')
        assert info['name'] == node and info['tac'] == str(p2['tac'])
        assert info['plmn'] == f"{p2['mcc']}/{p2['mnc']}"
        assert info['nssai'] == [{'sst': '0x01', 'sd': None}]
        amf = fiveg.gnb_amf(sections, node)
        assert amf['state'] == 'CONNECTED' and amf['name'] == p2['amf_name']
        assert amf['address'].endswith(':38412')
        assert amf['served-plmn'][0]['plmn'] == f"{p2['mcc']}/{p2['mnc']}"

    def test_a_gnb_without_amf(self):
        out, _ = _output('untouched', 'gnb6', "echo '##### nodes'")
        sections = fiveg.split_sections(out)
        node = fiveg.nodes(sections, 'UERANSIM-gnb-')[0]
        assert fiveg.node_answer(sections, node, 'amf-info')['state'] == 'NOT_CONNECTED'
        assert fiveg.gnb_amf(sections, node) == {}

    def test_a_machine_whose_gnb_does_not_run(self):
        out, _ = _output('untouched', 'gnb2', "echo '##### nodes'")
        sections = fiveg.split_sections(out)
        assert fiveg.nodes(sections) == [] and fiveg.gnb_amf(sections, 'UERANSIM-gnb-1-1-1') == {}

    def test_a_registered_ue_and_its_sessions(self):
        out, _ = _output('final', 'ue3', "echo '##### nodes'")
        sections = fiveg.split_sections(out)
        data = _data('final')
        node = fiveg.ue_name(data['p3']['sim']['imsi'])
        assert fiveg.nodes(sections, 'imsi-') == [node]
        status = fiveg.node_answer(sections, node, 'status')
        assert fiveg.ue_registered(status) and status['stored-guti']['plmn'] == status['current-plmn']
        sessions = fiveg.ue_sessions(fiveg.node_answer(sections, node, 'ps-list'))
        assert [s['id'] for s in sessions] == [1, 2] and all(s['active'] for s in sessions)
        first = fiveg.session_of(sessions, data['p3']['dnn_a'])
        assert first['sst'] == 1 and first['sd'] is None
        assert fiveg.in_pool(first['address'], data['nets']['pool_3a'])
        assert not fiveg.in_pool(first['address'], data['nets']['pool_3b'])
        assert first['ambr_up'] == first['ambr_down'] == 1000000
        assert fiveg.session_of(sessions, 'no-such-dnn') is None

    def test_a_ue_that_is_not_registered(self):
        out, _ = _output('untouched', 'ue6', "echo '##### nodes'")
        sections = fiveg.split_sections(out)
        node = fiveg.nodes(sections, 'imsi-')[0]
        status = fiveg.node_answer(sections, node, 'status')
        assert status['mm-state'].startswith('MM-DEREGISTERED') and status['current-cell'] is None
        assert not fiveg.ue_registered(status) and not fiveg.ue_registered({}) and not fiveg.ue_registered(None)
        assert fiveg.ue_sessions(fiveg.node_answer(sections, node, 'ps-list')) == []

    def test_a_session_on_a_slice_with_a_differentiator(self):
        text = ("PDU Session1: \n state: PS-ACTIVE\n session-type: IPv4\n apn: fleet\n s-nssai: \n  sst: 0x01\n"
                "  sd: 0xa61dee\n emergency: false\n address: 10.46.0.3\n ambr: up[10000Kb/s] down[80000Kb/s]\n"
                " data-pending: false\nPDU Session2: \n state: PS-INACTIVE\n apn: web\n address: null\n")
        sessions = fiveg.ue_sessions(fiveg.parse_nr_cli(text))
        assert sessions[0] == {'id': 1, 'active': True, 'dnn': 'fleet', 'sst': 1, 'sd': 'a61dee',
                               'address': '10.46.0.3', 'ambr_up': 10000, 'ambr_down': 80000}
        assert sessions[1]['active'] is False and sessions[1]['address'] is None
        assert fiveg.session_of(sessions, 'web') is None, "a session that is not active is no session"

    def test_an_error_line_is_no_answer(self):
        sections = {'n status': 'ERROR: gNB is unable process command due to pausing timeout'}
        assert fiveg.node_answer(sections, 'n', 'status') == {'ERROR': 'gNB is unable process command due to '
                                                              'pausing timeout'}
        assert fiveg.parse_nr_cli('') == {} and fiveg.parse_nr_cli(None) == {}
        assert fiveg.node_answer({'n status': 'just words'}, 'n', 'status') == {}
        assert fiveg.node_answer({}, 'n', 'status') == {}

    def test_ngap_address(self):
        assert fiveg.ngap_address('10.1.0.5') == '10.1.0.5:38412'


class TestInformationPages:
    def test_a_suci_is_read_whole(self):
        suci = 'suci-0-001-32-0000-1-2-ab12cd'
        assert fiveg.parse_suci(suci) == {'mcc': '001', 'mnc': '32', 'routing': '0000', 'scheme': 1, 'key_id': 2,
                                          'output': 'ab12cd'}
        # another SUPI type, text after the scheme output, text before
        for other in ('suci-1-001-32-0000-1-2-ab12cd', suci + '!', suci + '\nmore', 'x' + suci, '', None,
                      'suci-0-001-32-0000-1-2-'):
            assert fiveg.parse_suci(other) is None, other

    def test_the_ues_of_an_amf(self):
        out, _ = _output('final', 'core', 'curl -s -m 3')
        items = fiveg.info_items(out)
        data = _data('final')
        by_supi = {item['supi']: item for item in items}
        plain = by_supi[fiveg.ue_name(data['p3']['sim']['imsi'])]
        assert fiveg.parse_suci(plain['suci']) == {
            'mcc': data['ref']['mcc'], 'mnc': data['ref']['mnc'], 'routing': '0000', 'scheme': 0, 'key_id': 0,
            'output': data['p3']['sim']['imsi'][5:]}
        concealed = fiveg.parse_suci(by_supi[fiveg.ue_name(data['p7']['sim']['imsi'])]['suci'])
        assert concealed['scheme'] == 1 and concealed['key_id'] == data['p7']['key_id']
        assert data['p7']['sim']['imsi'][5:] not in concealed['output'] and len(concealed['output']) > 64

    def test_no_page(self):
        assert fiveg.info_items('') == [] and fiveg.info_items(None) == []
        assert fiveg.info_items('curl: (7) Failed to connect') == []
        assert fiveg.info_items('{"items": "none"}') == [] and fiveg.info_items('[1, 2]') == []
        assert fiveg.info_items('{"items": [{"a": 1}, 3]}') == [{'a': 1}]
        assert fiveg.parse_suci('no-identity') is None and fiveg.parse_suci(None) is None

    def test_the_address_of_a_page(self):
        assert fiveg.info_cmd('pdu-info', '127.0.0.24') == (
            "curl -s -m 3 'http://127.0.0.24:9090/pdu-info?page_size=100'; echo")


class TestNrf:
    def test_the_smf_of_the_operator_alone(self):
        out, _ = _output('untouched', 'core5', 'for u in $(curl')
        profiles = fiveg.nrf_profiles(out)
        p5 = _data('untouched')['p5']
        assert len(profiles) == 1 and fiveg.profile_addresses(profiles[0]) == ['127.0.0.4']
        assert fiveg.profile_smf_info(profiles[0]) == [(1, p5['sd_a'], (p5['dnn_a'],))]

    def test_the_smf_a_student_registered(self):
        out, _ = _output('final', 'core5', 'for u in $(curl')
        data = _data('final')
        profiles = fiveg.nrf_profiles(out)
        own = [p for p in profiles if _ip(data, 'smf5_sbi_5')
               in fiveg.profile_addresses(p)]
        assert len(profiles) == 2 and len(own) == 1
        assert fiveg.profile_smf_info(own[0]) == [(1, data['p5']['sd_b'], (data['p5']['dnn_b'],))]

    def test_a_profile_without_smf_info(self):
        profile = {'nfInstanceId': 'a', 'nfType': 'SMF', 'ipv4Addresses': ['10.3.0.4']}
        assert fiveg.profile_smf_info(profile) is None
        assert fiveg.nrf_profiles(json.dumps(profile) + '\nnot json\n{"no": "id"}\n[]\n') == [profile]
        assert fiveg.nrf_profiles(None) == []

    def test_several_slices_come_sorted(self):
        profile = {'smfInfo': {'sNssaiSmfInfoList': [
            {'sNssai': {'sst': 1, 'sd': 'B00000'}, 'dnnSmfInfoList': [{'dnn': 'web'}, {'dnn': 'iot'}]},
            {'sNssai': {'sst': 1}, 'dnnSmfInfoList': [{'dnn': 'internet'}]}]}}
        assert fiveg.profile_smf_info(profile) == [(1, None, ('internet',)), (1, 'b00000', ('iot', 'web'))]


class TestSockets:
    def test_the_sctp_endpoint_of_an_amf(self):
        out, _ = _output('final', 'amf2', "echo '##### units'")
        sections = fiveg.split_sections(out)
        endpoints = fiveg.parse_sctp(sections['eps'])
        address = _ip(_data('final'), 'amf2')
        assert [(e['lport'], e['rport'], e['remote']) for e in endpoints] == [(38412, None, [])]
        assert address in endpoints[0]['local']
        assert fiveg.parse_units(sections['units'], ['open5gs-amfd']) == {'open5gs-amfd': ('active', 'enabled')}

    def test_no_endpoint_while_the_amf_does_not_run(self):
        out, _ = _output('untouched', 'amf2', "echo '##### units'")
        sections = fiveg.split_sections(out)
        assert fiveg.parse_sctp(sections['eps']) == [] and fiveg.parse_sctp('') == []
        assert fiveg.parse_units(sections['units'], ['open5gs-amfd']) == {'open5gs-amfd': ('inactive', 'disabled')}

    def test_an_association(self):
        text = (" ASSOC     SOCK   STY SST ST HBKT ASSOC-ID TX_QUEUE RX_QUEUE UID INODE LPORT RPORT LADDRS <-> "
                "RADDRS HBINT INS OUTS MAXRT T1X T2X RTXC wmema wmemq sndbuf rcvbuf\n"
                "f1 f2 2   1   3  0       1        0        0     113 5123 38412 45123  10.1.0.5 <-> *10.1.0.2 "
                "\t    7500     2     2   10    0    0        0        1        0   212992   212992\n")
        assert fiveg.parse_sctp(text) == [{'lport': 38412, 'rport': 45123, 'local': ['10.1.0.5'],
                                           'remote': ['10.1.0.2']}]

    def test_the_sockets_and_the_tun_device_of_a_upf(self):
        out, _ = _output('final', 'upf4', "echo '##### units'")
        sections = fiveg.split_sections(out)
        ips = _data('final')['ips']
        n4, n3 = (ips[name].split('/')[0] for name in ('upf4_n4_4', 'upf4_n3_4'))
        listeners = fiveg.parse_udp_listeners(sections['udp'])
        assert (n3, 2152, 'open5gs-upfd') in listeners and (n4, 8805, 'open5gs-upfd') in listeners
        addresses = fiveg.interface_addresses(sections['tun'])
        net = _data('final')['nets']['pool_4']
        gateway = IPv4Interface(f"{net.split('/')[0][:-1]}1/24")
        assert addresses == {'ogstun': [gateway]}
        assert fiveg.device_of(addresses, gateway.ip) == 'ogstun' and fiveg.device_of(addresses, '10.0.0.9') is None

    def test_a_upf_that_was_never_started(self):
        out, _ = _output('untouched', 'upf5', "echo '##### units'")
        sections = fiveg.split_sections(out)
        assert fiveg.interface_addresses(sections['tun']) == {}
        assert all(program != 'open5gs-upfd' for _, _, program in fiveg.parse_udp_listeners(sections['udp']))

    def test_route_get(self):
        assert fiveg.route_device('[{"dst":"10.9.0.1","dev":"uesimtun1","prefsrc":"10.46.0.2"}]') == 'uesimtun1'
        assert fiveg.route_device('RTNETLINK answers: Network is unreachable') is None
        assert fiveg.route_device('[]') is None and fiveg.route_device(None) is None


class TestJson:
    def test_the_first_json_line(self):
        assert fiveg.parse_json('warning\n{"a": 1}\n{"b": 2}\n') == {'a': 1}
        assert fiveg.parse_json('{broken\n[1, 2]\n') == [1, 2]
        assert fiveg.parse_json('nothing') is None and fiveg.parse_json(None) is None


# ---------------------------------------------------------------------------
# the probe
# ---------------------------------------------------------------------------


class TestProbeSpec:
    def test_a_phone_and_its_checks(self):
        phone = fiveg.phone('sim1', '001070000000001', '001', '07', 'A' * 32, 'B' * 32, '127.0.0.1',
                            [('web', 1, None)], checks=[fiveg.ping_check('web', '10.46.0.1'),
                                                        fiveg.http_check('web', 'http://10.9.0.1/')])
        assert phone['checks'] == [{'type': 'ping', 'dnn': 'web', 'target': '10.46.0.1'},
                                   {'type': 'http', 'dnn': 'web', 'url': 'http://10.9.0.1/'}]
        assert yaml.safe_load(phone['config'])['supi'] == 'imsi-001070000000001'
        spec = json.loads(fiveg.probe_spec([phone], timeout=5))
        assert spec['timeout'] == 5 and [p['name'] for p in spec['phones']] == ['sim1']
        assert fiveg_probe.wanted_sessions(spec['phones'][0]) == 1

    def test_phone_names_start_the_names_of_their_devices(self):
        def named(*names):
            return [{'name': name, 'imsi': '1', 'config': '', 'checks': []} for name in names]

        fiveg.probe_spec(named('sim1', 'slice_a', 'a2345678901'))
        for bad in (named('sim1', 'sim1'), named('a23456789012'), named('Sim1'), named('1sim'), named('a-b'),
                    named('')):
            with pytest.raises(ValueError):
                fiveg.probe_spec(bad)

    def test_the_command_and_the_unit(self):
        assert fiveg.probe_cmd('attach', '/etc/sre-5g/phones.json', 'sim 1') == (
            "/usr/local/sbin/sre-5g-probe attach /etc/sre-5g/phones.json 'sim 1'")
        unit = fiveg.probe_unit('The phones', 'bench /etc/sre-5g/phones.json 10.5.0.2 8080')
        assert 'ExecStart=/usr/local/sbin/sre-5g-probe bench /etc/sre-5g/phones.json 10.5.0.2 8080\n' in unit
        assert 'Restart=always\n' in unit

    def test_what_the_phones_of_a_run_got(self):
        out, _ = _output('final', 'ran1', '/usr/local/sbin/sre-5g-probe attach')
        phones = fiveg.parse_probe(out)
        data = _data('final')
        assert set(phones) == {'sim1', 'sim2', 'sim3', 'stolen', 'other'}
        assert phones['stolen']['registered'] is False and phones['stolen']['refusal']
        assert phones['sim2']['sessions'][0]['address'] == _ip(data, 'static_1')
        assert phones['sim3']['sessions'][0]['sd'] == data['p1']['sd']
        assert [s['device'] for s in phones['sim1']['sessions']] == ['sim1_0']
        assert fiveg.parse_probe('') == {} and fiveg.parse_probe('{"phones": []}') == {}
        assert fiveg.parse_probe('Traceback (most recent call last):') == {}

    def test_a_document_that_is_not_the_probe_s(self):
        """Whatever the command printed, a phone is a dict whose sessions and checks are lists of dicts."""
        document = {'phones': {'a': 3, 'b': None, 'c': {'registered': True, 'sessions': 'x', 'checks': {'ok': 1}},
                               'd': {'sessions': [1, {'dnn': 'web', 'active': True}, None], 'checks': [[], {'ok': 1}]}}}
        phones = fiveg.parse_probe(json.dumps(document))
        assert phones == {'c': {'registered': True, 'sessions': [], 'checks': []},
                          'd': {'sessions': [{'dnn': 'web', 'active': True}], 'checks': [{'ok': 1}]}}
        assert fiveg.session_of(phones['d']['sessions'], 'web') == {'dnn': 'web', 'active': True}


class TestProbeTables:
    SHIPPED = "#\n# reserved values\n#\n255\tlocal\n254\tmain\n253\tdefault\n0\tunspec\n#\n# local\n#\n#1\tinr.ruhep\n"

    def test_a_prefix_per_phone(self):
        assert fiveg_probe.tun_prefix('sim1') == 'sim1_' and fiveg_probe.tun_prefix('slice_a') == 'slice_a_'
        assert fiveg_probe.tun_prefix('a2345678901x') == 'a2345678901_'
        assert all(len(fiveg_probe.tun_prefix(name)) <= 12 for name in ('a', 'slice_a', 'a2345678901'))

    def test_the_file_of_a_phone_names_its_prefix(self):
        config = fiveg.ue_config('001070000000001', '001', '07', 'A' * 32, 'B' * 32, ['127.0.0.1'])
        with_name = fiveg_probe.with_tun_name(config, 'sim1_')
        assert yaml.safe_load(with_name)['tunName'] == 'sim1_'
        assert {k: v for k, v in yaml.safe_load(with_name).items() if k != 'tunName'} == yaml.safe_load(config)
        assert fiveg_probe.with_tun_name(with_name, 'other_') == with_name, "a file that names one keeps it"
        assert fiveg_probe.with_tun_name('supi: x', 'p_') == "supi: x\ntunName: 'p_'\n"

    def test_new_tables_get_the_first_free_ids(self):
        lines = fiveg_probe.new_table_lines(self.SHIPPED, ['rt_sim1_0', 'rt_sim2_0'])
        assert lines == "1000\trt_sim1_0\n1001\trt_sim2_0\n"
        taken = self.SHIPPED + "\n1000\trt_uesimtun0\n1002\trt_sim2_0"
        assert fiveg_probe.new_table_lines(taken, ['rt_sim1_0', 'rt_sim2_0', 'rt_sim3_0']) == (
            "\n1001\trt_sim1_0\n1003\trt_sim3_0\n")
        assert fiveg_probe.new_table_lines(taken, ['rt_sim2_0', 'rt_uesimtun0']) == ''
        assert fiveg_probe.new_table_lines('', ['rt_a_0']) == "1000\trt_a_0\n"
        assert fiveg_probe.new_table_lines(self.SHIPPED, ['rt_a_0', 'rt_a_0']) == "1000\trt_a_0\n"

    def test_comments_and_odd_lines_are_no_entries(self):
        ids, names = fiveg_probe.table_entries(self.SHIPPED + "1000 rt_a_0 # mine\nnot a line\n7\n")
        assert ids == {255, 254, 253, 0, 1000} and names == {'local', 'main', 'default', 'unspec', 'rt_a_0'}

    def test_phones_that_start_together_never_share_a_table(self, tmp_path):
        tables = tmp_path / 'rt_tables'
        tables.write_text(self.SHIPPED)
        names = [[f'rt_phone{phone}_{session}' for session in range(2)] for phone in range(12)]
        barrier = threading.Barrier(len(names))

        def reserve(mine):
            barrier.wait()
            fiveg_probe.reserve_tables(mine, str(tables), str(tmp_path / 'lock'))

        threads = [threading.Thread(target=reserve, args=(mine,)) for mine in names]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        text = tables.read_text()
        assert text.startswith(self.SHIPPED)
        entries = [line.split('\t') for line in text[len(self.SHIPPED):].splitlines()]
        assert sorted(name for _, name in entries) == sorted(n for mine in names for n in mine)
        assert sorted(int(number) for number, _ in entries) == list(range(1000, 1024))
        fiveg_probe.reserve_tables(names[0], str(tables), str(tmp_path / 'lock'))
        assert tables.read_text() == text, "a table that has its id is not written again"

    def test_a_machine_without_the_file(self, tmp_path):
        tables = tmp_path / 'rt_tables'
        fiveg_probe.reserve_tables(['rt_a_0'], str(tables), str(tmp_path / 'lock'))
        assert tables.read_text() == "1000\trt_a_0\n"

    def test_the_rules_a_phone_left(self):
        text = ("0:\tfrom all lookup local\n32762:\tfrom 10.46.0.2 lookup rt_sim1_0\n"
                "32763:\tfrom 10.46.0.3 lookup rt_sim1_1 \n32764:\tfrom 10.46.0.9 lookup rt_sim10_0\n"
                "32765:\tfrom 10.47.0.2 lookup rt_uesimtun0\n32766:\tfrom all lookup main\n")
        assert fiveg_probe.rules_of(text, 'sim1_') == [('10.46.0.2', 'rt_sim1_0'), ('10.46.0.3', 'rt_sim1_1')]
        assert fiveg_probe.rules_of(text, 'sim10_') == [('10.46.0.9', 'rt_sim10_0')]
        assert fiveg_probe.rules_of(text, 'other_') == [] and fiveg_probe.rules_of('', 'sim1_') == []

    def test_the_log_line_of_a_device(self):
        log = ("[2026-12-24 18:31:32.754] [app] [info] Connection setup for PDU session[1] is successful, TUN "
               "interface[slice_a_0, 10.180.5.2] is up.\n[app] [info] Connection setup for PDU session[2] is "
               "successful, TUN interface[uesimtun1, 192.168.26.2] is up.\n")
        assert fiveg_probe.TUN_UP.findall(log) == [('slice_a_0', '10.180.5.2'), ('uesimtun1', '192.168.26.2')]


class TestProbeReport:
    def _phones(self, kind, machine):
        out, _ = _output(kind, machine, '/usr/local/sbin/sre-5g-probe attach')
        return json.loads(out)['phones']

    def test_a_phone_with_a_session(self):
        phones = self._phones('final', 'ran1')
        data = _data('final')
        text = fiveg_probe.report('sim2', phones['sim2'])
        lines = text.splitlines()
        assert lines[0] == f"phone sim2 (IMSI {data['p1']['static']['imsi']})"
        assert lines[1] == '  registration: accepted'
        static = _ip(data, 'static_1')
        down, up = (fiveg.ambr_kbps(data['p1'][way], 'Mbps') for way in ('down', 'up'))
        assert lines[2] == (f"  session 1: active, DNN {data['p1']['dnn_a']}, slice SST 1, address {static}, "
                            f"AMBR down {down} kbit/s up {up} kbit/s")
        assert f"SST 1 SD {data['p1']['sd']}," in fiveg_probe.report('sim3', phones['sim3'])

    def test_a_refused_phone(self):
        phones = self._phones('final', 'ran1')
        lines = fiveg_probe.report('stolen', phones['stolen']).splitlines()
        assert lines[1].startswith('  registration: refused (') and not any('session' in line for line in lines)

    def test_the_checks_of_a_phone(self):
        ping = self._phones('final', 'ran5')['slice_b']
        assert f"  ping {ping['checks'][0]['target']}: answered" in fiveg_probe.report('slice_b', ping).splitlines()
        http = self._phones('final', 'ran')['phone4']
        n6 = _ip(_data('final'), 'upf4_n6_4')
        assert f"  {http['checks'][0]['url']}: ok / client {n6}" in fiveg_probe.report('phone4', http).splitlines()

    def test_a_phone_without_its_session(self):
        phone = self._phones('untouched', 'ran5')['slice_b']
        text = fiveg_probe.report('slice_b', phone)
        assert '  registration: accepted\n' in text and 'ping' not in text
        assert '  the phone says: ' in text
        silent = {'imsi': '1', 'registered': False, 'refusal': '', 'sessions': [], 'errors': [], 'checks': []}
        assert fiveg_probe.report('x', silent) == 'phone x (IMSI 1)\n  registration: no answer\n'
        lost = dict(silent, registered=True, sessions=[{'id': 1, 'active': True, 'dnn': 'web', 'sst': 1,
                                                        'address': '10.46.0.2', 'ambr_down': 1, 'ambr_up': 1}],
                    checks=[{'type': 'ping', 'target': '10.46.0.1', 'ok': False, 'output': '100% packet loss'},
                            {'type': 'http', 'url': 'http://10.9.0.1/', 'ok': False, 'output': ''}])
        report = fiveg_probe.report('x', lost)
        assert '  ping 10.46.0.1: no answer\n' in report and '  http://10.9.0.1/: no answer\n' in report


class TestProbeUsage:
    def test_no_action_prints_the_usage(self, capsys):
        assert fiveg_probe.main(['sre-5g-probe']) == 2
        assert 'sre-5g-probe attach SPEC' in capsys.readouterr().err

    def test_the_probe_needs_the_standard_library_alone(self):
        source = (_REPO / 'lib' / 'fiveg_probe.py').read_text()
        imported = {line.split()[1].split('.')[0] for line in source.splitlines()
                    if line.startswith(('import ', 'from '))}
        assert imported <= {'fcntl', 'json', 'os', 're', 'subprocess', 'sys', 'time', 'http'}
