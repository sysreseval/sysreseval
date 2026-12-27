"""Unit tests of lib/icmp_tunnel.py (the ICMP tunnelling lab helpers): the config/rule renderers,
the pcap specs (through lib/suricata_pcap.py), the probe command builders (valid sh), the parsers,
and the offline-detection wrapper on a FakeGrade.  No Docker.
"""
import base64
import py_compile
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import icmp_tunnel as it           # noqa: E402
import suricata_pcap               # noqa: E402


def _sh_ok(command: str) -> bool:
    """True when *command* parses as a POSIX shell script (`sh -n`)."""
    with tempfile.NamedTemporaryFile('w', suffix='.sh', delete=False) as f:
        f.write(command)
        path = f.name
    try:
        return subprocess.run(['sh', '-n', path]).returncode == 0
    finally:
        Path(path).unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# the scripts copied into machines compile
# ---------------------------------------------------------------------------


class TestScriptsCompile:
    def test_token_service_compiles(self, tmp_path):
        path = tmp_path / 'token_service.py'
        path.write_text(it.TOKEN_SERVICE_SCRIPT)
        py_compile.compile(str(path), doraise=True)


# ---------------------------------------------------------------------------
# the nftables rulesets
# ---------------------------------------------------------------------------


class TestRulesets:
    def test_forward_icmp_only_blocks_tcp_and_udp_not_icmp(self):
        rs = it.forward_icmp_only_ruleset()
        assert 'ip protocol tcp drop' in rs and 'ip protocol udp drop' in rs
        assert 'icmp' not in rs                     # ICMP is not touched: it passes

    def test_icmp_cap_drops_large_echo_and_rate_limits(self):
        rs = it.icmp_cap_ruleset(max_len=128, rate=5)
        assert 'echo-request' in rs and 'echo-reply' in rs
        assert 'ip length > 128 drop' in rs
        assert 'limit rate over 5/second drop' in rs
        assert 'hook forward' in rs

    def test_icmp_policy_drops_echo_only(self):
        rs = it.icmp_policy_ruleset()
        assert 'icmp type { echo-request, echo-reply } drop' in rs
        # it must NOT drop the ICMP the network needs
        assert 'destination-unreachable' not in rs and 'time-exceeded' not in rs

    def test_nft_load_cmd_is_valid_sh(self):
        assert _sh_ok(it.nft_load_cmd(it.icmp_cap_ruleset()))


# ---------------------------------------------------------------------------
# the Suricata rules
# ---------------------------------------------------------------------------


class TestRules:
    def test_detect_rule_matches_large_echo_requests(self):
        rule = it.detect_rule()
        assert 'itype:8' in rule and 'dsize:>' in rule
        assert f'sid:{it.DETECT_SID};' in rule and rule.startswith('alert icmp')

    def test_reverse_rule_matches_echo_replies(self):
        rule = it.reverse_detect_rule()
        assert 'itype:0' in rule and 'dsize:>' in rule
        assert f'sid:{it.REVERSE_SID};' in rule

    def test_the_two_rules_use_distinct_sids(self):
        assert it.DETECT_SID != it.REVERSE_SID


# ---------------------------------------------------------------------------
# the pcap specs (built through lib/suricata_pcap.py)
# ---------------------------------------------------------------------------


class TestPcapSpecs:
    def test_tunnel_spec_builds_a_pcap_with_the_token(self):
        spec = it.tunnel_spec('10.0.0.1', '10.0.0.2', 'deadbeef42', size=400, count=5)
        pcap = suricata_pcap.build_pcap(spec)
        assert pcap[:4] == b'\xd4\xc3\xb2\xa1'                    # pcap magic (little-endian)
        # the base64 of the token is in the payload, decodable back to the token
        blob = base64.b64encode(b'deadbeef42')
        assert it.CAPTURE_MARKER.encode() in pcap and blob in pcap

    def test_tunnel_payload_has_the_asked_size(self):
        payload = it._tunnel_payload('abcdef0123', 400)
        assert len(payload) == 400
        spec = it.tunnel_spec('10.0.0.1', '10.0.0.2', 'abcdef0123', size=400, count=1)
        # the ICMP payload (after the 8-byte header) is 400 bytes: an IP packet well over a ping's 84
        assert spec['events'][0]['payload'] == payload

    def test_tunnel_is_echo_request_and_reply_is_echo_reply(self):
        assert it.tunnel_spec('a', 'b', 't', 100)['events'][0]['itype'] == 8
        assert it.reply_spec('a', 'b', 't', 100)['events'][0]['itype'] == 0

    def test_ping_spec_is_small_and_sparse(self):
        spec = it.ping_spec('10.0.0.1', '10.0.0.2')
        ev = spec['events'][0]
        assert len(ev['payload']) == 56 and ev['itype'] == 8 and ev['interval'] == 1.0


# ---------------------------------------------------------------------------
# suricata_pcap.py: the ICMP type / interval extension is backward compatible
# ---------------------------------------------------------------------------


class TestSuricataPcapIcmp:
    def _first_icmp_type(self, pcap: bytes) -> int:
        """The ICMP type byte of the first frame (eth 14 + ip 20 = offset 34 in the frame)."""
        offset = 24 + 16                       # global header 24 + first record header 16
        return pcap[offset + 34]

    def test_default_is_echo_request(self):
        pcap = suricata_pcap.build_pcap({'start': 1000000.0, 'events': [
            {'kind': 'icmp', 'src': '10.0.0.1', 'dst': '10.0.0.2', 'payload': 'x' * 20, 'count': 1}]})
        assert self._first_icmp_type(pcap) == 8

    def test_itype_zero_is_echo_reply(self):
        pcap = suricata_pcap.build_pcap({'start': 1000000.0, 'events': [
            {'kind': 'icmp', 'src': '10.0.0.1', 'dst': '10.0.0.2', 'payload': 'x' * 20, 'count': 1,
             'itype': 0}]})
        assert self._first_icmp_type(pcap) == 0

    def test_default_output_is_unchanged(self):
        """The old spec (no itype / interval / ident) still produces the exact same bytes."""
        spec = {'start': 1000000.0, 'events': [{'kind': 'icmp', 'src': '203.0.113.7', 'dst': '10.1.2.3',
                                        'payload': 'SRE-SENSOR', 'count': 2}]}
        a = suricata_pcap.build_pcap(spec)
        b = suricata_pcap.build_pcap({'start': 1000000.0, 'events': [
            {'kind': 'icmp', 'src': '203.0.113.7', 'dst': '10.1.2.3', 'payload': 'SRE-SENSOR',
             'count': 2, 'itype': 8, 'ident': 0x5352, 'interval': 0.5}]})
        assert a == b


# ---------------------------------------------------------------------------
# the probe command builders are valid sh
# ---------------------------------------------------------------------------


class TestProbeCommands:
    @pytest.mark.parametrize('command', [
        it.fetch_token_cmd('10.0.0.2', '10.0.0.2'),
        it.ping_cmd('10.0.0.2', label='PING4'),
        it.traceroute_cmd('10.0.0.9', '10.0.0.5'),
        it.pmtu_cmd('10.0.0.9', size=1400),
    ])
    def test_valid_sh(self, command):
        assert _sh_ok(command)

    def test_fetch_token_is_one_line(self):
        # a \n-joined command run through exetests comes back empty: the builder must be one line
        assert '\n' not in it.fetch_token_cmd('10.0.0.2', '10.0.0.2').strip()

    def test_fetch_token_names_the_ptunnel_client(self):
        cmd = it.fetch_token_cmd('10.0.0.2', '10.0.0.9', local_port=8000, dport=7)
        assert 'ptunnel-ng -p10.0.0.2 -l8000 -r10.0.0.9 -R7' in cmd


# ---------------------------------------------------------------------------
# the parsers
# ---------------------------------------------------------------------------


class TestParsers:
    def test_parse_token_reads_the_value(self):
        assert it.parse_token('TUNNEL TOKEN=abc123\n') == 'abc123'
        assert it.parse_token('noise\nTUNNEL TOKEN=deadbeef\nmore\n') == 'deadbeef'

    def test_parse_token_none_when_down(self):
        assert it.parse_token('TUNNEL DOWN\n') is None
        assert it.parse_token('') is None
        assert it.parse_token('TOKEN=leak\n') is None       # not on a TUNNEL line: ignored

    def test_parse_reach(self):
        assert it.parse_reach('PING4 UP\n', 'PING4') is True
        assert it.parse_reach('PING4 DOWN\n', 'PING4') is False
        assert it.parse_reach('HOP UP\n', 'HOP') is True
        assert it.parse_reach('', 'PMTU') is False


# ---------------------------------------------------------------------------
# the offline-detection wrapper on a FakeGrade
# ---------------------------------------------------------------------------


class FakeGrade:
    """A stand-in with a .test() returning canned Suricata offline output per sid that fired."""

    def __init__(self, fired):
        self.fired = fired                   # the set of sids the canned run alerts on, or None = rc None

    def test(self, machine, command, step=1, timeout=60, allow_error=False):
        if self.fired is None:
            return '', 1                     # suricata did not run (a broken rule file)
        lines = ['SRE-RC=0']
        for sid in self.fired:
            lines.append('SRE-ALERT {"sid": %d, "src": "10.0.0.1", "dst": "10.0.0.2", "action": "allowed"}'
                         % sid)
        return '\n'.join(lines) + '\n', 0


class TestSidFired:
    def test_fires_when_the_sid_alerts(self):
        grade = FakeGrade({it.DETECT_SID})
        spec = it.tunnel_spec('10.0.0.1', '10.0.0.2', 'tok1234567', 400)
        assert it.sid_fired(grade, 'sensor', spec, it.DETECT_SID, '10.0.0.0/24') is True

    def test_silent_when_no_alert(self):
        grade = FakeGrade(set())
        spec = it.ping_spec('10.0.0.1', '10.0.0.2')
        assert it.sid_fired(grade, 'sensor', spec, it.DETECT_SID, '10.0.0.0/24') is False

    def test_none_when_suricata_did_not_run(self):
        grade = FakeGrade(None)
        spec = it.ping_spec('10.0.0.1', '10.0.0.2')
        assert it.sid_fired(grade, 'sensor', spec, it.DETECT_SID, '10.0.0.0/24') is None
