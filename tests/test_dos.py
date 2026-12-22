"""Unit tests of lib/dos.py: the pure parsers, the config readers against a stand-in grade, the
shell command builders checked with ``sh -n``, and the two embedded scripts compiled."""
import py_compile
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import dos  # noqa: E402

SERVICE_PORT = 80


class FakeGrade:
    """A minimal Grade0 stand-in: ``test`` answers the first response whose machine matches and
    whose substring is in the command."""

    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def test(self, machine, command, step=1, timeout=None, allow_error=False, **kw):
        self.calls.append((machine, command, step))
        for (m, sub), value in self.responses.items():
            if machine == m and sub in command:
                return value
        return ('', 1)


# ---------------------------------------------------------------------------
# parsers
# ---------------------------------------------------------------------------


class TestParseServed:
    def test_counts_up_lines(self):
        assert dos.parse_served("LEGIT UP\nLEGIT DOWN\nLEGIT UP\n") == (2, 3)
        assert dos.parse_served("", "LEGIT") == (0, 0)

    def test_served_threshold(self):
        assert dos.served("LEGIT UP\nLEGIT UP\nLEGIT DOWN\n", need=2)
        assert not dos.served("LEGIT UP\nLEGIT DOWN\nLEGIT DOWN\n", need=2)

    def test_other_label(self):
        assert dos.parse_served("VICTIM UP\n", "VICTIM") == (1, 1)
        assert dos.parse_served("VICTIM DOWN\n", "VICTIM") == (0, 1)


class TestParseConnLimit:
    def test_limit_working(self):
        assert dos.parse_conn_limit("SAME DOWN\nOTHER UP\n") == {"same": False, "other": True}

    def test_no_limit(self):
        assert dos.parse_conn_limit("SAME UP\nOTHER UP\n") == {"same": True, "other": True}

    def test_missing(self):
        assert dos.parse_conn_limit("") == {"same": None, "other": None}


class TestParsePingReplies:
    def test_summary(self):
        out = "PING x\n120 packets transmitted, 5 received, 95% packet loss, time 1s\n"
        assert dos.parse_ping_replies(out) == (5, 120)

    def test_none(self):
        assert dos.parse_ping_replies("no summary here") == (0, 0)


class TestParseDigSize:
    def test_size(self):
        assert dos.parse_dig_size(";; MSG SIZE  rcvd: 2651\n") == 2651

    def test_absent(self):
        assert dos.parse_dig_size("no size") is None


class TestParseDnsFlood:
    def test_answered(self):
        assert dos.parse_dns_flood("ANSWERED 3 of 40\n") == (3, 40)

    def test_none(self):
        assert dos.parse_dns_flood("") == (0, 0)


class TestParseHeld:
    def test_held(self):
        assert dos.parse_held("held 0 of 64\n") == (0, 64)
        assert dos.parse_held("held 60 of 60\n") == (60, 60)

    def test_none(self):
        assert dos.parse_held("") == (0, 0)


# ---------------------------------------------------------------------------
# config readers (against the stand-in grade)
# ---------------------------------------------------------------------------


class TestConfigReaders:
    def test_ruleset_has(self):
        g = FakeGrade({("target2", "nft list ruleset"): (dos.synproxy_ruleset(80), 0)})
        assert dos.ruleset_has(g, "target2", "synproxy")
        assert not dos.ruleset_has(g, "target2", "ct count")

    def test_nginx_directives(self):
        hardened = ("http {\n client_header_timeout 5s;\n limit_conn_zone $binary_remote_addr zone=z:10m;\n"
                    " limit_conn z 10;\n}\n")
        g = FakeGrade({("target4", "nginx -T"): (hardened, 0)})
        assert dos.nginx_directive_present(g, "target4", "client_header_timeout", max_seconds=15)
        assert dos.nginx_directive_present(g, "target4", "limit_conn")
        bare = FakeGrade({("target4", "nginx -T"): ("http { server { listen 80; } }\n", 0)})
        assert not dos.nginx_directive_present(bare, "target4", "client_header_timeout", max_seconds=15)
        assert not dos.nginx_directive_present(bare, "target4", "limit_conn")

    def test_nginx_timeout_too_large(self):
        g = FakeGrade({("target4", "nginx -T"): ("http { client_header_timeout 60s; }\n", 0)})
        assert not dos.nginx_directive_present(g, "target4", "client_header_timeout", max_seconds=15)

    def test_resolver_recursion(self):
        closed = FakeGrade({("target5", "named-checkconf"): ("options {\n\trecursion no;\n};\n", 0)})
        assert dos.resolver_recursion_open(closed, "target5") is False
        opened = FakeGrade({("target5", "named-checkconf"): ("options {\n\trecursion yes;\n};\n", 0)})
        assert dos.resolver_recursion_open(opened, "target5") is True
        gone = FakeGrade({})
        assert dos.resolver_recursion_open(gone, "target5") is None

    def test_route_is_blackhole(self):
        g = FakeGrade({("provider", "ip route show"): ("blackhole 203.0.113.7 \n", 0)})
        assert dos.route_is_blackhole(g, "provider", "203.0.113.7")
        empty = FakeGrade({("provider", "ip route show"): ("", 0)})
        assert not dos.route_is_blackhole(empty, "provider", "203.0.113.7")

    def test_resolver_has_rrl(self):
        with_rrl = FakeGrade({("target5", "named-checkconf"):
                              ("options {\n\trate-limit {\n\t\tresponses-per-second 5;\n\t};\n};\n", 0)})
        assert dos.resolver_has_rrl(with_rrl, "target5")
        without = FakeGrade({("target5", "named-checkconf"): ("options {\n\trecursion no;\n};\n", 0)})
        assert not dos.resolver_has_rrl(without, "target5")


# ---------------------------------------------------------------------------
# rendered rulesets and configs
# ---------------------------------------------------------------------------


class TestRenderers:
    def test_synproxy(self):
        rs = dos.synproxy_ruleset(SERVICE_PORT)
        assert "synproxy" in rs and f"tcp dport {SERVICE_PORT}" in rs and "notrack" in rs

    def test_conn_limit(self):
        rs = dos.conn_limit_ruleset(SERVICE_PORT, 10)
        assert "ct count over 10" in rs and "ip saddr" in rs

    def test_icmp_limit(self):
        rs = dos.icmp_limit_ruleset(10)
        assert "limit rate 10/second" in rs and "echo-request" in rs

    def test_nginx_hardening(self):
        snippet = dos.nginx_hardening(limit=10, timeout=5)
        assert "client_header_timeout 5s" in snippet and "limit_conn perip 10" in snippet

    def test_resolver_hardening(self):
        conf = dos.resolver_hardening_options(dos.__name__ and "amp.dos.lab")
        assert "recursion no" in conf and "responses-per-second" in conf

    def test_amp_zone(self):
        zone = dos.render_amp_zone("amp.dos.lab", "big", 10)
        assert "big IN TXT" in zone and zone.count('"' + "x" * 255 + '"') == 10


# ---------------------------------------------------------------------------
# the command builders are valid shell
# ---------------------------------------------------------------------------

IP = "198.51.100.1"


def _sh_ok(command):
    done = subprocess.run(["sh", "-n"], input=command, text=True, capture_output=True)
    assert done.returncode == 0, done.stderr


class TestCommandsAreValidShell:
    def test_syn_flood(self):
        _sh_ok(dos.syn_flood_probe_cmd(IP, SERVICE_PORT))

    def test_conn_limit(self):
        _sh_ok(dos.conn_limit_probe_cmd(IP, SERVICE_PORT, attack_source="198.51.100.9",
                                        legit_source="198.51.100.8"))

    def test_slowloris(self):
        _sh_ok(dos.slowloris_probe_cmd(IP, SERVICE_PORT, connections=120, window=8))

    def test_dns_flood(self):
        _sh_ok(dos.dns_flood_cmd(IP, "big.amp.dos.lab"))

    def test_icmp_flood(self):
        _sh_ok(dos.icmp_flood_cmd(IP))

    def test_reachable(self):
        _sh_ok(dos.reachable_cmd(IP, SERVICE_PORT))

    def test_nft_load(self):
        _sh_ok(dos.nft_load_cmd(dos.synproxy_ruleset(SERVICE_PORT)))

    def test_syn_flood_carries_the_target_ip(self):
        assert f" {IP} " in dos.syn_flood_probe_cmd(IP, SERVICE_PORT)

    @pytest.mark.parametrize('source', [None, "198.51.100.8/24"])
    def test_syn_flood_with_http_requests(self, source):
        command = dos.syn_flood_probe_cmd(IP, SERVICE_PORT, http=True, source=source)
        _sh_ok(command)
        assert '\n' not in command and 'nc -z' not in command
        assert command.count(f'http://{IP}:{SERVICE_PORT}/') == 3
        assert command.count('--interface 198.51.100.8 ') == (3 if source else 0)

    def test_syn_flood_connects_by_default(self):
        command = dos.syn_flood_probe_cmd(IP, SERVICE_PORT)
        assert command.count('nc -z') == 3 and 'curl' not in command

    @pytest.mark.parametrize('code, served', [(0, True), (7, False), (28, False), (56, False)])
    def test_http_requests_run(self, tmp_path, code, served):
        """The command run by sh with stand-ins: a request counts when curl got its whole answer."""
        for name, status in (('hping3', 0), ('sleep', 0), ('timeout', 0), ('curl', code)):
            tool = tmp_path / name
            tool.write_text(f'#!/bin/sh\nexit {status}\n')
            tool.chmod(0o755)
        done = subprocess.run(["sh", "-c", dos.syn_flood_probe_cmd(IP, SERVICE_PORT, http=True)], text=True,
                              capture_output=True, env={'PATH': f'{tmp_path}:/usr/bin:/bin'})
        assert dos.parse_served(done.stdout) == (3 if served else 0, 3)
        assert dos.served(done.stdout, need=2) is served


# ---------------------------------------------------------------------------
# the embedded scripts compile
# ---------------------------------------------------------------------------


class TestScriptsCompile:
    @pytest.mark.parametrize("script", [dos.TCP_SINK_SCRIPT, dos.SLOWLORIS_SCRIPT])
    def test_compile(self, script):
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as fh:
            fh.write(script)
            path = fh.name
        py_compile.compile(path, doraise=True)
