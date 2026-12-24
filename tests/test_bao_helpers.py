"""lib/bao_helpers.py: the files of an OpenBao server, the commands of the grader and their parsers.

The commands are run for real under ``sh``: against stand-ins of ``curl``, ``systemctl``, ``ps`` and ``openssl``
put first in PATH, or against real files (the search of a secret, the modes).  The parsers are also given what a
real project of the lab printed (``tests/mock_data/bao_helpers/``, taken from live evaluations).
"""
import base64
import json
import os
import shlex
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import bao_helpers as bh  # noqa: E402

MOCK = Path(__file__).resolve().parent / 'mock_data' / 'bao_helpers'


def _real(name):
    return (MOCK / name).read_text()


def _sh(command, env=None, timeout=30):
    done = subprocess.run(['sh', '-c', command], capture_output=True, text=True, timeout=timeout,
                          env={**os.environ, **(env or {})})
    return done.stdout


@pytest.fixture()
def stand_in(tmp_path):
    """`stand_in(name, script)` puts a program *name* first in PATH; returns the environment to run with."""
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    env = {'PATH': f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}", 'FAKE': str(tmp_path)}

    def add(name, script):
        path = bin_dir / name
        path.write_text('#!/bin/sh\n' + script)
        path.chmod(0o755)
        return env
    add.env = env
    return add


class Recorder:
    """What a state registers: the files and the commands, in order."""

    def __init__(self):
        self.ops = []

    def file(self, machine, filename, content, permissions=0o644, owner='root:root', step=1, **_kw):
        self.ops.append(('file', machine, filename, content, permissions, step))

    def cmd(self, machine, command, step=1, **_kw):
        self.ops.append(('cmd', machine, command, step))


# ---------------------------------------------------------------------------
# state side
# ---------------------------------------------------------------------------


class TestServerConfig:
    def test_a_server_with_its_audit_device(self):
        text = bh.server_config('bao1', '/opt/openbao/tls/bao1.crt', '/opt/openbao/tls/bao1.key')
        assert 'api_addr     = "https://bao1:8200"' in text and 'cluster_addr = "https://bao1:8201"' in text
        assert 'storage "raft" {\n  path    = "/opt/openbao/data"\n  node_id = "bao1"\n}' in text
        assert 'address       = "0.0.0.0:8200"' in text
        assert 'tls_cert_file = "/opt/openbao/tls/bao1.crt"' in text
        assert 'tls_key_file  = "/opt/openbao/tls/bao1.key"' in text
        assert 'audit "file" "main" {' in text and f'file_path = "{bh.AUDIT_FILE}"' in text
        assert 'seal ' not in text and 'tls_disable' not in text
        assert text.count('{') == text.count('}')

    def test_without_an_audit_device(self):
        text = bh.server_config('bao1', 'c', 'k', audit_file=None)
        assert 'audit' not in text and text.count('{') == text.count('}') == 2

    def test_a_server_that_unseals_itself(self):
        text = bh.server_config('bao2', 'c', 'k', static_seal_key_file='/etc/openbao/unseal.key',
                                data_dir='/srv/bao')
        assert 'seal "static" {' in text and 'current_key    = "file:///etc/openbao/unseal.key"' in text
        assert 'current_key_id = "lab-1"' in text and 'path    = "/srv/bao"' in text
        assert text.count('{') == text.count('}')

    def test_address(self):
        assert bh.address('bao2') == 'https://bao2:8200' and bh.address('10.0.0.1', 8201) == 'https://10.0.0.1:8201'


class TestOperatorPolicy:
    def test_everything_but_what_would_lock_the_grader_out(self):
        text = bh.operator_policy()
        assert text.startswith('path "*" {\n  capabilities = ["create", "read", "update", "delete", "list", "sudo", '
                               '"patch"]\n}')
        for path in ('sys/seal', 'sys/step-down', 'sys/raw*', 'sys/rotate*', 'sys/rekey*', 'sys/generate-root*',
                     'auth/token/accessors*'):
            assert f'path "{path}" {{\n  capabilities = ["deny"]\n}}' in text, path
        # the audit devices are read, never changed: the grader reads the audit file
        assert 'path "sys/audit*" {\n  capabilities = ["read", "list", "sudo"]\n}' in text
        assert text.count('{') == text.count('}') and '@' not in text

    def test_the_policy_cannot_be_rewritten_by_who_holds_it(self):
        text = bh.operator_policy('lab-admin')
        for path in ('sys/policies/acl/lab-admin', 'sys/policy/lab-admin'):
            assert f'path "{path}" {{\n  capabilities = ["read"]\n}}' in text
        assert 'operator' not in text

    @pytest.mark.parametrize('name', ['', 'a b', 'x"', '../x', '-x', 'a*'])
    def test_a_name_that_is_no_policy_name(self, name):
        with pytest.raises(ValueError):
            bh.operator_policy(name)


class TestStateSide:
    def test_trust_ca(self):
        ns = Recorder()
        bh.trust_ca(ns, 'ops', 'PEM', step=2)
        assert ns.ops == [('file', 'ops', bh.CA_FILE, 'PEM', 0o644, 2),
                          ('cmd', 'ops', 'update-ca-certificates >/dev/null 2>&1', 2)]
        assert bh.CA_FILE.startswith('/usr/local/share/ca-certificates/') and bh.CA_FILE.endswith('.crt')

    def test_install_probe(self):
        ns = Recorder()
        bh.install_probe(ns, 'bao2')
        kind, machine, path, content, permissions, step = ns.ops[0]
        assert (kind, machine, path, permissions, step) == ('file', 'bao2', bh.PROBE_PATH, 0o700, 1)
        assert content == (_REPO / 'lib' / 'bao_probe.py').read_text()
        assert ns.ops[1] == ('cmd', 'bao2', f"mkdir -p {bh.LAB_DIR} && chmod 700 {bh.LAB_DIR}", 1)
        assert bh.ROOT_TOKEN_FILE.startswith(bh.LAB_DIR + '/')

    def test_the_two_programs_sent_to_machines_compile_alone(self):
        # they run on a machine of the lab without the rest of lib/
        for source in (bh.probe_source(), bh.app_source()):
            compile(source, 'sent', 'exec')
            imports = {line.split()[1].split('.')[0] for line in source.splitlines()
                       if line.startswith(('import ', 'from '))}
            assert imports <= set(sys.stdlib_module_names), imports


# ---------------------------------------------------------------------------
# the tool
# ---------------------------------------------------------------------------


class TestProbe:
    def test_the_command_carries_the_spec(self):
        spec = {'mount': "it's $(here) `x`", 'path': 'a/b', 'n': 3}
        command = bh.probe_cmd('kv', spec)
        words = shlex.split(command)
        assert words[:3] == ['python3', bh.PROBE_PATH, 'kv'] and len(words) == 4
        assert json.loads(base64.b64decode(words[3])) == spec
        # nothing of the spec is read by the shell
        assert all(c.isalnum() or c in '+/=' for c in words[3])
        assert bh.probe_cmd('kv', dict(reversed(list(spec.items())))) == command

    def test_a_part_the_tool_does_not_have(self):
        with pytest.raises(ValueError):
            bh.probe_cmd('status', {})
        for part in bh.PROBE_PARTS:
            assert f" {part} " in bh.probe_cmd(part, {})

    def test_the_parts_are_those_of_the_tool(self):
        sys.path.insert(0, str(_REPO / 'lib'))
        import bao_probe
        assert tuple(bao_probe.PARTS) == bh.PROBE_PARTS
        assert (bao_probe.TOKEN_FILE, bao_probe.AUDIT_FILE) == (bh.ROOT_TOKEN_FILE, bh.AUDIT_FILE)

    def test_the_document(self):
        facts = bh.parse_probe('a warning\n{"ok": true, "part": "kv", "mount": {"type": "kv", "version": "2"}, '
                               '"metadata": {"status": 200, "max_versions": 0, "custom_metadata": null}}\n')
        assert facts.ok and facts.error == ''
        assert facts.at('mount', 'type') == 'kv' and facts.status('metadata', 'status') == 200
        assert facts.at('metadata', 'max_versions') == 0
        # a null is the default, a missing key too, and a path through a value that is no table
        assert facts.at('metadata', 'custom_metadata', default={}) == {}
        assert facts.at('metadata', 'nothing') is None and facts.at('mount', 'type', 'deeper', default=7) == 7
        assert facts.status('mount', 'type') == 0 and facts.status('nothing') == 0

    def test_a_tool_that_could_not_work(self):
        facts = bh.parse_probe('{"part": "kv", "ok": false, "error": "the server is sealed"}')
        assert not facts.ok and facts.error == 'the server is sealed' and facts.at('mount', 'type') is None

    @pytest.mark.parametrize('out', ['', None, 'python3: can\'t open file', '{not json', '[1, 2]', '"text"', '{"ok": 1}',
                                     'Traceback (most recent call last):\n  File "x"\nKeyError: \'mount\''])
    def test_anything_else_is_no_fact(self, out):
        facts = bh.parse_probe(out)
        assert not facts.ok and facts.at('mount', 'type') is None and facts.status('a', 'b') == 0

    def test_a_status_is_a_number(self):
        facts = bh.Facts({'a': {'status': True, 'other': '200', 'right': 204}})
        assert (facts.status('a', 'status'), facts.status('a', 'other'), facts.status('a', 'right')) == (0, 0, 204)


# ---------------------------------------------------------------------------
# the seal status
# ---------------------------------------------------------------------------

SEAL_JSON = ('{"type":"shamir","initialized":true,"sealed":false,"t":2,"n":3,"progress":0,"nonce":"",'
             '"version":"2.7.4","storage_type":"raft"}')


class TestSealStatus:
    def test_a_server_that_answers(self, stand_in):
        env = stand_in('curl', f"echo \"$*\" > \"$FAKE/curl-args\"\necho '{SEAL_JSON}'\n")
        status = bh.parse_seal_status(_sh(bh.seal_status_cmd('bao1'), env))
        assert status == bh.SealStatus(rc=0, initialized=True, sealed=False, shares=3, threshold=2, type='shamir',
                                       storage_type='raft', version='2.7.4')
        assert status.answered and status.unsealed
        args = Path(env['FAKE'], 'curl-args').read_text().split()
        # the certificate is checked: no -k
        assert args[-1] == 'https://bao1:8200/v1/sys/seal-status' and '-k' not in args and '--insecure' not in args
        assert args[args.index('--max-time') + 1] == '5'

    def test_a_certificate_that_is_not_trusted(self, stand_in):
        env = stand_in('curl', "echo 'curl: (60) SSL certificate problem: unable to get local issuer certificate' >&2\n"
                               "exit 60\n")
        status = bh.parse_seal_status(_sh(bh.seal_status_cmd('bao1'), env))
        assert status.rc == 60 and not status.answered and not status.unsealed and status.type == ''

    def test_an_answer_of_another_program_is_not_read_when_curl_failed(self, stand_in):
        env = stand_in('curl', f"echo '{SEAL_JSON}'\nexit 22\n")
        status = bh.parse_seal_status(_sh(bh.seal_status_cmd('bao1'), env))
        assert status.rc == 22 and not status.answered and not status.initialized

    def test_sealed_and_not_initialised(self):
        sealed = bh.parse_seal_status('rc=0\n{"type":"shamir","initialized":true,"sealed":true,"t":3,"n":5}')
        assert sealed.answered and sealed.initialized and not sealed.unsealed
        fresh = bh.parse_seal_status('rc=0\n{"type":"shamir","initialized":false,"sealed":true,"t":0,"n":0}')
        assert fresh.answered and not fresh.initialized and fresh.sealed

    @pytest.mark.parametrize('out', ['', None, 'rc=0', 'rc=0\n<html>', 'rc=0\n[1]', 'rc=x\n{}', '{"sealed": false}',
                                     'rc=0\n{"sealed": false, "initialized": true}'])
    def test_anything_else(self, out):
        status = bh.parse_seal_status(out)
        assert not status.answered and not status.unsealed

    def test_a_missing_field_is_sealed(self):
        status = bh.parse_seal_status('rc=0\n{"type": "shamir", "initialized": true, "n": "3", "t": null}')
        assert status.sealed and status.shares == 0 and status.threshold == 0 and not status.unsealed


# ---------------------------------------------------------------------------
# a unit
# ---------------------------------------------------------------------------

SYSTEMCTL = '''case "$*" in
  *--value*) echo "$FAKE_PID" ;;
  *) printf 'MainPID=%s\\nLoadState=loaded\\nActiveState=%s\\nSubState=%s\\nUnitFileState=%s\\n' \\
         "$FAKE_PID" "$FAKE_ACTIVE" "$FAKE_SUB" "$FAKE_FILE" ;;
esac
'''


class TestUnit:
    def test_a_running_unit(self, stand_in):
        stand_in('systemctl', SYSTEMCTL)
        env = stand_in('ps', "echo \"$*\" > \"$FAKE/ps-args\"\necho 'openbao  '\n")
        env = {**env, 'FAKE_PID': '1445', 'FAKE_ACTIVE': 'active', 'FAKE_SUB': 'running', 'FAKE_FILE': 'enabled'}
        unit = bh.parse_unit(_sh(bh.unit_cmd('openbao'), env))
        assert unit == bh.Unit(load='loaded', active_state='active', sub_state='running', file_state='enabled',
                               pid=1445, user='openbao')
        assert unit.active and unit.enabled
        assert Path(env['FAKE'], 'ps-args').read_text().split() == ['-o', 'user=', '-p', '1445']

    def test_a_unit_that_does_not_run(self, stand_in):
        stand_in('systemctl', SYSTEMCTL)
        env = stand_in('ps', "touch \"$FAKE/ps-ran\"\n")
        env = {**env, 'FAKE_PID': '0', 'FAKE_ACTIVE': 'inactive', 'FAKE_SUB': 'dead', 'FAKE_FILE': 'disabled'}
        unit = bh.parse_unit(_sh(bh.unit_cmd('openbao'), env))
        assert not unit.active and not unit.enabled and unit.pid == 0 and unit.user == ''
        assert not Path(env['FAKE'], 'ps-ran').exists()

    def test_states_that_are_not_running(self):
        text = "MainPID=12\nLoadState=loaded\nActiveState={}\nSubState={}\nUnitFileState=enabled\n"
        assert bh.parse_unit(text.format('active', 'running')).active
        for active, sub in (('active', 'exited'), ('activating', 'auto-restart'), ('failed', 'failed'),
                            ('inactive', 'dead')):
            assert not bh.parse_unit(text.format(active, sub)).active, (active, sub)
        assert not bh.parse_unit(text.format('active', 'running').replace('MainPID=12', 'MainPID=0')).active

    def test_enabled_is_the_word_itself(self):
        for state in ('disabled', 'static', 'masked', 'enabled-runtime', ''):
            assert not bh.parse_unit(f"UnitFileState={state}\n").enabled, state

    @pytest.mark.parametrize('out', ['', None, 'no systemd here', 'MainPID=abc\n=x\n'])
    def test_anything_else(self, out):
        unit = bh.parse_unit(out)
        assert not unit.active and not unit.enabled and unit.pid == 0

    @pytest.mark.parametrize('name', ['', 'a b', 'x;id', '$(id)', '-p'])
    def test_a_name_that_is_no_unit(self, name):
        with pytest.raises(ValueError):
            bh.unit_cmd(name)


# ---------------------------------------------------------------------------
# the audit device
# ---------------------------------------------------------------------------

# a server that audits writes the request and the answer of each call
AUDITING_CURL = '''for last; do :; done
printf '{"type":"request","request":{"path":"%s"}}\\n{"type":"response","request":{"path":"%s"}}\\n' \\
    "${last#*/v1/}" "${last#*/v1/}" >> "$AUDIT"
'''


class TestAuditProbe:
    def test_a_server_that_audits(self, stand_in, tmp_path):
        audit = tmp_path / 'audit.log'
        audit.write_text('{"type":"request","request":{"path":"sys/mounts"}}\n')
        env = {**stand_in('curl', AUDITING_CURL), 'AUDIT': str(audit)}
        command = bh.audit_probe_cmd('bao1', 'abc123', audit_file=str(audit))
        assert _sh(command, env).strip() == 'before=0 after=4'
        assert bh.parse_audit_probe('before=0 after=4\n') == 4
        # again: the lines of the first run are not counted twice
        assert bh.parse_audit_probe(_sh(command, env)) == 4
        assert audit.read_text().count('sys/policies/acl/sre-audit-probe-abc123') == 8

    def test_a_server_that_does_not(self, stand_in, tmp_path):
        env = stand_in('curl', 'exit 0\n')
        for audit in (tmp_path / 'missing.log', tmp_path / 'empty.log'):
            if audit.name == 'empty.log':
                audit.write_text('')
            out = _sh(bh.audit_probe_cmd('bao1', 'abc123', audit_file=str(audit)), env)
            assert bh.parse_audit_probe(out) == 0, out

    def test_the_requests(self, stand_in, tmp_path):
        env = stand_in('curl', 'echo "$*" >> "$FAKE/curl-calls"\n')
        _sh(bh.audit_probe_cmd('bao1', 'n-1', audit_file=str(tmp_path / 'a.log'), requests=3), env)
        calls = Path(env['FAKE'], 'curl-calls').read_text().splitlines()
        assert len(calls) == 3 and len(set(calls)) == 1
        assert calls[0].endswith(' https://bao1:8200/v1/sys/policies/acl/sre-audit-probe-n-1')
        # a token that does not exist: the request is refused, and audited all the same
        assert 'X-Vault-Token: not-a-token' in calls[0]

    @pytest.mark.parametrize('nonce', ['', 'a b', 'a/b', "a'b", 'a$b'])
    def test_a_nonce_that_is_none(self, nonce):
        with pytest.raises(ValueError):
            bh.audit_probe_cmd('bao1', nonce)

    @pytest.mark.parametrize('out', ['', None, 'before= after=', 'before=1', 'x before=1 after=2'])
    def test_a_command_that_did_not_run(self, out):
        assert bh.parse_audit_probe(out) is None


# ---------------------------------------------------------------------------
# the certificate a service presents
# ---------------------------------------------------------------------------

OPENSSL = '''case "$1" in
  s_client) echo "$*" > "$FAKE/s_client-args"; echo "CONNECTED(00000003)"; echo "Verification: OK"
            echo "    Verify return code: $FAKE_VERIFY" ;;
  x509) echo "subject=CN=www.corp.example"; echo "X509v3 Subject Alternative Name: "
        echo "    DNS:www.corp.example, DNS:corp.example"
        echo "notBefore=2026-12-24 18:29:32Z"; echo "notAfter=2026-12-27 18:30:02Z" ;;
esac
'''
FETCHING_CURL = '''while [ $# -gt 1 ]; do [ "$1" = -o ] && out=$2; shift; done
echo "$1" > "$FAKE/curl-url"
[ -n "$FAKE_CA" ] && printf -- '-----BEGIN CERTIFICATE-----\\nx\\n-----END CERTIFICATE-----\\n' > "$out"
exit 0
'''


class TestServedCertificate:
    def _run(self, stand_in, verify='0 (ok)', ca='yes'):
        stand_in('timeout', 'shift\nexec "$@"\n')
        stand_in('openssl', OPENSSL)
        env = stand_in('curl', FETCHING_CURL)
        env = {**env, 'FAKE_VERIFY': verify, 'FAKE_CA': ca}
        command = bh.served_certificate_cmd('app', 8443, 'www.corp.example', 'https://bao2:8200/v1/pki/ca/pem')
        return bh.parse_served_certificate(_sh(command, env)), env

    def test_a_certificate_of_the_authority(self, stand_in):
        served, env = self._run(stand_in)
        assert served.ca_fetched and served.verified
        assert served.subject == 'CN=www.corp.example' and served.common_name == 'www.corp.example'
        assert served.names == ['www.corp.example', 'corp.example']
        assert served.not_before == datetime(2026, 12, 24, 18, 29, 32, tzinfo=timezone.utc)
        assert served.lifetime_hours == pytest.approx(72 + 30 / 3600)
        args = Path(env['FAKE'], 's_client-args').read_text().split()
        assert args[args.index('-connect') + 1] == 'app:8443'
        assert args[args.index('-servername') + 1] == args[args.index('-verify_hostname') + 1] == 'www.corp.example'
        assert Path(env['FAKE'], 'curl-url').read_text().strip() == 'https://bao2:8200/v1/pki/ca/pem'

    def test_a_certificate_of_another_authority(self, stand_in):
        served, _env = self._run(stand_in, verify='20 (unable to get local issuer certificate)')
        assert served.ca_fetched and not served.verified and served.names

    def test_no_authority_no_verdict(self, stand_in):
        # openssl would check against nothing: whatever it says, the certificate is not verified
        served, _env = self._run(stand_in, ca='')
        assert not served.ca_fetched and not served.verified

    def test_no_service(self):
        served = bh.parse_served_certificate('=== bao ca\nok\n=== bao verify\n=== bao certificate\n')
        assert served.ca_fetched and not served.verified and served.subject == '' and served.names == []
        assert served.common_name == '' and served.lifetime_hours is None

    @pytest.mark.parametrize('out', ['', None, 'Verify return code: 0 (ok)', '=== bao verify\nVerify return code: 0 (ok)'])
    def test_anything_else(self, out):
        served = bh.parse_served_certificate(out)
        assert not served.verified and served.lifetime_hours is None

    def test_dates_that_are_no_dates(self):
        text = ('=== bao ca\nok\n=== bao verify\nVerify return code: 0 (ok)\n=== bao certificate\n'
                'subject=O=Corp,CN=a.example\nnotBefore=Dec 24 18:29:32 2026 GMT\nnotAfter=2026-13-45 99:00:00Z\n')
        served = bh.parse_served_certificate(text)
        assert served.verified and served.common_name == 'a.example'
        assert served.not_before is None and served.not_after is None and served.lifetime_hours is None


# ---------------------------------------------------------------------------
# files
# ---------------------------------------------------------------------------


class TestFilesHolding:
    SECRET = "k3y $(touch pwned) `id` 'q' \"d\" \\ end"

    def test_the_files_that_hold_a_secret(self, tmp_path):
        etc, opt, other = tmp_path / 'etc', tmp_path / 'o p t', tmp_path / 'other'
        for directory in (etc / 'app', opt, other):
            directory.mkdir(parents=True)
        (etc / 'app' / 'app.env').write_text(f"API_KEY={self.SECRET}\n")
        (etc / 'app' / 'clean.env').write_text('API_KEY=\n')
        (opt / 'backup of the key').write_text(f"old: {self.SECRET}\nnew: n3w-key\n")
        (other / 'elsewhere').write_text(self.SECRET)                    # not a directory that is searched
        (etc / 'big').write_text('x' * (1 << 20) + self.SECRET)          # above the size searched
        command = bh.files_holding_cmd([etc, opt], {'old': self.SECRET, 'new': 'n3w-key', 'absent': 'nowhere-1'})
        out = _sh(command, env={'HOME': str(tmp_path)})
        found = bh.parse_files_holding(out)
        assert set(found) == {'old', 'new'}
        assert sorted(found['old']) == sorted([str(etc / 'app' / 'app.env'), str(opt / 'backup of the key')])
        assert found['new'] == [str(opt / 'backup of the key')]
        assert not (Path.cwd() / 'pwned').exists() and not (tmp_path / 'pwned').exists()
        # the secret is not in the command in clear
        assert self.SECRET not in command and 'n3w-key' not in command

    def test_nothing_found_is_not_a_search_that_failed(self, tmp_path):
        out = _sh(bh.files_holding_cmd([tmp_path, tmp_path / 'missing'], {'old': 'nowhere-1'}))
        assert bh.parse_files_holding(out) == {}
        for cut in ('', None, 'old\t/etc/app.env\n', 'scan do'):
            assert bh.parse_files_holding(cut) is None

    def test_what_cannot_be_searched(self, tmp_path):
        with pytest.raises(ValueError):
            bh.files_holding_cmd([], {'old': 'x'})
        with pytest.raises(ValueError):
            bh.files_holding_cmd([tmp_path], {'old': ''})       # every file holds the empty text
        with pytest.raises(ValueError):
            bh.files_holding_cmd([tmp_path], {'o;ld': 'x'})


class TestFileModes:
    def test_the_modes(self):
        modes = bh.parse_file_modes('600 labapp /etc/lab-app/role-id\n640 root /etc/lab-app/a file\n\n'
                                    'stat: cannot statx\n4755 root /usr/bin/x\n')
        assert modes == {'/etc/lab-app/role-id': (0o600, 'labapp'), '/etc/lab-app/a file': (0o640, 'root'),
                         '/usr/bin/x': (0o4755, 'root')}
        assert modes['/etc/lab-app/role-id'][0] & 0o077 == 0 and modes['/etc/lab-app/a file'][0] & 0o077
        assert bh.parse_file_modes('') == bh.parse_file_modes(None) == {}

    @pytest.mark.skipif(not sys.platform.startswith('linux'), reason="stat -c is the stat of GNU coreutils")
    def test_the_command(self, tmp_path):
        private, shared = tmp_path / 'role-id', tmp_path / 'a file'
        private.write_text('x')
        shared.write_text('x')
        private.chmod(0o600)
        shared.chmod(0o644)
        modes = bh.parse_file_modes(_sh(bh.file_modes_cmd([str(private), str(shared), str(tmp_path / 'missing')])))
        assert set(modes) == {str(private), str(shared)}
        assert modes[str(private)][0] == 0o600 and modes[str(shared)][0] == stat.S_IMODE(shared.stat().st_mode)


# ---------------------------------------------------------------------------
# small readers
# ---------------------------------------------------------------------------


class TestSmallReaders:
    def test_seconds(self):
        assert bh.seconds(1200) == 1200 and bh.seconds('1200') == 1200 and bh.seconds(1200.0) == 1200
        assert bh.seconds('20m') == 1200 and bh.seconds('1h30m') == 5400 and bh.seconds('768h') == 768 * 3600
        assert bh.seconds('2d') == 172800 and bh.seconds('90s') == 90 and bh.seconds(0) == 0
        for value in (None, '', 'soon', '20 m', '20mn', 'm20', True, False, [], '1h x'):
            assert bh.seconds(value) is None, value

    def test_networks(self):
        assert bh.networks(['172.29.197.40']) == ['172.29.197.40/32']
        assert bh.networks(['172.29.197.40/32']) == ['172.29.197.40/32']
        assert bh.networks(['10.0.0.9/24', ' 10.0.1.0/24 ']) == ['10.0.0.0/24', '10.0.1.0/24']
        assert bh.networks(['not a network']) == ['not a network']
        assert bh.networks(None) == bh.networks('10.0.0.1') == bh.networks([]) == []

    def test_without_default(self):
        assert bh.without_default(['default', 'b', 'a']) == ['a', 'b']
        assert bh.without_default(['default']) == bh.without_default(None) == bh.without_default('default') == []


# ---------------------------------------------------------------------------
# what a real project printed
# ---------------------------------------------------------------------------


class TestRealOutputs:
    def test_the_server_brought_up(self):
        status = bh.parse_seal_status(_real('seal_done.txt'))
        assert status.answered and status.unsealed and status.type == 'shamir' and status.storage_type == 'raft'
        assert 1 <= status.threshold <= status.shares and status.version.startswith('2.')

    def test_no_server_yet(self):
        status = bh.parse_seal_status(_real('seal_untouched.txt'))
        assert status.rc not in (None, 0) and not status.answered and not status.unsealed

    def test_the_units(self):
        done = bh.parse_unit(_real('unit_done.txt'))
        assert done.active and done.enabled and done.user == bh.ACCOUNT and done.load == 'loaded'
        untouched = bh.parse_unit(_real('unit_untouched.txt'))
        assert not untouched.active and not untouched.enabled and untouched.load == 'loaded' and untouched.user == ''

    def test_the_audit_device(self):
        # each refused request is written twice: the request, then its answer
        assert bh.parse_audit_probe(_real('audit_done.txt')) == 4
        assert bh.parse_audit_probe(_real('audit_untouched.txt')) == 0

    def test_the_certificate_of_the_bonus(self):
        served = bh.parse_served_certificate(_real('served_done.txt'))
        assert served.ca_fetched and served.verified
        assert served.names == [served.common_name] and '.' in served.common_name
        # a whole number of hours, and the 30 seconds OpenBao takes off the start of a certificate
        assert round(served.lifetime_hours * 3600) % 3600 == 30 and 24 <= served.lifetime_hours < 200
        untouched = bh.parse_served_certificate(_real('served_untouched.txt'))
        assert not untouched.ca_fetched and not untouched.verified and untouched.names == []
        assert untouched.lifetime_hours is None

    def test_the_files_of_the_application(self):
        assert bh.parse_files_holding(_real('scan_done.txt')) == {}
        untouched = bh.parse_files_holding(_real('scan_untouched.txt'))
        assert set(untouched) == {'old'} and untouched['old'] == ['/etc/lab-app/app.env']
        modes = bh.parse_file_modes(_real('modes_done.txt'))
        assert sorted(modes.values()) == [(0o600, 'labapp'), (0o600, 'labapp')]
        assert bh.parse_file_modes(_real('modes_untouched.txt')) == {}

    @pytest.mark.parametrize('part', bh.PROBE_PARTS)
    def test_the_documents_of_the_tool(self, part):
        done, untouched = bh.parse_probe(_real(f'probe_{part}_done.txt')), bh.parse_probe(
            _real(f'probe_{part}_untouched.txt'))
        assert done.ok and untouched.ok and done.at('part') == untouched.at('part') == part
        # the mount of the part: there once the part is done, not before (the two given mounts apart)
        mount = {'policies': 'auth', 'approle': 'auth'}.get(part, 'mount')
        assert done.at(mount, 'type') and untouched.at(mount, default={}) == {}

    def test_facts_of_the_parts(self):
        kv = bh.parse_probe(_real('probe_kv_done.txt'))
        assert kv.at('mount') == {'type': 'kv', 'version': '2'} and kv.status('first', 'status') == 404
        assert kv.at('metadata', 'versions', '1') == {'deleted': False, 'destroyed': True}
        approle = bh.parse_probe(_real('probe_approle_done.txt'))
        assert approle.status('foreign_login', 'login') == 400
        assert 'unauthorized by CIDR restrictions' in approle.at('foreign_login', 'error')
        assert bh.networks(approle.at('role', 'token_bound_cidrs')) == bh.networks(
            approle.at('role', 'secret_id_bound_cidrs'))
        assert bh.seconds(approle.at('role', 'token_ttl')) % 60 == 0
        database = bh.parse_probe(_real('probe_database_done.txt'))
        assert database.at('insert', 'errno') == 1142 and database.at('select', 'rc') == 0
        assert database.at('after_revoke', 'errno') in (1045, 1698) and database.at('sheet_password', 'errno') == 1045
        transit = bh.parse_probe(_real('probe_transit_done.txt'))
        assert transit.at('policy', 'capabilities', 'datakey') == ['update']
        assert transit.at('policy', 'capabilities', 'manage') == ['deny'] and transit.at('audit')
        pki = bh.parse_probe(_real('probe_pki_done.txt'))
        assert pki.at('ca', 'ca') is True and bh.seconds(pki.at('role', 'max_ttl')) % 3600 == 0
