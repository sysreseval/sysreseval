"""Unit tests of lib/samba.py and lib/smb_probe.py: the parsers on outputs recorded from Samba
4.22 and cifs-utils 7.4 (Debian 13), the shell command builders checked with ``sh -n``, the
renderers read back by the parsers, and the pure functions of the probe (the NEGOTIATE request
and its answer, the payload of a frame, what a capture shows)."""
import json
import socket
import struct
import subprocess
import sys
import threading
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import samba  # noqa: E402
import smb_probe  # noqa: E402


class FakeGrade:
    """A minimal Grade0 stand-in: ``test`` records its call and answers the canned output."""

    def __init__(self, output=''):
        self.output = output
        self.calls = []

    def test(self, machine, command, step=1, timeout=None, allow_error=False, **kw):
        self.calls.append({'machine': machine, 'command': command, 'step': step, 'timeout': timeout,
                           'allow_error': allow_error})
        return self.output, 0


class FakeScheme:
    def __init__(self):
        self.files = {}

    def file(self, machine, filename, content, permissions=0o644, owner='root:root', step=1):
        self.files[(machine, filename)] = (content, permissions, step)


def sh_syntax_ok(command: str) -> bool:
    return subprocess.run(['sh', '-n', '-c', command], capture_output=True).returncode == 0


# what smbclient 4.22 printed, recorded in the file services lab
PUT_OK = ('putting file /tmp/.sre-up as \\sre-check-e40059f1.txt (170000.0 kb/s) (average inf kb/s)\n'
          '@@SRE-SMB-EXIT@@ 0\n')
GET_OK = ('getting file \\sre-check-e40059f1.txt of size 17 as /tmp/.sre-down (5.5 KiloBytes/sec) '
          '(average 5.5 KiloBytes/sec)\n@@SRE-SMB-EXIT@@ 0\n@@SRE-SMB-FILE@@\ne40059f1eb56e4d8\n')
TREE_REFUSED = 'tree connect failed: NT_STATUS_ACCESS_DENIED\n@@SRE-SMB-EXIT@@ 1\n'
WRITE_REFUSED = 'NT_STATUS_ACCESS_DENIED opening remote file \\sre-check-ca5887a4.txt\n@@SRE-SMB-EXIT@@ 1\n'
NO_SERVER = ('do_connect: Connection to 192.168.133.10 failed (Error NT_STATUS_CONNECTION_REFUSED)\n'
             '@@SRE-SMB-EXIT@@ 1\n')
LOGON_FAILURE = 'session setup failed: NT_STATUS_LOGON_FAILURE\n@@SRE-SMB-EXIT@@ 1\n'
NEGOTIATION_FAILED = ('Protocol negotiation to server 10.77.1.4 (for a protocol between SMB2_02 and SMB2_10) '
                      'failed: NT_STATUS_NOT_SUPPORTED\n@@SRE-SMB-EXIT@@ 1\n')
SHARE_LIST = ('Disk|dossiers|\nDisk|notices|Public notices\nIPC|IPC$|IPC Service (Samba 4.22.11-Debian)\n'
              'SMB1 disabled -- no workgroup available\n@@SRE-SMB-EXIT@@ 0\n')


# ---------------------------------------------------------------------------
# sessions
# ---------------------------------------------------------------------------


class TestSessionCommand:
    def test_an_account_and_its_commands(self):
        command = samba.smb_session_cmd('10.0.0.1', 'team', 'alice', 'Pw-1', commands=('put /tmp/a a.txt', 'ls'))
        assert "smbclient //10.0.0.1/team -U alice%Pw-1 " in command
        assert "-c 'put /tmp/a a.txt; ls'" in command
        assert command.startswith('timeout 10 smbclient')
        assert f'echo "{samba.EXIT_MARK} $?"' in command
        assert sh_syntax_ok(command)

    def test_a_guest_gives_no_account(self):
        command = samba.smb_session_cmd('10.0.0.1', 'public')
        assert ' -N ' in command and '-U' not in command

    def test_an_upload_is_written_first_and_a_download_printed_last(self):
        command = samba.smb_session_cmd('h', 's', 'u', 'p', commands=('put /tmp/a a.txt', 'get a.txt /tmp/b'),
                                        upload=('/tmp/a', 'one line'), download='/tmp/b')
        assert command.index('printf') < command.index('smbclient') < command.index(samba.FILE_MARK)
        assert "'one line' > /tmp/a" in command and 'rm -f /tmp/b' in command
        assert command.rstrip().endswith('cat /tmp/b 2>/dev/null')
        assert sh_syntax_ok(command)

    def test_a_protocol_limit_and_a_timeout(self):
        command = samba.smb_session_cmd('h', 's', 'u', 'p', max_protocol='SMB2', timeout=4)
        assert ' -m SMB2 ' in command and command.startswith('timeout 4 ')

    def test_a_ticket_in_place_of_a_password(self):
        command = samba.smb_session_cmd('srv9.example.org', 'team', 'alice', 'Pw-1', ccache='/tmp/cc 1')
        assert command.startswith("KRB5CCNAME='FILE:/tmp/cc 1' timeout ")
        assert ' --use-kerberos=required -c ' in command and 'alice' not in command and 'Pw-1' not in command
        assert 'KRB5CCNAME' not in samba.smb_session_cmd('h', 's', 'u', 'p')

    def test_a_password_with_shell_characters_is_quoted(self):
        command = samba.smb_session_cmd('h', 's', 'u', "it's $HOME")
        assert sh_syntax_ok(command)
        assert '$HOME' in command and "'u%it'\"'\"'s $HOME'" in command

    def test_the_command_depends_on_its_arguments_only(self):
        assert samba.smb_session_cmd('h', 's', 'u', 'p') == samba.smb_session_cmd('h', 's', 'u', 'p')


class TestParseSession:
    def test_a_file_written(self):
        session = samba.parse_smb_session(PUT_OK)
        assert session.exit_code == 0 and session.connected and session.answered
        assert session.wrote('sre-check-e40059f1.txt')
        assert not session.wrote('sre-check-e40059f1') and not session.wrote('other.txt')
        assert session.content is None and session.statuses == []

    def test_a_file_fetched_with_its_content(self):
        session = samba.parse_smb_session(GET_OK)
        assert session.fetched('sre-check-e40059f1.txt') and session.content == 'e40059f1eb56e4d8'
        assert not session.fetched('other.txt')
        assert samba.FILE_MARK not in session.output and samba.EXIT_MARK not in session.output

    def test_a_share_that_refuses_the_account(self):
        session = samba.parse_smb_session(TREE_REFUSED)
        assert session.answered and session.tree_refused and not session.connected
        assert not session.session_refused
        assert session.statuses == ['NT_STATUS_ACCESS_DENIED']

    def test_a_write_refused_inside_the_share(self):
        session = samba.parse_smb_session(WRITE_REFUSED)
        assert session.connected and not session.wrote('sre-check-ca5887a4.txt')
        assert session.denied('sre-check-ca5887a4.txt') and not session.denied('other.txt')

    def test_no_server(self):
        session = samba.parse_smb_session(NO_SERVER)
        assert not session.answered and not session.connected and not session.tree_refused

    def test_a_wrong_password(self):
        session = samba.parse_smb_session(LOGON_FAILURE)
        assert session.answered and session.session_refused and not session.connected

    def test_a_negotiation_that_fails(self):
        session = samba.parse_smb_session(NEGOTIATION_FAILED)
        assert session.answered and not session.negotiated and not session.connected

    @pytest.mark.parametrize('output', ['', None, '@@SRE-SMB-EXIT@@ 124\n'])
    def test_nothing_or_a_timeout_is_no_answer(self, output):
        session = samba.parse_smb_session(output)
        assert not session.answered and not session.connected and not session.wrote('a')

    def test_a_download_that_did_not_come_has_no_content(self):
        session = samba.parse_smb_session(TREE_REFUSED + '@@SRE-SMB-FILE@@\n')
        assert session.content is None and session.tree_refused

    def test_the_runner_registers_one_test_with_room_for_the_timeout(self):
        grade = FakeGrade(PUT_OK)
        session = samba.smb_session(grade, 'probe', '10.0.0.1', 'team', 'alice', 'pw',
                                    commands=('put /tmp/a x.txt',), step=2, timeout=6)
        call, = grade.calls
        assert call['machine'] == 'probe' and call['step'] == 2 and call['allow_error']
        assert call['timeout'] == 16 and call['command'].startswith('timeout 6 ')
        assert session.connected


class TestShareList:
    def test_the_shares_with_their_comments(self):
        shares = samba.parse_share_list(SHARE_LIST)
        assert set(shares) == {'dossiers', 'notices', 'IPC$'}
        assert shares['notices'] == samba.SmbShare('notices', 'Disk', 'Public notices')
        assert shares['dossiers'].comment == '' and shares['IPC$'].kind == 'IPC'

    def test_a_comment_with_a_bar(self):
        assert samba.parse_share_list('Disk|a|x | y\n')['a'].comment == 'x | y'

    @pytest.mark.parametrize('output', ['', None, NO_SERVER, LOGON_FAILURE])
    def test_a_refused_list_is_empty(self, output):
        assert samba.parse_share_list(output) == {}

    def test_the_command(self):
        command = samba.smb_list_cmd('10.0.0.1', 'alice', 'pw')
        assert 'smbclient -g -L //10.0.0.1 -U alice%pw ' in command and sh_syntax_ok(command)
        assert ' -N ' in samba.smb_list_cmd('10.0.0.1')


# ---------------------------------------------------------------------------
# the probe: negotiation and capture
# ---------------------------------------------------------------------------


class TestNegotiationAndCapture:
    def test_a_default_server(self):
        answer = samba.parse_smb_negotiate(
            '{"connected": true, "dialect": "0311", "encryption_capable": true, "error": null, "ok": true, '
            '"signing_enabled": true, "signing_required": false, "status": "0x00000000"}\n')
        assert answer.connected and answer.ok and answer.dialect == '0311'
        assert answer.encryption_capable and not answer.signing_required and not answer.refused

    def test_no_dialect_in_common(self):
        answer = samba.parse_smb_negotiate(
            '{"connected": true, "dialect": null, "ok": false, "status": "0xc00000bb", "error": "no dialect"}')
        assert answer.refused and not answer.ok and answer.dialect is None

    def test_no_server_is_not_a_refusal(self):
        answer = samba.parse_smb_negotiate('{"connected": false, "ok": false, "status": null, "error": "x"}')
        assert not answer.refused and not answer.ok

    @pytest.mark.parametrize('output', ['', None, 'Traceback', '[1]', '{"connected": "yes", "ok": 1}'])
    def test_garbage_is_an_empty_answer(self, output):
        answer = samba.parse_smb_negotiate(output)
        assert not answer.connected and not answer.ok and not answer.refused and not answer.signing_required

    def test_a_clear_session(self):
        capture = samba.parse_smb_capture(
            '{"error": null, "frames": 34, "name_seen": true, "output": "putting file", "plain": 34, '
            '"text_seen": true, "transform": 0, "written": true}\n')
        assert capture.written and capture.plain == 34 and not capture.encrypted

    def test_an_encrypted_session(self):
        capture = samba.parse_smb_capture('{"written": true, "frames": 30, "transform": 16, "plain": 6, '
                                          '"text_seen": false, "name_seen": false}')
        assert capture.encrypted

    @pytest.mark.parametrize('changed', [{'written': False}, {'transform': 0}, {'text_seen': True},
                                         {'name_seen': True}, {'transform': True}])
    def test_what_is_not_an_encrypted_session(self, changed):
        document = {'written': True, 'frames': 30, 'transform': 16, 'plain': 6, 'text_seen': False,
                    'name_seen': False}
        document.update(changed)
        assert not samba.parse_smb_capture(json.dumps(document)).encrypted

    def test_the_commands(self):
        assert samba.smb_negotiate_cmd('10.0.0.1', samba.SMB2_DIALECTS) == (
            f'python3 {samba.SMB_PROBE_PATH} 10.0.0.1 --dialects 0202,0210 --timeout 4')
        assert '--dialects' not in samba.smb_negotiate_cmd('10.0.0.1')
        command = samba.smb_capture_cmd('10.0.0.1', 'vault', 'u', "p w", 'n.txt', 'abc')
        assert command == f"python3 {samba.SMB_PROBE_PATH} --capture 10.0.0.1 vault u 'p w' n.txt abc"

    def test_the_probe_is_copied_as_it_is(self):
        scheme = FakeScheme()
        samba.install_smb_probe(scheme, 'probe')
        content, permissions, _ = scheme.files[('probe', samba.SMB_PROBE_PATH)]
        assert content == (_REPO / 'lib' / 'smb_probe.py').read_text() and permissions == 0o755

    def test_the_runners(self):
        grade = FakeGrade('{"connected": true, "ok": true, "dialect": "0311", "signing_required": true}')
        assert samba.smb_negotiate(grade, 'probe', '10.0.0.1', step=2).signing_required
        assert grade.calls[0]['step'] == 2 and grade.calls[0]['allow_error']
        grade = FakeGrade('{"written": true, "transform": 3}')
        assert samba.smb_capture(grade, 'probe', 'h', 's', 'u', 'p', 'n', 't').encrypted


class TestProbeNegotiate:
    @staticmethod
    def answer(dialect=0x0311, security=0x0001, capabilities=0, status=0, contexts=b'', count=0):
        header = struct.pack('<4sHHIHHIIQIIQ16s', smb_probe.SMB2_MAGIC, 64, 0, status, 0, 1, 1, 0, 0, 0, 0, 0,
                             b'\x00' * 16)
        if status:
            return header + struct.pack('<HH', 9, 0) + b'\x00' * 5
        body = struct.pack('<HHHH16sIIIIQQHHI', 65, security, dialect, count, b'\x01' * 16, capabilities,
                           65536, 65536, 65536, 0, 0, 128, 0, 128 if count else 0)
        return header + body + contexts

    def test_the_request_offers_the_dialects(self):
        request = smb_probe.build_negotiate((0x0202, 0x0210), client_guid=b'\x07' * 16)
        size = struct.unpack('>I', request[:4])[0]
        message = request[4:]
        assert size == len(message) and message[:4] == smb_probe.SMB2_MAGIC
        assert struct.unpack('<H', message[12:14])[0] == 0            # command NEGOTIATE
        structure, count, security = struct.unpack('<HHH', message[64:70])
        assert (structure, count, security) == (36, 2, smb_probe.SIGNING_ENABLED)
        assert message[64 + 36:64 + 40] == struct.pack('<HH', 0x0202, 0x0210)
        assert len(message) == 64 + 36 + 4                           # no negotiate context below SMB 3.1.1

    def test_smb_311_brings_its_two_contexts(self):
        request = smb_probe.build_negotiate(smb_probe.ALL_DIALECTS, client_guid=b'\x07' * 16, salt=b'\x05' * 32)
        message = request[4:]
        offset, count = struct.unpack('<IH', message[64 + 28:64 + 34])
        assert count == 2 and offset % 8 == 0
        kind, length = struct.unpack('<HH', message[offset:offset + 4])
        assert kind == smb_probe.CONTEXT_PREAUTH and message[offset + 14:offset + 14 + 32] == b'\x05' * 32
        second = offset + 8 + length + (-length % 8)
        assert struct.unpack('<H', message[second:second + 2])[0] == smb_probe.CONTEXT_ENCRYPTION
        assert struct.unpack('<I', message[64 + 8:64 + 12])[0] & smb_probe.CAP_ENCRYPTION

    def test_the_same_arguments_give_the_same_bytes(self):
        arguments = dict(client_guid=b'\x01' * 16, salt=b'\x02' * 32)
        assert smb_probe.build_negotiate(**arguments) == smb_probe.build_negotiate(**arguments)

    def test_an_answer_that_requires_signing(self):
        result = smb_probe.parse_negotiate(self.answer(dialect=0x0302, security=0x0003,
                                                       capabilities=smb_probe.CAP_ENCRYPTION))
        assert result['ok'] and result['dialect'] == '0302' and result['status'] == '0x00000000'
        assert result['signing_enabled'] and result['signing_required'] and result['encryption_capable']

    def test_smb_311_tells_encryption_by_its_context(self):
        cipher = struct.pack('<HHI', smb_probe.CONTEXT_ENCRYPTION, 4, 0) + struct.pack('<HH', 1, 2) + b'\x00' * 4
        result = smb_probe.parse_negotiate(self.answer(contexts=cipher, count=1))
        assert result['dialect'] == '0311' and result['encryption_capable'] and not result['signing_required']
        without = smb_probe.parse_negotiate(self.answer(capabilities=smb_probe.CAP_ENCRYPTION))
        assert not without['encryption_capable']                     # the capability bit does not count in 3.1.1
        refused = struct.pack('<HHI', smb_probe.CONTEXT_ENCRYPTION, 4, 0) + struct.pack('<HH', 1, 0) + b'\x00' * 4
        assert not smb_probe.parse_negotiate(self.answer(contexts=refused, count=1))['encryption_capable']

    def test_no_dialect_in_common(self):
        result = smb_probe.parse_negotiate(self.answer(status=smb_probe.STATUS_NOT_SUPPORTED))
        assert not result['ok'] and result['status'] == '0xc00000bb' and 'no dialect in common' in result['error']

    @pytest.mark.parametrize('message', [b'', b'\xffSMB' + b'\x00' * 80, smb_probe.SMB2_MAGIC + b'\x00' * 70])
    def test_an_answer_that_is_no_negotiate_answer(self, message):
        result = smb_probe.parse_negotiate(message)
        assert not result['ok'] and result['error']

    def test_the_dialects_of_the_command_line(self):
        assert smb_probe.parse_dialects('0202,0311') == (0x0202, 0x0311)
        for text in ('', '0100', 'smb3', '0202,9999'):
            with pytest.raises(ValueError):
                smb_probe.parse_dialects(text)

    def test_a_real_exchange_with_a_local_server(self):
        """The probe against a socket that answers like a server refusing the dialects."""
        server = socket.socket()
        server.bind(('127.0.0.1', 0))
        server.listen(1)
        seen = {}

        def serve():
            connection, _ = server.accept()
            with connection:
                size = struct.unpack('>I', connection.recv(4))[0]
                seen['request'] = connection.recv(size)
                answer = self.answer(status=smb_probe.STATUS_NOT_SUPPORTED)
                connection.sendall(struct.pack('>I', len(answer)) + answer)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        result = smb_probe.negotiate('127.0.0.1', server.getsockname()[1], (0x0202,), timeout=3)
        thread.join(3)
        server.close()
        assert result['connected'] and not result['ok'] and result['status'] == '0xc00000bb'
        assert seen['request'][:4] == smb_probe.SMB2_MAGIC

    def test_no_server_never_raises(self):
        closed = socket.socket()
        closed.bind(('127.0.0.1', 0))
        port = closed.getsockname()[1]
        closed.close()
        result = smb_probe.negotiate('127.0.0.1', port, timeout=1)
        assert not result['connected'] and not result['ok'] and result['error']


class TestProbeCapture:
    HOST = bytes([10, 0, 0, 9])

    @staticmethod
    def frame(source, destination, sport, dport, payload, protocol=6, ethertype=0x0800):
        tcp = struct.pack('!HHIIBBHHH', sport, dport, 0, 0, 5 << 4, 0x18, 1000, 0, 0) + payload
        ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 0, 0, 64, protocol, 0, source, destination)
        return b'\x02' * 6 + b'\x04' * 6 + struct.pack('!H', ethertype) + ip + tcp

    def test_the_payload_of_both_directions(self):
        other = bytes([10, 0, 0, 1])
        assert smb_probe.smb_payload(self.frame(other, self.HOST, 40000, 445, b'abc'), self.HOST) == b'abc'
        assert smb_probe.smb_payload(self.frame(self.HOST, other, 445, 40000, b'xyz'), self.HOST) == b'xyz'

    def test_other_frames_have_no_payload(self):
        other = bytes([10, 0, 0, 1])
        assert smb_probe.smb_payload(self.frame(other, self.HOST, 40000, 80, b'abc'), self.HOST) == b''
        assert smb_probe.smb_payload(self.frame(other, other, 40000, 445, b'abc'), self.HOST) == b''
        assert smb_probe.smb_payload(self.frame(other, self.HOST, 40000, 445, b'abc', protocol=17), self.HOST) == b''
        assert smb_probe.smb_payload(self.frame(other, self.HOST, 40000, 445, b'abc', ethertype=0x86dd),
                                     self.HOST) == b''
        assert smb_probe.smb_payload(b'\x00' * 20, self.HOST) == b''

    def test_the_padding_of_a_short_frame_is_not_payload(self):
        other = bytes([10, 0, 0, 1])
        frame = self.frame(other, self.HOST, 40000, 445, b'ab') + b'\x00' * 6
        assert smb_probe.smb_payload(frame, self.HOST) == b'ab'

    def test_a_clear_and_an_encrypted_session(self):
        name, text = 'report.txt', '0b2afe6a737b0cd4'
        clear = [smb_probe.SMB2_MAGIC + b'..' + name.encode('utf-16-le'), smb_probe.SMB2_MAGIC + text.encode()]
        counted = smb_probe.count_capture(clear, name, text)
        assert counted == {'frames': 2, 'transform': 0, 'plain': 2, 'text_seen': True, 'name_seen': True}
        encrypted = [smb_probe.SMB2_MAGIC + b'negotiate', smb_probe.SMB3_TRANSFORM_MAGIC + b'\x91\x12\x55' * 20]
        counted = smb_probe.count_capture(encrypted, name, text)
        assert counted == {'frames': 2, 'transform': 1, 'plain': 1, 'text_seen': False, 'name_seen': False}

    def test_a_name_in_ascii_is_not_the_name_on_the_wire(self):
        assert not smb_probe.count_capture([b'report.txt'], 'report.txt', 'zz')['name_seen']


# ---------------------------------------------------------------------------
# the server side
# ---------------------------------------------------------------------------


class TestServerSide:
    def test_a_rendered_file_is_read_back(self):
        shares = {'team': {'path': '/srv/samba/team', 'valid users': '@design', 'read only': 'no'},
                  'public': {'path': '/srv/samba/public', 'guest ok': 'yes'}}
        text = samba.render_smb_conf(shares, {'server min protocol': 'SMB3'})
        parsed = samba.parse_smb_conf(text)
        assert list(parsed) == ['global', 'team', 'public']
        assert parsed['team'] == shares['team'] and parsed['public'] == shares['public']
        assert parsed['global']['server min protocol'] == 'SMB3'
        assert parsed['global']['map to guest'] == 'bad user'

    def test_a_share_block(self):
        assert samba.render_share('a', {'path': '/x', 'read only': 'no'}) == '[a]\n   path = /x\n   read only = no\n'

    def test_the_file_as_testparm_prints_it(self):
        text = ('# Global parameters\n[global]\n\tmap to guest = Bad User\n\tserver signing = required\n'
                '\tidmap config * : backend = tdb\n\n\n[Team Share]\n\tpath = /srv/x\n\tRead Only = No\n; old\n')
        parsed = samba.parse_smb_conf(text)
        assert parsed['global']['server signing'] == 'required'
        assert parsed['global']['idmap config * : backend'] == 'tdb'
        assert parsed['team share'] == {'path': '/srv/x', 'read only': 'No'}

    @pytest.mark.parametrize('text', ['', None, 'no section = here\n'])
    def test_nothing_to_read(self, text):
        assert samba.parse_smb_conf(text) == {}

    @pytest.mark.parametrize('value, expected', [('yes', True), ('Yes', True), ('TRUE', True), ('1', True),
                                                 ('on', True), ('no', False), ('0', False), ('maybe', False)])
    def test_booleans(self, value, expected):
        assert samba.smb_bool(value) is expected

    def test_a_missing_boolean_takes_the_default(self):
        assert samba.smb_bool(None) is False and samba.smb_bool(None, default=True) is True

    def test_the_owner_of_a_file_of_a_share(self):
        command = samba.share_file_stat_cmd('team', 'a b.txt')
        assert '--section-name=team --parameter-name=path' in command and "'a b.txt'" in command
        assert sh_syntax_ok(command)
        assert samba.parse_stat('STAT priya dossiers 660\n') == ('priya', 'dossiers', '660')
        assert samba.parse_stat('noise\nSTAT root root 2770\n') == ('root', 'root', '2770')
        for output in ('STAT \n', 'STAT', '', None, 'STAT a b\n'):
            assert samba.parse_stat(output) is None

    def test_a_file_planted_and_removed_as_root(self):
        write = samba.share_file_write_cmd('public', 'check.txt', 'abc')
        assert '[ -n "$d" ] && [ -d "$d" ]' in write and '> "$d"/check.txt' in write and 'chmod 644' in write
        assert write.endswith('; true') and sh_syntax_ok(write)
        remove = samba.share_file_remove_cmd('public', ['a.txt', 'b.d'])
        assert '[ -n "$d" ] && rm -rf "$d"/a.txt "$d"/b.d' in remove and sh_syntax_ok(remove)

    def test_a_samba_password(self):
        command = samba.samba_password_cmd('alice', "Maple-12 $x")
        assert command.count("'Maple-12 $x'") == 2 and 'smbpasswd -s -a alice' in command
        assert sh_syntax_ok(command)


# ---------------------------------------------------------------------------
# a CIFS mount
# ---------------------------------------------------------------------------

# findmnt -rn of a mount of the lab (the kernel adds its own options)
FINDMNT = ('//192.168.133.42/bench /srv/remote cifs rw,relatime,vers=3.1.1,cache=strict,upcall_target=app,'
           'username=karim,uid=1544,forceuid,gid=1544,forcegid,addr=192.168.133.42,file_mode=0660,dir_mode=0770,'
           'soft,nounix,serverino,mapposix,reparse=nfs,rsize=4194304,wsize=4194304,bsize=1048576\n')
FSTAB = ('# UNCONFIGURED FSTAB FOR BASE SYSTEM\n'
         '//192.168.133.42/bench /srv/remote cifs credentials=/root/.smb-bench,uid=rosa,gid=rosa,file_mode=0660,'
         'dir_mode=0770,_netdev,nofail 0 0\n')


class TestMounts:
    def test_a_mounted_share(self):
        mount, = samba.parse_findmnt(FINDMNT)
        assert (mount.source, mount.target, mount.fstype) == ('//192.168.133.42/bench', '/srv/remote', 'cifs')
        assert mount.options['uid'] == '1544' and mount.options['file_mode'] == '0660'
        assert mount.options['forceuid'] == '' and mount.options['vers'] == '3.1.1'
        assert samba.unc_parts(mount.source) == ('192.168.133.42', 'bench')

    def test_the_fstab(self):
        entry, = samba.parse_fstab(FSTAB)
        assert entry.fstype == 'cifs' and entry.options['uid'] == 'rosa' and entry.options['nofail'] == ''
        assert samba.mount_credentials(entry) == '/root/.smb-bench' and not samba.mount_has_password(entry)

    def test_a_rendered_line_is_read_back(self):
        line = samba.render_cifs_fstab_line('10.0.0.2', 'work', '/mnt/work', '/root/.c', 'ana', 'ana', '0640', '0750')
        assert line.endswith(' 0 0\n')
        entry = samba.mount_at(samba.parse_fstab(line), '/mnt/work/')
        assert entry.source == '//10.0.0.2/work' and entry.options['dir_mode'] == '0750'
        assert samba.mount_credentials(entry) == '/root/.c'

    def test_a_password_in_the_options(self):
        entry, = samba.parse_fstab('//h/s /mnt cifs username=u,password=secret,uid=1 0 0\n')
        assert samba.mount_has_password(entry) and samba.mount_credentials(entry) is None
        assert samba.mount_has_password(samba.parse_fstab('//h/s /mnt cifs cred=/c,pass=x 0 0\n')[0])
        assert not samba.mount_has_password(None) and samba.mount_credentials(None) is None

    def test_spaces_written_as_escapes(self):
        entry, = samba.parse_fstab('//h/my\\040share /mnt/a\\040b cifs ro 0 0\n')
        assert entry.source == '//h/my share' and entry.target == '/mnt/a b'
        mount, = samba.parse_findmnt('//h/s /mnt/a\\x20b cifs rw\n')
        assert mount.target == '/mnt/a b'

    def test_the_last_entry_of_a_directory_wins(self):
        mounts = samba.parse_fstab('//h/a /mnt cifs ro 0 0\n//h/b /mnt cifs rw 0 0\n//h/c /other cifs rw 0 0\n')
        assert samba.mount_at(mounts, '/mnt').source == '//h/b'
        assert samba.mount_at(mounts, '/nowhere') is None and samba.mount_at([], '/mnt') is None

    @pytest.mark.parametrize('source, expected', [
        ('//NAS/Work', ('nas', 'work')), ('//10.0.0.1/a/b/c', ('10.0.0.1', 'a')),
        ('\\\\nas\\work', ('nas', 'work')), ('nas:/work', None), ('//nas', None), ('', None), (None, None)])
    def test_the_parts_of_a_unc(self, source, expected):
        assert samba.unc_parts(source) == expected

    @pytest.mark.parametrize('text, expected', [('0640', 0o640), ('640', 0o640), ('2770', 0o2770), ('', None),
                                                ('rw', None), (None, None), ('0689', None)])
    def test_modes(self, text, expected):
        assert samba.mode_value(text) == expected

    def test_empty_outputs(self):
        assert samba.parse_findmnt('') == [] and samba.parse_findmnt(None) == []
        assert samba.parse_fstab('# only a comment\n\nproc /proc\n') == []
        assert samba.parse_mount_options(None) == {} and samba.parse_mount_options('rw,,a=1') == {'rw': '', 'a': '1'}

    def test_the_findmnt_command(self):
        assert samba.findmnt_cmd() == 'findmnt -rn -t cifs -o SOURCE,TARGET,FSTYPE,OPTIONS 2>/dev/null'


class TestCredentials:
    def test_a_rendered_file_is_read_back(self):
        text = samba.render_credentials('karim', 'Maple-1=2')
        assert text == 'username=karim\npassword=Maple-1=2\n'
        assert samba.parse_credentials(text) == {'username': 'karim', 'password': 'Maple-1=2'}
        assert samba.parse_credentials(' Username = a \n\nnoise\n=x\n') == {'username': 'a'}

    def test_what_the_grader_reads_of_it(self):
        found = samba.parse_cifs_credentials('CRED /root/.smb-x\nSTAT root root 600\nUSERNAME karim\n')
        assert found == samba.CredentialsFile('/root/.smb-x', 'root', 'root', 0o600, 'karim')
        assert found.private

    @pytest.mark.parametrize('output', ['CRED /root/.c\nSTAT root root 644\nUSERNAME a\n',
                                        'CRED /root/.c\nSTAT rosa rosa 600\nUSERNAME a\n',
                                        'CRED /root/.c\n', 'CRED \n', '', None])
    def test_a_file_that_is_not_private(self, output):
        assert not samba.parse_cifs_credentials(output).private

    def test_the_command_never_prints_the_password(self):
        command = samba.cifs_credentials_cmd('/mnt/work/')
        assert 'awk -v t=/mnt/work ' in command and 'password' not in command.lower()
        assert sh_syntax_ok(command)

    @pytest.mark.skipif(sys.platform != 'linux', reason='GNU stat and sed')
    def test_the_command_on_real_files(self, tmp_path):
        credentials = tmp_path / 'cred'
        credentials.write_text('username = karim\npassword=Secret-1\n')
        credentials.chmod(0o600)
        fstab = tmp_path / 'fstab'
        fstab.write_text(f'# //h/s /mnt/work cifs credentials=/nowhere 0 0\n'
                         f'//h/other /mnt/other cifs credentials=/else 0 0\n'
                         f'//h/s /mnt/work cifs uid=1,credentials={credentials},nofail 0 0\n')
        output = subprocess.run(['sh', '-c', samba.cifs_credentials_cmd('/mnt/work', str(fstab))],
                                capture_output=True, text=True).stdout
        found = samba.parse_cifs_credentials(output)
        assert found.path == str(credentials) and found.mode == 0o600 and found.username == 'karim'
        assert 'Secret-1' not in output
        output = subprocess.run(['sh', '-c', samba.cifs_credentials_cmd('/mnt/none', str(fstab))],
                                capture_output=True, text=True).stdout
        assert samba.parse_cifs_credentials(output) == samba.CredentialsFile()
