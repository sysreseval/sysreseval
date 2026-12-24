"""Unit tests of lib/ftp.py: the curl command builder (checked with ``sh -n``), the reader of
its verbose log on dialogues recorded from vsftpd 3.0.5 and curl 8.14 (Debian 13), the
connection made from the FTP data port, run here against local sockets, and the reader and the
renderer of ``vsftpd.conf``."""
import shlex
import socket
import subprocess
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import ftp  # noqa: E402


class FakeGrade:
    def __init__(self, output=''):
        self.output = output
        self.calls = []

    def test(self, machine, command, step=1, timeout=None, allow_error=False, **kw):
        self.calls.append({'machine': machine, 'command': command, 'step': step, 'timeout': timeout,
                           'allow_error': allow_error})
        return self.output, 0


def sh_syntax_ok(command: str) -> bool:
    return subprocess.run(['sh', '-n', '-c', command], capture_output=True).returncode == 0


TLS_START = '''* Added ftp.atelier.test:21:172.18.20.32 to DNS cache
*   Trying 172.18.20.32:21...
* Connected to ftp.atelier.test (172.18.20.32) port 21
< 220 (vsFTPd 3.0.5)
> AUTH SSL
< 234 Proceed with negotiation.
} [5 bytes data]
* TLSv1.3 (OUT), TLS handshake, Client hello (1):
*  CAfile: /etc/ssl/lab-ca.pem
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / secp256r1 / RSASSA-PSS
* Server certificate:
*  subject: CN=ftp.atelier.test
*  subjectAltName: host "ftp.atelier.test" matched cert's "ftp.atelier.test"
*  issuer: CN=File services lab CA
*  SSL certificate verify ok.
> USER nadia
{ [5 bytes data]
< 331 Please specify the password.
> PASS Quartz-9766
< 230 Login successful.
> PBSZ 0
< 200 PBSZ set to 0.
> PROT P
< 200 PROT now Private.
> PWD
< 257 "/" is the current directory
* Entry path is '/'
'''

FTPS_DOWNLOAD = TLS_START + '''> CWD deliveries
< 250 Directory successfully changed.
> EPSV
* Connect data stream passively
< 229 Entering Extended Passive Mode (|||55801|)
* Connecting to 172.18.20.32 (172.18.20.32) port 55801
> TYPE I
< 200 Switching to Binary mode.
> SIZE sre-check-0ee91ab2.txt
< 213 17
> RETR sre-check-0ee91ab2.txt
< 150 Opening BINARY mode data connection for sre-check-0ee91ab2.txt (17 bytes).
* Connected 2nd connection to 172.18.20.32 port 55801
< 226 Transfer complete.
* Connection #0 to host ftp.atelier.test left intact
@@SRE-FTP-EXIT@@ 0
@@SRE-FTP-BODY@@
0ee91ab2eb4d7461
'''

CLEAR_LOGIN_REFUSED = '''*   Trying 172.18.20.32:21...
* Connected to 172.18.20.32 (172.18.20.32) port 21
< 220 (vsFTPd 3.0.5)
> USER nadia
< 530 Non-anonymous sessions must use encryption.
* Access denied: 530
* closing connection #0
curl: (67) Access denied: 530
@@SRE-FTP-EXIT@@ 67
@@SRE-FTP-BODY@@
'''

JAIL = TLS_START + '''> CWD /etc
< 550 Failed to change directory.
* QUOT command failed with 550
curl: (21) QUOT command failed with 550
@@SRE-FTP-EXIT@@ 21
@@SRE-FTP-BODY@@
'''

ANONYMOUS_LIST = '''* Connected to 172.18.20.32 (172.18.20.32) port 21
< 220 (vsFTPd 3.0.5)
> USER anonymous
< 331 Please specify the password.
> PASS ftp@example.com
< 230 Login successful.
> PWD
< 257 "/" is the current directory
> EPSV
< 229 Entering Extended Passive Mode (|||55803|)
> TYPE A
< 200 Switching to ASCII mode.
> NLST
< 150 Here comes the directory listing.
< 226 Directory send OK.
@@SRE-FTP-EXIT@@ 0
@@SRE-FTP-BODY@@
pricelist.txt
readme.txt
'''

ACTIVE_DOWNLOAD = '''* Connected to 172.18.20.32 (172.18.20.32) port 21
< 220 (vsFTPd 3.0.5)
> USER anonymous
< 331 Please specify the password.
> PASS ftp@example.com
< 230 Login successful.
> PWD
< 257 "/" is the current directory
> PORT 192,168,133,70,185,43
< 200 PORT command successful. Consider using PASV.
* Connect data stream actively
> TYPE I
< 200 Switching to Binary mode.
> RETR pricelist.txt
* Connected 2nd connection to 172.18.20.32 port 20
< 150 Opening BINARY mode data connection for pricelist.txt (13 bytes).
< 226 Transfer complete.
@@SRE-FTP-EXIT@@ 0
@@SRE-FTP-BODY@@
1ca00729ec3b
'''

NO_SERVER = '''*   Trying 10.0.0.9:21...
* connect to 10.0.0.9 port 21 from 10.0.0.1 port 40000 failed: Connection refused
curl: (7) Failed to connect to 10.0.0.9 port 21 after 0 ms: Could not connect to server
@@SRE-FTP-EXIT@@ 7
@@SRE-FTP-BODY@@
'''


# ---------------------------------------------------------------------------
# the command
# ---------------------------------------------------------------------------


class TestCommand:
    def test_an_anonymous_download(self):
        command = ftp.ftp_curl_cmd('10.0.0.9', 'a.txt')
        assert command.startswith(f'rm -f {ftp.BODY_FILE}; curl -sS -v -m 12 --connect-timeout 8 ')
        assert f'-o {ftp.BODY_FILE} ftp://10.0.0.9/a.txt 2>&1' in command
        assert ' -u ' not in command and '--ssl-reqd' not in command and ' -P ' not in command
        assert command.endswith(f'echo "{ftp.BODY_MARK}"; cat {ftp.BODY_FILE} 2>/dev/null')
        assert command.index(ftp.EXIT_MARK) < command.index(ftp.BODY_MARK)
        assert sh_syntax_ok(command)

    def test_the_timeouts_leave_room_for_a_delayed_refusal(self):
        """vsftpd waits before the 530 of a refused login: a connect timeout of 3 s cut it."""
        words = shlex.split(ftp.ftp_curl_cmd('h').split('; ')[1])
        assert int(words[words.index('--connect-timeout') + 1]) >= 8
        assert int(words[words.index('-m') + 1]) >= 12

    def test_ftps_with_the_name_of_the_certificate(self):
        command = ftp.ftp_curl_cmd('10.0.0.9', 'a.txt', 'nadia', 'Pw-1', tls=True, cacert='/etc/ssl/ca.pem',
                                   name='ftp.example.test')
        assert '--resolve ftp.example.test:21:10.0.0.9 --ssl-reqd --cacert /etc/ssl/ca.pem -u nadia:Pw-1' in command
        assert 'ftp://ftp.example.test/a.txt' in command and 'ftp://10.0.0.9' not in command

    def test_tls_without_a_ca_uses_the_store_of_the_machine(self):
        command = ftp.ftp_curl_cmd('h', tls=True)
        assert '--ssl-reqd' in command and '--cacert' not in command and '-k' not in shlex.split(command)

    def test_active_mode(self):
        assert ' -P - --disable-eprt ' in ftp.ftp_curl_cmd('h', 'a.txt', active=True)

    def test_an_upload_makes_its_file_first(self):
        command = ftp.ftp_curl_cmd('h', 'in/a.txt', 'u', 'p', upload=('/tmp/.up', 'one line'))
        assert command.index("printf \"%s\\n\" 'one line' > /tmp/.up") < command.index('curl ')
        assert ' -T /tmp/.up ' in command and sh_syntax_ok(command)

    def test_raw_commands_head_and_listing(self):
        command = ftp.ftp_curl_cmd('h', 'a.txt', quote=('MKD x.d', 'RMD x.d'), head=True)
        assert "-Q 'MKD x.d' -Q 'RMD x.d' -I " in command
        assert ' -l ' in ftp.ftp_curl_cmd('h', list_only=True)

    def test_a_password_with_shell_characters(self):
        command = ftp.ftp_curl_cmd('h', 'a', 'u', "p'$(id)")
        assert sh_syntax_ok(command) and '$(id)' in command
        assert shlex.split(command.split('; ')[1])[8] == "u:p'$(id)"

    def test_an_empty_password(self):
        assert ' -u u: ' in ftp.ftp_curl_cmd('h', 'a', 'u')

    def test_the_runner(self):
        grade = FakeGrade(FTPS_DOWNLOAD)
        transfer = ftp.ftp_curl(grade, 'probe', '10.0.0.9', 'a.txt', step=2, user='u', password='p', max_time=6)
        call, = grade.calls
        assert (call['machine'], call['step'], call['timeout'], call['allow_error']) == ('probe', 2, 16, True)
        assert ' -m 6 ' in call['command'] and transfer.ok
        ftp.ftp_curl(grade, 'probe', '10.0.0.9')
        assert grade.calls[1]['timeout'] == 22


# ---------------------------------------------------------------------------
# the log
# ---------------------------------------------------------------------------


class TestLog:
    def test_an_ftps_download(self):
        transfer = ftp.parse_ftp_curl(FTPS_DOWNLOAD)
        assert transfer.ok and transfer.answered and transfer.logged_in and not transfer.login_refused
        assert transfer.tls and transfer.certificate_ok
        assert transfer.passive_ports == [55801] and transfer.body == '0ee91ab2eb4d7461'
        assert transfer.sent('EPSV') and transfer.sent('retr') and not transfer.sent('PORT')
        assert transfer.codes[:3] == [220, 234, 331] and transfer.replied(226)
        assert ftp.EXIT_MARK not in transfer.log and ftp.BODY_MARK not in transfer.log

    def test_the_password_is_among_the_commands_and_not_a_verb(self):
        transfer = ftp.parse_ftp_curl(FTPS_DOWNLOAD)
        assert 'PASS Quartz-9766' in transfer.commands and not transfer.sent('Quartz-9766')

    def test_a_login_refused_without_tls(self):
        transfer = ftp.parse_ftp_curl(CLEAR_LOGIN_REFUSED)
        assert transfer.exit_code == ftp.CURL_LOGIN_DENIED and not transfer.ok
        assert transfer.answered and transfer.login_refused and not transfer.logged_in and not transfer.tls
        assert transfer.replies[-1] == (530, 'Non-anonymous sessions must use encryption.')

    def test_a_raw_command_refused(self):
        transfer = ftp.parse_ftp_curl(JAIL)
        assert transfer.exit_code == ftp.CURL_QUOTE_ERROR and transfer.logged_in and transfer.replied(550)
        assert not transfer.login_refused and transfer.body == ''

    def test_a_listing(self):
        transfer = ftp.parse_ftp_curl(ANONYMOUS_LIST)
        assert transfer.body.splitlines() == ['pricelist.txt', 'readme.txt']
        assert transfer.logged_in and not transfer.tls and not transfer.certificate_ok
        assert transfer.passive_ports == [55803]

    def test_an_active_transfer(self):
        transfer = ftp.parse_ftp_curl(ACTIVE_DOWNLOAD)
        assert transfer.ok and transfer.sent('PORT') and transfer.passive_ports == []
        assert transfer.body == '1ca00729ec3b'

    def test_the_port_of_a_227(self):
        transfer = ftp.parse_ftp_curl('< 227 Entering Passive Mode (10,0,0,9,195,80).\n< 229 no port here\n')
        assert transfer.passive_ports == [195 * 256 + 80]

    def test_the_ports_of_several_data_connections(self):
        log = '< 229 Entering Extended Passive Mode (|||50001|)\n< 229 Entering Extended Passive Mode (|||50007|)\n'
        assert ftp.parse_ftp_curl(log).passive_ports == [50001, 50007]

    def test_a_reply_on_several_lines(self):
        transfer = ftp.parse_ftp_curl('< 220-Welcome\n< 220 ready\n')
        assert transfer.replies == [(220, 'Welcome'), (220, 'ready')]

    def test_no_server(self):
        transfer = ftp.parse_ftp_curl(NO_SERVER)
        assert transfer.exit_code == 7 and not transfer.answered and not transfer.login_refused
        assert transfer.replies == [] and transfer.commands == []

    @pytest.mark.parametrize('output', ['', None, 'noise without marks'])
    def test_nothing_to_read(self, output):
        transfer = ftp.parse_ftp_curl(output)
        assert transfer.exit_code is None and not transfer.ok and not transfer.answered and transfer.body == ''

    def test_a_timeout_of_the_test_itself(self):
        transfer = ftp.parse_ftp_curl('< 220 (vsFTPd 3.0.5)\n@@SRE-FTP-EXIT@@ 28\n@@SRE-FTP-BODY@@\n')
        assert transfer.exit_code == ftp.CURL_TIMEOUT and transfer.answered and not transfer.ok

    def test_a_tls_start_refused_is_no_tls(self):
        log = '< 220 ok\n> AUTH SSL\n< 530 Please login with USER and PASS.\n@@SRE-FTP-EXIT@@ 64\n'
        transfer = ftp.parse_ftp_curl(log)
        assert not transfer.tls and transfer.exit_code == ftp.CURL_TLS_REQUIRED_FAILED

    def test_a_certificate_that_curl_refuses(self):
        log = ('< 220 ok\n> AUTH SSL\n< 234 Proceed with negotiation.\n'
               '* SSL certificate problem: unable to get local issuer certificate\n@@SRE-FTP-EXIT@@ 60\n')
        transfer = ftp.parse_ftp_curl(log)
        assert not transfer.tls and not transfer.certificate_ok and transfer.exit_code == ftp.CURL_CERTIFICATE

    def test_the_body_keeps_its_inner_lines(self):
        transfer = ftp.parse_ftp_curl('@@SRE-FTP-EXIT@@ 0\n@@SRE-FTP-BODY@@\n\na\n\nb\n\n')
        assert transfer.body == 'a\n\nb'


# ---------------------------------------------------------------------------
# a connection from the data port
# ---------------------------------------------------------------------------


class TestFromPort:
    def test_the_command_is_one_line(self):
        """A command of a test is cut at its newlines: two lines were two broken commands."""
        command = ftp.tcp_from_port_cmd('10.0.0.9', 50021)
        assert '\n' not in command and command.startswith('python3 -c ') and sh_syntax_ok(command)
        code, = shlex.split(command)[2:]
        compile(code, 'probe', 'exec')
        assert 's.bind(("", 20))' in code and '("10.0.0.9", 50021)' in code and 's.settimeout(3)' in code

    def test_other_ports_and_timeout(self):
        code = shlex.split(ftp.tcp_from_port_cmd('10.0.0.9', 80, source_port=1020, timeout=5))[2]
        assert 's.bind(("", 1020))' in code and '("10.0.0.9", 80)' in code and 's.settimeout(5)' in code

    @staticmethod
    def run(port, timeout=1):
        """The command against 127.0.0.1, from a free port (20 needs root)."""
        free = socket.socket()
        free.bind(('127.0.0.1', 0))
        source = free.getsockname()[1]
        free.close()
        command = ftp.tcp_from_port_cmd('127.0.0.1', port, source_port=source, timeout=timeout)
        code = shlex.split(command)[2]
        return subprocess.run([sys.executable, '-c', code], capture_output=True, text=True, timeout=20).stdout

    def test_a_listening_port_is_open(self):
        server = socket.socket()
        server.bind(('127.0.0.1', 0))
        server.listen(1)
        try:
            assert ftp.parse_tcp_verdict(self.run(server.getsockname()[1])) == 'open'
        finally:
            server.close()

    def test_a_closed_port_is_refused(self):
        closed = socket.socket()
        closed.bind(('127.0.0.1', 0))
        port = closed.getsockname()[1]
        closed.close()
        assert ftp.parse_tcp_verdict(self.run(port)) == 'refused'

    @pytest.mark.parametrize('output, verdict', [
        ('VERDICT open\n', 'open'), ('VERDICT dropped\n', 'dropped'), ('noise\nVERDICT refused\n', 'refused'),
        ('VERDICT maybe\n', 'error'), ('VERDICT\n', 'error'), ('', 'error'), (None, 'error'),
        ('Traceback (most recent call last):\nOSError: [Errno 98] Address already in use\n', 'error')])
    def test_the_verdicts(self, output, verdict):
        assert ftp.parse_tcp_verdict(output) == verdict

    def test_the_runner(self):
        grade = FakeGrade('VERDICT dropped\n')
        assert ftp.tcp_from_port(grade, 'ftp1', '10.0.0.9', 50021, step=2) == 'dropped'
        call, = grade.calls
        assert (call['machine'], call['step'], call['timeout'], call['allow_error']) == ('ftp1', 2, 11, True)


# ---------------------------------------------------------------------------
# vsftpd.conf
# ---------------------------------------------------------------------------


class TestVsftpdConf:
    def test_a_rendered_file_is_read_back(self):
        options = {'ssl_enable': 'YES', 'pasv_min_port': '50000', 'pasv_max_port': '50010', 'listen': 'YES'}
        text = ftp.render_vsftpd_conf(options)
        conf = ftp.parse_vsftpd_conf(text)
        assert conf == {**ftp.VSFTPD_BASE, **options}
        assert all('=' in line and ' ' not in line for line in text.splitlines())

    def test_an_option_of_the_base_is_replaced_in_place(self):
        text = ftp.render_vsftpd_conf({'listen': 'NO'})
        assert text.count('listen=') == 1 and text.startswith('listen=NO\n')

    def test_another_base(self):
        assert ftp.render_vsftpd_conf({'a': '1'}, base={}) == 'a=1\n'

    def test_what_vsftpd_does_not_read_is_left_out(self):
        conf = ftp.parse_vsftpd_conf('# comment\n\nssl_enable = YES\n  #x=1\nWrite_Enable=YES \n'
                                     'local_enable=NO\nlocal_enable=YES\nrsa_cert_file=/etc/ssl/a=b.pem\n')
        assert conf == {'write_enable': 'YES', 'local_enable': 'YES', 'rsa_cert_file': '/etc/ssl/a=b.pem'}

    @pytest.mark.parametrize('text', ['', None])
    def test_nothing_to_read(self, text):
        assert ftp.parse_vsftpd_conf(text) == {}

    @pytest.mark.parametrize('value, expected', [('YES', True), ('yes', True), ('TRUE', True), ('1', True),
                                                 ('NO', False), ('0', False), ('', False), ('on', False)])
    def test_booleans(self, value, expected):
        assert ftp.vsftpd_enabled({'x': value}, 'X') is expected

    def test_a_missing_option_takes_the_default(self):
        assert ftp.vsftpd_enabled({}, 'x') is False and ftp.vsftpd_enabled({}, 'x', default=True) is True
