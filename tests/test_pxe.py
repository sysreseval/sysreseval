"""Unit tests of lib/pxe.py and lib/pxe_probe.py (the network boot played on the wire), and of
what lib/dhcp_probe.py gained for it: the stand-in boot files, the renderers read back, the
reader of the probe's JSON, one file asked by TFTP with curl (outputs recorded from tftpd-hpa
5.2 and curl 8.14), and the probe itself: the DHCP options of each client, the choice of an
offer, the TFTP client against a local server, the HTTP client, the reader of an iPXE script
and the boot of each kind of client with the downloads replaced."""
import hashlib
import http.server
import json
import shlex
import socket
import struct
import subprocess
import sys
import threading
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import dhcp_probe  # noqa: E402
import pxe  # noqa: E402
import pxe_probe  # noqa: E402


class FakeGrade:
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


# ---------------------------------------------------------------------------
# stand-in boot files
# ---------------------------------------------------------------------------


class TestBootFiles:
    def test_the_bytes_depend_on_the_seed_and_the_name_only(self):
        first = pxe.boot_file_bytes(1234, 'vmlinuz', 4096)
        assert len(first) == 4096 and first == pxe.boot_file_bytes(1234, 'vmlinuz', 4096)
        assert first != pxe.boot_file_bytes(1235, 'vmlinuz', 4096)
        assert first != pxe.boot_file_bytes(1234, 'initrd.img', 4096)
        assert pxe.boot_file_bytes(1234, 'vmlinuz', 100) == first[:100]

    def test_the_digest_is_the_one_of_the_bytes(self):
        assert pxe.boot_file_sha256('s', 'k', 5000) == hashlib.sha256(pxe.boot_file_bytes('s', 'k', 5000)).hexdigest()

    def test_the_command_writes_the_same_bytes(self, tmp_path):
        target = tmp_path / 'a file'
        command = pxe.boot_file_command(77, "vm'linuz", 3000, str(target))
        assert '\n' not in command and sh_syntax_ok(command)
        code = shlex.split(command)[2]
        with open(target, 'wb') as out:
            subprocess.run([sys.executable, '-c', code], stdout=out, check=True)
        assert target.read_bytes() == pxe.boot_file_bytes(77, "vm'linuz", 3000)


# ---------------------------------------------------------------------------
# what a student writes
# ---------------------------------------------------------------------------


class TestRenderers:
    def test_the_dhcp_lines_send_each_client_to_its_file(self):
        text = pxe.render_pxe_dhcp_options('10.0.0.2', 'pxe/undionly.kpxe', 'efi/ipxe.efi', 'http://10.0.0.2/b.ipxe')
        lines = text.splitlines()
        assert lines[0] == '  next-server 10.0.0.2;'
        assert lines[1] == '  if exists user-class and option user-class = "iPXE" {'
        assert lines[2].strip() == 'filename "http://10.0.0.2/b.ipxe";'
        assert 'option arch = 00:07 or option arch = 00:09' in lines[3]
        assert lines[4].strip() == 'filename "efi/ipxe.efi";' and lines[6].strip() == 'filename "pxe/undionly.kpxe";'
        assert text.count('{') == text.count('}') == 3
        assert pxe.ARCH_DECLARATION == 'option arch code 93 = unsigned integer 16;'

    def test_the_iPXE_test_comes_first(self):
        """iPXE on a BIOS machine also announces architecture 0: tested last it would get the boot
        program again."""
        text = pxe.render_pxe_dhcp_options('s', 'b', 'e', 'u', indent='')
        assert text.index('user-class') < text.index('option arch') < text.index('filename "b"')

    def test_a_script_is_read_back_by_the_probe(self):
        text = pxe.render_ipxe_script('vmlinuz-9', 'initrd-9.img', 'console=ttyS0 lab=abc')
        assert text == '#!ipxe\nkernel vmlinuz-9 console=ttyS0 lab=abc\ninitrd initrd-9.img\nboot\n'
        script = pxe_probe.parse_ipxe_script(text, 'http://10.0.0.2/boot/menu.ipxe')
        assert script['shebang'] and script['boot']
        assert script['kernel'] == 'http://10.0.0.2/boot/vmlinuz-9'
        assert script['kernel_args'] == 'console=ttyS0 lab=abc'
        assert script['initrds'] == ['http://10.0.0.2/boot/initrd-9.img']

    def test_a_kernel_without_arguments(self):
        assert pxe.render_ipxe_script('k', 'i').splitlines()[1] == 'kernel k'

    def test_the_tftpd_file_is_read_back(self):
        text = pxe.render_tftpd_default('/srv/netboot', options='--secure --create')
        assert pxe.parse_tftpd_default(text) == {'TFTP_USERNAME': 'tftp', 'TFTP_DIRECTORY': '/srv/netboot',
                                                 'TFTP_ADDRESS': ':69', 'TFTP_OPTIONS': '--secure --create'}

    def test_the_tftpd_file_of_a_student(self):
        values = pxe.parse_tftpd_default("# TFTP_DIRECTORY=\"/old\"\nTFTP_DIRECTORY='/a b'\n TFTP_ADDRESS = 0.0.0.0:69 \n"
                                         'TFTP_OPTIONS=--secure\nTFTP_OPTIONS="-s -v"\nOTHER=1\n')
        assert values == {'TFTP_DIRECTORY': '/a b', 'TFTP_ADDRESS': '0.0.0.0:69', 'TFTP_OPTIONS': '-s -v'}
        assert pxe.parse_tftpd_default(None) == {} and pxe.parse_tftpd_default('') == {}


# ---------------------------------------------------------------------------
# one file by TFTP with curl
# ---------------------------------------------------------------------------


class TestTftpFetch:
    SHA = '391bfe580ec9f823d046ee390765d6c389f482b9a8b9fae0f90871cd8ff57828'

    def test_the_command(self):
        command = pxe.tftp_fetch_cmd('10.0.0.2', 'pxe/undionly.kpxe')
        assert command.startswith(f'rm -f {pxe.TFTP_FILE}; curl -sS -m 6 -o {pxe.TFTP_FILE} '
                                  'tftp://10.0.0.2/pxe/undionly.kpxe 2>&1; ')
        assert command.endswith(f'rm -f {pxe.TFTP_FILE}') and '\n' not in command and sh_syntax_ok(command)
        assert 'tftp://10.0.0.2//etc/passwd' in pxe.tftp_fetch_cmd('10.0.0.2', '/etc/passwd')
        assert sh_syntax_ok(pxe.tftp_fetch_cmd('h', "a 'b'.cfg", timeout=3))

    def test_a_file_that_came(self):
        fetch = pxe.parse_tftp_fetch(f'@@SRE-TFTP-EXIT@@ 0\nFILE {self.SHA} 108847\n')
        assert fetch.ok and fetch.answered and not fetch.refused
        assert (fetch.sha256, fetch.size) == (self.SHA, 108847)

    @pytest.mark.parametrize('output, status', [
        ('curl: (68) TFTP: File Not Found\n@@SRE-TFTP-EXIT@@ 68\n', 68),
        ('curl: (71) TFTP: Illegal operation\n@@SRE-TFTP-EXIT@@ 71\n', 71),
        ('curl: (69) TFTP: Access Violation\n@@SRE-TFTP-EXIT@@ 69\n', 69)])
    def test_a_file_the_server_refuses(self, output, status):
        fetch = pxe.parse_tftp_fetch(output)
        assert fetch.exit_code == status and fetch.answered and fetch.refused and not fetch.ok

    def test_no_answer_is_not_a_refusal(self):
        fetch = pxe.parse_tftp_fetch('curl: (28) Connection timed out after 6002 milliseconds\n@@SRE-TFTP-EXIT@@ 28\n')
        assert not fetch.answered and not fetch.refused and not fetch.ok

    @pytest.mark.parametrize('output', ['', None, 'FILE ' + 'a' * 64 + ' 12\n'])
    def test_nothing_ran(self, output):
        fetch = pxe.parse_tftp_fetch(output)
        assert not fetch.ok and not fetch.answered and not fetch.refused and fetch.sha256 is None

    def test_a_file_left_by_a_failed_transfer_does_not_count(self):
        fetch = pxe.parse_tftp_fetch(f'@@SRE-TFTP-EXIT@@ 68\nFILE {self.SHA} 0\n')
        assert not fetch.ok and fetch.sha256 is None and fetch.refused

    def test_the_runner(self):
        grade = FakeGrade(f'@@SRE-TFTP-EXIT@@ 0\nFILE {self.SHA} 5\n')
        assert pxe.tftp_fetch(grade, 'probe', '10.0.0.2', 'a', step=2, timeout=4).ok
        call, = grade.calls
        assert (call['machine'], call['step'], call['timeout'], call['allow_error']) == ('probe', 2, 14, True)
        assert ' -m 4 ' in call['command']


# ---------------------------------------------------------------------------
# the DHCP side of the probe
# ---------------------------------------------------------------------------


class TestClients:
    @pytest.mark.parametrize('kind, arch, vendor', [
        ('bios', 0, b'PXEClient:Arch:00000:UNDI:002001'), ('uefi', 7, b'PXEClient:Arch:00007:UNDI:003016'),
        ('uefi-bc', 9, b'PXEClient:Arch:00009:UNDI:003016'), ('ipxe', 0, b'PXEClient:Arch:00000:UNDI:002001')])
    def test_the_options_of_each_client(self, kind, arch, vendor):
        options = dict(pxe_probe.client_options(kind, pxe_probe.client_mac(kind)))
        assert options[93] == struct.pack('!H', arch) and options[60] == vendor
        assert len(options[97]) == 17 and options[97][0] == 0
        assert (options.get(77) == b'iPXE') is (kind == 'ipxe')

    def test_each_client_has_its_own_address(self):
        macs = {pxe_probe.client_mac(kind) for kind in pxe_probe.ARCHITECTURES}
        assert len(macs) == 4 and all(mac.startswith('02:53:52:50:58:') for mac in macs)

    def test_the_query_given_to_the_dhcp_probe(self):
        query = pxe_probe.discover_query('uefi')
        assert query['id'] == 'uefi' and query['type'] == 'discover' and query['chaddr'] == pxe_probe.client_mac('uefi')
        assert [93, '0007'] in query['options'] and 67 in query['parameters'] and 66 in query['parameters']
        assert json.loads(json.dumps(query)) == query
        assert pxe_probe.discover_query('ipxe', '02:00:00:00:00:09')['chaddr'] == '02:00:00:00:00:09'
        assert pxe_probe.discover_query('ipxe')['parameters'] == list(pxe_probe.IPXE_PARAMETERS)

    def test_every_client_of_the_library_is_known_to_the_probe(self):
        assert set(pxe.PXE_CLIENTS) == set(pxe_probe.ARCHITECTURES) == set(pxe_probe.CLIENT_TITLES)
        assert set(pxe_probe.DEFAULT_CLIENTS) <= set(pxe.PXE_CLIENTS)
        assert pxe.IPXE_DIR == pxe_probe.IPXE_DIR
        assert {pxe_probe.ARCHITECTURES['uefi'], pxe_probe.ARCHITECTURES['uefi-bc']} == set(pxe.UEFI_ARCHITECTURES)


class TestOffers:
    def test_the_boot_target(self):
        target = pxe_probe.boot_target
        assert target({'siaddr': '10.0.0.2', 'file': 'a.kpxe'}) == ('10.0.0.2', 'a.kpxe')
        assert target({'siaddr': '10.0.0.2', 'file': 'a', 'bootfile_name': 'b'}) == ('10.0.0.2', 'b')
        assert target({'siaddr': '0.0.0.0', 'tftp_server_name': 'boot.test', 'file': 'a'}) == ('boot.test', 'a')
        assert target({'siaddr': '0.0.0.0', 'server_id': '10.0.0.1', 'file': 'a'}) == ('10.0.0.1', 'a')
        assert target({'siaddr': None, 'server_id': '10.0.0.1'}) == ('10.0.0.1', None)
        assert target({}) == (None, None) and target(None) == (None, None)

    def test_the_offer_that_names_a_boot_file_wins(self):
        plain = {'msg_type': 'OFFER', 'yiaddr': '10.0.0.50'}
        boot = {'msg_type': 'OFFER', 'yiaddr': '10.0.0.51', 'file': 'a.kpxe'}
        assert pxe_probe.pick_offer([plain, boot]) == (boot, 2)
        assert pxe_probe.pick_offer([plain]) == (plain, 1)
        assert pxe_probe.pick_offer([{'msg_type': 'NAK'}]) == (None, 0)
        assert pxe_probe.pick_offer([]) == (None, 0)


class TestDhcpProbeBootFields:
    """What lib/dhcp_probe.py gained for the network boot."""
    SRC, CHADDR = '02:53:52:00:00:aa', '02:53:52:50:58:17'

    @staticmethod
    def options_of(frame):
        opts, order, raw, i = {}, [], frame[14 + 20 + 8 + 240:], 0
        while raw[i] != 255:
            opts[raw[i]] = raw[i + 2:i + 2 + raw[i + 1]]
            order.append(raw[i])
            i += 2 + raw[i + 1]
        return opts, order

    @staticmethod
    def reply_frame(options=b'', siaddr=(10, 0, 0, 2), sname=b'', file=b'', xid=0x1234):
        bootp = struct.pack('!BBBBIHH4s4s4s4s16s64s128s', 2, 1, 6, 1, xid, 0, 0x8000, bytes(4),
                            bytes([10, 0, 0, 50]), bytes(siaddr), bytes(4), bytes.fromhex('025352505817'),
                            sname, file)
        bootp += dhcp_probe.BOOTP_MAGIC + options + b'\xff'
        udp = struct.pack('!HHHH', 67, 68, 8 + len(bootp), 0)
        ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp) + len(bootp), 0, 0, 64, 17, 0,
                         bytes([10, 0, 0, 1]), b'\xff' * 4)
        return b'\xff' * 6 + bytes.fromhex('aabbccddeeff') + b'\x08\x00' + ip + udp + bootp

    def test_a_discover_without_them_is_the_one_of_before(self):
        plain = dhcp_probe.build_request(self.SRC, self.CHADDR, 7)
        assert dhcp_probe.build_request(self.SRC, self.CHADDR, 7, options=None, parameters=None) == plain
        opts, _ = self.options_of(plain)
        assert opts[55] == dhcp_probe.PARAMETER_REQUEST_LIST and 93 not in opts and 60 not in opts

    def test_the_options_of_a_pxe_client_in_its_discover(self):
        extra = pxe_probe.client_options('ipxe', self.CHADDR)
        frame = dhcp_probe.build_request(self.SRC, self.CHADDR, 7, options=extra,
                                         parameters=pxe_probe.IPXE_PARAMETERS)
        opts, order = self.options_of(frame)
        assert opts[93] == b'\x00\x00' and opts[77] == b'iPXE' and opts[60].startswith(b'PXEClient:Arch:00000')
        assert opts[55] == bytes(pxe_probe.IPXE_PARAMETERS) and order[0] == 53 and order[-1] == 55
        assert dhcp_probe._checksum(frame[14:34]) == 0

    def test_the_boot_fields_of_an_offer(self):
        reply = dhcp_probe.parse_reply(self.reply_frame(bytes([53, 1, 2]), sname=b'boot.test', file=b'pxe/a.kpxe'))
        assert reply['siaddr'] == '10.0.0.2' and reply['sname'] == 'boot.test' and reply['file'] == 'pxe/a.kpxe'
        assert reply['tftp_server_name'] is None and reply['bootfile_name'] is None
        assert pxe_probe.boot_target(reply) == ('10.0.0.2', 'pxe/a.kpxe')

    def test_an_offer_without_them(self):
        reply = dhcp_probe.parse_reply(self.reply_frame(bytes([53, 1, 2]), siaddr=(0, 0, 0, 0)))
        assert reply['file'] is None and reply['sname'] is None and reply['siaddr'] == '0.0.0.0'

    def test_options_66_and_67(self):
        url = b'http://10.0.0.2/boot/menu.ipxe'
        options = bytes([53, 1, 2, 66, 9]) + b'boot.test' + bytes([67, len(url) + 1]) + url + b'\x00'
        reply = dhcp_probe.parse_reply(self.reply_frame(options, file=b'old-name'))
        assert reply['tftp_server_name'] == 'boot.test' and reply['bootfile_name'] == url.decode()
        assert pxe_probe.boot_target(reply)[1] == url.decode()

    @pytest.mark.parametrize('overload, file_kept, sname_kept', [(1, False, True), (2, True, False), (3, False, False)])
    def test_fields_that_hold_options_are_no_names(self, overload, file_kept, sname_kept):
        reply = dhcp_probe.parse_reply(self.reply_frame(bytes([53, 1, 2, 52, 1, overload]), sname=b'n', file=b'f'))
        assert (reply['file'] == 'f') is file_kept and (reply['sname'] == 'n') is sname_kept

    def test_a_query_with_a_broken_option_is_an_error_line_not_a_crash(self, wire):
        errors, replies = [], {}
        dhcp_probe._probe_interface('eth9', [{'id': 'a', 'chaddr': self.CHADDR, 'options': [[60, 'zz']]}],
                                    0.1, 0, replies, errors)
        assert len(errors) == 1 and errors[0].startswith('eth9: ValueError')
        assert replies == {'eth9': {'a': []}} and wire.sent == [] and wire.closed == 1

    def test_a_discover_of_the_boot_probe_and_its_offer(self, wire):
        """The query of pxe_probe.py through the real exchange of dhcp_probe.py, the wire replaced."""
        wire.answer = lambda frame: self.reply_frame(bytes([53, 1, 2]), file=b'efi/ipxe.efi',
                                                     xid=struct.unpack('!I', frame[46:50])[0])
        errors, replies = [], {}
        dhcp_probe._probe_interface('eth9', [pxe_probe.discover_query('uefi')], 0.2, 0, replies, errors)
        assert errors == [] and wire.closed == 1
        opts, _ = self.options_of(wire.sent[0])
        assert opts[93] == b'\x00\x07' and opts[55] == bytes(pxe_probe.ROM_PARAMETERS)
        assert wire.sent[0][14 + 20 + 8 + 28:][:6] == bytes.fromhex(pxe_probe.client_mac('uefi').replace(':', ''))
        reply, = replies['eth9']['uefi']
        assert reply['msg_type'] == 'OFFER' and pxe_probe.boot_target(reply) == ('10.0.0.2', 'efi/ipxe.efi')


class Wire:
    """A packet socket that records what is sent and answers each frame once through *answer*."""
    sent, closed, answer = [], 0, None

    def __init__(self, *args):
        self.pending = []

    def bind(self, address):
        pass

    def getsockname(self):
        return ('eth9', 0x0800, 0, 1, bytes.fromhex('0253520000aa'))

    def settimeout(self, value):
        pass

    def send(self, frame):
        type(self).sent.append(frame)
        if type(self).answer:
            self.pending.append(type(self).answer(frame))

    def recv(self, size):
        if not self.pending:
            raise socket.timeout
        return self.pending.pop(0)

    def close(self):
        type(self).closed += 1


@pytest.fixture
def wire(monkeypatch):
    """lib/dhcp_probe.py given a socket module of its own: the real one, but for the packet socket
    (which only Linux has, and only for root)."""
    class Module:
        AF_PACKET, socket, timeout = 17, Wire, socket.timeout

        def __getattr__(self, name):
            return getattr(socket, name)

    monkeypatch.setattr(Wire, 'sent', [])
    monkeypatch.setattr(Wire, 'closed', 0)
    monkeypatch.setattr(Wire, 'answer', None)
    monkeypatch.setattr(dhcp_probe, 'socket', Module())
    return Wire


# ---------------------------------------------------------------------------
# the TFTP and HTTP clients of the probe
# ---------------------------------------------------------------------------


class TftpServer:
    """One transfer of a TFTP server on 127.0.0.1, from a port of its own as a real one does."""

    def __init__(self, files, oack=True, silent=False, patience=3):
        self.files, self.oack, self.silent, self.patience = files, oack, silent, patience
        self.requests = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.settimeout(5)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        try:
            request, client = self.sock.recvfrom(65535)
        except OSError:
            return
        fields = request[2:].split(b'\x00')
        self.requests.append((struct.unpack('!H', request[:2])[0], fields[0].decode(), fields[1]))
        if self.silent:
            return
        transfer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        transfer.bind(('127.0.0.1', 0))
        transfer.settimeout(self.patience)
        try:
            data = self.files.get(fields[0].decode())
            if data is None:
                transfer.sendto(struct.pack('!HH', 5, 1) + b'File not found\x00', client)
                return
            blksize = 512
            if self.oack:
                asked = {fields[i].lower(): fields[i + 1] for i in range(2, len(fields) - 1, 2)}
                blksize = int(asked[b'blksize'])
                transfer.sendto(struct.pack('!H', 6) + b'blksize\x00' + str(blksize).encode() + b'\x00tsize\x00'
                                + str(len(data)).encode() + b'\x00', client)
                assert transfer.recvfrom(100)[0] == struct.pack('!HH', 4, 0)
            number, offset = 1, 0
            while True:
                block = data[offset:offset + blksize]
                transfer.sendto(struct.pack('!HH', 3, number) + block, client)
                assert transfer.recvfrom(100)[0] == struct.pack('!HH', 4, number)
                number, offset = number + 1, offset + blksize
                if len(block) < blksize:
                    return
        except OSError:
            return
        finally:
            transfer.close()

    def close(self):
        self.thread.join(6)
        self.sock.close()


@pytest.fixture
def tftp_server(monkeypatch):
    servers = []

    def start(files, **kwargs):
        server = TftpServer(files, **kwargs)
        servers.append(server)
        monkeypatch.setattr(pxe_probe, 'TFTP_PORT', server.port)
        return server

    yield start
    for server in servers:
        server.close()


class TestTftpClient:
    DATA = bytes(range(256)) * 13                      # 3328 bytes: three blocks of 1432, seven of 512

    def test_a_download_with_the_options_accepted(self, tftp_server):
        server = tftp_server({'pxe/undionly.kpxe': self.DATA})
        result = pxe_probe.tftp_get('127.0.0.1', 'pxe/undionly.kpxe')
        assert result == {'url': 'tftp://127.0.0.1/pxe/undionly.kpxe', 'transport': 'tftp', 'ok': True,
                          'size': len(self.DATA), 'sha256': hashlib.sha256(self.DATA).hexdigest(), 'error': None}
        assert server.requests == [(1, 'pxe/undionly.kpxe', b'octet')]

    def test_a_server_without_options(self, tftp_server):
        tftp_server({'a': self.DATA}, oack=False)
        result = pxe_probe.tftp_get('127.0.0.1', 'a')
        assert result['ok'] and result['size'] == len(self.DATA)
        assert result['sha256'] == hashlib.sha256(self.DATA).hexdigest()

    @pytest.mark.parametrize('size', [0, 511, 512, 1024])
    def test_the_last_block_ends_the_file(self, tftp_server, size):
        """A file of whole blocks ends with an empty one."""
        tftp_server({'a': self.DATA[:size]}, oack=False)
        result = pxe_probe.tftp_get('127.0.0.1', 'a')
        assert result['ok'] and result['size'] == size

    def test_the_first_bytes_are_kept_when_asked(self, tftp_server):
        tftp_server({'menu.ipxe': b'#!ipxe\nboot\n' + bytes(3000)})
        result = pxe_probe.tftp_get('127.0.0.1', 'menu.ipxe', keep=12)
        assert result['data'] == b'#!ipxe\nboot\n' and result['size'] == 3012

    def test_a_file_the_server_does_not_have(self, tftp_server):
        tftp_server({})
        result = pxe_probe.tftp_get('127.0.0.1', 'nothing')
        assert not result['ok'] and result['error'] == 'TFTP error 1: File not found' and result['sha256'] is None

    def test_a_file_too_long(self, tftp_server):
        tftp_server({'a': self.DATA}, patience=0.3)          # the client gives up: no more acknowledgement
        result = pxe_probe.tftp_get('127.0.0.1', 'a', max_size=2000)
        assert not result['ok'] and result['error'] == 'file too long'

    def test_no_answer(self, tftp_server):
        server = tftp_server({}, silent=True)
        result = pxe_probe.tftp_get('127.0.0.1', 'a', timeout=0.1)
        assert not result['ok'] and result['error'] == 'no answer (timeout)'
        assert server.requests[0][1] == 'a'

    def test_a_name_that_does_not_resolve_never_raises(self, monkeypatch):
        def unknown(name):
            raise socket.gaierror(-2, 'Name or service not known')

        monkeypatch.setattr(pxe_probe.socket, 'gethostbyname', unknown)
        result = pxe_probe.tftp_get('boot.example', 'a', timeout=0.1)
        assert not result['ok'] and result['error'].startswith('gaierror')


class Pages(http.server.BaseHTTPRequestHandler):
    pages = {}

    def do_GET(self):
        self.server.agents.append(self.headers.get('User-Agent'))       # before the answer: the test reads it once it has the body
        body = self.pages.get(self.path)
        self.send_response(200 if body is not None else 404)
        self.send_header('Content-Length', str(len(body or b'')))
        self.end_headers()
        self.wfile.write(body or b'')

    def log_message(self, *args):
        pass


@pytest.fixture
def http_server():
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Pages)
    server.agents = []
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()
    thread.join(5)


class TestHttpClient:
    def test_a_download(self, http_server, monkeypatch):
        monkeypatch.setattr(Pages, 'pages', {'/boot/vmlinuz': b'k' * 70000})
        url = f'http://127.0.0.1:{http_server.server_address[1]}/boot/vmlinuz'
        result = pxe_probe.http_get(url)
        assert result == {'url': url, 'transport': 'http', 'ok': True, 'size': 70000, 'status': 200,
                          'sha256': hashlib.sha256(b'k' * 70000).hexdigest(), 'error': None}
        assert http_server.agents[0].startswith('iPXE/')

    def test_a_missing_file(self, http_server):
        result = pxe_probe.http_get(f'http://127.0.0.1:{http_server.server_address[1]}/nothing')
        assert not result['ok'] and result['status'] == 404 and result['error'].startswith('HTTP 404')

    def test_no_server(self):
        closed = socket.socket()
        closed.bind(('127.0.0.1', 0))
        port = closed.getsockname()[1]
        closed.close()
        result = pxe_probe.http_get(f'http://127.0.0.1:{port}/a', timeout=2)
        assert not result['ok'] and result['status'] is None and result['error']

    def test_an_environment_proxy_is_not_used(self, http_server, monkeypatch):
        monkeypatch.setenv('http_proxy', 'http://127.0.0.1:9')
        monkeypatch.setattr(Pages, 'pages', {'/a': b'x'})
        assert pxe_probe.http_get(f'http://127.0.0.1:{http_server.server_address[1]}/a')['ok']

    def test_fetch_by_scheme(self, http_server, tftp_server, monkeypatch):
        monkeypatch.setattr(Pages, 'pages', {'/a': b'http'})
        assert pxe_probe.fetch(f'http://127.0.0.1:{http_server.server_address[1]}/a', keep=10)['data'] == b'http'
        tftp_server({'dir/a b': b'tftp'})
        result = pxe_probe.fetch('tftp://127.0.0.1/dir/a%20b', keep=10)
        assert result['data'] == b'tftp' and result['url'] == 'tftp://127.0.0.1/dir/a%20b'

    @pytest.mark.parametrize('url', ['https://10.0.0.2/a', 'nfs://10.0.0.2/a', 'plain-name', 'tftp:///a'])
    def test_what_this_client_does_not_follow(self, url):
        result = pxe_probe.fetch(url)
        assert not result['ok'] and 'only follows http:// and tftp://' in result['error']


# ---------------------------------------------------------------------------
# an iPXE script
# ---------------------------------------------------------------------------


class TestScript:
    URL = 'http://10.0.0.2/boot/menu.ipxe'

    def parse(self, text, **settings):
        return pxe_probe.parse_ipxe_script(text, self.URL, settings)

    def test_names_relative_to_a_script_that_came_by_tftp(self):
        script = pxe_probe.parse_ipxe_script('#!ipxe\nkernel vmlinuz\ninitrd /top.img\ninitrd http://h/i\nboot\n',
                                             'tftp://10.0.0.2/boot/menu.ipxe')
        assert script['kernel'] == 'tftp://10.0.0.2/boot/vmlinuz'
        assert script['initrds'] == ['tftp://10.0.0.2/top.img', 'http://h/i']

    def test_names_are_relative_to_the_script(self):
        script = self.parse('#!ipxe\nkernel /k/vmlinuz a=1\ninitrd tftp://10.0.0.3/i.img\ninitrd second.img\nboot\n')
        assert script['kernel'] == 'http://10.0.0.2/k/vmlinuz' and script['kernel_args'] == 'a=1'
        assert script['initrds'] == ['tftp://10.0.0.3/i.img', 'http://10.0.0.2/boot/second.img']
        assert script['boot'] and script['commands'] == 4 and script['unsupported'] == []

    def test_the_first_line_must_be_the_shebang(self):
        assert self.parse('#!iPXE \r\nboot\r\n')['shebang']
        assert not self.parse('\n#!ipxe\nboot\n')['shebang'] and not self.parse('kernel k\n')['shebang']
        assert not self.parse('')['shebang']

    def test_settings_are_expanded(self):
        script = self.parse('#!ipxe\nset base http://${next-server}/os\nkernel ${base}/vmlinuz ip=${ip} mac=${mac:hexhyp} '
                            'x=${nothing}\nboot\n', **{'next-server': '10.0.0.9', 'ip': '10.0.0.50', 'mac': '02:00'})
        assert script['kernel'] == 'http://10.0.0.9/os/vmlinuz'
        assert script['kernel_args'] == 'ip=10.0.0.50 mac=02:00 x='
        assert script['unknown_settings'] == ['nothing']

    def test_nothing_is_read_after_boot(self):
        script = self.parse('#!ipxe\nkernel a\nboot\nkernel b\ninitrd c\n')
        assert script['kernel'].endswith('/a') and script['initrds'] == []

    def test_boot_with_an_image_name(self):
        script = self.parse('#!ipxe\nboot vmlinuz quiet\n')
        assert script['kernel'].endswith('/boot/vmlinuz') and script['kernel_args'] == 'quiet' and script['boot']

    def test_a_script_without_boot(self):
        script = self.parse('#!ipxe\nkernel a\ninitrd b\n')
        assert not script['boot'] and script['kernel'] and script['chain'] is None

    def test_a_chain(self):
        script = self.parse('#!ipxe\ndhcp\nchain --autofree second.ipxe\nkernel never\n')
        assert script['chain'] == 'http://10.0.0.2/boot/second.ipxe' and script['kernel'] is None

    def test_comments_labels_flags_and_alternatives(self):
        script = self.parse('#!ipxe\n# a comment\n:start\necho hello\nkernel --name linux vmlinuz a=1 || goto failed\n'
                            'initrd --name rd initrd.img && boot\n')
        assert script['kernel'].endswith('/boot/vmlinuz') and script['kernel_args'] == 'a=1'
        assert script['initrds'] == ['http://10.0.0.2/boot/initrd.img'] and script['boot']
        assert script['unsupported'] == []

    def test_commands_this_client_does_not_follow_are_named(self):
        script = self.parse('#!ipxe\nmenu Choose\nitem a A\nchoose target\nkernel k\nboot\n')
        assert script['unsupported'] == ['menu', 'item', 'choose'] and script['boot']

    def test_an_unclosed_setting_is_left_as_it_is(self):
        assert self.parse('#!ipxe\nkernel k a=${broken\nboot\n')['kernel_args'] == 'a=${broken'


class TestPrograms:
    def test_the_programs_of_the_package(self, tmp_path):
        (tmp_path / 'undionly.kpxe').write_bytes(b'bios program')
        (tmp_path / 'ipxe.efi').write_bytes(b'efi program')
        (tmp_path / 'other.bin').write_bytes(b'x')
        reference = pxe_probe.reference_hashes(str(tmp_path))
        assert reference == {'undionly.kpxe': hashlib.sha256(b'bios program').hexdigest(),
                             'ipxe.efi': hashlib.sha256(b'efi program').hexdigest()}
        assert pxe_probe.program_family(reference['undionly.kpxe'], reference) == 'bios'
        assert pxe_probe.program_family(reference['ipxe.efi'], reference) == 'efi'
        assert pxe_probe.program_family('0' * 64, reference) is None
        assert pxe_probe.program_family(None, reference) is None

    def test_a_machine_without_the_package(self, tmp_path):
        assert pxe_probe.reference_hashes(str(tmp_path / 'nowhere')) == {}
        assert pxe_probe.program_family('0' * 64, {}) is None


# ---------------------------------------------------------------------------
# the boot of each client
# ---------------------------------------------------------------------------

BIOS_SHA = hashlib.sha256(b'bios program').hexdigest()
EFI_SHA = hashlib.sha256(b'efi program').hexdigest()
REFERENCE = {'undionly.kpxe': BIOS_SHA, 'ipxe.efi': EFI_SHA}
SCRIPT = b'#!ipxe\nkernel vmlinuz console=ttyS0 lab=tok\ninitrd initrd.img\nboot\n'


def offer(**fields):
    return {'msg_type': 'OFFER', 'yiaddr': '10.0.0.50', 'server_id': '10.0.0.1', 'siaddr': '10.0.0.2', **fields}


@pytest.fixture
def files(monkeypatch):
    """The downloads of the probe replaced by a table {url: bytes}; the URLs asked are recorded."""
    table, asked = {}, []

    def download(url, transport, keep):
        asked.append(url)
        result = {'url': url, 'transport': transport, 'ok': False, 'size': 0, 'sha256': None, 'error': None}
        data = table.get(url)
        if data is None:
            result['error'] = 'not there'
            return result
        result.update(ok=True, size=len(data), sha256=hashlib.sha256(data).hexdigest())
        if keep:
            result['data'] = data[:keep]
        return result

    monkeypatch.setattr(pxe_probe, 'tftp_get', lambda server, filename, source=None, keep=0, **kw:
                        download(f'tftp://{server}/{filename}', 'tftp', keep))
    monkeypatch.setattr(pxe_probe, 'fetch', lambda url, source=None, keep=0:
                        download(url, url.split(':')[0], keep))
    return table, asked


class TestBoot:
    def test_no_offer(self, files):
        client = pxe_probe.boot_client('bios', [], REFERENCE)
        assert client['offer'] is None and client['offers'] == 0 and client['problems'] == ['no DHCP offer']
        assert files[1] == []

    def test_an_offer_without_a_boot_file(self, files):
        client = pxe_probe.boot_client('uefi', [offer()], REFERENCE)
        assert client['offers'] == 1 and client['server'] == '10.0.0.2' and client['filename'] is None
        assert 'names no boot file' in client['problems'][0] and files[1] == []

    def test_a_bios_rom_downloads_its_program(self, files):
        files[0]['tftp://10.0.0.2/pxe/undionly.kpxe'] = b'bios program'
        client = pxe_probe.boot_client('bios', [offer(file='pxe/undionly.kpxe')], REFERENCE, source='10.0.0.60')
        assert client['program']['ok'] and client['program_family'] == 'bios' and client['problems'] == []
        assert client['mac'] == pxe_probe.client_mac('bios') and client['script'] is None

    def test_a_uefi_rom_given_the_bios_program_still_downloads_it(self, files):
        """The probe measures; the grader compares the family with the client."""
        files[0]['tftp://10.0.0.2/a'] = b'bios program'
        client = pxe_probe.boot_client('uefi', [offer(file='a')], REFERENCE)
        assert client['program_family'] == 'bios' and client['problems'] == []

    def test_a_program_that_is_no_boot_program_of_the_package(self, files):
        files[0]['tftp://10.0.0.2/a'] = b'something else'
        client = pxe_probe.boot_client('uefi', [offer(file='a')], REFERENCE)
        assert client['program']['ok'] and client['program_family'] is None

    def test_a_program_that_does_not_come(self, files):
        client = pxe_probe.boot_client('bios', [offer(file='missing')], REFERENCE)
        assert not client['program']['ok'] and client['program_family'] is None
        assert client['problems'] == ['missing could not be downloaded from 10.0.0.2 by TFTP: not there']

    def test_a_rom_cannot_follow_a_url(self, files):
        client = pxe_probe.boot_client('bios', [offer(file='http://10.0.0.2/menu.ipxe')], REFERENCE)
        assert client['program'] is None and 'cannot follow a URL' in client['problems'][0] and files[1] == []

    def test_no_boot_server(self, files):
        client = pxe_probe.boot_client('bios', [{'msg_type': 'OFFER', 'siaddr': '0.0.0.0', 'file': 'a'}], REFERENCE)
        assert 'names no boot server' in client['problems'][0] and files[1] == []

    def test_ipxe_follows_its_script(self, files):
        files[0].update({'http://10.0.0.2/boot/menu.ipxe': SCRIPT, 'http://10.0.0.2/boot/vmlinuz': b'kernel',
                         'http://10.0.0.2/boot/initrd.img': b'initrd'})
        client = pxe_probe.boot_client('ipxe', [offer(bootfile_name='http://10.0.0.2/boot/menu.ipxe')], REFERENCE)
        assert client['problems'] == [] and client['boot'] and not client['loop']
        assert client['script']['ok'] and client['script']['shebang'] and 'data' not in client['script']
        assert client['kernel']['sha256'] == hashlib.sha256(b'kernel').hexdigest()
        assert client['kernel_args'] == 'console=ttyS0 lab=tok'
        assert [i['sha256'] for i in client['initrds']] == [hashlib.sha256(b'initrd').hexdigest()]
        assert files[1] == ['http://10.0.0.2/boot/menu.ipxe', 'http://10.0.0.2/boot/vmlinuz',
                            'http://10.0.0.2/boot/initrd.img']
        json.dumps(client)

    def test_ipxe_asks_a_plain_name_by_tftp(self, files):
        """The names of a script that came by TFTP are relative to it too."""
        files[0].update({'tftp://10.0.0.2/boot/menu.ipxe': SCRIPT, 'tftp://10.0.0.2/boot/vmlinuz': b'k',
                         'tftp://10.0.0.2/boot/initrd.img': b'i'})
        client = pxe_probe.boot_client('ipxe', [offer(file='boot/menu.ipxe')], REFERENCE)
        assert client['problems'] == [] and client['kernel']['url'] == 'tftp://10.0.0.2/boot/vmlinuz'
        assert client['initrds'][0]['url'] == 'tftp://10.0.0.2/boot/initrd.img'

    def test_ipxe_given_the_boot_program_again(self, files):
        files[0]['tftp://10.0.0.2/pxe/undionly.kpxe'] = b'bios program'
        client = pxe_probe.boot_client('ipxe', [offer(file='pxe/undionly.kpxe')], REFERENCE)
        assert client['loop'] and client['kernel'] is None and 'for ever' in client['problems'][0]

    def test_a_script_without_its_first_line(self, files):
        files[0]['http://h/a'] = b'kernel k\nboot\n'
        client = pxe_probe.boot_client('ipxe', [offer(file='http://h/a')], REFERENCE)
        assert client['problems'] == ['the script does not start with the line #!ipxe'] and client['kernel'] is None

    def test_a_script_that_does_not_come(self, files):
        client = pxe_probe.boot_client('ipxe', [offer(file='http://h/a')], REFERENCE)
        assert client['problems'] == ['http://h/a could not be downloaded: not there'] and not client['script']['ok']

    def test_a_chained_script(self, files):
        files[0].update({'http://h/a': b'#!ipxe\nchain b/second.ipxe\n', 'http://h/b/second.ipxe': SCRIPT,
                         'http://h/b/vmlinuz': b'k', 'http://h/b/initrd.img': b'i'})
        client = pxe_probe.boot_client('ipxe', [offer(file='http://h/a')], REFERENCE)
        assert client['problems'] == [] and client['script']['url'] == 'http://h/b/second.ipxe'
        assert client['kernel']['url'] == 'http://h/b/vmlinuz'

    def test_scripts_chained_for_ever(self, files):
        files[0]['http://h/a'] = b'#!ipxe\nchain a\n'
        client = pxe_probe.boot_client('ipxe', [offer(file='http://h/a')], REFERENCE)
        assert client['problems'] == ['too many scripts chained'] and files[1] == ['http://h/a'] * pxe_probe.MAX_CHAIN

    def test_a_kernel_and_an_initrd_that_do_not_come(self, files):
        files[0]['http://h/a'] = SCRIPT
        client = pxe_probe.boot_client('ipxe', [offer(file='http://h/a')], REFERENCE)
        assert client['boot'] and not client['kernel']['ok'] and not client['initrds'][0]['ok']
        assert len(client['problems']) == 2 and 'the kernel http://h/vmlinuz' in client['problems'][0]
        assert 'the initrd http://h/initrd.img' in client['problems'][1]

    def test_a_script_without_kernel_and_one_without_boot(self, files):
        files[0].update({'http://h/a': b'#!ipxe\necho nothing\n', 'http://h/b': b'#!ipxe\nkernel k\n', 'http://h/k': b'k'})
        assert pxe_probe.boot_client('ipxe', [offer(file='http://h/a')], REFERENCE)['problems'] == [
            'the script names no kernel']
        client = pxe_probe.boot_client('ipxe', [offer(file='http://h/b')], REFERENCE)
        assert client['problems'] == ['the script never runs the command boot'] and client['kernel']['ok']

    def test_the_settings_of_the_offer_are_known_to_the_script(self, files):
        files[0].update({'http://h/a': b'#!ipxe\nkernel http://${next-server}/k ip=${net0/ip} f=${filename}\nboot\n',
                         'http://10.0.0.2/k': b'k'})
        client = pxe_probe.boot_client('ipxe', [offer(file='http://h/a')], REFERENCE)
        assert client['kernel']['ok'] and client['kernel_args'] == 'ip=10.0.0.50 f=http://h/a'
        assert client['script']['unknown_settings'] == []


class TestReportAndMain:
    def test_the_trace_a_student_reads(self, files):
        files[0].update({'tftp://10.0.0.2/pxe/undionly.kpxe': b'bios program', 'http://h/a': SCRIPT,
                         'http://h/vmlinuz': b'k'})
        document = {'errors': ['eth9: OSError: no such device'], 'reference': REFERENCE, 'clients': {
            'bios': pxe_probe.boot_client('bios', [offer(file='pxe/undionly.kpxe')], REFERENCE),
            'uefi': pxe_probe.boot_client('uefi', [], REFERENCE),
            'ipxe': pxe_probe.boot_client('ipxe', [offer(file='http://h/a')], REFERENCE)}}
        text = pxe_probe.report(document)
        assert text.splitlines()[0] == 'error: eth9: OSError: no such device'
        assert '== BIOS PXE ROM (architecture 0), MAC 02:53:52:50:58:10' in text
        assert '       next-server: 10.0.0.2' in text and '       filename:    pxe/undionly.kpxe' in text
        assert '= an iPXE boot program for BIOS' in text and '  OK: this client would go on booting' in text
        assert '  1. DHCP: no offer received' in text and '  PROBLEM: no DHCP offer' in text
        assert '       arguments: console=ttyS0 lab=tok' in text and '  5. boot: yes' in text
        assert '  4. initrd: http://h/initrd.img: FAILED: not there' in text
        assert text.count('OK: this client') == 1

    def test_json_whatever_happens(self, capsys):
        assert pxe_probe.main(['pxe_probe.py', '--json', 'amiga']) == 0
        document = json.loads(capsys.readouterr().out)
        assert document['clients'] == {} and "unknown client 'amiga'" in document['errors'][0]
        assert pxe_probe.main(['pxe_probe.py', '--json', '--wait']) == 0
        assert json.loads(capsys.readouterr().out)['errors']

    def test_help(self, capsys):
        assert pxe_probe.main(['pxe_probe.py', '--help']) == 0
        assert capsys.readouterr().out.startswith('usage: pxe-boot-test ')

    def test_a_whole_run_with_the_network_replaced(self, files, monkeypatch, capsys):
        files[0]['tftp://10.0.0.2/pxe/undionly.kpxe'] = b'bios program'
        seen = {}

        def probe(iface, queries, wait, late_wait, replies, errors):
            seen.update(iface=iface, ids=[q['id'] for q in queries], wait=wait)
            replies[iface] = {'bios': [offer(file='pxe/undionly.kpxe')]}

        monkeypatch.setattr(dhcp_probe, '_probe_interface', probe)
        monkeypatch.setattr(pxe_probe, 'reference_hashes', lambda: REFERENCE)
        monkeypatch.setattr(pxe_probe, 'interface_address', lambda iface: '10.0.0.60')
        assert pxe_probe.main(['pxe_probe.py', '--json', '--iface', 'eth1', '--wait', '0.5', 'bios', 'uefi']) == 0
        document = json.loads(capsys.readouterr().out)
        assert seen == {'iface': 'eth1', 'ids': ['bios', 'uefi'], 'wait': 0.5}
        assert document['clients']['bios']['program_family'] == 'bios' and document['reference'] == REFERENCE
        assert document['clients']['uefi']['problems'] == ['no DHCP offer']
        clients = pxe.parse_pxe_boot(json.dumps(document))
        assert clients['bios'].offered and clients['bios'].program.ok and not clients['uefi'].offered


# ---------------------------------------------------------------------------
# the library side of the probe
# ---------------------------------------------------------------------------


class TestLibrary:
    def document(self, files):
        files[0].update({'tftp://10.0.0.2/efi/ipxe.efi': b'efi program', 'http://h/a': SCRIPT,
                         'http://h/vmlinuz': b'kernel', 'http://h/initrd.img': b'initrd'})
        return json.dumps({'errors': [], 'reference': REFERENCE, 'clients': {
            'uefi': pxe_probe.boot_client('uefi', [offer(file='efi/ipxe.efi')], REFERENCE),
            'ipxe': pxe_probe.boot_client('ipxe', [offer(bootfile_name='http://h/a', siaddr='0.0.0.0')], REFERENCE),
            'bios': pxe_probe.boot_client('bios', [], REFERENCE)}})

    def test_the_clients_of_a_run(self, files):
        clients = pxe.parse_pxe_boot(self.document(files))
        uefi, ipxe, bios = clients['uefi'], clients['ipxe'], clients['bios']
        assert uefi.offered and uefi.server == '10.0.0.2' and uefi.siaddr == '10.0.0.2'
        assert uefi.filename == 'efi/ipxe.efi' and uefi.program_family == 'efi'
        assert uefi.program == pxe.PxeDownload(url='tftp://10.0.0.2/efi/ipxe.efi', transport='tftp', ok=True,
                                               size=11, sha256=EFI_SHA)
        assert ipxe.siaddr == '0.0.0.0' and ipxe.server == '10.0.0.1'          # the fallback a client takes
        assert ipxe.script.ok and ipxe.script_shebang and ipxe.boot and not ipxe.loop
        assert ipxe.kernel.sha256 == hashlib.sha256(b'kernel').hexdigest()
        assert ipxe.argument_words == ['console=ttyS0', 'lab=tok'] and len(ipxe.initrds) == 1
        assert ipxe.problems == [] and ipxe.program is None
        assert not bios.offered and bios.siaddr is None and bios.problems == ['no DHCP offer']
        assert bios.raw['kind'] == 'bios'

    @pytest.mark.parametrize('output', ['', None, 'Traceback', '[]', '{"clients": 3}', '{"clients": {"bios": 1}}',
                                        '{"errors": []}'])
    def test_an_output_that_is_no_run(self, output):
        assert pxe.parse_pxe_boot(output) == {}

    def test_values_of_the_wrong_kind_are_read_as_nothing(self):
        raw = {'offer': 'yes', 'server': 5, 'filename': ['a'], 'program': 'x', 'program_family': 'arm',
               'script': {'ok': 'true', 'size': '12', 'shebang': 1}, 'kernel': None, 'kernel_args': None,
               'initrds': ['x', {'ok': True, 'size': 3}], 'boot': 'yes', 'loop': 1, 'problems': None}
        client = pxe.parse_pxe_boot(json.dumps({'clients': {'ipxe': raw}}))['ipxe']
        assert not client.offered and client.server is None and client.filename is None and client.siaddr is None
        assert client.program is None and client.program_family is None and client.kernel is None
        assert not client.script.ok and client.script.size == 0 and not client.script_shebang
        assert client.kernel_args == '' and not client.boot and not client.loop and client.problems == []
        assert client.initrds == [pxe.PxeDownload(ok=True, size=3)]

    def test_the_command(self):
        assert pxe.pxe_boot_command('eth1') == (
            f'python3 {pxe.PXE_PROBE_PATH} --json --iface eth1 --wait 3 bios uefi uefi-bc ipxe')
        assert pxe.pxe_boot_command('eth0', ('ipxe',), wait=1.5).endswith('--iface eth0 --wait 1.5 ipxe')
        assert pxe.pxe_boot_command('eth1') == pxe.pxe_boot_command('eth1')

    def test_the_runner_gives_every_client_asked(self, files):
        grade = FakeGrade(self.document(files))
        clients = pxe.pxe_boot(grade, 'probe', 'eth1', ('uefi', 'uefi-bc'), step=2)
        assert list(clients) == ['uefi', 'uefi-bc'] and clients['uefi'].program_family == 'efi'
        assert clients['uefi-bc'] == pxe.PxeClient(kind='uefi-bc')
        call, = grade.calls
        assert (call['machine'], call['step'], call['timeout'], call['allow_error']) == ('probe', 2, 60, True)
        assert all(not c.offered for c in pxe.pxe_boot(FakeGrade(''), 'probe', 'eth1').values())

    def test_both_probes_are_copied(self):
        scheme = FakeScheme()
        pxe.install_pxe_probe(scheme, 'probe')
        assert set(scheme.files) == {('probe', pxe.DHCP_PROBE_PATH), ('probe', pxe.PXE_PROBE_PATH)}
        assert scheme.files[('probe', pxe.PXE_PROBE_PATH)][0] == (_REPO / 'lib' / 'pxe_probe.py').read_text()
        assert scheme.files[('probe', pxe.DHCP_PROBE_PATH)][0] == (_REPO / 'lib' / 'dhcp_probe.py').read_text()
        assert Path(pxe.DHCP_PROBE_PATH).parent == Path(pxe.PXE_PROBE_PATH).parent   # the probe imports the other

    def test_the_files_for_a_lab_that_writes_them_itself(self):
        """pxe_probe_files() is what install_pxe_probe() writes, with and without the command of the students."""
        for iface in (None, 'eth1'):
            scheme = FakeScheme()
            pxe.install_pxe_probe(scheme, 'ws1', command_iface=iface, step=3)
            files = pxe.pxe_probe_files(iface)
            assert scheme.files == {('ws1', path): (content, mode, 3) for path, content, mode in files}
            assert [path for path, _, _ in files] == [pxe.DHCP_PROBE_PATH, pxe.PXE_PROBE_PATH, pxe.PXE_TEST_COMMAND][:len(files)]
            assert len(files) == (3 if iface else 2)

    def test_the_command_of_the_students(self):
        scheme = FakeScheme()
        pxe.install_pxe_probe(scheme, 'ws1', command_iface='eth1', step=2)
        content, permissions, step = scheme.files[('ws1', pxe.PXE_TEST_COMMAND)]
        assert content.startswith('#!/bin/sh\n') and permissions == 0o755 and step == 2
        assert content.endswith(f'exec python3 {pxe.PXE_PROBE_PATH} --iface eth1 "$@"\n')
