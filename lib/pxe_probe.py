#!/usr/bin/env python3
# pxe_probe
# -------------------------------------------------
# A network boot played without a machine that boots: what the firmware of a PC (the PXE ROM,
# BIOS or UEFI) and then iPXE do on the wire, step by step.  Run inside a lab container by the
# grader (see lib/pxe.py) and by the students (the command `pxe-boot-test` of the lab).
# Standard library only; the DHCP frames are those of dhcp_probe.py, which must be in the same
# directory.
#
# usage: pxe_probe.py [--json] [--iface eth0] [--wait 3] [--mac 02:53:52:00:00:01] [<client>...]
#
# clients (default: bios uefi ipxe):
#   bios      a BIOS PXE ROM            (client architecture 0, option 93 = 00:00)
#   uefi      a UEFI x86-64 PXE ROM     (architecture 7, option 93 = 00:07)
#   uefi-bc   a UEFI x86-64 firmware that announces EFI BC (architecture 9, option 93 = 00:09)
#   ipxe      iPXE once loaded on a BIOS machine (architecture 0, user class "iPXE", option 77)
#
# Each client broadcasts ONE DHCPDISCOVER (no address is ever requested: no lease is committed),
# reads `next-server` and `filename` in the offer, then:
#   - a ROM downloads that file by TFTP from next-server (the network boot program);
#   - iPXE downloads it (an http:// or tftp:// URL, or a name by TFTP from next-server), reads it
#     as an iPXE script and downloads the kernel and the initrds the script names.
# Nothing is executed: the files are only measured (size, SHA-256).
#
# --json prints one JSON document and always exits 0:
# {"errors": [...], "reference": {"undionly.kpxe": "<sha256>", ...},
#  "clients": {"bios": {"kind": "bios", "mac": ..., "offers": n, "offer": {...} | null,
#                       "server": "192.0.2.1" | null, "filename": "undionly.kpxe" | null,
#                       "program": download | null,              (ROM clients)
#                       "script": download + script | null,      (iPXE)
#                       "kernel": download | null, "kernel_args": "...", "initrds": [download, ...],
#                       "boot": true | false, "loop": true | false, "problems": [...]}}}
# download = {"url": ..., "transport": "tftp" | "http", "ok": bool, "size": n, "sha256": ..., "error": ...}
import hashlib
import json
import os
import socket
import struct
import sys
import urllib.error
import urllib.parse
import urllib.request

import dhcp_probe

DEFAULT_CLIENTS = ('bios', 'uefi', 'ipxe')
ARCHITECTURES = {'bios': 0, 'uefi': 7, 'uefi-bc': 9, 'ipxe': 0}
CLIENT_TITLES = {'bios': 'BIOS PXE ROM (architecture 0)', 'uefi': 'UEFI x86-64 PXE ROM (architecture 7)',
                 'uefi-bc': 'UEFI x86-64 firmware (architecture 9, EFI BC)',
                 'ipxe': 'iPXE (architecture 0, user class "iPXE")'}
# the last byte of the MAC address each client announces (the first five: BASE_MAC)
BASE_MAC = '02:53:52:50:58'
MAC_SUFFIX = {'bios': 0x10, 'uefi': 0x17, 'uefi-bc': 0x19, 'ipxe': 0x1e}
# what a PXE ROM asks for (option 55), then what iPXE asks for
ROM_PARAMETERS = (1, 2, 3, 4, 5, 6, 12, 13, 15, 17, 18, 22, 23, 28, 40, 41, 42, 43, 50, 51, 54, 58, 59,
                  60, 66, 67, 97, 128, 129, 130, 131, 132, 133, 134, 135)
IPXE_PARAMETERS = (1, 3, 6, 7, 12, 15, 17, 26, 43, 60, 66, 67, 119, 128, 129, 130, 131, 132, 133, 134, 135,
                   175, 203)
IPXE_DIR = '/usr/lib/ipxe'
#: the network boot programs of the ipxe package: for a BIOS, for UEFI x86-64
BIOS_PROGRAMS = ('undionly.kpxe', 'undionly.kkpxe', 'ipxe.pxe')
EFI_PROGRAMS = ('ipxe.efi', 'snponly.efi', 'ipxe-amd64.efi')
DEFAULT_WAIT = 3.0
TFTP_PORT = 69
TFTP_BLKSIZE = 1432
TFTP_TIMEOUT = 2.0
TFTP_RETRIES = 3
HTTP_TIMEOUT = 5.0
MAX_SIZE = 64 * 1024 * 1024
MAX_SCRIPT = 64 * 1024
MAX_CHAIN = 3
# commands of an iPXE script that this client reads over (they fetch nothing)
IGNORED_COMMANDS = ('echo', 'dhcp', 'ifconf', 'ifopen', 'ifclose', 'ifstat', 'sleep', 'prompt', 'imgfree',
                    'imgstat', 'imgargs', 'console', 'cpuid', 'sync', 'route', 'show', 'config', 'clear', 'isset',
                    'iseq', 'ntp', 'time', 'colour', 'cpair')


def client_mac(kind):
    return f'{BASE_MAC}:{MAC_SUFFIX[kind]:02x}'


def client_options(kind, mac):
    """The DHCP options a client of *kind* adds to its DISCOVER, as (code, bytes) pairs."""
    arch = ARCHITECTURES[kind]
    undi = '002001' if arch == 0 else '003016'
    options = [
        (57, struct.pack('!H', 1472)),                                           # maximum message size
        (93, struct.pack('!H', arch)),                                           # client architecture
        (94, bytes([1, int(undi[:3]), int(undi[3:])])),                          # network interface (UNDI)
        (97, b'\x00' + hashlib.md5(mac.encode()).digest()),                      # machine identifier (UUID)
        (60, f'PXEClient:Arch:{arch:05d}:UNDI:{undi}'.encode()),                 # vendor class
    ]
    if kind == 'ipxe':
        options.append((77, b'iPXE'))                                            # user class
    return options


def discover_query(kind, mac=None):
    """The query of dhcp_probe.py for the DISCOVER of a client of *kind*."""
    mac = mac or client_mac(kind)
    return {'id': kind, 'type': 'discover', 'chaddr': mac, 'secs': 4,
            'options': [[code, value.hex()] for code, value in client_options(kind, mac)],
            'parameters': list(IPXE_PARAMETERS if kind == 'ipxe' else ROM_PARAMETERS)}


def boot_target(offer):
    """(server, filename) of an offer: next-server (else the name of option 66, else the DHCP
    server) and the boot file (option 67, else the BOOTP field); None where the offer has none."""
    if not offer:
        return None, None
    filename = offer.get('bootfile_name') or offer.get('file')
    server = offer.get('siaddr')
    if not server or server == '0.0.0.0':
        server = offer.get('tftp_server_name') or offer.get('server_id')
    return server or None, filename or None


def pick_offer(replies):
    """The offer a client follows: the first one that names a boot file, else the first offer."""
    offers = [r for r in replies if r.get('msg_type') == 'OFFER']
    for offer in offers:
        if boot_target(offer)[1]:
            return offer, len(offers)
    return (offers[0] if offers else None), len(offers)


def _download(url, transport):
    return {'url': url, 'transport': transport, 'ok': False, 'size': 0, 'sha256': None, 'error': None}


def _tftp_error(packet):
    code = struct.unpack('!H', packet[2:4])[0] if len(packet) >= 4 else -1
    return f"TFTP error {code}: {packet[4:].split(bytes(1), 1)[0].decode(errors='replace')}"


def tftp_get(server, filename, source=None, timeout=TFTP_TIMEOUT, max_size=MAX_SIZE, keep=0):
    """Download *filename* from the TFTP server *server* (RFC 1350, with the blksize and tsize
    options of RFC 2348 / 2349 when the server accepts them).  Returns a download dict; with
    *keep* > 0 the first *keep* bytes are returned under 'data' too."""
    result = _download(f'tftp://{server}/{filename}', 'tftp')
    digest, data, kept = hashlib.sha256(), 0, b''
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError as e:
        result['error'] = f'{type(e).__name__}: {e}'
        return result
    try:
        if source:
            sock.bind((source, 0))
        sock.settimeout(timeout)
        request = (struct.pack('!H', 1) + filename.encode() + b'\x00octet\x00'
                   + b'blksize\x00' + str(TFTP_BLKSIZE).encode() + b'\x00tsize\x000\x00')
        peer, block, blksize, last_sent = None, 0, 512, request
        server_ip = socket.gethostbyname(server)
        sock.sendto(request, (server_ip, TFTP_PORT))
        retries = 0
        while True:
            try:
                packet, address = sock.recvfrom(65535)
            except socket.timeout:
                retries += 1
                if retries > TFTP_RETRIES:
                    result['error'] = 'no answer (timeout)' if peer is None else 'transfer interrupted (timeout)'
                    return result
                sock.sendto(last_sent, peer or (server_ip, TFTP_PORT))
                continue
            if address[0] != server_ip or (peer and address != peer) or len(packet) < 4:
                continue
            opcode, number = struct.unpack('!HH', packet[:4])
            if opcode == 5:
                result['error'] = _tftp_error(packet)
                return result
            if opcode == 6 and peer is None:                          # OACK: the options accepted
                peer = address
                fields = packet[2:].split(b'\x00')
                accepted = {fields[i].decode(errors='replace').lower(): fields[i + 1].decode(errors='replace')
                            for i in range(0, len(fields) - 1, 2) if fields[i]}
                blksize = int(accepted.get('blksize', 512))
                last_sent = struct.pack('!HH', 4, 0)
                sock.sendto(last_sent, peer)
                retries = 0
                continue
            if opcode != 3:
                continue
            peer = peer or address
            if number == (block + 1) & 0xffff:
                block += 1
                payload = packet[4:]
                digest.update(payload)
                data += len(payload)
                if len(kept) < keep:
                    kept += payload[:keep - len(kept)]
                last_sent = struct.pack('!HH', 4, number)
                sock.sendto(last_sent, peer)
                retries = 0
                if data > max_size:
                    result['error'] = 'file too long'
                    return result
                if len(payload) < blksize:
                    result.update(ok=True, size=data, sha256=digest.hexdigest())
                    if keep:
                        result['data'] = kept
                    return result
            else:                                                     # a block seen already: acknowledge again
                sock.sendto(last_sent, peer)
    except (OSError, ValueError, struct.error) as e:
        result['error'] = f'{type(e).__name__}: {e}'
        return result
    finally:
        sock.close()


def http_get(url, timeout=HTTP_TIMEOUT, max_size=MAX_SIZE, keep=0):
    """Download *url* (http) without any proxy.  Returns a download dict (with 'status')."""
    result = _download(url, 'http')
    result['status'] = None
    digest, size, kept = hashlib.sha256(), 0, b''
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(urllib.request.Request(url, headers={'User-Agent': 'iPXE/1.21.1 (test client)'}),
                         timeout=timeout) as response:
            result['status'] = response.status
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
                size += len(chunk)
                if len(kept) < keep:
                    kept += chunk[:keep - len(kept)]
                if size > max_size:
                    result['error'] = 'file too long'
                    return result
        result.update(ok=True, size=size, sha256=digest.hexdigest())
        if keep:
            result['data'] = kept
    except urllib.error.HTTPError as e:
        result['status'] = e.code
        result['error'] = f'HTTP {e.code} {e.reason}'
    except (urllib.error.URLError, OSError, ValueError) as e:
        result['error'] = f'{type(e).__name__}: {getattr(e, "reason", e)}'
    return result


def fetch(url, source=None, keep=0):
    """Download an http:// or tftp:// URL."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == 'http':
        return http_get(url, keep=keep)
    if parts.scheme == 'tftp' and parts.hostname:
        result = tftp_get(parts.hostname, urllib.parse.unquote(parts.path.lstrip('/')), source=source, keep=keep)
        result['url'] = url
        return result
    result = _download(url, parts.scheme or '?')
    result['error'] = f"this test client only follows http:// and tftp:// URLs (got '{parts.scheme}')"
    return result


def _expand(text, settings, unknown):
    """Replace the ${name} of an iPXE script by the settings (an unknown one: the empty string)."""
    out, i = '', 0
    while True:
        start = text.find('${', i)
        end = text.find('}', start + 2) if start >= 0 else -1
        if start < 0 or end < 0:
            return out + text[i:]
        name = text[start + 2:end]
        key = name.split(':', 1)[0]
        if key not in settings:
            unknown.append(name)
        out += text[i:start] + settings.get(key, '')
        i = end + 1


def parse_ipxe_script(text, url, settings=None):
    """Read an iPXE script as far as a boot needs: the kernel, its arguments, the initrds, `boot`,
    `chain`.  URLs are made absolute against *url* (what iPXE does with a relative name).
    Returns {'shebang', 'kernel', 'kernel_args', 'initrds', 'boot', 'chain', 'unsupported',
    'unknown_settings', 'commands'}."""
    settings = dict(settings or {})
    script = {'shebang': False, 'kernel': None, 'kernel_args': '', 'initrds': [], 'boot': False, 'chain': None,
              'unsupported': [], 'unknown_settings': [], 'commands': 0}
    lines = text.replace('\r\n', '\n').split('\n')
    script['shebang'] = bool(lines) and lines[0].strip().lower() == '#!ipxe'

    def absolute(name):
        if '://' in name:
            return name
        # urljoin only joins the schemes it knows, and tftp is not one of them
        base = urllib.parse.urlsplit(url)
        joined = urllib.parse.urljoin(base._replace(scheme='http').geturl(), name)
        return base.scheme + joined[len('http'):]

    for line in lines:
        line = line.strip()
        if not line or line.startswith('#') or line.startswith(':'):
            continue
        # `a || b`: b only runs when a fails (here every command succeeds); `a && b`: both run
        for part in line.split('||', 1)[0].split('&&'):
            words = _expand(part.strip(), settings, script['unknown_settings']).split()
            if not words:
                continue
            script['commands'] += 1
            command = words[0].lower()
            args = [w for w in words[1:] if not w.startswith('--')]
            # `--name <value>` takes a value: drop it too
            for flag in ('--name', '--timeout'):
                if flag in words[1:]:
                    position = words.index(flag)
                    if position + 1 < len(words) and words[position + 1] in args:
                        args.remove(words[position + 1])
            if command == 'set' and args:
                settings[args[0].split(':', 1)[0]] = ' '.join(args[1:])
            elif command in ('kernel', 'imgselect') and args:
                script['kernel'], script['kernel_args'] = absolute(args[0]), ' '.join(args[1:])
            elif command in ('initrd', 'imgfetch', 'module') and args:
                script['initrds'].append(absolute(args[0]))
            elif command in ('boot', 'imgexec'):
                if args and script['kernel'] is None:
                    script['kernel'], script['kernel_args'] = absolute(args[0]), ' '.join(args[1:])
                script['boot'] = True
            elif command in ('chain', 'imgload') and args:
                script['chain'] = absolute(args[0])
            elif command not in IGNORED_COMMANDS:
                script['unsupported'].append(command)
            if script['boot'] or script['chain']:
                return script
    return script


def reference_hashes(directory=IPXE_DIR):
    """The SHA-256 of the network boot programs of the ipxe package installed here."""
    hashes = {}
    for name in BIOS_PROGRAMS + EFI_PROGRAMS:
        try:
            with open(os.path.join(directory, name), 'rb') as f:
                hashes[name] = hashlib.sha256(f.read()).hexdigest()
        except OSError:
            continue
    return hashes


def program_family(sha256, reference):
    """'bios', 'efi' or None: which kind of machine the downloaded boot program is for."""
    for family, names in (('bios', BIOS_PROGRAMS), ('efi', EFI_PROGRAMS)):
        if sha256 and any(reference.get(name) == sha256 for name in names):
            return family
    return None


def boot_client(kind, replies, reference, source=None):
    """Play the boot of one client from the replies to its DISCOVER."""
    offer, offers = pick_offer(replies)
    server, filename = boot_target(offer)
    client = {'kind': kind, 'mac': client_mac(kind), 'offers': offers, 'offer': offer, 'server': server,
              'filename': filename, 'program': None, 'program_family': None, 'script': None, 'kernel': None,
              'kernel_args': '', 'initrds': [], 'boot': False, 'loop': False, 'problems': []}
    problems = client['problems']
    if offer is None:
        problems.append('no DHCP offer')
        return client
    if not filename:
        problems.append('the DHCP offer names no boot file (filename)')
        return client
    is_url = '://' in filename
    if not is_url and not server:
        problems.append('the DHCP offer names no boot server (next-server)')
        return client
    if kind != 'ipxe':
        if is_url:
            problems.append('a PXE ROM cannot follow a URL: it needs a file name served by TFTP')
            return client
        client['program'] = tftp_get(server, filename, source=source)
        if client['program']['ok']:
            client['program_family'] = program_family(client['program']['sha256'], reference)
        else:
            problems.append(f"{filename} could not be downloaded from {server} by TFTP: {client['program']['error']}")
        return client
    # iPXE: the file is a script (or, by mistake, the boot program again)
    url = filename if is_url else f'tftp://{server}/{filename}'
    settings = {'next-server': server or '', 'filename': filename, 'ip': offer.get('yiaddr') or '',
                'mac': client['mac'], 'net0/mac': client['mac'], 'net0/ip': offer.get('yiaddr') or '',
                'platform': 'pcbios', 'buildarch': 'i386', 'arch': 'x86_64'}
    for _ in range(MAX_CHAIN):
        script = fetch(url, source=source, keep=MAX_SCRIPT)
        data = script.pop('data', b'')
        client['script'] = script
        if not script['ok']:
            problems.append(f"{url} could not be downloaded: {script['error']}")
            return client
        if program_family(script['sha256'], reference):
            client['loop'] = True
            problems.append('iPXE is given the boot program again instead of a script: it would load itself '
                            'for ever (the server must tell iPXE apart by its user class)')
            return client
        parsed = parse_ipxe_script(data.decode(errors='replace'), url, settings)
        script.update(shebang=parsed['shebang'], unsupported=parsed['unsupported'],
                      unknown_settings=parsed['unknown_settings'], commands=parsed['commands'])
        if not parsed['shebang']:
            problems.append('the script does not start with the line #!ipxe')
            return client
        if parsed['unsupported']:
            problems.append('commands this test client does not follow: ' + ', '.join(parsed['unsupported']))
        if parsed['chain'] and not parsed['kernel']:
            url = parsed['chain']
            continue
        break
    else:
        problems.append('too many scripts chained')
        return client
    client['kernel_args'], client['boot'] = parsed['kernel_args'], parsed['boot']
    if not parsed['kernel']:
        problems.append('the script names no kernel')
        return client
    client['kernel'] = fetch(parsed['kernel'], source=source)
    if not client['kernel']['ok']:
        problems.append(f"the kernel {parsed['kernel']} could not be downloaded: {client['kernel']['error']}")
    for name in parsed['initrds']:
        initrd = fetch(name, source=source)
        client['initrds'].append(initrd)
        if not initrd['ok']:
            problems.append(f"the initrd {name} could not be downloaded: {initrd['error']}")
    if not parsed['boot']:
        problems.append('the script never runs the command boot')
    return client


def interface_address(iface):
    """The first IPv4 address of *iface* (None when it has none)."""
    import fcntl
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            packed = fcntl.ioctl(sock.fileno(), 0x8915, struct.pack('256s', iface.encode()[:15]))
        return socket.inet_ntoa(packed[20:24])
    except OSError:
        return None


def run(iface, kinds, wait=DEFAULT_WAIT, macs=None):
    """DISCOVER for every client at once, then each boot in turn."""
    errors, replies = [], {}
    queries = [discover_query(kind, (macs or {}).get(kind)) for kind in kinds]
    dhcp_probe._probe_interface(iface, queries, wait, 0, replies, errors)
    reference = reference_hashes()
    source = interface_address(iface)
    clients = {}
    for kind in kinds:
        clients[kind] = boot_client(kind, replies.get(iface, {}).get(kind, []), reference, source=source)
        if macs and kind in macs:
            clients[kind]['mac'] = macs[kind]
    return {'errors': errors, 'reference': reference, 'clients': clients}


def _describe(download):
    if download is None:
        return 'not tried'
    if download['ok']:
        return f"{download['size']} bytes, sha256 {download['sha256'][:16]}..."
    return f"FAILED: {download['error']}"


def report(document):
    """The trace a student reads."""
    lines = []
    for error in document['errors']:
        lines.append(f'error: {error}')
    for kind, client in document['clients'].items():
        lines.append(f"== {CLIENT_TITLES[kind]}, MAC {client['mac']}")
        offer = client['offer']
        if offer is None:
            lines.append('  1. DHCP: no offer received')
        else:
            lines.append(f"  1. DHCP: offer of {offer.get('yiaddr')} by {offer.get('server_id')} "
                         f"({client['offers']} offer(s))")
            lines.append(f"       next-server: {client['server'] or '(none)'}")
            lines.append(f"       filename:    {client['filename'] or '(none)'}")
        if client['program'] is not None:
            family = {'bios': ' = an iPXE boot program for BIOS', 'efi': ' = an iPXE boot program for UEFI',
                      None: ''}[client['program_family']] if client['program']['ok'] else ''
            lines.append(f"  2. TFTP: {client['program']['url']}: {_describe(client['program'])}{family}")
        if client['script'] is not None:
            lines.append(f"  2. script: {client['script']['url']}: {_describe(client['script'])}")
        if client['kernel'] is not None:
            lines.append(f"  3. kernel: {client['kernel']['url']}: {_describe(client['kernel'])}")
            lines.append(f"       arguments: {client['kernel_args'] or '(none)'}")
        for initrd in client['initrds']:
            lines.append(f"  4. initrd: {initrd['url']}: {_describe(initrd)}")
        if kind == 'ipxe' and client['kernel'] is not None:
            lines.append(f"  5. boot: {'yes' if client['boot'] else 'never asked'}")
        for problem in client['problems']:
            lines.append(f'  PROBLEM: {problem}')
        if not client['problems']:
            lines.append('  OK: this client would go on booting')
    return '\n'.join(lines)


def main(argv):
    as_json, iface, wait, macs, kinds = False, 'eth0', DEFAULT_WAIT, {}, []
    document = {'errors': [], 'reference': {}, 'clients': {}}
    try:
        args = list(argv[1:])
        while args:
            arg = args.pop(0)
            if arg == '--json':
                as_json = True
            elif arg == '--iface':
                iface = args.pop(0)
            elif arg == '--wait':
                wait = float(args.pop(0))
            elif arg == '--mac':
                value = args.pop(0)
                macs = {kind: value for kind in ARCHITECTURES}
            elif arg in ('-h', '--help'):
                print('usage: pxe-boot-test [--iface eth0] [--wait 3] [--mac <address>] '
                      '[bios] [uefi] [uefi-bc] [ipxe]')
                return 0
            elif arg in ARCHITECTURES:
                kinds.append(arg)
            else:
                raise ValueError(f"unknown client '{arg}' (clients: {', '.join(ARCHITECTURES)})")
        document = run(iface, kinds or list(DEFAULT_CLIENTS), wait, macs)
    except Exception as e:  # the grader needs a JSON document whatever happens
        document['errors'].append(f'{type(e).__name__}: {e}')
    if as_json:
        print(json.dumps(document, sort_keys=True))
    else:
        print(report(document))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
