#!/usr/bin/env python3
# smb_probe
# -------------------------------------------------
# Stand-alone SMB 2 / SMB 3 negotiation probe run inside a lab container by the grader (see
# install_smb_probe() / smb_negotiate() in lib/samba.py).  Standard library only.
#
# usage: smb_probe.py <host> [<port>] [--dialects 0202,0210] [--timeout 4]
#
# It opens a TCP connection to the SMB port, sends ONE SMB2 NEGOTIATE request offering the given
# dialects (default: every SMB 2 and SMB 3 dialect) and reads the answer.  Nothing is
# authenticated: the answer to a negotiation already tells the dialect the server chose (or that
# it refuses every dialect offered: `server min protocol`) and whether it REQUIRES the signature
# of the messages (`server signing = mandatory`), which no client option can hide.
#
# Always prints one JSON document on stdout and exits 0:
# {"connected": true, "status": "0x00000000", "ok": true, "dialect": "0311",
#  "signing_enabled": true, "signing_required": false, "encryption_capable": true, "error": null}
#
# - "ok" false with "status" 0xc00000bb (STATUS_NOT_SUPPORTED): no dialect in common;
# - "encryption_capable": the server can encrypt (SMB 3.0 / 3.0.2: the capability bit; SMB 3.1.1:
#   an encryption context in the answer).  Whether it encrypts a session is only told once the
#   session is open, and no option of smbclient refuses encryption: the second form looks at it.
#
# usage: smb_probe.py --capture <host> <share> <user> <password> <name> <text>
#
# Writes a file <name> holding <text> into //<host>/<share> with smbclient (then removes it),
# while reading every frame exchanged with the SMB port of <host>, and tells what the wire
# showed.  An SMB 3 session that is encrypted carries its messages in "transform" headers
# (they start with 0xFD 'S' 'M' 'B'); in clear they start with 0xFE 'S' 'M' 'B' and the name
# and the content of the file can be read.  Prints one JSON document and exits 0:
# {"written": true, "frames": 42, "transform": 16, "plain": 6, "text_seen": false,
#  "name_seen": false, "output": "<what smbclient printed>", "error": null}
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

SMB2_MAGIC = b'\xfeSMB'
ALL_DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302, 0x0311)
SIGNING_ENABLED = 0x0001
SIGNING_REQUIRED = 0x0002
CAP_ENCRYPTION = 0x00000040
CONTEXT_PREAUTH = 0x0001
CONTEXT_ENCRYPTION = 0x0002
STATUS_NOT_SUPPORTED = 0xc00000bb
DEFAULT_PORT = 445
DEFAULT_TIMEOUT = 4.0
MAX_MESSAGE = 1 << 20
SMB3_TRANSFORM_MAGIC = b'\xfdSMB'
ETH_P_ALL = 0x0003
ETH_P_IP = 0x0800
CAPTURE_TIMEOUT = 12
CAPTURE_GRACE = 0.4
OUTPUT_LIMIT = 600


def parse_dialects(text):
    """'0202,0311' → (0x0202, 0x0311); ValueError for anything that is no SMB 2 / 3 dialect."""
    dialects = tuple(int(item, 16) for item in text.split(',') if item.strip())
    if not dialects or any(d not in ALL_DIALECTS for d in dialects):
        raise ValueError(f"dialects are among {', '.join(f'{d:04x}' for d in ALL_DIALECTS)}")
    return dialects


def _context(kind, data):
    """One negotiate context, padded to a multiple of 8 bytes."""
    raw = struct.pack('<HHI', kind, len(data), 0) + data
    return raw + b'\x00' * (-len(raw) % 8)


def build_negotiate(dialects=ALL_DIALECTS, client_guid=None, salt=None):
    """The bytes of an SMB2 NEGOTIATE request (with its 4-byte transport header) offering
    *dialects*.  SMB 3.1.1 needs its two negotiate contexts (pre-authentication integrity with
    SHA-512, encryption with AES-128-GCM and AES-128-CCM): they are added when it is offered."""
    client_guid = client_guid if client_guid is not None else os.urandom(16)
    header = struct.pack('<4sHHIHHIIQIIQ16s', SMB2_MAGIC, 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, b'\x00' * 16)
    dialect_bytes = b''.join(struct.pack('<H', d) for d in dialects)
    capabilities = CAP_ENCRYPTION if any(d >= 0x0300 for d in dialects) else 0
    contexts, context_info = b'', b'\x00' * 8
    if 0x0311 in dialects:
        salt = salt if salt is not None else os.urandom(32)
        contexts = (_context(CONTEXT_PREAUTH, struct.pack('<HHH', 1, len(salt), 0x0001) + salt)
                    + _context(CONTEXT_ENCRYPTION, struct.pack('<HHH', 2, 0x0002, 0x0001)))
        body_len = 36 + len(dialect_bytes)
        padding = -(64 + body_len) % 8
        context_info = struct.pack('<IHH', 64 + body_len + padding, 2, 0)
        dialect_bytes += b'\x00' * padding
    body = struct.pack('<HHHHI16s', 36, len(dialects), SIGNING_ENABLED, 0, capabilities, client_guid)
    message = header + body + context_info + dialect_bytes + contexts
    return struct.pack('>I', len(message)) + message


def parse_negotiate(message):
    """Decode the SMB2 message answered to a NEGOTIATE (without the transport header)."""
    result = {'status': None, 'ok': False, 'dialect': None, 'signing_enabled': None,
              'signing_required': None, 'encryption_capable': None, 'error': None}
    if len(message) < 64 or message[:4] != SMB2_MAGIC:
        result['error'] = 'the answer is no SMB2 message'
        return result
    status = struct.unpack('<I', message[8:12])[0]
    result['status'] = f'0x{status:08x}'
    if status != 0:
        result['error'] = ('no dialect in common (STATUS_NOT_SUPPORTED)' if status == STATUS_NOT_SUPPORTED
                           else f'status 0x{status:08x}')
        return result
    body = message[64:]
    if len(body) < 64:
        result['error'] = 'the negotiate answer is cut'
        return result
    security_mode, dialect, context_count = struct.unpack('<HHH', body[2:8])
    capabilities = struct.unpack('<I', body[24:28])[0]
    context_offset = struct.unpack('<I', body[60:64])[0]
    result.update(ok=True, dialect=f'{dialect:04x}',
                  signing_enabled=bool(security_mode & SIGNING_ENABLED),
                  signing_required=bool(security_mode & SIGNING_REQUIRED),
                  encryption_capable=bool(capabilities & CAP_ENCRYPTION))
    if dialect == 0x0311:
        result['encryption_capable'] = False
        offset = context_offset
        for _ in range(context_count):
            if offset + 8 > len(message):
                break
            kind, length = struct.unpack('<HH', message[offset:offset + 4])
            data = message[offset + 8:offset + 8 + length]
            if kind == CONTEXT_ENCRYPTION and len(data) >= 4:
                count, cipher = struct.unpack('<HH', data[:4])
                result['encryption_capable'] = count > 0 and cipher != 0
            offset += 8 + length + (-length % 8)
    return result


def _read_exactly(sock, size):
    data = b''
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise OSError('connection closed by the server')
        data += chunk
    return data


def negotiate(host, port=DEFAULT_PORT, dialects=ALL_DIALECTS, timeout=DEFAULT_TIMEOUT):
    """Send one NEGOTIATE to *host* and return the decoded answer (never raises)."""
    result = {'connected': False, 'status': None, 'ok': False, 'dialect': None, 'signing_enabled': None,
              'signing_required': None, 'encryption_capable': None, 'error': None}
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            result['connected'] = True
            sock.settimeout(timeout)
            sock.sendall(build_negotiate(dialects))
            size = struct.unpack('>I', _read_exactly(sock, 4))[0] & 0xffffff
            if size > MAX_MESSAGE:
                raise OSError('answer too long')
            result.update(parse_negotiate(_read_exactly(sock, size)))
    except (OSError, struct.error) as e:
        result['error'] = f'{type(e).__name__}: {e}'
    return result


def smb_payload(frame, host, port=DEFAULT_PORT):
    """The TCP payload of an Ethernet frame exchanged with *port* of the IPv4 address *host*
    (4 bytes); b'' for any other frame."""
    try:
        if len(frame) < 54 or struct.unpack('!H', frame[12:14])[0] != ETH_P_IP:
            return b''
        ihl = (frame[14] & 0x0f) * 4
        if frame[14] >> 4 != 4 or frame[23] != socket.IPPROTO_TCP:
            return b''
        source, destination = frame[26:30], frame[30:34]
        tcp = 14 + ihl
        sport, dport = struct.unpack('!HH', frame[tcp:tcp + 4])
        if not ((source == host and sport == port) or (destination == host and dport == port)):
            return b''
        total = struct.unpack('!H', frame[16:18])[0]
        return frame[tcp + (frame[tcp + 12] >> 4) * 4:14 + total]
    except (struct.error, IndexError):
        return b''


def count_capture(payloads, name, text):
    """What the payloads of a session show: transform and plain SMB2 headers, the text and the
    name of the file written (a name travels in UTF-16)."""
    data = b''.join(payloads)
    return {'frames': len(payloads), 'transform': data.count(SMB3_TRANSFORM_MAGIC), 'plain': data.count(SMB2_MAGIC),
            'text_seen': text.encode() in data, 'name_seen': name.encode('utf-16-le') in data}


def capture(host, share, user, password, name, text, port=DEFAULT_PORT):
    """Write then remove a file with smbclient while reading the frames (never raises)."""
    result = {'written': False, 'frames': 0, 'transform': 0, 'plain': 0, 'text_seen': False, 'name_seen': False,
              'output': '', 'error': None}
    local = f'/tmp/.smb_probe_{os.getpid()}'
    try:
        address = socket.inet_aton(socket.gethostbyname(host))
        sniffer = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    except OSError as e:
        result['error'] = f'{type(e).__name__}: {e}'
        return result
    payloads, stop = [], threading.Event()

    def read_frames():
        sniffer.settimeout(0.2)
        while not stop.is_set():
            try:
                payload = smb_payload(sniffer.recv(65535), address, port)
            except socket.timeout:
                continue
            except OSError:
                return
            if payload:
                payloads.append(payload)

    thread = threading.Thread(target=read_frames, daemon=True)
    thread.start()
    try:
        with open(local, 'w') as f:
            f.write(text + '\n')
        done = subprocess.run(['smbclient', f'//{host}/{share}', '-U', f'{user}%{password}', '-c',
                               f'put {local} {name}; del {name}'],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=CAPTURE_TIMEOUT)
        output = done.stdout.decode(errors='replace')
        result['output'] = output[:OUTPUT_LIMIT]
        result['written'] = 'putting file' in output and 'NT_STATUS' not in output
    except (OSError, subprocess.SubprocessError) as e:
        result['error'] = f'{type(e).__name__}: {e}'
    finally:
        time.sleep(CAPTURE_GRACE)
        stop.set()
        thread.join(2)
        sniffer.close()
        try:
            os.unlink(local)
        except OSError:
            pass
    result.update(count_capture(payloads, name, text))
    return result


def main(argv):
    if len(argv) > 1 and argv[1] == '--capture':
        result = {'written': False, 'frames': 0, 'transform': 0, 'plain': 0, 'text_seen': False,
                  'name_seen': False, 'output': '', 'error': None}
        try:
            if len(argv) != 8:
                raise ValueError('usage: smb_probe.py --capture <host> <share> <user> <password> <name> <text>')
            result = capture(*argv[2:8])
        except Exception as e:  # the grader needs a JSON document whatever happens
            result['error'] = f'{type(e).__name__}: {e}'
        print(json.dumps(result, sort_keys=True))
        return 0
    result = {'connected': False, 'status': None, 'ok': False, 'dialect': None, 'signing_enabled': None,
              'signing_required': None, 'encryption_capable': None, 'error': None}
    try:
        args = list(argv[1:])
        dialects, timeout = ALL_DIALECTS, DEFAULT_TIMEOUT
        positional = []
        while args:
            arg = args.pop(0)
            if arg == '--dialects':
                dialects = parse_dialects(args.pop(0))
            elif arg == '--timeout':
                timeout = float(args.pop(0))
            else:
                positional.append(arg)
        if not positional:
            raise ValueError('usage: smb_probe.py <host> [<port>] [--dialects 0202,0210] [--timeout 4]')
        port = int(positional[1]) if len(positional) > 1 else DEFAULT_PORT
        result = negotiate(positional[0], port, dialects, timeout)
    except Exception as e:  # the grader needs a JSON document whatever happens
        result['error'] = f'{type(e).__name__}: {e}'
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
