"""A small iSCSI target for the tests of lib/iscsi_probe.py: one thread per connection, disks that are pieces of memory.

Written from RFC 7143 and the SCSI commands the probe sends, not from the probe: it checks the numbers of each unit (``problems``)
and notes every command it got (``commands``)."""
import hashlib
import os
import socket
import struct
import threading

BLOCK = 512


class Disk:
    def __init__(self, data=b'', size=8 << 20, serial='0123abcd', naa='6001405000000000000000000000abcd', model='data', read_only=False,
                 thin=False, keys=(), holder=None, kind=0, kept_out=(), attention=False):
        self.data, self.size, self.serial, self.naa, self.model = data, size, serial, naa, model
        self.read_only, self.thin, self.keys, self.holder, self.kind = read_only, thin, list(keys), holder, kind
        self.kept_out, self.attention = set(kept_out), attention


class Target:
    """*disks* = ``{number: Disk}``; *acl* = the names let in (None: everybody); *chap*, *mutual* = ``(name, password)``."""

    def __init__(self, name, disks=None, acl=None, chap=None, mutual=None):
        self.name, self.disks, self.acl, self.chap, self.mutual = name, disks or {}, acl, chap, mutual


class Server:
    def __init__(self, targets, piece=8192, ping=False, slow_text=0, stay=False):
        self.targets, self.piece, self.ping = {t.name: t for t in targets}, piece, ping
        self.slow_text = slow_text          # bytes of SendTargets sent in each unit (0: all at once)
        self.stay = stay                    # the target first answers without leaving the stage of security
        self.problems, self.commands, self.isids = [], [], []
        self.socket = socket.create_server(('127.0.0.1', 0))
        self.port = self.socket.getsockname()[1]

    def __enter__(self):
        threading.Thread(target=self._accept, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.socket.close()

    def _accept(self):
        while True:
            try:
                sock, _ = self.socket.accept()
            except OSError:
                return
            threading.Thread(target=Connection(self, sock).run, daemon=True).start()


class Closed(Exception):
    pass


class Connection:
    def __init__(self, server, sock):
        self.server, self.sock, self.stat, self.command = server, sock, 100, None
        self.initiator = self.target = None

    def _bytes(self, size):
        data = b''
        while len(data) < size:
            piece = self.sock.recv(size - len(data))
            if not piece:
                raise Closed
            data += piece
        return data

    def unit(self):
        head = self._bytes(48)
        size = int.from_bytes(head[5:8], 'big')
        data = self._bytes((size + 3) // 4 * 4)
        if any(data[size:]):
            self.server.problems.append('padding')
        command, expected = struct.unpack('>II', head[24:32])
        if self.command is None:
            self.command = command
        else:
            if command != self.command:
                self.server.problems.append(f'CmdSN {command}, not {self.command}, opcode {head[0]:#x}')
            if expected != self.stat:
                self.server.problems.append(f'ExpStatSN {expected}, not {self.stat}, opcode {head[0]:#x}')
        if not head[0] & 0x40:
            self.command = (self.command + 1) & 0xffffffff
        return head, data[:size]

    def send(self, opcode, flags, tag, data=b'', b2=0, b3=0, middle=b'\0' * 8, transfer=0xffffffff, end=b'\0' * 12, counted=True):
        head = struct.pack('>BBBB', opcode, flags, b2, b3) + len(data).to_bytes(4, 'big') + middle + struct.pack(
            '>IIIII', tag, transfer, self.stat if counted else 0, self.command, self.command + 8) + end
        assert len(head) == 48
        if counted:
            self.stat += 1
        self.sock.sendall(head + data + b'\0' * (-len(data) % 4))

    def run(self):
        try:
            if self.login():
                self.serve()
        except (Closed, OSError):
            pass
        finally:
            self.sock.close()

    # -- login
    def login(self):
        known, challenge = {}, os.urandom(16)
        stayed, proved = not self.server.stay, False
        while True:
            head, data = self.unit()
            if head[0] != 0x43:
                self.server.problems.append(f'opcode {head[0]:#x} during the login')
                return False
            if len(known) == 0:
                self.server.isids.append(head[8:14])
            pairs = dict(item.decode().split('=', 1) for item in data.split(b'\0') if item)
            known.update(pairs)
            stage, leave, following = head[1] >> 2 & 3, bool(head[1] & 0x80), head[1] & 3
            self.initiator = known['InitiatorName']
            answer, status = {}, 0
            normal = known['SessionType'] == 'Normal'
            target = self.server.targets.get(known.get('TargetName')) if normal else None
            if normal and target is None:
                status = 0x0203
            elif target and target.acl is not None and self.initiator not in target.acl:
                status = 0x0202
            elif stage == 1 and target and target.chap and not proved:
                status = 0x0201
            elif stage == 0:
                chap = target.chap if target else None
                if 'AuthMethod' in pairs:
                    if chap and pairs['AuthMethod'] == 'None':
                        raise Closed            # what Linux does; it answers 0201 to who starts without that stage
                    else:
                        answer['AuthMethod'] = 'CHAP' if chap else 'None'
                elif 'CHAP_A' in pairs:
                    answer = {'CHAP_A': '5', 'CHAP_I': '55', 'CHAP_C': '0x' + challenge.hex()}
                elif 'CHAP_R' in pairs:
                    good = hashlib.md5(bytes([55]) + chap[1].encode() + challenge).hexdigest()
                    if (pairs['CHAP_N'], pairs['CHAP_R']) != (chap[0], '0x' + good):
                        status = 0x0201
                    else:
                        proved = True
                    if not status and 'CHAP_I' in pairs and target.mutual:
                        if pairs['CHAP_I'] == '55':
                            status = 0x0201
                        name, password = target.mutual
                        proof = hashlib.md5(bytes([int(pairs['CHAP_I'])]) + password.encode() + bytes.fromhex(pairs['CHAP_C'][2:]))
                        answer = {'CHAP_N': name, 'CHAP_R': '0x' + proof.hexdigest()}
            else:
                answer = {key: value for key, value in pairs.items() if key in ('HeaderDigest', 'DataDigest')}
            flags = stage << 2
            if leave and not status:
                if stage == 0 and not stayed:
                    stayed = True
                else:
                    flags |= 0x80 | following
            text = b''.join(f'{k}={v}'.encode() + b'\0' for k, v in answer.items())
            self.send(0x23, flags, struct.unpack('>I', head[16:20])[0], b'' if status else text, middle=head[8:14] + b'\0\x07', transfer=0,
                      end=status.to_bytes(2, 'big') + b'\0' * 10)
            if status:
                return False
            if flags & 0x80 and following == 3:
                self.target, self.known = target, known
                return True

    # -- after it
    def serve(self):
        while True:
            head, data = self.unit()
            opcode, tag = head[0] & 0x3f, struct.unpack('>I', head[16:20])[0]
            if opcode == 0x06:
                self.send(0x26, 0x80, tag)
                return
            if opcode == 0x04:
                self.text(head, tag, data)
            elif opcode == 0x01:
                self.scsi(head, tag)
            elif opcode != 0x00:
                self.server.problems.append(f'opcode {opcode:#x}')

    def text(self, head, tag, data):
        assert data == b'SendTargets=All\0'
        text = b''
        for target in self.server.targets.values():
            if target.acl is None or self.initiator in target.acl:
                text += f'TargetName={target.name}\0TargetAddress=127.0.0.1:{self.server.port},1\0'.encode()
        step = self.server.slow_text or len(text) or 1
        pieces = [text[at:at + step] for at in range(0, len(text), step)] or [b'']
        for index, piece in enumerate(pieces):
            last = index == len(pieces) - 1
            self.send(0x24, 0x80 if last else 0x40, tag, piece, transfer=0xffffffff if last else 77)
            if not last:
                head, _ = self.unit()
                if head[0] & 0x3f != 4 or head[16:20] != struct.pack('>I', tag) or head[20:24] != struct.pack('>I', 77):
                    self.server.problems.append('the text request that goes on')

    def scsi(self, head, tag):
        cdb, size, number = head[32:48], struct.unpack('>I', head[20:24])[0], head[9]
        self.server.commands.append((number, cdb[0]))
        disk = self.target.disks.get(number)
        if self.server.ping:                # a question of the target, that must be answered before anything else
            self.send(0x20, 0x80, 0xffffffff, transfer=9, counted=False)
            self.stat_sent = self.stat
            answer = self._bytes(48)
            if answer[0] != 0x40 or answer[20:24] != struct.pack('>I', 9) or answer[16:20] != b'\xff' * 4:
                self.server.problems.append('the answer to a ping')
        if disk and disk.attention:
            disk.attention = False
            return self.sense(tag, 6, 0x29)
        status, data = self.answer(cdb, disk, number)
        if status == 2:
            return self.sense(tag, 5, 0x24)
        data = data[:size]
        if status or not data:
            return self.send(0x21, 0x80, tag, b3=status, transfer=0)
        pieces = [data[at:at + self.server.piece] for at in range(0, len(data), self.server.piece)]
        for index, piece in enumerate(pieces):
            last = index == len(pieces) - 1
            self.send(0x25, 0x81 if last else 0, tag, piece, counted=last,
                      end=struct.pack('>III', index, index * self.server.piece, 0))

    def sense(self, tag, key, code):
        sense = bytes([0x70, 0, key, 0, 0, 0, 0, 10, 0, 0, 0, 0, code, 0, 0, 0, 0, 0])
        self.send(0x21, 0x80, tag, len(sense).to_bytes(2, 'big') + sense, b3=2, transfer=0)

    def answer(self, cdb, disk, number):
        if cdb[0] == 0xa0:
            numbers = b''.join(bytes([0, n]) + b'\0' * 6 for n in self.target.disks)
            return 0, struct.pack('>I4x', len(numbers)) + numbers
        if disk is None:
            return (0, b'\x7f' + b'\0' * 95) if cdb[0] == 0x12 else (2, b'')
        if cdb[0] == 0x12 and not cdb[1] & 1:
            return 0, b'\0\0\x06\x02\x1f\0\0\x02' + b'LIO-ORG ' + disk.model.encode().ljust(16) + b'4.0 ' + b'\0' * 60
        if cdb[0] == 0x12 and cdb[2] == 0x80:
            return 0, b'\0\x80' + struct.pack('>H', len(disk.serial) + 1) + disk.serial.encode() + b'\0'
        if cdb[0] == 0x12 and cdb[2] == 0x83:
            vendor = b'\x02\x01\0\x08LIO-ORG '
            naa = b'\x01\x03\0\x10' + bytes.fromhex(disk.naa)
            return 0, b'\0\x83' + struct.pack('>H', len(vendor + naa)) + vendor + naa
        if cdb[0] == 0x9e and cdb[1] == 0x10:
            return 0, struct.pack('>QIBBBB16x', disk.size // BLOCK - 1, BLOCK, 0, 0, 0x80 if disk.thin else 0, 0)
        if cdb[0] == 0x1a:
            return 0, bytes([3, 0, 0x80 if disk.read_only else 0, 0])
        if cdb[0] == 0x28:
            if self.initiator in disk.kept_out and disk.kind in (3, 6, 8):
                return 0x18, b''
            first, count = struct.unpack('>I', cdb[2:6])[0], struct.unpack('>H', cdb[7:9])[0]
            return 0, disk.data[first * BLOCK:(first + count) * BLOCK].ljust(count * BLOCK, b'\0')
        if cdb[0] == 0x5e and cdb[1] == 0:
            keys = b''.join(bytes.fromhex(key) for key in disk.keys)
            return 0, struct.pack('>II', 4, len(keys)) + keys
        if cdb[0] == 0x5e and cdb[1] == 1:
            held = bytes.fromhex(disk.holder) + b'\0' * 5 + bytes([disk.kind]) + b'\0\0' if disk.holder else b''
            return 0, struct.pack('>II', 4, len(held)) + held
        self.server.problems.append(f'command {cdb.hex()}')
        return 2, b''
