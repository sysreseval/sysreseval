#!/usr/bin/env python3
"""``iscsi-probe``: what iSCSI targets really give to an initiator, for the grader (standard library only).

It is an iSCSI initiator of its own (RFC 7143), in user space: no kernel module, no disk appears on the machine that runs it,
and it may take any initiator name.  It runs on a machine the students do not see, written there by
:func:`iscsi.install_probe`.  Its argument is a JSON list of jobs, done at the same time, and it prints one JSON document
``{name of the job: what was found}``::

    [{"name": "app", "address": "10.1.0.10", "initiator": "iqn.2026-01.org.example:app", "target": "iqn.2026-01.org.example:docs",
      "chap": ["user", "password"], "mutual": ["name", "password"]},
     {"name": "list", "address": "10.1.0.10", "initiator": "iqn.2026-01.org.example:app", "discover": true}]

- a job with ``target`` logs in to it: ``{"login": true, "luns": {"0": {...}}}``, or ``{"login": false, "status": "0202",
  "error": "authorization failure"}`` when the target says no, or ``{"login": false, "error": "refused" | "timeout" |
  "unreachable"...}`` when nobody answers there.  A target that says no and one that cannot be reached are never confused:
  ``status`` is only in the first;
- with ``chap``, the account it gives; without, it says that it has none.  With ``mutual``, the target must prove who it is as
  well: ``"proved": true`` when its answer is the one of that account, false otherwise (it goes on all the same);
- ``{random}`` in the name of the initiator is drawn at each run: a target that was open to everybody goes on knowing the names
  that came in then, and would let them in again once it is closed;
- a job with ``discover``: ``{"login": true, "targets": {name: ["address:port", ...]}}``;
- each disk (LUN): ``size`` in bytes, ``block``, ``serial``, ``wwid`` (as multipath writes it), ``model``, ``read_only``,
  ``content`` (what the first blocks look like: ``blank``, ``ext4``, ``xfs``, ``gpt``, ``luks``, ``lvm``, ``other``), ``uuid`` of the
  file system, ``thin`` (the target takes freed blocks back), and, for persistent reservations, ``keys``, ``holder`` and
  ``type`` (``None`` without a reservation).

**Nothing is ever written on a disk**: it may be in use.  The write protection is read in the mode page.  The session has an
identifier drawn at each login: a target ends the session of a machine when another one comes in with the same name and the same identifier, which is what a
second open-iscsi under the name of a student's machine would do.
"""
import base64
import concurrent.futures
import hashlib
import json
import os
import socket
import struct
import sys
import uuid

PORT = 3260
CONNECT_SECONDS = 3
ANSWER_SECONDS = 6
WORKERS = 12
HEAD = 8192                     # bytes read at the start of a disk
WHOLE = 0xffffffff
SECURITY, OPERATIONAL, FULL = 0, 1, 3
STATUS = {0x0101: "target moved temporarily", 0x0102: "target moved", 0x0200: "initiator error", 0x0201: "authentication failure",
          0x0202: "authorization failure", 0x0203: "target not found", 0x0204: "target removed", 0x0207: "missing parameter",
          0x0208: "cannot include the connection in the session", 0x020a: "session does not exist", 0x0300: "target error",
          0x0301: "service unavailable", 0x0302: "out of resources"}
GOOD, CHECK_CONDITION, RESERVATION_CONFLICT = 0x00, 0x02, 0x18


class ProbeError(Exception):
    pass


class LoginRefused(Exception):
    def __init__(self, status):
        super().__init__(STATUS.get(status, "refused"))
        self.status = status


def text_pairs(data):
    """The ``key=value`` lines of a data segment (each ends with a zero byte)."""
    pairs = []
    for item in data.split(b"\0"):
        key, equals, value = item.decode(errors="replace").partition("=")
        if equals:
            pairs.append((key, value))
    return pairs


def text_data(pairs):
    return b"".join(f"{key}={value}".encode() + b"\0" for key, value in pairs)


def binary(text):
    """A binary value of the protocol: ``0x`` and hexadecimal digits, or ``0b`` and base64."""
    if text[:2] in ("0b", "0B"):
        return base64.b64decode(text[2:])
    digits = text[2:] if text[:2] in ("0x", "0X") else text
    return bytes.fromhex(digits if len(digits) % 2 == 0 else "0" + digits)


def chap_answer(number, password, challenge):
    return hashlib.md5(bytes([number]) + password.encode() + challenge).digest()


def lun_field(lun):
    return struct.pack(">BB6x", 0, lun) if lun < 256 else struct.pack(">H6x", 0x4000 | lun)


class Session:
    """One session of one connection, without digests."""

    def __init__(self, address, port, initiator, target=None, chap=None, mutual=None):
        self.sock = socket.create_connection((address, port), timeout=CONNECT_SECONDS)
        self.sock.settimeout(ANSWER_SECONDS)
        self.initiator, self.target, self.chap, self.mutual = initiator, target, chap, mutual
        self.isid = b"\x80" + os.urandom(5)             # 0x80: a random one; those of open-iscsi start with 00 02 3d
        self.tsih, self.task, self.command, self.expected = 0, 0, 1, 0
        self.proved, self.logged_in = None, False

    # -- units of the protocol

    def _receive(self, size):
        data = b""
        while len(data) < size:
            piece = self.sock.recv(size - len(data))
            if not piece:
                raise ProbeError("closed by the target")
            data += piece
        return data

    def _send(self, header, data=b""):
        header = header[:5] + len(data).to_bytes(3, "big") + header[8:]
        self.sock.sendall(header + data + b"\0" * (-len(data) % 4))

    def _unit(self):
        header = self._receive(48)
        extra, length = header[4] * 4, int.from_bytes(header[5:8], "big")
        self._receive(extra)
        return header, self._receive(length + -length % 4)[:length]

    def _next(self):
        """The next unit that is not a question of the target (its pings are answered)."""
        while True:
            header, data = self._unit()
            code = header[0] & 0x3f
            if code == 0x20:                            # NOP-In
                if header[20:24] != b"\xff" * 4:
                    self._send(struct.pack(">BB6x8sI4sII16x", 0x40, 0x80, header[8:16], WHOLE, header[20:24], self.command, self.expected))
                continue
            if code == 0x32:                            # an asynchronous message
                continue
            if code == 0x3f:
                raise ProbeError(f"rejected, reason {header[2]}")
            self.expected = (int.from_bytes(header[24:28], "big") + 1) & WHOLE
            return code, header, data

    # -- login

    def _login_step(self, stage, following, pairs):
        """One request of the login and its answer: ``(the stage we are in now, the pairs)``."""
        flags = stage << 2 | (0x80 | following if following is not None else 0)
        self._send(struct.pack(">BBBB4x6sHIH2xII16x", 0x43, flags, 0, 0, self.isid, self.tsih, self.task, 0, self.command,
                               self.expected), text_data(pairs))
        answer = []
        while True:
            header, data = self._unit()
            if header[0] & 0x3f != 0x23:
                raise ProbeError(f"unexpected answer {header[0] & 0x3f:#x} to the login")
            status = int.from_bytes(header[36:38], "big")
            if status:
                raise LoginRefused(status)
            self.expected = (int.from_bytes(header[24:28], "big") + 1) & WHOLE
            self.tsih = int.from_bytes(header[14:16], "big")
            answer += text_pairs(data)
            if not header[1] & 0x40:                    # C: the text goes on in the next unit
                break
            self._send(struct.pack(">BBBB4x6sHIH2xII16x", 0x43, stage << 2, 0, 0, self.isid, self.tsih, self.task, 0,
                                   self.command, self.expected))
        return (header[1] & 3 if header[1] & 0x80 else stage), dict(answer)

    def login(self):
        pairs = [("InitiatorName", self.initiator), ("SessionType", "Normal" if self.target else "Discovery")]
        if self.target:
            pairs.append(("TargetName", self.target))
        if self.chap:
            stage, answer = self._login_step(SECURITY, None, pairs + [("AuthMethod", "CHAP")])
            if answer.get("AuthMethod") != "CHAP":
                raise ProbeError(f"the target does not want CHAP ({answer.get('AuthMethod')})")
            stage, answer = self._login_step(SECURITY, None, [("CHAP_A", "5")])
            user, password = self.chap
            number, challenge = int(answer["CHAP_I"], 0), binary(answer["CHAP_C"])
            pairs = [("CHAP_N", user), ("CHAP_R", "0x" + chap_answer(number, password, challenge).hex())]
            if self.mutual:
                ours, own = (number + 1) % 256, os.urandom(16)       # never those of the target: it would refuse
                pairs += [("CHAP_I", str(ours)), ("CHAP_C", "0x" + own.hex())]
            stage, answer = self._login_step(SECURITY, OPERATIONAL, pairs)
            if self.mutual:
                name, password = self.mutual
                self.proved = (answer.get("CHAP_N") == name and "CHAP_R" in answer
                               and binary(answer["CHAP_R"]) == chap_answer(ours, password, own))
            pairs = []
        else:                           # as open-iscsi without an account: the target that wants one says so (0201)
            stage = OPERATIONAL
        pairs += [("HeaderDigest", "None"), ("DataDigest", "None"), ("MaxRecvDataSegmentLength", "65536"), ("DefaultTime2Wait", "2"),
                 ("DefaultTime2Retain", "0"), ("ErrorRecoveryLevel", "0")]
        if self.target:
            pairs += [("InitialR2T", "Yes"), ("ImmediateData", "No"), ("MaxBurstLength", "65536"), ("FirstBurstLength", "65536"),
                      ("MaxConnections", "1"), ("MaxOutstandingR2T", "1"), ("DataPDUInOrder", "Yes"), ("DataSequenceInOrder", "Yes")]
        for _ in range(4):
            if stage == OPERATIONAL:
                stage, _ = self._login_step(OPERATIONAL, FULL, pairs)
                pairs = []
            else:
                stage, _ = self._login_step(stage, OPERATIONAL, [])
            if stage == FULL:
                self.logged_in = True
                return
        raise ProbeError("the login does not end")

    def close(self):
        try:
            if not self.logged_in:                      # a logout belongs to a session: before that, the connection is closed
                return
            self.task += 1
            self._send(struct.pack(">BB14xIH2xII16x", 0x46, 0x80, self.task, 0, self.command, self.expected))
            self.sock.settimeout(1)
            while self._unit()[0][0] & 0x3f != 0x26:
                pass
        except (OSError, ProbeError):
            pass
        finally:
            self.sock.close()

    # -- what a session is for

    def targets(self):
        """The targets this initiator is told of: ``{name: [address:port, ...]}``."""
        self.task += 1
        data = text_data([("SendTargets", "All")])
        self._send(struct.pack(">BB14xIIII16x", 0x04, 0x80, self.task, WHOLE, self.command, self.expected), data)
        self.command += 1
        text = b""
        while True:
            code, header, data = self._next()
            if code != 0x24:
                raise ProbeError(f"unexpected answer {code:#x} to SendTargets")
            text += data
            if header[1] & 0x80:
                break
            self._send(struct.pack(">BB14xI4sII16x", 0x04, 0x80, self.task, header[20:24], self.command, self.expected))
            self.command += 1
        found, name = {}, None
        for key, value in text_pairs(text):
            if key == "TargetName":
                name = value
                found.setdefault(name, [])
            elif key == "TargetAddress" and name is not None:
                found[name].append(value.split(",")[0])
        return found

    def scsi(self, lun, cdb, size=0):
        """One SCSI command that reads (or moves nothing): ``(status, data, sense)``."""
        self.task += 1
        self._send(struct.pack(">BB6x8sIIII16s", 0x01, 0x81 | (0x40 if size else 0), lun_field(lun), self.task, size, self.command,
                               self.expected, cdb.ljust(16, b"\0")))
        self.command += 1
        data = bytearray()
        while True:
            header, piece = self._scsi_unit()
            code = header[0] & 0x3f
            if code == 0x25:
                offset = int.from_bytes(header[40:44], "big")
                data[offset:offset + len(piece)] = piece
                if header[1] & 0x01:
                    return header[3], bytes(data), b""
            elif code == 0x21:
                if header[2]:
                    raise ProbeError(f"the target could not run the command ({header[2]})")
                return header[3], bytes(data), piece[2:] if len(piece) > 2 else b""
            else:
                raise ProbeError(f"unexpected answer {code:#x} to a command")

    def _scsi_unit(self):
        """As :meth:`_next`; a piece of data without a status has no number of its own."""
        before = self.expected
        code, header, data = self._next()
        if code == 0x25 and not header[1] & 0x01:
            self.expected = before
        return header, data

    def ask(self, lun, cdb, size=0):
        """:meth:`scsi`, once more after a *unit attention* (what a target has to tell comes before the answer)."""
        for _ in range(4):
            status, data, sense = self.scsi(lun, cdb, size)
            if status != CHECK_CONDITION or len(sense) < 3 or sense[2 if sense[0] & 0x7f < 0x72 else 1] & 0x0f != 6:
                break
        return status, data, sense

    def disks(self):
        status, data, _ = self.ask(0, struct.pack(">B5xIxx", 0xa0, 4096), 4096)
        if status != GOOD or len(data) < 8:
            raise ProbeError("no list of the disks")
        numbers = [((data[at] & 0x3f) << 8) | data[at + 1] for at in range(8, min(len(data), 8 + int.from_bytes(data[:4], "big")), 8)]
        found = {}
        for number in sorted(set(numbers)):
            status, data, _ = self.ask(number, struct.pack(">BBBHB", 0x12, 0, 0, 96, 0), 96)
            if status == GOOD and data and data[0] == 0:            # a disk; 0x7f: there is nothing under that number
                found[str(number)] = self._disk(number, data)
        return found

    def _page(self, lun, page, size=252):
        status, data, _ = self.ask(lun, struct.pack(">BBBHB", 0x12, 1, page, size, 0), size)
        return data[4:4 + int.from_bytes(data[2:4], "big")] if status == GOOD and len(data) >= 4 and data[1] == page else b""

    def _disk(self, lun, inquiry):
        disk = {"model": inquiry[16:32].decode(errors="replace").strip(), "serial": self._page(lun, 0x80).decode(errors="replace").strip(" \0"),
                "wwid": wwid(self._page(lun, 0x83))}
        status, data, _ = self.ask(lun, struct.pack(">BB8xIxx", 0x9e, 0x10, 32), 32)
        if status == GOOD and len(data) >= 16:
            last, block = struct.unpack(">QI", data[:12])
            disk.update(size=(last + 1) * block, block=block, thin=bool(data[14] & 0x80))
        status, data, _ = self.ask(lun, struct.pack(">BBBBBB", 0x1a, 0, 0x3f, 0, 192, 0), 192)
        disk["read_only"] = bool(data[2] & 0x80) if status == GOOD and len(data) > 2 else None
        if disk.get("size", 0) >= HEAD:
            count = HEAD // disk["block"]
            status, data, _ = self.ask(lun, struct.pack(">BBIBHB", 0x28, 0, 0, 0, count, 0), HEAD)
            if status == GOOD:
                disk["content"], disk["uuid"] = look(data)
            elif status == RESERVATION_CONFLICT:
                disk["content"] = "reserved"
        disk.update(self._reservation(lun))
        return disk

    def _reservation(self, lun):
        status, data, _ = self.ask(lun, struct.pack(">BB5xHx", 0x5e, 0, 1024), 1024)
        if status != GOOD or len(data) < 8:
            return {}
        length = int.from_bytes(data[4:8], "big")
        found = {"keys": [data[at:at + 8].hex() for at in range(8, min(len(data), 8 + length), 8)], "holder": None, "type": None}
        status, data, _ = self.ask(lun, struct.pack(">BB5xHx", 0x5e, 1, 256), 256)
        if status == GOOD and len(data) >= 24 and int.from_bytes(data[4:8], "big"):
            found.update(holder=data[8:16].hex(), type=data[21] & 0x0f)
        return found


def wwid(page):
    """The identifier of a disk as ``scsi_id`` and multipath write it: ``3`` and the NAA number."""
    at = 0
    while at + 4 <= len(page):
        length = page[at + 3]
        if page[at + 1] & 0x3f == 3 and page[at] & 0x0f == 1:
            return "3" + page[at + 4:at + 4 + length].hex()
        at += 4 + length
    return None


def look(data):
    """What the start of a disk looks like, and the UUID of its file system (or of its encryption)."""
    if data[:6] == b"LUKS\xba\xbe":
        return "luks", data[168:208].rstrip(b"\0").decode(errors="replace") or None
    if data[:4] == b"XFSB":
        return "xfs", str(uuid.UUID(bytes=data[32:48]))
    if data[1080:1082] == b"\x53\xef":
        return "ext4", str(uuid.UUID(bytes=data[1128:1144]))
    if any(data[at:at + 8] == b"EFI PART" for at in (512, 4096)):
        return "gpt", None
    if any(data[at:at + 8] == b"LABELONE" for at in range(0, 2048, 512)):
        return "lvm", None
    return ("other" if any(data) else "blank"), None


def network_error(error):
    if isinstance(error, (socket.timeout, TimeoutError)):
        return "timeout"
    if isinstance(error, ConnectionRefusedError):
        return "refused"
    if isinstance(error, (ConnectionResetError, BrokenPipeError)):
        return "closed by the target"
    return "unreachable" if isinstance(error, OSError) else str(error)


def run(job):
    session, found = None, {"login": False}
    try:
        initiator = job["initiator"].replace("{random}", os.urandom(4).hex())
        session = Session(job["address"], job.get("port", PORT), initiator, None if job.get("discover") else job["target"],
                          job.get("chap"), job.get("mutual"))
        session.login()
        found["login"] = True
        if session.proved is not None:
            found["proved"] = session.proved
        if job.get("discover"):
            found["targets"] = session.targets()
        else:
            found["luns"] = session.disks()
    except LoginRefused as e:
        found.update(status=f"{e.status:04x}", error=str(e))
    except (OSError, ProbeError) as e:
        found["error"] = network_error(e)
    except (KeyError, IndexError, ValueError, struct.error) as e:
        found["error"] = f"an answer that cannot be read ({type(e).__name__}: {e})"
    finally:
        if session is not None:
            session.close()
    return found


def main(args):
    if len(args) != 1:
        print("usage: iscsi-probe JOBS (a JSON list)", file=sys.stderr)
        return 2
    jobs = json.loads(args[0])
    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        found = dict(zip([job["name"] for job in jobs], pool.map(run, jobs)))
    print(json.dumps(found, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
