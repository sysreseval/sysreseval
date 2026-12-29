#!/usr/bin/env python3
"""The air of a Wi-Fi lab: what carries the radio frames from one machine to another.

Each machine of the lab has a kernel of its own (lib/uml.py, the image wifi13) with simulated radios, those of the module
mac80211_hwsim.  Inside one kernel the module hands every frame to the other radios by itself.  Between two machines it is
the work of a program that registers with the module as the "medium": it is given each frame that a radio of its machine
sends, and gives back those that come from elsewhere (Documentation/networking/mac80211_hwsim in the sources of Linux).
This is that program, written in the guests by lib/wifi.py (standard library only).

    sre-air run                    the service: reads /etc/sre-air.json, makes the radios, carries the frames
    sre-air power INTERFACE DBM    the strength at which the others hear this radio from now on (below -95: out of range)
    sre-air hear INTERFACE ADDRESS DBM
                                   the strength at which this radio hears that transmitter, as if one of them had moved
                                   (DBM: "auto" for the one of the start)

    {"radios": [{"name": "wlan0", "mac": "02:5a:10:20:30:40", "air": "eth0", "power": -42, "hears": {"02:5a:10:20:30:41": -70}}]}

``air`` is the interface of the guest on the network of the lab that stands for the air: the program moves it into a network
namespace of its own (sre-air), so that nobody takes it for a wired network: the machine has its radios and nothing more.
Two radios hear each other when they are on the same air and on the same channel.

A frame goes over that network as broadcast Ethernet frames of a type kept for local experiments, in two pieces when it is
too long for one.  The answers are those of real radios: the kernel of the receiver says whether the frame was for one of
its interfaces and whether its radio was on that channel; only then does the sender learn that its frame was acknowledged.
"""
import collections
import contextlib
import errno
import glob
import json
import os
import selectors
import socket
import struct
import subprocess
import sys
import time

CONF = "/etc/sre-air.json"
CONTROL = "/run/sre-air.sock"
MADE = "/run/sre-air.radios"        # the radios made since the machine started, one hardware address a line
NAMESPACE = "sre-air"               # the network namespace of the interfaces that stand for the air
ETHERTYPE = 0x88B5                  # IEEE 802: local experimental ethertype 1
BROADCAST = b"\xff" * 6
MAGIC = b"SREA"
FRAME, ACK = 1, 2
HEADER = struct.Struct("!4sBBBBIHbx")   # magic, type, piece, pieces, rate, number, frequency, power
PIECE = 1400                        # bytes of a radio frame in one Ethernet frame
ACK_TIMEOUT = 0.3                   # seconds: no answer by then, the frame is lost (up to 0.07 measured on a busy host)
PIECES_KEPT = 2.0
OUT_OF_RANGE = -95                  # dBm: not heard any more
DEFAULT_POWER = -42
PACKET_OUTGOING = 4

# -- netlink ------------------------------------------------------------------------------------------------------------
NETLINK_GENERIC = 16
NLM_F_REQUEST, NLM_F_ACK = 1, 4
NLMSG_ERROR = 2
GENL_ID_CTRL, CTRL_CMD_GETFAMILY, CTRL_ATTR_FAMILY_ID, CTRL_ATTR_FAMILY_NAME = 16, 3, 1, 2
SOL_SOCKET_RCVBUFFORCE = 33
FAMILY = "MAC80211_HWSIM"
CMD_REGISTER, CMD_FRAME, CMD_TX_INFO, CMD_NEW_RADIO, CMD_ADD_MAC, CMD_DEL_MAC = 1, 2, 3, 4, 7, 8
(ATTR_RECEIVER, ATTR_TRANSMITTER, ATTR_FRAME, ATTR_FLAGS, ATTR_RX_RATE, ATTR_SIGNAL, ATTR_TX_INFO, ATTR_COOKIE,
 ATTR_CHANNELS) = range(1, 10)
ATTR_RADIO_NAME, ATTR_FREQ, ATTR_TX_INFO_FLAGS, ATTR_PERM_ADDR = 17, 19, 21, 22
TX_NO_ACK, TX_STAT_ACK = 2, 4
RATE_IS_MCS = 0x0008 | 0x0100       # the index of the rate is that of 802.11n / ac


class AirError(Exception):
    pass


def mac_bytes(text):
    return bytes(int(part, 16) for part in text.split(":"))


def mac_text(data):
    return ":".join(f"{byte:02x}" for byte in data)


def attribute(kind, value):
    data = struct.pack("=HH", 4 + len(value), kind) + value
    return data + b"\0" * (-len(data) % 4)


def message(family, command, attributes, flags=0, number=0):
    body = struct.pack("=BBH", command, 1, 0) + b"".join(attribute(kind, value) for kind, value in attributes)
    return struct.pack("=IHHII", 16 + len(body), family, NLM_F_REQUEST | flags, number, 0) + body


def messages(data):
    """The netlink messages of a datagram: (type, number, body)."""
    while len(data) >= 16:
        length, kind, _flags, number, _port = struct.unpack_from("=IHHII", data)
        if length < 16 or length > len(data):
            return
        yield kind, number, data[16:length]
        data = data[(length + 3) & ~3:]


def attributes(data):
    found = {}
    while len(data) >= 4:
        length, kind = struct.unpack_from("=HH", data)
        if length < 4 or length > len(data):
            break
        found[kind & 0x3FFF] = data[4:length]
        data = data[(length + 3) & ~3:]
    return found


def netlink_socket():
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC)
    s.bind((0, 0))
    return s


def ask(s, request, number):
    """Send a request that is acknowledged; the answers that came before the acknowledgement."""
    s.send(request)
    answers = []
    while True:
        for kind, answered, body in messages(s.recv(65536)):
            if answered != number:
                continue
            if kind != NLMSG_ERROR:
                answers.append(body)
                continue
            error, = struct.unpack_from("=i", body)
            if error < 0:
                raise OSError(-error, os.strerror(-error))
            return answers


def family_id(s):
    name = attribute(CTRL_ATTR_FAMILY_NAME, FAMILY.encode() + b"\0")
    body = struct.pack("=BBH", CTRL_CMD_GETFAMILY, 1, 0) + name
    request = struct.pack("=IHHII", 16 + len(body), GENL_ID_CTRL, NLM_F_REQUEST | NLM_F_ACK, 1, 0) + body
    for answer in ask(s, request, 1):
        found = attributes(answer[4:]).get(CTRL_ATTR_FAMILY_ID)
        if found:
            return struct.unpack("=H", found[:2])[0]
    raise AirError(f"the kernel does not know {FAMILY}")


# -- the frames on the network of the lab -------------------------------------------------------------------------------


def pieces(source, number, frame, frequency, rate, power):
    """The Ethernet frames that carry a radio frame."""
    parts = [frame[i:i + PIECE] for i in range(0, len(frame), PIECE)] or [b""]
    start = BROADCAST + source + struct.pack("!H", ETHERTYPE)
    return [start + HEADER.pack(MAGIC, FRAME, i, len(parts), rate, number, frequency, power) + part
            for i, part in enumerate(parts)]


def acknowledgement(source, target, number):
    return target + source + struct.pack("!H", ETHERTYPE) + HEADER.pack(MAGIC, ACK, 0, 1, 0, number, 0, 0)


class Pieces:
    """Puts the radio frames together again."""

    def __init__(self):
        self.waiting = collections.OrderedDict()

    def add(self, source, number, index, count, part, now):
        if count == 1:
            return part
        while self.waiting:
            key, (since, _parts) = next(iter(self.waiting.items()))
            if now - since < PIECES_KEPT:
                break
            del self.waiting[key]
        _since, parts = self.waiting.setdefault((source, number), (now, {}))
        parts[index] = part
        if len(parts) < count:
            return None
        del self.waiting[(source, number)]
        return b"".join(parts[i] for i in range(count)) if all(i in parts for i in range(count)) else None


def legacy_rate(tx_info, tx_info_flags, frequency):
    """The rate the receiver is told, an index in the table of its band: the rates of 802.11n and later have no place in
    what the module takes back, they are given as the fastest one before them."""
    fastest = 11 if frequency < 3000 else 7
    index = struct.unpack_from("=b", tx_info)[0] if tx_info else 0
    flags = struct.unpack_from("=bH", tx_info_flags)[1] if len(tx_info_flags) >= 3 else 0
    return fastest if flags & RATE_IS_MCS else max(0, min(index, fastest))


class Radio:
    def __init__(self, name, mac, air, power):
        self.name, self.mac, self.air, self.power = name, mac, air, power
        self.driver = mac
        # those of its interfaces (an access point may have several networks), each with how many times the module announced
        # it: a scan announces that of its interface once more, and takes it back at its end; its own one always stays
        self.addresses = collections.Counter({mac: 1})
        self.hears = {}             # transmitter -> dBm: how strongly this radio hears it, whatever it sends with

    def add(self, address):
        self.addresses[address] += 1

    def remove(self, address):
        self.addresses[address] = max(self.addresses[address] - 1, 1 if address == self.mac else 0)

    def has(self, address):
        return self.addresses.get(address, 0) > 0


class Air:
    """The medium: *netlink* and *family* lead to the module, *links* = {air: (socket, own hardware address)}."""

    def __init__(self, netlink, family, links, radios):
        self.netlink, self.family, self.links, self.radios = netlink, family, links, radios
        self.by_driver = {radio.driver: radio for radio in radios}
        self.number = int(time.time() * 1000) & 0x3FFFFFFF      # not those of before a restart
        self.request = 0
        self.sent = collections.OrderedDict()       # number -> (radio, cookie, flags, tx info, end of the wait)
        self.given = collections.OrderedDict()      # netlink request -> (air, machine or None, number)
        self.pieces = Pieces()

    # what a radio of this machine sends

    def from_kernel(self, data, now):
        for kind, number, body in messages(data):
            if kind == NLMSG_ERROR:
                self.answered(number, struct.unpack_from("=i", body)[0], now)
            elif kind == self.family and len(body) >= 4:
                found = attributes(body[4:])
                radio = self.by_driver.get(found.get(ATTR_TRANSMITTER))
                if radio is None:
                    continue
                if body[0] == CMD_FRAME:
                    self.transmit(radio, found, now)
                elif body[0] == CMD_ADD_MAC:
                    radio.add(found.get(ATTR_RECEIVER))
                elif body[0] == CMD_DEL_MAC:
                    radio.remove(found.get(ATTR_RECEIVER))

    def transmit(self, radio, found, now):
        frame, cookie = found.get(ATTR_FRAME, b""), found.get(ATTR_COOKIE)
        flags, = struct.unpack("=I", found.get(ATTR_FLAGS, b"\0" * 4))
        frequency, = struct.unpack("=I", found.get(ATTR_FREQ, b"\0" * 4))
        tx_info = found.get(ATTR_TX_INFO, b"")
        rate = legacy_rate(tx_info, found.get(ATTR_TX_INFO_FLAGS, b""), frequency)
        self.number = (self.number + 1) & 0xFFFFFFFF
        number = self.number
        waited = not flags & TX_NO_ACK and len(frame) >= 10 and not frame[4] & 1
        if waited:
            self.sent[number] = (radio, cookie, flags, tx_info, now + ACK_TIMEOUT)
        link, own = self.links[radio.air]
        for piece in pieces(own, number, frame, frequency, rate, radio.power):
            self.send(link, piece)
        self.deliver(radio.air, None, number, frame, frequency, rate, radio.power, but=radio)
        if not waited:
            self.report(radio, cookie, flags, tx_info, False)

    @staticmethod
    def send(link, data):
        try:
            link.send(data)
        except OSError as e:
            if e.errno not in (errno.ENOBUFS, errno.ENETDOWN, errno.EAGAIN):
                raise

    def report(self, radio, cookie, flags, tx_info, acknowledged):
        """Tell the module what became of a frame."""
        rate = tx_info[:1] if tx_info else b"\0"
        self.tell(CMD_TX_INFO, [
            (ATTR_TRANSMITTER, radio.driver), (ATTR_FLAGS, struct.pack("=I", flags | (TX_STAT_ACK if acknowledged else 0))),
            (ATTR_COOKIE, cookie), (ATTR_SIGNAL, struct.pack("=i", DEFAULT_POWER)),
            (ATTR_TX_INFO, rate + b"\x01" + b"\xff\x00" * 3)])

    def tell(self, command, found, flags=0, number=0):
        try:
            self.netlink.send(message(self.family, command, found, flags, number))
        except OSError as e:
            if e.errno not in (errno.ENOBUFS, errno.EAGAIN, errno.EINVAL):
                raise

    def acknowledged(self, number):
        waiting = self.sent.pop(number, None)
        if waiting is not None:
            self.report(*waiting[:4], True)

    def tick(self, now):
        """The frames nobody acknowledged in time are lost."""
        while self.sent:
            number, waiting = next(iter(self.sent.items()))
            if waiting[4] > now:
                return waiting[4] - now
            del self.sent[number]
            self.report(*waiting[:4], False)
        return None

    # what comes from the others

    def from_air(self, air, data, now):
        if len(data) < 14 + HEADER.size:
            return
        magic, kind, index, count, rate, number, frequency, power = HEADER.unpack_from(data, 14)
        if magic != MAGIC:
            return
        source = data[6:12]
        if kind == ACK:
            if data[:6] == self.links[air][1]:
                self.acknowledged(number)
        elif kind == FRAME:
            frame = self.pieces.add(source, number, index, count, data[14 + HEADER.size:], now)
            if frame is not None:
                self.deliver(air, source, number, frame, frequency, rate, power)

    def deliver(self, air, machine, number, frame, frequency, rate, power, but=None):
        """Give a frame to the radios of this machine that are on *air*; *machine* sent it (None: this one)."""
        if len(frame) < 10:
            return
        target = frame[4:10]
        for radio in self.radios:
            if radio is but or radio.air != air:
                continue
            heard = radio.hears.get(frame[10:16], power)
            if heard < OUT_OF_RANGE:
                continue
            flags, request = 0, 0
            if not target[0] & 1 and radio.has(target):
                self.request = (self.request % 0x7FFFFFFF) + 1
                flags, request = NLM_F_ACK, self.request
                self.given[request] = (air, machine, number)
                while len(self.given) > 512:
                    self.given.popitem(last=False)
            self.tell(CMD_FRAME, [
                (ATTR_RECEIVER, radio.driver), (ATTR_FRAME, frame), (ATTR_RX_RATE, struct.pack("=I", rate)),
                (ATTR_SIGNAL, struct.pack("=i", heard)), (ATTR_FREQ, struct.pack("=I", frequency))], flags, request)

    def answered(self, request, error, now):
        """The kernel took a frame that was for one of its interfaces, or refused it (another channel, a radio off)."""
        given = self.given.pop(request, None)
        if given is None or error:
            return
        air, machine, number = given
        if machine is None:
            self.acknowledged(number)
        else:
            link, own = self.links[air]
            self.send(link, acknowledgement(own, machine, number))


# -- the service --------------------------------------------------------------------------------------------------------


def configuration():
    try:
        with open(CONF) as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        raise AirError(f"{CONF}: {e}")


def must(*args):
    done = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if done.returncode:
        raise AirError(f"{' '.join(args)}: {done.stdout.decode(errors='replace').strip()}")


def interface_of(mac):
    """The interface that has this hardware address, the first one a radio got."""
    for name in sorted(os.listdir("/sys/class/net")):
        try:
            with open(f"/sys/class/net/{name}/address") as f:
                if f.read().strip() == mac and os.path.exists(f"/sys/class/net/{name}/phy80211"):
                    return name
        except OSError:
            continue
    return None


def wait_for_card(interface, own, other, seconds=30):
    """True when the card is in the namespace of the guest, False when it is in ours already (this program starts again).
    At boot udev gives it its name while this program starts: a failure here would let hostapd start before its radio."""
    end = time.monotonic() + seconds
    while True:
        for place, here in ((other, False), (own, True)):
            os.setns(place.fileno(), os.CLONE_NEWNET)
            with contextlib.suppress(OSError):
                socket.if_nametoindex(interface)
                os.setns(own.fileno(), os.CLONE_NEWNET)
                return here
        if time.monotonic() > end:
            raise AirError(f"no interface {interface} after {seconds} s")
        time.sleep(0.1)


def open_air(interface):
    """The socket on the interface that stands for the air, in its namespace, and its hardware address."""
    place = f"/run/netns/{NAMESPACE}"
    if not os.path.exists(place):
        must("ip", "netns", "add", NAMESPACE)
    with open("/proc/self/ns/net") as own, open(place) as other:
        if wait_for_card(interface, own, other):
            must("ip", "link", "set", interface, "netns", NAMESPACE)
        os.setns(other.fileno(), os.CLONE_NEWNET)
        try:
            with contextlib.suppress(OSError), open(f"/proc/sys/net/ipv6/conf/{interface}/disable_ipv6", "w") as f:
                f.write("1")
            must("ip", "link", "set", interface, "up")
            link = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETHERTYPE))
            link.bind((interface, ETHERTYPE))
        finally:
            os.setns(own.fileno(), os.CLONE_NEWNET)
    return link, link.getsockname()[4]


def radios_made():
    """The hardware addresses of the radios this kernel has already: they outlive this program, and one of them may be in
    another network namespace, where only the list of those made tells it.  The module never refuses a second radio with the
    same address, and gives the frames of both to the last one."""
    found = set()
    with contextlib.suppress(OSError), open(MADE) as f:
        found.update(f.read().split())
    for path in glob.glob("/sys/class/ieee80211/*/macaddress"):
        with contextlib.suppress(OSError), open(path) as f:
            found.add(f.read().strip())
    return found


def make_radios(radios, family):
    """The radios this kernel does not have yet, each with its interface under its name."""
    there = radios_made()
    with netlink_socket() as s:
        for number, radio in enumerate(radios, 2):
            mac = mac_text(radio.mac)
            if mac not in there:
                ask(s, message(family, CMD_NEW_RADIO, [
                    (ATTR_CHANNELS, struct.pack("=I", 1)), (ATTR_PERM_ADDR, radio.mac)], NLM_F_ACK, number), number)
                with open(MADE, "a") as f:
                    f.write(mac + "\n")
            name = interface_of(mac)
            if name and name != radio.name and not os.path.exists(f"/sys/class/net/{radio.name}"):
                must("ip", "link", "set", name, "name", radio.name)


def wait_for_udev(radios):
    """Until udev knows the interfaces: the unit of hostapd is bound to the device of its own, and systemd stops for good a
    service that runs while its device is not there yet."""
    paths = [f"/sys/class/net/{radio.name}" for radio in radios if os.path.exists(f"/sys/class/net/{radio.name}")]
    if paths:
        subprocess.run(["udevadm", "wait", "--timeout=20", "--initialized=yes", *paths], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def known_addresses(radios):
    """The addresses of the interfaces that were there before this program."""
    for name in os.listdir("/sys/class/net"):
        try:
            with open(f"/sys/class/net/{name}/phy80211/macaddress") as f:
                phy = mac_bytes(f.read().strip())
            with open(f"/sys/class/net/{name}/address") as f:
                address = mac_bytes(f.read().strip())
        except (OSError, ValueError):
            continue
        for radio in radios:
            if radio.mac == phy and address != phy:
                radio.add(address)


def ready():
    where = os.environ.get("NOTIFY_SOCKET")
    if where:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect("\0" + where[1:] if where.startswith("@") else where)
            s.sendall(b"READY=1")


def obey(radios, data):
    """An order of the control socket: {"radio", "power"} or {"radio", "hears", "power"} (null: as strong as it is sent)."""
    try:
        order = json.loads(data)
        radio = next(radio for radio in radios if radio.name == order["radio"])
        value = None if order["power"] is None else max(-128, min(0, int(order["power"])))
        if "hears" not in order:
            radio.power = DEFAULT_POWER if value is None else value
        elif value is None:
            radio.hears.pop(mac_bytes(order["hears"]), None)
        else:
            radio.hears[mac_bytes(order["hears"])] = value
    except (ValueError, TypeError, KeyError, StopIteration):
        pass


def waiting_messages(s, most=64):
    """What a socket has for us, all of it: on a busy machine an acknowledgement may be there already when its time is over,
    and the frame is not lost.  *most*: the others have their turn."""
    for _ in range(most):
        try:
            yield s.recvfrom(65536, socket.MSG_DONTWAIT)
        except BlockingIOError:
            return
        except OSError as e:
            if e.errno not in (errno.ENOBUFS, errno.ENETDOWN):
                raise
            return


def run():
    conf = configuration()
    radios = [Radio(r["name"], mac_bytes(r["mac"]), r["air"], int(r.get("power", DEFAULT_POWER))) for r in conf["radios"]]
    for radio, r in zip(radios, conf["radios"]):
        radio.hears.update({mac_bytes(mac): int(power) for mac, power in r.get("hears", {}).items()})
    must("modprobe", "mac80211_hwsim", "radios=0", "channels=1")
    links = {air: open_air(air) for air in dict.fromkeys(radio.air for radio in radios)}
    netlink = netlink_socket()
    netlink.setsockopt(socket.SOL_SOCKET, SOL_SOCKET_RCVBUFFORCE, 4 << 20)
    family = family_id(netlink)
    make_radios(radios, family)
    known_addresses(radios)
    ask(netlink, message(family, CMD_REGISTER, [], NLM_F_ACK, 1), 1)
    air = Air(netlink, family, links, radios)
    if os.path.exists(CONTROL):
        os.unlink(CONTROL)
    control = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    control.bind(CONTROL)
    os.chmod(CONTROL, 0o600)
    waiting = selectors.DefaultSelector()
    waiting.register(netlink, selectors.EVENT_READ, lambda data, now: air.from_kernel(data, now))
    waiting.register(control, selectors.EVENT_READ, lambda data, now: obey(radios, data))
    for name, (link, _own) in links.items():
        waiting.register(link, selectors.EVENT_READ, name)
    wait_for_udev(radios)
    ready()
    timeout = None
    while True:
        for key, _events in waiting.select(timeout):
            for data, where in waiting_messages(key.fileobj):
                now = time.monotonic()
                if not isinstance(key.data, str):
                    key.data(data, now)
                elif where[2] != PACKET_OUTGOING:
                    air.from_air(key.data, data, now)
        timeout = air.tick(time.monotonic())


def say(**order):
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.connect(CONTROL)
        s.sendall(json.dumps(order).encode())


def level(text):
    return None if text == "auto" else int(text)


def main(args):
    try:
        if args == ["run"]:
            run()
        elif len(args) == 3 and args[0] == "power":
            say(radio=args[1], power=level(args[2]))
        elif len(args) == 4 and args[0] == "hear":
            say(radio=args[1], hears=mac_text(mac_bytes(args[2])), power=level(args[3]))
        else:
            print(__doc__.split("\n\n")[2], file=sys.stderr)
            return 2
    except (AirError, OSError, ValueError) as e:
        print(f"sre-air: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
