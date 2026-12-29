"""lib/wifi_air.py: the frames of the simulated radios carried from one machine to another.

The module of the kernel is played by :class:`Kernel` (the answers of mac80211_hwsim to the messages of the program), the
network of the lab by :class:`Cable`: no radio, no netlink, no root."""
import json
import os
import socket
import struct

import pytest

import wifi_air as air

FAMILY = 29
AP, LAPTOP, OTHER = (bytes.fromhex(f"025a102030{n}") for n in ("01", "02", "03"))
MACHINE_A, MACHINE_B, MACHINE_C = (bytes.fromhex(f"02000000000{n}") for n in (1, 2, 3))
EVERYBODY = b"\xff" * 6


def frame(target, source=AP, body=b"hello", size=None):
    """An 802.11 frame: control, duration, the three addresses, sequence, body."""
    data = b"\x08\x00\x00\x00" + target + source + AP + b"\x00\x00" + body
    return data if size is None else data + b"\0" * (size - len(data))


class Kernel:
    """The netlink socket of a machine: keeps what the program tells the module, and answers as it does."""

    def __init__(self, channel=2437):
        self.channel, self.received, self.reports, self.answers = channel, [], [], []

    def send(self, data):
        (kind, number, body), = list(air.messages(data))
        flags = struct.unpack_from("=IHH", data)[2]
        assert kind == FAMILY
        found = air.attributes(body[4:])
        if body[0] == air.CMD_TX_INFO:
            self.reports.append(found)
            return
        assert body[0] == air.CMD_FRAME
        taken = struct.unpack("=I", found[air.ATTR_FREQ])[0] == self.channel
        if taken:
            self.received.append(found)
        if flags & air.NLM_F_ACK or not taken:
            self.answers.append((number, 0 if taken else -22))

    def sent(self, radio, data, cookie=b"cookie-1", flags=1, frequency=2437, rate=b"\x02\x01" + b"\xff\x00" * 3):
        """What the module says when a radio sends a frame."""
        return air.message(FAMILY, air.CMD_FRAME, [
            (air.ATTR_TRANSMITTER, radio), (air.ATTR_FRAME, data),
            (air.ATTR_FLAGS, struct.pack("=I", flags)), (air.ATTR_FREQ, struct.pack("=I", frequency)),
            (air.ATTR_TX_INFO, rate), (air.ATTR_COOKIE, cookie)])

    def acknowledged(self):
        return [bool(struct.unpack("=I", report[air.ATTR_FLAGS])[0] & air.TX_STAT_ACK) for report in self.reports]


class Link:
    def __init__(self, cable, own):
        self.cable, self.own = cable, own

    def send(self, data):
        self.cable.frames.append((self.own, data))


class Cable:
    """A network of the lab with its machines: {hardware address: Air}."""

    def __init__(self):
        self.frames, self.machines, self.lost = [], {}, False

    def add(self, own, *radios, channel=2437, power=air.DEFAULT_POWER):
        kernel = Kernel(channel)
        made = [air.Radio(f"wlan{i}", mac, "eth0", power) for i, mac in enumerate(radios)]
        machine = air.Air(kernel, FAMILY, {"eth0": (Link(self, own), own)}, made)
        self.machines[own] = machine
        return machine

    def settle(self, now=0.0):
        """Everything that is on its way arrives."""
        while self.frames or any(m.netlink.answers for m in self.machines.values()):
            for machine in self.machines.values():
                answers, machine.netlink.answers = machine.netlink.answers, []
                for number, error in answers:
                    data = struct.pack("=IHHII", 20, air.NLMSG_ERROR, 0, number, 0) + struct.pack("=i", error)
                    machine.from_kernel(data, now)
            frames, self.frames = self.frames, []
            for source, data in [] if self.lost else frames:
                for own, machine in self.machines.items():
                    if own != source and data[:6] in (EVERYBODY, own):
                        machine.from_air("eth0", data, now)


@pytest.fixture
def two():
    cable = Cable()
    return cable, cable.add(MACHINE_A, AP), cable.add(MACHINE_B, LAPTOP)


class TestMessages:
    def test_a_message_read_back(self):
        data = air.message(FAMILY, air.CMD_FRAME, [(3, b"abcde"), (19, struct.pack("=I", 2412))], air.NLM_F_ACK, 7)
        (kind, number, body), = list(air.messages(data))
        assert (kind, number, body[0]) == (FAMILY, 7, air.CMD_FRAME)
        assert air.attributes(body[4:]) == {3: b"abcde", 19: struct.pack("=I", 2412)}

    def test_two_messages_in_one_datagram(self):
        data = air.message(FAMILY, 2, [(1, b"x")], number=1) + air.message(FAMILY, 3, [], number=2)
        assert [number for _kind, number, _body in air.messages(data)] == [1, 2]

    @pytest.mark.parametrize("data", [b"", b"\0" * 15, struct.pack("=IHHII", 400, 1, 0, 0, 0), b"\0" * 32])
    def test_what_is_no_message(self, data):
        assert list(air.messages(data)) == []

    def test_an_address_written_and_read(self):
        assert air.mac_bytes("02:5a:10:20:30:01") == AP and air.mac_text(AP) == "02:5a:10:20:30:01"


class TestMakeRadios:
    """The module takes a second radio with the same address, and then gives it the frames of the first one."""

    @pytest.fixture
    def asked(self, tmp_path, monkeypatch):
        found = []

        def ask(_socket, request, _number):
            (_kind, _number, body), = list(air.messages(request))
            assert body[0] == air.CMD_NEW_RADIO
            found.append(air.attributes(body[4:])[air.ATTR_PERM_ADDR])
        monkeypatch.setattr(air, "ask", ask)
        monkeypatch.setattr(air, "MADE", str(tmp_path / "radios"))
        monkeypatch.setattr(air, "netlink_socket", lambda: open(os.devnull))
        monkeypatch.setattr(air, "interface_of", lambda mac: None)
        monkeypatch.setattr(air.glob, "glob", lambda pattern: [str(path) for path in tmp_path.glob("phy*")])
        return found

    @staticmethod
    def radios(*macs):
        return [air.Radio(f"wlan{i}", mac, "eth0", -42) for i, mac in enumerate(macs)]

    def test_each_radio_once_even_when_the_program_starts_again(self, asked):
        air.make_radios(self.radios(AP, LAPTOP), FAMILY)
        air.make_radios(self.radios(AP, LAPTOP), FAMILY)
        assert asked == [AP, LAPTOP]

    def test_a_radio_added_to_the_file(self, asked):
        air.make_radios(self.radios(AP), FAMILY)
        air.make_radios(self.radios(AP, LAPTOP), FAMILY)
        assert asked == [AP, LAPTOP]

    def test_a_radio_the_kernel_shows_and_the_list_does_not(self, asked, tmp_path):
        (tmp_path / "phy0").write_text("02:5a:10:20:30:01\n")
        air.make_radios(self.radios(AP, LAPTOP), FAMILY)
        assert asked == [LAPTOP]


class TestPieces:
    @pytest.mark.parametrize("size, count", [(10, 1), (air.PIECE, 1), (air.PIECE + 1, 2), (2300, 2)])
    def test_a_frame_cut_and_put_together(self, size, count):
        data = bytes(i % 251 for i in range(size))
        sent = air.pieces(MACHINE_A, 5, data, 2437, 3, -42)
        assert len(sent) == count and all(len(piece) <= 1514 for piece in sent)
        kept, found = air.Pieces(), []
        for piece in reversed(sent):
            magic, kind, index, total, rate, number, frequency, power = air.HEADER.unpack_from(piece, 14)
            assert (magic, kind, rate, number, frequency, power) == (air.MAGIC, air.FRAME, 3, 5, 2437, -42)
            found.append(kept.add(piece[6:12], number, index, total, piece[14 + air.HEADER.size:], 0.0))
        assert found == [None] * (count - 1) + [data]

    def test_a_piece_that_never_comes_is_forgotten(self):
        kept = air.Pieces()
        assert kept.add(MACHINE_A, 1, 0, 2, b"a", 0.0) is None
        assert kept.add(MACHINE_A, 2, 0, 2, b"b", air.PIECES_KEPT + 1) is None
        assert list(kept.waiting) == [(MACHINE_A, 2)]

    def test_the_same_number_from_two_machines(self):
        kept = air.Pieces()
        kept.add(MACHINE_A, 1, 0, 2, b"a", 0.0)
        kept.add(MACHINE_B, 1, 0, 2, b"b", 0.0)
        assert kept.add(MACHINE_A, 1, 1, 2, b"A", 0.0) == b"aA"


class TestRates:
    @pytest.mark.parametrize("tx, flags, frequency, rate", [
        (b"\x03\x01", b"", 2437, 3), (b"\x0b\x01", b"", 2437, 11), (b"\x0b\x01", b"", 5180, 7), (b"\xff\x00", b"", 2437, 0),
        (b"\x07\x01", struct.pack("=bH", 7, 0x0008), 2437, 11), (b"\x07\x01", struct.pack("=bH", 7, 0x0100), 5180, 7),
        (b"", b"", 2437, 0)])
    def test_the_rate_told_to_the_receiver(self, tx, flags, frequency, rate):
        assert air.legacy_rate(tx, flags, frequency) == rate


class TestAir:
    def test_a_frame_for_a_radio_of_another_machine(self, two):
        cable, a, b = two
        sent = frame(LAPTOP)
        a.from_kernel(a.netlink.sent(AP, sent), 0.0)
        assert a.netlink.reports == []                      # not acknowledged before the other machine took it
        cable.settle()
        got, = b.netlink.received
        assert got[air.ATTR_FRAME] == sent and got[air.ATTR_RECEIVER] == LAPTOP
        assert struct.unpack("=i", got[air.ATTR_SIGNAL])[0] == air.DEFAULT_POWER
        assert a.netlink.acknowledged() == [True] and a.netlink.reports[0][air.ATTR_COOKIE] == b"cookie-1"
        assert a.sent == {} and b.given == {}

    def test_a_beacon_waits_for_nobody(self, two):
        cable, a, b = two
        a.from_kernel(a.netlink.sent(AP, frame(EVERYBODY), flags=air.TX_NO_ACK), 0.0)
        assert a.netlink.acknowledged() == [False] and not a.sent
        cable.settle()
        assert len(b.netlink.received) == 1

    def test_a_frame_for_nobody_is_lost_after_a_while(self, two):
        cable, a, _b = two
        a.from_kernel(a.netlink.sent(AP, frame(OTHER)), 0.0)
        cable.settle()
        assert a.netlink.reports == [] and 0 < a.tick(0.0) <= air.ACK_TIMEOUT
        assert a.tick(air.ACK_TIMEOUT + 0.01) is None
        assert a.netlink.acknowledged() == [False]

    def test_another_channel_hears_nothing(self):
        cable = Cable()
        a, b = cable.add(MACHINE_A, AP), cable.add(MACHINE_B, LAPTOP, channel=2412)
        a.from_kernel(a.netlink.sent(AP, frame(LAPTOP)), 0.0)
        cable.settle()
        a.tick(1.0)
        assert b.netlink.received == [] and a.netlink.acknowledged() == [False]

    def test_a_long_frame(self, two):
        cable, a, b = two
        sent = frame(LAPTOP, size=2000)
        a.from_kernel(a.netlink.sent(AP, sent), 0.0)
        cable.settle()
        assert b.netlink.received[0][air.ATTR_FRAME] == sent and a.netlink.acknowledged() == [True]

    def test_out_of_range(self):
        cable = Cable()
        a, b = cable.add(MACHINE_A, AP, power=air.OUT_OF_RANGE - 1), cable.add(MACHINE_B, LAPTOP)
        a.from_kernel(a.netlink.sent(AP, frame(LAPTOP)), 0.0)
        cable.settle()
        assert b.netlink.received == []

    def test_two_radios_of_one_machine(self):
        cable = Cable()
        a, b = cable.add(MACHINE_A, AP, LAPTOP), cable.add(MACHINE_B, OTHER)
        a.from_kernel(a.netlink.sent(AP, frame(LAPTOP)), 0.0)
        cable.settle()
        assert [got[air.ATTR_RECEIVER] for got in a.netlink.received] == [LAPTOP]
        assert a.netlink.acknowledged() == [True] and len(b.netlink.received) == 1

    def test_the_other_addresses_of_an_access_point(self, two):
        cable, a, b = two
        second = bytes([LAPTOP[0] | 4]) + LAPTOP[1:]
        a.from_kernel(a.netlink.sent(AP, frame(second)), 0.0)
        cable.settle()
        assert a.netlink.reports == []
        for command, acknowledged in ((air.CMD_ADD_MAC, [True]), (air.CMD_DEL_MAC, [True])):
            b.from_kernel(air.message(FAMILY, command, [(air.ATTR_TRANSMITTER, LAPTOP),
                                                        (air.ATTR_RECEIVER, second)]), 0.0)
            a.from_kernel(a.netlink.sent(AP, frame(second)), 0.0)
            cable.settle()
            assert a.netlink.acknowledged() == acknowledged

    @pytest.mark.parametrize("own", [True, False])
    def test_a_scan_that_ends_takes_no_address_away(self, two, own):
        cable, a, b = two
        address = LAPTOP if own else bytes([LAPTOP[0] | 4]) + LAPTOP[1:]
        news = [] if own else [air.CMD_ADD_MAC]                 # the interface, there before the program or not
        for command in (*news, air.CMD_ADD_MAC, air.CMD_DEL_MAC):
            b.from_kernel(air.message(FAMILY, command, [(air.ATTR_TRANSMITTER, LAPTOP),
                                                        (air.ATTR_RECEIVER, address)]), 0.0)
        a.from_kernel(a.netlink.sent(AP, frame(address)), 0.0)
        cable.settle()
        assert a.netlink.acknowledged() == [True]

    def test_what_is_not_ours_on_the_network(self, two):
        _cable, _a, b = two
        good = air.pieces(MACHINE_A, 1, frame(LAPTOP), 2437, 0, -42)[0]
        for data in (b"", good[:20], good[:14] + b"XXXX" + good[18:], good[:14 + air.HEADER.size]):
            b.from_air("eth0", data, 0.0)
        assert b.netlink.received == []

    def test_an_acknowledgement_for_another_machine(self, two):
        _cable, a, _b = two
        a.from_kernel(a.netlink.sent(AP, frame(LAPTOP)), 0.0)
        number, = a.sent
        a.from_air("eth0", air.acknowledgement(MACHINE_B, MACHINE_C, number), 0.0)
        assert a.netlink.reports == []
        a.from_air("eth0", air.acknowledgement(MACHINE_B, MACHINE_A, number), 0.0)
        assert a.netlink.acknowledged() == [True]


class TestOrders:
    """What the control socket is told: the strength of a radio, and how strongly it hears another one."""

    @staticmethod
    def order(radios, **order):
        air.obey(radios, json.dumps(order).encode())

    def test_the_power_of_one_radio(self):
        radios = [air.Radio("wlan0", AP, "eth0", -42), air.Radio("wlan1", LAPTOP, "eth0", -42)]
        self.order(radios, radio="wlan1", power=-80)
        assert [radio.power for radio in radios] == [-42, -80]
        self.order(radios, radio="wlan1", power=None)
        assert [radio.power for radio in radios] == [-42, air.DEFAULT_POWER]

    @pytest.mark.parametrize("data", [
        b"", b"{", b"[]", b"3", b"{}", b'{"radio": "wlan7", "power": -80}', b'{"radio": "wlan0"}',
        b'{"radio": "wlan0", "power": "far"}', b'{"radio": "wlan0", "power": -80, "hears": "far"}'])
    def test_an_order_that_makes_no_sense(self, data):
        radios = [air.Radio("wlan0", AP, "eth0", -42)]
        air.obey(radios, data)
        assert radios[0].power == -42 and radios[0].hears == {}

    @pytest.mark.parametrize("value, kept", [(5, 0), (-500, -128), (-60, -60)])
    def test_the_bounds_of_a_power(self, value, kept):
        radios = [air.Radio("wlan0", AP, "eth0", -42)]
        self.order(radios, radio="wlan0", power=value)
        assert radios[0].power == kept

    def test_a_laptop_that_walks_away_from_one_access_point(self, two):
        cable, a, b = two
        beacon = frame(EVERYBODY, source=AP)

        def heard():
            a.from_kernel(a.netlink.sent(AP, beacon, flags=2), 0.0)
            cable.settle()
            found = [struct.unpack("=i", got[air.ATTR_SIGNAL])[0] for got in b.netlink.received]
            b.netlink.received.clear()
            return found
        mac = air.mac_text(AP)
        assert heard() == [air.DEFAULT_POWER]
        self.order(b.radios, radio="wlan0", hears=mac, power=-80)
        assert heard() == [-80]
        self.order(b.radios, radio="wlan0", hears=mac, power=air.OUT_OF_RANGE - 1)
        assert heard() == []
        self.order(b.radios, radio="wlan0", hears=air.mac_text(OTHER), power=-80)
        assert heard() == []
        self.order(b.radios, radio="wlan0", hears=mac, power=None)
        assert heard() == [air.DEFAULT_POWER]

    def test_the_command_line(self, monkeypatch):
        said = []
        monkeypatch.setattr(air, "say", lambda **order: said.append(order))
        assert [air.main(["power", "wlan0", "-70"]), air.main(["hear", "wlan0", "02:5A:10:20:30:01", "-80"]),
                air.main(["hear", "wlan0", "02:5a:10:20:30:01", "auto"])] == [0, 0, 0]
        assert said == [{"radio": "wlan0", "power": -70}, {"radio": "wlan0", "hears": "02:5a:10:20:30:01", "power": -80},
                        {"radio": "wlan0", "hears": "02:5a:10:20:30:01", "power": None}]


def test_everything_that_waits_is_read_before_a_frame_is_declared_lost():
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with ours, theirs:
        assert list(air.waiting_messages(ours)) == []
        for number in range(5):
            theirs.send(b"%d" % number)
        assert [data for data, _where in air.waiting_messages(ours, most=3)] == [b"0", b"1", b"2"]
        assert [data for data, _where in air.waiting_messages(ours)] == [b"3", b"4"]


class TestTheCardAtBoot:
    """Udev gives the card its name while the program starts: it waits, it does not fail (hostapd would start before its radio)."""

    @pytest.fixture
    def machine(self, monkeypatch, tmp_path):
        """Two namespaces, the cards of each; a clock that moves with the naps; a card that comes at a given time."""
        state = {"now": 0.0, "here": "own", "cards": {"own": set(), "air": set()}, "comes": None}
        files = {name: open(tmp_path / name, "w") for name in ("own", "air")}
        names = {file.fileno(): name for name, file in files.items()}

        def index(name):
            if state["comes"] is not None and state["now"] >= state["comes"]:
                state["cards"]["own"].add("eth0")
            if name not in state["cards"][state["here"]]:
                raise OSError("no such device")
            return 2
        monkeypatch.setattr(air.os, "setns", lambda number, kind: state.update(here=names[number]), raising=False)
        monkeypatch.setattr(air.os, "CLONE_NEWNET", 0x40000000, raising=False)
        monkeypatch.setattr(air.socket, "if_nametoindex", index)
        monkeypatch.setattr(air.time, "monotonic", lambda: state["now"])
        monkeypatch.setattr(air.time, "sleep", lambda nap: state.update(now=state["now"] + nap))
        yield state, lambda: air.wait_for_card("eth0", files["own"], files["air"])
        for file in files.values():
            file.close()

    def test_a_card_that_is_there(self, machine):
        state, wait = machine
        state["cards"]["own"].add("eth0")
        assert wait() is True and state["now"] == 0 and state["here"] == "own"

    def test_a_card_that_comes_later(self, machine):
        state, wait = machine
        state["comes"] = 3
        assert wait() is True and 3 <= state["now"] < 3.3 and state["here"] == "own"

    def test_the_program_that_starts_again(self, machine):
        state, wait = machine
        state["cards"]["air"].add("eth0")
        assert wait() is False and state["here"] == "own"

    def test_a_card_that_never_comes(self, machine):
        state, wait = machine
        with pytest.raises(air.AirError, match="eth0"):
            wait()
        assert state["here"] == "own"

    def test_udev_is_asked_about_the_interfaces_of_the_guest(self, monkeypatch):
        asked = []
        monkeypatch.setattr(air.subprocess, "run", lambda args, **options: asked.append(args))
        monkeypatch.setattr(air.os.path, "exists", lambda path: path == "/sys/class/net/wlan0")
        air.wait_for_udev([air.Radio(name, AP, "eth0", -42) for name in ("wlan0", "wlan1")])
        air.wait_for_udev([air.Radio("wlan1", AP, "eth0", -42)])
        assert len(asked) == 1 and asked[0][:2] == ["udevadm", "wait"] and asked[0][-1] == "/sys/class/net/wlan0"


@pytest.mark.parametrize("args", [[], ["power"], ["power", "wlan0"], ["walk"]])
def test_wrong_arguments(args, capsys):
    assert air.main(args) == 2
    assert "sre-air run" in capsys.readouterr().err
