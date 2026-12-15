"""Fixture lab for the tests of the mode ``cable``: two routers joined by a cable, ``wan``, and by a
cable-hub, ``back``, and a client behind the first one on a plain hub, ``lan1``.  The state ``cut``
sets both interfaces of r2 down, ``mend`` sets them up again: r1 loses the carrier of ``wan`` in
between, never the one of ``back``.  The addresses are set by the initial state: the grade is the
maximum on an untouched project, also on a host where the cable is a hub, and on a restored one."""
from dataclasses import dataclass

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state

WAN = "10.97.0"      # r1 .1, r2 .2
BACK = "10.97.1"     # r1 .1, r2 .2
LAN1 = "10.97.11"    # pc1 .1, r1 .254

allow_save_restore = True


@dataclass(slots=True)
class Data(Data0):
    value: int = 0

    @classmethod
    def generate(cls):
        return cls(value=1)


class NetScheme(NetScheme0):
    _machine_specs = {'pc1': {}, 'r1': {}, 'r2': {}}
    _network_specs = {
        'wan': {'mode': 'cable'},
        'back': {'mode': 'cable-hub'},
    }
    _topology = {
        'lan1': ['pc1', 'r1'],      # eth0 of both
        'wan': ['r1', 'r2'],        # eth1 of r1, eth0 of r2
        'back': ['r1', 'r2'],       # eth2 of r1, eth1 of r2
    }

    @sre_state
    def initial(self):
        self.addresses()

    @sre_state
    def restore(self):
        self.addresses()

    def addresses(self):
        for name, interface, address in (('pc1', 'eth0', f"{LAN1}.1"), ('r1', 'eth0', f"{LAN1}.254"),
                                         ('r1', 'eth1', f"{WAN}.1"), ('r2', 'eth0', f"{WAN}.2"),
                                         ('r1', 'eth2', f"{BACK}.1"), ('r2', 'eth1', f"{BACK}.2")):
            self.cmd(name, f"ip addr add {address}/24 dev {interface}")

    @sre_state
    def cut(self):
        self.cmd('r2', "ip link set eth0 down; ip link set eth1 down")

    @sre_state
    def mend(self):
        self.cmd('r2', "ip link set eth0 up; ip link set eth1 up")


class Grade(Grade0):
    def grade(self):
        super().grade()
        _out, wan_code = self.test('r1', f"ping -c 1 -W 1 {WAN}.2", default_code=1, allow_error=True)
        _out, back_code = self.test('r1', f"ping -c 1 -W 1 {BACK}.2", default_code=1, allow_error=True)
        _out, lan_code = self.test('pc1', f"ping -c 1 -W 1 {LAN1}.254", default_code=1, allow_error=True)
        link, _code = self.test('r1', "ip -o link show dev eth1", allow_error=True)
        self.add_grade_element(title='r1 reaches r2 on wan', grade=1 if wan_code == 0 else 0, max_grade=1)
        self.add_grade_element(title='r1 reaches r2 on back', grade=1 if back_code == 0 else 0, max_grade=1)
        self.add_grade_element(title='pc1 reaches r1', grade=1 if lan_code == 0 else 0, max_grade=1)
        self.add_grade_element(title='r1 has the carrier of wan', grade=1 if 'LOWER_UP' in link else 0, max_grade=1)
