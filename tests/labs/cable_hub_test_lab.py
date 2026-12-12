"""Fixture lab for the cable-hub tests: two routers joined by two cable-hubs, ``wan`` (a hidden
probe listens on it) and ``back`` (nothing hidden), and a client behind each router on a plain
hub (``lan1``, ``lan2``).  A cable-hub is a hub for the engine: the probe hears what r1 says to
r2, which the grade checks.  The addresses are set by the initial state: the grade is the maximum
on an untouched project."""
from dataclasses import dataclass

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state

WAN = "10.98.0"      # r1 .1, r2 .2, probe .3
BACK = "10.98.1"     # r1 .1, r2 .2
LAN1 = "10.98.11"    # pc1 .1, r1 .254
LAN2 = "10.98.12"    # pc2 .1, r2 .254
PINGS = 8            # one every half second: the probe has four seconds to hear one of them


@dataclass(slots=True)
class Data(Data0):
    value: int = 0

    @classmethod
    def generate(cls):
        return cls(value=1)


class NetScheme(NetScheme0):
    _machine_specs = {
        'pc1': {}, 'r1': {}, 'r2': {}, 'pc2': {},
        'probe': {'hidden': True, 'allow_connection': False},
    }
    _network_specs = {
        'wan': {'mode': 'cable-hub'},
        'back': {'mode': 'cable-hub', 'color': 'blue'},
    }
    _topology = {
        'lan1': ['pc1', 'r1'],             # eth0 of both
        'wan': ['r1', 'r2', 'probe'],      # eth1 of r1, eth0 of r2, eth0 of the probe
        'back': ['r1', 'r2'],              # eth2 of r1, eth1 of r2
        'lan2': ['r2', 'pc2'],             # eth2 of r2, eth0 of pc2
    }

    @sre_state
    def initial(self):
        for name, interface, address in (('pc1', 'eth0', f"{LAN1}.1"), ('r1', 'eth0', f"{LAN1}.254"),
                                         ('r1', 'eth1', f"{WAN}.1"), ('r2', 'eth0', f"{WAN}.2"),
                                         ('probe', 'eth0', f"{WAN}.3"),
                                         ('r1', 'eth2', f"{BACK}.1"), ('r2', 'eth1', f"{BACK}.2"),
                                         ('r2', 'eth2', f"{LAN2}.254"), ('pc2', 'eth0', f"{LAN2}.1")):
            self.cmd(name, f"ip addr add {address}/24 dev {interface}")


class Grade(Grade0):
    def grade(self):
        super().grade()
        # r1 talks to r2 on the cable for four seconds while the probe listens to it
        _out, wan_code = self.test('r1', f"ping -c {PINGS} -i 0.5 -W 1 {WAN}.2", timeout=20, default_code=1,
                                   allow_error=True)
        _out, heard_code = self.test('probe', f"timeout 6 tcpdump -ni eth0 -c 1 "
                                              f"'icmp and src {WAN}.1 and dst {WAN}.2' 2>/dev/null",
                                     timeout=20, default_code=1, allow_error=True)
        _out, back_code = self.test('r2', f"ping -c 1 -W 1 {BACK}.1", default_code=1, allow_error=True)
        _out, lan_code = self.test('pc1', f"ping -c 1 -W 1 {LAN1}.254", default_code=1, allow_error=True)
        self.add_grade_element(title='r1 reaches r2 on wan', grade=1 if wan_code == 0 else 0, max_grade=1)
        self.add_grade_element(title='the hidden probe hears r1 talking to r2',
                               grade=1 if heard_code == 0 else 0, max_grade=1)
        self.add_grade_element(title='r2 reaches r1 on back', grade=1 if back_code == 0 else 0, max_grade=1)
        self.add_grade_element(title='pc1 reaches r1', grade=1 if lan_code == 0 else 0, max_grade=1)
