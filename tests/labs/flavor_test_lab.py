"""Fixture lab for tests/test_titles_settings_commands.py: a lab with a ``Flavor`` (a form at
start, two presets, values a student may not choose), whose machines and maximum depend on the
flavor, and with the attributes a ``titles.json`` may overwrite set to known values."""
from dataclasses import dataclass
from typing import Literal

from SRE.lib_sre import Data0, Flavor0, Grade0, NetScheme0, make_tr

tr = make_tr('en')

title = tr("Flavor test lab", fr="TP de test des variantes")

allow_save_restore = True
allow_self_grade = True
delay_between_self_grade = 0
no_mark_on_self_grade = True
flavor_form_at_startup = True


@dataclass(slots=True)
class Flavor(Flavor0):
    size: Literal["small", "large"] = "small"
    clients: int = 1
    hosts: bool = True
    label: str = "plain"

    flavor_form = ("# Flavor test lab\n\n"
                   "@@{size:>Small>>>small|Large>>>large}@@\n\n"
                   "@@{clients:[0-9]+}@@\n\n"
                   "@@{name::Start}@@")
    form_size = (400, 300)

    def allowed_by_user(self):
        if self.clients > 2:
            return False, "at most two clients"
        return True, ""


Flavor.big = Flavor(size="large", clients=3, label="preset big")
Flavor.tiny = Flavor(size="small", clients=1, hosts=False, label="preset tiny")


@dataclass(slots=True)
class Data(Data0):
    size: str = ""
    clients: int = 0
    label: str = ""
    hosts: bool = True

    @classmethod
    def compute_pre_generate(cls, flavor=None):
        if flavor is None:
            flavor = Flavor()
        names = ['router'] + [f'client{i}' for i in range(1, flavor.clients + 1)]
        if flavor.size == "large":
            names.append('server')
        cls.machine_specs = {name: {} for name in names}
        cls.topology = {'lan': names}

    @classmethod
    def generate(cls, flavor: Flavor = None):
        if flavor is None:
            flavor = Flavor()
        return cls(size=flavor.size, clients=flavor.clients, label=flavor.label, hosts=flavor.hosts)


class NetScheme(NetScheme0):
    _network_specs = {'lan': {}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = tr("A lab of {n} machines.", fr="Un TP de {n} machines.").format(
            n=len(self.get_machine_specs()))


class Grade(Grade0):
    def grade(self):
        super().grade()
        data = self.get_data()
        self.add_grade_element(title='router', grade=1, max_grade=2)
        for i in range(1, data.clients + 1):
            self.add_grade_element(title=f'client{i}', grade=1, max_grade=1)
        if data.size == "large":
            self.add_grade_element(title='server', grade=0, max_grade=5)
        self.test('router', 'ip route', step=1, timeout=10)
