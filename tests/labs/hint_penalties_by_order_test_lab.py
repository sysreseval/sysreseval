"""Fixture lab for the tests of the hint penalties (tests/test_hint_penalties.py): a lab that links
its grade elements to the hints by order (``hint_penalties_by_order = True``).  An element takes
the questions registered just before it: one question and its two elements, two questions in a
row and their one element, an element that names a question itself, one that names none
(``hints=()``), a question without hints."""
from dataclasses import dataclass
from SRE.lib_sre import Data0, NetScheme0, Grade0, hint, make_tr

tr = make_tr('en')

allow_self_grade = True
delay_between_self_grade = 0
hint_penalties = [0.5, 1]
hint_penalties_by_order = True


@dataclass(slots=True)
class Data(Data0):
    value: int = 0

    @classmethod
    def generate(cls):
        return cls(value=42)


class NetScheme(NetScheme0):
    _machine_specs = {'router': {}, 'client': {}}
    _network_specs = {'lan': {}}
    _topology = {'lan': ['router', 'client']}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = tr("Configure the default route of the client.")


class Grade(Grade0):
    def grade(self):
        super().grade()
        self.add_grade_element(title='before', grade=1, max_grade=1)        # no question before it
        self.question_text(title=tr("First"), description=tr("One?") + hint(tr(" H1")) + hint(tr(" H2"), level=2),
                           hash="first")
        self.add_grade_element(title='first a', grade=2, max_grade=2)
        self.add_grade_element(title='first b', grade=3, max_grade=3)
        self.question_text(title=tr("Second"), description=tr("Two?") + hint(tr(" H1")), hash="second")
        self.question_text(title=tr("Third"), description=tr("Three?") + hint(tr(" H1")), hash="third")
        self.add_grade_element(title='second and third', grade=4, max_grade=4)
        self.question_text(title=tr("Fourth"), description=tr("Four?") + hint(tr(" H1")), hash="fourth")
        self.add_grade_element(title='named', grade=2, max_grade=2, hints="first")      # not the fourth
        self.add_grade_element(title='none', grade=2, max_grade=2, hints=())
        self.question_text(title=tr("Fifth"), description=tr("Five? No hint."), hash="fifth")
        self.add_grade_element(title='fifth', grade=1, max_grade=1)
