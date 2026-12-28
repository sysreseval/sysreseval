"""Fixture lab for the tests of free hints (tests/test_hint_transfer.py): hint() texts in a
text question (three levels) and in a form question, and grade elements, with nothing that makes
a hint cost anything: no ``hint_penalties``, no link from a grade element to a question, no
``hints_used()``.  A project of it therefore takes no hint from the other projects of its
student.

A test makes a hint cost points by lines added to a copy of this file: the attributes of a lab
(``hint_penalties``, ``hint_penalties_by_order``...) and the three names below, which
``grade()`` reads."""
from dataclasses import dataclass
from SRE.lib_sre import Data0, NetScheme0, Grade0, hint, make_tr

tr = make_tr('en')

allow_self_grade = True
delay_between_self_grade = 0

#: The ``hints=`` of the grade element *gateway* (``None``: it names no question).
LINKED = None
#: The ``hint_penalties=`` of that element (``None``: those of the lab, if any).
OWN_PENALTIES = None
#: A text of the lab about its hints (``set_hints_text()``): a text is not a cost.
HINTS_TEXT = None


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
        self.informations = tr("Configure the default route of the client.",
                               fr="Configurer la route par défaut du client.")


class Grade(Grade0):
    def grade(self):
        super().grade()
        data = self.get_data()
        self.question_text(
            title=tr("Gateway", fr="Passerelle"),
            description=(tr("Which gateway does the client use?", fr="Quelle passerelle le client utilise-t-il ?")
                         + hint(tr("\n\nFREE-FIRST: look at the routing table."))
                         + hint(tr("\n\nFREE-SECOND: run `ip route` on the client."), level=2)
                         + hint(tr("\n\nFREE-THIRD: the line that starts with `default`; the value is {value}.")
                                .format(value=data.value), level=3)),
            hash="gateway")
        self.add_grade_element(title='gateway', description=tr("Gateway of the client", fr="Passerelle du client"),
                               grade=4, max_grade=4, hints=LINKED, hint_penalties=OWN_PENALTIES)
        self.question_form(
            title=tr("Mask", fr="Masque"),
            description=tr("Prefix length: @@{mask:[0-9]+}@@") + hint(tr("\n\nFREE-FORM: between 0 and 32.")),
            hash="mask")
        self.add_grade_element(title='mask', description=tr("Prefix length", fr="Longueur du préfixe"),
                               grade=2, max_grade=2)
        self.question_text(title=tr("Remark", fr="Remarque"), description=tr("Anything to add?"), hash="remark")
        if HINTS_TEXT is not None:
            self.set_hints_text(HINTS_TEXT)
