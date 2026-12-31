"""Fixture lab for the tests of the hint messages (tests/test_hint_messages.py): the lab writes
the text shown beside the button of its hints itself.  Its hints cost 20, 40 and 60 % of the grade
obtained.  The lab has one message for the first level and one for the levels after it; one
question has its own message, with penalties of its own in points; one has a list whose first
entry is empty (the sentence of sre at that level); one wants no message at all; one whose hints
are free has a message all the same; one whose hints are free has none (the messages of the lab
are for the levels that cost); one costs something else in a self-evaluation than in the other
evaluations, so that no single number tells its penalty.  Every grade is fixed."""
from dataclasses import dataclass
from SRE.lib_sre import Data0, NetScheme0, Grade0, hint, make_tr

tr = make_tr('en')

allow_self_grade = True
delay_between_self_grade = 0
hint_penalties = ["20%", "40%", "60%"]
hint_messages = [
    tr("Using this hint costs {penalty} of the points of this question.",
       fr="Cet indice coûte {penalty} des points de cette question."),
    tr("This hint brings your penalty from {penalty_now} to {penalty} (hint {level} of {levels}).",
       fr="Cet indice porte votre pénalité de {penalty_now} à {penalty} (indice {level} sur {levels})."),
]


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


def three(text):
    return (text + hint(tr("\n\nFIRST-HINT: look at the routing table."))
            + hint(tr("\n\nSECOND-HINT: run `ip route` on the client."), level=2)
            + hint(tr("\n\nTHIRD-HINT: the line that starts with `default`."), level=3))


def two(text):
    return text + hint(tr("\n\nFIRST-HINT: read the manual.")) + hint(tr("\n\nSECOND-HINT: section 2."), level=2)


class Grade(Grade0):
    def grade(self):
        super().grade()
        # the messages and the penalties of the lab
        self.question_text(title=tr("Gateway", fr="Passerelle"),
                           description=three(tr("Which gateway does the client use?")), hash="gateway")
        self.add_grade_element(title='gateway', grade=4, max_grade=4, hints="gateway")
        # its own message, and penalties of its own in points
        self.question_form(title=tr("Mask", fr="Masque"),
                           description=two(tr("Prefix length: @@{mask:[0-9]+}@@")), hash="mask",
                           hint_messages=tr("This question counts more: {penalty} point(s) here ({cost}).",
                                            fr="Cette question compte plus : {penalty} point(s) ici ({cost})."))
        self.add_grade_element(title='mask', grade=3, max_grade=4, hints="mask", hint_penalties=[1, 2])
        # its own list: nothing of its own before the first level, a message before the second
        self.question_text(title=tr("Resolver", fr="Résolveur"), description=two(tr("Which resolver?")),
                           hash="resolver", hint_messages=["", tr("A second hint, when the first cost {now}.")])
        self.add_grade_element(title='resolver', grade=2, max_grade=2, hints="resolver")
        # no message, whatever the lab says: the sentences of sre
        self.question_text(title=tr("Route", fr="Route"), description=two(tr("Which route?")), hash="route",
                           hint_messages=[])
        self.add_grade_element(title='route', grade=2, max_grade=2, hints="route")
        # free hints with a message of their own
        self.question_text(title=tr("Note", fr="Note"),
                           description=tr("Anything to add?") + hint(tr("\n\nNOTE-HINT: no.")), hash="note",
                           hint_messages=tr("This hint is free."))
        # free hints without one: the messages of the lab are for the levels that cost
        self.question_dummy(title=tr("Reading", fr="Lecture"),
                            description=tr("Read `ip-route(8)`.") + hint(tr("\n\nDUMMY-HINT: section EXAMPLES.")),
                            hash="reading")
        # another penalty in a self-evaluation than in the other evaluations
        self.question_text(title=tr("Scope", fr="Portée"),
                           description=tr("Which scope?") + hint(tr("\n\nSCOPE-HINT: link.")), hash="scope")
        self.add_grade_element(title='scope', grade=2, max_grade=2, hints="scope",
                               hint_penalties={"self": ["10%"], "exo": ["30%"]})
        self.question_text(title=tr("Remark", fr="Remarque"), description=tr("A remark?"), hash="remark")
