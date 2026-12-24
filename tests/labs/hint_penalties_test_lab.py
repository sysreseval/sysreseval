"""Fixture lab for the tests of the hint penalties (tests/test_hint_penalties.py): the hints of its
questions cost points on the grade elements that name them.  The penalties of the lab are
percentages, others in a self-evaluation than in the instructor's; one element has its own, in
points; one is free; one names two questions; one is graded by the instructor alone; one only
takes points off; one is a bonus; one has no point to lose; one names no question.  The hints of
the last question count on no element: they stay free.  Every grade is fixed, so that a test
computes by hand what the hints remove."""
from dataclasses import dataclass
from SRE.lib_sre import Data0, NetScheme0, Grade0, hint, make_tr
from SRE.params import EXO_EVAL_SCOPE

tr = make_tr('en')

allow_self_grade = True
delay_between_self_grade = 0
hint_penalties = {"self": ["10%", "20%"], "exo": ["20%", "35%", "50%"]}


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
        part = self.add_grade_part('routing', tr("Routing", fr="Routage"))
        self.question_text(
            title=tr("Gateway", fr="Passerelle"),
            description=(tr("Which gateway does the client use?", fr="Quelle passerelle le client utilise-t-il ?")
                         + hint(tr("\n\nFIRST-HINT: look at the routing table."))
                         + hint(tr("\n\nSECOND-HINT: run `ip route` on the client."), level=2)
                         + hint(tr("\n\nTHIRD-HINT: the line that starts with `default`."), level=3)),
            hash="gateway")
        # the penalties of the lab, for the hints of the question it names
        self.add_grade_element(title='gateway', description=tr("Gateway of the client", fr="Passerelle du client"),
                               grade=4, max_grade=4, grade_part=part, hints="gateway")
        self.question_form(
            title=tr("Mask", fr="Masque"),
            description=tr("Prefix length: @@{mask:[0-9]+}@@") + hint(tr("\n\nFORM-HINT: between 0 and 32.")),
            hash="mask")
        # its own penalties, in points, for the question registered last
        self.add_grade_element(title='mask', description=tr("Prefix length", fr="Longueur du préfixe"),
                               grade=1.5, max_grade=2, grade_part=part,
                               hints=self.last_question_hash, hint_penalties=[1, 2])
        # two questions: their penalties add up
        self.add_grade_element(title='both', description=tr("Route and mask", fr="Route et masque"),
                               grade=3, max_grade=3, grade_part=part, hints=["gateway", "mask"])
        # free, whatever the lab says
        self.add_grade_element(title='free', grade=1, max_grade=1, hints="gateway", hint_penalties=[])
        # no question named: free in a lab that does not link by order
        self.add_grade_element(title='plain', grade=2, max_grade=2)
        # graded by the instructor alone
        self.add_grade_element(title='instructor', grade=2, max_grade=2, scope=EXO_EVAL_SCOPE, hints="gateway")
        # an element that only takes points off has no penalty
        self.add_grade_element(title='penalty', grade=-1, max_grade=0, hints="gateway")
        self.add_grade_element(title='extra', grade=1, max_grade=1, bonus=True, hints="mask",
                               hint_penalties=["50%"])
        # nothing to lose
        self.add_grade_element(title='zero', grade=0, max_grade=2, hints="gateway")
        self.question_text(title=tr("Remark", fr="Remarque"), description=tr("Anything to add?"), hash="remark")
        self.question_dummy(
            title=tr("Reading", fr="Lecture"),
            description=tr("Read the manual page of `ip-route`.") + hint(tr("\n\nDUMMY-HINT: section EXAMPLES.")),
            hash="reading")
