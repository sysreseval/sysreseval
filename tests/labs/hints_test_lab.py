"""Fixture lab for the tests of the hints (tests/test_hint_command.py): hint() texts in a text
question (three levels, two texts on the second one, one that depends on the Data), in a form
question and in a display-only block, a question without hint, an instructor() text beside a
hint, the text of the lab about its hints, and a grade that the hints of one question lower."""
from dataclasses import dataclass
from SRE.lib_sre import Data0, NetScheme0, Grade0, hint, instructor, make_tr

tr = make_tr('en')

allow_save_restore = True
allow_self_grade = True
delay_between_self_grade = 0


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
                         + hint(tr("\n\nFIRST-HINT: look at the routing table.",
                                   fr="\n\nPREMIER-INDICE : regarder la table de routage."))
                         + hint(tr("\n\nSECOND-HINT: run `ip route` on the client.",
                                   fr="\n\nDEUXIEME-INDICE : lancer `ip route` sur le client."), level=2)
                         + instructor(tr("\n\nSOLUTION: 10.0.0.1"))
                         + hint(tr("\n\nSECOND-HINT-AGAIN: the value is {value}.",
                                   fr="\n\nDEUXIEME-INDICE-ENCORE : la valeur est {value}.").format(value=data.value),
                                level=2)
                         + hint(tr("\n\nTHIRD-HINT: the line that starts with `default`.",
                                   fr="\n\nTROISIEME-INDICE : la ligne qui commence par `default`."), level=3)),
            hash="gateway")
        self.add_grade_element(title='gateway', grade=max(0, 4 - self.hints_used("gateway")), max_grade=4)
        self.question_form(
            title=tr("Mask", fr="Masque"),
            description=(tr("Prefix length: @@{mask:[0-9]+}@@")
                         + hint(tr("\n\nFORM-HINT: between 0 and 32."))
                         + tr("\n\nNetwork: @@{network:.+}@@")),
            hash="mask")
        self.question_text(title=tr("Remark", fr="Remarque"), description=tr("Anything to add?"), hash="remark")
        self.question_dummy(
            title=tr("Reading", fr="Lecture"),
            description=tr("Read the manual page of `ip-route`.") + hint(tr("\n\nDUMMY-HINT: section EXAMPLES.")),
            hash="reading")
        self.add_grade_element(title='all', grade=max(0, 10 - self.hints_used()), max_grade=10)
        self.set_hints_text(tr("Hints taken: {taken}. Each hint of the first question costs one point.",
                               fr="Indices pris : {taken}. Chaque indice de la première question coûte un point.")
                            .format(taken=self.hints_used()))
