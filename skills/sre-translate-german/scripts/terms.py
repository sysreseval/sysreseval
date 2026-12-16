#!/usr/bin/env python3
"""terms — how often each term variant appears in the <lang> prose of lab files (code spans, fences and form
markers left out), one column per lab: spots the labs that translated one notion differently.

    venv/bin/python <skill>/scripts/terms.py <lab.py>... [--lang de] [--term REGEX]... [--context REGEX]

The <lang> prose of a lab is its _TRANSLATIONS['<lang>'], or its tr() literals when <lang> is its default_language
(so the French-first labs are the reference for French). Without --term, the variants met so far in that language
(German or French). --context REGEX prints each match with its source text, to decide which variant fits there.
"""
import argparse
import ast
import re
from pathlib import Path

GERMAN_TERMS = [
    r'Netzplan', r'\bSchema\b', r'Schnittstelle', r'\bInterface', r'Adjazenz', r'Nachbarschaft', r'\bBereich',
    r'\bArea', r'Betreiber', r'\bProvider', r'Internetanbieter', r'Fehlersuche', r'\bDiagnose', r'\bHinweise',
    r'\bVorgaben', r'\bAnweisungen', r'Aufbau des', r'Ablauf des', r'\bReiter', r'Registerkarte', r'\bTab\b',
    r'\bdu\b', r'\bdich\b', r'\bdein', r'«|»', r'"[A-Za-zÄÖÜäöü]', r'[^\s`] :(?!:)', r'Lehrkraft', r'\bLehrer',
    r'\bDozent', r'Studierende', r'\bStudent', r'Bewertung', r'Auswertung', r'\bLabor', r'\bÜbung',
    r'Black Hole|schwarzes Loch|Blackhole|ins Leere', r'\bAusfall', r'\bFehler\b', r'\bStörung',
]

FRENCH_TERMS = [
    r'\bTP\b', r'\blab\b', r'\blabo\b', r'\blaboratoire', r'\benseignant', r'\bprofesseur', r'\bformateur',
    r'\binstructeur', r'\bétudiant', r'\bélève', r'\bonglet', r'\btab\b', r'\btu\b', r'\b(?:ton|ta|tes)\b',
    r'\bvous\b', r'[^\s:;?!(\[«/|][:;?!](?=[ \t]|$)', r'«|»', r'"[A-Za-zÀ-ÿ]', r'\bpare-feu', r'\bfirewall',
    r'\bconteneur', r'\bcontainer', r'\bdépôt', r'\bréférentiel', r'\brepository', r'\bjournaux\b|\bjournal\b',
    r'\blogs?\b', r'\bdémon', r'\bdaemon', r'\bsauvegarde', r'\bbackup', r'\bcourriel', r'\be-?mail',
    r'\bmot de passe', r'\bpassword', r'\bclef', r'\bn(?:œ|oe)ud', r'\bnode\b', r'\bgrappe', r'\bcluster',
    r'\bpaquet', r'\bpackage', r'\bschéma', r'\bdiagramme', r'\bévaluation', r'\bnotation', r'\bbarème',
    r'\bdépannage', r'\bdiagnostic', r'\bpanne', r'\bliaison', r'\blien\b', r'\bpasserelle', r'\bgateway',
    r'\bmandataire', r'\bproxy', r'\brequête', r'\brequest', r'\bsite\b', r'\bconsignes?\b', r'\binstructions\b',
]

DEFAULT_TERMS = {'de': GERMAN_TERMS, 'fr': FRENCH_TERMS}


def tr_literals(tree):
    """The texts of the tr() calls of a lab with a literal first argument."""
    return [n.args[0].value for n in ast.walk(tree)
            if isinstance(n, ast.Call) and getattr(n.func, 'id', getattr(n.func, 'attr', None)) == 'tr'
            and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str)]


def translations(path, lang):
    """{source text: its <lang> text} of a lab: its _TRANSLATIONS[lang], or its own tr() literals when *lang* is its
    default_language."""
    tree = ast.parse(Path(path).read_text())
    default, table = None, {}
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        if 'default_language' in names and isinstance(node.value, ast.Constant):
            default = node.value.value
        if '_TRANSLATIONS' in names:
            table = ast.literal_eval(node.value).get(lang, {})
    if default == lang:
        return {text: text for text in tr_literals(tree)}
    return table


def prose(text):
    text = re.sub(r'```.*?```', ' ', text, flags=re.S)
    text = re.sub(r'`[^`]*`', ' ', text)
    return re.sub(r'@@\{.*?\}@@|@@[a-z]+(:[^@]*)?@@', ' ', text)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('labs', nargs='+')
    parser.add_argument('--lang', default='de')
    parser.add_argument('--term', action='append')
    parser.add_argument('--context')
    args = parser.parse_args()
    tables = {lab: translations(lab, args.lang) for lab in args.labs}
    if args.context:
        pattern = re.compile(args.context)
        for lab, table in tables.items():
            for key, text in table.items():
                for m in pattern.finditer(text):
                    a, b = max(0, m.start() - 70), min(len(text), m.end() + 70)
                    print(f"[{Path(lab).stem}] …{text[a:b]!r}…"
                          + (f"\n      key: {key.strip()[:150]!r}" if key != text else ""))
        return
    names = [Path(lab).stem for lab in args.labs]
    texts = {lab: prose("\n".join(v for v in table.values() if v)) for lab, table in tables.items()}
    terms = args.term or DEFAULT_TERMS.get(args.lang)
    if not terms:
        parser.error(f"no default terms for {args.lang!r}: give --term REGEX")
    width = max(len(t) for t in terms)
    print(' ' * width, ' '.join(f"{n[:9]:>9}" for n in names))
    for term in terms:
        counts = [len(re.findall(term, texts[lab])) for lab in args.labs]
        if any(counts):
            print(f"{term:>{width}}", ' '.join(f"{c:>9}" for c in counts))


main()
