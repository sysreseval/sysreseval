#!/usr/bin/env python3
"""terms — how often each term variant appears in the <lang> prose of lab files (code spans, fences and form
markers left out), one column per lab: spots the labs that translated one notion differently.

    venv/bin/python <skill>/scripts/terms.py <lab.py>... [--lang de] [--term REGEX]... [--context REGEX]

Without --term, a list of the German variants met so far. --context REGEX prints each match with its French /
English key, to decide which variant fits there.
"""
import argparse
import ast
import re
from pathlib import Path

DEFAULT_TERMS = [
    r'Netzplan', r'\bSchema\b', r'Schnittstelle', r'\bInterface', r'Adjazenz', r'Nachbarschaft', r'\bBereich',
    r'\bArea', r'Betreiber', r'\bProvider', r'Internetanbieter', r'Fehlersuche', r'\bDiagnose', r'\bHinweise',
    r'\bVorgaben', r'\bAnweisungen', r'Aufbau des', r'Ablauf des', r'\bReiter', r'Registerkarte', r'\bTab\b',
    r'\bdu\b', r'\bdich\b', r'\bdein', r'«|»', r'"[A-Za-zÄÖÜäöü]', r'[^\s`] :(?!:)', r'Lehrkraft', r'\bLehrer',
    r'\bDozent', r'Studierende', r'\bStudent', r'Bewertung', r'Auswertung', r'\bLabor', r'\bÜbung',
    r'Black Hole|schwarzes Loch|Blackhole|ins Leere', r'\bAusfall', r'\bFehler\b', r'\bStörung',
]


def translations(path, lang):
    tree = ast.parse(Path(path).read_text())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == '_TRANSLATIONS'
                                                for t in node.targets):
            return ast.literal_eval(node.value).get(lang, {})
    return {}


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
                    print(f"[{Path(lab).stem}] …{text[a:b]!r}…\n      key: {key.strip()[:150]!r}")
        return
    names = [Path(lab).stem for lab in args.labs]
    texts = {lab: prose("\n".join(v for v in table.values() if v)) for lab, table in tables.items()}
    terms = args.term or DEFAULT_TERMS
    width = max(len(t) for t in terms)
    print(' ' * width, ' '.join(f"{n[:9]:>9}" for n in names))
    for term in terms:
        counts = [len(re.findall(term, texts[lab])) for lab in args.labs]
        if any(counts):
            print(f"{term:>{width}}", ' '.join(f"{c:>9}" for c in counts))


main()
