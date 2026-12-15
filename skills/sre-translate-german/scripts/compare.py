#!/usr/bin/env python3
"""compare — two snapshots of snapshot.py, before and after a translation into <lang>:

    python3 <skill>/scripts/compare.py <before.json> <after.json> [--lang de] [--noise <before2.json>]

Reports every difference but the new language (the other languages, question hashes, weights, maxima, the
lists of questions / elements / parts / states), and every text the new language left missing, equal to the
source language or copied from another language. Exit status 1 when something is reported.

--noise: a second snapshot taken before the change. A text that differs between the two before-snapshots holds
values the build cannot fix (os.urandom, certificates, the date, a capture built in `initial()`): its other
languages are not compared, only the presence of the new language; a value that differs between them (the hash of
an unpinned question whose text holds such values) is not compared either.
"""
import argparse
import json
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('before')
    parser.add_argument('after')
    parser.add_argument('--lang', default='de')
    parser.add_argument('--noise')
    args = parser.parse_args()
    before, after = (json.load(open(p)) for p in (args.before, args.after))
    noise = json.load(open(args.noise)) if args.noise else None
    target = args.lang
    problems = []

    def lookup(tree, path):
        for part in path:
            try:
                tree = tree[part]
            except (KeyError, IndexError, TypeError):
                return None
        return tree

    def walk(path, a, b, keys=()):
        if isinstance(a, dict) and target in a and all(isinstance(v, (str, type(None))) for v in a.values()):
            noisy = noise is not None and lookup(noise, keys) != a
            for lang in a:
                if lang != target and not noisy and a[lang] != b.get(lang):
                    problems.append(f"{path} [{lang}] changed")
            new = b.get(target)
            texts = {lang: v for lang, v in b.items() if lang != target and v}
            long_texts = [v for v in texts.values() if len(v.split()) >= 3]
            if long_texts and not new:
                problems.append(f"{path} [{target}] missing")
            elif new and len(new.split()) >= 3:
                for lang, v in texts.items():
                    if new == v:
                        problems.append(f"{path} [{target}] equal to [{lang}]")
        elif isinstance(a, dict):
            if set(a) != set(b):
                problems.append(f"{path}: keys {sorted(set(a) ^ set(b))}")
            for k in a:
                if k in b:
                    walk(f"{path}/{k}", a[k], b[k], keys + (k,))
        elif isinstance(a, list):
            if len(a) != len(b):
                problems.append(f"{path}: length {len(a)} -> {len(b)}")
            for i, (x, y) in enumerate(zip(a, b)):
                walk(f"{path}[{i}]", x, y, keys + (i,))
        elif a != b and not (noise is not None and lookup(noise, keys) != a):
            problems.append(f"{path}: {a!r} -> {b!r}")

    for lab in before:
        if lab not in after:
            problems.append(f"{lab}: not in {args.after}")
            continue
        walk(lab, before[lab], after[lab], (lab,))
    print("\n".join(problems) or f"no difference but the {target}, which every text has")
    print(f"{len(problems)} problem(s)")
    sys.exit(1 if problems else 0)


main()
