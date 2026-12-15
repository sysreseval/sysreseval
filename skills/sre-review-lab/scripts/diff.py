#!/usr/bin/env python3
"""diff — what a review changed in a lab, from two snapshots of sre-translate-german/scripts/snapshot.py:

    python3 <skill>/scripts/diff.py <before.json> <after.json> [--noise <before2.json>] [--lines N]

Prints, lab by lab, every difference: the course section by section, the questions (matched by hash, then by
position and title), the grade elements (matched by title, their archive key), the parts, the states, the title.
The differences that change what is stored or graded are listed again under "Needs the user's OK": a question
whose hash or legacy hash moved (its answers detached), a translation that became the source text (its
_TRANSLATIONS key not updated), a question added (it needs a hash=, rule 10) or removed
(its answers lost), a grade element or part added, removed or renamed (a new archive key), a max_grade or bonus
changed (totals of re-evaluated archives move), a weight changed. Each of them must be one the user chose.

--noise: a second snapshot taken before the change. A text that differs between the two before-snapshots holds
values the build cannot fix (os.urandom, certificates, the date): it is reported as noisy, not as changed.
"""
import argparse
import difflib
import json
import re
import sys

HEADING = re.compile(r'^(#{1,6})\s')


def langs_of(*texts):
    out = []
    for t in texts:
        for lang in (t or {}):
            if lang not in out:
                out.append(lang)
    return out


def sections(text):
    """[(heading, body lines)] of a markdown text, the text before the first heading under ''."""
    out, heading, body = [], '', []
    for line in (text or '').splitlines():
        if HEADING.match(line):
            out.append((heading, body))
            heading, body = line.strip(), []
        else:
            body.append(line)
    out.append((heading, body))
    return out


def short_diff(a, b, limit):
    lines = [line for line in difflib.unified_diff(a, b, lineterm='', n=0) if not line.startswith(('---', '+++', '@@'))]
    if len(lines) > limit:
        return lines[:limit] + [f"… {len(lines) - limit} more changed lines"]
    return lines


class Report:
    def __init__(self, limit):
        self.limit = limit
        self.changes = []
        self.loud = []

    def change(self, lab, what, detail=()):
        self.changes.append((lab, what, list(detail)))

    def needs_ok(self, lab, what):
        self.loud.append((lab, what))
        self.change(lab, 'NEEDS OK: ' + what)


def noisy(noise, lab, path, lang):
    if noise is None:
        return False
    node = noise.get(lab)
    for part in path:
        try:
            node = node[part]
        except (KeyError, IndexError, TypeError):
            return False
    return node


def units(text):
    """The prose lines of a text: fenced and indented code left out (a command reads the same in every
    language), and a line must keep 3 words once its inline code is removed."""
    out, fence = [], False
    for line in (text or '').splitlines():
        if re.match(r'\s*(```|~~~)', line):
            fence = not fence
            continue
        if fence or line.startswith(('    ', '\t')):
            continue
        if len(re.sub(r'`[^`]*`', ' ', line).split()) >= 3:
            out.append(line.strip())
    return out


def fallback_check(report, lab, label, a, b):
    """A translation that fell back to another language, whole or in part: a source text changed and its
    _TRANSLATIONS key did not follow, so the reader of that language now gets the source language there.
    Line by line (prose lines): a new line of [l1] that is also a line of [l2]. Of the two, the source
    language is the one whose old text is closer to it (an edit); the other one fell back (a replacement)."""
    a, b = a or {}, b or {}
    langs = langs_of(a, b)

    def closeness(p, lang):
        return max((difflib.SequenceMatcher(None, q, p).ratio() for q in units(a.get(lang))), default=0.0)

    for l1 in langs:
        old = set(units(a.get(l1)))
        for p in units(b.get(l1)):
            if p in old:
                continue
            others = [l2 for l2 in langs if l2 != l1 and p in units(b.get(l2))]
            if others and all(closeness(p, l1) < closeness(p, l2) for l2 in others):
                report.needs_ok(lab, f"{label} [{l1}]: a line is now the [{others[0]}] text ({p[:60]!r}…): a "
                                     "source text changed and its _TRANSLATIONS key did not follow?")
                break


def compare_text(report, lab, label, a, b, noise_value=None):
    fallback_check(report, lab, label, a, b)
    for lang in langs_of(a, b):
        x, y = (a or {}).get(lang), (b or {}).get(lang)
        if x == y:
            continue
        if noise_value is not None and isinstance(noise_value, dict) and noise_value.get(lang) != x:
            report.change(lab, f"{label} [{lang}]: differs, but it differed between the two before-snapshots "
                               "(values the build cannot fix): not compared")
            continue
        if x is None:
            report.change(lab, f"{label} [{lang}]: added")
        elif y is None:
            report.change(lab, f"{label} [{lang}]: removed")
        else:
            report.change(lab, f"{label} [{lang}]: changed",
                          short_diff(x.splitlines(), y.splitlines(), report.limit))


def compare_course(report, lab, a, b, noise_value):
    fallback_check(report, lab, 'course', a, b)
    for lang in langs_of(a, b):
        x, y = (a or {}).get(lang) or '', (b or {}).get(lang) or ''
        if x == y:
            continue
        if isinstance(noise_value, dict) and noise_value.get(lang) != (a or {}).get(lang):
            report.change(lab, f"course [{lang}]: differs, but it differed between the two before-snapshots: "
                               "not compared section by section")
            continue
        sa, sb = sections(x), sections(y)
        ha, hb = [h for h, _ in sa], [h for h, _ in sb]
        if ha != hb:
            report.change(lab, f"course [{lang}]: the headings changed",
                          short_diff(ha, hb, report.limit))
        body_a = {h: body for h, body in sa}
        for h, body in sb:
            if h in body_a and body_a[h] != body:
                report.change(lab, f"course [{lang}] section {h or '(before the first heading)'!r}: changed",
                              short_diff(body_a[h], body, report.limit))


def first_text(t):
    if not t:
        return ''
    return next((v for v in t.values() if v), '') or ''


def compare_questions(report, lab, qa, qb, noise_q):
    by_hash_b = {q['hash']: (i, q) for i, q in enumerate(qb)}
    matched_b, pairs, lost = set(), [], []
    for i, q in enumerate(qa):
        if q['hash'] in by_hash_b:
            j, other = by_hash_b[q['hash']]
            pairs.append((i, j, q, other))
            matched_b.add(j)
        else:
            lost.append((i, q))
    new = [(j, q) for j, q in enumerate(qb) if j not in matched_b]
    # a question whose hash moved: paired with the unmatched question of the closest title
    for i, q in list(lost):
        best, score = None, 0.0
        for j, other in new:
            s = difflib.SequenceMatcher(None, first_text(q['title']), first_text(other['title'])).ratio()
            if s > score:
                best, score = (j, other), s
        if best and score >= 0.6:
            j, other = best
            noisy_hash = noise_q is not None and i < len(noise_q) and noise_q[i].get('hash') != q['hash']
            if noisy_hash:
                report.change(lab, f"question {i + 1}: hash differs, as it did between the two before-snapshots "
                                   "(its text holds drawn values)")
            else:
                report.needs_ok(lab, f"question {i + 1} ({first_text(q['title'])[:50]!r}): hash {q['hash']} → "
                                     f"{other['hash']}: the answers of running projects and archives are detached")
            pairs.append((i, j, q, other))
            lost.remove((i, q))
            new.remove(best)
    for i, q in lost:
        report.needs_ok(lab, f"question {i + 1} ({first_text(q['title'])[:50]!r}) removed: its answers are lost")
    for j, q in new:
        report.needs_ok(lab, f"new question {j + 1} ({first_text(q['title'])[:50]!r}), hash {q['hash']}: it needs "
                             "its own hash= in an existing lab (rule 10: ask)")
    for i, j, q, other in sorted(pairs, key=lambda p: p[1]):
        label = f"question {j + 1}" + (f" (was {i + 1})" if i != j else '')
        if q.get('legacy_hash') and q.get('legacy_hash') != other.get('legacy_hash') and q['hash'] == other['hash']:
            report.needs_ok(lab, f"{label}: legacy hash {q['legacy_hash']} → {other.get('legacy_hash')}: the "
                                 "archives written up to 0.19.0 no longer find its answers")
        nq = noise_q[i] if noise_q is not None and i < len(noise_q) else None
        compare_text(report, lab, f"{label} title", q['title'], other['title'], nq and nq.get('title'))
        compare_text(report, lab, f"{label} description", q['description'], other['description'],
                     nq and nq.get('description'))


def compare_named(report, lab, kind, la, lb, archive_key):
    """Grade elements or parts, matched by title (their archive key)."""
    a = {e['title']: (i, e) for i, e in enumerate(la)}
    b = {e['title']: (i, e) for i, e in enumerate(lb)}
    gone = [t for t in a if t not in b]
    came = [t for t in b if t not in a]
    # a rename: same position, and for elements the same maximum
    for t in list(gone):
        i, e = a[t]
        twin = [u for u in came if b[u][0] == i and b[u][1].get('max') == e.get('max')]
        if twin:
            u = twin[0]
            report.needs_ok(lab, f"{kind} renamed {t!r} → {u!r}" + (": a new archive key (reports over older "
                                                                    "archives show two rows)" if archive_key else ''))
            gone.remove(t)
            came.remove(u)
            compare_one(report, lab, kind, u, e, b[u][1])
    for t in gone:
        report.needs_ok(lab, f"{kind} {t!r} removed")
    for t in came:
        extra = f" (max {b[t][1].get('max')}{', bonus' if b[t][1].get('bonus') else ''})" if 'max' in b[t][1] else ''
        report.needs_ok(lab, f"{kind} {t!r} added{extra}")
    for t in a:
        if t in b:
            compare_one(report, lab, kind, t, a[t][1], b[t][1])
    order_a = [t for t in a if t in b]
    order_b = [t for t in b if t in a]
    if order_a != order_b:
        report.change(lab, f"{kind}s reordered")


def compare_one(report, lab, kind, title, e, f):
    if 'max' in e and (e.get('max') != f.get('max') or bool(e.get('bonus')) != bool(f.get('bonus'))):
        report.needs_ok(lab, f"{kind} {title!r}: max {e.get('max')}{' bonus' if e.get('bonus') else ''} → "
                             f"{f.get('max')}{' bonus' if f.get('bonus') else ''}: the totals change")
    compare_text(report, lab, f"{kind} {title!r} description", e.get('description'), f.get('description'))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('before')
    parser.add_argument('after')
    parser.add_argument('--noise')
    parser.add_argument('--lines', type=int, default=12, help='changed lines shown per text (default 12)')
    args = parser.parse_args()
    before, after = (json.load(open(p)) for p in (args.before, args.after))
    noise = json.load(open(args.noise)) if args.noise else None
    report = Report(args.lines)
    for lab in list(before) + [lab for lab in after if lab not in before]:
        if lab not in after:
            report.needs_ok(lab, 'the lab is gone from the after-snapshot')
            continue
        if lab not in before:
            report.change(lab, 'a new lab (no before-snapshot)')
            continue
        a, b = before[lab], after[lab]
        if a.get('weight') != b.get('weight'):
            report.needs_ok(lab, f"weight {a.get('weight')} → {b.get('weight')} (the @weights of titles.json, the "
                                 "placement of the web portal)")
        compare_text(report, lab, 'title', a.get('title'), b.get('title'), noisy(noise, lab, ['title'], None))
        compare_course(report, lab, a.get('informations'), b.get('informations'),
                       noisy(noise, lab, ['informations'], None))
        compare_questions(report, lab, a.get('questions', []), b.get('questions', []),
                          (noise or {}).get(lab, {}).get('questions') if noise else None)
        compare_named(report, lab, 'grade element', a.get('elements', []), b.get('elements', []), True)
        compare_named(report, lab, 'grade part', a.get('parts', []), b.get('parts', []), True)
        sa, sb = a.get('states', {}), b.get('states', {})
        for s in sorted(set(sa) | set(sb)):
            if s not in sb:
                report.change(lab, f"state {s} removed (answers/cheat.json is keyed by state)")
            elif s not in sa:
                report.change(lab, f"state {s} added")
            else:
                compare_text(report, lab, f"state {s} description", sa[s], sb[s])

    current = None
    for lab, what, detail in report.changes:
        if lab != current:
            print(f"== {lab}")
            current = lab
        print(f"  - {what}")
        for line in detail:
            print(f"      {line}")
    if not report.changes:
        print("no difference")
    if report.loud:
        print("\nNeeds the user's OK (each must be a change the user chose):")
        for lab, what in report.loud:
            print(f"  * {lab}: {what}")
    print(f"\n-- {len(report.changes)} differences, {len(report.loud)} needing the user's OK")
    return 0


sys.exit(main())
