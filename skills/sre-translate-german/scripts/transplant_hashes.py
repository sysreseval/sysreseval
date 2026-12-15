"""Carry the hash= pinned on the committed copy of a lab (pin-question-hashes --hash former, computed before the
German changed the legacy hash) into the translated lab file: the question calls matched by order and by title, the
value inserted with the pin tool's own hash_edit(). Run from the repository root:

    venv/bin/python <skill>/scripts/transplant_hashes.py <pinned HEAD copy> <working lab file> [--skip TITLE]... [--dry-run]
"""
import argparse
import ast
import sys
from pathlib import Path

sys.path[:0] = ['src', 'lib', 'src/tools']
import pin_question_hashes as pqh  # noqa: E402


def calls_with_titles(text):
    tree = ast.parse(text)
    out = []
    for call in pqh.question_calls(tree):
        anchor = pqh.anchor_argument(call)
        value = anchor.value if isinstance(anchor, ast.keyword) else anchor
        out.append((call, anchor, ast.unparse(value) if value is not None else None))
    return out


def hash_of(call):
    for k in call.keywords:
        if k.arg == pqh.HASH_KEYWORD:
            return k.value.value
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('pinned')
    parser.add_argument('working')
    parser.add_argument('--skip', action='append', default=[], help='title text (inside tr()) of a call left unpinned')
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args()
    pinned = calls_with_titles(Path(args.pinned).read_text())
    path = Path(args.working)
    text = path.read_text()
    working = calls_with_titles(text)
    if len(pinned) != len(working):
        sys.exit(f"ERROR: {len(pinned)} question calls in the pinned copy, {len(working)} in {path}")
    source = pqh.Source(text)
    edits, done, skipped = [], [], []
    for (pcall, _pa, ptitle), (wcall, wanchor, wtitle) in zip(pinned, working):
        if ptitle != wtitle:
            sys.exit(f"ERROR: line {wcall.lineno}: title {wtitle!r} where the pinned copy has {ptitle!r}")
        value = hash_of(pcall)
        if value is None:
            continue
        if any(s in (wtitle or '') for s in args.skip):
            skipped.append((wcall.lineno, wtitle))
            continue
        if pqh.has_hash(wcall):
            if hash_of(wcall) != value:
                sys.exit(f"ERROR: line {wcall.lineno}: already hash={hash_of(wcall)!r}, the pinned copy says {value!r}")
            continue
        edits.append(pqh.hash_edit(source, wcall, wanchor, value))
        done.append((wcall.lineno, wtitle, value))
    new = pqh.apply_edits(text, edits)
    # check: the same questions, each pinned call now carries the value of the pinned copy
    after = calls_with_titles(new)
    for (pcall, _pa, ptitle), (acall, _aa, atitle) in zip(pinned, after):
        assert ptitle == atitle
        if hash_of(pcall) and not any(s in (atitle or '') for s in args.skip):
            assert hash_of(acall) == hash_of(pcall), (acall.lineno, atitle)
    for lineno, title, value in done:
        print(f"  line {lineno}: {title[:70]} -> hash={value[:16]}…")
    for lineno, title in skipped:
        print(f"  line {lineno}: {title[:70]} left without hash= (--skip)")
    print(f"{path}: {len(done)} hash= added, {len(skipped)} skipped")
    if not args.dry_run:
        path.write_text(new)


main()
