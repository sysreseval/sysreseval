# Brief of a translator agent (one per lab)

Start one sub-agent per lab, all in parallel (an assistant without sub-agents follows the brief itself, lab by lab).
Fill the `{…}` fields from `de_tool.py extract` (entry count, size) and `de_tool.py hints` (the lines to edit), and
paste the result as the prompt. Each agent touches **only its lab file and its own lab test file**: the shared
tests and `titles.json` are the coordinator's.

Measured on the 12 Routing labs (88–169 entries, 50–130 KB of source + translation each): 8–16 minutes and
170–250k tokens per agent.

```text
You are translating one lab of the SRE project (an educational network / system administration lab system) into
German. Repository: {REPO} — a git checkout that others are working in: modify ONLY the files named below, and run no
git command that changes state (no commit / add / stash / checkout / reset / restore).

S = {SKILL}   (the skill directory: scripts/de_tool.py, reference/translator-rules.md)
W = {WORK}    (the work directory: {STEM}.src.txt is there; write your chunk files there)

Lab: `{LAB}` — source language {SOURCE} (`tr()` literals), existing translations {REFS} in `_TRANSLATIONS` at the
end of the file. Goal: a complete, faithful, idiomatic German translation in `_TRANSLATIONS['de']`, plus the code
edits that make German come out everywhere, with the tests green.

Step 0. Read `S/reference/translator-rules.md` (format, invariants, style, glossary) and follow it exactly. The
glossary is shared with other labs translated in parallel: stick to it, and note every term you had to choose.

Step 1. Translate `W/{STEM}.src.txt` ({N} entries, ~{SIZE} KB; read it in pieces with offset/limit) into chunk files
`W/{STEM}.de.01.txt`, `W/{STEM}.de.02.txt`, … Translate everything: course text, questions, grade element
descriptions, hints, instructor solutions; never summarise or shorten. Run, from the repository root,
`venv/bin/python S/scripts/de_tool.py check {LAB} W` regularly.

Step 2. When `check` reports 0 errors: `venv/bin/python S/scripts/de_tool.py merge {LAB} W {MERGE_OPTIONS}`
(re-running replaces the German: fix a chunk and merge again), then `venv/bin/python S/scripts/de_tool.py inline {LAB}`, which adds `de=`
(equal to the dict entry) to every `tr()` evaluated at import time and lists what it cannot do.

Step 3. Code edits in the lab outside `_TRANSLATIONS`, minimal, in the style of the existing translation; never
change the source text, the other languages, the grading, the `hash="…"` values or machine names. Never run
`sbin/pin-question-hashes` nor add a `hash=`: if `compare.py` reports `legacy_hash` changes (unpinned questions),
report them; the coordinator asks the user.
 a. every `tr()` that `inline` listed as "to do by hand" (a computed text `tr(f"…", en=…)`): add `de=` with the same
    placeholders;
 b. every per-language value built in code needs its German (a dict with 'fr' / 'en' keys, `for lang in (…)`, a
    `lang == 'en'` branch, a `_en` table, a `TranslatedText({…})` built by hand). `de_tool.py hints` listed:
{HINTS}
    German takes the English colon (`"`r1`:"`, no space) and the French decimal comma. `_by_language()` raises
    KeyError for a dict value without 'de'; a concatenation (`+`) whose piece lacks 'de' silently shows the source
    language there.

Step 4. {TEST_STEP}

Step 5. Run from the repository root and make green:
{TEST_COMMANDS}
If a failure concerns another lab or file, ignore it and say so.

Step 6. Self-review: read your German once more (untranslated bits, wrong or inconsistent terms, broken Markdown
or tables). A helper script goes into W as a file run by path (no `python -c`, no stdin heredoc).

Report (short): entry count; the code edits (file:line); the pytest summary lines; term choices outside the
glossary; places where the source and the existing translation disagree (do NOT change them, just report).
```

## The variable steps

`{MERGE_OPTIONS}`: `--skip-grade-titles` when `hints` listed grade titles built with `tr()` and the user did not
choose the full dict (translate them in the chunks anyway: they stay checked and ready), else nothing.

`{TEST_STEP}`, by where the lab lives (see `code-and-tests.md`):

- the lab has its own test file asserting its languages (`grep -rln "_TRANSLATIONS) ==" tests` names it):
  "In `{TEST_FILE}`: the assertion `set(lab._TRANSLATIONS) == {…}` gains `'de'`; next to its spot checks of the
  existing translation add German twins (the title in German, one state description, one per-language row or
  dropdown option the code builds, no source-language leftover such as '` :\n' in the German texts). A strip-instructor
  test counting removed `_TRANSLATIONS` entries now counts the German ones too. Adjust a docstring that names the
  languages. Touch nothing else in that file."
- no such file: "This lab has no test file of its own; do not create one."

`{TEST_COMMANDS}`:

- always the shared test of its directory when there is one, filtered on the lab
  (`venv/bin/python -m pytest -q -p no:cacheprovider tests/lab/test_draft_misc_translations.py -k "{NAME}"`: both
  `{NAME}-en` and `{NAME}-de` must pass; the coordinator added the lab to `GERMAN_LABS` before spawning);
- its own test file and the lib tests it uses (`tests/test_frr.py`, `tests/test_rip.py`, …).
