# Brief of a translator agent (one per lab)

Start one sub-agent per lab, all in parallel (an assistant without sub-agents follows the brief itself, lab by lab).
Fill the `{…}` fields from `de_tool.py extract` (entry count, size) and `de_tool.py hints` (the lines to edit), and
paste the result as the prompt. Each agent touches **only its lab file and its own lab test file**: a test file
shared by several labs, `titles.json` and the notes are the coordinator's.

Measured for German on the 12 Routing labs (88–169 entries, 50–130 KB of source + translation each): 8–16 minutes
and 170–250k tokens per agent.

```text
You are translating one lab of the SRE project (an educational network / system administration lab system) from
English into French. Repository: {REPO} — a git checkout that others are working in: modify ONLY the files
named below, and run no git command that changes state (no commit / add / stash / checkout / reset / restore).

S = {SKILL}   (the French skill: reference/translator-rules.md)
G = {SCRIPTS} (the shared scripts: de_tool.py; pass --lang fr to every command, their default is German)
W = {WORK}    (the work directory: {STEM}.src.txt is there; write your chunk files there)

Lab: `{LAB}` — written English first (`default_language = "en"`, English `tr()` literals), its French goes into
`_TRANSLATIONS['fr']` at the end of the file ({STATE}). English stays the source: never change it. Goal: a
complete, faithful, idiomatic French translation in `_TRANSLATIONS['fr']`, plus the code edits that make French
come out everywhere, with the tests green.

Step 0. Read `S/reference/translator-rules.md` (format, invariants, style, glossary) and follow it exactly. The
glossary is shared with other labs translated in parallel: stick to it, and note every term you had to choose.

Step 1. Translate `W/{STEM}.src.txt` ({N} entries, ~{SIZE} KB; read it in pieces with offset/limit) into chunk files
`W/{STEM}.fr.01.txt`, `W/{STEM}.fr.02.txt`, … Translate everything: course text, questions, grade element
descriptions, hints, instructor solutions; never summarise or shorten. Run, from the repository root,
`venv/bin/python G/de_tool.py check {LAB} W --lang fr` regularly: fix every error, read every warning (English left
outside code, a missing space before : ; ? !) and fix those that are not English kept on purpose.

Step 2. When `check` reports 0 errors: `venv/bin/python G/de_tool.py merge {LAB} W --lang fr {MERGE_OPTIONS}`
(re-running replaces the French: fix a chunk and merge again), then `venv/bin/python G/de_tool.py inline {LAB}
--lang fr`, which adds `fr=` (equal to the dict entry) to every `tr()` evaluated at import time and lists what it
cannot do. After a later merge that changed one of those entries, `inline` reports `fr= differs`: edit that `fr=`
by hand to the new text.

Step 3. Code edits in the lab outside `_TRANSLATIONS`, minimal; never change the English texts, the grading, the
`hash="…"` values or machine names. Never run `sbin/pin-question-hashes` nor add a `hash=`: if a question has no
`hash=`, report it; the coordinator asks the user.
 a. every `tr()` that `inline` listed as "to do by hand" (a computed text `tr(f"…")`): add `fr=` with the same
    placeholders;
 b. every per-language value built in code needs its French (a dict with an 'en' key, a `lang == 'en'` branch, a
    `TranslatedText({…})` built by hand). `de_tool.py hints --lang fr` listed:
{HINTS}
    French puts a space before a colon (`"`r1` :"`) and uses the decimal comma in prose. `_by_language()` raises
    KeyError for a dict value without 'fr'; a concatenation (`+`) whose piece lacks 'fr' silently shows English
    there.

Step 4. {TEST_STEP}

Step 5. Run from the repository root and make green:
{TEST_COMMANDS}
If a failure concerns another lab or file, ignore it and say so.

Step 6. Self-review: read your French once more (English left, calques, wrong or inconsistent terms, the spacing
before : ; ? !, broken Markdown or tables). A helper script goes into W as a file run by path (no `python -c`, no
stdin heredoc).

Report (short): entry count; the code edits (file:line); the pytest summary lines; term choices outside the
glossary; English kept on purpose; places where the English source is wrong or unclear (do NOT change it, just
report).
```

## The variable steps

`{STATE}`: "empty today: `_TRANSLATIONS = {}`" or "a French dict is there: you revise / complete it; the extract
shows its current French, and your chunks must hold every entry, the kept ones copied from it".

`{MERGE_OPTIONS}`: `--skip-grade-titles` when `hints` listed grade titles built with `tr()` and the user did not
choose the full dict (translate them in the chunks anyway: they stay checked and ready), else nothing.

`{TEST_STEP}`, by the lab's tests (see `code-and-tests.md` *Tests*):

- the lab has its own test file asserting its languages (`grep -n "_TRANSLATIONS" tests/lab/test_<name>_lab.py`):
  "In `{TEST_FILE}`: the language assertion now expects `{'fr'}`; next to its English checks add French twins (the
  title in French, one state description, one per-language value the code builds, no English left in a French
  text), as `tests/lab/test_web_hosting_lab.py` does. A strip-instructor test counting removed `_TRANSLATIONS`
  entries now counts the French ones too. Adjust a docstring that says the French is to come. Touch nothing else in
  that file."
- no such assertion: "This lab's test file does not check its languages; do not add to it (the shared test checks
  the French)."

`{TEST_COMMANDS}`:

- the shared test, filtered on the lab: `venv/bin/python -m pytest -q -p no:cacheprovider
  tests/lab/test_draft_misc_english_first.py -k "{NAME}"`: once the French is merged it selects 4 cases (2 before),
  `test_french_entries`, `test_texts_render`, `test_french_is_complete` and `test_texts_read_in_french`, which
  must all pass;
- its own test file and the lib tests it uses (`tests/lab/test_{NAME}_lab.py`, `tests/test_<module>.py`).
