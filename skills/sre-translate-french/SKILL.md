---
name: sre-translate-french
description: "Translate an English-first sre (sysreseval) lab / project file into French: _TRANSLATIONS['fr'] keyed by the English tr() literals, English kept as the source (never a conversion to French first), built from plain-text translations (one agent per lab for a batch; the scripts of sre-translate-german with --lang fr copy every key exactly, check the markup, flag English left and the French spacing), fr= on the import-time texts, the per-language code, titles.json and its @languages, the tests, an offline before/after proof that nothing else moved, an optional live run on a test host. Use whenever the user asks to translate one or more English-first labs (default_language = 'en') or a group of titles.json into French, or to complete or revise their French. For German use sre-translate-german; a French-first lab is French already."
---

# Translate an English-first sre lab into French

An English-first lab (written with `sre-standard-lab-en`) has `default_language = "en"`,
`tr = make_tr(default_language)`, English `tr("…")` literals and `_TRANSLATIONS = {}` at the end of the file. Its
French is **added**: `_TRANSLATIONS = {'fr': {english: french}}` with **every** `tr()` literal, `fr="…"` inline on
the `tr()` calls run at import time, the French of the texts the code builds per language, and the French title in
`titles.json`. English stays the source: never a conversion to French first.

The labs still without French: `grep -rlE "^default_language = ['\"]en['\"]" lab/sre | xargs grep -l
'^_TRANSLATIONS = {}'`. The French of the English-first labs that have one (linux-shell, -users, -processes,
-scheduling, -packages, -backup, web-hosting, mariadb, cicd, web-attacks of `lab/sre/_DRAFT_misc`) and the French
of the French-first labs are the reference corpus for terms.

Everything runs from the repository root with `venv/bin/python`. `S` below = this skill's directory
(`skills/sre-translate-french`), `G` = `skills/sre-translate-german/scripts` (the scripts are shared with the German
translation: **always pass `--lang fr`**, their default is `de`), `W` = a temporary work directory outside the
repository.

| Script | Does |
|---|---|
| `G/de_tool.py extract <lab> W --lang fr` | `W/<stem>.src.txt`: each entry numbered, its English (`⟦i en⟧`), then the French already there (`⟦i fr⟧`, a revision); prints the per-language code lines |
| `… check <lab> W --lang fr` | the chunk files `W/<stem>.fr.NN.txt`. Errors: missing / extra / empty entries, markup lost (placeholders, `{{ }}`, `@@sec/ref/tag/toc@@`, anchors, fences, form fields and dropdown values), a text equal to the English. Warnings: English words left outside code, a `:` `;` `?` `!` without the space before it |
| `… merge <lab> W --lang fr [--skip-grade-titles]` | writes `_TRANSLATIONS['fr']` (into `_TRANSLATIONS = {}`, or replacing the French there; another language is left as it is): keys copied from the source bytes, a `literal_eval` round trip verified before writing; idempotent |
| `… inline <lab> --lang fr [--dry-run]` | adds `fr=` (equal to the dict entry) to every `tr()` evaluated at import time; lists the computed `tr(f"…")` to do by hand, and an `fr=` that differs from the dict |
| `… titles <lab> --lang fr [--dry-run]` | the French title in the `titles.json` of the lab's directory (a plain English title string becomes `{"en": …, "fr": …}`) and `fr` in its `"@languages"` |
| `… hints <lab> --lang fr` | the code lines building per-language values, and the grade titles built with `tr()` |
| `G/snapshot.py out.json <lab>...` | every text of the labs built offline in instructor mode (fixed seed), en / fr / de, hashes, weights, maxima |
| `G/compare.py before.json after.json --lang fr --noise before2.json` | everything but the French unchanged, the French present everywhere |
| `G/terms.py <lab>... --lang fr [--context RE]` | term variants per lab; a French-first lab is read from its own `tr()` literals |
| `G/stage.py` + `G/live_de.py --lang fr` | the live run on a test host (`skills/sre-translate-german/reference/live-check.md`) |

## 1. Scope

- The lab files to translate (a lab name, a directory, a group of `titles.json`: a group is the entries after its
  `"@subtitle <slug>"` key up to the next one); keep the English-first ones. A lab that git ignores is private:
  only when the user names it.
- **A French-first lab is out of scope** (`default_language = 'fr'`: French is its source, its English in
  `_TRANSLATIONS['en']`): say so, and never convert a lab from one source language to the other.
- For each lab: `_TRANSLATIONS = {}` (a new French) or a `'fr'` dict already (a revision or a completion: `extract`
  shows the current French, and since `merge` replaces the whole dict the chunks hold **every** entry, the kept ones
  copied from the extract); a `'de'` dict is left as it is.
- Read `reference/code-and-tests.md`, the docstring of the lab, and the notes the checkout may hold for AI
  assistants.
- `git status --short`: uncommitted changes that are not yours are someone else's work. Never touch those files;
  note which of them you need too (`titles.json`, a lab test).
- Grade elements / parts titled with `tr()` (not `no_tr()`): their archive key covers every language of the title,
  so French changes it. `de_tool.py hints --lang fr` lists them. Default: `merge --skip-grade-titles` and tell the
  user, who may choose the full dict.
- Questions: an English-first lab has a `hash=` on every question (random, written when the lab was made), and the
  question hash is computed from the default language only: French moves no question. Count anyway (`grep -c
  'hash=' <lab>` against the questions of the snapshot). **Never use the pin tool without asking the user first**:
  no `sbin/pin-question-hashes`, no `G/transplant_hashes.py`, no `hash=` written or changed in a lab before the user
  has answered, every time, for every batch; never let an agent run it.

## 2. Baseline

`venv/bin/python G/snapshot.py W/before.json <labs>` and again into `W/before2.json` (values drawn outside `random`,
certificates, the date: `--noise` leaves those texts out of the comparison).

## 3. Tests first, then extract

- `tests/lab/test_draft_misc_english_first.py` needs no edit: it finds an English-first lab of
  `lab/sre/_DRAFT_misc` with a `'fr'` dict by itself (`FRENCH_LABS`) and checks that every literal has its French,
  none copied from its English, and that the lab built offline reads in French.
- A lab's own test file that asserts its languages gains `{'fr'}` and French spot checks
  (`reference/code-and-tests.md` *Tests*). When several agents would share one test file, do it before they start.
- Then, for each lab: `venv/bin/python G/de_tool.py extract <lab> W --lang fr`.

## 4. Translate

- One small lab (≲ 40 entries): translate it yourself, following `reference/translator-rules.md`.
- Otherwise: one sub-agent per lab, all running in parallel, each with the brief of `reference/agent-brief.md`
  (fields from `extract` / `hints`). Each touches only its lab and its own lab test file; it writes chunks, runs
  `check`, `merge`, `inline`, the code edits, its test update, its tests, and reports its term choices. Without
  sub-agents, follow the brief yourself, one lab after the other. Tell the user the cost: ~170–250k tokens and 8–16
  minutes per lab of 90–170 entries (measured for German).
- Never translate with `sbin/add-sre-translations` (machine translation services, no context).

## 5. Integrate (coordinator)

1. Read every report; fix what it flags (a term outside the glossary; an English text that is wrong or unclear:
   report it to the user, never change the English).
2. Harmonise across the labs of the batch **and** the reference corpus:
   `venv/bin/python G/terms.py <batch labs> lab/sre/{rip,ospf,bgp}.py
   lab/sre/_DRAFT_misc/{linux-shell,web-hosting,mariadb,cicd}.py --lang fr`, then `--context` on each outlier; fix
   in the chunks and `merge` again. An import-time entry changed after `inline`: `inline` reports `ERROR: line N:
   fr= differs`; edit that `fr=` by hand to the new text.
3. `G/de_tool.py titles <lab> --lang fr` for each lab; the French of a group's subtitle by hand only if it has none.
4. Docstrings (`reference/code-and-tests.md` *Docstrings*).
5. Raise the `lab_version` of each lab once, when its French is in place: the minor number (`"1.0"` → `"1.1"`), a
   translation leaving the archives as easy to re-evaluate as before. The exception, a question without `hash=` in a
   lab with archives up to 0.19.0 (its `legacy_hash` moves), is a major step:
   `skills/sre-review-lab/reference/change-costs.md`, *The version of the lab*.

## 6. Verify

- `venv/bin/python G/snapshot.py W/after.json <labs>` then
  `python3 G/compare.py W/before.json W/after.json --lang fr --noise W/before2.json`: **0 problems** (English,
  hashes, weights, maxima unchanged; French everywhere).
- `venv/bin/python -m pytest -q -p no:cacheprovider` on: `tests/lab/test_draft_misc_english_first.py` (whole file),
  every lab test file touched, the lib tests of those labs, `tests/test_make_titles.py`, `tests/test_lab_list.py`,
  `tests/test_strip_instructor.py`. `venv/bin/python src/tools/check_sre_translations.py <lab>` for each lab.
- `G/de_tool.py check <lab> W --lang fr` once more: read its warnings one by one (English kept on purpose, a UI
  label, a header name, a machine message, is fine).
- Read a sample of every lab yourself (two short entries, a question with its solution, a slice of the course): the
  French must read as written by a French teacher, not as a calque of the English. A lab with hints: a question
  with its hints too (the instructor pages of `skills/sre-review-lab/scripts/audit.py <lab> --html W/html` draw
  every level).
- Live, when the user offers a test host: `skills/sre-translate-german/reference/live-check.md`, with
  `live_de.py --lang fr` and directories named after the lab, `/var/tmp/sre-stage-fr-<stem>` /
  `/var/tmp/sre-run-fr-<stem>` (someone else may run the same check on the host: refuse to start when either exists;
  `chmod 755` the stage root after unpacking). Texts only and pinned questions: worth it when the code edits touched
  more than texts.

## 7. Report and commit

Report: the labs and their entry counts, the code edits, the test and comparison results (with numbers), the live
results if any, the choices the user may want to revisit (terms, English kept on purpose, grade titles left out),
what was left. Commit only when asked, only your changes (`reference/code-and-tests.md` *Commit*).
