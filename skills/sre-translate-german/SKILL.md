---
name: sre-translate-german
description: "Translate an sre (sysreseval) lab / project file into German: _TRANSLATIONS['de'] built from plain-text translations (one agent per lab, scripts that copy every key exactly and check the markup), de= on the import-time texts, the per-language code, titles.json and its @languages, the tests, an offline before/after proof that nothing else moved, an optional live run on a test host. Use whenever the user asks to translate one or more sre labs, projects or a group of titles.json into German, or to complete or revise their German."
---

# Translate an sre lab into German

A lab file writes its texts as `tr("…")` literals in its source language (`default_language`: `fr` for most
labs, `en` for the English-first ones) and their translations in `_TRANSLATIONS['<lang>']`, usually at the end of
the file. A German translation adds `_TRANSLATIONS['de']` with **every** `tr()` literal, the German of the texts the
code builds per language, and the German title in `titles.json`. The 12 Routing labs (listed
at the end of `reference/translator-rules.md`) have a reviewed German: it is the reference corpus for terms.

Everything runs from the repository root with `venv/bin/python`. `S` below = this skill's directory
(`skills/sre-translate-german`), `W` = a temporary work directory outside the repository.

| Script | Does |
|---|---|
| `S/scripts/de_tool.py extract <lab> W` | `W/<stem>.src.txt`: each entry numbered, source text then existing translations; prints the per-language code lines |
| `… check <lab> W` | the chunk files `W/<stem>.de.NN.txt`: missing / extra / empty entries, markup lost (placeholders, `{{ }}`, `@@sec/ref/tag/toc@@`, anchors, fences, form fields and dropdown values), text equal to the source or copied from another language |
| `… merge <lab> W [--skip-grade-titles]` | writes `_TRANSLATIONS['de']` (replaces it when present): keys copied from the source bytes, values in the quoting style of the existing translation, the dict's layout kept, a `literal_eval` round trip verified before writing; idempotent; the option leaves out the grade element / part titles built with `tr()` |
| `… inline <lab> [--dry-run]` | adds `de=` (equal to the dict entry) to every `tr()` evaluated at import time; lists the computed `tr(f"…")` to do by hand |
| `… titles <lab> [--dry-run]` | the German title and the `de` code of `"@languages"` in the lab directory's `titles.json` |
| `… hints <lab>` | the code lines building per-language values, and the grade titles built with `tr()` |
| `S/scripts/snapshot.py out.json <lab>...` | every text of the labs built offline in instructor mode (fixed seed), fr / en / de, hashes, weights, maxima |
| `S/scripts/compare.py before.json after.json --noise before2.json` | everything but the German unchanged, the German present everywhere |
| `S/scripts/terms.py <lab>... [--context RE]` | term variants per lab (harmonising) |
| `S/scripts/transplant_hashes.py` | the `hash=` pinned on a committed copy carried into the translated lab |
| `S/scripts/stage.py` + `live_de.py` | the live run on a test host (`reference/live-check.md`) |

The scripts take `--lang` (default `de`) and serve the French of an English-first lab too (`sre-translate-french`
runs them with `--lang fr`; `sre-review-lab` uses `snapshot.py` and `stage.py`): keep them language-generic.

## 1. Scope

- The lab files to translate (a lab name, a directory, a group of `titles.json`: a group is the entries after its
  `"@subtitle <slug>"` key up to the next one). A lab that git ignores is private: only when the user names it.
- For each: source language, existing languages, `_TRANSLATIONS` present (a lab with inline translations only, like
  `_DRAFT_dummy`, is migrated first with `sbin/prepare-sre-translations --move-tr-strings
  --translations-at-the-end <lab>`; ask the user before changing a lab's structure), German already there (then it
  is a revision: the current German is shown in the extract).
- Read `reference/code-and-tests.md` (what must stay identical, the per-language code, the tests), the docstring
  of the lab, and the notes the checkout may hold for AI assistants.
- `git status --short`: uncommitted changes that are not yours are someone else's work. Never touch those files; note
  which of them you need too (`titles.json`, a shared test).
- Grade elements / parts titled with `tr()` (not `no_tr()`): their archive key changes with a new language.
  `de_tool.py hints <lab>` lists them (`lab/sre/ssh.py` and `static_routing.py` have some).
  Default: keep them out of the German with `merge --skip-grade-titles` (keys and reports unchanged; a German user
  reads the English title, shown only when the description is empty) and tell the user, who may choose the full
  dict instead (`reference/code-and-tests.md`).
- Unpinned questions (`grep -c 'hash=' <lab>` far below its number of questions; the published labs of `lab/sre`):
  German changes their legacy hash, the key of the archives up to 0.19.0 (`reference/code-and-tests.md` *Unpinned
  questions*).
- **Never use the pin tool without asking the user first**: no `sbin/pin-question-hashes`,
  no `transplant_hashes.py`, no `hash=` written or changed in a lab, before the user has answered — **every time**,
  for every batch: an earlier answer is no permission for the next labs. Ask
  with the numbers (questions affected, those that cannot be pinned because their text varies, what each choice
  loses), and never let an agent run it.

## 2. Baseline

`venv/bin/python S/scripts/snapshot.py W/before.json <labs>` and again into `W/before2.json` (values drawn outside
`random`, certificates, the date: `--noise` leaves those texts out of the comparison).

## 3. Shared tests first, then extract

Before any agent starts, update the shared tests the labs fall under (`reference/code-and-tests.md` *Tests*: add the
labs to `GERMAN_LABS` of `tests/lab/test_draft_misc_translations.py`, or generalise the English-first test), so each
agent can run its own `-k <lab>` cases. Then, for each lab: `de_tool.py extract <lab> W`.

## 4. Translate

- One small lab (≲ 40 entries): translate it yourself, following `reference/translator-rules.md`.
- Otherwise: one sub-agent per lab, all running in parallel, each with the brief of `reference/agent-brief.md`
  (fields from `extract` / `hints`). Each touches only its lab and its own lab test file; it writes chunks, runs
  `check`, `merge`, `inline`, the code edits, its test update, its tests, and reports its term choices. Without
  sub-agents, follow the brief yourself, one lab after the other. Tell the user the cost: ~170–250k tokens and 8–16
  minutes per lab of 90–170 entries.
- Never translate with `sbin/add-sre-translations` (machine translation services, no context).

## 5. Integrate (coordinator)

1. Read every report; fix what it flags (a term outside the glossary, a French / English disagreement: report it to
   the user, never change the source or the other languages).
2. Harmonise across the labs of the batch **and** the reference corpus:
   `venv/bin/python S/scripts/terms.py <batch labs> lab/sre/{rip,ospf,bgp}.py lab/sre/_DRAFT_misc/anycast.py`, then
   `--context` on each outlier; fix with exact replacements (`count == 1` asserts) in the lab files, or in the chunks
   followed by a new `merge`.
3. `de_tool.py titles <lab>` for each lab; the German of a subtitle by hand when the whole group is translated.
4. Module docstrings (`reference/code-and-tests.md` *Docstrings*).
5. Raise the `lab_version` of each lab once, when its German is in place: the minor number (`"1.0"` → `"1.1"`), a
   translation leaving the archives as easy to re-evaluate as before. The exception, a question without `hash=` in a
   lab with archives up to 0.19.0 (its `legacy_hash` moves), is a major step:
   `skills/sre-review-lab/reference/change-costs.md`, *The version of the lab*.

## 6. Verify

- `venv/bin/python S/scripts/snapshot.py W/after.json <labs>` then
  `python3 S/scripts/compare.py W/before.json W/after.json --noise W/before2.json`: **0 problems** (French and
  English, hashes, weights, maxima unchanged; German everywhere).
- `venv/bin/python -m pytest -q -p no:cacheprovider` on: the shared test of the directory (whole file), every lab
  test file touched, the lib tests of those labs, `tests/test_make_titles.py`, `tests/test_lab_list.py`,
  `tests/test_strip_instructor.py`. `src/tools/check_sre_translations.py <lab>` for each lab.
- Read a sample of every lab yourself (two short entries and a slice of the course; a question with its hints
  when the lab has some: the instructor pages of `skills/sre-review-lab/scripts/audit.py <lab> --html W/html`
  draw every level).
- Live, when the user offers a test host: `reference/live-check.md`.

## 7. Report and commit

Report: the labs and their entry counts, the code edits, the test and comparison results (with numbers), the live
results if any, the choices the user may want to revisit (placeholder words translated inside code as the English
did, term variants left), what was left (other groups' subtitles stay en / fr: a German user falls back to English).
Commit only when asked, only your changes (`reference/code-and-tests.md` *Commit*).
