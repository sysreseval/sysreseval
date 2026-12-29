---
name: sre-review-lab
description: "Review an existing sre (sysreseval) lab / project .py file, check it offline and live, and improve it with the user's choice. Covers the course (facts checked against the tools of its image, order, the same text for every instance), the session question, each question, its hints and its solution, the grading (0 points on an untouched project, the maximum after the final state and after the instructor solutions and the hints applied as written, each part alone), the states, the translations, the gaps against the current lab rules with what each change costs (archive keys, question hashes, running projects), and its tests and mock data. Use whenever the user asks to review, check, audit, verify, fix, improve, modernise or proofread an existing lab / TP / project, or one part of it (the Informations tab, the questions, the grading, the states), even without the word 'review'. For a new lab use sre-standard-lab-fr; for a German translation sre-translate-german; for the French of an English-first lab sre-translate-french."
---

# Review an existing sre lab, check it, improve it

A review ends with a lab the user chose to change, proven to give **0 points on an untouched project and the
maximum, bonus included, after `final` and after its `instructor()` solutions applied as written**, with every
difference from the lab of before accounted for. The order matters: **findings first, the user chooses, then the
changes**: nothing in the lab is edited before the answer, because a review that rewrites as it reads mixes what
was wrong with what was preferred, and some fixes cost (a renamed grade title breaks the archive key).

`S` = this skill's directory (`skills/sre-review-lab`), `G` = `skills/sre-translate-german/scripts`,
`W` = a temporary work directory outside the repository. Everything runs from the repository root.

| Tool | Does |
|---|---|
| `venv/bin/python -B S/scripts/audit.py <lab> [--json W/audit.json] [--html W/html] [--exam]` | offline checks (under a second): build, every state, multi-pass `grade()` with every test failing / passing, cheat answers, hashes, solutions, the dropdowns and the forms saved untouched (area `forms`), the hints (area `hints`: levels, a question without, a value given away, the cost), a second instance, every text rendered, the AST traps, structure, deliverables (levels error / warn / look); `--html` writes the course and questions as the GUI renders them, per language and mode; `--exam` for an exam file (its Informations tab is the session sheet, no deliverables; checks the hidden path, git, export, user states, save / restore, and lists the machines students can open) |
| `venv/bin/python -B G/snapshot.py W/before.json <lab> --langs fr,en[,de]` (the lab's languages, as audit prints them) | every text, hash, maximum and weight of the lab (taken before and after) |
| `venv/bin/python -B S/scripts/diff.py W/before.json W/after.json --noise W/before2.json` | what changed, and under "Needs the user's OK" what changes stored or graded things, and a translation that fell back to the source text |
| `S/scripts/live_review.py` (staged with `G/stage.py --script`) | on a test host: untouched, `final`, each `solve_*`: verdicts and mock data |
| `live_review.py --solutions-start --out <run dir> <lab>`, then `--solutions-eval <project> --answers <file> <lab>` | the solutions run: a fresh instructor-mode project and its solutions written out; between the two calls you apply them as written; then the evaluation against the maximum (`reference/live-run.md` step 3b) |
| the same two calls with `--hints` | the hints run: the work of each part done from the last level of its hints, the forms from the solutions, against the maximum (`reference/live-run.md` step 3c) |

References: `reference/checklist.md` (what to read and judge), `reference/change-costs.md` (what a change does to
running projects and archives), `reference/live-run.md` (the test host). The rules of a lab and the traps already
met are shared with the new-lab skills: `skills/sre-standard-lab-fr/reference/rules.md`, `pitfalls.md`,
`deliverables.md`.

## 1. Scope

- The lab file, and the user's focus ("review the Informations tab": the course; "check the grading": grading and
  states; "review the lab": everything). Stay in that focus; note in one line what you saw outside it.
- Published (`lab/sre/*.py` outside `_DRAFT_`: students use it, see change-costs) or draft. A lab that git
  ignores is private: only when the user names it.
- `git status --short`: uncommitted changes to this lab or its test may be someone else's work in progress; then
  stop and tell the user.
- Read what is known of its subject: the *… helpers* section of its lib modules in `docs/sphinx/lab-authoring.md`,
  the docstrings of `lib/<module>.py` (facts measured live), the notes the checkout may hold for AI
  assistants; then its lab test and the lab file itself.
- The commit subjects of this repository are whole paragraphs: `git log --format='%h %ad %s' --date=short --
  <lab> | cut -c1-200`.

## 2. Baseline (before any change)

- `audit.py <lab> --json W/audit-before.json --html W/html-before` (the rendered pages are for step 3).
- `snapshot.py` twice: `W/before.json`, `W/before2.json`. The seed is fixed, so the two are identical unless the
  lab draws outside `random` (`os.urandom`, certificates, the date): those texts are noise for `diff.py`.
- The lab's tests, with their counts: `venv/bin/python -m pytest -q -p no:cacheprovider
  tests/lab/test_<lab>_lab.py`. A lab of `_DRAFT_misc` also falls under its directory's shared test,
  `tests/lab/test_draft_misc_translations.py` (French first) or `…_english_first.py` (`-k <lab>`); a published lab
  of `lab/sre` has no shared translation test (`check_sre_translations` and its lab test do that job).
  `tests/test_make_titles.py` / `tests/test_strip_instructor.py` only when titles or instructor texts are in scope
  (step 8 runs them when you touched those). A failure before you start is a finding, not something you caused.
- `venv/bin/python src/tools/check_sre_translations.py <lab>`.

## 3. Read the lab

Follow `reference/checklist.md` for the areas in scope (the hints with the questions), the shared `rules.md` and
`pitfalls.md` beside it. Read the audit's findings as leads: an `error` is a defect; a `warn` is a gap against the
rules (often an older lab); a `look` is a place to read yourself (a "must be blocked" element scoring when every test
fails is normal).

## 4. Facts

Every claim about tool behaviour in the course, the hints and the solutions (syntax, defaults, output and error
messages, versions) is checked one of three ways: against the facts already measured live (lib docstrings, notes);
live in throwaway containers of the lab's image on a test host the user named (`reference/live-run.md` step 6);
otherwise listed in the findings as unverified. Never correct a fact from memory alone: past reviews found the course,
the tools and the reviewer's expectations all wrong at different places.

## 5. 0 at start, maximum after `final` and after the solutions

Required for every reviewed lab, before and after the changes.

- **Live** (the proof): `live_review.py --solve-states` on a test host (`reference/live-run.md`): `untouched` =
  0 + 0, `final` = maximum + bonus maximum, each `solve_*` = its own part only.
- **Solutions as written** (live, required as well): on a fresh project, apply every `instructor()` solution by
  hand, exactly as the text gives it, and fill the forms from the solutions alone. The evaluation must give the
  maximum + bonus maximum (`reference/live-run.md` step 3b: the two calls, how a solution is applied, how a
  failure is read). It is the only proof that what the teacher reads works: `final` and the solve states are
  separate code, and their form answers come from `cheat_answers`.
- **The hints as written** (live, when the last level of the hints gives configuration lines): on another fresh
  project, the work of each part from the last level of its hints alone, the forms
  from the solutions; the maximum + bonus maximum again (`reference/live-run.md` step 3c). A lab that has no
  hints yet has no hints run before the change.
- **Also live**: `tests/test_docker_labs.py` proves untouched = 0 and `final` = every point, element by element,
  for every `lab/sre/*.py` (`-k <lab>`; `SRE_TEST_LABS=_DRAFT_misc` for the drafts; `SRE_TEST_LAB_RESULTS=<file>`
  for a record), as root on a host with a checkout (`make docker-tests`). It needs no stage but has no solve
  states and writes no capture. An earlier run proves the lab as it was then, not as you leave it.
- **Offline**: the lab test's replay of `tests/mock_data/<lab>/` (untouched / final captures), when it exists, must
  pass. The audit's "scores although every test fails" is only a lead.
- No host offered: ask for one with the findings (step 6). Still none: say plainly in the report that 0 /
  maximum and the solutions were **not** checked, and keep "record the live captures and their replay test" among
  the proposals.

## 6. Findings, then the user's choice

Write the findings ranked, each with its place, its evidence (audit line, live result, quoted text) and, when it
touches what is stored, its cost from `reference/change-costs.md`:

1. grading defects: untouched > 0, `final` < maximum, a part that is not independent, a short-circuit, inverted
   polarity, a parse that a right answer fails (a right solution that the grading refuses because it is not the
   state's way);
2. wrong facts in the course or the solutions (a solution that, applied as written, misses the maximum; a
   claimed output that the run contradicts);
3. broken rendering, missing or wrong translations, missing solutions (a form value the solution does not give);
4. the course's structure (order, "going further", generic syntax, missing notions);
5. gaps against the current rules (older labs: identifiers, `solve_partN` states, `hash=`, `no_tr()` titles, a lab
   test, live captures, **hints**: three free levels on every question of a part, rule 18): every one proposed,
   each with its cost;
6. additions.

Then ask the user to choose: the full list first, then up to 4 questions grouping the findings, where several answers
may be picked, each option one finding or a coherent group with its cost. The live run's host and, for a published
lab, when the change may reach production (not during an exam) share one of these questions. Nothing is edited before
the answer.

## 7. Implement what was chosen

- Only the chosen findings. Keep every translation in step: the `_TRANSLATIONS` key is the exact source text,
  so an edited source string needs its key edited too (`check_sre_translations` and `audit.py` report the key left
  behind as MISSING / VANISHED; `diff.py` shows where a language now reads the source text).
- No hash change, no `Data` field renamed or removed, no grade title renamed unless chosen; a chosen hash change
  still asks before the pin tool runs (rule 10, every batch).
- A new `Data` field gets a default; a section moved means every `@@ref` and every "section N" in the questions
  rechecked.
- The lab test follows: the tests that pinned the old behaviour updated, new tests for what changed (each part
  alone, the replay of the live captures). A lib change gets its unit tests (rule 12). A changed title gets its
  `titles.json` line by hand (deliverables.md).
- Hints chosen: written as rule 18 says (three free levels on every question of a part, in every language of the
  lab, on the model of `lab/sre/dhcp.py`), with their tests (deliverables.md); no `hash=` is needed for them.
- **Raise `lab_version`** once for the whole review (rule 19), whatever was changed in the lab file: the minor number,
  or the major one when one of the changes makes the archives of before impossible to re-evaluate with the new file
  (`reference/change-costs.md`, *The version of the lab*). The findings say which changes are major, so that
  the user chooses them knowingly.

## 8. Verify

- `audit.py`: no new finding (compare with `W/audit-before.json`).
- `snapshot.py` into `W/after.json`, then `diff.py W/before.json W/after.json --noise W/before2.json`: every
  difference is one the user chose; every line under "Needs the user's OK" is one they agreed to.
- The tests of step 2 again, plus the lib tests; `check_sre_translations`; `sbin/strip-instructor --full <lab>
  <scratch file>` (no call left, the stripped file builds).
- Read the rendered course and the changed questions once in each language (`audit.py --html W/html`, the pages
  as the GUI renders them: a list broken by a paragraph at column 0 shows only there).
- Live again (step 5) on the edited lab: 0 / maximum / each part / the solutions as written (again whenever a
  solution, a question or the grading changed) / the hints as written (whenever a hint changed); record the
  captures when the replay tests were chosen.

## 9. Report

The findings chosen and those left (with their cost), the changes, the new `lab_version` and why it is a minor or a
major step, the `diff.py` summary, the tests with numbers, the live results with the host and the image versions (the
solutions run included: its verdict, the steps given in prose and how you typed them; the hints run and its verdict
when the lab has hints), what was not checked and why. Nothing is committed. When
the user asks: only your files (`git commit -F <msg> -- <files>`), with a message that says what was asked and
chosen, each change, what was checked live, and the test counts.
