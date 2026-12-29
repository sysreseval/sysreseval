---
name: sre-standard-lab-fr
description: "Write a new sre (sysreseval) lab / project .py file French first: French tr() texts with their complete English in _TRANSLATIONS['en']. The default for a new lab; when the user asks for a lab in English first, use sre-standard-lab-en instead. Covers the plan to agree with the user, the lab (course, session question, independent parts, solution states, instructor solutions, free hints, fixed question hashes), its lib module, tests, titles.json, docs, and the offline and live checks. Use before writing any new lab file, even when the user only says 'a new project / TP / lab on X'."
---

# A new sre lab, French first

## The language rule (this skill)

- `default_language = "fr"`, `tr = make_tr(default_language)`: the student-facing texts are French `tr("…")`
  literals.
- **The full English goes in `_TRANSLATIONS = {'en': {french: english}}`** at the end of the file: every `tr()`
  literal, keyed by its exact text (generate the keys from the same strings as the code). The `tr()` calls run at
  import time (the title, `@sre_state(description=…)`, a Flavor form) and every `tr(f"…")` also carry their
  English inline (`en="…"`, equal to the dict entry). Why: every lab of `lab/sre/_DRAFT_misc` is bilingual, and
  `tests/lab/test_draft_misc_translations.py` fails a French-first lab of that directory whose English is not
  complete.
- The `instructor()` solutions and the `hint()` texts exist in French and English like every other text; a hint
  starts with `**Indice N.**`, `**Hint N.**` in its English.
- A French dropdown option becomes `English label>>>French option` in the English, so the stored value does not
  depend on the language. Per-language values that a `.format()` inserts (decimal comma, an answer label) come
  from a small helper of the lab, never from a nested `tr()`.
- What is written on the machines (files, served pages, logs, values compared by the grading, cheat answers)
  stays in French, whatever the language of the reader.
- Example of a recent French-first lab: `lab/sre/_DRAFT_misc/ntp.py` (2.5k lines, 6 parts + bonus, one
  solution state per part); of the hints: `lab/sre/dhcp.py` (French first, three free levels on each of its seven
  parts, their English and German in `_TRANSLATIONS`).

## Everything else (shared with sre-standard-lab-en)

Read these three files, in `skills/sre-standard-lab-fr/reference/`, before writing, and follow them:

1. `rules.md`: the plan to agree first, the sources, English identifiers, the course, the session question,
   independent parts, states and cheat answers, solutions, points (**the total does not have to be 100**: 68, 115,
   168, any number, whatever the parts add up to; never adjust a part to reach 100: rule 9), question hashes (random
   ones for a new lab without asking; anything else asks), the values each instance draws (rule 16), the kind of
   questions (configuration first, typed answers next, dropdown menus last: rule 17), the hints (free, three levels
   on every question of a part: rule 18), the version (`lab_version = "1.0"`, raised by every later change of the
   lab: rule 19), lib and images, the shared checkout, no commit.
2. `pitfalls.md`: traps already met (short-circuits in `grade()`, nested `tr()` in `.format()`, markdown,
   `hint()` beside `instructor()`, random values in tests, the cheat merge on the CLI).
3. `deliverables.md`: the files a lab comes with, its tests, the offline and live checks, the report.

`skeleton.py` (same directory) is a small complete lab in this layout, built and graded offline: a reminder of
the order of a lab file, not a lab to copy.
