---
name: sre-standard-lab-en
description: "Write a new sre (sysreseval) lab / project .py file English first: default_language = 'en', English tr() texts, the French added later as _TRANSLATIONS['fr']. Use when the user asks for a new lab in English (or invokes this skill); for the default French-first lab use sre-standard-lab-fr. Covers the plan to agree with the user, the lab (course, session question, independent parts, solution states, instructor solutions, free hints, fixed question hashes), its lib module, tests, titles.json, docs, and the offline and live checks."
---

# A new sre lab, English first

## The language rule (this skill)

- `default_language = "en"`, `tr = make_tr(default_language)`: the student-facing texts, the `instructor()`
  solutions and the `hint()` texts included, are English `tr("…")` literals; a hint starts with `**Hint N.**`.
- **`_TRANSLATIONS = {}`** at the end of the file, and no inline `fr=`, until the user asks for the French.
- Later, "translate it in French" means **adding** `_TRANSLATIONS = {'fr': {english: french}}` and `fr="…"` inline
  on the `tr()` calls run at import time, English kept as the source; never a conversion to French first: the
  skill `sre-translate-french` does it. Write the texts so that this stays easy: no text built by concatenating
  words, every per-language value from a small helper of the lab.
- The lab must pass `tests/lab/test_draft_misc_english_first.py` (it finds the English-first labs of
  `lab/sre/_DRAFT_misc` by `default_language = "en"`; `test_draft_misc_translations.py` leaves them out).
- Examples of recent English-first labs: `lab/sre/_DRAFT_misc/linux-backup.py` (1.5k lines) and `mariadb.py`
  (4.9k lines, the full delivery: lib, tests, replays of live outputs). The hints: `lab/sre/dhcp.py` (French
  first, but its hints are the model: three free levels on each part; read their English in `_TRANSLATIONS`).

## Everything else (shared with sre-standard-lab-fr)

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

`skeleton.py` (same directory) is a small complete lab, written French first: for this skill, write its
`tr()` literals in English, set `default_language = "en"`, drop the inline `en=` and keep `_TRANSLATIONS = {}`.
It is a reminder of the order of a lab file, not a lab to copy.
