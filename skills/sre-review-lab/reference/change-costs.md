# What a change costs in a lab that already exists

A running project has `.private/srelab` → a **symlink to the lab file** (`start.py`), and each `sre eval`,
`sre state`, `sre connect` reloads its `data.json` into the `Data` of the **current** file and runs the current
`grade()`. So an edited lab acts on every project already running from it at its next operation, once the
change has reached the production install (`/opt/sre`; nothing reaches the students before). The archives of past
evaluations are re-graded by the new file only through `sre re-eval` / `sre check-eval`, but every report (`sre
sheet`, `sre outline`, the Archives page) sets old and new archives side by side.

Give each proposal of the review its line from this table. A change with a cost is still often worth it: the user
decides, knowing the cost.

| Change | What it does to running projects and archives | The safe way |
|---|---|---|
| Text of a question **with** `hash=` (any language) | Nothing: the answers are found under the fixed hash. | Free. |
| Default-language text (title or description, instructor texts excepted) of a question **without** `hash=` | Its hash moves: the answers of running projects and of the archives no longer reach it (`_stored_answer` tries the hash, then `legacy_hash`, both moved). A running project shows the question empty. | Pin it first, with the user's OK (rule 10), then edit: `sbin/pin-question-hashes --hash current` (the default) keeps the answers stored since 0.20 under today's hash, `--hash former` those of the archives up to 0.19.0 (every language); never a question whose text holds drawn values (its hash differs per project: `audit.py` lists them). |
| A translation of a question without `hash=` | `question_hash` (default language only) stays; `legacy_hash` (every language) moves: archives written up to 0.19.0 lose that question's answers on re-evaluation. | Same as above, or accept it (for `lab/sre`, the questions were pinned with `former`). |
| Adding `hash=` to a question, or a new question (which needs one) | A new key: no stored answer under it. | Ask, every time (rule 10); a new question of an existing lab is not a "new lab". |
| Removing a question | Its answers are lost for the grading; the archives keep them. | Say which. |
| Hints added, reworded or removed (`hint()`, rule 18) | Nothing for the answers: the hash of a question ignores its hints. A running project gets the button at its next evaluation or state (`info.json` written again); the archives written from then on carry the key `hints`, and `sre sheet` / `outline` get a hints column. A level removed after students took it: `hints_used()` never counts more than the levels the description has now. | Free while the hints are free. |
| The hints made to cost points (`hint_penalties` and `hints=` on the grade elements; by hand with `hints_used()` in an older lab) | Running projects and re-graded archives lose points for hints taken while they were free; an archive without the key `hints` (written before the hints) re-grades with none. The grade of an element stays the grade obtained: the archives written from then on carry `hint_penalty` on the elements concerned (an sre older than the key cannot read them), the totals and marks are after the hints, the evaluation table and the reports get the columns *Hints* and *Final grade*. A running project shows the cost beside the button after its next evaluation or state. | The user's choice, with its amounts; between two terms on a published lab. |
| A cost computed by hand (`hints_used()`) replaced by a declared one | The same points when the amounts are kept, but they leave the grade of the element (which goes back to the grade obtained) for its `hint_penalty`: `sre check-eval` on older archives shows every such element moving, the totals unchanged. `set_hints_text()` removed with it: no confirmation before a hint any more. | With the user; compare the totals with `sre check-eval`. |
| `no_hints = True` | A running project loses the button at its next evaluation or state; the log of the hints taken is kept, and the attribute removed brings them back, counted again. | Free; for an exam built on the lab or a variant of it. |
| A grade **element or part title** (rename, `tr()` → `no_tr()`, a typo fixed) | It is the archive key (`_tt_hash_str` of the title): reports over old and new archives show two rows, `check-eval` compares nothing for it. `tr()` → `no_tr()` moves the key too (`{fr, en}` → `{en}`). | Change the `description`, not the title. Rename only when the user accepts the break. |
| `max_grade`, `bonus=`, the points of a part | Re-evaluated archives and running projects get new totals and marks; an exam in progress changes its scale. | Never while the lab is in an exam (`exam.json` of the hosts, the web exams); tell the user the new maximum. |
| A **`Data` field** renamed or removed | `Data0.from_dict` calls `cls(**decoded)`: every running project of the lab fails at its next eval / state / connect (`TypeError`), so do `sre restore` of its `.sre` saves and `sre re-eval` of its archives (`data_json`). | Keep the field (unused), add the new one beside it. |
| A **`Data` field** added | Without a default: the same `TypeError`. With a default: running projects get the default, never a drawn value: the grading must accept it. | A default, or a value derived in `compute_pre_generate` / `compute_post_generate` (not stored in `data.json`: docs *lab-authoring.md*). |
| A draw range changed | Running projects keep their values. | Free; check the course examples stay outside the new range (rule 4). |
| A fixed value made drawn per instance (rule 16) | As *A `Data` field added*: with the old fixed value as its default, running projects keep that value and go on working. | Free with that default; the texts that wrote the value read it from `Data`; the course examples stay outside the new range (rule 4). |
| A dropdown replaced by a configuration or a typed answer (rule 17) | The answers of the old question no longer count (the archives keep them); the new question needs its own `hash=`; new test commands leave older archives on their placeholders (*A test command added*); a machine added reaches new projects only; a renamed grade element gives two rows in the reports. | Ask before the new `hash=` (rule 10). Often worth it on a draft lab; on a published one, between two terms. |
| A machine or network added / removed | Running projects have the old containers: a test on a new machine fails there. | Say it applies to new projects only. |
| A state renamed or removed | `answers/cheat.json` is keyed by state; `info.json` of a running project keeps the old list until rewritten. `initial` cannot be renamed. | Free for `solve_*`; keep `initial`, `final`. |
| A new `solve_partN` state | Nothing for students (`user_allowed=False`). | Free. |
| The lab file renamed or moved | The symlinks of running projects break; the lab name is in the project and archive names, the portal's lab costs, `titles.json` (title line, `@weights`, `@languages`), the tests. | Only when the user asks. |
| The image changed | A new version above every version in use (rule 13); the image must be built and pushed before the lab works. | Say so in the report. |
| A test command added or changed (its command string or its timeout) | `sre re-eval` / `check-eval` load the archived outputs, keyed by `(command, timeout)`, and run `grade()`: an older archive has no output for it, so the test keeps its placeholder (`default_value`, `default_code`: `''` and 0 unless given) and its element may score or not, for nothing. | Prefer gating an element on tests that exist already; else say that older archives re-grade that element on the placeholder. |
| The grading logic | Re-evaluated archives may get other grades. | When archives exist (the user's, or `tests/mock_data/<lab>/*.zst`): `sre check-eval -s <new lab> <archives>` on a test host shows the differences; replay tests show them offline. |

## The version of the lab (`lab_version`)

Every change of a lab file raises its `lab_version` (rule 19 of `rules.md`), one step per piece of work, counted from
the last commit of the file (`git show HEAD:<lab> | grep ^lab_version`). One question decides which number: **can the
archives of before still be re-evaluated with the new file** (`sre re-eval -s <new lab>` ends, and finds in the archive
the answers and the outputs its grading needs)?

**No: the major number** (`"1.4"` → `"2.0"`). One of these is enough:

- a `Data` field renamed or removed, or added without a default (`TypeError` on every archive);
- a question whose answers are no longer found: its hash moved (the text of a question without `hash=`, a `hash=` added
  that is not the hash its answers are stored under), or its `legacy_hash` when the lab has archives up to 0.19.0;
- a new graded question, a bonus included, or a dropdown replaced by another question: no archive holds its answer;
- a graded element that reads a test command the archives do not hold: a new one, or one whose string or timeout
  changed (also when a helper of `lib/` builds it), a machine added and graded, a file newly kept by
  `save_in_archive()`;
- something else expected for the same work (a value, a path or a name written in the lab file, not in `Data`): right
  work of before is graded as wrong.

**Yes: the minor number** (`"1.0"` → `"1.1"`). Everything else: texts of questions with `hash=`, the course, solutions,
hints and their cost, translations, states, descriptions, a `Data` field with a default the grading accepts, a draw
range, a question or an element removed, the points, a grade title renamed, the logic of `grade()` over the outputs and
answers already stored (re-evaluating the archives is what such a fix is for), a command that no element reads, the
module attributes, the image. The grades may move: that is no reason for a major step.

In doubt, try it: `sre check-eval -s <new lab> <archives of before>` on a test host, or the replay tests of the lab.
An error, or an element that drops because its output or its answer is missing, means the major number.

- A lab without `lab_version` (older than the rule) gets `"1.0"` with the change. A whole number (`3`) counts as
  `"3.0"`; for any other label, ask the user.
- A change of `lib/` alone does not touch the versions of the labs that use it (each archive records the id of every
  library file). When it changes a test command, name in the report the labs whose archives no longer re-evaluate: their
  versions are the user's choice.

**Published labs** (`lab/sre/*.py` outside `_DRAFT_`): students use them now. Ask the user when the change should
reach production (not during an exam, perhaps between two terms), and prefer the free column. **Draft labs**
(`_DRAFT_misc`): the same mechanics, fewer projects at stake.
