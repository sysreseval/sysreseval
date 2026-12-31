# What to read and judge in an existing lab

`audit.py` finds what a script can see. This list is what only a reading finds. Answer each question for the
area the user asked about (all of them when they said "review the lab"), and write every "no" as a finding with
its place (section number, question number, grade element) and, when the fix touches what is stored, its cost from
`reference/change-costs.md`.

The rules of a lab and the traps already met are those of the new-lab skill, read them first:
`skills/sre-standard-lab-fr/reference/rules.md` (rules 1–19) and `…/pitfalls.md`. A rule broken by an
older lab is a gap to propose with its cost, not a defect to fix silently.

## Before reading

- Which image and versions does the lab run on (`sre_docker_image(...)`, `images/Makefile`, the facts measured
  live in the lib docstrings)? Every claim about a tool is judged against those versions, not against what you remember.
- What do the docstrings of the lab and of its lib modules, and the notes of the checkout if any, say: known
  doubts, facts measured live, what was left undone?
- `git log --format='%h %ad %s' --date=short -- <lab>`: the last changes and what the user asked then.

## The course (`self.informations`)

- Is every statement true for the image's versions: command syntax, option names, default values, the exact
  output and error messages quoted (curl 8.14 says "Could not connect to server", not "Couldn't connect…")?
  List every claim you cannot confirm from the facts already measured: they are checked live or reported as unverified.
- Is it the same text for every instance (audit: two instances compared)? Are the example values outside every
  range `Data.generate()` draws from (rule 4)?
- Does its order follow the questions, so that a student reading up to the section a question cites knows what it
  needs? Is a section no question uses marked "(pour aller plus loin)" / "(going further)" in the title and the
  table of contents, as in nftables-filter1/2?
- Does each command come with its generic form before the example (`nft add rule <famille> <table> <chaîne>
  <critères…> <verdict>`, then an instance)?
- Comprehensive but concise: a missing notion a question needs? A long passage nobody needs?
- Numbered with `info_toc()` / `info_subtitle()` / `@@sec@@`, references by `@@ref:tag@@`, never a number written
  by hand (a section moved renumbers everything: check every "section N" in the questions)?
- Does it render: tables, nested lists, code blocks (audit renders them; read the HTML of one long section once)?

## The session question (rule 5)

- Is the first question a `question_dummy` with what is specific to this instance (machine table, addresses,
  names, passwords, drawn values) and how the lab is run? Is none of that in the course?
- Does its `instructor()` note tell the teacher what the states do and what the grading reads?

## Each question

- Can a student answer it from the course, the session question and the machines alone? Is the wording
  unambiguous (one expected answer, the unit, the format of a field: `[0-9]+` for a number)?
- Does its solution (`instructor()`) exist in every language of the lab, computed for this instance, and is it
  right? Run the solution's commands in your head against the image's versions: the doubtful ones join the list of
  claims to try in throwaway containers (`live-run.md` step 6). Reading is only the first pass: the solutions run
  (`live-run.md` step 3b) applies every solution as written to a fresh project. Does the text give every step
  (nothing left to guess from the solve state) and every form value?
- For a form: does each field's regex accept every right answer (spaces, case, `10.0.0.1` vs `10.0.0.1/24`)? Does
  the grading compare the answer the way the question asks for it?
- For a dropdown (pitfalls.md, *Dropdowns start on a placeholder*): the core shows a placeholder of value `''`
  first, so no option of the lab may have the value `''` (an explicit "choose…" option written in an older lab
  goes), and the grading compares with the right value, never `!=` / `not in` a wrong one. The audit's area
  `forms` reports both: an `error` for an option of value `''` or a form saved untouched that scores more than no
  answer, a `warn` for an element scoring with blank forms whatever the tests answer (read its grading).
- Is each question of the best kind it can be (rule 17)? Work done on a machine and graded on the machine first,
  then a typed answer. Each dropdown is a finding with what could replace it: the configuration, or the typed value
  (a number, a code word the work reveals) that would show the same understanding.
- Are two questions incompatible (doing one undoes the other)? A student who does everything gets the maximum.

## Hints (rule 18)

The audit's area `hints` counts them (questions, levels, free or the cost) and finds the gaps a script can see. A
lab without hints: propose them as a finding of rank 5, every question of a part with three free levels, with its
cost (`reference/change-costs.md`: free for the stored answers); the user chooses. The existing hints are always
read:

- Does each question after the session question have its three levels, each with its label: 1 where to read (a
  section by `@@ref:tag@@`, the file, the command), 2 the method, the checks and the pitfalls, 3 the key lines
  with the values of the instance? After a group of form fields, a level-1 text saying where to read each value?
- Is each hint true for the image's versions (a quoted message, a default, an option)? Its facts join the claims
  checked live (step 4 of SKILL.md).
- Does a hint give a value a form asks for, or a code word the work must reveal (the audit finds an exact value
  of the `final` cheat answers; read for the near misses: the value in another form, the line that shows it)?
- Is the last level enough to do the part (the hints run, `live-run.md` step 3c), and still less than the
  solution?
- Free (no `hint_penalties`, no `hints_used()`, no `set_hints_text()`)? A cost is the user's choice, and is
  **declared**: `hint_penalties` and `hints=` on the grade elements of the question (rule 18), so that the student
  reads it beside the button and the reports show it. The audit lists what every level costs on each element
  (self / exo), warns on a cost computed by hand with `hints_used()` (nobody is shown it; a cost on an element
  read only on the machines shows only as a look: read the grading), on a hint that costs twice, and on
  `hint_penalties` that no element takes. Does each element of a costly question name it (`sre check`: *the hints
  of N question(s) are free while others cost*)? Is the list as long as the levels of the question?
- A lab that wrote the sentence shown beside the button (`hint_messages`, `hint_messages=` on a question): does
  each message name the cost with a placeholder (`{penalty}`, `{cost}`), never with a number typed by hand? Read
  the lines `beside the hint button of …` of `sre check` (what a student reads before each level, the
  placeholders filled) and its notes: a `{penalty}` that no single number tells, a name between braces that is
  no placeholder, messages of the lab while no hint costs anything.
- The same levels in every language, the labels translated (`**Indice N.**` / `**Hint N.**` / `**Hinweis N.**`)?
- After the task, before the `instructor()` solution, side by side with it, never nested (pitfalls: *hint()*)?

## The grading (`grade()`)

- Does each grade element test what its description says, and only that? Could a wrong configuration pass (a
  `ping` that succeeds by another path, a `grep` matching a comment), or a right one fail (an output format of
  another version, a timing: routing converging, a service starting)?
- Compute, don't guess: where a verdict rests on arithmetic over the drawn values (a tolerance on a delay, a TTL
  through a loop of another length, a count), write a short scratch script over the ranges `Data.generate()` draws
  from and give the share of instances a wrong configuration passes (10–20 % in one lab).
- Polarity: an element "X is blocked" scores when the probe fails. Does it also need a positive probe of its own
  part, so that an untouched project does not score it (audit lists the elements scoring when every test fails)?
- Independence (rule 6): does each part's grading depend only on what that part configures? A probe whose path
  crosses another part's device, a part reading a file another part writes?
- Every test registered on every pass (no `and` / `or` / conditional around a test: audit flags them), with
  `allow_error=True` where failing is expected?
- Points: do they match the effort and the description? Are bonuses parts of their own with `bonus=True`?

## The states (rule 7)

- Does `initial` set up everything each part needs (reference servers, files), so that no part depends on
  another?
- Is there one `solve_partN` per part, applying that part only, with the cheat answers of its forms? Does `final`
  apply them all and give the maximum, bonuses included?
- The required live proof: untouched = 0, `final` = maximum, each `solve_*` = its own part (SKILL.md step 5).

## Translations

- Is every language of the lab complete (audit, `check_sre_translations`), and does each translation say the same
  thing (read a sample of the course and two questions side by side)? Same values, same commands, same numbers?
- Dropdowns as `English label>>>French option`, import-time `tr()` with their inline translations, per-language
  values from a helper of the lab (pitfalls)?

## Conformance with the current rules (older labs)

- English identifiers outside `tr()` (rule 3; audit lists names that look French)?
- Values drawn per instance (rule 16): is what a student configures or types the same in every instance while the
  subject allows drawing it (addresses, names, ports, secrets)?
- Grade titles in `no_tr()` with a `description=tr(…)` (rule 9)? Question `hash=` (rule 10)? Hints (rule 18,
  above)?
- `grade()` only registering (rule 11)? Helpers that belong in `lib/` (rule 12)?
- `lab_version` there, a text `"<major>.<minor>"` (rule 19; the audit's area `version`)?
- Each gap is a proposal with its cost (`reference/change-costs.md`): renaming a grade title or a `Data` field is
  not free on a lab students have used.

## Tests and deliverables

- Is there a lab test (`tests/lab/test_<lab>_lab.py`) covering the data, the states, the parts, each part alone,
  the course compared with a second instance? Do its tests still pass before you change anything?
- Is there a replay of live captures (`tests/mock_data/<lab>/untouched.json`, `final.json`), so the 0 / maximum
  stays proven after the next change?
- Module docstring (parts, points, states, grading), `titles.json` title line, `@weights`, `@languages` right?
