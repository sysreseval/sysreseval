# Traps already met when writing a lab

Each one cost a live run or a wrong report before being understood. Check the lab against this list before the
offline checks of `reference/deliverables.md`.

## grade()

- **Short-circuit hides registrations.** `a = ping(x) and ping(y)`, `or`, a conditional expression or an early
  `return` around `self.test()` / `eval_ping()` / a lib helper: on the first pass the results are placeholders, so
  the second test is never registered, never run, and its element never reaches its maximum. Call every test
  unconditionally into variables, then combine (`all([...])` on a list).
- **A test expected to fail without `allow_error=True`** records an error in the archive for every untouched
  project.
- **An element that scores on an untouched project.** Gate it behind the part's own positive probe, never behind
  another part.

## Texts

- **`TranslatedText.format()` with a `tr()` argument** inserts the dict repr (`{'fr': '…'}`): nothing fails, the
  text is wrong. Format with plain values; write one full `tr()` sentence per case, or concatenate with `+`.
- **Markdown** (`SRE.instructor_text.markdown_to_html`, python-markdown with `fenced_code` + `tables`):
  - a fence indented inside a list item is not recognised (backticks shown, the list broken): write the code as an
    8-space indented block with a blank line before and after, or move the fence after the list;
  - inline code holding `</x` (`` `… </dev/null` ``) swallows the rest of the paragraph: write `< /dev/null`;
  - a fence at column 0 between two list items restarts the numbering;
  - in a `question_form`, the description and the text before the first field are one chunk: a description ending
    with a list merges with the `- label : @@{field}@@` lines. End the description with a paragraph
    (`**Questions.**`).
- **An example number of the course inside a range `Data.generate()` draws from** makes the course test flaky (a
  course example `64999` against an AS drawn in 64600–64999). Use documentation values (64496–64511,
  192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) outside the draws.
- **A `tr()` run at import time** (the title, `@sre_state(description=…)`, a Flavor form) without its inline
  translation (`en=` / `fr=`) stays untranslated: `_TRANSLATIONS` is defined at the end of the file.
- **French dropdown options**: the English text is `English label>>>French option`, so the stored value, the
  grading, the cheat answers and the archives do not change with the language.
- **Dropdowns start on a placeholder**. A dropdown is the last resort (rule 17 of `reference/rules.md`); when one
  stays: a form saves all its fields as soon as one
  changes, so an untouched dropdown used to be stored with its first option, often the right one. The core now
  puts *Veuillez choisir la bonne réponse* / *Please choose the correct answer* / *Bitte wählen Sie die richtige
  Antwort* (`params.form_choice_placeholder`, in the language of the form shown), of value `''`, first in every
  dropdown of a `question_form` (Qt GUI and web; not the Flavor forms). So: never write a placeholder option
  yourself, never give any option the value `''` (the core then adds none); grade a dropdown by equality with the
  right value (`_norm(q.get("x")) == "right"`), never by ruling a wrong one out (`!= "wrong"`, `not in`), which
  scores for a blank answer too; give nothing to an empty field. The order of the options no longer gives
  anything away; keep it natural. `audit.py` area `forms` checks it (an option of value `''`, a form saved
  untouched that scores).
- **Grade part / element title in `tr()`**: it is an archive key, and a new language changes it. Use `no_tr()`.

## instructor()

- Called at module level: the flag is cleared before a lab is imported, so the text is always empty.
- A variable read only inside `instructor(...)`: `sbin/strip-instructor` warns and leaves its definition in the
  stripped file. Compute the value inline in the `.format()` arguments, or wrap the variable at its assignment
  (`verdict = instructor(tr("…"))`). The warnings about `_solve_*` helpers and `*_answers` dicts under `--full`
  are expected.

## hint()

- **No nesting.** A hint given to `instructor()` becomes instructor text, and an `instructor()` text inside a hint
  is dropped from it (in every mode): write the calls side by side, `… + hint(a) + instructor(b)`.
- **`.format()` inside the call**: `hint(tr("…").format(net=…), level=3)`; the braces of a configuration block in
  a formatted hint are doubled (`subnet {net} netmask {mask} {{ … }}`).
- **A hint that is a block starts with a blank line**: a text that begins with `\n` after a text that ends with
  one (the triple-quoted `tr("""\n**Indice 1.** …\n""")` of `dhcp.py`); without it the hint continues the paragraph
  before. A fence inside a hint is at column 0, as anywhere.
- **Levels 1, 2, 3 without a gap** on each question: a level 3 without a level 2 makes `sre check` fail. Several
  texts may share a level (the level-1 text after a group of form fields).
- **`has_instructor()` is true for a hint too** (the same marks). The instructor texts alone:
  `keep_fragments(text, instructor=True, hints=0)`; what a student who took N levels reads:
  `keep_fragments(text, instructor=False, hints=N)`; `strip_instructor()` removes both kinds.
- **A test that searches the student's text** (no value of the instance, no answer given away) strips the hints
  first, and then searches the hints on their own: no value that a form asks for, unless the question shows it
  without its hints (`test_no_hint_gives_a_value_of_the_forms` of `tests/lab/test_dhcp_lab.py`).

## Machines

- **FRR on `netdev13`: write `/etc/frr/vtysh.conf` = `service integrated-vtysh-config\n` in `initial`** (owner
  `frr:frrvty`, 0o640), next to `daemons` and `frr.conf`, as every FRR lab does (`FRR_VTYSH_CONF` of `ospf.py`,
  `bgp.py`, `isis.py`, `rip.py`…). The image ships `no service integrated-vtysh-config`; without the file, `write
  memory` saves `zebra.conf` / `ospfd.conf`… that FRR ignores at start when `frr.conf` exists. A course saying
  "`write` saves `/etc/frr/frr.conf`" would then be wrong, and a `save()` that runs `write memory` would lose the
  students' work at the restore.

## Checking

- **From the CLI, the final state lacks the form points** unless `answers/cheat.json` is merged first (the GUI
  and the web agent merge it; `sre state` only writes it): latency.py read 48 / 100 instead of 100 / 100.
- **A lab test that searches a text for a random value** fails by coincidence (1 in 20 to 1 in 400 runs). Prove
  that "the course holds no value of the instance" by comparing with a second instance whose values all differ;
  search only for fixed strings; a secret by whole value, never `in`. Run the text tests on a few hundred fresh
  instances before calling them done.
- **Pinning detaches recorded answers**: a test replaying `tests/mock_data/<lab>/*.zst` breaks when the hashes of
  its lab change. Ask before any pin (rule 10 of `reference/rules.md`).
