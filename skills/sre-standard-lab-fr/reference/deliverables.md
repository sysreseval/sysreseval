# What a new lab comes with, and how it is checked

Recent examples of a full delivery: mariadb (b0cbf7e), web-hosting (47541bf), mqtt (d825a9f): `git show --stat`
lists their files.

## Files

- **The lab**: `lab/sre/_DRAFT_misc/<lab>.py` unless the user says otherwise. Its module docstring (in English)
  says what it teaches, its machines, its parts with their points, what the states do and how each part is
  graded.
- **`titles.json` of its directory**: the title line written **by hand**, in the group of its topic (under its
  `"@subtitle <slug>"`, roughly from the basics to the advanced labs), `{en, fr}` (keys sorted) when the lab has
  both, the same text as the module's `title`. Add the lab to `"@weights"` and `"@languages"` with the values
  `src/SRE/command/make_titles.py` computes (`_weight_of_module()`, `_languages_of_module()`), not by a whole
  `sre make-titles` of the directory: it would append the lab to the last group and rewrite titles written by hand
  (`docs/sphinx/lab-authoring.md`, *The list of labs*).
- **A new lib module**: `lib/<module>.py`, its tests `tests/test_<module>.py`, and its section in
  `docs/sphinx/lab-authoring.md` (*<Subject> helpers (from `/opt/sre/lib/<module>.py`)*).
- **An image change**: `images/<name>/Dockerfile`, its `VERSION_<name>` in `images/Makefile`, the same value in
  `docker_image_versions` of `src/SRE/params.py` (rule 13 of `reference/rules.md`). Building and pushing the image is
  left to the user: say so in the report.
- **The facts measured live** (a default, an error message, a timing that the course or the grading relies on), with
  the versions: in the docstrings of `lib/<module>.py` or of the lab, where the next author reads them.

## Tests

- **`tests/lab/test_<lab>_lab.py`**, on the model of `tests/lab/test_mariadb_lab.py` (fixtures `lab`, `data`,
  `ns`; helpers `_state_ops()`, `_simulate()` (the multi-pass `grade()` of `run_tests()`), `_totals()`, `_lost()`):
  - the data: round trip, the constraints of the draws over a few hundred instances, and two instances that
    differ in the values a student configures or types (rule 16 of `reference/rules.md`);
  - the files and commands of `initial` and of each state;
  - the parts and their points (`POINTS`), the bonus parts, `(0, 0)` on an untouched project;
  - every form has its `final` cheat answers; every question has its own fixed hash;
  - **each part alone gives its points, everything but it gives the total minus its points**;
  - the course holds no value of the instance (compared with a second instance);
  - the hints (rule 18 of `reference/rules.md`), on the model of the end of `tests/lab/test_dhcp_lab.py`: the
    levels `[1, 2, 3]` of each question of a part in every language, each text with its label; a student who took
    N levels is shown those only (`keep_fragments(text, instructor=False, hints=N)`); no hint gives a value of the
    `final` cheat answers that the question does not show without its hints; no form field in a hint; the
    references to the course resolved; and the hints free: the grade with every level taken (entries of
    `SRE.hints.entry(hash, level)` put in `grade._hints` before `grade()`, as `load_hints()` does) equals the grade
    with none;
  - once live outputs exist: the replay of `tests/mock_data/<lab>/` (`untouched.json`, `final.json`, a
    `variants.json` with other or wrong solutions), and `final` without the forms losing only the answers.
- **The shared tests of the directory** must pass: `tests/lab/test_draft_misc_translations.py` (French first) or
  `tests/lab/test_draft_misc_english_first.py` (English first); `tests/test_make_titles.py`,
  `tests/test_lab_list.py`, `tests/test_strip_instructor.py`.
- Run with `venv/bin/python -m pytest -q -p no:cacheprovider <files>`, or `make test FILE=lab/test_<lab>_lab.py`.

## Offline checks (no Docker)

`venv/bin/python skills/sre-review-lab/scripts/audit.py <lab>` runs most of them (build, states,
multi-pass `grade()`, cheat answers, hashes, solutions, the hints, a second instance, rendering, the AST traps,
translations): a new lab should come out with no `error` and no `warn` but the missing live captures. Its area
`hints` checks rule 18: the levels, a question without hints, a hint shown to nobody, a value of a form given
away, a field in a hint, the cost (the grade run with every level taken against none).

- **Build and grade**: import the lab as `srelab` with `src` and `lib` on `sys.path` and `SRE.args` set,
  `Data.compute_pre_generate(None)` → `Data.generate()` → `compute_post_generate()`, `NetScheme(data,
  running_lab_name=params.get_running_lab_name(...))`, every state, then the multi-pass `grade()` with synthetic
  outputs (an "everything open" output leaves exactly the "must be blocked" elements at 0).
- **Render every text**: the course and every question title and description, resolved
  (`SRE.informations.resolve_informations()` / `resolve_text()`), through
  `SRE.instructor_text.markdown_to_html(text, show_instructor=False/True)`, in every language: no ``` left, no
  `@@` marker, no `{'` or unfilled `{name}`, the words of the source in order. Instructor texts appear only with
  the marker `params.instructor_mode_marker_filename(name)`; the hints with `hints=None` (every level), as the
  instructor view draws them (`audit.py --html` writes them in the instructor pages).
- `venv/bin/python src/tools/check_sre_translations.py <lab>`: `ok`.
- `sbin/strip-instructor --full <lab> <scratch file>`: no call left, the stripped file builds.
- `grep` the lab for French identifiers outside `tr(` (rule 3).

## Live checks (when the user offers a test host)

Only on a host the user names for it. Ask what else runs there, and never run `sre wipe` nor prune images: projects of
other people may be running. Then, for the lab:
`sre check <lab>` → `sre start` → `sre state <project> final` → merge the cheat answers
(`SRE.answers`: `consume_cheat_file(params.cheat_filename(name))`, then
`save_answers(path, merge_cheat(load_answers(path), cheat), atomic=True, mode=0o644)` with
`path = params.answers_filename(name)`) → `sre eval` → `sre stop`. Expected: an
untouched project = **0** points and 0 bonus, `final` = **the maximum with the bonuses**, each `solve_partN` alone =
its part. `skills/sre-review-lab/scripts/live_review.py` does all of it (one fresh project per run, the
verdicts, `--mock-dir` writing the captures): `skills/sre-review-lab/reference/live-run.md`. Record the
outputs of the evaluations as `tests/mock_data/<lab>/*.json` for the replay tests. Write down
what was measured live (*Files* above).

Then **the solutions run**: on a fresh project, apply every `instructor()` solution by hand exactly as you wrote it,
and fill the forms from the solutions alone. The evaluation must give the maximum with the bonuses. The procedure is
`skills/sre-review-lab/reference/live-run.md` step 3b (`live_review.py --solutions-start` / `--solutions-eval`). A
solution that misses a step the solve state does, or a form value it does not state, is fixed in the solution text,
never covered in the run; then run it again.

Then **the hints run**, when the last level of the hints gives configuration lines (rule 18): on another fresh
project, do the work of each part from the last level of its hints exactly as written, and nothing else; fill the
forms from the solutions (a hint never gives a form value). The evaluation must give the maximum with the bonuses.
The procedure is `skills/sre-review-lab/reference/live-run.md` step 3c (`live_review.py --solutions-start --hints`
/ `--solutions-eval --hints`). An element below its maximum is a hint to complete or correct, then run it again.
The facts the level-2 texts state (a message, a behaviour) are measured on the way.

## Report

The parts and their points, what each instance draws and each dropdown kept with its reason (rules 16–17), the
hints (levels per part, free or the cost the user chose: rule 18), the files written, the tests and their results
with numbers, what was checked live (untouched, `final`, each solve state, the solutions as written, the hints run)
and on which host, what was not checked (an image to build and push, a host not offered), the choices the user may
want to revisit. Nothing is committed.
