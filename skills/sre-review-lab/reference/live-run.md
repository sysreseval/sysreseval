# The live run of a review on a test host

Proves live that a project gives **0 points untouched and the maximum, bonus included, after `final`**, before the
changes (a finding when it fails) and after them. The same maximum **after the `instructor()` solutions applied as
written** (step 3b), and after the last level of the hints applied as written (step 3c). Also where the facts of
the course and of the hints are checked. Only on a host the user named for it; never on
a production host they did not offer.

The mechanics are those of `skills/sre-translate-german/reference/live-check.md` (read it: host checks,
stage, ssh, unit for long runs, cleanup guarded on an empty projects directory). What differs:

1. **The host.** Ask the user what else runs there when they did not say (shared with other people, a production
   install beside the stage), and never run `sre wipe`. Look first: `hostname; who; docker ps -q | wc -l; ls -d
   /var/tmp/sre-*`. The lab's image at the lab's version must be there (`docker images | grep <image>`); never prune
   or retag an image you did not build.
2. **The stage** (on your machine, from the repository root): the committed HEAD of src / lib / sbin, the lab file of
   the working tree (as it is for the run *before*, edited for the run *after*), `live_review.py`, and a lib file
   you changed yourself with `--working`:

        venv/bin/python skills/sre-translate-german/scripts/stage.py \
            --script skills/sre-review-lab/scripts/live_review.py [--working lib/<module>.py] \
            <scratch>/stage.tgz /var/tmp/sre-run-review <lab.py>

   On the host: the commands of live-check.md step 3 with `sre-stage-review` / `sre-run-review`, and
   `sre check <lab path in the stage>` first.
3. **The run**, a background command on your machine holding the ssh session (wait for its end, without polling the
   host):

        ssh -o ServerAliveInterval=30 root@<host> 'cd /var/tmp/sre-stage-review && \
            venv/bin/python live_review.py --solve-states --mock-dir /var/tmp/sre-run-review/mock <lab under lab/>' \
            > <scratch>/live-before.jsonl 2> <scratch>/live-before.log

   Each run is a fresh project (start, state, cheat answers merged, eval up to 3 times, stop): count 1–3 minutes
   per run, more for routing labs that converge; the runs are `untouched`, `final` and one per `solve_*` state
   (`--solve-states` reads them from the staged lab file: the `info.json` of a plain project lists only the states
   a student may apply).
   Where the host has a checkout and you only need untouched / `final`, `tests/test_docker_labs.py -k <lab>` (root)
   proves the same element by element (SKILL.md step 5).
   A run longer than the ssh connection may last: a `systemd-run` unit of the host writing into the run directory
   (live-check.md). In this form it is held by the local background ssh and survives a drop of the connection (the
   unit is systemd's, `--wait` only waits for it); 8 runs of a routing lab take 6 to 7 minutes:

        ssh … 'systemd-run --wait --collect --unit sre-live-review --working-directory=/var/tmp/sre-stage-review \
            sh -c "venv/bin/python live_review.py --solve-states --mock-dir /var/tmp/sre-run-review/mock <lab> \
            > /var/tmp/sre-run-review/live.jsonl 2> /var/tmp/sre-run-review/live.log"; cat /var/tmp/sre-run-review/live.jsonl'

   A unit has no `LOGNAME`, from which sre takes the user (every start then fails with `sre: invalid username:
   ''`): `live_review.py` and `live_de.py` give `LOGNAME` / `USER` / `HOME` the account's values when they are
   missing (`sre_env()`).
   **The engine**: the stage runs the one its `params.py` names (`container_engine`, `container_engine_by_host`),
   which is the repository's setting, not the host's. To run the projects with Podman on a host where the production
   install does, in the staged `params.py`: `container_engine = "podman"`, `container_engines_allowed =
   ("kathara", "podman")`, `images_from_other_stores = True`, `podman_dir = "/var/lib/sre/podman"` (the
   host's store: the stage's own `pub/podman` has no image), `vde_switch_program =
   "/opt/sre/bin/sre-vde-switch"` (a stage has no `bin/`). Proof of the engine: `.private/origin.json` of a
   running project (`"engine": "podman"`); `sre cat --json` of an archive does not name it.
3b. **The solutions run**: the `instructor()` solutions applied **as written**,
   by hand, on a fresh project, must give the maximum with the bonuses. `final` and the solve states are Python
   written apart from the solution texts, and their form answers come from `cheat_answers`; only this run proves
   that what the teacher reads works.
   - **Start**: `live_review.py --solutions-start --out /var/tmp/sre-run-review <lab>` (ssh as in step 3, a
     few seconds). It starts a fresh project with `sre start -p --instructor-mode`: no state is applied, so there
     is no `cheat.json`. From the project's `info.json` (which holds the solutions computed for this instance), it
     writes three files of mode 600 into `--out`:
     - `solutions-<stem>.md`: the course's instructor notes, then each question with its type, hash, fields
       (regex / select values), its public text and its solution, in the lab's default language (`--lang` for
       another);
     - `solutions-<stem>.sh`: a skeleton. The `x <machine> <command…>` helper runs `sre exec` and prints the
       command and its status. There is no `set -e`. It has one comment per question;
     - `solutions-<stem>-answers.json`: `{hash: {field: ""}}` per form, `{hash: ""}` per text question.

     The JSON line names the project (and `questions_without_solution`, a lead for rank 3). The project is left
     running.
   - **Write** the script and the answers on your machine: `scp` the three files into `W`, then fill the copies. One
     `x` line per step of the text, under the comment of its question. A pipe, a redirection or a heredoc goes
     inside `sh -c '…'`. `sleep N` goes on a line of its own where the text says to wait.
   - **How a solution is applied:**
     - The instance's rendered text, in the questions' order (the order a student follows), on the machine each
       step names.
     - Commands in code blocks are typed as they are. A context the text sets is kept: "in `vtysh` after
       `configure terminal` (then `end` and `write`)" becomes `x a0_r3 vtysh -c 'configure terminal' -c 'router
       ospf' -c '…' -c end -c write`.
     - A step given in prose ("add the line … to `/etc/…`", "restart the service") gets the most direct command.
       A step done interactively in the text (an editor, a password prompt, an interactive client) gets its
       non-interactive equivalent (the file written whole, `printf … | passwd`). Each such translation gets a
       comment `# prose: …` above its line.
     - **Nothing the text lacks is added**: nothing from the solve state, from the course, or from what you know.
       A missing step, a wrong value or an order that fails is a finding, never something to fix in the run. A
       second run with the fix, labelled as such in the report, may show that the fix reaches the maximum. A
       second run is a new project with new drawn values (addresses, names, passwords): take them from its own
       `.md` and change them in the script before running it (the question hashes stay the same).
     - The solution's observation commands (`show …`, `ping`, `dig`, `nft list …`) are run too. Their output is
       compared in the log with what the text claims ("`r3` sees `r1` and `r2` in `Full`"). A claim the output
       contradicts is a finding of rank 2 (SKILL.md step 6).
     - The form answers come **from the solution text only**, never from `cheat_answers` or the lab code: a
       select by one of its values (or its label), a checkbox `true` / `false`. **Choose the value by the label the
       answer line quotes** (the form line `label>>>value` of the question's text), never by what the value's
       name suggests: in bridge.py the answer "seulement la requête ARP" is the value `nothing`, and
       `requests_only` is another option. A field whose value the text does
       not give stays `""` and is a finding of rank 3 (missing solution).
   - **Apply**: `scp` the two files back into the run directory, then run the script by path, as root, its output
     in a log (no code on stdin):

         ssh … 'sh /var/tmp/sre-run-review/solutions-<stem>.sh <project> > /var/tmp/sre-run-review/solutions-<stem>.log 2>&1; \
             cat /var/tmp/sre-run-review/solutions-<stem>.log'

     Read the log: a status other than 0 where the text expects success, and every observation compared with its
     claim. A long script (a routing lab, minutes of `sleep`) goes through a local background command, as in
     step 3, or a `systemd-run --wait --collect` unit of the host: the skeleton exports `LOGNAME` / `USER` /
     `HOME` when they are missing.
   - **Evaluate**: `live_review.py --solutions-eval <project> --answers
     /var/tmp/sre-run-review/solutions-<stem>-answers.json <lab>`. It refuses a project holding a cheat file. It
     merges the answers (a form's fields JSON-encoded as `question_form()` encodes cheat answers, the `""` left
     out), evaluates up to 3 times with the verdict of `final` (routing converges), prints one JSON line with
     `run: "solutions"` and stops the project. `--keep` leaves it running, to look at a machine before
     `sre stop <project>`. There is never a capture: `--mock-dir` is refused, and the mock data still comes from
     the states.
   - **Time**: one project (1–3 minutes) plus the time to write the script, about one `x` line per command of the
     solutions.
   - The `.md` also lists the hints of each question, by level, apart from the solution: they are read (their
     facts join step 6), never applied in this run.
3c. **The hints run**, for a lab whose last level of hints gives configuration lines (rule 18 of the new-lab
   rules): a student who follows the hints must get the points. The same two calls
   with `--hints`, on another fresh project:
   - `live_review.py --solutions-start --hints --out /var/tmp/sre-run-review <lab>` writes `hints-<stem>.md`,
     `.sh` and `-answers.json`: each question with its hints by level, the last one marked *(apply this level)*,
     its solution only for the answers of its form (a hint never gives them), and the solution to apply for a
     question that has no hint (the JSON line lists them in `questions_without_hints`, a finding when the lab
     should have them).
   - The script is written as in 3b, but **from the last level of the hints alone**: its lines, the values it
     gives, the checks of level 2 when level 3 relies on them; nothing from the solution or the solve state. The
     form answers come from the solutions, as in 3b.
   - `live_review.py --solutions-eval <project> --hints --answers /var/tmp/sre-run-review/hints-<stem>-answers.json
     <lab>`: the run `hints`, expected at the maximum with the bonuses.
   - Below the maximum: each element of `details` names a hint that does not lead to the work (a line missing, a
     value wrong, a step only the solution gives): a finding of rank 2, fixed in the hint text, then a second run.
     The messages and behaviours the level-2 texts state are compared with the log, as the observations of 3b.
   - Time: one more project and its script, often shorter than the solutions' (no observation commands).
4. **Reading.** One JSON line per run: `ok` (true / false / null when a solve state names no part), `verdict`,
   `details` (elements scoring on `untouched`, below their maximum otherwise), `parts` (points per part).
   `untouched` and `final` must be `ok`; a solve state that is not is a finding (the part depends on another, or
   its state misses something). An element below its maximum after 3 evaluations: read why (`sre cat --tests` of
   the archive in the run directory) before calling it a lab defect.
   The **solutions** run must be `ok` too. When it is not and `final` was:
   - match each element of `details` to its question (the solution's "Évaluation :" line names the elements), and
     compare the solution text with the `_solve_partN` code of its part;
   - the solution is wrong or misses a step: rank 2. If the solution is right but the grading accepts only the way
     the state does it (another right configuration fails), the grading is too narrow: rank 1;
   - when `final` fails too, the defect is in the lab or the grading first; the solutions run then says nothing
     more.
   The **hints** run likewise (step 3c): `ok`, or each element below its maximum read against the last level of
   the hints of its question.
5. **Mock data.** `--mock-dir` wrote `<run dir>/mock/<lab stem>/<run>.json` in the format the lab tests replay
   (data, outputs, the answers by question hash only, total). Bring them back only when the user chose the replay
   tests: `scp 'root@<host>:/var/tmp/sre-run-review/mock/<stem>/*.json' tests/mock_data/<stem>/`,
   read them, and write the tests on the model of `TestReplay` in `tests/lab/test_mariadb_lab.py` (untouched
   `(0, 0)`, final = maximum, final without the forms losing only the answers).
6. **Facts of the course**, in throwaway containers of the lab's image on the same host, apart from the projects:
   `docker run --rm --network none --name sre-review-<x> <image>:<version> sh -c '…'`; for two machines a
   throwaway network (`docker network create sre-review-<x>`, removed after). Note each fact with the versions
   (`sysreseval/base13:1.38, nftables 1.1.3, kernel 6.12`); facts worth keeping go into the docstrings of
   `lib/<module>.py`.
7. **Cleanup**: live-check.md step 6 with the `-review` names, plus `docker network rm` of yours.
   - A solutions or hints project still running (a failure between the two calls, `--keep`) gets `sre stop
     <project>` before the guarded `rm`, which needs an empty projects directory.
   - The `solutions-<stem>.*` and `hints-<stem>.*` files and their logs go away with the run directory; remove
     their copies in `W` too.

   Tell the user what was left.
