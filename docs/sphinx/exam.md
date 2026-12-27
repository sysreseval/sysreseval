# Exam Administration

---

## Lifecycle at a glance

The model is **declarative**: the instructor writes a single file, `/var/lib/sre/exam.json`, and the GUI on each student PC does the rest. Two invariants make this work:

- **`exam.json` is the trigger.** Its presence puts the GUI in exam mode; its contents determine the current phase, the countdowns, and what to fire next. The instructor's only job is to create, edit, or delete this file — via `sre set-exam` and `sre del-exam`. The GUI polls it once per second and fires `pre-start-exam`, `start-exam`, `eval-exam`, and `end-exam` at the appropriate moments.
- **Every exam command is idempotent.** Each one can be re-run safely, which is what lets the GUI recover from transient failures and react to mid-exam edits. The instructor can extend the duration, add or remove a lab, or push back the end time at any point by editing `exam.json` (via `sre set-exam`); the change propagates within one second.




```
[Instructor]                          [GUI on each student PC, polling exam.json @ 1 Hz]
     │                                        │
     │  sre set-exam --labs tp1 \             │
     │    --start-after 09:00 \               │  ← exam.json appears
     │    --end-before  11:00 \               │
     │    --duration    120                   │
     │    --eval-interval 60                  │
     │                                        │
     │                            Phase: WAITING
     │                            • shows logo + countdown to 09:00
     │                            • ~60 s before start_after, sysreseval GUI fires
     │                              sre pre-start-exam (pulls images,
     │                              starts containers, writes pre_start_date)
     │                                        │
     ├── 09:00 ──────────────────────────────►│
     │                            Phase: ACTIVE
     │                            • once projects are up, sysreseval GUI fires
     │                              sre start-exam (stamps started_at)
     │                            • shows remaining-time countdown
     │                            • fires sre eval-exam every 60 s
     │                            • student works (and may run the self-evaluations
     │                              the lab allows, none by default)
     │                                        │
     ├── 11:00 (or started_at + 120 min) ────►│
     │                            Phase: ENDED
     │                            • sysreseval GUI fires sre end-exam once
     │                              (final concurrent eval + stamps ended_at)
     │                            • shows "That's All Folks"
     │                                        │
     │  sre del-exam                          │
     │  (removes exam.json, wipes projects)   │
     |  sre sheet / outline / re-eval         │  ← post-exam grading
```


**A student cannot start the exam early.** The GUI runs these commands through `sre-wrapper`, which a student may also run from a terminal. So the commands themselves look at the time, on the clock and in the time zone of the host: for a student, `sre pre-start-exam` is refused until a minute before `start_after`, and `sre start-exam` until `start_after` (see [CLI Reference](cli.md)); a refused command stops, starts and writes nothing. Root starts the labs when it wants. An exam without `--start-after` opens at once, for the commands as for the GUI.

**Nor end it early, nor touch the projects of the others.** `sre end-exam` is refused to a student until the exam is over (`end_before`, or the duration since the start). And the exam commands a student runs, by the GUI or by hand, act on that student's projects and on those root started for everybody: `pre-start-exam` never stops the project of another user of the machine, `eval-exam` and `end-exam` never evaluate it, and `eval-exam` typed in a loop evaluates a project at most once per half interval. So **a machine several people use is cleaned before an exam by root** (`sre pre-start-exam`, `sre wipe` or `sre del-exam` run as root): the GUI of the first student who logs in closes that student's own leftovers, not those of the others.

---

## Setting up an exam — `sre set-exam`

```bash
# Minimal — one lab, hard end time. No start time means "open immediately".
sre set-exam --labs s4/tp_ssh --end-before 11:00

# With some more options example
sre set-exam \
  --labs s4/tp_ssh s4/tp_dhcp:hard \
  --start-after  2026-06-15T09:00 \
  --end-before   2026-06-15T11:00 \
  --duration     90 \
  --eval-interval 30
```

In this case, each student gets 90 minutes, but every exam ends at 11:00 — even for students who start after 9:30.

Behaviour:

- **Incremental updates.** Only the options provided on the command line are written; everything else is preserved. `sre set-exam --duration 150` extends an in-progress exam without touching `labs` or `start_after`.
- **First-time requirements.** If `exam.json` does not yet exist, `--labs` is required, and so is at least one of `--end-before` / `--duration` (otherwise the exam would never end).
- **Date formats.** Both `--start-after` and `--end-before` accept full datetimes (`2026-06-01T09:00`, `2026-06-01 09:00`, `2026-06-01T09:00:00`) and time-only (`09:00`, `09:00:00`) — time-only is combined with today's date.
- **Lab validation.** Each lab name is checked against `sre list` (`get_lab_list(include_exam_only_labs=True)`); absolute paths must lie under `params.authorized_src_dir` (`/opt/sre/lab/` or `/home/admin1/`, etc..).
- **Resetting `start_after` resets state.** Changing `--start-after` clears `pre_start_date` and `started_at` so the GUI re-triggers `pre-start-exam` and `start-exam` for the new run.
- **Mis-exam edits.** Anything in `exam.json` may be changed while the exam is running; the GUI picks up changes within 1 s.
- **relative duration change**. During an exam, `--duration +X` or `--duration -X` add or substract X minutes.
- 
| Option | Effect |
|--------|--------|
| `--labs <lab[:flavor] ...>` | Authorised labs; `:flavor` selects a named `Flavor` preset (e.g. `tp1:hard`). Without it the lab starts with the flavor the `titles.json` of its directory gives it (option `"@flavors"`, see *The flavor and the attributes of a lab in its directory* in [Lab Authoring](lab-authoring.md)), else with its default flavor. A lab that names a script to adjust its parameters (`adjust_parameters`, see [Lab Authoring](lab-authoring.md#parameters-adjusted-at-the-start-of-a-project-adjust_parameters)) has it run for each exam project too, told that it is an exam: a preset named here wins over a flavor the script gives, and a script that fails starts no project of that lab. Required when creating. |
| `--start-after <dt>` | Exam opens after this moment. If omitted, the exam is considered open immediately. |
| `--end-before <dt>` | Exam closes after this moment, regardless of `started_at`. |
| `--duration <min>` | Hard cap on duration; the exam ends at `started_at + duration` *or* `end_before`, whichever fires first. Only effective once `started_at` is set. When updating an existing `exam.json` that already has a `duration` field, prefix the value with `+` or `-` to adjust the current duration (e.g. `--duration +30` adds 30 min, `--duration -15` subtracts 15 min). |
| `--eval-interval <sec>` | Automatic-eval period (default 60). |
| `--record-sessions <bool>` | Record terminal sessions (`true`/`false`/`0`/`no`). Default `true`. |

See [Exam Reference](exam-reference.md) for how the GUI drives the exam (phase computation and per-phase actions).

### From the web site

On the workstations of the pool of the [web portal](web.md), `exam.json` does not have to be written
by hand: the **Exams** page of the instructors programs an exam for chosen machines (and, in the
same exam or not, for students working through the web site). The agent of each machine writes the
file a delay before the start, updates it when the instructor grants minutes, ends or edits the
exam, and removes it a delay after the end — the students keep the end screen meanwhile, so that
extra minutes can still be granted —, stopping the exam projects of the machine without wiping it.
The terminals are recorded unless the box of the exam says otherwise (`record_sessions` of the file).
The GUI behaves exactly as described here. Do not run `sre set-exam` / `sre del-exam` on a machine
the web site manages (the file then carries a `web` key naming the exam); a file set by hand is
never touched by the web site, which reports the machine as refused. See
[On the workstations](web-configuration.md#on-the-workstations) in the configuration of the web portal.

The option of the web agent that closes the local projects of a user who logged out
(`close_local_projects_on_logout` of `agent.toml`) does nothing while `exam.json` exists, whoever
wrote it and whatever the phase of the exam, and never closes afterwards a project that was running
then: the projects of an exam are closed by `sre del-exam`, by the web site, or by hand.

### Self-evaluations during an exam

By default a student cannot run an evaluation during an exam: the Evaluation tab is hidden. A lab
file allows a limited number of them with one line:

```python
max_self_grades_in_exam = 3
```

The Evaluation tab is then shown once the exam has started, and its button says what is left:
*Start evaluation (2 of 3 left)*. After the last one the button is replaced by *No evaluation left
in this exam*; the last table of grades stays on screen.

- **The number decides alone**: `allow_self_grade` rules outside an exam only, so an exam lab may
  keep `allow_self_grade = False`.
- **What counts**: the self-evaluations of the project since the exam started. Those run before it,
  the periodic evaluations and the instructors' do not count; an evaluation that fails, or that is
  refused during the delay of the lab, is not used up. Minutes added to the exam give none back. A
  project closed and started again starts from the full number.
- **What the student sees** is what the other attributes of the lab say, as outside an exam:
  `no_mark_on_self_grade` for letters instead of grades, the scope of each grade element
  (`SELF_EVAL_SCOPE`, `EXO_EVAL_SCOPE`, `BOTH_EVAL_SCOPE`), `delay_between_self_grade` for a wait
  between two evaluations. Check them before allowing any: a self-evaluation tells the student which
  answers are right.
- **Who refuses**: `sre eval` itself, so a student gains nothing by running it from a terminal, and
  the web agent for an exam of the [web portal](web.md), where the number is counted from the start
  of the student's own clock.
- The number can be changed while the exam runs, by editing the lab file: it is read again at the
  next evaluation of the project, the periodic ones included.

`sre check` refuses a value that is not a number, and prints the number allowed.

## Monitoring an exam

Once each student machine mirrors its archives into a shared directory subtree on the instructor's machine
(see the Installation chapter), `sre watch <directory>` provides a live dashboard of the exam:

- **Remaining time and latest grade** per student.
- **Inactivity alerts** when no new archive has appeared for a student in the last X seconds — usually a sign
  that `sysreseval` crashed or the machine was shut down.
- **Evaluation-error alerts** flagging any error raised by the last eval. A well-written lab should never
  produce errors; if a command is legitimately allowed to fail, pass `allow_error=True` to `Grade.cmd()`
  so the failure is not reported.

The dashboard shows **one row per running project instance** (hostname, lab and start time), so a student
who opened the same lab twice gets two rows, each with its own grade and alerts, instead of one row whose
grade jumps between the two. A lab that was stopped and started again also keeps its old row, with an
inactivity alert, until you dismiss it (`P` key) or hide it (`S` key). To see a single row per student
and lab, the most recently started instance, run `sre watch -L <directory>` or press `L` in the dashboard.
See [CLI Reference](cli.md) for the other options and keys.

---

### Clean up after an exam

```bash
sre del-exam
```

Removes `exam.json` and wipes every running project. Archive directories are preserved.

Note: in exam mode, quitting the GUI does not stop the Docker containers (unlike normal mode), so the instructor
can keep them running afterwards — for instance to re-run a corrected version of the project if a bug surfaces during the exam.

---

## Exam-only labs

Lab names containing any substring from `params.exam_only_affix = ["_EXAM_", "_OLD_", "_DRAFT_", "_TESTS_", "_HIDDEN_"]` are hidden from `sysreseval`'s lab picker. 
This is how you keep an exam lab invisible until it appears in `exam.json`:

- `/opt/sre/lab/s4/ssh_EXAM_final.py` — hidden from listings, but allowed in `--labs`.
- `/opt/sre/lab/_DRAFT_/work_in_progress.py` — hidden in any subdirectory whose name contains a flagged affix.

`sre set-exam --labs ...` and all the commands from privileged users (`sre start...`) accept hidden labs of course.

A student does not start a hidden lab outside an exam, even with its exact name: at a workstation `sre start` (and `sre restore`, for a save file of such a lab) answers `lab '<name>' does not exist`, the line of a name that names nothing, so that the name of an exam cannot be tested beforehand; the portal refuses it too. During the exam the project is the one `sre pre-start-exam` starts (the GUI runs it for the student), and every later command on that project works as for any lab. The instructors of the host (`admin_uids` / `admin_gids` of `params.py`) start a hidden lab by its name, as root does.

---

## Post-exam workflow

### Inspect a single archive

```bash
sre cat --grades --answers /var/lib/sre/archives/20260615110000_*.zst
```

| Field option | Shows |
|--------------|-------|
| `--grades` | Per-element grades, total grade, max |
| `--answers` | Student answers (incl. login, hostname, fullname, email, exam timing) |
| `--errors` | Errors raised during grading |
| `--tests` | Raw test results per machine (large) |
| `--data` | Serialized `Data` instance for the lab |
| `--files` / `--extract-files` | List or extract files saved into the archive |
| `--json` | One JSON dict per file on stdout (script-friendly) |

### Re-grade with a corrected project file

If a grading bug surfaces during the exam, fix-it and re-grade every archive:

```bash
sre re-eval -s /opt/sre/lab/_EXAM_/ssh_corrected.py \
            -p corrected \
            -d /tmp/regraded \
            -r /home/a/results/
```

Output archives appear in `/tmp/regraded/` with the `corrected` prefix. Use `sre check-eval -s ...` first to preview the diff without writing any file.

On a site with the web front-end, add `--update-web` (as root, on the archives under their original names, on the
pool host that reported these evaluations or on a host that `[archives] update_hosts` of `web.toml` names) so that the
Archives page of the portal shows the corrected results too: see
[Re-evaluated archives](web-configuration.md#re-evaluated-archives).

This only works if the corrected project file does not require any **new** command to be run on the virtual machines:
re-evaluation replays the grading logic against the test output already stored in the archive, so a command that was never
executed during the exam (say, `ip route` on `m1`) cannot be recovered after the fact. The same goes for a file: a capture
is graded again from the copy saved in the archive, if the project saved one
([Files a re-evaluation needs](lab-authoring.md#files-a-re-evaluation-needs)). Within that limit, fixing a grading bug
post-exam is straightforward.

To preview the impact of the correction on a single archive without writing anything, use:

```bash
sre check-eval --srelab corrected_project.py archive_file
```

which prints the diff between the stored grades and the re-graded ones.

The overall grade is computed by the `Grade0.mark_exo_eval()` method, which can be overridden to rescale or cap the final mark.
For example, to multiply every mark by 1.1 and round up to the next 0.1, override `mark_exo_eval()` in the lab's `Grade` class:

```python
def mark_exo_eval(self):
    if not self._grade_list or self._total_max == 0:
        return None
    import math
    return min(
        self._maximum_mark,
        math.ceil(10 * 1.1 * self._maximum_mark * self._total_grade / self._total_max) / 10,
    )
```




### Per-student PDF reports + summary spreadsheet

To create per-student PDF reports and a grade spreadsheet:

```bash
sre outline \
  -o /tmp/summary.ods \
  -d /tmp/reports \
  -r /var/lib/sre/archives/
```

Useful options:

- `--users-file <file>` — auxiliary `LOGIN NAME EMAIL` file (whitespace- or CSV-separated, `#` for comments) that supersedes the names and emails embedded in the archives. Handy when student logins are pseudonyms.
- `--remaining-time` — include each student's remaining exam time (from `exam_time_remaining` in the archive) in the summary.
- `--no-timeline` - omit the evaluation history table from PDF reports
- `--no-parts` - do not group PDF grade rows by GradePart (flat list, no subtotals)
- `--separate-instances` - one PDF report and one ODS row per running project instance instead of one per
  student. By default a student who opened the same lab several times gets a single report: the best grade
  is taken across all instances and the evaluation history shows one table per instance, headed by its start
  time. With this option each instance gets its own report (the PDF name ends with the instance start
  timestamp) and its own row in the summary, with a `project_start` column.

### Export to a spreadsheet

To get a full sheet of all grades elements of all evaluations with per-question summary:

```bash
sre sheet -o /tmp/exam-results.ods -r /var/lib/sre/archives/
```

Each archive is one row of the lab's sheet, with a `project_start` column identifying the running project
instance it comes from; rows are sorted by login, hostname, project start and evaluation date. The
`Sessions` sheet keeps the best score per student; add `--separate-instances` to get one line per running
project instance instead, for a student who opened the same lab several times.




