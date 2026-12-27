# Exam Reference

## `exam.json` — single source of truth

Lives at `/var/lib/sre/exam.json` (`params.sre_pub_dir + "/" + params.exam_json_name`). The same file must exist on every student PC — distribute via NFS, rsync, or any deployment mechanism. All field names are exposed as `params.exam_*` constants; never hard-code them.

| Field | Constant | Type | Meaning |
|-------|----------|------|---------|
| `labs` | `params.exam_labs` | `[[lab, flavor\|null], ...]` | Authorised labs + optional flavor preset (required) |
| `start_after` | `params.exam_start_after` | ISO datetime | Exam opens after this moment |
| `end_before` | `params.exam_end_before` | ISO datetime | Exam closes before this moment |
| `duration` | `params.exam_duration` | int (min) | Max duration; default `params.default_exam_duration = 90` |
| `eval_interval` | `params.exam_eval_interval` | int (s) | Auto-eval period; default `params.default_eval_interval_during_exams = 60` |
| `record_sessions` | `params.exam_record_sessions` | bool | Record terminal sessions; default `true` |
| `pre_start_date` | `params.exam_pre_start_date` | list[ISO] | Written by `pre-start-exam`; one entry per call |
| `started_at` | `params.exam_started_at` | ISO datetime | Written by `start-exam` |
| `ended_at` | `params.exam_ended_at` | ISO datetime | Written by `end-exam` |

| `web` | `params.exam_web` | object | Only in a file the web agent wrote for an exam of the web site: `id`, `title`, `rev` (the revision of the definition), `origin` (the portal); see [Exams](web-configuration.md#exams) in the configuration of the web portal |

The first six are set by the instructor (via `sre set-exam`, or the Exams page of the web site, whose agents write the file); the next three are runtime state markers.

`labs` format: each entry is a two-element list `[lab_cli_arg, flavor_or_null]`, where `lab_cli_arg` is what `sre start` would receive (e.g. `s4/tp_ssh`) and the second element is the name of a `Flavor` preset or `null`:

```json
"labs": [["s4/tp_ssh", null], ["s4/tp_dhcp", "hard"]]
```

Legacy plain-string entries are still accepted on read; always unpack via `params.parse_lab_entry(entry)`.

## GUI exam logic

Each student GUI reads `exam.json` every second (`_update_exam_state`) and runs the same logic — there is no coordinator. The phase is computed from `exam.json` content alone (`_compute_exam_phase`):

- **Waiting** — `start_after` set, `now < start_after`, `started_at` not set.
- **Ended** — `end_before` set and `now ≥ end_before`, **or** `started_at` set and `now ≥ started_at + duration` (duration defaults to `params.default_exam_duration = 90`). The duration check fires only when `started_at` is set — without it, the exam was never formally started.
- Otherwise: **Active**.

`real_starting_time` (drives the countdown) = `started_at` if set, else `start_after` if set, else GUI process start time.

| Phase | Preconditions | Actions |
|-------|--------------|---------|
| Waiting | — | Show SRE logo + countdown to `start_after`. Once `now ≥ start_after − params.max_duration_between_exam_pre_start_and_start` (60 s) **and** `pre_start_date` is absent, fire `sre pre-start-exam` once (stops the student's projects that are not of the exam, and those of root: with `check_project_owner`, never the project of another user; starts the exam labs the student does not run yet; appends to `pre_start_date`). |
| Active | Exam containers up — one running project per lab in `labs`, no others (`_projects_ready`) | Fire `sre start-exam` once (stamps `started_at`; calls `pre-start-exam` internally if `pre_start_date` is missing). Show tabs + countdown. Every `eval_interval` s, fire `sre eval-exam` (skipped if previous still running). If `labs` changes, re-fire `sre pre-start-exam`. |
| Ended | — | Fire `sre end-exam` once (stamps `ended_at`, runs a final concurrent eval of the student's projects with `save-records --force`). Show "That's All Folks" until the instructor runs `sre del-exam`. |

**The commands follow the same clock.** In user mode `sre pre-start-exam` and `sre start-exam` refuse a call the GUI would not make at that moment (`utils.exam_start_refusal()`): before `start_after − 60 s` for the first, before `start_after` for the second; never once `started_at` is there, nor for a file without `start_after`; `pre-start-exam` is also served as soon as `pre_start_date` holds a date, which is when the GUI may run it again for a change of `labs`. Both sides read a time the same way (local without an offset, an offset obeyed), and `sre` takes the time zone of the host on the student path, whatever `TZ` says. A session whose `TZ` names another zone than the host's makes the GUI count in that zone: its early calls are then refused, and it does not try again by itself.

`sre end-exam` follows it too (`utils.exam_end_refusal()`): in user mode it is refused unless the phase above is *Ended*, that is while the exam waits for its start, and then until `end_before` has come or `duration` minutes have passed since `started_at` (90 when the file has no duration that can be read; a file without `started_at` has no such end). A recorded `ended_at` decides nothing: minutes granted after the end make the exam run again, and the command is closed again.

**Who writes the file.** `set-exam`, the three commands of the GUI and the web agent each take the lock `exam.json.lock` (beside the file; mode 0600, the `sre` user's), read the file and replace it by a rename (`SRE/exam_file.py`): no reader sees half a file, a failed write leaves the file of before, and no time recorded by one writer is lost by another. The file is never rewritten in place.

## Commands

See [CLI Reference](cli.md) for `set-exam`, `del-exam`, `pre-start-exam`, `start-exam`, `eval-exam`, `end-exam`, `save-records`, `watch`, `cat`, `check-eval`, `re-eval`, `sheet`, `outline`.
