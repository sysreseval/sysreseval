# Rules of a new sre lab (shared by sre-standard-lab-fr and sre-standard-lab-en)

The language rule is in the SKILL.md that sent you here. Everything else is the same for both. Each rule says why,
so that a case it does not name can still be decided.

## Before writing

1. **Agree a plan with the user first** (ask them whenever there is a real choice): the parts with their points
   (their sum is free, not a target of 100: rule 9), the machines, the image, a new lib module, the bonuses, what
   each instance draws (rule 16), how each question is graded: on the machines, a typed answer, any dropdown kept
   with its reason (rule 17), and the hints (rule 18: three free levels per part unless the user wants otherwise). A
   lab runs to 1.5–5k lines, these choices (the image, one router per part, reference servers) are the user's, and
   changing a topology after the grading is written costs more than asking.
2. **Read the sources, not the oldest labs.**
   - API: `docs/sphinx/lab-authoring.md` (classes, states, questions, cheat answers, bonus, hashes, instructor
     texts, numbered sections) and `docs/sphinx/translations.md` (`tr()`, `_TRANSLATIONS`).
   - The subject: for every lib module the lab may use, its *… helpers* section in `docs/sphinx/lab-authoring.md`,
     the docstrings of `lib/<module>.py` (many hold facts measured on running containers), and a lab that
     imports it (`grep -rl "from <module> import" lab/sre`).
   - The notes the checkout may hold for AI assistants (project instructions, notes per subject): they are not in
     the repository.
   - The layout: `reference/skeleton.py` (beside this file), then a recent lab of the same language (named in the
     SKILL.md). Older labs (`tls.py`, `tcp.py`, `mail1.py`, `openvpn.py`, `lab/sre/dhcp.py`…) still use French
     identifiers (`serveur1`, `sonde`): do not copy them. A lab that git ignores is private: read it only when the
     user names it.

## The lab file

3. **English for every name outside `tr()`**: machines, networks, states, `Data` fields, grade parts and elements,
   files and paths, DNS names, comments, docstrings (`resolver`, not `resolveur`). Why: a lab is
   translated later without renaming anything.
4. **The Informations tab** (`self.informations`, built in `NetScheme.__init__`): a comprehensive but concise course
   on the subject. Numbered sections with `info_toc()` and `info_subtitle(tr("…"), tag="…")` (or
   `### @@sec@@ Sub-title` inside a `tr()` block), a reference to a section with `@@ref:tag@@`, never a number
   written by hand. The course is **generic**: the same text for every instance (lab tests compare it with a
   second instance), and an example number stays outside every range `Data.generate()` draws from.
5. **The first question is a `question_dummy` for this session**: what is specific to it (the machine table,
   addresses, names, passwords, the values drawn) and how the lab is run, with an `instructor()` note for the
   teacher (what the states do, what the grading reads). Never in the course, and the course holds no summary of
   the questions. Why: the course is shared knowledge and stays valid for every instance; the session sheet is not.
6. **Independent parts**: a student who finishes a part gets all its points, whatever the other parts are (untouched,
   half done, wrong); when that cannot be guaranteed, add machines to separate the parts. How it is applied: one
   device under configuration per part; what a part needs from another theme is **given** at start (a reference
   server, a file loaded by `initial`, as in the AAA lab), never asked in another part; what is given is never the
   answer of another part: a machine students can open does not start with the configuration another part asks them to
   write (`nft list ruleset` or the file shows it, ready to copy), so a part moved to its own machine starts it empty
   and is written to stand alone, and a reference the grader needs stays on hidden machines (in nftables-filter1, m4
   starts empty rather than with the firewall of questions 1–9); the probes of a part never rely on another part for
   their path. Bonuses are parts of their own (`add_grade_element(..., bonus=True)`).
7. **States**: `initial`; one `solve_partN` (and `solve_bonus…`) per part, `user_allowed=False`, each applying
   that part only; `final`, which applies them all and gives **the maximum, bonuses included**. The grade part a
   solve state fills is named after it: `solve_partN` → `add_grade_part(no_tr("partN"), …)`, `solve_bonus_x` →
   `no_tr("bonus_x")`; `live_review.py` pairs the two by name, and with other part keys it cannot tell what the
   state should fill (it evaluates once, before routing has converged, and proves nothing). Form answers come
   from `cheat_answers={"final": answers, "solve_partN": answers}` on each `question_form`. No two questions may
   be incompatible: a student who does everything gets the maximum. Every state but `initial` has a
   `description=tr(…)` with its inline translation: the States menu shows it (the shared tests check that a
   description is translated, not that it exists).
8. **Solutions**: every question ends with its solution in `instructor()`, computed for the values of the
   instance, in every language of the lab. Call `instructor()` only from `NetScheme.__init__` or `grade()`, never
   at module level (the instructor flag is set per project, per thread). The hints come before it (rule 18): they
   lead to the solution, they are not it.
9. **Points: the total does not have to be 100.** It is whatever the parts add up to: 68, 87, 115, 168, any number.
   Never aim at 100: no part re-weighted, no question added, dropped, split or merged to reach it. Give each element
   the points its work is worth beside the other elements of the lab, then add them up. Why: the mark is scaled to
   `maximum_mark` (20 by default) whatever the total, so a round total brings nothing, and forcing one distorts the
   weight of the parts. Adding a part raises the total and does not change the points of the others. Bonuses come on
   top of the total. Grade part and element titles are `no_tr("…")` English keys (they are archive keys); their
   human text goes in `description=tr(…)`, which every grade element has: without it the Evaluations tab and the
   reports show the key.
10. **Question hashes**: write `hash="<16 hex>"` on every `question_text`, `question_form` and `question_dummy` of
    a **new** lab as you write it, a fresh random value each (`secrets.token_hex(8)`), unique in the lab. No need
    to ask: no answer is stored yet. Why: with a fixed hash, a change of wording or a new translation does not
    detach the answers of running projects and archives. An older lab may carry 64-hex values (computed hashes
    pinned with `--hash current` / `former`): they are fixed hashes too, not a gap. **Anything else asks the user
    first, every time**:
    running `sbin/pin-question-hashes`, adding or changing a `hash=` in an existing lab. A pin decides which
    stored answers stay attached to their question.
11. **`grade()` only registers**: tests through `self.test()` and the lib helpers, questions, grade elements. It
    runs once per step plus once more; results are placeholders on the first pass (see `reference/pitfalls.md`).

## The values of an instance and the kind of questions

Numbered after the others, so that the references to rules 1–15 (the review skill, `audit.py`) stay valid.

16. **Each student their own values, where the subject allows.** `Data.generate()` draws what the student
    configures, types or looks for: networks, prefixes and next hops (a static routing lab), AS numbers, VLAN ids,
    ports, user and host names, passwords, the content of a file to process, a code word hidden on a machine. Why:
    each student works on a different project, a neighbour's configuration or answer does not fit, and the grader
    compares with the values of this instance. How:
    - the helpers of `lib/ips.py` (`random_ipv4networks`, `random_ipv4s`, `random_ipv6networks`, `random_ipv6s`,
      `random_ips_from_topology`, `random_mac_address`), `random_password` of `lib/utils.py`, `random` / `secrets`
      for names and words (`linux-shell.py`: `hidden_token`, `token_word`);
    - fair draws: the same work for everybody, no draw makes a question trivial or impossible (a value equal to a
      default, two networks that overlap, a pool on a fixed address, a value equal to an example of the course:
      rule 4);
    - the values are shown in the session question (rule 5), never in the course; the solutions, the solve states
      and the cheat answers are computed from them; a question keeps its fixed `hash=` (rule 10) though its text
      differs from one instance to the next;
    - what stays fixed is fixed by the subject (a standard port, the path of a configuration file, the names of the
      machines), not for convenience; the plan says what is drawn and what is not.
17. **Configuration first, typed answers next, menus last.**
    - The best question has the student do something on a machine: write a configuration, start and enable a
      daemon, add a route, create an account, repair a service. The grading reads the machine or, better, probes
      what it does (a client served, a route followed, a login refused).
    - When the understanding cannot show on a machine: a `question_form` with a typed answer that cannot be
      guessed: a number (a count, a size, a delay, a TTL), an address, a name, a code word or secret pass phrase
      that only the work reveals (drawn per instance, rule 16; put by `initial` where only the task reaches it:
      behind the rule to write, in the database to query, in the capture to decode; compared by whole value). An
      observation (a loop, an error message, a failure) becomes a guided step of the text without points, or asks
      for a value that only the observation gives.
    - A dropdown of a few choices is the last resort: a third or a quarter of its points by chance, and it tests
      recognition, not the work. Avoid it, or keep few: only where the set of answers is closed and nothing on a
      machine or typed can show the same; the plan names each one and why. When one stays, the dropdown rules of
      `reference/pitfalls.md` apply.
    - Why: a dropdown can be guessed and tests recall, a configuration proves the work and the grader can read it.
      Examples: `static_routing2.py` (no form, every point read on the machines), `awk1.py` (the student's program
      run on hidden inputs), `linux-shell.py` (code words found on the machine).

## Hints

Numbered after the others too.

18. **Free hints, three levels, on every question of a part.** `hint(text, level=N)` (from `SRE.lib_sre`) marks a
    text of a question's description as a hint: the student asks for it with a button of the Questions tab, one
    level at a time, and an untaken level is never written where the student can read it. API:
    `docs/sphinx/lab-authoring.md` (*Hints — `hint()`*); the model is `lab/sre/dhcp.py`, the first lab with hints.
    Why: a stuck student moves on alone, one step at a time, without losing points, and each archive tells the
    instructor which hints were taken.
    - **Where**: every question after the session question (rule 5), the bonuses included, in its description,
      after the task and before the `instructor()` solution, the calls side by side:
      `tr(task) + hint(tr(…)) + hint(tr(…), level=2) + hint(tr(…).format(…), level=3) + instructor(…)`.
    - **Three levels**, each text starting with its label `**Indice N.**` / `**Hint N.**` / `**Hinweis N.**`:
      1. where to read: the sections of the course (`@@ref:tag@@`, never a number by hand), the files, the manual
         page;
      2. the method, the checks and the pitfalls: how to test the configuration, the message of a usual mistake as
         the tool prints it, the step students forget;
      3. the key configuration lines with the values of the instance (formatted from `Data`): enough to do the
         part, less than the solution (which also says why, and gives the form answers).
      After each group of form fields, one more level-1 text: where to read each value (the file, the command, the
      line), **never the value**, nor a code word the work must reveal (rule 17), or the form is free.
    - **Free**: no `hint_penalties`, no `self.hints_used()` in `grade()` and no `set_hints_text()`; a free hint
      then shows at once, without a confirmation, and the Evaluation tab says only *Hints taken: N of M*. A cost
      only when the user asks for one in the plan, and then **declared**, never computed by hand in `grade()`:
      the lab attribute `hint_penalties` (one value per level, the whole penalty once that level is taken:
      `["20%", "35%", "50%"]` of the grade obtained, or points `[0.5, 1]`; `{"self": […], "exo": […]}` when the
      self-evaluations cost differently) and `hints="<hash>"` on each grade element of the question
      (`hint_penalties=` on one element for a cost of its own). The student then reads the cost beside the
      button before each level, the Evaluation tab and the reports show the penalty and the final grade, no
      element goes below 0, and `sre check` lists what each level costs. The amounts are the user's (ask them
      with the plan: percentages or points, the same for self-evaluations or not). `hint_penalties_by_order =
      True` (an element takes the questions just before it) only when the user asks for it: naming the question
      survives a reordering. No `set_hints_text()` for a cost alone (it adds a confirmation before each hint):
      only when the user wants one. API: `docs/sphinx/lab-authoring.md`, *The cost of the hints*.
      The sentence beside the button is the one `sre` writes from that cost, unless the user wants their own
      words: then `hint_messages` (a lab attribute: one text for every level, or one per level) and
      `hint_messages=` on a question that has a cost of its own, the amount always written with a placeholder
      (`{penalty}`: `40%`; `{cost}`: the words of `sre`; `{penalty_now}` / `{now}`, `{level}`, `{levels}`),
      **never typed**: a number typed in a message is wrong the day the penalties change, in the lab file or for
      one directory (`titles.json`). `sre check` prints what a student reads before each level. API: *The words
      beside the hint button*.
    - **True**: a hint states facts (a message, a default, an option), checked live like the course; the hints run
      (`reference/deliverables.md`) proves that the last level is enough to do each part.
    - A hint holds no form field and no `@@sec@@` marker; a hint in a title, the course, a state or a grade
      description is shown to nobody (`sre check` and `audit.py` note it). The hash of a question ignores its
      hints.

## The version of the lab

Numbered after the others too.

19. **`lab_version = "1.0"` in a new lab**, on the line after the `title` statement: a text, `"<major>.<minor>"`
    (never the number `1.0`: `sre check` refuses it). It stays `"1.0"` while the lab is being written, until its
    first commit. Then **every change of the lab file raises it**:
    - the **minor** number for a change after which the archives of before can still be re-evaluated with the new
      file (`"1.0"` → `"1.1"`, `"1.9"` → `"1.10"`): a text, a hint, a translation, a solution, a state, points, the
      logic of `grade()` over the outputs already stored;
    - the **major** number, the minor back to 0 (`"1.4"` → `"2.0"`), whenever they **cannot**: `sre re-eval` fails
      on them, or no longer finds in them what the grading needs (a `Data` field renamed, a question whose hash
      moved, a new graded question, another test command). The list, change by change:
      `skills/sre-review-lab/reference/change-costs.md`, *The version of the lab*.

    One step per piece of work (what makes one commit), not per edit; one breaking change among ten makes it a major
    step. Why: each archive records the version that graded it, so the version alone tells which archives the present
    file can re-evaluate: those of its own major number. API: `docs/sphinx/lab-authoring.md`, *Which code graded an
    evaluation*.

## Libraries and images

12. **Reuse `lib/` first.** A new helper of the subject (parser, probe, state writer, hidden service) goes in
    `lib/<module>.py` with its unit tests in `tests/test_<module>.py`, whatever the lab. A text feature that
    only makes sense with the core (like `tr()`, `instructor()`, `info_subtitle()`) goes in `src/SRE/`,
    re-exported by `SRE.lib_sre`; say so before creating a lib file.
13. **The image**: ask the user, with the size of the packages. First see whether a role image fits (`netdev13`,
    `identity13`, `devops13`, `monitoring13`, `web13`, `scan13`, `nsm13`, `proxy13`…: `images/`); a subject with
    daemons of its own and a few hundred MB leans to a dedicated image on `init13`. A changed image gets its own
    version (`VERSION_<image>` in `images/Makefile`) above every version in use (`VERSION` and every
    `VERSION_*`, not only its own last one), and the same value in `docker_image_versions` of
    `src/SRE/params.py`. Write the image name in full (`sre_docker_image("netdev13")`) so that
    `sre preload-images` finds it.

## Working in the checkout

14. **Don't commit** until the user asks; then only your files.
15. **The checkout may hold someone else's work**: `git status --short` first; touch only your own files; in
    `titles.json` and the shared tests of `tests/lab/`, edit only your lab's lines.
