# Rules of a new sre lab (shared by sre-standard-project-fr and sre-standard-project-en)

The language rule is in the SKILL.md that sent you here. Everything else is the same for both. Each rule says why,
so that a case it does not name can still be decided.

## Before writing

1. **Agree a plan with the user first** (ask them whenever there is a real choice): the parts with their points,
   the machines, the image, a new lib module, the bonuses. A lab runs to 1.5–5k lines, these choices (the image, one
   router per part, reference servers) are the user's, and changing a topology after the grading is written costs more
   than asking.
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
   at module level (the instructor flag is set per project, per thread).
9. **Points**: the total need not be 100; adding a part does not change the points of the others. Grade part and
   element titles are `no_tr("…")` English keys (they are archive keys); their human text goes in
   `description=tr(…)`, which every grade element has: without it the Evaluations tab and the reports show the
   key.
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
