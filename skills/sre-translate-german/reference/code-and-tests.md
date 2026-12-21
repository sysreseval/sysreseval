# Code, titles, tests and notes around a German translation

## What does not change (and the one thing to check)

- **Question hashes**: computed from the default language only (in the releases after 0.19.0), so the answers of today
  stay attached. **But an unpinned question also has a `legacy_hash`** (every language of its text), under which
  `eval` / `re-eval` / `check-eval` find the answers of the archives written up to 0.19.0: adding `de` changes it.
  Every question of `_DRAFT_misc` has a pinned `hash=` (no legacy hash: unaffected); the published labs of `lab/sre`
  had 40 unpinned questions out of 41. The snapshot records `legacy_hash`, so `compare.py` reports it. Ask the user
  (see *Unpinned questions* below).
- **Grade element and part keys**: `_tt_hash_str(title)` covers every language of the title. Most labs title them
  with `no_tr()`; `de_tool.py hints` lists those titled with `tr()` (`title=tr("connexion_sur_m1_avec_mdp")`,
  `title=tr("config_perenne_de_{m}_erreurs").format(m=m)`: `lab/sre/ssh.py` and `static_routing.py`). Such an
  element changes its key in the archive summaries of `sre outline` / `sre sheet` / the web reports once its title
  has `de`: archives from before and after would split its column. Default: `merge --skip-grade-titles` keeps them
  out of `_TRANSLATIONS['de']` (re-runnable: a plain `merge` would put them back); the German user then reads the
  English title, which the evaluation table shows only when the description is empty; `check_sre_translations.py`
  lists them as MISSING [de]. Tell the user; a full dict is their choice.
- Weights, maxima, the French / English texts: `snapshot.py` + `compare.py`.

## Unpinned questions: the legacy hash

**Ask the user before using the pin tool, every time**: nothing below runs, and no `hash=`
is written or changed, until the user has answered for this batch; a choice made for earlier labs does not carry
over, and agents never run it. Count first (a snapshot of the committed labs, `legacy_hash` not null; step 2 for the
questions that cannot be pinned), then put the choices with what each one loses: a core change (the legacy hash over
fr + en only), accepting the loss of the old archives' answers, or pinning the former hash.

For `lab/sre` the choice was **pinning** (`pin-question-hashes --hash former`): the archives up to 0.19.0
stay readable, the answers stored since 0.19.1 under the default-language hash detach (and a running project of the
lab loses its typed answers at its next evaluation: deploy when none runs). Procedure, once the user said so:

1. The former values come from the **committed** French + English text (the legacy hash of a file that already has
   German is useless): copy `git show HEAD:<lab>` into a scratch tree (with links to `src`, `lib`, `tests`, `venv`)
   and run `sbin/pin-question-hashes --hash former --keep-variable <copies>` there.
2. **Which questions may be pinned**: the tool's check runs its draws in one process, so it misses a text that
   depends on the project instance (wireshark: the path of the shared directory holds the project's name) or on
   values drawn once per process (dns1). Build the committed copies with `snapshot.py --seed N` for 4–5 seeds (each
   in its own process; also a different temporary path): a question whose hash or legacy hash moves must stay
   unpinned, unless it is a `question_dummy` (no answer stored: a pin is harmless).
3. `venv/bin/python S/scripts/transplant_hashes.py <pinned copy> <translated lab> [--skip "<title>"]...` carries each
   `hash=` into the translated file (calls matched by order and title, inserted with the pin tool's `hash_edit`);
   `--skip` the forms of step 2 that the tool pinned anyway.
4. Check: a fresh snapshot of the translated labs against the committed one: every pinned question has
   `hash` = the former value and no legacy hash, every unpinned one keeps its `hash` (its legacy hash moved: its
   answers of up to 0.19.0 are lost, say so). A lab test that asserted a `legacy_hash` now asserts the pinned
   `question_hash` (`tests/lab/test_mtu_lab.py`).

## Import-time `tr()`

`_TRANSLATIONS` is at the end of most lab files, so a `tr()` evaluated at import time (module `title`, every
`@sre_state(description=tr(…))`, class bodies) cannot see it and carries its translations inline. `de_tool.py inline`
adds `de=` equal to the dict entry (aligned under the first argument) and skips the calls placed after the dict. A
`tr(f"…", en=…)` of a computed text, at any time, needs `de=` by hand.

## Per-language code (`de_tool.py hints` lists the candidate lines)

| Seen in | Pattern | German |
|---|---|---|
| isis, bgp-*, ospfv3, redistribution | `for lang, colon in (('fr', " :"), ('en', ":"))` | add `('de', ":")` |
| anycast | `colon = ":" if lang == 'en' else " :"` | `" :" if lang == 'fr' else ":"` |
| isis, anycast, bgp-scaling | `site_rows = {'fr': …, 'en': …}` / `for lang in ('fr', 'en')` | add `'de'` (a `sites_de` table when the rows are written per language) |
| isis, anycast | dropdown options built in code, `causes = {'fr': "…>>>area|…", 'en': …}` | add `'de'` with **the same `>>>values`** |
| multicast | `second_address = {'fr': "(2e adresse …)", 'en': "(2nd address …)"}` | `'de': "(2. Adresse …)"` |
| anycast | `health_script(lang)`: a comment per language in a file shown in the solution | a dict by language; `_solution_texts()` took `solution_en` → now a solution or a function of the language |
| any | `TranslatedText({'fr': …, 'en': …})` built by hand | add `'de'` |

Pitfalls: `_by_language(text, x={'fr': …, 'en': …})` raises `KeyError: 'de'` as soon as `text` has German;
`TranslatedText.__add__` fills a language one operand lacks with that operand's **first** language (the source),
so a German text concatenated with a piece without `'de'` shows French / English there without any error (the
offline build of the shared test catches most; `compare.py` catches a whole text left in another language).
Per-language values follow German usage: no space before a colon (like English), decimal comma (like French).

## `titles.json`

`de_tool.py titles <lab>` adds the German title (from the module's `title = tr(…, de=…)`) to the lab's entry of
the `titles.json` of its directory (keys sorted: `de`, `en`, `fr`) and the code `de` to its `"@languages"` list
(default language first, then by code: what `sre make-titles` computes; `tests/test_make_titles.py`
`TestShippedLanguages` fails on a stale list). Not done by the tool:

- the **subtitle** heading the lab's group in a manual order (`"@subtitle <slug>": {"en": …, "fr": …}`): add `"de"`
  by hand when the whole group is translated (the Routing group has `"de": "Routing"`); a German user falls back to
  English for the others;
- a plain `sre make-titles` would also recompute `@weights` / `@engines` and may replace a title written by hand:
  not needed for a translation (where the `sre` account does not exist, `src/sre.py` answers `illegal userid`:
  call `make_titles` from a script as the tests do, if ever needed).

## Tests to update (the coordinator does the shared ones before spawning agents)

- **French-first labs of `_DRAFT_misc`**: add the file name to `GERMAN_LABS` in
  `tests/lab/test_draft_misc_translations.py`. The language set is strict (`{'en', 'de'}` for those, `{'en'}`
  otherwise), every check runs per (lab, language) pair, and a German text equal to an English sentence fails.
- **English-first labs of `_DRAFT_misc`** (`make_tr('en')`, French in `_TRANSLATIONS['fr']`):
  `tests/lab/test_draft_misc_english_first.py` asserts `set(translations) <= {'fr'}` in `test_french_entries`. For
  the first such lab in German: allow `'de'` for the labs of a `GERMAN_LABS` tuple there, and give German the checks
  French has (`test_french_is_complete`, `test_texts_read_in_french`), parametrised by language as the French-first
  file is (`LANGUAGE_PAIRS`).
- **Labs with their own tests** (`grep -rln "_TRANSLATIONS) ==" tests`; e.g. `tests/lab/test_<lab>_lab.py`,
  `tests/test_<lab>_lab.py` for the published labs of `lab/sre`): the language-set assertion gains `'de'`, plus German
  spot checks next to the English ones; strip-instructor tests count the German entries of the instructor texts too.
- The published labs of `lab/sre/*.py` have no shared markup test: `de_tool.py check` (per entry) and
  `snapshot.py` / `compare.py` are their guard; their `titles.json` is `lab/sre/titles.json`.
- **A lab with hints** (`hint()`): a test that counts the labels of the hints per language (`HINT_LABELS` of
  `tests/lab/test_dhcp_lab.py`) gets `'de': 'Hinweis'`. A hint left without its German shows its source text
  in the German page, like any entry (`check_sre_translations` says MISSING).
- Always: `tests/test_make_titles.py`, `tests/test_lab_list.py`, `tests/test_strip_instructor.py`,
  `src/tools/check_sre_translations.py <lab>` (says `['en', 'de'] languages`, no MISSING / VANISHED).

## Docstrings

A lab module docstring that names its languages ("Texts are French with their English in `_TRANSLATIONS`"):
"English and German". A term choice that was new goes into the glossary of `reference/translator-rules.md`.

## Commit (only when the user asks)

`git commit -F <msg> -- <your files>` is enough when every change in those files is yours; never push unless asked.
When someone else has uncommitted changes in the same checkout, and in a file you changed too (often `titles.json` or
a shared test), build the commit from a private index, never with `git add` on the shared one:

1. `BASE=$(git rev-parse HEAD)`; `GIT_INDEX_FILE=<scratch>/index git read-tree $BASE`; `git add` of the files that
   are wholly yours (the labs, their test files) under that index.
2. For a mixed file (`git diff -- <file>` shows hunks you did not write: another lab's title in
   `titles.json`, a change to a shared test): build the blob from `git show $BASE:<file>` **plus your edits**
   (re-run `de_tool.py titles` / your test edit script on that copy), `git hash-object -w`, `git update-index
   --cacheinfo 100644,<blob>,<file>`.
3. `NEW=$(git commit-tree $(git write-tree) -p $BASE -F <msg>)`; check the object: `git diff --stat $BASE $NEW`,
   the `-` lines of every file are yours, `git archive $NEW | tar -x -C <scratch>/export` and run the tests there.
4. In one command: `test -z "$(git diff --cached --name-only)" && git update-ref "$(git symbolic-ref HEAD)" $NEW $BASE
   && git reset -q -- <your files>` (fails if someone committed meanwhile: rebuild on the new HEAD).
