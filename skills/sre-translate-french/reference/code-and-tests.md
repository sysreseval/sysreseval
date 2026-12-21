# Code, titles, tests and docstrings around the French of an English-first lab

`G` = `skills/sre-translate-german/scripts`, always with `--lang fr`.

## What does not change (and what to check)

- **Question hashes**: computed from the default language only (English here; in the releases after 0.19.0), so
  French moves no `question_hash`. An English-first lab has a `hash=` on every question (random, written when the
  lab was made: `sre-standard-lab-en`). A question **without** `hash=` also has a `legacy_hash` over every
  language, which French changes (it finds the answers of archives written up to 0.19.0): `compare.py` reports it;
  then ask the user, with the numbers, before anything (`skills/sre-translate-german/reference/code-and-tests.md`
  *Unpinned questions*: the choices and the procedure). Never the pin tool without the user's answer for this batch.
- **Grade element and part keys**: `_tt_hash_str(title)` covers every language. Most labs title them with `no_tr()`;
  `de_tool.py hints --lang fr` lists those titled with `tr()`. Default: `merge --skip-grade-titles` keeps them out
  of `_TRANSLATIONS['fr']` (archive keys and report columns unchanged; a French user reads the English title, shown
  only when the description is empty; `check_sre_translations.py` lists them as MISSING [fr], and the shared test's
  `test_french_is_complete` fails on them: tell the user, who chooses between the full dict and an exception in that
  test).
- The English texts, weights, maxima: `snapshot.py` + `compare.py --lang fr`.

## Import-time `tr()`

`_TRANSLATIONS` is at the end of the file, so a `tr()` evaluated at import time (module `title`, every
`@sre_state(description=tr(…))`, class bodies) cannot see it and carries its French inline. `de_tool.py inline
--lang fr` adds `fr=` equal to the dict entry (aligned under the first argument) and skips the calls placed after the
dict; `test_french_entries` of the shared test checks each `fr=` equal to its entry. After a new `merge` that
changed one of those entries, `inline` reports `ERROR: line N: fr= differs from _TRANSLATIONS['fr']`: edit that
`fr=` by hand. A `tr(f"…")` of a computed text, at any time, needs `fr=` by hand, with the same placeholders.

## Per-language code (`de_tool.py hints --lang fr` lists the candidate lines)

`sre-standard-lab-en` asks every per-language value to come from a small helper of the lab, and the English-first
labs of `lab/sre/_DRAFT_misc` have little or none. When there is some:

| Pattern | French |
|---|---|
| a dict `{'en': …}`, a `lang == 'en'` branch, `for lang in ('en',)` | add `'fr'` |
| a colon written after a name in a built line (`"`r1`:"`) | `" :"` in French, as the French-first labs: `for lang, colon in (('en', ":"), ('fr', " :"))` |
| a number with decimals written into a text | the decimal comma in French |
| dropdown options built in code | the French labels with **the same `>>>values`** |
| `TranslatedText({'en': …})` built by hand | add `'fr'` |
| a comment per language in a file shown in a solution | a dict by language |

Pitfalls: `_by_language(text, x={'en': …})` raises `KeyError: 'fr'` as soon as `text` has French;
`TranslatedText.__add__` fills a language one operand lacks with that operand's **first** language (English), so a
French text concatenated with a piece without `'fr'` shows English there without any error (the shared test's
offline build catches a whole text left in English, `check` warns on English words in an entry, neither catches a
piece).

## `titles.json`

`de_tool.py titles <lab> --lang fr` puts the French title (from the module's `title = tr(…, fr=…)`) in the lab's
entry of the `titles.json` of its directory: an entry that is a plain English string (what `sre make-titles` writes
for a title in one language) becomes `{"en": …, "fr": …}`, a dict gains `"fr"` (keys sorted). It adds `fr` to the
lab's `"@languages"` list (`["en", "fr"]`, `de` after when there is German: what `sre make-titles` computes;
`tests/test_make_titles.py` `TestShippedLanguages` fails on a stale list). Not done by the tool: the **subtitle** of
the group (`"@subtitle <slug>": {"en": …, "fr": …}`), which has its French in every group of `_DRAFT_misc` (add it
by hand otherwise). A plain `sre make-titles` would also recompute `@weights` / `@engines`: not needed for a
translation (where the `sre` account does not exist, `src/sre.py` answers `illegal userid`).

## Tests

- **English-first labs of `lab/sre/_DRAFT_misc`**: `tests/lab/test_draft_misc_english_first.py` finds them by
  `default_language = "en"`, and the ones with a `'fr'` dict (`FRENCH_LABS`) get `test_french_is_complete` (every
  literal has a non-empty French, none equal to its English when it has two words or more) and
  `test_texts_read_in_french` (the lab built offline in instructor mode: the same course sections in both
  languages, no question, grade element, part or state description left in English, French texts rendered, the same
  form fields). Nothing to edit there.
- **The lab's own test file** (`tests/lab/test_<lab>_lab.py`): when it asserts the languages
  (`test_network_performance_lab.py` accepts `{}` or `{'fr'}`), the assertion becomes `set(lab._TRANSLATIONS) ==
  {'fr'}`, with French spot checks next to the English ones, as `tests/lab/test_web_hosting_lab.py` does (the French
  title, the texts per language, the instructor texts stripped in both). `strip-instructor` removes the French entry
  of each `instructor()` text with its call: a strip test that counts the removed entries counts them, and one that
  asserts only `result.calls` may gain `result.translations == result.calls`, as the linux labs assert (the French
  solutions go too).
- **An English-first file outside `_DRAFT_misc`** (a private lab): no shared test. `de_tool.py check` (per entry),
  `snapshot.py` / `compare.py`, and an offline build read in French (`skills/sre-review-lab/scripts/audit.py`) are
  its guard.
- **A lab with hints** (`hint()`): a test that counts the labels of the hints per language (`HINT_LABELS` of
  `tests/lab/test_dhcp_lab.py`) gets `'fr': 'Indice'`. A hint left without its French shows its English
  in the French page, like any entry (`check_sre_translations` says MISSING).
- Always: `tests/test_make_titles.py`, `tests/test_lab_list.py`, `tests/test_strip_instructor.py`,
  `src/tools/check_sre_translations.py <lab>` (says `['fr'] languages`, no MISSING but the grade titles left out on
  purpose, no VANISHED).

## Docstrings

A lab module docstring that says the French is to come ("Written in English first (`default_language = "en"`,
`_TRANSLATIONS = {}`)", "the French will go to `_TRANSLATIONS['fr']`"): "Written in English first, its French in
`_TRANSLATIONS['fr']`".

## Commit (only when the user asks)

`git commit -F <msg> -- <your files>` is enough when every change in those files is yours; never push unless asked.
When someone else has uncommitted changes in the same checkout, and in a file you changed too (often `titles.json` or
a test file), build the commit from a private index, never with `git add` on the shared one: the recipe is the
*Commit* section of `skills/sre-translate-german/reference/code-and-tests.md`.
