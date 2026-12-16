# Skills for lab authors

Five skills for AI coding assistants that write, review and translate SRE labs:

| Skill | Use |
|---|---|
| `sre-standard-lab-fr` | write a new lab, French first, with its complete English (the default for a new lab) |
| `sre-standard-lab-en` | write a new lab, English first |
| `sre-review-lab` | review an existing lab: course, questions, solutions, grading, states, translations |
| `sre-translate-german` | translate a lab into German |
| `sre-translate-french` | translate an English-first lab into French (English stays its source) |

A skill is a directory with a `SKILL.md` (instructions in Markdown, headed by a name and a description that says when
to use it), reference files and Python scripts. Nothing in them depends on one assistant: it only has to read and
edit files and run commands.

They work in a checkout of this repository, from its root, with its environment made by `make venv`. They use each
other's files by their path below `skills/`: keep the five directories here, together.

## Using them

**Without any set-up**, name the file in your request: "Read `skills/sre-review-lab/SKILL.md` and follow it to review
`lab/sre/rip.py`".

**If your assistant loads skills by itself** from a directory of its own (its documentation says which one), link them
there once, from the root of the checkout:

```bash
dir=...                 # the directory where your assistant looks for skills
mkdir -p "$dir"
for s in skills/sre-*; do ln -s "$PWD/$s" "$dir/"; done
```

Then ask in your own words: "write a lab about DHCP relays", "review `lab/sre/rip.py`". Keep these links out of your
commits.

## Live checks

The offline checks need neither Docker nor root. To prove that a lab gives 0 points untouched and the maximum once
solved, the skills run it on a Linux host where SRE is installed in `/opt/sre`, over `ssh` as root, in directories of
their own under `/var/tmp`. They do it only on a host you name.
