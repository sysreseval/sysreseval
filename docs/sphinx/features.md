# Features

This page presents, use by use, what the labs offer beyond their questions and their evaluation:
the hints and what they may cost, the ways several students can work on one project, and how an
instructor organises the list of labs. It says what each feature does and when to choose it; the
details are in the reference pages it links to.

## Hints and penalty hints

A question may come with **hints**, which the student asks for one at a time when stuck. The author
of the lab writes them, in as many levels as needed: typically a direction to look in, then the
command to use, then most of the solution. They are free, or cost a part of the points of the
question.

### What the student sees

Above the text of a question that has hints, the **Questions** tab has a button, *Show hint 1 of 3*,
in the browser and in the GUI alike. A click shows the first level in the text of the question, in
green, and the button then offers the next one, until *All hints shown*.

- The levels are taken in order, and a level taken stays: it is shown again when the project is
  opened later, in the other front-end too, and it cannot be given back.
- A level that was not taken is not on the student's side: its text is neither in the page nor in a
  file the student can read. A hint may therefore hold a real part of the solution.
- The Evaluation tab says how many were taken (*Hints taken: 1 of 3*), or what the lab says of its
  hints.

How to write them: [Hints](lab-authoring.md#hints--hint).

### Hints that cost points

Hints are free unless the lab says what they cost. The lab declares one **penalty per level**, and
each graded element names the question whose hints cost on it:

```python
hint_penalties = ["20%", "35%", "50%"]          # level 1, level 2, level 3

# in Grade.grade(), after the question registered with hash="gateway"
self.add_grade_element('gateway', max_grade=2, grade=2 if found else 0, hints="gateway")
```

- Each value is the **whole** penalty once that level is taken: with the list above, a student who
  took two levels loses 35 % of the points obtained, not 55 %.
- A penalty is a percentage of the grade **obtained** (`"20%"`) or a number of points (`0.5`). It
  never takes more than the grade obtained: no element goes below 0 because of hints.
- The self-evaluations and the other evaluations, those the instructor's reports count, may cost
  differently: `{"self": ["10%"], "exo": ["20%", "35%", "50%"]}`.

**The student knows the price before paying it.** The cost of the next level is written beside the
button (*Penalty with this hint: -20% of the points of this question*). In the Evaluation tab, the
column *Hints* shows what was removed and *Final grade* what is left. Here the student took two
levels on the first question and none on the second:

| Element | Grade | Hints | Final grade | Max grade |
|---|---|---|---|---|
| gateway | 2 | -35% | 1.3 | 2 |
| mask | 2 | | 2 | 2 |
| **Total** | **4** | **-0.7** | **3.3** | **4** |

All the rules: [The cost of the hints](lab-authoring.md#the-cost-of-the-hints--hint_penalties).

### The same labs with other rules

What the hints cost can be decided for a whole directory of labs, without editing the lab files, in
its `titles.json`. The same labs may so be offered with free hints for practice, and in another
directory with hints that cost points:

```json
{
  "@attributes": {
    "*": {"hint_penalties": ["20%", "30%", "40%"], "hint_penalties_by_order": true}
  }
}
```

`hint_penalties_by_order` links each graded element to the questions written just before it, for labs
whose elements do not name their question. To turn the hints off, for an exam built on a lab that has
some for instance, write `"no_hints": true` there, or `no_hints = True` in the lab file. During an exam
the hints otherwise work as they do outside one. What else a directory can change is in
[Other rules for the labs of a directory](#other-rules-for-the-labs-of-a-directory-attributes) below.

### Other rules for some students

A directory of labs gives everybody the same rules. A lab, or a whole directory through its
`titles.json`, may also name a small Python script that is run when a project starts and decides the
rules of that project alone, from the login of its user, the place it is started from, the date, or
anything else the script looks at:

```python
def adjust_parameters(context):
    if context.user in FIRST_GROUP:
        return {"no_mark_on_self_grade": False, "max_hint_level": 1}   # points, and the first hint only
    return {"no_hints": True}                                           # letters, no hint
```

```json
{"@attributes": {"*": {"adjust_parameters": "../_HIDDEN_tools/conditions.py"}}}
```

What the script answers holds for the whole life of the project and is recorded in each of its
archives, so every grade can be read with the conditions it was obtained under; the students are not
told. `max_hint_level` is also an attribute of its own: `max_hint_level = 1` in a lab file or a
`titles.json` offers the first level of each question and no other. See
[Parameters adjusted at the start of a project](lab-authoring.md#parameters-adjusted-at-the-start-of-a-project-adjust_parameters).

### A lab started twice

On the hosts of a web portal the hints follow the student: a hint taken in one project is also taken
in the student's other projects of the same lab, so reading the hints in one copy to answer in another
gains nothing. By default a new project takes over the hints the student still had before them in the
four hours before it started; a lab changes that with `hint_transfer_period` (`"infinity"`, `"30m"`, `0`
for never).

### What the instructor sees

- The **Watch** page has a *Hints* column (*2 / 5*: two levels taken of the five of the lab) and, when
  the hints cost points, *Grade without hints*: what the last evaluation would have given had the
  student taken none. In a terminal, `sre watch` has the same value in its column `W/O HINTS`.
- The detail of an evaluation, on the Watch and Archives pages or with `sre cat --hints`, lists each
  hint taken and when.
- The spreadsheets of `sre sheet` and `sre outline` have columns for the hints, the points they removed
  and the grade without them. The PDF reports, which are given to the students, show the hints taken
  and their penalties, never the grade without hints.
- For a project whose rules a script adjusted, the detail of an evaluation on both pages, `sre cat`, the
  grades screen of `sre watch` and a column of the spreadsheets tell what was adjusted. The PDF reports
  do not.

## Sharing a project between students

Several students can work together in two ways: all of them **in the same running project**, or each
in **a copy** of a project that one of them saved.

| | The same project | A copy each |
|---|---|---|
| How | *Share*, on the web portal | save, then restore, on the web portal or in the GUI |
| Machines and answers | one set, everybody works in it at the same time | separate from the restore on |
| Evaluation | one, under the name of the owner | one per student |
| Good for | working as a pair, helping a classmate | going on alone after a common start |
| Needs | a project the instructor allows to be shared | a lab that allows its projects to be saved |

### Several students in one running project

On the web portal, the owner of a running project lets other students in, each with their own account
and their own browser:

1. The owner opens the project, clicks **Share**, chooses *Everybody* or one of their groups under
   *Share with*, and confirms with **Share**.
2. The other student goes to the Open page, clicks **Open a shared lab…**, finds the project in the
   list and clicks **Ask to join**.
3. The owner, who must be connected, gets a banner on whatever page they are on and answers **Accept**
   or **Refuse**. Once accepted, the project opens in the browser of the student who asked.

Everybody then works in the same project: the same terminals, where each sees what the others type,
the same questions and answers, the same hints, the same configurations to apply. A self-evaluation
started by one is shown to all, and so is its result. Only the owner can **close** the project or
**save** it.

A participant who closes the page finds the project again on their Projects page, without asking a
second time, until they click **Leave**, the owner clicks **Remove** beside their name or **Stop
sharing**, or the project is closed.

Before choosing this way:

- **The work is the owner's.** The answers, the evaluations, the mark and the hints taken (with their
  penalties) are recorded under the owner's name; a participant gets no result of their own. When each
  student needs a mark, give each one a copy (*One student saves, another restores* below).
- A project takes four participants at most, unless the site sets another number.
- An exam project is never shared, nor is a project started from the GUI, a debug project or a project
  in instructor mode. A site with anonymous users has no sharing.

### Two browsers on the same project

**Two students, two accounts**: this is the case above. Each has the project in their own browser, on
their own computer.

**One account, two browsers** (a second screen, the computer of the classroom then the one at home):
there is nothing to share. Log in with the same account in the second browser and open the project from
the Projects page. The two pages show the same project:

- the terminals already open are joined by the second page: the same shell, in which both pages type.
  One opened later on the other page is listed under the bar of the Terminals tab with a **Join**
  button. For a shell of one's own, open a new terminal;
- an answer, a hint taken or an evaluation that runs on one page shows on the other without a reload.

On a workstation that is a host of the portal, a project opened in the browser and running on that
workstation is also shown by the GUI of the same user, with the same answers.

Two habits help, in both cases:

- **Do not answer the same question at the same time.** The answers are saved question by question:
  two people on two questions do not disturb each other, but in the same question (all the fields of a
  form count as one answer) the last one saved replaces the other.
- A shared terminal has the size of the smallest window that shows it: enlarge the small one, or open
  another terminal.

### One student saves, another restores

A save holds a project as it is at that moment. Restoring it makes a **new project, which belongs to
the student who restores it**.

**On the web portal**, the student who has the project:

1. clicks **Save Project** on its page, with a comment if useful. The machines keep running;
2. opens **Saved projects**, clicks **Share…** beside the save and chooses one or several of their
   groups.

A member of those groups then finds the save on their own *Saved projects* page, under *Shared with
me*, and clicks **Restore**.

**In the GUI**, the save can be a file: **File → Save Project** (then *In a file…* on a workstation that
also has the saved projects of the portal), and the other student, who was given the `.sre` file, uses
**File → Restore Project** (then *From a file…*). The GUI lists the user's own saves only: a save shared
with a group is restored from the web portal.

What the copy is:

- it has the files of the machines, the answers **and the hints already taken**, which count for the
  student who restores it too, penalties included;
- it does not have the programs that were running: the lab starts its own services again, but a command
  left running in a terminal is to be started again;
- it is evaluated under the name of the student who restored it. From then on the two projects are
  independent: what one student does is not seen by the other;
- the save itself does not change. It can be restored several times, by several students. Only its
  author, or an instructor, can delete it or change whom it is shared with.

Two uses:

- **Work together, then alone.** Students who worked in a shared project end the session with a save:
  the owner saves the project and shares the save with the group, and each one restores a copy to finish
  it and be evaluated under their own name.
- **A common starting point.** An instructor prepares a project, saves it and shares the save with a
  group: every student starts from the same state.

### What the instructor sets up

| For | What is needed |
|---|---|
| Sharing a running project | By default no project can be shared until an instructor allows it on the **Watch** page: select the projects, then **Allow sharing** (**Forbid sharing** also ends a sharing in progress), or click the cell of the *Sharing* column. With `allowed = "yes-by-default"` under `[sharing]` in `web.toml`, every project can be shared unless an instructor forbids it. |
| Saving on the web portal | A directory all the hosts mount, named under `[saves]` in the `agent.toml` of each host, and `enabled = true` under `[saves]` in `web.toml`. |
| Saving at all | `allow_save_restore = True` in the lab file. The **Details** button of the lab list marks these labs with the word *save*, once `sre make-titles` has been run on their directory. |
| Keeping the saves out of the students' files | `allow_local_save_restore = False` in the lab file: such a lab is saved through the portal's saved projects only. With `save_key`, the content of a save file is encrypted. |
| Sharing with a group | The groups of the directory (LDAP), or groups the instructors make on the **Groups** page. |

During an exam, a student can neither share, join, save nor restore a project.

The details are in [Shared projects](web.md#shared-projects), [Saved projects](web.md#saved-projects)
and [User groups](web.md#user-groups) for the web portal, in
[Saving and restoring a project](gui.md#saving-and-restoring-a-project) for the GUI, and in
[Module-level Attributes](lab-authoring.md#module-level-attributes) for the lab files.

## Organising the list of labs

The students choose a lab in a tree, the same in the *Open project* dialog of the GUI and on the Open
page of the web portal: the directories and files of `/opt/sre/lab/`. Every `.py` file put there is
listed. Three things, all in the tree itself, decide what the students see of it:

| To | Use |
|---|---|
| Keep a lab, or a whole directory, out of the list | a word such as `_HIDDEN_` in its name |
| Choose the titles and the order, or give the labs of a directory other rules | a `titles.json` in the directory |
| Say a few words about a directory | a `README.md` in the directory |

```
/opt/sre/lab/
├── README.md                shown when the list opens
├── titles.json              the titles of s4 and sre, the order of the tree
├── s4/                      a course
│   ├── README.md            shown when s4 is opened
│   ├── titles.json          the titles, the order and the rules of the labs of s4
│   ├── dhcp.py              a link to ../sre/dhcp.py
│   ├── static_routing.py    a link to ../sre/static_routing.py
│   └── _EXAM_routing.py     not listed
├── _HIDDEN_tools/           not listed, nor anything in it
└── sre/                     the shipped labs
```

Make your own directories beside `sre/`, not in it: `sre update` replaces that one, its `titles.json`
included.

### Hidden labs and directories

A lab is left out of the list when its name, or the name of a directory above it, contains `_HIDDEN_`,
`_DRAFT_`, `_EXAM_`, `_OLD_` or `_TESTS_`. The five words do the same thing; they only tell the reader
why the lab is hidden. The capitals and both underscores count: `ssh_EXAM_final.py` is hidden,
`ssh_EXAM.py` is not.

- **An exam** stays out of sight until it starts: `sre set-exam` and the Exams page of the portal
  accept hidden labs.
- **A lab being written** can sit in the tree, to be tried on the real hosts.
- **A Python file that is no lab**, such as the script of *Other rules for some students* above, would
  be listed like one: put it in a hidden directory.

**A student does not start a hidden lab, even with its exact name.** The portal refuses it outside an
exam. At a workstation, `sre start` answers that the lab does not exist, in the words it has for a
name that names nothing, so a name cannot be tested; `sre restore` answers the same to a save file of
a hidden lab. The one project of a hidden lab a student gets is the one of an exam that names it.

Root starts and checks a hidden lab by its name (`sre start`, `sre check`). So do the instructors of
the host, the users of `admin_uids` and the members of the groups of `admin_gids` in `params.py`,
from a terminal (`sre-wrapper start <name>`): the *Open project* dialog lists no hidden lab. On the
portal, the instructors find the hidden labs on the Open page once *Debug mode* is chosen.

### Titles, order and groups: `titles.json`

Without a `titles.json`, a lab is shown by its file name. The file of a directory gives a title to its
labs and to its sub-directories, and sets their order:

```json
{
  "@sort": "manual",
  "@subtitle services": {"en": "Network services", "fr": "Services réseau"},
  "dhcp.py":            "DHCP",
  "@subtitle routing":  {"en": "Routing", "fr": "Routage"},
  "static_routing.py":  {"en": "Static routing", "fr": "Routage statique"}
}
```

- A **title** is one text, or one per language: each user reads their own.
- **`"@sort"`** is `"name"` (by file name, the default), `"title"` (by title, in the language of the
  user) or `"manual"` (the order of the file). The sub-directories come first, and those that set no
  order take this one: a single `"@sort"` at the top is enough for the whole tree.
- A key starting with **`"@subtitle"`** is a line of text above the labs that follow it, in a manual
  order only. What comes after `@subtitle` is never shown, but must differ from one to the next.

There is no need to start from an empty file:

```bash
sudo /opt/sre/sbin/sre make-titles -r -d /opt/sre/lab
```

writes one `titles.json` per directory, with the title each lab gives itself, and `null` for each
sub-directory until you write its title. Run it again when labs are added or renamed: the order, the
subtitles and the options written by hand are kept; add `-k` to also keep the titles of labs you
changed by hand. It also computes what the list tells of each lab (`"@languages"`, `"@save_restore"`,
`"@weights"`…): never edit those, every run replaces them.

### Other rules for the labs of a directory: `"@attributes"`

The same file can change how the labs of its directory behave, without editing the lab files:

```json
{
  "@attributes": {
    "*":                 {"no_mark_on_self_grade": false},
    "static_routing.py": {"no_hints": true, "delay_between_self_grade": 120}
  },
  "@flavors": {
    "static_routing.py": {"network_size": "medium"}
  }
}
```

`"*"` stands for every lab of the directory; what is written for one lab wins over it, and both win
over the lab file. Here all the self-evaluations show points, and *Static routing* has no hints and
two minutes between two self-evaluations. `"@flavors"` chooses the variant a lab starts with: the
students are no longer asked its form.

**One lab, several sets of rules.** The rules are those of the directory the lab is listed in. Link
the same labs in two directories, each with its `titles.json`: one to practise with free hints, one
graded with hints that cost points. There is still one lab file, so a correction reaches both.

- Unlike `"@sort"`, these rules are not passed on to the sub-directories.
- A running project follows a change of `"@attributes"` from its next evaluation on; `"@flavors"` is
  read when a project starts.
- A mistake in an entry stops the labs it is about. A file that is no valid JSON is ignored as a
  whole, titles and rules alike. `sre check /opt/sre/lab/s4/static_routing.py` tells both, and lists
  what the directory changes for that lab.

Four examples are in the source repository, under
`lab/sre/_HIDDEN_same_labs_with_different_attributes/`: the shipped labs without hints, with points,
with points and hints that cost, and with points and the first hint only, which costs too.

### A text for a directory: `README.md`

A few lines of markdown telling the students what a directory is for: which lab for which session,
what to read before, where the handout is. The text is shown under the tree while the student browses
that directory; the `README.md` at the top of the tree is shown when the list opens.

- `README.fr.md` beside it is for the users whose language is French, `README.de.md` for German;
  `README.md` is for everybody else.
- Write the names exactly so (`readme.md` is ignored) and the links in full (`https://…`). A picture
  that is a file of the directory is not shown.
- Nothing has to be restarted; on the portal a new text appears after a minute or two.

All the rules: [The list of labs](lab-authoring.md#the-list-of-labs), with
[the order](lab-authoring.md#the-order-of-a-directory-sort),
[the attributes that can be changed](lab-authoring.md#the-flavor-and-the-attributes-of-a-lab-in-its-directory-flavors-attributes)
and [the README files](lab-authoring.md#a-text-for-a-directory-readmemd); the command is in the
[CLI reference](cli.md).
