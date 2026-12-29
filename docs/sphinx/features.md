# Features

This page presents, use by use, what the labs offer beyond their questions and their evaluation:
the hints and what they may cost, the ways several students can work on one project, how an
instructor organises the list of labs, and the attributes that change how a lab behaves. It says what each feature does and when to choose it; the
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
`titles.json` offers the first level of each question and no other. A complete script, which gives the
levels of the hints by year of study, is described in
[In a script run when a project starts](#in-a-script-run-when-a-project-starts) below.

### A lab started twice

On the hosts of a web portal the hints follow the student where they cost points: a hint taken in
one project is also taken in the student's other projects of the same lab in which a hint has a
penalty, so reading the hints in one copy to answer in another gains nothing. By default such a
project takes over the hints the student still had before them in the four hours before it started;
a lab changes that with `hint_transfer_period` (`"infinity"`, `"30m"`, `0` for never). On the web
site the time runs from the student's last action in the copy that holds the hints, so a copy left
running overnight gives nothing to the one started the next morning. A project whose hints are free
takes over none: a lab started again shows no hint until its button is pressed.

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

The details are in [Shared projects](web-configuration.md#shared-projects), [Saved projects](web-configuration.md#saved-projects)
and [User groups](web-configuration.md#user-groups) for the web portal, in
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

A course directory holds links to the labs it uses, as `s4/` above, or a link to a whole directory of
labs (`s4/routing -> ../sre/routing`): a lab is listed under each name that leads to it, with the
titles and the rules of the directory it is named in.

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

A link whose name is not hidden shows what it leads to: `s4/this_week -> _EXAM_final` puts the labs of
the hidden directory in the list of the students, under `s4/this_week/`, until the link is removed.
The hidden name stays refused to them; root, the instructors of the host and an exam use either name.

Root starts and checks a hidden lab by its name (`sre start`, `sre check`). So do the instructors of
the host, the users of `admin_uids` and the members of the groups of `admin_gids` in `params.py`,
from a terminal (`sre-wrapper start <name>`): the *Open project* dialog lists no hidden lab. On the
portal, the instructors find the hidden labs on the Open page once *Debug mode* is chosen.

### The file of a directory: `titles.json`

Without a `titles.json`, a lab is shown by its file name. The file of a directory is about the labs and
the sub-directories it holds. Each of its keys is either:

- **the name of a lab or of a sub-directory** (`"dhcp.py"`, `"s4"`), with its title, or `null` to show it
  by its file name;
- **a word starting with `@`**, which is an option. The two tables below list them all.

**The words you write:**

| Word | Value | What it does |
|---|---|---|
| `"@sort"` | `"name"`, `"title"` or `"manual"` | The order of the directory, and of the sub-directories that set none |
| `"@subtitle…"` | a text, or one per language | A line of text above the labs that follow it, in a manual order |
| `"@flavors"` | for a lab, the name of a preset or a table of field values | The variant the lab starts with: the students are no longer asked its form |
| `"@attributes"` | for a lab, or for all with `"*"`, a table of attributes | Other rules than those of the lab file |

**The words `sre make-titles` writes**, from what it reads in the labs. Never edit them: every run replaces
them.

| Word | Example of value | What it tells | Read in the lab |
|---|---|---|---|
| `"@weights"` | `{"dhcp.py": 45}` | How much a project of the lab loads a host of the web portal | `lab_weight`, else its machines |
| `"@engines"` | `{"isp-access.py": ["kathara", "kathara-kvm"]}` | The labs that do not run with every container engine: the portal starts them only on a host that allows one of the engines named | `container_engines` |
| `"@languages"` | `{"dhcp.py": ["fr", "de", "en"]}` | The languages shown by the *Details* button of the list | its texts |
| `"@save_restore"` | `{"dhcp.py": true}` | The labs whose projects can be saved, marked *save* by the same button | `allow_save_restore` |
| `"@disable_local_run"` | `{"kubernetes.py": true}` | The labs started from the web site only, greyed in the list of a student at a workstation | `disable_local_run` |

There is no need to start from an empty file:

```bash
sudo /opt/sre/sbin/sre make-titles -r -d /opt/sre/lab
```

writes one `titles.json` per directory, with the title each lab gives itself, and `null` for each
sub-directory until you write its title. Run it again when labs are added or renamed, or when something of
the second table changes in a lab: the words of the first table are kept as you wrote them. Add `-k` to
also keep the titles of labs you changed by hand.

Until you run it again, the list may be out of date about a lab, but nobody can start what the lab
refuses: `sre start` reads the lab itself.

A word starting with `@` that is in neither table is ignored without a message: check its spelling when an
option does nothing.

### Titles, order and groups

Two labs in the order of the file, each under a line of text, with titles in two languages:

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

**All the attributes that can be written there.** An attribute described by `true` or `false` takes these two
values.

:::{table}
:class: longtable
:widths: 51 30 19

| Attribute | What it does | More |
|---|---|---|
| `no_hints` | `true`: the hints of the lab are ignored | [Hints](lab-authoring.md#hints--hint), *Turning the hints off* |
| `max_hint_level` | The highest level of the hints offered, a whole number; `0`: none | [Hints](lab-authoring.md#hints--hint), *Offering the first levels only* |
| `hint_penalties` | What each level of the hints costs: `["20%", "35%"]` or `[0.5, 1]`; `[]`: they are free | [The cost of the hints](lab-authoring.md#the-cost-of-the-hints--hint_penalties) |
| `hint_penalties_by_order` | `true`: the hints of a question cost on the graded elements that follow it, in a lab whose elements do not name their question | [The cost of the hints](lab-authoring.md#the-cost-of-the-hints--hint_penalties), *Which grade elements* |
| `hint_transfer_period` | How far back a new project in which a hint costs points takes over the hints of the student's other projects of the lab: seconds, `"30m"`, `"4h"`, `"2d"` or `"infinity"`; `0`: never (where the hints are free: never, whatever it says) | [Hints](lab-authoring.md#hints--hint), *The hints of the other projects of the lab* |
| `allow_self_grade` | `true`: the students may evaluate their project themselves | [Student self-evaluation](lab-authoring.md#student-self-evaluation) |
| `delay_between_self_grade` | The seconds to wait between two self-evaluations | [Student self-evaluation](lab-authoring.md#student-self-evaluation) |
| `max_self_grades_in_exam` | How many self-evaluations a student has during an exam; `0`: none | [Self-evaluations during an exam](exam.md#self-evaluations-during-an-exam) |
| `no_mark_on_self_grade` | `true`: a self-evaluation shows OK / MEH / FAIL in place of the points | [Letter grades vs numeric marks](lab-authoring.md#letter-grades-vs-numeric-marks) |
| `hide_potential_penalty_grades_in_self_grade` | `true`: a self-evaluation leaves out the penalties that do not apply | [Student self-evaluation](lab-authoring.md#student-self-evaluation) |
| `maximum_mark` | What the overall mark is out of, a number above 0 | [Automatic evaluation](lab-authoring.md#automatic-evaluation) |
| `use_numerical_marks` | `false`: the overall mark is a letter, from A+ to F | [Letter grades vs numeric marks](lab-authoring.md#letter-grades-vs-numeric-marks) |
| `display_marks_in_auto_evaluations` | `true`: the students see the overall mark too | [Automatic evaluation](lab-authoring.md#automatic-evaluation) |
| `eval_interval_without_exam_mode` | The seconds between two automatic evaluations outside an exam; `0`: none | [Automatic evaluation](lab-authoring.md#automatic-evaluation) |
| `eval_before_exit` | `true`: a last evaluation when the student closes the project | [Automatic evaluation](lab-authoring.md#automatic-evaluation) |
| `archive_dirs` | The directories where the archives of the evaluations are also written: `["/net/s4"]`. The list replaces the one of the lab file | [Sharing evaluation archives](installation.md#4-sharing-evaluation-archives-for-sre-watch) |
| `allow_user_states` | `true`: the students may apply the configurations the lab opens to them | [State methods](lab-authoring.md#state-methods) |
| `flavor_form_at_startup` | `true`: the variant of the lab is asked in a form when it starts | [`Flavor` class](lab-authoring.md#flavor-class) |
| `show_link_states` | `false`: the Networks tab no longer tells the students which links are up | [The state of the links](switches.md#the-state-of-the-links) |
| `disable_local_run` | `true`: the students start the lab from the web site only | [A lab started from the web site only](lab-authoring.md#a-lab-started-from-the-web-site-only) |
| `export_kathara_project` | `true`: the GUI offers *Export Kathara Project*; `false`: `sre export` is refused too | [Exporting a project](gui.md#exporting-a-project) |
| `export_schema_pdf` | `false`: the GUI does not offer *Export Schema to PDF* | [Exporting a project](gui.md#exporting-a-project) |
| `adjust_parameters` | The path of a Python script that decides the rules of each project when it starts; `""`: no script | [Parameters adjusted at the start of a project](lab-authoring.md#parameters-adjusted-at-the-start-of-a-project-adjust_parameters) |
:::

Any other attribute is refused. The default value of each one is in
[The attributes that can be changed in the three places](#the-attributes-that-can-be-changed-in-the-three-places)
below.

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

## The attributes of a lab

An **attribute** is a setting of a lab that is not part of its subject: whether the students evaluate
themselves, what a hint costs, how often the project is evaluated. The author of the lab gives it a value
in the lab file, and an instructor can give another one without touching that file, for a directory of labs
or for some students:

| Where | For whom | Read |
|---|---|---|
| **The lab file** | every project of the lab | by every command: a running project follows a change from its next evaluation on |
| **The `titles.json`** of a directory | the labs listed in that directory, one or all | the same |
| **A script** named by either of them | one project, by its user, the date, the host… | once, when the project starts: its answer holds until the project is closed |

Each one wins over the ones above it: what the script does not set comes from the `titles.json`, and what
that file does not set comes from the lab file. An attribute set nowhere has its default value.

Take the lab file for what is true of the lab wherever it is used, the `titles.json` for a course or a
group of labs, and the script when students of the same course need different rules.

### In the lab file

One line at the top level of the file, in Python:

```python
allow_self_grade = True
delay_between_self_grade = 60
hint_penalties = ["20%", "35%", "50%"]
```

`sre check <lab>` verifies the attributes of the hints and a few others, not all of them: a wrong value may
go unnoticed there, while every value of the two other places is verified. The labs of `lab/sre/` are
replaced by `sre update`: change the attributes of a shipped lab with one of the two other ways.

### In the `titles.json` of a directory

Under `"@attributes"`, in JSON (`true` and `false` without capitals), for one lab or for all with `"*"`:

```json
{
  "@attributes": {
    "*":       {"no_mark_on_self_grade": false, "hint_penalties": ["20%", "35%", "50%"]},
    "dhcp.py": {"max_hint_level": 1}
  }
}
```

What one lab says wins over `"*"`. How to give the same labs two sets of rules, and what happens with a
mistake, is in [Other rules for the labs of a directory](#other-rules-for-the-labs-of-a-directory-attributes)
above.

### In a script run when a project starts

The attribute `adjust_parameters` names a Python script, in the lab file or, as here, in a `titles.json`:

```json
{"@attributes": {"*": {"adjust_parameters": "../_HIDDEN_tools/hints_by_year.py"}}}
```

The path is relative to the directory of the file that names it. The script defines one function, which is
told about the project that starts (`context.user` is the login) and returns the attributes to change, or
`None` to change nothing.

**An example is shipped**, `lab/sre/_HIDDEN_tools/hints_by_year.py`: the students of the first year are
offered the first two levels of the hints, those of the second year the first level alone. The year is read
in the LDAP directory of the site, in the `departmentNumber` of the student (`1A`, `1B`… in the first year,
`2A`, `2B`… in the second):

```python
MAX_HINT_LEVELS = [
    (r"1.", 2),             # first year
    (r"2.", 1),             # second year
]


def adjust_parameters(context):
    if context.privileged or context.debug_project:
        return None                                 # an instructor's project: the lab as it is
    try:
        department = department_of(context.user)
    except LDAPException:
        return None                                 # no answer: the lab as it is
    for beginning, level in MAX_HINT_LEVELS:
        if re.match(beginning, department):
            return {"max_hint_level": level}
    return None                                     # neither year: the lab as it is
```

To use it:

1. Copy the file to a hidden directory of your own, such as `/opt/sre/lab/_HIDDEN_tools/`: `sre update`
   replaces `lab/sre/`, and a script in a directory that is not hidden is listed as a lab.
2. Write the server and the search base of your directory at the top of the copy (`LDAP_URI`,
   `SEARCH_BASE`). Every host that starts projects must reach that server and have the Python library
   `ldap3` (`python3-ldap3` with the Debian packages; a checkout has it in its `venv`).
3. Name the copy in the `titles.json` of the directory of the labs, as above.
4. Try it with a student of each year:

```console
$ sre check /opt/sre/lab/s4/dhcp.py --for-user alice --for-user bob
  ok  adjust_parameters, for the student 'alice': max_hint_level=2
  ok  adjust_parameters, for the student 'bob': max_hint_level=1
```

`nothing adjusted` for a student of either year means that the directory was not reached, or gives no such
`departmentNumber` for that login. While the directory does not answer, the projects start as if there were
no script, with every level of the hints. For fewer levels then, write the one to fall back on beside the
script, `"max_hint_level": 1`: what the script answers wins over it, and everybody the script says nothing
about gets it.

A script can also choose the variant of the lab, with the key `"flavor"`. A script that fails, or that
returns something `sre` does not know, refuses the start: no project runs with rules nobody chose. What it
is told, and the rest of the rules, is in
[Parameters adjusted at the start of a project](lab-authoring.md#parameters-adjusted-at-the-start-of-a-project-adjust_parameters).

### The attributes that can be changed in the three places

The values are written here as in a lab file.

**Hints** ([Hints and penalty hints](#hints-and-penalty-hints))

| Attribute | Value | Default | What it does |
|---|---|---|---|
| `no_hints` | `True` / `False` | `False` | `True`: the hints of the lab are ignored, no student is offered one |
| `max_hint_level` | a whole number | every level | The highest level offered for each question; `0`: none |
| `hint_penalties` | a list, or `{"self": […], "exo": […]}` | free | What the hints cost, one value per level: `["20%", "35%"]` of the points obtained, or points `[0.5, 1]` |
| `hint_penalties_by_order` | `True` / `False` | `False` | `True`: a graded element that names no question takes the questions written just before it |
| `hint_transfer_period` | seconds, `"30m"`, `"4h"`, `"2d"`, `"infinity"` | `"4h"` | How far back a new project in which a hint costs points takes over the hints of the student's other projects of the lab; `0`: never (where the hints are free: never, whatever it says) |

**Self-evaluations**

| Attribute | Value | Default | What it does |
|---|---|---|---|
| `allow_self_grade` | `True` / `False` | `False` | The students may start an evaluation of their project |
| `delay_between_self_grade` | seconds | `0` | The time to wait between two self-evaluations |
| `max_self_grades_in_exam` | a whole number | `0` | How many self-evaluations a student has during an exam, whatever `allow_self_grade` says |
| `no_mark_on_self_grade` | `True` / `False` | `False` | `True`: a self-evaluation shows OK / MEH / FAIL in place of the points |
| `hide_potential_penalty_grades_in_self_grade` | `True` / `False` | `False` | `True`: a self-evaluation leaves out the elements worth 0 out of 0 (the penalties that do not apply) |

**Marks**

| Attribute | Value | Default | What it does |
|---|---|---|---|
| `maximum_mark` | a number above 0 | `20` | What the overall mark is out of |
| `use_numerical_marks` | `True` / `False` | `True` | `False`: the overall mark is a letter, from A+ to F |
| `display_marks_in_auto_evaluations` | `True` / `False` | `False` | `True`: the students see the overall mark too, not only the points of each element |

**Automatic evaluations and archives**

| Attribute | Value | Default | What it does |
|---|---|---|---|
| `eval_interval_without_exam_mode` | seconds | `60` | The time between two automatic evaluations outside an exam; `0`: none |
| `eval_before_exit` | `True` / `False` | `False` | `True`: a last evaluation when the student closes the project |
| `archive_dirs` | a list of directories | none | Where the archives of the evaluations are also written, besides the directories of the site |

**What the students can do**

| Attribute | Value | Default | What it does |
|---|---|---|---|
| `allow_user_states` | `True` / `False` | `False` | The students may apply the configurations the lab opens to them |
| `flavor_form_at_startup` | `True` / `False` | `False` | `True`: the variant of the lab is asked in a form when it starts |
| `show_link_states` | `True` / `False` | `True` | The Networks tab tells the students which links are up |
| `disable_local_run` | `True` / `False` | `False` | `True`: the students start the lab from the web site only |
| `export_kathara_project` | `True` / `False` | not set | `True`: *Export Kathara Project* of the GUI is offered; `False`: `sre export` is refused too |
| `export_schema_pdf` | `True` / `False` | `True` | `False`: *Export Schema to PDF* of the GUI is not offered |

**The script**

| Attribute | Value | Default | What it does |
|---|---|---|---|
| `adjust_parameters` | the path of a `.py` file | none | The script above. In a `titles.json`, `""` means no script for a lab whose file names one. A script does not return this one |

### The attributes of the lab file only

These say how the lab is built, and are refused in a `titles.json` and in the answer of a script.

| Attribute | Default | What it does |
|---|---|---|
| `title` | the file name | The title of the lab, in one or several languages. The title shown in the list is the one of the `titles.json` |
| `default_language` | `"en"` | The language the texts of the lab are written in first |
| `default_image` | the one of the site | The image of the machines that name none |
| `ipv6` | off | `True`: IPv6 is enabled in every machine |
| `container_engines` | every engine | The container engines the lab runs with |
| `cables_required` | `False` | `True`: the lab is refused on a host that cannot make cables with a link state |
| `lab_weight` | the sum of its machines | The weight of the lab in the load of a host of the web portal |
| `shared_path` | `False` | `True`: a directory shared between the host and the machines |
| `allow_save_restore` | `False` | `True`: the students may save a project and restore it |
| `allow_local_save_restore` | `True` | `False`: they save it in the saved projects of the web portal only, never in a file |
| `save_key` | none | The secret the save files are encrypted with |
| `files_to_save_in_archives` | none | The files copied in each archive, by name (`"*.pcap"`) |
| `record_sessions` | `False` | `True`: the terminals are recorded. During an exam, the exam decides |
| `save_record_interval_during_exams` | `60` | The seconds between two copies of the recordings during an exam; `0`: none |
| `show_nat_network` | `True` | `False`: the schema leaves out the network of the host |
| `host_network_name` | `"Internet"` | Its name on the schema |
| `host_network_color` | `"deepskyblue"` | Its colour |
| `host_network_exploded` | `False` | `True`: it is drawn once per machine connected to it |
| `host_network_edge_relative_length` | `1.0` | The length of its links, compared with the others |
| `schema_splines` | `"curved"` | The shape of the lines of the schema (graphviz) |
| `schema_overlap` | `"prism"` | How the schema keeps its nodes apart (graphviz) |

Each one is described in full in
[Module-level Attributes](lab-authoring.md#module-level-attributes). The variant of a lab is not an
attribute: a directory sets it with `"@flavors"`, a script with `"flavor"`.
