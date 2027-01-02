# Web portal

The web portal lets the students work on the labs from a browser, without the Qt interface and
without a remote desktop: the projects run on a **pool of hosts** (servers, virtual machines,
the classroom workstations), whatever their container engine, every tab of the
graphical interface (Schema, Informations, Machines, Networks, Questions, Evaluation, Terminals,
Apply Configuration, Log) is rendered in the browser and the terminals go through WebSockets.
The users log in with an LDAP directory (the portal binds to it, or an Apache reverse proxy in
front authenticates them), or everybody is anonymous.

The portal and the desktop GUI are two interfaces on the same labs: a site uses one of them, or
both, the classroom workstations being then the pool of the portal ([A pool of workstations](web-configuration.md#a-pool-of-workstations)).
The installation of the portal and of its agents is
[The web portal](installation.md#the-web-portal) in *Installation and Setup*, and their
configuration (`web.toml`, `agent.toml`) is [Web portal configuration](web-configuration.md).

Nothing of a lab ever reaches the browser but what a student sees today: the content of
`info.json` (resolved to the user's language, the instructor texts stripped), the outputs of the
`sre --user` commands (the schema, the grades of a self-evaluation, the console of a machine).
The lab files, `data.json`, the hidden machines and the archives stay on the pool hosts (the
archives are read by the portal itself, for the instructors alone, when the site gives it a
directory holding them: [The archive files](web-configuration.md#the-archive-files)). One exception, for the instructors alone
too: the `data.json` of a debug project is sent to an instructor who opens its *Data* tab
(*Debug mode* below), and to nobody else.

The instructors get, on top of what a student sees (*Instructors* below):

- a **Watch page**, the web counterpart of `sre watch`: every running project of the pool, one
  row per project with its owner, its lab, the last time the student did something on it, the
  grade and mark of its last evaluation, its age and its errors, the number of self-evaluations
  the student has run, refreshed every few seconds; and, behind its *Clients* button, who is
  connected: the browsers on the portal and the users sitting in the Qt GUI of a pool host;
- an **Archives page**: every evaluation of the pool hosts, the closed projects included, kept
  in a database (the results, never the answers), searched by student, group, lab, host and
  period, with the detail of an evaluation and the summary matrix of a lab;
- the **projects of the students**, open to them to help: every tab of the project, and the
  student's terminals joined when the Terminals tab opens, so that the instructor and the
  student see the same shell and both type in it (a private terminal, unseen by the student, is
  offered too);
- **presentations**: a project, the instructor's own or a student's, duplicated read-only on the
  browsers of the whole class or of chosen students and groups to demonstrate something. What
  the instructor does on their own page (changing tabs, typing in a terminal, selecting a
  question, changing the drawing of the schema, …) is shown at once on the students' browsers;
- the **focus** on one student: while helping a student on their project, the instructor brings
  the student's browser to that project and keeps the two pages on the same tab, the same
  terminal and the same question, whichever of the two changes it;
- the **web conference**: an instructor opens a BigBlueButton room for chosen students or groups
  (or the whole class) and talks to them, camera and screen if they wish, in a window over the
  pages of the site while everybody goes on working ([Web conference](web-configuration.md#web-conference-bigbluebutton)).

## Architecture

```
browser ──HTTPS──► sre-web (the portal) ──HTTP + token──► sre-agent (one per pool host) ──► sre --user …
```

- **`sre-web`**, the portal, is the web site the browsers talk to. It authenticates the users,
  keeps a signed session cookie, knows the pool of hosts and relays every request about a project
  to the agent of the host running it. It runs as an unprivileged user, needs neither Docker,
  Kathara nor the labs, and may run anywhere on the network (the Debian package `sysreseval-web`
  installs alone).
- **`sre-agent`** runs on every pool host, as root, next to `sre`. It drives the `sre` CLI in user
  mode on behalf of the web users exactly as `sre-wrapper` + `sudo` do for the students of a
  workstation (`sre --user <cmd>` with `SUDO_USER=<login>`, and `SRE_ORIGIN=web`: the projects it
  starts are listed as `web` by `sre status`, see [CLI](cli.md)), owns the terminals (a pseudo-terminal
  per `sre connect`), writes the answers file with the user's identity (atomically and under the
  advisory lock on the `answers/` directory the Qt GUI takes too, the owner of a file the Qt GUI
  of the same student created kept, so that the GUI goes on writing it; what that GUI writes is
  pushed to the open pages, which show the same answers), merges the cheat
  answers of the states, tails the operations log and schedules what the Qt GUI used to schedule: the
  periodic evaluations of a lab (`eval_interval_without_exam_mode`), the evaluation before a
  project is closed (`eval_before_exit`), and an idle reaper closing the projects nobody touched
  for the configured time. For an exam project of the web site ([Exams](web-configuration.md#exams)) it applies the
  rules of the Qt GUI's exam mode to that project alone: the evaluations at the period of the
  exam, the final one at its end, the owner cut off then. For an exam taken at the keyboard of
  its host it writes `exam.json`, the file `sre set-exam` writes by hand, and removes it at the
  end: the Qt GUI of the student logged in there does the rest, as it always did.
- **`sre-web-tool`** is the command line next to the portal: `sre-web-tool …` lists and
  changes the pool of the running portal through its administration API ([A pool of workstations](web-configuration.md#a-pool-of-workstations)).
- The pool hosts share the lab tree as today (NFS, rsync or the Debian package) and, if the
  instructor wants `sre watch` / `sre sheet` / `sre outline` across the pool, an `archive_dirs`
  entry on a shared directory. The `hostname` of the archives is the pool host. The Watch page
  of the instructors needs none of that: each agent reads the archives of its own host
  (`params.archive_dirs`) on demand.
- Placement: a new project goes to the host where its user has a local login session (the
  workstation they sit at, `follow_local_sessions`), else to the reachable host with the lowest
  `projects / max_projects` (then the lowest load); a host in exam mode is never used, nor a
  machine an exam of the web site is about to lock, a host
  with `instructors_only = true` never for a student (an instructor may also name the host on
  the Open page); the whole rule is under *Placement* in [A pool of workstations](web-configuration.md#a-pool-of-workstations). A classroom
  workstation holds about thirty projects (210 containers in 3.4 GB). The labs differ a lot,
  though: with `[pool] capacity = "resources"` a host is judged by its free memory and its
  processors against what a project of each lab costs, not by its number of projects (*The load of a host* in [A pool of virtual machines](web-configuration.md#a-pool-of-virtual-machines)).
- A lab may be one students start from the web site only (`disable_local_run = True` in the lab
  file): the GUI of a workstation then greys it and `sre start` refuses it there to a student,
  while the Open page lists and starts it like any other lab, on any host of the pool (*A lab
  started from the web site only* in [Lab Authoring](lab-authoring.md)).
- The lab list of the Open page comes from one host, the one a new project of the user would
  go to (every host of a pool serves the same lab tree; the next candidate is asked when it
  fails), and is kept `labs_cache_ttl` seconds (`60`) per role, since the reserved hosts are
  the instructors' only: opening the page costs one `sre list` per minute whatever the size of
  the pool. With `[pool] labs_hosts = ["name", …]` the list is asked of the named hosts alone,
  and of no other host when none of them answers (the page then lists no lab): what a host
  answers there (the tree, the titles, the README of each directory) is shown to every user of
  the site, so a site may name the hosts it trusts with it. A named host that is reserved for
  the instructors serves the instructors only: name at least one host the students may use.
  The list carries the README texts of the directories of the lab tree (`sre list
  --with-titles --with-readmes` on the host): the agent renders their markdown, as it does for
  the Informations text of a project (the portal has neither the labs nor a markdown library),
  and gives `readme_html`, the html by language, on each directory entry of `GET /v1/labs`,
  the top of the lab directory being an entry without name; the portal passes them on and the
  browser picks the language. A portal older than its agents drops them and a newer one shows
  none: the two may be upgraded in any order. The texts are written by whoever may write in
  the lab directory of that host: like every text of a lab, the page does not insert them as
  they come, it builds them again from a list of what a text may hold (*Security* below). A
  student bound by an exam is listed the labs of the exam alone,
  without any directory nor text.

The agent enforces what the `sre` CLI does not check: the exact running lab name (the CLI
resolves substrings) and its owner (a user only reaches their own projects, an instructor every
project; the CLI's own check, `params.check_project_owner`, lets a `--user` caller reach their
own projects and root's only, which is why an instructor is served by privileged calls; the
`wipe`, `wipe-local`, `stop-all` and `exec` have no endpoint: an exam of the web site is a `POST /v1/projects`
with an `exam` object, adjusted with `PUT` / `DELETE …/exam`, and, on the machines it is taken
at with the Qt GUI, the exam file of the host, `PUT` / `DELETE /v1/exam`),
`allow_connection` of the
devices, `allow_self_grade`, the
user-allowed states, the `export_schema_pdf` flag of the lab (the *Export Schema to PDF*
button), `allow_save_restore` for the saved projects. A project is saved and restored through
the saved projects only ([Saved projects](web-configuration.md#saved-projects): a directory the pool hosts share; no save file ever goes to
the browser or comes from it), and the Kathara export is not offered on the web. An instructor acting on
somebody else's project is served by a **privileged** `sre` (no `--user`, their own login:
`sre eval` without cooldown nor counter, `sre connect` to every listed device, `sre state`),
never by a command run as the student; the owner, instructor or not, follows the student path.

## What the users see

- **Header**: the SRE logo and, with `[site]` in `web.toml`, the institution's logo and name
  next to it, on every page.
- **Theme**: a select at the right of the header, beside the language, on every page (the
  sign-in page too): *Light theme* (the default: the look of before), *Dark theme*, or *System
  theme*, which follows the colour scheme of the browser or of the system and a change of it.
  The choice is applied at once, without reloading the page, to the other pages of the browser
  too, and is kept in that browser (a cookie, like the language: nothing is stored for the
  account). In the dark theme the evaluation table, the status colours and the instructor texts
  take the tints of that theme, and the schema is drawn without its white page, with light
  links and names and the dark variants of its icons (a shape keeps its fill colour; the
  colour a lab gives to a node drawn as an icon is the outline of its box); *Export Schema to
  PDF* and the reports stay white pages. The terminals follow the theme unless the user
  chooses a colour scheme in the Terminals tab (*Same as the interface*, *White on Black*,
  *Black on White*). The virtual desktops of the Display tab and the web conference keep
  their own colours. A pool host running an older version draws the schema as before: a white
  sheet on the dark page.
- **Login**: the directory account, or (anonymous mode) a display name and a language; in
  proxy mode the web server in front has already asked, there is no login page.
- **Projects**: the user's running projects on the whole pool (Open, Close), "Open a lab" (the
  lab tree with its titles, in the order the `titles.json` of each directory sets, by file name,
  by title in the language of the page or by hand, the sub-directories first, the same tree as
  the Qt GUI's, with the subtitles a hand-made order may cut its list into, each a row of text
  above the first entry of its group; under the tree, the `README.md` of the directory being browsed, in the language
  of the page when the directory has a `README.<lang>.md`: the top of the lab directory at
  first, a directory once it is opened, the directory holding it once it is closed, the
  directory of a lab once the lab is clicked, nothing for a directory without one, see *A text
  for a directory* in [Lab Authoring](lab-authoring.md); the **Details** button of the toolbar
  shows, in two columns at the right of the labs, the languages each lab exists in, as codes,
  the lab's own language first (`fr de en`), and the word *save* on a lab whose projects can be
  saved and restored: not pressed the first time, then as the user left it (kept by the browser
  with the other settings; it was the *Languages* button before, and a user who had pressed
  that one finds it pressed), and not there while no lab of the list has either detail (they
  come from the `titles.json` of the lab directories, see *The details of a lab* in
  [Lab Authoring](lab-authoring.md)). The word *save* is shown only where saving works: on a
  site with the saved projects (`[saves]`, see [Saved projects](web-configuration.md#saved-projects)), to a user with a personal
  account; the portal leaves the mark out of the lab list it sends anybody else. Then the
  Flavor form when the lab has one; no form is shown for a lab whose directory gives it a
  flavor (the option `"@flavors"` of its `titles.json`): the project starts with that flavor
  at once (see *The flavor and the attributes of a lab in its directory* in
  [Lab Authoring](lab-authoring.md));
  the progress of the pulls and deploys); with no running project the page shows the SRE logo in large, as the Qt GUI does
  when no project is open. An instructor's cards say the mode of each project (Standard /
  Instructor mode / Debug mode, the words of the Open page), the two non-standard modes also as
  a coloured suffix after the title. Logout asks what to do with the running projects: close them (each
  as a Close does: the last evaluation when the lab asks for it, then `sre stop`; the dialog
  waits for every answer) or leave them running; with no running project the button logs out
  at once.
- **A project**: the tabs of the Qt GUI. The schema is drawn by the agent (graphviz) with the
  same options (lines, spacing, order, icons); the questions and the forms are the same; the
  evaluation table has the same parts, subtotals, bonuses and colours, and from the click on
  *Start evaluation* until a new evaluation is allowed the button is hidden as in the Qt GUI:
  *Evaluation started at HH:MM:SS, running for N s* stands in its place while the evaluation
  runs, its count of seconds going up, then the countdown of the lab. **Every open page of the
  project shows the evaluation that runs**, not only the one that clicked: another page of the
  same user, a page opened or reloaded meanwhile, and the pages of the other people on the
  project, which name who started it (*Evaluation started at HH:MM:SS by Alice A, running for
  N s*); the *Link state* column of the Networks tab follows the links of the machines while a
  page shows the tab ([The state of the links](switches.md#the-state-of-the-links)): the agent
  runs one `sre links --follow` per project (about 80 MB), whatever the number of pages, ends it
  ten seconds after the last one left the tab, and sends each page the machines its user may
  know; the terminals are
  `xterm.js` terminals on `sre connect`: every Connect button of the Machines and Networks tabs
  opens a new one on its device in a **floating window** over the page (like the external xterm
  of the Qt GUI: `gw`, `gw (2)`, …; the window stays while the tabs change, is dragged by its
  title bar, resized by its bottom-right corner and closed by its ×, and takes the font size and
  the colour scheme of the Terminals tab), the two selects of the Terminals tab open one on any
  device (the machines open to the students and the managed switches) as a sub-tab or in a
  window, the ⧉ of a sub-tab moves its terminal into a window and the dock button of a window
  brings it back as a sub-tab (the same shell goes on), the × of a sub-tab or of a window closes
  it, `terminals_per_device` caps them; the sub-tab shown is tinted with a line of the accent
  colour under it, and the window of the terminal last used (chosen, clicked or typed in) has a
  border and a title bar of the same colours (the spectators of a presentation see the
  presenter's). **Copy and paste in a terminal**: `⌘C` / `⌘V` on a Mac, `Ctrl+Shift+C` /
  `Ctrl+Shift+V` on Windows and Linux (the keys of the Qt GUI; `Ctrl+C` interrupts and `Ctrl+V`
  is a key of the programs, as in any terminal). The bar of the Terminals tab names the keys of
  the browser and, on Windows and Linux, offers `Ctrl+C` / `Ctrl+V` as well: `Ctrl+C` then
  copies when text is selected (the selection is cleared, so pressing it again interrupts) and
  `Ctrl+V` pastes instead of reaching the programs (the next page of nano, the block selection
  of vim). *Copy on selection* copies the text as soon as the mouse button is released; a
  browser accepts a copy from a page only for about five seconds after the press of a key or
  of a mouse button, so after a selection that took longer to drag the page says that nothing
  was copied, and the copy key copies it. Both choices are kept per browser. `Ctrl+Insert` /
  `Shift+Insert` and the Copy and Paste entries of the browser's right-click menu work whatever
  the choices, and so does the middle click on Linux, which pastes the primary selection of the
  desktop (the text selected in a terminal becomes that selection in Chrome and Chromium, not
  in Firefox); in a program that uses the mouse (vim with `mouse=a`, mc) the text is selected
  with `Shift` held, on Windows and Linux; a terminal has nothing to cut. With a Firefox whose
  user took the permission *Override keyboard shortcuts* away from the site, `Ctrl+Shift+C`
  still opens the developer tools: `Ctrl+Insert` copies there. **In the rest of the project
  page** (the course text, the questions and their answer fields, the evaluation, the dialogs)
  the same keys work on Windows and Linux beside the browser's own `Ctrl+C` / `Ctrl+X` /
  `Ctrl+V`, as the Edit menu of the Qt GUI has them for every view: `Ctrl+Shift+C` copies what
  is selected, in the text of the page or in an answer field, and does not open the developer
  tools; `Ctrl+Shift+X` cuts what is selected in an answer field, and the answer is saved as
  after a typed change (Firefox took that key to switch the direction of the text of the field:
  the page keeps it from doing so, also in a terminal); `Ctrl+Shift+V` pastes into an answer
  field (the browser's own paste as plain text). On a Mac `⌘C` / `⌘X` / `⌘V` do all this
  already. *Copy on selection* also copies the text selected with the mouse in the course text
  and in the texts of the questions; never in an answer field (a word selected there to be
  replaced would take the place of what was to be pasted over it), nor in the rest of the page,
  nor on the page of a spectator of a presentation; the five seconds of the browsers hold there
  too. The screen of the Display tab keeps every key for the remote desktop. The
  Log tab appears for debug projects, and the Data
  tab for an instructor on one. *Export
  Schema to PDF* downloads the drawing of the Schema tab with its current options (never the
  hidden machines), rendered by the agent as the GUI's File → Export Schema to PDF does, unless
  the lab sets `export_schema_pdf = False`; the icons need `rsvg-convert` (`librsvg2-bin`) on the
  pool host, graphviz shapes otherwise. The Kathara export is not offered on the web.
  *Save Project* (when the site has the saved projects and the lab allows it) saves the project
  as it is now, with a comment; the machines keep running meanwhile.
  A terminal is a session shared by its viewers: the live sessions of the project that are not
  on the page are listed under the bar with a Join button (the same shell for everybody, the
  last 64 KiB of output replayed to the newcomer, the pty sized to the smallest window), a
  sub-tab or a window shows how many viewers its session has, and a session ends when the shell
  exits or when its last viewer closes it with its ×. A viewer that just goes away (the page
  closed, reloaded or cut, another project opened) leaves the session running for
  `terminals_linger` of the agent (120 minutes by default), listed *idle* meanwhile, and the
  page coming back to the project finds the user's own terminals again, sub-tabs and windows
  where they were on that browser, with the last 64 KiB of output (a page the browser kept in
  its back/forward cache, brought back by the Back button, joins its sessions again by itself);
  after a disconnection, Reconnect joins the same session again.
- **Hints**: a question of a lab may have hints ([Hints](lab-authoring.md#hints--hint)). Above
  the text of such a question the Questions tab has a button, *Show hint 1 of 3*: a click shows
  the next level in the text of the question, in green (a light green on a dark green in the
  dark theme), and the button then offers the level after it, until *All hints shown*. When the lab
  says what its hints do to the grade, the page first asks *Show hint 2 of 3?* with that text
  (*Cancel* has the keyboard; Esc takes no hint). The Evaluation tab shows that text above its
  table, or without one *Hints taken: 1 of 3*; nothing for a lab without hints. A hint taken
  appears at once on every open page of the project, and in the Qt GUI, without a reload; the
  answer being typed keeps the keyboard and its caret. The students of a shared project take
  its hints together. The text of a level is sent to the browser once it is taken, not before
  (*Security* below). Where a hint costs points, the hints follow the student from one project
  of a lab to the others
  (*The hints of the other projects of a lab* in [A pool of workstations](web-configuration.md#a-pool-of-workstations)): a hint taken in another project of the
  same lab, on the web site or in the Qt GUI of a pool host, appears in the question of this
  one without a reload, with the text this project has for that level, and the Evaluation tab
  then says *Taken in another project of this lab: 1* under the count or the text of the lab.
  A project whose hints are free takes none of them: its button offers the first level, as
  in a lab started for the first time.
  A lab whose file says `no_hints = True` offers no hint: no button,
  nothing in the Evaluation tab. When the hints of the lab **cost points** ([The cost of the
  hints](lab-authoring.md#the-cost-of-the-hints--hint_penalties)), the cost is written beside the button
  before each level, in the language of the page: *Penalty with this hint: -20% of the points of
  this question*, then the cost of the next level with what the hints taken cost now, then
  *Penalty of the hints taken: …*; the question a lab asks before a hint shows it too. A lab may
  have written this sentence itself ([The words beside the hint button](lab-authoring.md#the-words-beside-the-hint-button--hint_messages)):
  its message for the next level is then shown there instead, as plain text; the browser is sent
  the finished sentence, never the messages of the lab. The table
  of the Evaluation tab then has two more columns after *Grade*: **Hints** (`-20%` or `-0.5`,
  what the hints of the element remove) and **Final grade** (the grade less that penalty), also
  in the subtotals and the total, the mark being written in the *Final grade* column. The
  student's own evaluation shows the penalties of a self-evaluation.
- **Saved projects** (the link of every page, when the site has them: [Saved projects](web-configuration.md#saved-projects)):
  the projects the user saved, each with its lab, its comment, its date, its size and the groups
  it is shared with. **Restore** starts a new project from a save, with the progress of a
  start, and opens its page; the saved project stays as it is and can be restored again.
  **Share…** chooses the groups whose members may restore it, among the groups of the user
  (their department, their groups of the directory, the custom groups an instructor put them
  in), and edits the comment: a member gets a project of their own with the answers and the
  machines as they were saved; they cannot change nor delete the save. **Delete** removes it.
  The saves shared by others are listed under *Shared with me*. The page says how many saved
  projects the user keeps and may keep; at the limit, the save dialog lists them to delete one.
  Nothing is available during an exam of the user, and the save of an exam project is never
  made by its student.
- **Shared projects** (when the site has them: [Shared projects](web-configuration.md#shared-projects)). On the page of a project,
  the **Share** button: its dialog lets the owner choose whom the project is shared with
  (*Everybody*, or one of their groups) and share it; from then on the button counts who is on
  the project (*Shared · 2*: the owner and the participants whose browser shows its page now,
  never an instructor) and the dialog lists them, with **Remove** beside each participant and
  **Stop sharing**; while an instructor has not allowed the sharing of the project, or has
  forbidden it, the dialog says so instead. On the Open page, **Open a shared lab…** lists the
  running projects the others share with the user: its lab, its owner, since when, how many are
  in it. **Ask to join** sends the request; the owner gets a banner across the top of whatever
  page they are on, with a short sound, one line per student asking — **Accept** / **Refuse** —;
  accepted, the project opens in the browser of the student who asked. Their page is the
  owner's page without the *Close Project* and *Save Project* buttons, in its own colour
  (green), the owner named in the title; the terminals already open are joined when the
  Terminals tab is shown, and a self-evaluation run by one shows on the pages of all: that it
  runs, started by whom and for how many seconds, then its result and the wait that follows.
  The project then has a card on the participant's Projects page
  (*Shared by …*, **Open** and **Leave**). When the participation ends — taken out, the sharing
  stopped, the project closed — the page says so and stops; the project goes on for the others.
- **A presentation**: when an instructor presents a project to the class (*Present* below), the
  page of every chosen student is covered by that project, read-only: every tab is there but
  nothing can be done on it, and the tab shown, the terminals open (the instructor's shells, in
  their exact size, at the largest font that fits; the instructor's floating windows float on
  the student's page too, at the same relative place and size), the question selected, the drawing options
  of the schema, the instructor texts and the virtual desktop (view-only) follow what the
  instructor does; so does the position inside the tab: the scroll of the text, of the question
  (its description and the list of titles), of the tables and of the log (the line at the top of
  the instructor's pane is at the top of the student's, whatever the size of their window or
  their font size), and the pan and zoom of the schema. The instructor's mouse pointer is drawn
  on the student's page too, an arrow carrying the instructor's name, and what the instructor
  selects — in the texts, the question, the tables, the log, the schema, or in a terminal — is
  highlighted there (in a terminal: selected in the student's read-only terminal, in lavender);
  both are placed on the element, the word or the terminal cell the instructor's mouse is on,
  never at the same pixel, so that a student with another window size, font size or word wrap
  sees the pointer on the same word. The Evaluation tab shows the table of
  the instructor's page as it is (the letters of their own self-evaluation included), again
  after each evaluation, and, while a self-evaluation of the project runs, the same message as
  the other pages in the place of the button. The title bar of the presented project is coloured (lavender) and names the
  instructor presenting it. The student's own page is untouched underneath, terminals included:
  when the presentation ends it is back as it was. Every page of the student is covered, a page
  opened in another tab while the presentation runs included.

### Instructors

Who is an instructor is decided by the directory, the role being the OR of the tests configured
in `web.toml` (a test whose key is empty is skipped):

- `instructor_groups`: the user is a member of one of these groups (DNs), through the
  `memberOf` attribute of their entry or, with `group_filter = "(member={dn})"`, a search of the
  groups under `group_search_base` (`search_base` without it);
- `instructor_filter`: the user's own entry matches this LDAP filter (a BASE search on their
  DN), `"(gidNumber=2000)"` by default — the primary group; a site with the memberof overlay may
  write `"(memberOf=cn=teachers,ou=groups,dc=example,dc=org)"`; `""` disables the test;
- `group_search_base` + `instructor_group_filter`: a group found under that base names the user
  (`{login}` and `{dn}` are substituted, filter-escaped), by default a `posixGroup` of gid 2000
  listing the login in `memberUid` (the group search that needs no overlay; a `groupOfNames`
  site writes `"(&(cn=teachers)(member={dn}))"`); setting `group_search_base` enables the test.

In LDAP mode the portal runs them when the user logs in (the role is kept in the session cookie:
a change applies at the next login). In proxy mode the reverse proxy authenticates and the tests
are run on the request headers (`instructor_groups` on the groups header, `instructor_values` on
`instructor_header`: any attribute `mod_authnz_ldap` exports) and, with `ldap_roles = true`, by the
portal itself with the `[auth.ldap]` settings for the login the proxy gives (the service account
or an anonymous search finds the entry, then the same three tests; the entry's `attr_group` is
read at the same time, so with that key set the lookup runs for the users the headers already
made instructors too, who keep the role whatever the directory says), the result being cached
per login for `ldap_roles_ttl`; a directory failure makes the login a student without group for
a minute (logged once) rather than the site unavailable. `ldap_groups = true` does the group part
alone: the directory gives the group of a user whose header carries none, the roles stay those
of the headers (the production case: `gidNumber` exported by Apache, `departmentNumber` read
by the portal for the owners of the Qt GUI projects on the Watch page).

What an instructor gets:

- **Watch** (the link in the header, `/watch`): every running project of every reachable host,
  one row per project with its host, owner (the login), name (the full name of the answers
  metadata, or the directory's for a project of the Qt GUI when the portal reads it, above),
  the owner's student group when the site configures one (`attr_group` /
  `header_group`), lab, start time, the **last action** of its owner (how long ago the student
  last did something on the project: a key pressed, a click or a turn of the wheel anywhere on
  their project page, which reports them on its events socket at most every 10 s — a tab
  change, a question picked, the course read, the virtual desktop —, and what the agent sees
  by itself, to the second: the input of a terminal, an answer, an evaluation, a state; a
  mouse that only moves is no action. The owner's actions only: what an instructor helping on
  the project types and what the spectators of a presentation do never count, so the column
  tells whether the student is at work. The agent keeps the time across its restarts; the
  cell is blank for a project the student uses from the Qt GUI only, and for a host whose
  agent is older than the column), the age
  of its last archived evaluation, its grade and mark (exo-eval scope, as `sre watch` shows
  them), its errors and warnings, the number of self-evaluations the student has run (the
  agent counts the lines of the project's `.private/auto_eval.log`, one per `sre eval
  --auto-eval` of the student: live, whereas the `auto_eval_count` of an archive, the AUTO-EVAL
  column of `sre watch` and the Self-evaluations column of the Archives page, is the count
  before that evaluation), its open terminals, the **clients** of its owner on it (how many
  browsers of the owner show the project's page, plus one when the owner has the Qt GUI open
  on the project's host, which shows every project they have there — the tooltip of the cell
  says so; nobody else counts: neither an instructor who opened the page nor the spectators of
  a presentation; blank for a portal older than the column), whether the web or the Qt GUI
  runs it, and the **container engine** that runs it (`kathara`, `podman` or `kathara-kvm`, as
  the project's origin file records it; blank for a project started before the engine was
  recorded; the students are never told it); sortable by any column, filtered by text (host,
  owner, group, lab, engine) and, with a group source,
  by the select listing the groups by kind (the departments of the rows, the directory groups
  and the custom groups of the Groups page, [User groups](web-configuration.md#user-groups); every group, one group, or *No
  group*: the projects whose owner has no department, those started on the Qt GUI carrying none
  unless the portal reads the directory, above), the chosen group kept in the URL
  (`?group=kind:name`, a bookmark per class group) and remembered by the browser
  (`localStorage`): the page comes back with the group chosen last, through the *Watch* link
  of the header or in a new tab, until another group or *All groups* is chosen, a link with
  `?group=` winning and becoming the remembered one; refreshed every 5 s; a row whose last evaluation had errors is
  red, one without an evaluation younger than 15 minutes (or twice the lab's evaluation
  interval) is amber; every other row is lightly tinted, over its colour, so that a long line
  is easy to follow (the two tables of the Clients view too). Open goes to the project, Close
  stops it. The agents read the archives of
  their own host (`params.archive_dirs`) on demand, nothing is scanned while nobody watches.
  As in `sre watch`, the page also shows the details: a **click on a row** opens a dialog with
  the last archived evaluation of the project (the owner, the lab and the host in the title,
  the date of the evaluation, the table of its grade elements with the parts, the subtotals,
  the bonuses, the total and the mark, then the errors and the warnings of the run; *Open the
  project* goes to its page; Esc or *Close* goes back), and a **click on the lab cell** of a
  row opens the summary of that lab for the rows shown (the text filter and the group select
  apply, so a class group alone when wanted; the lab is the file really run, so the projects
  started through a course directory's symbolic link to a lab and through the lab's own path
  are one lab): a matrix with one row per project and one column
  per grade element (numbered, the element as the tooltip of the number, the parts as a header
  row; a cell is the grade, or the OK / MEH / FAIL letter, coloured like the evaluation table;
  Total and Mark last, then, for a lab with hints, a **Hints** column: the levels the student of
  each project has taken, of those the lab offers, as the column of the table tells them now; a
  project never evaluated says so), the rows *Max*, *Average* and
  *Success* (how many of the evaluated projects got the full grade) below it, then the table of
  the elements with their maximum, minimum, average and distribution of the grades (`1.5(2)
  3(7)`), a subtotal row per part, as the lab summary of `sre watch`. The elements of the
  projects are matched by their title, whatever the language of each student. A **click on
  the group cell** of a row (when it holds a group) opens the same summary for that lab
  restricted to the whole group: every project of the lab on the pool whose owner has that
  group, whatever the text filter (the lab cell keeps the rows shown; an empty group cell opens
  the last evaluation like the other cells). Both dialogs
  follow the polls: a new evaluation of the project, or of one of the projects of the lab,
  reloads the content (so does a hint taken by a student of the lab, for its summary), a
  project closed is said so. Reading the results of a student this way
  never counts as their activity (their project's idle clock is left alone).

  The page has two views, chosen by the **Projects** and **Clients** buttons of its toolbar
  (the buttons of the History page). It always opens on the projects, the table above;
  `?view=clients` in the address opens the clients (a bookmark), and the view is never
  remembered. The **Clients** view tells who is connected, in two tables refreshed every 5 s,
  sortable by their headers, to which the text filter and the group select of the page apply:
  - **Local GUI**: the users who have the Qt GUI open on a pool host, one row per user and
    host (the host, the login, the name — the directory's when the portal reads it, as for the
    projects of the Qt GUI —, the group, and when the GUI was started). The agent of each host
    finds them among the processes of its machine (a Python interpreter running
    `sysreseval.py`, the processes of the lab containers left out) and reports them in its
    status (`gui_users`), so a GUI open without any project is listed, and the list follows
    the status polls (a few seconds). A host whose agent is older than this, or whose agent
    was started on another projects directory (`--pub-dir`), reports nobody.
  - **Web portal**: the browsers connected to the portal, **one row per browser**: the user
    (login, name, group, role), the browser and its version, its system (with *mobile* for a
    phone or a tablet; the full `User-Agent` as the tooltip), since when it is connected (the
    start of its session) and the pages it shows — a project page as a link to that project,
    named by its lab and its owner, any other page by its path. A tab may stay open long after
    its project: the row of a browser showing a project that is closed, or whose host is off,
    is **red**, and that page says so in bold, without a link (the browser is connected all
    the same, and the Projects view has no such project). The tabs and windows of one
    browser are one row listing their pages; a second browser, another device or a private
    window is another row, so a user connected twice has two rows. The portal tells the
    browsers apart by a random identifier each one keeps in its local storage and sends with
    the presence socket of its pages (never logged, never shown), or, when the browser refuses
    the storage, by its address and `User-Agent`. A page the user has left does not count,
    even while the browser keeps it in its back/forward cache with its socket open: the page
    tells the portal when it is left and when it is shown again. The **Address** column (the
    address of the client, as the connection log records it) is shown to the
    **administrators** only: the portal does not send the addresses to the other instructors.
- **Sharing on the Watch page** (when the site has the shared projects): the **Sharing** column
  says, for each project that can be shared, what holds for it — *allowed* / *forbidden* (an
  instructor decided), *allowed (default)* / *not allowed (default)* (the `[sharing] allowed` of
  the site), or *shared · n* with the number of its participants (the tooltip: with whom, and how
  many are on the project now); the column sorts the shared projects first. A click on the cell
  opens the dialog of the project: the decision for it (default of the site, allowed, forbidden —
  forbidding ends a sharing in progress), and while it is shared its owner and its participants,
  those on the project now marked, **Remove** beside each participant (the others go on) and
  **Stop sharing**.
- **The selection of the Watch page**: a checkbox per row and the one of the header (the rows
  shown, so after a filter or a group: a whole class at once) fill a selection the polls keep;
  the bar above the table acts on it. **Allow sharing**, **Forbid sharing**, **Default
  sharing**: the decision for every selected project at once. **Close projects…**: after a
  confirmation listing them, the selected projects are closed by the portal in the background,
  eight at a time, each as its *Close* button does (the last evaluation when the lab asks for
  it, then the stop); their rows are greyed meanwhile, the page may be left, and a message says
  how many were closed, and why one was not.
- **Users** (the link in the header, `/users`): who the site knows, one row per user, and
  what the other pages tell of one of them, in one place. The list holds the people of the
  directory (when one is configured: [User groups](web-configuration.md#user-groups)) and every login the site has a trace
  of: connected now, owner of a running project, a session in the connection log during the
  last 365 days, an evaluation in the archives table. Its columns: the login, the name, the
  group (when a group source is configured), the **Role** the site last saw (nothing for a
  login it never saw: a student evaluated at a workstation who never opened the site has
  none), **Connected** (the browsers showing a page of the site, the local GUI on a pool
  host), the running **Projects**, the end of the **Last session** (with
  `[access_log.database]`; *now* while a session is open), the number of **Labs** the user was
  evaluated in and their **Last evaluation** (with the archives table). The page opens on the
  *Users seen*; the *Show* select also offers *Connected now* and, with a directory,
  *Everybody* (who never came as well); the *Group* select keeps the members of one group of
  any kind. Both are asked of the portal, which lists 5000 users at most and says so when
  there are more: choose a group then. The filter (every word in the login, the name or a
  group) and the *Role* select apply as typed, and a click on a header sorts. The page opens
  with the connected users first, in green, then the last seen first. The Connected and
  Projects columns follow the site every 10 s; the other columns are read again by *Refresh*
  (the portal reads its two tables every two minutes at most, and only what was written since
  for the sessions).

  A click on a row shows that user in place of the list: a card (name, login, role, groups,
  the e-mail address their last evaluation told, whether they are connected and since when,
  how many running projects, labs, evaluations and saved projects) and five tabs, each read
  when it is first shown:

  - **Overview**: what they do now (their browsers with the pages they show, their local GUI,
    their running projects) and their labs, one row per lab file: the projects running, the
    number of projects and of evaluations, the first and the last evaluation, the best grade
    with its mark, the last grade, the levels of hints taken, whether an exam. A click on a
    lab opens its evaluations.
  - **Projects**: their running projects with the columns of the Watch page (a click opens the
    evaluation, as there), the projects of other students they take part in or asked to
    join, and their saved projects.
  - **Evaluations**: the table of the Archives page for that login exactly (the *Student*
    filter of the Archives page takes the beginning of a login), with a lab, the same *Show*
    choices, a *From* / *To* window and the exam flag; a click opens the evaluation, with its
    archive file when the portal has them. A link opens the Archives page on that login (its
    *Student* filter: the logins that begin with it), for the reports and Moodle.
  - **Connections** (with `[access_log.database]`): over the last 7, 30, 90 or 365 days, the
    time connected, the number of sessions, the first and the last time seen, the projects
    started and used, the evaluations asked, the time on the project pages and the requests;
    the time per lab; then the sessions one by one, those still open first, in green (start,
    end, duration, requests, labs, what closed it).
  - **Groups and exams**: the department, the directory groups, the custom groups with who
    added the user and when, the group priorities of the pool that name the user or one of
    their groups, and the exams they are in the audience of or have a record in (the window,
    the phase, their own start and end, the extra time).

  *Previous* and *Next* walk the list as it is filtered and sorted. The address of the page
  holds the user, the tab and the filters of the list (`/users?user=amartin&tab=evaluations`):
  a link reproduces the page, and the Back button of the browser returns from a user to the
  list as it was. A login nobody has says so. Without a database the Evaluations and
  Connections tabs say what to set in `web.toml`, and the list shows who is there now.
  Nothing is changed from this page: each tab links to the page where one acts (Watch,
  Archives, Saved projects, Groups, Pool, Exams). Two logins that differ by their case are
  two users, here as everywhere on the site. Every instructor reads the sessions and the
  times of any user, other instructors included; the client addresses are for the
  administrators (*Administrators* below).
- **Archives** (the link in the header, `/archives`): the evaluations collected into the
  database ([The archives of the evaluations](web-configuration.md#the-archives-of-the-evaluations); without `[access_log.database]` the page
  says so), the closed projects included. The **Evaluations** view lists them newest first, one
  row per evaluation with its time, the student (login, name, group when a group source is
  configured), the lab, the pool host, the start of the project, the grade and the mark
  (exo-eval scope), the errors / warnings counts, how many self-evaluations the student had run,
  how many levels of hints the student had taken when the evaluation ran (the **Hints** column,
  for a lab with hints: *The hints of the students* below)
  and whether it was an exam; a row whose evaluation had errors is red. The form searches by
  *Student* (the beginning of a login, or a part of a name), *Group* (a group of the table, with
  suggestions), *Lab* (a part of its name, with suggestions), *Host*, a *From* / *To* window on
  the evaluation time and the exam flag, and chooses what to *Show*: **the last evaluation of
  each project** (the default: the final result of every project, among the evaluations matching
  the window, the host and the exam flag), **the last evaluation of each student** (one row per
  student and lab) or **every evaluation** (the progression of a project). *Rows* and the
  *Older* / *Newer* buttons page through the result; a click on a login, group, lab or host cell
  filters on that value; the filters and the view are kept in the URL (a search can be
  bookmarked or shared; `?open=<id>` opens one evaluation: a link to a result). A **click on a
  row** opens the evaluation as the Watch page's dialog
  does (the student, the lab and the host in the title, the time of the evaluation and of the
  start of the project, the table of its grade elements with the parts, the subtotals, the
  bonuses, the total and the mark, laid out by the browser from the stored elements exactly as
  the agent lays out the evaluation of a running project, then the errors and the warnings of
  the run). When the portal has the archive files (`[archives] directory`: [The archive files](web-configuration.md#the-archive-files)),
  that dialog has a button **Archive file…** opening the file of the evaluation over it,
  as `sre cat` shows it, one tab per section: **Tests** (per machine and step, each command run
  with its exit code — a timeout is said so —, its time limit and its output; the machines are
  folded when the archive holds more than twenty commands, *Unfold all* opens them),
  **Answers** (who answered: login, name, group, host, the program used, the exam fields; then
  each answer under the hash of its question, the answer of a form shown field by field: the
  text of the questions is not in an archive), **Data** (the data generated for the lab, the
  expected values among them), **Errors**, **Grades** and **Files** (the files the lab saved in
  the archive, each with a *Download* button); the title is the name of the file and the line
  under it says where it was found, its size and its date; *Download the archive* saves the
  `.zst` file, for `sre cat`, `sre check-eval` or `sre re-eval` on one's own machine. A file that
  is not found or cannot be read is said so in the dialog, with a *Retry* button. The
  **Summary** view (the second button of the toolbar; a lab is required: without
  one the view lists the labs of the archives, a click on one loads its summary; the search
  starts on the last evaluation of each student) is the lab summary of the Watch page
  for the evaluations found: one block per lab matched (the lab file really run, as on the Watch
  page: the evaluations of the projects started through a symbolic link to a lab are in the
  lab's block, and the lab filter matches the path started as well as the file), with the matrix of the students and
  the grade elements (Total and Mark last, then, for a lab with hints, the levels of hints the
  student had taken when the evaluation ran; the rows *Max* / *Average* / *Success* below) and the
  table of the elements with their statistics; a click on a row of the matrix opens the
  evaluation. The summary is computed on the 500 newest evaluations found at most (the page
  says so: narrow the filters). Searching the results of a class group is `Group` + `Lab` +
  *Summary*; the results of one student across the labs, `Student` alone.
  **Reports.** A checkbox at the left of each row selects evaluations (the header checkbox takes
  the rows shown; the selection is kept while paging and searching, the bar says how many are
  selected and how many are not on the page), and the bar under the filters downloads a
  **Spreadsheet** (what `sre sheet` gives: per lab, the table of every evaluation, the
  *Questions* statistics and the *Sessions* best grades), the **PDF reports** (what `sre
  outline` gives: a zip holding one PDF per student and lab, `<login>__<lab>.pdf`, and
  `outline.ods`, the summary) or the **Summary spreadsheet** (what `sre outline -o` gives: that
  `outline.ods` alone, one row per student and lab with the best evaluation, its time and the
  mark) of the selected evaluations. **A student is a login here, whatever the host**: the portal
  places each project on any host of the pool, so the instances of a lab a student opened several
  times are merged into one row, one PDF and one *Sessions* row even when they ran on different
  hosts (the two commands, run by hand on the archives of a host, keep one per login *and*
  hostname: the hostname is the student's workstation there, and tells apart the users of a
  shared account); the `hostname` of a merged row, and of the header of its PDF, is the host of
  the best evaluation, and each history table of the PDF is headed by the start time and the host
  of its instance. A selected evaluation stands for its whole project: every stored evaluation of the
  same projects goes into the reports (the history table of a PDF, every row of the spreadsheet,
  the best evaluation of the summary), as `sre sheet archives/` would do on a host; the *Options*
  disclosure unticks that (**Every evaluation of the selected projects**: the ticked rows alone
  then) and gives the flags of the two commands: **One report / row per project instance**
  (`--separate-instances`: a student who opened a lab twice gets two reports, or two summary rows,
  instead of one with two history tables), **"Bonus" before the label** (`--bonus-in-prefix`),
  **Evaluation history**, **Remaining time column** (exams) and **Group by part** (the PDF only:
  the two spreadsheets ignore them). At most 1000 rows may be ticked; the PDF reports and the
  summary spreadsheet may cover 150 000 evaluations (300 projects of 300 evaluations give their
  PDFs in about a minute), the spreadsheet 5000 (the page says so: narrow the selection or
  untick the option). The file is named
  after the lab when the selection is of one lab (`evaluations_dhcp_20261109-1430.ods`,
  `reports_dhcp_20261109-1430.zip`, `summary_dhcp_20261109-1430.ods`), is built by one agent
  of the pool (one of those the site names, where it names some: [The hosts that build the reports](web-configuration.md#the-hosts-that-build-the-reports))
  from the stored rows ([The archives of the evaluations](web-configuration.md#the-archives-of-the-evaluations)) in the language of
  the page, and is saved by the browser; the buttons read *Generating…* meanwhile, a few seconds
  for a class.
  **Moodle.** When the site names Moodle servers (`[moodle]` of `web.toml`), a fourth button,
  **Moodle…**, sends the PDF report and the mark of each selected student into an assignment of
  one of them, as the feedback file and the grade of that student, with your own Moodle account:
  connect, choose the course and the assignment (a link opens Moodle's form to make one), check
  who gets what, send ([Sending the reports to Moodle](web-configuration.md#sending-the-reports-to-moodle)). Where the site offers it, the way
  **With files** needs no connection: give the grading worksheet downloaded from the assignment,
  check who gets what, and download the worksheet with the grades and the zip of the reports to
  upload in Moodle yourself. The students and the marks of the dialog are those of the Archives
  table; when the reports a host built say otherwise, the dialog says so and sends nothing:
  click **Retry**, and tell the administrator of the site if it says so again.
- **Pool** (the link in the header, `/pool`): every host of the pool, one row per host with its
  state as `sre-web-tool list` shows it (the seconds and the failed attempts of a wake), its
  projects and terminals, its load, its free memory, the cores its projects are counted for
  and those they may use (*CPU*; *The load of a host* in [A pool of virtual machines](web-configuration.md#a-pool-of-virtual-machines)), what the whole host holds for
  projects (*Capacity*: its memory less `memory_reserve_mb` and its processors by `cpu_target`,
  as `14.6 GiB · 5.6 cores`, whatever its share) and the share of it its projects may fill
  (*Usable capacity*: its `total_usable_capacity`, as `50 %`; the tooltip of the capacity then
  tells the usable part), who occupies it, its uptime, its priority
  (`group:order`, *Priorities* in [A pool of workstations](web-configuration.md#a-pool-of-workstations): the lowest is used first), its flags (reserved for
  instructors, power, drain, *local drain* for a drain the host asked for itself and *local drain
  allowed* for a host that may ask for one (*local drain forbidden* when it was forbidden from
  this page; *A drain asked on the host* in [A pool of workstations](web-configuration.md#a-pool-of-workstations)), power off sent, restart sent, memory full (`project_memory_mb`,
  [A pool of virtual machines](web-configuration.md#a-pool-of-virtual-machines); with `capacity = "resources"`: *memory full* / *cpu full*
  for a host whose memory or processors hold no more project like those running, and *vm full*
  for a host whose virtual machine holds no more, the tooltip telling what that machine may
  take, holds and has left: *A host with a virtual machine* in [A pool of virtual machines](web-configuration.md#a-pool-of-virtual-machines)), and where the preload of the Docker
  images is: *preload queued*, *preloading 2/5* with the image as tooltip, *preload failed* with
  the error, *removing old images* with the image as tooltip and *prune failed* with the error
  (what the last removal took away stays in the tooltip), and *saves unusable* for a host whose directory of the saved projects is configured
  and cannot be used, [Saved projects](web-configuration.md#saved-projects)), the agent's version, the container engines the
  host may run a project with (the *Engines* column: the default one first and in bold; empty
  for an agent older than the column), whether the graphical machines of its projects get a
  virtual desktop (the *X11* column: *yes*, *unusable* with what its agent found as tooltip, or
  *no* when its `agent.toml` does not ask for them; *The Display tab* below), what the cables of a
  lab need with each of its engines (the *Network* column, one piece per engine in the order of the
  *Engines* column: `kathara: 3` for the network plugin of Kathara of the Docker daemon of the host
  and its version, `kathara-kvm: 3` for that of the virtual machine — its last answer, with when it
  was read, while the machine does not run, as long as its image is the same; `?` before it ever
  ran —, `podman: sre-cable` for the cable program of Podman; green for the build of the plugin the
  `sre` of the host installs and for the cable program there, orange for another build that has
  the cable (`no version`: built before plugins had a version number), red where the cables of a lab
  would be hubs (`no cable`, `no plugin`, `no sre-cable`); the tooltip gives the modes of the plugin,
  what it was installed by, the version of a Docker too old for the cables
  ([Docker 28 or later for the cables](installation.md#docker-28-or-later-for-the-cables)) and the
  error of a daemon that did not answer; the agent asks every
  minute; `sre-web-tool list` says `no cable` and `plugin outdated` in its STATE cell), and its last error
  (for a host with *saves unusable* or unusable desktops, what its agent found), the line
  of `sre-web-tool status` above the table (in red, with the reason, when the state file of the
  pool cannot be written: a restart of the portal would undo what is changed on the page);
  the state cell is green (up), amber (waking,
  occupied, exam, draining), red (off: the agent does not answer) or grey (disabled, muted
  text); every other row is lightly tinted, as on the Watch page; sortable by any column, filtered by host
  name (one or several words: the hosts whose name contains any of them, `a01 a02 h` for
  those two and every `h…` host), refreshed every 5 s. The buttons of a row are the commands
  of the tool: *Enable* (green) / *Disable* (red), *Wake* (light green; a host with a `mac` or a `wake_command`, while it
  is off), *Drain*, *Power off* (asked to confirm; allowed by the agent's `allow_power_off`,
  refused while the host has a project or a local session), each disabled with the reason as
  its tooltip when it does not apply. *Drain* does not apply to a disabled host, which the portal
  never powers off, unless its agent has `allow_power_off_when_disabled`. *Enable* also cancels a drain: the row of a draining
  host shows it in place of *Drain*, and the one of the bar applies to the draining hosts
  selected (not once the power off is sent: the host is going down); the *Enable* of a disabled
  host that drains says so in its tooltip. A checkbox per row (the one of the header ticks the hosts
  shown by the filter) selects hosts for the bar above the table: the count of the selected
  hosts (and how many the filter hides), the same five buttons, *Preload images* (the bar
  only: the selected hosts wait for their turn to pull the Docker images of the labs, see
  *Pre-loading the images* in [A pool of workstations](web-configuration.md#a-pool-of-workstations)), *Prune old images* (the bar only: the selected hosts remove at once
  the images that no lab installed there names and no container was made from, the old versions;
  a message tells what each host removed; see *Removing the old images* in the same section) and *Allow local drain* / *Forbid local drain* (the bar only:
  whether the selected hosts may ask for their own drain, until their next boot), each acting on every
  selected host its action applies to, one call per host run together (the tooltip says how
  many, the button is disabled when none; *Power off* and *Prune old images* ask once with the names; the failures
  come in one message, the selection stays). The value of the *Priority* column opens a small
  dialog to change the group and the order of that host, and *Priority…* of the bar sets the
  group, the order or both on every selected host, each keeping the number left empty (a whole
  room into another group: filter on its letter, tick the header's checkbox, give the group); the
  change applies at once and is kept across the restarts of the portal. The value of the
  *Usable capacity* column opens a dialog in the same way, to change the share of that host (a
  percentage from 1 to 100), and *Usable capacity…* of the bar gives one share to every selected
  host. A priority or a share that is not the one of the configuration is in bold, its tooltip
  naming the configured value. *Reset to initial settings*, next to the filter, puts the priority
  and the usable capacity of **every** host back to the values of the configuration (`web.toml`;
  the entry it was added with for a host added by hand): it first lists, in a dialog, the hosts
  that change and what changes on each (`a01: priority 2:3 → 0:0, usable capacity 50 % → 100 %`),
  and is disabled when no host differs; nothing else is touched (a host enabled or disabled, a
  drain, the group priorities). *Group priority…*, before it, opens the dialog of the hosts
  associated with users and user groups (*Group priority* in [A pool of workstations](web-configuration.md#a-pool-of-workstations)):
  one line per association (its users, its hosts, whether they are reserved, who made it and
  when) with *Edit* and *Remove*, *New…*, and *Remove all*, which asks first. The form of an
  association takes logins (typed, or picked among the suggestions of the directory), user
  groups (those of the Groups page; logins only on a site without any), the hosts (one line of
  checkboxes per room, the box of the room ticking all of them; the hosts selected in the table
  are ticked in a new association) and *Reserve these hosts for these users*. The change
  applies to the next project started; a host of an association has the flag *group priority*,
  a reserved one *reserved for groups*, the tooltip of the flags naming the users of each of
  its associations. A user group that no longer exists and a host that left the pool are shown
  in italics. A line in bold under the summary of the pool says how many associations there
  are (*Group priorities: 2*, also when there is none). Adding and removing hosts, and restarting the
  agents (`restart`, shown as the flag *restart sent* while it lasts), stay with
  `sre-web-tool`. Every action, of a row or of the bar, is an `admin` line of the connection
  log with the instructor's login.
- **Projects** stays the instructor's own projects (Watch holds the others).
- **A student's project**: the student named in the project bar after the lab title (full
  name and login, from the answers metadata; the login alone when the file has no name);
  every tab, the devices all open (the privileged `sre connect`), the
  answers editable (what the instructor types goes into the student's answers file, whose
  metadata stays the student's: the Watch page and the archives still name the student; every
  save of either page is pushed to the open pages of the project, so the student's page shows
  the instructor's text within a second and the instructor's page the student's); the top of
  the page (the site bar and the project bar) takes the **helper
  colour** (teal) on the instructor's browser only, a reminder that the project is not theirs
  (the student's page stays grey; the presentation colour replaces it while the project is
  presented); the Terminals tab **joins the student's live terminals** when it opens (the
  instructor sees the student's shell and may type in it, the student sees the same; a closed
  sub-tab is not joined again), and the selects offer a **private terminal** (the student does
  not see it in their list; what the instructor types there stays with them) or a shared one,
  the Connect buttons a private one in a window; a terminal on a device the student cannot open
  themself (a closed machine or switch, a hidden machine) is **always private**, whatever the
  choice: the shared kind is greyed for it and the agent makes the session private anyway;
  the Evaluation tab opens on the **last archived evaluation** of the project (date, errors in
  the tooltip), shows each new one by itself (the periodic evaluations of the lab, the student's
  own, another instructor's: the agent tells the open pages) and *Start evaluation* runs a
  privileged `sre eval` (no cooldown, nothing counted on the student's side, the exo-eval marks);
  while the student's self-evaluation runs the instructor's page says so in place of its button
  (*Evaluation started at HH:MM:SS by …, running for N s*), whereas the instructor's own
  evaluation is shown running on the instructors' pages alone, never on the student's, which
  is not shown its result either;
  the states apply through the privileged path too. All this is for somebody else's project: on
  their own, an instructor is the student (see *Instructor mode* below).
- **The hints of the students**: on a student's project an instructor reads the hints the
  student took, in the text of the questions, and takes none (the button is greyed: *The hints
  of a project are taken by its student.*); the students watching a presentation take none
  either. The Watch page has a **Hints** column after *Self-evaluations*, *2 / 5* for two
  levels taken of the five the lab offers, live and sortable; it is shown only while a running
  project is of a lab that has hints. The Archives page has a **Hints** column at the same
  place: how many levels the student had taken when the evaluation ran, *3*, or *0* for a lab
  with hints none of which was taken, and nothing for a lab without hints; there is no "of 5"
  there, since an archive records the hints taken and not how many its lab offers. It is the
  number of the `hints` column of `sre sheet` (a hint passed on from another project of the
  lab counted like the others), the server counts it in the details of the rows of the page
  (`JSON_LENGTH`, which asks nothing more of the server than the page already does), and the
  column is shown only while an evaluation of the page is of a lab that has hints. The lab
  summary of both pages has a last column **Hints** on the same condition: on the Watch page
  the levels each student has taken now, of those the lab offers (the dialog follows a hint
  taken while it is open), with the levels of the lab in the row *Max* and the average of the
  levels taken in the row *Average*; on the Archives page the levels taken when each
  evaluation ran, and their average. The evaluation detail of the Watch page, the detail of
  an evaluation of the Archives page and the view of an archive file (its *Hints (N)* tab)
  list the hints taken when that evaluation ran: the question, the level, the time. A hint the
  student took in another project of the lab, passed on to this one (*The hints of the other projects of a lab* in [A pool of workstations](web-configuration.md#a-pool-of-workstations)),
  has a `*` after its time, and a line under the table says *\*
  taken in another project of this lab*; the column of the Watch page counts it like the
  others. (Only a project in which a hint costs points is passed any: where the hints are
  free, these lists and counts hold what was taken in the project itself.) The reports of the Archives page have the `hints` columns and the *Hints taken*
  table of `sre sheet` and `sre outline`. When the hints of a lab cost points, the evaluation an instructor
  runs on a student's project, the evaluation detail of the Watch page and the detail of an
  evaluation of the Archives page have the columns **Hints** and **Final grade** with the
  penalties of an evaluation by the instructor (those the marks of the reports count), and the
  reports the columns of `sre sheet` and `sre outline`; the table of a debug project has the
  grade, the penalty and the final grade of each kind of evaluation, nine columns in all. For
  such a lab the instructors are also told what an evaluation **would have given had the
  student taken no hint**: the Watch page has a **Grade without hints** column after *Mark*
  (the sum of the grades obtained in the last evaluation of the project over the maximum, *13.5
  / 16*, the mark without hints as its tooltip; sortable; shown only while a row has the
  value), the Archives page the same column after *Mark* for the evaluations of its page
  (hidden while none has the value; the server reads the two numbers out of the details of
  the rows of the page, chosen first and from the columns alone, with `JSON_VALUE`, which
  MariaDB has since 10.2 and MySQL since 8.0.21), and the lab
  summary of both pages a **Total without hints** column after *Mark*, with its *Max* and
  *Average*. An evaluation tells these numbers only when the hints of its lab cost points in
  an evaluation by the instructor; one archived by an sre that did not record them yet shows
  nothing there until it is graded again (`sre re-eval`, with `--update-web` for the Archives
  page). They are for the instructors alone: nothing a student's browser is sent has them,
  neither the evaluation tables nor the PDF reports show them, and of the reports of the
  Archives page only the spreadsheets have the columns of `sre sheet` and `sre outline`. On a
  debug project or a project in instructor mode of their own,
  an instructor sees every level while the *Instructor mode* button is on (and the audience
  of a presentation of it then does too), the levels taken while it is off, and takes the
  hints with the button like a student. In such a project of a lab that ignores its hints
  (`no_hints = True`), the *Instructor mode* button still shows their texts, and there is no
  button to take one; the projects of that lab count for nothing in the Hints column.
- **The parameters a script adjusted for a project.** A lab may name a script that decides,
  when a project starts, some of its parameters for that project alone (numerical grades or
  letters, the levels of the hints offered, the flavor…: `adjust_parameters`, see
  [Parameters adjusted at the start of a project](lab-authoring.md#parameters-adjusted-at-the-start-of-a-project-adjust_parameters)).
  The evaluation detail of the Watch page and the detail of an evaluation of the Archives
  page then end with a table **Parameters adjusted at the start of the project**: one row per
  parameter with its value, the flavor when the project started with the one of the script,
  and the path of the script under it. The view of an archive file shows the same record with
  the grades, and the spreadsheets of the Archives page have the column of `sre sheet` and
  `sre outline`. An evaluation of a project nothing was adjusted for shows nothing there.
  This is for the instructors alone: a student sees what the parameters do, never that a
  script chose them (*Security* below). The script is told the login of the user, that the
  project is one of the web site (`origin`), whether an instructor starts it (instructor
  mode, debug mode, a chosen engine) and whether it is the project of an exam; it is not
  told the role nor the groups the portal knows for the user.
- **Focus student on project**: the toggle button of a student's project page (off by default)
  brings the student to what the instructor is looking at. While it is on, every page of the
  student that does not show the project goes to it (now, and any page they open later: the
  student stays on the project until the button is turned off), the top of both pages (the
  site bar and the project bar) takes the **focus colour** (a deeper teal than the helper
  colour, which comes back on the instructor's page when the mode is off), the student's page
  names the instructor following them, and the two pages share the **tab** shown, the
  **terminal** last gone to, sub-tab or floating window (a terminal the student may see: their
  own sessions and the shared ones, joined by both: a terminal one page shows is joined by the
  other, as a sub-tab, when it has not got it; a private terminal of the instructor is never shown nor named to the student,
  whose page keeps its sub-tab while the instructor is on one; a page brought to the Terminals
  tab by the focus opens no terminal of its own, as it does when its user clicks the tab for
  the first time) and the **question** selected,
  in both directions: whichever page changes one of them, the other follows, the last change
  winning.
  The student's page also shows the instructor's **mouse pointer** (an arrow with their name)
  and what the instructor **selects**, as the pages of a presentation show the presenter's: on
  the same paragraph, table cell or tab button, on the same row and column of a terminal both
  pages have, whatever the sizes of the two windows (nothing is drawn while the student is on
  another tab). A selected text is highlighted without touching the student's own selection; a
  selection in a terminal becomes the selection of the student's terminal. One way only: the
  instructor does not see the student's mouse. Nothing is sent of a private terminal of the
  instructor, nor of a place in a text the instructor reads with the instructor fragments
  shown (the *Instructor mode* button on the Informations, Questions and Apply Configuration
  tabs: the student's page has not got the same text).
  Unlike a presentation, the student keeps every control: they type in the terminals, change
  tab, open terminals, answer questions (and the instructor may write in the answers too, both
  pages showing the same text). The button's tooltip says whether the student's page
  follows. A reloaded instructor's page goes on focusing; closing it for a minute, closing the
  project, or turning the button off releases the student (their page stays where it is, grey
  again). Any instructor may end a focus; a student is in one focus at a time (the newest
  wins, an older one still running comes back when it ends).
  **A colleague's project**: when the project belongs to another instructor, its owner is not
  kept on it. Their pages are brought to the project once, when the focus starts (or when they
  come to the site, if they were not there); after that they are free to open any other page —
  another project, the Watch page… — which shows a bar in the focus colour, *Followed by* the
  instructor's name, with *Back to the project*. Whenever the owner is on the project page, the
  two pages are in step as above.
- **Instructor mode** on the Open page: the instructor's own project started with
  `sre start --instructor-mode` (the instructor texts kept in `info.json`, every state listed,
  the states logged): the *Instructor mode* button of the project page then shows the
  `instructor()` texts of the Informations and Questions tabs, every state and the Log tab, as in
  the Qt GUI. A student's project holds no instructor text (the CLI strips them), so the button
  does not appear there. The Evaluation tab of the instructor's own project is the student's
  one, as in the Qt GUI: *Start evaluation* runs the self-evaluation (`sre --user eval
  --auto-eval`, the cooldown of the lab, the letters OK / MEH / FAIL when the lab hides the
  marks with `no_mark_on_self_grade`) and the table it gives stays; the last archived evaluation
  is shown on somebody else's project only (an archive holds the numbers).
- **Debug mode** on the Open page: the third of the *Project mode* radios of the instructors
  (*Standard*, *Instructor mode*, *Debug mode*). The instructor's own project is started with
  `sre start --debug-web-project`: the debug project of `sre start --debug-project` (see *Lab
  Authoring*) with the lab given by its name, so that it keeps the lab name of the catalog and
  is grouped with the lab's other projects on the Watch and Archives pages. While *Debug mode*
  is chosen the lab tree lists every lab of the host, the exam-only and draft ones included
  (`GET /api/labs?all=1`, as the Exams page does; the selection is kept when the lab is still
  listed). The project page then shows what the Qt GUI shows for a debug project: every machine,
  the hidden ones in red, each with a Connect button, the *Full Schema* tab (the hidden machines,
  their links and the networks only they use drawn in red, whatever the *Instructor mode* button,
  which only switches the instructor texts there), every state, the Log tab with the states and
  the evaluations, the evaluation table with both scopes, no self-evaluation cooldown. One tab
  more than the Qt GUI, the last one: **Data**, the `Data` of the lab for this project (the
  fields of its `data.json`: the addresses, the secrets, every value the lab drew), as indented
  JSON, the way `sre cat --data` prints the `Data` of an archive and the Archives page shows it
  (the markers of the file kept: `{"__iface__": "10.0.0.1/24"}`). It is read when the tab is
  first shown; the file is written when the project starts and never again. **The `Data` is
  sent to an instructor on a debug project and to nobody else** (`GET
  /api/projects/{host}/{rln}/data`): the tab is listed for nobody else, and the servers decide
  whatever a page asks (*Security* below).
  `POST /api/projects` takes `instructor_mode` or `debug_project` (both together is accepted); a
  student sending either gets 403. **Presenting a debug project never shows its hidden machines
  to the students watching.** Their page has no *Full Schema*, *Log* nor *Data* tab (it stays on
  the tab it was showing while the presenter is on one of them), its machine and network lists have no
  hidden machine nor a network only hidden machines use, and a terminal the presenter opens on
  such a device is not shown to them; the presenter's pointer and selection there are not sent
  either. Nothing of the *Data* tab reaches them: not the `Data` (the portal refuses their
  request and asks no agent), nor where the presenter points, what the presenter selects or how
  far the presenter scrolled in it. Nor are they told which container engine runs the project,
  which a debug project tells its instructor. The rest follows the presenter as usual: the *Instructor mode* button still gives
  them the instructor texts, and every state is listed. An instructor in the audience is served
  under their own identity and keeps the whole debug page, but for the presenter's terminals on
  the hidden devices. What cannot be told apart is not filtered: a hidden machine named in a
  command the presenter types in the terminal of a visible machine, in a lab text or in the
  evaluation table reaches the students, as do the windows a hidden machine draws on the
  desktop of the Display tab.
- **Groups** (the link in the header, `/groups`): the user groups of the site by kind (the
  departments, the groups of the directory, the custom groups), their members, and the editing
  of the custom groups ([User groups](web-configuration.md#user-groups)).
- **Exams** (the link in the header, `/exams`): the exams of the web site, programmed for an
  audience of logins and/or groups and/or for machines of the pool (the exam of the Qt GUI
  there, without `sre set-exam`), followed and adjusted while they run ([Exams](web-configuration.md#exams)).
- **The host and the engine of a project**: two selects of the Open page, both automatic by
  default, so that an instructor who touches neither gets what a student gets. *Host* names a
  host of the pool, with its state and its projects (a host reserved for instructors is said
  so; greyed when it is off or full), or leaves the automatic placement: the least loaded host
  the instructor may use. *Engine* names the container engine of the project, and is shown
  only when the hosts of the pool allow two engines at least (*Container engines* in [A pool of virtual machines](web-configuration.md#a-pool-of-virtual-machines));
  *Automatic* lets the host choose, as it does for a student. Both only
  offer what the selected lab can run with: an engine the lab does not accept, or that the
  chosen host does not allow, is greyed, and so is a host that allows none of the engines
  left. `POST /api/projects` takes the optional `host` and `engine`; a student sending either
  gets 403. A project whose engine is named is started as an instructor-mode or a debug
  project is, by a privileged start: a lab that asks its flavor form at startup starts with
  its default flavor, or with the flavor its directory gives it (`"@flavors"` of its
  `titles.json`).
- **The cost of a lab**: two buttons of the Open page. *Lab costs* shows, beside each lab of
  the tree, what one of its projects is counted for on a host: the weight the lab declares, the
  containers its projects had, the memory and the cores, the projects measured and where the
  cost comes from (*The load of a host* in [A pool of virtual machines](web-configuration.md#a-pool-of-virtual-machines)). A lab the pool has never
  seen, without weight, shows the default cost. Hidden when the page opens, every time; a second
  click hides the columns again. *Costs table…*, next to it, opens the table of every lab the
  pool heard of, with the same columns: also the labs that are not in the tree shown (the
  drafts and the exam-only labs outside the debug mode, a lab started by its path), kept up to
  date while it is open. On a pool that measured projects with two container engines, the
  table has an *Engine* column and each lab is followed by the cost it has with each engine
  (*as the lab* while too few projects ran with that engine). The students have neither
  button, and `GET /api/pool/costs` answers 403 to them.
- **Present**: the *Present* button of a project page (the instructor's own project, or a
  student's) opens the list of the users connected to the site (a text filter, the groups of
  every kind with the number of their members connected: the departments, the directory groups
  and the custom groups of the Groups page, *Select all*): the chosen students, one by one
  and by group (a group takes its members connected now and those connecting later), see the
  project read-only on their own browsers (above). The top of the page (the site bar, the
  project bar and the bar under it) then takes the presentation colour (lavender), a reminder
  that the students are watching, and that bar tells how many students are in the audience and
  how many are watching; *Edit audience* changes the list, *Stop presenting* ends it (so does
  closing the project) and the bars are grey again. The spectators follow the instructor's
  page: the tab, the terminals the instructor opens (joined read-only: the students see the same
  shell, cannot type, and do not change its size), the question, the schema options, the
  *Instructor mode* texts, the Display tab view-only, the scroll of the tab shown and the pan and
  zoom of the schema (followed as the instructor scrolls, a few times a second), the
  instructor's mouse pointer (an arrow with their name, sent on the presentation socket about
  25 times a second while it moves over the panes, the tab bar or a terminal; nothing is shown
  while it is elsewhere) and the text the instructor selects (in the page, highlighted without
  touching the student's own selection; in a terminal, selected in the student's read-only
  terminal), and the
  Evaluation tab shows them the table of the instructor's page as it is, sent through the portal
  after each evaluation, in the instructor's language (the archive of the project holds numbers
  only, while the instructor's own self-evaluation may be letters). A reloaded page goes on
  presenting; a page closed for a minute ends the presentation. A student is in one presentation
  at a time (the newest that includes them), and falls back to the previous one when it ends.
  **An instructor in the audience** sees the presentation as a student does, but is not kept
  under it: the bar of the presented project has a *Leave the presentation* button, which gives
  their own page back, in every tab of their browser. They then work as usual, a bar in the
  presentation colour naming who *is presenting a project*, whose *Watch the presentation*
  button brings it back as long as it runs (they stay in the audience meanwhile, without
  counting among those watching).

- **Webconf**: the button of the site bar (when `[bbb]` of `web.toml` names a BigBlueButton
  server, [Web conference](web-configuration.md#web-conference-bigbluebutton)) opens the rooms: start one for chosen students and groups,
  join a colleague's as a moderator, change its audience, end it. The students put in a room get
  the client in a window over their page.

- **Talk privately**: on a student's project, next to *Focus student on project*: the student is
  invited to a conversation of the two alone, voice and text (a banner, *Join* / *Not now*); once
  they join, both browsers show a private room instead of the class conference, and come back to
  it when the conversation ends ([Private conversations](web-configuration.md#private-conversations)).

- **Saved projects**: on the page of every user, an instructor also has *All saved projects*:
  every save of the site with who made it and their group, a text filter (student, group, lab,
  comment) and the free space of the directory. An instructor restores any save (as a project
  of their own; *Restore in instructor mode* keeps the instructor texts and every state),
  shares it with any group, and deletes it. An instructor on a student's project may save it:
  the save is then the instructor's, the way to hand a prepared state of a lab to a class —
  save, *Share…* with the group, and each student restores their copy. The save of an exam
  project (an instructor's only) is never shared nor restored by a student.

### Administrators

An administrator is an instructor who may read the connection log on the **History** page (the
link in the header, `/history`). Who is one is decided in `web.toml`, by login or by group, and
a user who is not an instructor never gets the rights whatever the lists say:

- `[auth] administrators`: a list of logins, in every mode;
- in LDAP mode, `administrator_groups` of `[auth.ldap]` (DNs, tested like `instructor_groups`:
  the `memberOf` attribute, or the `group_filter` search) and `administrator_group_filter` (a
  group found under `group_search_base` naming the user, like `instructor_group_filter`; no
  default), run at login for the users the instructor tests accepted (the flag is kept in the
  session cookie, like the role);
- in proxy mode, `administrator_groups` of `[auth.proxy]` on the groups header and, with
  `ldap_roles` or `ldap_groups` (a directory is configured either way), the two `[auth.ldap]`
  tests above, run by the portal for the instructors nothing else made administrators (cached
  per login like the roles; the flag is lost while the directory is down, like the role of
  `ldap_roles`).

The History page needs `[access_log.database]` ([The connection log](web-configuration.md#the-connection-log); without it the page
says so) and has three views, chosen by the *Sessions* / *Events* / *Statistics* buttons of its
toolbar.

The page opens on the **Sessions** view: the log as one row per session ([The connection log](web-configuration.md#the-connection-log):
one login from one client address, from its first request to the logout, the idle
timeout or the shutdown): the sessions still open first, in green, from the portal's memory
(listed even without a database), then the closed ones, newest first (every other row of the
tables of the page is lightly tinted, over its colour: an open session is green on every row), each built from its
`session_close` line: login, name, student group (the column is shown when a group source is
configured, `attr_group` or `header_group`, like the Group column of the Watch page), address,
start, end (the last request: an idle session ends there, not at its expiry), duration, number
of requests, the labs of the projects used (the running lab names as a tooltip) and what closed
it (*Logout*, *Idle*, *Shutdown*; *Still open* with the number of pages, terminals and desktops
connected). A click on a header sorts the rows by that column, a second click reverses the
order (the default is the end time, newest first, an open session counting as not ended yet,
hence first); the sort applies to the rows shown, the page, not to the whole log: widen the
page with *Rows* or narrow the filters. Only the login and address
prefixes and the time window apply; the window bounds the time a session was **closed**
(`session_timeout` after the last request for an idle one; an open session is listed when it
was active in the window); the other filters are hidden. The *show* cell of a row opens the
events view on that session: its login and address, from the minute of its start to the minute
after its closing line. The sessions closed before the name, role and group were logged on the
closing line show an empty name and group.

The **Events** view (`?view=events` in the URL) lists the events newest first, one row per
event with its time (the local time of the browser), event, login, client address, host,
project, lab, status, duration and the other fields of the line as `key=value`; a `denied` or
`login_failed` line, a status of 400 or more and a failed start are red. The headers sort the
rows shown the same way (the time, newest first, by default). The form filters by
login and address (prefixes: `10.0.1.` is a subnet), event (every event name; in proxy mode
without `login` and `login_failed`, which never occur there), host (exact), project and lab
(substrings; the lab is only on the `start` lines) and a time window.

The **Statistics** view (`?view=statistics`) says who connected over a period and for how
long. The period is the *From* / *To* window of the form: switching to the view with an empty
*From* fills it with the time 24 hours ago, and an empty *To* is now (the default period is
the last 24 hours; the login and address prefixes apply, an address prefix being a room). A
session counts when it was active during the period and only its part inside the period is
counted; the time of a user is the union of their sessions (two devices at once are not
counted twice); the sessions still open count up to their last request, the administrator's
own among them. A user whose role is not *instructor* is a student (the sessions closed before
the role was logged on the closing line count as students). The page shows the **totals**
(users, students, instructors, groups, sessions, client addresses, the total connection time,
the average, median and longest connection time of a student, the most users at once and
when, the projects started, the projects used, the evaluations asked and the time spent on the
project pages), the **groups** of the students (students, sessions, time, average, projects,
evaluations; shown when a group source is configured, like the Group column; a click on a
group lists the users of that group alone, a second click every user again), the **users**
(name, group, role, sessions, connected time, time on the project pages, first and last
request in the period, addresses, projects, evaluations, requests; sortable by the headers),
the **labs** (one row per lab, every instance merged: projects, users, students, the time
spent on the project pages and its average per user, the starts, the evaluations) and the
**distribution** of the students' connection time (less than 15 minutes, 15 to 30, 30 to 60,
1 to 2 hours, 2 to 4, more). The time on a project page is that of its `project_close` lines
(the page open as long as its events WebSocket was), clipped to the period and merged per user
and lab; a page still open is not counted yet, and the pages of the spectators of a
presentation never are; the starts are the `start` lines with `result=created`, the
evaluations the `eval` lines answered 200; the requests, projects and evaluations of a session
are those of the whole session. The portal reads the lines of those four events from the
start of the period to two days after its end (a session or a page active in the period but
closed later than that is missed), 200 000 of them at most: beyond, the page says the
statistics are computed on the newest rows only and asks to narrow the period.

The **Group** select of the form (shown when a source of user groups is configured, [User groups](web-configuration.md#user-groups):
the departments, the directory groups and the custom groups, listed by kind as
`GET /api/groups` gives them) restricts the three views to the members of one group, whatever
its kind: the portal resolves the group into the logins of its current members and asks the
database for their rows alone (one `IN` list on the indexed `login` column, so the sessions,
the events or the statistics of a class group are one query; the open sessions are filtered
the same way). A group nobody belongs to as far as the portal knows (a custom group emptied or
deleted since, a department of nobody) gives nothing and the page says so. The department cell
of a session filters on that department. The filter is kept in the URL as `group=kind:name` (a
bare name is a department, like the Watch page's) and logged as `group_filter`; without any
group source the parameter is refused (400).

In the two list views the filters stay in the URL (the sort of the headers does not), so a
filtered view reloads and can be sent to a colleague; *Older* / *Newer* page through the rows
(100, 500 or 1000 at a time, by a cursor on the row ids: a page is stable while new events
arrive; each page is sorted on its own) and a click on a login,
address or, in the events view, event, host or project cell filters on that value. Nothing is
polled: *Search* asks again. Each query is a `history` line of the log itself, with the filters
asked (`view=sessions` for the sessions, `view=statistics` and the period resolved for the
statistics).

In proxy mode (the production site behind Apache) the page shows the same sessions: a session
starts at the first request carrying the proxy's identity headers, right after the browser's
password dialog (no `login` line: Apache authenticates, the portal only sees the result); the
Logout button still closes it on the portal before the browser is sent to `logout_url`, where
Apache's 401 makes it forget the Basic credentials; a tab closed without a logout ends it by the
idle timeout like the other modes; the credentials the browser cached make a later return a new
session without any dialog; the client address comes from `X-Forwarded-For` of the
`trusted_proxies` peer (set in every mode: the proxy's address alone would merge the devices of
a user); the authentications Apache refuses never reach the portal (its own log holds them).

On the **Users** page (*Instructors* above) an administrator also sees where a user connects
from: the *Address* column of their browsers and of their sessions, the number of addresses
over the period, the address an exam recorded, and a link from the Connections tab to the
events of that login on the History page. The portal sends none of these to another
instructor.

### The Display tab

A lab machine declared `x11_host` draws its graphical applications (Wireshark, Firefox…) on
the X server of the host: on a workstation, the student's own desktop. A pool host has no X
server, so the agent runs one virtual desktop per project whose lab has such a machine: a
TigerVNC `Xvnc` with an `openbox` window manager, started as the unprivileged `sreweb-x11`
user right after `sre start`, shown in the **Display** tab by noVNC (`make novnc`). The
containers reach display `:N` on TCP port 6000+N of the host with the cookie of the project
(the core passes them `SRE_DISPLAY` and `SRE_XAUTH_COOKIE`, the `.bashrc` of the images ≥ 1.31
sets `DISPLAY` from them); the browser reaches the RFB Unix socket of the server through the
agent and the portal, as a WebSocket of binary frames. The desktop follows the size of the tab
(*Resize the desktop*; *Fit to window* scales it instead), the text box of the bar sends text to
the X clipboard and, on the owner's page only, shows what the applications copy (put into the
browser's clipboard too; an instructor helping on the project can send text but receives none:
any X client of the containers can set the selection), *Reconnect* opens the stream again. The
number and the cookie of a project never change: a desktop that died, or that was lost when the
agent restarted (its X server is a child of the agent), is started again at the next use of the
tab, empty. `[display]` of `agent.toml` holds the geometry, the range of display numbers and
the commands. When no number of the range is free (every one taken by a project, by the lock
file of another X server in `/tmp` or by a listener on its TCP port, which any local user can
leave), a project still starts, without a desktop (no Display tab); the agent logs the reason
once.

**What a pool host needs for the desktops.** The packages `tigervnc-standalone-server`,
`openbox` and `xfonts-base` (the Recommends of `sysreseval-agent`; on a checkout install,
`scripts/install.sh` offers those that are missing, with the agent's unit, or `apt-get install
--no-install-recommends tigervnc-standalone-server openbox xfonts-base`).
`xfonts-base` holds the core fonts the X server gives its clients (`fixed`, `6x13`, `8x13`…, in
`/usr/share/fonts/X11/misc`). It is only a Recommends of TigerVNC, which `--no-install-recommends`
skips. Without it the desktops run, but `xterm`, `xcalc` and `xclock` print `Cannot convert string
"8x13" to type FontStruct`, `Missing charsets in String to FontSet conversion` or `cannot load
font "-misc-fixed-…-iso10646-1"` and draw with substitutes, and `xterm` shows no character beyond
Latin-1 (the lines of `pstree`). The agent says so in its journal when it starts (`displays: no X
core fonts …`). An X server keeps the font path it had at its start: a desktop already running
gets the fonts with `DISPLAY=:N XAUTHORITY=/run/sre-agent/display/N.xauth xset fp default` (as
`sreweb-x11`, `xset` of `x11-xserver-utils`), the next ones by themselves. Also needed: the system
account `sreweb-x11` (made
by the postinst of the package; on a checkout, `scripts/install.sh` offers it, or `adduser
--system --group --home /nonexistent --no-create-home --shell /usr/sbin/nologin sreweb-x11`),
`[display] enabled = true` in `agent.toml`, then a restart of the agent: it looks for the account
and the two programs **once, when it starts**. A host that misses one of them still takes
projects; those of a lab with a graphical machine get no Display tab. It is told in three
places, with what its agent found:

- the Pool page: the *X11* column of the host says *unusable* (in red; the reason, and that the
  agent looks again when restarted, as its tooltip), and the reason is in its *Last error* cell
  (after the one of the saves when both cannot be used); the column says *yes* on a host whose
  desktops run (the tooltip: how many run now), *no* on a host whose `agent.toml` does not ask
  for them, and nothing for a host that does not answer or whose agent is older than the column;
- `sre-web-tool list`: `(x11 unusable)` after the state of the host and `x11: <reason>` in LAST
  ERROR (`list --json` has `display`, `display_configured`, `display_error` and `displays`);
- the journal of the agent: `displays unavailable: <reason>` at its start.

```
NAME  STATE              PROJECTS  ...  LAST ERROR
sre1  up (x11 unusable)  15/30     ...  x11: display.user sreweb-x11 does not exist
```

On a host whose engine is Podman the machines reach the desktops from the host itself: a
firewall rule closing the X11 ports must let the loopback in (*Security* below).
  The terminals of an exam project are recorded by the agent ([The recordings of the terminals](web-configuration.md#the-recordings-of-the-terminals));
  outside an exam a lab with `record_sessions = True` is recorded by `sre connect`
  (`asciinema`), as on a workstation.
- The answers are saved as the user types (debounced), with the identity of the session.

## Security

- **The hints.** The text of a level of hints that was not taken is not sent to a browser: it
  is not hidden by the page. `info.json` of a student's project holds the levels taken and no
  other, and `sre hint`, run by the agent as the student, is what writes one more. The
  `info.json` of a debug project or of a project in instructor mode holds every level, like
  the instructor texts: there the agent draws the levels taken unless the instructor view
  applies, which no student has (a student watching the presentation of such a project is
  shown what the presenter's *Instructor mode* button shows, as for the instructor texts).
  Taking a hint is on the list of what the students of a project do (its owner, the
  participants of a shared project) and on no list of a spectator; the agent refuses it to an
  instructor on somebody else's project and to a spectator, checks the question and the level
  against the project, and takes the levels in order, one request at a time per project. The
  portal checks who asks before it reads what is asked, and relays the hash of the question
  (128 characters at most) and the level (99 at most), nothing else of the request. After the
  end of an exam no hint is taken. For a lab that ignores its hints (`no_hints = True`) no
  text of a hint is in the `info.json` of a student's project, so none can be sent, and the
  agent answers 404 to a request for one.
- **The hints passed on to the other projects of a lab.** What the agents tell the portal and
  what the portal gives them holds hashes of questions, numbers of levels, times and the names
  of projects: never the text of a hint, and no page is sent any of it before the project
  itself holds the level. The two routes of an agent (`GET /v1/hints`, `POST /v1/hints`) are
  the portal's own, with its token and no user identity: no browser reaches them. The agent
  gives the hints to `sre transfer-hints`, a privileged command no student can run, which keeps
  the questions the project has, never a level above those of a question, and what the period
  of the lab allows, and nothing at all in a project whose hints are free. The files of the portal (`hints/`, mode 0700, one file 0600 per student)
  hold logins, lab files, hashes, project names and times. Forgetting is asked with the
  administration token, and its line of the connection log holds numbers, no login nor lab.
  A pool host is believed about its own projects: a host that lied would give hints, and what
  they cost, to the projects its students run on other hosts; it would learn nothing from
  them, and it can already do as it likes with the projects it runs. What it tells does not
fill the portal: a report is read within a number of levels, what is remembered of one host is
bounded in levels and in students (`[hints] max_levels_per_host`, `max_students_per_host`),
what that host told long ago leaving first, never what another host told, and the file of a
student is never written larger than it is read back
([The hints of the other projects of a lab](web-configuration.md)). The page of a student is
  told how many of the levels of a question came from another project, nothing more; the name
  of the project a hint was taken in (a running lab name of the same student) is sent with
  the hints of an evaluation, which the instructors alone read.
- **The saved projects.** A save is written by `sre save` and read by `sre restore` only; no
  file of a user ever reaches the directory, and the directory is closed to the local users of
  the hosts. Who may see, restore, share or delete a save is decided by the portal (it knows the
  groups) and checked again by the agent on the save as it is at that moment; what `sre restore`
  does not check is checked first (the lab must be one the user may start: an exam-only lab
  never comes back to a student). Root on a pool host — or in a privileged or bridged machine
  of a lab, which can reach the file server from the host's address — can read and write every
  save: export the volume to the pool hosts only, and keep the containers away from the file
  server (a `DOCKER-USER` rule dropping their traffic to it). Each save carries its size and its
  SHA-256, checked before the last piece of it is handed to `sre restore`.
- **The shared projects.** A participant is a student the owner accepted, one by one, on a
  project an instructor has not forbidden (or has allowed, by default of the site): the portal
  keeps who is in what and checks it on every request and when a socket opens, and closes the
  open sockets of a participation that ends. A participant keeps their own identity (the
  connection log names them, their terminals carry their login) and is given, on both sides,
  an explicit list of what they may do: closing and saving the project, the log and the last
  archived evaluation are not on it, and a new route is closed to them until it is put there.
  They reach the machines the owner reaches, never those a privileged call opens. A project that
  is not shared and one shared with others answer a student the same: nothing tells what the
  others run. What a participant typed in a terminal keeps running after they are taken out,
  as the owner's own commands do.
- The agent refuses every request without its bearer token
  and the identity headers the portal adds (`X-SRE-Login`, `X-SRE-Fullname`, `X-SRE-Group`, …); the browser never talks to it.
  With mutual TLS ([Securing the pool](installation.md#securing-the-pool-mutual-tls)) only the
  holder of a client certificate of the CA reaches the token
  check, the traffic to the agents is encrypted, and `allowed_clients` refuses every other
  address with 403. Without TLS the token and the terminals cross the network in clear: keep the
  agents on a trusted management network or behind a tunnel (the agent warns at startup).
- The secrets of the example files are public, and no daemon takes one. A configuration whose
  `secret`, `[admin] token`, agent `token` or `token` of a `[[hosts]]` entry is left as
  `scripts/etc/web.toml` and `scripts/etc/agent.toml` give it (a value that starts with
  `change-me`) is refused when it is read: the portal and the agent do not start, `sre-web-tool`
  stops, and a host is not added to the pool with such a token; the message names the file and
  the key, never the value. The example `agent.toml` listens on the loopback alone. A secret that
  is long but guessable is still taken: use random ones (`openssl rand -hex 32`; the guided
  set-up and `scripts/make-web-hosts.sh` make theirs).
- The token of an agent is read by root alone. Whoever reads it on a pool host speaks to the
  agent of that host, a root process, as the portal does (where `allowed_clients` and the
  mutual TLS let them reach it: from the host itself when neither is set). The agent of a host
  looks at the file that gives its `token`, `agent.toml` or the file it imports, when it
  starts: a file the other users of the host can read or write (mode 644, 604, 602…) is
  refused, the agent does not start (exit status 78, which the unit does not restart) and the
  message names the file and its mode, never the token: `chmod 600`, and a new token in it and
  in the `[[hosts]]` entry of the portal if somebody may have read the old one. A file that
  holds no token (the one every host of a room shares, which imports the file of each host)
  may stay readable. Not checked: the group and the owner of the file, the key of `tls_key`,
  the `web.toml` of the portal (mode 640, group `sre-web`, in the installation guide).
- The session cookie is signed (HMAC-SHA256), `HttpOnly`, `SameSite=Strict`, `Secure` behind
  HTTPS (its signature and the administration token are compared as bytes, in constant time: a
  value that is no ASCII text, or no text at all, is a wrong one like another, answered as a
  visitor not signed in or by a 401, never by an error); it lives 14 days from the sign-in (a language change sets it again with its original
  date: a session never slides) and carries the role, group and administrator flag of the
  sign-in (a change in the directory applies at the next sign-in: Logout, or the expiry); the
  state-changing calls need the `X-Requested-With: sre-web` header and the WebSockets a
  matching `Origin`; the pages carry a `Content-Security-Policy` (the origin of the BigBlueButton
  server added to its `frame-src` when `[bbb]` is set: the only other origin a page may frame;
  the Moodle servers of `[moodle]` added to the `connect-src` of the Archives page of an
  instructor, and of that page alone: the only other origins a script may call). The policy
  also says what `default-src` does not cover: `base-uri 'none'` (a `<base>` element cannot
  move the addresses of a page), `object-src 'none'` (no plugin) and `form-action 'self'`: a
  form of a page posts to the site alone, and to the origin of `[auth.proxy] logout_url` when
  that address is another site's (the logout of a single sign-on), which is where the form of
  the Logout button ends. A browser checks every redirect that answers a form against that
  directive, so the Logout button does not rely on it: the page asks the portal to end the
  session (`POST /api/logout`) and goes to the logout address itself; the form is what is left
  for a page without script and when that request fails.
  These checks tell origins apart, not the applications of one host name: a portal served under
  a sub-path (`base_path`) trusts what else that host name serves ([Under a sub-path](web-configuration.md#under-a-sub-path)).
- **Every answer of the portal carries the security headers**: `Content-Security-Policy`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` and `X-Frame-Options: DENY`
  (a page meant for a frame of the site says `SAMEORIGIN` itself). They are set when the headers
  of an answer are about to leave, so also on a refusal, a redirect, a page that does not
  exist, a static file, the opening of a WebSocket, an answer that is streamed and, under a
  sub-path, on what is asked outside it.
- **One user does not take the portal from the others.** The portal is one process that
  serves every page, terminal and relay in turn. What a visitor without an account may send
  it is small: a sign-in request is read by the portal itself up to 8 KiB and sixteen fields,
  in a time that grows with its size and no faster, and a larger one is refused before it is
  read (*A sign-in request is small* in [`web.toml`](web-configuration.md#webtoml)). The WebSockets a signed-in user keeps
  open are counted, and one more is refused at the limit of a student, so that one session
  cannot hold the file descriptors of the process (*The sockets of one user* there). Not
  bounded: the sockets of an instructor, and those of an anonymous site, unless their settings
  say so; the whole of the sockets of the site, which the 65536 descriptors of the unit hold
  for about three hundred students all at their limit; and what the reverse proxy in front
  accepts, whose own limits are the site's to set.
- **What a pool host answers is never served as that host wrote it.** The answers about a project
  are read and written again by the portal (JSON). Three kinds of answers are passed on byte
  for byte, since they are files or a stream: the drawing of the schema and its PDF, the
  reports of the Archives page, the events of a start or of a restore. For these the portal
  sends none of the headers of the host. The content type is the one of the address
  (`image/svg+xml`, `application/pdf`, the spreadsheet or the zip of the report asked for,
  `application/x-ndjson`), whatever the host says; a file is a download
  (`Content-Disposition: attachment`), named by the host only as far as its name is a plain
  file name with the extension of that type (letters, digits and `._@+-`, anything else
  replaced by `_`, 128 characters at most; `schema.svg`, `schema.pdf`, `evaluations.ods`,
  `reports.zip` or `summary.ods` otherwise); it is not kept by the browser
  (`Cache-Control: no-cache`); and it carries the policy
  `default-src 'none'; sandbox; frame-ancestors 'none'`. An answer of a host that is not the
  one expected (an error, a redirect, anything but 200) is not passed on either: the browser
  gets a JSON error written by the portal, with the status and the message of the agent when
  it is an error (64 KiB of it read at most), 502 otherwise. So a host that answers a page
  with a script in place of a schema gives a browser a file to save: opened as a document or
  put in a frame, that address shows nothing and runs nothing. The pages are not concerned:
  the Schema tab reads the drawing and draws it itself, the downloads are saved under their
  name. What this does not cover: the content of these files is still the host's (a PDF, a
  spreadsheet a user opens) and their size is not bounded. The drawing the Schema tab shows
  and the texts of a lab are the next point.
- **One request, one answer, whatever a host does.** What the portal writes on a connection
  is read by the front server that keeps it, which sends the next request of anybody on it.
  A `HEAD` request on the drawing of a schema or on its PDF gets the headers of the file and
  nothing after them (the file of the host is not read). A host that stops in the middle of
  a file, of a report or of the events of a start cannot be answered for twice: the portal
  writes nothing after what it had sent and closes the connection of that answer, so the
  browser sees a download or a start that was cut, never an error message in the middle of
  a file. The line of the connection log has `cut=1` (`left=1` when it is the browser that
  went away), and the log of the portal says which host stopped.
- **The texts and the drawing of a host are built again by the page, never inserted.** The
  agent of a host renders the markdown of its labs into HTML (the README of a directory of
  the lab tree, the course, the questions and the texts of their forms, the hints, what a lab
  says of its hints) and draws the schema as SVG; markdown lets any HTML through, and whoever
  holds a host answers what they like. A page gives none of it to the browser as markup of
  its own: one module (`lab_html.js`) reads the text in a document apart, in which nothing is
  loaded nor run, and creates in the page the elements of a list, with the attributes of a
  list, each value checked. For a text: the elements markdown writes (paragraphs, headings,
  lists, tables, code, quotes, the inline marks, `span`, `div`, `details`, `a`, `img`); a
  link to an anchor of the text or to an absolute `http(s)` address; the ids of the anchors,
  renamed with a prefix no id of a page has; the classes of the instructor fragments, of the
  hints and of a fenced block, no other; `color`, `background-color` and `text-align` of a
  style, no other property; a picture given as a `data:` URI of a PNG, JPEG, GIF or WebP
  image, none that would be fetched. For the drawing: the shapes, texts and icons graphviz
  writes, colours as paints, icons as `data:` URIs. Everything else is left out: `script`,
  `style`, `iframe`, `object`, `textarea`, `select`, media and the elements of another
  namespace with what they hold; any other element (a `<form>` and its buttons, a `<base>`, a
  placeholder written between angle brackets outside a code span) while the text inside it
  stays. So a text cannot bring
  a script, a frame, a form, a style sheet, a layer over the page, an element named or
  dressed as one of the page, nor make the browser ask anything of the site or of another
  one; the three directives above are the second barrier, were a page to insert markup some
  other way (a test of the sources refuses a module that does). What this does not cover:
  the content is still the host's — a false lab list, title or text, a link to another site
  (shown as a link, opened by a click). `labs_hosts` names the hosts the lab tree of the
  whole site is taken from; the texts of a project come from the host that runs it. Their
  size is not bounded either.
- In proxy mode nothing is stored in a cookie: every request carries the identity set by the
  reverse proxy, accepted from the peers of `trusted_proxies` only (a request reaching the
  portal from anywhere else has no identity, headers or not).
- The directory is reached over TLS (`ldaps://`, or `start_tls` on `ldap://`) and the portal
  verifies the server certificate on every connection: the chain against the system CA store or
  `[auth.ldap] tls_ca`, the host of the `uri` against the names of the certificate; a StartTLS the
  server declines aborts the login, and a plain `ldap://` is refused at startup unless
  `allow_cleartext = true` (the student and instructor passwords, in LDAP mode, and the answers
  the roles and groups are built from would otherwise be exposed to anyone on the path). The
  `ldap3` library validates nothing by itself.
- One account is one user: in LDAP mode the identity carries the login as the directory stores
  it (the login attribute of the entry found, else the typed login lower-cased), not what the
  user typed, since the directory matches `Bob` for `bob` and binds either; the role tests
  naming the login (`memberUid`, which matches case-exactly) use that form too. In proxy mode the
  proxy must pass that form (`AuthLDAPRemoteUserAttribute` in the Apache example).
- Rate limits per user (evaluations, starts; per client address in anonymous mode, where a new
  pseudonym is free) and per client address (logins); the size of the answers is capped; the
  reports reading thousands of rows (the Statistics view, the summary of a lab on the Archives
  page) run two at a time, a third waits ten seconds for a slot then gets a 503 to retry. The sign-in page shows its own messages only (`/login?error=<code>`:
  `password`, `rate_limited`, `directory`), never a text taken from the URL.
- **The agent in the directories of the `sre` account.** The agent is root; the projects
  directory and everything in it belong to the `sre` account, whose rights the code of a lab
  has, and parts of a project to its student. No name there is something root can rely on: it
  may be a link, a fifo, a file without end, or become one between two calls. The agent
  therefore reaches every file of a project from the directory above the projects directory,
  one component at a time by descriptors, following no link
  (`src/sreweb/agent/projectfiles.py`, on `src/SRE/project_files.py`); it reads a file only
  when it is a regular file, never waits for one, and never reads more than a bound
  (`info.json` 16 MiB, the answers 8 MiB, the others less). A directory of the projects
  directory that is a link is not a project. `operations.log`, whose text goes to the browser
  as it is, must also have a single name (a hard link is refused), and a page that opens its
  Log tab gets the last 8 MiB of a larger log. The `data.json` sent to the Data tab of a debug
  project is read the same way (a single name, 8 MiB at most) and must be a JSON object:
  anything else is answered as data that cannot be read (404), never as the content of another
  file. A project whose `info.json` cannot be read (not
  JSON, an object nested too deep) is left out and named once in the log; the other projects of
  the host are not concerned. The files the agent keeps for itself are not there (*The state directory of the agent* in [`agent.toml`](web-configuration.md#agenttoml)).
  The same holds for the temporary directory of the saves
  (`/var/lib/sre/tmp`), which the agent sweeps at its start: reached without following a
  link, listed and emptied through its descriptor with the removal `sre stop` uses; put a link
  in its place and nothing is swept, with a warning. And the drain a host asks for itself is
  a file of root's there (*A drain asked on the host* in [A pool of workstations](web-configuration.md#a-pool-of-workstations)).
- The `answers/` directory of a project is world-writable (the Qt GUI of the student writes
  there) and the agent, as root, writes the answers file in it and merges the cheat answers
  `sre state` leaves in it (`answers/cheat.json`). The agent opens the directory once per
  operation, without following a link, and does everything through that descriptor: the lock it
  shares with the Qt GUI, the read, and the write (a temporary file of a random name, made only
  where there is nothing, then renamed over `answers.json`). A project whose `answers/` is not
  a directory gets no answer written (`PUT …/answers` answers 500). The cheat file is read only
  when it is a regular file with one link, owned by root, `sre` or the reader, of at most
  `cheat_file_max_size` bytes (one million); anything else planted under that name is removed
  (the entry, never what a link points to) and logged once.
- The connection log (`[access_log]`) keeps who did what from where: the sessions with their
  duration and projects, the logins and their failures, the denied calls, the administration
  calls. The only header it reads is `X-Forwarded-For`, from the peers of `trusted_proxies`,
  for the client address; the identity never comes from it. With `[access_log.database]` the
  same lines are in a MariaDB / MySQL table, read on the History page by the administrators
  only (`[auth] administrators` and the administrator group tests: instructors, never
  students; every consultation is itself logged); the account of the portal needs `SELECT,
  INSERT, DELETE` on that table and nothing else.
- What a pool host answers the portal is read within fixed bounds (*What a pool host answers* in [`web.toml`](web-configuration.md#webtoml)):
  its size, its nesting, numbers a browser can read, and the kind of every value the
  portal itself sorts or compares; the portal follows no redirect of a host (neither for a
  call, a file, the events of a start nor the opening of a WebSocket: the headers that name
  the user never leave for an address a host chose), keeps no cookie of one (one host cannot
  have its cookies sent to the others), and inflates nothing. A host that answers anything
  therefore neither stops the portal from starting, nor breaks a page for the users of the
  other hosts, nor has the portal ask an address of its choice. What stays: the bound is per
  answer, not a rate (a host may answer the largest document allowed to every call, each read
  and parsed, the large ones outside the thread that serves the pages); a file or a stream
  relayed to a browser (a schema, a report, the events of a start, a terminal) has no limit of
  size; and an answer of the right form is the word of its host, as the other items of this
  list say for the projects, the archives and the reports.
- A pool host that does not answer holds the exams of nobody else. What the portal tells the
  agents about the exam projects (the clock of a student, an end, minutes given, the removal of
  a deleted exam, a stop) goes to every host at the same time, a fixed number of calls at a
  time per host, each with a time limit; the clocks and the phases of the students wait for no
  answer, and a request of an instructor waits three seconds at most (the figures are in
  [Exams](web-configuration.md#exams)). The agents were told one after the other before, each
  awaited a minute: a host with 25 exam projects that stopped answering held the clocks of
  every exam for 25 minutes. What stays: the stops of *Close projects* on a host that accepts a
  connection and then says nothing are waited for up to 15 minutes each, for that host alone.
- An exam project is one the portal started. A host that lists a project with the id of an
  exam is believed only for a student and a lab whose start the portal itself sent to that
  host, which it writes down before the start leaves; from any other host such a row records
  nothing, starts no clock and refuses no start, and the instructors are told (the log, the
  Exams page: [Exams](web-configuration.md#exams), *Which project is an exam project*). What
  stays: the host the portal chose for a student's project is the host that runs it, and is
  believed about it. A project made an exam project at an agent behind the portal is no longer
  taken; and a portal updated in the middle of a start does not take the project of that start
  (the student starts again; the stray one is shown to the instructors).
- A machine of an exam that reports a student at its keyboard is believed only when a request
  of that student comes from the address the portal itself finds for that machine. Otherwise
  the report changes nothing for the student, and the instructors, who are told on the Exams
  page, say where the student takes the exam ([Exams](web-configuration.md#exams), *On the
  workstations*). Before, the report alone took the student off the web site and closed their
  exam projects there: one machine could do it to the whole audience of its exam. What stays:
  a machine and a student who agree (the student opens the site from it) are believed, which
  is the hybrid exam itself; the names of the hosts are resolved by the resolver of the
  portal's machine, which is trusted; and the sessions a machine reports still decide whether
  it is *occupied* and where the projects of `follow_local_sessions` go.
- The rows of the Archives page are what the pool hosts report. A host is believed for the
  evaluations it reports, which are stored under its name (`host`), and it may replace those
  with a re-evaluation; it changes the results of an evaluation another host reported only when
  `[archives] update_hosts` names it ([Re-evaluated archives](web-configuration.md#re-evaluated-archives)), and a row that was
  replaced says from which host and when, as the portal itself knows them. What this does not
  cover: a host still reports a new evaluation under any login and any project name (the row
  names the host), and the first host to report an archive name keeps that name; a host named
  in `update_hosts` replaces any row. The marks that count are best taken from the hosts the
  site trusts, or checked against the archive files (`sre check-eval`).
- The spreadsheets and the PDF reports of the Archives page are built by one pool host, which
  is sent the evaluations of the selected students for that ([The hosts that build the reports](web-configuration.md#the-hosts-that-build-the-reports)).
  Without `[archives] report_hosts` it is any host of the pool, the most available as
  it says itself: a host that claims no load is asked first. With it, the named hosts alone
  are asked and sent these records. Whatever the host, the students and the marks the
  **Moodle…** dialog sends are those of the portal's table: the manifest a host writes is only
  compared with them, and a zip that disagrees is refused whole and told in the portal's log.
  What stays the host's word: the text of every PDF and the content of every spreadsheet,
  which nobody reads again, and so the file a student is given in Moodle beside a mark that is
  right. Name in `report_hosts` hosts no student works on.
- With `[archives] directory` the portal reads the archive files of that directory for the
  instructors ([The archive files](web-configuration.md#the-archive-files)): the answers of the students, the outputs of the
  commands, the data of the labs with the expected values. The three routes are for the
  instructors only and every reading is logged (`archive_file`). The file read is the one named
  by a row of the archives table, never by the request, under a name checked to be an archive
  name (one path component); it is opened under the directory without following a symbolic
  link, read with a size limit, and a saved file is only ever sent as a download. The portal
  needs read access to that directory and nothing more: give it a read-only mount.
- A project's owner is the third field of its running lab name; the portal, the agent and, in
  user mode, the `sre` CLI itself (`params.check_project_owner`: the local GUI of a pool host
  lists and reaches the same projects as the CLI lets through) check it. An instructor (see
  *Instructors* above) reaches every project, but the agent never
  runs a command as the student for them: a non-owner's `eval`, `state` and `connect` are
  privileged `sre` calls under the instructor's own login, the answers a non-owner writes go
  into the student's file with the student's metadata kept (the file never names the
  instructor), and a private terminal is listed to instructors only; a terminal an instructor
  opens on a device the student may not open themself (a closed machine or switch, a hidden
  machine) is private whatever the page asks, since a shared session is joined without the
  device check. The operations log of an instructor-mode
  project goes to the subscribers allowed to read it only.
- **What a script adjusted for a project is never sent to a student.** The record of a project
  whose lab adjusts its parameters by a script (`.private/adjusted_parameters.json`: the
  parameters, the flavor, the path of the script) says which conditions a student was given,
  and by which rule. It reaches the web site in the archives alone: the agent sends it with
  the summary of an archive in the three answers only instructors get (`last_eval` of the
  rows of `GET /v1/projects?all=1`, `GET /v1/projects/{rln}/evaluation`,
  `GET /v1/evaluations`: each *instructors only*, 403 for anybody else) and in the records
  the portal collects with its own token. The description of a project, its events, the result
  of a self-evaluation, the answers of the hints and the lists a student gets hold nothing of
  it, for the owner, a participant of a shared project and a student watching a presentation
  alike; the detail of an evaluation of the Archives page and the archive files are behind
  the portal's *instructors only* too.

- **What the Users page tells of a user.** The page and its routes are the instructors': at
  each of them the portal checks the role of the caller's own session (401 without one, 403
  for a student) before it reads anything, and none is on the list of what a spectator of a
  presentation or a participant of a shared project may call. The client addresses (of the
  browsers, of the sessions, their number in the figures of a period, the one an exam
  recorded) are removed by the portal from what it sends to an instructor who is no
  administrator: the page hides nothing it was sent. The events of the connection log stay
  on the History page, for the administrators. A user is one login as it is spelled: the
  columns of the two tables compare without the case, so each statement that names a login
  compares its bytes as well, and the portal's memory is searched by equality: `bob` shows
  neither `bobby` nor `Bob`. The list reads the closing lines of the sessions only: a failed
  sign-in writes what was typed in the login field, which may be a password, and no such
  text becomes a row of the list. What is no login (other characters, more than 64 of them)
  is nobody, in the path of a request as in a row of a table. Every read of the list or of a
  user is a `users` line of the connection log, with the instructor's login and the login
  consulted, a refused one included.

- **The `Data` of a lab is never sent to a student.** `data.json` holds the secrets of a lab
  (passwords, keys, expected values). One route sends it, `GET /v1/projects/{rln}/data` of the
  agent, for the Data tab of a debug project, and nothing else carries it: the description of
  the project only lists the tab, the events and a presentation hold nothing of it. The agent
  decides before it opens the file, whatever the page that asks shows: the caller must have the
  instructor role, be neither a student watching a presentation (relayed under the presenter's
  identity, marked as a spectator's) nor a participant of a shared project, and the project
  must be a debug one for both its `info.json` and its marker file `.private/debug_project`,
  read at that moment. The portal refuses first, on the caller's own session (*instructors
  only*, 403) and then asks no agent; the route is on neither list of what a spectator or a
  participant may call. The answer is not kept by the browser (`Cache-Control: no-store`). The
  presenter's page publishes nothing of that pane to a presentation, and an instructor's page
  nothing of it to the student of a focus: no pointer, no selection, no scroll position. What
  this rests on is the portal's notion of who is an instructor, as for the archives, whose
  `Data` the Archives page already shows the instructors. Unchanged by it: a student gets the
  `data.json` of their own project from a save of a lab that allows saves without a
  `save_key` (see [Lab Authoring](lab-authoring.md)).
- An instructor can put any host of the pool in exam mode (the machines of an exam, [Exams](web-configuration.md#exams)):
  that is what `PUT /v1/exam` is for, and it is logged (`exam_edit`, `hosts`). The agent
  builds `exam.json` itself from fields it validated — labs of its own list, a preset
  identifier, instants, numbers; never a path nor a key of the request —, writes it for
  instructors only, never touches a file it did not write (set by hand, or by another portal),
  and a close runs `sre end-exam` and `sre stop` on the projects of the exam's labs it does not
  manage: there is still no endpoint wiping a host.
- What the applications of a project's desktop copy (the X selection, which any X client of the
  containers can set) is received by the owner's browser only, where the Display tab puts it
  into the clipboard; the page of an instructor helping on the project does not listen to it.
  Likewise the hyperlinks a program prints in a terminal (OSC 8 sequences) open, after a
  confirmation naming the target, on the owner's page only; on an instructor's or a spectator's
  page they are inert, the target shown as a tooltip.
- The spectators of a presentation reach the presented project through the portal only, on a
  short list of read-only calls (the project, its events, the schema, the log, a terminal to
  *join*, the display; the evaluation table comes from the presenter's page through the portal,
  never from the agent), relayed to the agent under the presenter's identity
  (the agent trusts the portal for every identity anyway) marked as a spectator's (the header
  `X-SRE-Spectator`, set by the portal alone): the agent then keeps from a student what an
  instructor alone is shown, the hidden machines of a debug project (their entries, the networks
  only they use, the Full Schema, the terminals on them, answered like a terminal gone), its
  log (the tab, the file and the events) and its `Data` (the tab; the route is not on the list
  above, so the portal refuses it before any agent is asked). The portal and the agents are updated together: an
  agent older than the mark ignores it and serves the students as the presenter. The view the
  presenter's page publishes goes through the portal alone, so that page itself leaves out its
  terminals on the hidden devices; everything else is refused, the
  portal never forwards what a spectator's browser sends on a terminal socket and the agent
  attaches a read-only client that cannot type nor resize, and the display socket of a spectator
  goes through a filter dropping the RFB input and resize messages (an unexpected message closes
  it). From the browsers, the presentation socket takes the pointer frames of the presenter's
  page only (a JSON object of at most 1 KiB locating the mouse, at most 60 a second, every other
  frame ignored; a spectator's frames are ignored); the pointer and the selection name nodes of
  the page and cells of a terminal, never a pixel, and a spectator's page resolves them on its
  own layout. The presentations live in the portal's memory.
  What a spectator's browser has open on the presented project (its events, the terminals it
  joined, the display) lasts as long as a new request of that student would be relayed, and no
  longer: when the presentation ends (stopped, replaced by another one, its presenter gone for a
  minute, the portal stopping), when the student is taken out of its audience, when a newer
  presentation takes them, the portal closes these sockets itself, towards the browser (code
  4411, *the presentation has ended*) and towards the agent; a student who left a group of the
  audience is found by a check made every ten seconds, on the memberships the portal knows.
  A page closes them when it is told; a client that kept them open used to go on reading the
  presenter's terminals.
  The sockets of the presenter, of the owner and of the spectators who stay are not touched.

**The virtual desktops.** Each `Xvnc` listens on TCP port 6000+N on every interface of the pool
host, protected by the MIT cookie of its project only, exactly like the X server of a workstation
configured for the labs (`installation.md`); an nftables rule such as
`nft add rule inet filter input tcp dport 6010-6099 iifname != "docker0" drop` keeps the other
hosts out. On a pool host whose container engine is Podman the machines reach the desktop from
the host itself, not through `docker0`: the rule must let the loopback in too
(`iifname != { "docker0", "lo" }`), or it cuts the Display tab of every project. The RFB socket of a desktop is reachable by root only (the agent); the window manager
runs as `sreweb-x11` with no menu, no launcher and no key binding running a program of the host;
the browser reaches a desktop through the owner check of the portal and of the agent.

- **The Moodle account of an instructor** ([Sending the reports to Moodle](web-configuration.md#sending-the-reports-to-moodle)). The password typed
  in the dialog of the Archives page is sent by the browser to the Moodle server chosen, and the
  token Moodle answers with is kept in the memory of that page alone: neither is sent to the
  portal, written in a cookie or a storage of the browser, nor put in an address. The requests
  to Moodle carry no cookie and no `Referer`, and follow no redirect. The portal learns that
  reports were made (the `report` line of the connection log, with the option `manifest`), not
  where they went: what is written in Moodle is in Moodle's logs, under the teacher's name. The
  servers a browser may reach are those the administrator listed, and only the Archives page of
  an instructor may reach them: a student is told neither the list nor a policy that would let a
  script of their page call one. A report goes by itself only to the participant with the same
  e-mail address or user name; a match on the name alone waits for the instructor. With files
  (`files = true`), the grading worksheet the instructor gives the dialog, with the names and
  the addresses of the participants of the Moodle assignment, is read by the page and never sent
  to the portal, and the page asks no Moodle server anything; a site with that way alone gives
  the Archives page the policy of every page.

## Limitations

- Sending the reports to Moodle needs an assignment made in Moodle first (its web services
  create no activity) and a Moodle account that logs in with a password: on a site that signs in
  through a single sign-on only, the way [With files](web-configuration.md#with-files) makes the two files to upload there by
  hand, and nothing of it can be checked from the page (what Moodle took is what Moodle shows
  after each upload). The marks by
  letters are not in the table of the archives: such a report goes without a grade. An e-mail
  address the archives lack is not looked up in the directory: the user name, or the
  instructor's choice, matches the student.
- The saved projects are listed by a pool host: with every host powered off, the page shows the
  last list it had (flagged) and nothing can be restored until a host is up. A save made a
  moment ago through another portal may be missing from the list for the two minutes a host
  takes to see a new file of the shared volume. Old saves are never removed by themselves: the
  limit per user and the instructors' page bound them. A restored project starts with a new
  self-evaluation counter, as in the Qt GUI, and with the answers of the save: a member who
  restores a shared save gets the author's answers under their own name.
- After an update of the tree, the portal and the agents must be restarted for the Python code
  (`sre-web-tool restart --all` for the agents, see *Restarting the agents* in [A pool of workstations](web-configuration.md#a-pool-of-workstations); the
  templates are re-read when they change); the scripts and style sheets of `web/static` are
  served with `Cache-Control: no-cache`, so a browser revalidates them on every page load (an
  `ETag` answers 304 for an unchanged file) and never runs a script older than the page. A page
  loaded before the update keeps its scripts until it is reloaded.
- The virtual X desktops die with the agent (a restart of its unit): they are started again,
  empty, at the next use of the Display tab; the applications shown must be launched again.
- The preloads of the Docker images are counted per portal (two portals sharing hosts each give
  `max_preloads` turns), need the portal (an agent never preloads by itself), are asked at the
  start of an agent or by hand only (no periodic check: a cron job running
  `sre-web-tool preload --all` does it) and are not kept
  across a restart of an agent: a preload asked by hand and not started yet is forgotten, one in
  progress is stopped (`[preload] at_start` asks again). A host that cannot be polled while it
  preloads stops counting, so one more host may get a turn meanwhile.
- The removal of the old images is known to the agent alone and only while it runs: a restart of
  the agent stops it and forgets what it removed; the page tells the end of a removal only if it
  was open while the removal ran (the log of the portal keeps the line). It cannot be undone: an
  image removed is downloaded again by the next project, or the next preload, that needs it.
- The `ports` of the bridged machines are bound on the pool host and shown with its name.
- The exam mode of the Qt GUI (`exam.json` on a host) still excludes that host from the pool,
  whoever wrote the file: the web site has its own exams ([Exams](web-configuration.md#exams)), per student, and can
  put the exam of the Qt GUI on chosen machines, which are then no pool hosts until their
  release. The save of the terminal sessions across a restart of the agent is a later phase.
- A terminal is lost when the agent restarts; its sub-tab offers a Reconnect button. A page
  that left keeps its terminals for `terminals_linger` only (120 minutes by default); where
  each one was (a sub-tab, a window) is remembered by the browser, another browser of the same
  user gets them back as sub-tabs.
- The replay a joining viewer gets may start inside an escape sequence; the next prompt or
  redraw of the application settles the display.
- The `[limits] eval_interval` of the portal (10 s between two evaluations of a login) also
  applies to an instructor evaluating several students' projects in a row.
- A presentation ends when the portal restarts (nothing is kept on disk); the agents log the
  spectators under the presenter's login (the connection log of the portal has the real ones); a
  spectator's terminal shows the presenter's grid at a smaller font when their window is smaller;
  the presenter's pointer and selection are shown where the student's page holds the same
  element: a student reading the lab in another language sees the pointer on the matching
  paragraph and no selection there; in a terminal they follow the text (the rows are counted
  from the cursor, a selection is found again by the text of its first and last rows), so a
  selection of rows older than the student's 64 KiB replay is not shown, the student's terminal
  does not follow the scrollback position of the presenter's (a pointer on rows the student's
  screen does not show is hidden), and when several users type in the presented terminal its
  pty takes the smallest window, so a wider presenter's terminal wraps the long lines elsewhere
  and the pointer and the selection on them may miss; the pointer is not shown while the
  presenter's page has no socket open;
  a presented project never idles out while it is watched. A focus ends when the portal restarts
  too; while one is on, the student's other browser tabs all go to the project.
- A web conference is forgotten when the portal restarts (the meeting goes on on the
  BigBlueButton server until it expires); every page of the site joins the meeting again (a few
  seconds); two tabs of one user hand the client over to each other, but two pages loading at the
  same instant may both join.

## Development

`make web-tests` runs the offline tests of the web front-end: the agent against a fake `sre`
(`tests/mock_sre.py`), the portal against that agent, the templates. `python3 -m sreweb.agent
--config agent.toml --listen 127.0.0.1:8451` and `python3 -m sreweb.portal --config web.toml
--listen 127.0.0.1:8450 --web-dir web` (from `src/`, in the venv) run both locally; with
`sre_exe` pointed at a wrapper of `tests/mock_sre.py` (`SRE_PUB_DIR` exported in the wrapper),
the whole site works without Docker. The catalogs are `locale/fr/LC_MESSAGES/sreweb.po` and
`locale/de/LC_MESSAGES/sreweb.po` (hand-maintained, `make web-translations`: a string of a template
is added by hand to both).

The pure JavaScript modules (the lab tree of the Open page, the lab costs, the group keys, the
exam form, the floating terminal windows, the texts of a shared project) are tested under `node` or `bun`; on a machine with neither, `make
tests` runs them under bun in a throwaway container of the `oven/bun` image instead
(`SRE_TEST_JS=docker`, what the Makefile passes then: the image is pulled once, the tests skip
without a reachable Docker daemon, root or the `docker` group; `SRE_TEST_JS=docker:<image>` names
another image, `SRE_TEST_JS=` leaves them skipped). Installing a runtime (`apt install nodejs`)
is the lighter alternative.

## Stress test

`scripts/web-stress.py` simulates a class of students on a portal through its HTTP / WebSocket
API, as the browser drives it: for each student (logins `stress001`, `stress002`...), the Projects
page (`GET /api/projects` every 5 s, the presence socket), the Open page (`GET /api/labs`),
`POST /api/projects` read as NDJSON until the `result` line (a 503 or 429 is retried after its
`retry_after`), the project page (the project JSON, the schema, the events socket kept open and
reconnected with the browser's backoff, `POST .../touch` every 60 s), a terminal on the first
device open to the student with a few commands typed (the echo of the first one is checked),
then, over `--hold` seconds, `--answers` saves and `--evals` self-evaluations, and finally the
stop. The students begin spread over `--ramp` seconds. `--instructor` adds an instructor on the
Watch page (`GET /api/watch`, the Pool page's calls, every 5 s), `--admin-token` samples
`GET /api/pool` every 5 s (the `reachable` flag and the project count of each host as the portal
sees them), `--probe` measures `GET /api/me` every 2 s. The tool needs Python 3.11 and aiohttp only
(the venv of the installation has them) and runs in **proxy authentication mode**: the identity
of each student travels in the `X-Remote-*` headers, so it must run on a host of
`trusted_proxies` (the portal's own host, against `http://127.0.0.1:8450`); the instructor is
made by `X-Remote-Gid: 2000` (`--instructor-header` / `--instructor-value` otherwise).

The summary on stdout gives, per phase (`start`, `project_get`, `events_ws`, `terminal_ws`,
`eval`, `stop`...), the number of calls, the errors, the latencies (p50 / p95 / max) and the
statuses, then the students completed, the checks failed (`own_projects_only`: a listing showed
another student's project; `project_listed`: the new project was missing from `GET /api/projects`;
`terminal_echo`; `eval_grades`; `events_stayed_open`; `no_unexpected_removed`; `stopped`), the
hosts used and the pool samples (the flips of `reachable` show the status polls timing out).
`--report FILE` writes everything as JSON (one entry per student), `--events FILE` a CSV
timeline (one line per request or socket event). The exit status is 0 when every student
completed with every check true. `--keep` leaves the projects running; `--cleanup` stops every
project of the synthetic logins (through the instructor identity) and exits.

### Stage 1: a fake pool, no Docker

`scripts/web-fake-pool.py` launches from the checkout N real agents whose `sre` is a wrapper of
`tests/mock_sre.py` (the projects are directories, the terminals `/bin/sh`, a start takes
7 × `--start-delay` seconds, an evaluation `--eval-delay`), and a real portal in proxy mode
trusting the loopback, with the production `[limits]` (`--start-interval` / `--eval-interval`
override them), `max_projects` per host and an admin token; then it runs the command given after
`--` with `SRE_STRESS_PORTAL`, `SRE_STRESS_ADMIN_TOKEN` and `SRE_STRESS_WORKDIR` in its environment
(the defaults of `--portal` and `--admin-token`) and stops everything. Every `MOCK_*` variable of
its environment reaches the fake `sre` (`MOCK_NO_MARK=1`: the letters of a self-evaluation,
`MOCK_EVAL_ERRORS`, `MOCK_COOLDOWN`, see the header of `tests/mock_sre.py`):

```sh
venv/bin/python3 scripts/web-fake-pool.py --hosts 4 --max-projects 25 -- \
    venv/bin/python3 scripts/web-stress.py --users 100 --ramp 60 --hold 120 --instructor --probe \
        --report report.json --events events.csv
```

Without a command the pool stays up until Ctrl-C (`portal=... admin_token=... workdir=...` is
printed first), for runs by hand. The work directory (configs, `portal.log`, `access.log`, one
`agent.log` and `sre.log` per host) is removed at the end unless `--keep-workdir` or a daemon died;
the end of the log of a daemon that died is printed with the failure. The agents listen on the
ports after the portal's (`--listen`, 18450 by default): keep them below the ephemeral ports of
the system (32768 on Linux), where a port may be held by a client connection, even for a minute
after it closed.
`--administrators prof,...` makes those logins administrators of the portal (`[auth]
administrators`), so that an instructor among them (`X-Remote-Gid: 2000`) can exercise the
History page; its Sessions view lists the open sessions without any database.
`--base-path /sre` gives the portal that `base_path` ([Under a sub-path](web-configuration.md#under-a-sub-path)): the URL printed and
exported carries it, and the stress generator runs under it as it is.
`--usage` gives every fake host a fake Docker daemon (`tests/fake_docker.py`): each project
gets the containers of its lab, which use memory and processor time (`MOCK_USAGE`, JSON
`{lab: [containers, MiB, cores]}`; 4 containers, 60 MiB and 0.02 core otherwise), and the host a
memory of `--host-memory-mb` (16384) that fills with them; its agent measures them as on a real
host, so the portal learns the costs of the labs (three minutes after their start: the time a
project takes to settle, then a minute of measure). `--capacity resources` sets that key of the
portal, and `MOCK_LAB_WEIGHTS` (JSON `{lab: weight}`) gives the labs the weight `sre make-titles`
would store: the load model runs whole without a container, on any machine.

### Stage 2: the production pool

On the portal's host, outside class hours, with the tool copied there (or `/opt/sre/scripts/`
once synced) and the venv of the installation:

1. **Preflight.** The portal must see the tool as a trusted peer: from the host itself when the
   portal container uses the host network (`docker inspect sre-web --format
   '{{.HostConfig.NetworkMode}}'`), from inside the container otherwise (`docker exec`). Read the
   admin token in `[admin]` of `web.toml`. `sre-web-tool status` and `list`: the hosts up and
   the spare slots; with fewer slots than students, the pool wakes hosts during the ramp
   (`wake_timeout`, the students refused with 503 "a host is starting" retry after the
   `retry_after` of the answer, 30 s). Read the line `file descriptors: at most …` the portal wrote in
   its log when it started (two relayed sockets and their two descriptors per student and
   terminal: 65536 under its unit; a warning under 4096). Note the `archive_dirs` of the hosts:
   every evaluation writes an archive there.
2. **Smoke run:** `web-stress.py --portal http://127.0.0.1:8450 --users 3 --hold 60 --lab sre/dhcp.py
   --instructor --admin-token ... --probe` must give 3 students completed and no check failed.
3. **Full run:** the same with `--users 100 --ramp 300 --hold 600 --report ... --events ...`.
   Meanwhile: `docker stats sre-web` (the CPU of one event loop, the memory), the connection log
   (`event=start ... result=`, `denied`, hosts unreachable), `sre-web-tool list` (states, projects
   per host), the journal of an agent (`journalctl -u sre-agent -f`), the probe's p95 in the summary.
4. **Cleanup:** `web-stress.py --cleanup ...` stops what a stopped run left (a Ctrl-C stops the
   students' projects by itself), then remove the archives of the synthetic logins
   (`*@@@stress0*` under `archive_dirs` on the hosts) and check `sre-web-tool list` is back to
   0 projects.

The reverse proxy and the directory are bypassed (the tool speaks to the portal), and
`follow_local_sessions` never applies (the synthetic logins have no local session).
