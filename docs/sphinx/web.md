# Web portal

The web portal lets the students work on the labs from a browser, without the Qt interface and
without a remote desktop: the projects run on a **pool of hosts** (servers, virtual machines,
the classroom workstations), whatever their container engine, every tab of the
graphical interface (Schema, Informations, Machines, Networks, Questions, Evaluation, Terminals,
Apply Configuration, Log) is rendered in the browser and the terminals go through WebSockets.
The users log in with an LDAP directory (the portal binds to it, or an Apache reverse proxy in
front authenticates them), or everybody is anonymous.

The portal and the desktop GUI are two interfaces on the same labs: a site uses one of them, or
both, the classroom workstations being then the pool of the portal (*A pool of workstations*
below). The installation of the portal and of its agents is
[The web portal](installation.md#the-web-portal) in *Installation and Setup*.

Nothing of a lab ever reaches the browser but what a student sees today: the content of
`info.json` (resolved to the user's language, the instructor texts stripped), the outputs of the
`sre --user` commands (the schema, the grades of a self-evaluation, the console of a machine).
The lab files, `data.json`, the hidden machines and the archives stay on the pool hosts (the
archives are read by the portal itself, for the instructors alone, when the site gives it a
directory holding them: *The archive files* below). One exception, for the instructors alone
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
  pages of the site while everybody goes on working (*Web conference* below).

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
  for the configured time. For an exam project of the web site (*Exams* below) it applies the
  rules of the Qt GUI's exam mode to that project alone: the evaluations at the period of the
  exam, the final one at its end, the owner cut off then. For an exam taken at the keyboard of
  its host it writes `exam.json`, the file `sre set-exam` writes by hand, and removes it at the
  end: the Qt GUI of the student logged in there does the rest, as it always did.
- **`sre-web-tool`** is the command line next to the portal: `sre-web-tool …` lists and
  changes the pool of the running portal through its administration API (*The pool* below).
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
  the Open page); the whole rule is under *Placement* in *A pool of workstations*. A classroom
  workstation holds about thirty projects (210 containers in 3.4 GB). The labs differ a lot,
  though: with `[pool] capacity = "resources"` a host is judged by its free memory and its
  processors against what a project of each lab costs, not by its number of projects (*The load
  of a host* in *A pool of virtual machines*).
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
the *saved projects* only (below: a directory the pool hosts share; no save file ever goes to
the browser or comes from it), and the Kathara export is not offered on the web. An instructor acting on
somebody else's project is served by a **privileged** `sre` (no `--user`, their own login:
`sre eval` without cooldown nor counter, `sre connect` to every listed device, `sre state`),
never by a command run as the student; the owner, instructor or not, follows the student path.

## Installation

The portal and its agents are installed with the rest of SysResEval: see
[The web portal](installation.md#the-web-portal) in *Installation and Setup*: the guided set-up
`scripts/install-web.sh`, the installation by hand from a checkout, the Debian packages, the
certificates of the pool (mutual TLS) and the files of a whole site at once
(`scripts/make-web-hosts.sh`). Their configuration follows.

## Configuration

### `agent.toml`

| Key | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8451` | the address the portal reaches: `0.0.0.0:8451` in the example file (every interface, the Docker bridge the students' containers reach included: set `allowed_clients` and `tls_ca`), or a management interface the students do not reach |
| `token` | required | the shared secret of this host, repeated in the portal's `[[hosts]]` entry (32+ characters) |
| `sre_exe` | the installation's `sre` | the command run for the users |
| `poll_interval` | `1` | seconds between two scans of the projects directory (the Qt GUI polls every second too) |
| `max_idle` | `24h` | default idle timeout of a project (the portal gives its own per user); `0` = never |
| `terminals_per_project`, `terminals_per_device` | `16`, `4` | caps on the open terminals (every Connect opens a new terminal on the machine); at a cap, the idle terminal that has waited longest gives way |
| `terminals_linger` | `120m` | how long a terminal whose last browser left (the page closed or reloaded, another project opened, the network cut) is kept for the browser to come back to it; `0` = it ends at once; the × of a terminal ends it at once in any case |
| `max_concurrent_starts`, `max_concurrent_evals` | `2`, `2` | concurrent `sre start` / `sre eval` on the host |
| `lab_list_cache_ttl` | `60` | seconds the output of `sre list` is cached |
| `state_dir` | `/var/lib/sre-agent` | the state files of the projects the agent manages (their idle clock, their display, their exam), kept across restarts: a directory only root changes (*The state directory of the agent* below) |
| `tls_cert`, `tls_key` | none | the certificate and key of this agent (TLS to the portal) |
| `tls_ca` | none | the CA a **client certificate** must be signed by: only the portal gets past the handshake (mutual TLS) |
| `allowed_clients` | `[]` (any) | the addresses or networks the agent answers, e.g. `["10.0.0.1", "10.0.1.0/24"]` |
| `occupied_check` | `both` | when the host reports itself *occupied* (no new project, never powered off): `sessions` (a local login session: `loginctl`, or `who`), `projects` (projects of the Qt GUI on the host), `both`, `never` |
| `close_projects_on_stop` | `shutdown` | what the agent does with the projects it manages when its unit stops: `shutdown` closes them (last evaluation, `sre stop`) only when the system is going down, `always`, `never`; within `shutdown_timeout` (`240` s, the unit's `TimeoutStopSec` is 300) |
| `allow_power_off` | `false` | the portal may power the host off (`POST /v1/power/off`, refused when occupied or with any project) with `power_off_command` (`systemctl poweroff`) |
| `allow_local_drain` | `false` | the host may ask for its own drain: `sre set-drain` run by root on the host (*A drain asked on the host* below); the default of the host, which the Pool page or `sre-web-tool` changes until its next boot |
| `allow_power_off_when_disabled` | `false` | a drain powers the host off even while the portal has it disabled: the one asked on the host (`sre set-drain`) and the portal's (`sre-web-tool drain`, *Drain* of the Pool page, then available on a disabled host). A disabled host is otherwise never powered off by the portal (*A drain asked on the host* below). The agent only tells the portal, which applies it; the power off itself still needs `allow_power_off` here and `power = true` on the host in `web.toml` |
| `close_local_projects_on_logout` | `false` | the projects a user started in the local GUI (`sysreseval`) and left running when they logged out of the host are closed by the agent — a last evaluation, then `sre stop`, both as that user — once the user has been gone for `local_logout_delay`; never during an exam (*The local projects of a user who logged out* below). `false`: such projects run until the machine goes down, as before |
| `local_logout_delay` | `5m` | how long the user must have been gone (no login session left on the host, no GUI running) before their local projects are closed: the time to log in again after a logout made by mistake; at least `1m` |
| `restart_command` | none | how the agent restarts itself on `sre-web-tool restart` (`POST /v1/restart`): by default `systemctl restart` of its own unit, read from `/proc/self/cgroup`; a command for an agent run otherwise (refused, 409, when neither applies) |
| `[timeouts]` | `start = 900`, `eval = 600`, `state = 600`, `stop = 300`, `list = 30`, `report = 600`, `save = 900`, `restore = 900`, `hint = 60` | seconds, per `sre` command (`report`: the spreadsheet / PDF reports of the Archives page, built by `sre report` on this host; `hint`: a level of the hints of a question taken, `sre hint`; `export`, the timeout of the former Kathara export, is still accepted) |
| `[display]` | `enabled = false` | one virtual X desktop per project whose lab has an `x11_host` machine, shown in the Display tab (see *The Display tab* below): `user` (`sreweb-x11`, the unprivileged account the X processes run as), `xvnc_command` (`Xvnc`, TigerVNC), `window_manager_command` (`openbox`, `""` = none), `geometry` (`1280x800`), `depth` (`24`), `frame_rate` (`30`), `first_display` / `last_display` (`10` / `99`: display `:N` listens on TCP port 6000+N for the containers), `runtime_dir` (`/run/sre-agent`: the RFB sockets and X authority files), `start_timeout` (`10` s for the X server to come up) |
| `[preload]` | `at_start = false` | the Docker images of the labs pulled by the agent (`sre preload-images`) when the portal gives the host its turn (see *Pre-loading the images* below): `at_start` (the agent asks for a preload each time it starts; `sre-web-tool preload` asks by hand in any case), `paths` (the lab files and directories scanned; default: the lab directories of the installation), `timeout` (`"2h"`: a preload still running after this long is stopped), `from_other_stores` (`false`; `true`: the agent runs the preload with `--from-other-stores`, so that on a host with several container engines an image is downloaded once and copied from one store to the other), `uid_ranges` (`0`; `N`: the agent runs the preload with `--uid-ranges N`, so that with the Podman engine the first project of each of the first N uid ranges of the host does not wait for the copy Podman makes of its images), `min_free_space` (`"10G"`; `"0"`: no check: no image is loaded into a store whose file system has less than that free, see below). The container engines whose images are pulled are chosen in `params.py` (`agent_preload_engines`, `agent_preload_engines_by_host`) |
| `[usage]` | `interval = "15s"` | what the running projects use, measured by the agent for the portal (*The load of a host* below): `interval` (the time between two measures; `0` = none), `docker_socket` (the socket of the Docker daemon the containers are listed on; default: the one of the host), `cgroup_root` (`/sys/fs/cgroup`: where the cgroups, version 2, of the containers are read), `meminfo` (`/proc/meminfo`: where the memory of the host is read); on a host that allows the `kathara-kvm` engine (*A host with a virtual machine*, same section), `kvm_socket` (where the Docker daemon of its virtual machine is asked), `kvm_cgroup` (the cgroup directory of the unit that runs the machine), `kvm_memory_mb` (the memory it may take) and `kvm_cache_mb` (the file cache its guest keeps before giving memory back; read with `kvm_socket` only, for a test or a fake pool: the agent of a real host tells `kvm_cache_mb` of `params.py`): by default those of the host |
| `[saves]` | off (no `dir`) | the saved projects (*Saved projects* below): `dir` (the directory every pool host mounts; nothing is saved without it), `user` (`sre`: the account every access to the directory runs as), `max_size_mb` (`512`: a project whose save is larger is not saved), `min_free_mb` (`2048`: no save below this much free space, in the directory and where `sre save` builds its archive), `max_concurrent` (`1`: saves running at once on the host), `timeout` (`30s`: one access to the directory) |

Durations are written as `90`, `"90s"`, `"30m"`, `"2h"` or `"1d"`. An unknown key is refused.
`import` (a path or a list of paths relative to `agent.toml`: a directory, a glob or a file)
merges other files into this one, as for `web.toml` below.

**The state directory of the agent.** The agent keeps one small file per project it manages
(`<running lab name>.json`: the idle clock, the display, the exam of the project), so that a
restart forgets nothing; `sre save` reads them too, to refuse the save of an exam project by its
owner. The directory is `/var/lib/sre-agent` (`params.agent_state_dir`, beside `sre_pub_dir`),
made by the unit (`StateDirectory=sre-agent`, mode 700) or by the agent itself; its files are
root's alone (mode 600: one holds the cookie of the display of its project). It was
`/var/lib/sre/web-agent` until 2026-12, inside the directory of the `sre` account, whose rights
the code of a lab has: a link put there at the name of a state file made the agent, which is
root, write the file the link named.

- **Only root may change the place.** The directory and every directory above it, as the path is
  written and as it resolves, must belong to root and be closed to the writes of everybody else
  (the rule of the set-up scripts). A `state_dir` that is not such a place is **not used**: the
  agent says so in its log (`state files: state_dir … is not used (…): /var/lib/sre-agent is`),
  uses the default one and goes on; `sre save` reads the same directory as the agent. A
  configuration that names `/var/lib/sre/web-agent`, as this page gave it, is in that case:
  remove the key.
- **The upgrade.** At its first start the new agent takes over the state files of
  `/var/lib/sre/web-agent` (and of a `state_dir` it does not use): each one is read, written in
  the new directory unless a file of that name is already there, and removed; the old directory
  is removed once empty. It does so only when that directory is root's and closed to everybody
  else (mode 700, as the agent made it), asked of the directory itself and never of its name;
  otherwise nothing is taken and the log tells what follows: the web projects running on the
  host are no longer managed by the agent (no periodic evaluation, no idle close) and the exam
  of an exam project is forgotten. Nothing is to be run by hand. Between the installation of
  the new code and the restart of the agent, `sre save` reads the exam marks in both directories.
- **Going back** to a version of before, after the agent restarted: that version looks in the old
  directory. Move the files back first, as root, with the agent stopped:
  `install -d -m 700 /var/lib/sre/web-agent && mv /var/lib/sre-agent/*.json /var/lib/sre/web-agent/`.
- **A host where `/var/lib` cannot be written** sets `state_dir` to a directory of root's that
  can (under `/run/sre-agent`, for instance, where the state need not outlive a boot). When
  neither the configured directory nor the default one is such a place the agent keeps no
  state, and says so: its projects are not managed any more after its next restart.

### `web.toml`

| Key | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8450` | behind a reverse proxy: the loopback |
| `public_url` | none | the URL the users type (the `Origin` of the WebSockets is checked against it) |
| `base_path` | none | the sub-path the site is served under, e.g. `"/sre"` for `https://www.example.org/sre/` (*Under a sub-path* below); none: the root of the host name |
| `secret` | required | signs the session cookies (32+ random characters) |
| `trusted_proxies` | `[]` | proxy mode: the addresses or networks of the reverse proxy, the only peers whose identity headers are trusted (the TCP peer address, never `X-Forwarded-For`); required in that mode. In every mode, the connection log takes the client address from the `X-Forwarded-For` header of these peers |
| `languages` | `["en", "fr", "de"]` | the languages offered at login, the first one by default |
| `tls_cert`, `tls_key` | none | own TLS instead of a proxy |
| `[auth] mode` | `anonymous` | `anonymous`: a pseudonym `guest-xxxxxxxx` per browser (the user may type a display name); `ldap`: the directory account; `proxy`: the identity the reverse proxy passes in headers (below) |
| `[auth] administrators` | `[]` | the logins of the administrators: instructors who may read the connection log on the History page (*Administrators* below); a login that is not an instructor gets nothing. By group: `administrator_groups` / `administrator_group_filter` of `[auth.ldap]`, `administrator_groups` of `[auth.proxy]` |
| `[auth.ldap]` | | `uri`, then either `bind_dn_template = "uid={login},ou=people,…"` (bind as the user) or `search_base` + `search_filter` (+ `bind_dn` / `bind_password` of a service account) to find the user first; `attr_fullname` (`cn`), `attr_mail` (`mail`), `attr_group` (none; the attribute holding the student group, e.g. `departmentNumber`, its first value: the Group column and filter of the Watch page); the instructor tests (below): `instructor_groups` (DNs; `memberOf`, or `group_filter = "(member={dn})"`), `instructor_filter` (`"(gidNumber=2000)"`, `""` = none), `group_search_base` (none = no membership test) + `instructor_group_filter` (`"(&(objectClass=posixGroup)(gidNumber=2000)(memberUid={login}))"`); the administrator tests (*Administrators* below): `administrator_groups` (DNs, tested like `instructor_groups`) and `administrator_group_filter` (a group search under `group_search_base`, none by default); the connection: `ldaps://` or `ldap://` + `start_tls`, the server certificate always verified against the system CA store or `tls_ca` (the absolute path of a PEM file: a CA bundle, or the self-signed certificate of the server itself) and the host of the `uri` against the names of the certificate (`subjectAltName`, else the CN: name the server as its certificate does, not by address); a plain `ldap://` without `start_tls` is refused at startup unless `allow_cleartext = true` (the passwords in LDAP mode, the roles, groups and administrators in every mode would travel unprotected); `timeout`. The login attribute: `attr_login` (none = the attribute of a `search_filter` of the form `(attribute={login})`, else the RDN attribute of `bind_dn_template`); in LDAP mode the identity carries its stored value, whatever case the user typed (the directory matches `Bob` for `bob`: one user, not two), and the Groups page (*User groups* below) lists the people by it, in every mode, with `groups_filter` (`"(objectClass=posixGroup)"`: the groups listed under `group_search_base`; `""` = none), `attr_group_name` (`cn`), `attr_group_members` (`memberUid`; a value may be the login, the `uid` or the DN of a person). Also read in proxy mode with `ldap_roles` / `ldap_groups` |
| `[auth.proxy]` | | `header_login` (`X-Remote-User`), `header_fullname` (`X-Remote-Name`), `header_email` (`X-Remote-Email`), `header_groups` (`X-Remote-Groups`): the headers set by the proxy; `groups_separator` (`;`); `header_group` (none; the header holding the student group, e.g. `X-Remote-Group` from `departmentNumber`, its first value); `instructor_groups`: the values of the groups header giving the instructor role; `instructor_header` + `instructor_values` (e.g. `X-Remote-Gid` and `["2000"]`): a second header test; `administrator_groups`: the values of the groups header making an instructor an administrator; `ldap_roles` (`false`): the portal runs the tests of `[auth.ldap]` itself for the login the proxy gives, and reads its `attr_group`, the result cached per login for `ldap_roles_ttl` (`10m`); `ldap_groups` (`false`): the group part alone (`attr_group` of `[auth.ldap]` for a user whose group header is empty, and for the owners of the Watch page the agents know no group for; the roles stay those of the headers; `ldap_roles` implies it); `logout_url`: where Logout sends the browser (the `/apache-logout` location of the Apache example; none: no Logout button) |
| `[pool]` | | `idle_timeout_anonymous` (`2h`), `idle_timeout_authenticated` (`24h`): the idle timeout given to the agents per user, `0` = never (a project with a page, a terminal or a display open is not idle: `sre-web-tool close-inactive-labs` closes the projects whose owner has not acted for a time, *Closing the projects nobody uses* below); `poll_interval` (`2`): seconds between two polls of the agents; `ca`: the CA the agents' certificates are verified against (the system store without it); `client_cert`, `client_key`: the client certificate of the portal, presented to every agent; the elastic pool (below): `spare_projects` (`5`), `min_hosts_up` (`1`), `active_hours` (`07:00-20:00`, local time, `""` = always), `wake_timeout` (`180`), `wake_interval` (`30`), `wol_broadcast` (`255.255.255.255`), `idle_host_timeout` (`0` = never); `follow_local_sessions` (`true`): a user logged in at the keyboard of a pool host gets their new projects there whatever its load, below its `max_projects` (*Occupied hosts* below); `labs_cache_ttl` (`60`): seconds the lab list of the Open page, asked from one host, is kept per role (`0` = asked at every open); `labs_hosts` (`[]`): the names of the hosts that list is asked of, and no other host then (empty: any host of the pool; see the lab list of the Open page above); `max_preloads` (`2`): the hosts pulling the Docker images of the labs at the same time (*Pre-loading the images* below; `0` = the portal lets none); `placement`: no longer used, read so that a file of 0.18 loads (`"pack"` logs a warning at the start: each host then needs its own group, *A pool of virtual machines* below); `project_memory_mb` (`0` = not checked): the memory one project may need, in MiB: a host takes no more new projects than its available memory holds of them (same section); the load of a host in memory and processors (*The load of a host*, same section): `capacity` (`"projects"`: a host holds its `max_projects`; `"resources"`: what its free memory and its processors hold, by the cost of each lab), `memory_reserve_mb` (`1024`: the memory kept free on every host), `cpu_target` (`0.7`: the share of the processors of a host its projects may use on average), `weight_memory_mb` (`5`) and `weight_cpu` (`0.001`): what one unit of the weight a lab declares stands for, in MiB and in cores, `vm_memory_reserve_mb` (`1024`): on a host that runs some labs in a virtual machine, what the guest of that machine needs for itself out of the memory the machine may take (*A host with a virtual machine*) |
| `[limits]` | | `eval_interval` (`10` s between two self-evaluations of a user; counted once the request is known to be allowed: an evaluation asked for somebody else's project is refused and takes nothing, neither of the asker nor of the owner; a participant of a shared project evaluates on the owner's), `start_interval` (`30` s between two starts of a user; a start that created no project — the flavor form shown or refused, no host available, the agent not answering — gives the slot back at once), `login_per_minute` (`5` per client address), `max_answer_bytes`; in anonymous mode `eval_interval` and `start_interval` count per client address too, since a new pseudonym costs one `POST /login`; `max_sockets_per_user` (`100`), `max_sockets_per_instructor` (`0`) and `max_sockets_per_address` (`0`): how many WebSockets one student, one instructor and, in anonymous mode, one client address may keep open at once, `0` meaning no limit (*The sockets of one user* below); `max_host_answer` (`"16M"`): the most the portal reads of one JSON answer of a pool host, a size of `"1M"` at least, `0` meaning no limit (*What a pool host answers* below) |
| `[admin]` | | `token`: the token of `sre-web-tool …` (32+ characters; none = the command is refused), accepted from the loopback only unless `listen_any = true`; `state_file`: what is changed by hand in the pool (the hosts added, removed, enabled, disabled, drained), kept across the restarts of the portal (`/var/lib/sre-web/pool.json` when that directory exists, else `pool.json` next to `web.toml`; *Restarting the portal* below) |
| `[access_log]` | | the connection log (below): `file` (none; the absolute path of the log file, e.g. `/var/log/sre-web/access.log`, rotated daily), `keep` (`400` days of rotated files kept; `0` = no rotation, for logrotate), `journal` (`true`: the lines also go to the portal's own log: stderr, the journal, `docker logs`), `session_timeout` (`30m` of inactivity closes a session); `database` (the next row) |
| `[access_log.database]` | none | the same events in a MariaDB / MySQL table (below): `host` or `unix_socket`, `port` (`3306`), `user`, `password` (in an imported secrets file), `name` (the database), `table` (`access_log`, created when missing), `keep` (`400` days of rows kept, purged daily; `0` = forever), `queue` (`10000` rows kept in memory while the server does not answer), `connect_timeout` (`5`); needs PyMySQL (`python3-pymysql`, a *Suggests* of the Debian package: optional) |
| `[archives]` | | the archives of the evaluations of the pool hosts in a second table of that database (*The archives of the evaluations* below; on iff `[access_log.database]` is set): `table` (`archives`, created when missing), `keep` (`0` = the rows are kept forever; else days of rows kept, purged daily), `poll_interval` (`30s` between two collections from the agents), `directory` (not set; the absolute path of a directory of this host holding the archive files themselves, looked up by name at any depth, for the *Archive file* view of the Archives page: *The archive files* below), `update_hosts` (none; the names of the pool hosts whose `sre re-eval --update-web` may replace the evaluations reported by any host, every other host replacing only those it reported itself: *Re-evaluated archives* below), `report_hosts` (none: any host of the pool; the names of the pool hosts that alone build the spreadsheets and the PDF reports of the Archives page, and are sent the evaluations they are built from: *The hosts that build the reports* below) |
| `[groups]` | | the user groups of the Groups page (*User groups* below): `table` (`user_groups`: the custom groups the instructors create, in the database of `[access_log.database]`, their members in `<table>_members`; both created when missing), `directory_ttl` (`10m`: how long the people and groups read from the directory are kept), `refresh_interval` (`10s`: the least time between two reads forced by the *Refresh* button of the page; the clicks arriving during a read share it, `0` = none) |
| `[exams]` | | the exams of the Exams page (*Exams* below; on iff `[access_log.database]` is set): the defaults of a new exam, each adjustable per exam — `lead` (`10m`: how long before the start the other projects of the students are hidden and the countdown shown), `pre_start` (`5m`: how long before the start their exam projects are started in the background), `eval_interval` (`60s`: the period of the evaluations the agents run during the exam) —, `close_after` (`1h`: how long after the end of a student's exam their exam projects are closed; `0` = never, an instructor closes them), `table` (`exams`, with `<table>_members`, both created when missing), `keep` (`0` = the past exams are kept forever; else days, purged daily); for the machines of the pool an exam lists, two more defaults per exam: `host_lead` (`10m`: how long before the start their agents write `exam.json`, which locks them) and `host_release` (`10m`: how long after the end-before time the file is removed and the exam projects of the machine closed; `0` = at the end) |
| `[sharing]` | | the shared projects (*Shared projects* below): `allowed` (`"no-by-default"`: the owner of a running project may share it with other students only once an instructor allowed it on the Watch page; `"yes-by-default"`: unless an instructor forbade it there), `request_timeout` (`2m`: how long a request to join waits for the owner's answer), `max_participants` (`4`: the students a project takes beside its owner); nothing is shared in anonymous mode |
| `[hints]` | | the hints a student took in a project, passed on to their other projects of the same lab (*The hints of the other projects of a lab* below): `transfer` (`true`; `false`: nothing is asked of the hosts, remembered nor passed on, and the files of a time when it was `true` are left as they are: neither read nor forgotten by `sre-web-tool forget-hints`), `keep` (`"0"`: how long what a student took is remembered after the project it was taken in was last seen running; `0` = for ever, which a lab whose `hint_transfer_period` is `"infinity"` needs; `"30d"` bounds the directory of a site whose labs keep the default period) |
| `[site]` | none | the institution shown next to the SRE logo in the header of every page, the login page included: `logo` (the absolute path of an image file, JPG / PNG / SVG…, readable by `sre-web`, served at `/site/logo`), `name` (a string, or one per language: `{ fr = "IUT de Démo", en = "Demo Institute" }`, the first configured language when the page's one is missing), `url` (the page the two link to; none: plain text) |
| `[bbb]` | none | the BigBlueButton server behind the **Webconf** button of the instructors (*Web conference* below): `url` (the server, or its `bigbluebutton/` / `bigbluebutton/api/` path) and `secret` (the shared secret of its API, `bbb-conf --secret`; both or none), `checksum` (`sha1`; `sha256` or `sha512` when the server is restricted to them), `welcome` (the welcome message of the client: a string, or one per language; the server's message by default), `record` (`false`), `mute_on_start` (`false`), `duration` (`0` = unlimited; a duration, `"2h"`: the server ends the meeting after it), `max_participants` (`0` = unlimited), `poll_interval` (`10s`: how often the participants and the ended meetings are read from the server), `[bbb.userdata]` (the `bbb_*` client settings sent with every join, e.g. `bbb_skip_check_audio = true`), `private_rooms` (`true`: the **Talk privately** button of an instructor on a student's project, *Private conversations* below; `false` removes it), `[bbb.private_userdata]` (the `bbb_*` client settings of the joins of a private conversation, over `[bbb.userdata]` and the portal's own) |
| `[moodle]` | none | the Moodle servers of the **Moodle…** button of the Archives page (*Sending the reports to Moodle* below): `servers`, a list of `{ name = "…", url = "https://moodle.example.org" }` (the name shown to the instructors, 1 to 80 characters, and the address of the site, a path included when Moodle lives under one; `https` only, no user name, query or fragment; each name and each address once). The portal never contacts them: they are what the browser of an instructor may reach from that page. `files` (`false`): `true` adds the way *With files* to the button, for a Moodle that signs in through a single sign-on only (the grading worksheet of the assignment given to the dialog, a filled worksheet and a zip of the reports given back, uploaded in Moodle by hand); alone, without any server, it is the only way of the button |
| `[[hosts]]` | required | one per pool host: `name` (what the URLs show), `url` of its agent, `token` of its `agent.toml`, `max_projects` (`25`); to wake it, `mac` (Wake-on-LAN) or `wake_command` (`{name}`, `{mac}` substituted); `power = true` lets the portal power it off; `enabled = false` keeps it polled without placing projects; `instructors_only = true` reserves it for the instructors' projects (a student is never placed there and does not see its labs; a project already running there stays reachable; outside the elastic pool, see *Reserved hosts*); `priority` (`"group:order"`, two integers from -9999 to 9999, `"0:0"`): a new project goes to the lowest group that has an available host and, in it, to the lowest order among the hosts without project; the lowest host is woken first, see *Priorities*; `total_usable_capacity` (`100`): the share of the memory and of the processors of the host its projects may fill, a percentage (an integer from 1 to 100), counted with `capacity = "resources"` only (*The load of a host*) |
| `import` | none | other files merged into this one before it is checked: a path or a list of paths, relative to the directory of `web.toml`: a directory (its `*.toml` files, by name), a glob pattern (`"web.d/*.toml"`, possibly matching nothing) or a file. Tables merge, `[[hosts]]` entries add up; a key given in two files is refused, naming both; an imported file cannot `import` |

`import = ["web.d"]` splits the configuration into `/etc/sysreseval/web.toml` and the `*.toml`
files of `/etc/sysreseval/web.d/`, read by name after it: a file per pool host, the secrets
apart. Nothing is silently overridden: a key given twice is an error naming both files, and an
error found after the merge names `web.toml`. The imported files hold the same secrets as
`web.toml` and need the same owner and mode (root:sre-web, 0640).

The full name and the e-mail of an LDAP account (`attr_fullname`, `attr_mail`) go into the
answers file of the projects like the GECOS fields do on a workstation, so `sre outline` and
`sre sheet` show them; an anonymous user is identified by the pseudonym and the display name.
The student group (`attr_group` in LDAP mode, `header_group` or `ldap_roles` / `ldap_groups` +
`attr_group` in proxy mode; `departmentNumber` typically, its first value, capped at 64
characters) goes there too under the key `group` (hence into the archives): the Watch page shows
it and filters on it. With a directory the portal can read (`attr_group` in LDAP mode,
`ldap_roles` or `ldap_groups` in proxy mode), the Watch page also looks up the group of the
owners the agents know none for, first of all the projects started on the Qt GUI, whose answers
file never carries one, and shows for the projects of the Qt GUI the full name of the directory
(`attr_fullname`) rather than the GECOS name of the account their answers file carries (lower
case on some sites): one cached lookup per login.
The agent writes that metadata as soon as a project is created, before any answer, and again
when the owner opens the project page and the file lacks it or holds other values (so a
project created by an older agent, or on the Qt GUI, gets its name and group then); a request
whose identity carries no full name or no group (a header the proxy did not set) never erases
the stored values.
The answers file also says which program wrote it, under the key `client` (hence in the
archives too): `web` for the agent, `local` for the Qt GUI. A project used on both sides
carries the name of the last one that wrote; an instructor helping from the web site leaves
the student's value as it is.

**The sockets of one user.** Every page of the site keeps WebSockets open, and each costs the
portal a file descriptor, two when it is relayed to a pool host: one for the presence of the
page, and on a project page one for the events of the project, one per terminal and one for
the Display tab; a presentation and a focus have theirs. The portal counts the open ones and
refuses one more at the limit: `max_sockets_per_user` for a student (100 by default: a dozen
project pages with their terminals), `max_sockets_per_instructor` for an instructor (no limit
by default: a Watch page, the terminals of many students, presentations), each per login,
whatever the number of browsers and addresses. In anonymous mode a login is a pseudonym that
costs one request, so the count is per client address there, `max_sockets_per_address`, and
is off by default: a whole room may sit behind one address, so set it to what the largest
room behind one address needs. A participant of a shared project and a spectator of a
presentation count as themselves. What a page shows at the limit depends on the socket: a
terminal and the Display tab say *Too many connections are open with your account: close a
page or a terminal.* and offer *Reconnect* (the portal accepts the socket and closes it at
once with the code 4429); the sockets a page opens again by itself (presence, the events of a
project, a presentation, a focus) are refused with 429 before they open, and the page tries
again after a delay that grows to 30 s. Nothing that is open is touched, and the log of the
portal names the user once a minute (`sockets: the student … has 100 open`). The limit is
per user, there is none on the whole site: the unit of the portal gives it 65536 file
descriptors (`LimitNOFILE`; the Compose file of the guided set-up likewise), and a portal
started another way raises its own limit to that number when the system allows it, tells the
limit it runs with in its log at start (`file descriptors: at most …`) and warns under 4096.

**A sign-in request is small.** The form of the sign-in page and its JSON twin
(`POST /login`, `POST /api/login`) are read up to 8 KiB and sixteen fields; a larger request
is answered 413 before its body is read, from the length it declares, and is not counted as a
sign-in attempt. Only a URL-encoded form is read (what the page sends).

**What a pool host answers.** The portal asks the agents of all its hosts with one client, and
puts their answers together for everybody: the Projects and Watch pages, the list of the labs,
the archives. So that one host, broken or half updated, costs the others nothing, every answer
is read the same way:

- no more than a limit is read of it, and the connection is closed on a longer one: 1 MiB for
  the status of a host, 64 KiB for the answer to an order (power off, restart, preload, local
  drain, hints given), and `[limits] max_host_answer` (16 MiB by default) for the rest: the
  list of the projects of a host, of its labs with the READMEs of the directories, a page of
  its archives, the saved projects, what it answers about one project;
- it must be JSON, declared as such, nested no deeper than 64 levels, with no number a browser
  cannot read (`NaN`, `Infinity`);
- nothing compressed is read (the agents send none), no redirect is followed and no cookie is
  kept.

An answer that fails one of these is not taken, and what follows depends on the call. For its
status the host is *unreachable*, with the reason on the Pool page (`answer longer than
1048576 bytes`, `JSON nested deeper than 64 levels`, `redirect (302) not followed`…), as long
as it answers so: no project goes there, and the portal starts and serves the other hosts.
For a list, the rows of that host are missing (its projects on the Projects and Watch pages,
its page of archives until the next poll; the list of the labs is asked from the next host)
and the log of the portal says which host and which call:

```
host a07: GET /v1/projects failed: answer longer than 16777216 bytes ([limits] max_host_answer)
```

For a call about one project the page gets a 502 with that reason. In a list that is taken, a
row that is no object or does not name its project is left out, and a value of another kind
than expected (a list where a text is read) is replaced by an empty one; the log tells it
once per host (`rows not as expected (owner, started_at)`). When the log names
`max_host_answer` for a host of yours whose answer is its own (a very large lab tree, pages of
archives with long details), raise the limit: it is read when the portal starts. An honest
host stays far under the default: measured on real labs, what it answers about one project
is 80 to 480 KB, and a full page of 50 archives about 1 MiB.

### Under a sub-path

By default the site is the root of its host name (`https://sre.example.org/`). With
`base_path = "/sre"` in `web.toml` it is served at `https://www.example.org/sre/` instead, next
to whatever else that host name serves: every page, every API call, the static files and the
WebSockets live under the sub-path, and the portal answers 404 to anything outside it
(`https://www.example.org/sre`, without the slash, goes to the site).

The portal serves the sub-path itself, so the reverse proxy passes the requests **as they
come**, without removing the prefix: a proxy that rewrites a path decodes and encodes it again,
and the names of the groups and of the projects travel percent-encoded in the paths. With nginx:

```nginx
location /sre/ {
    proxy_pass http://127.0.0.1:8450;       # no path after the port: the request path is kept
    # ... the headers and timeouts of the "location /" of sre-web-nginx.conf
}
```

and with Apache, in place of the two `ProxyPass "/"` lines of the example (its `<Location "/">`
becoming `<Location "/sre/">`):

```apache
ProxyPass        "/sre/" "http://127.0.0.1:8450/sre/" upgrade=websocket timeout=3600
ProxyPassReverse "/sre/" "http://127.0.0.1:8450/sre/"
```

- `public_url` names the site with the sub-path or without (`https://www.example.org/sre` or
  `https://www.example.org`); another path is refused at startup.
- The cookies are set for the sub-path (`Path=/sre`): the browser does not send the session to
  the other applications of the host name, and two portals under two sub-paths of one host name
  keep separate sessions (they share the local storage of the browser: the display settings).
- `[auth.proxy] logout_url` and `[site] url` are used as they are written: the first is a
  location of the reverse proxy (`/apache-logout`, or `/sre-logout`: any path the proxy does not
  hand to the portal), the second another site.
- `sre-web-tool` reads `base_path` in `web.toml`; with `--url`, give the URL with the sub-path
  (`--url http://127.0.0.1:8450/sre`).
- The applications of one host name are one origin for the browser: a page of another
  application of that host can call the portal with the session of the user who opened it, and
  neither the `Origin` check nor the `X-Requested-With` header tells it from a page of the
  portal. Give the portal a host name of its own unless everything else served under that
  host name is trusted as much as the portal.

### Authentication by the reverse proxy

With `[auth] mode = "proxy"` the portal has no login page: the reverse proxy in front
authenticates the users itself and names them in request headers, which the portal reads on
every request (pages, API calls, the NDJSON streams of the starts, the WebSockets of the
terminals). Nothing is stored in a cookie: the proxy's session is the session, and a request
that does not come from a peer of `trusted_proxies` has no identity whatever its headers.
`scripts/etc/sre-web-apache.conf` is the Apache 2.4 example (`mod_authnz_ldap` + `mod_proxy`):

```apache
<Location "/">
    AuthType Basic
    AuthName "SRE"
    AuthBasicProvider ldap
    AuthLDAPURL "ldaps://ldap.example.org/ou=people,dc=example,dc=org?uid,cn,mail,memberOf,gidNumber,departmentNumber?sub?(objectClass=inetOrgPerson)"
    AuthLDAPRemoteUserAttribute uid
    Require valid-user
    RequestHeader set X-Remote-User "expr=%{REMOTE_USER}"
    RequestHeader unset X-Remote-Name
    RequestHeader set X-Remote-Name "%{AUTHENTICATE_CN}e" env=AUTHENTICATE_CN
    RequestHeader unset X-Remote-Email
    RequestHeader set X-Remote-Email "%{AUTHENTICATE_MAIL}e" env=AUTHENTICATE_MAIL
    RequestHeader unset X-Remote-Groups
    RequestHeader set X-Remote-Groups "%{AUTHENTICATE_MEMBEROF}e" env=AUTHENTICATE_MEMBEROF
    RequestHeader unset X-Remote-Gid
    RequestHeader set X-Remote-Gid "%{AUTHENTICATE_GIDNUMBER}e" env=AUTHENTICATE_GIDNUMBER
    RequestHeader unset X-Remote-Group
    RequestHeader set X-Remote-Group "%{AUTHENTICATE_DEPARTMENTNUMBER}e" env=AUTHENTICATE_DEPARTMENTNUMBER
    RequestHeader unset Authorization
</Location>
# Logout: a location that knows no user, so the browser forgets the credentials it cached
ProxyPass "/apache-logout" !
<Location "/apache-logout">
    AuthBasicProvider file
    AuthUserFile /dev/null
    Require valid-user
    ErrorDocument 401 "<!DOCTYPE html>... You are logged out. <a href='/'>Log in again</a> ..."
</Location>
ProxyPreserveHost On
ProxyPass        "/" "http://127.0.0.1:8450/" upgrade=websocket timeout=3600
ProxyPassReverse "/" "http://127.0.0.1:8450/"
```

`AuthLDAPRemoteUserAttribute` is not optional: it makes `REMOTE_USER`, hence the login header,
the value the directory stores in the login attribute. Without it Apache passes what the user
typed, and since the directory matches `Bob` for `bob` (`uid` is caseIgnoreMatch) one account
would become two users of the portal (separate projects, out of the exam audiences and custom
groups naming `bob`, split Watch and Archives rows). The attribute must be the one the agents and
the exam audiences know the users by (`uid` for the Unix login of the workstations, see *A pool of
workstations*). In LDAP mode the portal does this itself: the identity carries the stored value
of the login attribute (`attr_login`, else the attribute of the `search_filter` or of the
`bind_dn_template`), whatever case the user typed.

The rules that keep this safe:

- The portal listens on the loopback (or on an address only the proxy reaches) and
  `trusted_proxies` holds the proxy's address as the portal sees it (`127.0.0.1` and `::1` for
  a proxy on the same host); the portal takes the TCP peer address, never `X-Forwarded-For`
  (the connection log alone reads that header, from these peers only, for the client address).
- The proxy sets the four headers on **every** request, replacing whatever the browser sent
  (`RequestHeader set` does; never pass a client header through), after the authentication
  (not `early`). An optional header is removed when the attribute is missing, or `mod_headers`
  writes the literal `(null)`, which the portal treats as empty.
- The attributes exported by `mod_authnz_ldap` (`AUTHENTICATE_CN`...) are those listed in the
  `AuthLDAPURL`; a multi-valued one is joined with `; ` (hence `groups_separator = ";"`). The
  groups header may carry any attribute, `memberOf` DNs or `eduPersonAffiliation` values:
  `instructor_groups` lists the values giving the instructor role; `instructor_header` /
  `instructor_values` test a second attribute the same way (`gidNumber` above, the primary
  group); `header_group` names the header carrying the student group (`departmentNumber`
  above). A group membership the proxy cannot export (a `posixGroup` listing its `memberUid`,
  without the memberof overlay) is tested by the portal itself with `ldap_roles = true` and the
  `[auth.ldap]` settings (see *Who is an instructor*). A long list of groups can
  exceed Apache's `LimitRequestFieldSize` (8190 bytes): raise it or export fewer attributes.
- `public_url` must be the `https://` URL the users type (the `Secure` flag of the language
  cookie, the `Origin` check of the WebSockets together with `ProxyPreserveHost On`).
- An HTTP Basic authentication has no session to end, but the browser forgets the credentials
  it cached as soon as the server refuses them: the `/apache-logout` location of the example
  knows no user (`mod_authn_file` on `/dev/null`, the realm inherited from the main location),
  so every request gets a 401 and the browser shows its password dialog once more; cancelling it
  displays the "logged out" page of the `ErrorDocument` (a password typed there is refused and
  the dialog comes back). `logout_url = "/apache-logout"` makes the Logout button appear; the
  button is hidden without it. A `mod_auth_form` login (sketched at the end of the example) has a
  real logout handler at the same URL.
- `sre-web-tool …` talks to the loopback port directly, never through the proxy (the Basic
  authentication would refuse its bearer token).

### The connection log

`[access_log]` of `web.toml` makes the portal keep a log of its use: who connected from where
and for how long, which projects were opened, started, evaluated, closed. One `key=value` line
per event (a value with spaces or quotes is JSON-quoted, so a user agent or a display name
cannot forge a line), in the file named by `file` (rotated at midnight, `keep` days of
`access.log.YYYY-MM-DD` files kept; `keep = 0` leaves the rotation to logrotate, the file is
reopened when it moves) and, with `journal = true` (the default, and the whole log when no
file is set), in the portal's own log on stderr: the journal under systemd, `docker logs` in a
container. The unit creates `/var/log/sre-web` (`LogsDirectory=`); a container mounts a
directory for the file or writes it under `/var/lib/sre-web`. The lines of the file start with
a timestamp (`2026-10-26T09:12:03+0100`):

```
event=login login=alice addr=10.0.1.7 mode=ldap role=student anon=0 name="Alice Test" group=INFO1
event=session_open login=alice addr=10.0.1.7 role=student anon=0 name="Alice Test" group=INFO1 ua="Mozilla/5.0 …"
event=start login=alice addr=10.0.1.7 lab=sre/dhcp.py instructor=0 debug=0 host=a01 placement=load result=created rln=1761466323@@@dhcp@@@alice status=200 duration=12.4
event=project_open login=alice addr=10.0.1.7 host=a01 rln=1761466323@@@dhcp@@@alice
event=terminal_open login=alice addr=10.0.1.7 host=a01 rln=1761466323@@@dhcp@@@alice device=m1 join=- private=0
event=terminal_close login=alice addr=10.0.1.7 host=a01 rln=1761466323@@@dhcp@@@alice device=m1 join=- private=0 duration=612.3 code=1000
event=eval login=alice addr=10.0.1.7 host=a01 rln=1761466323@@@dhcp@@@alice status=200 duration=8.1
event=project_close login=alice addr=10.0.1.7 host=a01 rln=1761466323@@@dhcp@@@alice duration=1803.6 code=1001
event=stop login=alice addr=10.0.1.7 host=a01 rln=1761466323@@@dhcp@@@alice status=200 duration=3.0
event=logout login=alice addr=10.0.1.7 status=200 duration=0.0
event=session_close login=alice addr=10.0.1.7 role=student name="Alice Test" group=INFO1 reason=logout since=2026-10-26T09:11:50+0100 duration=1850 requests=14 projects=1761466323@@@dhcp@@@alice
```

A **session** is the requests of one login from one client address (`addr`): it opens at the
first request (`session_open`: role, pseudonym or not, name, student group, user agent) and
closes (`session_close`) at a logout, after `session_timeout` without a request (`reason=idle`;
the duration then ends at the last request, not at the expiry) or when the portal stops
(`shutdown`); a session whose project page, terminal or desktop is still open never expires.
The closing line repeats the role, the name and the group (the student group of the directory
or of the proxy, `attr_group` / `header_group`, `-` without one; the last non-empty value seen
during the session, since a directory lookup may fail on the first request) and gives the
start, the duration in seconds, the number of requests (the polls of the pages and the
keep-alive of a project are not counted) and the projects used: the *Sessions* view of the
History page (*Administrators* below) is built from that line alone. In proxy mode there is no login: the first request of a user opens the
session and the request following a logout opens another one. The other events:

- `login` (`mode`: `anonymous` or `ldap`) and `login_failed` (`reason`: `password`,
  `rate_limited`, `directory` when the directory does not answer, `proxy_mode`, and
  `too_large` for a sign-in request above 8 KiB, which is not read: its line has no login);
- `start`: the lab, the host chosen and `placement`, why that host (`load`: the least loaded,
  `session`: the user is logged in at its keyboard, `named`: the instructor named it), whether
  the instructor mode or the debug mode was asked (`instructor`, `debug`), `result` (`created`,
  `flavor_form`, `flavor_error`, `error`, or `full` when no host asked had room for the
  project) and `rln`, the running lab name of the new project; `no_room` names the hosts that
  answered they had no room before the one of `host` was asked (`no_room=a01,a03`: the project
  started on a third host, or on none when `result=full`); `left=1` when the page left before
  the end of the start (the browser was closed: the project is started all the same, *A page
  that leaves while its project starts* in *A pool of workstations*); `flavor_ignored=1` when
  a student bound by an exam sent a flavor with the request, which an exam project never takes
  (*The flavor of an exam project* in *Exams*: no page of the site sends one);
- `project_open` / `project_close`: the project page, open as long as its events WebSocket is
  (`duration` in seconds, `code`: the WebSocket close code; `view=instructor` for the instructor
  view); `terminal_open` / `terminal_close` (`device`, `join`: the session joined, `private`)
  and `display_open` / `display_close` likewise; a socket refused before it opens (401, 403, 404,
  and 429 for the events of a project when the user has as many sockets open as the portal
  allows) gives a close line with `status` instead of `code`; `too_many=1` on the close line of
  a terminal or a display that was one socket too many (*The sockets of one user* in
  *`web.toml`*: accepted and closed at once with the code 4429); `exam_closed=1` on the close line of a
  connection the portal closed because the exam of the student no longer allows the project
  (*What is open when the rule changes* in *Exams*; the portal closed it with the code 4414, and
  `code` is the one the client answered with: a browser repeats 4414, another client may not);
- `eval`, `state` (`state`), `stop`, `display_start`: the HTTP status and the duration;
- `hint`: a level of the hints of a question asked for (`question`, the hash of the question;
  `level`), with the HTTP status and the duration: 200 for a level taken or taken before, 409
  for a level asked out of order, 403 for somebody who is not a student of the project;
- `denied`: a call answered 401, 403 or 429 (`method`, `path`), `login=-` when nobody was logged
  in; `admin`: a call of `sre-web-tool` changing the pool, or an action of the Pool page of an
  instructor (their `login`; `priority`, the `group:order` asked, when it sets one; for the associations of *Group priority*, `action=group_priority_add` or `group_priority_change` with `group_priority`, the id of the association, `hosts`, how many hosts it has, and `restricted`; `group_priority_remove` with the id; `group_priority_remove_all` with `count`: neither the users nor the host names are written; `action=forget_hints` of `sre-web-tool forget-hints` with `count`, the levels forgotten, and `logins` and `labs`, how many of each were named: none is written); `history`: an administrator read the log on the History page
  (*Administrators* below; the filters asked come as `login_filter`, `addr_filter`,
  `event_filter`, `host_filter`, `rln_filter`, `lab_filter`, `group_filter` (the key of the
  group, `kind:name`), `since_filter`, `until_filter`, `before_filter`; `view=sessions` for
  the Sessions view, `view=statistics` for the Statistics view with the period resolved in
  `since_filter` / `until_filter`);
- the presentations (*Instructors* below): `present_start` (the instructor's `login`, `host`,
  `rln`, `audience`: the number of logins and groups chosen), `present_audience` (the audience
  changed), `present_stop`, and `present_open` (a student opened the presented page: their
  `login`, the `presenter`); the project calls a spectator makes keep their own events, their
  close lines carrying `spectator=1`. The presence socket every page keeps open, the view the
  presenter publishes and the pointer frames of their presentation socket are not logged;
- the focus on a student (*Instructors* below): `focus_start` (the instructor's `login`, `host`,
  `rln`, the `student`) and `focus_stop` (the `instructor` of the focus, the `student`); the
  view the two pages share and their sockets are not logged;
- the web conferences (*Web conference* below): `webconf_start` (the instructor's `login`,
  `webconf` = the id of the room, its `name`, `audience` = the number of logins and groups),
  `webconf_audience` (the audience changed, the `owner` of the room), `webconf_attend` (an
  instructor joining a room), `webconf_stop`, and `webconf_join` (a join URL served to a
  participant: their `login`, `webconf`, `role`, status 302); the listing of the rooms is a
  keepalive, the page the client comes back to after *Leave meeting* is not logged;
- the shared projects (*Shared projects* below): `share_start`, `share_stop`, `share_request`,
  `share_accept`, `share_decline`, `share_cancel`, `share_remove`, the decisions of the
  instructors `share_policy` and the bulk close of the Watch page `bulk_close`; the state of a
  sharing and the lists a page polls are keepalives;
- the private conversations (*Private conversations* below): `webconf_invite` (the instructor's
  `login`, the `student` asked, the `host` and `rln` of the project they asked from, the
  `invitation`; status 409 when the student is not connected or busy), `webconf_accept` (the
  student's `login`, the `invitation`, the `instructor`, `webconf` = the room made; 410 when the
  invitation was over, 502 / 503 as the server answered), `webconf_decline`, `webconf_cancel`
  (the invitation taken back by an instructor, the `student`) and `webconf_leave` (one of the
  two ending the conversation: `webconf`, `owner`); an invitation nobody answers expires
  without a line.

The client address is the last entry of `X-Forwarded-For` when the TCP peer is one of
`trusted_proxies` (the Apache and nginx examples set that header), the peer address otherwise:
set `trusted_proxies` in every mode to log the real addresses behind a proxy. The login rate
limit (`[limits] login_per_minute`) counts per logged address too. The log holds personal data
(names, addresses, what was done when): `keep` is its retention, and the file is readable by
`sre-web` and root only (`/var/log/sre-web` is mode 0750).

**In a database.** `[access_log.database]` sends the same events to a MariaDB / MySQL table
through PyMySQL (`python3-pymysql`, suggested by the Debian package rather than installed with it since
the feature is off by default, or `pip install pymysql` in the venv; the file and the journal stay
what they are), where the History page of the administrators (*Administrators*
below) reads them:

```toml
[access_log.database]
host = "db.example.org"          # or unix_socket = "/run/mysqld/mysqld.sock"
user = "sre_web"
name = "sre"                     # the database; password = "…" in an imported secrets file
keep = 400                       # days of rows kept (purged daily); 0 = forever
```

One row per line: the time (`ts`, UTC, millisecond precision), the event, the login (empty when
nobody was logged in), the client address, the host, the project (`rln`), the lab, the status
and the duration in columns, the other fields of the line as JSON in `details` (`SELECT login,
COUNT(*) FROM access_log WHERE event = 'start' GROUP BY login` works as expected). The table
(`table`, `access_log` by default) is created when it is missing, so the account needs `CREATE`
for the first start; or create it by hand and grant `SELECT, INSERT, DELETE` only (`DELETE` for
the purge of `keep`):

```sql
CREATE DATABASE sre CHARACTER SET utf8mb4;
CREATE USER 'sre_web'@'%' IDENTIFIED BY '…';
GRANT SELECT, INSERT, DELETE ON sre.* TO 'sre_web'@'%';
CREATE TABLE sre.access_log (
  id       BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  ts       DATETIME(3)     NOT NULL,
  event    VARCHAR(32)     NOT NULL,
  login    VARCHAR(64)     NOT NULL DEFAULT '',
  addr     VARCHAR(64)     NOT NULL DEFAULT '',
  host     VARCHAR(64)     NOT NULL DEFAULT '',
  rln      VARCHAR(255)    NOT NULL DEFAULT '',
  lab      VARCHAR(255)    NOT NULL DEFAULT '',
  status   VARCHAR(16)     NOT NULL DEFAULT '',
  duration DOUBLE          NULL,
  details  TEXT            NOT NULL,
  PRIMARY KEY (id), KEY ts (ts), KEY login_ts (login, ts), KEY addr_ts (addr, ts), KEY event_ts (event, ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
```

The rows are written by a thread of the portal, in batches, and a request never waits for the
server: while it does not answer, the rows wait in memory (`queue` of them at most, the oldest
dropped beyond; one warning in the portal's log, one line when the writing resumes; the History
page says it too) and the portal goes on; a batch the server refuses is written row by row and
a refused row is dropped with a warning; the rows still waiting when the portal stops get one
last attempt. The rows older than `keep` days are deleted once a day (`DELETE … LIMIT`: a
replicated server needs a row-based binlog). Every consultation of the History page is a
`history` line, in the file and in the table alike. The table holds the same personal data as
the file: `keep` is its retention, and the account of the portal should be the only one reading
it. In the production container the driver must be in the image (or the venv) and the server
reachable from it (a local MariaDB over the host network, or its socket bind-mounted).

**Retention.** The portal keeps `keep` days of each store while it runs: the rotated files
beyond `keep` go at the next rotation, the rows older than `keep` days once a day.
`scripts/web-purge-log.py` applies a retention of its own, for a cron job or a timer of the host
(run with the Python of the portal, PyMySQL included; it reads `web.toml`): `--days` (365 by
default), `--dry-run`, `--optimize` (the table rebuilt after the deletion, so that the deleted
rows no longer occupy its file; a short lock), `--files-only` / `--database-only`,
`--archives-days N` (the archives of the evaluations too, below; left alone otherwise); the
current file is never touched, a rotated file goes by its modification time. For instance in
`/etc/cron.d/sre-web`:

```
15 4 * * * root /opt/sre/venv/bin/python3 /opt/sre/scripts/web-purge-log.py --days 365
```

### The archives of the evaluations

Every `sre eval` writes an archive on the host that ran it (`params.archive_dirs`,
`/var/lib/sre/archives`: the student's self-evaluations, the periodic evaluations of the web
agent, an instructor's, the final one of a project closed with `eval_before_exit`, those of the
Qt GUI), and the Watch page reads the newest archive of each *running* project. With
`[access_log.database]` configured, the portal also collects **every archive of every pool host
into a second table of that database** (`[archives]` of `web.toml`: `table`, `archives` by
default; `keep`, `0` = the rows are kept forever; `poll_interval`, `30s`), and the **Archives**
page of the instructors (*Instructors* below) reads it: the results of a project survive its
closing, the history of its evaluations is kept, and the results of a student or of a class group
can be searched across the labs and the hosts.

The portal pulls, as it does for everything else: every `poll_interval` the collector asks each
reachable agent for the archives of its host it has not taken yet (`GET /v1/archives?after=<file
name>&limit=50`, the token alone: the archives whose name is greater than the last one taken, in
the order of the names, which start with the evaluation time; up to ten calls per host and
round, so that a host with a backlog of thousands of archives, the first run on a site that
already evaluated for months, is imported at about a thousand archives per minute), and queues
one row per archive. The agent decodes the archives and sends what the page needs: the project,
the lab, the evaluation time, the student's login, full name, group, e-mail, the host that
evaluated, the exam flag and fields, the exo-eval and self-eval totals and marks, the errors and
warnings, and every element of the grade list with its title and description as the lab wrote
them (in every language of the lab: the browser shows the viewer's), its grade, maximum, letter,
part and bonus flag. **The answers of the students are not sent and not stored** (with
`[archives] directory` the portal reads them in the archive file itself when an instructor opens
it, *The archive files* below: nothing of a file is ever written to the table). The group and
the full name an archive lacks (the projects of the Qt GUI) are completed from the directory
when the portal reads one (`attr_group`, `ldap_roles` / `ldap_groups`), as on the Watch page.

**A host that keeps its archives by day** (an `archive_dirs` entry ending with `@@@day`, for
every host or for those named in `archive_dirs_by_host`:
[One subdirectory per day](installation.md#4-sharing-evaluation-archives-for-sre-watch)) is read the same way, and
its agent lists less. An archive is in the directory of the day its name starts with, so for
the Watch page the agent lists the days since the day before its oldest running project
started (today alone on a host without project), and for the collector the day of the last
archive taken and the later ones; the first collection of a host lists every day once. The
archives left directly in the directory, from before it was by day, are still listed each time:
move them into their days, or elsewhere, if there are many. Nothing is to be set on the portal.

**The other subdirectories a host may have** (an entry with `@@@start`: one subdirectory per
running project; with `@@@daystart`: the day a project started instead of the day of the
evaluation; both together:
[One subdirectory per project, and the day a project started](installation.md#4-sharing-evaluation-archives-for-sre-watch))
are read the same way too. An archive is then no longer in the directory of the day its name
starts with, so the agent goes by more than the names. For the Watch page it opens, in the days
listed as above, the directories of the projects that run on the host and no other (a project
that starts is looked for at once). For the collector it opens a directory in which something
was written since the archive it took last: a day named before that archive when its
modification time says so (`sre` gives the day the time of each archive written in a project
under it), and among the directories of projects those whose time says so; the others are not
opened. It allows one day between the date in a name and the time of a directory (another
clock, another time zone): the clocks of the hosts and of the file server of a shared directory
must agree within that. With `@@@start` alone the collector asks the time of every project
directory found directly in the archive directory at each pass: on a large shared directory put
a day above (`@@@daystart@@@start`). A directory that has any of the suffixes is read through
all these levels, so the suffixes of an entry may change and the archives written before are
still found. Nothing is to be set on the portal.

The **reports** an instructor downloads from the page (the spreadsheet of `sre sheet`, the PDF
reports of `sre outline` or their summary spreadsheet alone: *Instructors* below) are built from
these rows, not from the archive
files of the hosts, which may be asleep or reinstalled: a row holds everything the two commands
read from an archive (the student, the time, the totals, the grade elements with their titles and
parts, the number of errors; never the tests nor the answers). The portal turns the rows back
into the records the agents had sent and hands them to **one** agent of the pool, chosen as the
lab list is (an enabled, reachable host, up and little loaded first; the next one when it does
not answer), which runs `sre report` (an internal command: the records on stdin, the file on
stdout, one report at a time per host, `[timeouts] report` of `agent.toml`, `600` seconds) and
answers the download the portal streams to the browser. The files are therefore those `sre
sheet` / `sre outline` would give on the same archives, in the language of the instructor, but
for one thing: a student is a login whatever the host of the pool the project ran on, where the
two commands tell a login on two hosts apart (*Reports*, under *Instructors* below); the
elements of an evaluation whose details were too big for the table (over 1 MB) are missing from
them. The PDF reports and their summary read the grade elements of one evaluation per student
only, the best one (the highest total, the earliest of them): when every evaluation of the
selected projects is asked, the portal sends the others as *light* records (the student, the
time, the totals, the error counts: about 300 bytes instead of several kilobytes), read without
their details from the database, so that such a request may cover 150 000 evaluations (hundreds
of projects evaluated every minute for hours) where the spreadsheet of `sre sheet`, which shows
the elements of every evaluation, stops at 5000. Every download is a `report` line of the
connection log (the kind, the rows ticked, the options, the evaluations and projects sent, `full`
= the evaluations sent with their details, the host that built the file).

One cursor per host, the greatest archive name taken, lives in the portal's memory and is read
from the table itself at the first round after a start (`SELECT host, MAX(archive) … GROUP BY
host`): nothing is collected while the database does not answer, and a restart never imports a
host again. The name of an archive is unique in the table (`UNIQUE (archive)`, `INSERT IGNORE`),
so a host whose archive directory is shared with another one, or rows still queued when the
portal stopped, only cost a harmless re-insert. An archive rewritten in
place (`sre re-eval -p '' -d <archive dir>`) or named below the cursor (a host whose clock was
set back) is not taken again, as `sre watch` would not see it either: the results of a
re-evaluation reach the table through `sre re-eval --update-web` (*Re-evaluated archives* below).
An agent not yet updated answers 404 and is skipped with one warning until it is.

The table is created when it is missing (the `CREATE` privilege, once), by the first collection,
one `poll_interval` after the portal starts; or create it by hand and grant
`SELECT, INSERT, DELETE` on it (the same grant as the log's: the account needs no `UPDATE`).
A portal of 0.23.1 or before created it with its first row only, which never came on a new
database (the collector reads the table before it takes anything: `archives: database: cannot
read the cursors of the hosts: (1146, "Table 'sre.archives' doesn't exist")` in its log, an
empty Archives page): create the table by hand there, with the statement below.

```sql
CREATE TABLE sre.archives (
  id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  ts              DATETIME(3)     NOT NULL,            -- the evaluation time, UTC
  host            VARCHAR(64)     NOT NULL DEFAULT '', -- the pool host (the name of [[hosts]])
  archive         VARCHAR(300)    NOT NULL,            -- the file name: unique
  rln             VARCHAR(255)    NOT NULL DEFAULT '', -- the running lab name
  lab             VARCHAR(255)    NOT NULL DEFAULT '', -- sre/dhcp.py: the path the student started
  canonical_lab   VARCHAR(255)    NOT NULL DEFAULT '', -- the file really run, symlinks resolved (sre/dhcp.py for s3/r306/dhcp.py -> ../../sre/dhcp.py)
  login           VARCHAR(64)     NOT NULL DEFAULT '',
  fullname        VARCHAR(255)    NOT NULL DEFAULT '',
  grp             VARCHAR(64)     NOT NULL DEFAULT '', -- the student group
  hostname        VARCHAR(64)     NOT NULL DEFAULT '', -- the host the archive names
  grade           DOUBLE          NOT NULL DEFAULT 0,  -- exo-eval scope
  max_grade       DOUBLE          NOT NULL DEFAULT 0,
  mark            DOUBLE          NULL,
  maximum_mark    DOUBLE          NULL,
  errors          INT             NOT NULL DEFAULT 0,
  warnings        INT             NOT NULL DEFAULT 0,
  exam            TINYINT         NOT NULL DEFAULT 0,
  auto_eval_count INT             NULL,                -- the self-evaluations of the student so far
  details         MEDIUMTEXT      NOT NULL,            -- JSON: elements, parts, errors, self-eval totals, metadata
  PRIMARY KEY (id), UNIQUE KEY archive (archive), KEY ts (ts), KEY login_lab_id (login, lab, id),
  KEY login_canonical_id (login, canonical_lab, id), KEY rln_id (rln, id), KEY lab_ts (lab, ts),
  KEY canonical_lab_ts (canonical_lab, ts), KEY grp_ts (grp, ts), KEY host_archive (host, archive)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
```

**Upgrading a table created before `canonical_lab`** (releases up to 0.15.0): the portal probes
the columns when it connects and, while one is missing, keeps the rows in memory and warns once
(`archives database: the table archives lacks a column the rows need …`) instead of refusing them;
add the column and its keys from the root console before the portal restarts with the new code,
then give the old rows their own path as the file run, and run that `UPDATE` once more after the
restart: the rows the old code inserted meanwhile have an empty value (the account of the portal
has neither `ALTER` nor `UPDATE`):

```sql
ALTER TABLE sre.archives ADD COLUMN canonical_lab VARCHAR(255) NOT NULL DEFAULT '' AFTER lab,
  ADD KEY login_canonical_id (login, canonical_lab, id), ADD KEY canonical_lab_ts (canonical_lab, ts);
UPDATE sre.archives SET canonical_lab = lab WHERE canonical_lab = '';
-- to merge the old rows of a symbolic link with their lab, by hand:
-- UPDATE sre.archives SET canonical_lab = 'sre/dns1.py' WHERE lab = 's3/r306/dns1.py';
```

The new rows carry the file really run as soon as the agents run the new code (an older agent
sends none and the row gets its path). The rows go through the same kind of writer as the log's (batches, the rows waiting in memory
while the server does not answer, a refused row dropped with a warning, a last attempt at
shutdown) and are purged daily beyond `keep` days when set; `web-purge-log.py --archives-days N`
applies a retention from a cron job. Expect about thirty rows per project and hour of
auto-evaluation (`eval_interval_without_exam_mode`), a few kilobytes each. The table holds
personal data (names, groups, results): the account of the portal should be the only one reading
it, and the page is open to the instructors only. Every consultation of the Archives page is an
`archives` line of the connection log, with the filters asked.

#### The archive files

The table holds the results of an evaluation, not the evaluation: what the commands of the tests
printed on each machine, what the student answered, the data generated for the lab and the files
it saved are in the archive file alone, which `sre cat` prints on a host that has it. Give the
portal a directory holding the archive files and the instructors read them from the Archives
page:

```toml
[archives]
directory = "/srv/sre-archives"
```

- **What the directory is.** Any directory of the portal host where the `*.zst` files of the
  pool end up: a mount of the shared directory the hosts write them to (an `archive_dirs` entry
  of `params.py`: [Installation](installation.md#4-sharing-evaluation-archives-for-sre-watch)), or a copy made by a job of the
  site. The hosts may write that directory with one subdirectory per day (`@@@day`,
  `@@@daystart`) or per project (`@@@start`): `directory` is the directory itself (an entry
  copied from `params.py` with its suffixes is accepted, the suffixes dropped), and a file is
  found in the directory of its day like anywhere else. A directory named as a project
  (`20261230221500@@@sre@dhcp.py@@@alice`) is neither kept in the index of the portal nor
  listed, however many there are: the name of an archive holds the name of its project, and the
  file is looked for at `<directory>/<project>/<archive>` in the directories the portal knows
  (so only the archives of that project are found in it, whatever else is put there). The
  Archives page itself still needs `[access_log.database]`: the rows come from the
  table, the directory only adds their files. The portal needs `python3-zstandard` and
  `python3-msgpack` to read them (suggested by `sysreseval-web`; already in the venv of a
  checkout) and refuses to start without them when `directory` is set.
- **A file is found by its name, wherever it is.** A row of the table names its archive
  (`20261122143015_<project>.zst`), never a place, and no path is stored anywhere. At each
  request the portal looks for a file of that name under `directory`, at any depth (six levels;
  the names starting with a dot are skipped and no symbolic link is followed, the directory
  itself apart). The files may therefore be moved while the portal runs: the nightly rotation of
  `scripts/misc/rotate-nfs-dirs.py`, which renames `current/` to the date of the day, a job
  sorting them by month or by lab. Nothing is to be set nor restarted, and the layout may change.
- **What a lookup costs.** The portal keeps one summary per directory (the smallest and the
  greatest archive name directly inside), not one entry per file. It reads the tree once at its
  start (one line of its log: `archive files: N archive(s) in M directories of …, read in …`),
  then a request tries the name in the directories whose range holds it and in the 256 most
  recently modified ones: a file written seconds ago is found without reading any directory.
  When that fails the tree is read again (one check per directory, a listing for those whose
  modification time changed) and the name tried again; this is what finds a renamed directory
  or a file moved alone. After a reading that took *t* seconds the next one waits 5 *t* (two
  minutes at most), so that rows whose files were purged cannot make the portal read a large NFS
  tree over and over: a file asked meanwhile and not found is answered *not found so far* with
  the delay, never *not there*, and the dialog has a **Retry** button.
- **Packed projects.** Where `sbin/sre-archives` runs
  ([One file for the archives of a closed project](installation.md#4-sharing-evaluation-archives-for-sre-watch)),
  the archives of a closed project are one file, `pack_<project>.tzst`, in the directory they
  were in. The portal finds an evaluation there as it finds a file: the name of an archive
  holds the name of its project, so after the file it tries the pack of that project in the
  same directories (it keeps, per directory, the range of the projects of its packs; a pack is
  opened only for an archive of its project). A project may be packed while the portal runs:
  its evaluations are found at the next request, without reading the tree again. The view and
  the saved files come from the pack; the file downloaded is a regular `.zst` archive the
  portal makes from it (the same content as the file of before, not necessarily the same
  bytes). The directory line of the view names the pack. The line of the log at the start counts them
  (`…, N pack(s) of closed projects`). A pack is read by decompressing it up to the evaluation
  asked: the limits below hold for the evaluation, and a pack whose archives take more than
  256 MiB once decompressed is refused (the script makes none). **Update the portal before
  the first pack is made**: an older portal answers *not there* for a packed evaluation.
  Where the script also replaces the directory of a project by its pack
  (`--replace-directories`), the pack is in the directory above, the base or the directory of
  a day: the portal finds it there the same way, also when the directory went away after the
  tree was read, and the evaluations of a project evaluated again later are found in both
  places, the new files in its directory and the others in the pack.
- **The rights.** The portal reads the files as `sre-web`. The evaluations write them mode 0600
  in a directory they keep at 0700 (the directories of the days are made 0700 too), all owned by
  `sre`: as they are, `sre-web` reads nothing.
  The usual grants are an NFS export of the directory to the portal host, read-only, with
  `all_squash,anonuid=<uid of sre>,anongid=<gid of sre>` (every access from that host is then
  made as `sre`), or a job that copies the files and gives the copies to `sre-web`. A POSIX ACL
  does not do: the mask of a file created 0600 is empty. A file or a directory the portal may
  not read is reported as such, with its place, never as a file that is not there.
- **systemd and containers.** The unit of the portal runs with `ProtectHome=yes`, which hides
  `/home`: for a directory under it (`/home/sre-archives`), add a drop-in (`systemctl edit
  sre-web`) with `ProtectHome=tmpfs` and `BindReadOnlyPaths=/home/sre-archives`. A portal in a
  container needs the directory as one more read-only mount. A directory mounted after the
  portal started is found at the next request.
- **What the instructors see.** The dialog of an evaluation gets a button **Archive file…**
  (*Instructors* below): the commands run on each machine with their exit code and output, the
  answers, the data of the lab, the errors, the grades and the saved files, which can be
  downloaded like the archive itself. This is everything `sre cat` prints, the answers of the
  student and the data of the lab (the expected values) included: the three routes are open to
  the instructors only, and each reading is an `archive_file` line of the connection log
  (`archive_id`, the `archive` name, `part` = `view`, `raw` for the file downloaded or `saved`
  for one saved `file`). A row re-evaluated with `sre re-eval --update-web` keeps the name of
  its first archive: the file shown is that evaluation, not the re-graded results of the row.
- **Limits.** A file of 64 MiB at most, 64 MiB once decompressed (the limit of the agents); in
  the view an output is cut at 256 KiB and the outputs of an archive at 8 MiB (the download has
  all of it). Two files are read at a time, in threads of their own, and a request gives up
  after 30 s: a mount that hangs delays these requests and nothing else of the portal.

`GET /api/archives/{id}/file` answers 404 when the row is unknown or its file is not in the
directory, 409 when `directory` is not set or the portal may not read the file (or a directory
where it may be), 503 with `retry_after` while the directory cannot be read, is being read or
may not be read again yet, 422 for a file that is no archive and 413 above the size limits;
`…/file/raw` is the file itself and `…/file/saved?name=` one of its saved files.

### Re-evaluated archives

A grading bug found after the evaluations is fixed in the lab file and the archives are graded
again with [`sre re-eval`](cli.md#post-exam-management), which replays the lab on the test
results each archive holds. The table of the portal was filled when the evaluations ran and does
not follow by itself; **`sre re-eval --update-web`** makes it follow:

```bash
# as root, on the pool host whose /var/lib/sre/archives holds the archives
sudo sre re-eval -s /opt/sre/lab/s3/r306/dns1.py -p corrected -d /root/regraded \
                 --update-web /var/lib/sre/archives/*@@@s3@r306@dns1.py@@@*
# the same in a directory with one subdirectory per day: every day, or one
#                --update-web /var/lib/sre/archives/*/*@@@s3@r306@dns1.py@@@*
#                --update-web /var/lib/sre/archives/2026-12-30/*@@@s3@r306@dns1.py@@@*
# and with one subdirectory per project: the same lines then name the directories of the
# projects of the lab, whose archives are all taken
```

The command writes the re-graded archives as usual (`-p`, `-d`) and, for each of them, queues the
new results on the host: one file per archive in `/var/lib/sre/web-updates/` (mode `0700`, the
files `0600`, owned by `sre`: they name students and grades), holding what the agent sends for an
archive — never the answers — under **the name of the original archive**, which is how the portal
knows the evaluation. A later re-evaluation of the same archive replaces the one still waiting.
Nothing else is to be configured: no address of the portal, no token, no privilege of the
database account.

The portal takes them as it takes the archives. The answer of `GET /v1/archives` says how many
re-evaluations wait on the host (`updates`); when there are some, the collector reads them in
pages (`GET /v1/archives/updates?after=&limit=`, the token alone), writes each row again in one
transaction per page, and tells the agent which ones are settled (`POST /v1/archives/updates`),
which removes them from the host. A row is written with `REPLACE` under its own `id` — the
`INSERT` and `DELETE` privileges the account already has; no `UPDATE` — so it keeps its place on
the Archives page and the links to it. Of the stored row it also keeps what only the first
collection knew:

| Kept from the stored row | Taken from the re-evaluation |
|---|---|
| `id`, `ts` (the time of the evaluation), `host` | `grade`, `max_grade`, `mark`, `maximum_mark` |
| `canonical_lab` (the lab file as it resolved then) | `errors`, `warnings` and the error list |
| `fullname`, `grp` (the directory's, at the time) | the elements and the parts of the grade list |
| the `managed` detail | the self-eval totals, `re_eval_date` |

The portal adds two details of its own to a row it replaces: `updated_from`, the pool host the
re-evaluation was read from, and `updated_at`, when it was applied (the portal's clock). They
are never taken from what a host sends, and the dialog of the evaluation shows them under the
title, after the start of the project: *re-evaluated … from the host …* (a row replaced by an
older portal shows the date the host wrote, without a host). The `host` of the row stays the
one that reported the evaluation.

The reports downloaded from the page are built from the rows, so they show the new results at
once. The Watch page reads the archive files of the running projects, not the table.

**Which host may replace what.** A pool host is believed for the evaluations it reports, and
for those alone: a re-evaluation is applied when it comes from the host that reported the row
(its `host` column). One that comes from another host is applied only when `web.toml` names
that host:

```toml
[archives]
update_hosts = ["a01"]      # the hosts `sre re-eval --update-web` is run on for the others
```

Each host named there may replace the evaluations of every host of the pool; no host is named
by default. A re-evaluation sent by any other host for an evaluation it did not report changes
nothing: it is removed from the queue of that host (left there, it would be read again at
every round, before the host's own), the portal logs `archives: <host>: N re-evaluation(s)
dropped: another host reported their evaluations, and [archives] update_hosts does not name
<host>`, and for an hour the Archives page says so above the table, with the host and the
number: an instructor who ran the command on a host that is not named reads why nothing
changed, and anybody that a host sent what it may not. Naming the host and running the command
again applies them. A name of `update_hosts` that is no host of the pool is warned about once
in the log. The names are compared as they are written: a host renamed in `[[hosts]]` is
another host for the rows it reported under its former name. Name the machines the
instructors grade again on, and no other: a host named there (its `root` and its `sre`
account, which owns the queue) can change the results of every evaluation of the site.

- **Only the evaluations the table holds are updated; none is added.** A re-evaluation whose
  evaluation is not there yet (collected at the next round, or the database did not answer) stays
  on the host and is tried again at every round; the agent gives it up, with a line of its log,
  after a day. Give the archives under their original names: the output of an earlier `re-eval`
  and a renamed archive are not queued.
- **Run it where an agent runs, on the host that reported the evaluations or on one of
  `update_hosts`.** The queue is read by the agent of the same host. A row is found by the name
  of its archive and carries the host that reported it first. With an archive directory of its
  own per host, run the command on each host for its archives. With an archive directory shared
  by the pool (`archive_dirs`), where any host holds the archives of all, name in `update_hosts`
  the host or hosts the command is run on: one run there then updates the evaluations of every
  host. On a host without `agent.toml` the command warns that nothing will hand the updates
  over. The command itself knows nothing of the portal's settings: it queues, and the portal
  decides.
- **Applied at least once.** The portal acknowledges after its transaction is committed; a round
  interrupted in between writes the same row again at the next one, which changes nothing. A
  database or an agent failing here is warned about once in the portal's log (`archives: <host>
  (re-evaluations): …`) and never stops the collection of the archives.
- The portal logs `archives: <host>: N evaluation(s) replaced by their re-evaluation`; the
  Archives page's database status counts them (`collector.updated`), and lists the hosts
  whose re-evaluations were refused in the last hour (`collector.refused`: `host`, `count`,
  `age_s`; kept in memory, forgotten at a restart). A re-evaluation of an archive whose row
  belongs to another project is dropped with a warning.
- **Upgrading.** Until this rule any pool host replaced the evaluations of any host. A site that
  runs `sre re-eval --update-web` on one machine for the archives of the others (a shared archive
  directory) must name that machine in `[archives] update_hosts` and restart the portal; a site
  where each host re-evaluates its own archives has nothing to change. No agent is to be
  updated, and the table is not changed.
- An agent older than this feature never announces the queue and a portal older than it, or one
  without `[access_log.database]`, never asks for it: the files wait on the host. Whatever waited
  for more than a day is dropped when the queue is next read by the agent or written by `sre
  re-eval --update-web`, which then warns that the portal never took them.

### The hosts that build the reports

The spreadsheets and the PDF reports of the Archives page (and the reports of its **Moodle…**
button) are not built by the portal: it reads the rows of the selection in its table and sends
them, as records, to the agent of one pool host, whose `sre report` makes the file. That host
therefore **receives the results of the selected students**, whoever they are and wherever
they worked, and **writes the file the instructor is given**. Without a setting it is the most
available host of the pool at that moment (enabled, reachable, the least loaded as it says
itself), the next one when it fails, three at most; `[pool] labs_hosts` does not apply.

```toml
[archives]
report_hosts = ["a01"]      # the hosts that build the reports, and no other
```

With `report_hosts`, the named hosts alone are asked, in the same order of availability, and
when none of them can build a report (disabled, unreachable, off) the request fails with *no
host named by [archives] report_hosts can build the report now*: no other host is asked, and
none is sent a record. A named host is not woken for a report: keep one of them up, or name a
host outside the elastic pool. A name that is no host of the pool is warned about once in the
portal's log (`[archives] report_hosts names no host of the pool: …`). The answer of a report
carries the header `X-SRE-Report-Host`, the name of the host that built it, which is also the
`host` of its `report` line in the connection log.

What is checked, and what is not:

- **The marks and the students of a sending to Moodle are the portal's.** Before it asks for
  the reports, the Moodle dialog asks the portal what they must say (`POST
  /api/archives/report/expected`: per student and lab, the login, the full name, the e-mail
  address and the result of the best evaluation, computed by the portal from the very rows it
  then sends to the host). The zip of the host is used for one thing, which file is whose; its
  manifest is compared with that list, and when anything differs (a mark, a total, an address,
  a name, a report missing or one too many) **the whole zip is refused**: nothing is sent to
  Moodle and no file is made, the dialog names the host and the first students concerned, and
  the portal logs `report: the page of <login> refused the PDF reports built by <host>: its
  manifest did not agree with the evaluations of the archives table for N report(s)` (a `report`
  line of the connection log too, `kind` = `disagreement`). That line is the word of the page
  of an instructor: the portal itself reads no zip. Seen once, it may be an agent of another
  version than the portal; seen again, look at that host before anything else is taken from it.
- **The text of a PDF and the cells of a spreadsheet are the host's.** Neither the portal nor
  the page reads them: a report downloaded with the three buttons of the bar is what the host
  wrote, and so is the PDF a student receives in Moodle, even though its mark there is the
  portal's. This is what `report_hosts` is for: name the hosts the site trusts with it.
- The rows themselves are what the pool hosts reported (*Re-evaluated archives* above, and
  *Security* below).

`POST /api/archives/report` with the option `manifest` requires `expected`, the digest the
first request answered with; the portal computes it again from the rows it is about to send,
and answers 409 when it differs (an evaluation arrived, or was replaced, between the two
requests): no host is asked, and the page asks both again.

### Sending the reports to Moodle

The **Moodle…** button of the Archives page puts the PDF report of each selected student in an
assignment of a Moodle server, as the *feedback file* of that student, with the mark as the
grade: what an instructor otherwise does by hand (download the reports, download the grading
worksheet of the assignment, rename every PDF after the participant it is for, upload the zip and
the worksheet). The button is there when `web.toml` names at least one server, or turns the
files mode on (*With files* below), or both:

```toml
[moodle]
servers = [
    { name = "Moodle of the department", url = "https://moodle.example.org" },
]
# files = true
```

The dialog then has one or two ways, chosen at its top: **Direct sending** (the page writes into
the assignment itself, with the instructor's Moodle account: what follows) and **With files**
(no connection: two files the instructor uploads in Moodle).

**Who talks to whom.** The portal gives the reports, as for the *PDF reports* button, and says
who each one is for and with which mark, and nothing else: it never contacts a Moodle server
and holds no account there. The browser of the
instructor talks to Moodle itself, with **the instructor's own Moodle login and password**,
through Moodle's web services (the ones its mobile application uses). The password goes from
the browser to the Moodle server and nowhere else; the token Moodle gives in return stays in the
memory of the page until it is left or *Disconnect* is clicked. Neither ever reaches the portal
(*Security* below), and what is done in Moodle is done by that teacher's account, with its
rights, and appears under its name in Moodle's own logs.

**What the Moodle server needs.** Its web services and its mobile service enabled (*Site
administration > Mobile app > Mobile settings*: they are on most sites, since the Moodle
application needs them), and a login by password for the instructors: a site whose accounts
sign in through a single sign-on only gives no token for a password, and the button cannot be
used there. Moodle 4.1 or later. The servers are listed by the administrator of the portal
because the page must be allowed to reach them: the security policy of the Archives page of an
instructor names them, and that of no other page does.

**The assignment is made in Moodle.** Moodle's web services cannot create an activity, so the
dialog sends into an assignment that exists. To make one for the occasion, its second step has a
link that opens Moodle's own form for a new assignment of the chosen course in another tab, and
says what to set there: *Submission types*: nothing ticked (the students hand nothing in);
*Feedback types*: **Feedback files**; *Grade*: type *Point* and the maximum wanted. *Refresh*
then lists it. To hold the results back, hide the activity: Moodle tells a student nothing of
an activity they cannot see, and tells them when it is shown.

**The three steps of the dialog.** Nothing is written to Moodle before the last button.

1. **Connect**: the server, the login (the one of the portal is proposed) and the password.
   One request per click and never a second try by itself: Moodle may lock an account after a
   few wrong passwords. Moodle's own answer is shown when it refuses.
2. **Assignment**: one of the courses of the instructor, one of its assignments. An assignment
   that cannot take the reports says why and goes no further: the feedback type *Feedback files*
   is off, the submissions are anonymous (nobody could be matched), the students submit in
   groups, or a marking workflow is on (what was sent could not be read back before the grades
   are released).
3. **Students**: one row per report, with the participant of the assignment it goes to, how the
   two were matched, the grade that will be sent and the one Moodle holds now. **Send** then
   does one student at a time: the PDF is uploaded, the grade is saved with it, and what Moodle
   shows for that student is read back; the row ends *Sent and verified* or *Failed* with the
   reason. **Stop** ends after the student in hand, **Resume** sends the rows that are not
   verified. When Moodle ends the connection meanwhile the dialog asks for the password again
   and keeps the table.

**Who gets which report.** A report is matched by itself with a participant only on **the same
e-mail address** (the one of the archives against the one Moodle shows the teacher, whatever the
case) or on **a Moodle user name equal to the login**; when the two disagree, on nobody. A
participant with the same full name is *proposed*: the row is not ticked, and nothing is sent
for it until the instructor ticks it. Every other report has a list of the participants left,
for the instructor to choose from. A participant never gets two reports. A site that hides the
e-mail addresses and the user names from its teachers leaves the names: every row is then the
instructor's to confirm.

**The grade.** The mark of the report brought to the maximum of the assignment (13.4 out of 20
gives 6.7 in an assignment out of 10), rounded to two decimals; the cell can be changed, or
emptied. Without a grade the file alone is sent and the grade the student already has stays:
that is what happens for a report without a mark (a lab graded by letters) and for an assignment
graded by a scale or not at all. Moodle drops a grade out of the range of the assignment without
an error: the dialog refuses to send one, and the read-back after each student would show it.

**What a student already has there.** The feedback files of the student in that assignment are
replaced by the report (sending twice leaves one file); a feedback comment is kept as it is;
the grade is replaced by the one sent. Moodle notifies the students of their grade as it does
for a grade typed by hand.

**One lab at a time.** An assignment holds one grade per student, so one sending is the reports
of one lab: when the selection covers several, the dialog asks which. For the same reason one
report per student is sent whatever the option *One report / row per project instance* says.
The reports are the PDF reports the other button gives, with the other options of the bar.

#### With files

For a Moodle whose accounts sign in through a single sign-on only (no password to give, so no
token), `files = true` of `[moodle]` adds a second way that asks Moodle nothing: it automates
the route a teacher follows by hand. The page reaches no Moodle server for it, so none has to be
listed, and the security policy of the page stays the one of every page when none is.

1. **Worksheet.** In Moodle, the assignment needs the feedback types **Feedback files** and
   **Offline grading worksheet** (*Fichiers de feedback*, *Formulaire d'évaluation hors ligne*),
   and no submission type when the students hand nothing in. On the page of its submissions,
   *Download grading worksheet* gives a CSV file with one row per participant: that file is
   given to the dialog **as Moodle wrote it** (a spreadsheet that saves it again may change its
   encoding, and Moodle would no longer read it). The dialog shows the columns it took for the
   names, the e-mail addresses, the user names and the grades: they are found by the names
   Moodle gives them in English, French and German, and otherwise by what they hold; each can
   be corrected. The column of the user names is never guessed.
2. **Students.** The same table and the same rules as the direct sending (*Who gets which
   report*, *The grade*), against the participants of the worksheet; the column *In Moodle* is
   the grade the worksheet holds. Nothing is sent.
3. **Files.** Two downloads: **the worksheet with the grades** (the file given, with the grade
   cells of the ticked rows replaced and nothing else changed: same columns, same separator,
   same other cells), and **the zip of the reports**, each named
   `<name>_<participant number>_assignsubmission_file_<login>__<lab>.pdf`, which is how Moodle
   knows whose it is. In Moodle, on the page of the submissions: *Upload grading worksheet* with
   the box *Allow updating records that have been modified more recently in Moodle than in the
   spreadsheet* ticked, then *Upload feedback files in a zip*; Moodle shows what it is about to
   change both times, and asks to confirm.

What to know of Moodle there (read in its source, 4.5 and 5.2; reproduced by the tests):

- **The box, and the worksheet first.** Moodle passes over the grade of a student whose record
  it holds is newer than the worksheet says, without a word. Uploading the zip touches the
  record of each student, so a worksheet downloaded before is then stale; and in a language
  other than English Moodle cannot read back the date it wrote in the worksheet, so that every
  student already graded is stale from the start. With the box ticked the grades are taken.
- **The decimal sign.** Moodle reads a grade with the sign of the teacher's language, where a
  point is accepted everywhere and a comma only where it is the sign (elsewhere `12,5` is read
  12). The grades are written with a point, whatever the worksheet used.
- **What a student already has.** A grade is replaced by the one of the worksheet; a row
  without a grade to send keeps its cell, and Moodle leaves that student's grade alone. A
  feedback file of the same name is replaced, the other feedback files of the student stay
  (the direct sending replaces them all). The other cells of the worksheet, the feedback
  comments among them, are given back as they came: Moodle changes a comment only when its cell
  differs from the text it holds.
- **The language.** Moodle finds its columns in the worksheet by their names in the language of
  the teacher who uploads it: upload it with Moodle in the language it was downloaded in
  (otherwise Moodle refuses the file, and nothing is changed).
- **Without points** (a scale, no grade): the zip alone is made.
- The worksheet shows the e-mail address or the user name only when the site shows them to its
  teachers (*Site administration > Users > Permissions > User policies*, *Show user identity*);
  without them every row is the instructor's to choose or confirm.

The worksheet is read by the page and stays in the browser: it is not sent to the portal, which
is asked the reports and nothing else (*Security* below).

The reports come to the page in the zip of the *PDF reports* button with one more member,
`manifest.json`, that says which student and which mark each PDF is for (`sre report outline
--manifest`: [the command reference](cli.md)); the portal asks an agent for it only for this
dialog, and a pool host whose agent is older than the option answers that request with an error
the dialog shows (*The reports could not be prepared*): the other reports are not affected.

That zip is written by one host of the pool. The dialog therefore takes the students and the
marks from the portal, which tells them from its own table before the reports are asked, and
reads the manifest only to know which file is whose (*The hosts that build the reports*
above). When the manifest does not say what the portal said, the line of the reports reads
*The reports built by the host … do not say what the Archives table says, for N report(s) (…).
Nothing can be sent.*, with the first students concerned and both values: there is no next
step, in either way of sending, until **Retry** brings reports that agree. Try again; when it
happens again, the administrator of the site has a line of the portal's log that names the
host.

### User groups

The **Groups** page of the instructors (`/groups`, the link in the header) lists the groups of
users the portal knows, of three kinds, each with its members (login, name, department):

- **departments**: the values of `attr_group` of `[auth.ldap]` (`departmentNumber`) over every
  person of `search_base`, the student group the portal has always carried per user (the Group
  column of the Watch page), listed as groups;
- **directory groups**: the entries of `group_search_base` matching `groups_filter`
  (`posixGroup` by default), named by `attr_group_name` (`cn`), their members the values of
  `attr_group_members` (`memberUid`): each value is looked up among the people as their login,
  their `uid` or their DN (a `groupOfNames` with `member` DNs works with `attr_group_members =
  "member"`); a value matching nobody but shaped like a login counts as that login, the DN of a
  nested group is dropped;
- **custom groups**: the groups the instructors create on the page (a name of at most 64
  characters without `:` nor `/`, which may not be that of a department or of a directory group, a
  description), fill (logins typed or picked among the people of the directory, which refuses an
  unknown login; or every member of another group of any kind at once), empty (one member at a
  time, or at once every member who also belongs to another group of any kind) and delete. Any
  instructor may change any custom group; the creator and the dates are shown. A user may belong
  to several groups.

The directory is read whole, with the service account (or anonymously) of `[auth.ldap]`: two
paged searches of `PAGE = 500` entries (the people base of a site exceeds the default size limit
of a server), kept `directory_ttl` and read again on demand (the *Refresh* button, at most once
per `refresh_interval`: the clicks arriving during a read get that reading, the next ones within
the interval the reading just made, so that a row of clicks never dumps the directory once per
click). The listing
needs `uri`, `search_base` and the login attribute of the people: `attr_login`, or the attribute
of a `search_filter` of the form `(attribute={login})` (`(supannAliasLogin={login})`); the
departments need `attr_group`, the directory groups `group_search_base`. It works in every
authentication mode, proxy mode included. The page says what is not configured, and shows the
error of a directory read that failed (the previous reading stays until the next attempt, one
minute later).

The custom groups live in two tables of the database of `[access_log.database]` (`[groups]
table`, `user_groups` by default, and `<table>_members`), on iff that section is set. The tables
are created when they are missing (the `CREATE` privilege, once), or create them by hand; the
account needs `SELECT, INSERT, UPDATE, DELETE` on these two tables (`UPDATE`: a renamed group or a
changed description; the other tables keep `SELECT, INSERT, DELETE`):

```sql
CREATE TABLE sre.user_groups (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  name        VARCHAR(64)     CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  description VARCHAR(255)    NOT NULL DEFAULT '',
  created_by  VARCHAR(64)     NOT NULL DEFAULT '',
  created_at  DATETIME(3)     NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE sre.user_groups_members (
  group_id    BIGINT UNSIGNED NOT NULL,
  login       VARCHAR(64)     CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  added_by    VARCHAR(64)     NOT NULL DEFAULT '',
  added_at    DATETIME(3)     NOT NULL,
  PRIMARY KEY (group_id, login),
  KEY login (login)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
GRANT SELECT, INSERT, UPDATE, DELETE ON sre.user_groups TO 'sre_web'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON sre.user_groups_members TO 'sre_web'@'%';
```

The `name` and `login` columns are binary-collated: the names and logins are exact and
case-sensitive, like the logins everywhere else (a table created with the default collation
would find `INFO1` for `info1`). The members of a deleted group are deleted with it, in one
transaction; the rows are never purged.

Every group is named by a key `kind:name` (`department:1A`, `directory:etudiants`,
`custom:TP lundi`; a bare name is a department: the links and audiences made before the kinds
keep working). The groups of every kind are offered by the group select of the Watch page (the
column still shows the department) and by the audience dialog of a presentation: a student is in
the audience when one of their groups is chosen, the department by the group of their identity,
the others by the memberships the portal knows, read again every 30 s and after every change made
on the page (a student added to a presented group is told at once, one removed loses the
presentation). Every reading of the page is a `groups` line of the connection log, every change a
`group_edit` line (`action` = `create` / `update` / `delete` / `add` / `remove`, `group`, and
`member` (the one member removed), `source` (the group whose members were added or removed),
`count` (the logins given to an add, the members a removal by source took out) or `new_name`).

### Saved projects

A user **saves** a running project and **restores** it later, on the same host or on another:
the work of a session is not lost when the project is closed, when its host is recycled for the
night, or when the student comes back from another room. A save belongs to the user who made
it; they may **share** it with groups of theirs, whose members restore a copy of their own, and
an instructor sees every save. Off by default.

**Which projects.** Those whose lab sets `allow_save_restore = True`, the attribute that already
gives the Qt GUI its *Save Project* menu (see [Lab Authoring](lab-authoring.md)); a lab with a
`save_key` is saved encrypted, as there. What is saved is what `sre save` saves: the files the
machines changed since their image, the answers, the shared directory and the data of the lab,
not the running processes (the lab's `restore` state starts its daemons again). A saved project
is restored on any host of the pool: each machine comes back on the image it was saved from,
fetched when that host lacks it, as long as it is an image of the repository the lab gives the
machine today (`sysreseval/base13`, whatever the version). A save made before a lab moved to an
image of another repository is no longer restored from the web site; `sre restore --store <id>
--owner <login>` as root restores it.

**Where.** In a directory every pool host mounts at the same place, usually an NFS volume. The
portal holds no file and mounts nothing: it asks one of the hosts for the list, and a restore is
placed on a host that has the directory. Prepare the volume once:

```
mkdir /srv/sre-saves
chown sre:sre /srv/sre-saves && chmod 700 /srv/sre-saves
runuser -u sre -- touch /srv/sre-saves/.sre-saves        # the marker of the volume
```

The last line is not optional, and **nothing does it for you**: no host saves or shows the *Save
Project* button until the marker exists (*A host that cannot use the volume* below). On a volume
that squashes root, run it on a host that mounts it: once is enough, the file is in the volume.

- Every access runs as the `sre` account (a small program the agent starts for it, the agent
  itself never opens the directory), so the export may **squash root**; it must be reachable
  with the numeric uid of `sre` (`sec=sys`: the account has no Kerberos ticket), and that uid
  must be the same on every host.
- The directory is `0700`: the local users of a pool host cannot read the saves of the others.
- `.sre-saves` is the **marker**: a host whose volume is not mounted finds none and saves
  nothing, instead of writing on its own disk a save no other host would see. Leave the mount
  point itself to root. The agent never creates the marker, on purpose: it could not tell the
  volume from the empty directory under it.
- The agent starts after the remote file systems; for a mount that may come later, a drop-in of
  its unit says so:

  ```
  # /etc/systemd/system/sre-agent.service.d/saves.conf
  [Unit]
  RequiresMountsFor=/srv/sre-saves
  ```

  `RequiresMountsFor` also keeps the agent from starting while the server of the volume is
  down. A systemd automount needs no drop-in and works as it is: the agent's check opens the
  directory, and that mounts the volume (a mere `stat` would not):

  ```
  # /etc/fstab
  server:/sre-saves  /srv/sre-saves  nfs  rw,nosuid,nodev,noexec,sync,x-systemd.automount  0  0
  ```

  The agent checks the directory every minute anyway: a volume that comes or goes turns the
  saved projects of that host on or off (`saves` in its status; the *Save Project* button
  follows), and a volume that hangs blocks one small program for `timeout`, never the agent.

On each pool host, in `agent.toml`:

```toml
[saves]
dir = "/srv/sre-saves"
# user = "sre"
# max_size_mb = 512      # a project whose save is larger is not saved
# min_free_mb = 2048     # no save below this much free space
```

and on the portal, in `web.toml`:

```toml
[saves]
enabled = true
# max_per_user = 5         # saved projects a student keeps; 0 = no limit
# max_per_instructor = 0   # ... an instructor
# cache_ttl = "30s"

[limits]
# save_interval = 60       # seconds between two saves of one user
```

The saved projects need users who log in: `enabled = true` is refused with
`auth.mode = "anonymous"` (a pseudonym lasts as long as its cookie).

**From the Qt GUI.** On a pool workstation the same directory serves the local GUI: **File → Save
Project** and **File → Restore Project** offer the saved projects of the user first (see
[GUI](gui.md)), through `sre save --store`, `sre restore --store` and `sre saves` (see
[CLI](cli.md)). `sre` reads `[saves]` of the `agent.toml` of the host while it is still root
(with the files its `import` names, as the agent reads them) and
runs the same helper program as the agent, as the same account: nothing to set up, a host that
saves for the web site saves for the GUI. A save made there appears on the *Saved projects* page
within its cache (thirty seconds, or its **Refresh** button), with an empty group: the
workstation does not know the department of the user. Three keys of `[saves]` are read by `sre`
and not by the agent: `local = false` keeps the directory for the web site on that host;
`local_max_per_user` (5) and `local_max_per_instructor` (0: no limit) are the limits of a user
and of an instructor (a member of `admin_gids` / `admin_uids` of `params.py`) when saving from
the host: keep them equal to `max_per_user` and `max_per_instructor` of the portal, the saves
being counted together wherever they were made. The GUI lists the user's own saves only.

**A host that cannot use the volume.** A host whose `agent.toml` names a directory it cannot use
— the volume is not mounted, the marker was never created, the directory does not belong to
`sre` — saves and restores nothing, and its projects have no *Save Project* button; the other
hosts are not affected, and it still takes projects. It is told in three places, with what its
agent found:

- the Pool page: the flag *saves unusable*, and the reason in the *Last error* cell of the host
  (the whole text as its tooltip);
- `sre-web-tool list`: `(saves unusable)` after the state of the host and `saves: <reason>` in
  LAST ERROR (cut there; `list --json` has it whole, as `saves_error`);
- the journal of the agent on the host: one warning when it happens, one line when the
  directory is usable again.

```
NAME  STATE                PROJECTS  ...  LAST ERROR
x07   up (saves unusable)  1/25      ...  saves: /srv/sre-saves/.sre-saves: not found (the volume of…
```

Nothing is to be restarted once the cause is fixed: the agent finds the directory at its next
check, within a minute, and a project page shows the button when it is loaded again. A host
without `[saves] dir` is not meant to save: it is not flagged. (An agent older than this flag
says nothing either: restart the agents after an update.)

**The limit.** A user at their limit is told so before anything is saved, with the list of their
saves: one deleted, the project is saved. The host counts again in the directory right before
it saves. `max_size_mb` bounds one save (a machine holding a huge file is refused, and `sre
save` is not allowed to write a larger archive on the host meanwhile); the volume is otherwise
bounded by the number of users times their limit, and the instructors see its free space.

**Files.** `<dir>/<login>/<id>.sre` is the save (`sre restore` reads it, see *Save file format*
in [Internals](internals.md)) and `<id>.json` beside it who saved what, when, with which
comment, and the groups it is shared with; the id is the time of the save and a random part. A
save exists once both files do: what a save that failed left is removed by itself. To remove a
save by hand, remove both files.

**A save restores anywhere.** A restored project that is saved again gives a file as complete
as the first one: it names the images of the lab, never something the first restore left on its
host. A save needs the versions of the images it was made with: keep the previous tags
pullable when the images change. It restores on a host of the same architecture.

**Access log**: `save` (`save` = `<login>/<id>`, `lab`, `size`), `start` with `restore` =
`<login>/<id>` for a restore (counted with the other starts), `save_share` (`groups`),
`save_delete`.

### Shared projects

The owner of a running project may **share** it: the students they accept work in it with them,
each from their own browser — the same terminals, the same questions, the same evaluation. It is
what two students at one workstation do, without the workstation. A student shares one project
with everybody or with one group of theirs; nobody enters without the owner saying yes; an
instructor sees who works where and may allow, forbid or end a sharing at any time.

```toml
[sharing]
allowed = "no-by-default"     # or "yes-by-default"
# request_timeout = "2m"
# max_participants = 4
```

**Which projects.** `allowed` says what holds for a project nobody decided about:
`"no-by-default"` (the default: a site that sets nothing behaves as before) — no project can be
shared until an instructor allows it on the Watch page; `"yes-by-default"` — every project can,
unless an instructor forbids it there. The decision of an instructor is about one running
project and lasts as long as it runs. Never shared, whatever is decided: an exam project, a
project started on the Qt GUI, a debug or instructor-mode project (they open every machine and
hold the instructor texts); and nothing at all in anonymous mode, where a pseudonym names nobody
an owner could accept. A student bound by an exam neither shares nor joins, and what they shared
or joined ends when the exam binds them.

**Who does what.** The owner shares the project from its page (the *Share* button) with
*Everybody* or with one of their groups (their department, their groups of the directory, the
custom groups an instructor put them in: *User groups* above). A student of that audience finds
it under *Open a shared lab…* of the Open page and asks to join; the owner is asked on whatever
page they are and answers; an accepted student is a **participant** until the owner or an
instructor takes them out, they leave, the sharing stops, or the project closes — they need not
ask again when they come back. `max_participants` (4) bounds the participants of a project, and
`request_timeout` (2 minutes) how long a request waits for the owner, who must be connected.

A participant does what the owner does: they type in the terminals (the same shells, every
keystroke seen by all), open new ones, answer the questions, apply the states, use the virtual
desktop, and run the self-evaluation — the owner's: it counts on the cooldown and the counter of
the owner, and everybody on the project sees it run (who started it, since when, for how many
seconds) and then its result. The answers file stays the
owner's, with the owner's name. Two things stay the owner's alone: **closing** the project and
**saving** it. Nobody sees anybody's mouse pointer: this is not the *Focus* of an instructor.

**What the agents do.** A participant reaches the agent under their own login, with a mark the
portal alone sets (`X-SRE-Participant`), and is served as the owner is: `sre --user` runs as the
owner, with the restrictions of a student. The agent opens to them the routes of what they may
do and no other. Both sides need the version that knows participants: a pool host whose agent is
older refuses them, and the portal offers no sharing for its projects (restart the agents after
the update, `sre-web-tool restart --all`).

**When it ends.** The sockets a participant has open (terminals, desktop, the page itself) are
closed at once when they are taken out, when the sharing stops or is forbidden, and their page
says so; the terminals they opened stay for the others. An evaluation or a state already
running finishes. A project that closes ends its sharing: at once when it is closed through the
web site, within half a minute otherwise (the portal reads the list of the running projects in
the status of the agents).

**Kept across a restart.** The decisions of the instructors and the sharings with their
participants are written to `sharing.json` beside the state file of the pool (`[admin]
state_file`: *Restarting the portal* below), read back when the portal starts: a project an
instructor forbade stays forbidden. Without a state file nothing is kept (the portal says so
when it starts). The requests still waiting for an answer are not kept.

**Limits.** The decision of an instructor follows the running project: with
`"yes-by-default"`, a student whose project was forbidden can close it and start the lab
again. The terminal limits of the agent (`terminals_per_device`, `terminals_per_project`, eight
viewers typing in one shell) are those of the project, shared by everybody on it. The open page
of a participant keeps the project alive like any open page. The card of a joined project shows
its title in the owner's language.

**Access log**: `share_start` (`audience`), `share_stop` (`count` of participants out, `owner`
when an instructor did it), `share_request` (`owner`, `request`), `share_accept` / `share_decline`
(`member`, `request`), `share_cancel`, `share_remove` (`member`, `reason` = `removed` / `left`),
`share_policy` (`policy`, `count` changed of `selected`), `bulk_close` (`count`); the calls of a
participant on the project keep their own events, marked `participant=1`.

### Exams

The **Exams** page of the instructors (`/exams`, the link in the header) programs the exams of
the web site. An exam is a title, an **audience** (logins and/or groups of any kind of the
Groups page: a department, a directory group, a custom group), the **labs** to do (the exam-only
labs, whose names hold `_EXAM_`, `_OLD_`, `_DRAFT_`, `_TESTS_` or `_HIDDEN_`, are offered here and nowhere
else; each lab may name a preset of its `Flavor` class, as `sre set-exam --labs lab:preset`
does, and a lab without one starts with the flavor its directory gives it, if any, else with
its default flavor: see *The flavor of an exam project* below), a **duration** and/or a **window** (`start_after`, `end_before`; no start time = the exam
starts when created, for each student as soon as they log in), two delays before the start — the
**lead** (the other projects of the students are hidden and a countdown appears) and the
**pre-start** (their exam projects are started in the background) —, the **networks** the
students' browsers must come from (none = anywhere; the address is the client's, through
`trusted_proxies`), the **evaluation interval** of the agents during the exam, and whether the
**terminals are recorded** (ticked by default, see *The recordings of the terminals* below). The
defaults of the delays and of the interval are those of `[exams]`. An exam may also list
**machines** of the pool, where it is taken at the keyboard with the Qt GUI (*On the
workstations* below): it is then for the web site (an audience), for machines, or for both.

Unlike the exam mode of the Qt GUI (`exam.json`, which locks a whole workstation and keeps it
out of the pool), the web part of an exam binds **its students only**, wherever their projects
run: the portal computes the phase of each student and enforces it on every request and on what
their browsers already have open (*What is open when the rule changes* below), the agents apply
the exam rules to the exam projects alone. Instructors are never bound, even when listed in the
audience.

What a student sees, in order:

- **scheduled**: nothing changes before the lead window.
- **waiting** (the lead window, 10 min by default): a bar on every page counts down to the
  start; their other projects are hidden and refused (the Open page too); from the pre-start
  (5 min before) their Projects page starts the exam projects in the background, one at a time
  (the start slot and the placement of a normal start; no Flavor form is shown, even for a lab
  that asks one at a normal start), and shows them without an Open link.
- **starting**: the start passed (or the exam has no start time), the exam projects are being
  started; the clock of the student starts when every lab of theirs has a running project.
- **active**: the countdown to their end; the Projects page lists the exam projects alone (a
  single one is opened by itself at the start); the project page has no Close button, no
  Evaluation tab nor Apply Configuration tab (as in the Qt GUI; a lab that sets
  `max_self_grades_in_exam` keeps the Evaluation tab, with that number of evaluations counted on
  its button: *Self-evaluations during an exam* of the [exam page](exam.md)); the agent evaluates
  the project every `eval_interval` of the exam. Each student has an individual clock: their end is
  `min(started + duration, end_before)` plus the minutes an instructor adds to them; an *End
  now* ends everybody's exam, or a selection's, at once.
- **ended**: the end banner (*That's all folks*) until the student presses *Continue*; the agent
  has cut the terminals and the X desktop, run the final evaluation and refuses every change
  (the answers included). After *Continue* the usual pages are back; the exam projects stay
  hidden from the student (and refused) until they are closed: `close_after` after the end by
  the agent (the idle timeout of an exam project counts from its end), or by the instructor
  (*Close projects* on the page, or the Watch page; the page stops them in the background,
  eight at a time, and shows the progress under the title of the exam; a second click while a
  close runs changes nothing).
- While the exam is prepared and runs, the bar also says *your terminals are recorded* when the
  exam records them.
- A student connecting from an address outside the networks of their exam gets the bar in red
  naming their address, and no project at all (neither the exam's nor the others) while the exam
  binds them.

**The flavor of an exam project.** An exam project starts with the preset the exam names for its
lab; without one, with the flavor the directory of the lab gives it (the option `"@flavors"` of
its `titles.json`, see *The flavor and the attributes of a lab in its directory* in
[Lab Authoring](lab-authoring.md)); without that either, with the default flavor of the lab.
The Flavor form of the lab is never shown for it and nothing a browser sends is taken: the
start of an exam project is a privileged one on the host, where values given with a start win
over the flavor of the directory, so the portal passes none. A student who sends a flavor with
the start of an exam project (by hand: the pages send the lab alone) gets the project every
other student gets, and the `start` line of the connection log says `flavor_ignored=1`.

**Which project is an exam project.** The exam project of a lab is a project that was started
for the exam: the one whose start the portal relayed, which the agent of its host marks with
the exam in its listings. A project of the lab that the student started themself **before** the
exam (a lab that is not exam-only: with the values they chose in its form, and their work in
it) is never taken as their exam project. During the exam it is hidden and refused like their
projects of the other labs (`exam in progress: only the exam projects are available`), it goes
on running on its host, and it is back on their pages after *Continue*; the exam starts a
project of its own beside it. There is one exam project per lab and student. A second start of
the lab is refused while the first is being deployed (409, `a project of this lab is being
started`: a host lists a project once its start is over, and at a pre-start where a whole class
starts at once that takes longer than the start slot of a user), and once the project runs (409,
`a project of this lab is already running`); the Projects page takes both answers as "another
page started it" and shows the project when it is listed. If two exam projects of one lab run
all the same (the host of the first did not answer when the second was started; the portal was
restarted while the first was being deployed and the second went to another host; a portal or
an agent of an older version), each of them is an exam project: both follow the clock of the
student and its changes, are evaluated and ended at their end, are hidden and refused
afterwards and are closed by *Close projects*; the Exams page lists both under the student, and
the log of the portal says so (`… has 2 projects of … running`).

**What is open when the rule changes.** The page of a project keeps three kinds of connections
open: its events, each terminal, the X desktop of the Display tab. Each is asked the rule of the
exam when it opens, and then again every second for as long as it lasts, with the rule a new
request would be asked: the portal closes those the exam no longer allows, with the close code
4414 and the reason a request would get as its text (`exam in progress: only the exam labs are
available`…). So within about a second:

- when the exam takes a student (the lead window, or at once for an exam without a start time),
  what they had open on their other projects is closed, the terminals they were typing in
  included, and also on a project of a lab of the exam that is not their exam project;
- when a lab leaves the exam, what is open on its project is closed;
- when the networks of the exam are edited, a browser that is now outside loses everything;
- when the time of a student is over (their clock, minutes taken away, *End now*), what is open
  on their exam project is closed, whether its host has been told of the end or not.

It does not depend on the page: a browser that keeps its connections and ignores the exam is
cut like the others. The page itself says *Connection closed by the rules of your exam.* in the
terminal or the display, asks which exam the student is in, and leaves for the Projects page as
it does when the exam is pushed to it. Nothing is asked of the host: for it the browser left.
**The shell of a terminal that the portal cut is not ended**: the host of the project keeps it as
it keeps the terminal of a page that was closed (`terminals_linger` of `agent.toml`, 120 minutes
by default, then it is ended; the machines keep running), and *Reconnect*, or the page opened
again, joins it once the exam allows the project again: after the exam, for the other projects
of the student. An exam that holds a student longer than that time loses those shells, not
what they did in the machines. What the host of an exam project does at its end is unchanged
(it cuts its terminals and its X desktop itself once it knows the end). When the rule allows
again nothing is done by the portal: the page opens its connections as after any drop.

Not concerned: an instructor (never bound); a participant of a shared project, whose access is
taken back within two seconds when an exam binds them or the owner (*Shared projects*); a
student watching the presentation of an instructor, which stays read-only.

A student in several exams at once follows the one started first. The phases are pushed to the
open pages through the presence socket (`{"t": "exam", "id", "phase"}`: the pages read
`GET /api/exam` then) and the countdowns use the portal's time.

On the page the instructor sees, per exam, every student the portal can name (the logins, the
members of the groups it knows, those it has seen), connected or not, with their address, their
phase, their clock (its start and its end, the time allotted to them — *Duration*: the duration
of the exam and their extra minutes, cut by the end-before time or an *End now* — and the time
they have spent, *Elapsed*), their extra minutes and their running exam projects (a link to each: the
instructor's view of the student's project, the Evaluation tab included), and can, for a
selection (the checked rows; the box of the header checks every row, *Select group…* the
members of the groups chosen in its dialog — the departments, the directory groups and the
custom groups the students of the exam belong to — in place of the rows checked before): add or
take minutes (their extra minutes, cumulative), *End for selected*, change the labs (the
browsers start the new ones; the projects of a lab dropped stay as plain projects), and for
everybody or for the selection *Close projects*; then *End now* (everybody), *Start now* (the
start time set to now), *Edit* (every field, the duration and the end time among them: saving
lifts an *End now*; the students keep their clocks and adjustments) and *Delete* (the projects
become plain projects, or are closed with the checkbox). The listing shows the scheduled, the
running and the past exams.

#### The recordings of the terminals

An exam records the terminals unless the box *Record the terminals* of its form is unticked, on
the web site as with the Qt GUI. The files are the same ones: while the exam runs, the agent
writes each terminal of an exam project into `.private/records/<device>_<YYYYmmddHHMMSS>.cast` of
the project, and the evaluations of the exam save that directory as
`<YYYYmmddHHMMSS>__<running_lab_name>__records.tar.gz` beside the archives of the evaluations
(`/var/lib/sre/archives` and the `archive_dirs` of the lab; in the subdirectory of the day or of
the project for a directory that has such subdirectories), **on the host that ran the project**;
only the last file of a project is kept. A recording is read again with `asciinema play
<file>.cast`; the pages of the site do not show them.

- Recorded: what the terminals show, with their changes of size, for the machines and for the
  consoles of the managed switches. A password typed without echo is not shown, so it is not
  recorded. The windows of the Display tab are not recorded.
- Every terminal of the project is recorded, an instructor's too, the private ones included: the
  name of the file then ends with their login (`<device>_<YYYYmmddHHMMSS>_<login>.cast`). An
  instructor who joins the terminal of a student, or leaves it, is marked in its recording (*prof
  joined*): what follows may have been typed by either.
- A terminal opened before the start is recorded from the start, with what it showed last.
- The agent writes the files itself: `asciinema` is not needed on the hosts of the pool, only
  where the recordings are played. A terminal that prints without end does not fill the disk:
  after 4 MiB a recording takes 8 KiB per second, what exceeds it is replaced by `[… N bytes not
  recorded]`, and the recording is complete again as soon as the terminal calms down.
- They are saved at most every `save_record_interval_during_exams` seconds of the lab (60 by
  default, `0` = never, at the end neither), and once more at the end of the exam, after the
  terminals are cut. `sre stop` removes the directory of the project: a project closed during the
  exam is evaluated and its recordings saved first.
- The box may be changed while the exam runs. Unticked, the terminals are no longer recorded,
  nothing more is saved, and the bar of the students no longer says it; ticked again, they are
  recorded from then on.
- An agent older than this option ignores it and records nothing, while the bar says that the
  terminals are recorded: update the agents before the portal.

#### On the workstations

The **Machines** of the form are the hosts of the pool, grouped by their name without its final
digits (the rooms of a site: `z01`, `z02`… under `z`, with a box ticking the whole room). On the
machines chosen the exam is the one of the Qt GUI: the agent of each machine writes
`/var/lib/sre/exam.json`, the file `sre set-exam` writes by hand, and whoever is logged in at
the keyboard gets the exam there — the GUI shows its countdown, starts the labs
(`pre-start-exam`), stamps the start, evaluates at the interval of the exam, and shows its end
screen (see [Exam Administration](exam.md)). Nothing is to be run on the machines: no `sre
set-exam`, no `sre del-exam`.

- An exam needs an audience, machines, or both; with machines **an end-before time is
  required** (the release below is counted from it).
- **Lock** (`host_lead`, *Lock the machines*, 10 min before the start by default; at once
  without a start time): the file is written, the machine shows the countdown of the GUI and
  leaves the pool (state `exam`: no new web project; from the pre-start of the web exam projects
  it takes none either, and the portal no longer powers it off). The web projects running there
  **keep running**: the `pre-start-exam` of the student who logs in stops that student's own
  projects, never those of another user (see `sre pre-start-exam` in the
  [CLI Reference](cli.md)). The machines table counts them: close them from the Watch page, or
  drain the machine beforehand, when the exam needs the whole machine.
- **Release** (`host_release`, *Release the machines*, 10 min after the end by default, `0` = at
  the end): after the end the students keep the end screen of the GUI and the file stays, so
  that an instructor can still grant minutes — the exam then resumes on the machine. At the
  end-before time of the machine plus that delay the exam is **closed** there: the final
  evaluation when the GUI did not run it (a privileged `sre end-exam`), the exam projects of
  the GUI stopped (a privileged `sre stop` each: those the agent does not manage, of the labs
  of the exam — never `sre wipe`: the web projects of other users on that host are left alone),
  then the file removed, and only when every project stopped. The machine is a normal
  workstation and a pool host again.
- The page lists the machines under the students: the state of the host, who is logged in,
  the phase (*not locked yet* while the file is on its way or the host is off, *refused* with
  the reason when the host already holds an exam set by hand or by another portal, then the
  phases of the GUI), the start and the end of its clock (the `started_at` the GUI stamped in
  the file), its release, its extra minutes and the exam projects there, each a link to the
  instructor's view. The checked machines take the actions of the checked students: minutes
  (the end-before time and the duration of that machine's file: a student with extra time sits
  at one machine), *End for selected*, *Close projects*; *End now*, *Start now* and *Edit* reach
  the machines too.
- A **closed** machine stays closed: minutes are granted before its release. To run the exam
  there again, unselect and reselect it in *Edit* (its clock lived in the file). A machine
  unselected, or an exam deleted without closing its projects, loses the file alone: the
  projects of the GUI stay, as plain ones.
- A machine serves one exam at a time: an exam whose machines are held by another one in the
  same hours is refused (409).
- **Hybrid**: a student of the audience logged in at the keyboard of a machine of the exam
  takes it there. The web site starts them no exam project (those their browser pre-started
  are closed), their bar names the workstation and their other projects stay hidden until the
  exam left that machine; the Exams page shows them *at z01*. The web login must be the Unix
  login of the workstation, as for `follow_local_sessions`, and the agents must report the
  sessions (`occupied_check`). A student outside the audience sitting at a machine is not bound
  on the web site.

The agent merges what the portal sends into the file: the `pre_start_date`, `started_at` and
`ended_at` the commands of the GUI recorded are kept, so the machines keep their clocks through
an edit (an end moved into the future drops `ended_at`: the exam goes on). The file is written
atomically (the GUI takes half a file for "no exam" and would cut the terminals), owned by
`sre` like the one of `sre set-exam` (the commands of the GUI rewrite it), and carries one more
key, `web`: the id and title of the exam, the revision of the definition sent, the portal it
comes from. A file without that key was set by hand and is never touched; the agent of a
machine not yet updated answers 404 and the table says so.

The exams live in two tables of the database of `[access_log.database]` (`[exams] table`, `exams`
by default, and `<table>_members`), on iff that section is set (the page says so otherwise): an
exam survives a restart of the portal, the clocks of the students included, and the agents are
told again what they missed. The tables are created when they are missing (the `CREATE`
privilege, once), or create them by hand; the account needs `SELECT, INSERT, UPDATE, DELETE` on
the exams table (an edited exam) and `SELECT, INSERT, DELETE` on the members one (its rows are
replaced):

```sql
CREATE TABLE sre.exams (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  title       VARCHAR(200)    NOT NULL,
  created_by  VARCHAR(64)     NOT NULL DEFAULT '',
  created_at  DATETIME(3)     NOT NULL,
  updated_at  DATETIME(3)     NOT NULL,
  start_after DATETIME(3)     NULL,
  end_before  DATETIME(3)     NULL,
  duration    INT             NULL,
  ended_at    DATETIME(3)     NULL,
  details     MEDIUMTEXT      NOT NULL,
  PRIMARY KEY (id),
  KEY start_after (start_after),
  KEY created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE sre.exams_members (
  exam_id       BIGINT UNSIGNED NOT NULL,
  login         VARCHAR(64)     CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  first_seen    DATETIME(3)     NULL,
  started_at    DATETIME(3)     NULL,
  ended_at      DATETIME(3)     NULL,
  dismissed_at  DATETIME(3)     NULL,
  extra_minutes INT             NOT NULL DEFAULT 0,
  address       VARCHAR(64)     NOT NULL DEFAULT '',
  details       TEXT            NOT NULL,
  updated_at    DATETIME(3)     NOT NULL,
  PRIMARY KEY (exam_id, login)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
GRANT SELECT, INSERT, UPDATE, DELETE ON sre.exams TO 'sre_web'@'%';
GRANT SELECT, INSERT, DELETE ON sre.exams_members TO 'sre_web'@'%';
```

`duration` is in seconds; `details` holds the audience, the labs, the delays, the networks, the
interval, whether the terminals are recorded and the machines with their adjustments (JSON: an
exam stored before the machines existed has none; one stored before the recordings is recorded),
the members' `details` their labs, their exam projects and the machine they take the exam at.
The times are UTC, truncated to the millisecond like the rows of the connection log. The past
exams are kept `keep` days (`0` = forever), their members with them.

The agents: an exam project is started by the portal with an `exam` object (`POST /v1/projects`:
the id and title of the exam, the start and end of the student's clock once known, the
evaluation interval, `record_sessions`) and a privileged `sre start` run under the student's
login (`LOGNAME`), which accepts the exam-only labs and the flavor presets
(`--set-flavor-name`); the answers of a Flavor form (`flavor_json`) are refused together with
an `exam` object (400, `an exam project takes no flavor answers`), and so is a second exam
project of the same lab, exam and student, while the first is being started on the host (409,
`an exam project of this lab is being started`) and while it runs there (409, `an exam project
of this lab is already running`): what the portal refuses first, kept by the agent for a portal
that was restarted during a start; the agent keeps the object in the project's state file and in the rows of
its listings (`exam`), evaluates the project at the interval of the exam once its clock runs,
never reaps it before the end, refuses the owner's states, close and self-evaluations during the
exam (but the number the lab allows, `max_self_grades_in_exam`: `exam_self_evals`, `{max, used,
left}`, in the project, in the answer of `POST …/eval` and in the `evaluation_running` event, for
the owner alone) and every change after the end, and at the end cuts the terminals and the display, runs the
final evaluation (`sre --user eval`: the exo-eval scope, like `sre end-exam`; with
`--save-records` when the terminals are recorded) and tells the open pages (`{"t": "exam",
"ended": true}` on the events socket). The portal updates the object with `PUT
/v1/projects/{rln}/exam` when the clock starts or the instructor adjusts the student (every 5 s
until the agent has it), and drops it with `DELETE …/exam` when the exam is deleted or the lab
is no longer the student's. The answers metadata of an exam project carry the exam fields of the
Qt GUI's exam mode (`exam_mode`, `exam_started_at`, `exam_duration`, `exam_time_remaining`), so
the archives carry the exam flag and the Archives page filters on it. The exam-only labs of the
pool are listed by `GET /v1/labs?all=1` (instructors), a privileged `sre list --with-titles
--with-readmes --include-exam-only`, answered by a host in exam mode too.

The machines: every 5 s, and right after each change of an exam, the portal compares what each
machine should hold with the `exam` object of the last status of its agent (`null`, or the file
there: its `id`, `rev` and `origin`, the times, `pre_started`, `started_at`, `ended_at`). `PUT
/v1/exam` (the definition for that machine: `id`, `title`, `rev`, `origin`, `labs`,
`start_after`, `end_before`, `duration` in minutes, `eval_interval`, `record_sessions`) writes
or updates the file; `DELETE /v1/exam?id=…` removes it, `&close=1` closes the exam first. Both
want an instructor (the creator of the exam) and answer 409 when the file belongs to somebody
else, 503 while a command of the CLI is rewriting it; the `PUT` also refuses (409) a machine
running exam projects of the web site. A refusal is tried again 15 s later and shown in the
machines table. A file of an exam the portal no longer knows (deleted while the machine was off)
is removed when it says the exam does not run there, left with a warning otherwise. Nothing is
sent before the exams are read from the database.

Connection log: every change of an exam is an `exam_edit` line (`action` = `create` / `update` /
`delete` / `end` / `adjust` / `labs` / `close`, `exam`, `count` of students, `hosts`, the number
of machines, `minutes`), a student dismissing the end banner an `exam_dismiss` line, and the
`start` lines of the exam projects carry `exam`; the polls of the page and of the student's
exam are keepalives.

Limitations: the recordings of the terminals stay on the hosts that ran the projects (the
Archives page lists the evaluations alone), and a student logged in at the very host that runs
their web project who opens it there with the Qt GUI is not recorded; the archives of a web exam
hold no `exam_json` document (the `exam` flag comes from the answers); anonymous mode has no
stable logins to schedule; a page loaded before the portal was updated has no exam script until
it is reloaded (the server still refuses what it must). On the machines: the portal does not
wake them (the Pool page or `sre-web-tool wake` do); the pre-start of the GUI stays its own
(a minute before the start, whatever the pre-start of the web projects); an `sre set-exam` run
by hand on a machine the portal manages is not seen by the portal, and an `sre del-exam` there
is undone at the next pass.

### Web conference (BigBlueButton)

An instructor talks to a student, a group or the whole class without leaving the site: the
portal opens **rooms** on a BigBlueButton (BBB) server and shows its client to the participants
in an iframe over the pages of the site, while everybody goes on working on their projects.
Nothing is installed on the pool hosts; the portal needs the API of the server, the browsers the
server itself.

```toml
[bbb]
url = "https://bbb.example.org/"     # the server (its bigbluebutton/ or bigbluebutton/api/ path works too)
secret = "..."                        # the shared secret of its API: bbb-conf --secret
# checksum = "sha1"                   # sha1 (default), sha256 or sha512: supportedChecksumAlgorithms of the server
# welcome = { fr = "Bienvenue", en = "Welcome" }   # the welcome message of the client (the server's by default)
# record = false
# mute_on_start = false
# duration = 0                        # "2h": the server ends a meeting after that; 0 = unlimited
# max_participants = 0
# poll_interval = "10s"               # the participants and the ended meetings are read that often
# private_rooms = true                # Talk privately on a student's project (Private conversations below)
# [bbb.userdata]                      # the client settings of every join (userdata-bbb_*, the BBB API reference)
# bbb_skip_check_audio = true
# [bbb.private_userdata]              # the client settings of the joins of a private conversation, over the others
# bbb_listen_only_mode = true
```

**The instructors**: the *Webconf* button of the site bar opens the dialog of the rooms: those
open on the portal, with their owner, the size of their audience, who is connected to the site
and who is in the room (read from the server every `poll_interval`), each with *Join* (this
browser shows the room, as a moderator: any instructor may join any room), *Audience…* and
*End* (any instructor); and a *New room* form: a name (the instructor's by default) and an
audience chosen as for a presentation (the connected users one by one; the groups: departments,
directory groups, custom groups; a member of a group connecting later is put in the room too).
Unlike that of a presentation, the audience of a room may be empty (*None* then *Choose*): the
room is then one of the instructors alone.
A student is in at most one room at a time (the newest one including them); an instructor sees
the room they created or joined last.

**The participants**: the client appears in a floating window over the page (dragged by its
title bar, resized by its corner), with buttons to minimize it to its title bar, to dock it into
the **Webconf** tab of the project page, to show it full page (a bar above it comes back), to
pop it out to a separate browser window, and to leave (×). How it is shown and where the window
is are remembered by the browser: the next page shows the conference the same way (in a window
where there is no project tab). A participant who left, or whose client is in a separate window,
keeps a pill in the site bar to rejoin or to bring it back; the *Leave meeting* of the client
itself leads to that pill. Every page of the site loads the client again (a new join of the same
room: a few seconds, the audio to join again), which a site of several pages cannot avoid: the
separate window does. Two tabs of the same user never join twice: one holds the client, the
others show a pill to bring it there.

**The server**: the meeting is created when the room is (a server that refuses or does not
answer leaves no room: the dialog says so); a join is a URL signed for the user (`fullName` =
their name, `userID` = their login, the role by their instructor flag: a moderator for an
instructor, a viewer otherwise, the `bbb.userdata` settings), served by the portal as a redirect
(`GET /api/webconfs/{id}/join`, the `src` of the iframe): the secret never leaves the portal. A
meeting nobody joined expires on the server after a few minutes
(`meetingExpireIfNoUserJoinedInMinutes`): the portal creates it again at the next join. A
meeting everybody left expires about a minute later (`meetingExpireWhenLastUserLeftInMinutes`),
like one a moderator ended from the client: the room ends on the portal at its next poll, every
participant told. *End* in the dialog ends the meeting on the server. The rooms live in memory:
a portal restart forgets them (the meetings expire on their own, the clients already in them stay
until then).

**Prerequisites**: the portal reached over HTTPS, with `public_url` set (the `logoutURL` of the
meetings, where the client comes back after *Leave meeting*, is built from it: `/webconf/left`);
the server reachable from the portal (its API) and from the browsers (the client, over HTTPS);
the nginx of the server must not forbid framing by the portal's origin (an `X-Frame-Options`
header or a `frame-ancestors` directive on the client would leave the frame empty: the separate
window is the fallback); the pages of the portal allow the server's origin in the `frame-src` of
their `Content-Security-Policy`, nothing else. BBB 2.4 at least (the `role` of the join; the
passwords are still passed for older servers). Safari may refuse the camera in a cross-origin
frame: pop the client out.

#### Private conversations

An instructor who opened a student's project (the helper view) may talk with that student alone,
voice and text. BigBlueButton has no private audio inside a meeting (one audio bridge per
meeting; its breakout rooms are made by hand in the client and open in another browser tab), so
a private conversation is a **second meeting of the two**, which both browsers show *in place
of* the class conference for as long as it lasts: nobody is ever in two meetings at once.

- **Talk privately**, in the bar of the project after *Focus student on project* (shown with
  `[bbb]` unless `private_rooms = false`), invites the owner of the project. Nothing else
  happens yet: both stay in the class conference, no meeting is created. The button reads
  *Calling… (cancel)* and takes the invitation back; an invitation nobody answers expires after
  a minute. The student must be connected to the site, and neither invited by somebody else nor
  in a private conversation already (the instructor is told so).
- **The student** gets a banner across the top of every page of the site they have open (above
  a presentation, inside an open dialog), with a short chime and a mark in the title of the
  page: the name of the instructor, *would like to talk with you*, and two buttons, *Join* and
  *Not now*. *Not now* tells the instructor; nothing opens a microphone before *Join*.
- **Join** creates the meeting and sends both browsers to it: the window of the conference (at
  the place and in the mode of the class conference: window, tab or full page) now shows the
  private room, titled *Private —* and the name of the other one, its title bar in its own
  colour. The joins
  go straight to the microphone, without the echo test or the choice of *Listen only*
  (`bbb_auto_join_audio`, `bbb_listen_only_mode = false`, `bbb_skip_check_audio`,
  `bbb_hide_presentation_on_join`; `[bbb.private_userdata]` overrides them, e.g.
  `bbb_listen_only_mode = true` to get the choice back); the meeting is never recorded and starts
  nobody muted, whatever `[bbb]` says for the rooms. The chat of that meeting is the text channel.
- **Only the tab where the user clicked** — *Talk privately* for the instructor, *Join* for the
  student — loads the client: the other tabs, and any other browser the same user is logged in
  from, leave the class conference and show the pill (*Bring here* moves the conversation). A
  browser left open somewhere never opens its microphone by itself.
- **The end**: the × of the window, *End conversation* in the bar of the project, or the *Leave
  meeting* of the client, by either of the two — leaving a conversation of two ends it; *End* in
  the Webconf dialog, by any instructor (the dialog lists the conversation, nobody else may join
  it or see its audience); and the server itself, a minute after the instructor is gone (a
  closed browser: `endWhenNoModerator`). Both browsers then show the class conference again, in
  the mode and at the place it had; an instructor comes back to the room they were in.
- An instructor already talking with a student may invite another one: the first conversation
  ends when the second one is accepted, and the instructor goes from one to the other. Joining
  another room from the Webconf dialog ends the instructor's conversation.

Limits: each switch reloads the client (a few seconds, twice per conversation), and both are
out of the class conference meanwhile — the other students cannot reach the instructor there.
A class conference popped out to a separate window is closed when the conversation starts (by
the tab that opened it) and comes back in a window of the page; when that tab was closed since,
the site cannot close the separate window: the user is then in both meetings until they close
it. The invitations live in memory like the rooms.

The connection log gets the `webconf_*` events (*The connection log* above). Tests:
`tests/test_bbb_client.py`, `tests/test_web_webconf.py` (the registry on a fake client, the
portal in front of the fake server of `tests/fake_bbb.py`), `tests/test_web_webconf_browser.py`
(headless Chrome: the rooms, then the private conversations — the banner, the switch and the
return of two pages, two tabs of one user holding one client).

### A pool of workstations

The pool hosts are typically classroom workstations: off when nobody needs them (a nightly cron
shuts them down), woken by Wake-on-LAN, and sometimes used at the keyboard by a student. The
portal gives each host a **state** from the status of its agent, and `sre-web-tool list` (or
the *Pool* page of the instructors) shows it:

| State | Meaning | New projects |
|---|---|---|
| `off` | the agent does not answer | no |
| `waking` | a wake was sent less than `wake_timeout` ago | no, but a start answers "a host is starting" (503, retried by the Open page) |
| `up` | the agent answers, the host is free | yes |
| `occupied` | the agent answers, the host is used locally (`occupied_check`) | only the new projects of the users logged in there (`follow_local_sessions`); the web projects already running there go on |
| `exam` | the agent answers, `exam.json` is on the host: set by hand with `sre set-exam`, or written by the agent for an exam of the web site that lists the machine (*Exams*, *On the workstations*) | no |
| `draining` | the portal asked the host to power off, `sre-web-tool drain`, or `sre set-drain` on the host itself (*A drain asked on the host* below) | no; powered off once it is empty (`sre-web-tool enable`, or *Enable* on the Pool page, cancels the drain) |
| `disabled` | `sre-web-tool disable`, or `enabled = false` | no; the projects already running there go on (listed, usable, evaluated and closed as usual), the host stays polled and is never powered off by the portal, not even when it drains (the state stays `disabled`, with `(drain)` or `(local drain)` in `sre-web-tool list`): enable the host for `drain` to empty it and shut it down, or set `allow_power_off_when_disabled = true` in its `agent.toml`, with which a drain powers a disabled host off as it does an enabled one |

**Placement.** A new project (`POST /api/projects`) goes to one host, chosen by the portal from
the last status poll of every agent (`poll_interval`) without asking them again. The candidates
are the hosts `up` (plus, for a user logged in at the keyboard of an `occupied` host, that host:
*Occupied hosts* below), below their `max_projects` (and, with `project_memory_mb`, with memory
for one more project: *A pool of virtual machines* below), not reserved for the instructors when the
caller is a student, not kept for an exam (a machine an exam of the web site lists takes no new
project from its lock, or from the pre-start of the web exam projects when it comes first,
until the exam left it: `exam_hold` in `GET /api/pool`; the portal does not power it off
meanwhile and counts it neither as spare capacity nor towards `min_hosts_up`), and whose agent
has no restart pending (`sre-web-tool restart`: the agent
refuses new projects until it is back). Among them: the host of the user's own session first,
then the lowest group of the priorities (*Priorities* below), then, in that group, the lowest
`projects / max_projects`, then, between hosts without project, the lowest order of the
priorities, then the lowest one-minute load, then the name, so that equal hosts are always
settled the same way. The project count of the chosen host is raised
at once and a *reservation* is kept until the start is over and a status poll sent after its end
has answered: a burst of simultaneous starts is spread over the pool instead of piling onto the
host the last poll showed emptiest, and `sre-web-tool list` may count a project one poll before
the agent does. Without any candidate the start is refused with 503 and a `retry_after` the Open
page obeys: "a host is starting" (30 s) when a host the caller may use is `waking` or
restarting, "no host available for a new project" (60 s) otherwise (30 s when a host was left
out because it has just said it had no room: *A host with a virtual machine*). An instructor naming a host
on the Open page skips the ranking: the host must exist (404), be open to them (403 for a
student), be available to them (503 "not available") and have room (503 "full", or "not enough
free memory" with `project_memory_mb`). The `start`
line of the connection log says why the host was chosen: `placement=load`, `session`, `named`
or `group` (*Group priority* below). With `[pool] capacity = "resources"` the two figures of this rule that count projects
are replaced by the load of the host in memory and processors: "below their `max_projects`"
gains "and with memory and processors for the cost of the lab", and "the lowest
`projects / max_projects`" becomes "the least filled host"; the rest is unchanged (*The load of a
host* in *A pool of virtual machines* below).

**A page that leaves while its project starts.** A start runs to its end on its host whatever
becomes of the page that asked for it. When the browser is closed, or its connection lost,
before the end, the portal still reads the answer of the host to its end and the agent manages
the project it made: a web project like any other, evaluated at the interval of its lab, listed
on the Projects page of its owner and on the Watch page, closed by its idle timeout when
nobody opens it. The `start` line of the connection log then has `left=1` beside its result
(`result=created rln=… left=1`). Only a host that answers it has no room is not followed by
another one once the page is gone: nothing was started, and nobody waits. The same holds for
the restore of a saved project, and on the side of the agent when it is the portal that goes
(restarted, or cut from the host, during a start): the agent ends the start alone and keeps
the project.

**Waking.** A host with a `mac` gets a magic packet (UDP port 9 to `wol_broadcast`: the portal
must be on the hosts' network, or the routers must forward the directed broadcast); a host with a
`wake_command` gets that command instead (`ssh relay wakeonlan {mac}`, an IPMI or VM call…).
The portal wakes one sleeping host, the one with the lowest `priority` (the group, then the
order) and in configuration order among equal ones, whenever the free project slots of
the hosts up (plus the capacity of those waking) drop below `spare_projects`, and keeps
`min_hosts_up` hosts awake during `active_hours`: the floor is re-established in the morning and
not fought at night after the cron. (With `capacity = "resources"` a free slot is room, in
memory and in processors, for one more project like those running: *The load of a host* below.) A host still silent after `wake_timeout` is retried after 1,
2, 4… up to 30 minutes, so a machine that is really down is not hammered. The agent must be an
enabled systemd unit on every host (boot → agent up → the portal sees it).

**Occupied hosts.** The agent reports `occupied` when a local login session exists (`loginctl`,
`who` as a fallback) or when projects of the Qt GUI run on the host; the portal places nothing
there and never powers it off. The web projects already running there continue. What counts is
the `occupied_check` of each agent: on a server whose local projects must not keep the web
projects away, set `occupied_check = "never"` in its `agent.toml` (`"sessions"` keeps them away
only while somebody is logged in at its console), by hand or with `ROOM_OCCUPIED_CHECKS` of
[`make-web-hosts.sh`](installation.md#a-whole-site-at-once-scriptsmake-web-hostssh). Its local projects still count against its `max_projects` (and in its
measured memory with `capacity = "resources"`), and a host with any project is never powered
off. One exception,
`follow_local_sessions` (`true` by default): the user logged in at the keyboard of a pool host
gets their new projects on that host, whatever its load, so that a student working at a
classroom workstation uses their own machine through the web too. The agent names the sessions
in its status (`session:<login>`, the OCCUPIED column of `sre-web-tool list`; its
`occupied_check` must include the sessions) and the portal matches them against the login of
the identity, which must therefore be the Unix login of the workstation (the directory `uid`:
`AuthLDAPRemoteUserAttribute uid` in the Apache example; a `guest-…` pseudonym never matches).
The rule overrides the load and the occupation only: when the host is full (`max_projects`),
in exam mode, disabled, draining or reserved for the instructors, the normal placement applies,
and an instructor naming a host on the Open page is obeyed (they may name the host of their own
session). The `start` line of the connection log says `placement=session`.
`follow_local_sessions = false` restores the strict rule: nothing goes to an occupied host.

**Reserved hosts.** A host with `instructors_only = true` never takes a student's project: an
instructor's goes there when they name it on the Open page (the *Host* select lists every
host of the pool with its state and its projects, a reserved one said so) or by the automatic
placement when it is the least loaded host they may use. It is outside the elastic pool: its free slots count
neither as spare capacity nor towards `min_hosts_up`, the portal never wakes it by itself
(`sre-web-tool wake`, or its own boot; an instructor finds it greyed while it is off) and
powers it off when idle like any host with `power = true`, whatever the floor and the spare.
`list` shows `(instructors)` after its state. A student logged in at the keyboard of a reserved
host is still placed elsewhere: `follow_local_sessions` never overrides the reservation.

**Priorities.** Every host has a `priority`, two integers written `group:order` (each from
-9999 to 9999), `0:0` unless its `[[hosts]]` entry gives one (`priority = "1:5"`): it says which
machines the pool uses first, the **lowest first**, the group before the order.

The **group** is strict. A new project goes to the lowest group that has an available host: one
that is up, enabled, neither occupied nor draining, below its `max_projects` and with memory for
one more project. A host of a higher group takes a project only when no host of the groups below
can, however loaded those are; a group whose hosts are all asleep or full is not waited for.
Inside the group the project goes to the least loaded host, and the **order** tells the hosts
without project apart: the lowest order first (then the load and the name; a start in flight
counts as a project).

The same priority ranks the machines the portal brings into use and lets go. It wakes the
sleeping host with the lowest group, then the lowest order (then the configuration order); of
the idle hosts `idle_host_timeout` may power off, the one with the highest group, then the
highest order, goes first (then the longest idle), so that the hosts left awake for the floor
and the spare capacity are the preferred ones. A pool where no priority is set behaves as it
did. A negative number comes before the hosts left at 0, a positive one after them:

| To | Set |
|---|---|
| keep the machines of a room for when the others are full | a higher group on them (`1:0`) |
| fill a room before any other | a lower group on them (`-1:0`) |
| rank every room, each one filled before the next | `1:0`, `2:0`, `3:0`… in the order wanted |
| fill the machines one after the other and leave the others empty | one group per machine (*A pool of virtual machines* below) |
| only choose which empty machine is used first, the load deciding otherwise | the same group, another order (`0:-1` before, `0:5` after) |

The priority is changed without a restart on the **Pool** page (the *Priority* column, or
*Priority…* for the selected hosts) and with `sre-web-tool priority a03 1:0`; `list` shows
`(priority 1:0)` after the state of a host whose priority is not `0:0`. A change made by hand is
kept across the restarts of the portal and holds until the `priority` of the host in `web.toml`
changes (*Restarting the portal* below); *Reset to initial settings* of the Pool page and
`sre-web-tool reset-settings` put every host back to the priority of the configuration at once.
`ROOM_PRIORITIES` of [`make-web-hosts.sh`](installation.md#a-whole-site-at-once-scriptsmake-web-hostssh) writes the priorities of whole rooms, or of single machines,
into `hosts.toml`.

The priority used to be one integer: `priority = 5` in a `[[hosts]]` entry, a state file,
`ROOM_PRIORITIES` or `sre-web-tool priority a03 5` is still read, as `0:5` (that order in group
0), and behaves as it did.

**Group priority.** The hosts of a room can be given to a class: *Group priority…* of the
**Pool** page associates hosts with users and user groups (the groups of the **Groups** page:
departments, groups of the directory, custom groups; and logins). A new project of one of these
users is placed on these hosts first, and on another host of the pool, as before, when none of
them can take it (full, off, occupied, draining, in exam mode, without an engine the lab
accepts): nobody waits for a host of their group.

- The hosts of an association are a set, not a list: among them the project goes where the
  priorities and the load above send it (the lowest group, the least loaded host, the lowest
  order among the hosts without project). To fill them in a given order, give them priorities.
- A user is concerned by their login or by any of their groups; the hosts of every association
  that concerns them add up. A host may be in several associations.
- The host of the user's own local session still comes first (`follow_local_sessions`), and an
  instructor naming a host on the Open page is obeyed as before.
- The `start` line of the connection log says `placement=group` when the project went to a
  host of its user's associations.

**Reserved for them** (off by default): with *Reserve these hosts for these users* the automatic
placement gives the hosts of the association to nobody else, student or instructor; a host in
several associations takes the users of all of them once one of them reserves it. As for a host
reserved for the instructors:

- the others are placed on the rest of the pool, their own session on a reserved workstation
  included, and are told the plain "no host available for a new project" when nothing else is
  free: a student learns nothing of the associations (the routes and the Pool page are for the
  instructors);
- an instructor may still name the host on the Open page, whose *Host* select says *reserved
  for user groups*;
- the host is outside the elastic pool: its free slots count neither as spare capacity nor
  towards `min_hosts_up`, the portal does not wake it by itself (*Wake* of the Pool page,
  `sre-web-tool wake`) and does not power it off for being idle while it is reserved, so it
  stays on until the association is removed; a drain asked by hand still powers it off. The
  hosts of an association that reserves nothing are untouched by all of this.

The associations are made, changed and removed in the dialog of the button by any instructor,
without a restart, and are kept across the restarts of the portal until they are removed
(*Restarting the portal* below; *Reset to initial settings* leaves them). `sre-web-tool
group-priorities` lists them and `sre-web-tool remove-group-priorities` removes them, which a
cron of the portal's host can do every night:

```
0 4 * * *  sre-web-tool remove-group-priorities --all
```

The Pool page and `sre-web-tool list` show *group priority* (`(group priority)`) on a host of an
association and *reserved for groups* on a reserved one. Three limits: an association has no
end time (the cron is the end); the sleeping hosts of a group are not woken for its members
(wake them, or leave it to the spare capacity, which counts the hosts that are not reserved);
and a custom group renamed or deleted on the Groups page is no longer matched by the
associations that name it: the dialog shows such a group in italics, and with the reservation
on its hosts are then closed to everybody until the association is changed or removed. The
memberships are read when a project starts and never waited for more than two seconds: with a
database or a directory that does not answer, a user is placed with the groups known at that
moment, at worst as somebody the associations do not concern. A portal with
`[auth] mode = "anonymous"` makes no association (its guests have neither login nor group).

**Going down.** When the agent's unit stops because the system halts (the nightly cron, a
`poweroff`), the agent closes the projects it manages as a Close would (the last evaluation,
then `sre stop`), concurrently, within `TimeoutStopSec`; the browsers see "project closed".
The unit is ordered after `remote-fs.target` and, on a checkout, requires the mount of
`/opt/sre` (`RequiresMountsFor`): it is stopped while `sre` and the archive directories are
still mounted. Unordered, systemd tries to unmount `/opt/sre` while the agent is still closing
a project: the unmount fails (`device is busy`) and is not tried again, the network goes down
with the NFS mount still there, and the machine never powers off (it then answers neither
ping nor Wake-on-LAN until somebody presses its power button). What is
left on the host afterwards (the projects of the Qt GUI, a project not closed in time) is
removed by the unit `sre-wipe-at-shutdown.service` when it is enabled (`sre wipe` after the
agent has stopped and before Docker does; see *Stopping the projects when the machine halts* in
the [installation](installation.md) page), so that no container is running when the system
powers off.
With `power = true` on the host and `allow_power_off = true` in its `agent.toml`, the portal
powers off an idle host itself: `idle_host_timeout` (0 by default: only the cron does it), above
`min_hosts_up` and as long as the spare capacity stays, the host with the highest `priority`
(the group, then the order) first and then the one idle for the longest time, or at once with `sre-web-tool poweroff`.

**A drain asked on the host.** A workstation whose student leaves is often shut down by a
session-end button, which stops the web projects other users run there. With
`allow_local_drain = true` in its `agent.toml`, the host asks for its own drain instead:
`sre set-drain`, run by root on the host, leaves a request that the agent tells the portal in
its next status (within `poll_interval`). The host then drains as if an instructor had pressed
*Drain*: no new project is placed there, not even one of the user logged in, and the portal
powers it off once nobody is logged in and no project is left (so `power = true` on the host and
`allow_power_off = true` on its agent, as for any drain; without them the host only stops taking
projects). The Pool page shows the flag *local drain*, `sre-web-tool list` shows `(local drain)`.

A host the portal has **disabled** (`sre-web-tool disable`, `enabled = false`, a room of
`DISABLED_ROOMS`) is never powered off by the portal, so its drain never ends: `sre set-drain`
succeeds there all the same, since the host does not know that it is disabled, and the
workstation stays on (`sre-web-tool list` shows `disabled (local drain)`). With
`allow_power_off_when_disabled = true` in the `agent.toml` of the host, a drain powers it off
whether it is disabled or not: the one asked on the host and the portal's alike, under the
same conditions (nobody logged in, no project left, `power` and `allow_power_off`). Nothing
else changes for a disabled host: no project is placed there, and it is never powered off for
idleness nor woken by the portal.

```
sre set-drain       # on the host, as root: ask for the drain (privileged only)
sre remove-drain    # remove that request
sre status          # … "local drain: allowed, asked on 2026-11-19 at 17:02:10"
```

- `sre set-drain` exits with 1, and asks for nothing, when no agent would honour the request:
  `sre-agent` not running, an agent older than this feature, or local drains forbidden on the
  host. A script can then fall back on what it did before.
- The drain is cancelled by `sre remove-drain` on the host, or from the portal by *Enable* on
  the Pool page (`sre-web-tool enable`), as any drain. `sre remove-drain` only removes the
  request of the host: a drain an instructor set from the portal stays the portal's.
- Whether a host may ask is `allow_local_drain` of its `agent.toml`, and an instructor changes
  it from the Pool page (*Allow local drain* / *Forbid local drain* of the bar) or with
  `sre-web-tool allow-local-drain | forbid-local-drain <name>`; forbidding also cancels the
  drain the host asked for. The change holds until the host boots again (it survives a restart
  of the agent), then `agent.toml` decides again.
- The request does not survive a reboot either: the drain ends with the power off it asked for.
- The request is root's: `sre set-drain` writes it while it is root (`root:root`, mode 644, in
  `/var/lib/sre`). On a host where root is given up before the code of a lab runs (none of its
  engines needs root, see [Internals](internals.md), *Root only at entry*), that code runs as
  the `sre` account, and a request is the power off of the host: the agent there takes the
  request of root alone, removes any other and logs a warning that names its owner, and
  `sre set-drain` run as the `sre` account itself is refused (`on this host the drain is asked
  by root`). On a host that allows Kathara nothing is refused: the account reaches Docker
  there by design. The directory stays the account's: code that runs as it can make a request
  vanish, or put back one that root made earlier in the same boot; it cannot make one. It can
  also make `sre set-drain` fail, by removing the state the agent publishes in that directory:
  the script of a button then takes its fallback. After
  an upgrade, a request the `sre` of before left as the account and that still waits when the
  new agent starts is dropped on such a host: ask again.

Logging the user out is left to the site. The script of a session-end button can be, with the
site's own steps around it:

```sh
# as root; first the local projects (those of the Qt GUI), which would keep the host "occupied":
# the web projects of the other users stay
/opt/sre/sbin/sre wipe-local
if /opt/sre/sbin/sre set-drain; then
    loginctl terminate-user "$student"      # the portal powers the host off once it is empty
else
    systemctl poweroff                      # no agent, or local drains forbidden: as before
fi
```

**The local projects of a user who logged out.** A student who works in the local GUI and
logs out of the workstation without closing their projects leaves them running until the
machine goes down: the GUI stops nothing when it quits, and the agent only schedules the
projects it created. The host then stays *occupied* for the portal and its memory stays taken.
With `close_local_projects_on_logout = true` in its `agent.toml`, the agent of the host closes
these projects:

- *logged out* is: the owner of the project has no login session left on the host — a desktop,
  a console, ssh; a session that `loginctl` shows as `closing` (the user logged out, processes
  of the session live on) is over, and the session of the user's own `systemd --user`, which
  outlives the logout (class `manager` in `loginctl list-sessions`), is none — **and** no GUI
  of theirs runs. Closing the GUI and staying logged in keeps the projects, and so does a
  session opened over ssh;
- the owner must have been gone for `local_logout_delay` (`5m`; at least `1m`), which the agent
  reads every ten seconds: logging in again within the delay keeps the projects, and the whole
  delay runs again after the next logout. A reading that fails (logind does not answer) is
  never taken for "nobody": the delay starts again once it answers;
- the close is a **last evaluation, whatever the lab says** of `eval_before_exit`, then the
  stop: `sre eval` and `sre stop` run as the student, the way `sre-wrapper` runs them (never a
  privileged call). An evaluation that fails is logged and the project is stopped all the
  same; a stop that fails leaves the project to a new delay. An evaluation the GUI had started
  is waited for first, and everything is asked again between the evaluation and the stop: a
  student who came back meanwhile keeps the project;
- **never during an exam**: nothing is done while the exam file of the host exists
  (`sre set-exam`, or an exam of the web site on the machine; set, started or ended alike), nor
  while an exam project of the web site runs on the host. A project that was running then is
  not closed by the agent afterwards either: an exam taken off a host without closing leaves
  its projects running as plain ones. And `sre` itself refuses the evaluation and the stop of
  a user while the exam file exists;
- never closed this way: the projects of the web site (they have their idle timeout), a debug
  or an instructor-mode project, a project of `root`, of the `sre` account (`sudo sre start …`)
  or of a system account, a project somebody has open through the web site (a project page, a
  terminal, a display), a project started by an `sre` too old to record where it comes from
  (no `.private/origin.json`), and **every project already running when the agent starts**:
  the agent knows nothing of what happened before it, so the local projects that a restart of
  the agent finds (`sre-web-tool restart`, an upgrade) stay until somebody closes them or the
  machine goes down.

It needs systemd-logind (`loginctl`): without it nothing is closed, and the agent says so once
in its journal. A user reached through `su` or `sudo -u` has no session of their own: only
their GUI keeps their projects. An `exam.json` forgotten on a host turns the option off there.
The agent logs what it does (`local logout: …`: a delay started, given up because the user
came back, a project closed); nothing shows on the portal, but a host whose projects and
session are gone is no longer *occupied*, and takes web projects or is powered off for
idleness like any other. Add the two keys once the agent of the host has this version: an
agent that does not know a key of its `agent.toml` does not start (exit status 78).

**Pre-loading the images.** A project whose Docker images are not on its host yet waits for
their download at its start, and a room of workstations pulling them at the same time takes the
whole bandwidth of the site; the boot unit `sre-preload-images.service` (see
[Installation](installation.md)) only spreads the pulls over a random delay. On the pool, the
agents pull and the portal lets **a few hosts at a time** do it:

- a host *asks*: its agent starts with `[preload] at_start = true` in `agent.toml` (the boot of
  the host, a restart of the agent), or `sre-web-tool preload NAME | --all | --failed` or the
  *Preload images* button of the Pool page ask for it by hand (after new labs or a new image
  version). The agent then says `pending` in its status and pulls nothing;
- the portal *gives turns*: at every poll, as many waiting hosts as `[pool] max_preloads` (2)
  leaves free get `POST /v1/preload/start`, the one that waited longest first; the agent then
  runs `sre preload-images --progress` on its lab directories (`[preload] paths`) and reports
  the image it pulls (with `[preload] from_other_stores = true`, `--from-other-stores` too: the
  registry is then asked only for the images no container engine of the host has, the others
  are copied from one store of the host to the other or left as they are). A request by hand goes through the same queue: the number of hosts
  downloading never exceeds `max_preloads`, whoever asked;
- every host that asks takes a turn, even with every image already there: its `docker pull`s
  only check the registry, a few seconds, and an image pushed again under the same tag is
  fetched (not with `from_other_stores`: an image a store of the host has is then left as it
  is, and such a preload asks the registry nothing).

**A disk that is nearly full.** A preload stops before the disk of a host is full: before each image the
agent's `sre preload-images` looks at the space free on the file system of the store it goes to
(the one of Docker, `podman_dir`, or `kvm_dir` for the virtual machine of the `kathara-kvm`
engine, whose disk grows there), and loads nothing below `[preload] min_free_space` (`"10G"` by
default, `"0"` for no check). An image the store already has is then left as it is, without
asking the registry for a newer one; a missing one makes the preload end as `failed`, with an
error that names the disk: `3 of 14 image(s) not downloaded, less than 10 GiB free on this host:
…`. Make room, then `sre-web-tool preload --failed`. The start of a project is not concerned: it
loads what its lab needs. An agent older than this key does not start with it in its
`agent.toml` (exit status 78): add it once the agent of the host has this version; without the
key the check is on, with 10 GiB.

On a host that allows several container engines, each has an image store of its own. The agent
fills those of Podman and of Docker (the engine `kathara`), when the host allows them, and not the
one of the kathara-kvm engine, which is in its virtual machine. Two parameters of `params.py` say
which engines to preload:

```python
agent_preload_engines = ("podman", "kathara")  # the site (this is the default); one alone: "podman"; None: every engine
agent_preload_engines_by_host = {              # the hosts that differ, by host name
    "s17": "podman",
    "s18": None,                               # every engine this host allows, kathara-kvm too
}
```

An engine of `agent_preload_engines` that a host does not allow is left out there, so that one
`params.py` serves hosts whose engines differ; the entry of a host must only name engines that
host allows. A wrong value (an unknown engine, a host that allows none of those named) makes the
preload fail with a message that names the parameter: with the default, a host that allows
kathara-kvm alone needs an entry of its own (`"kathara-kvm"`). An engine that a host allows but
that is not set up there (no `podman_dir`, no socket of the Docker daemon, or of the one of the
virtual machine) is left out as well, and the log of the agent says so; the preload fails when
none of them is set up. The agents read `params.py` when they
start: `sre-web-tool restart --all` after a change. An engine left out still runs projects: an
image it lacks is downloaded when a project starts, or copied from another store of the host with
`images_from_other_stores = True` in `params.py`. The two parameters are for the agent alone:
`sre preload-images` run by hand, or by the boot unit, takes the engines of its `--engine` option.

They say which stores are *filled*. With `[preload] from_other_stores = true` the images are also
looked for in the stores of the other engines, that of kathara-kvm included, whose virtual
machine is started for the question: `images_never_copied_from = ("kathara-kvm",)` in `params.py`
leaves it out (for the starts of projects as well).

`sre-web-tool list` shows `(preload queued)`, `(preload 2/5)` or `(preload failed)` after the
state, the Pool page the same as flags (the image being pulled, or the error, as tooltip), and
`sre-web-tool status` the count of each. A preload that fails (`failed`: an image that does not
exist, the registry unreachable; the error names the images) is not tried again by itself:
`sre-web-tool preload --failed` asks again. A disabled or occupied host is served like the
others — its local users start labs too —; a host is not given a turn while projects of an exam
of the web site run on it, while it is draining or its agent restarting, and an idle host
waiting for its turn is not powered off by `idle_host_timeout`. A stop or a restart of the
agent stops the preload in progress (Docker keeps the layers already there): with `at_start`
the agent started next asks again, a request made by hand is forgotten. Nothing is preloaded
without the portal (the hosts stay `pending`; the images are then pulled by the first start
that needs them, as without any preload) nor with `max_preloads = 0`; the agents older than
this feature are left alone. On a host whose agent has `at_start`, leave
`sre-preload-images.service` disabled: both would pull.

Nothing asks again on a timer. A host that boots every day checks at each boot; one that stays
up does not notice new labs or a new image version until its agent restarts
(`sre-web-tool restart --all` after a sync makes every `at_start` agent ask again) or a preload
is asked by hand, and a failed one stays failed. A cron job on the portal's host makes the check
periodic, through the same queue (`max_preloads` hosts at a time):

```
0 3 * * *  sre-web-tool preload --all
```

**Restarting the agents.** After an update of the tree the agents run the old Python code until
their unit is restarted: `sre-web-tool restart NAME`, or `restart --all` for every reachable host
(whatever its state), tells each agent to restart itself (`POST /v1/restart`). The agent answers
at once, lets its running `sre` commands end (a start, an evaluation; no new project is accepted
meanwhile), then runs `systemctl reset-failed` and `systemctl --no-block restart` on its own
unit (`sre-agent` or `sysreseval-agent`, read from `/proc/self/cgroup`; `restart_command` in
`agent.toml` replaces that for an agent run otherwise). The projects stay
(`close_projects_on_stop = "shutdown"`: a restart is not a shutdown; with `always` they are
closed), the open terminals and virtual desktops are lost, the project pages reconnect by
themselves. The stop is quick: the agent closes the project pages' WebSockets itself (aiohttp
would otherwise wait a minute for them) and `KillMode=mixed` ends what is left. `list` shows
`(restart)` after the state until the portal sees the agent's uptime reset (or gives up after
two minutes with a warning in its journal); the host takes no project meanwhile and keeps its
drain. `--wait` makes the tool wait for the agents to be back (`--timeout`, 180 s by default),
so a deployment script can chain it after the sync. A `DO_NOT_START_AGENT` marker written since
the start is honoured (that agent stops); code that no longer starts leaves the unit failed
after five attempts (`journalctl -u sre-agent`, then `systemctl reset-failed`). The portal
itself is restarted by hand (`systemctl restart sre-web`; *Restarting the portal* below).

**By hand.** `sre-web-tool …` (`sbin/sre-web-tool` of a checkout, `/usr/sbin/sre-web-tool`
of the `sysreseval-web` package; `python3 -m sreweb.tool` from the sources) talks to the running
portal through its administration API (`[admin] token`, loopback only by default; `--config`,
`--url`, `--token` override the configuration):

```
sre-web-tool list                 # one line per host: state, projects/max, load, terminals, occupied by, uptime, last error (why it does not answer, or why its saved projects are unusable)
sre-web-tool status               # spare capacity, hosts awake vs the floor, active hours, hosts waking, the state file
sre-web-tool costs                # what a project of each lab costs a host (memory, processors): measured, else declared by the lab
sre-web-tool add a03 --url https://10.0.0.13:8451 --token … [--mac … | --wake-command …] [--max-projects 25] [--power] [--instructors-only] [--priority 0:0] [--total-usable-capacity 100]
sre-web-tool remove a03 [--force] # refused while the host has projects (--force leaves them to the agent's idle reaper)
sre-web-tool disable a03 | enable a03   # disable: no new project on the host, the running ones go on until their users close them; enable also cancels a drain (the one the host asked for itself too)
sre-web-tool wake a03 | poweroff a03 | drain a03   # drain: no new project, powered off once the last project is closed
sre-web-tool allow-local-drain a03 | forbid-local-drain a03   # whether the host may ask for its own drain (sre set-drain there), until its next boot
sre-web-tool priority a03 1:0     # group:order: a new project goes to the lowest group that has an available host, then to the lowest order among its hosts without project
sre-web-tool usable-capacity a03 50   # the share of the memory and processors of the host its projects may fill, in percent (capacity = "resources")
sre-web-tool reset-settings       # the priority and the usable capacity of every host back to the values of the configuration
sre-web-tool group-priorities     # the hosts associated with users and user groups (Group priority… of the Pool page): id, users, hosts, reserved, by whom, since when
sre-web-tool remove-group-priorities --all | ID… | --group KEY…   # remove them: all, those of the ids given, or those that name a user group (department:info1, directory:…, custom:…; a bare name is a department)
sre-web-tool restart a03 | --all [--wait] [--timeout 180]   # the agents restart themselves (new code), the projects stay
sre-web-tool preload a03 | --all | --failed   # the hosts pull the Docker images of the labs, max_preloads of them at a time
sre-web-tool close-inactive-labs [--instructors] [--exams] [-n | --dry-run] 24h   # close the web projects whose owner has not acted for that long (below)
sre-web-tool forget-hints --all | [--user LOGIN]… [--lab LAB]…   # forget the hints the students took, which the portal remembers to pass them on to their other projects of a lab (below)
```

`list` shows `config` or `added` per host; a config host removed by hand comes back, enabled,
with `enable`. `--json` gives the raw rows. The instructors have the same actions on the
**Pool** page of the portal (`/pool`, see *Instructors* below), except `add` and `remove`, which
stay with the token. The tool does not make the associations of *Group priority* (the dialog of
the Pool page does): it lists and removes them. `remove-group-priorities` takes exactly one of
its three forms and prints the ids removed (`--json`: `{"removed": [...]}`); `--all` and
`--group` with nothing to remove end with status 0 (a cron line stays quiet about an empty
list), an id that names no association is an error (status 1, the other ids are removed).

**Closing the projects nobody uses.** The idle timeout of `[pool]` closes a project nobody
touches, but a page left open in a tab, a terminal or a display keeps a project alive for ever.
`sre-web-tool close-inactive-labs TIME` closes the web projects whose owner has not acted for
TIME (`24h`, `90m`, `1d`, or a number of seconds). What counts is the *Last action* column of the
Watch page: typing in a terminal, an answer, an evaluation, a state, a key, a click or the wheel
on the project page, by the owner or by a participant of a shared project. An open page alone is
no activity, and a project in which nothing was ever done counts from its start. Each project is
closed the way its Close button closes it (the evaluation its lab asks for with
`eval_before_exit`, then the stop), in the background, eight at a time, in the name of the
instructor `sre-web-tool`; the projects being closed are greyed on the Watch page. The tool waits
for the closes (`--timeout`, an hour by default), prints `N closed, M failed`, and ends with
status 1 when a close failed or did not end in time. Kept:

- the projects of the instructors, unless `--instructors`. An owner whose role the agent does not
  know counts as an instructor: the agent learns the role when the project is created, so this
  is a project started before its agent had this version, until its owner opens it again. Debug
  and instructor-mode projects are an instructor's in any case;
- the exam projects (an exam of the web site, or any project of a host in exam mode), unless
  `--exams`;
- always: the projects of the Qt GUI (the agent knows nothing of their activity; those of a
  user who logged out of the host are closed by its agent with `close_local_projects_on_logout`,
  *The local projects of a user who logged out* above), those of an
  agent older than this command (it does not tell the activity: *agent too old*), and those a
  close of the Watch page is already stopping.

`-n` / `--dry-run` closes nothing and prints the projects that would be closed, those kept with
the reason, and the hosts that did not answer (their projects were not looked at). `--json`
gives the answer of the portal. With nothing to close the status is 0, so a nightly cron line
only speaks when it closes something or fails:

```
30 3 * * *  sre-web-tool close-inactive-labs 24h
```

The call is an `admin` line of the connection log with what was asked (`inactive`,
`instructors`, `exams`, `dry_run`) and the numbers (`count`, `kept`), without a login or a lab;
the token alone may make it (not the Pool page).

**The hints of the other projects of a lab.** The hints of a lab are taken per project
([Hints](lab-authoring.md#hints--hint)), so a student who starts a lab twice could read every
hint in one copy and answer in the other. The portal is the one place that knows the projects of
every host, so it carries the hints over (`[hints] transfer`, on by default):

- the agent of each host tells the levels of hints taken in each of its projects whose lab has
  hints, the projects of the web site and those of the Qt GUI of the host alike (`GET /v1/hints`,
  asked again whenever the `hints_serial` of its status changes): hashes of questions and
  numbers of levels, never a text;
- the portal remembers them per student and per lab file: for each level, in which project it
  was seen, when it was first seen there and when that project was last seen running with it.
  Two projects are copies of one lab when they run the same lab file, links resolved, whatever
  the host. A project is a host and a running lab name (two projects started in the same second
  on two hosts have one name);
- each project is then given what the other projects of its student and lab hold
  (`POST /v1/hints`, one project per request), and the agent of its host runs `sre
  transfer-hints` ([CLI](cli.md)), which writes in the log of the project the levels it lacks
  among those its lab allows. The period is the lab's (`hint_transfer_period`, `"4h"` when the
  lab says nothing): the portal applies none. The open pages of the project follow at once, as
  after a hint taken on one of them.

A hint taken on a page is passed on at once; one taken in the Qt GUI of a host, at the next
status of that host (a few seconds). A project started or restored is given the hints of the
others as soon as it exists, before its page is open. A project whose exam is over is given
nothing, like a project being closed.

What is remembered outlives the projects (a copy started after the first one was closed is given
its hints) and the portal: one small JSON file per student in the directory `hints/` beside
`[admin] state_file`, written through a temporary file renamed over it; without a state file it
lives in memory and a restart forgets the hints of the projects that are closed. `[hints] keep`
bounds how long a level is remembered after the project it was taken in was last seen running.
`sre-web-tool forget-hints` forgets by hand: `--all` (for instance from a cron before a graded
session, so that the hints of the practice sessions do not follow the students into it),
`--user LOGIN` and `--lab sre/dhcp.py` (each may be given several times; both together: those
students in those labs). It prints how many levels were forgotten and ends with status 0 when
there was none. The hints of a project that still runs are learnt again at the next round: the
command is for the hints of the projects that are closed. The call is an `admin` line of the
connection log with the numbers only (`count`, `logins`, `labs`), and the token alone may make
it.

`sre-web-tool status` has one line about them: `hints: 12 level(s) taken by 5 student(s)
remembered for ever, kept in /var/lib/sre-web/hints; 7 given to other projects since the portal
started`, with the agents that do not tell their hints (older than this) named at its end, and
`NOT SAVED in …` when the directory cannot be written.

Limits:

- only the hosts whose agent the portal reaches take part. While the portal is down nothing is
  passed on; at its return it learns the levels of the projects that still run, as taken then;
- the times are the portal's: a level is taken when the portal first sees it, and seen as long
  as its project runs. The clocks of the portal and of the hosts are expected to agree (NTP):
  the period of a lab is counted from the start of the project, which its host dates;
- a question whose hash depends on the drawn values is another question in another copy: its
  hints are not found again (`sre check` names such questions);
- a hint a participant takes in a shared project is the owner's, as it is for the grade; a
  shared account, the screen of a classmate and a second account are out of reach;
- every agent must have this version: the hints of the projects of an older agent stay where
  they were taken, and its projects are given none;
- a pool host renamed in `web.toml` makes its running projects "another project" for
  themselves: they are given their own hints once, which changes nothing.

**Restarting the portal.** What is changed by hand, with the tool or on the Pool page, is kept in
`[admin] state_file` (`pool.json`, written at every change through a temporary file renamed over
it) and merged with the `[[hosts]]` of `web.toml` at every start, so that a restart of the
portal leaves the pool as it was:

| Kept | How |
|---|---|
| the hosts added and removed by hand | `added` (the whole entry, its token included: the file is `0600`), `removed` |
| a host enabled or disabled by hand | `enabled` / `disabled`: the hosts whose flag differs from the `enabled` of their `[[hosts]]` entry, in both directions (a host of `DISABLED_ROOMS` enabled for a class stays enabled) |
| a drain | `drain`, with the time it was asked; over when the host is gone, or was booted again while the portal was stopped (a drain the host asked for itself is not in the file: its agent says it again at every poll) |
| a priority set by hand | `priority`: per host, the `value` set and the `configured` one, the `priority` of its `[[hosts]]` entry at that time, both written `"group:order"`, for the hosts where the two differ |
| a usable capacity set by hand | `total_usable_capacity`: per host, the `value` set and the `configured` one, two percentages, in the same way |
| the group priorities | `group_priority`: the associations of *Group priority*, each with its `id`, its `logins`, its `groups` (the keys `kind:name`), its `hosts`, `restricted`, and who made it and when; kept until removed, a host that left the pool staying named (without effect) |
| a wake in progress, the pause after failed wakes or after a power off, a power off or a restart sent | `clocks` (written within one poll and when the portal stops); each is dropped at the start when too old to mean anything |

The file only holds what differs from the configuration, and **an edit of the configuration
wins**: a flag set by hand holds for as long as the `enabled` of that host in `web.toml` is what
it was then. Once the file says the same (the room taken out of `DISABLED_ROOMS`, for instance)
the entry is dropped at the next start, and a later edit of `web.toml` is followed again; so is
the entry of a host that is no longer in the pool (one line of the journal each). A priority
set by hand follows the same rule: it holds for as long as the `priority` of that host in
`web.toml` is the one it was set over, and is dropped once `web.toml` gives the host another
priority (which is then used) or the same one; so does a usable capacity set by hand
(`sre-web-tool usable-capacity`, the Pool page). `sre-web-tool reset-settings` and *Reset to
initial settings* of the Pool page drop both kinds of entries for every host at once: each host
is back to the priority and the usable capacity of its `[[hosts]]` entry (of the entry it was
added with, for a host added by hand); what else was changed by hand stays (a host enabled or
disabled, a drain, the hosts added and removed, the group priorities). The start logs
`pool state read from …: 0 removed, 0 added, 21 enabled and 1 disabled by hand, 0 draining, 12
priorities set by hand, 0 usable capacities set by hand, 2 group priorities`.

A state file that cannot be written (a read-only directory, a container without its volume) would
lose all of this at the next restart: the portal says so in its journal at the start and at every
failed write (`pool state NOT saved in …`), `sre-web-tool status` prints `pool state: NOT SAVED
in …` instead of the path, and the Pool page shows it in red above its table. In a container,
`/var/lib/sre-web` must be a mounted directory the `sre-web` user may write; the systemd units
provide it (`StateDirectory`). A file the portal cannot read (edited as another user, or no
longer a JSON object) is not written over: it is renamed `pool.json.unreadable`, said in the
journal, and the pool starts from the configuration; edit the file with the portal stopped and
leave it to the `sre-web` user.

Not kept: the idle clock of `idle_host_timeout` (it counts again from the start), and what is
listed under *Limitations* (the presentations, the focuses, the open sockets: the pages reconnect
by themselves, a terminal with its Reconnect button). The exams, the custom groups, the
connection log and the archives are in the database; the sessions are in the browsers' cookies
(`secret`).

### A pool of virtual machines

The pool hosts may also be virtual machines of one large server (Proxmox VE, libvirt…): a
small virtual machine for the portal, always on, and a number of agent machines cloned from one
template (Debian, Docker, the `sysreseval` and `sysreseval-agent` packages, the Docker images of
the labs already pulled). A virtual machine that is stopped uses no memory of the server, so
the elastic pool is what adjusts the resources to the load: the agent machines are started when
the spare capacity drops and powered off when idle, as the workstations are.

**Starting and stopping the machines.** A `wake_command` per host starts its machine through the
API of the hypervisor; the command is run by the portal (user `sre-web`) without a shell, the
`{name}` and `{mac}` of the host substituted, and a non-zero exit counts as a failed wake (retried
after 1, 2, 4… up to 30 minutes). With Proxmox, an API token whose role holds `VM.PowerMgmt` alone,
on a resource pool holding the agent machines:

```sh
#!/bin/sh
# /usr/local/bin/pve-start VMID: start a virtual machine through the Proxmox API
. /etc/sreweb/pve.env    # PVE_URL=https://pve:8006  PVE_NODE=pve  PVE_TOKEN='sre-web@pve!wake=<uuid>'
exec curl -fsS -X POST -H "Authorization: PVEAPIToken=$PVE_TOKEN" \
  "$PVE_URL/api2/json/nodes/$PVE_NODE/qemu/$1/status/start"
```

The machine is powered off from inside: `power = true` on the host, `allow_power_off = true` in
its `agent.toml` (`power_off_command = "systemctl poweroff"`: the guest halts, the virtual
machine stops and its memory goes back to the server) and `idle_host_timeout` in `[pool]`. A
virtual machine boots in less time than a workstation: `wake_timeout` can be shorter. In a
container, the portal needs the script and `curl` inside it.

```toml
[pool]
project_memory_mb = 2048        # measured on the heaviest lab, with a margin
spare_projects = 15             # about one class arriving at once
min_hosts_up = 1
active_hours = "07:30-19:30"
wake_timeout = 90
idle_host_timeout = "20m"
idle_timeout_authenticated = "3h"

[[hosts]]
name = "vm01"
url = "https://10.0.10.11:8451"
token = "..."
max_projects = 12
wake_command = "/usr/local/bin/pve-start 111"
power = true
priority = "1:0"                # vm02 = "2:0", vm03 = "3:0"…: one group per machine, filled and started in that order, powered off in reverse
```

**Packing.** Inside a group a new project goes to the least loaded host: right for
workstations, each with its own processors, but on one server the virtual machines share the
processors, and spreading the projects keeps every machine busy with a few of them until the end
of the session, so none goes idle. Give **each machine its own group** (`priority = "1:0"`,
`"2:0"`, `"3:0"`…, *Priorities* above): the group being strict, a new project goes to the first
machine that still has room, whatever the load of the others. The projects gather on the fewest
machines, the others empty as their projects end, and `idle_host_timeout` powers them off, the
highest group first. The user's own session (`follow_local_sessions`) and a host named by an
instructor come first as before. A burst of starts then lands on one machine at a time, whose
agent runs `max_concurrent_starts` of them at once (`agent.toml`, `2`): raise it on a large
machine. Projects are never moved from one host to another: `sre-web-tool drain` empties a
machine by hand (no new project, powered off once empty). Workstations and virtual machines mix
in one pool: the workstations share a group, each virtual machine has its own.

`[pool] placement = "pack"` of 0.18 asked for this for the whole pool; that key is no longer
used. A `web.toml` that still has it loads (`"spread"` silently, `"pack"` with a warning in the
journal at the start of the portal), and the machines are packed again once each has its group.

**Memory.** `max_projects` counts projects, whatever their size, and the labs differ a lot (a
few containers for some, more than thirty for others). With `project_memory_mb` (the memory one
project may need, in MiB) the portal also reads the available memory of each host
(`MemAvailable`, in the status of its agent) and gives it no more new projects than that memory
holds of them: `mem_available_mb // project_memory_mb`, less the starts in flight (a project
being started counts until a status asked after the end of its start, since its containers may
not show in the reading yet), and never more than `max_projects`. A host whose memory holds no
more project takes none, by the automatic placement or named by an instructor (503 "not enough
free memory"); the spare capacity of the elastic pool counts the same slots, so a machine
running short of memory makes the portal start the next one. Measure a project of the heaviest
lab you run (`free -m` before and after, or `docker stats --no-stream`) and add a margin; `0`
(the default) leaves the memory unchecked, and a host whose agent does not send it (older than
the key) is not checked either. `sre-web-tool list` shows the free memory of every host (FREE
MEM) and `(memory full)` after the state of a host that takes no more project for want of memory;
`sre-web-tool status` prints `memory per project: 2048 MiB (memory full: …)`;
the Pool page has a *Free memory* column, the flag *memory full* and the same summary.

**Container engines.** A pool host runs its projects with Docker (through Kathara), with
rootless Podman, or with both: `container_engines_allowed` of the `params.py` of the hosts
(*Both engines on one host* in [Installation and Setup](installation.md)). The agent of each host tells the portal the
engines it allows and its default one (`engines` and `default_engine` of its status), which
the Pool page shows in its *Engines* column. A lab may accept only some engines (its
`container_engines` attribute, given by the lab list once `sre make-titles` has stored it in
`titles.json`), and the placement of a project then only looks at the hosts that allow one of
them: on a pool where a few hosts keep Docker beside Podman, the labs that need it go there
by themselves, for a student as for anybody. The portal never chooses the engine: the host
starts the project with the first of its engines that the lab accepts, unless an instructor
named one on the Open page. When no host can run the lab the start is refused, a student
being only told that no host is available for this lab. A host whose agent tells no engine
(an older version) is never left out. Two limits: the elastic pool does not look at engines
(it does not wake a host because the hosts that are up lack one), and a start that names an
engine does not ask the flavor form of the lab. The web site never tells a student which
engine runs a project; an instructor reads it for every project in the Engine column of the
Watch page, on the card and at the top of the log of a debug project, and `sre status` on the
host names it for every project.

**The load of a host.** `project_memory_mb` is one figure for every lab, sized on the heaviest
one, and nothing counts the processors: a project of thirty routing daemons and one of four idle
machines weigh the same. `[pool] capacity = "resources"` replaces the count by three figures.

- The **weight** of a lab is what the lab declares: the sum of the weights of its machines,
  hidden ones included, 1 being one plain idle container (the `weight` of a machine, else the
  weight of its image, `image_weights` of `params.py`; *Lab authoring*). `sre make-titles` stores
  it in the `titles.json` of the lab directory and the lab list carries it to the portal: it is
  known before the first start of the lab.
- The **usage** of a running project is measured by the agent of its host (`[usage]` of
  `agent.toml`, every 15 s): the containers of the project (one request to the Docker daemon on
  its socket: the containers Kathara labelled; on a host whose container engine is Podman, the
  machines of the project are the scopes of a slice of the cgroup tree, which the agent lists
  without asking anything), the memory of each (its working set: `memory.current`
  less the inactive file pages, as `docker stats` shows it) and its processor time, read in its
  cgroup (version 2). A project is *settled* once the set of its containers has not changed for
  two minutes: the boot of the containers is left out, and its processor figure is the mean
  number of cores it used since then. The agent also tells the processors and the memory of its
  host, and the cores the whole host uses. A host without Docker socket (with Podman: without
  the user manager of the account of the engine) or without cgroup version 2 gives no figure
  (one warning in the journal of the agent): its labs keep their declared weight. The figures
  mean the same with both engines (the same lab measured on one host: 35.7 MiB with Docker,
  35.3 with Podman), so a pool may mix them.
- The **cost** of a lab is what the portal sets aside for one more project of it, in MiB and in
  cores. Once three projects of the lab have been measured: the 80th percentile of what its
  last forty projects used (their memory at its highest, their mean processor use). Before
  that: its weight by `weight_memory_mb` and `weight_cpu` (and never less than what one or two
  measured projects used). A lab without weight that was never seen: `project_memory_mb`
  (512 MiB when it is 0) and 0.2 core.
- The cost is kept **per container engine** on a pool whose hosts do not all run the projects
  with the same one (*Both engines on one host* in [Installation and Setup](installation.md)). Each measure says which
  engine runs its project (the one the project records, else the default engine of its host),
  and a project that would run with an engine is counted for the 80th percentile of the last
  forty projects of the lab measured **with that engine**, once three of them were; until
  then for the cost of the lab, every engine together. The weight a lab declares stays one
  per lab. The two engines do not charge a project the same memory: the file pages of an
  image are charged to the first project that reads them, which is one project per host with
  Docker, and with Podman the first project of each uid range of the host, each range having
  its own copy of the image. On four workstations just set up (`sre/dhcp.py`, twelve machines
  running systemd): seven Docker projects of eight used 117 to 120 MiB and the first one of a
  host 515, the four Podman projects 522 to 525 MiB each, every one of them the first of its
  range (a later project of a range that had run the lab: 98 MiB); the cost of the lab was
  120 MiB with Docker and 525 MiB with Podman, where one cost for the lab gave 524 MiB on
  every host. A pool with one engine has the costs it always had.

The load of a host is then, from the last status of its agent:

```
memory free  = MemAvailable - memory_reserve_mb - the costs of the starts in flight
cpu used     = max(the costs of the labs of its projects, the cores the host really uses)
               + the costs of the starts in flight
cpu capacity = its processors x cpu_target
fill         = max(1 - memory free / (MemTotal - memory_reserve_mb), cpu used / cpu capacity)
```

The costs of the labs of its projects are taken each with the engine that runs the project. A
host takes a project when it is below its `max_projects`, its free memory holds the memory of
the lab and its processors the cores of the lab, with the engine the project would run with
there (the one an instructor asked for, else the first engine of the host that the lab
accepts): two hosts of different engines are judged each by its own cost.
**A host without project always takes one** (a
lab larger than every host still starts, and an idle pool never refuses more than the count
did). The hosts of a group are ranked by their `fill` in place of `projects / max_projects`, a
host without project counting for 0, so that the order of the priorities still tells the empty
hosts apart. The memory is the one the host really has left: it sees everything that runs there,
and the cost of a lab only stands for the starts in flight, whose containers do not show yet.
The processors are counted, not read: the mean use of a lab says what its projects will need,
where the reading of one instant says what they do now; the cores the host really uses are a
floor, for what no project accounts for (the Docker daemon, a container gone wild). `cpu_target`
below 1 leaves room for the bursts: the starts, the evaluations. A host named by an instructor
is refused with 503 "not enough free memory" or "not enough free processor time". A host whose
agent does not tell its size (older than these figures) is judged by its number of projects, as
before, in the same pool.

`max_projects` stays a ceiling in this mode: a host never takes more projects, however much
memory and processor time it has left. Its default, `25`, suits a classroom workstation; give a
large server its own (`max_projects = 256` in its entry, `ROOM_MAX_PROJECTS="srv1=256"` of
[`make-web-hosts.sh`](installation.md#a-whole-site-at-once-scriptsmake-web-hostssh)), and no more
than its engine can run at once: every project of the Podman engine takes one of the
`podman_uid_ranges` uid ranges of its host.

**The share of a host.** `total_usable_capacity` of a `[[hosts]]` entry says how much of the
host its projects may fill: a percentage, an integer from 1 to 100, `100` (the whole host) by
default. The host then counts as a machine that share of its size:

```
share           = total_usable_capacity / 100
memory capacity = (MemTotal - memory_reserve_mb) x share
memory free     = MemAvailable - memory_reserve_mb - (MemTotal - memory_reserve_mb) x (1 - share)
                  - the costs of the starts in flight
cpu capacity    = its processors x cpu_target x share
```

What is in use on the host counts against its share, whoever uses it (the memory is the one the
host has left, the cores those it really uses when that is more than its projects are counted
for): with `memory_reserve_mb = 1024`, a host of 16000 MiB at 50 has a capacity of 7488 MiB and,
with 4000 MiB in use, 3488 MiB free for new projects, where the whole host has 10976. Everything
else is as above: the same test for one more project, the same `fill` (a host at 50 is twice as
full at the same load, so the others of its group are preferred), the same free slots for the
elastic pool; a host without project always takes one, and `max_projects` stays a ceiling.
`sre-web-tool list` shows `(capacity 50%)` for a host that is not at 100, the Pool page has a
*Capacity* column (the whole host) and a *Usable capacity* one (the share), and the CPU column
of both tells the cores of the share. The key counts for nothing with `capacity =
"projects"`, where `max_projects` is what a host holds. It is changed without a restart on the
Pool page (the value of the *Usable capacity* column, or *Usable capacity…* for the selected
hosts) and with `sre-web-tool usable-capacity a03 50`: kept across the restarts of the portal,
until the `total_usable_capacity` of the host in `web.toml` changes (*Restarting the portal*
above), or until *Reset to initial settings* of the page (`sre-web-tool reset-settings`);
`ROOM_USABLE_CAPACITIES` of [`make-web-hosts.sh`](installation.md#a-whole-site-at-once-scriptsmake-web-hostssh) writes the shares of whole rooms, or of single machines, into
`hosts.toml`.

**A host with a virtual machine.** A host that allows the `kathara-kvm` engine runs with it, in
a virtual machine, the labs its other engine cannot run (*kathara-kvm engine* in
[Installation and Setup](installation.md)). Its agent and the portal treat those projects, and that machine, as follows.

The projects are **measured in the machine**. Their containers, and the cgroups of those, are
in the guest, where the agent reads nothing: it asks the Docker daemon of the machine which
containers Kathara runs, then each one's figures (one reading of its statistics: the same two
files, read by the daemon). The `usage` rows of these projects therefore mean what the others
mean, and the cost of a lab is learned for this engine as for the two others. The agent asks
on a socket of its own, which the relay of the machine opens while it runs
(`kvm_observe_socket` of `params.py`): a question there is not a use of the machine. So the
measures never start the virtual machine and never keep it running, and they are only made
while the host has a project of that engine.

One thing is added to the memory of such a project: **9 MiB per container**. Docker keeps a
helper process for each container outside the container's own group, and the kernel some
memory. On a host the free memory shows it; in the machine nothing does, and it decides how
many projects the machine holds: a project of `nfs.py`, six small machines, holds 27 MiB in
its containers and costs its virtual machine 65 (measured, 9.0 to 9.3 MiB per container).
The cost of a lab with this engine is therefore higher than with the others. Until three
projects of a lab were measured in a machine, its cost there comes from what is known
otherwise, with the same 9 MiB added per container: the containers of its projects measured
with another engine, else as many as its declared weight (a machine weighs 1 at least). That
is too much rather than too little: during the first minutes of the first class of a lab the
machine takes fewer projects than it holds, and the others wait for the measure.

The machine **counts on its host for what it holds**. The host gives the guest memory as the
guest touches it, and the guest gives back what it no longer uses: its file cache above
`kvm_cache_mb` of `params.py` (512 MiB), the memory of a project that ended (*The memory of
the virtual machine* in [Installation and Setup](installation.md)). What the machine holds is already missing from the
available memory of the host; the agent tells it, with the most the machine may take
(`kvm_memory_mb`) and that cache, and the portal sets aside what the machine may still take
without one more project:

```
hold                = kvm_cache_mb, at most what the machine has left to take   (the machine runs)
                      vm_memory_reserve_mb + kvm_cache_mb         (down, a project being started in it)
                      0                                           (down)
memory free         = MemAvailable - memory_reserve_mb - hold - the costs of the starts in flight
left in the machine = kvm_memory_mb - vm_memory_reserve_mb
                      - the costs of the labs of its projects and of the starts in flight there
```

A project that would run in the machine is taken when its cost holds in what the machine has
left (a machine without project always takes one), when the host has the memory for it —
its cost, plus `vm_memory_reserve_mb` and the cache when the machine is down, since that
project starts it — and when the processors of the host hold its cores. Every other project
is judged as above. On a workstation of 16 GiB, a virtual machine with six projects of
`nfs.py` holds 1.5 GiB of the host and counts for 2 GiB, where it counted for 4 GiB before
its guest gave memory back. `vm_memory_reserve_mb` (1024) is what the guest needs for itself:
721 MiB measured with no machine of a lab (its kernel, its Docker daemon), and the 256 MiB
the machines of the labs must leave it (`kvm_spare_mb`).

With `kvm_cache_mb = 0` on a host, or an agent older than this, the guest keeps its file
cache, which ends up filling the machine whatever its projects use, and the machine counts
for **all the memory it may take** from the moment a project is being started in it until
it stops, `kvm_idle_seconds` after its last project: the hold is then `kvm_memory_mb` less
what the machine holds now (the whole of it while it is being started), the projects of the
machine take no other memory of the host, and the project that starts the machine needs the
whole `kvm_memory_mb` free there.

A host whose machine holds no more project is *vm full* on the Pool page and in `sre-web-tool
list`, and named by `sre-web-tool status`; the tooltip of its Flags cell tells what the machine
may take, what it holds and what it has left. The labs that run in the machine then go to
another host; when there is none, the start is refused as any start without room is (`no host
available for a new project`: a student is told nothing of engines, nor of a virtual machine),
and an instructor who names the host reads `the virtual machine of the host s17 is full`. The
other labs still start there. The elastic pool does not wake a host because a machine is full:
its free slots are room on the hosts, for projects like those running. With `capacity =
"projects"` the machine is shown and decides nothing, and a host whose agent is older than
these figures is judged as before, such a lab being counted in the memory of the host.

Whatever the portal counts, **the host itself refuses a project that does not fit in its
machine** (`kvm_room_check` of `params.py`, *A lab that does not fit is not started* in
[Installation and Setup](installation.md)): the virtual machine is asked before any machine of the project is made. The
start on that host then ends with the result `full` instead of `created`: nothing was started
there.

**The portal then asks the next host**, in the same request: the placement is run again
without the hosts already asked, and the answer of the next one follows in the same stream.
The student sees one start, some seconds longer for each host that refused (a refusal takes
one to four seconds, more when it waits its turn among the starts of that host:
`max_concurrent_starts` of its agent), and nothing of the hosts that refused; the `start` line
of the connection log names them (`no_room=`).

A host that refused is remembered for a minute, for the projects of the engine that had no
room (its other engine still takes the labs it runs). During that minute the automatic
placements put it after every other host, whatever the priorities and the loads: the starts
that follow go elsewhere at once instead of asking it first. During the first fifteen seconds
it is not asked at all; after them it is asked again as a last resort, when no other host took
the project. So a student is told that there is no room only on answers at most fifteen
seconds old, and a host is asked in vain once per fifteen seconds at most, however many
students wait. All of it is forgotten as soon as the host has one project less: when a
project is closed there through the portal, or when its agent tells fewer projects than at
its last status. The same holds for the restore of a saved project, among the hosts that have
the saved projects, and for a student logged in at a pool workstation, whose project goes to
another host when the workstation has no room. At most four hosts are asked for one start. A
later host that does not answer is skipped (a warning in the log of the portal). An
instructor who names a host on the Open page gets the answer of that host and no other is
tried.

**When no host has room**, the page shows the line of `sre` (`this host has no room for this
lab at the moment: close a project, or try again later`, which says nothing of engines nor of
a virtual machine) and tries again by itself thirty seconds later; the start slot of the user
is given back, so that this second start is not refused by the limit. While every host that
could take the project has said within the last fifteen seconds that it had no room, a start
is refused by the portal itself (`503`, "no host available for a new project", tried again
after thirty seconds) and no host is asked. With `capacity = "projects"` this is what keeps a class from overfilling the machines:
the students beyond what they hold wait their turn. With `"resources"` the portal refuses
first in most cases (its `503`), and a host only when its own count is the stricter of the
two: it measures the memory of its machine at that instant and keeps room for the projects
being started, where the portal counts the costs of the labs.

On a workstation (16 GiB, 12 cores, 4096 MiB for the machine): a project of five plain
containers used 22.9 MiB by the agent and by `docker stats` in the machine; the machine held
851 MiB of the host with that project (874 MiB resident for QEMU), and 2630 MiB right after
two images had been loaded into it, without any project (2950 of 3072 MiB on another host
after one image); the host was counted 42 % full with the hold, where its memory in use alone
gave 20 %.

A project whose machines have all ended does not keep the virtual machine, which stops: the
project stays listed without figures, its periodic evaluations fail at once (`the machines of
this project no longer run`: a warning of the agent each time) without starting the machine,
and closing it removes it.

The elastic pool counts the same thing: a free slot is room for one more **reference project**,
the mean cost of the projects running now on the hosts the students use (the default cost
without any), and never more than `max_projects` leaves; `spare_projects` therefore keeps its
meaning, "room for that many more projects like those running". A host whose memory or
processors hold no such project is *memory full* / *cpu full* in `sre-web-tool list` and on the
Pool page, and counts for no spare capacity; it may still take a lighter project.

The measures, the costs and their display do not wait for the key: they are on in both modes.
`sre-web-tool costs` and, for an instructor, the *Costs table…* button of the Open page list
every lab the pool heard of with its declared weight, the containers its projects had, its cost
and where it comes from (`measured`, `declared`, `default`); the *Lab costs* button next to it
shows the same columns beside each lab they may start. Once the pool has measured projects with
two container engines, the table and the tool get an *Engine* column (`ENGINE`), and each lab
is followed by one row per engine it was measured with: the projects measured with that engine
and what one more is counted for there (its source is `measured`, or `lab`, shown *as the lab*,
while fewer than three projects ran with it); the columns beside the labs of the tree keep the
row of the lab, every engine together. `sre-web-tool list` and the Pool page
have a CPU column
(the cores the projects of the host are counted for / those they may use). So: leave
`capacity = "projects"`, let a few classes run, read the costs, set `weight_memory_mb` and
`weight_cpu` from the line `one unit of weight: … (measured on this pool: …)`, then switch. The
costs are kept in `pool-costs.json` beside the state file of the pool (a cache: written at most
once a minute and when the portal stops; lost, they are learned again; each measure there names
its engine, and those of a file written before that count for the lab alone). On a real host,
`docker stats --no-stream $(docker ps -q --filter label=lab_hash=<the lab_hash of info.json>)`
gives the figures of one project to compare with the `usage` of `GET /v1/status` of its agent.

For the order of magnitude, on a classroom workstation (12 processors, 16 GB; sixteen projects
of fourteen labs on the Debian 13 images, 187 containers, nobody typing, the periodic
evaluations running): a plain container idles at 1 to 3 MiB, an FRR router at 26 to 31 MiB, a
machine running systemd and a service at 20 to 50 MiB; at its highest a lab of 23 plain machines
used 35 MiB, one of 35 routers 598 MiB, an MPLS lab of 25 machines 527 MiB, a Prometheus lab of
6 machines 306 MiB, an AAA lab of 13 machines 587 MiB, and none more than 0.04 core on average,
the whole host 0.5 core. Memory is what fills a host; the processors matter while containers
boot (eight service labs started within ninety seconds took 6.8 cores for a moment, which the
host-wide measure counts at once: the host was then at 81 % of its processor budget) and for
the labs that really compute. Per unit of weight the labs used 3.9 MiB and 0.0003 core: the
defaults of `weight_memory_mb` and `weight_cpu` add a margin, and `image_weights` was set so
that the declared cost of those labs lands within a factor of two of what they used, for most
of them. Listing the 187 containers took 16 ms and reading their cgroups as much; the agent
itself used 50 MB and 0.8 % of a processor (a measure every 5 s). With the memory reserve
raised to leave little room, the host took two more projects of the 35-router lab, refused the
third (503), and still took a small one.

**On the server.** Create only as many agent machines as the memory of the server holds while
they all run (keep memory for the hypervisor and, with ZFS, its cache): the pool would otherwise
start a machine the server cannot hold. Leave the ballooning of the agent machines off (or its
minimum equal to its maximum): stopping whole machines already returns the memory, and a
balloon only reclaims it under pressure. Kernel samepage merging (on by default with Proxmox)
lets identical containers of different machines share pages. Linked clones of the template share
the images on disk; for a new version of the images, rebuild the template or set `[preload]
at_start` in `agent.toml` so that each machine pulls them at its boot (*Pre-loading the images*).
Each clone needs its own name, address, token and certificate ([`make-web-hosts.sh`](installation.md#a-whole-site-at-once-scriptsmake-web-hostssh)). Start the
portal's machine at the boot of the server, not the agent machines: the portal starts them. A
project left open keeps its machine running until `idle_timeout_authenticated` (24 hours by
default): a shorter value lets the machines empty sooner. A project whose page stays open in a
tab is never closed for that: `sre-web-tool close-inactive-labs` from a cron closes the projects
whose owner has not acted for a time (*Closing the projects nobody uses* above).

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
  site with the saved projects (`[saves]`, see *Saved projects*), to a user with a personal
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
  (*Security* below). The hints follow the student from one project of a lab to the others
  (*The hints of the other projects of a lab* above): a hint taken in another project of the
  same lab, on the web site or in the Qt GUI of a pool host, appears in the question of this
  one without a reload, with the text this project has for that level, and the Evaluation tab
  then says *Taken in another project of this lab: 1* under the count or the text of the lab.
  A lab whose file says `no_hints = True` offers no hint: no button,
  nothing in the Evaluation tab. When the hints of the lab **cost points** ([The cost of the
  hints](lab-authoring.md#the-cost-of-the-hints--hint_penalties)), the cost is written beside the button
  before each level, in the language of the page: *Penalty with this hint: -20% of the points of
  this question*, then the cost of the next level with what the hints taken cost now, then
  *Penalty of the hints taken: …*; the question a lab asks before a hint shows it too. The table
  of the Evaluation tab then has two more columns after *Grade*: **Hints** (`-20%` or `-0.5`,
  what the hints of the element remove) and **Final grade** (the grade less that penalty), also
  in the subtotals and the total, the mark being written in the *Final grade* column. The
  student's own evaluation shows the penalties of a self-evaluation.
- **Saved projects** (the link of every page, when the site has them: *Saved projects* above):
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
- **Shared projects** (when the site has them: *Shared projects* above). On the page of a project,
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
  and the custom groups of the Groups page, *User groups* above; every group, one group, or *No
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
- **Archives** (the link in the header, `/archives`): the evaluations collected into the
  database (*The archives of the evaluations* above; without `[access_log.database]` the page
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
  the run). When the portal has the archive files (`[archives] directory`: *The archive files*
  above), that dialog has a button **Archive file…** opening the file of the evaluation over it,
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
  of the pool (one of those the site names, where it names some: *The hosts that build the
  reports* above) from the stored rows (*The archives of the evaluations* above) in the language of
  the page, and is saved by the browser; the buttons read *Generating…* meanwhile, a few seconds
  for a class.
  **Moodle.** When the site names Moodle servers (`[moodle]` of `web.toml`), a fourth button,
  **Moodle…**, sends the PDF report and the mark of each selected student into an assignment of
  one of them, as the feedback file and the grade of that student, with your own Moodle account:
  connect, choose the course and the assignment (a link opens Moodle's form to make one), check
  who gets what, send (*Sending the reports to Moodle* above). Where the site offers it, the way
  **With files** needs no connection: give the grading worksheet downloaded from the assignment,
  check who gets what, and download the worksheet with the grades and the zip of the reports to
  upload in Moodle yourself. The students and the marks of the dialog are those of the Archives
  table; when the reports a host built say otherwise, the dialog says so and sends nothing:
  click **Retry**, and tell the administrator of the site if it says so again.
- **Pool** (the link in the header, `/pool`): every host of the pool, one row per host with its
  state as `sre-web-tool list` shows it (the seconds and the failed attempts of a wake), its
  projects and terminals, its load, its free memory, the cores its projects are counted for
  and those they may use (*CPU*; *The load of a host* above), what the whole host holds for
  projects (*Capacity*: its memory less `memory_reserve_mb` and its processors by `cpu_target`,
  as `14.6 GiB · 5.6 cores`, whatever its share) and the share of it its projects may fill
  (*Usable capacity*: its `total_usable_capacity`, as `50 %`; the tooltip of the capacity then
  tells the usable part), who occupies it, its uptime, its priority
  (`group:order`, *Priorities* above: the lowest is used first), its flags (reserved for
  instructors, power, drain, *local drain* for a drain the host asked for itself and *local drain
  allowed* for a host that may ask for one (*local drain forbidden* when it was forbidden from
  this page; *A drain asked on the host* above), power off sent, restart sent, memory full (`project_memory_mb`,
  *A pool of virtual machines* above; with `capacity = "resources"`: *memory full* / *cpu full*
  for a host whose memory or processors hold no more project like those running, and *vm full*
  for a host whose virtual machine holds no more, the tooltip telling what that machine may
  take, holds and has left: *A host with a virtual machine* above), and where the preload of the Docker
  images is: *preload queued*, *preloading 2/5* with the image as tooltip, *preload failed* with
  the error, and *saves unusable* for a host whose directory of the saved projects is configured
  and cannot be used, *Saved projects* above), the agent's version, the container engines the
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
  what it was installed by and the error of a daemon that did not answer; the agent asks every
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
  *Pre-loading the images* above) and *Allow local drain* / *Forbid local drain* (the bar only:
  whether the selected hosts may ask for their own drain, until their next boot), each acting on every
  selected host its action applies to, one call per host run together (the tooltip says how
  many, the button is disabled when none; *Power off* asks once with the names; the failures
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
  associated with users and user groups (*Group priority* in *A pool of workstations* above):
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
  student took in another project of the lab, passed on to this one (*The hints of the other
  projects of a lab* above), has a `*` after its time, and a line under the table says *\*
  taken in another project of this lab*; the column of the Watch page counts it like the
  others. The reports of the Archives page have the `hints` columns and the *Hints taken*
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
  of the custom groups (*User groups* above).
- **Exams** (the link in the header, `/exams`): the exams of the web site, programmed for an
  audience of logins and/or groups and/or for machines of the pool (the exam of the Qt GUI
  there, without `sre set-exam`), followed and adjusted while they run (*Exams* above).
- **The host and the engine of a project**: two selects of the Open page, both automatic by
  default, so that an instructor who touches neither gets what a student gets. *Host* names a
  host of the pool, with its state and its projects (a host reserved for instructors is said
  so; greyed when it is off or full), or leaves the automatic placement: the least loaded host
  the instructor may use. *Engine* names the container engine of the project, and is shown
  only when the hosts of the pool allow two engines at least (*Container engines* in *A pool
  of workstations*); *Automatic* lets the host choose, as it does for a student. Both only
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
  cost comes from (*The load of a host* in *A pool of workstations*). A lab the pool has never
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
  server, *Web conference* above) opens the rooms: start one for chosen students and groups,
  join a colleague's as a moderator, change its audience, end it. The students put in a room get
  the client in a window over their page.

- **Talk privately**: on a student's project, next to *Focus student on project*: the student is
  invited to a conversation of the two alone, voice and text (a banner, *Join* / *Not now*); once
  they join, both browsers show a private room instead of the class conference, and come back to
  it when the conversation ends (*Private conversations* above).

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

The History page needs `[access_log.database]` (*The connection log* above; without it the page
says so) and has three views, chosen by the *Sessions* / *Events* / *Statistics* buttons of its
toolbar.

The page opens on the **Sessions** view: the log as one row per session (*The connection log*
above: one login from one client address, from its first request to the logout, the idle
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

The **Group** select of the form (shown when a source of user groups is configured, *User
groups* above: the departments, the directory groups and the custom groups, listed by kind as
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
  The terminals of an exam project are recorded by the agent (*The recordings of the terminals*
  above); outside an exam a lab with `record_sessions = True` is recorded by `sre connect`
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
  of the lab allows. The files of the portal (`hints/`, mode 0700, one file 0600 per student)
  hold logins, lab files, hashes, project names and times. Forgetting is asked with the
  administration token, and its line of the connection log holds numbers, no login nor lab.
  A pool host is believed about its own projects: a host that lied would give hints, and what
  they cost, to the projects its students run on other hosts; it would learn nothing from
  them, and it can already do as it likes with the projects it runs. The page of a student is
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
- The session cookie is signed (HMAC-SHA256), `HttpOnly`, `SameSite=Strict`, `Secure` behind
  HTTPS; it lives 14 days from the sign-in (a language change sets it again with its original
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
  a sub-path (`base_path`) trusts what else that host name serves (*Under a sub-path*).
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
  read (*A sign-in request is small* in *`web.toml`*). The WebSockets a signed-in user keeps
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
  the host are not concerned. The files the agent keeps for itself are not there (*The state
  directory of the agent* above). The same holds for the temporary directory of the saves
  (`/var/lib/sre/tmp`), which the agent sweeps at its start: reached without following a
  link, listed and emptied through its descriptor with the removal `sre stop` uses; put a link
  in its place and nothing is swept, with a warning. And the drain a host asks for itself is
  a file of root's there (*A drain asked on the host* above).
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
- What a pool host answers the portal is read within fixed bounds (*What a pool host answers*
  above): its size, its nesting, numbers a browser can read, and the kind of every value the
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
- The rows of the Archives page are what the pool hosts report. A host is believed for the
  evaluations it reports, which are stored under its name (`host`), and it may replace those
  with a re-evaluation; it changes the results of an evaluation another host reported only when
  `[archives] update_hosts` names it (*Re-evaluated archives* above), and a row that was
  replaced says from which host and when, as the portal itself knows them. What this does not
  cover: a host still reports a new evaluation under any login and any project name (the row
  names the host), and the first host to report an archive name keeps that name; a host named
  in `update_hosts` replaces any row. The marks that count are best taken from the hosts the
  site trusts, or checked against the archive files (`sre check-eval`).
- The spreadsheets and the PDF reports of the Archives page are built by one pool host, which
  is sent the evaluations of the selected students for that (*The hosts that build the reports*
  above). Without `[archives] report_hosts` it is any host of the pool, the most available as
  it says itself: a host that claims no load is asked first. With it, the named hosts alone
  are asked and sent these records. Whatever the host, the students and the marks the
  **Moodle…** dialog sends are those of the portal's table: the manifest a host writes is only
  compared with them, and a zip that disagrees is refused whole and told in the portal's log.
  What stays the host's word: the text of every PDF and the content of every spreadsheet,
  which nobody reads again, and so the file a student is given in Moodle beside a mark that is
  right. Name in `report_hosts` hosts no student works on.
- With `[archives] directory` the portal reads the archive files of that directory for the
  instructors (*The archive files* above): the answers of the students, the outputs of the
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
- An instructor can put any host of the pool in exam mode (the machines of an exam, *Exams*
  above): that is what `PUT /v1/exam` is for, and it is logged (`exam_edit`, `hosts`). The agent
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

**The virtual desktops.** Each `Xvnc` listens on TCP port 6000+N on every interface of the pool
host, protected by the MIT cookie of its project only, exactly like the X server of a workstation
configured for the labs (`installation.md`); an nftables rule such as
`nft add rule inet filter input tcp dport 6010-6099 iifname != "docker0" drop` keeps the other
hosts out. On a pool host whose container engine is Podman the machines reach the desktop from
the host itself, not through `docker0`: the rule must let the loopback in too
(`iifname != { "docker0", "lo" }`), or it cuts the Display tab of every project. The RFB socket of a desktop is reachable by root only (the agent); the window manager
runs as `sreweb-x11` with no menu, no launcher and no key binding running a program of the host;
the browser reaches a desktop through the owner check of the portal and of the agent.

- **The Moodle account of an instructor** (*Sending the reports to Moodle*). The password typed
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
  through a single sign-on only, the way *With files* makes the two files to upload there by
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
  (`sre-web-tool restart --all` for the agents, see *Restarting the agents* above; the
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
- The `ports` of the bridged machines are bound on the pool host and shown with its name.
- The exam mode of the Qt GUI (`exam.json` on a host) still excludes that host from the pool,
  whoever wrote the file: the web site has its own exams (*Exams* above), per student, and can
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
`--base-path /sre` gives the portal that `base_path` (*Under a sub-path*): the URL printed and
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
