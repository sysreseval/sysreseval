# Web portal configuration

The portal and its agents are installed with the rest of SysResEval: see
[The web portal](installation.md#the-web-portal) in *Installation and Setup*: the guided set-up
`scripts/install-web.sh`, the installation by hand from a checkout, the Debian packages, the
certificates of the pool (mutual TLS) and the files of a whole site at once
(`scripts/make-web-hosts.sh`).

This page is their configuration: `agent.toml` on every pool host, `web.toml` on the machine of
the portal, then what a site may set up with them, one section each. What the portal and the
agents are, and what the users see, is in [Web portal](web.md).

## `agent.toml`

| Key | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8451` | the address the agent listens on; the example file has the loopback too (a portal on the same machine). For a pool host the portal reaches over the network: the address of a management interface the students do not reach, with `allowed_clients` and `tls_ca`; `0.0.0.0:8451` is every interface, the Docker bridge the students' containers reach included |
| `token` | required | the shared secret of this host, repeated in the portal's `[[hosts]]` entry (32+ characters). The value of the example file (`change-me-…`), which everybody can read, is refused: the agent does not start (exit status 78) and says which key to change. The file that gives it (`agent.toml`, or the one it imports) must be closed to the other users of the host (mode 600 or 640): whoever reads the token speaks to the agent, a root process, as the portal does. The agent of a host does not start while others can read or write that file (exit status 78; the message names the file and its mode); a file without the token may stay readable |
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
| `[display]` | `enabled = false` | one virtual X desktop per project whose lab has an `x11_host` machine, shown in the Display tab (see [The Display tab](web.md#the-display-tab)): `user` (`sreweb-x11`, the unprivileged account the X processes run as), `xvnc_command` (`Xvnc`, TigerVNC), `window_manager_command` (`openbox`, `""` = none), `geometry` (`1280x800`), `depth` (`24`), `frame_rate` (`30`), `first_display` / `last_display` (`10` / `99`: display `:N` listens on TCP port 6000+N for the containers), `runtime_dir` (`/run/sre-agent`: the RFB sockets and X authority files), `start_timeout` (`10` s for the X server to come up) |
| `[preload]` | `at_start = false` | the Docker images of the labs pulled by the agent (`sre preload-images`) when the portal gives the host its turn (see *Pre-loading the images* below): `at_start` (the agent asks for a preload each time it starts; `sre-web-tool preload` asks by hand in any case), `paths` (the lab files and directories scanned; default: the lab directories of the installation), `timeout` (`"2h"`: a preload still running after this long is stopped), `from_other_stores` (`false`; `true`: the agent runs the preload with `--from-other-stores`, so that on a host with several container engines an image is downloaded once and copied from one store to the other), `uid_ranges` (`0`; `N`: the agent runs the preload with `--uid-ranges N`, so that with the Podman engine the first project of each of the first N uid ranges of the host does not wait for the copy Podman makes of its images), `min_free_space` (`"10G"`; `"0"`: no check: no image is loaded into a store whose file system has less than that free, see below), `prune` (`false`; `true`: each preload of the agent ends by removing, from the stores it fills, the images that no lab of the host names and no container was made from: *Removing the old images* below). The container engines whose images are pulled are chosen in `params.py` (`agent_preload_engines`, `agent_preload_engines_by_host`) |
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

## `web.toml`

| Key | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8450` | behind a reverse proxy: the loopback |
| `public_url` | none | the URL the users type (the `Origin` of the WebSockets is checked against it) |
| `base_path` | none | the sub-path the site is served under, e.g. `"/sre"` for `https://www.example.org/sre/` (*Under a sub-path* below); none: the root of the host name |
| `secret` | required | signs the session cookies (32+ random characters). The value of the example file (`change-me-…`), which everybody can read, is refused, as are the example values of `[admin] token` and of the `token` of a `[[hosts]]` entry: the portal does not start, and `sre-web-tool` says which key to change (a random value: `openssl rand -hex 32`) |
| `trusted_proxies` | `[]` | proxy mode: the addresses or networks of the reverse proxy, the only peers whose identity headers are trusted (the TCP peer address, never `X-Forwarded-For`); required in that mode. In every mode, the connection log takes the client address from the `X-Forwarded-For` header of these peers |
| `languages` | `["en", "fr", "de"]` | the languages offered at login, the first one by default |
| `tls_cert`, `tls_key` | none | own TLS instead of a proxy |
| `[auth] mode` | `anonymous` | `anonymous`: a pseudonym `guest-xxxxxxxx` per browser (the user may type a display name); `ldap`: the directory account; `proxy`: the identity the reverse proxy passes in headers (below) |
| `[auth] administrators` | `[]` | the logins of the administrators: instructors who may read the connection log on the History page ([Administrators](web.md#administrators)); a login that is not an instructor gets nothing. By group: `administrator_groups` / `administrator_group_filter` of `[auth.ldap]`, `administrator_groups` of `[auth.proxy]` |
| `[auth.ldap]` | | `uri`, then either `bind_dn_template = "uid={login},ou=people,…"` (bind as the user) or `search_base` + `search_filter` (+ `bind_dn` / `bind_password` of a service account) to find the user first; `attr_fullname` (`cn`), `attr_mail` (`mail`), `attr_group` (none; the attribute holding the student group, e.g. `departmentNumber`, its first value: the Group column and filter of the Watch page); the instructor tests (below): `instructor_groups` (DNs; `memberOf`, or `group_filter = "(member={dn})"`), `instructor_filter` (`"(gidNumber=2000)"`, `""` = none), `group_search_base` (none = no membership test) + `instructor_group_filter` (`"(&(objectClass=posixGroup)(gidNumber=2000)(memberUid={login}))"`); the administrator tests ([Administrators](web.md#administrators)): `administrator_groups` (DNs, tested like `instructor_groups`) and `administrator_group_filter` (a group search under `group_search_base`, none by default); the connection: `ldaps://` or `ldap://` + `start_tls`, the server certificate always verified against the system CA store or `tls_ca` (the absolute path of a PEM file: a CA bundle, or the self-signed certificate of the server itself) and the host of the `uri` against the names of the certificate (`subjectAltName`, else the CN: name the server as its certificate does, not by address); a plain `ldap://` without `start_tls` is refused at startup unless `allow_cleartext = true` (the passwords in LDAP mode, the roles, groups and administrators in every mode would travel unprotected); `timeout`. The login attribute: `attr_login` (none = the attribute of a `search_filter` of the form `(attribute={login})`, else the RDN attribute of `bind_dn_template`); in LDAP mode the identity carries its stored value, whatever case the user typed (the directory matches `Bob` for `bob`: one user, not two), and the Groups page (*User groups* below) lists the people by it, in every mode, with `groups_filter` (`"(objectClass=posixGroup)"`: the groups listed under `group_search_base`; `""` = none), `attr_group_name` (`cn`), `attr_group_members` (`memberUid`; a value may be the login, the `uid` or the DN of a person). Also read in proxy mode with `ldap_roles` / `ldap_groups` |
| `[auth.proxy]` | | `header_login` (`X-Remote-User`), `header_fullname` (`X-Remote-Name`), `header_email` (`X-Remote-Email`), `header_groups` (`X-Remote-Groups`): the headers set by the proxy; `groups_separator` (`;`); `header_group` (none; the header holding the student group, e.g. `X-Remote-Group` from `departmentNumber`, its first value); `instructor_groups`: the values of the groups header giving the instructor role; `instructor_header` + `instructor_values` (e.g. `X-Remote-Gid` and `["2000"]`): a second header test; `administrator_groups`: the values of the groups header making an instructor an administrator; `ldap_roles` (`false`): the portal runs the tests of `[auth.ldap]` itself for the login the proxy gives, and reads its `attr_group`, the result cached per login for `ldap_roles_ttl` (`10m`); `ldap_groups` (`false`): the group part alone (`attr_group` of `[auth.ldap]` for a user whose group header is empty, and for the owners of the Watch page the agents know no group for; the roles stay those of the headers; `ldap_roles` implies it); `logout_url`: where Logout sends the browser (the `/apache-logout` location of the Apache example; none: no Logout button) |
| `[pool]` | | `idle_timeout_anonymous` (`2h`), `idle_timeout_authenticated` (`24h`): the idle timeout given to the agents per user, `0` = never (a project with a page, a terminal or a display open is not idle: `sre-web-tool close-inactive-labs` closes the projects whose owner has not acted for a time, *Closing the projects nobody uses* below); `poll_interval` (`2`): seconds between two polls of the agents; `ca`: the CA the agents' certificates are verified against (the system store without it); `client_cert`, `client_key`: the client certificate of the portal, presented to every agent; the elastic pool (below): `spare_projects` (`5`), `min_hosts_up` (`1`), `active_hours` (`07:00-20:00`, local time, `""` = always), `wake_timeout` (`180`), `wake_interval` (`30`), `wol_broadcast` (`255.255.255.255`), `idle_host_timeout` (`0` = never); `follow_local_sessions` (`true`): a user logged in at the keyboard of a pool host gets their new projects there whatever its load, below its `max_projects` (*Occupied hosts* below); `labs_cache_ttl` (`60`): seconds the lab list of the Open page, asked from one host, is kept per role (`0` = asked at every open); `labs_hosts` (`[]`): the names of the hosts that list is asked of, and no other host then (empty: any host of the pool; see the lab list of the Open page above); `max_preloads` (`2`): the hosts pulling the Docker images of the labs at the same time (*Pre-loading the images* below; `0` = the portal lets none); `placement`: no longer used, read so that a file of 0.18 loads (`"pack"` logs a warning at the start: each host then needs its own group, *A pool of virtual machines* below); `project_memory_mb` (`0` = not checked): the memory one project may need, in MiB: a host takes no more new projects than its available memory holds of them (same section); the load of a host in memory and processors (*The load of a host*, same section): `capacity` (`"projects"`: a host holds its `max_projects`; `"resources"`: what its free memory and its processors hold, by the cost of each lab), `memory_reserve_mb` (`1024`: the memory kept free on every host), `cpu_target` (`0.7`: the share of the processors of a host its projects may use on average), `weight_memory_mb` (`5`) and `weight_cpu` (`0.001`): what one unit of the weight a lab declares stands for, in MiB and in cores, `vm_memory_reserve_mb` (`1024`): on a host that runs some labs in a virtual machine, what the guest of that machine needs for itself out of the memory the machine may take (*A host with a virtual machine*) |
| `[limits]` | | `eval_interval` (`10` s between two self-evaluations of a user; counted once the request is known to be allowed: an evaluation asked for somebody else's project is refused and takes nothing, neither of the asker nor of the owner; a participant of a shared project evaluates on the owner's), `start_interval` (`30` s between two starts of a user; a start that created no project — the flavor form shown or refused, no host available, the agent not answering — gives the slot back at once), `login_per_minute` (`5` per client address), `max_answer_bytes`; in anonymous mode `eval_interval` and `start_interval` count per client address too, since a new pseudonym costs one `POST /login`; `max_sockets_per_user` (`100`), `max_sockets_per_instructor` (`0`) and `max_sockets_per_address` (`0`): how many WebSockets one student, one instructor and, in anonymous mode, one client address may keep open at once, `0` meaning no limit (*The sockets of one user* below); `max_host_answer` (`"16M"`): the most the portal reads of one JSON answer of a pool host, a size of `"1M"` at least, `0` meaning no limit (*What a pool host answers* below) |
| `[admin]` | | `token`: the token of `sre-web-tool …` (32+ characters; none = the command is refused; the value of the example file is refused, see `secret`), accepted from the loopback only unless `listen_any = true`; `state_file`: what is changed by hand in the pool (the hosts added, removed, enabled, disabled, drained), kept across the restarts of the portal (`/var/lib/sre-web/pool.json` when that directory exists, else `pool.json` next to `web.toml`; *Restarting the portal* below) |
| `[access_log]` | | the connection log (below): `file` (none; the absolute path of the log file, e.g. `/var/log/sre-web/access.log`, rotated daily), `keep` (`400` days of rotated files kept; `0` = no rotation, for logrotate), `journal` (`true`: the lines also go to the portal's own log: stderr, the journal, `docker logs`), `session_timeout` (`30m` of inactivity closes a session); `database` (the next row) |
| `[access_log.database]` | none | the same events in a MariaDB / MySQL table (below): `host` or `unix_socket`, `port` (`3306`), `user`, `password` (in an imported secrets file), `name` (the database), `table` (`access_log`, created when missing), `keep` (`400` days of rows kept, purged daily; `0` = forever), `queue` (`10000` rows kept in memory while the server does not answer), `connect_timeout` (`5`); needs PyMySQL (`python3-pymysql`, a *Suggests* of the Debian package: optional) |
| `[archives]` | | the archives of the evaluations of the pool hosts in a second table of that database (*The archives of the evaluations* below; on iff `[access_log.database]` is set): `table` (`archives`, created when missing), `keep` (`0` = the rows are kept forever; else days of rows kept, purged daily), `poll_interval` (`30s` between two collections from the agents), `directory` (not set; the absolute path of a directory of this host holding the archive files themselves, looked up by name at any depth, for the *Archive file* view of the Archives page: *The archive files* below), `update_hosts` (none; the names of the pool hosts whose `sre re-eval --update-web` may replace the evaluations reported by any host, every other host replacing only those it reported itself: *Re-evaluated archives* below), `report_hosts` (none: any host of the pool; the names of the pool hosts that alone build the spreadsheets and the PDF reports of the Archives page, and are sent the evaluations they are built from: *The hosts that build the reports* below) |
| `[groups]` | | the user groups of the Groups page (*User groups* below): `table` (`user_groups`: the custom groups the instructors create, in the database of `[access_log.database]`, their members in `<table>_members`; both created when missing), `directory_ttl` (`10m`: how long the people and groups read from the directory are kept), `refresh_interval` (`10s`: the least time between two reads forced by the *Refresh* button of the page; the clicks arriving during a read share it, `0` = none) |
| `[exams]` | | the exams of the Exams page (*Exams* below; on iff `[access_log.database]` is set): the defaults of a new exam, each adjustable per exam — `lead` (`10m`: how long before the start the other projects of the students are hidden and the countdown shown), `pre_start` (`5m`: how long before the start their exam projects are started in the background), `eval_interval` (`60s`: the period of the evaluations the agents run during the exam) —, `close_after` (`1h`: how long after the end of a student's exam their exam projects are closed; `0` = never, an instructor closes them), `table` (`exams`, with `<table>_members`, both created when missing), `keep` (`0` = the past exams are kept forever; else days, purged daily); for the machines of the pool an exam lists, two more defaults per exam: `host_lead` (`10m`: how long before the start their agents write `exam.json`, which locks them) and `host_release` (`10m`: how long after the end-before time the file is removed and the exam projects of the machine closed; `0` = at the end) |
| `[sharing]` | | the shared projects (*Shared projects* below): `allowed` (`"no-by-default"`: the owner of a running project may share it with other students only once an instructor allowed it on the Watch page; `"yes-by-default"`: unless an instructor forbade it there), `request_timeout` (`2m`: how long a request to join waits for the owner's answer), `max_participants` (`4`: the students a project takes beside its owner); nothing is shared in anonymous mode |
| `[hints]` | | the hints a student took in a project, passed on to their other projects of the same lab in which a hint costs points (*The hints of the other projects of a lab* below): `transfer` (`true`; `false`: nothing is asked of the hosts, remembered nor passed on, and the files of a time when it was `true` are left as they are: neither read nor forgotten by `sre-web-tool forget-hints`), `keep` (`"0"`: how long what a student took is remembered after the project it was taken in was last seen running and in use, never forgotten while that project runs; `0` = for ever, which a lab whose `hint_transfer_period` is `"infinity"` needs; `"30d"` bounds the directory of a site whose labs keep the default period), `max_levels_per_host` (`262144`, at least `32768`) and `max_students_per_host` (`8192`, at least `512`): the most the portal remembers of what **one host** told, in levels of hints and in students; past one of them, of what that host told, what was seen longest ago is forgotten (*What one host tells is bounded* in the same section) |
| `[site]` | none | the institution shown next to the SRE logo in the header of every page, the login page included: `logo` (the absolute path of an image file, JPG / PNG / SVG…, readable by `sre-web`, served at `/site/logo`), `name` (a string, or one per language: `{ fr = "IUT de Démo", en = "Demo Institute" }`, the first configured language when the page's one is missing), `url` (the page the two link to; none: plain text) |
| `[bbb]` | none | the BigBlueButton server behind the **Webconf** button of the instructors (*Web conference* below): `url` (the server, or its `bigbluebutton/` / `bigbluebutton/api/` path) and `secret` (the shared secret of its API, `bbb-conf --secret`; both or none), `checksum` (`sha1`; `sha256` or `sha512` when the server is restricted to them), `welcome` (the welcome message of the client: a string, or one per language; the server's message by default), `record` (`false`), `mute_on_start` (`false`), `duration` (`0` = unlimited; a duration, `"2h"`: the server ends the meeting after it), `max_participants` (`0` = unlimited), `poll_interval` (`10s`: how often the participants and the ended meetings are read from the server), `[bbb.userdata]` (the `bbb_*` client settings sent with every join, e.g. `bbb_skip_check_audio = true`), `private_rooms` (`true`: the **Talk privately** button of an instructor on a student's project, *Private conversations* below; `false` removes it), `[bbb.private_userdata]` (the `bbb_*` client settings of the joins of a private conversation, over `[bbb.userdata]` and the portal's own) |
| `[moodle]` | none | the Moodle servers of the **Moodle…** button of the Archives page (*Sending the reports to Moodle* below): `servers`, a list of `{ name = "…", url = "https://moodle.example.org" }` (the name shown to the instructors, 1 to 80 characters, and the address of the site, a path included when Moodle lives under one; `https` only, no user name, query or fragment; each name and each address once). The portal never contacts them: they are what the browser of an instructor may reach from that page. `files` (`false`): `true` adds the way *With files* to the button, for a Moodle that signs in through a single sign-on only (the grading worksheet of the assignment given to the dialog, a filled worksheet and a zip of the reports given back, uploaded in Moodle by hand); alone, without any server, it is the only way of the button |
| `[[hosts]]` | required | one per pool host: `name` (what the URLs show), `url` of its agent, `token` of its `agent.toml` (the value of the example files is refused, also for a host added with `sre-web-tool add`), `max_projects` (`25`); to wake it, `mac` (Wake-on-LAN) or `wake_command` (`{name}`, `{mac}` substituted); `power = true` lets the portal power it off; `enabled = false` keeps it polled without placing projects; `instructors_only = true` reserves it for the instructors' projects (a student is never placed there and does not see its labs; a project already running there stays reachable; outside the elastic pool, see *Reserved hosts*); `priority` (`"group:order"`, two integers from -9999 to 9999, `"0:0"`): a new project goes to the lowest group that has an available host and, in it, to the lowest order among the hosts without project; the lowest host is woken first, see *Priorities*; `total_usable_capacity` (`100`): the share of the memory and of the processors of the host its projects may fill, a percentage (an integer from 1 to 100), counted with `capacity = "resources"` only (*The load of a host*) |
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
  the status of a host, 64 KiB for the answer to an order (power off, restart, preload, removal
  of the old images, local drain, hints given), and `[limits] max_host_answer` (16 MiB by default) for the rest: the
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

## Under a sub-path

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

## Authentication by the reverse proxy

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

## The connection log

`[access_log]` of `web.toml` makes the portal keep a log of its use: who connected from where
and for how long, which projects were opened, started, evaluated, closed. One `key=value` line
per event (a value with anything but letters, digits and `@_.:/+=,-` is JSON-quoted, a line
break in it written `\n`, so a user agent or a display name cannot forge a line; the file is
in UTF-8, and a byte of a header that is not, which a client may send, is written as its
escape `\udcXX`, the line kept), in the file named by `file` (rotated at midnight, `keep` days of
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
History page ([Administrators](web.md#administrators)) is built from that line alone. In proxy mode there is no login: the first request of a user opens the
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
  that leaves while its project starts* in *A pool of workstations*); `cut=1` when the first
  host asked stopped in the middle of its answer (the connection of the page is closed, with
  nothing written after what it had got; the same field on a `report` line whose host stopped
  in the middle of the file, where `left=1` is the browser that went away); `flavor_ignored=1` when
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
  likewise the close line of a socket of a spectator (`spectator=1`) that the portal closed
  because the presentation was no longer shown to that student has the code their client
  answered with, 4411 from a browser;
- `eval`, `state` (`state`), `stop`, `display_start`: the HTTP status and the duration;
- `hint`: a level of the hints of a question asked for (`question`, the hash of the question;
  `level`), with the HTTP status and the duration: 200 for a level taken or taken before, 409
  for a level asked out of order, 403 for somebody who is not a student of the project;
- `denied`: a call answered 401, 403 or 429 (`method`, `path`), `login=-` when nobody was logged
  in; `admin`: a call of `sre-web-tool` changing the pool, or an action of the Pool page of an
  instructor (their `login`; `priority`, the `group:order` asked, when it sets one; for the associations of *Group priority*, `action=group_priority_add` or `group_priority_change` with `group_priority`, the id of the association, `hosts`, how many hosts it has, and `restricted`; `group_priority_remove` with the id; `group_priority_remove_all` with `count`: neither the users nor the host names are written; `action=forget_hints` of `sre-web-tool forget-hints` with `count`, the levels forgotten, and `logins` and `labs`, how many of each were named: none is written); `history`: an administrator read the log on the History page
  ([Administrators](web.md#administrators); the filters asked come as `login_filter`, `addr_filter`,
  `event_filter`, `host_filter`, `rln_filter`, `lab_filter`, `group_filter` (the key of the
  group, `kind:name`), `since_filter`, `until_filter`, `before_filter`; `view=sessions` for
  the Sessions view, `view=statistics` for the Statistics view with the period resolved in
  `since_filter` / `until_filter`);
- the presentations ([Instructors](web.md#instructors)): `present_start` (the instructor's `login`, `host`,
  `rln`, `audience`: the number of logins and groups chosen), `present_audience` (the audience
  changed), `present_stop`, and `present_open` (a student opened the presented page: their
  `login`, the `presenter`); the project calls a spectator makes keep their own events, their
  close lines carrying `spectator=1`. The presence socket every page keeps open, the view the
  presenter publishes and the pointer frames of their presentation socket are not logged;
- the focus on a student ([Instructors](web.md#instructors)): `focus_start` (the instructor's `login`, `host`,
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
- the Users page ([Instructors](web.md#instructors)): `users`, one line per read of the list (`show`, the
  group asked as `group_filter`, the `count` of rows listed) and per read of one user (`user`
  = the login consulted; `view` = `labs`, `sessions`, `statistics` or `saves` for the parts
  read after the card). A call the portal refused is written the same way with its status
  (403 for a student, 401 without a session). The two polls of the page (who is connected,
  what a user does now) are keepalives: no line, but a `denied` one when the portal refuses
  them, as for the page itself;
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
what they are), where the History page of the administrators ([Administrators](web.md#administrators))
reads them:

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

## The archives of the evaluations

Every `sre eval` writes an archive on the host that ran it (`params.archive_dirs`,
`/var/lib/sre/archives`: the student's self-evaluations, the periodic evaluations of the web
agent, an instructor's, the final one of a project closed with `eval_before_exit`, those of the
Qt GUI), and the Watch page reads the newest archive of each *running* project. With
`[access_log.database]` configured, the portal also collects **every archive of every pool host
into a second table of that database** (`[archives]` of `web.toml`: `table`, `archives` by
default; `keep`, `0` = the rows are kept forever; `poll_interval`, `30s`), and the **Archives**
page of the instructors ([Instructors](web.md#instructors)) reads it: the results of a project survive its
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
reports of `sre outline` or their summary spreadsheet alone: [Instructors](web.md#instructors)) are built from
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
two commands tell a login on two hosts apart (*Reports* in [Instructors](web.md#instructors)); the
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

### The archive files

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
  ([Instructors](web.md#instructors)): the commands run on each machine with their exit code and output, the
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

## Re-evaluated archives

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

## The hosts that build the reports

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
  [Security](web.md#security)).

`POST /api/archives/report` with the option `manifest` requires `expected`, the digest the
first request answered with; the portal computes it again from the rows it is about to send,
and answers 409 when it differs (an evaluation arrived, or was replaced, between the two
requests): no host is asked, and the page asks both again.

## Sending the reports to Moodle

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
([Security](web.md#security)), and what is done in Moodle is done by that teacher's account, with its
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

### With files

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
is asked the reports and nothing else ([Security](web.md#security)).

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

## User groups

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

## Saved projects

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

## Shared projects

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
A request that ends without an acceptance — the owner said no, the student took it back, an
instructor cancelled it, nobody answered in time — is followed by a pause of 30 seconds before
that student may ask the same owner again (429, *please wait before asking again*, with the
seconds left): the pages of the owner are told of each request and of its end, and a student
asking and taking back in a loop is told to wait after the first.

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

## Exams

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
  (the answers included). *Continue* is for the students the exam has a record of: anybody
  else is answered as for an exam that does not exist (404) and is not made one of its
  students. After *Continue* the usual pages are back; the exam projects stay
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

**Which project is an exam project.** The exam project of a lab is a project that the portal
started for the exam: the one whose start it relayed and read the result of, or, when that
result never reached it (the page left, the portal was restarted meanwhile), a project that the
host **it sent that start to** lists with the exam for that student. The portal writes down the
host before the start leaves, with the record of the student; a host that answered that it had
no room is struck out again. What a host lists is its word: a project that carries the exam on
a host the portal sent no such start to is **not** an exam project. It starts no clock, takes
the place of no project, is not shown to the student and does not refuse their own start; the
log of the portal names it once per student and host (`exam 3: the host a02 lists … as an exam
project of alice; the portal sent no such start there: not taken`), and the Exams page shows it
under the student in red, with the words *(not started by the portal)*: an instructor looks at
it and closes it on the Watch page. (Before, any project listed with the id of the exam was one:
one host could start the clock of a student who had started nothing, and have their own start
refused.) A project of the lab that the student started themself **before** the
exam (a lab that is not exam-only: with the values they chose in its form, and their work in
it) is never taken as their exam project either. During the exam it is hidden and refused like their
projects of the other labs (`exam in progress: only the exam projects are available`), it goes
on running on its host, and it is back on their pages after *Continue*; the exam starts a
project of its own beside it. There is one exam project per lab and student. A second start of
the lab is refused while the first is being deployed (409, `a project of this lab is being
started`: a host lists a project once its start is over, and at a pre-start where a whole class
starts at once that takes longer than the start slot of a user), and once the project runs (409,
`a project of this lab is already running`); the Projects page takes both answers as "another
page started it" and shows the project when it is listed. If two exam projects of one lab run
all the same, each on a host the portal sent a start of that lab to (the host of the first did
not answer when the second was started; the portal was restarted while the first was being
deployed and the second went to another host; an agent of an older version), each of them is an
exam project: both follow the clock of the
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
instructor's view of the student's project, the Evaluation tab included; in red with *(not
started by the portal)*, a project a host lists with the exam that is none: *Which project is
an exam project* above), and can, for a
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

### The recordings of the terminals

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

### On the workstations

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
- **Who is believed.** That a student sits at a machine is what the machine says, so the
  portal takes it only with a second witness: a request of that student to the web site that
  **comes from that machine** (their browser there). The address of a machine is the one the
  portal finds itself for the host name of its URL in `web.toml` or in the pool file (an
  address written there is taken as it is; a name is resolved again every five minutes while
  an exam lists the machine, and the last answer is kept when the resolver fails), never
  something the machine sends; the address of the request is the one of the connection log
  (`trusted_proxies`). Without such a request nothing changes for the student: no project is
  closed, nothing is refused, their pages say nothing. The members table of the Exams page then
  says *claimed by z01* beside their phase (and the log of the portal has one line per student
  and machine), and an instructor decides for the checked students with two buttons:
  - *At the workstation*: each of them takes the exam at the one machine that reports their
    session, whatever their clock, and their exam projects of the web site are closed. A student
    whom no machine reports, or several, is not moved and is named.
  - *On the web site*: they stay on the web site, and no report nor request from a machine
    moves them any more (the table says *(kept on the web site)*), until *At the workstation*.

  So a student with the Qt GUI alone, who never opens the web site from their workstation, is
  shown as *claimed*: nothing is lost for them (their exam is the one of the machine), and one
  click puts the room *at* its workstations. The same holds at a site whose workstations reach
  the portal from other addresses than the ones their names give (address translation, a
  proxy the portal does not trust, temporary IPv6 addresses): there every student waits for
  that click.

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
the members' `details` their labs, their exam projects, the hosts the portal sent their starts
to (`asked`: a record written before they were kept has none, and its projects are the recorded ones) and
the machine they take the exam at.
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
is no longer the student's. These calls wait for nobody: the agents are told at the same time,
eight calls at most in flight to one host, each with a limit of 20 s; the portal starts the
clocks and tells the phases of every student without waiting for an answer, and a request of
an instructor (*End now*, minutes given, a deletion) waits 3 s at most for the agents, which go
on being told afterwards. A host that did not answer is left alone for 15 s, counted from the
failure, and is asked nothing more meanwhile; an agent that answers an error about one project
is asked again about that project 15 s later. *Close projects* stops eight projects at a time
on each host (an agent evaluates a project before it stops it, which may take minutes); once a
host did not answer a stop, the stops of that close still waiting for it are counted as failed
without being sent, and their projects stay listed for another close. The answers metadata of
an exam project carry the exam fields of the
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
`delete` / `end` / `adjust` / `labs` / `close` / `place`, `exam`, `count` of students, `hosts`,
the number of machines, `minutes`; for `place`, where the students were put, `machine` or `web`,
and how many were `skipped`), a student dismissing the end banner an `exam_dismiss` line, and the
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

## Web conference (BigBlueButton)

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

**The session cookie of the server**: when the portal and the BBB server are not under the same
domain, the client may open on *This session has ended* (error 410) instead of the meeting. The
server recognises a participant by a cookie, which the browser does not send back from a frame
of another site (seen with Chrome and BBB 4.0). Two ways to avoid it:

- give both an HTTPS name under the same domain (`labs.example.org` and `bbb.example.org`):
  nothing to change on the server;
- or let the server accept requests without that cookie, in
  `/etc/bigbluebutton/bbb-web.properties` on the BBB server, then `sudo bbb-conf --restart`,
  which ends the meetings in progress:

  ```properties
  allowRequestsWithoutSession=true
  ```

The setting holds for every meeting of the server, those of other sites included, and the
documentation of BBB warns that it reduces security: the session token in the address of the
client is then enough to take the place of a participant, without their cookie. Prefer the same
domain when you have the choice. Without either, the separate window still works.

### Private conversations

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

## A pool of workstations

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

**Removing the old images.** Each new version of the images of the labs is downloaded by the
preloads, and the old versions stay in the stores of the hosts until something removes them.
Two ways, both off until asked:

- *by hand, at once*: `sre-web-tool prune-images NAME | --all`, or the *Prune old images* button
  of the Pool page for the selected hosts (it asks to confirm). The agent of each host runs
  `sre preload-images --prune-only` at once: nothing is downloaded, so no turn is waited for
  and `max_preloads` does not count;
- *after each preload*: `[preload] prune = true` in the `agent.toml` of a host makes every
  preload of its agent end with the removal (`sre preload-images --prune`): the new versions
  are downloaded first, then the old ones go.

What goes is what `sre preload-images --prune` removes (see [Command line](cli.md)): from the
stores the agent fills (`agent_preload_engines`), every image that no container was made from,
running or stopped, that no lab file of the host names, and that `images_kept_by_prune` of
`params.py` does not keep. The lab files read are those of **every lab directory of the
installation**, also when `[preload] paths` names some of them only: the images of the labs a
host does not preload are kept (`--keep-labs`). Nothing is removed when one of those files
cannot be read or parsed: the removal fails and its error names the file. The tool and the
button act at once; to read first what a host would lose, run
`sre preload-images --prune-only --dry-run` with its lab directories on that host: it lists
the images and removes nothing.

The Pool page shows *removing old images* among the flags of the host, with the image as
tooltip; at the end a message tells what was removed and the space freed, which then stays in
the tooltip of the flags; a removal that failed leaves *prune failed*, with the error.
`sre-web-tool list` shows `(pruning)` or `(prune failed)` after the state, and
`sre-web-tool status` counts them. With `--wait` the tool waits for every host it asked and
prints one line for each (`a03: 12 image(s) removed, 18.4 GiB freed`); its status is 1 when a
removal failed or has not ended within `--timeout` seconds (1800). The log of the portal has
one line per host that ends.

The agent refuses the removal while it preloads, while projects of an exam of the web site
run on the host, and while it restarts; the host is then named with the reason, and the others
are served. A host whose turn to preload comes during the removal gets it after. A stop or a
restart of the agent stops the removal: what is gone stays gone, and what the agent told of it
is forgotten. A host that removes its images is not powered off for idleness. The agents older
than this feature are left alone (the button does not apply to them, the tool says so), and an
agent older than the key does not start with `prune` in its `agent.toml` (exit status 78): add
it once the agent of the host has this version.

To know before the first removal:

- a project restored from a save made with an older image downloads that image again;
- the image of a lab whose image name is computed when it runs, or of a lab file kept outside
  the lab directories, goes once no container uses it;
- on a host whose Docker daemon also serves other work, the unused images of that work go too:
  name them in `images_kept_by_prune` of `params.py` (`("registry.example.org/*",)`);
- a store whose file system shares its blocks with a snapshot gives no space back (a
  workstation put back to a reference snapshot at each boot, whose Docker images are in that
  snapshot);
- on a host whose agent fills the store of the kathara-kvm engine (`agent_preload_engines`),
  the virtual machine is started for the removal.

A cron job for a removal each week, on the portal's host:

```
30 3 * * 0  sre-web-tool prune-images --all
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
sre-web-tool prune-images a03 | --all [--wait] [--timeout 1800]   # the hosts remove now the images no lab of theirs uses (the old versions); nothing is downloaded
sre-web-tool close-inactive-labs [--instructors] [--exams] [-n | --dry-run] 24h   # close the web projects whose owner has not acted for that long (below)
sre-web-tool forget-hints --all | [--user LOGIN]… [--lab LAB]…   # forget the hints the students took, which the portal remembers to pass them on to their other projects of a lab (below)
```

`list` shows `config` or `added` per host; a config host removed by hand comes back, enabled,
with `enable`. `--json` gives the raw rows. What the tool prints comes in part from the hosts
(the reason an agent gives, an error, a login, the name of a lab): a character that is not
printable (a control character, an escape sequence of the terminal, a line break, a mark that
changes the direction of the text) is shown as its escape, `\x1b`, `\n`, `\u202e`, and never
sent to the terminal; the JSON of `--json` is in ASCII. The instructors have the same actions on the
**Pool** page of the portal (`/pool`, see [Instructors](web.md#instructors)), except `add` and `remove`, which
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
hint in one copy and answer in the other, where the hints read cost nothing. The portal is the
one place that knows the projects of every host, so it carries the hints over (`[hints]
transfer`, on by default), and the projects in which a hint costs points take them:

- the agent of each host tells the levels of hints taken in each of its projects whose lab has
  hints, the projects of the web site and those of the Qt GUI of the host alike (`GET /v1/hints`,
  asked again whenever the `hints_serial` of its status changes): hashes of questions and
  numbers of levels, never a text;
- the portal remembers them per student and per lab file: for each level, in which project it
  was seen, when it was first seen there and when that project was last seen running with it
  and not idle (*A project nobody uses* below).
  Two projects are copies of one lab when they run the same lab file, links resolved, whatever
  the host. A project is a host and a running lab name (two projects started in the same second
  on two hosts have one name);
- each project is then given what the other projects of its student and lab hold
  (`POST /v1/hints`, one project per request), and the agent of its host runs `sre
  transfer-hints` ([CLI](cli.md)), which writes in the log of the project the levels it lacks
  among those its lab allows. The period is the lab's (`hint_transfer_period`, `"4h"` when the
  lab says nothing): the portal applies none. The open pages of the project follow at once, as
  after a hint taken on one of them;
- a project in which no hint costs points takes none: `sre` answers that it added nothing, the
  project stays as a new one is (each hint waits for its button), and the portal gives it the
  list again only when what its student took changes. The portal does not know what a hint
  costs and asks no question about it: it remembers the hints taken in such a project like
  the others, for the copies of the lab where they cost (the same lab file under a directory
  whose `titles.json` gives it penalties).

A hint taken on a page is passed on at once; one taken in the Qt GUI of a host, at the next
status of that host (a few seconds). A project started or restored is given the hints of the
others as soon as it exists, before its page is open. A project whose exam is over is given
nothing, like a project being closed.

*A project nobody uses.* The period of a lab runs from the last time the student had the hint
before them, and a project left running shows nothing to a student who is gone. The agent
therefore tells a project of the web site **idle** (`"idle": true` in its line of
`GET /v1/hints`) once its owner, or a participant of a shared project, has done nothing in it
for five minutes: what counts is the *Last action* column of the Watch page (*Closing the
projects nobody uses* above says what an action is; what an instructor or a spectator does in the
project is not one). The `hints_serial` changes when a project becomes idle and when it is used
again, so the portal learns of both at the next status. It no longer moves the time the hints of
an idle project were last seen: a copy left running for a day and then closed, by its owner, by
the idle timeout or by `close-inactive-labs`, gives nothing to a copy started more than the
period of the lab after the student left it. When an idle project is used again its hints are
before the student again: the portal gives them once more to the student's other projects of the
lab, which may have refused them as too old while it was idle. A project of the Qt GUI of a host
is never told idle (the agent sees no action there): it carries its hints as long as it runs.

What is remembered outlives the projects (a copy started after the first one was closed is given
its hints) and the portal: one small JSON file per student in the directory `hints/` beside
`[admin] state_file`, written through a temporary file renamed over it; without a state file it
lives in memory and a restart forgets the hints of the projects that are closed. `[hints] keep`
bounds how long a level is remembered after the project it was taken in was last seen running
and in use; what a project that still runs holds is kept whatever its age.

*What one host tells is bounded.* A pool host is a machine students work on, so the portal
bounds what the reports of one host make it keep, whatever they hold. A level of a question
taken in a project counts for one:

- of one report the portal reads at most 32 768 levels, 2 048 of them for the projects of one
  student, in the order of the report. The question that does not fit is kept with the levels
  that do (fewer levels is still true), what follows is left out, and the host is named by
  `sre-web-tool status` (`reports read in part`) and once in the log;
- of what one host told, the portal remembers at most 2 048 levels of one student,
  `[hints] max_levels_per_host` levels (262 144) and `max_students_per_host` students (8 192).
  Past one of these it forgets what **that host** told and was last seen longest ago; of what
  was seen at the same time, the lower levels first, since a level says the ones below it; for
  the students, those whose projects of that host were all seen longest ago leave whole. A
  level a running project still tells is never forgotten, nor what another host told. The
  status then names the host with the levels forgotten since the portal started, and the log
  has one line;
- the two settings cannot be lower than what one report may hold (32 768 levels, 512
  students), so that what the projects of a host hold at one time always fits.

A host that reaches a bound in honest use is the case to raise them for: a site whose students
mostly work on one large host, for years, with `keep = "0"`. A level takes about 400 bytes of
the memory of the portal and 160 of its files: a host at the default bound costs about 100 MiB
and 40 MiB.

The file of a student is never written larger than the portal reads it back (4 MiB): the file
of before stays, what is remembered stays in memory, and the status says `NOT SAVED` with the
number of such students until their file fits again. One host alone cannot bring a file there:
its 2 048 levels of a student take 2.3 MiB with the longest names a report may hold (the names
of a report are bounded in the bytes a file holds them in). The files are written beside the
event loop of the portal, one write at a time; `sre-web-tool forget-hints` is answered once
what it forgot is out of the files.

`sre-web-tool forget-hints` forgets by hand: `--all` (for instance from a cron before a graded
session, so that the hints of the practice sessions do not follow the students into it),
`--user LOGIN` and `--lab sre/dhcp.py` (each may be given several times; both together: those
students in those labs). It prints how many levels were forgotten and ends with status 0 when
there was none. The hints of a project that still runs are learnt again at the next round, as
seen then (those of an idle project too): the command is for the hints of the projects that are
closed. The call is an `admin` line of the
connection log with the numbers only (`count`, `logins`, `labs`), and the token alone may make
it.

`sre-web-tool status` has one line about them: `hints: 12 level(s) taken by 5 student(s)
remembered for ever, kept in /var/lib/sre-web/hints; 7 given to other projects since the portal
started` (the levels the projects took: none for the labs whose hints are free), with the agents that do not tell their hints (older than this) named at its end, and
`NOT SAVED in …` when the directory cannot be written or when the hints of some students are
too large to be saved. A host that told more than is remembered of one is named after it, with
the levels forgotten (`over the bounds of one host ([hints] max_levels_per_host,
max_students_per_host), their oldest levels forgotten: a05 (1200)`), and so is a host whose
last report held more than is read of one (`reports read in part (more than one report may
hold): a05`): a bound to raise, or a host to look at.

Limits:

- only the hosts whose agent the portal reaches take part. While the portal is down nothing is
  passed on; at its return it learns the levels of the projects that still run, as taken then;
- the times are the portal's: a level is taken when the portal first sees it, and seen as long
  as its project runs and is not idle. The clocks of the portal and of the hosts are expected to
  agree (NTP): the period of a lab is counted from the start of the project, which its host
  dates;
- the last action of a student is known to within five minutes: a project of the web site
  counts as used for five minutes after it (not a setting). Reading is no action: a hint read
  on a page left open, without a key, a click or the wheel, was last seen when its student last
  touched that page;
- a question whose hash depends on the drawn values is another question in another copy: its
  hints are not found again (`sre check` names such questions);
- a hint a participant takes in a shared project is the owner's, as it is for the grade; a
  shared account, the screen of a classmate and a second account are out of reach;
- every agent must have this version: the hints of the projects of an older agent stay where
  they were taken, and its projects are given none. An agent that tells its hints but no idle
  project (a version from before that rule) has its projects carry their hints as long as they
  run, like those of the Qt GUI;
- whether a project takes the hints is decided by the `sre` of its host. A host whose `sre` is
  older than this rule (0.28.1 and before) still gives its projects the hints of the others
  where they are free; a project that holds such hints keeps them (a project never loses a
  hint);
- a pool host renamed in `web.toml` makes its running projects "another project" for
  themselves: they are given their own hints once, which changes nothing;
- the bounds of one host are about what the portal keeps, not about what a host is believed:
  a host that lies still gives hints to the projects its students run elsewhere (*Security* of
  [the web front-end](web.md)), it can fill the 256 labs or the 256 questions of a lab the
  portal remembers for one student, so that new ones of theirs are not remembered, and two
  hosts together can make the file of a student too large to be saved (told by the status; the
  file of before is kept). A directory filled before these bounds existed is read as it is: a
  file over 4 MiB is still set aside at a start.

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
listed under [Limitations](web.md#limitations) (the presentations, the focuses, the open sockets: the pages reconnect
by themselves, a terminal with its Reconnect button). The exams, the custom groups, the
connection log and the archives are in the database; the sessions are in the browsers' cookies
(`secret`).

## A pool of virtual machines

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
many projects the machine holds: a project of `nfs.py` as it was then, six small machines, holds 27 MiB in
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
