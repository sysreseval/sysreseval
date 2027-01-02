# CLI Reference — `sre`

`sre --help` groups subcommands into five buckets: **dual** (admins + GUI via `sre-wrapper`), **admin-only**, **exam management**, **post-exam management**, and **internal** (GUI-only).

## Global options

```
sre [--user] [--debug] <subcommand> ...
```

| Option | Description |
|--------|-------------|
| `--user` | Set by `sre-wrapper`; reads student login from `USER_USERNAME` (else `LOGNAME`). Mutually exclusive with `--debug`. In user mode a command only reaches the caller's own projects and those started by root or the `sre` user (`sudo sre start …`); with `params.check_project_owner = False` every project of the host, as before 0.14. |
| `--debug` | Verbose diagnostics to stderr. |

Access is restricted to `root`, the `sre` user (`params.sre_uid = 1100`), members of `params.admin_uids`, or members of any `params.admin_gids` group. Non-privileged users may only run `cat`, `check-eval`, `re-eval`, `sheet`, and `outline`.

---

## Dual commands

### `sre start [-d data] [-p] [--flavor … | --flavor-json … | --set-flavor-name …] [--xauth-file <file>] [--instructor-mode] [--engine <engine>] <lab> [data_version]`

Starts a new lab instance, named `{timestamp}@@@{lab_name}@@@{username}`. Imports `srelab.py`, runs `Data.generate(flavor)` (or takes the data of the file `-d` names), builds `NetScheme`, pulls images, deploys via Kathara, applies the `initial` state, and writes `info.json`. See [Internals](internals.md) for file-transfer and progress mechanics.

**Images.** The engine of the project downloads the images its store lacks. On a host with several container engines each has a store of its own, and an image one of them holds is downloaded again for the other. With `images_from_other_stores = True` in `params.py` (off by default), such an image is first **copied from the store of another engine of the host**: before the machines are made, each image of the lab that the store of the project's engine lacks is looked for in the stores of the other engines SRE knows on the host, allowed there or not (what one engine writes out is loaded by the other, as `sre preload-images --from-other-stores` does ahead of time); an image no store has, or whose copy failed, is downloaded as without the parameter, and a failed copy never stops a start. Only a store that answers at once is asked: the virtual machine of the `kathara-kvm` engine is not started to see what it holds, and one that runs but does not answer within 3 seconds is left out, once for the whole start. An engine named in `images_never_copied_from` of `params.py` (`("kathara-kvm",)`; none by default) is never a source: its store is asked nothing, and still receives the images its own projects lack. Projects started together that lack the same image make one copy, the others wait for it. While the stores are asked the start shows "Looking for the images on this host…" (on stderr: `{"phase": "pull", "status": "search", "image": …}`), and the copy is shown like a download without a percentage ("Downloading images…"); with `--debug` a privileged caller reads on stderr where each image came from, and which stores were not looked into and why. An image the store already holds is left as it is, even when the registry has a newer one under the same tag. A copy saves the download, not always the time (measured on a workstation for an image of 2.3 GB: 40 s copied from Docker to Podman, 24 s pulled from the registry of the site). `sre restore` and `sre pre-start-exam` do the same; a restore looks for the image each machine was saved from.

Exit status: 0 when the project runs; 3 when the lab asks its Flavor form first and 4 when it refuses the flavor given; 5 when the host has no room for the project at the moment (the virtual machine of the `kathara-kvm` engine is full: *A lab that does not fit is not started* in [Installation](installation.md)): nothing was started, and the same command may succeed later; 1 for any other failure. `sre restore` ends with 5 in the same case.

**The flavor and the attributes its directory gives the lab.** The `titles.json` of the directory the lab is named in may give it a flavor (option `"@flavors"`: the name of a preset or a table of field values) and overwrite some of its module attributes (option `"@attributes"`). A lab with such a flavor starts with it and never asks its form (no exit status 3), for a student as for a privileged caller. A preset named with `--set-flavor-name` or by an exam, the values a privileged caller gives with `--flavor` / `--flavor-json`, a data file and a `data_version` win over it; a student who gives values to such a lab is refused (`the flavor of this lab is set: it cannot be started with another one`, exit status 1). A faulty entry of that file for the lab ends the command with status 1: a privileged caller reads the file and the fault, a student `this lab cannot be used: the settings its directory gives it are not valid`. The attributes are applied by every command that loads the lab (`eval`, `state`, `hint`, `save`, `restore`, `connect`, `exec`, `export`…), so a running project follows the file; `sre stop` ignores them and always closes the project. See *The flavor and the attributes of a lab in its directory* in [Lab Authoring](lab-authoring.md).

**The parameters its script adjusts.** A lab may name a script (its attribute `adjust_parameters`, in the lab file or in the `"@attributes"` of the `titles.json`) that is run here, right after the lab is imported, and decides some attributes of the lab and its flavor for this project alone, by its user or anything else it looks at. What it answers wins over the lab file and the `titles.json` and holds for the whole life of the project (`.private/adjusted_parameters.json`); the script is not run again. A flavor it gives takes the place of the one of `"@flavors"` in the order above. A script that cannot be used, or an answer that cannot, refuses the start with nothing created: `sre: adjust_parameters: the script <file> failed: KeyError: 'alice' (line 12)` for a privileged caller, `this lab cannot be used: the script that adjusts its parameters failed` for a student. `sre restore` and `sre pre-start-exam` run it too. See [Parameters adjusted at the start of a project](lab-authoring.md#parameters-adjusted-at-the-start-of-a-project-adjust_parameters).

**The sources it starts with.** The start records which code the project starts with: the lab file and the files of `lib/` the lab uses, each named by the id git gives its content, in `.private/sources.json` (a file of the account, closed to the students). Every evaluation then writes its own sources in its archive, with the digest of this record: an archive tells whether the lab or a library changed while its project ran. `sre restore` records the sources of the day of the restore. A project started before this record existed has none, and nothing else changes for it. See [The sources of an evaluation](internals.md#the-sources-of-an-evaluation).

**A lab started from the web site only.** A lab that sets `disable_local_run = True` is refused to a student at the host itself (user mode through `sre-wrapper`, the GUI): `this lab can only be started from the web site`, exit status 1, nothing created. A privileged caller, an instructor of the host (`admin_uids` / `admin_gids`), the web agent and `sre pre-start-exam` are not concerned. See *A lab started from the web site only* in [Lab Authoring](lab-authoring.md).

**A hidden lab.** A lab `sre list` leaves out (its file name, or the name of a directory above it, holds one of `params.exam_only_affix`: `_EXAM_`, `_OLD_`, `_DRAFT_`, `_TESTS_`, `_HIDDEN_`) is not started by a student at the host itself, the same caller as above: the command ends as it does for a name that names nothing, `lab '<name>' does not exist`, exit status 1, before the lab file is read and with nothing created. The two cases give the same line on purpose: a student who guesses names learns nothing from the answer. A lab that the list of that student holds under another name (a link to a hidden lab or to a hidden directory, in a directory that is not hidden) starts under that name; the callers below start it under either name. A privileged caller, an instructor of the host (`admin_uids` / `admin_gids`, through `sre-wrapper`) and the web agent, which checks the lab itself, start a hidden lab by its name; the project a student has of one is the project of an exam, started by `sre pre-start-exam`. The commands on a running project (`eval`, `state`, `connect`, `save`, `stop`…) are not concerned: they read the lab of the project.

**A project with the data of another one (`-d`).** To look at a problem a student met, a privileged caller starts a project that has the values of the student's: the addresses, the passwords and whatever else the lab drew, with the flavor it was started with and the name of its preset. The file is either the `data.json` of a project (`.private/data.json` in its directory, while it runs) or an archive of one of its evaluations (a `.zst` file of an archive directory, given as it is: the data recorded in it are used; the path of an archive that went into the pack of its project still names it); which of the two is told from the content of the file, not from its name.

```bash
sre start -d /var/lib/sre/archives/20261203101502_20261203093011@@@sre@dhcp.py@@@alice.zst sre/dhcp.py
```

The lab named on the command line is the one that runs, so it should be the lab the data were drawn for: data whose fields do not fit its `Data` class (another lab, or the same lab since its fields changed) are refused (`--data: '<file>' does not hold the data of this lab: …`), and when the data record another lab file than the one started (the same lab in another tree or under another name, or another lab whose fields happen to fit), one line says so (`--data: these data were drawn for <file>`) and the project starts. The file is read with the rights of the caller before the lab is imported, at most 64 MiB of it. The flavor comes with the data: `--flavor`, `--flavor-json` and `--set-flavor-name` are refused with `-d`, the flavor the `titles.json` of the directory gives the lab is not applied, and no form is asked. Only the data are taken: the new project is a fresh one (the `initial` state, no answer, no hint taken), and what the student did on the machines is not in it; for that, see [`sre save` / `sre restore`](#sre-save--o-file---full-images-running_lab).

| Argument / Option | Description |
|-------------------|-------------|
| `lab` | Lab name (from `sre list`) or, with `-p`, a filesystem path. |
| `-p` / `--path` | Treat `lab` as a path. |
| `-d` / `--data <file>` | Start with the data of another project instead of drawing new ones: its `data.json`, or the archive of one of its evaluations (privileged only; see below). |
| `data_version` | A version the lab draws its data from: given as it is written, a string, to `Data.generate(data_version=…)` (privileged only; refused for a lab whose `generate()` does not declare the parameter; incompatible with `-d` and with the flavor options; see [Lab Authoring](lab-authoring.md)). |
| `--flavor key:val …` | Flavor field values (e.g. `--flavor nb:3 mode:hard`). |
| `--flavor-json <json>` | Flavor as JSON dict (used by the GUI). |
| `--set-flavor-name <name>` | Use a named preset `Flavor` (privileged only). |
| `--xauth-file <file>` | Read `SRE_XAUTH_COOKIE` from an X authority file instead of the env var (privileged only; for `x11_host=True` machines). |
| `--instructor-mode` | Start the project in [instructor mode](#sre-set-instructor-mode-running_lab-and-sre-remove-instructor-mode-running_lab) (privileged only). |
| `--engine <engine>` | The container engine of the project, `kathara`, `podman` or `kathara-kvm` (privileged only): one the host allows and the lab accepts, else the start is refused with the reason. Without it the project gets the first engine of the host, its default one first, that the lab accepts (see [Both engines on one host](installation.md#podman-engine-rootless-containers)). |
| `--debug-project` | Start a debug project (see [Lab Authoring](lab-authoring.md); privileged only): `lab` is read as a path, `-p` implied. |
| `--debug-web-project` | The same debug project, `lab` read as a lab name as for a normal start (the exam-only labs accepted), so that the project keeps the lab name of the catalog; privileged only, what the web agent runs; incompatible with `-p` and `--debug-project`. |

### `sre stop <running_lab>`

Undeploys containers and removes the project directory from `/var/lib/sre/projects/`. Kathara only undeploys the containers whose `user` label matches the caller, so `stop` first aligns `SUDO_UID` with the label used at deploy time (`sre` for non-privileged labs, the project owner for privileged ones; both are tried when the lab is not loaded, as in `pre-start-exam`). The machines are found by the hash of the project, which its engine computes from the name of the project alone. On a host none of whose engines needs root the lab file is not loaded at all (see [Root only at entry](internals.md#root-only-at-entry)): a project whose lab file is broken or gone is stopped like any other.

The name may be a unique substring of the running lab name (every command taking a `<running_lab>` resolves it this way). In user mode only the caller's own projects and those started by root or the `sre` user are candidates: another user's project is refused by its exact name and never listed nor matched by a substring (`params.check_project_owner`).

### `sre stop-all`

Stops every running project the caller may access, each one as `sre stop` does (with the hash its engine computes from its name, never the one `info.json` shows: no lab module is loaded and both container labels are tried): all of them for a privileged caller, in user mode the caller's own projects and those started by root or the `sre` user (every project when `params.check_project_owner` is off). The GUI's **File → Close All Projects** runs it. Unlike `sre wipe` nothing else is touched: no Kathara wipe, the stray entries of the projects directory and the orphan user public directories stay, and a project without `info.json` (a start in progress or failed) is left alone. Refused in user mode during an exam, like `stop`.

### `sre save [-o <file>] [--full-images] <running_lab>`

Saves a running project into a single save file (`.sre`): the filesystem of every container (captured by the container engine in the format of the patched Kathara's `save_lab`, as a diff against the base image by default: a file saved with one engine restores with the other) plus the project files (`data.json`, `answers/`, `.private/files`, the user public dir with `shared/` and the volume directories, `.private/mnt`). The lab must set `allow_save_restore = True`; the lab's `save` state is applied first (see [Lifecycle states](lab-authoring.md#lifecycle-states-save--restore)). Only files are captured, not running processes.

| Option | Description |
|--------|-------------|
| `-o` / `--output <file>` | Write the save file here instead of stdout (privileged only). |
| `--full-images` | Store full committed device images instead of filesystem diffs — self-contained but large (privileged only; not with the Podman engine). Such a file is restored by a privileged caller only, with `sre restore --full-images`. |
| `--store` | Save into the saved projects of the web site instead of a file (see [`sre saves`](#sre-saves-list--delete-id)); prints the new saved project as one line of JSON. Not with `-o` nor `--full-images`. |
| `--comment <text>` | With `--store`: a comment kept with the saved project (100 characters). |
| `--owner <login>` | With `--store`: whose saved project it is (privileged only; by default the owner of the project). |

In user mode (`--user`, i.e. from the GUI) the file is always written to stdout. When the lab defines `save_key`, the payload is encrypted. See [Save file format](internals.md#save-file-format).

### `sre restore [--instructor-mode] [--engine <engine>] [--full-images] <save_file | ->`

Restores a save file as a **new** running project (fresh timestamp, current user): loads the lab module named in the header (`allow_save_restore` required), recreates the project directories and copies the saved project files back, rebuilds the Kathara lab from the restored `data.json` (fresh host ports, X11 cookie, volumes, `/shared`), redeploys the containers from the saved filesystems (`Kathara.restore_lab(…, lab=…)`, or the Podman engine itself, which puts the files back before the first process of each machine; same `pull`/`deploy` progress events as `start`), refreshes `exetests.py`, applies the lab's `restore` state and writes `info.json`. On failure everything created so far is rolled back.

`-` reads the save file from stdin — the only form accepted in user mode (the GUI opens the file as the student). Labs referenced by an absolute path (`sre start -p`) can only be restored by privileged users, unless the path lies inside the lab directory (`/opt/sre/lab`), in which case the save file is restored like any other lab of that directory. An encrypted file needs a lab with the same `save_key`; a cleartext file for a lab that defines `save_key` is refused in user mode (accepted with a warning otherwise).

`--instructor-mode` (privileged only) puts the new project in instructor mode. A save file never carries the mode: without the option the restored project is a normal one, whatever the saved project was.

A lab that names a script to adjust its parameters (`adjust_parameters`) has it run again for the new project, told that it is a restore: a save file is the student's to write, so the parameters of the saved project are not taken from it. The attributes it answers are those of the new project; the flavor stays the one of the saved data. A script that cannot be used refuses the restore, as it refuses a start.

**The machines of a save file.** A save file may have been written by somebody else than `sre save`. The restore therefore reads the archive of its machines itself, before the new project has a name, and the container engine is given an archive the restore wrote from what it read: the machines of the lab and, for each, the image it was saved from, the files it had deleted and the files it had changed. Whatever else the file holds stays behind, and a file that is not what `sre save` writes ends the restore with `not a valid save file: …`, nothing started.

- **Whole images.** A file made by `sre save --full-images` is refused in user mode (`this save file holds whole images: restoring it requires privileges`), and a privileged caller must ask for it with `--full-images` (privileged only, not with `--store`): the engine loads those images into the image store of the host under the names the file gives them, and such a name may be one the labs of the site use. Give that option only for a file you saved yourself.
- **The image of a machine.** In user mode each machine must have been saved from an image of the repository of the image its lab gives it (`sysreseval/base13` for `sysreseval/base13:1.38`). The version is the one of the file: a project saved before the image of its lab got a new version, or on another host of a pool, is restored on the image it was saved from, fetched when the host lacks it. A file that names an image of another repository is refused (`this save file was made with another image than the one of the lab for machine 'r1' (…): restoring it requires privileges`); a privileged caller restores it.

`--store <id>` restores one of the saved projects of the web site instead of a save file (see [`sre saves`](#sre-saves-list--delete-id)); `--owner <login>` (privileged only) names whose.

A lab that sets `allow_local_save_restore = False` is neither saved to a file nor restored from one in user mode (`sre save` to stdout, `sre restore -`): only `--store`. Privileged callers and the web agent, whose streams are the saved projects themselves, are not concerned. A project of an exam of the web site is not saved by its owner, to a file or with `--store`, as on a host in exam mode. A lab that sets `disable_local_run = True` is not restored by a student at the host itself, from a file or with `--store`: the new project would be one started there (`sre start` refuses it to the same callers); `sre saves list` then gives such a save the reason `its lab can only be started from the web site`. A save file of a hidden lab is not restored by that student either, as `sre start` does not start the lab for them: `lab '<name>' does not exist`, the line of a save file whose lab is gone, with nothing created (with `--store`, the list already says `its lab is not one you can start here`).

`--engine <engine>` (privileged only) names the container engine of the new project, as for `sre start`. A save file does not carry an engine either: whatever engine made it, the new project gets the first engine of the host that its lab accepts.

### `sre saves list | delete <id>`

The [saved projects](web-configuration.md#saved-projects) of the web front-end used from the host itself: what **File → Save Project** and **File → Restore Project** of the GUI run. The store is the directory the web agent of the host is configured with (`[saves] dir` of its `agent.toml` or of a file it imports, read by `sre` while it is still root): a save made here is found on the web site and on every pool host, a save made there is found here, and both count in the same limit. `sre` never writes in that directory itself: each access runs the helper program of the web front-end as the `sre` account, as the agent does. A host without web agent, without `[saves] dir`, or with `[saves] local = false`, has no saved projects for these commands (and the GUI keeps to its file dialogs there).

| Command | Description |
|---------|-------------|
| `sre saves list [--json]` | The saved projects of the caller, the newest first, with whether each can be restored here. `--json` is what the GUI reads: `configured` (the host has saved projects), `available` and `reason`, `saves`, `quota` (`max`, 0 = no limit, and `used`). With `--json` a host without saved projects is an answer (`configured: false`), not an error. |
| `sre saves delete <id>` | Delete one. |
| `sre save --store [--comment <text>] <running_lab>` | Save a running project there. |
| `sre restore --store <id>` | Restore one as a new running project. |

In user mode a caller sees, restores and deletes their own saved projects only (a save shared with a group is restored from the web site, which knows the groups). A privileged caller names the owner with `--owner <login>`; without it `saves list` lists everybody's, `save --store` saves for the owner of the project and `restore --store` finds the save by its id. The rules are those of the web site: the lab must be in the caller's lab list, when saving (a project started from a path is not kept) and when restoring; a save made on another architecture is not restored; a save of an exam project is restored by privileged callers only; the limit is `[saves] local_max_per_user` (5; `local_max_per_instructor`, 0 = none, for the members of `admin_gids` / `admin_uids` of `params.py`), counted with the saves made on the web site; a save needs `min_free_mb` of free space and is refused beyond `max_size_mb`. None of these commands runs in exam mode.

### `sre wipe`

```
sre wipe [--engine <engine>]...
```

Stops every running project of every container engine of the host (those it allows, and those the projects still there record) and removes everything under `/var/lib/sre/projects/` and the user public directories. When an engine cannot stop the machines (at a shutdown, what it needs may be gone already), the directories are removed all the same, and the command says so with exit status 1. Privileged only: the user-mode form is `sre stop-all`. On a pool host of the web site it also stops the projects of the web users placed there: `sre wipe-local` leaves those running.

`--engine <engine>` (`kathara`, `podman` or `kathara-kvm`; may be given several times) wipes those engines only: their machines are removed on the whole host (for Kathara, those of every user of the host), and of the directories only those of the projects they run, each as `sre stop` removes it (a project that records no engine belongs to the default engine of the host). The projects of the other engines go on, and the stray entries of the two directories stay. An engine the host does not use is refused before anything is touched. The tests of `sre wipe` use it, so that they never stop what another engine runs.

### `sre wipe-local`

Closes every **local** project of the machine and leaves the **web** ones running. A local project was started on the machine itself (the GUI of the user logged in, or `sre start` run by root); a web project was started by the web agent for a user of the [web front-end](web.md) placed on this host. The origin is the one [`sre status`](#sre-status) shows. Privileged only.

```
# sre wipe-local
local projects closed: 2
```

It is the command for a pool workstation where `sre wipe` and `sre stop-all` run by root would close what the web users do there: the script of a session-end button runs it before `sre set-drain`, without having to act as the student who leaves.

Each local project is stopped as `sre stop-all` does, and like it nothing else is touched: no Kathara wipe, the stray entries of the projects directory stay, and a project without `info.json` (a start in progress or failed) is left alone. `local projects closed: none` when there was none. When the directories of a project cannot be removed they are listed (`cannot remove: …`) and the exit status is 1; the other projects are closed all the same.

A project **without an origin file** (started by a version older than the file, the `?` of `sre status`) cannot be told from a web project: it is left running, and named in a warning on stderr (`warning: <project>: unknown origin (no origin file), left running`). Close it by name with `sre stop`.

### `sre connect [--shell <shell>] [--exec <argument…>] [--no-records] <running_lab> <device>`

Opens a terminal session on a device: the shell of a machine, or the management console of a managed switch when `<device>` is a network declared with `'mode': 'managed'` (prompt `<network>$ `, `exit` leaves). In user mode the console only accepts the commands of `params.switch_user_commands`, and it is refused when the lab sets `'allow_connection': False` on the switch. The commands of the console are listed in [Hubs, switches and VLANs](switches.md#the-console-of-a-manageable-switch).

| Option | Description |
|--------|-------------|
| `--shell <shell>` | Override the machine default shell (privileged only; not for a switch). |
| `--exec <argument…>` | Run one command via the shell and return (consumes rest of argv). On a switch: one console command, privileged only. |
| `--no-records` | Do not record the terminal session (privileged only). |

### `sre links [--follow] [--json] <running_lab>`

Prints the state of the link of each machine on each of its networks, as the machine itself gives it: `up`, `no-carrier`, `down` or `missing` (no interface of that name), `-` for a machine that does not run.

```
$ sre links cable
r1  eth0  lan1  up
r1  eth1  wan   down
r2  eth0  wan   no-carrier
r2  eth1  lan2  up
```

| Option | Description |
|--------|-------------|
| `--follow` | Print the states again at each change, read every `params.link_states_interval` seconds, until the project is closed or the standard input of the command is. |
| `--json` | One JSON object per line: `{"states": {"r1": {"eth0": "up", "eth1": "down"}, "pc3": null}}`. |

In user mode the hidden machines and those the lab closes to the students are left out, except in a debug project, and the command is refused for a lab that sets `show_link_states = False`. It is what the *Link state* column of the Networks tab shows: see [The state of the links](switches.md#the-state-of-the-links).

### `sre eval [-p path] [--auto-eval] [--save-records if-due|now] <running_lab>`

Evaluates a running lab. The atomic lock file `.private/eval_in_progress` prevents concurrent evals.

`--auto-eval` marks a *user-triggered self-evaluation* (sent by the GUI's *Start evaluation*). With `--user`, it enables the `delay_between_self_grade` cooldown, appends a line to `.private/auto_eval.log`, and prints the result JSON. Without `--auto-eval`, a `--user` invocation runs silently — no cooldown, no log, no stdout. The `auto_eval_count` (lines in `.private/auto_eval.log` before this run) is assigned to `self.auto_eval_count` and embedded in the archive's `answers`. If the lab sets `no_mark_on_self_grade`, letter grades (OK/MEH/FAIL) replace numeric grades. Results are archived as `.zst` — see [Archive format](internals.md#archive-format).

In exam mode `--user` is refused, but for the self-evaluations a lab allows while the exam runs (`max_self_grades_in_exam`, see [Self-evaluations during an exam](exam.md#self-evaluations-during-an-exam)). The result JSON then has the key `exam_self_evals`, `{"max": 3, "used": 1, "left": 2}`; once none is left the answer is `{"grades": null, "delay_before_self_grade": 0, "exam_self_evals": {…}}`, with exit status 0, and nothing is run.

`--save-records` then saves the recordings of the terminals of the project (`.private/records/`) in the archive directories (beside the archives, in the subdirectory of the day or of the project for [a directory that has such subdirectories](installation.md#4-sharing-evaluation-archives-for-sre-watch)), as `sre eval-exam` (`if-due`: when the last save is older than the `save_record_interval_during_exams` of the lab) and `sre end-exam` (`now`) do, even when the evaluation failed. A lab whose interval is `0` saves nothing. It is what the web agent adds to the evaluations of an exam whose terminals are recorded; a student cannot ask for it (refused with `--user`, the web agent's calls excepted).

### `sre state <running_lab> <state_name>`

Applies `NetScheme.<state_name>()` to a running lab. In user mode only the states declared `@sre_state(user_allowed=True)` of a lab setting `allow_user_states = True` are accepted, except on a debug project or a project in instructor mode, where every state is. File operations registered via `file()` / `append_to_file()` are injected via in-memory tar archives sent to `container.put_archive("/")`.

### `sre hint <running_lab> <question_hash> <level>`

Takes one more level of the hints of a question (the `hint()` texts of its description, see [Hints](lab-authoring.md#hints--hint)). This is what the button of the Questions tab runs, in the GUI and on the web site; it is rarely typed.

`<question_hash>` is the hash of the question as `info.json` gives it, `<level>` the level asked for:

- the **next** level of the question (the number taken so far plus one) is taken: one line is added to the log of the project (`.private/hints.log`: the question, the level, the time) and `info.json` is written again, with the text of that level in the description of the question;
- a level **already taken** changes nothing and is a success: the same request sent twice takes one level;
- a later level, a level the question does not have, a question without hints or an unknown hash end the command with status 1 and one line that says why. In a lab that ignores its hints (`no_hints = True` in its file) every question is one without hints.

The command prints one JSON object: `{"question": "<hash>", "level": <levels taken now>, "levels": <levels of the question>, "revealed": <true when this call took a level>}`.

In user mode it works on a project of the caller, like `sre state`. It is allowed during an exam: whether a lab used in an exam offers hints is the choice of its file. It loads the lab to know its questions, runs nothing in the machines, and may run while an evaluation does: an evaluation counts the hints taken when it started.

---

## Admin-only commands

### `sre transfer-hints <running_lab>`

Gives a running project the hints its student took in **another project of the same lab** ([The hints of the other projects of the lab](lab-authoring.md#hints--hint)). The agent of the web site runs it for the portal, which knows the projects of every host; it is not meant to be typed. It reads one JSON object on its standard input (1 MiB at most):

```json
{"hints": [{"question": "<hash>", "level": 2, "taken": 1798121000.0, "seen": 1798124600.0,
            "from": "<running lab name>"}]}
```

`taken` is the time the hint was taken and `seen` (optional) the last time its student had it before them in a running project (who gives the hints says when: [The hints of the other projects of the lab](lab-authoring.md#hints--hint)), both in seconds since the epoch; `from` names the project it comes from. A project takes hints **only when a hint costs points in it** (a grade element with a penalty for the hints of a question, in the self-evaluations or in the other evaluations, or a lab that counts them itself with `hints_used()`): where the hints are free it takes none, whatever it is given and whatever the period, and stays as a new project is, each hint waiting for its button. The command then prints `{"added": 0}`, writes nothing and ends with status 0. Otherwise the project takes those its lab allows: `hint_transfer_period` of the lab, else `params.default_hint_transfer_period` (`"4h"`). A hint counts when `seen` (else `taken`) is after the start of the project less that period; all of them with `"infinity"`, none with `0`. A question the project does not have, a question without hints (every question of a lab that says `no_hints = True`) and an entry that cannot be read are left out, a level is never above the levels of its question, and the levels below a level given come with it.

Each level the project lacks is one more line of its log (`.private/hints.log`), with the time the hint was taken and the project it comes from (`"from"`); `info.json` is then written again. Giving the same hints again changes nothing. The command prints `{"added": <the lines the log gained>}` and ends with status 1 and one line for an input that is not that object, an unknown project, or a log that cannot be written. It loads the lab to know its questions and runs nothing in the machines.

### `sre exec [--shell <shell>] <running_lab> <device> <command…>`

Runs `shell -c <command>` in a container and forwards stdout/stderr/exit code. Default shell is `params.default_exec_shell`.

When `<device>` is a managed switch (a network with `'mode': 'managed'`), `<command…>` is one command of its management console, e.g. `sre exec <running_lab> lan vlan/print` or `sre exec <running_lab> lan port/setvlan @pc1 10` (`@machine`: the port of that machine). The exit status is 0, or the error number given by the switch (17 when a VLAN already exists) with the message on stderr.

### `sre set-instructor-mode <running_lab>` and `sre remove-instructor-mode <running_lab>`

Switch the **instructor mode** of a running project (`sre start --instructor-mode` and `sre restore --instructor-mode` set it from the beginning). The mode is meant for the instructor's own project and has three effects:

- the texts the lab wraps in `instructor()` (see [Lab Authoring](lab-authoring.md)) are kept in `info.json`; for any other project but a debug project (`sre start --debug-project`, which keeps them too) they are dropped before the file is written, so students cannot read them;
- every `sre state` appends what it executed to the project's `operations.log` (evaluations are not logged, unlike in a debug project);
- every state can be applied, as to a debug project: `sre state` in user mode (what the GUI runs) no longer requires `allow_user_states` nor `@sre_state(user_allowed=True)`.

In the GUI all three show only while the *Instructor mode* button is on (see [GUI](gui.md)). Nothing else changes: hidden machines and grades are those of a normal project.

Both commands write `info.json` again; the question hashes do not depend on the mode, so the answers already given stay attached. `remove-instructor-mode` also deletes `operations.log`, unless the project is a debug project (which also keeps its instructor texts).

### `sre status`

Shows what runs on the machine: the version of SRE, the container engines of the host and what the cables of a lab need with each of them, where the host writes the archives of its evaluations, whether the web agent (`sre-agent`, see [Web front-end](web.md)) is running, and every running project with its origin, the user who created it and its container engine. Read-only, privileged only.

```
sre 0.17.0
container engines: podman (default), kathara-kvm (not set up: /run/sre-kvm/docker.sock is missing)
cable program (podman): /opt/sre/bin/sre-cable
archive directories: /var/lib/sre/archives (by day), /home/sre-archives
sre-agent: running (pid 812)
local drain: allowed, not asked
running projects: 3
ORIGIN  USER   ENGINE   PROJECT
web     alice  podman   20261118091203@@@sre@dhcp.py@@@alice
local   bob    podman   20261118091540@@@sre@nftables-filter1.py@@@bob
local   root   kathara  20261118100111@@@sre@nfs.py@@@root
```

- **`container engines`**: the engines this host allows, its default one first and marked `(default)`, then the others in the order of the parameter: what `sre start` chooses among for a new project (`container_engine` and `container_engines_allowed` of `params.py`, their `_by_host` tables, or the two functions a site may write again: see [Podman engine](installation.md#podman-engine-rootless-containers)). It is read from `params.py` alone, as every command reads it. An engine whose files are not on the host is marked `not set up: <path> is missing`: the store of Podman (`podman_dir`, made by `make podman-setup`), the socket of the virtual machine of kathara-kvm (made by `make kvm-setup`; it is there whether the virtual machine runs or not), the socket of the Docker daemon for Kathara. It says the engine is set up, not that it runs. When the parameters name no engine properly, the command run by root ends at once with what is wrong with them, as every `sre` command does; run as the `sre` account it still prints its status, with `container engines: unknown (…)` and that message.
- **`container_engine is not set: kathara, the Podman engine was never set up on this host`**: only where `params.py` names no engine for the host (`container_engine = None`) and the host runs Docker: it goes on with Kathara until `make podman-setup` is run there, or the package `sysreseval-podman` installed. `--json` has no key for it.
- **`network plugin (<engine>)`** / **`cable program (podman)`**: one line per engine of the host that is set up, what the cables of a lab need with it (without it they are hubs). For `kathara`, the network plugin of Kathara of the Docker daemon of the host, and for `kathara-kvm` the one of its virtual machine (asked on the socket the web agent observes it on: only while it runs, which the command never starts; otherwise `not known while the virtual machine does not run`): the version of its build and the modes it knows, `3, the build of this sre (hub, switch, managed, cable)`, `no version, older than the build of this sre (3): <how to install it>` (built before plugins had a version number), `2, older than …`, `4, newer than …`, `no cable (…): the cables of a lab are hubs`, `3 (hub, switch, managed, cable), but Docker 26.1.5 is too old for a cable (28 or later is needed): the cables of a lab are hubs` (see [Docker 28 or later for the cables](installation.md#docker-28-or-later-for-the-cables); said after the other texts too when the plugin also lacks the cable), `none: …` (no plugin), `not read (<error>)` (the daemon did not answer). The build of this sre is the one `make network-plugin` and `make kvm-image` install (see [Network plugin for the switch types](installation.md#network-plugin-for-the-switch-types)). For `podman`, the cable program (`cable_program`, `make sre-cable`) or `missing (<path>): …`. The sockets of the daemons are asked as root, with the Docker question below. `--json`: the key `network`, `{engine: {"verdict", "version", "expected", "modes", "reference", "enabled"}}` (`{"verdict", "path"}` for Podman; `"docker"`, the version of the Docker daemon, only when it is too old for a cable: the verdict of a plugin that has the cable is then `no_cable`; the verdicts: `current`, `newer`, `older`, `unversioned`, `no_cable`, `no_plugin`, `cable`, `unknown`, `error`), `null` when the engine parameters name no engine.
- **`archive directories`**: where this host writes the archive of each evaluation (`archive_dirs` of `params.py`; a lab may add directories of its own, not shown here). `(by day)` marks an entry that ends with `@@@day`: one subdirectory per day there (see [One subdirectory per day](installation.md#4-sharing-evaluation-archives-for-sre-watch)). The other suffixes are told the same way: `(by start day)` for `@@@daystart`, `(by project)` for `@@@start`, `(by day and project)`, `(by start day and project)`. On a host that has its own entry in `archive_dirs_by_host` the label names it: `archive directories (archive_dirs_by_host['s17']): /var/lib/sre/archives (by day)`. `none` when the list is empty.
- **`sre-agent`**: `running (pid N)`, `not running`, or `not running (no /etc/sreweb/agent.toml)` on a machine that is not a pool host (the path is the one of the layout). The agent is looked for among the processes (`/proc`), whatever started it: the systemd unit or a command typed by hand.
- **`local drain`**: only on a pool host whose agent knows the drains asked on the host itself (`sre set-drain` below): `forbidden`, `allowed, not asked`, or `allowed, asked on 2026-11-19 at 17:02:10`.
- **`Docker daemon`**: only on a host where `sre` gives root up before the code of a lab runs (none of its engines needs root, see [Root only at entry](internals.md#root-only-at-entry)): whether what runs as the `sre` account can ask the Docker daemon of the host, which is root for whoever asks. `Docker daemon: out of reach of sre`, `Docker daemon: none` (no socket), or `Docker daemon: WITHIN REACH of sre (…)` with the reasons: its socket is open to the account whatever its groups, the `sre` commands work with the group of the socket, the account is a member of that group, an access list of the socket (`setfacl`) opens it to the account or to another of its groups, or processes of the account started before it left a group still have it (their pids). The command, which root runs, asks the kernel: a process that becomes the account with the group of the commands alone, then with the groups of a session, then with the groups of each of its running processes, says whether it may write to the socket (the mode of a socket that has an access list does not tell). It is the one thing the command does as root: root is raised for that question alone and given up for good before the files of the projects are read. The set-up of the engine of the host (`make podman-setup`, `make kvm-setup`) is what takes the account out of the group: the line tells a host on which it was not run since. What comes from the socket itself (its owner, its group, an access list) is the host's to change, and the line says so.
- **`ORIGIN`**: `local` for a project started on the machine itself (the GUI of a student, or `sre start` run by root), `web` for a project the web agent started for a browser user.
- **`USER`**: the user who created the project: the login of the session for a local project (`root` for `sudo sre start`), the login of the web site for a web project.
- **`ENGINE`**: the container engine that runs the project: the one recorded when it was created, else (a project started by an older version) the default engine of the host. It is the engine every command asks for that project. `--json`: the key `engine`.
- **`PROJECT`**: the running lab name, as `sre stop`, `sre connect` and `sre eval` take it. The projects are listed in start order; `running projects: none` when there is none.

The origin and the user are read from `.private/origin.json`, which `sre start` (as well as `sre restore` and `sre pre-start-exam`) writes when it creates the project. A project created by an older version has no such file: its origin shows as `?` and its user is the one of its name. The web agent names itself with the environment variable `SRE_ORIGIN=web` in every `sre` it runs; `sre` ignores the variable when it was launched through `sre-wrapper` and `sudo`, so a student cannot have a local project listed as a web one. An agent started before the update keeps writing `local` until it is restarted (`sre-web-tool restart --all`).

With `--json` the same information is printed as one line of JSON, easier to read from a script (`sre status --json | jq .`):

```json
{"sre_version": "0.17.0",
 "engines": ["podman", "kathara-kvm"], "default_engine": "podman",
 "engines_not_set_up": {"kathara-kvm": "/run/sre-kvm/docker.sock"},
 "network": {"podman": {"verdict": "cable", "path": "/opt/sre/bin/sre-cable"}},
 "archive_dirs": ["/var/lib/sre/archives@@@day", "/home/sre-archives"], "archive_dirs_host": null,
 "agent": {"running": true, "pids": [812], "configured": true, "config_file": "/etc/sreweb/agent.toml",
           "local_drain": {"allowed": true, "asked": false, "asked_at": null}},
 "docker_daemon": null,
 "projects": [
   {"running_lab_name": "20261118091203@@@sre@dhcp.py@@@alice", "lab_name": "sre@dhcp.py", "origin": "web", "user": "alice"},
   {"running_lab_name": "20261118100111@@@sre@static_routing.py@@@carol", "lab_name": "sre@static_routing.py", "origin": null, "user": "carol"}
 ]}
```

- **`engines`**, **`default_engine`**, **`engines_not_set_up`**: the engines of the host, its default one first; the default one; each engine that is not set up with the path it misses (`{}` when every engine is set up). The three are `null` when the parameters name no engine properly (`sre status --json` run as the `sre` account; run by root the command ends on the message).
- **`archive_dirs`**, **`archive_dirs_host`**: the archive directories of the host as `params.py` gives them (their suffixes included: `@@@day`, `@@@daystart`, `@@@start`), and the name of the entry of `archive_dirs_by_host` they come from, `null` when the host uses `archive_dirs`.
- **`agent`**: `running` is `true` or `false` and `pids` the list of the agent's processes; both are `null` when the processes cannot be listed (no `/proc`). `configured` tells whether `config_file` exists (a pool host). `local_drain` is `null` when the agent says nothing about the drains asked on the host (no agent, or an older one); else `allowed` tells whether `sre set-drain` is accepted, `asked` whether a drain is asked and `asked_at` when (epoch seconds, `null` when not asked).
- **`projects`**: in start order, an empty list when nothing runs. `origin` is `local`, `web`, or `null` for a project without an origin file (the `?` of the table); `lab_name` is the lab of the running lab name.
- **`docker_daemon`**: `null` on a host one of whose engines needs root (the account reaches the daemon there by design); else `{"socket": "/var/run/docker.sock", "present": true, "group": "docker", "within_reach": false, "reasons": [], "processes": []}`: `reasons` holds any of `socket`, `commands`, `member`, `access_list`, `processes` (the five cases of the text line), `processes` the pids of the processes of the account whose groups open the socket (`null` without `/proc`), `group` the name of the group of the socket (`null` without a socket).

### `sre set-drain` and `sre remove-drain`

On a pool host of the web site (see *A drain asked on the host* in [A pool of workstations](web-configuration.md#a-pool-of-workstations)), `sre set-drain` asks for the **drain** of the machine it runs on: the portal places no new web project there and powers the host off once it is empty (nobody logged in, no project left), as *Drain* on the Pool page does. It is meant for the script of a session-end button, in place of a shutdown that would stop the web projects other users run on the workstation. Privileged only.

```
# sre set-drain
drain asked: no new web project on this host, powered off once it is empty
# sre remove-drain
local drain removed
```

`sre set-drain` leaves a request for the web agent of the host (`local-drain.json` in `/var/lib/sre`), which tells the portal within a few seconds. It exits with 1 and asks for nothing when no agent would honour the request, so that a script can fall back on a plain shutdown:

- `sre-agent is not running on this host`;
- `the sre-agent of this host does not handle local drains` (an agent older than this command);
- `local drains are forbidden on this host`: `allow_local_drain` of `agent.toml` is false, or an instructor forbade it from the Pool page (which holds until the next boot).

It does not know whether the portal has the host **disabled**: there it succeeds too, but the portal never powers a disabled host off, so the machine stays on unless its `agent.toml` has `allow_power_off_when_disabled = true` (a drain then powers the host off whether it is disabled or not).

The request is written while the command is root, and belongs to root. On a host where root is given up before the code of a lab runs (none of its engines needs root), the agent takes no request of anybody else, so `sre set-drain` run as the `sre` account itself answers `on this host the drain is asked by root: run sre set-drain as root` and writes nothing; on the other hosts that account may still ask.

`sre remove-drain` removes the request, whatever the agent says (`no local drain was asked on this host` when there was none). It only removes the drain asked on the host: a drain an instructor set from the portal is cancelled there (*Enable*), and an instructor can cancel the one of the host too. The request does not survive a reboot. `sre status` shows where the host stands.

### `sre eval-all [--display-grades / --no-display-grades]`

Evaluates every running lab instance concurrently. `--no-display-grades` suppresses the per-lab grade summary.

An evaluation that fails does not stop the others: the project is named on stderr with the error (`<project>: evaluation failed: <error>`), every other project is evaluated, and the command ends with status 1. It ends with status 0 when every project was evaluated.

### `sre check [-p] <lab> [<state>] [--for-user <login>]…`

Validates a lab module without deploying: imports it, runs `Data.generate()`, checks that the `Data` instance survives the `data.json` round trip (`to_json()` / `from_json()`, `pack()` / `unpack()`), builds `NetScheme` (and prints the weight of every machine and of the lab: `weight: 210 (35 machine(s))`, or the one the module declares with `lab_weight`), runs `initial()`, calls `Grade.grade()`. With `state`, also validates that state method. The networks that are not hubs are printed with their type and the VLANs of their ports, and the console commands a state sends to a managed switch are listed with its other operations (`switch <network>: cmd …`). The numbered sections of `informations` (`info_subtitle()` / `@@sec@@` markers) are resolved as at `sre start` and printed as an outline (number, title, tag), and the `@@ref@@` references of the question texts are checked: a marker outside a header, a level jump, a tag defined twice or unknown, or languages whose sections differ, is a `FAIL`.

A lab that allows saving (`allow_save_restore = True`) gets two more checks. Its `save()` and `restore()` states are run. And, when it has no `save_key`, it must do nothing **on the host**: `sre check` then runs every state of the lab (a state that cannot be run without a project is named, not judged) and its grade, and fails when one of them registers a host command (`host_cmd()`), a host callback (`host_callback()`), a copy into a machine of a file of the project's host directory (`cp_from_host()` with a relative source) or a host test (`test_host()`); the operations are listed. Without `save_key` a student can change the `Data` and the host files of a save file before restoring it, and those operations would run with that content, as the `sre` account. Set `save_key`, or do not allow saving. A lab that sets `disable_local_run` is told so (`students start this lab from the web site only`), and a value that is neither `True` nor `False` fails the check.

The lab is checked **as it is in the directory of the path given**, links not resolved: when the `titles.json` of that directory overwrites attributes of the lab or gives it a flavor (its options `"@attributes"` and `"@flavors"`), the check says so right after the import (`ok  no_hints = True: overwritten by <file> (the lab file: unset)`, `ok  flavor: the preset 'fixed', given by <file>: the lab starts with it, without its form, and is checked with it`), then builds and grades the lab with those attributes and that flavor. A faulty entry for the lab fails the check (`FAIL  <file>: "@flavors", vlan.py: the Flavor of the lab has no preset named 'fixd'`), and a `titles.json` that cannot be read is named: it gives the lab nothing.

For a lab with hints the check also says what a project of the lab takes from the [other projects of its student](lab-authoring.md#hints--hint): `ok  hint_transfer_period: a project of this lab takes the hints its student took in another project of the lab, since 4 h before its own start (the '4h' of the site)`, `… whenever they were taken (set by the lab)`, or `… takes no hint from another project of its student (set by the lab)` for a period of 0. A lab none of whose hints costs anything gets `ok  hint_transfer_period: the hints of this lab are free, so a project of it takes no hint from another project of its student (where they cost points, it takes them, since 4 h before its own start; the '4h' of the site)`: the second half is for the same file given penalties by the `titles.json` of another directory. A `hint_transfer_period` that is no period fails the check. Unless the period is 0 (also for a lab whose hints are free, for the same reason) the lab is built a second time, with other drawn values, and a question with hints whose hash differs between the two is noted (`--  question 'Gateway of 10.1.2.254': its hash changes with the data drawn, so its hints are not taken from another project of the lab (give it a fixed hash: hash=)`). The attribute in a lab without hints, or in one that ignores them, is a remark.

For a lab whose [hints cost points](lab-authoring.md#the-cost-of-the-hints--hint_penalties), the check prints under its `ok  hints:` line what each level of each question costs and on how many grade elements (`hints of 'Gateway': level 1: self -10% on 3 element(s), exo -20% on 4 element(s); level 2: …`), then `ok  hint penalties: the hints of 2 question(s) cost points`. It fails on a `hint_penalties` attribute that cannot be read, on a `hint_penalties_by_order` that is neither `True` nor `False`, on a grade element whose `hints=` names no question of the lab or a question without hints, and on a `hints=` or `hint_penalties=` argument that makes `grade()` raise. It notes (`--`) penalties that have fewer values than a question has levels, questions whose hints stay free while others cost, a grade element with `max_grade` 0 that names a question, penalties declared in a lab none of whose elements takes a question, a lab that both declares penalties and calls `hints_used()`, and penalties in a lab that says `no_hints = True`.

For a lab that wrote the text shown beside the button of its hints (`hint_messages`, [The words beside the hint button](lab-authoring.md#the-words-beside-the-hint-button--hint_messages)), the check prints after those lines the sentence a student reads before each level of each question, in the default language of the lab and with its placeholders filled (`beside the hint button of 'Gateway': before level 1: 'Using this hint costs 20% of the points of this question.'; before level 2: …`; the questions that read the same are on one line), then `ok  hint messages: the lab wrote the text shown beside the button of the hints (2 wording(s))`. It fails on a `hint_messages` attribute that cannot be read and on a `hint_messages=` argument that makes `grade()` raise. It notes (`--`) messages of the lab in a lab none of whose hints costs anything, more messages than levels, a name between braces that is no placeholder, a `{penalty}` or `{penalty_now}` that no single number tells, a `hint()` or `instructor()` text in a message, messages on a question without hints, and messages in a lab that says `no_hints = True`. A lab without messages gets none of these lines.

For a lab that names a script to adjust its parameters (`adjust_parameters`, in its file or in the `titles.json`), the check loads the script and asks it what it gives a project the caller starts: `ok  adjust_parameters: <script>, run when a project of the lab starts`, then `ok  adjust_parameters, for the caller: nothing adjusted` (or the attributes and the flavor on one line: `max_hint_level=1; no_mark_on_self_grade=false; flavor="medium"`). `--for-user <login>`, which may be repeated, asks it also for that login as a student who starts the lab at the host (`ok  adjust_parameters, for the student 'alice': …`). A script that is not found, does not load, raises, or answers something that cannot be applied fails the check: every start of the lab would be refused. A script that is itself listed to the students as a lab (every `.py` file of the lab tree is, unless a directory or its file name holds `_HIDDEN_` or another of the names the list leaves out) is told with the name they see: `--  adjust_parameters: the script is a file of the lab tree, and the students see it in the list of labs as '<name>': …`. The rest of the check is the lab as its file and the `titles.json` give it: what an answer changes is not built. A lab without such a script says so when `--for-user` is given.

A lab that caps the level of its hints (`max_hint_level`) gets a line under its hints: `ok  max_hint_level = 1: the hints of a question are offered up to that level (4 question(s) have more)`, `ok  max_hint_level = 0: no level of the hints is offered to the students and none counts in the grading`, a remark for a lab without `hint()`, and a failure for a value that is not a whole number, 0 or more.

The check prints the sources of the lab as a project started now would record them, right after the import: `ok  sources: 1a2b3c4d5e6f (lab file <id>, 9 file(s) of lib/: dhcp.py, dhcp_probe.py, …)`. The first value is the digest that names them all, the second the id git gives the content of the lab file (`git hash-object <file>` prints the same), then come the files of `lib/` the lab uses: read the list once for a new lab, a library the lab reads by a path built at run time is not in it (see [Which code graded an evaluation](lab-authoring.md#which-code-graded-an-evaluation-lab_version-and-the-sources)). A lab that sets `lab_version` has a line for it, and a value that is no version fails the check (`FAIL  lab_version = 1.5 of the lab: a whole number, or a text of one line and 64 characters at most, is expected`).

### `sre watch [--timeout <sec>] [--interval <sec>] [-H <regexp>] [-S <time>] [-L] <dir…>`

Live terminal dashboard scanning `<dir…>` for `.zst` archives (and the archives of the packs found there). Default refresh: `params.default_dashboard_refresh_interval_in_watch_command`. `--timeout` is the inactivity-alert threshold (default 90 s). `-H/--hostname-filter` and `-S/--starting-time` preset the `R` and `S` keys.

One row per **running project instance** on a host: hostname + lab + the start timestamp of `running_lab_name`. A lab opened twice by the same student gives two rows with their own grades and alerts; a lab stopped then started again keeps its old row until it is dismissed (`P`), hidden (`S`) or collapsed. `-L/--only-last-instances` (the `L` key) collapses to one row per host and lab: the most recently *started* instance, whatever the age of its archives. Dismissals and `S` apply after the collapse, so they never reveal an older instance. Lab counts and statistics are per instance.

The screen of the grade elements of a project whose lab adjusted its parameters by a script (`adjust_parameters`) has one line more under its header: `Adjusted at the start of the project: max_hint_level=1; no_mark_on_self_grade=false; flavor="medium"`, read in the archive shown.

**Columns** (from each archive):

| Column | Source |
|--------|--------|
| HOSTNAME / LOGIN | `answers["hostname"]` / `answers["login"]` |
| LAB NAME | Middle segment of `running_lab_name`, its `@` decoded back to `/` (the lab path given to `sre start`) |
| STARTED | First segment of `running_lab_name` (instance start; time only when today) |
| GRADE | `total_grade / total_max` |
| W/O HINTS | `total_grade_without_hints_exo_eval / total_max`: what that evaluation would have given had the student taken no hint. The column is in the table of a lab only when one of its rows has the value, that is a lab whose [hints cost points](lab-authoring.md#the-cost-of-the-hints--hint_penalties); a row whose archive does not tell it is blank there. In such a table both grade columns print their decimals, to the hundredth (`8.25/16`), since the two numbers of a row may differ by less than a point; the other tables round the grade as before |
| ERR | Length of `errors` |
| LAST EVAL | `eval_date` (`YYYYmmddHHMMSS`) |
| TIME REMAINING | `answers["exam_time_remaining"]` minus elapsed since `answers["answers_updated_at"]` |

**Keys**:

| Key | Context | Action |
|-----|---------|--------|
| `t` | Any | Toggle focus between Projects and Alerts |
| `↑` / `↓` | Projects / Alerts | Move selection |
| `Enter` | Projects | On a project row: its grade elements (with the columns `Hints` and `Final`, the penalty of the hints and the grade less it, for a lab whose [hints cost points](lab-authoring.md#the-cost-of-the-hints--hint_penalties)); on a `Lab:` row: per-element aggregation over the lab's instances (the grades obtained) |
| `P` | Projects | Dismiss selected project instance (hostname + lab + start) |
| `H` | Projects | Dismiss all projects from the selected hostname |
| `R` | Projects | Set a hostname regexp filter (empty = show all; initial value: `-H`) |
| `S` | Projects | Only show projects with an archive received after a time (empty = no limit; initial value: `-S`) |
| `L` | Projects | Toggle "only last instances": one row per host and lab, the most recently started (initial value: `-L`) |
| `U` | Either | Un-dismiss all |
| `d` / `Enter` | Alerts | Dismiss selected alert |
| `q` / `Ctrl-C` | Any | Quit |
| `?` | Any | Toggle help |

Dismissals self-expire: inactivity alerts return on new archives, error alerts return when the count changes.

### `sre preload-images [--random-delay <sec>] [--progress] [--engine <engine>]… [--from-other-stores] [--uid-ranges <N>] [--min-free-space <size>] [--prune | --prune-only] [--keep-labs <file_or_dir>]… [-n | --dry-run] <file_or_dir…>`

Reads the lab `.py` files and pulls each image they name, once, into the store of the container engine of the host (`docker pull`, or `podman pull` with the Podman engine: the two stores are apart; the kathara-kvm engine has a third one, in its virtual machine, which is started for the time of the preload). On a host that allows both engines each image is pulled for each of them, the default engine first; `--engine <engine>` pulls for that one alone, and the option may be given several times (`--engine kathara --engine podman`: these engines, in that order; each must be allowed on the host).

With `--from-other-stores` the registry is only asked for the images **no engine of the host has**. For each image and each engine served: an image the store of the engine already has is left as it is (`<image>: already there`); an image it lacks is copied from the store of another engine of the host that has it (`copying <image> from kathara to podman …`: what one engine writes out is loaded by the other, nothing goes to the disk in between, and the registry is not asked); an image no store has, or whose copy failed, is pulled as without the option. So on a host with two engines a new image is downloaded once: the first engine served pulls it and the second copies it. The other stores are those of every engine SRE knows that is installed on the host, **whether the host allows it or not**: a host switched from Docker to Podman takes its images from the Docker store it still has. An engine that is not installed, or whose store the `sre` account cannot reach, is no source. Nor is one named in `images_never_copied_from` of `params.py`: with `("kathara-kvm",)` there, the virtual machine of that engine is no longer started to be asked what it holds (it is otherwise, unlike at a start), and its own store can still be filled with `--engine kathara-kvm`. Two things to know: with the option, an image pushed again to the registry under the same tag is not fetched while a store of the host has the old one (run the command without the option for that); and a copy saves the download, not the time (measured on a workstation for an image of 2.3 GB: 40 s for the copy from Docker to Podman, 24 s for its pull from the registry of the site). The files are parsed, never imported, and an image is found wherever the file writes it: every `sre_docker_image(...)` call with a literal name (in a machine spec, but also kept in a constant such as `SCAN_IMAGE = sre_docker_image("scan13")` used by the specs, assigned with `spec['image'] = ...`, or given to `default_image`), and every image written as a plain string where an image is expected (the `'image'` key of a spec, `Machine(image=...)`, `spec['image'] = ...`, `default_image`), directly or through a name of the file holding that string. A name computed when the lab runs (`sre_docker_image(name)` in a loop, an f-string) is not seen: write the names out for such a lab to be preloaded. A file that does not parse is reported on stderr and skipped. `--random-delay <sec>` waits 0–N seconds before pulling (smooths thundering-herd when invoked across many hosts). `--progress` also writes the steps as JSON lines on stderr (`{"phase": "preload", "status": "start", "total": N}`, then `"status": "pull"` with `image` / `current` / `total` before each pull and `"status": "error"` with `image` after a failed one); what is printed on stdout and the exit status are unchanged. It is what the agent of the web front-end runs when the portal gives its host a turn to preload (see *Pre-loading the images* in [A pool of workstations](web-configuration.md#a-pool-of-workstations)). The same copy can be made when a project starts, for the images still missing then: `images_from_other_stores` of `params.py` (see `sre start`).

With `--uid-ranges N` (0 by default: nothing) each image is also made ready for the first N uid ranges of the host, once the images are there: `preparing <image> for N uid range(s) (podman) …`. Only the Podman engine has something to prepare: each of its projects runs in a uid range of its own and Podman makes a copy of an image for each range that uses it, when the first project of the range starts (some seconds; see *What a uid range costs* in the installation guide). An image that could not be loaded is not prepared, and a preparation that fails is a warning, not an error of the command: the first project of that range then waits, as without the option. With `--progress` each preparation is one more step, announced by a `prepare` event.

With `--min-free-space <size>` (`10G`, `500M`, or a number of bytes; 0 by default: no check) an image is loaded, by a download or by a copy, only while the file system of the store it goes to has at least that much free. It is looked at before each image: the one of the Docker daemon's data directory, of `podman_dir`, or of `kvm_dir` for the `kathara-kvm` engine (the disk of its virtual machine grows there). Below it, an image the store has is left as it is (`already there (the registry is not asked: …)`), no uid range is prepared, and a missing image is an error: `<image>: not downloaded: 4.2 GiB free on /var/lib/sre/podman, 10 GiB asked`. The other images and the other engines are still tried, and the command ends with status 1 and `N image(s) not downloaded for lack of free space`. With `--progress` the `error` event of such an image has `"reason": "space"`. The agent of the web front-end uses the option, with 10 GiB unless `[preload] min_free_space` of `agent.toml` says otherwise; the boot unit does not.

With `--prune` the command ends by **removing the images no lab uses**: the old versions of the images, which otherwise stay in the stores for ever. From the store of each engine served, an image goes when all three are true: no container of the store was made from it, running or stopped; none of its names is an image of the lab files given to the command (nor the default image, `default_docker_image` of `params.py`); none of its names matches a pattern of `images_kept_by_prune` of `params.py`. The names are compared in one form (`debian:12` is `docker.io/library/debian:12`, a name without tag is `:latest`). An image with one kept name is left whole, with its other names; an image without any name goes unless a container was made from it. `--prune-only` makes that removal alone: nothing is downloaded, copied nor prepared and the registry is not asked (the option is refused with `--prune`, `--from-other-stores`, `--uid-ranges` and `--min-free-space`). `--keep-labs <file_or_dir>` (with one of the two options; may be given several times) names lab files whose images are kept too, without being downloaded: the labs of the host that are not among those preloaded.

```
Removing the images no lab uses (podman) …
  kept (in use): docker.io/sysreseval/base13:1.38
  removed: docker.io/sysreseval/netdev13:1.48
  removed: docker.io/sysreseval/web13:1.41
  2 image(s) removed, 3.1 GiB freed, 1 in use (podman)
```

A removal is never forced: an image the engine refuses to remove (a container made from it in the meantime, another image built on it) is left, with `not removed: <image>: <what the engine said>`, and that is not an error. **Nothing at all is removed**, and the command ends with status 1, when the images of the labs are not all known: a path that does not exist, no `.py` file, or a lab file that cannot be read or parsed (a warning without the option; with it `ERROR no image is removed: 1 lab file(s) could not be read and may name images (…)`). A wrong `images_kept_by_prune` ends the command before anything is downloaded or removed. A store that cannot be listed is the error of that engine alone (`the images of the store (podman) cannot be listed, none is removed: …`, and status 1 at the end); the other engines are served. The space freed is what the file system of the store has more once the images are gone; it is left out when it is not known, or when nothing more is free (a store whose file system shares its blocks with a snapshot gives nothing back; a few small images may not show either).

With `-n` / `--dry-run` (with `--prune` or `--prune-only`; refused without one of them) the command **only tells what would be removed**, and nothing changes on the host: no download, no copy, no uid range, no removal, and no wait of `--random-delay`. The lines are those of the removal with `would be removed:` in place of `removed:`, so a command line can be tried before it is run:

```
# sre preload-images --prune-only --dry-run /opt/sre/lab/
…
Dry run: nothing is downloaded and nothing is removed.
The images no lab uses (podman), dry run: none is removed …
  kept (in use): docker.io/sysreseval/base13:1.38
  would be removed: docker.io/sysreseval/netdev13:1.48
  would be removed: docker.io/sysreseval/web13:1.41
  2 image(s) would be removed, 1 in use (podman)
```

Its errors are those of the removal, with status 1: a lab file that cannot be read, a wrong `images_kept_by_prune`, a store that cannot be listed. Three things a dry run does not tell: the space the removal frees (the images share layers: it is measured once they are gone); an image the engine will refuse to remove; and the store of an engine that something must be started for. The virtual machine of the kathara-kvm engine is not started by a dry run (`not listed (kathara-kvm): the store does not run, and a dry run starts nothing (the removal itself starts it)`); its store is listed when the machine runs.

With `--prune` the order is: the downloads and the copies, then the removal, then **one more try of the images `--min-free-space` had left out** (`<image>: not downloaded yet: …` before the removal; the error only when the room is still lacking after it), then the uid ranges. The new versions are downloaded first, so that a layer the old version shares with the new one is not downloaded again. With `--progress`: one `{"phase": "preload", "status": "prune", "image": …}` event before each removal, then for each engine `"status": "pruned"` with `removed`, `in_use`, `kept`, `not_removed` and `freed` (bytes), or `"status": "prune_error"` with `text` when nothing was removed; none of them counts in `total`, and `--prune-only` writes no `start` event. A dry run writes `"status": "would_prune"` with `image` for each image that would go, never `prune`, and its `pruned` event has `"dry_run": true`, `would_remove`, and 0 for `removed`.

What a removal cannot know:

- a project **restored from an older save**, or started with `-p` from a lab that is not among the files given, downloads its image again;
- a lab whose image name is computed when it runs is not seen (as for the preload): its image goes once no container uses it;
- on a Docker daemon that also serves other work, every unused image of that work goes, unless `images_kept_by_prune` names it: `images_kept_by_prune = ("registry.example.org/*", "postgres:*")`;
- an image downloaded for a project that is being started from a lab outside the files given can go between its download and its first container: that start fails, the next one downloads again.

With the kathara-kvm engine (a host that allows it, or `--engine kathara-kvm`) the virtual machine is started for the removal, as it is for a preload, and stops by itself afterwards as after any use. The room is made in the disk of that machine, whose file on the host (under `kvm_dir`) does not shrink: no space freed is told for that engine, and the next images of the machine take that room. The web agents run the same removal when the portal asks them to, or after each of their preloads (*Removing the old images* in [A pool of workstations](web-configuration.md#a-pool-of-workstations)); the boot unit does not.

### `sre make-titles [-o <file> | -r] [-d] [-k] <directory>`

Generates `titles.json` sidecars so the Open project dialog of the GUI and the Open page of the web front-end show friendly labels (e.g. `static_routing.py` → "Static routing"). Labs without a `title` attribute are skipped.

It also computes the **weight** of every lab (what one project of the lab weighs in the load of a pool host of the web front-end, 1 being one plain idle container: the sum of the weights of its machines, or the `lab_weight` the module declares; see *The weight of a lab* in *Lab authoring*) and stores them under the option `"@weights"` of the same file: `{"@weights": {"dns1.py": 30, "static_routing.py": 13}, …}`. The lab is built without Docker, as `sre check` does, for its default flavor; a lab that cannot be built that way gets a warning and no weight, nothing fails. The weights are computed, never written by hand: every run replaces those of the file, and a directory whose labs have no title gets a `titles.json` holding its weights alone with `-r`.

It also stores, under the option `"@engines"`, the **container engines** of the labs that do not accept all of them (their module sets `container_engines`): `{"@engines": {"my-lab.py": ["kathara", "kathara-kvm"]}, …}`, those labs alone, each with its engines in the order of the attribute. No lab is built for it; a value that is not a list of engines gets a warning and no entry. It is what the web portal places a project by: only on a host that allows one of these engines (*Container engines* in [A pool of virtual machines](web-configuration.md#a-pool-of-virtual-machines)). It is computed like the weights, at every run: run the command again when the `container_engines` of a lab changes (`sre start` reads the lab itself, and refuses it on a host that allows none of its engines).

It also stores the **languages** every lab exists in under the option `"@languages"`: `{"@languages": {"dns1.py": ["fr", "en"], "ospf.py": ["fr", "de", "en"]}, …}`, the lab's own language first (its `default_language`), then the others by code. A language counts when the lab has a text in it: a translation in its `_TRANSLATIONS`, in its `title` or in the `informations` of its `NetScheme` (see *The details of a lab* in *Lab authoring*). They are computed like the weights, at every run, and are what the *Details* button of the Open project dialog and of the Open page shows beside each lab: run the command again when a lab is translated into one more language.

The two options written by hand that change what a lab is in a directory, `"@flavors"` and `"@attributes"` (*The flavor and the attributes of a lab in its directory* in *Lab authoring*), are kept as they are, like `"@sort"`, and are taken into account: each lab is looked at with the attributes its directory overwrites and built with the flavor its entry gives it, so the weight and the languages stored are those of the lab as it starts there, and `"@disable_local_run"` lists the labs the directory makes web-only. They are read in the file the labs are listed in (the one given with `-o`). Every fault of the two options is a warning on stderr that names the file (`sre make-titles: <file>: "@attributes", *: no_hints = 'yes': true or false is expected`), as is an entry that names no lab of the directory; nothing is corrected, and a lab with a faulty entry is looked at as its file says.

It also stores, under the option `"@save_restore"`, the labs whose projects may be **saved and restored** (their module sets `allow_save_restore = True`): `{"@save_restore": {"dhcp.py": true, "traceroute.py": true}, …}`, the labs that allow it alone, each with `true`. No lab is built for it: the attribute is read from the module. It is computed like the weights and the languages, at every run, and is the second thing the *Details* button shows (the word *save* beside the lab): run the command again when a lab starts or stops allowing it.

It also stores, under the option `"@disable_local_run"`, the labs students start **from the web site only** (their module sets `disable_local_run = True`): `{"@disable_local_run": {"kubernetes.py": true}, …}`, those labs alone, each with `true`. No lab is built for it. It is what greys such a lab in the *Open project* dialog of a student: run the command again when a lab starts or stops setting the attribute (`sre start` reads the lab itself and refuses it either way).

| Option | Description |
|--------|-------------|
| `-o, --output-file <file>` | Write all titles to `<file>` (incompatible with `-r`). |
| `-r, --recursive` | One `titles.json` per directory containing labs (incompatible with `-o`). |
| `-d, --directories` | Also list the sub-directories of each directory, with a `null` title to be written by hand (see below); with `-r`, the directories holding sub-directories only get their `titles.json` too. |
| `-k, --keep-titles` | Keep the titles already written in the file; only the labs without one get the `title` of their module (see below). |

Output keys match `sre list`: `"<name>.py"` for file labs, `"<dirname>"` for directory labs. A rerun merges into the existing file: its options and the order of its entries are kept (a manual order survives, and its subtitles stay where they are), the labs found now are updated, the entries naming nothing on disk any more are dropped, the new labs are appended by name; a fresh file lists the labs by name. The languages of a title are written sorted, the file atomically. Stale entries are also dropped at read time by `sre list --with-titles`.

A lab whose module has a `title` gets that title back at every run, over the one written in the file. With `-k` (`--keep-titles`) an entry that already has a title (a string or a `{lang: text}` table) keeps it, whatever the lab says. An entry without one (`null`, `""`) and a lab not listed yet get the `title` of the module, as without the option; everything else is the same (the options, the order, the subtitles, the computed options replaced). It is the way to refresh the weights, languages and other computed options of a file whose titles were written by hand: `sudo /opt/sre/sbin/sre make-titles -k -r /opt/sre/lab`.

**Options and sub-directories** (written by hand): every key starting with `@` is an option, never an entry. `"@sort"` sets the order of the entries of the directory in the lab tree, the same in the GUI and on the web: `"name"` (the default: the file names, byte-wise), `"title"` (the labels in the language of the user, case and accents ignored, numbers compared as numbers so that "TP 2" comes before "TP 10"; a lab without title sorts by its file name) or `"manual"` (the order of the entries in the file, then the unlisted ones by name). In every mode the sub-directories come first, then the labs (inside each group, when a manual order has subtitles: see below). A directory without the option takes the one of the nearest ancestor (so `/opt/sre/lab/titles.json` sets the whole tree); an unknown value is ignored and `sre make-titles` warns about it. A key may also name a sub-directory, with a title (shown instead of its name, in the language of the user) or `null` (shown by its name; listed for its position in the manual order only); `sre make-titles` keeps such entries as they are.

```json
{
  "@sort": "manual",
  "s4":               {"en": "Semester 4",      "fr": "Semestre 4"},
  "static_routing.py": {"en": "Static routing", "fr": "Routage statique"},
  "tp_ssh":           null
}
```

**Subtitles of a manual order** (written by hand): a key starting with `@subtitle`, written among the entries of a directory in the `"manual"` order, is a subtitle: its value (a string, or a `{lang: text}` dict like a title) is shown as a row of text above the entries that follow it in the file, up to the next subtitle. What follows `@subtitle` in the key is free and only makes it unique, a JSON key being allowed once (`"@subtitle 1"`, `"@subtitle routing"`). The entries before the first subtitle form a group without one, the unlisted entries end the last group, and each group shows its sub-directories then its labs. A group with nothing to show (exam-only labs for a student) has no row; a subtitle without text is ignored, as are the subtitles of a directory in the `"name"` or `"title"` order. See *Groups of a manual order* in [Lab Authoring](lab-authoring.md).

```json
{
  "@sort": "manual",
  "@subtitle addressing": {"en": "Addressing", "fr": "Adressage"},
  "dhcp.py":              "DHCP",
  "@subtitle routing":    {"en": "Routing", "fr": "Routage"},
  "static_routing.py":    {"en": "Static routing", "fr": "Routage statique"}
}
```

Unlike the options, which the command writes first, a subtitle is kept at its place among the entries when the command runs again. The new labs are appended at the end of the file, hence in its last group. The command warns about a subtitle without text (the key is kept) and about a key written more than once in the file, of which JSON reads the last value only: two subtitles under the same key give one.

**Sub-directory entries written by the command** (`-d`): without the option the command never writes a sub-directory key, it only keeps those already there. With `-d`, the `titles.json` of a directory also lists its sub-directories, those of the lab tree (a lab lies somewhere below them; exam-only ones included, like the labs), each with `null` until a title is written by hand: the keys are there, only the titles are left to type. A sub-directory already listed keeps its entry and its place; the missing ones are added by name after the last sub-directory entry of the file, else before its first entry (in a file with subtitles: of its last group, where the tree shows the unlisted sub-directories), so a fresh file lists the sub-directories then the labs, as the tree shows them, and the tree shown is the same before and after in every `"@sort"` mode. With `-r -d` every directory of the tree gets its file, including a level holding sub-directories only such as the lab root (`/opt/sre/lab/titles.json`), which `-r` alone never visits. The line reporting a written file names the sub-directories still without a title:

```
wrote 2 title(s) to /opt/sre/lab/titles.json (sub-directories without a title: s4, sre)
```

Typical usage: `sudo /opt/sre/sbin/sre make-titles -r /opt/sre/lab`, or with `-d` to also get the sub-directory entries to title, and with `-k` when titles were written by hand in the files.

### `sre update [--main | --ref <tag|branch|commit>] [--check | --force] [-y] [--venv]`

Updates the installation (`params.main_sre_dir`, `/opt/sre`) from the GitHub repository `sysreseval/sysreseval` (`params.update_github_repository`). Privileged only, and root only: the tree is root-owned. By default the latest published release is installed. The installed version is the commit recorded by the previous update in `<main_sre_dir>/.sre-update.json` (or the checked-out commit of a `git clone`), so an unchanged repository means "already up to date".

| Option | Description |
|--------|-------------|
| `--main` | Follow the head of the `main` branch instead of the latest release. |
| `--ref <tag\|branch\|commit>` | Install this tag, branch or commit, e.g. the previous commit printed by the last update, to go back. |
| `--check` | Only report the installed and the available versions; nothing is changed. |
| `--force` | Install again even when the requested commit is already installed. |
| `-y, --yes` | No question: every customised parameter of `params.py` is kept and no confirmation is asked (required when stdin is not a terminal). |
| `--venv` | Rebuild the Python virtual environment (`make venv`, a few minutes) as the last step. |

What an update does, in order:

1. Checks: no exam configured (`sre del-exam` first), a writable tree (on a read-only NFS mount, run it on the server), one update at a time.
2. Downloads the source archive of the commit into a temporary directory of the tree and decides everything before touching anything: which files change, which are deleted, what `params.py` becomes, and that the new code compiles with the venv's Python. A link found in `lab/` or `lib/` where the new version has a directory ends the update here (see below).
3. Prints a summary and asks for a confirmation (unless `--yes`).
4. Runs `sre wipe`: every running project is stopped and removed, since the new code may not handle projects started by the old one. A host that can run no project skips the wipe with a warning (run `sre wipe` on the client hosts): with the Kathara engine a host without Docker daemon (`params.docker_socket_path` missing, e.g. an NFS server), with the Podman engine a host `scripts/podman-setup.sh` never prepared (`params.podman_dir` missing).
5. Replaces the files, each one coming with the owner and the mode `scripts/install.sh` gives it (root, world-readable; the entries of `lab/` and `lib/` to the `sre` user, not world-readable), removes the stale `__pycache__` directories, then runs `make fonts sre-wrapper` and makes `sbin/sre` and `bin/sysreseval` executable again.

What is installed, kept and deleted:

- `lab/`: only `lab/sre/` (`params.update_lab_subdirs`) is refreshed, and reinstalled in full; every other entry of `lab/` is the site's own and is left alone.
- `lib/`: the files of the repository are refreshed; the site's extra files are kept.
- Files the repository dropped are deleted only when a previous update (or the git index of a cloned tree) installed them: the first update of a tree that was not cloned deletes nothing.
- Never touched: `venv/`, `build/`, `graphics/fonts/`, `bin/sre-wrapper`, `bin/sre-vde-switch` and `bin/sre-cable` (the switch and the cable of the Podman engine, built by `make vde-switch` and `make sre-cable`), `.git/`, the `params.py` backups.
- `src/SRE/params.py` is merged, not copied. The installed file is backed up as `params.py.bak.<timestamp>` first. A parameter the site never changed takes the new value; a parameter customised here that the new version does not change keeps its value; a parameter both customised here and changed upstream is asked about, the installed value being the default (kept with `--yes`). `sre_version`, `default_docker_image_version`, `docker_image_versions` and `legacy_docker_image_versions` always take the new value; new parameters are added, dropped ones removed. The pristine upstream values come from the state file (or `git show` on a cloned tree); without them, every difference is asked about. The merged file must compile and run before anything is replaced.

**No link is followed in `lab/` and `lib/`.** Both trees belong to the `sre` user, whose rights the code of a lab has, and the update is root's: a link put there must never lead it outside the tree. Under `lab/` and `lib/`, the two directories themselves included, every directory is reached one component at a time without following a link; a file gets its owner and its mode before it is moved into place, through a descriptor of it and never through its name; the files to delete, the directories left empty and the `__pycache__` directories are removed through a descriptor of the directory that holds them. So:

- a symbolic link (or a file) that is where the new version has a directory ends the update right after the download, before the summary, the question and `sre wipe`; nothing was stopped and nothing was changed:

  ```
  sre: sre update follows no link under lab/ and lib/, and these entries are where the new version has a directory:
    lab/sre/routing: a symbolic link
  remove them and run sre update again (nothing was stopped, nothing was changed)
  ```

  One that appears later, while the files are being replaced, ends the update with `cannot install <file>: <entry> is a symbolic link`: the files before it are installed, and the update is run again once the entry is removed;
- a link that has the name of a *file* of the new version is replaced by that file, and what it named is left as it was;
- a file to delete that is behind a link is not deleted, and a `__pycache__` that is a link is removed itself, never what it names.

In the rest of the tree, which is root's, a link is followed as before (a `docs/` kept elsewhere, for instance).

The state file `.sre-update.json` records the commit, the ref, the date, the previous commit, the manifest of the installed files and the pristine parameter values. Hints printed at the end: the command to go back (`sre update --ref <previous commit>`), `make venv` when the `venv` recipe of the Makefile changed, `make vde-switch FORCE=1` when the host has the switch of the Podman engine and its recipe changed, `make sre-cable` when it has that switch and the cable program is missing or its source changed, the `scripts/etc/` templates that changed (system files to reinstall by hand), and the reminder that replicated hosts need their own `sre update` and NFS clients their own `sre wipe`.

---

## Exam management

Exam state lives in `/var/lib/sre/exam.json` — see [Exam Reference](exam-reference.md) for the field schema. All field names are exposed as `params.exam_*` constants.

### `sre set-exam [options]`

Creates or updates `exam.json`. Only provided options are updated; existing fields are preserved.

| Option | Description |
|--------|-------------|
| `--labs <lab[:flavor]…>` | Authorised labs, optionally with a named flavor preset (e.g. `tp1:hard`). Required on first creation. |
| `--start-after <datetime>` | Exam opens after this moment. ISO (`2026-06-01T09:00`) or time-only (`09:00`, today). |
| `--end-before <datetime>` | Exam closes before this moment. |
| `--duration <minutes>` | Max duration; ends at `started_at + duration` or `end_before`, whichever first. Effective only once formally started. |
| `--eval-interval <seconds>` | Period between automatic evals (default 60). |
| `--record-sessions <bool>` | Record terminal sessions (`true`/`false`/`0`/`no`). |

### `sre del-exam`

Removes `exam.json` and wipes all running projects.

### `sre save-records -d <dir> [--only-last-record]`

Archives the `records/` directories of running projects as `.tar.gz` files in `<dir>`. `--only-last-record` deletes prior archives for the same project so only the latest remains. `<dir>` is the directory as it is named: the suffixes of an `archive_dirs` entry (`@@@day`, `@@@daystart`, `@@@start`) mean nothing here.

---

## Post-exam management

Reads and transforms `.zst` evaluation archives — see [Archive format](internals.md#archive-format) for the schema.

**Packed archives.** On a site that runs `sbin/sre-archives` (see [One file for the archives of a closed project](installation.md#4-sharing-evaluation-archives-for-sre-watch)), the archives of a closed project are in one file of their directory, `pack_<project>.tzst`. The commands below read them as before:

- a packed archive keeps its path: `sre cat /var/lib/sre/archives/<date>_<project>.zst` reads it from the pack once the file is gone, and so do `check-eval` and `sre start -d`;
- a directory gives the archives of its packs with its files (`sheet`, `outline`, `re-eval`, `watch`, with their options `-r`, `-S`, `-F` unchanged);
- a pack given as an argument stands for all the archives it holds (`cat`, `check-eval`, `sheet`, `outline`, `re-eval`): `sre cat --grades pack_<project>.tzst` prints every evaluation of the project, each under the path it had. `--extract-files`, `re-eval` and the web updates name an evaluation by that path.

A shell pattern only matches files that exist: `…/archives/*alice*.zst` no longer names the archives of a packed project, `…/archives/*alice*` names its pack (and the archives not packed yet).

Where each project had a directory of its own (`@@@start`) and the site runs the script with `--replace-directories`, the pack is in the directory above and the directory of the project is gone. The path an archive had there, `…/archives/<project>/<date>_<project>.zst`, is still read by every command (`cat`, `check-eval`, `sre start -d`, `--extract-files`, `re-eval`); a command given the directory names the archive `…/archives/<date>_<project>.zst`, and reads the archives in the order of their dates rather than project by project (`sre sheet -r` on a directory that holds several labs may put their tables in another order).

**The sources that graded an archive.** An archive records the code that graded it: the lab file and the files of `lib/` the lab uses, each named by the id git gives its content, and one `digest` of twelve hexadecimal digits that names them all. Two archives with the same digest were graded by the same lab file, the same libraries and the same attributes overwritten by a `titles.json`. `sre cat --grades` prints them, `sre check-eval` and `sre re-eval` say what changed since, and the spreadsheets of `sre sheet` and `sre outline` have a column with the digest. An archive written before they were recorded has none and is read as before. In a checkout that holds the content, a file is found again from its id:

```bash
git cat-file -p 62a29c322d8834c79977a28aea5b95fb0d1f3b93                  # the file as it was
git log --oneline --find-object=62a29c322d8834c79977a28aea5b95fb0d1f3b93  # the commits that brought it, or took it away
git hash-object lib/dhcp.py                                               # the id of a file as it is now
```

The id of a content that was never committed (a lab of a private tree, a change not committed yet) still tells it apart from every other content, and git finds nothing for it. See [The sources of an evaluation](internals.md#the-sources-of-an-evaluation).

### `sre cat [options] <file…>`

Prints archive contents. Without a field option, all fields are shown.

| Option | Shows |
|--------|-------|
| `--data` | `data_json` (serialized `Data`) |
| `--tests` | Raw test results per machine |
| `--errors` | Evaluation errors |
| `--answers` | Student answers |
| `--grades` | Grade list, total grade, total max, the container engine that ran the evaluated project (`container_engine`) and the version of sre that evaluated it (`sre_version`; each `None` for an archive written before it was recorded), and, for a project whose lab adjusted its parameters by a script, what was adjusted (`adjusted_parameters`: the attributes, the flavor, the script; the field is not printed for the other archives). A grade element whose hints cost points has a `hint_penalty` (what they removed in a self-evaluation and in the other evaluations); the totals are those after the hints, and for the archive of a lab whose hints cost points `total_grade_without_hints_self_eval` / `mark_without_hints_self_eval` and `total_grade_without_hints_exo_eval` / `mark_without_hints_exo_eval` follow the totals of their kind of evaluation: the total and the mark it would have given had no hint been taken. An archive that records the sources that graded it has `sources` (the lab file and the files of `lib/` with their ids, the digest), `re_eval_sources` (those of each re-evaluation, oldest first) and `start_sources` (the digest of those its project was started with), each printed for an archive that has it |
| `--hints` | The hints the student had taken when the evaluation ran (`hints`: question, level, time, with the title of the question and the number of levels it has, and `from`, the project it was taken in, for a hint that came from [another project of the lab](lab-authoring.md#hints--hint)); `None` for the archive of a lab without hints. Without any field option the field is printed for the archives of a lab that has hints, and for no other |
| `--files` | Files saved in the archive |
| `--extract-files` | Extract saved files to the current directory |
| `--json` | Emit a single JSON dict per file on stdout |

### `sre check-eval [-s <srelab>] <file…>`

Diffs stored grades against a re-grade (same logic as `re-eval` but without writing files). Prints per-element changes plus a summary count. A penalty of the hints that changed is a line of its own (`'gateway': hint penalty 1.4 → 2`: the points removed in the evaluations that are not self-evaluations), also when the grade of the element did not move. `-s` selects an updated `srelab.py` or directory; if omitted, uses each archive's `.private/srelab` symlink. The lab is the one of the directory of that path, as for `re-eval`: the attributes its `titles.json` overwrites are applied and named on stderr. An archive that records what the script of its lab adjusted when its project started (`adjusted_parameters`) is graded with those attributes, set for that archive alone over the lab file and the `titles.json`; the script is not run. An archive whose record cannot be used is skipped with an `error:` line.

For an archive that records its sources, a line under the verdict compares the sources that gave the stored grade with those of the lab now. It names what changed (`  sources: 1a2b3c4d5e6f → 9f8e7d6c5b4a (lab file, lib/dhcp.py)`; also `lib/x.py (not used then)`, `lib/x.py (no longer used)`, `titles.json attributes`, `lab_version 2 → 3`), whether the grades moved or not. When the grades differ with the same sources it says so (`  sources: the same as those that gave the stored grade (1a2b3c4d5e6f)`): the difference then comes from elsewhere, the version of sre for instance. Nothing is printed when neither the grades nor the sources changed, nor for an archive without recorded sources.

### `sre re-eval -s <srelab> -p <prefix> [-d <outdir>] [-r] [--update-web] <file_or_dir…>`

Re-grades archives with an updated `srelab.py`. Useful for fixing a grading bug post-exam.

The lab is graded **as it is in the directory of the path given with `-s`**, links not resolved: the module attributes that the `titles.json` of that directory overwrites for it (its option `"@attributes"`: `no_hints`, `maximum_mark`…) are applied, as the commands of a running project do, and named once per lab on stderr (`dhcp.py: graded with what /opt/sre/lab/s4/titles.json overwrites in the lab file: no_hints = True`). A faulty entry for the lab ends the command. To grade with the lab file alone, give its path in a directory whose `titles.json` sets nothing for it.

**Archives with adjusted parameters.** An archive that records what the script of its lab adjusted when its project started (the key `adjusted_parameters`: see [Parameters adjusted at the start of a project](lab-authoring.md#parameters-adjusted-at-the-start-of-a-project-adjust_parameters)) is graded with those attributes: they are set on the lab for that archive alone, over the lab file and what the `titles.json` overwrites, and the archive written keeps the record as it was. Archives of one lab with different records are graded each with its own in one run. The script itself is not run. The command ends with their number on stderr (`3 archive(s) graded with the parameters adjusted at the start of their project (adjusted_parameters)`); an archive whose record cannot be used is skipped with an `error:` line.

**The sources.** The archive written keeps the sources of the evaluation (`sources`, `start_sources`) and gets those of this re-evaluation at the end of `re_eval_sources`, as `re_eval_sre_version` gets its version. When an archive given records sources, the command ends on stderr with the digest of its own and the archives counted by the sources that had graded them, with what changed since:

```
sources of this re-evaluation: 9f8e7d6c5b4a
  31 archive(s) graded before with 1a2b3c4d5e6f: lab file, lib/dhcp.py changed since
  4 archive(s) graded before with 9f8e7d6c5b4a: the same sources
  2 archive(s) without recorded sources
```

For an archive graded again before, the sources it is compared with are those of its last re-evaluation. Nothing of it is printed when no archive given records sources.

The project is not needed: the test outputs, the answers and the saved files (a capture, for instance) are those of the
archive, and the archive written keeps them all, so it can be re-graded in turn.

| Option | Description |
|--------|-------------|
| `-s` / `--srelab` | Updated `srelab.py` or directory. |
| `-p` / `--prefix` | Prepended to each output archive filename. |
| `-d` / `--output-dir` | Output directory (default: current). |
| `-r` / `--recursive` | Recurse into subdirectories. |
| `--update-web` | Also replace the evaluations the web portal holds for these archives (see below). |

**`--update-web`** is for a site with the [web front-end](web.md): the Archives page of the portal shows what it
collected when each evaluation ran, and a re-graded archive does not change it by itself. With the option, the new
results of every archive re-graded are queued on the host, in `/var/lib/sre/web-updates/`, under the name of the
archive they come from — the name the portal knows the evaluation by, whatever the prefix and the output directory —
and the web agent of the host hands them to the portal at its next collection (30 s by default), which replaces the
grades, marks, errors and elements of its row. See
[Re-evaluated archives](web-configuration.md#re-evaluated-archives) for what the row keeps.

- Run it **as root on a pool host** (a host with `sre-agent`): the queue belongs to the `sre` user, and nothing reads
  it on a host without agent (a warning says so). Any other user gets an error before anything is re-graded.
- Give the archives **under their original names** (the files of `/var/lib/sre/archives`, or copies of them): the
  output of an earlier `re-eval` (`corrected2026…`) and a renamed archive are re-graded but not queued, with an
  `error:` line each.
- The portal only updates evaluations it holds. An update whose evaluation it has not collected yet waits on the host
  and is applied once it has; it is given up after a day.
- The portal applies an update that comes from the host that reported the evaluation, or from a host that
  `[archives] update_hosts` of `web.toml` names (the machine a site grades the archives of the other hosts again on,
  with an archive directory shared by the pool). From any other host it is dropped: the command cannot tell, the
  portal's log and the Archives page do
  ([Re-evaluated archives](web-configuration.md#re-evaluated-archives)).
- The command ends with the number of evaluations queued; the portal's log says when it replaced them.

```bash
sudo sre re-eval -s /opt/sre/lab/_EXAM_/ssh_corrected.py -p corrected -d /tmp/regraded \
                 --update-web /var/lib/sre/archives/*ssh*
```

### `sre sheet -o <output.ods> [-r] [-S <time>] [-F <time>] [--separate-instances] <file_or_dir…>`

Exports archives to a LibreOffice ODS spreadsheet. Per distinct lab name, three sheets are produced:

| Sheet | Content |
|-------|---------|
| `{lab_name}` | One row per archive, sorted by `login`, `hostname`, `project_start`, `eval_date`: `login`, `fullname`, `email`, `hostname`, `project_start` (start of the running project instance), `eval_date`, `errors`, `total_grade`, `total_max`, `mark`, `maximum_mark`, then one column per grade element |
| `Questions {lab_name}` | Per-question: `max_grade`, `maximum grade`, `average`, `number of projects`, `projects grade 0` |
| `Sessions {lab_name}` | Per-student best score: `login`, `hostname`, `max score`, `sum of maxima`, then best score per question. With `--separate-instances`, one row per running project instance instead (a student who opened the lab twice gets two rows), with a `project start` column after `hostname` |

`fullname` and `email` come from the archive's `answers` (empty if absent).

A lab that has [hints](lab-authoring.md#hints--hint) gets a `hints` column after `errors` in its first sheet: the number of levels the student had taken when that evaluation ran. The sheets of a lab without hints are unchanged. When the hints of the lab [cost points](lab-authoring.md#the-cost-of-the-hints--hint_penalties) a `hint_penalty` column follows: the points they removed in that evaluation. The columns of the grade elements keep the grades obtained; the total and the mark are those after the hints. Two columns after `maximum_mark`, `total_grade_without_hints` and `mark_without_hints`, give what that evaluation would have given had the student taken no hint (the sum of the grades obtained and its mark); they are there when an archive of the sheet tells them, and empty for an archive that does not (one written before sre recorded them, until `sre re-eval` grades it again).

When an archive of the lab records what a script adjusted at the start of its project (`adjust_parameters`), the first sheet has a last column before those of the grade elements, `adjusted_parameters`: the attributes and the flavor on one line (`max_hint_level=1; no_mark_on_self_grade=false; flavor="medium"`), blank for the rows without a record. The sheets of the other labs are unchanged.

When an archive of the lab records the sources that graded it, the first sheet has a `sources` column after that one: the digest of the lab file and of the files of `lib/` the lab uses, after the version the lab says when it says one (`3 (1a2b3c4d5e6f)`); for an archive graded again, those of its last re-evaluation. Sorting on it separates the evaluations made before and after a change of the lab or of a library. The cell is blank for the rows without recorded sources, and the sheets of the other labs are unchanged.

### `sre outline [-o <summary.ods>] [-d <pdf_dir>] [-r] [-S <time>] [-F <time>] [--lang <lang>] [--no-timeline] [--remaining-time] [--separate-instances] [--users-file <file>] <file_or_dir…>`

Generates per-student PDF reports plus a summary ODS — best-graded archive per student (`login` + `hostname` + lab). At least one of `-o` / `-d` is required.

When a student opened the same lab several times, the best grade is taken across every instance and the evaluation history shows one table per instance, each headed by its start time. `--separate-instances` produces one PDF and one ODS row per running project instance instead: the PDF name gains `__<start timestamp>`, its header a "Project started" line, and the ODS a `project_start` column.

The PDFs are named `<login>__<lab>__<hostname>.pdf`, `<lab>` being the file name of the lab. When two labs of one student would give the same name (a course copy and the shipped lab, `s3/dns1.py` and `sre/dns1.py`), the second one is named after its whole path (`<login>__sre-dns1__<hostname>.pdf`) instead of being written over the first.

The hostname is part of what a student is here (the workstation: the users of a shared account are told apart by it). The reports of the web front-end, built by `sre report` from the same code, leave it out: a project of the web runs on any host of the pool (see [Web front-end](web.md)).

| Option | Description |
|--------|-------------|
| `-o` / `--output-file` | Output `.ods` summary (omit to skip). |
| `-d` / `--pdf-directory` | Output dir for PDFs (omit to skip). |
| `-r` / `--recursive` | Recurse into subdirectories. |
| `--lang <lang>` | Force PDF language (`en`, `fr`, `de`); the long date of the header follows it. |
| `--no-timeline` | Omit the evaluation-history table. |
| `--remaining-time` | Include the time-remaining column in the history. |
| `--separate-instances` | One report and one ODS row per running project instance instead of one per student. |
| `--users-file <file>` | User list `LOGIN NAME EMAIL` (whitespace/CSV; `#` comments; <3-field lines skipped). |

Name / email resolution: `--users-file` (if provided) → `fullname` / `email` from archive answers. Columns appear only when at least one student has a non-empty value.

For a lab that has [hints](lab-authoring.md#hints--hint), the PDF has a *Hints taken* table (question, level, time) with the hints of the best evaluation, its evaluation history a *Hints* column (two evaluations with the same grade and another number of hints are two rows), and the summary ODS a `hints` column. A hint the student took in [another project of the lab](lab-authoring.md#hints--hint) has a `*` after its time, and one line under the table says so (*\* taken in another project of this lab*); it counts like the others. The reports of a lab without hints are unchanged. When the hints of the lab [cost points](lab-authoring.md#the-cost-of-the-hints--hint_penalties), the grade table of the PDF has two more columns, *Hints* (the penalty of the element: `-35%`, `-0.5`) and *Final* (the grade less the penalty), also in its subtotals and total, and the summary ODS a `hint_penalty` column with the points removed. The best evaluation is the one with the highest total after the hints. The summary ODS then also has the columns `grade_without_hints` and `mark_without_hints` after `hint_penalty`: what that best evaluation would have given had the student taken no hint. They are in the spreadsheet alone: no PDF report, which is what a student is given, shows them.

When an evaluation kept for the summary records what a script adjusted at the start of its project (`adjust_parameters`), the summary ODS has a column for it, with the attributes and the flavor on one line. The PDF reports never show it: they are for the students, who are not told what a script chose for them.

When an evaluation kept for the summary records the sources that graded it, the summary ODS has a `sources` column with their digest, as the first sheet of `sre sheet`. The PDF reports never show it.

---

## Internal commands (GUI-only)

### `sre list [--with-titles [--with-readmes]] [--include-exam-only]`

Prints a JSON array of lab names relative to `/opt/sre/lab/` (`s4/tp_ssh`, `s2/lab.py`, …). Labs whose components match `params.exam_only_affix` (`_EXAM_`, `_OLD_`, `_DRAFT_`, `_TESTS_`, `_HIDDEN_`) are hidden, unless `--include-exam-only` is given (privileged only: the web agent lists them to an instructor programming an exam). A lab left out of the list of a student is not started by that student either, even by its exact name (`sre start`, *A hidden lab*); the project of an exam is started by `sre pre-start-exam`.

Symbolic links are followed, to lab files and to directories, and a lab is listed under each name that leads to it: the list given with `--include-exam-only` holds every name of the list given without it, whatever the order the file system gives the names in. A link back to the directory it is in, or to one above it, is not followed. More than 100 000 directories walked (directories that link to each other multiply the names) end the command with a message that names the lab directory, exit status 1 (*Symbolic links* of [Lab Authoring](lab-authoring.md#what-is-a-lab-and-its-name)).

With `--with-titles`, output becomes the lab tree flattened in display order: `[{"name": <path>, "title": <dict|string|null>, "kind": "dir"|"lab", "sort": <mode>}, …]`, a directory entry (`"dir"`, listed when a lab lies below it) right before its content, the sub-directories of a directory before its labs (a directory lab is a `"lab"`), each group in the order of the effective `"@sort"` of the directory's `titles.json` (see `sre make-titles`; `sort` is that mode, `"name"`, `"title"` or `"manual"`: the GUI and the browser keep this order and only sort the `"title"` mode themselves, since it depends on the language of the user). Titles come from per-directory `titles.json`; stale entries are dropped, and entries without a title get `"title": null` (the front-ends then fall back to the file name). A `"lab"` entry also has `"weight": <number>` when the `titles.json` of its directory stores one (`"@weights"`, computed by `sre make-titles`): what the web portal first counts a project of the lab for; `"engines": [<engine>, …]` when that file says the lab accepts these container engines only (`"@engines"`, computed the same way; the key is absent for a lab that accepts them all): what the portal chooses the host by; `"languages": [<code>, …]`, the languages the lab exists in, its own first, when that file tells them (`"@languages"`, computed the same way), and `"save_restore": true` when that file says the projects of the lab may be saved and restored (`"@save_restore"`, computed the same way; the key is absent otherwise, never `false`): what the *Details* button of the two lab pickers shows. In the `"manual"` mode, the subtitles of the `titles.json` cut the entries of a directory into groups, listed one after the other, each with its sub-directories then its labs (the `"dir"` and `"lab"` entries of one directory may then alternate); the first entry listed of a group has `"subtitle": <dict|string>`, the text the front-ends show right before it. In the list of a student at the host itself (user mode through `sre-wrapper`, by a user who is not an instructor of the host: the GUI), a `"lab"` entry also has `"disable_local_run": true` when that file says the lab is started from the web site only (`"@disable_local_run"`, computed the same way): a lab `sre start` refuses to that caller, greyed in the *Open project* dialog. No other caller gets the key (a privileged caller, an instructor, the web agent), and the plain list of names is the same for everybody.

With `--with-readmes` (needs `--with-titles`; the output is the one above without it), a directory entry whose directory holds a `README.md` or `README.<lang>.md` also has `"readme": {"": <README.md>, "fr": <README.fr.md>, …}`, the raw markdown by language, `""` being the file without language. When the top of the lab directory holds one, the list starts with an entry of its own, which is no entry of the tree: `{"name": "", "title": null, "kind": "dir", "sort": "name", "readme": {…}}`. Only the directories listed are read (never an exam-only directory in user mode, nor the inside of a directory lab), and a file that is empty, unreadable or bigger than `params.lab_readme_max_size` (64 KiB) is left out. The Open project dialog and the web agent ask for them: both front-ends show the text of the directory being browsed under the lab tree (see *A text for a directory* in [Lab Authoring](lab-authoring.md)).

### `sre export <running_lab> [--sep <N>] [--curved] [--shapes] [--reverse] [--random-seed <N>]`

Exports a running project as a Kathara zip archive, base64-encoded on stdout. The project name is resolved like the other commands (exact name or unique substring, the ownership check of user mode). The archive holds what the students see: the machines declared `hidden` (probes, mirrors) are left out — no line of `lab.conf`, no command, no file, and a network that only they use is not named — as they are of `schema.pdf`, whatever the project (a debug project included). Flags tune the embedded schema: `--sep` 0–9 (default 3), `--curved` for curved edges, `--shapes` for geometric nodes, `--reverse` to flip insertion order, `--random-seed` for node-order permutation. The `lab.conf` of the archive carries the type of the networks that are not hubs and the VLANs of the ports (`CD_MODE[lan]="managed"`, `pc1[0]="lan/vlan=10"`, `r1[0]="lan/trunk=10,20"`): this is the syntax of the Kathara fork SRE installs, not of the upstream Kathara. A cable is written as a plain collision domain (a hub), with a comment, so that the upstream Kathara can run the archive.

### `sre report <sheet|outline|summary> [--lang <lang>] [--separate-instances] [--bonus-in-prefix] [--no-timeline] [--remaining-time] [--no-parts] [--manifest] [-o <file>]`

What the web agent runs for the **Reports** of the Archives page of the portal: the spreadsheet of `sre sheet` (`sheet`: an ODS), the PDF reports of `sre outline` (`outline`: a zip holding one PDF per student, lab and host, and `outline.ods`, the summary) or that summary alone (`summary`: the ODS `sre outline -o` writes, one row per student, lab and host — per running instance with `--separate-instances` — with the best evaluation; the PDF flags `--no-timeline`, `--remaining-time` and `--no-parts` do not apply), built not from `.zst` files but from **JSON archive records read on stdin** (`{"records": [...]}`: the records of `GET /v1/archives` of the agent, what the portal keeps of every archive in its database and rebuilds for the evaluations an instructor selected), and **written on stdout** (`-o <file>`: a file instead). Each record becomes the pseudo archive the two commands read (`archive_summary.raw_from_record`: the student metadata, the time, the totals, the grade elements and parts, the number of errors; the tests and the answers were never in a record), so the files are those `sre sheet` / `sre outline` give on the same archives. The flags are those of the two commands (`--lang` applies to the PDFs; the headers of the spreadsheets follow the `LANGUAGE` of the environment). `--manifest` (`outline` only; the two spreadsheets ignore it) adds a last member to the zip, `manifest.json`, that says whose report each PDF is: `{"version": 1, "reports": [...]}`, one entry per PDF written, in the order of the summary, with `file` (the name of the PDF in the zip), `login`, `fullname`, `email` (the address the evaluations of the report agree on, case apart; empty when they give none or several), `lab` (the short name of the file name) and `lab_name` (the lab as it was started, without `.py`), `hostname`, `instance_start` (with `--separate-instances`; `null` otherwise), and the result of the best evaluation: `grade`, `max_grade`, `mark` (a number, or the letter of a lab marked by letters; `null` when the evaluation has none) and `maximum_mark`, `eval_date`. The zip is then written **without compression** (the PDFs are compressed already), so that a program reads a PDF as a slice of the file: it is what the Moodle dialog of the Archives page does in the browser ([Sending the reports to Moodle](web-configuration.md#sending-the-reports-to-moodle)). Without the option the zip is what it always was. Privileged only (an admin may run it like `sheet` and `outline`); exit 1 with `no records to process` on an empty or unusable list, a record without `running_lab_name` is skipped with a warning on stderr.

### `sre pre-start-exam`

Stops non-exam projects, then starts all exam labs so images are pre-pulled. Called by the GUI ~60 s before `start_after`.

**Whose projects.** In user mode with `params.check_project_owner` on, the command acts on the projects the caller may use: their own, and those of root and of the `sre` user. It stops those of them whose lab is not of the exam, and starts an exam lab unless the caller, or root, already runs one. **The project of another user of the host is never stopped**, whatever its lab, and is not taken for the caller's exam project either (the GUI only counts the caller's own tabs). A student who typed the command would otherwise end the work of everybody else on the host, an exam in progress included. A privileged caller stops every project that is not of the exam: **a shared machine is cleaned before an exam by root** (`sre pre-start-exam`, `sre wipe` or `sre del-exam` run as root), not by the GUI of the first student who logs in.

**Not before its time for a student.** In user mode (a student through `sre-wrapper`, from the GUI or typed in a terminal) the command is refused until `params.max_duration_between_exam_pre_start_and_start` seconds (60) before `start_after`: `sre: you're not allowed to run this command before the time of the exam`, exit status 1, nothing stopped, started nor written. Otherwise a student would get the labs of the exam, and their subject, as soon as `exam.json` is there. It is not refused once the exam has started (`started_at`), for an exam without `start_after` (it opens at once), nor once a pre-start has run for this start (`pre_start_date`: the GUI runs the command again when the labs of the exam change, and the projects are there already). A `start_after` that cannot be read refuses. The rule is the one the GUI follows by itself (`utils.exam_start_refusal()`), so a call of the GUI is never refused; root and the `sre` user start the labs when they want.

### `sre start-exam`

Stamps `started_at` in `exam.json`. Called by the GUI once `now ≥ start_after`.

In user mode the command is refused before `start_after`, with the same message and nothing written: a student cannot start the clock of the exam early. It does nothing, as before, for an exam that has started: the first start recorded is the one that counts, also when two calls come at once.

**The clock of a student's command.** `sudo` lets the `TZ` variable of the caller through. When `sudo` ran `sre` (the student path), `sre` drops that variable first thing and takes the time zone of the host (`/etc/localtime`): the times of an exam, the names and dates of the archives and the count of the self-evaluations of an exam are local times, and are never those of a zone the student chose. Root's own commands and those of the web agent keep their environment.

**The umask and the limits of a student's command.** `sudo` lets the umask and the resource limits of the caller through too. On the student path `sre` takes the umask 022 and lifts the limits a caller can lower to stop a command in the middle of its work (the size of a file, the processor time, the address space, the data segment; it also has at least 1024 open files), first thing, while it is root: the directories it makes for everybody have the mode its code asks for (with `umask 777` the archive directory of a day was left closed to every later evaluation), and no limit of the caller cuts a write short (`ulimit -f 0` before `sre-wrapper start-exam` left `exam.json` empty). A limit that cannot be lifted is left as it is.

**`exam.json` is replaced, never rewritten in place.** Whoever writes the file (`set-exam`, `pre-start-exam`, `start-exam`, `end-exam`, and the web agent for an exam of the web site) takes the lock `exam.json.lock` beside it, reads the file, and puts the new content in its place by a rename: the GUI never reads half a file, a write that fails leaves the file of before whole, and two writers that each record a time lose neither. The lock file has mode 0600 and belongs to the `sre` user, so that a student can neither open it nor hold it; it is never removed. A command that does not get the lock within 10 s ends with `sre: exam.json is being written by another command`. `del-exam` removes the file under the same lock, and a command in flight never makes again a file that was removed.

### `sre eval-exam`

Evaluates the running projects concurrently. Called by the GUI on a periodic timer (every `eval_interval`) while the exam runs.

In user mode the command evaluates the projects the caller may use (their own, those of root and of the `sre` user), never the project of another user of the host, and leaves alone a project whose last evaluation by this command began less than half the `eval_interval` of the exam ago (half of 60 s when the file gives none): quietly, with exit status 0. The GUI, which asks once per interval, is never cut short; a student who runs the command in a loop gets one evaluation, and one archive, per half interval and per project of theirs. A privileged caller evaluates every project of the host at every call.

### `sre end-exam`

Stamps `ended_at` and runs a final concurrent evaluation, the recordings of the sessions saved after it. Called by the GUI when the exam ends. In user mode it evaluates the projects the caller may use; a privileged caller, every project of the host.

**Not before the end for a student.** In user mode the command is refused while the exam is not over: `sre: you're not allowed to run this command before the end of the exam`, exit status 1, nothing written nor evaluated. The exam is over once `end_before` has come, or the `duration` since `started_at` (90 minutes when the file gives none); an exam that still waits for its start is not over. It is the "ended" phase of the GUI (`utils.exam_end_refusal()`), so a call of the GUI is never refused. Otherwise a student who typed the command during the exam recorded its end, which the web agent of a machine of a web exam takes as the final evaluation done. After the end the command may be run again (the GUI of a student who logs in again does it): one more final evaluation of their projects. Root, and the web agent that closes the exam of a machine, end an exam when they want.
