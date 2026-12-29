# Runtime & Internals

## Architecture

```{graphviz}
digraph architecture {
    rankdir=TB;
    graph [fontname="sans-serif", fontsize=11];
    node  [fontname="sans-serif", fontsize=11, shape=box,
           style="filled,rounded", margin="0.3,0.2"];
    edge  [fontname="sans-serif", fontsize=10];

    subgraph cluster_desktop {
        label="Student desktop";
        labeljust=l;
        style=dashed;
        color="#888888";
        bgcolor="#fafafa";
        margin=20;

        gui [label="sysreseval  (PySide6 GUI)\lsrc/sysreseval/\l    main_window.py · project_widget.py\l    view/: machines · questions · evaluations · schema\l",
             fillcolor="#dae8fc", color="#6c8ebf"];

        wrapper [label="sre-wrapper  (bin/sre-wrapper, C binary)\l    • sets USER_USERNAME env var\l    • sudo /opt/sre/sbin/sre --user ...\l",
                 fillcolor="#ffe6cc", color="#d6b656"];

        cli [label="sre CLI  (src/sre.py → src/SRE/)\lcommand/: start · eval · stop · watch · sheet · cat …\llib_sre.py: Data0 · NetScheme0 · Grade0 · Flavor0\l",
             fillcolor="#dae8fc", color="#6c8ebf"];

        docker [label="Kathara / Docker\lRunning containers  ↔  exetests.py  (in container)\l",
                fillcolor="#d5e8d4", color="#82b366"];

        gui     -> wrapper [label="  calls via sre-wrapper"];
        wrapper -> cli     [label="  setuid(sre_uid=1100)"];
        cli     -> docker;
    }
}
```

Every command that touches the containers runs as user `sre` (uid `1100`): `sre-wrapper` exports `USER_USERNAME` and calls `sudo sre --user`; the CLI then drops from root to `sre_uid`. How the drop happens depends on the project and on the engine of the host (`utils_privileges.root_needed()`: the lab has privileged machines **and** the engine says it needs root for them, its `needs_root` attribute):

- **Projects that need no root** (no machine has `privileged=True`, or the engine is Podman, whose every command becomes the `sre` account by itself): privileges are dropped **permanently** at start via `setgroups([])`, `setgid(docker_gid)` and `setuid(sre_uid)` — the process can never regain root for the rest of its life, and it keeps none of the groups root had (`setgid` and `setuid` alone leave the supplementary groups in place: under `sudo` the process would keep group 0 and what that group may read). With the Podman engine this is every project: the states and the grades of a lab never run with the rights of root. Where the rule *Root only at entry* below does not apply (a host that also allows Kathara, or `root_only_at_entry` turned off), two commands keep root in reserve a little longer there, with the effective uid of `sre`: `sre save` (root is raised to open the output and to read the files of the project, not around the `save` state of the lab nor the engine's own save) and `sre eval` of a lab with privileged machines (until its own bookkeeping is done, then the permanent drop before the grade is built). What a failed start can no longer remove as root, the files its machines left in `shared/` or a volume, is removed by the engine (`remove_files_of_machines()`: `podman unshare rm -rf`, only on directories of a project).
- **Privileged projects on the Kathara engine** (at least one machine has `privileged=True`): privileges are dropped **temporarily** via `seteuid`/`setegid` only. Kathara requires the deploy/connect/exec paths to run as genuine root (to mount cgroups, attach a TTY to `/sbin/init`, etc.), so the CLI raises the effective uid back to 0 around those operations and lowers it again afterwards. Host-side subprocesses still drop to `sre_uid` in the child via `preexec_drop_to_sre()`, so user code on the host never runs as root, nor with a group of root (the child drops the supplementary groups too, and raises its own effective uid first when the parent had lowered it, as the evaluations of `sre eval-all` do).

### Root only at entry

A lowered effective uid keeps accidents away, not an adversary: the lab files and `lib/` belong to the `sre` account, and while the saved uid of a process is 0, one call (`seteuid(0)`) of anything running in it takes root back. So on a host **none of whose engines needs root** (`params.host_allowed_engines()` names Podman and kathara-kvm only: `engine.host_needs_no_root()`), and unless the site sets `root_only_at_entry = False` in `params.py`, **the code of a lab never runs in a process that is root or that can become root again**. The answer comes from `params.py`, which is root's, never from what a project records about itself, which the account can write. A host that allows Kathara is not concerned and works as described above, call for call: its machines are root's on the host whatever the command does.

**The drop.** `utils.set_lab_dir_and_import_module()` is the one place where the commands import the file of a lab. It calls `utils_privileges.before_lab_code()` first, before `lib/` is put on the import path: on a concerned host, a process whose real uid is 0 gives root up for good there (`_drop_permanently()`: the supplementary groups, the gid, the uid). Every `gain_privileges*()` and `drop_privileges*()` of the commands looks at the real uid and does nothing afterwards, so `start`, `state`, `eval`, `connect`, `exec`, `set-instructor-mode` and the exam starts keep their shape. At its entry `sre` also drops the supplementary groups root came with.

**What root still does** on such a host is SRE's own code, and happens before the first import or in a command that imports no lab:

- the entry checks, the X authority file of `start --xauth-file`, the stops of `pre-start-exam`;
- what an evaluation used to ask root for after the import, done before it: a cooldown file of the self-evaluations left by root (`eval.repair_cooldown_files()`). `eval-all`, `eval-exam` and `end-exam` give root up once, in their main thread, before their evaluations start in threads (`eval.evaluations_without_root()`: the ids are those of the whole process);
- `stop-all`, `wipe`, `wipe-local`, `del-exam`, `saves`, and **`stop`**, which no longer imports the lab: the hash of a project is `Engine.lab_hash(name)`, a function of its name alone in every engine, and is never read from `info.json`, a file the account writes. A project whose lab file no longer loads is stopped like any other. An engine that needs no root is called with the effective uid lowered, and root is raised for the removal of the directories only.

**`save` and `restore`** are the two commands that need root *after* code of the lab has run (to read the files of the student for a save, to hand the restored files to their owners). Everything of theirs that touches the lab is a generator given to `utils_privileges.lab_part(steps, on_request, keep_fds)`. On a concerned host it runs in a forked child, which closes every descriptor it was not given, gives root up for good, and dies with the command; each `yield` sends plain data (one JSON line) to the command and waits for its answer. The command never imports the lab. It does what needs root, checks what the child asks before doing it, and relays the child's exit status:

| | The lab part (a child, without root) | The command |
|---|---|---|
| `save` | the import and the checks (`allow_save_restore`, saving to a file, the engine), the `save` state, the engine's save into the temporary directory, the ids of the machines | makes the temporary directory, opens the output, then writes the header and the payload: root for the trees of the student only, the two files the child wrote opened without following a link |
| `restore` | the import, the checks and the key, the extraction, the archive of the machines read and written again for the engine, the copy into the new directories, the `NetScheme`, the ids of the new machines, the deploy, the `restore` state, `info.json` | reads the header, chooses the name of the new project and makes its directories, asks the store whether the save was whole, hands the files over as root for that one project |

For the hand-over the command believes the child on little: modes are cut to `0o777`, and a file is given to an id of the machines only when that id is inside the subordinate ids of the accounts of the engines (`sre_user`, `kvm_user`, read in `/etc/subuid` and `/etc/subgid`); the student is who the command itself says. A restore whose lab part fails or is killed leaves nothing: the command asks each engine of the host to undeploy the project by the name it chose, then removes the directories it made. Where the rule does not apply, the same generator runs in the process of the command, in the order of before.

**A project left by an engine the host gave up** (a host that ran Kathara and now allows Podman only): its machines are root's. `stop`, `stop-all` and `wipe` close it, with root for its engine; every command that would import its lab refuses it in one line (`utils.PROJECT_OF_ANOTHER_TIME`), and the commands that evaluate several projects name it and leave it out.

**The group, and the Docker daemon of the host.** Who asks a Docker daemon that runs as root is root, so on such a host nothing that runs as the account may reach the one of the host. The drop takes the group `params.host_account_gid()` gives: `sre_gid`, the own group of the account, on a host where root is given up (`params.host_gives_root_up()`), `docker_gid` elsewhere; the engines that need root are named once (`params.container_engines_that_need_root`). The membership of the account in the `docker` group is removed by the set-up scripts of the two engines (`scripts/podman-setup.sh`, `scripts/kvm-setup.sh`: the same lines in both, between two marks), which also restart a user manager that started with the group; `sre status` says at any time whether the daemon is within reach of the account and why (`status.docker_reach()`: the socket, the group of the commands, the membership, an access list, the processes of the account that still have a group that opens it; run by root it asks the kernel, in a child that becomes the account with each set of groups, `status._opens()`, the groups of the running processes being read from `/proc/<pid>/status` by `procscan.processes_by_groups()`; `sre.py` lowers root for `status` instead of giving it up, and the action raises it for that question alone, then gives it up for good before it reads the files of the account). Images are still copied from the Docker store (`images_from_other_stores`, `preload-images --from-other-stores`): `engine/docker_store.py` is a child the command forks while it is root, before any drop, which stays root, imports no lab, and answers two requests on a socket pair (whether the store has an image; the archive of an image, whose pipe is handed over as a descriptor); `engine.source_engine()` gives it in the place of the Kathara engine as a source, and everything else of a copy stays where it was, as the account. The reader ends with the command, by its own look at it: wherever it waits (for a request, for the end of a `docker` command) it checks every `docker_store.WATCH` seconds that its parent is still the command, and kills its `docker save` otherwise. The signal the kernel sends at the end of a parent (`PR_SET_PDEATHSIG`) is asked too but is not enough here: it is sent with the permission check of a `kill` made in the name of the process that ends, and a command that has given root up may not signal a process of root; the end of the channel is not enough either, since a process of the command may keep its other end.

**Limits.** A host that allows Kathara keeps the account within reach of Docker by design. An administrator who keeps the membership (`SRE_KEEP_DOCKER_GROUP=yes`), or a membership that comes from a directory, keeps that exposure: the set-up and `sre status` say so. A host set up before gets the new group with the code, but loses the membership only when its set-up script runs again. The account can make `sre stop` remove the public directory of another project of the same lab (the link that names it is the account's to write); it could already move those directories away. The web agent, a root process that also works in the directories of the account, runs no lab code; its reads and writes in the projects follow the same rule (`src/sreweb/agent/projectfiles.py`, built on the module below; see *Security* in [the web front-end](web.md)) and its own state files are out of those directories (`SRE/agent_state.py`). The sweep of the temporary directory of the saves goes through that module as well, and the drain a host asks for itself is a file of root's that the agent of such a host takes from root alone (`SRE/local_drain.py`; the account, which owns the directory, can still make it vanish). Not covered: the saved-projects store, and the directory of the X account of the Display tab.

### Root's files in the directories of the account

`/var/lib/sre` and `/home/sre` belong to the `sre` account, parts of them to the students (`shared/`, the volumes, `answers/`): no name under them is something root can rely on, since any of them may be a link, or become one between two calls. Wherever a command works there as root it goes through `src/SRE/project_files.py`:

- a directory is reached from the directory of the account, whose own name is root's, one component at a time, by descriptors, no link followed (`open_directory()`);
- a tree is walked the same way (`walk()`: each directory is opened without following a link *before* anything is done to it, where `os.fwalk` and `shutil.rmtree` open an entry first and compare afterwards), and never into another filesystem. A walk holds one descriptor per directory between the top and where it is: the limit of open files of the command is raised for its time (`deep_trees()`, up to 65536 or the hard limit), so that a tree a student made deeper than the usual 1024 is still saved and removed. A directory is listed through `names_in()`, which rewinds the descriptor first: a descriptor held while another process fills the directory (the restore's) would not show the new entries on every filesystem (btrfs);
- owners and modes are set on descriptors (`fchown`, `fchmod`); a file that has other names is not given away where the system lets a user make a name for somebody else's file; no set-user-id or set-group-id bit survives a change of owner.

`lab/` and `lib/` of an installation that `sre update` keeps up to date are the account's as well, and that command works as root. `src/SRE/update.py` follows the same rule there, with the helpers of `project_files.py`: from a descriptor of the installation directory (root's) each directory under `lab/` and `lib/` is opened without following a link (`_reach()`; in root's own trees a link is followed), the plan reads the installed files through such descriptors (a regular file only, never waited for) and lists what is in the way of a directory (`InstallPlan.blocked`: the command refuses before anything is stopped), a new file gets its owner and its mode while it is still in the temporary tree, which is root's alone, and is then moved by `os.replace(…, src_dir_fd=, dst_dir_fd=)`, a directory made for it must be the empty one that was just made (`make_directory()`), and the deletions, the pruning and the `__pycache__` directories go through the descriptor of the directory that holds them (`remove_entry()`). No name of these trees is ever given to `chown` or `chmod`.

It is what removes a project (`stop.remove_project_directories()`, `wipe`), hands a restored project over, reads a project for a save (`save_archive._add_tree()`), makes the temporary directory of the saves and repairs the cooldown directory. The files of the account that root reads at entry — the origin file of each project (whose project, which engine) — are opened without following a link and without waiting, must be regular files, and are read up to a bound. The state files of the web agent (which projects are an exam's) are read the same way, and are no longer the account's: their directory is one only root changes (`params.agent_state_dir`, `/var/lib/sre-agent`; `SRE/agent_state.py`: `only_root_changes()`, `directory()`). The directory of before, `<sre_pub_dir>/web-agent`, is still read while an agent started before the change runs, and taken over by the new agent at its start (`take_over()`), on one condition asked of a descriptor of it opened without following a link: it is root's and closed to everybody else, so nobody else can have put anything in it. The configuration of the agent, whose imported files hold its secrets, is read by a short-lived child on a concerned host (`save_store.load(apart=True)`), which hands back the few values the commands use: nothing of those files is ever in the memory of a process that later forks the lab part.

### Container engine (`src/SRE/engine/`)

The CLI reaches the containers through one object, the engine (`engine.get_engine()`), and through it only: no other module of `src/SRE` imports Kathara or the Docker SDK, nor runs the `docker` command (`tests/test_engine.py` checks it).

- `engine/base.py` is the contract: what an engine provides (describing a project, deploying and undeploying it, finding a running one, running a command or opening a terminal in a machine, the console of the managed switches, save and restore, pulling an image, reporting progress) and the three attributes of a lab object the rest of the code relies on: `hash`, `shared_path`, and `machines`, each machine with an `api_object` offering `exec_run`, `put_archive` and `get_archive`.
- `engine/kathara_engine.py` is the default engine: Kathara over Docker.
- `engine/podman_engine.py` is the Podman engine: rootless Podman containers of the `sre` account, linked by VDE hubs and switches the engine runs itself (see [Podman engine](installation.md#podman-engine-rootless-containers)).
- `engine/kathara_kvm_engine.py` is the kathara-kvm engine: the Kathara engine with the Docker daemon of a KVM virtual machine of the host (see [kathara-kvm engine](installation.md#kathara-kvm-engine-docker-in-a-virtual-machine)).

`get_engine(name)` gives the engine of that name, one object per name and process, and imports its module at the first call; without a name it gives the default engine of the host (`params.host_container_engine()`: what `container_engine_of_host()` gives, by default from `container_engine` and `container_engine_by_host`). A host may allow several (`params.host_allowed_engines()`, the default one first, from `container_engines_allowed_of_host()`); the two functions of the site zone of `params.py` give the raw values, which `host_container_engine()` / `host_allowed_engines()` check and order. A project is run by one engine, chosen when it is created (`engine/choice.py`: `choose_engine(requested, host_allowed, lab_accepted)`, a pure function used by `sre start`, `sre restore` and `sre pre-start-exam`) and recorded in its origin file (`origin.py`); `NetScheme0.engine` and `engine_of_project(running_lab_name)` then give every command the engine of its project, whatever the host allows by then. The commands that act on the whole host (`sre wipe`, the entry of `sre` taking root for each engine) go over `engine_names_in_use()`: the engines the host allows and those the projects still there record. A host needs the software of its own engines only: a host installed for Podman has neither Kathara nor the Docker SDK, and one whose parameters still name Kathara gets a one-line error saying what to install or to set. What an engine cannot do is an `EngineError`, whose one-line message `sre` prints as its error.

The Podman engine in short. A network has a directory of the account's runtime directory: a hub is one `vde_plug null:// hub://<dir>/ctl` (the hub of vdeplug4); a switch or a managed switch is one `vde_switch` (`params.vde_switch_program`, the program of the Kathara network plugin built by `make vde-switch`), a managed one with a management socket; a cable is one `sre-cable serve` (`params.cable_program`, built by `make sre-cable`), which holds the two taps and copies the frames between them. The engine creates the ports of a managed switch and applies the VLANs the lab declares on its console before any machine exists, each interface then being plugged into its own port; `engine/vde_console.py` speaks the text protocol of that console, also for `sre exec <switch>`, the states and the grades, which find the switch of a running project through a small file the deployment leaves (`networks.json`). A machine is created with `podman create --network none`, stopped before its first process with `podman init`, given its interfaces (taps created in its network namespace, each joined to its network by a `vde_plug`, or handed to the program of its cable by `sre-cable join`), then started: the interfaces exist before anything runs. A machine with an outside interface is created on Podman's pasta network instead, set to look like Docker's bridge from inside. A privileged machine is the same rootless container with every capability, a writable `/proc/sys` and Podman's systemd mode; the engine waits until its systemd answers before the start-up commands (some 30 ms: `systemctl` finds no bus until then), not for the end of its boot, which goes on while the `initial` state runs, as with Docker. Networks and plugs are transient units of the account's user manager (`srelab-<hash>-…`); a machine whose plug could not join its network fails the deployment. Every project runs in a uid range of its own, taken under a lock from the `podman_uid_ranges` ranges of the account that follow the first one (the first range holds the ids the files of the images have in the store: a project in it would see the files of the user of id 1 of an image as root's); id 0 of a machine is never the account itself, so a setuid file a machine leaves in `shared/` gives nothing on the host. Every external command goes through one method, `PodmanEngine.run()`, which runs it as the account with the group `docker_gid`, from `podman_dir`, with an environment built from scratch, whatever the privileges of the caller (when another thread lowers the effective uid of the process meanwhile, as the evaluations of labs with privileged machines do, the command is started again in the form that works from either state). Before a `podman` command the engine checks that the user namespace of the account exists (its pause process runs) and otherwise has a unit of the user manager make it: `newuidmap` refuses a process whose group is not the primary group of the account. The handle of a container (`exec_run`, `put_archive`, `get_archive`) is `podman exec`, the archives going through `tar` in the machine, except the files a state writes (`put_archive`): an exec session costs some 200 ms and a state writes dozens of files, so the `tar` of the machine is run by `nsenter` in the namespaces of the first process of the machine, as the files of a restore are put back (6 ms). That process is the one Podman names for the container, and it is entered only while its cgroup is the scope of that very container (`/proc/<pid>/cgroup`): a machine started again, or a number the host gave to another process, is asked of Podman again. Run that way, the `tar` of the machine is the root of the machine in all its namespaces and ends with it, but it is not in the cgroup of the machine, it has every capability of the user namespace of the machine, and the seccomp filter of Podman does not apply to it; the commands of the states and of the grades stay in exec sessions; the values of the variables given to a command travel in Podman's environment, not on its command line, which every user of the host can read. The machines of a project are created in a slice of their own of the user manager (`srelab-<hash>.slice`): what the project uses is read there by root, without asking Podman, which is how the web agent measures it. **Save and restore** write and read the archive of the Kathara fork (`engine/save_format.py`: the names of its members, the paths a diff leaves out, the manifest). A save finds what a machine changed by comparing its mounted filesystem with its mounted image (`engine/tree_changes.py`, a standalone program run in the user namespace of the account: `podman diff` fails on a machine where a file became a directory, reports a directory that became a file as merely changed, and takes seconds for a few thousand new files), then has one `tar` in the machine write those paths; the output of that `tar`, which is the student's, is stored as it comes and never read on the host. A restore creates each machine from the image it was saved from and, between `podman init` and `podman start`, removes the deleted paths and unpacks the saved files from inside the machine's own user and mount namespaces: before its first process, with nothing resolved against the files of the host. Before unpacking it removes what would be in the way of the archive (a directory where it has a file, a file or a link where it has or implies a directory): the archive of the fork does not say so, and Docker itself cannot restore a save in which a file became a directory with something in it.

The kathara-kvm engine in short. It is a subclass of the Kathara engine, every method of which asks one place for Kathara (`_kathara()`: the Kathara of the process, which talks to the daemon of the host). The subclass gives there a manager of Kathara built against the socket of the virtual machine (`params.kvm_docker_socket`, a socket of systemd: the engine asks it until the daemon answers, and reads in `params.kvm_state_file` why the units refused to start the machine), so the host's Docker and the virtual machine's can both be used in one process. Three things Kathara decides from the identity of the process are answered by the engine while one of its calls runs: the caller is root (it is, in the virtual machine: hence `needs_root` False), the caller is the `sre` user (every project has that owner there), and the effective uid of the process is left alone (Kathara raises and lowers it around each call, which would hand root back to a command that keeps it in reserve). The answers are those of the whole process for the time of a call, Kathara deploying in threads of its own; the commands never run this engine and the Kathara engine at once (`eval.evaluation_groups`). What exists in the virtual machine alone (the management sockets of the switches, the files of the machines as the machines see them) is reached through a container the engine keeps there, in which `engine/kvm_console.py` asks a switch. `engine/kvm_relay.py` is the program of the relays between the host and the guest (the Docker API, with a secret first on each connection, and the X displays), run by the units `scripts/kvm-setup.sh` writes and by those of the guest (`scripts/etc/kvm-guest/`); `scripts/kvm-vm.sh` is what the units of the host run. Both programs use the standard library alone. The relay of the Docker API ends, and the virtual machine with it, once nothing has used the socket for `kvm_idle_seconds` and no machine of a lab is alive in the guest (it asks the daemon for the containers Kathara labelled that are running, paused or restarting, the states named: a request with a `limit` otherwise lists the containers of every state, and a project whose machines had all ended kept the virtual machine for ever). It serves the same API at a second place, `params.kvm_observe_socket`, whose connections count for nothing in that rule: the usage sampler of the web agent (`sreweb/agent/usage.py`) asks there, so that measuring never keeps the machine running, and cannot start it since the socket is the relay's own. And the engine does not start a virtual machine that is down for a command about a project that exists (`get_lab`, `exec`, `connect_tty`, `save`, the switch console: an `EngineError`, "the machines of this project no longer run"; `machine_status`: `None`): the guest removes at its boot what an earlier run left, so the answer is known. The memory of the guest is kept by a third program of its own, `scripts/etc/kvm-guest/sre-kvm-memory` (the standard library again, and no other process started: it must go on when the guest cannot fork). Docker creates every container in one slice (`cgroup-parent` of its configuration, written by `sre-kvm-boot`), whose `memory.max` the program writes every two seconds: the memory of the guest less what is not available outside the slice (`MemTotal - MemAvailable`, less what the slice holds without its file cache) less `kvm_spare_mb`. A fixed limit does not work, since the helper process Docker keeps per container lives in the group of containerd: with a limit of the memory less 768 MiB the slice was at 2.4 of its 3.2 GiB when the guest ran out, 1.4 GiB being outside it for 144 containers. Every twenty seconds it writes to `memory.reclaim` of the root group the file cache above `kvm_cache_mb`, and at its start it sets the order of free page reporting to 0: the kernel reports blocks of 2 MiB by default, and a guest that has run projects has its free memory in smaller pieces (2.7 GiB free in the guest and 2.1 still held by the host with blocks of 64 KiB, 1.5 with single pages). Its rules are tested on a tree of files (`tests/test_kvm_guest_memory.py`); the web agent adds to the memory of a project of the machine what each container costs outside its group (`VM_CONTAINER_OVERHEAD_MB` of `sreweb/agent/usage.py`), and tells the portal the cache the guest keeps, from which the portal counts the machine for what it holds (`costs.vm_hold`). Before a new project is deployed or restored the commands ask its engine for room (`Engine.reserve_room(weight, machines)`, called by `start.reserve_room()` with the weight the lab declares or the one of its machines; nothing for the engines whose machines run on the host). The kathara-kvm engine answers from the virtual machine itself: it runs `engine/kvm_room.py` in its helper container (by its text, like `kvm_console.py`; the helper is in `system.slice` of the guest, outside the limited slice, so that it answers when the labs are at their limit), which reads the `MemAvailable` of the guest, takes off the spare, a part of what is in use and what the projects noted in the last 45 seconds have not taken yet, and notes the new one, under a lock on its ledger file: the decision and the reservation are one step, whoever runs the command. A refusal is an `EngineFull` (a message without a word of the engine, and a `detail` with the figures that `sre` prints to a privileged caller only), which ends `sre` with `params.exit_code_host_full` (5) after the usual rollback; the web agent turns it into the result `full` of the creation stream, with `retry_after`, and the portal gives the start slot back.

A method of the Kathara engine runs with the privileges its caller set up: the choreography described above (`utils_privileges.py`) stays in the commands, which ask the engine one thing, whether it needs root for privileged machines (`needs_root`: Kathara yes, Podman and kathara-kvm no).

## Filesystem layout

| Path | Description                                                                                                                                                                                                    |
|------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `/opt/sre/` | Installation root                                                                                                                                                                                              |
| `/opt/sre/sbin/sre` | CLI binary                                                                                                                                                                                                     |
| `/opt/sre/bin/sre-wrapper` | C binary for student use (handles sudo)                                                                                                                                                                        |
| `/opt/sre/bin/sysreseval` | GUI launcher script                                                                                                                                                                                            |
| `/opt/sre/lab/` | Lab files                                                                                                                                                                                                      |
| `/opt/sre/lib/` | Shared libraries for project files (`ips.py`, `std.py`, `exetests.py`, `net_config.py`, `dhcp.py`, `ping.py`, `ssh.py`, `tls.py`, `grade_helpers.py`, `frr.py`, `state_helpers.py`, `pcap_gen.py`, `smtp.py`, `smtp_probe.py`, `snmp.py`, `nagios.py`, `prometheus.py`, `rsyslog.py`, `netflow.py`, `traffic.py`, `suricata.py`, `suricata_pcap.py`, `fail2ban.py`, `intranet_app.py`, `zeek.py`, `cowrie.py`, `incident_pcap.py`, `utils.py`) |
| `/opt/sre/graphics/` | SVG icons and logos                                                                                                                                                                                            |
| `/opt/sre/locale/` | Compiled gettext translations for the CLI                                                                                                                                                                      |
| `/opt/sre/.sre-update.json` | State of `sre update`: installed commit and ref, previous commit, manifest of the installed files, pristine upstream values of `params.py` |
| `/var/lib/sre/` | Runtime state root (`sre_pub_dir`)                                                                                                                                                                             |
| `/var/lib/sre/exam.json` | Exam configuration (absent = no exam)                                                                                                                                                                          |
| `/var/lib/sre/exam.json.lock` | The lock of whoever writes `exam.json` (the exam commands, the web agent): empty, mode 0600, owned by the `sre` user, never removed |
| `/var/lib/sre/projects/` | One directory per running lab instance                                                                                                                                                                         |
| `/var/lib/sre/archives/` | Default evaluation archive directory                                                                                                                                                                           |
| `/var/lib/sre/last_self_grades/` | Self-grade cooldown timestamps                                                                                                                                                                                 |
| `/home/sre/` | Shared directories for projects with `shared_path=True` (mode `0o777`, removed on stop/wipe)                                                                                                                   |
| `/var/lib/sre/tmp/` | Temporary directories of `sre save` / `sre restore` (`params.save_tmp_dir`; not `/tmp`, which may be a small tmpfs) |

### Running lab directory

```
/var/lib/sre/projects/{timestamp}@@@{lab_name}@@@{username}/
├── .private/               mode 0o700
│   ├── data.json           serialized Data instance, mode 0o600
│   ├── origin.json         {"origin": "local"|"web", "user": <login>, "engine": "kathara"|"podman"}: where the project was started from, by whom, and the container engine every command asks for it (`sre status`); no "engine" key in a project started before it was recorded (the default engine of the host); mode 0o600
│   ├── adjusted_parameters.json  a project whose lab names a script (`adjust_parameters`) that adjusted something: {"attributes": {<attribute>: <value>}, "flavor": <preset name or field values, when the project started with the flavor of the script>, "script": <the script that answered>}; written once by `sre start` / `sre restore`, set on the lab again by every later command of the project, copied in each archive; mode 0o600
│   ├── sources.json        the sources the project was started with: {"lab": {"file", "id", "version"}, "lib": {<file of lib/>: <id>}, "attributes": {…}, "digest"} (see *The sources of an evaluation*); written once by `sre start` / `sre restore`, its digest copied in each archive as `start_sources`; no file in a project started before it was recorded; mode 0o600
│   ├── srelab              symlink to the lab's srelab.py
│   ├── eval_in_progress    lock file (PID) during active eval
│   ├── auto_eval.log       one ISO timestamp per student self-evaluation
│   ├── exam_eval           empty; its time is when a student's `sre eval-exam` last began an evaluation of the project (the next one waits half the interval of the exam), mode 0o600
│   ├── hints.log           the hints the student took, one JSON line each: {"question": <hash>, "level": <n>, "at": <ISO time>}, plus "from": <running lab name> for a hint taken in another project of the lab; written by `sre hint` and `sre transfer-hints`, mode 0o600; absent until the first one
│   └── hints.lock          the lock `sre hint` and the writer of info.json hold around the log
├── info.json               public machine/switch/question metadata (InfoLab; `switches`: the visible networks with their type)
├── exam_self_evals.json    during an exam whose lab allows self-evaluations: the number used, `{"started_at", "used"}`, for the GUI to show (`sre eval` counts in `auto_eval.log`), mode 0o644
├── operations.log          debug projects only: operations of every state / evaluation (GUI Log tab), mode 0o644
├── answers/
│   ├── answers.json        student answers (updated by GUI)
│   └── cheat.json          instructor-provided answers (if any)
└── shared/                 mode 0o777 (only if shared_path=True)
```

## Configuration

### Constants (`src/SRE/params.py`)

| Constant | Value | Description |
|----------|-------|-------------|
| `sre_uid` | `1100` | UID of the `sre` system user |
| `docker_gid` | `988` | GID of the `docker` group: the group the `sre` commands work with on a host one of whose engines needs root (Kathara). On the other hosts they work with `sre_gid` (`host_account_gid()`) |
| `check_project_owner` | `True` | User mode: a caller only sees and drives their own projects and those started by root or the `sre` user (`False`: every project of the host) |
| `max_docker_concurrency` | `16` | Max parallel Docker API calls during eval |
| `link_states_interval` | `2.0` | Seconds between two readings of the state of the links shown in the Networks tab (while the tab is on the screen only); `0` removes the column |
| `archive_dirs` | `None` (`[sre_pub_dir/archives]`) | Where the archive of each evaluation is written; an entry may end with suffixes that give its directory subdirectories: `@@@day` (one per day), `@@@daystart` (one per day a project started), `@@@start` (one per running project), and both kinds together. Once `params.py` is imported, it is what **this host** uses |
| `archive_dirs_by_host` | `{}` | Host name → archive directories, for the hosts that differ from `archive_dirs`: theirs replace it (`None`: the default; one directory may be given without a list). Resolved when `params.py` is imported; `archive_dirs_entry_of_host()` names the entry a host takes |
| `container_engine` | `"kathara"` | Container engine of the site: `"kathara"` (Docker through Kathara) or `"podman"` |
| `container_engine_by_host` | `{}` | Host name → default engine, for the hosts that differ from `container_engine` |
| `container_engines_allowed` | `None` | The engines a host may run projects with, e.g. `("podman", "kathara")`; `None`: its default engine alone |
| `container_engines_allowed_by_host` | `{}` | Host name → allowed engines, for the hosts that differ from `container_engines_allowed` |
| `container_engine_of_host(hostname)` | the two `container_engine*` parameters | Function: the default engine of the host *hostname* (the whole name it gives itself). A site may write it again (a regular expression on the names, …); `sre update` keeps it |
| `container_engines_allowed_of_host(hostname)` | the two `container_engines_allowed*` parameters | Function: the engines of the host *hostname*, `None` for its default engine alone; written again and kept the same way |
| `images_from_other_stores` | `False` | `True`: at `sre start` / `restore` / `pre-start-exam`, an image the store of the project's engine lacks is copied from the store of another engine of the host that has it, before anything is downloaded |
| `images_never_copied_from` | `()` | The engines whose image store is never the source of such a copy, at a start as with `sre preload-images --from-other-stores`: `("kathara-kvm",)`, or `"kathara-kvm"` for one alone. Nothing is asked of that store (the virtual machine is not started for it); it still receives copies |
| `images_kept_by_prune` | `()` | The images `sre preload-images --prune` / `--prune-only` never removes, nor the web agents asked to remove the old images, as patterns of names: `("registry.example.org/*", "postgres:*", "debian:12")`. A pattern is one of the shell (`*`, `?`, `[…]`, the case counts), tried on each name of an image with and without its registry and its tag. `()`: only the images the lab files name and those a container was made from are kept. For a host whose Docker daemon also holds images that are not those of the labs; a value that is not a list of names ends the command before anything is removed |
| `agent_preload_engines` | `("podman", "kathara")` | The engines whose image store the web agent fills when it preloads the images of the labs, in that order; one alone: `"podman"`; `None`: every engine the host allows, `"kathara-kvm"` too. An engine the host does not allow is left out (see *Pre-loading the images* in [A pool of workstations](web-configuration.md#a-pool-of-workstations)) |
| `agent_preload_engines_by_host` | `{}` | Host name → the same, for the hosts that differ from `agent_preload_engines`; these must be engines the host allows |
| `root_only_at_entry` | `True` | On a host none of whose allowed engines needs root (Podman, kathara-kvm): a command gives root up for good before it imports the file of a lab (see [Root only at entry](#root-only-at-entry)). The commands work there with the own group of the account, not `docker_gid`. `False`: such a host keeps root in reserve with a lowered effective uid, and the group `docker_gid`, as before. Nothing changes on a host that allows `"kathara"` |
| `podman_dir` | `sre_pub_dir/podman` | Podman engine: its configuration and image store (a local disk) |
| `podman_uid_ranges` | `256` | Podman engine: uid ranges of the `sre` account, one per running project |
| `vde_switch_program` | `main_sre_dir/bin/sre-vde-switch` | Podman engine: the `vde_switch` of the `switch` and `managed` networks (`make vde-switch`) |
| `cable_program` | `main_sre_dir/bin/sre-cable` | Podman engine: the program of the `cable` networks (`make sre-cable`); without it they are hubs |
| `default_eval_interval_during_exams` | `60` | Default auto-eval period (s) |
| `default_exam_duration` | `90` | Default exam duration (min), used if `duration` absent from `exam.json` |
| `default_inactivity_threshold_in_watch_command` | `90` | `sre watch` inactivity alert threshold |
| `max_duration_between_exam_pre_start_and_start` | `60` | Window before `start_after` during which `pre-start-exam` fires (s) |
| `email_in_gecos_last_field` | `True` | Extract last GECOS sub-field as student email |
| `terminal_cmd_prefix` | `["/usr/bin/mate-terminal", "--"]` | External terminal emulator |
| `terminal_font_size` | `12` | Default terminal font size (pt) |
| `terminal_color_scheme` | `"theme"` | Default colours of the GUI terminals: `"theme"` (black on white in the light theme, white on black in the dark one), `"black_on_white"` or `"white_on_black"` |
| `interface_theme` | `"light"` | Default theme of the GUI: `"light"`, `"dark"` or `"system"` (the colour scheme of the desktop) |
| `exam_only_affix` | `["_EXAM_", "_OLD_", "_DRAFT_", "_TESTS_", "_HIDDEN_"]` | Name substrings that hide labs from `sre list` |
| `authorized_src_dir` | `['/opt/sre/lab', '/home/etudiant']` | Allowed lab source directories |
| `default_network_mode` | `"hub"` | Type of switch of a network that declares no `mode` (`network_modes`: `hub`, `switch`, `managed`) |
| `switch_user_commands` | `("help", "port/print", "port/setvlan", "vlan/create", …)` | Console commands a student may run on a managed switch; any other is refused in user mode |
| `hostname_keyword` / `login_keyword` / `fullname_keyword` / `email_keyword` / `language_keyword` / `group_keyword` | `"hostname"` / `"login"` / `"fullname"` / `"email"` / `"language"` / `"group"` | Keys used in `answers.json` and archive `answers` dict (`group`: the student group, web front-end only) |

### Environment variables

#### GUI / wrapper → sre CLI

| Variable | Used by | Description |
|----------|---------|-------------|
| `USER_USERNAME` | sre CLI (with `--user`) | Student login name (set by `sre-wrapper` from the invoking `USER`) |
| `SRE_PUB_DIR` | sre CLI, GUI, tests | Override `/var/lib/sre` |
| `SRE_WRAPPER` | params.py | Override the sre-wrapper path |
| `SRE_EXAM_START` | `sre start` (privileged) | Set to `1` by the web agent for the start of a project of an exam of the web site, a privileged call made for the student: the script a lab names with `adjust_parameters` is told of an exam and of a start that is no instructor's. Ignored when sudo launched `sre` |
| `LANGUAGE` / `LC_ALL` / `LC_MESSAGES` / `LANG` | sre CLI | The language of the help strings and messages (French or German catalog, English otherwise) |

#### sre CLI → containers

Injected into machines at deploy / `exec` / state-transition time.

| Variable | Description |
|----------|-------------|
| `SRE_LAB_NAME` | Running lab name (`{timestamp}@@@{lab_name}@@@{username}`) — defined by `params.sre_name_env_variable` |
| `SRE_XAUTH_COOKIE` | X authority cookie forwarded into privileged containers so GUI apps can reach the host X server — defined by `params.sre_xauth_cookie_env_variable` |
| `SRE_HOST_IP` | Host IP reachable from containers (default `172.17.0.1`) — defined by `params.sre_host_ip_env_variable` |

### Locale

The interface exists in English (the source language), French and German (`TRANSLATION_LANGS := fr de` of the Makefile). The CLI uses `gettext` (`locale/<lang>/LC_MESSAGES/sre.mo`), the web front-end the `sreweb` domain of the same directories, the GUI Qt `.qm` catalogs (`translations/sysreseval_<lang>.qm`); all are regenerated by `make translations`. The French catalogs are the reference: `tests/test_translation_catalogs.py` checks that every other one holds their strings, translated, with the same placeholders, and that the compiled files are up to date, so a string added by hand to a French catalog is added to the German one too.

The lab texts exist in the languages of each lab (French and English for the labs of the repository). A user whose language a lab lacks reads its English text, then its default language: the GUI priority list of a first run is the language of the locale followed by `en`, the web site resolves the texts in the order *user language, English, default language*, and `sre export` / `sre outline` / `sre sheet` fall back on English the same way.

## Dynamic module loading

Each lab is loaded at runtime via `importlib.util.spec_from_file_location('srelab', ...)`. The module path must sit under `params.authorized_src_dir` (`/opt/sre/lab/` or `/home/etudiant/`), and `/opt/sre/lib/` is prepended to `sys.path` so labs can `from ips import …`, `from net_config import …`, etc.

### What the directory of a lab gives it

Right after the import, `utils.set_lab_dir_and_import_module()` sets on the module the attributes that the `titles.json` of the directory of the lab overwrites (its option `"@attributes"`; `utils.apply_lab_attributes()`), so that every reader of the module (`getattr(module, name, default)` everywhere) sees the lab as it is in that directory; `sre start` then asks `utils.lab_flavor()` for the flavor the same file gives the lab (its option `"@flavors"`). The user documentation is *The flavor and the attributes of a lab in its directory* in [Lab Authoring](lab-authoring.md).

- **The directory** is the one of the lab name, the part of the running lab name between the two `@@@` (`sre@dhcp.py`, or an absolute path for a lab started by its path): `titles_settings.entry_of()` turns it into a directory and a local name without resolving any link. `sre start -p` resolves its path itself, so such a project is named by the real path; `sre check` and `sre re-eval -s` take the path as it is given.
- **`src/SRE/titles_settings.py`** is pure (it imports `params` alone and reads the dict of a file, never the file): `attributes_of()` (the table of `"*"` then the lab's, each name in `params.titles_attribute_kinds` with a value of its kind), `apply()`, `flavor_of()`, `build_flavor()` (a preset by its name, or the fields checked against the dataclass then `Flavor0.from_form_dict()`), `problems()` (what `sre make-titles` warns of). A fault is a `SettingsError`; `utils` turns it into the end of the command, with the file and the fault for a privileged caller and one generic line in user mode.
- **The file is read by every command**, through `utils.load_titles()`, whose cache holds for as long as the file is the one that was read (its inode, time and size). `sre eval` writes `info.json` again when the lab file **or that `titles.json`** (its directory when the file is gone) is newer than it (`utils.lab_settings_mtime()`): this is how a change of the file reaches the GUI and the web pages of a running project.
- **Who else applies them**: `re_eval._load_srelab()` (`re-eval`, `check-eval`), `make_titles._load_lab()` and `check._settings_of_its_directory()`, which import a lab by themselves. `sre stop` asks for the lab without them (`set_all_variables_for_action(lab_settings=False)`): it reads none of these attributes, and a faulty entry must not keep a project from being closed. The commands that import no lab (`stop` on a host that gives root up, `stop-all`, `wipe`, `links`, `list`) read nothing of the two options.
- **The trust** is the one of the lab file: the `titles.json` lies beside it in the lab tree, which the students cannot write, and a student never names a lab by a path.

### What the script of a lab adjusts for a project

A lab may name a script that decides some of its parameters for each project (the attribute `adjust_parameters`, in the lab file or in `"@attributes"`; the user documentation is *Parameters adjusted at the start of a project* in [Lab Authoring](lab-authoring.md)). The script is run at the start of a project and never afterwards; what it answered is kept in the project and set again by every later command.

- **`src/SRE/adjust_parameters.py`** is pure (it imports `params` and `titles_settings`): `script_path()` (the path resolved, a regular file under `params.authorized_src_dir`), `load()` (the file executed as the module `srelab_adjust_parameters`, registered nowhere, its function `adjust_parameters`), `Context` (a frozen dataclass: what the function is told), `ask()`, `checked()` (the answer: each attribute with `titles_settings.attribute_fault()`, the key `flavor` with `titles_settings.build_flavor()`), `record()` / `write()` / `read()` (the file of the project), `apply()` and `Applied` (the attributes set on a module, and put back), `of_archive()`, `as_text()` (the one line of the reports). A fault is an `AdjustError`; `utils` turns it into the end of the command: the script and the fault for a privileged caller, one generic line in user mode.
- **At a start** (`utils.adjust_new_project()`, called by `start.do_action_start()` right after the import of the lab and by `restore.do_action_restore()` in its lab part): the context is built (`utils.adjustment_context()`), the script asked, the attributes set on the module **before anything reads it** (the refusal of a lab started from the web site only, the choice of the engine, the flavor), and the answer kept until `create_project_directories()` writes it as `.private/adjusted_parameters.json` (0600, created with `O_EXCL`; no file when nothing was adjusted). The flavor of the answer takes the place of the one of `"@flavors"` in the order of `sre start`; the record names it only when the project really started with it. At a restore the flavor of the answer is ignored: the data are those of the save.
- **Where it runs**: in the `sre` process, where the lab file is imported, hence after `before_lab_code()` on a host that gives root up: the script is code of the lab tree and is never run as root there. A lab that asks its flavor form is started twice, so its script is called twice.
- **The later commands** (`utils.apply_project_adjustments()`, the last step of `set_lab_dir_and_import_module()` when a running project is named): the file is read without following a link, as a regular file of a bounded size, each attribute checked again, then set on the module, after the lab file and the `titles.json`. So for each attribute: the lab file, then the `titles.json`, then the project. A file that cannot be used ends the command (`this project cannot be used: …` in user mode). `sre stop` reads nothing of it (`lab_settings=False`): a project can always be closed.
- **The module of a lab is per thread.** `sre eval-all`, `eval-exam` and `end-exam` import one module per project in threads, and two projects of one lab may now differ; `utils.lab_module()` gives the module of the calling thread (the entry of `sys.modules` otherwise), which `Grade0` reads when it writes `info.json`.
- **So are its `Data` and `Flavor` classes.** Every lab file is imported under one module name, so the classes of two projects are registered under the same keys (`srelab.Data`, `srelab.Flavor`: the `__type__` of `data.json` and of the archives). The tables that give the class of a key (`_ClassTable` of `lib_sre.py`, behind `Data0._registry` and `Flavor0._registry`) give a thread that is not the main one the classes it registered itself first, those of the lab it imported: each evaluation decodes its `data.json` with the classes of its own module, and what a lab keeps on its class from the flavor (`compute_pre_generate()`) is not shared with the evaluation of another project. The main thread, and any thread for a key it did not register, read the last class registered in the process, as the commands that work on one lab always did.
- **The archives**: `Grade0.load_adjusted_parameters()` reads the file when an evaluation runs and `save_tests_on_file()` writes the key `adjusted_parameters` for a project that has one. `sre re-eval` and `sre check-eval` set the attributes of each archive on the module for that archive alone (`adjust_parameters.Applied`), and `re-eval` writes the key back as it was.
- **An exam of the web site**: the agent starts its project by a privileged call it makes for the student, and tells `sre start` so (`SRE_EXAM_START=1` in the environment of that one call, ignored when sudo launched the command): the context then says `exam` true and `privileged` false, as for an exam of the host.
- **Who is told**: the instructors, in the archive and what is built from it (`sre cat`, the spreadsheets of `sre sheet` and `sre outline`, `sre watch`, the dialogs of the Watch and Archives pages of the web site). Nothing of it is in `info.json`, in a PDF report, nor in an answer or an event a student is sent.

## Data serialization

`Data0` encodes to JSON/msgpack with a polymorphic envelope:

```json
{
  "__type__": "srelab.Data",
  "data": {
    "secret": "changeme",
    "ips":   {"router": "10.0.0.1/24"},
    "nets":  {"lan1": "10.0.0.0/24"},
    "ips6":  {"router": "2001:db8::1/64"},
    "nets6": {"lan1": "2001:db8::/64"},
    "macs":  {}
  }
}
```

| Value | Encoding |
|-------|----------|
| `IPv4Interface` inside `ips` container | `"10.0.0.1/24"` |
| `IPv4Network` inside `nets` container | `"10.0.0.0/24"` |
| `IPv6Interface` inside `ips6` container | `"2001:db8::1/64"` |
| `IPv6Network` inside `nets6` container | `"2001:db8::/64"` |
| `EUI` inside `macs` container | `"00-11-22-33-44-55"` |
| `IPv4Address` / `IPv6Address` (standalone field) | `{"__ip__": "10.0.0.1"}` |
| `IPv4Interface` / `IPv6Interface` (standalone field) | `{"__iface__": "10.0.0.1/24"}` |
| `IPv4Network` / `IPv6Network` (standalone field) | `{"__net__": "10.0.0.0/24"}` |
| `EUI` (standalone field) | `{"__mac__": "00-11-22-33-44-55"}` |
| Nested `Data0` subclass | `{"__type__": "module.ClassName", "data": {...}}` |

The container keys and markers are the `params.data_json_*` constants. Files written before IPv6 support have no `ips6` / `nets6` keys: they load as empty containers.

`data.json` is saved mode `0o600` inside `.private/` (mode `0o700`).

## Test execution

`Grade.run_tests()` per step:

1. Call `grade()` to *register* tests (no execution).
2. Group commands per machine and encode them into one env var `EXETESTS@@@{timeout}:{cmd}@@@{timeout}:{cmd}@@@…`.
3. Run `exetests.py` inside each container; outputs are separated by a per-run UUID.
4. Parse outputs into `self._tests[(machine, step)][(command, timeout)]`; repeat until `step > max_step`; call `grade()` a final time to compute grades.

Up to 16 machines tested concurrently (`ThreadPoolExecutor`). Exit codes: `0`–`255` actual, `-1` = timeout.

The console commands registered with `Grade.test_switch()` are stored in the same `self._tests`, under `(network, step)` and `(command, 0)`. They are not sent to `exetests.py`: after the containers of a step, `run_tests()` runs them one by one on the console of the managed switch (see [Switches](#switches)). Being ordinary entries of `tests`, they are archived and replayed by `sre re-eval` like the others.

## Switches

The type of a network (`Network.mode`: hub, switch, managed switch, cable — see [Hubs, switches and VLANs](switches.md)) is the *mode* of its Kathara collision domain, a feature of the Kathara fork and of its VDE network plugin.

**The cables.** A cable is two taps and a program that copies the frames from one to the other. It reads the state of each interface in the network namespace of its machine (a netlink socket opened there) and sets the carrier of the other end with `TUNSETCARRIER`: an interface has its carrier when the other one exists and is up, and a carrier a machine forces is put back. The network plugin runs one thread per cable (`vde/go-src/src/lib/cable.c`), the Podman engine one `sre-cable serve` per cable, a unit of the `sre` account without any privilege; `sre-cable join`, run in the namespaces of the machine before its first process, passes it the tap, the netlink socket and a descriptor of the first process, whose end closes the cable on that side. `get_new_lab_from_scheme()` leaves the cables aside; `set_cables()` (`command/start.py`, called by `sre start` and `sre restore` just before the deployment) asks the engine with `why_no_cable()` — `None`, or the reason and the command to run — and gives the networks their mode, or leaves them hubs. It is asked this late because the privileges are back only then, and because the virtual machine of the kathara-kvm engine may not be running before.

- **Deployment.** `NetScheme0.get_new_lab_from_scheme()` sets the mode of the Kathara link of each network that is not a hub and passes the declared VLANs of a port (`vlan=`, `tagged_vlans=`) when a machine is connected to a managed switch. Nothing is said for a hub, so a lab with hubs only makes the same Kathara calls as before and runs with the stock plugin. Kathara refuses a non-hub mode when the plugin does not advertise it (`KATHARA_SWITCH_MODES` in the plugin settings): `sre start` / `sre restore` then roll back and `start.quit_if_no_switch_modes()` reports the networks concerned.
- **Console.** A managed switch is a `vde_switch` started with a management socket, which Kathara reaches from the host (`Kathara.exec_link()`, one connection per command). `src/SRE/switch_console.py` is the only place where SRE uses it: `SwitchConsole.run(network, command)` returns `(output, code)` — `0`, the error number of the switch, or `-2` — and never raises; a word `@machine` is replaced by the port found with `Kathara.get_link_ports()` (ports are labelled `<machine>:eth<N>` by the plugin). It serves `NetScheme.switch_cmd()` (applied by `sre state` with the host operations of the step), `Grade.test_switch()`, `sre exec` and `sre connect`.
- **Students.** `sre connect <project> <network>` in user mode is a prompt of SRE, not a raw access to the socket (which belongs to root and the Docker group): each line is checked against `params.switch_user_commands` before it is sent, and `connect.get_switch()` refuses a hub or a plain switch, a network of hidden machines only, and a switch closed by `allow_connection` (a debug project lifts the last two).
- **End of a session.** The shell of a machine dies with its container; nothing would end the prompt of a switch when its project is stopped. `switch_console.interactive()` therefore polls the project directory from a thread (every `params.switch_console_watch_interval` second) and, once it is gone, interrupts the prompt of the main thread with `SIGINT` — as Ctrl-C does, so that `readline` restores the terminal — and returns.
- **GUI.** `Grade0.save_lab_info()` writes `switches` in `info.json`: `{name, mode, allow_connection}` for every network a student sees, the mode being `Network.shown_mode()`: a `cable-hub` is written `cable` but in a debug project (the web agent tells it as a cable to whoever does not see the hidden machines: `access.as_students_see()`). `view/switches_view.py` draws the Networks tab from it; the tab is always shown, hubs only or not.
- **Operations log.** Switch commands of states and evaluations are logged as `stepN - on switch <network> : <command>`.

## Course text (`informations`)

The course of a lab and its question texts may hold the plain-text markers of `SRE.informations` (`## @@sec:tag@@ Title`, `@@tag:name@@`, `@@ref:tag@@` / `@@ref:tag:title@@`, `@@toc@@` / `@@toc:depth@@`), emitted by `info_subtitle()`, `info_tag()`, `info_ref()`, `info_toc()` (defined there, re-exported by `SRE.lib_sre` next to `tr()` and `instructor()`) or typed inside a `tr()` block. The engine is `src/SRE/informations.py` (imports `instructor_text` only):

- `Grade0.save_lab_info()` calls `resolve_informations()` on the `TranslatedText` of `informations` (language by language; the languages must declare the same sections and tags, in the same order) and `resolve_text()` on the question titles and descriptions and on the state descriptions with the resulting `Numbering`, before `strip_instructor()`. The GUI, `sre export` and the archives only ever see resolved text; `sre check` runs the same resolution and prints `outline()`.
- Resolved forms: a header becomes `## <a id="tag"></a>2.1. Title` (an untagged section gets the id `sec.2.1`, which no tag can equal), an anchor `<a id="tag"></a>`, a reference `[2.1](#tag)` in the course and the bare `2.1` in a question (the browser of a question has no anchor), the table of contents a nested markdown bullet list of such links, indented like the line of its marker so that the `dedent()` of `markdown_to_html()` still finds the common margin. Markers inside fenced code blocks are left untouched.
- The `@@sec@@`, `@@tag@@` and `@@toc@@` markers standing inside an instructor fragment are dropped (`@@ref@@` is resolved), so that a project in instructor mode is numbered like a student's one. A question hash is computed at registration from the marked title (`common._question_hash_str()`: its text in the default language of the lab, the instructor fragments left out), so a renumbering of the course never detaches stored answers.
- QTextBrowser knows the `id` anchors and scrolls to them on a `#tag` link without leaving the document. fpdf2 raises on an `<a>` without `href` and on a `#tag` link to a named destination it does not know: `pdf.markdown_to_html()` removes the anchors and unwraps those links (the numbers stay) before `write_html()`. fpdf2 also builds a table cell from one piece of text and one style, and raises on an inline tag standing next to other text in a cell: the same function reduces each `<td>` / `<th>` to that (`_flatten_cell()`). A cell that is a single bold, italic or code element keeps its style; any other cell holding inline tags is written as its plain text (a link as `text (address)`, a `<br>` as a line break). The Qt views and the web pages are not concerned.
- Errors are `ValueError` with a lab-facing message (`sre check` prints them as `FAIL`).

## Progress reporting

`sre start` emits JSON lines to **stderr** so the GUI can render progress:

```json
{"phase": "pull",   "status": "search",   "image": "sysreseval/base13:1.34"}
{"phase": "pull",   "status": "start",    "image": "sysreseval/base13:1.34"}
{"phase": "pull",   "status": "progress", "image": "sysreseval/base13:1.34", "percent": 42}
{"phase": "pull",   "status": "end",      "image": "sysreseval/base13:1.34"}
{"phase": "network", "status": "cables_as_hubs", "networks": ["wan", "back"]}
{"phase": "deploy", "status": "start",    "total": 3}
{"phase": "deploy", "status": "progress", "current": 1, "total": 3}
{"phase": "deploy", "status": "end",      "total": 3}
```

`search`: with `images_from_other_stores`, an image the store of the project's engine lacks is being looked for in the other stores of the host (no engine is named: a student reads these lines). `cables_as_hubs`: this host makes no cable, and these networks of mode `cable` are hubs; the event has a `reason` for the web agent alone, which writes it in its log and does not relay it. A reader ignores a phase or a status it does not know.

## Security model

| Concern | Mechanism |
|---------|-----------|
| Allowed UIDs | `sre.py` checks `os.geteuid()` against `sre_uid` and 0; exits otherwise |
| Privilege drop | Root calls `_drop_permanently()` (supplementary groups, gid, uid), which `sys.exit()`s on failure. With the Podman engine every lab takes that path, privileged machines or not: the code of a lab never runs with root's effective uid |
| Root only at entry | On a host none of whose engines needs root (and unless `root_only_at_entry = False`), root is given up for good before the file of a lab is imported (`before_lab_code()`); `sre stop` imports no lab; `sre save` and `sre restore` run their lab part in a child without root (`lab_part()`) and check what it asks. See [Root only at entry](#root-only-at-entry) |
| Root in the directories of the account | `project_files.py`: directories reached and trees walked by descriptors, no link followed, one filesystem, owners and modes set on descriptors, no set-user-id bit kept. The hash of a project always comes from its name (`Engine.lab_hash()`), never from `info.json` |
| Files of the account read by root | `origin.json`: opened with `O_NOFOLLOW \| O_NONBLOCK`, a regular file only, a bounded size; the configuration of the agent read in a child on a concerned host |
| `sre update` in `lab/` and `lib/` | Both trees belong to the account and the update is root's: under them every directory is reached by descriptors with no link followed (`update._reach()`), a file gets its owner and its mode on a descriptor before it is moved into place (`os.replace` with `src_dir_fd` / `dst_dir_fd`), deletions and the `__pycache__` directories go through the descriptor of their directory; a link where the new version has a directory ends the update before `sre wipe` (`InstallPlan.blocked`) |
| State files of the web agent | in `/var/lib/sre-agent` (`params.agent_state_dir`), a place only root changes (`agent_state.only_root_changes()`; a `state_dir` that is not one is not used); the directory of before, in the account's, believed only when it is root's and closed to everybody else |
| The web agent in the projects | `sreweb/agent/projectfiles.py`: every file reached by descriptors with no link followed, regular files only, never waited for, a bounded size; `operations.log` with a single name; `answers/` opened once per operation and written through that descriptor |
| The machines of a save file | `sre restore` reads the archive of the machines itself (`save_format.read_archive()`: one regular file reached without following a link, a plain tar, a bounded number of members and a bounded manifest, one member per name, no member that tells a size of its own) and gives the engine an archive it wrote (`save_format.write_checked()`): the machines of the lab with their image, deletions and diff, nothing else of the file. Whole images are refused in user mode, and to a privileged caller without `--full-images`; in user mode the image of a machine is one of the repository of the lab's. See [Save file format](#save-file-format) |
| The sweep of the saves' temporary directory | by the web agent at its start, as root: the directory reached without following a link, each stale `save-*` / `restore-*` directory removed through its descriptor (`project_files.remove_entry()`) |
| The drain a host asks for itself | `sre set-drain` writes the request while root; on a host where root is given up before lab code the agent takes the request of root alone (`local_drain.request_uids()`) and the command run as the account is refused |
| Lab path whitelist | `utils.py` checks `current_srelab_file` is under `authorized_src_dir` |
| The script that adjusts the parameters of a lab | `adjust_parameters`: a file of the lab tree (resolved, under `authorized_src_dir`, like a lab file), imported where the lab file is, never as root on a host that gives root up. Its answer is checked name by name and value by value before anything is set; what it adjusted is kept in `.private/adjusted_parameters.json` (0600, read without following a link, a bounded size, checked again at every command) and told to instructors only: never in `info.json`, a PDF report or anything a student is sent |
| The sources of a lab | The lab file and the files of `lib/` are read for their ids with the rights the lab was imported with, regular files only, never waited for; `.private/sources.json` is created with `O_EXCL \| O_NOFOLLOW` (0600) and read like `origin.json` (no link followed, a regular file, a bounded size, anything else is no record). Told to instructors only: never in `info.json`, a PDF report or anything a student is sent |
| Eval lock | Lock file opened with `O_CREAT \| O_WRONLY \| O_NOFOLLOW`; `flock(LOCK_EX)` prevents concurrent evals and symlink attacks |
| Host commands drop privileges | `preexec_drop_to_sre()` is `preexec_fn` for every host-side `subprocess.run()` (eval, state transitions) |
| Shell injection | `tls.py` quotes with `shlex.quote()`; `state_helpers.py` writes passwords to `/tmp/.sre_chpasswd` (mode `0o600`); usernames passed via env vars |
| `data.json` secrecy | Mode `0o600` in `.private/` (mode `0o700`); on the web site, sent by the agent to an instructor on a debug project only (the Data tab: see [Web front-end](web.md), *Security*) |
| Unknown `__type__` deserialization | `Data0.from_dict()` / `unpack()` / `Flavor0` raise `ValueError` |
| Single GUI instance | PID file at `/tmp/sysreseval-{uid}.pid` kills the previous instance |
| Student command restrictions | `user_not_allowed()` / `user_not_allowed_in_exam_mode()` |
| A lab left out of the list | For a student at the host (`utils.student_at_the_host()`: user mode, not the web agent, not a user of `admin_uids` / `admin_gids`), `sre start` and `sre restore` look the lab up in the list `sre list` gives that caller (`set_lab_dir_and_import_module(for_a_student_at_the_host=True)`): a hidden lab ends on the line and the status of a name that names nothing, before its file is imported. The labs of an exam are started by `sre pre-start-exam`, which does not pass the flag; the web agent checks the lab of a browser user itself |
| The exam before its time | `user_not_allowed_before_the_exam()`: in user mode `pre-start-exam` and `start-exam` refuse what the GUI would not run at that moment (`utils.exam_start_refusal()`), before anything is stopped, started or written |
| The clock of a student's command | `access.use_host_time_zone()`: when sudo ran `sre`, the `TZ` of the caller (which sudo lets through) is dropped at the entry, before a time is read: exam times, archive names and the count of self-evaluations are in the zone of the host |
| The exam before its end | `user_not_allowed_before_the_end()`: in user mode `end-exam` refuses what the GUI would not run at that moment (`utils.exam_end_refusal()`, the "ended" phase of the GUI), before `ended_at` is written or anything is evaluated |
| The exam commands of a student | In user mode `pre-start-exam` stops, and `eval-exam` / `end-exam` evaluate, the projects of `common.project_accessible()` alone (`pre_start_exam.projects_of_the_caller()`): never the project of another user. `eval-exam` leaves alone a project it evaluated less than half the interval of the exam ago (`eval_exam.takes_its_turn()`, a stamp in `.private/`) |
| The umask and the limits of a student's command | `access.use_host_file_modes()` and `access.use_host_limits()`: when sudo ran `sre`, the umask of the caller is replaced by 022 and the limits that cut a command short (file size, processor time, address space, data; fewer than 1024 open files) are lifted at the entry, while root, before anything is made or written |
| `exam.json` and its writers | `SRE/exam_file.py`: the file is replaced by a rename (temporary file beside it, flushed), never rewritten in place, under the lock `exam.json.lock` (0600, the `sre` user's: a student cannot hold it; never a link followed, never removed) that the exam commands and the web agent share; an update never makes a file that is gone |
| Archive directories | `Grade0.save_tests()` gives each directory it makes (the base, the day, the project) the mode 0700 explicitly and gives its owner's rights back to one found closed; a save that fails is told in the system log (`journalctl -t sre`), since a student is told nothing |
| Project ownership | In user mode `utils.resolve_running_lab_name()` only resolves the projects of `common.project_accessible()` (`access.may_access_project()`: the caller's own and those of root / the `sre` user; `params.check_project_owner`); the GUI lists the same projects (`sysreseval.util.visible_projects()`); `sre wipe` and `sre wipe-local` (the projects whose origin file says `local`) are privileged only and `sre stop-all` stops the accessible projects |
| State access control | `@sre_state(user_allowed=False)` blocks students from re-applying protected states |
| Switch console | In user mode only the commands of `params.switch_user_commands` are sent to a managed switch (no port creation / removal, plugin loading, shutdown); `allow_connection` closes a console; the management socket itself is not readable by students |

## Hints

A lab marks the hints of a question with `hint(text, level)` in its description ([Hints](lab-authoring.md#hints--hint)). A hint is a fragment of the text written with the marks of the instructor texts (`src/SRE/instructor_text.py`), its level being a third argument of the opening mark; `keep_fragments(text, instructor=, hints=)` keeps the fragments a reader is shown, and `markdown_to_html(..., hints=N)` draws the levels up to `N` (none by default, so the PDFs, the Kathara export and every reader written before the hints leave them out, as they leave the instructor texts out).

Where the text of a hint is:

| | |
|---|---|
| `.private/hints.log` | what the student took: the hash of the question, the level, the time. Mode 0600, the account's: a student cannot write it |
| `info.json` (0644, read by the GUI, served by the web agent) | per question that has hints, `hints` (its number of levels) and `hints_used` (those taken), and in its description **the levels taken and no other**; `hints_text`, what the lab says of its hints (`Grade0.set_hints_text()`). None of these keys for a lab without hints |
| `info.json` of a debug project or of a project in instructor mode | every level, as it holds the instructor texts: what is drawn is decided by who reads (the *Instructor mode* button of the GUI, the instructor view of the web agent: `projectview.sanitise()` draws the levels taken for everybody else) |

`sre hint` (`src/SRE/command/hint.py`) is the one writer of the log. It loads the lab and runs `grade()` to know the questions, takes the lock (`hints.lock`, an exclusive `flock`), appends the line when the level asked for is the next one, then writes `info.json` again through `Grade0.save_lab_info()`, which reads the log under the same lock until the file is in place: a hint taken while an evaluation writes `info.json` is in that file or in the next one. The log is read without following a link, as a regular file, up to `params.hints_log_max_size`.

The grading reads the log once, at the start of the evaluation (`Grade0.load_hints()`; `hints_used()`), and the archive records it (below).

**The hints of the other projects of a lab.** A hint a student took in one project is taken in their other projects of the same lab ([Hints](lab-authoring.md#hints--hint), *The hints of the other projects of the lab*). The log of each project stays the one source of what was taken in it: a hint that comes from another project is a line more of that log, with the time it was taken there and the key `from` (`params.hint_from_keyword`), the running lab name of the project it comes from. Everything written before reads the log as it did: `load_hints()`, `hints_used()`, the penalties, the totals, the archive.

- `sre transfer-hints` (`src/SRE/command/transfer_hints.py`, privileged only) is the second writer of the log. It reads the hints given on its standard input (`hints.clean_given()`: a question, a level, `taken`, an optional `seen`, `from`; anything else of an entry is dropped, an entry that cannot be read too), loads the lab and runs `grade()` to know the questions, then under the lock of the log appends what `hints.to_transfer()` says the project lacks, and writes `info.json` again when a line was added.
- It adds nothing to a project in which no hint costs anything: `Grade0._hints_have_a_cost()`, asked after that `grade()`, is true when a grade element has a rule for the hints of a question (`_hint_costs()`, what `info.json` tells as `hint_costs`: either scope) or when `grade()` called `hints_used()`. This is the one place that decides it: the portal and the agents give every project the hints of the others and read `{"added": 0}`, and the hints taken in a project where they are free are still told, for the projects where they cost.
- The period is the lab's (`utils.lab_hint_transfer_period(module)`: the attribute `hint_transfer_period`, else `params.default_hint_transfer_period`; `src/SRE/periods.py` is the grammar). A given hint counts when its `seen` (the last time its student had it before them in a running project, which is for who gives the hints to say: the portal stops that time when a project of the web site is no longer used; `taken` without it) is not before the start of the project, read in its name, less the period. Who gives the hints leaves out those of the project itself; the name in `from` is not compared with the name of the project, since two projects of one student and lab started in the same second on two hosts have one name.
- `info.json` has, per question, `hints_transferred` (`params.info_hints_transferred_keyword`): how many of the levels taken came from another project, written only when not 0. Both front-ends make the sentence of the Evaluation tab from it.
- A project restored from a save keeps the `from` of its lines.

Who gives a project the hints of the others is the portal of the web site, through the agent of each host ([Web front-end](web.md), *Hints*): `sre` itself knows one host.

A lab file that says `no_hints = True` ignores its hints (`utils.hints_ignored()`). Each command that grades tells its `Grade` object (`Grade0._no_hints`, set beside the language of the lab: `eval`, `hint`, `re-eval`, `check-eval`, and `save_lab_info()` for every command that writes `info.json`). No question then has a level (`Grade0._hint_levels_of()`), so the `info.json` of a student's project holds no text of a hint and none of the three keys, `sre hint` finds no hint to take, `hints_used()` is 0, and the archive has no `hints` key. The `info.json` of a debug project or of a project in instructor mode keeps the texts in the descriptions, without the keys: the instructor view draws them and no interface offers one. The log is never changed by the attribute. Nothing else reads it: the GUI, the web agent and the portal go by `info.json`.

**The cost of the hints.** A lab may declare what its hints cost ([The cost of the hints](lab-authoring.md#the-cost-of-the-hints--hint_penalties)): the attribute `hint_penalties`, `hint_penalties_by_order`, and `add_grade_element(..., hints=, hint_penalties=)`. `src/SRE/hint_penalties.py` holds the whole rule and imports `params` alone: the grammar of the attribute (`parse()`, `fault()`), the computation (`entry()`: the penalty of one element in one kind of evaluation), the readers of a stored element (`of_element()`, `points()`, `final()`, `cell_text()`), the cost of a question for `info.json` (`costs()`) and the sentence made from it (`cost_text()`, with the fixed strings `TEXTS` a caller translates). The same module serves the commands, the Qt GUI and the web agent; the page of the Archives of the portal, which builds its table in the browser, has a port of the readers in `web/static/js/evaluation_rows.js`, compared with the Python table by a test.

- `utils.set_hint_settings(grade, module)` gives a `Grade` object what the lab file says of its hints (`no_hints`, the two attributes above) and is called by every command that grades (`eval`, `hint`, `re-eval`, `check-eval`) and by `save_lab_info()`. A `hint_penalties` attribute that cannot be read is one error line of the evaluation, and the hints are then free.
- `Grade0.compute_total()` fills, for each grade element a rule applies to, `GradeElement.hint_penalty` = `{"self": {"kind", "value", "points"}, "exo": {...}}` (`value`: what the levels taken give, 35 for 35 % or a number of points; `points`: what is removed from the grade), then sums `grade - points` in each kind of evaluation: `total_grade_self_eval`, `total_grade_exo_eval` and both marks are after the hints. `grade` itself stays the grade obtained. An element has the key only when a rule applies to it (also with no hint taken: 0 and 0), so the archives and the tables of a lab without penalties are unchanged.
- `info.json` has, per question whose hints cost something, `hint_costs`: per kind of evaluation and per level, the groups `[kind, value, number of grade elements]`. Every level is there, taken or not: a cost is no secret. The GUI writes the sentence beside the button from it; the web agent writes it in the language of the reader and sends the sentence only (`hint_cost` of a question).
- `evaluation_table.build_evaluation_rows(..., scope=)` adds the two columns (six in a debug project) when `hint_columns()` finds a rule in the kind of evaluation shown: the self-evaluation in the Qt GUI and in the answer of a student's own evaluation, the other kind for an evaluation by an instructor and for everything read from an archive (the Watch and Archives pages, the reports).

## Archive format

Every evaluation writes a `zstandard`-compressed `msgpack` file with a `.zst` extension to `params.archive_dirs` (default `['/var/lib/sre/archives']`; labs may extend the list via a module-level `archive_dirs` attribute). A host named in `params.archive_dirs_by_host` has its own list there: `params.py` puts the entry of the host it runs on in `archive_dirs` when it is imported, so every reader of `params.archive_dirs` gets the directories of its host and none looks at the table.

An entry that ends with `@@@day` (`params.archive_dir_by_day_suffix`) names a directory with one subdirectory per day: the file is then `<directory>/<YYYY-MM-DD>/<name>`, the day and the name coming from the same instant, so an archive is always in the directory of the day its name starts with (`params.split_archive_dir()`, `archive_write_dir()`, `archive_day_of_name()`). `Grade0.save_tests()` makes the directory of the day (0700) when it is missing. The readers by path go through `archive_summary.scan_archive_dirs(dirs, since=None)`: the archives directly in the directory (those of before it was by day) and those of its day subdirectories, the days before *since* not being listed. See [One subdirectory per day](installation.md#4-sharing-evaluation-archives-for-sre-watch).

Two more suffixes (`params.archive_dir_suffixes`) change where the file goes, alone or with a day: `@@@start` (`archive_dir_by_project_suffix`) adds a subdirectory named as the project (its running lab name), and `@@@daystart` (`archive_dir_by_start_day_suffix`), in place of `@@@day`, takes the day the project started (the date its name begins with) instead of the day of the evaluation. The day is above the project: `<directory>/<day>/<project>/<name>`.

- `params.split_archive_dir(entry)` gives an `ArchiveDir(directory, by_day, start_day, by_project)`: the suffixes are read from the end of the entry, in any order, and one that would leave no directory name is part of the name. `archive_write_levels(entry, date, running_lab_name)` gives the directory and the subdirectories of one evaluation, `archive_write_dir()` their path.
- `Grade0.save_tests()` makes each missing subdirectory (0700). After it wrote an archive in the directory of a project that is under a day, it sets the modification time of that day directory (`os.utime`): the time of a day is then never older than the last archive written under it, which is what a reader goes by to leave a day alone.
- With `@@@daystart` an archive is no longer in the directory of the day its name starts with. So `scan_archive_dirs(dirs, since=None, *, modified_since=None, projects=None)` reads a directory that has **any** suffix through every level, whatever the suffixes are (the archives directly in it, its days, the directories of projects in it and in its days: what was written under other suffixes before is found), and has three filters that only leave directories out: *since* (the days named before it), *modified_since* (a day named before *since* is opened all the same when its time is not older than it; the directory of a project is opened only when its time is not older), *projects* (the directories of these projects alone). The web agent gives *projects* for the Watch page (the projects that run on the host) and *since* + *modified_since* for the walk of the Archives page (the date of the last archive it gave, less one day for another clock or time zone: `archive_summary.archives_written_since()`).
- The portal's lookup of an archive file (`portal/archivefiles.py`) neither indexes nor reads a directory named as a project: the name of an archive holds the name of its project, so the file is probed at `<directory>/<project>/<name>` in the directories it knows.

See [One subdirectory per project, and the day a project started](installation.md#4-sharing-evaluation-archives-for-sre-watch).

Filename: `{eval_date}_{running_lab_name}.zst` — `eval_date` is `YYYYmmddHHMMSS`, `running_lab_name` is `{timestamp}@@@{lab_name}@@@{username}`. The leading timestamp sorts chronologically with `ls`.

```
archive = {
    "running_lab_name": "{timestamp}@@@{lab_name}@@@{username}",
    "eval_date":        "20260615110042",
    "container_engine": "podman",               # the engine that ran the evaluated project; no key in an older archive
    "sre_version":      "0.27.0",               # the version of sre that ran the evaluation; no key in an older archive
    "re_eval_sre_version": ["0.27.1", "0.28.0"], # sre re-eval only: the version of each successive re-evaluation, oldest first
    "sources": {                                # the code that graded this evaluation; no key in an older archive
        "lab": {"file": "sre/dhcp.py",          # the lab file: its path under the lab directory (else its base name),
                "id": "<40 hex>",               # the id git gives its content,
                "version": "3"},                # and the version the lab says (lab_version), when it says one
        "lib": {"dhcp.py": "<40 hex>", "dhcp_probe.py": "<40 hex>"},   # the files of lib/ the lab uses
        "attributes": {"no_hints": true},       # only when the titles.json of its directory overwrites attributes of the lab
        "digest": "<12 hex>"},                  # one short name for all of it
    "re_eval_sources": [{...}, {...}],          # sre re-eval only: the sources of each successive re-evaluation, oldest first
    "start_sources": "<12 hex>",                # the digest of the sources the project was started with; no key for a project started before it was recorded
    "data_json":        "<JSON string>",        # serialized Data
    "tests": {
        ("router", 1): {("ping -c1 8.8.8.8", 5): ("64 bytes ...\n", 0), ...},
        ...
    },
    "errors":     ["error message", ...],
    "answers": {
        "<question_hash>":     "<student answer>",
        "hostname":            "pc-101",
        "login":               "alice",
        "fullname":            "Alice Martin",      # from GECOS, always present
        "email":               "alice@example.com", # when email_in_gecos_last_field=True
        "group":               "INFO1",             # web front-end only, when a group source is configured
        "client":              "local",             # the writer of the answers file: "local" (Qt GUI) or "web" (web agent)
        "language":            "fr",
        "answers_updated_at":  "20260615110000",
        "auto_eval_count":     2,                   # self-evals before this one
        "exam_mode":           true,                # exam-mode only
        "exam_started_at":     "2026-06-15T09:00",  # exam-mode only
        "exam_duration":       120,                 # exam-mode only
        "exam_time_remaining": 3600,                # exam-mode only
    },
    "grade_list": [
        {"title": "Connectivity", "max_grade": 4, "grade": 4,
         "grade_letter": null, "description": ""},
        {"title": "Gateway", "max_grade": 4, "grade": 4,      # an element whose hints cost points:
         "grade_letter": null, "description": "",             # the grade obtained, and what the hints
         "hint_penalty": {                                     # removed in each kind of evaluation
             "self": {"kind": "percent", "value": 20, "points": 0.8},
             "exo":  {"kind": "percent", "value": 35, "points": 1.4}}},
        ...
    ],
    "total_grade":  14.0,                       # after the hints
    "total_max":    20.0,
    "adjusted_parameters": {                    # only for a project whose lab has a script that adjusted something
        "attributes": {"max_hint_level": 1, "no_mark_on_self_grade": false},
        "flavor":     "medium",                 # when the project started with the flavor of the script
        "script":     "/opt/sre/lab/_HIDDEN_tools/conditions.py"},
    "total_grade_without_hints_self_eval": 16.0,  # a lab whose hints cost points only: the total and
    "mark_without_hints_self_eval":        16.0,  # the mark of each kind of evaluation had no hint
    "total_grade_without_hints_exo_eval":  16.0,  # been taken (the sum of the grades obtained)
    "mark_without_hints_exo_eval":         16.0,
    "hints": [                                  # a lab with hints only: those taken when the evaluation ran, oldest first
        {"question": "<question_hash>", "level": 1, "at": "2026-06-15T10:41:07",
         "title": {"en": "Gateway", "fr": "Passerelle"}, "levels": 3},
        ...
    ],
}
```

`hint_penalty` is written for a grade element that a penalty rule of the lab applies to (see *Hints* above), with the kinds of evaluation the element is graded in; `kind` is `percent` or `points`. No other element has the key. An sre older than this key cannot read an archive that has it.

`total_grade_without_hints_self_eval` / `mark_without_hints_self_eval` and `total_grade_without_hints_exo_eval` / `mark_without_hints_exo_eval` tell what the evaluation would have given had the student taken no hint: the sum of the grades obtained by the elements of that kind of evaluation, and the mark computed from it as the other mark is (out of `maximum_mark`, rounded up to the tenth, capped when the lab has bonus elements; a letter for a lab that marks with letters, `None` for a lab whose elements give no point). The two keys of a kind of evaluation are written when a grade element has a penalty rule in it, also when no hint was taken (they then equal the total and the mark), and never otherwise: the archive of a lab whose hints are free is what it was, and a lab whose hints cost in the self-evaluations alone has the two `self` keys only. `Grade0.compute_total()` keeps the sums (`_total_grade_without_hints_self_eval` / `_exo_eval`, `None` without a rule), `mark_without_hints_self_eval()` / `mark_without_hints_exo_eval()` give the marks and `save_tests_on_file()` writes the keys, so every command that writes an archive does, `sre re-eval` with the lab as it is now. A reader that finds no key shows nothing: nothing is computed from the elements in its place. The values of the `exo` keys are what `sre watch`, `sre sheet`, the summary of `sre outline` and the Watch and Archives pages of the web site show (`ArchiveSummary.grade_without_hints` / `mark_without_hints`, the keys `grade_without_hints` / `mark_without_hints` / `self_grade_without_hints` / `self_mark_without_hints` of `archive_record()`); the result `sre eval` prints, `info.json`, the evaluation tables and the PDF reports do not have them. An older sre ignores the four keys.

`hints` is written for a lab one of whose questions has hints (`[]` when none was taken) and is absent otherwise, so the archives of the other labs are what they were. Each entry is a line of the log of the project with the title of its question, as the lab gives it (a string, or a dict of translations), and the number of levels that question has: a report needs no lab file. An entry has the key `from` (the running lab name of another project) when the hint was taken in another project of the lab and given to this one; the entries of a project that took all its hints itself are what they were. `sre re-eval` and `sre check-eval` give `Grade0.hints_used()` the hints of the archive, and `re-eval` writes the list back as it was. With a lab that ignores its hints (`no_hints = True`) an evaluation writes no `hints` key, and an archive graded again counts none of its hints while its list is still written back as it was.

`adjusted_parameters` is what the script of the lab adjusted when the project started (see *What the script of a lab adjusts for a project* above): the content of `.private/adjusted_parameters.json`. The key is written only for a project that has that file, so every other archive is what it was. `sre re-eval` and `sre check-eval` grade the archive with these attributes, and `re-eval` writes the key back unchanged.

Archives are written by `sre eval`, `eval-all`, `eval-exam`, `end-exam`, `re-eval`, and consumed by `sre cat`, `sheet`, `outline`, `check-eval`, `watch` — see [CLI Reference](cli.md).

`container_engine` is the engine of the project at the time of the evaluation. `sre re-eval` runs no machine: the archive it writes keeps the engine of the archive it re-grades, and none when that one had none.

`sre_version` is the version of sre (`params.sre_version`) that ran the evaluation. `sre re-eval` keeps it, and none when the archive it re-grades had none, and writes its own version at the end of `re_eval_sre_version`: the list of the archive it re-grades, or a new one. Re-grading the output of an earlier re-evaluation thus adds one entry per re-evaluation, while `re_eval_date` is the date of the last one alone.

The `answers` section is the content of `answers/answers.json` at the time of the evaluation. `client` names the program that wrote that file: `"local"` for the Qt GUI on the student's workstation, `"web"` for the agent of the web front-end (`sre-agent`). When a student used both on the same project, it is the last one that wrote; an instructor helping from the web site does not change it (a student working in the GUI stays `"local"`). The key is missing from the archives of older versions and from those of a project no client opened (`sre start` then `sre eval` from the command line: no answers file).

The other keys of `answers` are the hashes of the questions. A question hash is the SHA-256 of the title of the question (and of its description for a form or a display-only block), each taken in the default language of the lab only (`common._question_hash_str()`: the text of `default_language`, or of the first language of a text that lacks it, without the instructor fragments), unless the lab gives `hash=`: a translation may change without detaching the answers. In the releases up to 0.19.0 every language of the texts counted (`common._tt_hash_str()`). `Question.legacy_hash` is that former hash when it differs from the hash, and `Grade0._stored_answer()` reads an answer under the hash, then under the former one, so that the answers files and the archives of that time are still graded by `sre eval`, `re-eval` and `check-eval`. The former hash is written nowhere: `info.json`, the Questions tab of the GUI and the web front-end only know `question_hash`.

### The sources of an evaluation

`sre_version` names the core that graded an archive. The lab file and the helper libraries of `lib/`, which change far more often and need not come with a release, are named by `sources` (`SRE/source_ids.py`).

**The id of a file** is the one git gives its content: the SHA-1 of `blob <size>\0` followed by the bytes of the file, computed with `hashlib`. Neither git nor a `.git` directory is needed where a lab runs (a production tree is usually a copy of a working tree), and the id can be checked or used anywhere: `git hash-object <file>` prints it, `git cat-file -p <id>` gives the content back in a checkout that has it, `git log --find-object=<id>` names the commits. A content that was never committed still has an id of its own. A commit of the whole tree was not kept as the name: an installed tree may hold changes that are not committed, and labs that belong to no repository.

**Which files of `lib/`.** From the lab file on, a file `<name>.py` of the library directory (`params.lib_dir`) is used by a file that imports `<name>` (`import a, b`, `from a import …`, `import_module('a')`, anywhere in the file) or that names `<name>.py` anywhere in its text; the files found are searched in turn. The second half of the rule is for the programs a lab copies into its machines, which are never imported: they are read by their path (`Path(__file__).with_name('dhcp_probe.py')`). The rule reads the texts of the files and never the modules a process has loaded: `sre eval-all` grades several labs in the threads of one process, and the answer must be the one of the lab alone, the same for every command. It takes too much rather than too little (a file name in a comment counts), which costs nothing: the ids are per file, so what changed is told. What it cannot see is a file name built when the code runs (`f"{name}_probe.py"`); `tests/test_source_ids.py` parses every shipped lab and library and fails when one of their imports is not found by the rule, or when `lib/` holds something else than Python files at its top. The files beside the `srelab.py` of a lab that is a directory are not covered.

**The digest** is the first twelve hexadecimal digits of the SHA-1 of one text: the id of the lab file, the `name id` lines of the library files in the order of their names, and the overwritten attributes as compact JSON with sorted keys. The name of the lab file is not part of it (one content under two names is one lab), nor is `lab_version`, a label written by hand. `attributes` holds what the `titles.json` of the directory of the lab overwrites, as that file gives it (a script named there is not made absolute), so that a digest does not depend on where the tree is installed.

**Where it is computed.** `utils.sources_of_lab(module)` reads the file the module was imported from and is called with the rights that import had, right after it: by `sre start` and `sre restore`, which write `.private/sources.json` through `create_project_directories()`, and by `Grade0.load_sources()` when an evaluation runs. Files are read as an import reads them (links followed), regular files only and never waited for. Nothing is kept from one command to the next: the calculation reads about 0.6 MB for a lab with ten libraries and takes one or two milliseconds on a local disk, ten to fifteen when the tree is read over NFS (one exchange with the server per file opened), against the seconds of an evaluation. It adds 0.4 to 1 KB to an archive (0.3 to 0.7 KB once compressed). A file that cannot be read gives no sources, and no command stops for it: the project starts without the record, the archive is written without the key.

**The archives.** `save_tests_on_file()` writes `sources` and, when the project has a record, `start_sources`: the two digests differ when the lab file, a library or the `titles.json` changed while the project ran. `sre re-eval` keeps both as they were and adds its own block at the end of `re_eval_sources`, like its version in `re_eval_sre_version`; the sources that gave the grade an archive stores are therefore the last entry of `re_eval_sources`, else `sources` (`source_ids.graded_with()`). `sre check-eval` and `sre re-eval` tell what differs between two blocks (`source_ids.changes()`), `sre cat --grades` prints the three keys, and `archive_summary.sources_text()` gives the one cell of `sre sheet` and of the summary of `sre outline`. What is read back from an archive or from the file of a project goes through `source_ids.clean()`: anything that is not a block is no sources.

**What tells nothing of it.** The records the web agent sends the portal (`archive_record()`), so the pages of the web site and the reports of `sre report`; `sre watch`; `info.json`, the PDF reports and everything else a student reads.

### The pack of a closed project

An evaluation always writes the file above. Later, `sbin/sre-archives` (see [One file for the archives of a closed project](installation.md#4-sharing-evaluation-archives-for-sre-watch)) may replace the archives a project has in one directory by one file there, **`pack_{running_lab_name}.tzst`** (`params.archive_pack_name()`). The name matches neither `*.zst`, nor the pattern of an archive name, nor the one of the directory of a project: a reader older than the packs ignores the file.

```
pack_<project>.tzst
└─ one zstandard frame (level 19, window 2^25 = 32 MiB, content checksum)
   └─ tar (pax)
      ├─ MANIFEST.json                    always first
      ├─ <date 1>_<project>.msgpack       one member per evaluation, in the order of the names
      └─ ...
```

- A `.msgpack` member holds the bytes of one archive **decompressed**: the msgpack dict above, as the evaluation wrote it. No difference between evaluations is computed: the compressor still has the earlier evaluations in its window when it meets the next one, which is where the gain comes from.
- `MANIFEST.json` lists the archives under the names their files had, with the size and the SHA-256 of the decompressed bytes of each and the modification time its file had:

  ```json
  {"format": "sre-archives-pack", "version": 1,
   "running_lab_name": "20261222180746@@@sre@dhcp.py@@@alice",
   "archives": [{"name": "20261222181027_20261222180746@@@sre@dhcp.py@@@alice.zst",
                 "size": 71234, "sha256": "9f2c…", "mtime": 1798045827.41}]}
  ```

  (one object per archive, in the order of the names).

  It is the first member, so a pack is listed by decompressing its first kilobytes.
- A pack made in a directory named as its project (an entry of `archive_dirs` ending with `@@@start`) has one more key in its manifest, `"project_directory": true` (`params.archive_pack_project_directory_key`), written before `"archives"` and only when true: a pack made anywhere else is byte for byte what it was before the key existed, and the version stays 1 (a reader takes the keys it knows). Only `true` says it. The key tells `sre-archives --unpack` to give the archives back in a directory named as the project, wherever the pack is by then; no reader of archives looks at it.
- A pack is never changed in place: the script writes a new one and renames it over the old one. Its modification time is the one of its newest archive, its mode 0600.
- **Without `sre`**: `tar --zstd -tvf pack_….tzst` lists it, `tar --zstd -xf` extracts the members, and `zstd -6 <member> -o <date>_<project>.zst` makes a regular archive of one (the same content; not necessarily the same compressed bytes as the file of before).
- It is one stream: an evaluation is reached by decompressing what precedes it, and a damaged block makes what follows it unreadable while what precedes stays readable.

**A packed archive keeps its path.** `src/SRE/archive_pack.py` is the one reader of archives (`load(path, max_size=None)`, `read_bytes()`, `exists()`, `getmtime()`, `stamp()`): given `<dir>/<date>_<project>.zst` it reads the file when there is one, else the member of `<dir>/pack_<project>.tzst`, else it fails as for a missing file. A file always wins over the member of the same name (an interrupted run of the script leaves both, identical). `archive_paths(pack)` gives the paths the archives of a pack had; that is what `utils.collect_archive_paths()` (the directories and packs given to `sheet`, `outline`, `re-eval`), `utils.archives_named()` (`cat`, `check-eval`) and `archive_summary.scan_archive_dirs()` (the web agent) add to the files they find, a name being given once when it is both a file and in a pack. In `scan_archive_dirs` a pack is filtered like the directory of a project: with *projects*, only the packs of these projects are opened; with *modified_since*, only a pack whose time is not older.

**The pack in place of the directory of its project.** `sre-archives --replace-directories` puts the pack of a project that had a directory of its own in the directory above and removes that directory. Nothing was added to the readers that list: a pack found in the base or in a day directory of an entry with suffixes already counted as the directory of its project, and its archives are listed there (`<base>/<date>_<project>.zst`). For the path an archive had before, the reader looks one level up: `archive_pack.pack_paths_of(path)` gives the places where the pack of an archive may be, `<dir>/pack_<project>.tzst`, then `<directory above>/pack_<project>.tzst` **when `<dir>` is named as that project**, and nowhere else. So `<base>/<project>/<date>_<project>.zst` is read from the file, else from the pack beside it, else from the pack above, whether the directory is still there or not; the first pack that lists the name answers, a link named as a pack is passed, and a pack that cannot be read is an error naming it. The portal does the same by its own means: its lookup already probes the pack of the project in the directories whose range of packs holds it, and the move changes the time of the directory above (a name added, a directory removed), so the next listing counts the pack there.

- A reader bounds what it takes from a pack, a file the `sre` account may write and root may read: the manifest (`params.archive_pack_manifest_max_size`), each member (the size its manifest tells, itself bounded by the limit of an archive for a reader that has one), the bytes decompressed in all, the window of the decompressor; only regular members whose name the manifest lists are read, and `tarfile` extracts nothing by itself. The file is opened without following a link.
- The archives of the packs a command reads are kept in memory while they fit in `archive_pack.CACHE_MAX_BYTES` together (64 MiB; 16 MiB for a reader with a limit, the web agent, which reads a single archive of a bigger pack without keeping the rest): going through a directory, whose archives are read in the order of their dates with the projects mixed, decompresses each pack once.
- The script checks more than a reader needs (`archive_pack.check()`): the members in the order of the manifest and nothing else, each with its size and SHA-256, the end of the tar stream, and one whole zstandard frame with nothing after it (a pack cut inside the last bytes of its frame still gives every archive to a reader).
- The portal imports nothing from `SRE`: `portal/archivefiles.py` has its own reader of a pack (the manifest, one member, the same bounds), its names kept equal to those of `params` by a test. Its lookup counts the packs of each directory with the range of their projects, probes `pack_<project>.tzst` after the file in the same places, and compresses the member again (level 6) for the raw download.

## Save file format

`sre save` writes, and `sre restore` reads, a single `.sre` file (`src/SRE/save_archive.py`). The layout is sequential so that `sre restore -` can consume it from stdin:

```
SRESAVE1\n                       magic (params.save_file_magic)
{"format_version": 1, …}\n       one-line cleartext JSON header (keys = params.save_meta_*)
<payload>                        tar stream — encrypted when the lab defines save_key
```

Header fields: `format_version`, `sre_version`, `lab_name` (the `lab@path` form), `running_lab_name`, `srelab_file`, `username`, `saved_at`, `debug_project`, `full_images`, `shared_path`, `encrypted`, `kdf_salt`, `kdf_iterations`.

Payload members:

| Member | Content |
|--------|---------|
| `data.json` | `.private/data.json` of the saved instance |
| `kathara.tar` | The archive of the filesystems of the machines, written by the container engine in the format of the patched Kathara's `save_lab` (the Podman engine writes and reads the same): `manifest.json` (topology, `save_mode`, per-device `original_image` — always the image of the lab, also for a project that was itself restored —, `deletions`, the image tag `kathara_save_<hash>:<device>` of a full-image save) and `images/<device>.diff.tar` (filesystem diff against `original_image`, default) or `images/<device>.tar` (full image, `--full-images`) |
| `answers/` | Student answers and `cheat.json` |
| `files/` | `.private/files` (host-side files of `cp_to_host()` / `host_cmd()`) |
| `user_public/` | Contents of the user public dir (`/home/sre/<lab>[_N]/`): `shared/` and the relative-path volume directories |
| `mnt/` | `.private/mnt` (private volumes), when present |
| `hints.log` | `.private/hints.log`, when the student took hints: one regular file. The restore reads its entries one by one (the question, the level, the time, the project a hint came from; nothing else of a line) and writes the log of the new project from them |

In `user_public/` and `mnt/` a file or a directory that a machine of the project owns carries two extended header records of the tar format, `SRE.machine_uid` and `SRE.machine_gid` (`params.save_machine_uid_record`, `save_machine_gid_record`): its owner as the machines see it, which the engine translates from the owner on the host (`Engine.machine_ids(lab_hash)`: the same ids with Docker, the ids of the uid range of the project with Podman). The files of the student and of the `sre` account have none. A save file means the same with any engine, an older `sre` ignores the records, and a file without them restores as before.

**The project is read without following a link.** `shared/`, the volumes and `answers/` belong to the student, and the save reads them as root. The trees are reached and walked by directory descriptors (`project_files.walk()`, see [Root's files in the directories of the account](#roots-files-in-the-directories-of-the-account)) and each file is opened without following links, relative to the directory it was listed in: an entry replaced by a link while the save runs is stored as that link, one replaced by a directory or a fifo is left out, and nothing outside the project is read. Devices, fifos and sockets are left out. A file that has several names is read only where the system keeps a user from making a name for a file of somebody else (`fs.protected_hardlinks`): elsewhere one of its names may be a file of the host. `data.json` and the archive of the machines, which the lab part of the save wrote as the account, are opened the same way.

Not saved: `info.json` (regenerated), `records/`, the eval lock, and what was changed on the console of a managed switch after the start (the restored switches get their type and the VLANs the lab declares; the lab's `restore` state can re-apply more with `switch_cmd()`). Kathara's diff excludes `/etc/hosts`, `/etc/hostname`, `/etc/resolv.conf`, `/dev`, `/proc`, `/sys`, `/run`, `/tmp`, `/hosthome`, `/shared`, `/hostlab`; bind-mounted directories are covered by `user_public/` and `mnt/` instead.

**Encryption** (`save_key`): the payload tar stream is cut into `params.save_cipher_chunk_size` chunks, each sealed with AES-256-GCM (key = PBKDF2-HMAC-SHA256 of `save_key` with the header's salt). Frame: `[4-byte length][1-byte last flag][12-byte nonce][ciphertext+tag]`; the associated data is `sha256(header) + chunk index + last flag`, so header tampering, reordering and truncation are detected. The `cryptography` package is imported lazily (only needed for encrypted files).

**Restore** (`src/SRE/command/restore.py`): read the header → import the lab module (`allow_save_restore` required, `save_key` checked) → extract the payload into `/var/lib/sre/tmp` with `tarfile.data_filter` → read the archive of the machines (below) → recreate the project directories with the `start.py` helpers (`ProjectSetup`, `create_project_directories(open_to_the_student=False)`: `answers/` and `shared/` are made closed, `0o700`) and copy the saved project files into them → build the `NetScheme` from the restored `Data` → hand the files over (`_hand_over_restored_files`, as root, by directory descriptors, never following a link): to the student, or, for a file the save recorded as a machine's, to the same user of the new machines, with the saved modes (`Engine.reserve_machine_ids()` gives their ids on the host: the same ids with Docker; with Podman those of the uid range of the new project, which the engine chooses here and keeps for the deployment); and only then open the project (answers `0o666` in `0o777`, `shared/` and volume dirs `0o777`). Until that last step nobody but `sre` and root can write, or plant a link, where the copy and the changes of owner are made → build the Kathara lab from the restored `Data` (`get_new_lab_from_scheme()`: fresh host ports, X11 cookie, volumes, `/shared`) → `Kathara.restore_lab(<the archive the restore wrote>, lab=…)` (each machine created from its `original_image`, pulled when missing, and its saved files copied into the container before it starts; deployed with the same `pull`/`deploy` progress events as `start`) → refresh `exetests.py` → `finalize_project` (lifecycle state `restore`, `data.json`, `info.json`). Any failure triggers `rollback_project` (undeploy + directory removal).

On a host where root is given up before the code of a lab ([Root only at entry](#root-only-at-entry)) the steps are the same and their order too, but they are shared between two processes: the command reads the header, chooses the name of the new project and makes its directories (closed, as above), and everything from the import of the lab to `finalize_project` runs in a child without root, which asks the command three things on its way — to hear the store out once the payload is extracted (a save the store found damaged starts nothing), the name and the directories of the project, and the hand-over of the files. The command validates the owners the child names (above) and does the hand-over itself, as root, for that one project. When the child fails, or is killed, the command asks the engines of the host to undeploy the project and removes the directories it made.

**No engine is given the archive of a save file.** A save file can be written by a student, and the fork's `restore_lab` trusts its archive: when `save_mode` is not `diff` it loads every member of `images/` into the image store of the host, under the names the images have in it (a name of the site would from then on name the image of the file, for every project of the host), and it copies the members of `lab/` into the files of the lab. So the restore reads `kathara.tar` with SRE's own reader, right after the extraction and before the new project has a name (`save_format.read_archive()`): the file is opened without following a link and must be one regular file and a plain tar (a compressed one is not looked into), of at most `MAX_MEMBERS` members, each name once; `manifest.json` and the diff of a machine are plain files (a sparse member, which tells a size of its own, is none), the manifest of at most `MAX_MANIFEST_SIZE` bytes; a machine is named once, with an image name of the characters of one and deletions that are normalised paths. Anything else is `not a valid save file: …`.

- An archive of whole images (any `save_mode` but `diff`) is refused in user mode and, for a privileged caller, without `--full-images`; with the option it goes to the engine as it is.
- Once the `NetScheme` exists (`get_images()`), the machines the lab does not have are dropped, and in user mode each of the others must name an image of the repository of the lab's (`save_format.repository_of()`: the name as Docker spells it without tag nor digest): the version is the file's, the repository is not. A refusal there undoes the directories of the new project.
- The engine is then given `machines.checked.tar`, written in the temporary directory by `save_format.write_checked()`, and `kathara.tar` is removed: a manifest made from the checked values alone (name, `original_image`, `deletions`; `meta.image` is `kathara_save_<hash of the new project>:<machine>`, the name the fork itself gives the image it may build, never a name of the file, because a fork of before 2026-11-23 builds under it), then the diff of each of those machines copied as it is. No other member, no other key.

On a host where root is given up before the code of a lab, all of this is done by the lab part, which is also where the engine runs.

**A save restores on any host, with either engine.** The saved files of a machine are copied into its container, not baked into an image: they stay in its writable layer, so the next `sre save` of the restored project is again the whole difference with the image of the lab, and its file restores on a host that never saw the first one (another host of a web pool, or this one after its images were cleaned). A file of the image the student *deleted* cannot be copied: only for a machine that has some, `restore_lab` builds `kathara_save_<hash of the restored project>:<machine>`, the image of the lab without those files, labelled with the image it stands for and the list of the deletions (the next save reads both from the labels). These images are removed when the project is undeployed (`sre stop`, a failed restore; `wipe.remove_lab_leftovers` asks again when a container the undeploy could not see was still using one). Kathara's temporary files (the diffs of the machines) go to the `save-*` / `restore-*` directory of `params.save_tmp_dir`, not to `/tmp`. Limits: a project restored from a `--full-images` file, or restored by a Kathara older than this, still names a local image when it is saved again (a save a privileged caller alone restores: that image is not one of the repository of the lab's); the owner and mode of a directory the student created are not saved (only the changed files are, their directories come back `root`, `0755`).
