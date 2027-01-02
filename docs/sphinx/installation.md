# Installation and Setup

SRE runs on Linux. The first step is the same for every set-up: `scripts/install.sh` (or the Debian packages) on every host that runs labs, whether it is a workstation where students sit, a pool host of the web portal, or both. The web portal comes on top of it, at once or later ([The web portal](#the-web-portal) below). A machine that only serves the portal needs none of the prerequisites below but a Python 3.11 or later.

## Prerequisites

- A Linux host. `scripts/install.sh` knows how to `apt-get install` missing packages on Debian and Ubuntu; 
on anything else you must install the prerequisites yourself.
- **Root** access. The installer refuses to start unless `EUID == 0` (run with `sudo`).
- One **container engine** or several, asked first by the installer:
  - *Podman* (the default): no Docker at all. The machines are rootless containers of the `sre` user, and nothing of a lab runs as root; the host needs systemd (see [Podman engine](#podman-engine-rootless-containers)).
  - *Kathara*: the **Docker daemon running**, with `/var/run/docker.sock` present. The installer reads the socket's GID and grants the `sre` user access to it; if the socket is missing it aborts with a hint to start the daemon.
  - *kathara-kvm*: no Docker on the host either. Kathara and Docker run inside a KVM virtual machine of the host, which needs systemd and processors with hardware virtualization (see [kathara-kvm engine](#kathara-kvm-engine-docker-in-a-virtual-machine)).

  Podman runs every lab that comes with SRE. Kathara is for a site whose labs run on Docker, and kathara-kvm, beside Podman, for labs of your own that Podman cannot run.
- **Python 3.13**. On Ubuntu < 24.04 you may need the `deadsnakes` PPA; on Debian < 13 you need to upgrade or build it from source. The installer will offer to `apt-get install python3.13` on Debian-likes.
- **AppArmor** (on by default on Debian and Ubuntu) needs no action. With Podman, the setup of the host does what there is to do (*AppArmor* in [Podman engine](#podman-engine-rootless-containers)). With Docker, the Kathara fork runs the non-privileged machines with the Docker option `apparmor=unconfined`, because Docker's `docker-default` profile denies the remount of `/proc/sys` and every write under `/proc/sys/net/` (the `initial` state of a lab could not reset `ip_forward`, and the students could not set it either; Docker runs the privileged machines unconfined by itself). With a stock Kathara, boot the host with `apparmor=0` on the kernel command line instead.

These tools must already be on `PATH` (always present on a POSIX system): `sed grep stat getent useradd groupadd usermod install`.

These tools are auto-installed via `apt-get` on Debian-likes if missing: 
- for the Podman engine: `podman`, `uidmap`, `vdeplug`, `passt`, `catatonit`, `dbus-user-session`, and `cmake` and `curl` to build its switch
- for the Kathara engine: `docker` (any variety)
- for the kathara-kvm engine: `qemu-system-x86`, `virtiofsd`, `passt`, `uidmap`, `e2fsprogs`, and `dosfstools` and `curl` to build the image of its virtual machine
`asciinema`
`make gcc`
`graphviz`
`python3.13`

On other distributions install them with your package manager before running the installer.

## Deployment layout

SRE's runtime root defaults to `/opt/sre`, but the installer makes it configurable. Clone the repo (`git clone https://github.com/sysreseval/sysreseval /opt/sre`) or untar the release into `/opt/sre` — or into any other location you prefer.

`scripts/install.sh` detects where it is being run from and offers that path as the default — `/opt/sre` when run from `/opt/sre/scripts/`, 
otherwise the parent of the script directory. The chosen value is patched into `src/SRE/params.py` (`main_sre_dir`) and substituted for `/opt/sre` in the sudoers rule, 
the `.desktop` file, and the `sre-preload-images.service` unit at install time. 

The installer is **interactive** — it asks roughly ten configuration questions, then creates the `sre` user, installs a sudoers file, and runs the build — and is meant to be run **once per build**, not once per student workstation. The trick to scaling from a single interactive run to a classroom of student machines is to share the resulting runtime tree (and replay a small per-host setup on each workstation). The rest of this document uses `/opt/sre` as the canonical example path; substitute your `main_sre_dir` wherever it appears if you chose something else.

Two common topologies:

**Single read-only NFS export (recommended for classrooms).** Clone the repo on a build server inside the directory you intend to export, run `sudo ./scripts/install.sh` 
there once, then export the directory read-only and mount it as `/opt/sre` on every student workstation. Updates take effect everywhere as soon as the export is refreshed, 
and students cannot tamper with the binaries or with the project files. The shell wrappers in `sbin/` and `bin/` don't write to their own tree,
and all runtime state lives elsewhere — `/var/lib/sre` (`sre_pub_dir`) and `/home/sre` (`sre_user_public_dir`) stay on the local workstation — so a read-only mount works.

**Build once, replicate per workstation.** Run the installer once on a reference machine cloned at `/opt/sre`, then `rsync` (or image-clone) the resulting `/opt/sre` tree to every workstation. Running `install.sh` interactively on each machine is impractical for more than a handful of hosts.

**Either way, each student workstation still needs a few per-host bits that aren't part of the `/opt/sre` tree**:

- the `sre` system user/group, with the UID/GID baked into `params.py` at build time
- `/etc/sudoers.d/sre`
- the setup of its container engine: `make podman-setup`, run as root from the tree, for Podman (the two programs it uses, `make vde-switch` and `make sre-cable`, are built once in the tree); membership of `sre` in the local `docker` group for Kathara
- a copy of `scripts/etc/sre_bash_completion` into `/etc/bash_completion.d/sre`
- a copy of `scripts/etc/sysreseval.desktop` into `/usr/share/applications/`
- raised inotify limits (`scripts/etc/sre-inotify.conf` into `/etc/sysctl.d/`, then `sysctl --system`)
- the other post-install steps (see [Post-install steps](#post-install-steps))
- for the NFS topology, the mount itself

Script these from the relevant sections of `scripts/install.sh` if you have many machines.

The `/opt/sre` tree must contain `lab/`, `lib/`, `graphics/`, `translations/`, `locale/`, `bin/`, `sbin/`, `src/`, `venv/`. Lab authors also browse `src/` while writing `srelab.py` files. See [Runtime & Internals](internals.md) for the expected layout.

If you'd rather build in a separate working checkout (CI runner, personal dev tree) and move the result over afterwards, `rsync` or bind-mount the built tree into `/opt/sre` once `make install` has finished, then continue with the [Post-install steps](#post-install-steps).

## Debian package

On Debian 13 (trixie) and 14 (forky) SRE can be installed from Debian packages instead of a checkout: `python3-kathara` (the SRE fork of Kathara as a Python library), `sysreseval`, `sysreseval-podman` (the Podman engine, which a plain installation brings) and `sysreseval-doc`, the web portal's `sysreseval-web` and `sysreseval-agent` (see [Debian packages of the web site](#debian-packages-of-the-web-site)), plus `python3-fs` on forky (rebuilt from the trixie source package, since forky dropped it). Every other dependency is a Debian package. The packages are served by the apt repository of the project on GitHub Pages (signed; `<dist>` is `trixie` or `forky`):

```bash
sudo curl -fsSL -o /usr/share/keyrings/sysreseval-archive-keyring.gpg https://sysreseval.github.io/sysreseval/apt/sysreseval-archive-keyring.gpg
sudo curl -fsSL -o /etc/apt/sources.list.d/sysreseval.sources https://sysreseval.github.io/sysreseval/apt/sysreseval-<dist>.sources
sudo apt update && sudo apt install sysreseval
```

The same `.deb` files are attached to each [GitHub release](https://github.com/sysreseval/sysreseval/releases): `apt install ./sysreseval_*.deb ./sysreseval-podman_*.deb` installs them with their dependencies without the repository (with Docker: `./sysreseval_*.deb ./python3-kathara_*.deb docker.io docker-cli python3-docker`).

**The engine is Podman.** On a host without Docker, `apt install sysreseval` brings the package `sysreseval-podman`: `podman` and what the engine needs, the switch of its networks, and the setup of the host, run when the package is installed (`sysreseval-podman-setup`; see [Podman engine](#podman-engine-rootless-containers)). No Docker package comes with it, and nothing is to be set: Podman is the engine of every host that has this package, unless `container_engine` in `/etc/sysreseval/params.py` names another one.

**With Docker.** In `sysreseval`, Docker, its command, `python3-docker` and `python3-kathara` are each an alternative to `sysreseval-podman`. For a new host whose labs run on Docker, name the four:

```bash
sudo apt install sysreseval docker.io docker-cli python3-docker python3-kathara
```

(or Docker's own packages, `docker-ce` and `docker-ce-cli`, in place of the first two: with the `docker.io` of Debian 13 the cables between the machines of a lab are hubs, see [Docker 28 or later for the cables](#docker-28-or-later-for-the-cables)). A host without `sysreseval-podman` uses Kathara, so a host installed with Docker before Podman was the default stays as it is through its upgrades. To move such a host to Podman, stop its projects, which run on Docker (`sudo sre wipe`), then `sudo apt install sysreseval-podman`. To have that package on a host and keep Docker its engine, set `container_engine = "kathara"` in `/etc/sysreseval/params.py` first.

The package follows the FHS instead of the `/opt/sre` tree:

| Path | Content |
|---|---|
| `/usr/sbin/sre`, `/usr/bin/sysreseval`, `/usr/bin/sre-wrapper` | the CLI, the GUI, the wrapper (`sudo /usr/sbin/sre --user`) |
| `/usr/bin/strip-instructor`, `/usr/bin/pin-question-hashes`, `/usr/bin/*-sre-translations` | the lab-authoring tools |
| `/usr/sbin/sysreseval-network-plugin` | `make network-plugin` of a checkout (`scripts/network-plugin.sh`) |
| `/usr/sbin/sysreseval-podman-setup`, `/usr/sbin/sre-podman`, `/usr/lib/sysreseval/bin/sre-vde-switch`, `/usr/lib/sysreseval/bin/sre-cable`, `/usr/lib/sysctl.d/60-sysreseval-podman.conf` | package `sysreseval-podman`: `make podman-setup`, `sbin/sre-podman` (podman on the store of the engine, for root), `make vde-switch` and `make sre-cable` of a checkout, the key quota of the machines running systemd |
| `/usr/lib/sysreseval/` | the Python code (`src/`), `lib/` readable by the `sre` user only |
| `/usr/share/sysreseval/lab/sre/` | the labs of the project, linked as `/var/lib/sre/lab/sre` |
| `/var/lib/sre/` | projects, archives, `exam.json`, `home/` (the directories shared with the machines), `lab/` (the site's own labs next to the `sre` link) |
| `/var/lib/sre-agent/` | package `sysreseval-agent`: the state files of the web agent (root's alone, made by its unit) |
| `/var/lib/sre-web/` | package `sysreseval-web`: the state file of the pool of the portal (the user `sre-web`'s) |
| `/etc/sysreseval/params.py` | the site parameters (a conffile) |
| `/etc/sysreseval/web.toml`, `/etc/sysreseval/agent.toml` | packages `sysreseval-web` / `sysreseval-agent`: the configuration of the portal and of the agent, written by hand (examples in `/usr/share/doc/sysreseval-*/examples/`) |
| `/etc/sudoers.d/sysreseval`, `/usr/lib/sysctl.d/60-sysreseval.conf`, the `.desktop` file, the bash completion, `sysreseval-preload-images.service` (disabled) | the per-host bits of the list above |

`params.py` is not edited on a packaged host: `/etc/sysreseval/params.py` (Python syntax) sets the site's values of any parameter (`admin_gids`, `terminal_cmd_prefix`, `allow_privileged_machines`, `archive_dirs`, `sre_user_public_dir`...). It is executed after the base parameters and before the derived ones, so a changed `sre_pub_dir` moves the projects, archives and labs with it. The `sre` system user is created with a dynamic uid unless it exists already (create it beforehand with a fixed uid when `/var/lib/sre` or the archives are shared over NFS); its uid, gid and the `docker` gid are read from the accounts at run time. `sre update` is disabled on a packaged host (apt updates it), `apt purge` keeps `/var/lib/sre` and the user. On a host whose engine is Kathara, `sysreseval-network-plugin` has to be run once for the labs with switch types. The X server must accept TCP connections (post-install steps 2 below).

**Releasing.** `scripts/release.sh 0.13.2` (or `make release VERSION=0.13.2`) asks to confirm the version and the uncommitted leftovers, asks for release notes (one item per line; `-m` / `--notes-file` give them, `--yes` skips the questions), sets `sre_version` in `params.py`, adds the `0.13.2-1` entry to `debian/changelog` with the notes as its bullets, runs the unit tests, commits `Release 0.13.2` (notes in the body), tags `0.13.2`, pushes, creates the GitHub release with the notes followed by the generated list of commits, then waits for the two workflows: `release.yml` builds the trixie and forky packages and attaches them to the release, `pages.yml` deploys GitHub Pages with the documentation of `docs/` and the apt repository rebuilt by `scripts/apt-repo.sh` from the packages of every release (nothing binary is kept in git). Once per repository, `scripts/release.sh --setup` generates the signing key of the repository (with `gpg`, in your keyring), stores it as the secret `APT_SIGNING_KEY` and switches GitHub Pages to the Actions deployment.

**Building the packages by hand.** `scripts/build-deb.sh --dist trixie --ref 0.12.0 --test-install` builds the packages of the release tagged `0.12.0` in a `debian:trixie` container (Docker on the build host, which may be a Mac or a CI runner), checks them with lintian and installs them in three fresh containers. The first is a Docker host: the packages of Docker named with those of SRE, Kathara as the engine with nothing set, then `sre` exercised (`sre list` through the link, `sre check` of a shipped lab, a student running `sre-wrapper`, the purge). The second is a host without Docker (`sysreseval-podman` and no Docker nor Kathara package: the switch program, `sre list` and `sre check`, the one-line error when `params.py` asks for Kathara). The third installs `sysreseval` alone from a local apt repository of the packages, as on a new host, and checks that Podman comes with it and no Docker. The switch is compiled during the package build from the archive of vde-2 the script downloads on the build host and puts in the sources (a package build has no network). `--local` packages the working tree instead (`make deb DIST=forky`); `--arch arm64` builds for that architecture; the result is in `build/deb/<dist>/`. The packaging lives in `debian/` (sysreseval), `packaging/kathara/` (the overlay applied to the fork tarball at the commit of `pin.sh`) and `packaging/python-fs/` (the forky rebuild). `debian/rules` sets `install_layout = "fhs"` and the version in the installed `params.py`; the unit tests of the repository run during the build unless `DEB_BUILD_OPTIONS=nocheck` (`--no-check`). The GitHub workflow `.github/workflows/release.yml` runs the script for trixie and forky on every tag and attaches the `.deb` files to the release.

## Updating

`sudo sre update` refreshes an installed tree from the GitHub repository: the latest release by default, `--main` for the head of `main`, `--check` to only see whether a newer version exists. It downloads the sources, merges `src/SRE/params.py` with the site's settings (customised parameters are kept; the questions concern only the parameters both customised here and changed upstream), replaces the files, keeps the site's own labs (everything in `lab/` but `lab/sre/`) and extra `lib/` files, rebuilds `bin/sre-wrapper`, keeps `bin/sre-vde-switch` and `bin/sre-cable` (the switch and the cable of the Podman engine, built on the host; the update says when one of them has to be built again, with `make vde-switch FORCE=1` or `make sre-cable`) and records the installed commit in `<main_sre_dir>/.sre-update.json`. See the [CLI reference](cli.md) for the details.

Before it replaces anything it runs `sre wipe`: run it outside class hours, every running project is stopped. It must run on the host that owns the tree: the NFS server in the read-only export topology (a host that can run no project skips the wipe, and `sre wipe` has to be run on the client hosts: a host without Docker daemon, or, where the engine is Podman, a host the setup script never prepared), and every workstation of the "replicate per workstation" topology. The per-host bits listed above are not touched; when the templates of `scripts/etc/` changed, the update says so and they have to be reinstalled by hand. The venv is rebuilt only with `--venv` (or `make venv` afterwards; the update says when the recipe changed). To go back to the previous version: `sudo sre update --ref <previous commit>`, printed at the end of each update. The sample labs of `lab/sre/` are reinstalled in full at every update. `lab/` and `lib/` belong to the `sre` user, so the update follows no symbolic link there, `lab` and `lib` themselves included: one found where the new version has a directory makes it stop before anything is stopped or replaced, and names it.

**The engine of a site that never chose one.** Up to 0.29.1 `params.py` said `container_engine = "kathara"`; it now says `None`, which leaves the engine to each host: Podman, or Kathara on a host that has Docker and was never prepared for Podman (the rule is in [Podman engine](#podman-engine-rootless-containers)). An update replaces a line the site never touched, so after it:

- a host that runs Docker alone goes on with Kathara, and `sre status` says so (`container_engine is not set: kathara, …`);
- a host where `make podman-setup` was run, as a second engine for instance, has Podman as its default engine. To keep Kathara there, set the line back to `container_engine = "kathara"` after the update, or name the host in `container_engine_by_host` before it;
- a site that had written another engine than `"kathara"` keeps it;
- a tree installed from an archive and never updated does not know which lines the site changed: its first update keeps this one, as the others that differ, and says so (`kept     container_engine = 'kathara'  (new value: None)`). Its hosts go on with Kathara.

To move a Docker host to Podman later: `sudo sre wipe`, then `sudo make vde-switch sre-cable podman-setup` in the tree. With `container_engine = None`, preparing the host for Podman is what changes its engine, so the script refuses to start while projects run on Docker there. Where the line names `"kathara"`, write `None` or `"podman"` in its place first, once the projects are stopped.

## Running the installer

```bash
sudo ./scripts/install.sh
```

The script is interactive. It asks, in order:

| Prompt | Default | Purpose |
|--------|---------|---------|
| engines to install | `podman` (or the engines the host has already) | One engine or several, named on one line (`podman kathara-kvm`; commas and `+` separate them too). `podman`: rootless Podman containers of the `sre` user, on a host that needs no Docker. `kathara`: Docker containers wired by Kathara. `kathara-kvm`: Kathara and Docker inside a KVM virtual machine of the host. Asked first: the packages checked and installed depend on it. |
| default engine | the default engine `params.py` has when it is among those chosen, else the first one named | Asked only when several engines were named: the engine that runs a lab accepting several of them (see *Both engines on one host* in [Podman engine](#podman-engine-rootless-containers)). |
| `main_sre_dir` | `/opt/sre` if the script is at `/opt/sre/scripts/`, otherwise the script's parent directory | Runtime root for SRE binaries, libs, labs, graphics, translations, locale. Substituted for `/opt/sre` in the sudoers rule, `.desktop` file, and systemd unit at install time. |
| `sre` UID | `1100` | UID of the system user that owns running labs. |
| `sre` GID | `1100` | GID of the matching group. |
| `sre_pub_dir` | `/var/lib/sre` | Public state: running projects, archives, `exam.json`. |
| `sre_user_public_dir` | `/home/sre` | Per-lab shared `/home/sre/{running_lab}` mounts. |
| `allow_privileged_machines` | `y` | Whether `srelab.py` files may declare privileged containers. |
| `execute_commands_on_host` | `shell` | `shell`, `split`, or `False` — controls how lab `host_cmd()` calls are executed. |
| extra authorized src dirs | `/home` | Extra directories (beyond `main_sre_dir + '/lab'`, which is always included) from which `srelab.py` files may be loaded. Type `-` for none to restrict loading to the lab directory only. |
| Admin UIDs / GIDs | _(none)_ | Extra UIDs/GIDs that SRE treats as administrators. |

The engines answered are written in `params.py`, the default one in `container_engine`: a host set up by the installer never depends on the rule of [Podman engine](#podman-engine-rootless-containers) for a host without a choice.

With Kathara among the engines the Docker socket GID is detected automatically (no prompt), and the `sre` user is made a member of the `docker` group. Without it there is no socket to read: `docker_gid` is set to the group of the `sre` user, which is not added to `docker` (the `sre` commands work with the own group of the account on a host none of whose engines needs root, see *Root only at entry* below). With kathara-kvm on a host whose processors have no hardware virtualization the installer says so and asks whether to go on: a tree may be built on one host for others.

After you confirm the summary, the installer:

1. Saves a backup of `params.py` to `params.py.bak.<YYYYmmdd-HHMMSS>`.
2. Patches the answers into `src/SRE/params.py` (single-line `key = value` substitutions, each verified after the edit). The engines go to `container_engine` (the default one) and, when there are several, to `container_engines_allowed`; the per-host parameters (`container_engine_by_host`, `container_engines_allowed_by_host`) are not touched, and the installer says so when they name hosts: their entries win there.
3. Runs `make remove-debug-mode` if `debug_mode = True` is currently set — `make install` refuses to build while debug mode is on.
4. Creates the `sre` system group and user (`nologin` shell, home `/home/sre`) if they don't already exist. If a user/group with the requested name exists with a different UID/GID, it is **kept as-is** rather than overwritten — the installer warns and continues. The two directories `sre_pub_dir` and `sre_user_public_dir` are created when missing and given to `sre`; what they hold is left as it is, so the script can be run again on a host in use (the projects keep their owners, and the files of the store of the Podman engine their subordinate ids).
5. Adds `sre` to the Docker group resolved from the socket GID (only with Kathara among the engines).
6. Installs `/etc/sudoers.d/sre` (**required** — the `sysreseval` GUI shells out to `sudo /opt/sre/sbin/sre --user` via `sre-wrapper`, so labs cannot start without this rule), validated by `visudo -c` before being kept. The rule it installs is:
   ```
   Defaults!/opt/sre/sbin/sre env_keep += "USER_USERNAME SRE_XAUTH_COOKIE"
   ALL  ALL= NOPASSWD: /opt/sre/sbin/sre --user *
   ```
   The rule grants passwordless access to every user on the host, not a specific group — `sre-wrapper` is the only entry point and it always passes `--user` with the caller's real login, so widening the sudoers scope doesn't lower the security envelope. `sre` enforces this itself: a `--user` call is accepted only when sudo ran `sre` directly (`SUDO_COMMAND`) and the compiled `sre-wrapper` binary is an ancestor of the process (`/proc/<pid>/exe`), so the C binary built by `make sre-wrapper` is required and a script cannot stand in for it. Restrict it to a specific group (e.g. `%etudiant`) if your site policy requires it.
7. Optionally installs `scripts/etc/sysreseval.desktop` to `/usr/share/applications/` so the GUI appears in the desktop application menu.
8. Optionally installs `scripts/etc/sre_bash_completion` to `/etc/bash_completion.d/sre` so the `sre` CLI gets bash completion system-wide.
9. Optionally installs the `sre-preload-images.service` systemd unit (oneshot, requires `opt-sre.mount`; not enabled by default — enable with `systemctl enable --now sre-preload-images.service` once `/opt/sre` is mounted), then the `sre-wipe-at-shutdown.service` unit (`sre wipe` when the machine halts; not enabled by default either — see [Stopping the projects when the machine halts](#6-stopping-the-projects-when-the-machine-halts)).
10. Optionally installs `scripts/etc/sre-inotify.conf` to `/etc/sysctl.d/60-sre-inotify.conf` and runs `sysctl --system`, raising the kernel inotify limits that privileged labs (systemd PID 1 in each container) would otherwise exhaust.
11. Runs `make venv` then `make install` (which is `check-debug-mode` + `sre-wrapper` + `wrappers`), then, for each engine asked for: offers `make network-plugin` (Kathara; the installer warns when the Docker of the host is too old for the cables, and already before it installs the `docker.io` of a distribution that has such a one, see [Docker 28 or later for the cables](#docker-28-or-later-for-the-cables)); runs `make vde-switch`, `make sre-cable` and `make podman-setup` (Podman: the switch and the cable of the networks, then the host itself, see [Podman engine](#podman-engine-rootless-containers)); runs `make kvm-setup` and offers `make kvm-image` (kathara-kvm: the host, then the image of the virtual machine, which needs the Internet and a few minutes and can be copied from a host that has it instead, see [kathara-kvm engine](#kathara-kvm-engine-docker-in-a-virtual-machine)). A step that fails is reported with the command to run again, and the installer goes on; each may be run again later.
12. Optionally creates symlinks in `/usr/local/bin/` and `/usr/local/sbin/` pointing to each executable under `main_sre_dir/bin/` and `main_sre_dir/sbin/`, so `sre`, `sysreseval`, and `sre-wrapper` can be launched without their full path. Existing non-symlink files at the same paths are left untouched (with a warning).
13. Last, on a host with systemd, offers to set the web site up on this host (default: no): it runs `scripts/install-web.sh`, the guided set-up of the portal, its reverse proxy, the certificates and, as answered, an LDAP sign-in, a MariaDB database and the agent of this host (see [Guided set-up](#guided-set-up-scriptsinstall-websh) in *The web portal* below). That script can be run later, and on a machine that only serves the site, where this installer is not needed; when it does not finish, this installer only warns and gives the command to run again.

## Install manually

If you prefer to skip `scripts/install.sh` (e.g. on a non-Debian distribution, or to integrate with your own configuration management), perform the same steps by hand from a checkout of the repo:

1. **Create the `sre` system group and user.** Pick a UID/GID (the installer defaults to `1100`). The user needs a real home for shared `/home/sre/{running_lab}` mounts but no shell login:
   ```bash
   groupadd --system --gid 1100 sre
   useradd --system --uid 1100 --gid 1100 --home-dir /home/sre --shell /usr/sbin/nologin sre
   install -d -o sre -g sre -m 0755 /home/sre
   ```

2. **(Kathara engine only) Add `sre` to the Docker group** so it can talk to `/var/run/docker.sock`. With Podman, skip this step: the account must not reach Docker.
   ```bash
   usermod -aG "$(stat -c %G /var/run/docker.sock)" sre
   ```

3. **Edit `src/SRE/params.py`** to match your site. At minimum review:
   - `main_sre_dir` — runtime root for SRE binaries, libs, labs, graphics, translations, locale (default `/opt/sre`). If you change this, also rewrite the literal `/opt/sre` in the sudoers rule, `.desktop` file, and `sre-preload-images.service` snippets below.
   - `sre_uid`, `sre_gid` — must match the user/group created above.
   - `container_engine` — `"podman"` or `"kathara"`; `None`, its value in the sources, leaves it to the host (see [Podman engine](#podman-engine-rootless-containers)).
   - `docker_gid` — with Kathara, the GID of the group owning `/var/run/docker.sock`; without it, the one of the `sre` group.
   - `sre_pub_dir` — public state directory (default `/var/lib/sre`).
   - `sre_user_public_dir` — per-lab shared directory (default `/home/sre`).
   - `allow_privileged_machines` — whether `srelab.py` files may declare privileged containers.
   - `execute_commands_on_host` — `'shell'`, `'split'`, or `False`.
   - `authorized_src_dir` — list of directories from which `srelab.py` files may be loaded. Must include `main_sre_dir + '/lab'`; defaults to also including `/home`.
   - `admin_uids`, `admin_gids` — extra UIDs/GIDs treated as administrators.
   - `terminal_cmd_prefix`, `terminal_title_opt` — the external terminal emulator the GUI launches to open machine connections (default `mate-terminal`). Check which terminals are installed and uncomment the matching pair shown in `params.py`:
     ```bash
     command -v mate-terminal gnome-terminal xfce4-terminal xterm terminator
     ```
   - `debug_mode` — **must be `False`** before building (`make wrappers` refuses otherwise). Use `make remove-debug-mode` if needed.

4. **Install the sudoers rule** — required for `sysreseval` to start labs (the GUI invokes `sudo /opt/sre/sbin/sre --user` through `sre-wrapper`). The rule allows every user on the host to invoke the wrapper without a password; restrict the first column to a specific group (e.g. `%etudiant`) if your site policy requires it. Then validate before keeping the file:
   ```
   Defaults!/opt/sre/sbin/sre env_keep += "USER_USERNAME SRE_XAUTH_COOKIE"
   ALL  ALL= NOPASSWD: /opt/sre/sbin/sre --user *
   ```
   ```bash
   visudo -cf /etc/sudoers.d/sre && chmod 0440 /etc/sudoers.d/sre
   ```

5. **(Optional) Install the desktop entry** so the GUI appears in the desktop application menu:
   ```bash
   install -m 0644 -o root -g root scripts/etc/sysreseval.desktop /usr/share/applications/sysreseval.desktop
   ```

6. **(Optional) Install the image pre-pull systemd unit** from `scripts/etc/sre-preload-images.service` into `/etc/systemd/system/`. It requires `opt-sre.mount` and is not enabled by default — see [Pre-loading Docker images](#5-pre-loading-docker-images) below. The unit `scripts/etc/sre-wipe-at-shutdown.service` is installed the same way — see [Stopping the projects when the machine halts](#6-stopping-the-projects-when-the-machine-halts).

7. **(Recommended) Raise the kernel inotify limits.** Privileged labs run `/sbin/init` (systemd PID 1) inside each container, and systemd reserves inotify watches per cgroup. Debian defaults (`max_user_instances = 128`) are quickly exhausted once two privileged labs run side by side, after which systemd in any new container exits at startup with `Failed to create control group inotify object: Too many open files`. Drop in the file shipped under `scripts/etc/` and apply it:
   ```bash
   install -m 0644 scripts/etc/sre-inotify.conf /etc/sysctl.d/60-sre-inotify.conf
   sysctl --system
   ```

8. **(Optional) Install bash completion** for the `sre` CLI. The script under `scripts/etc/sre_bash_completion` completes subcommands, running lab names (read from `/var/lib/sre/projects/`), available labs (via `sre list`), and option arguments. 
Install it system-wide:
   ```bash
   cp scripts/etc/sre_bash_completion /etc/bash_completion.d/sre
   ```
   Or source it per-user from `~/.bashrc`:
   ```bash
   . /path/to/sre_bash_completion
   ```

9. **Build the venv and the binaries:**
   ```bash
   make venv      # creates venv/ with Python 3.13 deps — see Dependencies below
   make install   # check-debug-mode + sre-wrapper + wrappers
   ```

10. **Prepare the container engine.** For Podman, as root, after installing the packages of the engine:
    ```bash
    apt install podman uidmap vdeplug passt catatonit dbus-user-session cmake curl
    make vde-switch sre-cable    # the switch and the cable of the networks, once for the tree
    make podman-setup            # the host itself, on each host
    ```
    See [Podman engine](#podman-engine-rootless-containers). For Kathara, and for labs with switches or cables only, install the network plugin with the switch types: `make network-plugin` — see [Network plugin for the switch types](#network-plugin-for-the-switch-types). Labs whose networks are all hubs do not need it; without it a lab with a switch does not start, and the cables of a lab are hubs. The cables also need a recent Docker, see [Docker 28 or later for the cables](#docker-28-or-later-for-the-cables).

You can also run the CLI and GUI directly from source against the venv:

```bash
source venv/bin/activate
python3 -W ignore src/sre.py <command>     # CLI
python3 src/sysreseval.py                  # GUI
```

Most `sre` subcommands need root and a host prepared for its container engine, but the pure-Python paths (e.g. `sre cat`, `sre sheet`, `sre outline`) work from a venv as a regular user against pre-existing archive files.

## Post-install steps

Once the installer has built the binaries, finish the deployment:

### 1. Deploy and verify

1. Make sure the built tree is reachable at `/opt/sre` on every workstation that will run labs. If you ran the installer from `/opt/sre` directly (per [Deployment layout](#deployment-layout)) this is already done; otherwise copy/bind-mount the built tree into place, or expose it via the read-only NFS export and mount it as `/opt/sre` on each workstation.
2. Check the container engine of the host:
   ```bash
   sudo sre status
   ```
   Its second line names the engines of the host, the default one first, with `not set up` beside one that is not ready (`container engines: podman (default)`). On a host whose engine is Kathara, check too that the `sre` user reaches Docker: `sudo -u sre docker ps`.

   The images of the labs are pulled from Docker Hub on first lab start; no local image build is required.
3. Make sure `/opt/sre/bin` and `/opt/sre/sbin` are reachable on `PATH` so that `sysreseval`, `sre-wrapper`, and `sre` can be launched without their full path. The installer offers to create the symlinks under `/usr/local/bin` and `/usr/local/sbin` for you; if you skipped that prompt (or installed by hand), either add the two directories to the system-wide `PATH` (e.g. via `/etc/profile.d/sre.sh`), or create the symlinks manually:
   ```bash
   ln -s /opt/sre/bin/*  /usr/local/bin/
   ln -s /opt/sre/sbin/* /usr/local/sbin/
   ```

(Optional) Tune `src/SRE/params.py` further — see [Runtime & Internals](internals.md).

### 2. Enable X11 access for lab virtual machines

Labs run graphical (X11) applications inside their containers and those apps display on the host's X server
(if the parameter `x11_host` is set to `True` in a virtual machine configuration).
For this to work the host's X server must accept TCP connections on **port 6000** (display `:0`). Modern X servers start with `-nolisten tcp`, so TCP is disabled by default and must be turned on explicitly. Access to individual labs is then authorized per project via an xauth cookie (`SRE_XAUTH_COOKIE` / `sre start --xauth-file`), so no `xhost` tweaks are needed — only the TCP listener.

How to enable TCP listening depends on your display manager. Two common cases:

- **GDM** — in `/etc/gdm3/custom.conf`:
  ```ini
  [security]
  DisallowTCP=false
  ```
- **LightDM** — in `/etc/lightdm/lightdm.conf` under `[Seat:*]`:
  ```ini
  xserver-allow-tcp=true
  ```

Restart the display manager (or log out and back in) for the change to take effect, then verify:
```bash
ss -ltn | grep 6000
```
You should see the X server listening on `0.0.0.0:6000` (and/or `[::]:6000`). `scripts/install.sh` runs this same check at the end and warns if no X server is listening on port 6000.

### 3. Restricting student access to Docker

This concerns the hosts that have a Docker daemon. On a host without Docker there is nothing to do: the containers of the Podman engine are those of the `sre` account, which no student can use.

For an exam to be meaningful, students must not be able to talk to Docker directly — otherwise a `docker exec -it ...` from a regular shell would let them connect to a forbidden container and bypass the lab's restrictions.

The recommended setup:

1. Remove students from the `docker` group entirely. Only the administrator accounts should be members, and `sre` where the engine is Kathara.
2. Create a separate `docker-access` group and add the student accounts to it.
3. Toggle that group's access to `/var/run/docker.sock` with the two helpers shipped under `scripts/`:
   - `scripts/docker-allowed` grants `rw` on the socket to `docker-access` (run before non-exam sessions).
   - `scripts/docker-forbidden` revokes it (run before an exam).

Both helpers use `setfacl` on the Docker socket, so the change is immediate and survives until the next call.

### 4. Sharing evaluation archives for `sre watch`

`sre watch <directory>` runs an interactive terminal dashboard that monitors evaluation archives as they appear and alerts on student inactivity or errors.
To use it during an exercise session or an exam, every workstation must drop its archives into a directory the instructor can read from one place. 
Set the `archive_dirs` attribute in `params.py` (or on some lab's `srelab.py`) so evaluations are written into the shared location in addition to the local one.

`archive_dirs` is the same for every host that shares the `params.py`. The hosts that must differ are named in `archive_dirs_by_host`, a table like the ones that give a host its engines (host name → value):

```python
archive_dirs = [sre_pub_dir + "/archives", "/home/sre-archives"]     # every host
archive_dirs_by_host = {                                             # the hosts that differ
    "s17": [sre_pub_dir + "/archives@@@day"],
    "srv1.example.org": "/srv/archives",
}
```

- A host named there uses its own list **in place of** `archive_dirs`, not in addition: repeat in its entry the directories of `archive_dirs` it must keep. The other hosts use `archive_dirs`.
- A host is looked up by the name it gives itself (`hostname`), then by that name cut at its first dot: `"s17"` names `s17.example.org`.
- In an entry, `None` is the default (`[sre_pub_dir + "/archives"]`), `[]` no directory at all, and one directory may be written without a list (in `archive_dirs` too).
- The `archive_dirs` of a lab file is added on every host, as before.
- An entry of the host that is no list of directory names ends every `sre` command there with one line that names it (`sre: archive_dirs_by_host['s17'] = 5 in params.py: a list of directories is expected`); the entries of the other hosts are not looked at.
- `sre status` shows what the host uses: `archive directories (archive_dirs_by_host['s17']): /var/lib/sre/archives (by day)`.
- An entry may end with suffixes that give its directory subdirectories (`@@@day`, `@@@daystart`, `@@@start`): the two sections below.

There are several ways to set up the shared hierarchy:

**Single NFS share, server-side watch.** Export one NFS directory, restrict read-write access to the `sre` user (e.g. `rw,no_root_squash` for the workstations, mounted only as `sre`), and run `sre watch` directly on the NFS server. This is the simplest setup and works well when the instructor's session is on the server itself.

**Per-workstation NFS shares with nightly rotation.** Export one subdirectory per student workstation, each writable only by that workstation. The script `scripts/misc/rotate-nfs-dirs.py` is meant to be invoked from `cron` (typically once a night). On each run it:

1. Renames `/home/sre-archives/current` to `/home/sre-archives/YYYY-MM-DD` (the previous day), so past-day archives are no longer reachable from any student computer.
2. Re-creates `/home/sre-archives/current/<machine>` for every workstation listed in the `MACHINES` constant.
3. Rewrites `/etc/exports.d/sre-archives.exports` so each subdirectory is exported only to the matching workstation IP.
4. `systemctl reload nfs-kernel-server`.

Edit the `MACHINES`, `BASE_DIR`, and `EXPORTS_FILE` constants at the top of the script to match your site before installing the cron job. `sre watch /home/sre-archives/current` then sees every workstation's live archives.

**Read-only cross-mount for the instructor.** In addition to either of the above, you can re-export the shared directory read-only to the instructor's workstation. The instructor can then run `sre watch` from their own machine without logging into the server.

#### One subdirectory per day

Nothing ever leaves an archive directory: it gets one file per evaluation (those the students ask for, the periodic ones of the web agent, one a minute for each project of an exam), and a directory of some hundred thousand files is slow to list, over NFS above all. An entry of `archive_dirs` that ends with `@@@day` names a directory in which each day has its own subdirectory:

```python
archive_dirs = ["/var/lib/sre/archives@@@day"]
# an evaluation of 2026-12-30 at 14:30:15 writes
#   /var/lib/sre/archives/2026-12-30/20261230143015_<project>.zst
```

- The directory is `/var/lib/sre/archives`: the suffix is not part of its name. The subdirectory of a day (`YYYY-MM-DD`, on the clock of the host that evaluates) is made by the first evaluation of that day, mode 0700 like the directory itself, whatever the umask of who ran that evaluation; an evaluation whose archive cannot be saved says so in the system log of the host (`journalctl -t sre`). An archive is always in the directory of the day its file name starts with.
- It is chosen entry by entry, in `params.py` (`/etc/sysreseval/params.py` on a packaged host) and in the `archive_dirs` of a lab file. An entry without the suffix is written as before, and a list may hold both kinds. For some hosts only, give them the entry in `archive_dirs_by_host` (above): `{"s17": ["/var/lib/sre/archives@@@day"]}`.
- The recordings of the terminals of an exam (`…__records.tar.gz`) go to the directory of the day too. The one file kept per project is looked for in the days since the project started, so a project still running after midnight keeps one recording.
- A project that is still running after midnight has its later archives in the directory of the new day. To keep all the archives of a project in the directory of the day it started, write `@@@daystart` instead (next section).
- **The files already there stay where they are** and are still read by the web agent (the Watch page, the Archives page of the portal). They may be moved by hand into the directory of the day their name starts with (`20261122143015_….zst` into `2026-11-22/`); nothing asks for it. Taking the suffix away later is another matter: the web agent then reads the directory alone, not its subdirectories, so keep the suffix on a directory that has day subdirectories.
- `sre watch <directory>` enters the subdirectories as it always did; give it the directory of a day to watch that day alone. `sre sheet`, `sre outline` and `sre re-eval` take `-r` to enter them, or the directory of a day.
- The web site needs nothing more (see [The archives of the evaluations](web-configuration.md#the-archives-of-the-evaluations)): the agent of each host reads its directories by day and lists only the days it needs, and `[archives] directory` of the portal finds a file in the directory of its day as anywhere else.

This is about the size of the directories, not about who reads them: every day stays under the directory the workstation writes in. Where the point is that a workstation no longer reaches the archives of the days before, keep the rotation above.

#### One subdirectory per project, and the day a project started

With `@@@day` the archives of a project that is still running after midnight are spread over two day directories, and nothing puts the archives of one project together. Two more suffixes choose the subdirectories of an entry, alone or combined:

| Entry of `archive_dirs` | Where the archive of an evaluation is written |
|---|---|
| `/x` | `/x/<archive>` |
| `/x@@@day` | `/x/<day of the evaluation>/<archive>` |
| `/x@@@daystart` | `/x/<day the project started>/<archive>` |
| `/x@@@start` | `/x/<project>/<archive>` |
| `/x@@@day@@@start` | `/x/<day of the evaluation>/<project>/<archive>` |
| `/x@@@daystart@@@start` | `/x/<day the project started>/<project>/<archive>` |

```python
archive_dirs = ["/var/lib/sre/archives@@@daystart@@@start"]
# the project 20261230221500@@@sre@dhcp.py@@@alice, started on 2026-12-30 at 22:15 and
# evaluated the next day at 00:40:10, writes
#   /var/lib/sre/archives/2026-12-30/20261230221500@@@sre@dhcp.py@@@alice/20261231004010_20261230221500@@@sre@dhcp.py@@@alice.zst
```

- **`@@@start`**: one subdirectory per running project, named as the project (`<start>@@@<lab>@@@<user>`, what its archives are named after), made by its first evaluation: every evaluation of the project goes there.
- **`@@@daystart`**, in place of `@@@day`: the day is the one the project **started** (the date its name begins with), not the day of the evaluation. All the evaluations of a project are then under one day, however long it runs.
- The two kinds combine, the day above the project. With `@@@day@@@start` a project still running after midnight gets a second directory, under the new day; with `@@@daystart@@@start` it has one directory for its whole life. The suffixes may be written in either order (`@@@start@@@day` is `@@@day@@@start`), and `@@@day` with `@@@daystart` is `@@@daystart`.
- Everything said of `@@@day` above holds: the suffixes are not part of the name of the directory, they are chosen entry by entry (`params.py`, `archive_dirs_by_host`, the `archive_dirs` of a lab file), the subdirectories are made with mode 0700, and the recordings of the terminals of an exam go where the archives go (one kept per project, looked for wherever the suffixes put the earlier ones).
- **The suffixes of an entry may change later.** A directory that has any of them is read by the web agent through all these levels (the directory itself, its days, the directories of projects in both), so the archives written before, flat or under other suffixes, are still found; nothing moves them. Taking every suffix away is the one change that hides them: the agent then reads the directory alone.
- `sre watch <directory>` enters every subdirectory. `sre sheet`, `sre outline` and `sre re-eval` take `-r` to enter them, or the directory of a day, or the directory of one project (all its evaluations and nothing else). `sre status` names the layout of each entry: `(by day)`, `(by start day)`, `(by project)`, `(by day and project)`, `(by start day and project)`.
- The web site needs nothing more. The agent of a host opens, for the Watch page, the directories of the projects that run on it and no other; for the Archives page of the portal it opens the days and the projects in which something was written since its last pass (it goes by the modification time of the directories: `sre` gives the day above the directory of a project the time of each archive written there). `[archives] directory` of the portal finds a file in the directory of its project from the name of the file, without ever listing those directories.

Which one to take:

- `@@@day`: the archives in the order they were written, one directory a day. The day of a file is in its name, so a day directory is complete once the day is over: the simplest to archive or purge by date.
- `@@@daystart`: the same number of directories, and a session of work that crosses midnight (an evening exam) stays in one of them. A day directory may still get files on later days, as long as a project started that day runs.
- `@@@daystart@@@start`: the same, with one directory per project in each day. The form for a directory several hosts share, or one that is kept for years.
- `@@@day@@@start`: one directory per project and per day it was evaluated on.
- `@@@start` alone: one directory per project directly in the archive directory, which then grows by one name per project and is never emptied. Fine for the directory of one host; on a large shared directory prefer a day above (at each pass for the Archives page, every 30 seconds, the agent asks the modification time of every project directory found directly in the archive directory).

Limits: the clock of the host and the one of the file server that holds a shared directory must agree to within a day (the agent compares the date in the name of an archive with the modification time of a directory, and allows one day between them).

To give the archives a directory already holds the layout of `@@@start`, set the suffix in `params.py`, restart `sre-agent` on the hosts that use the directory, then run, as root or as the owner of the directory:

```bash
/opt/sre/scripts/archives-by-project.py --dry-run /var/lib/sre/archives   # what it would move
/opt/sre/scripts/archives-by-project.py /var/lib/sre/archives             # one or several directories
/opt/sre/scripts/archives-by-project.py --days /var/lib/sre/archives      # and its days: the layout of @@@day@@@start
```

It moves the archives and the exam recordings found directly in the directory into the directory of their project, by renames only. It never overwrites a file, leaves everything else where it is, and may run while projects are evaluated; an interrupted run is finished by a second one. It is optional: the web agent finds the old archives without it. Subdirectories are entered with an option only: `--days` for those of `@@@day`, `-r` for all of them at any depth (the web agent reads the days and the projects, nothing deeper). An archive stays under the subdirectory it was in, so the days are not merged; the directory of a project is never entered, and is refused as an argument. No script makes the layouts of `@@@day` or `@@@daystart`.

#### One file for the archives of a closed project

The archives of one project are nearly the same file written again and again: a project nobody touches, evaluated every minute, writes the same few kilobytes each time, and each file takes at least one block of the disk. Nothing changes in what an evaluation writes, but once a project is closed `sbin/sre-archives` replaces its archives by **one file, its pack**, in the directory they were in:

```
20261222181027_20261222180746@@@sre@dhcp.py@@@alice.zst    an evaluation, as sre writes it
pack_20261222180746@@@sre@dhcp.py@@@alice.tzst             the pack of that project: all its evaluations
```

Measured on the 135 archives of one student's exam: 686 kB in 135 files (1.1 MB on the disk) became one file of 21 kB; on a whole exam day, the 1947 archives of 19 projects, 12.4 MB (17 MB on the disk), became 19 files and 0.4 MB, in 3 seconds. A project evaluated a few times only gains little (three evaluations: about half).

```bash
/opt/sre/sbin/sre-archives --dry-run /var/lib/sre/archives     # what it would pack
/opt/sre/sbin/sre-archives /var/lib/sre/archives               # the projects not evaluated for 7 days
/opt/sre/sbin/sre-archives --older-than 30 /var/lib/sre/archives /home/sre-archives
/opt/sre/sbin/sre-archives --check /var/lib/sre/archives       # read every pack whole, change nothing
/opt/sre/sbin/sre-archives --unpack /var/lib/sre/archives      # the archives back as files, the packs removed
```

It is meant for `cron`, with a check of the packs now and then:

```
# /etc/cron.d/sre-archives
30 3 * * *  root  /opt/sre/sbin/sre-archives -q /var/lib/sre/archives
50 3 * * 0  root  /opt/sre/sbin/sre-archives -q --check /var/lib/sre/archives
```

**Every reader of archives opens a pack**, and a packed archive keeps the path it had:

- `sre cat`, `check-eval` and `sre start -d` given `<directory>/<date>_<project>.zst` read it from the pack beside it when the file is no longer there. A file that is there is always read before a pack.
- `sre sheet`, `outline`, `re-eval` and `watch` given a directory take the archives of its packs with its files, under the same options (`-r`, `-S`, `-F`). `cat`, `check-eval`, `sheet`, `outline` and `re-eval` also take a pack as an argument: it stands for all the archives it holds (`sre cat --grades pack_….tzst` prints every evaluation of the project).
- The web site: the Watch page, the Archives page and its *Archive file…* dialog show a packed evaluation as before. The file the instructor downloads there is a regular `.zst` archive, made from the pack.

**Update first, then pack.** An `sre`, an agent or a portal older than this ignores the packs (their name is none it knows): the evaluations of a packed project are then missing from its sheets, reports and pages, without any error. Update every host that reads the directory, restart the agents and the portal, and only then run the script.

Which projects are packed, and where:

- A project whose archives **in that directory** are all at least `--older-than` days old (default 7; a fraction is accepted), by the date in their name and by the time of their file. `--older-than 0` packs every project, a running one included. The age is the only rule: nothing is asked of the agents.
- A project with a single archive is left as it is: it is one file already (with `--replace-directories` it is packed when it is alone in the directory of its project: below).
- The directory given (without suffix: the directory itself), its day subdirectories and the project subdirectories of both, that is every level a host writes with the suffixes above; `-r` enters every subdirectory at any depth (the dated directories of a file server). Links are not followed. The pack is made in the directory the archives are in, one per project and directory: a project spread over two day directories gets a pack in each.
- A project that is evaluated again after it was packed gets new files beside its pack; a later run makes a new pack with all of them. A pack is never changed in place.
- The recordings of the terminals of an exam (`…__records.tar.gz`) are not touched.

What a run does for one project, so that no evaluation is lost on the way:

1. each archive is read whole and checked to be an archive. One that cannot be read stays a file and is reported; the others are packed;
2. the pack is written to a temporary file of the directory and synchronised to the disk;
3. it is read back from the disk and each archive in it is compared with what step 1 read (size and SHA-256);
4. it takes its name (a rename), and the directory is synchronised;
5. each original is removed, only if it is still the file that was read.

A failure at any step removes the temporary file and leaves the archives as they were. A run that is killed between steps 4 and 5 leaves the pack and the files, which is harmless (the readers take the file), and the next run removes the files after comparing them with the pack. `--keep-originals` stops after step 4: a way to try the script, or to keep the files until a backup has run. A file that has the name of a packed archive and another content is never removed: the project is left as it is and reported.

Run it as root or as the owner of the directory. Root does the work as the owner of the directory given, so the packs belong to that account (mode 0600, like the archives), and a subdirectory of another account is reported and left alone. A second run on a directory another run is working on says so and does nothing there. The pack has the time of its newest archive, and the directory of a project keeps the time it had, so the web agent does not go through old projects again. The script needs the `zstandard` and `msgpack` libraries of Python (`python3-zstandard`, `python3-msgpack`); in a checkout it runs itself again with the Python of `venv/`. It is a file of the checkout (`sbin/`, so `/opt/sre/sbin` on a host installed from one): the Debian packages do not install it.

| Option | |
|---|---|
| `--older-than DAYS` | Pack the projects whose archives are all at least this old (default 7; 0: every project). |
| `-r`, `--recursive` | Every subdirectory at any depth. |
| `--keep-originals` | Leave the archives that were packed where they are. |
| `--replace-directories` | Put the pack of a project that has a directory of its own in the directory above, and remove that directory when it holds nothing else (below). Not with `--keep-originals`. |
| `--level N` | zstandard level of a pack, 1 to 22 (default 19). |
| `-n`, `--dry-run` | Tell what would be done, change nothing. |
| `-v` / `-q` | One line per pack / the errors only. |
| `--unpack` | Give the archives of the packs back as files (level 6, the time they had, never over a file with another content), each read back and compared, then remove the packs. A pack made in the directory of its project gives them back in such a directory (below). Takes directories or packs. |
| `--check` | Read every pack whole against the list it holds; change nothing. Takes directories or packs. |

It ends with status 0, with 1 when something could not be done or a pack is damaged (the reason on the error output, one line each; the rest is still done), with 2 for a wrong command line.

**The directory of a project replaced by its pack.** Where each project has a directory of its own (an entry ending with `@@@start`), a packed project leaves a directory that holds one file. With `--replace-directories` the pack goes to the directory above and the directory of the project is removed:

```
p/20261222180746@@@sre@dhcp.py@@@alice/pack_20261222180746@@@sre@dhcp.py@@@alice.tzst      without the option
p/pack_20261222180746@@@sre@dhcp.py@@@alice.tzst                                           with it
```

```
30 3 * * *  root  /opt/sre/sbin/sre-archives -q --replace-directories /var/lib/sre/archives
```

- Only a directory **named as the project of the pack** that **holds nothing but that pack**, the pack being `--older-than` days old (its time is the one of its newest archive). A directory that holds anything else keeps its pack: the recordings of the terminals of an exam (`…__records.tar.gz`), a note, a hidden file, a subdirectory, an archive that could not be read. The directory given on the command line is never removed itself, nor one that belongs to another account, nor one that is inside the directory of another project.
- With the option, a project that has a single archive is packed too when that archive is alone in the directory of its project, so that the directory can go. Anywhere else a single archive stays a file.
- The pack made by an earlier run without the option is taken as it is: the option may be added to a cron line at any time, and the first run with it replaces the directories of every project packed before. (A pack made by a version of the script that did not yet write where it was made is first written again with that information, the same archives and the same time.)
- **Nothing changes for who reads the archives.** The evaluations of such a pack are listed in the directory the pack is in (`p/<date>_<project>.zst`), and the path they had in the directory of the project (`p/<project>/<date>_<project>.zst`: a list of files kept from before, a line of an old report) is still read by every command. The web site shows them as before. One visible difference: a command given the whole directory now finds these archives in the order of their dates, no longer project by project, so `sre sheet -r` on a directory that holds several labs may put the tables of the labs in another order (the order it has for a directory without `@@@start`); the rows and the PDF reports are the same.
- A project that is evaluated again gets its directory back (each evaluation makes it), with the new archive in it. The next run adds the archives of that directory to the pack above, which is written again as any pack is (a temporary file, read back, compared, renamed), and removes the directory again. An archive that is in both with two different contents is reported and both are left as they are.
- **The way back is `--unpack`.** A pack made in the directory of its project says so in the list it holds (written by every run, with or without the option). Its archives are given back in `<project>/` beside the pack, made when it is not there (mode 0700, with the time of its newest archive, as when the last evaluation wrote in it), wherever the pack was moved meanwhile: a pack copied to another machine and unpacked there gives its directory too. A pack that is still in the directory of its project is unpacked there.

How the directory goes, so that the pack is at every instant under a name the readers know: the pack gets a second name in the directory above (a hard link, which never takes the place of a file that is there), the directory above is synchronised, then the pack loses the name it had and the empty directory is removed. A run that is killed between the two leaves the pack under both names, which loses nothing: until the next run finishes the work, a command given the whole directory (`sre sheet -r`, `sre outline -r`) lists each evaluation of that project twice (the best grade of a student does not change), while the web site shows each once. An evaluation written in the directory at that very instant keeps the directory, with its archive, and the next run takes it. A file system without hard links keeps the directories, with one line that says so for each.

Limits:

- A pack is one compressed stream holding every evaluation of a project: a damaged block makes what follows it unreadable, where a damaged archive was one evaluation lost. What stands against that: the comparison before the originals go, the checksum of the stream, `--check`, and the backups of the site. **Run `--check` from time to time** (the cron line above): for a project whose pack is damaged the web agent shows no evaluation, or not the last ones, with at best one line in its log.
- A program that reads the `.zst` files by itself does not see the packed evaluations: `--unpack` the directory first (or a copy of it), or read them with `sre cat --json`.
- A project whose archives take more than 256 MiB once decompressed is left as separate files (a line says so).
- An archive is read by decompressing its pack up to it. The commands that go through a directory decompress each pack once; reading one evaluation alone costs some milliseconds more than its file did (measured on an exam of 135 evaluations: 4 ms for one of them, 15 ms for the 135 one after the other, against 0.1 ms for a file of its own).

How a pack is made, and how to read one without `sre`: [Archive format](internals.md#archive-format).

### 5. Pre-loading Docker images

When an exam starts, every workstation pulls the same images at the same time — without precaution this can saturate the network and cause a meltdown. The fix is to pre-pull the images on each host ahead of time.

The unit `scripts/etc/sre-preload-images.service` (offered for installation by `scripts/install.sh`) runs once at boot and shells out to:

```
/opt/sre/sbin/sre preload-images --random-delay 120 /opt/sre/lab/
```

The `--random-delay` spreads the pulls over a 120-second window so workstations don't hit Docker Hub simultaneously. The unit requires `opt-sre.mount` (i.e. `/opt/sre` mounted as a systemd mount unit) and is **not enabled by default**:

```bash
systemctl enable --now sre-preload-images.service
```

On the pool hosts of the web front-end the random delay is not needed: the agent of each host runs the same command when the portal gives it its turn, and the portal lets only a few hosts download at the same time (`[preload] at_start = true` in `agent.toml`, `[pool] max_preloads` in `web.toml`; see *Pre-loading the images* in [A pool of workstations](web-configuration.md#a-pool-of-workstations)). Leave the unit disabled on such a host: both would pull.

The old versions of the images stay in the store of a host until something removes them. `sre preload-images --prune /opt/sre/lab/` ends by removing every image that no lab file names and no container was made from, and `--prune-only` does that alone; with `--dry-run` either one only lists what would go (see `sre preload-images` in [Command line](cli.md)); the unit does not: add the option to its `ExecStart` for a host that should clean up at each boot. On the pool hosts of the web front-end the portal asks the agents (*Removing the old images* in [A pool of workstations](web-configuration.md#a-pool-of-workstations)).

### 6. Stopping the projects when the machine halts

No project survives a halt or a reboot: its containers die with Docker and its directory stays behind as a project that nothing runs. A workstation that is powered off every night (a cron job, a student pressing the button) should therefore go down with no project left, and no container still running while the system powers off.

The unit `scripts/etc/sre-wipe-at-shutdown.service` (offered for installation by `scripts/install.sh`) does nothing at boot and runs this when the machine goes down:

```
/opt/sre/sbin/sre wipe
```

It is ordered after `docker.service` and `remote-fs.target` (and, on a host prepared for the Podman engine, after the user manager of the `sre` account; on a host prepared for the kathara-kvm engine, after its virtual machine and the relay of its daemon) and requires the mount of `/opt/sre`, so that the wipe runs while the engine and the network file systems are still there, and before the agent of the web front-end, which is therefore stopped first: on a pool host the agent closes the web projects itself, with their last evaluation, and the unit removes what is left (the projects of the Qt GUI, those the agent could not close in time). Stopping the unit by hand wipes too. It is **not enabled by default**:

```bash
systemctl enable --now sre-wipe-at-shutdown.service
```

## The web portal

The web portal is made of two daemons (*Architecture* in [Web portal](web.md#architecture)):

- **`sre-web`**, the portal, on one machine: the site the browsers talk to. It runs as the
  unprivileged user `sre-web` and needs neither a container engine nor the labs: the machine may
  be a pool host, or one that only serves the site, where `scripts/install.sh` is not run.
- **`sre-agent`**, on every **pool host**: the hosts where the projects of the web users run
  (servers, virtual machines, classroom workstations), whatever their container engine. It runs
  as root next to `sre`, so a pool host is first installed like any host that runs labs (the
  sections above).

A site that already uses the desktop GUI adds the portal the same way: its workstations become
the pool and keep their GUI. There are three ways to install the portal and the agents:

- the **guided set-up** of a checkout, `scripts/install-web.sh` (below), which
  `scripts/install.sh` offers at its end: a whole site from a few questions;
- **by hand** from a checkout (below), with the
  [configuration](web-configuration.md) of the portal and of its agents;
- the **Debian packages** `sysreseval-web` and `sysreseval-agent` (*Debian packages of the web
  site* below), set up by hand too.

The portal and the agents authenticate each other with the certificates of a private CA
(*Securing the pool* below), and `scripts/make-web-hosts.sh` writes the files of every host of
a site at once (*A whole site at once* below).

### Guided set-up (`scripts/install-web.sh`)

One command sets a whole site up on a machine, from a checkout: the portal, a reverse proxy
with its certificate and, as you answer, the sign-in with an LDAP directory, a MariaDB database
and the pool hosts. It asks a few questions, shows a summary, and changes nothing before you
confirm. What it writes is described in *By hand, from a checkout* below and in
[Web portal configuration](web-configuration.md), which remain the way to set a site
up by hand or from the Debian packages: this script does not handle them.

```bash
scripts/install-web.sh                    # the site (as root); again at any time
scripts/install-web.sh --dry-run          # the same questions, then what would be done
scripts/install-web.sh --verbose          # every command run and every file written
scripts/install-web.sh --answers FILE     # the answers from a file, no question (below)
scripts/install-web.sh add-host NAME ADDRESS [--max-projects N] [--mac MAC] [--power] [--instructors-only] [--portal-address A]... [--renew]
scripts/install-web.sh agent --bundle NAME.tar    # on a pool host: take the bundle of add-host
scripts/install-web.sh check              # the checks of the site again (status 1 when one fails)
scripts/install-web.sh renew-certs [--restart-portal]
scripts/install-web.sh --help             # every option
```

The machine may be one that only serves the site: `scripts/install.sh` (the labs, the engines,
the `sre` account) is not needed there, and the script needs only the Python of the system
(3.11 or later). On a machine where the labs are installed, `scripts/install.sh` ends by
offering to run it (step 13 of [Running the installer](#running-the-installer)). It was written
for and tested on Debian 13.

**The questions.**

1. *Where the services run*: on the machine itself (`host`: systemd and the packages of the
   distribution, the default) or as a Docker Compose stack (`compose`). The configuration of the
   portal is the same in both, in `/etc/sreweb`.
2. *The name of the site* (a DNS name, or an address) and its port (443).
3. *How the users sign in*: `anonymous` (every visitor is a student who types a name),
   `ldap` (the login page of the portal checks the password in a directory), or `apache`
   (Apache asks the password itself, HTTP Basic checked in the directory, and tells the portal
   who the user is: the proxy mode of [Authentication by the reverse proxy](web-configuration.md#authentication-by-the-reverse-proxy)). The reverse proxy
   follows: nginx for the first two, Apache for the third.
4. With a directory: its URI, the CA of its certificate when it is a private one, the search
   base, the login attribute, a service account or an anonymous search, how an instructor is
   recognised (a filter on the entry of the user, or a group) and who the administrators are.
   One set of answers gives both `[auth.ldap]` of the portal and the `AuthLDAPURL` of Apache.
   Only an existing directory is used: the script installs none.
5. *The certificate of the site*: files you give (the key must match, the names and the dates
   are checked), or a private CA made on the machine, which signs a certificate for the name of
   the site and the other names and addresses you give (each browser must be told once to trust
   the CA: the port 80 of the site gives its certificate at `/sre-ca.crt`, and the summary prints
   its fingerprint).
6. *The database* of the History, Archives, Groups and Exams pages: none, MariaDB installed here
   (the package of the distribution, or a service of the stack), or an existing server.
7. On a machine that runs the labs: *also a pool host?* Its agent then listens on the loopback
   and is the first host of the pool, with the name and the number of projects at once asked
   next, and what somebody at its screen means for the web projects: a *workstation* gets none
   while a local session or a local project is there (`occupied_check = "both"`), a *server*
   gets them whatever runs locally (`"never"`; *Occupied hosts* in
   [A pool of workstations](web-configuration.md#a-pool-of-workstations)).
8. The languages offered.

A later run offers the answers of the run before (kept in `/etc/sreweb/setup.toml`, which holds
no password and no token). `--answers FILE` takes them from a file of that form and asks
nothing; the passwords then come from the environment: `SRE_WEB_SETUP_LDAP_PASSWORD` (the
service account of the directory), `SRE_WEB_SETUP_DB_PASSWORD` (the account of an existing
database), and `SRE_WEB_SETUP_TEST_LOGIN` / `SRE_WEB_SETUP_TEST_PASSWORD` for the test below.

**A test login before anything is written.** With a directory, the script asks for a login and
its password (never stored) and signs in with the code of the portal itself: it shows the name,
the role, the group and whether the user is an administrator, as the portal will see them.
While the directory does not confirm the settings, they can be corrected and tried again, and
the configuration is not written. With the `apache` sign-in, the final checks also sign that
user in through Apache.

**Whose files.** `/etc/sreweb/web.toml` is yours: the script writes it once, from the example,
with the keys it manages commented out and `import = ["web.d"]`, and never rewrites it. Its own
settings go to `/etc/sreweb/web.d/`, written again at each run: `10-site.toml` (listen address,
`public_url`, trusted proxies, languages), `20-auth.toml`, `30-database.toml`,
`40-pool-tls.toml`, `50-hosts.toml` and `90-secrets.toml` (the cookie secret, the
administration token and the passwords: made once, kept afterwards). The agent has the same
pair: `agent.toml` and `agent.d/10-web-setup.toml`. Your own settings (BigBlueButton, the
limits, Moodle...) go in `web.toml` or in another file of `web.d`; a key written in both places
is refused by the portal with the names of the two files, and the script says so before it
replaces anything. On a machine that already has a `web.toml`, the first run comments out in it
the keys the script manages (the file of before is kept with the backups below); a value
written on several lines, which it cannot comment out safely, is refused with its line and is
yours to move.

**A run changes only what differs, and undoes itself when it fails.** Everything is validated
before a running service is touched: the configuration is loaded by the code of the portal and
its files are read as the user `sre-web`, and the reverse proxy tests its own configuration
(`nginx -t`, `apache2ctl configtest`; in a container of the stack in compose mode). Then the
files are replaced together, only the services whose files changed are restarted (a restart of
the portal cuts the open terminals), and the site is asked until it answers. When it does not,
every file is put back, the services are restarted on them, and the script says whether the
site answers again as before; the last lines of the log of the portal are shown. The files a
successful run replaced are kept in `/etc/sreweb/backup/<date>/` (root only: some hold
secrets). A second run with the same answers writes nothing and restarts nothing.

What stays after a failed first run is what was installed before the configuration: the
packages, the user `sre-web`, the certificates, and in host mode the database and its account.

**On the machine itself (`host`).** The packages that are missing are named and installed
through `apt-get` after a confirmation: nginx or apache2, and mariadb-server when asked. The
portal runs from the checkout as `sre-web.service`. On a machine without the venv of the labs,
`make web-venv` makes a small one in the checkout, which uses the Python packages of the
distribution (`python3-aiohttp`, `python3-aiohttp-jinja2`, `python3-jinja2`, and
`python3-ldap3`, `python3-pymysql`, `python3-zstandard`, `python3-msgpack` as needed): nothing
is downloaded from PyPI. The site of the reverse proxy is `/etc/nginx/sites-available/sre-web`
or `/etc/apache2/sites-available/sre-web.conf`. *Where the checkout is* matters, because the
unit of the portal hides parts of the machine from it:

- under `/home`, `/tmp` or `/var/tmp`: the script adds a drop-in to the unit that shows the
  checkout to the portal (`BindReadOnlyPaths=`);
- under `/root`: refused. systemd gives the portal an empty `/root` that only root may enter,
  so a checkout there cannot be served by the user `sre-web`. Put the checkout elsewhere
  (`/opt/sre`, `/srv/...`), or use the compose mode, which accepts it;
- anywhere: every directory above it must let the others in (`chmod o+x`), or the script
  names the one that does not.

**As a Docker Compose stack (`compose`).** `/etc/sreweb/compose/docker-compose.yml` (project
`sreweb`) has a service `portal` (an image built on the machine, `sreweb-portal:local`: Debian
13 with the same Python packages and nothing of SysResEval; the checkout is mounted read-only,
so an update of the checkout needs no new image), a service `proxy` (`nginx:stable`, or
`httpd:2.4` with the `apache` sign-in) and, when asked, a service `mariadb` (`mariadb:11.8`, its
data in the directory `/var/lib/sre-web-db`, its root password in
`/etc/sreweb/compose/secrets`, root only). The services use the network of the host: the
portal listens on `127.0.0.1:8450` and the database on `127.0.0.1:3306` as in host mode, the
portal reaches the agents and sends the Wake-on-LAN packets from the address of the machine.
Directories are mounted, never volumes, and no container is named `kathara…`: the stack runs
beside the labs of a Docker host and `sre wipe` leaves it alone (checked with a lab of each
engine running). On a machine without a Python environment for the portal,
`/usr/local/sbin/sre-web-tool` is a small script that runs the tool in the container of the
portal (a command of that name that is not the script's is left as it is). The Compose file is
written again at each run: run `scripts/install-web.sh` to change the stack, not an editor.
Changing from one mode to the other is not done by the script; it says what to do by hand.
A run that fails removes the database it had just created, with its root password; a data
directory that holds a database whose root password the script does not have is refused, never
emptied.

**Certificates.** Two private CAs are made, with different names: the one of the *pool*
(`/etc/sreweb/tls`, the mutual TLS between the portal and the agents of other machines, made at
the first run so that a remote host can be added later without a restart) and, when asked, the
one of the *site* (`/etc/sreweb/site-tls`, what the browsers trust). The certificates made
here last 825 days. `scripts/install-web.sh check` fails 30 days before one ends, and
`renew-certs` gives the certificate of the site and the client certificate of the portal new
dates, with the same keys and names; the reverse proxy is reloaded, and the portal, which reads
its certificate when it starts, is restarted only with `--restart-portal`.

**Pool hosts.** The agent of the machine itself (question 7) listens on `127.0.0.1:8451`
without TLS. It is offered when the machine has the `sre` account and either the labs in this
checkout or an agent some other installation brought (a unit `sre-agent.service` that systemd
knows: its settings alone are written then). When that agent already answers the portal of
another machine (it listens on another address than the loopback, with a token somebody set),
the script says so, the answer offered is no, and a yes takes it from that portal: it gets a
new token and listens on the loopback only. The example `agent.toml` that `scripts/install.sh`
copies, whose token was never set, is the agent of no portal: after that script the answer
offered is yes. For another machine:

```bash
# on the machine of the portal
scripts/install-web.sh add-host z01 192.0.2.11 --max-projects 20
# copy /etc/sreweb/bundles/z01.tar to z01 (scp), then on z01, which runs the labs, from a checkout:
scripts/install-web.sh agent --bundle z01.tar
```

`add-host` makes the certificate and the token of the agent, writes its `[[hosts]]` entry in
`50-hosts.toml` and tells the running portal, which needs no restart. The bundle (root only: it
holds the key and the token) carries the settings of the agent, which let in the address of the
portal alone, and its certificate; `agent --bundle` puts them in `agent.d/10-web-setup.toml`
and `/etc/sreweb/agent-tls`, installs the unit when the machine has none, starts the agent and
checks that it shows its certificate. An `agent.d` file of yours that sets the same keys
(`listen`, `token`...) is refused with its name: the agent of a machine answers one portal.
`add-host NAME ADDRESS --renew` makes a new certificate and bundle for a host already added.
For a whole classroom at once, see *A whole site at once* below.

**Things to know.**

- *Name the directory by a DNS name*, one its certificate holds. The LDAP library of the portal
  does not match a certificate against an IP address on Python 3.12 and later: with
  `ldaps://192.0.2.5` every sign-in fails at the certificate check, even when the certificate
  lists that address.
- *The `apache` sign-in on a machine that is also a pool host* is asked to be confirmed, and
  `ldap` advised instead: the portal trusts the identity headers of whatever speaks to it from
  the loopback, so somebody with a shell on that machine could pose as anybody.
- The files Apache reads for the directory are in `/etc/sreweb/apache`: the CA of the directory
  must be readable by its workers (the directory lets everybody in), the password of the
  service account is a file of root alone, read when Apache starts.
- Not done by the script: a directory server, Let's Encrypt, the Debian package layout
  (*Debian packages of the web site* below), a site
  [under a sub-path](web-configuration.md#under-a-sub-path) (`base_path`: the script refuses to write the
  proxy of one), an
  uninstall command (the summary and the backups say what was written).

### By hand, from a checkout

`make venv` installs the Python dependencies (`aiohttp` 3.14.4 or later, `jinja2`,
`aiohttp-jinja2`, `ldap3`, and
`pymysql` for the optional database of the connection log); on a machine that only serves the
site, `make web-venv` makes instead a small venv on the Python packages of the distribution
(*On the machine itself* above);
`make xterm` and `make novnc` (run by `make install`) download the terminal library and the
VNC viewer of the browser into `web/static/vendor/` (checksum-pinned, not committed). `scripts/install.sh` asks two separate
questions, each with an explanation: whether to install the systemd unit `sre-agent.service`
(a pool host: with the example `agent.toml`, root's alone, the `sreweb-x11` user and the missing
packages of the Display tab), and whether to install
`sre-web.service` (the portal host: with the example `web.toml`, made `root:sre-web` 0640, and the
`sre-web` user). Both units stay disabled; the configuration files go to `/etc/sreweb/`
(`params.agent_config_file` / `params.web_config_file`; `--config` names another file).
Its last question then offers the guided set-up above, which writes the settings of both; without
it the example files are completed by hand, as below.

A pool host may run any of the container engines, and a pool may mix them. The unit of the agent
*wants* `docker.service` and is ordered after it, without requiring it: on a host whose engine is
Podman and that has no Docker it starts all the same (run the setup of the Podman engine after
installing the unit: it orders the agent after the user manager of the `sre` account, so that at
a shutdown the agent closes the projects while their machines still run; the setup of the
kathara-kvm engine, `make kvm-setup`, likewise orders it after the virtual machine, its socket and
its relay). On a Docker host, a
Docker that is stopped or restarted no longer stops the agent with it; the `sre` commands the
agent runs fail while Docker is down.

On every pool host: write `/etc/sreweb/agent.toml` (root, mode 0600) with a long random token
(`openssl rand -hex 32`; the agent refuses to start with the token of the example file, which
everybody can read, and while the file that holds its token can be read or written by the
other users of the host: `chmod 600`, and a new token if somebody may have read it; when the
token is in a file that `agent.toml` imports, that file is the one to close and `agent.toml`
itself may stay readable) and, in `listen`, the address the portal reaches (the example file has the
loopback, `127.0.0.1:8451`: put the address of a management interface, with `allowed_clients`
and the mutual TLS below to keep the port to the portal), then `systemctl enable --now sre-agent`.
The unit starts the agent only when that file exists and `/etc/sreweb/DO_NOT_START_AGENT`
does not (`ConditionPathExists=`: one image for a whole classroom may ship the unit enabled, the
hosts without a configuration file, or with the marker, skip it without any failure; checked at
boot and on `systemctl start` / `restart`), and it does not restart the agent after a
configuration error (exit status 78, `EX_CONFIG`: a bad `agent.toml`, a missing certificate;
the message is in the journal, fix the file then `systemctl restart sre-agent`); five failed
starts within five minutes leave it stopped until the next boot or `systemctl reset-failed`.
The unit makes `/var/lib/sre-agent` (`StateDirectory=`, root's alone), where the agent keeps the
state files of the projects it manages (*The state directory of the agent* in
[`agent.toml`](web-configuration.md#agenttoml)).
For the [Display tab](web.md#the-display-tab), install `tigervnc-standalone-server`, `openbox` and `xfonts-base`,
create the `sreweb-x11` system user (`scripts/install.sh` offers both, those of the three
packages that are missing through `apt-get`) and set `[display] enabled = true`.
For a whole classroom, `scripts/make-web-hosts.sh` (see *A whole site at once* below) writes
the tokens, the certificates and the `[[hosts]]` entries from a list of machines.

On the portal host: create the `sre-web` system user (`adduser --system --group --no-create-home
--shell /usr/sbin/nologin sre-web`), write `/etc/sreweb/web.toml` (root:sre-web, mode 0640:
it holds the cookie secret and the agent tokens; the files it imports likewise) with a random
`secret` and `[admin] token` and your own `[[hosts]]` entries (the portal refuses to start with
a value of the example files in any of them), then
`systemctl enable --now sre-web`. The unit makes `/var/lib/sre-web` (the state file of the pool,
`[admin] state_file` of [`web.toml`](web-configuration.md#webtoml)) and `/var/log/sre-web`, and hides `/home`,
`/root` and `/tmp` from the portal: the checkout must be elsewhere (*Where the checkout is* in
*On the machine itself* above). Put a
reverse proxy doing TLS in front (`scripts/etc/sre-web-nginx.conf` is an nginx example,
`sre-web-apache.conf` an Apache one that also authenticates the users: the proxy mode of
[Authentication by the reverse proxy](web-configuration.md#authentication-by-the-reverse-proxy)), or
give the portal its own certificate (`tls_cert` / `tls_key`). The examples give the site a host
name of its own; [Under a sub-path](web-configuration.md#under-a-sub-path) puts it next to other applications
of a host name.
The proxy passes the `Host` header as the browser sent it, port included (nginx:
`proxy_set_header Host $http_host`, Apache: `ProxyPreserveHost On`, as in both examples): the
portal accepts the `Origin` of a WebSocket or of a call that changes something when it is the
`Host` of the request or `public_url`, and nginx's `$host` drops the port, so a site reached on
another port than 443 (an ssh tunnel, `https://sre.example.org:8443`) refused every terminal
(`bad origin`) behind an nginx example of 0.23.1 or before.

### Debian packages of the web site

They come from the apt repository of the project with the others (*Debian package* above):
`sysreseval-agent` on every pool host (it depends on `sysreseval` and `sysreseval-web`, whose
code it shares), `sysreseval-web` on the portal host (it depends on nothing of SysResEval). The
units are `sysreseval-agent.service` and `sysreseval-web.service`, disabled by default (the
agent's with the conditions and restart rules above, on `/etc/sysreseval/agent.toml` and
`/etc/sysreseval/DO_NOT_START_AGENT`); the
configuration files are `/etc/sysreseval/agent.toml` and `/etc/sysreseval/web.toml` (examples in
`/usr/share/doc/sysreseval-*/examples/`); the postinst of `sysreseval-web` creates the `sre-web`
user, gives it `/var/lib/sre-web` (the state file of the pool) and protects `web.toml` and
`web.d/*.toml` when they exist; the unit of the agent makes `/var/lib/sre-agent`.
`sysreseval-web` recommends `python3-ldap3` (the sign-in with a directory) and suggests a reverse
proxy (`nginx`, `apache2` or `caddy`), `python3-pymysql` (the database of the History, Archives,
Groups and Exams pages), `python3-zstandard` and `python3-msgpack` (the archive files the portal
reads). `scripts/install-web.sh` does not set the packages up: their configuration is written by
hand, in `/etc/sysreseval/`, as in *By hand, from a checkout* above. An upgrade of the packages
restarts the daemon that runs, once the new files are in place (the projects of a pool host
stay; a terminal open on one is lost and offers to reconnect), and starts neither when it does
not run.

The postinst of `sysreseval-agent` creates the `sreweb-x11` user of the virtual X desktops;
`tigervnc-standalone-server`, `openbox` and `xfonts-base` are its Recommends (the Display tab is
off until `[display] enabled = true`).

### Securing the pool (mutual TLS)

The portal and the agents can authenticate each other with certificates of one private CA, on
top of the token: the agent serves TLS and requires a client certificate of that CA, the portal
verifies the agents against the same CA and presents its client certificate. The guided set-up
does it by itself (*Certificates* in *Guided set-up* above); by hand,
`scripts/web-tls.sh` makes the files with `openssl`:

```
scripts/web-tls.sh init-ca /root/sre-tls                      # ca.key, ca.crt (10 years)
scripts/web-tls.sh agent /root/sre-tls a01 IP:10.0.0.11 DNS:a01.example.org   # a01.key, a01.crt (1 year)
scripts/web-tls.sh portal /root/sre-tls                       # portal.key, portal.crt (1 year)
scripts/web-tls.sh renew /root/sre-tls a01                    # a01.crt again: same key and names, new dates
```

`CERT_DAYS` (365) and `CA_DAYS` (3650) in the environment change the durations, and `CA_SUBJECT`
the name of a CA made by `init-ca` (two CAs of one site are told apart by it). A key is never
overwritten.

On each pool host, `agent.toml` gets its own certificate and the CA
(`tls_cert = ".../a01.crt"`, `tls_key = ".../a01.key"`, `tls_ca = ".../ca.crt"`, files readable
by root only) and, as a second fence, `allowed_clients = ["<address of the portal>"]`. On the
portal host, `web.toml` gets `[pool] ca = ".../ca.crt"`, `client_cert = ".../portal.crt"`,
`client_key = ".../portal.key"` (readable by `sre-web`), and every `[[hosts]]` URL becomes
`https://<name or address in the certificate's SANs>:8451`. The portal then logs
`TLS to the agents: CA …, client certificate …` and each host as reachable; an agent without
the right certificate, or a client without one, fails at the handshake, before any request.

### A whole site at once (`scripts/make-web-hosts.sh`)

`scripts/make-web-hosts.sh` writes everything the previous section asks for, for every pool
host of a site, from a list of its machines:

```
IP_MAC_FILE=ip_mac.txt OUT_DIR=/root/sre-pool REGEXP='^([a-z])[0-9]+$' ROOMS="a h" DISABLED_ROOMS=h \
    scripts/make-web-hosts.sh
```

The list has one `mac;ip;name` line per machine (`e4:54:e8:d1:6c:1c;10.0.128.1;a01`: the MAC
address for Wake-on-LAN, the IPv4 address the portal reaches its agent at, the name). A machine gets an
agent when its lower-cased name matches `REGEXP`; the first group of the expression, when there
is one, is its room, so that `ROOMS` selects the rooms joining the pool (empty: every qualified
machine) and `DISABLED_ROOMS` those whose hosts start with `enabled = false` (polled, no project
placed there until `sre-web-tool enable`). These five variables are required and have no
default; `AGENT_PORT` (8451), `MAX_PROJECTS` (25), `POWER` (`power = true` in the entries and
`allow_power_off = true` on the agents), `LOCAL_DRAIN` (`allow_local_drain = true` on the
agents: *A drain asked on the host* in [A pool of workstations](web-configuration.md#a-pool-of-workstations)), `POWER_OFF_WHEN_DISABLED`
(`allow_power_off_when_disabled = true` on the agents: a drain powers a host off even while
the portal has it disabled, as the rooms of `DISABLED_ROOMS` are), `DOMAIN` (a `DNS:<name>.<domain>` SAN too),
`PORTAL_ADDRESS` (`allowed_clients` of the agents), `INSTRUCTOR_ROOMS` (the rooms whose hosts
get `instructors_only = true`) and `INSTRUCTOR_MACHINES` (the names of the hosts that get it on
their own, whatever their room), `ROOM_PRIORITIES` (`"z=0:1 h=1:0"`: the `priority`, `group:order`, of
the hosts of a room, `0:0` for a host it does not name; *Priorities* in [A pool of workstations](web-configuration.md#a-pool-of-workstations)), `ROOM_USABLE_CAPACITIES`
(`"z=80 h=50"`: the `total_usable_capacity`, a percentage, of the hosts of a room, `100` for a host it
does not name; *The load of a host* in [A pool of virtual machines](web-configuration.md#a-pool-of-virtual-machines)), `ROOM_MAX_PROJECTS`
(`"srv1=256 a=10"`: the `max_projects`, from 1 to 9999, of the hosts of a room, `MAX_PROJECTS` for a host
it does not name; with `capacity = "resources"` it is still a ceiling above the memory and the processors,
so a large server needs a large one), `ROOM_OCCUPIED_CHECKS` (`"srv=never s3=sessions"`: the
`occupied_check` of the agents of a room, `sessions`, `projects`, `both` or `never`, no line for a host
it does not name; *Occupied hosts* in [A pool of workstations](web-configuration.md#a-pool-of-workstations)), `TLS_DIR_ON_HOSTS` (`/etc/sreweb/tls`,
the paths written in the files) and `CA_KEY` / `CA_CRT` (both set: an existing CA copied into
`OUT_DIR` instead of a new one, so that the hosts of a new `OUT_DIR` are signed by the CA the
portal already knows; refused when `OUT_DIR` holds another CA) are optional.

A key of `ROOM_PRIORITIES`, `ROOM_USABLE_CAPACITIES`, `ROOM_MAX_PROJECTS` and `ROOM_OCCUPIED_CHECKS` is a room or a single machine: the name of
a selected host (as in the list, any case) is that machine, any other key a room. A host takes the
value of its own name, else that of its room, whatever the order of the pairs: with
`ROOM_PRIORITIES="a=50 a3=35 b=10"` the host `a3` gets `0:35` and the other hosts of room `a` `0:50`.
A machine whose name gives no room (a `REGEXP` without a group) can only be named that way. A key
that is neither a room of the selected hosts nor one of them (a room left out of `ROOMS`, a
machine of such a room, a typo) is reported and ignored.

In `OUT_DIR` (private keys and tokens: outside any repository) it writes, through `web-tls.sh`,
the CA and the portal's client certificate once, then per host a key and a certificate (SANs
`IP:<ip>` and `DNS:<name>`), a token in `<name>.token`, and:

- `hosts.toml`: the `[[hosts]]` entries, one room after the other, with the three `[pool]` TLS
  lines of `web.toml` in its header; a file of `web.d/` (`import = ["web.d"]`) or pasted at the
  end of `web.toml`;
- `agent-<name>.toml`: the host-specific lines of that host's `agent.toml` (`listen = "<ip>:8451"`,
  `token`, `tls_*`, and `allowed_clients` / `allow_power_off` / `allow_local_drain` / `occupied_check` when asked), to complete with the
  example file, whose own `listen` and `token` lines are then removed (a key given twice is
  refused: the shared file of a host that gets an `occupied_check` line must have none either).

Copy `<name>.crt`, `<name>.key` and `ca.crt` to `TLS_DIR_ON_HOSTS` of each host, and `ca.crt`,
`portal.crt`, `portal.key` to the portal's. Every run computes `hosts.toml` and the agent files
from the variables of the moment, so the rooms, the disabled or reserved hosts may change at any
time, and compares them with the previous run: a file whose content did not change is left as it
is, the others are replaced, what changed is printed per host (`enabled`, `instructors_only`,
`priority`, `allow_power_off`...) with the new hosts and those no longer selected, and the last line says
whether `hosts.toml` and which agent files are to deploy again; the CA and the portal's
certificate are made once. The hosts' keys, certificates and tokens are made anew on every run,
to deploy again, unless the script is run with `--keep`: the files already there are kept and
only those of the new hosts are made (a kept certificate that no longer names the address of its
host is reported), so a room is added, or a host disabled or reserved, without touching the
hosts already deployed.

A site set up by `scripts/install-web.sh` adds its hosts one at a time with `add-host` instead
(*Pool hosts* in *Guided set-up* above), signed by the CA of its own pool.

## Reference

### Build targets

| Target | Output |
|--------|--------|
| `make wrappers` | Marks `sbin/sre` and `bin/sysreseval` shell wrappers executable. Refuses to build while `params.debug_mode = True`. |
| `make sre-wrapper` | `bin/sre-wrapper` (small C helper that escalates via `sudo`). |
| `make install` | `check-debug-mode` + `sre-wrapper` + `wrappers`. |
| `make network-plugin` | Kathara VDE network plugin with the switch types and the cable, built from the fork and installed in place of the stock plugin (see [Network plugin for the switch types](#network-plugin-for-the-switch-types)). |
| `make podman-setup` | Prepares the host for the Podman engine, as root: subordinate uids of the `sre` account, its user manager and the resource controllers of its machines, the directory of the engine, and on a host without Docker the address the machines reach the host at (see [Podman engine](#podman-engine-rootless-containers)). |
| `make vde-switch` | `bin/sre-vde-switch`: the switch of the Podman engine for the networks of mode `switch` and `managed`, the `vde_switch` of the Kathara network plugin built from a pinned, checksummed archive (see [Podman engine](#podman-engine-rootless-containers)). |
| `make sre-cable` | `bin/sre-cable`: the cable of the Podman engine, for the networks of mode `cable`, compiled from `src/sre-cable/sre-cable.c` (needs a C compiler, nothing to download; see [Podman engine](#podman-engine-rootless-containers)). |
| `make kvm-setup` | Prepares the host for the kathara-kvm engine, as root: the account of its virtual machine, its directory and its secret, the units of systemd that start the machine with the first project and stop it after the last (see [kathara-kvm engine](#kathara-kvm-engine-docker-in-a-virtual-machine)). |
| `make kvm-image` | The image of that virtual machine (`kvm_dir/image`), built once from the pinned Debian 13 cloud image; `FORCE=1` builds it again, `KVM_DOCKER_CONFIG=<daemon.json>` gives its Docker the registry mirror and proxies of the site for this build (`kvm_docker_config` otherwise). |
| `make translations` | Compile Qt `.ts → .qm` and gettext `.po → .mo`. |
| `make docs` | API docs (pdoc) + main docs (Sphinx) → `docs/html/main/`, `docs/html/api/`, `docs/documentation.pdf`. |
| `make set-debug-mode` / `make remove-debug-mode` | Flip `debug_mode` in `src/SRE/params.py`. |

`debug_mode` must be `False` for `make wrappers` and `make install`, but **must be `True`** to run exam-mode integration tests — the GUI then emits the JSON event stream those tests assert on.

### Tests

```bash
make tests                          # every test under tests/, the functional and web tests included (excludes test_exam_mode.py and test_exam_mode_web.py, scripts, and the Docker tests of make docker-tests)
make test FILE=test_net_config.py   # single file
make functional-tests               # functional tests (test_functional.py)
make exam-tests                     # exam-mode integration tests (requires debug_mode=True)
make web-exam-tests                 # the same GUI following an exam of the web site: exam.json written by the web agent on the portal's orders (requires debug_mode=True and the web dependencies; thirteen scenarios, about fourteen minutes)
make docker-tests                   # the Docker integration tests, left out of make tests and run by make all-tests (root, real containers: start/stop, save/restore, every lab of lab/sre/ from 0 to all its points with its `final` state, the connection log's database on a MariaDB container), with Kathara on any host that allows it, also where the default engine is Podman
make podman-tests                   # the same with Podman (root, real containers: the life of a project checked on Podman, then the labs of lab/sre/) on any host that allows it, also where the default engine is Kathara; left out of make tests and of make all-tests
make kvm-tests                      # the kathara-kvm engine with its real virtual machine, on a host set up for it (root): the machine on demand, what the engine refuses, who reaches its daemon; then the Docker tests and the labs of lab/sre/ with the engine, against the daemon of the virtual machine; left out of make tests and of make all-tests
make all-tests                      # tests + docker-tests + exam-tests + web-exam-tests
```

The tests of the labs draw their addresses, names and values at random, and another run draws others. Each test file starts from a seed of its own, made of the seed of the run and of the name of the file, so what it draws does not depend on the files that ran before it. The first lines of a run name its seed, and so does the end of a run with a failure (`random draws of this run: SRE_TEST_SEED=…`). `SRE_TEST_SEED=<that seed> make test FILE=<file>` draws the same values again: run the whole file, since a test alone does not draw what the tests before it drew. Keys, certificates and other values that do not come from Python's shared `random` generator are new at each run.

The two exam series start the GUI as `EXAM_USER`, and the GUI is single-instance per user (a GUI that starts ends the one already running for that user): run them one after the other, never at the same time on a machine, and not while that user works with the GUI there. A series refuses to start beside another GUI of that user, which it names, and says so when its own GUI was ended by one started meanwhile; it ends the GUIs it starts, and the one an earlier interrupted series may have left.

`make web-exam-tests` (`tests/test_exam_mode_web.py`) is the end-to-end series of the exams the web site puts on machines of the pool (see [On the workstations](web-configuration.md#on-the-workstations) in the configuration of the web portal). Like `make exam-tests` it runs `sysreseval --debug` as a normal user (`EXAM_USER`, `etudiant` by default) on a temporary `SRE_PUB_DIR` with the mock `sre-wrapper`, as root; but nothing writes `exam.json` by hand: the web agent of the tree does (`PUT` / `DELETE /v1/exam`), driven by the portal's own code — the registry of the exams, a pool polling that agent and the reconciler of the machines, without the HTTP server nor the database. The thirteen scenarios (`SCENARIO=2`, `SCENARIOS="1 3"`):

| | Scenario |
|---|---|
| 1 | the lock a delay before the start, waiting → active → ended, the end screen and the release |
| 2 | minutes granted on the end screen resume the exam; the final evaluation is then run by the agent |
| 3 | *End now* and *Close* for the machine; a closed machine stays closed |
| 4 | a file set by hand is refused and left alone, then the machine is taken once it is free |
| 5 | a lab added during the exam |
| 6 | a student logging in after the start: the clock of the machine, the end by the duration |
| 7 | minutes added, then taken, for the machine during the exam |
| 8 | the start brought forward, postponed (the machine given back), then *Start now* |
| 9 | a machine unselected and selected again (a fresh run); the exam deleted without closing |
| 10 | a release delay of 0: the machine closed at the end |
| 11 | the student logs out and in again, while waiting then during the exam |
| 12 | a project of another lab stopped at the pre-start; a lab added while waiting |
| 13 | hybrid: a student of the audience logged in at the machine takes the exam there |

Every scenario of `make exam-tests` has its counterpart there (the end by the duration, another project stopped at the pre-start, the GUI restarted, the labs changed, time added after the end); the others are what only the web site does.

The lab test (`tests/test_docker_labs.py`, part of `make docker-tests` and `make podman-tests`) runs the labs the students open. Two environment variables turn it into a campaign over other labs or over both engines: `SRE_TEST_LABS=_DRAFT_misc` runs the lab files of that sub-directory of `lab/sre/` instead, and `SRE_TEST_LAB_RESULTS=<file>` appends one JSON line per lab to the file (the grade elements of the untouched project and of the project after `final`, the errors the commands logged, the time of each step, the engine and the host). With a results file the procedure of a lab goes to its end before the test fails, so that the line is complete; the verdict is the same. One lab alone: `pytest "tests/test_docker_labs.py::test_final_state_gives_every_point[dhcp.py]"`.

Each of the three targets names its engine in `SRE_TEST_ENGINE` (`kathara`, `podman`, `kathara-kvm`): the projects of the Docker test files run with that engine on any host that allows it, `sre start` and `sre restore` naming it with `--engine` when it is not the default engine of the host. A start or a restore made by a student cannot name an engine: there the tests use a lab that declares its engine (`container_engines`). A file run alone without the variable uses the default engine of the host. The files are skipped, with the reason, when the host does not allow the engine or it is not set up there (the store of Podman, the socket of Docker or of the virtual machine: what `sre status` reports), and the tests of `sre wipe` run `sre wipe --engine <the engine>`, which leaves the projects of the other engines running.

The lifecycle files write their labs in the first directory of `authorized_src_dir` they can write in. In a tree whose lab directory cannot be written (an install on a read-only mount, such as an `/opt/sre` shared over NFS) that is `/home`, and a student may restore only a save of a lab of the lab directory: there the tests check that `sre restore` refuses the restore of a student, and `test_a_student_saves_and_restores` reports the rest as skipped. The tests count one archive per evaluation whatever the number of directories in `archive_dirs`.

Unit tests don't need Docker or Kathara — they cover serialization, topology, grading logic, and pure-Python helpers. Functional and exam-mode tests stand up more of the system: see `tests/conftest.py` for the shared fixtures (`mock_sre_args`, `tmp_lab_dir`, `tmp_pub_dir`).

Pytest runs with `-p no:cacheprovider` so the production install (`/opt/sre/`, read-only) doesn't try to write a cache.

### Building the documentation

```bash
make docs            # api_doc + main_doc_pdf + main_doc_html
make main_doc_html   # Sphinx HTML only → docs/html/main/
make main_doc_pdf    # Sphinx LaTeX → docs/documentation.pdf
make api_doc         # pdoc API → docs/html/api/
```

The Sphinx targets pip-install `sphinx myst-parser furo` into the existing venv on demand; `api_doc` does the same for `pdoc`.

### Network plugin for the switch types

A lab may give each network a type (`'mode': 'hub'`, `'switch'`, `'managed'` or `'cable'` in its `_network_specs`, see [Hubs, switches and VLANs](switches.md)). Hubs — the default, and the only type of every lab written before — work with the stock Kathara network plugin, the one Kathara downloads by itself on the first start. The others need the VDE plugin of the fork `emotchane/NetworkPlugin` (branch `main`), installed under the name Kathara uses (`kathara/katharanp_vde:<arch>`):

```bash
make network-plugin      # as root or a member of the docker group
```

The target installs the plugin **in place of the stock one** and enables it. It first tries the published build, `sysreseval/katharanp_vde:<arch>` on Docker Hub (`NETWORK_PLUGIN_IMAGE`), downloaded by its digest (written in `scripts/network-plugin.sh`) under the name Kathara uses, so that a registry mirror that still has an older build for the tag cannot give it; another `NETWORK_PLUGIN_IMAGE` is taken by its tag. When that one is not available, or with `BUILD=1`, it clones the fork into `build/` and builds the plugin for the architecture of the host (a few minutes; needs `git`, `python3` and Docker with `buildx`). It does nothing when the installed plugin is already the build of this version of SRE — it has the cable and its version is the one the script pins, see below — (`FORCE=1` installs it again), replaces an earlier build, and refuses to run while a Kathara network exists: stop the running projects first (`sre wipe`). The plugin belongs to Docker, not to the SRE tree: it is installed once per host and stays when SRE is reinstalled. `scripts/install.sh` offers to run the target.

To publish a build (maintainers), from a clone of the fork on a host of the wanted architecture, in a terminal, after `docker login` with an account allowed to push to the organisation:

```bash
cd NetworkPlugin/vde
make push_amd64 PLUGIN_NAME=sysreseval/katharanp_vde     # builds sysreseval/katharanp_vde:amd64 and pushes it
```

Every published build has a version of its own, an integer: `KATHARA_PLUGIN_VERSION` in `vde/plugin-src/config.json` of the fork, raised before each build (3 is the first build that carries one, on 2026-12-16; the builds before have none). Then write the digest of the new build in `scripts/network-plugin.sh` (`DIGEST_AMD64`, `DIGEST_ARM64`) with its version (`PLUGIN_VERSION`), its amd64 digest and its version in `scripts/etc/kvm-guest/sre-kvm-provision`, and its version in `network_plugin_version` of `src/SRE/params.py` (a test keeps the three in step): until then the hosts go on installing the former one. Docker Hub shows the digest on the page of the tag. On a host that has the former plugin, `make network-plugin` installs the new one; `make kvm-image` builds the image of the virtual machine again by itself, since one of its files changed.

A plugin says in its settings the switch types it knows and the version of its build:

```bash
docker plugin inspect kathara/katharanp_vde:amd64 --format '{{.Settings.Env}}'
# [KATHARA_SWITCH_MODES=hub,switch,managed,cable KATHARA_PLUGIN_VERSION=3]
```

`sre status` says it for every engine of the host (the plugin of the Docker daemon of the host, that of the virtual machine of kathara-kvm while it runs, the cable program of Podman), and so does the *Network* column of the Pool page of the web site for every host of the pool, green when the plugin is the build the `sre` of the host installs.

Without it `sre start` of a lab that uses a switch fails — Kathara's message (*the Kathara Network Plugin ... does not support it*) followed by the networks concerned and a reminder of `make network-plugin` — and nothing is left running. With a plugin that knows the switches but not the cable (one installed before the cable existed), a lab with cables starts with hubs in their place, and `sre start` says so to a privileged caller: run `make network-plugin` again. The management console of a managed switch is a unix socket the plugin gives to the group of `/var/run/docker.sock`: the `sre` user reaches it as it reaches Docker.

### Docker 28 or later for the cables

The `'cable'` networks need **Docker 28 or later** besides the plugin. Hubs, switches and managed switches work with an older one. The `docker.io` of Debian 13 is Docker 26.1.5, so this concerns every Debian 13 host that runs its labs with Debian's own Docker.

The plugin makes a cable from the network namespace of the machine. Until version 27, Docker asks the plugin to connect a machine before that namespace exists; since version 28 it creates the namespace first.

On a host with an older Docker, the labs start with **a hub in place of each cable**. The traffic is the same, but a machine does not see the interface at the other end go down, so an exercise about the state of a link does not show what its text says. A lab that declares `cables_required = True` is refused there. Nothing is to be set; these say it:

- `scripts/install.sh`, before it installs the `docker.io` of the distribution, at the step of the network plugin and at its end; `make network-plugin` (`sysreseval-network-plugin` with the packages), which installs the plugin all the same, for the switches;
- `sre start` and `sre restore`, to a privileged caller, for a lab that has cables;
- `sre status`, and the *Network* column of the Pool page of the web site.

To know the version of a host:

```bash
docker version --format '{{.Server.Version}} {{.Server.APIVersion}}'
# 26.1.5+dfsg1 1.45      too old: the cables need the version 1.48 of the API, Docker 28
```

To get real cables there, either use the [Podman engine](#podman-engine-rootless-containers), which needs no Docker, or move the host to Docker's own packages: add the repository of Docker ([instructions for Debian](https://docs.docker.com/engine/install/debian/), the step *Set up Docker's apt repository*), then, as root:

```bash
sre wipe                                  # stops the projects of the host
apt remove docker-buildx docker-compose   # Debian's: they hold files of Docker's own packages
apt install docker-ce docker-ce-cli containerd.io
make network-plugin                       # says whether the plugin is still there, and installs it otherwise
```

Do not leave the second line out: `docker.io` brings `docker-buildx`, whose file is also in the package `docker-buildx-plugin` that `docker-ce` brings. The installation then stops in the middle, `docker.io` already removed, and the host has no Docker running.

The virtual machine of the kathara-kvm engine has a Docker of its own, a recent one: that of the host does not count there.

### Podman engine (rootless containers)

The **Podman engine** is the default engine of SRE. The machines of a lab are rootless Podman containers of the `sre` account: the root of a machine is an unprivileged uid of the host (one of the *subordinate* uids of the account, a different range for each running project), the networks are VDE hubs and switches run by SRE itself, and neither the Docker daemon nor Kathara takes part. With the other engine, **Kathara**, they are Docker containers started through Kathara, and the root of a machine is root on the host.

The engine is chosen in `params.py`, for the whole site or host by host:

```python
container_engine = None                 # the default engine of the site: "podman", "kathara" or "kathara-kvm"; None: see below
container_engine_by_host = {"s17": "kathara", "s18": "kathara"}   # the hosts whose default engine differs
container_engines_allowed = None        # the engines a host may use; None: its default engine alone
container_engines_allowed_by_host = {}  # the hosts that differ: {"s17": ("podman", "kathara")}
```

**`container_engine = None`**, the value of the sources, means Podman, but for a host that runs Docker and was never prepared for Podman:

| The host | Its engine |
|---|---|
| prepared for Podman (`make podman-setup`, or the package `sysreseval-podman`) | Podman |
| never prepared for Podman, with Docker | Kathara |
| never prepared for Podman, without Docker | on a checkout Podman, and the commands say to run `make podman-setup`; with the packages Kathara, and the commands say to install `sysreseval-podman` |

A host is *prepared* when it has `/etc/modules-load.d/sre-podman.conf`, a file the setup script writes (with the packages: `/usr/sbin/sysreseval-podman-setup`, the script itself). It has *Docker* when the socket of the daemon or the program `dockerd` is there, whether the daemon runs or not. These are files only root can change: the engine decides whether the code of a lab can become root (*Root only at entry* below), so the `sre` account, as which that code runs, must not be able to change the answer. A site that wants Podman and nothing else writes `container_engine = "podman"`: a named engine is never replaced by another one. Nor is the host asked when `container_engines_allowed` leaves Podman or Kathara out: its default engine is then Podman if the list has it, else the first engine of the list.

A host is looked up by the name it gives itself (`hostname`), then by that name cut at its first dot. The `_by_host` parameters are what let one `params.py`, shared by every workstation of a room, give a few of them another engine. An unknown engine name, in any of the four parameters, ends every `sre` command with a message naming the parameter; so does a list of allowed engines that leaves the default engine of its host out. With the first two parameters alone a host has one engine, as before; the last two are for a host with both (*Both engines on one host* below).

The four parameters are read by two functions of `params.py`, `container_engine_of_host(hostname)` (the default engine) and `container_engines_allowed_of_host(hostname)` (the engines, `None` for the default one alone), given the whole name the host gives itself (`s17.example.org`). A site whose host names follow a pattern may write them again, in `params.py` or in its site parameters file (`/etc/sysreseval/params.py` with the packages), instead of naming every host:

```python
def container_engine_of_host(hostname):
    if re.fullmatch(r"s\d+(\..*)?", hostname):        # the room s: Docker
        return "kathara"
    entry = _of_this_host(container_engine_by_host, hostname)   # the others: the parameters above
    return container_engine if entry is None else entry[1]
```

A default engine of `None` leaves it to the host, as the parameter does. What the functions return is checked as the parameters are: an unknown engine, or a function that fails, ends every `sre` command with a message naming the call (`container_engine_of_host('s17.example.org') = 'lxc' in params.py: …`). `sre update` keeps a function the site has changed, as it keeps a changed value. `scripts/install.sh` warns when they give the host other engines than those it was told. `sre status` run on a host shows what it gets (`container engines: podman (default), kathara-kvm`) and which of those engines are not set up on it ([CLI Reference](cli.md#sre-status)).

**Every command works with the Podman engine, and every lab starts: hubs, switches and managed switches with their console, machines with an outside interface, privileged machines, saved projects (a save file is the same with both engines).** For the students and for the web site the commands, the pages and `info.json` are the same; what a machine is differs in a few places, listed under *What differs from Docker* below.

A host is prepared once, as root. With the Debian packages, the installation of `sysreseval-podman` does it. `scripts/install.sh` does it, unless it is told to install other engines only. By hand, on a checkout:

```bash
apt install podman uidmap vdeplug passt catatonit dbus-user-session
make vde-switch              # scripts/vde-switch-build.sh; once for a tree several hosts share
make sre-cable               # src/sre-cable/sre-cable.c; once for a tree several hosts share
make podman-setup            # scripts/podman-setup.sh (sysreseval-podman-setup of the package)
```

The host needs no Docker: neither the daemon, nor Kathara, nor the Docker SDK of Python. The units of SRE (the web agent, the preload of the images) start without `docker.service`, which they only *want*. A host may also keep its Docker and use the Podman engine; each host uses one engine.

On a host that runs its labs on Docker and whose `container_engine` is `None`, the setup script is what makes Podman the engine. It refuses to start while projects run there with Kathara (stop them with `sre wipe`, or write `container_engine = "kathara"` to keep Docker as the engine of the host), and goes through its steps twice: the second time with the group and the rules of a Podman host.

`make vde-switch` builds `bin/sre-vde-switch`, the program behind the networks of mode `switch` and `managed` (`vde_switch_program` in `params.py`). It is the switch of the Kathara network plugin: vde-2 at the commit the plugin pins, with the plugin's one change, a frame buffer of 16 kB instead of 1.5 kB, so that a switch carries the 9000-byte frames a hub carries. The build takes a few seconds and needs `curl`, `cmake` and a C compiler; the archive is checked against its SHA-256 (`scripts/vde-switch-build.sh --fetch FILE` downloads it only, and `VDE_ARCHIVE=FILE` builds from it without network: what the Debian package build does). Without that program a lab with a switch is refused, with a line saying how to get it (the `make` target on a checkout, the package otherwise). A site may name another `vde_switch` in `vde_switch_program`; the one of Debian's `vde-switch` package works but loses every frame above 1518 bytes. `passt` (the `pasta` program) is needed by the labs that have a machine with an outside interface, and only by them.

`make sre-cable` compiles `bin/sre-cable`, the program behind the networks of mode `cable` (`cable_program` in `params.py`): one small C file of SRE, which needs a C compiler and the headers of the kernel (`linux-libc-dev`, which a compiler brings) and nothing else. Without that program the cables of a lab are hubs, and `sre start` says so to a privileged caller.

The setup script reads `sre_user`, `podman_dir` and `podman_uid_ranges` in `params.py` (or `PODMAN_USER`, `PODMAN_DIR`, `PODMAN_UID_RANGES` in its environment) and changes nothing when run again:

- it gives the account a range of subordinate uids and gids in `/etc/subuid` and `/etc/subgid`, large enough for `podman_uid_ranges` projects and one range more (256 projects by default: this is how many projects a host runs at once, `sre start` refusing the next one; the first range is left to the images as Podman stores them and no project runs in it, see *What a uid range costs*; a host prepared for fewer is not changed: the setup stops and says how many ids are needed, and an account that has exactly the ids of its projects, without the range more, runs one project fewer, which the setup says in a note), starting at 20000000 or above the ranges other accounts already have (`PODMAN_SUBID_FIRST` to choose);
- it starts the systemd user manager of the account at boot (`loginctl enable-linger`): the hubs and the switches of the networks are units of that manager, so they outlive the `sre` command that started them and are stopped with their project, and that manager makes the user namespace of Podman again after each boot (see below);
- it gives that user manager every resource controller for its machines (`/etc/systemd/system/user@<uid>.service.d/10-sre-podman.conf`: `Delegate=cpu cpuset io memory pids`, where systemd hands `cpu memory pids` to a user): a Kubernetes node (k3s) does not start without `cpuset`. A user manager reads this when it starts: the script restarts it when it runs nothing of SRE, and says that the change waits for the next boot when projects are running;
- it has the account create `podman_dir` (`/var/lib/sre/podman` by default; a local disk, never NFS), which holds the configuration of the engine (`config/containers/containers.conf`) and its image store. The directory lies in another directory of the account, where a name is whatever the account made of it: root names no path there, the account makes the directories and the file itself (where `podman_dir` is a place the account cannot create, root makes that one directory, and only in a place that is root's alone). A registry mirror goes in `.config/containers/registries.conf`, written by the administrator (see *The store, by hand* below);
- it creates the user namespace of the account and checks that Podman answers with the group the `sre` commands work with on the host (`params.host_account_gid()`: the own group of the account where none of the engines of the host needs root, `docker_gid` otherwise), and that the user manager runs a unit;
- on a host none of whose engines needs root, it takes the account out of the groups that open the Docker daemon of the host, and ends by saying whether anything that runs as the account still reaches that daemon (*Root only at entry* below; `SRE_KEEP_DOCKER_GROUP=yes` keeps the membership);
- it raises the quota of kernel keys of a user (`/etc/sysctl.d/60-sre-podman.conf` on a checkout, a file of the package otherwise). Each service of a machine running systemd uses a key, counted against the uid of the root of the machine, which is an ordinary uid of the host: the default quota of 200 keys stops a project at a couple of dozen such machines;
- it loads the kernel modules a machine of the engine cannot load itself, now and at each boot (`/etc/modules-load.d/sre-podman.conf` on a checkout, `/usr/lib/modules-load.d/sysreseval-podman.conf`, a file of the package, otherwise; the list is `scripts/etc/sre-podman-modules.conf`): today `tcp_bbr`. The kernel loads a TCP congestion control on demand only for a process that has `CAP_NET_ADMIN` in the initial user namespace, which a rootless machine has not: without the module, `sysctl -w net.ipv4.tcp_congestion_control=bbr` fails in a machine with `No such file or directory` (checked on a workstation; the queueing disciplines such as `cake` and the `ifb` devices are loaded on demand from the machines and need nothing). A module the kernel does not have is a note, not a failure;
- it orders the services of SRE installed on the host after the user manager of the account, with a drop-in each (`/etc/systemd/system/<unit>.d/10-sre-podman.conf`: `Wants=` and `After=user@<uid>.service`): the web agent, the wipe at shutdown and the preload of the images. Their unit files only know Docker, and at a shutdown they must stop, evaluate and wipe the projects while the machines still run (checked by rebooting a host: the web agent closes its projects with their last evaluation, then the wipe unit removes what is left, and only then does the user manager of the account stop; after the boot nothing is left and a lab starts). `PODMAN_ORDERED_UNITS` names other units, or none when empty; run the script again after installing one of those services;
- it installs and starts `sre-host-address.service`, which gives the host the address the machines reach it at (`sre_host_ip`, 172.17.0.1: the one Docker's default bridge has) on an interface of its own, `sre-host`, with a /32 that adds no route, unless Docker starts at boot (`docker.service` enabled) and an interface, its bridge, has the address: the script then removes the unit. So a host whose Docker is installed but disabled, or whose Docker bridge has another address (`bip` in `/etc/docker/daemon.json`), gets the unit; a Docker merely installed is not enough (on such a host every lab with an outside interface was refused). The unit does nothing when another interface has the address by the time it starts. `PODMAN_HOST_ADDRESS=yes` installs it unless an interface has the address, `PODMAN_HOST_ADDRESS=no` never does (the administrator gives the host the address).
- on a host that has the AppArmor profile of `tcpdump` (`/etc/apparmor.d/usr.bin.tcpdump`, from the package `tcpdump`), it adds two lines to the site file of that profile, `/etc/apparmor.d/local/usr.bin.tcpdump`, and has the profile loaded again when AppArmor is on: `signal (receive) peer=crun,` and `signal (receive) peer=runc,` (see *AppArmor* below). A line the file already names is left as it is, even commented out: that is how to decline one.

It ends by saying what the engine would refuse on the host: a lab with a switch when the switch program is missing, a lab with an outside interface when `pasta` is missing or when no interface of the host has the address `sre_host_ip`; and it says so when the parameters of the host name another engine.

With `--verbose` (`scripts/podman-setup.sh --verbose`, `sysreseval-podman-setup --verbose`) it details each step as it goes: the values it read, what it checks and finds, what it decides, every command it runs, as a line that can be typed again (`+ …`; those it runs as the account start with `[as sre, group <gid>]`, and the output says once what that stands for), and every line of every file it writes (`| …`). The setup itself is the same with or without the option, so a verbose run also shows how to prepare a host by hand.

The images of the labs are downloaded into the store of the engine, which is not Docker's: `sre preload-images` fills it, and a missing image is pulled by `sre start` (the progress of that download is not shown). On a host that had Docker, `sre preload-images --from-other-stores` copies them from the Docker store instead of downloading them again, whether the host still allows that engine or not.

**The store, by hand.** `sre-podman` (`sbin/sre-podman` of a checkout, `/usr/sbin/sre-podman` of the package `sysreseval-podman`) runs `podman` on that store, for root: as the account, with the group of the `sre` commands on the host and no other, in the environment of the engine (`HOME` = `podman_dir`, `XDG_CONFIG_HOME` = `podman_dir/config`, `XDG_DATA_HOME` = `podman_dir/data`) and in `podman_dir`, the user namespace made first when it is missing, as the engine makes it. The `podman` of root has a store of its own (`/var/lib/containers/storage`) and does not see these images, and run on the account's store it would leave files of root there. Its arguments are those of `podman`, and so is its exit status; Ctrl-C goes to `podman`, which stops as it does in a terminal. The account itself may run it too, with the group of the `sre` commands on the host (`sg docker -c '…'` where an engine needs root):

```bash
sre-podman images
sre-podman system df
sre-podman rmi docker.io/sysreseval/base13:1.37
sre-podman image prune -a     # every image no machine uses; not while a project starts (an image just pulled has no machine yet)
sre-podman system reset -f    # everything, the machines of the running projects too: stop them first
```

A registry mirror (`registry-mirrors` of Docker's `daemon.json`) is `podman_dir/.config/containers/registries.conf`, which the account must be able to read. Podman reads that file under `HOME`, not under `XDG_CONFIG_HOME` (checked with Podman 5.4.2): `podman_dir/config/containers/registries.conf` is never read.

```toml
[[registry]]
prefix = "docker.io"
location = "docker.io"

[[registry.mirror]]
location = "docker-proxy.example.org"
# insecure = true             # a mirror whose certificate the host does not trust, or without TLS
```

**What a uid range costs.** Each running project has a uid range of its own, and rootless Podman keeps one copy of the files of an image per range (the owners shifted). The copy is made the first time a project of that range uses the image, and kept as long as the image. A host that runs one project at a time only ever uses one range; the next one is used when two projects run at once, and so on. Measured:

| Filesystem of `podman_dir` | First start in a new range | Disk per range and image |
|---|---|---|
| btrfs (the copy shares its blocks) | about 4.5 s more for a lab on two images | about 180 MiB for the two |
| ext4 (a real copy) | 55 to 85 s more for a lab on `base13` alone | the size of the image: 2.2 GiB for `base13` |

**The first range is never a project's.** The ids of that range are the ids the files of an image have in the store of Podman (the user `daemon` of an image, id 1, is the first of them), and the copy Podman makes of an image for a range leaves to the root of the machines every file whose owner is the first id of the range: in the first range the files of `daemon` were root's, and `at` failed for the first project of a host (`atd`: `Cannot change to /var/spool/cron/atjobs: Permission denied`). The projects take the ranges from the second on, where no id of an image is in the way. A project started before that change keeps its range until it is closed; the copies made for the first range stay in the store until their image is removed.

**Preparing the ranges.** `sre preload-images --uid-ranges N` has the copies made when the images are loaded, for the first N ranges a project is given, so that the first project of a range does not wait for them (the web agent: `[preload] uid_ranges` of `agent.toml`). Measured on btrfs with the two images of `dhcp.py`: 9.6 s for three ranges and no disk to speak of; three projects started at once then deploy 1.3 to 1.6 s after their start, where the second and the third waited 4.7 and 5.0 s on a host whose ranges were not prepared. On ext4 each prepared range costs the size of every image: prepare few, or none.

On ext4 that is the price of every image for every range that comes into use: put `podman_dir` on btrfs or on XFS (both share the blocks of a copy), or lower `podman_uid_ranges` to the number of projects the host really runs at once. The copies also have their own place in the page cache: four projects of `dhcp.py` at once use the same anonymous memory with both engines (about 55 MiB each), but with Podman each of them also keeps 190 to 340 MiB of file pages for its copy, which the kernel gives back under pressure and which the web agent counts in the usage of the project (1100 MiB for the four, against 425 MiB with Docker).

**Privileges.** With Docker, the commands of a lab that has privileged machines keep root: Kathara refuses such a machine to anyone else, and the states and the grades of the lab then run with root's effective uid. With the Podman engine no lab needs that: every command of the engine becomes the `sre` account by itself, so a lab with privileged machines is handled like any other, and **the code of a lab never runs with the rights of root**. A start that fails after its machines wrote into `shared/` or a volume removes those files through the user namespace of the account, where it is their root.

**Root only at entry.** On a host that allows no engine but Podman and kathara-kvm, `sre` goes one step further: **the code of a lab never runs in a process that is root or that can become root again**. A lowered effective uid is not enough for that. The lab files and `lib/` belong to the `sre` account, and a process that only lowered its uid takes root back with one call. So every command gives root up for good, with its groups, before it imports the file of a lab:

- `sre start`, `state`, `eval`, `connect`, `exec` and the exam commands do it where the lab is imported, and the rest of the command runs as the account;
- `sre stop` no longer imports the lab at all, so a project whose lab file is broken or gone is stopped like any other;
- `sre save` and `sre restore`, which need root after code of the lab has run (to read the files of a student, to give the restored files back), run everything that touches the lab in a child process without root, and check what it asks of them.

What still runs as root on such a host is SRE's own code: the entry checks, the removal of the directories of a project (`sre stop`, `stop-all`, `wipe`), reading the files of a project for a save and handing the restored ones to their owners, `sre update`. Since the directories of the projects belong to the account, root works in them by file descriptors and follows no link there. The detail is in [Root only at entry](internals.md#root-only-at-entry) of the internals.

Nothing is to be set: the rule follows from the engines the host allows (`container_engine`, `container_engines_allowed` and their per-host forms). `root_only_at_entry = False` in `params.py` turns it off: the host then works as in the first paragraph, root kept in reserve while the lab runs. A host that allows Kathara, alone or beside Podman, is not concerned, and nothing changes there. After such a host has given Kathara up, a project it still has from that engine can only be closed (`sre stop`, `stop-all`, `wipe`): the other commands refuse it in one line.

**The Docker daemon of such a host is out of reach of the account.** Who asks a Docker daemon that runs as root is root (a container with the disk of the host mounted, for one). A workstation moved from Docker to Podman usually keeps its Docker, as an image store or for other uses, and the `sre` account was made a member of the `docker` group when SRE was installed. On a host where root is given up before the code of a lab, nothing that runs as the account may reach that daemon, and two things see to it:

- **the group of the commands.** `sre` drops to `sre_uid` and to the group `params.host_account_gid()` gives for the host: the own group of the account (`sre_gid`) there, `docker_gid` on a host one of whose engines needs root (Kathara). One `params.py` serves a whole site: nothing is to be set per host, and `docker_gid` keeps its meaning for the hosts that use Docker;
- **the membership.** A member of the `docker` group gets the daemon back through a new session (`sg docker`, cron) or through its systemd user manager, which runs any unit the account asks for with the groups it started with. The set-up script takes the account out of the group of the Docker socket (and of `docker_group`), restarts the user manager of the account when it had started with that group and runs no project (otherwise the next boot does), and says what it did. `SRE_KEEP_DOCKER_GROUP=yes` in its environment leaves the account in the group: the script then says what that costs. The packages and `scripts/install.sh` add the account to `docker` only where the commands work with that group.

The script ends by asking the socket three ways and notes each one that opens it: as the account with the group of the commands and no other (what a lab runs with), with the groups a session of the account starts with, and in the processes of the account that already run (one started before the account left the group keeps it until it ends). It is made to be run before `params.py` gives the host its engines: the host is then not one of these yet, the account stays in the group, and the script says to run it again afterwards. **`sre status`** tells the same at any time, in one line (`Docker daemon: out of reach of sre`, or `WITHIN REACH` with the reasons) and in the `docker_daemon` object of `--json`: that is how to find a host whose set-up was not run again. A membership that comes from a directory of the site and not from `/etc/group` cannot be removed by the script, which says so. On a workstation whose system is put back at each boot, `/etc/group` comes back with it: the removal belongs in the image of the system, like the rest of the set-up.

**The Docker store stays a source of images.** `images_from_other_stores` and `sre preload-images --from-other-stores` still copy an image from the Docker store of such a host: a small process started by the command while it is root, before it gives root up, reads that store for it (two requests: whether the store has an image, and the archive of an image), and ends with the command. The code of a lab gains nothing it could not read before: an image of the host.

`root_only_at_entry = False` gives all of the earlier behaviour back, the group `docker_gid` included.

Rootless Podman keeps one user namespace per account, made by its first command after a boot, and `newuidmap` only makes it for a process whose group is the primary group of the account. On a host that allows Podman alone the commands have that group; beside the Kathara engine they have `docker_gid`, which usually is not that group: the engine therefore has the user manager of the account make the namespace when it is missing, and every command then joins it whatever its group. (The set-up script checks that `sre_gid` of `params.py` is the primary group of the account.)

#### What differs from Docker

**Networks.** A hub is the hub of vdeplug4, a cable is the program `sre-cable`, a switch or a managed switch is a `vde_switch` as with the Kathara network plugin, with the same console: `sre connect <switch>`, `sre exec`, `switch_cmd()` in a state and `test_switch()` in a grade give the same outputs and the same error codes. The links give several Gbit/s, as those of the plugin do.

**Privileged machines.** `privileged: True` gives a machine every capability *inside its own namespaces*, a writable `/proc/sys` and, when its entrypoint is an init, a real systemd (`systemctl`, the journal, the units of the image). It gives nothing of the host: the root of the machine is an ordinary uid, so there is no host device, no kernel log (`dmesg`), no kernel setting outside the network namespace (`kernel.*`), no module loaded with `modprobe`, no eBPF program, and `/sys` is read-only but for the control groups. Nested containers work (Docker, Compose and Vagrant's Docker provider in the `devops13` image). `sre start` returns once systemd is up in such a machine, a few seconds after its start, so the `initial` state of a lab can use `systemctl` at once.

**The outside interface.** A `bridged` machine gets, after its lab interfaces, an interface made by pasta that looks like Docker's bridge from inside: the address 172.17.0.2/16, `default via 172.17.0.1`, IPv4 only, an MTU of 1500. The host answers at `sre_host_ip` (172.17.0.1: the X11 displays of the `x11_host` machines, a capture a student sends to the host), and its services bound to its loopback only do not. That address must be one of the host's own: it is Docker's bridge where Docker runs, and the interface `sre-host` the setup script makes on a host without Docker; `sre start` refuses a lab with an outside interface until an interface of the host has it. What is not as with Docker:

- every bridged machine has the same address, so two of them cannot reach each other through the outside network, and the host cannot open a connection to a machine except through a published port (`ports`, bound on every address of the host, as with Docker);
- pasta relays TCP, UDP and ping: a `traceroute` beyond the machine shows nothing;
- the connections of a machine reach the services of the host and the Internet from an address of the host, as sockets of the `sre` account, not from 172.17.0.x: a rule a site wrote for `docker0` (to cut the Internet during an exam, for instance) does not see them.

**Files.** What a machine writes in `shared/` or in a volume belongs to a subordinate uid of the account, not to root (a setuid file left there gives nothing on the host), and a machine cannot read a file a student left there with mode 600. A save records, for each file and directory of `shared/` and of the volumes that a machine owns, its owner as the machines see it; a restore gives it to the same user of the new machines (other uids of the host: the new project has a uid range of its own) and puts the saved modes back, so a machine reads again the mode-600 file it had written and writes again in the directory it had made. The other files go back to the student. A restore with Docker does the same with the ids of the host, which are those of its machines: a file of the root of a machine is root's again, a file of `www-data` belongs to uid 33 again.

**Saved projects.** `sre save` and `sre restore` work as with Docker, and a save file is the same with both engines: a project saved on a Docker host restores on a Podman host and the reverse, so a web pool may have hosts of both. On a Podman host:

- a restore builds no image: the files of a machine are put back, and those it had deleted removed, in the new machine before its first process (a machine running systemd boots with the units that were enabled when it was saved);
- the shared directory and the volumes of a machine are not files of the machine: its archive holds nothing of them (they travel in the save file apart, as with Docker), and a restore leaves alone whatever an archive holds at those places;
- `sre save --full-images` is refused, and so is the restore of a file saved that way on a Docker host;
- a project one of whose machines is stopped is not saved (the message names the machine); Docker saves it;
- a save made on a Docker host that holds a device node, or a file owned by an id above 65535, is not restored: a rootless machine can make neither. The restore names the machine and the file, and leaves nothing behind;
- in a machine running systemd the journal (`/var/log/journal`) is a temporary filesystem and is not saved.

#### Both engines on one host

A host may run projects with both engines at the same time. No lab that comes with SRE asks for it: this is for a site whose default engine is Podman and which has labs of its own that need a machine whose root is root on the host.

```python
container_engine = "podman"
container_engines_allowed = ("podman", "kathara")     # or host by host: container_engines_allowed_by_host
```

Such a host needs what each engine needs: Docker, Kathara and the network plugin, and the setup of the Podman engine above. `scripts/install.sh` does it for every engine named at its first question, and writes these two lines.

**One engine per project, chosen when it is created.** A lab says which engines it accepts with the module attribute `container_engines` (see [Lab Authoring](lab-authoring.md); a lab that says nothing accepts both). `sre start` and `sre restore` take:

1. the engine a privileged caller names (`--engine podman`), which the host must allow and the lab accept;
2. otherwise the first engine of the host, its default one then the others, that the lab accepts;
3. and refuse the start when there is none (a lab that accepts Kathara alone on a host that allows Podman alone).

The choice is recorded in the project (`.private/origin.json`, which a student cannot write), and every later command — `eval`, `state`, `connect`, `save`, `stop`… — asks the engine of the project, whatever the parameters say by then. A save file restores with either engine: the new project gets its engine by the same three rules.

**What tells the engine of a project, and to whom.** `sre status` has an `ENGINE` column, and every evaluation archive records the engine of the evaluated project (`container_engine`, shown by `sre cat --grades`); both are for privileged users. A student is not told: neither the Qt interface nor the web site names the engine, and a start refused for want of an engine only says that the lab cannot be started on the host. The one exception is a **debug project**, whose `info.json` names its engine and whose log starts with it. This keeps the engine out of sight, not secret: a student who looks inside a machine can tell a rootless Podman machine from a Docker one.

**What it costs.**
- *Two image stores.* Each engine has its own: the lab images are on the disk twice, and `sre preload-images` pulls them for every engine the host allows (`--engine <name>` for one, several times for several; for the preloads of the web agent, `agent_preload_engines` and `agent_preload_engines_by_host` in `params.py`). An image cannot be shared between the two stores, but it need not be downloaded twice: with `--from-other-stores` an image the store of one engine lacks is copied from the store of the other (see `sre preload-images` in *Command line*).
- *An image missing when a project starts.* A project whose engine lacks an image downloads it from the registry, even when the store of the other engine of the host has it. With `images_from_other_stores = True` in `params.py`, `sre start`, `sre restore` and `sre pre-start-exam` first copy such an image from the store of another engine of the host, and the registry is only asked for what no store has (see `sre start` in *Command line*). It is off by default: a copy saves the download, not always the time. `images_never_copied_from` names the engines whose store is never such a source.
- *The account reaches the Docker daemon.* The `sre` account must be able to ask Docker on such a host (its commands work with the group `docker_gid` there, and the account stays a member of the `docker` group), so the isolation the Podman engine brings to a host (nothing of SRE can be root there) is that of the hosts that allow Podman **alone**. For the same reason the rule *Root only at entry* above does not apply to a host that allows Kathara: its commands keep root in reserve as before.
- *Several projects evaluated at once* (`sre eval-all`, `eval-exam`, `end-exam`): the projects of the engine that needs root are evaluated first, then the others, so that the code of a lab run with Podman never runs while root is held for a project run with Docker.

`sre wipe` wipes every engine the host allows, and those of the projects still there. `sre update` skips its wipe only when none of the allowed engines is set up on the host.

**Changing the engines of a host.** A project keeps the engine it was started with: it is still evaluated and stopped by that engine after the default engine of the host has changed, or after the host no longer allows it. Only the projects started by a version of SRE older than this record have none: they belong to the default engine of the host, so stop them (`sre wipe`) before giving the host another default.

**The labs on both engines.** The 8 labs of `lab/sre` and the 60 drafts of `lab/sre/_DRAFT_misc` were run with Docker and with Podman on the same hosts and with the very same images (the store of Podman filled from the Docker daemon, image id for image id), from an untouched project to their `final` state, and every grade element of both evaluations compared (`tests/test_docker_labs.py` with `SRE_TEST_LABS` and `SRE_TEST_LAB_RESULTS`, see *Tests*). **66 of the 68 labs gave the same result with both engines, element by element.** The two that did not:

- `nfs.py` (34 of 64 with Podman): the NFS server of the kernel cannot be started in a rootless machine. This lab has since been written again on machines that run a kernel of their own ([Machines with a kernel of their own](lab-authoring.md#machines-with-a-kernel-of-their-own-from-optsrelibumlpy-and-optsrelibuml_guestpy)), and every engine runs it;
- `quic.py` (86 of 107 with Podman): nginx does not start with `quic_bpf on`, which loads an eBPF program; the four elements of that server were lost. This lab has been written again too, with that server alone on such a machine, and every engine runs it.

No lab that comes with SRE refuses Podman today. A lab that needs more than a rootless machine gives may say so with `container_engines = ("kathara", "kathara-kvm")`: on a host that allows Podman and one of those two it runs with Docker, on the host or in a virtual machine (see [kathara-kvm engine](#kathara-kvm-engine-docker-in-a-virtual-machine)), without anyone choosing, and on a host that allows Podman alone `sre start` refuses it instead of starting a project that cannot earn its points. The labs of SRE give such machines a kernel of their own instead, which every engine runs: the machines that run `pppd` in `isp-access.py`, the controllers and the members of a domain in `samba-ad.py`, the hosts of the three Podman labs (`podman1.py` to `podman3.py`), whose rootless users need more subordinate ids than a machine of the Podman engine has.

`kubernetes.py` gets every point with both since the setup script hands the `cpuset` controller down to the machines. Six drafts give an untouched project a point or more (`ipv6.py`, `lan-attacks.py`, `openvpn.py`, `tcp.py`, `vlan.py`, `wireguard.py`): the same elements and the same points with both engines. The two labs that allow saving keep, after a save and a restore, the same elements with both engines and across them (`dhcp.py` all of them; `traceroute.py` loses the same ten in the four combinations: its `restore` state does not redo what `final` did).

The states and the evaluations take the same time with both engines. `sre start` takes longer with Podman when the lab has machines running systemd (about 7 s: the command returns once systemd is up, where Docker returns at once) and, a little, for the other labs (1021 s against 576 s for the 68 starts).

**AppArmor.** A host with AppArmor on needs nothing more. The machines run under the label of the container runtime (`crun`, or `runc`), a profile of the distribution that confines nothing, and what the labs ask of the kernel gets the same answers as on a host without AppArmor. Checked on a Debian 13 host installed from the packages, AppArmor enforcing, without Docker: 65 probes in a plain machine and in a machine running systemd, the tests of the engine, the 8 labs of `lab/sre` and 15 of the drafts that ask the most of the kernel (a nested Docker, k3s, managed switches, IPsec, WireGuard, NFQUEUE, MPLS, VXLAN, Open vSwitch) give there what they give on a host without AppArmor.

One thing follows from that label. A program of a machine whose path has a profile on the host runs under that profile, in the machine as on the host. The package `tcpdump` of Debian brings one (`/etc/apparmor.d/usr.bin.tcpdump`): under it `tcpdump` reads and writes capture files named `*.pcap` or `*.cap` and files of the home directory or of `/tmp`, nothing else (`tcpdump -w /srv/x.data`: `Permission denied`), and it takes signals from unconfined processes only. For AppArmor the processes of a machine are not unconfined, they carry the label of the runtime: `timeout 5 tcpdump …` then never ends and `kill` does nothing (Ctrl-C in a terminal works: that signal comes from the kernel). This is why the setup script adds its two lines to the site file of that profile. A profile another package of the host brings for a program the labs run in their machines would need the same lines in its own site file (on the test host only `tcpdump` and `man` had one).

### kathara-kvm engine (Docker in a virtual machine)

A third engine, for the hosts that have no Docker: with **kathara-kvm** the machines of a lab are Docker containers started through Kathara, as with the Kathara engine, but the Docker daemon runs **inside a KVM virtual machine of the host**. `sre` and the web agent stay on the host. It is meant to stand beside Podman:

```python
container_engine = "podman"
container_engines_allowed = ("podman", "kathara-kvm")     # or host by host: container_engines_allowed_by_host
```

Podman then runs every lab that accepts it, which all the labs that come with SRE do, and a lab of your own that needs the root of a kernel (one that accepts `("kathara", "kathara-kvm")` alone) is started in the virtual machine without anyone choosing; a privileged caller sends any other lab there with `sre start --engine kathara-kvm`. What it brings over Docker on the host: the root of a machine, and a privileged machine that escapes, are root in the virtual machine, not on the workstation, and **the code of a lab never runs as root** for this engine, as with Podman.

**What the host needs**: processors with hardware virtualization (KVM), the Debian packages `qemu-system-x86`, `virtiofsd`, `passt` and `uidmap`, and Kathara with the Docker SDK for Python (they are in the virtual environment of a checkout). No Docker. The engine is set up from a checkout; it is not in the Debian packages yet. `scripts/install.sh` installs those packages and runs the two commands below when asked for the engine. By hand:

```bash
sudo make kvm-setup     # the account of the virtual machine, its directory, the units of systemd
sudo make kvm-image     # the image of the virtual machine, once (or copy kvm_dir/image from a host that has it)
```

`make kvm-setup` (`scripts/kvm-setup.sh`; as root, and running it again changes nothing that is already right) creates the system account `sre-kvm` (`kvm_user`, a member of the group `kvm`) with a range of 65536 subordinate uids and gids (the users of the virtual machine on the host: the first range above those given already that holds no uid nor gid of an account or a group of the host, LDAP accounts included when the directory lists them, otherwise asked at the two ends and every 1024 ids; `KVM_SUBID_FIRST=<id>` chooses it, and is refused when its range holds one; a range given by an older set-up that holds one is said, with the commands that give another), the directory `kvm_dir` (`/var/lib/sre-kvm`, closed to everybody else, on a local disk) with the secret of the relay and a small configuration disk, and the units below. Units that run as root work for that directory (they prepare the machine at each start): the script and those units refuse a `kvm_dir` any directory above which is not root's alone, and everything in it (the secret, the configuration disk, the disks of the host) is made by the account `sre-kvm` itself, root naming no path there. **A host set up before 2026-12** has its directory in `/var/lib/sre/kvm`, inside the directory of the `sre` account, which the code of a lab runs as and which could put a directory of its own in its place: the script stops there and gives the two commands that move it (stop the units of the machine, `mv /var/lib/sre/kvm /var/lib/sre-kvm`). On a host none of whose engines needs root the script also takes the `sre` account out of the groups that open the Docker daemon **of the host**, as the set-up of the Podman engine does (*Root only at entry*). It checks that this account can enter `sre_user_public_dir`, which the virtual machine shares with the host (a home directory as `useradd` makes it is closed to the other accounts: `chmod 755`), and it orders the units of SRE that stop projects, the web agent and the wipe at shutdown, after the virtual machine, its socket and its relay (a drop-in each, `/etc/systemd/system/<unit>.d/10-sre-kvm.conf`), so that a shutdown stops them first: the agent closes its web projects, with their last evaluation, while the machine still answers. `make kvm-image` (`scripts/kvm-image-build.sh`; a few minutes, with the Internet) downloads the Debian 13 cloud image, one dated build pinned by its checksum, and starts it once: cloud-init puts in it Docker with the image store the workstations have, the network plugin of Kathara with the switch types, and the relays of SRE (the Docker API, the X displays, the published ports); AppArmor is off in it as on the workstations, and nobody can log in to it (no ssh, no password: what it has to say is in `kvm_dir/console.log`). The image is the same for every host of a site; what differs per host (the secret, the path of the shared directory, the size of the disk) is on the configuration disk. When the image is another one (`FORCE=1`, or a newer SRE), the disks of a host are made again from it at the next start of its virtual machine: the lab images it held are gone and must be preloaded again.

| Parameter (`params.py`) | Default | Meaning |
|---|---|---|
| `kvm_dir` | `sre_pub_dir` + `-kvm` (`/var/lib/sre-kvm`) | The image, the disks and the secret of the virtual machine (a local disk, never NFS). Every directory above it must be root's alone: never a place below `sre_pub_dir`, which is the `sre` account's |
| `kvm_user` | `sre-kvm` | The account that runs it: never the `sre` account, whose rights the code of a lab has |
| `kvm_memory_mb` | half of the memory of the host | Its memory at most, in MiB. Without a value: half of the memory of the host counted in whole GiB (8192 on a workstation of 16 GiB), 2048 at least. Not set aside: the host gives what the guest uses, and gets back what the guest no longer uses (`kvm_cache_mb`) |
| `kvm_spare_mb` | 256 | In the virtual machine, the memory kept out of the reach of the machines of the labs, so that a virtual machine they fill goes on answering; 0: no limit (*The memory of the virtual machine* below) |
| `kvm_cache_mb` | 512 | The file cache the guest keeps; what is above goes back to the host. 0: the guest keeps its cache, which ends up filling `kvm_memory_mb` while projects run |
| `kvm_room_check` | `True` | A lab that does not fit in the memory the virtual machine has left is not started there (*A lab that does not fit* below); `False`: it is started anyway |
| `kvm_weight_mb` | 5 | For that check, the memory one unit of the weight of a lab stands for, in MiB |
| `kvm_cpus` | half of those of the host | Its processors |
| `kvm_disk_gb` | 40 | The size of its data disk (the lab images); the file grows as it fills |
| `kvm_docker_config` | `None` | A `daemon.json` of Docker whose registry mirrors and proxies the Docker of the virtual machine gets when its image is built (*A registry mirror or a proxy* below); `None`: it pulls straight from the registries |
| `kvm_idle_seconds` | 300 | It is stopped once it runs no project and nothing has used its daemon for this long; 0: never |
| `kvm_start_timeout` | 90 | Seconds a command waits for the daemon of a virtual machine that is being started |

Run `make kvm-setup` again after changing one of them: the units carry the values, and the two about the memory of the guest are on its configuration disk, read when the virtual machine starts. `kvm_docker_config` is read by `make kvm-image` instead.

**A registry mirror or a proxy.** The Docker daemon of the virtual machine pulls the lab images itself, straight from Docker Hub: the `daemon.json` of the host means nothing to it. At a site whose hosts reach the registries through a mirror or a proxy (and where a daemon that goes straight to Docker Hub fails, for instance on a certificate of the site: `x509: certificate is valid for *.example.org`), name a `daemon.json` that has them, the one of a Docker host of the site or a file written for it:

```python
kvm_docker_config = "/etc/docker/daemon.json"
```

```json
{
  "registry-mirrors": ["https://docker-proxy.example.org"],
  "insecure-registries": ["docker-proxy.example.org"],
  "proxies": {
    "http-proxy": "http://docker-proxy.example.org",
    "https-proxy": "https://docker-proxy.example.org",
    "no-proxy": "*.example.org,10.0.0.0/16,127.0.0.0/8"
  }
}
```

`make kvm-image` gives the Docker of the image the three keys `registry-mirrors`, `insecure-registries` and `proxies` of that file, and leaves out the others, naming them (`bip`, `data-root`, … : the virtual machine sets its own); a file with none of the three, or that is not such a JSON object, stops the build before anything. They are in place during the build already (the network plugin is pulled through them), and the console of the virtual machine says them at each boot (`registry: the settings of the build (insecure-registries, proxies, registry-mirrors)`, or `registry: none`). For one build, `sudo make kvm-image KVM_DOCKER_CONFIG=<file>` takes another file, and `KVM_DOCKER_CONFIG=` (empty) none. The settings are part of the image: changing them or the file builds it again at the next `make kvm-image` (and a new image empties the image store of the virtual machine), and an image built at a site with them is copied only to the hosts of that site. The virtual machine reaches the mirror and the proxies through the network of the host and resolves their names with its resolver: an address of the host itself (`127.0.0.1`) is not reached from it.

**The memory of the virtual machine.** A program of the guest (`sre-kvm-memory`, in the image) applies two rules while the machine runs.

*The machines of the labs cannot starve the guest* (`kvm_spare_mb`). Docker creates every container of the guest in one group, and the program sets the memory limit of that group every two seconds: the memory of the guest, less what is in use outside the group and cannot be given back (the kernel, the Docker daemon), less `kvm_spare_mb`. The limit is computed, not fixed, because Docker keeps one helper process per container outside the container's own group: about 9 MiB each, so 1.3 GiB for 150 machines. When the machines of the labs reach their limit, the kernel takes memory back from them and kills among their processes only; the Docker daemon and the relays keep answering, so the projects can still be closed, and the virtual machine is well again once enough of them are. This protects the virtual machine, not the labs: a machine of a lab may lose a process, and labs at their limit are very slow. What keeps a virtual machine from being overfilled is the web site counting what it holds (`capacity = "resources"`, *A host with a virtual machine* in *Web front-end*); a class started from the command line or from a portal that counts projects has only this limit. The console of the virtual machine (`kvm_dir/console.log`) says when processes were killed:

```
sre-kvm-memory: the machines of the labs are at their limit (1932 MiB): 3 of their processes killed by the kernel
```

*The host gets back what the guest does not use* (`kvm_cache_mb`). A guest keeps in its file cache everything it has read, until its memory is full, and a host only gets back the pages a guest has freed. Every twenty seconds the program gives back the file cache above `kvm_cache_mb`, the pages used least recently first, and the freed pages return to the host. The virtual machine then holds about what its projects and its system use plus that cache, and shrinks when a project ends.

Measured on a workstation (16 GiB, a virtual machine of 4096 MiB, 2026-11-30):

| | Before | With the two rules |
|---|---|---|
| Held by the virtual machine after the preload of two images, no project | 2.6 GiB | 1.1 GiB (the guest uses 0.9) |
| With six projects of `nfs.py` as it was then (36 machines) | growing to 4.1 GiB as the guest reads files | 1.5 GiB (the guest uses 1.3) |
| After these projects are closed | unchanged until the machine stops | 1.2 GiB thirty seconds later |
| A class of 36 students (12 `nfs.py` and 12 `quic.py` in the machine, 12 `dhcp.py` with Podman), the web site counting what the machine holds | 4.1 GiB from the first minutes on | 2.4 to 2.7 GiB for most of the class, 3.9 at its fullest, 1.5 with its last project: about 1 GiB more of the host for the projects of Podman meanwhile |
| 22 students starting `quic.py`, of which the machine holds nine, for an hour | the Docker daemon silent after a few minutes and for the 20 that followed, the machine stopped by hand | the daemon lists the 140 to 170 machines in 40 to 120 ms during the whole hour and the agent goes on measuring them; the labs themselves are nearly stopped, and the kernel kills some of their processes, until projects are closed. Closing the 28 projects then took 17 s, and the machine was well thirty seconds later |

The times of the labs did not change with the two rules (same class: a start in 10 to 14 s, an evaluation in 5 to 13 s, as before).

What a virtual machine holds for labs: its memory, less what the guest takes for itself with no machine of a lab (720 MiB in a machine of 4096 MiB, 780 in one of 8192), less `kvm_spare_mb`, each container costing 9 MiB more than what it holds itself. A machine of 4096 MiB holds about nine projects of `quic.py` (8 machines: 330 MiB with those 9 MiB each) or forty of `nfs.py` (6 machines: 76 MiB); the 8192 MiB a workstation of 16 GiB gets by default hold twenty-one and ninety-four.

This is why the memory of the machine follows its host by default. A machine takes of the host what it uses and no more (the same 0.9 GiB after a preload, whatever it may take at most), so a large one costs nothing while the labs are few, and a small one makes a class wait: the class of 36 above, in a machine of 4096 MiB, had its `quic.py` students wait three minutes for room at the median, nine at most; in the 8192 MiB of the same workstation its 24 projects ran together, no student waited, the machine held 5.2 to 5.5 GiB during the class and 1.1 after it, with room left for ten more projects. (The very first class of a lab in a machine is counted with caution, 9 MiB for each machine its weight allows, until three of its projects are measured: a few students may wait a minute or two that once.)

**A lab that does not fit is not started** (`kvm_room_check`). The limit above keeps a filled virtual machine answering; it does not keep its labs working. So before any machine of a new project is made, by `sre start` or `sre restore`, whoever runs it and from where (the command line, the graphical interface, the web site), the virtual machine is asked whether the project holds. When it does not, nothing is started and the command ends with the status 5 and one line:

```
sre: this host has no room for this lab at the moment: close a project, or try again later
```

A student is told no more (not what is full, nor how the project would have run); a privileged caller reads the figures on the same line:

```
sre: this host has no room for this lab at the moment: close a project, or try again later (the virtual machine has 244 MiB left for labs (1071 available, 256 kept for its system, 570 for the projects that run, 0 for those being started); this lab needs about 332 (8 machines, weight 52))
```

What a project needs: the weight of its lab (the one `sre check` prints) by `kvm_weight_mb`, and 9 MiB per machine. What the virtual machine has left: its available memory, less `kvm_spare_mb`, less a fifth of what is in use, less what the projects being started have not taken yet. The fifth is for the projects that run: they hold less while nobody works in them than when they are evaluated (thirteen idle projects of `quic.py` held in a machine of 4096 MiB, and evaluating them together then took 280 s with processes killed; with the nine the check lets in, 16 s and none). A project that is given room counts for its whole need at first and for nothing 45 seconds later, the time its machines take to boot: the question and the note are one step made in the virtual machine, so that several projects started at the same moment cannot all take the last room. When the virtual machine cannot be asked (no image in it yet: it is empty) the lab is started; when it does not answer within 15 seconds although its daemon does, it is taken to be full.

On the web site the page of the student shows the line and tries again by itself thirty seconds later, and the refused start does not count against the limit of one start at a time. Measured on the same workstation, 22 students starting `quic.py` in a machine of 4096 MiB through a portal that counts projects (the case that left the machine dead at first): nine projects at most in the machine, nothing killed, the daemon answering in 22 to 57 ms, 17 students through in eleven minutes as the first ones finished, the five others still waiting when the test stopped asking.

**The virtual machine is there only while a project needs it.** The host reaches its Docker daemon through one unix socket, `/run/sre-kvm/docker.sock` (the `sre` account's, mode 600: the commands of SRE reach it by their uid, whatever group they work with), which systemd listens on: the first connection starts a relay, which starts the virtual machine. On a workstation the daemon answers about 9 s later, so the first lab started there takes that much longer (`nfs.py`: 20 s from nothing, 10 s when the machine runs); a lab then takes 1 to 3 s more to start than with Docker on the host, and its states and evaluations the same time. The relay ends `kvm_idle_seconds` after the last project stopped, systemd stops the virtual machine (the guest powers itself off), and nothing of it is left on the host: no process, no memory, and the KVM kernel modules it had loaded are unloaded. A machine that has just started holds 0.5 to 0.9 GiB of the memory of the host, about 1 GiB with a first project; what is left of a project in the guest when the virtual machine stops is removed at its next boot.

What keeps the virtual machine is a machine of a lab that is **alive** in it. A project whose machines have all ended (each halted by the student, or killed) does not: the virtual machine stops after `kvm_idle_seconds` like an empty one, and that project, which is still listed, has nothing left to run. The commands about it then answer at once, without starting the virtual machine for a project it no longer holds: `sre eval`, `sre state`, `sre save` and a command of a switch console say

```
sre: the machines of this project no longer run: close it and start the lab again
```

`sre connect` and `sre exec` say `Machine not running`, and `sre stop` removes the project.

| Unit (`/etc/systemd/system`) | What it is |
|---|---|
| `sre-kvm-docker.socket` | The socket of the daemon on the host; enabled, it is the only one that stays |
| `sre-kvm-relay.service` | The relay of the Docker API (as `sre-kvm`): each connection is carried to the guest, with the secret first. While it runs it also opens `/run/sre-kvm/vm/observe.sock` (`kvm_observe_socket`, in a directory of `sre-kvm` alone): the same daemon for who only watches the machine, the web agent measuring its projects. A connection made there is no use of the machine: it never keeps it running, and it cannot start it |
| `sre-kvm.service` | QEMU (as `sre-kvm`), with `sre-kvm-prepare.service` (the KVM modules, the disks), `sre-kvm-files.service` (the shared directory) and `sre-kvm-net.service` (its network) |
| `sre-kvm-display.service` | The relay of the X displays of the host |
| `sre-kvm-ports.service` | The relay of the published ports (as `sre-kvm`, without any capability), started and stopped with the virtual machine; it writes what it serves to `/run/sre-kvm-ports/ports.json` (`kvm_ports_file`) |

**VirtualBox.** KVM and VirtualBox cannot use the virtualization of the processor at the same time, and the workstations run VirtualBox for other courses. Nothing changes for VirtualBox while the virtual machine of SRE is down: the KVM modules are loaded by name when it starts (a blacklist of the site, which only stops their automatic loading, is left alone) and unloaded when it stops. While it runs, VirtualBox refuses to start a machine (`VERR_VMX_IN_VMX_ROOT_MODE`). And while a VirtualBox machine runs, a lab that needs the virtual machine is refused at once, with nothing left behind:

```
sre: this lab cannot be started while a VirtualBox machine runs on this host
```

The labs Podman runs are not concerned, and the same lab starts as soon as the VirtualBox machine is stopped.

This is the behaviour of a host where the KVM modules are loaded on demand, as on workstations that blacklist them for VirtualBox. A Debian that loads them at boot (the default) keeps them loaded, and the engine, which only unloads what it loaded, leaves them alone; with a recent kernel KVM then holds the virtualization of the processor from the boot on, and VirtualBox cannot start a machine there at all, with or without SRE.

When the virtual machine cannot be started for another reason, the command says which part failed and where to read why, in a few seconds, and nothing of the machine is left running:

```
sre: the virtual machine of this host could not be started: its network (passt) could not be started: see journalctl -u sre-kvm-net.service
```

#### What differs from Docker on the host

**Privileges.** A lab with privileged machines is handled like any other: its machines are deployed, its states applied and its grade computed after `sre` has dropped root for good. Every project belongs to the `sre` user in the virtual machine, whoever started it. A host that allows this engine alone, or with Podman, is one where root is given up before the file of a lab is imported (*Root only at entry*, in the section of the Podman engine): the Docker daemon the labs then reach is the one of the virtual machine, where being root gives nothing on the host. A Docker daemon of the host itself is kept out of reach of the account as on a Podman host: the commands work with the own group of the account, the set-up script takes the account out of the `docker` group and ends with the same check, and `sre status` tells at any time.

**Files.** The virtual machine sees one directory of the host, the public directory of the projects (`sre_user_public_dir`, which holds the `shared/` directory and the volumes of each project), through a file daemon that maps the users of the guest to the subordinate ids of `sre-kvm`. As with Podman, what the root of a machine writes there belongs on the host to an unprivileged id (the first of that range; uid 1000 of a machine is the first plus 1000), a setuid file left there gives nothing on the host, and a machine cannot read a file a student left there with mode 600. Refused for now, at the start, with a message naming the machine:

- a **private volume** (`['data', '/data', 'rw', 'private']`: its directory is in the private part of the project, which the virtual machine does not see) and a volume given as an absolute path of the host.

No lab of `lab/sre` uses one.

**Published ports.** The ports a machine with an outside interface publishes (`'ports': ['80XX:80/tcp', '53XX:53/udp']`) are published on the host as with Docker and Podman: on every IPv4 address of the host, TCP and UDP. The Docker of the virtual machine publishes them in the virtual machine, and a relay of the host, `sre-kvm-ports.service`, follows the machines of that daemon and opens the same ports on the host; each connection, and the datagrams of each client of a UDP port (a session that ends after a minute without a datagram), are carried to the virtual machine through vsock with the secret. A start waits until the relay serves the ports of its project (10 s at most, `kvm_ports_timeout`), and stops, leaving nothing, when one of them is taken on the host (`the port 8000/tcp of this host is taken: it cannot be published`). The relay runs as `sre-kvm` without any capability, so a port below the first port an account may listen on (`net.ipv4.ip_unprivileged_port_start`, 1024 by default) is refused at the start, as with rootless Podman: `the port 80/tcp is below 1024: it cannot be published on this host`; SCTP is refused too. The ports are closed when the project stops, and a project may ask the port of one that was just stopped: the connections the relay closed first still keep the port for a minute (TIME-WAIT), which is not somebody listening on it. A host set up before the relay of the ports needs `make kvm-setup` and `make kvm-image` again (the relay of the guest is in the image; a new image empties the image store of the virtual machine); until then a lab that publishes ports is refused at the start, with a message that names what is missing (the relay of the host, or the one of the image).

**The outside interface.** A `bridged` machine reaches the Internet through the virtual machine, whose own network card is served by `passt` on the host: its connections leave from an address of the host, as sockets of `sre-kvm`. The address the labs call the host (`sre_host_ip`, 172.17.0.1) is the virtual machine there. The **X displays** of the host are relayed: a connection of a machine to a port 6000 to 6099 of that address arrives on the same port of the loopback of the host (the X server of a workstation, the virtual desktops of the web site). Nothing else of the host is reachable that way: neither its other ports nor the services bound to its loopback, with one exception, names: the virtual machine resolves them through the resolver of the host, whatever it is (a server of the site, or the local stub of systemd-resolved), at an address of its own network. The network between the guest and the host is a /24 of its own (10.0.2.0/24: hosts of the site with addresses of that range are not reached from the machines of the labs; `KVM_GUEST_ADDRESS`, `KVM_GUEST_GATEWAY` and `KVM_GUEST_DNS` of the set-up script choose another one).

**Managed switches.** The same console and the same outputs (`sre connect <switch>`, `sre exec`, `switch_cmd()`, `test_switch()`): the management socket of a switch is a file of the virtual machine, which the engine asks through a small container it keeps there.

**Images.** The virtual machine has its own image store, a third one beside those of Docker and Podman: `sre preload-images` fills it like the others (`--engine kathara-kvm` for it alone; the web agent does not, unless `agent_preload_engines` or `agent_preload_engines_by_host` of `params.py` says so), and with `--from-other-stores` an image another engine of the host has is copied instead of downloaded. With `images_from_other_stores = True` in `params.py`, a project started in the virtual machine takes the images it lacks from the stores of Docker and Podman in the same way; in the other direction the store of the virtual machine is a source **only while the machine runs**: a stopped one is never started to see what it holds. `sre preload-images --from-other-stores` does start it to ask. With `images_never_copied_from = ("kathara-kvm",)` in `params.py` the store of the virtual machine is a source for neither, whether the machine runs or not; it still receives the images its projects lack.

**When the disk of the host is full.** The disk of the virtual machine (`kvm_dir/data.img`) is a file that grows as it fills, up to `kvm_disk_gb`. When the host has no space left for it, QEMU pauses the virtual machine: nothing is lost, but nothing in it answers any more. The relay of its Docker daemon sees it (it asks QEMU every few seconds) and says so: each command about a project of this engine then fails at once with `the virtual machine of this host is stopped: no space left on the disk of the host`, and a command that was waiting for an answer ends after a minute. The virtual machine is kept as it is, its projects with it, and goes on by itself within seconds once 1 GiB is free again on that disk, its clock set right (below); the journal tells both (`journalctl -u sre-kvm-relay.service`). To give up its projects instead: `systemctl stop sre-kvm.service`. The preload of the web agent stops well before that (`[preload] min_free_space` of `agent.toml`, 10 GiB by default); on a small disk, a lower `kvm_disk_gb` bounds what the virtual machine may take.

**The clock of the virtual machine.** A program of the guest (`sre-kvm-clock`, in the image) keeps its clock at the one of the host, which the kernel of the guest can read (the module `ptp_kvm`): no time server is needed. It corrects the clock before the first project starts, then every second: a virtual machine would otherwise start up to one second late, and go on late by the length of the pause after a full disk. An image built before this program (0.25.1 and older) does not have it: `make kvm-image` builds it again, and the next start of the virtual machine makes its disks from it (the images of the labs it held must then be preloaded again). On a host whose clock source is not the one of its processor (`cat /sys/devices/system/clocksource/clocksource0/current_clocksource` is not `tsc`), the kernel does not give that clock: the time servers of Debian are then the only source, if the site lets the host reach them.

**Saved projects.** A save file is the same as with the other engines, and restores with any of them. The shared directory and the volumes are restored on the host by SRE itself; what a save made with Docker holds at those places of a machine is left out.

**`sre wipe`** wipes this engine too when its virtual machine runs; a virtual machine that is down has nothing to wipe and is not started for it.

**AppArmor.** A host with AppArmor on needs nothing more. The only program of the engine that Debian confines there is `passt`, whose profile lets it create its socket under `/tmp` or in a home directory and nowhere else: the socket is in a directory of `/tmp` made for each run of the virtual machine, which belongs to `sre-kvm` alone. QEMU has no profile, the one of `virtiofsd` confines nothing, and AppArmor is off inside the virtual machine, as it is on the workstations.

**Who may reach the daemon.** Whoever reaches the Docker daemon of the virtual machine is root in it, not on the host. Its socket on the host is open to the `sre` account only (a host set up before 2026-12 has a socket open to the group `docker_gid` instead: the set-up script, run again, gives it to the account, a listening socket included; until then a command there says `permission denied` and names the script). The host and the guest talk through vsock, which has no access control (any user of the host may open a connection to a port of the guest): every relayed connection therefore starts with a secret, 32 random bytes kept in `kvm_dir/token` (mode 600) and on the configuration disk of the guest, without which the guest answers nothing.

**Many hosts from one master image.** The image is the same for every host of a site; the secret must not be. A privileged machine of a lab can read the secret of its own virtual machine (it is root there), and a secret shared by every host opens the virtual machine of each to whoever has a session on it: root over the machines of the labs running there, the hidden machines of an exam included. Each host therefore needs its own `make kvm-setup`, which makes the secret and the configuration disk with it; of `kvm_dir` only `image` is copied from one host to another, and the disks of a host (`data.img`, `system.qcow2`) are made from it at the first start of its virtual machine:

```bash
sudo make kvm-setup                                       # first: the account and the directory
sudo rsync -aS <host>:/var/lib/sre-kvm/image/ /var/lib/sre-kvm/image/
sudo chown -R sre-kvm:sre-kvm /var/lib/sre-kvm/image      # the uid of the account differs from host to host
```

(`-S` keeps the data disk sparse: 4 GB of which less than 200 MB are written; `scp` writes all of it.) When the hosts are cloned from a master image (Clonezilla, a disk image, a snapshot restored at boot), the unit `scripts/etc/sre-kvm-secret.service` does the per-host part: at boot, when `kvm_dir/token` is missing, it runs `scripts/kvm-setup.sh`, which makes a new secret and writes the configuration disk again with it, and with the memory and processors of that host when `kvm_memory_mb` or `kvm_cpus` are `None`; when the secret is there it does nothing. In the master, before its image is taken, with its virtual machine stopped (`/run/sre-kvm/state` says `stopped`), leave nothing but the image in `kvm_dir`, then install and enable the unit:

```bash
sudo sh -c 'cd /var/lib/sre-kvm && rm -rf token config.img config.sum data.img system.qcow2 disks.stamp console.log qemu.err build'
sudo install -m 0644 /opt/sre/scripts/etc/sre-kvm-secret.service /etc/systemd/system/
sudo systemctl enable sre-kvm-secret.service
```

The unit names `/var/lib/sre-kvm` and `/opt/sre`: change them for another `kvm_dir` or another place of SRE. Until it has run, a start with the engine fails (the relay has no secret to read), never with the secret of the master; a run that failed (`/opt/sre` not mounted, for instance) is in `systemctl --failed`, and the unit tries again at the next boot. A host whose `kvm_dir` comes back from a snapshot at each boot gets a new secret at each boot, which costs nothing. Without the unit, run `rm /var/lib/sre-kvm/token` and `make kvm-setup` on each clone, with its virtual machine stopped. A post-run script of Clonezilla runs in the live system of Clonezilla, where the set-up cannot run (it needs the systemd and the `/opt/sre` of the host): such a script can only mount the restored system and remove `token`, `config.img` and `config.sum` from its `kvm_dir`, the unit or `make kvm-setup` doing the rest at boot.

#### What was checked, and what was not

On a workstation (Debian 13, 12 cores, 16 GB, VirtualBox installed, AppArmor off), from a checkout: the set-up and the build of the image, run twice; with the engine as the only one of the host, the tests of `make kvm-tests` (the life of a project, save and restore with the owners of the files, switches and their console, privileged machines, the student path, `sre wipe`, and the 8 labs of `lab/sre` from an untouched project to every point) and three drafts with the grades Docker gives them on the host (`nfs.py` 64 of 64, `quic.py` 100 and its 7 bonus points, `vlan.py` 100 of 100 with its managed switch); with Podman as the default engine, `nfs.py` and `quic.py` started in the virtual machine without any option, with every point, while `latency.py` ran with Podman, a project of each engine evaluated by one `sre eval-all`, the virtual machine stopped once idle with the memory of the host back to what it was, a user without the group refused by the socket and answered nothing by the guest, a machine reaching a display of the host and nothing else of its loopback, and the exclusion with VirtualBox both ways.

On a Debian 13 host installed for the test, with AppArmor enforcing, no Docker, the KVM modules loaded at boot and names resolved by systemd-resolved (itself a virtual machine, the engine's own running inside it): the set-up and the build of the image, then the same tests of `make kvm-tests`, all passing without a single AppArmor denial, the virtual machine stopped once idle, and a start with `passt` made unusable refused in two seconds with the message above. That host is what showed the two things a workstation hid, the socket of `passt` and a resolver on the loopback.

**The web site.** A pool host with this engine serves web projects like any other; what its agent measures of the projects of the virtual machine, and how the portal counts that machine in the load of the host, is *A host with a virtual machine* in [A pool of virtual machines](web-configuration.md#a-pool-of-virtual-machines). Checked on the same workstation with an agent and a portal of the tree (Podman by default, this engine allowed, `capacity = "resources"`): the preload of the images into both stores by the agent, a project of each engine started by students through the portal and measured (the figures of the project of the machine equal to `docker stats` in it), the memory of the machine counted on the host, a terminal and an X program of a machine of the virtual machine (Wireshark on the display the agent makes), a project saved in the machine and restored, the virtual machine stopped once idle while the agent went on measuring, a project whose machines had been killed, a machine with no room left and a host without the memory the machine may take (both refused as the documentation says, the other labs still starting).

On the Debian 13 host with AppArmor on, the tree installed at `/opt/sre` with both engines set up and the agent under its unit: a web project of each engine at the same time, the lifecycle tests of both engines in that tree, and a reboot with those two projects running: the agent closed both with their last evaluation, then the wipe unit, the relay, the user manager of Podman and the virtual machine stopped, in ten seconds, and nothing was left after the boot; no AppArmor denial. That reboot is what showed that the units of SRE must be ordered after the relay too.

The unit of the cloned hosts, on a pool workstation whose `kvm_dir` comes from the master image of its room: with the secret removed it ran the set-up (4 seconds), which wrote a new secret and the configuration disk again; a second start was skipped by its condition; the virtual machine then booted and answered the relay with the new secret, and a project of `latency.py` started, ran a command and stopped. Not checked: the unit at the boot of a freshly cloned host.

Not done yet: the Debian package; the run of every lab of the drafts against Docker; private volumes; exams of the web site on such hosts; the elastic pool waking a host because a virtual machine is full.

### Dependencies

Installed by `make venv`:

| Package | Purpose |
|---------|---------|
| `kathara` | Docker lab orchestration — installed from the fork `emotchane/Kathara`, branch `main`, which adds `save_lab()` / `restore_lab()` (used by `sre save` / `sre restore`) and the modes of the collision domains (hub / switch / managed switch with VLANs / cable, used by the `mode` of a network), and whose start-up of a device no longer runs `chmod -R 777 /var/www/*` (upstream does it at every start, which undid the modes of the files a restore puts back); `git` must be available when running `make venv` |
| `cryptography` | AES-GCM encryption of save files for labs that define `save_key` |
| `pyside6` | Qt6 GUI |
| `msgpack` | Efficient binary serialization |
| `zstandard` | Archive compression |
| `graphviz` | Network topology diagrams |
| `odfpy` | LibreOffice ODS spreadsheet export |
| `fpdf2` | PDF report generation |
| `markdown` | Lab description rendering |
| `netaddr` | MAC address handling |
| `pytest` | Test runner |

Documentation builds also fetch `sphinx`, `myst-parser`, `furo`, and `pdoc` on demand.
