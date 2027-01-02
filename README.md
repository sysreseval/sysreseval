<p align="right">
  <strong>English</strong> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a>
</p>

<p align="center">
  <img src="graphics/sysreseval.svg" alt="SysResEval logo" width="140">
</p>

<h1 align="center">SysResEval (SRE)</h1>

<p align="center">
  <a href="https://sysreseval.github.io">Home page</a> ·
  <a href="https://sysreseval.github.io/sysreseval/html/main/index.html">Main docs (HTML)</a> ·
  <a href="https://sysreseval.github.io/sysreseval/html/api/index.html">API reference</a> ·
  <a href="docs/documentation.pdf">PDF manual</a>
</p>

---

**SysResEval** (*Système Réseaux Évaluation*, shortened to **SRE**) is an open-source software suite for teaching and managing exercise sessions and evaluations in [network and system administration courses](https://sysreseval.github.io/sysreseval/html/main/labs.html).
Each "lab" or project is a small virtual network of Linux machines: containers linked by VDE networks. Three **container engines** run them, and a host uses one of them or several:

- **Podman** — rootless [Podman](https://podman.io) containers of an unprivileged account: no Docker on the host, the root of a machine is an ordinary user there, and the code of a lab never runs as root;
- **Kathara** — Docker containers on the host, started through the [Kathara framework](https://github.com/KatharaFramework/Kathara);
- **kathara-kvm** — Kathara and Docker inside a KVM virtual machine, on a host without Docker.

The project started with Docker, through Kathara, and was then ported to rootless Podman. A few labs need a kernel of their own (NFS, PPP…) and could not run there: kathara-kvm was added for them. These labs now start that kernel inside their machines, with User Mode Linux, an ordinary process that works the same with every engine. All the labs therefore run on Podman, and kathara-kvm is no longer needed; it remains an option for a site's own labs that need the root of a kernel. See the [installation guide](docs/sphinx/installation.md).

Students work on the labs **in a browser, through the web portal**, and **in the desktop GUI of a workstation**: two interfaces on the same labs, with the same tabs and the same grading. A site sets up one of them, or both.
Instructors monitor the sessions and run time-limited exams with automatic, reproducible grading, from the pages of the portal or from the command line.

It is developed at the **IUT d'Orsay, Université Paris-Saclay**.

## Highlights

- **What a lab shows.** In the browser as in the GUI, a project has the same tabs:
  - **Schema** — the network topology (some machines may disallow connection (in red) or be hidden)
  - **Informations** — general background and instructions, written in Markdown.
  - **Questions** — a list of items the student must complete. Each question is one of:
    - a Markdown text describing a task to perform on the machines (e.g. *configure the network on m1*),
    - a form whose fields capture specific facts (e.g. *what is the MTU of `eth0` on m1?*); fields may be free-text validated by a regexp (e.g. an IPv4 address), a dropdown, or a checkbox,
    - a free-form multi-line text answer.
    - Any of them may come with **hints**, which the student takes one at a time when stuck. They are free or cost a part of the points of the question, as the lab decides (see [Hints and penalty hints](https://sysreseval.github.io/sysreseval/html/main/features.html#hints-and-penalty-hints)).
  - **Terminals** — an embedded shell for each machine the student is allowed to connect to. A lab may expose these as plain root shells or, for example, as a `login` prompt that restricts students to a particular user account.
  - **Machines** — a status table for each machine: state, NAT network, exposed ports. The students can use it to launch separate terminals sessions to
  a machine (useful when several terminal sessions are needed on one machine)
  - **Networks** — the networks of the lab with their type: hub, switch, manageable switch (with VLANs and a console the students may open when the lab allows it) or cable (a cable between two machines, drawn on the schema as a line with its name in the middle).
  - **Evaluations** — lets the student trigger an automated evaluation of their work and view the resulting grade table.
  - **Apply Configuration** — lets the student put the project into a predefined state, for example a partial correction.
- **Machines.** The machines of a lab are containers, and any Docker or Podman image that includes Python 3 can be used. SysResEval provides several images based on Debian 13, with different software for each subject: routing, web servers, databases, monitoring, DevOps, security… A new lab can use another image. Some machines are visible, but students cannot connect to them. Others are hidden, such as a probe that listens to a network. A lab can even hide whole networks: in the nftables labs, the student's firewall rules are copied to a hidden mirror of the network and tested there with real traffic.
- **Hubs, switches, VLANs and cables.** Each network of a lab is a hub, a switch, a manageable switch with VLANs (access and trunk ports) and a management console, or a cable between two machines: a line on the schema, with its name, and each machine sees the other end go down. A hub can also be drawn as a cable, so that the hidden machines of the grading can be plugged into it. States and grading can drive and read the switches.
- **Multiple labs open at once.** Course content can be organised by topic rather than by session — students can keep several projects running and switch between them.
- **Live classroom monitoring.** Instructors watch the whole class in real time, on the Watch page of the portal or with `sre watch` in a terminal: each student's latest evaluation and grading errors, and per-item min/max/average statistics across the class.
- **Helping and demonstrating, on the portal.** An instructor opens a student's project to help — both see and type in the same terminals — and presents a project, their own or a student's, on the browsers of the whole class or of chosen students, who follow what the instructor does on their own page (tabs, terminals, questions). A BigBlueButton conference can run in a window over the pages of the site.
- **Time-limited exams.** An exam is programmed on the Exams page of the portal — for chosen students and groups, wherever their projects run, and for chosen workstations — or with `sre set-exam` on the workstations. In both interfaces each student's project is started (immediately or at a scheduled time), a countdown is shown, periodic evaluations run, and an end-of-exam banner is posted. The duration can be adjusted on the fly, per student — useful for accommodations.
- **Reproducible grading and post-exam tooling.** Each evaluation is archived as a compressed msgpack file capturing the project data, raw command outputs, student answers, and per-item grades — inspect any archive with `sre cat`; the Archives page of the portal lists the evaluations of every pool host with their detail.
If a grading bug surfaces after the fact, `sre re-eval` re-runs the scoring against an updated script. The per-student PDF reports and the recap ODS spreadsheet come from `sre outline` or from the Archives page, which can also send the reports and the marks to Moodle. During exams, every terminal session is also saved as an asciinema cast for later review.
- **Internationalisable.** The interface (GUI, CLI, web site) ships in English, French and German, the labs in French and English; tools (`prepare-sre-translations`, `add-sre-translations`) make multilingual authoring straightforward.

## The web portal and the desktop GUI

SRE has two interfaces. Neither replaces the other: a site sets up the web portal, the desktop GUI, or both, and where both are set up they share the hosts, the projects and the instructors' tools.

| | Web portal (`sre-web`) | Desktop GUI (`sysreseval`) |
|---|---|---|
| **The student uses** | a browser, from anywhere | the application, in a session on a Linux workstation |
| **The labs run** | on a pool of hosts: servers, virtual machines, the classroom workstations | on that workstation |
| **Sign-in** | an LDAP directory, or anonymous access | the account of the session |

The instructor's tools do not depend on the interface the students use: the pages of the portal and the `sre` command-line tool both serve an instructor whose students work in a browser, in the GUI, or in both.

Both interfaces drive the same command-line tool, `sre`: the labs, the projects and the grading are the same.

```
browser ──HTTPS──► sre-web (the portal) ──► sre-agent (one per pool host) ──┐
                                                                            ├──► sre ──► the machines of the lab
sysreseval (the desktop GUI) ──► sre-wrapper + sudo ────────────────────────┘
```

Three set-ups:

- **The portal alone.** One server is enough: the machine of the portal can be its own pool host. More hosts join the pool as the classes grow, a new project goes to the least loaded one, and sleeping hosts are woken up when the pool fills up.
- **The GUI alone.** A classroom of Linux workstations, without any web site.
- **Both together.** The classroom workstations are the pool of the portal.
  - **Students** open a lab in the GUI of their workstation or in a browser, in class or at home. A project opened in the browser by a student sitting at a workstation runs on that workstation, where it can be open in the GUI and in the browser at the same time: the answers typed in one show in the other. With the saved projects of the site, a project saved in one interface is restored in the other.
  - **Instructors** follow both in the same place: the Watch page lists every running project of the pool, whichever interface started it, and who is connected (the browsers, and the users sitting in the GUI), and the Archives page holds the evaluations of both. One exam is taken in the browser by some students and in the GUI, at the keyboard of chosen workstations, by others.
  - **The workstations** are switched on and off by the portal as the projects come and go. It wakes a sleeping workstation up when one is needed to start a project. It places no web project of another user on a workstation somebody sits at. It can *drain* a workstation — no new project goes there — and shuts it down once no project and no user remain on it.


## Example

<p align="center">
  <img src="docs/demo1.gif" alt="SysResEval demo" width="800">
</p>
<p align="center">
  A lab in the desktop GUI; the pages of the web portal show the same tabs.<br>
  <a href="https://github.com/sysreseval/sysreseval/raw/main/docs/demo1.mp4">Download the full-quality video (MP4)</a>
</p>


## Installation

SRE runs on Linux (Debian/Ubuntu, any other distros with manual dependency installation). 
The first step is the same for every set-up; the web portal comes on top of it, at once or later.

```bash
git clone https://github.com/sysreseval/sysreseval /opt/sre
cd /opt/sre
sudo ./scripts/install.sh        # a host that runs labs: interactive — ~10 questions
sudo ./scripts/install-web.sh    # the web portal: guided, offered by install.sh at its end
```

### The hosts that run the labs

A workstation where students sit, a pool host of the portal, or a machine that is both. 
`scripts/install.sh` brings the container engine, the `sre` CLI and the desktop GUI: it creates the `sre` system user, drops a sudoers rule, builds the C wrapper and Python venv, raises the kernel inotify limits, and (optionally) installs a `.desktop` entry, bash completion, and a `sre-preload-images.service` systemd unit. 
Production deployments live under `/opt/sre` and are typically shared across a classroom via NFS. 
On Debian 13 and 14 the packages `sysreseval` (Docker through Kathara) or `sysreseval-podman` (without Docker) install the same from the apt repository of the project.

### The web portal

`scripts/install-web.sh` sets a whole site up from a few questions: the portal, a reverse proxy (nginx or Apache) with its certificate and, as you answer, the sign-in with an LDAP directory, a MariaDB database and the pool hosts — on the machine itself or as a Docker Compose stack. 
The machine of the portal may be one that only serves the site: it then needs neither a container engine nor the labs, and `scripts/install.sh` is not run there. 
Every other pool host gets an agent: `install-web.sh add-host` on the portal, then `install-web.sh agent --bundle` on the host (`scripts/make-web-hosts.sh` writes the configuration of the hosts of a whole site at once). 
A site that already uses the desktop GUI adds the portal this way: its workstations become the pool and keep their GUI. 
The Debian packages are `sysreseval-web` (the portal) and `sysreseval-agent` (a pool host).

See **[The web portal](https://sysreseval.github.io/sysreseval/html/main/installation.html#the-web-portal)** in the installation guide for the set-up, and **[Web portal](https://sysreseval.github.io/sysreseval/html/main/web-configuration.html)** for the configuration.

### Post-install set-up

On the workstations where students sit, see **[docs/sphinx/installation.md](docs/sphinx/installation.md)** for:
- configure X to listen to TCP port 6000,
- restricting student access to Docker during exams,
- sharing archive directories for live monitoring,
- pre-loading Docker images to avoid a network meltdown when an exam starts.

Full step-by-step setup, manual install, post-install steps and the choice of the container engines (Podman, Kathara, kathara-kvm: the installer asks which ones, and the Debian package `sysreseval-podman` installs SRE without Docker) are documented in **[docs/sphinx/installation.md](docs/sphinx/installation.md)**.


## Documentation

- **Current labs:** [the 125 labs, by subject](https://sysreseval.github.io/sysreseval/html/main/labs.html): **20 published labs** and **105 draft labs**
- **Using it:** [Overview](https://sysreseval.github.io/sysreseval/html/main/overview.html) · [Web portal](https://sysreseval.github.io/sysreseval/html/main/web.html) · [Desktop GUI](https://sysreseval.github.io/sysreseval/html/main/gui.html)
- **Exams:** [on the portal](https://sysreseval.github.io/sysreseval/html/main/web-configuration.html#exams) · [on the workstations](https://sysreseval.github.io/sysreseval/html/main/exam.html) · [exam reference](https://sysreseval.github.io/sysreseval/html/main/exam-reference.html)
- **Authoring labs:** [Authoring labs](https://sysreseval.github.io/sysreseval/html/main/lab-authoring.html) · [hubs, switches and VLANs](https://sysreseval.github.io/sysreseval/html/main/switches.html) · [translations](https://sysreseval.github.io/sysreseval/html/main/translations.html)
- **Installing and reference:** [Installation & deployment](https://sysreseval.github.io/sysreseval/html/main/installation.html) · [CLI reference](https://sysreseval.github.io/sysreseval/html/main/cli.html) · [Runtime & internals](https://sysreseval.github.io/sysreseval/html/main/internals.html)
