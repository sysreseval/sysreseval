# Overview

**SysResEval** (or **SRE**, for *Système Réseaux Évaluation*) is a software suite for managing exercise sessions and evaluations in network and system administration courses. Each lab is a small network of Linux machines, containers linked by VDE networks, run by one of three container engines: **Kathara** (Docker containers started through the [Kathara framework](https://github.com/KatharaFramework/Kathara)), **Podman** (rootless containers, no Docker on the host) or **kathara-kvm** (Kathara and Docker in a KVM virtual machine of the host); see [Installation and Setup](installation.md).[^1]

It was developed at **IUT d'Orsay, Université Paris-Saclay** (France).

[^1]: A first version was made with [Marionnet](https://www.marionnet.org/) and then rebuilt from scratch on Kathara / Docker.

SysResEval can be used by students autonomously, in supervised exercise sessions, or in time-limited evaluations.

Students work on the labs in two interfaces, which a site sets up alone or together: in a
**browser**, through the web portal (*The web portal* below), and in the desktop **GUI** of a
Linux workstation, `sysreseval`. Both run the `sre` CLI on their behalf: the GUI through the
small `sre-wrapper` helper and `sudo`, the portal through the agent of each of its pool hosts.
The instructor can also use the CLI to set up an exam, start a project for a student, connect to a machine, 
launch an eval, etc...

## Student Workflow

The student opens a *lab* in the **sysreseval** GUI, or on the Open page of the web portal.[^2] In both, a lab presents the same tabs:

- **Schema** — the network topology. By default, machines that disallow connection are drawn in red, but every lab can override colors and shapes for machines and networks. Some machines may be hidden from the diagram entirely.
- **Informations** — general background and instructions, written in Markdown.
- **Questions** — a list of items the student must complete. Each question is one of:
  - a Markdown text describing a task to perform on the machines (e.g. *configure the network on m1*),
  - a form whose fields capture specific facts (e.g. *what is the MTU of `eth0` on m1?*); fields may be free-text validated by a regexp (e.g. an IPv4 address), a multi-line text area, a dropdown, or a checkbox,
  - a free-form multi-line text answer.
  - Any of them may come with **hints**, which the student takes one at a time when stuck. They are free or cost a part of the points of the question, as the lab decides (see [Hints and penalty hints](features.md#hints-and-penalty-hints)).
- **Terminals** — an embedded shell for each machine the student is allowed to connect to. A lab may expose these as plain root shells or, for example, as a `login` prompt that restricts students to a particular user account.
- **Machines** — a status table for each machine: state, NAT network, exposed ports. The students can use it to launch separate terminals sessions to
a machine (useful when several terminal sessions are needed on one machine)
- **Networks** — the networks of the lab with their type: hub, switch or manageable switch. A manageable switch has VLANs and a console, which the students may open from this tab when the lab allows it (see [Hubs, switches and VLANs](switches.md)).
- **Evaluations** — lets the student trigger an automated evaluation of their work and view the resulting grade table.
- **Apply Configuration** — lets the student put the project into a predefined state, for example a partial correction.

The **Questions**, **Evaluations**, and **Apply Configuration** tabs are optional 
and are shown only when the lab defines them.

**Multiple labs can be open at once**, letting a course be
structured by topic instead of by session.

## Monitoring of a session

During an exercise session, an instructor can monitor a whole class, on the Watch page of the web portal or with the `sre watch` tool in a terminal:
- consult the last evaluation result of any student (evaluations run periodically — the interval is a per-project parameter, 
typically one minute — even when the student does not trigger a self-evaluation).
- be alerted about any error during evaluations or by the lack of a recent evaluation
- display a list of all "grade elements" and the max, min and average grade of the students

The grade elements shown to the instructor can differ from those the student sees during a self-evaluation. For example, 
on a static routing exercise, the instructor may see detailed items (IPv4 address, default route,
indirect route toward network A, etc.) while the student only sees a single "Configuration of machine m1".

## Running exams

sysreseval manages time-limited exams. The instructor configures
the exam — on the Exams page of the web portal, for chosen students and groups and for chosen
workstations, or with `sre set-exam` on the workstations ([Exam Administration](exam.md)) — and
sysreseval starts each student's project — either
immediately or at a scheduled time — displays a countdown,
runs periodic evaluations (by default every 60 seconds), and shows
a banner when the allotted time is up.


The instructor can change the duration during the exam, or even
after it ends — the virtual machines are not stopped at the end
(in practice, it is often easier to set a single duration
for the whole class with a `dsh` call, then adjust it
individually for students with special accommodations)

The student's final mark is the best overall grade across their
evaluations.


## Post-exam workflow

Each evaluation produces an archive file containing all of its data,
readable via `sre cat`. If a student questions their score, the
instructor can give a full explanation — for example, for a question about routing,  by showing
the output of `ip route` on m1 to reveal which routes were in place
at the time. During exams, all terminal sessions are also recorded
as asciinema files.

After the exam, the instructor can re-run the evaluation script —
for instance to adjust the relative weight of items, or to fix a
bug in the script — and then generate a per-student PDF with a
detailed item-by-item breakdown, plus a recap ODS spreadsheet (`sre outline`, or the Archives
page of the web portal, which can also send the reports and the marks to Moodle).

## The web portal

The students can work from a **browser**, without the `sysreseval` GUI and without a
remote desktop: a web site, `sre-web`, authenticates them (an LDAP directory, or anonymous
users) and shows the same tabs as the GUI — the schema, the informations, the questions, the
terminals (through WebSockets), the evaluations, the configurations to apply. The projects run
on a **pool of hosts** (servers, virtual machines, the workstations of the classrooms), whatever
their container engine, each driven by
an agent, `sre-agent`, which runs the `sre` CLI on behalf of the web users exactly as the GUI
does; a new project goes to the least loaded host, and sleeping hosts can be woken up when
the pool fills up.

The portal and the GUI do not exclude each other. Where both are set up, the classroom
workstations are the pool of the portal: a project opened in the browser by a student sitting
at a workstation runs on that workstation, where the GUI shows it too, with the same answers,
and the pages of the instructors cover the projects of both.

The instructors get a **Watch page**, the web counterpart of `sre watch`, can **open the
project of a student** to help them (both see and type in the same terminals), and can
**present** a project, their own or a student's, on the browsers of the whole class or of
chosen students: what they do on their own page is shown at once on the students' browsers.

Exams run on the portal too: its **Exams** page programs an exam for chosen students and groups,
wherever their projects run, and for chosen workstations, where the students take it in the GUI
([Exams](web-configuration.md#exams)). See [Web portal](web.md), for its installation
[The web portal](installation.md#the-web-portal) in *Installation and Setup*, and for its
configuration [Web portal configuration](web-configuration.md).


[^2]: The word *lab* comes from Kathara (and Netkit). We use *lab* and *project* interchangeably in this documentation.

