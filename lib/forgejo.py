"""Helpers of the CI/CD lab: a Forgejo forge, a forgejo-runner with its own Docker daemon, Docker hosts
deployed to over SSH (image ``sysreseval/devops13`` 1.42: Forgejo, forgejo-runner, the root filesystem
of the job containers, the action ``actions/checkout``).

The work on the forge is done by :mod:`forgejo_tool` (``lib/forgejo_tool.py``), copied to the forge's
machine by :func:`install_tool` and driven by JSON files the lab writes: the set-up (:func:`init_forge`,
:func:`setup_forge`), the actions of the solve states (:func:`run_actions`) and the snapshot the grader
reads (:func:`snapshot_cmd` → :func:`parse_snapshot` → :class:`ForgeSnapshot`).  The tool holds no
answer: a solve state writes its actions when it runs.

State side: :func:`tool_source`, :func:`install_tool`, :func:`init_forge`, :func:`setup_forge`,
:func:`run_actions`, :func:`runner_config`, :func:`start_runner`, :data:`IMPORT_JOB_IMAGE_CMD`.

Grade side: :func:`snapshot_cmd` / :func:`parse_snapshot` (the forge), :func:`deploy_probe_cmd` /
:func:`parse_deploy_probe` (a Docker host deployed to), and the accessors of :class:`RepoState`,
:class:`Run`, :class:`Job`, :class:`Pull`.
"""
import fnmatch
import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

TOOL_PATH = "/usr/local/lib/sre/forgejo_tool.py"
SPEC_PATH = "/root/.sre-forge/spec.json"
STATE_DIR = "/root/.sre-forge"
CI_DIR = "/usr/share/sre-cicd"
JOB_ROOTFS = f"{CI_DIR}/ci-job-rootfs.tar.zst"
CHECKOUT_BUNDLE = f"{CI_DIR}/actions-checkout.bundle"
JOB_IMAGE = "sre/ci-job:13"
RUNNER_DIR = "/var/lib/forgejo-runner"
FORGE_PORT = 3000
SUCCESS, FAILURE, CANCELLED, SKIPPED, WAITING, RUNNING, BLOCKED = (
    "success", "failure", "cancelled", "skipped", "waiting", "running", "blocked")
DONE = (SUCCESS, FAILURE, CANCELLED, SKIPPED)
BLOCK_MARK = "=== probe "

IMPORT_JOB_IMAGE_CMD = (
    f"docker image inspect {JOB_IMAGE} >/dev/null 2>&1 || "
    f"zstd -q -dc {JOB_ROOTFS} | docker import "
    "--change 'ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' "
    "--change 'ENV LANG=C.UTF-8' --change 'CMD [\"/bin/bash\"]' "
    f"- {JOB_IMAGE} >/dev/null")


# ---------------------------------------------------------------------------
# state side
# ---------------------------------------------------------------------------


def tool_source() -> str:
    """The source of ``lib/forgejo_tool.py``."""
    return (Path(__file__).resolve().parent / "forgejo_tool.py").read_text()


def install_tool(net_scheme, machine: str, step: int = 1):
    """Copy the tool to *machine* (``TOOL_PATH``) and create its private directory."""
    net_scheme.file(machine, TOOL_PATH, tool_source(), permissions=0o755, step=step)
    net_scheme.cmd(machine, f"install -d -m 700 {STATE_DIR}", step=step)


def _json_file(net_scheme, machine: str, path: str, value, step: int):
    net_scheme.file(machine, path, json.dumps(value, indent=1, sort_keys=True) + "\n", permissions=0o600, step=step)


def init_forge(net_scheme, machine: str, spec: dict, step: int = 1, timeout: int = 180):
    """Write the spec, then ``forgejo_tool.py init``: app.ini, database, accounts, Forgejo started."""
    _json_file(net_scheme, machine, SPEC_PATH, spec, step)
    net_scheme.cmd(machine, f"python3 {TOOL_PATH} init {SPEC_PATH}", step=step, timeout=timeout)


def setup_forge(net_scheme, machine: str, step: int = 1, timeout: int = 300):
    """``forgejo_tool.py setup``: organisations, repositories, secrets, mirror, runner registration
    (the spec written by :func:`init_forge`)."""
    net_scheme.cmd(machine, f"python3 {TOOL_PATH} setup {SPEC_PATH}", step=step, timeout=timeout)


def run_actions(net_scheme, machine: str, name: str, actions: List[dict], step: int = 1, timeout: int = 600):
    """Write *actions* to a file of the private directory and run them with the tool (a solve state:
    commits, pull requests, reviews, tags, secrets... as the accounts of the forge); the file is
    removed afterwards."""
    path = f"{STATE_DIR}/actions-{name}.json"
    _json_file(net_scheme, machine, path, actions, step)
    net_scheme.cmd(machine, f"python3 {TOOL_PATH} run {path}; status=$?; rm -f {path}; exit $status",
                   step=step, timeout=timeout, allow_error=True)


def runner_config(hosts: Dict[str, str], labels: Iterable[str] = ("docker",), capacity: int = 2) -> str:
    """The ``config.yml`` of forgejo-runner: the labels map to the job image (``docker://``), the job
    containers get the Docker socket of the runner's machine and ``--add-host`` for *hosts*
    (``{name: address}``: no DNS in the lab), no cache server."""
    add_hosts = " ".join(f"--add-host={name}:{ip}" for name, ip in sorted(hosts.items()))
    label_list = ", ".join(json.dumps(f"{label}:docker://{JOB_IMAGE}") for label in labels)
    return f"""log:
  level: info
runner:
  file: .runner
  capacity: {int(capacity)}
  timeout: 1h
  fetch_timeout: 5s
  fetch_interval: 2s
  labels: [{label_list}]
cache:
  enabled: false
container:
  network: ""
  privileged: false
  options: "{add_hosts}"
  workdir_parent:
  valid_volumes: []
  docker_host: "automount"
  force_pull: false
  force_rebuild: false
host:
  workdir_parent:
"""


def start_runner(net_scheme, machine: str, instance: str, secret: str, name: str, hosts: Dict[str, str],
                 labels: Iterable[str] = ("docker",), capacity: int = 2, step: int = 1):
    """Register *machine* offline (the forge registered the same *secret* with ``forgejo-cli actions
    register``), write its configuration and start ``forgejo-runner.service``."""
    net_scheme.file(machine, f"{RUNNER_DIR}/config.yml", runner_config(hosts, labels, capacity),
                    owner="runner:runner", step=step)
    net_scheme.cmd(machine, f"cd {RUNNER_DIR} && rm -f .runner && runuser -u runner -- /usr/local/bin/forgejo-runner "
                            f"create-runner-file --instance {shlex.quote(instance)} --secret {shlex.quote(secret)} "
                            f"--name {shlex.quote(name)} >/dev/null 2>&1 && systemctl start forgejo-runner",
                   step=step, timeout=60)


# ---------------------------------------------------------------------------
# grade side: the snapshot of the forge
# ---------------------------------------------------------------------------


def snapshot_cmd(spec_path: str = SPEC_PATH) -> str:
    return f"python3 {TOOL_PATH} snapshot {spec_path}"


@dataclass
class Job:
    name: str
    job_id: str
    status: str
    steps: List[dict] = field(default_factory=list)
    log: List[str] = field(default_factory=list)
    runs_on: str = ""
    needs: str = ""

    def log_match(self, pattern: str) -> List[re.Match]:
        return [m for m in (re.search(pattern, line) for line in self.log) if m]


@dataclass
class Run:
    id: int
    workflow: str
    event: str
    ref: str
    sha: str
    status: str
    user: str
    created: int
    started: int
    stopped: int
    inputs: dict
    error: str
    jobs: List[Job]

    @property
    def done(self) -> bool:
        return self.status in DONE

    def job(self, name: str) -> Optional[Job]:
        for j in self.jobs:
            if j.name == name or j.job_id == name:
                return j
        return None


@dataclass
class Pull:
    number: int
    state: str
    merged: bool
    head_ref: str
    head_sha: str
    base_ref: str
    user: str
    merged_by: str
    reviews: List[dict]
    title: str = ""

    def approved_by(self, user: str) -> bool:
        return any(r.get("user") == user and r.get("state") == "APPROVED" and not r.get("dismissed")
                   for r in self.reviews)


@dataclass
class RepoState:
    name: str
    exists: bool = False
    head: str = ""
    branches: Dict[str, str] = field(default_factory=dict)
    tags: Dict[str, str] = field(default_factory=dict)
    tree: Dict[str, str] = field(default_factory=dict)
    files: Dict[str, str] = field(default_factory=dict)
    workflows: Dict[str, dict] = field(default_factory=dict)
    history: Dict[str, int] = field(default_factory=dict)
    protections: List[dict] = field(default_factory=list)
    tag_protections: List[dict] = field(default_factory=list)
    pulls: List[Pull] = field(default_factory=list)
    statuses: Dict[str, List[dict]] = field(default_factory=dict)
    secrets: List[str] = field(default_factory=list)
    runs: List[Run] = field(default_factory=list)
    releases: List[dict] = field(default_factory=list)

    # -- protections --------------------------------------------------------------------------

    def rule(self, branch: str) -> Optional[dict]:
        """The protection rule that applies to *branch* (an exact rule first, else a glob)."""
        rules = [p for p in self.protections if isinstance(p, dict)]
        for p in rules:
            if (p.get("rule_name") or p.get("branch_name")) == branch:
                return p
        for p in rules:
            if fnmatch.fnmatchcase(branch, p.get("rule_name") or p.get("branch_name") or ""):
                return p
        return None

    def tag_rule(self, tag: str) -> Optional[dict]:
        for p in self.tag_protections:
            if isinstance(p, dict) and _tag_pattern_matches(p.get("pattern", ""), tag):
                return p
        return None

    # -- workflows ----------------------------------------------------------------------------

    def workflow_jobs(self) -> List[Tuple[str, str, dict]]:
        """``(path, job id, job)`` of every job of the workflow files of the head of main."""
        found = []
        for path, wf in sorted(self.workflows.items()):
            if isinstance(wf, dict) and isinstance(wf.get("jobs"), dict):
                for jid, job in wf["jobs"].items():
                    found.append((path, jid, job))
        return found

    def jobs_running(self, pattern: str) -> List[Tuple[str, str, dict]]:
        """The jobs one of whose steps runs a command matching *pattern* (a regular expression)."""
        rx = re.compile(pattern)
        return [(p, jid, job) for p, jid, job in self.workflow_jobs()
                if any(rx.search(s.get("run") or "") for s in job.get("steps", []))]

    def workflow_events(self, path: str) -> List[str]:
        wf = self.workflows.get(path)
        return sorted((wf or {}).get("on") or {}) if isinstance(wf, dict) else []

    def workflow_text(self) -> str:
        return "\n".join(text for path, text in sorted(self.files.items())
                         if re.match(r"\.(forgejo|gitea|github)/workflows/", path))

    # -- runs ---------------------------------------------------------------------------------

    def runs_of(self, sha: Optional[str] = None, ref: Optional[str] = None, event: Optional[str] = None,
                workflow: Optional[str] = None) -> List[Run]:
        """The runs (newest first) of a commit, a ref (``refs/heads/main``, ``refs/tags/v1.0.0``), an
        event and a workflow file name."""
        return [r for r in self.runs
                if (sha is None or r.sha == sha) and (ref is None or r.ref == ref)
                and (event is None or r.event == event) and (workflow is None or r.workflow == workflow)]

    def head_runs(self, event: str = "push") -> List[Run]:
        """The runs of the head of main for *event*, the newest of each workflow."""
        seen, result = set(), []
        for r in self.runs_of(sha=self.head, event=event):
            if r.workflow not in seen:
                seen.add(r.workflow)
                result.append(r)
        return result

    def head_jobs(self, event: str = "push") -> List[Job]:
        return [j for r in self.head_runs(event) for j in r.jobs]

    def head_job(self, name: str, event: str = "push") -> Optional[Job]:
        for j in self.head_jobs(event):
            if j.name == name or j.job_id == name:
                return j
        return None

    def head_green(self, event: str = "push") -> bool:
        """At least one run on the head of main for *event*, each (the newest per workflow) a success."""
        runs = self.head_runs(event)
        return bool(runs) and all(r.status == SUCCESS for r in runs)

    # -- statuses and pull requests -----------------------------------------------------------

    def statuses_of(self, sha: str) -> List[dict]:
        return list(self.statuses.get(sha, []))

    def status_contexts(self) -> List[str]:
        return sorted({s["context"] for lst in self.statuses.values() for s in lst})

    def pulls_from(self, head_ref: str, base_ref: str = "main") -> List[Pull]:
        return [p for p in self.pulls if p.head_ref == head_ref and p.base_ref == base_ref]

    def merged_pulls(self, base_ref: str = "main") -> List[Pull]:
        return [p for p in self.pulls if p.merged and p.base_ref == base_ref]

    def release(self, tag: str) -> Optional[dict]:
        for r in self.releases:
            if r.get("tag") == tag:
                return r
        return None


def _tag_pattern_matches(pattern: str, tag: str) -> bool:
    """Forgejo's tag protections: a glob, or a regular expression between slashes."""
    if len(pattern) > 1 and pattern.startswith("/") and pattern.endswith("/"):
        try:
            return re.search(pattern[1:-1], tag) is not None
        except re.error:
            return False
    return fnmatch.fnmatchcase(tag, pattern)


@dataclass
class ForgeSnapshot:
    ok: bool = False
    time: int = 0
    setup_time: int = 0
    repos: Dict[str, RepoState] = field(default_factory=dict)
    packages: Dict[str, dict] = field(default_factory=dict)
    images: Dict[str, dict] = field(default_factory=dict)
    tokens: Dict[str, List[dict]] = field(default_factory=dict)
    old_tokens: Dict[str, Optional[int]] = field(default_factory=dict)
    org_secrets: Dict[str, List[str]] = field(default_factory=dict)

    def repo(self, name: str) -> RepoState:
        return self.repos.get(name) or RepoState(name=name)

    def package_versions(self, owner: str, name: str) -> Dict[str, dict]:
        return ((self.packages.get(owner) or {}).get(name.lower()) or {}).get("versions") or {}

    def image(self, image: str, tag: str) -> dict:
        return self.images.get(f"{image}:{tag}") or {}

    def tokens_of(self, user: str) -> List[dict]:
        return list(self.tokens.get(user, []))


def _job(d: dict) -> Job:
    return Job(name=str(d.get("name", "")), job_id=str(d.get("job_id", "")), status=str(d.get("status", "")),
               steps=list(d.get("steps") or []), log=list(d.get("log") or []), runs_on=str(d.get("runs_on", "")),
               needs=str(d.get("needs", "")))


def _run(d: dict) -> Run:
    return Run(id=int(d.get("id", 0)), workflow=str(d.get("workflow", "")), event=str(d.get("event", "")),
               ref=str(d.get("ref", "")), sha=str(d.get("sha", "")), status=str(d.get("status", "")),
               user=str(d.get("user", "")), created=int(d.get("created") or 0), started=int(d.get("started") or 0),
               stopped=int(d.get("stopped") or 0), inputs=dict(d.get("inputs") or {}), error=str(d.get("error", "")),
               jobs=[_job(j) for j in d.get("jobs") or []])


def _pull(d: dict) -> Pull:
    return Pull(number=int(d.get("number", 0)), state=str(d.get("state", "")), merged=bool(d.get("merged")),
                head_ref=str(d.get("head_ref", "")), head_sha=str(d.get("head_sha", "")),
                base_ref=str(d.get("base_ref", "")), user=str(d.get("user") or ""),
                merged_by=str(d.get("merged_by") or ""), reviews=list(d.get("reviews") or []),
                title=str(d.get("title", "")))


def _repo(name: str, d: Optional[dict]) -> RepoState:
    if not isinstance(d, dict):
        return RepoState(name=name)
    return RepoState(
        name=name, exists=True, head=str(d.get("head", "")), branches=dict(d.get("branches") or {}),
        tags=dict(d.get("tags") or {}), tree=dict(d.get("tree") or {}), files=dict(d.get("files") or {}),
        workflows=dict(d.get("workflows") or {}), history=dict(d.get("history") or {}),
        protections=list(d.get("protections") or []) if isinstance(d.get("protections"), list) else [],
        tag_protections=list(d.get("tag_protections") or []) if isinstance(d.get("tag_protections"), list) else [],
        pulls=[_pull(p) for p in d.get("pulls") or []], statuses=dict(d.get("statuses") or {}),
        secrets=[s.get("name", "") for s in d.get("secrets") or []], runs=[_run(r) for r in d.get("runs") or []],
        releases=list(d.get("releases") or []))


def parse_snapshot(out: str) -> ForgeSnapshot:
    """The JSON line of :func:`snapshot_cmd` (the last line that parses); an empty snapshot
    (``ok`` false) for anything else, the placeholder of the first pass of ``grade()`` included."""
    doc = None
    for line in reversed((out or "").splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                doc = json.loads(line)
                break
            except ValueError:
                continue
    if not isinstance(doc, dict):
        return ForgeSnapshot()
    return ForgeSnapshot(
        ok=True, time=int(doc.get("time") or 0), setup_time=int((doc.get("state") or {}).get("setup") or 0),
        repos={name: _repo(name, value) for name, value in (doc.get("repos") or {}).items()},
        packages=dict(doc.get("packages") or {}), images=dict(doc.get("images") or {}),
        tokens=dict(doc.get("tokens") or {}), old_tokens=dict(doc.get("old_tokens") or {}),
        org_secrets=dict(doc.get("org_secrets") or {}))


def status_pattern_matches(pattern: str, context: str) -> bool:
    """A required status check of a branch protection: a glob on the context of a commit status
    (``ci / test (pull_request)``)."""
    return fnmatch.fnmatchcase(context, pattern)


# ---------------------------------------------------------------------------
# grade side: a Docker host deployed to
# ---------------------------------------------------------------------------


def deploy_probe_cmd(port: int = 8080, user: str = "deploy") -> str:
    """The containers of a Docker host, what its application answers on *port* (``/`` and the HTTP
    status of ``/health``), the SSH logins of *user* with a key and the keys it accepts."""
    probes = {
        "containers": "docker ps --no-trunc --format '{{json .}}' 2>/dev/null",
        "app": f"curl -s -m 4 http://127.0.0.1:{int(port)}/",
        "health": f"curl -s -o /dev/null -m 4 -w '%{{http_code}}' http://127.0.0.1:{int(port)}/health",
        "ssh": f"journalctl -u ssh --no-pager -o short-unix 2>/dev/null | grep -F 'Accepted publickey for {user} from' "
               "| tail -n 30",
        "keys": f"grep -c '^ssh-\\|^ecdsa-' /home/{user}/.ssh/authorized_keys 2>/dev/null",
    }
    # an `echo` before each marker: curl prints no final newline, and the marker would end its line
    return "; ".join(f"echo; echo '{BLOCK_MARK}{key}'; {{ {cmd}; }} 2>&1" for key, cmd in probes.items()) + "; true"


def _blocks(out: str) -> Dict[str, str]:
    blocks, key, lines = {}, None, []
    for line in (out or "").splitlines():
        if line.startswith(BLOCK_MARK):
            if key is not None:
                blocks[key] = "\n".join(lines).strip()
            key, lines = line[len(BLOCK_MARK):].strip(), []
        elif key is not None:
            lines.append(line)
    if key is not None:
        blocks[key] = "\n".join(lines).strip()
    return blocks


@dataclass
class DeployState:
    containers: List[dict] = field(default_factory=list)
    app: dict = field(default_factory=dict)
    health: int = 0
    logins: List[Tuple[int, str]] = field(default_factory=list)   # (unix time, source address)
    keys: int = 0

    def running_images(self) -> List[str]:
        return [c.get("Image", "") for c in self.containers if c.get("State", "running") == "running"]

    def runs_image(self, image: str) -> bool:
        return image in self.running_images()

    def logins_from(self, address: str) -> List[int]:
        return [t for t, src in self.logins if src == address]


def parse_deploy_probe(out: str) -> DeployState:
    b = _blocks(out)
    containers = []
    for line in (b.get("containers") or "").splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                containers.append(json.loads(line))
            except ValueError:
                pass
    try:
        app = json.loads(b.get("app") or "")
        app = app if isinstance(app, dict) else {}
    except ValueError:
        app = {}
    try:
        health = int((b.get("health") or "0").strip()[-3:])
    except ValueError:
        health = 0
    logins = []
    for line in (b.get("ssh") or "").splitlines():
        m = re.match(r"^(\d+)(?:\.\d+)?\s.*Accepted publickey for \S+ from (\S+) port", line)
        if m:
            logins.append((int(m.group(1)), m.group(2)))
    try:
        keys = int((b.get("keys") or "0").strip().splitlines()[-1])
    except (ValueError, IndexError):
        keys = 0
    return DeployState(containers=containers, app=app, health=health, logins=logins, keys=keys)


def git_blob_sha(text: str) -> str:
    """The id git gives a file of content *text* (``git hash-object``)."""
    import hashlib
    data = text.encode()
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
