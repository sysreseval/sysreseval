"""lib/forgejo.py and lib/forgejo_tool.py without a forge: the parsers and accessors of the grader on
hand-written snapshots, the runner's configuration, the deploy probe, and the parts of the tool that
need only git (the seeding of a history, a commit, the snapshot's refs and history counts) against local
bare repositories standing in for the forge's."""
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
import yaml

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import forgejo as fj  # noqa: E402
import forgejo_tool as tool  # noqa: E402

HEAD = "a" * 40
OLD = "b" * 40
TAG_SHA = "c" * 40

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is needed")


def _snapshot(**repo_overrides):
    repo = {
        "head": HEAD, "branches": {"main": HEAD, "feature/x": OLD}, "tags": {"v1.0.0": TAG_SHA},
        "tree": {"calc.py": "1" * 40}, "files": {".forgejo/workflows/ci.yml": "name: ci\n"},
        "workflows": {".forgejo/workflows/ci.yml": {
            "name": "ci", "on": {"push": None, "pull_request": None},
            "jobs": {"lint": {"name": "lint", "runs_on": "docker", "needs": [],
                              "steps": [{"name": "", "uses": "actions/checkout@v4", "run": ""},
                                        {"name": "flake8", "uses": "", "run": "flake8 ."}]},
                     "test": {"name": "unit tests", "runs_on": "docker", "needs": ["lint"],
                              "steps": [{"name": "pytest", "uses": "", "run": "python3 -m pytest -v"}]}}}},
        "history": {"leaked_token": 2},
        "protections": [{"rule_name": "main", "enable_push": False, "required_approvals": 1,
                         "enable_status_check": True, "status_check_contexts": ["ci / unit tests (pull_request)"]},
                        {"rule_name": "release/*", "enable_push": True, "required_approvals": 0}],
        "tag_protections": [{"pattern": "v*", "users": ["bob"], "teams": []},
                            {"pattern": "/^rc-[0-9]+$/", "users": ["alice"], "teams": []}],
        "pulls": [{"number": 1, "state": "closed", "merged": True, "head_ref": "docs/x", "head_sha": OLD,
                   "base_ref": "main", "user": "alice", "merged_by": "alice",
                   "reviews": [{"user": "bob", "state": "APPROVED", "official": True, "dismissed": False}]},
                  {"number": 2, "state": "open", "merged": False, "head_ref": "feature/x", "head_sha": OLD,
                   "base_ref": "main", "user": "alice", "merged_by": None,
                   "reviews": [{"user": "bob", "state": "APPROVED", "dismissed": True}]}],
        "statuses": {HEAD: [{"context": "ci / lint (push)", "state": "success", "creator": ""},
                            {"context": "notify", "state": "success", "creator": "ci-bot"}],
                     OLD: [{"context": "ci / unit tests (pull_request)", "state": "failure", "creator": ""}]},
        "secrets": [{"name": "BOT_TOKEN", "created": 5}],
        "runs": [
            {"id": 5, "workflow": "ci.yml", "event": "push", "ref": "refs/heads/main", "sha": HEAD,
             "status": "success", "user": "alice", "created": 50, "started": 51, "stopped": 60, "inputs": {},
             "error": "", "jobs": [{"name": "lint", "job_id": "lint", "status": "success", "log": []},
                                   {"name": "unit tests", "job_id": "test", "status": "success",
                                    "log": ["============================== 4 passed in 0.02s"]}]},
            {"id": 4, "workflow": "ci.yml", "event": "push", "ref": "refs/heads/main", "sha": HEAD,
             "status": "failure", "user": "alice", "created": 40, "jobs": []},
            {"id": 3, "workflow": "deploy.yml", "event": "push", "ref": "refs/heads/main", "sha": HEAD,
             "status": "success", "user": "alice", "created": 45, "jobs": []},
            {"id": 2, "workflow": "production.yml", "event": "workflow_dispatch", "ref": "refs/heads/main",
             "sha": HEAD, "status": "success", "user": "alice", "created": 30, "inputs": {"version": "v1.0.0"},
             "jobs": []},
            {"id": 1, "workflow": "production.yml", "event": "push", "ref": "refs/tags/v1.0.0", "sha": TAG_SHA,
             "status": "success", "user": "bob", "created": 20, "jobs": []}],
        "releases": [{"tag": "v1.0.0", "assets": [{"name": "t.tar.gz", "members": ["t-v1/toolkit/__init__.py"]}]}],
    }
    repo.update(repo_overrides)
    doc = {"time": 100, "state": {"setup": 10}, "repos": {"acme/calc": repo, "acme/gone": None},
           "packages": {"acme": {"api": {"versions": {HEAD: {"manifests": ["sha256:1"]},
                                                      "latest": {"manifests": ["sha256:1"]}}}}},
           "images": {f"acme/api:{HEAD}": {"labels": {"org.opencontainers.image.revision": HEAD}}},
           "tokens": {"ci-bot": [{"name": "notify-ci", "created": 90}]},
           "old_tokens": {"leaked": 401}, "org_secrets": {"acme": []}}
    return "some noise\n" + json.dumps(doc) + "\n"


class TestParseSnapshot:
    def test_placeholder_and_garbage(self):
        for out in ("", "Traceback (most recent call last):\n  ...", "{not json"):
            snap = fj.parse_snapshot(out)
            assert snap.ok is False
            assert snap.repo("acme/calc").exists is False
            assert snap.repo("acme/calc").head_green() is False

    def test_top_level(self):
        snap = fj.parse_snapshot(_snapshot())
        assert snap.ok and snap.time == 100 and snap.setup_time == 10
        assert snap.repo("acme/gone").exists is False
        assert snap.old_tokens == {"leaked": 401}
        assert snap.package_versions("acme", "API")[HEAD] == {"manifests": ["sha256:1"]}
        assert snap.package_versions("acme", "nothing") == {}
        assert snap.image("acme/api", HEAD)["labels"]["org.opencontainers.image.revision"] == HEAD
        assert snap.image("acme/api", "latest") == {}
        assert snap.tokens_of("ci-bot")[0]["name"] == "notify-ci"

    def test_protections(self):
        repo = fj.parse_snapshot(_snapshot()).repo("acme/calc")
        assert repo.rule("main")["required_approvals"] == 1
        assert repo.rule("release/1.0")["rule_name"] == "release/*"
        assert repo.rule("dev") is None
        assert repo.tag_rule("v1.2.0")["users"] == ["bob"]
        assert repo.tag_rule("rc-12")["users"] == ["alice"]
        assert repo.tag_rule("rc-x") is None
        assert repo.tag_rule("1.0") is None

    def test_an_error_instead_of_the_protections(self):
        repo = fj.parse_snapshot(_snapshot(protections={"error": "HTTP 500"},
                                           tag_protections={"error": "x"})).repo("acme/calc")
        assert repo.rule("main") is None and repo.tag_rule("v1") is None

    def test_workflows(self):
        repo = fj.parse_snapshot(_snapshot()).repo("acme/calc")
        assert [jid for _, jid, _ in repo.workflow_jobs()] == ["lint", "test"]
        assert [job["name"] for _, _, job in repo.jobs_running(r"\bpytest\b")] == ["unit tests"]
        assert [jid for _, jid, _ in repo.jobs_running(r"\bflake8\b")] == ["lint"]
        assert repo.workflow_events(".forgejo/workflows/ci.yml") == ["pull_request", "push"]
        assert repo.workflow_events("nothing.yml") == []
        assert repo.workflow_text() == "name: ci\n"

    def test_runs(self):
        repo = fj.parse_snapshot(_snapshot()).repo("acme/calc")
        # the newest run of each workflow on the head of main
        assert [r.id for r in repo.head_runs("push")] == [5, 3]
        assert repo.head_green("push")
        assert repo.head_job("test").name == "unit tests"
        assert repo.head_job("unit tests").job_id == "test"
        assert repo.head_job("deploy") is None
        assert [int(m.group(1)) for m in repo.head_job("test").log_match(r"(\d+) passed")] == [4]
        assert [r.id for r in repo.runs_of(ref="refs/tags/v1.0.0", event="push")] == [1]
        assert repo.runs_of(event="workflow_dispatch")[0].inputs == {"version": "v1.0.0"}
        assert repo.runs_of(sha=HEAD, workflow="deploy.yml")[0].done
        assert repo.runs[0].job("lint").status == fj.SUCCESS and repo.runs[0].job("nothing") is None

    def test_head_green_needs_every_workflow(self):
        runs = json.loads(_snapshot().splitlines()[1])["repos"]["acme/calc"]["runs"]
        runs[2]["status"] = "failure"   # deploy.yml, the newest of its workflow
        assert not fj.parse_snapshot(_snapshot(runs=runs)).repo("acme/calc").head_green()
        assert not fj.parse_snapshot(_snapshot(runs=[])).repo("acme/calc").head_green()

    def test_pulls_and_statuses(self):
        repo = fj.parse_snapshot(_snapshot()).repo("acme/calc")
        merged = repo.merged_pulls()
        assert [p.number for p in merged] == [1] and merged[0].approved_by("bob")
        assert not merged[0].approved_by("alice")
        assert not repo.pulls_from("feature/x")[0].approved_by("bob")   # a dismissed approval
        assert repo.status_contexts() == ["ci / lint (push)", "ci / unit tests (pull_request)", "notify"]
        assert [s["creator"] for s in repo.statuses_of(HEAD)] == ["", "ci-bot"]
        assert repo.statuses_of("nothing") == []
        assert repo.release("v1.0.0")["assets"][0]["name"] == "t.tar.gz" and repo.release("v2") is None

    @pytest.mark.parametrize("pattern,context,expected", [
        ("ci / test (pull_request)", "ci / test (pull_request)", True),
        ("ci / * (pull_request)", "ci / test (pull_request)", True),
        ("ci / test (push)", "ci / test (pull_request)", False),
        ("ci/test", "ci / test (pull_request)", False),
    ])
    def test_status_patterns(self, pattern, context, expected):
        assert fj.status_pattern_matches(pattern, context) is expected


class TestRunnerAndState:
    def test_runner_config(self):
        conf = yaml.safe_load(fj.runner_config({"git": "10.1.2.10", "prod": "10.1.2.40"}, capacity=3))
        assert conf["runner"]["labels"] == [f"docker:docker://{fj.JOB_IMAGE}"]
        assert conf["runner"]["capacity"] == 3 and conf["runner"]["file"] == ".runner"
        assert conf["container"]["options"] == "--add-host=git:10.1.2.10 --add-host=prod:10.1.2.40"
        assert conf["container"]["docker_host"] == "automount"
        assert conf["cache"]["enabled"] is False

    def test_tool_source_is_the_tool(self):
        assert fj.tool_source() == (_REPO / "lib" / "forgejo_tool.py").read_text()

    def test_import_job_image_cmd(self):
        assert fj.JOB_ROOTFS in fj.IMPORT_JOB_IMAGE_CMD and fj.JOB_IMAGE in fj.IMPORT_JOB_IMAGE_CMD
        assert fj.IMPORT_JOB_IMAGE_CMD.startswith(f"docker image inspect {fj.JOB_IMAGE}")

    @needs_git
    def test_git_blob_sha(self, tmp_path):
        text = "def f():\n    return 'é'\n"
        (tmp_path / "f.py").write_text(text)
        out = subprocess.run(["git", "hash-object", str(tmp_path / "f.py")], capture_output=True, text=True)
        assert fj.git_blob_sha(text) == out.stdout.strip()


DEPLOY_OUT = """=== probe containers
{"Command":"\\"python3 /app/app.py\\"","Image":"git:3000/acme/web:1.1","Names":"app-web-1","State":"running"}
{"Image":"redis:alpine","Names":"other","State":"exited"}
=== probe app
{"app": "web", "version": "1.1", "path": "/"}
=== probe health
200
=== probe ssh
1797105900.123456 staging sshd-session[441]: Accepted publickey for deploy from 10.1.2.20 port 39512 ssh2: ED25519 SHA256:x
1797105905.000001 staging sshd-session[473]: Accepted publickey for deploy from 10.1.2.100 port 39524 ssh2: ED25519 SHA256:y
=== probe keys
2
"""


class TestDeployProbe:
    def test_parse(self):
        st = fj.parse_deploy_probe(DEPLOY_OUT)
        assert st.running_images() == ["git:3000/acme/web:1.1"]   # the exited container left out
        assert st.runs_image("git:3000/acme/web:1.1") and not st.runs_image("redis:alpine")
        assert st.app == {"app": "web", "version": "1.1", "path": "/"}
        assert st.health == 200 and st.keys == 2
        assert st.logins_from("10.1.2.20") == [1797105900]
        assert st.logins_from("10.1.2.30") == []

    def test_nothing(self):
        for out in ("", "=== probe containers\n=== probe app\ncurl: (7) refused\n=== probe health\n000\n"
                        "=== probe ssh\n=== probe keys\n"):
            st = fj.parse_deploy_probe(out)
            assert st.containers == [] and st.app == {} and st.health == 0 and st.logins == [] and st.keys == 0

    def test_cmd_names_its_probes(self):
        cmd = fj.deploy_probe_cmd(8080, "deploy")
        for key in ("containers", "app", "health", "ssh", "keys"):
            assert f"{fj.BLOCK_MARK}{key}" in cmd
        assert "Accepted publickey for deploy from" in cmd and "127.0.0.1:8080/health" in cmd
        # each marker on a line of its own, whatever the previous probe printed (curl: no final newline)
        assert cmd.count(f"echo; echo '{fj.BLOCK_MARK}") == 5

    def test_the_cmd_run_by_sh_with_stand_ins(self, tmp_path):
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        (bin_dir / "docker").write_text('#!/bin/sh\necho \'{"Image":"git:3000/acme/web:1.1","State":"running"}\'\n')
        (bin_dir / "curl").write_text('#!/bin/sh\ncase "$*" in *health*) printf 200;; '
                                      '*) printf \'{"version": "1.1"}\';; esac\n')
        (bin_dir / "journalctl").write_text("#!/bin/sh\necho '1797105900.1 s sshd-session[1]: Accepted publickey "
                                            "for deploy from 10.1.2.20 port 1 ssh2'\n")
        for f in bin_dir.iterdir():
            f.chmod(0o755)
        out = subprocess.run(["sh", "-c", fj.deploy_probe_cmd(8080, "deploy")], capture_output=True, text=True,
                             env={"PATH": f"{bin_dir}:/usr/bin:/bin"}).stdout
        st = fj.parse_deploy_probe(out)
        assert st.app == {"version": "1.1"} and st.health == 200
        assert st.runs_image("git:3000/acme/web:1.1") and st.logins_from("10.1.2.20") == [1797105900]


class TestToolPure:
    def test_parse_workflow(self):
        wf = tool.parse_workflow(yaml.safe_dump({
            "name": "ci", "on": {"push": {"branches": ["main"]}, "workflow_dispatch": {"inputs": {"v": {}}}},
            "jobs": {"a": {"runs-on": "docker", "needs": "b", "steps": [{"run": "make", "env": {"X": 1}}]},
                     "b": {"name": "B", "runs-on": "docker", "steps": [{"uses": "actions/checkout@v4"}]}}}))
        assert sorted(wf["on"]) == ["push", "workflow_dispatch"]
        assert wf["jobs"]["a"]["needs"] == ["b"] and wf["jobs"]["a"]["name"] == "a"
        assert wf["jobs"]["a"]["steps"][0] == {"name": "", "uses": "", "run": "make", "env": {"X": "1"}}
        assert wf["jobs"]["b"]["name"] == "B"

    def test_parse_workflow_on_forms(self):
        # PyYAML reads a bare `on` key as True
        assert sorted(tool.parse_workflow("on: [push, pull_request]\njobs: {}\n")["on"]) == ["pull_request", "push"]
        assert list(tool.parse_workflow("on: push\njobs: {}\n")["on"]) == ["push"]
        assert "error" in tool.parse_workflow("jobs: [\n")
        assert tool.parse_workflow("- a\n") == {"error": "not a mapping"}

    def test_archive_members(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            data = b"__version__ = '1'\n"
            info = tarfile.TarInfo("toolkit-v1/toolkit/__init__.py")
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        assert tool.archive_members(buf.getvalue()) == ["toolkit-v1/toolkit/__init__.py"]
        assert tool.archive_members(b"not an archive") == []

    def test_log_lines(self, tmp_path, monkeypatch):
        monkeypatch.setattr(tool, "LOGS", str(tmp_path))
        (tmp_path / "a").mkdir()
        (tmp_path / "a" / "1.log").write_text(
            "2026-12-12T19:28:14.7713575Z 4 passed in 0.00s\n2026-12-12T19:28:14.8Z other\n"
            "2026-12-12T19:28:15Z curl -fsS http://staging:8080/health\n")
        assert tool.log_lines("a/1.log", [r"\d+ passed", "/health"]) == [
            "4 passed in 0.00s", "curl -fsS http://staging:8080/health"]
        assert tool.log_lines("a/none.log", ["x"]) == []

    def test_substitute_and_private_files(self, tmp_path, monkeypatch):
        monkeypatch.setattr(tool, "STATE_DIR", str(tmp_path / "state"))
        tool.save_token("leaked", "f" * 40, "ci-bot", "notifier")
        assert tool.substitute("token = @@token:leaked@@\nother = @@token:none@@\n") == \
            f"token = {'f' * 40}\nother = \n"
        assert oct(os.stat(tmp_path / "state" / "tokens.json").st_mode & 0o777) == "0o600"
        assert oct(os.stat(tmp_path / "state").st_mode & 0o777) == "0o700"


@pytest.fixture()
def forge(tmp_path, monkeypatch):
    """Local bare repositories in place of the forge's: clone_url gives their path, the API is never
    called."""
    root = tmp_path / "repos"
    root.mkdir()
    monkeypatch.setattr(tool, "REPOS", str(root))
    monkeypatch.setattr(tool, "STATE_DIR", str(tmp_path / "state"))

    def bare(repo):
        path = root / (repo.lower() + ".git")
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(path)], check=True)
        return str(path)

    monkeypatch.setattr(tool, "clone_url", lambda user, repo: bare(repo))
    monkeypatch.setattr(tool, "wait_not_empty", lambda repo, timeout=20: None)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "gitconfig"))
    (tmp_path / "gitconfig").write_text("[user]\n\tname = Test\n\temail = test@example.org\n")
    return bare


def _git(path, *args):
    return subprocess.run(["git", "-C", path, *args], capture_output=True, text=True, check=True).stdout


@needs_git
class TestToolGit:
    def test_seed_history(self, forge):
        tool.save_token("leaked", "e" * 40, "ci-bot", "notifier")
        tool.seed_history({"name": "acme/calc", "tags": {"v0.1": 0}, "commits": [
            {"message": "First", "author": "Dave Moreau <dave@acme.test>", "date": "2026-03-02T09:15:00+01:00",
             "files": {"calc.py": "x = 1\n", "conf.ini": "token = @@token:leaked@@\n"}},
            {"message": "On a branch", "author": "Bob Lee <bob@acme.test>", "date": "2026-03-04T10:05:00+01:00",
             "files": {"calc.py": "x = 2\n"}, "branch": "feature/x", "branch_from": 0},
            {"message": "Back on main", "author": "Alice Martin <alice@acme.test>",
             "date": "2026-03-05T10:00:00+01:00", "files": {"conf.ini": None, "README.md": "r\n"}},
        ]})
        path = forge("acme/calc")
        assert _git(path, "log", "--format=%s|%an|%ae|%aI", "main").splitlines() == [
            "Back on main|Alice Martin|alice@acme.test|2026-03-05T10:00:00+01:00",
            "First|Dave Moreau|dave@acme.test|2026-03-02T09:15:00+01:00"]
        assert _git(path, "log", "--format=%s", "feature/x").splitlines() == ["On a branch", "First"]
        assert _git(path, "show", "feature/x:calc.py") == "x = 2\n"
        assert _git(path, "ls-tree", "-r", "--name-only", "main").split() == ["README.md", "calc.py"]
        assert _git(path, "rev-parse", "v0.1") == _git(path, "rev-parse", "main~1")
        # the snapshot's readers
        assert tool.refs("acme/calc", "heads") == {"main": _git(path, "rev-parse", "main").strip(),
                                                   "feature/x": _git(path, "rev-parse", "feature/x").strip()}
        assert tool.refs("acme/calc", "tags") == {"v0.1": _git(path, "rev-parse", "main~1").strip()}
        head = _git(path, "rev-parse", "main").strip()
        assert set(tool.tree("acme/calc", head)) == {"README.md", "calc.py"}
        assert tool.file_at("acme/calc", head, "calc.py") == "x = 1\n"
        assert tool.history_count("acme/calc", "e" * 40) == 2   # added, then removed
        assert tool.history_count("acme/calc", "") is None
        assert tool.history_count("acme/none", "x") is None

    def test_commit_on_a_new_branch_then_on_it_again(self, forge):
        tool.seed_history({"name": "acme/h", "commits": [
            {"message": "Start", "author": "Dave Moreau <dave@acme.test>", "date": "2026-03-02T09:15:00+01:00",
             "files": {"README.md": "r\n"}}]})
        ctx = tool.Context()
        sha = tool.do_commit(ctx, {"repo": "acme/h", "user": "alice", "branch": "docs/x", "from": "main",
                                   "files": {"CONTRIBUTING.md": "c\n"}, "message": "Add",
                                   "author": "Alice Martin <alice@acme.test>"})
        path = forge("acme/h")
        assert _git(path, "rev-parse", "docs/x").strip() == sha == ctx.sha["acme/h"]
        tool.do_commit(ctx, {"repo": "acme/h", "user": "alice", "branch": "docs/x",
                             "files": {"README.md": None}, "message": "Remove"})
        assert _git(path, "ls-tree", "-r", "--name-only", "docs/x").split() == ["CONTRIBUTING.md"]
        assert _git(path, "log", "--format=%an <%ae>", "-1", "docs/x").strip() == "Alice <alice@acme.test>"
        assert _git(path, "log", "--format=%s", "main").split() == ["Start"]

    @pytest.mark.skipif(shutil.which("git-filter-repo") is None, reason="git-filter-repo is needed")
    def test_rewrite_removes_a_file_from_every_commit(self, forge):
        tool.save_token("leaked", "d" * 40, "ci-bot", "notifier")
        tool.seed_history({"name": "acme/n", "commits": [
            {"message": "One", "author": "Dave Moreau <dave@acme.test>", "date": "2026-02-10T11:00:00+01:00",
             "files": {"notify.py": "print()\n"}},
            {"message": "Leak", "author": "Dave Moreau <dave@acme.test>", "date": "2026-02-11T09:30:00+01:00",
             "files": {"notify.ini": "token = @@token:leaked@@\n"}},
            {"message": "Remove", "author": "Dave Moreau <dave@acme.test>", "date": "2026-02-12T17:45:00+01:00",
             "files": {"notify.ini": None}}]})
        assert tool.history_count("acme/n", "d" * 40) == 2
        ctx = tool.Context()
        tool.do_action(ctx, {"do": "rewrite", "repo": "acme/n", "user": "alice", "remove_paths": ["notify.ini"]})
        assert tool.history_count("acme/n", "d" * 40) == 0
        assert _git(forge("acme/n"), "rev-parse", "main").strip() == ctx.sha["acme/n"]
