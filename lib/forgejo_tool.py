#!/usr/bin/env python3
"""The forge tool of the CI/CD lab, copied to the Forgejo machine and run there as root.

Standard library only (PyYAML when it is there, to read the workflow files).  Generic: it holds no
answer of the lab.  The lab writes JSON files and runs one of the sub-commands:

``init SPEC``
    writes ``/etc/forgejo/app.ini``, creates the database and the accounts, starts Forgejo, makes
    the token of the administrator the grader uses (``/root/.sre-forge/``, mode 0700).
``setup SPEC``
    organisations, teams, repositories and their history (fixed dates), collaborators, secrets,
    tokens, the mirror of ``actions/checkout`` (its Actions disabled), the registration of the runner.
``run ACTIONS``
    a list of actions done as the accounts of the forge (``commit``, ``pull``, ``review``,
    ``merge``, ``tag``, ``dispatch``, ``token``, ``revoke``, ``secret``, ``rewrite``,
    ``protect_branch``, ``protect_tag``, ``update_pull``, ``wait``): what the solve states of the lab
    do, written by them at the time they run.
``snapshot SPEC``
    prints one JSON document, what the grader reads: per repository its refs, files, workflows,
    protections, pull requests and reviews, commit statuses, secrets, runs with their jobs and the
    log lines matching the patterns of the spec; packages, releases and their assets, the tokens of
    some accounts, the HTTP status the leaked token gets.

Status codes of the Actions tables (Forgejo 15): 1 success, 2 failure, 3 cancelled, 4 skipped,
5 waiting, 6 running, 7 blocked.
"""
import base64
import fnmatch
import gzip
import io
import json
import os
import re
import shlex
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    import yaml
except ImportError:  # the snapshot then gives the workflow files without their parsed form
    yaml = None

CONF = "/etc/forgejo/app.ini"
WORK = "/var/lib/forgejo"
DB = f"{WORK}/data/forgejo.db"
LOGS = f"{WORK}/data/actions_log"
REPOS = f"{WORK}/repositories"
STATE_DIR = "/root/.sre-forge"
BASE = "http://localhost:3000"
API = f"{BASE}/api/v1"
FORGEJO = "/usr/local/bin/forgejo"
STATUS = {0: "unknown", 1: "success", 2: "failure", 3: "cancelled", 4: "skipped", 5: "waiting", 6: "running",
          7: "blocked"}
DONE = {1, 2, 3, 4}
LOG_LINE_MAX = 300
LOG_LINES_PER_TASK = 40
FILE_MAX = 8192
ASSET_MAX = 5 * 1024 * 1024

APP_INI = """APP_NAME = {app_name}
RUN_USER = git
RUN_MODE = prod
WORK_PATH = {work}

[server]
PROTOCOL = http
HTTP_ADDR = 0.0.0.0
HTTP_PORT = 3000
DOMAIN = {domain}
ROOT_URL = http://{domain}:3000/
DISABLE_SSH = true
OFFLINE_MODE = true
LFS_START_SERVER = false

[database]
DB_TYPE = sqlite3
PATH = {db}

[repository]
ROOT = {repos}
DEFAULT_BRANCH = main

[security]
INSTALL_LOCK = true
SECRET_KEY = {secret_key}
INTERNAL_TOKEN = {internal_token}

[oauth2]
JWT_SECRET = {jwt_secret}

[service]
DISABLE_REGISTRATION = true
REQUIRE_SIGNIN_VIEW = false
DEFAULT_KEEP_EMAIL_PRIVATE = true

[actions]
ENABLED = true
DEFAULT_ACTIONS_URL = self

[packages]
ENABLED = true

[mailer]
ENABLED = false

[cron.update_checker]
ENABLED = false

[session]
PROVIDER = file

[log]
LEVEL = Warn
"""


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


def sh(cmd, cwd=None, env=None, check=True, timeout=300):
    """Run a shell command, return its output (stdout + stderr); raise on failure when *check*."""
    full_env = dict(os.environ)
    full_env.update(env or {})
    p = subprocess.run(cmd, shell=True, cwd=cwd, env=full_env, capture_output=True, text=True, timeout=timeout)
    out = (p.stdout + p.stderr).strip()
    if check and p.returncode != 0:
        raise RuntimeError(f"{cmd}: exit {p.returncode}: {out[-800:]}")
    return out


def forgejo_cli(args, check=True):
    return sh(f"runuser -u git -- {FORGEJO} --config {CONF} --work-path {WORK} {args}", cwd=WORK, check=check)


def load_json(path):
    with open(path) as f:
        return json.load(f)


def state_file(name):
    return os.path.join(STATE_DIR, name)


def write_private(name, text):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    path = state_file(name)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(text)


def read_private(name, default=None):
    try:
        with open(state_file(name)) as f:
            return f.read()
    except OSError:
        return default


def admin_token():
    return (read_private("admin.token") or "").strip()


def passwords():
    return json.loads(read_private("users.json", "{}"))


def tokens_made():
    return json.loads(read_private("tokens.json", "{}"))


def save_token(record, value, user, name):
    t = tokens_made()
    t[record] = {"value": value, "user": user, "name": name}
    write_private("tokens.json", json.dumps(t))


class ApiError(RuntimeError):
    def __init__(self, status, text):
        super().__init__(f"HTTP {status}: {text[:300]}")
        self.status = status


def api(method, path, data=None, user=None, token=None, sudo=None, raw=False, ok=(200, 201, 204), timeout=20):
    """Call the API as *user* (basic authentication with the password of the spec), with *token*,
    or as the administrator (optionally ``Sudo: <sudo>``).  Returns the decoded JSON (bytes with
    *raw*); raises ApiError on a status outside *ok*."""
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if user:
        pw = passwords()[user]
        headers["Authorization"] = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
    else:
        headers["Authorization"] = "token " + (token or admin_token())
    if sudo:
        headers["Sudo"] = sudo
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(API + path, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read()
            status = resp.status
    except urllib.error.HTTPError as e:
        text, status = e.read(), e.code
    if status not in ok:
        raise ApiError(status, text.decode(errors="replace"))
    if raw:
        return text
    return json.loads(text) if text.strip() else None


def api_status(path, token):
    """The HTTP status of a GET with *token* (the check of a revoked token)."""
    req = urllib.request.Request(API + path, headers={"Authorization": "token " + token})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code
    except OSError:
        return 0


def wait_ready(timeout=90):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(API + "/version", timeout=3) as resp:
                if resp.status == 200:
                    return True
        except OSError:
            pass
        time.sleep(0.5)
    raise RuntimeError("Forgejo does not answer")


def clone_url(user, repo):
    pw = urllib.parse.quote(passwords()[user], safe="")
    return f"http://{user}:{pw}@localhost:3000/{repo}.git"


def bare_path(repo):
    return os.path.join(REPOS, repo.lower() + ".git")


def db():
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10)
    con.row_factory = sqlite3.Row
    return con


def repo_id(con, repo):
    owner, name = repo.lower().split("/")
    row = con.execute("select r.id from repository r join user u on u.id = r.owner_id "
                      "where u.lower_name = ? and r.lower_name = ?", (owner, name)).fetchone()
    return row["id"] if row else None


def user_names(con):
    return {r["id"]: r["name"] for r in con.execute("select id, name from user")}


# ---------------------------------------------------------------------------
# init and setup
# ---------------------------------------------------------------------------


def cmd_init(spec):
    forge = spec.get("forge", {})
    secrets = {k: forgejo_secret(k) for k in ("SECRET_KEY", "INTERNAL_TOKEN", "JWT_SECRET")}
    ini = APP_INI.format(app_name=forge.get("app_name", "Forgejo"), domain=forge.get("domain", "git"), work=WORK,
                         db=DB, repos=REPOS, secret_key=secrets["SECRET_KEY"],
                         internal_token=secrets["INTERNAL_TOKEN"], jwt_secret=secrets["JWT_SECRET"])
    os.makedirs("/etc/forgejo", exist_ok=True)
    with open(CONF, "w") as f:
        f.write(ini)
    sh(f"chown root:git /etc/forgejo {CONF} && chmod 750 /etc/forgejo && chmod 640 {CONF}")
    sh(f"install -d -o git -g git -m 750 {WORK} {WORK}/data {WORK}/custom {REPOS}")
    forgejo_cli("migrate")
    users = {}
    admin = spec["admin"]
    forgejo_cli(f"admin user create --admin --username {shlex.quote(admin['name'])} "
                f"--password {shlex.quote(admin['password'])} --email {shlex.quote(admin['email'])} "
                "--must-change-password=false")
    users[admin["name"]] = admin["password"]
    for u in spec.get("users", []):
        forgejo_cli(f"admin user create --username {shlex.quote(u['name'])} --password {shlex.quote(u['password'])} "
                    f"--email {shlex.quote(u['email'])} --must-change-password=false")
        users[u["name"]] = u["password"]
    write_private("users.json", json.dumps(users))
    token = forgejo_cli(f"admin user generate-access-token --username {shlex.quote(admin['name'])} "
                        "--token-name grader --scopes all --raw").splitlines()[-1].strip()
    write_private("admin.token", token + "\n")
    sh("systemctl start forgejo")
    wait_ready()
    for u in spec.get("users", []):
        if u.get("full_name"):
            api("PATCH", f"/admin/users/{u['name']}", {"full_name": u["full_name"], "login_name": u["name"],
                                                       "source_id": 0})
    write_private("state.json", json.dumps({"init": int(time.time())}))
    print("init done")


def forgejo_secret(kind):
    return sh(f"{FORGEJO} generate secret {kind}").splitlines()[-1].strip()


def cmd_setup(spec):
    wait_ready()
    for org in spec.get("orgs", []):
        api("POST", "/orgs", {"username": org["name"], "visibility": org.get("visibility", "public"),
                              "full_name": org.get("full_name", "")}, sudo=org["owner"])
        for team in org.get("teams", []):
            t = api("POST", f"/orgs/{org['name']}/teams",
                    {"name": team["name"], "permission": team.get("permission", "write"),
                     "includes_all_repositories": True,
                     "units": ["repo.code", "repo.pulls", "repo.issues", "repo.releases", "repo.actions",
                               "repo.packages", "repo.wiki"]})
            for member in team.get("members", []):
                api("PUT", f"/teams/{t['id']}/members/{member}")
    for tok in spec.get("tokens", []):
        make_token(tok["user"], tok["name"], tok.get("scopes", ["write:repository"]), record=tok.get("record"))
    for r in spec.get("repos", []):
        setup_repo(r)
    mirror = spec.get("mirror")
    if mirror:
        setup_mirror(mirror)
    runner = spec.get("runner")
    if runner:
        forgejo_cli(f"forgejo-cli actions register --name {shlex.quote(runner['name'])} "
                    f"--secret {shlex.quote(runner['secret'])} --labels {shlex.quote(','.join(runner['labels']))}")
    st = json.loads(read_private("state.json", "{}"))
    st["setup"] = int(time.time())
    write_private("state.json", json.dumps(st))
    print("setup done")


def make_token(user, name, scopes, record=None):
    try:
        api("DELETE", f"/users/{user}/tokens/{urllib.parse.quote(name)}", user=user, ok=(204, 404))
    except ApiError:
        pass
    t = api("POST", f"/users/{user}/tokens", {"name": name, "scopes": scopes}, user=user)
    if record:
        save_token(record, t["sha1"], user, name)
    return t["sha1"]


def substitute(text):
    """``@@token:<record>@@`` → the value of a token made by the set-up."""
    def repl(m):
        return tokens_made().get(m.group(1), {}).get("value", "")
    return re.sub(r"@@token:([A-Za-z0-9_.-]+)@@", repl, text)


def setup_repo(r):
    owner, name = r["name"].split("/")
    api("POST", f"/orgs/{owner}/repos", {"name": name, "description": r.get("description", ""),
                                         "default_branch": "main", "private": False}, sudo=r.get("as", None))
    if r.get("collaborators"):
        for user, perm in r["collaborators"].items():
            api("PUT", f"/repos/{r['name']}/collaborators/{user}", {"permission": perm})
    if r.get("commits"):
        seed_history(r)
    for key, value in (r.get("secrets") or {}).items():
        put_secret(r["name"], key, secret_value(value))


def seed_history(r):
    pusher = r.get("pusher", "alice")
    with tempfile.TemporaryDirectory() as d:
        sh(f"git init -q -b main {d}")
        shas = []
        for c in r["commits"]:
            branch = c.get("branch") or "main"
            current = sh("git symbolic-ref --short HEAD", cwd=d)
            if c.get("branch_from") is not None:
                sh(f"git checkout -q -B {shlex.quote(branch)} {shas[c['branch_from']]}", cwd=d)
            elif branch != current:
                sh(f"git checkout -q {shlex.quote(branch)}", cwd=d)
            for path, content in c["files"].items():
                full = os.path.join(d, path)
                if content is None:
                    if os.path.exists(full):
                        os.remove(full)
                    continue
                os.makedirs(os.path.dirname(full), exist_ok=True)
                with open(full, "w") as f:
                    f.write(substitute(content))
                if c.get("modes", {}).get(path):
                    os.chmod(full, int(c["modes"][path], 8))
            m = re.match(r"(.*?)\s*<(.*)>", c["author"])
            env = {"GIT_AUTHOR_NAME": m.group(1), "GIT_AUTHOR_EMAIL": m.group(2), "GIT_COMMITTER_NAME": m.group(1),
                   "GIT_COMMITTER_EMAIL": m.group(2), "GIT_AUTHOR_DATE": c["date"], "GIT_COMMITTER_DATE": c["date"]}
            sh("git add -A && git commit -q --allow-empty -m " + shlex.quote(c["message"]), cwd=d, env=env)
            shas.append(sh("git rev-parse HEAD", cwd=d))
        sh("git checkout -q main", cwd=d)
        for tag, index in (r.get("tags") or {}).items():
            sh(f"git tag {shlex.quote(tag)} {shas[index]}", cwd=d)
        sh(f"git push -q {shlex.quote(clone_url(pusher, r['name']))} --all", cwd=d)
        if r.get("tags"):
            sh(f"git push -q {shlex.quote(clone_url(pusher, r['name']))} --tags", cwd=d)
    wait_not_empty(r["name"])


def wait_not_empty(repo, timeout=20):
    """Forgejo marks a repository non empty a moment after its first push (a pull request is
    refused until then)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not api("GET", f"/repos/{repo}").get("empty", True):
            return
        time.sleep(0.3)


def secret_value(value):
    if isinstance(value, dict) and "keyscan" in value:
        host = value["keyscan"]
        out = ""
        for _ in range(30):
            out = sh(f"ssh-keyscan -T 3 {shlex.quote(host)} 2>/dev/null", check=False)
            if out.strip():
                break
            time.sleep(1)
        return out.strip() + "\n"
    if isinstance(value, dict) and "token" in value:
        return tokens_made()[value["token"]]["value"]
    return value


def put_secret(repo, name, value, user=None):
    api("PUT", f"/repos/{repo}/actions/secrets/{name}", {"data": value}, user=user)


def setup_mirror(m):
    owner, name = m["repo"].split("/")
    api("POST", "/orgs", {"username": owner, "visibility": "public"}, ok=(201, 422))
    api("POST", f"/orgs/{owner}/repos", {"name": name, "default_branch": "main"})
    # its own workflows (.github/workflows) would wait for runners forever
    api("PATCH", f"/repos/{m['repo']}", {"has_actions": False})
    admin = m.get("pusher", "sre-admin")
    with tempfile.TemporaryDirectory() as d:
        sh(f"git clone -q --bare {shlex.quote(m['bundle'])} {d}/m.git")
        sh(f"git -C {d}/m.git push -q {shlex.quote(clone_url(admin, m['repo']))} 'refs/tags/*:refs/tags/*' "
           f"{shlex.quote(m['main'] + '^{commit}')}:refs/heads/main")


# ---------------------------------------------------------------------------
# run: the actions of the solve states
# ---------------------------------------------------------------------------


class Context:
    def __init__(self):
        self.sha = {}       # repo -> last sha pushed
        self.pull = {}      # repo -> number of the last pull request
        self.since = {}     # repo -> time of the last action that starts runs


def runs_of(repo, sha=None, since=None, event=None):
    con = db()
    rid = repo_id(con, repo)
    q = "select id, status, commit_sha, event, created from action_run where repo_id = ?"
    args = [rid]
    if sha:
        q += " and commit_sha = ?"
        args.append(sha)
    if since:
        q += " and created >= ?"
        args.append(int(since))
    if event:
        q += " and event = ?"
        args.append(event)
    rows = [dict(r) for r in con.execute(q, args)]
    con.close()
    return rows


def wait_runs(repo, sha=None, since=None, event=None, timeout=240, appear=15):
    """Wait until the runs of *repo* (of a commit, after a time, of an event) have all ended;
    at most *appear* seconds for one to appear."""
    start = time.time()
    while time.time() - start < timeout:
        rows = runs_of(repo, sha=sha, since=since, event=event)
        if not rows and time.time() - start > appear:
            return []
        if rows and all(r["status"] in DONE for r in rows):
            return rows
        time.sleep(1)
    return runs_of(repo, sha=sha, since=since, event=event)


def head_sha(user, repo, branch):
    b = api("GET", f"/repos/{repo}/branches/{urllib.parse.quote(branch, safe='')}", user=user)
    return b["commit"]["id"]


def do_commit(ctx, a):
    repo, user, branch = a["repo"], a["user"], a.get("branch", "main")
    with tempfile.TemporaryDirectory() as d:
        sh(f"git clone -q {shlex.quote(clone_url(user, repo))} {d}/w")
        w = f"{d}/w"
        exists = sh(f"git ls-remote --heads origin {shlex.quote(branch)}", cwd=w)
        if exists:
            sh(f"git checkout -q {shlex.quote(branch)}", cwd=w)
        else:
            sh(f"git checkout -q -b {shlex.quote(branch)} origin/{shlex.quote(a.get('from', 'main'))}", cwd=w)
        for path, content in a.get("files", {}).items():
            full = os.path.join(w, path)
            if content is None:
                sh(f"git rm -q -r --ignore-unmatch -- {shlex.quote(path)}", cwd=w)
                continue
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w") as f:
                f.write(content)
        name, email = a.get("author", f"{user.capitalize()} <{user}@acme.test>").rstrip(">").split(" <")
        env = {"GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email, "GIT_COMMITTER_NAME": name,
               "GIT_COMMITTER_EMAIL": email}
        sh("git add -A && git commit -q --allow-empty -m " + shlex.quote(a.get("message", "Update")), cwd=w, env=env)
        ctx.since[repo] = int(time.time()) - 1
        target = a.get("push", f"HEAD:refs/heads/{branch}")
        push_opts = " ".join(f"-o {shlex.quote(o)}" for o in a.get("push_options", []))
        sh(f"git push -q {'--force ' if a.get('force') else ''}{push_opts} origin {shlex.quote(target)}", cwd=w)
        ctx.sha[repo] = sh("git rev-parse HEAD", cwd=w)
    return ctx.sha[repo]


def do_pull(ctx, a):
    repo = a["repo"]
    for p in api("GET", f"/repos/{repo}/pulls?state=open", user=a["user"]):
        if p["head"]["ref"] == a["head"] and p["base"]["ref"] == a.get("base", "main"):
            ctx.pull[repo] = p["number"]
            return p["number"]
    p = api("POST", f"/repos/{repo}/pulls", {"head": a["head"], "base": a.get("base", "main"),
                                             "title": a.get("title", a["head"]), "body": a.get("body", "")},
            user=a["user"])
    ctx.pull[repo] = p["number"]
    ctx.since[repo] = int(time.time()) - 1
    return p["number"]


def do_action(ctx, a):
    kind = a["do"]
    repo = a.get("repo")
    if kind == "commit":
        return do_commit(ctx, a)
    if kind == "wait":
        sha = a.get("sha")
        if sha == "$last":
            sha = ctx.sha.get(repo)
        elif sha == "$pull_head":
            sha = api("GET", f"/repos/{repo}/pulls/{ctx.pull[repo]}")["head"]["sha"]
        since = ctx.since.get(repo) if a.get("since_last") else None
        rows = wait_runs(repo, sha=sha, since=since, event=a.get("event"), timeout=a.get("timeout", 240))
        return [(r["id"], STATUS.get(r["status"])) for r in rows]
    if kind == "protect_branch":
        rule = dict(a["rule"])
        name = rule.get("rule_name", "main")
        existing = [b["rule_name"] for b in api("GET", f"/repos/{repo}/branch_protections", user=a["user"])]
        if name in existing:
            return api("PATCH", f"/repos/{repo}/branch_protections/{urllib.parse.quote(name, safe='')}", rule,
                       user=a["user"])
        return api("POST", f"/repos/{repo}/branch_protections", rule, user=a["user"])
    if kind == "protect_tag":
        for t in api("GET", f"/repos/{repo}/tag_protections", user=a["user"]):
            if t["name_pattern"] == a["pattern"]:
                return api("PATCH", f"/repos/{repo}/tag_protections/{t['id']}",
                           {"name_pattern": a["pattern"], "whitelist_usernames": a["users"]}, user=a["user"])
        return api("POST", f"/repos/{repo}/tag_protections",
                   {"name_pattern": a["pattern"], "whitelist_usernames": a["users"]}, user=a["user"])
    if kind == "pull":
        return do_pull(ctx, a)
    if kind == "update_pull":
        ctx.since[repo] = int(time.time()) - 1
        api("POST", f"/repos/{repo}/pulls/{ctx.pull[repo]}/update?style=merge", user=a["user"])
        return "updated"
    if kind == "review":
        return api("POST", f"/repos/{repo}/pulls/{ctx.pull[repo]}/reviews",
                   {"event": a.get("event", "APPROVED"), "body": a.get("body", "")}, user=a["user"])["state"]
    if kind == "merge":
        api("POST", f"/repos/{repo}/pulls/{ctx.pull[repo]}/merge",
            {"Do": a.get("style", "merge"), "delete_branch_after_merge": a.get("delete_branch", False)},
            user=a["user"])
        ctx.since[repo] = int(time.time()) - 1
        ctx.sha[repo] = head_sha(a["user"], repo, a.get("base", "main"))
        return ctx.sha[repo]
    if kind == "tag":
        with tempfile.TemporaryDirectory() as d:
            sh(f"git clone -q {shlex.quote(clone_url(a['user'], repo))} {d}/w")
            sh(f"git tag {shlex.quote(a['tag'])} {shlex.quote('origin/' + a.get('ref', 'main'))}", cwd=f"{d}/w")
            ctx.since[repo] = int(time.time()) - 1
            sh(f"git push -q origin {shlex.quote('refs/tags/' + a['tag'])}", cwd=f"{d}/w")
            ctx.sha[repo] = sh(f"git rev-parse {shlex.quote(a['tag'])}^{{commit}}", cwd=f"{d}/w")
        return ctx.sha[repo]
    if kind == "dispatch":
        ctx.since[repo] = int(time.time()) - 1
        api("POST", f"/repos/{repo}/actions/workflows/{a['workflow']}/dispatches",
            {"ref": a.get("ref", "main"), "inputs": a.get("inputs", {})}, user=a["user"])
        return "dispatched"
    if kind == "token":
        value = make_token(a["user"], a["name"], a.get("scopes", ["write:repository"]), record=a.get("record"))
        for s in a.get("secrets", []):
            put_secret(s["repo"], s["name"], value, user=s.get("as"))
        return value[-8:]
    if kind == "revoke":
        api("DELETE", f"/users/{a['user']}/tokens/{urllib.parse.quote(a['name'])}", user=a["user"], ok=(204, 404))
        return "revoked"
    if kind == "secret":
        put_secret(repo, a["name"], secret_value(a["value"]), user=a.get("user"))
        return "stored"
    if kind == "rewrite":
        with tempfile.TemporaryDirectory() as d:
            sh(f"git clone -q --mirror {shlex.quote(clone_url(a['user'], repo))} {d}/m.git")
            paths = " ".join(f"--path {shlex.quote(p)}" for p in a["remove_paths"])
            sh(f"git filter-repo --force --invert-paths {paths}", cwd=f"{d}/m.git")
            url = clone_url(a["user"], repo)
            sh(f"git push -q --force {shlex.quote(url)} 'refs/heads/*:refs/heads/*'", cwd=f"{d}/m.git")
            sh(f"git push -q --force {shlex.quote(url)} 'refs/tags/*:refs/tags/*'", cwd=f"{d}/m.git", check=False)
            ctx.sha[repo] = sh("git rev-parse refs/heads/main", cwd=f"{d}/m.git")
        return ctx.sha[repo]
    if kind == "sleep":
        time.sleep(float(a.get("seconds", 1)))
        return "slept"
    raise ValueError(f"unknown action {kind}")


def cmd_run(actions):
    wait_ready()
    ctx = Context()
    failures = 0
    for a in actions:
        try:
            result = do_action(ctx, a)
            print(json.dumps({"do": a["do"], "repo": a.get("repo"), "result": result})[:400])
        except Exception as e:  # report, go on: the other actions of the state still help
            failures += 1
            print(json.dumps({"do": a["do"], "repo": a.get("repo"), "error": str(e)[:400]}))
    return 1 if failures else 0


# ---------------------------------------------------------------------------
# snapshot: what the grader reads
# ---------------------------------------------------------------------------


def git_out(repo, args, default=""):
    """The output of a git command in the bare repository of *repo* (*default* when it fails).  The
    repositories belong to the account git: root needs ``safe.directory``."""
    path = bare_path(repo)
    if not os.path.isdir(path):
        return default
    p = subprocess.run(["git", "-c", "safe.directory=*", "-C", path] + args, capture_output=True, text=True,
                       errors="replace", timeout=60)
    return p.stdout if p.returncode == 0 else default


def refs(repo, kind):
    out = git_out(repo, ["for-each-ref", "--format=%(refname:strip=2) %(objectname) %(*objectname)",
                         f"refs/{kind}"])
    result = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            result[parts[0]] = parts[2] if len(parts) > 2 and parts[2] else parts[1]
    return result


def tree(repo, ref):
    out = git_out(repo, ["ls-tree", "-r", ref])
    result = {}
    for line in out.splitlines():
        meta, _, path = line.partition("\t")
        fields = meta.split()
        if len(fields) == 3:
            result[path] = fields[2]
    return result


def file_at(repo, ref, path):
    data = git_out(repo, ["show", f"{ref}:{path}"])
    return data[:FILE_MAX]


def parse_workflow(text):
    """The jobs of a workflow file: ``{"on": [events], "jobs": {id: {name, runs_on, needs, steps}}}``."""
    if yaml is None:
        return None
    try:
        doc = yaml.safe_load(text)
    except Exception as e:
        return {"error": str(e)[:300]}
    if not isinstance(doc, dict):
        return {"error": "not a mapping"}
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        events = {on: None}
    elif isinstance(on, list):
        events = {str(e): None for e in on}
    elif isinstance(on, dict):
        events = {str(k): v for k, v in on.items()}
    else:
        events = {}
    jobs = {}
    for jid, job in (doc.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        steps = []
        for st in job.get("steps") or []:
            if isinstance(st, dict):
                steps.append({"name": str(st.get("name", ""))[:200], "uses": str(st.get("uses", ""))[:200],
                              "run": str(st.get("run", ""))[:2000],
                              "env": {str(k): str(v)[:200] for k, v in (st.get("env") or {}).items()}
                              if isinstance(st.get("env"), dict) else {}})
        needs = job.get("needs") or []
        jobs[str(jid)] = {"name": str(job.get("name", jid)), "runs_on": job.get("runs-on"),
                          "needs": [needs] if isinstance(needs, str) else list(needs),
                          "env": {str(k): str(v)[:200] for k, v in (job.get("env") or {}).items()}
                          if isinstance(job.get("env"), dict) else {},
                          "steps": steps}
    return {"name": str(doc.get("name", "")), "on": events, "jobs": jobs,
            "env": {str(k): str(v)[:200] for k, v in (doc.get("env") or {}).items()}
            if isinstance(doc.get("env"), dict) else {}}


def jsonable(value):
    return json.loads(json.dumps(value, default=str))


def log_lines(filename, patterns):
    path = os.path.join(LOGS, filename)
    if not os.path.exists(path):
        return []
    try:
        if filename.endswith(".zst"):
            data = subprocess.run(["zstd", "-dc", path], capture_output=True, timeout=30).stdout
        else:
            with open(path, "rb") as f:
                data = f.read()
    except Exception:
        return []
    found = []
    for line in data.decode(errors="replace").splitlines():
        text = re.sub(r"^\S+Z ", "", line)
        if any(re.search(p, text) for p in patterns):
            found.append(text[:LOG_LINE_MAX])
            if len(found) >= LOG_LINES_PER_TASK:
                break
    return found


def snapshot_runs(con, rid, names, patterns, limit=40):
    runs = []
    for r in con.execute("select * from action_run where repo_id = ? order by id desc limit ?", (rid, limit)):
        r = dict(r)
        try:
            payload = json.loads(r.get("event_payload") or "{}")
        except ValueError:
            payload = {}
        run = {"id": r["id"], "index": r["index"], "workflow": r["workflow_id"], "event": r["event"],
               "ref": r["ref"], "sha": r["commit_sha"], "status": STATUS.get(r["status"], str(r["status"])),
               "user": names.get(r["trigger_user_id"], ""), "created": r["created"], "started": r["started"],
               "stopped": r["stopped"], "inputs": payload.get("inputs") or {},
               "error": (r.get("pre_execution_error") or "")[:300], "jobs": []}
        for j in con.execute("select * from action_run_job where run_id = ? order by id", (r["id"],)):
            j = dict(j)
            job = {"name": j["name"], "job_id": j["job_id"], "status": STATUS.get(j["status"], str(j["status"])),
                   "runs_on": j["runs_on"], "needs": j["needs"], "started": j["started"], "stopped": j["stopped"],
                   "steps": [], "log": []}
            if j["task_id"]:
                t = con.execute("select * from action_task where id = ?", (j["task_id"],)).fetchone()
                if t:
                    job["log"] = log_lines(t["log_filename"], patterns)
                    job["steps"] = [{"name": s["name"][:200], "status": STATUS.get(s["status"], str(s["status"]))}
                                    for s in con.execute("select name, status from action_task_step "
                                                         "where task_id = ? order by \"index\"", (t["id"],))]
            run["jobs"].append(job)
        runs.append(run)
    return runs


def snapshot_statuses(con, rid, shas, names):
    result = {}
    for sha in shas:
        rows = con.execute("select context, state, creator_id, created_unix, description from commit_status "
                           "where repo_id = ? and sha = ? order by id", (rid, sha)).fetchall()
        latest = {}
        for row in rows:
            latest[row["context"]] = {"context": row["context"], "state": row["state"],
                                      "creator": names.get(row["creator_id"], ""), "created": row["created_unix"],
                                      "description": (row["description"] or "")[:200]}
        result[sha] = list(latest.values())
    return result


def snapshot_pulls(repo, names):
    pulls = []
    try:
        listed = api("GET", f"/repos/{repo}/pulls?state=all&limit=50")
    except Exception:
        return pulls
    for p in listed:
        pull = {"number": p["number"], "state": p["state"], "merged": bool(p.get("merged")),
                "title": p.get("title", "")[:200], "head_ref": p["head"]["ref"], "head_label": p["head"].get("label"),
                "head_sha": p["head"]["sha"], "base_ref": p["base"]["ref"], "user": (p.get("user") or {}).get("login"),
                "merged_by": (p.get("merged_by") or {}).get("login"), "merged_at": p.get("merged_at"),
                "merge_sha": p.get("merge_commit_sha"), "mergeable": p.get("mergeable"), "reviews": []}
        try:
            for rv in api("GET", f"/repos/{repo}/pulls/{p['number']}/reviews"):
                pull["reviews"].append({"user": (rv.get("user") or {}).get("login"), "state": rv.get("state"),
                                        "official": rv.get("official"), "dismissed": rv.get("dismissed"),
                                        "stale": rv.get("stale"), "submitted_at": rv.get("submitted_at"),
                                        "commit": rv.get("commit_id")})
        except Exception:
            pass
        pulls.append(pull)
    return pulls


def registry_get(path, accept, token=None):
    headers = {"Accept": accept}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as resp:
        return resp.read(), resp.headers


def registry_token(image):
    try:
        registry_get("/v2/", "application/json")
        return None
    except urllib.error.HTTPError as e:
        auth = e.headers.get("WWW-Authenticate", "")
    m = re.search(r'realm="([^"]+)"', auth)
    service = re.search(r'service="([^"]+)"', auth)
    realm = urllib.parse.urlparse(m.group(1)).path if m else "/v2/token"
    query = urllib.parse.urlencode({"service": service.group(1) if service else "container_registry",
                                    "scope": f"repository:{image}:pull"})
    body, _ = registry_get(f"{realm}?{query}", "application/json")
    return json.loads(body).get("token")


def image_config(image, tag, arch):
    """The configuration (labels...) of *image*:*tag* in the registry of the forge, anonymous."""
    accept = ", ".join(["application/vnd.oci.image.index.v1+json",
                        "application/vnd.docker.distribution.manifest.list.v2+json",
                        "application/vnd.oci.image.manifest.v1+json",
                        "application/vnd.docker.distribution.manifest.v2+json"])
    token = registry_token(image)
    body, headers = registry_get(f"/v2/{image}/manifests/{tag}", accept, token)
    doc = json.loads(body)
    digest = headers.get("Docker-Content-Digest", "")
    if "manifests" in doc:
        chosen = None
        for m in doc["manifests"]:
            plat = m.get("platform") or {}
            if plat.get("os") == "linux" and plat.get("architecture") == arch:
                chosen = m
                break
        if chosen is None:
            chosen = doc["manifests"][0]
        body, _ = registry_get(f"/v2/{image}/manifests/{chosen['digest']}", accept, token)
        doc = json.loads(body)
    body, _ = registry_get(f"/v2/{image}/blobs/{doc['config']['digest']}", "application/json", token)
    config = json.loads(body)
    return {"digest": digest, "labels": (config.get("config") or {}).get("Labels") or {},
            "env": (config.get("config") or {}).get("Env") or [], "created": config.get("created")}


def snapshot_packages(con, owner, names):
    result = {}
    rows = con.execute("select p.id, p.lower_name, p.type, p.repo_id from package p join user u on u.id = p.owner_id "
                       "where u.lower_name = ?", (owner.lower(),)).fetchall()
    for p in rows:
        versions = {}
        for v in con.execute("select lower_version, creator_id, created_unix, metadata_json from package_version "
                             "where package_id = ? and is_internal = 0", (p["id"],)):
            if v["lower_version"].startswith("sha256:") or v["lower_version"] == "_upload":
                continue
            try:
                meta = json.loads(v["metadata_json"] or "{}")
            except ValueError:
                meta = {}
            versions[v["lower_version"]] = {"creator": names.get(v["creator_id"], ""), "created": v["created_unix"],
                                            "manifests": sorted(m.get("digest", "") for m in meta.get("manifests", []))}
        result[p["lower_name"]] = {"type": p["type"], "repo_id": p["repo_id"], "versions": versions}
    return result


def snapshot_releases(repo):
    result = []
    try:
        listed = api("GET", f"/repos/{repo}/releases?limit=20")
    except Exception:
        return result
    for r in listed:
        rel = {"tag": r["tag_name"], "name": r.get("name", "")[:200], "draft": r.get("draft"),
               "prerelease": r.get("prerelease"), "author": (r.get("author") or {}).get("login"),
               "created": r.get("created_at"), "assets": []}
        for a in r.get("assets") or []:
            asset = {"name": a["name"], "size": a.get("size"), "members": []}
            if a.get("size") and a["size"] <= ASSET_MAX:
                try:
                    data = api("GET", f"/repos/{repo}/releases/{r['id']}/assets/{a['id']}", raw=True)
                    url = json.loads(data).get("browser_download_url", "")
                    path = urllib.parse.urlparse(url).path
                    req = urllib.request.Request(BASE + path, headers={"Authorization": "token " + admin_token()})
                    with urllib.request.urlopen(req, timeout=20) as resp:
                        blob = resp.read(ASSET_MAX + 1)
                    asset["members"] = archive_members(blob)
                except Exception as e:
                    asset["error"] = str(e)[:200]
            rel["assets"].append(asset)
        result.append(rel)
    return result


def archive_members(blob):
    """The names of the files of a tar (gzip / xz / plain) or zip archive (the first 100)."""
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as t:
            return [m.name for m in t.getmembers()][:100]
    except tarfile.TarError:
        pass
    try:
        import zipfile
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            return z.namelist()[:100]
    except Exception:
        pass
    try:
        gzip.decompress(blob)
        return ["<gzip>"]
    except Exception:
        return []


def history_count(repo, text):
    """How many times *text* appears in the patches of every commit of every ref."""
    if not text:
        return None
    out = git_out(repo, ["log", "-p", "--all", "--format=%H"], default=None)
    return None if out is None else out.count(text)


def cmd_snapshot(spec):
    snap = spec.get("snapshot", {})
    patterns = snap.get("log_patterns", [])
    con = db()
    names = user_names(con)
    result = {"time": int(time.time()), "state": json.loads(read_private("state.json", "{}")), "repos": {}}
    for repo in snap.get("repos", []):
        rid = repo_id(con, repo)
        if rid is None:
            result["repos"][repo] = None
            continue
        branches = refs(repo, "heads")
        head = branches.get("main", "")
        entry = {"head": head, "branches": branches, "tags": refs(repo, "tags"), "tree": tree(repo, head) if head else {},
                 "files": {}, "workflows": {}, "history": {}}
        for path in entry["tree"]:
            if any(fnmatch.fnmatch(path, g) for g in snap.get("files", [])):
                text = file_at(repo, head, path)
                entry["files"][path] = text
                if re.match(r"\.(forgejo|gitea|github)/workflows/[^/]+\.ya?ml$", path):
                    entry["workflows"][path] = parse_workflow(text)
        for key, value in snap.get("history", {}).get(repo, {}).items():
            if isinstance(value, dict) and "token" in value:
                value = tokens_made().get(value["token"], {}).get("value", "")
            entry["history"][key] = history_count(repo, value)
        try:
            entry["protections"] = [{k: b.get(k) for k in ("rule_name", "branch_name", "enable_push",
                                                          "enable_push_whitelist", "push_whitelist_usernames",
                                                          "required_approvals", "enable_status_check",
                                                          "status_check_contexts", "block_on_rejected_reviews",
                                                          "dismiss_stale_approvals", "enable_approvals_whitelist",
                                                          "approvals_whitelist_username")}
                                    for b in api("GET", f"/repos/{repo}/branch_protections")]
        except Exception as e:
            entry["protections"] = {"error": str(e)[:200]}
        try:
            entry["tag_protections"] = [{"pattern": t["name_pattern"], "users": t.get("whitelist_usernames") or [],
                                         "teams": t.get("whitelist_teams") or []}
                                        for t in api("GET", f"/repos/{repo}/tag_protections")]
        except Exception as e:
            entry["tag_protections"] = {"error": str(e)[:200]}
        entry["pulls"] = snapshot_pulls(repo, names)
        shas = {head} | {p["head_sha"] for p in entry["pulls"]} | set(entry["tags"].values())
        entry["statuses"] = snapshot_statuses(con, rid, sorted(s for s in shas if s), names)
        entry["secrets"] = [{"name": r["name"], "created": r["created_unix"]}
                            for r in con.execute("select name, created_unix from secret where repo_id = ?", (rid,))]
        entry["runs"] = snapshot_runs(con, rid, names, patterns)
        if repo in snap.get("releases", []):
            entry["releases"] = snapshot_releases(repo)
        result["repos"][repo] = entry
    result["packages"] = {}
    for owner in snap.get("package_owners", []):
        result["packages"][owner] = snapshot_packages(con, owner, names)
    result["images"] = {}
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine, os.uname().machine)
    for item in snap.get("images", []):
        image, repo = item["image"], item.get("repo")
        tags = list(item.get("tags", []))
        if repo and result["repos"].get(repo):
            tags.append(result["repos"][repo]["head"])
        for tag in tags:
            if not tag:
                continue
            try:
                result["images"][f"{image}:{tag}"] = image_config(image, tag, arch)
            except Exception as e:
                result["images"][f"{image}:{tag}"] = {"error": str(e)[:200]}
    result["tokens"] = {}
    for user in snap.get("token_users", []):
        uid = [i for i, n in names.items() if n == user]
        rows = con.execute("select name, scope, created_unix, token_last_eight from access_token where uid = ?",
                           (uid[0] if uid else -1,)).fetchall()
        result["tokens"][user] = [{"name": r["name"], "scope": r["scope"], "created": r["created_unix"],
                                   "last_eight": r["token_last_eight"]} for r in rows]
    result["old_tokens"] = {}
    for record, path in snap.get("old_tokens", {}).items():
        value = tokens_made().get(record, {}).get("value")
        result["old_tokens"][record] = api_status(path, value) if value else None
    result["org_secrets"] = {}
    for owner in snap.get("package_owners", []):
        uid = [i for i, n in names.items() if n.lower() == owner.lower()]
        result["org_secrets"][owner] = [r["name"] for r in con.execute(
            "select name from secret where owner_id = ? and repo_id = 0", (uid[0] if uid else -1,))]
    con.close()
    print(json.dumps(jsonable(result), separators=(",", ":"), sort_keys=True))


def main(argv):
    if len(argv) != 3 or argv[1] not in ("init", "setup", "run", "snapshot"):
        print(__doc__)
        return 2
    data = load_json(argv[2])
    if argv[1] == "init":
        cmd_init(data)
    elif argv[1] == "setup":
        cmd_setup(data)
    elif argv[1] == "run":
        return cmd_run(data)
    else:
        cmd_snapshot(data)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
