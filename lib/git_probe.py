#!/usr/bin/env python3
"""The git tool of the labs, copied to their machines by lib/git_repo.py (standard library and git only).

    sre_git_probe.py build SPEC.json      builds the given repositories, then removes the specification
    sre_git_probe.py restart FILE NAME…   builds again the repositories of these names (or all); the file stays
    sre_git_probe.py read REQUESTS        answers a JSON object of requests (base64) by one JSON document of facts

It holds no answer: what is expected stays in the lab file, on the host. A request is one of:

    {"kind": "repo", "path", "known": [commit ids], "files": [paths], "config": [key prefixes]}
        the refs, the commits not reachable from the known ones with their files, the state of the working
        tree; read with GIT_OPTIONAL_LOCKS=0, so the index of the student is not written
    {"kind": "account"}
        the git configuration that applies outside of any repository (system and global)
    {"kind": "file", "path"}
        the mode, the owner and the text of a file
    {"kind": "play", "copy": {name: path}, "ops": [...], "list": [directories], "env": {...}, "guard": [directories]}
        commands played in a scratch directory on copies of the repositories; the directory is removed afterwards

The ops of a play: ["git", arg…], ["input", text, arg…] (git with this standard input), ["write", path, text],
["fill", path, size], ["mode", path, "755"], ["remove", path], ["mkdir", path], ["ssh", arg…]. The paths are relative to
the scratch directory, and {scratch} stands for it in every argument. A guarded directory is put back as it was when a play
has changed it (a hook of the student with a path written in it).
"""
import base64
import grp
import json
import os
import pwd
import shutil
import signal
import stat
import subprocess
import sys
import tempfile

TIMEOUT = 20                # seconds, one git command
MAX_COMMITS = 3000
MAX_TREES = 400
MAX_BLOBS = 300
MAX_TEXT = 8192             # characters kept of a file
MAX_OUTPUT = 4000           # characters kept of the output of a command
BASE = ["-c", "safe.directory=*", "-c", "core.fsmonitor=false"]
DOING = {"MERGE_HEAD": "merge", "CHERRY_PICK_HEAD": "cherry-pick", "REVERT_HEAD": "revert", "BISECT_LOG": "bisect",
         "rebase-merge": "rebase", "rebase-apply": "rebase"}


def environment(**more):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({"LC_ALL": "C.UTF-8", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1",
                "GIT_TERMINAL_PROMPT": "0", "GIT_PAGER": "cat", "GIT_EDITOR": "true"})
    env.setdefault("HOME", "/root")
    env.update(more)
    return env


def run(args, data=None, env=None, cwd=None, merge=False):
    """(status, output) of a command; -1 when it was stopped after TIMEOUT."""
    process = subprocess.Popen(args, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT if merge else subprocess.DEVNULL,
                               env=env or environment(), cwd=cwd, start_new_session=True)
    try:
        output, _ = process.communicate(data, timeout=TIMEOUT)
        return process.returncode, output
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        return -1, b""


def text(data, limit=MAX_TEXT):
    return data[:limit * 4].decode("utf-8", "replace")[:limit]


# -- build ---------------------------------------------------------------------------------------------------------


def must(args, data=None, env=None):
    status, output = run(args, data=data, env=env, merge=True)
    if status != 0:
        sys.exit(f"git_probe: {' '.join(args)}: status {status}: {text(output)}")


def build_repository(spec):
    path = spec["path"]
    for directory in [path, *spec.get("related", [])]:
        shutil.rmtree(directory, ignore_errors=True)
    os.makedirs(path)
    if spec.get("plain"):
        for name, content, mode in spec["files"]:
            write_file(os.path.join(path, name), content, mode)
        return
    env = environment(GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", **spec.get("env", {}))
    git = ["git", *BASE, "-C", path]
    must(["git", "init", "-q", "-b", spec["branch"], *(["--bare"] if spec["bare"] else []), path], env=env)
    if spec["pack"]:
        must([*git, "index-pack", "--stdin"], base64.b64decode(spec["pack"]), env)
    for ref, object_id, message, date in spec["refs"]:
        must([*git, "update-ref", "-m", message, ref, object_id], env=dict(env, GIT_COMMITTER_DATE=date))
    for key, value in spec["config"]:
        must([*git, "config", "--add", key, value], env=env)
    if not spec["bare"] and run([*git, "rev-parse", "-q", "--verify", "HEAD"], env=env)[0] == 0:
        must([*git, "read-tree", "--reset", "-u", "HEAD"], env=env)
    for name, content, mode in spec["files"]:
        write_file(os.path.join(path, name), content, mode)
    for args in spec["ops"]:
        must([*git, *args], env=env)
    for name, content, mode in spec["late_files"]:
        write_file(os.path.join(path, name), content, mode)
    if not spec["bare"]:
        # the times recorded in the index are those of the files as they are now
        run([*git, "update-index", "-q", "--refresh"], env=env)
    if spec["owner"]:
        user, group = spec["owner"].split(":")
        uid, gid = pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid
        os.chown(path, uid, gid)
        for directory, directories, files in os.walk(path):
            for name in directories + files:
                os.lchown(os.path.join(directory, name), uid, gid)


def write_file(path, content, mode):
    if content is None:
        os.unlink(path)
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(base64.b64decode(content))
    os.chmod(path, mode)


def build(spec_file):
    with open(spec_file) as f:
        specs = json.load(f)
    os.unlink(spec_file)
    for spec in specs:
        build_repository(spec)


def restart(spec_file, names):
    with open(spec_file) as f:
        specs = json.load(f)
    for spec in specs:
        if not names or (spec.get("part_of") or os.path.basename(spec["path"])) in names:
            build_repository(spec)


# -- read ----------------------------------------------------------------------------------------------------------


class Reader:
    """The facts of one repository."""

    def __init__(self, path):
        self.path = path
        self.env = environment(GIT_CEILING_DIRECTORIES=os.path.dirname(os.path.abspath(path)))

    def git(self, *args, data=None):
        return run(["git", *BASE, "-C", self.path, *args], data=data, env=self.env)

    def lines(self, *args, data=None):
        status, output = self.git(*args, data=data)
        return output.decode("utf-8", "replace").splitlines() if status == 0 else []

    def resolve(self, revision):
        found = self.lines("rev-parse", "-q", "--verify", revision + "^{commit}")
        return found[0] if found else None

    def objects(self, ids):
        """{id: (type, content)} through one ``git cat-file --batch``."""
        ids = list(dict.fromkeys(ids))
        if not ids:
            return {}
        _, output = self.git("cat-file", "--batch", data="".join(f"{i}\n" for i in ids).encode())
        found, at = {}, 0
        while at < len(output):
            end = output.index(b"\n", at)
            header = output[at:end].decode().split()
            at = end + 1
            if len(header) == 3:
                size = int(header[2])
                found[header[0]] = (header[1], output[at:at + size])
                at += size + 1
        return found

    def tree(self, tree_id):
        _, output = self.git("ls-tree", "-r", "-z", "--full-tree", tree_id)
        files = {}
        for entry in output.split(b"\0"):
            if entry:
                head, name = entry.split(b"\t", 1)
                mode, _, blob = head.decode().split()
                files[name.decode("utf-8", "replace")] = [mode, blob]
        return files


def headers(content):
    """(the headers of a commit or tag object, its message, whether it carries a signature)."""
    head, _, message = content.decode("utf-8", "replace").partition("\n\n")
    fields, signed, last = {}, False, None
    for line in head.split("\n"):
        if line.startswith(" "):
            continue
        last, _, value = line.partition(" ")
        fields.setdefault(last, []).append(value)
        signed = signed or last.startswith("gpgsig")
    return fields, message, signed or "-----BEGIN SSH SIGNATURE-----" in message or "-----BEGIN PGP" in message


def read_repo(request):
    path = request["path"]
    facts = {"path": path, "exists": False}
    if not os.path.isdir(path):
        return facts
    reader = Reader(path)
    git_dir = reader.lines("rev-parse", "--absolute-git-dir")
    if not git_dir:
        return facts
    git_dir = git_dir[0]
    facts.update(exists=True, bare=reader.lines("rev-parse", "--is-bare-repository") == ["true"],
                 git_dir=git_dir, owner=owner_of(path))
    symbolic = reader.lines("symbolic-ref", "-q", "HEAD")
    facts["head"] = symbolic[0] if symbolic else None
    facts["head_id"] = reader.resolve("HEAD")
    refs, tags = {}, {}
    for line in reader.lines("for-each-ref", "--format=%(refname) %(objectname) %(objecttype)"):
        name, object_id, kind = line.rsplit(" ", 2)
        refs[name] = object_id
        if kind == "tag":
            tags[name] = object_id
    facts["refs"] = refs
    facts["tags"] = {}
    contents = reader.objects(tags.values())
    for name, object_id in tags.items():
        fields, message, signed = headers(contents[object_id][1])
        facts["tags"][name] = {"object": fields["object"][0], "type": fields["type"][0], "message": message[:MAX_TEXT],
                               "tagger": (fields.get("tagger") or [""])[0], "signed": signed}
    known = [i for i in request.get("known", []) if reader.git("cat-file", "-e", i + "^{commit}")[0] == 0]
    wanted = ["--all"] + (["HEAD"] if facts["head_id"] else [])
    ids = reader.lines("rev-list", f"--max-count={MAX_COMMITS}", *wanted, *(["--not", *known] if known else []))
    commits, trees = {}, {}
    for commit_id, (_, content) in reader.objects(ids).items():
        fields, message, signed = headers(content)
        commits[commit_id] = {"tree": fields["tree"][0], "parents": fields.get("parent", []),
                              "author": fields["author"][0], "committer": fields["committer"][0],
                              "message": message[:MAX_TEXT], "signed": signed}
        trees[fields["tree"][0]] = None
    facts["commits"] = commits
    facts["trees"] = {tree_id: reader.tree(tree_id) for tree_id in list(trees)[:MAX_TREES]}
    seen = {blob for i in known for _, blob in reader.tree(i + "^{tree}").values()}
    blobs = {blob for files in facts["trees"].values() for mode, blob in files.values()
             if mode != "160000" and blob not in seen}
    facts["blobs"] = {i: text(content) for i, (kind, content) in reader.objects(sorted(blobs)[:MAX_BLOBS]).items()
                      if kind == "blob"}
    if not facts["bare"]:
        _, output = reader.git("status", "--porcelain=v2", "-z", "--untracked-files=all", "--ignored=no")
        facts["status"] = output.decode("utf-8", "replace").split("\0")[:MAX_TREES]
        facts["worktrees"] = worktrees(reader)
        facts["files"] = {name: read_file(os.path.join(path, name)) for name in request.get("files", [])}
    facts["doing"] = sorted({kind for name, kind in DOING.items() if os.path.exists(os.path.join(git_dir, name))})
    facts["stash"] = len(reader.lines("stash", "list")) if "refs/stash" in refs else 0
    prefixes = tuple(p.lower() for p in request.get("config", []))
    if prefixes:
        _, output = reader.git("config", "--list", "-z")
        facts["config"] = config_values(output, prefixes)
    hooks = os.path.join(git_dir, "hooks")
    if os.path.isdir(hooks):
        facts["hooks"] = {name: os.access(os.path.join(hooks, name), os.X_OK) for name in sorted(os.listdir(hooks))
                          if not name.endswith(".sample")}
    return facts


def worktrees(reader):
    _, output = reader.git("worktree", "list", "--porcelain", "-z")
    found = []
    for block in output.decode("utf-8", "replace").split("\0\0"):
        fields = dict((line.partition(" ")[0], line.partition(" ")[2]) for line in block.split("\0") if line)
        if fields:
            found.append({"path": fields.get("worktree"), "head_id": fields.get("HEAD"), "head": fields.get("branch"),
                          "there": os.path.isdir(fields.get("worktree") or "")})
    return found


def config_values(output, prefixes=("",)):
    values = {}
    for entry in output.decode("utf-8", "replace").split("\0"):
        key, _, value = entry.partition("\n")
        if key and key.lower().startswith(prefixes):
            values.setdefault(key, []).append(value)
    return values


def owner_of(path):
    info = os.stat(path)
    try:
        user = pwd.getpwuid(info.st_uid).pw_name
    except KeyError:
        user = str(info.st_uid)
    return user


def read_file(path):
    try:
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode):
            return {"exists": True, "file": False, "mode": stat.S_IMODE(info.st_mode), "owner": owner_of(path)}
        with open(path, "rb") as f:
            content = f.read(MAX_TEXT * 4)
    except OSError:
        return {"exists": False}
    return {"exists": True, "file": True, "mode": stat.S_IMODE(info.st_mode), "owner": owner_of(path),
            "size": info.st_size, "text": text(content)}


def read_account(_request):
    status, output = run(["git", *BASE, "config", "--list", "-z"], env=environment(), cwd="/")
    values = config_values(output) if status == 0 else {}
    # what the options of this tool add is not the configuration of the account
    for key in ("safe.directory", "core.fsmonitor"):
        values.pop(key, None)
    return {"config": values}


# -- play ----------------------------------------------------------------------------------------------------------


def listing(root):
    """{relative path: text} of the files under a directory."""
    found = {}
    for directory, directories, files in os.walk(root):
        directories[:] = sorted(d for d in directories if d != ".git")
        for name in sorted(files):
            path = os.path.join(directory, name)
            found[os.path.relpath(path, root)] = read_file(path).get("text")
    return found


def state_of(path):
    """What tells whether a guarded directory was changed."""
    found = {}
    for directory, directories, files in os.walk(path):
        for name in directories + files:
            full = os.path.join(directory, name)
            info = os.lstat(full)
            found[os.path.relpath(full, path)] = (info.st_mode, info.st_ino, info.st_mtime_ns, info.st_size)
    return found


def play_op(op, scratch, env):
    kind, args = op[0], [str(a).replace("{scratch}", scratch) for a in op[1:]]
    if kind in ("git", "input"):
        data = args.pop(0).encode() if kind == "input" else None
        status, output = run(["git", *args], data=data, env=env, cwd=scratch, merge=True)
        return [status, text(output, MAX_OUTPUT)]
    if kind == "ssh":
        status, output = run(["ssh", *args], env=env, cwd=scratch, merge=True)
        return [status, text(output, MAX_OUTPUT)]
    path = os.path.join(scratch, args[0])
    if kind == "mkdir":
        os.makedirs(path, exist_ok=True)
        return None
    if kind == "remove":
        if os.path.isdir(path):
            shutil.rmtree(path)
        elif os.path.exists(path):
            os.unlink(path)
        return None
    if kind == "mode":
        os.chmod(path, int(args[1], 8))
        return None
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        if kind == "write":
            f.write(args[1])
        elif kind == "fill":
            f.write(("x" * 63 + "\n") * (int(args[1]) // 64) + "y" * (int(args[1]) % 64))
        else:
            raise ValueError(f"unknown op {kind!r}")
    return None


def play(request):
    scratch = tempfile.mkdtemp(prefix="sre-git-")
    try:
        # the copies of the guarded directories, beside the scratch directory: a play may empty its own
        guarded = {}
        for number, path in enumerate(request.get("guard", [])):
            if os.path.isdir(path):
                copy = f"{scratch}.guard{number}"
                run(["cp", "-a", path, copy])
                guarded[path] = (copy, state_of(path))
        env = environment(GIT_AUTHOR_NAME="Probe", GIT_AUTHOR_EMAIL="probe@localhost", GIT_COMMITTER_NAME="Probe",
                          GIT_COMMITTER_EMAIL="probe@localhost", GIT_CONFIG_COUNT="2",
                          GIT_CONFIG_KEY_0="safe.directory", GIT_CONFIG_VALUE_0="*",
                          GIT_CONFIG_KEY_1="commit.gpgsign", GIT_CONFIG_VALUE_1="false")
        env.pop("GIT_OPTIONAL_LOCKS")
        env.update({k: v.replace("{scratch}", scratch) for k, v in request.get("env", {}).items()})
        results = []
        try:
            for name, path in request.get("copy", {}).items():
                if run(["cp", "-a", path, os.path.join(scratch, name)])[0] != 0:
                    return {"ops": [], "missing": path}
            for op in request["ops"]:
                results.append(play_op(op, scratch, env))
            lists = {name: listing(os.path.join(scratch, name)) for name in request.get("list", [])}
        finally:
            changed = []
            for path, (copy, before) in guarded.items():
                if state_of(path) != before:
                    changed.append(path)
                    shutil.rmtree(path, ignore_errors=True)
                    run(["cp", "-a", copy, path])
                shutil.rmtree(copy, ignore_errors=True)
        return {"ops": results, "lists": lists, "changed": changed}
    except (OSError, ValueError) as error:
        return {"ops": [], "error": f"{type(error).__name__}: {error}"}
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


KINDS = {"repo": read_repo, "account": read_account, "file": lambda r: read_file(r["path"]), "play": play}


def main(argv):
    if len(argv) == 3 and argv[1] == "build":
        build(argv[2])
    elif len(argv) >= 3 and argv[1] == "restart":
        restart(argv[2], argv[3:])
    elif len(argv) == 3 and argv[1] == "read":
        requests = json.loads(base64.b64decode(argv[2]))
        print(json.dumps({name: KINDS[request["kind"]](request) for name, request in requests.items()}))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
