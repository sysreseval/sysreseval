"""Git 2: working with others: remotes, a server over SSH, hooks and signatures.

Seven machines on ``lan``, on the Debian 13 base image, nothing to build:

- ``dev`` (part 1 and the bonus): clones of repositories of ``hub``: a branch to push with its upstream, a push refused
  because a colleague pushed first, an annotated tag to push, a merged branch to delete on the server; and ``~/app``,
  which gets a library as a submodule;
- ``hub``: the given server of these repositories (account ``git``, ``git-shell``).  It has no terminal: it would show
  a solution of part 2;
- ``server`` (part 2): the server the student sets up: an account, a bare repository, the keys of two people, no
  rewriting;
- ``hooks`` (part 3): ``~/ledger``, whose commits need a ticket number, no conflict marker and no big file;
- ``web`` (part 4): ``/srv/git/site.git`` and its clone ``~/site``: a rule on the authors, the deployment of ``main``;
- ``signing`` (part 5): ``~/handbook``: a commit and a tag signed with an SSH key, the keys of the colleagues, a forged
  commit to find;
- ``colleague`` (hidden): the SSH client of the evaluation for ``server``.

Points: 14 + 12 + 12 + 14 + 12 = 64, bonus 6.

Each instance draws (rule 16) the addresses, the people, their domain and their keys, the names of the branches, of the
repository of ``server`` and of the library, the releases, the prefix of the tickets, the limit of size, the dates and
the contents (so the ids of the commits differ from one project to the next) and the place of the forged commit.
Fixed: the names of the machines and of the other repositories.

As in ``git1.py``, the repositories are described with ``lib/git_repo.py`` and built by ``lib/git_probe.py``, and the
result counts, never the commands typed.  What a hook or a server accepts is **tried**: hidden commits and pushes on a
temporary copy of the repository, removed afterwards; the directory ``web`` deploys to is put back if a hook wrote in
it.  A state ``solve_partN`` puts its part back as it was given, then runs the scripts of ``SOLUTIONS``, the very ones
the solutions of the questions show.
"""
import base64
import random
import re
import secrets
from dataclasses import dataclass
from ipaddress import IPv4Network
from types import SimpleNamespace
from typing import Dict, List

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from git_repo import (
    EXECUTABLE,
    EXERCISES,
    GITLINK,
    TOOL_PATH,
    Person,
    Repo,
    Trial,
    Writer,
    changed,
    install_exercises,
    install_git_tool,
    plain_directory,
    read_machine,
    repo_request,
    repository,
    restart_exercises,
    same_text,
)
from ips import random_ipv4networks, random_ipv4s
from net_config import set_ip_forward, set_net_config_entry
from ssh import generate_ed25519_keypair
from sysadmin import getent_cmd, norm, parse_passwd

default_language = "en"
tr = make_tr(default_language)

title = tr("Git 2: remotes, a server over SSH, hooks and signatures")
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True

IMAGE = sre_docker_image("base13")
MACHINES = ("dev", "hub", "server", "hooks", "web", "signing", "colleague")
HOME = "/root"

# ---------------------------------------------------------------------------
# what the instances draw (the examples of the course are in none of these lists)
# ---------------------------------------------------------------------------
NAMES = ("Ada Brandt", "Boris Klein", "Carla Ruiz", "Dario Conti", "Elif Demir", "Farid Nasri", "Greta Holm",
         "Hugo Perrin", "Ines Costa", "Jonas Weber", "Keiko Mori", "Lena Fischer")
DOMAINS = ("northwind.example", "meridian.example", "bluefin.example", "oakridge.example", "sunfield.example")
OUTSIDE = "freelance.example"
WORDS = ("amber", "anchor", "aspen", "basalt", "beacon", "birch", "canyon", "cedar", "comet", "coral", "delta", "ember",
         "falcon", "fjord", "garnet", "glacier", "harbor", "heron", "indigo", "jasper", "juniper", "kestrel", "lagoon",
         "lantern", "maple", "marble", "meadow", "nebula", "nimbus", "orchid", "pebble", "quartz", "raven", "saffron")
DISHES = ("onion-soup", "apple-tart", "lentil-salad", "fish-stew", "rice-pudding")
FORUM_BRANCHES = ("mobile-view", "emoji-picker", "mail-digest", "avatars", "quote-button", "night-theme")
SERVER_REPOS = ("orders", "payroll", "tickets", "intranet", "catalog")
LIBRARIES = ("textlib", "datelib", "mathlib", "colorlib", "pathlib2")
TICKETS = ("SHOP", "BILL", "DESK", "CORE", "FLOW")
SIZE_LIMITS = (40000, 60000, 80000, 120000, 150000)
SALES = ("winter", "spring", "summer", "autumn")

# the names the questions give (the evaluation looks for them)
HANDBOOK_MESSAGE = "Add the rule on expenses"
FORGED_TAG = "forged"
SITE_BARE, DEPLOY_DIR = "/srv/git/site.git", "/var/www/site"
KEYS_DIR = f"{HOME}/keys"
SERVER_HOME = "/srv/git"
TRIAL_BARE = f"{SERVER_HOME}/.sre-trial.git"
SIGNERS_FILE = f"{HOME}/.ssh/allowed_signers"


@dataclass(slots=True)
class Data(Data0):
    seed: int
    domain: str
    team: List[str]                 # the four people of the given histories; the first three sign their commits
    outsider: str                   # the author of an old commit of ~/site
    keys: Dict[str, List[str]]      # name → private key, public line
    dish: str                       # the branch of ~/recipes
    release: str                    # the version to tag in ~/player
    merged_branch: str
    open_branch: str
    server_repo: str
    ticket: str
    size_limit: int
    sale: str
    handbook_release: str
    library: str
    library_versions: List[str]

    @classmethod
    def generate(cls):
        rnd = random.Random(secrets.randbits(64))
        people = rnd.sample(NAMES, 5)
        domain = rnd.choice(DOMAINS)
        merged, still_open = rnd.sample(FORUM_BRANCHES, 2)
        major, minor = rnd.randint(1, 4), rnd.randint(1, 7)
        owners = {"hub": "root@hub", "dev": "root@dev", "student": f"student@{domain}",
                  "member": _person(people[2], domain).email, "former": _person(people[3], domain).email,
                  **{f"team{i}": _person(people[i], domain).email for i in range(3)}}
        data = cls(
            seed=rnd.randrange(1, 10 ** 9),
            domain=domain,
            team=people[:4],
            outsider=people[4],
            keys={name: list(generate_ed25519_keypair(comment)) for name, comment in owners.items()},
            dish=rnd.choice(DISHES),
            release=f"{rnd.randint(2, 6)}.{rnd.randint(1, 9)}",
            merged_branch=merged,
            open_branch=still_open,
            server_repo=rnd.choice(SERVER_REPOS),
            ticket=rnd.choice(TICKETS),
            size_limit=rnd.choice(SIZE_LIMITS),
            sale=rnd.choice(SALES),
            handbook_release=f"{rnd.randint(2, 6)}.{rnd.randint(1, 9)}",
            library=rnd.choice(LIBRARIES),
            library_versions=[f"v{major}.{minor}", f"v{major}.{minor + 1}"],
        )
        data.nets.lan = random_ipv4networks(24, from_network=IPv4Network("172.16.0.0/12"))[0]
        for name, interface in zip(MACHINES, random_ipv4s(data.nets.lan, len(MACHINES))):
            setattr(data.ips, name, interface)
        return data


def _rnd(d, salt: str) -> random.Random:
    return random.Random(f"{d.seed}:{salt}")


def _person(name: str, domain: str) -> Person:
    return Person(name, f"{name.lower().replace(' ', '.')}@{domain}")


def member(d, i: int) -> Person:
    return _person(d.team[i], d.domain)


def student(d) -> Person:
    """The identity git has on the machines."""
    return Person("Student", f"student@{d.domain}")


def first_name(person: Person) -> str:
    return person.name.split()[0]


def _writer(d, salt: str) -> Writer:
    """Commits by the people of the team."""
    return Writer(_rnd(d, salt), [member(d, i) for i in range(4)])


# ---------------------------------------------------------------------------
# part 1 and the bonus: the clones of dev and the repositories of hub
# ---------------------------------------------------------------------------
RECIPES, BUDGET, PLAYER, FORUM, APP = (f"{HOME}/{x}" for x in ("recipes", "budget", "player", "forum", "app"))


def _on_hub(name: str) -> str:
    return f"{SERVER_HOME}/{name}.git"


def _url(name: str) -> str:
    """The address of a repository of hub, as dev knows it (relative to the home of the account)."""
    return f"git@hub:{name}.git"


def _origin(url: str, *branches: str) -> list:
    """The settings of a clone, *branches* having their upstream."""
    settings = [("remote.origin.url", url), ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*")]
    for branch in branches:
        settings += [(f"branch.{branch}.remote", "origin"), (f"branch.{branch}.merge", f"refs/heads/{branch}")]
    return settings


def _cloned(name: str, history, local: dict, on_hub: dict, seen: dict = None) -> dict:
    """The clone of dev and the repository of hub: *local* and *on_hub* = {branch: commit}; *seen* = the branches of
    hub as the clone last saw them (those of hub by default)."""
    refs = {f"refs/heads/{b}": c for b, c in local.items()}
    refs.update({f"refs/remotes/origin/{b}": c for b, c in (seen or on_hub).items()})
    clone = repository(f"{HOME}/{name}", history, refs=refs, config=_origin(_url(name), "main"))
    clone["first"] = f"ssh git@hub restart-exercise {name}"
    bare = repository(_on_hub(name), history, refs={f"refs/heads/{b}": c for b, c in on_hub.items()}, bare=True,
                      owner="git:git")
    return {"spec": clone, "hub": [bare]}


def recipes(d):
    w = _writer(d, "recipes")
    dish = d.dish.replace("-", " ")
    w.commit("Start the cook book", {"README.md": "# Cook book\n"})
    w.commit("Add the bread", {"bread.md": f"# Bread\n\n{w.rnd.randint(400, 900)} g of flour.\n"})
    main = w.commit("Add the omelette", {"omelette.md": f"# Omelette\n\n{w.rnd.randint(3, 8)} eggs.\n"})
    w.history.at(d.dish, main)
    file, text = f"{d.dish}.md", f"# {dish.capitalize()}\n\nFor {w.rnd.randint(2, 9)} people.\n"
    w.commit(f"Start the {dish}", {file: text}, branch=d.dish, author=student(d))
    tip = w.commit(f"Finish the {dish}", {file: text + f"{w.rnd.randint(20, 90)} minutes.\n"}, branch=d.dish,
                   author=student(d))
    return SimpleNamespace(history=w.history, main=main, tip=tip,
                           **_cloned("recipes", w.history, {"main": main, d.dish: tip}, {"main": main}))


def budget(d):
    w = _writer(d, "budget")
    w.commit("Start the budget", {"README.md": "# Budget\n"})
    w.commit("Add January", {"january.csv": f"rent;{w.rnd.randint(500, 900)}\n"})
    base = w.commit("Add February", {"february.csv": f"rent;{w.rnd.randint(500, 900)}\n"})
    w.history.at("theirs", base)
    theirs = w.commit("Add March", {"march.csv": f"rent;{w.rnd.randint(500, 900)}\npaint;{w.rnd.randint(20, 90)}\n"},
                      branch="theirs", author=member(d, 1))
    mine = w.commit("Explain the columns", {"README.md": f"# Budget\n\nOne line per expense, in euros, for the flat of "
                                            f"the {w.rnd.choice(WORDS)} street.\n"}, author=student(d))
    return SimpleNamespace(history=w.history, base=base, theirs=theirs, mine=mine,
                           expected=changed(theirs.files, {"README.md": mine.files["README.md"]}),
                           **_cloned("budget", w.history, {"main": mine}, {"main": theirs}, {"main": base}))


def player(d):
    w = _writer(d, "player")
    major, minor = d.release.split(".")

    def program(version, tracks):
        return f"#!/usr/bin/env python3\nVERSION = \"{version}\"\nTRACKS = {tracks}\nprint(\"playing\", TRACKS)\n"

    before = f"{int(major) - 1}.{w.rnd.randint(1, 9)}"
    w.commit("Start the player", {"player.py": (EXECUTABLE, program(before, w.rnd.randint(2, 9)))})
    w.commit("Play more tracks", {"player.py": (EXECUTABLE, program(before, w.rnd.randint(10, 19)))})
    final = program(d.release, w.rnd.randint(20, 40))
    ready = w.commit(f"Prepare the release {d.release}", {"player.py": (EXECUTABLE, final)})
    w.commit("Draft the equalizer", {"equalizer.py": f"BANDS = {w.rnd.randint(3, 12)}\n"})
    tip = w.commit("Draft the play lists", {"playlists.py": f"MAXIMUM = {w.rnd.randint(50, 500)}\n"})
    return SimpleNamespace(history=w.history, ready=ready, tip=tip,
                           **_cloned("player", w.history, {"main": tip}, {"main": tip}))


def forum(d):
    w = _writer(d, "forum")
    w.commit("Start the forum", {"README.md": "# Forum\n"})
    base = w.commit("Add the search", {"search.py": f"RESULTS = {w.rnd.randint(10, 50)}\n"})
    tips = {}
    for branch in (d.merged_branch, d.open_branch):
        words, file = branch.replace("-", " "), branch.replace("-", "_") + ".py"
        w.history.at(branch, base)
        w.commit(f"Start the {words}", {file: "READY = False\n"}, branch=branch)
        tips[branch] = w.commit(f"Work on the {words}", {file: f"READY = False\nSTEP = {w.rnd.randint(2, 9)}\n"},
                                branch=branch)
    tip = tips[d.merged_branch]
    files = {p: c for p, c in tip.files.items() if p not in base.files}
    w.commit(f"Merge branch '{d.merged_branch}'", files, parents=[base, tip])
    main = w.commit("Limit the size of the messages", {"limits.py": f"CHARACTERS = {w.rnd.randint(1000, 9000)}\n"})
    return SimpleNamespace(history=w.history, main=main, tips=tips,
                           **_cloned("forum", w.history, {"main": main}, {"main": main, **tips}))


def library(d):
    """The library of the bonus, on hub only: two releases, the second one fixing the first."""
    w = _writer(d, "library")
    w.commit(f"Start {d.library}", {"README.md": f"# {d.library}\n"})
    versions = []
    for version, limit in zip(d.library_versions, (0, w.rnd.randint(10, 99))):
        program = f"VERSION = \"{version}\"\nLIMIT = {limit}\n"
        versions.append(w.commit(f"Release {version}", {f"{d.library}.py": program}))
        w.history.tag(version, versions[-1])
    tip = w.commit("Start the next release", {f"{d.library}.py": "VERSION = \"next\"\nLIMIT = None\n"})
    refs = {"refs/heads/main": tip, **{f"refs/tags/{v}": c for v, c in zip(d.library_versions, versions)}}
    return SimpleNamespace(history=w.history, versions=versions,
                           bare=repository(_on_hub(d.library), w.history, refs=refs, bare=True, owner="git:git"))


def app(d):
    w = _writer(d, "app")
    w.commit("Start the application", {"README.md": "# Application\n"})
    main = w.commit("Add the program", {"app.py": f"PORT = {w.rnd.randint(8100, 8900)}\n"})
    ns = _cloned("app", w.history, {"main": main}, {"main": main})
    return SimpleNamespace(history=w.history, main=main, spec=ns["spec"],
                           hub=[*ns["hub"], dict(library(d).bare, part_of="app.git")])


# ---------------------------------------------------------------------------
# part 3: ~/ledger
# ---------------------------------------------------------------------------
LEDGER = f"{HOME}/ledger"


def ledger(d):
    w = _writer(d, "ledger")
    w.commit(f"{d.ticket}-{w.rnd.randint(1, 9)}: Start the ledger",
             {"README.md": "Ledger\n======\n\nOne file per year.\n"})
    w.commit(f"{d.ticket}-{w.rnd.randint(10, 19)}: Add the accounts",
             {"accounts.csv": f"bank;{w.rnd.randint(1000, 9000)}\ncash;{w.rnd.randint(10, 90)}\n"})
    w.commit(f"{d.ticket}-{w.rnd.randint(20, 29)}: Add last year", {"2025.csv": f"rent;{w.rnd.randint(500, 900)}\n"})
    return SimpleNamespace(history=w.history, spec=repository(LEDGER, w.history))


# ---------------------------------------------------------------------------
# part 4: ~/site and its server repository, on the same machine
# ---------------------------------------------------------------------------
SITE = f"{HOME}/site"


def _page(title_, body) -> str:
    return f"<html>\n<head><title>{title_}</title></head>\n<body>\n{body}\n</body>\n</html>\n"


def site(d):
    w = _writer(d, "site")
    shop = w.rnd.choice(WORDS).capitalize()
    w.commit("Open the site", {"index.html": _page(shop, f"<h1>{shop}</h1>"), "css/style.css": "body { margin: 0 }\n"})
    w.commit("Draw the logo", {"logo.svg": f"<svg width=\"{w.rnd.randint(20, 90)}\"></svg>\n"},
             author=_person(d.outsider, OUTSIDE))
    main = w.commit("Add the opening hours", {"hours.html": _page("Hours", f"<p>From {w.rnd.randint(7, 10)}:00</p>")})
    index = _page(shop, f"<h1>{shop}</h1>\n<a href=\"sale.html\">The {d.sale} sale</a>")
    waiting = w.commit(f"Announce the {d.sale} sale", {
        "index.html": index, "sale.html": _page("Sale", f"<p>{w.rnd.randint(10, 60)} % off</p>")}, author=student(d))
    clone = repository(SITE, w.history, refs={"refs/heads/main": waiting, "refs/remotes/origin/main": main},
                       config=_origin(SITE_BARE, "main"))
    clone["related"] = [SITE_BARE, DEPLOY_DIR]
    bare = repository(SITE_BARE, w.history, refs={"refs/heads/main": main}, bare=True,
                      config=[("deploy.directory", DEPLOY_DIR)])
    return SimpleNamespace(history=w.history, main=main, waiting=waiting, spec=clone,
                           others=[dict(bare, part_of="site"), dict(plain_directory(DEPLOY_DIR, {}), part_of="site")])


# ---------------------------------------------------------------------------
# part 5: ~/handbook
# ---------------------------------------------------------------------------
HANDBOOK = f"{HOME}/handbook"
CHAPTERS = ("travel", "holidays", "telephones", "badges", "parking", "meetings", "training", "printers", "visitors")


def handbook(d):
    """Commits by three people, each signed with the key of its author but one: the name of the first person on it, the
    key of the second."""
    w = _writer(d, "handbook")
    chapters = w.rnd.sample(CHAPTERS, 8)
    authors = [0, 1, 2, 0, 1, 2, 0, w.rnd.choice((1, 2))]
    w.rnd.shuffle(authors)
    # not the last commit, nor the first one
    place = w.rnd.choice([i for i, a in enumerate(authors) if a == 0 and 1 <= i <= 6])
    signers, forged = {}, None
    for i, (chapter, author) in enumerate(zip(chapters, authors)):
        signer = 1 if i == place else author
        text = f"# {chapter.capitalize()}\n\nAsk {w.rnd.choice(WORDS)} {w.rnd.randint(100, 999)}.\n"
        commit = w.commit(f"Write the chapter on {chapter}", {f"{chapter}.md": text}, author=member(d, author),
                          key=d.keys[f"team{signer}"][0])
        signers[commit.id] = member(d, signer).email
        forged = commit if i == place else forged
    text = f"# Expenses\n\nAbove {w.rnd.randint(20, 90)} euros, ask first.\n"
    return SimpleNamespace(history=w.history, tip=commit, forged=forged, signers=signers,
                           expected=changed(commit.files, {"expenses.md": text}),
                           spec=repository(HANDBOOK, w.history, files={"expenses.md": text},
                                           ops=[["add", "expenses.md"]]))


#: the exercises of each part: the machine, the functions that describe its repositories (none on server)
EXERCISES_OF = {"part1": ("dev", (recipes, budget, player, forum)), "part2": ("server", ()),
                "part3": ("hooks", (ledger,)), "part4": ("web", (site,)), "part5": ("signing", (handbook,)),
                "bonus": ("dev", (app,))}


# ---------------------------------------------------------------------------
# the solutions: shown by the questions to the instructor, run by the states
# ---------------------------------------------------------------------------
def solve_push(d) -> str:
    return f"""cd ~/recipes
git push -u origin {d.dish}
"""


def solve_refused(d) -> str:
    return """cd ~/budget
git pull --rebase
git push
"""


def solve_release(d) -> str:
    return f"""cd ~/player
git tag -a v{d.release} -m "Release {d.release}" $(git log --format=%h --grep="Prepare the release")
git push origin v{d.release}
"""


def solve_cleanup(d) -> str:
    return f"""cd ~/forum
git branch -r --merged origin/main
git push origin --delete {d.merged_branch}
"""


def solve_account(d) -> str:
    return f"""useradd -m -d /srv/git -s /usr/bin/git-shell git
sudo -u git git init --bare -b main /srv/git/{d.server_repo}.git
"""


def _key_file(d, name: str) -> str:
    """The name of a public key in ~/keys of server."""
    return "dev.pub" if name == "dev" else f"{first_name(member(d, 2 if name == 'member' else 3)).lower()}.pub"


def solve_keys(d) -> str:
    return f"""cd ~/keys
sudo -u git mkdir -m 700 /srv/git/.ssh
cat dev.pub {_key_file(d, "member")} | sudo -u git tee /srv/git/.ssh/authorized_keys
sudo -u git chmod 600 /srv/git/.ssh/authorized_keys
"""


def solve_protection(d) -> str:
    return f"""sudo -u git git -C /srv/git/{d.server_repo}.git config receive.denyNonFastForwards true
sudo -u git git -C /srv/git/{d.server_repo}.git config receive.denyDeletes true
"""


def solve_commit_msg(d) -> str:
    return f"""cd ~/ledger
mkdir -p .githooks
cat > .githooks/commit-msg <<'END'
#!/bin/sh
if head -n 1 "$1" | grep -Eq '^{d.ticket}-[0-9]+: .+'; then
    exit 0
fi
echo "The first line must look like {d.ticket}-123: what changed" >&2
exit 1
END
chmod +x .githooks/commit-msg
git config core.hooksPath .githooks
git add .githooks/commit-msg
git commit -m "{d.ticket}-31: Check the messages" .githooks/commit-msg
"""


def solve_pre_commit(d) -> str:
    return f"""cd ~/ledger
mkdir -p .githooks
cat > .githooks/pre-commit <<'END'
#!/bin/bash
status=0
while IFS= read -r -d '' file; do
    if git show ":$file" | grep -Eq '^(<<<<<<<|>>>>>>>) '; then
        echo "$file: conflict markers" >&2
        status=1
    fi
    if [ "$(git cat-file -s ":$file")" -gt {d.size_limit} ]; then
        echo "$file: larger than {d.size_limit} bytes" >&2
        status=1
    fi
done < <(git diff --cached --name-only --diff-filter=ACMR -z)
exit $status
END
chmod +x .githooks/pre-commit
git config core.hooksPath .githooks
git add .githooks/pre-commit
git commit -m "{d.ticket}-32: Check the files" .githooks/pre-commit
"""


def solve_pre_receive(d) -> str:
    return f"""cat > /srv/git/site.git/hooks/pre-receive <<'END'
#!/bin/sh
while read -r old new ref; do
    case "$new" in
        *[!0]*) ;;
        *) continue ;;
    esac
    for commit in $(git rev-list "$new" --not --all); do
        author=$(git log -1 --format=%ae "$commit")
        case "$author" in
            *@{d.domain}) ;;
            *) echo "$commit: $author is not an address of {d.domain}" >&2
               exit 1 ;;
        esac
    done
done
END
chmod +x /srv/git/site.git/hooks/pre-receive
"""


def solve_post_receive(d) -> str:
    return """cat > /srv/git/site.git/hooks/post-receive <<'END'
#!/bin/sh
directory=$(git config deploy.directory)
while read -r old new ref; do
    if [ "$ref" = refs/heads/main ]; then
        git --work-tree="$directory" checkout -f main
        echo "main is deployed in $directory"
    fi
done
END
chmod +x /srv/git/site.git/hooks/post-receive
cd ~/site
git push
"""


def solve_signature(d) -> str:
    return f"""git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_ed25519.pub
cd ~/handbook
git commit -S -m "{HANDBOOK_MESSAGE}"
git tag -s v{d.handbook_release} -m "Release {d.handbook_release}"
"""


def solve_signers(d) -> str:
    return """cd ~/keys
for file in *.pub; do
    read -r type key address < "$file"
    echo "$address $type $key"
done > ~/.ssh/allowed_signers
git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers
"""


def solve_forged(d) -> str:
    return f"""cd ~/handbook
git log --format='%h %G? author %ae, key of %GS'
commit=$(git log --author={member(d, 0).email} --format='%h %GS' | grep -v {member(d, 0).email} | cut -d " " -f 1)
git tag forged "$commit"
"""


def solve_submodule(d) -> str:
    first, second = d.library_versions
    return f"""cd ~/app
git submodule add {_url(d.library)} vendor/{d.library}
git -C vendor/{d.library} checkout {first}
git add vendor/{d.library}
git commit -m "Add {d.library} {first}"
git -C vendor/{d.library} checkout {second}
git add vendor/{d.library}
git commit -m "Move {d.library} to {second}"
"""


SOLUTIONS = {"part1": (solve_push, solve_refused, solve_release, solve_cleanup),
             "part2": (solve_account, solve_keys, solve_protection),
             "part3": (solve_commit_msg, solve_pre_commit), "part4": (solve_pre_receive, solve_post_receive),
             "part5": (solve_signature, solve_signers, solve_forged), "bonus": (solve_submodule,)}


def script_cmd(script: str) -> str:
    """One line that runs a script in bash as the student would type it, and stops at its first error."""
    return f'HOME={HOME} bash -ec "$(echo {base64.b64encode(script.encode()).decode()} | base64 -d)"'


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------
# what git@hub answers besides git: a sentence, and the command that puts a repository back (used by restart-exercise)
HUB_WELCOME = """#!/bin/sh
echo "Welcome to hub. This account gives access to its Git repositories, not to a shell."
"""
HUB_RESTART = f"""#!/bin/sh
exec python3 {TOOL_PATH} restart {EXERCISES} "$1.git"
"""
START_SSHD = ("mkdir -p /run/systemd/system; sed -i 's/^session\\s\\+required\\s\\+pam_loginuid.so/session optional "
              "pam_loginuid.so/' /etc/pam.d/sshd; systemctl start ssh")


class NetScheme(NetScheme0):
    _machine_specs = {
        "dev": {"image": IMAGE, "color": "lightyellow"},
        "hub": {"image": IMAGE, "color": "lightgrey", "allow_connection": False},
        "server": {"image": IMAGE, "color": "lightblue"},
        "hooks": {"image": IMAGE, "color": "lightpink"},
        "web": {"image": IMAGE, "color": "lightgreen"},
        "signing": {"image": IMAGE, "color": "lavender"},
        "colleague": {"image": IMAGE, "hidden": True, "allow_connection": False},
    }
    _network_specs = {"lan": {"color": "lightyellow"}}
    _topology = {"lan": {m: 0 for m in MACHINES}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Remote repositories"), tag="remotes")
            + tr("""

A repository can know others: its **remotes**. A clone knows the one it was copied from under the name
`origin`.

```
git clone git@git.company.example:project.git     # copies the whole history into ./project
git remote -v                                     # the remotes and their addresses
git fetch                                         # brings what is new, changes none of your branches
git pull                                          # git fetch, then integrates into the current branch
git push                                          # sends the commits of the current branch
```

| address | access |
|---------|--------|
| `git@git.company.example:project.git` | SSH; the path starts at the home directory of the account `git` |
| `ssh://git@git.company.example/srv/git/project.git` | SSH; the path is absolute |
| `https://git.company.example/project.git` | HTTPS |
| `/srv/git/project.git` | a directory of the same machine |

`origin/main` is a **remote-tracking branch**: the place of `main` on `origin` **the last time you asked**. It
moves with `git fetch`, `git pull` and `git push` only. Between two of them the server may have changed, and
your repository does not know it.

`git log --oneline --graph --all` shows your branches and those of the remotes together.
""")
            + info_subtitle(tr("The upstream of a branch"), tag="upstream")
            + tr("""

The **upstream** of a branch is the remote branch it is compared with: this is what `git status` uses to say
`Your branch is ahead of 'origin/main' by 2 commits`, and what `git pull` and `git push` use when they are
typed alone.

A clone gives one to `main`. A branch you create has none:

```
fatal: The current branch topic has no upstream branch.
```

The first push chooses it, with `-u` (or `--set-upstream`):

```
git push -u origin topic
```

- `git push origin topic`, without `-u`, sends the branch as well, but leaves it without upstream.
- `git branch -vv` lists the branches with their upstream and how far they are from it.
- `git branch -u origin/topic` sets it afterwards.
- The setting is written in `.git/config`: `branch.topic.remote` and `branch.topic.merge`.
""")
            + info_subtitle(tr("When a push is refused"), tag="refused")
            + tr("""

A server accepts a push when it only **adds** commits after the ones it has. If somebody pushed before you, your
branch and the one of the server have **diverged**:

```
 ! [rejected]        main -> main (fetch first)
```

Get the new commits, put yours after them, push again. There are two ways:

| command | result |
|---------|--------|
| `git pull --rebase` | your commits are made again **after** those of the server: the history stays a line |
| `git pull --no-rebase` | a merge commit joins the two lines |

- `git pull` alone answers `fatal: Need to specify how to reconcile divergent branches.` until you choose, for
  one command as above, or for good: `git config --global pull.rebase true`.
- Rebasing is fine here: your commits were not on the server yet, so nobody has them.
- A conflict is solved as in any rebase: correct the files, `git add`, `git rebase --continue`; or
  `git rebase --abort` to come back.
- `git push --force` also makes the refusal disappear, and with it **the commits of the others**: the branch of
  the server is replaced by yours. When you must rewrite a branch that is yours alone, use
  `--force-with-lease`: it refuses if the server has something you have not seen.
""")
            + info_subtitle(tr("Tags and branches on the server"), tag="server-refs")
            + tr("""

**Tags.** There are two kinds:

- `git tag v7.1` puts a simple name on a commit (a lightweight tag);
- `git tag -a v7.1 -m "Release 7.1"` makes an **annotated** tag: an object with an author, a date and a
  message. This is the one to use for a release. `git cat-file -t v7.1` answers `tag` for an annotated tag,
  `commit` for the other.

Both accept a commit as last argument; without it they mark the current one. `git push` does **not** send the
tags: name the tag (`git push origin v7.1`), or use `git push --follow-tags`, which also sends the annotated tags
found on the branch it pushes. A tag that was published does not move any more: others have it.

**Branches.** A merged branch is only a name left on the server.

```
git fetch --prune                         # forgets the remote branches that are gone
git branch -r --merged origin/main        # the remote branches whose commits are all in main
git branch -r --no-merged origin/main     # those that hold something else
git push origin --delete topic            # deletes the branch on the server
```

`git branch -d topic` deletes your local branch, not the one of the server. `git branch -d -r origin/topic` only
forgets the remote-tracking branch: the next `git fetch` brings it back.
""")
            + info_subtitle(tr("Git over SSH"), tag="ssh")
            + tr("""

With an SSH address, git runs the program `ssh`, which starts a git command on the server. What works with `ssh`
works with git: the keys, `~/.ssh/config`, the agent.

- **Your key**: `~/.ssh/id_ed25519` stays with you, `~/.ssh/id_ed25519.pub` is given to the server.
  `ssh-keygen -t ed25519` makes a pair.
- **The key of the server**: at the first connection `ssh` shows its fingerprint and asks; `yes` records it in
  `~/.ssh/known_hosts`. In a script nobody answers, and the connection fails: `Host key verification failed.`
- `Permission denied (publickey)`: the server does not know your key, or refuses to read the file that holds it
  because its rights are too wide.
- `GIT_SSH_COMMAND="ssh -v" git fetch` shows the exchange.
""")
            + info_subtitle(tr("Setting up a Git server"), tag="server")
            + tr("""

A Git server needs no special program: an account, SSH, and **bare** repositories. A bare repository has no working
tree, only what is in `.git` elsewhere; its name ends with `.git` by habit. One can push to any of its branches,
whereas a normal repository refuses a push to the branch it has checked out.

```
git init --bare -b main /srv/git/project.git
```

`-b main` chooses the branch its `HEAD` names, the one a clone checks out. If nobody ever pushes a branch of that
name, the clones come out empty, with the warning `remote HEAD refers to nonexistent ref`. It can be changed later:
`git -C /srv/git/project.git symbolic-ref HEAD refs/heads/trunk`.

**One account for everybody.** Usually a single account, `git`, owns the repositories, and everyone connects to it
with their own key. The file `~git/.ssh/authorized_keys` holds the public keys, one per line. Removing a line takes
the access away.

- `sshd` ignores the file if somebody else than its owner may write to it: directory `.ssh` in mode 700, file in mode
  600, both owned by `git`.
- The repositories must belong to `git` too. If root made them, git refuses to touch them:
  `fatal: detected dubious ownership in repository`. As root, run the commands in the name of the account:
  `sudo -u git COMMAND`.

**No shell.** An account that everyone shares must not give a shell on the server. `/usr/bin/git-shell`, as login
shell of the account (option `-s` of `useradd` and `usermod`), accepts the three commands of git and refuses the rest:
`fatal: unrecognized command`.

**No rewriting.** By default a bare repository accepts a forced push and the deletion of a branch (all but the one its
`HEAD` names). Two settings of the **server repository** refuse them, for everybody:

| setting | when it is `true` |
|---------|-------------------|
| `receive.denyNonFastForwards` | a push that would drop commits is refused, `--force` or not |
| `receive.denyDeletes` | a branch or a tag cannot be deleted |

`git -C DIRECTORY config KEY VALUE` writes such a setting. With `git config --system` it holds for every repository of
the machine.
""")
            + info_subtitle(tr("Hooks"), tag="hooks")
            + tr("""

A **hook** is a program that git runs at a given moment. It is in the directory `hooks` of the repository
(`.git/hooks`, or `project.git/hooks` on a server), bears the name of the moment, and must be **executable**. It can
be written in any language. The files `*.sample` that `git init` puts there are examples, never run.

| hook | when | receives | a status other than 0 |
|------|------|----------|-----------------------|
| `pre-commit` | before the message is asked | nothing | no commit |
| `commit-msg` | once the message is written | `$1`: the file of the message | no commit |
| `pre-push` | before a push | the refs, on its standard input | no push |
| `pre-receive` | on the server, before a push is accepted | the refs, on its standard input | the push is refused |
| `post-receive` | on the server, once the push is accepted | the refs, on its standard input | nothing |

- A hook that is not executable is ignored, with a hint: `The '.git/hooks/pre-commit' hook was ignored because it's
  not set as executable.`
- In a clone, a hook starts at the top of the working tree. What it prints appears in the terminal of the user.
- `.git/hooks` is **not** part of the commits: a clone does not receive the hooks. To share them, keep them in a
  directory of the project and tell git where they are: `git config core.hooksPath DIRECTORY` (a relative path
  starts at the top of the working tree). Each clone must type this command once.
- `git commit --no-verify` skips `pre-commit` and `commit-msg`: they help the author. A rule for everyone is checked
  on the **server**.
""")
            + info_subtitle(tr("Checking a commit"), tag="commit-hooks")
            + tr("""

**The message.** This `commit-msg` refuses a first line of more than 72 characters:

```
#!/bin/sh
if [ "$(head -n 1 "$1" | wc -m)" -gt 73 ]; then
    echo "The first line is too long" >&2
    exit 1
fi
```

`grep -Eq 'PATTERN'` tells by its status whether a text matches: `^` is the start of the line, `[0-9]+` one or more
digits.

**The files.** A commit takes the content of the **index**, not the one of the working tree. Between `git add` and
`git commit` the file may have changed again: a `pre-commit` that opens the files judges the wrong text.

| command | gives |
|---------|-------|
| `git diff --cached --name-only` | the names of the files the commit changes |
| `... --diff-filter=ACM` | the same, without the deleted ones |
| `... -z` | the same, names separated by a NUL character: safe with blanks and accents |
| `git show ":notes.txt"` | the content of `notes.txt` in the index |
| `git cat-file -s ":notes.txt"` | its size in bytes, in the index |

This `pre-commit`, in bash, refuses the files that hold a tab:

```
#!/bin/bash
status=0
while IFS= read -r -d '' file; do
    if git show ":$file" | grep -q $'\\t'; then
        echo "$file: a tab" >&2
        status=1
    fi
done < <(git diff --cached --name-only --diff-filter=ACM -z)
exit $status
```

`git commit --allow-empty -m "a test"` tries the hooks without changing any file.
""")
            + info_subtitle(tr("Checking a push"), tag="receive-hooks")
            + tr("""

`pre-receive` and `post-receive` start in the server repository, with the rights of the account that receives the
push. They read one line per branch or tag:

```
OLD-ID NEW-ID refs/heads/main
```

- `NEW-ID` is made of zeros when the branch is **deleted**, `OLD-ID` when it is **created**.
- One push may bring several branches, and several commits for each. Looking at the last commit is not enough.
- `git rev-list NEW-ID --not --all` lists the commits that no branch of the server holds yet: exactly those the push
  brings, for a new branch too. (In `pre-receive` the branches have not moved yet; in `post-receive` this list is
  empty.)
- `git log -1 --format=FORMAT ID` prints what you want of a commit: `%an` and `%ae` are the name and the address of
  the author, `%cn` and `%ce` those of the person who made the commit, `%s` the first line of the message.
- What the hook prints reaches the person who pushes, after `remote:`. The refusal ends with
  `! [remote rejected] main -> main (pre-receive hook declined)`.

This `pre-receive` refuses the commits without a body in their message:

```
#!/bin/sh
while read -r old new ref; do
    case "$new" in
        *[!0]*) ;;            # not only zeros
        *) continue ;;        # a deletion: nothing to check
    esac
    for commit in $(git rev-list "$new" --not --all); do
        if [ -z "$(git log -1 --format=%b "$commit")" ]; then
            echo "$commit: explain your change" >&2
            exit 1
        fi
    done
done
```

**An author is only a text.** Anyone can write any name and address in `git config`: such a rule catches mistakes, not
cheats. Proving who made a commit takes a signature (section @@ref:signatures@@).
""")
            + info_subtitle(tr("Deploying with a push"), tag="deploy")
            + tr("""

`post-receive` is the place for what follows an accepted push: a message to the team, a build, a deployment.

A bare repository has no working tree, but a command can be given one for the time it runs:

```
git --work-tree=/srv/app checkout -f trunk
```

writes the files of `trunk` in `/srv/app`. Git remembers in its index what it has put there: next time, a file deleted
from `trunk` is deleted from the directory too. `git archive trunk | tar -x -C /srv/app` also writes the files, but
never deletes any.

- The hook is run for **every** push: read the lines and act on the right branch only.
- A path that changes from one server to another belongs in the settings, not in the program. Any key of the form
  `section.name` can be used: `git config app.directory /srv/app` writes it, `git config app.directory` reads it.
- The status of `post-receive` changes nothing: the push is already accepted.
""")
            + info_subtitle(tr("Signing with an SSH key"), tag="signatures")
            + tr("""

A signature proves that a commit was made by someone who holds a private key, and that it has not changed since. Git
signs with GPG by default; it also signs with an **SSH key**, which most people already have:

```
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_ed25519.pub
git commit -S -m "Add the invoice"        # -S: signed
git tag -s v7.1 -m "Release 7.1"          # -s: annotated and signed
```

`commit.gpgsign true` and `tag.gpgsign true` sign everything without being asked; every tag then has a message, and
git opens the editor when `-m` does not give it. Without `gpg.format`, git looks for a GPG key and answers
`gpg failed to sign the data`.

**Checking.** A signature gives a key; you still have to know **whose** key it is. This is the role of the file of
allowed signers, one line per person: an address, then the public key.

```
ann.lee@company.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...
```

`git config --global gpg.ssh.allowedSignersFile FILE` tells git where it is. Then:

- `git log --show-signature`, `git verify-commit ID` and `git verify-tag v7.1` show the result;
- `git log --format='%h %G? %GS %ae'` puts it in a table. `%G?` is `G` for a good signature, `U` for a valid
  signature by a key that is not in the file, `B` for a bad one, `N` for none, or when no file is configured. `%GS`
  is the owner of the key according to your file, `%ae` the address the commit **claims**.

**A good signature is not enough.** `G` says that the key is known, not that it is the one of the author: compare
`%GS` and `%ae`. In a public key file, the text after the key is only a comment, often the address of its owner.
""")
            + info_subtitle(tr("Submodules"), tag="submodules")
            + tr("""

A **submodule** is another repository inside yours, at a precise commit. Your repository does not hold its files: it
keeps an address, in the file `.gitmodules`, and the **id of one commit**.

```
git submodule add git@git.company.example:parser.git vendor/parser
git -C vendor/parser checkout v7.1          # the version you want
git add vendor/parser                       # records that commit
git commit -m "Add the parser 7.1"
```

- `git submodule add` takes the last commit of the library and prepares `.gitmodules` and the directory for the next
  commit. If you choose another version afterwards, `git add` the directory **again**, before the commit.
- To move to another version: `git -C vendor/parser fetch`, `checkout` of the new version, then `git add` and
  `git commit` in **your** repository.
- `git submodule status` shows the commit in use, preceded by `+` when it is not the one recorded.
- A clone leaves the directory empty: `git submodule update --init` fills it, or `git clone --recurse-submodules`.
  After a `git pull`, `git submodule update` follows the recorded commit.
- Inside the submodule, `HEAD` is on a commit, not on a branch: this is normal.
""")
            + info_subtitle(tr("Which command for what?"), tag="summary")
            + tr("""

| I want to... | command |
|--------------|---------|
| see what the server has | `git fetch`, then `git log --oneline --graph --all` |
| publish a new branch | `git push -u origin topic` |
| publish after a colleague | `git pull --rebase`, `git push` |
| publish a release | `git tag -a v7.1 -m "..."`, `git push origin v7.1` |
| delete a branch of the server | `git push origin --delete topic` |
| see where a setting comes from | `git config --list --show-origin` |
| know why a hook does nothing | `ls -l` of the hook, `git config core.hooksPath` |
| know who signed | `git log --format='%h %G? %GS %ae'` |

`git help COMMAND` opens the manual, `git help hooks` describes every hook. For a hook written in shell, `set -x` on
its second line shows what it does.
""")
        )

    def initial(self):
        """The addresses, the identity, the keys, the tool and the repositories of each machine; the two servers."""
        d = self.data
        hosts = "127.0.0.1\tlocalhost\n" + "".join(f"{getattr(d.ips, x).ip}\t{x}\n" for x in MACHINES[:-1])
        person = student(d)
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=False)
            self.file(m, "/etc/hosts", hosts)
            # the name of the first branch is asked on server
            self.file(m, "/etc/gitconfig", f"[user]\n\tname = {person.name}\n\temail = {person.email}\n"
                                           + ("" if m == "server" else "[init]\n\tdefaultBranch = main\n"))
            install_git_tool(self, m)
            exercises = [exercise(d) for machine, functions in EXERCISES_OF.values() for exercise in functions
                         if machine == m]
            if exercises:
                install_exercises(self, m, [spec for e in exercises for spec in (e.spec, *getattr(e, "others", ()))])

        # hub: its own host key, the account of the repositories, the key of dev
        self.cmd("hub", "rm -f /etc/ssh/ssh_host_*; useradd -m -d /srv/git -s /usr/bin/git-shell git; "
                        "mkdir -p -m 700 /srv/git/.ssh; mkdir -p /srv/git/git-shell-commands")
        self._key("hub", "/etc/ssh/ssh_host_ed25519_key", "hub")
        self.file("hub", "/srv/git/.ssh/authorized_keys", d.keys["dev"][1] + "\n", permissions=0o600)
        self.file("hub", "/srv/git/git-shell-commands/no-interactive-login", HUB_WELCOME, permissions=0o755)
        self.file("hub", "/srv/git/git-shell-commands/restart-exercise", HUB_RESTART, permissions=0o755)
        self.cmd("hub", "chown -R git:git /srv/git/.ssh")
        install_exercises(self, "hub", [spec for e in (*EXERCISES_OF["part1"][1], app) for spec in e(d).hub])
        self.cmd("hub", START_SSHD)

        # dev: its key, known by hub, and the key of hub
        self._key("dev", f"{HOME}/.ssh/id_ed25519", "dev")
        host_key = " ".join(d.keys["hub"][1].split()[:2])
        self.file("dev", f"{HOME}/.ssh/known_hosts", f"hub,{d.ips.hub.ip} {host_key}\n", permissions=0o600)

        # server: sshd, and the public keys that arrived
        self.cmd("server", f"rm -f /etc/ssh/ssh_host_*; ssh-keygen -A > /dev/null; mkdir -p {KEYS_DIR}")
        for name in ("dev", "member", "former"):
            self.file("server", f"{KEYS_DIR}/{_key_file(d, name)}", d.keys[name][1] + "\n")
            self._key("colleague", f"{KEYS_DIR}/{name}", name)
        self.cmd("server", START_SSHD)

        # signing: the key of the student, the public keys of the colleagues
        self._key("signing", f"{HOME}/.ssh/id_ed25519", "student")
        for i in range(3):
            self.file("signing", f"{KEYS_DIR}/{first_name(member(d, i)).lower()}.pub", d.keys[f"team{i}"][1] + "\n")

    def _key(self, machine: str, path: str, name: str):
        """A key pair of the project, in a directory only root reads."""
        private, public = self.data.keys[name]
        self.cmd(machine, f"mkdir -p {path.rsplit('/', 1)[0]}")
        if path.startswith(HOME):
            self.cmd(machine, f"chmod 700 {path.rsplit('/', 1)[0]}")
        self.file(machine, path, private, permissions=0o600)
        self.file(machine, f"{path}.pub", public + "\n")

    def restore(self):
        """A restored project gets its files back, not its processes."""
        for machine in ("hub", "server"):
            self.cmd(machine, START_SSHD)

    def _solve(self, part: str):
        """The part as it was given (the repositories of hub too), then its solutions."""
        machine, exercises = EXERCISES_OF[part]
        given = [exercise(self.data) for exercise in exercises]
        if part == "part2":
            self.cmd(machine, f"if getent passwd git > /dev/null; then userdel -f git; fi; rm -rf {SERVER_HOME}")
        else:
            restart_exercises(self, machine, [e.spec["path"].rsplit("/", 1)[1] for e in given])
        on_hub = [f"{e.spec['path'].rsplit('/', 1)[1]}.git" for e in given if hasattr(e, "hub")]
        if on_hub:
            restart_exercises(self, "hub", on_hub)
        for solution in SOLUTIONS[part]:
            self.cmd(machine, script_cmd(solution(self.data)), step=2, timeout=60)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the four repositories of dev and hub)."))
    def solve_part1(self):
        self._solve("part1")

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the account, the repository and the keys of "
                                                  "server)."))
    def solve_part2(self):
        self._solve("part2")

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the two hooks of ledger)."))
    def solve_part3(self):
        self._solve("part3")

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the two hooks of site.git, the push)."))
    def solve_part4(self):
        self._solve("part4")

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the signatures of handbook, the forged commit)."))
    def solve_part5(self):
        self._solve("part5")

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the library of app, as a submodule)."))
    def solve_bonus(self):
        self._solve("bonus")

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus."))
    def final(self):
        for part in SOLUTIONS:
            self._solve(part)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _says(commit, message: str) -> bool:
    """Whether the first line of a commit is *message*, the case, the blanks and a final dot left out."""
    return commit is not None and norm(commit.subject).rstrip(".").lower() == message.rstrip(".").lower()


def _hook(script: str) -> str:
    """The text of the hook a solution writes."""
    return script.split("<<'END'\n", 1)[1].split("END\n", 1)[0]


def _ssh_options(key: str) -> list:
    """The options of the SSH client of the evaluation, on colleague."""
    return ["-F", "/dev/null", "-i", f"{KEYS_DIR}/{key}", *(x for option in (
        "IdentitiesOnly=yes", "BatchMode=yes", "StrictHostKeyChecking=no", "UserKnownHostsFile=/dev/null",
        "GlobalKnownHostsFile=/dev/null", "ConnectTimeout=5", "LogLevel=ERROR") for x in ("-o", option))]


def server_trial() -> Trial:
    """What two people, a third one who left and a forced push get from a copy of the repository of server."""
    trial, url = Trial(), f"git@server:{TRIAL_BARE}"

    def git(key, *args, name=None):
        trial.add("git", "-c", "core.sshCommand=ssh " + " ".join(_ssh_options(key)), *args, name=name)

    for key in ("dev", "member"):
        git(key, "clone", "-q", url, key, name=f"{key} clone")
        trial.add("write", f"{key}/trial-{key}.txt", f"{key}\n")
        trial.add("git", "-C", key, "add", f"trial-{key}.txt")
        trial.add("git", "-C", key, "commit", "-q", "-m", f"Trial of {key}")
        git(key, "-C", key, "push", "-q", "origin", f"HEAD:refs/heads/trial-{key}", name=f"{key} push")
    git("former", "ls-remote", url, name="former")
    trial.add("ssh", *_ssh_options("dev"), "git@server", "id", name="shell")
    trial.add("git", "-C", "dev", "commit", "-q", "--amend", "-m", "Another trial")
    git("dev", "-C", "dev", "push", "-q", "--force", "origin", "HEAD:refs/heads/trial-dev", name="forced")
    git("member", "-C", "member", "push", "-q", "origin", "--delete", "trial-member", name="deleted")
    return trial


def message_trial(d) -> Trial:
    """Empty commits with these messages, in the copy ``r`` of ~/ledger."""
    trial, t = Trial(), d.ticket
    trial.add("git", "-C", "r", "reset", "-q")
    for name, message in (
            ("right", f"{t}-7: Correct the total"), ("long", f"{t}-1234: Correct the total\n\nThe sum was wrong.\n"),
            ("nothing", "Correct the total"), ("other", "HELP-7: Correct the total"),
            ("small", f"{t.lower()}-7: Correct the total"), ("no colon", f"{t}-7 Correct the total"),
            ("middle", f"Correct the total, see {t}-7: done"), ("second line", f"Correct the total\n\n{t}-7: done\n"),
            ("no number", f"{t}-: Correct the total"), ("no text", f"{t}-7:"), ("glued", f"X{t}-7: Correct the total")):
        trial.add("git", "-C", "r", "commit", "-q", "--allow-empty", "-m", message, name=name)
    return trial


def file_trial(d) -> Trial:
    """Commits of files in the copy ``r`` of ~/ledger; a refused one is taken out of the index before the next."""
    trial = Trial()
    markers = "one\n<<<<<<< HEAD\ntwo\n=======\nthree\n>>>>>>> topic\n"

    def commit(name, path, staged, then=None):
        trial.add(*staged)
        trial.add("git", "-C", "r", "add", path)
        if then:
            trial.add(*then)
        trial.add("git", "-C", "r", "commit", "-q", "-m", f"{d.ticket}-7: Trial", name=name)
        trial.add("git", "-C", "r", "reset", "-q")

    trial.add("git", "-C", "r", "reset", "-q")
    commit("plain", "trial/plain.txt", ["write", "r/trial/plain.txt", "one\n"])
    commit("title", "trial/a title.md", ["write", "r/trial/a title.md", "Title\n=======\n\n>> quoted\n"])
    commit("markers", "trial/both.txt", ["write", "r/trial/both.txt", markers])
    commit("last marker", "trial/one left.txt", ["write", "r/trial/one left.txt", "two\n>>>>>>> topic\n"])
    commit("big", "trial/big.txt", ["fill", "r/trial/big.txt", d.size_limit + 1])
    commit("just fits", "trial/fits.txt", ["fill", "r/trial/fits.txt", d.size_limit])
    commit("corrected too late", "trial/late.txt", ["write", "r/trial/late.txt", markers],
           ["write", "r/trial/late.txt", "one\ntwo\nthree\n"])
    commit("changed after", "trial/after.txt", ["write", "r/trial/after.txt", "one\n"],
           ["write", "r/trial/after.txt", markers])
    trial.add("git", "-C", "r", "rm", "-q", "-f", "trial/plain.txt")
    trial.add("git", "-C", "r", "commit", "-q", "-m", f"{d.ticket}-7: Trial", name="deletion")
    return trial


def _push_trial() -> Trial:
    """The copy ``s.git`` of the server repository of web, its directory ``www`` and a clone ``w``."""
    trial = Trial()
    trial.add("mkdir", "www")
    trial.add("git", "-C", "s.git", "config", "--replace-all", "deploy.directory", "{scratch}/www")
    trial.add("git", "clone", "-q", "s.git", "w")
    return trial


def _commit(trial, path, text, author=None):
    trial.add("write", f"w/{path}", text)
    trial.add("git", "-C", "w", "add", path)
    trial.add("git", "-C", "w", "commit", "-q", "-m", f"Trial: {path}",
              *([f"--author=Trial <{author}>"] if author else []))


def author_trial(d) -> Trial:
    """Pushes by the right people and by others."""
    trial, outside = _push_trial(), f"trial@{OUTSIDE}"

    def push(name, *what):
        trial.add("git", "-C", "w", "push", "-q", "origin", *what, name=name)

    _commit(trial, "trial-1.txt", "1\n")
    push("right", "main")
    for name, authors in (("last", [outside]), ("hidden", [None, outside, None]),
                          ("longer domain", [f"trial@{d.domain}.test"]), ("other domain", [f"trial@not-{d.domain}"])):
        for i, author in enumerate(authors):
            _commit(trial, f"trial-{name.replace(' ', '-')}-{i}.txt", f"{i}\n", author)
        push(name, "main")
        trial.add("git", "-C", "w", "reset", "-q", "--hard", "origin/main")
    trial.add("git", "-C", "w", "checkout", "-q", "-b", "trial-topic")
    _commit(trial, "trial-2.txt", "2\n")
    push("new branch", "trial-topic")
    _commit(trial, "trial-3.txt", "3\n", outside)
    push("wrong branch", "HEAD:refs/heads/trial-wrong")
    push("deletion", "--delete", "trial-topic")
    return trial


def deploy_trial() -> Trial:
    """Two pushes of main, the second one deletes a file."""
    trial = _push_trial()
    _commit(trial, "trial/first.html", "first\n")
    trial.add("git", "-C", "w", "push", "-q", "origin", "main", name="first")
    trial.add("git", "-C", "w", "rm", "-q", "trial/first.html")
    trial.add("write", "w/index.html", "a new page\n")
    trial.add("git", "-C", "w", "add", "index.html")
    _commit(trial, "trial/second.html", "second\n")
    trial.add("git", "-C", "w", "push", "-q", "origin", "main", name="second")
    return trial


def branch_trial() -> Trial:
    """main, then another branch, then both in one push."""
    trial = _push_trial()
    _commit(trial, "trial.html", "main\n")
    trial.add("git", "-C", "w", "push", "-q", "origin", "main", name="main")
    trial.add("git", "-C", "w", "checkout", "-q", "-b", "trial-topic")
    _commit(trial, "topic.html", "topic\n")
    _commit(trial, "trial.html", "not on main\n")
    trial.add("git", "-C", "w", "push", "-q", "origin", "trial-topic", name="topic")
    _commit(trial, "topic.html", "topic again\n")
    trial.add("git", "-C", "w", "checkout", "-q", "main")
    _commit(trial, "trial.html", "main again\n")
    trial.add("git", "-C", "w", "push", "-q", "origin", "main", "trial-topic", name="both")
    return trial


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _element(self, name, points, part, grade, description, bonus=False):
        """*grade*: the points, or whether the whole is right."""
        self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part, bonus=bonus,
                               grade=points * int(grade) if isinstance(grade, bool) else grade,
                               description=description)

    def _script(self, function):
        """The script the states run, as a solution shows it."""
        return tr("""
**Solution.**

```
{script}```
""").format(script=function(self.get_data()))

    def grade(self):
        d = self.get_data()
        g_recipes, g_budget, g_player, g_forum = recipes(d), budget(d), player(d), forum(d)
        g_app, g_library, g_ledger, g_site, g_handbook = app(d), library(d), ledger(d), site(d), handbook(d)
        me, victim, forger = student(d), member(d, 0), member(d, 1)
        server_path = f"{SERVER_HOME}/{d.server_repo}.git"

        # =====================================================================
        # the tests, registered on every pass
        # =====================================================================
        dev = read_machine(self, "dev", {
            "recipes": repo_request(RECIPES, g_recipes.history, config=["branch."]),
            "player": repo_request(PLAYER, g_player.history),
            "app": repo_request(APP, g_app.history),
        })
        hub = read_machine(self, "hub", {name: repo_request(_on_hub(name), given.history) for name, given in (
            ("recipes", g_recipes), ("budget", g_budget), ("player", g_player), ("forum", g_forum))})

        accounts, _ = self.test("server", getent_cmd("passwd", ["git"]), allow_error=True)
        server = read_machine(self, "server", {"repository": repo_request(server_path)})
        self.test("server", f"rm -rf {TRIAL_BARE}; cp -a {server_path} {TRIAL_BARE}", allow_error=True)
        t_server = server_trial()
        visits = read_machine(self, "colleague", {"visits": t_server.request()}, step=2)["visits"]
        self.test("server", f"rm -rf {TRIAL_BARE}", step=3, allow_error=True)

        t_messages, t_files = message_trial(d), file_trial(d)
        hooks = read_machine(self, "hooks", {
            "ledger": repo_request(LEDGER, g_ledger.history, config=["core.hookspath"]),
            "messages": t_messages.request(copy={"r": LEDGER}),
            "files": t_files.request(copy={"r": LEDGER}),
        })
        t_authors, t_deploy, t_branches = author_trial(d), deploy_trial(), branch_trial()
        ours = {"GIT_AUTHOR_EMAIL": f"trial@{d.domain}", "GIT_COMMITTER_EMAIL": f"trial@{d.domain}"}
        pushed = {"copy": {"s.git": SITE_BARE}, "env": ours, "guard": [DEPLOY_DIR]}
        web = read_machine(self, "web", {
            "bare": repo_request(SITE_BARE, g_site.history),
            "deployed": Trial().request(copy={"www": DEPLOY_DIR}, list_dirs=["www"]),
            "authors": t_authors.request(**pushed),
            "deploy": t_deploy.request(list_dirs=["www", "w"], **pushed),
            "branches": t_branches.request(list_dirs=["www", "w"], **pushed),
        })
        t_mine, t_theirs = Trial(), Trial()
        t_mine.add("write", "allowed", f"{me.email} {' '.join(d.keys['student'][1].split()[:2])}\n")
        with_allowed = ["git", "-C", HANDBOOK, "-c", "gpg.ssh.allowedSignersFile={scratch}/allowed"]
        t_mine.add(*with_allowed, "log", "--format=%H %G?", "HEAD", name="commits")
        t_mine.add(*with_allowed, "verify-tag", f"v{d.handbook_release}", name="tag")
        t_theirs.add("git", "-C", HANDBOOK, "log", "--format=%H %G? %GS", "HEAD", name="commits")
        signing = read_machine(self, "signing", {
            "handbook": repo_request(HANDBOOK, g_handbook.history),
            "mine": t_mine.request(), "theirs": t_theirs.request(),
        })

        self.question_dummy(
            title=tr("Organisation of the lab"),
            hash="6032e21c514dd3ac",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab. Each part has its own machine, and the parts are
independent: do them in any order. You work as **root**.

| machine | address | what is there |
|---------|---------|---------------|
| `dev` | {dev} | part 1: `~/recipes`, `~/budget`, `~/player`, `~/forum`; bonus: `~/app` |
| `hub` | {hub} | the server of these repositories, `git@hub:NAME.git`; it has no terminal |
| `server` | {server} | part 2: the server you set up |
| `hooks` | {hooks} | part 3: `~/ledger` |
| `web` | {web} | part 4: `~/site` and its server repository `/srv/git/site.git` |
| `signing` | {signing} | part 5: `~/handbook`, `~/keys` |

On every machine git already knows you as `{name}`, `{email}`. The SSH key of `dev` is known by `hub`.

**A repository in a bad state?** On `dev`, `hooks`, `web` and `signing`, `restart-exercise NAME` (for example
`restart-exercise budget` on `dev`) puts one repository back as it was given, on `hub` too. Yours is kept beside it,
as `~/budget.1`.

**The evaluation** looks at the **result**, not at the commands you typed. It tries your hooks and your server with
commits and pushes of its own, on temporary copies: your repositories do not change. Respect the names, the paths and
the messages given in the questions; the case and a final dot in a message do not count.

The editor git opens is `nano` (Ctrl-O then Enter writes, Ctrl-X leaves). For vim:
`git config --global core.editor vim`.
""").format(name=me.name, email=me.email, **{m: getattr(d.ips, m).ip for m in MACHINES[:-1]})
            + instructor(tr("""
**For the instructor.** Each question ends with its solution, a script written for the values of this project.
The states `solve_part1` to `solve_part5` and `solve_bonus` put one part back as it was given, then run these scripts;
`final` does it for every part. The hidden machine `colleague` is the SSH client of the evaluation: with the keys of
two people and of the one who left, it clones, pushes, rewrites and deletes in a copy of the repository of `server`,
`/srv/git/.sre-trial.git`, which exists during the evaluation only. The hooks of parts 3 and 4 are run in copies of
the repositories.
""")),
        )

        # =====================================================================
        # Part 1: working with a remote (dev, hub)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - Working with a remote"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Publish a branch"),
            hash="79bcd440a95bcb9c",
            description=tr("""
Sections @@ref:remotes@@ and @@ref:upstream@@. On `dev`, `~/recipes` has a branch `{branch}` that exists nowhere else.

Send it to `hub`, under the same name, and make `origin/{branch}` its **upstream**: once on this branch, `git status`
must compare it with the one of the server.
""").format(branch=d.dish)
            + hint(tr("""
**Hint 1.** Section @@ref:upstream@@ shows the message git gives for a branch without upstream, and the option that
sets the upstream during the first push.
"""))
            + hint(tr("""
**Hint 2.**

- `git branch -vv` shows the upstream of each branch between brackets: `main` has one, the other branch does not.
- Name the remote and the branch in the command: you do not even have to switch to the branch.
- If you already pushed without the option, do the same push again with it: git answers `Everything up-to-date` and
  sets the upstream.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dev`:

```
cd ~/recipes
git push -u origin {branch}
git branch -vv
```
""").format(branch=d.dish), level=3)
            + instructor(self._script(solve_push) + tr("""
Two points for the branch on `hub`, two for the upstream (`branch.NAME.remote` and `branch.NAME.merge`), which only
counts once the branch is there.
""")),
        )
        settings = dev["recipes"].get("config") or {}
        published = Repo(hub["recipes"], g_recipes.history).contains(d.dish, g_recipes.tip)
        self._element("branch_pushed", 2, part1, published, tr("the branch and its commits are on hub"))
        self._element("upstream", 2, part1, published and settings.get(f"branch.{d.dish}.remote") == ["origin"]
                      and settings.get(f"branch.{d.dish}.merge") == [f"refs/heads/{d.dish}"],
                      tr("the branch follows the one of hub"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A push that is refused"),
            hash="2a60512ab7af4534",
            description=tr("""
Section @@ref:refused@@. On `dev`, the branch `main` of `~/budget` has a commit of yours, `{subject}`, not published
yet. Type `git push`: it is refused, because {colleague} pushed a commit in the meantime.

Publish your commit on the branch `main` of `hub`:

- the commit of {colleague} must still be there;
- the history must stay **a line**: your commit comes after the other one, without a merge commit.
""").format(subject=g_budget.mine.subject, colleague=first_name(member(d, 1)))
            + hint(tr("""
**Hint 1.** Section @@ref:refused@@ compares the two ways to integrate what the server has. Only one of them keeps a
line.
"""))
            + hint(tr("""
**Hint 2.**

- Never `--force` here: the commit of your colleague would disappear from the server.
- `git fetch`, then `git log --oneline --graph --all`, shows the two lines that leave the same commit.
- The two commits touch different files: there is no conflict to solve.
- If you already made a merge that you have not pushed, `git reset --hard HEAD~1` takes it back.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dev`:

```
cd ~/budget
git pull --rebase
git log --oneline --graph --all
git push
```
"""), level=3)
            + instructor(self._script(solve_refused) + tr("""
Half of the points when the two commits were joined by a merge commit; nothing if the commit of the colleague is lost
(`--force`). `git fetch` then `git rebase origin/main` gives the same result.
""")),
        )
        r_budget = Repo(hub["budget"], g_budget.history)
        joined = r_budget.contains("main", g_budget.theirs) and r_budget.holds("main", g_budget.expected)
        after = r_budget.line("main", g_budget.theirs)
        in_line = joined and after is not None and any(_says(c, g_budget.mine.subject) for c in after)
        self._element("integrated", 4, part1, 4 if in_line else 2 if joined else 0,
                      tr("both commits on hub, one after the other"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Publish a release"),
            hash="4e5e5a54117375b1",
            description=tr("""
Section @@ref:server-refs@@. On `dev`, the release {release} of `~/player` is the commit whose message is
`{subject}`. The work went on since: it is **not** the last commit.

1. Put on this commit an **annotated** tag `v{release}`, with the message `Release {release}`.
2. Send this tag to `hub`.
""").format(release=d.release, subject=g_player.ready.subject)
            + hint(tr("""
**Hint 1.** Section @@ref:server-refs@@: the two kinds of tags, the argument that chooses the commit, and what
`git push` does with the tags.
"""))
            + hint(tr("""
**Hint 2.**

- `git log --oneline` gives the id of the commit: it is the last argument of `git tag`.
- `git show v{release}` must start with `tag v{release}` and a `Tagger` line. If it starts with `commit`, the tag is a
  lightweight one: delete it with `git tag -d` and make it again.
- `git ls-remote --tags origin` lists the tags of the server. If you sent a wrong one, delete it there too:
  `git push origin --delete v{release}`.
""").format(release=d.release), level=2)
            + hint(tr("""
**Hint 3.** On `dev`, where `ID` is the first word of the line `git log --oneline` shows for this commit:

```
cd ~/player
git tag -a v{release} -m "Release {release}" ID
git push origin v{release}
```
""").format(release=d.release), level=3)
            + instructor(self._script(solve_release) + tr("""
Two points for the annotated tag on the right commit in `~/player`, two for a tag of this name on the right commit of
`hub`.
""")),
        )
        tag_name = f"v{d.release}"
        r_player = Repo(dev["player"], g_player.history)
        made = r_player.tag(tag_name)
        self._element("tag_made", 2, part1, bool(made) and r_player.points_at(tag_name, g_player.ready)
                      and _norm_message(made["message"]) == f"release {d.release}", tr("the annotated tag, on dev"))
        self._element("tag_pushed", 2, part1, Repo(hub["player"], g_player.history).points_at(tag_name, g_player.ready),
                      tr("the tag, on hub"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Tidy up the server"),
            hash="c489c1fe24603d47",
            description=tr("""
Section @@ref:server-refs@@. On `hub`, the repository `forum` has two branches besides `main`: `{one}` and `{two}`.
All the commits of one of them are already in `main`; the other one holds unfinished work.

From `~/forum` on `dev`, find which one is merged, and delete it **on the server**. The other one and `main` must not
change.
""").format(**dict(zip(("one", "two"), sorted((d.merged_branch, d.open_branch)))))
            + hint(tr("""
**Hint 1.** Section @@ref:server-refs@@ has a command that lists the remote branches already merged in
`origin/main`, and one that deletes a branch on the server.
"""))
            + hint(tr("""
**Hint 2.**

- The two branches exist as `origin/...` only: use the option `-r` of `git branch`.
- `git branch -d -r` forgets the branch in your clone, without telling the server. `git ls-remote --heads origin`
  asks the server itself.
- The name to give to `git push --delete` is the one the branch has on the server, without `origin/`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dev`; the first command prints `origin/main` and the merged branch, `BRANCH` below:

```
cd ~/forum
git branch -r --merged origin/main
git push origin --delete BRANCH
```
"""), level=3)
            + instructor(self._script(solve_cleanup) + tr("""
The merged branch is `{branch}`: `git log --oneline --graph --all` shows its merge commit.
""").format(branch=d.merged_branch)),
        )
        r_forum = Repo(hub["forum"], g_forum.history)
        self._element("branch_deleted", 2, part1, d.merged_branch not in r_forum.branches()
                      and r_forum.points_at(d.open_branch, g_forum.tips[d.open_branch])
                      and r_forum.points_at("main", g_forum.main), tr("the merged branch only is gone from hub"))

        # =====================================================================
        # Part 2: a Git server (server)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - A Git server"))
        repository_name = f"{d.server_repo}.git"
        self.question_dummy(
            section=self.section(0),
            title=tr("An account and a repository"),
            hash="42866b7dab2954ef",
            description=tr("""
Section @@ref:server@@. On `server`, `sshd` is running, and nothing else is done.

1. Create the account `git`: its home directory is `/srv/git`, its login shell is `git-shell`.
2. Create the **bare** repository `/srv/git/{name}`, empty. It belongs to `git`, and its first branch is `main`.
""").format(name=repository_name)
            + hint(tr("""
**Hint 1.** Section @@ref:server@@ gives the command that creates a bare repository, the path of `git-shell`, and
says in whose name to work. `man useradd` for the options of the account.
"""))
            + hint(tr("""
**Hint 2.**

- `useradd` creates the home directory with `-m` only; `-d` chooses it, `-s` chooses the shell. `getent passwd git`
  shows the result; `usermod` corrects an account that exists.
- With `git-shell`, `su - git` does not work any more: use `sudo -u git COMMAND`.
- On this machine git calls the first branch `master` if you say nothing. `cat /srv/git/{name}/HEAD` shows the one
  chosen.
- `ls -l /srv/git`: if root owns the repository, `chown -R git:git` gives it to the account.
""").format(name=repository_name), level=2)
            + hint(tr("""
**Hint 3.** On `server`:

```
useradd -m -d /srv/git -s /usr/bin/git-shell git
sudo -u git git init --bare -b main /srv/git/{name}
```
""").format(name=repository_name), level=3)
            + instructor(self._script(solve_account) + tr("""
To start this part again: `userdel git; rm -rf /srv/git`.
""")),
        )
        account = parse_passwd(accounts).get("git")
        self._element("account", 2, part2, account is not None and account.home.rstrip("/") == SERVER_HOME
                      and account.shell.rsplit("/", 1)[-1] == "git-shell", tr("the account git and its shell"))
        r_server = server["repository"]
        self._element("repository", 2, part2, bool(r_server.get("bare")) and r_server.get("owner") == "git"
                      and r_server.get("head") == "refs/heads/main", tr("the bare repository, its owner, its branch"))

        former, new = member(d, 3), member(d, 2)
        self.question_dummy(
            section=self.section(0),
            title=tr("Who may come in"),
            hash="9ded78d1fd89137e",
            description=tr("""
Sections @@ref:ssh@@ and @@ref:server@@. On `server`, `~/keys` holds three public keys. Let two people, and only
them, use `{name}` through the account `git`:

- you, from `dev`: `~/keys/dev.pub`;
- {new}: `~/keys/{new_file}`.

{former} left the team: the key `~/keys/{former_file}` must not open anything.

Both must be able to clone the repository and to push to it. Nobody may get a shell with these keys.

Try it from `dev`: `git clone git@server:{name}`, a commit, a push; then `ssh git@server`.
""").format(name=repository_name, new=new.name, former=former.name, new_file=_key_file(d, "member"),
            former_file=_key_file(d, "former"))
            + hint(tr("""
**Hint 1.** Section @@ref:server@@ names the file that holds the keys of an account, and the rights `sshd` wants to
see on it and on its directory.
"""))
            + hint(tr("""
**Hint 2.**

- The file is `/srv/git/.ssh/authorized_keys`, one key per line. The directory does not exist yet.
- Create both in the name of `git`: with root as owner of a file in mode 600, `sshd` cannot read it for `git`.
- `sudo -u git cat ~/keys/dev.pub` fails: `git` may not enter `/root`. Let root read the key, and `git` write the
  file.
- From `dev`, `Permission denied (publickey)` means that the key was not accepted; `dubious ownership`, that the
  repository belongs to root.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `server`:

```
cd ~/keys
sudo -u git mkdir -m 700 /srv/git/.ssh
cat dev.pub {new_file} | sudo -u git tee /srv/git/.ssh/authorized_keys
sudo -u git chmod 600 /srv/git/.ssh/authorized_keys
```
""").format(new_file=_key_file(d, "member")), level=3)
            + instructor(self._script(solve_keys) + tr("""
Two points for the clones and pushes of both people, two when the third key is refused, two when `ssh git@server id`
does not run the command; the last two only count once at least one of the two people can push.
""")),
        )
        comes_in = {key: t_server.accepted(visits, f"{key} clone", f"{key} push") for key in ("dev", "member")}
        self._element("access", 2, part2, all(comes_in.values()), tr("both people clone and push"))
        self._element("key_refused", 2, part2, any(comes_in.values()) and t_server.refused(visits, "former"),
                      tr("the third key opens nothing"))
        self._element("no_shell", 2, part2, comes_in["dev"] and "uid=" not in t_server.output(visits, "shell"),
                      tr("no command but those of git"))

        self.question_dummy(
            section=self.section(0),
            title=tr("What is published stays"),
            hash="84399d186347cf8f",
            description=tr("""
Section @@ref:server@@. In `/srv/git/{name}` on `server`, nobody may drop published commits any more: the server
refuses a push that rewrites a branch, `--force` included, and refuses to delete a branch. An ordinary push is still
accepted.
""").format(name=repository_name)
            + hint(tr("""
**Hint 1.** Two settings of the server repository do it, section @@ref:server@@.
"""))
            + hint(tr("""
**Hint 2.**

- The settings belong to the repository of `server`, not to the clones: `git config` in a clone on `dev` changes
  nothing there.
- As root, `git -C` on a repository of `git` answers `dubious ownership`: work in the name of the account.
- From a clone on `dev`: `git commit --amend`, then `git push --force`, must end with `[remote rejected]`.
- To try the deletion, push another branch and delete that one: git never deletes `main` here, because `HEAD` names it,
  so a refusal for `main` says nothing about your setting.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `server`:

```
sudo -u git git -C /srv/git/{name} config receive.denyNonFastForwards true
sudo -u git git -C /srv/git/{name} config receive.denyDeletes true
```
""").format(name=repository_name), level=3)
            + instructor(self._script(solve_protection) + tr("""
A `pre-receive` or `update` hook that refuses the same pushes counts as well. The two people must be able to push
(previous question).
""")),
        )
        self._element("protected", 2, part2, comes_in["dev"] and t_server.refused(visits, "forced", "deleted"),
                      tr("neither rewriting nor deletion"))

        # =====================================================================
        # Part 3: hooks in the clone (hooks)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - Hooks that help the author"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A ticket in every message"),
            hash="3bb7ceb1d412e073",
            description=tr("""
Sections @@ref:hooks@@ and @@ref:commit-hooks@@. The commits of `~/ledger`, on `hooks`, name the ticket they answer
to. The first line of a message is made of `{ticket}-`, a number, a colon, a blank, then a text, for example:

```
{ticket}-207: Add the invoices of June
```

1. Write the hook `commit-msg` that refuses any other first line, and says why. The rest of the message is free.
2. Every clone must be able to use it: put it in the directory `.githooks` of the project, tell git to look for its
   hooks there, and commit the hook on `main`.
""").format(ticket=d.ticket)
            + hint(tr("""
**Hint 1.** Section @@ref:commit-hooks@@ has a `commit-msg` with another rule; section @@ref:hooks@@ names the
setting for hooks kept in the project.
"""))
            + hint(tr("""
**Hint 2.**

- The hook receives in `$1` the name of the **file** that holds the message. Look at its first line only: `head -n 1`.
- Tie the pattern to the start of the line with `^`: `Correct {ticket}-7: done` must be refused.
- A hook that is not executable is ignored: `chmod +x`, then commit it. `git ls-files -s .githooks` must show
  `100755`.
- Try it: `git commit --allow-empty -m "a test"` must be refused. `git reset --soft HEAD~1` takes back a trial that
  was accepted, and keeps your files.
""").format(ticket=d.ticket), level=2)
            + hint(tr("""
**Hint 3.** The file `~/ledger/.githooks/commit-msg`:

```
{hook}```

Then `chmod +x .githooks/commit-msg`, `git config core.hooksPath .githooks`, `git add .githooks/commit-msg`, and a
commit whose message follows the rule.
""").format(hook=_hook(solve_commit_msg(d))), level=3)
            + instructor(self._script(solve_commit_msg) + tr("""
Two points for `core.hooksPath` and the executable hook in the last commit. Four for the rule: two when an ordinary
right message is accepted and one without ticket refused, four when nine more messages are judged right (another
prefix, small letters, no colon, the ticket in the middle or on another line, no number, no text, a longer message).
""")),
        )
        r_ledger = Repo(hooks["ledger"], g_ledger.history)
        path = (r_ledger.config.get("core.hookspath") or [""])[-1].rstrip("/").removeprefix("./")
        self._element("hooks_shared", 2, part3, path in (".githooks", f"{LEDGER}/.githooks")
                      and r_ledger.files("HEAD").get(".githooks/commit-msg", ("",))[0] == EXECUTABLE,
                      tr("the hook is in the project, and git finds it"))
        messages = hooks["messages"]
        basic = t_messages.accepted(messages, "right") and t_messages.refused(messages, "nothing")
        every = basic and t_messages.accepted(messages, "long") and t_messages.refused(
            messages, "other", "small", "no colon", "middle", "second line", "no number", "no text", "glued")
        self._element("message_rule", 4, part3, 4 if every else 2 if basic else 0,
                      tr("the messages accepted and refused"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Look before you commit"),
            hash="5682a3b0adb6d034",
            description=tr("""
Section @@ref:commit-hooks@@. In `~/ledger` on `hooks`, write in the same directory the hook `pre-commit` that
refuses a commit when one of the files it adds or modifies:

- has a line that starts with one of these two marks of a conflict (seven signs, then a blank). A line of `=` is
  allowed: the titles of `README.md` use them;

```
<<<<<<< 
>>>>>>> 
```

- or is larger than **{limit} bytes** (exactly {limit} bytes is accepted).

The hook judges what the **commit** will hold, whatever the working tree has become since `git add`. File names may
contain blanks, and deleting a file must stay possible.
""").format(limit=d.size_limit)
            + hint(tr("""
**Hint 1.** Section @@ref:commit-hooks@@ shows a `pre-commit` that reads each file of the commit in the index, and a
command that gives the size of a file there.
"""))
            + hint(tr("""
**Hint 2.**

- Do not open the files: `grep ... "$file"` reads the working tree. `git show ":$file"` gives the content of the
  index.
- A deleted file has no content in the index: `--diff-filter=ACM` leaves it out.
- The loop with `read -d ''` and `< <(...)` is bash: the first line is `#!/bin/bash`.
- Look at every file before leaving: keep the result in a variable, and end with `exit $status`.
- To try: `git add` a file with a mark, correct the file **without** `git add`, then `git commit`: it must be refused.
"""), level=2)
            + hint(tr("""
**Hint 3.** The file `~/ledger/.githooks/pre-commit`, to make executable:

```
{hook}```

If you skipped the previous question, `git config core.hooksPath .githooks` tells git where it is.
""").format(hook=_hook(solve_pre_commit(d))), level=3)
            + instructor(self._script(solve_pre_commit) + tr("""
Two points for the marks, two for the size, two for a hook that judges the index: a mark corrected in the working
tree only is refused, one added there after `git add` is accepted, a deletion is accepted. An ordinary file must be
accepted in every case. `git diff --cached --check` does not answer the question: it also refuses the line of `=`
and the blanks at the end of a line.
""")),
        )
        files = hooks["files"]
        ordinary = t_files.accepted(files, "plain")
        marks = ordinary and t_files.accepted(files, "title") and t_files.refused(files, "markers", "last marker")
        sizes = ordinary and t_files.accepted(files, "just fits") and t_files.refused(files, "big")
        self._element("conflict_marks", 2, part3, marks, tr("the marks of a conflict"))
        self._element("file_size", 2, part3, sizes, tr("the size of the files"))
        self._element("index_judged", 2, part3, marks and t_files.accepted(files, "changed after", "deletion")
                      and t_files.refused(files, "corrected too late"), tr("the content of the index is judged"))

        # =====================================================================
        # Part 4: hooks on the server (web)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - Hooks on the server"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Only the addresses of the company"),
            hash="f9ea88d2363eb0ae",
            description=tr("""
Section @@ref:receive-hooks@@. On `web`, `/srv/git/site.git` is the server repository of the web site, and `~/site`
a clone of it.

Write in `/srv/git/site.git` the hook that refuses a **whole push** as soon as one of the commits it brings has an
**author** whose address does not end with `@{domain}`:

- every commit of the push counts, not only the last one, on any branch;
- the history already holds a commit by somebody from outside: it stays, and must not prevent anyone from pushing a
  new branch;
- deleting a branch stays possible.
""").format(domain=d.domain)
            + hint(tr("""
**Hint 1.** Section @@ref:hooks@@: which hook runs on the server **before** the push is accepted? Section
@@ref:receive-hooks@@ shows one with another rule.
"""))
            + hint(tr("""
**Hint 2.**

- `git rev-list NEW-ID --not --all` lists the new commits only: the old commit from outside is not among them, even
  when the branch is new. `OLD-ID..NEW-ID` fails for a new branch, whose old id is made of zeros.
- `%ae` is the address of the author, `%ce` the one of the person who made the commit.
- Check the **end** of the address, `@` included: `ann@{domain}.test` and `ann@not-{domain}` are both wrong.
- To try from `~/site`: `git commit --allow-empty --author="Zoe <zoe@other.example>" -m test`, then `git push`, must
  be refused; `git reset --soft HEAD~1` takes the commit back.
""").format(domain=d.domain), level=2)
            + hint(tr("""
**Hint 3.** The file `/srv/git/site.git/hooks/pre-receive`, to make executable:

```
{hook}```
""").format(hook=_hook(solve_pre_receive(d))), level=3)
            + instructor(self._script(solve_pre_receive) + tr("""
Four points for the rule: two when a right push is accepted and one whose last commit is from outside refused, four
when the look-alike domains are refused too, and a new branch, a wrong new branch and a deletion treated as asked.
Two more when a wrong commit hidden between two right ones is found.
""")),
        )
        authors = web["authors"]
        basic = t_authors.accepted(authors, "right") and t_authors.refused(authors, "last")
        every = basic and t_authors.accepted(authors, "new branch", "deletion") and t_authors.refused(
            authors, "longer domain", "other domain", "wrong branch")
        self._element("author_rule", 4, part4, 4 if every else 2 if basic else 0, tr("the pushes accepted and refused"))
        self._element("every_commit", 2, part4, basic and t_authors.refused(authors, "hidden"),
                      tr("every commit of the push is checked"))

        self.question_dummy(
            section=self.section(0),
            title=tr("The site follows main"),
            hash="faa822c8abbf1d0a",
            description=tr("""
Section @@ref:deploy@@. The web server of `web` shows the files of a directory, empty for now. Its path is in the
setting `deploy.directory` of `/srv/git/site.git`.

1. Write the hook that, after each accepted push that moves `main`, puts the files of `main` in this directory:

    - the hook **reads** the path in the setting: it may change;
    - a push to another branch changes nothing in the directory, even when one push brings both;
    - a file deleted from `main` disappears from the directory.

2. In `~/site`, the commit `{subject}` waits. Push it: the site must appear in the directory.
""").format(subject=g_site.waiting.subject)
            + hint(tr("""
**Hint 1.** Sections @@ref:hooks@@ and @@ref:deploy@@: the hook that runs once the push is accepted, and the command
that writes a branch in a directory.
"""))
            + hint(tr("""
**Hint 2.**

- Read the setting with `git config deploy.directory`: the hook starts in the server repository.
- The hook reads the same lines as `pre-receive`: compare the third word with `refs/heads/main`.
- `git archive | tar` leaves the files that were deleted; `git checkout -f` with `--work-tree` removes them.
- What the hook prints comes back in the terminal of `git push`, after `remote:`. If nothing comes, is it executable?
- The push is already done and the directory still empty? A hook only sees new pushes: make another commit
  (`git commit --allow-empty -m "Deploy"`) and push it.
"""), level=2)
            + hint(tr("""
**Hint 3.** The file `/srv/git/site.git/hooks/post-receive`, to make executable:

```
{hook}```

Then `git push` in `~/site`.
""").format(hook=_hook(solve_post_receive(d))), level=3)
            + instructor(self._script(solve_post_receive) + tr("""
The directory is `{directory}`. Two points when a push in a copy of the repository, with another directory in the
setting, puts the files of `main` there; two when the real directory holds the files of `main`, the waiting commit
included; two when another branch changes nothing; two when a deleted file disappears. The last three need the first
one.
""").format(directory=DEPLOY_DIR)),
        )
        r_site = Repo(web["bare"], g_site.history)

        def listed(name):
            lists = web[name].get("lists") or {}
            return lists.get("www") or {}, lists.get("w") or {}

        there, wanted = listed("deploy")
        deploys = t_deploy.accepted(web["deploy"], "first", "second") and bool(wanted) and all(
            there.get(p) == text for p, text in wanted.items())
        self._element("deploy", 2, part4, deploys, tr("the files of main are put in the directory of the setting"))
        real, _ = listed("deployed")
        self._element("deployed", 2, part4, deploys and r_site.contains("main", g_site.waiting) and real == {
            p: r_site.text("main", p) for p in r_site.files("main")}, tr("the waiting commit is on the site"))
        there, wanted = listed("branches")
        self._element("main_only", 2, part4, deploys and t_branches.accepted(web["branches"], "main", "topic", "both")
                      and "topic.html" not in there and all(there.get(p) == text for p, text in wanted.items()),
                      tr("the other branches change nothing"))
        self._element("deleted_files", 2, part4, deploys and "trial/first.html" not in listed("deploy")[0],
                      tr("a deleted file disappears"))

        # =====================================================================
        # Part 5: signatures (signing)
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - Signatures"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Sign a commit and a tag"),
            hash="218de9d54bac056b",
            description=tr("""
Section @@ref:signatures@@. On `signing`, your SSH key is `~/.ssh/id_ed25519`, without a passphrase. In
`~/handbook`, the new file `expenses.md` is already in the index.

1. Tell git to sign with this SSH key.
2. Commit the file, with the message `{message}`, **signed**.
3. Put on this commit the **signed** tag `v{release}`, with the message `Release {release}`.
""").format(message=HANDBOOK_MESSAGE, release=d.handbook_release)
            + hint(tr("""
**Hint 1.** Section @@ref:signatures@@ gives the two settings, then the option of `git commit` and the one of
`git tag`.
"""))
            + hint(tr("""
**Hint 2.**

- `gpg failed to sign the data`: git looks for a GPG key, the format is not set.
- `git cat-file -p HEAD` must show a block `-----BEGIN SSH SIGNATURE-----`.
- You committed without signing? `git commit --amend -S --no-edit` makes the commit again, signed. The tag then has
  to be made again too: it stayed on the old commit (`git tag -d` first).
- Until the next question is done, `git log --show-signature` complains about `gpg.ssh.allowedSignersFile`: your
  signature is there all the same.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `signing`:

```
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_ed25519.pub
cd ~/handbook
git commit -S -m "{message}"
git tag -s v{release} -m "Release {release}"
```
""").format(message=HANDBOOK_MESSAGE, release=d.handbook_release), level=3)
            + instructor(self._script(solve_signature) + tr("""
Four points for the commit: its message, its file, a good signature by the key of the machine. Two for the tag,
signed by the same key, on this commit. The evaluation verifies with a file of allowed signers of its own.
""")),
        )
        r_handbook = Repo(signing["handbook"], g_handbook.history)
        mine = next((c for c in r_handbook.line("HEAD", g_handbook.tip) or [] if _says(c, HANDBOOK_MESSAGE)
                     and r_handbook.holds(c, g_handbook.expected)), None)
        letters = dict(line.split(" ", 1) for line in t_mine.output(signing["mine"], "commits").splitlines()
                       if " " in line)
        self._element("signed_commit", 4, part5, mine is not None and letters.get(mine.id) == "G",
                      tr("the signed commit"))
        self._element("signed_tag", 2, part5, mine is not None and r_handbook.tag(f"v{d.handbook_release}") is not None
                      and r_handbook.points_at(f"v{d.handbook_release}", mine)
                      and t_mine.accepted(signing["mine"], "tag"), tr("the signed tag, on this commit"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Whose keys are these?"),
            hash="7ac81b8c85d853fc",
            description=tr("""
Section @@ref:signatures@@. On `signing`, `~/keys` holds the public keys of three colleagues. The comment at the end
of each file is the address of its owner.

Write a file of allowed signers with these three people, each under their address, and tell git where it is. In
`~/handbook`, `git log --format='%h %G? %GS'` must then show `G` and an address for each commit of your colleagues.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:signatures@@ shows a line of this file, and the setting that gives its path.
"""))
            + hint(tr("""
**Hint 2.**

- The file does not exist: create it where you like, `~/.ssh/allowed_signers` for example.
- A line starts with the **address**, then come the type and the key: not the order of a `.pub` file, where the
  address is at the end.
- `U` instead of `G`: the key is not in the file, or its line is badly written. `N`: git has not found the setting,
  or the file.
- Your own commit shows `U`: add your key under `{email}` if you want `G` for it too.
""").format(email=me.email), level=2)
            + hint(tr("""
**Hint 3.** On `signing`:

```
cd ~/keys
for file in *.pub; do
    read -r type key address < "$file"
    echo "$address $type $key"
done > ~/.ssh/allowed_signers
git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers
```
"""), level=3)
            + instructor(self._script(solve_signers) + tr("""
The evaluation runs `git log` with the configuration of the student: each given commit must show `G` and the address
of the owner of the key.
""")),
        )
        read = {}
        for line in t_theirs.output(signing["theirs"], "commits").splitlines():
            commit_id, letter, who = (line.split(" ", 2) + ["", ""])[:3]
            read[commit_id] = (letter, who.strip())
        self._element("known_signers", 2, part5, all(read.get(i) == ("G", who)
                                                     for i, who in g_handbook.signers.items()),
                      tr("git names the owner of each signature"))

        self.question_dummy(
            section=self.section(0),
            title=tr("The forged commit"),
            hash="1653065f7327a148",
            description=tr("""
Section @@ref:signatures@@. In `~/handbook` on `signing`, one commit bears the name of {victim}, but was signed with
the key of **somebody else**.

Find it, and put the tag `{tag}` on it.
""").format(victim=victim.name, tag=FORGED_TAG)
            + hint(tr("""
**Hint 1.** Section @@ref:signatures@@, last paragraph: what does `G` say, and what does it not say?
"""))
            + hint(tr("""
**Hint 2.**

- The previous question must work first: without a file of allowed signers, git cannot tell whose key it is.
- All the signatures are good. Put side by side the address the commit claims, `%ae`, and the owner of the key, `%GS`.
- `git tag NAME ID` puts a tag on another commit than the current one.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `signing`; `ID` is the first word of the only line where the two addresses differ:

```
cd ~/handbook
git log --author={victim} --format='%h author %ae, key of %GS'
git tag {tag} ID
```
""").format(victim=victim.email, tag=FORGED_TAG), level=3)
            + instructor(self._script(solve_forged) + tr("""
The commit is `{commit}`, `{subject}`, signed with the key of {forger}.
""").format(commit=g_handbook.forged.short, subject=g_handbook.forged.subject, forger=forger.name)),
        )
        self._element("forged_commit", 4, part5, r_handbook.points_at(FORGED_TAG, g_handbook.forged),
                      tr("the commit signed by somebody else"))

        # =====================================================================
        # Bonus: a submodule (dev)
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus - A library as a submodule"))
        first, second = d.library_versions
        folder = f"vendor/{d.library}"
        self.question_dummy(
            section=self.section(0),
            title=tr("The library of the application"),
            hash="9cd95a3764f888e3",
            description=tr("""
Section @@ref:submodules@@. On `dev`, the application `~/app` needs the library `{library}`, whose repository is
`{url}`. Its releases are tags.

1. In **one commit** on `main`, add the library as a submodule in `{folder}`, at the version `{first}`.
2. A bug is corrected in `{second}`: in **another commit**, move the submodule to this version.

There is nothing to push.
""").format(library=d.library, url=_url(d.library), folder=folder, first=first, second=second)
            + hint(tr("""
**Hint 1.** Section @@ref:submodules@@ goes through the addition of a library at a chosen version, then the change
of version.
"""))
            + hint(tr("""
**Hint 2.**

- `git submodule add` takes the **last** commit of the library, which is neither of the two versions, and puts it in
  the index. After the `checkout` in the submodule, `git add` the directory again.
- `git diff --cached --submodule` shows the version that the commit will record; `git submodule status` the one in
  use.
- A commit with a wrong version? `git commit --amend`, after `git add`, corrects the last one.
- To start again, `restart-exercise app`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dev`:

```
cd ~/app
git submodule add {url} {folder}
git -C {folder} checkout {first}
git add {folder}
git commit -m "Add {library} {first}"
git -C {folder} checkout {second}
git add {folder}
git commit -m "Move {library} to {second}"
```
""").format(library=d.library, url=_url(d.library), folder=folder, first=first, second=second), level=3)
            + instructor(self._script(solve_submodule) + tr("""
Four points for the commit that brings `.gitmodules` and the version `{first}` together, two for a later commit with
`{second}`.
""").format(first=first, second=second)),
        )
        r_app = Repo(dev["app"], g_app.history)
        old, fixed = ((GITLINK, c.id) for c in g_library.versions)
        line = r_app.line("main", g_app.main) or []
        added = next((c for c in line if ".gitmodules" in r_app.changes(c) and r_app.files(c).get(folder) == old
                      and _names_library(r_app.text(c, ".gitmodules"), folder, d.library)), None)
        self._element("submodule", 4, bonus, added is not None, tr("the library at its first version"), bonus=True)
        self._element("submodule_moved", 2, bonus, added is not None and line[-1].id != added.id
                      and r_app.files("main").get(folder) == fixed, tr("the library at its corrected version"),
                      bonus=True)


def _norm_message(message: str) -> str:
    """The message of a tag, for a comparison."""
    return norm(message.split("-----BEGIN", 1)[0]).rstrip(".").lower()


def _names_library(text, folder: str, name: str) -> bool:
    """Whether a file .gitmodules puts the library of hub in *folder*."""
    paths = re.findall(r"^\s*path\s*=\s*(\S+)\s*$", text or "", flags=re.M)
    urls = re.findall(r"^\s*url\s*=\s*(\S+)\s*$", text or "", flags=re.M)
    return paths == [folder] and len(urls) == 1 and re.search(rf"[:/]{name}(\.git)?/?$", urls[0]) is not None


_TRANSLATIONS = {}
